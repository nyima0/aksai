use std::collections::VecDeque;
use std::sync::Arc;

use aksai_core::{
    decode_wire, encode_wire, evaluate_docking, CapabilityPassport, CipherSuite, DeviceIdentity,
    DockingReport, DockingVerdict, PolicyConfig, RevocationList, SessionCipher, StorageMode,
    WireMessage,
};
use aksai_wasm::WasmTransport;
use rand::rngs::OsRng;
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, ToSocketAddrs};
use tokio::sync::RwLock;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::error::NetError;
use crate::registry::TransportRegistry;

#[derive(Clone)]
pub struct SessionConfig {
    pub device: DeviceIdentity,
    pub policy: PolicyConfig,
    pub storage_mode: StorageMode,
    pub is_relay: bool,
    pub cipher_suite: CipherSuite,
    pub revocations: Arc<RwLock<RevocationList>>,
}

impl SessionConfig {
    pub fn new(
        device: DeviceIdentity,
        policy: PolicyConfig,
        storage_mode: StorageMode,
        is_relay: bool,
        revocations: Arc<RwLock<RevocationList>>,
    ) -> Self {
        Self {
            device,
            policy,
            storage_mode,
            is_relay,
            cipher_suite: CipherSuite::X25519ChaCha20Poly1305,
            revocations,
        }
    }
}

pub struct PeerSession {
    stream: TcpStream,
    transport: WasmTransport,
    cipher: SessionCipher,
    docking_report: DockingReport,
    remote_passport: CapabilityPassport,
    registry: Arc<RwLock<TransportRegistry>>,
    revocations: Arc<RwLock<RevocationList>>,
    rx_buf: Vec<u8>,
    pending_frames: VecDeque<Vec<u8>>,
    pending_inbound: VecDeque<WireMessage>,
}

impl PeerSession {
    pub async fn connect<A: ToSocketAddrs>(
        addr: A,
        config: SessionConfig,
        initial_transport_hash: [u8; 32],
        registry: Arc<RwLock<TransportRegistry>>,
    ) -> Result<Self, NetError> {
        let stream = TcpStream::connect(addr).await?;
        let transport = {
            let guard = registry.read().await;
            guard.instantiate(&initial_transport_hash)?
        };

        let mut session = Self::new_raw(
            stream,
            transport,
            SessionCipher::plaintext(),
            config.revocations.clone(),
            registry,
        );

        let eph_secret = StaticSecret::random_from_rng(OsRng);
        let eph_pub = PublicKey::from(&eph_secret).to_bytes();
        let mut init_nonce = [0u8; 16];
        OsRng.fill_bytes(&mut init_nonce);

        session
            .send_unencrypted_wire(&WireMessage::HandshakeInit {
                ephemeral_x25519: eph_pub,
                nonce: init_nonce,
            })
            .await?;

        let (ack_eph, ack_nonce) = match session.recv_unencrypted_wire().await? {
            WireMessage::HandshakeAck {
                ephemeral_x25519,
                nonce,
            } => (ephemeral_x25519, nonce),
            other => {
                return Err(NetError::Protocol(format!(
                    "expected HandshakeAck, got {other:?}"
                )));
            }
        };

        let transcript_hash = compute_transcript_hash(&eph_pub, &init_nonce, &ack_eph, &ack_nonce);
        session.cipher = SessionCipher::from_ecdh(eph_secret, ack_eph, true, transcript_hash);

        let local_passport = build_signed_passport(&config, &session.transport);
        session
            .send_encrypted_wire(&WireMessage::Passport(local_passport))
            .await?;

        let remote_passport = match session.recv_encrypted_wire().await? {
            WireMessage::Passport(p) => p,
            other => {
                return Err(NetError::Protocol(format!(
                    "expected Passport, got {other:?}"
                )));
            }
        };

        let docking_report = {
            let rev_guard = config.revocations.read().await;
            evaluate_docking(&config.policy, &remote_passport, &rev_guard)
        };

        if docking_report.verdict == DockingVerdict::Reject {
            return Err(NetError::DockingRejected(docking_report));
        }

        if config.cipher_suite == CipherSuite::Plaintext
            && remote_passport.e2ee_suite == CipherSuite::Plaintext
        {
            session.cipher = SessionCipher::plaintext();
        }

        session.docking_report = docking_report;
        session.remote_passport = remote_passport;
        Ok(session)
    }

    pub async fn accept(
        stream: TcpStream,
        config: SessionConfig,
        initial_transport_hash: [u8; 32],
        registry: Arc<RwLock<TransportRegistry>>,
    ) -> Result<Self, NetError> {
        let transport = {
            let guard = registry.read().await;
            guard.instantiate(&initial_transport_hash)?
        };

        let mut session = Self::new_raw(
            stream,
            transport,
            SessionCipher::plaintext(),
            config.revocations.clone(),
            registry,
        );

        let (init_eph, init_nonce) = match session.recv_unencrypted_wire().await? {
            WireMessage::HandshakeInit {
                ephemeral_x25519,
                nonce,
            } => (ephemeral_x25519, nonce),
            other => {
                return Err(NetError::Protocol(format!(
                    "expected HandshakeInit, got {other:?}"
                )));
            }
        };

        let eph_secret = StaticSecret::random_from_rng(OsRng);
        let eph_pub = PublicKey::from(&eph_secret).to_bytes();
        let mut ack_nonce = [0u8; 16];
        OsRng.fill_bytes(&mut ack_nonce);

        session
            .send_unencrypted_wire(&WireMessage::HandshakeAck {
                ephemeral_x25519: eph_pub,
                nonce: ack_nonce,
            })
            .await?;

        let transcript_hash = compute_transcript_hash(&init_eph, &init_nonce, &eph_pub, &ack_nonce);
        session.cipher = SessionCipher::from_ecdh(eph_secret, init_eph, false, transcript_hash);

        let remote_passport = match session.recv_encrypted_wire().await? {
            WireMessage::Passport(p) => p,
            other => {
                return Err(NetError::Protocol(format!(
                    "expected Passport, got {other:?}"
                )));
            }
        };

        let local_passport = build_signed_passport(&config, &session.transport);
        session
            .send_encrypted_wire(&WireMessage::Passport(local_passport))
            .await?;

        let docking_report = {
            let rev_guard = config.revocations.read().await;
            evaluate_docking(&config.policy, &remote_passport, &rev_guard)
        };

        if docking_report.verdict == DockingVerdict::Reject {
            return Err(NetError::DockingRejected(docking_report));
        }

        if config.cipher_suite == CipherSuite::Plaintext
            && remote_passport.e2ee_suite == CipherSuite::Plaintext
        {
            session.cipher = SessionCipher::plaintext();
        }

        session.docking_report = docking_report;
        session.remote_passport = remote_passport;
        Ok(session)
    }

    fn new_raw(
        stream: TcpStream,
        transport: WasmTransport,
        cipher: SessionCipher,
        revocations: Arc<RwLock<RevocationList>>,
        registry: Arc<RwLock<TransportRegistry>>,
    ) -> Self {
        let placeholder_passport = CapabilityPassport {
            cert: aksai_core::DeviceCertificate {
                master_pubkey: [0u8; 32],
                device_pubkey: [0u8; 32],
                role: aksai_core::DeviceRole::Standard,
                epoch: 0,
                signature: Vec::new(),
            },
            e2ee_suite: CipherSuite::Plaintext,
            transport_name: String::new(),
            transport_wasm_hash: [0u8; 32],
            storage_mode: StorageMode::RamOnly,
            is_relay: false,
            signature: Vec::new(),
        };
        let placeholder_report = DockingReport {
            verdict: DockingVerdict::Allow,
            findings: Vec::new(),
            remote_node_id: [0u8; 32],
            remote_device_id: [0u8; 32],
        };
        Self {
            stream,
            transport,
            cipher,
            docking_report: placeholder_report,
            remote_passport: placeholder_passport,
            registry,
            revocations,
            rx_buf: Vec::new(),
            pending_frames: VecDeque::new(),
            pending_inbound: VecDeque::new(),
        }
    }

    pub async fn send_message(&mut self, msg: &WireMessage) -> Result<(), NetError> {
        self.send_encrypted_wire(msg).await
    }

    pub async fn recv_message(&mut self) -> Result<WireMessage, NetError> {
        if let Some(msg) = self.pending_inbound.pop_front() {
            return Ok(msg);
        }

        let msg = self.recv_encrypted_wire().await?;
        self.handle_control_message(msg).await
    }

    pub async fn switch_transport(&mut self, target_hash: [u8; 32]) -> Result<(), NetError> {
        let new_transport = {
            let guard = self.registry.read().await;
            guard.instantiate(&target_hash)?
        };
        let new_name = new_transport.name().to_string();

        self.send_encrypted_wire(&WireMessage::SwitchTransport {
            name: new_name.clone(),
            wasm_blake3: target_hash,
        })
        .await?;

        loop {
            let msg = self.recv_encrypted_wire().await?;
            match msg {
                WireMessage::SwitchTransportAck {
                    name: ack_name,
                    wasm_blake3: ack_hash,
                } => {
                    if ack_hash != target_hash {
                        return Err(NetError::Protocol(format!(
                            "SwitchTransportAck hash mismatch: expected {}, got {}",
                            hex::encode(target_hash),
                            hex::encode(ack_hash)
                        )));
                    }
                    if ack_name != new_name {
                        return Err(NetError::Protocol(format!(
                            "SwitchTransportAck name mismatch: expected {new_name}, got {ack_name}"
                        )));
                    }
                    self.transport = new_transport;
                    return Ok(());
                }
                WireMessage::CodeRed(ref rev) => {
                    let mut rev_guard = self.revocations.write().await;
                    let expected_master = rev.issuer_pubkey;
                    let _ = rev_guard.apply_revocation(rev.clone(), &expected_master);
                    self.pending_inbound.push_back(msg);
                }
                other => {
                    self.pending_inbound.push_back(other);
                }
            }
        }
    }

    pub fn docking_report(&self) -> &DockingReport {
        &self.docking_report
    }

    pub fn active_transport_name(&self) -> &str {
        self.transport.name()
    }

    pub fn active_transport_hash(&self) -> [u8; 32] {
        self.transport.blake3_hash()
    }

    pub fn remote_passport(&self) -> &CapabilityPassport {
        &self.remote_passport
    }

    pub fn revocations(&self) -> &Arc<RwLock<RevocationList>> {
        &self.revocations
    }

    async fn handle_control_message(&mut self, msg: WireMessage) -> Result<WireMessage, NetError> {
        match &msg {
            WireMessage::SwitchTransport { name, wasm_blake3 } => {
                let new_transport = {
                    let guard = self.registry.read().await;
                    guard.instantiate(wasm_blake3)?
                };
                self.send_encrypted_wire(&WireMessage::SwitchTransportAck {
                    name: name.clone(),
                    wasm_blake3: *wasm_blake3,
                })
                .await?;
                self.transport = new_transport;
                Ok(msg)
            }
            WireMessage::CodeRed(rev) => {
                let mut rev_guard = self.revocations.write().await;
                let expected_master = rev.issuer_pubkey;
                let _ = rev_guard.apply_revocation(rev.clone(), &expected_master);
                Ok(msg)
            }
            _ => Ok(msg),
        }
    }

    async fn send_unencrypted_wire(&mut self, msg: &WireMessage) -> Result<(), NetError> {
        let wire_bytes = encode_wire(msg)?;
        let framed = self.transport.encode(&wire_bytes)?;
        self.stream.write_all(&framed).await?;
        self.stream.flush().await?;
        Ok(())
    }

    async fn recv_unencrypted_wire(&mut self) -> Result<WireMessage, NetError> {
        let frame = self.read_next_frame().await?;
        Ok(decode_wire(&frame)?)
    }

    async fn send_encrypted_wire(&mut self, msg: &WireMessage) -> Result<(), NetError> {
        let wire_bytes = encode_wire(msg)?;
        let encrypted = self.cipher.encrypt(&wire_bytes)?;
        let framed = self.transport.encode(&encrypted)?;
        self.stream.write_all(&framed).await?;
        self.stream.flush().await?;
        Ok(())
    }

    async fn recv_encrypted_wire(&mut self) -> Result<WireMessage, NetError> {
        let frame = self.read_next_frame().await?;
        let plaintext = self.cipher.decrypt(&frame)?;
        Ok(decode_wire(&plaintext)?)
    }

    async fn read_next_frame(&mut self) -> Result<Vec<u8>, NetError> {
        loop {
            if let Some(frame) = self.pending_frames.pop_front() {
                return Ok(frame);
            }

            if !self.rx_buf.is_empty() {
                let decoded = self.transport.decode_all(&mut self.rx_buf)?;
                if !decoded.is_empty() {
                    self.pending_frames.extend(decoded);
                    if let Some(frame) = self.pending_frames.pop_front() {
                        return Ok(frame);
                    }
                }
            }

            let mut tmp = [0u8; 4096];
            let n = self.stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(NetError::Closed);
            }
            self.rx_buf.extend_from_slice(&tmp[..n]);
        }
    }
}

fn compute_transcript_hash(
    init_eph: &[u8; 32],
    init_nonce: &[u8; 16],
    ack_eph: &[u8; 32],
    ack_nonce: &[u8; 16],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(init_eph);
    hasher.update(init_nonce);
    hasher.update(ack_eph);
    hasher.update(ack_nonce);
    *hasher.finalize().as_bytes()
}

fn build_signed_passport(
    config: &SessionConfig,
    transport: &WasmTransport,
) -> CapabilityPassport {
    let mut passport = CapabilityPassport {
        cert: config.device.cert.clone(),
        e2ee_suite: config.cipher_suite,
        transport_name: transport.name().to_string(),
        transport_wasm_hash: transport.blake3_hash(),
        storage_mode: config.storage_mode,
        is_relay: config.is_relay,
        signature: Vec::new(),
    };
    passport.sign_with(&config.device);
    passport
}
