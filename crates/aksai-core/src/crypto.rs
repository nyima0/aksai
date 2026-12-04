use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::error::CoreError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CipherSuite {
    X25519ChaCha20Poly1305,
    Plaintext,
}

pub struct SessionCipher {
    suite: CipherSuite,
    tx_key: [u8; 32],
    rx_key: [u8; 32],
    tx_nonce: u64,
    rx_nonce: u64,
}

impl SessionCipher {
    pub fn from_ecdh(
        our_secret: StaticSecret,
        their_public: [u8; 32],
        is_initiator: bool,
        transcript_hash: [u8; 32],
    ) -> Self {
        let shared = our_secret.diffie_hellman(&PublicKey::from(their_public));
        let mut ikm = [0u8; 64];
        ikm[..32].copy_from_slice(shared.as_bytes());
        ikm[32..].copy_from_slice(&transcript_hash);

        let init_to_resp = blake3::derive_key("aksai-tx-v1", &ikm);
        let resp_to_init = blake3::derive_key("aksai-rx-v1", &ikm);

        let (tx_key, rx_key) = if is_initiator {
            (init_to_resp, resp_to_init)
        } else {
            (resp_to_init, init_to_resp)
        };

        Self {
            suite: CipherSuite::X25519ChaCha20Poly1305,
            tx_key,
            rx_key,
            tx_nonce: 0,
            rx_nonce: 0,
        }
    }

    pub fn plaintext() -> Self {
        Self {
            suite: CipherSuite::Plaintext,
            tx_key: [0u8; 32],
            rx_key: [0u8; 32],
            tx_nonce: 0,
            rx_nonce: 0,
        }
    }

    pub fn suite(&self) -> CipherSuite {
        self.suite
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        let counter = self.tx_nonce;
        self.tx_nonce = self
            .tx_nonce
            .checked_add(1)
            .ok_or_else(|| CoreError::CryptoError("tx nonce overflow".into()))?;

        let counter_bytes = counter.to_le_bytes();

        match self.suite {
            CipherSuite::Plaintext => {
                let mut out = Vec::with_capacity(8 + plaintext.len());
                out.extend_from_slice(&counter_bytes);
                out.extend_from_slice(plaintext);
                Ok(out)
            }
            CipherSuite::X25519ChaCha20Poly1305 => {
                let nonce = make_nonce(counter);
                let cipher = ChaCha20Poly1305::new((&self.tx_key).into());
                let ciphertext = cipher
                    .encrypt(&nonce, plaintext)
                    .map_err(|e| CoreError::CryptoError(format!("encryption failed: {e}")))?;

                let mut out = Vec::with_capacity(8 + ciphertext.len());
                out.extend_from_slice(&counter_bytes);
                out.extend_from_slice(&ciphertext);
                Ok(out)
            }
        }
    }

    pub fn decrypt(&mut self, packet: &[u8]) -> Result<Vec<u8>, CoreError> {
        if packet.len() < 8 {
            return Err(CoreError::InvalidPacket(
                "packet shorter than 8-byte counter".into(),
            ));
        }

        let counter = u64::from_le_bytes(packet[..8].try_into().unwrap());
        if counter < self.rx_nonce {
            return Err(CoreError::ReplayDetected {
                expected: self.rx_nonce,
                got: counter,
            });
        }

        let payload = &packet[8..];
        let plaintext = match self.suite {
            CipherSuite::Plaintext => payload.to_vec(),
            CipherSuite::X25519ChaCha20Poly1305 => {
                let nonce = make_nonce(counter);
                let cipher = ChaCha20Poly1305::new((&self.rx_key).into());
                cipher
                    .decrypt(&nonce, payload)
                    .map_err(|e| CoreError::CryptoError(format!("decryption failed: {e}")))?
            }
        };

        self.rx_nonce = counter
            .checked_add(1)
            .ok_or_else(|| CoreError::CryptoError("rx nonce overflow".into()))?;

        Ok(plaintext)
    }
}

fn make_nonce(counter: u64) -> Nonce {
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[4..12].copy_from_slice(&counter.to_le_bytes());
    *Nonce::from_slice(&nonce_bytes)
}

#[cfg(test)]
mod tests {
    use rand::rngs::OsRng;

    use super::*;

    fn make_session_pair() -> (SessionCipher, SessionCipher) {
        let init_secret = StaticSecret::random_from_rng(OsRng);
        let init_pub = PublicKey::from(&init_secret).to_bytes();

        let resp_secret = StaticSecret::random_from_rng(OsRng);
        let resp_pub = PublicKey::from(&resp_secret).to_bytes();

        let transcript = *blake3::hash(b"test-transcript").as_bytes();

        let init = SessionCipher::from_ecdh(init_secret, resp_pub, true, transcript);
        let resp = SessionCipher::from_ecdh(resp_secret, init_pub, false, transcript);
        (init, resp)
    }

    #[test]
    fn ecdh_encrypt_decrypt_roundtrip_bidirectional() {
        let (mut init, mut resp) = make_session_pair();

        let pkt1 = init.encrypt(b"hello responder").unwrap();
        assert_eq!(resp.decrypt(&pkt1).unwrap(), b"hello responder");

        let pkt2 = resp.encrypt(b"hello initiator").unwrap();
        assert_eq!(init.decrypt(&pkt2).unwrap(), b"hello initiator");
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let (mut init, mut resp) = make_session_pair();
        let mut pkt = init.encrypt(b"secret payload").unwrap();
        let last = pkt.len() - 1;
        pkt[last] ^= 0x01;
        assert!(resp.decrypt(&pkt).is_err());
    }

    #[test]
    fn replay_attack_is_rejected() {
        let (mut init, mut resp) = make_session_pair();
        let pkt = init.encrypt(b"msg 0").unwrap();
        assert_eq!(resp.decrypt(&pkt).unwrap(), b"msg 0");

        let err = resp.decrypt(&pkt).unwrap_err();
        assert!(matches!(
            err,
            CoreError::ReplayDetected {
                expected: 1,
                got: 0
            }
        ));
    }

    #[test]
    fn plaintext_mode_roundtrip_and_replay_protection() {
        let mut tx = SessionCipher::plaintext();
        let mut rx = SessionCipher::plaintext();
        assert_eq!(tx.suite(), CipherSuite::Plaintext);

        let pkt = tx.encrypt(b"lan data").unwrap();
        assert_eq!(rx.decrypt(&pkt).unwrap(), b"lan data");
        assert!(matches!(
            rx.decrypt(&pkt),
            Err(CoreError::ReplayDetected { .. })
        ));
    }
}
