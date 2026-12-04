use serde::{Deserialize, Serialize};

use crate::docking::CapabilityPassport;
use crate::error::CoreError;
use crate::identity::CodeRedRevocation;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WireMessage {
    HandshakeInit {
        ephemeral_x25519: [u8; 32],
        nonce: [u8; 16],
    },
    HandshakeAck {
        ephemeral_x25519: [u8; 32],
        nonce: [u8; 16],
    },
    Passport(CapabilityPassport),
    Text {
        id: u64,
        body: String,
    },
    FileChunk {
        transfer_id: [u8; 16],
        name: String,
        total_size: u64,
        offset: u64,
        data: Vec<u8>,
        blake3_total: [u8; 32],
    },
    SwitchTransport {
        name: String,
        wasm_blake3: [u8; 32],
    },
    SwitchTransportAck {
        name: String,
        wasm_blake3: [u8; 32],
    },
    CodeRed(CodeRedRevocation),
    Ping(u64),
    Pong(u64),
}

pub fn encode_wire(msg: &WireMessage) -> Result<Vec<u8>, CoreError> {
    Ok(bincode::serialize(msg)?)
}

pub fn decode_wire(bytes: &[u8]) -> Result<WireMessage, CoreError> {
    Ok(bincode::deserialize(bytes)?)
}

pub fn encode_wire_json(msg: &WireMessage) -> Result<String, CoreError> {
    Ok(serde_json::to_string(msg)?)
}

pub fn decode_wire_json(s: &str) -> Result<WireMessage, CoreError> {
    Ok(serde_json::from_str(s)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::CipherSuite;
    use crate::docking::StorageMode;
    use crate::identity::{DeviceIdentity, DeviceRole, MasterIdentity};

    #[test]
    fn wire_message_roundtrip_all_variants() {
        let master = MasterIdentity::generate();
        let device = DeviceIdentity::generate(&master, DeviceRole::Primary, 1);
        let mut passport = CapabilityPassport {
            cert: device.cert.clone(),
            e2ee_suite: CipherSuite::X25519ChaCha20Poly1305,
            transport_name: "http-mimic".into(),
            transport_wasm_hash: [0x11; 32],
            storage_mode: StorageMode::EncryptedDisk,
            is_relay: false,
            signature: Vec::new(),
        };
        passport.sign_with(&device);

        let rev = master.issue_code_red(device.device_id(), 2, "test");

        let messages = vec![
            WireMessage::HandshakeInit {
                ephemeral_x25519: [0x22; 32],
                nonce: [0x33; 16],
            },
            WireMessage::HandshakeAck {
                ephemeral_x25519: [0x44; 32],
                nonce: [0x55; 16],
            },
            WireMessage::Passport(passport),
            WireMessage::Text {
                id: 42,
                body: "hello world".into(),
            },
            WireMessage::FileChunk {
                transfer_id: [0x66; 16],
                name: "archive.tar.zst".into(),
                total_size: 1024,
                offset: 512,
                data: vec![1, 2, 3, 4],
                blake3_total: [0x77; 32],
            },
            WireMessage::SwitchTransport {
                name: "http-mimic".into(),
                wasm_blake3: [0x88; 32],
            },
            WireMessage::SwitchTransportAck {
                name: "http-mimic".into(),
                wasm_blake3: [0x88; 32],
            },
            WireMessage::CodeRed(rev),
            WireMessage::Ping(12345),
            WireMessage::Pong(12345),
        ];

        for msg in messages {
            let encoded = encode_wire(&msg).unwrap();
            let decoded = decode_wire(&encoded).unwrap();
            assert_eq!(decoded, msg);
        }
    }
}
