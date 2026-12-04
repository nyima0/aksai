use std::collections::{HashMap, HashSet};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};

use crate::error::CoreError;

const DOMAIN_CERT_V1: &[u8] = b"aksai-cert-v1";
const DOMAIN_CODERED_V1: &[u8] = b"aksai-codered-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceRole {
    Primary,
    Standard,
    Passive,
}

impl DeviceRole {
    fn as_byte(self) -> u8 {
        match self {
            DeviceRole::Primary => 0x01,
            DeviceRole::Standard => 0x02,
            DeviceRole::Passive => 0x03,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MasterIdentity {
    signing_key: SigningKey,
}

impl MasterIdentity {
    pub fn generate() -> Self {
        Self {
            signing_key: SigningKey::generate(&mut OsRng),
        }
    }

    pub fn verifying_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn node_id(&self) -> [u8; 32] {
        *blake3::hash(&self.verifying_key_bytes()).as_bytes()
    }

    pub fn node_id_hex(&self) -> String {
        hex::encode(self.node_id())
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(bytes),
        }
    }

    pub fn issue_device_cert(
        &self,
        device_pubkey: [u8; 32],
        role: DeviceRole,
        epoch: u64,
    ) -> DeviceCertificate {
        let master_pubkey = self.verifying_key_bytes();
        let canonical = DeviceCertificate::canonical_bytes(&master_pubkey, &device_pubkey, role, epoch);
        let signature = self.signing_key.sign(&canonical).to_bytes().to_vec();
        DeviceCertificate {
            master_pubkey,
            device_pubkey,
            role,
            epoch,
            signature,
        }
    }

    pub fn issue_code_red(
        &self,
        target_device_id: [u8; 32],
        min_valid_epoch: u64,
        reason: impl Into<String>,
    ) -> CodeRedRevocation {
        let reason = reason.into();
        let issuer_pubkey = self.verifying_key_bytes();
        let canonical = CodeRedRevocation::canonical_bytes(
            &target_device_id,
            min_valid_epoch,
            &reason,
            &issuer_pubkey,
        );
        let signature = self.signing_key.sign(&canonical).to_bytes().to_vec();
        CodeRedRevocation {
            target_device_id,
            min_valid_epoch,
            reason,
            issuer_pubkey,
            signature,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCertificate {
    pub master_pubkey: [u8; 32],
    pub device_pubkey: [u8; 32],
    pub role: DeviceRole,
    pub epoch: u64,
    pub signature: Vec<u8>,
}

impl DeviceCertificate {
    pub fn canonical_bytes(
        master_pubkey: &[u8; 32],
        device_pubkey: &[u8; 32],
        role: DeviceRole,
        epoch: u64,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(DOMAIN_CERT_V1.len() + 32 + 32 + 1 + 8);
        buf.extend_from_slice(DOMAIN_CERT_V1);
        buf.extend_from_slice(master_pubkey);
        buf.extend_from_slice(device_pubkey);
        buf.push(role.as_byte());
        buf.extend_from_slice(&epoch.to_le_bytes());
        buf
    }

    pub fn node_id(&self) -> [u8; 32] {
        *blake3::hash(&self.master_pubkey).as_bytes()
    }

    pub fn device_id(&self) -> [u8; 32] {
        *blake3::hash(&self.device_pubkey).as_bytes()
    }

    pub fn verify(&self) -> Result<(), CoreError> {
        let vk = VerifyingKey::from_bytes(&self.master_pubkey)
            .map_err(|e| CoreError::InvalidKey(e.to_string()))?;
        let sig = Signature::from_slice(&self.signature)
            .map_err(|e| CoreError::InvalidSignature(e.to_string()))?;
        let canonical =
            Self::canonical_bytes(&self.master_pubkey, &self.device_pubkey, self.role, self.epoch);
        vk.verify_strict(&canonical, &sig)
            .map_err(|e| CoreError::InvalidSignature(e.to_string()))
    }
}

#[derive(Debug, Clone)]
pub struct DeviceIdentity {
    pub signing_key: SigningKey,
    pub cert: DeviceCertificate,
}

impl DeviceIdentity {
    pub fn generate(master: &MasterIdentity, role: DeviceRole, epoch: u64) -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        let device_pubkey = signing_key.verifying_key().to_bytes();
        let cert = master.issue_device_cert(device_pubkey, role, epoch);
        Self { signing_key, cert }
    }

    pub fn from_parts(signing_key: SigningKey, cert: DeviceCertificate) -> Result<Self, CoreError> {
        if signing_key.verifying_key().to_bytes() != cert.device_pubkey {
            return Err(CoreError::InvalidKey(
                "signing key does not match certificate device_pubkey".into(),
            ));
        }
        cert.verify()?;
        Ok(Self { signing_key, cert })
    }

    pub fn device_id(&self) -> [u8; 32] {
        *blake3::hash(&self.cert.device_pubkey).as_bytes()
    }

    pub fn device_id_hex(&self) -> String {
        hex::encode(self.device_id())
    }

    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.signing_key.sign(msg).to_bytes().to_vec()
    }

    pub fn verify_with_pubkey(
        pubkey: &[u8; 32],
        msg: &[u8],
        sig: &[u8],
    ) -> Result<(), CoreError> {
        let vk =
            VerifyingKey::from_bytes(pubkey).map_err(|e| CoreError::InvalidKey(e.to_string()))?;
        let signature =
            Signature::from_slice(sig).map_err(|e| CoreError::InvalidSignature(e.to_string()))?;
        vk.verify_strict(msg, &signature)
            .map_err(|e| CoreError::InvalidSignature(e.to_string()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeRedRevocation {
    pub target_device_id: [u8; 32],
    pub min_valid_epoch: u64,
    pub reason: String,
    pub issuer_pubkey: [u8; 32],
    pub signature: Vec<u8>,
}

impl CodeRedRevocation {
    pub fn canonical_bytes(
        target_device_id: &[u8; 32],
        min_valid_epoch: u64,
        reason: &str,
        issuer_pubkey: &[u8; 32],
    ) -> Vec<u8> {
        let reason_bytes = reason.as_bytes();
        let mut buf = Vec::with_capacity(
            DOMAIN_CODERED_V1.len() + 32 + 8 + 4 + reason_bytes.len() + 32,
        );
        buf.extend_from_slice(DOMAIN_CODERED_V1);
        buf.extend_from_slice(target_device_id);
        buf.extend_from_slice(&min_valid_epoch.to_le_bytes());
        buf.extend_from_slice(&(reason_bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(reason_bytes);
        buf.extend_from_slice(issuer_pubkey);
        buf
    }

    pub fn verify(&self, expected_master_pubkey: &[u8; 32]) -> Result<(), CoreError> {
        if &self.issuer_pubkey != expected_master_pubkey {
            return Err(CoreError::InvalidSignature(
                "CodeRed issuer_pubkey does not match expected master_pubkey".into(),
            ));
        }
        let vk = VerifyingKey::from_bytes(expected_master_pubkey)
            .map_err(|e| CoreError::InvalidKey(e.to_string()))?;
        let sig = Signature::from_slice(&self.signature)
            .map_err(|e| CoreError::InvalidSignature(e.to_string()))?;
        let canonical = Self::canonical_bytes(
            &self.target_device_id,
            self.min_valid_epoch,
            &self.reason,
            &self.issuer_pubkey,
        );
        vk.verify_strict(&canonical, &sig)
            .map_err(|e| CoreError::InvalidSignature(e.to_string()))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct MasterRevocations {
    revoked_devices: HashSet<[u8; 32]>,
    min_valid_epoch: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RevocationList {
    entries: HashMap<[u8; 32], MasterRevocations>,
}

impl RevocationList {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn apply_revocation(
        &mut self,
        rev: CodeRedRevocation,
        expected_master: &[u8; 32],
    ) -> Result<(), CoreError> {
        rev.verify(expected_master)?;
        let entry = self.entries.entry(*expected_master).or_default();
        entry.revoked_devices.insert(rev.target_device_id);
        if rev.min_valid_epoch > entry.min_valid_epoch {
            entry.min_valid_epoch = rev.min_valid_epoch;
        }
        Ok(())
    }

    pub fn is_device_allowed(&self, cert: &DeviceCertificate) -> bool {
        let Some(entry) = self.entries.get(&cert.master_pubkey) else {
            return true;
        };
        if entry.revoked_devices.contains(&cert.device_id()) {
            return false;
        }
        cert.epoch >= entry.min_valid_epoch
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn master_keygen_and_serialization() {
        let master = MasterIdentity::generate();
        let bytes = master.to_bytes();
        let restored = MasterIdentity::from_bytes(&bytes);
        assert_eq!(master.node_id(), restored.node_id());
        assert_eq!(master.node_id_hex(), restored.node_id_hex());
        assert_eq!(master.node_id_hex().len(), 64);
    }

    #[test]
    fn cert_signing_and_tamper_detection() {
        let master = MasterIdentity::generate();
        let device = DeviceIdentity::generate(&master, DeviceRole::Standard, 1);
        assert!(device.cert.verify().is_ok());

        let mut tampered = device.cert.clone();
        tampered.epoch = 99;
        assert!(tampered.verify().is_err());

        let mut tampered_role = device.cert.clone();
        tampered_role.role = DeviceRole::Primary;
        assert!(tampered_role.verify().is_err());
    }

    #[test]
    fn device_sign_and_verify() {
        let master = MasterIdentity::generate();
        let device = DeviceIdentity::generate(&master, DeviceRole::Primary, 1);
        let msg = b"hello aksai";
        let sig = device.sign(msg);
        assert!(DeviceIdentity::verify_with_pubkey(&device.cert.device_pubkey, msg, &sig).is_ok());
        assert!(
            DeviceIdentity::verify_with_pubkey(&device.cert.device_pubkey, b"tampered", &sig)
                .is_err()
        );
    }

    #[test]
    fn codered_master_revokes_device_and_rejects_stale_epoch() {
        let master = MasterIdentity::generate();
        let dev1 = DeviceIdentity::generate(&master, DeviceRole::Standard, 1);
        let dev2 = DeviceIdentity::generate(&master, DeviceRole::Standard, 2);
        let dev3 = DeviceIdentity::generate(&master, DeviceRole::Primary, 5);

        let mut revocations = RevocationList::new();
        assert!(revocations.is_device_allowed(&dev1.cert));
        assert!(revocations.is_device_allowed(&dev2.cert));
        assert!(revocations.is_device_allowed(&dev3.cert));

        let rev = master.issue_code_red(dev1.device_id(), 3, "laptop stolen");
        revocations
            .apply_revocation(rev, &master.verifying_key_bytes())
            .unwrap();

        // dev1 explicitly revoked
        assert!(!revocations.is_device_allowed(&dev1.cert));
        // dev2 has epoch 2 < min_valid_epoch 3
        assert!(!revocations.is_device_allowed(&dev2.cert));
        // dev3 has epoch 5 >= 3 and is not revoked
        assert!(revocations.is_device_allowed(&dev3.cert));
    }

    #[test]
    fn codered_cannot_be_forged_by_compromised_device() {
        let master = MasterIdentity::generate();
        let compromised_device = DeviceIdentity::generate(&master, DeviceRole::Primary, 1);
        let victim_device = DeviceIdentity::generate(&master, DeviceRole::Standard, 2);

        // Compromised device tries to sign a CodeRed claiming to be from master or itself
        let target = victim_device.device_id();
        let canonical = CodeRedRevocation::canonical_bytes(
            &target,
            10,
            "forged revocation",
            &master.verifying_key_bytes(),
        );
        let forged_sig = compromised_device.sign(&canonical);
        let forged_rev = CodeRedRevocation {
            target_device_id: target,
            min_valid_epoch: 10,
            reason: "forged revocation".into(),
            issuer_pubkey: master.verifying_key_bytes(),
            signature: forged_sig,
        };

        let mut revocations = RevocationList::new();
        assert!(revocations
            .apply_revocation(forged_rev, &master.verifying_key_bytes())
            .is_err());

        // Even if issuer_pubkey is set to compromised device's pubkey, verify against expected_master fails
        let canonical_self = CodeRedRevocation::canonical_bytes(
            &target,
            10,
            "forged revocation",
            &compromised_device.cert.device_pubkey,
        );
        let forged_self = CodeRedRevocation {
            target_device_id: target,
            min_valid_epoch: 10,
            reason: "forged revocation".into(),
            issuer_pubkey: compromised_device.cert.device_pubkey,
            signature: compromised_device.sign(&canonical_self),
        };
        assert!(revocations
            .apply_revocation(forged_self, &master.verifying_key_bytes())
            .is_err());
        assert!(revocations.is_device_allowed(&victim_device.cert));
    }
}
