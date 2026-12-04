use serde::{Deserialize, Serialize};

use crate::crypto::CipherSuite;
use crate::error::CoreError;
use crate::identity::{DeviceCertificate, DeviceIdentity, RevocationList};

const DOMAIN_PASSPORT_V1: &[u8] = b"aksai-passport-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecurityPolicy {
    Stealth,
    Field,
    Pipe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyConfig {
    pub policy: SecurityPolicy,
    pub allow_relays: bool,
    pub require_ram_only: bool,
}

impl PolicyConfig {
    pub fn from_policy(policy: SecurityPolicy) -> Self {
        match policy {
            SecurityPolicy::Stealth => Self {
                policy,
                allow_relays: false,
                require_ram_only: false,
            },
            SecurityPolicy::Field => Self {
                policy,
                allow_relays: true,
                require_ram_only: false,
            },
            SecurityPolicy::Pipe => Self {
                policy,
                allow_relays: true,
                require_ram_only: false,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StorageMode {
    RamOnly,
    EncryptedDisk,
    PlainDisk,
}

impl StorageMode {
    fn as_byte(self) -> u8 {
        match self {
            StorageMode::RamOnly => 0x01,
            StorageMode::EncryptedDisk => 0x02,
            StorageMode::PlainDisk => 0x03,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityPassport {
    pub cert: DeviceCertificate,
    pub e2ee_suite: CipherSuite,
    pub transport_name: String,
    pub transport_wasm_hash: [u8; 32],
    pub storage_mode: StorageMode,
    pub is_relay: bool,
    pub signature: Vec<u8>,
}

impl CapabilityPassport {
    fn canonical_bytes(&self) -> Vec<u8> {
        let cert_bytes = DeviceCertificate::canonical_bytes(
            &self.cert.master_pubkey,
            &self.cert.device_pubkey,
            self.cert.role,
            self.cert.epoch,
        );
        let suite_byte = match self.e2ee_suite {
            CipherSuite::X25519ChaCha20Poly1305 => 0x01,
            CipherSuite::Plaintext => 0x02,
        };
        let name_bytes = self.transport_name.as_bytes();
        let mut buf = Vec::with_capacity(
            DOMAIN_PASSPORT_V1.len() + cert_bytes.len() + 1 + 4 + name_bytes.len() + 32 + 1 + 1,
        );
        buf.extend_from_slice(DOMAIN_PASSPORT_V1);
        buf.extend_from_slice(&cert_bytes);
        buf.push(suite_byte);
        buf.extend_from_slice(&(name_bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(name_bytes);
        buf.extend_from_slice(&self.transport_wasm_hash);
        buf.push(self.storage_mode.as_byte());
        buf.push(u8::from(self.is_relay));
        buf
    }

    pub fn sign_with(&mut self, device: &DeviceIdentity) {
        let canonical = self.canonical_bytes();
        self.signature = device.sign(&canonical);
    }

    pub fn verify_signature(&self) -> Result<(), CoreError> {
        self.cert.verify()?;
        let canonical = self.canonical_bytes();
        DeviceIdentity::verify_with_pubkey(&self.cert.device_pubkey, &canonical, &self.signature)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RiskSeverity {
    Info,
    Warning,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskFinding {
    pub code: String,
    pub severity: RiskSeverity,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DockingVerdict {
    Allow,
    Warn,
    Reject,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockingReport {
    pub verdict: DockingVerdict,
    pub findings: Vec<RiskFinding>,
    pub remote_node_id: [u8; 32],
    pub remote_device_id: [u8; 32],
}

pub fn evaluate_docking(
    config: &PolicyConfig,
    remote: &CapabilityPassport,
    revocations: &RevocationList,
) -> DockingReport {
    let mut findings = Vec::new();
    let remote_node_id = remote.cert.node_id();
    let remote_device_id = remote.cert.device_id();

    if let Err(err) = remote.verify_signature() {
        findings.push(RiskFinding {
            code: "INVALID_SIGNATURE".into(),
            severity: RiskSeverity::Critical,
            message: format!("Passport or device certificate verification failed: {err}"),
        });
    }

    if !revocations.is_device_allowed(&remote.cert) {
        findings.push(RiskFinding {
            code: "DEVICE_REVOKED".into(),
            severity: RiskSeverity::Critical,
            message: "Remote device is revoked or its certificate epoch is stale".into(),
        });
    }

    if remote.e2ee_suite == CipherSuite::Plaintext {
        let severity = match config.policy {
            SecurityPolicy::Stealth => RiskSeverity::Critical,
            SecurityPolicy::Field => RiskSeverity::Warning,
            SecurityPolicy::Pipe => RiskSeverity::Info,
        };
        findings.push(RiskFinding {
            code: "NO_E2EE".into(),
            severity,
            message: "Remote peer negotiated Plaintext (no E2EE)".into(),
        });
    }

    if remote.is_relay {
        if !config.allow_relays {
            findings.push(RiskFinding {
                code: "RELAY_FORBIDDEN".into(),
                severity: RiskSeverity::Critical,
                message: "Connection uses a relay, which is forbidden by policy".into(),
            });
        } else {
            let severity = match config.policy {
                SecurityPolicy::Stealth => RiskSeverity::Warning,
                SecurityPolicy::Field | SecurityPolicy::Pipe => RiskSeverity::Info,
            };
            findings.push(RiskFinding {
                code: "RELAY_USED".into(),
                severity,
                message: "Connection routes through a relay".into(),
            });
        }
    }

    if config.require_ram_only && remote.storage_mode != StorageMode::RamOnly {
        findings.push(RiskFinding {
            code: "NON_RAM_STORAGE".into(),
            severity: RiskSeverity::Critical,
            message: "Policy requires RamOnly storage on remote peer".into(),
        });
    } else if remote.storage_mode == StorageMode::PlainDisk
        && matches!(config.policy, SecurityPolicy::Stealth | SecurityPolicy::Field)
    {
        findings.push(RiskFinding {
            code: "PLAIN_DISK_STORAGE".into(),
            severity: RiskSeverity::Warning,
            message: "Remote peer stores data on unencrypted PlainDisk".into(),
        });
    }

    let verdict = if findings.iter().any(|f| f.severity == RiskSeverity::Critical) {
        DockingVerdict::Reject
    } else if findings.iter().any(|f| f.severity == RiskSeverity::Warning) {
        DockingVerdict::Warn
    } else {
        DockingVerdict::Allow
    };

    DockingReport {
        verdict,
        findings,
        remote_node_id,
        remote_device_id,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{DeviceRole, MasterIdentity};

    fn make_passport(
        device: &DeviceIdentity,
        e2ee_suite: CipherSuite,
        storage_mode: StorageMode,
        is_relay: bool,
    ) -> CapabilityPassport {
        let mut passport = CapabilityPassport {
            cert: device.cert.clone(),
            e2ee_suite,
            transport_name: "plain-frame".into(),
            transport_wasm_hash: [0xAA; 32],
            storage_mode,
            is_relay,
            signature: Vec::new(),
        };
        passport.sign_with(device);
        passport
    }

    #[test]
    fn stealth_allows_valid_e2ee_ram_peer() {
        let master = MasterIdentity::generate();
        let device = DeviceIdentity::generate(&master, DeviceRole::Standard, 1);
        let passport = make_passport(
            &device,
            CipherSuite::X25519ChaCha20Poly1305,
            StorageMode::RamOnly,
            false,
        );
        let report = evaluate_docking(
            &PolicyConfig::from_policy(SecurityPolicy::Stealth),
            &passport,
            &RevocationList::new(),
        );
        assert_eq!(report.verdict, DockingVerdict::Allow);
        assert!(report.findings.is_empty());
    }

    #[test]
    fn stealth_rejects_plaintext_revoked_and_invalid_sig() {
        let master = MasterIdentity::generate();
        let device = DeviceIdentity::generate(&master, DeviceRole::Standard, 1);
        let rev_list = RevocationList::new();
        let stealth = PolicyConfig::from_policy(SecurityPolicy::Stealth);

        // Plaintext rejected in Stealth
        let pt_passport = make_passport(
            &device,
            CipherSuite::Plaintext,
            StorageMode::RamOnly,
            false,
        );
        let report = evaluate_docking(&stealth, &pt_passport, &rev_list);
        assert_eq!(report.verdict, DockingVerdict::Reject);
        assert!(report.findings.iter().any(|f| f.code == "NO_E2EE"));

        // Invalid signature rejected
        let mut bad_sig = make_passport(
            &device,
            CipherSuite::X25519ChaCha20Poly1305,
            StorageMode::RamOnly,
            false,
        );
        bad_sig.transport_name = "tampered".into();
        let report = evaluate_docking(&stealth, &bad_sig, &rev_list);
        assert_eq!(report.verdict, DockingVerdict::Reject);
        assert!(report.findings.iter().any(|f| f.code == "INVALID_SIGNATURE"));

        // Revoked device rejected
        let mut revocations = RevocationList::new();
        let rev = master.issue_code_red(device.device_id(), 2, "compromised");
        revocations
            .apply_revocation(rev, &master.verifying_key_bytes())
            .unwrap();
        let valid_passport = make_passport(
            &device,
            CipherSuite::X25519ChaCha20Poly1305,
            StorageMode::RamOnly,
            false,
        );
        let report = evaluate_docking(&stealth, &valid_passport, &revocations);
        assert_eq!(report.verdict, DockingVerdict::Reject);
        assert!(report.findings.iter().any(|f| f.code == "DEVICE_REVOKED"));
    }

    #[test]
    fn pipe_allows_plaintext_and_field_warns() {
        let master = MasterIdentity::generate();
        let device = DeviceIdentity::generate(&master, DeviceRole::Standard, 1);
        let rev_list = RevocationList::new();
        let pt_passport = make_passport(
            &device,
            CipherSuite::Plaintext,
            StorageMode::RamOnly,
            false,
        );

        let pipe_report = evaluate_docking(
            &PolicyConfig::from_policy(SecurityPolicy::Pipe),
            &pt_passport,
            &rev_list,
        );
        assert_eq!(pipe_report.verdict, DockingVerdict::Allow);
        assert!(pipe_report
            .findings
            .iter()
            .any(|f| f.code == "NO_E2EE" && f.severity == RiskSeverity::Info));

        let field_report = evaluate_docking(
            &PolicyConfig::from_policy(SecurityPolicy::Field),
            &pt_passport,
            &rev_list,
        );
        assert_eq!(field_report.verdict, DockingVerdict::Warn);
        assert!(field_report
            .findings
            .iter()
            .any(|f| f.code == "NO_E2EE" && f.severity == RiskSeverity::Warning));
    }

    #[test]
    fn stealth_warns_on_plain_disk_and_rejects_disallowed_relay() {
        let master = MasterIdentity::generate();
        let device = DeviceIdentity::generate(&master, DeviceRole::Standard, 1);
        let rev_list = RevocationList::new();
        let stealth = PolicyConfig::from_policy(SecurityPolicy::Stealth);

        let plain_disk = make_passport(
            &device,
            CipherSuite::X25519ChaCha20Poly1305,
            StorageMode::PlainDisk,
            false,
        );
        let report = evaluate_docking(&stealth, &plain_disk, &rev_list);
        assert_eq!(report.verdict, DockingVerdict::Warn);
        assert!(report
            .findings
            .iter()
            .any(|f| f.code == "PLAIN_DISK_STORAGE"));

        let relay = make_passport(
            &device,
            CipherSuite::X25519ChaCha20Poly1305,
            StorageMode::RamOnly,
            true,
        );
        let report = evaluate_docking(&stealth, &relay, &rev_list);
        assert_eq!(report.verdict, DockingVerdict::Reject);
        assert!(report.findings.iter().any(|f| f.code == "RELAY_FORBIDDEN"));
    }
}
