use std::path::PathBuf;
use std::sync::Arc;

use aksai_core::{
    CipherSuite, DeviceIdentity, DeviceRole, DockingVerdict, MasterIdentity, PolicyConfig,
    RevocationList, SecurityPolicy, StorageMode, WireMessage,
};
use aksai_net::{NetError, PeerSession, SessionConfig, TransportRegistry};
use tokio::net::TcpListener;
use tokio::sync::RwLock;

fn wasm_path(file: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/wasm32-unknown-unknown/release")
        .join(file)
}

fn setup_registry() -> (Arc<RwLock<TransportRegistry>>, [u8; 32], [u8; 32]) {
    let mut reg = TransportRegistry::new();
    let plain_hash = reg
        .register_file("plain-frame", wasm_path("plain_frame.wasm"))
        .expect("plain_frame.wasm should load");
    let http_hash = reg
        .register_file("http-mimic", wasm_path("http_mimic.wasm"))
        .expect("http_mimic.wasm should load");
    (Arc::new(RwLock::new(reg)), plain_hash, http_hash)
}

#[tokio::test]
async fn handshake_and_messaging_stealth() {
    let (registry, plain_hash, _http_hash) = setup_registry();

    let server_master = MasterIdentity::generate();
    let server_device = DeviceIdentity::generate(&server_master, DeviceRole::Primary, 1);
    let server_cfg = SessionConfig::new(
        server_device,
        PolicyConfig::from_policy(SecurityPolicy::Stealth),
        StorageMode::RamOnly,
        false,
        Arc::new(RwLock::new(RevocationList::default())),
    );

    let client_master = MasterIdentity::generate();
    let client_device = DeviceIdentity::generate(&client_master, DeviceRole::Primary, 1);
    let client_cfg = SessionConfig::new(
        client_device,
        PolicyConfig::from_policy(SecurityPolicy::Stealth),
        StorageMode::EncryptedDisk,
        false,
        Arc::new(RwLock::new(RevocationList::default())),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let reg_srv = registry.clone();
    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut session = PeerSession::accept(stream, server_cfg, plain_hash, reg_srv)
            .await
            .unwrap();
        assert_eq!(session.docking_report().verdict, DockingVerdict::Allow);
        assert_eq!(session.active_transport_name(), "plain-frame");

        let msg = session.recv_message().await.unwrap();
        assert_eq!(
            msg,
            WireMessage::Text {
                id: 1,
                body: "hello stealth".into()
            }
        );

        session
            .send_message(&WireMessage::Text {
                id: 2,
                body: "ack stealth".into(),
            })
            .await
            .unwrap();
    });

    let mut client = PeerSession::connect(addr, client_cfg, plain_hash, registry)
        .await
        .unwrap();
    assert_eq!(client.docking_report().verdict, DockingVerdict::Allow);
    assert_eq!(client.active_transport_name(), "plain-frame");

    client
        .send_message(&WireMessage::Text {
            id: 1,
            body: "hello stealth".into(),
        })
        .await
        .unwrap();

    let reply = client.recv_message().await.unwrap();
    assert_eq!(
        reply,
        WireMessage::Text {
            id: 2,
            body: "ack stealth".into()
        }
    );

    server_task.await.unwrap();
}

#[tokio::test]
async fn hot_swap_wasm_transport_live() {
    let (registry, plain_hash, http_hash) = setup_registry();

    let server_master = MasterIdentity::generate();
    let server_device = DeviceIdentity::generate(&server_master, DeviceRole::Primary, 1);
    let server_cfg = SessionConfig::new(
        server_device,
        PolicyConfig::from_policy(SecurityPolicy::Stealth),
        StorageMode::RamOnly,
        false,
        Arc::new(RwLock::new(RevocationList::default())),
    );

    let client_master = MasterIdentity::generate();
    let client_device = DeviceIdentity::generate(&client_master, DeviceRole::Primary, 1);
    let client_cfg = SessionConfig::new(
        client_device,
        PolicyConfig::from_policy(SecurityPolicy::Stealth),
        StorageMode::RamOnly,
        false,
        Arc::new(RwLock::new(RevocationList::default())),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let reg_srv = registry.clone();
    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut session = PeerSession::accept(stream, server_cfg, plain_hash, reg_srv)
            .await
            .unwrap();

        // Message 1 over plain-frame
        let msg1 = session.recv_message().await.unwrap();
        assert_eq!(
            msg1,
            WireMessage::Text {
                id: 1,
                body: "before swap".into()
            }
        );

        // Hot-swap control message
        let swap_evt = session.recv_message().await.unwrap();
        assert_eq!(
            swap_evt,
            WireMessage::SwitchTransport {
                name: "http-mimic".into(),
                wasm_blake3: http_hash
            }
        );
        assert_eq!(session.active_transport_name(), "http-mimic");
        assert_eq!(session.active_transport_hash(), http_hash);

        // Message 2 & 3 over http-mimic
        let msg2 = session.recv_message().await.unwrap();
        assert_eq!(
            msg2,
            WireMessage::Text {
                id: 2,
                body: "after swap 1".into()
            }
        );

        session
            .send_message(&WireMessage::Text {
                id: 3,
                body: "after swap 2".into(),
            })
            .await
            .unwrap();
    });

    let mut client = PeerSession::connect(addr, client_cfg, plain_hash, registry)
        .await
        .unwrap();

    client
        .send_message(&WireMessage::Text {
            id: 1,
            body: "before swap".into(),
        })
        .await
        .unwrap();

    client.switch_transport(http_hash).await.unwrap();
    assert_eq!(client.active_transport_name(), "http-mimic");
    assert_eq!(client.active_transport_hash(), http_hash);

    client
        .send_message(&WireMessage::Text {
            id: 2,
            body: "after swap 1".into(),
        })
        .await
        .unwrap();

    let msg3 = client.recv_message().await.unwrap();
    assert_eq!(
        msg3,
        WireMessage::Text {
            id: 3,
            body: "after swap 2".into()
        }
    );

    server_task.await.unwrap();
}

#[tokio::test]
async fn docking_safety_rejects_plaintext_in_stealth() {
    let (registry, plain_hash, _http_hash) = setup_registry();

    let server_master = MasterIdentity::generate();
    let server_device = DeviceIdentity::generate(&server_master, DeviceRole::Primary, 1);
    let server_cfg = SessionConfig::new(
        server_device,
        PolicyConfig::from_policy(SecurityPolicy::Stealth),
        StorageMode::RamOnly,
        false,
        Arc::new(RwLock::new(RevocationList::default())),
    );

    let client_master = MasterIdentity::generate();
    let client_device = DeviceIdentity::generate(&client_master, DeviceRole::Primary, 1);
    let mut client_cfg = SessionConfig::new(
        client_device,
        PolicyConfig::from_policy(SecurityPolicy::Pipe),
        StorageMode::PlainDisk,
        false,
        Arc::new(RwLock::new(RevocationList::default())),
    );
    client_cfg.cipher_suite = CipherSuite::Plaintext;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let reg_srv = registry.clone();
    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let err = PeerSession::accept(stream, server_cfg, plain_hash, reg_srv)
            .await
            .err()
            .expect("server must reject plaintext peer in Stealth mode");
        match err {
            NetError::DockingRejected(report) => {
                assert_eq!(report.verdict, DockingVerdict::Reject);
                assert!(report.findings.iter().any(|f| f.code == "NO_E2EE"));
            }
            other => panic!("expected DockingRejected, got {other:?}"),
        }
    });

    // Client may succeed or get Closed depending on timing, either way server rejected it.
    let _ = PeerSession::connect(addr, client_cfg, plain_hash, registry).await;
    server_task.await.unwrap();
}

#[tokio::test]
async fn docking_safety_rejects_revoked_device_codered() {
    let (registry, plain_hash, _http_hash) = setup_registry();

    let server_master = MasterIdentity::generate();
    let server_device = DeviceIdentity::generate(&server_master, DeviceRole::Primary, 1);

    let client_master = MasterIdentity::generate();
    let client_device = DeviceIdentity::generate(&client_master, DeviceRole::Standard, 1);
    let revocation = client_master.issue_code_red(client_device.device_id(), 2, "compromised");

    let mut server_revocations = RevocationList::default();
    server_revocations
        .apply_revocation(revocation, &client_master.verifying_key_bytes())
        .unwrap();

    let server_cfg = SessionConfig::new(
        server_device,
        PolicyConfig::from_policy(SecurityPolicy::Stealth),
        StorageMode::RamOnly,
        false,
        Arc::new(RwLock::new(server_revocations)),
    );

    let client_cfg = SessionConfig::new(
        client_device,
        PolicyConfig::from_policy(SecurityPolicy::Stealth),
        StorageMode::RamOnly,
        false,
        Arc::new(RwLock::new(RevocationList::default())),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let reg_srv = registry.clone();
    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let err = PeerSession::accept(stream, server_cfg, plain_hash, reg_srv)
            .await
            .err()
            .expect("server must reject revoked device");
        match err {
            NetError::DockingRejected(report) => {
                assert_eq!(report.verdict, DockingVerdict::Reject);
                assert!(report.findings.iter().any(|f| f.code == "DEVICE_REVOKED"));
            }
            other => panic!("expected DockingRejected, got {other:?}"),
        }
    });

    let _ = PeerSession::connect(addr, client_cfg, plain_hash, registry).await;
    server_task.await.unwrap();
}
