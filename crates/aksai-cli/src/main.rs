use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aksai_core::{
    CipherSuite, DeviceCertificate, DeviceIdentity, DeviceRole, DockingReport, DockingVerdict,
    MasterIdentity, PolicyConfig, RevocationList, RiskSeverity, SecurityPolicy, StorageMode,
    WireMessage,
};
use aksai_net::{NetError, PeerSession, SessionConfig, TransportRegistry};
use aksai_wasm::{DecodeResult, WasmTransport};
use clap::{Parser, Subcommand, ValueEnum};
use rand::RngCore;
use serde::Serialize;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::RwLock;

const FILE_CHUNK_SIZE: usize = 32 * 1024;
const DEFAULT_PLAIN_WASM: &str = "target/wasm32-unknown-unknown/release/plain_frame.wasm";
const DEFAULT_MIMIC_WASM: &str = "target/wasm32-unknown-unknown/release/http_mimic.wasm";

#[derive(Parser)]
#[command(
    name = "aksai",
    version,
    about = "Aksai — ephemeral E2EE P2P mesh & hot-swappable WASM transport CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum PolicyArg {
    Stealth,
    Field,
    Pipe,
}

impl From<PolicyArg> for SecurityPolicy {
    fn from(value: PolicyArg) -> Self {
        match value {
            PolicyArg::Stealth => SecurityPolicy::Stealth,
            PolicyArg::Field => SecurityPolicy::Field,
            PolicyArg::Pipe => SecurityPolicy::Pipe,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a MasterIdentity and Primary DeviceIdentity (epoch 1)
    Keygen {
        /// Optional output directory to write master.key and device.json
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Inspect a WASM transport module and run a self-test encode/decode roundtrip
    InspectWasm {
        /// Path to the .wasm transport module
        path: PathBuf,
    },
    /// Listen for an incoming peer connection and start an interactive session
    Listen {
        /// Address to bind to (e.g. 127.0.0.1:9000)
        #[arg(long)]
        bind: String,
        /// Security policy for docking evaluation
        #[arg(long, value_enum, default_value_t = PolicyArg::Stealth)]
        policy: PolicyArg,
        /// Path to the initial WASM transport module
        #[arg(long)]
        transport: PathBuf,
        /// Additional WASM transport modules to pre-register for live hot-swap
        #[arg(long = "extra-transport")]
        extra_transports: Vec<PathBuf>,
    },
    /// Connect to a listening peer and start an interactive session
    Connect {
        /// Remote peer address (e.g. 127.0.0.1:9000)
        #[arg(long)]
        addr: String,
        /// Security policy for docking evaluation
        #[arg(long, value_enum, default_value_t = PolicyArg::Stealth)]
        policy: PolicyArg,
        /// Path to the initial WASM transport module
        #[arg(long)]
        transport: PathBuf,
        /// Additional WASM transport modules to pre-register for live hot-swap
        #[arg(long = "extra-transport")]
        extra_transports: Vec<PathBuf>,
    },
    /// Run a zero-config self-contained live demo
    Demo {
        /// Optional override path for plain_frame.wasm
        #[arg(long)]
        plain: Option<PathBuf>,
        /// Optional override path for http_mimic.wasm
        #[arg(long)]
        mimic: Option<PathBuf>,
    },
}

#[derive(Serialize)]
struct DeviceIdentityFile {
    node_id: String,
    device_id: String,
    signing_key_hex: String,
    cert: DeviceCertificate,
}

#[derive(Serialize)]
struct KeygenSummary {
    node_id: String,
    device_id: String,
    role: DeviceRole,
    epoch: u64,
}

struct FileAssembly {
    name: String,
    total_size: u64,
    blake3_total: [u8; 32],
    buffer: Vec<u8>,
    received_bytes: u64,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(cli).await {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Keygen { out } => cmd_keygen(out),
        Commands::InspectWasm { path } => cmd_inspect_wasm(&path),
        Commands::Listen {
            bind,
            policy,
            transport,
            extra_transports,
        } => cmd_listen(&bind, policy.into(), &transport, &extra_transports).await,
        Commands::Connect {
            addr,
            policy,
            transport,
            extra_transports,
        } => cmd_connect(&addr, policy.into(), &transport, &extra_transports).await,
        Commands::Demo { plain, mimic } => cmd_demo(plain, mimic).await,
    }
}

fn cmd_keygen(out: Option<PathBuf>) -> Result<(), String> {
    let master = MasterIdentity::generate();
    let device = DeviceIdentity::generate(&master, DeviceRole::Primary, 1);

    let node_id = master.node_id_hex();
    let device_id = device.device_id_hex();

    println!("node_id:   {node_id}");
    println!("device_id: {device_id}");

    if let Some(dir) = out {
        std::fs::create_dir_all(&dir)
            .map_err(|e| format!("failed to create {}: {e}", dir.display()))?;

        let master_path = dir.join("master.key");
        let master_hex = hex::encode(master.to_bytes());
        std::fs::write(&master_path, master_hex)
            .map_err(|e| format!("failed to write {}: {e}", master_path.display()))?;

        let device_file = DeviceIdentityFile {
            node_id: node_id.clone(),
            device_id: device_id.clone(),
            signing_key_hex: hex::encode(device.signing_key.to_bytes()),
            cert: device.cert.clone(),
        };
        let device_json = serde_json::to_string_pretty(&device_file)
            .map_err(|e| format!("failed to serialize device.json: {e}"))?;
        let device_path = dir.join("device.json");
        std::fs::write(&device_path, device_json)
            .map_err(|e| format!("failed to write {}: {e}", device_path.display()))?;

        println!("wrote {}", master_path.display());
        println!("wrote {}", device_path.display());
    } else {
        let summary = KeygenSummary {
            node_id,
            device_id,
            role: device.cert.role,
            epoch: device.cert.epoch,
        };
        let json = serde_json::to_string_pretty(&summary)
            .map_err(|e| format!("failed to serialize summary: {e}"))?;
        println!("{json}");
    }

    Ok(())
}

fn cmd_inspect_wasm(path: &Path) -> Result<(), String> {
    let bytes = std::fs::read(path)
        .map_err(|e| format!("failed to read WASM file {}: {e}", path.display()))?;
    let name = transport_name_from_path(path);

    let mut transport = WasmTransport::from_bytes(&name, &bytes)
        .map_err(|e| format!("failed to load WASM transport {}: {e}", path.display()))?;

    let hash_hex = hex::encode(transport.blake3_hash());
    println!("name:   {}", transport.name());
    println!("size:   {} bytes", bytes.len());
    println!("blake3: {hash_hex}");

    let sample = b"aksai_transport_v1 self-test payload";
    let encoded = transport
        .encode(sample)
        .map_err(|e| format!("encode self-test failed: {e}"))?;

    match transport
        .decode_one(&encoded)
        .map_err(|e| format!("decode_one self-test failed: {e}"))?
    {
        DecodeResult::Frame { payload, consumed } => {
            if payload != sample {
                return Err(format!(
                    "roundtrip payload mismatch: expected {} bytes, got {} bytes",
                    sample.len(),
                    payload.len()
                ));
            }
            if consumed != encoded.len() {
                return Err(format!(
                    "roundtrip consumed mismatch: encoded {} bytes, consumed {} bytes",
                    encoded.len(),
                    consumed
                ));
            }
            println!(
                "self-test: OK (aksai_transport_v1 roundtrip: {} -> {} -> {} bytes)",
                sample.len(),
                encoded.len(),
                payload.len()
            );
        }
        DecodeResult::NeedMore => {
            return Err("decode_one returned NeedMore on complete encoded frame".into());
        }
    }

    Ok(())
}

async fn cmd_listen(
    bind: &str,
    policy: SecurityPolicy,
    transport_path: &Path,
    extra_transports: &[PathBuf],
) -> Result<(), String> {
    let (registry, initial_hash) = build_registry(transport_path, extra_transports)?;
    let config = build_ephemeral_session_config(policy, CipherSuite::X25519ChaCha20Poly1305);

    let listener = TcpListener::bind(bind)
        .await
        .map_err(|e| format!("failed to bind {bind}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("failed to query local address: {e}"))?;

    println!("listening on {local_addr} (policy: {policy:?})");
    let (stream, peer_addr) = listener
        .accept()
        .await
        .map_err(|e| format!("accept failed: {e}"))?;
    println!("incoming connection from {peer_addr}");

    let session = PeerSession::accept(stream, config, initial_hash, registry.clone())
        .await
        .map_err(|e| format!("handshake/docking failed: {e}"))?;

    print_docking_report(session.docking_report(), session.remote_passport().e2ee_suite);
    run_interactive_loop(session, registry, policy).await
}

async fn cmd_connect(
    addr: &str,
    policy: SecurityPolicy,
    transport_path: &Path,
    extra_transports: &[PathBuf],
) -> Result<(), String> {
    let (registry, initial_hash) = build_registry(transport_path, extra_transports)?;
    let config = build_ephemeral_session_config(policy, CipherSuite::X25519ChaCha20Poly1305);

    println!("connecting to {addr} (policy: {policy:?})...");
    let session = PeerSession::connect(addr, config, initial_hash, registry.clone())
        .await
        .map_err(|e| format!("connect/docking failed: {e}"))?;

    print_docking_report(session.docking_report(), session.remote_passport().e2ee_suite);
    run_interactive_loop(session, registry, policy).await
}

async fn run_interactive_loop(
    mut session: PeerSession,
    registry: Arc<RwLock<TransportRegistry>>,
    policy: SecurityPolicy,
) -> Result<(), String> {
    println!(
        "session ready. active transport: {} ({})",
        session.active_transport_name(),
        short_hex(&session.active_transport_hash())
    );
    println!("commands: /switch <wasm_path> | /send <file_path> | /status | /quit");

    let mut stdin_lines = BufReader::new(tokio::io::stdin()).lines();
    let mut next_msg_id: u64 = 1;
    let mut transfers: HashMap<[u8; 16], FileAssembly> = HashMap::new();

    loop {
        tokio::select! {
            line_res = stdin_lines.next_line() => {
                let maybe_line = line_res.map_err(|e| format!("stdin read error: {e}"))?;
                let Some(line) = maybe_line else {
                    println!("[system] stdin closed, exiting.");
                    break;
                };
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }

                if trimmed == "/quit" {
                    println!("[system] closing session.");
                    break;
                } else if trimmed == "/status" {
                    print_session_status(&session, policy);
                } else if let Some(path_str) = trimmed.strip_prefix("/switch ") {
                    let wasm_path = PathBuf::from(path_str.trim());
                    let hash = register_wasm_if_needed(&registry, &wasm_path).await?;
                    session
                        .switch_transport(hash)
                        .await
                        .map_err(|e| format!("switch_transport failed: {e}"))?;
                    println!(
                        "[system] switched transport -> {} ({})",
                        session.active_transport_name(),
                        short_hex(&session.active_transport_hash())
                    );
                } else if let Some(path_str) = trimmed.strip_prefix("/send ") {
                    let file_path = PathBuf::from(path_str.trim());
                    send_file_chunks(&mut session, &file_path).await?;
                } else {
                    let msg = WireMessage::Text {
                        id: next_msg_id,
                        body: line,
                    };
                    next_msg_id += 1;
                    session
                        .send_message(&msg)
                        .await
                        .map_err(|e| format!("send_message failed: {e}"))?;
                }
            }
            recv_res = session.recv_message() => {
                match recv_res {
                    Ok(msg) => {
                        handle_inbound_message(msg, &mut transfers)?;
                    }
                    Err(NetError::Closed) => {
                        println!("[system] peer closed connection.");
                        break;
                    }
                    Err(e) => {
                        return Err(format!("recv_message failed: {e}"));
                    }
                }
            }
        }
    }

    Ok(())
}

fn handle_inbound_message(
    msg: WireMessage,
    transfers: &mut HashMap<[u8; 16], FileAssembly>,
) -> Result<(), String> {
    match msg {
        WireMessage::Text { id: _, body } => {
            println!("[peer] {body}");
        }
        WireMessage::FileChunk {
            transfer_id,
            name,
            total_size,
            offset,
            data,
            blake3_total,
        } => {
            let entry = transfers.entry(transfer_id).or_insert_with(|| FileAssembly {
                name: name.clone(),
                total_size,
                blake3_total,
                buffer: vec![0u8; total_size as usize],
                received_bytes: 0,
            });

            let start = offset as usize;
            let end = start + data.len();
            if end > entry.buffer.len() {
                return Err(format!(
                    "received out-of-bounds FileChunk for {}: {}..{} > {}",
                    entry.name,
                    start,
                    end,
                    entry.buffer.len()
                ));
            }
            entry.buffer[start..end].copy_from_slice(&data);
            entry.received_bytes += data.len() as u64;

            if entry.received_bytes >= entry.total_size {
                let completed = transfers.remove(&transfer_id).expect("entry exists");
                let actual_hash = *blake3::hash(&completed.buffer).as_bytes();
                if actual_hash != completed.blake3_total {
                    println!(
                        "[file] {} failed BLAKE3 verification (expected {}, got {})",
                        completed.name,
                        short_hex(&completed.blake3_total),
                        short_hex(&actual_hash)
                    );
                } else {
                    let safe_name = Path::new(&completed.name)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("file.bin");
                    let out_name = format!("received_{safe_name}");
                    std::fs::write(&out_name, &completed.buffer)
                        .map_err(|e| format!("failed to write {out_name}: {e}"))?;
                    println!(
                        "[file] received {} ({} bytes, blake3={}...) -> saved as {}",
                        completed.name,
                        completed.total_size,
                        short_hex(&actual_hash),
                        out_name
                    );
                }
            }
        }
        WireMessage::SwitchTransport { name, wasm_blake3 } => {
            println!(
                "[system] peer switched transport -> {name} ({})",
                short_hex(&wasm_blake3)
            );
        }
        WireMessage::CodeRed(rev) => {
            println!(
                "[CODE RED] device revoked: {} (min_valid_epoch={}, reason={})",
                short_hex(&rev.target_device_id),
                rev.min_valid_epoch,
                rev.reason
            );
        }
        WireMessage::Ping(n) => {
            println!("[system] ping({n})");
        }
        WireMessage::Pong(n) => {
            println!("[system] pong({n})");
        }
        _ => {}
    }
    Ok(())
}

async fn send_file_chunks(session: &mut PeerSession, path: &Path) -> Result<(), String> {
    let data = std::fs::read(path)
        .map_err(|e| format!("failed to read file {}: {e}", path.display()))?;
    let total_size = data.len() as u64;
    let blake3_total = *blake3::hash(&data).as_bytes();
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file.bin")
        .to_string();

    let mut transfer_id = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut transfer_id);

    if data.is_empty() {
        session
            .send_message(&WireMessage::FileChunk {
                transfer_id,
                name: name.clone(),
                total_size: 0,
                offset: 0,
                data: Vec::new(),
                blake3_total,
            })
            .await
            .map_err(|e| format!("failed to send empty file chunk: {e}"))?;
    } else {
        let mut offset: u64 = 0;
        for chunk in data.chunks(FILE_CHUNK_SIZE) {
            session
                .send_message(&WireMessage::FileChunk {
                    transfer_id,
                    name: name.clone(),
                    total_size,
                    offset,
                    data: chunk.to_vec(),
                    blake3_total,
                })
                .await
                .map_err(|e| format!("failed to send file chunk: {e}"))?;
            offset += chunk.len() as u64;
        }
    }

    println!(
        "[file] sent {name} ({total_size} bytes, blake3={})",
        short_hex(&blake3_total)
    );
    Ok(())
}

async fn cmd_demo(plain_override: Option<PathBuf>, mimic_override: Option<PathBuf>) -> Result<(), String> {
    let plain_path = plain_override.unwrap_or_else(|| PathBuf::from(DEFAULT_PLAIN_WASM));
    let mimic_path = mimic_override.unwrap_or_else(|| PathBuf::from(DEFAULT_MIMIC_WASM));

    if !plain_path.exists() || !mimic_path.exists() {
        return Err(format!(
            "missing WASM transport artifacts ({} or {}).\nBuild them first with:\n  cargo build -p plain-frame -p http-mimic --target wasm32-unknown-unknown --release",
            plain_path.display(),
            mimic_path.display()
        ));
    }

    println!("=== Aksai Live Demo ===");
    println!("1. Loading WASM transports into TransportRegistry...");
    let mut reg = TransportRegistry::new();
    let plain_hash = reg
        .register_file("plain-frame", &plain_path)
        .map_err(|e| format!("failed to register {}: {e}", plain_path.display()))?;
    let mimic_hash = reg
        .register_file("http-mimic", &mimic_path)
        .map_err(|e| format!("failed to register {}: {e}", mimic_path.display()))?;
    let registry = Arc::new(RwLock::new(reg));
    println!(
        "   - plain-frame: {}\n   - http-mimic:  {}",
        short_hex(&plain_hash),
        short_hex(&mimic_hash)
    );

    let shared_revocations = Arc::new(RwLock::new(RevocationList::new()));

    let server_master = MasterIdentity::generate();
    let server_device = DeviceIdentity::generate(&server_master, DeviceRole::Primary, 1);
    let server_cfg = SessionConfig::new(
        server_device,
        PolicyConfig::from_policy(SecurityPolicy::Stealth),
        StorageMode::RamOnly,
        false,
        shared_revocations.clone(),
    );

    let client_master = MasterIdentity::generate();
    let client_device = DeviceIdentity::generate(&client_master, DeviceRole::Primary, 1);
    let client_device_id = client_device.device_id();
    let client_cfg = SessionConfig::new(
        client_device,
        PolicyConfig::from_policy(SecurityPolicy::Stealth),
        StorageMode::RamOnly,
        false,
        shared_revocations.clone(),
    );

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("demo bind failed: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("demo local_addr failed: {e}"))?;

    let reg_srv = registry.clone();
    let server_cfg_clone = server_cfg.clone();
    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.map_err(|e| e.to_string())?;
        let mut session = PeerSession::accept(stream, server_cfg_clone, plain_hash, reg_srv)
            .await
            .map_err(|e| e.to_string())?;

        // Receive msg #1 over plain-frame
        let msg1 = session.recv_message().await.map_err(|e| e.to_string())?;
        if let WireMessage::Text { body, .. } = msg1 {
            println!("   [server] received over {}: \"{body}\"", session.active_transport_name());
        }

        // Receive SwitchTransport (auto-handled + acked by recv_message)
        let switch_notice = session.recv_message().await.map_err(|e| e.to_string())?;
        if let WireMessage::SwitchTransport { name, wasm_blake3 } = switch_notice {
            println!(
                "   [server] hot-swapped transport -> {name} ({})",
                short_hex(&wasm_blake3)
            );
        }

        // Receive msg #2 over http-mimic
        let msg2 = session.recv_message().await.map_err(|e| e.to_string())?;
        if let WireMessage::Text { body, .. } = msg2 {
            println!("   [server] received over {}: \"{body}\"", session.active_transport_name());
        }

        Ok::<(), String>(())
    });

    println!("\n2. Connecting client -> server ({addr}) using plain-frame (Stealth policy)...");
    let mut client = PeerSession::connect(addr, client_cfg.clone(), plain_hash, registry.clone())
        .await
        .map_err(|e| format!("demo connect failed: {e}"))?;
    print_docking_report(client.docking_report(), client.remote_passport().e2ee_suite);

    println!("\n3. Sending encrypted message #1 over plain-frame...");
    client
        .send_message(&WireMessage::Text {
            id: 1,
            body: "hello over plain-frame".into(),
        })
        .await
        .map_err(|e| format!("demo send #1 failed: {e}"))?;

    println!("\n4. Live hot-swapping transport to http-mimic without reconnecting...");
    client
        .switch_transport(mimic_hash)
        .await
        .map_err(|e| format!("demo hot-swap failed: {e}"))?;
    println!(
        "   [client] active transport is now {} ({})",
        client.active_transport_name(),
        short_hex(&client.active_transport_hash())
    );

    println!("\n5. Sending encrypted message #2 over http-mimic...");
    client
        .send_message(&WireMessage::Text {
            id: 2,
            body: "hello disguised as HTTP!".into(),
        })
        .await
        .map_err(|e| format!("demo send #2 failed: {e}"))?;

    server_task
        .await
        .map_err(|e| format!("server task join error: {e}"))??;

    // 6. Docking Safety: Plaintext client rejected in Stealth mode
    println!("\n6. Demonstrating Docking Safety: Plaintext client vs Stealth server...");
    let listener2 = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("demo bind2 failed: {e}"))?;
    let addr2 = listener2
        .local_addr()
        .map_err(|e| format!("demo local_addr2 failed: {e}"))?;

    let reg_srv2 = registry.clone();
    let server_cfg2 = server_cfg.clone();
    let srv2 = tokio::spawn(async move {
        let (stream, _) = listener2.accept().await?;
        PeerSession::accept(stream, server_cfg2, plain_hash, reg_srv2).await
    });

    let mut pt_cfg = client_cfg.clone();
    pt_cfg.cipher_suite = CipherSuite::Plaintext;
    let cli2 = PeerSession::connect(addr2, pt_cfg, plain_hash, registry.clone()).await;
    let srv2_res = srv2.await.map_err(|e| e.to_string())?;

    match (srv2_res, cli2) {
        (Err(NetError::DockingRejected(report)), _) => {
            println!(
                "   [server] rejected Plaintext peer as expected (verdict={:?}, findings={})",
                report.verdict,
                report
                    .findings
                    .iter()
                    .map(|f| f.code.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        _ => {
            return Err("expected Stealth server to reject Plaintext peer".into());
        }
    }

    // 7. CodeRed revocation
    println!("\n7. Demonstrating CodeRed: revoking compromised client device...");
    let rev = client_master.issue_code_red(client_device_id, 2, "demo compromised device");
    {
        let mut rev_guard = shared_revocations.write().await;
        rev_guard
            .apply_revocation(rev, &client_master.verifying_key_bytes())
            .map_err(|e| format!("apply_revocation failed: {e}"))?;
    }

    let listener3 = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("demo bind3 failed: {e}"))?;
    let addr3 = listener3
        .local_addr()
        .map_err(|e| format!("demo local_addr3 failed: {e}"))?;

    let reg_srv3 = registry.clone();
    let srv3 = tokio::spawn(async move {
        let (stream, _) = listener3.accept().await?;
        PeerSession::accept(stream, server_cfg, plain_hash, reg_srv3).await
    });

    let _cli3 = PeerSession::connect(addr3, client_cfg, plain_hash, registry).await;
    let srv3_res = srv3.await.map_err(|e| e.to_string())?;

    match srv3_res {
        Err(NetError::DockingRejected(report)) => {
            println!(
                "   [server] rejected revoked device {} (verdict={:?}, findings={})",
                short_hex(&client_device_id),
                report.verdict,
                report
                    .findings
                    .iter()
                    .map(|f| f.code.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        _ => {
            return Err("expected server to reject CodeRed-revoked device".into());
        }
    }

    println!("\n=== Demo completed successfully ===");
    Ok(())
}

fn build_registry(
    initial_path: &Path,
    extra_paths: &[PathBuf],
) -> Result<(Arc<RwLock<TransportRegistry>>, [u8; 32]), String> {
    let mut registry = TransportRegistry::new();
    let initial_name = transport_name_from_path(initial_path);
    let initial_hash = registry
        .register_file(&initial_name, initial_path)
        .map_err(|e| format!("failed to load transport {}: {e}", initial_path.display()))?;

    if extra_paths.is_empty() {
        for default_path in [Path::new(DEFAULT_PLAIN_WASM), Path::new(DEFAULT_MIMIC_WASM)] {
            if default_path.exists() {
                let name = transport_name_from_path(default_path);
                let _ = registry.register_file(&name, default_path);
            }
        }
    } else {
        for extra in extra_paths {
            let name = transport_name_from_path(extra);
            registry
                .register_file(&name, extra)
                .map_err(|e| format!("failed to load extra transport {}: {e}", extra.display()))?;
        }
    }

    Ok((Arc::new(RwLock::new(registry)), initial_hash))
}

async fn register_wasm_if_needed(
    registry: &Arc<RwLock<TransportRegistry>>,
    path: &Path,
) -> Result<[u8; 32], String> {
    let bytes = std::fs::read(path)
        .map_err(|e| format!("failed to read WASM file {}: {e}", path.display()))?;
    let hash = *blake3::hash(&bytes).as_bytes();
    let name = transport_name_from_path(path);

    let already_present = {
        let guard = registry.read().await;
        guard.instantiate(&hash).is_ok()
    };

    if !already_present {
        let mut guard = registry.write().await;
        guard
            .register_bytes(&name, bytes)
            .map_err(|e| format!("failed to register WASM transport {}: {e}", path.display()))?;
    }

    Ok(hash)
}

fn build_ephemeral_session_config(policy: SecurityPolicy, cipher_suite: CipherSuite) -> SessionConfig {
    let master = MasterIdentity::generate();
    let device = DeviceIdentity::generate(&master, DeviceRole::Primary, 1);
    let mut config = SessionConfig::new(
        device,
        PolicyConfig::from_policy(policy),
        StorageMode::RamOnly,
        false,
        Arc::new(RwLock::new(RevocationList::new())),
    );
    config.cipher_suite = cipher_suite;
    config
}

fn print_docking_report(report: &DockingReport, suite: CipherSuite) {
    println!("--- Docking Report ---");
    println!("  verdict:          {:?}", report.verdict);
    println!("  remote_node_id:   {}", hex::encode(report.remote_node_id));
    println!("  remote_device_id: {}", hex::encode(report.remote_device_id));
    println!("  cipher_suite:     {suite:?}");
    if report.findings.is_empty() {
        println!("  findings:         none");
    } else {
        println!("  findings:");
        for f in &report.findings {
            let sev = match f.severity {
                RiskSeverity::Info => "INFO",
                RiskSeverity::Warning => "WARN",
                RiskSeverity::Critical => "CRIT",
            };
            println!("    [{sev}] {}: {}", f.code, f.message);
        }
    }
    if report.verdict == DockingVerdict::Warn {
        println!("  notice: connection allowed with warnings");
    }
}

fn print_session_status(session: &PeerSession, policy: SecurityPolicy) {
    let report = session.docking_report();
    let passport = session.remote_passport();
    println!("--- Session Status ---");
    println!(
        "  transport:      {} ({})",
        session.active_transport_name(),
        hex::encode(session.active_transport_hash())
    );
    println!("  policy:         {policy:?}");
    println!("  cipher_suite:   {:?}", passport.e2ee_suite);
    println!("  remote_node_id: {}", hex::encode(report.remote_node_id));
}

fn transport_name_from_path(path: &Path) -> String {
    path.file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("transport")
        .replace('_', "-")
}

fn short_hex(bytes: &[u8]) -> String {
    let full = hex::encode(bytes);
    full.chars().take(12).collect()
}
