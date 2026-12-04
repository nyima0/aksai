use aksai_wasm::{DecodeResult, WasmError, WasmTransport};
use std::path::PathBuf;

fn wasm_path(file_name: &str) -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .join("..")
        .join("..")
        .join("target")
        .join("wasm32-unknown-unknown")
        .join("release")
        .join(file_name)
}

fn load_transport(name: &str, file_name: &str) -> WasmTransport {
    let path = wasm_path(file_name);
    let bytes = std::fs::read(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    WasmTransport::from_bytes(name, &bytes).expect("failed to load wasm transport")
}

#[test]
fn roundtrip_plain_frame() {
    let mut t = load_transport("plain-frame", "plain_frame.wasm");
    assert_eq!(t.name(), "plain-frame");
    assert_ne!(t.blake3_hash(), [0u8; 32]);

    for payload in [
        vec![],
        b"hello aksai".to_vec(),
        vec![0xAB; 64 * 1024],
    ] {
        let encoded = t.encode(&payload).expect("encode failed");
        let decoded = t.decode_one(&encoded).expect("decode failed");
        assert_eq!(
            decoded,
            DecodeResult::Frame {
                payload: payload.clone(),
                consumed: encoded.len(),
            }
        );
    }
}

#[test]
fn roundtrip_http_mimic() {
    let mut t = load_transport("http-mimic", "http_mimic.wasm");
    assert_eq!(t.name(), "http-mimic");

    for payload in [
        vec![],
        b"POST body payload".to_vec(),
        (0..65536).map(|i| (i % 251) as u8).collect::<Vec<u8>>(),
    ] {
        let encoded = t.encode(&payload).expect("encode failed");
        let text_prefix = std::str::from_utf8(&encoded[..encoded.len().min(64)]).unwrap();
        assert!(text_prefix.starts_with("POST /api/v1/telemetry HTTP/1.1\r\n"));

        let decoded = t.decode_one(&encoded).expect("decode failed");
        assert_eq!(
            decoded,
            DecodeResult::Frame {
                payload: payload.clone(),
                consumed: encoded.len(),
            }
        );
    }
}

#[test]
fn streaming_one_byte_at_a_time_plain_frame() {
    let mut t = load_transport("plain-frame", "plain_frame.wasm");
    let frames_in = vec![
        b"first".to_vec(),
        vec![],
        b"second frame with more bytes".to_vec(),
        vec![42u8; 4096],
    ];

    let mut wire = Vec::new();
    for f in &frames_in {
        wire.extend_from_slice(&t.encode(f).unwrap());
    }

    let mut rx_buf = Vec::new();
    let mut frames_out = Vec::new();
    for &b in &wire {
        rx_buf.push(b);
        let mut decoded = t.decode_all(&mut rx_buf).unwrap();
        frames_out.append(&mut decoded);
    }

    assert!(rx_buf.is_empty());
    assert_eq!(frames_out, frames_in);
}

#[test]
fn streaming_chunked_http_mimic() {
    let mut t = load_transport("http-mimic", "http_mimic.wasm");
    let frames_in = vec![
        b"alpha".to_vec(),
        vec![],
        b"bravo charlie delta".to_vec(),
        vec![0x55; 10000],
    ];

    let mut wire = Vec::new();
    for f in &frames_in {
        wire.extend_from_slice(&t.encode(f).unwrap());
    }

    let mut rx_buf = Vec::new();
    let mut frames_out = Vec::new();
    for chunk in wire.chunks(7) {
        rx_buf.extend_from_slice(chunk);
        let mut decoded = t.decode_all(&mut rx_buf).unwrap();
        frames_out.append(&mut decoded);
    }

    assert!(rx_buf.is_empty());
    assert_eq!(frames_out, frames_in);
}

#[test]
fn multiple_concatenated_frames() {
    for (name, file) in [
        ("plain-frame", "plain_frame.wasm"),
        ("http-mimic", "http_mimic.wasm"),
    ] {
        let mut t = load_transport(name, file);
        let inputs = vec![
            b"one".to_vec(),
            b"two".to_vec(),
            b"three".to_vec(),
            vec![9u8; 512],
        ];
        let mut buf = Vec::new();
        for f in &inputs {
            buf.extend_from_slice(&t.encode(f).unwrap());
        }
        let decoded = t.decode_all(&mut buf).unwrap();
        assert_eq!(decoded, inputs);
        assert!(buf.is_empty());
    }
}

#[test]
fn malformed_input_returns_error() {
    let mut plain = load_transport("plain-frame", "plain_frame.wasm");
    // Length > 16 MiB
    let bad_len = (17 * 1024 * 1024u32).to_le_bytes();
    let err = plain.decode_one(&bad_len).unwrap_err();
    assert!(matches!(err, WasmError::PluginError(-1)));

    let mut http = load_transport("http-mimic", "http_mimic.wasm");
    // Missing Content-Length header
    let bad_http = b"POST / HTTP/1.1\r\nHost: x\r\n\r\nhello";
    let err = http.decode_one(bad_http).unwrap_err();
    assert!(matches!(err, WasmError::PluginError(-2)));

    // Header >= 4096 bytes without \r\n\r\n
    let too_long_hdr = vec![b'A'; 4096];
    let err = http.decode_one(&too_long_hdr).unwrap_err();
    assert!(matches!(err, WasmError::PluginError(-1)));
}

#[test]
fn invalid_wasm_and_fuel_exhaustion() {
    // Minimal valid wasm module missing required exports:
    // (module) -> 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00
    let empty_wasm = b"\x00asm\x01\x00\x00\x00";
    let err = WasmTransport::from_bytes("empty", empty_wasm).err().unwrap();
    assert!(matches!(err, WasmError::MissingExport(_)));

    // Fuel exhaustion test with tiny fuel limit
    let mut t = load_transport("http-mimic", "http_mimic.wasm");
    t.set_fuel_limit(5);
    let err = t.encode(b"hello").unwrap_err();
    assert!(matches!(err, WasmError::Compile(_)));
}
