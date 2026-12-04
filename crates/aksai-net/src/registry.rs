use std::collections::HashMap;
use std::path::Path;

use aksai_wasm::WasmTransport;

use crate::error::NetError;

#[derive(Default)]
pub struct TransportRegistry {
    by_hash: HashMap<[u8; 32], (String, Vec<u8>)>,
    by_name: HashMap<String, [u8; 32]>,
}

impl TransportRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_bytes(&mut self, name: &str, bytes: Vec<u8>) -> Result<[u8; 32], NetError> {
        let hash = *blake3::hash(&bytes).as_bytes();
        // Validate the WASM module compiles and exposes the expected ABI before storing.
        let _ = WasmTransport::from_bytes(name, &bytes)?;
        self.by_hash.insert(hash, (name.to_string(), bytes));
        self.by_name.insert(name.to_string(), hash);
        Ok(hash)
    }

    pub fn register_file(
        &mut self,
        name: &str,
        path: impl AsRef<Path>,
    ) -> Result<[u8; 32], NetError> {
        let bytes = std::fs::read(path)?;
        self.register_bytes(name, bytes)
    }

    pub fn instantiate(&self, hash: &[u8; 32]) -> Result<WasmTransport, NetError> {
        let (name, bytes) = self
            .by_hash
            .get(hash)
            .ok_or_else(|| NetError::UnknownTransportHash(hex::encode(hash)))?;
        Ok(WasmTransport::from_bytes(name.clone(), bytes)?)
    }

    pub fn get_by_name(&self, name: &str) -> Option<[u8; 32]> {
        self.by_name.get(name).copied()
    }

    pub fn list(&self) -> Vec<(String, [u8; 32])> {
        self.by_name
            .iter()
            .map(|(name, hash)| (name.clone(), *hash))
            .collect()
    }
}
