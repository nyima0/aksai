use blake3::Hash;
use thiserror::Error;
use wasmi::{
    Config, Engine, Instance, Memory, Module, Store, StoreLimits, StoreLimitsBuilder, TypedFunc,
};

const DEFAULT_FUEL_LIMIT: u64 = 5_000_000;
const MAX_MEMORY_BYTES: usize = 16 * 1024 * 1024; // 16 MiB
const MAX_DECODE_FRAMES: usize = 1024;

#[derive(Debug, Error)]
pub enum WasmError {
    #[error("failed to compile wasm module: {0}")]
    Compile(#[from] wasmi::Error),

    #[error("missing or invalid export `{0}`")]
    MissingExport(&'static str),

    #[error("guest allocation failed for {0} bytes")]
    AllocationFailed(usize),

    #[error("guest memory out of bounds")]
    MemoryOutOfBounds,

    #[error("plugin returned error code {0}")]
    PluginError(i32),

    #[error("unexpected return code {0} from aksai_decode")]
    InvalidDecodeReturn(i32),

    #[error("decoded frame length or consumed count invalid")]
    InvalidOutput,

    #[error("payload exceeds maximum size")]
    PayloadTooLarge,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeResult {
    Frame { payload: Vec<u8>, consumed: usize },
    NeedMore,
}

pub struct WasmTransport {
    name: String,
    blake3_hash: [u8; 32],
    store: Store<StoreLimits>,
    memory: Memory,
    alloc_fn: TypedFunc<i32, i32>,
    dealloc_fn: TypedFunc<(i32, i32), ()>,
    encode_fn: TypedFunc<(i32, i32, i32, i32), i32>,
    decode_fn: TypedFunc<(i32, i32, i32, i32, i32), i32>,
    fuel_limit: u64,
}

impl WasmTransport {
    pub fn from_bytes(name: impl Into<String>, wasm_bytes: &[u8]) -> Result<Self, WasmError> {
        let hash: Hash = blake3::hash(wasm_bytes);
        let blake3_hash = *hash.as_bytes();

        let mut config = Config::default();
        config.consume_fuel(true);
        let engine = Engine::new(&config);
        let module = Module::new(&engine, wasm_bytes)?;

        let limits = StoreLimitsBuilder::new()
            .memory_size(MAX_MEMORY_BYTES)
            .build();
        let mut store = Store::new(&engine, limits);
        store.limiter(|limits| limits);
        store.set_fuel(DEFAULT_FUEL_LIMIT)?;

        let instance: Instance = Instance::new(&mut store, &module, &[])?;

        let memory = instance
            .get_memory(&store, "memory")
            .ok_or(WasmError::MissingExport("memory"))?;

        let alloc_fn = instance
            .get_typed_func::<i32, i32>(&store, "aksai_alloc")
            .map_err(|_| WasmError::MissingExport("aksai_alloc"))?;

        let dealloc_fn = instance
            .get_typed_func::<(i32, i32), ()>(&store, "aksai_dealloc")
            .map_err(|_| WasmError::MissingExport("aksai_dealloc"))?;

        let encode_fn = instance
            .get_typed_func::<(i32, i32, i32, i32), i32>(&store, "aksai_encode")
            .map_err(|_| WasmError::MissingExport("aksai_encode"))?;

        let decode_fn = instance
            .get_typed_func::<(i32, i32, i32, i32, i32), i32>(&store, "aksai_decode")
            .map_err(|_| WasmError::MissingExport("aksai_decode"))?;

        Ok(Self {
            name: name.into(),
            blake3_hash,
            store,
            memory,
            alloc_fn,
            dealloc_fn,
            encode_fn,
            decode_fn,
            fuel_limit: DEFAULT_FUEL_LIMIT,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn blake3_hash(&self) -> [u8; 32] {
        self.blake3_hash
    }

    pub fn set_fuel_limit(&mut self, fuel: u64) {
        self.fuel_limit = fuel;
    }

    fn reset_fuel(&mut self) -> Result<(), WasmError> {
        self.store.set_fuel(self.fuel_limit)?;
        Ok(())
    }

    fn guest_alloc(&mut self, len: usize) -> Result<i32, WasmError> {
        let len_i32 = i32::try_from(len).map_err(|_| WasmError::PayloadTooLarge)?;
        let ptr = self.alloc_fn.call(&mut self.store, len_i32)?;
        if ptr <= 0 {
            return Err(WasmError::AllocationFailed(len));
        }
        Ok(ptr)
    }

    fn guest_dealloc(&mut self, ptr: i32, len: i32) {
        let _ = self.dealloc_fn.call(&mut self.store, (ptr, len));
    }

    fn read_i32_le(&self, ptr: i32) -> Result<i32, WasmError> {
        if ptr < 0 {
            return Err(WasmError::MemoryOutOfBounds);
        }
        let mut buf = [0u8; 4];
        self.memory
            .read(&self.store, ptr as usize, &mut buf)
            .map_err(|_| WasmError::MemoryOutOfBounds)?;
        Ok(i32::from_le_bytes(buf))
    }

    pub fn encode(&mut self, frame: &[u8]) -> Result<Vec<u8>, WasmError> {
        self.reset_fuel()?;

        let in_len_i32 = i32::try_from(frame.len()).map_err(|_| WasmError::PayloadTooLarge)?;
        let in_ptr = self.guest_alloc(frame.len().max(1))?;
        let scratch_ptr = match self.guest_alloc(8) {
            Ok(p) => p,
            Err(e) => {
                self.guest_dealloc(in_ptr, frame.len().max(1) as i32);
                return Err(e);
            }
        };

        let result = (|| -> Result<Vec<u8>, WasmError> {
            if !frame.is_empty() {
                self.memory
                    .write(&mut self.store, in_ptr as usize, frame)
                    .map_err(|_| WasmError::MemoryOutOfBounds)?;
            }

            let out_ptr_ptr = scratch_ptr;
            let out_len_ptr = scratch_ptr + 4;
            let rc = self.encode_fn.call(
                &mut self.store,
                (in_ptr, in_len_i32, out_ptr_ptr, out_len_ptr),
            )?;

            if rc < 0 {
                return Err(WasmError::PluginError(rc));
            }
            if rc != 0 {
                return Err(WasmError::PluginError(rc));
            }

            let out_ptr = self.read_i32_le(out_ptr_ptr)?;
            let out_len = self.read_i32_le(out_len_ptr)?;
            if out_ptr <= 0 || out_len < 0 {
                return Err(WasmError::InvalidOutput);
            }

            let out_len_usize = out_len as usize;
            let mut out = vec![0u8; out_len_usize];
            if out_len_usize > 0 {
                self.memory
                    .read(&self.store, out_ptr as usize, &mut out)
                    .map_err(|_| {
                        self.guest_dealloc(out_ptr, out_len);
                        WasmError::MemoryOutOfBounds
                    })?;
            }
            self.guest_dealloc(out_ptr, out_len);
            Ok(out)
        })();

        self.guest_dealloc(in_ptr, frame.len().max(1) as i32);
        self.guest_dealloc(scratch_ptr, 8);
        result
    }

    pub fn decode_one(&mut self, stream_buf: &[u8]) -> Result<DecodeResult, WasmError> {
        self.reset_fuel()?;

        let in_len_i32 = i32::try_from(stream_buf.len()).map_err(|_| WasmError::PayloadTooLarge)?;
        let in_ptr = self.guest_alloc(stream_buf.len().max(1))?;
        let scratch_ptr = match self.guest_alloc(12) {
            Ok(p) => p,
            Err(e) => {
                self.guest_dealloc(in_ptr, stream_buf.len().max(1) as i32);
                return Err(e);
            }
        };

        let result = (|| -> Result<DecodeResult, WasmError> {
            if !stream_buf.is_empty() {
                self.memory
                    .write(&mut self.store, in_ptr as usize, stream_buf)
                    .map_err(|_| WasmError::MemoryOutOfBounds)?;
            }

            let out_ptr_ptr = scratch_ptr;
            let out_len_ptr = scratch_ptr + 4;
            let consumed_ptr = scratch_ptr + 8;

            let rc = self.decode_fn.call(
                &mut self.store,
                (in_ptr, in_len_i32, out_ptr_ptr, out_len_ptr, consumed_ptr),
            )?;

            if rc < 0 {
                return Err(WasmError::PluginError(rc));
            }
            if rc == 0 {
                return Ok(DecodeResult::NeedMore);
            }
            if rc != 1 {
                return Err(WasmError::InvalidDecodeReturn(rc));
            }

            let out_ptr = self.read_i32_le(out_ptr_ptr)?;
            let out_len = self.read_i32_le(out_len_ptr)?;
            let consumed = self.read_i32_le(consumed_ptr)?;

            if out_ptr <= 0 || out_len < 0 || consumed <= 0 || (consumed as usize) > stream_buf.len()
            {
                if out_ptr > 0 && out_len >= 0 {
                    self.guest_dealloc(out_ptr, out_len);
                }
                return Err(WasmError::InvalidOutput);
            }

            let out_len_usize = out_len as usize;
            let mut payload = vec![0u8; out_len_usize];
            if out_len_usize > 0 {
                self.memory
                    .read(&self.store, out_ptr as usize, &mut payload)
                    .map_err(|_| {
                        self.guest_dealloc(out_ptr, out_len);
                        WasmError::MemoryOutOfBounds
                    })?;
            }
            self.guest_dealloc(out_ptr, out_len);

            Ok(DecodeResult::Frame {
                payload,
                consumed: consumed as usize,
            })
        })();

        self.guest_dealloc(in_ptr, stream_buf.len().max(1) as i32);
        self.guest_dealloc(scratch_ptr, 12);
        result
    }

    pub fn decode_all(&mut self, rx_buf: &mut Vec<u8>) -> Result<Vec<Vec<u8>>, WasmError> {
        let mut frames = Vec::new();
        for _ in 0..MAX_DECODE_FRAMES {
            if rx_buf.is_empty() {
                break;
            }
            match self.decode_one(rx_buf)? {
                DecodeResult::Frame { payload, consumed } => {
                    rx_buf.drain(..consumed);
                    frames.push(payload);
                }
                DecodeResult::NeedMore => break,
            }
        }
        Ok(frames)
    }
}
