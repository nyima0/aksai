use aksai_core::{CoreError, DockingReport};
use aksai_wasm::WasmError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum NetError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("core error: {0}")]
    Core(#[from] CoreError),

    #[error("wasm transport error: {0}")]
    Wasm(#[from] WasmError),

    #[error("docking rejected: {0:?}")]
    DockingRejected(DockingReport),

    #[error("unknown transport hash: {0}")]
    UnknownTransportHash(String),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("connection closed")]
    Closed,
}
