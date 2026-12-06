use basis_core::CoreError;
use basis_host::HostError;
use basis_store::StoreError;
use basis_vm::VmError;
use thiserror::Error;

/// Typed errors produced by `basis-runtime`.
#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error(transparent)]
    Core(#[from] CoreError),

    #[error(transparent)]
    Store(#[from] StoreError),

    #[error(transparent)]
    Vm(#[from] VmError),

    #[error(transparent)]
    Host(#[from] HostError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("missing environment variable '{0}'")]
    MissingEnvVar(String),

    #[error("Anthropic API error (HTTP {status}): {body}")]
    ApiError { status: u16, body: String },

    #[error("LLM protocol error: {0}")]
    ProtocolError(String),

    #[error("no pending action awaiting human approval")]
    NoPendingApproval,

    #[error("runtime configuration error: {0}")]
    Config(String),
}
