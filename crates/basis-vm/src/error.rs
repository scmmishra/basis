use basis_core::{CapabilityKind, CoreError, Hash};
use basis_store::StoreError;
use thiserror::Error;

/// Typed errors produced by the sandboxed Luau guest VM and kernel syscalls.
#[derive(Debug, Error)]
pub enum VmError {
    #[error(transparent)]
    Core(#[from] CoreError),

    #[error(transparent)]
    Store(#[from] StoreError),

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("capability denied ({kind}): '{target}' is not permitted on active timeline")]
    CapabilityDenied {
        kind: CapabilityKind,
        target: String,
    },

    #[error("timeline access denied: turn rooted at '{turn_root}' cannot checkout '{target}'")]
    TimelineAccessDenied { turn_root: String, target: String },

    #[error("instruction limit exceeded (max {limit} interrupt ticks)")]
    InstructionLimitExceeded { limit: u64 },

    #[error("memory limit exceeded (max {limit_bytes} bytes)")]
    MemoryLimitExceeded { limit_bytes: usize },

    #[error("Luau syntax error: {0}")]
    SyntaxError(String),

    #[error("Luau runtime error: {0}")]
    RuntimeError(String),

    #[error("invalid syscall argument for '{syscall}': {detail}")]
    InvalidArgument { syscall: String, detail: String },

    #[error("host callback error in '{syscall}': {detail}")]
    HostError { syscall: String, detail: String },

    #[error("human approval required for action '{action}'")]
    ApprovalRequired {
        action: String,
        args: serde_json::Value,
    },

    #[error("oracle '{oracle}' hash mismatch: expected {expected}, got {actual}")]
    OracleTampered {
        oracle: String,
        expected: Hash,
        actual: Hash,
    },

    #[error("spawn is not supported by the configured host")]
    SpawnUnsupported,
}
