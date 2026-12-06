use basis_core::{CapabilityKind, CoreError, Hash};
use basis_store::StoreError;
use basis_vm::VmError;
use thiserror::Error;

/// Typed errors produced by `basis-host` overlays, actions, oracles, and config loading.
#[derive(Debug, Error)]
pub enum HostError {
    #[error(transparent)]
    Core(#[from] CoreError),

    #[error(transparent)]
    Store(#[from] StoreError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("failed to parse basis.toml: {0}")]
    ConfigParse(#[from] toml::de::Error),

    #[error("invalid basis.toml configuration: {0}")]
    ConfigInvalid(String),

    #[error("workspace overlay not found for timeline '{0}'")]
    OverlayNotFound(String),

    #[error("workspace overlay already exists for timeline '{0}'")]
    OverlayAlreadyExists(String),

    #[error("invalid timeline name for overlay: '{0}'")]
    InvalidTimelineName(String),

    #[error("path escape denied for '{path}': {reason}")]
    PathEscape { path: String, reason: String },

    #[error("capability denied ({kind}): '{target}' is not permitted")]
    CapabilityDenied {
        kind: CapabilityKind,
        target: String,
    },

    #[error("human approval required for action '{action}'")]
    ApprovalRequired {
        action: String,
        args: serde_json::Value,
    },

    #[error("action '{action}' is denied by basis.toml policy")]
    ActionDenied { action: String },

    #[error("edit_file failed on '{path}': {reason}")]
    EditError { path: String, reason: String },

    #[error("command '{command}' timed out after {timeout_secs}s")]
    CommandTimeout { command: String, timeout_secs: u64 },

    #[error("OS sandbox unavailable: {0}")]
    SandboxUnavailable(String),

    #[error("oracle '{0}' is not configured in basis.toml")]
    OracleNotFound(String),

    #[error("oracle '{oracle}' hash mismatch (tampered): expected {expected}, got {actual}")]
    OracleTampered {
        oracle: String,
        expected: Hash,
        actual: Hash,
    },

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("MCP driver error: {0}")]
    McpError(String),

    #[error("patch merge error: {0}")]
    PatchMergeError(String),
}

impl HostError {
    /// Converts a [`HostError`] into the appropriate typed [`VmError`] for syscall returns.
    #[must_use]
    pub fn into_vm_error(self, syscall: &str) -> VmError {
        match self {
            Self::Core(e) => VmError::Core(e),
            Self::Store(e) => VmError::Store(e),
            Self::Serde(e) => VmError::Serde(e),
            Self::CapabilityDenied { kind, target } => VmError::CapabilityDenied { kind, target },
            Self::ApprovalRequired { action, args } => VmError::ApprovalRequired { action, args },
            Self::OracleTampered {
                oracle,
                expected,
                actual,
            } => VmError::OracleTampered {
                oracle,
                expected,
                actual,
            },
            Self::InvalidArgument(detail) => VmError::InvalidArgument {
                syscall: syscall.to_owned(),
                detail,
            },
            other => VmError::HostError {
                syscall: syscall.to_owned(),
                detail: other.to_string(),
            },
        }
    }
}
