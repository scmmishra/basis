//! Host OS layer for the Basis cognitive kernel:
//! - [`OverlayManager`]: per-timeline CoW workspace overlays (`clonefile` on macOS,
//!   `cp --reflink=auto` on Linux, recursive fallback) with strict path & symlink jailing.
//! - [`HostActionDriver`]: built-in `read_file`, `write_file`, `edit_file`, OS-sandboxed
//!   `shell`, and `basis.toml`-scoped actions implementing [`basis_vm::ActionHandler`].
//! - [`HostOracleRunner`]: hash-pinned external oracle runner implementing
//!   [`basis_vm::OracleHandler`] (refuses execution on any 1-byte tamper).
//! - [`BasisConfig`]: `basis.toml` loader for `[actions.*]` and `[oracles.*]`.

mod actions;
mod config;
mod error;
mod mcp;
mod oracle;
mod overlay;
mod process;
mod shell_rules;

pub use actions::{apply_file_mutations, FileMutation, HostActionDriver};
pub use config::{
    ActionConfig, ApprovalPolicy, BasisConfig, LlmConfig, McpServerConfig, OracleConfig,
    ShellRuleConfig,
};
pub use error::HostError;
pub use mcp::{McpClient, McpManager, McpToolInfo};
pub use oracle::{HostOracleRunner, OracleRunResult};
pub use overlay::{
    CloneStrategy, FileFingerprint, OverlayManager, OverlaySnapshot, PatchMergeReport, ResolvedPath,
};
pub use process::ShellSandboxMode;
pub use shell_rules::{evaluate_shell_policy, ShellPolicyDecision};
