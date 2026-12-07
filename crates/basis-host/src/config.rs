use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use basis_core::Hash;
use serde::{Deserialize, Serialize};

use crate::HostError;

const ORACLE_HASH_DOMAIN: &[u8] = b"basis.oracle.v1";
const DEFAULT_ORACLE_TIMEOUT_SECS: u64 = 60;
const DEFAULT_ACTION_TIMEOUT_SECS: u64 = 30;
const DEFAULT_LLM_MODEL: &str = "claude-opus-5-5";
const DEFAULT_LLM_MAX_TOKENS: u32 = 32_768;
const DEFAULT_VIEWPORT_TOKEN_BUDGET: usize = 32_000;
const DEFAULT_MAX_PINNED_CELL_TOKENS: usize = 4_000;
const DEFAULT_MCP_TIMEOUT_SECS: u64 = 30;

fn default_llm_model() -> String {
    DEFAULT_LLM_MODEL.to_owned()
}

const fn default_llm_max_tokens() -> u32 {
    DEFAULT_LLM_MAX_TOKENS
}

const fn default_viewport_token_budget() -> usize {
    DEFAULT_VIEWPORT_TOKEN_BUDGET
}

const fn default_max_pinned_cell_tokens() -> usize {
    DEFAULT_MAX_PINNED_CELL_TOKENS
}

const fn default_mcp_timeout_secs() -> u64 {
    DEFAULT_MCP_TIMEOUT_SECS
}

/// Optional `[llm]` section in `basis.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmConfig {
    #[serde(default = "default_llm_model")]
    pub model: String,
    /// Per-turn output token ceiling passed to the Anthropic Messages API (`max_tokens`).
    /// Must leave headroom for models that spend thinking tokens inside `max_tokens`.
    #[serde(default = "default_llm_max_tokens")]
    pub max_tokens: u32,
    /// Optional Anthropic `output_config.effort` dial (e.g. `"low"`, `"medium"`, `"high"`, `"max"`).
    #[serde(default)]
    pub effort: Option<String>,
    #[serde(default = "default_viewport_token_budget")]
    pub viewport_token_budget: usize,
    /// Soft per-cell token warning threshold in the Viewport.
    #[serde(default = "default_max_pinned_cell_tokens")]
    pub max_pinned_cell_tokens: usize,
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            model: default_llm_model(),
            max_tokens: default_llm_max_tokens(),
            effort: None,
            viewport_token_budget: default_viewport_token_budget(),
            max_pinned_cell_tokens: default_max_pinned_cell_tokens(),
        }
    }
}

/// Approval policy for an action declared in `basis.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApprovalPolicy {
    Auto,
    Human,
    Deny,
}

impl ApprovalPolicy {
    /// Returns the stricter of `self` and `other` (`Deny > Human > Auto`).
    #[must_use]
    pub const fn strictest(self, other: Self) -> Self {
        match (self, other) {
            (Self::Deny, _) | (_, Self::Deny) => Self::Deny,
            (Self::Human, _) | (_, Self::Human) => Self::Human,
            (Self::Auto, Self::Auto) => Self::Auto,
        }
    }
}

/// Top-level `[network]` capability policy in `basis.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkConfig {
    /// Hosts permitted automatically when `act("shell", { ..., net = true })` runs
    /// (enforced by the Rust host HTTP/CONNECT proxy + OS sandbox).
    #[serde(default)]
    pub auto_hosts: Vec<String>,
    /// Hard deny list (always returns 403 even if approved or wildcarded).
    #[serde(default)]
    pub deny_hosts: Vec<String>,
    /// Allow connecting to loopback IPs (`127.0.0.0/8`, `::1`). Defaults to `false` (SSRF protection).
    #[serde(default)]
    pub allow_loopback: bool,
}

fn default_action_approval() -> ApprovalPolicy {
    ApprovalPolicy::Human
}

const fn default_oracle_timeout_secs() -> u64 {
    DEFAULT_ORACLE_TIMEOUT_SECS
}

/// Configuration for a stdio JSON-RPC 2.0 MCP server under `[mcp_servers.<name>]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerConfig {
    /// Subprocess argv used to launch the MCP server over stdio.
    pub command: Vec<String>,
    /// Host-only environment variables injected into the MCP subprocess (supports `${VAR}`).
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Hard per-request JSON-RPC timeout in seconds.
    #[serde(default = "default_mcp_timeout_secs")]
    pub timeout_secs: u64,
}

/// Configuration for a scoped, MCP-backed, or overridden action under `[actions.<name>]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionConfig {
    /// Optional command template for scoped custom actions (e.g. `["git", "commit", "-m", "{message}"]`).
    #[serde(default)]
    pub command: Option<Vec<String>>,
    /// Optional driver URI (e.g. `"mcp://<server>/<tool>"`) routing `act()` to an MCP host driver.
    #[serde(default)]
    pub driver: Option<String>,
    /// Optional compact description surfaced during `query({ capabilities = ... })` discovery.
    #[serde(default)]
    pub description: Option<String>,
    /// Approval gate policy (`auto`, `human`, or `deny`).
    #[serde(default = "default_action_approval")]
    pub approval: ApprovalPolicy,
    /// Optional approval override when running inside an isolated CoW fork (`timeline != "main"`).
    /// Ignored when top-level `approval = "deny"`.
    #[serde(default)]
    pub fork_approval: Option<ApprovalPolicy>,
    /// Optional hard timeout in seconds (defaults to 30s).
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// Opt-in outbound network access inside the OS sandbox (defaults to `false`/offline).
    /// Also requires non-empty `network_hosts` on the active timeline's `CapabilitySet`.
    #[serde(default)]
    pub network: bool,
    /// Effect-scoped approval for `shell` with `mode = "ro"` (valid only under `[actions.shell]`).
    #[serde(default)]
    pub ro_approval: Option<ApprovalPolicy>,
    /// Effect-scoped approval for `shell` with `mode = "rw"` on `main` (valid only under `[actions.shell]`).
    #[serde(default)]
    pub rw_approval: Option<ApprovalPolicy>,
    /// Effect-scoped approval for `shell` with `mode = "rw"` inside a CoW fork (valid only under `[actions.shell]`).
    #[serde(default)]
    pub rw_fork_approval: Option<ApprovalPolicy>,
    /// Effect-scoped approval for `shell` with `net = true` targeting hosts outside `[network].auto_hosts`
    /// (valid only under `[actions.shell]`).
    #[serde(default)]
    pub net_approval: Option<ApprovalPolicy>,
}

impl Default for ActionConfig {
    fn default() -> Self {
        Self {
            command: None,
            driver: None,
            description: None,
            approval: default_action_approval(),
            fork_approval: None,
            timeout_secs: None,
            network: false,
            ro_approval: None,
            rw_approval: None,
            rw_fork_approval: None,
            net_approval: None,
        }
    }
}

impl ActionConfig {
    /// Returns the effective timeout in seconds for this action.
    #[must_use]
    pub fn effective_timeout_secs(&self) -> u64 {
        self.timeout_secs.unwrap_or(DEFAULT_ACTION_TIMEOUT_SECS)
    }

    /// Parses `driver = "mcp://<server>/<tool>"` into `(server, tool)`.
    #[must_use]
    pub fn parse_mcp_driver(&self) -> Option<(&str, &str)> {
        let raw = self.driver.as_deref()?;
        let rest = raw.strip_prefix("mcp://")?;
        let (server, tool) = rest.split_once('/')?;
        if server.trim().is_empty() || tool.trim().is_empty() || tool.contains('/') {
            return None;
        }
        Some((server, tool))
    }
}

/// Approved external oracle definition under `[oracles.<name>]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleConfig {
    /// Command argv executed when running this oracle.
    pub command: Vec<String>,
    /// Optional path to the verifier script file whose bytes are hash-pinned.
    #[serde(default)]
    pub script: Option<PathBuf>,
    /// Approved BLAKE3 hash of this oracle definition (and `script` bytes if present).
    pub pinned_hash: Hash,
    /// Hard execution timeout in seconds.
    #[serde(default = "default_oracle_timeout_secs")]
    pub timeout_secs: u64,
}

impl OracleConfig {
    /// Recomputes the canonical BLAKE3 digest of this oracle definition and (if configured)
    /// its verifier script file under `base_dir`.
    ///
    /// Any 1-byte change to `command`, `timeout_secs`, or the script file changes the digest.
    pub fn compute_hash(&self, base_dir: &Path) -> Result<Hash, HostError> {
        if self.command.is_empty() {
            return Err(HostError::ConfigInvalid(
                "oracle command must not be empty".to_owned(),
            ));
        }

        let mut hasher = blake3::Hasher::new();
        hasher.update(ORACLE_HASH_DOMAIN);

        let cmd_len = self.command.len() as u64;
        hasher.update(&cmd_len.to_le_bytes());
        for arg in &self.command {
            let arg_len = arg.len() as u64;
            hasher.update(&arg_len.to_le_bytes());
            hasher.update(arg.as_bytes());
        }

        hasher.update(&self.timeout_secs.to_le_bytes());

        match &self.script {
            None => {
                hasher.update(&[0u8]);
            }
            Some(rel_script) => {
                let script_path = resolve_script_path(base_dir, rel_script)?;
                let script_bytes = fs::read(&script_path)?;
                let rel_str = rel_script.to_string_lossy();
                hasher.update(&[1u8]);
                hasher.update(&(rel_str.len() as u64).to_le_bytes());
                hasher.update(rel_str.as_bytes());
                hasher.update(&(script_bytes.len() as u64).to_le_bytes());
                hasher.update(&script_bytes);
            }
        }

        Ok(Hash::from(hasher.finalize()))
    }
}

/// Top-level `basis.toml` host configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BasisConfig {
    #[serde(default)]
    pub llm: LlmConfig,
    #[serde(default)]
    pub network: NetworkConfig,
    #[serde(default)]
    pub mcp_servers: BTreeMap<String, McpServerConfig>,
    #[serde(default)]
    pub actions: BTreeMap<String, ActionConfig>,
    #[serde(default)]
    pub oracles: BTreeMap<String, OracleConfig>,
}

impl BasisConfig {
    /// Loads and validates a `basis.toml` file from disk.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, HostError> {
        let raw = fs::read_to_string(path)?;
        Self::from_toml_str(&raw)
    }

    /// Parses and validates `basis.toml` from a TOML string.
    pub fn from_toml_str(input: &str) -> Result<Self, HostError> {
        let cfg: Self = toml::from_str(input)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates structural invariants across configured LLM settings, network hosts, MCP servers, actions, and oracles.
    pub fn validate(&self) -> Result<(), HostError> {
        if self.llm.max_tokens == 0 {
            return Err(HostError::ConfigInvalid(
                "llm.max_tokens must be > 0".to_owned(),
            ));
        }
        if let Some(effort) = self.llm.effort.as_deref() {
            if effort.trim().is_empty() {
                return Err(HostError::ConfigInvalid(
                    "llm.effort must not be empty when set".to_owned(),
                ));
            }
        }
        for pat in &self.network.auto_hosts {
            basis_core::validate_host_pattern(pat).map_err(|e| {
                HostError::ConfigInvalid(format!("network.auto_hosts invalid pattern '{pat}': {e}"))
            })?;
        }
        for pat in &self.network.deny_hosts {
            basis_core::validate_host_pattern(pat).map_err(|e| {
                HostError::ConfigInvalid(format!("network.deny_hosts invalid pattern '{pat}': {e}"))
            })?;
        }

        for (name, server) in &self.mcp_servers {
            if name.trim().is_empty() {
                return Err(HostError::ConfigInvalid(
                    "mcp_servers name must not be empty".to_owned(),
                ));
            }
            if server.command.is_empty() {
                return Err(HostError::ConfigInvalid(format!(
                    "mcp_servers.{name} command must not be empty"
                )));
            }
            if server.timeout_secs == 0 {
                return Err(HostError::ConfigInvalid(format!(
                    "mcp_servers.{name} timeout_secs must be > 0"
                )));
            }
        }

        for (name, action) in &self.actions {
            if name.trim().is_empty() {
                return Err(HostError::ConfigInvalid(
                    "action name must not be empty".to_owned(),
                ));
            }
            if let Some(cmd) = &action.command {
                if cmd.is_empty() {
                    return Err(HostError::ConfigInvalid(format!(
                        "action '{name}' has an empty command list"
                    )));
                }
            }
            if let Some(driver) = &action.driver {
                let Some((server, _tool)) = action.parse_mcp_driver() else {
                    return Err(HostError::ConfigInvalid(format!(
                        "action '{name}' has invalid driver '{driver}' (expected 'mcp://<server>/<tool>')"
                    )));
                };
                if !self.mcp_servers.contains_key(server) {
                    return Err(HostError::ConfigInvalid(format!(
                        "action '{name}' references unknown MCP server '{server}'"
                    )));
                }
            }
            if let Some(t) = action.timeout_secs {
                if t == 0 {
                    return Err(HostError::ConfigInvalid(format!(
                        "action '{name}' timeout_secs must be > 0"
                    )));
                }
            }
            if name != "shell"
                && (action.ro_approval.is_some()
                    || action.rw_approval.is_some()
                    || action.rw_fork_approval.is_some()
                    || action.net_approval.is_some())
            {
                return Err(HostError::ConfigInvalid(format!(
                    "action '{name}' may not declare shell effect approvals (ro_approval/rw_approval/rw_fork_approval/net_approval are valid only under [actions.shell])"
                )));
            }
            if name == "shell" && action.fork_approval.is_some() {
                return Err(HostError::ConfigInvalid(
                    "action 'shell' should use 'rw_fork_approval' instead of 'fork_approval'"
                        .to_owned(),
                ));
            }
        }

        for (name, oracle) in &self.oracles {
            if name.trim().is_empty() {
                return Err(HostError::ConfigInvalid(
                    "oracle name must not be empty".to_owned(),
                ));
            }
            if oracle.command.is_empty() {
                return Err(HostError::ConfigInvalid(format!(
                    "oracle '{name}' command must not be empty"
                )));
            }
            if oracle.timeout_secs == 0 {
                return Err(HostError::ConfigInvalid(format!(
                    "oracle '{name}' timeout_secs must be > 0"
                )));
            }
        }

        Ok(())
    }

    /// Resolves the effective [`ApprovalPolicy`] for `action`.
    ///
    /// Explicit entries in `[actions.<name>]` take precedence. Unconfigured built-in
    /// primitives (`read_file`, `write_file`, `edit_file`, `shell`) default to `Auto`
    /// (still gated by `CapabilitySet`), while unknown actions default to `Deny`.
    #[must_use]
    pub fn approval_for(&self, action: &str) -> ApprovalPolicy {
        if let Some(cfg) = self.actions.get(action) {
            return cfg.approval;
        }
        match action {
            "read_file" | "write_file" | "edit_file" | "shell" => ApprovalPolicy::Auto,
            _ => ApprovalPolicy::Deny,
        }
    }

    /// Resolves the effective [`ApprovalPolicy`] for `action`, honoring `fork_approval`
    /// when `is_fork == true` (unless top-level `approval` is `Deny`).
    ///
    /// Built-in overlay-local filesystem primitives (`read_file`, `write_file`, `edit_file`)
    /// default to [`ApprovalPolicy::Auto`] inside an isolated CoW fork (matching `shell`'s
    /// `rw_fork_approval` default) unless top-level `approval` is `Deny` or `fork_approval`
    /// explicitly overrides it. Custom and MCP actions inherit `approval` on forks so external
    /// side effects are never auto-approved implicitly.
    #[must_use]
    pub fn approval_for_timeline(&self, action: &str, is_fork: bool) -> ApprovalPolicy {
        let is_overlay_fs_primitive = matches!(action, "read_file" | "write_file" | "edit_file");
        if let Some(cfg) = self.actions.get(action) {
            if matches!(cfg.approval, ApprovalPolicy::Deny) {
                return ApprovalPolicy::Deny;
            }
            if is_fork {
                if let Some(fork_policy) = cfg.fork_approval {
                    return fork_policy;
                }
                if is_overlay_fs_primitive {
                    return ApprovalPolicy::Auto;
                }
            }
            return cfg.approval;
        }
        self.approval_for(action)
    }

    /// Returns `true` if `action` explicitly opted into outbound network access via
    /// `network = true` in `basis.toml`.
    #[must_use]
    pub fn allows_network(&self, action: &str) -> bool {
        self.actions.get(action).is_some_and(|c| c.network)
    }

    /// Configured approval policy for `shell` with `mode = "ro"` (assuming OS sandbox is active).
    ///
    /// Legacy `[actions.shell] approval = "deny"` denies all shell modes. Otherwise defaults
    /// to `Auto` because the OS sandbox enforces read-only workspace + offline execution.
    #[must_use]
    pub fn shell_ro_approval(&self) -> ApprovalPolicy {
        let Some(cfg) = self.actions.get("shell") else {
            return ApprovalPolicy::Auto;
        };
        if matches!(cfg.approval, ApprovalPolicy::Deny) {
            return ApprovalPolicy::Deny;
        }
        cfg.ro_approval.unwrap_or(ApprovalPolicy::Auto)
    }

    /// Effective approval policy for `shell` with `mode = "ro"`, applying the fail-closed
    /// downgrade to `Human` if the OS sandbox is unavailable on this host.
    #[must_use]
    pub fn effective_shell_ro_approval(&self, os_sandbox_available: bool) -> ApprovalPolicy {
        let base = self.shell_ro_approval();
        if !os_sandbox_available && matches!(base, ApprovalPolicy::Auto) {
            ApprovalPolicy::Human
        } else {
            base
        }
    }

    /// Configured approval policy for `shell` with `mode = "rw"` on `main` (`is_fork == false`)
    /// or inside an isolated CoW fork (`is_fork == true`).
    #[must_use]
    pub fn shell_rw_approval(&self, is_fork: bool) -> ApprovalPolicy {
        let Some(cfg) = self.actions.get("shell") else {
            return if is_fork {
                ApprovalPolicy::Auto
            } else {
                ApprovalPolicy::Human
            };
        };
        if matches!(cfg.approval, ApprovalPolicy::Deny) {
            return ApprovalPolicy::Deny;
        }
        if is_fork {
            cfg.rw_fork_approval.unwrap_or(ApprovalPolicy::Auto)
        } else {
            cfg.rw_approval.unwrap_or(cfg.approval)
        }
    }

    /// Configured approval policy for `shell` with `net = true` when targeting hosts
    /// outside `[network].auto_hosts`.
    #[must_use]
    pub fn shell_net_approval(&self) -> ApprovalPolicy {
        let Some(cfg) = self.actions.get("shell") else {
            return ApprovalPolicy::Human;
        };
        if matches!(cfg.approval, ApprovalPolicy::Deny) {
            return ApprovalPolicy::Deny;
        }
        cfg.net_approval.unwrap_or(if cfg.network {
            ApprovalPolicy::Auto
        } else {
            ApprovalPolicy::Human
        })
    }

    /// Returns `true` if any action sets `network = true`, `[network].auto_hosts` is non-empty,
    /// or `actions.shell` permits network requests (`shell_net_approval() != Deny`).
    #[must_use]
    pub fn has_any_network_action(&self) -> bool {
        self.actions.values().any(|c| c.network)
            || !self.network.auto_hosts.is_empty()
            || !matches!(self.shell_net_approval(), ApprovalPolicy::Deny)
    }
}

fn resolve_script_path(base_dir: &Path, script: &Path) -> Result<PathBuf, HostError> {
    if script.is_absolute() {
        return Err(HostError::PathEscape {
            path: script.display().to_string(),
            reason: "oracle script path must be relative to config base directory".to_owned(),
        });
    }
    for comp in script.components() {
        if matches!(comp, Component::ParentDir | Component::RootDir | Component::Prefix(_)) {
            return Err(HostError::PathEscape {
                path: script.display().to_string(),
                reason: "oracle script path must not traverse outside base directory".to_owned(),
            });
        }
    }
    let canon_base = fs::canonicalize(base_dir)?;
    let full = canon_base.join(script);
    let canon_full = fs::canonicalize(&full)?;
    if !canon_full.starts_with(&canon_base) {
        return Err(HostError::PathEscape {
            path: script.display().to_string(),
            reason: "oracle script symlink resolves outside base directory".to_owned(),
        });
    }
    Ok(canon_full)
}
