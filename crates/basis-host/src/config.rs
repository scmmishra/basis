use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use basis_core::Hash;
use serde::{Deserialize, Serialize};

use crate::HostError;

const ORACLE_HASH_DOMAIN: &[u8] = b"basis.oracle.v1";
const DEFAULT_ORACLE_TIMEOUT_SECS: u64 = 60;
const DEFAULT_ACTION_TIMEOUT_SECS: u64 = 30;
const DEFAULT_LLM_MODEL: &str = "claude-sonnet-4-5";
const DEFAULT_LLM_MAX_TOKENS: u32 = 4096;
const DEFAULT_VIEWPORT_TOKEN_BUDGET: usize = 32_000;

fn default_llm_model() -> String {
    DEFAULT_LLM_MODEL.to_owned()
}

const fn default_llm_max_tokens() -> u32 {
    DEFAULT_LLM_MAX_TOKENS
}

const fn default_viewport_token_budget() -> usize {
    DEFAULT_VIEWPORT_TOKEN_BUDGET
}

/// Optional `[llm]` section in `basis.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmConfig {
    #[serde(default = "default_llm_model")]
    pub model: String,
    #[serde(default = "default_llm_max_tokens")]
    pub max_tokens: u32,
    #[serde(default = "default_viewport_token_budget")]
    pub viewport_token_budget: usize,
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            model: default_llm_model(),
            max_tokens: default_llm_max_tokens(),
            viewport_token_budget: default_viewport_token_budget(),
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

fn default_action_approval() -> ApprovalPolicy {
    ApprovalPolicy::Human
}

const fn default_oracle_timeout_secs() -> u64 {
    DEFAULT_ORACLE_TIMEOUT_SECS
}

/// Configuration for a scoped or overridden action under `[actions.<name>]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionConfig {
    /// Optional command template for scoped custom actions (e.g. `["git", "commit", "-m", "{message}"]`).
    #[serde(default)]
    pub command: Option<Vec<String>>,
    /// Approval gate policy (`auto`, `human`, or `deny`).
    #[serde(default = "default_action_approval")]
    pub approval: ApprovalPolicy,
    /// Optional hard timeout in seconds (defaults to 30s).
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

impl ActionConfig {
    /// Returns the effective timeout in seconds for this action.
    #[must_use]
    pub fn effective_timeout_secs(&self) -> u64 {
        self.timeout_secs.unwrap_or(DEFAULT_ACTION_TIMEOUT_SECS)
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

    /// Validates structural invariants across configured actions and oracles.
    pub fn validate(&self) -> Result<(), HostError> {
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
            if let Some(t) = action.timeout_secs {
                if t == 0 {
                    return Err(HostError::ConfigInvalid(format!(
                        "action '{name}' timeout_secs must be > 0"
                    )));
                }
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
