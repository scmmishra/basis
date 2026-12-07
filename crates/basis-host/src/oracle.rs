use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use basis_core::{CapabilityKind, CapabilitySet, Hash, Receipt};
use basis_vm::{OracleHandler, OracleOutcome, OracleRequest, VmError};

use crate::config::BasisConfig;
use crate::overlay::OverlayManager;
use crate::process::{
    run_command_bounded, substitute_argv_template, SandboxFsMode, SandboxNetMode, ShellSandboxMode,
};
use crate::HostError;

/// Direct Rust result of executing a hash-pinned external oracle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OracleRunResult {
    pub passed: bool,
    pub exit_code: i32,
    pub oracle_hash: Hash,
    pub summary: String,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// Present when `passed == true` and an `input_hash` was provided.
    pub receipt: Option<Receipt>,
}

/// Hash-pinned external oracle runner implementing [`OracleHandler`].
///
/// Before executing any oracle, recomputes the BLAKE3 hash of the oracle definition
/// and its verifier script file (if configured). Any 1-byte mismatch against the
/// approved `pinned_hash` in `basis.toml` immediately refuses execution with
/// [`HostError::OracleTampered`] (Kernel Invariant #4).
pub struct HostOracleRunner {
    config: BasisConfig,
    config_base_dir: PathBuf,
    overlays: Arc<Mutex<OverlayManager>>,
    active_timeline: Arc<Mutex<String>>,
    sandbox_mode: ShellSandboxMode,
}

impl HostOracleRunner {
    /// Creates a new [`HostOracleRunner`].
    #[must_use]
    pub fn new(
        config: BasisConfig,
        config_base_dir: impl Into<PathBuf>,
        overlays: Arc<Mutex<OverlayManager>>,
        active_timeline: Arc<Mutex<String>>,
        sandbox_mode: ShellSandboxMode,
    ) -> Self {
        Self {
            config,
            config_base_dir: config_base_dir.into(),
            overlays,
            active_timeline,
            sandbox_mode,
        }
    }

    /// Runs a hash-pinned oracle directly and returns a [`Receipt`] when exit code == 0.
    pub fn run_oracle(
        &self,
        oracle_name: &str,
        input_hash: Option<Hash>,
        opts: &serde_json::Value,
        capabilities: &CapabilitySet,
    ) -> Result<OracleRunResult, HostError> {
        // 1. Capability check.
        if !capabilities.allows_oracle(oracle_name) {
            return Err(HostError::CapabilityDenied {
                kind: CapabilityKind::Oracle,
                target: oracle_name.to_owned(),
            });
        }

        // 2. Lookup approved oracle definition.
        let oracle_cfg = self
            .config
            .oracles
            .get(oracle_name)
            .ok_or_else(|| HostError::OracleNotFound(oracle_name.to_owned()))?;

        // 3. Hash-pinned trust check BEFORE execution (Kernel Invariant #4).
        let actual_hash = oracle_cfg.compute_hash(&self.config_base_dir)?;
        if actual_hash != oracle_cfg.pinned_hash {
            return Err(HostError::OracleTampered {
                oracle: oracle_name.to_owned(),
                expected: oracle_cfg.pinned_hash,
                actual: actual_hash,
            });
        }

        // 4. Resolve argv template and active overlay working directory.
        let mut rendered = substitute_argv_template(&oracle_cfg.command, opts)?;

        let timeline = self
            .active_timeline
            .lock()
            .map(|g| g.clone())
            .map_err(|_| HostError::InvalidArgument("active timeline mutex poisoned".to_owned()))?;

        let overlay_dir = {
            let overlays = self.overlays.lock().map_err(|_| {
                HostError::InvalidArgument("overlay manager mutex poisoned".to_owned())
            })?;
            overlays.overlay_dir(&timeline)?.to_path_buf()
        };

        // Prevent fork/child oracle bypass: if a pinned script exists in the active overlay
        // and differs from the approved hash, refuse execution; and always resolve the script
        // argument to the verified canonical file under `config_base_dir`.
        if let Some(rel_script) = &oracle_cfg.script {
            let canon_base = std::fs::canonicalize(&self.config_base_dir)?;
            let pinned_script_abs = std::fs::canonicalize(canon_base.join(rel_script))?;
            if overlay_dir != canon_base && overlay_dir.join(rel_script).exists() {
                let overlay_hash = oracle_cfg.compute_hash(&overlay_dir)?;
                if overlay_hash != oracle_cfg.pinned_hash {
                    return Err(HostError::OracleTampered {
                        oracle: oracle_name.to_owned(),
                        expected: oracle_cfg.pinned_hash,
                        actual: overlay_hash,
                    });
                }
            }
            let rel_str = rel_script.to_string_lossy();
            let pinned_str = pinned_script_abs.to_string_lossy().into_owned();
            for arg in &mut rendered {
                if arg == rel_str.as_ref() || arg.strip_prefix("./") == Some(rel_str.as_ref()) {
                    *arg = pinned_str.clone();
                }
            }
        }

        let Some((program, rest)) = rendered.split_first() else {
            return Err(HostError::ConfigInvalid(format!(
                "oracle '{oracle_name}' has empty command"
            )));
        };

        // 5. Execute oracle command inside the active overlay with hard timeout.
        let out = run_command_bounded(
            program,
            rest,
            &overlay_dir,
            oracle_cfg.timeout_secs,
            self.sandbox_mode,
            false,
            SandboxFsMode::WritableOverlay,
            SandboxNetMode::Unrestricted,
        )?;

        let passed = out.exit_code == 0;
        let summary = build_summary(passed, out.exit_code, &out.stdout, &out.stderr);
        let timestamp = unix_timestamp_secs();

        let receipt = if passed {
            input_hash.map(|ih| Receipt {
                oracle: oracle_name.to_owned(),
                oracle_hash: actual_hash,
                input_hash: ih,
                timestamp,
                output_summary: summary.clone(),
            })
        } else {
            None
        };

        Ok(OracleRunResult {
            passed,
            exit_code: out.exit_code,
            oracle_hash: actual_hash,
            summary,
            stdout: out.stdout,
            stderr: out.stderr,
            receipt,
        })
    }
}

impl OracleHandler for HostOracleRunner {
    fn verify(
        &mut self,
        request: &OracleRequest,
        capabilities: &CapabilitySet,
    ) -> Result<OracleOutcome, VmError> {
        let run = self
            .run_oracle(
                &request.oracle,
                request.target_cell_hash,
                &request.opts,
                capabilities,
            )
            .map_err(|err| err.into_vm_error("verify"))?;

        let timestamp = run
            .receipt
            .as_ref()
            .map(|r| r.timestamp)
            .unwrap_or_else(unix_timestamp_secs);

        let mut artifacts = Vec::new();
        if !run.stdout.is_empty() {
            artifacts.push(run.stdout);
        }
        if !run.stderr.is_empty() {
            artifacts.push(run.stderr);
        }

        Ok(OracleOutcome {
            passed: run.passed,
            oracle_hash: run.oracle_hash,
            timestamp,
            summary: run.summary,
            artifacts,
        })
    }
}

fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn build_summary(passed: bool, exit_code: i32, stdout: &[u8], stderr: &[u8]) -> String {
    let stdout_s = String::from_utf8_lossy(stdout).trim().to_owned();
    let stderr_s = String::from_utf8_lossy(stderr).trim().to_owned();
    let excerpt = if !stdout_s.is_empty() {
        stdout_s
    } else {
        stderr_s
    };

    if excerpt.is_empty() {
        if passed {
            "oracle passed (exit 0)".to_owned()
        } else {
            format!("oracle failed (exit {exit_code})")
        }
    } else {
        let truncated: String = excerpt.chars().take(512).collect();
        if passed {
            truncated
        } else {
            format!("exit {exit_code}: {truncated}")
        }
    }
}
