use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use basis_core::{CapabilityKind, CapabilitySet, CellId, Hash, Provenance};
use basis_store::{BasisStore, QueryFilter};
use basis_vm::{ActionHandler, ActionOutput, ActionRequest, CapabilitySchema, VmError};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::config::{ApprovalPolicy, BasisConfig};
use crate::mcp::McpManager;
use crate::net_proxy::{HostNetworkProxy, ProxyPolicy};
use crate::overlay::OverlayManager;
use crate::process::{
    os_sandbox_available, run_command_bounded, substitute_argv_template, SandboxFsMode,
    SandboxNetMode, ShellSandboxMode,
};
use crate::HostError;

const DEFAULT_SHELL_TIMEOUT_SECS: u64 = 30;
static ATOMIC_WRITE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Record of a file mutation performed by `write_file` or `edit_file` inside an overlay,
/// used to notify [`BasisStore::update_observed`] / staleness cascades.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMutation {
    pub timeline: String,
    pub relative_path: String,
    pub new_content: Vec<u8>,
    pub blake3: Hash,
}

/// Built-in and config-scoped [`ActionHandler`] backed by [`OverlayManager`] and [`BasisConfig`].
///
/// Implements:
/// - `read_file` (`path`, optional 1-indexed `offset`, optional `limit`)
/// - `write_file` (`path`, `content` — atomic write inside active overlay)
/// - `edit_file` (`path`, `old_str`, `new_str`, optional `replace_all`)
/// - `shell` (`command`/`cmd`, optional `timeout_secs` — OS-sandboxed with hard timeout)
/// - Custom scoped command actions declared under `[actions.*]` in `basis.toml`.
pub struct HostActionDriver {
    config: BasisConfig,
    overlays: Arc<Mutex<OverlayManager>>,
    active_timeline: Arc<Mutex<String>>,
    sandbox_mode: ShellSandboxMode,
    os_sandbox_available: bool,
    mcp: Arc<Mutex<McpManager>>,
    mutations: Vec<FileMutation>,
    pre_approved_calls: Vec<(String, Option<serde_json::Value>)>,
}

impl HostActionDriver {
    /// Creates a new [`HostActionDriver`] sharing `overlays` and `active_timeline`.
    #[must_use]
    pub fn new(
        config: BasisConfig,
        overlays: Arc<Mutex<OverlayManager>>,
        active_timeline: Arc<Mutex<String>>,
        sandbox_mode: ShellSandboxMode,
    ) -> Self {
        let mcp = Arc::new(Mutex::new(McpManager::new(config.mcp_servers.clone())));
        Self::with_mcp(config, overlays, active_timeline, sandbox_mode, mcp)
    }

    /// Creates a [`HostActionDriver`] reusing a shared [`McpManager`] across turns so
    /// stdio MCP server subprocesses and discovered tool schemas stay warm.
    #[must_use]
    pub fn with_mcp(
        config: BasisConfig,
        overlays: Arc<Mutex<OverlayManager>>,
        active_timeline: Arc<Mutex<String>>,
        sandbox_mode: ShellSandboxMode,
        mcp: Arc<Mutex<McpManager>>,
    ) -> Self {
        Self {
            config,
            overlays,
            active_timeline,
            sandbox_mode,
            os_sandbox_available: os_sandbox_available(),
            mcp,
            mutations: Vec::new(),
            pre_approved_calls: Vec::new(),
        }
    }

    /// Treats OS sandboxing as unavailable on this driver (stricter only: downgrades
    /// `mode = "ro"` auto-approval to `Human` so fallback never silently auto-runs).
    #[must_use]
    pub fn force_sandbox_unavailable(mut self) -> Self {
        self.os_sandbox_available = false;
        self
    }

    /// Grants one-time human approval for the next execution of `action` (any arguments).
    pub fn approve_once(&mut self, action: impl Into<String>) {
        self.pre_approved_calls.push((action.into(), None));
    }

    /// Grants one-time human approval strictly bound to `(action, args)` so approving
    /// one call never authorizes a different call or mutated arguments.
    pub fn approve_once_call(&mut self, action: impl Into<String>, args: serde_json::Value) {
        self.pre_approved_calls.push((action.into(), Some(args)));
    }

    /// Updates the active timeline name targeted by subsequent file/shell actions.
    pub fn set_active_timeline(&self, timeline: impl Into<String>) -> Result<(), HostError> {
        let mut guard = self.active_timeline.lock().map_err(|_| {
            HostError::InvalidArgument("active timeline mutex poisoned".to_owned())
        })?;
        *guard = timeline.into();
        Ok(())
    }

    /// Drains all file mutations recorded since the last drain.
    pub fn drain_mutations(&mut self) -> Vec<FileMutation> {
        std::mem::take(&mut self.mutations)
    }

    /// Executes an action directly with typed [`HostError`] reporting.
    pub fn execute_host(
        &mut self,
        request: &ActionRequest,
        capabilities: &CapabilitySet,
    ) -> Result<ActionOutput, HostError> {
        // 1. Capability verb check.
        if !capabilities.allows_act_verb(&request.action) {
            return Err(HostError::CapabilityDenied {
                kind: CapabilityKind::ActVerb,
                target: request.action.clone(),
            });
        }

        // 2. For `shell`, parse effect arguments and check capabilities BEFORE approval.
        if request.action == "shell" {
            return self.execute_shell_request(request, capabilities);
        }

        // 3. basis.toml approval policy gate for non-shell actions (honoring `fork_approval` on forks).
        let is_fork = self.current_timeline()? != "main";
        self.enforce_approval_policy(
            self.config.approval_for_timeline(&request.action, is_fork),
            &request.action,
            &request.args,
        )?;

        // 4. Dispatch built-ins or configured scoped/MCP actions.
        match request.action.as_str() {
            "read_file" => self.exec_read_file(&request.args, capabilities),
            "write_file" => self.exec_write_file(&request.args, capabilities),
            "edit_file" => self.exec_edit_file(&request.args, capabilities),
            other => self.exec_scoped_action(other, &request.args, capabilities),
        }
    }

    fn enforce_approval_policy(
        &mut self,
        policy: ApprovalPolicy,
        action: &str,
        args: &serde_json::Value,
    ) -> Result<(), HostError> {
        match policy {
            ApprovalPolicy::Auto => Ok(()),
            ApprovalPolicy::Human => {
                let matched_idx = self.pre_approved_calls.iter().position(|(act, expected)| {
                    act == action
                        && match expected {
                            Some(exp_args) => exp_args == args,
                            None => true,
                        }
                });
                if let Some(idx) = matched_idx {
                    self.pre_approved_calls.remove(idx);
                    Ok(())
                } else {
                    Err(HostError::ApprovalRequired {
                        action: action.to_owned(),
                        args: args.clone(),
                    })
                }
            }
            ApprovalPolicy::Deny => Err(HostError::ActionDenied {
                action: action.to_owned(),
            }),
        }
    }

    fn current_timeline(&self) -> Result<String, HostError> {
        self.active_timeline
            .lock()
            .map(|g| g.clone())
            .map_err(|_| HostError::InvalidArgument("active timeline mutex poisoned".to_owned()))
    }

    fn exec_read_file(
        &self,
        args: &serde_json::Value,
        capabilities: &CapabilitySet,
    ) -> Result<ActionOutput, HostError> {
        let rel_path = require_str_arg(args, "path")?;
        let offset = opt_usize_arg(args, "offset")?;
        let limit = opt_usize_arg(args, "limit")?;

        if let Some(0) = offset {
            return Err(HostError::InvalidArgument(
                "read_file 'offset' is 1-indexed and must be >= 1".to_owned(),
            ));
        }

        let timeline = self.current_timeline()?;
        let resolved = {
            let overlays = self.overlays.lock().map_err(|_| {
                HostError::InvalidArgument("overlay manager mutex poisoned".to_owned())
            })?;
            overlays.resolve_path(&timeline, rel_path)?
        };

        if !capabilities.allows_path(&resolved.relative_posix) {
            return Err(HostError::CapabilityDenied {
                kind: CapabilityKind::FilesystemGlob,
                target: resolved.relative_posix,
            });
        }

        let raw_bytes = fs::read(&resolved.absolute)?;
        let file_hash = Hash::of(&raw_bytes);

        let full_text = match std::str::from_utf8(&raw_bytes) {
            Ok(text) if !raw_bytes.contains(&0) => text,
            _ => {
                const HEX_PREVIEW_LIMIT: usize = 64;
                let preview_len = raw_bytes.len().min(HEX_PREVIEW_LIMIT);
                let hex_preview = format_hex(&raw_bytes[..preview_len]);
                let payload = serde_json::to_vec(&json!({
                    "path": resolved.relative_posix,
                    "binary": true,
                    "bytes": raw_bytes.len(),
                    "hex_preview": hex_preview,
                    "blake3": file_hash.to_hex(),
                }))?;
                return Ok(ActionOutput {
                    key: Some(format!("file:{}", resolved.relative_posix)),
                    payload,
                });
            }
        };

        let lines: Vec<&str> = full_text.lines().collect();
        let total_lines = lines.len();

        let start_idx = offset.map(|o| o.saturating_sub(1)).unwrap_or(0);
        let sliced = if start_idx >= total_lines {
            String::new()
        } else {
            let end_idx = match limit {
                Some(lim) => start_idx.saturating_add(lim).min(total_lines),
                None => total_lines,
            };
            lines[start_idx..end_idx].join("\n")
        };

        let slice_hash = Hash::of(sliced.as_bytes());
        let payload = serde_json::to_vec(&json!({
            "path": resolved.relative_posix,
            "content": sliced,
            "blake3": file_hash.to_hex(),
            "slice_blake3": slice_hash.to_hex(),
            "total_lines": total_lines,
            "offset": offset.unwrap_or(1),
            "limit": limit,
        }))?;

        Ok(ActionOutput {
            key: Some(format!("file:{}", resolved.relative_posix)),
            payload,
        })
    }

    fn exec_write_file(
        &mut self,
        args: &serde_json::Value,
        capabilities: &CapabilitySet,
    ) -> Result<ActionOutput, HostError> {
        let rel_path = require_str_arg(args, "path")?;
        let content = require_str_arg(args, "content")?;

        let timeline = self.current_timeline()?;
        let resolved = {
            let overlays = self.overlays.lock().map_err(|_| {
                HostError::InvalidArgument("overlay manager mutex poisoned".to_owned())
            })?;
            overlays.resolve_path(&timeline, rel_path)?
        };

        if !capabilities.allows_path(&resolved.relative_posix) {
            return Err(HostError::CapabilityDenied {
                kind: CapabilityKind::FilesystemGlob,
                target: resolved.relative_posix,
            });
        }

        let bytes = content.as_bytes();
        let file_hash = Hash::of(bytes);
        let unchanged = fs::read(&resolved.absolute)
            .ok()
            .is_some_and(|existing| existing == bytes);

        if !unchanged {
            atomic_write_file(&resolved.absolute, bytes)?;
            self.mutations.push(FileMutation {
                timeline,
                relative_path: resolved.relative_posix.clone(),
                new_content: bytes.to_vec(),
                blake3: file_hash,
            });
        }

        let payload = serde_json::to_vec(&json!({
            "path": resolved.relative_posix,
            "bytes_written": bytes.len(),
            "blake3": file_hash.to_hex(),
        }))?;

        Ok(ActionOutput {
            key: Some(format!("file:{}", resolved.relative_posix)),
            payload,
        })
    }

    fn exec_edit_file(
        &mut self,
        args: &serde_json::Value,
        capabilities: &CapabilitySet,
    ) -> Result<ActionOutput, HostError> {
        let rel_path = require_str_arg(args, "path")?;
        let old_str = require_str_arg(args, "old_str")?;
        let new_str = require_str_arg(args, "new_str")?;
        let replace_all = opt_bool_arg(args, "replace_all")?.unwrap_or(false);

        if old_str.is_empty() {
            return Err(HostError::EditError {
                path: rel_path.to_owned(),
                reason: "old_str must not be empty".to_owned(),
            });
        }

        let timeline = self.current_timeline()?;
        let resolved = {
            let overlays = self.overlays.lock().map_err(|_| {
                HostError::InvalidArgument("overlay manager mutex poisoned".to_owned())
            })?;
            overlays.resolve_path(&timeline, rel_path)?
        };

        if !capabilities.allows_path(&resolved.relative_posix) {
            return Err(HostError::CapabilityDenied {
                kind: CapabilityKind::FilesystemGlob,
                target: resolved.relative_posix,
            });
        }

        let existing = fs::read_to_string(&resolved.absolute)?;
        let match_count = existing.matches(old_str).count();

        if match_count == 0 {
            return Err(HostError::EditError {
                path: resolved.relative_posix,
                reason: "old_str not found in file (0 exact matches)".to_owned(),
            });
        }
        if match_count > 1 && !replace_all {
            return Err(HostError::EditError {
                path: resolved.relative_posix,
                reason: format!(
                    "old_str matched {match_count} times; provide more surrounding context or set replace_all = true"
                ),
            });
        }

        let updated = if replace_all {
            existing.replace(old_str, new_str)
        } else {
            existing.replacen(old_str, new_str, 1)
        };

        let bytes = updated.as_bytes();
        let file_hash = Hash::of(bytes);

        if bytes != existing.as_bytes() {
            atomic_write_file(&resolved.absolute, bytes)?;
            self.mutations.push(FileMutation {
                timeline,
                relative_path: resolved.relative_posix.clone(),
                new_content: bytes.to_vec(),
                blake3: file_hash,
            });
        }

        let payload = serde_json::to_vec(&json!({
            "path": resolved.relative_posix,
            "replacements": if replace_all { match_count } else { 1 },
            "blake3": file_hash.to_hex(),
        }))?;

        Ok(ActionOutput {
            key: Some(format!("file:{}", resolved.relative_posix)),
            payload,
        })
    }

    fn execute_shell_request(
        &mut self,
        request: &ActionRequest,
        capabilities: &CapabilitySet,
    ) -> Result<ActionOutput, HostError> {
        let args = &request.args;
        let command_str = match args.get("command").or_else(|| args.get("cmd")) {
            Some(serde_json::Value::String(s)) if !s.trim().is_empty() => s.as_str(),
            _ => {
                return Err(HostError::InvalidArgument(
                    "shell requires non-empty string field 'command' (or 'cmd')".to_owned(),
                ));
            }
        };

        let fs_mode = match args.get("mode") {
            None | Some(serde_json::Value::Null) => SandboxFsMode::ReadOnly,
            Some(serde_json::Value::String(s)) if s == "ro" => SandboxFsMode::ReadOnly,
            Some(serde_json::Value::String(s)) if s == "rw" => SandboxFsMode::WritableOverlay,
            Some(_) => {
                return Err(HostError::InvalidArgument(
                    "shell 'mode' must be \"ro\" or \"rw\"".to_owned(),
                ));
            }
        };

        let net_requested = opt_bool_arg(args, "net")?.unwrap_or(false);

        let requested_hosts = match args.get("hosts") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::Array(items)) => {
                if !net_requested {
                    return Err(HostError::InvalidArgument(
                        "shell 'hosts' requires 'net = true'".to_owned(),
                    ));
                }
                if items.is_empty() {
                    return Err(HostError::InvalidArgument(
                        "shell 'hosts' must be a non-empty array of host patterns".to_owned(),
                    ));
                }
                let mut hosts = Vec::with_capacity(items.len());
                for item in items {
                    let Some(host_pat) = item.as_str() else {
                        return Err(HostError::InvalidArgument(
                            "shell 'hosts' entries must be strings".to_owned(),
                        ));
                    };
                    basis_core::validate_host_pattern(host_pat).map_err(|e| {
                        HostError::InvalidArgument(format!("invalid shell host pattern '{host_pat}': {e}"))
                    })?;
                    hosts.push(host_pat.to_owned());
                }
                Some(hosts)
            }
            Some(_) => {
                return Err(HostError::InvalidArgument(
                    "shell 'hosts' must be an array of host pattern strings".to_owned(),
                ));
            }
        };

        let timeout_secs = match args.get("timeout_secs") {
            None | Some(serde_json::Value::Null) => self
                .config
                .actions
                .get("shell")
                .map(|c| c.effective_timeout_secs())
                .unwrap_or(DEFAULT_SHELL_TIMEOUT_SECS),
            Some(v) => v
                .as_u64()
                .filter(|&n| n > 0)
                .ok_or_else(|| {
                    HostError::InvalidArgument(
                        "shell 'timeout_secs' must be a positive integer".to_owned(),
                    )
                })?,
        };

        let timeline = self.current_timeline()?;
        let is_fork = timeline != "main";

        // 1. Capability checks BEFORE approval gate (strict attenuation).
        if is_fork {
            if let Some(subcmd) = detect_mutating_git_subcommand(command_str) {
                let verb = format!("git_{subcmd}");
                if !capabilities.allows_act_verb(&verb) {
                    return Err(HostError::CapabilityDenied {
                        kind: CapabilityKind::ActVerb,
                        target: verb,
                    });
                }
            }
        }

        if net_requested {
            if capabilities.network_hosts.is_empty() {
                return Err(HostError::CapabilityDenied {
                    kind: CapabilityKind::NetworkHost,
                    target: "shell".to_owned(),
                });
            }
            if let Some(ref req_hosts) = requested_hosts {
                for host_pat in req_hosts {
                    if !capabilities.covers_network_host_pattern(host_pat) {
                        return Err(HostError::CapabilityDenied {
                            kind: CapabilityKind::NetworkHost,
                            target: host_pat.clone(),
                        });
                    }
                }
            }
        }

        // 2. Resolve filesystem + network effect policies (strictest wins: Deny > Human > Auto).
        let fs_policy = match fs_mode {
            SandboxFsMode::ReadOnly => self
                .config
                .effective_shell_ro_approval(self.os_sandbox_available),
            SandboxFsMode::WritableOverlay => self.config.shell_rw_approval(is_fork),
        };

        let (net_policy, proxy_allowed_hosts) = if !net_requested {
            (ApprovalPolicy::Auto, None)
        } else if matches!(self.config.approval_for("shell"), ApprovalPolicy::Deny) {
            (ApprovalPolicy::Deny, None)
        } else if let Some(req_hosts) = requested_hosts {
            let all_in_auto = req_hosts.iter().all(|req| {
                !host_pattern_is_denied(req, &self.config.network.deny_hosts)
                    && self
                        .config
                        .network
                        .auto_hosts
                        .iter()
                        .any(|ah| basis_core::host_pattern_covers(ah, req).unwrap_or(false))
            });
            let policy = if all_in_auto {
                ApprovalPolicy::Auto
            } else {
                self.config.shell_net_approval()
            };
            (policy, Some(req_hosts))
        } else if !self.config.network.auto_hosts.is_empty() {
            (
                ApprovalPolicy::Auto,
                Some(self.config.network.auto_hosts.clone()),
            )
        } else {
            (
                self.config.shell_net_approval(),
                Some(capabilities.network_hosts.iter().cloned().collect()),
            )
        };

        let effective_policy = fs_policy.strictest(net_policy);
        self.enforce_approval_policy(effective_policy, &request.action, args)?;

        // 3. Execute inside OS sandbox (with host-owned localhost proxy when `net = true`).
        let overlay_dir = {
            let overlays = self.overlays.lock().map_err(|_| {
                HostError::InvalidArgument("overlay manager mutex poisoned".to_owned())
            })?;
            overlays.overlay_dir(&timeline)?.to_path_buf()
        };

        let shell_args = vec!["-c".to_owned(), command_str.to_owned()];
        let (out, blocked_hosts) = if let Some(allowed_hosts) = proxy_allowed_hosts {
            let proxy = HostNetworkProxy::start(ProxyPolicy {
                allowed_hosts,
                deny_hosts: self.config.network.deny_hosts.clone(),
                capabilities: capabilities.clone(),
                allow_loopback: self.config.network.allow_loopback,
            })?;
            let net_mode = SandboxNetMode::ProxyOnly { port: proxy.port() };
            let cmd_res = run_command_bounded(
                "/bin/sh",
                &shell_args,
                &overlay_dir,
                timeout_secs,
                self.sandbox_mode,
                true,
                fs_mode,
                net_mode,
            );
            let blocked = proxy.stop();
            (cmd_res?, blocked)
        } else {
            let out = run_command_bounded(
                "/bin/sh",
                &shell_args,
                &overlay_dir,
                timeout_secs,
                self.sandbox_mode,
                true,
                fs_mode,
                SandboxNetMode::Offline,
            )?;
            (out, Vec::new())
        };

        let mut obj = serde_json::Map::new();
        obj.insert(
            "stdout".to_owned(),
            serde_json::Value::String(String::from_utf8_lossy(&out.stdout).into_owned()),
        );
        obj.insert(
            "stderr".to_owned(),
            serde_json::Value::String(String::from_utf8_lossy(&out.stderr).into_owned()),
        );
        obj.insert("exit_code".to_owned(), json!(out.exit_code));
        if !blocked_hosts.is_empty() {
            obj.insert("blocked_hosts".to_owned(), json!(blocked_hosts));
        }

        let payload = serde_json::to_vec(&serde_json::Value::Object(obj))?;

        Ok(ActionOutput {
            key: Some("shell:output".to_owned()),
            payload,
        })
    }

    fn exec_scoped_action(
        &self,
        action_name: &str,
        args: &serde_json::Value,
        capabilities: &CapabilitySet,
    ) -> Result<ActionOutput, HostError> {
        let cfg = self
            .config
            .actions
            .get(action_name)
            .ok_or_else(|| HostError::ActionDenied {
                action: action_name.to_owned(),
            })?;

        if let Some((server, tool)) = cfg.parse_mcp_driver() {
            let result = {
                let mut mgr = self.mcp.lock().map_err(|_| {
                    HostError::McpError("MCP manager mutex poisoned".to_owned())
                })?;
                mgr.call_tool(server, tool, args.clone())?
            };
            let payload = serde_json::to_vec(&result)?;
            return Ok(ActionOutput {
                key: Some(format!("mcp:{action_name}")),
                payload,
            });
        }

        if cfg.network && capabilities.network_hosts.is_empty() {
            return Err(HostError::CapabilityDenied {
                kind: CapabilityKind::NetworkHost,
                target: action_name.to_owned(),
            });
        }

        let template = cfg.command.as_ref().ok_or_else(|| {
            HostError::ConfigInvalid(format!(
                "action '{action_name}' has neither a command template nor an MCP driver configured"
            ))
        })?;
        let rendered = substitute_argv_template(template, args)?;
        let Some((program, rest)) = rendered.split_first() else {
            return Err(HostError::ConfigInvalid(format!(
                "action '{action_name}' rendered empty command"
            )));
        };

        let timeline = self.current_timeline()?;
        let overlay_dir = {
            let overlays = self.overlays.lock().map_err(|_| {
                HostError::InvalidArgument("overlay manager mutex poisoned".to_owned())
            })?;
            overlays.overlay_dir(&timeline)?.to_path_buf()
        };

        let net_mode = if cfg.network {
            SandboxNetMode::Unrestricted
        } else {
            SandboxNetMode::Offline
        };
        let out = run_command_bounded(
            program,
            rest,
            &overlay_dir,
            cfg.effective_timeout_secs(),
            self.sandbox_mode,
            true,
            SandboxFsMode::WritableOverlay,
            net_mode,
        )?;

        let payload = serde_json::to_vec(&json!({
            "action": action_name,
            "stdout": String::from_utf8_lossy(&out.stdout),
            "stderr": String::from_utf8_lossy(&out.stderr),
            "exit_code": out.exit_code,
        }))?;

        Ok(ActionOutput {
            key: Some(format!("action:{action_name}")),
            payload,
        })
    }
}

impl ActionHandler for HostActionDriver {
    fn execute(
        &mut self,
        request: &ActionRequest,
        capabilities: &CapabilitySet,
    ) -> Result<ActionOutput, VmError> {
        self.execute_host(request, capabilities)
            .map_err(|err| err.into_vm_error("act"))
    }

    fn list_capabilities(
        &self,
        pattern: &str,
        capabilities: &CapabilitySet,
    ) -> Vec<CapabilitySchema> {
        let mut results = Vec::new();
        let mut seen = BTreeSet::new();

        let has_net_cap = !capabilities.network_hosts.is_empty();
        let effective_auto_hosts: Vec<&str> = self
            .config
            .network
            .auto_hosts
            .iter()
            .filter(|h| {
                capabilities.covers_network_host_pattern(h)
                    && !host_pattern_is_denied(h, &self.config.network.deny_hosts)
            })
            .map(String::as_str)
            .collect();
        let shell_net_possible = has_net_cap
            && (!effective_auto_hosts.is_empty()
                || !matches!(self.config.shell_net_approval(), ApprovalPolicy::Deny));
        let shell_desc = if !shell_net_possible {
            "Execute a bounded OS-sandboxed shell command (default mode=\"ro\", offline; mode=\"rw\" for workspace writes)".to_owned()
        } else if !effective_auto_hosts.is_empty() {
            format!(
                "Execute a bounded OS-sandboxed shell command (default mode=\"ro\"; net=true auto-allows: {}; pass hosts={{...}} for other hosts)",
                effective_auto_hosts.join(", ")
            )
        } else {
            "Execute a bounded OS-sandboxed shell command (default mode=\"ro\"; net=true available via host proxy)".to_owned()
        };

        let builtins: [(&str, String, serde_json::Value); 4] = [
            (
                "read_file",
                "Read file contents from the active workspace overlay".to_owned(),
                json!({ "path": "string", "offset?": "integer", "limit?": "integer" }),
            ),
            (
                "write_file",
                "Atomically write file contents inside the active workspace overlay".to_owned(),
                json!({ "path": "string", "content": "string" }),
            ),
            (
                "edit_file",
                "Exact string replacement inside a workspace file".to_owned(),
                json!({ "path": "string", "old_str": "string", "new_str": "string", "replace_all?": "boolean" }),
            ),
            (
                "shell",
                shell_desc,
                json!({
                    "cmd": "string",
                    "mode?": "\"ro\" | \"rw\"",
                    "net?": "boolean",
                    "hosts?": "string[]",
                    "timeout_secs?": "integer"
                }),
            ),
        ];

        for (name, desc, schema) in builtins {
            if capabilities.allows_act_verb(name) && capability_pattern_matches(pattern, name) {
                let policy = if name == "shell" {
                    self.config
                        .effective_shell_ro_approval(self.os_sandbox_available)
                } else {
                    self.config.approval_for(name)
                };
                let approval = approval_str(policy);
                seen.insert(name.to_owned());
                results.push(CapabilitySchema {
                    name: name.to_owned(),
                    description: desc,
                    args_schema: schema,
                    approval: approval.to_owned(),
                });
            }
        }

        for (action_name, cfg) in &self.config.actions {
            if seen.contains(action_name)
                || !capabilities.allows_act_verb(action_name)
                || !capability_pattern_matches(pattern, action_name)
            {
                continue;
            }
            if matches!(cfg.approval, ApprovalPolicy::Deny) {
                continue;
            }

            let (description, args_schema) = if let Some((server, tool)) = cfg.parse_mcp_driver() {
                let mcp_tool = self
                    .mcp
                    .lock()
                    .ok()
                    .and_then(|mut mgr| mgr.list_tools(server).ok())
                    .and_then(|tools| tools.into_iter().find(|t| t.name == tool));
                match mcp_tool {
                    Some(info) => (
                        cfg.description
                            .clone()
                            .filter(|d| !d.is_empty())
                            .unwrap_or(info.description),
                        info.input_schema,
                    ),
                    None => (
                        cfg.description
                            .clone()
                            .unwrap_or_else(|| format!("MCP tool mcp://{server}/{tool}")),
                        json!({ "type": "object" }),
                    ),
                }
            } else {
                let mut desc = cfg
                    .description
                    .clone()
                    .filter(|d| !d.is_empty())
                    .unwrap_or_else(|| format!("Configured host action '{action_name}'"));
                if cfg.network && !capabilities.network_hosts.is_empty() {
                    desc.push_str(" (network enabled)");
                }
                let schema = cfg
                    .command
                    .as_deref()
                    .map(extract_template_args_schema)
                    .unwrap_or_else(|| json!({ "type": "object" }));
                (desc, schema)
            };

            seen.insert(action_name.clone());
            results.push(CapabilitySchema {
                name: action_name.clone(),
                description,
                args_schema,
                approval: approval_str(cfg.approval).to_owned(),
            });
        }

        results
    }

    fn on_timeline_fork(&mut self, parent: &str, child: &str) -> Result<(), VmError> {
        let mut mgr = self.overlays.lock().map_err(|_| VmError::HostError {
            syscall: "fork".to_owned(),
            detail: "overlay manager mutex poisoned".to_owned(),
        })?;
        let _ = mgr
            .fork_overlay(parent, child)
            .map_err(|e| e.into_vm_error("fork"))?;
        Ok(())
    }

    fn on_timeline_checkout(&mut self, timeline: &str) -> Result<(), VmError> {
        self.set_active_timeline(timeline)
            .map_err(|e| e.into_vm_error("checkout"))
    }

    fn on_timeline_drop(&mut self, timeline: &str) -> Result<(), VmError> {
        let mut mgr = self.overlays.lock().map_err(|_| VmError::HostError {
            syscall: "drop_timeline".to_owned(),
            detail: "overlay manager mutex poisoned".to_owned(),
        })?;
        let _ = mgr
            .remove_overlay(timeline)
            .map_err(|e| e.into_vm_error("drop_timeline"))?;
        Ok(())
    }

    fn on_timeline_merge(&mut self, child: &str, target: &str) -> Result<(), VmError> {
        let mgr = self.overlays.lock().map_err(|_| VmError::HostError {
            syscall: "merge".to_owned(),
            detail: "overlay manager mutex poisoned".to_owned(),
        })?;
        let (Ok(child_dir), Ok(target_dir)) = (mgr.overlay_dir(child), mgr.overlay_dir(target))
        else {
            return Ok(());
        };
        if child_dir.join(".git").exists() && target_dir.join(".git").exists() {
            let _ = mgr
                .merge_overlay_patch(child, target)
                .map_err(|e| e.into_vm_error("merge"))?;
        }
        Ok(())
    }
}

fn extract_template_args_schema(template: &[String]) -> serde_json::Value {
    let mut fields = serde_json::Map::new();
    for token in template {
        let mut rest = token.as_str();
        while let Some(open) = rest.find('{') {
            let after_open = &rest[open + 1..];
            let Some(close) = after_open.find('}') else {
                break;
            };
            let key = &after_open[..close];
            if !key.is_empty() {
                fields.insert(key.to_owned(), json!("string"));
            }
            rest = &after_open[close + 1..];
        }
    }
    if fields.is_empty() {
        json!({ "type": "object" })
    } else {
        serde_json::Value::Object(fields)
    }
}

fn host_pattern_is_denied(requested_pat: &str, deny_hosts: &[String]) -> bool {
    deny_hosts
        .iter()
        .any(|deny| basis_core::host_pattern_covers(deny, requested_pat).unwrap_or(false))
}

fn approval_str(policy: ApprovalPolicy) -> &'static str {
    match policy {
        ApprovalPolicy::Auto => "auto",
        ApprovalPolicy::Human => "human",
        ApprovalPolicy::Deny => "deny",
    }
}

fn capability_pattern_matches(pattern: &str, name: &str) -> bool {
    let trimmed = pattern.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return true;
    }
    if let Some(prefix) = trimmed.strip_suffix(".*") {
        return name == prefix
            || name.starts_with(&format!("{prefix}."))
            || name.starts_with(&format!("{prefix}_"));
    }
    if let Some(prefix) = trimmed.strip_suffix('*') {
        return name.starts_with(prefix);
    }
    name == trimmed
}

/// Detects mutating `git` subcommands inside a shell command string so attenuated
/// child overlays cannot corrupt `.git` state via `shell`.
fn detect_mutating_git_subcommand(cmd: &str) -> Option<&'static str> {
    let mut tokens = cmd.split_whitespace().peekable();
    while let Some(tok) = tokens.next() {
        let clean = tok.trim_matches(|c: char| matches!(c, ';' | '&' | '|' | '(' | ')'));
        if clean == "git" || clean.ends_with("/git") {
            while let Some(&next) = tokens.peek() {
                if next == "-C" || next == "-c" || next == "--git-dir" || next == "--work-tree" {
                    let _ = tokens.next();
                    let _ = tokens.next();
                } else if next.starts_with('-') {
                    let _ = tokens.next();
                } else {
                    break;
                }
            }
            if let Some(sub) = tokens.next() {
                let sub = sub.trim_matches(|c: char| matches!(c, ';' | '&' | '|' | ')'));
                let matched = match sub {
                    "commit" => Some("commit"),
                    "reset" => Some("reset"),
                    "checkout" => Some("checkout"),
                    "push" => Some("push"),
                    "rebase" => Some("rebase"),
                    "merge" => Some("merge"),
                    "clean" => Some("clean"),
                    "switch" => Some("switch"),
                    "revert" => Some("revert"),
                    "cherry-pick" => Some("cherry_pick"),
                    _ => None,
                };
                if matched.is_some() {
                    return matched;
                }
            }
        }
    }
    None
}

/// Applies recorded [`FileMutation`]s to `store`, invoking [`BasisStore::update_observed`]
/// (or [`BasisStore::invalidate`] if the cell was already promoted) on any matching
/// `file:<path>` cells so downstream dependents cascade to `Stale`.
pub fn apply_file_mutations(
    store: &mut BasisStore,
    mutations: &[FileMutation],
) -> Result<Vec<CellId>, HostError> {
    let active_timeline = store.active_timeline().name().to_owned();
    let mut invalidated = Vec::new();
    for m in mutations {
        if m.timeline != active_timeline {
            continue;
        }
        let key = format!("file:{}", m.relative_path);
        let matching = store.query(&QueryFilter::key_prefix(&key))?;
        for cell in matching {
            if cell.key() != Some(key.as_str()) {
                continue;
            }
            match cell.provenance() {
                Provenance::Observed => {
                    if let Ok(existing_blob) = store.read_blob(cell.payload_ref()) {
                        if extract_observed_blake3(&existing_blob) == Some(m.blake3) {
                            continue;
                        }
                    }
                    let (_, stale_deps) = store.update_observed(cell.id(), &m.new_content)?;
                    invalidated.extend(stale_deps);
                }
                Provenance::Verified | Provenance::Inferred => {
                    if let Ok(existing_blob) = store.read_blob(cell.payload_ref()) {
                        if extract_observed_blake3(&existing_blob) == Some(m.blake3) {
                            continue;
                        }
                    }
                    let stale = store.invalidate(cell.id())?;
                    invalidated.extend(stale);
                }
                Provenance::Asserted | Provenance::Stale => {}
            }
        }
    }
    Ok(invalidated)
}

fn extract_observed_blake3(stored_blob: &[u8]) -> Option<Hash> {
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(stored_blob) {
        if let Some(hex) = val.get("blake3").and_then(serde_json::Value::as_str) {
            if let Ok(parsed) = hex.parse::<Hash>() {
                return Some(parsed);
            }
        }
    }
    Some(Hash::of(stored_blob))
}

fn format_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn require_str_arg<'a>(args: &'a serde_json::Value, field: &str) -> Result<&'a str, HostError> {
    args.get(field)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            HostError::InvalidArgument(format!("missing required string argument '{field}'"))
        })
}

fn opt_usize_arg(args: &serde_json::Value, field: &str) -> Result<Option<usize>, HostError> {
    match args.get(field) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| {
                HostError::InvalidArgument(format!("argument '{field}' must be a non-negative integer"))
            }),
    }
}

fn opt_bool_arg(args: &serde_json::Value, field: &str) -> Result<Option<bool>, HostError> {
    match args.get(field) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => v.as_bool().map(Some).ok_or_else(|| {
            HostError::InvalidArgument(format!("argument '{field}' must be a boolean"))
        }),
    }
}

fn atomic_write_file(dest: &Path, bytes: &[u8]) -> Result<(), HostError> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let existing_perms = fs::metadata(dest).ok().map(|m| m.permissions());

    let seq = ATOMIC_WRITE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("basis_file");
    let tmp_path = dest.with_file_name(format!(".{file_name}.tmp.{pid}.{seq}"));

    let write_res = (|| -> Result<(), HostError> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        if let Some(perms) = existing_perms {
            f.set_permissions(perms)?;
        }
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}
