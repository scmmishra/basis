use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use basis_core::{
    Budget, BudgetReservation, BudgetResource, BudgetSpend, CapabilitySet, Cell, CellId, CoreError,
    Hash, Provenance, Timeline,
};
use basis_host::{
    apply_file_mutations, BasisConfig, FileFingerprint, HostActionDriver, HostError,
    HostOracleRunner, McpManager, OverlayManager, PatchMergeReport, ShellSandboxMode,
};

static CHILD_STORE_COUNTER: AtomicU64 = AtomicU64::new(0);
use basis_store::{BasisStore, BlobStore, QueryFilter};
use basis_vm::{
    BasisVm, HostCallbacks, SpawnHandle, SpawnHandler, SpawnRequest, SyscallRecord, TurnOutcome,
    VmConfig, VmError,
};

use crate::audit::{AuditEntry, AuditLog, AuditOutcomeSummary};
use crate::events::{PinnedLensSummary, RuntimeEvent, ViewportSummary};
use crate::llm::{extract_luau_block, LlmClient, TokenUsage};
use crate::projection::{
    format_projected_slice, load_projection_rules, match_projection_rules, ProjectionRule,
    TurnSignals, DEFAULT_MAX_PROJECTION_BYTES,
};
use crate::viewport::{
    estimate_tokens, render_viewport_with_cell_threshold, DynamicTurnInput, RenderedViewport,
    ShellNetworkState, ViewportState,
};
use crate::RuntimeError;

/// Outcome of executing a single [`BasisRuntime::step_turn`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepOutcome {
    /// Agent emitted prose via `reply(text)` and pauses for the next human message.
    Reply {
        messages: Vec<String>,
        usage: TokenUsage,
        usd_cents: u64,
        audit_entry: AuditEntry,
    },
    /// Agent terminated the timeline loop via `done(summary)`.
    Done {
        summary: String,
        cell: Box<Cell>,
        usage: TokenUsage,
        usd_cents: u64,
        audit_entry: AuditEntry,
    },
    /// Turn completed without `reply` or `done`; caller should loop to the next turn.
    Continue {
        usage: TokenUsage,
        usd_cents: u64,
        audit_entry: AuditEntry,
    },
    /// A `basis.toml` `approval = "human"` action paused execution for human `[y/N]` confirmation.
    ApprovalRequired {
        action: String,
        args: serde_json::Value,
        pending_script: String,
        usage: TokenUsage,
        usd_cents: u64,
        audit_entry: AuditEntry,
    },
}

#[derive(Debug, Clone)]
struct PendingApproval {
    action: String,
    args: serde_json::Value,
    approved_calls: Vec<(String, serde_json::Value)>,
    script: String,
    viewport_hash: Hash,
}

/// Configuration bundle for constructing a [`BasisRuntime`].
#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub store_root: PathBuf,
    pub workspace_root: PathBuf,
    pub config_base_dir: PathBuf,
    /// Optional explicit directory for `.basis/projections/*.md` rules
    /// (defaults to `store_root.join("projections")`).
    pub projections_dir: Option<PathBuf>,
    pub basis_config: BasisConfig,
    pub vm_config: VmConfig,
    pub sandbox_mode: ShellSandboxMode,
}

/// Read–Eval–Render kernel runtime wiring `basis-store`, `basis-vm`, `basis-host`,
/// and an async [`LlmClient`].
pub struct BasisRuntime<L: LlmClient + 'static> {
    llm: Arc<L>,
    store: BasisStore,
    config: BasisConfig,
    workspace_root: PathBuf,
    config_base_dir: PathBuf,
    projections_dir: PathBuf,
    projection_rules: Vec<ProjectionRule>,
    overlays: Arc<Mutex<OverlayManager>>,
    active_timeline: Arc<Mutex<String>>,
    sandbox_mode: ShellSandboxMode,
    mcp: Arc<Mutex<McpManager>>,
    file_fingerprints: BTreeMap<CellId, (FileFingerprint, Hash)>,
    vm: BasisVm,
    budget: Budget,
    viewport: ViewportState,
    audit_log: AuditLog,
    turn_number: u64,
    cumulative_input_tokens: u64,
    cumulative_cache_read_tokens: u64,
    last_turn_error: Option<String>,
    last_turn_touched_paths: Vec<String>,
    last_turn_invoked_actions: Vec<String>,
    blind_parse_guard_fired: bool,
    recent_observed_or_stale: Vec<CellId>,
    latest_asserted: Vec<CellId>,
    pending_approval: Option<PendingApproval>,
    event_tx: Option<tokio::sync::mpsc::UnboundedSender<RuntimeEvent>>,
}

impl<L: LlmClient + 'static> BasisRuntime<L> {
    /// Opens or initializes a [`BasisRuntime`] using `root_timeline` when creating a new store.
    pub fn open(
        runtime_cfg: RuntimeConfig,
        root_timeline: Timeline,
        llm: Arc<L>,
    ) -> Result<Self, RuntimeError> {
        let store = BasisStore::open_with_root(&runtime_cfg.store_root, root_timeline)?;
        let overlays_root = runtime_cfg.store_root.join("overlays");
        let mut overlays = OverlayManager::new(&overlays_root, &runtime_cfg.workspace_root)?;
        let active_name = store.active_timeline().name().to_owned();
        if active_name != "main" {
            if store.active_timeline().parent().is_none() {
                // Spawned child runtime whose root timeline is named after the child
                // binds directly to its assigned `workspace_root` (its overlay dir).
                overlays.register_timeline(&active_name, &runtime_cfg.workspace_root)?;
            } else if overlays.overlay_dir(&active_name).is_err() {
                return Err(RuntimeError::Host(HostError::OverlayNotFound(active_name)));
            }
        }
        let budget = *store.active_timeline().budget();
        let audit_log = AuditLog::new(runtime_cfg.store_root.join("audit.jsonl"));
        let existing_audit = audit_log.read_all()?;
        let existing_turns = existing_audit.iter().map(|e| e.turn).max().unwrap_or(0);
        let cumulative_input_tokens: u64 = existing_audit
            .iter()
            .map(|e| {
                e.usage
                    .input_tokens
                    .saturating_add(e.usage.cache_creation_input_tokens)
                    .saturating_add(e.usage.cache_read_input_tokens)
            })
            .sum();
        let cumulative_cache_read_tokens: u64 = existing_audit
            .iter()
            .map(|e| e.usage.cache_read_input_tokens)
            .sum();

        let mcp = Arc::new(Mutex::new(McpManager::new(
            runtime_cfg.basis_config.mcp_servers.clone(),
        )));
        let projections_dir = runtime_cfg
            .projections_dir
            .unwrap_or_else(|| runtime_cfg.store_root.join("projections"));
        let projection_rules = load_projection_rules(&projections_dir)?;
        let viewport = load_persisted_viewport_state(&runtime_cfg.store_root)?;

        Ok(Self {
            llm,
            store,
            config: runtime_cfg.basis_config,
            workspace_root: runtime_cfg.workspace_root,
            config_base_dir: runtime_cfg.config_base_dir,
            projections_dir,
            projection_rules,
            overlays: Arc::new(Mutex::new(overlays)),
            active_timeline: Arc::new(Mutex::new(active_name)),
            sandbox_mode: runtime_cfg.sandbox_mode,
            mcp,
            file_fingerprints: BTreeMap::new(),
            vm: BasisVm::new(runtime_cfg.vm_config),
            budget,
            viewport,
            audit_log,
            turn_number: existing_turns,
            cumulative_input_tokens,
            cumulative_cache_read_tokens,
            last_turn_error: None,
            last_turn_touched_paths: Vec::new(),
            last_turn_invoked_actions: Vec::new(),
            blind_parse_guard_fired: false,
            recent_observed_or_stale: Vec::new(),
            latest_asserted: Vec::new(),
            pending_approval: None,
            event_tx: None,
        })
    }

    /// Returns a read-only reference to the underlying [`BasisStore`].
    #[must_use]
    pub const fn store(&self) -> &BasisStore {
        &self.store
    }

    /// Returns a mutable reference to the underlying [`BasisStore`].
    #[must_use]
    pub fn store_mut(&mut self) -> &mut BasisStore {
        &mut self.store
    }

    /// Returns the runtime's tracked [`Budget`].
    #[must_use]
    pub const fn budget(&self) -> &Budget {
        &self.budget
    }

    /// Returns a reference to the [`ViewportState`].
    #[must_use]
    pub const fn viewport_state(&self) -> &ViewportState {
        &self.viewport
    }

    /// Returns a mutable reference to the [`ViewportState`] for pinning/unpinning lenses.
    #[must_use]
    pub fn viewport_state_mut(&mut self) -> &mut ViewportState {
        &mut self.viewport
    }

    /// Returns a reference to the [`AuditLog`].
    #[must_use]
    pub const fn audit_log(&self) -> &AuditLog {
        &self.audit_log
    }

    /// Attaches (or clears) a [`tokio::sync::mpsc::UnboundedSender`] to receive decoupled
    /// [`RuntimeEvent`] notifications during [`BasisRuntime::step_turn`].
    ///
    /// When attached, human-gated actions are resolved inline via
    /// [`RuntimeEvent::ApprovalRequested`] instead of returning early from `step_turn()`.
    pub fn set_event_sender(
        &mut self,
        tx: Option<tokio::sync::mpsc::UnboundedSender<RuntimeEvent>>,
    ) {
        self.event_tx = tx;
    }

    fn emit_event(&self, event: RuntimeEvent) {
        if let Some(ref tx) = self.event_tx {
            let _ = tx.send(event);
        }
    }

    /// Computes a read-only [`ViewportSummary`] of the active timeline, spend, cache
    /// hit rate, and pinned lenses (without mutating store state or invoking the LLM).
    pub fn viewport_summary(&self) -> Result<ViewportSummary, RuntimeError> {
        let active = self.store.active_timeline();
        let caps = active.capabilities();
        let readonly = !caps.act_verbs.iter().any(|v| v != "read_file") && caps.oracles.is_empty();

        let pinned_cells = self.viewport.resolved_pinned_cells(&self.store)?;
        let mut pins = Vec::with_capacity(pinned_cells.len());
        let mut pinned_tokens = 0usize;
        for cell in pinned_cells {
            let payload = self.store.read_blob(cell.payload_ref())?;
            let key = cell
                .key()
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| cell.id().to_string());
            let est = estimate_tokens(payload.len() + key.len() + 64);
            pinned_tokens = pinned_tokens.saturating_add(est);
            pins.push(PinnedLensSummary {
                key,
                cell_id: cell.id(),
                provenance: cell.provenance(),
                estimated_tokens: est,
            });
        }
        pins.sort_by(|a, b| a.key.cmp(&b.key).then_with(|| a.cell_id.cmp(&b.cell_id)));

        let cache_hit_pct = self
            .cumulative_cache_read_tokens
            .saturating_mul(100)
            .checked_div(self.cumulative_input_tokens)
            .map(|pct| pct.min(100) as u8);

        let budget_tokens = self.config.llm.viewport_token_budget;
        Ok(ViewportSummary {
            timeline: active.name().to_owned(),
            readonly,
            turn: self.turn_number,
            total_usd_cents: self.budget.spent_usd_cents(),
            cache_hit_pct,
            remaining_tokens: self.budget.remaining_tokens(),
            pinned_tokens,
            viewport_token_budget: budget_tokens,
            is_overflow: pinned_tokens > budget_tokens,
            pins,
        })
    }

    /// Returns the expanded content of all currently pinned lenses `(key, cell, text, tokens)`
    /// for on-demand inspection (e.g. `/pins` in `basis-tui`).
    pub fn expanded_pinned_lenses(&self) -> Result<Vec<(String, Cell, String, usize)>, RuntimeError> {
        let pinned_cells = self.viewport.resolved_pinned_cells(&self.store)?;
        let mut out = Vec::with_capacity(pinned_cells.len());
        for cell in pinned_cells {
            let payload = self.store.read_blob(cell.payload_ref())?;
            let text = String::from_utf8_lossy(&payload).into_owned();
            let key = cell
                .key()
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| cell.id().to_string());
            let est = estimate_tokens(payload.len() + key.len() + 64);
            out.push((key, cell, text, est));
        }
        out.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.id().cmp(&b.1.id())));
        Ok(out)
    }

    /// Directly unpins a lens by logical key or [`CellId`] string without spending an LLM turn.
    pub fn unpin_by_key_or_id(&mut self, target: &str) -> Result<bool, RuntimeError> {
        let trimmed = target.trim();
        if trimmed.is_empty() {
            return Ok(false);
        }

        let mut removed = self.viewport.unpin_key(trimmed);
        if let Ok(cid) = CellId::from_str(trimmed) {
            if self.viewport.unpin_id(cid) {
                removed = true;
            }
        }

        // Also remove any explicit CellId pins whose cell has a matching logical key.
        let matching_ids: Vec<CellId> = self
            .viewport
            .resolved_pinned_cells(&self.store)?
            .into_iter()
            .filter(|c| c.key() == Some(trimmed) || c.id().to_string() == trimmed)
            .map(|c| c.id())
            .collect();
        for cid in matching_ids {
            if self.viewport.unpin_id(cid) {
                removed = true;
            }
        }
        if removed {
            self.persist_viewport_state()?;
        }
        Ok(removed)
    }

    fn persist_viewport_state(&self) -> Result<(), RuntimeError> {
        if self.store.is_ephemeral_mode() {
            return Ok(());
        }
        save_persisted_viewport_state(self.store.root(), &self.viewport)
    }

    /// Returns the `(turn, script, syscalls)` from the most recent audited Luau turn, if any.
    pub fn last_turn_script_and_syscalls(
        &self,
    ) -> Result<Option<(u64, String, Vec<SyscallRecord>)>, RuntimeError> {
        let entries = self.audit_log.read_all()?;
        for entry in entries.into_iter().rev() {
            if let Some(script) = entry.script {
                return Ok(Some((entry.turn, script, entry.syscalls)));
            }
        }
        Ok(None)
    }

    /// Checks out `"main"`, optionally resetting `"main"`'s session [`Budget`], and
    /// synchronizes the runtime's cached active timeline and budget.
    pub fn checkout_root(&mut self, reset_budget: Option<Budget>) -> Result<(), RuntimeError> {
        if let Some(fresh_budget) = reset_budget {
            self.store.reset_root_budget(fresh_budget)?;
        }
        self.store.checkout("main")?;
        {
            let mut active = self.active_timeline.lock().map_err(|_| {
                RuntimeError::Config("active timeline mutex poisoned".to_owned())
            })?;
            *active = "main".to_owned();
        }
        self.budget = *self.store.active_timeline().budget();
        Ok(())
    }

    /// Forks an attenuated child timeline from the active timeline and checks it out
    /// ephemerally for the current session.
    ///
    /// For strictly read-only capabilities (only `read_file` and no oracles), binds
    /// directly to `workspace_root` with zero directory copying so live disk edits remain
    /// visible and no leftover overlay directories accumulate.
    pub fn enter_attenuated_session(
        &mut self,
        name: &str,
        requested_caps: &CapabilitySet,
    ) -> Result<(), RuntimeError> {
        let parent_name = self.store.active_timeline().name().to_owned();
        let child_timeline =
            self.store
                .fork_attenuated(name, requested_caps, self.budget.remaining())?;
        let is_readonly_caps = !requested_caps.act_verbs.iter().any(|v| v != "read_file")
            && requested_caps.oracles.is_empty();
        {
            let mut mgr = self.overlays.lock().map_err(|_| {
                RuntimeError::Config("overlay manager mutex poisoned".to_owned())
            })?;
            if is_readonly_caps {
                let _ = mgr.register_timeline(child_timeline.name(), &self.workspace_root)?;
            } else {
                let _ = mgr.fork_overlay(&parent_name, child_timeline.name())?;
            }
        }
        self.store.set_ephemeral_mode(true);
        self.store.checkout_ephemeral(child_timeline.name())?;
        {
            let mut active = self.active_timeline.lock().map_err(|_| {
                RuntimeError::Config("active timeline mutex poisoned".to_owned())
            })?;
            *active = child_timeline.name().to_owned();
        }
        self.budget = *child_timeline.budget();
        Ok(())
    }

    /// Merges file edits from a child overlay into the active timeline's overlay using a
    /// `.git`-safe unified patch (`git diff` + `git apply`).
    pub fn merge_child_overlay_patch(
        &self,
        child_timeline: &str,
    ) -> Result<PatchMergeReport, RuntimeError> {
        let target = self.store.active_timeline().name().to_owned();
        let mgr = self.overlays.lock().map_err(|_| {
            RuntimeError::Config("overlay manager mutex poisoned".to_owned())
        })?;
        Ok(mgr.merge_overlay_patch(child_timeline, &target)?)
    }

    /// Inspects all file-backed `Observed` cells (`file:<path>`) on the active timeline
    /// against the active workspace overlay using `stat` (`mtime` + `size`) with BLAKE3 fallback.
    ///
    /// Any out-of-band external disk edit, deletion, or unresolvable path (e.g. dangling
    /// symlink / `ENOTDIR`) fires `BasisStore::update_observed` / `BasisStore::invalidate`,
    /// cascading `Stale` to downstream dependents and surfacing affected cells in the next
    /// Viewport's Dynamic Turn State.
    pub fn check_external_disk_mutations(&mut self) -> Result<Vec<CellId>, RuntimeError> {
        let active_name = self.store.active_timeline().name().to_owned();
        let file_cells = self.store.query(&QueryFilter::key_prefix("file:"))?;
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let mut cascaded_ids = Vec::new();
        let mut seen: BTreeSet<CellId> = self.recent_observed_or_stale.iter().copied().collect();

        for cell in file_cells {
            if cell.provenance() != Provenance::Observed {
                continue;
            }
            let Some(key) = cell.key() else {
                continue;
            };
            let Some(rel_path) = key.strip_prefix("file:") else {
                continue;
            };

            let stat_res = {
                let mgr = self.overlays.lock().map_err(|_| {
                    RuntimeError::Config("overlay manager mutex poisoned".to_owned())
                })?;
                mgr.stat_file(&active_name, rel_path)
            };

            let fp = match stat_res {
                Ok(Some(fp)) => fp,
                Ok(None) => {
                    self.file_fingerprints.remove(&cell.id());
                    let invalidated = self.store.invalidate(cell.id())?;
                    for cid in invalidated {
                        if seen.insert(cid) {
                            self.recent_observed_or_stale.push(cid);
                        }
                        cascaded_ids.push(cid);
                    }
                    continue;
                }
                Err(err) if is_missing_or_escaped_host_err(&err) => {
                    // Deleted externally, replaced with dangling/escaping symlink, or parent
                    // replaced with a file -> invalidate Observed cell + cascade Stale instead
                    // of bricking subsequent turns.
                    self.file_fingerprints.remove(&cell.id());
                    let invalidated = self.store.invalidate(cell.id())?;
                    for cid in invalidated {
                        if seen.insert(cid) {
                            self.recent_observed_or_stale.push(cid);
                        }
                        cascaded_ids.push(cid);
                    }
                    continue;
                }
                Err(err) => return Err(RuntimeError::Host(err)),
            };

            // Fast path: unchanged mtime+size strictly older than current second skips BLAKE3.
            let can_skip_hash = self
                .file_fingerprints
                .get(&cell.id())
                .is_some_and(|(prev_fp, _)| *prev_fp == fp && fp.mtime_secs < now_secs);
            if can_skip_hash {
                continue;
            }

            let read_res = {
                let mgr = self.overlays.lock().map_err(|_| {
                    RuntimeError::Config("overlay manager mutex poisoned".to_owned())
                })?;
                mgr.read_file_bytes(&active_name, rel_path)
            };
            let disk_bytes = match read_res {
                Ok(Some(bytes)) => bytes,
                Ok(None) => {
                    self.file_fingerprints.remove(&cell.id());
                    let invalidated = self.store.invalidate(cell.id())?;
                    for cid in invalidated {
                        if seen.insert(cid) {
                            self.recent_observed_or_stale.push(cid);
                        }
                        cascaded_ids.push(cid);
                    }
                    continue;
                }
                Err(err) if is_missing_or_escaped_host_err(&err) => {
                    self.file_fingerprints.remove(&cell.id());
                    let invalidated = self.store.invalidate(cell.id())?;
                    for cid in invalidated {
                        if seen.insert(cid) {
                            self.recent_observed_or_stale.push(cid);
                        }
                        cascaded_ids.push(cid);
                    }
                    continue;
                }
                Err(err) => return Err(RuntimeError::Host(err)),
            };

            let actual_hash = Hash::of(&disk_bytes);
            let stored_blob = self.store.read_blob(cell.payload_ref())?;
            let expected_hash = extract_observed_file_hash(&stored_blob);

            if actual_hash != expected_hash {
                let new_payload = build_updated_file_payload(rel_path, &stored_blob, &disk_bytes, actual_hash)?;
                let (updated, stale_deps) = self.store.update_observed(cell.id(), &new_payload)?;
                self.file_fingerprints
                    .insert(updated.id(), (fp, actual_hash));
                if seen.insert(updated.id()) {
                    self.recent_observed_or_stale.push(updated.id());
                }
                for dep_id in stale_deps {
                    if seen.insert(dep_id) {
                        self.recent_observed_or_stale.push(dep_id);
                    }
                    cascaded_ids.push(dep_id);
                }
            } else {
                self.file_fingerprints.insert(cell.id(), (fp, actual_hash));
            }
        }

        Ok(cascaded_ids)
    }

    /// Writes a human user prompt into the active timeline as an `Asserted` cell
    /// and stages it in the dynamic turn state for the next turn.
    pub fn submit_user_message(&mut self, text: &str) -> Result<Cell, RuntimeError> {
        let key = format!("user:turn-{}", self.turn_number + 1);
        let cell = self.store.put_asserted(Some(key.clone()), text.as_bytes())?;
        self.viewport.record_key_latest(key, cell.id());
        self.latest_asserted = vec![cell.id()];
        self.blind_parse_guard_fired = false;
        self.last_turn_touched_paths.clear();
        self.last_turn_invoked_actions.clear();
        Ok(cell)
    }

    /// Renders the current Viewport without invoking the LLM.
    pub fn render_current_viewport(&self) -> Result<RenderedViewport, RuntimeError> {
        let active_name = self.store.active_timeline().name().to_owned();
        let caps = self.store.active_timeline().capabilities();
        let has_net_cap = !caps.network_hosts.is_empty();
        let effective_auto_hosts: Vec<String> = self
            .config
            .network
            .auto_hosts
            .iter()
            .filter(|h| {
                caps.covers_network_host_pattern(h)
                    && !self
                        .config
                        .network
                        .deny_hosts
                        .iter()
                        .any(|d| basis_core::host_pattern_covers(d, h).unwrap_or(false))
            })
            .cloned()
            .collect();
        let shell_net_allowed = has_net_cap
            && (!effective_auto_hosts.is_empty()
                || !matches!(
                    self.config.shell_net_approval(),
                    basis_host::ApprovalPolicy::Deny
                ));
        let shell_network = if !shell_net_allowed {
            ShellNetworkState::Off
        } else if !effective_auto_hosts.is_empty() {
            ShellNetworkState::Hosts(effective_auto_hosts)
        } else {
            ShellNetworkState::All
        };
        let extra_actions: Vec<String> = self
            .config
            .actions
            .iter()
            .filter(|(name, cfg)| {
                !matches!(
                    name.as_str(),
                    "read_file" | "write_file" | "edit_file" | "shell"
                ) && !matches!(cfg.approval, basis_host::ApprovalPolicy::Deny)
                    && caps.allows_act_verb(name)
            })
            .map(|(name, cfg)| {
                if cfg.parse_mcp_driver().is_some() {
                    format!("{name}(mcp)")
                } else if cfg.network && has_net_cap {
                    format!("{name}(net)")
                } else {
                    name.clone()
                }
            })
            .collect();

        let projected_slice = if self.projection_rules.is_empty() {
            String::new()
        } else {
            let active_workspace = self
                .overlays
                .lock()
                .ok()
                .and_then(|mgr| mgr.overlay_dir(&active_name).ok().map(PathBuf::from))
                .unwrap_or_else(|| self.workspace_root.clone());

            let user_prompt_owned = self.latest_asserted.last().and_then(|&cid| {
                let cell = self.store.peek(cid)?;
                let bytes = self.store.read_blob(cell.payload_ref()).ok()?;
                Some(String::from_utf8_lossy(&bytes).into_owned())
            });

            let mut touched_set: BTreeSet<String> =
                self.last_turn_touched_paths.iter().cloned().collect();
            for cell in self.viewport.resolved_pinned_cells(&self.store)? {
                if let Some(key) = cell.key() {
                    if let Some(rel) = key.strip_prefix("file:") {
                        touched_set.insert(rel.to_owned());
                    }
                }
            }
            let touched_paths: Vec<String> = touched_set.into_iter().collect();

            let signals = TurnSignals {
                workspace_root: &active_workspace,
                user_prompt: user_prompt_owned.as_deref(),
                touched_paths: &touched_paths,
                invoked_actions: &self.last_turn_invoked_actions,
                last_error: self.last_turn_error.as_deref(),
            };
            let matched = match_projection_rules(&self.projection_rules, &signals);
            format_projected_slice(&matched, DEFAULT_MAX_PROJECTION_BYTES)
        };

        let dynamic = DynamicTurnInput {
            turn_number: self.turn_number + 1,
            budget: &self.budget,
            recent_observed_or_stale: &self.recent_observed_or_stale,
            latest_asserted: &self.latest_asserted,
            last_turn_error: self.last_turn_error.as_deref(),
            shell_network,
            extra_actions: &extra_actions,
            projected_slice: &projected_slice,
        };
        render_viewport_with_cell_threshold(
            &self.store,
            &self.viewport,
            &dynamic,
            self.config.llm.viewport_token_budget,
            self.config.llm.max_pinned_cell_tokens,
        )
    }

    /// Executes one full Read–Eval–Render turn:
    /// 1. Check pinned file-backed `Observed` cells for external disk mutations (`stat` + BLAKE3).
    /// 2. Render Viewport (3 deterministic sections + Overflow Manifest / Lens Hygiene).
    /// 3. Call the configured [`LlmClient`] (e.g. Anthropic Messages API).
    /// 4. Debit token/USD/wall_secs/turn spend and enforce [`Budget::check_limit`].
    /// 5. Extract the single ```lua block (or inject a protocol correction).
    /// 6. Snapshot active overlay and evaluate synchronously in `BasisVm::eval_turn_with_trace()`.
    ///    On unhandled Luau errors, roll back partial disk writes and inject `last_turn_error`.
    /// 7. Pin an audit snapshot and append an [`AuditEntry`].
    pub async fn step_turn(&mut self) -> Result<StepOutcome, RuntimeError> {
        if let Err(err) = self.budget.check_limit() {
            let rt_err = RuntimeError::Core(err);
            self.emit_event(RuntimeEvent::TurnError(rt_err.to_string()));
            return Err(rt_err);
        }
        if self.budget.remaining_turns() == 0 {
            let rt_err = RuntimeError::Core(CoreError::BudgetExceeded {
                resource: BudgetResource::Turns,
                spent: self.budget.spent_turns(),
                limit: self.budget.max_turns(),
            });
            self.emit_event(RuntimeEvent::TurnError(rt_err.to_string()));
            return Err(rt_err);
        }
        if self.budget.remaining_tokens() == 0 {
            let rt_err = RuntimeError::Core(CoreError::BudgetExceeded {
                resource: BudgetResource::Tokens,
                spent: self.budget.spent_tokens(),
                limit: self.budget.max_tokens(),
            });
            self.emit_event(RuntimeEvent::TurnError(rt_err.to_string()));
            return Err(rt_err);
        }

        if let Err(err) = self.check_external_disk_mutations() {
            self.emit_event(RuntimeEvent::TurnError(err.to_string()));
            return Err(err);
        }

        let turn_start = Instant::now();
        let rendered = match self.render_current_viewport() {
            Ok(r) => r,
            Err(err) => {
                self.emit_event(RuntimeEvent::TurnError(err.to_string()));
                return Err(err);
            }
        };
        self.turn_number += 1;

        let active_name = self.store.active_timeline().name().to_owned();
        self.emit_event(RuntimeEvent::TurnStarted {
            turn: self.turn_number,
            timeline: active_name,
        });
        if let Ok(summary) = self.viewport_summary() {
            self.emit_event(RuntimeEvent::ViewportUpdated(summary));
        }

        let response = match self.llm.complete(&rendered).await {
            Ok(resp) => resp,
            Err(err) => {
                self.emit_event(RuntimeEvent::TurnError(err.to_string()));
                return Err(err);
            }
        };
        let usage = response.usage;
        let usd_cents = usage.estimate_usd_cents(&response.model);
        let wall_secs = turn_start.elapsed().as_secs();

        self.cumulative_input_tokens = self
            .cumulative_input_tokens
            .saturating_add(usage.input_tokens)
            .saturating_add(usage.cache_creation_input_tokens)
            .saturating_add(usage.cache_read_input_tokens);
        self.cumulative_cache_read_tokens = self
            .cumulative_cache_read_tokens
            .saturating_add(usage.cache_read_input_tokens);

        let spend_res = self.budget.record_spend(BudgetSpend {
            tokens: usage.total_tokens(),
            usd_cents,
            wall_secs,
            turns: 1,
        });
        let _ = self.store.set_active_budget(self.budget);
        if let Err(err) = spend_res {
            let _ = self.record_audit(
                rendered.viewport_hash,
                None,
                Vec::new(),
                Vec::new(),
                usage,
                usd_cents,
                AuditOutcomeSummary::Error {
                    message: err.to_string(),
                },
            );
            let rt_err = RuntimeError::Core(err);
            self.emit_event(RuntimeEvent::TurnError(rt_err.to_string()));
            return Err(rt_err);
        }

        let script = match extract_luau_block(&response.raw_text) {
            Ok(script) => script,
            Err(RuntimeError::ProtocolError(msg)) => {
                self.last_turn_error = Some(msg.clone());
                let audit_entry = self.record_audit(
                    rendered.viewport_hash,
                    None,
                    Vec::new(),
                    Vec::new(),
                    usage,
                    usd_cents,
                    AuditOutcomeSummary::Error { message: msg.clone() },
                )?;
                let outcome = StepOutcome::Continue {
                    usage,
                    usd_cents,
                    audit_entry,
                };
                self.emit_event(RuntimeEvent::TurnError(msg));
                if let Ok(summary) = self.viewport_summary() {
                    self.emit_event(RuntimeEvent::ViewportUpdated(summary));
                }
                self.emit_event(RuntimeEvent::TurnFinished {
                    outcome: Box::new(outcome.clone()),
                    usage,
                    remaining_budget: self.budget,
                });
                return Ok(outcome);
            }
            Err(err) => {
                self.emit_event(RuntimeEvent::TurnError(err.to_string()));
                return Err(err);
            }
        };

        let mut outcome = match self.execute_script_turn(
            script,
            rendered.viewport_hash,
            usage,
            usd_cents,
            Vec::new(),
        ) {
            Ok(o) => o,
            Err(err) => {
                self.emit_event(RuntimeEvent::TurnError(err.to_string()));
                return Err(err);
            }
        };

        let mut emitted_syscalls = 0usize;
        if let Some(tx) = self.event_tx.clone() {
            loop {
                match &outcome {
                    StepOutcome::ApprovalRequired {
                        action,
                        args,
                        audit_entry,
                        ..
                    } => {
                        // Emit any newly completed syscalls prior to the paused gated action.
                        let completed_len = audit_entry.syscalls.len().saturating_sub(1);
                        for rec in audit_entry
                            .syscalls
                            .iter()
                            .take(completed_len)
                            .skip(emitted_syscalls)
                        {
                            let _ = tx.send(RuntimeEvent::SyscallCompleted(rec.clone()));
                        }
                        emitted_syscalls = emitted_syscalls.max(completed_len);

                        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
                        if tx
                            .send(RuntimeEvent::ApprovalRequested {
                                action: action.clone(),
                                args: args.clone(),
                                reply_tx,
                            })
                            .is_err()
                        {
                            // Subscriber disappeared: surface ApprovalRequired to caller cleanly.
                            return Ok(outcome);
                        }

                        match reply_rx.await {
                            Ok(true) => {
                                outcome = match self.approve_pending_action() {
                                    Ok(next) => next,
                                    Err(err) => {
                                        let _ = tx.send(RuntimeEvent::TurnError(err.to_string()));
                                        return Err(err);
                                    }
                                };
                            }
                            Ok(false) | Err(_) => {
                                let denied_action = action.clone();
                                let audit_entry = audit_entry.clone();
                                self.reject_pending_action("denied by user")?;
                                let _ = tx.send(RuntimeEvent::TurnError(format!(
                                    "Action '{denied_action}' denied by user"
                                )));
                                outcome = StepOutcome::Continue {
                                    usage: TokenUsage::default(),
                                    usd_cents: 0,
                                    audit_entry,
                                };
                                break;
                            }
                        }
                    }
                    other => {
                        let syscalls = match other {
                            StepOutcome::Reply { audit_entry, .. }
                            | StepOutcome::Done { audit_entry, .. }
                            | StepOutcome::Continue { audit_entry, .. }
                            | StepOutcome::ApprovalRequired { audit_entry, .. } => {
                                &audit_entry.syscalls
                            }
                        };
                        for rec in syscalls.iter().skip(emitted_syscalls) {
                            let _ = tx.send(RuntimeEvent::SyscallCompleted(rec.clone()));
                        }
                        if let StepOutcome::Continue { audit_entry, .. } = other {
                            if let AuditOutcomeSummary::Error { message } = &audit_entry.outcome {
                                let _ = tx.send(RuntimeEvent::TurnError(message.clone()));
                            }
                        }
                        break;
                    }
                }
            }

            if let Ok(summary) = self.viewport_summary() {
                let _ = tx.send(RuntimeEvent::ViewportUpdated(summary));
            }
            let _ = tx.send(RuntimeEvent::TurnFinished {
                outcome: Box::new(outcome.clone()),
                usage,
                remaining_budget: self.budget,
            });
        }

        Ok(outcome)
    }

    /// Grants one-time human approval for the pending action and re-runs the paused
    /// Luau script without spending additional LLM tokens.
    pub fn approve_pending_action(&mut self) -> Result<StepOutcome, RuntimeError> {
        let mut pending = self
            .pending_approval
            .take()
            .ok_or(RuntimeError::NoPendingApproval)?;
        pending.approved_calls.push((pending.action, pending.args));
        self.execute_script_turn(
            pending.script,
            pending.viewport_hash,
            TokenUsage::default(),
            0,
            pending.approved_calls,
        )
    }

    /// Rejects the pending action and injects a rejection notice into `last_turn_error`
    /// so the agent can adapt on the next turn.
    pub fn reject_pending_action(&mut self, reason: &str) -> Result<(), RuntimeError> {
        let pending = self
            .pending_approval
            .take()
            .ok_or(RuntimeError::NoPendingApproval)?;
        self.last_turn_error = Some(format!(
            "Human rejected action '{}': {reason}",
            pending.action
        ));
        Ok(())
    }

    /// Loops `step_turn()` until `Reply`, `Done`, or `ApprovalRequired` (or `max_steps` / budget cap).
    pub async fn run_until_pause(&mut self, max_steps: usize) -> Result<StepOutcome, RuntimeError> {
        for _ in 0..max_steps {
            let outcome = self.step_turn().await?;
            match outcome {
                StepOutcome::Continue { .. } => continue,
                other => return Ok(other),
            }
        }
        Err(RuntimeError::Config(format!(
            "exceeded max_steps ({max_steps}) without reply, done, or approval"
        )))
    }

    fn execute_script_turn(
        &mut self,
        script: String,
        viewport_hash: Hash,
        usage: TokenUsage,
        usd_cents: u64,
        approved_calls: Vec<(String, serde_json::Value)>,
    ) -> Result<StepOutcome, RuntimeError> {
        self.last_turn_error = None;

        let active_name = self.store.active_timeline().name().to_owned();
        {
            let mut active = self.active_timeline.lock().map_err(|_| {
                RuntimeError::Config("active timeline mutex poisoned".to_owned())
            })?;
            *active = active_name.clone();
        }

        let before_snapshot = self.store.active_snapshot().clone();

        // Snapshot active workspace overlay before eval_turn only when the active timeline
        // can mutate files (skipping unnecessary snapshots in readonly sessions).
        let can_mutate_workspace = {
            let caps = self.store.active_timeline().capabilities();
            caps.act_verbs.iter().any(|v| v != "read_file")
        };
        let overlay_snapshot = if can_mutate_workspace {
            let mgr = self.overlays.lock().map_err(|_| {
                RuntimeError::Config("overlay manager mutex poisoned".to_owned())
            })?;
            Some(mgr.snapshot_overlay(&active_name)?)
        } else {
            None
        };

        let mut action_driver = HostActionDriver::with_mcp(
            self.config.clone(),
            Arc::clone(&self.overlays),
            Arc::clone(&self.active_timeline),
            self.sandbox_mode,
            Arc::clone(&self.mcp),
        );
        for (action_name, args) in &approved_calls {
            action_driver.approve_once_call(action_name.clone(), args.clone());
        }

        let mut oracle_runner = HostOracleRunner::new(
            self.config.clone(),
            &self.config_base_dir,
            Arc::clone(&self.overlays),
            Arc::clone(&self.active_timeline),
            self.sandbox_mode,
        );

        let mut spawner = RuntimeSpawner {
            llm: Arc::clone(&self.llm),
            parent_store_root: self.store.root().to_path_buf(),
            parent_blobs: self.store.blob_store().clone(),
            parent_timeline: active_name,
            parent_budget: self.budget,
            config: self.config.clone(),
            config_base_dir: self.config_base_dir.clone(),
            projections_dir: self.projections_dir.clone(),
            overlays: Arc::clone(&self.overlays),
            sandbox_mode: self.sandbox_mode,
            vm_config: self.vm.config(),
            parent_event_tx: self.event_tx.clone(),
            pending_children: BTreeMap::new(),
            next_handle_seq: 0,
        };

        let mut host = HostCallbacks {
            actions: &mut action_driver,
            oracles: &mut oracle_runner,
            spawner: &mut spawner,
        };

        let eval_res = self
            .vm
            .eval_turn_with_trace(&script, &mut self.store, &mut host);
        spawner.release_unawaited_reservations();
        self.budget = spawner.parent_budget;
        let _ = self.store.set_active_budget(self.budget);
        let mutations = action_driver.drain_mutations();

        match eval_res {
            Ok(turn_outcome) => {
                if let Some(snapshot) = overlay_snapshot {
                    if let Ok(mgr) = self.overlays.lock() {
                        mgr.discard_snapshot(snapshot);
                    }
                }
                if !mutations.is_empty() {
                    let _ = apply_file_mutations(&mut self.store, &mutations)?;
                }
                self.last_turn_touched_paths = turn_outcome.touched_paths.clone();
                self.last_turn_invoked_actions = turn_outcome.invoked_actions.clone();
                self.update_recent_deltas(&before_snapshot);
                self.finalize_turn_outcome(
                    turn_outcome,
                    script,
                    viewport_hash,
                    usage,
                    usd_cents,
                )
            }
            Err((VmError::ApprovalRequired { action, args }, trace)) => {
                // Roll back any partial writes performed prior to the approval-gated action
                // so replay after human approval is idempotent.
                if let Some(snapshot) = overlay_snapshot {
                    let mgr = self.overlays.lock().map_err(|_| {
                        RuntimeError::Config("overlay manager mutex poisoned".to_owned())
                    })?;
                    mgr.rollback_overlay(snapshot)?;
                }
                self.pending_approval = Some(PendingApproval {
                    action: action.clone(),
                    args: args.clone(),
                    approved_calls,
                    script: script.clone(),
                    viewport_hash,
                });
                let audit_entry = self.record_audit(
                    viewport_hash,
                    Some(script.clone()),
                    trace.syscalls,
                    Vec::new(),
                    usage,
                    usd_cents,
                    AuditOutcomeSummary::ApprovalRequired {
                        action: action.clone(),
                    },
                )?;
                Ok(StepOutcome::ApprovalRequired {
                    action,
                    args,
                    pending_script: script,
                    usage,
                    usd_cents,
                    audit_entry,
                })
            }
            Err((vm_err, trace)) => {
                // Partial Luau Turn Recovery: roll back partial filesystem writes and inject
                // an ephemeral last_turn_error containing both the error line and syscall trace.
                if let Some(snapshot) = overlay_snapshot {
                    let mgr = self.overlays.lock().map_err(|_| {
                        RuntimeError::Config("overlay manager mutex poisoned".to_owned())
                    })?;
                    mgr.rollback_overlay(snapshot)?;
                }
                self.last_turn_touched_paths = trace.touched_paths;
                self.last_turn_invoked_actions = trace.invoked_actions;
                let trace_str = format_syscall_trace(&trace.syscalls);
                let err_msg = format!(
                    "Luau turn failed: {vm_err}\nPartial filesystem writes were rolled back.\nSyscalls before failure: {trace_str}"
                );
                self.last_turn_error = Some(err_msg.clone());
                self.update_recent_deltas(&before_snapshot);
                let audit_entry = self.record_audit(
                    viewport_hash,
                    Some(script),
                    trace.syscalls,
                    Vec::new(),
                    usage,
                    usd_cents,
                    AuditOutcomeSummary::Error { message: err_msg },
                )?;
                Ok(StepOutcome::Continue {
                    usage,
                    usd_cents,
                    audit_entry,
                })
            }
        }
    }

    fn finalize_turn_outcome(
        &mut self,
        outcome: TurnOutcome,
        script: String,
        viewport_hash: Hash,
        usage: TokenUsage,
        usd_cents: u64,
    ) -> Result<StepOutcome, RuntimeError> {
        // Expire any ephemeral pins from earlier turns before applying this turn's unpins/pins.
        let _ = self.viewport.expire_ephemeral_pins(self.turn_number);

        for &cid in &outcome.unpinned_lenses {
            self.viewport.unpin_id(cid);
            if let Some(cell) = self.store.peek(cid) {
                if let Some(key) = cell.key() {
                    self.viewport.unpin_key(key);
                }
            }
        }

        for &cid in &outcome.pinned_lenses {
            if let Some(cell) = self.store.peek(cid) {
                if let Some(key) = cell.key() {
                    self.viewport.record_key_latest(key, cid);
                    self.viewport.pin_key(key, self.turn_number);
                    self.viewport.unpin_id(cid);
                    continue;
                }
            }
            self.viewport.pin_id(cid, self.turn_number);
        }

        for &cid in &outcome.ephemeral_pins {
            self.viewport.pin_id_ephemeral(cid, self.turn_number);
            if let Some(cell) = self.store.peek(cid) {
                if let Some(key) = cell.key() {
                    self.viewport.record_key_latest(key, cid);
                }
            }
        }

        self.persist_viewport_state()?;

        if let Some(done_cell) = outcome.done_cell {
            let bytes = self.store.read_blob(done_cell.payload_ref())?;
            let summary = String::from_utf8_lossy(&bytes).into_owned();
            if self.maybe_trigger_blind_parse_guard(&outcome.fresh_observations, &summary) {
                let audit_entry = self.record_audit(
                    viewport_hash,
                    Some(script),
                    outcome.syscalls,
                    outcome.pinned_lenses,
                    usage,
                    usd_cents,
                    AuditOutcomeSummary::Continue,
                )?;
                return Ok(StepOutcome::Continue {
                    usage,
                    usd_cents,
                    audit_entry,
                });
            }
            let audit_entry = self.record_audit(
                viewport_hash,
                Some(script),
                outcome.syscalls,
                outcome.pinned_lenses,
                usage,
                usd_cents,
                AuditOutcomeSummary::Done {
                    summary: summary.clone(),
                    cell_id: done_cell.id(),
                },
            )?;
            return Ok(StepOutcome::Done {
                summary,
                cell: Box::new(done_cell),
                usage,
                usd_cents,
                audit_entry,
            });
        }

        if !outcome.replies.is_empty() {
            let joined = outcome.replies.join("\n");
            if self.maybe_trigger_blind_parse_guard(&outcome.fresh_observations, &joined) {
                let audit_entry = self.record_audit(
                    viewport_hash,
                    Some(script),
                    outcome.syscalls,
                    outcome.pinned_lenses,
                    usage,
                    usd_cents,
                    AuditOutcomeSummary::Continue,
                )?;
                return Ok(StepOutcome::Continue {
                    usage,
                    usd_cents,
                    audit_entry,
                });
            }
            let audit_entry = self.record_audit(
                viewport_hash,
                Some(script),
                outcome.syscalls,
                outcome.pinned_lenses,
                usage,
                usd_cents,
                AuditOutcomeSummary::Reply {
                    messages: outcome.replies.clone(),
                },
            )?;
            return Ok(StepOutcome::Reply {
                messages: outcome.replies,
                usage,
                usd_cents,
                audit_entry,
            });
        }

        let audit_entry = self.record_audit(
            viewport_hash,
            Some(script),
            outcome.syscalls,
            outcome.pinned_lenses,
            usage,
            usd_cents,
            AuditOutcomeSummary::Continue,
        )?;
        Ok(StepOutcome::Continue {
            usage,
            usd_cents,
            audit_entry,
        })
    }

    fn maybe_trigger_blind_parse_guard(
        &mut self,
        fresh_observations: &[CellId],
        candidate_text: &str,
    ) -> bool {
        if self.blind_parse_guard_fired || fresh_observations.is_empty() {
            return false;
        }
        if !contains_absence_phrase(candidate_text) {
            return false;
        }

        let mut unpinned_fresh = Vec::new();
        for &cid in fresh_observations {
            if self.viewport.pinned_ids().contains_key(&cid)
                || self.viewport.ephemeral_ids().contains_key(&cid)
            {
                continue;
            }
            if let Some(cell) = self.store.peek(cid) {
                if let Some(key) = cell.key() {
                    if self.viewport.pinned_keys().contains_key(key) {
                        continue;
                    }
                }
            }
            if !observation_has_nonempty_payload(&self.store, cid) {
                continue;
            }
            if !unpinned_fresh.contains(&cid) {
                unpinned_fresh.push(cid);
            }
        }

        if unpinned_fresh.is_empty() {
            return false;
        }

        self.blind_parse_guard_fired = true;
        for cid in unpinned_fresh {
            self.viewport.pin_id_ephemeral(cid, self.turn_number);
            if let Some(cell) = self.store.peek(cid) {
                if let Some(key) = cell.key() {
                    self.viewport.record_key_latest(key, cid);
                }
            }
        }
        self.last_turn_error = Some(
            "Inspect-Before-Conclude guardrail: you emitted a negative/absence claim after reading unseen output in the same turn without pinning it. The unpinned observation(s) have been ephemerally pinned in this Viewport—inspect their actual contents before replying."
                .to_owned(),
        );
        let _ = self.persist_viewport_state();
        true
    }

    fn update_recent_deltas(&mut self, before_snapshot: &BTreeMap<CellId, Hash>) {
        let mut recent = Vec::new();
        let mut seen = BTreeSet::new();

        for (&cid, &hash) in self.store.active_snapshot() {
            if before_snapshot.get(&cid) != Some(&hash) {
                if let Some(cell) = self.store.peek(cid) {
                    if let Some(key) = cell.key() {
                        self.viewport.record_key_latest(key, cid);
                    }
                    if matches!(cell.provenance(), Provenance::Observed | Provenance::Stale)
                        && seen.insert(cid)
                    {
                        recent.push(cid);
                    }
                }
            }
        }
        self.recent_observed_or_stale = recent;
    }

    #[allow(clippy::too_many_arguments)]
    fn record_audit(
        &self,
        viewport_hash: Hash,
        script: Option<String>,
        syscalls: Vec<basis_vm::SyscallRecord>,
        pinned_lenses: Vec<CellId>,
        usage: TokenUsage,
        usd_cents: u64,
        outcome: AuditOutcomeSummary,
    ) -> Result<AuditEntry, RuntimeError> {
        let snapshot_pin = format!("turn-{}", self.turn_number);
        self.store.pin_audit_snapshot(&snapshot_pin)?;

        let entry = AuditEntry {
            turn: self.turn_number,
            timeline: self.store.active_timeline().name().to_owned(),
            snapshot_pin,
            viewport_hash,
            script,
            syscalls,
            pinned_lenses,
            usage,
            usd_cents,
            outcome,
        };
        self.audit_log.append(&entry)?;
        Ok(entry)
    }
}

struct PendingChild {
    request: SpawnRequest,
    reservation: BudgetReservation,
    overlay_dir: PathBuf,
}

/// Fractal child timeline spawner implementing [`basis_vm::SpawnHandler`].
///
/// Reserves each child's budget up front via [`Budget::reserve`] so parallel `spawn()`
/// siblings cannot collectively overspend the parent, strips mutating git verbs from
/// attenuated child capabilities, runs children concurrently in `await_all()`, and
/// refunds any unspent budget remainder back to the parent via [`Budget::release_reservation`].
struct RuntimeSpawner<L: LlmClient + 'static> {
    llm: Arc<L>,
    parent_store_root: PathBuf,
    parent_blobs: BlobStore,
    parent_timeline: String,
    parent_budget: Budget,
    config: BasisConfig,
    config_base_dir: PathBuf,
    projections_dir: PathBuf,
    overlays: Arc<Mutex<OverlayManager>>,
    sandbox_mode: ShellSandboxMode,
    vm_config: VmConfig,
    parent_event_tx: Option<tokio::sync::mpsc::UnboundedSender<RuntimeEvent>>,
    pending_children: BTreeMap<String, PendingChild>,
    next_handle_seq: u64,
}

impl<L: LlmClient + 'static> RuntimeSpawner<L> {
    fn release_unawaited_reservations(&mut self) {
        let leftover = std::mem::take(&mut self.pending_children);
        for (_, child) in leftover {
            let _ = self
                .parent_budget
                .release_reservation(child.reservation, BudgetSpend::default());
        }
    }
}

impl<L: LlmClient + 'static> SpawnHandler for RuntimeSpawner<L> {
    fn spawn(&mut self, request: &SpawnRequest) -> Result<SpawnHandle, VmError> {
        // Resolve omitted budget from live remaining parent budget and reserve up front
        // so parallel siblings cannot oversubscribe the parent.
        let requested_budget = request
            .budget
            .unwrap_or_else(|| self.parent_budget.remaining());
        let reservation = self.parent_budget.reserve(requested_budget)?;

        // Strip mutating git verbs from attenuated child capabilities to prevent .git split-brain.
        let mut child_request = request.clone();
        child_request.capabilities.strip_mutating_git();

        let is_currently_pending = self
            .pending_children
            .values()
            .any(|p| p.request.name == child_request.name);
        let overlay_dir = {
            let mut mgr = self.overlays.lock().map_err(|_| VmError::HostError {
                syscall: "spawn".to_owned(),
                detail: "overlay manager mutex poisoned".to_owned(),
            })?;
            // Reclaim stale completed overlay with the same name so child names can be reused across turns.
            if !is_currently_pending && mgr.overlay_dir(&child_request.name).is_ok() {
                let _ = mgr.remove_overlay(&child_request.name);
            }
            match mgr.fork_overlay(&self.parent_timeline, &child_request.name) {
                Ok((dir, _)) => dir,
                Err(e) => {
                    let _ = self
                        .parent_budget
                        .release_reservation(reservation, BudgetSpend::default());
                    return Err(e.into_vm_error("spawn"));
                }
            }
        };

        self.next_handle_seq += 1;
        let id = format!("child-{}", self.next_handle_seq);
        self.pending_children.insert(
            id.clone(),
            PendingChild {
                request: child_request,
                reservation,
                overlay_dir,
            },
        );

        Ok(SpawnHandle {
            id,
            timeline: request.name.clone(),
        })
    }

    fn await_all(&mut self, handles: &[SpawnHandle]) -> Result<Vec<Cell>, VmError> {
        let mut batch = Vec::with_capacity(handles.len());
        for handle in handles {
            let pending = self
                .pending_children
                .remove(&handle.id)
                .ok_or_else(|| VmError::InvalidArgument {
                    syscall: "await_all".to_owned(),
                    detail: format!("unknown spawn handle '{}'", handle.id),
                })?;
            batch.push(pending);
        }

        // Launch all awaited sibling children concurrently on the Tokio runtime.
        let parent_store_root = self.parent_store_root.clone();
        let config_base_dir = self.config_base_dir.clone();
        let projections_dir = self.projections_dir.clone();
        let config = self.config.clone();
        let vm_config = self.vm_config;
        let sandbox_mode = self.sandbox_mode;
        let llm = Arc::clone(&self.llm);
        let parent_blobs = self.parent_blobs.clone();
        let parent_event_tx = self.parent_event_tx.clone();
        let approval_gate = Arc::new(tokio::sync::Mutex::new(()));

        let reservations: Vec<BudgetReservation> = batch.iter().map(|p| p.reservation).collect();
        let batch_len = reservations.len();

        let outcomes: Vec<ChildRunOutcome> =
            tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(async move {
                    let mut join_set = tokio::task::JoinSet::new();
                    for (idx, pending) in batch.into_iter().enumerate() {
                        let seq = CHILD_STORE_COUNTER.fetch_add(1, Ordering::Relaxed);
                        let child_store_root = parent_store_root.join("children").join(format!(
                            "{}-{}-{seq}",
                            pending.request.name,
                            std::process::id()
                        ));
                        let child_cfg = RuntimeConfig {
                            store_root: child_store_root,
                            workspace_root: pending.overlay_dir,
                            config_base_dir: config_base_dir.clone(),
                            projections_dir: Some(projections_dir.clone()),
                            basis_config: config.clone(),
                            vm_config,
                            sandbox_mode,
                        };
                        let child_llm = Arc::clone(&llm);
                        let child_blobs = parent_blobs.clone();
                        let child_event_tx = parent_event_tx.clone();
                        let child_approval_gate = Arc::clone(&approval_gate);
                        let child_budget = pending.reservation.child_budget();
                        let child_name = pending.request.name;
                        let child_caps = pending.request.capabilities;
                        let prompt = pending.request.prompt;
                        let max_turns = child_budget.max_turns().clamp(1, 64) as usize;

                        join_set.spawn(async move {
                            let child_timeline =
                                match Timeline::root(&child_name, child_caps, child_budget) {
                                    Ok(t) => t,
                                    Err(e) => {
                                        return (
                                            idx,
                                            ChildRunOutcome {
                                                result: Err(RuntimeError::Core(e)),
                                                spent: BudgetSpend::default(),
                                            },
                                        );
                                    }
                                };
                            let outcome = run_child_loop_async(
                                child_cfg,
                                child_timeline,
                                child_llm,
                                prompt,
                                max_turns,
                                &child_blobs,
                                child_event_tx,
                                child_approval_gate,
                            )
                            .await;
                            (idx, outcome)
                        });
                    }

                    let mut ordered: Vec<Option<ChildRunOutcome>> =
                        (0..batch_len).map(|_| None).collect();
                    while let Some(joined) = join_set.join_next().await {
                        if let Ok((idx, outcome)) = joined {
                            if let Some(slot) = ordered.get_mut(idx) {
                                *slot = Some(outcome);
                            }
                        }
                    }

                    ordered
                        .into_iter()
                        .map(|opt| {
                            opt.unwrap_or_else(|| ChildRunOutcome {
                                result: Err(RuntimeError::Config(
                                    "child task terminated unexpectedly".to_owned(),
                                )),
                                spent: BudgetSpend::default(),
                            })
                        })
                        .collect()
                })
            });

        // Release every reservation (refunding unspent remainder) and collect Done cells.
        let mut results = Vec::with_capacity(outcomes.len());
        let mut first_error: Option<VmError> = None;

        for (reservation, outcome) in reservations.into_iter().zip(outcomes) {
            match outcome.result {
                Ok(cell) => {
                    if let Err(err) = self
                        .parent_budget
                        .release_reservation(reservation, outcome.spent)
                    {
                        if first_error.is_none() {
                            first_error = Some(VmError::Core(err));
                        }
                    } else {
                        results.push(cell);
                    }
                }
                Err(err) => {
                    let _ = self
                        .parent_budget
                        .release_reservation(reservation, outcome.spent);
                    if first_error.is_none() {
                        first_error = Some(VmError::HostError {
                            syscall: "await_all".to_owned(),
                            detail: err.to_string(),
                        });
                    }
                }
            }
        }

        if let Some(err) = first_error {
            return Err(err);
        }

        Ok(results)
    }
}

struct ChildRunOutcome {
    result: Result<Cell, RuntimeError>,
    spent: BudgetSpend,
}

#[allow(clippy::too_many_arguments)]
async fn run_child_loop_async<L: LlmClient + 'static>(
    child_cfg: RuntimeConfig,
    child_timeline: Timeline,
    llm: Arc<L>,
    prompt: Option<String>,
    max_turns: usize,
    parent_blobs: &BlobStore,
    parent_event_tx: Option<tokio::sync::mpsc::UnboundedSender<RuntimeEvent>>,
    approval_gate: Arc<tokio::sync::Mutex<()>>,
) -> ChildRunOutcome {
    let child_name = child_timeline.name().to_owned();
    let mut child_rt = match BasisRuntime::open(child_cfg, child_timeline, llm) {
        Ok(rt) => rt,
        Err(e) => {
            return ChildRunOutcome {
                result: Err(e),
                spent: BudgetSpend::default(),
            };
        }
    };
    let framed_prompt = match prompt {
        Some(p) if !p.trim().is_empty() => format!(
            "[Subagent Task — headless timeline: finish with done(summary), never reply()]\n{p}"
        ),
        _ => "[Subagent Task — headless timeline: finish with done(summary), never reply()]"
            .to_owned(),
    };
    if let Err(e) = child_rt.submit_user_message(&framed_prompt) {
        return ChildRunOutcome {
            result: Err(e),
            spent: BudgetSpend::default(),
        };
    }

    let mut recovered_reply = false;
    let mut outcome_res: Result<StepOutcome, RuntimeError> = Err(RuntimeError::Config(format!(
        "child timeline '{child_name}' exceeded max_turns ({max_turns}) without done()"
    )));
    'turns: for _ in 0..max_turns {
        let mut step = match child_rt.step_turn().await {
            Ok(o) => o,
            Err(err) => {
                outcome_res = Err(err);
                break;
            }
        };

        // Resolve human-gated actions inline via parent's event stream when attached
        // (serialized across parallel children so TUI prompts never collide).
        loop {
            match step {
                StepOutcome::ApprovalRequired { action, args, .. } => {
                    let Some(ref tx) = parent_event_tx else {
                        outcome_res = Err(RuntimeError::Config(format!(
                            "child timeline '{child_name}' requires human approval for action '{action}' (headless subagents cannot prompt interactively)"
                        )));
                        break 'turns;
                    };
                    let _guard = approval_gate.lock().await;
                    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
                    if tx
                        .send(RuntimeEvent::ApprovalRequested {
                            action: format!("[child:{child_name}] {action}"),
                            args,
                            reply_tx,
                        })
                        .is_err()
                    {
                        outcome_res = Err(RuntimeError::Config(format!(
                            "child timeline '{child_name}' requires human approval for action '{action}', but approval channel closed"
                        )));
                        break 'turns;
                    }
                    match reply_rx.await {
                        Ok(true) => match child_rt.approve_pending_action() {
                            Ok(next) => {
                                step = next;
                                continue;
                            }
                            Err(err) => {
                                outcome_res = Err(err);
                                break 'turns;
                            }
                        },
                        Ok(false) => {
                            if let Err(err) = child_rt.reject_pending_action("denied by user") {
                                outcome_res = Err(err);
                                break 'turns;
                            }
                            continue 'turns;
                        }
                        Err(_) => {
                            outcome_res = Err(RuntimeError::Config(format!(
                                "child timeline '{child_name}' approval prompt for action '{action}' was cancelled"
                            )));
                            break 'turns;
                        }
                    }
                }
                StepOutcome::Continue { .. } => continue 'turns,
                StepOutcome::Reply { .. }
                    if !recovered_reply && child_rt.budget().remaining_turns() > 0 =>
                {
                    recovered_reply = true;
                    child_rt.last_turn_error = Some(
                        "Headless subagent cannot pause on reply(); return your final answer via done(summary)."
                            .to_owned(),
                    );
                    continue 'turns;
                }
                other => {
                    outcome_res = Ok(other);
                    break 'turns;
                }
            }
        }
    }
    let spent = BudgetSpend {
        tokens: child_rt.budget().spent_tokens(),
        usd_cents: child_rt.budget().spent_usd_cents(),
        wall_secs: child_rt.budget().spent_wall_secs(),
        turns: child_rt.budget().spent_turns(),
    };

    let outcome = match outcome_res {
        Ok(o) => o,
        Err(e) => return ChildRunOutcome { result: Err(e), spent },
    };

    match outcome {
        StepOutcome::Done { cell, .. } => {
            let payload = match child_rt.store().read_blob(cell.payload_ref()) {
                Ok(p) => p,
                Err(e) => {
                    return ChildRunOutcome {
                        result: Err(RuntimeError::Store(e)),
                        spent,
                    };
                }
            };
            if let Err(e) = parent_blobs.put(&payload) {
                return ChildRunOutcome {
                    result: Err(RuntimeError::Store(e)),
                    spent,
                };
            }
            ChildRunOutcome {
                result: Ok(*cell),
                spent,
            }
        }
        StepOutcome::Reply { .. } => ChildRunOutcome {
            result: Err(RuntimeError::Config(format!(
                "child timeline '{child_name}' ended on reply() instead of done(summary)"
            ))),
            spent,
        },
        StepOutcome::ApprovalRequired { action, .. } => ChildRunOutcome {
            result: Err(RuntimeError::Config(format!(
                "child timeline '{child_name}' requires human approval for action '{action}'"
            ))),
            spent,
        },
        StepOutcome::Continue { .. } => ChildRunOutcome {
            result: Err(RuntimeError::Config(format!(
                "child timeline '{child_name}' ended without calling done(summary)"
            ))),
            spent,
        },
    }
}

const VIEWPORT_STATE_FILE: &str = "viewport_state.json";

fn load_persisted_viewport_state(store_root: &std::path::Path) -> Result<ViewportState, RuntimeError> {
    let path = store_root.join(VIEWPORT_STATE_FILE);
    match std::fs::read_to_string(&path) {
        Ok(raw) => serde_json::from_str(&raw).map_err(|e| {
            RuntimeError::Config(format!(
                "failed to parse persisted viewport state '{}': {e}",
                path.display()
            ))
        }),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(ViewportState::default()),
        Err(err) => Err(RuntimeError::Io(err)),
    }
}

fn save_persisted_viewport_state(
    store_root: &std::path::Path,
    state: &ViewportState,
) -> Result<(), RuntimeError> {
    let path = store_root.join(VIEWPORT_STATE_FILE);
    let tmp = store_root.join(format!(
        ".{VIEWPORT_STATE_FILE}.tmp.{}",
        std::process::id()
    ));
    let bytes = serde_json::to_vec_pretty(state)?;
    std::fs::write(&tmp, &bytes)?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

fn contains_absence_phrase(text: &str) -> bool {
    const ABSENCE_PHRASES: &[&str] = &[
        "not found",
        "doesn't list",
        "does not list",
        "doesn't contain",
        "does not contain",
        "does not exist",
        "doesn't exist",
        "missing from",
        "is missing",
        "no such file",
    ];
    let lower = text.to_ascii_lowercase();
    ABSENCE_PHRASES.iter().any(|phrase| lower.contains(phrase))
}

fn observation_has_nonempty_payload(store: &BasisStore, cid: CellId) -> bool {
    let Some(cell) = store.peek(cid) else {
        return false;
    };
    let Ok(bytes) = store.read_blob(cell.payload_ref()) else {
        return false;
    };
    if bytes.is_empty() {
        return false;
    }
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) {
        if let Some(obj) = val.as_object() {
            if let Some(content) = obj.get("content").and_then(serde_json::Value::as_str) {
                return !content.trim().is_empty();
            }
            let has_stdout = obj.get("stdout").and_then(serde_json::Value::as_str);
            let has_stderr = obj.get("stderr").and_then(serde_json::Value::as_str);
            if has_stdout.is_some() || has_stderr.is_some() {
                return has_stdout.is_some_and(|s| !s.trim().is_empty())
                    || has_stderr.is_some_and(|s| !s.trim().is_empty());
            }
        }
    }
    true
}

fn is_missing_or_escaped_host_err(err: &HostError) -> bool {
    matches!(err, HostError::PathEscape { .. })
        || matches!(
            err,
            HostError::Io(io_err)
                if matches!(
                    io_err.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                )
        )
}

fn format_syscall_trace(syscalls: &[SyscallRecord]) -> String {
    if syscalls.is_empty() {
        return "<none>".to_owned();
    }
    syscalls
        .iter()
        .map(|s| format!("{}({})", s.name, s.detail))
        .collect::<Vec<_>>()
        .join(" -> ")
}

fn extract_observed_file_hash(stored_blob: &[u8]) -> Hash {
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(stored_blob) {
        if let Some(hex) = val.get("blake3").and_then(serde_json::Value::as_str) {
            if let Ok(parsed) = Hash::from_str(hex) {
                return parsed;
            }
        }
    }
    Hash::of(stored_blob)
}

fn build_updated_file_payload(
    rel_path: &str,
    stored_blob: &[u8],
    disk_bytes: &[u8],
    actual_hash: Hash,
) -> Result<Vec<u8>, RuntimeError> {
    if let Ok(mut val) = serde_json::from_slice::<serde_json::Value>(stored_blob) {
        if let Some(obj) = val.as_object_mut() {
            if obj.contains_key("blake3") {
                obj.insert(
                    "path".to_owned(),
                    serde_json::Value::String(rel_path.to_owned()),
                );
                obj.insert(
                    "content".to_owned(),
                    serde_json::Value::String(String::from_utf8_lossy(disk_bytes).into_owned()),
                );
                obj.insert(
                    "blake3".to_owned(),
                    serde_json::Value::String(actual_hash.to_hex()),
                );
                return Ok(serde_json::to_vec(&val)?);
            }
        }
    }
    Ok(disk_bytes.to_vec())
}

/// Convenience helper for building a read-only [`CapabilitySet`] (e.g. `basis chat --readonly`).
#[must_use]
pub fn readonly_capabilities() -> CapabilitySet {
    CapabilitySet {
        fs_globs: ["**".to_owned()].into_iter().collect(),
        act_verbs: ["read_file".to_owned()].into_iter().collect(),
        oracles: BTreeSet::new(),
        network_hosts: BTreeSet::new(),
        max_fork_depth: 2,
    }
}

/// Convenience helper for building a default interactive [`CapabilitySet`].
#[must_use]
pub fn default_interactive_capabilities(config: &BasisConfig) -> CapabilitySet {
    let mut act_verbs: BTreeSet<String> = ["read_file", "write_file", "edit_file", "shell"]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();
    for action_name in config.actions.keys() {
        act_verbs.insert(action_name.clone());
    }
    let oracles: BTreeSet<String> = config.oracles.keys().cloned().collect();
    let mut network_hosts = BTreeSet::new();
    if !matches!(
        config.shell_net_approval(),
        basis_host::ApprovalPolicy::Deny
    ) || config.actions.values().any(|c| c.network)
    {
        network_hosts.insert("*".to_owned());
    } else {
        for host in &config.network.auto_hosts {
            network_hosts.insert(host.clone());
        }
    }

    CapabilitySet {
        fs_globs: ["**".to_owned()].into_iter().collect(),
        act_verbs,
        oracles,
        network_hosts,
        max_fork_depth: 4,
    }
}
