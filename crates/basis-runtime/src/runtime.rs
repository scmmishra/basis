use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use basis_core::{
    Budget, BudgetResource, BudgetSpend, CapabilitySet, Cell, CellId, CoreError, Hash, Provenance,
    Timeline,
};
use basis_host::{
    apply_file_mutations, BasisConfig, HostActionDriver, HostOracleRunner, OverlayManager,
    ShellSandboxMode,
};
use basis_store::{BasisStore, BlobStore};
use basis_vm::{
    BasisVm, HostCallbacks, SpawnHandle, SpawnHandler, SpawnRequest, TurnOutcome, VmConfig,
    VmError,
};

use crate::audit::{AuditEntry, AuditLog, AuditOutcomeSummary};
use crate::llm::{extract_luau_block, LlmClient, TokenUsage};
use crate::viewport::{render_viewport, DynamicTurnInput, RenderedViewport, ViewportState};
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
    script: String,
    viewport_hash: Hash,
    usage: TokenUsage,
    usd_cents: u64,
}

/// Configuration bundle for constructing a [`BasisRuntime`].
#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub store_root: PathBuf,
    pub workspace_root: PathBuf,
    pub config_base_dir: PathBuf,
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
    config_base_dir: PathBuf,
    overlays: Arc<Mutex<OverlayManager>>,
    active_timeline: Arc<Mutex<String>>,
    sandbox_mode: ShellSandboxMode,
    vm: BasisVm,
    budget: Budget,
    viewport: ViewportState,
    audit_log: AuditLog,
    turn_number: u64,
    last_turn_error: Option<String>,
    recent_observed_or_stale: Vec<CellId>,
    latest_asserted: Vec<CellId>,
    pending_approval: Option<PendingApproval>,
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
        let mut overlays = OverlayManager::new(overlays_root, &runtime_cfg.workspace_root)?;
        let active_name = store.active_timeline().name().to_owned();
        if active_name != "main" {
            overlays.register_timeline(&active_name, &runtime_cfg.workspace_root)?;
        }
        let budget = *store.active_timeline().budget();
        let audit_log = AuditLog::new(runtime_cfg.store_root.join("audit.jsonl"));
        let existing_turns = audit_log.read_all()?.len() as u64;

        Ok(Self {
            llm,
            store,
            config: runtime_cfg.basis_config,
            config_base_dir: runtime_cfg.config_base_dir,
            overlays: Arc::new(Mutex::new(overlays)),
            active_timeline: Arc::new(Mutex::new(active_name)),
            sandbox_mode: runtime_cfg.sandbox_mode,
            vm: BasisVm::new(runtime_cfg.vm_config),
            budget,
            viewport: ViewportState::default(),
            audit_log,
            turn_number: existing_turns,
            last_turn_error: None,
            recent_observed_or_stale: Vec::new(),
            latest_asserted: Vec::new(),
            pending_approval: None,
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

    /// Forks an attenuated child timeline from the active timeline (with a CoW workspace
    /// overlay) and checks it out for the current session.
    pub fn enter_attenuated_session(
        &mut self,
        name: &str,
        requested_caps: &CapabilitySet,
    ) -> Result<(), RuntimeError> {
        let parent_name = self.store.active_timeline().name().to_owned();
        let child_timeline =
            self.store
                .fork_attenuated(name, requested_caps, self.budget.remaining())?;
        {
            let mut mgr = self.overlays.lock().map_err(|_| {
                RuntimeError::Config("overlay manager mutex poisoned".to_owned())
            })?;
            let _ = mgr.fork_overlay(&parent_name, child_timeline.name())?;
        }
        self.store.checkout(child_timeline.name())?;
        {
            let mut active = self.active_timeline.lock().map_err(|_| {
                RuntimeError::Config("active timeline mutex poisoned".to_owned())
            })?;
            *active = child_timeline.name().to_owned();
        }
        self.budget = *child_timeline.budget();
        Ok(())
    }

    /// Writes a human user prompt into the active timeline as an `Asserted` cell
    /// and stages it in the dynamic turn state for the next turn.
    pub fn submit_user_message(&mut self, text: &str) -> Result<Cell, RuntimeError> {
        let key = format!("user:turn-{}", self.turn_number + 1);
        let cell = self.store.put_asserted(Some(key.clone()), text.as_bytes())?;
        self.viewport.record_key_latest(key, cell.id());
        self.latest_asserted = vec![cell.id()];
        Ok(cell)
    }

    /// Renders the current Viewport without invoking the LLM.
    pub fn render_current_viewport(&self) -> Result<RenderedViewport, RuntimeError> {
        let dynamic = DynamicTurnInput {
            turn_number: self.turn_number + 1,
            budget: &self.budget,
            recent_observed_or_stale: &self.recent_observed_or_stale,
            latest_asserted: &self.latest_asserted,
            last_turn_error: self.last_turn_error.as_deref(),
        };
        render_viewport(
            &self.store,
            &self.viewport,
            &dynamic,
            self.config.llm.viewport_token_budget,
        )
    }

    /// Executes one full Read–Eval–Render turn:
    /// 1. Render Viewport (3 deterministic sections + Overflow Manifest if needed).
    /// 2. Call the configured [`LlmClient`] (e.g. Anthropic Messages API).
    /// 3. Debit token/USD/wall_secs/turn spend and enforce [`Budget::check_limit`].
    /// 4. Extract the single ```lua block (or inject a protocol correction).
    /// 5. Evaluate synchronously in `BasisVm::eval_turn()` (keeping `basis-vm` `tokio`-free).
    /// 6. Pin an audit snapshot and append an [`AuditEntry`].
    pub async fn step_turn(&mut self) -> Result<StepOutcome, RuntimeError> {
        self.budget.check_limit()?;
        if self.budget.remaining_turns() == 0 {
            return Err(RuntimeError::Core(CoreError::BudgetExceeded {
                resource: BudgetResource::Turns,
                spent: self.budget.spent_turns(),
                limit: self.budget.max_turns(),
            }));
        }
        if self.budget.remaining_tokens() == 0 {
            return Err(RuntimeError::Core(CoreError::BudgetExceeded {
                resource: BudgetResource::Tokens,
                spent: self.budget.spent_tokens(),
                limit: self.budget.max_tokens(),
            }));
        }

        let turn_start = Instant::now();
        let rendered = self.render_current_viewport()?;
        self.turn_number += 1;

        let response = self.llm.complete(&rendered).await?;
        let usage = response.usage;
        let usd_cents = usage.estimate_usd_cents(&response.model);
        let wall_secs = turn_start.elapsed().as_secs();

        self.budget.record_spend(BudgetSpend {
            tokens: usage.total_tokens(),
            usd_cents,
            wall_secs,
            turns: 1,
        })?;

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
                    AuditOutcomeSummary::Error { message: msg },
                )?;
                return Ok(StepOutcome::Continue {
                    usage,
                    usd_cents,
                    audit_entry,
                });
            }
            Err(err) => return Err(err),
        };

        self.execute_script_turn(script, rendered.viewport_hash, usage, usd_cents, None)
    }

    /// Grants one-time human approval for the pending action and re-runs the paused
    /// Luau script without spending additional LLM tokens.
    pub fn approve_pending_action(&mut self) -> Result<StepOutcome, RuntimeError> {
        let pending = self
            .pending_approval
            .take()
            .ok_or(RuntimeError::NoPendingApproval)?;
        self.execute_script_turn(
            pending.script,
            pending.viewport_hash,
            pending.usage,
            pending.usd_cents,
            Some(pending.action),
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
        approved_action: Option<String>,
    ) -> Result<StepOutcome, RuntimeError> {
        self.last_turn_error = None;

        // Keep host active timeline synced with BasisStore.
        {
            let mut active = self.active_timeline.lock().map_err(|_| {
                RuntimeError::Config("active timeline mutex poisoned".to_owned())
            })?;
            *active = self.store.active_timeline().name().to_owned();
        }

        let before_snapshot = self.store.active_snapshot().clone();

        let mut action_driver = HostActionDriver::new(
            self.config.clone(),
            Arc::clone(&self.overlays),
            Arc::clone(&self.active_timeline),
            self.sandbox_mode,
        );
        if let Some(action_name) = approved_action {
            action_driver.approve_once(action_name);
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
            parent_timeline: self.store.active_timeline().name().to_owned(),
            parent_budget: self.budget,
            children_spend: BudgetSpend::default(),
            config: self.config.clone(),
            config_base_dir: self.config_base_dir.clone(),
            overlays: Arc::clone(&self.overlays),
            sandbox_mode: self.sandbox_mode,
            vm_config: self.vm.config(),
            pending_children: BTreeMap::new(),
            next_handle_seq: 0,
        };

        let mut host = HostCallbacks {
            actions: &mut action_driver,
            oracles: &mut oracle_runner,
            spawner: &mut spawner,
        };

        let eval_res = self.vm.eval_turn(&script, &mut self.store, &mut host);
        let children_spend = spawner.children_spend;
        let mutations = action_driver.drain_mutations();
        if !mutations.is_empty() {
            let _ = apply_file_mutations(&mut self.store, &mutations)?;
        }
        if children_spend != BudgetSpend::default() {
            self.budget.record_spend(children_spend)?;
        }

        self.update_recent_deltas(&before_snapshot);

        match eval_res {
            Ok(turn_outcome) => self.finalize_turn_outcome(
                turn_outcome,
                script,
                viewport_hash,
                usage,
                usd_cents,
            ),
            Err(VmError::ApprovalRequired { action, args }) => {
                self.pending_approval = Some(PendingApproval {
                    action: action.clone(),
                    script: script.clone(),
                    viewport_hash,
                    usage,
                    usd_cents,
                });
                let audit_entry = self.record_audit(
                    viewport_hash,
                    Some(script.clone()),
                    Vec::new(),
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
            Err(vm_err) => {
                let err_msg = vm_err.to_string();
                self.last_turn_error = Some(err_msg.clone());
                let audit_entry = self.record_audit(
                    viewport_hash,
                    Some(script),
                    Vec::new(),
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
        for &cid in &outcome.pinned_lenses {
            self.viewport.pin_id(cid, self.turn_number);
            if let Some(cell) = self.store.peek(cid) {
                if let Some(key) = cell.key() {
                    self.viewport.record_key_latest(key, cid);
                }
            }
        }

        if let Some(done_cell) = outcome.done_cell {
            let bytes = self.store.read_blob(done_cell.payload_ref())?;
            let summary = String::from_utf8_lossy(&bytes).into_owned();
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
    child_budget: Budget,
    overlay_dir: PathBuf,
}

/// Fractal child timeline spawner implementing [`basis_vm::SpawnHandler`].
///
/// Runs each child timeline in an isolated CoW workspace overlay with its attenuated
/// [`CapabilitySet`] and [`Budget::sub_budget`], returning the child's final `Done` cell
/// to the parent timeline.
struct RuntimeSpawner<L: LlmClient + 'static> {
    llm: Arc<L>,
    parent_store_root: PathBuf,
    parent_blobs: BlobStore,
    parent_timeline: String,
    parent_budget: Budget,
    children_spend: BudgetSpend,
    config: BasisConfig,
    config_base_dir: PathBuf,
    overlays: Arc<Mutex<OverlayManager>>,
    sandbox_mode: ShellSandboxMode,
    vm_config: VmConfig,
    pending_children: BTreeMap<String, PendingChild>,
    next_handle_seq: u64,
}

impl<L: LlmClient + 'static> SpawnHandler for RuntimeSpawner<L> {
    fn spawn(&mut self, request: &SpawnRequest) -> Result<SpawnHandle, VmError> {
        // Strictly attenuate child budget against the parent's live remaining allowance
        // (and reserve the requested slice so concurrent children cannot oversubscribe).
        let child_budget = self.parent_budget.sub_budget(request.budget)?;
        self.parent_budget.record_spend(BudgetSpend {
            tokens: request.budget.max_tokens,
            usd_cents: request.budget.max_usd_cents,
            wall_secs: request.budget.max_wall_secs,
            turns: request.budget.max_turns,
        })?;

        let overlay_dir = {
            let mut mgr = self.overlays.lock().map_err(|_| VmError::HostError {
                syscall: "spawn".to_owned(),
                detail: "overlay manager mutex poisoned".to_owned(),
            })?;
            let (dir, _) = mgr
                .fork_overlay(&self.parent_timeline, &request.name)
                .map_err(|e| e.into_vm_error("spawn"))?;
            dir
        };

        self.next_handle_seq += 1;
        let id = format!("child-{}", self.next_handle_seq);
        self.pending_children.insert(
            id.clone(),
            PendingChild {
                request: request.clone(),
                child_budget,
                overlay_dir,
            },
        );

        Ok(SpawnHandle {
            id,
            timeline: request.name.clone(),
        })
    }

    fn await_all(&mut self, handles: &[SpawnHandle]) -> Result<Vec<Cell>, VmError> {
        let mut results = Vec::with_capacity(handles.len());

        for handle in handles {
            let pending = self
                .pending_children
                .remove(&handle.id)
                .ok_or_else(|| VmError::InvalidArgument {
                    syscall: "await_all".to_owned(),
                    detail: format!("unknown spawn handle '{}'", handle.id),
                })?;

            let child_store_root = self
                .parent_store_root
                .join("children")
                .join(&pending.request.name);
            let child_timeline = Timeline::root(
                &pending.request.name,
                pending.request.capabilities.clone(),
                pending.child_budget,
            )?;

            let child_cfg = RuntimeConfig {
                store_root: child_store_root,
                workspace_root: pending.overlay_dir,
                config_base_dir: self.config_base_dir.clone(),
                basis_config: self.config.clone(),
                vm_config: self.vm_config,
                sandbox_mode: self.sandbox_mode,
            };

            let llm = Arc::clone(&self.llm);
            let prompt = pending.request.prompt.clone();
            let max_turns = pending.request.budget.max_turns.clamp(1, 64) as usize;
            let parent_blobs = self.parent_blobs.clone();

            let (done_cell, spent) =
                run_child_loop(child_cfg, child_timeline, llm, prompt, max_turns, &parent_blobs)
                    .map_err(|e| VmError::HostError {
                        syscall: "await_all".to_owned(),
                        detail: e.to_string(),
                    })?;

            self.children_spend.tokens = self.children_spend.tokens.saturating_add(spent.tokens);
            self.children_spend.usd_cents =
                self.children_spend.usd_cents.saturating_add(spent.usd_cents);
            self.children_spend.wall_secs =
                self.children_spend.wall_secs.saturating_add(spent.wall_secs);
            self.children_spend.turns = self.children_spend.turns.saturating_add(spent.turns);

            results.push(done_cell);
        }

        Ok(results)
    }
}

fn run_child_loop<L: LlmClient + 'static>(
    child_cfg: RuntimeConfig,
    child_timeline: Timeline,
    llm: Arc<L>,
    prompt: Option<String>,
    max_turns: usize,
    parent_blobs: &BlobStore,
) -> Result<(Cell, BudgetSpend), RuntimeError> {
    let mut child_rt = BasisRuntime::open(child_cfg, child_timeline, llm)?;
    if let Some(p) = prompt {
        child_rt.submit_user_message(&p)?;
    }

    let outcome = tokio::task::block_in_place(|| {
        tokio::runtime::Handle::current().block_on(child_rt.run_until_pause(max_turns))
    })?;

    let spent = BudgetSpend {
        tokens: child_rt.budget().spent_tokens(),
        usd_cents: child_rt.budget().spent_usd_cents(),
        wall_secs: child_rt.budget().spent_wall_secs(),
        turns: child_rt.budget().spent_turns(),
    };

    match outcome {
        StepOutcome::Done { cell, .. } => {
            let payload = child_rt.store().read_blob(cell.payload_ref())?;
            let _ = parent_blobs.put(&payload)?;
            Ok((*cell, spent))
        }
        other => Err(RuntimeError::Config(format!(
            "child timeline ended without done(): {other:?}"
        ))),
    }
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

    CapabilitySet {
        fs_globs: ["**".to_owned()].into_iter().collect(),
        act_verbs,
        oracles,
        network_hosts: BTreeSet::new(),
        max_fork_depth: 4,
    }
}
