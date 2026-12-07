use std::cell::RefCell;
use std::sync::atomic::Ordering;

use basis_core::{Cell, CellId};
use basis_store::BasisStore;
use serde::{Deserialize, Serialize};

use crate::host::HostCallbacks;
use crate::sandbox::{arm_sandbox, create_stripped_luau, is_memory_error, VmConfig};
use crate::syscalls::{bind_syscalls, extract_vm_error, is_done_signal, TurnContext};
use crate::VmError;

/// Audit record of a single kernel syscall invoked during a Luau turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyscallRecord {
    pub name: String,
    pub detail: String,
}

/// Diagnostic trace captured during a Luau turn (preserved even when a turn fails mid-script).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnTrace {
    /// Ordered trace of kernel syscalls executed prior to completion or failure.
    pub syscalls: Vec<SyscallRecord>,
    /// Relative paths touched by `read_file` / `write_file` / `edit_file` during the turn.
    pub touched_paths: Vec<String>,
    /// Action verb names invoked via `act()` during the turn.
    pub invoked_actions: Vec<String>,
}

/// Structured result of executing a single sandboxed Luau guest turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnOutcome {
    /// Ordered trace of kernel syscalls executed during the turn.
    pub syscalls: Vec<SyscallRecord>,
    /// Cell IDs persistently pinned to the Viewport lenses via `query({ pin = ... })`.
    pub pinned_lenses: Vec<CellId>,
    /// Cell IDs pinned ephemerally (auto-unpin after 1 turn unless promoted).
    pub ephemeral_pins: Vec<CellId>,
    /// Cell IDs explicitly unpinned via `query({ unpin = ... })`.
    pub unpinned_lenses: Vec<CellId>,
    /// Conversational prose emitted via `reply(text)`.
    pub replies: Vec<String>,
    /// Final result cell if the script called `done(summary)` to terminate the loop.
    pub done_cell: Option<Cell>,
    /// Cell IDs returned by non-write `act()` calls (`action != "write_file" && action != "edit_file"`).
    pub fresh_observations: Vec<CellId>,
    /// Relative paths touched by `read_file` / `write_file` / `edit_file` during the turn.
    pub touched_paths: Vec<String>,
    /// Action verb names invoked via `act()` during the turn.
    pub invoked_actions: Vec<String>,
}

/// Sandboxed Luau VM runner for the Basis cognitive kernel.
///
/// Each [`BasisVm::eval_turn`] call resets the Truth Engine's turn-scoped read set,
/// boots a fresh disposable Luau sandbox with hard memory and interrupt ceilings,
/// binds the kernel syscall API, and returns a structured [`TurnOutcome`].
#[derive(Debug, Clone, Default)]
pub struct BasisVm {
    config: VmConfig,
}

impl BasisVm {
    /// Creates a new [`BasisVm`] with the supplied resource limits.
    #[must_use]
    pub const fn new(config: VmConfig) -> Self {
        Self { config }
    }

    /// Returns the configured [`VmConfig`].
    #[must_use]
    pub const fn config(&self) -> VmConfig {
        self.config
    }

    /// Evaluates one guest Luau script turn against `store` and `host`.
    ///
    /// Always calls `store.reset_read_set()` prior to script execution.
    pub fn eval_turn(
        &self,
        script: &str,
        store: &mut BasisStore,
        host: &mut HostCallbacks<'_>,
    ) -> Result<TurnOutcome, VmError> {
        self.eval_turn_with_trace(script, store, host)
            .map_err(|(err, _)| err)
    }

    /// Evaluates one guest Luau script turn, returning the ordered syscall trace and
    /// captured turn signals executed prior to failure on any error (enabling partial-turn
    /// error diagnostics and deterministic projection matching on recovery turns).
    pub fn eval_turn_with_trace(
        &self,
        script: &str,
        store: &mut BasisStore,
        host: &mut HostCallbacks<'_>,
    ) -> Result<TurnOutcome, (VmError, Box<TurnTrace>)> {
        let active_name = store.active_timeline().name().to_owned();
        self.eval_turn_with_session_root(script, store, host, &active_name)
    }

    /// Evaluates one guest Luau script turn anchored to `session_root_timeline`.
    ///
    /// `checkout()` and `drop_timeline()` are permitted anywhere inside the subtree rooted
    /// at `session_root_timeline` (e.g. an interactive session rooted at `"main"` can check
    /// out a fork, work across multiple turns, then check out `"main"` again to `merge()`),
    /// while a spawned child runtime rooted at its child timeline can never escape to its
    /// parent or siblings.
    pub fn eval_turn_with_session_root(
        &self,
        script: &str,
        store: &mut BasisStore,
        host: &mut HostCallbacks<'_>,
        session_root_timeline: &str,
    ) -> Result<TurnOutcome, (VmError, Box<TurnTrace>)> {
        store.reset_read_set();

        let lua = create_stripped_luau().map_err(|e| (e, Box::new(TurnTrace::default())))?;
        let ctx = RefCell::new(
            TurnContext::new_rooted(store, host, session_root_timeline)
                .map_err(|e| (e, Box::new(TurnTrace::default())))?,
        );

        let mut tripped_flag = None;
        let exec_result = lua.scope(|scope| {
            // Bind syscalls before `arm_sandbox` because `lua.sandbox(true)` freezes globals.
            bind_syscalls(&lua, scope, &ctx)
                .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;

            let tripped = arm_sandbox(&lua, self.config)
                .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
            tripped_flag = Some(tripped);

            lua.load(script).set_name("guest_turn").exec()
        });

        let turn_ctx = ctx.into_inner();

        // Interrupt ceiling cannot be bypassed via `pcall`.
        if tripped_flag
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::SeqCst))
        {
            return Err((
                VmError::InstructionLimitExceeded {
                    limit: self.config.max_interrupts,
                },
                Box::new(turn_ctx.into_trace()),
            ));
        }

        // Human approval gates cannot be bypassed or swallowed via `pcall(act, ...)`.
        if let Some((action, args)) = turn_ctx.pending_approval.clone() {
            return Err((
                VmError::ApprovalRequired { action, args },
                Box::new(turn_ctx.into_trace()),
            ));
        }

        match exec_result {
            Ok(()) => Ok(turn_ctx.into_outcome()),
            Err(err) => {
                if is_done_signal(&err) {
                    return Ok(turn_ctx.into_outcome());
                }
                let trace = Box::new(turn_ctx.into_trace());
                if is_memory_error(&err) {
                    return Err((
                        VmError::MemoryLimitExceeded {
                            limit_bytes: self.config.memory_limit_bytes,
                        },
                        trace,
                    ));
                }
                if let Some(vm_err) = extract_vm_error(&err) {
                    return Err((vm_err, trace));
                }
                let vm_err = match err {
                    mlua::Error::SyntaxError { message, .. } => VmError::SyntaxError(message),
                    other => VmError::RuntimeError(other.to_string()),
                };
                Err((vm_err, trace))
            }
        }
    }
}
