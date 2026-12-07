use basis_core::{CellId, Provenance};
use basis_vm::SyscallRecord;
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;

use crate::{StepOutcome, TokenUsage};

/// Compact summary of a single pinned lens for ambient UI rails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedLensSummary {
    pub key: String,
    pub cell_id: CellId,
    pub provenance: Provenance,
    pub estimated_tokens: usize,
}

/// Read-only snapshot of active timeline identity, spend, cache efficiency, and pinned lenses.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ViewportSummary {
    pub timeline: String,
    pub readonly: bool,
    pub turn: u64,
    pub total_usd_cents: u64,
    /// Cumulative prompt-cache hit percentage (`0..=100`), or `None` if no input tokens yet.
    pub cache_hit_pct: Option<u8>,
    pub total_tokens: u64,
    pub pinned_tokens: usize,
    pub viewport_token_budget: usize,
    pub is_overflow: bool,
    pub pins: Vec<PinnedLensSummary>,
}

/// Decoupled kernel events emitted over a `tokio::sync::mpsc` channel during [`crate::BasisRuntime::step_turn`].
///
/// Frontends (such as `basis-tui`) consume this stream without coupling UI state into `basis-runtime`.
#[derive(Debug)]
pub enum RuntimeEvent {
    /// A new Read–Eval–Render turn has begun on `timeline`.
    TurnStarted { turn: u64, timeline: String },
    /// A guest Luau syscall completed (emitted with a concise 1-line detail).
    SyscallCompleted(SyscallRecord),
    /// Active timeline identity, budget/cache telemetry, and pinned lens summary refreshed.
    ViewportUpdated(ViewportSummary),
    /// A `basis.toml` `approval = "human"` action paused execution awaiting `[y/N]` resolution.
    ApprovalRequested {
        action: String,
        args: serde_json::Value,
        reply_tx: oneshot::Sender<bool>,
    },
    /// The turn finished with a structured [`StepOutcome`], token usage, and cumulative spend telemetry.
    TurnFinished {
        outcome: Box<StepOutcome>,
        usage: TokenUsage,
        total_tokens: u64,
        total_usd_cents: u64,
    },
    /// An error occurred during turn execution (LLM, protocol, or host failure).
    TurnError(String),
}
