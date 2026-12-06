use basis_core::{BudgetLimits, CapabilitySet, Cell, CellId, Hash};
use serde::{Deserialize, Serialize};

use crate::VmError;

/// Request passed from the `act(action, args)` syscall to the host [`ActionHandler`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionRequest {
    pub action: String,
    pub args: serde_json::Value,
}

/// Output returned by [`ActionHandler::execute`], persisted by the kernel as an `Observed` cell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionOutput {
    pub key: Option<String>,
    pub payload: Vec<u8>,
}

/// Compact capability descriptor returned on demand by `query({ capabilities = "prefix.*" })`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitySchema {
    pub name: String,
    pub description: String,
    pub args_schema: serde_json::Value,
    pub approval: String,
}

/// Host-side handler for capability-gated `act(action, args)` side effects.
pub trait ActionHandler {
    fn execute(
        &mut self,
        request: &ActionRequest,
        capabilities: &CapabilitySet,
    ) -> Result<ActionOutput, VmError>;

    /// Discovers permitted `act()` capabilities and compact argument schemas matching
    /// `pattern` (e.g. `"github.*"` or `"*"`).
    fn list_capabilities(
        &self,
        _pattern: &str,
        _capabilities: &CapabilitySet,
    ) -> Vec<CapabilitySchema> {
        Vec::new()
    }

    /// Lifecycle hook invoked after `fork(child)` creates a child timeline from `parent`,
    /// allowing the host to materialize an isolated CoW workspace overlay.
    fn on_timeline_fork(&mut self, _parent: &str, _child: &str) -> Result<(), VmError> {
        Ok(())
    }

    /// Lifecycle hook invoked after `checkout(timeline)` switches the active timeline.
    fn on_timeline_checkout(&mut self, _timeline: &str) -> Result<(), VmError> {
        Ok(())
    }

    /// Lifecycle hook invoked after `drop_timeline(timeline, reason)` abandons a fork.
    fn on_timeline_drop(&mut self, _timeline: &str) -> Result<(), VmError> {
        Ok(())
    }

    /// Lifecycle hook invoked after `merge(child)` merges `child` into `target`, allowing
    /// the host to apply the child's workspace overlay patch onto `target`.
    fn on_timeline_merge(&mut self, _child: &str, _target: &str) -> Result<(), VmError> {
        Ok(())
    }
}

/// Request passed from the `verify(oracle, opts)` syscall to the host [`OracleHandler`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleRequest {
    pub oracle: String,
    pub target_cell_id: Option<CellId>,
    pub target_cell_hash: Option<Hash>,
    pub opts: serde_json::Value,
}

/// Structured result returned by an external approved Oracle.
///
/// Only when `passed == true` will the Rust kernel mint a [`basis_core::Receipt`]
/// and promote the target cell to [`basis_core::Provenance::Verified`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleOutcome {
    pub passed: bool,
    pub oracle_hash: Hash,
    pub timestamp: u64,
    pub summary: String,
    pub artifacts: Vec<Vec<u8>>,
}

/// Host-side handler for external `verify(oracle, opts)` oracle execution.
pub trait OracleHandler {
    fn verify(
        &mut self,
        request: &OracleRequest,
        capabilities: &CapabilitySet,
    ) -> Result<OracleOutcome, VmError>;
}

/// Attenuated spawn specification passed to [`SpawnHandler::spawn`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpawnRequest {
    pub name: String,
    pub capabilities: CapabilitySet,
    /// Optional explicit sub-budget requested by the guest script.
    /// When `None`, the host spawner allocates from its live remaining parent budget.
    pub budget: Option<BudgetLimits>,
    pub prompt: Option<String>,
    pub model: Option<String>,
}

/// Handle representing a spawned child timeline execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpawnHandle {
    pub id: String,
    pub timeline: String,
}

/// Host-side handler for fractal child timeline spawning (`spawn` / `await_all`).
pub trait SpawnHandler {
    fn spawn(&mut self, request: &SpawnRequest) -> Result<SpawnHandle, VmError>;
    fn await_all(&mut self, handles: &[SpawnHandle]) -> Result<Vec<Cell>, VmError>;
}

/// Default [`SpawnHandler`] for hosts that do not support spawning child timelines.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnsupportedSpawnHandler;

impl SpawnHandler for UnsupportedSpawnHandler {
    fn spawn(&mut self, _request: &SpawnRequest) -> Result<SpawnHandle, VmError> {
        Err(VmError::SpawnUnsupported)
    }

    fn await_all(&mut self, _handles: &[SpawnHandle]) -> Result<Vec<Cell>, VmError> {
        Err(VmError::SpawnUnsupported)
    }
}

/// Borrowed bundle of host callback implementations supplied to [`crate::BasisVm::eval_turn`].
pub struct HostCallbacks<'a> {
    pub actions: &'a mut dyn ActionHandler,
    pub oracles: &'a mut dyn OracleHandler,
    pub spawner: &'a mut dyn SpawnHandler,
}
