use basis_core::{CellId, Provenance};
use serde::{Deserialize, Serialize};

/// Filter predicate for graph and index queries against the active timeline.
///
/// All specified fields are combined with logical AND. Results are always
/// returned sorted stably by [`CellId`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryFilter {
    /// Return only transitive upstream ancestors of this cell.
    pub ancestors_of: Option<CellId>,
    /// Return only transitive downstream descendants of this cell.
    pub descendants_of: Option<CellId>,
    /// Restrict results to cells with this exact [`Provenance`].
    pub provenance: Option<Provenance>,
    /// If `true`, return only the `Stale` frontier: `Stale` cells that have no
    /// `Stale` upstream dependencies (root causes of staleness).
    pub stale_frontier: bool,
    /// Match cells whose `key` starts with this prefix.
    pub key_prefix: Option<String>,
    /// Case-insensitive substring match against the cell's key or UTF-8 payload.
    pub text_contains: Option<String>,
}

impl QueryFilter {
    /// Matches all cells in the active timeline.
    #[must_use]
    pub fn all() -> Self {
        Self::default()
    }

    /// Matches transitive upstream ancestors of `cell_id`.
    #[must_use]
    pub fn ancestors(cell_id: CellId) -> Self {
        Self {
            ancestors_of: Some(cell_id),
            ..Self::default()
        }
    }

    /// Matches transitive downstream descendants of `cell_id`.
    #[must_use]
    pub fn descendants(cell_id: CellId) -> Self {
        Self {
            descendants_of: Some(cell_id),
            ..Self::default()
        }
    }

    /// Matches the `Stale` frontier (root `Stale` cells with no `Stale` dependencies).
    #[must_use]
    pub fn stale_frontier() -> Self {
        Self {
            stale_frontier: true,
            ..Self::default()
        }
    }

    /// Matches cells with a specific [`Provenance`].
    #[must_use]
    pub fn with_provenance(provenance: Provenance) -> Self {
        Self {
            provenance: Some(provenance),
            ..Self::default()
        }
    }

    /// Matches cells whose key starts with `prefix`.
    #[must_use]
    pub fn key_prefix(prefix: impl Into<String>) -> Self {
        Self {
            key_prefix: Some(prefix.into()),
            ..Self::default()
        }
    }

    /// Matches cells whose key or UTF-8 payload contains `needle` (case-insensitive).
    #[must_use]
    pub fn text_contains(needle: impl Into<String>) -> Self {
        Self {
            text_contains: Some(needle.into()),
            ..Self::default()
        }
    }
}
