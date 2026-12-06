use std::collections::BTreeSet;

use basis_core::{Cell, CellId, Provenance};
use serde::{Deserialize, Serialize};

use crate::blob::BlobStore;
use crate::graph::CellGraph;
use crate::StoreError;

/// Filter predicate for graph and text queries against the active timeline.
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
    /// ASCII case-insensitive substring match against the cell's key or UTF-8 payload.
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

    /// Matches cells whose key or UTF-8 payload contains `needle` (ASCII case-insensitive).
    #[must_use]
    pub fn text_contains(needle: impl Into<String>) -> Self {
        Self {
            text_contains: Some(needle.into()),
            ..Self::default()
        }
    }
}

/// Executes `filter` against the active timeline's hot [`CellGraph`], reading
/// payload blobs lazily only for `text_contains` candidates whose keys do not match.
pub(crate) fn execute_query(
    graph: &CellGraph,
    blobs: &BlobStore,
    filter: &QueryFilter,
) -> Result<Vec<Cell>, StoreError> {
    let ancestor_set = match filter.ancestors_of {
        Some(id) => {
            if !graph.contains(id) {
                return Err(StoreError::CellNotFound(id));
            }
            Some(graph.ancestors_of(id))
        }
        None => None,
    };

    let descendant_set = match filter.descendants_of {
        Some(id) => {
            if !graph.contains(id) {
                return Err(StoreError::CellNotFound(id));
            }
            let set: BTreeSet<CellId> = graph.descendants_of(id).into_iter().collect();
            Some(set)
        }
        None => None,
    };

    let text_needle = filter
        .text_contains
        .as_deref()
        .map(str::to_ascii_lowercase);

    let mut results = Vec::new();

    for (&cid, cell) in graph.cells() {
        if let Some(ref set) = ancestor_set {
            if !set.contains(&cid) {
                continue;
            }
        }
        if let Some(ref set) = descendant_set {
            if !set.contains(&cid) {
                continue;
            }
        }
        if let Some(prov) = filter.provenance {
            if cell.provenance() != prov {
                continue;
            }
        }
        if filter.stale_frontier {
            if cell.provenance() != Provenance::Stale {
                continue;
            }
            let has_stale_parent = cell
                .depends_on()
                .iter()
                .any(|&dep| graph.get(dep).is_some_and(|c| c.provenance() == Provenance::Stale));
            if has_stale_parent {
                continue;
            }
        }
        if let Some(ref prefix) = filter.key_prefix {
            match cell.key() {
                Some(k) if k.starts_with(prefix.as_str()) => {}
                _ => continue,
            }
        }
        if let Some(ref needle) = text_needle {
            let key_matched = cell
                .key()
                .is_some_and(|k| k.to_ascii_lowercase().contains(needle.as_str()));
            if !key_matched {
                let payload = blobs.get(cell.payload_ref())?;
                let payload_lower = String::from_utf8_lossy(&payload).to_ascii_lowercase();
                if !payload_lower.contains(needle.as_str()) {
                    continue;
                }
            }
        }

        results.push(cell.clone());
    }

    // BTreeMap iteration is already stably sorted by CellId.
    Ok(results)
}
