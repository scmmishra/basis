use std::collections::{BTreeMap, BTreeSet, VecDeque};

use basis_core::{Cell, CellId, Hash, Provenance};

use crate::graph::{ancestors_in_map, CellGraph};
use crate::StoreError;

/// Explicit 3-way classification of a cell present on a child branch relative to
/// its fork `base_snapshot` and the parent's current snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CellDelta {
    /// Unchanged on the branch since fork (`branch == base`).
    Unchanged,
    /// Added or modified on the branch while untouched on parent (`parent == base != branch`).
    BranchOnly { existed_in_base: bool },
    /// Modified identically on both sides (`parent == branch != base`).
    Converged,
    /// Modified differently on both sides (`parent != base && branch != base && parent != branch`).
    Conflict,
}

impl CellDelta {
    fn classify(
        base: Option<Hash>,
        parent: Option<Hash>,
        branch: Option<Hash>,
    ) -> Self {
        if branch == base {
            Self::Unchanged
        } else if parent == base {
            Self::BranchOnly {
                existed_in_base: base.is_some(),
            }
        } else if parent == branch {
            Self::Converged
        } else {
            Self::Conflict
        }
    }
}

/// Validated, immutable plan describing the exact mutations a merge will apply.
pub(crate) struct MergePlan {
    /// Branch cells to apply to the parent's snapshot (already persisted in `CELLS_TABLE`).
    pub(crate) branch_cells_to_apply: Vec<Cell>,
    /// Newly invalidated parent-only cells that must be persisted to `CELLS_TABLE`.
    pub(crate) parent_cells_to_invalidate: Vec<Cell>,
    /// IDs applied from the branch into parent.
    pub(crate) merged_ids: Vec<CellId>,
    /// IDs of parent-only cells cascaded to `Stale`.
    pub(crate) invalidated_parent_ids: Vec<CellId>,
}

/// Pure, zero-I/O 3-way merge planner and promotion gate evaluator.
pub(crate) fn plan_merge(
    branch_name: &str,
    parent_name: &str,
    base_snapshot: &BTreeMap<CellId, Hash>,
    branch_snapshot: &BTreeMap<CellId, Hash>,
    branch_cells: &BTreeMap<CellId, Cell>,
    parent_graph: &CellGraph,
    required_targets: Option<&[CellId]>,
) -> Result<MergePlan, StoreError> {
    let parent_snapshot = parent_graph.snapshot();
    let parent_cells = parent_graph.cells();

    // Step 1: Classify every branch cell via explicit 3-way CellDelta.
    let mut branch_only_ids = Vec::new();
    let mut inherited_flags = BTreeMap::new();

    for (&cid, &branch_hash) in branch_snapshot {
        let delta = CellDelta::classify(
            base_snapshot.get(&cid).copied(),
            parent_snapshot.get(&cid).copied(),
            Some(branch_hash),
        );
        match delta {
            CellDelta::Unchanged | CellDelta::Converged => {}
            CellDelta::Conflict => {
                return Err(StoreError::MergeGateFailed {
                    branch: branch_name.to_owned(),
                    reason: format!(
                        "conflict on cell {cid}: modified on both branch '{branch_name}' and parent '{parent_name}' since fork"
                    ),
                });
            }
            CellDelta::BranchOnly { existed_in_base } => {
                branch_only_ids.push(cid);
                inherited_flags.insert(cid, existed_in_base);
            }
        }
    }

    let branch_only_set: BTreeSet<CellId> = branch_only_ids.iter().copied().collect();

    // Step 1b: Detect 3-way logical-key conflicts where both parent and branch wrote
    // distinct non-Stale payloads to the same logical key since fork.
    let mut parent_changed_by_key: BTreeMap<&str, Vec<&Cell>> = BTreeMap::new();
    for (&pid, &parent_hash) in parent_snapshot {
        if base_snapshot.get(&pid) != Some(&parent_hash) {
            if let Some(p_cell) = parent_cells.get(&pid) {
                if p_cell.provenance() != Provenance::Stale {
                    if let Some(key) = p_cell.key() {
                        parent_changed_by_key.entry(key).or_default().push(p_cell);
                    }
                }
            }
        }
    }
    for &cid in &branch_only_ids {
        if let Some(b_cell) = branch_cells.get(&cid) {
            if b_cell.provenance() == Provenance::Stale {
                continue;
            }
            if let Some(key) = b_cell.key() {
                if let Some(parent_changed) = parent_changed_by_key.get(key) {
                    if let Some(conflicting) = parent_changed.iter().find(|p| {
                        p.id() != cid && p.payload_ref() != b_cell.payload_ref()
                    }) {
                        return Err(StoreError::MergeGateFailed {
                            branch: branch_name.to_owned(),
                            reason: format!(
                                "3-way conflict on key '{key}': modified on both branch '{branch_name}' (cell {cid}) and parent '{parent_name}' (cell {}) since fork",
                                conflicting.id()
                            ),
                        });
                    }
                }
            }
        }
    }

    // Step 2: Validate every branch-only cell against staleness & dependency gates.
    for &cid in &branch_only_ids {
        let cell = branch_cells
            .get(&cid)
            .ok_or(StoreError::CellNotFound(cid))?;

        if cell.provenance() == Provenance::Stale {
            let existed_in_base = inherited_flags.get(&cid).copied().unwrap_or(false);
            if !existed_in_base {
                return Err(StoreError::MergeGateFailed {
                    branch: branch_name.to_owned(),
                    reason: format!("branch-created cell {cid} is Stale"),
                });
            }
            continue;
        }

        if let Some(reason) = check_merged_dependencies(
            cid,
            &branch_only_set,
            base_snapshot,
            branch_cells,
            parent_snapshot,
            parent_cells,
        ) {
            return Err(StoreError::MergeGateFailed {
                branch: branch_name.to_owned(),
                reason: format!("cell {cid} {reason}"),
            });
        }
    }

    // Step 3: Enforce explicit required_targets gate if supplied.
    if let Some(targets) = required_targets {
        if targets.is_empty() {
            return Err(StoreError::MergeGateFailed {
                branch: branch_name.to_owned(),
                reason: "required_targets must not be empty".to_owned(),
            });
        }

        for &target_id in targets {
            let target_cell =
                branch_cells
                    .get(&target_id)
                    .ok_or_else(|| StoreError::MergeGateFailed {
                        branch: branch_name.to_owned(),
                        reason: format!("required target cell {target_id} not found on branch"),
                    })?;

            if target_cell.provenance() != Provenance::Verified {
                return Err(StoreError::MergeGateFailed {
                    branch: branch_name.to_owned(),
                    reason: format!(
                        "required target cell {target_id} has provenance {} (expected Verified)",
                        target_cell.provenance()
                    ),
                });
            }

            if let Some(reason) = check_merged_dependencies(
                target_id,
                &branch_only_set,
                base_snapshot,
                branch_cells,
                parent_snapshot,
                parent_cells,
            ) {
                return Err(StoreError::MergeGateFailed {
                    branch: branch_name.to_owned(),
                    reason: format!("required target cell {target_id} {reason}"),
                });
            }
        }
    }

    // Step 4: Enforce baseline coverage gate on every merge with branch-only changes.
    if !branch_only_ids.is_empty() {
        let verified_changed: Vec<CellId> = branch_only_ids
            .iter()
            .copied()
            .filter(|cid| {
                branch_cells
                    .get(cid)
                    .is_some_and(|c| c.provenance() == Provenance::Verified)
            })
            .collect();

        if verified_changed.is_empty() {
            return Err(StoreError::MergeGateFailed {
                branch: branch_name.to_owned(),
                reason: "branch has unverified changes and no Verified target cells".to_owned(),
            });
        }

        let verified_ancestors = ancestors_in_map(&verified_changed, branch_cells);
        for &cid in &branch_only_ids {
            if let Some(cell) = branch_cells.get(&cid) {
                if cell.provenance() == Provenance::Inferred && !verified_ancestors.contains(&cid) {
                    return Err(StoreError::MergeGateFailed {
                        branch: branch_name.to_owned(),
                        reason: format!(
                            "changed Inferred cell {cid} is not Verified and not covered by a Verified target"
                        ),
                    });
                }
            }
        }
    }

    // Step 5: Compute parent-only staleness cascade for replaced payloads or newly Stale inherited cells.
    let mut parent_stale_roots = Vec::new();
    let mut branch_cells_to_apply = Vec::with_capacity(branch_only_ids.len());

    for &cid in &branch_only_ids {
        let new_branch = branch_cells
            .get(&cid)
            .ok_or(StoreError::CellNotFound(cid))?;
        if let Some(old_parent) = parent_cells.get(&cid) {
            if old_parent.payload_ref() != new_branch.payload_ref()
                || (old_parent.provenance() != Provenance::Stale
                    && new_branch.provenance() == Provenance::Stale)
            {
                parent_stale_roots.push(cid);
            }
        }
        branch_cells_to_apply.push(new_branch.clone());
    }

    let parent_cells_to_invalidate =
        parent_graph.stale_cascade(&parent_stale_roots, false, &branch_only_set);
    let invalidated_parent_ids = parent_cells_to_invalidate.iter().map(Cell::id).collect();

    Ok(MergePlan {
        branch_cells_to_apply,
        parent_cells_to_invalidate,
        merged_ids: branch_only_ids,
        invalidated_parent_ids,
    })
}

fn check_merged_dependencies(
    root: CellId,
    branch_only_set: &BTreeSet<CellId>,
    base_snapshot: &BTreeMap<CellId, Hash>,
    branch_cells: &BTreeMap<CellId, Cell>,
    parent_snapshot: &BTreeMap<CellId, Hash>,
    parent_cells: &BTreeMap<CellId, Cell>,
) -> Option<String> {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();

    if let Some(root_cell) = branch_cells.get(&root) {
        for &dep in root_cell.depends_on() {
            if visited.insert(dep) {
                queue.push_back(dep);
            }
        }
    }

    while let Some(dep_id) = queue.pop_front() {
        let effective = if branch_only_set.contains(&dep_id) {
            branch_cells.get(&dep_id)
        } else {
            if let (Some(&base_hash), Some(&parent_hash)) =
                (base_snapshot.get(&dep_id), parent_snapshot.get(&dep_id))
            {
                if base_hash != parent_hash {
                    if let Some(parent_cell) = parent_cells.get(&dep_id) {
                        if parent_cell.provenance() == Provenance::Stale {
                            return Some(format!("depends on Stale cell {dep_id} on parent"));
                        }
                        if branch_cells
                            .get(&dep_id)
                            .is_some_and(|b| b.payload_ref() != parent_cell.payload_ref())
                        {
                            return Some(format!(
                                "depends on upstream cell {dep_id} whose payload mutated on parent since fork"
                            ));
                        }
                    }
                }
            }
            parent_cells
                .get(&dep_id)
                .or_else(|| branch_cells.get(&dep_id))
        };

        if let Some(dep_cell) = effective {
            if dep_cell.provenance() == Provenance::Stale {
                return Some(format!("depends on Stale cell {dep_id}"));
            }
            for &next_dep in dep_cell.depends_on() {
                if visited.insert(next_dep) {
                    queue.push_back(next_dep);
                }
            }
        }
    }

    None
}
