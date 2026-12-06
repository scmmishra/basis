use std::collections::{BTreeMap, BTreeSet, VecDeque};

use basis_core::{Cell, CellId, Hash, Provenance};

/// Hot in-memory dependency graph for the active timeline.
///
/// Maintains `cells`, `snapshot` (`CellId -> Hash`), and `reverse_deps` in lockstep
/// so graph traversal, staleness cascades, and snapshot projections share a single
/// source of truth.
#[derive(Debug, Clone)]
pub(crate) struct CellGraph {
    snapshot: BTreeMap<CellId, Hash>,
    cells: BTreeMap<CellId, Cell>,
    reverse_deps: BTreeMap<CellId, BTreeSet<CellId>>,
}

impl CellGraph {
    pub(crate) fn from_loaded(
        snapshot: BTreeMap<CellId, Hash>,
        cells: BTreeMap<CellId, Cell>,
    ) -> Self {
        let mut reverse_deps: BTreeMap<CellId, BTreeSet<CellId>> = BTreeMap::new();
        for (&cid, cell) in &cells {
            for &dep in cell.depends_on() {
                reverse_deps.entry(dep).or_default().insert(cid);
            }
        }
        Self {
            snapshot,
            cells,
            reverse_deps,
        }
    }

    pub(crate) const fn snapshot(&self) -> &BTreeMap<CellId, Hash> {
        &self.snapshot
    }

    pub(crate) const fn cells(&self) -> &BTreeMap<CellId, Cell> {
        &self.cells
    }

    pub(crate) fn get(&self, id: CellId) -> Option<&Cell> {
        self.cells.get(&id)
    }

    pub(crate) fn contains(&self, id: CellId) -> bool {
        self.cells.contains_key(&id)
    }

    /// Computes what `snapshot` will look like after applying `changes`, without
    /// mutating RAM (so the DB transaction commits first).
    pub(crate) fn preview_snapshot(&self, changes: &[Cell]) -> BTreeMap<CellId, Hash> {
        let mut next = self.snapshot.clone();
        for cell in changes {
            next.insert(cell.id(), cell.hash());
        }
        next
    }

    /// Applies already-committed cell versions to RAM, keeping `snapshot`, `cells`,
    /// and `reverse_deps` strictly consistent.
    pub(crate) fn apply_changes(&mut self, changes: Vec<Cell>) {
        for cell in changes {
            let cid = cell.id();
            if let Some(old) = self.cells.get(&cid) {
                for &old_dep in old.depends_on() {
                    if let Some(set) = self.reverse_deps.get_mut(&old_dep) {
                        set.remove(&cid);
                    }
                }
            }
            for &dep in cell.depends_on() {
                self.reverse_deps.entry(dep).or_default().insert(cid);
            }
            self.snapshot.insert(cid, cell.hash());
            self.cells.insert(cid, cell);
        }
    }

    /// Returns all transitive upstream dependencies of `root`.
    pub(crate) fn ancestors_of(&self, root: CellId) -> BTreeSet<CellId> {
        ancestors_in_map(&[root], &self.cells)
    }

    /// Returns all transitive downstream dependents of `root` in BFS order.
    pub(crate) fn descendants_of(&self, root: CellId) -> Vec<CellId> {
        self.descendants_of_many(&[root])
    }

    /// Returns all transitive downstream dependents of `roots` in BFS order.
    pub(crate) fn descendants_of_many(&self, roots: &[CellId]) -> Vec<CellId> {
        let mut visited = BTreeSet::new();
        let mut order = Vec::new();
        let mut queue = VecDeque::new();

        for &root in roots {
            if let Some(children) = self.reverse_deps.get(&root) {
                for &child in children {
                    if visited.insert(child) {
                        queue.push_back(child);
                    }
                }
            }
        }

        while let Some(curr) = queue.pop_front() {
            order.push(curr);
            if let Some(children) = self.reverse_deps.get(&curr) {
                for &child in children {
                    if visited.insert(child) {
                        queue.push_back(child);
                    }
                }
            }
        }

        order
    }

    /// Builds invalidated (`Stale`, receipt-revoked) copies for a staleness cascade
    /// starting at `roots`, optionally including `roots` themselves and skipping any
    /// IDs present in `exclude`.
    pub(crate) fn stale_cascade(
        &self,
        roots: &[CellId],
        include_roots: bool,
        exclude: &BTreeSet<CellId>,
    ) -> Vec<Cell> {
        let mut targets = Vec::new();
        let mut seen = BTreeSet::new();

        if include_roots {
            for &root in roots {
                if !exclude.contains(&root) && seen.insert(root) {
                    targets.push(root);
                }
            }
        }

        for dep in self.descendants_of_many(roots) {
            if !exclude.contains(&dep) && seen.insert(dep) {
                targets.push(dep);
            }
        }

        targets
            .into_iter()
            .filter_map(|cid| self.cells.get(&cid).map(Cell::invalidated))
            .collect()
    }

    /// Returns the first transitive `Stale` upstream ancestor of `id`, if any.
    pub(crate) fn first_stale_ancestor(&self, id: CellId) -> Option<CellId> {
        self.ancestors_of(id).into_iter().find(|ancestor_id| {
            self.cells
                .get(ancestor_id)
                .is_some_and(|c| c.provenance() == Provenance::Stale)
        })
    }
}

/// Shared transitive upstream dependency walk over any `CellId -> Cell` map.
pub(crate) fn ancestors_in_map(
    roots: &[CellId],
    cells: &BTreeMap<CellId, Cell>,
) -> BTreeSet<CellId> {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();

    for &root in roots {
        if let Some(cell) = cells.get(&root) {
            for &dep in cell.depends_on() {
                if visited.insert(dep) {
                    queue.push_back(dep);
                }
            }
        }
    }

    while let Some(curr) = queue.pop_front() {
        if let Some(cell) = cells.get(&curr) {
            for &dep in cell.depends_on() {
                if visited.insert(dep) {
                    queue.push_back(dep);
                }
            }
        }
    }

    visited
}
