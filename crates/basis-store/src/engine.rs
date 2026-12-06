use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use basis_core::{
    BlobHash, Budget, BudgetLimits, CapabilitySet, Cell, CellId, CoreError, Hash, Provenance,
    Receipt, Timeline,
};

use crate::blob::BlobStore;
use crate::db::{AuditSnapshot, MetadataDb, TimelineRecord};
use crate::{QueryFilter, StoreError};

const DEFAULT_ROOT_TIMELINE: &str = "main";
const DEFAULT_MAX_FORK_DEPTH: u32 = 8;

/// Summary returned by [`BasisStore::merge`] and [`BasisStore::merge_with_targets`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeReport {
    /// Cell IDs applied from the child branch into the active parent timeline.
    pub merged_cells: Vec<CellId>,
    /// Downstream parent cells invalidated because a merged cell replaced an existing payload.
    pub invalidated_parent_cells: Vec<CellId>,
}

/// Summary returned by [`BasisStore::gc`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GcReport {
    pub swept_cells: usize,
    pub swept_blobs: usize,
    pub retained_cells: usize,
    pub retained_blobs: usize,
}

/// Hot in-memory working set for the currently active timeline.
///
/// Keeps only the active timeline's graph structure (cell headers and reverse
/// dependency edges) hot in RAM; payloads stay in the content-addressed blob store.
#[derive(Debug, Clone)]
struct WorkingSet {
    timeline: Timeline,
    snapshot: BTreeMap<CellId, Hash>,
    base_snapshot: BTreeMap<CellId, Hash>,
    cells: BTreeMap<CellId, Cell>,
    reverse_deps: BTreeMap<CellId, BTreeSet<CellId>>,
}

impl WorkingSet {
    fn from_loaded(
        timeline: Timeline,
        snapshot: BTreeMap<CellId, Hash>,
        base_snapshot: BTreeMap<CellId, Hash>,
        cells: BTreeMap<CellId, Cell>,
    ) -> Self {
        let mut reverse_deps: BTreeMap<CellId, BTreeSet<CellId>> = BTreeMap::new();
        for (&cid, cell) in &cells {
            for &dep in cell.depends_on() {
                reverse_deps.entry(dep).or_default().insert(cid);
            }
        }
        Self {
            timeline,
            snapshot,
            base_snapshot,
            cells,
            reverse_deps,
        }
    }

    fn upsert_cell(&mut self, cell: Cell) {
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

    fn record(&self) -> TimelineRecord {
        TimelineRecord {
            timeline: self.timeline.clone(),
            snapshot: self.snapshot.clone(),
            base_snapshot: self.base_snapshot.clone(),
        }
    }

    fn ancestors_of(&self, root: CellId) -> BTreeSet<CellId> {
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        if let Some(cell) = self.cells.get(&root) {
            for &dep in cell.depends_on() {
                if visited.insert(dep) {
                    queue.push_back(dep);
                }
            }
        }
        while let Some(curr) = queue.pop_front() {
            if let Some(cell) = self.cells.get(&curr) {
                for &dep in cell.depends_on() {
                    if visited.insert(dep) {
                        queue.push_back(dep);
                    }
                }
            }
        }
        visited
    }

    fn descendants_of(&self, root: CellId) -> Vec<CellId> {
        let mut visited = BTreeSet::new();
        let mut order = Vec::new();
        let mut queue = VecDeque::new();
        if let Some(children) = self.reverse_deps.get(&root) {
            for &child in children {
                if visited.insert(child) {
                    queue.push_back(child);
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
}

/// Tiered local storage + Truth Engine for the Basis kernel.
///
/// Combines:
/// - A write-once content-addressed BLAKE3 [`BlobStore`] (`<root>/blobs/`),
/// - A transactional `redb` [`MetadataDb`] (`<root>/meta.redb`),
/// - A hot in-memory working set for the active timeline's graph structure, and
/// - Turn-scoped auto-dependency tracking, staleness cascades, promotion gates,
///   timeline branching/merging, and mark-and-sweep garbage collection.
pub struct BasisStore {
    root: PathBuf,
    blobs: BlobStore,
    db: MetadataDb,
    working_set: WorkingSet,
    read_set: BTreeSet<CellId>,
}

impl BasisStore {
    /// Opens an existing store at `root`, or initializes a new store with a default
    /// `"main"` root timeline if none exists yet.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, StoreError> {
        let default_root = Timeline::root(
            DEFAULT_ROOT_TIMELINE,
            CapabilitySet {
                max_fork_depth: DEFAULT_MAX_FORK_DEPTH,
                ..CapabilitySet::empty()
            },
            Budget::new(BudgetLimits {
                max_tokens: u64::MAX,
                max_usd_cents: u64::MAX,
                max_wall_secs: u64::MAX,
                max_turns: u64::MAX,
            }),
        )?;
        Self::open_with_root(root, default_root)
    }

    /// Opens an existing store at `root`, or initializes a new store using `root_timeline`
    /// if the directory has not been initialized yet.
    pub fn open_with_root(
        root: impl AsRef<Path>,
        root_timeline: Timeline,
    ) -> Result<Self, StoreError> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(&root)?;

        let blobs = BlobStore::open(root.join("blobs"))?;
        let db = MetadataDb::open(root.join("meta.redb"))?;

        let active_name = match db.get_active_timeline_name()? {
            Some(name) => name,
            None => {
                let record = TimelineRecord {
                    timeline: root_timeline,
                    snapshot: BTreeMap::new(),
                    base_snapshot: BTreeMap::new(),
                };
                let name = record.timeline.name().to_owned();
                db.init_root_timeline(&record)?;
                name
            }
        };

        let working_set = load_working_set(&db, &active_name)?;

        Ok(Self {
            root,
            blobs,
            db,
            working_set,
            read_set: BTreeSet::new(),
        })
    }

    /// Returns the root directory of this store.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns a reference to the underlying [`BlobStore`].
    #[must_use]
    pub const fn blob_store(&self) -> &BlobStore {
        &self.blobs
    }

    /// Returns metadata for the currently active [`Timeline`].
    #[must_use]
    pub const fn active_timeline(&self) -> &Timeline {
        &self.working_set.timeline
    }

    /// Returns a read-only view of the active timeline's cell snapshot (`CellId -> Hash`).
    #[must_use]
    pub const fn active_snapshot(&self) -> &BTreeMap<CellId, Hash> {
        &self.working_set.snapshot
    }

    /// Lists all timeline names currently present in the store.
    pub fn list_timelines(&self) -> Result<Vec<String>, StoreError> {
        let mut names: Vec<String> = self
            .db
            .list_timelines()?
            .into_iter()
            .map(|r| r.timeline.name().to_owned())
            .collect();
        names.sort();
        Ok(names)
    }

    // -----------------------------------------------------------------------
    // Truth Engine: turn-scoped read-set tracking & cell reads/writes
    // -----------------------------------------------------------------------

    /// Clears the turn-scoped dependency read set. Should be called at the start
    /// of each guest VM turn.
    pub fn reset_read_set(&mut self) {
        self.read_set.clear();
    }

    /// Returns the cell IDs read during the current turn.
    #[must_use]
    pub const fn read_set(&self) -> &BTreeSet<CellId> {
        &self.read_set
    }

    /// Reads a cell from the active timeline and records `id` in the turn-scoped
    /// dependency read set.
    pub fn get(&mut self, id: CellId) -> Result<Cell, StoreError> {
        let cell = self
            .working_set
            .cells
            .get(&id)
            .cloned()
            .ok_or(StoreError::CellNotFound(id))?;
        self.read_set.insert(id);
        Ok(cell)
    }

    /// Reads a cell from the active timeline WITHOUT adding `id` to the turn read set.
    #[must_use]
    pub fn peek(&self, id: CellId) -> Option<&Cell> {
        self.working_set.cells.get(&id)
    }

    /// Reads raw payload bytes from the content-addressed blob store.
    pub fn read_blob(&self, hash: BlobHash) -> Result<Vec<u8>, StoreError> {
        self.blobs.get(hash)
    }

    /// Writes a new `Inferred` cell whose `depends_on` is automatically populated
    /// from the active turn-scoped read set.
    pub fn put(&mut self, key: Option<String>, payload: &[u8]) -> Result<Cell, StoreError> {
        let deps: Vec<CellId> = self.read_set.iter().copied().collect();
        self.insert_new_cell(key, payload, Provenance::Inferred, deps)
    }

    /// Writes a new `Observed` cell (returned from an external read/action).
    pub fn put_observed(
        &mut self,
        key: Option<String>,
        payload: &[u8],
        depends_on: Vec<CellId>,
    ) -> Result<Cell, StoreError> {
        self.insert_new_cell(key, payload, Provenance::Observed, depends_on)
    }

    /// Writes a new `Asserted` cell (direct human user input).
    pub fn put_asserted(&mut self, key: Option<String>, payload: &[u8]) -> Result<Cell, StoreError> {
        self.insert_new_cell(key, payload, Provenance::Asserted, Vec::new())
    }

    fn insert_new_cell(
        &mut self,
        key: Option<String>,
        payload: &[u8],
        provenance: Provenance,
        depends_on: Vec<CellId>,
    ) -> Result<Cell, StoreError> {
        let blob_hash = self.blobs.put(payload)?;
        let cell = Cell::new(key, blob_hash, provenance, depends_on)?;

        // Never silently downgrade an existing Verified cell with identical
        // payload and dependencies back to Inferred/Observed.
        if let Some(existing) = self.working_set.cells.get(&cell.id()) {
            if existing.provenance() == Provenance::Verified
                && existing.payload_ref() == cell.payload_ref()
                && existing.depends_on() == cell.depends_on()
            {
                return Ok(existing.clone());
            }
        }

        let mut next_record = self.working_set.record();
        next_record.snapshot.insert(cell.id(), cell.hash());

        self.db
            .commit_cells_and_timeline(std::slice::from_ref(&cell), &next_record)?;
        self.working_set.upsert_cell(cell.clone());
        Ok(cell)
    }

    /// Replaces the payload of an existing `Observed` cell (e.g., when a backing file
    /// or external resource mutates) and cascades [`Provenance::Stale`] to all
    /// downstream dependents, revoking any attached [`Receipt`]s.
    pub fn update_observed(
        &mut self,
        id: CellId,
        new_payload: &[u8],
    ) -> Result<(Cell, Vec<CellId>), StoreError> {
        let existing = self
            .working_set
            .cells
            .get(&id)
            .cloned()
            .ok_or(StoreError::CellNotFound(id))?;

        if existing.provenance() != Provenance::Observed {
            return Err(StoreError::NotObservedCell {
                id,
                provenance: existing.provenance(),
            });
        }

        let new_blob = self.blobs.put(new_payload)?;
        let updated = Cell::with_id(
            existing.id(),
            existing.key().map(ToOwned::to_owned),
            new_blob,
            Provenance::Observed,
            existing.depends_on().to_vec(),
        )?;

        let downstream_ids = self.working_set.descendants_of(id);
        let mut to_commit = Vec::with_capacity(1 + downstream_ids.len());
        let mut next_record = self.working_set.record();

        next_record.snapshot.insert(updated.id(), updated.hash());
        to_commit.push(updated.clone());

        for &dep_id in &downstream_ids {
            if let Some(dep_cell) = self.working_set.cells.get(&dep_id) {
                let stale_cell = dep_cell.invalidated();
                next_record
                    .snapshot
                    .insert(stale_cell.id(), stale_cell.hash());
                to_commit.push(stale_cell);
            }
        }

        self.db.commit_cells_and_timeline(&to_commit, &next_record)?;
        for cell in to_commit {
            self.working_set.upsert_cell(cell);
        }

        Ok((updated, downstream_ids))
    }

    // -----------------------------------------------------------------------
    // Truth Engine: promotion & staleness cascade
    // -----------------------------------------------------------------------

    /// Promotes an `Inferred` or `Observed` cell to [`Provenance::Verified`] using a
    /// validated oracle [`Receipt`].
    ///
    /// Rejects promotion if:
    /// - the cell is not `Inferred` or `Observed` (e.g., already `Stale`),
    /// - the receipt is invalid or its `input_hash` does not match `cell.hash()`, or
    /// - any transitive upstream dependency of the cell is currently `Stale`.
    pub fn promote(&mut self, id: CellId, receipt: Receipt) -> Result<Cell, StoreError> {
        let existing = self
            .working_set
            .cells
            .get(&id)
            .cloned()
            .ok_or(StoreError::CellNotFound(id))?;

        for ancestor_id in self.working_set.ancestors_of(id) {
            if let Some(ancestor) = self.working_set.cells.get(&ancestor_id) {
                if ancestor.provenance() == Provenance::Stale {
                    return Err(StoreError::InvalidPromotion {
                        id,
                        provenance: existing.provenance(),
                        reason: format!("upstream dependency {ancestor_id} is Stale"),
                    });
                }
            }
        }

        let promoted = existing.promoted(receipt).map_err(|err| match err {
            CoreError::InvalidPromotion { provenance, reason } => StoreError::InvalidPromotion {
                id,
                provenance,
                reason,
            },
            other => StoreError::Core(other),
        })?;

        let mut next_record = self.working_set.record();
        next_record.snapshot.insert(promoted.id(), promoted.hash());

        self.db
            .commit_cells_and_timeline(std::slice::from_ref(&promoted), &next_record)?;
        self.working_set.upsert_cell(promoted.clone());
        Ok(promoted)
    }

    /// Marks `id` and all transitive downstream dependents [`Provenance::Stale`],
    /// revoking any attached [`Receipt`]s.
    ///
    /// Returns the list of all invalidated [`CellId`]s, starting with `id`.
    pub fn invalidate(&mut self, id: CellId) -> Result<Vec<CellId>, StoreError> {
        if !self.working_set.cells.contains_key(&id) {
            return Err(StoreError::CellNotFound(id));
        }

        let mut affected = Vec::new();
        affected.push(id);
        affected.extend(self.working_set.descendants_of(id));

        let mut to_commit = Vec::with_capacity(affected.len());
        let mut next_record = self.working_set.record();

        for &cid in &affected {
            if let Some(cell) = self.working_set.cells.get(&cid) {
                let stale = cell.invalidated();
                next_record.snapshot.insert(stale.id(), stale.hash());
                to_commit.push(stale);
            }
        }

        self.db.commit_cells_and_timeline(&to_commit, &next_record)?;
        for cell in to_commit {
            self.working_set.upsert_cell(cell);
        }

        Ok(affected)
    }

    // -----------------------------------------------------------------------
    // Graph & text queries
    // -----------------------------------------------------------------------

    /// Executes a [`QueryFilter`] against the active timeline's hot working set.
    ///
    /// Graph and key filters run purely in RAM; `text_contains` checks keys first
    /// and reads payload blobs lazily only for candidate cells passing cheaper filters.
    /// Returned cells are sorted stably by [`CellId`].
    pub fn query(&self, filter: &QueryFilter) -> Result<Vec<Cell>, StoreError> {
        let ancestor_set = match filter.ancestors_of {
            Some(id) => {
                if !self.working_set.cells.contains_key(&id) {
                    return Err(StoreError::CellNotFound(id));
                }
                Some(self.working_set.ancestors_of(id))
            }
            None => None,
        };

        let descendant_set = match filter.descendants_of {
            Some(id) => {
                if !self.working_set.cells.contains_key(&id) {
                    return Err(StoreError::CellNotFound(id));
                }
                let set: BTreeSet<CellId> =
                    self.working_set.descendants_of(id).into_iter().collect();
                Some(set)
            }
            None => None,
        };

        let text_needle = filter
            .text_contains
            .as_deref()
            .map(str::to_ascii_lowercase);

        let mut results = Vec::new();

        for (&cid, cell) in &self.working_set.cells {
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
                let has_stale_parent = cell.depends_on().iter().any(|dep| {
                    self.working_set
                        .cells
                        .get(dep)
                        .is_some_and(|c| c.provenance() == Provenance::Stale)
                });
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
                    let payload = self.blobs.get(cell.payload_ref())?;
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

    // -----------------------------------------------------------------------
    // Timelines: fork, checkout, merge, drop
    // -----------------------------------------------------------------------

    /// Clones the active timeline's hot snapshot into a new child branch `name`,
    /// decrementing `max_fork_depth` and inheriting remaining budget.
    pub fn fork(&mut self, name: impl Into<String>) -> Result<Timeline, StoreError> {
        let parent = &self.working_set.timeline;
        let max_child_depth = parent.capabilities().max_fork_depth.saturating_sub(1);
        let mut child_caps = parent.capabilities().clone();
        child_caps.max_fork_depth = max_child_depth;

        let child_budget = BudgetLimits {
            max_tokens: parent.budget().remaining_tokens(),
            max_usd_cents: parent.budget().remaining_usd_cents(),
            max_wall_secs: parent.budget().remaining_wall_secs(),
            max_turns: parent.budget().remaining_turns(),
        };

        self.fork_attenuated(name, &child_caps, child_budget)
    }

    /// Forks the active timeline with explicitly attenuated capabilities and budget.
    pub fn fork_attenuated(
        &mut self,
        name: impl Into<String>,
        requested_caps: &CapabilitySet,
        requested_budget: BudgetLimits,
    ) -> Result<Timeline, StoreError> {
        let name = name.into();
        if self.db.get_timeline(&name)?.is_some() {
            return Err(StoreError::TimelineAlreadyExists(name));
        }

        let child_timeline =
            self.working_set
                .timeline
                .spawn_child(name, requested_caps, requested_budget)?;

        let record = TimelineRecord {
            timeline: child_timeline.clone(),
            snapshot: self.working_set.snapshot.clone(),
            base_snapshot: self.working_set.snapshot.clone(),
        };
        self.db.put_timeline(&record)?;
        Ok(child_timeline)
    }

    /// Switches the active timeline to `name`, loading its hot working set into RAM
    /// and resetting the turn-scoped read set to prevent cross-timeline leaks.
    pub fn checkout(&mut self, name: &str) -> Result<&Timeline, StoreError> {
        if self.working_set.timeline.name() == name {
            return Ok(&self.working_set.timeline);
        }

        let next_working_set = load_working_set(&self.db, name)?;
        self.db.set_active_timeline_name(name)?;
        self.working_set = next_working_set;
        self.read_set.clear();
        Ok(&self.working_set.timeline)
    }

    /// Drops a non-active timeline (e.g., an unmerged fork). Its orphaned cells and
    /// unreferenced blobs will be reclaimed on the next [`BasisStore::gc`] pass.
    pub fn drop_timeline(&mut self, name: &str) -> Result<(), StoreError> {
        if self.working_set.timeline.name() == name {
            return Err(StoreError::CannotDropActiveTimeline(name.to_owned()));
        }
        let existed = self.db.delete_timeline(name)?;
        if !existed {
            return Err(StoreError::TimelineNotFound(name.to_owned()));
        }
        Ok(())
    }

    /// Merges child `branch` into the currently active parent timeline.
    ///
    /// Enforces promotion gates:
    /// - Rejects if any branch-changed cell was also modified/invalidated on the parent since fork.
    /// - Rejects if any changed cell on `branch` is `Stale` or depends transitively on a `Stale` or parent-drifted cell.
    /// - Rejects if `branch` has changed cells without any `Verified` target cell.
    /// - Rejects if any changed `Inferred` cell is not an ancestor of a changed `Verified` cell.
    pub fn merge(&mut self, branch: &str) -> Result<MergeReport, StoreError> {
        self.merge_impl(branch, None)
    }

    /// Merges child `branch` into the currently active parent timeline, enforcing all
    /// baseline promotion gates AND explicitly requiring every cell in `required_targets`
    /// (non-empty) to be [`Provenance::Verified`] with zero [`Provenance::Stale`] dependencies.
    pub fn merge_with_targets(
        &mut self,
        branch: &str,
        required_targets: &[CellId],
    ) -> Result<MergeReport, StoreError> {
        self.merge_impl(branch, Some(required_targets))
    }

    fn merge_impl(
        &mut self,
        branch: &str,
        required_targets: Option<&[CellId]>,
    ) -> Result<MergeReport, StoreError> {
        let mut branch_record = self
            .db
            .get_timeline(branch)?
            .ok_or_else(|| StoreError::TimelineNotFound(branch.to_owned()))?;

        let active_name = self.working_set.timeline.name().to_owned();
        if branch_record.timeline.parent() != Some(active_name.as_str()) {
            return Err(StoreError::InvalidMergeTarget {
                branch: branch.to_owned(),
                active: active_name,
            });
        }

        let branch_cells = self.db.load_snapshot_cells(&branch_record.snapshot)?;

        // 3-way diff: identify cells added or modified on `branch` since its base snapshot.
        let changed_ids: Vec<CellId> = branch_record
            .snapshot
            .iter()
            .filter_map(|(&cid, &b_hash)| {
                if branch_record.base_snapshot.get(&cid) != Some(&b_hash) {
                    Some(cid)
                } else {
                    None
                }
            })
            .collect();
        let changed_set: BTreeSet<CellId> = changed_ids.iter().copied().collect();

        // Check every changed cell for 3-way conflict, staleness, or stale/drifted dependencies.
        for &cid in &changed_ids {
            let base_hash = branch_record.base_snapshot.get(&cid).copied();
            let parent_hash = self.working_set.snapshot.get(&cid).copied();
            let branch_hash = branch_record.snapshot.get(&cid).copied();

            if parent_hash != base_hash && parent_hash != branch_hash {
                return Err(StoreError::MergeGateFailed {
                    branch: branch.to_owned(),
                    reason: format!(
                        "conflict on cell {cid}: modified on both branch '{branch}' and parent '{active_name}' since fork"
                    ),
                });
            }

            let cell = branch_cells
                .get(&cid)
                .ok_or(StoreError::CellNotFound(cid))?;
            if cell.provenance() == Provenance::Stale {
                // Reject branch-created cells that became Stale. Inherited pre-fork cells
                // invalidated by a branch edit may propagate Stale to parent, provided no
                // merged target or non-Stale cell depends on them and a Verified target exists.
                if !branch_record.base_snapshot.contains_key(&cid) {
                    return Err(StoreError::MergeGateFailed {
                        branch: branch.to_owned(),
                        reason: format!("branch-created cell {cid} is Stale"),
                    });
                }
                continue;
            }
            if let Some(bad_dep_reason) = check_merge_dependencies(
                cid,
                &changed_set,
                &branch_record.base_snapshot,
                &branch_cells,
                &self.working_set.snapshot,
                &self.working_set.cells,
            ) {
                return Err(StoreError::MergeGateFailed {
                    branch: branch.to_owned(),
                    reason: format!("cell {cid} {bad_dep_reason}"),
                });
            }
        }

        // Enforce explicit target checks if provided.
        if let Some(targets) = required_targets {
            if targets.is_empty() {
                return Err(StoreError::MergeGateFailed {
                    branch: branch.to_owned(),
                    reason: "required_targets must not be empty".to_owned(),
                });
            }

            for &target_id in targets {
                let target_cell = branch_cells.get(&target_id).ok_or_else(|| {
                    StoreError::MergeGateFailed {
                        branch: branch.to_owned(),
                        reason: format!("required target cell {target_id} not found on branch"),
                    }
                })?;

                if target_cell.provenance() != Provenance::Verified {
                    return Err(StoreError::MergeGateFailed {
                        branch: branch.to_owned(),
                        reason: format!(
                            "required target cell {target_id} has provenance {} (expected Verified)",
                            target_cell.provenance()
                        ),
                    });
                }

                if let Some(bad_dep_reason) = check_merge_dependencies(
                    target_id,
                    &changed_set,
                    &branch_record.base_snapshot,
                    &branch_cells,
                    &self.working_set.snapshot,
                    &self.working_set.cells,
                ) {
                    return Err(StoreError::MergeGateFailed {
                        branch: branch.to_owned(),
                        reason: format!("required target cell {target_id} {bad_dep_reason}"),
                    });
                }
            }
        }

        // Baseline coverage gate runs on EVERY merge with changed cells so unverified
        // Inferred siblings can never slip through via `merge_with_targets`.
        if !changed_ids.is_empty() {
            let verified_changed: Vec<CellId> = changed_ids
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
                    branch: branch.to_owned(),
                    reason: "branch has unverified changes and no Verified target cells".to_owned(),
                });
            }

            let verified_ancestors = collect_branch_ancestors(&verified_changed, &branch_cells);
            for &cid in &changed_ids {
                if let Some(cell) = branch_cells.get(&cid) {
                    if cell.provenance() == Provenance::Inferred
                        && !verified_ancestors.contains(&cid)
                    {
                        return Err(StoreError::MergeGateFailed {
                            branch: branch.to_owned(),
                            reason: format!(
                                "changed Inferred cell {cid} is not Verified and not covered by a Verified target"
                            ),
                        });
                    }
                }
            }
        }

        // Determine if any existing parent cell had its payload replaced or became Stale
        // so unmerged parent-only dependents cascade to Stale as well.
        let mut parent_stale_roots = Vec::new();
        for &cid in &changed_ids {
            if let (Some(old_parent), Some(new_branch)) =
                (self.working_set.cells.get(&cid), branch_cells.get(&cid))
            {
                if old_parent.payload_ref() != new_branch.payload_ref()
                    || (old_parent.provenance() != Provenance::Stale
                        && new_branch.provenance() == Provenance::Stale)
                {
                    parent_stale_roots.push(cid);
                }
            }
        }

        let mut invalidated_parent_cells = Vec::new();
        let mut invalidated_seen = BTreeSet::new();
        for root in parent_stale_roots {
            for dep in self.working_set.descendants_of(root) {
                if !changed_set.contains(&dep) && invalidated_seen.insert(dep) {
                    invalidated_parent_cells.push(dep);
                }
            }
        }

        let mut next_parent_record = self.working_set.record();
        let mut cells_to_commit = Vec::new();
        let mut working_updates = Vec::new();

        // Merged branch cells are already persisted in CELLS_TABLE; only newly
        // invalidated parent cells need to be written to CELLS_TABLE.
        for &cid in &changed_ids {
            if let Some(cell) = branch_cells.get(&cid) {
                next_parent_record.snapshot.insert(cid, cell.hash());
                working_updates.push(cell.clone());
            }
        }

        for &stale_id in &invalidated_parent_cells {
            if let Some(parent_cell) = self.working_set.cells.get(&stale_id) {
                let stale_cell = parent_cell.invalidated();
                next_parent_record
                    .snapshot
                    .insert(stale_cell.id(), stale_cell.hash());
                cells_to_commit.push(stale_cell.clone());
                working_updates.push(stale_cell);
            }
        }

        // Advance branch's base_snapshot so subsequent merges only consider new branch changes.
        branch_record.base_snapshot = branch_record.snapshot.clone();

        self.db
            .commit_merge(&cells_to_commit, &next_parent_record, &branch_record)?;
        for cell in working_updates {
            self.working_set.upsert_cell(cell);
        }

        Ok(MergeReport {
            merged_cells: changed_ids,
            invalidated_parent_cells,
        })
    }

    // -----------------------------------------------------------------------
    // Audit snapshots & Garbage Collection
    // -----------------------------------------------------------------------

    /// Pins the active timeline's current snapshot under `name` so [`BasisStore::gc`]
    /// will never sweep its cells or blobs.
    pub fn pin_audit_snapshot(&self, name: impl Into<String>) -> Result<(), StoreError> {
        let name = name.into();
        if name.trim().is_empty() {
            return Err(StoreError::InvalidSnapshotName(name));
        }
        let snap = AuditSnapshot {
            name,
            timeline_name: self.working_set.timeline.name().to_owned(),
            snapshot: self.working_set.snapshot.clone(),
        };
        self.db.put_audit_snapshot(&snap)
    }

    /// Unpins a previously pinned audit snapshot. Returns `true` if it existed.
    pub fn unpin_audit_snapshot(&self, name: &str) -> Result<bool, StoreError> {
        self.db.delete_audit_snapshot(name)
    }

    /// Sweeps orphaned cell versions and unreferenced blobs not reachable from any
    /// active/existing timeline or pinned audit snapshot.
    pub fn gc(&mut self) -> Result<GcReport, StoreError> {
        let mut live_cell_hashes = BTreeSet::new();

        for record in self.db.list_timelines()? {
            live_cell_hashes.extend(record.snapshot.values().copied());
        }
        for audit in self.db.list_audit_snapshots()? {
            live_cell_hashes.extend(audit.snapshot.values().copied());
        }

        let mut live_blob_hashes = BTreeSet::new();
        for &cell_hash in &live_cell_hashes {
            if let Some(cell) = self.db.get_cell_by_hash(cell_hash)? {
                live_blob_hashes.insert(cell.payload_ref());
            }
        }

        let (swept_cells, retained_cells) = self.db.sweep_unreferenced_cells(&live_cell_hashes)?;

        let all_blobs = self.blobs.list_all()?;
        let mut swept_blobs = 0usize;
        let mut retained_blobs = 0usize;
        for blob in all_blobs {
            if live_blob_hashes.contains(&blob) {
                retained_blobs += 1;
            } else if self.blobs.delete(blob)? {
                swept_blobs += 1;
            }
        }

        Ok(GcReport {
            swept_cells,
            swept_blobs,
            retained_cells,
            retained_blobs,
        })
    }
}

fn load_working_set(db: &MetadataDb, timeline_name: &str) -> Result<WorkingSet, StoreError> {
    let record = db
        .get_timeline(timeline_name)?
        .ok_or_else(|| StoreError::TimelineNotFound(timeline_name.to_owned()))?;
    let cells = db.load_snapshot_cells(&record.snapshot)?;

    Ok(WorkingSet::from_loaded(
        record.timeline,
        record.snapshot,
        record.base_snapshot,
        cells,
    ))
}

fn check_merge_dependencies(
    root: CellId,
    changed_set: &BTreeSet<CellId>,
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
        let effective = if changed_set.contains(&dep_id) {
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

fn collect_branch_ancestors(
    roots: &[CellId],
    branch_cells: &BTreeMap<CellId, Cell>,
) -> BTreeSet<CellId> {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();

    for &root in roots {
        if let Some(cell) = branch_cells.get(&root) {
            for &dep in cell.depends_on() {
                if visited.insert(dep) {
                    queue.push_back(dep);
                }
            }
        }
    }

    while let Some(curr) = queue.pop_front() {
        if let Some(cell) = branch_cells.get(&curr) {
            for &dep in cell.depends_on() {
                if visited.insert(dep) {
                    queue.push_back(dep);
                }
            }
        }
    }

    visited
}
