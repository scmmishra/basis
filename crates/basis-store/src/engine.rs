use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use basis_core::{
    BlobHash, Budget, BudgetLimits, CapabilitySet, Cell, CellId, CoreError, Hash, Provenance,
    Receipt, Timeline,
};

use crate::blob::BlobStore;
use crate::db::{AuditSnapshot, MetadataDb, TimelineRecord};
use crate::graph::CellGraph;
use crate::merge::plan_merge;
use crate::query::execute_query;
use crate::{QueryFilter, StoreError};

const DEFAULT_ROOT_TIMELINE: &str = "main";
const DEFAULT_MAX_FORK_DEPTH: u32 = 8;

/// Summary returned by [`BasisStore::merge`] and [`BasisStore::merge_with_targets`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeReport {
    /// Cell IDs applied from the child branch into the active parent timeline.
    pub merged_cells: Vec<CellId>,
    /// Downstream parent cells invalidated because a merged cell replaced an existing payload
    /// or propagated `Stale`.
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

/// Active timeline state held hot in RAM.
#[derive(Debug, Clone)]
struct ActiveState {
    timeline: Timeline,
    base_snapshot: BTreeMap<CellId, Hash>,
    graph: CellGraph,
}

impl ActiveState {
    fn record_with_snapshot(&self, snapshot: BTreeMap<CellId, Hash>) -> TimelineRecord {
        TimelineRecord {
            timeline: self.timeline.clone(),
            snapshot,
            base_snapshot: self.base_snapshot.clone(),
        }
    }
}

/// Tiered local storage + Truth Engine for the Basis kernel.
///
/// Combines:
/// - A write-once content-addressed BLAKE3 [`BlobStore`] (`<root>/blobs/`),
/// - A transactional `redb` [`MetadataDb`] (`<root>/meta.redb`),
/// - A hot in-memory [`CellGraph`] for the active timeline, and
/// - Turn-scoped auto-dependency tracking, staleness cascades, promotion gates,
///   timeline branching/merging, and mark-and-sweep garbage collection.
pub struct BasisStore {
    root: PathBuf,
    blobs: BlobStore,
    db: MetadataDb,
    active: ActiveState,
    read_set: BTreeSet<CellId>,
    ephemeral_mode: bool,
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

        let active = load_active_state(&db, &active_name)?;

        Ok(Self {
            root,
            blobs,
            db,
            active,
            read_set: BTreeSet::new(),
            ephemeral_mode: false,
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
        &self.active.timeline
    }

    /// Returns a read-only view of the active timeline's cell snapshot (`CellId -> Hash`).
    #[must_use]
    pub const fn active_snapshot(&self) -> &BTreeMap<CellId, Hash> {
        self.active.graph.snapshot()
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

    /// Returns `true` if `candidate` equals `ancestor` or descends from `ancestor`
    /// along persisted timeline parent links.
    pub fn is_timeline_descendant_or_eq(
        &self,
        ancestor: &str,
        candidate: &str,
    ) -> Result<bool, StoreError> {
        if candidate == ancestor {
            return Ok(self.db.get_timeline(candidate)?.is_some());
        }

        let mut visited = BTreeSet::new();
        let mut current = candidate.to_owned();
        while visited.insert(current.clone()) {
            let record = self
                .db
                .get_timeline(&current)?
                .ok_or_else(|| StoreError::TimelineNotFound(current.clone()))?;
            match record.timeline.parent() {
                Some(parent) if parent == ancestor => return Ok(true),
                Some(parent) => current = parent.to_owned(),
                None => return Ok(false),
            }
        }
        Ok(false)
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
            .active
            .graph
            .get(id)
            .cloned()
            .ok_or(StoreError::CellNotFound(id))?;
        self.read_set.insert(id);
        Ok(cell)
    }

    /// Reads a cell from the active timeline WITHOUT adding `id` to the turn read set.
    #[must_use]
    pub fn peek(&self, id: CellId) -> Option<&Cell> {
        self.active.graph.get(id)
    }

    /// Reads the latest cell matching logical `key` on the active timeline WITHOUT adding
    /// it to the turn-scoped read set (useful for untracked reference reads).
    #[must_use]
    pub fn peek_by_key(&self, key: &str) -> Option<&Cell> {
        let mut best: Option<&Cell> = None;
        for cell in self.active.graph.cells().values() {
            if cell.key() != Some(key) {
                continue;
            }
            let replace = match best {
                None => true,
                Some(prev) => {
                    provenance_rank(cell.provenance()) > provenance_rank(prev.provenance())
                        || (provenance_rank(cell.provenance()) == provenance_rank(prev.provenance())
                            && cell.id() > prev.id())
                }
            };
            if replace {
                best = Some(cell);
            }
        }
        best
    }

    /// Reads raw payload bytes from the content-addressed blob store.
    pub fn read_blob(&self, hash: BlobHash) -> Result<Vec<u8>, StoreError> {
        self.blobs.get(hash)
    }

    /// Writes an `Inferred` cell whose `depends_on` is automatically populated
    /// from the active turn-scoped read set. If an identical `Verified` cell
    /// already exists, returns it unchanged without stripping its receipt.
    pub fn put(&mut self, key: Option<String>, payload: &[u8]) -> Result<Cell, StoreError> {
        let deps: Vec<CellId> = self.read_set.iter().copied().collect();
        self.put_cell(key, payload, Provenance::Inferred, deps)
    }

    /// Writes an `Inferred` cell with an explicit dependency list, overriding the
    /// automatic turn-scoped read set for fine-grained staleness cascade control.
    pub fn put_with_deps(
        &mut self,
        key: Option<String>,
        payload: &[u8],
        depends_on: Vec<CellId>,
    ) -> Result<Cell, StoreError> {
        self.put_cell(key, payload, Provenance::Inferred, depends_on)
    }

    /// Writes an `Observed` cell (returned from an external read/action).
    /// All IDs in `depends_on` must exist in the active timeline.
    pub fn put_observed(
        &mut self,
        key: Option<String>,
        payload: &[u8],
        depends_on: Vec<CellId>,
    ) -> Result<Cell, StoreError> {
        self.put_cell(key, payload, Provenance::Observed, depends_on)
    }

    /// Writes an `Asserted` cell (direct human user input).
    pub fn put_asserted(&mut self, key: Option<String>, payload: &[u8]) -> Result<Cell, StoreError> {
        self.put_cell(key, payload, Provenance::Asserted, Vec::new())
    }

    fn put_cell(
        &mut self,
        key: Option<String>,
        payload: &[u8],
        provenance: Provenance,
        depends_on: Vec<CellId>,
    ) -> Result<Cell, StoreError> {
        for &dep in &depends_on {
            if !self.active.graph.contains(dep) {
                return Err(StoreError::CellNotFound(dep));
            }
        }

        let blob_hash = self.blobs.put(payload)?;
        let cell = Cell::new(key, blob_hash, provenance, depends_on)?;

        let mut changes = vec![cell.clone()];
        if let Some(existing) = self.active.graph.get(cell.id()) {
            // Preserve identical Verified cells instead of silently stripping their receipt.
            if existing.provenance() == Provenance::Verified
                && existing.payload_ref() == cell.payload_ref()
                && existing.depends_on() == cell.depends_on()
            {
                return Ok(existing.clone());
            }
            // If overwriting an existing cell ID whose payload changed (e.g. after update_observed),
            // cascade Stale to all downstream dependents atomically.
            if existing.payload_ref() != cell.payload_ref() {
                let empty_exclude = BTreeSet::new();
                changes.extend(self.active.graph.stale_cascade(
                    &[cell.id()],
                    false,
                    &empty_exclude,
                ));
            }
        }

        self.commit_active_cells(changes)?;
        Ok(cell)
    }

    /// Replaces the payload of an existing `Observed` cell and cascades
    /// [`Provenance::Stale`] to all downstream dependents, revoking any attached [`Receipt`]s.
    /// No-ops cleanly if `new_payload` hashes to the existing payload.
    pub fn update_observed(
        &mut self,
        id: CellId,
        new_payload: &[u8],
    ) -> Result<(Cell, Vec<CellId>), StoreError> {
        let existing = self
            .active
            .graph
            .get(id)
            .cloned()
            .ok_or(StoreError::CellNotFound(id))?;

        if existing.provenance() != Provenance::Observed {
            return Err(StoreError::NotObservedCell {
                id,
                provenance: existing.provenance(),
            });
        }

        let new_blob = self.blobs.put(new_payload)?;
        if new_blob == existing.payload_ref() {
            return Ok((existing, Vec::new()));
        }

        let updated = Cell::with_id(
            existing.id(),
            existing.key().map(ToOwned::to_owned),
            new_blob,
            Provenance::Observed,
            existing.depends_on().to_vec(),
        )?;

        let empty_exclude = BTreeSet::new();
        let stale_dependents = self.active.graph.stale_cascade(&[id], false, &empty_exclude);
        let stale_ids: Vec<CellId> = stale_dependents.iter().map(Cell::id).collect();

        let mut changes = Vec::with_capacity(1 + stale_dependents.len());
        changes.push(updated.clone());
        changes.extend(stale_dependents);

        self.commit_active_cells(changes)?;
        Ok((updated, stale_ids))
    }

    // -----------------------------------------------------------------------
    // Truth Engine: promotion & staleness cascade
    // -----------------------------------------------------------------------

    /// Promotes an `Inferred` or `Observed` cell to [`Provenance::Verified`] using a
    /// validated oracle [`Receipt`].
    pub fn promote(&mut self, id: CellId, receipt: Receipt) -> Result<Cell, StoreError> {
        let existing = self
            .active
            .graph
            .get(id)
            .cloned()
            .ok_or(StoreError::CellNotFound(id))?;

        if let Some(stale_ancestor) = self.active.graph.first_stale_ancestor(id) {
            return Err(StoreError::InvalidPromotion {
                id,
                provenance: existing.provenance(),
                reason: format!("upstream dependency {stale_ancestor} is Stale"),
            });
        }

        let promoted = existing.promoted(receipt).map_err(|err| match err {
            CoreError::InvalidPromotion { provenance, reason } => StoreError::InvalidPromotion {
                id,
                provenance,
                reason,
            },
            other => StoreError::Core(other),
        })?;

        self.commit_active_cells(vec![promoted.clone()])?;
        Ok(promoted)
    }

    /// Marks `id` and all transitive downstream dependents [`Provenance::Stale`],
    /// revoking any attached [`Receipt`]s.
    ///
    /// Returns the list of all invalidated [`CellId`]s, starting with `id`.
    pub fn invalidate(&mut self, id: CellId) -> Result<Vec<CellId>, StoreError> {
        if !self.active.graph.contains(id) {
            return Err(StoreError::CellNotFound(id));
        }

        let empty_exclude = BTreeSet::new();
        let stale_cells = self.active.graph.stale_cascade(&[id], true, &empty_exclude);
        let affected: Vec<CellId> = stale_cells.iter().map(Cell::id).collect();

        self.commit_active_cells(stale_cells)?;
        Ok(affected)
    }

    // -----------------------------------------------------------------------
    // Graph & text queries
    // -----------------------------------------------------------------------

    /// Executes a [`QueryFilter`] against the active timeline's hot graph.
    pub fn query(&self, filter: &QueryFilter) -> Result<Vec<Cell>, StoreError> {
        execute_query(&self.active.graph, &self.blobs, filter)
    }

    // -----------------------------------------------------------------------
    // Timelines: fork, checkout, merge, drop
    // -----------------------------------------------------------------------

    /// Clones the active timeline's hot snapshot into a new child branch `name`,
    /// decrementing `max_fork_depth` and inheriting remaining budget.
    pub fn fork(&mut self, name: impl Into<String>) -> Result<Timeline, StoreError> {
        let parent = &self.active.timeline;
        let mut child_caps = parent.capabilities().clone();
        child_caps.max_fork_depth = child_caps.max_fork_depth.saturating_sub(1);
        let child_budget = parent.budget().remaining();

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
            self.active
                .timeline
                .spawn_child(name, requested_caps, requested_budget)?;

        let snapshot = self.active.graph.snapshot().clone();
        let record = TimelineRecord {
            timeline: child_timeline.clone(),
            base_snapshot: snapshot.clone(),
            snapshot,
        };
        self.db.commit(&[], &[&record])?;
        Ok(child_timeline)
    }

    /// Enables or disables ephemeral checkout mode (used by `--readonly` sessions so
    /// guest `checkout()` syscalls never overwrite the persisted active timeline in `meta.redb`).
    pub fn set_ephemeral_mode(&mut self, ephemeral: bool) {
        self.ephemeral_mode = ephemeral;
    }

    /// Returns `true` when `checkout()` is restricted to in-memory ephemeral switches.
    #[must_use]
    pub const fn is_ephemeral_mode(&self) -> bool {
        self.ephemeral_mode
    }

    /// Switches the active timeline to `name`, loading its hot graph into RAM
    /// and resetting the turn-scoped read set to prevent cross-timeline leaks.
    ///
    /// When [`BasisStore::set_ephemeral_mode`] is enabled, the persisted active-timeline
    /// pointer in `meta.redb` is left untouched.
    pub fn checkout(&mut self, name: &str) -> Result<&Timeline, StoreError> {
        if self.active.timeline.name() == name {
            return Ok(&self.active.timeline);
        }

        let next_active = load_active_state(&self.db, name)?;
        if !self.ephemeral_mode {
            self.db.set_active_timeline_name(name)?;
        }
        self.active = next_active;
        self.read_set.clear();
        Ok(&self.active.timeline)
    }

    /// Loads `name` as the in-memory active timeline WITHOUT overwriting the persisted
    /// active-timeline pointer in `meta.redb` (used by `--readonly` sessions and `basis log`).
    pub fn checkout_ephemeral(&mut self, name: &str) -> Result<&Timeline, StoreError> {
        if self.active.timeline.name() == name {
            return Ok(&self.active.timeline);
        }

        let next_active = load_active_state(&self.db, name)?;
        self.active = next_active;
        self.read_set.clear();
        Ok(&self.active.timeline)
    }

    /// Synchronizes the active timeline's live [`Budget`] in RAM and persists it so
    /// subsequent `spawn()` / `fork()` syscalls attenuate against real remaining allowance.
    pub fn set_active_budget(&mut self, budget: Budget) -> Result<(), StoreError> {
        *self.active.timeline.budget_mut() = budget;
        let record = self
            .active
            .record_with_snapshot(self.active.graph.snapshot().clone());
        self.db.commit(&[], &[&record])?;
        Ok(())
    }

    /// Refreshes the root (`"main"`) timeline's [`CapabilitySet`] from updated host
    /// configuration (`basis.toml`), preserving its existing snapshot and budget.
    pub fn update_root_capabilities(
        &mut self,
        capabilities: CapabilitySet,
    ) -> Result<(), StoreError> {
        let Some(mut root_record) = self.db.get_timeline(DEFAULT_ROOT_TIMELINE)? else {
            return Err(StoreError::TimelineNotFound(
                DEFAULT_ROOT_TIMELINE.to_owned(),
            ));
        };
        let refreshed = Timeline::root(
            DEFAULT_ROOT_TIMELINE,
            capabilities.clone(),
            *root_record.timeline.budget(),
        )?;
        root_record.timeline = refreshed.clone();
        self.db.commit(&[], &[&root_record])?;

        if self.active.timeline.name() == DEFAULT_ROOT_TIMELINE {
            self.active.timeline = refreshed;
        }
        Ok(())
    }

    /// Resets the root (`"main"`) timeline's [`Budget`] to a fresh session budget while
    /// preserving its cells, capabilities, and audit history.
    pub fn reset_root_budget(&mut self, budget: Budget) -> Result<(), StoreError> {
        let Some(mut root_record) = self.db.get_timeline(DEFAULT_ROOT_TIMELINE)? else {
            return Err(StoreError::TimelineNotFound(
                DEFAULT_ROOT_TIMELINE.to_owned(),
            ));
        };
        *root_record.timeline.budget_mut() = budget;
        self.db.commit(&[], &[&root_record])?;

        if self.active.timeline.name() == DEFAULT_ROOT_TIMELINE {
            *self.active.timeline.budget_mut() = budget;
        }
        Ok(())
    }

    /// Drops a non-active timeline (e.g., an unmerged fork). Its orphaned cells and
    /// unreferenced blobs will be reclaimed on the next [`BasisStore::gc`] pass.
    pub fn drop_timeline(&mut self, name: &str) -> Result<(), StoreError> {
        if self.active.timeline.name() == name {
            return Err(StoreError::CannotDropActiveTimeline(name.to_owned()));
        }
        let existed = self.db.delete_timeline(name)?;
        if !existed {
            return Err(StoreError::TimelineNotFound(name.to_owned()));
        }
        Ok(())
    }

    /// Drops an abandoned fork timeline and persists a negative-knowledge epitaph cell
    /// (`dead_end:<name>`) on the currently active timeline to prevent stateless amnesia loops.
    pub fn drop_timeline_with_epitaph(
        &mut self,
        name: &str,
        reason: &str,
    ) -> Result<Cell, StoreError> {
        let trimmed = reason.trim();
        if trimmed.is_empty() {
            return Err(StoreError::InvalidEpitaph(
                "dropping a fork requires a non-empty 1-line epitaph reason".to_owned(),
            ));
        }
        let single_line = trimmed.lines().next().unwrap_or(trimmed).trim();
        self.drop_timeline(name)?;
        let epitaph_key = format!("dead_end:{name}");
        self.put_cell(
            Some(epitaph_key),
            single_line.as_bytes(),
            Provenance::Inferred,
            Vec::new(),
        )
    }

    /// Merges child `branch` into the currently active parent timeline.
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

        let active_name = self.active.timeline.name().to_owned();
        if branch_record.timeline.parent() != Some(active_name.as_str()) {
            return Err(StoreError::InvalidMergeTarget {
                branch: branch.to_owned(),
                active: active_name,
            });
        }

        let branch_cells = self.db.load_snapshot_cells(&branch_record.snapshot)?;

        let plan = plan_merge(
            branch,
            &active_name,
            &branch_record.base_snapshot,
            &branch_record.snapshot,
            &branch_cells,
            &self.active.graph,
            required_targets,
        )?;

        let mut all_working_updates = Vec::with_capacity(
            plan.branch_cells_to_apply.len() + plan.parent_cells_to_invalidate.len(),
        );
        all_working_updates.extend(plan.branch_cells_to_apply);
        all_working_updates.extend(plan.parent_cells_to_invalidate.iter().cloned());

        let next_parent_snapshot = self.active.graph.preview_snapshot(&all_working_updates);
        let next_parent_record = self.active.record_with_snapshot(next_parent_snapshot);
        branch_record.base_snapshot = branch_record.snapshot.clone();

        // Branch cells are already persisted in CELLS_TABLE; persist only newly
        // invalidated parent cells plus both updated timeline records atomically.
        self.db.commit(
            &plan.parent_cells_to_invalidate,
            &[&next_parent_record, &branch_record],
        )?;
        self.active.graph.apply_changes(all_working_updates);

        Ok(MergeReport {
            merged_cells: plan.merged_ids,
            invalidated_parent_cells: plan.invalidated_parent_ids,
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
            timeline_name: self.active.timeline.name().to_owned(),
            snapshot: self.active.graph.snapshot().clone(),
        };
        self.db.put_audit_snapshot(&snap)
    }

    /// Unpins a previously pinned audit snapshot. Returns `true` if it existed.
    pub fn unpin_audit_snapshot(&self, name: &str) -> Result<bool, StoreError> {
        self.db.delete_audit_snapshot(name)
    }

    /// Sweeps orphaned cell versions and unreferenced blobs not reachable from any
    /// existing timeline or pinned audit snapshot.
    pub fn gc(&mut self) -> Result<GcReport, StoreError> {
        let mut live_cell_hashes = BTreeSet::new();

        for record in self.db.list_timelines()? {
            live_cell_hashes.extend(record.snapshot.values().copied());
        }
        for audit in self.db.list_audit_snapshots()? {
            live_cell_hashes.extend(audit.snapshot.values().copied());
        }

        let (live_blob_hashes, swept_cells, retained_cells) = self
            .db
            .collect_live_blobs_and_sweep_cells(&live_cell_hashes)?;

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

    /// Single atomic DB-before-RAM commit funnel for all active-timeline mutations.
    fn commit_active_cells(&mut self, cells: Vec<Cell>) -> Result<(), StoreError> {
        let next_snapshot = self.active.graph.preview_snapshot(&cells);
        let next_record = self.active.record_with_snapshot(next_snapshot);
        self.db.commit(&cells, &[&next_record])?;
        self.active.graph.apply_changes(cells);
        Ok(())
    }
}

fn load_active_state(db: &MetadataDb, timeline_name: &str) -> Result<ActiveState, StoreError> {
    let record = db
        .get_timeline(timeline_name)?
        .ok_or_else(|| StoreError::TimelineNotFound(timeline_name.to_owned()))?;
    let cells = db.load_snapshot_cells(&record.snapshot)?;

    Ok(ActiveState {
        timeline: record.timeline,
        base_snapshot: record.base_snapshot,
        graph: CellGraph::from_loaded(record.snapshot, cells),
    })
}

const fn provenance_rank(p: Provenance) -> u8 {
    match p {
        Provenance::Stale => 0,
        Provenance::Inferred => 1,
        Provenance::Observed => 2,
        Provenance::Asserted => 3,
        Provenance::Verified => 4,
    }
}
