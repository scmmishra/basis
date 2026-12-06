use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use basis_core::{Cell, CellId, Hash, Timeline};
use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};

use crate::StoreError;

const CELLS_TABLE: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("cells");
const TIMELINES_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("timelines");
const AUDIT_SNAPSHOTS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("audit_snapshots");
const META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");

const ACTIVE_TIMELINE_KEY: &str = "active_timeline";

/// Persisted timeline metadata paired with its content-addressed cell snapshot
/// and the fork base snapshot used for 3-way merge validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineRecord {
    pub timeline: Timeline,
    pub snapshot: BTreeMap<CellId, Hash>,
    pub base_snapshot: BTreeMap<CellId, Hash>,
}

/// Pinned historical/audit snapshot protected from garbage collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditSnapshot {
    pub name: String,
    pub timeline_name: String,
    pub snapshot: BTreeMap<CellId, Hash>,
}

/// Transactional `redb` store for immutable cell versions, timeline snapshots,
/// and pinned audit snapshots.
pub struct MetadataDb {
    db: Database,
}

impl MetadataDb {
    /// Opens or creates the `redb` database at `path` and ensures all tables exist.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let db = Database::create(path)?;
        let write_txn = db.begin_write()?;
        {
            let _ = write_txn.open_table(CELLS_TABLE)?;
            let _ = write_txn.open_table(TIMELINES_TABLE)?;
            let _ = write_txn.open_table(AUDIT_SNAPSHOTS_TABLE)?;
            let _ = write_txn.open_table(META_TABLE)?;
        }
        write_txn.commit()?;
        Ok(Self { db })
    }

    /// Reads the active timeline name from metadata, if initialized.
    pub fn get_active_timeline_name(&self) -> Result<Option<String>, StoreError> {
        let read_txn = self.db.begin_read()?;
        let meta = read_txn.open_table(META_TABLE)?;
        let Some(guard) = meta.get(ACTIVE_TIMELINE_KEY)? else {
            return Ok(None);
        };
        let name = String::from_utf8(guard.value().to_vec()).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("corrupt active_timeline utf-8: {e}"),
            )
        })?;
        Ok(Some(name))
    }

    /// Atomically initializes a root timeline and marks it active.
    pub fn init_root_timeline(&self, record: &TimelineRecord) -> Result<(), StoreError> {
        let encoded_record = serde_json::to_vec(record)?;
        let write_txn = self.db.begin_write()?;
        {
            let mut timelines = write_txn.open_table(TIMELINES_TABLE)?;
            timelines.insert(record.timeline.name(), encoded_record.as_slice())?;
            let mut meta = write_txn.open_table(META_TABLE)?;
            meta.insert(ACTIVE_TIMELINE_KEY, record.timeline.name().as_bytes())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Atomically writes zero or more immutable cell versions and one or more
    /// timeline records in a single `redb` transaction.
    pub fn commit(
        &self,
        cells: &[Cell],
        timelines: &[&TimelineRecord],
    ) -> Result<(), StoreError> {
        let mut encoded_cells = Vec::with_capacity(cells.len());
        for cell in cells {
            encoded_cells.push((cell.hash(), serde_json::to_vec(cell)?));
        }
        let mut encoded_timelines = Vec::with_capacity(timelines.len());
        for record in timelines {
            encoded_timelines.push((record.timeline.name(), serde_json::to_vec(record)?));
        }

        let write_txn = self.db.begin_write()?;
        {
            let mut cells_table = write_txn.open_table(CELLS_TABLE)?;
            for (hash, bytes) in &encoded_cells {
                cells_table.insert(hash.as_bytes(), bytes.as_slice())?;
            }
            let mut timelines_table = write_txn.open_table(TIMELINES_TABLE)?;
            for (name, bytes) in &encoded_timelines {
                timelines_table.insert(*name, bytes.as_slice())?;
            }
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Sets the active timeline pointer in `META`.
    pub fn set_active_timeline_name(&self, name: &str) -> Result<(), StoreError> {
        let write_txn = self.db.begin_write()?;
        {
            let mut meta = write_txn.open_table(META_TABLE)?;
            meta.insert(ACTIVE_TIMELINE_KEY, name.as_bytes())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Deletes a timeline record by name. Returns `true` if it existed.
    pub fn delete_timeline(&self, name: &str) -> Result<bool, StoreError> {
        let write_txn = self.db.begin_write()?;
        let existed = {
            let mut timelines = write_txn.open_table(TIMELINES_TABLE)?;
            let existed = timelines.remove(name)?.is_some();
            existed
        };
        write_txn.commit()?;
        Ok(existed)
    }

    /// Loads a [`TimelineRecord`] by name.
    pub fn get_timeline(&self, name: &str) -> Result<Option<TimelineRecord>, StoreError> {
        let read_txn = self.db.begin_read()?;
        let timelines = read_txn.open_table(TIMELINES_TABLE)?;
        let Some(guard) = timelines.get(name)? else {
            return Ok(None);
        };
        let record: TimelineRecord = serde_json::from_slice(guard.value())?;
        Ok(Some(record))
    }

    /// Lists all timeline records currently persisted in the DB.
    pub fn list_timelines(&self) -> Result<Vec<TimelineRecord>, StoreError> {
        let read_txn = self.db.begin_read()?;
        let timelines = read_txn.open_table(TIMELINES_TABLE)?;
        let mut records = Vec::new();
        for entry in timelines.iter()? {
            let (_, value_guard) = entry?;
            let record: TimelineRecord = serde_json::from_slice(value_guard.value())?;
            records.push(record);
        }
        Ok(records)
    }

    /// Loads all cells referenced by `snapshot` in a single read transaction.
    pub fn load_snapshot_cells(
        &self,
        snapshot: &BTreeMap<CellId, Hash>,
    ) -> Result<BTreeMap<CellId, Cell>, StoreError> {
        let read_txn = self.db.begin_read()?;
        let cells_table = read_txn.open_table(CELLS_TABLE)?;

        let mut cells = BTreeMap::new();
        for (&cell_id, &hash) in snapshot {
            let cell_guard = cells_table
                .get(hash.as_bytes())?
                .ok_or(StoreError::CellVersionNotFound(hash))?;
            let cell: Cell = serde_json::from_slice(cell_guard.value())?;
            cells.insert(cell_id, cell);
        }

        Ok(cells)
    }

    /// Persists a pinned audit snapshot protected from GC.
    pub fn put_audit_snapshot(&self, snapshot: &AuditSnapshot) -> Result<(), StoreError> {
        let encoded = serde_json::to_vec(snapshot)?;
        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(AUDIT_SNAPSHOTS_TABLE)?;
            table.insert(snapshot.name.as_str(), encoded.as_slice())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Removes a pinned audit snapshot by name. Returns `true` if it existed.
    pub fn delete_audit_snapshot(&self, name: &str) -> Result<bool, StoreError> {
        let write_txn = self.db.begin_write()?;
        let existed = {
            let mut table = write_txn.open_table(AUDIT_SNAPSHOTS_TABLE)?;
            let existed = table.remove(name)?.is_some();
            existed
        };
        write_txn.commit()?;
        Ok(existed)
    }

    /// Lists all pinned audit snapshots.
    pub fn list_audit_snapshots(&self) -> Result<Vec<AuditSnapshot>, StoreError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(AUDIT_SNAPSHOTS_TABLE)?;
        let mut out = Vec::new();
        for entry in table.iter()? {
            let (_, value_guard) = entry?;
            let snap: AuditSnapshot = serde_json::from_slice(value_guard.value())?;
            out.push(snap);
        }
        Ok(out)
    }

    /// Collects live payload hashes for `live_cell_hashes` and sweeps any unreferenced
    /// cell versions from `CELLS_TABLE`, returning `(live_blobs, swept_cells, retained_cells)`.
    pub fn collect_live_blobs_and_sweep_cells(
        &self,
        live_cell_hashes: &BTreeSet<Hash>,
    ) -> Result<(BTreeSet<basis_core::BlobHash>, usize, usize), StoreError> {
        let mut live_blobs = BTreeSet::new();
        let mut to_remove = Vec::new();
        let mut retained = 0usize;

        {
            let read_txn = self.db.begin_read()?;
            let cells = read_txn.open_table(CELLS_TABLE)?;
            for entry in cells.iter()? {
                let (key_guard, val_guard) = entry?;
                let hash = Hash::from_bytes(*key_guard.value());
                if live_cell_hashes.contains(&hash) {
                    let cell: Cell = serde_json::from_slice(val_guard.value())?;
                    live_blobs.insert(cell.payload_ref());
                    retained += 1;
                } else {
                    to_remove.push(hash);
                }
            }
        }

        let swept = to_remove.len();
        if !to_remove.is_empty() {
            let write_txn = self.db.begin_write()?;
            {
                let mut cells = write_txn.open_table(CELLS_TABLE)?;
                for hash in &to_remove {
                    let _ = cells.remove(hash.as_bytes())?;
                }
            }
            write_txn.commit()?;
        }

        Ok((live_blobs, swept, retained))
    }
}
