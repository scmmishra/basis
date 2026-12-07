use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use basis_core::{CellId, Hash};
use basis_vm::SyscallRecord;
use serde::{Deserialize, Serialize};

use crate::llm::TokenUsage;
use crate::RuntimeError;

/// Summary of how a single turn ended for audit inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuditOutcomeSummary {
    Continue,
    Reply { messages: Vec<String> },
    Done { summary: String, cell_id: CellId },
    ApprovalRequired { action: String },
    Error { message: String },
}

/// Immutable per-turn record persisted to `.basis/audit.jsonl` alongside a pinned
/// `BasisStore` audit snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub turn: u64,
    pub timeline: String,
    pub snapshot_pin: String,
    pub viewport_hash: Hash,
    pub script: Option<String>,
    pub syscalls: Vec<SyscallRecord>,
    pub pinned_lenses: Vec<CellId>,
    pub usage: TokenUsage,
    pub usd_cents: u64,
    /// Optional provider stop reason (e.g. `"end_turn"`, `"max_tokens"`, `"refusal"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<String>,
    pub outcome: AuditOutcomeSummary,
}

/// Append-only JSONL audit log rooted alongside the `.basis` store.
#[derive(Debug, Clone)]
pub struct AuditLog {
    path: PathBuf,
}

impl AuditLog {
    /// Creates an [`AuditLog`] handle pointing to `path` (e.g. `.basis/audit.jsonl`).
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Returns the filesystem path of the JSONL audit log.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Appends one serialized [`AuditEntry`] line and flushes it to disk.
    pub fn append(&self, entry: &AuditEntry) -> Result<(), RuntimeError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let line = serde_json::to_string(entry)?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(file, "{line}")?;
        file.sync_all()?;
        Ok(())
    }

    /// Reads all persisted [`AuditEntry`] records in order. Returns an empty Vec if
    /// the audit log does not exist yet.
    pub fn read_all(&self) -> Result<Vec<AuditEntry>, RuntimeError> {
        let raw = match fs::read_to_string(&self.path) {
            Ok(s) => s,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(err.into()),
        };

        let mut entries = Vec::new();
        for line in raw.lines() {
            if line.trim().is_empty() {
                continue;
            }
            entries.push(serde_json::from_str::<AuditEntry>(line)?);
        }
        Ok(entries)
    }
}
