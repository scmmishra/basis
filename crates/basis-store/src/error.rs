use basis_core::{BlobHash, CellId, CoreError, Hash, Provenance};
use thiserror::Error;

/// Typed errors produced by `basis-store` storage and Truth Engine operations.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error(transparent)]
    Core(#[from] CoreError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("database error: {0}")]
    Db(#[from] Box<redb::Error>),

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("blob not found: {0}")]
    BlobNotFound(BlobHash),

    #[error("blob integrity check failed: expected {expected}, got {actual}")]
    BlobCorruption {
        expected: BlobHash,
        actual: BlobHash,
    },

    #[error("cell not found in active timeline: {0}")]
    CellNotFound(CellId),

    #[error("cell version not found in store: {0}")]
    CellVersionNotFound(Hash),

    #[error("timeline not found: '{0}'")]
    TimelineNotFound(String),

    #[error("timeline already exists: '{0}'")]
    TimelineAlreadyExists(String),

    #[error("cannot drop active timeline '{0}'; checkout another timeline first")]
    CannotDropActiveTimeline(String),

    #[error("store has no active timeline initialized")]
    MissingActiveTimeline,

    #[error("cannot promote cell {id} with provenance {provenance}: {reason}")]
    InvalidPromotion {
        id: CellId,
        provenance: Provenance,
        reason: String,
    },

    #[error("cannot update non-Observed cell {id} (provenance is {provenance})")]
    NotObservedCell {
        id: CellId,
        provenance: Provenance,
    },

    #[error("invalid merge target: branch '{branch}' is not a child of active timeline '{active}'")]
    InvalidMergeTarget { branch: String, active: String },

    #[error("merge gate rejected branch '{branch}': {reason}")]
    MergeGateFailed { branch: String, reason: String },

    #[error("invalid audit snapshot name: '{0}'")]
    InvalidSnapshotName(String),
}

impl From<redb::Error> for StoreError {
    fn from(err: redb::Error) -> Self {
        Self::Db(Box::new(err))
    }
}

impl From<redb::DatabaseError> for StoreError {
    fn from(err: redb::DatabaseError) -> Self {
        Self::Db(Box::new(err.into()))
    }
}

impl From<redb::TransactionError> for StoreError {
    fn from(err: redb::TransactionError) -> Self {
        Self::Db(Box::new(err.into()))
    }
}

impl From<redb::TableError> for StoreError {
    fn from(err: redb::TableError) -> Self {
        Self::Db(Box::new(err.into()))
    }
}

impl From<redb::StorageError> for StoreError {
    fn from(err: redb::StorageError) -> Self {
        Self::Db(Box::new(err.into()))
    }
}

impl From<redb::CommitError> for StoreError {
    fn from(err: redb::CommitError) -> Self {
        Self::Db(Box::new(err.into()))
    }
}
