//! Tiered local storage and Truth Engine for the Basis cognitive kernel.
//!
//! `basis-store` persists state to a configurable directory (e.g. `.basis/`):
//! - **Blob Store ([`BlobStore`]):** Write-once, content-addressed BLAKE3 storage for payloads.
//! - **Metadata & Graph DB (`redb`):** Transactional persistence for immutable cell versions,
//!   timeline snapshots, and pinned audit snapshots.
//! - **In-Memory Working Set & Truth Engine ([`BasisStore`]):** Hot active-timeline graph,
//!   turn-scoped read-set tracking, staleness cascades, promotion gates, timeline branching,
//!   queries ([`QueryFilter`]), and garbage collection ([`GcReport`]).

mod blob;
mod db;
mod engine;
mod error;
mod graph;
mod merge;
mod query;

pub use blob::BlobStore;
pub use engine::{BasisStore, GcReport, MergeReport};
pub use error::StoreError;
pub use query::QueryFilter;
