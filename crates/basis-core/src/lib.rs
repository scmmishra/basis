//! Pure core domain types and invariants for the Basis cognitive kernel.
//!
//! `basis-core` has zero I/O, zero async runtime, zero database, and zero VM
//! dependencies. It enforces fundamental kernel invariants in Rust types:
//! - Deterministic BLAKE3 content addressing ([`Hash`], [`CellId`], [`BlobHash`], [`Cell`]).
//! - Truth provenance and receipt revocation on staleness ([`Provenance`], [`Receipt`], [`Cell`]).
//! - Strict capability attenuation ([`CapabilitySet`]).
//! - Fractal timeline lineage ([`Timeline`]).

mod capability;
mod cell;
mod error;
mod hash;
mod timeline;

pub use capability::{
    glob_matches, host_pattern_covers, host_pattern_matches, is_mutating_git_verb, validate_glob,
    validate_host_pattern, CapabilitySet,
};
pub use cell::{Cell, Provenance, Receipt};
pub use error::{CapabilityKind, CoreError};
pub use hash::{BlobHash, CellId, Hash};
pub use timeline::Timeline;
