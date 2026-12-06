use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::Provenance;

/// Category of capability involved in an attenuation failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CapabilityKind {
    FilesystemGlob,
    ActVerb,
    Oracle,
    NetworkHost,
    MaxForkDepth,
}

impl fmt::Display for CapabilityKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FilesystemGlob => f.write_str("filesystem_glob"),
            Self::ActVerb => f.write_str("act_verb"),
            Self::Oracle => f.write_str("oracle"),
            Self::NetworkHost => f.write_str("network_host"),
            Self::MaxForkDepth => f.write_str("max_fork_depth"),
        }
    }
}

/// Resource dimension tracked by a [`crate::Budget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum BudgetResource {
    Tokens,
    UsdCents,
    WallSecs,
    Turns,
}

impl fmt::Display for BudgetResource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tokens => f.write_str("tokens"),
            Self::UsdCents => f.write_str("usd_cents"),
            Self::WallSecs => f.write_str("wall_secs"),
            Self::Turns => f.write_str("turns"),
        }
    }
}

/// Typed kernel errors produced by `basis-core` invariants.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CoreError {
    #[error("invalid hex hash: {0}")]
    InvalidHexHash(String),

    #[error("cannot construct a Verified cell directly without an oracle receipt")]
    UnverifiedPromotion,

    #[error("cannot promote cell with provenance {provenance}: {reason}")]
    InvalidPromotion {
        provenance: Provenance,
        reason: String,
    },

    #[error("invalid oracle receipt: {0}")]
    InvalidReceipt(String),

    #[error("cell invariant violation: {0}")]
    InvalidCell(String),

    #[error("invalid capability pattern ({kind}): {detail}")]
    InvalidCapabilityPattern {
        kind: CapabilityKind,
        detail: String,
    },

    #[error("capability escalation denied ({kind}): {detail}")]
    CapabilityEscalation {
        kind: CapabilityKind,
        detail: String,
    },

    #[error("budget limit exceeded for {resource}: spent {spent} > limit {limit}")]
    BudgetExceeded {
        resource: BudgetResource,
        spent: u64,
        limit: u64,
    },

    #[error(
        "sub-budget request for {resource} exceeds remaining parent budget: requested {requested} > remaining {remaining}"
    )]
    BudgetAttenuationExceeded {
        resource: BudgetResource,
        requested: u64,
        remaining: u64,
    },

    #[error("max fork depth reached; cannot spawn child timeline from '{parent}'")]
    MaxForkDepthExceeded { parent: String },

    #[error("invalid timeline name: {0}")]
    InvalidTimelineName(String),
}
