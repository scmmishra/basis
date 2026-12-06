use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{BlobHash, CellId, CoreError, Hash};

const CELL_ID_DOMAIN: &[u8] = b"basis.cell.id.v1";
const CELL_HASH_DOMAIN: &[u8] = b"basis.cell.hash.v1";

/// Epistemic status of a [`Cell`] enforced by the Rust kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, std::hash::Hash, Serialize, Deserialize)]
pub enum Provenance {
    /// Created by the agent via `put`.
    Inferred,
    /// Returned from an external read or process via `act`.
    Observed,
    /// Direct instruction or input from a human user.
    Asserted,
    /// Promoted by an external Oracle with a valid [`Receipt`].
    Verified,
    /// Source or upstream dependency was mutated/invalidated.
    Stale,
}

impl Provenance {
    const fn tag(self) -> u8 {
        match self {
            Self::Inferred => 0,
            Self::Observed => 1,
            Self::Asserted => 2,
            Self::Verified => 3,
            Self::Stale => 4,
        }
    }
}

impl fmt::Display for Provenance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inferred => f.write_str("INFERRED"),
            Self::Observed => f.write_str("OBSERVED"),
            Self::Asserted => f.write_str("ASSERTED"),
            Self::Verified => f.write_str("VERIFIED"),
            Self::Stale => f.write_str("STALE"),
        }
    }
}

/// Cryptographic proof issued by an external approved Oracle when promoting a cell to [`Provenance::Verified`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub oracle: String,
    pub oracle_hash: Hash,
    pub input_hash: Hash,
    pub timestamp: u64,
    pub output_summary: String,
}

impl Receipt {
    /// Validates basic structural invariants of a receipt.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.oracle.trim().is_empty() {
            return Err(CoreError::InvalidReceipt(
                "oracle name must not be empty".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Content-addressed epistemic cell in the Basis state graph.
///
/// Fields are accessed via getters and mutated only through checked methods so
/// kernel truth invariants cannot be bypassed:
/// - A `Verified` cell always carries a valid [`Receipt`].
/// - Non-`Verified` cells (including `Stale`) never carry a [`Receipt`].
/// - `hash` is always the deterministic BLAKE3 digest of the cell's fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawCell")]
pub struct Cell {
    id: CellId,
    hash: Hash,
    key: Option<String>,
    payload_ref: BlobHash,
    provenance: Provenance,
    depends_on: Vec<CellId>,
    receipt: Option<Receipt>,
}

#[derive(Deserialize)]
struct RawCell {
    id: CellId,
    hash: Hash,
    key: Option<String>,
    payload_ref: BlobHash,
    provenance: Provenance,
    depends_on: Vec<CellId>,
    receipt: Option<Receipt>,
}

impl TryFrom<RawCell> for Cell {
    type Error = CoreError;

    fn try_from(raw: RawCell) -> Result<Self, Self::Error> {
        let cell = Self {
            id: raw.id,
            hash: raw.hash,
            key: raw.key,
            payload_ref: raw.payload_ref,
            provenance: raw.provenance,
            depends_on: raw.depends_on,
            receipt: raw.receipt,
        };
        cell.validate()?;
        Ok(cell)
    }
}

impl Cell {
    /// Creates a new cell with a deterministically derived [`CellId`].
    ///
    /// Rejects [`Provenance::Verified`]; cells can only become `Verified` via
    /// [`Cell::promote`] with an oracle [`Receipt`].
    pub fn new(
        key: Option<String>,
        payload_ref: BlobHash,
        provenance: Provenance,
        depends_on: Vec<CellId>,
    ) -> Result<Self, CoreError> {
        if provenance == Provenance::Verified {
            return Err(CoreError::UnverifiedPromotion);
        }

        let canonical_deps = canonicalize_deps(depends_on);
        let id = derive_cell_id(key.as_deref(), payload_ref, provenance, &canonical_deps);
        Self::with_id(id, key, payload_ref, provenance, canonical_deps)
    }

    /// Creates a new cell with an explicit [`CellId`].
    ///
    /// Rejects [`Provenance::Verified`]; cells can only become `Verified` via
    /// [`Cell::promote`] with an oracle [`Receipt`].
    pub fn with_id(
        id: CellId,
        key: Option<String>,
        payload_ref: BlobHash,
        provenance: Provenance,
        depends_on: Vec<CellId>,
    ) -> Result<Self, CoreError> {
        if provenance == Provenance::Verified {
            return Err(CoreError::UnverifiedPromotion);
        }

        let canonical_deps = canonicalize_deps(depends_on);
        let hash = compute_cell_hash(
            id,
            key.as_deref(),
            payload_ref,
            provenance,
            &canonical_deps,
            None,
        );

        Ok(Self {
            id,
            hash,
            key,
            payload_ref,
            provenance,
            depends_on: canonical_deps,
            receipt: None,
        })
    }

    /// Returns the cell's logical identifier.
    #[must_use]
    pub const fn id(&self) -> CellId {
        self.id
    }

    /// Returns the cell's deterministic BLAKE3 content hash.
    #[must_use]
    pub const fn hash(&self) -> Hash {
        self.hash
    }

    /// Returns the optional human/agent-readable key for this cell.
    #[must_use]
    pub fn key(&self) -> Option<&str> {
        self.key.as_deref()
    }

    /// Returns the content-addressed blob pointer for the cell's payload.
    #[must_use]
    pub const fn payload_ref(&self) -> BlobHash {
        self.payload_ref
    }

    /// Returns the cell's current [`Provenance`].
    #[must_use]
    pub const fn provenance(&self) -> Provenance {
        self.provenance
    }

    /// Returns the canonically sorted, deduplicated dependency list.
    #[must_use]
    pub fn depends_on(&self) -> &[CellId] {
        &self.depends_on
    }

    /// Returns the attached oracle [`Receipt`], if this cell is [`Provenance::Verified`].
    #[must_use]
    pub const fn receipt(&self) -> Option<&Receipt> {
        self.receipt.as_ref()
    }

    /// Recomputes the deterministic BLAKE3 content hash from this cell's fields.
    #[must_use]
    pub fn compute_hash(&self) -> Hash {
        compute_cell_hash(
            self.id,
            self.key.as_deref(),
            self.payload_ref,
            self.provenance,
            &self.depends_on,
            self.receipt.as_ref(),
        )
    }

    /// Promotes this cell from [`Provenance::Inferred`] or [`Provenance::Observed`]
    /// to [`Provenance::Verified`] using an oracle [`Receipt`] matching `self.hash()`,
    /// updating its content hash.
    pub fn promote(&mut self, receipt: Receipt) -> Result<(), CoreError> {
        receipt.validate()?;
        if !matches!(self.provenance, Provenance::Inferred | Provenance::Observed) {
            return Err(CoreError::InvalidPromotion {
                provenance: self.provenance,
                reason: "only Inferred or Observed cells may be promoted to Verified".to_owned(),
            });
        }
        if receipt.input_hash != self.hash {
            return Err(CoreError::InvalidPromotion {
                provenance: self.provenance,
                reason: format!(
                    "receipt input_hash {} does not match cell hash {}",
                    receipt.input_hash, self.hash
                ),
            });
        }
        self.provenance = Provenance::Verified;
        self.receipt = Some(receipt);
        self.hash = self.compute_hash();
        Ok(())
    }

    /// Returns a promoted copy of this cell with [`Provenance::Verified`] and the given [`Receipt`].
    pub fn promoted(&self, receipt: Receipt) -> Result<Self, CoreError> {
        let mut next = self.clone();
        next.promote(receipt)?;
        Ok(next)
    }

    /// Marks this cell [`Provenance::Stale`], revoking any attached [`Receipt`] and
    /// updating its content hash. Returns the revoked receipt if one was present.
    pub fn mark_stale(&mut self) -> Option<Receipt> {
        let revoked = self.receipt.take();
        self.provenance = Provenance::Stale;
        self.hash = self.compute_hash();
        revoked
    }

    /// Returns an invalidated copy of this cell marked [`Provenance::Stale`] with no [`Receipt`].
    #[must_use]
    pub fn invalidated(&self) -> Self {
        let mut next = self.clone();
        next.mark_stale();
        next
    }

    /// Verifies all structural and truth invariants on this cell.
    pub fn validate(&self) -> Result<(), CoreError> {
        match (self.provenance, &self.receipt) {
            (Provenance::Verified, None) => {
                return Err(CoreError::InvalidCell(
                    "Verified cell must carry an oracle receipt".to_owned(),
                ));
            }
            (Provenance::Verified, Some(receipt)) => {
                receipt.validate()?;
            }
            (other, Some(_)) => {
                return Err(CoreError::InvalidCell(format!(
                    "non-Verified cell ({other}) must not carry an oracle receipt"
                )));
            }
            (_, None) => {}
        }

        if !is_strictly_sorted(&self.depends_on) {
            return Err(CoreError::InvalidCell(
                "depends_on must be canonically sorted and deduplicated".to_owned(),
            ));
        }

        let expected = self.compute_hash();
        if self.hash != expected {
            return Err(CoreError::InvalidCell(format!(
                "content hash mismatch: stored {} != computed {}",
                self.hash, expected
            )));
        }

        Ok(())
    }
}

fn canonicalize_deps(mut deps: Vec<CellId>) -> Vec<CellId> {
    deps.sort_unstable();
    deps.dedup();
    deps
}

fn is_strictly_sorted(deps: &[CellId]) -> bool {
    deps.windows(2).all(|pair| pair[0] < pair[1])
}

fn update_len_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    let len = bytes.len() as u64;
    hasher.update(&len.to_le_bytes());
    hasher.update(bytes);
}

fn update_opt_str(hasher: &mut blake3::Hasher, value: Option<&str>) {
    match value {
        None => {
            hasher.update(&[0u8]);
        }
        Some(text) => {
            hasher.update(&[1u8]);
            update_len_prefixed(hasher, text.as_bytes());
        }
    }
}

fn update_deps(hasher: &mut blake3::Hasher, deps: &[CellId]) {
    let len = deps.len() as u64;
    hasher.update(&len.to_le_bytes());
    for dep in deps {
        hasher.update(dep.as_bytes());
    }
}

fn update_receipt(hasher: &mut blake3::Hasher, receipt: Option<&Receipt>) {
    match receipt {
        None => {
            hasher.update(&[0u8]);
        }
        Some(r) => {
            hasher.update(&[1u8]);
            update_len_prefixed(hasher, r.oracle.as_bytes());
            hasher.update(r.oracle_hash.as_bytes());
            hasher.update(r.input_hash.as_bytes());
            hasher.update(&r.timestamp.to_le_bytes());
            update_len_prefixed(hasher, r.output_summary.as_bytes());
        }
    }
}

fn derive_cell_id(
    key: Option<&str>,
    payload_ref: BlobHash,
    provenance: Provenance,
    depends_on: &[CellId],
) -> CellId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(CELL_ID_DOMAIN);
    update_opt_str(&mut hasher, key);
    hasher.update(payload_ref.as_bytes());
    hasher.update(&[provenance.tag()]);
    update_deps(&mut hasher, depends_on);
    CellId::from_hash(Hash::from(hasher.finalize()))
}

fn compute_cell_hash(
    id: CellId,
    key: Option<&str>,
    payload_ref: BlobHash,
    provenance: Provenance,
    depends_on: &[CellId],
    receipt: Option<&Receipt>,
) -> Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(CELL_HASH_DOMAIN);
    hasher.update(id.as_bytes());
    update_opt_str(&mut hasher, key);
    hasher.update(payload_ref.as_bytes());
    hasher.update(&[provenance.tag()]);
    update_deps(&mut hasher, depends_on);
    update_receipt(&mut hasher, receipt);
    Hash::from(hasher.finalize())
}
