use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use basis_core::{Budget, Cell, CellId, Hash, Provenance};
use basis_store::{BasisStore, QueryFilter};

use crate::RuntimeError;

/// Static system prompt placed in Anthropic's first `cache_control: ephemeral` block.
pub const STATIC_SYSTEM_PROMPT: &str = r#"You are an autonomous agent executing inside the Basis Layer 0 Cognitive Kernel.

## Kernel Laws
1. Truth is enforced in Rust: only an external approved Oracle via `verify()` can promote a cell to `VERIFIED`.
2. State is a content-addressed, forkable cell graph—not a chat transcript.
3. Every `get(id)` adds `id` to the current turn's read set; subsequent `put(key, val)` attaches those dependencies automatically.
4. Emit EXACTLY ONE fenced ```lua ... ``` code block per turn. Do not emit prose outside the block; use `reply(text)` to talk to the user or `done(summary)` to finish.

## Guest Luau Syscall API
- `Cell` fields: `{ id, key, provenance, value, depends_on, receipt }` (`provenance` is `"Inferred" | "Observed" | "Asserted" | "Verified" | "Stale"`)
- `get(id) -> Cell` (tracked read: adds `id` to turn read set)
- `peek(key_or_id) -> Cell | nil` (untracked reference read: does NOT add to read set)
- `put(key, val [, { deps = { id1, ... } }]) -> Cell` (explicit `deps` overrides automatic read-set tracking)
- `query(filter) -> Cell[]` — filter fields: `ancestors_of`, `descendants_of`, `provenance`, `stale_frontier`, `key_prefix`, `text_contains`, `pin`, `unpin`, `ephemeral`, `capabilities` (e.g. `query({ provenance = "Stale", key_prefix = "claim:" })`, `query({ capabilities = "github.*" })`, `query({ pin = { id }, ephemeral = true })`, `query({ unpin = { id } })`)
- `fork(name)` / `checkout(name)` / `merge(branch [, { targets = { ... } }])` / `drop_timeline(name, reason)`
- `act(action, args) -> Cell` (`read_file`, `write_file`, `edit_file`, `shell`, or configured/MCP actions; `shell` and command actions run in a network-isolated OS sandbox by default unless `network = true` is configured in `basis.toml`—use `query({ capabilities = "*" })` to check available tools and network mode)
- `verify(oracle, opts) -> { passed, summary, promoted_cell }` (pass `{ target = cell.id }` or `{ promotes = cell.id }` to promote)
- `spawn(opts) -> Handle` / `await_all(h1, ...) -> Cell...`
- `require("skills.<name>")` (read-only sandboxed Luau skills inside `.basis/skills/`)
- `reply(text)` (streams prose to the human user and pauses for input)
- `done(summary)` (terminates the current timeline loop with final result cell)"#;

/// Default soft per-cell token warning threshold in the Viewport.
pub const DEFAULT_MAX_PINNED_CELL_TOKENS: usize = 4_000;

/// Tracks active pinned lenses (key-based auto-resolving pins, explicit persistent `CellId`
/// pins, and 1-turn ephemeral pins) along with the turn each pin was added so the Viewport
/// can report cell age and expire ephemeral pins automatically.
#[derive(Debug, Clone, Default)]
pub struct ViewportState {
    pinned_keys: BTreeMap<String, u64>,
    pinned_ids: BTreeMap<CellId, u64>,
    ephemeral_ids: BTreeMap<CellId, u64>,
    /// Tracks cell creation/observation order by turn so key-based pins resolve to the latest cell.
    key_latest: BTreeMap<String, CellId>,
}

impl ViewportState {
    /// Pins a logical key (auto-resolving to the latest cell for that key on the active timeline).
    pub fn pin_key(&mut self, key: impl Into<String>, turn: u64) {
        self.pinned_keys.entry(key.into()).or_insert(turn);
    }

    /// Unpins a previously pinned logical key.
    pub fn unpin_key(&mut self, key: &str) -> bool {
        self.pinned_keys.remove(key).is_some()
    }

    /// Persistently pins a specific [`CellId`] (promoting it if it was previously ephemeral).
    pub fn pin_id(&mut self, id: CellId, turn: u64) {
        self.ephemeral_ids.remove(&id);
        self.pinned_ids.entry(id).or_insert(turn);
    }

    /// Ephemerally pins a [`CellId`] for 1 turn (auto-unpins on the following turn unless
    /// promoted via [`ViewportState::pin_id`]).
    pub fn pin_id_ephemeral(&mut self, id: CellId, turn: u64) {
        if !self.pinned_ids.contains_key(&id) {
            self.ephemeral_ids.entry(id).or_insert(turn);
        }
    }

    /// Unpins a specific [`CellId`] (persistent or ephemeral).
    pub fn unpin_id(&mut self, id: CellId) -> bool {
        let a = self.pinned_ids.remove(&id).is_some();
        let b = self.ephemeral_ids.remove(&id).is_some();
        a || b
    }

    /// Auto-unpins any ephemeral lenses older than 1 turn (`current_turn > pinned_turn`).
    pub fn expire_ephemeral_pins(&mut self, current_turn: u64) -> Vec<CellId> {
        let mut expired = Vec::new();
        self.ephemeral_ids.retain(|&cid, pinned_turn| {
            if current_turn > *pinned_turn {
                expired.push(cid);
                false
            } else {
                true
            }
        });
        expired
    }

    /// Records the latest observed/created [`CellId`] for a key on the active timeline.
    pub fn record_key_latest(&mut self, key: impl Into<String>, id: CellId) {
        self.key_latest.insert(key.into(), id);
    }

    /// Returns all currently pinned logical keys.
    #[must_use]
    pub const fn pinned_keys(&self) -> &BTreeMap<String, u64> {
        &self.pinned_keys
    }

    /// Returns all currently persistently pinned explicit [`CellId`]s.
    #[must_use]
    pub const fn pinned_ids(&self) -> &BTreeMap<CellId, u64> {
        &self.pinned_ids
    }

    /// Returns all currently active ephemeral [`CellId`] pins.
    #[must_use]
    pub const fn ephemeral_ids(&self) -> &BTreeMap<CellId, u64> {
        &self.ephemeral_ids
    }

    /// Resolves all currently pinned cells (persistent keys, persistent IDs, and ephemeral IDs)
    /// against `store`.
    pub fn resolved_pinned_cells(&self, store: &BasisStore) -> Result<Vec<Cell>, RuntimeError> {
        let mut seen = BTreeSet::new();
        let mut cells = Vec::new();

        for key in self.pinned_keys.keys() {
            if let Some(cell) = resolve_latest_cell_for_key(store, self, key)? {
                if seen.insert(cell.id()) {
                    cells.push(cell);
                }
            }
        }
        for &cid in self.pinned_ids.keys().chain(self.ephemeral_ids.keys()) {
            if seen.insert(cid) {
                if let Some(cell) = store.peek(cid) {
                    cells.push(cell.clone());
                }
            }
        }

        Ok(cells)
    }
}

/// Inputs for the uncached dynamic turn-state section.
#[derive(Debug, Clone)]
pub struct DynamicTurnInput<'a> {
    pub turn_number: u64,
    pub budget: &'a Budget,
    pub recent_observed_or_stale: &'a [CellId],
    pub latest_asserted: &'a [CellId],
    pub last_turn_error: Option<&'a str>,
}

/// Rendered 3-section prompt-cache-optimized Viewport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedViewport {
    /// Section 1 (cached): Static system prompt.
    pub system_prompt: String,
    /// Section 2 (cached): Deterministically sorted pinned lenses, or Overflow Manifest.
    pub pinned_lenses: String,
    /// Section 3 (uncached): Dynamic per-turn state (timeline, budget, recent deltas, errors, user input).
    pub dynamic_state: String,
    /// Deterministic BLAKE3 digest of all three rendered sections.
    pub viewport_hash: Hash,
    /// Estimated tokens (`bytes / 4`) of the pinned lenses before overflow substitution.
    pub estimated_pinned_tokens: usize,
    /// `true` when pinned lenses exceeded `viewport_token_budget` and an Overflow Manifest was rendered.
    pub is_overflow: bool,
}

struct ResolvedLens {
    sort_key: String,
    display_key: String,
    cell: Cell,
    payload_text: String,
    estimated_tokens: usize,
    pinned_turn: u64,
    age_turns: u64,
    ephemeral: bool,
}

/// Estimates token count using `bytes / 4` as specified in Phase 4.
#[must_use]
pub const fn estimate_tokens(bytes: usize) -> usize {
    bytes / 4
}

/// Renders the active timeline into a 3-section prompt-cache-optimized [`RenderedViewport`].
///
/// Uses [`DEFAULT_MAX_PINNED_CELL_TOKENS`] for per-cell soft size warnings.
pub fn render_viewport(
    store: &BasisStore,
    state: &ViewportState,
    dynamic: &DynamicTurnInput<'_>,
    viewport_token_budget: usize,
) -> Result<RenderedViewport, RuntimeError> {
    render_viewport_with_cell_threshold(
        store,
        state,
        dynamic,
        viewport_token_budget,
        DEFAULT_MAX_PINNED_CELL_TOKENS,
    )
}

/// Renders the active timeline into a 3-section prompt-cache-optimized [`RenderedViewport`]
/// with a configurable soft per-cell token warning threshold.
///
/// If total pinned-lens tokens (`bytes / 4`) exceed `viewport_token_budget`, renders
/// an explicit **Overflow Manifest** (key, CellId, provenance, estimated tokens, age)
/// without silently truncating or summarizing any cell.
pub fn render_viewport_with_cell_threshold(
    store: &BasisStore,
    state: &ViewportState,
    dynamic: &DynamicTurnInput<'_>,
    viewport_token_budget: usize,
    max_pinned_cell_tokens: usize,
) -> Result<RenderedViewport, RuntimeError> {
    let resolved = resolve_pinned_lenses(store, state, dynamic.turn_number)?;
    let total_pinned_tokens: usize = resolved.iter().map(|r| r.estimated_tokens).sum();

    let (pinned_lenses, is_overflow) = if total_pinned_tokens > viewport_token_budget {
        (
            format_overflow_manifest(&resolved, total_pinned_tokens, viewport_token_budget),
            true,
        )
    } else {
        (format_pinned_lenses(&resolved), false)
    };

    let dynamic_state = format_dynamic_state(store, dynamic, &resolved, max_pinned_cell_tokens)?;

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"basis.viewport.v1");
    hasher.update(&(STATIC_SYSTEM_PROMPT.len() as u64).to_le_bytes());
    hasher.update(STATIC_SYSTEM_PROMPT.as_bytes());
    hasher.update(&(pinned_lenses.len() as u64).to_le_bytes());
    hasher.update(pinned_lenses.as_bytes());
    hasher.update(&(dynamic_state.len() as u64).to_le_bytes());
    hasher.update(dynamic_state.as_bytes());
    let viewport_hash = Hash::from(hasher.finalize());

    Ok(RenderedViewport {
        system_prompt: STATIC_SYSTEM_PROMPT.to_owned(),
        pinned_lenses,
        dynamic_state,
        viewport_hash,
        estimated_pinned_tokens: total_pinned_tokens,
        is_overflow,
    })
}

fn resolve_pinned_lenses(
    store: &BasisStore,
    state: &ViewportState,
    current_turn: u64,
) -> Result<Vec<ResolvedLens>, RuntimeError> {
    let mut seen_ids = BTreeSet::new();
    let mut entries = Vec::new();

    // 1. Key-based pins: auto-resolve to the latest cell hash for each key on the active timeline.
    for (key, &pinned_turn) in &state.pinned_keys {
        if let Some(cell) = resolve_latest_cell_for_key(store, state, key)? {
            if seen_ids.insert(cell.id()) {
                let payload = store.read_blob(cell.payload_ref())?;
                let payload_text = String::from_utf8_lossy(&payload).into_owned();
                let rendered_bytes = payload_text.len() + key.len() + 64;
                entries.push(ResolvedLens {
                    sort_key: key.clone(),
                    display_key: key.clone(),
                    cell,
                    payload_text,
                    estimated_tokens: estimate_tokens(rendered_bytes),
                    pinned_turn,
                    age_turns: current_turn.saturating_sub(pinned_turn),
                    ephemeral: false,
                });
            }
        }
    }

    // 2. Explicit persistent CellId pins.
    for (&cid, &pinned_turn) in &state.pinned_ids {
        if seen_ids.contains(&cid) {
            continue;
        }
        if let Some(cell) = store.peek(cid).cloned() {
            seen_ids.insert(cid);
            let payload = store.read_blob(cell.payload_ref())?;
            let payload_text = String::from_utf8_lossy(&payload).into_owned();
            let display_key = cell.key().unwrap_or("<anonymous>").to_owned();
            let rendered_bytes = payload_text.len() + display_key.len() + 64;
            entries.push(ResolvedLens {
                sort_key: display_key.clone(),
                display_key,
                cell,
                payload_text,
                estimated_tokens: estimate_tokens(rendered_bytes),
                pinned_turn,
                age_turns: current_turn.saturating_sub(pinned_turn),
                ephemeral: false,
            });
        }
    }

    // 3. Ephemeral 1-turn CellId pins.
    for (&cid, &pinned_turn) in &state.ephemeral_ids {
        if seen_ids.contains(&cid) {
            continue;
        }
        if let Some(cell) = store.peek(cid).cloned() {
            seen_ids.insert(cid);
            let payload = store.read_blob(cell.payload_ref())?;
            let payload_text = String::from_utf8_lossy(&payload).into_owned();
            let display_key = cell.key().unwrap_or("<anonymous>").to_owned();
            let rendered_bytes = payload_text.len() + display_key.len() + 64;
            entries.push(ResolvedLens {
                sort_key: display_key.clone(),
                display_key,
                cell,
                payload_text,
                estimated_tokens: estimate_tokens(rendered_bytes),
                pinned_turn,
                age_turns: current_turn.saturating_sub(pinned_turn),
                ephemeral: true,
            });
        }
    }

    // Sort deterministically by (key, CellId) so prompt-cache prefix stays stable.
    entries.sort_by(|a, b| {
        a.sort_key
            .cmp(&b.sort_key)
            .then_with(|| a.cell.id().cmp(&b.cell.id()))
    });

    Ok(entries)
}

fn resolve_latest_cell_for_key(
    store: &BasisStore,
    state: &ViewportState,
    key: &str,
) -> Result<Option<Cell>, RuntimeError> {
    if let Some(&latest_id) = state.key_latest.get(key) {
        if let Some(cell) = store.peek(latest_id) {
            if cell.key() == Some(key) {
                return Ok(Some(cell.clone()));
            }
        }
    }

    let candidates = store.query(&QueryFilter::key_prefix(key))?;
    let mut exact: Vec<Cell> = candidates
        .into_iter()
        .filter(|c| c.key() == Some(key))
        .collect();
    // Deterministic tie-breaker: prefer non-Stale / Verified over Stale, then highest CellId.
    exact.sort_by(|a, b| {
        provenance_rank(a.provenance())
            .cmp(&provenance_rank(b.provenance()))
            .then_with(|| a.id().cmp(&b.id()))
    });
    Ok(exact.pop())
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

fn format_pinned_lenses(entries: &[ResolvedLens]) -> String {
    let mut out = String::from("## Pinned Lenses\n");
    if entries.is_empty() {
        out.push_str("(no pinned cells)\n");
        return out;
    }

    // Keep cached headers immutable (`pinned_turn=N` instead of shifting `age=N`) so
    // Anthropic prompt caching hits `cache_read_input_tokens` across turns. Live turn age
    // and soft size warnings are emitted in the uncached Dynamic Turn State section.
    for entry in entries {
        let ephem_tag = if entry.ephemeral { " | ephemeral" } else { "" };
        let _ = writeln!(
            out,
            "\n[{} | {} | key={} | pinned_turn={}{}]\n{}",
            entry.cell.id(),
            entry.cell.provenance(),
            entry.display_key,
            entry.pinned_turn,
            ephem_tag,
            entry.payload_text,
        );
    }
    out
}

fn format_overflow_manifest(
    entries: &[ResolvedLens],
    total_tokens: usize,
    budget_tokens: usize,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "## OVERFLOW MANIFEST (Pinned lenses exceed viewport budget: {total_tokens} > {budget_tokens} tokens)"
    );
    out.push_str(
        "Pinned cell contents were NOT truncated or summarized. Unpin cells via `query({ unpin = { id1, ... } })` before continuing.\n\n",
    );
    out.push_str("| Key | CellId | Provenance | Tokens | Age (turns) |\n");
    out.push_str("| --- | --- | --- | ---: | ---: |\n");
    for entry in entries {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} |",
            entry.display_key,
            entry.cell.id(),
            entry.cell.provenance(),
            entry.estimated_tokens,
            entry.age_turns,
        );
    }
    out
}

fn format_dynamic_state(
    store: &BasisStore,
    dynamic: &DynamicTurnInput<'_>,
    pinned_lenses: &[ResolvedLens],
    max_pinned_cell_tokens: usize,
) -> Result<String, RuntimeError> {
    let mut out = String::from("## Dynamic Turn State\n");
    let tl = store.active_timeline();
    let _ = writeln!(
        out,
        "Active Timeline: {} (parent: {})",
        tl.name(),
        tl.parent().unwrap_or("none")
    );
    let _ = writeln!(out, "Turn: {}", dynamic.turn_number);
    let rem = dynamic.budget.remaining();
    let _ = writeln!(
        out,
        "Remaining Budget: tokens={} usd_cents={} wall_secs={} turns={}",
        rem.max_tokens, rem.max_usd_cents, rem.max_wall_secs, rem.max_turns
    );

    if !pinned_lenses.is_empty() {
        out.push_str("\n### Pinned Lens Hygiene\n");
        for entry in pinned_lenses {
            let tag = if entry.ephemeral { " (ephemeral: auto-unpins next turn)" } else { "" };
            let _ = writeln!(
                out,
                "- {} [{}]: age={}t, ~{} tokens{}",
                entry.display_key,
                entry.cell.provenance(),
                entry.age_turns,
                entry.estimated_tokens,
                tag
            );
            if max_pinned_cell_tokens > 0 && entry.estimated_tokens > max_pinned_cell_tokens {
                let _ = writeln!(
                    out,
                    "  WARNING: pinned cell '{}' (~{} tokens) exceeds soft size threshold ({} tokens); consider unpinning.",
                    entry.display_key, entry.estimated_tokens, max_pinned_cell_tokens
                );
            }
        }
    }

    if !dynamic.latest_asserted.is_empty() {
        out.push_str("\n### Human Asserted Input\n");
        for &cid in dynamic.latest_asserted {
            if let Some(cell) = store.peek(cid) {
                let bytes = store.read_blob(cell.payload_ref())?;
                let text = String::from_utf8_lossy(&bytes);
                let _ = writeln!(
                    out,
                    "[{} | {} | key={}]\n{}",
                    cell.id(),
                    cell.provenance(),
                    cell.key().unwrap_or("<anonymous>"),
                    text
                );
            }
        }
    }

    if !dynamic.recent_observed_or_stale.is_empty() {
        out.push_str("\n### Recent Observed / Stale Cells\n");
        for &cid in dynamic.recent_observed_or_stale {
            if let Some(cell) = store.peek(cid) {
                if matches!(cell.provenance(), Provenance::Observed | Provenance::Stale) {
                    let bytes = store.read_blob(cell.payload_ref())?;
                    let text = String::from_utf8_lossy(&bytes);
                    let _ = writeln!(
                        out,
                        "[{} | {} | key={}]\n{}",
                        cell.id(),
                        cell.provenance(),
                        cell.key().unwrap_or("<anonymous>"),
                        text
                    );
                }
            }
        }
    }

    if let Some(err_msg) = dynamic.last_turn_error {
        out.push_str("\n### Last Turn Error (Correct This Turn)\n");
        out.push_str(err_msg);
        out.push('\n');
    }

    Ok(out)
}
