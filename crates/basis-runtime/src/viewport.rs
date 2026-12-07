use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use basis_core::{Cell, CellId, Hash, Provenance};
use basis_store::{BasisStore, QueryFilter};
use serde::{Deserialize, Serialize};

use crate::RuntimeError;

/// Static system prompt placed in Anthropic's first `cache_control: ephemeral` block.
pub const STATIC_SYSTEM_PROMPT: &str = r#"You are an autonomous agent executing inside the Basis Layer 0 Cognitive Kernel.

## Kernel Laws
1. **Pure Present:** You have no chat history and local Luau variables do not persist across turns. Pin cells you need next turn (`query({ pin = { key_or_id } })`), unpin finished ones, and use `ephemeral = true` for one-turn reads. Check `Available Store Keys` in the Viewport and `peek(key)` before redoing work.
2. **Truth Engine:** Only an approved Oracle via `verify()` can promote a cell to `"Verified"`. Never trust `"Stale"` cells—re-observe and re-derive them.
3. **Provenance:** Both `get(id)` and `act()` auto-add their cell IDs to the turn's read set; subsequent `put(key, val)` links those dependencies automatically. Use `peek()` for untracked reads of existing cells, or pass explicit `{ deps = { ... } }` to `put()`.
4. **Inspect Before Conclude (No Blind Parsing):**
   - Inside a single Luau turn, you cannot see the raw text of a newly called `act("read_file", ...)` or `act("shell", ...)` before your script finishes. Guessing string patterns on unseen outputs causes false negatives.
   - Use `json.decode(cell.value)` for structured `act()` results, and whenever you read a file or run a command whose output was not already visible in your Viewport, **never** emit `reply()` or `done()` with a negative/absence claim (`not found`, `missing`, `does not exist`) in that same turn. Instead, pin the returned cell with `query({ pin = { cell.id }, ephemeral = true })` and take a `Continue` turn so you can inspect the actual content in the next Viewport before concluding.
5. **Single Block Protocol:** Emit EXACTLY ONE fenced ```lua ... ``` block per turn with zero prose outside it.
   - End with `reply(text)` to answer the user and pause for input (prefer `reply()` in interactive sessions).
   - End with `done(summary)` to finish a subagent or terminate the session.
   - Emit neither to take another autonomous turn (`Continue`).
6. **Sandbox & Recovery:** Luau is sandboxed (no `os`/`io`). Check the Viewport header (`Sandbox: mode=rw|readonly shell_net=off|hosts[...]|all`) or `query({ capabilities = "shell" })` before network commands—do not retry offline timeouts. In sandboxed `shell`, write scratch files under `$TMPDIR` (never `/tmp`). If `last_turn_error` is present, partial writes were rolled back; fix the cause and continue.

## Guest Luau Syscall API
- `Cell`: `{ id, key, provenance, value, depends_on, receipt }` (`provenance`: `"Inferred" | "Observed" | "Asserted" | "Verified" | "Stale"`)
- `get(id) -> Cell` | `peek(key_or_id) -> Cell | nil` | `json.decode(str) -> val` | `json.encode(val) -> str`
- `put(key, val [, { deps = { id1, ... } }]) -> Cell`
- `query(filter) -> Cell[]` — fields: `ancestors_of`, `descendants_of`, `provenance`, `stale_frontier`, `key_prefix`, `text_contains`, `pin`, `unpin`, `ephemeral`, `capabilities`
  - Examples: `query({ provenance = "Stale", key_prefix = "claim:" })`, `query({ capabilities = "shell" })`, `query({ pin = { "plan:build" }, ephemeral = true })`, `query({ unpin = { "plan:build" } })`
- `act(action, args) -> Cell` (`.value` is JSON; decode via `json.decode(cell.value)`) — built-ins:
  - `read_file`: `{ path [, offset, limit] }` -> `{ path, content, blake3, total_lines, offset, limit }`
  - `write_file`: `{ path, content }` -> `{ path, bytes_written, blake3 }`
  - `edit_file`: `{ path, old_str, new_str [, replace_all] }` -> `{ path, replacements, blake3 }`
  - `shell`: `{ cmd [, mode = "ro" | "rw", net = false | true, hosts = { ... }, timeout_secs] }` -> `{ stdout, stderr, exit_code [, blocked_hosts] }` (`mode = "ro"` default mounts workspace read-only & offline, auto-approved; use `mode = "rw"` for workspace writes—auto inside `fork()`, human on `main`—and `net = true` for host-proxied network)
  - Discover configured/MCP actions via `query({ capabilities = "prefix.*" })`.
- `verify(oracle, { target = cell.id }) -> { passed, summary, promoted_cell }`
- `fork(name)` | `checkout(name)` | `merge(branch [, { targets = { ... } }])` | `drop_timeline(name, reason)`
- `spawn({ name, prompt [, capabilities, model] }) -> Handle` (`capabilities`: omit to inherit attenuated parent, `{ "read_file", ... }` for `act_verbs`, or partial `{ fs_globs, act_verbs, oracles, network_hosts, max_fork_depth }`) | `await_all(h1, ...) -> Cell...`
- `require("skills.<name>")` (read-only skills in `.basis/skills/`)
- `reply(text)` | `done(summary)`"#;

/// Default soft per-cell token warning threshold in the Viewport.
pub const DEFAULT_MAX_PINNED_CELL_TOKENS: usize = 4_000;

/// Tracks active pinned lenses (key-based auto-resolving pins, explicit persistent `CellId`
/// pins, and 1-turn ephemeral pins) along with the turn each pin was added so the Viewport
/// can report cell age and expire ephemeral pins automatically.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ViewportState {
    #[serde(default)]
    pinned_keys: BTreeMap<String, u64>,
    #[serde(default)]
    pinned_ids: BTreeMap<CellId, u64>,
    #[serde(default)]
    ephemeral_ids: BTreeMap<CellId, u64>,
    /// Tracks cell creation/observation order by turn so key-based pins resolve to the latest cell.
    #[serde(default)]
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

/// Effective outbound network state for `act("shell", ...)` surfaced in the Viewport header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellNetworkState {
    /// No shell network permitted (offline or attenuated timeline without `network_hosts`).
    Off,
    /// Host-proxied network with auto-approved host patterns (`[network].auto_hosts`).
    Hosts(Vec<String>),
    /// Broad host-proxied network permitted (subject to `net_approval` & `CapabilitySet.network_hosts`).
    All,
}

/// Inputs for the uncached dynamic turn-state section.
#[derive(Debug, Clone)]
pub struct DynamicTurnInput<'a> {
    pub turn_number: u64,
    pub recent_observed_or_stale: &'a [CellId],
    pub latest_asserted: &'a [CellId],
    pub last_turn_error: Option<&'a str>,
    pub shell_network: ShellNetworkState,
    /// Non-builtin `act()` actions permitted on the active timeline (e.g. `"npm_view(net)"`).
    pub extra_actions: &'a [String],
    /// Pre-formatted 1-turn ephemeral projected context slice (`.basis/projections/*.md`).
    pub projected_slice: &'a str,
}

/// Rendered 3-section prompt-cache-optimized Viewport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedViewport {
    /// Section 1 (cached): Static system prompt.
    pub system_prompt: String,
    /// Section 2 (cached): Deterministically sorted pinned lenses, or Overflow Manifest.
    pub pinned_lenses: String,
    /// Section 3 (uncached): Dynamic per-turn state (timeline, recent deltas, errors, user input).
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
    let persistent: Vec<&ResolvedLens> = resolved.iter().filter(|r| !r.ephemeral).collect();

    let (pinned_lenses, is_overflow) = if total_pinned_tokens > viewport_token_budget {
        (
            format_overflow_manifest(&resolved, total_pinned_tokens, viewport_token_budget),
            true,
        )
    } else {
        (format_pinned_lenses(&persistent), false)
    };

    let dynamic_state = format_dynamic_state(
        store,
        dynamic,
        &resolved,
        is_overflow,
        viewport_token_budget,
        max_pinned_cell_tokens,
    )?;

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

fn format_pinned_lenses(entries: &[&ResolvedLens]) -> String {
    let mut out = String::from("## Pinned Lenses\n");
    if entries.is_empty() {
        out.push_str("(no pinned cells)\n");
        return out;
    }

    // Keep cached headers immutable (`pinned_turn=N` instead of shifting `age=N`) and
    // render ONLY persistent lenses here so Anthropic prompt caching hits
    // `cache_read_input_tokens` across turns even while 1-turn ephemeral lenses rotate
    // in Section 3 (`dynamic_state`).
    for entry in entries {
        let _ = writeln!(
            out,
            "\n[{} | {} | key={} | pinned_turn={}]\n{}",
            entry.cell.id(),
            entry.cell.provenance(),
            entry.display_key,
            entry.pinned_turn,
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
    is_overflow: bool,
    viewport_token_budget: usize,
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
    let caps = tl.capabilities();
    let mode_str = if !caps.act_verbs.iter().any(|v| v != "read_file") && caps.oracles.is_empty() {
        "readonly"
    } else {
        "rw"
    };
    let net_str = match &dynamic.shell_network {
        ShellNetworkState::Off => "off".to_owned(),
        ShellNetworkState::Hosts(hosts) => format!("hosts[{}]", hosts.join(", ")),
        ShellNetworkState::All => "all".to_owned(),
    };
    let mut sandbox_line = format!("Sandbox: mode={mode_str} shell_net={net_str}");
    if !dynamic.extra_actions.is_empty() {
        let _ = write!(
            sandbox_line,
            " extra_actions=[{}]",
            dynamic.extra_actions.join(", ")
        );
    }
    if !caps.oracles.is_empty() {
        let oracles: Vec<&str> = caps.oracles.iter().map(String::as_str).collect();
        let _ = write!(sandbox_line, " oracles=[{}]", oracles.join(", "));
    }
    let _ = writeln!(out, "{sandbox_line}");
    let _ = writeln!(out, "Turn: {}", dynamic.turn_number);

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

    let unpinned_index = collect_unpinned_key_index(store, pinned_lenses)?;
    if !unpinned_index.is_empty() {
        const MAX_INDEX_KEYS: usize = 24;
        out.push_str("\n### Available Store Keys (unpinned — use peek(key) or get(id))\n");
        let shown: Vec<String> = unpinned_index
            .iter()
            .take(MAX_INDEX_KEYS)
            .map(|(k, p)| format!("{k} [{p}]"))
            .collect();
        if unpinned_index.len() > MAX_INDEX_KEYS {
            let _ = writeln!(
                out,
                "{} (+{} more via query())",
                shown.join(", "),
                unpinned_index.len() - MAX_INDEX_KEYS
            );
        } else {
            let _ = writeln!(out, "{}", shown.join(", "));
        }
    }

    if !is_overflow {
        let ephemeral: Vec<&ResolvedLens> =
            pinned_lenses.iter().filter(|r| r.ephemeral).collect();
        if !ephemeral.is_empty() {
            out.push_str("\n### Ephemeral Lenses (1-turn pinned observations)\n");
            for entry in ephemeral {
                let _ = writeln!(
                    out,
                    "\n[{} | {} | key={} | pinned_turn={} | ephemeral]\n{}",
                    entry.cell.id(),
                    entry.cell.provenance(),
                    entry.display_key,
                    entry.pinned_turn,
                    entry.payload_text,
                );
            }
        }
    }

    if !dynamic.projected_slice.is_empty() {
        out.push_str("\n### Projected Context Slice (1-turn ephemeral)\n");
        out.push_str(dynamic.projected_slice);
        if !dynamic.projected_slice.ends_with('\n') {
            out.push('\n');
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

    // Always exclude pinned/ephemeral cells from `Recent Observed / Stale Cells` — when not
    // overflowing they are already rendered above, and when overflowing they are intentionally
    // withheld behind the Overflow Manifest (leaking them here would defeat the budget cap).
    let pinned_ids: BTreeSet<CellId> = pinned_lenses.iter().map(|entry| entry.cell.id()).collect();
    let unrendered_recent: Vec<&Cell> = dynamic
        .recent_observed_or_stale
        .iter()
        .filter(|cid| !pinned_ids.contains(cid))
        .filter_map(|&cid| store.peek(cid))
        .filter(|cell| matches!(cell.provenance(), Provenance::Observed | Provenance::Stale))
        .collect();
    if !unrendered_recent.is_empty() {
        out.push_str("\n### Recent Observed / Stale Cells\n");
        let per_cell_cap = if max_pinned_cell_tokens > 0 {
            max_pinned_cell_tokens.min(viewport_token_budget)
        } else {
            viewport_token_budget
        };
        let mut recent_tokens_used = 0usize;
        for cell in unrendered_recent {
            let bytes = store.read_blob(cell.payload_ref())?;
            let cell_tokens = estimate_tokens(bytes.len());
            if cell_tokens > per_cell_cap
                || recent_tokens_used.saturating_add(cell_tokens) > viewport_token_budget
            {
                let _ = writeln!(
                    out,
                    "[{} | {} | key={} | ~{} tokens — omitted from recent delta (exceeds viewport budget); inspect slices in Luau via get(\"{}\") or peek()]",
                    cell.id(),
                    cell.provenance(),
                    cell.key().unwrap_or("<anonymous>"),
                    cell_tokens,
                    cell.id(),
                );
            } else {
                recent_tokens_used = recent_tokens_used.saturating_add(cell_tokens);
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

    if let Some(err_msg) = dynamic.last_turn_error {
        out.push_str("\n### Last Turn Error (Correct This Turn)\n");
        out.push_str(err_msg);
        out.push('\n');
    }

    Ok(out)
}

fn collect_unpinned_key_index(
    store: &BasisStore,
    pinned_lenses: &[ResolvedLens],
) -> Result<Vec<(String, Provenance)>, RuntimeError> {
    let pinned_keys: BTreeSet<&str> = pinned_lenses
        .iter()
        .map(|l| l.display_key.as_str())
        .collect();
    let pinned_ids: BTreeSet<CellId> = pinned_lenses.iter().map(|l| l.cell.id()).collect();

    let all_cells = store.query(&QueryFilter::all())?;
    let mut best_by_key: BTreeMap<String, (Provenance, CellId)> = BTreeMap::new();
    for cell in all_cells {
        if pinned_ids.contains(&cell.id()) {
            continue;
        }
        let Some(key) = cell.key() else {
            continue;
        };
        if pinned_keys.contains(key)
            || key.starts_with("user:")
            || key == "shell:output"
            || key == "done"
        {
            continue;
        }
        let replace = match best_by_key.get(key) {
            None => true,
            Some(&(prev_prov, prev_id)) => {
                provenance_rank(cell.provenance()) > provenance_rank(prev_prov)
                    || (provenance_rank(cell.provenance()) == provenance_rank(prev_prov)
                        && cell.id() > prev_id)
            }
        };
        if replace {
            best_by_key.insert(key.to_owned(), (cell.provenance(), cell.id()));
        }
    }

    let mut items: Vec<(String, Provenance)> = best_by_key
        .into_iter()
        .map(|(k, (p, _))| (k, p))
        .collect();
    items.sort_by(|(ka, pa), (kb, pb)| {
        index_priority(ka, *pa)
            .cmp(&index_priority(kb, *pb))
            .then_with(|| ka.cmp(kb))
    });
    Ok(items)
}

fn index_priority(key: &str, prov: Provenance) -> u8 {
    if key.starts_with("dead_end:") {
        0
    } else if prov == Provenance::Stale {
        1
    } else if prov == Provenance::Verified {
        2
    } else if key.starts_with("fact:")
        || key.starts_with("finding:")
        || key.starts_with("plan:")
        || key.starts_with("claim:")
    {
        3
    } else {
        4
    }
}
