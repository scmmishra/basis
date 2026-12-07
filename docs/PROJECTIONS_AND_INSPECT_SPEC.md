# Basis Specification: Inspect-Before-Conclude, Deterministic Projections, Cache-Safe Viewport & Strict Spawn

**Status:** Proposed Spec (Pre-Implementation TDD Contract)  
**Scope:** `basis-core`, `basis-vm`, `basis-runtime`  
**Principles:** Zero LLM routing, strict crate boundaries (`AGENTS.md`), zero new heavy dependencies, prompt-cache prefix stability, zero panics in `src/`.

---

## 1. Problem Statement

Live production sessions on real repositories surfaced four interlocking harness failures in Basis's single-block Luau execution model:

1. **Blind-parsing false negatives:** Inside a single Luau turn, `act("read_file", ...)` and `act("shell", ...)` return payloads the model has never seen before the script finishes. When a model writes ad-hoc pattern checks against unseen output and calls `reply()` in the same turn, a missed pattern turns into a confident false negative (e.g., claiming a dependency is missing from `package.json` when it is present).
2. **Pull-only discovery friction:** Repo-specific quirks (e.g., `pnpm` symlinks in `node_modules/.pnpm`, custom scoped actions, or project conventions) only surface if the agent already knows to call `query()`. Putting project rules into `STATIC_SYSTEM_PROMPT` breaks generality and bloats every turn; permanently pinning them causes context rot.
3. **Cache busting from ephemeral 1-turn lenses:** Currently `ephemeral = true` pins are rendered inside Section 2 (`pinned_lenses`), which sits behind Anthropic's second `cache_control: ephemeral` breakpoint. Every 1-turn ephemeral observation rewrites the cached prefix (observed as `cache_w=9284` in live logs).
4. **Silent `spawn()` key drops & headless subagent `reply()` aborts:** `syscall_spawn` does not reject unknown option keys (e.g., `task` or `goal` instead of `prompt`), silently spawning blank subagents with `prompt: None`. Those subagents then see `parent: none`, assume an interactive session, and call `reply()`, immediately failing the entire `await_all()` batch.

---

## 2. Design Invariants & Crate Boundaries

1. **`basis-core` remains pure:** No I/O, no async, no VM, no DB. Only exports a pure `glob_matches(pattern: &str, path: &str) -> Result<bool, CoreError>` helper reusing its existing, refinement-proved POSIX glob matcher (`capability.rs`). **No `globset` crate added.**
2. **Zero LLM routing for projections:** Projection matching runs deterministically in Rust during Viewport assembly using only turn signals already held in memory and bounded workspace file-existence probes (`if_exists`).
3. **Strict prompt-cache stability:** Section 1 (`STATIC_SYSTEM_PROMPT`) and Section 2 (persistent `Pinned Lenses`) remain byte-identical across turns whenever persistent pins do not change. Rotating 1-turn data (ephemeral lenses, projected context slices, turn telemetry, user input) lives strictly in Section 3 (`dynamic_state`).
4. **Overflow accounting stays honest:** `viewport_token_budget` overflow checks continue to sum **both** persistent and ephemeral pinned lenses so ephemeral pins can never silently blow past the token ceiling.
5. **No infinite loops in guardrails:** The anti-blind-parse guardrail fires **at most once** per human user prompt, and subagent `reply()` recovery fires **at most once** per child run.
6. **Zero panics in kernel code:** All error paths use typed `thiserror` errors (`CoreError`, `VmError`, `RuntimeError`).

---

## 3. Component 1: `STATIC_SYSTEM_PROMPT` (`crates/basis-runtime/src/viewport.rs`)

`STATIC_SYSTEM_PROMPT` stays in `crates/basis-runtime/src/viewport.rs` (preserving crate boundaries) and adds **Law 4: Inspect Before Conclude** while keeping all verified syscall contracts accurate (`json.decode`/`json.encode`, JSON return shapes of built-in `act()` verbs, `act()` auto-read-set, `Available Store Keys`, `Sandbox:` header, and `spawn()` exact schema):

```rust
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
6. **Sandbox & Recovery:** Luau is sandboxed (no `os`/`io`). Check the Viewport header (`Sandbox: mode=rw|readonly shell_net=on|off`) or `query({ capabilities = "shell" })` before network commands—do not retry offline timeouts. If `last_turn_error` is present, partial writes were rolled back; fix the cause and continue.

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
  - `shell`: `{ cmd [, timeout_secs] }` -> `{ stdout, stderr, exit_code }`
  - Discover configured/MCP actions via `query({ capabilities = "prefix.*" })`.
- `verify(oracle, { target = cell.id }) -> { passed, summary, promoted_cell }`
- `fork(name)` | `checkout(name)` | `merge(branch [, { targets = { ... } }])` | `drop_timeline(name, reason)`
- `spawn({ name, prompt [, capabilities, budget, model] }) -> Handle` | `await_all(h1, ...) -> Cell...`
- `require("skills.<name>")` (read-only skills in `.basis/skills/`)
- `reply(text)` | `done(summary)`"#;
```

---

## 4. Component 2: Projection Rule Format (`.basis/projections/*.md`)

Projection rules are plain Markdown files with TOML frontmatter delimited by `+++` lines, stored under `<store_root>/projections/*.md` (mirroring `<store_root>/skills/*.lua`).

### File Format

```markdown
+++
id = "astro-pnpm"
paths = ["package.json", "pnpm-lock.yaml", "astro.config.*", "node_modules/astro/**"]
actions = ["npm_view"]
keywords = ["astro", "pnpm", "upgrade"]
error_contains = ["EPERM"]
if_exists = ["pnpm-lock.yaml"]
+++
- This workspace uses `pnpm` (`pnpm-lock.yaml`). Packages in `node_modules/` are symlinks into `node_modules/.pnpm/`.
- To check the installed Astro version, read `node_modules/astro/package.json` directly via `read_file` and decode with `json.decode(cell.value)`.
```

### Parsing, Validation & Safety Rules

1. **Directory loading (`load_projection_rules(dir: &Path)`):**
   - If `dir` does not exist, return `Ok(Vec::new())` (projections are strictly opt-in).
   - Canonicalize `dir`. Iterate `*.md` files only, sorted deterministically by filename.
   - **Symlink jail:** Canonicalize each candidate file and skip/reject any symlink whose canonical path escapes `canon_dir` or is not a regular file.
   - **Frontmatter parsing:** Must begin with a `+++` delimiter line (trimmed) and close with a second `+++` delimiter line. Content between delimiters is parsed with `toml::from_str::<ProjectionFrontmatter>()`; trailing trimmed text is `body`.
   - **Field validation:**
     - `id` must be non-empty.
     - At least one of `if_exists`, `paths`, `actions`, `keywords`, or `error_contains` must be non-empty (reject empty-predicate rules at load time).
     - Every glob in `paths` is validated via `basis_core::validate_glob(pat)` at load time (rejects `..`, backslashes, NUL bytes).
     - Every path in `if_exists` must be a safe relative POSIX path (no leading `/`, no `..`, no backslashes, no NUL bytes).
     - **Single-rule size cap:** Reject rules whose `body.len() > DEFAULT_MAX_PROJECTION_BYTES` (8 KiB) at load time with `RuntimeError::Config` (never silently truncate user-authored rules).
     - Empty bodies are ignored cleanly (never inject blank projection headers).
   - **Deterministic ordering:** Sort loaded rules by `(meta.id, source_filename)` so Viewport hashes are 100% deterministic across filesystems.
   - **Subagent inheritance:** Add `pub projections_dir: Option<PathBuf>` to `RuntimeConfig` (defaulting to `store_root.join("projections")`). `RuntimeSpawner` forwards the parent's resolved `projections_dir` to child `RuntimeConfig`s so spawned subagents inherit the same projection rules despite using isolated child `store_root` directories.
   - **Malformed rule resilience:** Invalid rules surface loudly as `RuntimeError::Config` on load so typos in `.basis/projections/*.md` are never silently ignored.

---

## 5. Component 3: Deterministic Projection Engine (`crates/basis-runtime/src/projection.rs`)

### Pure Glob Helper (`crates/basis-core/src/capability.rs`)

Expose two pure functions from `basis-core`:
- `pub fn validate_glob(pattern: &str) -> Result<(), CoreError>`
- `pub fn glob_matches(pattern: &str, path: &str) -> Result<bool, CoreError>`

Reuses `parse_glob` and `glob_matches_path` already proven in `basis-core/tests/refinement_proofs.rs`.

### Data Types & Matching Semantics

```rust
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Default)]
pub struct ProjectionFrontmatter {
    pub id: String,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub actions: Vec<String>,
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default)]
    pub error_contains: Vec<String>,
    #[serde(default)]
    pub if_exists: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectionRule {
    pub meta: ProjectionFrontmatter,
    pub body: String,
}

#[derive(Debug, Clone, Default)]
pub struct TurnSignals<'a> {
    pub workspace_root: &'a Path,
    pub user_prompt: Option<&'a str>,
    pub touched_paths: &'a [String],
    pub invoked_actions: &'a [String],
    pub last_error: Option<&'a str>,
}
```

### Matching Predicates (`if_exists` Precondition + OR Triggers)

1. **Workspace precondition (`if_exists` — logical AND):**
   - If `meta.if_exists` is non-empty, **every** listed relative path must exist under `sig.workspace_root` AND canonicalize inside `canon_workspace_root` (preventing symlink escapes outside the workspace). If any path is missing or escapes `workspace_root`, the rule does **not** match.
2. **Turn triggers (`paths`, `actions`, `keywords`, `error_contains` — logical OR):**
   - If all four trigger lists are empty (so only `if_exists` is present), the rule matches whenever the `if_exists` precondition passed.
   - Otherwise, at least one of the following triggers must match:
     - **`paths`:** Any path `p` in `sig.touched_paths` matches any POSIX glob in `meta.paths` via `basis_core::glob_matches(pat, p)`.
     - **`actions`:** Any action name `a` in `sig.invoked_actions` equals any entry in `meta.actions`.
     - **`keywords`:** `sig.user_prompt` is `Some(prompt)` and `prompt.to_ascii_lowercase()` contains `kw.to_ascii_lowercase()` for any non-empty `kw` in `meta.keywords`.
     - **`error_contains`:** `sig.last_error` is `Some(err)` and `err.contains(pat)` for any non-empty `pat` in `meta.error_contains`.

### Signal Collection & Lifecycle in `BasisRuntime`

Track typed `touched_paths: Vec<String>` and `invoked_actions: Vec<String>` directly on `TurnContext` / `TurnOutcome` (and preserve them on Luau turn errors too, avoiding fragile re-parsing of truncated `SyscallRecord.detail`):
- `workspace_root`: active timeline's overlay directory (falling back to `self.workspace_root`).
- `user_prompt`: UTF-8 text of the latest `Asserted` cell in `self.latest_asserted` (if any).
- `touched_paths`: union of `rel_path` stripped from `file:<rel_path>` keys of all currently pinned cells (persistent + ephemeral) AND `self.last_turn_touched_paths` (captured from `read_file` / `write_file` / `edit_file` args).
- `invoked_actions`: `self.last_turn_invoked_actions` (captured from `act()` calls).
- `last_error`: `self.last_turn_error.as_deref()`.
- **Reset rule:** Keep `last_turn_touched_paths` and `last_turn_invoked_actions` across `Continue` and error-recovery turns (so `error_contains` + `paths`/`actions` combine cleanly on recovery); clear both on `submit_user_message()`.

### Output Cap & Formatting

- Cap total projected slice size across multiple matched rules to `DEFAULT_MAX_PROJECTION_BYTES = 8_192` (~2,048 tokens). Stop adding further whole rules once appending the next rule would exceed the ceiling (zero mid-rule truncation; single rules `> 8 KiB` are already rejected at load time).
- Render inside Section 3 (`dynamic_state`) as:
  ```markdown
  ### Projected Context Slice (1-turn ephemeral)
  [projection:astro-pnpm]
  <rule body>
  ```

---

## 6. Component 4: Cache-Safe Viewport Layout (`crates/basis-runtime/src/viewport.rs`)

### Strict Stability Ordering

```text
Section 1 (Cached — Anthropic cache_control breakpoint 1):
  [1. STATIC_SYSTEM_PROMPT]

Section 2 (Cached — Anthropic cache_control breakpoint 2):
  [2. Persistent Pinned Lenses ONLY (sorted deterministically by key / CellId)]
      -- OR Overflow Manifest when (persistent + ephemeral) > viewport_token_budget --

Section 3 (Uncached Dynamic Tail):
  [3. Viewport Header: Active Timeline, Sandbox (mode, shell_net, extra_actions, oracles), Turn, Remaining Budget]
  [4. Pinned Lens Hygiene (ages & soft size warnings for persistent + ephemeral pins)]
  [5. Available Store Keys (unpinned 1-line index)]
  [6. Ephemeral Lenses (1-turn pinned observations — rotates freely without busting Section 2 cache)]
  [7. Projected Context Slice (1-turn ephemeral matched .basis/projections/*.md rules)]
  [8. Human Asserted Input (user:turn-N)]
  [9. Recent Observed / Stale Cells]
  [10. Last Turn Error (if any)]
```

### Cache Invariant Proof

When persistent pins are unchanged:
- Adding, rotating, or expiring an `ephemeral = true` pin **MUST NOT** change `rendered.pinned_lenses`!
- Matching or unmatching any `.basis/projections/*.md` rule **MUST NOT** change `rendered.pinned_lenses`!
- Only `rendered.dynamic_state` and `rendered.viewport_hash` change, preserving 100% cache hit on Blocks 1 & 2.
- When `persistent_tokens + ephemeral_tokens > viewport_token_budget`, `rendered.is_overflow == true`:
  - Section 2 renders the Overflow Manifest listing **all** pinned lenses (persistent + ephemeral) with their token weights so the agent can prune via `query({ unpin = { ... } })`.
  - Section 3 **suppresses** `### Ephemeral Lenses` so an oversized ephemeral observation can never bypass `viewport_token_budget`. (If the anti-blind-parse guardrail auto-pins a huge file that triggers overflow, the Overflow Manifest surfaces its token size so the agent knows to re-read with `{ offset, limit }`.)

---

## 7. Component 5: Soft Anti-Blind-Parse Guardrail (`crates/basis-runtime/src/runtime.rs`)

### Tracking Fresh Observations

Add `pub fresh_observations: Vec<CellId>` to `basis_vm::TurnOutcome` (populated in `syscall_act` for every non-write `act()` verb—i.e., `action != "write_file" && action != "edit_file"`, covering `read_file`, `shell`, custom scoped actions such as `npm_view`, and MCP tools).

### Trigger Condition

Inside `BasisRuntime::finalize_turn_outcome`, when an agent turn attempts to end with `Reply { messages }` or `Done { summary }`:
1. `self.blind_parse_guard_fired` is `false` (reset to `false` on every `submit_user_message()`).
2. Compute `unpinned_fresh`: every `cid` in `outcome.fresh_observations` that:
   - is **not** pinned by `CellId` (in `outcome.pinned_lenses`, `outcome.ephemeral_pins`, or existing `self.viewport`),
   - is **not** pinned by its logical key in `self.viewport`, AND
   - has a non-empty payload (for `read_file`, non-empty `content`; for `shell`/command actions, non-empty `stdout` or `stderr`; fallback: non-empty raw bytes).
3. `unpinned_fresh` is non-empty.
4. The candidate response text (case-insensitive) contains an absence phrase:
   - `"not found"`
   - `"doesn't list"` / `"does not list"`
   - `"doesn't contain"` / `"does not contain"`
   - `"does not exist"` / `"doesn't exist"`
   - `"missing from"` / `"is missing"`
   - `"no such file"`

### Action When Triggered

1. Set `self.blind_parse_guard_fired = true`.
2. Ephemerally pin **only** the cells in `unpinned_fresh` (`self.viewport.pin_id_ephemeral(cid, self.turn_number)`).
3. Set `self.last_turn_error = Some("Inspect-Before-Conclude guardrail: you emitted a negative/absence claim after reading unseen output in the same turn without pinning it. The unpinned observation(s) have been ephemerally pinned in this Viewport—inspect their actual contents before replying.")`.
4. Record the turn in `audit.jsonl` as `AuditOutcomeSummary::Continue` (with the syscalls preserved) and return `StepOutcome::Continue` instead of `Reply`/`Done`.
5. On the next turn, the model sees the full observation in `### Ephemeral Lenses` (or in the Overflow Manifest if oversized) and can either correct its mistake or confirm genuine absence freely (`blind_parse_guard_fired == true` prevents any second trigger on the same user prompt).

---

## 8. Component 6: Strict `spawn()` Validation & Headless Subagent Contract *(Implemented in `777d19c`)*

1. **Strict `spawn(opts)` key validation (`crates/basis-vm/src/syscalls.rs`):**
   - Call `validate_known_table_keys("spawn", &opts, &["name", "prompt", "capabilities", "budget", "model"])?` before reading fields.
   - Misspelled keys like `task` or `goal` fail immediately with `VmError::InvalidArgument { syscall: "spawn", detail: "unknown spawn option key 'task'" }` before reserving budget or spawning children.
2. **Headless subagent framing & `reply()` recovery (`crates/basis-runtime/src/runtime.rs`):**
   - In `run_child_loop_async`:
     - Always seed a clear subagent instruction cell (if `prompt` is `Some(p)`, prepend `"[Subagent Task — headless timeline: finish with done(summary), never reply()]\n{p}"`; if `prompt` is `None`, provide a clear headless notice so the child knows it is non-interactive).
     - Run an explicit loop up to `max_turns`:
       - `StepOutcome::Continue` -> continue.
       - `StepOutcome::Done { cell, .. }` -> copy blob to `parent_blobs` and return `Ok(*cell)`.
       - `StepOutcome::Reply { .. }` -> if `!recovered_reply && child_rt.budget().remaining_turns() > 0`, set `recovered_reply = true`, inject `child_rt.inject_turn_error("Headless subagent cannot pause on reply(); return your final answer via done(summary).")`, and continue for a recovery turn! Otherwise return the error cleanly.
3. **Readable `SyscallRecord` detail for custom actions (`crates/basis-vm/src/syscalls.rs`):**
   - In `format_act_syscall_detail`, after checking `path` and `command`/`cmd`, if `args` is a JSON object with a short string field (preferring `"package"`, `"query"`, `"target"`, `"name"`, or first string value), format as `"{action} {val}"` (truncated to 48 chars) so `basis log` and `basis tui` display `· npm_view astro`.

---

## 9. TDD Test Plan & Acceptance Criteria

All tests below will be written **first (RED)** before implementation, then verified **GREEN**:

### A. `basis-core` (`crates/basis-core/tests/core_invariants.rs`)
1. `glob_matches_supports_star_globstar_and_rejects_invalid_patterns`:
   - Verifies `"astro.config.*"` matches `"astro.config.mjs"`, `"node_modules/astro/**"` matches `"node_modules/astro/package.json"`, `"package.json"` matches exact path, and `"../etc/passwd"` returns `Err(CoreError::InvalidCapabilityPattern { .. })`.

### B. `basis-vm` (`crates/basis-vm/tests/vm_sandbox_and_syscalls.rs`)
2. `fresh_observations_and_turn_signals_tracking`:
   - `act("read_file", ...)`, `act("shell", ...)`, and custom/MCP actions populate `TurnOutcome.fresh_observations` and `invoked_actions`; `write_file`/`edit_file` populate `touched_paths`/`invoked_actions` without adding to `fresh_observations`.
   - `touched_paths` and `invoked_actions` are preserved even when the turn fails with a Luau runtime error.

### C. `basis-runtime` (`crates/basis-runtime/tests/projections_and_inspect_tdd.rs`)
3. `projection_rule_parsing_matching_determinism_and_symlink_jail`:
   - Parses `+++` TOML frontmatter + body; rejects missing delimiters, empty `id`, empty predicates, invalid globs, `..` in `if_exists`, and single rules `> 8 KiB`.
   - Verifies `if_exists` acts as an AND precondition (does NOT match when trigger predicates fail; rejects symlinks escaping `workspace_root`; matches standalone when all 4 trigger lists are empty).
   - Verifies all 4 OR triggers independently: `paths` (glob match), `actions`, `keywords` (case-insensitive), `error_contains`.
   - Verifies deterministic sorting by `(id, filename)`, symlink-escape rejection in `.basis/projections/`, whole-rule 8 KiB slice capping, and subagent `projections_dir` inheritance.
4. `ephemeral_pins_and_projections_do_not_bust_section2_prompt_cache`:
   - Turn 1 persistently pins `plan:stable`; Turn 2 adds an `ephemeral = true` pin AND triggers a `.basis/projections/astro.md` rule; Turn 3 expires the ephemeral pin and stops matching the projection.
   - Asserts `vp[1].pinned_lenses == vp[2].pinned_lenses` (byte-for-byte identical cached Section 2 across ephemeral/projection churn!), while `vp[1].dynamic_state` contains `### Ephemeral Lenses` and `### Projected Context Slice` (`[projection:astro]`) and `vp[2].dynamic_state` drops both!
   - Also verifies Overflow Manifest fires when `persistent + ephemeral > viewport_token_budget` AND suppresses `### Ephemeral Lenses` in Section 3 while overflowing.
5. `anti_blind_parse_guardrail_auto_pins_unpinned_observations_once`:
   - **Case A (False negative caught + multi-observation):** Workspace has `a.txt` and `package.json` (`"astro": "^4.15.11"`). Turn 1 reads BOTH, ephemerally pins only `a.txt`, and replies `"package.json doesn't list astro"`. Guardrail intercepts (`Continue`), ephemerally pins ONLY `file:package.json`, and sets `last_turn_error`. Turn 2 sees `file:package.json` in `### Ephemeral Lenses`, corrects itself, and returns `StepOutcome::Reply("Found astro ^4.15.11")`.
   - **Case B (True absence does not infinite-loop):** Workspace has `empty.json` (`{}`). Turn 1 reads it blindly and replies `"astro not found"` -> Guardrail fires once (`Continue`, ephemerally pins `empty.json`). Turn 2 inspects it and again replies `"astro not found"` -> Guardrail does NOT fire a second time; returns `StepOutcome::Reply("astro not found")`.
   - **Case C (Positive single-turn reply unaffected):** Turn 1 reads `package.json` and replies `"Found astro ^4.15.11"` (no absence claim) -> returns `StepOutcome::Reply` immediately with zero extra turns.

### Verification Gates
- All new TDD tests fail RED before implementation and pass GREEN after.
- `cargo test --workspace` (including deterministic simulations) passes 100%.
- `cargo clippy --workspace --all-targets -- -D warnings` reports 0 warnings.
- `mise run check-panics` reports 0 panics/unwraps in `crates/*/src/`.
- `cargo tree -p basis-vm` confirms `basis-vm` stays synchronous & `tokio`-free.
- `mise run install-dev` reinstalls `/Users/shivammishra/.local/bin/basis-dev`.
