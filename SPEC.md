# Basis v1.0 Specification

**Status:** Draft  
**Scope:** Layer 0 Cognitive Kernel for Autonomous Agents  
**Stack:** Rust (Host Kernel) · Luau via `mlua` (Guest VM)

---

## 1. Overview

**Basis** is a headless, Layer 0 runtime for LLM-driven agents. It provides a minimal, composable set of primitives for state, truth provenance, branching timelines, and sandboxed execution—without prescribing workflows, chat histories, or user interfaces. The official interactive CLI, third-party TUIs, IDEs, and CI runners all sit on top of Basis as thin clients.

### Core Invariants

1. **Truth is enforced by the kernel.** An agent cannot forge verification, tamper with approved oracles, or hide staleness.
2. **State is a forkable graph, not a chat log.** Context is rendered fresh each turn from explicit lenses.
3. **Host/Guest separation is absolute.** The agent owns user-space (disposable Luau scripts and modules); the human and Rust kernel own kernel-space (storage, sandboxing, oracles, capabilities, and budgets).
4. **Everything is fractal.** Subagents are forked timelines running the exact same loop under attenuated capabilities.

---

## 2. Data Model

All state is immutable, content-addressed (BLAKE3), and persisted to disk.

```rust
enum Provenance {
    Inferred, // Created by the agent via `put`
    Observed, // Returned from an external read or process via `act`
    Asserted, // Direct instruction or input from a human user
    Verified, // Promoted by an external Oracle with a valid Receipt
    Stale,    // Source or upstream dependency was mutated/invalidated
}

struct Receipt {
    oracle: String,
    oracle_hash: Hash, // BLAKE3 hash of the approved oracle definition/script
    input_hash: Hash,
    timestamp: u64,
    output_summary: String,
}

struct Cell {
    id: CellId,
    hash: Hash,
    key: Option<String>,
    payload_ref: BlobHash,     // Pointer into content-addressed blob store
    provenance: Provenance,
    depends_on: Vec<CellId>,
    receipt: Option<Receipt>,
}

struct Timeline {
    name: String,
    parent: Option<String>,
    snapshot: PersistentMap<CellId, Hash>, // Copy-on-write cell graph
    workspace_overlay: PathBuf,            // OS-level CoW filesystem layer
    capabilities: CapabilitySet,
    budget: Budget,
}

```

---

## 3. Truth Engine

The Truth Engine runs inside the Rust kernel on every state transition:

* **Auto-Dependency Tracking:** During a Luau turn, the kernel records every `get(id)` call in a turn-scoped read set. Any subsequent `put()` automatically attaches that read set to `depends_on`.
* **Staleness Cascade:** If a file watcher, background process crash, or `act()` call mutates a resource backing an `Observed` cell—or if an oracle invalidates a cell—the kernel traverses the dependency graph and marks all downstream cells `Stale`, revoking any attached `Receipt`.
* **Promotion Gates:** Only `verify()` can promote a cell from `Inferred` or `Observed` to `Verified`. `merge()` rejects any branch whose required target cells are not `Verified` (or have become `Stale`).

---

## 4. Guest VM & Syscall API (Luau)

The agent operates inside a sandboxed Luau VM with `os`, `io`, and network libraries stripped, bounded by strict memory and instruction limits.

| Syscall | Signature | Behavior |
| --- | --- | --- |
| **`get`** | `get(id) → Cell` | Reads a cell and adds `id` to the active dependency read set. |
| **`put`** | `put(key, val) → Cell` | Writes a new `Inferred` cell linked to the current read set. |
| **`query`** | `query(filter) → Cell[]` | Graph traversal (ancestors, descendants, `Stale` frontier, capabilities, regex/FTS). Updates Viewport lenses when `pin` is specified. |
| **`fork`** | `fork(name)` | Clones the current `Timeline` snapshot and creates a CoW filesystem overlay. |
| **`checkout`** | `checkout(name)` | Switches active timeline. Dropping an unmerged fork reclaims its overlay. |
| **`verify`** | `verify(oracle, opts) → Result` | Yields coroutine to Rust async runtime (zero LLM tokens burned while waiting); runs external oracle; promotes target cell on pass. |
| **`merge`** | `merge(branch)` | Applies verified cell graph and filesystem diff to parent timeline. Blocked if promotion gates fail. |
| **`act`** | `act(action, args) → Cell` | Executes a capability-gated side effect (file I/O, shell, background process, scoped driver, MCP tool); returns an `Observed` cell. |
| **`spawn`** | `spawn(opts) → Handle` | Forks a timeline, attenuates capabilities/budget, and starts an async child Read–Eval–Render loop. |
| **`await_all`** | `await_all(h1, ...) → Cell...` | Yields parent coroutine until child timelines complete; returns their final cells with honest provenance. |
| **`reply`** | `reply(text)` | Streams prose directly to the attached client (e.g., `basis chat`) without terminating the session, allowing conversational turns alongside graph curation. |
| **`done`** | `done(summary)` | Terminates the current timeline loop and returns the final result cell. |

---

## 5. Execution Loop & Viewport

Basis replaces growing chat transcripts with a stateless **Read–Eval–Render** loop:

1. **Render:** Kernel builds a fresh **Viewport** from active lenses, telemetry, and the last eval output.
2. **Think:** Viewport + static system prompt are sent to the LLM provider; model returns a single Luau script.
3. **Eval:** Rust executes the script in the Luau sandbox (yielding on async `verify`, `act`, or `await_all`).
4. **Update Truth:** Truth Engine updates dependencies, cascades `Stale` tags, and writes the turn to the audit log.

### Viewport Layout (Prompt-Cache Optimized)

To maximize LLM prefix caching, the Viewport is strictly ordered from most static to most volatile:

1. **Static System Prompt:** Laws of the kernel and the syscall API.
2. **Pinned Lenses:** Cells selected by `query({ pin = ... })`, sorted stably by `CellId` and tagged with `[ID | PROVENANCE | SOURCE]`.
3. **Overflow Manifest:** If pinned cells exceed the Viewport token ceiling, the kernel does *not* silently summarize or drop them; it renders a compact manifest (`ID`, `provenance`, `bytes`, `first_line`) so the agent can prune its own lenses.
4. **Volatile Footer:** Active timeline, token/dollar budget, turn count, and last eval output.

---

## 6. Storage, Isolation & Processes

### Tiered Local Storage (`.basis/` or `~/.basis/`)

State is disk-backed; RAM serves only as a hot working cache.

* **Metadata & Graph DB (`redb`):** Transactional store for Cell headers (`id`, `hash`, `provenance`, `depends_on`, `receipt`), Timeline pointers, and full-text search indexes for `query()`. Sessions survive crashes and reboots and can fork from any historical snapshot.
* **Content-Addressed Blob Store (BLAKE3):** Large payloads (file slices, test logs, diffs) are stored once as immutable blobs on disk and referenced by hash across any number of timelines.
* **In-Memory Working Set:** Only the active timeline's graph structure and currently pinned Viewport cells stay hot in RAM, keeping `fork()` and `query()` sub-millisecond.
* **Garbage Collection:** Dropping unmerged forks via `checkout()` leaves unreferenced blobs and orphaned cells to be swept by a periodic GC pass (respecting pinned audit snapshots).

### OS-Level Isolation & Daemon-Owned Processes

* **CoW Workspaces:** `fork()` uses APFS clones (macOS) or OverlayFS/reflinks (Linux) for millisecond filesystem branching.
* **Sandboxing:** `act()` executes inside `seatbelt` (macOS) or `bubblewrap`/seccomp (Linux) with network denied by default and writes restricted to the active fork's overlay.
* **Background Processes:** Long-running processes (e.g., dev servers) launched via `act("spawn_process", ...)` are owned by `basisd` and represented as live `Observed` resource cells (PID, status, ring-buffered log tail). They persist across turns; if a process exits or crashes, `basisd` flips its cell to `Stale` and attaches the crash tail.

---

## 7. Extensibility: Oracles, Drivers, MCPs & Skills

The kernel ships only minimal built-in primitives (`read_file`, `write_file`, `edit_file`, `shell`, `spawn_process`). Domain-specific integrations live in configuration and user-space libraries.

### Oracles & Scoped Action Drivers (`basis.toml`)

Oracles and scoped actions are declared in project or global config—allowing granular approval policies without granting raw `shell` access.

```toml
[actions.git_commit]
command = ["git", "commit", "-m", "{message}"]
approval = "auto"

[actions.git_push]
command = ["git", "push", "{remote}", "{branch}"]
approval = "human"

[oracles.github_ci]
command = ["gh", "run", "watch", "--exit-status", "--commit", "{sha}"]
timeout_secs = 600

```

* Oracles return structured `{ passed: bool, summary: String, artifacts: Vec<Payload> }`. On pass, the kernel signs a `Receipt` and promotes the target cell to `Verified`.
* **Agent-Authored Oracles (Hash-Pinned Trust):** An agent may draft a new oracle script and config entry inside a fork, but it remains inert until explicitly promoted via a human approval gate. Upon approval, `basisd` pins the **BLAKE3 hash** of the oracle definition and script. Any subsequent byte-level modification invalidates the hash and immediately revokes the oracle until re-approved by a human.

### MCPs as Host Drivers

MCP servers (GitHub, Linear, Postgres, Slack) connect to the **Rust host**, not the LLM prompt. Their tools are registered as namespaced `act()` / `verify()` capabilities discoverable on demand via `query({ capabilities = "github.*" })`, inheriting full capability attenuation, budgets, and audit logging without bloating the Viewport.

### Skills as User-Space Luau Modules

Reusable workflows live as standard Luau modules (`require("skills.release")`) inside the guest sandbox. Agents may freely author and compose Luau skills; because they execute inside the sandbox, deterministic steps run at native speed with zero LLM tokens and cannot escalate privileges beyond the timeline's `CapabilitySet`.

---

## 8. Capabilities & Fractal Subagents

Every timeline carries a `CapabilitySet` and `Budget`:

* **Capabilities:** Allowed filesystem globs, permitted `act` verbs and drivers, allowed oracle names, allowed network hosts, max fork depth.
* **Budget:** Hard caps on tokens, USD spend, wall-clock time, and turns.
* **Attenuation:** `spawn()` enforces strict subsetting—a child timeline can never exceed its parent's capabilities or remaining budget. Children may specify a different LLM model tier (e.g., fast/cheap model for read-only exploration).

---

## 9. Daemon, Interactive CLI & Audit

### Headless Daemon (`basisd`)

Manages sessions, storage, file watchers, background processes, sandboxes, MCP connections, and LLM providers. Exposes a JSON-RPC 2.0 IPC API over a Unix domain socket so any client (CLI, TUI, IDE, CI runner) can attach to live sessions, stream cell/timeline events, or fulfill human oracle prompts.

### Interactive CLI Client (`basis`)

The official CLI ships in v1 as a thin IPC client over `basisd`—providing an ergonomic chat-like workflow without introducing chat-transcript state into the kernel.

* **Commands:** `basis` / `basis chat` (interactive session), `basis run` (headless one-shot), `basis attach`, `basis inspect`, `basis replay`.
* **Message-to-Cell Mapping:** User prompts are submitted over IPC, written to the active timeline as `Asserted` cells, and pinned to the Viewport.
* **Inline Human Oracle:** When the agent calls `verify("human", ...)`, triggers a gated `act()` permission, or proposes a new oracle, the CLI pauses inline to request approval, rejection, or feedback.
* **Telemetry & Slash Commands:** Displays live status lines (active timeline, `VERIFIED`/`STALE` promotions, budget spend) and supports inspection commands (`/timelines`, `/cells`, `/stale`, `/diff`, `/gc`).

### Deterministic Audit Log

Every turn appends the exact rendered Viewport, Luau script, syscall trace, and oracle receipts to an immutable log, enabling full offline inspection and deterministic replay against recorded cell snapshots.

---

## 10. Reference Scenarios

### A. Commit, Push & Watch CI (Capability Gate + Zero-Token Async Yield)

The agent commits locally (auto-approved), triggers an inline human prompt for `git_push`, then yields to Rust while `basisd` watches CI with zero LLM tokens spent. If CI fails, the loop wakes with the failure log as an `Observed` cell.

```lua
local commit = act("git_commit", { message = "fix: rate limiter init" })
act("git_push", { remote = "origin", branch = "main" }) -- pauses for inline human approval

local ci = verify("github_ci", { sha = commit.sha })     -- yields to Rust; 0 tokens burned
if ci.passed then
    done("Pushed " .. commit.sha .. " — CI green.")
end

```

### B. Starting a Dev Server (Daemon-Owned Resource Cell + Health Oracle)

The agent starts a background process managed by `basisd`, verifies readiness via an HTTP oracle instead of guessing from stdout, and leaves the server running across turns. If it crashes later, `srv` automatically flips to `STALE`.

```lua
local srv = act("spawn_process", { cmd = "npm run dev", port = 3000 })
local ok  = verify("http_health", { url = "http://localhost:3000/health", promotes = srv.id })

if ok.passed then
    query({ pin = { srv.id } })
    reply("Dev server is up on http://localhost:3000 (verified via /health).")
end

```

### C. Brainstorming a Feature (Live Graph Curation via `reply()`)

Instead of accumulating a 25,000-token chat transcript of dead ends, the agent streams normal conversational prose via `reply()` while quietly distilling agreed constraints into pinned cells and letting raw chatter drop out of the Viewport.

```lua
-- Distill user's Asserted message into clean, durable decision cells
local d1 = put("decision:transport", "Use Server-Sent Events (SSE) over plain HTTP.")
local d2 = put("req:muting", "Users can mute notifications per project.")

-- Pin only the settled decisions; raw back-and-forth chatter unpins next turn
query({ pin = { d1.id, d2.id } })

reply("Locked in SSE and per-project muting. Should muting be a boolean column on `project_members`, or a separate preferences table?")

```
