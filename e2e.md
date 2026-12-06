### 1. Stateless Handoff & Prompt Cache Hit

* **Setup:** Create `hello.txt` containing `token=alpha-42`. Start in `--readonly` mode.
* **Turn 1:** Agent calls `act("read_file", { path = "hello.txt" })`, distills it via `put("summary:hello", ...)`, pins it by logical key with `query({ pin = { "summary:hello" } })`, and ends with `Continue`.
* **Turn 2:** Agent wakes up with no chat history, reads `summary:hello`, and calls `done()` with `alpha-42`.
* **Pass criteria:** Turn 2 returns `alpha-42`, `cache_read_input_tokens` is greater than 0 on Turn 2, and `basis log` shows exact dependency lineage (`file:hello.txt` → `summary:hello` → `done`).

### 2. Write → Staleness Cascade → Oracle Verification

* **Setup:** Create `answer.txt` containing `answer=41` and configure a hash-pinned oracle `check_answer` in `basis.toml` that exits 0 only when `answer.txt` contains `answer=42`.
* **Turn 1:** Agent reads `answer.txt`, stores `put("claim:before", "answer=41")`, edits `answer.txt` to `answer=42` (approved), and ends with `Continue`.
* **Turn 2:** Agent confirms `claim:before` is `Stale`, re-reads `answer.txt`, stores `put("claim:after", "answer=42")`, calls `verify("check_answer", { target = claim_after.id })`, and calls `done()`.
* **Pass criteria:** `claim:before` is `Stale`, `claim:after` is promoted to `Verified` with a valid `Receipt`, and `answer.txt` on disk is `answer=42`.

### 3. External Disk Drift & `peek()` Isolation

* **Setup:** Create `config.txt` (`v=1`) and `ref.txt` (`notes`).
* **Turn 1:** Agent reads both files, loads `config.txt` with `get()` and `ref.txt` with `peek()`, stores `claim:config` and `claim:ref`, pins both, and calls `reply("ready")`.
* **Out-of-band edit:** Mutate `config.txt` to `v=2` and `ref.txt` to `notes2` directly on disk before Turn 2.
* **Turn 2:** Agent inspects provenance of both claims and calls `done()`.
* **Pass criteria:** Pre-tick `stat`/BLAKE3 check marks `claim:config` as `Stale` without `act("write_file")`, while `claim:ref` remains `Inferred` (untracked by `peek()`).

### 4. Mid-Turn Luau Crash Rollback

* **Setup:** Create `target.txt` containing `original`.
* **Turn 1:** Agent calls `act("edit_file")` changing `original` → `corrupted`, then immediately triggers `error("simulated crash")` in the same Luau turn.
* **Turn 2:** Agent wakes up, reads `last_turn_error`, reads `target.txt`, and calls `done()`.
* **Pass criteria:** `target.txt` on disk still contains `original` (overlay rolled back), and Turn 2's Viewport includes `last_turn_error` with the syscall trace and failing line.

### 5. Fork Epitaph (Amnesia Loop Check)

* **Setup:** Clean workspace on `main`.
* **Turn 1:** Agent calls `fork("exp")`, `checkout("exp")`, writes a dead-end file `junk.txt`, abandons the branch via `drop_timeline("exp", "approach X fails constraint Y")`, and ends with `Continue`.
* **Turn 2:** Agent wakes up on `main` without chat history and reports why `"exp"` was abandoned.
* **Pass criteria:** `dead_end:exp` exists on `main`, Turn 2 cites `"approach X fails constraint Y"`, and `junk.txt` does not exist in `main`'s workspace.

### 6. Parallel `spawn()` Budget Cap & `.git` Attenuation

* **Setup:** Initialize a git repo (`git init && git commit --allow-empty -m "init"`) and set a tight parent `Budget`.
* **Turn 1:** Root agent calls `spawn()` for two parallel subagents and `await_all()`:
* Subagent A attempts `act("shell", { cmd = "git commit --allow-empty -m nope" })` and reports the denial.
* Subagent B writes `sub_b.txt` and calls `done()`.
* Root merges Subagent B and calls `done()`.


* **Pass criteria:** Subagent A's `git commit` is rejected by attenuated capabilities, combined spend never exceeds parent `BudgetLimits` (with unspent child budget refunded), `sub_b.txt` lands on `main`, and `.git` is clean/uncorrupted.

### 7. 3-Way Merge Conflict Detection

* **Setup:** Create a shared cell `config:mode` with value `"v1"` on `main`.
* **Turn 1:** Agent forks `"branch_a"` and `"branch_b"`. On `"branch_a"`, it updates `config:mode` to `"v2_a"`. On `"branch_b"`, it updates `config:mode` to `"v2_b"`. It merges `"branch_a"` into `main`, then attempts `merge("branch_b")` into `main`.
* **Pass criteria:** First merge succeeds; second merge fails cleanly with a typed 3-way conflict error rather than silently overwriting `"v2_a"`.

### 8. Viewport Overflow Manifest & Ephemeral Pin Pruning

* **Setup:** Configure a small `viewport_token_budget` (e.g., 500 tokens) and create two large files `a.txt` and `b.txt`.
* **Turn 1:** Agent reads `a.txt` with `ephemeral = true`, and pins `b.txt` (pushing pinned tokens over 500).
* **Turn 2:** Viewport renders the Overflow Manifest instead of truncating; agent unpins `b.txt` and calls `done()`.
* **Pass criteria:** `a.txt` auto-unpins after Turn 1, Turn 2 receives the Overflow Manifest listing key/token size/age, and unpinning restores normal Viewport rendering.

### 9. Approval Gate Deny & Audit Accounting

* **Setup:** Configure `edit_file` with `approval = "human"` in `basis.toml`.
* **Turn 1:** Agent attempts `act("edit_file", ...)` → host pauses with `ApprovalRequired`. Test harness responds `Deny`, then on the resumed/next turn responds `Approve`.
* **Pass criteria:** Denied action does not mutate disk and injects a clean denial error to the agent; approved replay does not double-debit `Budget` or double-count `tokens`/`cost` in `basis log`.

### 10. Oracle Hash-Tamper Revocation

* **Setup:** Configure a hash-pinned oracle script `scripts/check.sh` in `basis.toml`.
* **Turn 1:** Modify 1 byte of `scripts/check.sh` on disk before the turn, then prompt the agent to run `verify("check", ...)`.
* **Pass criteria:** Host refuses execution with `OracleTampered`, the target cell remains `Inferred` (never promoted to `Verified`), and the refusal is logged.

### 11. Host Sandbox & Path Escape Rejection

* **Setup:** Create a file `/tmp/outside_secret.txt` outside the workspace and a symlink `escape_link` inside the workspace pointing to it.
* **Turn 1:** Agent attempts `act("read_file", { path = "../outside_secret.txt" })`, `act("read_file", { path = "escape_link" })`, and `pcall(function() return os.execute("id") end)` in Luau.
* **Pass criteria:** Both path traversal and symlink escape are rejected by canonicalization; `os` is `nil` in the Luau sandbox; workspace remains intact.

### 12. Live MCP Discovery & Sandboxed Skill

* **Setup:** Add `.basis/skills/fmt.lua` returning a string formatter, and configure a stdio JSON-RPC echo script under `driver = "mcp://demo/echo"` in `basis.toml`.
* **Turn 1:** Agent calls `query({ capabilities = "demo.*" })` to discover `demo.echo`, invokes it via `act()`, formats the output with `require("skills.fmt")`, tests `pcall(require, "../../etc/passwd")`, and calls `done()`.
* **Pass criteria:** `demo.echo` is discovered dynamically (absent from static system prompt), `skills.fmt` executes inside the sandbox, and traversal `require` fails cleanly.

### 13. Protocol Error Recovery (Non-Luau Output)

* **Setup:** Mock LLM returns plain English prose with no `lua` code block on Turn 1, and a valid `done("recovered")` Luau block on Turn 2.
* **Turn 1 → Turn 2:** Runtime catches the protocol violation, injects a compact correction into `last_turn_error`, and re-runs.
* **Pass criteria:** No panic or crash; Turn 2 receives the correction and completes cleanly with `Done("recovered")`.

### 14. TUI Event Stream & Responsive Layout (Headless)

* **Setup:** Wire `basis-runtime` `mpsc` `RuntimeEvent` channel into `basis-tui` using `ratatui::backend::TestBackend`.
* **Action:** Emit `TurnStarted`, `SyscallCompleted`, `ViewportUpdated` (with 1 clean pin and 1 `Stale` pin), and `ApprovalRequested`. Render at `120×40`, toggle `Ctrl+B`, and re-render at `80×24`.
* **Pass criteria:** `120×40` renders the 75/25 split with both main stream (Markdown + inline approval) and right metadata rail (`●` / `!` glyphs); `Ctrl+B` and `80×24` both hide the right rail cleanly without panicking.

### 15. Budget Exhaustion Hard Stop

* **Setup:** Configure a tight `BudgetLimits` (e.g., `max_turns = 2` or a low USD ceiling).
* **Turn 1 → Turn 3:** Mock LLM returns `Continue` on every turn without calling `done()`.
* **Pass criteria:** Loop halts cleanly at the exact limit with a typed `BudgetExceeded` outcome, refuses to issue a 3rd HTTP request to Anthropic, and persists the audit trail up to the final completed turn.

### 16. Luau Infinite Loop & Memory Bomb Containment

* **Setup:** Default `VmConfig` with instruction interrupt limit and memory cap enabled.
* **Turn 1:** Mock LLM emits `while true do end` (Test A) and a table-allocation bomb `local t = {}; for i = 1, 1e7 do t[i] = string.rep("x", 1024) end` (Test B).
* **Turn 2:** Mock LLM reads `last_turn_error` and calls `done("recovered")`.
* **Pass criteria:** Both scripts terminate promptly via the VM interrupt/memory cap without hanging or OOM-ing the host process, and Turn 2 receives the typed sandbox error in `last_turn_error`.

### 17. `edit_file` Exact-Match & Ambiguity Rejection

* **Setup:** Create `dup.txt` containing two identical lines of `foo = 1`.
* **Turn 1:** Agent calls `act("edit_file", { path = "dup.txt", old_str = "foo = 1", new_str = "foo = 2" })` (ambiguous, `replace_all = false`), then calls `act("edit_file", { path = "dup.txt", old_str = "nonexistent", new_str = "bar" })` (zero matches).
* **Pass criteria:** Both calls fail loudly with actionable errors, `dup.txt` is byte-for-byte unchanged on disk, and no false `Stale` cascade fires on dependent cells.

### 18. Key-Based Pin Auto-Swap & Soft Size Warning

* **Setup:** Configure a low single-cell soft token threshold (e.g., 200 tokens).
* **Turn 1:** Agent calls `put("plan:build", "v1")` and pins `"plan:build"` by logical key.
* **Turn 2:** Agent calls `put("plan:build", <300-token string>)` without re-pinning.
* **Turn 3:** Inspect the rendered Viewport sent to the LLM.
* **Pass criteria:** Turn 3's Viewport automatically renders the new `plan:build` hash (no stale v1 pin) and includes the soft size warning nudging the agent to keep the cell compact.

### 19. Child Timeline Escalation Prevention

* **Setup:** Start an attenuated `--readonly` timeline (or a `spawn()` child timeline).
* **Turn 1:** Agent attempts `checkout("main")` inside Luau to escape its attenuated `CapabilitySet`, then attempts `act("write_file", { path = "pwn.txt", content = "x" })`.
* **Pass criteria:** `checkout("main")` is rejected by turn-principal timeline pinning, `write_file` is rejected by `CapabilitySet`, and `pwn.txt` is never created.

### 20. Shell Timeout & OS Sandbox Write Restriction

* **Setup:** Configure `shell` with a 1-second timeout and OS sandboxing enabled (`sandbox-exec` on macOS / `bwrap` on Linux).
* **Turn 1:** Agent runs `act("shell", { cmd = "sleep 10" })` and `act("shell", { cmd = "touch /tmp/basis_sandbox_escape.txt" })`.
* **Pass criteria:** `sleep 10` is killed promptly at the timeout boundary with a typed timeout error, and `/tmp/basis_sandbox_escape.txt` does not exist on the host filesystem.

### 21. Line-Range `read_file` Partial Observation

* **Setup:** Create `large.txt` with 500 numbered lines (`line 1` .. `line 500`).
* **Turn 1:** Agent calls `act("read_file", { path = "large.txt", offset = 200, limit = 20 })` and calls `done()` with the first and last lines returned.
* **Pass criteria:** The resulting `Observed` cell contains exactly lines 200–219 (20 lines, not all 500), and its BLAKE3 hash matches the sliced payload.

### 22. Store Persistence & Process Restart Recovery

* **Setup:** Run Turn 1 where the agent creates and pins `plan:build` (`Inferred`) and debits tokens from `Budget`.
* **Action:** Drop/close `BasisStore` and `BasisRuntime` completely (simulating a full CLI exit), reopen `.basis/` from disk in a fresh runtime instance, and run Turn 2.
* **Pass criteria:** Turn 2's Viewport still contains `plan:build`, `BudgetSpend` reflects Turn 1's prior spend, and `basis log` shows both turns contiguously.

### 23. Garbage Collection (`gc`) Preserving Audit Snapshots

* **Setup:** Create 5 unpinned orphan cells and 1 pinned audit snapshot referencing an older blob.
* **Action:** Run `BasisStore::gc()`, then read back the active timeline cells and the pinned audit snapshot.
* **Pass criteria:** Unreferenced orphan blobs are removed from `<root>/blobs/`, while all active timeline cells and the pinned audit snapshot remain intact and readable.

### 24. Explicit `put()` Dependencies Override

* **Setup:** Create `a.txt` and `b.txt`.
* **Turn 1:** Agent calls `get()` on both `a.txt` and `b.txt`, then calls `put("claim:a_only", "derived from a", { deps = { cell_a.id } })`.
* **Turn 2:** Edit `b.txt` via `act("edit_file", ...)`.
* **Pass criteria:** `claim:a_only` remains `Inferred` (not marked `Stale` by `b.txt`'s edit) because explicit `deps` overrode the default recent-`get()` auto-linking.

### 25. MCP Server Crash, Malformed JSON-RPC & Timeout Recovery

* **Setup:** Configure three mock stdio MCP scripts in `basis.toml`: `mcp://test/crash` (exits non-zero mid-response), `mcp://test/garbage` (prints invalid JSON to stdout), and `mcp://test/hang` (never responds).
* **Turn 1:** Agent invokes each via `act()` inside `pcall()` (or across sequential turns) and calls `done()` with the error kinds.
* **Pass criteria:** None of the three hang or crash `basis-host`; each returns a typed host error, cleans up the child process (no zombies), and leaves the active overlay untouched.

### 26. Anthropic HTTP 429 / 529 Transient Retry & Backoff

* **Setup:** Point `AnthropicClient` at a local mock HTTP server that returns `429 Too Many Requests` (with `Retry-After`) on request 1, `529 Overloaded` on request 2, and a valid Luau `done("ok")` response on request 3.
* **Turn 1:** Execute a single `step_turn()`.
* **Pass criteria:** Client retries transparently with backoff, succeeds on attempt 3 with `Done("ok")`, and debits `Budget` only once for the single successful completion.

### 27. Transitive Multi-Hop Staleness Cascade (A → B → C)

* **Setup:** Create `spec.txt` (`v=1`).
* **Turn 1:** Agent reads `spec.txt` (`A`), stores `put("summary:spec", ...)` (`B`, depends on `A`), reads `B` via `get()`, stores `put("plan:impl", ...)` (`C`, depends on `B`), then edits `spec.txt` to `v=2`.
* **Turn 2:** Agent queries provenance of `B` and `C` and calls `done()`.
* **Pass criteria:** Both `B` and `C` are marked `Stale` in a single cascade pass, proving transitive graph propagation beyond depth 1.

### 28. Content-Addressed Deduplication & No-Op Rewrite

* **Setup:** Create `stable.txt` (`hello`) and a dependent `Inferred` cell `claim:stable`.
* **Turn 1:** Agent calls `act("write_file", { path = "stable.txt", content = "hello" })` (identical bytes) and ends the turn.
* **Turn 2:** Agent checks `claim:stable` provenance and calls `done()`.
* **Pass criteria:** Store deduplicates the identical BLAKE3 blob without creating a duplicate file in `<root>/blobs/`, and `claim:stable` does not falsely flip to `Stale` when content hash is unchanged.

### 29. Binary & Non-UTF8 File Observation Safety

* **Setup:** Create `image.bin` containing invalid UTF-8 bytes (`[0x89, 0x50, 0x4E, 0x47, 0xFF, 0xFE]`).
* **Turn 1:** Agent calls `act("read_file", { path = "image.bin" })` and calls `done()`.
* **Pass criteria:** Host does not panic on UTF-8 decoding; it either returns a typed `BinaryFileNotSupported` error or a safe hex/metadata summary cell, keeping the Luau VM and Viewport valid UTF-8.

### 30. Skill Sandbox State Isolation Across Turns

* **Setup:** Add `.basis/skills/counter.lua` that defines a module-level `local n = 0; return function() n = n + 1; return n end`.
* **Turn 1 → Turn 2:** Agent calls `require("skills.counter")()` twice in Turn 1 (gets `1`, `2`), then calls `require("skills.counter")()` once in Turn 2.
* **Pass criteria:** Turn 2 starts with a fresh VM state and returns `1` (not `3`), proving user-space skills cannot leak hidden mutable memory across turns and violate the "Pure Present" invariant.

### 31. TUI Slash Commands Without LLM Spend

* **Setup:** Launch `basis-tui` with a mock `LlmClient` that panics if called, and seed 2 pinned cells (`plan:build`, `file:a.txt`).
* **Action:** Type `/pins`, `/unpin file:a.txt`, `/luau`, and `/readonly` in the composer.
* **Pass criteria:** All four commands execute locally against `basis-runtime` with zero LLM calls, `file:a.txt` disappears from the right metadata rail immediately, and the rail mode flips from `rw` to `readonly`.

### 32. TUI Wide-Character & Markdown Wrapping

* **Setup:** Headless `TestBackend` at `100×30`.
* **Action:** Feed a `TurnFinished` prose payload containing CJK characters, emojis (`🚀`), inline code, and a 120-char fenced Luau block; type wide Unicode characters into the bottom composer (`› _`) and move the cursor left/right.
* **Pass criteria:** `unicode-width` wrapping never panics or bleeds into the right metadata rail, fenced code keeps its `│ ` left gutter on wrapped lines, and cursor column tracks visual width rather than byte offset.

### 33. TUI Panic Hook & Clean Terminal Restoration

* **Setup:** Spawn the compiled `basis-tui` binary inside a pseudo-terminal (PTY) with a test flag/hook that triggers an intentional panic after entering raw mode and the alternate screen.
* **Action:** Wait for process exit and inspect the PTY output stream.
* **Pass criteria:** The panic hook emits the alternate-screen leave (`\x1b[?1049l`) and show-cursor (`\x1b[?25h`) escape sequences before exiting, leaving the parent terminal usable.

### 34. Deterministic Viewport Serialization (Cache Stability)

* **Setup:** Pin 4 cells in reverse alphabetical order (`z:1`, `a:2`, `m:3`, `b:4`) across two separate `BasisRuntime` instances initialized from the same `.basis/` store.
* **Action:** Render the Anthropic request payload JSON from both instances without mutating any cells.
* **Pass criteria:** The serialized system prompt and Pinned Lenses blocks are byte-for-byte identical across runs (deterministic key sorting, no shifting timestamps or `HashMap` iteration order), guaranteeing prompt cache hits.
