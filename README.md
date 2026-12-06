# Basis

**A Layer 0 Cognitive Kernel for Autonomous Agents.**

**Stack:** Rust (Host Kernel) · Luau via `mlua` (Sandboxed Guest VM) · `redb` + BLAKE3

Basis replaces growing chat transcripts and honor-system tool calls with a headless, content-addressed kernel. Instead of dragging a noisy history forward, the agent wakes up each turn in a clean, verified present.

## Philosophy

Most agent frameworks are built around the wrong metaphor: a conversation. They treat an autonomous mind like a person texting in a group chat—dragging an ever-growing transcript of dead ends, stale assumptions, and self-rationalizations into every new decision.

Basis starts from a different premise, explored further in **[Augmentative Scaffolding](https://shivam.dev/blog/augmentative-scaffolding)**: scaffolding should not mimic human bottlenecks or micromanage reasoning—it should give intelligence a clean substrate to operate in the present, grounded in verifiable reality.

- **Presence over history (No context rot).** An agent should not be shackled by the noise of its own past. Basis replaces chat logs with a fresh Viewport rendered each turn (A Read-Eval-Render loop) from explicit lenses, keeping the model anchored only to what is still true right now.
- **Truth as a structural invariant.** As models grow more capable, they also grow more persuasive. Epistemic rigor cannot live in a system prompt; it belongs in the kernel, where `Observed`, `Inferred`, `Verified`, and `Stale` are enforced by code rather than honor.
- **Scale *with* intelligence, not against it.** Rigid workflows become obsolete as models get smarter. Minimal Layer 0 primitives—forkable state, sandboxed execution, capability attenuation, and external oracles—become more powerful as the intelligence using them improves.
- **Absolute separation of mind and bedrock.** The LLM owns disposable user-space; the kernel and human own everything durable. Intelligence is free to explore, branch, and discard without corrupting the ground beneath it.

## Why This Works

- No Context Rot: There is no growing chat log. Each turn renders a fresh Viewport containing only explicitly pinned cells, keeping reasoning sharp even across hours-long sessions.
- No Silent Drift or Reward Hacking: File mutations cascade STALE automatically, and hash-pinned oracles prevent an agent from weakening its own tests to fake success.
- Zero-Residue Experimentation: Copy-on-write forks let agents explore risky hypotheses and drop failures completely—leaving behind no dirty diffs or polluted context.
- Native-Speed Batching: Emitting a single Luau script per turn eliminates sequential tool-call round-trips, while async verify() calls yield to Rust with zero LLM tokens burned.
- Scales with Intelligence: Smarter models are better at rationalizing past mistakes; a stateless Viewport and cold Rust invariants keep safety and accuracy scaling with model capability.

## Core Concepts

* **Cells & Provenance:** All state is stored as immutable, BLAKE3-hashed **Cells** rather than chat messages. Every cell carries kernel-enforced provenance: `ASSERTED` (human input), `OBSERVED` (tool/file read), `INFERRED` (agent thought), `VERIFIED` (proven by an external oracle), or `STALE` (invalidated).
* **The Truth Engine:** When the agent reads cells (`get`) and writes a new one (`put`), the Rust kernel automatically links their dependencies. If an underlying file or process changes, the kernel cascades `STALE` to every downstream cell and revokes its verification `Receipt`.
* **The Viewport (No Chat History):** Context is rendered fresh every turn from explicitly pinned cells (`query({ pin = ... })`), ordered statically to maximize LLM prompt caching. No silent truncation, no structural context rot.
* **Timelines & CoW Forks:** `fork()` clones both the cell graph and the filesystem (via APFS clones / OverlayFS) in milliseconds. Failed experiments are dropped with zero residue; successful ones must pass verification before `merge()`.
* **Host / Guest Separation:** The LLM operates in user-space by emitting disposable Luau scripts inside a stripped, bounded sandbox. The Rust host owns storage, OS sandboxing (`seatbelt` / `bubblewrap`), secrets, MCP drivers, capabilities, and budgets.
* **Hash-Pinned Oracles:** External verifiers (`verify()`) run asynchronously in Rust (burning zero LLM tokens while waiting) and are pinned by their BLAKE3 hash. Modifying a single byte of an approved oracle immediately revokes trust.
* **Fractal Subagents:** `spawn()` forks a child timeline running the exact same loop under strictly attenuated capabilities and budgets, returning only a distilled result cell via `await_all()`.


## Example

```lua
fork("fix-rate-limiter")

local src = act("read_file", { path = "src/limiter.rs" })
local _   = get(src.id)

act("edit_file", { path = "src/limiter.rs", old = "burst: 0", new = "burst: 10" })

local fix = put("patch:limiter", "Initialized token bucket burst capacity to 10.")
local res = verify("cargo_test", { promotes = fix.id }) -- yields to Rust; 0 tokens burned

if res.passed then
    merge("fix-rate-limiter")
    done("Fixed rate limiter burst initialization and verified with cargo test.")
else
    checkout("main") -- drops failed fork and CoW overlay cleanly
end
```
