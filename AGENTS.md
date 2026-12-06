# AGENTS.md — Basis Kernel Engineering Rules

**Basis** is a Layer 0 headless Rust kernel + sandboxed Luau VM for autonomous agents. Read `SPEC.md` before making architectural decisions.

## Kernel Invariants (Never Violate)
1. **Truth is enforced in Rust:** Only an external Oracle can promote a cell to `Verified`. Upstream mutations must cascade `Stale` and revoke `Receipt`s.
2. **Host/Guest separation is absolute:** Guest Luau scripts never touch host I/O, `os`, `io`, or network directly. All side effects pass through capability-gated `act()` or `verify()`.
3. **Strict capability attenuation:** A child timeline (`spawn`) can never exceed its parent's `CapabilitySet` or remaining `Budget`. Enforce this in Rust types/methods, not comments.
4. **Hash-pinned trust:** Oracles are verified against their approved BLAKE3 hash before execution. Any byte change invalidates the oracle.
5. **No chat-log state in the kernel:** State is a content-addressed, forkable graph of Epistemic Cells.

## Rust & Workspace Standards
* **No panics in kernel code:** Never use `.unwrap()`, `.expect()`, or `panic!()` outside of `#[cfg(test)]`. Use `thiserror` for typed errors.
* **Strict crate boundaries:** Keep each layer isolated (`basis-core` → `basis-store` → `basis-vm` → `basis-host` → `basis-runtime` → `basisd`/`basis`). `basis-core` must remain pure (no I/O, no async, no DB, no VM).
* **No speculative scaffolding:** Implement **only** the phase requested. Do not create empty crates, placeholder traits, or unused abstractions for future phases.
* **Deterministic tests:** Every phase must include unit/integration tests that prove its invariants and pass `cargo test` and `cargo clippy -- -D warnings`.
