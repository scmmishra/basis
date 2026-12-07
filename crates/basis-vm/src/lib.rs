//! Sandboxed Luau guest VM and kernel syscall bindings for the Basis cognitive kernel.
//!
//! `basis-vm` embeds Luau via `mlua` with strict host/guest separation:
//! - Strips `os`, `io`, `package`, `debug`, and dynamic code-loading globals.
//! - Enforces hard memory limits and un-bypassable interrupt tick caps ([`VmConfig`]).
//! - Delegates side effects, verification, and child spawning to pure host traits
//!   ([`ActionHandler`], [`OracleHandler`], [`SpawnHandler`]).
//! - Binds the Basis syscall API (`get`, `put`, `query`, `fork`, `checkout`, `merge`,
//!   `act`, `verify`, `reply`, `done`, `spawn`, `await_all`) and resets the Truth Engine's
//!   turn-scoped read set before every turn ([`BasisVm::eval_turn`]).

mod error;
mod host;
mod sandbox;
mod syscalls;
mod vm;

pub use error::VmError;
pub use host::{
    ActionHandler, ActionOutput, ActionRequest, CapabilitySchema, HostCallbacks, OracleHandler,
    OracleOutcome, OracleRequest, SpawnHandle, SpawnHandler, SpawnRequest, UnsupportedSpawnHandler,
};
pub use sandbox::{VmConfig, DEFAULT_MAX_INTERRUPTS, DEFAULT_MEMORY_LIMIT_BYTES};
pub use vm::{BasisVm, SyscallRecord, TurnOutcome, TurnTrace};
