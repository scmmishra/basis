use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use mlua::{Lua, LuaOptions, StdLib, Value, VmState};

use crate::VmError;

/// Default memory ceiling per Luau turn (16 MiB).
pub const DEFAULT_MEMORY_LIMIT_BYTES: usize = 16 * 1024 * 1024;

/// Default interrupt tick ceiling per Luau turn.
pub const DEFAULT_MAX_INTERRUPTS: u64 = 100_000;

/// Resource limits applied to each sandboxed Luau turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmConfig {
    /// Hard memory ceiling in bytes enforced by the Luau allocator.
    pub memory_limit_bytes: usize,
    /// Hard ceiling on Luau VM interrupt ticks (loop back-edges and calls).
    pub max_interrupts: u64,
}

impl Default for VmConfig {
    fn default() -> Self {
        Self {
            memory_limit_bytes: DEFAULT_MEMORY_LIMIT_BYTES,
            max_interrupts: DEFAULT_MAX_INTERRUPTS,
        }
    }
}

/// Stripped globals that must never be accessible inside the Luau guest sandbox.
const STRIPPED_GLOBALS: &[&str] = &[
    "os",
    "io",
    "package",
    "debug",
    "dofile",
    "loadfile",
    "load",
    "loadstring",
    "collectgarbage",
    "require",
];

/// Creates a fresh Luau VM with only pure computation standard libraries loaded
/// and all host-access libraries (`os`, `io`, `package`, `debug`, etc.) stripped.
pub(crate) fn create_stripped_luau() -> Result<Lua, VmError> {
    let safe_libs = StdLib::COROUTINE
        | StdLib::TABLE
        | StdLib::STRING
        | StdLib::UTF8
        | StdLib::BIT
        | StdLib::MATH
        | StdLib::BUFFER
        | StdLib::VECTOR;

    let lua = Lua::new_with(safe_libs, LuaOptions::default())
        .map_err(|e| VmError::RuntimeError(format!("failed to initialize Luau VM: {e}")))?;

    let globals = lua.globals();
    for name in STRIPPED_GLOBALS {
        globals
            .set(*name, Value::Nil)
            .map_err(|e| VmError::RuntimeError(format!("failed to strip global '{name}': {e}")))?;
    }

    Ok(lua)
}

/// Activates Luau sandboxing (read-only stdlib & isolated script globals), enforces
/// the hard memory limit, and installs an un-bypassable interrupt counter hook.
///
/// Returns an `Arc<AtomicBool>` that flips to `true` if the instruction/interrupt
/// ceiling was tripped (even if guest code attempts to catch the error via `pcall`).
pub(crate) fn arm_sandbox(lua: &Lua, config: VmConfig) -> Result<Arc<AtomicBool>, VmError> {
    lua.sandbox(true)
        .map_err(|e| VmError::RuntimeError(format!("failed to enable Luau sandbox: {e}")))?;

    let tripped = Arc::new(AtomicBool::new(false));
    let tripped_hook = Arc::clone(&tripped);
    let ticks = Arc::new(AtomicU64::new(0));
    let max_interrupts = config.max_interrupts;

    lua.set_interrupt(move |_| {
        let count = ticks.fetch_add(1, Ordering::Relaxed) + 1;
        if count > max_interrupts {
            tripped_hook.store(true, Ordering::SeqCst);
            return Err(mlua::Error::RuntimeError(
                "instruction limit exceeded".to_owned(),
            ));
        }
        Ok(VmState::Continue)
    });

    lua.set_memory_limit(config.memory_limit_bytes)
        .map_err(|e| VmError::RuntimeError(format!("failed to set memory limit: {e}")))?;

    Ok(tripped)
}

/// Returns `true` if `err` (or any nested `CallbackError` cause) is an out-of-memory failure.
pub(crate) fn is_memory_error(err: &mlua::Error) -> bool {
    match err {
        mlua::Error::MemoryError(_) => true,
        mlua::Error::CallbackError { cause, .. } => is_memory_error(cause),
        _ => false,
    }
}
