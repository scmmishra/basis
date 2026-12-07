use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::Path;
use std::str::FromStr;
use std::sync::Mutex;

use basis_core::{CapabilityKind, CapabilitySet, Cell, CellId, Provenance, Receipt};
use basis_store::{BasisStore, QueryFilter, StoreError};
use mlua::{Lua, LuaSerdeExt, MultiValue, RegistryKey, Scope, Table, Value};

use crate::host::{ActionRequest, HostCallbacks, OracleRequest, SpawnHandle, SpawnRequest};
use crate::vm::{SyscallRecord, TurnOutcome, TurnTrace};
use crate::VmError;

/// Internal error wrapper carrying an owned [`VmError`] directly through `mlua`'s
/// `ExternalError` channel so errors cannot leak across `pcall` boundaries.
#[derive(Debug)]
pub(crate) struct ExternalVmError {
    message: String,
    inner: Mutex<Option<VmError>>,
}

impl ExternalVmError {
    fn new(err: VmError) -> Self {
        let message = err.to_string();
        Self {
            message,
            inner: Mutex::new(Some(err)),
        }
    }

    pub(crate) fn take(&self) -> Option<VmError> {
        self.inner.lock().ok().and_then(|mut guard| guard.take())
    }
}

impl fmt::Display for ExternalVmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ExternalVmError {}

/// Internal marker error raised by `done()` to halt script execution immediately.
#[derive(Debug)]
pub(crate) struct DoneSignal;

impl fmt::Display for DoneSignal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("turn terminated via done()")
    }
}

impl std::error::Error for DoneSignal {}

/// Extracts a typed [`VmError`] attached to `err` (walking any `CallbackError` wrappers).
pub(crate) fn extract_vm_error(err: &mlua::Error) -> Option<VmError> {
    match err {
        mlua::Error::ExternalError(arc) => arc
            .downcast_ref::<ExternalVmError>()
            .and_then(ExternalVmError::take),
        mlua::Error::CallbackError { cause, .. } => extract_vm_error(cause),
        _ => None,
    }
}

/// Returns `true` if `err` (or a wrapped cause) is the internal [`DoneSignal`].
pub(crate) fn is_done_signal(err: &mlua::Error) -> bool {
    match err {
        mlua::Error::ExternalError(arc) => arc.downcast_ref::<DoneSignal>().is_some(),
        mlua::Error::CallbackError { cause, .. } => is_done_signal(cause),
        _ => false,
    }
}

fn to_lua_err(err: VmError) -> mlua::Error {
    mlua::Error::external(ExternalVmError::new(err))
}

/// Mutable per-turn state shared across scoped syscall closures.
///
/// Captures the fixed turn principal (`turn_root_timeline` and `turn_capabilities`)
/// at turn start so attenuated child timelines can never escalate privileges via `checkout`.
pub(crate) struct TurnContext<'a, 'h> {
    pub(crate) store: &'a mut BasisStore,
    pub(crate) host: &'a mut HostCallbacks<'h>,
    pub(crate) turn_root_timeline: String,
    pub(crate) turn_capabilities: CapabilitySet,
    pub(crate) syscalls: Vec<SyscallRecord>,
    pub(crate) pinned_lenses: Vec<CellId>,
    pub(crate) ephemeral_pins: Vec<CellId>,
    pub(crate) unpinned_lenses: Vec<CellId>,
    pub(crate) replies: Vec<String>,
    pub(crate) done_cell: Option<Cell>,
    pub(crate) fresh_observations: Vec<CellId>,
    pub(crate) touched_paths: Vec<String>,
    pub(crate) invoked_actions: Vec<String>,
    pub(crate) pending_approval: Option<(String, serde_json::Value)>,
    pub(crate) skill_cache: BTreeMap<String, RegistryKey>,
    pub(crate) loading_skills: BTreeSet<String>,
}

impl<'a, 'h> TurnContext<'a, 'h> {
    /// Creates a [`TurnContext`] anchored to `session_root_timeline` (e.g. `"main"` for
    /// an interactive session or the child timeline name for a `spawn()`ed subagent).
    ///
    /// Fails closed with [`VmError::TimelineAccessDenied`] if the currently active timeline
    /// does not descend from (or equal) `session_root_timeline`.
    pub(crate) fn new_rooted(
        store: &'a mut BasisStore,
        host: &'a mut HostCallbacks<'h>,
        session_root_timeline: &str,
    ) -> Result<Self, VmError> {
        let active_name = store.active_timeline().name().to_owned();
        let allowed = store.is_timeline_descendant_or_eq(session_root_timeline, &active_name)?;
        if !allowed {
            return Err(VmError::TimelineAccessDenied {
                turn_root: session_root_timeline.to_owned(),
                target: active_name,
            });
        }
        let root_tl = store.get_timeline(session_root_timeline)?;
        let turn_capabilities = root_tl.capabilities().clone();
        Ok(Self {
            store,
            host,
            turn_root_timeline: session_root_timeline.to_owned(),
            turn_capabilities,
            syscalls: Vec::new(),
            pinned_lenses: Vec::new(),
            ephemeral_pins: Vec::new(),
            unpinned_lenses: Vec::new(),
            replies: Vec::new(),
            done_cell: None,
            fresh_observations: Vec::new(),
            touched_paths: Vec::new(),
            invoked_actions: Vec::new(),
            pending_approval: None,
            skill_cache: BTreeMap::new(),
            loading_skills: BTreeSet::new(),
        })
    }

    pub(crate) fn into_outcome(self) -> TurnOutcome {
        TurnOutcome {
            syscalls: self.syscalls,
            pinned_lenses: self.pinned_lenses,
            ephemeral_pins: self.ephemeral_pins,
            unpinned_lenses: self.unpinned_lenses,
            replies: self.replies,
            done_cell: self.done_cell,
            fresh_observations: self.fresh_observations,
            touched_paths: self.touched_paths,
            invoked_actions: self.invoked_actions,
        }
    }

    pub(crate) fn into_trace(self) -> TurnTrace {
        TurnTrace {
            syscalls: self.syscalls,
            touched_paths: self.touched_paths,
            invoked_actions: self.invoked_actions,
        }
    }

    fn record_invoked_action(&mut self, action: &str) {
        if !self.invoked_actions.iter().any(|a| a == action) {
            self.invoked_actions.push(action.to_owned());
        }
    }

    fn record_touched_path(&mut self, path: &str) {
        let trimmed = path.trim();
        if !trimmed.is_empty() && !self.touched_paths.iter().any(|p| p == trimmed) {
            self.touched_paths.push(trimmed.to_owned());
        }
    }

    fn record_syscall(&mut self, name: &str, detail: impl Into<String>) {
        self.syscalls.push(SyscallRecord {
            name: name.to_owned(),
            detail: detail.into(),
        });
    }

    fn pin_id(&mut self, id: CellId, ephemeral: bool) {
        self.unpinned_lenses.retain(|&cid| cid != id);
        if ephemeral {
            if !self.pinned_lenses.contains(&id) && !self.ephemeral_pins.contains(&id) {
                self.ephemeral_pins.push(id);
            }
        } else {
            self.ephemeral_pins.retain(|&cid| cid != id);
            if !self.pinned_lenses.contains(&id) {
                self.pinned_lenses.push(id);
            }
        }
    }

    fn unpin_id(&mut self, id: CellId) {
        self.pinned_lenses.retain(|&cid| cid != id);
        self.ephemeral_pins.retain(|&cid| cid != id);
        if !self.unpinned_lenses.contains(&id) {
            self.unpinned_lenses.push(id);
        }
    }
}

/// Binds all Basis kernel syscalls into `lua.globals()` for the duration of `scope`.
pub(crate) fn bind_syscalls<'scope, 'env, 'ctx, 'h>(
    lua: &Lua,
    scope: &'scope Scope<'scope, 'env>,
    ctx: &'env RefCell<TurnContext<'ctx, 'h>>,
) -> Result<(), VmError> {
    let globals = lua.globals();

    // get(id) -> Cell
    let get_fn = scope
        .create_function(move |lua, id_str: String| {
            let mut c = enter_syscall(ctx)?;
            syscall_get(lua, &mut c, id_str).map_err(to_lua_err)
        })
        .map_err(map_setup_err)?;
    globals.set("get", get_fn).map_err(map_setup_err)?;

    // peek(key_or_id) -> Cell | nil (untracked read; does NOT modify turn read_set)
    let peek_fn = scope
        .create_function(move |lua, key_or_id: String| {
            let mut c = enter_syscall(ctx)?;
            syscall_peek(lua, &mut c, key_or_id).map_err(to_lua_err)
        })
        .map_err(map_setup_err)?;
    globals.set("peek", peek_fn).map_err(map_setup_err)?;

    // put(key, val [, opts]) -> Cell
    let put_fn = scope
        .create_function(
            move |lua, (key, val, opts): (Option<String>, Value, Option<Table>)| {
                let mut c = enter_syscall(ctx)?;
                syscall_put(lua, &mut c, key, val, opts).map_err(to_lua_err)
            },
        )
        .map_err(map_setup_err)?;
    globals.set("put", put_fn).map_err(map_setup_err)?;

    // query(filter) -> Cell[]
    let query_fn = scope
        .create_function(move |lua, filter_opt: Option<Table>| {
            let mut c = enter_syscall(ctx)?;
            syscall_query(lua, &mut c, filter_opt).map_err(to_lua_err)
        })
        .map_err(map_setup_err)?;
    globals.set("query", query_fn).map_err(map_setup_err)?;

    // fork(name) -> Timeline
    let fork_fn = scope
        .create_function(move |lua, name: String| {
            let mut c = enter_syscall(ctx)?;
            syscall_fork(lua, &mut c, name).map_err(to_lua_err)
        })
        .map_err(map_setup_err)?;
    globals.set("fork", fork_fn).map_err(map_setup_err)?;

    // checkout(name) -> Timeline
    let checkout_fn = scope
        .create_function(move |lua, name: String| {
            let mut c = enter_syscall(ctx)?;
            syscall_checkout(lua, &mut c, name).map_err(to_lua_err)
        })
        .map_err(map_setup_err)?;
    globals
        .set("checkout", checkout_fn)
        .map_err(map_setup_err)?;

    // merge(branch [, opts]) -> MergeReport
    let merge_fn = scope
        .create_function(move |lua, (branch, opts): (String, Option<Table>)| {
            let mut c = enter_syscall(ctx)?;
            syscall_merge(lua, &mut c, branch, opts).map_err(to_lua_err)
        })
        .map_err(map_setup_err)?;
    globals.set("merge", merge_fn).map_err(map_setup_err)?;

    // drop_timeline(name, reason) -> Cell (negative-knowledge epitaph `dead_end:<name>`)
    let drop_fn = scope
        .create_function(move |lua, (name, reason): (String, String)| {
            let mut c = enter_syscall(ctx)?;
            syscall_drop_timeline(lua, &mut c, name, reason).map_err(to_lua_err)
        })
        .map_err(map_setup_err)?;
    globals
        .set("drop_timeline", drop_fn)
        .map_err(map_setup_err)?;

    // act(action, args) -> Cell (Observed)
    let act_fn = scope
        .create_function(move |lua, (action, args_val): (String, Option<Value>)| {
            let mut c = enter_syscall(ctx)?;
            syscall_act(lua, &mut c, action, args_val).map_err(to_lua_err)
        })
        .map_err(map_setup_err)?;
    globals.set("act", act_fn).map_err(map_setup_err)?;

    // verify(oracle, opts) -> { passed, summary, promoted_cell }
    let verify_fn = scope
        .create_function(move |lua, (oracle, opts_tbl): (String, Option<Table>)| {
            let mut c = enter_syscall(ctx)?;
            syscall_verify(lua, &mut c, oracle, opts_tbl).map_err(to_lua_err)
        })
        .map_err(map_setup_err)?;
    globals.set("verify", verify_fn).map_err(map_setup_err)?;

    // reply(text)
    let reply_fn = scope
        .create_function(move |_, text: String| {
            let mut c = enter_syscall(ctx)?;
            c.record_syscall("reply", format!("{} bytes", text.len()));
            c.replies.push(text);
            Ok(())
        })
        .map_err(map_setup_err)?;
    globals.set("reply", reply_fn).map_err(map_setup_err)?;

    // done(summary) — persists final cell and halts the turn cleanly
    let done_fn = scope
        .create_function(move |_, summary: String| {
            let mut c = enter_syscall(ctx)?;
            c.record_syscall("done", &summary);
            let cell = c
                .store
                .put(Some("done".to_owned()), summary.as_bytes())
                .map_err(|e| to_lua_err(VmError::Store(e)))?;
            c.done_cell = Some(cell);
            Err::<(), mlua::Error>(mlua::Error::external(DoneSignal))
        })
        .map_err(map_setup_err)?;
    globals.set("done", done_fn).map_err(map_setup_err)?;

    // spawn(opts) -> Handle
    let spawn_fn = scope
        .create_function(move |lua, opts: Table| {
            let mut c = enter_syscall(ctx)?;
            syscall_spawn(lua, &mut c, opts).map_err(to_lua_err)
        })
        .map_err(map_setup_err)?;
    globals.set("spawn", spawn_fn).map_err(map_setup_err)?;

    // await_all(h1, h2, ...) -> Cell...
    let await_fn = scope
        .create_function(move |lua, args: MultiValue| {
            let mut c = enter_syscall(ctx)?;
            syscall_await_all(lua, &mut c, args).map_err(to_lua_err)
        })
        .map_err(map_setup_err)?;
    globals
        .set("await_all", await_fn)
        .map_err(map_setup_err)?;

    // require("skills.<name>") -> cached sandboxed Luau user-space skill module
    let require_fn = scope
        .create_function(move |lua, module_name: String| {
            syscall_require(lua, ctx, module_name)
        })
        .map_err(map_setup_err)?;
    globals
        .set("require", require_fn)
        .map_err(map_setup_err)?;

    // json.decode(str) / json.encode(val) — pure JSON helpers so guest scripts never
    // need brittle Lua pattern matching on structured `act()` JSON outputs.
    let json_tbl = lua.create_table().map_err(map_setup_err)?;
    let json_decode_fn = scope
        .create_function(move |lua, raw: String| {
            let parsed: serde_json::Value =
                serde_json::from_str(&raw).map_err(|e| {
                    to_lua_err(VmError::InvalidArgument {
                        syscall: "json.decode".to_owned(),
                        detail: format!("invalid JSON input: {e}"),
                    })
                })?;
            lua.to_value(&parsed)
        })
        .map_err(map_setup_err)?;
    let json_encode_fn = scope
        .create_function(move |lua, val: Value| {
            let json_val: serde_json::Value = lua.from_value(val).map_err(|e| {
                to_lua_err(VmError::InvalidArgument {
                    syscall: "json.encode".to_owned(),
                    detail: format!("value cannot be serialized to JSON: {e}"),
                })
            })?;
            serde_json::to_string(&json_val).map_err(|e| {
                to_lua_err(VmError::InvalidArgument {
                    syscall: "json.encode".to_owned(),
                    detail: format!("JSON serialization failed: {e}"),
                })
            })
        })
        .map_err(map_setup_err)?;
    json_tbl
        .set("decode", json_decode_fn)
        .map_err(map_setup_err)?;
    json_tbl
        .set("encode", json_encode_fn)
        .map_err(map_setup_err)?;
    globals.set("json", json_tbl).map_err(map_setup_err)?;

    Ok(())
}

// ---------------------------------------------------------------------------
// Typed Rust syscall implementations
// ---------------------------------------------------------------------------

fn syscall_get(lua: &Lua, c: &mut TurnContext<'_, '_>, id_str: String) -> Result<Table, VmError> {
    c.record_syscall("get", &id_str);
    let id = parse_cell_id("get", &id_str)?;
    let cell = c.store.get(id)?;
    let payload = c.store.read_blob(cell.payload_ref())?;
    cell_to_lua(lua, &cell, &payload).map_err(map_lua_err)
}

fn syscall_peek(
    lua: &Lua,
    c: &mut TurnContext<'_, '_>,
    key_or_id: String,
) -> Result<Value, VmError> {
    c.record_syscall("peek", &key_or_id);
    let found = if let Ok(id) = CellId::from_str(&key_or_id) {
        c.store
            .peek(id)
            .cloned()
            .or_else(|| c.store.peek_by_key(&key_or_id).cloned())
    } else {
        c.store.peek_by_key(&key_or_id).cloned()
    };

    let Some(cell) = found else {
        return Ok(Value::Nil);
    };
    let payload = c.store.read_blob(cell.payload_ref())?;
    let tbl = cell_to_lua(lua, &cell, &payload).map_err(map_lua_err)?;
    Ok(Value::Table(tbl))
}

fn syscall_put(
    lua: &Lua,
    c: &mut TurnContext<'_, '_>,
    key: Option<String>,
    val: Value,
    opts: Option<Table>,
) -> Result<Table, VmError> {
    c.record_syscall("put", key.as_deref().unwrap_or("<anonymous>"));
    let payload = lua_value_to_bytes(lua, val)?;

    let explicit_deps = if let Some(ref tbl) = opts {
        validate_known_table_keys("put", tbl, &["deps"])?;
        extract_optional_cell_id_list("put", Some(tbl), "deps")?
    } else {
        None
    };

    let cell = match explicit_deps {
        Some(deps) => c.store.put_with_deps(key, &payload, deps)?,
        None => c.store.put(key, &payload)?,
    };
    cell_to_lua(lua, &cell, &payload).map_err(map_lua_err)
}

fn syscall_query(
    lua: &Lua,
    c: &mut TurnContext<'_, '_>,
    filter_opt: Option<Table>,
) -> Result<Table, VmError> {
    let parsed = match parse_query_table(filter_opt) {
        Ok(p) => {
            c.record_syscall("query", format_query_syscall_detail(&p));
            p
        }
        Err(err) => {
            c.record_syscall("query", "invalid");
            return Err(err);
        }
    };

    if let Some(cap_pattern) = parsed.capabilities {
        let active_caps = c.store.active_timeline().capabilities().clone();
        let schemas = c.host.actions.list_capabilities(&cap_pattern, &active_caps);
        let result = lua.create_table().map_err(map_lua_err)?;
        let mut idx = 1usize;
        for schema in schemas {
            if !c.turn_capabilities.allows_act_verb(&schema.name)
                || !active_caps.allows_act_verb(&schema.name)
            {
                continue;
            }
            let entry = lua.create_table().map_err(map_lua_err)?;
            entry.set("name", schema.name).map_err(map_lua_err)?;
            entry
                .set("description", schema.description)
                .map_err(map_lua_err)?;
            entry
                .set("approval", schema.approval)
                .map_err(map_lua_err)?;
            let args_lua = lua
                .to_value(&schema.args_schema)
                .map_err(map_lua_err)?;
            entry
                .set("args_schema", args_lua)
                .map_err(map_lua_err)?;
            result.set(idx, entry).map_err(map_lua_err)?;
            idx += 1;
        }
        return Ok(result);
    }

    let has_unpin = !parsed.unpin_refs.is_empty();
    for raw_ref in &parsed.unpin_refs {
        if let Some(cid) = resolve_unpin_cell_id(c.store, raw_ref) {
            c.unpin_id(cid);
        }
    }

    let ephemeral = parsed.ephemeral;
    let cells = match parsed.pin_mode {
        PinMode::ExplicitRefs(refs) if !parsed.has_filter_fields => {
            let mut out = Vec::with_capacity(refs.len());
            for raw_ref in refs {
                let cell = resolve_cell_ref(c.store, &raw_ref)?;
                c.pin_id(cell.id(), ephemeral);
                out.push(cell);
            }
            out
        }
        PinMode::ExplicitRefs(refs) => {
            for raw_ref in refs {
                let cell = resolve_cell_ref(c.store, &raw_ref)?;
                c.pin_id(cell.id(), ephemeral);
            }
            c.store.query(&parsed.filter)?
        }
        PinMode::PinMatched => {
            let cells = c.store.query(&parsed.filter)?;
            for cell in &cells {
                c.pin_id(cell.id(), ephemeral);
            }
            cells
        }
        PinMode::None if has_unpin && !parsed.has_filter_fields => Vec::new(),
        PinMode::None => c.store.query(&parsed.filter)?,
    };

    let result = lua.create_table().map_err(map_lua_err)?;
    for (idx, cell) in cells.iter().enumerate() {
        let payload = c.store.read_blob(cell.payload_ref())?;
        let tbl = cell_to_lua(lua, cell, &payload).map_err(map_lua_err)?;
        result.set(idx + 1, tbl).map_err(map_lua_err)?;
    }
    Ok(result)
}

fn syscall_drop_timeline(
    lua: &Lua,
    c: &mut TurnContext<'_, '_>,
    name: String,
    reason: String,
) -> Result<Table, VmError> {
    c.record_syscall("drop_timeline", &name);
    let allowed = c
        .store
        .is_timeline_descendant_or_eq(&c.turn_root_timeline, &name)?;
    if !allowed {
        return Err(VmError::TimelineAccessDenied {
            turn_root: c.turn_root_timeline.clone(),
            target: name,
        });
    }
    let epitaph_cell = c.store.drop_timeline_with_epitaph(&name, &reason)?;
    c.host.actions.on_timeline_drop(&name)?;
    let payload = c.store.read_blob(epitaph_cell.payload_ref())?;
    cell_to_lua(lua, &epitaph_cell, &payload).map_err(map_lua_err)
}

fn syscall_fork(lua: &Lua, c: &mut TurnContext<'_, '_>, name: String) -> Result<Table, VmError> {
    c.record_syscall("fork", &name);
    let parent_name = c.store.active_timeline().name().to_owned();
    let timeline = c.store.fork(name)?;
    c.host.actions.on_timeline_fork(&parent_name, timeline.name())?;
    timeline_to_lua(lua, &timeline).map_err(map_lua_err)
}

fn syscall_checkout(
    lua: &Lua,
    c: &mut TurnContext<'_, '_>,
    name: String,
) -> Result<Table, VmError> {
    c.record_syscall("checkout", &name);

    // Prevent privilege escalation: a turn may only navigate within its starting
    // timeline and descendants forked beneath it—never up to a parent or sibling.
    let allowed = c
        .store
        .is_timeline_descendant_or_eq(&c.turn_root_timeline, &name)?;
    if !allowed {
        return Err(VmError::TimelineAccessDenied {
            turn_root: c.turn_root_timeline.clone(),
            target: name,
        });
    }

    let timeline = c.store.checkout(&name)?.clone();
    c.host.actions.on_timeline_checkout(timeline.name())?;
    timeline_to_lua(lua, &timeline).map_err(map_lua_err)
}

fn syscall_merge(
    lua: &Lua,
    c: &mut TurnContext<'_, '_>,
    branch: String,
    opts: Option<Table>,
) -> Result<Table, VmError> {
    c.record_syscall("merge", &branch);
    let targets = extract_optional_cell_id_list("merge", opts.as_ref(), "targets")?;

    let report = match targets {
        Some(t) => c.store.merge_with_targets(&branch, &t)?,
        None => c.store.merge(&branch)?,
    };
    let active_name = c.store.active_timeline().name().to_owned();
    c.host.actions.on_timeline_merge(&branch, &active_name)?;

    let tbl = lua.create_table().map_err(map_lua_err)?;
    let merged = lua.create_table().map_err(map_lua_err)?;
    for (idx, cid) in report.merged_cells.iter().enumerate() {
        merged.set(idx + 1, cid.to_string()).map_err(map_lua_err)?;
    }
    let invalidated = lua.create_table().map_err(map_lua_err)?;
    for (idx, cid) in report.invalidated_parent_cells.iter().enumerate() {
        invalidated
            .set(idx + 1, cid.to_string())
            .map_err(map_lua_err)?;
    }
    tbl.set("merged_cells", merged).map_err(map_lua_err)?;
    tbl.set("invalidated_parent_cells", invalidated)
        .map_err(map_lua_err)?;
    Ok(tbl)
}

fn syscall_act(
    lua: &Lua,
    c: &mut TurnContext<'_, '_>,
    action: String,
    args_val: Option<Value>,
) -> Result<Table, VmError> {
    let active_caps = c.store.active_timeline().capabilities().clone();
    if !c.turn_capabilities.allows_act_verb(&action) || !active_caps.allows_act_verb(&action) {
        c.record_syscall("act", &action);
        return Err(VmError::CapabilityDenied {
            kind: CapabilityKind::ActVerb,
            target: action,
        });
    }

    let args_json = match args_val {
        Some(v) if !matches!(v, Value::Nil) => {
            lua.from_value::<serde_json::Value>(v)
                .map_err(|e| VmError::InvalidArgument {
                    syscall: "act".to_owned(),
                    detail: format!("could not convert args to JSON: {e}"),
                })?
        }
        _ => serde_json::Value::Null,
    };

    let detail = format_act_syscall_detail(&action, &args_json);
    c.record_syscall("act", detail);
    c.record_invoked_action(&action);
    if matches!(action.as_str(), "read_file" | "write_file" | "edit_file") {
        if let Some(path) = args_json.get("path").and_then(serde_json::Value::as_str) {
            c.record_touched_path(path);
        }
    }

    let is_fresh_observation = !matches!(action.as_str(), "write_file" | "edit_file");
    let request = ActionRequest {
        action,
        args: args_json,
    };
    let output = match c.host.actions.execute(&request, &active_caps) {
        Ok(out) => out,
        Err(VmError::ApprovalRequired { action, args }) => {
            // Sticky flag so guest `pcall(act, ...)` cannot swallow a human approval gate.
            c.pending_approval = Some((action.clone(), args.clone()));
            return Err(VmError::ApprovalRequired { action, args });
        }
        Err(err) => return Err(err),
    };
    let cell = c
        .store
        .put_observed(output.key, &output.payload, Vec::new())?;
    if is_fresh_observation {
        c.fresh_observations.push(cell.id());
    }
    // Auto-register the observed cell in the active turn read set so subsequent `put()`
    // calls inherit provenance automatically (no redundant `get(cell.id)` required).
    let _ = c.store.get(cell.id())?;
    cell_to_lua(lua, &cell, &output.payload).map_err(map_lua_err)
}

fn syscall_verify(
    lua: &Lua,
    c: &mut TurnContext<'_, '_>,
    oracle: String,
    opts_tbl: Option<Table>,
) -> Result<Table, VmError> {
    c.record_syscall("verify", &oracle);

    let active_caps = c.store.active_timeline().capabilities().clone();
    if !c.turn_capabilities.allows_oracle(&oracle) || !active_caps.allows_oracle(&oracle) {
        return Err(VmError::CapabilityDenied {
            kind: CapabilityKind::Oracle,
            target: oracle,
        });
    }

    let target_id = extract_verify_target(opts_tbl.as_ref())?;
    let target_hash = match target_id {
        Some(cid) => {
            let cell = c.store.peek(cid).ok_or(StoreError::CellNotFound(cid))?;
            Some(cell.hash())
        }
        None => None,
    };

    let opts_json = match opts_tbl {
        Some(t) => lua
            .from_value::<serde_json::Value>(Value::Table(t))
            .map_err(|e| VmError::InvalidArgument {
                syscall: "verify".to_owned(),
                detail: format!("could not convert opts to JSON: {e}"),
            })?,
        None => serde_json::Value::Null,
    };

    let request = OracleRequest {
        oracle: oracle.clone(),
        target_cell_id: target_id,
        target_cell_hash: target_hash,
        opts: opts_json,
    };
    let outcome = c.host.oracles.verify(&request, &active_caps)?;
    if let Some(last) = c.syscalls.last_mut() {
        if last.name == "verify" {
            last.detail = format!(
                "{} ({})",
                request.oracle,
                if outcome.passed { "pass" } else { "fail" }
            );
        }
    }

    let promoted_cell = if outcome.passed {
        if let (Some(cid), Some(input_hash)) = (target_id, target_hash) {
            let receipt = Receipt {
                oracle,
                oracle_hash: outcome.oracle_hash,
                input_hash,
                timestamp: outcome.timestamp,
                output_summary: outcome.summary.clone(),
            };
            Some(c.store.promote(cid, receipt)?)
        } else {
            None
        }
    } else {
        None
    };

    let res_tbl = lua.create_table().map_err(map_lua_err)?;
    res_tbl.set("passed", outcome.passed).map_err(map_lua_err)?;
    res_tbl
        .set("summary", outcome.summary)
        .map_err(map_lua_err)?;
    if let Some(cell) = promoted_cell {
        let payload = c.store.read_blob(cell.payload_ref())?;
        let lua_cell = cell_to_lua(lua, &cell, &payload).map_err(map_lua_err)?;
        res_tbl
            .set("promoted_cell", lua_cell)
            .map_err(map_lua_err)?;
    }
    Ok(res_tbl)
}

const KNOWN_SPAWN_KEYS: &[&str] = &["name", "prompt", "capabilities", "model"];

fn syscall_spawn(lua: &Lua, c: &mut TurnContext<'_, '_>, opts: Table) -> Result<Table, VmError> {
    validate_known_table_keys("spawn", &opts, KNOWN_SPAWN_KEYS)?;
    let name = opt_string_field("spawn", &opts, "name")?.ok_or_else(|| VmError::InvalidArgument {
        syscall: "spawn".to_owned(),
        detail: "missing required string field 'name'".to_owned(),
    })?;
    c.record_syscall("spawn", &name);

    let parent = c.store.active_timeline();
    let mut inherited = parent.capabilities().without_mutating_git();
    inherited.max_fork_depth = inherited.max_fork_depth.saturating_sub(1);
    let req_caps = parse_spawn_capabilities(
        opts.get::<Value>("capabilities").map_err(map_lua_err)?,
        &inherited,
    )?;

    // Enforce strict attenuation against both the active timeline and turn principal ceiling.
    let attenuated = parent.spawn_child(&name, &req_caps)?;
    let _ = c.turn_capabilities.attenuate(attenuated.capabilities())?;

    let prompt = opt_string_field("spawn", &opts, "prompt")?;
    let model = opt_string_field("spawn", &opts, "model")?;

    let request = SpawnRequest {
        name: attenuated.name().to_owned(),
        capabilities: attenuated.capabilities().clone(),
        prompt,
        model,
    };

    let handle = c.host.spawner.spawn(&request)?;
    let tbl = lua.create_table().map_err(map_lua_err)?;
    tbl.set("id", handle.id).map_err(map_lua_err)?;
    tbl.set("timeline", handle.timeline).map_err(map_lua_err)?;
    Ok(tbl)
}

fn syscall_await_all(
    lua: &Lua,
    c: &mut TurnContext<'_, '_>,
    args: MultiValue,
) -> Result<MultiValue, VmError> {
    c.record_syscall("await_all", format!("{} handles", args.len()));

    let mut handles = Vec::with_capacity(args.len());
    for val in args {
        let tbl = match val {
            Value::Table(t) => t,
            _ => {
                return Err(VmError::InvalidArgument {
                    syscall: "await_all".to_owned(),
                    detail: "every argument must be a spawn handle table".to_owned(),
                });
            }
        };
        let id = opt_string_field("await_all", &tbl, "id")?.ok_or_else(|| {
            VmError::InvalidArgument {
                syscall: "await_all".to_owned(),
                detail: "spawn handle missing string field 'id'".to_owned(),
            }
        })?;
        let timeline = opt_string_field("await_all", &tbl, "timeline")?.ok_or_else(|| {
            VmError::InvalidArgument {
                syscall: "await_all".to_owned(),
                detail: "spawn handle missing string field 'timeline'".to_owned(),
            }
        })?;
        handles.push(SpawnHandle { id, timeline });
    }

    let cells = c.host.spawner.await_all(&handles)?;
    let mut results = MultiValue::new();
    for (idx, cell) in cells.iter().enumerate() {
        let payload = c.store.read_blob(cell.payload_ref())?;
        // Materialize the child timeline's final cell into the parent's active timeline
        // so `query({ pin = { res.id } })`, `get(res.id)`, and `{ deps = { res.id } }` work seamlessly.
        let materialized = if let Some(existing) = c.store.peek(cell.id()).cloned() {
            let _ = c.store.get(existing.id())?;
            existing
        } else {
            let key = handles
                .get(idx)
                .map(|h| format!("spawn:{}", h.timeline))
                .or_else(|| cell.key().map(ToOwned::to_owned));
            let stored = c.store.put_observed(key, &payload, Vec::new())?;
            let _ = c.store.get(stored.id())?;
            stored
        };
        if !c.fresh_observations.contains(&materialized.id()) {
            c.fresh_observations.push(materialized.id());
        }
        let lua_cell = cell_to_lua(lua, &materialized, &payload).map_err(map_lua_err)?;
        results.push_back(Value::Table(lua_cell));
    }
    Ok(results)
}

fn syscall_require(
    lua: &Lua,
    ctx: &RefCell<TurnContext<'_, '_>>,
    module_name: String,
) -> mlua::Result<Value> {
    let segments = validate_skill_module_name(&module_name).map_err(to_lua_err)?;

    let skills_root = {
        let mut c = enter_syscall(ctx)?;
        c.record_syscall("require", &module_name);

        if let Some(cached_key) = c.skill_cache.get(&module_name) {
            return lua.registry_value::<Value>(cached_key);
        }

        if !c.loading_skills.insert(module_name.clone()) {
            return Err(to_lua_err(VmError::InvalidArgument {
                syscall: "require".to_owned(),
                detail: format!("circular skill require detected for '{module_name}'"),
            }));
        }

        c.store.root().join("skills")
    };

    let eval_result = load_and_eval_skill(lua, &skills_root, &module_name, &segments);

    match eval_result {
        Ok(val) => {
            let mut c = ctx.try_borrow_mut().map_err(|e| {
                mlua::Error::RuntimeError(format!("re-entrant skill require borrow error: {e}"))
            })?;
            c.loading_skills.remove(&module_name);
            let reg_key = lua.create_registry_value(val.clone())?;
            c.skill_cache.insert(module_name, reg_key);
            Ok(val)
        }
        Err(err) => {
            if let Ok(mut c) = ctx.try_borrow_mut() {
                c.loading_skills.remove(&module_name);
            }
            Err(err)
        }
    }
}

fn validate_skill_module_name(module_name: &str) -> Result<Vec<String>, VmError> {
    let Some(rest) = module_name.strip_prefix("skills.") else {
        return Err(VmError::InvalidArgument {
            syscall: "require".to_owned(),
            detail: format!(
                "restricted require() only permits 'skills.<name>' modules, got '{module_name}'"
            ),
        });
    };

    if rest.is_empty() {
        return Err(VmError::InvalidArgument {
            syscall: "require".to_owned(),
            detail: "skill module name after 'skills.' must not be empty".to_owned(),
        });
    }

    let mut segments = Vec::new();
    for seg in rest.split('.') {
        if seg.is_empty()
            || !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(VmError::InvalidArgument {
                syscall: "require".to_owned(),
                detail: format!(
                    "invalid skill module segment '{seg}' in '{module_name}' (allowed: [A-Za-z0-9_-])"
                ),
            });
        }
        segments.push(seg.to_owned());
    }

    Ok(segments)
}

fn load_and_eval_skill(
    lua: &Lua,
    skills_root: &Path,
    module_name: &str,
    segments: &[String],
) -> mlua::Result<Value> {
    let canon_root = fs::canonicalize(skills_root).map_err(|_| {
        to_lua_err(VmError::InvalidArgument {
            syscall: "require".to_owned(),
            detail: format!("skill '{module_name}' not found (.basis/skills directory missing)"),
        })
    })?;

    let mut rel_base = canon_root.clone();
    for seg in segments {
        rel_base.push(seg);
    }

    let luau_path = rel_base.with_extension("luau");
    let lua_path = rel_base.with_extension("lua");
    let candidate = if luau_path.exists() {
        luau_path
    } else if lua_path.exists() {
        lua_path
    } else {
        return Err(to_lua_err(VmError::InvalidArgument {
            syscall: "require".to_owned(),
            detail: format!("skill module '{module_name}' not found under .basis/skills/"),
        }));
    };

    let canon_candidate = fs::canonicalize(&candidate).map_err(|e| {
        to_lua_err(VmError::InvalidArgument {
            syscall: "require".to_owned(),
            detail: format!("failed to canonicalize skill '{module_name}': {e}"),
        })
    })?;

    if !canon_candidate.starts_with(&canon_root) || !canon_candidate.is_file() {
        return Err(to_lua_err(VmError::InvalidArgument {
            syscall: "require".to_owned(),
            detail: format!("skill '{module_name}' resolves outside .basis/skills/ sandbox"),
        }));
    }

    let source = fs::read_to_string(&canon_candidate).map_err(|e| {
        to_lua_err(VmError::RuntimeError(format!(
            "failed to read skill '{module_name}': {e}"
        )))
    })?;

    let chunk_name = format!("@{module_name}");
    lua.load(&source).set_name(chunk_name).eval::<Value>()
}

// ---------------------------------------------------------------------------
// Marshaling & strict option-table validation helpers
// ---------------------------------------------------------------------------

fn enter_syscall<'a, 'ctx, 'h>(
    ctx: &'a RefCell<TurnContext<'ctx, 'h>>,
) -> mlua::Result<std::cell::RefMut<'a, TurnContext<'ctx, 'h>>> {
    let guard = ctx
        .try_borrow_mut()
        .map_err(|e| mlua::Error::RuntimeError(format!("re-entrant syscall borrow error: {e}")))?;
    if guard.done_cell.is_some() {
        return Err(mlua::Error::external(DoneSignal));
    }
    if let Some((ref action, ref args)) = guard.pending_approval {
        return Err(to_lua_err(VmError::ApprovalRequired {
            action: action.clone(),
            args: args.clone(),
        }));
    }
    Ok(guard)
}

fn format_query_syscall_detail(parsed: &ParsedQuery) -> String {
    if let Some(ref cap) = parsed.capabilities {
        return format!("caps={cap}");
    }
    let mut parts: Vec<String> = Vec::new();
    match &parsed.pin_mode {
        PinMode::ExplicitRefs(refs) => {
            let suffix = if parsed.ephemeral { " (ephemeral)" } else { "" };
            parts.push(format!("pin=[{}]{suffix}", refs.join(", ")));
        }
        PinMode::PinMatched => {
            if parsed.ephemeral {
                parts.push("pin=matched (ephemeral)".to_owned());
            } else {
                parts.push("pin=matched".to_owned());
            }
        }
        PinMode::None => {}
    }
    if !parsed.unpin_refs.is_empty() {
        parts.push(format!("unpin=[{}]", parsed.unpin_refs.join(", ")));
    }
    if let Some(ref prefix) = parsed.filter.key_prefix {
        parts.push(format!("prefix={prefix}"));
    }
    if let Some(prov) = parsed.filter.provenance {
        parts.push(format!("prov={prov}"));
    }
    if parsed.filter.stale_frontier {
        parts.push("stale_frontier".to_owned());
    }
    if let Some(ref text) = parsed.filter.text_contains {
        parts.push(format!("text={text}"));
    }
    if parsed.filter.ancestors_of.is_some() {
        parts.push("ancestors".to_owned());
    }
    if parsed.filter.descendants_of.is_some() {
        parts.push("descendants".to_owned());
    }
    if parts.is_empty() {
        return "all".to_owned();
    }
    let joined = parts.join(" ");
    let truncated: String = joined.chars().take(64).collect();
    if joined.chars().count() > 64 {
        format!("{truncated}…")
    } else {
        joined
    }
}

const KNOWN_CAPABILITY_KEYS: &[&str] = &[
    "fs_globs",
    "act_verbs",
    "oracles",
    "network_hosts",
    "max_fork_depth",
];

fn parse_spawn_capabilities(
    val: Value,
    inherited: &CapabilitySet,
) -> Result<CapabilitySet, VmError> {
    match val {
        Value::Nil => Ok(inherited.clone()),
        Value::Table(tbl) => {
            let mut has_int_key = false;
            let mut has_non_int_key = false;
            for pair in tbl.pairs::<Value, Value>() {
                let (k, _) = pair.map_err(map_lua_err)?;
                if matches!(k, Value::Integer(_)) {
                    has_int_key = true;
                } else {
                    has_non_int_key = true;
                }
            }

            if !has_int_key && !has_non_int_key {
                return Ok(inherited.clone());
            }

            // Ergonomic Luau array shorthand: `capabilities = { "read_file", "shell" }`
            // narrows `act_verbs` while inheriting attenuated defaults for other dimensions.
            if has_int_key && !has_non_int_key {
                let mut act_verbs = BTreeSet::new();
                for entry in tbl.sequence_values::<Value>() {
                    let v = entry.map_err(map_lua_err)?;
                    match v {
                        Value::String(s) => {
                            let verb = s.to_str().map(|st| st.to_owned()).map_err(|e| {
                                VmError::InvalidArgument {
                                    syscall: "spawn".to_owned(),
                                    detail: format!(
                                        "invalid UTF-8 verb in 'capabilities' array: {e}"
                                    ),
                                }
                            })?;
                            act_verbs.insert(verb);
                        }
                        other => {
                            return Err(VmError::InvalidArgument {
                                syscall: "spawn".to_owned(),
                                detail: format!(
                                    "'capabilities' array entries must be act verb strings, got {}",
                                    other.type_name()
                                ),
                            });
                        }
                    }
                }
                let mut caps = inherited.clone();
                caps.act_verbs = act_verbs;
                return Ok(caps);
            }

            // Full or partial CapabilitySet table: validate keys and inherit omitted fields.
            validate_known_table_keys("spawn.capabilities", &tbl, KNOWN_CAPABILITY_KEYS)?;
            let mut caps = inherited.clone();
            if let Some(globs) = extract_optional_string_list("spawn", Some(&tbl), "fs_globs")? {
                caps.fs_globs = globs.into_iter().collect();
            }
            if let Some(verbs) = extract_optional_string_list("spawn", Some(&tbl), "act_verbs")? {
                caps.act_verbs = verbs.into_iter().collect();
            }
            if let Some(oracles) = extract_optional_string_list("spawn", Some(&tbl), "oracles")? {
                caps.oracles = oracles.into_iter().collect();
            }
            if let Some(hosts) =
                extract_optional_string_list("spawn", Some(&tbl), "network_hosts")?
            {
                caps.network_hosts = hosts.into_iter().collect();
            }
            match tbl.get::<Value>("max_fork_depth").map_err(map_lua_err)? {
                Value::Nil => {}
                Value::Integer(n) if n >= 0 => {
                    caps.max_fork_depth = u32::try_from(n).map_err(|_| VmError::InvalidArgument {
                        syscall: "spawn".to_owned(),
                        detail: format!("'max_fork_depth' out of u32 range: {n}"),
                    })?;
                }
                Value::Integer(n) => {
                    return Err(VmError::InvalidArgument {
                        syscall: "spawn".to_owned(),
                        detail: format!("'max_fork_depth' must be non-negative, got {n}"),
                    });
                }
                other => {
                    return Err(VmError::InvalidArgument {
                        syscall: "spawn".to_owned(),
                        detail: format!(
                            "'max_fork_depth' must be an integer, got {}",
                            other.type_name()
                        ),
                    });
                }
            }
            Ok(caps)
        }
        other => Err(VmError::InvalidArgument {
            syscall: "spawn".to_owned(),
            detail: format!(
                "invalid 'capabilities' (expected table like {{ act_verbs = {{ \"read_file\" }} }} or {{ \"read_file\", \"shell\" }}, got {})",
                other.type_name()
            ),
        }),
    }
}

fn format_act_syscall_detail(action: &str, args: &serde_json::Value) -> String {
    if let Some(path) = args.get("path").and_then(serde_json::Value::as_str) {
        return format!("{action} {path}");
    }
    if let Some(cmd) = args
        .get("command")
        .or_else(|| args.get("cmd"))
        .and_then(serde_json::Value::as_str)
    {
        return format_truncated_action_arg(action, cmd);
    }
    if let Some(obj) = args.as_object() {
        for preferred in ["package", "query", "target", "name", "url"] {
            if let Some(val) = obj.get(preferred).and_then(serde_json::Value::as_str) {
                if !val.trim().is_empty() {
                    return format_truncated_action_arg(action, val);
                }
            }
        }
        if let Some((_, val)) = obj
            .iter()
            .find(|(_, v)| v.as_str().is_some_and(|s| !s.trim().is_empty()))
        {
            if let Some(s) = val.as_str() {
                return format_truncated_action_arg(action, s);
            }
        }
    }
    action.to_owned()
}

fn format_truncated_action_arg(action: &str, raw: &str) -> String {
    let single_line = raw.lines().next().unwrap_or(raw).trim();
    let truncated: String = single_line.chars().take(48).collect();
    if single_line.chars().count() > 48 {
        format!("{action} {truncated}…")
    } else {
        format!("{action} {truncated}")
    }
}

fn map_setup_err(err: mlua::Error) -> VmError {
    VmError::RuntimeError(format!("failed to bind kernel syscall: {err}"))
}

fn map_lua_err(err: mlua::Error) -> VmError {
    VmError::RuntimeError(err.to_string())
}

fn opt_string_field(syscall: &str, tbl: &Table, key: &str) -> Result<Option<String>, VmError> {
    match tbl.get::<Value>(key).map_err(map_lua_err)? {
        Value::Nil => Ok(None),
        Value::String(s) => s
            .to_str()
            .map(|st| Some(st.to_owned()))
            .map_err(|e| VmError::InvalidArgument {
                syscall: syscall.to_owned(),
                detail: format!("field '{key}' must be valid UTF-8 string: {e}"),
            }),
        other => Err(VmError::InvalidArgument {
            syscall: syscall.to_owned(),
            detail: format!("field '{key}' must be a string, got {}", other.type_name()),
        }),
    }
}

fn opt_bool_field(syscall: &str, tbl: &Table, key: &str) -> Result<Option<bool>, VmError> {
    match tbl.get::<Value>(key).map_err(map_lua_err)? {
        Value::Nil => Ok(None),
        Value::Boolean(b) => Ok(Some(b)),
        other => Err(VmError::InvalidArgument {
            syscall: syscall.to_owned(),
            detail: format!("field '{key}' must be a boolean, got {}", other.type_name()),
        }),
    }
}

fn parse_cell_id(syscall: &str, raw: &str) -> Result<CellId, VmError> {
    CellId::from_str(raw).map_err(|e| VmError::InvalidArgument {
        syscall: syscall.to_owned(),
        detail: format!("invalid CellId '{raw}': {e}"),
    })
}

fn parse_provenance(raw: &str) -> Result<Provenance, VmError> {
    match raw.to_ascii_lowercase().as_str() {
        "inferred" => Ok(Provenance::Inferred),
        "observed" => Ok(Provenance::Observed),
        "asserted" => Ok(Provenance::Asserted),
        "verified" => Ok(Provenance::Verified),
        "stale" => Ok(Provenance::Stale),
        _ => Err(VmError::InvalidArgument {
            syscall: "query".to_owned(),
            detail: format!("unknown provenance '{raw}'"),
        }),
    }
}

fn lua_value_to_bytes(lua: &Lua, val: Value) -> Result<Vec<u8>, VmError> {
    match val {
        Value::String(s) => Ok(s.as_bytes().to_vec()),
        other => {
            let json =
                lua.from_value::<serde_json::Value>(other)
                    .map_err(|e| VmError::InvalidArgument {
                        syscall: "put".to_owned(),
                        detail: format!("cannot serialize value: {e}"),
                    })?;
            Ok(serde_json::to_vec(&json)?)
        }
    }
}

enum PinMode {
    None,
    PinMatched,
    ExplicitRefs(Vec<String>),
}

struct ParsedQuery {
    filter: QueryFilter,
    pin_mode: PinMode,
    unpin_refs: Vec<String>,
    ephemeral: bool,
    capabilities: Option<String>,
    has_filter_fields: bool,
}

const KNOWN_QUERY_KEYS: &[&str] = &[
    "ancestors_of",
    "descendants_of",
    "provenance",
    "stale_frontier",
    "key_prefix",
    "text_contains",
    "pin",
    "unpin",
    "ephemeral",
    "capabilities",
];

fn validate_known_table_keys(
    syscall: &str,
    tbl: &Table,
    allowed: &[&str],
) -> Result<(), VmError> {
    for pair in tbl.pairs::<Value, Value>() {
        let (key_val, _) = pair.map_err(map_lua_err)?;
        let key_str = match key_val {
            Value::String(s) => s
                .to_str()
                .map(|st| st.to_owned())
                .map_err(|e| VmError::InvalidArgument {
                    syscall: syscall.to_owned(),
                    detail: format!("invalid UTF-8 option key: {e}"),
                })?,
            other => {
                return Err(VmError::InvalidArgument {
                    syscall: syscall.to_owned(),
                    detail: format!(
                        "option keys must be strings, got {}",
                        other.type_name()
                    ),
                });
            }
        };
        if !allowed.contains(&key_str.as_str()) {
            return Err(VmError::InvalidArgument {
                syscall: syscall.to_owned(),
                detail: format!("unknown {syscall} option key '{key_str}'"),
            });
        }
    }
    Ok(())
}

fn parse_query_table(table_opt: Option<Table>) -> Result<ParsedQuery, VmError> {
    let Some(tbl) = table_opt else {
        return Ok(ParsedQuery {
            filter: QueryFilter::all(),
            pin_mode: PinMode::None,
            unpin_refs: Vec::new(),
            ephemeral: false,
            capabilities: None,
            has_filter_fields: false,
        });
    };

    // Reject unknown/misspelled filter keys instead of silently widening the query.
    validate_known_table_keys("query", &tbl, KNOWN_QUERY_KEYS)?;

    let capabilities = opt_string_field("query", &tbl, "capabilities")?;
    let ephemeral = opt_bool_field("query", &tbl, "ephemeral")?.unwrap_or(false);

    let mut filter = QueryFilter::default();
    let mut has_filter_fields = false;

    if let Some(anc) = opt_string_field("query", &tbl, "ancestors_of")? {
        filter.ancestors_of = Some(parse_cell_id("query", &anc)?);
        has_filter_fields = true;
    }
    if let Some(desc) = opt_string_field("query", &tbl, "descendants_of")? {
        filter.descendants_of = Some(parse_cell_id("query", &desc)?);
        has_filter_fields = true;
    }
    if let Some(prov) = opt_string_field("query", &tbl, "provenance")? {
        filter.provenance = Some(parse_provenance(&prov)?);
        has_filter_fields = true;
    }
    if let Some(sf) = opt_bool_field("query", &tbl, "stale_frontier")? {
        filter.stale_frontier = sf;
        if sf {
            has_filter_fields = true;
        }
    }
    if let Some(prefix) = opt_string_field("query", &tbl, "key_prefix")? {
        filter.key_prefix = Some(prefix);
        has_filter_fields = true;
    }
    if let Some(needle) = opt_string_field("query", &tbl, "text_contains")? {
        filter.text_contains = Some(needle);
        has_filter_fields = true;
    }

    let pin_mode = match tbl.get::<Value>("pin").map_err(map_lua_err)? {
        Value::Nil | Value::Boolean(false) => PinMode::None,
        Value::Boolean(true) => PinMode::PinMatched,
        Value::Table(pin_tbl) => {
            let mut refs = Vec::new();
            for entry in pin_tbl.sequence_values::<Value>() {
                let val = entry.map_err(map_lua_err)?;
                let raw = match val {
                    Value::String(s) => s
                        .to_str()
                        .map(|st| st.to_owned())
                        .map_err(|e| VmError::InvalidArgument {
                            syscall: "query".to_owned(),
                            detail: format!("invalid UTF-8 in 'pin' list: {e}"),
                        })?,
                    other => {
                        return Err(VmError::InvalidArgument {
                            syscall: "query".to_owned(),
                            detail: format!(
                                "'pin' entries must be key or CellId strings, got {}",
                                other.type_name()
                            ),
                        });
                    }
                };
                refs.push(raw);
            }
            PinMode::ExplicitRefs(refs)
        }
        other => {
            return Err(VmError::InvalidArgument {
                syscall: "query".to_owned(),
                detail: format!(
                    "'pin' must be a boolean or an array of key/CellId strings, got {}",
                    other.type_name()
                ),
            });
        }
    };

    let unpin_refs = extract_optional_string_list("query", Some(&tbl), "unpin")?.unwrap_or_default();

    Ok(ParsedQuery {
        filter,
        pin_mode,
        unpin_refs,
        ephemeral,
        capabilities,
        has_filter_fields,
    })
}

fn resolve_cell_ref(store: &BasisStore, raw: &str) -> Result<Cell, VmError> {
    if let Ok(id) = CellId::from_str(raw) {
        if let Some(cell) = store.peek(id) {
            return Ok(cell.clone());
        }
        if let Some(cell) = store.peek_by_key(raw) {
            return Ok(cell.clone());
        }
        return Err(VmError::Store(StoreError::CellNotFound(id)));
    }
    store
        .peek_by_key(raw)
        .cloned()
        .ok_or_else(|| VmError::InvalidArgument {
            syscall: "query".to_owned(),
            detail: format!("no cell found for key or CellId '{raw}'"),
        })
}

fn resolve_unpin_cell_id(store: &BasisStore, raw: &str) -> Option<CellId> {
    if let Ok(id) = CellId::from_str(raw) {
        return Some(id);
    }
    store.peek_by_key(raw).map(Cell::id)
}

fn extract_optional_string_list(
    syscall: &str,
    opts: Option<&Table>,
    field: &str,
) -> Result<Option<Vec<String>>, VmError> {
    let Some(tbl) = opts else {
        return Ok(None);
    };
    match tbl.get::<Value>(field).map_err(map_lua_err)? {
        Value::Nil => Ok(None),
        Value::Table(list) => {
            let mut items = Vec::new();
            for entry in list.sequence_values::<Value>() {
                let val = entry.map_err(map_lua_err)?;
                let raw = match val {
                    Value::String(s) => s
                        .to_str()
                        .map(|st| st.to_owned())
                        .map_err(|e| VmError::InvalidArgument {
                            syscall: syscall.to_owned(),
                            detail: format!("invalid UTF-8 in '{field}': {e}"),
                        })?,
                    other => {
                        return Err(VmError::InvalidArgument {
                            syscall: syscall.to_owned(),
                            detail: format!(
                                "'{field}' entries must be key or CellId strings, got {}",
                                other.type_name()
                            ),
                        });
                    }
                };
                items.push(raw);
            }
            Ok(Some(items))
        }
        other => Err(VmError::InvalidArgument {
            syscall: syscall.to_owned(),
            detail: format!(
                "'{field}' must be an array of key or CellId strings, got {}",
                other.type_name()
            ),
        }),
    }
}

fn extract_optional_cell_id_list(
    syscall: &str,
    opts: Option<&Table>,
    field: &str,
) -> Result<Option<Vec<CellId>>, VmError> {
    let Some(tbl) = opts else {
        return Ok(None);
    };
    match tbl.get::<Value>(field).map_err(map_lua_err)? {
        Value::Nil => Ok(None),
        Value::Table(list) => {
            let mut ids = Vec::new();
            for entry in list.sequence_values::<Value>() {
                let val = entry.map_err(map_lua_err)?;
                let raw = match val {
                    Value::String(s) => s
                        .to_str()
                        .map(|st| st.to_owned())
                        .map_err(|e| VmError::InvalidArgument {
                            syscall: syscall.to_owned(),
                            detail: format!("invalid UTF-8 in '{field}': {e}"),
                        })?,
                    other => {
                        return Err(VmError::InvalidArgument {
                            syscall: syscall.to_owned(),
                            detail: format!(
                                "'{field}' entries must be CellId strings, got {}",
                                other.type_name()
                            ),
                        });
                    }
                };
                ids.push(parse_cell_id(syscall, &raw)?);
            }
            Ok(Some(ids))
        }
        other => Err(VmError::InvalidArgument {
            syscall: syscall.to_owned(),
            detail: format!(
                "'{field}' must be an array of CellId strings, got {}",
                other.type_name()
            ),
        }),
    }
}

fn extract_verify_target(opts: Option<&Table>) -> Result<Option<CellId>, VmError> {
    let Some(tbl) = opts else {
        return Ok(None);
    };
    if let Some(raw) = opt_string_field("verify", tbl, "promotes")? {
        return Ok(Some(parse_cell_id("verify", &raw)?));
    }
    if let Some(raw) = opt_string_field("verify", tbl, "target")? {
        return Ok(Some(parse_cell_id("verify", &raw)?));
    }
    Ok(None)
}

fn provenance_str(p: Provenance) -> &'static str {
    match p {
        Provenance::Inferred => "Inferred",
        Provenance::Observed => "Observed",
        Provenance::Asserted => "Asserted",
        Provenance::Verified => "Verified",
        Provenance::Stale => "Stale",
    }
}

fn cell_to_lua(lua: &Lua, cell: &Cell, payload: &[u8]) -> mlua::Result<Table> {
    let tbl = lua.create_table()?;
    tbl.set("id", cell.id().to_string())?;
    tbl.set("hash", cell.hash().to_string())?;
    if let Some(key) = cell.key() {
        tbl.set("key", key)?;
    }
    tbl.set("payload_ref", cell.payload_ref().to_string())?;
    let payload_lua = lua.create_string(payload)?;
    tbl.set("value", payload_lua.clone())?;
    tbl.set("payload", payload_lua)?;
    tbl.set("provenance", provenance_str(cell.provenance()))?;

    let deps = lua.create_table()?;
    for (idx, dep) in cell.depends_on().iter().enumerate() {
        deps.set(idx + 1, dep.to_string())?;
    }
    tbl.set("depends_on", deps)?;

    if let Some(receipt) = cell.receipt() {
        let r_tbl = lua.create_table()?;
        r_tbl.set("oracle", receipt.oracle.as_str())?;
        r_tbl.set("oracle_hash", receipt.oracle_hash.to_string())?;
        r_tbl.set("input_hash", receipt.input_hash.to_string())?;
        r_tbl.set("timestamp", receipt.timestamp)?;
        r_tbl.set("output_summary", receipt.output_summary.as_str())?;
        tbl.set("receipt", r_tbl)?;
    }

    Ok(tbl)
}

fn timeline_to_lua(lua: &Lua, timeline: &basis_core::Timeline) -> mlua::Result<Table> {
    let tbl = lua.create_table()?;
    tbl.set("name", timeline.name())?;
    if let Some(parent) = timeline.parent() {
        tbl.set("parent", parent)?;
    }
    Ok(tbl)
}
