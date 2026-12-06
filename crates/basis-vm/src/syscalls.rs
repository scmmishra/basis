use std::cell::RefCell;
use std::str::FromStr;

use basis_core::{BudgetLimits, CapabilityKind, CapabilitySet, Cell, CellId, Provenance, Receipt};
use basis_store::{BasisStore, QueryFilter, StoreError};
use mlua::{Lua, LuaSerdeExt, MultiValue, Scope, Table, Value};

use crate::host::{
    ActionRequest, HostCallbacks, OracleRequest, SpawnHandle, SpawnRequest,
};
use crate::vm::{SyscallRecord, TurnOutcome};
use crate::VmError;

const DONE_SENTINEL: &str = "__basis_done_signal__";

/// Mutable per-turn state shared across scoped syscall closures.
pub(crate) struct TurnContext<'a, 'h> {
    pub(crate) store: &'a mut BasisStore,
    pub(crate) host: &'a mut HostCallbacks<'h>,
    pub(crate) syscalls: Vec<SyscallRecord>,
    pub(crate) pinned_lenses: Vec<CellId>,
    pub(crate) replies: Vec<String>,
    pub(crate) done_cell: Option<Cell>,
    pub(crate) done_signaled: bool,
    pub(crate) last_error: Option<VmError>,
}

impl<'a, 'h> TurnContext<'a, 'h> {
    pub(crate) fn new(store: &'a mut BasisStore, host: &'a mut HostCallbacks<'h>) -> Self {
        Self {
            store,
            host,
            syscalls: Vec::new(),
            pinned_lenses: Vec::new(),
            replies: Vec::new(),
            done_cell: None,
            done_signaled: false,
            last_error: None,
        }
    }

    pub(crate) fn into_outcome(self) -> TurnOutcome {
        TurnOutcome {
            syscalls: self.syscalls,
            pinned_lenses: self.pinned_lenses,
            replies: self.replies,
            done_cell: self.done_cell,
        }
    }

    fn record_syscall(&mut self, name: &str, detail: impl Into<String>) {
        self.syscalls.push(SyscallRecord {
            name: name.to_owned(),
            detail: detail.into(),
        });
    }

    fn pin_id(&mut self, id: CellId) {
        if !self.pinned_lenses.contains(&id) {
            self.pinned_lenses.push(id);
        }
    }

    fn stash_error(&mut self, err: VmError) -> mlua::Error {
        let msg = err.to_string();
        self.last_error = Some(err);
        mlua::Error::RuntimeError(msg)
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
            let mut c = borrow_ctx(ctx)?;
            c.record_syscall("get", &id_str);
            let id = match parse_cell_id("get", &id_str) {
                Ok(id) => id,
                Err(err) => return Err(c.stash_error(err)),
            };
            let cell = match c.store.get(id) {
                Ok(cell) => cell,
                Err(err) => return Err(c.stash_error(VmError::Store(err))),
            };
            let payload = match c.store.read_blob(cell.payload_ref()) {
                Ok(bytes) => bytes,
                Err(err) => return Err(c.stash_error(VmError::Store(err))),
            };
            cell_to_lua(lua, &cell, &payload)
        })
        .map_err(map_setup_err)?;
    globals.set("get", get_fn).map_err(map_setup_err)?;

    // put(key, val) -> Cell
    let put_fn = scope
        .create_function(move |lua, (key, val): (Option<String>, Value)| {
            let mut c = borrow_ctx(ctx)?;
            c.record_syscall("put", key.as_deref().unwrap_or("<anonymous>"));
            let payload = match lua_value_to_bytes(lua, val) {
                Ok(bytes) => bytes,
                Err(err) => return Err(c.stash_error(err)),
            };
            let cell = match c.store.put(key, &payload) {
                Ok(cell) => cell,
                Err(err) => return Err(c.stash_error(VmError::Store(err))),
            };
            cell_to_lua(lua, &cell, &payload)
        })
        .map_err(map_setup_err)?;
    globals.set("put", put_fn).map_err(map_setup_err)?;

    // query(filter) -> Cell[]
    let query_fn = scope
        .create_function(move |lua, filter_opt: Option<Table>| {
            let mut c = borrow_ctx(ctx)?;
            c.record_syscall("query", "filter");

            let parsed = match parse_query_table(filter_opt) {
                Ok(p) => p,
                Err(err) => return Err(c.stash_error(err)),
            };

            let cells = match parsed.pin_mode {
                PinMode::ExplicitIds(ids) if !parsed.has_filter_fields => {
                    let mut out = Vec::with_capacity(ids.len());
                    for id in ids {
                        let cell = match c.store.peek(id) {
                            Some(cell) => cell.clone(),
                            None => {
                                return Err(c.stash_error(VmError::Store(
                                    StoreError::CellNotFound(id),
                                )));
                            }
                        };
                        c.pin_id(id);
                        out.push(cell);
                    }
                    out
                }
                PinMode::ExplicitIds(ids) => {
                    for id in ids {
                        if c.store.peek(id).is_none() {
                            return Err(
                                c.stash_error(VmError::Store(StoreError::CellNotFound(id)))
                            );
                        }
                        c.pin_id(id);
                    }
                    match c.store.query(&parsed.filter) {
                        Ok(cells) => cells,
                        Err(err) => return Err(c.stash_error(VmError::Store(err))),
                    }
                }
                PinMode::PinMatched => {
                    let cells = match c.store.query(&parsed.filter) {
                        Ok(cells) => cells,
                        Err(err) => return Err(c.stash_error(VmError::Store(err))),
                    };
                    for cell in &cells {
                        c.pin_id(cell.id());
                    }
                    cells
                }
                PinMode::None => match c.store.query(&parsed.filter) {
                    Ok(cells) => cells,
                    Err(err) => return Err(c.stash_error(VmError::Store(err))),
                },
            };

            let result = lua.create_table()?;
            for (idx, cell) in cells.iter().enumerate() {
                let payload = match c.store.read_blob(cell.payload_ref()) {
                    Ok(bytes) => bytes,
                    Err(err) => return Err(c.stash_error(VmError::Store(err))),
                };
                let tbl = cell_to_lua(lua, cell, &payload)?;
                result.set(idx + 1, tbl)?;
            }
            Ok(result)
        })
        .map_err(map_setup_err)?;
    globals.set("query", query_fn).map_err(map_setup_err)?;

    // fork(name) -> Timeline
    let fork_fn = scope
        .create_function(move |lua, name: String| {
            let mut c = borrow_ctx(ctx)?;
            c.record_syscall("fork", &name);
            let timeline = match c.store.fork(name) {
                Ok(t) => t,
                Err(err) => return Err(c.stash_error(VmError::Store(err))),
            };
            timeline_to_lua(lua, &timeline)
        })
        .map_err(map_setup_err)?;
    globals.set("fork", fork_fn).map_err(map_setup_err)?;

    // checkout(name) -> Timeline
    let checkout_fn = scope
        .create_function(move |lua, name: String| {
            let mut c = borrow_ctx(ctx)?;
            c.record_syscall("checkout", &name);
            let timeline = match c.store.checkout(&name) {
                Ok(t) => t.clone(),
                Err(err) => return Err(c.stash_error(VmError::Store(err))),
            };
            timeline_to_lua(lua, &timeline)
        })
        .map_err(map_setup_err)?;
    globals.set("checkout", checkout_fn).map_err(map_setup_err)?;

    // merge(branch [, opts]) -> MergeReport
    let merge_fn = scope
        .create_function(move |lua, (branch, opts): (String, Option<Table>)| {
            let mut c = borrow_ctx(ctx)?;
            c.record_syscall("merge", &branch);

            let targets = match extract_optional_cell_id_list("merge", opts.as_ref(), "targets") {
                Ok(t) => t,
                Err(err) => return Err(c.stash_error(err)),
            };

            let report = match targets {
                Some(t) => c.store.merge_with_targets(&branch, &t),
                None => c.store.merge(&branch),
            };
            let report = match report {
                Ok(r) => r,
                Err(err) => return Err(c.stash_error(VmError::Store(err))),
            };

            let tbl = lua.create_table()?;
            let merged = lua.create_table()?;
            for (idx, cid) in report.merged_cells.iter().enumerate() {
                merged.set(idx + 1, cid.to_string())?;
            }
            let invalidated = lua.create_table()?;
            for (idx, cid) in report.invalidated_parent_cells.iter().enumerate() {
                invalidated.set(idx + 1, cid.to_string())?;
            }
            tbl.set("merged_cells", merged)?;
            tbl.set("invalidated_parent_cells", invalidated)?;
            Ok(tbl)
        })
        .map_err(map_setup_err)?;
    globals.set("merge", merge_fn).map_err(map_setup_err)?;

    // act(action, args) -> Cell (Observed)
    let act_fn = scope
        .create_function(move |lua, (action, args_val): (String, Option<Value>)| {
            let mut c = borrow_ctx(ctx)?;
            c.record_syscall("act", &action);

            let caps = c.store.active_timeline().capabilities().clone();
            if !caps.allows_act_verb(&action) {
                return Err(c.stash_error(VmError::CapabilityDenied {
                    kind: CapabilityKind::ActVerb,
                    target: action,
                }));
            }

            let args_json = match args_val {
                Some(v) if !matches!(v, Value::Nil) => lua
                    .from_value::<serde_json::Value>(v)
                    .map_err(|e| VmError::InvalidArgument {
                        syscall: "act".to_owned(),
                        detail: format!("could not convert args to JSON: {e}"),
                    }),
                _ => Ok(serde_json::Value::Null),
            };
            let args_json = match args_json {
                Ok(v) => v,
                Err(err) => return Err(c.stash_error(err)),
            };

            let request = ActionRequest {
                action,
                args: args_json,
            };
            let output = match c.host.actions.execute(&request, &caps) {
                Ok(out) => out,
                Err(err) => return Err(c.stash_error(err)),
            };

            let cell = match c
                .store
                .put_observed(output.key, &output.payload, Vec::new())
            {
                Ok(cell) => cell,
                Err(err) => return Err(c.stash_error(VmError::Store(err))),
            };
            cell_to_lua(lua, &cell, &output.payload)
        })
        .map_err(map_setup_err)?;
    globals.set("act", act_fn).map_err(map_setup_err)?;

    // verify(oracle, opts) -> { passed, summary, promoted_cell }
    let verify_fn = scope
        .create_function(move |lua, (oracle, opts_tbl): (String, Option<Table>)| {
            let mut c = borrow_ctx(ctx)?;
            c.record_syscall("verify", &oracle);

            let caps = c.store.active_timeline().capabilities().clone();
            if !caps.allows_oracle(&oracle) {
                return Err(c.stash_error(VmError::CapabilityDenied {
                    kind: CapabilityKind::Oracle,
                    target: oracle,
                }));
            }

            let target_id = match extract_verify_target(opts_tbl.as_ref()) {
                Ok(t) => t,
                Err(err) => return Err(c.stash_error(err)),
            };

            let target_hash = match target_id {
                Some(cid) => match c.store.peek(cid) {
                    Some(cell) => Some(cell.hash()),
                    None => {
                        return Err(c.stash_error(VmError::Store(StoreError::CellNotFound(cid))));
                    }
                },
                None => None,
            };

            let opts_json = match opts_tbl {
                Some(t) => lua
                    .from_value::<serde_json::Value>(Value::Table(t))
                    .map_err(|e| VmError::InvalidArgument {
                        syscall: "verify".to_owned(),
                        detail: format!("could not convert opts to JSON: {e}"),
                    }),
                None => Ok(serde_json::Value::Null),
            };
            let opts_json = match opts_json {
                Ok(v) => v,
                Err(err) => return Err(c.stash_error(err)),
            };

            let request = OracleRequest {
                oracle: oracle.clone(),
                target_cell_id: target_id,
                target_cell_hash: target_hash,
                opts: opts_json,
            };

            let outcome = match c.host.oracles.verify(&request, &caps) {
                Ok(out) => out,
                Err(err) => return Err(c.stash_error(err)),
            };

            let promoted_cell = if outcome.passed {
                if let (Some(cid), Some(input_hash)) = (target_id, target_hash) {
                    let receipt = Receipt {
                        oracle,
                        oracle_hash: outcome.oracle_hash,
                        input_hash,
                        timestamp: outcome.timestamp,
                        output_summary: outcome.summary.clone(),
                    };
                    match c.store.promote(cid, receipt) {
                        Ok(cell) => Some(cell),
                        Err(err) => return Err(c.stash_error(VmError::Store(err))),
                    }
                } else {
                    None
                }
            } else {
                None
            };

            let res_tbl = lua.create_table()?;
            res_tbl.set("passed", outcome.passed)?;
            res_tbl.set("summary", outcome.summary)?;
            if let Some(cell) = promoted_cell {
                let payload = match c.store.read_blob(cell.payload_ref()) {
                    Ok(bytes) => bytes,
                    Err(err) => return Err(c.stash_error(VmError::Store(err))),
                };
                res_tbl.set("promoted_cell", cell_to_lua(lua, &cell, &payload)?)?;
            }
            Ok(res_tbl)
        })
        .map_err(map_setup_err)?;
    globals.set("verify", verify_fn).map_err(map_setup_err)?;

    // reply(text)
    let reply_fn = scope
        .create_function(move |_, text: String| {
            let mut c = borrow_ctx(ctx)?;
            c.record_syscall("reply", format!("{} bytes", text.len()));
            c.replies.push(text);
            Ok(())
        })
        .map_err(map_setup_err)?;
    globals.set("reply", reply_fn).map_err(map_setup_err)?;

    // done(summary) — persists final cell and halts the turn cleanly
    let done_fn = scope
        .create_function(move |_, summary: String| {
            let mut c = borrow_ctx(ctx)?;
            c.record_syscall("done", &summary);
            let cell = match c.store.put(Some("done".to_owned()), summary.as_bytes()) {
                Ok(cell) => cell,
                Err(err) => return Err(c.stash_error(VmError::Store(err))),
            };
            c.done_cell = Some(cell);
            c.done_signaled = true;
            Err::<(), mlua::Error>(mlua::Error::RuntimeError(DONE_SENTINEL.to_owned()))
        })
        .map_err(map_setup_err)?;
    globals.set("done", done_fn).map_err(map_setup_err)?;

    // spawn(opts) -> Handle
    let spawn_fn = scope
        .create_function(move |lua, opts: Table| {
            let mut c = borrow_ctx(ctx)?;
            let name: String = opts.get("name").map_err(|_| {
                c.stash_error(VmError::InvalidArgument {
                    syscall: "spawn".to_owned(),
                    detail: "missing required string field 'name'".to_owned(),
                })
            })?;
            c.record_syscall("spawn", &name);

            let parent = c.store.active_timeline();
            let req_caps = match opts.get::<Option<Value>>("capabilities")? {
                Some(v) if !matches!(v, Value::Nil) => lua
                    .from_value::<CapabilitySet>(v)
                    .map_err(|e| VmError::InvalidArgument {
                        syscall: "spawn".to_owned(),
                        detail: format!("invalid 'capabilities': {e}"),
                    }),
                _ => {
                    let mut inherited = parent.capabilities().clone();
                    inherited.max_fork_depth = inherited.max_fork_depth.saturating_sub(1);
                    Ok(inherited)
                }
            };
            let req_caps = match req_caps {
                Ok(v) => v,
                Err(err) => return Err(c.stash_error(err)),
            };

            let req_budget = match opts.get::<Option<Value>>("budget")? {
                Some(v) if !matches!(v, Value::Nil) => lua
                    .from_value::<BudgetLimits>(v)
                    .map_err(|e| VmError::InvalidArgument {
                        syscall: "spawn".to_owned(),
                        detail: format!("invalid 'budget': {e}"),
                    }),
                _ => Ok(parent.budget().remaining()),
            };
            let req_budget = match req_budget {
                Ok(v) => v,
                Err(err) => return Err(c.stash_error(err)),
            };

            // Enforce strict capability & budget attenuation before invoking host spawner.
            let attenuated = match parent.spawn_child(&name, &req_caps, req_budget) {
                Ok(child) => child,
                Err(err) => return Err(c.stash_error(VmError::Core(err))),
            };

            let prompt: Option<String> = opts.get("prompt").unwrap_or(None);
            let model: Option<String> = opts.get("model").unwrap_or(None);

            let request = SpawnRequest {
                name: attenuated.name().to_owned(),
                capabilities: attenuated.capabilities().clone(),
                budget: attenuated.budget().limits(),
                prompt,
                model,
            };

            let handle = match c.host.spawner.spawn(&request) {
                Ok(h) => h,
                Err(err) => return Err(c.stash_error(err)),
            };

            let tbl = lua.create_table()?;
            tbl.set("id", handle.id)?;
            tbl.set("timeline", handle.timeline)?;
            Ok(tbl)
        })
        .map_err(map_setup_err)?;
    globals.set("spawn", spawn_fn).map_err(map_setup_err)?;

    // await_all(h1, h2, ...) -> Cell...
    let await_fn = scope
        .create_function(move |lua, args: MultiValue| {
            let mut c = borrow_ctx(ctx)?;
            c.record_syscall("await_all", format!("{} handles", args.len()));

            let mut handles = Vec::with_capacity(args.len());
            for val in args {
                let tbl = match val {
                    Value::Table(t) => t,
                    _ => {
                        return Err(c.stash_error(VmError::InvalidArgument {
                            syscall: "await_all".to_owned(),
                            detail: "every argument must be a spawn handle table".to_owned(),
                        }));
                    }
                };
                let id: String = tbl.get("id").map_err(|_| {
                    c.stash_error(VmError::InvalidArgument {
                        syscall: "await_all".to_owned(),
                        detail: "spawn handle missing 'id'".to_owned(),
                    })
                })?;
                let timeline: String = tbl.get("timeline").map_err(|_| {
                    c.stash_error(VmError::InvalidArgument {
                        syscall: "await_all".to_owned(),
                        detail: "spawn handle missing 'timeline'".to_owned(),
                    })
                })?;
                handles.push(SpawnHandle { id, timeline });
            }

            let cells = match c.host.spawner.await_all(&handles) {
                Ok(cells) => cells,
                Err(err) => return Err(c.stash_error(err)),
            };

            let mut results = MultiValue::new();
            for cell in &cells {
                let payload = c
                    .store
                    .read_blob(cell.payload_ref())
                    .unwrap_or_default();
                results.push_back(Value::Table(cell_to_lua(lua, cell, &payload)?));
            }
            Ok(results)
        })
        .map_err(map_setup_err)?;
    globals.set("await_all", await_fn).map_err(map_setup_err)?;

    Ok(())
}

fn borrow_ctx<'a, 'ctx, 'h>(
    ctx: &'a RefCell<TurnContext<'ctx, 'h>>,
) -> mlua::Result<std::cell::RefMut<'a, TurnContext<'ctx, 'h>>> {
    let guard = ctx
        .try_borrow_mut()
        .map_err(|e| mlua::Error::RuntimeError(format!("re-entrant syscall borrow error: {e}")))?;
    if guard.done_signaled {
        return Err(mlua::Error::RuntimeError(DONE_SENTINEL.to_owned()));
    }
    Ok(guard)
}

fn map_setup_err(err: mlua::Error) -> VmError {
    VmError::RuntimeError(format!("failed to bind kernel syscall: {err}"))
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
    ExplicitIds(Vec<CellId>),
}

struct ParsedQuery {
    filter: QueryFilter,
    pin_mode: PinMode,
    has_filter_fields: bool,
}

fn parse_query_table(table_opt: Option<Table>) -> Result<ParsedQuery, VmError> {
    let Some(tbl) = table_opt else {
        return Ok(ParsedQuery {
            filter: QueryFilter::all(),
            pin_mode: PinMode::None,
            has_filter_fields: false,
        });
    };

    let mut filter = QueryFilter::default();
    let mut has_filter_fields = false;

    if let Ok(Some(anc)) = tbl.get::<Option<String>>("ancestors_of") {
        filter.ancestors_of = Some(parse_cell_id("query", &anc)?);
        has_filter_fields = true;
    }
    if let Ok(Some(desc)) = tbl.get::<Option<String>>("descendants_of") {
        filter.descendants_of = Some(parse_cell_id("query", &desc)?);
        has_filter_fields = true;
    }
    if let Ok(Some(prov)) = tbl.get::<Option<String>>("provenance") {
        filter.provenance = Some(parse_provenance(&prov)?);
        has_filter_fields = true;
    }
    if let Ok(Some(sf)) = tbl.get::<Option<bool>>("stale_frontier") {
        filter.stale_frontier = sf;
        if sf {
            has_filter_fields = true;
        }
    }
    if let Ok(Some(prefix)) = tbl.get::<Option<String>>("key_prefix") {
        filter.key_prefix = Some(prefix);
        has_filter_fields = true;
    }
    if let Ok(Some(needle)) = tbl.get::<Option<String>>("text_contains") {
        filter.text_contains = Some(needle);
        has_filter_fields = true;
    }

    let pin_mode = match tbl.get::<Value>("pin") {
        Ok(Value::Nil) | Err(_) => PinMode::None,
        Ok(Value::Boolean(true)) => PinMode::PinMatched,
        Ok(Value::Boolean(false)) => PinMode::None,
        Ok(Value::Table(pin_tbl)) => {
            let mut ids = Vec::new();
            for entry in pin_tbl.sequence_values::<String>() {
                let raw = entry.map_err(|e| VmError::InvalidArgument {
                    syscall: "query".to_owned(),
                    detail: format!("invalid entry in 'pin' list: {e}"),
                })?;
                ids.push(parse_cell_id("query", &raw)?);
            }
            PinMode::ExplicitIds(ids)
        }
        Ok(_) => {
            return Err(VmError::InvalidArgument {
                syscall: "query".to_owned(),
                detail: "'pin' must be a boolean or an array of CellId strings".to_owned(),
            });
        }
    };

    Ok(ParsedQuery {
        filter,
        pin_mode,
        has_filter_fields,
    })
}

fn extract_optional_cell_id_list(
    syscall: &str,
    opts: Option<&Table>,
    field: &str,
) -> Result<Option<Vec<CellId>>, VmError> {
    let Some(tbl) = opts else {
        return Ok(None);
    };
    match tbl.get::<Value>(field) {
        Ok(Value::Nil) | Err(_) => Ok(None),
        Ok(Value::Table(list)) => {
            let mut ids = Vec::new();
            for entry in list.sequence_values::<String>() {
                let raw = entry.map_err(|e| VmError::InvalidArgument {
                    syscall: syscall.to_owned(),
                    detail: format!("invalid CellId in '{field}': {e}"),
                })?;
                ids.push(parse_cell_id(syscall, &raw)?);
            }
            Ok(Some(ids))
        }
        Ok(_) => Err(VmError::InvalidArgument {
            syscall: syscall.to_owned(),
            detail: format!("'{field}' must be an array of CellId strings"),
        }),
    }
}

fn extract_verify_target(opts: Option<&Table>) -> Result<Option<CellId>, VmError> {
    let Some(tbl) = opts else {
        return Ok(None);
    };
    if let Ok(Some(raw)) = tbl.get::<Option<String>>("promotes") {
        return Ok(Some(parse_cell_id("verify", &raw)?));
    }
    if let Ok(Some(raw)) = tbl.get::<Option<String>>("target") {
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
    let payload_str = String::from_utf8_lossy(payload).into_owned();
    tbl.set("value", payload_str.as_str())?;
    tbl.set("payload", payload_str)?;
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
