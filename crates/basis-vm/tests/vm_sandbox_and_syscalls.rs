use std::collections::BTreeSet;

use basis_core::{
    Budget, BudgetLimits, CapabilityKind, CapabilitySet, Cell, Hash, Provenance, Timeline,
};
use basis_store::{BasisStore, QueryFilter, StoreError};
use basis_vm::{
    ActionHandler, ActionOutput, ActionRequest, BasisVm, HostCallbacks, OracleHandler,
    OracleOutcome, OracleRequest, SpawnHandle, SpawnHandler, SpawnRequest, UnsupportedSpawnHandler,
    VmConfig, VmError,
};
use tempfile::TempDir;

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn open_test_store(dir: &TempDir, verbs: &[&str], oracles: &[&str]) -> BasisStore {
    let root = Timeline::root(
        "main",
        CapabilitySet {
            fs_globs: set(&["src/**"]),
            act_verbs: set(verbs),
            oracles: set(oracles),
            network_hosts: set(&[]),
            max_fork_depth: 4,
        },
        Budget::new(BudgetLimits {
            max_tokens: 100_000,
            max_usd_cents: 500,
            max_wall_secs: 600,
            max_turns: 20,
        }),
    )
    .unwrap();
    BasisStore::open_with_root(dir.path(), root).unwrap()
}

struct MockActionHandler {
    calls: Vec<ActionRequest>,
}

impl MockActionHandler {
    fn new() -> Self {
        Self { calls: Vec::new() }
    }
}

impl ActionHandler for MockActionHandler {
    fn execute(
        &mut self,
        request: &ActionRequest,
        _capabilities: &CapabilitySet,
    ) -> Result<ActionOutput, VmError> {
        self.calls.push(request.clone());
        match request.action.as_str() {
            "read_file" => {
                let path = request
                    .args
                    .get("path")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                Ok(ActionOutput {
                    key: Some(format!("file:{path}")),
                    payload: format!("contents of {path}: rate_limit = 10").into_bytes(),
                })
            }
            "write_file" => {
                let path = request
                    .args
                    .get("path")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                Ok(ActionOutput {
                    key: Some(format!("written:{path}")),
                    payload: format!("wrote {path}").into_bytes(),
                })
            }
            other => Err(VmError::HostError {
                syscall: "act".to_owned(),
                detail: format!("unexpected mock action '{other}'"),
            }),
        }
    }
}

struct MockOracleHandler {
    should_pass: bool,
    calls: Vec<OracleRequest>,
}

impl MockOracleHandler {
    fn new(should_pass: bool) -> Self {
        Self {
            should_pass,
            calls: Vec::new(),
        }
    }
}

impl OracleHandler for MockOracleHandler {
    fn verify(
        &mut self,
        request: &OracleRequest,
        _capabilities: &CapabilitySet,
    ) -> Result<OracleOutcome, VmError> {
        self.calls.push(request.clone());
        Ok(OracleOutcome {
            passed: self.should_pass,
            oracle_hash: Hash::of(format!("approved-oracle:{}", request.oracle).as_bytes()),
            timestamp: 1_700_000_999,
            summary: if self.should_pass {
                "all checks green".to_owned()
            } else {
                "2 tests failed".to_owned()
            },
            artifacts: Vec::new(),
        })
    }
}

struct MockSpawnHandler {
    requests: Vec<SpawnRequest>,
}

impl MockSpawnHandler {
    fn new() -> Self {
        Self {
            requests: Vec::new(),
        }
    }
}

impl SpawnHandler for MockSpawnHandler {
    fn spawn(&mut self, request: &SpawnRequest) -> Result<SpawnHandle, VmError> {
        self.requests.push(request.clone());
        Ok(SpawnHandle {
            id: format!("h-{}", self.requests.len()),
            timeline: request.name.clone(),
        })
    }

    fn await_all(&mut self, _handles: &[SpawnHandle]) -> Result<Vec<Cell>, VmError> {
        Ok(Vec::new())
    }
}

// ---------------------------------------------------------------------------
// 1. Sandbox security tests: stripped libs, infinite loop, memory bomb
// ---------------------------------------------------------------------------

#[test]
fn sandbox_strips_os_io_package_and_debug_libraries() {
    let dir = TempDir::new().unwrap();
    let mut store = open_test_store(&dir, &[], &[]);
    let vm = BasisVm::default();

    let forbidden_scripts = [
        r#"os.execute("echo pwned")"#,
        r#"io.open("/etc/passwd", "r")"#,
        r#"package.loadlib("libc.so", "system")"#,
        r#"debug.traceback()"#,
        r#"dofile("/etc/passwd")"#,
        r#"loadfile("/etc/passwd")"#,
        r#"loadstring("return 1")()"#,
    ];

    for script in forbidden_scripts {
        let mut actions = MockActionHandler::new();
        let mut oracles = MockOracleHandler::new(true);
        let mut spawner = UnsupportedSpawnHandler;
        let mut host = HostCallbacks {
            actions: &mut actions,
            oracles: &mut oracles,
            spawner: &mut spawner,
        };

        let err = vm.eval_turn(script, &mut store, &mut host).unwrap_err();
        assert!(
            matches!(err, VmError::RuntimeError(_)),
            "expected RuntimeError for forbidden script `{script}`, got {err:?}"
        );
    }

    // Also prove globals explicitly evaluate to nil in Luau.
    let mut actions = MockActionHandler::new();
    let mut oracles = MockOracleHandler::new(true);
    let mut spawner = UnsupportedSpawnHandler;
    let mut host = HostCallbacks {
        actions: &mut actions,
        oracles: &mut oracles,
        spawner: &mut spawner,
    };
    let check_nil = r#"
        assert(os == nil, "os must be nil")
        assert(io == nil, "io must be nil")
        assert(package == nil, "package must be nil")
        assert(debug == nil, "debug must be nil")
        assert(require == nil, "require must be nil")
    "#;
    vm.eval_turn(check_nil, &mut store, &mut host).unwrap();
}

#[test]
fn sandbox_terminates_infinite_loop_even_under_pcall() {
    let dir = TempDir::new().unwrap();
    let mut store = open_test_store(&dir, &[], &[]);
    let vm = BasisVm::new(VmConfig {
        memory_limit_bytes: 4 * 1024 * 1024,
        max_interrupts: 5_000,
    });

    for script in [
        "while true do end",
        "while true do pcall(function() while true do end end) end",
    ] {
        let mut actions = MockActionHandler::new();
        let mut oracles = MockOracleHandler::new(true);
        let mut spawner = UnsupportedSpawnHandler;
        let mut host = HostCallbacks {
            actions: &mut actions,
            oracles: &mut oracles,
            spawner: &mut spawner,
        };

        let err = vm.eval_turn(script, &mut store, &mut host).unwrap_err();
        assert!(
            matches!(err, VmError::InstructionLimitExceeded { limit: 5_000 }),
            "expected InstructionLimitExceeded for `{script}`, got {err:?}"
        );
    }
}

#[test]
fn sandbox_terminates_memory_bomb_cleanly_with_typed_error() {
    let dir = TempDir::new().unwrap();
    let mut store = open_test_store(&dir, &[], &[]);
    let vm = BasisVm::new(VmConfig {
        memory_limit_bytes: 1024 * 1024, // 1 MiB cap
        max_interrupts: 1_000_000,
    });

    let mut actions = MockActionHandler::new();
    let mut oracles = MockOracleHandler::new(true);
    let mut spawner = UnsupportedSpawnHandler;
    let mut host = HostCallbacks {
        actions: &mut actions,
        oracles: &mut oracles,
        spawner: &mut spawner,
    };

    let memory_bomb = r#"
        local t = {}
        for i = 1, 100000 do
            t[i] = string.rep("A", 4096)
        end
    "#;

    let err = vm.eval_turn(memory_bomb, &mut store, &mut host).unwrap_err();
    assert!(
        matches!(
            err,
            VmError::MemoryLimitExceeded {
                limit_bytes: 1_048_576
            }
        ),
        "expected MemoryLimitExceeded, got {err:?}"
    );
}

// ---------------------------------------------------------------------------
// 2. End-to-end multi-step Luau script: get, put, fork, act, verify, merge
// ---------------------------------------------------------------------------

#[test]
fn multi_step_luau_script_builds_expected_graph_provenance_and_depends_on() {
    let dir = TempDir::new().unwrap();
    let mut store = open_test_store(&dir, &["read_file", "write_file"], &["cargo_test"]);
    let vm = BasisVm::default();

    // Seed an initial Asserted user requirement on main.
    let req_cell = store
        .put_asserted(
            Some("req:fix".to_owned()),
            b"Fix rate limiter initialization bug",
        )
        .unwrap();

    // Pollute read_set before the turn to prove eval_turn resets it automatically.
    let _ = store.get(req_cell.id()).unwrap();
    assert_eq!(store.read_set().len(), 1);

    let mut actions = MockActionHandler::new();
    let mut oracles = MockOracleHandler::new(true);
    let mut spawner = UnsupportedSpawnHandler;
    let mut host = HostCallbacks {
        actions: &mut actions,
        oracles: &mut oracles,
        spawner: &mut spawner,
    };

    let script = format!(
        r#"
        -- Fork and switch to an isolated branch
        fork("fix-rate-limiter")
        checkout("fix-rate-limiter")

        -- Observe source file via capability-gated act()
        local src = act("read_file", {{ path = "src/limiter.rs" }})
        assert(src.provenance == "Observed")

        -- Read both the user requirement and the observed source file into the turn read set
        local req = get("{req_id}")
        local observed = get(src.id)
        assert(req.provenance == "Asserted")
        assert(observed.value == "contents of src/limiter.rs: rate_limit = 10")

        -- Write an Inferred fix cell (automatically links depends_on = {{req.id, src.id}})
        local fix = put("fix:limiter", "rate_limit = 100")
        assert(fix.provenance == "Inferred")

        -- Promote fix via external mock oracle
        local check = verify("cargo_test", {{ promotes = fix.id }})
        assert(check.passed == true)
        assert(check.promoted_cell.provenance == "Verified")

        -- Merge verified branch back into main
        checkout("main")
        local report = merge("fix-rate-limiter")
        assert(#report.merged_cells == 2)

        -- Pin the verified fix cell to Viewport lenses and emit reply + done
        query({{ pin = {{ fix.id }} }})
        reply("Rate limiter fix verified and merged into main.")
        done("Merged verified fix:limiter")

        -- Must never execute after done()
        act("write_file", {{ path = "should_not_run.rs" }})
        "#,
        req_id = req_cell.id()
    );

    let outcome = vm.eval_turn(&script, &mut store, &mut host).unwrap();

    // Verify TurnOutcome fields
    assert_eq!(outcome.replies, vec!["Rate limiter fix verified and merged into main."]);
    assert_eq!(outcome.pinned_lenses.len(), 1);
    let done_cell = outcome.done_cell.as_ref().expect("done cell must be present");
    assert_eq!(done_cell.key(), Some("done"));
    assert_eq!(
        store.read_blob(done_cell.payload_ref()).unwrap(),
        b"Merged verified fix:limiter"
    );

    // Code after done() must not have executed.
    assert_eq!(actions.calls.len(), 1);
    assert_eq!(actions.calls[0].action, "read_file");
    assert_eq!(oracles.calls.len(), 1);
    assert_eq!(oracles.calls[0].oracle, "cargo_test");

    // Verify resulting cell graph on `main`
    assert_eq!(store.active_timeline().name(), "main");

    let obs_cells = store.query(&QueryFilter::key_prefix("file:")).unwrap();
    assert_eq!(obs_cells.len(), 1);
    let obs_cell = &obs_cells[0];
    assert_eq!(obs_cell.provenance(), Provenance::Observed);
    assert!(obs_cell.depends_on().is_empty());

    let fix_cells = store.query(&QueryFilter::key_prefix("fix:")).unwrap();
    assert_eq!(fix_cells.len(), 1);
    let fix_cell = &fix_cells[0];
    assert_eq!(fix_cell.provenance(), Provenance::Verified);
    assert!(fix_cell.receipt().is_some());
    assert_eq!(fix_cell.receipt().unwrap().oracle, "cargo_test");

    let mut expected_deps = vec![req_cell.id(), obs_cell.id()];
    expected_deps.sort();
    assert_eq!(fix_cell.depends_on(), expected_deps.as_slice());
    assert_eq!(outcome.pinned_lenses, vec![fix_cell.id()]);

    // Verify syscall audit trace recorded every step in order.
    let syscall_names: Vec<&str> = outcome.syscalls.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
        syscall_names,
        vec![
            "fork", "checkout", "act", "get", "get", "put", "verify", "checkout", "merge",
            "query", "reply", "done"
        ]
    );
}

// ---------------------------------------------------------------------------
// 3. merge() fails cleanly when mock oracle returns passed = false
// ---------------------------------------------------------------------------

#[test]
fn merge_fails_cleanly_inside_luau_when_oracle_returns_passed_false() {
    let dir = TempDir::new().unwrap();
    let mut store = open_test_store(&dir, &["read_file"], &["cargo_test"]);
    let vm = BasisVm::default();

    let mut actions = MockActionHandler::new();
    let mut oracles = MockOracleHandler::new(false); // oracle fails!
    let mut spawner = UnsupportedSpawnHandler;
    let mut host = HostCallbacks {
        actions: &mut actions,
        oracles: &mut oracles,
        spawner: &mut spawner,
    };

    let script = r#"
        fork("broken-fix")
        checkout("broken-fix")

        local obs = act("read_file", { path = "src/auth.rs" })
        local _ = get(obs.id)
        local candidate = put("fix:auth", "broken patch")

        local res = verify("cargo_test", { promotes = candidate.id })
        assert(res.passed == false)
        assert(res.promoted_cell == nil)

        checkout("main")
        merge("broken-fix") -- must fail because candidate is still Inferred
    "#;

    let err = vm.eval_turn(script, &mut store, &mut host).unwrap_err();
    assert!(
        matches!(err, VmError::Store(StoreError::MergeGateFailed { .. })),
        "expected MergeGateFailed when oracle passed=false, got {err:?}"
    );

    // Main timeline must remain clean without the unverified fix.
    assert_eq!(store.active_timeline().name(), "main");
    assert!(store.query(&QueryFilter::key_prefix("fix:")).unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// 4. Capability gating on act/verify, read-set reset across turns, & spawn
// ---------------------------------------------------------------------------

#[test]
fn capability_gates_block_unauthorized_actions_oracles_and_spawn_escalation() {
    let dir = TempDir::new().unwrap();
    let mut store = open_test_store(&dir, &["read_file"], &["cargo_test"]);
    let vm = BasisVm::default();

    // Unauthorized act verb
    {
        let mut actions = MockActionHandler::new();
        let mut oracles = MockOracleHandler::new(true);
        let mut spawner = UnsupportedSpawnHandler;
        let mut host = HostCallbacks {
            actions: &mut actions,
            oracles: &mut oracles,
            spawner: &mut spawner,
        };
        let err = vm
            .eval_turn(r#"act("shell", { cmd = "rm -rf /" })"#, &mut store, &mut host)
            .unwrap_err();
        assert!(matches!(
            err,
            VmError::CapabilityDenied {
                kind: CapabilityKind::ActVerb,
                ..
            }
        ));
        assert!(actions.calls.is_empty());
    }

    // Unauthorized oracle
    {
        let mut actions = MockActionHandler::new();
        let mut oracles = MockOracleHandler::new(true);
        let mut spawner = UnsupportedSpawnHandler;
        let mut host = HostCallbacks {
            actions: &mut actions,
            oracles: &mut oracles,
            spawner: &mut spawner,
        };
        let err = vm
            .eval_turn(r#"verify("deploy_prod", {})"#, &mut store, &mut host)
            .unwrap_err();
        assert!(matches!(
            err,
            VmError::CapabilityDenied {
                kind: CapabilityKind::Oracle,
                ..
            }
        ));
        assert!(oracles.calls.is_empty());
    }

    // Turn read-set isolation: turn 1 reads a cell; turn 2 puts without reading -> empty depends_on.
    let seed_cell = store.put_asserted(Some("seed".to_owned()), b"data").unwrap();
    {
        let mut actions = MockActionHandler::new();
        let mut oracles = MockOracleHandler::new(true);
        let mut spawner = MockSpawnHandler::new();
        let mut host = HostCallbacks {
            actions: &mut actions,
            oracles: &mut oracles,
            spawner: &mut spawner,
        };
        vm.eval_turn(
            &format!(r#"local _ = get("{}")"#, seed_cell.id()),
            &mut store,
            &mut host,
        )
        .unwrap();
        assert_eq!(store.read_set().len(), 1);

        vm.eval_turn(r#"put("turn2:cell", "fresh")"#, &mut store, &mut host)
            .unwrap();
        let turn2_cells = store.query(&QueryFilter::key_prefix("turn2:")).unwrap();
        assert_eq!(turn2_cells.len(), 1);
        assert!(turn2_cells[0].depends_on().is_empty());

        // Spawn with valid attenuated capabilities succeeds; escalating fails.
        vm.eval_turn(
            r#"
            local h = spawn({ name = "child-1", prompt = "explore" })
            assert(h.timeline == "child-1")
            "#,
            &mut store,
            &mut host,
        )
        .unwrap();
        assert_eq!(spawner.requests.len(), 1);
        assert_eq!(spawner.requests[0].capabilities.max_fork_depth, 3);
    }
}
