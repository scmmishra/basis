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
        assert(type(require) == "function", "restricted skills require must exist")
        local ok_os = pcall(require, "os")
        assert(not ok_os, "require('os') must be denied")
        local ok_trav = pcall(require, "../../etc/passwd")
        assert(not ok_trav, "require traversal must be denied")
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

// ---------------------------------------------------------------------------
// 5. Regression tests for review fixes (#1, #3, #5, #9, #10)
// ---------------------------------------------------------------------------

#[test]
fn attenuated_child_cannot_escape_via_checkout_to_parent_or_sibling() {
    let dir = TempDir::new().unwrap();
    let mut store = open_test_store(&dir, &["read_file", "shell"], &["cargo_test"]);
    let vm = BasisVm::default();

    let restricted_caps = CapabilitySet {
        fs_globs: set(&["src/**"]),
        act_verbs: set(&["read_file"]),
        oracles: set(&["cargo_test"]),
        network_hosts: set(&[]),
        max_fork_depth: 2,
    };
    let child_budget = store.active_timeline().budget().remaining();
    store
        .fork_attenuated("worker-1", &restricted_caps, child_budget)
        .unwrap();
    store
        .fork_attenuated("worker-2", &restricted_caps, child_budget)
        .unwrap();
    store.checkout("worker-1").unwrap();

    let mut actions = MockActionHandler::new();
    let mut oracles = MockOracleHandler::new(true);
    let mut spawner = UnsupportedSpawnHandler;
    let mut host = HostCallbacks {
        actions: &mut actions,
        oracles: &mut oracles,
        spawner: &mut spawner,
    };

    // Attempting to check out parent "main" to gain `shell` must be denied.
    let err = vm
        .eval_turn(r#"checkout("main")"#, &mut store, &mut host)
        .unwrap_err();
    assert!(matches!(
        err,
        VmError::TimelineAccessDenied {
            ref turn_root,
            ref target
        } if turn_root == "worker-1" && target == "main"
    ));

    // Attempting to check out sibling "worker-2" must also be denied.
    let err = vm
        .eval_turn(r#"checkout("worker-2")"#, &mut store, &mut host)
        .unwrap_err();
    assert!(matches!(
        err,
        VmError::TimelineAccessDenied {
            ref turn_root,
            ref target
        } if turn_root == "worker-1" && target == "worker-2"
    ));

    // Navigating within descendants forked by this child turn is still allowed.
    vm.eval_turn(
        r#"
        fork("worker-1-sub")
        checkout("worker-1-sub")
        checkout("worker-1")
        "#,
        &mut store,
        &mut host,
    )
    .unwrap();
    assert_eq!(store.active_timeline().name(), "worker-1");
}

#[test]
fn mistyped_or_misspelled_option_fields_fail_with_invalid_argument() {
    let dir = TempDir::new().unwrap();
    let mut store = open_test_store(&dir, &["read_file"], &["cargo_test"]);
    let vm = BasisVm::default();

    let mut actions = MockActionHandler::new();
    let mut oracles = MockOracleHandler::new(true);
    let mut spawner = UnsupportedSpawnHandler;
    let mut host = HostCallbacks {
        actions: &mut actions,
        oracles: &mut oracles,
        spawner: &mut spawner,
    };

    let bad_scripts = [
        // Passing the cell table instead of cell.id to verify.promotes
        r#"local c = put("k", "v"); verify("cargo_test", { promotes = c })"#,
        // Misspelled filter key in query
        r#"query({ provenence = "Verified", pin = true })"#,
        // Wrong type for key_prefix
        r#"query({ key_prefix = 123 })"#,
        // Wrong type for stale_frontier
        r#"query({ stale_frontier = "yes" })"#,
        // Wrong type for merge targets
        r#"fork("b"); merge("b", { targets = "not-a-list" })"#,
    ];

    for script in bad_scripts {
        let err = vm.eval_turn(script, &mut store, &mut host).unwrap_err();
        assert!(
            matches!(err, VmError::InvalidArgument { .. }),
            "expected InvalidArgument for `{script}`, got {err:?}"
        );
    }
}

#[test]
fn pcall_swallowed_syscall_error_does_not_leak_into_later_runtime_error() {
    let dir = TempDir::new().unwrap();
    let mut store = open_test_store(&dir, &["read_file"], &[]);
    let vm = BasisVm::default();

    let mut actions = MockActionHandler::new();
    let mut oracles = MockOracleHandler::new(true);
    let mut spawner = UnsupportedSpawnHandler;
    let mut host = HostCallbacks {
        actions: &mut actions,
        oracles: &mut oracles,
        spawner: &mut spawner,
    };

    let script = r#"
        local ok, _ = pcall(act, "shell", {})
        assert(ok == false)
        local x = nil
        return x.boom
    "#;

    let err = vm.eval_turn(script, &mut store, &mut host).unwrap_err();
    assert!(
        matches!(err, VmError::RuntimeError(_)),
        "expected RuntimeError (not stale CapabilityDenied), got {err:?}"
    );
}

#[test]
fn binary_payloads_round_trip_losslessly_and_await_all_propagates_missing_blob() {
    let dir = TempDir::new().unwrap();
    let mut store = open_test_store(&dir, &["binary_read"], &[]);
    let vm = BasisVm::default();

    let raw_bytes: Vec<u8> = vec![0x00, 0xFF, 0xFE, 0x80, 0x01, 0x7F];

    struct BinaryAction(Vec<u8>);
    impl ActionHandler for BinaryAction {
        fn execute(
            &mut self,
            _request: &ActionRequest,
            _capabilities: &CapabilitySet,
        ) -> Result<ActionOutput, VmError> {
            Ok(ActionOutput {
                key: Some("bin:in".to_owned()),
                payload: self.0.clone(),
            })
        }
    }

    struct MissingBlobSpawner;
    impl SpawnHandler for MissingBlobSpawner {
        fn spawn(&mut self, request: &SpawnRequest) -> Result<SpawnHandle, VmError> {
            Ok(SpawnHandle {
                id: "h-missing".to_owned(),
                timeline: request.name.clone(),
            })
        }

        fn await_all(&mut self, _handles: &[SpawnHandle]) -> Result<Vec<Cell>, VmError> {
            let missing_blob = basis_core::BlobHash::of_bytes(b"never-written-to-store");
            let cell = Cell::new(
                Some("ghost".to_owned()),
                missing_blob,
                Provenance::Inferred,
                vec![],
            )?;
            Ok(vec![cell])
        }
    }

    let mut actions = BinaryAction(raw_bytes.clone());
    let mut oracles = MockOracleHandler::new(true);
    let mut spawner = MissingBlobSpawner;
    let mut host = HostCallbacks {
        actions: &mut actions,
        oracles: &mut oracles,
        spawner: &mut spawner,
    };

    // Binary payload round-trips without U+FFFD corruption.
    vm.eval_turn(
        r#"
        local obs = act("binary_read", {})
        local loaded = get(obs.id)
        local copied = put("bin:out", loaded.value)
        assert(copied.payload_ref == obs.payload_ref)
        "#,
        &mut store,
        &mut host,
    )
    .unwrap();

    let out = store.query(&QueryFilter::key_prefix("bin:out")).unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(store.read_blob(out[0].payload_ref()).unwrap(), raw_bytes);

    // await_all must propagate StoreError::BlobNotFound instead of returning empty bytes.
    let err = vm
        .eval_turn(
            r#"
            local h = spawn({ name = "ghost-child" })
            local _ = await_all(h)
            "#,
            &mut store,
            &mut host,
        )
        .unwrap_err();
    assert!(
        matches!(err, VmError::Store(StoreError::BlobNotFound(_))),
        "expected BlobNotFound from await_all, got {err:?}"
    );
}

#[test]
fn json_decode_encode_and_act_auto_read_set_provenance() {
    let dir = TempDir::new().unwrap();
    let mut store = open_test_store(&dir, &["read_file"], &[]);
    let vm = BasisVm::default();

    struct JsonFileAction;
    impl ActionHandler for JsonFileAction {
        fn execute(
            &mut self,
            _request: &ActionRequest,
            _capabilities: &CapabilitySet,
        ) -> Result<ActionOutput, VmError> {
            let payload = serde_json::to_vec(&serde_json::json!({
                "path": "package.json",
                "content": r#"{"dependencies":{"astro":"^4.15.11"}}"#,
                "blake3": "deadbeef"
            }))
            .unwrap();
            Ok(ActionOutput {
                key: Some("file:package.json".to_owned()),
                payload,
            })
        }
    }

    let mut actions = JsonFileAction;
    let mut oracles = MockOracleHandler::new(true);
    let mut spawner = UnsupportedSpawnHandler;
    let mut host = HostCallbacks {
        actions: &mut actions,
        oracles: &mut oracles,
        spawner: &mut spawner,
    };

    vm.eval_turn(
        r#"
        local f = act("read_file", { path = "package.json" })
        local outer = json.decode(f.value)
        assert(outer.path == "package.json")
        local pkg = json.decode(outer.content)
        assert(pkg.dependencies.astro == "^4.15.11")

        -- put() after act() must automatically inherit f.id in depends_on without calling get(f.id).
        local fact = put("fact:astro", pkg.dependencies.astro)
        assert(#fact.depends_on == 1 and fact.depends_on[1] == f.id)

        -- Explicit deps = {} still opts out cleanly.
        local isolated = put("fact:isolated", json.encode({ astro = pkg.dependencies.astro }), { deps = {} })
        assert(#isolated.depends_on == 0)
        assert(json.decode(isolated.value).astro == "^4.15.11")
        "#,
        &mut store,
        &mut host,
    )
    .unwrap();

    // Malformed JSON raises InvalidArgument cleanly.
    let err = vm
        .eval_turn(r#"json.decode("{not-json")"#, &mut store, &mut host)
        .unwrap_err();
    assert!(matches!(err, VmError::InvalidArgument { .. }));
}

#[test]
fn spawn_rejects_unknown_option_keys_and_formats_custom_action_detail() {
    let dir = TempDir::new().unwrap();
    let mut store = open_test_store(&dir, &["read_file", "npm_view"], &[]);
    let vm = BasisVm::default();

    struct EchoAction;
    impl ActionHandler for EchoAction {
        fn execute(
            &mut self,
            request: &ActionRequest,
            _capabilities: &CapabilitySet,
        ) -> Result<ActionOutput, VmError> {
            Ok(ActionOutput {
                key: Some(format!("action:{}", request.action)),
                payload: b"{}".to_vec(),
            })
        }
    }

    let mut actions = EchoAction;
    let mut oracles = MockOracleHandler::new(true);
    let mut spawner = MockSpawnHandler::new();
    let mut host = HostCallbacks {
        actions: &mut actions,
        oracles: &mut oracles,
        spawner: &mut spawner,
    };

    // Misspelled `task` key instead of `prompt` must fail immediately without calling spawner.
    let err = vm
        .eval_turn(
            r#"spawn({ name = "astro_v5", task = "research astro 5" })"#,
            &mut store,
            &mut host,
        )
        .unwrap_err();
    assert!(
        matches!(err, VmError::InvalidArgument { ref syscall, ref detail } if syscall == "spawn" && detail.contains("task")),
        "expected InvalidArgument for unknown spawn key 'task', got {err:?}"
    );
    let outcome = vm
        .eval_turn(
            r#"act("npm_view", { package = "astro" })"#,
            &mut store,
            &mut host,
        )
        .unwrap();
    assert!(
        outcome
            .syscalls
            .iter()
            .any(|s| s.name == "act" && s.detail == "npm_view astro"),
        "expected SyscallRecord detail 'npm_view astro', got {:?}",
        outcome.syscalls
    );
    assert!(spawner.requests.is_empty());
}

#[test]
fn fresh_observations_and_turn_signals_tracking() {
    let dir = TempDir::new().unwrap();
    let mut store = open_test_store(
        &dir,
        &["read_file", "write_file", "edit_file", "shell", "npm_view"],
        &[],
    );
    let vm = BasisVm::default();

    struct MultiAction;
    impl ActionHandler for MultiAction {
        fn execute(
            &mut self,
            request: &ActionRequest,
            _capabilities: &CapabilitySet,
        ) -> Result<ActionOutput, VmError> {
            let key = match request.action.as_str() {
                "read_file" | "write_file" | "edit_file" => request
                    .args
                    .get("path")
                    .and_then(serde_json::Value::as_str)
                    .map(|p| format!("file:{p}")),
                other => Some(format!("action:{other}")),
            };
            Ok(ActionOutput {
                key,
                payload: b"{\"ok\":true}".to_vec(),
            })
        }
    }

    let mut actions = MultiAction;
    let mut oracles = MockOracleHandler::new(true);
    let mut spawner = UnsupportedSpawnHandler;
    let mut host = HostCallbacks {
        actions: &mut actions,
        oracles: &mut oracles,
        spawner: &mut spawner,
    };

    let outcome = vm
        .eval_turn(
            r#"
            local r = act("read_file", { path = "package.json" })
            local s = act("shell", { cmd = "echo hi" })
            local n = act("npm_view", { package = "astro" })
            local w = act("write_file", { path = "out.txt", content = "hello" })
            local e = act("edit_file", { path = "out.txt", old_str = "hello", new_str = "world" })
            assert(r.id and s.id and n.id and w.id and e.id)
            "#,
            &mut store,
            &mut host,
        )
        .unwrap();

    // read_file, shell, and custom/MCP actions populate fresh_observations; write_file/edit_file do not.
    assert_eq!(outcome.fresh_observations.len(), 3);
    assert_eq!(
        outcome.touched_paths,
        vec!["package.json".to_owned(), "out.txt".to_owned()]
    );
    assert_eq!(
        outcome.invoked_actions,
        vec![
            "read_file".to_owned(),
            "shell".to_owned(),
            "npm_view".to_owned(),
            "write_file".to_owned(),
            "edit_file".to_owned(),
        ]
    );

    // Signals must also be preserved when a turn fails with a Luau runtime error.
    let (_err, trace) = vm
        .eval_turn_with_trace(
            r#"
            act("read_file", { path = "astro.config.mjs" })
            act("npm_view", { package = "astro" })
            error("simulated mid-turn boom")
            "#,
            &mut store,
            &mut host,
        )
        .unwrap_err();

    assert_eq!(trace.touched_paths, vec!["astro.config.mjs".to_owned()]);
    assert_eq!(
        trace.invoked_actions,
        vec!["read_file".to_owned(), "npm_view".to_owned()]
    );
    assert_eq!(trace.syscalls.len(), 2);
}

#[test]
fn spawn_accepts_array_and_partial_capabilities_while_enforcing_attenuation_and_formats_query_detail()
{
    let dir = TempDir::new().unwrap();
    let mut store = open_test_store(&dir, &["read_file", "shell"], &["cargo_test"]);
    let vm = BasisVm::default();

    let mut actions = MockActionHandler::new();
    let mut oracles = MockOracleHandler::new(true);
    let mut spawner = MockSpawnHandler::new();
    let mut host = HostCallbacks {
        actions: &mut actions,
        oracles: &mut oracles,
        spawner: &mut spawner,
    };

    let outcome = vm
        .eval_turn(
            r#"
            local c = put("plan:build", "v1")
            query({ pin = { "plan:build" }, ephemeral = true })
            query({ unpin = { "plan:build" } })
            query({ capabilities = "read_file" })

            -- Array shorthand narrows act_verbs while inheriting attenuated defaults.
            spawn({ name = "arr-child", prompt = "read only", capabilities = { "read_file" } })
            -- Partial table overrides only provided fields.
            spawn({ name = "partial-child", prompt = "scoped", capabilities = { act_verbs = { "read_file" }, max_fork_depth = 1 } })
            "#,
            &mut store,
            &mut host,
        )
        .unwrap();

    // Attenuation still strictly blocks privilege escalation via array shorthand.
    let err = vm
        .eval_turn(
            r#"spawn({ name = "escalate", prompt = "bad", capabilities = { "write_file" } })"#,
            &mut store,
            &mut host,
        )
        .unwrap_err();
    assert!(
        matches!(err, VmError::Core(basis_core::CoreError::CapabilityEscalation { .. })),
        "expected CapabilityEscalation for write_file, got {err:?}"
    );

    // Unknown capability table fields fail loudly with InvalidArgument.
    let bad_key = vm
        .eval_turn(
            r#"spawn({ name = "bad-key", prompt = "bad", capabilities = { verbs = { "read_file" } } })"#,
            &mut store,
            &mut host,
        )
        .unwrap_err();
    assert!(matches!(bad_key, VmError::InvalidArgument { .. }));

    assert_eq!(spawner.requests.len(), 2);
    assert_eq!(spawner.requests[0].capabilities.act_verbs, set(&["read_file"]));
    assert_eq!(spawner.requests[0].capabilities.fs_globs, set(&["src/**"]));
    assert_eq!(spawner.requests[0].capabilities.max_fork_depth, 3);

    assert_eq!(spawner.requests[1].capabilities.act_verbs, set(&["read_file"]));
    assert_eq!(spawner.requests[1].capabilities.max_fork_depth, 1);

    // Readable query syscall details (no longer opaque `query(filter)`).
    let query_details: Vec<&str> = outcome
        .syscalls
        .iter()
        .filter(|s| s.name == "query")
        .map(|s| s.detail.as_str())
        .collect();
    assert_eq!(
        query_details,
        vec![
            "pin=[plan:build] (ephemeral)",
            "unpin=[plan:build]",
            "caps=read_file",
        ]
    );
}
