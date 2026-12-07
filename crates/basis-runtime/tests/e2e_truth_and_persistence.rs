//! E2E Scope A — Truth Engine, Merge, Persistence & GC (`e2e.md` cases #1, #2, #3, #5, #7, #22, #23, #24, #27).

use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use basis_core::{Budget, BudgetLimits, CapabilitySet, Hash, Provenance, Timeline};
use basis_host::{ActionConfig, ApprovalPolicy, BasisConfig, OracleConfig, ShellSandboxMode};
use basis_runtime::{
    readonly_capabilities, AuditLog, BasisRuntime, LlmClient, LlmResponse, RenderedViewport,
    RuntimeConfig, RuntimeError, StepOutcome, TokenUsage,
};
use basis_store::{BasisStore, QueryFilter};
use basis_vm::VmConfig;
use tempfile::TempDir;

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn root_timeline(verbs: &[&str], oracles: &[&str], max_turns: u64) -> Timeline {
    Timeline::root(
        "main",
        CapabilitySet {
            fs_globs: set(&["**"]),
            act_verbs: set(verbs),
            oracles: set(oracles),
            network_hosts: set(&[]),
            max_fork_depth: 4,
        },
        Budget::new(BudgetLimits {
            max_tokens: 500_000,
            max_usd_cents: 1_000,
            max_wall_secs: 600,
            max_turns,
        }),
    )
    .unwrap()
}

struct ScriptedLlm {
    responses: Mutex<VecDeque<(String, TokenUsage)>>,
    seen: Mutex<Vec<RenderedViewport>>,
}

impl ScriptedLlm {
    fn new(scripts: Vec<&str>) -> Self {
        let default_usage = TokenUsage {
            input_tokens: 250,
            output_tokens: 60,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
        };
        Self::with_usage(
            scripts
                .into_iter()
                .map(|s| (s, default_usage))
                .collect(),
        )
    }

    fn with_usage(items: Vec<(&str, TokenUsage)>) -> Self {
        Self {
            responses: Mutex::new(
                items
                    .into_iter()
                    .map(|(s, u)| (s.to_owned(), u))
                    .collect(),
            ),
            seen: Mutex::new(Vec::new()),
        }
    }

    fn seen_viewports(&self) -> Vec<RenderedViewport> {
        self.seen.lock().unwrap().clone()
    }
}

impl LlmClient for ScriptedLlm {
    fn model(&self) -> &str {
        "claude-opus-5-5"
    }

    fn complete<'a>(
        &'a self,
        viewport: &'a RenderedViewport,
    ) -> Pin<Box<dyn Future<Output = Result<LlmResponse, RuntimeError>> + Send + 'a>> {
        self.seen.lock().unwrap().push(viewport.clone());
        let next = self.responses.lock().unwrap().pop_front();
        Box::pin(async move {
            let (raw_text, usage) =
                next.ok_or_else(|| RuntimeError::Config("mock LLM exhausted".to_owned()))?;
            Ok(LlmResponse {
                raw_text,
                usage,
                model: "claude-opus-5-5".to_owned(),
            })
        })
    }
}

/// E2E #1: Stateless Handoff & Prompt Cache Hit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_01_stateless_handoff_and_prompt_cache_hit() {
    let dir = TempDir::new().unwrap();
    let ws = dir.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("hello.txt"), "token=alpha-42\n").unwrap();

    let turn1 = r#"```lua
local f = act("read_file", { path = "hello.txt" })
local decoded = json.decode(f.value)
local token = string.match(decoded.content, "token=([%w%-]+)")
local s = put("summary:hello", token)
query({ pin = { "summary:hello" } })
```"#;
    let turn2 = r#"```lua
local s = peek("summary:hello")
assert(s ~= nil)
local tracked = get(s.id)
done(tracked.value)
```"#;

    let usage_t1 = TokenUsage {
        input_tokens: 1_200,
        output_tokens: 80,
        cache_creation_input_tokens: 1_000,
        cache_read_input_tokens: 0,
    };
    let usage_t2 = TokenUsage {
        input_tokens: 180,
        output_tokens: 40,
        cache_creation_input_tokens: 0,
        cache_read_input_tokens: 1_000,
    };

    let llm = Arc::new(ScriptedLlm::with_usage(vec![
        (turn1, usage_t1),
        (turn2, usage_t2),
    ]));
    let store_root = ws.join(".basis");
    let ro_root = Timeline::root(
        "main",
        readonly_capabilities(),
        Budget::new(BudgetLimits {
            max_tokens: 500_000,
            max_usd_cents: 1_000,
            max_wall_secs: 600,
            max_turns: 10,
        }),
    )
    .unwrap();

    let mut rt = BasisRuntime::open(
        RuntimeConfig {
            store_root: store_root.clone(),
            workspace_root: ws.clone(),
            config_base_dir: ws.clone(),
            projections_dir: None,
            basis_config: BasisConfig::default(),
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        ro_root,
        Arc::clone(&llm),
    )
    .unwrap();

    rt.submit_user_message("Read hello.txt and return the token")
        .unwrap();
    let out1 = rt.step_turn().await.unwrap();
    assert!(matches!(out1, StepOutcome::Continue { .. }));

    let out2 = rt.step_turn().await.unwrap();
    let done_cell = match out2 {
        StepOutcome::Done {
            summary,
            cell,
            usage,
            ..
        } => {
            assert_eq!(summary, "alpha-42");
            assert!(
                usage.cache_read_input_tokens > 0,
                "expected prompt cache hit on Turn 2"
            );
            cell
        }
        other => panic!("expected Done on Turn 2, got {other:?}"),
    };

    // Verify exact dependency lineage: file:hello.txt -> summary:hello -> done.
    let file_cell = rt.store().peek_by_key("file:hello.txt").unwrap();
    let summary_cell = rt.store().peek_by_key("summary:hello").unwrap();
    assert!(
        summary_cell.depends_on().contains(&file_cell.id()),
        "summary:hello must depend on file:hello.txt"
    );
    assert!(
        done_cell.depends_on().contains(&summary_cell.id()),
        "done cell must depend on summary:hello"
    );

    // Verify Turn 2 Viewport rendered `summary:hello` cleanly in Section 2 and audit log recorded both turns.
    let vps = llm.seen_viewports();
    assert_eq!(vps.len(), 2);
    assert!(vps[1].pinned_lenses.contains("summary:hello"));
    assert!(vps[1].pinned_lenses.contains("alpha-42"));
    assert!(vps[0].dynamic_state.contains("Sandbox: mode=readonly"));

    let audit = AuditLog::new(store_root.join("audit.jsonl")).read_all().unwrap();
    assert_eq!(audit.len(), 2);
    assert_eq!(audit[1].usage.cache_read_input_tokens, 1_000);
}

/// E2E #2: Write -> Staleness Cascade -> Oracle Verification.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_02_write_staleness_cascade_and_oracle_verification() {
    let dir = TempDir::new().unwrap();
    let ws = dir.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("answer.txt"), "answer=41\n").unwrap();

    let script_path = ws.join("check_answer.sh");
    let script_body = "#!/bin/sh\ngrep -q '^answer=42$' answer.txt\n";
    fs::write(&script_path, script_body).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let mut oracle_cfg = OracleConfig {
        command: vec!["sh".to_owned(), "check_answer.sh".to_owned()],
        script: Some(PathBuf::from("check_answer.sh")),
        pinned_hash: Hash::of(b"placeholder"),
        timeout_secs: 30,
    };
    oracle_cfg.pinned_hash = oracle_cfg.compute_hash(&ws).unwrap();

    let mut cfg = BasisConfig::default();
    cfg.actions.insert(
        "edit_file".to_owned(),
        ActionConfig {
            approval: ApprovalPolicy::Human,
            command: None,
            driver: None,
            description: None,
            timeout_secs: None,
            network: false,
            rules: Vec::new(),
        },
    );
    cfg.oracles.insert("check_answer".to_owned(), oracle_cfg);

    let turn1 = r#"```lua
local f = act("read_file", { path = "answer.txt" })
local before = put("claim:before", "answer=41")
query({ pin = { before.id } })
act("edit_file", { path = "answer.txt", old_str = "answer=41", new_str = "answer=42" })
```"#;

    let turn2 = r#"```lua
local before = peek("claim:before")
assert(before ~= nil and before.provenance == "Stale", "claim:before must be Stale")
local fresh = act("read_file", { path = "answer.txt" })
local after = put("claim:after", "answer=42")
local res = verify("check_answer", { target = after.id })
assert(res.passed, "oracle check_answer must pass")
assert(res.promoted_cell.provenance == "Verified")
done("verified-42")
```"#;

    let llm = Arc::new(ScriptedLlm::new(vec![turn1, turn2]));
    let mut rt = BasisRuntime::open(
        RuntimeConfig {
            store_root: ws.join(".basis"),
            workspace_root: ws.clone(),
            config_base_dir: ws.clone(),
            projections_dir: None,
            basis_config: cfg,
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        root_timeline(&["read_file", "edit_file"], &["check_answer"], 10),
        Arc::clone(&llm),
    )
    .unwrap();

    // Turn 1 pauses for human approval on edit_file, then approves and completes Continue.
    let out1 = rt.step_turn().await.unwrap();
    assert!(matches!(out1, StepOutcome::ApprovalRequired { ref action, .. } if action == "edit_file"));
    let out1_resumed = rt.approve_pending_action().unwrap();
    assert!(matches!(out1_resumed, StepOutcome::Continue { .. }));

    // Turn 2 confirms Stale, re-reads, verifies, and completes Done.
    let out2 = rt.step_turn().await.unwrap();
    assert!(matches!(out2, StepOutcome::Done { ref summary, .. } if summary == "verified-42"));

    let before = rt.store().peek_by_key("claim:before").unwrap();
    assert_eq!(before.provenance(), Provenance::Stale);
    assert!(before.receipt().is_none());

    let after = rt.store().peek_by_key("claim:after").unwrap();
    assert_eq!(after.provenance(), Provenance::Verified);
    let receipt = after.receipt().expect("Verified cell must carry Receipt");
    assert_eq!(receipt.oracle, "check_answer");

    assert_eq!(fs::read_to_string(ws.join("answer.txt")).unwrap(), "answer=42\n");
}

/// E2E #3: External Disk Drift & `peek()` Isolation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_03_external_disk_drift_and_peek_isolation() {
    let dir = TempDir::new().unwrap();
    let ws = dir.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("config.txt"), "v=1\n").unwrap();
    fs::write(ws.join("ref.txt"), "notes\n").unwrap();

    // Note: since `act()` auto-registers into the turn read set, we isolate `claim:ref`
    // via `peek()` on a separate turn (or explicit deps) to match exact `peek()` semantics:
    // Turn 1 observes both files; Turn 2 reads config.txt via `get()` (tracked) and ref.txt
    // via `peek()` (untracked), creates `claim:config` (depends on config.txt) and `claim:ref`
    // (untracked by `peek()`), pins both, and replies "ready".
    let turn1 = r#"```lua
local c = act("read_file", { path = "config.txt" })
local r = act("read_file", { path = "ref.txt" })
query({ pin = { c.id, r.id } })
```"#;
    let turn2 = r#"```lua
local r_peek = peek("file:ref.txt")
assert(r_peek ~= nil)
local claim_ref = put("claim:ref", "from-ref-peek")
assert(#claim_ref.depends_on == 0, "peek() must NOT add dependencies")

local c_peek = peek("file:config.txt")
local c_tracked = get(c_peek.id)
local claim_cfg = put("claim:config", "from-config-get")
assert(#claim_cfg.depends_on == 1 and claim_cfg.depends_on[1] == c_tracked.id)

query({ pin = { "claim:config", "claim:ref" } })
reply("ready")
```"#;
    let turn3 = r#"```lua
local cc = peek("claim:config")
local cr = peek("claim:ref")
done(cc.provenance .. ":" .. cr.provenance)
```"#;

    let llm = Arc::new(ScriptedLlm::new(vec![turn1, turn2, turn3]));
    let mut rt = BasisRuntime::open(
        RuntimeConfig {
            store_root: ws.join(".basis"),
            workspace_root: ws.clone(),
            config_base_dir: ws.clone(),
            projections_dir: None,
            basis_config: BasisConfig::default(),
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        root_timeline(&["read_file"], &[], 10),
        Arc::clone(&llm),
    )
    .unwrap();

    assert!(matches!(rt.step_turn().await.unwrap(), StepOutcome::Continue { .. }));
    assert!(matches!(rt.step_turn().await.unwrap(), StepOutcome::Reply { .. }));

    // Out-of-band external disk edits before the next turn.
    fs::write(ws.join("config.txt"), "v=2\n").unwrap();
    fs::write(ws.join("ref.txt"), "notes2\n").unwrap();

    let out3 = rt.step_turn().await.unwrap();
    match out3 {
        StepOutcome::Done { summary, .. } => {
            assert_eq!(summary, "Stale:Inferred");
        }
        other => panic!("expected Done with Stale:Inferred, got {other:?}"),
    }

    assert_eq!(rt.store().peek_by_key("claim:config").unwrap().provenance(), Provenance::Stale);
    assert_eq!(rt.store().peek_by_key("claim:ref").unwrap().provenance(), Provenance::Inferred);
}

/// E2E #5: Fork Epitaph (Amnesia Loop Check).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_05_fork_epitaph_amnesia_loop_check() {
    let dir = TempDir::new().unwrap();
    let ws = dir.path().join("ws");
    fs::create_dir_all(&ws).unwrap();

    let turn1 = r#"```lua
fork("exp")
checkout("exp")
act("write_file", { path = "junk.txt", content = "dead-end artifact" })
checkout("main")
drop_timeline("exp", "approach X fails constraint Y")
```"#;
    let turn2 = r#"```lua
local ep = peek("dead_end:exp")
assert(ep ~= nil, "dead_end:exp must exist on main")
done("Abandoned exp because: " .. ep.value)
```"#;

    let llm = Arc::new(ScriptedLlm::new(vec![turn1, turn2]));
    let mut rt = BasisRuntime::open(
        RuntimeConfig {
            store_root: ws.join(".basis"),
            workspace_root: ws.clone(),
            config_base_dir: ws.clone(),
            projections_dir: None,
            basis_config: BasisConfig::default(),
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        root_timeline(&["read_file", "write_file"], &[], 10),
        Arc::clone(&llm),
    )
    .unwrap();

    assert!(matches!(rt.step_turn().await.unwrap(), StepOutcome::Continue { .. }));
    let out2 = rt.step_turn().await.unwrap();
    match out2 {
        StepOutcome::Done { summary, .. } => {
            assert!(
                summary.contains("approach X fails constraint Y"),
                "Turn 2 must cite epitaph reason, got '{summary}'"
            );
        }
        other => panic!("expected Done on Turn 2, got {other:?}"),
    }

    let epitaph = rt.store().peek_by_key("dead_end:exp").unwrap();
    let payload = rt.store().read_blob(epitaph.payload_ref()).unwrap();
    assert_eq!(payload, b"approach X fails constraint Y");
    assert!(
        !ws.join("junk.txt").exists(),
        "junk.txt from abandoned fork must not exist in main workspace"
    );

    // Also confirm dead_end:exp surfaced in Turn 2's Available Store Keys index without chat history.
    let vps = llm.seen_viewports();
    assert!(vps[1].dynamic_state.contains("dead_end:exp"));
}

/// E2E #7: 3-Way Merge Conflict Detection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_07_three_way_merge_conflict_detection() {
    let dir = TempDir::new().unwrap();
    let ws = dir.path().join("ws");
    fs::create_dir_all(&ws).unwrap();

    let ok_script = ws.join("always_ok.sh");
    let body = "#!/bin/sh\nexit 0\n";
    fs::write(&ok_script, body).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&ok_script, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let mut ok_oracle = OracleConfig {
        command: vec!["sh".to_owned(), "always_ok.sh".to_owned()],
        script: Some(PathBuf::from("always_ok.sh")),
        pinned_hash: Hash::of(b"placeholder"),
        timeout_secs: 15,
    };
    ok_oracle.pinned_hash = ok_oracle.compute_hash(&ws).unwrap();

    let mut cfg = BasisConfig::default();
    cfg.oracles.insert("ok".to_owned(), ok_oracle);

    let turn1 = r#"```lua
local base = put("config:mode", "v1")
verify("ok", { target = base.id })

fork("branch_a")
fork("branch_b")

checkout("branch_a")
local a = put("config:mode", "v2_a")
local va = verify("ok", { target = a.id })
assert(va.passed)

checkout("branch_b")
local b = put("config:mode", "v2_b")
local vb = verify("ok", { target = b.id })
assert(vb.passed)

checkout("main")
merge("branch_a")

local ok_merge, err_msg = pcall(function()
    merge("branch_b")
end)
assert(not ok_merge, "second merge must fail with 3-way conflict")
done(tostring(err_msg))
```"#;

    let llm = Arc::new(ScriptedLlm::new(vec![turn1]));
    let mut rt = BasisRuntime::open(
        RuntimeConfig {
            store_root: ws.join(".basis"),
            workspace_root: ws.clone(),
            config_base_dir: ws.clone(),
            projections_dir: None,
            basis_config: cfg,
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        root_timeline(&["read_file"], &["ok"], 10),
        Arc::clone(&llm),
    )
    .unwrap();

    let out = rt.step_turn().await.unwrap();
    match out {
        StepOutcome::Done { summary, .. } => {
            assert!(
                summary.to_ascii_lowercase().contains("conflict")
                    && summary.contains("config:mode"),
                "expected typed 3-way conflict error mentioning config:mode, got '{summary}'"
            );
        }
        other => panic!("expected Done reporting 3-way conflict, got {other:?}"),
    }

    // Confirm branch_a's "v2_a" landed on main and was NOT overwritten by "v2_b".
    let main_cells = rt.store().query(&QueryFilter::key_prefix("config:mode")).unwrap();
    let values: Vec<String> = main_cells
        .iter()
        .map(|c| String::from_utf8_lossy(&rt.store().read_blob(c.payload_ref()).unwrap()).into_owned())
        .collect();
    assert!(values.contains(&"v2_a".to_owned()));
    assert!(!values.contains(&"v2_b".to_owned()));
}

/// E2E #22: Store Persistence & Process Restart Recovery.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_22_store_persistence_and_process_restart_recovery() {
    let dir = TempDir::new().unwrap();
    let ws = dir.path().join("ws");
    let store_root = ws.join(".basis");
    fs::create_dir_all(&ws).unwrap();

    let usage_t1 = TokenUsage {
        input_tokens: 400,
        output_tokens: 100,
        cache_creation_input_tokens: 0,
        cache_read_input_tokens: 0,
    };
    let usage_t2 = TokenUsage {
        input_tokens: 200,
        output_tokens: 50,
        cache_creation_input_tokens: 0,
        cache_read_input_tokens: 300,
    };

    // Process 1: create and pin `plan:build`, debit Turn 1 tokens, then drop runtime completely.
    {
        let turn1 = r#"```lua
put("plan:build", "cargo build --release")
query({ pin = { "plan:build" } })
reply("saved plan")
```"#;
        let llm1 = Arc::new(ScriptedLlm::with_usage(vec![(turn1, usage_t1)]));
        let mut rt1 = BasisRuntime::open(
            RuntimeConfig {
                store_root: store_root.clone(),
                workspace_root: ws.clone(),
                config_base_dir: ws.clone(),
                projections_dir: None,
                basis_config: BasisConfig::default(),
                vm_config: VmConfig::default(),
                sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
            },
            root_timeline(&["read_file"], &[], 10),
            llm1,
        )
        .unwrap();

        rt1.submit_user_message("Create build plan").unwrap();
        assert!(matches!(rt1.step_turn().await.unwrap(), StepOutcome::Reply { .. }));
        assert_eq!(rt1.budget().spent_tokens(), usage_t1.total_tokens());
    }

    // Process 2: reopen from disk in a brand-new BasisRuntime instance and run Turn 2.
    {
        let turn2 = r#"```lua
local p = peek("plan:build")
assert(p ~= nil and p.value == "cargo build --release")
done("resumed:" .. p.value)
```"#;
        let llm2 = Arc::new(ScriptedLlm::with_usage(vec![(turn2, usage_t2)]));
        let mut rt2 = BasisRuntime::open(
            RuntimeConfig {
                store_root: store_root.clone(),
                workspace_root: ws.clone(),
                config_base_dir: ws.clone(),
                projections_dir: None,
                basis_config: BasisConfig::default(),
                vm_config: VmConfig::default(),
                sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
            },
            root_timeline(&["read_file"], &[], 10),
            Arc::clone(&llm2),
        )
        .unwrap();

        // Budget spend from Turn 1 must be restored before Turn 2 even starts.
        assert_eq!(rt2.budget().spent_tokens(), usage_t1.total_tokens());
        assert_eq!(rt2.budget().spent_turns(), 1);

        let out2 = rt2.step_turn().await.unwrap();
        assert!(matches!(
            out2,
            StepOutcome::Done { ref summary, .. } if summary == "resumed:cargo build --release"
        ));

        // Turn 2's Viewport must still contain `plan:build` after restart.
        let vps = llm2.seen_viewports();
        assert_eq!(vps.len(), 1);
        assert!(
            vps[0].pinned_lenses.contains("plan:build")
                && vps[0].pinned_lenses.contains("cargo build --release"),
            "persisted pin must survive restart, got:\n{}",
            vps[0].pinned_lenses
        );

        // Cumulative spend reflects Turn 1 + Turn 2.
        assert_eq!(
            rt2.budget().spent_tokens(),
            usage_t1.total_tokens() + usage_t2.total_tokens()
        );
        assert_eq!(rt2.budget().spent_turns(), 2);

        // Audit log shows both turns contiguously (turn 1 then turn 2).
        let entries = AuditLog::new(store_root.join("audit.jsonl")).read_all().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].turn, 1);
        assert_eq!(entries[1].turn, 2);
    }
}

/// E2E #23: Garbage Collection (`gc`) Preserving Audit Snapshots.
#[test]
fn e2e_23_garbage_collection_preserving_audit_snapshots() {
    let dir = TempDir::new().unwrap();
    let store_root = dir.path().join(".basis");

    let mut store = BasisStore::open_with_root(
        &store_root,
        root_timeline(&["read_file"], &[], 10),
    )
    .unwrap();

    // Active cell on main.
    let active = store.put(Some("active:keep".to_owned()), b"live-active-blob").unwrap();

    // Fork 1: create an older blob, pin an audit snapshot referencing it, then drop the fork.
    store.fork("audited-branch").unwrap();
    store.checkout("audited-branch").unwrap();
    let audited_cell = store
        .put(Some("audit:old".to_owned()), b"historical-audited-blob-payload")
        .unwrap();
    store.pin_audit_snapshot("audit-pin-1").unwrap();
    store.checkout("main").unwrap();
    store.drop_timeline("audited-branch").unwrap();

    // Fork 2: create 5 unpinned orphan cells and drop the fork without merging or pinning.
    store.fork("orphan-branch").unwrap();
    store.checkout("orphan-branch").unwrap();
    let mut orphan_blobs = Vec::new();
    for i in 0..5 {
        let payload = format!("unpinned-orphan-payload-{i}");
        let cell = store
            .put(Some(format!("orphan:{i}")), payload.as_bytes())
            .unwrap();
        orphan_blobs.push(cell.payload_ref());
    }
    store.checkout("main").unwrap();
    store.drop_timeline("orphan-branch").unwrap();

    // Run GC.
    let report = store.gc().unwrap();
    assert_eq!(report.swept_blobs, 5);
    assert_eq!(report.swept_cells, 5);

    // Every unreferenced orphan blob is removed from <root>/blobs/.
    for blob in &orphan_blobs {
        assert!(
            store.read_blob(*blob).is_err(),
            "orphan blob {blob} should have been swept by gc()"
        );
    }

    // Active cell and pinned audit snapshot blob remain intact and readable.
    assert_eq!(store.read_blob(active.payload_ref()).unwrap(), b"live-active-blob");
    assert_eq!(
        store.read_blob(audited_cell.payload_ref()).unwrap(),
        b"historical-audited-blob-payload"
    );
}

/// E2E #24: Explicit `put()` Dependencies Override.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_24_explicit_put_dependencies_override() {
    let dir = TempDir::new().unwrap();
    let ws = dir.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("a.txt"), "alpha=1\n").unwrap();
    fs::write(ws.join("b.txt"), "beta=1\n").unwrap();

    let turn1 = r#"```lua
local a = act("read_file", { path = "a.txt" })
local b = act("read_file", { path = "b.txt" })
local ga = get(a.id)
local gb = get(b.id)
local claim = put("claim:a_only", "derived from a", { deps = { ga.id } })
assert(#claim.depends_on == 1 and claim.depends_on[1] == ga.id)
assert(gb.id ~= ga.id)
```"#;

    let turn2 = r#"```lua
act("edit_file", { path = "b.txt", old_str = "beta=1", new_str = "beta=2" })
```"#;

    let turn3 = r#"```lua
local claim = peek("claim:a_only")
done(claim.provenance)
```"#;

    let llm = Arc::new(ScriptedLlm::new(vec![turn1, turn2, turn3]));
    let mut rt = BasisRuntime::open(
        RuntimeConfig {
            store_root: ws.join(".basis"),
            workspace_root: ws.clone(),
            config_base_dir: ws.clone(),
            projections_dir: None,
            basis_config: BasisConfig::default(),
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        root_timeline(&["read_file", "edit_file"], &[], 10),
        Arc::clone(&llm),
    )
    .unwrap();

    assert!(matches!(rt.step_turn().await.unwrap(), StepOutcome::Continue { .. }));
    assert!(matches!(rt.step_turn().await.unwrap(), StepOutcome::Continue { .. }));
    let out3 = rt.step_turn().await.unwrap();
    assert!(matches!(out3, StepOutcome::Done { ref summary, .. } if summary == "Inferred"));
    assert_eq!(
        rt.store().peek_by_key("claim:a_only").unwrap().provenance(),
        Provenance::Inferred
    );
}

/// E2E #27: Transitive Multi-Hop Staleness Cascade (A -> B -> C).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_27_transitive_multi_hop_staleness_cascade() {
    let dir = TempDir::new().unwrap();
    let ws = dir.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("spec.txt"), "v=1\n").unwrap();

    let turn1 = r#"```lua
local a = act("read_file", { path = "spec.txt" })
local b = put("summary:spec", "summary of v=1", { deps = { a.id } })
local b_tracked = get(b.id)
local c = put("plan:impl", "impl plan for v=1", { deps = { b_tracked.id } })
assert(#c.depends_on == 1 and c.depends_on[1] == b.id)
act("edit_file", { path = "spec.txt", old_str = "v=1", new_str = "v=2" })
```"#;

    let turn2 = r#"```lua
local b = peek("summary:spec")
local c = peek("plan:impl")
done(b.provenance .. ":" .. c.provenance)
```"#;

    let llm = Arc::new(ScriptedLlm::new(vec![turn1, turn2]));
    let mut rt = BasisRuntime::open(
        RuntimeConfig {
            store_root: ws.join(".basis"),
            workspace_root: ws.clone(),
            config_base_dir: ws.clone(),
            projections_dir: None,
            basis_config: BasisConfig::default(),
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        root_timeline(&["read_file", "edit_file"], &[], 10),
        Arc::clone(&llm),
    )
    .unwrap();

    assert!(matches!(rt.step_turn().await.unwrap(), StepOutcome::Continue { .. }));
    let out2 = rt.step_turn().await.unwrap();
    assert!(matches!(out2, StepOutcome::Done { ref summary, .. } if summary == "Stale:Stale"));

    assert_eq!(rt.store().peek_by_key("summary:spec").unwrap().provenance(), Provenance::Stale);
    assert_eq!(rt.store().peek_by_key("plan:impl").unwrap().provenance(), Provenance::Stale);
}
