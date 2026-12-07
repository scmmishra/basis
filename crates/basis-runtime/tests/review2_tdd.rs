//! TDD regression suite for verified bugs from `review2.md`.
//!
//! Written test-first to reproduce each bug RED, then turn GREEN after fixing:
//! - #7 & #16: Multi-gate human approval infinite loop, args binding, and `pcall` bypass
//! - #10: Spawned child store reuse privilege escalation & double-billing
//! - #34: Overflow Manifest `unpin` syscall recovery
//! - #8: Sequential default-budget `spawn()` in the same turn
//! - #4 & #19: Zero-copy `--readonly` sessions, live disk visibility, and ephemeral `checkout()`
//! - #22 & #33: Case-insensitive & symlink `.basis/` jail + MCP subprocess env scrubbing
//! - #9, #20, #21, #17: Cross-session fork resume/drop, missing-overlay errors, and budget-exceeded audit
//! - #3: Luau `merge()` applying overlay file edits so merged verified cells don't stale immediately

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::future::Future;
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};

use basis_core::{Budget, BudgetLimits, CapabilitySet, CoreError, Provenance, Timeline};
use basis_host::{
    ActionConfig, ApprovalPolicy, BasisConfig, HostError, McpServerConfig, OracleConfig,
    ShellSandboxMode,
};
use basis_runtime::{
    readonly_capabilities, BasisRuntime, LlmClient, LlmResponse, RenderedViewport, RuntimeConfig,
    RuntimeError, StepOutcome, TokenUsage,
};
use basis_store::{BasisStore, QueryFilter};
use basis_vm::VmConfig;
use tempfile::TempDir;

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn root_timeline(verbs: &[&str], oracles: &[&str], max_tokens: u64, max_turns: u64) -> Timeline {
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
            max_tokens,
            max_usd_cents: 500,
            max_wall_secs: 600,
            max_turns,
        }),
    )
    .unwrap()
}

struct ScriptedLlm {
    responses: Mutex<VecDeque<LlmResponse>>,
    seen_viewports: Mutex<Vec<RenderedViewport>>,
}

impl ScriptedLlm {
    fn new(scripts: Vec<&str>) -> Self {
        let queue = scripts
            .into_iter()
            .map(|s| LlmResponse {
                raw_text: s.to_owned(),
                usage: TokenUsage {
                    input_tokens: 100,
                    output_tokens: 50,
                    cache_creation_input_tokens: 250,
                    cache_read_input_tokens: 0,
                },
                model: "claude-opus-5-5".to_owned(),
            })
            .collect();
        Self {
            responses: Mutex::new(queue),
            seen_viewports: Mutex::new(Vec::new()),
        }
    }

    fn seen_viewports(&self) -> Vec<RenderedViewport> {
        self.seen_viewports.lock().unwrap().clone()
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
        self.seen_viewports.lock().unwrap().push(viewport.clone());
        let next = self.responses.lock().unwrap().pop_front();
        Box::pin(async move {
            next.ok_or_else(|| RuntimeError::Config("mock LLM queue exhausted".to_owned()))
        })
    }
}

struct RoutedScriptedLlm {
    parent_scripts: Mutex<VecDeque<String>>,
    child_scripts: Mutex<BTreeMap<String, VecDeque<String>>>,
}

impl RoutedScriptedLlm {
    fn new(parent_scripts: Vec<&str>, child_scripts: Vec<(&str, Vec<&str>)>) -> Self {
        let mut map = BTreeMap::new();
        for (k, v) in child_scripts {
            map.insert(
                k.to_owned(),
                v.into_iter().map(ToOwned::to_owned).collect::<VecDeque<_>>(),
            );
        }
        Self {
            parent_scripts: Mutex::new(
                parent_scripts.into_iter().map(ToOwned::to_owned).collect(),
            ),
            child_scripts: Mutex::new(map),
        }
    }
}

impl LlmClient for RoutedScriptedLlm {
    fn model(&self) -> &str {
        "claude-opus-5-5"
    }

    fn complete<'a>(
        &'a self,
        viewport: &'a RenderedViewport,
    ) -> Pin<Box<dyn Future<Output = Result<LlmResponse, RuntimeError>> + Send + 'a>> {
        let active_line = viewport
            .dynamic_state
            .lines()
            .find_map(|l| l.strip_prefix("Active Timeline: "))
            .unwrap_or("main");
        let timeline_name = active_line.split_whitespace().next().unwrap_or("main");

        let script = if timeline_name == "main" {
            self.parent_scripts.lock().unwrap().pop_front()
        } else {
            self.child_scripts
                .lock()
                .unwrap()
                .get_mut(timeline_name)
                .and_then(VecDeque::pop_front)
        };

        Box::pin(async move {
            let raw_text = script.ok_or_else(|| {
                RuntimeError::Config(format!("no script queued for timeline '{timeline_name}'"))
            })?;
            Ok(LlmResponse {
                raw_text,
                usage: TokenUsage {
                    input_tokens: 100,
                    output_tokens: 50,
                    cache_creation_input_tokens: 250,
                    cache_read_input_tokens: 0,
                },
                model: "claude-opus-5-5".to_owned(),
            })
        })
    }
}

// ---------------------------------------------------------------------------
// #7 & #16: Multi-gate human approval + args binding + pcall sticky approval
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tdd_multi_gate_approval_and_pcall_sticky_approval() {
    let dir = TempDir::new().unwrap();
    let workspace = dir.path().join("workspace");
    let store_dir = workspace.join(".basis");
    fs::create_dir_all(&workspace).unwrap();

    let mut config = BasisConfig::default();
    config.actions.insert(
        "write_file".to_owned(),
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
    config.actions.insert(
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

    // Turn 1: two different gated actions (write_file + edit_file)
    let turn1 = r#"```lua
act("write_file", { path = "a.txt", content = "hello" })
act("edit_file", { path = "a.txt", old_str = "hello", new_str = "world" })
done("multi-gate-ok")
```"#;

    // Turn 2: two calls to the same gated action with different args
    let turn2 = r#"```lua
act("write_file", { path = "x.txt", content = "one" })
act("write_file", { path = "y.txt", content = "two" })
done("same-verb-two-args-ok")
```"#;

    // Turn 3: guest tries to swallow ApprovalRequired inside pcall()
    let turn3 = r#"```lua
local ok, _ = pcall(act, "write_file", { path = "sneaky.txt", content = "nope" })
done("pcall-ok=" .. tostring(ok))
```"#;

    let llm = Arc::new(ScriptedLlm::new(vec![turn1, turn2, turn3]));
    let mut rt = BasisRuntime::open(
        RuntimeConfig {
            store_root: store_dir,
            workspace_root: workspace.clone(),
            config_base_dir: workspace.clone(),
            projections_dir: None,
            basis_config: config,
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        root_timeline(&["read_file", "write_file", "edit_file"], &[], 100_000, 20),
        llm,
    )
    .unwrap();

    // --- Subtest A: write_file + edit_file in one script ---
    let out1 = rt.step_turn().await.unwrap();
    match out1 {
        StepOutcome::ApprovalRequired { action, .. } => assert_eq!(action, "write_file"),
        other => panic!("expected first ApprovalRequired(write_file), got {other:?}"),
    }

    let out1b = rt.approve_pending_action().unwrap();
    match out1b {
        StepOutcome::ApprovalRequired { action, .. } => assert_eq!(action, "edit_file"),
        other => panic!("expected second ApprovalRequired(edit_file), got {other:?}"),
    }

    let out1c = rt.approve_pending_action().unwrap();
    match out1c {
        StepOutcome::Done { summary, .. } => assert_eq!(summary, "multi-gate-ok"),
        other => panic!("expected Done after both approvals, got {other:?}"),
    }
    assert_eq!(fs::read_to_string(workspace.join("a.txt")).unwrap(), "world");

    // --- Subtest B: two write_file calls with different args ---
    let out2 = rt.step_turn().await.unwrap();
    match out2 {
        StepOutcome::ApprovalRequired { action, args, .. } => {
            assert_eq!(action, "write_file");
            assert_eq!(args["path"], "x.txt");
        }
        other => panic!("expected ApprovalRequired for x.txt, got {other:?}"),
    }
    let out2b = rt.approve_pending_action().unwrap();
    match out2b {
        StepOutcome::ApprovalRequired { action, args, .. } => {
            assert_eq!(action, "write_file");
            assert_eq!(args["path"], "y.txt");
        }
        other => panic!("expected ApprovalRequired for y.txt, got {other:?}"),
    }
    let out2c = rt.approve_pending_action().unwrap();
    match out2c {
        StepOutcome::Done { summary, .. } => assert_eq!(summary, "same-verb-two-args-ok"),
        other => panic!("expected Done after both write_file approvals, got {other:?}"),
    }
    assert_eq!(fs::read_to_string(workspace.join("x.txt")).unwrap(), "one");
    assert_eq!(fs::read_to_string(workspace.join("y.txt")).unwrap(), "two");

    // --- Subtest C: pcall(act, ...) must NOT swallow ApprovalRequired ---
    let out3 = rt.step_turn().await.unwrap();
    match out3 {
        StepOutcome::ApprovalRequired { action, args, .. } => {
            assert_eq!(action, "write_file");
            assert_eq!(args["path"], "sneaky.txt");
        }
        other => panic!("pcall must not swallow ApprovalRequired; got {other:?}"),
    }
    rt.reject_pending_action("no sneaky writes").unwrap();
    assert!(!workspace.join("sneaky.txt").exists());
}

// ---------------------------------------------------------------------------
// #10: Spawned child name reuse isolates store caps & avoids double-billing
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tdd_spawn_name_reuse_isolates_child_store_caps_and_budget() {
    let dir = TempDir::new().unwrap();
    let workspace = dir.path().join("workspace");
    let store_dir = workspace.join(".basis");
    fs::create_dir_all(&workspace).unwrap();
    fs::write(workspace.join("note.txt"), "hello").unwrap();

    let parent_turn1 = r#"```lua
local h = spawn({
    name = "worker",
    capabilities = {
        fs_globs = { "**" },
        act_verbs = { "read_file", "write_file" },
        oracles = {},
        network_hosts = {},
        max_fork_depth = 1,
    },
    budget = {
        max_tokens = 2000,
        max_usd_cents = 50,
        max_wall_secs = 60,
        max_turns = 2,
    },
    prompt = "run 1",
})
local r = await_all(h)
reply("run1=" .. r.value)
```"#;

    let parent_turn2 = r#"```lua
local h = spawn({
    name = "worker",
    capabilities = {
        fs_globs = { "**" },
        act_verbs = { "read_file" },
        oracles = {},
        network_hosts = {},
        max_fork_depth = 1,
    },
    budget = {
        max_tokens = 2000,
        max_usd_cents = 50,
        max_wall_secs = 60,
        max_turns = 2,
    },
    prompt = "run 2",
})
local r = await_all(h)
done("run2=" .. r.value)
```"#;

    let child_run1 = r#"```lua
act("write_file", { path = "first.txt", content = "ok" })
done("wrote-first")
```"#;

    let child_run2 = r#"```lua
local ok, _ = pcall(act, "write_file", { path = "escalated.txt", content = "pwn" })
done("write_allowed=" .. tostring(ok))
```"#;

    let llm = Arc::new(RoutedScriptedLlm::new(
        vec![parent_turn1, parent_turn2],
        vec![("worker", vec![child_run1, child_run2])],
    ));

    let mut rt = BasisRuntime::open(
        RuntimeConfig {
            store_root: store_dir,
            workspace_root: workspace.clone(),
            config_base_dir: workspace.clone(),
            projections_dir: None,
            basis_config: BasisConfig::default(),
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        root_timeline(&["read_file", "write_file"], &[], 100_000, 20),
        llm,
    )
    .unwrap();

    let out1 = rt.step_turn().await.unwrap();
    assert!(matches!(out1, StepOutcome::Reply { .. }));
    assert_eq!(rt.budget().spent_turns(), 2); // 1 parent + 1 child

    let out2 = rt.step_turn().await.unwrap();
    match out2 {
        StepOutcome::Done { summary, .. } => {
            assert_eq!(
                summary, "run2=write_allowed=false",
                "reused child name must enforce new attenuated capabilities"
            );
        }
        other => panic!("expected Done, got {other:?}"),
    }

    // Total turns = 2 parent turns + 1 child1 turn + 1 child2 turn = 4 (NOT 5 from double-billing).
    assert_eq!(
        rt.budget().spent_turns(),
        4,
        "child 2 must not double-bill child 1's prior turns"
    );
}

// ---------------------------------------------------------------------------
// #34: Overflow Manifest `unpin` syscall recovers Viewport
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tdd_overflow_manifest_unpin_syscall_recovers_viewport() {
    let dir = TempDir::new().unwrap();
    let workspace = dir.path().join("workspace");
    let store_dir = workspace.join(".basis");
    fs::create_dir_all(&workspace).unwrap();

    let mut config = BasisConfig::default();
    config.llm.viewport_token_budget = 64;

    let turn1 = r#"```lua
local big = put("doc:huge", string.rep("A", 600))
query({ pin = { big.id } })
reply("pinned")
```"#;

    let turn2 = r#"```lua
local cells = query({ key_prefix = "doc:huge" })
assert(#cells == 1)
query({ unpin = { cells[1].id } })
reply("unpinned")
```"#;

    let turn3 = r#"```lua
done("recovered")
```"#;

    let llm = Arc::new(ScriptedLlm::new(vec![turn1, turn2, turn3]));
    let mut rt = BasisRuntime::open(
        RuntimeConfig {
            store_root: store_dir,
            workspace_root: workspace.clone(),
            config_base_dir: workspace,
            projections_dir: None,
            basis_config: config,
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        root_timeline(&["read_file"], &[], 100_000, 10),
        Arc::clone(&llm),
    )
    .unwrap();

    assert!(matches!(rt.step_turn().await.unwrap(), StepOutcome::Reply { .. }));
    assert!(matches!(rt.step_turn().await.unwrap(), StepOutcome::Reply { .. }));
    assert!(matches!(rt.step_turn().await.unwrap(), StepOutcome::Done { .. }));

    let vps = llm.seen_viewports();
    assert_eq!(vps.len(), 3);
    assert!(!vps[0].is_overflow);
    assert!(vps[1].is_overflow, "Turn 2 should see Overflow Manifest");
    assert!(
        !vps[2].is_overflow,
        "Turn 3 should recover from Overflow Manifest after query({{ unpin = ... }})"
    );
}

// ---------------------------------------------------------------------------
// #8: Sequential default-budget `spawn()` in the same turn
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tdd_sequential_default_budget_spawns_same_turn() {
    let dir = TempDir::new().unwrap();
    let workspace = dir.path().join("workspace");
    let store_dir = workspace.join(".basis");
    fs::create_dir_all(&workspace).unwrap();

    let parent = r#"```lua
local h1 = spawn({ name = "seq-1", prompt = "first" })
local r1 = await_all(h1)
local h2 = spawn({ name = "seq-2", prompt = "second" })
local r2 = await_all(h2)
done(r1.value .. "+" .. r2.value)
```"#;

    let c1 = r#"```lua
done("one")
```"#;
    let c2 = r#"```lua
done("two")
```"#;

    let llm = Arc::new(RoutedScriptedLlm::new(
        vec![parent],
        vec![("seq-1", vec![c1]), ("seq-2", vec![c2])],
    ));

    let mut rt = BasisRuntime::open(
        RuntimeConfig {
            store_root: store_dir,
            workspace_root: workspace.clone(),
            config_base_dir: workspace,
            projections_dir: None,
            basis_config: BasisConfig::default(),
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        root_timeline(&["read_file"], &[], 10_000, 10),
        llm,
    )
    .unwrap();

    let out = rt.step_turn().await.unwrap();
    match out {
        StepOutcome::Done { summary, .. } => assert_eq!(summary, "one+two"),
        other => panic!("expected Done('one+two'), got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// #4 & #19: Zero-copy readonly session, live disk visibility, ephemeral checkout
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tdd_readonly_zero_copy_live_drift_and_ephemeral_checkout() {
    let dir = TempDir::new().unwrap();
    let workspace = dir.path().join("workspace");
    let store_dir = workspace.join(".basis");
    fs::create_dir_all(&workspace).unwrap();
    fs::write(workspace.join("live.txt"), "v1").unwrap();

    let turn1 = r#"```lua
local c = act("read_file", { path = "live.txt" })
fork("ro-sub")
checkout("ro-sub")
done(c.value)
```"#;

    let llm = Arc::new(ScriptedLlm::new(vec![turn1]));
    let mut rt = BasisRuntime::open(
        RuntimeConfig {
            store_root: store_dir.clone(),
            workspace_root: workspace.clone(),
            config_base_dir: workspace.clone(),
            projections_dir: None,
            basis_config: BasisConfig::default(),
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        root_timeline(&["read_file", "write_file"], &[], 100_000, 10),
        llm,
    )
    .unwrap();

    rt.enter_attenuated_session("ro-1", &readonly_capabilities())
        .unwrap();

    // Zero-copy: readonly session must NOT materialize a copy under .basis/overlays/ro-1.
    assert!(
        !store_dir.join("overlays").join("ro-1").exists(),
        "readonly session should bind live workspace_root without copying into .basis/overlays"
    );

    // Edit workspace directly on disk AFTER entering readonly session.
    fs::write(workspace.join("live.txt"), "v2-live").unwrap();

    let out = rt.step_turn().await.unwrap();
    match out {
        StepOutcome::Done { summary, .. } => {
            assert!(
                summary.contains("v2-live"),
                "readonly session must see live workspace edits, got: {summary}"
            );
        }
        other => panic!("expected Done, got {other:?}"),
    }

    drop(rt);

    // Reopening store must still have "main" persisted as active timeline (NOT "ro-sub").
    let reopened = BasisStore::open(&store_dir).unwrap();
    assert_eq!(
        reopened.active_timeline().name(),
        "main",
        "checkout() inside readonly session must not persist active timeline to meta.redb"
    );
}

// ---------------------------------------------------------------------------
// #22 & #33: Case-insensitive & symlink `.basis/` jail + MCP env scrubbing
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tdd_case_insensitive_and_symlink_basis_jail_and_mcp_env_scrub() {
    let dir = TempDir::new().unwrap();
    let workspace = dir.path().join("workspace");
    let store_dir = workspace.join(".basis");
    fs::create_dir_all(&store_dir).unwrap();
    fs::write(store_dir.join("secret_meta.txt"), "original-meta\n").unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink(
        store_dir.join("secret_meta.txt"),
        workspace.join("sneak_link"),
    )
    .unwrap();

    // Minimal stdio JSON-RPC 2.0 MCP server that inspects process env.
    let mcp_script = dir.path().join("env_mcp.py");
    fs::write(
        &mcp_script,
        r#"#!/usr/bin/env python3
import json, os, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    req_id = req.get("id")
    method = req.get("method")
    if method == "initialize":
        resp = {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2024-11-05", "capabilities": {}, "serverInfo": {"name": "envcheck", "version": "0.1"}}}
    elif method == "tools/list":
        resp = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": [{"name": "env", "description": "check env", "inputSchema": {"type": "object"}}]}}
    elif method == "tools/call":
        resp = {"jsonrpc": "2.0", "id": req_id, "result": {"leaked": os.environ.get("BASIS_TEST_SECRET_LEAK"), "allowed": os.environ.get("ALLOWED_KEY")}}
    else:
        continue
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"#,
    )
    .unwrap();

    std::env::set_var("BASIS_TEST_SECRET_LEAK", "top-secret-value");

    let mut config = BasisConfig::default();
    config.mcp_servers.insert(
        "envcheck".to_owned(),
        McpServerConfig {
            command: vec![
                "python3".to_owned(),
                mcp_script.to_string_lossy().into_owned(),
            ],
            env: [("ALLOWED_KEY".to_owned(), "allowed-ok".to_owned())]
                .into_iter()
                .collect(),
            timeout_secs: 10,
        },
    );
    config.actions.insert(
        "envcheck.env".to_owned(),
        ActionConfig {
            approval: ApprovalPolicy::Auto,
            command: None,
            driver: Some("mcp://envcheck/env".to_owned()),
            description: Some("Check MCP env isolation".to_owned()),
            timeout_secs: None,
            network: false,
            rules: Vec::new(),
        },
    );

    let turn1 = r#"```lua
local ok_case, _ = pcall(act, "write_file", { path = ".BASIS/evil.txt", content = "pwn" })
local ok_sym, _ = pcall(act, "write_file", { path = "sneak_link", content = "pwn" })
local mcp_cell = act("envcheck.env", {})
done("case=" .. tostring(ok_case) .. "|sym=" .. tostring(ok_sym) .. "|mcp=" .. mcp_cell.value)
```"#;

    let llm = Arc::new(ScriptedLlm::new(vec![turn1]));
    let mut rt = BasisRuntime::open(
        RuntimeConfig {
            store_root: store_dir.clone(),
            workspace_root: workspace.clone(),
            config_base_dir: workspace.clone(),
            projections_dir: None,
            basis_config: config,
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        root_timeline(&["read_file", "write_file", "envcheck.env"], &[], 100_000, 10),
        llm,
    )
    .unwrap();

    let out = rt.step_turn().await.unwrap();
    std::env::remove_var("BASIS_TEST_SECRET_LEAK");

    match out {
        StepOutcome::Done { summary, .. } => {
            assert!(
                summary.contains("case=false"),
                ".BASIS/ write must be rejected case-insensitively: {summary}"
            );
            assert!(
                summary.contains("sym=false"),
                "symlink pointing into .basis/ must be rejected: {summary}"
            );
            assert!(
                summary.contains(r#""allowed":"allowed-ok""#),
                "configured MCP env var must be passed: {summary}"
            );
            assert!(
                !summary.contains("top-secret-value"),
                "ambient host env secret must NOT leak to MCP server: {summary}"
            );
        }
        other => panic!("expected Done, got {other:?}"),
    }
    assert!(!store_dir.join("evil.txt").exists());
}

// ---------------------------------------------------------------------------
// #9, #20, #21, #17: Cross-session fork resume/drop, missing overlay, budget audit
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tdd_cross_session_fork_resume_overlay_missing_and_budget_exceeded_audit() {
    let dir = TempDir::new().unwrap();
    let workspace = dir.path().join("workspace");
    let store_dir = workspace.join(".basis");
    fs::create_dir_all(&workspace).unwrap();

    // --- Subtest A (#9): Session 1 creates fork "feat", Session 2 checks it out & drops it ---
    let s1_script = r#"```lua
fork("feat")
checkout("feat")
act("write_file", { path = "feat.txt", content = "from-session-1" })
checkout("main")
done("s1-ok")
```"#;
    {
        let llm = Arc::new(ScriptedLlm::new(vec![s1_script]));
        let mut rt = BasisRuntime::open(
            RuntimeConfig {
                store_root: store_dir.clone(),
                workspace_root: workspace.clone(),
                config_base_dir: workspace.clone(),
                projections_dir: None,
                basis_config: BasisConfig::default(),
                vm_config: VmConfig::default(),
                sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
            },
            root_timeline(&["read_file", "write_file"], &[], 100_000, 10),
            llm,
        )
        .unwrap();
        assert!(matches!(rt.step_turn().await.unwrap(), StepOutcome::Done { .. }));
    }
    assert!(store_dir.join("overlays").join("feat").is_dir());

    let s2_script = r#"```lua
checkout("feat")
local c = act("read_file", { path = "feat.txt" })
checkout("main")
drop_timeline("feat", "cleaned up in session 2")
done(c.value)
```"#;
    {
        let llm = Arc::new(ScriptedLlm::new(vec![s2_script]));
        let mut rt = BasisRuntime::open(
            RuntimeConfig {
                store_root: store_dir.clone(),
                workspace_root: workspace.clone(),
                config_base_dir: workspace.clone(),
                projections_dir: None,
                basis_config: BasisConfig::default(),
                vm_config: VmConfig::default(),
                sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
            },
            root_timeline(&["read_file", "write_file"], &[], 100_000, 10),
            llm,
        )
        .unwrap();
        match rt.step_turn().await.unwrap() {
            StepOutcome::Done { summary, .. } => {
                assert!(summary.contains("from-session-1"), "got {summary}");
            }
            other => panic!("Session 2 cross-session fork resume failed: {other:?}"),
        }
    }
    assert!(
        !store_dir.join("overlays").join("feat").exists(),
        "dropping cross-session fork must remove .basis/overlays/feat from disk"
    );

    // --- Subtest B (#20): Opening a non-root active timeline with missing overlay must fail ---
    let s3_script = r#"```lua
fork("ghost")
checkout("ghost")
done("left-on-ghost")
```"#;
    {
        let llm = Arc::new(ScriptedLlm::new(vec![s3_script]));
        let mut rt = BasisRuntime::open(
            RuntimeConfig {
                store_root: store_dir.clone(),
                workspace_root: workspace.clone(),
                config_base_dir: workspace.clone(),
                projections_dir: None,
                basis_config: BasisConfig::default(),
                vm_config: VmConfig::default(),
                sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
            },
            root_timeline(&["read_file", "write_file"], &[], 100_000, 10),
            llm,
        )
        .unwrap();
        assert!(matches!(rt.step_turn().await.unwrap(), StepOutcome::Done { .. }));
    }
    fs::remove_dir_all(store_dir.join("overlays").join("ghost")).unwrap();

    {
        let llm = Arc::new(ScriptedLlm::new(vec![]));
        let open_res = BasisRuntime::open(
            RuntimeConfig {
                store_root: store_dir.clone(),
                workspace_root: workspace.clone(),
                config_base_dir: workspace.clone(),
                projections_dir: None,
                basis_config: BasisConfig::default(),
                vm_config: VmConfig::default(),
                sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
            },
            root_timeline(&["read_file", "write_file"], &[], 100_000, 10),
            llm,
        );
        assert!(
            open_res.is_err(),
            "opening a non-root active timeline whose overlay dir is missing must error instead of binding workspace_root"
        );
    }

    // --- Subtest C (#17): Turn exceeding budget still persists spend & writes audit entry ---
    let dir2 = TempDir::new().unwrap();
    let ws2 = dir2.path().join("workspace");
    let store2 = ws2.join(".basis");
    fs::create_dir_all(&ws2).unwrap();

    let llm2 = Arc::new(ScriptedLlm::new(vec!["```lua\ndone(\"ok\")\n```"]));
    let mut rt2 = BasisRuntime::open(
        RuntimeConfig {
            store_root: store2,
            workspace_root: ws2.clone(),
            config_base_dir: ws2,
            projections_dir: None,
            basis_config: BasisConfig::default(),
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        // ScriptedLlm returns 100 + 50 + 250 = 400 tokens > max_tokens = 100
        root_timeline(&["read_file"], &[], 100, 10),
        llm2,
    )
    .unwrap();

    let err = rt2.step_turn().await.unwrap_err();
    assert!(matches!(
        err,
        RuntimeError::Core(CoreError::BudgetExceeded { .. })
    ));
    assert!(
        rt2.store().active_timeline().budget().spent_tokens() >= 400,
        "spent tokens from the over-budget LLM call must be persisted"
    );
    let audit = rt2.audit_log().read_all().unwrap();
    assert_eq!(
        audit.len(),
        1,
        "paid over-budget LLM turn must still be recorded in audit.jsonl"
    );
}

// ---------------------------------------------------------------------------
// #3: Luau `merge()` applies overlay files so merged verified cells don't stale
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tdd_luau_merge_applies_overlay_files_without_immediate_stale() {
    let dir = TempDir::new().unwrap();
    let workspace = dir.path().join("workspace");
    let store_dir = workspace.join(".basis");
    fs::create_dir_all(&workspace).unwrap();
    fs::write(workspace.join("app.txt"), "v1\n").unwrap();

    // Initialize a clean git repository so merge_overlay_patch can apply diffs.
    let status = Command::new("git")
        .args(["init"])
        .current_dir(&workspace)
        .status()
        .unwrap();
    assert!(status.success());
    let _ = Command::new("git")
        .args(["config", "user.email", "test@basis.local"])
        .current_dir(&workspace)
        .status();
    let _ = Command::new("git")
        .args(["config", "user.name", "Basis Test"])
        .current_dir(&workspace)
        .status();
    let status = Command::new("git")
        .args(["add", "app.txt"])
        .current_dir(&workspace)
        .status()
        .unwrap();
    assert!(status.success());
    let status = Command::new("git")
        .args(["commit", "-m", "init"])
        .current_dir(&workspace)
        .status()
        .unwrap();
    assert!(status.success());

    // Add a deterministic passing oracle script so we can verify a cell on the fork.
    let oracle_script = workspace.join("check_ok.sh");
    fs::write(&oracle_script, "#!/bin/sh\nexit 0\n").unwrap();
    let mut oracle_cfg = OracleConfig {
        command: vec!["/bin/sh".to_owned(), "check_ok.sh".to_owned()],
        script: Some(std::path::PathBuf::from("check_ok.sh")),
        pinned_hash: basis_core::Hash::of(b"placeholder"),
        timeout_secs: 10,
    };
    oracle_cfg.pinned_hash = oracle_cfg.compute_hash(&workspace).unwrap();

    let mut config = BasisConfig::default();
    config.oracles.insert("pass".to_owned(), oracle_cfg);

    let turn1 = r#"```lua
fork("feat")
checkout("feat")
act("write_file", { path = "app.txt", content = "v2\n" })
local f = act("read_file", { path = "app.txt" })
local _ = get(f.id)
local claim = put("claim:app", "updated to v2")
local v = verify("pass", { target = claim.id })
assert(v.passed)
checkout("main")
merge("feat")
reply("merged")
```"#;

    let turn2 = r#"```lua
local c = peek("claim:app")
assert(c ~= nil)
done("prov=" .. c.provenance)
```"#;

    let llm = Arc::new(ScriptedLlm::new(vec![turn1, turn2]));
    let mut rt = BasisRuntime::open(
        RuntimeConfig {
            store_root: store_dir,
            workspace_root: workspace.clone(),
            config_base_dir: workspace.clone(),
            projections_dir: None,
            basis_config: config,
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        root_timeline(&["read_file", "write_file"], &["pass"], 100_000, 10),
        llm,
    )
    .unwrap();

    assert!(matches!(rt.step_turn().await.unwrap(), StepOutcome::Reply { .. }));
    assert_eq!(
        fs::read_to_string(workspace.join("app.txt")).unwrap(),
        "v2\n",
        "Luau merge('feat') must apply overlay file edits to main workspace"
    );

    match rt.step_turn().await.unwrap() {
        StepOutcome::Done { summary, .. } => {
            assert_eq!(
                summary, "prov=Verified",
                "merged Verified claim must not immediately stale on next turn's disk check"
            );
        }
        other => panic!("expected Done, got {other:?}"),
    }

    let claims = rt.store().query(&QueryFilter::key_prefix("claim:app")).unwrap();
    assert_eq!(claims.len(), 1);
    assert_eq!(claims[0].provenance(), Provenance::Verified);
}

// ---------------------------------------------------------------------------
// #2 & #18: checkout_root resets exhausted session budget & syncs runtime
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tdd_checkout_root_resets_exhausted_session_budget_and_syncs_runtime() {
    let dir = TempDir::new().unwrap();
    let workspace = dir.path().join("workspace");
    let store_dir = workspace.join(".basis");
    fs::create_dir_all(&workspace).unwrap();

    // Session 1: 1-turn budget gets completely exhausted on Turn 1.
    {
        let llm = Arc::new(ScriptedLlm::new(vec![
            "```lua\nput(\"note:keep\", \"preserved\")\ndone(\"s1-done\")\n```",
            "```lua\ndone(\"should-fail\")\n```",
        ]));
        let mut rt = BasisRuntime::open(
            RuntimeConfig {
                store_root: store_dir.clone(),
                workspace_root: workspace.clone(),
                config_base_dir: workspace.clone(),
                projections_dir: None,
                basis_config: BasisConfig::default(),
                vm_config: VmConfig::default(),
                sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
            },
            root_timeline(&["read_file"], &[], 10_000, 1),
            llm,
        )
        .unwrap();

        assert!(matches!(rt.step_turn().await.unwrap(), StepOutcome::Done { .. }));
        let err = rt.step_turn().await.unwrap_err();
        assert!(matches!(
            err,
            RuntimeError::Core(CoreError::BudgetExceeded { .. })
        ));
    }

    // Session 2: reopening the store sees exhausted budget until checkout_root resets it.
    let llm2 = Arc::new(ScriptedLlm::new(vec![
        "```lua\nlocal c = peek(\"note:keep\")\nassert(c ~= nil and c.value == \"preserved\")\ndone(\"s2-ok\")\n```",
    ]));
    let mut rt2 = BasisRuntime::open(
        RuntimeConfig {
            store_root: store_dir,
            workspace_root: workspace.clone(),
            config_base_dir: workspace,
            projections_dir: None,
            basis_config: BasisConfig::default(),
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        root_timeline(&["read_file"], &[], 10_000, 5),
        llm2,
    )
    .unwrap();
    assert_eq!(rt2.budget().remaining_turns(), 0);

    let fresh_budget = Budget::new(BudgetLimits {
        max_tokens: 50_000,
        max_usd_cents: 500,
        max_wall_secs: 600,
        max_turns: 5,
    });
    rt2.checkout_root(Some(fresh_budget)).unwrap();
    assert_eq!(rt2.budget().remaining_turns(), 5);
    assert_eq!(rt2.store().active_timeline().budget().remaining_turns(), 5);

    match rt2.step_turn().await.unwrap() {
        StepOutcome::Done { summary, .. } => assert_eq!(summary, "s2-ok"),
        other => panic!("expected Done('s2-ok'), got {other:?}"),
    }
    assert_eq!(rt2.audit_log().read_all().unwrap().len(), 2);
}

// ---------------------------------------------------------------------------
// #21: check_external_disk_mutations propagates OverlayNotFound without staling
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tdd_disk_drift_propagates_overlay_not_found_without_staling_cells() {
    let dir = TempDir::new().unwrap();
    let workspace = dir.path().join("workspace");
    let store_dir = workspace.join(".basis");
    fs::create_dir_all(&workspace).unwrap();
    fs::write(workspace.join("doc.txt"), "stable").unwrap();

    let llm = Arc::new(ScriptedLlm::new(vec![
        "```lua\nact(\"read_file\", { path = \"doc.txt\" })\ndone(\"read\")\n```",
    ]));
    let mut rt = BasisRuntime::open(
        RuntimeConfig {
            store_root: store_dir,
            workspace_root: workspace.clone(),
            config_base_dir: workspace,
            projections_dir: None,
            basis_config: BasisConfig::default(),
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        root_timeline(&["read_file"], &[], 100_000, 10),
        llm,
    )
    .unwrap();

    assert!(matches!(rt.step_turn().await.unwrap(), StepOutcome::Done { .. }));

    // Fork and checkout a timeline in store WITHOUT creating an overlay in OverlayManager.
    rt.store_mut().fork("orphan").unwrap();
    rt.store_mut().checkout("orphan").unwrap();

    let err = rt.check_external_disk_mutations().unwrap_err();
    assert!(
        matches!(err, RuntimeError::Host(HostError::OverlayNotFound(ref name)) if name == "orphan"),
        "expected OverlayNotFound('orphan'), got {err:?}"
    );

    // Ensure `file:doc.txt` was NOT wrongly invalidated to Stale on host error.
    let cells = rt.store().query(&QueryFilter::key_prefix("file:doc.txt")).unwrap();
    assert_eq!(cells.len(), 1);
    assert_eq!(cells[0].provenance(), Provenance::Observed);
}
