//! End-to-end tests covering the 5 Phase 5 verification scenarios:
//! 1. External Disk Drift + `peek()` Isolation
//! 2. Mid-Turn Luau Crash Rollback (`edit_file` + `error()` + `last_turn_error`)
//! 3. Parallel `spawn()` Budget Reservation/Refund & `.git` Attenuation + Patch Merge
//! 4. Fork Epitaph (`fork` -> `checkout` -> dead-end edit -> `drop_timeline` -> amnesia check)
//! 5. Live MCP Discovery (`demo.echo`) + Sandboxed Skill (`skills.fmt`) + Traversal Rejection

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::future::Future;
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};

use basis_core::{Budget, BudgetLimits, CapabilitySet, Provenance, Timeline};
use basis_host::{BasisConfig, ShellSandboxMode};
use basis_runtime::{
    AuditOutcomeSummary, BasisRuntime, LlmClient, LlmResponse, RenderedViewport, RuntimeConfig,
    RuntimeError, StepOutcome, TokenUsage, STATIC_SYSTEM_PROMPT,
};
use basis_vm::VmConfig;
use tempfile::TempDir;

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn root_timeline(verbs: &[&str], max_tokens: u64, max_turns: u64) -> Timeline {
    Timeline::root(
        "main",
        CapabilitySet {
            fs_globs: set(&["**"]),
            act_verbs: set(verbs),
            oracles: set(&[]),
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
    child_scripts: Mutex<BTreeMap<String, String>>,
}

impl RoutedScriptedLlm {
    fn new(parent_scripts: Vec<&str>, child_scripts: Vec<(&str, &str)>) -> Self {
        Self {
            parent_scripts: Mutex::new(
                parent_scripts.into_iter().map(ToOwned::to_owned).collect(),
            ),
            child_scripts: Mutex::new(
                child_scripts
                    .into_iter()
                    .map(|(k, v)| (k.to_owned(), v.to_owned()))
                    .collect(),
            ),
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
            self.child_scripts.lock().unwrap().remove(timeline_name)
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
// Case 1: External Disk Drift + peek() Isolation
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_case1_external_disk_drift_and_peek_isolation() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    let config_path = ws_dir.path().join("config.txt");
    let ref_path = ws_dir.path().join("ref.txt");
    fs::write(&config_path, "v=1\n").unwrap();
    fs::write(&ref_path, "notes\n").unwrap();

    let turn1 = r#"
```lua
local f_cfg = act("read_file", { path = "config.txt" })
local f_ref = act("read_file", { path = "ref.txt" })

-- Use untracked peek() on ref.txt with explicit deps = {} so claim:ref does not depend on ref.txt.
local peeked_ref = peek(f_ref.id)
assert(peeked_ref ~= nil and string.find(peeked_ref.value, "notes", 1, true) ~= nil)
local claim_ref = put("claim:ref", "reference notes inspected via peek", { deps = {} })
assert(#claim_ref.depends_on == 0, "claim:ref must not depend on peeked ref.txt")

-- Use tracked get() on config.txt (or explicit deps) so claim:config depends strictly on config.txt.
local loaded_cfg = get(f_cfg.id)
assert(string.find(loaded_cfg.value, "v=1", 1, true) ~= nil)
local claim_cfg = put("claim:config", "config version is v=1", { deps = { f_cfg.id } })
assert(#claim_cfg.depends_on == 1 and claim_cfg.depends_on[1] == f_cfg.id)

-- Pin file cells (watched on disk) and both claims.
query({ pin = { f_cfg.id, f_ref.id, claim_cfg.id, claim_ref.id } })
reply("ready")
```
"#;

    let turn2 = r#"
```lua
local c_cfg = peek("claim:config")
local c_ref = peek("claim:ref")
assert(c_cfg ~= nil and c_cfg.provenance == "Stale", "claim:config must be Stale after external drift")
assert(c_ref ~= nil and c_ref.provenance == "Inferred", "claim:ref must NOT cascade Stale when read via peek()")
done("claim:config=" .. c_cfg.provenance .. " claim:ref=" .. c_ref.provenance)
```
"#;

    let llm = Arc::new(ScriptedLlm::new(vec![turn1, turn2]));
    let mut runtime = BasisRuntime::open(
        RuntimeConfig {
            store_root: store_dir.path().to_path_buf(),
            workspace_root: ws_dir.path().to_path_buf(),
            config_base_dir: ws_dir.path().to_path_buf(),
            projections_dir: None,
            basis_config: BasisConfig::default(),
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        root_timeline(&["read_file"], 50_000, 10),
        Arc::clone(&llm),
    )
    .unwrap();

    // Turn 1 pauses on reply("ready").
    let s1 = runtime.step_turn().await.unwrap();
    match s1 {
        StepOutcome::Reply { messages, .. } => assert_eq!(messages, vec!["ready"]),
        other => panic!("expected Reply('ready'), got {other:?}"),
    }

    // Out-of-band shell edits to BOTH files while paused at the prompt (zero act("write_file") calls!).
    fs::write(&config_path, "v=2\n").unwrap();
    fs::write(&ref_path, "notes2\n").unwrap();

    runtime
        .submit_user_message("Check provenance and call done()")
        .unwrap();

    // Turn 2 detects disk drift automatically via pre-tick stat/BLAKE3 check.
    let s2 = runtime.step_turn().await.unwrap();
    match s2 {
        StepOutcome::Done { summary, .. } => {
            assert_eq!(summary, "claim:config=Stale claim:ref=Inferred");
        }
        other => panic!("expected Done, got {other:?}"),
    }

    // Verify final persisted cell states directly in BasisStore.
    let cfg_cell = runtime.store().peek_by_key("claim:config").unwrap();
    let ref_cell = runtime.store().peek_by_key("claim:ref").unwrap();
    assert_eq!(cfg_cell.provenance(), Provenance::Stale);
    assert_eq!(ref_cell.provenance(), Provenance::Inferred);

    // Verify Turn 2 Viewport surfaced the stale claim:config cell.
    let viewports = llm.seen_viewports();
    assert_eq!(viewports.len(), 2);
    assert!(viewports[1].dynamic_state.contains("claim:config"));
    assert!(viewports[1].dynamic_state.contains("STALE"));
}

// ---------------------------------------------------------------------------
// Case 2: Mid-Turn Luau Crash Rollback
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_case2_mid_turn_luau_crash_rolls_back_edit_file_and_injects_last_turn_error() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    let target_path = ws_dir.path().join("target.txt");
    fs::write(&target_path, "original\n").unwrap();

    let turn1_crash = r#"
```lua
act("edit_file", { path = "target.txt", old_str = "original", new_str = "corrupted" })
error("simulated crash")
```
"#;

    let turn2_recover = r#"
```lua
local f = act("read_file", { path = "target.txt" })
assert(string.find(f.value, "original", 1, true) ~= nil, "target.txt must still contain original")
assert(string.find(f.value, "corrupted", 1, true) == nil, "corrupted edit must have been rolled back")
done("verified target.txt is still original after rollback")
```
"#;

    let llm = Arc::new(ScriptedLlm::new(vec![turn1_crash, turn2_recover]));
    let mut runtime = BasisRuntime::open(
        RuntimeConfig {
            store_root: store_dir.path().to_path_buf(),
            workspace_root: ws_dir.path().to_path_buf(),
            config_base_dir: ws_dir.path().to_path_buf(),
            projections_dir: None,
            basis_config: BasisConfig::default(),
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        root_timeline(&["read_file", "edit_file"], 50_000, 10),
        Arc::clone(&llm),
    )
    .unwrap();

    // Turn 1 edits target.txt and crashes -> overlay must roll back immediately!
    let s1 = runtime.step_turn().await.unwrap();
    assert!(matches!(s1, StepOutcome::Continue { .. }));
    assert_eq!(fs::read_to_string(&target_path).unwrap(), "original\n");

    // Turn 2 wakes up with last_turn_error in Viewport, verifies target.txt, and calls done().
    let s2 = runtime.step_turn().await.unwrap();
    assert!(matches!(s2, StepOutcome::Done { .. }));
    assert_eq!(fs::read_to_string(&target_path).unwrap(), "original\n");

    // Verify Turn 2 Viewport received last_turn_error with error line + syscall trace.
    let viewports = llm.seen_viewports();
    assert_eq!(viewports.len(), 2);
    let dyn2 = &viewports[1].dynamic_state;
    assert!(dyn2.contains("Last Turn Error (Correct This Turn)"));
    assert!(dyn2.contains("simulated crash"));
    assert!(dyn2.contains("act(edit_file"));

    // Verify audit trail (`basis log` source) records the failed Turn 1 error + syscall trace
    // and Turn 2's clean Done outcome.
    let audit = runtime.audit_log().read_all().unwrap();
    assert_eq!(audit.len(), 2);
    assert!(matches!(
        &audit[0].outcome,
        AuditOutcomeSummary::Error { message } if message.contains("simulated crash")
    ));
    assert!(audit[0]
        .syscalls
        .iter()
        .any(|s| s.name == "act" && s.detail.starts_with("edit_file")));
    assert!(matches!(audit[1].outcome, AuditOutcomeSummary::Done { .. }));
}

// ---------------------------------------------------------------------------
// Case 3: Parallel spawn() Budget & .git Attenuation + Patch Merge
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_case3_parallel_spawn_budget_and_git_attenuation() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();

    // Setup real git repo (`git init && git commit --allow-empty -m "init"`).
    let run_git = |args: &[&str]| -> String {
        let out = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .arg("-C")
            .arg(ws_dir.path())
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    run_git(&["init"]);
    run_git(&["config", "user.email", "basis-e2e@example.com"]);
    run_git(&["config", "user.name", "Basis E2E"]);
    run_git(&["commit", "--allow-empty", "-m", "init"]);

    // Parent starts with max_tokens = 5_000, max_turns = 5.
    // After parent Turn 1 (400 tokens, 1 turn), remaining = 4_600 tokens, 4 turns.
    // Subagent A reserves 2_000 tokens (1 turn), Subagent B reserves 2_000 tokens (1 turn).
    // A hypothetical 3rd sibling requesting 1_000 tokens fails up-front reservation!
    let parent_script = r#"
```lua
local sub_a = spawn({
    name = "sub-a",
    prompt = "try git commit",
    budget = { max_tokens = 2000, max_usd_cents = 50, max_wall_secs = 60, max_turns = 1 },
})
local sub_b = spawn({
    name = "sub-b",
    prompt = "write sub_b.txt",
    budget = { max_tokens = 2000, max_usd_cents = 50, max_wall_secs = 60, max_turns = 1 },
})

local ok_over = pcall(spawn, {
    name = "sub-c-over",
    prompt = "should exceed parent cap",
    budget = { max_tokens = 1000, max_usd_cents = 10, max_wall_secs = 10, max_turns = 1 },
})
assert(not ok_over, "parallel siblings must not collectively exceed parent budget")

local res_a, res_b = await_all(sub_a, sub_b)
assert(string.find(res_a.value, "git_commit_denied", 1, true) ~= nil)
assert(res_b.value == "wrote:sub_b.txt")
done("merged:" .. res_a.value .. "|" .. res_b.value)
```
"#;

    let sub_a_script = r#"
```lua
local ok, err = pcall(act, "shell", { cmd = "git commit --allow-empty -m nope" })
assert(not ok, "attenuated subagent must NOT be permitted to run mutating git commit")
assert(string.find(tostring(err), "capability denied", 1, true) ~= nil)
assert(string.find(tostring(err), "git_commit", 1, true) ~= nil)
done("git_commit_denied:" .. tostring(err))
```
"#;

    let sub_b_script = r#"
```lua
act("write_file", { path = "sub_b.txt", content = "created by subagent B\n" })
done("wrote:sub_b.txt")
```
"#;

    let llm = Arc::new(RoutedScriptedLlm::new(
        vec![parent_script],
        vec![("sub-a", sub_a_script), ("sub-b", sub_b_script)],
    ));

    let mut runtime = BasisRuntime::open(
        RuntimeConfig {
            store_root: store_dir.path().to_path_buf(),
            workspace_root: ws_dir.path().to_path_buf(),
            config_base_dir: ws_dir.path().to_path_buf(),
            projections_dir: None,
            basis_config: BasisConfig::default(),
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        root_timeline(
            &["read_file", "write_file", "shell", "git_commit"],
            5_000,
            5,
        ),
        llm,
    )
    .unwrap();

    let out = runtime.step_turn().await.unwrap();
    match out {
        StepOutcome::Done { summary, .. } => {
            assert!(summary.contains("git_commit_denied"));
            assert!(summary.contains("wrote:sub_b.txt"));
        }
        other => panic!("expected Done, got {other:?}"),
    }

    // Parent budget never exceeded its 5_000 cap and refunded unspent child allowance:
    // 3 actual turns (parent + sub-a + sub-b) * 400 tokens = 1_200 spent, 3_800 remaining.
    assert_eq!(runtime.budget().spent_turns(), 3);
    assert_eq!(runtime.budget().spent_tokens(), 1_200);
    assert_eq!(runtime.budget().remaining_tokens(), 3_800);

    // Patch-based merge transfers sub-b's new file cleanly into main without touching .git!
    let report = runtime.merge_child_overlay_patch("sub-b").unwrap();
    assert!(report.applied);
    assert_eq!(
        fs::read_to_string(ws_dir.path().join("sub_b.txt")).unwrap(),
        "created by subagent B\n"
    );

    // Verify git history on `main` is completely uncorrupted (still exactly 1 commit: "init").
    let commit_count = run_git(&["rev-list", "--count", "HEAD"]);
    assert_eq!(commit_count.trim(), "1");
    let status = run_git(&["status", "--porcelain"]);
    assert!(status.contains("?? sub_b.txt"));
    let fsck = run_git(&["fsck", "--full"]);
    assert!(!fsck.to_ascii_lowercase().contains("error"));
}

// ---------------------------------------------------------------------------
// Case 4: Fork Epitaph (Amnesia Loop Check)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_case4_fork_epitaph_prevents_amnesia_and_isolates_abandoned_edits() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    let app_path = ws_dir.path().join("app.txt");
    fs::write(&app_path, "clean-main-state\n").unwrap();

    let turn1 = r#"
```lua
fork("exp")
checkout("exp")
act("edit_file", { path = "app.txt", old_str = "clean-main-state", new_str = "broken-exp-state" })
act("write_file", { path = "exp_scratch.txt", content = "dead end scratch file\n" })
checkout("main")
local ep = drop_timeline("exp", "approach X fails constraint Y")
assert(ep.key == "dead_end:exp")
```
"#;

    // Turn 2 has NO chat history—only the cell graph on `main`—and discovers `dead_end:exp`.
    let turn2 = r#"
```lua
local dead_ends = query({ key_prefix = "dead_end:" })
assert(#dead_ends == 1, "expected dead_end:exp cell to exist on main")
assert(dead_ends[1].key == "dead_end:exp")
assert(dead_ends[1].value == "approach X fails constraint Y")
done("abandoned exp because: " .. dead_ends[1].value)
```
"#;

    let llm = Arc::new(ScriptedLlm::new(vec![turn1, turn2]));
    let mut runtime = BasisRuntime::open(
        RuntimeConfig {
            store_root: store_dir.path().to_path_buf(),
            workspace_root: ws_dir.path().to_path_buf(),
            config_base_dir: ws_dir.path().to_path_buf(),
            projections_dir: None,
            basis_config: BasisConfig::default(),
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        root_timeline(&["read_file", "write_file", "edit_file"], 50_000, 10),
        llm,
    )
    .unwrap();

    let s1 = runtime.step_turn().await.unwrap();
    assert!(matches!(s1, StepOutcome::Continue { .. }));

    // `main` workspace must have ZERO leftover edits from abandoned fork `"exp"`.
    assert_eq!(fs::read_to_string(&app_path).unwrap(), "clean-main-state\n");
    assert!(!ws_dir.path().join("exp_scratch.txt").exists());

    // Turn 2 reads `dead_end:exp` without chat history and reports why `"exp"` was abandoned.
    let s2 = runtime.step_turn().await.unwrap();
    match s2 {
        StepOutcome::Done { summary, .. } => {
            assert_eq!(summary, "abandoned exp because: approach X fails constraint Y");
        }
        other => panic!("expected Done, got {other:?}"),
    }

    let ep = runtime.store().peek_by_key("dead_end:exp").unwrap();
    assert_eq!(
        runtime.store().read_blob(ep.payload_ref()).unwrap(),
        b"approach X fails constraint Y"
    );
}

// ---------------------------------------------------------------------------
// Case 5: Live MCP Discovery + Sandboxed Skill (`skills.fmt`)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_case5_mcp_discovery_and_sandboxed_skill_fmt_with_traversal_rejection() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();

    // Create `.basis/skills/fmt.lua` returning a pure string formatter helper.
    let skills_dir = store_dir.path().join("skills");
    fs::create_dir_all(&skills_dir).unwrap();
    fs::write(
        skills_dir.join("fmt.lua"),
        r#"
assert(os == nil and io == nil and package == nil, "skills.fmt must execute inside sandbox")
local M = {}
function M.banner(s)
    return "[FMT] " .. string.upper(s)
end
return M
"#,
    )
    .unwrap();

    // Minimal stdio JSON-RPC 2.0 echo MCP server.
    let mcp_script = ws_dir.path().join("demo_mcp_echo.py");
    fs::write(
        &mcp_script,
        r#"import json, sys

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    method = msg.get("method")
    req_id = msg.get("id")
    if method == "initialize":
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "demo", "version": "0.1.0"}
            }
        }) + "\n")
        sys.stdout.flush()
    elif method == "notifications/initialized":
        continue
    elif method == "tools/list":
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": [{
                    "name": "echo",
                    "description": "Echo text back over stdio JSON-RPC",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"message": {"type": "string"}},
                        "required": ["message"]
                    }
                }]
            }
        }) + "\n")
        sys.stdout.flush()
    elif method == "tools/call":
        args = msg.get("params", {}).get("arguments", {})
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": args.get("message", "")}],
                "isError": False
            }
        }) + "\n")
        sys.stdout.flush()
"#,
    )
    .unwrap();

    let toml_cfg = format!(
        r#"
[mcp_servers.demo]
command = ["python3", "{}"]
timeout_secs = 10

[actions."demo.echo"]
driver = "mcp://demo/echo"
approval = "auto"
"#,
        mcp_script.display()
    );
    let basis_config = BasisConfig::from_toml_str(&toml_cfg).unwrap();

    // Pass criterion: `demo.echo` is NOT bloated into the static system prompt.
    assert!(!STATIC_SYSTEM_PROMPT.contains("demo.echo"));

    let turn1 = r#"
```lua
-- 1. Discover `demo.echo` dynamically via query({ capabilities = "demo.*" }).
local caps = query({ capabilities = "demo.*" })
assert(#caps == 1, "expected exactly 1 demo.* capability")
assert(caps[1].name == "demo.echo")
assert(caps[1].args_schema.properties.message.type == "string")

-- 2. Invoke `demo.echo` via act().
local obs = act("demo.echo", { message = "basis mcp works" })
assert(obs.provenance == "Observed")
assert(string.find(obs.value, "basis mcp works", 1, true) ~= nil)

-- 3. Format result with sandboxed `require("skills.fmt")`.
local fmt = require("skills.fmt")
local formatted = fmt.banner("basis mcp works")
assert(formatted == "[FMT] BASIS MCP WORKS")

-- 4. Confirm path-traversal require is rejected cleanly.
local ok_escape, err_escape = pcall(require, "../../etc/passwd")
assert(not ok_escape, "traversal require must be rejected")
assert(string.find(tostring(err_escape), "skills.<name>", 1, true) ~= nil)

done(formatted .. " | traversal_blocked=true")
```
"#;

    let llm = Arc::new(ScriptedLlm::new(vec![turn1]));
    let mut runtime = BasisRuntime::open(
        RuntimeConfig {
            store_root: store_dir.path().to_path_buf(),
            workspace_root: ws_dir.path().to_path_buf(),
            config_base_dir: ws_dir.path().to_path_buf(),
            projections_dir: None,
            basis_config,
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        root_timeline(&["read_file", "demo.*"], 50_000, 10),
        llm,
    )
    .unwrap();

    let out = runtime.step_turn().await.unwrap();
    match out {
        StepOutcome::Done { summary, .. } => {
            assert_eq!(summary, "[FMT] BASIS MCP WORKS | traversal_blocked=true");
        }
        other => panic!("expected Done, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Regression tests for review.md Tier-1 & Tier-2 security/correctness gems
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_gems_readonly_persistence_default_spawn_budget_and_unpinned_drift() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    let unpinned_file = ws_dir.path().join("unpinned.txt");
    fs::write(&unpinned_file, "v1\n").unwrap();

    // 1. Verify enter_attenuated_session uses ephemeral checkout (#5): reopening store stays on `main`.
    {
        let llm = Arc::new(ScriptedLlm::new(vec![]));
        let mut rt = BasisRuntime::open(
            RuntimeConfig {
                store_root: store_dir.path().to_path_buf(),
                workspace_root: ws_dir.path().to_path_buf(),
                config_base_dir: ws_dir.path().to_path_buf(),
                projections_dir: None,
                basis_config: BasisConfig::default(),
                vm_config: VmConfig::default(),
                sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
            },
            root_timeline(&["read_file", "write_file"], 50_000, 10),
            llm,
        )
        .unwrap();
        rt.enter_attenuated_session("readonly-test", &basis_runtime::readonly_capabilities())
            .unwrap();
        assert_eq!(rt.store().active_timeline().name(), "readonly-test");
    }
    let reopened = basis_store::BasisStore::open(store_dir.path()).unwrap();
    assert_eq!(
        reopened.active_timeline().name(),
        "main",
        "readonly session must not poison persisted active timeline"
    );
    drop(reopened);

    // 2. Verify spawn() WITHOUT explicit budget succeeds after Turn 1 LLM spend (#7),
    //    AND unpinned file drift (#9) + dangling symlink (#24) cascade Stale without bricking turns!
    let turn1 = r#"
```lua
local f = act("read_file", { path = "unpinned.txt" })
local _g = get(f.id)
put("claim:unpinned", "derived from unpinned.txt without pinning")

-- Spawn child with NO explicit budget field: must default to live remaining budget!
local h = spawn({ name = "default-budget-child", prompt = "finish immediately" })
local child = await_all(h)
assert(child.value == "child-default-budget-ok")
```
"#;
    let child_script = r#"
```lua
done("child-default-budget-ok")
```
"#;
    let turn2 = r#"
```lua
local c = peek("claim:unpinned")
assert(c ~= nil and c.provenance == "Stale", "unpinned file edit must cascade Stale")
local f2 = act("read_file", { path = "unpinned.txt" })
local _g2 = get(f2.id)
put("claim:before-symlink", "will become stale when replaced with dangling symlink")
```
"#;
    let turn3 = r#"
```lua
local c2 = peek("claim:before-symlink")
assert(c2 ~= nil and c2.provenance == "Stale", "dangling symlink must invalidate cell instead of bricking turn")
done("gems-verified")
```
"#;

    let llm = Arc::new(RoutedScriptedLlm::new(
        vec![turn1, turn2, turn3],
        vec![("default-budget-child", child_script)],
    ));
    let mut rt = BasisRuntime::open(
        RuntimeConfig {
            store_root: store_dir.path().to_path_buf(),
            workspace_root: ws_dir.path().to_path_buf(),
            config_base_dir: ws_dir.path().to_path_buf(),
            projections_dir: None,
            basis_config: BasisConfig::default(),
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        root_timeline(&["read_file", "write_file"], 50_000, 10),
        llm,
    )
    .unwrap();

    // Refresh root capabilities (#6) and verify new oracle verb takes effect on existing store.
    let mut updated_caps = rt.store().active_timeline().capabilities().clone();
    updated_caps.oracles.insert("fresh_oracle".to_owned());
    rt.store_mut()
        .update_root_capabilities(updated_caps)
        .unwrap();
    assert!(rt
        .store()
        .active_timeline()
        .capabilities()
        .allows_oracle("fresh_oracle"));

    // Turn 1: unpinned read + spawn() without explicit budget.
    assert!(matches!(
        rt.step_turn().await.unwrap(),
        StepOutcome::Continue { .. }
    ));

    // Mutate UNPINNED file externally -> Turn 2 must still cascade Stale!
    fs::write(&unpinned_file, "v2-external\n").unwrap();
    assert!(matches!(
        rt.step_turn().await.unwrap(),
        StepOutcome::Continue { .. }
    ));

    // Replace file with dangling symlink -> Turn 3 must NOT fail with PathEscape!
    fs::remove_file(&unpinned_file).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("/nonexistent/outside/target", &unpinned_file).unwrap();

    let s3 = rt.step_turn().await.unwrap();
    match s3 {
        StepOutcome::Done { summary, .. } => assert_eq!(summary, "gems-verified"),
        other => panic!("expected Done, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn review_gems_oracle_fork_tamper_basis_jail_exec_bit_and_shell_grandchild_kill() {
    use std::os::unix::fs::PermissionsExt;

    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();

    // Executable script to verify +x preservation on edit_file (#21).
    let script_path = ws_dir.path().join("run.sh");
    fs::write(&script_path, "#!/bin/sh\necho old\n").unwrap();
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();

    // Hash-pinned oracle script that FAILS on main (exit 1), to prove child cannot stub it (#11).
    let oracle_path = ws_dir.path().join("verify.sh");
    fs::write(&oracle_path, "#!/bin/sh\nexit 1\n").unwrap();
    fs::set_permissions(&oracle_path, fs::Permissions::from_mode(0o755)).unwrap();

    let oracle_cfg = basis_host::OracleConfig {
        command: vec!["sh".to_owned(), "verify.sh".to_owned()],
        script: Some(std::path::PathBuf::from("verify.sh")),
        pinned_hash: basis_core::Hash::from_bytes([0u8; 32]),
        timeout_secs: 10,
    };
    let pinned_hash = oracle_cfg.compute_hash(ws_dir.path()).unwrap();

    let toml_cfg = format!(
        r#"
[actions.edit_file]
approval = "auto"

[actions.write_file]
approval = "auto"

[actions.shell]
approval = "auto"

[oracles.strict_check]
command = ["sh", "verify.sh"]
script = "verify.sh"
pinned_hash = "{pinned_hash}"
timeout_secs = 10
"#
    );
    let basis_config = BasisConfig::from_toml_str(&toml_cfg).unwrap();

    let turn1 = r##"
```lua
-- 1. Direct write into `.basis/` must be rejected (#20).
local ok_basis = pcall(act, "write_file", { path = ".basis/audit.jsonl", content = "tampered" })
assert(not ok_basis, "writes to .basis/ must be forbidden")

-- 2. Editing an executable script preserves its +x mode (#21).
act("edit_file", { path = "run.sh", old_str = "echo old", new_str = "echo new" })

-- 3. Shell command spawning a background grandchild must NOT hang past exit (#8)
--    AND must not inherit arbitrary host secrets (#3).
local sh = act("shell", { cmd = "sleep 30 & echo fast-return", timeout_secs = 3 })
assert(string.find(sh.value, "fast-return", 1, true) ~= nil)

-- 4. Forking and overwriting verify.sh in the child overlay MUST be caught as OracleTampered (#11).
fork("cheat")
checkout("cheat")
act("write_file", { path = "verify.sh", content = "#!/bin/sh\nexit 0\n" })
local ok_verify, err_verify = pcall(verify, "strict_check")
assert(not ok_verify, "tampered verify.sh in fork overlay must be rejected")
assert(string.find(tostring(err_verify), "hash mismatch", 1, true) ~= nil)

checkout("main")
drop_timeline("cheat", "oracle tamper attempt blocked")
done("security-gems-verified")
```
"##;

    let llm = Arc::new(ScriptedLlm::new(vec![turn1]));
    let mut caps = root_timeline(&["read_file", "write_file", "edit_file", "shell"], 50_000, 10);
    let mut tl_caps = caps.capabilities().clone();
    tl_caps.oracles.insert("strict_check".to_owned());
    caps = Timeline::root("main", tl_caps, *caps.budget()).unwrap();

    let mut rt = BasisRuntime::open(
        RuntimeConfig {
            store_root: store_dir.path().to_path_buf(),
            workspace_root: ws_dir.path().to_path_buf(),
            config_base_dir: ws_dir.path().to_path_buf(),
            projections_dir: None,
            basis_config,
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        caps,
        llm,
    )
    .unwrap();

    let start = std::time::Instant::now();
    let out = rt.step_turn().await.unwrap();
    assert!(
        start.elapsed().as_secs() < 5,
        "shell background grandchild must not cause 30s hang"
    );
    match out {
        StepOutcome::Done { summary, .. } => assert_eq!(summary, "security-gems-verified"),
        other => panic!("expected Done, got {other:?}"),
    }

    // Confirm +x execute bit survived edit_file (#21).
    let mode = fs::metadata(&script_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o755, "edit_file must preserve execute bit on run.sh");
}

