use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::future::Future;
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};

use basis_core::{Budget, BudgetLimits, CapabilitySet, Timeline};
use basis_host::{BasisConfig, OverlayManager, ShellSandboxMode};
use basis_runtime::{
    BasisRuntime, LlmClient, LlmResponse, RenderedViewport, RuntimeConfig, RuntimeError,
    StepOutcome, TokenUsage,
};
use basis_store::QueryFilter;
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

/// Thread-safe scripted LLM supporting concurrent child calls via keyed or FIFO queues.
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
                    input_tokens: 120,
                    output_tokens: 45,
                    cache_creation_input_tokens: 400,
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

/// Timeline-routed scripted LLM for deterministic parallel `spawn()` tests.
struct RoutedScriptedLlm {
    parent_scripts: Mutex<VecDeque<String>>,
    child_scripts: Mutex<std::collections::BTreeMap<String, String>>,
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
// 1. External disk mutation check triggers Stale cascade on next tick
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn external_disk_edit_triggers_stale_cascade_on_next_tick_without_write_file() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    let cfg_path = ws_dir.path().join("config.txt");
    fs::write(&cfg_path, "port=8080\n").unwrap();

    let turn1 = r#"
```lua
local f = act("read_file", { path = "config.txt" })
local loaded = get(f.id)
assert(loaded.provenance == "Observed")
local derived = put("derived:port", "service listens on 8080")
query({ pin = { f.id } })
```
"#;

    let turn2 = r#"
```lua
local stale = query({ provenance = "Stale", key_prefix = "derived:" })
assert(#stale == 1, "expected derived:port to cascade Stale after external disk edit")
assert(stale[1].key == "derived:port")
done("Detected external disk mutation cascade on derived:port")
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

    // Turn 1 reads & pins config.txt, derives derived:port.
    let s1 = runtime.step_turn().await.unwrap();
    assert!(matches!(s1, StepOutcome::Continue { .. }));

    // Simulate an out-of-band external editor modifying config.txt on disk (NO act("write_file")).
    fs::write(&cfg_path, "port=9090\n").unwrap();

    // Turn 2's tick detects the external disk mutation BEFORE rendering Viewport and cascades Stale!
    let s2 = runtime.step_turn().await.unwrap();
    match s2 {
        StepOutcome::Done { summary, .. } => {
            assert!(summary.contains("derived:port"));
        }
        other => panic!("expected Done, got {other:?}"),
    }

    let viewports = llm.seen_viewports();
    assert_eq!(viewports.len(), 2);
    assert!(viewports[1].dynamic_state.contains("derived:port"));
    assert!(viewports[1].dynamic_state.contains("STALE"));
}

// ---------------------------------------------------------------------------
// 2. Partial Luau error mid-turn rolls back disk writes & injects last_turn_error
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn partial_luau_error_rolls_back_disk_writes_and_surfaces_last_turn_error_with_trace() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    let existing = ws_dir.path().join("existing.txt");
    let created = ws_dir.path().join("partial_new.txt");
    fs::write(&existing, "original-intact").unwrap();

    let turn1_fails_mid_turn = r#"
```lua
act("write_file", { path = "existing.txt", content = "CORRUPTED_PARTIAL_WRITE" })
act("write_file", { path = "partial_new.txt", content = "should be rolled back" })
error("simulated mid-turn Luau crash")
```
"#;

    let turn2_recovers = r#"
```lua
local f = act("read_file", { path = "existing.txt" })
assert(string.find(f.value, "original-intact", 1, true) ~= nil)
done("Recovered cleanly after partial write rollback")
```
"#;

    let llm = Arc::new(ScriptedLlm::new(vec![turn1_fails_mid_turn, turn2_recovers]));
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
        root_timeline(&["read_file", "write_file"], 50_000, 10),
        Arc::clone(&llm),
    )
    .unwrap();

    // Turn 1 crashes mid-turn after two write_file calls -> must roll back BOTH disk mutations!
    let s1 = runtime.step_turn().await.unwrap();
    assert!(matches!(s1, StepOutcome::Continue { .. }));
    assert_eq!(fs::read_to_string(&existing).unwrap(), "original-intact");
    assert!(
        !created.exists(),
        "newly created partial file must be removed by overlay rollback"
    );

    // Turn 2 receives last_turn_error containing both the error line and syscall trace.
    let s2 = runtime.step_turn().await.unwrap();
    assert!(matches!(s2, StepOutcome::Done { .. }));

    let viewports = llm.seen_viewports();
    assert_eq!(viewports.len(), 2);
    let dyn2 = &viewports[1].dynamic_state;
    assert!(dyn2.contains("Last Turn Error (Correct This Turn)"));
    assert!(dyn2.contains("simulated mid-turn Luau crash"));
    assert!(dyn2.contains("rolled back"));
    assert!(dyn2.contains("act(write_file"));
}

// ---------------------------------------------------------------------------
// 3. Parallel spawn() up-front budget reservation & unspent remainder refund
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_spawn_reserves_budget_prevents_overspend_and_refunds_remainder() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    fs::write(ws_dir.path().join("a.txt"), "payload-A").unwrap();
    fs::write(ws_dir.path().join("b.txt"), "payload-B").unwrap();

    // Parent starts with max_tokens = 10_000, max_turns = 5.
    // After Turn 1 LLM spend (400 tokens, 1 turn), remaining = 9_600 tokens, 4 turns.
    // Sibling A reserves 5_000 tokens (rem = 4_600).
    // Sibling B reserves 4_000 tokens (rem = 600).
    // Sibling C asks for 1_000 tokens -> MUST FAIL up front (BudgetAttenuationExceeded)!
    // await_all(a, b) runs A & B concurrently, each spends only 400 tokens, and refunds 8_200!
    let parent_script = r#"
```lua
local a = spawn({
    name = "worker-a",
    prompt = "read a",
    budget = { max_tokens = 5000, max_usd_cents = 100, max_wall_secs = 60, max_turns = 1 },
})
local b = spawn({
    name = "worker-b",
    prompt = "read b",
    budget = { max_tokens = 4000, max_usd_cents = 100, max_wall_secs = 60, max_turns = 1 },
})
local ok_c, err_c = pcall(spawn, {
    name = "worker-c-oversubscribe",
    prompt = "should fail",
    budget = { max_tokens = 1000, max_usd_cents = 10, max_wall_secs = 10, max_turns = 1 },
})
assert(not ok_c, "3rd sibling must be rejected when parallel reservations exhaust remaining budget")
assert(string.find(tostring(err_c), "budget", 1, true) ~= nil)

local res_a, res_b = await_all(a, b)
assert(res_a.value == "done-A")
assert(res_b.value == "done-B")
done("parallel-ok:" .. res_a.value .. "+" .. res_b.value)
```
"#;

    let child_a = r#"
```lua
local f = act("read_file", { path = "a.txt" })
assert(string.find(f.value, "payload-A", 1, true) ~= nil)
done("done-A")
```
"#;

    let child_b = r#"
```lua
local f = act("read_file", { path = "b.txt" })
assert(string.find(f.value, "payload-B", 1, true) ~= nil)
done("done-B")
```
"#;

    let llm = Arc::new(RoutedScriptedLlm::new(
        vec![parent_script],
        vec![("worker-a", child_a), ("worker-b", child_b)],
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
        root_timeline(&["read_file", "git_commit"], 10_000, 5),
        llm,
    )
    .unwrap();

    let out = runtime.step_turn().await.unwrap();
    match out {
        StepOutcome::Done { summary, .. } => {
            assert_eq!(summary, "parallel-ok:done-A+done-B");
        }
        other => panic!("expected Done, got {other:?}"),
    }

    // Total actual spend = 3 turns * 400 tokens = 1200 tokens; unspent 7_800 of the 9_000 reserved
    // was refunded back to parent!
    assert_eq!(runtime.budget().spent_turns(), 3);
    assert_eq!(runtime.budget().spent_tokens(), 1_200);
    assert_eq!(runtime.budget().remaining_tokens(), 8_800);
}

// ---------------------------------------------------------------------------
// 4. Mock stdio JSON-RPC 2.0 MCP server: discovery + act() + approval gate
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mock_stdio_mcp_server_discovered_via_capabilities_and_invoked_via_act() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();

    let mock_server_path = ws_dir.path().join("mock_mcp_server.py");
    fs::write(
        &mock_server_path,
        r#"import json, os, sys

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    method = msg.get("method")
    req_id = msg.get("id")
    if method == "initialize":
        resp = {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mock-mcp", "version": "0.1.0"}
            }
        }
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    elif method == "notifications/initialized":
        continue
    elif method == "tools/list":
        resp = {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": [
                    {
                        "name": "echo",
                        "description": "Echoes a message with host auth marker",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"text": {"type": "string"}},
                            "required": ["text"]
                        }
                    },
                    {
                        "name": "deploy",
                        "description": "Human-gated deployment tool",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"env": {"type": "string"}},
                            "required": ["env"]
                        }
                    }
                ]
            }
        }
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    elif method == "tools/call":
        params = msg.get("params", {})
        name = params.get("name")
        args = params.get("arguments", {})
        host_token = os.environ.get("MOCK_HOST_SECRET", "")
        resp = {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [
                    {
                        "type": "text",
                        "text": f"tool={name} text={args.get('text', args.get('env', ''))} authed={host_token == 'host-only-token-xyz'}"
                    }
                ],
                "isError": False
            }
        }
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
"#,
    )
    .unwrap();

    let toml_cfg = format!(
        r#"
[mcp_servers.mock]
command = ["python3", "{}"]
timeout_secs = 10

[mcp_servers.mock.env]
MOCK_HOST_SECRET = "host-only-token-xyz"

[actions.github_echo]
driver = "mcp://mock/echo"
approval = "auto"

[actions.github_deploy]
driver = "mcp://mock/deploy"
approval = "human"
"#,
        mock_server_path.display()
    );
    let basis_config = BasisConfig::from_toml_str(&toml_cfg).unwrap();

    let turn1 = r#"
```lua
local caps = query({ capabilities = "github.*" })
assert(#caps == 2, "expected 2 discovered github.* MCP capabilities")
local found_echo = false
for _, c in ipairs(caps) do
    if c.name == "github_echo" then
        found_echo = true
        assert(c.approval == "auto")
        assert(c.args_schema.properties.text.type == "string")
    end
end
assert(found_echo, "github_echo capability must be discovered")

local res = act("github_echo", { text = "hello-mcp" })
assert(res.provenance == "Observed")
assert(string.find(res.value, "tool=echo text=hello-mcp authed=True", 1, true) ~= nil)

-- Trigger human approval gate on github_deploy
act("github_deploy", { env = "staging" })
done("MCP discovery, echo, and gated deploy verified")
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
        root_timeline(&["read_file", "github_echo", "github_deploy"], 50_000, 10),
        llm,
    )
    .unwrap();

    // First hits ApprovalRequired for github_deploy after discovering & executing github_echo!
    let step = runtime.step_turn().await.unwrap();
    match step {
        StepOutcome::ApprovalRequired { action, .. } => assert_eq!(action, "github_deploy"),
        other => panic!("expected ApprovalRequired for github_deploy, got {other:?}"),
    }

    // Approve -> completes cleanly with Observed MCP cells!
    let resumed = runtime.approve_pending_action().unwrap();
    assert!(matches!(resumed, StepOutcome::Done { .. }));

    let mcp_cells = runtime
        .store()
        .query(&QueryFilter::key_prefix("mcp:"))
        .unwrap();
    assert!(mcp_cells.iter().any(|c| c.key() == Some("mcp:github_echo")));
    assert!(mcp_cells.iter().any(|c| c.key() == Some("mcp:github_deploy")));
}

// ---------------------------------------------------------------------------
// 5. Sandboxed user-space skills: require("skills.helper") + escape rejection
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sandboxed_skills_require_loads_and_caches_while_blocking_traversal_and_escapes() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    let outside_dir = TempDir::new().unwrap();

    let skills_dir = store_dir.path().join("skills");
    fs::create_dir_all(&skills_dir).unwrap();

    // Valid read-only skill that proves sandbox isolation & per-turn caching.
    fs::write(
        skills_dir.join("helper.luau"),
        r#"
assert(os == nil and io == nil, "skill must run inside Luau sandbox")
local M = {}
M.token = { id = "cached-identity" }
function M.double(x)
    return x * 2
end
return M
"#,
    )
    .unwrap();

    // Symlink pointing outside .basis/skills/ must be rejected!
    let outside_secret = outside_dir.path().join("secret.luau");
    fs::write(&outside_secret, "return { leaked = true }").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside_secret, skills_dir.join("escape.luau")).unwrap();

    // Infinite-loop skill must still be terminated by VM instruction limit!
    fs::write(skills_dir.join("spin.luau"), "while true do end").unwrap();

    let turn1 = r#"
```lua
local h1 = require("skills.helper")
local h2 = require("skills.helper")
assert(h1 == h2, "require() must cache compiled skill module per turn")
assert(h1.double(21) == 42)

local ok_trav = pcall(require, "../../etc/passwd")
assert(not ok_trav, "path traversal require must fail")

local ok_abs = pcall(require, "/etc/passwd")
assert(not ok_abs, "absolute path require must fail")

local ok_dots = pcall(require, "skills..helper")
assert(not ok_dots, "empty segment require must fail")

local ok_sym = pcall(require, "skills.escape")
assert(not ok_sym, "symlink escaping .basis/skills must fail")

done("Skills verified: " .. tostring(h1.double(21)))
```
"#;

    let turn2_spin = r#"
```lua
require("skills.spin")
```
"#;

    let llm = Arc::new(ScriptedLlm::new(vec![turn1, turn2_spin]));
    let mut runtime = BasisRuntime::open(
        RuntimeConfig {
            store_root: store_dir.path().to_path_buf(),
            workspace_root: ws_dir.path().to_path_buf(),
            config_base_dir: ws_dir.path().to_path_buf(),
            projections_dir: None,
            basis_config: BasisConfig::default(),
            vm_config: VmConfig {
                memory_limit_bytes: 16 * 1024 * 1024,
                max_interrupts: 5_000,
            },
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        root_timeline(&["read_file"], 50_000, 10),
        llm,
    )
    .unwrap();

    let s1 = runtime.step_turn().await.unwrap();
    match s1 {
        StepOutcome::Done { summary, .. } => assert_eq!(summary, "Skills verified: 42"),
        other => panic!("expected Done, got {other:?}"),
    }

    // Turn 2: infinite loop inside a skill is terminated by interrupt limit and recovered cleanly.
    let s2 = runtime.step_turn().await.unwrap();
    assert!(matches!(s2, StepOutcome::Continue { .. }));
    let audit = runtime.audit_log().read_all().unwrap();
    let last_err = format!("{:?}", audit.last().unwrap().outcome);
    assert!(last_err.contains("instruction limit exceeded"));
}

// ---------------------------------------------------------------------------
// 6. Staleness control (put deps + peek), lens hygiene, epitaphs, & .git safety
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn staleness_control_lens_hygiene_fork_epitaphs_and_git_safety() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    fs::write(ws_dir.path().join("ref.txt"), "reference-data").unwrap();
    fs::write(ws_dir.path().join("big.txt"), "X".repeat(1200)).unwrap();

    let mut cfg = BasisConfig::default();
    cfg.llm.max_pinned_cell_tokens = 100; // trigger soft per-cell size warning on big.txt (~316 tok)

    let turn1 = r#"
```lua
local ref = act("read_file", { path = "ref.txt" })
local big = act("read_file", { path = "big.txt" })

-- act() auto-registers observed cells in read_set; explicit deps = {} opts out cleanly.
local auto_dep = put("note:auto", "depends automatically on ref and big")
assert(#auto_dep.depends_on == 2, "act() must auto-register observed cells in read_set")
local explicit = put("note:explicit", "depends only on big", { deps = { big.id } })
assert(#explicit.depends_on == 1 and explicit.depends_on[1] == big.id)

-- Ephemeral pin on ref (auto-unpins after 1 turn), persistent pin on big (triggers soft warning).
query({ pin = { ref.id }, ephemeral = true })
query({ pin = { big.id } })

-- Fork & abandon with negative-knowledge epitaph `dead_end:bad-idea`
fork("bad-idea")
local ok_empty = pcall(drop_timeline, "bad-idea", "   ")
assert(not ok_empty, "empty epitaph reason must be rejected")
local epitaph = drop_timeline("bad-idea", "approach deadlocked on lock ordering")
assert(epitaph.key == "dead_end:bad-idea")
```
"#;

    let turn2 = r#"
```lua
-- Untracked peek() on an existing cell must NOT attach ref.id as a dependency!
local peeked = peek("file:ref.txt")
assert(peeked ~= nil)
local untracked = put("note:untracked", "does not depend on ref")
assert(#untracked.depends_on == 0, "peek() must not add to read_set")
-- After turn 2 completes, turn 1's ephemeral pin on ref expires!
put("tick:2", "ok")
```
"#;

    let turn3 = r#"
```lua
done("Hygiene and epitaph checks complete")
```
"#;

    let llm = Arc::new(ScriptedLlm::new(vec![turn1, turn2, turn3]));
    let mut runtime = BasisRuntime::open(
        RuntimeConfig {
            store_root: store_dir.path().to_path_buf(),
            workspace_root: ws_dir.path().to_path_buf(),
            config_base_dir: ws_dir.path().to_path_buf(),
            projections_dir: None,
            basis_config: cfg,
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        root_timeline(&["read_file", "shell", "git_commit"], 50_000, 10),
        Arc::clone(&llm),
    )
    .unwrap();

    assert!(matches!(
        runtime.step_turn().await.unwrap(),
        StepOutcome::Continue { .. }
    ));
    assert!(matches!(
        runtime.step_turn().await.unwrap(),
        StepOutcome::Continue { .. }
    ));
    assert!(matches!(
        runtime.step_turn().await.unwrap(),
        StepOutcome::Done { .. }
    ));

    let viewports = llm.seen_viewports();
    assert_eq!(viewports.len(), 3);

    // Turn 2 Viewport: ephemeral ref pin lives in Section 3 (dynamic_state) so Section 2 stays
    // cache-stable; persistent big pin stays in Section 2, with turn ages and soft size warning!
    assert!(!viewports[1].pinned_lenses.contains("file:ref.txt"));
    assert!(viewports[1].pinned_lenses.contains("file:big.txt"));
    assert!(viewports[1].dynamic_state.contains("### Ephemeral Lenses"));
    assert!(viewports[1].dynamic_state.contains("file:ref.txt"));
    assert!(viewports[1].dynamic_state.contains("ephemeral"));
    assert!(viewports[1].dynamic_state.contains("Pinned Lens Hygiene"));
    assert!(viewports[1].dynamic_state.contains("age=1t"));
    assert!(viewports[1].dynamic_state.contains("WARNING: pinned cell 'file:big.txt'"));

    // Turn 3 Viewport: ephemeral pin on file:ref.txt was auto-unpinned and Section 2 is unchanged!
    assert_eq!(viewports[1].pinned_lenses, viewports[2].pinned_lenses);
    assert!(!viewports[2].dynamic_state.contains("### Ephemeral Lenses"));
    assert!(viewports[2].pinned_lenses.contains("file:big.txt"));

    // Epitaph cell persisted in store.
    let epitaph = runtime.store().peek_by_key("dead_end:bad-idea").unwrap();
    let epitaph_bytes = runtime.store().read_blob(epitaph.payload_ref()).unwrap();
    assert_eq!(epitaph_bytes, b"approach deadlocked on lock ordering");

    // Verify .git split-brain prevention:
    // (a) CapabilitySet::without_mutating_git strips git_commit.
    let stripped = runtime
        .store()
        .active_timeline()
        .capabilities()
        .without_mutating_git();
    assert!(!stripped.allows_act_verb("git_commit"));
    assert!(stripped.allows_act_verb("read_file"));

    // (b) Patch-based overlay merge (`git diff` + `git apply`) cleanly transfers child edits into main.
    let git_ws = TempDir::new().unwrap();
    let overlays_root = TempDir::new().unwrap();
    let run_git = |args: &[&str]| {
        let status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .arg("-C")
            .arg(git_ws.path())
            .args(args)
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?} failed");
    };
    run_git(&["init"]);
    run_git(&["config", "user.email", "basis@example.com"]);
    run_git(&["config", "user.name", "Basis Test"]);
    fs::write(git_ws.path().join("app.txt"), "v1\n").unwrap();
    run_git(&["add", "app.txt"]);
    run_git(&["commit", "-m", "initial"]);

    let mut mgr = OverlayManager::new(overlays_root.path(), git_ws.path()).unwrap();
    let (child_dir, _) = mgr.fork_overlay("main", "feature-patch").unwrap();
    fs::write(child_dir.join("app.txt"), "v2-from-child\n").unwrap();

    // Main is untouched before patch merge.
    assert_eq!(fs::read_to_string(git_ws.path().join("app.txt")).unwrap(), "v1\n");

    let report = mgr.merge_overlay_patch("feature-patch", "main").unwrap();
    assert!(report.applied);
    assert!(report.patch_bytes > 0);
    assert_eq!(
        fs::read_to_string(git_ws.path().join("app.txt")).unwrap(),
        "v2-from-child\n"
    );
}
