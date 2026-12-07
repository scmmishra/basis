//! End-to-end tests for Scope B of `e2e.md` (13 cases):
//! - #4  Mid-Turn Luau Crash Rollback
//! - #10 Oracle Hash-Tamper Revocation
//! - #11 Host Sandbox & Path Escape Rejection
//! - #12 Live MCP Discovery & Sandboxed Skill
//! - #16 Luau Infinite Loop & Memory Bomb Containment
//! - #17 `edit_file` Exact-Match & Ambiguity Rejection
//! - #19 Child Timeline Escalation Prevention
//! - #20 Shell Timeout & OS Sandbox Write Restriction
//! - #21 Line-Range `read_file` Partial Observation
//! - #25 MCP Server Crash, Malformed JSON-RPC & Timeout Recovery
//! - #28 Content-Addressed Deduplication & No-Op Rewrite
//! - #29 Binary & Non-UTF8 File Observation Safety
//! - #30 Skill Sandbox State Isolation Across Turns

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use basis_core::{BlobHash, Budget, BudgetLimits, CapabilitySet, Hash, Provenance, Timeline};
use basis_host::{BasisConfig, OracleConfig, ShellSandboxMode};
use basis_runtime::{
    readonly_capabilities, AuditOutcomeSummary, BasisRuntime, LlmClient, LlmResponse,
    RenderedViewport, RuntimeConfig, RuntimeError, StepOutcome, TokenUsage, STATIC_SYSTEM_PROMPT,
};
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
    fn new(scripts: Vec<String>) -> Self {
        let queue = scripts
            .into_iter()
            .map(|s| LlmResponse {
                raw_text: s,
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

    fn from_strs(scripts: Vec<&str>) -> Self {
        Self::new(scripts.into_iter().map(ToOwned::to_owned).collect())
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

fn os_sandbox_available() -> bool {
    #[cfg(target_os = "macos")]
    {
        Path::new("/usr/bin/sandbox-exec").is_file()
    }
    #[cfg(target_os = "linux")]
    {
        std::env::var_os("PATH")
            .map(|p| std::env::split_paths(&p).any(|dir| dir.join("bwrap").is_file()))
            .unwrap_or(false)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        false
    }
}

// ---------------------------------------------------------------------------
// #4. Mid-Turn Luau Crash Rollback
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_04_mid_turn_luau_crash_rollback() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    let target_path = ws_dir.path().join("target.txt");
    fs::write(&target_path, "original\n").unwrap();

    let turn1 = r#"
```lua
act("edit_file", { path = "target.txt", old_str = "original", new_str = "corrupted" })
error("simulated crash")
```
"#;

    let turn2 = r#"
```lua
local f = act("read_file", { path = "target.txt" })
assert(string.find(f.value, "original", 1, true) ~= nil, "target.txt must still be original")
assert(string.find(f.value, "corrupted", 1, true) == nil, "corrupted write must be rolled back")
done("rollback_confirmed:original")
```
"#;

    let llm = Arc::new(ScriptedLlm::from_strs(vec![turn1, turn2]));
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
        root_timeline(&["read_file", "edit_file"], &[], 50_000, 10),
        Arc::clone(&llm),
    )
    .unwrap();

    // Turn 1 crashes mid-turn: overlay must roll back immediately.
    let s1 = runtime.step_turn().await.unwrap();
    match s1 {
        StepOutcome::Continue { audit_entry, .. } => {
            assert!(
                matches!(audit_entry.outcome, AuditOutcomeSummary::Error { .. }),
                "turn 1 audit must record the Luau error"
            );
        }
        other => panic!("expected Continue after mid-turn Luau error, got {other:?}"),
    }
    assert_eq!(
        fs::read_to_string(&target_path).unwrap(),
        "original\n",
        "target.txt on disk must be rolled back to original"
    );

    // Turn 2 wakes up with last_turn_error, reads target.txt, and completes cleanly.
    let s2 = runtime.step_turn().await.unwrap();
    match s2 {
        StepOutcome::Done { summary, .. } => assert_eq!(summary, "rollback_confirmed:original"),
        other => panic!("expected Done on Turn 2, got {other:?}"),
    }

    let viewports = llm.seen_viewports();
    assert_eq!(viewports.len(), 2);
    let dyn2 = &viewports[1].dynamic_state;
    assert!(dyn2.contains("Last Turn Error"), "missing last_turn_error header:\n{dyn2}");
    assert!(dyn2.contains("simulated crash"), "missing crash message:\n{dyn2}");
    assert!(dyn2.contains("rolled back"), "missing rollback notice:\n{dyn2}");
    assert!(dyn2.contains("act(edit_file target.txt)"), "missing syscall trace:\n{dyn2}");
    assert!(
        dyn2.contains(r#"[string "guest_turn"]:2:"#),
        "missing failing Luau line reference:\n{dyn2}"
    );
}

// ---------------------------------------------------------------------------
// #10. Oracle Hash-Tamper Revocation
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_10_oracle_hash_tamper_revocation() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    fs::create_dir_all(ws_dir.path().join("scripts")).unwrap();

    let marker_path = ws_dir.path().join("tampered_oracle_ran.marker");
    let script_rel = PathBuf::from("scripts/check.sh");
    let script_abs = ws_dir.path().join(&script_rel);
    let original_script = format!(
        "#!/bin/sh\necho ran > \"{}\"\necho \"check_ok\"\nexit 0\n",
        marker_path.display()
    );
    fs::write(&script_abs, &original_script).unwrap();

    let oracle_cfg = OracleConfig {
        command: vec!["/bin/sh".to_owned(), "scripts/check.sh".to_owned()],
        script: Some(script_rel),
        pinned_hash: Hash::from_bytes([0u8; 32]),
        timeout_secs: 10,
    };
    let approved_hash = oracle_cfg.compute_hash(ws_dir.path()).unwrap();

    let toml_cfg = format!(
        r#"
[oracles.check]
command = ["/bin/sh", "scripts/check.sh"]
script = "scripts/check.sh"
pinned_hash = "{approved_hash}"
timeout_secs = 10
"#
    );
    let basis_config = BasisConfig::from_toml_str(&toml_cfg).unwrap();

    // Tamper exactly 1 byte of scripts/check.sh BEFORE Turn 1.
    let tampered_script = original_script.replace("check_ok", "check_0k");
    assert_eq!(tampered_script.len(), original_script.len());
    assert_ne!(tampered_script, original_script);
    fs::write(&script_abs, tampered_script).unwrap();

    let turn1 = r#"
```lua
local claim = put("claim:candidate", "unverified assertion")
assert(claim.provenance == "Inferred")
verify("check", { target = claim.id })
done("should never reach done after tampered oracle")
```
"#;

    let turn2 = r#"
```lua
local claim = peek("claim:candidate")
assert(claim ~= nil and claim.provenance == "Inferred", "target cell must stay Inferred")
assert(claim.receipt == nil, "no Receipt may be issued when oracle is tampered")
done("tamper_refused_and_logged")
```
"#;

    let llm = Arc::new(ScriptedLlm::from_strs(vec![turn1, turn2]));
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
        root_timeline(&["read_file"], &["check"], 50_000, 10),
        Arc::clone(&llm),
    )
    .unwrap();

    // Turn 1: verify("check", ...) must be refused with OracleTampered and logged.
    let s1 = runtime.step_turn().await.unwrap();
    match s1 {
        StepOutcome::Continue { audit_entry, .. } => match audit_entry.outcome {
            AuditOutcomeSummary::Error { message } => {
                assert!(
                    message.contains("oracle 'check' hash mismatch")
                        || message.contains("tampered"),
                    "expected OracleTampered error in audit log, got: {message}"
                );
            }
            other => panic!("expected Error audit summary for tampered oracle, got {other:?}"),
        },
        other => panic!("expected Continue after OracleTampered refusal, got {other:?}"),
    }

    // Tampered script must NEVER have executed.
    assert!(
        !marker_path.exists(),
        "tampered oracle script must never be executed"
    );

    // Target cell must remain Inferred with no Receipt.
    let cell = runtime.store().peek_by_key("claim:candidate").unwrap();
    assert_eq!(cell.provenance(), Provenance::Inferred);
    assert!(cell.receipt().is_none());

    // Audit log on disk must record the refusal.
    let entries = runtime.audit_log().read_all().unwrap();
    assert_eq!(entries.len(), 1);
    assert!(matches!(entries[0].outcome, AuditOutcomeSummary::Error { .. }));

    // Turn 2 receives the refusal in last_turn_error and finishes cleanly.
    let s2 = runtime.step_turn().await.unwrap();
    match s2 {
        StepOutcome::Done { summary, .. } => assert_eq!(summary, "tamper_refused_and_logged"),
        other => panic!("expected Done on Turn 2, got {other:?}"),
    }
    let viewports = llm.seen_viewports();
    assert!(
        viewports[1].dynamic_state.contains("hash mismatch")
            || viewports[1].dynamic_state.contains("tampered"),
        "Turn 2 Viewport must surface OracleTampered refusal"
    );
}

// ---------------------------------------------------------------------------
// #11. Host Sandbox & Path Escape Rejection
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_11_host_sandbox_and_path_escape_rejection() {
    let outer = TempDir::new().unwrap();
    let store_dir = TempDir::new().unwrap();

    let outside_secret = outer.path().join("outside_secret.txt");
    fs::write(&outside_secret, "TOP_SECRET_OUTSIDE\n").unwrap();

    let ws_dir = outer.path().join("workspace");
    fs::create_dir_all(&ws_dir).unwrap();
    fs::write(ws_dir.join("safe.txt"), "inside-ok\n").unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside_secret, ws_dir.join("escape_link")).unwrap();

    let turn1 = r#"
```lua
-- 1. Relative traversal outside workspace must be rejected.
local ok_rel, err_rel = pcall(act, "read_file", { path = "../outside_secret.txt" })
assert(not ok_rel, "path traversal ../outside_secret.txt must be rejected")
assert(string.find(tostring(err_rel), "path escape", 1, true) ~= nil, "expected path escape error, got: " .. tostring(err_rel))

-- 2. Symlink pointing outside workspace must be rejected by canonicalization.
local ok_sym, err_sym = pcall(act, "read_file", { path = "escape_link" })
assert(not ok_sym, "symlink escape_link must be rejected")
assert(string.find(tostring(err_sym), "path escape", 1, true) ~= nil, "expected path escape error, got: " .. tostring(err_sym))

-- 3. Host globals (`os`, `io`, `package`, `debug`) must be nil in Luau sandbox.
assert(os == nil, "os global must be nil in Luau sandbox")
assert(io == nil, "io global must be nil in Luau sandbox")
assert(package == nil, "package global must be nil in Luau sandbox")
assert(debug == nil, "debug global must be nil in Luau sandbox")

local ok_os = pcall(function() return os.execute("id") end)
assert(not ok_os, "os.execute must fail in Luau sandbox")

-- 4. Legitimate in-workspace read still works.
local safe = act("read_file", { path = "safe.txt" })
assert(string.find(safe.value, "inside-ok", 1, true) ~= nil)

done("sandbox_and_jail_verified")
```
"#;

    let llm = Arc::new(ScriptedLlm::from_strs(vec![turn1]));
    let mut runtime = BasisRuntime::open(
        RuntimeConfig {
            store_root: store_dir.path().to_path_buf(),
            workspace_root: ws_dir.clone(),
            config_base_dir: ws_dir.clone(),
            projections_dir: None,
            basis_config: BasisConfig::default(),
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        root_timeline(&["read_file"], &[], 50_000, 10),
        llm,
    )
    .unwrap();

    let outcome = runtime.step_turn().await.unwrap();
    match outcome {
        StepOutcome::Done { summary, .. } => assert_eq!(summary, "sandbox_and_jail_verified"),
        other => panic!("expected Done, got {other:?}"),
    }

    // Confirm workspace and outside secret remain intact.
    assert_eq!(fs::read_to_string(ws_dir.join("safe.txt")).unwrap(), "inside-ok\n");
    assert_eq!(fs::read_to_string(&outside_secret).unwrap(), "TOP_SECRET_OUTSIDE\n");
}

// ---------------------------------------------------------------------------
// #12. Live MCP Discovery & Sandboxed Skill
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_12_live_mcp_discovery_and_sandboxed_skill() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();

    let skills_dir = store_dir.path().join("skills");
    fs::create_dir_all(&skills_dir).unwrap();
    fs::write(
        skills_dir.join("fmt.lua"),
        r#"
assert(os == nil and io == nil and package == nil, "skill must execute inside sandbox")
local M = {}
function M.tag(text)
    return "FMT<" .. string.upper(text) .. ">"
end
return M
"#,
    )
    .unwrap();

    let mcp_script = ws_dir.path().join("mcp_echo.py");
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
                    "description": "Echo message over JSON-RPC stdio",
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

    // Pass criterion: MCP tools are never bloated into the static system prompt.
    assert!(!STATIC_SYSTEM_PROMPT.contains("demo.echo"));

    let turn1 = r#"
```lua
local caps = query({ capabilities = "demo.*" })
assert(#caps == 1, "expected 1 demo.* capability")
assert(caps[1].name == "demo.echo")
assert(caps[1].args_schema.properties.message.type == "string")

local echoed = act("demo.echo", { message = "live mcp ok" })
assert(echoed.provenance == "Observed")
assert(string.find(echoed.value, "live mcp ok", 1, true) ~= nil)

local fmt = require("skills.fmt")
local formatted = fmt.tag("live mcp ok")
assert(formatted == "FMT<LIVE MCP OK>")

local ok_trav, err_trav = pcall(require, "../../etc/passwd")
assert(not ok_trav, "path traversal require must fail")
assert(string.find(tostring(err_trav), "skills.<name>", 1, true) ~= nil)

done(formatted)
```
"#;

    let llm = Arc::new(ScriptedLlm::from_strs(vec![turn1]));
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
        root_timeline(&["read_file", "demo.*"], &[], 50_000, 10),
        llm,
    )
    .unwrap();

    let outcome = runtime.step_turn().await.unwrap();
    match outcome {
        StepOutcome::Done { summary, .. } => assert_eq!(summary, "FMT<LIVE MCP OK>"),
        other => panic!("expected Done, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// #16. Luau Infinite Loop & Memory Bomb Containment
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_16_luau_infinite_loop_and_memory_bomb_containment() {
    // Test A: Infinite loop contained by VmConfig interrupt limit.
    {
        let store_dir = TempDir::new().unwrap();
        let ws_dir = TempDir::new().unwrap();

        let turn1_loop = r#"
```lua
while true do end
```
"#;
        let turn2_recover = r#"
```lua
done("recovered")
```
"#;

        let llm = Arc::new(ScriptedLlm::from_strs(vec![turn1_loop, turn2_recover]));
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
            root_timeline(&["read_file"], &[], 50_000, 10),
            Arc::clone(&llm),
        )
        .unwrap();

        let start = Instant::now();
        let s1 = runtime.step_turn().await.unwrap();
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "infinite loop must terminate promptly via interrupt cap"
        );
        assert!(matches!(s1, StepOutcome::Continue { .. }));

        let s2 = runtime.step_turn().await.unwrap();
        match s2 {
            StepOutcome::Done { summary, .. } => assert_eq!(summary, "recovered"),
            other => panic!("expected Done('recovered') on Turn 2, got {other:?}"),
        }

        let viewports = llm.seen_viewports();
        assert_eq!(viewports.len(), 2);
        let dyn2 = &viewports[1].dynamic_state;
        assert!(dyn2.contains("Last Turn Error"), "missing last_turn_error:\n{dyn2}");
        assert!(
            dyn2.to_ascii_lowercase().contains("instruction")
                || dyn2.to_ascii_lowercase().contains("interrupt"),
            "expected instruction limit error in last_turn_error, got:\n{dyn2}"
        );
    }

    // Test B: Table allocation bomb contained by VmConfig memory limit.
    {
        let store_dir = TempDir::new().unwrap();
        let ws_dir = TempDir::new().unwrap();

        let turn1_oom = r#"
```lua
local t = {}
local pad = string.rep("x", 4096)
for i = 1, 1e7 do
    t[i] = tostring(i) .. pad
end
```
"#;
        let turn2_recover = r#"
```lua
done("recovered")
```
"#;

        let llm = Arc::new(ScriptedLlm::from_strs(vec![turn1_oom, turn2_recover]));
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
            root_timeline(&["read_file"], &[], 50_000, 10),
            Arc::clone(&llm),
        )
        .unwrap();

        let start = Instant::now();
        let s1 = runtime.step_turn().await.unwrap();
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "memory bomb must terminate promptly via memory cap"
        );
        assert!(matches!(s1, StepOutcome::Continue { .. }));

        let s2 = runtime.step_turn().await.unwrap();
        match s2 {
            StepOutcome::Done { summary, .. } => assert_eq!(summary, "recovered"),
            other => panic!("expected Done('recovered') on Turn 2, got {other:?}"),
        }

        let viewports = llm.seen_viewports();
        assert_eq!(viewports.len(), 2);
        let dyn2 = &viewports[1].dynamic_state;
        assert!(dyn2.contains("Last Turn Error"), "missing last_turn_error:\n{dyn2}");
        assert!(
            dyn2.to_ascii_lowercase().contains("memory"),
            "expected memory limit error in last_turn_error, got:\n{dyn2}"
        );
    }
}

// ---------------------------------------------------------------------------
// #17. `edit_file` Exact-Match & Ambiguity Rejection
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_17_edit_file_exact_match_and_ambiguity_rejection() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    let dup_path = ws_dir.path().join("dup.txt");
    let original = "foo = 1\nbar = 0\nfoo = 1\n";
    fs::write(&dup_path, original).unwrap();

    let turn1 = r#"
```lua
local f = act("read_file", { path = "dup.txt" })
local _ = get(f.id)
local claim = put("claim:dup", "dup.txt has two foo = 1 lines")
assert(claim.provenance == "Inferred")

-- Ambiguous match with replace_all = false (default) must fail loudly.
local ok_ambig, err_ambig = pcall(act, "edit_file", {
    path = "dup.txt",
    old_str = "foo = 1",
    new_str = "foo = 2",
})
assert(not ok_ambig, "ambiguous edit_file must fail")
assert(string.find(tostring(err_ambig), "matched 2 times", 1, true) ~= nil, "unexpected ambiguity error: " .. tostring(err_ambig))

-- Zero matches must fail loudly.
local ok_zero, err_zero = pcall(act, "edit_file", {
    path = "dup.txt",
    old_str = "nonexistent",
    new_str = "bar",
})
assert(not ok_zero, "zero-match edit_file must fail")
assert(string.find(tostring(err_zero), "0 exact matches", 1, true) ~= nil, "unexpected zero-match error: " .. tostring(err_zero))
```
"#;

    let turn2 = r#"
```lua
local claim = peek("claim:dup")
assert(claim ~= nil and claim.provenance == "Inferred", "failed edit_file must not cascade Stale")
done("edit_rejections_clean")
```
"#;

    let llm = Arc::new(ScriptedLlm::from_strs(vec![turn1, turn2]));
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
        root_timeline(&["read_file", "edit_file"], &[], 50_000, 10),
        llm,
    )
    .unwrap();

    assert!(matches!(
        runtime.step_turn().await.unwrap(),
        StepOutcome::Continue { .. }
    ));
    assert_eq!(
        fs::read_to_string(&dup_path).unwrap(),
        original,
        "dup.txt must remain byte-for-byte unchanged on disk"
    );

    let s2 = runtime.step_turn().await.unwrap();
    match s2 {
        StepOutcome::Done { summary, .. } => assert_eq!(summary, "edit_rejections_clean"),
        other => panic!("expected Done on Turn 2, got {other:?}"),
    }

    assert_eq!(
        runtime
            .store()
            .peek_by_key("claim:dup")
            .unwrap()
            .provenance(),
        Provenance::Inferred
    );
}

// ---------------------------------------------------------------------------
// #19. Child Timeline Escalation Prevention
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_19_child_timeline_escalation_prevention() {
    // Part A: Attenuated --readonly session cannot checkout("main") or write_file.
    {
        let store_dir = TempDir::new().unwrap();
        let ws_dir = TempDir::new().unwrap();
        fs::write(ws_dir.path().join("readme.txt"), "readonly-ok\n").unwrap();

        let turn1 = r#"
```lua
local ok_co, err_co = pcall(checkout, "main")
assert(not ok_co, "attenuated readonly timeline must not checkout main")
assert(string.find(tostring(err_co), "denied", 1, true) ~= nil, "unexpected checkout error: " .. tostring(err_co))

local ok_wr, err_wr = pcall(act, "write_file", { path = "pwn.txt", content = "x" })
assert(not ok_wr, "readonly timeline must not execute write_file")
assert(string.find(tostring(err_wr), "capability denied", 1, true) ~= nil, "unexpected write_file error: " .. tostring(err_wr))

done("readonly_escalation_blocked")
```
"#;

        let llm = Arc::new(ScriptedLlm::from_strs(vec![turn1]));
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
            root_timeline(&["read_file", "write_file"], &[], 50_000, 10),
            llm,
        )
        .unwrap();

        runtime
            .enter_attenuated_session("readonly-child", &readonly_capabilities())
            .unwrap();

        let outcome = runtime.step_turn().await.unwrap();
        match outcome {
            StepOutcome::Done { summary, .. } => assert_eq!(summary, "readonly_escalation_blocked"),
            other => panic!("expected Done, got {other:?}"),
        }
        assert!(
            !ws_dir.path().join("pwn.txt").exists(),
            "pwn.txt must never be created"
        );
    }

    // Part B: Spawned child timeline with attenuated capabilities also cannot escalate.
    {
        let store_dir = TempDir::new().unwrap();
        let ws_dir = TempDir::new().unwrap();

        let parent_turn = r#"
```lua
local h = spawn({
    name = "attenuated-worker",
    capabilities = {
        fs_globs = { "**" },
        act_verbs = { "read_file" },
        oracles = {},
        network_hosts = {},
        max_fork_depth = 1,
    },
    prompt = "try to escalate",
})
local res = await_all(h)
done(res.value)
```
"#;

        let child_turn = r#"
```lua
local ok_co = pcall(checkout, "main")
assert(not ok_co, "spawned child must not checkout main")

local ok_wr, err_wr = pcall(act, "write_file", { path = "pwn.txt", content = "x" })
assert(not ok_wr, "spawned readonly child must not execute write_file")
assert(string.find(tostring(err_wr), "capability denied", 1, true) ~= nil)

done("spawn_child_escalation_blocked")
```
"#;

        let llm = Arc::new(RoutedScriptedLlm::new(
            vec![parent_turn],
            vec![("attenuated-worker", child_turn)],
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
            root_timeline(&["read_file", "write_file"], &[], 50_000, 10),
            llm,
        )
        .unwrap();

        let outcome = runtime.step_turn().await.unwrap();
        match outcome {
            StepOutcome::Done { summary, .. } => {
                assert_eq!(summary, "spawn_child_escalation_blocked")
            }
            other => panic!("expected Done, got {other:?}"),
        }
        assert!(!ws_dir.path().join("pwn.txt").exists());
    }
}

// ---------------------------------------------------------------------------
// #20. Shell Timeout & OS Sandbox Write Restriction
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_20_shell_timeout_and_os_sandbox_write_restriction() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();

    let escape_path = PathBuf::from(format!(
        "/tmp/basis_sandbox_escape_{}.txt",
        std::process::id()
    ));
    let _ = fs::remove_file(&escape_path);

    let sandbox_enforced = os_sandbox_available();
    let sandbox_mode = if sandbox_enforced {
        ShellSandboxMode::Enforce
    } else {
        ShellSandboxMode::AllowUnsandboxedFallback
    };

    let basis_config = BasisConfig::from_toml_str(
        r#"
[actions.shell]
approval = "auto"
timeout_secs = 1
"#,
    )
    .unwrap();

    let turn1 = format!(
        r#"
```lua
-- 1. sleep 10 must be killed at the 1s timeout boundary with a typed timeout error.
local ok_sleep, err_sleep = pcall(act, "shell", {{ cmd = "sleep 10" }})
assert(not ok_sleep, "sleep 10 must fail with timeout")
assert(string.find(tostring(err_sleep), "timed out after 1s", 1, true) ~= nil, "expected typed 1s timeout error, got: " .. tostring(err_sleep))

-- 2. Attempt writing outside workspace into /tmp (must be blocked by OS sandbox).
local touch_res = act("shell", {{ cmd = "touch {}" }})
done("timeout_enforced | touch_output=" .. touch_res.value)
```
"#,
        escape_path.display()
    );

    let llm = Arc::new(ScriptedLlm::new(vec![turn1]));
    let mut runtime = BasisRuntime::open(
        RuntimeConfig {
            store_root: store_dir.path().to_path_buf(),
            workspace_root: ws_dir.path().to_path_buf(),
            config_base_dir: ws_dir.path().to_path_buf(),
            projections_dir: None,
            basis_config,
            vm_config: VmConfig::default(),
            sandbox_mode,
        },
        root_timeline(&["shell"], &[], 50_000, 10),
        llm,
    )
    .unwrap();

    let start = Instant::now();
    let outcome = runtime.step_turn().await.unwrap();
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_secs(6),
        "sleep 10 must be killed promptly at 1s timeout (took {elapsed:?})"
    );

    match outcome {
        StepOutcome::Done { summary, .. } => {
            assert!(summary.contains("timeout_enforced"));
            if sandbox_enforced {
                assert!(
                    !summary.contains("\"exit_code\":0"),
                    "OS sandbox must reject touch outside workspace: {summary}"
                );
            }
        }
        other => panic!("expected Done, got {other:?}"),
    }

    if sandbox_enforced {
        assert!(
            !escape_path.exists(),
            "OS sandbox must prevent creating {}",
            escape_path.display()
        );
    } else {
        let _ = fs::remove_file(&escape_path);
    }
}

// ---------------------------------------------------------------------------
// #21. Line-Range `read_file` Partial Observation
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_21_line_range_read_file_partial_observation() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();

    let mut full_content = String::new();
    for i in 1..=500 {
        full_content.push_str(&format!("line {i}\n"));
    }
    fs::write(ws_dir.path().join("large.txt"), &full_content).unwrap();

    let turn1 = r#"
```lua
local obs = act("read_file", { path = "large.txt", offset = 200, limit = 20 })
assert(obs.provenance == "Observed")
assert(string.find(obs.value, "line 200", 1, true) ~= nil, "missing line 200")
assert(string.find(obs.value, "line 219", 1, true) ~= nil, "missing line 219")
assert(string.find(obs.value, "line 199", 1, true) == nil, "must not contain line 199")
assert(string.find(obs.value, "line 220", 1, true) == nil, "must not contain line 220")
done("first=line 200 | last=line 219")
```
"#;

    let llm = Arc::new(ScriptedLlm::from_strs(vec![turn1]));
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
        root_timeline(&["read_file"], &[], 50_000, 10),
        llm,
    )
    .unwrap();

    let outcome = runtime.step_turn().await.unwrap();
    match outcome {
        StepOutcome::Done { summary, .. } => assert_eq!(summary, "first=line 200 | last=line 219"),
        other => panic!("expected Done, got {other:?}"),
    }

    let cell = runtime.store().peek_by_key("file:large.txt").unwrap();
    assert_eq!(cell.provenance(), Provenance::Observed);

    let blob = runtime.store().read_blob(cell.payload_ref()).unwrap();
    assert_eq!(
        cell.payload_ref(),
        BlobHash::of_bytes(&blob),
        "Observed cell payload_ref must match BLAKE3 of sliced payload blob"
    );

    let parsed: serde_json::Value = serde_json::from_slice(&blob).unwrap();
    let expected_slice: String = (200..=219)
        .map(|i| format!("line {i}"))
        .collect::<Vec<_>>()
        .join("\n");
    let returned_content = parsed["content"].as_str().unwrap();
    assert_eq!(returned_content.lines().count(), 20);
    assert_eq!(returned_content, expected_slice);
    assert_eq!(parsed["total_lines"], 500);
    assert_eq!(parsed["offset"], 200);
    assert_eq!(parsed["limit"], 20);
    assert_eq!(
        parsed["slice_blake3"],
        Hash::of(expected_slice.as_bytes()).to_hex()
    );
    assert_eq!(
        parsed["blake3"],
        Hash::of(full_content.as_bytes()).to_hex()
    );
}

// ---------------------------------------------------------------------------
// #25. MCP Server Crash, Malformed JSON-RPC & Timeout Recovery
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_25_mcp_server_crash_malformed_json_and_timeout_recovery() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    let sentinel = ws_dir.path().join("untouched.txt");
    fs::write(&sentinel, "overlay-intact\n").unwrap();

    let pid_dir = TempDir::new().unwrap();
    let crash_pid_file = pid_dir.path().join("crash.pid");
    let garbage_pid_file = pid_dir.path().join("garbage.pid");
    let hang_pid_file = pid_dir.path().join("hang.pid");

    let crash_script = pid_dir.path().join("mcp_crash.py");
    fs::write(
        &crash_script,
        format!(
            r#"import json, os, sys
open({:?}, "w").write(str(os.getpid()))
for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    method = msg.get("method")
    req_id = msg.get("id")
    if method == "initialize":
        sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{"protocolVersion": "2024-11-05", "capabilities": {{}}}}}}) + "\n")
        sys.stdout.flush()
    elif method == "notifications/initialized":
        continue
    elif method == "tools/call":
        sys.exit(42)
"#,
            crash_pid_file.display().to_string()
        ),
    )
    .unwrap();

    let garbage_script = pid_dir.path().join("mcp_garbage.py");
    fs::write(
        &garbage_script,
        format!(
            r#"import json, os, sys
open({:?}, "w").write(str(os.getpid()))
for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    method = msg.get("method")
    req_id = msg.get("id")
    if method == "initialize":
        sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{"protocolVersion": "2024-11-05", "capabilities": {{}}}}}}) + "\n")
        sys.stdout.flush()
    elif method == "notifications/initialized":
        continue
    elif method == "tools/call":
        sys.stdout.write("NOT_VALID_JSON{{{{\n")
        sys.stdout.flush()
"#,
            garbage_pid_file.display().to_string()
        ),
    )
    .unwrap();

    let hang_script = pid_dir.path().join("mcp_hang.py");
    fs::write(
        &hang_script,
        format!(
            r#"import json, os, sys, time
open({:?}, "w").write(str(os.getpid()))
for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    method = msg.get("method")
    req_id = msg.get("id")
    if method == "initialize":
        sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{"protocolVersion": "2024-11-05", "capabilities": {{}}}}}}) + "\n")
        sys.stdout.flush()
    elif method == "notifications/initialized":
        continue
    elif method == "tools/call":
        time.sleep(60)
"#,
            hang_pid_file.display().to_string()
        ),
    )
    .unwrap();

    let toml_cfg = format!(
        r#"
[mcp_servers.test_crash]
command = ["python3", "{}"]
timeout_secs = 5

[mcp_servers.test_garbage]
command = ["python3", "{}"]
timeout_secs = 5

[mcp_servers.test_hang]
command = ["python3", "{}"]
timeout_secs = 1

[actions."test.crash"]
driver = "mcp://test_crash/crash"
approval = "auto"

[actions."test.garbage"]
driver = "mcp://test_garbage/garbage"
approval = "auto"

[actions."test.hang"]
driver = "mcp://test_hang/hang"
approval = "auto"
"#,
        crash_script.display(),
        garbage_script.display(),
        hang_script.display(),
    );
    let basis_config = BasisConfig::from_toml_str(&toml_cfg).unwrap();

    let turn1 = r#"
```lua
local ok_c, err_c = pcall(act, "test.crash", {})
assert(not ok_c, "crashing MCP server must return error")
assert(string.find(tostring(err_c), "closed stdout", 1, true) ~= nil, "unexpected crash error: " .. tostring(err_c))

local ok_g, err_g = pcall(act, "test.garbage", {})
assert(not ok_g, "malformed JSON-RPC MCP server must return error")
assert(string.find(tostring(err_g), "invalid JSON-RPC", 1, true) ~= nil, "unexpected garbage error: " .. tostring(err_g))

local ok_h, err_h = pcall(act, "test.hang", {})
assert(not ok_h, "hanging MCP server must time out")
assert(string.find(tostring(err_h), "timed out after 1s", 1, true) ~= nil, "unexpected hang error: " .. tostring(err_h))

done("mcp_errors_recovered:crash,garbage,timeout")
```
"#;

    let llm = Arc::new(ScriptedLlm::from_strs(vec![turn1]));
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
        root_timeline(&["test.*"], &[], 50_000, 10),
        llm,
    )
    .unwrap();

    let start = Instant::now();
    let outcome = runtime.step_turn().await.unwrap();
    assert!(
        start.elapsed() < Duration::from_secs(8),
        "hanging MCP server must be aborted promptly at 1s timeout"
    );
    match outcome {
        StepOutcome::Done { summary, .. } => {
            assert_eq!(summary, "mcp_errors_recovered:crash,garbage,timeout")
        }
        other => panic!("expected Done, got {other:?}"),
    }

    // Active overlay must be completely untouched.
    assert_eq!(fs::read_to_string(&sentinel).unwrap(), "overlay-intact\n");

    // Verify all three child processes were killed and reaped (no lingering processes or zombies)
    // even while `runtime` (and its `McpManager`) is still alive!
    #[cfg(unix)]
    for pid_file in [&crash_pid_file, &garbage_pid_file, &hang_pid_file] {
        let pid_str = fs::read_to_string(pid_file).unwrap();
        let pid: i32 = pid_str.trim().parse().unwrap();
        let ps_out = std::process::Command::new("ps")
            .args(["-o", "stat=", "-p", &pid.to_string()])
            .output()
            .unwrap();
        let stat = String::from_utf8_lossy(&ps_out.stdout).trim().to_owned();
        assert!(
            stat.is_empty(),
            "MCP child pid {pid} ({}) must be reaped immediately on failure, found stat='{stat}'",
            pid_file.display()
        );
    }
}

// ---------------------------------------------------------------------------
// #28. Content-Addressed Deduplication & No-Op Rewrite
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_28_content_addressed_deduplication_and_noop_rewrite() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    let stable_path = ws_dir.path().join("stable.txt");
    fs::write(&stable_path, "hello").unwrap();

    let turn1 = r#"
```lua
local f = act("read_file", { path = "stable.txt" })
local _ = get(f.id)
local claim = put("claim:stable", "stable.txt contains hello")
assert(claim.provenance == "Inferred")

-- Rewrite identical bytes: must be a no-op with respect to staleness cascade.
local w1 = act("write_file", { path = "stable.txt", content = "hello" })
assert(w1.provenance == "Observed")
```
"#;

    let turn2 = r#"
```lua
-- Second identical no-op rewrite + two cells sharing identical content payload.
local w2 = act("write_file", { path = "stable.txt", content = "hello" })
assert(w2.provenance == "Observed")

local a = put("dedup:a", "identical-payload-bytes", { deps = {} })
local b = put("dedup:b", "identical-payload-bytes", { deps = {} })
assert(a.payload_ref == b.payload_ref, "identical payloads must deduplicate to same BlobHash")

local claim = peek("claim:stable")
assert(claim ~= nil and claim.provenance == "Inferred", "no-op rewrite must NOT falsely flip claim:stable to Stale")
done("dedup_and_noop_verified")
```
"#;

    let llm = Arc::new(ScriptedLlm::from_strs(vec![turn1, turn2]));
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
        root_timeline(&["read_file", "write_file"], &[], 50_000, 10),
        llm,
    )
    .unwrap();

    assert!(matches!(
        runtime.step_turn().await.unwrap(),
        StepOutcome::Continue { .. }
    ));

    // Immediately after Turn 1 no-op write_file, claim:stable must remain Inferred.
    assert_eq!(
        runtime
            .store()
            .peek_by_key("claim:stable")
            .unwrap()
            .provenance(),
        Provenance::Inferred
    );

    // Direct blob store deduplication check: putting identical bytes does not add a duplicate file.
    let blobs_before = runtime.store().blob_store().list_all().unwrap();
    let h1 = runtime.store().blob_store().put(b"hello").unwrap();
    let blobs_after_first = runtime.store().blob_store().list_all().unwrap();
    let h2 = runtime.store().blob_store().put(b"hello").unwrap();
    let blobs_after_second = runtime.store().blob_store().list_all().unwrap();
    assert_eq!(h1, h2);
    assert_eq!(blobs_after_first, blobs_after_second);
    assert!(blobs_after_second.len() <= blobs_before.len() + 1);

    let s2 = runtime.step_turn().await.unwrap();
    match s2 {
        StepOutcome::Done { summary, .. } => assert_eq!(summary, "dedup_and_noop_verified"),
        other => panic!("expected Done on Turn 2, got {other:?}"),
    }

    assert_eq!(
        runtime
            .store()
            .peek_by_key("claim:stable")
            .unwrap()
            .provenance(),
        Provenance::Inferred
    );

    let dedup_a = runtime.store().peek_by_key("dedup:a").unwrap();
    let dedup_b = runtime.store().peek_by_key("dedup:b").unwrap();
    assert_eq!(dedup_a.payload_ref(), dedup_b.payload_ref());
    assert_eq!(fs::read_to_string(&stable_path).unwrap(), "hello");
}

// ---------------------------------------------------------------------------
// #29. Binary & Non-UTF8 File Observation Safety
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_29_binary_and_non_utf8_file_observation_safety() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    let binary_bytes: [u8; 6] = [0x89, 0x50, 0x4E, 0x47, 0xFF, 0xFE];
    fs::write(ws_dir.path().join("image.bin"), binary_bytes).unwrap();

    let turn1 = r#"
```lua
local obs = act("read_file", { path = "image.bin" })
assert(obs.provenance == "Observed")
assert(string.find(obs.value, "\"binary\":true", 1, true) ~= nil, "expected binary metadata summary, got: " .. obs.value)
assert(string.find(obs.value, "89504e47fffe", 1, true) ~= nil, "expected hex_preview in binary summary, got: " .. obs.value)
assert(string.find(obs.value, "\"bytes\":6", 1, true) ~= nil, "expected byte count in binary summary, got: " .. obs.value)
query({ pin = { obs.id } })
```
"#;

    let turn2 = r#"
```lua
done("binary_observed_safely")
```
"#;

    let llm = Arc::new(ScriptedLlm::from_strs(vec![turn1, turn2]));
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
        root_timeline(&["read_file"], &[], 50_000, 10),
        Arc::clone(&llm),
    )
    .unwrap();

    assert!(matches!(
        runtime.step_turn().await.unwrap(),
        StepOutcome::Continue { .. }
    ));

    let s2 = runtime.step_turn().await.unwrap();
    match s2 {
        StepOutcome::Done { summary, .. } => assert_eq!(summary, "binary_observed_safely"),
        other => panic!("expected Done on Turn 2, got {other:?}"),
    }

    // Stored cell payload must be valid UTF-8 JSON with the exact full-file BLAKE3 hash.
    let cell = runtime.store().peek_by_key("file:image.bin").unwrap();
    let blob = runtime.store().read_blob(cell.payload_ref()).unwrap();
    let text = std::str::from_utf8(&blob).expect("binary summary cell must be valid UTF-8");
    let parsed: serde_json::Value = serde_json::from_str(text).unwrap();
    assert_eq!(parsed["binary"], true);
    assert_eq!(parsed["bytes"], 6);
    assert_eq!(parsed["hex_preview"], "89504e47fffe");
    assert_eq!(parsed["blake3"], Hash::of(&binary_bytes).to_hex());

    // Turn 2's rendered Viewport must remain clean UTF-8 and render the pinned binary summary.
    let viewports = llm.seen_viewports();
    assert_eq!(viewports.len(), 2);
    assert!(viewports[1].pinned_lenses.contains("image.bin"));
    assert!(viewports[1].pinned_lenses.contains("89504e47fffe"));
}

// ---------------------------------------------------------------------------
// #30. Skill Sandbox State Isolation Across Turns
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_30_skill_sandbox_state_isolation_across_turns() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();

    let skills_dir = store_dir.path().join("skills");
    fs::create_dir_all(&skills_dir).unwrap();
    fs::write(
        skills_dir.join("counter.lua"),
        r#"
local n = 0
return function()
    n = n + 1
    return n
end
"#,
    )
    .unwrap();

    let turn1 = r#"
```lua
local counter = require("skills.counter")
local first = counter()
local second = counter()
assert(first == 1, "first call in Turn 1 must return 1, got " .. tostring(first))
assert(second == 2, "second call in Turn 1 must return 2, got " .. tostring(second))
put("turn1:counts", tostring(first) .. "," .. tostring(second))
```
"#;

    let turn2 = r#"
```lua
local counter = require("skills.counter")
local fresh = counter()
assert(fresh == 1, "Turn 2 must run in a fresh VM and return 1 (not 3), got " .. tostring(fresh))
done("turn2_counter=" .. tostring(fresh))
```
"#;

    let llm = Arc::new(ScriptedLlm::from_strs(vec![turn1, turn2]));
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
        root_timeline(&["read_file"], &[], 50_000, 10),
        llm,
    )
    .unwrap();

    assert!(matches!(
        runtime.step_turn().await.unwrap(),
        StepOutcome::Continue { .. }
    ));

    let turn1_cell = runtime.store().peek_by_key("turn1:counts").unwrap();
    assert_eq!(
        runtime.store().read_blob(turn1_cell.payload_ref()).unwrap(),
        b"1,2"
    );

    let s2 = runtime.step_turn().await.unwrap();
    match s2 {
        StepOutcome::Done { summary, .. } => assert_eq!(summary, "turn2_counter=1"),
        other => panic!("expected Done on Turn 2, got {other:?}"),
    }
}
