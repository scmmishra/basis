use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use basis_core::{
    Budget, BudgetLimits, BudgetResource, CapabilitySet, CoreError, Timeline,
};
use basis_host::{BasisConfig, ShellSandboxMode};
use basis_runtime::{
    AnthropicClient, AuditOutcomeSummary, BasisRuntime, LlmClient, LlmResponse, RenderedViewport,
    RuntimeConfig, RuntimeError, StepOutcome, TokenUsage,
};
use basis_store::QueryFilter;
use basis_vm::VmConfig;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn default_root_timeline(max_tokens: u64, max_turns: u64) -> Timeline {
    Timeline::root(
        "main",
        CapabilitySet {
            fs_globs: set(&["**"]),
            act_verbs: set(&["read_file", "write_file", "edit_file", "shell"]),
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

fn runtime_cfg(store_dir: &Path, ws_dir: &Path, basis_config: BasisConfig) -> RuntimeConfig {
    RuntimeConfig {
        store_root: store_dir.to_path_buf(),
        workspace_root: ws_dir.to_path_buf(),
        config_base_dir: ws_dir.to_path_buf(),
        projections_dir: None,
        basis_config,
        vm_config: VmConfig::default(),
        sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
    }
}

/// Deterministic scripted mock LLM that records every rendered Viewport and call count.
struct ScriptedLlm {
    responses: Mutex<VecDeque<LlmResponse>>,
    seen_viewports: Mutex<Vec<RenderedViewport>>,
    calls: AtomicUsize,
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
            calls: AtomicUsize::new(0),
        }
    }

    fn seen_viewports(&self) -> Vec<RenderedViewport> {
        self.seen_viewports.lock().unwrap().clone()
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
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
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.seen_viewports.lock().unwrap().push(viewport.clone());
        let next = self.responses.lock().unwrap().pop_front();
        Box::pin(async move {
            next.ok_or_else(|| RuntimeError::Config("mock LLM queue exhausted".to_owned()))
        })
    }
}

/// Timeline-routed mock LLM so concurrent `spawn()` / `await_all()` subagents receive
/// deterministic scripts regardless of async task scheduling order.
struct TimelineRoutedLlm {
    queues: Mutex<BTreeMap<String, VecDeque<LlmResponse>>>,
}

impl TimelineRoutedLlm {
    fn new(entries: Vec<(&str, Vec<&str>)>, usage: TokenUsage) -> Self {
        let mut map = BTreeMap::new();
        for (timeline, scripts) in entries {
            let queue = scripts
                .into_iter()
                .map(|s| LlmResponse {
                    raw_text: s.to_owned(),
                    usage,
                    model: "claude-opus-5-5".to_owned(),
                })
                .collect();
            map.insert(timeline.to_owned(), queue);
        }
        Self {
            queues: Mutex::new(map),
        }
    }

    fn parse_active_timeline(dynamic_state: &str) -> Option<String> {
        for line in dynamic_state.lines() {
            if let Some(rest) = line.strip_prefix("Active Timeline: ") {
                if let Some((name, _)) = rest.split_once(" (") {
                    return Some(name.trim().to_owned());
                }
                return Some(rest.trim().to_owned());
            }
        }
        None
    }
}

impl LlmClient for TimelineRoutedLlm {
    fn model(&self) -> &str {
        "claude-opus-5-5"
    }

    fn complete<'a>(
        &'a self,
        viewport: &'a RenderedViewport,
    ) -> Pin<Box<dyn Future<Output = Result<LlmResponse, RuntimeError>> + Send + 'a>> {
        let timeline = Self::parse_active_timeline(&viewport.dynamic_state)
            .unwrap_or_else(|| "unknown".to_owned());
        let next = {
            let mut queues = self.queues.lock().unwrap();
            queues
                .get_mut(&timeline)
                .and_then(VecDeque::pop_front)
        };
        Box::pin(async move {
            next.ok_or_else(|| {
                RuntimeError::Config(format!("no scripted response for timeline '{timeline}'"))
            })
        })
    }
}

struct MockHttpReply {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

/// Minimal async HTTP server that records raw request headers + body bytes and replies
/// with configurable status codes and custom headers (e.g. `Retry-After`).
async fn spawn_mock_http_server(
    replies: Vec<MockHttpReply>,
) -> (
    String,
    tokio::task::JoinHandle<Vec<(String, Vec<u8>)>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let handle = tokio::spawn(async move {
        let mut recorded = Vec::with_capacity(replies.len());
        for reply in replies {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];

            let header_end;
            let content_length;
            loop {
                let n = socket.read(&mut buf).await.unwrap();
                assert!(n > 0, "unexpected EOF reading HTTP request");
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = pos + 4;
                    let headers_str = String::from_utf8_lossy(&raw[..pos]).to_ascii_lowercase();
                    content_length = headers_str
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    break;
                }
            }

            while raw.len() < header_end + content_length {
                let n = socket.read(&mut buf).await.unwrap();
                assert!(n > 0, "unexpected EOF reading HTTP body");
                raw.extend_from_slice(&buf[..n]);
            }

            let headers = String::from_utf8_lossy(&raw[..header_end]).into_owned();
            let body_bytes = raw[header_end..header_end + content_length].to_vec();
            recorded.push((headers, body_bytes));

            let reason = match reply.status {
                200 => "OK",
                401 => "Unauthorized",
                429 => "Too Many Requests",
                529 => "Overloaded",
                _ => "Error",
            };
            let mut extra_hdrs = String::new();
            for (k, v) in &reply.headers {
                extra_hdrs.push_str(&format!("{k}: {v}\r\n"));
            }
            let http_resp = format!(
                "HTTP/1.1 {} {reason}\r\ncontent-type: application/json\r\n{extra_hdrs}content-length: {}\r\nconnection: close\r\n\r\n{}",
                reply.status,
                reply.body.len(),
                reply.body
            );
            socket.write_all(http_resp.as_bytes()).await.unwrap();
            socket.shutdown().await.unwrap();
        }
        recorded
    });

    (base_url, handle)
}

fn write_mock_ant_profile(ant_dir: &Path, base_url: &str) {
    fs::create_dir_all(ant_dir.join("configs")).unwrap();
    fs::create_dir_all(ant_dir.join("credentials")).unwrap();
    fs::write(ant_dir.join("active_config"), "default\n").unwrap();

    let cfg = serde_json::json!({
        "version": "1.0",
        "base_url": base_url,
        "authentication": {
            "type": "user_oauth",
            "client_id": "test-client-id"
        }
    });
    fs::write(
        ant_dir.join("configs").join("default.json"),
        serde_json::to_vec_pretty(&cfg).unwrap(),
    )
    .unwrap();

    let creds = serde_json::json!({
        "version": "1.0",
        "type": "oauth_token",
        "access_token": "oauth-test-token",
        "expires_at": 4_102_444_800u64,
        "refresh_token": "oauth-test-refresh"
    });
    fs::write(
        ant_dir.join("credentials").join("default.json"),
        serde_json::to_vec_pretty(&creds).unwrap(),
    )
    .unwrap();
}

fn anthropic_luau_response(luau_code: &str, input_tokens: u64, output_tokens: u64) -> String {
    serde_json::json!({
        "id": "msg_e2e_01",
        "type": "message",
        "role": "assistant",
        "model": "claude-opus-5-5",
        "content": [
            {
                "type": "text",
                "text": format!("```lua\n{luau_code}\n```")
            }
        ],
        "usage": {
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "cache_creation_input_tokens": 0,
            "cache_read_input_tokens": 0
        }
    })
    .to_string()
}

// ---------------------------------------------------------------------------
// #6 Parallel `spawn()` Budget Cap & `.git` Attenuation
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_06_parallel_spawn_budget_cap_and_git_attenuation() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();

    // Initialize a clean git repository with one empty initial commit.
    let init = Command::new("git")
        .arg("-C")
        .arg(ws_dir.path())
        .arg("init")
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "git init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let commit = Command::new("git")
        .arg("-C")
        .arg(ws_dir.path())
        .args([
            "-c",
            "user.name=BasisTest",
            "-c",
            "user.email=test@basis.local",
            "commit",
            "--allow-empty",
            "-m",
            "init",
        ])
        .output()
        .unwrap();
    assert!(
        commit.status.success(),
        "git commit failed: {}",
        String::from_utf8_lossy(&commit.stderr)
    );

    let per_turn_usage = TokenUsage {
        input_tokens: 100,
        output_tokens: 50,
        cache_creation_input_tokens: 200,
        cache_read_input_tokens: 0,
    };
    let tokens_per_turn = per_turn_usage.total_tokens(); // 350

    // Root Turn 1 reserves ALL 4 remaining turns across two parallel children (2 + 2),
    // proves a 3rd sibling cannot oversubscribe the parent, awaits both concurrently,
    // and continues so the host can merge Subagent B's overlay patch before Root Turn 2.
    let root_turn1 = r#"
```lua
local ha = spawn({
    name = "sub_a",
    prompt = "Attempt git commit and report denial",
    budget = {
        max_tokens = 4000,
        max_usd_cents = 40,
        max_wall_secs = 60,
        max_turns = 2,
    },
})
local hb = spawn({
    name = "sub_b",
    prompt = "Write sub_b.txt and finish",
    budget = {
        max_tokens = 4000,
        max_usd_cents = 40,
        max_wall_secs = 60,
        max_turns = 2,
    },
})

-- All 4 remaining turns are reserved by sub_a (2) + sub_b (2): spawning a 3rd sibling must fail.
local over_ok, over_err = pcall(function()
    return spawn({
        name = "sub_overflow",
        prompt = "Should exceed reserved parent budget",
        budget = {
            max_tokens = 1000,
            max_usd_cents = 10,
            max_wall_secs = 30,
            max_turns = 1,
        },
    })
end)
assert(not over_ok, "expected 3rd parallel spawn to be rejected by Budget::reserve")
assert(string.find(tostring(over_err), "budget") ~= nil or string.find(tostring(over_err), "Budget") ~= nil)

local res_a, res_b = await_all(ha, hb)
assert(string.find(res_a.value, "git_commit") ~= nil, "expected git_commit denial from sub_a, got: " .. res_a.value)
assert(res_b.value == "wrote sub_b.txt", "unexpected sub_b result: " .. res_b.value)
put("parallel:results", res_a.value .. " || " .. res_b.value)
```
"#;

    let root_turn2 = r#"
```lua
local observed = act("read_file", { path = "sub_b.txt" })
local decoded = json.decode(observed.value)
assert(decoded.content == "hello from subagent B", "unexpected merged content: " .. tostring(decoded.content))
done("merged sub_b.txt and verified git attenuation")
```
"#;

    let sub_a_turn1 = r#"
```lua
local ok, err = pcall(function()
    return act("shell", { cmd = "git commit --allow-empty -m nope" })
end)
assert(not ok, "expected attenuated subagent git commit to be rejected")
done("denied: " .. tostring(err))
```
"#;

    let sub_b_turn1 = r#"
```lua
act("write_file", { path = "sub_b.txt", content = "hello from subagent B\n" })
done("wrote sub_b.txt")
```
"#;

    let llm = Arc::new(TimelineRoutedLlm::new(
        vec![
            ("main", vec![root_turn1, root_turn2]),
            ("sub_a", vec![sub_a_turn1]),
            ("sub_b", vec![sub_b_turn1]),
        ],
        per_turn_usage,
    ));

    // Parent has mutating git capability (`git_commit`), which `spawn()` must strip for children.
    let parent_limits = BudgetLimits {
        max_tokens: 10_000,
        max_usd_cents: 100,
        max_wall_secs: 300,
        max_turns: 5,
    };
    let root_timeline = Timeline::root(
        "main",
        CapabilitySet {
            fs_globs: set(&["**"]),
            act_verbs: set(&["read_file", "write_file", "edit_file", "shell", "git_commit"]),
            oracles: set(&[]),
            network_hosts: set(&[]),
            max_fork_depth: 4,
        },
        Budget::new(parent_limits),
    )
    .unwrap();

    let mut runtime = BasisRuntime::open(
        runtime_cfg(store_dir.path(), ws_dir.path(), BasisConfig::default()),
        root_timeline,
        llm,
    )
    .unwrap();

    // Turn 1: spawns sub_a and sub_b in parallel, awaits both -> Continue.
    let step1 = runtime.step_turn().await.unwrap();
    assert!(matches!(step1, StepOutcome::Continue { .. }));

    // Each child reserved 2 turns / 4000 tokens, but spent only 1 turn / 350 tokens.
    // Unspent child budget must be refunded back to the parent!
    assert_eq!(runtime.budget().spent_turns(), 3); // 1 parent + 1 sub_a + 1 sub_b
    assert_eq!(runtime.budget().remaining_turns(), 2); // 5 - 3 = 2 refunded turns!
    assert_eq!(runtime.budget().spent_tokens(), 3 * tokens_per_turn);
    assert_eq!(
        runtime.budget().remaining_tokens(),
        parent_limits.max_tokens - 3 * tokens_per_turn
    );

    // Before merging, sub_b.txt lives only in sub_b's isolated overlay, not on main.
    assert!(!ws_dir.path().join("sub_b.txt").exists());

    // Merge Subagent B's overlay patch into main.
    let merge_report = runtime.merge_child_overlay_patch("sub_b").unwrap();
    assert!(merge_report.applied);
    assert_eq!(
        fs::read_to_string(ws_dir.path().join("sub_b.txt")).unwrap(),
        "hello from subagent B\n"
    );

    // Turn 2: root spends a refunded turn to verify sub_b.txt on main and finish with done().
    let step2 = runtime.step_turn().await.unwrap();
    match step2 {
        StepOutcome::Done { summary, .. } => {
            assert_eq!(summary, "merged sub_b.txt and verified git attenuation");
        }
        other => panic!("expected StepOutcome::Done, got {other:?}"),
    }

    // Combined spend stays strictly within parent BudgetLimits.
    assert_eq!(runtime.budget().spent_turns(), 4);
    assert!(runtime.budget().spent_turns() <= parent_limits.max_turns);
    assert_eq!(runtime.budget().spent_tokens(), 4 * tokens_per_turn);
    assert!(runtime.budget().spent_tokens() <= parent_limits.max_tokens);
    assert!(runtime.budget().spent_usd_cents() <= parent_limits.max_usd_cents);

    // Verify `.git` on main is clean and uncorrupted, with still only the 1 initial commit.
    let fsck = Command::new("git")
        .arg("-C")
        .arg(ws_dir.path())
        .args(["fsck", "--strict"])
        .output()
        .unwrap();
    assert!(
        fsck.status.success(),
        "git fsck failed: {}",
        String::from_utf8_lossy(&fsck.stderr)
    );
    let rev_count = Command::new("git")
        .arg("-C")
        .arg(ws_dir.path())
        .args(["rev-list", "--count", "HEAD"])
        .output()
        .unwrap();
    assert!(rev_count.status.success());
    assert_eq!(String::from_utf8_lossy(&rev_count.stdout).trim(), "1");
}

// ---------------------------------------------------------------------------
// #8 Viewport Overflow Manifest & Ephemeral Pin Pruning
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_08_viewport_overflow_manifest_and_ephemeral_pin_pruning() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();

    let body_a = format!("ALPHA_MARKER_{}", "a".repeat(1200)); // ~300+ tokens
    let body_b = format!("BETA_MARKER_{}", "b".repeat(2400)); // ~600+ tokens (> 500 alone)
    fs::write(ws_dir.path().join("a.txt"), &body_a).unwrap();
    fs::write(ws_dir.path().join("b.txt"), &body_b).unwrap();

    let mut cfg = BasisConfig::default();
    cfg.llm.viewport_token_budget = 500;

    let turn1 = r#"
```lua
local a = act("read_file", { path = "a.txt" })
local b = act("read_file", { path = "b.txt" })
query({ pin = { a.id }, ephemeral = true })
query({ pin = { b.id } })
```
"#;
    // Turn 2 explicitly unpins ONLY `file:b.txt` — `file:a.txt` must auto-unpin via ephemeral expiry!
    let turn2 = r#"
```lua
query({ unpin = { "file:b.txt" } })
local note = put("summary:compact", "overflow resolved cleanly")
query({ pin = { note.id } })
```
"#;
    let turn3 = r#"
```lua
done("normal viewport restored")
```
"#;

    let llm = Arc::new(ScriptedLlm::new(vec![turn1, turn2, turn3]));
    let mut runtime = BasisRuntime::open(
        runtime_cfg(store_dir.path(), ws_dir.path(), cfg),
        default_root_timeline(50_000, 10),
        Arc::clone(&llm),
    )
    .unwrap();

    // Turn 1: reads a.txt (ephemeral pin) and b.txt (persistent key-based pin).
    let s1 = runtime.step_turn().await.unwrap();
    assert!(matches!(s1, StepOutcome::Continue { .. }));
    assert_eq!(runtime.viewport_state().ephemeral_ids().len(), 1);
    assert!(runtime.viewport_state().pinned_keys().contains_key("file:b.txt"));

    // Turn 2: receives Overflow Manifest, unpins only b.txt, and pins a compact note.
    let s2 = runtime.step_turn().await.unwrap();
    assert!(matches!(s2, StepOutcome::Continue { .. }));

    // Ephemeral pin for a.txt auto-expired after its 1-turn display window!
    assert!(
        runtime.viewport_state().ephemeral_ids().is_empty(),
        "ephemeral pin for a.txt must auto-unpin after Turn 1's 1-turn window"
    );

    // Turn 3: receives normal non-overflow Viewport and calls done().
    let s3 = runtime.step_turn().await.unwrap();
    match s3 {
        StepOutcome::Done { summary, .. } => assert_eq!(summary, "normal viewport restored"),
        other => panic!("expected StepOutcome::Done, got {other:?}"),
    }

    let viewports = llm.seen_viewports();
    assert_eq!(viewports.len(), 3);

    // Turn 2 Viewport: Overflow Manifest with key, token size, and age — NOT truncated file bodies.
    let vp2 = &viewports[1];
    assert!(vp2.is_overflow);
    assert!(vp2.estimated_pinned_tokens > 500);
    assert!(vp2.pinned_lenses.contains("OVERFLOW MANIFEST"));
    assert!(vp2
        .pinned_lenses
        .contains("| Key | CellId | Provenance | Tokens | Age (turns) |"));
    assert!(vp2.pinned_lenses.contains("| file:a.txt |"));
    assert!(vp2.pinned_lenses.contains("| file:b.txt |"));
    assert!(vp2.pinned_lenses.contains("| 1 |")); // age = 1 turn
    assert!(!vp2.pinned_lenses.contains("ALPHA_MARKER_"));
    assert!(!vp2.pinned_lenses.contains("BETA_MARKER_"));

    // Turn 3 Viewport: normal rendering restored; neither a.txt nor b.txt remains pinned.
    let vp3 = &viewports[2];
    assert!(!vp3.is_overflow);
    assert!(vp3.pinned_lenses.contains("## Pinned Lenses"));
    assert!(vp3.pinned_lenses.contains("overflow resolved cleanly"));
    assert!(!vp3.pinned_lenses.contains("OVERFLOW MANIFEST"));
    assert!(!vp3.pinned_lenses.contains("file:a.txt"));
    assert!(!vp3.pinned_lenses.contains("file:b.txt"));
    assert!(!vp3.dynamic_state.contains("Ephemeral Lenses"));
}

// ---------------------------------------------------------------------------
// #9 Approval Gate Deny & Audit Accounting
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_09_approval_gate_deny_and_audit_accounting() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    let target_file = ws_dir.path().join("settings.toml");
    fs::write(&target_file, "mode = \"old\"\n").unwrap();

    let cfg = BasisConfig::from_toml_str(
        r#"
[actions.edit_file]
approval = "human"
"#,
    )
    .unwrap();

    let edit_script = r#"
```lua
act("edit_file", { path = "settings.toml", old_str = 'mode = "old"', new_str = 'mode = "new"' })
done("updated settings.toml")
```
"#;

    let llm = Arc::new(ScriptedLlm::new(vec![edit_script, edit_script]));
    let mut runtime = BasisRuntime::open(
        runtime_cfg(store_dir.path(), ws_dir.path(), cfg),
        default_root_timeline(50_000, 10),
        Arc::clone(&llm),
    )
    .unwrap();

    // Turn 1: hits human approval gate on edit_file.
    let s1 = runtime.step_turn().await.unwrap();
    match s1 {
        StepOutcome::ApprovalRequired { action, .. } => assert_eq!(action, "edit_file"),
        other => panic!("expected ApprovalRequired on Turn 1, got {other:?}"),
    }
    assert_eq!(fs::read_to_string(&target_file).unwrap(), "mode = \"old\"\n");

    // Harness responds Deny -> disk remains untouched and denial error is staged for Turn 2.
    runtime
        .reject_pending_action("not authorized yet")
        .unwrap();
    assert_eq!(fs::read_to_string(&target_file).unwrap(), "mode = \"old\"\n");

    // Turn 2: agent receives the denial error in dynamic_state and requests edit_file again.
    let s2 = runtime.step_turn().await.unwrap();
    match s2 {
        StepOutcome::ApprovalRequired { action, .. } => assert_eq!(action, "edit_file"),
        other => panic!("expected ApprovalRequired on Turn 2, got {other:?}"),
    }
    assert_eq!(fs::read_to_string(&target_file).unwrap(), "mode = \"old\"\n");

    let viewports = llm.seen_viewports();
    assert_eq!(viewports.len(), 2);
    assert!(viewports[1]
        .dynamic_state
        .contains("Last Turn Error (Correct This Turn)"));
    assert!(viewports[1]
        .dynamic_state
        .contains("Human rejected action 'edit_file': not authorized yet"));

    // Snapshot budget immediately before approving to prove replay never double-debits.
    let budget_before_approve = *runtime.budget();

    // Harness responds Approve -> replays without extra LLM call or extra budget/audit debit.
    let resumed = runtime.approve_pending_action().unwrap();
    match resumed {
        StepOutcome::Done {
            summary,
            usage,
            usd_cents,
            audit_entry,
            ..
        } => {
            assert_eq!(summary, "updated settings.toml");
            assert_eq!(usage, TokenUsage::default());
            assert_eq!(usd_cents, 0);
            assert_eq!(audit_entry.usage, TokenUsage::default());
            assert_eq!(audit_entry.usd_cents, 0);
        }
        other => panic!("expected StepOutcome::Done after approval, got {other:?}"),
    }

    assert_eq!(fs::read_to_string(&target_file).unwrap(), "mode = \"new\"\n");
    assert_eq!(llm.call_count(), 2);
    assert_eq!(*runtime.budget(), budget_before_approve);

    // Audit log token and USD sums match exact Budget spend (zero double-counting).
    let audit = runtime.audit_log().read_all().unwrap();
    assert_eq!(audit.len(), 3);
    let audit_tokens: u64 = audit.iter().map(|e| e.usage.total_tokens()).sum();
    let audit_cents: u64 = audit.iter().map(|e| e.usd_cents).sum();
    assert_eq!(audit_tokens, runtime.budget().spent_tokens());
    assert_eq!(audit_cents, runtime.budget().spent_usd_cents());
}

// ---------------------------------------------------------------------------
// #13 Protocol Error Recovery (Non-Luau Output)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_13_protocol_error_recovery_non_luau_output() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();

    let llm = Arc::new(ScriptedLlm::new(vec![
        // Turn 1: plain English prose with no fenced lua block.
        "Here is my plain English response with no Luau code block at all.",
        // Turn 2: valid Luau block recovering cleanly.
        "```lua\ndone(\"recovered\")\n```",
    ]));

    let mut runtime = BasisRuntime::open(
        runtime_cfg(store_dir.path(), ws_dir.path(), BasisConfig::default()),
        default_root_timeline(20_000, 5),
        Arc::clone(&llm),
    )
    .unwrap();

    // Turn 1: protocol violation caught cleanly as Continue with Error audit entry.
    let s1 = runtime.step_turn().await.unwrap();
    match s1 {
        StepOutcome::Continue { audit_entry, .. } => {
            assert!(matches!(
                audit_entry.outcome,
                AuditOutcomeSummary::Error { .. }
            ));
        }
        other => panic!("expected Continue on protocol violation, got {other:?}"),
    }

    // Turn 2: receives correction in last_turn_error and finishes with Done("recovered").
    let s2 = runtime.step_turn().await.unwrap();
    match s2 {
        StepOutcome::Done { summary, .. } => assert_eq!(summary, "recovered"),
        other => panic!("expected StepOutcome::Done(\"recovered\"), got {other:?}"),
    }

    let viewports = llm.seen_viewports();
    assert_eq!(viewports.len(), 2);
    assert!(viewports[1]
        .dynamic_state
        .contains("Last Turn Error (Correct This Turn)"));
    assert!(viewports[1].dynamic_state.contains("```lua"));
}

// ---------------------------------------------------------------------------
// #15 Budget Exhaustion Hard Stop
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_15_budget_exhaustion_hard_stop() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();

    // Provide 5 Continue responses so any stray 3rd call would visibly increment call_count().
    let continue_script = "```lua\nput(\"heartbeat:tick\", \"still running\")\n```";
    let llm = Arc::new(ScriptedLlm::new(vec![
        continue_script,
        continue_script,
        continue_script,
        continue_script,
        continue_script,
    ]));

    let mut runtime = BasisRuntime::open(
        runtime_cfg(store_dir.path(), ws_dir.path(), BasisConfig::default()),
        default_root_timeline(100_000, 2), // tight max_turns = 2
        Arc::clone(&llm),
    )
    .unwrap();

    let s1 = runtime.step_turn().await.unwrap();
    assert!(matches!(s1, StepOutcome::Continue { .. }));
    assert_eq!(llm.call_count(), 1);

    let s2 = runtime.step_turn().await.unwrap();
    assert!(matches!(s2, StepOutcome::Continue { .. }));
    assert_eq!(llm.call_count(), 2);
    assert_eq!(runtime.budget().spent_turns(), 2);
    assert_eq!(runtime.budget().remaining_turns(), 0);

    // Attempt 3 must halt immediately with typed BudgetExceeded BEFORE invoking the LLM.
    let err = runtime.step_turn().await.unwrap_err();
    match err {
        RuntimeError::Core(CoreError::BudgetExceeded {
            resource,
            spent,
            limit,
        }) => {
            assert_eq!(resource, BudgetResource::Turns);
            assert_eq!(spent, 2);
            assert_eq!(limit, 2);
        }
        other => panic!("expected BudgetExceeded(Turns), got {other:?}"),
    }

    // Strictly refused to issue a 3rd LLM call.
    assert_eq!(llm.call_count(), 2);

    // Audit trail persisted cleanly up to the final completed turn.
    let audit = runtime.audit_log().read_all().unwrap();
    assert_eq!(audit.len(), 2);
    assert_eq!(audit[0].turn, 1);
    assert_eq!(audit[1].turn, 2);
    assert_eq!(audit[0].outcome, AuditOutcomeSummary::Continue);
    assert_eq!(audit[1].outcome, AuditOutcomeSummary::Continue);
}

// ---------------------------------------------------------------------------
// #18 Key-Based Pin Auto-Swap & Soft Size Warning
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_18_key_based_pin_auto_swap_and_soft_size_warning() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();

    let mut cfg = BasisConfig::default();
    cfg.llm.max_pinned_cell_tokens = 200; // low per-cell soft warning threshold
    cfg.llm.viewport_token_budget = 32_000;

    // ~300+ token payload (~1200 bytes -> ~318 estimated tokens > 200 threshold).
    let large_plan = format!("PLAN_V2_{}", "step_item ".repeat(120));
    let turn1 = r#"
```lua
put("plan:build", "PLAN_V1_SHORT")
query({ pin = { "plan:build" } })
```
"#;
    let turn2 = format!(
        "```lua\nput(\"plan:build\", {:?})\n```",
        large_plan
    );
    let turn3 = r#"
```lua
done("inspected swapped plan")
```
"#;

    let llm = Arc::new(ScriptedLlm::new(vec![turn1, &turn2, turn3]));
    let mut runtime = BasisRuntime::open(
        runtime_cfg(store_dir.path(), ws_dir.path(), cfg),
        default_root_timeline(50_000, 10),
        Arc::clone(&llm),
    )
    .unwrap();

    // Turn 1: creates `plan:build` = "PLAN_V1_SHORT" and pins `"plan:build"` by logical key in Luau.
    let s1 = runtime.step_turn().await.unwrap();
    assert!(matches!(s1, StepOutcome::Continue { .. }));
    assert!(runtime.viewport_state().pinned_keys().contains_key("plan:build"));

    let v1_cells = runtime
        .store()
        .query(&QueryFilter::key_prefix("plan:build"))
        .unwrap();
    assert_eq!(v1_cells.len(), 1);
    let v1_id = v1_cells[0].id();

    // Turn 2: overwrites `plan:build` with the 300-token string WITHOUT re-pinning.
    let s2 = runtime.step_turn().await.unwrap();
    assert!(matches!(s2, StepOutcome::Continue { .. }));

    let v2_cells = runtime
        .store()
        .query(&QueryFilter::key_prefix("plan:build"))
        .unwrap();
    let v2_cell = v2_cells
        .iter()
        .find(|c| c.id() != v1_id)
        .expect("Turn 2 put() should produce a distinct CellId for updated plan:build");
    let v2_id = v2_cell.id();

    // Turn 3: inspects the auto-swapped Viewport and finishes.
    let s3 = runtime.step_turn().await.unwrap();
    assert!(matches!(s3, StepOutcome::Done { .. }));

    let viewports = llm.seen_viewports();
    assert_eq!(viewports.len(), 3);

    // Turn 2 Viewport rendered v1 cleanly without a soft size warning.
    assert!(viewports[1].pinned_lenses.contains("PLAN_V1_SHORT"));
    assert!(!viewports[1]
        .dynamic_state
        .contains("exceeds soft size threshold"));

    // Turn 3 Viewport auto-swapped to v2's CellId & payload (no stale v1) and emitted soft warning.
    let vp3 = &viewports[2];
    assert!(vp3.pinned_lenses.contains(&v2_id.to_string()));
    assert!(vp3.pinned_lenses.contains("PLAN_V2_"));
    assert!(!vp3.pinned_lenses.contains(&v1_id.to_string()));
    assert!(!vp3.pinned_lenses.contains("PLAN_V1_SHORT"));
    assert!(vp3
        .dynamic_state
        .contains("WARNING: pinned cell 'plan:build'"));
    assert!(vp3
        .dynamic_state
        .contains("exceeds soft size threshold (200 tokens)"));
}

// ---------------------------------------------------------------------------
// #26 Anthropic HTTP 429 / 529 Transient Retry & Backoff
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_26_anthropic_http_429_529_transient_retry_and_backoff() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    let ant_dir = TempDir::new().unwrap();

    let (base_url, server_task) = spawn_mock_http_server(vec![
        MockHttpReply {
            status: 429,
            headers: vec![("retry-after".to_owned(), "0".to_owned())],
            body: r#"{"type":"error","error":{"type":"rate_limit_error","message":"rate limited"}}"#
                .to_owned(),
        },
        MockHttpReply {
            status: 529,
            headers: vec![],
            body: r#"{"type":"error","error":{"type":"overloaded_error","message":"overloaded"}}"#
                .to_owned(),
        },
        MockHttpReply {
            status: 200,
            headers: vec![],
            body: anthropic_luau_response("done(\"ok\")", 110, 40),
        },
    ])
    .await;

    write_mock_ant_profile(ant_dir.path(), &base_url);

    let client = AnthropicClient::from_ant_config_dir(
        ant_dir.path(),
        None,
        None,
        "claude-opus-5-5",
        1024,
    )
    .unwrap()
    .with_retry_base_delay(Duration::from_millis(5));

    let mut runtime = BasisRuntime::open(
        runtime_cfg(store_dir.path(), ws_dir.path(), BasisConfig::default()),
        default_root_timeline(10_000, 5),
        Arc::new(client),
    )
    .unwrap();

    // Single step_turn() transparently retries 429 (Retry-After: 0) + 529 and succeeds on attempt 3.
    let outcome = runtime.step_turn().await.unwrap();
    match outcome {
        StepOutcome::Done { summary, usage, .. } => {
            assert_eq!(summary, "ok");
            assert_eq!(usage.input_tokens, 110);
            assert_eq!(usage.output_tokens, 40);
        }
        other => panic!("expected StepOutcome::Done(\"ok\"), got {other:?}"),
    }

    // Exactly 3 HTTP requests were issued to /v1/messages.
    let requests = server_task.await.unwrap();
    assert_eq!(requests.len(), 3);
    for (headers, _) in &requests {
        assert!(headers.starts_with("POST /v1/messages "));
    }

    // Budget and audit log were debited ONLY ONCE for the single successful completion.
    assert_eq!(runtime.budget().spent_turns(), 1);
    assert_eq!(runtime.budget().spent_tokens(), 150);
    assert_eq!(runtime.audit_log().read_all().unwrap().len(), 1);
}

// ---------------------------------------------------------------------------
// #34 Deterministic Viewport Serialization (Cache Stability)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_34_deterministic_viewport_serialization_cache_stability() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    let ant_dir = TempDir::new().unwrap();

    // Seed 4 cells into a shared `.basis/` store, then drop the seeding runtime so both
    // test instances initialize fresh from the exact same persisted store.
    {
        let seed_llm = Arc::new(ScriptedLlm::new(vec![]));
        let mut seeder = BasisRuntime::open(
            runtime_cfg(store_dir.path(), ws_dir.path(), BasisConfig::default()),
            default_root_timeline(20_000, 10),
            seed_llm,
        )
        .unwrap();
        for (key, val) in [
            ("z:1", "payload-z"),
            ("a:2", "payload-a"),
            ("m:3", "payload-m"),
            ("b:4", "payload-b"),
        ] {
            let _ = seeder
                .store_mut()
                .put_asserted(Some(key.to_owned()), val.as_bytes())
                .unwrap();
        }
    }

    let (base_url, server_task) = spawn_mock_http_server(vec![
        MockHttpReply {
            status: 200,
            headers: vec![],
            body: anthropic_luau_response("done(\"run1\")", 90, 20),
        },
        MockHttpReply {
            status: 200,
            headers: vec![],
            body: anthropic_luau_response("done(\"run2\")", 90, 20),
        },
    ])
    .await;
    write_mock_ant_profile(ant_dir.path(), &base_url);

    let client_a = Arc::new(
        AnthropicClient::from_ant_config_dir(
            ant_dir.path(),
            None,
            None,
            "claude-opus-5-5",
            2048,
        )
        .unwrap(),
    );
    let client_b = Arc::new(
        AnthropicClient::from_ant_config_dir(
            ant_dir.path(),
            None,
            None,
            "claude-opus-5-5",
            2048,
        )
        .unwrap(),
    );

    // Instance A: opens `.basis/`, pins the 4 cells in reverse/scrambled order `z:1`, `a:2`,
    // `m:3`, `b:4`, captures the serialized request JSON (before any mutation), then drops.
    let (vp_a, json_a) = {
        let mut rt_a = BasisRuntime::open(
            runtime_cfg(store_dir.path(), ws_dir.path(), BasisConfig::default()),
            default_root_timeline(20_000, 10),
            Arc::clone(&client_a),
        )
        .unwrap();
        for key in ["z:1", "a:2", "m:3", "b:4"] {
            rt_a.viewport_state_mut().pin_key(key, 0);
        }
        let vp_a = rt_a.render_current_viewport().unwrap();
        let json_a = client_a.request_body_json(&vp_a).unwrap();
        (vp_a, json_a)
    };

    // Instance B: separate BasisRuntime initialized from the exact same `.basis/` store,
    // pinning the 4 cells in a different order `b:4`, `m:3`, `a:2`, `z:1`.
    let (vp_b, json_b) = {
        let mut rt_b = BasisRuntime::open(
            runtime_cfg(store_dir.path(), ws_dir.path(), BasisConfig::default()),
            default_root_timeline(20_000, 10),
            Arc::clone(&client_b),
        )
        .unwrap();
        for key in ["b:4", "m:3", "a:2", "z:1"] {
            rt_b.viewport_state_mut().pin_key(key, 0);
        }
        let vp_b = rt_b.render_current_viewport().unwrap();
        let json_b = client_b.request_body_json(&vp_b).unwrap();
        // Send real HTTP request #1 over the wire to the local mock Anthropic server.
        assert!(matches!(
            rt_b.step_turn().await.unwrap(),
            StepOutcome::Done { .. }
        ));
        (vp_b, json_b)
    };

    // 1. Direct request JSON serialization without mutating any cells: 100% byte-for-byte identical.
    assert_eq!(vp_a.viewport_hash, vp_b.viewport_hash);
    assert_eq!(vp_a.system_prompt, vp_b.system_prompt);
    assert_eq!(vp_a.pinned_lenses, vp_b.pinned_lenses);
    assert_eq!(json_a.as_bytes(), json_b.as_bytes());

    // Verify deterministic alphabetical sorting inside Pinned Lenses (`a:2` < `b:4` < `m:3` < `z:1`).
    let idx_a = vp_a.pinned_lenses.find("key=a:2").unwrap();
    let idx_b = vp_a.pinned_lenses.find("key=b:4").unwrap();
    let idx_m = vp_a.pinned_lenses.find("key=m:3").unwrap();
    let idx_z = vp_a.pinned_lenses.find("key=z:1").unwrap();
    assert!(idx_a < idx_b && idx_b < idx_m && idx_m < idx_z);

    // 2. Re-open a fresh BasisRuntime from the same `.basis/` store and send HTTP request #2.
    {
        let mut rt_c = BasisRuntime::open(
            runtime_cfg(store_dir.path(), ws_dir.path(), BasisConfig::default()),
            default_root_timeline(20_000, 10),
            Arc::clone(&client_a),
        )
        .unwrap();
        for key in ["z:1", "a:2", "m:3", "b:4"] {
            rt_c.viewport_state_mut().pin_key(key, 0);
        }
        assert!(matches!(
            rt_c.step_turn().await.unwrap(),
            StepOutcome::Done { .. }
        ));
    }

    let requests = server_task.await.unwrap();
    assert_eq!(requests.len(), 2);

    let body_1: serde_json::Value = serde_json::from_slice(&requests[0].1).unwrap();
    let body_2: serde_json::Value = serde_json::from_slice(&requests[1].1).unwrap();

    // Cached prefix blocks (`system` and `Pinned Lenses`) are byte-for-byte identical across runs.
    let sys_1 = serde_json::to_vec(&body_1["system"]).unwrap();
    let sys_2 = serde_json::to_vec(&body_2["system"]).unwrap();
    assert_eq!(sys_1, sys_2);

    let pinned_1 = serde_json::to_vec(&body_1["messages"][0]["content"][0]).unwrap();
    let pinned_2 = serde_json::to_vec(&body_2["messages"][0]["content"][0]).unwrap();
    assert_eq!(pinned_1, pinned_2);
    assert_eq!(
        body_1["messages"][0]["content"][0]["cache_control"]["type"],
        "ephemeral"
    );
}
