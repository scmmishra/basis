use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use basis_core::{Budget, BudgetLimits, CapabilitySet, CoreError, Provenance, Timeline};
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

/// Deterministic scripted mock LLM that records every rendered Viewport it receives.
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
                model: "claude-sonnet-4-5".to_owned(),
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
        "claude-sonnet-4-5"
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

/// Minimal single-shot async HTTP server for inspecting raw Anthropic API requests.
async fn spawn_mock_anthropic_server(
    response_body: String,
) -> (String, tokio::task::JoinHandle<(String, serde_json::Value)>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}/v1/messages");

    let handle = tokio::spawn(async move {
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
        let body_json: serde_json::Value =
            serde_json::from_slice(&raw[header_end..header_end + content_length]).unwrap();

        let http_resp = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
            response_body.len(),
            response_body
        );
        socket.write_all(http_resp.as_bytes()).await.unwrap();
        socket.shutdown().await.unwrap();

        (headers, body_json)
    });

    (url, handle)
}

// ---------------------------------------------------------------------------
// 1. Mock HTTP server test: Anthropic cache_control breakpoints + Budget debit
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anthropic_client_sends_exact_cache_control_breakpoints_and_debits_budget() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();

    let mock_response = serde_json::json!({
        "id": "msg_test_01",
        "type": "message",
        "role": "assistant",
        "model": "claude-sonnet-4-5",
        "content": [
            {
                "type": "text",
                "text": "```lua\nreply(\"Cache breakpoints verified!\")\n```"
            }
        ],
        "usage": {
            "input_tokens": 150,
            "output_tokens": 60,
            "cache_creation_input_tokens": 1200,
            "cache_read_input_tokens": 800
        }
    })
    .to_string();

    let (url, server_task) = spawn_mock_anthropic_server(mock_response).await;
    let client = AnthropicClient::with_endpoint("test-sk-ant", url, "claude-sonnet-4-5", 2048)
        .unwrap();

    let mut runtime = BasisRuntime::open(
        RuntimeConfig {
            store_root: store_dir.path().to_path_buf(),
            workspace_root: ws_dir.path().to_path_buf(),
            config_base_dir: ws_dir.path().to_path_buf(),
            basis_config: BasisConfig::default(),
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        default_root_timeline(10_000, 10),
        Arc::new(client),
    )
    .unwrap();

    // Pin a cell so the pinned lenses section has deterministic cached content.
    let pinned = runtime
        .store_mut()
        .put_asserted(Some("spec:goal".to_owned()), b"Verify Anthropic prompt caching")
        .unwrap();
    runtime.viewport_state_mut().pin_key("spec:goal", 0);
    runtime.viewport_state_mut().record_key_latest("spec:goal", pinned.id());
    runtime.submit_user_message("Say hello").unwrap();

    let outcome = runtime.step_turn().await.unwrap();
    let (headers, body) = server_task.await.unwrap();

    // Verify HTTP headers & path.
    let lower_headers = headers.to_ascii_lowercase();
    assert!(headers.starts_with("POST /v1/messages "));
    assert!(lower_headers.contains("x-api-key: test-sk-ant"));
    assert!(lower_headers.contains("anthropic-version: 2023-06-01"));

    // Verify exact Anthropic prompt-caching payload structure:
    // (1) system block 0 has cache_control = ephemeral
    assert_eq!(body["model"], "claude-sonnet-4-5");
    assert_eq!(body["max_tokens"], 2048);
    assert_eq!(body["system"][0]["type"], "text");
    assert_eq!(body["system"][0]["cache_control"]["type"], "ephemeral");

    // (2) messages[0].content[0] (pinned lenses) has cache_control = ephemeral
    let content = body["messages"][0]["content"].as_array().unwrap();
    assert_eq!(content.len(), 2);
    assert_eq!(content[0]["type"], "text");
    assert_eq!(content[0]["cache_control"]["type"], "ephemeral");
    assert!(content[0]["text"]
        .as_str()
        .unwrap()
        .contains("Verify Anthropic prompt caching"));

    // (3) messages[0].content[1] (dynamic turn state) is UNCACHED (no cache_control field)
    assert_eq!(content[1]["type"], "text");
    assert!(content[1].get("cache_control").is_none());
    assert!(content[1]["text"].as_str().unwrap().contains("Say hello"));

    // Verify usage parsed & Budget debited!
    match outcome {
        StepOutcome::Reply {
            messages,
            usage,
            usd_cents,
            ..
        } => {
            assert_eq!(messages, vec!["Cache breakpoints verified!"]);
            assert_eq!(usage.input_tokens, 150);
            assert_eq!(usage.output_tokens, 60);
            assert_eq!(usage.cache_creation_input_tokens, 1200);
            assert_eq!(usage.cache_read_input_tokens, 800);
            assert!(usd_cents >= 1);
        }
        other => panic!("expected StepOutcome::Reply, got {other:?}"),
    }

    assert_eq!(runtime.budget().spent_tokens(), 150 + 60 + 1200 + 800);
    assert_eq!(runtime.budget().spent_turns(), 1);
    assert_eq!(runtime.budget().remaining_tokens(), 10_000 - 2210);
}

// ---------------------------------------------------------------------------
// 2. Viewport Overflow Manifest trigger test
// ---------------------------------------------------------------------------

#[tokio::test]
async fn viewport_renders_overflow_manifest_without_truncating_when_over_budget() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();

    let mut cfg = BasisConfig::default();
    cfg.llm.viewport_token_budget = 100; // tight 100-token ceiling (~400 bytes)

    let llm = Arc::new(ScriptedLlm::new(vec![]));
    let mut runtime = BasisRuntime::open(
        RuntimeConfig {
            store_root: store_dir.path().to_path_buf(),
            workspace_root: ws_dir.path().to_path_buf(),
            config_base_dir: ws_dir.path().to_path_buf(),
            basis_config: cfg,
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        default_root_timeline(100_000, 20),
        llm,
    )
    .unwrap();

    let big_a = "A".repeat(600); // ~150 tokens alone
    let big_b = "B".repeat(500); // ~125 tokens alone
    let cell_a = runtime
        .store_mut()
        .put_observed(Some("log:build".to_owned()), big_a.as_bytes(), vec![])
        .unwrap();
    let cell_b = runtime
        .store_mut()
        .put_asserted(Some("doc:spec".to_owned()), big_b.as_bytes())
        .unwrap();

    runtime.viewport_state_mut().pin_key("log:build", 0);
    runtime.viewport_state_mut().pin_key("doc:spec", 1);
    runtime
        .viewport_state_mut()
        .record_key_latest("log:build", cell_a.id());
    runtime
        .viewport_state_mut()
        .record_key_latest("doc:spec", cell_b.id());

    let rendered = runtime.render_current_viewport().unwrap();
    assert!(rendered.is_overflow);
    assert!(rendered.estimated_pinned_tokens > 100);
    assert!(rendered.pinned_lenses.contains("OVERFLOW MANIFEST"));
    assert!(rendered.pinned_lenses.contains("doc:spec"));
    assert!(rendered.pinned_lenses.contains("log:build"));
    // Must NOT contain truncated payload bodies when in overflow mode.
    assert!(!rendered.pinned_lenses.contains(&big_a));
    assert!(!rendered.pinned_lenses.contains(&big_b));

    // Unpin both large cells and pin a small cell -> exits overflow cleanly.
    runtime.viewport_state_mut().unpin_key("log:build");
    runtime.viewport_state_mut().unpin_key("doc:spec");
    let small = runtime
        .store_mut()
        .put_asserted(Some("note:tiny".to_owned()), b"compact note")
        .unwrap();
    runtime.viewport_state_mut().pin_key("note:tiny", 1);
    runtime
        .viewport_state_mut()
        .record_key_latest("note:tiny", small.id());

    let normal = runtime.render_current_viewport().unwrap();
    assert!(!normal.is_overflow);
    assert!(normal.pinned_lenses.contains("compact note"));
}

// ---------------------------------------------------------------------------
// 3. Full 2-turn loop test: act("read_file") -> put() -> done()
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_two_turn_loop_reads_file_puts_cell_and_finishes_with_done() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();

    fs::create_dir_all(ws_dir.path().join("src")).unwrap();
    fs::write(
        ws_dir.path().join("src/lib.rs"),
        "pub fn greet() -> &'static str { \"hello basis\" }\n",
    )
    .unwrap();

    let turn1 = r#"
Let's inspect `src/lib.rs` and record our summary cell.
```lua
local file = act("read_file", { path = "src/lib.rs" })
local loaded = get(file.id)
local note = put("analysis:greet", "greet returns hello basis")
query({ pin = { note.id } })
```
"#;

    let turn2 = r#"
```lua
local notes = query({ key_prefix = "analysis:" })
assert(#notes == 1)
done("Verified greet() implementation in src/lib.rs")
```
"#;

    let llm = Arc::new(ScriptedLlm::new(vec![turn1, turn2]));
    let mut runtime = BasisRuntime::open(
        RuntimeConfig {
            store_root: store_dir.path().to_path_buf(),
            workspace_root: ws_dir.path().to_path_buf(),
            config_base_dir: ws_dir.path().to_path_buf(),
            basis_config: BasisConfig::default(),
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        default_root_timeline(50_000, 10),
        Arc::clone(&llm),
    )
    .unwrap();

    runtime.submit_user_message("Inspect src/lib.rs").unwrap();

    // Turn 1: act("read_file") + put() + pin -> Continue
    let step1 = runtime.step_turn().await.unwrap();
    assert!(matches!(step1, StepOutcome::Continue { .. }));

    // Turn 2: query() + done() -> Done
    let step2 = runtime.step_turn().await.unwrap();
    match step2 {
        StepOutcome::Done { summary, cell, .. } => {
            assert_eq!(summary, "Verified greet() implementation in src/lib.rs");
            assert_eq!(cell.key(), Some("done"));
        }
        other => panic!("expected StepOutcome::Done, got {other:?}"),
    }

    // Verify turn 2's viewport contained the pinned `analysis:greet` cell!
    let viewports = llm.seen_viewports();
    assert_eq!(viewports.len(), 2);
    assert!(viewports[1].pinned_lenses.contains("analysis:greet"));
    assert!(viewports[1]
        .pinned_lenses
        .contains("greet returns hello basis"));

    // Verify cell graph & dependencies persisted in BasisStore.
    let files = runtime
        .store()
        .query(&QueryFilter::key_prefix("file:"))
        .unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].provenance(), Provenance::Observed);

    let analyses = runtime
        .store()
        .query(&QueryFilter::key_prefix("analysis:"))
        .unwrap();
    assert_eq!(analyses.len(), 1);
    assert_eq!(analyses[0].provenance(), Provenance::Inferred);
    assert_eq!(analyses[0].depends_on(), &[files[0].id()]);

    // Verify audit log recorded both turns with syscalls and outcomes.
    let audit = runtime.audit_log().read_all().unwrap();
    assert_eq!(audit.len(), 2);
    assert_eq!(audit[0].turn, 1);
    assert_eq!(audit[0].snapshot_pin, "turn-1");
    assert_eq!(audit[0].outcome, AuditOutcomeSummary::Continue);
    assert_eq!(audit[1].turn, 2);
    assert_eq!(audit[1].snapshot_pin, "turn-2");
    assert!(matches!(audit[1].outcome, AuditOutcomeSummary::Done { .. }));

    // Budget debited across both turns.
    assert_eq!(runtime.budget().spent_turns(), 2);
    assert_eq!(runtime.budget().spent_tokens(), 2 * (120 + 45 + 400));
}

// ---------------------------------------------------------------------------
// 4. Protocol error self-correction & Human Approval gate
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn protocol_error_injects_correction_and_human_approval_pauses_and_resumes() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();

    let cfg = BasisConfig::from_toml_str(
        r#"
[actions.write_file]
approval = "human"
"#,
    )
    .unwrap();

    let llm = Arc::new(ScriptedLlm::new(vec![
        // Turn 1: prose without any ```lua block -> triggers protocol correction!
        "I forgot to write a Luau script and only wrote prose.",
        // Turn 2: valid Luau triggering approval = "human"
        "```lua\nact(\"write_file\", { path = \"out.txt\", content = \"approved content\" })\ndone(\"Wrote out.txt\")\n```",
    ]));

    let mut runtime = BasisRuntime::open(
        RuntimeConfig {
            store_root: store_dir.path().to_path_buf(),
            workspace_root: ws_dir.path().to_path_buf(),
            config_base_dir: ws_dir.path().to_path_buf(),
            basis_config: cfg,
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        default_root_timeline(50_000, 10),
        Arc::clone(&llm),
    )
    .unwrap();

    // Turn 1 -> Continue with protocol error recorded for Turn 2
    let s1 = runtime.step_turn().await.unwrap();
    assert!(matches!(s1, StepOutcome::Continue { .. }));

    // Turn 2 -> receives correction in dynamic_state, then pauses on ApprovalRequired
    let s2 = runtime.step_turn().await.unwrap();
    let viewports = llm.seen_viewports();
    assert!(viewports[1]
        .dynamic_state
        .contains("Last Turn Error (Correct This Turn)"));
    assert!(viewports[1].dynamic_state.contains("```lua"));

    match s2 {
        StepOutcome::ApprovalRequired { action, .. } => {
            assert_eq!(action, "write_file");
        }
        other => panic!("expected ApprovalRequired, got {other:?}"),
    }
    assert!(!ws_dir.path().join("out.txt").exists());

    // Human approves -> re-executes without burning another LLM call!
    let resumed = runtime.approve_pending_action().unwrap();
    assert!(matches!(resumed, StepOutcome::Done { .. }));
    assert_eq!(
        fs::read_to_string(ws_dir.path().join("out.txt")).unwrap(),
        "approved content"
    );
    assert_eq!(llm.seen_viewports().len(), 2); // no extra LLM call!
}

// ---------------------------------------------------------------------------
// 5. Budget cap enforcement & Fractal spawn() / await_all()
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spawn_and_await_all_runs_attenuated_child_and_budget_limit_enforced() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    fs::write(ws_dir.path().join("data.txt"), "child-observable-data").unwrap();

    // Queue order:
    // 1. Parent turn spawns child "explorer" and awaits it.
    // 2. Child turn reads data.txt and calls done("found child-observable-data").
    let parent_script = r#"
```lua
local h = spawn({
    name = "explorer",
    prompt = "Read data.txt",
    budget = {
        max_tokens = 10000,
        max_usd_cents = 50,
        max_wall_secs = 60,
        max_turns = 1,
    },
})
local child_result = await_all(h)
assert(child_result.value == "found child-observable-data")
done("Parent received: " .. child_result.value)
```
"#;
    let child_script = r#"
```lua
local obs = act("read_file", { path = "data.txt" })
assert(obs.provenance == "Observed")
done("found child-observable-data")
```
"#;

    let llm = Arc::new(ScriptedLlm::new(vec![parent_script, child_script]));
    let mut runtime = BasisRuntime::open(
        RuntimeConfig {
            store_root: store_dir.path().to_path_buf(),
            workspace_root: ws_dir.path().to_path_buf(),
            config_base_dir: ws_dir.path().to_path_buf(),
            basis_config: BasisConfig::default(),
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        default_root_timeline(20_000, 2), // 1 turn for parent + 1 turn for child = 2 turns total
        llm,
    )
    .unwrap();

    let out = runtime.step_turn().await.unwrap();
    match out {
        StepOutcome::Done { summary, .. } => {
            assert_eq!(summary, "Parent received: found child-observable-data");
        }
        other => panic!("expected Done, got {other:?}"),
    }

    // Both parent turn (1) and child turn (1) were debited against parent's 2-turn budget.
    assert_eq!(runtime.budget().spent_turns(), 2);
    assert_eq!(runtime.budget().remaining_turns(), 0);

    // Attempting another turn when remaining_turns == 0 fails BEFORE calling the LLM!
    let err = runtime.step_turn().await.unwrap_err();
    assert!(
        matches!(err, RuntimeError::Core(CoreError::BudgetExceeded { .. })),
        "expected BudgetExceeded on exhausted budget, got {err:?}"
    );
}
