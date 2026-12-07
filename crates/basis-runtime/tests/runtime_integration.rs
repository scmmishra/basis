use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use basis_core::{CapabilitySet, Provenance, Timeline};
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

fn default_root_timeline(_max_tokens: u64, _max_turns: u64) -> Timeline {
    Timeline::root(
        "main",
        CapabilitySet {
            fs_globs: set(&["**"]),
            act_verbs: set(&["read_file", "write_file", "edit_file", "shell"]),
            oracles: set(&[]),
            network_hosts: set(&[]),
            max_fork_depth: 4,
        },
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
                model: "claude-opus-5-5".to_owned(),
                stop_reason: None,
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

/// Minimal multi-request async HTTP server for inspecting raw Anthropic API requests.
async fn spawn_mock_anthropic_server(
    responses: Vec<(u16, String)>,
) -> (
    String,
    tokio::task::JoinHandle<Vec<(String, serde_json::Value)>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let handle = tokio::spawn(async move {
        let mut recorded = Vec::with_capacity(responses.len());
        for (status_code, response_body) in responses {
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
            recorded.push((headers, body_json));

            let reason = match status_code {
                200 => "OK",
                401 => "Unauthorized",
                _ => "Error",
            };
            let http_resp = format!(
                "HTTP/1.1 {status_code} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            socket.write_all(http_resp.as_bytes()).await.unwrap();
            socket.shutdown().await.unwrap();
        }
        recorded
    });

    (base_url, handle)
}

fn write_mock_ant_profile(
    ant_dir: &std::path::Path,
    profile: &str,
    base_url: &str,
    access_token: &str,
    expires_at: Option<u64>,
    refresh_token: Option<&str>,
    workspace_id: Option<&str>,
) {
    fs::create_dir_all(ant_dir.join("configs")).unwrap();
    fs::create_dir_all(ant_dir.join("credentials")).unwrap();
    fs::write(ant_dir.join("active_config"), format!("{profile}\n")).unwrap();

    let mut cfg = serde_json::json!({
        "version": "1.0",
        "base_url": base_url,
        "authentication": {
            "type": "user_oauth",
            "client_id": "test-client-id"
        }
    });
    if let Some(ws) = workspace_id {
        cfg["workspace_id"] = serde_json::json!(ws);
    }
    fs::write(
        ant_dir.join("configs").join(format!("{profile}.json")),
        serde_json::to_vec_pretty(&cfg).unwrap(),
    )
    .unwrap();

    let mut creds = serde_json::json!({
        "version": "1.0",
        "type": "oauth_token",
        "access_token": access_token,
        "account_email": "dev@example.com"
    });
    if let Some(exp) = expires_at {
        creds["expires_at"] = serde_json::json!(exp);
    }
    if let Some(rt) = refresh_token {
        creds["refresh_token"] = serde_json::json!(rt);
    }
    fs::write(
        ant_dir.join("credentials").join(format!("{profile}.json")),
        serde_json::to_vec_pretty(&creds).unwrap(),
    )
    .unwrap();
}

// ---------------------------------------------------------------------------
// 1. Mock HTTP server test: ant OAuth + cache_control breakpoints + Budget debit
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anthropic_client_sends_exact_cache_control_breakpoints_and_debits_budget() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    let ant_dir = TempDir::new().unwrap();

    let mock_response = serde_json::json!({
        "id": "msg_test_01",
        "type": "message",
        "role": "assistant",
        "model": "claude-opus-5-5",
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

    let (base_url, server_task) = spawn_mock_anthropic_server(vec![(200, mock_response)]).await;
    write_mock_ant_profile(
        ant_dir.path(),
        "default",
        &base_url,
        "oauth-access-token-123",
        Some(4_102_444_800), // far future
        Some("oauth-refresh-token-abc"),
        Some("wrkspc_01test"),
    );

    let client = AnthropicClient::from_ant_config_dir(
        ant_dir.path(),
        None,
        None,
        "claude-opus-5-5",
        2048,
    )
    .unwrap();
    assert_eq!(client.profile_name(), "default");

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
    let mut requests = server_task.await.unwrap();
    assert_eq!(requests.len(), 1);
    let (headers, body) = requests.remove(0);

    // Verify HTTP headers & path for `ant auth login` OAuth bearer auth.
    let lower_headers = headers.to_ascii_lowercase();
    assert!(headers.starts_with("POST /v1/messages "));
    assert!(lower_headers.contains("authorization: bearer oauth-access-token-123"));
    assert!(!lower_headers.contains("x-api-key:"));
    assert!(lower_headers.contains("anthropic-version: 2023-06-01"));
    assert!(lower_headers.contains("anthropic-beta: oauth-2025-04-20"));
    assert!(lower_headers.contains("anthropic-workspace-id: wrkspc_01test"));

    // Verify exact Anthropic prompt-caching payload structure:
    // (1) system block 0 has cache_control = ephemeral
    assert_eq!(body["model"], "claude-opus-5-5");
    assert_eq!(body["max_tokens"], 2048);
    assert!(body.get("output_config").is_none());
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

    assert_eq!(runtime.total_tokens(), 150 + 60 + 1200 + 800);
    assert_eq!(runtime.viewport_summary().unwrap().turn, 1);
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
            projections_dir: None,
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
            projections_dir: None,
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

    // Cumulative spend recorded across both turns.
    assert_eq!(runtime.viewport_summary().unwrap().turn, 2);
    assert_eq!(runtime.total_tokens(), 2 * (120 + 45 + 400));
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
            projections_dir: None,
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

    // Human approves -> re-executes without burning another LLM call or double-logging tokens!
    let resumed = runtime.approve_pending_action().unwrap();
    match &resumed {
        StepOutcome::Done {
            usage,
            usd_cents,
            audit_entry,
            ..
        } => {
            assert_eq!(*usage, TokenUsage::default());
            assert_eq!(*usd_cents, 0);
            assert_eq!(audit_entry.usage, TokenUsage::default());
            assert_eq!(audit_entry.usd_cents, 0);
        }
        other => panic!("expected Done after approval replay, got {other:?}"),
    }
    assert_eq!(
        fs::read_to_string(ws_dir.path().join("out.txt")).unwrap(),
        "approved content"
    );
    assert_eq!(llm.seen_viewports().len(), 2); // no extra LLM call!

    // Summing audit.jsonl token usage matches actual runtime spend (zero double-counting).
    let audit = runtime.audit_log().read_all().unwrap();
    let audit_total_tokens: u64 = audit.iter().map(|e| e.usage.total_tokens()).sum();
    assert_eq!(audit_total_tokens, runtime.total_tokens());
}

// ---------------------------------------------------------------------------
// 5. Fractal spawn() / await_all() & child spend aggregation
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spawn_and_await_all_runs_attenuated_child_and_aggregates_spend() {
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
            projections_dir: None,
            basis_config: BasisConfig::default(),
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        default_root_timeline(20_000, 2),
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

    // Cumulative tokens include both parent turn and child turn.
    assert_eq!(runtime.total_tokens(), 2 * (120 + 45 + 400));
}

// ---------------------------------------------------------------------------
// 6. Automatic `ant auth login` OAuth token refresh & atomic write-back
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ant_oauth_refreshes_expired_token_and_persists_credentials_atomically() {
    let store_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    let ant_dir = TempDir::new().unwrap();

    let refresh_resp = serde_json::json!({
        "access_token": "fresh-access-token-999",
        "expires_in": 3600,
        "refresh_token": "rotated-refresh-token-xyz"
    })
    .to_string();

    let msg_resp = serde_json::json!({
        "id": "msg_refreshed_01",
        "type": "message",
        "role": "assistant",
        "model": "claude-opus-5-5",
        "content": [
            {
                "type": "text",
                "text": "```lua\ndone(\"Refreshed and completed\")\n```"
            }
        ],
        "usage": {
            "input_tokens": 80,
            "output_tokens": 20,
            "cache_creation_input_tokens": 0,
            "cache_read_input_tokens": 0
        }
    })
    .to_string();

    let (base_url, server_task) =
        spawn_mock_anthropic_server(vec![(200, refresh_resp), (200, msg_resp)]).await;

    write_mock_ant_profile(
        ant_dir.path(),
        "work",
        &base_url,
        "expired-access-token-000",
        Some(1_000), // already expired
        Some("initial-refresh-token"),
        None,
    );

    let client = AnthropicClient::from_ant_config_dir(
        ant_dir.path(),
        None,
        None,
        "claude-opus-5-5",
        1024,
    )
    .unwrap();
    assert_eq!(client.profile_name(), "work");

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
        default_root_timeline(10_000, 5),
        Arc::new(client),
    )
    .unwrap();

    let out = runtime.step_turn().await.unwrap();
    assert!(matches!(out, StepOutcome::Done { .. }));

    let requests = server_task.await.unwrap();
    assert_eq!(requests.len(), 2);

    // Request 1: OAuth refresh_token exchange
    assert!(requests[0].0.starts_with("POST /v1/oauth/token "));
    assert!(requests[0]
        .0
        .to_ascii_lowercase()
        .contains("anthropic-beta: oauth-2025-04-20"));
    assert_eq!(requests[0].1["grant_type"], "refresh_token");
    assert_eq!(requests[0].1["refresh_token"], "initial-refresh-token");
    assert_eq!(requests[0].1["client_id"], "test-client-id");

    // Request 2: Messages API called with the newly refreshed bearer token
    assert!(requests[1].0.starts_with("POST /v1/messages "));
    assert!(requests[1]
        .0
        .to_ascii_lowercase()
        .contains("authorization: bearer fresh-access-token-999"));

    // Verify credentials file was atomically updated while preserving extra fields
    let saved_raw =
        fs::read_to_string(ant_dir.path().join("credentials").join("work.json")).unwrap();
    let saved: serde_json::Value = serde_json::from_str(&saved_raw).unwrap();
    assert_eq!(saved["access_token"], "fresh-access-token-999");
    assert_eq!(saved["refresh_token"], "rotated-refresh-token-xyz");
    assert_eq!(saved["account_email"], "dev@example.com");
}

#[tokio::test]
async fn anthropic_client_forwards_effort_and_parses_stop_reason() {
    let ant_dir = TempDir::new().unwrap();
    let reply_body = r#"{
        "id": "msg_02effort",
        "type": "message",
        "role": "assistant",
        "model": "claude-opus-5-5",
        "stop_reason": "max_tokens",
        "content": [
            {"type": "thinking", "thinking": "deep reasoning that hit ceiling"}
        ],
        "usage": {
            "input_tokens": 500,
            "output_tokens": 8192,
            "cache_creation_input_tokens": 0,
            "cache_read_input_tokens": 1000
        }
    }"#;

    let (base_url, server_task) = spawn_mock_anthropic_server(vec![(200, reply_body.to_owned())]).await;
    write_mock_ant_profile(
        ant_dir.path(),
        "default",
        &base_url,
        "oauth-access-token-effort",
        None,
        None,
        None,
    );

    let client = AnthropicClient::from_ant_config_dir(
        ant_dir.path(),
        None,
        None,
        "claude-opus-5-5",
        8192,
    )
    .unwrap()
    .with_effort(Some("medium".to_owned()));

    let vp = RenderedViewport {
        system_prompt: "sys".to_owned(),
        pinned_lenses: "pins".to_owned(),
        dynamic_state: "dyn".to_owned(),
        viewport_hash: basis_core::Hash::of(b"vp"),
        estimated_pinned_tokens: 5,
        is_overflow: false,
    };

    let resp = client.complete(&vp).await.unwrap();
    assert_eq!(resp.stop_reason.as_deref(), Some("max_tokens"));
    assert!(resp.raw_text.is_empty());
    assert_eq!(resp.usage.output_tokens, 8192);

    let requests = server_task.await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].1["output_config"]["effort"], "medium");
}
