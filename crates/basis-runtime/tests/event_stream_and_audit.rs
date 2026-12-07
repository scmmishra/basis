//! Tests for Phase 6 decoupled `RuntimeEvent` streaming, inline `ApprovalRequested`
//! resolution, zero-double-count `basis log` audit totals on approval replay, and
//! `ViewportSummary` / `/unpin` helpers.

use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use basis_core::{CapabilitySet, Timeline};
use basis_host::{ActionConfig, ApprovalPolicy, BasisConfig, ShellSandboxMode};
use basis_runtime::{
    AuditOutcomeSummary, BasisRuntime, LlmClient, LlmResponse, RenderedViewport, RuntimeConfig,
    RuntimeError, RuntimeEvent, StepOutcome, TokenUsage, STATIC_SYSTEM_PROMPT,
};
use basis_vm::VmConfig;
use tempfile::TempDir;
use tokio::sync::mpsc;

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn root_timeline(verbs: &[&str]) -> Timeline {
    Timeline::root(
        "main",
        CapabilitySet {
            fs_globs: set(&["**"]),
            act_verbs: set(verbs),
            oracles: set(&[]),
            network_hosts: set(&[]),
            max_fork_depth: 4,
        },
    )
    .unwrap()
}

struct MockLlm {
    responses: Mutex<VecDeque<LlmResponse>>,
}

impl MockLlm {
    fn new(scripts: Vec<(&str, TokenUsage)>) -> Self {
        let queue = scripts
            .into_iter()
            .map(|(s, usage)| LlmResponse {
                raw_text: s.to_owned(),
                usage,
                model: "claude-opus-5-5".to_owned(),
                stop_reason: None,
            })
            .collect();
        Self {
            responses: Mutex::new(queue),
        }
    }
}

impl LlmClient for MockLlm {
    fn model(&self) -> &str {
        "claude-opus-5-5"
    }

    fn complete<'a>(
        &'a self,
        _viewport: &'a RenderedViewport,
    ) -> Pin<Box<dyn Future<Output = Result<LlmResponse, RuntimeError>> + Send + 'a>> {
        let next = self.responses.lock().unwrap().pop_front();
        Box::pin(async move {
            next.ok_or_else(|| RuntimeError::Config("mock LLM exhausted".to_owned()))
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn event_stream_resolves_approval_inline_and_does_not_double_count_audit_totals() {
    let dir = TempDir::new().unwrap();
    let workspace = dir.path().join("workspace");
    let store_dir = workspace.join(".basis");
    fs::create_dir_all(&workspace).unwrap();
    fs::write(workspace.join("input.txt"), "hello").unwrap();

    let mut config = BasisConfig::default();
    config.actions.insert(
        "write_file".to_owned(),
        ActionConfig {
            approval: ApprovalPolicy::Human,
            ..ActionConfig::default()
        },
    );

    let turn_usage = TokenUsage {
        input_tokens: 1_000,
        output_tokens: 200,
        cache_creation_input_tokens: 0,
        cache_read_input_tokens: 3_000,
    };
    let expected_tokens = turn_usage.total_tokens();
    let expected_cents = turn_usage.estimate_usd_cents("claude-opus-5-5");

    let script = r#"```lua
local c = act("read_file", { path = "input.txt" })
query({ pin = { c.id } })
act("write_file", { path = "approved.txt", content = "written-after-approval" })
done("all-good")
```"#;

    let llm = Arc::new(MockLlm::new(vec![(script, turn_usage)]));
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
        root_timeline(&["read_file", "write_file"]),
        llm,
    )
    .unwrap();

    let (tx, mut rx) = mpsc::unbounded_channel::<RuntimeEvent>();
    rt.set_event_sender(Some(tx));

    let consumer = tokio::spawn(async move {
        let mut saw_started = false;
        let mut saw_approval = false;
        let mut saw_finished = false;
        let mut syscalls = Vec::new();
        let mut last_summary = None;

        while let Some(ev) = rx.recv().await {
            match ev {
                RuntimeEvent::TurnStarted { turn, timeline } => {
                    assert_eq!(turn, 1);
                    assert_eq!(timeline, "main");
                    saw_started = true;
                }
                RuntimeEvent::SyscallCompleted(rec) => {
                    syscalls.push(rec);
                }
                RuntimeEvent::ViewportUpdated(summary) => {
                    last_summary = Some(summary);
                }
                RuntimeEvent::ApprovalRequested {
                    action,
                    args,
                    reply_tx,
                } => {
                    assert_eq!(action, "write_file");
                    assert_eq!(args["path"], "approved.txt");
                    saw_approval = true;
                    let _ = reply_tx.send(true);
                }
                RuntimeEvent::TurnFinished { outcome, usage, .. } => {
                    assert!(matches!(*outcome, StepOutcome::Done { .. }));
                    assert_eq!(usage, turn_usage);
                    saw_finished = true;
                    break;
                }
                RuntimeEvent::TurnError(err) => {
                    panic!("unexpected TurnError: {err}");
                }
            }
        }
        (saw_started, saw_approval, saw_finished, syscalls, last_summary)
    });

    let outcome = rt.step_turn().await.unwrap();
    assert!(matches!(outcome, StepOutcome::Done { .. }));
    rt.set_event_sender(None);

    let (saw_started, saw_approval, saw_finished, syscalls, last_summary) =
        consumer.await.unwrap();
    assert!(saw_started);
    assert!(saw_approval);
    assert!(saw_finished);
    assert!(syscalls
        .iter()
        .any(|s| s.name == "act" && s.detail == "read_file input.txt"));
    assert!(syscalls
        .iter()
        .any(|s| s.name == "act" && s.detail == "write_file approved.txt"));

    let summary = last_summary.expect("ViewportUpdated emitted");
    assert_eq!(summary.turn, 1);
    assert_eq!(summary.cache_hit_pct, Some(75)); // 3000 / (1000 + 3000) = 75%
    assert_eq!(summary.pins.len(), 1);
    assert_eq!(summary.pins[0].key, "file:input.txt");

    // Verify disk mutation happened cleanly after approval.
    assert_eq!(
        fs::read_to_string(workspace.join("approved.txt")).unwrap(),
        "written-after-approval"
    );

    // Verify `audit.jsonl` (source of `basis log`) does NOT double-count tokens or cost on replay.
    let audit_entries = rt.audit_log().read_all().unwrap();
    assert_eq!(audit_entries.len(), 2);
    assert!(matches!(
        audit_entries[0].outcome,
        AuditOutcomeSummary::ApprovalRequired { .. }
    ));
    assert!(matches!(
        audit_entries[1].outcome,
        AuditOutcomeSummary::Done { .. }
    ));
    assert_eq!(audit_entries[1].usage, TokenUsage::default());
    assert_eq!(audit_entries[1].usd_cents, 0);

    let total_audit_tokens: u64 = audit_entries.iter().map(|e| e.usage.total_tokens()).sum();
    let total_audit_cents: u64 = audit_entries.iter().map(|e| e.usd_cents).sum();
    assert_eq!(total_audit_tokens, expected_tokens);
    assert_eq!(total_audit_cents, expected_cents);

    // Direct /unpin helper drops the pin without spending an LLM turn.
    assert!(rt.unpin_by_key_or_id("file:input.txt").unwrap());
    assert!(rt.viewport_summary().unwrap().pins.is_empty());
}

#[test]
fn static_system_prompt_contains_concrete_query_filter_example() {
    assert!(
        STATIC_SYSTEM_PROMPT.contains(r#"query({ provenance = "Stale", key_prefix = "claim:" })"#),
        "static system prompt must include concrete query() filter example"
    );
    assert!(
        STATIC_SYSTEM_PROMPT.contains("Sandbox: mode=rw|readonly shell_net=off|hosts[...]|all"),
        "static system prompt must document Viewport sandbox header"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn query_pin_unpin_by_key_and_viewport_sandbox_header() {
    let dir = TempDir::new().unwrap();
    let workspace = dir.path().join("workspace");
    let store_dir = workspace.join(".basis");
    fs::create_dir_all(&workspace).unwrap();

    let turn1 = r#"```lua
put("plan:build", "compile workspace")
query({ pin = { "plan:build" } })
reply("pinned by key")
```"#;
    let turn2 = r#"```lua
query({ unpin = { "plan:build" } })
done("unpinned by key")
```"#;

    let usage = TokenUsage {
        input_tokens: 100,
        output_tokens: 50,
        cache_creation_input_tokens: 0,
        cache_read_input_tokens: 0,
    };
    let llm = Arc::new(MockLlm::new(vec![(turn1, usage), (turn2, usage)]));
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
        root_timeline(&["read_file", "shell"]),
        llm,
    )
    .unwrap();

    let vp0 = rt.render_current_viewport().unwrap();
    assert!(
        vp0.dynamic_state.contains("Sandbox: mode=rw shell_net=off"),
        "expected offline sandbox header, got:\n{}",
        vp0.dynamic_state
    );

    assert!(matches!(rt.step_turn().await.unwrap(), StepOutcome::Reply { .. }));
    assert_eq!(rt.viewport_summary().unwrap().pins.len(), 1);
    assert_eq!(rt.viewport_summary().unwrap().pins[0].key, "plan:build");

    assert!(matches!(rt.step_turn().await.unwrap(), StepOutcome::Done { .. }));
    assert!(rt.viewport_summary().unwrap().pins.is_empty());

    // Verify custom scoped actions surface in Sandbox header & extract {placeholder} args_schema.
    let dir2 = TempDir::new().unwrap();
    let ws2 = dir2.path().join("workspace");
    let store2 = ws2.join(".basis");
    fs::create_dir_all(&ws2).unwrap();

    let cfg2 = BasisConfig::from_toml_str(
        r#"
[actions.npm_view]
command = ["npm", "view", "{package}", "dist-tags", "--json"]
approval = "human"
network = true
description = "Inspect published npm versions"
"#,
    )
    .unwrap();

    let discover_script = r#"```lua
local caps = query({ capabilities = "npm_view" })
assert(#caps == 1)
assert(caps[1].name == "npm_view")
assert(caps[1].args_schema.package == "string")
assert(string.find(caps[1].description, "network enabled", 1, true) ~= nil)
done("discovered-npm-view")
```"#;

    let llm2 = Arc::new(MockLlm::new(vec![(discover_script, usage)]));
    let root2 = Timeline::root(
        "main",
        basis_runtime::default_interactive_capabilities(&cfg2),
    )
    .unwrap();
    let mut rt2 = BasisRuntime::open(
        RuntimeConfig {
            store_root: store2,
            workspace_root: ws2.clone(),
            config_base_dir: ws2,
            projections_dir: None,
            basis_config: cfg2,
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        root2,
        llm2,
    )
    .unwrap();

    let vp = rt2.render_current_viewport().unwrap();
    assert!(
        vp.dynamic_state
            .contains("Sandbox: mode=rw shell_net=all extra_actions=[npm_view(net)]"),
        "expected extra_actions=[npm_view(net)] in header, got:\n{}",
        vp.dynamic_state
    );
    assert!(matches!(
        rt2.step_turn().await.unwrap(),
        StepOutcome::Done { .. }
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn viewport_surfaces_unpinned_store_key_index_and_json_decode_e2e() {
    let dir = TempDir::new().unwrap();
    let workspace = dir.path().join("workspace");
    let store_dir = workspace.join(".basis");
    fs::create_dir_all(&workspace).unwrap();
    fs::write(
        workspace.join("package.json"),
        r#"{"name":"site","dependencies":{"astro":"^4.15.11"}}"#,
    )
    .unwrap();

    // Turn 1: act("read_file") -> json.decode -> put("fact:astro_version") WITHOUT calling get()
    // and WITHOUT pinning it.
    let turn1 = r#"```lua
local f = act("read_file", { path = "package.json" })
local outer = json.decode(f.value)
local pkg = json.decode(outer.content)
local fact = put("fact:astro_version", pkg.dependencies.astro)
assert(#fact.depends_on == 1 and fact.depends_on[1] == f.id)
reply("saved")
```"#;

    // Turn 2: does NOT re-read package.json; sees fact:astro_version in Available Store Keys
    // and reads it via peek().
    let turn2 = r#"```lua
local c = peek("fact:astro_version")
assert(c ~= nil and c.value == "^4.15.11")
done("reused=" .. c.value)
```"#;

    let usage = TokenUsage {
        input_tokens: 100,
        output_tokens: 50,
        cache_creation_input_tokens: 0,
        cache_read_input_tokens: 0,
    };
    let llm = Arc::new(MockLlm::new(vec![(turn1, usage), (turn2, usage)]));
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
        root_timeline(&["read_file"]),
        llm,
    )
    .unwrap();

    assert!(matches!(rt.step_turn().await.unwrap(), StepOutcome::Reply { .. }));

    // Before Turn 2 runs, verify the Viewport exposes `fact:astro_version` in the unpinned key index
    // without leaking its payload value or `user:turn-*` noise.
    let vp2 = rt.render_current_viewport().unwrap();
    let index_section = vp2
        .dynamic_state
        .split("### Available Store Keys (unpinned — use peek(key) or get(id))\n")
        .nth(1)
        .and_then(|rest| rest.lines().next())
        .expect("expected unpinned key index line");
    assert!(
        index_section.contains("fact:astro_version [INFERRED]"),
        "expected fact:astro_version in index line, got: {index_section}"
    );
    assert!(!index_section.contains("^4.15.11"));
    assert!(!index_section.contains("user:turn-"));

    match rt.step_turn().await.unwrap() {
        StepOutcome::Done { summary, .. } => assert_eq!(summary, "reused=^4.15.11"),
        other => panic!("expected Done('reused=^4.15.11'), got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subagent_receives_headless_framing_and_recovers_from_accidental_reply() {
    use std::collections::BTreeMap;

    struct RoutedMockLlm {
        parent: Mutex<VecDeque<String>>,
        children: Mutex<BTreeMap<String, VecDeque<String>>>,
        child_viewports: Mutex<Vec<RenderedViewport>>,
    }

    impl LlmClient for RoutedMockLlm {
        fn model(&self) -> &str {
            "claude-opus-5-5"
        }

        fn complete<'a>(
            &'a self,
            viewport: &'a RenderedViewport,
        ) -> Pin<Box<dyn Future<Output = Result<LlmResponse, RuntimeError>> + Send + 'a>> {
            let tl = viewport
                .dynamic_state
                .lines()
                .find_map(|l| l.strip_prefix("Active Timeline: "))
                .and_then(|rest| rest.split_whitespace().next())
                .unwrap_or("main");
            let script = if tl == "main" {
                self.parent.lock().unwrap().pop_front()
            } else {
                self.child_viewports.lock().unwrap().push(viewport.clone());
                self.children
                    .lock()
                    .unwrap()
                    .get_mut(tl)
                    .and_then(VecDeque::pop_front)
            };
            Box::pin(async move {
                let raw_text = script
                    .ok_or_else(|| RuntimeError::Config(format!("no script for timeline '{tl}'")))?;
                Ok(LlmResponse {
                    raw_text,
                    usage: TokenUsage {
                        input_tokens: 100,
                        output_tokens: 50,
                        cache_creation_input_tokens: 0,
                        cache_read_input_tokens: 0,
                    },
                    model: "claude-opus-5-5".to_owned(),
                    stop_reason: None,
                })
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let workspace = dir.path().join("workspace");
    let store_dir = workspace.join(".basis");
    fs::create_dir_all(&workspace).unwrap();

    let parent_script = r#"```lua
local h = spawn({
    name = "research",
    prompt = "Check astro latest version",
})
local res = await_all(h)
done("child=" .. res.value)
```"#;

    // Child Turn 1 accidentally calls reply(); Turn 2 recovers and calls done().
    let child_t1 = r#"```lua
reply("oops called reply instead of done")
```"#;
    let child_t2 = r#"```lua
done("astro=7.4.14")
```"#;

    let mut children = BTreeMap::new();
    children.insert(
        "research".to_owned(),
        VecDeque::from([child_t1.to_owned(), child_t2.to_owned()]),
    );
    let llm = Arc::new(RoutedMockLlm {
        parent: Mutex::new(VecDeque::from([parent_script.to_owned()])),
        children: Mutex::new(children),
        child_viewports: Mutex::new(Vec::new()),
    });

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
        root_timeline(&["read_file"]),
        Arc::clone(&llm),
    )
    .unwrap();

    match rt.step_turn().await.unwrap() {
        StepOutcome::Done { summary, .. } => assert_eq!(summary, "child=astro=7.4.14"),
        other => panic!("expected Done('child=astro=7.4.14'), got {other:?}"),
    }

    let child_vps = llm.child_viewports.lock().unwrap();
    assert_eq!(child_vps.len(), 2);
    assert!(
        child_vps[0]
            .dynamic_state
            .contains("headless timeline: finish with done(summary), never reply()"),
        "child Turn 1 must receive explicit headless framing, got:\n{}",
        child_vps[0].dynamic_state
    );
    assert!(
        child_vps[1]
            .dynamic_state
            .contains("Headless subagent cannot pause on reply()"),
        "child Turn 2 must receive recovery error after accidental reply(), got:\n{}",
        child_vps[1].dynamic_state
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spawned_child_forwards_approval_requests_over_event_stream_and_formats_headless_concisely()
{
    struct RoutedChildLlm {
        parent: Mutex<VecDeque<String>>,
        child: Mutex<VecDeque<String>>,
    }

    impl LlmClient for RoutedChildLlm {
        fn model(&self) -> &str {
            "claude-opus-5-5"
        }

        fn complete<'a>(
            &'a self,
            viewport: &'a RenderedViewport,
        ) -> Pin<Box<dyn Future<Output = Result<LlmResponse, RuntimeError>> + Send + 'a>> {
            let is_child = viewport.dynamic_state.contains("Active Timeline: worker ");
            let next = if is_child {
                self.child.lock().unwrap().pop_front()
            } else {
                self.parent.lock().unwrap().pop_front()
            };
            Box::pin(async move {
                let raw_text =
                    next.ok_or_else(|| RuntimeError::Config("mock LLM exhausted".to_owned()))?;
                Ok(LlmResponse {
                    raw_text,
                    usage: TokenUsage {
                        input_tokens: 150,
                        output_tokens: 40,
                        cache_creation_input_tokens: 0,
                        cache_read_input_tokens: 0,
                    },
                    model: "claude-opus-5-5".to_owned(),
                    stop_reason: None,
                })
            })
        }
    }

    let mut cfg = BasisConfig::default();
    cfg.actions.insert(
        "shell".to_owned(),
        ActionConfig {
            approval: ApprovalPolicy::Human,
            ro_approval: Some(ApprovalPolicy::Human),
            timeout_secs: Some(10),
            ..ActionConfig::default()
        },
    );

    // Case A: With `event_tx` attached (e.g. basis-tui), child approval is forwarded inline and succeeds.
    {
        let dir = TempDir::new().unwrap();
        let workspace = dir.path().join("workspace");
        let store_dir = workspace.join(".basis");
        fs::create_dir_all(&workspace).unwrap();

        let parent_script = r#"```lua
local h = spawn({ name = "worker", prompt = "run echo", capabilities = { "read_file", "shell" } })
local res = await_all(h)
done("from_child:" .. res.value)
```"#;
        let child_script = r#"```lua
local out = act("shell", { cmd = "echo child-approved" })
local decoded = json.decode(out.value)
done(string.gsub(decoded.stdout, "%s+$", ""))
```"#;

        let llm = Arc::new(RoutedChildLlm {
            parent: Mutex::new(VecDeque::from([parent_script.to_owned()])),
            child: Mutex::new(VecDeque::from([child_script.to_owned()])),
        });

        let mut rt = BasisRuntime::open(
            RuntimeConfig {
                store_root: store_dir,
                workspace_root: workspace.clone(),
                config_base_dir: workspace,
                projections_dir: None,
                basis_config: cfg.clone(),
                vm_config: VmConfig::default(),
                sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
            },
            root_timeline(&["read_file", "shell"]),
            llm,
        )
        .unwrap();

        let (tx, mut rx) = mpsc::unbounded_channel::<RuntimeEvent>();
        rt.set_event_sender(Some(tx));

        let approver = tokio::spawn(async move {
            let mut saw_child_approval = None;
            while let Some(ev) = rx.recv().await {
                match ev {
                    RuntimeEvent::ApprovalRequested {
                        action, reply_tx, ..
                    } => {
                        saw_child_approval = Some(action);
                        let _ = reply_tx.send(true);
                    }
                    RuntimeEvent::TurnFinished { .. } => break,
                    _ => {}
                }
            }
            saw_child_approval
        });

        match rt.step_turn().await.unwrap() {
            StepOutcome::Done { summary, .. } => assert_eq!(summary, "from_child:child-approved"),
            other => panic!("expected Done('from_child:child-approved'), got {other:?}"),
        }

        let approval_label = approver.await.unwrap();
        assert_eq!(approval_label.as_deref(), Some("[child:worker] shell"));
    }

    // Case B: Without `event_tx` (headless), child approval failure is concise (no raw Debug struct dump).
    {
        let dir = TempDir::new().unwrap();
        let workspace = dir.path().join("workspace");
        let store_dir = workspace.join(".basis");
        fs::create_dir_all(&workspace).unwrap();

        let parent_script = r#"```lua
local h = spawn({ name = "worker", prompt = "run echo" })
local ok, err = pcall(await_all, h)
assert(not ok, "headless child approval should fail cleanly")
done(tostring(err))
```"#;
        let child_script = r#"```lua
act("shell", { cmd = "echo nope" })
done("unreachable")
```"#;

        let llm = Arc::new(RoutedChildLlm {
            parent: Mutex::new(VecDeque::from([parent_script.to_owned()])),
            child: Mutex::new(VecDeque::from([child_script.to_owned()])),
        });

        let mut rt = BasisRuntime::open(
            RuntimeConfig {
                store_root: store_dir,
                workspace_root: workspace.clone(),
                config_base_dir: workspace,
                projections_dir: None,
                basis_config: cfg,
                vm_config: VmConfig::default(),
                sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
            },
            root_timeline(&["read_file", "shell"]),
            llm,
        )
        .unwrap();

        match rt.step_turn().await.unwrap() {
            StepOutcome::Done { summary, .. } => {
                assert!(
                    summary.contains("requires human approval for action 'shell'"),
                    "expected concise approval error, got: {summary}"
                );
                assert!(
                    !summary.contains("pending_script") && !summary.contains("AuditEntry"),
                    "must NOT dump raw Debug struct into parent error: {summary}"
                );
            }
            other => panic!("expected Done with concise child approval error, got {other:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn viewport_header_reflects_effect_shell_network_hosts_and_readonly_isolation() {
    let dir = TempDir::new().unwrap();
    let workspace = dir.path().join("workspace");
    let store_dir = workspace.join(".basis");
    fs::create_dir_all(&workspace).unwrap();

    let cfg = BasisConfig::from_toml_str(
        r#"
[actions.shell]
ro_approval = "auto"
rw_approval = "human"
rw_fork_approval = "auto"
net_approval = "human"

[network]
auto_hosts = ["registry.npmjs.org", "crates.io"]
"#,
    )
    .unwrap();

    let llm = Arc::new(MockLlm::new(vec![]));
    let root_caps = basis_runtime::default_interactive_capabilities(&cfg);
    assert!(
        !root_caps.network_hosts.is_empty(),
        "default_interactive_capabilities must grant network_hosts when shell network is enabled"
    );
    let root_tl = Timeline::root("main", root_caps).unwrap();

    let mut rt = BasisRuntime::open(
        RuntimeConfig {
            store_root: store_dir,
            workspace_root: workspace.clone(),
            config_base_dir: workspace,
            projections_dir: None,
            basis_config: cfg,
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        root_tl,
        llm,
    )
    .unwrap();

    let vp_rw = rt.render_current_viewport().unwrap();
    assert!(
        vp_rw
            .dynamic_state
            .contains("Sandbox: mode=rw shell_net=hosts[registry.npmjs.org, crates.io]"),
        "expected shell_net=hosts[registry.npmjs.org, crates.io] on root timeline, got:\n{}",
        vp_rw.dynamic_state
    );

    // Readonly / attenuated session without network_hosts must render shell_net=off.
    rt.enter_attenuated_session("ro", &basis_runtime::readonly_capabilities())
        .unwrap();
    let vp_ro = rt.render_current_viewport().unwrap();
    assert!(
        vp_ro
            .dynamic_state
            .contains("Sandbox: mode=readonly shell_net=off"),
        "expected shell_net=off on readonly session, got:\n{}",
        vp_ro.dynamic_state
    );
}

#[test]
fn extract_luau_block_preserves_nested_markdown_fences_inside_long_strings() {
    let response = "```lua\nreply([[To upgrade, run:\n```bash\nnpx @astrojs/upgrade\n```\nDone.]])\n```";
    let extracted = basis_runtime::extract_luau_block(response).unwrap();
    assert!(
        extracted.contains("npx @astrojs/upgrade") && extracted.contains("Done.]])"),
        "nested markdown code fence must not truncate Luau long string: {extracted}"
    );

    let eq_response = "```lua\nreply([=[Code:\n```\nfoo\n```\n]=])\n```";
    let eq_extracted = basis_runtime::extract_luau_block(eq_response).unwrap();
    assert!(eq_extracted.contains("]=])"));

    // Two genuine top-level ```lua blocks still fail with ProtocolError.
    let two_blocks = "```lua\nput(\"a\", \"1\")\n```\n```lua\nput(\"b\", \"2\")\n```";
    assert!(basis_runtime::extract_luau_block(two_blocks).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn viewport_does_not_duplicate_ephemeral_pins_in_recent_observed_cells() {
    let dir = TempDir::new().unwrap();
    let workspace = dir.path().join("workspace");
    let store_dir = workspace.join(".basis");
    fs::create_dir_all(&workspace).unwrap();
    let unique_marker = "UNIQUE_PAYLOAD_MARKER_987654321";
    fs::write(workspace.join("data.txt"), unique_marker).unwrap();

    let turn1 = r#"```lua
local c = act("read_file", { path = "data.txt" })
query({ pin = { c.id }, ephemeral = true })
```"#;
    let usage = TokenUsage {
        input_tokens: 100,
        output_tokens: 40,
        cache_creation_input_tokens: 0,
        cache_read_input_tokens: 0,
    };
    let llm = Arc::new(MockLlm::new(vec![(turn1, usage)]));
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
        root_timeline(&["read_file"]),
        llm,
    )
    .unwrap();

    assert!(matches!(
        rt.step_turn().await.unwrap(),
        StepOutcome::Continue { .. }
    ));

    let vp = rt.render_current_viewport().unwrap();
    let occurrences = vp.dynamic_state.matches(unique_marker).count();
    assert_eq!(
        occurrences, 1,
        "ephemerally pinned cell must render ONCE (not duplicated in Recent Observed / Stale Cells), got {occurrences} in:\n{}",
        vp.dynamic_state
    );
    assert!(
        !vp.dynamic_state.contains("### Recent Observed / Stale Cells"),
        "empty Recent Observed / Stale Cells header should be omitted when all recent cells are already pinned"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn await_all_materializes_child_result_in_parent_store_for_pinning_and_deps() {
    struct ChildRouterLlm {
        parent: Mutex<VecDeque<String>>,
        child: Mutex<VecDeque<String>>,
    }

    impl LlmClient for ChildRouterLlm {
        fn model(&self) -> &str {
            "claude-opus-5-5"
        }

        fn complete<'a>(
            &'a self,
            viewport: &'a RenderedViewport,
        ) -> Pin<Box<dyn Future<Output = Result<LlmResponse, RuntimeError>> + Send + 'a>> {
            let is_child = viewport
                .dynamic_state
                .contains("Active Timeline: changelog-analyst");
            let next = if is_child {
                self.child.lock().unwrap().pop_front()
            } else {
                self.parent.lock().unwrap().pop_front()
            };
            Box::pin(async move {
                let raw_text = next.ok_or_else(|| {
                    RuntimeError::Config("ChildRouterLlm exhausted".to_owned())
                })?;
                Ok(LlmResponse {
                    raw_text,
                    usage: TokenUsage {
                        input_tokens: 100,
                        output_tokens: 40,
                        cache_creation_input_tokens: 0,
                        cache_read_input_tokens: 0,
                    },
                    model: "claude-opus-5-5".to_owned(),
                    stop_reason: None,
                })
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let workspace = dir.path().join("workspace");
    let store_dir = workspace.join(".basis");
    fs::create_dir_all(&workspace).unwrap();

    let parent_t1 = r#"```lua
local h = spawn({ name = "changelog-analyst", prompt = "Summarize astro 5-7" })
local res = await_all(h)
query({ pin = { res.id }, ephemeral = true })
put("report:astro", "derived:" .. res.value, { deps = { res.id } })
```"#;
    let parent_t2 = r#"```lua
local r = peek("report:astro")
assert(r ~= nil and r.value == "derived:astro-changelog-summary")
done(r.value)
```"#;
    let child_t1 = r#"```lua
done("astro-changelog-summary")
```"#;

    let llm = Arc::new(ChildRouterLlm {
        parent: Mutex::new(VecDeque::from([
            parent_t1.to_owned(),
            parent_t2.to_owned(),
        ])),
        child: Mutex::new(VecDeque::from([child_t1.to_owned()])),
    });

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
        root_timeline(&["read_file"]),
        llm,
    )
    .unwrap();

    // Turn 1: spawn + await_all + ephemeral pin + put with dep on res.id must succeed without error!
    match rt.step_turn().await.unwrap() {
        StepOutcome::Continue { audit_entry, .. } => {
            assert_eq!(
                audit_entry.outcome,
                AuditOutcomeSummary::Continue,
                "await_all + pin(res.id) must not fail: {:?}",
                audit_entry.outcome
            );
        }
        other => panic!("expected Continue, got {other:?}"),
    }

    // Viewport for Turn 2 must show the ephemerally pinned child result under Ephemeral Lenses.
    let vp2 = rt.render_current_viewport().unwrap();
    assert!(
        vp2.dynamic_state.contains("astro-changelog-summary")
            && vp2.dynamic_state.contains("key=spawn:changelog-analyst"),
        "expected materialized child cell in Ephemeral Lenses, got:\n{}",
        vp2.dynamic_state
    );

    match rt.step_turn().await.unwrap() {
        StepOutcome::Done { summary, .. } => {
            assert_eq!(summary, "derived:astro-changelog-summary");
        }
        other => panic!("expected Done, got {other:?}"),
    }
}

#[tokio::test]
async fn max_tokens_stop_reason_surfaces_truncation_error_and_persists_in_audit() {
    struct TruncatedLlm;

    impl LlmClient for TruncatedLlm {
        fn model(&self) -> &str {
            "claude-opus-5-5"
        }

        fn complete<'a>(
            &'a self,
            _viewport: &'a RenderedViewport,
        ) -> Pin<Box<dyn Future<Output = Result<LlmResponse, RuntimeError>> + Send + 'a>> {
            Box::pin(async {
                Ok(LlmResponse {
                    raw_text: String::new(),
                    usage: TokenUsage {
                        input_tokens: 2063,
                        output_tokens: 8192,
                        cache_creation_input_tokens: 0,
                        cache_read_input_tokens: 1940,
                    },
                    model: "claude-opus-5-5".to_owned(),
                    stop_reason: Some("max_tokens".to_owned()),
                })
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let workspace = dir.path().join("workspace");
    let store_dir = workspace.join(".basis");
    fs::create_dir_all(&workspace).unwrap();

    let mut rt = BasisRuntime::open(
        RuntimeConfig {
            store_root: store_dir.clone(),
            workspace_root: workspace.clone(),
            config_base_dir: workspace,
            projections_dir: None,
            basis_config: BasisConfig::default(),
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        root_timeline(&["read_file"]),
        Arc::new(TruncatedLlm),
    )
    .unwrap();

    match rt.step_turn().await.unwrap() {
        StepOutcome::Continue { audit_entry, .. } => {
            assert_eq!(audit_entry.stop_reason.as_deref(), Some("max_tokens"));
            match audit_entry.outcome {
                AuditOutcomeSummary::Error { message } => {
                    assert!(
                        message.contains("truncated at max_tokens")
                            && message.contains("output_tokens=8192"),
                        "expected max_tokens truncation message, got: {message}"
                    );
                }
                other => panic!("expected Error outcome, got {other:?}"),
            }
        }
        other => panic!("expected Continue recovery turn, got {other:?}"),
    }

    // Legacy audit lines without `stop_reason` must still deserialize cleanly.
    let legacy_json = r#"{"turn":1,"timeline":"main","snapshot_pin":"turn-1","viewport_hash":"0000000000000000000000000000000000000000000000000000000000000000","script":null,"syscalls":[],"pinned_lenses":[],"usage":{"input_tokens":1,"output_tokens":2,"cache_creation_input_tokens":0,"cache_read_input_tokens":0},"usd_cents":1,"outcome":{"kind":"continue"}}"#;
    let parsed: basis_runtime::AuditEntry = serde_json::from_str(legacy_json).unwrap();
    assert_eq!(parsed.stop_reason, None);
}

#[tokio::test]
async fn multi_turn_fork_checkout_returns_to_main_and_merges_including_after_reopen() {
    let dir = TempDir::new().unwrap();
    let workspace = dir.path().join("workspace");
    let store_dir = workspace.join(".basis");
    fs::create_dir_all(&workspace).unwrap();
    fs::write(workspace.join("base.txt"), "initial\n").unwrap();

    // Initialize a real git repo so `merge()` exercises `merge_overlay_patch` (tracked diff + untracked files).
    let run_git = |args: &[&str]| {
        let status = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_AUTHOR_NAME", "Basis Test")
            .env("GIT_AUTHOR_EMAIL", "test@basis.local")
            .env("GIT_COMMITTER_NAME", "Basis Test")
            .env("GIT_COMMITTER_EMAIL", "test@basis.local")
            .arg("-C")
            .arg(&workspace)
            .args(args)
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?} failed");
    };
    run_git(&["init", "-q"]);
    run_git(&["add", "base.txt"]);
    run_git(&["commit", "-q", "-m", "init"]);

    let oracle_probe = basis_host::OracleConfig {
        command: vec!["true".to_owned()],
        script: None,
        pinned_hash: basis_core::Hash::of(b"placeholder"),
        timeout_secs: 30,
    };
    let pinned_hash = oracle_probe.compute_hash(&workspace).unwrap().to_hex();

    let cfg = BasisConfig::from_toml_str(&format!(
        r#"
[actions.read_file]
approval = "auto"

[actions.write_file]
approval = "human"

[actions.edit_file]
approval = "human"

[oracles.ok_check]
command = ["true"]
pinned_hash = "{pinned_hash}"
timeout_secs = 30
"#
    ))
    .unwrap();

    let mut caps = root_timeline(&["read_file", "write_file", "edit_file"])
        .capabilities()
        .clone();
    caps.oracles.insert("ok_check".to_owned());
    let root_tl = || Timeline::root("main", caps.clone()).unwrap();

    let turn1_script = r#"```lua
fork("bun-migration")
checkout("bun-migration")
local e = act("edit_file", { path = "base.txt", old_str = "initial", new_str = "updated" })
local w = act("write_file", { path = "migrated.txt", content = "bun-ok\n" })
verify("ok_check", { target = w.id })
```"#;
    let turn2_script = r#"```lua
checkout("main")
merge("bun-migration")
local c = act("read_file", { path = "migrated.txt" })
done(json.decode(c.value).content)
```"#;

    let usage = TokenUsage {
        input_tokens: 100,
        output_tokens: 40,
        cache_creation_input_tokens: 0,
        cache_read_input_tokens: 0,
    };

    // Session 1: fork + checkout + edit_file/write_file (auto-allowed on fork via fork_approval = "auto") + verify.
    {
        let llm = Arc::new(MockLlm::new(vec![(turn1_script, usage)]));
        let mut rt = BasisRuntime::open(
            RuntimeConfig {
                store_root: store_dir.clone(),
                workspace_root: workspace.clone(),
                config_base_dir: workspace.clone(),
                projections_dir: None,
                basis_config: cfg.clone(),
                vm_config: VmConfig::default(),
                sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
            },
            root_tl(),
            llm,
        )
        .unwrap();

        match rt.step_turn().await.unwrap() {
            StepOutcome::Continue { audit_entry, .. } => {
                assert_eq!(audit_entry.outcome, AuditOutcomeSummary::Continue);
                assert_eq!(audit_entry.timeline, "bun-migration");
            }
            other => panic!("expected Continue on fork turn 1, got {other:?}"),
        }
        assert_eq!(rt.store().active_timeline().name(), "bun-migration");
        assert!(!workspace.join("migrated.txt").exists());
        assert_eq!(fs::read_to_string(workspace.join("base.txt")).unwrap(), "initial\n");
    }

    // Session 2: reopen store while active timeline is still `bun-migration`, then checkout("main") + merge!
    {
        let llm = Arc::new(MockLlm::new(vec![(turn2_script, usage)]));
        let mut rt = BasisRuntime::open(
            RuntimeConfig {
                store_root: store_dir.clone(),
                workspace_root: workspace.clone(),
                config_base_dir: workspace.clone(),
                projections_dir: None,
                basis_config: cfg,
                vm_config: VmConfig::default(),
                sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
            },
            root_tl(),
            llm,
        )
        .unwrap();

        assert_eq!(rt.store().active_timeline().name(), "bun-migration");
        match rt.step_turn().await.unwrap() {
            StepOutcome::Done { summary, .. } => {
                assert_eq!(summary, "bun-ok");
            }
            other => panic!("expected Done after checkout('main') + merge, got {other:?}"),
        }
        assert_eq!(rt.store().active_timeline().name(), "main");
        assert_eq!(
            fs::read_to_string(workspace.join("migrated.txt")).unwrap(),
            "bun-ok\n"
        );
        assert_eq!(
            fs::read_to_string(workspace.join("base.txt")).unwrap(),
            "updated\n"
        );
    }
}

#[tokio::test]
async fn huge_observed_cells_never_leak_into_dynamic_state_on_overflow_or_unpinned_recent() {
    let dir = TempDir::new().unwrap();
    let workspace = dir.path().join("workspace");
    let store_dir = workspace.join(".basis");
    fs::create_dir_all(&workspace).unwrap();

    let huge_marker = "HUGE_PAYLOAD_SENTINEL_999";
    let huge_body = format!("{huge_marker}\n{}", "x".repeat(120_000));
    fs::write(workspace.join("huge.txt"), &huge_body).unwrap();
    fs::write(
        workspace.join("huge2.txt"),
        format!("{huge_marker}_TWO\n{}", "y".repeat(120_000)),
    )
    .unwrap();

    let mut cfg = BasisConfig::default();
    cfg.llm.viewport_token_budget = 1000;
    cfg.llm.max_pinned_cell_tokens = 500;

    let usage = TokenUsage {
        input_tokens: 100,
        output_tokens: 40,
        cache_creation_input_tokens: 0,
        cache_read_input_tokens: 0,
    };

    // Case 1: Huge cell pinned -> triggers Overflow Manifest and must NOT leak into Section 3!
    let turn1_pinned = r#"```lua
local c = act("read_file", { path = "huge.txt" })
query({ pin = { c.id }, ephemeral = true })
```"#;
    // Case 2: New huge cell read WITHOUT pinning -> must be omitted with a metadata stub in Recent Observed!
    let turn2_unpinned = r#"```lua
local c = act("read_file", { path = "huge2.txt" })
```"#;

    let llm = Arc::new(MockLlm::new(vec![
        (turn1_pinned, usage),
        (turn2_unpinned, usage),
    ]));
    let mut rt = BasisRuntime::open(
        RuntimeConfig {
            store_root: store_dir,
            workspace_root: workspace.clone(),
            config_base_dir: workspace,
            projections_dir: None,
            basis_config: cfg,
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        root_timeline(&["read_file"]),
        llm,
    )
    .unwrap();

    assert!(matches!(
        rt.step_turn().await.unwrap(),
        StepOutcome::Continue { .. }
    ));
    let vp1 = rt.render_current_viewport().unwrap();
    assert!(vp1.is_overflow, "huge pinned cell must trigger overflow");
    assert!(vp1.pinned_lenses.contains("OVERFLOW MANIFEST"));
    assert!(
        !vp1.pinned_lenses.contains(huge_marker),
        "overflowing pinned cell must not leak into Section 2"
    );
    assert!(
        !vp1.dynamic_state.contains(huge_marker),
        "overflowing pinned cell must NOT leak into Section 3 (Recent Observed / Stale Cells)"
    );
    assert!(
        vp1.dynamic_state.len() < 4096,
        "overflow viewport dynamic_state must stay compact, got {} bytes",
        vp1.dynamic_state.len()
    );

    // Turn 2: ephemeral pin expires, unpinned huge observation runs -> must be omitted cleanly in Section 3.
    assert!(matches!(
        rt.step_turn().await.unwrap(),
        StepOutcome::Continue { .. }
    ));
    let vp2 = rt.render_current_viewport().unwrap();
    assert!(!vp2.is_overflow);
    assert!(
        !vp2.dynamic_state.contains(huge_marker),
        "unpinned huge recent cell must NOT dump raw body into Section 3"
    );
    assert!(
        vp2.dynamic_state.contains("omitted from recent delta"),
        "expected explicit omission stub in dynamic_state, got:\n{}",
        vp2.dynamic_state
    );
    assert!(
        vp2.dynamic_state.len() < 4096,
        "unpinned huge cell viewport must stay compact, got {} bytes",
        vp2.dynamic_state.len()
    );
}
