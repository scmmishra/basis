//! TDD suite for PROJECTIONS_AND_INSPECT_SPEC.md:
//! - Deterministic projection rules (`.basis/projections/*.md`), symlink jail, `if_exists` AND gate,
//!   4 OR triggers, deterministic ordering, 8 KiB cap, and subagent inheritance.
//! - Cache-safe Viewport layout (ephemeral lenses & projections in Section 3, never busting Section 2;
//!   Overflow Manifest sums persistent + ephemeral and suppresses Section 3 ephemeral lenses).
//! - Soft anti-blind-parse guardrail (auto-pins only unpinned fresh observations once per user prompt,
//!   allows verified absence, leaves positive replies untouched).

use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use basis_core::{Budget, BudgetLimits, CapabilitySet, Timeline};
use basis_host::{ActionConfig, ApprovalPolicy, BasisConfig, ShellSandboxMode};
use basis_runtime::{
    format_projected_slice, load_projection_rules, match_projection_rules, parse_projection_rule,
    BasisRuntime, LlmClient, LlmResponse, RenderedViewport, RuntimeConfig, RuntimeError,
    StepOutcome, TokenUsage, TurnSignals, DEFAULT_MAX_PROJECTION_BYTES,
};
use basis_vm::VmConfig;
use tempfile::TempDir;

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn root_timeline(verbs: &[&str], max_turns: u64) -> Timeline {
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
            max_tokens: 500_000,
            max_usd_cents: 1_000,
            max_wall_secs: 600,
            max_turns,
        }),
    )
    .unwrap()
}

struct RecordingLlm {
    scripts: Mutex<VecDeque<String>>,
    seen: Mutex<Vec<RenderedViewport>>,
}

impl RecordingLlm {
    fn new(scripts: Vec<&str>) -> Self {
        Self {
            scripts: Mutex::new(scripts.into_iter().map(ToOwned::to_owned).collect()),
            seen: Mutex::new(Vec::new()),
        }
    }

    fn seen_viewports(&self) -> Vec<RenderedViewport> {
        self.seen.lock().unwrap().clone()
    }
}

impl LlmClient for RecordingLlm {
    fn model(&self) -> &str {
        "claude-opus-5-5"
    }

    fn complete<'a>(
        &'a self,
        viewport: &'a RenderedViewport,
    ) -> Pin<Box<dyn Future<Output = Result<LlmResponse, RuntimeError>> + Send + 'a>> {
        self.seen.lock().unwrap().push(viewport.clone());
        let next = self.scripts.lock().unwrap().pop_front();
        Box::pin(async move {
            let raw_text =
                next.ok_or_else(|| RuntimeError::Config("mock LLM exhausted".to_owned()))?;
            Ok(LlmResponse {
                raw_text,
                usage: TokenUsage {
                    input_tokens: 200,
                    output_tokens: 50,
                    cache_creation_input_tokens: 0,
                    cache_read_input_tokens: 100,
                },
                model: "claude-opus-5-5".to_owned(),
            })
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn projection_rule_parsing_matching_determinism_and_symlink_jail() {
    // 1. Parsing validation: missing delimiters, empty id, empty predicates, invalid glob,
    //    unsafe if_exists, oversized > 8 KiB single rule.
    assert!(parse_projection_rule("bad.md", "no frontmatter").is_err());
    assert!(parse_projection_rule("unclosed.md", "+++\nid = \"x\"\nkeywords = [\"a\"]\n").is_err());
    assert!(parse_projection_rule("empty_id.md", "+++\nid = \"   \"\nkeywords = [\"a\"]\n+++\nbody").is_err());
    assert!(parse_projection_rule("empty_pred.md", "+++\nid = \"x\"\n+++\nbody").is_err());
    assert!(parse_projection_rule(
        "bad_glob.md",
        "+++\nid = \"x\"\npaths = [\"../escape\"]\n+++\nbody"
    )
    .is_err());
    assert!(parse_projection_rule(
        "bad_if_exists.md",
        "+++\nid = \"x\"\nif_exists = [\"../secret\"]\n+++\nbody"
    )
    .is_err());
    assert!(parse_projection_rule(
        "abs_if_exists.md",
        "+++\nid = \"x\"\nif_exists = [\"/etc/passwd\"]\n+++\nbody"
    )
    .is_err());
    let oversized = format!(
        "+++\nid = \"too-big\"\nkeywords = [\"x\"]\n+++\n{}",
        "a".repeat(DEFAULT_MAX_PROJECTION_BYTES + 1)
    );
    assert!(parse_projection_rule("too_big.md", &oversized).is_err());

    // Empty body is ignored cleanly (returns Ok(None)).
    assert!(parse_projection_rule(
        "empty_body.md",
        "+++\nid = \"empty\"\nkeywords = [\"x\"]\n+++\n   \n"
    )
    .unwrap()
    .is_none());

    // 2. Directory loading, deterministic sorting by (id, filename), and symlink jail.
    let dir = TempDir::new().unwrap();
    let ws = dir.path().join("ws");
    let proj_dir = ws.join(".basis").join("projections");
    fs::create_dir_all(&proj_dir).unwrap();
    fs::write(ws.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").unwrap();

    // Non-existent dir returns empty Ok.
    assert!(load_projection_rules(&ws.join(".basis").join("missing"))
        .unwrap()
        .is_empty());

    fs::write(
        proj_dir.join("z_rule.md"),
        r#"+++
id = "astro-pnpm"
paths = ["package.json", "astro.config.*", "node_modules/astro/**"]
actions = ["npm_view"]
keywords = ["astro", "pnpm"]
error_contains = ["EPERM"]
if_exists = ["pnpm-lock.yaml"]
+++
Use pnpm symlink resolution for Astro.
"#,
    )
    .unwrap();
    fs::write(
        proj_dir.join("a_standalone.md"),
        r#"+++
id = "alpha-lock"
if_exists = ["pnpm-lock.yaml"]
+++
Workspace has a pnpm lockfile.
"#,
    )
    .unwrap();

    let rules = load_projection_rules(&proj_dir).unwrap();
    assert_eq!(rules.len(), 2);
    // Sorted deterministically by (id, filename): "alpha-lock" before "astro-pnpm".
    assert_eq!(rules[0].meta.id, "alpha-lock");
    assert_eq!(rules[1].meta.id, "astro-pnpm");

    // 3. `if_exists` AND precondition + 4 OR triggers.
    // Unrelated turn: alpha-lock (standalone if_exists) matches, astro-pnpm does NOT because triggers fail!
    let base_sig = TurnSignals {
        workspace_root: &ws,
        user_prompt: Some("fix rust clippy"),
        touched_paths: &["Cargo.toml".to_owned()],
        invoked_actions: &["read_file".to_owned()],
        last_error: None,
    };
    let matched = match_projection_rules(&rules, &base_sig);
    assert_eq!(
        matched.iter().map(|r| r.meta.id.as_str()).collect::<Vec<_>>(),
        vec!["alpha-lock"]
    );

    // Trigger 1: `paths` glob match.
    let sig_paths = TurnSignals {
        touched_paths: &["astro.config.mjs".to_owned()],
        ..base_sig
    };
    assert_eq!(match_projection_rules(&rules, &sig_paths).len(), 2);

    // Trigger 2: `actions` match.
    let sig_actions = TurnSignals {
        invoked_actions: &["npm_view".to_owned()],
        ..base_sig
    };
    assert_eq!(match_projection_rules(&rules, &sig_actions).len(), 2);

    // Trigger 3: `keywords` case-insensitive match.
    let sig_keywords = TurnSignals {
        user_prompt: Some("Please check ASTRO version"),
        ..base_sig
    };
    assert_eq!(match_projection_rules(&rules, &sig_keywords).len(), 2);

    // Trigger 4: `error_contains` match.
    let sig_error = TurnSignals {
        last_error: Some("npm failed with EPERM: operation not permitted"),
        ..base_sig
    };
    assert_eq!(match_projection_rules(&rules, &sig_error).len(), 2);

    // Removing pnpm-lock.yaml causes if_exists AND precondition to fail even when triggers match!
    fs::remove_file(ws.join("pnpm-lock.yaml")).unwrap();
    assert!(match_projection_rules(&rules, &sig_keywords).is_empty());

    // Symlink in workspace pointing outside workspace must NOT satisfy if_exists!
    #[cfg(unix)]
    {
        let outside = dir.path().join("outside_lock.yaml");
        fs::write(&outside, "outside").unwrap();
        std::os::unix::fs::symlink(&outside, ws.join("pnpm-lock.yaml")).unwrap();
        assert!(
            match_projection_rules(&rules, &sig_keywords).is_empty(),
            "escaping symlink must not satisfy if_exists"
        );
        fs::remove_file(ws.join("pnpm-lock.yaml")).unwrap();
    }

    // 4. Whole-rule 8 KiB slice capping (zero mid-rule truncation).
    let r1 = parse_projection_rule(
        "r1.md",
        &format!("+++\nid = \"r1\"\nkeywords = [\"k\"]\n+++\n{}", "x".repeat(5_000)),
    )
    .unwrap()
    .unwrap();
    let r2 = parse_projection_rule(
        "r2.md",
        &format!("+++\nid = \"r2\"\nkeywords = [\"k\"]\n+++\n{}", "y".repeat(5_000)),
    )
    .unwrap()
    .unwrap();
    let slice = format_projected_slice(&[&r1, &r2], DEFAULT_MAX_PROJECTION_BYTES);
    assert!(slice.contains("[projection:r1]"));
    assert!(!slice.contains("[projection:r2]"), "second rule exceeding 8 KiB cap must be omitted whole");

    // 5. Symlink escape inside `.basis/projections/` is rejected loudly.
    #[cfg(unix)]
    {
        let outside_rule = dir.path().join("evil.md");
        fs::write(
            &outside_rule,
            "+++\nid = \"evil\"\nkeywords = [\"x\"]\n+++\nevil body\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside_rule, proj_dir.join("evil.md")).unwrap();
        assert!(
            load_projection_rules(&proj_dir).is_err(),
            "escaping symlink inside projections dir must be rejected"
        );
        fs::remove_file(proj_dir.join("evil.md")).unwrap();
    }

    // 6. Subagent `projections_dir` inheritance via `spawn()`.
    fs::write(ws.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").unwrap();
    let parent_turn = r#"```lua
local h = spawn({ name = "child_proj", prompt = "Check astro setup" })
local res = await_all(h)
done(res.value)
```"#;
    let child_turn = r#"```lua
done("child-saw-projection")
```"#;

    let llm = Arc::new(RecordingLlm::new(vec![parent_turn, child_turn]));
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
        root_timeline(&["read_file"], 10),
        Arc::clone(&llm),
    )
    .unwrap();

    rt.submit_user_message("run subagent").unwrap();
    let outcome = rt.step_turn().await.unwrap();
    assert!(matches!(outcome, StepOutcome::Done { .. }));

    let vps = llm.seen_viewports();
    assert_eq!(vps.len(), 2);
    // Child viewport (index 1) must inherit parent's projections_dir and match `[projection:astro-pnpm]`!
    assert!(
        vps[1].dynamic_state.contains("[projection:astro-pnpm]"),
        "spawned child must inherit parent projections_dir, got:\n{}",
        vps[1].dynamic_state
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ephemeral_pins_and_projections_do_not_bust_section2_prompt_cache() {
    let dir = TempDir::new().unwrap();
    let ws = dir.path().join("ws");
    let proj_dir = ws.join(".basis").join("projections");
    fs::create_dir_all(&proj_dir).unwrap();
    fs::write(ws.join("package.json"), r#"{"name":"demo","dependencies":{"astro":"^4.15.11"}}"#).unwrap();
    fs::write(ws.join("other.txt"), "just a plain note").unwrap();
    fs::write(
        proj_dir.join("astro.md"),
        r#"+++
id = "astro"
paths = ["package.json"]
+++
Decode package.json with json.decode().
"#,
    )
    .unwrap();

    // Turn 1: persistently pin `plan:stable`, read `package.json`, ephemerally pin `package.json`.
    let turn1 = r#"```lua
local p = put("plan:stable", "Keep section 2 cache rock solid.")
query({ pin = { p.id } })
local pkg = act("read_file", { path = "package.json" })
query({ pin = { pkg.id }, ephemeral = true })
```"#;
    // Turn 2: touch nothing related to package.json; ephemeral pin expires after this turn.
    let turn2 = r#"```lua
put("step:2", "inspected")
```"#;
    // Turn 3: finish.
    let turn3 = r#"```lua
done("cache-safe")
```"#;

    let llm = Arc::new(RecordingLlm::new(vec![turn1, turn2, turn3]));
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
        root_timeline(&["read_file"], 10),
        Arc::clone(&llm),
    )
    .unwrap();

    assert!(matches!(rt.step_turn().await.unwrap(), StepOutcome::Continue { .. }));
    assert!(matches!(rt.step_turn().await.unwrap(), StepOutcome::Continue { .. }));
    assert!(matches!(rt.step_turn().await.unwrap(), StepOutcome::Done { .. }));

    let vps = llm.seen_viewports();
    assert_eq!(vps.len(), 3);

    // Byte-for-byte identical cached Section 2 across Turn 2 (ephemeral pin + projection active)
    // and Turn 3 (ephemeral pin expired + projection inactive)!
    assert_eq!(
        vps[1].pinned_lenses, vps[2].pinned_lenses,
        "ephemeral pins and projections must NEVER mutate Section 2 pinned_lenses"
    );
    assert!(vps[1].pinned_lenses.contains("plan:stable"));
    assert!(!vps[1].pinned_lenses.contains("file:package.json"));

    // Turn 2 dynamic_state contains both Ephemeral Lenses and Projected Context Slice.
    assert!(vps[1].dynamic_state.contains("### Ephemeral Lenses"));
    assert!(vps[1].dynamic_state.contains("file:package.json"));
    assert!(vps[1].dynamic_state.contains("### Projected Context Slice"));
    assert!(vps[1].dynamic_state.contains("[projection:astro]"));

    // Turn 3 dynamic_state drops both ephemeral lenses and the unmatched projection.
    assert!(!vps[2].dynamic_state.contains("### Ephemeral Lenses"));
    assert!(!vps[2].dynamic_state.contains("[projection:astro]"));

    // Overflow check: persistent + ephemeral > viewport_token_budget triggers Overflow Manifest
    // AND suppresses `### Ephemeral Lenses` in Section 3.
    let overflow_dir = TempDir::new().unwrap();
    let ows = overflow_dir.path().join("ws");
    fs::create_dir_all(&ows).unwrap();
    fs::write(ows.join("huge.txt"), "Z".repeat(2_000)).unwrap();

    let mut cfg = BasisConfig::default();
    cfg.llm.viewport_token_budget = 200; // small ceiling so 500-token ephemeral read overflows

    let o_turn1 = r#"```lua
local p = put("plan:small", "short")
query({ pin = { p.id } })
local h = act("read_file", { path = "huge.txt" })
query({ pin = { h.id }, ephemeral = true })
```"#;
    let o_turn2 = r#"```lua
done("overflow-observed")
```"#;

    let o_llm = Arc::new(RecordingLlm::new(vec![o_turn1, o_turn2]));
    let mut o_rt = BasisRuntime::open(
        RuntimeConfig {
            store_root: ows.join(".basis"),
            workspace_root: ows.clone(),
            config_base_dir: ows.clone(),
            projections_dir: None,
            basis_config: cfg,
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        root_timeline(&["read_file"], 10),
        Arc::clone(&o_llm),
    )
    .unwrap();

    assert!(matches!(o_rt.step_turn().await.unwrap(), StepOutcome::Continue { .. }));
    assert!(matches!(o_rt.step_turn().await.unwrap(), StepOutcome::Done { .. }));

    let ovps = o_llm.seen_viewports();
    assert!(ovps[1].is_overflow, "persistent + ephemeral must trigger overflow");
    assert!(ovps[1].pinned_lenses.contains("OVERFLOW MANIFEST"));
    assert!(ovps[1].pinned_lenses.contains("file:huge.txt"));
    assert!(
        !ovps[1].dynamic_state.contains("### Ephemeral Lenses"),
        "Section 3 must suppress Ephemeral Lenses while overflowing"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anti_blind_parse_guardrail_auto_pins_unpinned_observations_once() {
    let dir = TempDir::new().unwrap();
    let ws = dir.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("a.txt"), "notes").unwrap();
    fs::write(
        ws.join("package.json"),
        r#"{"dependencies":{"astro":"^4.15.11"}}"#,
    )
    .unwrap();
    fs::write(ws.join("empty.json"), "{}").unwrap();

    let mut cfg = BasisConfig::default();
    cfg.actions.insert(
        "read_file".to_owned(),
        ActionConfig {
            approval: ApprovalPolicy::Auto,
            command: None,
            driver: None,
            description: None,
            timeout_secs: None,
            network: false,
            rules: Vec::new(),
        },
    );

    // Case A (False negative caught + multi-observation):
    // Turn 1 reads BOTH a.txt and package.json, ephemerally pins only a.txt, and falsely claims absence.
    let case_a_t1 = r#"```lua
local a = act("read_file", { path = "a.txt" })
query({ pin = { a.id }, ephemeral = true })
local pkg = act("read_file", { path = "package.json" })
reply("package.json doesn't list astro")
```"#;
    // Turn 2 inspects package.json from Ephemeral Lenses and replies accurately.
    let case_a_t2 = r#"```lua
reply("Found astro ^4.15.11")
```"#;

    // Case B (True absence does not infinite-loop):
    let case_b_t1 = r#"```lua
local e = act("read_file", { path = "empty.json" })
reply("astro not found")
```"#;
    let case_b_t2 = r#"```lua
reply("astro not found")
```"#;

    // Case C (Positive single-turn reply unaffected):
    let case_c_t1 = r#"```lua
local pkg = act("read_file", { path = "package.json" })
reply("Found astro ^4.15.11")
```"#;

    let llm = Arc::new(RecordingLlm::new(vec![
        case_a_t1, case_a_t2, case_b_t1, case_b_t2, case_c_t1,
    ]));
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
        root_timeline(&["read_file"], 20),
        Arc::clone(&llm),
    )
    .unwrap();

    // --- Case A ---
    rt.submit_user_message("Check astro in package.json").unwrap();
    let out_a1 = rt.step_turn().await.unwrap();
    assert!(
        matches!(out_a1, StepOutcome::Continue { .. }),
        "Case A Turn 1 should be intercepted by anti-blind-parse guardrail, got {out_a1:?}"
    );
    let out_a2 = rt.step_turn().await.unwrap();
    match out_a2 {
        StepOutcome::Reply { messages, .. } => {
            assert_eq!(messages, vec!["Found astro ^4.15.11".to_owned()]);
        }
        other => panic!("expected Case A Turn 2 Reply, got {other:?}"),
    }

    // --- Case B ---
    rt.submit_user_message("Check astro in empty.json").unwrap();
    let out_b1 = rt.step_turn().await.unwrap();
    assert!(
        matches!(out_b1, StepOutcome::Continue { .. }),
        "Case B Turn 1 should fire guardrail once"
    );
    let out_b2 = rt.step_turn().await.unwrap();
    match out_b2 {
        StepOutcome::Reply { messages, .. } => {
            assert_eq!(messages, vec!["astro not found".to_owned()]);
        }
        other => panic!("expected Case B Turn 2 Reply (no second guard trigger), got {other:?}"),
    }

    // --- Case C ---
    rt.submit_user_message("Read package.json positively").unwrap();
    let out_c1 = rt.step_turn().await.unwrap();
    match out_c1 {
        StepOutcome::Reply { messages, .. } => {
            assert_eq!(messages, vec!["Found astro ^4.15.11".to_owned()]);
        }
        other => panic!("expected Case C positive reply immediately, got {other:?}"),
    }

    let vps = llm.seen_viewports();
    assert_eq!(vps.len(), 5);
    // Case A Turn 2 viewport must contain `file:package.json` in Ephemeral Lenses + guardrail notice in last_turn_error.
    assert!(vps[1].dynamic_state.contains("### Ephemeral Lenses"));
    assert!(vps[1].dynamic_state.contains("file:package.json"));
    assert!(vps[1].dynamic_state.contains("^4.15.11"));
    assert!(vps[1].dynamic_state.contains("Inspect-Before-Conclude guardrail"));
}
