//! End-to-end tests for `basis-tui` covering `e2e.md` cases #14, #31, #32, and #33.

use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use basis_core::{BlobHash, Budget, BudgetLimits, Cell, CellId, Hash, Provenance, Timeline};
use basis_host::{BasisConfig, ShellSandboxMode};
use basis_runtime::{
    default_interactive_capabilities, AuditEntry, AuditOutcomeSummary, BasisRuntime, LlmClient,
    LlmResponse, PinnedLensSummary, RenderedViewport, RuntimeConfig, RuntimeError, RuntimeEvent,
    StepOutcome, TokenUsage, ViewportSummary,
};
use basis_tui::{
    dispatch_local_action, render_app, render_markdown, AppState, StreamItem, UiAction,
};
use basis_vm::{SyscallRecord, VmConfig};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::layout::Position;
use ratatui::Terminal;
use serde_json::json;
use tokio::sync::{mpsc, oneshot};
use unicode_width::UnicodeWidthStr;

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempWorkspace {
    root: PathBuf,
}

impl TempWorkspace {
    fn new(prefix: &str) -> Self {
        let id = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let root = std::env::temp_dir().join(format!("basis-tui-e2e-{prefix}-{pid}-{id}"));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create temp workspace");
        Self { root }
    }

    fn path(&self) -> &Path {
        &self.root
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Renders `state` into a `TestBackend` of size `width x height` and returns
/// `(row_strings, cursor_position, buffer)` while properly skipping trailing skip-cells
/// of double-width Unicode glyphs.
fn render_frame(state: &AppState, width: u16, height: u16) -> (Vec<String>, Position, Buffer) {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("create TestBackend terminal");
    terminal
        .draw(|frame| render_app(frame, state))
        .expect("draw frame");
    let cursor = terminal.get_cursor_position().expect("cursor position");
    let buf = terminal.backend().buffer().clone();

    let mut rows = Vec::with_capacity(usize::from(height));
    for y in 0..height {
        let mut line = String::new();
        let mut x = 0u16;
        while x < width {
            let cell = &buf[(x, y)];
            let sym = cell.symbol();
            if !cell.skip {
                line.push_str(sym);
            }
            let step = u16::try_from(UnicodeWidthStr::width(sym).max(1)).unwrap_or(1);
            x = x.saturating_add(step);
        }
        rows.push(line);
    }
    (rows, cursor, buf)
}

/// Extracts display-accurate text from column range `x_start..x_end` across all rows,
/// advancing past trailing cells of double-width Unicode glyphs.
fn slice_columns(buf: &Buffer, x_start: u16, x_end: u16, height: u16) -> Vec<String> {
    let mut rows = Vec::with_capacity(usize::from(height));
    for y in 0..height {
        let mut line = String::new();
        let mut x = x_start;
        while x < x_end {
            let cell = &buf[(x, y)];
            let sym = cell.symbol();
            if !cell.skip {
                line.push_str(sym);
            }
            let step = u16::try_from(UnicodeWidthStr::width(sym).max(1)).unwrap_or(1);
            x = x.saturating_add(step);
        }
        rows.push(line);
    }
    rows
}

fn default_test_budget() -> Budget {
    Budget::new(BudgetLimits {
        max_tokens: 500_000,
        max_usd_cents: 1_000,
        max_wall_secs: 3_600,
        max_turns: 100,
    })
}

fn type_and_submit(state: &mut AppState, text: &str) -> UiAction {
    for ch in text.chars() {
        let act = state.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        assert_eq!(act, UiAction::None);
    }
    state.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE))
}

struct PanicLlmClient;

impl LlmClient for PanicLlmClient {
    fn model(&self) -> &str {
        "mock-never-called"
    }

    fn complete<'a>(
        &'a self,
        _viewport: &'a RenderedViewport,
    ) -> Pin<Box<dyn Future<Output = Result<LlmResponse, RuntimeError>> + Send + 'a>> {
        panic!("LlmClient::complete must never be called for local TUI slash commands")
    }
}

/// e2e.md #14: TUI Event Stream & Responsive Layout (Headless).
#[tokio::test]
async fn e2e_14_tui_event_stream_and_responsive_layout() {
    let (tx, mut rx) = mpsc::unbounded_channel::<RuntimeEvent>();
    let mut state = AppState::default();

    let clean_pin_id = CellId::from_hash(Hash::of(b"file:src/kernel.rs"));
    let stale_pin_id = CellId::from_hash(Hash::of(b"claim:invariants"));
    let (approval_tx, mut approval_rx) = oneshot::channel::<bool>();

    // Emit the full RuntimeEvent stream over the real unbounded mpsc channel.
    tx.send(RuntimeEvent::TurnStarted {
        turn: 3,
        timeline: "main".to_owned(),
    })
    .expect("send TurnStarted");
    tx.send(RuntimeEvent::SyscallCompleted(SyscallRecord {
        name: "act".to_owned(),
        detail: "read_file src/kernel.rs".to_owned(),
    }))
    .expect("send SyscallCompleted");
    tx.send(RuntimeEvent::TurnFinished {
        outcome: Box::new(StepOutcome::Reply {
            messages: vec!["## Findings\n\nChecked **graph** invariants via `query()`.".to_owned()],
            usage: TokenUsage {
                input_tokens: 200,
                output_tokens: 80,
                cache_creation_input_tokens: 0,
                cache_read_input_tokens: 600,
            },
            usd_cents: 4,
            audit_entry: AuditEntry {
                turn: 3,
                timeline: "main".to_owned(),
                snapshot_pin: "snap-3".to_owned(),
                viewport_hash: Hash::of(b"vp-3"),
                script: Some("reply('ok')".to_owned()),
                syscalls: Vec::new(),
                pinned_lenses: vec![clean_pin_id, stale_pin_id],
                usage: TokenUsage::default(),
                usd_cents: 4,
                outcome: AuditOutcomeSummary::Reply {
                    messages: vec!["ok".to_owned()],
                },
            },
        }),
        usage: TokenUsage::default(),
        remaining_budget: default_test_budget(),
    })
    .expect("send TurnFinished");
    tx.send(RuntimeEvent::ViewportUpdated(ViewportSummary {
        timeline: "main".to_owned(),
        readonly: false,
        turn: 3,
        total_usd_cents: 4,
        cache_hit_pct: Some(75),
        remaining_tokens: 499_120,
        pinned_tokens: 1_200,
        viewport_token_budget: 8_000,
        is_overflow: false,
        pins: vec![
            PinnedLensSummary {
                key: "file:src/kernel.rs".to_owned(),
                cell_id: clean_pin_id,
                provenance: Provenance::Observed,
                estimated_tokens: 700,
            },
            PinnedLensSummary {
                key: "claim:invariants".to_owned(),
                cell_id: stale_pin_id,
                provenance: Provenance::Stale,
                estimated_tokens: 500,
            },
        ],
    }))
    .expect("send ViewportUpdated");
    tx.send(RuntimeEvent::ApprovalRequested {
        action: "edit_file".to_owned(),
        args: json!({ "path": "src/kernel.rs", "old_str": "v1", "new_str": "v2" }),
        reply_tx: approval_tx,
    })
    .expect("send ApprovalRequested");

    // Drain mpsc channel into AppState.
    while let Ok(event) = rx.try_recv() {
        state.apply_runtime_event(event);
    }

    // 1) Render at 120x40: verify 75/25 split (left 90 cols, right 30 cols).
    assert!(state.rail_visible(120));
    let (_rows_120, _cursor_120, buf_120) = render_frame(&state, 120, 40);

    // Exact 75/25 boundary: column 90 is the vertical rail divider on every row.
    for y in 0..40 {
        assert_eq!(
            buf_120[(90, y)].symbol(),
            "│",
            "expected rail divider at x=90, y={y}"
        );
    }

    let left_col = slice_columns(&buf_120, 0, 90, 40).join("\n");
    assert!(left_col.contains("· read_file src/kernel.rs"));
    assert!(left_col.contains("Findings"));
    assert!(left_col.contains("Checked graph invariants via"));
    assert!(left_col.contains("query()"));
    assert!(left_col.contains("APPROVAL REQUIRED · edit_file"));
    assert!(left_col.contains("[y] Approve"));
    assert!(left_col.contains("[n] Deny"));

    let right_col = slice_columns(&buf_120, 90, 120, 40).join("\n");
    assert!(right_col.contains("main · rw"));
    assert!(right_col.contains("turn 3 · $0.04"));
    assert!(right_col.contains("cache 75%"));
    assert!(right_col.contains("PINS (1.2k / 8k)"));
    assert!(right_col.contains("● file:src/kernel.rs"));
    assert!(right_col.contains("! claim:invariants"));

    // 2) Toggle Ctrl+B: right metadata rail hides cleanly at 120x40.
    let toggle_action = state.handle_key(KeyEvent::new(KeyCode::Char('b'), KeyModifiers::CONTROL));
    assert_eq!(toggle_action, UiAction::None);
    assert!(!state.rail_visible(120));

    let (rows_hidden, _, _) = render_frame(&state, 120, 40);
    let hidden_text = rows_hidden.join("\n");
    assert!(hidden_text.contains("APPROVAL REQUIRED · edit_file"));
    assert!(!hidden_text.contains("PINS (1.2k / 8k)"));
    assert!(!hidden_text.contains("● file:src/kernel.rs"));
    assert!(!hidden_text.contains("! claim:invariants"));

    // 3) Re-enable rail toggle, then re-render at 80x24: rail auto-hides without panicking.
    let _ = state.handle_key(KeyEvent::new(KeyCode::Char('b'), KeyModifiers::CONTROL));
    assert!(state.show_rail);
    assert!(!state.rail_visible(80));

    let (rows_80, _, _) = render_frame(&state, 80, 24);
    let narrow_text = rows_80.join("\n");
    assert!(narrow_text.contains("APPROVAL REQUIRED · edit_file"));
    assert!(!narrow_text.contains("PINS (1.2k / 8k)"));
    assert!(!narrow_text.contains("main · rw"));

    // Verify inline approval gate resolves cleanly over the oneshot channel.
    let _ = state.handle_key(KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE));
    assert_eq!(approval_rx.try_recv(), Ok(true));
    assert!(state.pending_approval.is_none());
}

/// e2e.md #31: TUI Slash Commands Without LLM Spend.
#[test]
fn e2e_31_tui_slash_commands_without_llm_spend() {
    let ws = TempWorkspace::new("slash");
    let config = BasisConfig::default();
    let caps = default_interactive_capabilities(&config);
    let root = Timeline::root("main", caps, default_test_budget()).expect("build root timeline");

    let mut runtime = BasisRuntime::open(
        RuntimeConfig {
            store_root: ws.path().join(".basis"),
            workspace_root: ws.path().to_path_buf(),
            config_base_dir: ws.path().to_path_buf(),
            projections_dir: None,
            basis_config: config,
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        root,
        Arc::new(PanicLlmClient),
    )
    .expect("open BasisRuntime");

    // Seed two pinned cells: plan:build and file:a.txt.
    let plan_cell = runtime
        .store_mut()
        .put(
            Some("plan:build".to_owned()),
            b"Step 1: compile workspace\nStep 2: verify invariants",
        )
        .expect("seed plan:build");
    let file_cell = runtime
        .store_mut()
        .put_observed(
            Some("file:a.txt".to_owned()),
            b"alpha = 42\n",
            Vec::new(),
        )
        .expect("seed file:a.txt");

    runtime
        .viewport_state_mut()
        .record_key_latest("plan:build", plan_cell.id());
    runtime
        .viewport_state_mut()
        .record_key_latest("file:a.txt", file_cell.id());
    runtime.viewport_state_mut().pin_key("plan:build", 0);
    runtime.viewport_state_mut().pin_key("file:a.txt", 0);

    let initial_summary = runtime.viewport_summary().expect("initial summary");
    assert!(!initial_summary.readonly);
    assert_eq!(initial_summary.pins.len(), 2);

    let mut state = AppState::new(initial_summary);

    // Initial render shows rw mode and both pinned keys in the right rail.
    let (_, _, buf_init) = render_frame(&state, 120, 40);
    let right_init = slice_columns(&buf_init, 90, 120, 40).join("\n");
    assert!(right_init.contains("main · rw"));
    assert!(right_init.contains("● file:a.txt"));
    assert!(right_init.contains("● plan:build"));

    // 1) `/pins` expands both pinned lenses inline without calling the LLM.
    let act_pins = type_and_submit(&mut state, "/pins");
    assert_eq!(act_pins, UiAction::InspectPins);
    assert!(dispatch_local_action(&mut runtime, &mut state, act_pins));

    assert!(state.stream.iter().any(|item| matches!(
        item,
        StreamItem::InlinePins(entries)
            if entries.len() == 2
                && entries.iter().any(|e| e.key == "plan:build")
                && entries.iter().any(|e| e.key == "file:a.txt")
    )));
    let (_, _, buf_pins) = render_frame(&state, 120, 40);
    let left_pins = slice_columns(&buf_pins, 0, 90, 40).join("\n");
    assert!(left_pins.contains("PINS (2 expanded"));
    assert!(left_pins.contains("plan:build"));
    assert!(left_pins.contains("file:a.txt"));
    assert!(left_pins.contains("Step 1: compile workspace"));
    assert!(left_pins.contains("alpha = 42"));

    // 2) `/unpin file:a.txt` removes file:a.txt from the right metadata rail immediately.
    let act_unpin = type_and_submit(&mut state, "/unpin file:a.txt");
    assert_eq!(act_unpin, UiAction::Unpin("file:a.txt".to_owned()));
    assert!(dispatch_local_action(&mut runtime, &mut state, act_unpin));

    let (_, _, buf_unpin) = render_frame(&state, 120, 40);
    let right_unpin = slice_columns(&buf_unpin, 90, 120, 40).join("\n");
    assert!(
        !right_unpin.contains("file:a.txt"),
        "file:a.txt should disappear from right rail immediately; got:\n{right_unpin}"
    );
    assert!(right_unpin.contains("● plan:build"));
    assert_eq!(
        runtime
            .viewport_summary()
            .expect("summary after unpin")
            .pins
            .len(),
        1
    );

    // 3) `/luau` handles last-turn inspection cleanly (both empty history and recorded turn).
    let act_luau_empty = type_and_submit(&mut state, "/luau");
    assert_eq!(act_luau_empty, UiAction::InspectLuau);
    assert!(dispatch_local_action(
        &mut runtime,
        &mut state,
        act_luau_empty
    ));
    assert!(state.stream.iter().any(|item| matches!(
        item,
        StreamItem::SystemNotice(msg) if msg.contains("No Luau turns recorded yet.")
    )));

    // Record a synthetic audit entry directly (still zero LLM calls) and verify `/luau` expands it.
    runtime
        .audit_log()
        .append(&AuditEntry {
            turn: 1,
            timeline: "main".to_owned(),
            snapshot_pin: "snap-1".to_owned(),
            viewport_hash: Hash::of(b"vp-1"),
            script: Some("local c = act(\"read_file\", { path = \"a.txt\" })\nreply(\"ok\")".to_owned()),
            syscalls: vec![SyscallRecord {
                name: "act".to_owned(),
                detail: "read_file a.txt".to_owned(),
            }],
            pinned_lenses: vec![plan_cell.id()],
            usage: TokenUsage::default(),
            usd_cents: 0,
            outcome: AuditOutcomeSummary::Reply {
                messages: vec!["ok".to_owned()],
            },
        })
        .expect("append synthetic audit entry");
    let act_luau_recorded = type_and_submit(&mut state, "/luau");
    assert_eq!(act_luau_recorded, UiAction::InspectLuau);
    assert!(dispatch_local_action(
        &mut runtime,
        &mut state,
        act_luau_recorded
    ));
    let (_, _, buf_luau) = render_frame(&state, 120, 40);
    let left_luau = slice_columns(&buf_luau, 0, 90, 40).join("\n");
    assert!(left_luau.contains("· turn 1 luau"));
    assert!(left_luau.contains("read_file"));

    // 4) `/readonly` attenuates the active timeline and flips the rail mode from `rw` to `readonly`.
    let act_ro = type_and_submit(&mut state, "/readonly");
    assert_eq!(act_ro, UiAction::EnterReadonly);
    assert!(dispatch_local_action(&mut runtime, &mut state, act_ro));

    assert!(state.summary.readonly);
    assert!(runtime.viewport_summary().expect("ro summary").readonly);

    let (_, _, buf_ro) = render_frame(&state, 120, 40);
    let right_ro = slice_columns(&buf_ro, 90, 120, 40).join("\n");
    assert!(
        right_ro.contains("· readonly"),
        "expected rail mode to flip to readonly; got:\n{right_ro}"
    );
    assert!(
        !right_ro.contains("· rw"),
        "rail mode should no longer show rw; got:\n{right_ro}"
    );
    assert!(right_ro.contains("● plan:build"));
}

/// e2e.md #32: TUI Wide-Character & Markdown Wrapping.
#[test]
fn e2e_32_tui_wide_character_and_markdown_wrapping() {
    let pin_id = CellId::from_hash(Hash::of(b"file:src/main.rs"));
    let mut state = AppState::new(ViewportSummary {
        timeline: "main".to_owned(),
        readonly: false,
        turn: 1,
        total_usd_cents: 1,
        cache_hit_pct: Some(50),
        remaining_tokens: 498_000,
        pinned_tokens: 300,
        viewport_token_budget: 8_000,
        is_overflow: false,
        pins: vec![PinnedLensSummary {
            key: "file:src/main.rs".to_owned(),
            cell_id: pin_id,
            provenance: Provenance::Observed,
            estimated_tokens: 300,
        }],
    });

    // 124-character single Luau line to force multi-line wrapping inside the 75-col left pane.
    let long_luau_line = format!(
        "local wide_payload = \"{}\"",
        "0123456789abcdef".repeat(6) + "END_MARKER"
    );
    assert!(
        long_luau_line.len() >= 120,
        "expected >= 120 char Luau line, got {}",
        long_luau_line.len()
    );

    let prose = format!(
        "日本語テスト完了 — 🚀 Launch verified with `act(\"read_file\", {{ path = \"日本語.txt\" }})`.\n\n\
         長い日本語テキストも表示幅で安全に折り返されて右側のメタデータレールへはみ出さないことを確認します。\n\n\
         ```lua\n\
         {long_luau_line}\n\
         ```\n"
    );

    let done_cell = Cell::new(
        Some("done:1".to_owned()),
        BlobHash::of_bytes(prose.as_bytes()),
        Provenance::Inferred,
        Vec::new(),
    )
    .expect("construct done cell");

    state.apply_runtime_event(RuntimeEvent::TurnFinished {
        outcome: Box::new(StepOutcome::Done {
            summary: prose.clone(),
            cell: Box::new(done_cell),
            usage: TokenUsage::default(),
            usd_cents: 1,
            audit_entry: AuditEntry {
                turn: 1,
                timeline: "main".to_owned(),
                snapshot_pin: "snap-1".to_owned(),
                viewport_hash: Hash::of(b"vp-wide"),
                script: Some(long_luau_line.clone()),
                syscalls: Vec::new(),
                pinned_lenses: vec![pin_id],
                usage: TokenUsage::default(),
                usd_cents: 1,
                outcome: AuditOutcomeSummary::Done {
                    summary: prose.clone(),
                    cell_id: pin_id,
                },
            },
        }),
        usage: TokenUsage::default(),
        remaining_budget: default_test_budget(),
    });

    // Verify Markdown wrapping width invariants directly at the 73-col content width of 100x30.
    let md_lines = render_markdown(&prose, 73);
    let md_strings: Vec<String> = md_lines
        .iter()
        .map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect::<String>())
        .collect();
    for line in &md_strings {
        assert!(
            UnicodeWidthStr::width(line.as_str()) <= 73,
            "wrapped markdown line exceeded 73 cols (got {}): {line:?}",
            UnicodeWidthStr::width(line.as_str())
        );
    }

    // Fenced code block must wrap the 120+ char line into >= 2 lines, each keeping `│ ` gutter.
    let lua_header_idx = md_strings
        .iter()
        .position(|l| l == "│ lua")
        .expect("fenced lua header line present");
    let wrapped_code_lines: Vec<&String> = md_strings[lua_header_idx + 1..]
        .iter()
        .take_while(|l| l.starts_with("│ "))
        .collect();
    assert!(
        wrapped_code_lines.len() >= 2,
        "expected >= 2 wrapped code lines with `│ ` gutter, got: {wrapped_code_lines:?}"
    );
    let reconstructed: String = wrapped_code_lines
        .iter()
        .map(|l| l.strip_prefix("│ ").unwrap_or("").trim_end())
        .collect();
    assert_eq!(reconstructed, long_luau_line);

    // Type wide Unicode characters into the composer (`日本語🚀a`):
    // byte len = 3 + 3 + 3 + 4 + 1 = 14, display width = 2 + 2 + 2 + 2 + 1 = 9.
    for ch in "日本語🚀a".chars() {
        let act = state.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        assert_eq!(act, UiAction::None);
    }
    assert_eq!(state.composer.text().len(), 14);
    assert_eq!(state.composer.cursor_display_col(), 9);

    // Render at 100x30 (75% main = cols 0..75, 25% rail = cols 75..100; composer on row 29).
    let prefix_w: u16 = 3; // " › "
    let (_rows, cursor_end, buf) = render_frame(&state, 100, 30);
    assert_eq!(cursor_end, Position::new(prefix_w + 9, 29));

    // Move cursor left across ASCII 'a' (width 1), emoji '🚀' (width 2), CJK '語' (width 2),
    // then right back across '語' (width 2), asserting visual column tracks unicode-width.
    let _ = state.handle_key(KeyEvent::new(KeyCode::Left, KeyModifiers::NONE));
    assert_eq!(state.composer.cursor_display_col(), 8);
    let (_, cursor_before_a, _) = render_frame(&state, 100, 30);
    assert_eq!(cursor_before_a, Position::new(prefix_w + 8, 29));

    let _ = state.handle_key(KeyEvent::new(KeyCode::Left, KeyModifiers::NONE));
    assert_eq!(state.composer.cursor_display_col(), 6);
    let (_, cursor_before_rocket, _) = render_frame(&state, 100, 30);
    assert_eq!(cursor_before_rocket, Position::new(prefix_w + 6, 29));

    let _ = state.handle_key(KeyEvent::new(KeyCode::Left, KeyModifiers::NONE));
    assert_eq!(state.composer.cursor_display_col(), 4);
    let (_, cursor_before_go, _) = render_frame(&state, 100, 30);
    assert_eq!(cursor_before_go, Position::new(prefix_w + 4, 29));

    let _ = state.handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE));
    assert_eq!(state.composer.cursor_display_col(), 6);
    let (_, cursor_after_go, _) = render_frame(&state, 100, 30);
    assert_eq!(cursor_after_go, Position::new(prefix_w + 6, 29));

    // Assert zero bleed into the right metadata rail: x=74 never starts a double-width glyph,
    // and x=75 is an unskipped `│` divider on every row.
    for y in 0..30 {
        let edge_sym = buf[(74, y)].symbol();
        assert!(
            UnicodeWidthStr::width(edge_sym) <= 1,
            "double-width glyph started at right edge (74, {y}): {edge_sym:?}"
        );
        let divider_cell = &buf[(75, y)];
        assert!(
            !divider_cell.skip && divider_cell.symbol() == "│",
            "wide content bled into rail divider at (75, {y}): skip={}, sym={:?}",
            divider_cell.skip,
            divider_cell.symbol()
        );
    }

    let left_stream = slice_columns(&buf, 0, 75, 30);
    let left_joined = left_stream.join("\n");
    assert!(left_joined.contains("日本語テスト完了"));
    assert!(left_joined.contains("🚀"));
    assert!(left_joined.contains("日本語.txt"));
    assert!(left_joined.contains("END_MARKER"));
    // Both wrapped fenced-code lines appear in the left pane with the `│ ` gutter.
    let rendered_code_rows: Vec<&String> = left_stream
        .iter()
        .filter(|row| row.trim_start().starts_with("│ ") && !row.contains("│ lua"))
        .collect();
    assert!(
        rendered_code_rows.len() >= 2,
        "expected >= 2 rendered wrapped code rows with `│ ` gutter in 100x30 pane, got: {rendered_code_rows:?}"
    );
    assert!(left_stream[29].contains("› 日本語🚀a"));

    // Right metadata rail remains intact at cols 75..100.
    let right_rail = slice_columns(&buf, 75, 100, 30).join("\n");
    assert!(right_rail.contains("main · rw"));
    assert!(right_rail.contains("● file:src/main.rs"));
}

/// e2e.md #33: TUI Panic Hook & Clean Terminal Restoration.
#[cfg(unix)]
#[test]
fn e2e_33_tui_panic_hook_and_clean_terminal_restoration() {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_basis-tui");

    let py_script = r#"
import base64, errno, fcntl, json, os, pty, select, struct, subprocess, sys, termios, time

bin_path = sys.argv[1]
master_fd, slave_fd = pty.openpty()
try:
    # Configure a real 80x24 PTY window size.
    fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))

    env = os.environ.copy()
    env["BASIS_TUI_TEST_PANIC"] = "1"
    env.setdefault("TERM", "xterm-256color")

    proc = subprocess.Popen(
        [bin_path],
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        env=env,
        close_fds=True,
        start_new_session=True,
    )
finally:
    os.close(slave_fd)

chunks = []
deadline = time.monotonic() + 10.0
try:
    while time.monotonic() < deadline:
        r, _, _ = select.select([master_fd], [], [], 0.1)
        if r:
            try:
                data = os.read(master_fd, 4096)
            except OSError as exc:
                if exc.errno == errno.EIO:
                    break
                raise
            if not data:
                break
            chunks.append(data)
        elif proc.poll() is not None:
            # Drain any remaining buffered bytes after process exit.
            while True:
                r2, _, _ = select.select([master_fd], [], [], 0.05)
                if not r2:
                    break
                try:
                    data = os.read(master_fd, 4096)
                except OSError:
                    break
                if not data:
                    break
                chunks.append(data)
            break
finally:
    os.close(master_fd)

rc = proc.wait(timeout=5)
raw = b"".join(chunks)
print(json.dumps({
    "returncode": rc,
    "output_hex": raw.hex(),
}))
"#;

    let output = Command::new("python3")
        .arg("-c")
        .arg(py_script)
        .arg(bin)
        .output()
        .expect("spawn python3 PTY harness");

    assert!(
        output.status.success(),
        "python3 PTY harness failed: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    let parsed: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse PTY harness JSON");
    let returncode = parsed["returncode"]
        .as_i64()
        .expect("returncode integer");
    assert_ne!(
        returncode, 0,
        "expected non-zero exit code on intentional panic"
    );

    let hex_str = parsed["output_hex"].as_str().expect("output_hex string");
    let captured = decode_hex(hex_str);

    let enter_alt = b"\x1b[?1049h";
    let leave_alt = b"\x1b[?1049l";
    let show_cursor = b"\x1b[?25h";
    let panic_marker = b"intentional test panic for PTY restoration verification";

    let enter_pos = find_subslice(&captured, enter_alt).unwrap_or_else(|| {
        panic!(
            "missing EnterAlternateScreen (\\x1b[?1049h) in PTY output: {:?}",
            String::from_utf8_lossy(&captured)
        )
    });
    let leave_pos = find_subslice(&captured, leave_alt).unwrap_or_else(|| {
        panic!(
            "missing LeaveAlternateScreen (\\x1b[?1049l) in PTY output: {:?}",
            String::from_utf8_lossy(&captured)
        )
    });
    let show_pos = find_subslice(&captured, show_cursor).unwrap_or_else(|| {
        panic!(
            "missing Show cursor (\\x1b[?25h) in PTY output: {:?}",
            String::from_utf8_lossy(&captured)
        )
    });
    let panic_pos = find_subslice(&captured, panic_marker).unwrap_or_else(|| {
        panic!(
            "missing panic message in PTY output: {:?}",
            String::from_utf8_lossy(&captured)
        )
    });

    assert!(
        enter_pos < leave_pos,
        "LeaveAlternateScreen must occur after EnterAlternateScreen"
    );
    assert!(
        leave_pos < panic_pos && show_pos < panic_pos,
        "panic hook must restore terminal (leave alt screen + show cursor) before printing panic report"
    );
}

#[cfg(unix)]
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(unix)]
fn decode_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "hex string must have even length");
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (pairs, remainder) = bytes.as_chunks::<2>();
    assert!(remainder.is_empty(), "hex string must have even length");
    for &[hi_b, lo_b] in pairs {
        let hi = hex_nibble(hi_b);
        let lo = hex_nibble(lo_b);
        out.push((hi << 4) | lo);
    }
    out
}

#[cfg(unix)]
fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        other => panic!("invalid hex byte: {other}"),
    }
}
