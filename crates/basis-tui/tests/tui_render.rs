//! Headless rendering and interaction tests for `basis-tui` using `ratatui::backend::TestBackend`.

use basis_core::{CellId, Provenance};
use basis_runtime::{PinnedLensSummary, RuntimeEvent, ViewportSummary};
use basis_tui::{
    render_app, render_code_block, render_markdown, theme, AppState, Composer, StreamItem,
    UiAction,
};
use basis_vm::SyscallRecord;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::style::Modifier;
use ratatui::Terminal;
use serde_json::json;
use tokio::sync::oneshot;
use unicode_width::UnicodeWidthStr;

fn render_to_strings(state: &AppState, width: u16, height: u16) -> Vec<String> {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal
        .draw(|frame| render_app(frame, state))
        .unwrap();
    let buf = terminal.backend().buffer();
    let mut rows = Vec::with_capacity(usize::from(height));
    for y in 0..height {
        let mut line = String::new();
        for x in 0..width {
            line.push_str(buf[(x, y)].symbol());
        }
        rows.push(line);
    }
    rows
}

fn sample_summary() -> ViewportSummary {
    ViewportSummary {
        timeline: "main".to_owned(),
        readonly: false,
        turn: 4,
        total_usd_cents: 5,
        cache_hit_pct: Some(78),
        remaining_tokens: 494_000,
        pinned_tokens: 1_400,
        viewport_token_budget: 8_000,
        is_overflow: false,
        pins: vec![
            PinnedLensSummary {
                key: "file:src/graph.rs".to_owned(),
                cell_id: CellId::from_hash(basis_core::Hash::of(b"graph")),
                provenance: Provenance::Observed,
                estimated_tokens: 900,
            },
            PinnedLensSummary {
                key: "claim:config".to_owned(),
                cell_id: CellId::from_hash(basis_core::Hash::of(b"claim")),
                provenance: Provenance::Stale,
                estimated_tokens: 500,
            },
        ],
    }
}

#[test]
fn markdown_renders_headings_lists_inline_code_fenced_blocks_and_wraps() {
    let md = "\
# Kernel Architecture

Basis uses **strict** *epistemic* cells and `query()` lenses.

- First bullet item with enough words to wrap cleanly across narrow columns
- Second bullet item

1. Step one
2. Step two

```lua
local c = act(\"read_file\", { path = \"src/graph.rs\" })
reply(\"done\")
```
";

    let lines = render_markdown(md, 36);
    let rendered_text: Vec<String> = lines
        .iter()
        .map(|l| {
            l.spans
                .iter()
                .map(|s| s.content.as_ref())
                .collect::<String>()
        })
        .collect();

    // Headings are bold.
    let heading_line = lines
        .iter()
        .find(|l| l.spans.iter().any(|s| s.content.contains("Kernel Architecture")))
        .expect("heading line rendered");
    assert!(heading_line
        .spans
        .iter()
        .any(|s| s.style.add_modifier.contains(Modifier::BOLD)));

    // Inline code gets code background tint.
    let inline_code_line = lines
        .iter()
        .find(|l| l.spans.iter().any(|s| s.content.contains("query()")))
        .expect("inline code rendered");
    assert!(inline_code_line
        .spans
        .iter()
        .any(|s| s.content.contains("query()") && s.style.bg == Some(theme::BG_CODE)));

    // Unordered and ordered list markers appear.
    assert!(rendered_text.iter().any(|l| l.contains("• First bullet")));
    assert!(rendered_text.iter().any(|l| l.contains("1. Step one")));
    assert!(rendered_text.iter().any(|l| l.contains("2. Step two")));

    // Fenced code block renders left gutter `│ `, muted language label `lua`, and bg tint.
    assert!(rendered_text.iter().any(|l| l == "│ lua"));
    let code_line = lines
        .iter()
        .find(|l| l.spans.iter().any(|s| s.content.contains("read_file")))
        .expect("code line rendered");
    assert_eq!(code_line.spans[0].content.as_ref(), "│ ");
    assert_eq!(code_line.spans[1].style.bg, Some(theme::BG_CODE));

    // Every rendered line fits within the requested 36-column width (including code blocks).
    for line in &rendered_text {
        assert!(
            UnicodeWidthStr::width(line.as_str()) <= 36,
            "line exceeded width 36 (got {}): {line:?}",
            UnicodeWidthStr::width(line.as_str())
        );
    }

    // Direct render_code_block with wide Unicode characters also respects width bounds.
    let wide_code = render_code_block(Some("txt"), "日本語のテスト文字列です", 16);
    for line in &wide_code {
        let joined: String = line.spans.iter().map(|s| s.content.as_ref()).collect();
        assert!(
            UnicodeWidthStr::width(joined.as_str()) <= 16,
            "wide code line exceeded 16 cols: {joined:?}"
        );
    }
}

#[test]
fn layout_75_25_renders_main_stream_and_ambient_rail_at_120x40() {
    let mut state = AppState::new(sample_summary());
    state.push_item(StreamItem::UserPrompt("Check graph staleness".to_owned()));
    state.apply_runtime_event(RuntimeEvent::SyscallCompleted(SyscallRecord {
        name: "act".to_owned(),
        detail: "read_file src/graph.rs".to_owned(),
    }));
    state.apply_runtime_event(RuntimeEvent::SyscallCompleted(SyscallRecord {
        name: "verify".to_owned(),
        detail: "cargo_test (pass)".to_owned(),
    }));
    state.push_item(StreamItem::AgentMarkdown {
        text: "All **verified** invariants hold.".to_owned(),
        is_done: false,
    });

    assert!(state.rail_visible(120));
    let rows = render_to_strings(&state, 120, 40);
    let full = rows.join("\n");

    // Left 75% column contains prompt, 1-line collapsed syscalls, prose, and composer.
    let left_col: String = rows
        .iter()
        .map(|r| r.chars().take(90).collect::<String>())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(left_col.contains("Check graph staleness"));
    assert!(left_col.contains("· read_file src/graph.rs"));
    assert!(left_col.contains("· verify cargo_test (pass)"));
    assert!(left_col.contains("All verified invariants hold."));
    assert!(rows[39].contains("› "));

    // Right 25% rail contains all 3 ambient sections and status glyphs.
    let right_col: String = rows
        .iter()
        .map(|r| r.chars().skip(90).collect::<String>())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(right_col.contains("│"));
    assert!(right_col.contains("main · rw"));
    assert!(right_col.contains("turn 4 · $0.05"));
    assert!(right_col.contains("cache 78% · 494k left"));
    assert!(right_col.contains("PINS (1.4k / 8k)"));
    assert!(right_col.contains("● file:src/graph.rs"));
    assert!(right_col.contains("! claim:config"));

    // No hashes or ages leaked in the ambient rail.
    assert!(!full.contains("pinned_turn="));
}

#[test]
fn responsive_collapse_hides_right_rail_at_80x24() {
    let mut state = AppState::new(sample_summary());
    state.push_item(StreamItem::UserPrompt("Compact terminal check".to_owned()));

    assert!(state.show_rail);
    assert!(!state.rail_visible(80));

    let rows = render_to_strings(&state, 80, 24);
    let full = rows.join("\n");
    assert!(full.contains("Compact terminal check"));
    assert!(
        !full.contains("PINS (1.4k / 8k)"),
        "right rail should auto-collapse below 100 columns"
    );
    assert!(
        !full.contains("main · rw"),
        "right rail identity header should not render at width 80"
    );
}

#[test]
fn ctrl_b_toggles_rail_and_shortcuts_and_composer_unicode_work() {
    let mut state = AppState::new(sample_summary());
    assert!(state.rail_visible(120));

    // Toggle rail off via Ctrl+B.
    let act = state.handle_key(KeyEvent::new(KeyCode::Char('b'), KeyModifiers::CONTROL));
    assert_eq!(act, UiAction::None);
    assert!(!state.rail_visible(120));
    let hidden = render_to_strings(&state, 120, 40).join("\n");
    assert!(!hidden.contains("PINS (1.4k / 8k)"));

    // Toggle rail back on via Ctrl+B.
    let _ = state.handle_key(KeyEvent::new(KeyCode::Char('b'), KeyModifiers::CONTROL));
    assert!(state.rail_visible(120));
    let shown = render_to_strings(&state, 120, 40).join("\n");
    assert!(shown.contains("PINS (1.4k / 8k)"));

    // Progressive disclosure shortcuts.
    assert_eq!(
        state.handle_key(KeyEvent::new(KeyCode::Char('p'), KeyModifiers::CONTROL)),
        UiAction::InspectPins
    );
    assert_eq!(
        state.handle_key(KeyEvent::new(KeyCode::Char('l'), KeyModifiers::CONTROL)),
        UiAction::InspectLuau
    );

    // Slash commands via composer.
    for ch in "/unpin claim:config".chars() {
        let _ = state.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
    }
    assert_eq!(
        state.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
        UiAction::Unpin("claim:config".to_owned())
    );

    for ch in "/readonly".chars() {
        let _ = state.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
    }
    assert_eq!(
        state.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
        UiAction::EnterReadonly
    );

    // Unicode-width-aware composer cursor placement.
    let mut comp = Composer::new();
    for ch in "日本語a".chars() {
        comp.insert_char(ch);
    }
    assert_eq!(comp.cursor_display_col(), 7);
    comp.move_left();
    assert_eq!(comp.cursor_display_col(), 6);
    comp.backspace();
    assert_eq!(comp.text(), "日本a");
    assert_eq!(comp.cursor_display_col(), 4);
}

#[test]
fn inline_approval_requested_renders_and_resolves_over_oneshot() {
    let mut state = AppState::new(sample_summary());
    let (tx, mut rx) = oneshot::channel();

    state.apply_runtime_event(RuntimeEvent::ApprovalRequested {
        action: "shell".to_owned(),
        args: json!({ "command": "cargo test --workspace" }),
        reply_tx: tx,
    });

    let rendered = render_to_strings(&state, 120, 40).join("\n");
    assert!(rendered.contains("APPROVAL REQUIRED · shell"));
    assert!(rendered.contains("$ cargo test --workspace"));
    assert!(rendered.contains("[y] Approve"));
    assert!(rendered.contains("[n] Deny"));

    // Approve with 'y'.
    let _ = state.handle_key(KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE));
    assert_eq!(rx.try_recv(), Ok(true));
    assert!(state.pending_approval.is_none());

    // Deny with 'n'.
    let (tx2, mut rx2) = oneshot::channel();
    state.apply_runtime_event(RuntimeEvent::ApprovalRequested {
        action: "write_file".to_owned(),
        args: json!({ "path": "danger.txt", "content": "x" }),
        reply_tx: tx2,
    });
    let _ = state.handle_key(KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE));
    assert_eq!(rx2.try_recv(), Ok(false));
    assert!(state.pending_approval.is_none());
}
