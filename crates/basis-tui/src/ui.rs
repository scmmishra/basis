//! Pure 2-column ambient Ratatui layout renderer (`75%` main stream & composer,
//! `25%` quiet read-only metadata rail, responsive collapse below 100 columns).

use basis_core::Provenance;
use ratatui::layout::{Constraint, Direction, Layout, Position, Rect};
use ratatui::style::Modifier;
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use unicode_width::UnicodeWidthStr;

use crate::markdown::{render_code_block, render_markdown, wrap_plain_text_by_width};
use crate::state::{
    format_compact_tokens, format_usd_cents, AppState, PendingUiApproval, StreamItem,
};
use crate::theme;

/// Renders the entire `basis-tui` workbench into `frame`.
pub fn render_app(frame: &mut Frame<'_>, state: &AppState) {
    let area = frame.area();
    if area.width == 0 || area.height == 0 {
        return;
    }

    if state.rail_visible(area.width) {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(75), Constraint::Percentage(25)])
            .split(area);
        render_main_column(frame, cols[0], state);
        render_metadata_rail(frame, cols[1], state);
    } else {
        render_main_column(frame, area, state);
    }
}

fn render_main_column(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    if area.width == 0 || area.height == 0 {
        return;
    }

    // Reserve bottom 2 rows for hairline divider + composer (when height >= 3).
    let (stream_area, divider_area, composer_area) = if area.height >= 3 {
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Min(1),
                Constraint::Length(1),
                Constraint::Length(1),
            ])
            .split(area);
        (rows[0], Some(rows[1]), Some(rows[2]))
    } else {
        (area, None, None)
    };

    // Slight left/right breathing room for calm reading.
    let inner_left_pad = 1usize;
    let inner_right_pad = 1usize;
    let content_width = usize::from(stream_area.width)
        .saturating_sub(inner_left_pad + inner_right_pad)
        .max(1);

    let mut lines: Vec<Line<'static>> = Vec::new();
    if state.stream.is_empty() && state.pending_approval.is_none() {
        lines.push(Line::default());
        lines.push(Line::from(Span::styled(
            "Basis Kernel Workbench",
            theme::heading_style(2),
        )));
        lines.push(Line::from(Span::styled(
            "Type a prompt below, or use /pins, /luau, /readonly, Ctrl+B to toggle rail.",
            theme::muted_style(),
        )));
    } else {
        for (idx, item) in state.stream.iter().enumerate() {
            if idx > 0 && needs_leading_gap(&state.stream[idx - 1], item) {
                lines.push(Line::default());
            }
            render_stream_item(item, content_width, &mut lines);
        }
    }

    if let Some(ref approval) = state.pending_approval {
        if !lines.is_empty() {
            lines.push(Line::default());
        }
        render_inline_approval(approval, content_width, &mut lines);
    } else if state.is_thinking {
        if !lines.is_empty() {
            lines.push(Line::default());
        }
        lines.push(Line::from(Span::styled(
            "… evaluating turn",
            theme::muted_style(),
        )));
    }

    // Apply 1-col left padding cleanly to every rendered stream line.
    let padded_lines: Vec<Line<'static>> = lines
        .into_iter()
        .map(|mut line| {
            if !line.spans.is_empty() {
                line.spans.insert(0, Span::raw(" "));
            }
            line
        })
        .collect();

    let total_lines = padded_lines.len();
    let visible_height = usize::from(stream_area.height);
    let max_scroll = total_lines.saturating_sub(visible_height);
    let scroll_up = usize::from(state.scroll_from_bottom).min(max_scroll);
    let top_row = max_scroll.saturating_sub(scroll_up);

    let stream_widget = Paragraph::new(padded_lines).scroll((u16::try_from(top_row).unwrap_or(u16::MAX), 0));
    frame.render_widget(stream_widget, stream_area);

    if let Some(div) = divider_area {
        let rule = "─".repeat(usize::from(div.width));
        frame.render_widget(Paragraph::new(Span::styled(rule, theme::divider_style())), div);
    }

    if let Some(comp) = composer_area {
        render_composer(frame, comp, state);
    }
}

fn needs_leading_gap(prev: &StreamItem, next: &StreamItem) -> bool {
    // Keep consecutive collapsed syscall lines tight; give prose/prompts breathing room.
    !(matches!(prev, StreamItem::SyscallLine(_)) && matches!(next, StreamItem::SyscallLine(_)))
}

fn render_stream_item(item: &StreamItem, width: usize, out: &mut Vec<Line<'static>>) {
    match item {
        StreamItem::UserPrompt(text) => {
            let prefix = "› ";
            let prefix_w = UnicodeWidthStr::width(prefix);
            let body_w = width.saturating_sub(prefix_w).max(1);
            for (idx, chunk) in wrap_plain_text_by_width(text, body_w).into_iter().enumerate() {
                let marker = if idx == 0 {
                    Span::styled(prefix.to_owned(), theme::user_prompt_marker_style())
                } else {
                    Span::raw(" ".repeat(prefix_w))
                };
                out.push(Line::from(vec![
                    marker,
                    Span::styled(
                        chunk,
                        theme::prose_style().add_modifier(Modifier::BOLD),
                    ),
                ]));
            }
        }
        StreamItem::SyscallLine(line) => {
            let truncated = truncate_to_width(line, width);
            out.push(Line::from(Span::styled(truncated, theme::syscall_style())));
        }
        StreamItem::AgentMarkdown { text, is_done } => {
            if *is_done {
                out.push(Line::from(Span::styled("● done", theme::clean_glyph_style())));
            }
            out.extend(render_markdown(text, width));
        }
        StreamItem::InlineCode { title, lang, code } => {
            out.push(Line::from(Span::styled(
                format!("· {title}"),
                theme::subtle_style(),
            )));
            out.extend(render_code_block(lang.as_deref(), code, width));
        }
        StreamItem::InlinePins(entries) => {
            if entries.is_empty() {
                out.push(Line::from(Span::styled(
                    "· no pinned lenses",
                    theme::muted_style(),
                )));
                return;
            }
            out.push(Line::from(Span::styled(
                format!("PINS ({} expanded — /unpin <key> to drop)", entries.len()),
                theme::subtle_style().add_modifier(Modifier::BOLD),
            )));
            for entry in entries {
                let (glyph, glyph_style) = provenance_glyph(entry.provenance);
                let tok = format_compact_tokens(entry.estimated_tokens as u64);
                out.push(Line::from(vec![
                    Span::styled(format!("{glyph} "), glyph_style),
                    Span::styled(
                        entry.key.clone(),
                        theme::prose_style().add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(format!("  ({tok})"), theme::muted_style()),
                ]));
                // Show compact excerpt inside subtle code gutter so /pins stays readable.
                let excerpt = compact_excerpt(&entry.content, 12);
                out.extend(render_code_block(None, &excerpt, width));
            }
        }
        StreamItem::SystemNotice(msg) => {
            for chunk in wrap_plain_text_by_width(msg, width) {
                out.push(Line::from(Span::styled(chunk, theme::muted_style())));
            }
        }
        StreamItem::ErrorNotice(msg) => {
            for chunk in wrap_plain_text_by_width(msg, width) {
                out.push(Line::from(Span::styled(chunk, theme::error_style())));
            }
        }
    }
}

fn render_inline_approval(approval: &PendingUiApproval, width: usize, out: &mut Vec<Line<'static>>) {
    let gutter = "│ ";
    out.push(Line::from(vec![
        Span::styled(gutter.to_owned(), theme::approval_header_style()),
        Span::styled(
            format!("APPROVAL REQUIRED · {}", approval.action),
            theme::approval_header_style(),
        ),
    ]));

    let formatted_args = format_approval_args(&approval.args);
    out.extend(render_code_block(None, &formatted_args, width));

    out.push(Line::from(vec![
        Span::styled(gutter.to_owned(), theme::approval_header_style()),
        Span::styled("[y] Approve", theme::clean_glyph_style().add_modifier(Modifier::BOLD)),
        Span::styled("  /  ", theme::muted_style()),
        Span::styled("[n] Deny", theme::error_style().add_modifier(Modifier::BOLD)),
    ]));
}

fn render_composer(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    if area.width == 0 || area.height == 0 {
        return;
    }

    if state.pending_approval.is_some() {
        let hint = Line::from(vec![
            Span::raw(" "),
            Span::styled("awaiting approval: ", theme::muted_style()),
            Span::styled("[y] Approve", theme::clean_glyph_style()),
            Span::styled(" / ", theme::muted_style()),
            Span::styled("[n] Deny", theme::error_style()),
        ]);
        frame.render_widget(Paragraph::new(hint), area);
        return;
    }

    let prefix = " › ";
    let prefix_w = UnicodeWidthStr::width(prefix);
    let max_input_cols = usize::from(area.width).saturating_sub(prefix_w).max(1);
    let (visible, cursor_x) = state.composer.visible_window(max_input_cols);

    let line = Line::from(vec![
        Span::styled(prefix.to_owned(), theme::user_prompt_marker_style()),
        Span::styled(visible, theme::prose_style()),
    ]);
    frame.render_widget(Paragraph::new(line), area);

    let cursor_col = area
        .x
        .saturating_add(u16::try_from(prefix_w.saturating_add(cursor_x)).unwrap_or(0))
        .min(area.x.saturating_add(area.width.saturating_sub(1)));
    frame.set_cursor_position(Position::new(cursor_col, area.y));
}

/// Strictly read-only ambient metadata rail capped to 3 quiet sections:
/// 1. Identity & mode (`main · rw` or `readonly`)
/// 2. Turn, spend & cache (`turn 4 · $0.05`, `cache 78% · 494k left`)
/// 3. Pinned keys only (`PINS (1.4k / 8k)`) with a single status glyph (`●` clean, `!` stale)
fn render_metadata_rail(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    if area.width < 4 || area.height == 0 {
        return;
    }

    // 1-col vertical hairline divider on the left edge of the rail.
    let divider_rect = Rect {
        x: area.x,
        y: area.y,
        width: 1,
        height: area.height,
    };
    let divider_lines: Vec<Line<'static>> = (0..area.height)
        .map(|_| Line::from(Span::styled("│", theme::divider_style())))
        .collect();
    frame.render_widget(Paragraph::new(divider_lines), divider_rect);

    let content_rect = Rect {
        x: area.x.saturating_add(2),
        y: area.y,
        width: area.width.saturating_sub(3),
        height: area.height,
    };
    if content_rect.width == 0 {
        return;
    }

    let max_w = usize::from(content_rect.width);
    let s = &state.summary;
    let mut lines: Vec<Line<'static>> = Vec::new();

    // Section 1: Identity & mode
    lines.push(Line::default());
    let mode_label = if s.readonly { "readonly" } else { "rw" };
    let mode_style = if s.readonly {
        theme::stale_glyph_style()
    } else {
        theme::subtle_style()
    };
    let tl_display = truncate_to_width(&s.timeline, max_w.saturating_sub(mode_label.len() + 3).max(4));
    lines.push(Line::from(vec![
        Span::styled(tl_display, theme::prose_style().add_modifier(Modifier::BOLD)),
        Span::styled(" · ", theme::muted_style()),
        Span::styled(mode_label.to_owned(), mode_style),
    ]));

    // Section 2: Turn, spend & cache
    lines.push(Line::default());
    let spend = format_usd_cents(s.total_usd_cents);
    lines.push(Line::from(Span::styled(
        truncate_to_width(&format!("turn {} · {spend}", s.turn), max_w),
        theme::subtle_style(),
    )));
    let cache_str = match s.cache_hit_pct {
        Some(pct) => format!("cache {pct}%"),
        None => "cache —".to_owned(),
    };
    let rem_str = format_compact_tokens(s.remaining_tokens);
    lines.push(Line::from(Span::styled(
        truncate_to_width(&format!("{cache_str} · {rem_str} left"), max_w),
        theme::muted_style(),
    )));

    // Section 3: Pinned keys only (no hashes, no ages, no unpinned graph)
    lines.push(Line::default());
    let used = format_compact_tokens(s.pinned_tokens as u64);
    let cap = format_compact_tokens(s.viewport_token_budget as u64);
    let pins_header_style = if s.is_overflow {
        theme::stale_glyph_style()
    } else {
        theme::muted_style().add_modifier(Modifier::BOLD)
    };
    lines.push(Line::from(Span::styled(
        truncate_to_width(&format!("PINS ({used} / {cap})"), max_w),
        pins_header_style,
    )));

    if s.pins.is_empty() {
        lines.push(Line::from(Span::styled("(none)", theme::muted_style())));
    } else {
        let key_budget = max_w.saturating_sub(2).max(1);
        for pin in &s.pins {
            let (glyph, gstyle) = provenance_glyph(pin.provenance);
            let key_label = truncate_to_width(&pin.key, key_budget);
            lines.push(Line::from(vec![
                Span::styled(format!("{glyph} "), gstyle),
                Span::styled(key_label, theme::prose_style()),
            ]));
        }
    }

    if s.is_overflow {
        lines.push(Line::from(Span::styled(
            truncate_to_width("! overflow (/pins)", max_w),
            theme::stale_glyph_style(),
        )));
    }

    frame.render_widget(Paragraph::new(lines), content_rect);
}

fn provenance_glyph(prov: Provenance) -> (&'static str, ratatui::style::Style) {
    match prov {
        Provenance::Stale => ("!", theme::stale_glyph_style()),
        Provenance::Verified
        | Provenance::Observed
        | Provenance::Asserted
        | Provenance::Inferred => ("●", theme::clean_glyph_style()),
    }
}

fn format_approval_args(args: &serde_json::Value) -> String {
    if let Some(cmd) = args
        .get("command")
        .or_else(|| args.get("cmd"))
        .and_then(serde_json::Value::as_str)
    {
        let mut meta = Vec::new();
        if let Some(mode) = args.get("mode").and_then(serde_json::Value::as_str) {
            meta.push(format!("mode: {mode}"));
        }
        if args.get("net").and_then(serde_json::Value::as_bool) == Some(true) {
            meta.push("net: true".to_owned());
        }
        if let Some(hosts) = args.get("hosts").and_then(serde_json::Value::as_array) {
            let list: Vec<String> = hosts
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(|h| format!("\"{h}\""))
                .collect();
            if !list.is_empty() {
                meta.push(format!("hosts: [{}]", list.join(", ")));
            }
        }
        if meta.is_empty() {
            return format!("$ {cmd}");
        }
        return format!("$ {cmd}\n{}", meta.join("  ·  "));
    }
    serde_json::to_string_pretty(args).unwrap_or_else(|_| args.to_string())
}

fn compact_excerpt(text: &str, max_lines: usize) -> String {
    let mut lines: Vec<&str> = text.lines().take(max_lines).collect();
    if text.lines().count() > max_lines {
        lines.push("…");
    }
    lines.join("\n")
}

fn truncate_to_width(s: &str, max_width: usize) -> String {
    if UnicodeWidthStr::width(s) <= max_width {
        return s.to_owned();
    }
    if max_width <= 1 {
        return "…".to_owned();
    }
    let target = max_width.saturating_sub(1);
    let mut out = String::new();
    let mut w = 0usize;
    for ch in s.chars() {
        let cw = unicode_width::UnicodeWidthChar::width(ch).unwrap_or(0);
        if w.saturating_add(cw) > target {
            break;
        }
        out.push(ch);
        w = w.saturating_add(cw);
    }
    out.push('…');
    out
}
