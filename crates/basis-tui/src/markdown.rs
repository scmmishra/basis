//! Lightweight `pulldown-cmark` -> `Vec<ratatui::text::Line>` renderer with
//! `unicode-width`-aware wrapping and subtle fenced code block styling.

use pulldown_cmark::{CodeBlockKind, Event, HeadingLevel, Options, Parser, Tag, TagEnd};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use crate::theme;

#[derive(Debug, Clone)]
enum ListKind {
    Unordered,
    Ordered(u64),
}

#[derive(Debug, Clone)]
struct StyledSpan {
    text: String,
    style: Style,
}

/// Renders Markdown into wrapped [`Line`]s constrained to `width` display columns.
///
/// Supports headings, bold/italic/strikethrough, unordered & ordered lists, inline code,
/// blockquotes, horizontal rules, and fenced/indented code blocks with a subtle left gutter.
#[must_use]
pub fn render_markdown(input: &str, width: usize) -> Vec<Line<'static>> {
    let max_width = width.max(1);
    let mut opts = Options::empty();
    opts.insert(Options::ENABLE_STRIKETHROUGH);

    let parser = Parser::new_ext(input, opts);

    let mut out: Vec<Line<'static>> = Vec::new();
    let mut style_stack: Vec<Style> = vec![theme::prose_style()];
    let mut list_stack: Vec<ListKind> = Vec::new();
    let mut blockquote_depth: usize = 0;

    let mut pending_spans: Vec<StyledSpan> = Vec::new();
    let mut pending_list_prefix: Option<String> = None;

    let mut in_code_block = false;
    let mut code_lang: Option<String> = None;
    let mut code_buf = String::new();

    for event in parser {
        match event {
            Event::Start(tag) => match tag {
                Tag::Heading { level, .. } => {
                    flush_paragraph(
                        &mut out,
                        &mut pending_spans,
                        &mut pending_list_prefix,
                        list_stack.len(),
                        blockquote_depth,
                        max_width,
                    );
                    push_blank_if_needed(&mut out);
                    let lvl = heading_level_num(level);
                    style_stack.push(theme::heading_style(lvl));
                }
                Tag::Paragraph => {
                    // Blank line between consecutive top-level paragraphs (not tight list items).
                    if list_stack.is_empty() {
                        push_blank_if_needed(&mut out);
                    }
                }
                Tag::BlockQuote(_) => {
                    flush_paragraph(
                        &mut out,
                        &mut pending_spans,
                        &mut pending_list_prefix,
                        list_stack.len(),
                        blockquote_depth,
                        max_width,
                    );
                    push_blank_if_needed(&mut out);
                    blockquote_depth = blockquote_depth.saturating_add(1);
                    style_stack.push(
                        current_style(&style_stack)
                            .fg(theme::FG_SUBTLE)
                            .add_modifier(Modifier::ITALIC),
                    );
                }
                Tag::CodeBlock(kind) => {
                    flush_paragraph(
                        &mut out,
                        &mut pending_spans,
                        &mut pending_list_prefix,
                        list_stack.len(),
                        blockquote_depth,
                        max_width,
                    );
                    push_blank_if_needed(&mut out);
                    in_code_block = true;
                    code_buf.clear();
                    code_lang = match kind {
                        CodeBlockKind::Fenced(info) => {
                            let lang = info.split_whitespace().next().unwrap_or("").trim();
                            if lang.is_empty() {
                                None
                            } else {
                                Some(lang.to_owned())
                            }
                        }
                        CodeBlockKind::Indented => None,
                    };
                }
                Tag::List(start) => {
                    flush_paragraph(
                        &mut out,
                        &mut pending_spans,
                        &mut pending_list_prefix,
                        list_stack.len(),
                        blockquote_depth,
                        max_width,
                    );
                    if list_stack.is_empty() {
                        push_blank_if_needed(&mut out);
                    }
                    let kind = match start {
                        Some(n) => ListKind::Ordered(n),
                        None => ListKind::Unordered,
                    };
                    list_stack.push(kind);
                }
                Tag::Item => {
                    flush_paragraph(
                        &mut out,
                        &mut pending_spans,
                        &mut pending_list_prefix,
                        list_stack.len(),
                        blockquote_depth,
                        max_width,
                    );
                    let indent = "  ".repeat(list_stack.len().saturating_sub(1));
                    let marker = match list_stack.last_mut() {
                        Some(ListKind::Unordered) => format!("{indent}• "),
                        Some(ListKind::Ordered(n)) => {
                            let cur = *n;
                            *n = cur.saturating_add(1);
                            format!("{indent}{cur}. ")
                        }
                        None => "• ".to_owned(),
                    };
                    pending_list_prefix = Some(marker);
                }
                Tag::Emphasis => {
                    style_stack.push(current_style(&style_stack).add_modifier(Modifier::ITALIC));
                }
                Tag::Strong => {
                    style_stack.push(current_style(&style_stack).add_modifier(Modifier::BOLD));
                }
                Tag::Strikethrough => {
                    style_stack
                        .push(current_style(&style_stack).add_modifier(Modifier::CROSSED_OUT));
                }
                Tag::Link { .. } => {
                    style_stack.push(
                        current_style(&style_stack)
                            .fg(theme::FG_ACCENT)
                            .add_modifier(Modifier::UNDERLINED),
                    );
                }
                _ => {}
            },
            Event::End(tag_end) => match tag_end {
                TagEnd::Heading(_) => {
                    flush_paragraph(
                        &mut out,
                        &mut pending_spans,
                        &mut pending_list_prefix,
                        list_stack.len(),
                        blockquote_depth,
                        max_width,
                    );
                    pop_style(&mut style_stack);
                }
                TagEnd::Paragraph => {
                    flush_paragraph(
                        &mut out,
                        &mut pending_spans,
                        &mut pending_list_prefix,
                        list_stack.len(),
                        blockquote_depth,
                        max_width,
                    );
                }
                TagEnd::BlockQuote(_) => {
                    flush_paragraph(
                        &mut out,
                        &mut pending_spans,
                        &mut pending_list_prefix,
                        list_stack.len(),
                        blockquote_depth,
                        max_width,
                    );
                    blockquote_depth = blockquote_depth.saturating_sub(1);
                    pop_style(&mut style_stack);
                }
                TagEnd::CodeBlock => {
                    in_code_block = false;
                    let rendered = render_code_block(code_lang.as_deref(), &code_buf, max_width);
                    out.extend(rendered);
                    code_lang = None;
                    code_buf.clear();
                }
                TagEnd::List(_) => {
                    flush_paragraph(
                        &mut out,
                        &mut pending_spans,
                        &mut pending_list_prefix,
                        list_stack.len(),
                        blockquote_depth,
                        max_width,
                    );
                    let _ = list_stack.pop();
                }
                TagEnd::Item => {
                    flush_paragraph(
                        &mut out,
                        &mut pending_spans,
                        &mut pending_list_prefix,
                        list_stack.len(),
                        blockquote_depth,
                        max_width,
                    );
                }
                TagEnd::Emphasis | TagEnd::Strong | TagEnd::Strikethrough | TagEnd::Link => {
                    pop_style(&mut style_stack);
                }
                _ => {}
            },
            Event::Text(text) => {
                if in_code_block {
                    code_buf.push_str(&text);
                } else {
                    pending_spans.push(StyledSpan {
                        text: text.into_string(),
                        style: current_style(&style_stack),
                    });
                }
            }
            Event::Code(code) => {
                if in_code_block {
                    code_buf.push_str(&code);
                } else {
                    pending_spans.push(StyledSpan {
                        text: format!(" {code} "),
                        style: theme::inline_code_style(),
                    });
                }
            }
            Event::SoftBreak => {
                if in_code_block {
                    code_buf.push('\n');
                } else {
                    pending_spans.push(StyledSpan {
                        text: " ".to_owned(),
                        style: current_style(&style_stack),
                    });
                }
            }
            Event::HardBreak => {
                if in_code_block {
                    code_buf.push('\n');
                } else {
                    flush_paragraph(
                        &mut out,
                        &mut pending_spans,
                        &mut pending_list_prefix,
                        list_stack.len(),
                        blockquote_depth,
                        max_width,
                    );
                }
            }
            Event::Rule => {
                flush_paragraph(
                    &mut out,
                    &mut pending_spans,
                    &mut pending_list_prefix,
                    list_stack.len(),
                    blockquote_depth,
                    max_width,
                );
                push_blank_if_needed(&mut out);
                let rule_len = max_width.min(36);
                out.push(Line::from(Span::styled(
                    "─".repeat(rule_len),
                    theme::divider_style(),
                )));
            }
            Event::Html(html) | Event::InlineHtml(html) => {
                if in_code_block {
                    code_buf.push_str(&html);
                } else {
                    pending_spans.push(StyledSpan {
                        text: html.into_string(),
                        style: theme::muted_style(),
                    });
                }
            }
            Event::TaskListMarker(checked) => {
                let box_str = if checked { "[x] " } else { "[ ] " };
                pending_spans.push(StyledSpan {
                    text: box_str.to_owned(),
                    style: if checked {
                        theme::clean_glyph_style()
                    } else {
                        theme::muted_style()
                    },
                });
            }
            _ => {}
        }
    }

    flush_paragraph(
        &mut out,
        &mut pending_spans,
        &mut pending_list_prefix,
        list_stack.len(),
        blockquote_depth,
        max_width,
    );

    out
}

/// Renders a fenced code block (and `/luau` output) with a subtle `│ ` left gutter,
/// muted language label, and distinct foreground/background tint wrapped to `width`.
#[must_use]
pub fn render_code_block(lang: Option<&str>, code: &str, width: usize) -> Vec<Line<'static>> {
    let max_width = width.max(4);
    let gutter = "│ ";
    let gutter_width = UnicodeWidthStr::width(gutter);
    let body_width = max_width.saturating_sub(gutter_width).max(1);

    let mut lines = Vec::new();
    if let Some(label) = lang.map(str::trim).filter(|s| !s.is_empty()) {
        lines.push(Line::from(vec![
            Span::styled(gutter.to_owned(), theme::code_gutter_style()),
            Span::styled(label.to_owned(), theme::code_lang_style()),
        ]));
    }

    let trimmed = code.trim_end_matches('\n');
    let raw_lines: Vec<&str> = if trimmed.is_empty() {
        vec![""]
    } else {
        trimmed.split('\n').collect()
    };

    for raw in raw_lines {
        let chunks = wrap_plain_text_by_width(raw, body_width);
        for chunk in chunks {
            let chunk_w = UnicodeWidthStr::width(chunk.as_str());
            let pad = body_width.saturating_sub(chunk_w);
            let padded = if pad > 0 {
                format!("{chunk}{}", " ".repeat(pad))
            } else {
                chunk
            };
            lines.push(Line::from(vec![
                Span::styled(gutter.to_owned(), theme::code_gutter_style()),
                Span::styled(padded, theme::code_body_style()),
            ]));
        }
    }

    lines
}

/// Wraps a plain single-line string into display-width-bounded chunks (used by code blocks
/// and single-style stream lines).
#[must_use]
pub fn wrap_plain_text_by_width(text: &str, max_width: usize) -> Vec<String> {
    let cap = max_width.max(1);
    if text.is_empty() {
        return vec![String::new()];
    }

    let mut out = Vec::new();
    let mut cur = String::new();
    let mut cur_w = 0usize;

    for ch in text.chars() {
        let cw = UnicodeWidthChar::width(ch).unwrap_or(0);
        if cur_w + cw > cap && !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
            cur_w = 0;
        }
        cur.push(ch);
        cur_w = cur_w.saturating_add(cw);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn current_style(stack: &[Style]) -> Style {
    stack.last().copied().unwrap_or_else(theme::prose_style)
}

fn pop_style(stack: &mut Vec<Style>) {
    if stack.len() > 1 {
        let _ = stack.pop();
    }
}

fn heading_level_num(level: HeadingLevel) -> u8 {
    match level {
        HeadingLevel::H1 => 1,
        HeadingLevel::H2 => 2,
        HeadingLevel::H3 => 3,
        HeadingLevel::H4 => 4,
        HeadingLevel::H5 => 5,
        HeadingLevel::H6 => 6,
    }
}

fn push_blank_if_needed(out: &mut Vec<Line<'static>>) {
    if let Some(last) = out.last() {
        if !last.spans.is_empty() {
            out.push(Line::default());
        }
    }
}

fn flush_paragraph(
    out: &mut Vec<Line<'static>>,
    pending_spans: &mut Vec<StyledSpan>,
    pending_list_prefix: &mut Option<String>,
    list_depth: usize,
    blockquote_depth: usize,
    max_width: usize,
) {
    if pending_spans.is_empty() && pending_list_prefix.is_none() {
        return;
    }

    let spans = std::mem::take(pending_spans);
    let bq_prefix = "│ ".repeat(blockquote_depth);
    let (first_prefix, cont_prefix) = match pending_list_prefix.take() {
        Some(marker) => {
            let marker_w = UnicodeWidthStr::width(marker.as_str());
            (
                format!("{bq_prefix}{marker}"),
                format!("{bq_prefix}{}", " ".repeat(marker_w)),
            )
        }
        None if list_depth > 0 => {
            let indent = "  ".repeat(list_depth);
            (format!("{bq_prefix}{indent}"), format!("{bq_prefix}{indent}"))
        }
        None => (bq_prefix.clone(), bq_prefix),
    };

    let wrapped = wrap_styled_spans(&spans, &first_prefix, &cont_prefix, max_width);
    out.extend(wrapped);
}

#[derive(Debug, Clone)]
struct WordToken {
    text: String,
    style: Style,
    is_space: bool,
}

fn tokenize_spans(spans: &[StyledSpan]) -> Vec<WordToken> {
    let mut tokens = Vec::new();
    for span in spans {
        let mut buf = String::new();
        let mut cur_is_space: Option<bool> = None;
        for ch in span.text.chars() {
            let sp = ch.is_whitespace();
            match cur_is_space {
                Some(prev) if prev == sp => buf.push(ch),
                Some(prev) => {
                    tokens.push(WordToken {
                        text: std::mem::take(&mut buf),
                        style: span.style,
                        is_space: prev,
                    });
                    buf.push(ch);
                    cur_is_space = Some(sp);
                }
                None => {
                    buf.push(ch);
                    cur_is_space = Some(sp);
                }
            }
        }
        if let Some(is_space) = cur_is_space {
            if !buf.is_empty() {
                tokens.push(WordToken {
                    text: buf,
                    style: span.style,
                    is_space,
                });
            }
        }
    }
    tokens
}

fn wrap_styled_spans(
    spans: &[StyledSpan],
    first_prefix: &str,
    cont_prefix: &str,
    max_width: usize,
) -> Vec<Line<'static>> {
    let cap = max_width.max(1);
    let tokens = tokenize_spans(spans);

    let mut lines: Vec<Line<'static>> = Vec::new();
    let mut cur_spans: Vec<Span<'static>> = Vec::new();
    let mut is_first_line = true;

    let start_line = |first: bool, buf: &mut Vec<Span<'static>>| -> usize {
        let prefix = if first { first_prefix } else { cont_prefix };
        if !prefix.is_empty() {
            buf.push(Span::styled(prefix.to_owned(), theme::muted_style()));
        }
        UnicodeWidthStr::width(prefix)
    };

    let mut cur_w = start_line(is_first_line, &mut cur_spans);
    let mut line_has_content = false;

    for tok in tokens {
        if tok.is_space && !line_has_content {
            continue;
        }
        let tok_w = UnicodeWidthStr::width(tok.text.as_str());

        if cur_w + tok_w <= cap {
            push_merged_span(&mut cur_spans, tok.text, tok.style);
            cur_w = cur_w.saturating_add(tok_w);
            if !tok.is_space {
                line_has_content = true;
            }
            continue;
        }

        if tok.is_space {
            // Wrap at whitespace boundary cleanly.
            lines.push(Line::from(std::mem::take(&mut cur_spans)));
            is_first_line = false;
            cur_w = start_line(is_first_line, &mut cur_spans);
            line_has_content = false;
            continue;
        }

        // Token does not fit on current line.
        if line_has_content {
            lines.push(Line::from(std::mem::take(&mut cur_spans)));
            is_first_line = false;
            cur_w = start_line(is_first_line, &mut cur_spans);
            line_has_content = false;
        }

        let avail = cap.saturating_sub(cur_w).max(1);
        if tok_w <= avail {
            push_merged_span(&mut cur_spans, tok.text, tok.style);
            cur_w = cur_w.saturating_add(tok_w);
            line_has_content = true;
        } else {
            // Hard-break an overly long word / URL / identifier by unicode-width.
            let chunks = wrap_plain_text_by_width(&tok.text, avail);
            for (idx, chunk) in chunks.into_iter().enumerate() {
                if idx > 0 {
                    lines.push(Line::from(std::mem::take(&mut cur_spans)));
                    is_first_line = false;
                    cur_w = start_line(is_first_line, &mut cur_spans);
                }
                let cw = UnicodeWidthStr::width(chunk.as_str());
                push_merged_span(&mut cur_spans, chunk, tok.style);
                cur_w = cur_w.saturating_add(cw);
                line_has_content = true;
            }
        }
    }

    if line_has_content || !cur_spans.is_empty() {
        lines.push(Line::from(cur_spans));
    }

    lines
}

fn push_merged_span(spans: &mut Vec<Span<'static>>, text: String, style: Style) {
    if let Some(last) = spans.last_mut() {
        if last.style == style {
            last.content.to_mut().push_str(&text);
            return;
        }
    }
    spans.push(Span::styled(text, style));
}
