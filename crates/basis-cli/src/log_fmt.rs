use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::{self, IsTerminal};

use basis_core::{Cell, Provenance};
use basis_runtime::{AuditEntry, AuditOutcomeSummary};

const RULE_WIDTH: usize = 72;
const COMPACT_BODY_MAX_LINES: usize = 6;
const COMPACT_LINE_MAX_CHARS: usize = 108;

/// Rendering options for `basis log`.
#[derive(Debug, Clone, Copy)]
pub struct LogRenderOptions {
    pub color: bool,
    pub full: bool,
}

impl LogRenderOptions {
    /// Detects terminal color capability (honoring `NO_COLOR`).
    #[must_use]
    pub fn detect(full: bool) -> Self {
        let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        let color = !no_color && io::stdout().is_terminal();
        Self { color, full }
    }
}

struct Ansi {
    enabled: bool,
}

impl Ansi {
    const fn new(enabled: bool) -> Self {
        Self { enabled }
    }

    fn wrap(&self, code: &str, text: &str) -> String {
        if self.enabled {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    }

    fn bold(&self, text: &str) -> String {
        self.wrap("1", text)
    }

    fn dim(&self, text: &str) -> String {
        self.wrap("2", text)
    }

    fn cyan(&self, text: &str) -> String {
        self.wrap("36", text)
    }

    fn bold_cyan(&self, text: &str) -> String {
        self.wrap("1;36", text)
    }

    fn green(&self, text: &str) -> String {
        self.wrap("32", text)
    }

    fn bold_green(&self, text: &str) -> String {
        self.wrap("1;32", text)
    }

    fn yellow(&self, text: &str) -> String {
        self.wrap("33", text)
    }

    fn bold_yellow(&self, text: &str) -> String {
        self.wrap("1;33", text)
    }

    fn red(&self, text: &str) -> String {
        self.wrap("31", text)
    }

    fn bold_red(&self, text: &str) -> String {
        self.wrap("1;31", text)
    }
}

/// Formats the `.basis/audit.jsonl` entries into a calm, scannable terminal report.
#[must_use]
pub fn format_audit_log(entries: &[AuditEntry], opts: LogRenderOptions) -> String {
    let a = Ansi::new(opts.color);
    let mut out = String::new();

    if entries.is_empty() {
        let _ = writeln!(out, "{}", a.dim("No audit entries recorded yet."));
        return out;
    }

    let distinct_turns: BTreeSet<u64> = entries.iter().map(|e| e.turn).collect();
    let total_tokens: u64 = entries.iter().map(|e| e.usage.total_tokens()).sum();
    let total_input: u64 = entries
        .iter()
        .map(|e| {
            e.usage
                .input_tokens
                .saturating_add(e.usage.cache_creation_input_tokens)
                .saturating_add(e.usage.cache_read_input_tokens)
        })
        .sum();
    let total_cache_r: u64 = entries
        .iter()
        .map(|e| e.usage.cache_read_input_tokens)
        .sum();
    let total_cents: u64 = entries.iter().map(|e| e.usd_cents).sum();

    let cache_summary = match total_cache_r
        .saturating_mul(100)
        .checked_div(total_input)
        .map(|pct| pct.min(100))
    {
        Some(pct) if total_cache_r > 0 => format!("cache {pct}%"),
        _ => "cache —".to_owned(),
    };

    let turns_label = pluralize(distinct_turns.len(), "turn", "turns");
    let entries_suffix = if entries.len() != distinct_turns.len() {
        format!(" ({} entries)", entries.len())
    } else {
        String::new()
    };

    let _ = writeln!(out, "{}", a.bold_cyan("Basis Audit Trail"));
    let _ = writeln!(
        out,
        "{}",
        a.dim(&format!(
            "{turns_label}{entries_suffix} · {} tok · {cache_summary} · {}",
            format_compact_tokens(total_tokens),
            format_usd_cents(total_cents),
        ))
    );
    let rule = "─".repeat(RULE_WIDTH);
    let _ = writeln!(out, "{}", a.dim(&rule));

    for entry in entries {
        let _ = writeln!(out);
        format_entry(&mut out, entry, &a, opts.full);
    }

    let _ = writeln!(out, "\n{}", a.dim(&rule));
    let mut footer_parts = vec![
        turns_label,
        format!("{} tok", format_compact_tokens(total_tokens)),
    ];
    if total_cache_r > 0 {
        footer_parts.push(format!(
            "{cache_summary} ({} read)",
            format_compact_tokens(total_cache_r)
        ));
    }
    footer_parts.push(format_usd_cents(total_cents));
    let _ = writeln!(
        out,
        "{}  {}",
        a.bold("Total"),
        a.dim(&footer_parts.join(" · "))
    );

    out
}

/// Formats active timeline cells into an aligned provenance table.
#[must_use]
pub fn format_timeline_cells(
    timeline_name: &str,
    cells: &[Cell],
    opts: LogRenderOptions,
) -> String {
    let a = Ansi::new(opts.color);
    let mut out = String::new();

    let _ = writeln!(
        out,
        "\n{}  {} {}",
        a.bold("Cells"),
        a.cyan(timeline_name),
        a.dim(&format!("({})", pluralize(cells.len(), "cell", "cells")))
    );

    if cells.is_empty() {
        let _ = writeln!(out, "  {}", a.dim("(no cells)"));
        return out;
    }

    let mut sorted: Vec<&Cell> = cells.iter().collect();
    sorted.sort_by(|x, y| {
        provenance_sort_rank(x.provenance())
            .cmp(&provenance_sort_rank(y.provenance()))
            .then_with(|| {
                x.key()
                    .unwrap_or("<anonymous>")
                    .cmp(y.key().unwrap_or("<anonymous>"))
            })
            .then_with(|| x.id().cmp(&y.id()))
    });

    let max_key_len = sorted
        .iter()
        .map(|c| c.key().unwrap_or("<anonymous>").len())
        .max()
        .unwrap_or(10)
        .clamp(10, 36);

    for cell in sorted {
        let (glyph, prov_styled) = match cell.provenance() {
            Provenance::Verified => (a.green("●"), a.green("Verified")),
            Provenance::Observed => (a.green("●"), a.cyan("Observed")),
            Provenance::Asserted => (a.dim("◆"), a.dim("Asserted")),
            Provenance::Inferred => (a.dim("·"), a.dim("Inferred")),
            Provenance::Stale => (a.bold_yellow("!"), a.bold_yellow("Stale   ")),
        };
        let key_raw = cell.key().unwrap_or("<anonymous>");
        let key_display = truncate_chars(key_raw, max_key_len);
        let key_pad = " ".repeat(max_key_len.saturating_sub(key_display.chars().count()));
        let id_str = cell.id().to_string();
        let short_id = short_prefix(&id_str, 12);
        let deps = pluralize(cell.depends_on().len(), "dep", "deps");

        let _ = writeln!(
            out,
            "  {glyph} {prov_styled}  {key_display}{key_pad}  {}  {}",
            a.dim(short_id),
            a.dim(&deps)
        );
    }

    out
}

/// Formats the locked-store fallback notice cleanly.
#[must_use]
pub fn format_locked_store_notice(opts: LogRenderOptions) -> String {
    let a = Ansi::new(opts.color);
    format!(
        "\n{}\n",
        a.dim("· .basis/meta.redb is locked by an active Basis session — showing audit trail only.")
    )
}

fn format_entry(out: &mut String, entry: &AuditEntry, a: &Ansi, full: bool) {
    let (icon, badge) = match &entry.outcome {
        AuditOutcomeSummary::Continue => (a.dim("●"), a.dim("continue")),
        AuditOutcomeSummary::Reply { .. } => (a.bold_cyan("◆"), a.bold_cyan("reply")),
        AuditOutcomeSummary::Done { .. } => (a.bold_green("✓"), a.bold_green("done")),
        AuditOutcomeSummary::ApprovalRequired { .. } => {
            (a.bold_yellow("▲"), a.bold_yellow("approval"))
        }
        AuditOutcomeSummary::Error { .. } => (a.bold_red("✗"), a.bold_red("error")),
    };

    let mut telemetry = vec![format!(
        "{} tok",
        format_compact_tokens(entry.usage.total_tokens())
    )];
    if entry.usage.cache_creation_input_tokens > 0 {
        telemetry.push(format!(
            "+{} cw",
            format_compact_tokens(entry.usage.cache_creation_input_tokens)
        ));
    }
    if entry.usage.cache_read_input_tokens > 0 {
        telemetry.push(format!(
            "{} cr",
            format_compact_tokens(entry.usage.cache_read_input_tokens)
        ));
    }
    telemetry.push(format_usd_cents(entry.usd_cents));
    let abnormal_stop = entry
        .stop_reason
        .as_deref()
        .filter(|sr| *sr != "end_turn")
        .map(|sr| format!(" · {}", a.bold_yellow(&format!("stop={sr}"))))
        .unwrap_or_default();

    let turn_label = a.bold(&format!("Turn {}", entry.turn));
    let timeline_label = a.dim(&entry.timeline);
    let right_meta = a.dim(&telemetry.join(" · "));

    let _ = writeln!(
        out,
        "{icon} {turn_label}  {timeline_label}  {badge}   {right_meta}{abnormal_stop}"
    );

    let rail_s = a.dim("│");

    if full {
        let vp_hex = entry.viewport_hash.to_hex();
        let vp_short = short_prefix(&vp_hex, 12);
        let stop_meta = entry
            .stop_reason
            .as_deref()
            .map(|sr| format!(" · stop={sr}"))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "{rail_s}  {}",
            a.dim(&format!(
                "pin={} · viewport={vp_short}{stop_meta}",
                entry.snapshot_pin
            ))
        );
    }

    if entry.syscalls.is_empty() {
        let _ = writeln!(out, "{rail_s}  {}", a.dim("· (no syscalls)"));
    } else {
        for rec in &entry.syscalls {
            let name_padded = format!("{:<9}", rec.name);
            let detail = if full {
                rec.detail.clone()
            } else {
                compact_syscall_detail(&rec.name, &rec.detail)
            };
            let _ = writeln!(
                out,
                "{rail_s}  {} {} {}",
                a.dim("·"),
                a.cyan(&name_padded),
                detail
            );
        }
    }

    match &entry.outcome {
        AuditOutcomeSummary::Continue => {}
        AuditOutcomeSummary::Reply { messages } => {
            let joined = messages.join("\n\n");
            render_body_block(out, &rail_s, &a.cyan("┃"), &joined, a, full, false);
        }
        AuditOutcomeSummary::Done { summary, cell_id } => {
            render_body_block(out, &rail_s, &a.green("┃"), summary, a, full, false);
            if full {
                let _ = writeln!(
                    out,
                    "{rail_s}  {}",
                    a.dim(&format!("cell {}", short_prefix(&cell_id.to_string(), 12)))
                );
            }
        }
        AuditOutcomeSummary::ApprovalRequired { action } => {
            let _ = writeln!(
                out,
                "{rail_s}  {} {}",
                a.yellow("┃"),
                a.yellow(&format!("awaiting approval for `{action}`"))
            );
        }
        AuditOutcomeSummary::Error { message } => {
            render_body_block(out, &rail_s, &a.red("┃"), message, a, full, true);
        }
    }
}

fn render_body_block(
    out: &mut String,
    rail_s: &str,
    bar: &str,
    text: &str,
    a: &Ansi,
    full: bool,
    is_error: bool,
) {
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() {
        return;
    }
    let _ = writeln!(out, "{rail_s}");
    let limit = if full {
        lines.len()
    } else {
        COMPACT_BODY_MAX_LINES
    };
    for line in lines.iter().take(limit) {
        let rendered = if full {
            (*line).to_owned()
        } else {
            truncate_chars(line, COMPACT_LINE_MAX_CHARS)
        };
        if is_error {
            let _ = writeln!(out, "{rail_s}  {bar} {}", a.red(&rendered));
        } else {
            let _ = writeln!(out, "{rail_s}  {bar} {rendered}");
        }
    }
    if !full && lines.len() > limit {
        let extra = lines.len() - limit;
        let _ = writeln!(
            out,
            "{rail_s}  {bar} {}",
            a.dim(&format!(
                "… (+{} — run `basis log --full` to expand)",
                pluralize(extra, "line", "lines")
            ))
        );
    }
}

fn compact_syscall_detail(name: &str, detail: &str) -> String {
    let cleaned = detail.replace('\n', " ");
    let shortened = if name == "query" {
        shorten_long_hex_runs(&cleaned)
    } else {
        cleaned
    };
    truncate_chars(&shortened, 84)
}

fn shorten_long_hex_runs(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        if run.len() >= 32 {
            out.push_str(&run[..12]);
            out.push('…');
        } else {
            out.push_str(run);
        }
        run.clear();
    };
    for ch in input.chars() {
        if ch.is_ascii_hexdigit() {
            run.push(ch);
        } else {
            flush(&mut run, &mut out);
            if !(ch == '…' && out.ends_with('…')) {
                out.push(ch);
            }
        }
    }
    flush(&mut run, &mut out);
    out
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn short_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        s
    } else {
        let mut end = max_bytes;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        &s[..end]
    }
}

fn format_compact_tokens(tokens: u64) -> String {
    if tokens >= 1_000_000 {
        format!("{:.1}M", tokens as f64 / 1_000_000.0)
    } else if tokens >= 1_000 {
        format!("{:.1}k", tokens as f64 / 1_000.0)
    } else {
        tokens.to_string()
    }
}

fn format_usd_cents(cents: u64) -> String {
    format!("${}.{:02}", cents / 100, cents % 100)
}

fn pluralize(n: usize, singular: &str, plural: &str) -> String {
    if n == 1 {
        format!("{n} {singular}")
    } else {
        format!("{n} {plural}")
    }
}

const fn provenance_sort_rank(p: Provenance) -> u8 {
    match p {
        Provenance::Stale => 0,
        Provenance::Verified => 1,
        Provenance::Observed => 2,
        Provenance::Asserted => 3,
        Provenance::Inferred => 4,
    }
}
