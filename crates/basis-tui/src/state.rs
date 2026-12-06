//! Pure headless TUI state machine decoupled from terminal I/O so layout, key handling,
//! responsive rail collapse, and inline approval gates are 100% testable with `TestBackend`.

use basis_core::Provenance;
use basis_runtime::{RuntimeEvent, StepOutcome, ViewportSummary};
use basis_vm::SyscallRecord;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use tokio::sync::oneshot;

use crate::composer::Composer;

/// Terminal width threshold below which the right metadata rail collapses automatically.
pub const RAIL_COLLAPSE_WIDTH: u16 = 100;

/// Expanded pinned lens entry displayed inline when the user invokes `/pins` or `Ctrl+P`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlinePinEntry {
    pub key: String,
    pub provenance: Provenance,
    pub estimated_tokens: usize,
    pub content: String,
}

/// Items rendered chronologically in the left main stream column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamItem {
    UserPrompt(String),
    SyscallLine(String),
    AgentMarkdown { text: String, is_done: bool },
    InlineCode {
        title: String,
        lang: Option<String>,
        code: String,
    },
    InlinePins(Vec<InlinePinEntry>),
    SystemNotice(String),
    ErrorNotice(String),
}

/// Active human approval prompt rendered inline in the main stream column.
#[derive(Debug)]
pub struct PendingUiApproval {
    pub action: String,
    pub args: serde_json::Value,
    pub reply_tx: Option<oneshot::Sender<bool>>,
}

/// High-level command produced by [`AppState::handle_key`] for the async runner loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiAction {
    None,
    SubmitPrompt(String),
    InspectPins,
    Unpin(String),
    InspectLuau,
    EnterReadonly,
    Quit,
}

/// Complete client-side TUI state.
#[derive(Debug)]
pub struct AppState {
    pub stream: Vec<StreamItem>,
    pub summary: ViewportSummary,
    pub pending_approval: Option<PendingUiApproval>,
    pub show_rail: bool,
    /// Lines scrolled UP from the bottom of the stream (`0` = pinned to bottom).
    pub scroll_from_bottom: u16,
    pub is_thinking: bool,
    pub composer: Composer,
    pub last_luau: Option<(u64, String, Vec<SyscallRecord>)>,
    pub should_quit: bool,
}

impl Default for AppState {
    fn default() -> Self {
        Self::new(ViewportSummary {
            timeline: "main".to_owned(),
            readonly: false,
            turn: 0,
            total_usd_cents: 0,
            cache_hit_pct: None,
            remaining_tokens: 500_000,
            pinned_tokens: 0,
            viewport_token_budget: 32_000,
            is_overflow: false,
            pins: Vec::new(),
        })
    }
}

impl AppState {
    #[must_use]
    pub fn new(initial_summary: ViewportSummary) -> Self {
        Self {
            stream: Vec::new(),
            summary: initial_summary,
            pending_approval: None,
            show_rail: true,
            scroll_from_bottom: 0,
            is_thinking: false,
            composer: Composer::new(),
            last_luau: None,
            should_quit: false,
        }
    }

    /// Returns `true` when the right metadata rail should be rendered at `term_width`.
    ///
    /// Respects both the manual `Ctrl+B` toggle and automatic responsive collapse under 100 cols.
    #[must_use]
    pub const fn rail_visible(&self, term_width: u16) -> bool {
        self.show_rail && term_width >= RAIL_COLLAPSE_WIDTH
    }

    pub fn push_item(&mut self, item: StreamItem) {
        self.stream.push(item);
        self.scroll_from_bottom = 0;
    }

    pub fn scroll_up(&mut self, lines: u16) {
        self.scroll_from_bottom = self.scroll_from_bottom.saturating_add(lines);
    }

    pub fn scroll_down(&mut self, lines: u16) {
        self.scroll_from_bottom = self.scroll_from_bottom.saturating_sub(lines);
    }

    /// Applies an incoming [`RuntimeEvent`] from the decoupled kernel event channel.
    pub fn apply_runtime_event(&mut self, event: RuntimeEvent) {
        match event {
            RuntimeEvent::TurnStarted { turn, timeline } => {
                self.is_thinking = true;
                self.summary.turn = turn;
                self.summary.timeline = timeline;
            }
            RuntimeEvent::SyscallCompleted(rec) => {
                if let Some(line) = format_compact_syscall(&rec) {
                    self.push_item(StreamItem::SyscallLine(line));
                }
            }
            RuntimeEvent::ViewportUpdated(summary) => {
                self.summary = summary;
            }
            RuntimeEvent::ApprovalRequested {
                action,
                args,
                reply_tx,
            } => {
                self.is_thinking = false;
                self.pending_approval = Some(PendingUiApproval {
                    action,
                    args,
                    reply_tx: Some(reply_tx),
                });
                self.scroll_from_bottom = 0;
            }
            RuntimeEvent::TurnFinished {
                outcome,
                remaining_budget,
                ..
            } => {
                self.summary.remaining_tokens = remaining_budget.remaining_tokens();
                self.summary.total_usd_cents = remaining_budget.spent_usd_cents();
                match *outcome {
                    StepOutcome::Reply {
                        messages,
                        audit_entry,
                        ..
                    } => {
                        self.is_thinking = false;
                        if let Some(script) = audit_entry.script {
                            self.last_luau = Some((audit_entry.turn, script, audit_entry.syscalls));
                        }
                        for msg in messages {
                            self.push_item(StreamItem::AgentMarkdown {
                                text: msg,
                                is_done: false,
                            });
                        }
                    }
                    StepOutcome::Done {
                        summary,
                        audit_entry,
                        ..
                    } => {
                        self.is_thinking = false;
                        if let Some(script) = audit_entry.script {
                            self.last_luau = Some((audit_entry.turn, script, audit_entry.syscalls));
                        }
                        self.push_item(StreamItem::AgentMarkdown {
                            text: summary,
                            is_done: true,
                        });
                    }
                    StepOutcome::Continue { audit_entry, .. } => {
                        if let Some(script) = audit_entry.script {
                            self.last_luau = Some((audit_entry.turn, script, audit_entry.syscalls));
                        }
                    }
                    StepOutcome::ApprovalRequired {
                        action,
                        args,
                        audit_entry,
                        ..
                    } => {
                        self.is_thinking = false;
                        if let Some(script) = audit_entry.script {
                            self.last_luau = Some((audit_entry.turn, script, audit_entry.syscalls));
                        }
                        self.pending_approval = Some(PendingUiApproval {
                            action,
                            args,
                            reply_tx: None,
                        });
                    }
                }
            }
            RuntimeEvent::TurnError(msg) => {
                self.is_thinking = false;
                self.push_item(StreamItem::ErrorNotice(msg));
            }
        }
    }

    /// Processes a terminal key event and returns any [`UiAction`] to dispatch to the kernel.
    pub fn handle_key(&mut self, key: KeyEvent) -> UiAction {
        // Global shortcuts always available.
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            match key.code {
                KeyCode::Char('c') => {
                    self.should_quit = true;
                    return UiAction::Quit;
                }
                KeyCode::Char('b') => {
                    self.show_rail = !self.show_rail;
                    return UiAction::None;
                }
                KeyCode::Char('p') if self.pending_approval.is_none() => {
                    return UiAction::InspectPins;
                }
                KeyCode::Char('l') if self.pending_approval.is_none() => {
                    return UiAction::InspectLuau;
                }
                KeyCode::Char('d') if self.composer.is_empty() && self.pending_approval.is_none() =>
                {
                    self.should_quit = true;
                    return UiAction::Quit;
                }
                _ => {}
            }
        }

        // Scroll navigation.
        match key.code {
            KeyCode::PageUp => {
                self.scroll_up(8);
                return UiAction::None;
            }
            KeyCode::PageDown => {
                self.scroll_down(8);
                return UiAction::None;
            }
            _ => {}
        }

        // Inline Approval Gate captures [y/n] before the composer.
        if self.pending_approval.is_some() {
            match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    if let Some(pending) = self.pending_approval.take() {
                        if let Some(tx) = pending.reply_tx {
                            let _ = tx.send(true);
                        }
                        self.is_thinking = true;
                        self.push_item(StreamItem::SystemNotice(format!(
                            "Approved `{}`",
                            pending.action
                        )));
                    }
                    return UiAction::None;
                }
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                    if let Some(pending) = self.pending_approval.take() {
                        if let Some(tx) = pending.reply_tx {
                            let _ = tx.send(false);
                        }
                        self.push_item(StreamItem::SystemNotice(format!(
                            "Denied `{}`",
                            pending.action
                        )));
                    }
                    return UiAction::None;
                }
                _ => return UiAction::None,
            }
        }

        // Composer input handling.
        match key.code {
            KeyCode::Enter => {
                let Some(input) = self.composer.take_submission() else {
                    return UiAction::None;
                };
                self.parse_submission(input)
            }
            KeyCode::Backspace => {
                self.composer.backspace();
                UiAction::None
            }
            KeyCode::Delete => {
                self.composer.delete();
                UiAction::None
            }
            KeyCode::Left => {
                self.composer.move_left();
                UiAction::None
            }
            KeyCode::Right => {
                self.composer.move_right();
                UiAction::None
            }
            KeyCode::Home => {
                self.composer.move_home();
                UiAction::None
            }
            KeyCode::End => {
                self.composer.move_end();
                UiAction::None
            }
            KeyCode::Up => {
                self.composer.history_prev();
                UiAction::None
            }
            KeyCode::Down => {
                self.composer.history_next();
                UiAction::None
            }
            KeyCode::Char(c)
                if !key.modifiers.contains(KeyModifiers::CONTROL)
                    && !key.modifiers.contains(KeyModifiers::ALT) =>
            {
                self.composer.insert_char(c);
                UiAction::None
            }
            _ => UiAction::None,
        }
    }

    fn parse_submission(&mut self, input: String) -> UiAction {
        if input == "/quit" || input == "/exit" {
            self.should_quit = true;
            return UiAction::Quit;
        }
        if input == "/pins" {
            return UiAction::InspectPins;
        }
        if let Some(rest) = input.strip_prefix("/unpin") {
            let target = rest.trim();
            if target.is_empty() {
                self.push_item(StreamItem::SystemNotice(
                    "Usage: /unpin <key-or-cell-id>".to_owned(),
                ));
                return UiAction::None;
            }
            return UiAction::Unpin(target.to_owned());
        }
        if input == "/luau" {
            return UiAction::InspectLuau;
        }
        if input == "/readonly" {
            return UiAction::EnterReadonly;
        }

        if self.is_thinking {
            self.push_item(StreamItem::SystemNotice(
                "Wait for the active turn to finish before sending another prompt.".to_owned(),
            ));
            return UiAction::None;
        }

        self.push_item(StreamItem::UserPrompt(input.clone()));
        self.is_thinking = true;
        UiAction::SubmitPrompt(input)
    }

    /// Formats the cached last Luau turn (script + syscall trace) inline into the stream.
    pub fn push_luau_inspection(&mut self, turn: u64, script: String, syscalls: &[SyscallRecord]) {
        let mut block = script;
        if !syscalls.is_empty() {
            block.push_str("\n\n-- Syscall trace:\n");
            for rec in syscalls {
                block.push_str(&format!("-- · {} {}\n", rec.name, rec.detail));
            }
        }
        self.push_item(StreamItem::InlineCode {
            title: format!("turn {turn} luau"),
            lang: Some("lua".to_owned()),
            code: block,
        });
    }
}

/// Formats a [`SyscallRecord`] into a quiet 1-line collapsed summary (or `None` to suppress
/// redundant `reply` / `done` lines that render directly as Markdown prose).
#[must_use]
pub fn format_compact_syscall(rec: &SyscallRecord) -> Option<String> {
    match rec.name.as_str() {
        "reply" | "done" => None,
        "act" => Some(format!("· {}", rec.detail)),
        _ => {
            if rec.detail.is_empty() {
                Some(format!("· {}", rec.name))
            } else {
                Some(format!("· {} {}", rec.name, rec.detail))
            }
        }
    }
}

/// Formats a token count compactly (`500` -> `"500"`, `1_400` -> `"1.4k"`, `32_000` -> `"32k"`,
/// `494_000` -> `"494k"`, `1_200_000` -> `"1.2m"`).
#[must_use]
pub fn format_compact_tokens(tokens: u64) -> String {
    if tokens >= 1_000_000 {
        let tenths = (tokens.saturating_mul(10)) / 1_000_000;
        if tenths.is_multiple_of(10) {
            format!("{}m", tenths / 10)
        } else {
            format!("{}.{}m", tenths / 10, tenths % 10)
        }
    } else if tokens >= 10_000 {
        format!("{}k", tokens / 1_000)
    } else if tokens >= 1_000 {
        let tenths = tokens / 100;
        if tenths.is_multiple_of(10) {
            format!("{}k", tenths / 10)
        } else {
            format!("{}.{}k", tenths / 10, tenths % 10)
        }
    } else {
        tokens.to_string()
    }
}

/// Formats integer cents as USD (`5` -> `"$0.05"`, `125` -> `"$1.25"`).
#[must_use]
pub fn format_usd_cents(cents: u64) -> String {
    format!("${}.{:02}", cents / 100, cents % 100)
}
