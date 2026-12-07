//! Interactive terminal runner with strict raw-mode hygiene, panic hook restoration,
//! and decoupled background execution of [`BasisRuntime`].

use std::io::{self, Stdout};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use basis_runtime::{
    readonly_capabilities, BasisRuntime, LlmClient, RuntimeEvent, StepOutcome, ViewportSummary,
};
use basis_vm::SyscallRecord;
use crossterm::event::{self, Event, KeyEventKind, MouseEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use tokio::sync::mpsc;

use crate::state::{AppState, InlinePinEntry, StreamItem, UiAction};
use crate::ui::render_app;

enum LocalCommand {
    InspectPins,
    Unpin(String),
    InspectLuau,
    EnterReadonly,
}

enum KernelCommand {
    SubmitPrompt(String),
    Local(LocalCommand),
    Shutdown,
}

enum InternalEvent {
    Kernel(RuntimeEvent),
    PinsExpanded(Vec<InlinePinEntry>),
    LuauExpanded(Option<(u64, String, Vec<SyscallRecord>)>),
    Notice(String),
    Error(String),
    Summary(ViewportSummary),
}

/// RAII guard guaranteeing raw mode and alternate screen are always restored on exit or unwind.
struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl TerminalGuard {
    fn enter() -> Result<Self, String> {
        install_panic_hook();
        enable_raw_mode().map_err(|e| format!("failed to enable raw mode: {e}"))?;
        let mut stdout = io::stdout();
        if let Err(e) = execute!(stdout, EnterAlternateScreen) {
            let _ = disable_raw_mode();
            return Err(format!("failed to enter alternate screen: {e}"));
        }
        let backend = CrosstermBackend::new(stdout);
        let terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(e) => {
                let _ = restore_terminal_best_effort();
                return Err(format!("failed to create ratatui terminal: {e}"));
            }
        };
        Ok(Self { terminal })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = restore_terminal_best_effort();
    }
}

fn restore_terminal_best_effort() -> io::Result<()> {
    let _ = disable_raw_mode();
    let mut stdout = io::stdout();
    let _ = execute!(stdout, LeaveAlternateScreen, crossterm::cursor::Show);
    Ok(())
}

fn install_panic_hook() {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = restore_terminal_best_effort();
        prev(info);
    }));
}

/// Enters raw mode and the alternate screen via [`TerminalGuard`], then triggers an
/// intentional unwind through the installed panic hook to verify terminal restoration
/// in end-to-end PTY tests.
pub fn trigger_panic_hook_test() -> Result<(), String> {
    let _guard = TerminalGuard::enter()?;
    std::panic::panic_any("intentional test panic for PTY restoration verification");
}

fn execute_local_command<L: LlmClient + 'static>(
    runtime: &mut BasisRuntime<L>,
    cmd: LocalCommand,
) -> Vec<InternalEvent> {
    match cmd {
        LocalCommand::InspectPins => match runtime.expanded_pinned_lenses() {
            Ok(items) => {
                let entries = items
                    .into_iter()
                    .map(|(key, cell, content, estimated_tokens)| InlinePinEntry {
                        key,
                        provenance: cell.provenance(),
                        estimated_tokens,
                        content,
                    })
                    .collect();
                vec![InternalEvent::PinsExpanded(entries)]
            }
            Err(err) => vec![InternalEvent::Error(err.to_string())],
        },
        LocalCommand::Unpin(target) => match runtime.unpin_by_key_or_id(&target) {
            Ok(true) => {
                let mut events = vec![InternalEvent::Notice(format!("Unpinned '{target}'"))];
                if let Ok(summary) = runtime.viewport_summary() {
                    events.push(InternalEvent::Summary(summary));
                }
                events
            }
            Ok(false) => vec![InternalEvent::Notice(format!(
                "No active pin matched '{target}'"
            ))],
            Err(err) => vec![InternalEvent::Error(err.to_string())],
        },
        LocalCommand::InspectLuau => match runtime.last_turn_script_and_syscalls() {
            Ok(data) => vec![InternalEvent::LuauExpanded(data)],
            Err(err) => vec![InternalEvent::Error(err.to_string())],
        },
        LocalCommand::EnterReadonly => {
            let ro_caps = readonly_capabilities();
            let active_caps = runtime.store().active_timeline().capabilities();
            let already_ro = !active_caps.act_verbs.iter().any(|v| v != "read_file")
                && active_caps.oracles.is_empty();
            if already_ro {
                vec![InternalEvent::Notice(
                    "Active timeline is already readonly.".to_owned(),
                )]
            } else {
                let stamp = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis())
                    .unwrap_or(0);
                let name = format!("readonly-{stamp}");
                match runtime.enter_attenuated_session(&name, &ro_caps) {
                    Ok(()) => {
                        let mut events = vec![InternalEvent::Notice(format!(
                            "Attenuated active timeline to readonly ({name})."
                        ))];
                        if let Ok(summary) = runtime.viewport_summary() {
                            events.push(InternalEvent::Summary(summary));
                        }
                        events
                    }
                    Err(err) => vec![InternalEvent::Error(err.to_string())],
                }
            }
        }
    }
}

fn apply_internal_event(state: &mut AppState, event: InternalEvent) {
    match event {
        InternalEvent::Kernel(rt_ev) => state.apply_runtime_event(rt_ev),
        InternalEvent::PinsExpanded(entries) => {
            state.push_item(StreamItem::InlinePins(entries));
        }
        InternalEvent::LuauExpanded(Some((turn, script, syscalls))) => {
            state.last_luau = Some((turn, script.clone(), syscalls.clone()));
            state.push_luau_inspection(turn, script, &syscalls);
        }
        InternalEvent::LuauExpanded(None) => {
            state.push_item(StreamItem::SystemNotice(
                "No Luau turns recorded yet.".to_owned(),
            ));
        }
        InternalEvent::Notice(msg) => {
            state.push_item(StreamItem::SystemNotice(msg));
        }
        InternalEvent::Error(msg) => {
            state.is_thinking = false;
            state.push_item(StreamItem::ErrorNotice(msg));
        }
        InternalEvent::Summary(summary) => {
            state.summary = summary;
        }
    }
}

/// Dispatches a local (non-LLM) [`UiAction`] produced by [`AppState::handle_key`] directly
/// against `runtime` and applies the resulting events to `state`.
///
/// Shares the exact command-execution and event-application path used by [`run_tui`].
/// Returns `true` if `action` was handled locally, or `false` for `UiAction::None`,
/// `UiAction::SubmitPrompt`, or `UiAction::Quit`.
pub fn dispatch_local_action<L: LlmClient + 'static>(
    runtime: &mut BasisRuntime<L>,
    state: &mut AppState,
    action: UiAction,
) -> bool {
    let local_cmd = match action {
        UiAction::InspectPins => LocalCommand::InspectPins,
        UiAction::Unpin(target) => LocalCommand::Unpin(target),
        UiAction::InspectLuau => {
            if let Some((turn, script, syscalls)) = state.last_luau.clone() {
                state.push_luau_inspection(turn, script, &syscalls);
                return true;
            }
            LocalCommand::InspectLuau
        }
        UiAction::EnterReadonly => LocalCommand::EnterReadonly,
        UiAction::None | UiAction::SubmitPrompt(_) | UiAction::Quit => return false,
    };

    for event in execute_local_command(runtime, local_cmd) {
        apply_internal_event(state, event);
    }
    true
}

/// Launches the calm 2-column ambient TUI over an initialized [`BasisRuntime`].
///
/// The runtime runs on a background Tokio task communicating solely via channels so the
/// terminal stays responsive during LLM calls, scrolling, `Ctrl+B` toggles, and inline
/// `[y/N]` approval gates.
pub async fn run_tui<L: LlmClient + 'static>(mut runtime: BasisRuntime<L>) -> Result<(), String> {
    let initial_summary = runtime
        .viewport_summary()
        .map_err(|e| format!("failed to build initial viewport summary: {e}"))?;
    let initial_luau = runtime.last_turn_script_and_syscalls().ok().flatten();

    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<KernelCommand>();
    let (ui_tx, mut ui_rx) = mpsc::unbounded_channel::<InternalEvent>();
    let (rt_tx, mut rt_rx) = mpsc::unbounded_channel::<RuntimeEvent>();

    runtime.set_event_sender(Some(rt_tx));

    // Forward RuntimeEvent -> InternalEvent::Kernel so the UI loop consumes a single channel.
    let ui_tx_fwd = ui_tx.clone();
    let forwarder = tokio::spawn(async move {
        while let Some(ev) = rt_rx.recv().await {
            if ui_tx_fwd.send(InternalEvent::Kernel(ev)).is_err() {
                break;
            }
        }
    });

    // Background kernel task owning BasisRuntime.
    let ui_tx_worker = ui_tx.clone();
    let kernel_task = tokio::spawn(async move {
        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                KernelCommand::SubmitPrompt(prompt) => {
                    if let Err(err) = runtime.submit_user_message(&prompt) {
                        let _ = ui_tx_worker.send(InternalEvent::Error(err.to_string()));
                        continue;
                    }
                    while let Ok(StepOutcome::Continue { .. }) = runtime.step_turn().await {}
                }
                KernelCommand::Local(local_cmd) => {
                    for event in execute_local_command(&mut runtime, local_cmd) {
                        let _ = ui_tx_worker.send(event);
                    }
                }
                KernelCommand::Shutdown => break,
            }
        }
    });

    let mut guard = TerminalGuard::enter()?;
    let mut state = AppState::new(initial_summary);
    state.last_luau = initial_luau;

    let result = loop {
        if let Err(e) = guard.terminal.draw(|frame| render_app(frame, &state)) {
            break Err(format!("terminal draw failed: {e}"));
        }

        // Drain all pending kernel/internal events without blocking.
        while let Ok(ev) = ui_rx.try_recv() {
            apply_internal_event(&mut state, ev);
        }

        // Poll crossterm events with a short tick so incoming kernel events render promptly.
        match event::poll(Duration::from_millis(25)) {
            Ok(true) => match event::read() {
                Ok(Event::Key(key)) if key.kind == KeyEventKind::Press => {
                    let action = state.handle_key(key);
                    match action {
                        UiAction::None => {}
                        UiAction::SubmitPrompt(prompt) => {
                            let _ = cmd_tx.send(KernelCommand::SubmitPrompt(prompt));
                        }
                        UiAction::InspectPins => {
                            let _ = cmd_tx.send(KernelCommand::Local(LocalCommand::InspectPins));
                        }
                        UiAction::Unpin(target) => {
                            let _ = cmd_tx.send(KernelCommand::Local(LocalCommand::Unpin(target)));
                        }
                        UiAction::InspectLuau => {
                            if let Some((turn, script, syscalls)) = state.last_luau.clone() {
                                state.push_luau_inspection(turn, script, &syscalls);
                            } else {
                                let _ =
                                    cmd_tx.send(KernelCommand::Local(LocalCommand::InspectLuau));
                            }
                        }
                        UiAction::EnterReadonly => {
                            let _ = cmd_tx.send(KernelCommand::Local(LocalCommand::EnterReadonly));
                        }
                        UiAction::Quit => break Ok(()),
                    }
                }
                Ok(Event::Mouse(mouse)) => match mouse.kind {
                    MouseEventKind::ScrollUp => state.scroll_up(3),
                    MouseEventKind::ScrollDown => state.scroll_down(3),
                    _ => {}
                },
                Ok(_) => {}
                Err(e) => break Err(format!("terminal event read error: {e}")),
            },
            Ok(false) => {
                // Yield briefly to Tokio so background kernel tasks progress smoothly.
                tokio::task::yield_now().await;
            }
            Err(e) => break Err(format!("terminal event poll error: {e}")),
        }

        if state.should_quit {
            break Ok(());
        }
    };

    drop(guard);
    let _ = cmd_tx.send(KernelCommand::Shutdown);
    drop(cmd_tx);
    forwarder.abort();
    kernel_task.abort();

    result
}
