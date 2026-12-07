//! Calm, 2-column ambient terminal workbench over the Layer 0 Basis cognitive kernel.

pub mod composer;
pub mod markdown;
pub mod runner;
pub mod state;
pub mod theme;
pub mod ui;

pub use composer::Composer;
pub use markdown::{render_code_block, render_markdown};
pub use runner::{dispatch_local_action, run_tui, trigger_panic_hook_test};
pub use state::{
    format_compact_syscall, format_compact_tokens, format_usd_cents, AppState, InlinePinEntry,
    PendingUiApproval, StreamItem, UiAction, RAIL_COLLAPSE_WIDTH,
};
pub use ui::render_app;
