//! Read–Eval–Render runtime loop, prompt-cached Anthropic Messages client,
//! Viewport renderer with Overflow Manifest, and audit logging for Basis.

pub mod audit;
pub mod error;
pub mod events;
pub mod llm;
pub mod projection;
pub mod runtime;
pub mod viewport;

pub use audit::{AuditEntry, AuditLog, AuditOutcomeSummary};
pub use error::RuntimeError;
pub use events::{PinnedLensSummary, RuntimeEvent, ViewportSummary};
pub use llm::anthropic::{
    AnthropicClient, ANTHROPIC_API_VERSION, ANTHROPIC_DEFAULT_BASE_URL, OAUTH_API_BETA_HEADER,
};
pub use llm::{
    extract_luau_block, extract_luau_block_from_response, LlmClient, LlmResponse, TokenUsage,
};
pub use projection::{
    format_projected_slice, load_projection_rules, match_projection_rules, parse_projection_rule,
    ProjectionFrontmatter, ProjectionRule, TurnSignals, DEFAULT_MAX_PROJECTION_BYTES,
};
pub use runtime::{
    default_interactive_capabilities, readonly_capabilities, BasisRuntime, RuntimeConfig,
    StepOutcome,
};
pub use viewport::{
    estimate_tokens, render_viewport, render_viewport_with_cell_threshold, DynamicTurnInput,
    RenderedViewport, ShellNetworkState, ViewportState, DEFAULT_MAX_PINNED_CELL_TOKENS,
    STATIC_SYSTEM_PROMPT,
};
