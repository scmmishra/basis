pub mod anthropic;

use std::future::Future;
use std::pin::Pin;

use serde::{Deserialize, Serialize};

use crate::viewport::RenderedViewport;
use crate::RuntimeError;

/// Token usage returned by an LLM turn, including Anthropic prompt-cache counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    #[serde(default)]
    pub input_tokens: u64,
    #[serde(default)]
    pub output_tokens: u64,
    #[serde(default)]
    pub cache_creation_input_tokens: u64,
    #[serde(default)]
    pub cache_read_input_tokens: u64,
}

impl TokenUsage {
    /// Total tokens processed across uncached input, cache writes, cache reads, and output.
    #[must_use]
    pub const fn total_tokens(&self) -> u64 {
        self.input_tokens
            .saturating_add(self.output_tokens)
            .saturating_add(self.cache_creation_input_tokens)
            .saturating_add(self.cache_read_input_tokens)
    }

    /// Estimates cost in whole USD cents (ceiling rounded when non-zero) for Claude models.
    #[must_use]
    pub fn estimate_usd_cents(&self, model: &str) -> u64 {
        // Pricing in micro-dollars per token (1e-6 USD / token = $1 / 1M tokens):
        // - Opus:   $15 / $75 / $18.75 / $1.50 per MTok -> (1500, 7500, 1875, 150) hundredths of micro-dollars
        // - Haiku:  $0.80 / $4 / $1 / $0.08 per MTok    -> (80, 400, 100, 8)
        // - Sonnet: $3 / $15 / $3.75 / $0.30 per MTok   -> (300, 1500, 375, 30)
        // Unit: 1e-8 USD per token; 1 cent = 1e6 units (0.01 USD / 1e-8 USD = 1_000_000).
        let lower = model.to_ascii_lowercase();
        let (in_rate, out_rate, cache_w_rate, cache_r_rate): (u128, u128, u128, u128) =
            if lower.contains("opus") {
                (1500, 7500, 1875, 150)
            } else if lower.contains("haiku") {
                (80, 400, 100, 8)
            } else {
                (300, 1500, 375, 30)
            };

        let units = (self.input_tokens as u128).saturating_mul(in_rate)
            .saturating_add((self.output_tokens as u128).saturating_mul(out_rate))
            .saturating_add((self.cache_creation_input_tokens as u128).saturating_mul(cache_w_rate))
            .saturating_add((self.cache_read_input_tokens as u128).saturating_mul(cache_r_rate));

        if units == 0 {
            return 0;
        }
        // Round up to nearest whole cent so non-zero spend is never silently 0 cents when significant,
        // or standard ceiling: ceil(units / 1_000_000).
        let cents = units.saturating_add(999_999) / 1_000_000;
        u64::try_from(cents).unwrap_or(u64::MAX)
    }
}

/// Raw assistant text + usage returned by an [`LlmClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmResponse {
    pub raw_text: String,
    pub usage: TokenUsage,
    pub model: String,
}

/// Async LLM provider abstraction implemented by [`anthropic::AnthropicClient`] and test mocks.
pub trait LlmClient: Send + Sync {
    fn model(&self) -> &str;

    fn complete<'a>(
        &'a self,
        viewport: &'a RenderedViewport,
    ) -> Pin<Box<dyn Future<Output = Result<LlmResponse, RuntimeError>> + Send + 'a>>;
}

/// Extracts the single fenced ```lua (or ```luau) code block from an assistant response.
///
/// Fails with [`RuntimeError::ProtocolError`] if zero or more than one Luau code blocks
/// are present so the runtime can inject a compact self-correction into the next turn.
pub fn extract_luau_block(response: &str) -> Result<String, RuntimeError> {
    let mut blocks: Vec<String> = Vec::new();
    let mut in_lua_block = false;
    let mut current = Vec::<&str>::new();

    for line in response.lines() {
        let trimmed = line.trim();
        if !in_lua_block {
            if let Some(after_ticks) = trimmed.strip_prefix("```") {
                let lang = after_ticks.trim().to_ascii_lowercase();
                if lang == "lua" || lang == "luau" {
                    in_lua_block = true;
                    current.clear();
                }
            }
        } else if trimmed == "```" {
            blocks.push(current.join("\n"));
            current.clear();
            in_lua_block = false;
        } else {
            current.push(line);
        }
    }

    if in_lua_block {
        return Err(RuntimeError::ProtocolError(
            "unclosed ```lua code fence; emit a single complete ```lua ... ``` block".to_owned(),
        ));
    }

    match blocks.len() {
        0 => Err(RuntimeError::ProtocolError(
            "expected a single ```lua fenced code block, but found none; respond with executable Luau inside ```lua ... ```".to_owned(),
        )),
        1 => {
            let script = blocks.into_iter().next().unwrap_or_default();
            if script.trim().is_empty() {
                return Err(RuntimeError::ProtocolError(
                    "```lua code block was empty; emit a non-empty Luau turn script".to_owned(),
                ));
            }
            Ok(script)
        }
        n => Err(RuntimeError::ProtocolError(format!(
            "expected exactly one ```lua fenced code block, found {n}; combine all syscalls into a single ```lua block"
        ))),
    }
}
