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
        // Pricing in 1e-8 USD per token (100 units = $1 / 1M tokens; 1 cent = 1_000_000 units):
        // - Fable 5.1:  $10 / $50 / $12.50 / $0.25 per MTok -> (1000, 5000, 1250, 25)
        // - Opus 5.5:   $4 / $20 / $5.00 / $0.20 per MTok   -> (400, 2000, 500, 20)
        // - Opus 5:     $5 / $25 / $6.25 / $0.50 per MTok   -> (500, 2500, 625, 50)
        // - Sonnet 5.5: $2 / $10 / $2.50 / $0.10 per MTok   -> (200, 1000, 250, 10)
        // - Haiku 5.5:  $0.10 / $0.50 / $0.125 / $0.01/MTok -> (10, 50, 13, 1)
        let lower = model.to_ascii_lowercase();
        let (in_rate, out_rate, cache_w_rate, cache_r_rate): (u128, u128, u128, u128) =
            if lower.contains("fable") {
                (1000, 5000, 1250, 25)
            } else if lower.contains("opus-5-5") {
                (400, 2000, 500, 20)
            } else if lower.contains("opus") {
                (500, 2500, 625, 50)
            } else if lower.contains("haiku") {
                (10, 50, 13, 1)
            } else {
                (200, 1000, 250, 10)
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
    /// Optional provider stop reason (e.g. `"end_turn"`, `"max_tokens"`, `"refusal"`).
    pub stop_reason: Option<String>,
}

/// Async LLM provider abstraction implemented by [`anthropic::AnthropicClient`] and test mocks.
pub trait LlmClient: Send + Sync {
    fn model(&self) -> &str;

    fn complete<'a>(
        &'a self,
        viewport: &'a RenderedViewport,
    ) -> Pin<Box<dyn Future<Output = Result<LlmResponse, RuntimeError>> + Send + 'a>>;
}

/// Extracts the single fenced ```lua block from an [`LlmResponse`], enriching protocol
/// errors when the provider stopped abnormally (most notably `stop_reason == "max_tokens"`).
pub fn extract_luau_block_from_response(response: &LlmResponse) -> Result<String, RuntimeError> {
    match extract_luau_block(&response.raw_text) {
        Ok(script) => Ok(script),
        Err(RuntimeError::ProtocolError(msg)) => match response.stop_reason.as_deref() {
            Some("max_tokens") => Err(RuntimeError::ProtocolError(format!(
                "LLM response truncated at max_tokens (output_tokens={}); raise [llm].max_tokens or emit a more concise ```lua turn script",
                response.usage.output_tokens
            ))),
            Some(reason) if reason != "end_turn" => Err(RuntimeError::ProtocolError(format!(
                "{msg} (stop_reason={reason})"
            ))),
            _ => Err(RuntimeError::ProtocolError(msg)),
        },
        Err(err) => Err(err),
    }
}

/// Extracts the single fenced ```lua (or ```luau) code block from an assistant response.
///
/// Tracks Luau long-bracket string/comment literals (`[[...]]`, `[=[...]=]`) so nested
/// markdown code fences (```` ``` ````) inside `reply([[ ... ]])` never prematurely close
/// the outer Luau fence.
///
/// Fails with [`RuntimeError::ProtocolError`] if zero or more than one Luau code blocks
/// are present so the runtime can inject a compact self-correction into the next turn.
pub fn extract_luau_block(response: &str) -> Result<String, RuntimeError> {
    let mut blocks: Vec<String> = Vec::new();
    let mut in_lua_block = false;
    let mut long_bracket_eqs: Option<usize> = None;
    let mut current = Vec::<&str>::new();

    for line in response.lines() {
        let trimmed = line.trim();
        if !in_lua_block {
            if let Some(after_ticks) = trimmed.strip_prefix("```") {
                let lang = after_ticks.trim().to_ascii_lowercase();
                if lang == "lua" || lang == "luau" {
                    in_lua_block = true;
                    long_bracket_eqs = None;
                    current.clear();
                }
            }
        } else if long_bracket_eqs.is_none() && trimmed == "```" {
            blocks.push(current.join("\n"));
            current.clear();
            in_lua_block = false;
        } else {
            advance_luau_long_bracket_state(line, &mut long_bracket_eqs);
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

fn match_open_long_bracket(bytes: &[u8], pos: usize) -> Option<(usize, usize)> {
    if bytes.get(pos) != Some(&b'[') {
        return None;
    }
    let mut i = pos + 1;
    let mut eqs = 0usize;
    while bytes.get(i) == Some(&b'=') {
        eqs += 1;
        i += 1;
    }
    if bytes.get(i) == Some(&b'[') {
        Some((eqs, i + 1))
    } else {
        None
    }
}

fn match_close_long_bracket(bytes: &[u8], pos: usize, eqs: usize) -> Option<usize> {
    if bytes.get(pos) != Some(&b']') {
        return None;
    }
    let mut i = pos + 1;
    for _ in 0..eqs {
        if bytes.get(i) != Some(&b'=') {
            return None;
        }
        i += 1;
    }
    if bytes.get(i) == Some(&b']') {
        Some(i + 1)
    } else {
        None
    }
}

fn advance_luau_long_bracket_state(line: &str, state: &mut Option<usize>) {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(eqs) = *state {
            if let Some(next_i) = match_close_long_bracket(bytes, i, eqs) {
                *state = None;
                i = next_i;
            } else {
                i += 1;
            }
            continue;
        }

        match bytes[i] {
            b'-' if bytes.get(i + 1) == Some(&b'-') => {
                if let Some((eqs, next_i)) = match_open_long_bracket(bytes, i + 2) {
                    *state = Some(eqs);
                    i = next_i;
                } else {
                    // Single-line comment runs to end of line.
                    break;
                }
            }
            quote @ (b'"' | b'\'') => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i = i.saturating_add(2);
                    } else if bytes[i] == quote {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
            }
            b'[' => {
                if let Some((eqs, next_i)) = match_open_long_bracket(bytes, i) {
                    *state = Some(eqs);
                    i = next_i;
                } else {
                    i += 1;
                }
            }
            _ => {
                i += 1;
            }
        }
    }
}
