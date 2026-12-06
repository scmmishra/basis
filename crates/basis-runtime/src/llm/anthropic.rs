use std::future::Future;
use std::pin::Pin;

use reqwest::Client;
use serde::{Deserialize, Serialize};

use crate::llm::{LlmClient, LlmResponse, TokenUsage};
use crate::viewport::RenderedViewport;
use crate::RuntimeError;

/// Default Anthropic Messages API endpoint.
pub const ANTHROPIC_MESSAGES_URL: &str = "https://api.anthropic.com/v1/messages";
/// Required Anthropic Messages API version header.
pub const ANTHROPIC_API_VERSION: &str = "2023-06-01";
/// Environment variable holding the Anthropic API key.
pub const ANTHROPIC_API_KEY_ENV: &str = "ANTHROPIC_API_KEY";

#[derive(Debug, Clone, Serialize)]
struct CacheControl {
    #[serde(rename = "type")]
    kind: &'static str,
}

impl CacheControl {
    const fn ephemeral() -> Self {
        Self { kind: "ephemeral" }
    }
}

#[derive(Debug, Clone, Serialize)]
struct TextBlock {
    #[serde(rename = "type")]
    kind: &'static str,
    text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    cache_control: Option<CacheControl>,
}

#[derive(Debug, Clone, Serialize)]
struct MessageParam {
    role: &'static str,
    content: Vec<TextBlock>,
}

#[derive(Debug, Clone, Serialize)]
struct MessagesRequest {
    model: String,
    max_tokens: u32,
    system: Vec<TextBlock>,
    messages: Vec<MessageParam>,
}

#[derive(Debug, Deserialize)]
struct MessagesResponse {
    #[serde(default)]
    model: String,
    #[serde(default)]
    content: Vec<ResponseContentBlock>,
    #[serde(default)]
    usage: TokenUsage,
}

#[derive(Debug, Deserialize)]
struct ResponseContentBlock {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    text: Option<String>,
}

/// Slim direct HTTP client for the Anthropic Messages API with explicit
/// prompt-caching breakpoints (`cache_control: { "type": "ephemeral" }`).
#[derive(Debug, Clone)]
pub struct AnthropicClient {
    http: Client,
    api_key: String,
    endpoint_url: String,
    model: String,
    max_tokens: u32,
}

impl AnthropicClient {
    /// Constructs a client reading `ANTHROPIC_API_KEY` from the environment.
    pub fn from_env(model: impl Into<String>, max_tokens: u32) -> Result<Self, RuntimeError> {
        let api_key = std::env::var(ANTHROPIC_API_KEY_ENV)
            .map_err(|_| RuntimeError::MissingEnvVar(ANTHROPIC_API_KEY_ENV.to_owned()))?;
        if api_key.trim().is_empty() {
            return Err(RuntimeError::MissingEnvVar(
                ANTHROPIC_API_KEY_ENV.to_owned(),
            ));
        }
        Self::new(api_key, model, max_tokens)
    }

    /// Constructs a client targeting the default Anthropic Messages API URL.
    pub fn new(
        api_key: impl Into<String>,
        model: impl Into<String>,
        max_tokens: u32,
    ) -> Result<Self, RuntimeError> {
        Self::with_endpoint(api_key, ANTHROPIC_MESSAGES_URL, model, max_tokens)
    }

    /// Constructs a client targeting a custom endpoint URL (e.g. a local mock HTTP server).
    pub fn with_endpoint(
        api_key: impl Into<String>,
        endpoint_url: impl Into<String>,
        model: impl Into<String>,
        max_tokens: u32,
    ) -> Result<Self, RuntimeError> {
        let http = Client::builder().build()?;
        Ok(Self {
            http,
            api_key: api_key.into(),
            endpoint_url: endpoint_url.into(),
            model: model.into(),
            max_tokens,
        })
    }

    /// Builds the Anthropic Messages JSON request body with explicit `cache_control`
    /// breakpoints on (1) the static system prompt block and (2) the pinned lenses block,
    /// leaving (3) the dynamic per-turn tail uncached.
    fn build_request_body(&self, viewport: &RenderedViewport) -> MessagesRequest {
        MessagesRequest {
            model: self.model.clone(),
            max_tokens: self.max_tokens,
            system: vec![TextBlock {
                kind: "text",
                text: viewport.system_prompt.clone(),
                cache_control: Some(CacheControl::ephemeral()),
            }],
            messages: vec![MessageParam {
                role: "user",
                content: vec![
                    TextBlock {
                        kind: "text",
                        text: viewport.pinned_lenses.clone(),
                        cache_control: Some(CacheControl::ephemeral()),
                    },
                    TextBlock {
                        kind: "text",
                        text: viewport.dynamic_state.clone(),
                        cache_control: None,
                    },
                ],
            }],
        }
    }
}

impl LlmClient for AnthropicClient {
    fn model(&self) -> &str {
        &self.model
    }

    fn complete<'a>(
        &'a self,
        viewport: &'a RenderedViewport,
    ) -> Pin<Box<dyn Future<Output = Result<LlmResponse, RuntimeError>> + Send + 'a>> {
        Box::pin(async move {
            let body = self.build_request_body(viewport);

            let resp = self
                .http
                .post(&self.endpoint_url)
                .header("x-api-key", &self.api_key)
                .header("anthropic-version", ANTHROPIC_API_VERSION)
                .json(&body)
                .send()
                .await?;

            let status = resp.status();
            if !status.is_success() {
                let err_body = resp.text().await.unwrap_or_default();
                return Err(RuntimeError::ApiError {
                    status: status.as_u16(),
                    body: err_body,
                });
            }

            let parsed: MessagesResponse = resp.json().await?;
            let raw_text = parsed
                .content
                .into_iter()
                .filter(|b| b.kind == "text")
                .filter_map(|b| b.text)
                .collect::<Vec<_>>()
                .join("\n");

            let model = if parsed.model.is_empty() {
                self.model.clone()
            } else {
                parsed.model
            };

            Ok(LlmResponse {
                raw_text,
                usage: parsed.usage,
                model,
            })
        })
    }
}
