use std::collections::BTreeMap;
use std::fs;
use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Mutex as AsyncMutex;

use crate::llm::{LlmClient, LlmResponse, TokenUsage};
use crate::viewport::RenderedViewport;
use crate::RuntimeError;

static CRED_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Default Anthropic API origin.
pub const ANTHROPIC_DEFAULT_BASE_URL: &str = "https://api.anthropic.com";
/// Anthropic Messages API path.
pub const ANTHROPIC_MESSAGES_PATH: &str = "/v1/messages";
/// Anthropic OAuth token refresh path.
pub const ANTHROPIC_OAUTH_TOKEN_PATH: &str = "/v1/oauth/token";
/// Required Anthropic Messages API version header.
pub const ANTHROPIC_API_VERSION: &str = "2023-06-01";
/// Required `anthropic-beta` header for `ant auth login` OAuth bearer tokens.
pub const OAUTH_API_BETA_HEADER: &str = "oauth-2025-04-20";
/// Default maximum number of retries on transient HTTP 429 / 529 responses.
pub const DEFAULT_MAX_TRANSIENT_RETRIES: u32 = 3;
/// Default base delay for exponential backoff on transient HTTP 429 / 529 responses.
pub const DEFAULT_RETRY_BASE_DELAY: Duration = Duration::from_millis(500);
/// Hard upper bound on any single retry delay (including `Retry-After` headers).
pub const MAX_RETRY_DELAY: Duration = Duration::from_secs(60);

const CREDENTIALS_FILE_VERSION: &str = "1.0";
const MANDATORY_REFRESH_THRESHOLD_SECS: u64 = 30;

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
struct OutputConfig {
    effort: String,
}

#[derive(Debug, Clone, Serialize)]
struct MessagesRequest {
    model: String,
    max_tokens: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    output_config: Option<OutputConfig>,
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
    stop_reason: Option<String>,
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

#[derive(Debug, Deserialize)]
struct AntProfileConfig {
    authentication: AntAuthentication,
    #[serde(default)]
    base_url: Option<String>,
    #[serde(default)]
    workspace_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AntAuthentication {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    credentials_path: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AntCredentialsFile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    kind: Option<String>,
    access_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    refresh_token: Option<String>,
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

#[derive(Debug, Serialize)]
struct RefreshTokenRequest<'a> {
    grant_type: &'static str,
    refresh_token: &'a str,
    client_id: &'a str,
}

#[derive(Debug, Deserialize)]
struct RefreshTokenResponse {
    access_token: String,
    expires_in: u64,
    #[serde(default)]
    refresh_token: Option<String>,
}

/// Slim direct HTTP client for the Anthropic Messages API authenticated via
/// `ant auth login` (`user_oauth`) profiles, with explicit prompt-caching
/// breakpoints (`cache_control: { "type": "ephemeral" }`).
#[derive(Debug, Clone)]
pub struct AnthropicClient {
    http: Client,
    profile_name: String,
    credentials_path: PathBuf,
    client_id: Option<String>,
    workspace_id: Option<String>,
    base_url: String,
    model: String,
    max_tokens: u32,
    effort: Option<String>,
    max_transient_retries: u32,
    retry_base_delay: Duration,
    refresh_lock: Arc<AsyncMutex<()>>,
}

impl AnthropicClient {
    /// Resolves the active `ant auth login` profile from the standard Anthropic
    /// config directory (`$ANTHROPIC_CONFIG_DIR` → `$XDG_CONFIG_HOME/anthropic` →
    /// `$HOME/.config/anthropic`).
    pub fn from_ant_profile(
        model: impl Into<String>,
        max_tokens: u32,
    ) -> Result<Self, RuntimeError> {
        let config_dir = resolve_config_dir()?;
        let profile_override = read_nonempty_env("ANTHROPIC_PROFILE");
        let base_url_override = read_nonempty_env("ANTHROPIC_BASE_URL");
        let workspace_override = read_nonempty_env("ANTHROPIC_WORKSPACE_ID");
        Self::load_from_config_dir(
            &config_dir,
            profile_override.as_deref(),
            base_url_override.as_deref(),
            workspace_override.as_deref(),
            model,
            max_tokens,
        )
    }

    /// Loads an `ant auth login` profile from an explicit config directory.
    /// Primarily useful for deterministic tests against a local mock HTTP server.
    pub fn from_ant_config_dir(
        config_dir: impl AsRef<Path>,
        profile_override: Option<&str>,
        base_url_override: Option<&str>,
        model: impl Into<String>,
        max_tokens: u32,
    ) -> Result<Self, RuntimeError> {
        Self::load_from_config_dir(
            config_dir.as_ref(),
            profile_override,
            base_url_override,
            None,
            model,
            max_tokens,
        )
    }

    fn load_from_config_dir(
        config_dir: &Path,
        profile_override: Option<&str>,
        base_url_override: Option<&str>,
        workspace_override: Option<&str>,
        model: impl Into<String>,
        max_tokens: u32,
    ) -> Result<Self, RuntimeError> {
        let explicit_profile = profile_override.is_some();
        let profile_name = match profile_override {
            Some(name) => name.to_owned(),
            None => read_active_profile_name(config_dir)?,
        };
        validate_profile_name(&profile_name)?;

        let profile_cfg_path = config_dir
            .join("configs")
            .join(format!("{profile_name}.json"));

        let profile_cfg = if profile_cfg_path.is_file() {
            let raw = fs::read_to_string(&profile_cfg_path).map_err(|e| {
                RuntimeError::Auth(format!(
                    "failed to read ant profile config '{}': {e}",
                    profile_cfg_path.display()
                ))
            })?;
            let parsed: AntProfileConfig = serde_json::from_str(&raw).map_err(|e| {
                RuntimeError::Auth(format!(
                    "failed to parse ant profile config '{}': {e}",
                    profile_cfg_path.display()
                ))
            })?;
            if parsed.authentication.kind != "user_oauth" {
                return Err(RuntimeError::Auth(format!(
                    "unsupported ant profile authentication type '{}' in '{}' (expected 'user_oauth')",
                    parsed.authentication.kind,
                    profile_cfg_path.display()
                )));
            }
            Some(parsed)
        } else {
            None
        };

        let credentials_path = profile_cfg
            .as_ref()
            .and_then(|cfg| cfg.authentication.credentials_path.as_deref())
            .filter(|p| !p.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                config_dir
                    .join("credentials")
                    .join(format!("{profile_name}.json"))
            });

        if !credentials_path.is_file() {
            if explicit_profile {
                return Err(RuntimeError::Auth(format!(
                    "ant profile '{profile_name}' not found at '{}' (run `ant auth login` or unset ANTHROPIC_PROFILE)",
                    credentials_path.display()
                )));
            }
            return Err(RuntimeError::Auth(format!(
                "no `ant auth login` credentials found at '{}'; run `ant auth login` first",
                credentials_path.display()
            )));
        }

        // Fail fast if credentials file is unreadable or malformed JSON.
        let _ = read_credentials_file(&credentials_path)?;

        let client_id = profile_cfg
            .as_ref()
            .and_then(|cfg| cfg.authentication.client_id.clone())
            .filter(|s| !s.trim().is_empty());

        let workspace_id = profile_cfg
            .as_ref()
            .and_then(|cfg| cfg.workspace_id.clone())
            .filter(|s| !s.trim().is_empty())
            .or_else(|| workspace_override.map(ToOwned::to_owned));

        // Base URL precedence: explicit override > profile config > default API origin.
        let base_url = base_url_override
            .map(ToOwned::to_owned)
            .or_else(|| {
                profile_cfg
                    .as_ref()
                    .and_then(|cfg| cfg.base_url.clone())
                    .filter(|s| !s.trim().is_empty())
            })
            .unwrap_or_else(|| ANTHROPIC_DEFAULT_BASE_URL.to_owned())
            .trim_end_matches('/')
            .to_owned();

        let http = Client::builder().build()?;
        Ok(Self {
            http,
            profile_name,
            credentials_path,
            client_id,
            workspace_id,
            base_url,
            model: model.into(),
            max_tokens,
            effort: None,
            max_transient_retries: DEFAULT_MAX_TRANSIENT_RETRIES,
            retry_base_delay: DEFAULT_RETRY_BASE_DELAY,
            refresh_lock: Arc::new(AsyncMutex::new(())),
        })
    }

    /// Sets an optional Anthropic `output_config.effort` dial (e.g. `"low"`, `"medium"`, `"high"`).
    #[must_use]
    pub fn with_effort(mut self, effort: Option<String>) -> Self {
        self.effort = effort.and_then(|s| {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        });
        self
    }

    /// Overrides the base delay used for exponential backoff on transient HTTP 429/529
    /// responses (primarily useful for deterministic millisecond-fast tests).
    #[must_use]
    pub const fn with_retry_base_delay(mut self, delay: Duration) -> Self {
        self.retry_base_delay = delay;
        self
    }

    /// Overrides the maximum number of bounded retries on transient HTTP 429/529 responses.
    #[must_use]
    pub const fn with_max_transient_retries(mut self, max_retries: u32) -> Self {
        self.max_transient_retries = max_retries;
        self
    }

    /// Returns the active `ant` profile name loaded by this client.
    #[must_use]
    pub fn profile_name(&self) -> &str {
        &self.profile_name
    }

    /// Serializes the exact Anthropic Messages JSON request body for `viewport`
    /// (with `cache_control` breakpoints on the system prompt and pinned lenses blocks).
    pub fn request_body_json(&self, viewport: &RenderedViewport) -> Result<String, RuntimeError> {
        let body = self.build_request_body(viewport);
        Ok(serde_json::to_string(&body)?)
    }

    /// Builds the Anthropic Messages JSON request body with explicit `cache_control`
    /// breakpoints on (1) the static system prompt block and (2) the pinned lenses block,
    /// leaving (3) the dynamic per-turn tail uncached.
    fn build_request_body(&self, viewport: &RenderedViewport) -> MessagesRequest {
        MessagesRequest {
            model: self.model.clone(),
            max_tokens: self.max_tokens,
            output_config: self.effort.clone().map(|effort| OutputConfig { effort }),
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

    async fn resolve_access_token(&self, force_refresh: bool) -> Result<String, RuntimeError> {
        // Fast path without locking when the on-disk token is still fresh.
        if !force_refresh {
            let creds = read_credentials_file(&self.credentials_path)?;
            let now = unix_now_secs()?;
            let is_fresh = match creds.expires_at {
                None => true,
                Some(expires_at) => {
                    now < expires_at.saturating_sub(MANDATORY_REFRESH_THRESHOLD_SECS)
                }
            };
            if is_fresh {
                return Ok(creds.access_token);
            }
        }

        // Serialize concurrent refresh attempts across spawned child tasks sharing one client.
        let _guard = self.refresh_lock.lock().await;

        // Re-read after acquiring the lock: a sibling task may have just refreshed the token.
        let creds = read_credentials_file(&self.credentials_path)?;
        let now = unix_now_secs()?;
        let is_fresh = match creds.expires_at {
            None => true,
            Some(expires_at) => now < expires_at.saturating_sub(MANDATORY_REFRESH_THRESHOLD_SECS),
        };
        if !force_refresh && is_fresh {
            return Ok(creds.access_token);
        }

        let Some(client_id) = self.client_id.as_deref() else {
            return Err(RuntimeError::Auth(format!(
                "OAuth token at '{}' has expired and profile has no client_id for refresh; run `ant auth login` again",
                self.credentials_path.display()
            )));
        };
        let Some(refresh_token) = creds
            .refresh_token
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        else {
            return Err(RuntimeError::Auth(format!(
                "OAuth token at '{}' has expired and has no refresh_token; run `ant auth login` again",
                self.credentials_path.display()
            )));
        };

        let token_url = format!("{}{}", self.base_url, ANTHROPIC_OAUTH_TOKEN_PATH);
        let resp = self
            .http
            .post(&token_url)
            .header("anthropic-beta", OAUTH_API_BETA_HEADER)
            .json(&RefreshTokenRequest {
                grant_type: "refresh_token",
                refresh_token,
                client_id,
            })
            .send()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let err_body = resp.text().await.unwrap_or_default();
            return Err(RuntimeError::Auth(format!(
                "OAuth token refresh failed (HTTP {}): {err_body}",
                status.as_u16()
            )));
        }

        let refreshed: RefreshTokenResponse = resp.json().await?;
        if refreshed.access_token.trim().is_empty() {
            return Err(RuntimeError::Auth(
                "OAuth token refresh returned empty access_token".to_owned(),
            ));
        }

        let new_expires_at = unix_now_secs()?.saturating_add(refreshed.expires_in);
        let updated = AntCredentialsFile {
            version: creds
                .version
                .or_else(|| Some(CREDENTIALS_FILE_VERSION.to_owned())),
            kind: Some("oauth_token".to_owned()),
            access_token: refreshed.access_token.clone(),
            expires_at: Some(new_expires_at),
            refresh_token: refreshed
                .refresh_token
                .filter(|s| !s.trim().is_empty())
                .or(creds.refresh_token),
            extra: creds.extra,
        };
        write_credentials_file_atomic(&self.credentials_path, &updated)?;

        Ok(refreshed.access_token)
    }

    async fn send_messages_request(
        &self,
        body: &MessagesRequest,
        access_token: &str,
    ) -> Result<reqwest::Response, RuntimeError> {
        let messages_url = format!("{}{}", self.base_url, ANTHROPIC_MESSAGES_PATH);
        let mut req = self
            .http
            .post(&messages_url)
            .header("authorization", format!("Bearer {access_token}"))
            .header("anthropic-version", ANTHROPIC_API_VERSION)
            .header("anthropic-beta", OAUTH_API_BETA_HEADER);

        if let Some(workspace_id) = self.workspace_id.as_deref() {
            req = req.header("anthropic-workspace-id", workspace_id);
        }

        Ok(req.json(body).send().await?)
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

            let mut token = self.resolve_access_token(false).await?;
            let mut refreshed_on_401 = false;
            let mut transient_attempt: u32 = 0;

            let resp = loop {
                let resp = self.send_messages_request(&body, &token).await?;
                let status_code = resp.status().as_u16();

                // Retry once with a forced refresh on 401 when refresh is configured.
                // Propagate any refresh Auth error so the user gets an actionable message.
                if status_code == 401 && !refreshed_on_401 && self.client_id.is_some() {
                    refreshed_on_401 = true;
                    token = self.resolve_access_token(true).await?;
                    continue;
                }

                // Bounded transient retry for HTTP 429 (Too Many Requests) and 529 (Overloaded).
                if is_transient_retry_status(status_code)
                    && transient_attempt < self.max_transient_retries
                {
                    let retry_after = if status_code == 429 {
                        parse_retry_after_header(resp.headers())
                    } else {
                        None
                    };
                    let delay =
                        compute_retry_delay(retry_after, self.retry_base_delay, transient_attempt);
                    transient_attempt += 1;
                    drop(resp);
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    continue;
                }

                break resp;
            };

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
                stop_reason: parsed.stop_reason,
            })
        })
    }
}

fn is_transient_retry_status(status: u16) -> bool {
    status == 429 || status == 529
}

fn parse_retry_after_header(headers: &reqwest::header::HeaderMap) -> Option<Duration> {
    let raw = headers
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim();
    if raw.is_empty() {
        return None;
    }
    if let Ok(secs) = raw.parse::<u64>() {
        return Some(Duration::from_secs(secs).min(MAX_RETRY_DELAY));
    }
    if let Ok(secs_f) = raw.parse::<f64>() {
        if secs_f.is_finite() && secs_f >= 0.0 {
            let clamped = secs_f.min(MAX_RETRY_DELAY.as_secs_f64());
            return Duration::try_from_secs_f64(clamped).ok();
        }
    }
    None
}

fn compute_retry_delay(
    retry_after: Option<Duration>,
    base_delay: Duration,
    attempt: u32,
) -> Duration {
    if let Some(ra) = retry_after {
        return ra.min(MAX_RETRY_DELAY);
    }
    let multiplier = 1u32.checked_shl(attempt).unwrap_or(u32::MAX);
    base_delay.saturating_mul(multiplier).min(MAX_RETRY_DELAY)
}

fn read_nonempty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn resolve_config_dir() -> Result<PathBuf, RuntimeError> {
    if let Some(dir) = read_nonempty_env("ANTHROPIC_CONFIG_DIR") {
        return Ok(PathBuf::from(dir));
    }
    if let Some(xdg) = read_nonempty_env("XDG_CONFIG_HOME") {
        return Ok(PathBuf::from(xdg).join("anthropic"));
    }
    if let Some(home) = read_nonempty_env("HOME") {
        return Ok(PathBuf::from(home).join(".config").join("anthropic"));
    }
    Err(RuntimeError::Auth(
        "could not resolve Anthropic config directory (set ANTHROPIC_CONFIG_DIR or HOME)"
            .to_owned(),
    ))
}

fn read_active_profile_name(config_dir: &Path) -> Result<String, RuntimeError> {
    let active_file = config_dir.join("active_config");
    match fs::read_to_string(&active_file) {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Ok("default".to_owned())
            } else {
                Ok(trimmed.to_owned())
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok("default".to_owned()),
        Err(err) => Err(RuntimeError::Auth(format!(
            "failed to read '{}': {err}",
            active_file.display()
        ))),
    }
}

fn validate_profile_name(name: &str) -> Result<(), RuntimeError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(RuntimeError::Auth(format!(
            "invalid ant profile name '{name}'"
        )));
    }
    Ok(())
}

fn read_credentials_file(path: &Path) -> Result<AntCredentialsFile, RuntimeError> {
    let raw = fs::read_to_string(path).map_err(|e| {
        RuntimeError::Auth(format!(
            "failed to read ant credentials '{}': {e}",
            path.display()
        ))
    })?;
    let creds: AntCredentialsFile = serde_json::from_str(&raw).map_err(|e| {
        RuntimeError::Auth(format!(
            "failed to parse ant credentials '{}': {e}",
            path.display()
        ))
    })?;
    if let Some(kind) = creds.kind.as_deref() {
        if kind != "oauth_token" {
            return Err(RuntimeError::Auth(format!(
                "unsupported credentials type '{kind}' in '{}' (expected 'oauth_token')",
                path.display()
            )));
        }
    }
    if creds.access_token.trim().is_empty() {
        return Err(RuntimeError::Auth(format!(
            "credentials file '{}' has empty access_token; run `ant auth login`",
            path.display()
        )));
    }
    Ok(creds)
}

fn write_credentials_file_atomic(
    path: &Path,
    creds: &AntCredentialsFile,
) -> Result<(), RuntimeError> {
    let parent = path.parent().ok_or_else(|| {
        RuntimeError::Auth(format!(
            "credentials path '{}' has no parent directory",
            path.display()
        ))
    })?;
    fs::create_dir_all(parent)?;

    let serialized = serde_json::to_vec_pretty(creds)?;
    let seq = CRED_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.tmp.{}.{seq}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("credentials"),
        std::process::id()
    );
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> Result<(), RuntimeError> {
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(&serialized)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}

fn unix_now_secs() -> Result<u64, RuntimeError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|e| RuntimeError::Auth(format!("system clock before UNIX epoch: {e}")))
}
