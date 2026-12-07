use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::config::McpServerConfig;
use crate::HostError;

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Compact tool schema returned by an MCP server's `tools/list` endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpToolInfo {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(rename = "inputSchema", default = "default_object_schema")]
    pub input_schema: Value,
}

fn default_object_schema() -> Value {
    json!({ "type": "object" })
}

/// Slim JSON-RPC 2.0 over stdio MCP client.
///
/// Spawns the configured MCP server subprocess with credentials injected strictly
/// into the Rust host child environment (never exposed to guest Luau scripts or Viewports).
pub struct McpClient {
    server_name: String,
    child: Child,
    stdin: ChildStdin,
    lines_rx: Receiver<Result<String, String>>,
    next_id: u64,
    timeout: Duration,
    healthy: bool,
}

impl McpClient {
    /// Spawns and initializes an MCP server subprocess over JSON-RPC 2.0 stdio.
    pub fn connect(server_name: &str, cfg: &McpServerConfig) -> Result<Self, HostError> {
        let Some((program, args)) = cfg.command.split_first() else {
            return Err(HostError::ConfigInvalid(format!(
                "mcp_servers.{server_name} command must not be empty"
            )));
        };

        let mut cmd = Command::new(program);
        crate::process::apply_safe_child_env(&mut cmd);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        for (k, v) in &cfg.env {
            let resolved = resolve_host_env_value(v);
            cmd.env(k, resolved);
        }

        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // SAFETY: `setpgid(0, 0)` is async-signal-safe and isolates the MCP server
            // and any grandchildren in a dedicated process group so Drop can reap the tree.
            unsafe {
                cmd.pre_exec(|| {
                    let _ = libc::setpgid(0, 0);
                    Ok(())
                });
            }
        }

        let mut child = cmd.spawn().map_err(|e| {
            HostError::McpError(format!(
                "failed to spawn MCP server '{server_name}' ({program}): {e}"
            ))
        })?;

        let Some(stdin) = child.stdin.take() else {
            kill_and_reap_child(&mut child);
            return Err(HostError::McpError(format!(
                "MCP server '{server_name}' stdin unavailable"
            )));
        };
        let Some(stdout) = child.stdout.take() else {
            kill_and_reap_child(&mut child);
            return Err(HostError::McpError(format!(
                "MCP server '{server_name}' stdout unavailable"
            )));
        };

        let (tx, rx) = mpsc::channel::<Result<String, String>>();
        thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        let trimmed = line.trim().to_owned();
                        if !trimmed.is_empty() && tx.send(Ok(trimmed)).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e.to_string()));
                        break;
                    }
                }
            }
        });

        let mut client = Self {
            server_name: server_name.to_owned(),
            child,
            stdin,
            lines_rx: rx,
            next_id: 1,
            timeout: Duration::from_secs(cfg.timeout_secs.max(1)),
            healthy: true,
        };

        // JSON-RPC 2.0 MCP handshake: initialize -> notifications/initialized
        let _init = client.request(
            "initialize",
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {
                    "name": "basis-host",
                    "version": env!("CARGO_PKG_VERSION"),
                }
            }),
        )?;

        client.notify("notifications/initialized", json!({}))?;
        Ok(client)
    }

    /// Calls MCP `tools/list` and returns discovered tool definitions.
    pub fn list_tools(&mut self) -> Result<Vec<McpToolInfo>, HostError> {
        let result = self.request("tools/list", json!({}))?;
        let tools_val = result
            .get("tools")
            .cloned()
            .unwrap_or_else(|| Value::Array(Vec::new()));
        serde_json::from_value::<Vec<McpToolInfo>>(tools_val).map_err(|e| {
            HostError::McpError(format!(
                "invalid tools/list response from MCP server '{}': {e}",
                self.server_name
            ))
        })
    }

    /// Calls MCP `tools/call` for `tool_name` with JSON `arguments`.
    pub fn call_tool(&mut self, tool_name: &str, arguments: Value) -> Result<Value, HostError> {
        let args_obj = match arguments {
            Value::Null => json!({}),
            Value::Object(_) => arguments,
            other => json!({ "input": other }),
        };
        let result = self.request(
            "tools/call",
            json!({
                "name": tool_name,
                "arguments": args_obj,
            }),
        )?;

        if result
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Err(HostError::McpError(format!(
                "MCP tool '{}/{tool_name}' returned error: {result}",
                self.server_name
            )));
        }

        Ok(result)
    }

    /// Returns `true` if the underlying stdio transport has not suffered a fatal error or timeout.
    #[must_use]
    pub const fn is_healthy(&self) -> bool {
        self.healthy
    }

    fn notify(&mut self, method: &str, params: Value) -> Result<(), HostError> {
        let msg = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        let mut line = serde_json::to_string(&msg)?;
        line.push('\n');
        if let Err(e) = self.stdin.write_all(line.as_bytes()) {
            self.healthy = false;
            return Err(HostError::McpError(format!(
                "failed writing JSON-RPC notification to '{}': {e}",
                self.server_name
            )));
        }
        if let Err(e) = self.stdin.flush() {
            self.healthy = false;
            return Err(HostError::McpError(format!(
                "failed flushing JSON-RPC notification to '{}': {e}",
                self.server_name
            )));
        }
        Ok(())
    }

    fn request(&mut self, method: &str, params: Value) -> Result<Value, HostError> {
        let id = self.next_id;
        self.next_id += 1;

        let msg = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let mut line = serde_json::to_string(&msg)?;
        line.push('\n');
        if let Err(e) = self.stdin.write_all(line.as_bytes()) {
            self.healthy = false;
            return Err(HostError::McpError(format!(
                "failed writing JSON-RPC request '{method}' to '{}': {e}",
                self.server_name
            )));
        }
        if let Err(e) = self.stdin.flush() {
            self.healthy = false;
            return Err(HostError::McpError(format!(
                "failed flushing JSON-RPC request '{method}' to '{}': {e}",
                self.server_name
            )));
        }

        let deadline = Instant::now() + self.timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                self.healthy = false;
                return Err(HostError::CommandTimeout {
                    command: format!("mcp://{}/{method}", self.server_name),
                    timeout_secs: self.timeout.as_secs(),
                });
            }

            let raw = match self.lines_rx.recv_timeout(remaining) {
                Ok(Ok(line)) => line,
                Ok(Err(io_err)) => {
                    self.healthy = false;
                    return Err(HostError::McpError(format!(
                        "I/O error reading from MCP server '{}': {io_err}",
                        self.server_name
                    )));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    self.healthy = false;
                    return Err(HostError::CommandTimeout {
                        command: format!("mcp://{}/{method}", self.server_name),
                        timeout_secs: self.timeout.as_secs(),
                    });
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    self.healthy = false;
                    return Err(HostError::McpError(format!(
                        "MCP server '{}' closed stdout before responding to '{method}'",
                        self.server_name
                    )));
                }
            };

            let parsed: Value = match serde_json::from_str(&raw) {
                Ok(v) => v,
                Err(e) => {
                    self.healthy = false;
                    return Err(HostError::McpError(format!(
                        "invalid JSON-RPC response from MCP server '{}': {e}",
                        self.server_name
                    )));
                }
            };

            // Skip unsolicited JSON-RPC notifications (no matching "id").
            let Some(resp_id) = parsed.get("id").and_then(Value::as_u64) else {
                continue;
            };
            if resp_id != id {
                continue;
            }

            if let Some(err_obj) = parsed.get("error") {
                return Err(HostError::McpError(format!(
                    "MCP server '{}' returned JSON-RPC error for '{method}': {err_obj}",
                    self.server_name
                )));
            }

            return Ok(parsed.get("result").cloned().unwrap_or(Value::Null));
        }
    }
}

impl Drop for McpClient {
    fn drop(&mut self) {
        kill_and_reap_child(&mut self.child);
    }
}

fn kill_and_reap_child(child: &mut Child) {
    #[cfg(unix)]
    {
        if let Ok(pgid) = libc::pid_t::try_from(child.id()) {
            if pgid > 0 {
                // SAFETY: sending SIGKILL to the child's isolated process group `-pgid`.
                unsafe {
                    let _ = libc::kill(-pgid, libc::SIGKILL);
                }
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Manages lazily-connected stdio MCP servers and caches their discovered tool schemas.
#[derive(Default)]
pub struct McpManager {
    servers: BTreeMap<String, McpServerConfig>,
    clients: BTreeMap<String, McpClient>,
    tool_cache: BTreeMap<String, Vec<McpToolInfo>>,
}

impl McpManager {
    /// Creates an [`McpManager`] from `[mcp_servers.*]` definitions in `basis.toml`.
    #[must_use]
    pub fn new(servers: BTreeMap<String, McpServerConfig>) -> Self {
        Self {
            servers,
            clients: BTreeMap::new(),
            tool_cache: BTreeMap::new(),
        }
    }

    fn client_mut(&mut self, server: &str) -> Result<&mut McpClient, HostError> {
        if !self.clients.contains_key(server) {
            let cfg = self.servers.get(server).ok_or_else(|| {
                HostError::ConfigInvalid(format!(
                    "MCP server '{server}' is not configured under [mcp_servers.{server}]"
                ))
            })?;
            let client = McpClient::connect(server, cfg)?;
            self.clients.insert(server.to_owned(), client);
        }
        self.clients.get_mut(server).ok_or_else(|| {
            HostError::McpError(format!("MCP client '{server}' missing after connect"))
        })
    }

    /// Lists tools exposed by `server`, caching schemas for subsequent capability discovery.
    pub fn list_tools(&mut self, server: &str) -> Result<Vec<McpToolInfo>, HostError> {
        if let Some(cached) = self.tool_cache.get(server) {
            return Ok(cached.clone());
        }
        let res = self.client_mut(server)?.list_tools();
        match res {
            Ok(tools) => {
                self.tool_cache.insert(server.to_owned(), tools.clone());
                Ok(tools)
            }
            Err(err) => {
                if self.clients.get(server).is_some_and(|c| !c.is_healthy()) {
                    self.clients.remove(server);
                }
                Err(err)
            }
        }
    }

    /// Invokes `tool` on `server` over JSON-RPC 2.0 stdio.
    pub fn call_tool(
        &mut self,
        server: &str,
        tool: &str,
        arguments: Value,
    ) -> Result<Value, HostError> {
        let res = self.client_mut(server)?.call_tool(tool, arguments);
        if res.is_err() && self.clients.get(server).is_some_and(|c| !c.is_healthy()) {
            self.clients.remove(server);
        }
        res
    }
}

/// Resolves `${ENV_VAR}` placeholders from the Rust host environment so secrets
/// never need to be hardcoded into `basis.toml` or exposed to the Luau guest.
fn resolve_host_env_value(raw: &str) -> String {
    if let Some(inner) = raw.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
        if !inner.is_empty() {
            return std::env::var(inner).unwrap_or_default();
        }
    }
    raw.to_owned()
}
