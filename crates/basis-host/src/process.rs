use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::HostError;

/// Minimal baseline environment variables forwarded to bounded child subprocesses.
///
/// All other host environment variables (including MCP secrets and cloud/API tokens)
/// are stripped via `env_clear()` so guest shell/action commands cannot exfiltrate them.
const SAFE_CHILD_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "TERM",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "RUSTUP_HOME",
    "CARGO_HOME",
];

/// Scrubs a child subprocess's inherited environment and forwards only [`SAFE_CHILD_ENV_ALLOWLIST`].
pub(crate) fn apply_safe_child_env(cmd: &mut Command) {
    cmd.env_clear();
    for &key in SAFE_CHILD_ENV_ALLOWLIST {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
}

/// Controls OS-level sandboxing for `shell` and scoped command execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ShellSandboxMode {
    /// Enforce OS sandboxing (`sandbox-exec` on macOS, `bwrap` on Linux); fail if unavailable.
    #[default]
    Enforce,
    /// Prefer OS sandboxing, but allow unsandboxed fallback (explicit opt-in for local dev/CI).
    AllowUnsandboxedFallback,
}

/// Captured output from a bounded subprocess execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: i32,
}

/// Executes `program` with `args` inside `overlay_dir` with a hard `timeout_secs` cap.
///
/// - Clears the inherited environment and forwards only [`SAFE_CHILD_ENV_ALLOWLIST`].
/// - Runs the child in its own Unix process group so timeouts kill grandchildren too
///   and never hang waiting on orphaned pipe writers.
/// - When `sandboxed` is `true`, wraps execution in macOS `sandbox-exec` (Seatbelt)
///   restricting writes to `overlay_dir` (excluding `.basis/`), denying network, and
///   denying reads to the Anthropic credentials directory; or Linux `bwrap` when available.
pub(crate) fn run_command_bounded(
    program: &str,
    args: &[String],
    overlay_dir: &Path,
    timeout_secs: u64,
    sandbox_mode: ShellSandboxMode,
    sandboxed: bool,
    allow_network: bool,
) -> Result<CommandOutput, HostError> {
    let mut cmd = if sandboxed {
        build_sandboxed_command(program, args, overlay_dir, sandbox_mode, allow_network)?
    } else {
        let mut c = Command::new(program);
        c.args(args);
        c
    };

    apply_safe_child_env(&mut cmd);

    cmd.current_dir(overlay_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: `setpgid(0, 0)` is async-signal-safe and isolates the child and all
        // grandchildren in a dedicated process group so timeouts can kill the full tree.
        unsafe {
            cmd.pre_exec(|| {
                let _ = libc::setpgid(0, 0);
                Ok(())
            });
        }
    }

    let mut child = cmd.spawn()?;
    let child_pid = child.id();

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let (out_tx, out_rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stdout_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        let _ = out_tx.send(buf);
    });

    let (err_tx, err_rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stderr_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        let _ = err_tx.send(buf);
    });

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            kill_process_tree(child_pid, &mut child);
            return Err(HostError::CommandTimeout {
                command: format!("{program} {}", args.join(" ")),
                timeout_secs,
            });
        }
        thread::sleep(Duration::from_millis(5));
    };

    // Wait briefly for pipe EOF; if a detached background grandchild kept stdout/stderr open,
    // kill the process group so we never hang indefinitely on pipe join.
    let drain_budget = deadline
        .saturating_duration_since(Instant::now())
        .min(Duration::from_millis(250));
    let stdout = match out_rx.recv_timeout(drain_budget) {
        Ok(buf) => buf,
        Err(_) => {
            kill_process_group(child_pid);
            out_rx
                .recv_timeout(Duration::from_millis(250))
                .unwrap_or_default()
        }
    };
    let stderr = match err_rx.recv_timeout(Duration::from_millis(250)) {
        Ok(buf) => buf,
        Err(_) => {
            kill_process_group(child_pid);
            err_rx
                .recv_timeout(Duration::from_millis(250))
                .unwrap_or_default()
        }
    };

    let exit_code = status.code().unwrap_or(-1);

    Ok(CommandOutput {
        stdout,
        stderr,
        exit_code,
    })
}

fn kill_process_group(pid: u32) {
    #[cfg(unix)]
    {
        if let Ok(pgid) = libc::pid_t::try_from(pid) {
            if pgid > 0 {
                // SAFETY: sending SIGKILL to the child's isolated process group `-pgid`.
                unsafe {
                    let _ = libc::kill(-pgid, libc::SIGKILL);
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
    }
}

fn kill_process_tree(pid: u32, child: &mut std::process::Child) {
    kill_process_group(pid);
    let _ = child.kill();
    let _ = child.wait();
}

fn build_sandboxed_command(
    program: &str,
    args: &[String],
    overlay_dir: &Path,
    mode: ShellSandboxMode,
    allow_network: bool,
) -> Result<Command, HostError> {
    #[cfg(target_os = "macos")]
    {
        if Path::new("/usr/bin/sandbox-exec").is_file() {
            let profile = macos_seatbelt_profile(overlay_dir, allow_network);
            let mut cmd = Command::new("/usr/bin/sandbox-exec");
            cmd.arg("-p").arg(profile).arg(program).args(args);
            return Ok(cmd);
        }
        match mode {
            ShellSandboxMode::Enforce => Err(HostError::SandboxUnavailable(
                "/usr/bin/sandbox-exec not found on macOS".to_owned(),
            )),
            ShellSandboxMode::AllowUnsandboxedFallback => {
                let mut cmd = Command::new(program);
                cmd.args(args);
                Ok(cmd)
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        if command_exists("bwrap") {
            let mut cmd = Command::new("bwrap");
            cmd.args(["--ro-bind", "/", "/"])
                .args(["--dev", "/dev"])
                .args(["--proc", "/proc"])
                .arg("--bind")
                .arg(overlay_dir)
                .arg(overlay_dir);

            let basis_dir = overlay_dir.join(".basis");
            if basis_dir.exists() {
                cmd.arg("--ro-bind").arg(&basis_dir).arg(&basis_dir);
            }
            for cred_dir in host_credential_dirs() {
                if cred_dir.exists() {
                    cmd.arg("--tmpfs").arg(&cred_dir);
                }
            }

            if !allow_network {
                cmd.arg("--unshare-net");
            }
            cmd.arg("--chdir")
                .arg(overlay_dir)
                .arg("--")
                .arg(program)
                .args(args);
            return Ok(cmd);
        }
        match mode {
            ShellSandboxMode::Enforce => Err(HostError::SandboxUnavailable(
                "bubblewrap (bwrap) not found in PATH; install bwrap or enable AllowUnsandboxedFallback for local dev".to_owned(),
            )),
            ShellSandboxMode::AllowUnsandboxedFallback => {
                let mut cmd = Command::new(program);
                cmd.args(args);
                Ok(cmd)
            }
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = allow_network;
        match mode {
            ShellSandboxMode::Enforce => Err(HostError::SandboxUnavailable(
                "OS sandboxing is only supported on macOS and Linux".to_owned(),
            )),
            ShellSandboxMode::AllowUnsandboxedFallback => {
                let mut cmd = Command::new(program);
                cmd.args(args);
                Ok(cmd)
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn macos_seatbelt_profile(overlay_dir: &Path, allow_network: bool) -> String {
    let escaped_overlay = escape_seatbelt_path(overlay_dir);
    let escaped_basis = escape_seatbelt_path(&overlay_dir.join(".basis"));

    let mut deny_reads = String::new();
    for cred_dir in host_credential_dirs() {
        let escaped = escape_seatbelt_path(&cred_dir);
        deny_reads.push_str(&format!("(deny file-read* (subpath \"{escaped}\"))\n"));
    }

    let network_rule = if allow_network {
        ""
    } else {
        "(deny network*)\n"
    };

    format!(
        "(version 1)\n\
         (allow default)\n\
         {deny_reads}\
         {network_rule}\
         (deny file-write*)\n\
         (allow file-write* (subpath \"{escaped_overlay}\"))\n\
         (deny file-write* (subpath \"{escaped_basis}\"))\n\
         (allow file-write* (literal \"/dev/null\"))\n"
    )
}

#[cfg(target_os = "macos")]
fn escape_seatbelt_path(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn host_credential_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(dir) = std::env::var_os("ANTHROPIC_CONFIG_DIR") {
        let p = PathBuf::from(dir);
        if !p.as_os_str().is_empty() {
            dirs.push(p);
        }
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        let p = PathBuf::from(xdg).join("anthropic");
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        let p = PathBuf::from(home).join(".config").join("anthropic");
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    dirs
}

#[cfg(target_os = "linux")]
fn command_exists(bin: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| dir.join(bin).is_file())
}

/// Safely substitutes `{key}` placeholders in an argv template from a JSON object
/// without shell interpolation.
pub(crate) fn substitute_argv_template(
    template: &[String],
    args: &serde_json::Value,
) -> Result<Vec<String>, HostError> {
    let mut rendered = Vec::with_capacity(template.len());
    for token in template {
        let mut out = String::with_capacity(token.len());
        let mut rest = token.as_str();
        while let Some(open) = rest.find('{') {
            out.push_str(&rest[..open]);
            let after_open = &rest[open + 1..];
            let Some(close) = after_open.find('}') else {
                return Err(HostError::ConfigInvalid(format!(
                    "unterminated placeholder in command token '{token}'"
                )));
            };
            let key = &after_open[..close];
            if key.is_empty() {
                return Err(HostError::ConfigInvalid(format!(
                    "empty placeholder '{{}}' in command token '{token}'"
                )));
            }
            let val = args.get(key).ok_or_else(|| {
                HostError::InvalidArgument(format!(
                    "missing required argument '{key}' for template token '{token}'"
                ))
            })?;
            match val {
                serde_json::Value::String(s) => out.push_str(s),
                serde_json::Value::Number(n) => out.push_str(&n.to_string()),
                serde_json::Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
                other => {
                    return Err(HostError::InvalidArgument(format!(
                        "argument '{key}' must be scalar for command substitution, got {other}"
                    )));
                }
            }
            rest = &after_open[close + 1..];
        }
        out.push_str(rest);
        rendered.push(out);
    }
    Ok(rendered)
}
