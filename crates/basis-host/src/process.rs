use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::HostError;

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
/// When `sandboxed` is `true`, wraps execution in macOS `sandbox-exec` (Seatbelt)
/// restricting writes to `overlay_dir` (and `/dev/null`) with network denied, or
/// Linux `bwrap` when available.
pub(crate) fn run_command_bounded(
    program: &str,
    args: &[String],
    overlay_dir: &Path,
    timeout_secs: u64,
    sandbox_mode: ShellSandboxMode,
    sandboxed: bool,
) -> Result<CommandOutput, HostError> {
    let mut cmd = if sandboxed {
        build_sandboxed_command(program, args, overlay_dir, sandbox_mode)?
    } else {
        let mut c = Command::new(program);
        c.args(args);
        c
    };

    cmd.current_dir(overlay_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn()?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stdout_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    });
    let stderr_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stderr_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_handle.join();
            let _ = stderr_handle.join();
            return Err(HostError::CommandTimeout {
                command: format!("{program} {}", args.join(" ")),
                timeout_secs,
            });
        }
        thread::sleep(Duration::from_millis(5));
    };

    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();
    let exit_code = status.code().unwrap_or(-1);

    Ok(CommandOutput {
        stdout,
        stderr,
        exit_code,
    })
}

fn build_sandboxed_command(
    program: &str,
    args: &[String],
    overlay_dir: &Path,
    mode: ShellSandboxMode,
) -> Result<Command, HostError> {
    #[cfg(target_os = "macos")]
    {
        if Path::new("/usr/bin/sandbox-exec").is_file() {
            let profile = macos_seatbelt_profile(overlay_dir);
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
                .arg(overlay_dir)
                .arg("--unshare-net")
                .arg("--chdir")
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
fn macos_seatbelt_profile(overlay_dir: &Path) -> String {
    let raw = overlay_dir.to_string_lossy();
    let escaped = raw.replace('\\', "\\\\").replace('"', "\\\"");
    format!(
        "(version 1)\n\
         (allow default)\n\
         (deny network*)\n\
         (deny file-write*)\n\
         (allow file-write* (subpath \"{escaped}\"))\n\
         (allow file-write* (literal \"/dev/null\"))\n"
    )
}

#[cfg(target_os = "linux")]
fn command_exists(bin: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| dir.join(bin).is_file())
}

/// Safely substitutes `{key}` placeholders in an argv template from a JSON object
/// without invoking a shell (preventing shell injection).
pub(crate) fn substitute_argv_template(
    template: &[String],
    args: &serde_json::Value,
) -> Result<Vec<String>, HostError> {
    let mut rendered = Vec::with_capacity(template.len());
    for part in template {
        let mut out = String::with_capacity(part.len());
        let mut rest = part.as_str();
        while let Some(open) = rest.find('{') {
            out.push_str(&rest[..open]);
            let after_open = &rest[open + 1..];
            let Some(close) = after_open.find('}') else {
                return Err(HostError::ConfigInvalid(format!(
                    "unclosed placeholder in command template '{part}'"
                )));
            };
            let key = &after_open[..close];
            let val = args.get(key).ok_or_else(|| {
                HostError::InvalidArgument(format!("missing required template argument '{key}'"))
            })?;
            match val {
                serde_json::Value::String(s) => out.push_str(s),
                serde_json::Value::Number(n) => out.push_str(&n.to_string()),
                serde_json::Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
                _ => {
                    return Err(HostError::InvalidArgument(format!(
                        "template argument '{key}' must be a string, number, or boolean"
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
