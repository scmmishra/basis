use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use basis_core::Timeline;
use basis_host::{BasisConfig, ShellSandboxMode};
use basis_runtime::{
    default_interactive_capabilities, readonly_capabilities, AnthropicClient, AuditEntry, AuditLog,
    BasisRuntime, RuntimeConfig, StepOutcome, TokenUsage,
};
use basis_store::{BasisStore, QueryFilter};
use basis_vm::VmConfig;

const STARTER_BASIS_TOML: &str = r#"# Basis kernel host & LLM configuration

[llm]
model = "claude-opus-5-5"
max_tokens = 4096
viewport_token_budget = 32000

[actions.read_file]
approval = "auto"

[actions.write_file]
approval = "human"

[actions.edit_file]
approval = "human"

[actions.shell]
timeout_secs = 30
ro_approval = "auto"        # mode = "ro" (OS-enforced read-only workspace, offline)
rw_approval = "human"       # mode = "rw" on main
rw_fork_approval = "auto"   # mode = "rw" inside an isolated CoW fork
net_approval = "human"      # net = true for hosts outside [network].auto_hosts

[network]
# Hosts permitted automatically when `act("shell", { ..., net = true })` runs
# (enforced by the Rust host HTTP/CONNECT proxy + OS sandbox).
auto_hosts = [
  "registry.npmjs.org",
  "raw.githubusercontent.com",
  "api.github.com",
  "crates.io",
  "index.crates.io",
  "static.crates.io",
]
# Optional hard deny list (always returns 403 even if approved or wildcarded).
deny_hosts = []
# Block private/loopback/link-local IPs by default (SSRF protection).
allow_loopback = false

# Example hash-pinned oracle:
# [oracles.cargo_test]
# command = ["cargo", "test"]
# pinned_hash = "<64-hex-blake3>"
# timeout_secs = 120
"#;

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return Ok(());
    };

    let cwd = std::env::current_dir().map_err(|e| format!("failed to get cwd: {e}"))?;

    match cmd {
        "init" => cmd_init(&cwd),
        "chat" => {
            let readonly = args[1..].iter().any(|a| a == "--readonly");
            cmd_chat(&cwd, readonly).await
        }
        "tui" => {
            let readonly = args[1..].iter().any(|a| a == "--readonly");
            cmd_tui(&cwd, readonly).await
        }
        "log" => cmd_log(&cwd),
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(())
        }
        other => {
            print_usage();
            Err(format!("unknown subcommand '{other}'"))
        }
    }
}

fn print_usage() {
    println!(
        "Basis Layer 0 Cognitive Kernel CLI\n\n\
         Usage:\n  \
           basis init                Initialize .basis/ store and starter basis.toml\n  \
           basis chat [--readonly]   Start an interactive Read-Eval-Render session\n  \
           basis tui [--readonly]    Launch the 2-column ambient terminal workbench\n  \
           basis log                 Inspect the persisted audit trail and cell provenance"
    );
}

fn cmd_init(cwd: &Path) -> Result<(), String> {
    let store_dir = cwd.join(".basis");
    let config_path = cwd.join("basis.toml");

    if !config_path.exists() {
        fs::write(&config_path, STARTER_BASIS_TOML)
            .map_err(|e| format!("failed to write basis.toml: {e}"))?;
        println!("Created {}", config_path.display());
    } else {
        println!("Kept existing {}", config_path.display());
    }

    let config = BasisConfig::load(&config_path)
        .map_err(|e| format!("failed to load basis.toml: {e}"))?;
    let root_timeline = Timeline::root("main", default_interactive_capabilities(&config))
        .map_err(|e| format!("failed to build root timeline: {e}"))?;

    let _store = BasisStore::open_with_root(&store_dir, root_timeline)
        .map_err(|e| format!("failed to initialize .basis/ store: {e}"))?;

    println!("Initialized Basis store at {}", store_dir.display());
    Ok(())
}

async fn cmd_chat(cwd: &Path, readonly: bool) -> Result<(), String> {
    let store_dir = cwd.join(".basis");
    let config_path = cwd.join("basis.toml");
    let config = if config_path.is_file() {
        BasisConfig::load(&config_path).map_err(|e| format!("failed to load basis.toml: {e}"))?
    } else {
        BasisConfig::default()
    };

    let client = AnthropicClient::from_ant_profile(&config.llm.model, config.llm.max_tokens)
        .map_err(|e| format!("failed to initialize Anthropic client: {e}"))?;
    let profile_name = client.profile_name().to_owned();

    let caps = if readonly {
        readonly_capabilities()
    } else {
        default_interactive_capabilities(&config)
    };

    let root_timeline = Timeline::root("main", caps)
        .map_err(|e| format!("failed to build root timeline: {e}"))?;

    let runtime_cfg = RuntimeConfig {
        store_root: store_dir,
        workspace_root: PathBuf::from(cwd),
        config_base_dir: PathBuf::from(cwd),
        projections_dir: None,
        basis_config: config.clone(),
        vm_config: VmConfig::default(),
        sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
    };

    let mut runtime = BasisRuntime::open(runtime_cfg, root_timeline, Arc::new(client))
        .map_err(|e| format!("failed to open Basis runtime: {e}"))?;

    // Preserve cells, audit history, and updated `basis.toml` capabilities across sessions.
    if readonly {
        runtime.store_mut().set_ephemeral_mode(true);
        runtime
            .checkout_root()
            .map_err(|e| format!("failed to prepare readonly session on main: {e}"))?;
    } else {
        runtime
            .store_mut()
            .update_root_capabilities(default_interactive_capabilities(&config))
            .map_err(|e| format!("failed to refresh root capabilities from basis.toml: {e}"))?;
        runtime
            .checkout_root()
            .map_err(|e| format!("failed to checkout main timeline: {e}"))?;
    }

    if readonly {
        let ro_caps = readonly_capabilities();
        let active_caps = runtime.store().active_timeline().capabilities();
        let needs_attenuation = active_caps.act_verbs.iter().any(|v| !ro_caps.act_verbs.contains(v))
            || !active_caps.oracles.is_empty()
            || !active_caps.network_hosts.is_empty();
        if needs_attenuation {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0);
            let session_name = format!("readonly-{stamp}");
            runtime
                .enter_attenuated_session(&session_name, &ro_caps)
                .map_err(|e| format!("failed to enter attenuated readonly session: {e}"))?;
        }
    }

    println!(
        "Basis interactive session (model: {}, profile: {}, timeline: {}, mode: {}). Type /quit to exit.",
        config.llm.model,
        profile_name,
        runtime.store().active_timeline().name(),
        if readonly { "readonly" } else { "read-write" }
    );

    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut line = String::new();

    loop {
        print!("\nbasis> ");
        io::stdout().flush().map_err(|e| e.to_string())?;
        line.clear();
        let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        let input = line.trim();
        if input.is_empty() {
            continue;
        }
        if input == "/quit" || input == "/exit" {
            break;
        }

        runtime
            .submit_user_message(input)
            .map_err(|e| format!("failed to store Asserted message: {e}"))?;

        let mut finished_session = false;
        loop {
            let mut outcome = runtime
                .step_turn()
                .await
                .map_err(|e| format!("turn failed: {e}"))?;

            let mut should_continue = false;
            loop {
                match outcome {
                    StepOutcome::Continue {
                        usage,
                        usd_cents,
                        audit_entry,
                    } => {
                        print_turn_stats(
                            &audit_entry,
                            usage,
                            usd_cents,
                            runtime.total_tokens(),
                            runtime.total_usd_cents(),
                        );
                        should_continue = true;
                        break;
                    }
                    StepOutcome::Reply {
                        messages,
                        usage,
                        usd_cents,
                        audit_entry,
                    } => {
                        for msg in messages {
                            println!("\n{msg}");
                        }
                        print_turn_stats(
                            &audit_entry,
                            usage,
                            usd_cents,
                            runtime.total_tokens(),
                            runtime.total_usd_cents(),
                        );
                        should_continue = false;
                        break;
                    }
                    StepOutcome::Done {
                        summary,
                        usage,
                        usd_cents,
                        audit_entry,
                        ..
                    } => {
                        println!("\n[DONE] {summary}");
                        print_turn_stats(
                            &audit_entry,
                            usage,
                            usd_cents,
                            runtime.total_tokens(),
                            runtime.total_usd_cents(),
                        );
                        finished_session = true;
                        break;
                    }
                    StepOutcome::ApprovalRequired {
                        action,
                        args,
                        usage,
                        usd_cents,
                        audit_entry,
                        ..
                    } => {
                        print_turn_stats(
                            &audit_entry,
                            usage,
                            usd_cents,
                            runtime.total_tokens(),
                            runtime.total_usd_cents(),
                        );
                        println!("\n[APPROVAL REQUIRED] action={action} args={args}");
                        print!("Approve this action? [y/N]: ");
                        io::stdout().flush().map_err(|e| e.to_string())?;
                        let mut answer = String::new();
                        let _ = reader.read_line(&mut answer).map_err(|e| e.to_string())?;
                        let normalized = answer.trim().to_ascii_lowercase();
                        if normalized == "y" || normalized == "yes" {
                            outcome = runtime
                                .approve_pending_action()
                                .map_err(|e| format!("approved turn failed: {e}"))?;
                            continue;
                        } else {
                            runtime
                                .reject_pending_action("denied by human at CLI prompt")
                                .map_err(|e| format!("failed to reject action: {e}"))?;
                            println!("Action '{action}' rejected.");
                            should_continue = true;
                            break;
                        }
                    }
                }
            }

            if finished_session {
                return Ok(());
            }
            if !should_continue {
                break;
            }
        }
    }

    Ok(())
}

async fn cmd_tui(cwd: &Path, readonly: bool) -> Result<(), String> {
    let store_dir = cwd.join(".basis");
    let config_path = cwd.join("basis.toml");
    let config = if config_path.is_file() {
        BasisConfig::load(&config_path).map_err(|e| format!("failed to load basis.toml: {e}"))?
    } else {
        BasisConfig::default()
    };

    let client = AnthropicClient::from_ant_profile(&config.llm.model, config.llm.max_tokens)
        .map_err(|e| format!("failed to initialize Anthropic client: {e}"))?;

    let caps = if readonly {
        readonly_capabilities()
    } else {
        default_interactive_capabilities(&config)
    };
    let root_timeline = Timeline::root("main", caps)
        .map_err(|e| format!("failed to build root timeline: {e}"))?;

    let mut runtime = BasisRuntime::open(
        RuntimeConfig {
            store_root: store_dir,
            workspace_root: PathBuf::from(cwd),
            config_base_dir: PathBuf::from(cwd),
            projections_dir: None,
            basis_config: config.clone(),
            vm_config: VmConfig::default(),
            sandbox_mode: ShellSandboxMode::AllowUnsandboxedFallback,
        },
        root_timeline,
        Arc::new(client),
    )
    .map_err(|e| format!("failed to open Basis runtime: {e}"))?;

    if readonly {
        runtime.store_mut().set_ephemeral_mode(true);
        runtime
            .checkout_root()
            .map_err(|e| format!("failed to prepare readonly session on main: {e}"))?;

        let ro_caps = readonly_capabilities();
        let active_caps = runtime.store().active_timeline().capabilities();
        let needs_attenuation = active_caps
            .act_verbs
            .iter()
            .any(|v| !ro_caps.act_verbs.contains(v))
            || !active_caps.oracles.is_empty()
            || !active_caps.network_hosts.is_empty();
        if needs_attenuation {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0);
            let session_name = format!("readonly-{stamp}");
            runtime
                .enter_attenuated_session(&session_name, &ro_caps)
                .map_err(|e| format!("failed to enter attenuated readonly session: {e}"))?;
        }
    } else {
        runtime
            .store_mut()
            .update_root_capabilities(default_interactive_capabilities(&config))
            .map_err(|e| format!("failed to refresh root capabilities from basis.toml: {e}"))?;
        runtime
            .checkout_root()
            .map_err(|e| format!("failed to checkout main timeline: {e}"))?;
    }

    basis_tui::run_tui(runtime).await
}

fn print_turn_stats(
    entry: &AuditEntry,
    usage: TokenUsage,
    usd_cents: u64,
    total_tokens: u64,
    total_usd_cents: u64,
) {
    println!(
        "[turn {} | timeline={} | in={} out={} cache_w={} cache_r={} | cost={}c | total={} tok (${:.2})]",
        entry.turn,
        entry.timeline,
        usage.input_tokens,
        usage.output_tokens,
        usage.cache_creation_input_tokens,
        usage.cache_read_input_tokens,
        usd_cents,
        total_tokens,
        total_usd_cents as f64 / 100.0
    );
}

fn cmd_log(cwd: &Path) -> Result<(), String> {
    let store_dir = cwd.join(".basis");
    let audit_log = AuditLog::new(store_dir.join("audit.jsonl"));
    let entries = audit_log
        .read_all()
        .map_err(|e| format!("failed to read audit log: {e}"))?;

    if entries.is_empty() {
        println!("No audit entries recorded yet.");
    } else {
        let distinct_turns: std::collections::BTreeSet<u64> =
            entries.iter().map(|e| e.turn).collect();
        let total_tokens: u64 = entries.iter().map(|e| e.usage.total_tokens()).sum();
        let total_cache_r: u64 = entries.iter().map(|e| e.usage.cache_read_input_tokens).sum();
        let total_cents: u64 = entries.iter().map(|e| e.usd_cents).sum();

        println!(
            "=== Basis Audit Trail ({} turns, {} entries) ===",
            distinct_turns.len(),
            entries.len()
        );
        for entry in &entries {
            let syscalls: Vec<String> = entry
                .syscalls
                .iter()
                .map(|s| format!("{}({})", s.name, s.detail))
                .collect();
            println!(
                "Turn {} [{}] pin={} viewport={} tokens={} (cache_w={}, cache_r={}) cost={}c",
                entry.turn,
                entry.timeline,
                entry.snapshot_pin,
                &entry.viewport_hash.to_hex()[..12],
                entry.usage.total_tokens(),
                entry.usage.cache_creation_input_tokens,
                entry.usage.cache_read_input_tokens,
                entry.usd_cents
            );
            println!(
                "  syscalls: {}",
                if syscalls.is_empty() {
                    "<none>".to_owned()
                } else {
                    syscalls.join(", ")
                }
            );
            println!("  outcome:  {:?}", entry.outcome);
        }
        println!(
            "Total: {total_tokens} tokens (cache_r={total_cache_r}) · ${}.{:02}",
            total_cents / 100,
            total_cents % 100
        );
    }

    if store_dir.join("meta.redb").is_file() {
        match BasisStore::open(&store_dir) {
            Ok(mut store) => {
                if let Some(last_timeline) = entries.last().map(|e| e.timeline.as_str()) {
                    let _ = store.checkout_ephemeral(last_timeline);
                }
                let cells = store
                    .query(&QueryFilter::all())
                    .map_err(|e| format!("failed to query cells: {e}"))?;
                println!(
                    "\n=== Active Timeline '{}' Cells ({}) ===",
                    store.active_timeline().name(),
                    cells.len()
                );
                for cell in cells {
                    println!(
                        "  [{} | {} | key={}] deps={}",
                        &cell.id().to_string()[..12],
                        cell.provenance(),
                        cell.key().unwrap_or("<anonymous>"),
                        cell.depends_on().len()
                    );
                }
            }
            Err(err) => {
                let msg = err.to_string();
                if msg.contains("Database already open") || msg.contains("Cannot acquire lock") {
                    println!(
                        "\n(Note: .basis/meta.redb is locked by an active Basis session; showing audit trail only.)"
                    );
                } else {
                    return Err(format!("failed to open .basis/ store: {err}"));
                }
            }
        }
    }

    Ok(())
}
