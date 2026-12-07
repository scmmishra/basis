use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use basis_core::{Budget, BudgetLimits, Timeline};
use basis_host::{BasisConfig, ShellSandboxMode};
use basis_runtime::{
    default_interactive_capabilities, readonly_capabilities, AnthropicClient, BasisRuntime,
    RuntimeConfig,
};
use basis_tui::run_tui;
use basis_vm::VmConfig;

#[tokio::main]
async fn main() -> ExitCode {
    match launch().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn default_session_budget() -> Budget {
    Budget::new(BudgetLimits {
        max_tokens: 500_000,
        max_usd_cents: 1_000,
        max_wall_secs: 3_600,
        max_turns: 100,
    })
}

async fn launch() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("Usage: basis-tui [--readonly]");
        return Ok(());
    }
    if std::env::var("BASIS_TUI_TEST_PANIC").as_deref() == Ok("1") {
        return basis_tui::trigger_panic_hook_test();
    }
    let readonly = args.iter().any(|a| a == "--readonly");

    let cwd = std::env::current_dir().map_err(|e| format!("failed to get cwd: {e}"))?;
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
    let root_timeline = Timeline::root("main", caps, default_session_budget())
        .map_err(|e| format!("failed to build root timeline: {e}"))?;

    let mut runtime = BasisRuntime::open(
        RuntimeConfig {
            store_root: store_dir,
            workspace_root: PathBuf::from(&cwd),
            config_base_dir: PathBuf::from(&cwd),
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
            .checkout_root(Some(default_session_budget()))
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
            runtime
                .enter_attenuated_session(&format!("readonly-{stamp}"), &ro_caps)
                .map_err(|e| format!("failed to enter readonly session: {e}"))?;
        }
    } else {
        runtime
            .store_mut()
            .update_root_capabilities(default_interactive_capabilities(&config))
            .map_err(|e| format!("failed to refresh root capabilities: {e}"))?;
        runtime
            .checkout_root(Some(default_session_budget()))
            .map_err(|e| format!("failed to checkout main timeline: {e}"))?;
    }

    run_tui(runtime).await
}
