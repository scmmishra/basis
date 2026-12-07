use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

use basis_core::{CapabilityKind, CapabilitySet};
use basis_host::{
    ApprovalPolicy, BasisConfig, HostActionDriver, HostError, OverlayManager, ShellSandboxMode,
};
use basis_vm::ActionRequest;
use serde_json::json;
use tempfile::TempDir;

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn shell_caps(network_hosts: &[&str]) -> CapabilitySet {
    CapabilitySet {
        fs_globs: set(&["**"]),
        act_verbs: set(&["read_file", "write_file", "edit_file", "shell"]),
        oracles: set(&[]),
        network_hosts: set(network_hosts),
        max_fork_depth: 3,
    }
}

#[test]
fn default_llm_config_uses_generous_max_tokens_and_validates_effort() {
    let cfg = BasisConfig::default();
    assert_eq!(cfg.llm.max_tokens, 32_768);
    assert_eq!(cfg.llm.effort, None);
    assert!(cfg.validate().is_ok());

    let parsed = BasisConfig::from_toml_str(
        r#"
[llm]
model = "claude-opus-5-5"
max_tokens = 16384
effort = "medium"
"#,
    )
    .expect("valid llm config must parse");
    assert_eq!(parsed.llm.max_tokens, 16_384);
    assert_eq!(parsed.llm.effort.as_deref(), Some("medium"));

    let zero_tokens = BasisConfig::from_toml_str("[llm]\nmax_tokens = 0\n");
    assert!(matches!(zero_tokens, Err(HostError::ConfigInvalid(_))));

    let empty_effort = BasisConfig::from_toml_str("[llm]\neffort = \"   \"\n");
    assert!(matches!(empty_effort, Err(HostError::ConfigInvalid(_))));
}

#[test]
fn config_validates_network_patterns_and_shell_effect_approvals() {
    let valid = BasisConfig::from_toml_str(
        r#"
[actions.shell]
timeout_secs = 30
ro_approval = "auto"
rw_approval = "human"
rw_fork_approval = "auto"
net_approval = "human"

[network]
auto_hosts = ["registry.npmjs.org", "*.github.com", "localhost:8080"]
deny_hosts = ["metadata.google.internal"]
allow_loopback = false
"#,
    )
    .expect("valid effect-scoped shell & network config must parse");

    assert_eq!(valid.network.auto_hosts.len(), 3);
    assert_eq!(valid.network.deny_hosts, vec!["metadata.google.internal"]);
    assert!(!valid.network.allow_loopback);
    assert_eq!(valid.shell_ro_approval(), ApprovalPolicy::Auto);
    assert_eq!(valid.shell_rw_approval(false), ApprovalPolicy::Human);
    assert_eq!(valid.shell_rw_approval(true), ApprovalPolicy::Auto);
    assert_eq!(valid.shell_net_approval(), ApprovalPolicy::Human);
    assert!(valid.has_any_network_action());

    // Invalid host pattern in auto_hosts or deny_hosts is rejected.
    let bad_auto = BasisConfig::from_toml_str(
        r#"
[network]
auto_hosts = ["https://registry.npmjs.org"]
"#,
    );
    assert!(matches!(bad_auto, Err(HostError::ConfigInvalid(_))));

    let bad_deny = BasisConfig::from_toml_str(
        r#"
[network]
deny_hosts = ["bad/path"]
"#,
    );
    assert!(matches!(bad_deny, Err(HostError::ConfigInvalid(_))));

    // Shell effect approval fields are rejected on non-shell actions.
    let bad_action = BasisConfig::from_toml_str(
        r#"
[actions.read_file]
ro_approval = "auto"
"#,
    );
    assert!(matches!(bad_action, Err(HostError::ConfigInvalid(_))));

    // Legacy `approval = "deny"` on [actions.shell] denies all modes.
    let denied_shell = BasisConfig::from_toml_str(
        r#"
[actions.shell]
approval = "deny"
"#,
    )
    .unwrap();
    assert_eq!(denied_shell.shell_ro_approval(), ApprovalPolicy::Deny);
    assert_eq!(denied_shell.shell_rw_approval(false), ApprovalPolicy::Deny);
    assert_eq!(denied_shell.shell_rw_approval(true), ApprovalPolicy::Deny);
    assert_eq!(denied_shell.shell_net_approval(), ApprovalPolicy::Deny);
    assert!(!denied_shell.has_any_network_action());
}

#[test]
fn ro_shell_allows_arbitrary_interpreters_and_subshells_while_os_blocks_writes_and_network() {
    let overlays_tmp = TempDir::new().unwrap();
    let main_ws = TempDir::new().unwrap();
    fs::write(
        main_ws.path().join("package.json"),
        r#"{"name":"demo","version":"5.1.2"}"#,
    )
    .unwrap();

    // Even with legacy `approval = "human"`, `mode = "ro"` (default) auto-runs when OS sandbox is active.
    let cfg = BasisConfig::from_toml_str(
        r#"
[actions.shell]
approval = "human"
timeout_secs = 15
"#,
    )
    .unwrap();

    let overlays = Arc::new(Mutex::new(
        OverlayManager::new(overlays_tmp.path(), main_ws.path()).unwrap(),
    ));
    let active = Arc::new(Mutex::new("main".to_owned()));
    let mut driver = HostActionDriver::new(cfg, overlays, active, ShellSandboxMode::Enforce);
    let caps = shell_caps(&["*"]);

    // 1. Arbitrary interpreter + subshell + pipe + chain runs automatically with zero ApprovalRequired.
    let out = driver
        .execute_host(
            &ActionRequest {
                action: "shell".to_owned(),
                args: json!({
                    "cmd": "python3 -c \"import json; print(json.load(open('package.json'))['version'])\"; (echo hi | head -n 1)"
                }),
            },
            &caps,
        )
        .expect("default mode='ro' must auto-run arbitrary read-only syntax");
    let val: serde_json::Value = serde_json::from_slice(&out.payload).unwrap();
    assert_eq!(val["exit_code"], 0, "stderr: {}", val["stderr"]);
    let stdout = val["stdout"].as_str().unwrap();
    assert!(stdout.contains("5.1.2"), "stdout: {stdout}");
    assert!(stdout.contains("hi"), "stdout: {stdout}");

    // 2. Attempting to write to the workspace in default `mode = "ro"` is blocked by the OS sandbox!
    let write_out = driver
        .execute_host(
            &ActionRequest {
                action: "shell".to_owned(),
                args: json!({ "cmd": "touch pwn.txt" }),
            },
            &caps,
        )
        .expect("mode='ro' runs without prompting; OS enforces read-only");
    let write_val: serde_json::Value = serde_json::from_slice(&write_out.payload).unwrap();
    assert_ne!(
        write_val["exit_code"], 0,
        "OS sandbox must reject workspace writes in mode='ro': {write_val}"
    );
    assert!(
        !main_ws.path().join("pwn.txt").exists(),
        "pwn.txt must not be created in mode='ro'"
    );

    // 3. Ephemeral $TMPDIR scratch writes succeed inside `mode = "ro"` and clean up on exit.
    let scratch_out = driver
        .execute_host(
            &ActionRequest {
                action: "shell".to_owned(),
                args: json!({
                    "cmd": "printf 'ok' > \"$TMPDIR/ok.txt\" && cat \"$TMPDIR/ok.txt\" && printf '|%s' \"$TMPDIR\""
                }),
            },
            &caps,
        )
        .unwrap();
    let scratch_val: serde_json::Value = serde_json::from_slice(&scratch_out.payload).unwrap();
    assert_eq!(
        scratch_val["exit_code"], 0,
        "scratch write failed: {}",
        scratch_val["stderr"]
    );
    let parts: Vec<&str> = scratch_val["stdout"].as_str().unwrap().split('|').collect();
    assert_eq!(parts[0], "ok");
    assert!(
        !std::path::Path::new(parts[1]).exists(),
        "ephemeral scratch dir must be cleaned up after exit"
    );

    // 4. Default `net = false` stays strictly offline even when capabilities include `*`.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let net_out = driver
        .execute_host(
            &ActionRequest {
                action: "shell".to_owned(),
                args: json!({
                    "cmd": format!("python3 -c \"import socket; socket.create_connection(('127.0.0.1', {port}), timeout=1)\"")
                }),
            },
            &caps,
        )
        .unwrap();
    let net_val: serde_json::Value = serde_json::from_slice(&net_out.payload).unwrap();
    assert_ne!(
        net_val["exit_code"], 0,
        "default net=false must block outbound sockets in OS sandbox"
    );
    drop(listener);
}

#[test]
fn rw_shell_requires_approval_on_main_and_auto_runs_inside_cow_fork() {
    let overlays_tmp = TempDir::new().unwrap();
    let main_ws = TempDir::new().unwrap();
    fs::write(main_ws.path().join("base.txt"), "base\n").unwrap();

    let cfg = BasisConfig::from_toml_str(
        r#"
[actions.shell]
ro_approval = "auto"
rw_approval = "human"
rw_fork_approval = "auto"
"#,
    )
    .unwrap();

    let mut mgr = OverlayManager::new(overlays_tmp.path(), main_ws.path()).unwrap();
    mgr.fork_overlay("main", "exp").unwrap();
    let exp_dir = mgr.overlay_dir("exp").unwrap().to_path_buf();
    let overlays = Arc::new(Mutex::new(mgr));
    let active = Arc::new(Mutex::new("main".to_owned()));
    let mut driver = HostActionDriver::new(cfg, overlays, active, ShellSandboxMode::Enforce);
    let caps = shell_caps(&[]);

    // 1. On `main`: `mode = "rw"` requires human approval.
    let main_rw_req = ActionRequest {
        action: "shell".to_owned(),
        args: json!({ "cmd": "echo hi > out.txt", "mode": "rw" }),
    };
    assert!(matches!(
        driver.execute_host(&main_rw_req, &caps),
        Err(HostError::ApprovalRequired { .. })
    ));
    assert!(!main_ws.path().join("out.txt").exists());

    // Once approved, `mode = "rw"` writes into `main` overlay.
    driver.approve_once_call("shell", main_rw_req.args.clone());
    let main_out = driver.execute_host(&main_rw_req, &caps).unwrap();
    let main_val: serde_json::Value = serde_json::from_slice(&main_out.payload).unwrap();
    assert_eq!(main_val["exit_code"], 0, "stderr: {}", main_val["stderr"]);
    assert_eq!(
        fs::read_to_string(main_ws.path().join("out.txt")).unwrap().trim(),
        "hi"
    );

    // 2. Inside CoW fork `exp`: `mode = "rw"` runs automatically without prompting and isolates writes.
    driver.set_active_timeline("exp").unwrap();
    let fork_out = driver
        .execute_host(
            &ActionRequest {
                action: "shell".to_owned(),
                args: json!({ "cmd": "echo fork-hi > fork_out.txt", "mode": "rw" }),
            },
            &caps,
        )
        .expect("mode='rw' inside fork must auto-run per rw_fork_approval='auto'");
    let fork_val: serde_json::Value = serde_json::from_slice(&fork_out.payload).unwrap();
    assert_eq!(fork_val["exit_code"], 0, "stderr: {}", fork_val["stderr"]);
    assert_eq!(
        fs::read_to_string(exp_dir.join("fork_out.txt")).unwrap().trim(),
        "fork-hi"
    );
    assert!(
        !main_ws.path().join("fork_out.txt").exists(),
        "fork writes must not leak to main"
    );

    // 3. Mutating `git commit` inside a fork is STILL blocked by `.git` attenuation.
    let git_denied = driver.execute_host(
        &ActionRequest {
            action: "shell".to_owned(),
            args: json!({ "cmd": "git commit -m nope", "mode": "rw" }),
        },
        &caps,
    );
    assert!(matches!(
        git_denied,
        Err(HostError::CapabilityDenied {
            kind: CapabilityKind::ActVerb,
            ..
        })
    ));
}

#[test]
fn host_proxy_enforces_allowed_hosts_blocks_unlisted_and_prevents_ssrf() {
    let overlays_tmp = TempDir::new().unwrap();
    let main_ws = TempDir::new().unwrap();

    // Spin up a local loopback HTTP test server on 127.0.0.1:<port>.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        for _ in 0..4 {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nproxy-ok\n",
                );
            }
        }
    });

    // Second loopback server on another port to verify Seatbelt blocks raw direct sockets bypassing proxy.
    let bypass_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let bypass_port = bypass_listener.local_addr().unwrap().port();

    let cfg_toml = format!(
        r#"
[actions.shell]
ro_approval = "auto"
rw_approval = "human"
net_approval = "human"

[network]
auto_hosts = ["localhost:{port}"]
deny_hosts = ["blocked.example.com"]
allow_loopback = true
"#
    );
    let cfg = BasisConfig::from_toml_str(&cfg_toml).unwrap();

    let overlays = Arc::new(Mutex::new(
        OverlayManager::new(overlays_tmp.path(), main_ws.path()).unwrap(),
    ));
    let active = Arc::new(Mutex::new("main".to_owned()));
    let mut driver = HostActionDriver::new(cfg, overlays.clone(), active.clone(), ShellSandboxMode::Enforce);
    let net_caps = shell_caps(&["*"]);
    let narrow_caps = shell_caps(&[&format!("localhost:{port}")]);
    let offline_caps = shell_caps(&[]);

    // 1. Empty `network_hosts` denies `net = true` immediately with CapabilityDenied.
    let denied_offline = driver.execute_host(
        &ActionRequest {
            action: "shell".to_owned(),
            args: json!({ "cmd": format!("curl -sS http://localhost:{port}/ok"), "net": true }),
        },
        &offline_caps,
    );
    assert!(matches!(
        denied_offline,
        Err(HostError::CapabilityDenied {
            kind: CapabilityKind::NetworkHost,
            ..
        })
    ));

    // 2. `net = true` targeting auto_hosts runs auto-approved through the host proxy and returns 200 OK!
    let ok_out = driver
        .execute_host(
            &ActionRequest {
                action: "shell".to_owned(),
                args: json!({ "cmd": format!("curl -sS http://localhost:{port}/ok"), "net": true }),
            },
            &net_caps,
        )
        .expect("net=true against auto_hosts must auto-run");
    let ok_val: serde_json::Value = serde_json::from_slice(&ok_out.payload).unwrap();
    assert_eq!(ok_val["exit_code"], 0, "stderr: {}", ok_val["stderr"]);
    assert_eq!(ok_val["stdout"].as_str().unwrap().trim(), "proxy-ok");
    assert!(ok_val.get("blocked_hosts").is_none());

    // 3. Requesting an unlisted host through the proxy gets 403 Forbidden and records `blocked_hosts`.
    let blocked_out = driver
        .execute_host(
            &ActionRequest {
                action: "shell".to_owned(),
                args: json!({
                    "cmd": "curl -sS -i http://evil.example.com/secret || true",
                    "net": true
                }),
            },
            &net_caps,
        )
        .unwrap();
    let blocked_val: serde_json::Value = serde_json::from_slice(&blocked_out.payload).unwrap();
    assert!(
        blocked_val["stdout"].as_str().unwrap().contains("403"),
        "expected 403 Forbidden from host proxy, got: {blocked_val}"
    );
    let blocked_hosts = blocked_val["blocked_hosts"]
        .as_array()
        .expect("blocked_hosts must be surfaced in shell output JSON");
    assert!(
        blocked_hosts.iter().any(|h| h.as_str() == Some("evil.example.com")),
        "expected evil.example.com in blocked_hosts, got: {blocked_hosts:?}"
    );

    // 4. CONNECT tunnel to an unlisted host also returns 403 Forbidden and records `blocked_hosts`.
    let connect_blocked = driver
        .execute_host(
            &ActionRequest {
                action: "shell".to_owned(),
                args: json!({
                    "cmd": "python3 -c \"import os, socket; host, port = os.environ['HTTPS_PROXY'].replace('http://','').split(':'); s=socket.create_connection((host, int(port)), timeout=2); s.sendall(b'CONNECT evil-tls.example.com:443 HTTP/1.1\\r\\nHost: evil-tls.example.com:443\\r\\n\\r\\n'); print(s.recv(512).decode())\"",
                    "net": true
                }),
            },
            &net_caps,
        )
        .unwrap();
    let connect_val: serde_json::Value = serde_json::from_slice(&connect_blocked.payload).unwrap();
    assert!(
        connect_val["stdout"].as_str().unwrap().contains("403"),
        "expected 403 on CONNECT to unlisted host, got: {connect_val}"
    );
    assert!(
        connect_val["blocked_hosts"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|h| h.as_str() == Some("evil-tls.example.com"))),
        "expected evil-tls.example.com in blocked_hosts: {connect_val}"
    );

    // 5. On macOS Seatbelt, bypassing the proxy with a direct TCP socket to another loopback port is blocked!
    #[cfg(target_os = "macos")]
    {
        let raw_out = driver
            .execute_host(
                &ActionRequest {
                    action: "shell".to_owned(),
                    args: json!({
                        "cmd": format!("python3 -c \"import socket; socket.create_connection(('127.0.0.1', {bypass_port}), timeout=1)\""),
                        "net": true
                    }),
                },
                &net_caps,
            )
            .unwrap();
        let raw_val: serde_json::Value = serde_json::from_slice(&raw_out.payload).unwrap();
        assert_ne!(
            raw_val["exit_code"], 0,
            "macOS Seatbelt must physically block raw TCP sockets to non-proxy ports"
        );
    }

    // 6. Explicit `hosts` outside `auto_hosts` triggers ApprovalRequired (when covered by capabilities),
    //    and CapabilityDenied when NOT covered by child capabilities!
    let explicit_req = ActionRequest {
        action: "shell".to_owned(),
        args: json!({
            "cmd": "curl -sS http://example.com/",
            "net": true,
            "hosts": ["example.com"]
        }),
    };
    assert!(matches!(
        driver.execute_host(&explicit_req, &net_caps),
        Err(HostError::ApprovalRequired { .. })
    ));
    assert!(matches!(
        driver.execute_host(&explicit_req, &narrow_caps),
        Err(HostError::CapabilityDenied {
            kind: CapabilityKind::NetworkHost,
            ..
        })
    ));

    // 7. list_capabilities("shell") reports auto_hosts when network_hosts covers them, offline otherwise.
    {
        use basis_vm::ActionHandler;
        let schemas_net = driver.list_capabilities("shell", &net_caps);
        assert_eq!(schemas_net.len(), 1);
        assert!(
            schemas_net[0]
                .description
                .contains(&format!("localhost:{port}")),
            "expected auto_hosts in shell capability description, got: {}",
            schemas_net[0].description
        );
        assert!(schemas_net[0].args_schema.get("mode?").is_some());
        assert!(schemas_net[0].args_schema.get("net?").is_some());
        assert!(schemas_net[0].args_schema.get("hosts?").is_some());

        let schemas_off = driver.list_capabilities("shell", &offline_caps);
        assert_eq!(schemas_off.len(), 1);
        assert!(
            schemas_off[0].description.contains("offline"),
            "expected offline shell capability description, got: {}",
            schemas_off[0].description
        );
    }

    // 8. With `allow_loopback = false` (default SSRF guard), connecting to localhost via proxy is blocked with 403!
    let ssrf_cfg = BasisConfig::from_toml_str(&format!(
        r#"
[network]
auto_hosts = ["localhost:{port}"]
allow_loopback = false
"#
    ))
    .unwrap();
    let mut ssrf_driver =
        HostActionDriver::new(ssrf_cfg, overlays, active, ShellSandboxMode::Enforce);
    let ssrf_out = ssrf_driver
        .execute_host(
            &ActionRequest {
                action: "shell".to_owned(),
                args: json!({
                    "cmd": format!("curl -sS -i http://localhost:{port}/ssrf || true"),
                    "net": true
                }),
            },
            &net_caps,
        )
        .unwrap();
    let ssrf_val: serde_json::Value = serde_json::from_slice(&ssrf_out.payload).unwrap();
    assert!(
        ssrf_val["stdout"].as_str().unwrap().contains("403"),
        "SSRF guard must block loopback when allow_loopback=false, got: {ssrf_val}"
    );
    assert!(
        ssrf_val["blocked_hosts"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|h| h.as_str() == Some("localhost"))),
        "expected localhost in blocked_hosts under SSRF block: {ssrf_val}"
    );

    // Cleanly wake and join test server.
    for _ in 0..4 {
        let _ = std::net::TcpStream::connect(("127.0.0.1", port));
    }
    let _ = server.join();
    drop(bypass_listener);
}

#[test]
fn unsandboxed_fallback_downgrades_ro_to_human() {
    let overlays_tmp = TempDir::new().unwrap();
    let main_ws = TempDir::new().unwrap();

    let cfg = BasisConfig::from_toml_str(
        r#"
[actions.shell]
ro_approval = "auto"
"#,
    )
    .unwrap();
    assert_eq!(cfg.effective_shell_ro_approval(true), ApprovalPolicy::Auto);
    assert_eq!(
        cfg.effective_shell_ro_approval(false),
        ApprovalPolicy::Human
    );

    let overlays = Arc::new(Mutex::new(
        OverlayManager::new(overlays_tmp.path(), main_ws.path()).unwrap(),
    ));
    let active = Arc::new(Mutex::new("main".to_owned()));
    let mut driver = HostActionDriver::new(
        cfg,
        overlays,
        active,
        ShellSandboxMode::AllowUnsandboxedFallback,
    )
    .force_sandbox_unavailable();

    let caps = shell_caps(&[]);
    let res = driver.execute_host(
        &ActionRequest {
            action: "shell".to_owned(),
            args: json!({ "cmd": "echo hi" }),
        },
        &caps,
    );
    assert!(
        matches!(res, Err(HostError::ApprovalRequired { .. })),
        "when OS sandbox is unavailable, mode='ro' must fail closed to ApprovalRequired, got: {res:?}"
    );
}

#[test]
fn fork_approval_auto_allows_writes_on_fork_while_requiring_human_on_main_and_respecting_deny() {
    let overlays_tmp = TempDir::new().unwrap();
    let main_ws = TempDir::new().unwrap();
    fs::write(main_ws.path().join("note.txt"), "hello world\n").unwrap();

    // [actions.shell] rejects fork_approval (must use rw_fork_approval).
    let bad_shell = BasisConfig::from_toml_str("[actions.shell]\nfork_approval = \"auto\"\n");
    assert!(matches!(bad_shell, Err(HostError::ConfigInvalid(_))));

    let cfg = BasisConfig::from_toml_str(
        r#"
[actions.write_file]
approval = "human"

[actions.edit_file]
approval = "human"

[actions.external_hook]
command = ["echo", "external"]
approval = "human"

[actions.blocked_action]
command = ["echo", "nope"]
approval = "deny"
fork_approval = "auto"
"#,
    )
    .expect("fork_approval config must parse");

    // Overlay-local FS primitives default to Auto on forks without extra config.
    assert_eq!(
        cfg.approval_for_timeline("write_file", false),
        ApprovalPolicy::Human
    );
    assert_eq!(
        cfg.approval_for_timeline("write_file", true),
        ApprovalPolicy::Auto
    );
    assert_eq!(
        cfg.approval_for_timeline("edit_file", true),
        ApprovalPolicy::Auto
    );
    // Custom / external actions inherit `approval` on forks (never auto-approved implicitly).
    assert_eq!(
        cfg.approval_for_timeline("external_hook", true),
        ApprovalPolicy::Human
    );
    // Top-level Deny always wins over fork_approval.
    assert_eq!(
        cfg.approval_for_timeline("blocked_action", true),
        ApprovalPolicy::Deny
    );
    // Explicit fork_approval = "human" tightens a fork back to Human.
    let tightened = BasisConfig::from_toml_str(
        "[actions.write_file]\napproval = \"human\"\nfork_approval = \"human\"\n",
    )
    .unwrap();
    assert_eq!(
        tightened.approval_for_timeline("write_file", true),
        ApprovalPolicy::Human
    );

    let overlays = Arc::new(Mutex::new(
        OverlayManager::new(overlays_tmp.path(), main_ws.path()).unwrap(),
    ));
    overlays.lock().unwrap().fork_overlay("main", "feat").unwrap();
    let active = Arc::new(Mutex::new("main".to_owned()));
    let mut driver = HostActionDriver::new(
        cfg,
        Arc::clone(&overlays),
        Arc::clone(&active),
        ShellSandboxMode::AllowUnsandboxedFallback,
    );
    let caps = shell_caps(&[]);

    // On main: write_file requires human approval.
    let main_write = driver.execute_host(
        &ActionRequest {
            action: "write_file".to_owned(),
            args: json!({ "path": "out.txt", "content": "main\n" }),
        },
        &caps,
    );
    assert!(matches!(main_write, Err(HostError::ApprovalRequired { .. })));

    // On isolated CoW fork: write_file and edit_file auto-succeed without human approval.
    driver.set_active_timeline("feat").unwrap();
    driver
        .execute_host(
            &ActionRequest {
                action: "write_file".to_owned(),
                args: json!({ "path": "out.txt", "content": "fork\n" }),
            },
            &caps,
        )
        .expect("write_file with fork_approval = 'auto' must succeed on fork");
    driver
        .execute_host(
            &ActionRequest {
                action: "edit_file".to_owned(),
                args: json!({ "path": "note.txt", "old_str": "world", "new_str": "fork" }),
            },
            &caps,
        )
        .expect("edit_file with fork_approval = 'auto' must succeed on fork");

    // Main workspace must remain untouched.
    assert!(!main_ws.path().join("out.txt").exists());
    assert_eq!(
        fs::read_to_string(main_ws.path().join("note.txt")).unwrap(),
        "hello world\n"
    );
}

#[test]
fn proxy_sandbox_injects_node_use_env_proxy() {
    let overlays_tmp = TempDir::new().unwrap();
    let main_ws = TempDir::new().unwrap();

    let cfg = BasisConfig::from_toml_str(
        r#"
[actions.shell]
ro_approval = "auto"

[network]
auto_hosts = ["example.com"]
"#,
    )
    .unwrap();

    let overlays = Arc::new(Mutex::new(
        OverlayManager::new(overlays_tmp.path(), main_ws.path()).unwrap(),
    ));
    let active = Arc::new(Mutex::new("main".to_owned()));
    let mut driver = HostActionDriver::new(
        cfg,
        overlays,
        active,
        ShellSandboxMode::AllowUnsandboxedFallback,
    );
    let caps = shell_caps(&["example.com"]);

    let out = driver
        .execute_host(
            &ActionRequest {
                action: "shell".to_owned(),
                args: json!({
                    "cmd": "printf 'NODE_USE_ENV_PROXY=%s' \"$NODE_USE_ENV_PROXY\"",
                    "net": true,
                    "hosts": ["example.com"]
                }),
            },
            &caps,
        )
        .expect("proxy-enabled shell command must succeed");

    let val: serde_json::Value = serde_json::from_slice(&out.payload).unwrap();
    assert_eq!(val["exit_code"], 0);
    assert_eq!(val["stdout"], "NODE_USE_ENV_PROXY=1");
}
