use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use basis_core::{
    Budget, BudgetLimits, CapabilityKind, CapabilitySet, Hash, Provenance, Timeline,
};
use basis_store::{BasisStore, QueryFilter};
use basis_vm::{
    ActionRequest, BasisVm, HostCallbacks, UnsupportedSpawnHandler, VmError,
};
use basis_host::{
    apply_file_mutations, ApprovalPolicy, BasisConfig, HostActionDriver, HostError,
    HostOracleRunner, OracleConfig, OverlayManager, ShellSandboxMode,
};
use serde_json::json;
use tempfile::TempDir;

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn full_caps() -> CapabilitySet {
    CapabilitySet {
        fs_globs: set(&["src/**", "tests/**", "scripts/**", "*.txt"]),
        act_verbs: set(&["read_file", "write_file", "edit_file", "shell", "git_status"]),
        oracles: set(&["test_oracle"]),
        network_hosts: set(&[]),
        max_fork_depth: 4,
    }
}

// ---------------------------------------------------------------------------
// 1. Path traversal & symlink escape rejection
// ---------------------------------------------------------------------------

#[test]
fn overlay_rejects_path_traversal_and_symlink_escapes() {
    let outside = TempDir::new().unwrap();
    let secret_file = outside.path().join("secret.txt");
    fs::write(&secret_file, "top-secret").unwrap();

    let overlays_tmp = TempDir::new().unwrap();
    let workspace = TempDir::new().unwrap();
    fs::create_dir_all(workspace.path().join("src")).unwrap();
    fs::create_dir_all(workspace.path().join("private")).unwrap();
    fs::write(workspace.path().join("src/lib.rs"), "pub fn ok() {}").unwrap();
    fs::write(workspace.path().join("private/key.txt"), "private-key").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(&secret_file, workspace.path().join("src/escape_file.txt")).unwrap();
        symlink(outside.path(), workspace.path().join("src/escape_dir")).unwrap();
        symlink(
            outside.path().join("does_not_exist.txt"),
            workspace.path().join("src/dangling.txt"),
        )
        .unwrap();
        // Internal symlink from allowed `src/` to disallowed `private/`
        symlink(
            workspace.path().join("private/key.txt"),
            workspace.path().join("src/internal_link.txt"),
        )
        .unwrap();
    }

    let overlays = OverlayManager::new(overlays_tmp.path(), workspace.path()).unwrap();

    // Traversal and absolute paths must fail.
    for bad in [
        "../secret.txt",
        "src/../../etc/passwd",
        "/etc/passwd",
        "src\\lib.rs",
        "",
    ] {
        assert!(
            matches!(overlays.resolve_path("main", bad), Err(HostError::PathEscape { .. })),
            "expected PathEscape for '{bad}'"
        );
    }

    #[cfg(unix)]
    {
        // Symlink file, symlink directory, and dangling symlink escaping overlay must fail.
        for bad in [
            "src/escape_file.txt",
            "src/escape_dir/pwned.txt",
            "src/dangling.txt",
        ] {
            assert!(
                matches!(overlays.resolve_path("main", bad), Err(HostError::PathEscape { .. })),
                "expected PathEscape for symlink '{bad}'"
            );
        }

        // Internal symlink resolves to canonical `private/key.txt`, which `src/**` must deny!
        let overlays_arc = Arc::new(Mutex::new(overlays));
        let active = Arc::new(Mutex::new("main".to_owned()));
        let mut driver = HostActionDriver::new(
            BasisConfig::default(),
            overlays_arc,
            active,
            ShellSandboxMode::Enforce,
        );
        let src_only_caps = CapabilitySet {
            fs_globs: set(&["src/**"]),
            act_verbs: set(&["read_file"]),
            ..CapabilitySet::empty()
        };
        let err = driver
            .execute_host(
                &ActionRequest {
                    action: "read_file".to_owned(),
                    args: json!({ "path": "src/internal_link.txt" }),
                },
                &src_only_caps,
            )
            .unwrap_err();
        assert!(matches!(
            err,
            HostError::CapabilityDenied {
                kind: CapabilityKind::FilesystemGlob,
                ..
            }
        ));
    }
}

// ---------------------------------------------------------------------------
// 2. CoW fork isolation
// ---------------------------------------------------------------------------

#[test]
fn cow_fork_isolates_child_overlay_mutations_from_main() {
    let overlays_tmp = TempDir::new().unwrap();
    let main_ws = TempDir::new().unwrap();
    fs::create_dir_all(main_ws.path().join("src")).unwrap();
    fs::write(main_ws.path().join("src/app.rs"), "const VERSION: u32 = 1;\n").unwrap();

    let mut mgr = OverlayManager::new(overlays_tmp.path(), main_ws.path()).unwrap();
    let (child_dir, _strategy) = mgr.fork_overlay("main", "feat-branch").unwrap();
    assert!(child_dir.join("src/app.rs").is_file());

    let overlays = Arc::new(Mutex::new(mgr));
    let active = Arc::new(Mutex::new("feat-branch".to_owned()));
    let mut driver = HostActionDriver::new(
        BasisConfig::default(),
        Arc::clone(&overlays),
        active,
        ShellSandboxMode::Enforce,
    );

    driver
        .execute_host(
            &ActionRequest {
                action: "write_file".to_owned(),
                args: json!({
                    "path": "src/app.rs",
                    "content": "const VERSION: u32 = 2;\n",
                }),
            },
            &full_caps(),
        )
        .unwrap();

    // Child overlay has VERSION = 2 while main remains completely untouched at VERSION = 1.
    assert_eq!(
        fs::read_to_string(child_dir.join("src/app.rs")).unwrap(),
        "const VERSION: u32 = 2;\n"
    );
    assert_eq!(
        fs::read_to_string(main_ws.path().join("src/app.rs")).unwrap(),
        "const VERSION: u32 = 1;\n"
    );
}

// ---------------------------------------------------------------------------
// 3. edit_file exact match, ambiguity, replace_all, read_file slicing, & mutations
// ---------------------------------------------------------------------------

#[test]
fn edit_file_enforces_exact_match_ambiguity_and_notifies_store_invalidations() {
    let overlays_tmp = TempDir::new().unwrap();
    let main_ws = TempDir::new().unwrap();
    let store_tmp = TempDir::new().unwrap();

    fs::create_dir_all(main_ws.path().join("src")).unwrap();
    fs::write(
        main_ws.path().join("src/math.rs"),
        "line1: dup\nline2: keep\nline3: dup\nline4: end\n",
    )
    .unwrap();

    let overlays = Arc::new(Mutex::new(
        OverlayManager::new(overlays_tmp.path(), main_ws.path()).unwrap(),
    ));
    let active = Arc::new(Mutex::new("main".to_owned()));
    let mut driver = HostActionDriver::new(
        BasisConfig::default(),
        overlays,
        active,
        ShellSandboxMode::Enforce,
    );
    let caps = full_caps();

    // read_file with 1-indexed offset=2, limit=2
    let read_out = driver
        .execute_host(
            &ActionRequest {
                action: "read_file".to_owned(),
                args: json!({ "path": "src/math.rs", "offset": 2, "limit": 2 }),
            },
            &caps,
        )
        .unwrap();
    let read_json: serde_json::Value = serde_json::from_slice(&read_out.payload).unwrap();
    assert_eq!(read_json["content"], "line2: keep\nline3: dup");
    assert_eq!(read_json["total_lines"], 4);
    assert_eq!(
        read_json["blake3"],
        Hash::of(b"line1: dup\nline2: keep\nline3: dup\nline4: end\n").to_hex()
    );

    // 0 matches -> EditError
    let err = driver
        .execute_host(
            &ActionRequest {
                action: "edit_file".to_owned(),
                args: json!({
                    "path": "src/math.rs",
                    "old_str": "nonexistent",
                    "new_str": "replacement",
                }),
            },
            &caps,
        )
        .unwrap_err();
    assert!(matches!(err, HostError::EditError { .. }));

    // >1 matches with replace_all=false (default) -> EditError
    let err = driver
        .execute_host(
            &ActionRequest {
                action: "edit_file".to_owned(),
                args: json!({
                    "path": "src/math.rs",
                    "old_str": "dup",
                    "new_str": "unique",
                }),
            },
            &caps,
        )
        .unwrap_err();
    assert!(matches!(err, HostError::EditError { .. }));

    // Seed BasisStore with an Observed cell for src/math.rs and a downstream Inferred cell.
    let mut store = BasisStore::open(store_tmp.path()).unwrap();
    let obs = store
        .put_observed(read_out.key.clone(), &read_out.payload, vec![])
        .unwrap();
    store.reset_read_set();
    let _ = store.get(obs.id()).unwrap();
    let downstream = store.put(Some("analysis:math".to_owned()), b"uses dup").unwrap();

    // Exact replace_all=true succeeds and records mutation.
    let edit_out = driver
        .execute_host(
            &ActionRequest {
                action: "edit_file".to_owned(),
                args: json!({
                    "path": "src/math.rs",
                    "old_str": "dup",
                    "new_str": "unique",
                    "replace_all": true,
                }),
            },
            &caps,
        )
        .unwrap();
    let edit_json: serde_json::Value = serde_json::from_slice(&edit_out.payload).unwrap();
    assert_eq!(edit_json["replacements"], 2);
    assert_eq!(
        fs::read_to_string(main_ws.path().join("src/math.rs")).unwrap(),
        "line1: unique\nline2: keep\nline3: unique\nline4: end\n"
    );

    // Applying recorded mutations cascades Stale to downstream cell!
    let mutations = driver.drain_mutations();
    assert_eq!(mutations.len(), 1);
    let invalidated = apply_file_mutations(&mut store, &mutations).unwrap();
    assert_eq!(invalidated, vec![downstream.id()]);
    assert_eq!(
        store.peek(downstream.id()).unwrap().provenance(),
        Provenance::Stale
    );
}

// ---------------------------------------------------------------------------
// 4. basis.toml config loader, approval gates, & sandboxed shell
// ---------------------------------------------------------------------------

#[test]
fn config_approval_policies_and_shell_sandbox_work() {
    let overlays_tmp = TempDir::new().unwrap();
    let main_ws = TempDir::new().unwrap();
    let outside_dir = TempDir::new().unwrap();

    let cfg_toml = r#"
[actions.write_file]
approval = "human"

[actions.git_status]
command = ["echo", "status:{branch}"]
approval = "auto"
timeout_secs = 5

[actions.forbidden_op]
command = ["echo", "nope"]
approval = "deny"
"#;

    let cfg = BasisConfig::from_toml_str(cfg_toml).unwrap();
    assert_eq!(cfg.approval_for("write_file"), ApprovalPolicy::Human);
    assert_eq!(cfg.approval_for("git_status"), ApprovalPolicy::Auto);
    assert_eq!(cfg.approval_for("forbidden_op"), ApprovalPolicy::Deny);
    assert_eq!(cfg.approval_for("read_file"), ApprovalPolicy::Auto);

    let overlays = Arc::new(Mutex::new(
        OverlayManager::new(overlays_tmp.path(), main_ws.path()).unwrap(),
    ));
    let active = Arc::new(Mutex::new("main".to_owned()));
    let mut driver = HostActionDriver::new(
        cfg,
        overlays,
        active,
        ShellSandboxMode::Enforce,
    );
    let mut caps = full_caps();
    caps.act_verbs.insert("forbidden_op".to_owned());

    // write_file requires human approval until approved once.
    let write_req = ActionRequest {
        action: "write_file".to_owned(),
        args: json!({ "path": "note.txt", "content": "approved!" }),
    };
    assert!(matches!(
        driver.execute_host(&write_req, &caps),
        Err(HostError::ApprovalRequired { .. })
    ));

    driver.approve_once("write_file");
    driver.execute_host(&write_req, &caps).unwrap();
    assert_eq!(
        fs::read_to_string(main_ws.path().join("note.txt")).unwrap(),
        "approved!"
    );

    // forbidden_op is denied by basis.toml policy.
    assert!(matches!(
        driver.execute_host(
            &ActionRequest {
                action: "forbidden_op".to_owned(),
                args: json!({}),
            },
            &caps,
        ),
        Err(HostError::ActionDenied { .. })
    ));

    // Shell command runs inside overlay and captures stdout/exit_code.
    let shell_out = driver
        .execute_host(
            &ActionRequest {
                action: "shell".to_owned(),
                args: json!({ "command": "echo hello_basis > inside.txt && cat inside.txt" }),
            },
            &caps,
        )
        .unwrap();
    let shell_json: serde_json::Value = serde_json::from_slice(&shell_out.payload).unwrap();
    assert_eq!(shell_json["exit_code"], 0);
    assert_eq!(shell_json["stdout"].as_str().unwrap().trim(), "hello_basis");

    // On macOS Seatbelt, writing outside the active overlay must be denied!
    #[cfg(target_os = "macos")]
    {
        let escape_target = outside_dir.path().join("escaped.txt");
        let escape_out = driver
            .execute_host(
                &ActionRequest {
                    action: "shell".to_owned(),
                    args: json!({
                        "command": format!("echo pwned > {}", escape_target.display())
                    }),
                },
                &caps,
            )
            .unwrap();
        let escape_json: serde_json::Value = serde_json::from_slice(&escape_out.payload).unwrap();
        assert_ne!(
            escape_json["exit_code"], 0,
            "macOS Seatbelt should block shell writes outside the overlay"
        );
        assert!(!escape_target.exists());
    }

    let _ = outside_dir;
}

// ---------------------------------------------------------------------------
// 5. Oracle hash-tamper detection (1-byte change revokes verification)
// ---------------------------------------------------------------------------

#[test]
fn oracle_detects_single_byte_tamper_and_refuses_execution() {
    let base_dir = TempDir::new().unwrap();
    let overlays_tmp = TempDir::new().unwrap();
    let main_ws = TempDir::new().unwrap();

    fs::create_dir_all(base_dir.path().join("scripts")).unwrap();
    let script_rel = PathBuf::from("scripts/check.sh");
    let script_abs = base_dir.path().join(&script_rel);
    let marker_file = main_ws.path().join("oracle_ran.marker");

    let original_script = format!(
        "#!/bin/sh\necho ran > \"{}\"\necho \"tests ok\"\nexit 0\n",
        marker_file.display()
    );
    fs::write(&script_abs, &original_script).unwrap();

    let mut oracle_cfg = OracleConfig {
        command: vec!["/bin/sh".to_owned(), script_abs.to_string_lossy().into_owned()],
        script: Some(script_rel.clone()),
        pinned_hash: Hash::from_bytes([0u8; 32]),
        timeout_secs: 10,
    };
    let approved_hash = oracle_cfg.compute_hash(base_dir.path()).unwrap();
    oracle_cfg.pinned_hash = approved_hash;

    let mut cfg = BasisConfig::default();
    cfg.oracles.insert("test_oracle".to_owned(), oracle_cfg);

    let overlays = Arc::new(Mutex::new(
        OverlayManager::new(overlays_tmp.path(), main_ws.path()).unwrap(),
    ));
    let active = Arc::new(Mutex::new("main".to_owned()));
    let runner = HostOracleRunner::new(
        cfg,
        base_dir.path(),
        overlays,
        active,
        ShellSandboxMode::Enforce,
    );

    let input_hash = Hash::of(b"cell-input");
    let run = runner
        .run_oracle("test_oracle", Some(input_hash), &json!({}), &full_caps())
        .unwrap();
    assert!(run.passed);
    assert_eq!(run.oracle_hash, approved_hash);
    let receipt = run.receipt.expect("passing oracle must issue Receipt");
    assert_eq!(receipt.oracle_hash, approved_hash);
    assert_eq!(receipt.input_hash, input_hash);
    assert!(marker_file.exists());

    // Remove marker and tamper with 1 byte of the oracle script!
    fs::remove_file(&marker_file).unwrap();
    let tampered = original_script.replace("tests ok", "tests 0k");
    assert_eq!(tampered.len(), original_script.len());
    fs::write(&script_abs, tampered).unwrap();

    let err = runner
        .run_oracle("test_oracle", Some(input_hash), &json!({}), &full_caps())
        .unwrap_err();
    assert!(
        matches!(
            err,
            HostError::OracleTampered {
                ref oracle,
                expected,
                actual,
            } if oracle == "test_oracle" && expected == approved_hash && actual != approved_hash
        ),
        "expected OracleTampered, got {err:?}"
    );
    // Tampered script MUST NEVER have executed!
    assert!(!marker_file.exists());
}

// ---------------------------------------------------------------------------
// 6. End-to-end BasisVm::eval_turn(): read_file -> edit_file -> verify
// ---------------------------------------------------------------------------

#[test]
fn end_to_end_luau_turn_reads_edits_and_verifies_with_hash_pinned_oracle() {
    let base_dir = TempDir::new().unwrap();
    let overlays_tmp = TempDir::new().unwrap();
    let store_tmp = TempDir::new().unwrap();
    let main_ws = TempDir::new().unwrap();

    fs::create_dir_all(main_ws.path().join("src")).unwrap();
    fs::write(
        main_ws.path().join("src/config.rs"),
        "pub const MAX_RETRIES: u32 = 1;\n",
    )
    .unwrap();

    // Create a hash-pinned oracle script that asserts MAX_RETRIES was updated to 5.
    fs::create_dir_all(base_dir.path().join("scripts")).unwrap();
    let script_rel = PathBuf::from("scripts/verify_retries.sh");
    let script_abs = base_dir.path().join(&script_rel);
    fs::write(
        &script_abs,
        "#!/bin/sh\ngrep -q 'MAX_RETRIES: u32 = 5;' src/config.rs\n",
    )
    .unwrap();

    let mut oracle_cfg = OracleConfig {
        command: vec!["/bin/sh".to_owned(), script_abs.to_string_lossy().into_owned()],
        script: Some(script_rel),
        pinned_hash: Hash::from_bytes([0u8; 32]),
        timeout_secs: 10,
    };
    oracle_cfg.pinned_hash = oracle_cfg.compute_hash(base_dir.path()).unwrap();

    let mut cfg = BasisConfig::default();
    cfg.oracles.insert("test_oracle".to_owned(), oracle_cfg);

    let root_timeline = Timeline::root(
        "main",
        full_caps(),
        Budget::new(BudgetLimits {
            max_tokens: 100_000,
            max_usd_cents: 500,
            max_wall_secs: 600,
            max_turns: 20,
        }),
    )
    .unwrap();
    let mut store = BasisStore::open_with_root(store_tmp.path(), root_timeline).unwrap();

    let overlays = Arc::new(Mutex::new(
        OverlayManager::new(overlays_tmp.path(), main_ws.path()).unwrap(),
    ));
    let active = Arc::new(Mutex::new("main".to_owned()));

    let mut action_driver = HostActionDriver::new(
        cfg.clone(),
        Arc::clone(&overlays),
        Arc::clone(&active),
        ShellSandboxMode::Enforce,
    );
    let mut oracle_runner = HostOracleRunner::new(
        cfg,
        base_dir.path(),
        Arc::clone(&overlays),
        Arc::clone(&active),
        ShellSandboxMode::Enforce,
    );
    let mut spawner = UnsupportedSpawnHandler;
    let mut host = HostCallbacks {
        actions: &mut action_driver,
        oracles: &mut oracle_runner,
        spawner: &mut spawner,
    };

    let vm = BasisVm::default();
    let script = r#"
        local before = act("read_file", { path = "src/config.rs" })
        assert(before.provenance == "Observed")

        local edited = act("edit_file", {
            path = "src/config.rs",
            old_str = "MAX_RETRIES: u32 = 1;",
            new_str = "MAX_RETRIES: u32 = 5;",
        })
        assert(edited.provenance == "Observed")

        local _ = get(before.id)
        local _ = get(edited.id)
        local summary = put("patch:retries", "Updated MAX_RETRIES from 1 to 5")

        local check = verify("test_oracle", { promotes = summary.id })
        assert(check.passed == true)
        assert(check.promoted_cell.provenance == "Verified")

        reply("Updated MAX_RETRIES to 5 and verified via test_oracle.")
        done("MAX_RETRIES verified")
    "#;

    let outcome = vm.eval_turn(script, &mut store, &mut host).unwrap();
    assert_eq!(
        outcome.replies,
        vec!["Updated MAX_RETRIES to 5 and verified via test_oracle."]
    );
    assert!(outcome.done_cell.is_some());

    // Confirm file on disk was atomically updated and cell in BasisStore is Verified with a Receipt.
    assert_eq!(
        fs::read_to_string(main_ws.path().join("src/config.rs")).unwrap(),
        "pub const MAX_RETRIES: u32 = 5;\n"
    );
    let patches = store.query(&QueryFilter::key_prefix("patch:")).unwrap();
    assert_eq!(patches.len(), 1);
    assert_eq!(patches[0].provenance(), Provenance::Verified);
    assert_eq!(patches[0].receipt().unwrap().oracle, "test_oracle");

    // Now tamper with 1 byte of the oracle script and confirm Luau verify() fails with VmError::OracleTampered!
    fs::write(
        &script_abs,
        "#!/bin/sh\ngrep -q 'MAX_RETRIES: u32 = 6;' src/config.rs\n",
    )
    .unwrap();
    let err = vm
        .eval_turn(r#"verify("test_oracle", {})"#, &mut store, &mut host)
        .unwrap_err();
    assert!(
        matches!(err, VmError::OracleTampered { ref oracle, .. } if oracle == "test_oracle"),
        "expected VmError::OracleTampered inside Luau, got {err:?}"
    );
}

// ---------------------------------------------------------------------------
// 7. Opt-in `network = true` on [actions.*] + CapabilitySet attenuation
// ---------------------------------------------------------------------------

#[test]
fn opt_in_network_action_respects_config_and_capability_attenuation() {
    use std::io::Write;
    use std::net::TcpListener;
    use std::thread;

    let overlays_tmp = TempDir::new().unwrap();
    let main_ws = TempDir::new().unwrap();

    // Start an ephemeral local loopback TCP server (deterministic, zero external internet).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.write_all(b"pong\n");
        }
    });

    let cfg = BasisConfig::from_toml_str(
        r#"
[actions.shell]
approval = "auto"

[actions.local_ping]
command = ["python3", "-c", "import socket, sys; s = socket.create_connection(('127.0.0.1', int(sys.argv[1])), timeout=2); print(s.recv(16).decode().strip())", "{port}"]
approval = "auto"
network = true
"#,
    )
    .unwrap();

    assert!(!cfg.allows_network("shell"));
    assert!(cfg.allows_network("local_ping"));
    assert!(cfg.has_any_network_action());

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

    // 1. Without `network_hosts` capability, a `network = true` scoped action is denied.
    let offline_caps = CapabilitySet {
        fs_globs: set(&["**"]),
        act_verbs: set(&["shell", "local_ping"]),
        oracles: set(&[]),
        network_hosts: set(&[]),
        max_fork_depth: 2,
    };
    let denied = driver.execute_host(
        &ActionRequest {
            action: "local_ping".to_owned(),
            args: json!({ "port": port }),
        },
        &offline_caps,
    );
    assert!(matches!(
        denied,
        Err(HostError::CapabilityDenied {
            kind: basis_core::CapabilityKind::NetworkHost,
            ..
        })
    ));

    // 2. With `network_hosts = { "*" }`, `shell` (network = false) STILL blocks loopback on macOS Seatbelt.
    let net_caps = CapabilitySet {
        fs_globs: set(&["**"]),
        act_verbs: set(&["shell", "local_ping"]),
        oracles: set(&[]),
        network_hosts: set(&["*"]),
        max_fork_depth: 2,
    };
    #[cfg(target_os = "macos")]
    {
        let shell_out = driver
            .execute_host(
                &ActionRequest {
                    action: "shell".to_owned(),
                    args: json!({
                        "command": format!(
                            "python3 -c \"import socket; socket.create_connection(('127.0.0.1', {port}), timeout=1)\""
                        )
                    }),
                },
                &net_caps,
            )
            .unwrap();
        let shell_json: serde_json::Value = serde_json::from_slice(&shell_out.payload).unwrap();
        assert_ne!(
            shell_json["exit_code"], 0,
            "shell with network=false must remain blocked by Seatbelt"
        );
    }

    // 3. `local_ping` (network = true + network_hosts = "*") succeeds and still runs sandboxed.
    let ping_out = driver
        .execute_host(
            &ActionRequest {
                action: "local_ping".to_owned(),
                args: json!({ "port": port }),
            },
            &net_caps,
        )
        .unwrap();
    let ping_json: serde_json::Value = serde_json::from_slice(&ping_out.payload).unwrap();
    assert_eq!(ping_json["exit_code"], 0, "stderr: {}", ping_json["stderr"]);
    assert_eq!(ping_json["stdout"].as_str().unwrap().trim(), "pong");

    let _ = server.join();
}

#[test]
fn sandbox_provides_writable_ephemeral_scratch_dir_for_cache_and_tmp() {
    let overlays_tmp = TempDir::new().unwrap();
    let main_ws = TempDir::new().unwrap();

    let cfg = BasisConfig::from_toml_str(
        r#"
[actions.shell]
approval = "auto"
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

    let caps = CapabilitySet {
        fs_globs: set(&["**"]),
        act_verbs: set(&["shell"]),
        oracles: set(&[]),
        network_hosts: set(&[]),
        max_fork_depth: 2,
    };

    let out = driver
        .execute_host(
            &ActionRequest {
                action: "shell".to_owned(),
                args: json!({
                    "cmd": "printf 'ok' > \"$TMPDIR/t.txt\" && printf 'ok' > \"$NPM_CONFIG_CACHE/c.txt\" && printf 'ok' > \"$XDG_CACHE_HOME/x.txt\" && printf '%s' \"$TMPDIR\""
                }),
            },
            &caps,
        )
        .unwrap();
    let val: serde_json::Value = serde_json::from_slice(&out.payload).unwrap();
    assert_eq!(
        val["exit_code"], 0,
        "sandbox scratch writes failed: stderr={}",
        val["stderr"]
    );
    let scratch_path = std::path::PathBuf::from(val["stdout"].as_str().unwrap().trim());
    assert!(
        !scratch_path.exists(),
        "ephemeral sandbox scratch dir must be cleaned up on command exit: {}",
        scratch_path.display()
    );
}

#[test]
fn shell_rules_host_enforcement_and_loopback_network() {
    use std::io::Write;
    use std::net::TcpListener;
    use std::thread;

    let overlays_tmp = TempDir::new().unwrap();
    let main_ws = TempDir::new().unwrap();
    fs::write(main_ws.path().join("hello.txt"), "hi\n").unwrap();

    // Local loopback server accepting up to 2 connections.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong");
            }
        }
    });

    let cfg = BasisConfig::from_toml_str(
        r#"
[actions.shell]
approval = "human"
timeout_secs = 15
network = false

[[actions.shell.rules]]
match = ["ls"]
approval = "auto"

[[actions.shell.rules]]
match = ["python3 -c"]
approval = "auto"
network = true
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

    let net_caps = CapabilitySet {
        fs_globs: set(&["**"]),
        act_verbs: set(&["shell"]),
        oracles: set(&[]),
        network_hosts: set(&["*"]),
        max_fork_depth: 2,
    };
    let offline_caps = CapabilitySet {
        network_hosts: set(&[]),
        ..net_caps.clone()
    };

    // 1. `ls` auto-runs without ApprovalRequired.
    let ls_out = driver
        .execute_host(
            &ActionRequest {
                action: "shell".to_owned(),
                args: json!({ "cmd": "ls" }),
            },
            &net_caps,
        )
        .unwrap();
    let ls_json: serde_json::Value = serde_json::from_slice(&ls_out.payload).unwrap();
    assert_eq!(ls_json["exit_code"], 0);
    assert!(ls_json["stdout"].as_str().unwrap().contains("hello.txt"));

    // 2. Unmatched `python3 script.py` triggers ApprovalRequired.
    let unmatched = driver.execute_host(
        &ActionRequest {
            action: "shell".to_owned(),
            args: json!({ "cmd": "python3 script.py" }),
        },
        &net_caps,
    );
    assert!(matches!(unmatched, Err(HostError::ApprovalRequired { .. })));

    // 3. `python3 -c` matches `network = true` rule -> loopback TCP succeeds with network_hosts = ["*"].
    let probe_cmd = format!(
        "python3 -c \"import socket; s=socket.create_connection(('127.0.0.1',{port}),timeout=2); print(s.recv(64).decode())\""
    );
    let net_out = driver
        .execute_host(
            &ActionRequest {
                action: "shell".to_owned(),
                args: json!({ "cmd": probe_cmd }),
            },
            &net_caps,
        )
        .unwrap();
    let net_json: serde_json::Value = serde_json::from_slice(&net_out.payload).unwrap();
    assert_eq!(net_json["exit_code"], 0, "stderr={}", net_json["stderr"]);
    assert!(net_json["stdout"].as_str().unwrap().contains("pong"));

    // 4. Same command with empty network_hosts (attenuated child) OR chained with offline `ls` stays offline on Seatbelt.
    #[cfg(target_os = "macos")]
    {
        let child_out = driver
            .execute_host(
                &ActionRequest {
                    action: "shell".to_owned(),
                    args: json!({ "cmd": probe_cmd }),
                },
                &offline_caps,
            )
            .unwrap();
        let child_json: serde_json::Value = serde_json::from_slice(&child_out.payload).unwrap();
        assert_ne!(
            child_json["exit_code"], 0,
            "attenuated child without network_hosts must stay blocked by Seatbelt"
        );

        let chained_out = driver
            .execute_host(
                &ActionRequest {
                    action: "shell".to_owned(),
                    args: json!({ "cmd": format!("ls && {probe_cmd}") }),
                },
                &net_caps,
            )
            .unwrap();
        let chained_json: serde_json::Value = serde_json::from_slice(&chained_out.payload).unwrap();
        assert_ne!(
            chained_json["exit_code"], 0,
            "chaining with offline command must keep network disabled"
        );
    }

    // 5. list_capabilities("shell") reports rule-based network when network_hosts non-empty, offline otherwise.
    use basis_vm::ActionHandler;
    let schemas_net = driver.list_capabilities("shell", &net_caps);
    assert_eq!(schemas_net.len(), 1);
    assert!(
        schemas_net[0].description.contains("rule-based network"),
        "expected rule-based network description, got: {}",
        schemas_net[0].description
    );
    let schemas_off = driver.list_capabilities("shell", &offline_caps);
    assert_eq!(schemas_off.len(), 1);
    assert!(
        schemas_off[0].description.contains("(offline)"),
        "expected offline description, got: {}",
        schemas_off[0].description
    );

    // Connect once more to let listener thread exit cleanly.
    let _ = std::net::TcpStream::connect(("127.0.0.1", port));
    let _ = server.join();
}
