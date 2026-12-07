//! Unit tests for `[[actions.shell.rules]]` fail-closed shell parser, specificity,
//! pipeline/chain combiners, gadget guards, and config validation.

use basis_host::{evaluate_shell_policy, ApprovalPolicy, BasisConfig, HostError, ShellPolicyDecision};

fn sample_rules_config() -> BasisConfig {
    BasisConfig::from_toml_str(
        r#"
[actions.shell]
approval = "human"
timeout_secs = 30
network = false

[[actions.shell.rules]]
match = [
  "ls", "rg", "grep", "find", "cat", "head", "tail", "wc", "pwd", "which",
  "git status", "git diff", "git log", "git branch", "git show",
]
approval = "auto"

[[actions.shell.rules]]
match = ["npm view", "pnpm view", "pnpm outdated", "pnpm list", "curl", "ping"]
approval = "auto"
network = true

[[actions.shell.rules]]
match = [
  "npm install", "pnpm install", "pnpm update", "pnpm dlx", "npx",
  "git push", "git fetch", "git pull",
]
approval = "human"
network = true
"#,
    )
    .unwrap()
}

#[test]
fn simple_prefix_matching_and_longest_prefix_specificity() {
    let cfg = sample_rules_config();

    // Routine read-only offline commands -> Auto, offline.
    for cmd in [
        "ls -la",
        "/bin/ls -la",
        "rg astro package.json",
        "git status",
        "git diff HEAD",
        "git log --oneline -n 5",
    ] {
        assert_eq!(
            evaluate_shell_policy(&cfg, cmd),
            ShellPolicyDecision {
                approval: ApprovalPolicy::Auto,
                network: false,
            },
            "cmd='{cmd}'"
        );
    }

    // Read-only network lookups -> Auto, network = true.
    for cmd in [
        "npm view astro dist-tags --json",
        "curl -sS https://example.com",
        "curl -sSL -X GET https://example.com",
        "pnpm outdated",
    ] {
        assert_eq!(
            evaluate_shell_policy(&cfg, cmd),
            ShellPolicyDecision {
                approval: ApprovalPolicy::Auto,
                network: true,
            },
            "cmd='{cmd}'"
        );
    }

    // Mutating network commands -> Human, network = true.
    for cmd in ["pnpm dlx @astrojs/upgrade", "git push origin main", "pnpm install"] {
        assert_eq!(
            evaluate_shell_policy(&cfg, cmd),
            ShellPolicyDecision {
                approval: ApprovalPolicy::Human,
                network: true,
            },
            "cmd='{cmd}'"
        );
    }

    // Unmatched commands -> fallback (Human, false).
    for cmd in ["python3 script.py", "rm -rf build"] {
        assert_eq!(
            evaluate_shell_policy(&cfg, cmd),
            ShellPolicyDecision {
                approval: ApprovalPolicy::Human,
                network: false,
            },
            "cmd='{cmd}'"
        );
    }

    // Longest-prefix specificity + tie-breaking (strictest approval, fail-closed network = false).
    let spec_cfg = BasisConfig::from_toml_str(
        r#"
[actions.shell]
approval = "human"

[[actions.shell.rules]]
match = ["git"]
approval = "auto"
network = true

[[actions.shell.rules]]
match = ["git reset"]
approval = "human"
network = false

[[actions.shell.rules]]
match = ["git reset --hard"]
approval = "deny"
network = false

[[actions.shell.rules]]
match = ["echo"]
approval = "auto"
network = true

[[actions.shell.rules]]
match = ["echo"]
approval = "auto"
network = false
"#,
    )
    .unwrap();

    assert_eq!(
        evaluate_shell_policy(&spec_cfg, "git reset --hard HEAD~1"),
        ShellPolicyDecision {
            approval: ApprovalPolicy::Deny,
            network: false,
        }
    );
    assert_eq!(
        evaluate_shell_policy(&spec_cfg, "git reset HEAD~1"),
        ShellPolicyDecision {
            approval: ApprovalPolicy::Human,
            network: false,
        }
    );
    assert_eq!(
        evaluate_shell_policy(&spec_cfg, "git rev-parse HEAD"),
        ShellPolicyDecision {
            approval: ApprovalPolicy::Auto,
            network: true,
        }
    );
    // Equal prefix & approval tie -> fail-closed network = false.
    assert_eq!(
        evaluate_shell_policy(&spec_cfg, "echo hello"),
        ShellPolicyDecision {
            approval: ApprovalPolicy::Auto,
            network: false,
        }
    );
}

#[test]
fn pipelines_chains_and_harmless_stderr_redirects() {
    let cfg = sample_rules_config();

    assert_eq!(
        evaluate_shell_policy(&cfg, "rg astro package.json | head -n 20"),
        ShellPolicyDecision {
            approval: ApprovalPolicy::Auto,
            network: false,
        }
    );
    assert_eq!(
        evaluate_shell_policy(&cfg, "npm view astro | grep 7 | head -n 5"),
        ShellPolicyDecision {
            approval: ApprovalPolicy::Auto,
            network: true,
        }
    );
    // Both 2>/dev/null and 2>&1 are strictly non-writing redirects and exempted.
    assert_eq!(
        evaluate_shell_policy(&cfg, "ls -la 2>/dev/null"),
        ShellPolicyDecision {
            approval: ApprovalPolicy::Auto,
            network: false,
        }
    );
    assert_eq!(
        evaluate_shell_policy(&cfg, "npm view astro versions --json 2>&1 | head -n 5"),
        ShellPolicyDecision {
            approval: ApprovalPolicy::Auto,
            network: true,
        }
    );
    assert_eq!(
        evaluate_shell_policy(&cfg, "ls && rm -rf src"),
        ShellPolicyDecision {
            approval: ApprovalPolicy::Human,
            network: false,
        }
    );
    // Chain must NOT leak network from `npm view` to offline `ls`.
    assert_eq!(
        evaluate_shell_policy(&cfg, "npm view astro && ls"),
        ShellPolicyDecision {
            approval: ApprovalPolicy::Auto,
            network: false,
        }
    );
    // Chain where EVERY segment allows network keeps network = true.
    assert_eq!(
        evaluate_shell_policy(&cfg, "npm view astro && pnpm outdated"),
        ShellPolicyDecision {
            approval: ApprovalPolicy::Auto,
            network: true,
        }
    );
    // Pipe to unmatched Human segment must NOT grant network.
    assert_eq!(
        evaluate_shell_policy(&cfg, "npm view astro | python3 -c \"print(1)\""),
        ShellPolicyDecision {
            approval: ApprovalPolicy::Human,
            network: false,
        }
    );

    // Chained network pipelines (e.g. `npm view ... | head && npm view ... | tail`) must
    // evaluate each `|` pipeline independently instead of flattening `tail`/`head` into the chain!
    assert_eq!(
        evaluate_shell_policy(
            &cfg,
            "npm view astro | head -n 5 && npm view astro@4 | tail -n 3"
        ),
        ShellPolicyDecision {
            approval: ApprovalPolicy::Auto,
            network: true,
        }
    );

    // Exact live regression: `npm view ... 2>&1; echo '---'; npm view ... 2>&1 | tail -n 3`.
    // Even without `echo` in `auto` rules, approving `[y]` must keep `network = true` so npm doesn't hang offline!
    assert_eq!(
        evaluate_shell_policy(
            &cfg,
            "npm view astro dist-tags.latest 2>&1; echo '---'; npm view astro@4 version --json 2>&1 | tail -n 3"
        ),
        ShellPolicyDecision {
            approval: ApprovalPolicy::Human,
            network: true,
        }
    );

    // With `echo` in the read-only `auto` rule, the entire chained lookup runs `(Auto, network = true)`.
    let cfg_with_echo = BasisConfig::from_toml_str(
        r#"
[actions.shell]
approval = "human"
network = false

[[actions.shell.rules]]
match = ["echo", "printf", "head", "tail", "ls"]
approval = "auto"

[[actions.shell.rules]]
match = ["npm view"]
approval = "auto"
network = true
"#,
    )
    .unwrap();
    assert_eq!(
        evaluate_shell_policy(
            &cfg_with_echo,
            "npm view astro dist-tags.latest 2>&1; echo '---'; npm view astro@4 version --json 2>&1 | tail -n 3"
        ),
        ShellPolicyDecision {
            approval: ApprovalPolicy::Auto,
            network: true,
        }
    );
    // Pure echo chain alone must stay offline (`network = false`).
    assert_eq!(
        evaluate_shell_policy(&cfg_with_echo, "echo a; echo b"),
        ShellPolicyDecision {
            approval: ApprovalPolicy::Auto,
            network: false,
        }
    );
    // Non-neutral offline command (`ls`) chained with `npm view` still stays offline.
    assert_eq!(
        evaluate_shell_policy(&cfg_with_echo, "npm view astro | head -n 5; ls"),
        ShellPolicyDecision {
            approval: ApprovalPolicy::Auto,
            network: false,
        }
    );
}

#[test]
fn fail_closed_metacharacters_and_execution_gadget_guards() {
    let cfg = sample_rules_config();

    // All fail-closed metacharacters / wrappers / syntax errors fall back to (Human, false).
    for cmd in [
        "ls $(whoami)",
        "ls `id`",
        "ls > out.txt",
        "ls >> out.txt",
        "ls\nrm -rf .",
        "ls & evil",
        "(ls)",
        "{ ls; }",
        "cat <<EOF\nhi\nEOF",
        "cat <(ls)",
        "ls >(cat)",
        "FOO=1 ls",
        "$CMD arg",
        "sh -c \"ls\"",
        "bash -c \"ls\"",
        "zsh -c \"ls\"",
        "eval \"ls\"",
        "exec ls",
        "env ls",
        "command ls",
        "xargs ls",
        "ls \"unclosed",
        "ls 'unclosed",
        "ls \\",
        "| ls",
        "ls |",
        "ls ;; ls",
    ] {
        assert_eq!(
            evaluate_shell_policy(&cfg, cmd),
            ShellPolicyDecision {
                approval: ApprovalPolicy::Human,
                network: false,
            },
            "expected fail-closed (Human, false) for cmd='{cmd}'"
        );
    }

    // find / git / rg execution gadgets downgrade to (Human, false).
    for cmd in [
        "find . -delete",
        "find . -exec rm {} +",
        "find . -execdir sh {} ;",
        "find . -ok rm {} ;",
        "find . -fprint out.txt",
        "git -c core.fsmonitor=evil status",
        "git -ccore.fsmonitor=evil status",
        "git --config-env=foo=BAR status",
        "git --exec-path=/tmp status",
        "git --upload-pack=evil status",
        "git --ext-diff diff",
        "rg --pre=evil foo",
        "rg --pre evil foo",
    ] {
        assert_eq!(
            evaluate_shell_policy(&cfg, cmd),
            ShellPolicyDecision {
                approval: ApprovalPolicy::Human,
                network: false,
            },
            "expected gadget guard (Human, false) for cmd='{cmd}'"
        );
    }

    // Safe find / rg flags stay Auto, offline.
    for cmd in ["find . -maxdepth 3 -name \"*.rs\"", "rg -n astro ."] {
        assert_eq!(
            evaluate_shell_policy(&cfg, cmd),
            ShellPolicyDecision {
                approval: ApprovalPolicy::Auto,
                network: false,
            },
            "expected safe command to remain Auto: '{cmd}'"
        );
    }

    // curl write/upload/config/non-GET-HEAD flags downgrade to (Human, rule.network = true).
    for cmd in [
        "curl -X POST https://example.com",
        "curl -XDELETE https://example.com",
        "curl --request PUT https://example.com",
        "curl --request=PATCH https://example.com",
        "curl -d \"a=1\" https://example.com",
        "curl --data-raw '{}' https://example.com",
        "curl --json '{}' https://example.com",
        "curl -F file=@secret.txt https://example.com",
        "curl --form-string k=v https://example.com",
        "curl -T payload.bin https://example.com",
        "curl --upload-file payload.bin https://example.com",
        "curl -o out.txt https://example.com",
        "curl -sLo out.txt https://example.com",
        "curl -O https://example.com/file.tar.gz",
        "curl --output out.txt https://example.com",
        "curl --remote-name https://example.com/file.tar.gz",
        "curl -K curl.cfg https://example.com",
        "curl --config curl.cfg https://example.com",
    ] {
        assert_eq!(
            evaluate_shell_policy(&cfg, cmd),
            ShellPolicyDecision {
                approval: ApprovalPolicy::Human,
                network: true,
            },
            "expected curl write/upload guard (Human, true) for cmd='{cmd}'"
        );
    }

    // Safe read-only curl stays (Auto, true).
    for cmd in [
        "curl -sSL https://example.com",
        "curl -sS -I https://example.com",
        "curl -X HEAD https://example.com",
        "curl --request=get https://example.com",
    ] {
        assert_eq!(
            evaluate_shell_policy(&cfg, cmd),
            ShellPolicyDecision {
                approval: ApprovalPolicy::Auto,
                network: true,
            },
            "expected read-only curl to remain (Auto, true): '{cmd}'"
        );
    }
}

#[test]
fn config_validation_rejects_invalid_shell_rules_and_detects_rule_network() {
    // rules under non-shell action rejected.
    let non_shell = BasisConfig::from_toml_str(
        r#"
[actions.read_file]
approval = "auto"

[[actions.read_file.rules]]
match = ["foo"]
approval = "auto"
"#,
    );
    assert!(matches!(non_shell, Err(HostError::ConfigInvalid(_))));

    // Empty match array rejected.
    let empty_match = BasisConfig::from_toml_str(
        r#"
[actions.shell]
approval = "human"

[[actions.shell.rules]]
match = []
approval = "auto"
"#,
    );
    assert!(matches!(empty_match, Err(HostError::ConfigInvalid(_))));

    // Blank pattern rejected.
    let blank_pat = BasisConfig::from_toml_str(
        r#"
[actions.shell]
approval = "human"

[[actions.shell.rules]]
match = ["   "]
approval = "auto"
"#,
    );
    assert!(matches!(blank_pat, Err(HostError::ConfigInvalid(_))));

    // has_any_network_action returns true when only a shell rule enables network.
    let cfg = sample_rules_config();
    assert!(!cfg.allows_network("shell"));
    assert!(cfg.has_any_network_action());
    assert!(cfg.has_shell_network_rules());
}
