# Basis Specification: Command-Level Shell Policy Rules (`[[actions.shell.rules]]`)

**Status:** Proposed Spec (Pre-Implementation TDD Contract)  
**Scope:** `basis-host`, `basis-runtime`, `basis-cli`  
**Principles:** Reasonably safe + zero approval fatigue; Seatbelt/`bwrap` remains the hard OS sandbox; fail-closed fallback to default `[actions.shell]` policy; zero external dependencies; zero panics in `src/`.

---

## 1. Motivation & Philosophy

Adding dedicated host actions (`ls`, `rg`, `find`, `git_status`, `npm_view`, `curl`, ...) recreates the tool-bloat treadmill Basis was built to avoid. POSIX `shell` is already composable and familiar to models, and Basis's OS sandbox (`sandbox-exec` on macOS, `bwrap` on Linux) already enforces the hard boundaries:

- Writes strictly jailed to the active workspace overlay (with pre-turn CoW rollback on Luau errors).
- `.basis/` kernel metadata protected from writes.
- `~/.config/anthropic` credentials unreadable; ambient host env scrubbed via `env_clear()`.
- Ephemeral per-command scratch dir for `TMPDIR`/`NPM_CONFIG_CACHE`/`XDG_CACHE_HOME`.
- Hard timeout with full Unix process-group kill (`killpg`).
- Mutating `git` subcommands stripped on attenuated child timelines.

What is missing is **ergonomic per-command routing** inside `[actions.shell]` so routine read-only commands (`ls`, `rg`, `git status`) auto-run without `[y/N]` fatigue and explicit network commands (`npm view`, `curl`, `pnpm install`, `git push`) can opt into `network = true` with either `auto` or `human` approval—without turning the entire shell into global `approval = "auto", network = true`.

> **Security Posture:** `[[actions.shell.rules]]` is an **approval and network router**, not a standalone sandbox. OS sandboxing + `CapabilitySet` attenuation remain the hard security boundary.

---

## 2. Configuration Schema (`basis.toml`)

Extend `ActionConfig` in `crates/basis-host/src/config.rs` with an optional `rules: Vec<ShellRuleConfig>` list (valid only under `[actions.shell]`):

```rust
/// Per-command approval and network override rule under `[[actions.shell.rules]]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellRuleConfig {
    /// Command prefix patterns matched against parsed tokens (e.g. `"ls"`, `"git status"`, `"npm view"`).
    #[serde(rename = "match")]
    pub patterns: Vec<String>,
    /// Approval policy when matched (`auto`, `human`, or `deny`). Defaults to `human`.
    #[serde(default = "default_action_approval")]
    pub approval: ApprovalPolicy,
    /// Opt-in outbound network access for matching commands (defaults to `false`).
    /// Still requires non-empty `CapabilitySet.network_hosts` on the active timeline.
    #[serde(default)]
    pub network: bool,
}
```

### Example `basis.toml`

```toml
[actions.shell]
approval = "human"   # fallback for unmatched or complex commands
timeout_secs = 30
network = false

# Routine read-only workspace inspection — auto-approved, offline
[[actions.shell.rules]]
match = [
  "ls", "rg", "grep", "find", "cat", "head", "tail", "wc", "pwd", "which",
  "git status", "git diff", "git log", "git branch", "git show",
]
approval = "auto"

# Read-only network lookups — auto-approved, network enabled
[[actions.shell.rules]]
match = ["npm view", "pnpm view", "pnpm outdated", "pnpm list", "curl", "ping"]
approval = "auto"
network = true

# Mutating network commands — human [y/N] approval, network enabled once approved
[[actions.shell.rules]]
match = [
  "npm install", "pnpm install", "pnpm update", "pnpm dlx", "npx",
  "git push", "git fetch", "git pull",
]
approval = "human"
network = true
```

### Config Validation Rules (`BasisConfig::validate`)

1. `rules` is only permitted under `[actions.shell]`. Declaring `rules` on any other action (e.g. `[actions.read_file]`) returns `HostError::ConfigInvalid`.
2. Every `ShellRuleConfig` must have a non-empty `match` array, and every pattern string must contain at least one non-whitespace token.
3. `BasisConfig::has_any_network_action()` returns `true` when any action has `network = true` **or** any rule in `actions.shell.rules` has `network = true` (so `default_interactive_capabilities()` grants `network_hosts = { "*" }` when shell rules opt into networking, while `--readonly` and attenuated children with empty `network_hosts` stay strictly offline).

---

## 3. Fail-Closed Shell Parser & Evaluator (`crates/basis-host/src/shell_rules.rs`)

Pure Rust module, zero external dependencies, zero `.unwrap()`/`panic!()`.

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShellPolicyDecision {
    pub approval: ApprovalPolicy,
    pub network: bool,
}

pub fn evaluate_shell_policy(
    config: &BasisConfig,
    command: &str,
) -> ShellPolicyDecision
```

### 3.1 Fallback Policy

- `default_approval = config.approval_for("shell")`
- `default_network = config.allows_network("shell")`
- If `actions.shell.rules` is empty, immediately return `ShellPolicyDecision { approval: default_approval, network: default_network }`.

### 3.2 Tokenizer & Fail-Closed Syntax Rules

Scan `command` respecting single quotes `'...'`, double quotes `"..."`, and backslash escapes (outside single quotes):

1. **Immediate fail-closed to `(default_approval, default_network)`** on any of:
   - Unclosed single or double quote, or trailing unescaped `\`.
   - Command substitution: `$(` or backtick `` ` `` (outside single quotes).
   - Process substitution: `<(` or `>(` (outside quotes).
   - Subshells / grouping / backgrounding: `(`, `)`, `{`, `}`, standalone `&` (not `&&`), heredoc `<<` (outside quotes).
   - Output redirections: `>` or `>>` (outside quotes) **except** the exact harmless stderr discard `2>/dev/null` (ignored as a non-writing redirect token so idiomatic `ls ... 2>/dev/null` does not needlessly trip `human`).
   - Empty command segment (e.g. leading/trailing `|` or `;;`).
   - Inline env assignment prefix (`FOO=bar cmd`) or dynamic variable expansion in `argv[0]` (`$CMD`).
   - Shell wrapper / indirection commands as `argv[0]`: `sh`, `bash`, `zsh`, `dash`, `eval`, `exec`, `env`, `command`, `xargs`.
2. **Segment splitting (outside quotes):**
   - Pipe operator `|` joins segments with `Separator::Pipe`.
   - Chain operators `&&`, `||`, `;`, `\n` join segments with `Separator::Chain`.
   - Each segment yields `argv: Vec<String>` with outer quotes stripped.

### 3.3 Per-Segment Matching & Specificity

For each parsed segment `argv`:
1. Normalize `cmd_name` = basename of `argv[0]` (e.g. `/usr/bin/git` → `"git"`).
2. Split each rule pattern on ASCII whitespace into `pat_tokens` (e.g. `"git status"` → `["git", "status"]`).
3. A pattern matches `argv` iff:
   - `argv.len() >= pat_tokens.len()`,
   - `cmd_name == pat_tokens[0]`, and
   - `argv[1..pat_tokens.len()] == pat_tokens[1..]`.
4. **Precedence when multiple rules match the same segment:**
   - **Longest token-prefix length wins** (`"git reset --hard"` (3 tokens) beats `"git reset"` (2) beats `"git"` (1)).
   - On equal prefix length: strictest approval wins (`Deny > Human > Auto`); if approvals are equal, `network = true` if either matching rule enables it? No — prefer `network = false` on tie to fail closed.
5. If **no** rule matches the segment, the segment takes `(default_approval, default_network)`.

### 3.4 Execution-Gadget Guard (Applies to `Auto` Segments)

To prevent obvious single-command exec gadgets from bypassing human review under broad read-only `auto` rules, if a segment resolved to `ApprovalPolicy::Auto` and matches any of the following, downgrade that segment to `(ApprovalPolicy::Human, false)`:
- `find` with any arg in `["-exec", "-execdir", "-ok", "-okdir", "-delete", "-fls", "-fprint", "-fprint0", "-fprintf"]`.
- `git` with any arg in `["-c", "--config-env", "--exec-path", "--upload-pack", "--ext-diff"]` or starting with `"-c"` / `"--exec-path="` / `"--config-env="`.
- `rg` with `"--pre"` or any arg starting with `"--pre="`.

*(These commands are NOT denied—they simply fall back to `[y/N]` human approval.)*

### 3.5 Combining Segments Across Pipelines & Chains

1. **Approval (always strictest):**
   - `Deny` if any segment is `Deny`;
   - else `Human` if any segment is `Human`;
   - else `Auto`.
2. **Network:**
   - If the command contains **no `Chain` separators** (single command or pure `|` pipeline, e.g. `npm view astro | head -n 20`):
     - `network = true` if at least one segment has `network == true` AND every other segment has `approval == Auto` (or `network == true`).
   - If the command contains **any `Chain` separator** (`&&`, `||`, `;`, `\n`):
     - `network = true` **only if** every segment has `network == true` (prevents `npm view astro && some_other_cmd` from silently granting network to `some_other_cmd`).

---

## 4. Host & Runtime Integration

### 4.1 `HostActionDriver` (`crates/basis-host/src/actions.rs`)

1. **Per-command approval & network dispatch:**
   - In `execute_host`: for `request.action == "shell"`, extract `command_str` first and compute `decision = evaluate_shell_policy(&self.config, command_str)`.
   - Apply `decision.approval` against `self.pre_approved_calls` (still bound to exact `(action, args)` so approving one shell command never approves another!).
   - Pass `allow_network = decision.network && !capabilities.network_hosts.is_empty()` into `exec_shell` / `run_command_bounded`.
   - Keep `timeline != "main"` mutating-git attenuation (`detect_mutating_git_subcommand`) enforced unconditionally regardless of shell rules (and optionally reuse `shell_rules`'s tokenizer for accurate quote-aware parsing).
2. **`list_capabilities("shell")` description:**
   - Reflect 3 clear states:
     - `shell.network == true && has_net_cap` → `"(network enabled)"`
     - `any shell rule has network == true && has_net_cap` → `"(rule-based network: <sample patterns>)"`
     - otherwise → `"(offline)"`

### 4.2 Viewport Header (`crates/basis-runtime/src/viewport.rs` & `runtime.rs`)

Extend the `Sandbox:` line in Dynamic Turn State so `shell_net` accurately reports rule-based networking:
- `shell_net=on` — global `actions.shell.network = true` and `network_hosts` non-empty.
- `shell_net=rules` — `actions.shell.network = false`, at least one `[[actions.shell.rules]]` has `network = true`, and `network_hosts` non-empty.
- `shell_net=off` — no shell network permitted (including `--readonly` and attenuated children with empty `network_hosts`).

This prevents the agent from assuming `npm view` or `curl` is blocked when `[[actions.shell.rules]]` explicitly allows them.

### 4.3 Starter Config (`crates/basis-cli/src/main.rs`)

Update `STARTER_BASIS_TOML` generated by `basis init` to include the read-only offline `[[actions.shell.rules]]` block enabled by default, plus commented examples for `auto` read-only network lookups (`npm view`, `curl`, `ping`) and `human` network mutations (`pnpm install`, `git push`)—keeping fresh repos offline by default until opted in.

---

## 5. TDD Test Plan

### Unit Tests (`crates/basis-host/tests/shell_rules.rs`)
1. **Simple & prefix matching:**
   - `ls -la`, `rg astro package.json`, `git status`, `git diff HEAD` → `Auto`, `network = false`.
   - `npm view astro dist-tags --json`, `curl -sS https://example.com` → `Auto`, `network = true`.
   - `pnpm dlx @astrojs/upgrade`, `git push origin main` → `Human`, `network = true`.
   - Unmatched command (`python3 script.py`, `rm -rf build`) → fallback `Human`, `network = false`.
   - Longest-prefix specificity (`git reset --hard` overrides `git reset` / `git`).
2. **Pipelines vs. chains:**
   - `rg astro package.json | head -n 20` → `Auto`, `network = false`.
   - `npm view astro | grep 7 | head -n 5` → `Auto`, `network = true`.
   - `ls -la 2>/dev/null` → `Auto`, `network = false`.
   - `ls && rm -rf src` → `Human`, `network = false` (strictest wins).
   - `npm view astro && ls` → `Auto`, `network = false` (chain does not leak network to `ls`).
   - `npm view astro && pnpm outdated` → `Auto`, `network = true` (both segments allow network).
3. **Fail-closed metacharacters & gadget guards:**
   - `ls $(whoami)`, ``ls `id` ``, `ls > out.txt`, `ls >> out.txt`, `ls\nrm -rf .`, `ls & evil`, `(ls)`, `FOO=1 ls`, `sh -c "ls"`, `xargs ls`, unclosed `"ls` → all fall back to `Human`, `network = false`.
   - `find . -delete`, `find . -exec rm {} +`, `git -c core.fsmonitor=evil status`, `rg --pre=evil foo` → downgraded to `Human`, `network = false`.
   - Normal `find . -maxdepth 3 -name "*.rs"` and `rg -n astro .` → remain `Auto`.
4. **Config validation:**
   - `[[actions.read_file.rules]]` rejected with `HostError::ConfigInvalid`.
   - Empty `match = []` or `match = ["   "]` rejected with `HostError::ConfigInvalid`.
   - `has_any_network_action()` returns `true` when only a shell rule sets `network = true`.

### Integration Tests (`crates/basis-host/tests/host_integration.rs` & `basis-runtime`)
5. **End-to-end host enforcement + loopback TCP:**
   - `ls` runs automatically without `ApprovalRequired`.
   - `python3 ...` (unmatched) returns `HostError::ApprovalRequired`.
   - Loopback TCP connect via a `network = true` shell rule succeeds when `network_hosts = { "*" }` and stays blocked by Seatbelt when `network_hosts` is empty (attenuated child) or when chained with an offline command.
6. **Viewport header reflects `shell_net=rules` vs `shell_net=off`:**
   - Active root timeline with a `network = true` shell rule renders `Sandbox: mode=rw shell_net=rules`.
   - Readonly / attenuated child without `network_hosts` renders `shell_net=off`.
