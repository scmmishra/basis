//! Fail-closed command-level shell policy parser and evaluator for `[[actions.shell.rules]]`.
//!
//! This module is a pure approval and network router—it is NOT a standalone sandbox.
//! OS sandboxing (`sandbox-exec` / `bwrap`) and `CapabilitySet` attenuation remain the hard
//! security boundary; any unrecognized or complex shell syntax fails closed to the default
//! `[actions.shell]` policy.

use crate::config::{ApprovalPolicy, BasisConfig, ShellRuleConfig};

/// Resolved approval gate and outbound network decision for a single `act("shell", ...)` command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShellPolicyDecision {
    pub approval: ApprovalPolicy,
    pub network: bool,
}

const WRAPPER_COMMANDS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "eval", "exec", "env", "command", "xargs",
];

const FIND_EXEC_GADGETS: &[&str] = &[
    "-exec",
    "-execdir",
    "-ok",
    "-okdir",
    "-delete",
    "-fls",
    "-fprint",
    "-fprint0",
    "-fprintf",
];

const GIT_EXEC_GADGETS: &[&str] = &[
    "-c",
    "--config-env",
    "--exec-path",
    "--upload-pack",
    "--ext-diff",
];

/// Evaluates `command` against `config`'s `[[actions.shell.rules]]`, failing closed to
/// `(config.approval_for("shell"), config.allows_network("shell"))` on any unsupported
/// shell construct, indirection wrapper, or syntax error.
#[must_use]
pub fn evaluate_shell_policy(config: &BasisConfig, command: &str) -> ShellPolicyDecision {
    let fallback = ShellPolicyDecision {
        approval: config.approval_for("shell"),
        network: config.allows_network("shell"),
    };

    let rules = config.shell_rules();
    if rules.is_empty() {
        return fallback;
    }

    let Some(parsed) = parse_shell_segments(command) else {
        return fallback;
    };

    let mut decisions = Vec::with_capacity(parsed.segments.len());
    for argv in &parsed.segments {
        let mut decision = match_segment(argv, rules, fallback);
        if decision.approval == ApprovalPolicy::Auto {
            decision = apply_execution_gadget_guard(argv, decision);
        }
        decisions.push(decision);
    }

    combine_segment_decisions(&decisions, parsed.has_chain)
}

#[derive(Debug)]
struct ParsedCommand {
    segments: Vec<Vec<String>>,
    has_chain: bool,
}

fn parse_shell_segments(raw: &str) -> Option<ParsedCommand> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let chars: Vec<char> = trimmed.chars().collect();
    let len = chars.len();
    let mut i = 0usize;

    let mut segments: Vec<Vec<String>> = Vec::new();
    let mut current_seg: Vec<String> = Vec::new();
    let mut current_tok = String::new();
    let mut tok_started = false;
    let mut tok_quoted = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut has_chain = false;

    while i < len {
        let ch = chars[i];

        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current_tok.push(ch);
            }
            i += 1;
            continue;
        }

        if in_double {
            match ch {
                '"' => {
                    in_double = false;
                    i += 1;
                }
                '\\' => {
                    let next = *chars.get(i + 1)?;
                    current_tok.push(next);
                    i += 2;
                }
                '`' => return None,
                '$' => {
                    if chars.get(i + 1) == Some(&'(') || current_seg.is_empty() {
                        return None;
                    }
                    current_tok.push('$');
                    i += 1;
                }
                _ => {
                    current_tok.push(ch);
                    i += 1;
                }
            }
            continue;
        }

        // Outside quotes.
        match ch {
            ' ' | '\t' => {
                if tok_started {
                    current_seg.push(std::mem::take(&mut current_tok));
                    tok_started = false;
                    tok_quoted = false;
                }
                i += 1;
            }
            '\'' => {
                in_single = true;
                tok_started = true;
                tok_quoted = true;
                i += 1;
            }
            '"' => {
                in_double = true;
                tok_started = true;
                tok_quoted = true;
                i += 1;
            }
            '\\' => {
                let next = *chars.get(i + 1)?;
                current_tok.push(next);
                tok_started = true;
                tok_quoted = true;
                i += 2;
            }
            '`' | '(' | ')' | '{' | '}' => return None,
            '$' => {
                if chars.get(i + 1) == Some(&'(') || current_seg.is_empty() {
                    return None;
                }
                current_tok.push('$');
                tok_started = true;
                i += 1;
            }
            '<' => {
                if matches!(chars.get(i + 1), Some('<') | Some('(')) {
                    return None;
                }
                current_tok.push('<');
                tok_started = true;
                i += 1;
            }
            '>' => {
                // Exempt exact non-writing stderr tokens `2>/dev/null` and `2>&1` only.
                if tok_started && !tok_quoted && current_tok == "2" {
                    if let Some(after) = match_literal_at(&chars, i, ">/dev/null") {
                        if is_redirect_boundary(chars.get(after).copied()) {
                            current_tok.clear();
                            tok_started = false;
                            i = after;
                            continue;
                        }
                    }
                    if let Some(after) = match_literal_at(&chars, i, ">&1") {
                        if is_redirect_boundary(chars.get(after).copied()) {
                            current_tok.clear();
                            tok_started = false;
                            i = after;
                            continue;
                        }
                    }
                }
                return None;
            }
            '|' => {
                if tok_started {
                    current_seg.push(std::mem::take(&mut current_tok));
                    tok_started = false;
                    tok_quoted = false;
                }
                if current_seg.is_empty() {
                    return None;
                }
                segments.push(std::mem::take(&mut current_seg));
                if chars.get(i + 1) == Some(&'|') {
                    has_chain = true;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            '&' => {
                if chars.get(i + 1) != Some(&'&') {
                    return None;
                }
                if tok_started {
                    current_seg.push(std::mem::take(&mut current_tok));
                    tok_started = false;
                    tok_quoted = false;
                }
                if current_seg.is_empty() {
                    return None;
                }
                segments.push(std::mem::take(&mut current_seg));
                has_chain = true;
                i += 2;
            }
            ';' | '\n' => {
                if tok_started {
                    current_seg.push(std::mem::take(&mut current_tok));
                    tok_started = false;
                    tok_quoted = false;
                }
                if current_seg.is_empty() {
                    return None;
                }
                segments.push(std::mem::take(&mut current_seg));
                has_chain = true;
                i += 1;
            }
            _ => {
                current_tok.push(ch);
                tok_started = true;
                i += 1;
            }
        }
    }

    if in_single || in_double {
        return None;
    }
    if tok_started {
        current_seg.push(current_tok);
    }
    if current_seg.is_empty() {
        return None;
    }
    segments.push(current_seg);

    // Validate every segment's argv[0]: reject inline env assignments and shell wrappers.
    for seg in &segments {
        let first = seg.first()?;
        if first.is_empty() || first.contains('=') {
            return None;
        }
        let cmd_name = command_basename(first);
        if WRAPPER_COMMANDS.contains(&cmd_name) {
            return None;
        }
    }

    Some(ParsedCommand {
        segments,
        has_chain,
    })
}

fn match_literal_at(chars: &[char], start: usize, literal: &str) -> Option<usize> {
    let mut idx = start;
    for expected in literal.chars() {
        if chars.get(idx) != Some(&expected) {
            return None;
        }
        idx += 1;
    }
    Some(idx)
}

fn is_redirect_boundary(next: Option<char>) -> bool {
    matches!(
        next,
        None | Some(' ') | Some('\t') | Some('|') | Some('&') | Some(';') | Some('\n')
    )
}

fn command_basename(argv0: &str) -> &str {
    argv0.rsplit('/').next().unwrap_or(argv0)
}

const fn approval_strictness(policy: ApprovalPolicy) -> u8 {
    match policy {
        ApprovalPolicy::Auto => 0,
        ApprovalPolicy::Human => 1,
        ApprovalPolicy::Deny => 2,
    }
}

fn match_segment(
    argv: &[String],
    rules: &[ShellRuleConfig],
    fallback: ShellPolicyDecision,
) -> ShellPolicyDecision {
    let Some(first) = argv.first() else {
        return fallback;
    };
    let cmd_name = command_basename(first);

    let mut best: Option<(usize, ShellPolicyDecision)> = None;
    for rule in rules {
        for pat in &rule.patterns {
            let pat_tokens: Vec<&str> = pat.split_whitespace().collect();
            if pat_tokens.is_empty() || argv.len() < pat_tokens.len() {
                continue;
            }
            if cmd_name != pat_tokens[0] {
                continue;
            }
            let rest_matches = argv[1..pat_tokens.len()]
                .iter()
                .zip(pat_tokens[1..].iter())
                .all(|(actual, expected)| actual == expected);
            if !rest_matches {
                continue;
            }

            let pat_len = pat_tokens.len();
            let candidate = ShellPolicyDecision {
                approval: rule.approval,
                network: rule.network,
            };
            best = match best {
                None => Some((pat_len, candidate)),
                Some((best_len, best_dec)) => {
                    if pat_len > best_len {
                        Some((pat_len, candidate))
                    } else if pat_len < best_len {
                        Some((best_len, best_dec))
                    } else {
                        let cand_rank = approval_strictness(candidate.approval);
                        let best_rank = approval_strictness(best_dec.approval);
                        if cand_rank > best_rank {
                            Some((pat_len, candidate))
                        } else if cand_rank < best_rank {
                            Some((best_len, best_dec))
                        } else {
                            // Equal specificity and equal approval: fail closed on network tie.
                            Some((
                                best_len,
                                ShellPolicyDecision {
                                    approval: best_dec.approval,
                                    network: best_dec.network && candidate.network,
                                },
                            ))
                        }
                    }
                }
            };
        }
    }

    best.map(|(_, decision)| decision).unwrap_or(fallback)
}

fn apply_execution_gadget_guard(
    argv: &[String],
    decision: ShellPolicyDecision,
) -> ShellPolicyDecision {
    let Some(first) = argv.first() else {
        return decision;
    };
    let cmd_name = command_basename(first);
    let args = &argv[1..];

    match cmd_name {
        "find" if args.iter().any(|a| FIND_EXEC_GADGETS.contains(&a.as_str())) => {
            return ShellPolicyDecision {
                approval: ApprovalPolicy::Human,
                network: false,
            };
        }
        "git"
            if args.iter().any(|a| {
                GIT_EXEC_GADGETS.contains(&a.as_str())
                    || a.starts_with("-c")
                    || a.starts_with("--exec-path=")
                    || a.starts_with("--config-env=")
                    || a.starts_with("--upload-pack=")
            }) =>
        {
            return ShellPolicyDecision {
                approval: ApprovalPolicy::Human,
                network: false,
            };
        }
        "rg" if args.iter().any(|a| a == "--pre" || a.starts_with("--pre=")) => {
            return ShellPolicyDecision {
                approval: ApprovalPolicy::Human,
                network: false,
            };
        }
        "curl" if curl_has_write_or_upload_flags(args) => {
            return ShellPolicyDecision {
                approval: ApprovalPolicy::Human,
                network: decision.network,
            };
        }
        _ => {}
    }

    decision
}

fn curl_has_write_or_upload_flags(args: &[String]) -> bool {
    let mut idx = 0usize;
    while idx < args.len() {
        let arg = args[idx].as_str();

        if arg == "--" {
            break;
        }

        if arg == "--data"
            || arg.starts_with("--data-")
            || arg.starts_with("--data=")
            || arg == "--json"
            || arg.starts_with("--json=")
            || arg == "--form"
            || arg.starts_with("--form-")
            || arg.starts_with("--form=")
            || arg == "--upload-file"
            || arg.starts_with("--upload-file=")
            || arg == "--output"
            || arg.starts_with("--output=")
            || arg == "--remote-name"
            || arg == "--remote-name-all"
            || arg.starts_with("--remote-name=")
            || arg == "--config"
            || arg.starts_with("--config=")
        {
            return true;
        }

        if arg == "--request" {
            let method = args.get(idx + 1).map(String::as_str);
            if !is_safe_http_read_method(method) {
                return true;
            }
            idx += 2;
            continue;
        }
        if let Some(method) = arg.strip_prefix("--request=") {
            if !is_safe_http_read_method(Some(method)) {
                return true;
            }
            idx += 1;
            continue;
        }

        if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 1 {
            let rest = &arg[1..];
            for (byte_pos, ch) in rest.char_indices() {
                match ch {
                    'd' | 'F' | 'T' | 'o' | 'O' | 'K' => return true,
                    'X' => {
                        let inline = &rest[byte_pos + ch.len_utf8()..];
                        let method = if !inline.is_empty() {
                            Some(inline)
                        } else {
                            args.get(idx + 1).map(String::as_str)
                        };
                        if !is_safe_http_read_method(method) {
                            return true;
                        }
                        if inline.is_empty() {
                            idx += 1;
                        }
                        break;
                    }
                    _ => {}
                }
            }
        }

        idx += 1;
    }
    false
}

fn is_safe_http_read_method(method: Option<&str>) -> bool {
    match method {
        Some(m) => {
            let upper = m.to_ascii_uppercase();
            upper == "GET" || upper == "HEAD"
        }
        None => false,
    }
}

fn combine_segment_decisions(
    decisions: &[ShellPolicyDecision],
    has_chain: bool,
) -> ShellPolicyDecision {
    let approval = if decisions.iter().any(|d| d.approval == ApprovalPolicy::Deny) {
        ApprovalPolicy::Deny
    } else if decisions
        .iter()
        .any(|d| d.approval == ApprovalPolicy::Human)
    {
        ApprovalPolicy::Human
    } else {
        ApprovalPolicy::Auto
    };

    let network = if has_chain {
        !decisions.is_empty() && decisions.iter().all(|d| d.network)
    } else {
        let any_net = decisions.iter().any(|d| d.network);
        let all_auto_or_net = decisions
            .iter()
            .all(|d| d.approval == ApprovalPolicy::Auto || d.network);
        any_net && all_auto_or_net
    };

    ShellPolicyDecision { approval, network }
}
