use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::{CapabilityKind, CoreError};

/// Capability boundary attached to every [`crate::Timeline`].
///
/// Child timelines must attenuate capabilities via [`CapabilitySet::attenuate`],
/// which strictly enforces subsetting across every dimension so a child can
/// never escalate privileges beyond its parent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitySet {
    /// Allowed filesystem path globs (POSIX `/` separators; `..` forbidden).
    pub fs_globs: BTreeSet<String>,
    /// Permitted `act` verbs and namespaced drivers (e.g. `"read_file"`, `"github.*"`).
    pub act_verbs: BTreeSet<String>,
    /// Allowed oracle names (e.g. `"cargo_test"`, `"github_ci"`).
    pub oracles: BTreeSet<String>,
    /// Allowed network hosts (e.g. `"api.github.com"`, `"*.example.com"`, `"localhost:3000"`).
    pub network_hosts: BTreeSet<String>,
    /// Maximum allowed fork/spawn nesting depth.
    pub max_fork_depth: u32,
}

impl CapabilitySet {
    /// Creates an empty capability set with zero permissions and zero fork depth.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Validates all patterns in this capability set.
    pub fn validate(&self) -> Result<(), CoreError> {
        for glob in &self.fs_globs {
            parse_glob(glob)?;
        }
        for verb in &self.act_verbs {
            validate_scoped_name(verb, CapabilityKind::ActVerb)?;
        }
        for oracle in &self.oracles {
            validate_scoped_name(oracle, CapabilityKind::Oracle)?;
        }
        for host in &self.network_hosts {
            parse_host_pattern(host)?;
        }
        Ok(())
    }

    /// Computes an attenuated [`CapabilitySet`] for a child timeline.
    ///
    /// Strictly rejects any attempt by `requested` to:
    /// - widen or add filesystem globs beyond `self.fs_globs`,
    /// - add or widen `act` verbs beyond `self.act_verbs`,
    /// - add or widen oracle names beyond `self.oracles`,
    /// - add or widen network hosts beyond `self.network_hosts`,
    /// - increase `max_fork_depth` above `self.max_fork_depth`.
    pub fn attenuate(&self, requested: &CapabilitySet) -> Result<CapabilitySet, CoreError> {
        self.validate()?;
        requested.validate()?;

        if requested.max_fork_depth > self.max_fork_depth {
            return Err(CoreError::CapabilityEscalation {
                kind: CapabilityKind::MaxForkDepth,
                detail: format!(
                    "requested max_fork_depth {} exceeds parent limit {}",
                    requested.max_fork_depth, self.max_fork_depth
                ),
            });
        }

        let parent_globs: Vec<ParsedGlob> = self
            .fs_globs
            .iter()
            .map(|g| parse_glob(g))
            .collect::<Result<_, _>>()?;

        for req_glob_str in &requested.fs_globs {
            let req_glob = parse_glob(req_glob_str)?;
            let covered = parent_globs.iter().any(|pg| glob_covers(pg, &req_glob));
            if !covered {
                return Err(CoreError::CapabilityEscalation {
                    kind: CapabilityKind::FilesystemGlob,
                    detail: format!(
                        "requested filesystem glob '{req_glob_str}' is not covered by parent globs"
                    ),
                });
            }
        }

        for req_verb in &requested.act_verbs {
            let covered = self
                .act_verbs
                .iter()
                .any(|pv| scoped_name_covers(pv, req_verb));
            if !covered {
                return Err(CoreError::CapabilityEscalation {
                    kind: CapabilityKind::ActVerb,
                    detail: format!(
                        "requested act verb '{req_verb}' is not permitted by parent capabilities"
                    ),
                });
            }
        }

        for req_oracle in &requested.oracles {
            let covered = self
                .oracles
                .iter()
                .any(|po| scoped_name_covers(po, req_oracle));
            if !covered {
                return Err(CoreError::CapabilityEscalation {
                    kind: CapabilityKind::Oracle,
                    detail: format!(
                        "requested oracle '{req_oracle}' is not permitted by parent capabilities"
                    ),
                });
            }
        }

        let parent_hosts: Vec<ParsedHost> = self
            .network_hosts
            .iter()
            .map(|h| parse_host_pattern(h))
            .collect::<Result<_, _>>()?;

        for req_host_str in &requested.network_hosts {
            let req_host = parse_host_pattern(req_host_str)?;
            let covered = parent_hosts.iter().any(|ph| host_covers(ph, &req_host));
            if !covered {
                return Err(CoreError::CapabilityEscalation {
                    kind: CapabilityKind::NetworkHost,
                    detail: format!(
                        "requested network host '{req_host_str}' is not permitted by parent capabilities"
                    ),
                });
            }
        }

        Ok(requested.clone())
    }

    /// Returns `true` if `verb` is permitted by `self.act_verbs`.
    #[must_use]
    pub fn allows_act_verb(&self, verb: &str) -> bool {
        if validate_scoped_name(verb, CapabilityKind::ActVerb).is_err() {
            return false;
        }
        self.act_verbs
            .iter()
            .any(|allowed| scoped_name_covers(allowed, verb))
    }

    /// Returns `true` if `oracle` is permitted by `self.oracles`.
    #[must_use]
    pub fn allows_oracle(&self, oracle: &str) -> bool {
        if validate_scoped_name(oracle, CapabilityKind::Oracle).is_err() {
            return false;
        }
        self.oracles
            .iter()
            .any(|allowed| scoped_name_covers(allowed, oracle))
    }

    /// Returns `true` if concrete POSIX path `path` is permitted by `self.fs_globs`.
    ///
    /// Concrete path characters (`*`, `?`, `[`, `{`) are matched literally—never
    /// interpreted as wildcards—and `..`, `\`, or NUL bytes are always rejected.
    #[must_use]
    pub fn allows_path(&self, path: &str) -> bool {
        let Ok(concrete) = parse_concrete_path(path) else {
            return false;
        };
        self.fs_globs.iter().any(|pattern| {
            parse_glob(pattern)
                .map(|glob| glob_matches_concrete_path(&glob, &concrete))
                .unwrap_or(false)
        })
    }

    /// Returns `true` if concrete `(host, port)` is permitted by `self.network_hosts`.
    #[must_use]
    pub fn allows_network_host(&self, host: &str, port: u16) -> bool {
        let Ok(concrete) = parse_concrete_host(host, port) else {
            return false;
        };
        self.network_hosts.iter().any(|pattern| {
            parse_host_pattern(pattern)
                .map(|parsed| host_covers(&parsed, &concrete))
                .unwrap_or(false)
        })
    }

    /// Returns `true` if `requested_pattern` (exact host, wildcard, or `host:port`) is
    /// strictly covered by `self.network_hosts` without widening privileges.
    #[must_use]
    pub fn covers_network_host_pattern(&self, requested_pattern: &str) -> bool {
        let Ok(req) = parse_host_pattern(requested_pattern) else {
            return false;
        };
        self.network_hosts.iter().any(|pattern| {
            parse_host_pattern(pattern)
                .map(|parsed| host_covers(&parsed, &req))
                .unwrap_or(false)
        })
    }

    /// Strips mutating `git` action verbs (such as `git_commit`, `git_reset`,
    /// `git_checkout`, `git_push`, `git_rebase`, `git_merge`, `git_clean`) from this
    /// capability set to prevent `.git` split-brain across attenuated subagents.
    pub fn strip_mutating_git(&mut self) {
        self.act_verbs.retain(|verb| !is_mutating_git_verb(verb));
    }

    /// Returns a cloned [`CapabilitySet`] with mutating `git` verbs stripped.
    #[must_use]
    pub fn without_mutating_git(&self) -> Self {
        let mut cloned = self.clone();
        cloned.strip_mutating_git();
        cloned
    }
}

/// Validates a POSIX filesystem glob pattern using the kernel's strict glob syntax
/// (rejecting empty patterns, `..` traversal, backslashes, trailing `/`, and NUL bytes).
pub fn validate_glob(pattern: &str) -> Result<(), CoreError> {
    let _ = parse_glob(pattern)?;
    Ok(())
}

/// Evaluates whether a concrete POSIX path `path` matches `pattern`.
///
/// Validates `pattern` via [`validate_glob`] (returning `Err(CoreError::InvalidCapabilityPattern)`
/// for malformed patterns). Concrete path metacharacters (`*`, `?`, `[`, `{`) are matched
/// literally; invalid concrete paths (e.g., containing `..`, `\`, or NUL bytes) return `Ok(false)`.
pub fn glob_matches(pattern: &str, path: &str) -> Result<bool, CoreError> {
    let glob = parse_glob(pattern)?;
    let Ok(concrete) = parse_concrete_path(path) else {
        return Ok(false);
    };
    Ok(glob_matches_concrete_path(&glob, &concrete))
}

/// Validates a network host pattern (`"registry.npmjs.org"`, `"*.github.com"`, `"localhost:8080"`, `"*"`).
pub fn validate_host_pattern(pattern: &str) -> Result<(), CoreError> {
    let _ = parse_host_pattern(pattern)?;
    Ok(())
}

/// Evaluates whether a concrete `(host, port)` matches `pattern`.
///
/// Validates `pattern` via [`validate_host_pattern`] (returning
/// `Err(CoreError::InvalidCapabilityPattern)` for malformed patterns).
/// Malformed concrete hosts or port `0` return `Ok(false)`.
pub fn host_pattern_matches(pattern: &str, host: &str, port: u16) -> Result<bool, CoreError> {
    let parsed_pattern = parse_host_pattern(pattern)?;
    let Ok(concrete) = parse_concrete_host(host, port) else {
        return Ok(false);
    };
    Ok(host_covers(&parsed_pattern, &concrete))
}

/// Evaluates whether `parent_pattern` strictly covers `child_pattern` (sound language inclusion).
pub fn host_pattern_covers(parent_pattern: &str, child_pattern: &str) -> Result<bool, CoreError> {
    let parent = parse_host_pattern(parent_pattern)?;
    let child = parse_host_pattern(child_pattern)?;
    Ok(host_covers(&parent, &child))
}

/// Returns `true` if `verb` names a mutating git action or wildcard that covers one.
#[must_use]
pub fn is_mutating_git_verb(verb: &str) -> bool {
    let lower = verb.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "git_commit"
            | "git.commit"
            | "git_reset"
            | "git.reset"
            | "git_checkout"
            | "git.checkout"
            | "git_push"
            | "git.push"
            | "git_rebase"
            | "git.rebase"
            | "git_merge"
            | "git.merge"
            | "git_clean"
            | "git.clean"
            | "git_switch"
            | "git.switch"
            | "git_revert"
            | "git.revert"
            | "git_cherry_pick"
            | "git.cherry_pick"
            | "git.*"
            | "git_*"
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum GlobSegment {
    GlobStar,
    Pattern(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedGlob {
    is_absolute: bool,
    segments: Vec<GlobSegment>,
}

fn parse_glob(raw: &str) -> Result<ParsedGlob, CoreError> {
    if raw.is_empty() || raw.trim().is_empty() {
        return Err(CoreError::InvalidCapabilityPattern {
            kind: CapabilityKind::FilesystemGlob,
            detail: "glob must not be empty".to_owned(),
        });
    }
    if raw.contains('\0') {
        return Err(CoreError::InvalidCapabilityPattern {
            kind: CapabilityKind::FilesystemGlob,
            detail: format!("glob '{raw}' contains NUL byte"),
        });
    }
    if raw.contains('\\') {
        return Err(CoreError::InvalidCapabilityPattern {
            kind: CapabilityKind::FilesystemGlob,
            detail: format!("glob '{raw}' must use POSIX '/' separators"),
        });
    }

    let is_absolute = raw.starts_with('/');
    let trimmed = if is_absolute {
        raw.strip_prefix('/').unwrap_or(raw)
    } else {
        raw
    };

    if is_absolute && trimmed.is_empty() {
        return Ok(ParsedGlob {
            is_absolute: true,
            segments: Vec::new(),
        });
    }

    if trimmed.ends_with('/') {
        return Err(CoreError::InvalidCapabilityPattern {
            kind: CapabilityKind::FilesystemGlob,
            detail: format!("glob '{raw}' must not have a trailing '/'"),
        });
    }

    let mut segments = Vec::new();
    let mut saw_dot = false;
    for part in trimmed.split('/') {
        if part.is_empty() {
            return Err(CoreError::InvalidCapabilityPattern {
                kind: CapabilityKind::FilesystemGlob,
                detail: format!("glob '{raw}' contains an empty path segment"),
            });
        }
        if part == ".." {
            return Err(CoreError::InvalidCapabilityPattern {
                kind: CapabilityKind::FilesystemGlob,
                detail: format!("glob '{raw}' must not contain '..' path traversal"),
            });
        }
        if part == "." {
            saw_dot = true;
            continue;
        }
        if part == "**" {
            segments.push(GlobSegment::GlobStar);
        } else {
            segments.push(GlobSegment::Pattern(part.to_owned()));
        }
    }

    if segments.is_empty() && !is_absolute && saw_dot {
        segments.push(GlobSegment::Pattern(".".to_owned()));
    }

    Ok(ParsedGlob {
        is_absolute,
        segments,
    })
}

fn contains_unsupported_glob_meta(segment: &str) -> bool {
    segment.contains('[') || segment.contains(']') || segment.contains('{') || segment.contains('}')
}

/// Sound language-inclusion check: returns `true` only when every path matched
/// by `child` is guaranteed to be matched by `parent`.
fn glob_covers(parent: &ParsedGlob, child: &ParsedGlob) -> bool {
    if parent.is_absolute != child.is_absolute {
        return false;
    }
    if parent.segments == child.segments {
        return true;
    }

    let p = &parent.segments;
    let c = &child.segments;
    let m = p.len();
    let n = c.len();

    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[m][n] = true;

    for i in (0..m).rev() {
        if matches!(p[i], GlobSegment::GlobStar) {
            dp[i][n] = dp[i + 1][n];
        }
    }

    for i in (0..m).rev() {
        for j in (0..n).rev() {
            dp[i][j] = match &p[i] {
                GlobSegment::GlobStar => dp[i + 1][j] || dp[i][j + 1],
                GlobSegment::Pattern(p_pat) => match &c[j] {
                    GlobSegment::GlobStar => false,
                    GlobSegment::Pattern(c_pat) => {
                        segment_pattern_covers(p_pat, c_pat) && dp[i + 1][j + 1]
                    }
                },
            };
        }
    }

    dp[0][0]
}

fn segment_pattern_covers(parent: &str, child: &str) -> bool {
    if parent == child {
        return true;
    }
    if contains_unsupported_glob_meta(parent) || contains_unsupported_glob_meta(child) {
        return false;
    }

    let p: Vec<char> = parent.chars().collect();
    let c: Vec<char> = child.chars().collect();
    let m = p.len();
    let n = c.len();

    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[m][n] = true;

    for i in (0..m).rev() {
        if p[i] == '*' {
            dp[i][n] = dp[i + 1][n];
        }
    }

    for i in (0..m).rev() {
        for j in (0..n).rev() {
            dp[i][j] = match p[i] {
                '*' => dp[i + 1][j] || dp[i][j + 1],
                '?' => c[j] != '*' && dp[i + 1][j + 1],
                ch => c[j] == ch && dp[i + 1][j + 1],
            };
        }
    }

    dp[0][0]
}

struct ConcretePath {
    is_absolute: bool,
    segments: Vec<String>,
}

fn parse_concrete_path(raw: &str) -> Result<ConcretePath, CoreError> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') {
        return Err(CoreError::InvalidCapabilityPattern {
            kind: CapabilityKind::FilesystemGlob,
            detail: format!("invalid concrete path '{raw}'"),
        });
    }
    let is_absolute = raw.starts_with('/');
    let trimmed = if is_absolute {
        raw.strip_prefix('/').unwrap_or(raw)
    } else {
        raw
    };
    if is_absolute && trimmed.is_empty() {
        return Ok(ConcretePath {
            is_absolute: true,
            segments: Vec::new(),
        });
    }
    if trimmed.ends_with('/') {
        return Err(CoreError::InvalidCapabilityPattern {
            kind: CapabilityKind::FilesystemGlob,
            detail: format!("concrete path '{raw}' must not have trailing '/'"),
        });
    }

    let mut segments = Vec::new();
    let mut saw_dot = false;
    for part in trimmed.split('/') {
        if part.is_empty() || part == ".." {
            return Err(CoreError::InvalidCapabilityPattern {
                kind: CapabilityKind::FilesystemGlob,
                detail: format!("invalid segment in concrete path '{raw}'"),
            });
        }
        if part == "." {
            saw_dot = true;
            continue;
        }
        segments.push(part.to_owned());
    }
    if segments.is_empty() && !is_absolute && saw_dot {
        segments.push(".".to_owned());
    }
    Ok(ConcretePath {
        is_absolute,
        segments,
    })
}

fn glob_matches_concrete_path(glob: &ParsedGlob, path: &ConcretePath) -> bool {
    if glob.is_absolute != path.is_absolute {
        return false;
    }
    let p = &glob.segments;
    let c = &path.segments;
    let m = p.len();
    let n = c.len();

    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[m][n] = true;
    for i in (0..m).rev() {
        if matches!(p[i], GlobSegment::GlobStar) {
            dp[i][n] = dp[i + 1][n];
        }
    }
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            dp[i][j] = match &p[i] {
                GlobSegment::GlobStar => dp[i + 1][j] || dp[i][j + 1],
                GlobSegment::Pattern(pat) => {
                    segment_matches_concrete(pat, &c[j]) && dp[i + 1][j + 1]
                }
            };
        }
    }
    dp[0][0]
}

fn segment_matches_concrete(pattern: &str, segment: &str) -> bool {
    if pattern == segment {
        return true;
    }
    if contains_unsupported_glob_meta(pattern) {
        return false;
    }
    let p: Vec<char> = pattern.chars().collect();
    let s: Vec<char> = segment.chars().collect();
    let m = p.len();
    let n = s.len();

    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[m][n] = true;
    for i in (0..m).rev() {
        if p[i] == '*' {
            dp[i][n] = dp[i + 1][n];
        }
    }
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            dp[i][j] = match p[i] {
                '*' => dp[i + 1][j] || dp[i][j + 1],
                '?' => dp[i + 1][j + 1],
                ch => s[j] == ch && dp[i + 1][j + 1],
            };
        }
    }
    dp[0][0]
}

fn validate_scoped_name(name: &str, kind: CapabilityKind) -> Result<(), CoreError> {
    if name.is_empty() || name.chars().any(char::is_whitespace) {
        return Err(CoreError::InvalidCapabilityPattern {
            kind,
            detail: format!("pattern '{name}' must be non-empty without whitespace"),
        });
    }
    if name == "*" {
        return Ok(());
    }
    if let Some(prefix) = name.strip_suffix(".*") {
        if prefix.is_empty()
            || prefix.contains('*')
            || prefix.starts_with('.')
            || prefix.ends_with('.')
            || prefix.contains("..")
        {
            return Err(CoreError::InvalidCapabilityPattern {
                kind,
                detail: format!("invalid namespace wildcard '{name}'"),
            });
        }
        return Ok(());
    }
    if name.contains('*') {
        return Err(CoreError::InvalidCapabilityPattern {
            kind,
            detail: format!(
                "pattern '{name}' may only use '*' as a standalone wildcard or trailing '.*' namespace suffix"
            ),
        });
    }
    Ok(())
}

fn scoped_name_covers(parent: &str, child: &str) -> bool {
    if parent == child || parent == "*" {
        return true;
    }
    if let Some(prefix_without_star) = parent.strip_suffix('*') {
        if prefix_without_star.ends_with('.') {
            return child.starts_with(prefix_without_star)
                && child.len() > prefix_without_star.len();
        }
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedHost {
    host: String,
    port: Option<u16>,
}

fn parse_host_pattern(raw: &str) -> Result<ParsedHost, CoreError> {
    if raw.is_empty() || raw.chars().any(char::is_whitespace) {
        return Err(CoreError::InvalidCapabilityPattern {
            kind: CapabilityKind::NetworkHost,
            detail: format!("host pattern '{raw}' must be non-empty without whitespace"),
        });
    }
    if raw.contains('/') || raw.contains('@') || raw.contains("://") {
        return Err(CoreError::InvalidCapabilityPattern {
            kind: CapabilityKind::NetworkHost,
            detail: format!("host pattern '{raw}' must not include scheme, path, or credentials"),
        });
    }

    let (host_part, port) = if let Some((h, p)) = raw.rsplit_once(':') {
        if h.contains(':') {
            // Multiple colons: only accept valid hex/colon IPv6 literals, not arbitrary junk.
            if !raw.chars().all(|c| c.is_ascii_hexdigit() || c == ':') {
                return Err(CoreError::InvalidCapabilityPattern {
                    kind: CapabilityKind::NetworkHost,
                    detail: format!("invalid IPv6 host pattern '{raw}'"),
                });
            }
            (raw, None)
        } else {
            let parsed_port = p
                .parse::<u16>()
                .ok()
                .filter(|&n| n > 0)
                .ok_or_else(|| CoreError::InvalidCapabilityPattern {
                    kind: CapabilityKind::NetworkHost,
                    detail: format!("host pattern '{raw}' has invalid port '{p}'"),
                })?;
            (h, Some(parsed_port))
        }
    } else {
        (raw, None)
    };

    let normalized = host_part.to_ascii_lowercase();
    if normalized.is_empty() {
        return Err(CoreError::InvalidCapabilityPattern {
            kind: CapabilityKind::NetworkHost,
            detail: format!("host pattern '{raw}' has empty host"),
        });
    }

    if normalized != "*" {
        if let Some(rest) = normalized.strip_prefix("*.") {
            if rest.is_empty()
                || rest.contains('*')
                || rest.starts_with('.')
                || rest.ends_with('.')
                || rest.contains("..")
            {
                return Err(CoreError::InvalidCapabilityPattern {
                    kind: CapabilityKind::NetworkHost,
                    detail: format!("invalid wildcard host pattern '{raw}'"),
                });
            }
        } else if normalized.contains('*')
            || normalized.starts_with('.')
            || normalized.ends_with('.')
            || normalized.contains("..")
        {
            return Err(CoreError::InvalidCapabilityPattern {
                kind: CapabilityKind::NetworkHost,
                detail: format!("invalid host pattern '{raw}'"),
            });
        }
    }

    Ok(ParsedHost {
        host: normalized,
        port,
    })
}

fn parse_concrete_host(raw_host: &str, port: u16) -> Result<ParsedHost, CoreError> {
    if port == 0 {
        return Err(CoreError::InvalidCapabilityPattern {
            kind: CapabilityKind::NetworkHost,
            detail: "concrete port must be > 0".to_owned(),
        });
    }
    let unbracketed = raw_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw_host);
    if unbracketed.is_empty()
        || unbracketed.chars().any(char::is_whitespace)
        || unbracketed.contains('*')
        || unbracketed.contains('/')
        || unbracketed.contains('@')
        || unbracketed.contains("://")
        || unbracketed.starts_with('.')
        || unbracketed.ends_with('.')
        || unbracketed.contains("..")
    {
        return Err(CoreError::InvalidCapabilityPattern {
            kind: CapabilityKind::NetworkHost,
            detail: format!("invalid concrete host '{raw_host}'"),
        });
    }
    let colon_count = unbracketed.bytes().filter(|&b| b == b':').count();
    if colon_count == 1 {
        return Err(CoreError::InvalidCapabilityPattern {
            kind: CapabilityKind::NetworkHost,
            detail: format!("concrete host '{raw_host}' must not include ':port'"),
        });
    }
    if colon_count > 1 && !unbracketed.chars().all(|c| c.is_ascii_hexdigit() || c == ':') {
        return Err(CoreError::InvalidCapabilityPattern {
            kind: CapabilityKind::NetworkHost,
            detail: format!("invalid IPv6 concrete host '{raw_host}'"),
        });
    }
    Ok(ParsedHost {
        host: unbracketed.to_ascii_lowercase(),
        port: Some(port),
    })
}

fn host_covers(parent: &ParsedHost, child: &ParsedHost) -> bool {
    if let Some(parent_port) = parent.port {
        if child.port != Some(parent_port) {
            return false;
        }
    }

    if parent.host == "*" {
        return true;
    }

    if let Some(parent_suffix) = parent.host.strip_prefix('*') {
        // parent_suffix starts with '.' (e.g. ".github.com")
        if child.host == parent.host {
            return true;
        }
        if child.host.starts_with("*.") {
            return child.host.ends_with(parent_suffix) && child.host.len() > parent.host.len();
        }
        return child.host.ends_with(parent_suffix) && child.host.len() > parent_suffix.len();
    }

    child.host == parent.host
}
