//! Deterministic projection rules (`.basis/projections/*.md`) for Basis.
//!
//! Projection rules inject bounded, 1-turn ephemeral context slices into Section 3
//! (`dynamic_state`) of the Viewport using only in-memory turn signals and symlink-jailed
//! workspace file-existence probes—never LLM routing and never mutating cached Section 2.

use std::fs;
use std::path::Path;

use serde::Deserialize;

use crate::RuntimeError;

/// Maximum byte size for both a single projection rule body and the combined projected slice
/// rendered into Section 3 of the Viewport (~2,048 tokens).
pub const DEFAULT_MAX_PROJECTION_BYTES: usize = 8_192;

/// TOML frontmatter parsed from a `.basis/projections/*.md` rule file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Default)]
pub struct ProjectionFrontmatter {
    pub id: String,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub actions: Vec<String>,
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default)]
    pub error_contains: Vec<String>,
    #[serde(default)]
    pub if_exists: Vec<String>,
}

/// A validated projection rule loaded from `.basis/projections/*.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectionRule {
    pub meta: ProjectionFrontmatter,
    pub body: String,
}

/// Deterministic in-memory signals gathered at Viewport assembly time.
#[derive(Debug, Clone)]
pub struct TurnSignals<'a> {
    pub workspace_root: &'a Path,
    pub user_prompt: Option<&'a str>,
    pub touched_paths: &'a [String],
    pub invoked_actions: &'a [String],
    pub last_error: Option<&'a str>,
}

/// Parses and validates a single Markdown projection rule with `+++` TOML frontmatter.
///
/// Returns `Ok(None)` when the frontmatter is valid but the trimmed body is empty.
pub fn parse_projection_rule(
    source_name: &str,
    raw: &str,
) -> Result<Option<ProjectionRule>, RuntimeError> {
    let lines: Vec<&str> = raw.lines().collect();
    let Some(first) = lines.first() else {
        return Err(RuntimeError::Config(format!(
            "projection rule '{source_name}' is empty (missing '+++' frontmatter delimiter)"
        )));
    };
    if first.trim() != "+++" {
        return Err(RuntimeError::Config(format!(
            "projection rule '{source_name}' must begin with '+++' frontmatter delimiter"
        )));
    }

    let Some(close_offset) = lines[1..].iter().position(|line| line.trim() == "+++") else {
        return Err(RuntimeError::Config(format!(
            "projection rule '{source_name}' is missing closing '+++' frontmatter delimiter"
        )));
    };
    let close_idx = close_offset + 1;

    let frontmatter_str = lines[1..close_idx].join("\n");
    let meta: ProjectionFrontmatter = toml::from_str(&frontmatter_str).map_err(|e| {
        RuntimeError::Config(format!(
            "invalid TOML frontmatter in projection rule '{source_name}': {e}"
        ))
    })?;

    if meta.id.trim().is_empty() {
        return Err(RuntimeError::Config(format!(
            "projection rule '{source_name}' must specify a non-empty 'id'"
        )));
    }

    let has_any_predicate = !meta.if_exists.is_empty()
        || !meta.paths.is_empty()
        || !meta.actions.is_empty()
        || !meta.keywords.is_empty()
        || !meta.error_contains.is_empty();
    if !has_any_predicate {
        return Err(RuntimeError::Config(format!(
            "projection rule '{source_name}' ('{}') must declare at least one matching predicate",
            meta.id
        )));
    }

    for pat in &meta.paths {
        basis_core::validate_glob(pat).map_err(|e| {
            RuntimeError::Config(format!(
                "invalid glob '{pat}' in projection rule '{source_name}': {e}"
            ))
        })?;
    }

    for rel in &meta.if_exists {
        validate_safe_relative_path(source_name, rel)?;
    }

    let body = lines[close_idx + 1..].join("\n").trim().to_owned();
    if body.is_empty() {
        return Ok(None);
    }

    if body.len() > DEFAULT_MAX_PROJECTION_BYTES {
        return Err(RuntimeError::Config(format!(
            "projection rule '{source_name}' ('{}') body is {} bytes, exceeding single-rule ceiling of {DEFAULT_MAX_PROJECTION_BYTES} bytes",
            meta.id,
            body.len()
        )));
    }

    Ok(Some(ProjectionRule { meta, body }))
}

/// Loads all `.md` projection rules from `dir` with strict canonical symlink jailing and
/// deterministic `(meta.id, filename)` ordering.
///
/// Returns `Ok(Vec::new())` if `dir` does not exist (projections are strictly opt-in).
pub fn load_projection_rules(dir: &Path) -> Result<Vec<ProjectionRule>, RuntimeError> {
    if !dir.exists() {
        return Ok(Vec::new());
    }

    let canon_dir = fs::canonicalize(dir).map_err(|e| {
        RuntimeError::Config(format!(
            "failed to canonicalize projections directory '{}': {e}",
            dir.display()
        ))
    })?;
    if !canon_dir.is_dir() {
        return Err(RuntimeError::Config(format!(
            "projections path '{}' is not a directory",
            dir.display()
        )));
    }

    let mut candidates = Vec::new();
    let entries = fs::read_dir(&canon_dir).map_err(|e| {
        RuntimeError::Config(format!(
            "failed to read projections directory '{}': {e}",
            canon_dir.display()
        ))
    })?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| {
            RuntimeError::Config(format!(
                "failed to read entry in projections directory '{}': {e}",
                canon_dir.display()
            ))
        })?;
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("md") {
            continue;
        }
        let filename = entry.file_name().to_string_lossy().into_owned();
        candidates.push((filename, path));
    }

    candidates.sort_by(|(a, _), (b, _)| a.cmp(b));

    let mut loaded: Vec<(ProjectionRule, String)> = Vec::new();
    for (filename, path) in candidates {
        let canon_entry = fs::canonicalize(&path).map_err(|e| {
            RuntimeError::Config(format!(
                "failed to canonicalize projection rule '{filename}': {e}"
            ))
        })?;
        if !canon_entry.starts_with(&canon_dir) {
            return Err(RuntimeError::Config(format!(
                "projection rule '{filename}' escapes projections directory via symlink"
            )));
        }
        if !canon_entry.is_file() {
            continue;
        }

        let raw = fs::read_to_string(&canon_entry).map_err(|e| {
            RuntimeError::Config(format!("failed to read projection rule '{filename}': {e}"))
        })?;
        if let Some(rule) = parse_projection_rule(&filename, &raw)? {
            loaded.push((rule, filename));
        }
    }

    loaded.sort_by(|(ra, fa), (rb, fb)| ra.meta.id.cmp(&rb.meta.id).then_with(|| fa.cmp(fb)));
    Ok(loaded.into_iter().map(|(rule, _)| rule).collect())
}

/// Evaluates `rules` deterministically against `sig`:
/// 1. **`if_exists` (AND precondition):** if non-empty, every listed path must exist and
///    canonicalize within `sig.workspace_root`.
/// 2. **Triggers (OR across `paths`, `actions`, `keywords`, `error_contains`):** if all four
///    trigger lists are empty, the rule matches whenever `if_exists` passed; otherwise at least
///    one trigger must match.
#[must_use]
pub fn match_projection_rules<'a>(
    rules: &'a [ProjectionRule],
    sig: &TurnSignals<'_>,
) -> Vec<&'a ProjectionRule> {
    if rules.is_empty() {
        return Vec::new();
    }

    let canon_workspace = fs::canonicalize(sig.workspace_root).ok();
    let prompt_lower = sig.user_prompt.map(str::to_ascii_lowercase);

    let mut matched = Vec::new();
    for rule in rules {
        if !matches_if_exists(&rule.meta.if_exists, sig.workspace_root, canon_workspace.as_deref())
        {
            continue;
        }

        let has_triggers = !rule.meta.paths.is_empty()
            || !rule.meta.actions.is_empty()
            || !rule.meta.keywords.is_empty()
            || !rule.meta.error_contains.is_empty();

        if !has_triggers {
            matched.push(rule);
            continue;
        }

        let path_hit = !rule.meta.paths.is_empty()
            && sig.touched_paths.iter().any(|touched| {
                rule.meta
                    .paths
                    .iter()
                    .any(|pat| basis_core::glob_matches(pat, touched).unwrap_or(false))
            });
        if path_hit {
            matched.push(rule);
            continue;
        }

        let action_hit = !rule.meta.actions.is_empty()
            && sig
                .invoked_actions
                .iter()
                .any(|invoked| rule.meta.actions.iter().any(|a| a == invoked));
        if action_hit {
            matched.push(rule);
            continue;
        }

        let keyword_hit = match prompt_lower.as_deref() {
            Some(prompt) if !rule.meta.keywords.is_empty() => rule.meta.keywords.iter().any(|kw| {
                let needle = kw.to_ascii_lowercase();
                !needle.is_empty() && prompt.contains(&needle)
            }),
            _ => false,
        };
        if keyword_hit {
            matched.push(rule);
            continue;
        }

        let error_hit = match sig.last_error {
            Some(err) if !rule.meta.error_contains.is_empty() => rule
                .meta
                .error_contains
                .iter()
                .any(|pat| !pat.is_empty() && err.contains(pat.as_str())),
            _ => false,
        };
        if error_hit {
            matched.push(rule);
        }
    }

    matched
}

/// Renders matched rules into a bounded projected context slice, stopping before adding any
/// whole rule whose body would push the slice past `max_bytes` (zero mid-rule truncation).
#[must_use]
pub fn format_projected_slice(matched: &[&ProjectionRule], max_bytes: usize) -> String {
    if matched.is_empty() || max_bytes == 0 {
        return String::new();
    }

    let mut out = String::new();
    let mut used_bytes = 0usize;
    for rule in matched {
        let next_bytes = used_bytes.saturating_add(rule.body.len());
        if next_bytes > max_bytes {
            break;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str("[projection:");
        out.push_str(&rule.meta.id);
        out.push_str("]\n");
        out.push_str(&rule.body);
        out.push('\n');
        used_bytes = next_bytes;
    }
    out
}

fn matches_if_exists(
    if_exists: &[String],
    workspace_root: &Path,
    canon_workspace: Option<&Path>,
) -> bool {
    if if_exists.is_empty() {
        return true;
    }
    let Some(canon_ws) = canon_workspace else {
        return false;
    };
    if_exists.iter().all(|rel| {
        let candidate = workspace_root.join(rel);
        fs::canonicalize(&candidate)
            .ok()
            .is_some_and(|canon| canon.starts_with(canon_ws))
    })
}

fn validate_safe_relative_path(source_name: &str, raw: &str) -> Result<(), RuntimeError> {
    if raw.is_empty() || raw.trim().is_empty() {
        return Err(RuntimeError::Config(format!(
            "projection rule '{source_name}' contains an empty 'if_exists' path"
        )));
    }
    if raw.contains('\0') {
        return Err(RuntimeError::Config(format!(
            "projection rule '{source_name}' has NUL byte in 'if_exists' path '{raw}'"
        )));
    }
    if raw.contains('\\') {
        return Err(RuntimeError::Config(format!(
            "projection rule '{source_name}' must use POSIX '/' in 'if_exists' path '{raw}'"
        )));
    }
    if raw.starts_with('/') || raw.ends_with('/') {
        return Err(RuntimeError::Config(format!(
            "projection rule '{source_name}' 'if_exists' path '{raw}' must be a relative path without leading/trailing '/'"
        )));
    }
    for part in raw.split('/') {
        if part.is_empty() || part == ".." {
            return Err(RuntimeError::Config(format!(
                "projection rule '{source_name}' has invalid segment in 'if_exists' path '{raw}'"
            )));
        }
    }
    Ok(())
}
