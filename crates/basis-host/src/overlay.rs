use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

use crate::HostError;

static SNAPSHOT_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Fast `stat` fingerprint (`mtime` + `size`) for detecting out-of-band disk edits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileFingerprint {
    pub mtime_secs: u64,
    pub mtime_nanos: u32,
    pub size: u64,
}

/// Pre-turn workspace snapshot used to roll back partial filesystem writes on unhandled Luau errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlaySnapshot {
    pub timeline: String,
    pub backup_dir: PathBuf,
}

/// Result of applying a `.git`-safe unified patch from a child overlay onto a target overlay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchMergeReport {
    pub patch_bytes: usize,
    pub applied: bool,
}

#[cfg(target_os = "macos")]
extern "C" {
    fn clonefile(src: *const libc::c_char, dst: *const libc::c_char, flags: u32) -> libc::c_int;
}

/// Strategy used to materialize a forked timeline's workspace overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloneStrategy {
    /// APFS `clonefile` on macOS.
    ApfsClonefile,
    /// `cp -a --reflink=auto` on Linux.
    ReflinkCopy,
    /// Recursive filesystem copy fallback.
    RecursiveCopy,
}

/// Canonicalized path verified to stay strictly within an active timeline's overlay root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPath {
    /// Canonical absolute path inside the overlay directory.
    pub absolute: PathBuf,
    /// Canonical POSIX relative path (e.g. `"src/lib.rs"`) used for `CapabilitySet::allows_path`.
    pub relative_posix: String,
}

/// Manages per-timeline workspace overlay directories and CoW cloning on `fork()`.
///
/// Enforces strict path canonicalization so neither `..` traversal nor symlinks
/// can escape the active timeline's overlay root.
#[derive(Debug, Clone)]
pub struct OverlayManager {
    overlays_root: PathBuf,
    timelines: BTreeMap<String, PathBuf>,
}

impl OverlayManager {
    /// Initializes an [`OverlayManager`] with `overlays_root` (e.g. `.basis/overlays`)
    /// and binds the `"main"` timeline to `main_workspace`.
    pub fn new(
        overlays_root: impl Into<PathBuf>,
        main_workspace: impl Into<PathBuf>,
    ) -> Result<Self, HostError> {
        let overlays_root = overlays_root.into();
        let main_workspace = main_workspace.into();
        fs::create_dir_all(&overlays_root)?;
        fs::create_dir_all(&main_workspace)?;

        let canon_overlays = fs::canonicalize(&overlays_root)?;
        let canon_main = fs::canonicalize(&main_workspace)?;

        let mut timelines = BTreeMap::new();
        timelines.insert("main".to_owned(), canon_main);

        // Auto-discover persisted fork overlays created in earlier sessions (skipping
        // internal dot-directories such as `.snapshots`).
        if let Ok(entries) = fs::read_dir(&canon_overlays) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let Some(name) = entry.file_name().to_str().map(ToOwned::to_owned) else {
                    continue;
                };
                if name == "main" || name.starts_with('.') || validate_timeline_segment(&name).is_err()
                {
                    continue;
                }
                if let Ok(canon) = fs::canonicalize(&path) {
                    timelines.insert(name, canon);
                }
            }
        }

        Ok(Self {
            overlays_root: canon_overlays,
            timelines,
        })
    }

    /// Registers an existing directory as the overlay root for `timeline`.
    pub fn register_timeline(
        &mut self,
        timeline: impl Into<String>,
        workspace_dir: impl Into<PathBuf>,
    ) -> Result<PathBuf, HostError> {
        let timeline = timeline.into();
        validate_timeline_segment(&timeline)?;
        let dir = workspace_dir.into();
        fs::create_dir_all(&dir)?;
        let canon = fs::canonicalize(&dir)?;
        self.timelines.insert(timeline, canon.clone());
        Ok(canon)
    }

    /// Returns the canonical overlay directory for `timeline`.
    pub fn overlay_dir(&self, timeline: &str) -> Result<&Path, HostError> {
        self.timelines
            .get(timeline)
            .map(PathBuf::as_path)
            .ok_or_else(|| HostError::OverlayNotFound(timeline.to_owned()))
    }

    /// Creates an isolated CoW workspace overlay for `child` cloned from `parent`.
    ///
    /// Uses `clonefile` on macOS (APFS) and `cp -a --reflink=auto` on Linux,
    /// falling back to a safe recursive copy when CoW is unsupported or when
    /// `overlays_root` resides inside `parent`.
    pub fn fork_overlay(
        &mut self,
        parent: &str,
        child: &str,
    ) -> Result<(PathBuf, CloneStrategy), HostError> {
        validate_timeline_segment(child)?;
        if self.timelines.contains_key(child) {
            return Err(HostError::OverlayAlreadyExists(child.to_owned()));
        }

        let parent_dir = self.overlay_dir(parent)?.to_path_buf();
        let child_dir = self.overlays_root.join(child);
        if child_dir.exists() {
            return Err(HostError::OverlayAlreadyExists(child.to_owned()));
        }

        let dst_inside_src = child_dir.starts_with(&parent_dir);
        let strategy = if !dst_inside_src {
            clone_tree_cow(&parent_dir, &child_dir, &self.overlays_root)?
        } else {
            clone_dir_entries_cow(&parent_dir, &child_dir, &self.overlays_root)?
        };

        let canon_child = fs::canonicalize(&child_dir)?;
        self.timelines.insert(child.to_owned(), canon_child.clone());
        Ok((canon_child, strategy))
    }

    /// Reclaims a non-main overlay directory when dropping an unmerged fork.
    pub fn remove_overlay(&mut self, timeline: &str) -> Result<bool, HostError> {
        if timeline == "main" {
            return Err(HostError::InvalidTimelineName(
                "cannot remove 'main' workspace overlay".to_owned(),
            ));
        }
        validate_timeline_segment(timeline)?;
        let dir = match self.timelines.remove(timeline) {
            Some(dir) => dir,
            None => {
                let candidate = self.overlays_root.join(timeline);
                if candidate.starts_with(&self.overlays_root) && candidate.exists() {
                    fs::remove_dir_all(&candidate)?;
                    return Ok(true);
                }
                return Ok(false);
            }
        };
        if dir.starts_with(&self.overlays_root) && dir.exists() {
            fs::remove_dir_all(&dir)?;
        }
        Ok(true)
    }

    /// Strictly resolves and jails `rel_path` inside `timeline`'s overlay root.
    ///
    /// Rejects:
    /// - empty paths, NUL bytes, backslashes, absolute paths, and `..` segments;
    /// - any existing intermediate or target symlink whose canonical target escapes
    ///   the overlay root (or is dangling).
    ///
    /// Returns both the canonical absolute path and the canonical POSIX relative path
    /// (reflecting internal symlink targets so capability glob checks cannot be bypassed
    /// via internal symlinks).
    pub fn resolve_path(&self, timeline: &str, rel_path: &str) -> Result<ResolvedPath, HostError> {
        let root = self.overlay_dir(timeline)?;
        let canon_root = fs::canonicalize(root)?;

        if rel_path.is_empty() || rel_path.trim().is_empty() {
            return Err(HostError::PathEscape {
                path: rel_path.to_owned(),
                reason: "path must not be empty".to_owned(),
            });
        }
        if rel_path.contains('\0') {
            return Err(HostError::PathEscape {
                path: rel_path.to_owned(),
                reason: "path contains NUL byte".to_owned(),
            });
        }
        if rel_path.contains('\\') {
            return Err(HostError::PathEscape {
                path: rel_path.to_owned(),
                reason: "path must use POSIX '/' separators".to_owned(),
            });
        }
        if rel_path.starts_with('/') {
            return Err(HostError::PathEscape {
                path: rel_path.to_owned(),
                reason: "absolute paths are not permitted inside workspace overlay".to_owned(),
            });
        }

        let mut normal_components = Vec::new();
        for comp in Path::new(rel_path).components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(seg) => normal_components.push(seg.to_os_string()),
                Component::ParentDir => {
                    return Err(HostError::PathEscape {
                        path: rel_path.to_owned(),
                        reason: "'..' path traversal is forbidden".to_owned(),
                    });
                }
                Component::RootDir | Component::Prefix(_) => {
                    return Err(HostError::PathEscape {
                        path: rel_path.to_owned(),
                        reason: "absolute or prefixed paths are forbidden".to_owned(),
                    });
                }
            }
        }

        if normal_components.is_empty() {
            return Err(HostError::PathEscape {
                path: rel_path.to_owned(),
                reason: "path must name a file or subdirectory inside the overlay".to_owned(),
            });
        }

        if is_basis_metadata_segment(&normal_components[0]) {
            return Err(HostError::PathEscape {
                path: rel_path.to_owned(),
                reason: "direct access to '.basis' kernel metadata directory is forbidden"
                    .to_owned(),
            });
        }

        // Walk component by component, validating every existing prefix (including symlinks).
        let mut probe = canon_root.clone();
        let mut canonical_prefix = canon_root.clone();
        let mut existing_depth = 0usize;

        for (idx, seg) in normal_components.iter().enumerate() {
            probe.push(seg);
            match fs::symlink_metadata(&probe) {
                Ok(_) => {
                    let canon = fs::canonicalize(&probe).map_err(|e| HostError::PathEscape {
                        path: rel_path.to_owned(),
                        reason: format!("symlink or path failed canonicalization: {e}"),
                    })?;
                    if !canon.starts_with(&canon_root) {
                        return Err(HostError::PathEscape {
                            path: rel_path.to_owned(),
                            reason: "path resolves outside workspace overlay root".to_owned(),
                        });
                    }
                    canonical_prefix = canon;
                    existing_depth = idx + 1;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    break;
                }
                Err(err) => return Err(err.into()),
            }
        }

        let mut final_abs = canonical_prefix;
        for seg in &normal_components[existing_depth..] {
            final_abs.push(seg);
        }

        if !final_abs.starts_with(&canon_root) {
            return Err(HostError::PathEscape {
                path: rel_path.to_owned(),
                reason: "resolved path escapes workspace overlay root".to_owned(),
            });
        }

        let rel_after_root =
            final_abs
                .strip_prefix(&canon_root)
                .map_err(|_| HostError::PathEscape {
                    path: rel_path.to_owned(),
                    reason: "failed to strip overlay root prefix".to_owned(),
                })?;

        if let Some(Component::Normal(first)) = rel_after_root.components().next() {
            if is_basis_metadata_segment(first) {
                return Err(HostError::PathEscape {
                    path: rel_path.to_owned(),
                    reason: "resolved path enters forbidden '.basis' kernel metadata directory"
                        .to_owned(),
                });
            }
        }

        let relative_posix = path_to_posix(rel_after_root)?;

        Ok(ResolvedPath {
            absolute: final_abs,
            relative_posix,
        })
    }

    /// Returns a fast `stat` fingerprint (`mtime` + `size`) for `rel_path` inside `timeline`,
    /// or `Ok(None)` if the file does not currently exist on disk.
    pub fn stat_file(
        &self,
        timeline: &str,
        rel_path: &str,
    ) -> Result<Option<FileFingerprint>, HostError> {
        let resolved = self.resolve_path(timeline, rel_path)?;
        let meta = match fs::metadata(&resolved.absolute) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        let modified = meta.modified()?;
        let (mtime_secs, mtime_nanos) = match modified.duration_since(UNIX_EPOCH) {
            Ok(d) => (d.as_secs(), d.subsec_nanos()),
            Err(_) => (0, 0),
        };
        Ok(Some(FileFingerprint {
            mtime_secs,
            mtime_nanos,
            size: meta.len(),
        }))
    }

    /// Reads raw bytes for `rel_path` inside `timeline`, or `Ok(None)` if missing.
    pub fn read_file_bytes(
        &self,
        timeline: &str,
        rel_path: &str,
    ) -> Result<Option<Vec<u8>>, HostError> {
        let resolved = self.resolve_path(timeline, rel_path)?;
        match fs::read(&resolved.absolute) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    /// Snapshots `timeline`'s workspace overlay into a backup directory before executing
    /// a Luau turn so partial writes can be rolled back on unhandled errors.
    ///
    /// Skips heavy/kernel-managed directories (`.basis`, `.git`, `target`, `node_modules`)
    /// and uses CoW cloning per top-level entry when supported.
    pub fn snapshot_overlay(&self, timeline: &str) -> Result<OverlaySnapshot, HostError> {
        let overlay_dir = self.overlay_dir(timeline)?.to_path_buf();
        let snapshots_root = self.overlays_root.join(".snapshots");
        fs::create_dir_all(&snapshots_root)?;

        let seq = SNAPSHOT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let backup_dir = snapshots_root.join(format!("{timeline}-{}-{seq}", std::process::id()));
        if backup_dir.exists() {
            fs::remove_dir_all(&backup_dir)?;
        }

        snapshot_dir_entries(&overlay_dir, &backup_dir, &self.overlays_root)?;
        Ok(OverlaySnapshot {
            timeline: timeline.to_owned(),
            backup_dir,
        })
    }

    /// Non-destructively rolls back `snapshot.timeline`'s workspace overlay to its
    /// pre-turn state (restoring saved files first, then pruning only entries created
    /// during the failed turn, while never touching `.basis`, `.git`, `target`, or
    /// `node_modules`).
    pub fn rollback_overlay(&self, snapshot: OverlaySnapshot) -> Result<(), HostError> {
        let overlay_dir = self.overlay_dir(&snapshot.timeline)?.to_path_buf();
        if !snapshot.backup_dir.exists() {
            return Err(HostError::OverlayNotFound(format!(
                "snapshot backup missing for '{}'",
                snapshot.timeline
            )));
        }

        // 1. Restore every file/dir from snapshot first so an interrupted rollback
        //    never leaves untouched workspace files deleted.
        restore_dir_from_snapshot(&snapshot.backup_dir, &overlay_dir, &self.overlays_root)?;

        // 2. Prune only entries created during the failed turn (absent from snapshot).
        prune_entries_not_in_snapshot(&overlay_dir, &snapshot.backup_dir, &self.overlays_root)?;

        let _ = fs::remove_dir_all(&snapshot.backup_dir);
        Ok(())
    }

    /// Discards a temporary [`OverlaySnapshot`] after a turn succeeds.
    pub fn discard_snapshot(&self, snapshot: OverlaySnapshot) {
        if snapshot.backup_dir.starts_with(&self.overlays_root) && snapshot.backup_dir.exists() {
            let _ = fs::remove_dir_all(&snapshot.backup_dir);
        }
    }

    /// Merges file edits from a child overlay into `target` via a `.git`-safe patch
    /// (`git diff` + `git apply`), avoiding `.git` split-brain across overlays.
    pub fn merge_overlay_patch(
        &self,
        child: &str,
        target: &str,
    ) -> Result<PatchMergeReport, HostError> {
        let child_dir = self.overlay_dir(child)?;
        let target_dir = self.overlay_dir(target)?;

        let diff_out = Command::new("git")
            .arg("-C")
            .arg(child_dir)
            .args(["diff", "--binary", "HEAD", "--", ".", ":(exclude).basis"])
            .output()
            .map_err(|e| HostError::PatchMergeError(format!("failed to run git diff: {e}")))?;

        if !diff_out.status.success() {
            return Err(HostError::PatchMergeError(format!(
                "git diff failed in child overlay '{child}': {}",
                String::from_utf8_lossy(&diff_out.stderr).trim()
            )));
        }

        let patch = diff_out.stdout;
        let mut applied = false;
        let patch_bytes = patch.len();

        if !patch.is_empty() {
            let mut apply_child = Command::new("git")
                .arg("-C")
                .arg(target_dir)
                .args(["apply", "--whitespace=nowarn", "-"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| {
                    HostError::PatchMergeError(format!("failed to spawn git apply: {e}"))
                })?;

            if let Some(mut stdin) = apply_child.stdin.take() {
                stdin.write_all(&patch).map_err(|e| {
                    HostError::PatchMergeError(format!("failed to pipe patch to git apply: {e}"))
                })?;
            }

            let apply_out = apply_child
                .wait_with_output()
                .map_err(|e| HostError::PatchMergeError(format!("git apply wait failed: {e}")))?;

            if !apply_out.status.success() {
                return Err(HostError::PatchMergeError(format!(
                    "git apply failed on target overlay '{target}': {}",
                    String::from_utf8_lossy(&apply_out.stderr).trim()
                )));
            }
            applied = true;
        }

        // Also copy any newly created untracked files from child overlay (excluding .basis/.git).
        let untracked_out = Command::new("git")
            .arg("-C")
            .arg(child_dir)
            .args(["ls-files", "--others", "--exclude-standard"])
            .output()
            .map_err(|e| {
                HostError::PatchMergeError(format!("failed to run git ls-files: {e}"))
            })?;

        if untracked_out.status.success() {
            let mut copied_bytes = 0usize;
            for rel in String::from_utf8_lossy(&untracked_out.stdout).lines() {
                let rel = rel.trim();
                if rel.is_empty()
                    || rel == ".basis"
                    || rel.starts_with(".basis/")
                    || rel == ".git"
                    || rel.starts_with(".git/")
                {
                    continue;
                }
                let src = self.resolve_path(child, rel)?;
                let dst = self.resolve_path(target, rel)?;
                if let Some(parent) = dst.absolute.parent() {
                    fs::create_dir_all(parent)?;
                }
                let bytes = fs::read(&src.absolute)?;
                copied_bytes += bytes.len();
                fs::write(&dst.absolute, bytes)?;
                applied = true;
            }
            return Ok(PatchMergeReport {
                patch_bytes: patch_bytes + copied_bytes,
                applied,
            });
        }

        Ok(PatchMergeReport {
            patch_bytes,
            applied,
        })
    }
}

fn validate_timeline_segment(name: &str) -> Result<(), HostError> {
    if name.trim().is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(HostError::InvalidTimelineName(name.to_owned()));
    }
    Ok(())
}

fn path_to_posix(rel: &Path) -> Result<String, HostError> {
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(s) => {
                let s = s.to_str().ok_or_else(|| HostError::PathEscape {
                    path: rel.display().to_string(),
                    reason: "non-UTF-8 path component".to_owned(),
                })?;
                parts.push(s);
            }
            Component::CurDir => {}
            _ => {
                return Err(HostError::PathEscape {
                    path: rel.display().to_string(),
                    reason: "unexpected non-normal component after canonicalization".to_owned(),
                });
            }
        }
    }
    if parts.is_empty() {
        return Ok(".".to_owned());
    }
    Ok(parts.join("/"))
}

fn is_basis_metadata_segment(seg: &std::ffi::OsStr) -> bool {
    seg.to_str()
        .is_some_and(|s| s.eq_ignore_ascii_case(".basis"))
}

fn clone_dir_entries_cow(
    src: &Path,
    dst: &Path,
    overlays_root: &Path,
) -> Result<CloneStrategy, HostError> {
    fs::create_dir_all(dst)?;
    let mut used_strategy = CloneStrategy::RecursiveCopy;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        let src_path = entry.path();
        if src_path == overlays_root || is_basis_metadata_segment(&name) {
            continue;
        }
        let dst_path = dst.join(&name);
        let meta = fs::symlink_metadata(&src_path)?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            #[cfg(unix)]
            {
                let target = fs::read_link(&src_path)?;
                std::os::unix::fs::symlink(target, &dst_path)?;
            }
            #[cfg(not(unix))]
            {
                fs::copy(&src_path, &dst_path)?;
            }
        } else if ft.is_dir() {
            if !dst_path.starts_with(&src_path) {
                let s = clone_tree_cow(&src_path, &dst_path, overlays_root)?;
                if !matches!(s, CloneStrategy::RecursiveCopy) {
                    used_strategy = s;
                }
            } else {
                copy_dir_recursive(&src_path, &dst_path, Some(overlays_root))?;
            }
        } else if ft.is_file() {
            #[cfg(target_os = "macos")]
            {
                if try_macos_clonefile(&src_path, &dst_path) {
                    used_strategy = CloneStrategy::ApfsClonefile;
                } else {
                    fs::copy(&src_path, &dst_path)?;
                }
            }
            #[cfg(not(target_os = "macos"))]
            {
                fs::copy(&src_path, &dst_path)?;
            }
        }
    }
    Ok(used_strategy)
}

fn clone_tree_cow(
    src: &Path,
    dst: &Path,
    skip_root: &Path,
) -> Result<CloneStrategy, HostError> {
    #[cfg(target_os = "macos")]
    {
        if try_macos_clonefile(src, dst) {
            return Ok(CloneStrategy::ApfsClonefile);
        }
    }

    #[cfg(target_os = "linux")]
    {
        if try_linux_reflink_cp(src, dst) {
            return Ok(CloneStrategy::ReflinkCopy);
        }
    }

    copy_dir_recursive(src, dst, Some(skip_root))?;
    Ok(CloneStrategy::RecursiveCopy)
}

#[cfg(target_os = "macos")]
fn try_macos_clonefile(src: &Path, dst: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let Ok(src_c) = CString::new(src.as_os_str().as_bytes()) else {
        return false;
    };
    let Ok(dst_c) = CString::new(dst.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `src_c` and `dst_c` are valid NUL-terminated C strings passed to the
    // macOS `clonefile(2)` syscall with flags = 0.
    let rc = unsafe { clonefile(src_c.as_ptr(), dst_c.as_ptr(), 0) };
    rc == 0
}

#[cfg(target_os = "linux")]
fn try_linux_reflink_cp(src: &Path, dst: &Path) -> bool {
    use std::process::Command;

    Command::new("cp")
        .arg("-a")
        .arg("--reflink=auto")
        .arg(src)
        .arg(dst)
        .status()
        .is_ok_and(|status| status.success())
}

const SNAPSHOT_SKIP_NAMES: &[&str] = &[".basis", ".git", "target", "node_modules"];

fn should_skip_snapshot_entry(name: &std::ffi::OsStr, path: &Path, overlays_root: &Path) -> bool {
    if path == overlays_root {
        return true;
    }
    name.to_str()
        .is_some_and(|s| SNAPSHOT_SKIP_NAMES.contains(&s))
}

fn snapshot_dir_entries(
    src: &Path,
    dst: &Path,
    overlays_root: &Path,
) -> Result<(), HostError> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        let src_path = entry.path();
        if should_skip_snapshot_entry(&name, &src_path, overlays_root) {
            continue;
        }
        let dst_path = dst.join(&name);
        let meta = fs::symlink_metadata(&src_path)?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            #[cfg(unix)]
            {
                let target = fs::read_link(&src_path)?;
                std::os::unix::fs::symlink(target, &dst_path)?;
            }
            #[cfg(not(unix))]
            {
                fs::copy(&src_path, &dst_path)?;
            }
        } else if ft.is_dir() {
            // Try O(1) CoW per top-level directory entry when `dst_path` is not inside `src_path`.
            if !dst_path.starts_with(&src_path) {
                let _ = clone_tree_cow(&src_path, &dst_path, overlays_root)?;
            } else {
                copy_dir_recursive(&src_path, &dst_path, Some(overlays_root))?;
            }
        } else if ft.is_file() {
            #[cfg(target_os = "macos")]
            {
                if !try_macos_clonefile(&src_path, &dst_path) {
                    fs::copy(&src_path, &dst_path)?;
                }
            }
            #[cfg(not(target_os = "macos"))]
            {
                fs::copy(&src_path, &dst_path)?;
            }
        }
    }
    Ok(())
}

fn restore_dir_from_snapshot(
    backup_dir: &Path,
    overlay_dir: &Path,
    overlays_root: &Path,
) -> Result<(), HostError> {
    fs::create_dir_all(overlay_dir)?;
    for entry in fs::read_dir(backup_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let src_path = entry.path();
        let dst_path = overlay_dir.join(&name);
        if should_skip_snapshot_entry(&name, &dst_path, overlays_root) {
            continue;
        }
        let src_meta = fs::symlink_metadata(&src_path)?;
        let src_ft = src_meta.file_type();

        if let Ok(dst_meta) = fs::symlink_metadata(&dst_path) {
            let dst_ft = dst_meta.file_type();
            // If file type changed (e.g. file replaced by dir or symlink), remove mismatched dest first.
            if dst_ft.is_dir() != src_ft.is_dir() || dst_ft.is_symlink() != src_ft.is_symlink() {
                if dst_ft.is_dir() {
                    fs::remove_dir_all(&dst_path)?;
                } else {
                    fs::remove_file(&dst_path)?;
                }
            }
        }

        if src_ft.is_symlink() {
            if dst_path.symlink_metadata().is_ok() {
                fs::remove_file(&dst_path)?;
            }
            #[cfg(unix)]
            {
                let target = fs::read_link(&src_path)?;
                std::os::unix::fs::symlink(target, &dst_path)?;
            }
            #[cfg(not(unix))]
            {
                fs::copy(&src_path, &dst_path)?;
            }
        } else if src_ft.is_dir() {
            restore_dir_from_snapshot(&src_path, &dst_path, overlays_root)?;
        } else if src_ft.is_file() {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

fn prune_entries_not_in_snapshot(
    overlay_dir: &Path,
    backup_dir: &Path,
    overlays_root: &Path,
) -> Result<(), HostError> {
    for entry in fs::read_dir(overlay_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let overlay_path = entry.path();
        if should_skip_snapshot_entry(&name, &overlay_path, overlays_root) {
            continue;
        }
        let backup_path = backup_dir.join(&name);
        let meta = fs::symlink_metadata(&overlay_path)?;
        let ft = meta.file_type();
        if backup_path.symlink_metadata().is_err() {
            if ft.is_dir() {
                fs::remove_dir_all(&overlay_path)?;
            } else {
                fs::remove_file(&overlay_path)?;
            }
        } else if ft.is_dir() && backup_path.is_dir() {
            prune_entries_not_in_snapshot(&overlay_path, &backup_path, overlays_root)?;
        }
    }
    Ok(())
}

fn copy_dir_recursive(
    src: &Path,
    dst: &Path,
    skip_dir: Option<&Path>,
) -> Result<(), HostError> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        if let Some(skip) = skip_dir {
            if src_path == skip {
                continue;
            }
        }
        // Skip `.basis` metadata directory if cloning from a repo root.
        if is_basis_metadata_segment(&entry.file_name()) {
            continue;
        }
        let dst_path = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&src_path)?;
        let file_type = meta.file_type();
        if file_type.is_symlink() {
            #[cfg(unix)]
            {
                let target = fs::read_link(&src_path)?;
                std::os::unix::fs::symlink(target, &dst_path)?;
            }
            #[cfg(not(unix))]
            {
                fs::copy(&src_path, &dst_path)?;
            }
        } else if file_type.is_dir() {
            copy_dir_recursive(&src_path, &dst_path, skip_dir)?;
        } else if file_type.is_file() {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}
