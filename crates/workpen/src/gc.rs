//! Fail-closed leftover worktree age GC. Feature-gated (`gc`).
//!
//! Unique-work is `git status --porcelain=v1 --ignored=matching`.
//! Last-used is `git log -1
//! --format=%ct`, the index mtime, and a bounded tree walk. Both clocks
//! are git CLI. There is no `gix` path in v1.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use crate::deny::{DenyPolicy, path_is_denied_glob};

/// Host knobs. Bline passes leftover_dir = ".bline-worktrees",
/// saved_ref_prefix = "refs/bline/reclaimed".
///
/// `age_gc_registered` defaults to false. That is the `workpen gc`
/// candidate set: registered worktrees under `leftover_dir` only.
/// Set it to also age-gc the other registered worktrees of this repo
/// (a `git worktree add` next to the checkout). The primary checkout,
/// a locked worktree, and a live cwd stay out. Untracked directories
/// still come only from `leftover_dir`. Construct with [`GcConfig::new`]
/// and then set the fields. A struct literal in another crate has to
/// name `age_gc_registered`.
#[derive(Debug, Clone)]
pub struct GcConfig {
    pub leftover_dir: PathBuf,
    pub saved_ref_prefix: String,
    pub max_age: Duration,
    pub dry_run: bool,
    /// Age-gc every registered worktree of this repo, including paths
    /// outside `leftover_dir`. False matches `workpen gc`.
    pub age_gc_registered: bool,
    pub now: SystemTime,
}

impl GcConfig {
    pub fn new(cwd: &Path, max_age: Duration) -> Self {
        Self {
            leftover_dir: cwd.join(".workpen-worktrees"),
            saved_ref_prefix: "refs/workpen/reclaimed".into(),
            max_age,
            dry_run: false,
            age_gc_registered: false,
            now: SystemTime::now(),
        }
    }
}

/// Why a worktree must be kept. Hosts branch on this; do not parse messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepReason {
    DirtyWork,
    UniqueUntracked,
    TooNew,
    UntrackedWorktree,
    NotAGitDir,
    StatusUnreadable,
    LiveCwd,
    Locked,
}

impl KeepReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::DirtyWork => "unique uncommitted work",
            Self::UniqueUntracked => "unique untracked files",
            Self::TooNew => "newer than --max-age",
            Self::UntrackedWorktree => "untracked leftover (not a registered worktree)",
            Self::NotAGitDir => "not a git worktree",
            Self::StatusUnreadable => "git status unreadable",
            Self::LiveCwd => "live process cwd",
            Self::Locked => "locked",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GcDecision {
    Keep { reason: KeepReason },
    Reclaim { saved_refs: Vec<String> },
}

#[derive(Debug, thiserror::Error)]
pub enum GcError {
    #[error("invalid duration: {0}")]
    InvalidDuration(String),
    #[error("worktree registry unreadable: {0}")]
    RegistryUnreadable(String),
    #[error("{0} is not a git repository; gc reclaims leftover worktrees of a git repo")]
    NotARepo(String),
    #[error("git {op} failed: {detail}")]
    Git { op: String, detail: String },
    #[error("refuse to treat home as a git workspace: {0}")]
    Home(String),
}

/// Parse a duration token (`7d`, `24h`, `60m`, `30s`). Number must be `> 0`.
/// Does not peel quotes. Hosts strip `'7d'` / `"7d"` first.
pub fn parse_max_age(raw: &str) -> Result<Duration, GcError> {
    let s = raw.trim();
    if s.chars().count() < 2 {
        return Err(GcError::InvalidDuration(format!(
            "{s} (use e.g. 30s, 60m, 24h, 7d)"
        )));
    }
    let unit_start = s.char_indices().next_back().map(|(i, _)| i).unwrap_or(0);
    let (num, unit) = s.split_at(unit_start);
    let n: u64 = num
        .trim()
        .parse()
        .map_err(|_| GcError::InvalidDuration(format!("{s} (use s, m, h, d)")))?;
    if n == 0 {
        return Err(GcError::InvalidDuration(format!(
            "duration must be greater than zero: {s}"
        )));
    }
    let dur = match unit.to_ascii_lowercase().as_str() {
        "s" => Duration::from_secs(n),
        "m" => Duration::from_secs(n.saturating_mul(60)),
        "h" => Duration::from_secs(n.saturating_mul(3600)),
        "d" => Duration::from_secs(n.saturating_mul(86400)),
        _ => {
            return Err(GcError::InvalidDuration(format!("{s} (use s, m, h, d)")));
        }
    };
    // `Instant + duration` panics when the sum does not fit. A timeout
    // that large must be a usage error, not an abort after the child starts.
    if std::time::Instant::now().checked_add(dur).is_none() {
        return Err(GcError::InvalidDuration(format!(
            "duration does not fit on the clock: {s}"
        )));
    }
    Ok(dur)
}

/// Age filter then classify. Untracked trees are never age-gc'd.
///
/// Uses [`DenyPolicy::default()`]. Hosts with extras should call
/// [`classify_for_age_gc_with_policy`].
pub fn classify_for_age_gc(
    path: &Path,
    untracked: bool,
    max_age: Duration,
    now: SystemTime,
) -> GcDecision {
    classify_for_age_gc_with_policy(path, untracked, max_age, now, &DenyPolicy::default())
}

/// Like [`classify_for_age_gc`], using `policy` for glob-only cache name checks.
pub fn classify_for_age_gc_with_policy(
    path: &Path,
    untracked: bool,
    max_age: Duration,
    now: SystemTime,
    policy: &DenyPolicy,
) -> GcDecision {
    if untracked {
        return GcDecision::Keep {
            reason: KeepReason::UntrackedWorktree,
        };
    }
    let tree = match newest_tree_mtime(path) {
        Err(()) => {
            return GcDecision::Keep {
                reason: KeepReason::StatusUnreadable,
            };
        }
        Ok(t) => TreeMtime::Ready(t),
    };
    let index = index_file(path);
    let last_used = last_used_from(path, index.as_deref(), tree).unwrap_or(now);
    if now.duration_since(last_used).unwrap_or_default() < max_age {
        return GcDecision::Keep {
            reason: KeepReason::TooNew,
        };
    }
    classify_worktree_with_index(path, false, policy, IndexSource::Ready(index.as_deref()))
}

/// Remove one worktree after the unique-work check.
///
/// Discovers `--git-common-dir` from `path` (not `path.parent()`).
/// `force` unlocks porcelain locked (`git worktree remove --force --force`).
/// `force` does not skip dirty, unique, live-cwd, unreadable, or missing-git Keep.
/// An unreadable worktree registry is [`GcError::RegistryUnreadable`].
/// A same-repo checkout missing from the registry is leftover rm
/// (`remove_dir_all`) after unique-work. A directory with no `.git` is
/// [`KeepReason::NotAGitDir`].
///
/// Uses [`DenyPolicy::default()`]. Hosts with extras should call
/// [`remove_explicit_with_policy`].
pub fn remove_explicit(
    path: &Path,
    saved_ref_prefix: &str,
    force: bool,
) -> Result<GcDecision, GcError> {
    remove_explicit_with_policy(path, saved_ref_prefix, force, &DenyPolicy::default())
}

/// Like [`remove_explicit`], using `policy` for glob-only cache name checks.
pub fn remove_explicit_with_policy(
    path: &Path,
    saved_ref_prefix: &str,
    force: bool,
    policy: &DenyPolicy,
) -> Result<GcDecision, GcError> {
    if !path.is_dir() || !is_git_repo(path) {
        return Ok(GcDecision::Keep {
            reason: KeepReason::NotAGitDir,
        });
    }
    let common = git_common_dir(path).map_err(registry_unreadable)?;
    let repo = repo_cwd_from_common_dir(&common);
    let registered = registered_worktrees(&repo)?;
    let entry = registered.iter().find(|w| paths_eq(&w.path, path));
    let locked = entry.is_some_and(|w| w.locked);
    if locked && !force {
        return Ok(GcDecision::Keep {
            reason: KeepReason::Locked,
        });
    }
    if worktree_has_live_cwd(path) {
        return Ok(GcDecision::Keep {
            reason: KeepReason::LiveCwd,
        });
    }
    match classify_worktree_with_policy(path, false, policy) {
        keep @ GcDecision::Keep { .. } => Ok(keep),
        GcDecision::Reclaim { .. } => {
            let saved = match save_unique_commits(path, saved_ref_prefix) {
                Ok(saved) => saved,
                Err(_) => {
                    return Ok(GcDecision::Keep {
                        reason: KeepReason::StatusUnreadable,
                    });
                }
            };
            take_if_still_clean(&repo, path, saved, locked && force, entry.is_some(), policy)
        }
    }
}

/// Classify keep vs reclaim (age already applied by the caller when relevant).
///
/// `Reclaim.saved_refs` is empty here. Unique commits are saved in
/// [`run_gc`] and [`remove_explicit`].
///
/// Uses [`DenyPolicy::default()`]. Hosts with extras should call
/// [`classify_worktree_with_policy`].
pub fn classify_worktree(path: &Path, untracked: bool) -> GcDecision {
    classify_worktree_with_policy(path, untracked, &DenyPolicy::default())
}

/// Like [`classify_worktree`], using `policy` for glob-only cache name checks.
pub fn classify_worktree_with_policy(
    path: &Path,
    untracked: bool,
    policy: &DenyPolicy,
) -> GcDecision {
    classify_worktree_with_index(path, untracked, policy, IndexSource::Lookup)
}

fn classify_worktree_with_index(
    path: &Path,
    untracked: bool,
    policy: &DenyPolicy,
    index: IndexSource<'_>,
) -> GcDecision {
    if untracked {
        return GcDecision::Keep {
            reason: KeepReason::UntrackedWorktree,
        };
    }
    if !path.is_dir() {
        return GcDecision::Keep {
            reason: KeepReason::NotAGitDir,
        };
    }
    if !is_git_repo(path) {
        return GcDecision::Keep {
            reason: KeepReason::NotAGitDir,
        };
    }
    match unique_work_from(path, policy, index) {
        Some(reason) => GcDecision::Keep { reason },
        None => GcDecision::Reclaim {
            saved_refs: Vec::new(),
        },
    }
}

/// Age-gc registered worktrees under `leftover_dir`. Skip the primary
/// checkout, locked worktrees, and a live cwd. A registered worktree
/// outside `leftover_dir` is left alone unless
/// `GcConfig::age_gc_registered` is set. Untracked directories under
/// `leftover_dir` are Keep(UntrackedWorktree) and never removed.
/// Untracked directories outside `leftover_dir` are not candidates.
/// Dry-run uses the same live-cwd probe and does not delete.
/// On Windows the probe reads other processes' working directories.
/// If that list cannot be read, the tree stays.
///
/// Uses [`DenyPolicy::default()`]. Hosts with extras should call
/// [`run_gc_with_policy`].
pub fn run_gc(cwd: &Path, cfg: &GcConfig) -> Result<Vec<(PathBuf, GcDecision)>, GcError> {
    run_gc_with_policy(cwd, cfg, &DenyPolicy::default())
}

/// Like [`run_gc`], using `policy` for glob-only cache name checks.
pub fn run_gc_with_policy(
    cwd: &Path,
    cfg: &GcConfig,
    policy: &DenyPolicy,
) -> Result<Vec<(PathBuf, GcDecision)>, GcError> {
    refuse_home(cwd)?;
    let registered = registered_worktrees(cwd)?;
    let registered_paths: Vec<PathBuf> = registered.iter().map(|w| w.path.clone()).collect();
    let primary = registered
        .first()
        .map(|w| w.path.clone())
        .or_else(|| repo_root(cwd).ok());
    let current = std::env::current_dir().ok();
    let mut other: Option<Result<Vec<PathBuf>, ()>> = None;
    let mut reachable_cache: Option<Result<HashSet<String>, ()>> = None;
    let mut rows = Vec::new();
    for wt in &registered {
        if primary.as_ref().is_some_and(|p| paths_eq(p, &wt.path)) {
            continue;
        }
        if !cfg.age_gc_registered && !path_is_same_or_parent(&cfg.leftover_dir, &wt.path) {
            continue;
        }
        if wt.locked {
            rows.push((
                wt.path.clone(),
                GcDecision::Keep {
                    reason: KeepReason::Locked,
                },
            ));
            continue;
        }
        let probed = other.get_or_insert_with(other_process_cwds);
        let other_view = match probed {
            Ok(cwds) => Ok(cwds.as_slice()),
            Err(()) => Err(()),
        };
        if worktree_has_live_cwd_from(&wt.path, current.as_deref(), other_view) {
            rows.push((
                wt.path.clone(),
                GcDecision::Keep {
                    reason: KeepReason::LiveCwd,
                },
            ));
            continue;
        }
        let mut decision =
            classify_for_age_gc_with_policy(&wt.path, false, cfg.max_age, cfg.now, policy);
        if let GcDecision::Reclaim { .. } = &decision
            && !cfg.dry_run
        {
            decision = reclaim_with_saved_refs(
                cwd,
                &wt.path,
                &cfg.saved_ref_prefix,
                policy,
                &mut reachable_cache,
            )?;
        }
        rows.push((wt.path.clone(), decision));
    }
    for path in untracked_leftovers(&cfg.leftover_dir, &registered_paths) {
        rows.push((
            path,
            GcDecision::Keep {
                reason: KeepReason::UntrackedWorktree,
            },
        ));
    }
    if !cfg.dry_run {
        git(cwd, &["worktree", "prune"]).map_err(|e| match e {
            GcError::Git { detail, .. } => GcError::Git {
                op: "worktree prune".into(),
                detail,
            },
            other => other,
        })?;
    }
    Ok(rows)
}

const CACHE_DIR_NAMES: &[&str] = &["target", "node_modules", ".venv", "dist", "__pycache__"];
const LAST_USED_WALK_LIMIT: usize = 4096;

struct Registered {
    path: PathBuf,
    locked: bool,
}

fn refuse_home(repo: &Path) -> Result<(), GcError> {
    let top = match git(repo, &["rev-parse", "--show-toplevel"]) {
        Ok(s) => PathBuf::from(s.trim()),
        Err(_) => return Ok(()),
    };
    if is_home(&top) {
        return Err(GcError::Home(top.display().to_string()));
    }
    Ok(())
}

fn is_home(path: &Path) -> bool {
    crate::guard::is_user_home_dir(path)
}

fn repo_root(cwd: &Path) -> Result<PathBuf, GcError> {
    let top = git(cwd, &["rev-parse", "--show-toplevel"])?;
    Ok(PathBuf::from(top.trim()))
}

fn is_git_repo(cwd: &Path) -> bool {
    if !cwd.join(".git").exists() {
        return false;
    }
    git(cwd, &["rev-parse", "--is-inside-work-tree"])
        .map(|s| s.trim() == "true")
        .unwrap_or(false)
}

fn registered_worktrees(cwd: &Path) -> Result<Vec<Registered>, GcError> {
    let out = git(cwd, &["worktree", "list", "--porcelain"]).map_err(|e| match e {
        GcError::Git { detail, .. } if detail.contains("not a git repository") => {
            GcError::NotARepo(cwd.display().to_string())
        }
        GcError::Git { detail, .. } => GcError::RegistryUnreadable(detail),
        other => other,
    })?;
    Ok(parse_worktree_list(&out))
}

fn parse_worktree_list(text: &str) -> Vec<Registered> {
    let mut trees = Vec::new();
    let mut path: Option<PathBuf> = None;
    let mut locked = false;
    let flush = |trees: &mut Vec<Registered>, path: &mut Option<PathBuf>, locked: &mut bool| {
        if let Some(p) = path.take() {
            trees.push(Registered {
                path: p,
                locked: *locked,
            });
            *locked = false;
        }
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("worktree ") {
            flush(&mut trees, &mut path, &mut locked);
            path = Some(PathBuf::from(rest));
        } else if line == "locked" || line.starts_with("locked ") {
            locked = true;
        }
    }
    flush(&mut trees, &mut path, &mut locked);
    trees
}

fn untracked_leftovers(leftover_dir: &Path, registered: &[PathBuf]) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(leftover_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_dir() {
            continue;
        }
        if registered.iter().any(|r| paths_eq(r, &p)) {
            continue;
        }
        out.push(p);
    }
    out
}

fn paths_eq(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    let a = legacy_windows_path(a);
    let b = legacy_windows_path(b);
    if a == b {
        return true;
    }
    match (std::fs::canonicalize(&a), std::fs::canonicalize(&b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

fn path_is_same_or_parent(root: &Path, inner: &Path) -> bool {
    if paths_eq(root, inner) {
        return true;
    }
    let root = legacy_windows_path(root);
    let inner = legacy_windows_path(inner);
    match (std::fs::canonicalize(&root), std::fs::canonicalize(&inner)) {
        (Ok(r), Ok(i)) => i.starts_with(&r),
        _ => inner.starts_with(&root),
    }
}

/// `\\?\C:\...` and `\\?\UNC\server\...` are the same paths as `C:\...`
/// and `\\server\...`. Canonicalize cannot open the legacy form once it
/// is past MAX_PATH, so the lexical check has to see one spelling.
fn legacy_windows_path(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    if let Some(rest) = text.strip_prefix(r"\\?\") {
        return PathBuf::from(rest);
    }
    path.to_path_buf()
}

fn worktree_has_live_cwd(path: &Path) -> bool {
    let current = std::env::current_dir().ok();
    let other = other_process_cwds();
    worktree_has_live_cwd_from(
        path,
        current.as_deref(),
        match &other {
            Ok(cwds) => Ok(cwds.as_slice()),
            Err(()) => Err(()),
        },
    )
}

/// Fail-closed: unknown other-process cwds count as live.
fn worktree_has_live_cwd_from(
    path: &Path,
    current: Option<&Path>,
    other: Result<&[PathBuf], ()>,
) -> bool {
    if let Some(cwd) = current
        && path_is_same_or_parent(path, cwd)
    {
        return true;
    }
    match other {
        Err(()) => true,
        Ok(cwds) => cwds.iter().any(|cwd| path_is_same_or_parent(path, cwd)),
    }
}

/// Other-process cwds. `Err` when an expected probe failed.
///
/// On Windows, `Err` means this process's cwd could not be read or the
/// process snapshot failed. A process that denies the read is omitted.
/// An empty `Ok` is not a Windows result.
fn other_process_cwds() -> Result<Vec<PathBuf>, ()> {
    #[cfg(test)]
    CWD_PROBE_COUNT.with(|slot| slot.set(slot.get().saturating_add(1)));
    #[cfg(target_os = "linux")]
    {
        if let Ok(cwds) = linux_process_cwds() {
            return Ok(cwds);
        }
    }
    #[cfg(unix)]
    {
        lsof_process_cwds()
    }
    #[cfg(windows)]
    {
        windows_process_cwds()
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err(())
    }
}

#[cfg(target_os = "linux")]
fn linux_process_cwds() -> Result<Vec<PathBuf>, ()> {
    let rd = std::fs::read_dir("/proc").map_err(|_| ())?;
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let name = entry.file_name();
        if !name
            .to_str()
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        {
            continue;
        }
        let cwd_link = entry.path().join("cwd");
        if let Ok(cwd) = std::fs::read_link(cwd_link) {
            out.push(cwd);
        }
    }
    Ok(out)
}

#[cfg(unix)]
fn lsof_process_cwds() -> Result<Vec<PathBuf>, ()> {
    let out = Command::new("lsof")
        .args(["-a", "-d", "cwd", "-Fn"])
        .output()
        .map_err(|_| ())?;
    let paths: Vec<PathBuf> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| line.strip_prefix('n'))
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .collect();
    if !out.status.success() && paths.is_empty() {
        return Err(());
    }
    Ok(paths)
}

#[cfg(windows)]
const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
#[cfg(windows)]
const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
#[cfg(windows)]
const PROCESS_VM_READ: u32 = 0x0010;
#[cfg(windows)]
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

#[cfg(windows)]
fn windows_process_cwds() -> Result<Vec<PathBuf>, ()> {
    // SAFETY: pseudo-handle for this process. Do not close it.
    let self_cwd = process_cwd(unsafe { GetCurrentProcess() }).ok_or(())?;
    // SAFETY: a process snapshot needs no extra privilege. Failure is
    // INVALID_HANDLE, checked below.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot.is_null() || snapshot == INVALID_HANDLE {
        return Err(());
    }
    let snapshot = CloseHandleOnDrop(snapshot);
    // SAFETY: the entry is plain integers. Zero is a valid start value.
    let mut entry: ProcessEntry32W = unsafe { std::mem::zeroed() };
    entry.size = u32::try_from(std::mem::size_of::<ProcessEntry32W>()).map_err(|_| ())?;
    // SAFETY: `snapshot` owns the toolhelp handle and `entry.size` is set.
    if unsafe { Process32FirstW(snapshot.0, &mut entry) } == 0 {
        return Err(());
    }
    let self_pid = unsafe { GetCurrentProcessId() };
    let mut cwds = vec![self_cwd];
    loop {
        if entry.process_id != 0 && entry.process_id != self_pid {
            // Same-user processes are readable. System and other protected
            // processes deny this open. Skipping those is not an empty list.
            let access =
                PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION;
            // SAFETY: pid came from the snapshot. A denied open returns null.
            let handle = unsafe { OpenProcess(access, 0, entry.process_id) };
            if !handle.is_null() && handle != INVALID_HANDLE {
                let handle = CloseHandleOnDrop(handle);
                if let Some(cwd) = process_cwd(handle.0) {
                    cwds.push(cwd);
                }
            }
        }
        // SAFETY: same snapshot and entry as Process32FirstW.
        if unsafe { Process32NextW(snapshot.0, &mut entry) } == 0 {
            break;
        }
    }
    Ok(cwds)
}

#[cfg(windows)]
const INVALID_HANDLE: *mut core::ffi::c_void = -1isize as *mut core::ffi::c_void;

#[cfg(windows)]
struct CloseHandleOnDrop(*mut core::ffi::c_void);

#[cfg(windows)]
impl Drop for CloseHandleOnDrop {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE {
            // SAFETY: this value came from CreateToolhelp32Snapshot or OpenProcess.
            unsafe { CloseHandle(self.0) };
        }
    }
}

#[cfg(windows)]
#[derive(Clone, Copy)]
enum ProcBits {
    W32,
    W64,
}

#[cfg(windows)]
fn process_cwd(process: *mut core::ffi::c_void) -> Option<PathBuf> {
    if let Some(peb) = wow64_peb(process) {
        return cwd_at(process, peb, ProcBits::W32);
    }
    let peb = native_peb(process)?;
    let bits = if cfg!(target_pointer_width = "64") {
        ProcBits::W64
    } else {
        ProcBits::W32
    };
    cwd_at(process, peb, bits)
}

#[cfg(windows)]
fn native_peb(process: *mut core::ffi::c_void) -> Option<usize> {
    let wide = cfg!(target_pointer_width = "64");
    let pbi_len: u32 = if wide { 48 } else { 24 };
    let mut pbi = [0u8; 48];
    let mut ret = 0u32;
    // SAFETY: class 0 is ProcessBasicInformation. `pbi` is our buffer.
    let status = unsafe {
        NtQueryInformationProcess(process, 0, pbi.as_mut_ptr().cast(), pbi_len, &mut ret)
    };
    if status < 0 {
        return None;
    }
    let peb_off = if wide { 8 } else { 4 };
    let width = if wide { 8 } else { 4 };
    read_addr(&pbi, peb_off, width)
}

/// 32-bit PEB of a WOW64 process. Null when the process is native.
#[cfg(windows)]
fn wow64_peb(process: *mut core::ffi::c_void) -> Option<usize> {
    if cfg!(not(target_pointer_width = "64")) {
        return None;
    }
    let mut raw = [0u8; 8];
    let mut ret = 0u32;
    // SAFETY: class 26 is ProcessWow64Information. A native process
    // stores a null pointer. `raw` is ours.
    let status =
        unsafe { NtQueryInformationProcess(process, 26, raw.as_mut_ptr().cast(), 8, &mut ret) };
    if status < 0 {
        return None;
    }
    read_addr(&raw, 0, 8)
}

#[cfg(windows)]
fn cwd_at(process: *mut core::ffi::c_void, peb: usize, bits: ProcBits) -> Option<PathBuf> {
    let (params_off, header_len, len_off, buf_off, ptr_width) = match bits {
        ProcBits::W64 => (0x20, 0x50, 0x38, 0x40, 8),
        ProcBits::W32 => (0x10, 0x30, 0x24, 0x28, 4),
    };
    let mut params_buf = [0u8; 8];
    let slot = peb.checked_add(params_off)?;
    if !read_remote(process, slot, &mut params_buf[..ptr_width]) {
        return None;
    }
    let params = read_addr(&params_buf, 0, ptr_width)?;
    let mut header = vec![0u8; header_len];
    if !read_remote(process, params, &mut header) {
        return None;
    }
    cwd_from_params(process, params, &header, len_off, buf_off, ptr_width)
}

#[cfg(windows)]
fn cwd_from_params(
    process: *mut core::ffi::c_void,
    params: usize,
    header: &[u8],
    len_off: usize,
    buf_off: usize,
    ptr_width: usize,
) -> Option<PathBuf> {
    let flags = u32::from_ne_bytes(header.get(8..12)?.try_into().ok()?);
    let normalized = flags & 1 != 0;
    let nbytes = usize::from(u16::from_ne_bytes(
        header.get(len_off..len_off + 2)?.try_into().ok()?,
    ));
    let raw = read_addr(header, buf_off, ptr_width)?;
    let absolute = if normalized {
        raw
    } else {
        params.checked_add(raw)?
    };
    let relative = if normalized {
        params.checked_add(raw).unwrap_or(0)
    } else {
        raw
    };
    read_dos_path(process, absolute, nbytes).or_else(|| read_dos_path(process, relative, nbytes))
}

#[cfg(windows)]
fn read_dos_path(process: *mut core::ffi::c_void, addr: usize, nbytes: usize) -> Option<PathBuf> {
    if addr == 0 || nbytes == 0 || nbytes > 65_536 || !nbytes.is_multiple_of(2) {
        return None;
    }
    let mut raw = vec![0u8; nbytes];
    if !read_remote(process, addr, &mut raw) {
        return None;
    }
    let mut units = Vec::with_capacity(nbytes / 2);
    for chunk in raw.chunks_exact(2) {
        units.push(u16::from_ne_bytes([chunk[0], chunk[1]]));
    }
    normalize_dos_cwd(&String::from_utf16_lossy(&units))
}

#[cfg(any(windows, test))]
fn verbatim_if_long(legacy: &str, unc: bool) -> String {
    let trimmed = if legacy.ends_with(":\\") || legacy.ends_with(":/") {
        legacy.to_string()
    } else {
        legacy.trim_end_matches(['\\', '/']).to_string()
    };
    if trimmed.encode_utf16().count() <= 259 {
        return trimmed;
    }
    if unc {
        let body = trimmed.trim_start_matches('\\');
        format!(r"\\?\UNC\{body}")
    } else {
        format!(r"\\?\{trimmed}")
    }
}

#[cfg(any(windows, test))]
fn normalize_dos_cwd(raw: &str) -> Option<PathBuf> {
    let text = raw.trim_end_matches('\0').trim();
    let rewritten = if let Some(rest) = text
        .strip_prefix(r"\??\UNC\")
        .or_else(|| text.strip_prefix(r"\\?\UNC\"))
    {
        verbatim_if_long(&format!(r"\\{rest}"), true)
    } else if let Some(rest) = text
        .strip_prefix(r"\??\")
        .or_else(|| text.strip_prefix(r"\\?\"))
    {
        verbatim_if_long(rest, false)
    } else {
        text.to_string()
    };
    let trimmed = if rewritten.ends_with(":\\") || rewritten.ends_with(":/") {
        rewritten
    } else {
        rewritten.trim_end_matches(['\\', '/']).to_string()
    };
    if trimmed.len() < 2
        || !(trimmed.contains('\\')
            || trimmed.contains('/')
            || trimmed.as_bytes().get(1) == Some(&b':'))
    {
        return None;
    }
    Some(dunce::simplified(Path::new(&trimmed)).to_path_buf())
}

#[cfg(windows)]
fn read_addr(buf: &[u8], offset: usize, width: usize) -> Option<usize> {
    let bytes = buf.get(offset..offset.checked_add(width)?)?;
    let mut addr = 0usize;
    for (index, byte) in bytes.iter().enumerate() {
        addr |= usize::from(*byte) << (index * 8);
    }
    if addr == 0 { None } else { Some(addr) }
}

#[cfg(windows)]
fn read_remote(process: *mut core::ffi::c_void, addr: usize, buf: &mut [u8]) -> bool {
    if addr == 0 || buf.is_empty() {
        return false;
    }
    let mut got = 0usize;
    // SAFETY: `process` is a process handle and `addr` is an address in
    // that process. A bad address makes the call return false.
    let ok = unsafe {
        ReadProcessMemory(
            process,
            std::ptr::with_exposed_provenance(addr),
            buf.as_mut_ptr(),
            buf.len(),
            &mut got,
        )
    };
    ok != 0 && got == buf.len()
}

#[cfg(windows)]
#[repr(C)]
struct ProcessEntry32W {
    size: u32,
    cnt_usage: u32,
    process_id: u32,
    default_heap_id: usize,
    module_id: u32,
    threads: u32,
    parent_process_id: u32,
    pri_class_base: i32,
    flags: u32,
    exe_file: [u16; 260],
}

#[cfg(all(windows, target_pointer_width = "64"))]
const _: () = assert!(std::mem::size_of::<ProcessEntry32W>() == 568);

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> *mut core::ffi::c_void;
    fn GetCurrentProcessId() -> u32;
    fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
    fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> *mut core::ffi::c_void;
    fn Process32FirstW(snapshot: *mut core::ffi::c_void, entry: *mut ProcessEntry32W) -> i32;
    fn Process32NextW(snapshot: *mut core::ffi::c_void, entry: *mut ProcessEntry32W) -> i32;
    fn OpenProcess(access: u32, inherit: i32, process_id: u32) -> *mut core::ffi::c_void;
    fn ReadProcessMemory(
        process: *mut core::ffi::c_void,
        base: *const core::ffi::c_void,
        buffer: *mut u8,
        size: usize,
        read: *mut usize,
    ) -> i32;
}

#[cfg(windows)]
#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationProcess(
        process: *mut core::ffi::c_void,
        class: u32,
        info: *mut core::ffi::c_void,
        len: u32,
        ret_len: *mut u32,
    ) -> i32;
}

/// Newest of HEAD committer time (`git log -1 --format=%ct`), index
/// mtime, and a bounded tree walk. Git CLI, not gix.
pub fn worktree_last_used(path: &Path) -> Option<SystemTime> {
    let index = index_file(path);
    last_used_from(path, index.as_deref(), TreeMtime::Lookup)
}

fn last_used_from(path: &Path, index: Option<&Path>, tree: TreeMtime) -> Option<SystemTime> {
    let mut latest = head_commit_time(path);
    if let Some(t) = index_mtime_at(index) {
        latest = Some(latest.map_or(t, |n| n.max(t)));
    }
    let walked = match tree {
        TreeMtime::Lookup => newest_tree_mtime(path).ok().flatten(),
        TreeMtime::Ready(t) => t,
    };
    if let Some(t) = walked {
        latest = Some(latest.map_or(t, |n| n.max(t)));
    }
    latest
}

fn head_commit_time(path: &Path) -> Option<SystemTime> {
    let out = git(path, &["log", "-1", "--format=%ct"]).ok()?;
    let secs: u64 = out.trim().parse().ok()?;
    Some(SystemTime::UNIX_EPOCH + Duration::from_secs(secs))
}

fn index_file(path: &Path) -> Option<PathBuf> {
    #[cfg(test)]
    INDEX_RESOLVE_COUNT.with(|slot| slot.set(slot.get().saturating_add(1)));
    let raw = git(path, &["rev-parse", "--git-path", "index"]).ok()?;
    let index = PathBuf::from(raw.trim());
    Some(if index.is_absolute() {
        index
    } else {
        path.join(index)
    })
}

#[derive(Clone, Copy)]
enum IndexSource<'a> {
    Lookup,
    Ready(Option<&'a Path>),
}

#[derive(Clone, Copy)]
enum TreeMtime {
    Lookup,
    Ready(Option<SystemTime>),
}

fn index_mtime_at(index: Option<&Path>) -> Option<SystemTime> {
    let index = index?;
    let meta = std::fs::metadata(index).ok();
    let disk = meta.as_ref().and_then(|m| m.modified().ok());
    if let Some(pin) = remembered_index_mtime(index) {
        // `prev` is the pre-status stamp. It stays valid only while this
        // file still has the mtime left by the failed `set_modified`.
        let still_failed = meta.as_ref().is_some_and(|m| m.is_file()) && disk == Some(pin.observed);
        if still_failed {
            return Some(pin.prev);
        }
        forget_index_mtime(index);
    }
    disk
}

fn index_stamp_key(index: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(index) {
        return canon;
    }
    // A missing index must still find the pin stored while the file existed.
    let Some(name) = index.file_name() else {
        return index.to_path_buf();
    };
    let Some(parent) = index
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    else {
        return index.to_path_buf();
    };
    let Ok(parent) = std::fs::canonicalize(parent) else {
        return index.to_path_buf();
    };
    parent.join(name)
}

/// `prev` is the stamp `set_modified` could not write. It applies only
/// while the index file still has `observed`.
#[derive(Clone, Copy)]
struct FailedIndexMtime {
    prev: SystemTime,
    observed: SystemTime,
}

fn failed_index_mtimes()
-> &'static std::sync::Mutex<std::collections::HashMap<PathBuf, FailedIndexMtime>> {
    static MAP: std::sync::LazyLock<
        std::sync::Mutex<std::collections::HashMap<PathBuf, FailedIndexMtime>>,
    > = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    &MAP
}

fn remembered_index_mtime(index: &Path) -> Option<FailedIndexMtime> {
    let map = failed_index_mtimes()
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    map.get(&index_stamp_key(index)).copied()
}

fn remember_index_mtime(index: &Path, prev: SystemTime, observed: SystemTime) {
    let mut map = failed_index_mtimes()
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    map.insert(index_stamp_key(index), FailedIndexMtime { prev, observed });
}

fn forget_index_mtime(index: &Path) {
    let mut map = failed_index_mtimes()
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    map.remove(&index_stamp_key(index));
}

/// `git status` refreshes the index. That must not bump last-used.
/// Open failure does not pin a stamp. `set_modified` failure keeps
/// `prev` only while the on-disk mtime stays the one observed then.
fn restore_index_mtime_at(index: Option<&Path>, prev: SystemTime) {
    let Some(index) = index else {
        return;
    };
    // Open failure returns before any pin. A test can force that error
    // while the index stays a regular file.
    let opened = {
        #[cfg(test)]
        {
            if FAIL_INDEX_MTIME_OPEN.with(|slot| slot.get()) {
                Err(std::io::Error::other("index was not opened"))
            } else {
                std::fs::OpenOptions::new().write(true).open(index)
            }
        }
        #[cfg(not(test))]
        {
            std::fs::OpenOptions::new().write(true).open(index)
        }
    };
    let Ok(file) = opened else {
        return;
    };
    if set_index_mtime(&file, prev).is_err() {
        if let Ok(observed) = std::fs::metadata(index).and_then(|m| m.modified()) {
            remember_index_mtime(index, prev, observed);
        }
        return;
    }
    forget_index_mtime(index);
}

fn set_index_mtime(file: &std::fs::File, prev: SystemTime) -> std::io::Result<()> {
    #[cfg(test)]
    if FAIL_INDEX_MTIME_RESTORE.with(|slot| slot.get()) {
        return Err(std::io::Error::other("index mtime was not restored"));
    }
    file.set_modified(prev)
}

/// Finished walk of file mtimes. `Err` if `read_dir` failed or the
/// budget ran out with directories still queued. `DirEntry::metadata`
/// (lstat); do not switch to `fs::metadata`.
fn newest_tree_mtime(root: &Path) -> Result<Option<SystemTime>, ()> {
    #[cfg(test)]
    TREE_MTIME_COUNT.with(|slot| slot.set(slot.get().saturating_add(1)));
    let mut newest: Option<SystemTime> = None;
    let mut remaining = LAST_USED_WALK_LIMIT;
    let mut queue = std::collections::VecDeque::new();
    queue.push_back(root.to_path_buf());
    while remaining > 0 {
        let Some(dir) = queue.pop_front() else {
            return Ok(newest);
        };
        let Ok(rd) = std::fs::read_dir(&dir) else {
            return Err(());
        };
        for entry in rd.flatten() {
            if remaining == 0 {
                return Err(());
            }
            remaining -= 1;
            let p = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name == ".git" || is_age_cache_dir_name(&name) {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_dir() {
                queue.push_back(p);
                continue;
            }
            if let Ok(t) = meta.modified() {
                newest = Some(newest.map_or(t, |n| n.max(t)));
            }
        }
    }
    if !queue.is_empty() {
        return Err(());
    }
    Ok(newest)
}

fn is_age_cache_dir_name(name: &str) -> bool {
    CACHE_DIR_NAMES.iter().any(|n| name.eq_ignore_ascii_case(n))
}

/// First path component matches [`CACHE_DIR_NAMES`] by name. No `CACHEDIR.TAG`.
/// Porcelain often lists only `!! target/`, not `!! target/.env`.
/// Cache walk matches deny globs only (full path and basename). It does
/// not apply dest-deny hardlink / incomplete-nlink fail-closed, and it
/// does not follow a directory symlink out of the cache tree.
/// The cache directory itself being a symlink is not a secret.
/// Hitting the entry cap is not a secret either. A build cache is
/// larger than the cap, and treating that as a secret would keep
/// every leftover that has one.
fn cache_tree_has_denied_name(root: &Path, rel: &Path, policy: &DenyPolicy) -> bool {
    let Some(std::path::Component::Normal(name)) = rel.components().next() else {
        return false;
    };
    let start = root.join(name);
    // `git status` follows a cache-root junction and can list `target/.env`.
    // That name is outside the worktree. Do not treat it as unique work.
    if std::fs::symlink_metadata(&start)
        .ok()
        .is_some_and(|meta| meta.file_type().is_symlink())
    {
        return false;
    }
    if cache_path_denied_glob(policy, rel) {
        return true;
    }
    let mut remaining = LAST_USED_WALK_LIMIT;
    let mut queue = std::collections::VecDeque::new();
    queue.push_back(start);
    while remaining > 0 {
        let Some(dir) = queue.pop_front() else {
            return false;
        };
        let rd = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => return true,
        };
        for entry in rd.flatten() {
            if remaining == 0 {
                return false;
            }
            remaining -= 1;
            let p = entry.path();
            if cache_path_denied_glob(policy, &p) {
                return true;
            }
            let is_real_dir = match entry.file_type() {
                Ok(ft) => ft.is_dir(),
                Err(_) => match std::fs::symlink_metadata(&p) {
                    Ok(meta) => meta.file_type().is_dir(),
                    Err(_) => return true,
                },
            };
            if is_real_dir {
                queue.push_back(p);
            }
        }
    }
    false
}

fn cache_path_denied_glob(policy: &DenyPolicy, path: &Path) -> bool {
    let full = path.to_string_lossy().replace('\\', "/");
    if path_is_denied_glob(policy.globs(), &full) {
        return true;
    }
    path.file_name()
        .is_some_and(|base| path_is_denied_glob(policy.globs(), &base.to_string_lossy()))
}

fn is_under_known_cache(root: &Path, file: &Path) -> bool {
    let Ok(rel) = file.strip_prefix(root) else {
        return false;
    };
    let Some(std::path::Component::Normal(name)) = rel.components().next() else {
        return false;
    };
    is_age_cache_dir_name(&name.to_string_lossy())
}

/// Unique-work is `git status --porcelain=v1 --ignored=matching`. Git CLI, not gix.
/// Matching mode prints `!! target/` instead of every file under it. Porcelain
/// `??` / `!!` under a first-component cache dir name is not unique work unless
/// a deny-glob name exists in that tree. Other XY statuses under those names
/// are DirtyWork (tracked dirty cache paths).
fn unique_work_reason(path: &Path, policy: &DenyPolicy) -> Option<KeepReason> {
    unique_work_from(path, policy, IndexSource::Lookup)
}

fn unique_work_from(
    path: &Path,
    policy: &DenyPolicy,
    source: IndexSource<'_>,
) -> Option<KeepReason> {
    let owned = match source {
        IndexSource::Lookup => index_file(path),
        IndexSource::Ready(_) => None,
    };
    let index = match source {
        IndexSource::Ready(index) => index,
        IndexSource::Lookup => owned.as_deref(),
    };
    let index_before = index_mtime_at(index);
    let out = match git(path, &["status", "--porcelain=v1", "--ignored=matching"]) {
        Ok(s) => s,
        Err(_) => return Some(KeepReason::StatusUnreadable),
    };
    if let Some(prev) = index_before {
        restore_index_mtime_at(index, prev);
    }
    let mut has_unique = false;
    let mut seen_cache = HashSet::new();
    for line in out.lines() {
        if line.is_empty() {
            continue;
        }
        let rel = porcelain_path(line);
        if line.starts_with("??") || line.starts_with("!!") {
            if is_under_known_cache(path, &path.join(&rel)) {
                let cache_name = rel
                    .components()
                    .next()
                    .map(|component| component.as_os_str().to_string_lossy().into_owned())
                    .unwrap_or_default();
                if seen_cache.insert(cache_name) && cache_tree_has_denied_name(path, &rel, policy) {
                    has_unique = true;
                }
                continue;
            }
            has_unique = true;
        } else {
            return Some(KeepReason::DirtyWork);
        }
    }
    // Git omits unreadable ignored dirs from porcelain. Walk them anyway.
    if !has_unique {
        for name in CACHE_DIR_NAMES {
            if !path.join(name).is_dir() {
                continue;
            }
            if cache_tree_has_denied_name(path, Path::new(name), policy) {
                has_unique = true;
                break;
            }
        }
    }
    if has_unique {
        Some(KeepReason::UniqueUntracked)
    } else {
        None
    }
}

fn porcelain_path(line: &str) -> PathBuf {
    let rest = if line.len() >= 3 { &line[3..] } else { line };
    let rest = rest.trim();
    if let Some((_, dest)) = rest.split_once(" -> ") {
        PathBuf::from(dest.trim_matches('"'))
    } else {
        PathBuf::from(rest.trim_matches('"'))
    }
}

fn save_unique_commits(path: &Path, prefix: &str) -> Result<Vec<String>, GcError> {
    let reflog = reflog_text(path)?;
    let reachable = reachable_branch_commits(path)?;
    save_reflog_shas(path, prefix, &reflog, &reachable)
}

fn reclaim_with_saved_refs(
    repo: &Path,
    tree: &Path,
    prefix: &str,
    policy: &DenyPolicy,
    reachable_cache: &mut Option<Result<HashSet<String>, ()>>,
) -> Result<GcDecision, GcError> {
    let reflog = match reflog_text(tree) {
        Ok(text) => text,
        Err(_) => {
            return Ok(GcDecision::Keep {
                reason: KeepReason::StatusUnreadable,
            });
        }
    };
    let saved = match reachable_cache
        .get_or_insert_with(|| reachable_branch_commits(repo).map_err(|_| ()))
    {
        Ok(set) => match save_reflog_shas(tree, prefix, &reflog, set) {
            Ok(saved) => saved,
            Err(_) => {
                return Ok(GcDecision::Keep {
                    reason: KeepReason::StatusUnreadable,
                });
            }
        },
        Err(()) => {
            return Ok(GcDecision::Keep {
                reason: KeepReason::StatusUnreadable,
            });
        }
    };
    take_if_still_clean(repo, tree, saved, false, true, policy)
}

fn reflog_text(path: &Path) -> Result<String, GcError> {
    git(path, &["reflog", "--format=%H"]).map_err(|e| match e {
        GcError::Git { detail, .. } => GcError::Git {
            op: "reflog".into(),
            detail,
        },
        other => other,
    })
}

/// Commits on local or remote-tracking branches.
/// Not `--all`: tags and backup refs are outside `branch -a`.
fn reachable_branch_commits(path: &Path) -> Result<HashSet<String>, GcError> {
    let out = git(path, &["rev-list", "--branches", "--remotes"])?;
    Ok(out
        .lines()
        .map(str::trim)
        .filter(|sha| sha.len() >= 7)
        .map(str::to_owned)
        .collect())
}

/// `true` when `token` can sit unquoted in a `git update-ref --stdin` line.
fn stdin_ref_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|byte| !byte.is_ascii_whitespace() && byte != 0)
}

fn as_update_ref_error(err: GcError) -> GcError {
    match err {
        GcError::Git { detail, .. } => GcError::Git {
            op: "update-ref".into(),
            detail,
        },
        other => other,
    }
}

/// Point `prefix/<worktree>/<sha>` at each unreachable reflog commit.
///
/// One `git update-ref --stdin` process commits each ref before the
/// next update. A later failure leaves the earlier refs in place and
/// returns [`GcError::Git`]. A bare `--stdin` script is one transaction,
/// so a later failure would roll those refs back. A ref or SHA that
/// contains whitespace is written with one argument list per ref.
fn save_reflog_shas(
    path: &Path,
    prefix: &str,
    reflog: &str,
    reachable: &HashSet<String>,
) -> Result<Vec<String>, GcError> {
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "worktree".into());
    let name = sanitize_ref_component(&name);
    let prefix = prefix.trim_end_matches('/');
    let mut saved = Vec::new();
    let mut seen = HashSet::new();
    for sha in reflog.lines() {
        let sha = sha.trim();
        if sha.len() < 7 || !seen.insert(sha.to_owned()) {
            continue;
        }
        if reachable.contains(sha) {
            continue;
        }
        saved.push((format!("{prefix}/{name}/{sha}"), sha.to_owned()));
    }
    if saved.is_empty() {
        return Ok(Vec::new());
    }
    let batched = saved
        .iter()
        .all(|(refname, sha)| stdin_ref_token(refname) && stdin_ref_token(sha));
    if batched {
        let mut script = String::new();
        for (refname, sha) in &saved {
            script.push_str("start\nupdate ");
            script.push_str(refname);
            script.push(' ');
            script.push_str(sha);
            script.push_str("\nprepare\ncommit\n");
        }
        git_stdin(path, &["update-ref", "--stdin"], &script).map_err(as_update_ref_error)?;
    } else {
        for (refname, sha) in &saved {
            git(path, &["update-ref", refname, sha]).map_err(as_update_ref_error)?;
        }
    }
    Ok(saved.into_iter().map(|(refname, _)| refname).collect())
}

fn sanitize_ref_component(raw: &str) -> String {
    let s: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let s = s.trim_matches('-').to_owned();
    if s.is_empty() { "worktree".into() } else { s }
}

fn git_common_dir(path: &Path) -> Result<PathBuf, GcError> {
    let raw = git(path, &["rev-parse", "--git-common-dir"])?;
    let p = PathBuf::from(raw.trim());
    if p.is_absolute() {
        Ok(p)
    } else {
        Ok(path.join(p))
    }
}

/// `$repo/.git` -> `$repo`. Bare or `--separate-git-dir` store -> the git dir.
fn repo_cwd_from_common_dir(common: &Path) -> PathBuf {
    match common.file_name() {
        Some(name) if name == ".git" => common.parent().unwrap_or(common).to_path_buf(),
        _ => common.to_path_buf(),
    }
}

fn registry_unreadable(err: GcError) -> GcError {
    match err {
        GcError::Git { detail, .. } => GcError::RegistryUnreadable(detail),
        other => other,
    }
}

/// Drop a tree that was clean before the reflog walk.
///
/// `git worktree remove --force` deletes files that appeared after that
/// snapshot, and it removes a tree a process has entered. Status and
/// live cwd are read again immediately before the remove.
fn take_if_still_clean(
    repo: &Path,
    tree: &Path,
    saved: Vec<String>,
    unlock: bool,
    registered: bool,
    policy: &DenyPolicy,
) -> Result<GcDecision, GcError> {
    fire_before_remove(tree);
    if let Some(reason) = unique_work_reason(tree, policy) {
        return Ok(GcDecision::Keep { reason });
    }
    if worktree_has_live_cwd(tree) {
        return Ok(GcDecision::Keep {
            reason: KeepReason::LiveCwd,
        });
    }
    if registered {
        remove_worktree(repo, tree, unlock)?;
    } else {
        std::fs::remove_dir_all(tree).map_err(|e| GcError::Git {
            op: "leftover rm".into(),
            detail: e.to_string(),
        })?;
    }
    Ok(GcDecision::Reclaim { saved_refs: saved })
}

#[cfg(test)]
thread_local! {
    static BEFORE_REMOVE: std::cell::Cell<Option<fn(&Path)>> = const { std::cell::Cell::new(None) };
    static CWD_PROBE_COUNT: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    static INDEX_RESOLVE_COUNT: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    static TREE_MTIME_COUNT: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    static FAIL_INDEX_MTIME_RESTORE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_INDEX_MTIME_OPEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(all(test, unix))]
thread_local! {
    static LIVE_SLEEPER: std::cell::RefCell<Option<std::process::Child>> =
        const { std::cell::RefCell::new(None) };
}

fn fire_before_remove(path: &Path) {
    #[cfg(test)]
    if let Some(hook) = BEFORE_REMOVE.with(|slot| slot.replace(None)) {
        hook(path);
    }
    #[cfg(not(test))]
    let _ = path;
}

fn remove_worktree(repo: &Path, tree: &Path, unlock: bool) -> Result<(), GcError> {
    let path_s = tree
        .to_str()
        .ok_or_else(|| GcError::Git {
            op: "worktree remove".into(),
            detail: "non-utf8 path".into(),
        })?
        .to_owned();
    let args: Vec<&str> = if unlock {
        vec!["worktree", "remove", "--force", "--force", &path_s]
    } else {
        vec!["worktree", "remove", "--force", &path_s]
    };
    match git(repo, &args) {
        Ok(_) => Ok(()),
        Err(_) => {
            git(tree, &args)?;
            Ok(())
        }
    }
}

/// Host keys restored after `env_clear`. No `GIT_*` except the two we set.
const GIT_FORWARD_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "TMPDIR",
    "TEMP",
    "TMP",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "USERPROFILE",
    "COMSPEC",
    "PATHEXT",
    "HOMEDRIVE",
    "HOMEPATH",
];

fn git_command(cwd: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.env_clear();
    for key in GIT_FORWARD_ENV {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .current_dir(cwd);
    cmd
}

fn git_text(op: &str, out: std::process::Output) -> Result<String, GcError> {
    if !out.status.success() {
        return Err(GcError::Git {
            op: op.into(),
            detail: String::from_utf8_lossy(&out.stderr).trim().into(),
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn git(cwd: &Path, args: &[&str]) -> Result<String, GcError> {
    let op = args.join(" ");
    let out = git_command(cwd)
        .args(args)
        .output()
        .map_err(|e| GcError::Git {
            op: op.clone(),
            detail: e.to_string(),
        })?;
    git_text(&op, out)
}

fn join_pipe(
    op: &str,
    which: &str,
    task: std::thread::ScopedJoinHandle<std::io::Result<Vec<u8>>>,
) -> Result<Vec<u8>, GcError> {
    match task.join() {
        Ok(Ok(buf)) => Ok(buf),
        Ok(Err(err)) => Err(GcError::Git {
            op: op.into(),
            detail: format!("{which} pipe: {err}"),
        }),
        Err(_) => Err(GcError::Git {
            op: op.into(),
            detail: format!("{which} reader panicked"),
        }),
    }
}

/// Feed `stdin` to one git process and return its stdout.
///
/// Git flushes an ack after each stdin transaction before it reads the
/// next command. Drain both pipes during the write. Waiting until the
/// write finishes fills the pipe after a few thousand transactions, and
/// git stops reading. [`remove_explicit`] and age gc send those
/// transactions through here. Close stdin before joining the readers.
/// Joining first deadlocks if git is still waiting for the rest of the
/// script.
fn git_stdin(cwd: &Path, args: &[&str], stdin: &str) -> Result<String, GcError> {
    use std::io::{Read, Write};
    let op = args.join(" ");
    let mut child = git_command(cwd)
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| GcError::Git {
            op: op.clone(),
            detail: e.to_string(),
        })?;
    let Some(mut input) = child.stdin.take() else {
        let _ = child.wait();
        return Err(GcError::Git {
            op,
            detail: "stdin was not piped".into(),
        });
    };
    let Some(mut stdout_pipe) = child.stdout.take() else {
        drop(input);
        let _ = child.wait();
        return Err(GcError::Git {
            op,
            detail: "stdout was not piped".into(),
        });
    };
    let Some(mut stderr_pipe) = child.stderr.take() else {
        drop(input);
        drop(stdout_pipe);
        let _ = child.wait();
        return Err(GcError::Git {
            op,
            detail: "stderr was not piped".into(),
        });
    };
    std::thread::scope(|scope| {
        let stdout_task = scope.spawn(|| {
            let mut buf = Vec::new();
            stdout_pipe.read_to_end(&mut buf).map(|_| buf)
        });
        let stderr_task = scope.spawn(|| {
            let mut buf = Vec::new();
            stderr_pipe.read_to_end(&mut buf).map(|_| buf)
        });
        let write_result = input.write_all(stdin.as_bytes());
        drop(input);
        let status = child.wait().map_err(|e| GcError::Git {
            op: op.clone(),
            detail: e.to_string(),
        })?;
        let stdout_bytes = join_pipe(&op, "stdout", stdout_task)?;
        let stderr_bytes = join_pipe(&op, "stderr", stderr_task)?;
        if let Err(err) = write_result {
            let stderr_detail = String::from_utf8_lossy(&stderr_bytes).trim().to_owned();
            return Err(GcError::Git {
                op,
                detail: if stderr_detail.is_empty() {
                    err.to_string()
                } else {
                    stderr_detail
                },
            });
        }
        git_text(
            &op,
            std::process::Output {
                status,
                stdout: stdout_bytes,
                stderr: stderr_bytes,
            },
        )
    })
}

#[cfg(test)]
mod parse_tests {
    use super::*;

    fn sample_repo(dir: &Path) -> PathBuf {
        let repo = dir.join("origin");
        std::fs::create_dir(&repo).expect("origin");
        let git = |args: &[&str]| {
            super::git(&repo, args).unwrap_or_else(|err| panic!("{args:?}: {err:?}"));
        };
        git(&["init", "-b", "main"]);
        git(&["config", "user.email", "dev@example.com"]);
        git(&["config", "user.name", "dev"]);
        git(&["config", "commit.gpgsign", "false"]);
        std::fs::write(repo.join("README"), b"x").expect("readme");
        git(&["add", "README"]);
        git(&["commit", "-m", "init"]);
        repo
    }

    fn link_worktree(repo: &Path, dest: &Path, branch: &str) {
        super::git(
            repo,
            &[
                "worktree",
                "add",
                dest.to_str().expect("utf8"),
                "-b",
                branch,
            ],
        )
        .unwrap_or_else(|err| panic!("worktree add {branch}: {err:?}"));
    }

    fn opted_in(repo: &Path, dry_run: bool) -> GcConfig {
        let mut cfg = GcConfig::new(repo, Duration::from_secs(0));
        cfg.age_gc_registered = true;
        cfg.dry_run = dry_run;
        cfg.now = SystemTime::now() + Duration::from_secs(10);
        cfg
    }

    #[test]
    fn parse_primary_and_locked() {
        let text = "worktree /repo\nHEAD abc\nbranch refs/heads/main\n\nworktree /repo/.wt\nHEAD def\nlocked\n";
        let trees = parse_worktree_list(text);
        assert_eq!(trees.len(), 2);
        assert!(!trees[0].locked);
        assert!(trees[1].locked);
    }

    /// Git writes `start: ok`, `prepare: ok`, and `commit: ok` before it
    /// reads the next transaction. 3000 of those still leave room in the
    /// stdin pipe after stdout fills. 4000 do not, so a parent that
    /// finishes the write before it reads never returns.
    #[test]
    fn stdin_update_ref_batch_does_not_block_on_ack_lines() {
        let dir = tempfile::tempdir().expect("tmp");
        let repo = dir.path().join("origin");
        std::fs::create_dir(&repo).expect("origin");
        let git = |args: &[&str]| {
            super::git(&repo, args).unwrap_or_else(|err| panic!("{args:?}: {err:?}"));
        };
        git(&["init", "-b", "main"]);
        git(&["config", "user.email", "dev@example.com"]);
        git(&["config", "user.name", "dev"]);
        git(&["config", "commit.gpgsign", "false"]);
        std::fs::write(repo.join("README"), b"x").expect("readme");
        git(&["add", "README"]);
        git(&["commit", "-m", "init"]);
        let sha = super::git(&repo, &["rev-parse", "HEAD"]).expect("sha");
        let sha = sha.trim();
        let n = 4000;
        let mut script = String::new();
        for i in 0..n {
            script.push_str("start\nupdate refs/workpen/reclaimed/bulk/");
            script.push_str(&i.to_string());
            script.push(' ');
            script.push_str(sha);
            script.push_str("\nprepare\ncommit\n");
        }
        let repo_call = repo.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let result = super::git_stdin(&repo_call, &["update-ref", "--stdin"], &script);
            let _ = tx.send(result);
        });
        let result = rx
            .recv_timeout(std::time::Duration::from_secs(45))
            .expect("git update-ref --stdin blocked while ok lines filled the pipe");
        result.expect("batch update-ref");
        let listed = super::git(&repo, &["show-ref"]).expect("show-ref");
        let created = listed
            .lines()
            .filter(|line| line.contains("refs/workpen/reclaimed/bulk/"))
            .count();
        assert_eq!(created, n, "every transaction must create a ref");
    }

    #[test]
    fn recheck_keeps_a_file_planted_after_the_clean_snapshot() {
        let dir = tempfile::tempdir().expect("tmp");
        let repo = dir.path().join("origin");
        std::fs::create_dir(&repo).expect("origin");
        let git = |cwd: &Path, args: &[&str]| {
            super::git(cwd, args).unwrap_or_else(|err| panic!("{args:?}: {err:?}"));
        };
        git(&repo, &["init", "-b", "main"]);
        git(&repo, &["config", "user.email", "dev@example.com"]);
        git(&repo, &["config", "user.name", "dev"]);
        git(&repo, &["config", "commit.gpgsign", "false"]);
        std::fs::write(repo.join("README"), b"x").expect("readme");
        git(&repo, &["add", "README"]);
        git(&repo, &["commit", "-m", "init"]);
        let wt = dir.path().join("wt");
        git(
            &repo,
            &["worktree", "add", wt.to_str().expect("utf8"), "-b", "wt"],
        );
        BEFORE_REMOVE.with(|slot| {
            slot.set(Some(|path| {
                std::fs::write(path.join("late.txt"), b"late").expect("plant");
            }));
        });
        let decision =
            super::take_if_still_clean(&repo, &wt, Vec::new(), false, true, &DenyPolicy::default())
                .expect("take");
        match decision {
            GcDecision::Keep {
                reason: KeepReason::UniqueUntracked,
            } => {}
            other => panic!("expected unique untracked, got {other:?}"),
        }
        assert!(wt.join("late.txt").is_file(), "late file must survive");
    }

    // fn(&Path) cannot return the child. reap_live_sleeper waits it.
    #[cfg(unix)]
    #[allow(clippy::zombie_processes)]
    fn hold_live_cwd(path: &Path) {
        let child = Command::new("/bin/sleep")
            .arg("60")
            .current_dir(path)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("sleep");
        LIVE_SLEEPER.with(|slot| *slot.borrow_mut() = Some(child));
    }

    #[cfg(unix)]
    fn reap_live_sleeper() {
        let child = LIVE_SLEEPER.with(|slot| slot.borrow_mut().take());
        if let Some(mut child) = child {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    #[cfg(unix)]
    struct KillLiveSleeper;

    #[cfg(unix)]
    impl Drop for KillLiveSleeper {
        fn drop(&mut self) {
            reap_live_sleeper();
        }
    }

    #[cfg(unix)]
    #[test]
    fn recheck_keeps_a_live_cwd_that_starts_before_remove() {
        let _kill = KillLiveSleeper;
        reap_live_sleeper();
        let dir = tempfile::tempdir().expect("tmp");
        let repo = dir.path().join("origin");
        std::fs::create_dir(&repo).expect("origin");
        let git = |cwd: &Path, args: &[&str]| {
            super::git(cwd, args).unwrap_or_else(|err| panic!("{args:?}: {err:?}"));
        };
        git(&repo, &["init", "-b", "main"]);
        git(&repo, &["config", "user.email", "dev@example.com"]);
        git(&repo, &["config", "user.name", "dev"]);
        git(&repo, &["config", "commit.gpgsign", "false"]);
        std::fs::write(repo.join("README"), b"x").expect("readme");
        git(&repo, &["add", "README"]);
        git(&repo, &["commit", "-m", "init"]);
        let wt = dir.path().join("wt");
        git(
            &repo,
            &["worktree", "add", wt.to_str().expect("utf8"), "-b", "wt"],
        );
        BEFORE_REMOVE.with(|slot| slot.set(Some(hold_live_cwd)));
        let decision =
            super::take_if_still_clean(&repo, &wt, Vec::new(), false, true, &DenyPolicy::default())
                .expect("take");
        match decision {
            GcDecision::Keep {
                reason: KeepReason::LiveCwd,
            } => {}
            other => panic!("a cwd that starts before remove must stay, got {other:?}"),
        }
        assert!(wt.exists(), "live cwd must not be removed");
    }

    #[test]
    fn parse_max_age_rejects_a_duration_the_clock_cannot_hold() {
        match parse_max_age("999999999999999d") {
            Err(GcError::InvalidDuration(msg)) => {
                assert!(
                    msg.contains("does not fit on the clock"),
                    "huge duration must name the clock: {msg}"
                );
            }
            other => panic!("huge duration must stay InvalidDuration, got {other:?}"),
        }
    }

    #[test]
    fn parse_max_age_rejects_bare_number() {
        match parse_max_age("7") {
            Err(GcError::InvalidDuration(msg)) => {
                assert!(msg.contains("30s"), "bare number must hint 30s: {msg}");
            }
            other => panic!("bare number must stay InvalidDuration, got {other:?}"),
        }
    }

    #[test]
    fn reachable_branch_commits_git_failure_stays_an_error() {
        let dir = tempfile::tempdir().expect("tmp");
        match reachable_branch_commits(dir.path()) {
            Err(GcError::Git { op, .. }) => {
                assert!(
                    op.contains("rev-list"),
                    "a failed reachability check must stay a git error: {op}"
                );
            }
            other => {
                panic!("git failure must be Err so commits are not skipped as reachable: {other:?}")
            }
        }
    }

    #[test]
    fn age_gc_probes_other_process_cwds_once() {
        CWD_PROBE_COUNT.with(|slot| slot.set(0));
        let dir = tempfile::tempdir().expect("tmp");
        let repo = dir.path().join("origin");
        std::fs::create_dir(&repo).expect("origin");
        let git = |cwd: &Path, args: &[&str]| {
            super::git(cwd, args).unwrap_or_else(|err| panic!("{args:?}: {err:?}"));
        };
        git(&repo, &["init", "-b", "main"]);
        git(&repo, &["config", "user.email", "dev@example.com"]);
        git(&repo, &["config", "user.name", "dev"]);
        git(&repo, &["config", "commit.gpgsign", "false"]);
        std::fs::write(repo.join("README"), b"x").expect("readme");
        git(&repo, &["add", "README"]);
        git(&repo, &["commit", "-m", "init"]);
        let leftover = repo.join(".workpen-worktrees");
        std::fs::create_dir_all(&leftover).expect("leftover dir");
        for name in ["wt-a", "wt-b"] {
            let wt = leftover.join(name);
            git(
                &repo,
                &["worktree", "add", wt.to_str().expect("utf8"), "-b", name],
            );
        }
        let cfg = GcConfig {
            leftover_dir: leftover,
            saved_ref_prefix: "refs/workpen/reclaimed".into(),
            max_age: Duration::from_secs(0),
            dry_run: true,
            age_gc_registered: false,
            now: SystemTime::now() + Duration::from_secs(10),
        };
        let rows = run_gc_with_policy(&repo, &cfg, &DenyPolicy::default()).expect("gc");
        assert!(rows.len() >= 2, "two linked trees: {rows:?}");
        let probes = CWD_PROBE_COUNT.with(|slot| slot.get());
        assert_eq!(
            probes, 1,
            "one cwd probe for every linked tree, got {probes}"
        );
    }

    #[test]
    fn age_gc_leaves_a_registered_worktree_outside_leftover_dir() {
        let dir = tempfile::tempdir().expect("tmp");
        let repo = dir.path().join("origin");
        std::fs::create_dir(&repo).expect("origin");
        let git = |cwd: &Path, args: &[&str]| {
            super::git(cwd, args).unwrap_or_else(|err| panic!("{args:?}: {err:?}"));
        };
        git(&repo, &["init", "-b", "main"]);
        git(&repo, &["config", "user.email", "dev@example.com"]);
        git(&repo, &["config", "user.name", "dev"]);
        git(&repo, &["config", "commit.gpgsign", "false"]);
        std::fs::write(repo.join("README"), b"x").expect("readme");
        git(&repo, &["add", "README"]);
        git(&repo, &["commit", "-m", "init"]);
        let sibling = dir.path().join("feature");
        git(
            &repo,
            &[
                "worktree",
                "add",
                sibling.to_str().expect("utf8"),
                "-b",
                "feature",
            ],
        );
        let leftover = repo.join(".workpen-worktrees");
        std::fs::create_dir_all(&leftover).expect("leftover dir");
        let inside = leftover.join("old");
        git(
            &repo,
            &[
                "worktree",
                "add",
                inside.to_str().expect("utf8"),
                "-b",
                "old",
            ],
        );
        let cfg = GcConfig {
            leftover_dir: leftover,
            saved_ref_prefix: "refs/workpen/reclaimed".into(),
            max_age: Duration::from_secs(0),
            dry_run: false,
            age_gc_registered: false,
            now: SystemTime::now() + Duration::from_secs(10),
        };
        let rows = run_gc_with_policy(&repo, &cfg, &DenyPolicy::default()).expect("gc");
        assert!(
            sibling.exists(),
            "a registered worktree outside .workpen-worktrees must stay"
        );
        assert!(
            !rows.iter().any(|(path, _)| super::paths_eq(path, &sibling)),
            "gc must not list the outside worktree: {rows:?}"
        );
        assert!(
            !inside.exists(),
            "an old worktree under leftover_dir must go"
        );
    }

    #[test]
    fn age_gc_registered_dry_run_probes_an_outside_worktree_once() {
        CWD_PROBE_COUNT.with(|slot| slot.set(0));
        let dir = tempfile::tempdir().expect("tmp");
        let repo = sample_repo(dir.path());
        let sibling = dir.path().join("feature");
        link_worktree(&repo, &sibling, "feature");
        let cfg = opted_in(&repo, true);
        let rows = run_gc_with_policy(&repo, &cfg, &DenyPolicy::default()).expect("gc");
        assert!(
            rows.iter().any(|(path, decision)| {
                super::paths_eq(path, &sibling) && matches!(decision, GcDecision::Reclaim { .. })
            }),
            "dry-run must list the outside worktree: {rows:?}"
        );
        assert!(sibling.exists(), "dry-run must leave the outside worktree");
        let probes = CWD_PROBE_COUNT.with(|slot| slot.get());
        assert_eq!(
            probes, 1,
            "one cwd probe for the outside tree, got {probes}"
        );
    }

    #[test]
    fn outside_only_worktree_does_not_probe_when_opt_in_is_off() {
        CWD_PROBE_COUNT.with(|slot| slot.set(0));
        let dir = tempfile::tempdir().expect("tmp");
        let repo = sample_repo(dir.path());
        let sibling = dir.path().join("feature");
        link_worktree(&repo, &sibling, "feature");
        let mut cfg = opted_in(&repo, true);
        cfg.age_gc_registered = false;
        let rows = run_gc_with_policy(&repo, &cfg, &DenyPolicy::default()).expect("gc");
        assert!(
            !rows.iter().any(|(path, _)| super::paths_eq(path, &sibling)),
            "default gc must not list the outside worktree: {rows:?}"
        );
        assert!(
            sibling.exists(),
            "default gc must leave the outside worktree"
        );
        let probes = CWD_PROBE_COUNT.with(|slot| slot.get());
        assert_eq!(
            probes, 0,
            "an outside-only set must not probe when the opt-in is off, got {probes}"
        );
    }

    #[test]
    fn age_gc_registered_rechecks_before_it_removes_an_outside_worktree() {
        let dir = tempfile::tempdir().expect("tmp");
        let repo = sample_repo(dir.path());
        let sibling = dir.path().join("feature");
        link_worktree(&repo, &sibling, "feature");
        BEFORE_REMOVE.with(|slot| {
            slot.set(Some(|path| {
                std::fs::write(path.join("late.txt"), b"late").expect("plant");
            }));
        });
        let cfg = opted_in(&repo, false);
        let rows = run_gc(&repo, &cfg).expect("gc");
        let decision = rows
            .iter()
            .find(|(path, _)| super::paths_eq(path, &sibling))
            .map(|(_, decision)| decision);
        match decision {
            Some(GcDecision::Keep {
                reason: KeepReason::UniqueUntracked,
            }) => {}
            other => panic!("a file planted before remove must keep the tree, got {other:?}"),
        }
        assert!(sibling.join("late.txt").is_file(), "late file must survive");
    }

    #[cfg(unix)]
    #[test]
    fn age_gc_registered_keeps_a_cwd_that_starts_before_remove() {
        let _kill = KillLiveSleeper;
        reap_live_sleeper();
        let dir = tempfile::tempdir().expect("tmp");
        let repo = sample_repo(dir.path());
        let sibling = dir.path().join("feature");
        link_worktree(&repo, &sibling, "feature");
        BEFORE_REMOVE.with(|slot| slot.set(Some(hold_live_cwd)));
        let cfg = opted_in(&repo, false);
        let rows = run_gc(&repo, &cfg).expect("gc");
        let decision = rows
            .iter()
            .find(|(path, _)| super::paths_eq(path, &sibling))
            .map(|(_, decision)| decision);
        match decision {
            Some(GcDecision::Keep {
                reason: KeepReason::LiveCwd,
            }) => {}
            other => panic!("a cwd that starts before remove must stay, got {other:?}"),
        }
        assert!(sibling.exists(), "live cwd must not be removed");
    }

    #[test]
    fn age_gc_skips_cwd_probe_when_nothing_is_linked() {
        CWD_PROBE_COUNT.with(|slot| slot.set(0));
        let dir = tempfile::tempdir().expect("tmp");
        let repo = dir.path().join("origin");
        std::fs::create_dir(&repo).expect("origin");
        let git = |cwd: &Path, args: &[&str]| {
            super::git(cwd, args).unwrap_or_else(|err| panic!("{args:?}: {err:?}"));
        };
        git(&repo, &["init", "-b", "main"]);
        git(&repo, &["config", "user.email", "dev@example.com"]);
        git(&repo, &["config", "user.name", "dev"]);
        git(&repo, &["config", "commit.gpgsign", "false"]);
        std::fs::write(repo.join("README"), b"x").expect("readme");
        git(&repo, &["add", "README"]);
        git(&repo, &["commit", "-m", "init"]);
        let cfg = GcConfig {
            leftover_dir: repo.join(".workpen-worktrees"),
            saved_ref_prefix: "refs/workpen/reclaimed".into(),
            max_age: Duration::from_secs(0),
            dry_run: true,
            age_gc_registered: false,
            now: SystemTime::now() + Duration::from_secs(10),
        };
        let rows = run_gc_with_policy(&repo, &cfg, &DenyPolicy::default()).expect("gc");
        assert!(rows.is_empty(), "primary is not a candidate: {rows:?}");
        let probes = CWD_PROBE_COUNT.with(|slot| slot.get());
        assert_eq!(probes, 0, "no linked tree, no cwd probe, got {probes}");
    }

    #[test]
    fn classify_age_resolves_index_once() {
        INDEX_RESOLVE_COUNT.with(|slot| slot.set(0));
        let dir = tempfile::tempdir().expect("tmp");
        let repo = dir.path().join("origin");
        std::fs::create_dir(&repo).expect("origin");
        let git = |cwd: &Path, args: &[&str]| {
            super::git(cwd, args).unwrap_or_else(|err| panic!("{args:?}: {err:?}"));
        };
        git(&repo, &["init", "-b", "main"]);
        git(&repo, &["config", "user.email", "dev@example.com"]);
        git(&repo, &["config", "user.name", "dev"]);
        git(&repo, &["config", "commit.gpgsign", "false"]);
        std::fs::write(repo.join("README"), b"x").expect("readme");
        git(&repo, &["add", "README"]);
        git(&repo, &["commit", "-m", "init"]);
        let decision = classify_for_age_gc_with_policy(
            &repo,
            false,
            Duration::ZERO,
            SystemTime::now() + Duration::from_secs(3600),
            &DenyPolicy::default(),
        );
        assert!(
            matches!(decision, GcDecision::Reclaim { .. }),
            "old clean repo must reclaim, got {decision:?}"
        );
        let resolves = INDEX_RESOLVE_COUNT.with(|slot| slot.get());
        assert_eq!(
            resolves, 1,
            "one index resolve per age check, got {resolves}"
        );
    }

    #[test]
    fn classify_age_walks_tree_mtime_once() {
        TREE_MTIME_COUNT.with(|slot| slot.set(0));
        let dir = tempfile::tempdir().expect("tmp");
        let repo = dir.path().join("origin");
        std::fs::create_dir(&repo).expect("origin");
        let git = |cwd: &Path, args: &[&str]| {
            super::git(cwd, args).unwrap_or_else(|err| panic!("{args:?}: {err:?}"));
        };
        git(&repo, &["init", "-b", "main"]);
        git(&repo, &["config", "user.email", "dev@example.com"]);
        git(&repo, &["config", "user.name", "dev"]);
        git(&repo, &["config", "commit.gpgsign", "false"]);
        std::fs::write(repo.join("README"), b"x").expect("readme");
        git(&repo, &["add", "README"]);
        git(&repo, &["commit", "-m", "init"]);
        let decision =
            classify_for_age_gc(&repo, false, Duration::from_secs(86_400), SystemTime::now());
        assert!(
            matches!(
                decision,
                GcDecision::Keep {
                    reason: KeepReason::TooNew
                }
            ),
            "fresh tree must stay, got {decision:?}"
        );
        let walks = TREE_MTIME_COUNT.with(|slot| slot.get());
        assert_eq!(walks, 1, "one tree walk per age check, got {walks}");
    }

    struct ArmFailedMtimeRestore;

    impl ArmFailedMtimeRestore {
        fn arm() -> Self {
            FAIL_INDEX_MTIME_RESTORE.with(|slot| slot.set(true));
            Self
        }
    }

    impl Drop for ArmFailedMtimeRestore {
        fn drop(&mut self) {
            FAIL_INDEX_MTIME_RESTORE.with(|slot| slot.set(false));
        }
    }

    struct ArmFailedIndexOpen;

    impl ArmFailedIndexOpen {
        fn arm() -> Self {
            FAIL_INDEX_MTIME_OPEN.with(|slot| slot.set(true));
            Self
        }
    }

    impl Drop for ArmFailedIndexOpen {
        fn drop(&mut self) {
            FAIL_INDEX_MTIME_OPEN.with(|slot| slot.set(false));
        }
    }

    fn stamp_file(path: &Path, when: SystemTime) {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap_or_else(|err| panic!("open {}: {err}", path.display()));
        file.set_modified(when)
            .unwrap_or_else(|err| panic!("stamp {}: {err}", path.display()));
    }

    /// Committer time and worktree mtimes are 2020-01-01. The index file
    /// stamp starts there too, so a later `git status` bump is the only
    /// new clock.
    fn old_clean_repo(dir: &Path) -> PathBuf {
        let repo = dir.join("origin");
        std::fs::create_dir(&repo).expect("origin");
        let git = |args: &[&str]| {
            super::git(&repo, args).unwrap_or_else(|err| panic!("{args:?}: {err:?}"));
        };
        git(&["init", "-b", "main"]);
        git(&["config", "user.email", "dev@example.com"]);
        git(&["config", "user.name", "dev"]);
        git(&["config", "commit.gpgsign", "false"]);
        git(&["config", "core.autocrlf", "false"]);
        std::fs::write(repo.join("README"), b"x").expect("readme");
        git(&["add", "README"]);
        let status = Command::new("git")
            .current_dir(&repo)
            .env("GIT_AUTHOR_DATE", "2020-01-01T00:00:00Z")
            .env("GIT_COMMITTER_DATE", "2020-01-01T00:00:00Z")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["commit", "-m", "init"])
            .status()
            .expect("spawn commit");
        assert!(status.success(), "old commit failed: {status}");
        let ct = super::git(&repo, &["log", "-1", "--format=%ct"]).expect("ct");
        assert_eq!(
            ct.trim(),
            "1577836800",
            "committer time must be 2020-01-01, got {ct}"
        );
        let old = SystemTime::UNIX_EPOCH + Duration::from_secs(1_577_836_800);
        stamp_file(&repo.join("README"), old);
        let index = super::index_file(&repo).expect("index");
        stamp_file(&index, old);
        repo
    }

    #[test]
    fn failed_index_mtime_restore_ages_from_the_previous_stamp() {
        let _armed = ArmFailedMtimeRestore::arm();
        let dir = tempfile::tempdir().expect("tmp");
        let repo = old_clean_repo(dir.path());
        let index = super::index_file(&repo).expect("index");
        let prev = super::index_mtime_at(Some(&index)).expect("prev stamp");
        let now = SystemTime::now();
        let first = classify_for_age_gc(&repo, false, Duration::from_secs(3_600), now);
        assert!(
            matches!(first, GcDecision::Reclaim { .. }),
            "old clean tree must pass the age check before status refreshes the index, got {first:?}"
        );
        let bumped = std::fs::metadata(&index)
            .and_then(|meta| meta.modified())
            .expect("bumped stamp");
        assert!(
            bumped.duration_since(prev).unwrap_or_default() > Duration::from_secs(86_400),
            "set_modified failure must leave the bumped index stamp, prev={prev:?} bumped={bumped:?}"
        );
        FAIL_INDEX_MTIME_RESTORE.with(|slot| slot.set(false));
        let decision = classify_for_age_gc(&repo, false, Duration::from_secs(3_600), now);
        match decision {
            GcDecision::Reclaim { .. } => {}
            other => panic!(
                "age must use the previous index mtime {prev:?}, not the bumped stamp {bumped:?}, got {other:?}"
            ),
        }
    }

    /// The failed-restore pin is the bump left on disk. A later stamp is a
    /// real index write and must not be aged from the old `prev`.
    #[test]
    fn newer_index_mtime_forgets_failed_restore_pin() {
        let _armed = ArmFailedMtimeRestore::arm();
        let dir = tempfile::tempdir().expect("tmp");
        let repo = old_clean_repo(dir.path());
        let index = super::index_file(&repo).expect("index");
        let prev = super::index_mtime_at(Some(&index)).expect("prev stamp");
        let now = SystemTime::now();
        let first = classify_for_age_gc(&repo, false, Duration::from_secs(3_600), now);
        assert!(
            matches!(first, GcDecision::Reclaim { .. }),
            "old clean tree must pass the age check before status refreshes the index, got {first:?}"
        );
        let bumped = std::fs::metadata(&index)
            .and_then(|meta| meta.modified())
            .expect("bumped stamp");
        assert!(
            bumped.duration_since(prev).unwrap_or_default() > Duration::from_secs(86_400),
            "set_modified failure must leave the bumped index stamp, prev={prev:?} bumped={bumped:?}"
        );
        FAIL_INDEX_MTIME_RESTORE.with(|slot| slot.set(false));
        let newer = bumped + Duration::from_secs(120);
        stamp_file(&index, newer);
        let stamped = std::fs::metadata(&index)
            .and_then(|meta| meta.modified())
            .expect("newer stamp");
        assert_ne!(
            stamped, bumped,
            "the later stamp must differ from the failed-restore bump"
        );
        let decision =
            classify_for_age_gc(&repo, false, Duration::from_secs(3_600), SystemTime::now());
        match decision {
            GcDecision::Keep {
                reason: KeepReason::TooNew,
            } => {}
            other => panic!(
                "a newer index stamp must forget the failed-restore pin {prev:?} and use {stamped:?}, got {other:?}"
            ),
        }
    }

    /// Open failure must not remember `prev`. The index stays a regular
    /// file with a fresh stamp, so a pin of that stamp would reclaim.
    #[test]
    fn unopened_index_mtime_is_not_a_restore_failure() {
        let _armed = ArmFailedIndexOpen::arm();
        let dir = tempfile::tempdir().expect("tmp");
        let repo = old_clean_repo(dir.path());
        let index = super::index_file(&repo).expect("index");
        let prev = super::index_mtime_at(Some(&index)).expect("prev stamp");
        stamp_file(&index, SystemTime::now());
        let meta = std::fs::metadata(&index).expect("index meta");
        assert!(
            meta.is_file(),
            "the index must stay a regular file so a pin of its stamp would apply"
        );
        let bumped = meta.modified().expect("file stamp");
        assert!(
            bumped.duration_since(prev).unwrap_or_default() > Duration::from_secs(86_400),
            "the unopened index stamp must be newer than prev, prev={prev:?} bumped={bumped:?}"
        );
        super::restore_index_mtime_at(Some(&index), prev);
        let decision =
            classify_for_age_gc(&repo, false, Duration::from_secs(3_600), SystemTime::now());
        match decision {
            GcDecision::Keep {
                reason: KeepReason::TooNew,
            } => {}
            other => panic!(
                "open failure must age from the on-disk stamp {bumped:?}, not prev {prev:?}, got {other:?}"
            ),
        }
    }

    #[test]
    fn probe_failure_is_live_when_current_dir_is_elsewhere() {
        let tree = tempfile::tempdir().expect("tree");
        let elsewhere = tempfile::tempdir().expect("elsewhere");
        assert!(
            worktree_has_live_cwd_from(tree.path(), Some(elsewhere.path()), Err(())),
            "probe failure must keep the tree"
        );
        assert!(
            !worktree_has_live_cwd_from(tree.path(), Some(elsewhere.path()), Ok(&[])),
            "successful empty scan is not live"
        );
    }

    struct StopChild(std::process::Child);

    impl Drop for StopChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn idle_in(dir: &Path) -> std::process::Command {
        #[cfg(windows)]
        let mut cmd = {
            let mut program = PathBuf::from("ping");
            if let Some(root) = std::env::var_os("SystemRoot") {
                let wow = Path::new(&root).join("SysWOW64").join("ping.exe");
                if wow.is_file() {
                    program = wow;
                }
            }
            let mut cmd = std::process::Command::new(program);
            cmd.args(["-n", "30", "127.0.0.1"]);
            cmd
        };
        #[cfg(not(windows))]
        let mut cmd = {
            let mut cmd = std::process::Command::new("sleep");
            cmd.arg("30");
            cmd
        };
        cmd.current_dir(dir)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        cmd
    }

    #[test]
    fn dos_cwd_keeps_unc_and_a_long_verbatim_prefix() {
        let cases = [
            (r"\??\C:\work\", r"C:\work"),
            (r"\??\UNC\server\share\wt", r"\\server\share\wt"),
            (r"\\?\UNC\server\share\wt\", r"\\server\share\wt"),
            (r"C:\work\", r"C:\work"),
            (r"\\server\share\wt", r"\\server\share\wt"),
            (r"C:\", r"C:\"),
        ];
        for (raw, want) in cases {
            let got = super::normalize_dos_cwd(raw).unwrap_or_else(|| panic!("cwd {raw}"));
            assert_eq!(got, PathBuf::from(want), "{raw}");
        }
        let long_rest = format!(r"C:\{}", "a".repeat(300));
        let long = format!(r"\??\{long_rest}");
        let got = super::normalize_dos_cwd(&long).expect("long cwd");
        let text = got.to_string_lossy();
        assert!(
            text.starts_with(r"\\?\"),
            "a path past MAX_PATH must keep the verbatim prefix: {text}"
        );
        let unc_prefix = r"\\server\share\";
        let extra = 260usize.saturating_sub(unc_prefix.encode_utf16().count());
        let unc_rest = format!(r"server\share\{}", "c".repeat(extra));
        let unc_raw = format!(r"\??\UNC\{unc_rest}");
        let unc = super::normalize_dos_cwd(&unc_raw).expect("unc 260");
        let unc_text = unc.to_string_lossy();
        assert!(
            unc_text.starts_with(r"\\?\UNC\"),
            "a 260-character UNC cwd must keep the verbatim prefix: {unc_text}"
        );
        assert!(
            super::path_is_same_or_parent(Path::new(&long_rest), got.as_path()),
            "verbatim cwd must match the legacy worktree path"
        );
        let unc_legacy = format!(r"\\{unc_rest}");
        assert!(
            super::path_is_same_or_parent(Path::new(&unc_legacy), unc.as_path()),
            "verbatim UNC cwd must match the legacy worktree path"
        );
    }

    #[test]
    fn age_gc_keeps_another_process_cwd_then_reclaims_after_it_exits() {
        let dir = tempfile::tempdir().expect("tmp");
        let repo = sample_repo(dir.path());
        let sibling = dir.path().join("feature");
        link_worktree(&repo, &sibling, "feature");
        let mine = std::env::current_dir().expect("cwd");
        let seen = super::other_process_cwds().expect("cwd probe");
        assert!(
            seen.iter().any(|cwd| super::paths_eq(cwd, &mine)),
            "the probe must see this process, not an empty success: {seen:?} mine {mine:?}"
        );
        let mut held = StopChild(idle_in(&sibling).spawn().expect("idle child"));
        let during = super::other_process_cwds().expect("cwd probe while child runs");
        assert!(
            during
                .iter()
                .any(|cwd| super::path_is_same_or_parent(&sibling, cwd)),
            "another process cwd must be visible: {sibling:?} in {during:?}"
        );
        let cfg = opted_in(&repo, false);
        let rows = run_gc(&repo, &cfg).expect("gc while the child is inside the tree");
        let decision = rows
            .iter()
            .find(|(path, _)| super::paths_eq(path, &sibling))
            .map(|(_, decision)| decision);
        match decision {
            Some(GcDecision::Keep {
                reason: KeepReason::LiveCwd,
            }) => {}
            other => panic!("a live cwd must stay, got {other:?} rows {rows:?}"),
        }
        assert!(sibling.exists(), "live cwd must not be removed");
        let _ = held.0.kill();
        let _ = held.0.wait();
        let rows = run_gc(&repo, &cfg).expect("gc after the child exits");
        assert!(
            rows.iter()
                .any(|(_, decision)| matches!(decision, GcDecision::Reclaim { .. })),
            "the tree must be reclaimed once its cwd is gone: {rows:?}"
        );
        assert!(!sibling.exists(), "exited cwd must be removed");
    }

    #[test]
    fn git_forward_env_has_no_git_keys() {
        for key in GIT_FORWARD_ENV {
            assert!(
                !key.starts_with("GIT_"),
                "forward list must not include {key}"
            );
        }
        assert!(GIT_FORWARD_ENV.contains(&"PATH"));
        assert!(GIT_FORWARD_ENV.contains(&"HOME") || GIT_FORWARD_ENV.contains(&"USERPROFILE"));
    }
}
