//! Dest-deny predicate. Glob match, hardlink sibling, patch dests, argv tokens.

use std::ffi::OsStr;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

#[cfg(unix)]
use std::cell::{Cell, RefCell};
#[cfg(unix)]
use std::collections::HashMap;

use crate::agent_lock::{AgentLockError, load_agent_lock};
use crate::guard::{PathGuard, PathGuardError};

/// Portable dest-deny policy. Same globs on every OS.
/// Hosts hold this value. There is no process-wide default slot. Clone is cheap.
#[derive(Clone)]
pub struct DenyPolicy {
    globs: Arc<Vec<String>>,
    /// Parsed once for this glob list. A clone shares the compiled form.
    compiled: Arc<OnceLock<CompiledDenyGlobs>>,
}

impl std::fmt::Debug for DenyPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DenyPolicy")
            .field("globs", &self.globs)
            .finish()
    }
}

impl PartialEq for DenyPolicy {
    fn eq(&self, other: &Self) -> bool {
        self.globs == other.globs
    }
}

impl Eq for DenyPolicy {}

impl Default for DenyPolicy {
    fn default() -> Self {
        Self::from_arc(Arc::new(default_secret_denies()))
    }
}

impl DenyPolicy {
    pub fn new(globs: Vec<String>) -> Self {
        Self::from_arc(Arc::new(globs))
    }

    /// Intern a host-held glob list. Does not copy the strings.
    /// There is still no process-wide deny slot.
    pub fn from_arc(globs: Arc<Vec<String>>) -> Self {
        Self {
            globs,
            compiled: Arc::new(OnceLock::new()),
        }
    }

    fn compiled_globs(&self) -> &CompiledDenyGlobs {
        self.compiled
            .get_or_init(|| compile_deny_globs(&self.globs))
    }

    /// Same allocation as [`DenyPolicy::from_arc`] / clone.
    pub fn globs_arc(&self) -> Arc<Vec<String>> {
        Arc::clone(&self.globs)
    }

    /// `default_secret_denies()` plus extras. Extras never replace defaults.
    pub fn with_extra(extra: impl IntoIterator<Item = String>) -> Self {
        let mut globs = default_secret_denies();
        for g in extra {
            if !globs.iter().any(|x| x == &g) {
                globs.push(g);
            }
        }
        Self::from_arc(Arc::new(globs))
    }

    /// Defaults plus workspace `agent.lock` extras. Missing lock equals default.
    /// Extras never replace defaults. Invalid lock is [`AgentLockError`].
    pub fn from_workspace(path: impl AsRef<Path>) -> Result<Self, AgentLockError> {
        Ok(Self::with_extra(load_agent_lock(path.as_ref())?))
    }

    pub fn globs(&self) -> &[String] {
        &self.globs
    }
}

/// Why dest-deny rejected a path. Hosts branch on this; do not parse messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestDenyKind {
    /// Basename or full path matched a deny glob (raw or canonical).
    DenyGlob,
    /// Another directory entry shares this inode / NTFS file index and is denied.
    HardlinkSibling,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestDeny {
    pub kind: DestDenyKind,
    pub path: PathBuf,
    pub display: String,
    /// Matching deny glob, or the other hardlink's basename.
    pub matched: Option<String>,
}

impl DestDeny {
    /// Wording distinguishes glob vs hardlink.
    /// Hardlink must not say "matches deny glob".
    pub fn message(&self) -> String {
        match (&self.kind, self.matched.as_deref()) {
            (DestDenyKind::DenyGlob, Some(glob)) => format!(
                "path denied by sandbox profile (matches deny glob {glob}): {}",
                self.display
            ),
            (DestDenyKind::DenyGlob, None) => format!(
                "path denied by sandbox profile (matches deny glob): {}",
                self.display
            ),
            (DestDenyKind::HardlinkSibling, Some(sib)) => format!(
                "path denied by sandbox profile (hardlink of a denied name {sib}): {}",
                self.display
            ),
            (DestDenyKind::HardlinkSibling, None) => format!(
                "path denied by sandbox profile (hardlink of a denied name): {}",
                self.display
            ),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DestDenyError {
    #[error("{0}")]
    Denied(DestDeny),
    /// Argv token hit. Distinct wording from [`DestDeny::message`].
    #[error("command references path denied by sandbox profile: {token}")]
    CommandToken { token: String },
    /// PowerShell `-EncodedCommand` payload is not UTF-16LE RFC 4648.
    #[error("invalid -EncodedCommand payload (need UTF-16LE base64); child was not started")]
    EncodedCommand,
    /// PowerShell `-Command -` / `-File -` (and unique prefixes), or positional `-`, read a script from stdin.
    #[error(
        "PowerShell stdin script (-Command - or -File -) cannot be dest-denied; child was not started"
    )]
    StdinScript,
    /// Post-open hardlink hit. Distinct wording from [`DestDeny::message`].
    #[error(
        "path denied: {path} is a hardlink of a denied name; unlink extra names or do not share the inode"
    )]
    LateHardlink { path: String },
    /// Path identity changed between check and open.
    #[error("TOCTOU race detected: {path} changed between check and open")]
    Toctou { path: String },
    #[error("TOCTOU check failed: {0}")]
    ToctouStat(String),
}

/// Host composition error. Dest-deny vs PathGuard; do not parse messages.
#[derive(Debug, thiserror::Error)]
pub enum CheckDestError {
    #[error(transparent)]
    DestDeny(#[from] DestDenyError),
    #[error(transparent)]
    PathGuard(#[from] PathGuardError),
    #[error("path contains a NUL byte")]
    Nul,
    /// Fifo, socket, or device. `/dev/null` and Windows `NUL` are not
    /// this error. They stay allowed.
    #[error("refuse special file ({kind}): {path}")]
    SpecialFile { path: String, kind: &'static str },
    /// Read helper only. [`check_dest`] still allows directories.
    #[error("refuse directory read: {path}")]
    Directory { path: String },
    #[error("open failed: {0}")]
    Io(String),
    #[error("command argument is not valid UTF-8")]
    NonUtf8,
}

impl std::fmt::Display for DestDeny {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

/// Classify one dest. Glob vs hardlink only. Does not jail `..`.
pub fn classify_dest(path: &Path, policy: &DenyPolicy) -> Option<DestDenyKind> {
    classify_dest_hit(path, policy).map(|hit| hit.kind)
}

struct DestDenyHit {
    kind: DestDenyKind,
    matched: Option<String>,
}

fn classify_dest_hit(path: &Path, policy: &DenyPolicy) -> Option<DestDenyHit> {
    classify_dest_hit_root(path, policy, None)
}

/// A directory named `.env` is denied as that directory. Seatbelt then
/// applies the deny to everything inside it. Match those children here
/// so `why` does not call them allowed. Stop at the workspace root so a
/// parent directory outside the workspace cannot deny the whole tree.
fn ancestor_deny_glob(path: &Path, policy: &DenyPolicy, root: Option<&Path>) -> Option<String> {
    let mut cursor = path.parent();
    while let Some(dir) = cursor {
        if dir.as_os_str().is_empty() {
            break;
        }
        if dir.is_absolute()
            && let Some(root) = root
            && !ancestor_inside_workspace(dir, root)
        {
            break;
        }
        if let Some(glob) = cached_deny_glob(policy, &path_as_glob(dir), root) {
            return Some(glob);
        }
        let next = dir.parent();
        if next == Some(dir) {
            break;
        }
        cursor = next;
    }
    None
}

fn ancestor_inside_workspace(dir: &Path, root: &Path) -> bool {
    let dir_s = normalize_glob_text(&path_as_glob(dir));
    for spelling in firmlink_spellings(root) {
        let root_s = normalize_glob_text(&path_as_glob(&spelling))
            .trim_end_matches('/')
            .to_string();
        if root_s.is_empty() {
            continue;
        }
        let prefix = format!("{root_s}/");
        if dir_s.starts_with(&prefix) {
            return true;
        }
    }
    false
}

fn classify_dest_hit_root(
    path: &Path,
    policy: &DenyPolicy,
    root: Option<&Path>,
) -> Option<DestDenyHit> {
    if let Some(glob) = cached_deny_glob(policy, &path_as_glob(path), root) {
        return Some(DestDenyHit {
            kind: DestDenyKind::DenyGlob,
            matched: Some(glob),
        });
    }

    let canon = std::fs::canonicalize(path).ok();
    if let Some(canon) = &canon
        && let Some(glob) = cached_deny_glob(policy, &path_as_glob(canon), root)
    {
        return Some(DestDenyHit {
            kind: DestDenyKind::DenyGlob,
            matched: Some(glob),
        });
    }
    if let Some(glob) = ancestor_deny_glob(path, policy, root) {
        return Some(DestDenyHit {
            kind: DestDenyKind::DenyGlob,
            matched: Some(glob),
        });
    }
    if let Some(canon) = &canon
        && let Some(glob) = ancestor_deny_glob(canon, policy, root)
    {
        return Some(DestDenyHit {
            kind: DestDenyKind::DenyGlob,
            matched: Some(glob),
        });
    }
    match hardlink_sibling_hit(path, canon.as_deref(), policy, root) {
        HardlinkHit::Denied { sibling } => Some(DestDenyHit {
            kind: DestDenyKind::HardlinkSibling,
            matched: sibling,
        }),
        HardlinkHit::Allowed => None,
    }
}

pub(crate) fn dest_deny_at(
    classified: &Path,
    display: String,
    policy: &DenyPolicy,
) -> Option<DestDeny> {
    dest_deny_at_root(classified, display, policy, None)
}

pub(crate) fn dest_deny_at_root(
    classified: &Path,
    display: String,
    policy: &DenyPolicy,
    root: Option<&Path>,
) -> Option<DestDeny> {
    classify_dest_hit_root(classified, policy, root).map(|hit| DestDeny {
        kind: hit.kind,
        path: classified.to_path_buf(),
        display,
        matched: hit.matched,
    })
}

/// Walk-only filter. `hardlink_sibling_hit` is unchanged.
///
/// Drops `HardlinkSibling` only when name enumeration succeeded, the
/// index located every link, every located path is a loose object, and
/// none matches a deny glob. A short list, a failed listing, and a
/// deny basename stay.
pub(crate) fn dest_deny_for_walk(
    classified: &Path,
    display: String,
    policy: &DenyPolicy,
    root: Option<&Path>,
    index: &LooseObjectIndex,
) -> Option<DestDeny> {
    let deny = dest_deny_at_root(classified, display, policy, root)?;
    if deny.kind != DestDenyKind::HardlinkSibling || deny.matched.is_some() {
        return Some(deny);
    }
    if index.truncated || loose_name_enum_failed(classified) || !is_loose_object_path(classified) {
        return Some(deny);
    }
    let Some((dev, ino, nlink)) = loose_entry_id(classified) else {
        return Some(deny);
    };
    if nlink <= 1 || ino == 0 {
        return Some(deny);
    }
    let mut paths: Vec<PathBuf> = index
        .entries
        .iter()
        .filter(|entry| entry.dev == dev && entry.ino == ino)
        .map(|entry| entry.path.clone())
        .collect();
    if !paths.iter().any(|path| path == classified) {
        paths.push(classified.to_path_buf());
    }
    if loose_object_union_is_complete(&paths, nlink, policy, root) {
        None
    } else {
        Some(deny)
    }
}

fn is_ascii_hex(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// `objects/<two hex>/<38 or 62 hex>`, regular file. No git binary.
pub(crate) fn is_loose_object_path(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    if (name.len() != 38 && name.len() != 62) || !is_ascii_hex(name) {
        return false;
    }
    let Some(parent) = path.parent() else {
        return false;
    };
    let Some(shard) = parent.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    if shard.len() != 2 || !is_ascii_hex(shard) {
        return false;
    }
    let Some(objects) = parent.parent() else {
        return false;
    };
    let Some(objects_name) = objects.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    if !objects_name.eq_ignore_ascii_case("objects") {
        return false;
    }
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_file())
}

fn loose_path_key(path: &Path) -> PathBuf {
    dunce::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn loose_object_union_is_complete(
    paths: &[PathBuf],
    nlink: u64,
    policy: &DenyPolicy,
    root: Option<&Path>,
) -> bool {
    if nlink <= 1 {
        return false;
    }
    let mut keys = Vec::with_capacity(paths.len());
    for path in paths {
        if !is_loose_object_path(path) {
            return false;
        }
        if denied_basename_rank(policy.globs(), path, root).is_some() {
            return false;
        }
        keys.push(loose_path_key(path));
    }
    keys.sort();
    keys.dedup();
    (keys.len() as u64) >= nlink
}

fn loose_name_enum_failed(path: &Path) -> bool {
    #[cfg(unix)]
    {
        match path.parent() {
            Some(parent) => std::fs::read_dir(parent).is_err(),
            None => true,
        }
    }
    #[cfg(windows)]
    {
        win_path_by_handle(path).is_err() || win_hardlink_names(path).is_err()
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        true
    }
}

/// 128-bit id from `FileIdInfo`. Used when the directory listing is class 60.
#[cfg(windows)]
pub(crate) fn loose_entry_id_extd(path: &Path) -> Option<(u64, u128)> {
    use std::os::windows::ffi::OsStrExt;
    type Handle = *mut core::ffi::c_void;
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const FILE_SHARE_READ: u32 = 0x0001;
    const FILE_SHARE_WRITE: u32 = 0x0002;
    const FILE_SHARE_DELETE: u32 = 0x0004;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_ID_INFO: i32 = 18;
    const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
    #[repr(C)]
    struct FileIdInfo {
        volume: u64,
        file_id: [u8; 16],
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            security: *mut core::ffi::c_void,
            disposition: u32,
            flags: u32,
            template: Handle,
        ) -> Handle;
        fn CloseHandle(handle: Handle) -> i32;
        fn GetFileInformationByHandleEx(
            file: Handle,
            class: i32,
            buffer: *mut core::ffi::c_void,
            size: u32,
        ) -> i32;
    }
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            core::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            core::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return None;
    }
    let mut info = std::mem::MaybeUninit::<FileIdInfo>::uninit();
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FILE_ID_INFO,
            info.as_mut_ptr().cast(),
            std::mem::size_of::<FileIdInfo>() as u32,
        )
    };
    unsafe { CloseHandle(handle) };
    if ok == 0 {
        return None;
    }
    let info = unsafe { info.assume_init() };
    Some((info.volume, u128::from_le_bytes(info.file_id)))
}

pub(crate) fn loose_entry_id(path: &Path) -> Option<(u64, u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::symlink_metadata(path).ok()?;
        if !meta.file_type().is_file() {
            return None;
        }
        Some((meta.dev(), meta.ino(), meta.nlink()))
    }
    #[cfg(windows)]
    {
        let meta = std::fs::symlink_metadata(path).ok()?;
        if !meta.is_file() {
            return None;
        }
        let info = win_path_by_handle(path).ok()?;
        Some((u64::from(info.volume), info.index, u64::from(info.nlink)))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        None
    }
}

#[derive(Clone)]
struct LooseObjectEntry {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

/// Same-id names under object shards the host already passed.
#[derive(Clone)]
pub(crate) struct LooseObjectIndex {
    truncated: bool,
    entries: Vec<LooseObjectEntry>,
}

pub(crate) fn loose_object_index(roots: &[impl AsRef<Path>], limit: usize) -> LooseObjectIndex {
    let mut shards = Vec::new();
    let mut examined = 0usize;
    let mut truncated = false;
    for root in roots {
        if !push_object_shards(root.as_ref(), &mut shards, &mut examined, limit) {
            truncated = true;
            break;
        }
    }
    let mut entries = Vec::new();
    if !truncated {
        for shard in &shards {
            let rd = match std::fs::read_dir(shard) {
                Ok(rd) => rd,
                Err(_) => continue,
            };
            for ent in rd {
                if examined >= limit {
                    truncated = true;
                    break;
                }
                examined += 1;
                let Ok(ent) = ent else {
                    continue;
                };
                let path = ent.path();
                let Some((dev, ino, _)) = loose_entry_id(&path) else {
                    continue;
                };
                if ino == 0 {
                    continue;
                }
                entries.push(LooseObjectEntry { path, dev, ino });
            }
            if truncated {
                break;
            }
        }
    }
    LooseObjectIndex { truncated, entries }
}

fn push_object_shards(
    root: &Path,
    out: &mut Vec<PathBuf>,
    examined: &mut usize,
    limit: usize,
) -> bool {
    if let Some(name) = root.file_name().and_then(|name| name.to_str())
        && name.len() == 2
        && is_ascii_hex(name)
        && root
            .parent()
            .and_then(|parent| parent.file_name())
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case("objects"))
        && !out.iter().any(|seen| seen == root)
    {
        out.push(root.to_path_buf());
    }
    let mut candidates = vec![root.join("objects"), root.join(".git").join("objects")];
    if root
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("objects"))
    {
        candidates.push(root.to_path_buf());
    }
    for objects in candidates {
        if *examined >= limit {
            return false;
        }
        let rd = match std::fs::read_dir(&objects) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        for ent in rd {
            if *examined >= limit {
                return false;
            }
            *examined += 1;
            let Ok(ent) = ent else {
                continue;
            };
            let text = ent.file_name();
            let text = text.to_string_lossy();
            if text.len() == 2 && is_ascii_hex(&text) {
                let path = ent.path();
                if !out.iter().any(|seen| seen == &path) {
                    out.push(path);
                }
            }
        }
    }
    true
}

fn cached_deny_glob(policy: &DenyPolicy, path: &str, root: Option<&Path>) -> Option<String> {
    deny_glob_name(first_compiled_under(policy.compiled_globs(), path, root))
}

/// Glob-name dest-deny only. No canonicalize and no hardlink sibling
/// scan. Cache trees use this so rustc artifacts are not O(n^2)
/// readdir'd. Plants `**/.env` names, not every `target/debug/deps`
/// inode.
pub(crate) fn dest_deny_glob_only(
    classified: &Path,
    display: String,
    policy: &DenyPolicy,
) -> Option<DestDeny> {
    // The policy compiles each glob once. A library tree is tens of
    // thousands of files, and parsing plus splitting on every file holds
    // the parent for most of a minute.
    cached_deny_glob(policy, &path_as_glob(classified), None).map(|glob| DestDeny {
        kind: DestDenyKind::DenyGlob,
        path: classified.to_path_buf(),
        display,
        matched: Some(glob),
    })
}

pub fn is_path_denied(path: &Path, policy: &DenyPolicy) -> bool {
    classify_dest(path, policy).is_some()
}

pub fn dest_deny_message(path: &Path, display: &str, policy: &DenyPolicy) -> Option<String> {
    dest_deny_at(path, display.to_owned(), policy).map(|d| d.message())
}

/// Dest-deny raw; if `guard` is `Some`, PathGuard; dest-deny resolved.
///
/// `guard: None` dest-denies raw and, if the path exists, dest-denies the
/// cwd-joined canonicalize. Does not treat cwd as a workspace root.
/// Rejects a NUL byte and an existing fifo, socket, or device. Does not peel.
/// Does not refuse directories (write dests). See [`open_verified_read`].
///
/// On Windows, `CON`, `PRN`, `AUX`, `NUL`, `COM1` through `COM9`, `LPT1`
/// through `LPT9`, `CONIN$`, and `CONOUT$` are devices. That includes the
/// `\\.\` and `\\?\` device forms (`\\.\NUL`, `\\?\CON`) and a normal path
/// whose final component is one of those names. Trailing spaces, dots, and
/// a trailing colon still count (`NUL.`, `CON:`), as do `::` and a colon
/// with spaces before a second colon (`CON::`, `CON: :`). `CON:::` does not.
/// `NUL` stays allowed.
/// That is the null-device grant, the same way `/dev/null` stays allowed.
/// [`crate::explain`] reports `allowed`. The other names are
/// [`CheckDestError::SpecialFile`]. A suffixed name such as `NUL.txt` stays
/// an ordinary path. An extended `\\?\` or `\\.\` path that continues with
/// a drive or UNC prefix is a literal path, not that device.
pub fn check_dest(
    path: &str,
    policy: &DenyPolicy,
    guard: Option<&PathGuard>,
) -> Result<PathBuf, CheckDestError> {
    check_dest_rooted(path, policy, guard, None)
}

fn check_dest_rooted(
    path: &str,
    policy: &DenyPolicy,
    guard: Option<&PathGuard>,
    workspace: Option<&Path>,
) -> Result<PathBuf, CheckDestError> {
    if path.contains('\0') {
        return Err(CheckDestError::Nul);
    }
    let raw = Path::new(path);
    let glob_root = workspace.or_else(|| guard.map(|g| g.canon_root()));
    if let Some(deny) = dest_deny_at_root(raw, path.to_owned(), policy, glob_root) {
        return Err(CheckDestError::DestDeny(DestDenyError::Denied(deny)));
    }

    // Before the workspace guard, so `why` agrees with `run`.
    // `/dev/null` and Windows `NUL` stay allowed. Other devices are
    // special files, not "path escapes workspace".
    #[cfg(unix)]
    if is_null_device(raw) {
        return Ok(raw.to_path_buf());
    }
    #[cfg(windows)]
    if let Some(kind) = windows_device_kind(path) {
        return match kind {
            WinDev::Null => Ok(raw.to_path_buf()),
            WinDev::Other => Err(CheckDestError::SpecialFile {
                path: path.to_owned(),
                kind: "device",
            }),
        };
    }

    let resolved = match guard {
        Some(g) => match g.check(raw) {
            Ok(checked) => checked,
            Err(err) => {
                reject_special_file(raw)?;
                return Err(err.into());
            }
        },
        None => {
            let joined = if raw.is_absolute() {
                raw.to_path_buf()
            } else {
                match std::env::current_dir() {
                    Ok(cwd) => cwd.join(raw),
                    Err(_) => raw.to_path_buf(),
                }
            };
            if joined.exists() {
                std::fs::canonicalize(&joined).unwrap_or(joined)
            } else {
                joined
            }
        }
    };

    if let Some(deny) = dest_deny_at_root(&resolved, path.to_owned(), policy, glob_root) {
        return Err(CheckDestError::DestDeny(DestDenyError::Denied(deny)));
    }
    reject_special_file(&resolved)?;
    Ok(resolved)
}

/// `check_dest`, refuse directories, open for read, then [`verify_post_open`].
pub fn open_verified_read(
    path: &str,
    policy: &DenyPolicy,
    guard: Option<&PathGuard>,
) -> Result<File, CheckDestError> {
    let resolved = check_dest(path, policy, guard)?;
    refuse_directory(&resolved)?;
    let file = File::open(&resolved).map_err(|e| CheckDestError::Io(e.to_string()))?;
    if file.metadata().map(|m| m.is_dir()).unwrap_or(false) {
        return Err(directory_read_error(&resolved));
    }
    verify_post_open(&resolved, &file, policy)?;
    Ok(file)
}

fn refuse_directory(path: &Path) -> Result<(), CheckDestError> {
    let Ok(meta) = std::fs::metadata(path) else {
        return Ok(());
    };
    if meta.is_dir() {
        return Err(directory_read_error(path));
    }
    Ok(())
}

fn directory_read_error(path: &Path) -> CheckDestError {
    CheckDestError::Directory {
        path: path.display().to_string(),
    }
}

/// The process null device, and only when it is still a character device.
/// A symlink to a regular file is not this device.
#[cfg(unix)]
pub(crate) fn is_null_device(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.file_type().is_char_device() {
        return false;
    }
    let Ok(null_meta) = std::fs::metadata("/dev/null") else {
        return false;
    };
    null_meta.file_type().is_char_device() && meta.rdev() == null_meta.rdev()
}

fn reject_special_file(path: &Path) -> Result<(), CheckDestError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        let Ok(meta) = std::fs::metadata(path) else {
            return Ok(());
        };
        let ft = meta.file_type();
        let kind = if ft.is_fifo() {
            Some("fifo")
        } else if ft.is_socket() {
            Some("socket")
        } else if ft.is_char_device() || ft.is_block_device() {
            Some("device")
        } else {
            None
        };
        if let Some(kind) = kind {
            if kind == "device" && is_null_device(path) {
                return Ok(());
            }
            return Err(CheckDestError::SpecialFile {
                path: path.display().to_string(),
                kind,
            });
        }
    }
    #[cfg(windows)]
    {
        if let Some(text) = path.to_str()
            && windows_device_kind(text) == Some(WinDev::Other)
        {
            return Err(CheckDestError::SpecialFile {
                path: path.display().to_string(),
                kind: "device",
            });
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
    }
    Ok(())
}

/// `NUL` is the null-device grant. The other names are devices.
/// `\\?\C:\dir\NUL` is a literal file. `\\?\NUL` is the device.
#[cfg(windows)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum WinDev {
    Null,
    Other,
}

/// `true` when opening `path` would hit a Windows reserved device
/// (`NUL`, `CON`, `PRN`, `AUX`, `COM1` through `COM9`, `LPT1` through
/// `LPT9`, `CONIN$`, `CONOUT$`) instead of a regular file.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn is_reserved_windows_device(path: &Path) -> bool {
    #[cfg(windows)]
    {
        windows_device_kind(&path.to_string_lossy()).is_some()
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

/// File grants also refuse `NUL.txt`. Dest-deny still treats that name
/// as an ordinary path. The stem is the final component before the
/// first `.`, after trailing spaces and dots. `notes.NUL` is not a
/// device. `\\?\C:\dir\NUL` stays a literal file.
pub(crate) fn is_reserved_grant_device(path: &Path) -> bool {
    #[cfg(windows)]
    {
        if is_reserved_windows_device(path) {
            return true;
        }
        let text = path.to_string_lossy();
        if device_namespace_body(&text).is_some() {
            return false;
        }
        let component = text.rsplit(['\\', '/']).next().unwrap_or(text.as_ref());
        let trimmed = component.trim_end_matches([' ', '.']);
        let stem = trimmed.split('.').next().unwrap_or(trimmed);
        let stem = stem.trim_end_matches([' ', '.']);
        classify_reserved(stem).is_some()
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

#[cfg(windows)]
fn windows_device_kind(text: &str) -> Option<WinDev> {
    if let Some(rest) = device_namespace_body(text) {
        let rest = rest.trim_end_matches(['\\', '/']);
        if rest.contains('\\') || rest.contains('/') {
            return None;
        }
        return reserved_device_name(rest);
    }
    let component = text.rsplit(['\\', '/']).next().unwrap_or(text);
    reserved_device_name(component).or_else(|| reserved_two_colons(component))
}

/// Body after `\\.\`, `\\?\`, `//./`, or `//?/`.
#[cfg(windows)]
fn device_namespace_body(text: &str) -> Option<&str> {
    let bytes = text.as_bytes();
    if bytes.len() < 4 {
        return None;
    }
    let sep = bytes[0];
    if (sep != b'\\' && sep != b'/') || bytes[1] != sep || bytes[3] != sep {
        return None;
    }
    let mark = bytes[2].to_ascii_lowercase();
    if mark != b'.' && mark != b'?' {
        return None;
    }
    Some(&text[4..])
}

#[cfg(windows)]
fn reserved_device_name(component: &str) -> Option<WinDev> {
    let trimmed = component.trim_end_matches([' ', '.']);
    let name = match trimmed.strip_suffix(':') {
        Some(head) => {
            let head = head.trim_end_matches([' ', '.']);
            if head.is_empty() || head.contains(':') || head.contains('.') {
                trimmed
            } else {
                head
            }
        }
        None => trimmed,
    };
    classify_reserved(name)
}

/// `CON::` and `CON: :` still open the console. One `strip_suffix(':')`
/// leaves the other colon, and `run` joins the token onto the workspace
/// before this check, so the final component is the spelling the child opens.
/// `CON:::` and a trailing space or dot after `::` stay ordinary.
/// Device-namespace paths do not use this rule (`\\.\CON::` is not the console).
#[cfg(windows)]
fn reserved_two_colons(component: &str) -> Option<WinDev> {
    if let Some(head) = component.strip_suffix("::") {
        if head.is_empty() || head.ends_with([' ', '.', ':']) {
            return None;
        }
        return classify_reserved(head);
    }
    let bytes = component.as_bytes();
    let mut i = bytes.len();
    if i == 0 || bytes[i - 1] != b':' {
        return None;
    }
    i -= 1;
    if i == 0 || bytes[i - 1] != b' ' {
        return None;
    }
    while i > 0 && bytes[i - 1] == b' ' {
        i -= 1;
    }
    if i == 0 || bytes[i - 1] != b':' {
        return None;
    }
    i -= 1;
    while i > 0 && bytes[i - 1] == b' ' {
        i -= 1;
    }
    classify_reserved(&component[..i])
}

#[cfg(windows)]
fn classify_reserved(name: &str) -> Option<WinDev> {
    if name.is_empty() || name.contains('.') || name.contains(':') || name.contains(' ') {
        return None;
    }
    match name.to_ascii_uppercase().as_str() {
        "NUL" => Some(WinDev::Null),
        "CON" | "PRN" | "AUX" | "CONIN$" | "CONOUT$" => Some(WinDev::Other),
        other => {
            let rest = other
                .strip_prefix("COM")
                .or_else(|| other.strip_prefix("LPT"))?;
            match rest.as_bytes() {
                [digit] if (b'1'..=b'9').contains(digit) => Some(WinDev::Other),
                _ => None,
            }
        }
    }
}

/// Unix inode/dev; Windows file index + volume serial.
/// Re-runs hardlink dest-deny when nlink / nNumberOfLinks > 1.
pub fn verify_post_open(path: &Path, fd: &File, policy: &DenyPolicy) -> Result<(), DestDenyError> {
    #[cfg(unix)]
    {
        verify_post_open_unix(path, fd, policy)
    }
    #[cfg(windows)]
    {
        verify_post_open_windows(path, fd, policy)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, fd, policy);
        Ok(())
    }
}

#[cfg(unix)]
fn verify_post_open_unix(path: &Path, fd: &File, policy: &DenyPolicy) -> Result<(), DestDenyError> {
    use std::os::unix::fs::MetadataExt;

    let path_meta = std::fs::symlink_metadata(path)
        .map_err(|e| DestDenyError::ToctouStat(format!("cannot stat {}: {e}", path.display())))?;
    let fd_meta = fd
        .metadata()
        .map_err(|e| DestDenyError::ToctouStat(format!("cannot fstat fd: {e}")))?;
    if path_meta.ino() != fd_meta.ino() || path_meta.dev() != fd_meta.dev() {
        return Err(DestDenyError::Toctou {
            path: path.display().to_string(),
        });
    }
    if fd_meta.nlink() > 1 {
        let canon = std::fs::canonicalize(path).ok();
        if hardlink_sibling_denied(path, canon.as_deref(), policy) {
            return Err(DestDenyError::LateHardlink {
                path: path.display().to_string(),
            });
        }
    }
    Ok(())
}

#[cfg(windows)]
fn verify_post_open_windows(
    path: &Path,
    fd: &File,
    policy: &DenyPolicy,
) -> Result<(), DestDenyError> {
    use std::os::windows::io::AsRawHandle;

    let path_info = win_path_by_handle(path)
        .map_err(|e| DestDenyError::ToctouStat(format!("cannot stat {}: {e}", path.display())))?;
    let fd_info = win_handle_info(fd.as_raw_handle())
        .map_err(|e| DestDenyError::ToctouStat(format!("cannot fstat fd: {e}")))?;
    if path_info.index != fd_info.index || path_info.volume != fd_info.volume {
        return Err(DestDenyError::Toctou {
            path: path.display().to_string(),
        });
    }
    if fd_info.nlink > 1 {
        let canon = std::fs::canonicalize(path).ok();
        if hardlink_sibling_denied(path, canon.as_deref(), policy) {
            return Err(DestDenyError::LateHardlink {
                path: path.display().to_string(),
            });
        }
    }
    Ok(())
}

/// Refuse if any host-extracted dest is a secret glob or hardlink sibling.
///
/// Does not check out-of-tree. Hosts then run PathGuard on the same dests.
pub fn deny_patch_dests(
    dests: &[impl AsRef<Path>],
    policy: &DenyPolicy,
) -> Result<(), DestDenyError> {
    for dest in dests {
        let dest = dest.as_ref();
        if let Some(deny) = dest_deny_at(dest, dest.display().to_string(), policy) {
            return Err(DestDenyError::Denied(deny));
        }
    }
    Ok(())
}

/// Like [`deny_patch_dests`], with a host-chosen display string per dest.
pub fn deny_patch_dests_with_display(
    dests: &[(&Path, &str)],
    policy: &DenyPolicy,
) -> Result<(), DestDenyError> {
    for (dest, display) in dests {
        if let Some(deny) = dest_deny_at(dest, (*display).to_owned(), policy) {
            return Err(DestDenyError::Denied(deny));
        }
    }
    Ok(())
}

/// The command-string scan, given a workspace root, agrees with
/// [`check_command_argv`] on cmd caret normalization, PowerShell
/// `-EncodedCommand` (including an invalid payload), `pwsh -File -` and
/// `-Command -`, a Windows 8.3 short name, and a hardlink of a denied name.
/// Bash `$'...'` and `$"..."` are peeled before that check, including a
/// `\xNN` byte inside the quoted word. A base64 argument or a chr
/// argument whose decoded bytes are a secret dest is denied. Node
/// `String.fromCharCode`, `Buffer.from` with a base64 argument, Ruby
/// `Integer#chr`, and Perl `chr` are denied the same way. A quoted
/// secret path stays denied when that call has another argument. A visible
/// `'...' + '...'` join stays allowed.
pub fn reject_command_secret_path_tokens(
    command: &str,
    root: &Path,
    policy: &DenyPolicy,
) -> Result<(), CheckDestError> {
    check_command_dests(command, root, policy)
}

/// Join a relative dest to `root`. Absolute dests stay as given.
pub fn dest_under_root(root: &Path, path: &str) -> PathBuf {
    let p = Path::new(path);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        root.join(p)
    }
}

/// Whether `token` is a filesystem dest before [`dest_under_root`].
///
/// `http://` and `https://` are not dests. A colon token is a dest only
/// for bare `X:`, a `\` or `/`, or an absolute path. `file://` stays a path.
pub(crate) fn is_filesystem_dest(token: &str) -> bool {
    if is_http_url(token) {
        return false;
    }
    if is_bare_drive(token) {
        return true;
    }
    if token.contains(['\\', '/']) || Path::new(token).is_absolute() {
        return true;
    }
    if token.contains(':') {
        return false;
    }
    true
}

fn is_http_url(token: &str) -> bool {
    starts_with_ascii_ignore(token, "https://") || starts_with_ascii_ignore(token, "http://")
}

fn starts_with_ascii_ignore(token: &str, prefix: &str) -> bool {
    token
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

fn is_bare_drive(token: &str) -> bool {
    let bytes = token.as_bytes();
    bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Script body after a shell `-c` cluster (`-c`, `-lc`, `-ic`) or `-cBODY`.
///
/// Cluster letters are the usual bash short options that combine with
/// `-c`. A long word such as `-color` is not a cluster.
fn shell_c_body<'a>(token: &'a str, next: Option<&'a str>) -> Option<&'a str> {
    let rest = token.strip_prefix('-')?;
    if rest.starts_with('-') {
        return None;
    }
    if is_shell_c_cluster(rest) {
        return next;
    }
    let c_at = rest.find('c')?;
    let prefix = rest.get(..=c_at)?;
    if !is_shell_c_cluster(prefix) {
        return None;
    }
    let after = rest.get(c_at + 1..)?;
    if after.is_empty() {
        return next;
    }
    Some(after)
}

fn is_shell_c_cluster(rest: &str) -> bool {
    let len = rest.len();
    // `-cwa` is pwsh -CommandWithArgs, not a bash short-option cluster.
    if rest.eq_ignore_ascii_case("cwa") {
        return false;
    }
    (1..=4).contains(&len) && rest.contains('c') && rest.chars().all(|ch| ch.is_ascii_alphabetic())
}

/// Dest-deny each raw argv dest under `root`.
///
/// Empty and flag-looking tokens are skipped. A shell `-c` token, including
/// short-option clusters that contain `c` (`-lc`, `-ic`, `-lic`, `-cl`)
/// and an attached `-cBODY`, dest-denies paths inside the script body
/// via [`check_command_dests`]. When that body (or any peeled command
/// string) contains an `env`/`env.exe` token, dest-denies the following
/// tokens with the same env-flag dest check used for argv0 env.
/// When argv0 is `env`/`env.exe`, dest-denies the operand of
/// `-S`/`--split-string` via [`check_command_dests`], then leftover
/// tokens in that string as env flags (`--file=`, `-f`, `NAME=value`).
/// An `env`/`env.exe` token in any argv slot is walked the same way, so
/// a prefix that is not `timeout`/`nohup`/`nice`/`time`/`stdbuf` cannot
/// hide `-S`/`--file`. A nested `env` operand (or `env -- env …`) is
/// walked the same way.
/// `cmd /c` and `powershell -Command` / `-EncodedCommand` bodies are
/// dest-denied as command strings. After `cmd` / `pwsh`, remaining
/// argv is walked so `/s` / `-NoProfile` cannot hide `/c`,
/// `-EncodedCommand`, `-EncodedArguments`, or `-File`. Unique prefixes
/// (`-en`, `-comma`, `-cwa`) match. A second leading `-`/`/` is stripped
/// (`--Command`, `--EncodedCommand`, `--File`). `-File` / `-f` / `/File`
/// (and `-File:…`) dest-deny the script path. `pwsh -Command -`,
/// `pwsh -File -` (including `--switch` and unique prefixes), and
/// positional `pwsh -` / `powershell -` are
/// [`DestDenyError::StdinScript`]: dest-deny does not read host stdin.
/// `cmd /c -` is unchanged. Those bodies are also peeled
/// inside a shell `-c` string. Generic `/c`, `-Command`, `-EncodedCommand`,
/// `-cwa`, or `-File` on another argv0 is not.
/// Dest-denies argv `-f`/`--file` (including attached `--file=.env`) via
/// [`check_dest`]. Also dest-denies the suffix after `=` on any `--*` /
/// `-*=` token (`tool --config=.env`). A GNU glued short dest (`-a.env`,
/// `-D.env`, `-C.env`, clustered `-la.env`) dest-denies the remainder
/// after an ASCII-letter cluster when that remainder starts with `.`
/// `/` or `~`. `-areadme.md` and `-color` stay allowed. `--color=always`
/// and `--jobs=4` stay allowed when the suffix is not a dest-deny name.
/// A non-flag shell assignment dest-denies the value when that value is
/// a filesystem dest. The left side is `NAME`, `NAME+`,
/// `NAME[subscript]`, or `NAME[subscript]+`. A comparison (`==`, `!=`,
/// `<=`, `>=`) stays allowed inside `cmd /c` and `/k`, including when
/// the value is `.env`, `e:`, or `id_rsa`. `echo` of that comparison
/// stays allowed. `env -S` does not split `==`, so `r==sub/.env` stays
/// allowed. A comparison returns without reading the value, so
/// `if r!=C:\outside\.env` and `if r!=..\outside` stay allowed, and
/// the colon suffix of a comparison is not pushed. An assignment
/// classifies only the value, so `FOO=https://example.com/.env` stays
/// allowed and `FOO=C:\outside\.env` stays denied. `FOO=HEAD:.env`
/// checks that value's colon suffix. `set` is still an
/// assignment,
/// including a bang or a caret in the name and including `set D!=e:`.
/// `set E!=.env::$DATA` and `set FOO!=HEAD:.env` are denied. `set E!=C:.env`
/// stays drive-relative. A non-set comparison such as `r!=.env` is not
/// that assignment.
/// A `cmd` `/c` or `/k`
/// body removes carets the way cmd does, including a caret in the name
/// or the value, and drops a `!` that is not the last character of a
/// `set` name, before that same check. `F^OO=.env`, `^^.env`, and
/// `FO!O=.env` are that form. A Python comparison is not.
/// `http://` and `https://` are not dests. `file://` stays a path.
/// A colon token is a drive dest only for bare `X:`, or when it
/// contains `\` or `/`, or when it is absolute. `a:b`, `C:foo`, and
/// `foo:bar` are not dests. A non-`http` token whose text before the
/// last colon is not one drive letter still checks that suffix, so
/// `git show HEAD:.env` matches `**/.env`. A flag value and an
/// assignment value use that same suffix check, so `--file=HEAD:.env`,
/// `--config=C:foo:.env`, and `FOO=HEAD:.env` match `**/.env`.
/// `FOO=C:.env` keeps the drive letter. A non-http colon token that
/// is not drive-relative and not already a filesystem dest still
/// dest-denies the text before the first colon when that text matches
/// a secret glob, so `.env::$DATA` and `.env:` match `**/.env`.
/// `COM1:9600`, `..:leaf`, `C:.env`, `C:foo`, `fix:bug`, and
/// `https://example.com/.env` stay allowed. `e:` and
/// `C:foo\bar` stay outside the
/// workspace. Absolute `C:\outside` stays on dest-deny only, so a
/// non-secret absolute path stays allowed and `C:\outside\.env` stays
/// denied. Does not dest-deny a flattened join of all argv. Does not
/// dest-deny a following separate token unless that token is already a
/// raw dest.
/// A relative token that is a symlink out of the workspace is refused,
/// the same way `why` refuses it. Absolute tokens stay on dest-deny
/// only, so `/bin/cat` and `/etc/passwd` are unchanged.
/// A quoted secret path stays denied when that call has another argument
/// (`open('.env','r')`, `readFileSync('.env','utf8')`, `File.read('.env', 100)`).
/// Node `String.fromCharCode`, `Buffer.from` with a base64 argument, Ruby
/// `Integer#chr`, and Perl `chr` are denied the same way as Python `chr`
/// and `base64`. `node`, `ruby`, `perl`, and `bun` `-e` bodies, including
/// an attached `-eBODY`, are scanned like a shell `-c` body. `grep -e`
/// and `sed -e` are not scripts.
pub fn check_command_argv(
    cmd: &[impl AsRef<str>],
    root: &Path,
    policy: &DenyPolicy,
) -> Result<(), CheckDestError> {
    let guard = workspace_guard(root);
    for (i, token) in cmd.iter().enumerate() {
        let token = token.as_ref();
        // A cmd, PowerShell, or shell `-c` body is one argv slot. The
        // parsers below peel it. Joining that slot as a path turns
        // `curl https://example.com/.env` into a workspace `.env`.
        if !argv_slot_is_parsed_script(cmd, i) {
            check_argv_token(token, root, policy, guard.as_ref())?;
        }
        if let Some(body) = shell_c_body(token, cmd.get(i + 1).map(|s| s.as_ref())) {
            check_command_dests(body, root, policy)?;
        }
        if let Some(body) = interpreter_e_body(cmd, i) {
            check_command_dests(body, root, policy)?;
        }
        if is_cmd_program(token) || is_powershell_program(token) {
            check_cmd_powershell_remaining_dests(token, &cmd[i + 1..], root, policy)?;
        }
        if is_env_program(token) {
            check_env_flag_dests(&cmd[i + 1..], root, policy)?;
        }
    }
    Ok(())
}

/// Attached flag value, or assignment value, or the token itself.
/// A comparison and a flag with no dest are not dests.
fn argv_dest_text(token: &str) -> Option<&str> {
    if token.is_empty() {
        return None;
    }
    if let Some(value) = attached_flag_dest(token) {
        return Some(value);
    }
    if token.starts_with('-') || is_comparison(token) {
        return None;
    }
    if let Some(value) = assignment_dest_value(token) {
        return Some(value);
    }
    // `FOO^=HEAD:.env` is a caret escape, not a comparison and not a
    // path. A `set` command still checks the value on its own.
    if non_set_caret_value_is_not_a_path(token) {
        return None;
    }
    Some(token)
}

/// `NAME^=value` whose value is not itself a filesystem dest.
///
/// The raw token still contains a colon. Treating that colon as a
/// suffix would deny `HEAD:.env` inside a non-set escape.
fn non_set_caret_value_is_not_a_path(token: &str) -> bool {
    let Some((left, value)) = token.split_once('=') else {
        return false;
    };
    let Some(name) = left.strip_suffix('^') else {
        return false;
    };
    !value.is_empty() && shell_assignment_left(name) && !is_filesystem_dest(value)
}

fn check_argv_token(
    token: &str,
    root: &Path,
    policy: &DenyPolicy,
    guard: Option<&PathGuard>,
) -> Result<(), CheckDestError> {
    let Some(text) = argv_dest_text(token) else {
        return Ok(());
    };
    check_filesystem_dest(text, root, policy, guard)
}

/// Suffix after the last colon when this is not an http URL and the
/// text before that colon is not one drive letter.
fn non_drive_colon_suffix(token: &str) -> Option<&str> {
    if is_http_url(token) {
        return None;
    }
    let (before, after) = token.rsplit_once(':')?;
    if after.is_empty() || is_single_drive_letter(before) {
        return None;
    }
    Some(after)
}

fn is_single_drive_letter(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 1 && bytes[0].is_ascii_alphabetic()
}

/// `C:.env`: one drive letter, then a relative name with no slash.
///
/// Not a filesystem dest. Classifying it canonicalizes to the drive
/// cwd's `.env` on Windows. Argv returns before that classify.
fn is_drive_relative_name(token: &str) -> bool {
    let bytes = token.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return false;
    }
    !token[2..].contains(['\\', '/'])
}

fn check_filesystem_dest(
    token: &str,
    root: &Path,
    policy: &DenyPolicy,
    guard: Option<&PathGuard>,
) -> Result<(), CheckDestError> {
    // `HEAD:.env` is not a filesystem dest. The suffix is. One drive
    // letter (`C:.env`) is not split. Flag and assignment values use
    // this same check, so they cannot return before the suffix.
    if let Some(suffix) = non_drive_colon_suffix(token) {
        check_filesystem_dest(suffix, root, policy, guard)?;
    }
    if !is_filesystem_dest(token) && !windows_reserved_argv_token(token) {
        // `name::$DATA` and `name:` open `name` when `name` is a secret
        // glob. `C:.env` is drive-relative. `COM1` and `..` are not.
        if !is_http_url(token)
            && !is_drive_relative_name(token)
            && let Some((prefix, _)) = token.split_once(':')
            && !prefix.is_empty()
            && is_path_denied(Path::new(prefix), policy)
        {
            return check_filesystem_dest(prefix, root, policy, guard);
        }
        return Ok(());
    }
    let dest = dest_under_root(root, token);
    check_dest_rooted(&dest.to_string_lossy(), policy, None, Some(root))?;
    refuse_relative_symlink(guard, token)
}

fn windows_reserved_argv_token(token: &str) -> bool {
    #[cfg(windows)]
    {
        windows_device_kind(token).is_some()
    }
    #[cfg(not(windows))]
    {
        let _ = token;
        false
    }
}

fn argv_slot_is_parsed_script(cmd: &[impl AsRef<str>], index: usize) -> bool {
    if index == 0 {
        return false;
    }
    for i in 0..index {
        let token = cmd[i].as_ref();
        if shell_separate_c_body_index(cmd, i) == Some(index) {
            return true;
        }
        if interpreter_e_body_index(cmd, i) == Some(index) {
            return true;
        }
        if is_cmd_program(token) && cmd_separate_body_index(cmd, i) == Some(index) {
            return true;
        }
        if is_powershell_program(token)
            && powershell_separate_command_body_index(cmd, i) == Some(index)
        {
            return true;
        }
    }
    false
}

/// `node` / `ruby` / `perl` / `bun` `-e` script. An attached `-eBODY` is
/// the remainder. A token that is exactly `-e` is the next argv slot.
/// Not `grep -e` or `sed -e`.
fn interpreter_e_body(cmd: &[impl AsRef<str>], flag_at: usize) -> Option<&str> {
    let token = cmd.get(flag_at)?.as_ref();
    if let Some(body) = token.strip_prefix("-e")
        && !body.is_empty()
        && is_dash_e_script_program(cmd.first()?.as_ref())
    {
        return Some(body);
    }
    let body_at = interpreter_e_body_index(cmd, flag_at)?;
    Some(cmd.get(body_at)?.as_ref())
}

fn interpreter_e_body_index(cmd: &[impl AsRef<str>], flag_at: usize) -> Option<usize> {
    if cmd.get(flag_at)?.as_ref() != "-e" {
        return None;
    }
    if !is_dash_e_script_program(cmd.first()?.as_ref()) {
        return None;
    }
    let body_at = flag_at + 1;
    cmd.get(body_at)?;
    Some(body_at)
}

fn is_dash_e_script_program(program: &str) -> bool {
    let base = program.rsplit(['\\', '/']).next().unwrap_or(program);
    let base = base.to_ascii_lowercase();
    let base = base.strip_suffix(".exe").unwrap_or(&base);
    matches!(base, "node" | "ruby" | "perl" | "bun")
}

fn shell_separate_c_body_index(cmd: &[impl AsRef<str>], flag_at: usize) -> Option<usize> {
    let token = cmd.get(flag_at)?.as_ref();
    let rest = token.strip_prefix('-')?;
    if rest.starts_with('-') || !is_shell_c_cluster(rest) {
        return None;
    }
    let body_at = flag_at + 1;
    if body_at >= cmd.len() {
        None
    } else {
        Some(body_at)
    }
}

fn cmd_separate_body_index(cmd: &[impl AsRef<str>], cmd_at: usize) -> Option<usize> {
    for j in (cmd_at + 1)..cmd.len() {
        let token = cmd[j].as_ref();
        let next = cmd.get(j + 1).map(|s| s.as_ref());
        if cmd_script_body(token, next).is_none() {
            continue;
        }
        let after_switch = token.strip_prefix('/').unwrap_or("").get(1..).unwrap_or("");
        if after_switch.is_empty() {
            return Some(j + 1).filter(|idx| *idx < cmd.len());
        }
        return None;
    }
    None
}

fn powershell_separate_command_body_index(cmd: &[impl AsRef<str>], ps_at: usize) -> Option<usize> {
    for j in (ps_at + 1)..cmd.len() {
        let token = cmd[j].as_ref();
        let next = cmd.get(j + 1).map(|s| s.as_ref());
        if powershell_encoded_payload(token, next).is_some()
            || powershell_encoded_arguments_payload(token, next).is_some()
            || powershell_file_dest(token, next).is_some()
        {
            return None;
        }
        if powershell_command_body(token, next).is_none() {
            continue;
        }
        let rest = strip_ps_switch(token)?;
        if rest.contains(':') || !is_powershell_command_name(rest) {
            return None;
        }
        let body_at = j + 1;
        if body_at >= cmd.len() {
            return None;
        }
        return Some(body_at);
    }
    None
}

pub(crate) fn is_env_program(program: impl AsRef<OsStr>) -> bool {
    let raw = program.as_ref().to_string_lossy();
    let name = program_basename(&raw);
    name.eq_ignore_ascii_case("env") || name.eq_ignore_ascii_case("env.exe")
}

fn program_basename(program: &str) -> &str {
    program.rsplit(['/', '\\']).next().unwrap_or(program)
}

fn is_cmd_program(program: &str) -> bool {
    let name = program_basename(program);
    name.eq_ignore_ascii_case("cmd") || name.eq_ignore_ascii_case("cmd.exe")
}

fn is_powershell_program(program: &str) -> bool {
    let name = program_basename(program);
    name.eq_ignore_ascii_case("powershell")
        || name.eq_ignore_ascii_case("powershell.exe")
        || name.eq_ignore_ascii_case("pwsh")
        || name.eq_ignore_ascii_case("pwsh.exe")
}

/// Cmd drops one `^` or `!` immediately before `=`.
/// `FOO^=.env` and `FOO!=.env` both assign `.env`.
/// A comparison is not that assignment. A `set` operand still is,
/// including `set D!=e:`. The value is passed to [`check_filesystem_dest`]
/// even when it is not a filesystem dest, so `.env::$DATA` and `HEAD:.env`
/// are denied and `C:.env` stays allowed.
fn cmd_escaped_assignment_value(token: &str, set_operand: bool) -> Option<&str> {
    if !set_operand && is_comparison(token) {
        return None;
    }
    let (left, mut value) = token.split_once('=')?;
    let left = match left.strip_suffix(['^', '!']) {
        Some(left) => left,
        None if set_operand => left,
        None => return None,
    };
    if !shell_assignment_left(left) {
        return None;
    }
    let bytes = value.as_bytes();
    if bytes.len() >= 2 {
        let quote = bytes[0];
        if (quote == b'\'' || quote == b'"') && bytes[bytes.len() - 1] == quote {
            value = &value[1..bytes.len() - 1];
        }
    }
    if value.is_empty() {
        return None;
    }
    // `set` stores the value even when it has no slash. Colon suffixes
    // are classified by `check_filesystem_dest`. A non-set token still
    // needs a filesystem dest so `FOO^=fix:bug` is not a path.
    if set_operand || is_filesystem_dest(value) {
        Some(value)
    } else {
        None
    }
}

fn check_cmd_escaped_assignments(
    command: &str,
    root: &Path,
    policy: &DenyPolicy,
) -> Result<(), CheckDestError> {
    let guard = workspace_guard(root);
    let operands = cmd_set_operands(command);
    for (_display, candidate) in command_path_tokens(command) {
        for peeled in peel_shell_parts(&candidate) {
            let set_operand = operands
                .iter()
                .any(|op| op == peeled || peel_shell_parts(op).any(|part| part == peeled));
            let Some(value) = cmd_escaped_assignment_value(peeled, set_operand) else {
                continue;
            };
            check_filesystem_dest(value, root, policy, guard.as_ref())?;
        }
    }
    Ok(())
}

fn check_cmd_script_dests(
    body: &str,
    root: &Path,
    policy: &DenyPolicy,
) -> Result<(), CheckDestError> {
    check_command_dests(body, root, policy)?;
    check_cmd_escaped_assignments(body, root, policy)?;
    let normalized = cmd_normalize_script(body);
    if normalized != body {
        check_cmd_escaped_assignments(&normalized, root, policy)?;
        // Cmd deletes `^`. `set Q=.^env` becomes `set Q=.env` and stays
        // denied. A non-set `FOO^=HEAD:.env` becomes `FOO=HEAD:.env`,
        // which cmd does not assign, so that token is not a dest.
        let paths = hide_non_set_caret_assignments(body, &normalized);
        check_command_dests(&paths, root, policy)?;
    }
    Ok(())
}

/// Drop `NAME=value` tokens that exist only because a non-set `NAME^=value`
/// lost its caret. Set commands stay intact.
fn hide_non_set_caret_assignments(original: &str, normalized: &str) -> String {
    let mut out = String::with_capacity(normalized.len());
    let mut rest = normalized;
    let mut orig = original;
    while !rest.is_empty() {
        let split_at = rest.find(['&', '|', '\n', '\r', '(', ')']);
        let (seg, delim, next, orig_seg, orig_next) = if let Some(at) = split_at {
            let delim = rest[at..].chars().next().expect("delimiter");
            let orig_at = orig.find(delim).unwrap_or(orig.len());
            let orig_seg = &orig[..orig_at];
            let orig_next = if orig_at < orig.len() {
                &orig[orig_at + delim.len_utf8()..]
            } else {
                ""
            };
            (
                &rest[..at],
                Some(delim),
                &rest[at + delim.len_utf8()..],
                orig_seg,
                orig_next,
            )
        } else {
            (rest, None, "", orig, "")
        };
        if cmd_set_assignment_at(seg).is_some() {
            out.push_str(seg);
        } else {
            out.push_str(&mask_caret_assignments(orig_seg, seg));
        }
        if let Some(delim) = delim {
            out.push(delim);
        }
        rest = next;
        orig = orig_next;
    }
    out
}

fn mask_caret_assignments(original: &str, normalized: &str) -> String {
    let mut out = String::new();
    let mut rest = normalized;
    while !rest.is_empty() {
        let ws = rest.len() - rest.trim_start().len();
        out.push_str(&rest[..ws]);
        rest = &rest[ws..];
        if rest.is_empty() {
            break;
        }
        let (word, next) = cmd_first_word(rest);
        if let Some((name, value)) = word.split_once('=')
            && shell_assignment_left(name)
            && original.contains(&format!("{name}^={value}"))
        {
            rest = next;
            continue;
        }
        out.push_str(word);
        rest = next;
    }
    out
}

/// Cmd removes `^` before it splits on `=`. A later command strips a
/// caret that `^^` left behind, so repeat until the text is stable.
fn cmd_normalize_script(body: &str) -> String {
    let mut current = body.to_string();
    let limit = body.chars().count().saturating_add(1);
    for _ in 0..limit {
        let next = cmd_strip_carets_once(&current);
        if next == current {
            break;
        }
        current = next;
    }
    cmd_drop_set_name_bangs(&current)
}

fn cmd_strip_carets_once(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars();
    let mut in_quote = false;
    while let Some(ch) = chars.next() {
        if ch == '"' {
            in_quote = !in_quote;
            out.push(ch);
            continue;
        }
        if !in_quote
            && ch == '^'
            && let Some(next) = chars.next()
        {
            out.push(next);
            continue;
        }
        out.push(ch);
    }
    out
}

fn cmd_drop_set_name_bangs(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while !rest.is_empty() {
        let split_at = rest.find(['&', '|', '\n', '\r', '(', ')']);
        let Some(at) = split_at else {
            out.push_str(&rewrite_set_segment(rest));
            break;
        };
        out.push_str(&rewrite_set_segment(&rest[..at]));
        let delim = rest[at..].chars().next().expect("delimiter");
        out.push(delim);
        rest = &rest[at + delim.len_utf8()..];
    }
    out
}

fn rewrite_set_segment(seg: &str) -> String {
    let Some((word, word_rest, word_at)) = cmd_set_assignment_at(seg) else {
        return seg.to_string();
    };
    let rewritten = rewrite_set_assignment(word);
    if rewritten == word {
        return seg.to_string();
    }
    let mut out = String::with_capacity(seg.len());
    out.push_str(&seg[..word_at]);
    out.push_str(&rewritten);
    out.push_str(word_rest);
    out
}

fn cmd_first_word(text: &str) -> (&str, &str) {
    let mut in_quote = false;
    for (i, ch) in text.char_indices() {
        if ch == '"' {
            in_quote = !in_quote;
            continue;
        }
        if !in_quote && ch.is_whitespace() {
            return (&text[..i], &text[i..]);
        }
    }
    (text, "")
}

/// `set` operands in one cmd body. Segments match [`cmd_drop_set_name_bangs`].
fn cmd_set_operands(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = body;
    while !rest.is_empty() {
        let split_at = rest.find(['&', '|', '\n', '\r', '(', ')']);
        let Some(at) = split_at else {
            if let Some(word) = cmd_set_operand_word(rest) {
                out.push(word);
            }
            break;
        };
        if let Some(word) = cmd_set_operand_word(&rest[..at]) {
            out.push(word);
        }
        let delim = rest[at..].chars().next().expect("delimiter");
        rest = &rest[at + delim.len_utf8()..];
    }
    out
}

fn cmd_set_operand_word(seg: &str) -> Option<String> {
    let (word, _, _) = cmd_set_assignment_at(seg)?;
    let word = strip_one_quote_pair(word);
    let word = peel_shell_meta(word);
    if word.is_empty() {
        None
    } else {
        Some(word.to_string())
    }
}

/// `set`, `@set`, or `call set`, then the assignment word.
///
/// The word index is into `seg`. A trailing `)` is peeled later, the
/// same way a command token is peeled, so `(set E!=.env::$DATA)` matches.
fn cmd_set_assignment_at(seg: &str) -> Option<(&str, &str, usize)> {
    let trimmed = seg.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    let (first, after_first) = cmd_first_word(trimmed);
    if first.is_empty() {
        return None;
    }
    let (set_word, after_set) = if is_cmd_call_word(first) {
        let skipped = after_first.trim_start();
        if skipped.is_empty() {
            return None;
        }
        let (second, rest) = cmd_first_word(skipped);
        if second.is_empty() {
            return None;
        }
        (second, rest)
    } else {
        (first, after_first)
    };
    if !is_cmd_set_word(set_word) {
        return None;
    }
    let tail = after_set.trim_start();
    if tail.is_empty() {
        return None;
    }
    let (word, word_rest) = cmd_first_word(tail);
    if word.is_empty() {
        return None;
    }
    let word_at = seg.len() - tail.len();
    Some((word, word_rest, word_at))
}

fn is_cmd_call_word(word: &str) -> bool {
    peel_one_echo_off(word).eq_ignore_ascii_case("call")
}

/// One check for a cmd `set` command: `set`, `@set`, and `(set`.
fn is_cmd_set_word(word: &str) -> bool {
    peel_one_echo_off(word).eq_ignore_ascii_case("set")
}

/// One leading `@` after the shell-meta peel. `@@call` stays `@call`.
fn peel_one_echo_off(word: &str) -> &str {
    let word = peel_shell_meta(strip_one_quote_pair(word));
    word.strip_prefix('@').unwrap_or(word)
}

fn strip_one_quote_pair(word: &str) -> &str {
    let bytes = word.as_bytes();
    if bytes.len() >= 2 {
        let quote = bytes[0];
        if (quote == b'"' || quote == b'\'') && bytes[bytes.len() - 1] == quote {
            return &word[1..word.len() - 1];
        }
    }
    word
}

fn rewrite_set_assignment(word: &str) -> String {
    let bytes = word.as_bytes();
    let (open_q, body, close_q) = match bytes.first().copied() {
        Some(q @ (b'"' | b'\'')) if bytes.len() >= 2 && bytes.last() == Some(&q) => (
            &word[..1],
            &word[1..word.len() - 1],
            &word[word.len() - 1..],
        ),
        _ => ("", word, ""),
    };
    let Some((name, value)) = body.split_once('=') else {
        return word.to_string();
    };
    let new_name = drop_interior_bangs(name);
    if new_name == name {
        return word.to_string();
    }
    format!("{open_q}{new_name}={value}{close_q}")
}

/// A `!` that is the last character of the name stays. `FOO!=.env`
/// is still the trailing-bang form.
fn drop_interior_bangs(name: &str) -> String {
    let chars: Vec<char> = name.chars().collect();
    if chars.is_empty() {
        return String::new();
    }
    let last = chars.len() - 1;
    chars
        .into_iter()
        .enumerate()
        .filter(|(index, ch)| *ch != '!' || *index == last)
        .map(|(_, ch)| ch)
        .collect()
}

/// `cmd /c` / `/k` script body (`/c`, `/C`, `/kBODY`).
fn cmd_script_body<'a>(token: &'a str, next: Option<&'a str>) -> Option<&'a str> {
    let rest = token.strip_prefix('/')?;
    let first = rest.chars().next()?;
    if !matches!(first, 'c' | 'C' | 'k' | 'K') {
        return None;
    }
    let after = rest.get(first.len_utf8()..)?;
    if after.is_empty() {
        return next;
    }
    Some(after)
}

/// Text `cmd /c` or `cmd /k` actually runs: the attached suffix plus
/// every following word. `set E!=.env::$DATA` is one assignment even
/// when the command string split it into words.
fn cmd_script_line(token: &str, after: &[impl AsRef<str>]) -> Option<String> {
    let probe = after.first().map(|word| word.as_ref());
    cmd_script_body(token, probe)?;
    let switched = token.strip_prefix('/').expect("cmd /c switch");
    let attached = switched.get(1..).unwrap_or("");
    let mut body = String::new();
    if !attached.is_empty() {
        body.push_str(attached);
    }
    for word in after {
        if !body.is_empty() {
            body.push(' ');
        }
        body.push_str(word.as_ref());
    }
    if body.is_empty() { None } else { Some(body) }
}

/// Strip one or two leading `-`/`/` from a PowerShell host switch.
/// `--Command` and `/Command` both yield `Command`.
fn strip_ps_switch(token: &str) -> Option<&str> {
    let rest = token.strip_prefix(['-', '/'])?;
    Some(rest.strip_prefix(['-', '/']).unwrap_or(rest))
}

/// PowerShell `-Command` / `-c` / `/C` / `-cwa` / `-CommandWithArgs` script
/// body, including attached `-Command:…` and unique prefixes (`-comm`).
/// Not `-EncodedCommand` (see [`powershell_encoded_payload`]).
fn powershell_command_body<'a>(token: &'a str, next: Option<&'a str>) -> Option<&'a str> {
    let rest = strip_ps_switch(token)?;
    if let Some((name, value)) = rest.split_once(':') {
        if is_powershell_command_name(name) {
            return Some(value);
        }
        return None;
    }
    if is_powershell_command_name(rest) {
        return next;
    }
    None
}

/// PowerShell `-EncodedCommand` / `-enc` / `-ec` / `-en` / `-e` payload, including
/// attached `-EncodedCommand:…` and unique prefixes (`-en`). Not `-Command`.
fn powershell_encoded_payload<'a>(token: &'a str, next: Option<&'a str>) -> Option<&'a str> {
    let rest = strip_ps_switch(token)?;
    if let Some((name, value)) = rest.split_once(':') {
        if is_powershell_encoded_command_name(name) {
            return Some(value);
        }
        return None;
    }
    if is_powershell_encoded_command_name(rest) {
        return next;
    }
    None
}

/// PowerShell `-EncodedArguments` / `-ea` payload, including attached
/// `-EncodedArguments:…`. Unique prefixes of `encodedarguments` that are
/// not prefixes of `encodedcommand` (`-encodeda`). Host `-ea` is this
/// switch, not `-ErrorAction`.
fn powershell_encoded_arguments_payload<'a>(
    token: &'a str,
    next: Option<&'a str>,
) -> Option<&'a str> {
    let rest = strip_ps_switch(token)?;
    if let Some((name, value)) = rest.split_once(':') {
        if is_powershell_encoded_arguments_name(name) {
            return Some(value);
        }
        return None;
    }
    if is_powershell_encoded_arguments_name(rest) {
        return next;
    }
    None
}

fn is_powershell_encoded_command_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "encodedcommand"
        || lower == "enc"
        || lower == "ec"
        || lower == "e"
        || ("encodedcommand".starts_with(&lower)
            && !"erroraction".starts_with(&lower)
            && !"errorvariable".starts_with(&lower)
            && !"executionpolicy".starts_with(&lower))
}

/// PowerShell `-File` / `-f` / `/File` script dest, including attached
/// `-File:…` / `-f:…` and unique prefixes (`-fi`, `-fil`).
fn powershell_file_dest<'a>(token: &'a str, next: Option<&'a str>) -> Option<&'a str> {
    let rest = strip_ps_switch(token)?;
    if let Some((name, value)) = rest.split_once(':') {
        if is_powershell_file_name(name) {
            return Some(value);
        }
        return None;
    }
    if is_powershell_file_name(rest) {
        return next;
    }
    None
}

fn is_powershell_file_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "file" || lower == "f" || (lower.len() >= 2 && "file".starts_with(&lower))
}

fn is_powershell_command_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "command"
        || lower == "c"
        || (lower.len() >= 4 && "command".starts_with(&lower))
        || lower == "commandwithargs"
        || lower == "cwa"
        || (lower.len() >= 8 && "commandwithargs".starts_with(&lower))
}

fn is_powershell_encoded_arguments_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "encodedarguments"
        || lower == "ea"
        || ("encodedarguments".starts_with(&lower) && !"encodedcommand".starts_with(&lower))
}

/// After `cmd` / `pwsh`, walk remaining tokens. First `/c`/`/k`,
/// `-EncodedCommand`, `-EncodedArguments`, `-File`, or `-Command`
/// (including `--switch` and unique prefixes) wins. A leftover
/// operand that is exactly `-` is positional File-from-stdin.
///
/// `cmd /c` and `cmd /k` run every word after the switch. The next
/// word alone would drop `set E!=.env::$DATA`.
fn check_cmd_powershell_remaining_dests(
    program: &str,
    rest: &[impl AsRef<str>],
    root: &Path,
    policy: &DenyPolicy,
) -> Result<(), CheckDestError> {
    if is_cmd_program(program) {
        for (j, token) in rest.iter().enumerate() {
            if let Some(body) = cmd_script_line(token.as_ref(), &rest[j + 1..]) {
                return check_cmd_script_dests(&body, root, policy);
            }
        }
    }
    if is_powershell_program(program) {
        for (j, token) in rest.iter().enumerate() {
            if let Some(payload) =
                powershell_encoded_payload(token.as_ref(), rest.get(j + 1).map(|s| s.as_ref()))
            {
                return check_powershell_encoded_dests(payload, root, policy);
            }
            if let Some(payload) = powershell_encoded_arguments_payload(
                token.as_ref(),
                rest.get(j + 1).map(|s| s.as_ref()),
            ) {
                return check_powershell_encoded_dests(payload, root, policy);
            }
            if let Some(path) =
                powershell_file_dest(token.as_ref(), rest.get(j + 1).map(|s| s.as_ref()))
            {
                refuse_powershell_stdin_dash(path)?;
                return check_filesystem_dest(path, root, policy, workspace_guard(root).as_ref());
            }
            if let Some(body) =
                powershell_command_body(token.as_ref(), rest.get(j + 1).map(|s| s.as_ref()))
            {
                refuse_powershell_stdin_dash(body)?;
                return check_command_dests(body, root, policy);
            }
        }
        // File is the default positional. `pwsh -` reads a script from stdin.
        for token in rest {
            if token.as_ref() == "-" {
                return Err(DestDenyError::StdinScript.into());
            }
        }
    }
    Ok(())
}

fn refuse_powershell_stdin_dash(body: &str) -> Result<(), CheckDestError> {
    if body == "-" {
        return Err(DestDenyError::StdinScript.into());
    }
    Ok(())
}

/// Decode `-EncodedCommand` UTF-16LE base64 and dest-deny the script.
/// Invalid payloads fail closed as [`DestDenyError::EncodedCommand`].
fn check_powershell_encoded_dests(
    payload: &str,
    root: &Path,
    policy: &DenyPolicy,
) -> Result<(), CheckDestError> {
    let script = decode_powershell_encoded_command(payload).ok_or(DestDenyError::EncodedCommand)?;
    check_command_dests(&script, root, policy)
}

/// RFC 4648 base64 of UTF-16LE. Fail-closed on empty, invalid alphabet,
/// leftover bits, odd length, or unpaired surrogates.
fn decode_powershell_encoded_command(payload: &str) -> Option<String> {
    let stripped: String = payload
        .chars()
        .filter(|c| !matches!(*c, ' ' | '\t' | '\r' | '\n'))
        .collect();
    if stripped.is_empty() {
        return None;
    }
    let bytes = decode_rfc4648_base64(stripped.as_bytes())?;
    if bytes.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .collect();
    String::from_utf16(&units).ok()
}

fn decode_rfc4648_base64(input: &[u8]) -> Option<Vec<u8>> {
    fn digit(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    let mut pad = 0usize;
    let mut end = input.len();
    while end > 0 && input[end - 1] == b'=' {
        pad += 1;
        end -= 1;
        if pad > 2 {
            return None;
        }
    }
    if input[..end].contains(&b'=') {
        return None;
    }
    if end % 4 == 1 {
        return None;
    }

    let mut out = Vec::with_capacity(end * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in &input[..end] {
        let v = u32::from(digit(b)?);
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    if acc != 0 {
        return None;
    }
    Some(out)
}

/// Suffix after `=` on a flag token (`--config=.env`, `-f=.env`), or
/// a GNU glued short dest (`-a.env`, clustered `-la.env`). After one
/// or more ASCII letters of a short option with no `=`, a remainder
/// that starts with `.` `/` or `~` is the dest. Not `NAME=value` (no
/// leading `-`). Empty values are ignored. `--flag`, `-la`, and
/// `-areadme.md` are not dests.
fn attached_flag_dest(token: &str) -> Option<&str> {
    if !token.starts_with('-') || token == "-" || token == "--" {
        return None;
    }
    if let Some((_, value)) = token.split_once('=') {
        if value.is_empty() {
            return None;
        }
        return Some(value);
    }
    if token.starts_with("--") {
        return None;
    }
    let rest = token.get(1..)?;
    let mut letters = 0usize;
    for (i, ch) in rest.char_indices() {
        if ch.is_ascii_alphabetic() {
            letters += 1;
            continue;
        }
        if letters == 0 {
            return None;
        }
        let remainder = rest.get(i..)?;
        if remainder.starts_with(['.', '/', '~']) {
            return Some(remainder);
        }
        return None;
    }
    None
}

/// Value after the first `=` when the left side is a shell assignment.
///
/// The left side is `NAME` (`[A-Za-z_][A-Za-z0-9_]*`), `NAME+` (one plus,
/// for `+=`), `NAME[subscript]`, or `NAME[subscript]+`. The subscript is
/// non-empty and contains neither `]` nor `=`. Empty tokens, a leading
/// `-`, and an empty value are ignored (`--file=.env` stays on
/// [`attached_flag_dest`]). One matching quote pair around the value is
/// stripped.
fn assignment_dest_value(token: &str) -> Option<&str> {
    if token.is_empty() || token.starts_with('-') {
        return None;
    }
    let (left, mut value) = token.split_once('=')?;
    if !shell_assignment_left(left) {
        return None;
    }
    let bytes = value.as_bytes();
    if bytes.len() >= 2 {
        let quote = bytes[0];
        if (quote == b'\'' || quote == b'"') && bytes[bytes.len() - 1] == quote {
            value = &value[1..bytes.len() - 1];
        }
    }
    if value.is_empty() { None } else { Some(value) }
}

/// `NAME`, `NAME+`, `NAME[subscript]`, or `NAME[subscript]+`.
fn shell_assignment_left(left: &str) -> bool {
    let bytes = left.as_bytes();
    let Some(name_end) = shell_assign_name_end(bytes) else {
        return false;
    };
    if name_end == bytes.len() {
        return true;
    }
    if bytes[name_end] == b'+' {
        return name_end + 1 == bytes.len();
    }
    if bytes[name_end] != b'[' {
        return false;
    }
    let rest = &bytes[name_end + 1..];
    let Some(close) = rest.iter().position(|b| *b == b']') else {
        return false;
    };
    if close == 0 || rest[..close].contains(&b'=') {
        return false;
    }
    let after = &rest[close + 1..];
    after.is_empty() || after == b"+"
}

fn shell_assign_name_end(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return None;
    }
    let mut i = 1;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
        i += 1;
    }
    Some(i)
}

/// `NAME`, then `==` / `!=` / `<=` / `>=`, then a non-empty value.
/// Not an assignment. `split_once('=')` would turn `r==.env` into `=.env`.
fn comparison_rhs(token: &str) -> Option<&str> {
    let name_end = shell_assign_name_end(token.as_bytes())?;
    let rest = token.get(name_end..)?;
    let value = rest
        .strip_prefix("==")
        .or_else(|| rest.strip_prefix("!="))
        .or_else(|| rest.strip_prefix("<="))
        .or_else(|| rest.strip_prefix(">="))?;
    if value.is_empty() { None } else { Some(value) }
}

fn is_comparison(token: &str) -> bool {
    comparison_rhs(token).is_some()
}

#[cfg(test)]
mod assignment_dest_value_tests {
    use super::assignment_dest_value;

    #[test]
    fn equals_equals_is_a_value_and_array_append_stays() {
        assert_eq!(assignment_dest_value("r==.env"), Some("=.env"));
        assert_eq!(assignment_dest_value("r==e:"), Some("=e:"));
        assert_eq!(assignment_dest_value("r!=.env"), None);
        assert_eq!(assignment_dest_value("FOO+=.env"), Some(".env"));
        assert_eq!(assignment_dest_value("FOO[0]=.env"), Some(".env"));
        assert_eq!(assignment_dest_value("FOO[0]+=.env"), Some(".env"));
        assert_eq!(assignment_dest_value("FOO++=.env"), None);
    }
}

#[cfg(feature = "nono")]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CmdWrapper {
    Timeout,
    Nohup,
    Nice,
    Time,
    Stdbuf,
}

#[cfg(feature = "nono")]
pub(crate) fn cmd_wrapper(program: impl AsRef<OsStr>) -> Option<CmdWrapper> {
    let raw = program.as_ref().to_string_lossy();
    let name = raw.rsplit(['/', '\\']).next().unwrap_or(raw.as_ref());
    if name.eq_ignore_ascii_case("timeout") || name.eq_ignore_ascii_case("timeout.exe") {
        Some(CmdWrapper::Timeout)
    } else if name.eq_ignore_ascii_case("nohup") || name.eq_ignore_ascii_case("nohup.exe") {
        Some(CmdWrapper::Nohup)
    } else if name.eq_ignore_ascii_case("nice") || name.eq_ignore_ascii_case("nice.exe") {
        Some(CmdWrapper::Nice)
    } else if name.eq_ignore_ascii_case("time") || name.eq_ignore_ascii_case("time.exe") {
        Some(CmdWrapper::Time)
    } else if name.eq_ignore_ascii_case("stdbuf") || name.eq_ignore_ascii_case("stdbuf.exe") {
        Some(CmdWrapper::Stdbuf)
    } else {
        None
    }
}

/// Skip wrapper flags plus the timeout duration. Returns the index of
/// the first remaining command operand.
#[cfg(feature = "nono")]
pub(crate) fn skip_wrapper_prefix(kind: CmdWrapper, args: &[impl AsRef<str>]) -> usize {
    let mut i = 0;
    let mut options_done = false;
    let mut skip_timeout_duration = kind == CmdWrapper::Timeout;
    while i < args.len() {
        let raw = args[i].as_ref();
        if !options_done {
            if raw == "--" {
                options_done = true;
                i += 1;
                continue;
            }
            if let Some(skip) = wrapper_flag_skip(kind, raw) {
                i = i.saturating_add(skip);
                continue;
            }
        }
        if skip_timeout_duration {
            skip_timeout_duration = false;
            i += 1;
            continue;
        }
        return i;
    }
    i
}

#[cfg(feature = "nono")]
fn wrapper_takes_value(kind: CmdWrapper, flag: char) -> bool {
    match kind {
        CmdWrapper::Timeout => matches!(flag, 's' | 'k'),
        CmdWrapper::Nice => flag == 'n',
        CmdWrapper::Nohup | CmdWrapper::Time => false,
        CmdWrapper::Stdbuf => matches!(flag, 'o' | 'e' | 'i'),
    }
}

#[cfg(feature = "nono")]
fn wrapper_long_takes_value(kind: CmdWrapper, long: &str) -> bool {
    match kind {
        CmdWrapper::Timeout => matches!(long, "signal" | "kill-after"),
        CmdWrapper::Nice => long == "adjustment",
        CmdWrapper::Nohup | CmdWrapper::Time => false,
        CmdWrapper::Stdbuf => matches!(long, "output" | "error" | "input"),
    }
}

#[cfg(feature = "nono")]
fn wrapper_flag_skip(kind: CmdWrapper, arg: &str) -> Option<usize> {
    if arg == "-" {
        return Some(1);
    }
    if !arg.starts_with('-') {
        return None;
    }
    if let Some(long) = arg.strip_prefix("--") {
        if long.contains('=') {
            return Some(1);
        }
        return Some(if wrapper_long_takes_value(kind, long) {
            2
        } else {
            1
        });
    }
    let mut chars = arg[1..].chars();
    while let Some(c) = chars.next() {
        if wrapper_takes_value(kind, c) {
            return Some(if chars.next().is_some() { 1 } else { 2 });
        }
    }
    Some(1)
}

pub(crate) fn env_takes_value(flag: char) -> bool {
    matches!(flag, 'u' | 'C' | 'S' | 'P' | 'a' | 'f')
}

pub(crate) fn env_flag_skip(arg: &str) -> Option<usize> {
    if arg == "-" {
        return Some(1);
    }
    if !arg.starts_with('-') {
        return None;
    }
    if let Some(long) = arg.strip_prefix("--") {
        if long.contains('=') {
            return Some(1);
        }
        return Some(match long {
            "unset" | "split-string" | "chdir" | "argv0" | "file" => 2,
            _ => 1,
        });
    }
    let mut chars = arg[1..].chars();
    while let Some(c) = chars.next() {
        if env_takes_value(c) {
            return Some(if chars.next().is_some() { 1 } else { 2 });
        }
    }
    Some(1)
}

fn check_env_flag_dests(
    args: &[impl AsRef<str>],
    root: &Path,
    policy: &DenyPolicy,
) -> Result<(), CheckDestError> {
    check_env_flag_dests_inner(args, root, policy, false)
}

/// Dest-deny a `-S`/`--split-string` operand as a command string, then
/// re-walk leftover tokens as env flags (`--file=`, `-f`, `NAME=value`).
fn check_env_split_string_dests(
    operand: &str,
    root: &Path,
    policy: &DenyPolicy,
) -> Result<(), CheckDestError> {
    check_command_dests(operand, root, policy)?;
    let leftover: Vec<&str> = operand.split_whitespace().collect();
    check_env_flag_dests_inner(&leftover, root, policy, true)
}

fn check_env_flag_dests_inner(
    args: &[impl AsRef<str>],
    root: &Path,
    policy: &DenyPolicy,
    deny_assign_values: bool,
) -> Result<(), CheckDestError> {
    let mut i = 0;
    while i < args.len() {
        let raw = args[i].as_ref();
        if raw == "--" || raw == "-" {
            return continue_env_after_operand(&args[i + 1..], root, policy);
        }
        if !raw.starts_with('-') {
            if raw.contains('=') {
                // `r==sub/.env` is a comparison. `split_once` would read `=sub/.env`.
                if deny_assign_values
                    && !is_comparison(raw)
                    && let Some(value) = assignment_dest_value(raw)
                {
                    check_env_file_dest(value, root, policy)?;
                }
                i += 1;
                continue;
            }
            return continue_env_after_operand(&args[i..], root, policy);
        }
        if let Some(long) = raw.strip_prefix("--") {
            if let Some((name, value)) = long.split_once('=') {
                check_env_named_operand(name, value, root, policy)?;
                i += 1;
                continue;
            }
            let next = args.get(i + 1).map(|s| s.as_ref());
            match long {
                "split-string" | "file" | "unset" | "chdir" | "argv0" => {
                    if let Some(next) = next {
                        check_env_named_operand(long, next, root, policy)?;
                    }
                    i += 2;
                }
                _ => i += 1,
            }
            continue;
        }
        let mut chars = raw[1..].chars();
        let mut value_flag = None;
        let mut attached = String::new();
        while let Some(c) = chars.next() {
            if env_takes_value(c) {
                value_flag = Some(c);
                attached = chars.collect();
                break;
            }
        }
        match value_flag {
            Some(flag) => {
                let operand = if attached.is_empty() {
                    args.get(i + 1).map(|s| s.as_ref())
                } else {
                    Some(attached.as_str())
                };
                if let Some(operand) = operand {
                    match flag {
                        'S' => check_env_split_string_dests(operand, root, policy)?,
                        'f' => check_env_file_dest(operand, root, policy)?,
                        _ => {}
                    }
                }
                i += if attached.is_empty() { 2 } else { 1 };
            }
            None => i += 1,
        }
    }
    Ok(())
}

fn continue_env_after_operand(
    args: &[impl AsRef<str>],
    root: &Path,
    policy: &DenyPolicy,
) -> Result<(), CheckDestError> {
    for (i, token) in args.iter().enumerate() {
        if is_env_program(token.as_ref()) {
            return check_env_flag_dests(&args[i + 1..], root, policy);
        }
    }
    Ok(())
}

fn check_env_named_operand(
    name: &str,
    value: &str,
    root: &Path,
    policy: &DenyPolicy,
) -> Result<(), CheckDestError> {
    match name {
        "split-string" => check_env_split_string_dests(value, root, policy),
        "file" => check_env_file_dest(value, root, policy),
        _ => Ok(()),
    }
}

fn check_env_file_dest(path: &str, root: &Path, policy: &DenyPolicy) -> Result<(), CheckDestError> {
    check_filesystem_dest(path, root, policy, workspace_guard(root).as_ref())
}

fn workspace_guard(root: &Path) -> Option<PathGuard> {
    PathGuard::with_extra_roots(root, std::iter::empty::<&Path>()).ok()
}

/// Relative argv dests use the same symlink rule as `why`.
/// Absolute program paths are not workspace dests.
fn refuse_relative_symlink(guard: Option<&PathGuard>, token: &str) -> Result<(), CheckDestError> {
    let Some(guard) = guard else {
        return Ok(());
    };
    // `/bin/cat` is absolute on Unix. On Windows `Path::is_absolute`
    // is false for `/bin/cat` and for `cmd /c`, so a leading slash
    // or backslash is also not a workspace-relative dest.
    let lead = token.as_bytes().first().copied();
    if token.is_empty() || Path::new(token).is_absolute() || matches!(lead, Some(b'/' | b'\\')) {
        return Ok(());
    }
    // `NUL` and `CON` are devices. `check_dest` already classified them.
    #[cfg(windows)]
    if windows_device_kind(token).is_some() {
        return Ok(());
    }
    match guard.check(Path::new(token)) {
        Ok(_) => Ok(()),
        Err(err @ PathGuardError::Denied(_)) => Err(err.into()),
        Err(_) => Ok(()),
    }
}

/// Join extracted command dests under `root` and dest-deny each.
///
/// Absolute dests stay as given. Empty tokens are skipped. Flag-looking
/// peeled tokens are skipped except an attached `--flag=.env` /
/// `-f=.env` suffix or a GNU glued short dest (`-a.env`, clustered
/// `-la.env`), which is dest-denied via [`check_dest`]. After
/// peeling, an `env`/`env.exe` token dest-denies the following tokens
/// with the same env-flag dest check used for argv0 env.
pub fn check_command_dests(
    command: &str,
    root: &Path,
    policy: &DenyPolicy,
) -> Result<(), CheckDestError> {
    let guard = workspace_guard(root);
    for (_display, candidate) in command_path_tokens(command) {
        for peeled in peel_shell_parts(&candidate) {
            check_argv_token(peeled, root, policy, guard.as_ref())?;
        }
    }
    check_command_string_env_dests(command, root, policy)
}

/// After peeling a command string, dest-deny env `-S`/`--file` operands.
///
/// Recurses into a shell `-c` body. Also peels `cmd` / `pwsh` `/c`,
/// `-Command`, `-CommandWithArgs`, `-EncodedCommand`, `-EncodedArguments`,
/// and `-File` (including `--switch` and unique prefixes) from remaining
/// string tokens. Attached `--flag=.env` and GNU glued shorts
/// (`-a.env`, clustered `-la.env`) are dest-denied via
/// [`check_command_dests`].
fn check_command_string_env_dests(
    command: &str,
    root: &Path,
    policy: &DenyPolicy,
) -> Result<(), CheckDestError> {
    // Parentheses belong to the `/c` body. Peeling them first leaves
    // `cmd /c` with no command, so `(set E!=.env::$DATA)` is never a set.
    let raw = command_string_tokens(command);
    for (i, token) in raw.iter().enumerate() {
        if is_cmd_program(token.text) || is_powershell_program(token.text) {
            check_cmd_powershell_remaining_dests(token.text, &raw[i + 1..], root, policy)?;
        }
    }
    // `command_string_tokens` stops at the first ordinary quote, and
    // `peel_shell_parts` cuts `;` inside `$ '...'`. The operand walker
    // sees the raw `-c` word. A top-level argv body has no `-c` word.
    scan_shell_c_operands(command, root, policy)?;
    for part in peel_shell_parts(command) {
        let tokens = command_string_tokens(part);
        check_shell_word_scripts(&tokens, root, policy)?;
    }
    Ok(())
}

/// `-c` inside a script, plus cmd / pwsh on the same words.
///
/// A quoted `-c` operand is script text (`"$'cat .env'"` is one command
/// name). An unquoted `$'...'` operand is expanded, then scanned as a script.
fn check_shell_word_scripts(
    tokens: &[ShellWord<'_>],
    root: &Path,
    policy: &DenyPolicy,
) -> Result<(), CheckDestError> {
    for (i, token) in tokens.iter().enumerate() {
        if is_env_program(token.text) {
            check_env_flag_dests(&tokens[i + 1..], root, policy)?;
        }
        let next = tokens.get(i + 1).map(|word| word.text);
        if let Some(body) = shell_c_body(token.text, next) {
            let quoted =
                shell_c_takes_next(token.text) && tokens.get(i + 1).is_some_and(|word| word.quoted);
            if quoted {
                check_command_dests(body, root, policy)?;
            } else if contains_dollar_quote(body.as_bytes()) {
                // Glued quotes (`$'cat .env'''`, `$'cat '$'.env'`) are still
                // one operand. A pure `$'cat .env'` argv body never reaches
                // this branch: it is the script, not an operand inside one.
                let operand = cut_unquoted_meta(body);
                if let Some(decoded) = decode_bash_dollar_word(operand) {
                    check_command_dests(&decoded, root, policy)?;
                }
            } else {
                check_command_string_env_dests(body, root, policy)?;
            }
        }
        if is_cmd_program(token.text) || is_powershell_program(token.text) {
            check_cmd_powershell_remaining_dests(token.text, &tokens[i + 1..], root, policy)?;
        }
    }
    Ok(())
}

/// One bash word: quotes and `$ '...'` stay inside it, and `\;` is not a split.
fn bash_c_word_end(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
        let join = bash_line_join(bytes, i);
        if join > 0 {
            i += join;
            continue;
        }
        // `\;` stays in the word. A continuation is the arm above, not two bytes.
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if matches!(bytes[i], b';' | b'|' | b'&' | b'<' | b'>') {
            break;
        }
        if let Some(end) = dollar_quote_end(bytes, i) {
            i = end;
            continue;
        }
        if bytes[i] == b'\''
            && let Some(end) = single_quote_end(bytes, i + 1)
        {
            i = end;
            continue;
        } else if bytes[i] == b'"'
            && let Some(end) = quoted_section_end(bytes, i + 1, b'"')
        {
            i = end;
            continue;
        }
        i += 1;
    }
    i
}

/// Bytes of a deleted bash line join at `i`, or 0.
///
/// `\` plus LF, `\` plus CR LF, or `\` plus a lone CR. The letter n is not LF.
fn bash_line_join(bytes: &[u8], i: usize) -> usize {
    if bytes.get(i) != Some(&b'\\') {
        return 0;
    }
    if bytes.get(i + 1) == Some(&b'\r') && bytes.get(i + 2) == Some(&b'\n') {
        return 3;
    }
    if bytes.get(i + 1) == Some(&b'\n') || bytes.get(i + 1) == Some(&b'\r') {
        return 2;
    }
    0
}

/// Quote removal for one `-c` word.
///
/// A backslash outside quotes is the shell escape, so `\;` is a semicolon
/// in the script. `$ '...'` inside double quotes stays literal text.
fn shell_c_operand_script(word: &str) -> Option<String> {
    let bytes = word.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            let join = bash_line_join(bytes, i);
            if join > 0 {
                i += join;
                continue;
            }
            out.push(bytes[i + 1]);
            i += 2;
            continue;
        }
        if bytes[i] == b'$'
            && let Some(&quote) = bytes.get(i + 1)
            && (quote == b'\'' || quote == b'"')
        {
            i = if quote == b'\'' {
                decode_ansi_c_quote(bytes, i + 2, &mut out)?
            } else {
                decode_dollar_double_quote(bytes, i + 2, &mut out)?
            };
            continue;
        }
        if bytes[i] == b'\'' {
            i += 1;
            while i < bytes.len() && bytes[i] != b'\'' {
                let join = bash_line_join(bytes, i);
                if join > 0 {
                    i += join;
                    continue;
                }
                out.push(bytes[i]);
                i += 1;
            }
            if i >= bytes.len() {
                return None;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            i = copy_double_quoted(bytes, i + 1, &mut out)?;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

fn scan_shell_c_operands(
    command: &str,
    root: &Path,
    policy: &DenyPolicy,
) -> Result<(), CheckDestError> {
    let bytes = command.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() || matches!(bytes[i], b';' | b'|' | b'&' | b'<' | b'>') {
            i += 1;
            continue;
        }
        let end = bash_c_word_end(bytes, i);
        if end <= i {
            i += 1;
            continue;
        }
        let word = &command[i..end];
        if shell_c_takes_next(word) {
            let mut j = end;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && !matches!(bytes[j], b';' | b'|' | b'&' | b'<' | b'>') {
                let op_end = bash_c_word_end(bytes, j);
                if op_end > j
                    && let Some(script) = shell_c_operand_script(&command[j..op_end])
                    && !script.is_empty()
                {
                    check_command_dests(&script, root, policy)?;
                }
                i = op_end.max(j + 1);
                continue;
            }
        }
        i = end;
    }
    Ok(())
}

fn shell_c_takes_next(token: &str) -> bool {
    let Some(rest) = token.strip_prefix('-') else {
        return false;
    };
    if rest.is_empty() || rest.starts_with('-') {
        return false;
    }
    if is_shell_c_cluster(rest) {
        return true;
    }
    let Some(c_at) = rest.find('c') else {
        return false;
    };
    let Some(prefix) = rest.get(..=c_at) else {
        return false;
    };
    is_shell_c_cluster(prefix) && rest.len() == c_at + 1
}

#[derive(Clone, Copy)]
struct ShellWord<'a> {
    text: &'a str,
    /// This word was one quoted string. The text is the script or
    /// argument with those quotes removed, not a pre-expanded `$ '...'`.
    quoted: bool,
}

impl AsRef<str> for ShellWord<'_> {
    fn as_ref(&self) -> &str {
        self.text
    }
}

/// Whitespace words; matching quotes yield the inner string as one token.
///
/// `$'...'` and `$"..."` stay one word, including a space inside the
/// quotes, so `$'cat .env'` is not two tokens. The path check decodes
/// that word.
fn command_string_tokens(command: &str) -> Vec<ShellWord<'_>> {
    let bytes = command.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if bytes[i] == b'\'' || bytes[i] == b'"' {
            let q = bytes[i];
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != q {
                i += 1;
            }
            out.push(ShellWord {
                text: &command[start..i],
                quoted: true,
            });
            if i < bytes.len() {
                i += 1;
            }
            continue;
        }
        let start = i;
        i = end_of_shell_word(bytes, i);
        out.push(ShellWord {
            text: &command[start..i],
            quoted: false,
        });
    }
    out
}

/// End of one whitespace-delimited word.
///
/// `$'...'` and `$"..."` are one word, including spaces inside the
/// quotes, so `$'cat .env'` is not two tokens.
fn end_of_shell_word(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
        let join = bash_line_join(bytes, i);
        if join > 0 {
            i += join;
            continue;
        }
        if let Some(end) = dollar_quote_end(bytes, i) {
            i = end;
            continue;
        }
        i += 1;
    }
    i
}

fn dollar_quote_end(bytes: &[u8], i: usize) -> Option<usize> {
    if bytes.get(i) != Some(&b'$') {
        return None;
    }
    let quote = *bytes.get(i + 1)?;
    if quote != b'\'' && quote != b'"' {
        return None;
    }
    quoted_section_end(bytes, i + 2, quote)
}

fn quoted_section_end(bytes: &[u8], mut i: usize, quote: u8) -> Option<usize> {
    while i < bytes.len() {
        let join = bash_line_join(bytes, i);
        if join > 0 {
            i += join;
            continue;
        }
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == quote {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

fn contains_dollar_quote(bytes: &[u8]) -> bool {
    bytes
        .windows(2)
        .any(|pair| pair[0] == b'$' && (pair[1] == b'\'' || pair[1] == b'"'))
}

/// Operand text up to an unquoted `;`, `|`, `&`, `<`, or `>`.
fn cut_unquoted_meta(word: &str) -> &str {
    let bytes = word.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if matches!(bytes[i], b';' | b'|' | b'&' | b'<' | b'>') {
            break;
        }
        if let Some(end) = dollar_quote_end(bytes, i) {
            i = end;
            continue;
        }
        if bytes[i] == b'\''
            && let Some(end) = single_quote_end(bytes, i + 1)
        {
            i = end;
            continue;
        } else if bytes[i] == b'"'
            && let Some(end) = quoted_section_end(bytes, i + 1, b'"')
        {
            i = end;
            continue;
        }
        i += 1;
    }
    &word[..i]
}

fn bash_word_end(bytes: &[u8], mut i: usize) -> usize {
    let start = i;
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
        let join = bash_line_join(bytes, i);
        if join > 0 {
            i += join;
            continue;
        }
        if let Some(end) = dollar_quote_end(bytes, i) {
            i = end;
            continue;
        }
        if bytes[i] == b'\''
            && let Some(end) = single_quote_end(bytes, i + 1)
        {
            i = end;
            continue;
        } else if bytes[i] == b'"'
            && let Some(end) = quoted_section_end(bytes, i + 1, b'"')
        {
            i = end;
            continue;
        }
        i += 1;
    }
    if i == start && i < bytes.len() {
        i + 1
    } else {
        i
    }
}

fn single_quote_end(bytes: &[u8], mut i: usize) -> Option<usize> {
    while i < bytes.len() {
        if bytes[i] == b'\'' {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

/// Expand `$'...'` and `$"..."` inside one already-split word.
///
/// Adjacent `'...'` and `"..."` are bash quote removal, so `$'.en''v'`
/// is `.env`. A `$ '...'` inside `"..."` stays literal. The result is
/// one string. `$'cat .env'` is a command name, not a script, unless
/// the caller is expanding an unquoted `-c` operand.
fn decode_bash_dollar_word(word: &str) -> Option<String> {
    let bytes = word.as_bytes();
    if !contains_dollar_quote(bytes) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$'
            && let Some(&quote) = bytes.get(i + 1)
            && (quote == b'\'' || quote == b'"')
        {
            i = if quote == b'\'' {
                decode_ansi_c_quote(bytes, i + 2, &mut out)?
            } else {
                decode_dollar_double_quote(bytes, i + 2, &mut out)?
            };
            continue;
        }
        if bytes[i] == b'\'' {
            i += 1;
            while i < bytes.len() && bytes[i] != b'\'' {
                let join = bash_line_join(bytes, i);
                if join > 0 {
                    i += join;
                    continue;
                }
                out.push(bytes[i]);
                i += 1;
            }
            if i >= bytes.len() {
                return None;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            // ANSI-C is not expanded inside double quotes.
            i = copy_double_quoted(bytes, i + 1, &mut out)?;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    // `\377` is a byte. Dropping the word would skip `.env` after it.
    Some(String::from_utf8_lossy(&out).into_owned())
}

fn copy_double_quoted(bytes: &[u8], mut i: usize, out: &mut Vec<u8>) -> Option<usize> {
    while i < bytes.len() && bytes[i] != b'"' {
        let join = bash_line_join(bytes, i);
        if join > 0 {
            i += join;
            continue;
        }
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            let next = bytes[i + 1];
            if matches!(next, b'$' | b'`' | b'"' | b'\\') {
                out.push(next);
                i += 2;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }
    Some(i + 1)
}

fn decode_ansi_c_quote(bytes: &[u8], mut i: usize, out: &mut Vec<u8>) -> Option<usize> {
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i + 1 >= bytes.len() {
                return None;
            }
            let esc = bytes[i + 1];
            // `\e` is ESC, not the letter e. `\q` keeps the backslash.
            // The letter n is the `\n` arm, not a line join.
            let join = bash_line_join(bytes, i);
            if join > 0 {
                i += join;
                continue;
            }
            match esc {
                b'a' => out.push(0x07),
                b'b' => out.push(0x08),
                b'e' | b'E' => out.push(0x1b),
                b'f' => out.push(0x0c),
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'v' => out.push(0x0b),
                b'\\' | b'\'' | b'"' | b'?' => out.push(esc),
                b'x' => {
                    let mut hex_at = i + 2;
                    if hex_val(bytes.get(hex_at).copied().unwrap_or(0)).is_none() {
                        out.push(b'\\');
                        out.push(b'x');
                    } else {
                        let mut value = 0u32;
                        let mut digits = 0u8;
                        while digits < 2
                            && hex_val(bytes.get(hex_at).copied().unwrap_or(0)).is_some()
                        {
                            value = value * 16 + hex_val(bytes[hex_at]).unwrap_or(0);
                            hex_at += 1;
                            digits += 1;
                        }
                        out.push(value as u8);
                        i = hex_at;
                        continue;
                    }
                }
                b'u' | b'U' => {
                    let limit: u8 = if esc == b'u' { 4 } else { 8 };
                    let mut hex_at = i + 2;
                    if hex_val(bytes.get(hex_at).copied().unwrap_or(0)).is_none() {
                        out.push(b'\\');
                        out.push(esc);
                    } else {
                        let mut value = 0u32;
                        let mut digits = 0u8;
                        while digits < limit
                            && hex_val(bytes.get(hex_at).copied().unwrap_or(0)).is_some()
                        {
                            value = value * 16 + hex_val(bytes[hex_at]).unwrap_or(0);
                            hex_at += 1;
                            digits += 1;
                        }
                        if let Some(ch) = char::from_u32(value) {
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        } else {
                            out.push(b'\\');
                            out.push(esc);
                            out.extend_from_slice(&bytes[i + 2..hex_at]);
                        }
                        i = hex_at;
                        continue;
                    }
                }
                b'0'..=b'7' => {
                    let mut value = u32::from(esc - b'0');
                    let mut oct_at = i + 2;
                    let mut digits = 1u8;
                    while digits < 3 && matches!(bytes.get(oct_at).copied(), Some(b'0'..=b'7')) {
                        value = value * 8 + u32::from(bytes[oct_at] - b'0');
                        oct_at += 1;
                        digits += 1;
                    }
                    out.push((value & 0xff) as u8);
                    i = oct_at;
                    continue;
                }
                _ => {
                    out.push(b'\\');
                    out.push(esc);
                }
            }
            i += 2;
            continue;
        }
        if bytes[i] == b'\'' {
            return Some(i + 1);
        }
        out.push(bytes[i]);
        i += 1;
    }
    None
}

fn hex_val(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some(u32::from(b - b'0')),
        b'a'..=b'f' => Some(u32::from(b - b'a' + 10)),
        b'A'..=b'F' => Some(u32::from(b - b'A' + 10)),
        _ => None,
    }
}

fn decode_dollar_double_quote(bytes: &[u8], mut i: usize, out: &mut Vec<u8>) -> Option<usize> {
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            // `\n` and `\x` stay literal in `$"..."`. A real newline join does not.
            let join = bash_line_join(bytes, i);
            if join > 0 {
                i += join;
                continue;
            }
            out.push(b'\\');
            out.push(bytes[i + 1]);
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            return Some(i + 1);
        }
        out.push(bytes[i]);
        i += 1;
    }
    None
}

/// Committed dotenv templates, not live env files.
pub fn is_env_template_basename(name: &str) -> bool {
    let base = name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(name)
        .to_ascii_lowercase();
    base.starts_with(".env.")
        && (base.ends_with(".example") || base.ends_with(".sample") || base.ends_with(".template"))
}

/// Gitignore-style dest-deny glob subset.
///
/// Brace alternation and backslash escapes are supported. A backslash
/// is not a directory separator. Empty path segments and `.` / `..`
/// segments stay rejected. Default [`default_secret_denies`] rows pass.
/// Hosts match [`AgentLockError`] when an `agent.lock` extra fails.
pub fn validate_deny_glob(glob: &str) -> Result<(), &'static str> {
    let _ = parse_deny_glob(glob)?;
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GlobAtom {
    Lit(char),
    Star,
    Double,
    Slash,
}

fn parse_deny_glob(glob: &str) -> Result<Vec<Vec<GlobAtom>>, &'static str> {
    let glob = glob.trim();
    if glob.is_empty() {
        return Err("empty dest-deny glob");
    }
    let chars: Vec<char> = glob.chars().collect();
    let (alts, next) = parse_alt_list(&chars, 0, 0, false)?;
    if next != chars.len() {
        return Err("unbalanced brace");
    }
    if alts.len() > 64 {
        return Err("brace expansion is too large");
    }
    for alt in &alts {
        check_glob_segments(alt)?;
    }
    Ok(alts)
}

/// The matcher drops a leading `/`, including a `//?/` prefix.
/// `foo//bar` stays an empty segment. [`validate_deny_glob`] still rejects
/// a leading slash, which is the `agent.lock` rule.
fn parse_glob_for_match(glob: &str) -> Result<Vec<Vec<GlobAtom>>, &'static str> {
    let trimmed = glob.trim();
    let stripped = trimmed.trim_start_matches('/');
    if stripped.is_empty() {
        return Err("empty dest-deny glob");
    }
    parse_deny_glob(stripped)
}

fn parse_alt_list(
    chars: &[char],
    mut i: usize,
    depth: usize,
    in_brace: bool,
) -> Result<(Vec<Vec<GlobAtom>>, usize), &'static str> {
    let mut alts = vec![Vec::new()];
    loop {
        if i >= chars.len() {
            if in_brace {
                return Err("unbalanced brace");
            }
            return Ok((alts, i));
        }
        let c = chars[i];
        if c == '\\' {
            let Some(next) = chars.get(i + 1).copied() else {
                return Err("incomplete escape");
            };
            push_atom(&mut alts, GlobAtom::Lit(next));
            i += 2;
            continue;
        }
        if c == '{' {
            if depth >= 4 {
                return Err("brace expansion is too large");
            }
            let mut branches = Vec::new();
            let mut at = i + 1;
            loop {
                let (part, after) = parse_alt_list(chars, at, depth + 1, true)?;
                branches.extend(part);
                if after >= chars.len() {
                    return Err("unbalanced brace");
                }
                if chars[after] == ',' {
                    at = after + 1;
                    continue;
                }
                if chars[after] == '}' {
                    i = after + 1;
                    break;
                }
                return Err("unbalanced brace");
            }
            alts = product(alts, branches)?;
            continue;
        }
        if in_brace && (c == ',' || c == '}') {
            return Ok((alts, i));
        }
        if c == '}' {
            return Err("unbalanced brace");
        }
        if c == '*' {
            if chars.get(i + 1) == Some(&'*') {
                push_atom(&mut alts, GlobAtom::Double);
                i += 2;
            } else {
                push_atom(&mut alts, GlobAtom::Star);
                i += 1;
            }
            continue;
        }
        if c == '/' {
            push_atom(&mut alts, GlobAtom::Slash);
            i += 1;
            continue;
        }
        push_atom(&mut alts, GlobAtom::Lit(c));
        i += 1;
    }
}

fn push_atom(alts: &mut [Vec<GlobAtom>], atom: GlobAtom) {
    for alt in alts.iter_mut() {
        alt.push(atom);
    }
}

fn product(
    left: Vec<Vec<GlobAtom>>,
    right: Vec<Vec<GlobAtom>>,
) -> Result<Vec<Vec<GlobAtom>>, &'static str> {
    if left.len().saturating_mul(right.len()) > 64 {
        return Err("brace expansion is too large");
    }
    let mut out = Vec::with_capacity(left.len() * right.len());
    for prefix in &left {
        for suffix in &right {
            let mut combined = prefix.clone();
            combined.extend(suffix.iter().copied());
            out.push(combined);
        }
    }
    if out.len() > 64 {
        return Err("brace expansion is too large");
    }
    Ok(out)
}

fn check_glob_segments(atoms: &[GlobAtom]) -> Result<(), &'static str> {
    let mut segment = Vec::new();
    let flush = |segment: &mut Vec<GlobAtom>| -> Result<(), &'static str> {
        if segment.is_empty() {
            return Err("empty path segment");
        }
        let dots = segment
            .iter()
            .all(|atom| matches!(atom, GlobAtom::Lit('.')));
        if dots && (segment.len() == 1 || segment.len() == 2) {
            return Err("'.' / '..' path segment");
        }
        segment.clear();
        Ok(())
    };
    for atom in atoms {
        if matches!(atom, GlobAtom::Slash) {
            flush(&mut segment)?;
        } else {
            segment.push(*atom);
        }
    }
    flush(&mut segment)?;
    Ok(())
}

/// Seatbelt regex for one dest-deny glob under an RW prefix.
///
/// `**/.env` matches `prefix/.env` and `prefix/sub/.env`. Interior `**`
/// is recursive (`src/**/*.pem` matches `src/x.pem` and `src/a/b.pem`).
/// ASCII letters become `[Aa]` so Seatbelt matches the case-insensitive
/// userspace glob dialect. SBPL has no in-tree `(?i)` support.
/// Used by macOS wrap and by the dialect table test on every OS.
/// Seatbelt regex for a glob that expands to one pattern.
///
/// A brace glob uses [`dest_deny_glob_regexes`]. `None` means the glob
/// is invalid or has more than one alternative. It does not mean the
/// name is allowed.
pub fn dest_deny_glob_regex(prefix: &str, glob: &str) -> Option<String> {
    let mut all = dest_deny_glob_regexes(prefix, glob)?;
    if all.len() == 1 { all.pop() } else { None }
}

/// One Seatbelt regex per brace alternative. Do not join them with `|`.
pub fn dest_deny_glob_regexes(prefix: &str, glob: &str) -> Option<Vec<String>> {
    let alts = parse_deny_glob(glob).ok()?;
    let prefix = case_fold_regex_letters(prefix);
    let mut out = Vec::with_capacity(alts.len());
    for alt in alts {
        out.push(regex_for_atoms(&prefix, &alt)?);
    }
    Some(out)
}

fn regex_for_atoms(prefix: &str, atoms: &[GlobAtom]) -> Option<String> {
    let mut atoms = atoms;
    let nested = matches!(atoms, [GlobAtom::Double, GlobAtom::Slash, ..]);
    if nested {
        atoms = &atoms[2..];
    }
    let trailing_dir = matches!(atoms, [.., GlobAtom::Slash, GlobAtom::Double]);
    if trailing_dir {
        atoms = &atoms[..atoms.len() - 2];
    }
    if atoms.is_empty() && !trailing_dir {
        return None;
    }
    // A pattern that is only `**` matches every name under the prefix.
    // `(.*/)?` matches a trailing slash, so a file would stay outside
    // the Seatbelt rule.
    if atoms.len() == 1 && matches!(atoms[0], GlobAtom::Double) {
        return Some(format!("^{prefix}(/.*)?$"));
    }
    let mut body = String::new();
    let mut i = 0;
    while i < atoms.len() {
        match atoms[i] {
            GlobAtom::Double if double_is_standalone(atoms, i) => {
                body.push_str("(.*/)?");
                i += 1;
                if i < atoms.len() && matches!(atoms[i], GlobAtom::Slash) {
                    i += 1;
                }
            }
            GlobAtom::Double => {
                // Glued `**` stays inside the segment. It does not cross `/`.
                body.push_str("[^/]*[^/]*");
                i += 1;
            }
            GlobAtom::Star => {
                body.push_str("[^/]*");
                i += 1;
            }
            GlobAtom::Slash => {
                body.push('/');
                i += 1;
            }
            GlobAtom::Lit(c) => {
                push_regex_literal(&mut body, c);
                i += 1;
            }
        }
    }
    if trailing_dir {
        body.push_str("(/.*)?");
    }
    if nested {
        Some(format!("^{prefix}/(.*/)?{body}$"))
    } else {
        Some(format!("^{prefix}/{body}$"))
    }
}

fn push_regex_literal(body: &mut String, c: char) {
    if c == '/' {
        // A slash byte is the directory separator in this regex. A literal
        // slash atom is one character inside a segment, which a
        // slash-separated path does not contain. `$` then `/` matches nothing:
        // `$` is the end, and `/` still has to match.
        body.push('$');
        body.push('/');
        return;
    }
    if matches!(
        c,
        '.' | '+' | '?' | '(' | ')' | '[' | ']' | '|' | '^' | '$' | '{' | '}' | '*' | '\\'
    ) {
        body.push('\\');
    }
    push_ascii_letter_class(body, c);
}

fn push_ascii_letter_class(out: &mut String, c: char) {
    if c.is_ascii_alphabetic() {
        out.push('[');
        out.push(c.to_ascii_uppercase());
        out.push(c.to_ascii_lowercase());
        out.push(']');
    } else {
        out.push(c);
    }
}

fn case_fold_regex_letters(s: &str) -> String {
    let mut out = String::new();
    let mut escaped = false;
    for c in s.chars() {
        if escaped {
            out.push(c);
            escaped = false;
            continue;
        }
        if c == '\\' {
            out.push('\\');
            escaped = true;
            continue;
        }
        push_ascii_letter_class(&mut out, c);
    }
    out
}

pub fn path_matches_deny_glob(pattern: &str, path: &str) -> bool {
    let Ok(alts) = parse_glob_for_match(pattern) else {
        return false;
    };
    alts.iter().any(|alt| alt_matches_text(alt, path))
}

fn alt_matches_text(alt: &[GlobAtom], path: &str) -> bool {
    if segments_match(alt, &slash_segments(&prepare_match_path(path))) {
        return true;
    }
    // `prepare_match_path` turns `\` into `/` so `C:\.env` matches `**/.env`.
    // A literal backslash atom is a byte in the name, which is what the
    // Seatbelt regex matches. Compare that form with `\` kept.
    if alt.iter().any(|atom| matches!(atom, GlobAtom::Lit('\\'))) {
        return segments_match(alt, &slash_segments(&fold_case_keep_backslash(path)));
    }
    false
}

fn segments_match(alt: &[GlobAtom], segs: &[String]) -> bool {
    let pat = atoms_to_segments(alt);
    let pat_refs: Vec<&str> = pat.iter().map(String::as_str).collect();
    let seg_refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    match_glob_segments(&pat_refs, &seg_refs)
}

fn slash_segments(path: &str) -> Vec<String> {
    path.split('/')
        .filter(|seg| !seg.is_empty())
        .map(str::to_string)
        .collect()
}

fn prepare_match_path(path: &str) -> String {
    windows_secret_spelling(&normalize_glob_text(&path.replace('\\', "/")))
}

fn fold_case_keep_backslash(path: &str) -> String {
    #[cfg(target_os = "macos")]
    {
        macos_apfs_deny_text(path)
    }
    #[cfg(not(target_os = "macos"))]
    {
        path.to_ascii_lowercase()
    }
}

/// `**` is its own segment only when a slash, or an end, is on both sides.
/// `foo**` and `a**b` stay inside one segment and cannot cross `/`.
fn double_is_standalone(atoms: &[GlobAtom], index: usize) -> bool {
    let prev_boundary = index == 0 || matches!(atoms[index - 1], GlobAtom::Slash);
    let next_boundary = index + 1 == atoms.len() || matches!(atoms[index + 1], GlobAtom::Slash);
    prev_boundary && next_boundary
}

fn atoms_to_segments(atoms: &[GlobAtom]) -> Vec<String> {
    let mut segs = Vec::new();
    let mut current = String::new();
    let mut lits = String::new();
    for (index, atom) in atoms.iter().copied().enumerate() {
        match atom {
            GlobAtom::Slash => {
                append_folded_literals(&mut lits, &mut current);
                segs.push(std::mem::take(&mut current));
            }
            GlobAtom::Double if double_is_standalone(atoms, index) => {
                append_folded_literals(&mut lits, &mut current);
                if !current.is_empty() {
                    segs.push(std::mem::take(&mut current));
                }
                segs.push("**".to_string());
            }
            GlobAtom::Double => {
                append_folded_literals(&mut lits, &mut current);
                current.push('*');
                current.push('*');
            }
            GlobAtom::Star => {
                append_folded_literals(&mut lits, &mut current);
                current.push('*');
            }
            GlobAtom::Lit(c) => lits.push(c),
        }
    }
    append_folded_literals(&mut lits, &mut current);
    if !current.is_empty() {
        segs.push(current);
    }
    segs.retain(|seg| !seg.is_empty());
    segs
}

fn append_folded_literals(lits: &mut String, current: &mut String) {
    if lits.is_empty() {
        return;
    }
    let folded = fold_glob_literal_run(lits);
    lits.clear();
    for c in folded.chars() {
        // `match_star` treats `\` as an escape. A literal backslash or star
        // has to be written as an escaped byte or it consumes the next one.
        if c == '\\' || c == '*' {
            current.push('\\');
        }
        current.push(c);
    }
}

/// APFS compares a whole component. Folding one code point at a time
/// does not compose a decomposed pattern with a composed path.
fn fold_glob_literal_run(text: &str) -> String {
    #[cfg(target_os = "macos")]
    {
        macos_apfs_deny_component(text)
    }
    #[cfg(not(target_os = "macos"))]
    {
        text.to_ascii_lowercase()
    }
}

/// Win32 opens `name.`, `name `, and `name::$DATA` as `name`.
/// An extended `//?/` path is the literal spelling.
#[cfg(windows)]
fn strip_drive_current(path: &str) -> &str {
    if !is_filesystem_dest(path) {
        return path;
    }
    let bytes = path.as_bytes();
    if bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes.get(2) != Some(&b'/')
    {
        return &path[2..];
    }
    path
}

fn windows_secret_spelling(path: &str) -> String {
    #[cfg(windows)]
    {
        if path.starts_with("//?/") {
            return path.to_string();
        }
        // `C:.env` is not a filesystem dest, so the drive prefix stays.
        // `C:.ssh/config` still is: the slash is the current directory
        // on that drive.
        let path = strip_drive_current(path);
        let (dir, name) = match path.rfind('/') {
            Some(i) => (&path[..=i], &path[i + 1..]),
            None => ("", path),
        };
        let name = name.trim_end_matches([' ', '.']);
        let name = name.split(':').next().unwrap_or(name);
        let name = name.trim_end_matches([' ', '.']);
        if name.is_empty() {
            return path.to_string();
        }
        format!("{dir}{name}")
    }
    #[cfg(not(windows))]
    {
        path.to_string()
    }
}

pub fn path_is_denied_glob(globs: &[String], path: &str) -> bool {
    first_matching_deny_glob(globs, path).is_some()
}

fn first_matching_deny_glob(globs: &[String], path: &str) -> Option<String> {
    deny_glob_name(first_matching_deny_glob_under(globs, path, None))
}

/// `".."` means the path left the workspace. It is not a deny glob.
fn deny_glob_name(glob: Option<String>) -> Option<String> {
    glob.filter(|name| name != "..")
}

/// Glob match for `path` relative to `root` when `root` is set.
///
/// Slash-globs are anchored at the workspace, after stripping either
/// firmlink spelling (`/tmp` and `/private/tmp`). A `..` that leaves the
/// root is denied. Single-segment globs (`*.pem`, `id_rsa`) also match
/// the basename. `**/` globs still match paths outside the root.
pub fn path_is_denied_under_root(globs: &[String], path: &str, root: &Path) -> bool {
    first_matching_deny_glob_under(globs, path, Some(root)).is_some()
}

fn first_matching_deny_glob_under(
    globs: &[String],
    path: &str,
    root: Option<&Path>,
) -> Option<String> {
    let compiled = compile_deny_globs(globs);
    first_compiled_under(&compiled, path, root)
}

fn first_compiled_under(
    compiled: &CompiledDenyGlobs,
    path: &str,
    root: Option<&Path>,
) -> Option<String> {
    let Some(root) = root else {
        return first_compiled_unscoped(compiled, path);
    };
    let had_dotdot = path.split(['/', '\\']).any(|seg| seg == "..");
    let Some(collapsed) = lexical_absolute(path) else {
        return Some("..".to_string());
    };
    let (match_path, outside) = match strip_workspace_root(&collapsed, root) {
        Some(rel) => (rel, false),
        None if had_dotdot => return Some("..".to_string()),
        None => (collapsed, true),
    };
    let template = is_env_template_basename(&match_path);
    let base = match_path.rsplit('/').next().unwrap_or(match_path.as_str());
    any_compiled_match(&compiled.globs, &match_path, base, outside, template)
}

/// Collapse `.` and `..`. `Err` is not used; `None` means `..` left the
/// filesystem root.
fn lexical_absolute(path: &str) -> Option<String> {
    let norm = normalize_glob_text(path);
    let absolute = norm.starts_with('/');
    let mut segs = Vec::new();
    for seg in norm.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            // `/..` stays at the filesystem root.
            let _ = segs.pop();
            continue;
        }
        segs.push(seg);
    }
    if absolute {
        Some(format!("/{}", segs.join("/")))
    } else {
        Some(segs.join("/"))
    }
}

fn strip_workspace_root(path: &str, root: &Path) -> Option<String> {
    let path_segs = lexical_absolute(path)?;
    for spelling in firmlink_spellings(root) {
        let Some(root_s) = lexical_absolute(&path_as_glob(&spelling)) else {
            continue;
        };
        if let Some(rel) = strip_prefix_path(&path_segs, &root_s) {
            return Some(rel);
        }
    }
    None
}

fn strip_prefix_path(path: &str, root: &str) -> Option<String> {
    let path = path.trim_end_matches('/');
    let root = root.trim_end_matches('/');
    if path.eq_ignore_ascii_case(root) {
        return Some(String::new());
    }
    let prefix = format!("{root}/");
    if path.len() >= prefix.len()
        && path.is_char_boundary(prefix.len())
        && path[..prefix.len()].eq_ignore_ascii_case(&prefix)
    {
        return Some(path[prefix.len()..].to_string());
    }
    None
}

fn firmlink_spellings(path: &Path) -> Vec<PathBuf> {
    let mut out = vec![path.to_path_buf()];
    if let Some(alias) = firmlink_alias_path(path)
        && !out.iter().any(|p| p == &alias)
    {
        out.push(alias);
    }
    out
}

fn firmlink_alias_path(path: &Path) -> Option<PathBuf> {
    let raw = path.to_str()?.replace('\\', "/");
    const PAIRS: [(&str, &str); 3] = [
        ("/tmp", "/private/tmp"),
        ("/var", "/private/var"),
        ("/etc", "/private/etc"),
    ];
    for (public, private) in PAIRS {
        if raw == public || raw.starts_with(&format!("{public}/")) {
            return Some(PathBuf::from(format!(
                "{private}{}",
                raw.strip_prefix(public).unwrap_or("")
            )));
        }
        if raw == private || raw.starts_with(&format!("{private}/")) {
            return Some(PathBuf::from(format!(
                "{public}{}",
                raw.strip_prefix(private).unwrap_or("")
            )));
        }
    }
    None
}

struct CompiledDenyGlobs {
    globs: Vec<CompiledGlob>,
}

struct CompiledGlob {
    raw: String,
    alts: Vec<CompiledAlt>,
}

struct CompiledAlt {
    segments: Vec<String>,
    slashed: bool,
    leading_recursive: bool,
    has_backslash_lit: bool,
}

fn compile_deny_globs(globs: &[String]) -> CompiledDenyGlobs {
    CompiledDenyGlobs {
        globs: globs.iter().map(|glob| compile_one_glob(glob)).collect(),
    }
}

fn compile_one_glob(glob: &str) -> CompiledGlob {
    let Ok(alts) = parse_glob_for_match(glob) else {
        return CompiledGlob {
            raw: glob.to_string(),
            alts: Vec::new(),
        };
    };
    CompiledGlob {
        raw: glob.to_string(),
        alts: alts
            .into_iter()
            .map(|alt| {
                let slashed = alt.iter().any(|atom| matches!(atom, GlobAtom::Slash));
                let leading_recursive =
                    matches!(alt.as_slice(), [GlobAtom::Double, GlobAtom::Slash, ..]);
                let has_backslash_lit = alt.iter().any(|atom| matches!(atom, GlobAtom::Lit('\\')));
                CompiledAlt {
                    segments: atoms_to_segments(&alt),
                    slashed,
                    leading_recursive,
                    has_backslash_lit,
                }
            })
            .collect(),
    }
}

fn first_compiled_unscoped(compiled: &CompiledDenyGlobs, path: &str) -> Option<String> {
    let template = is_env_template_basename(path);
    let base = path.rsplit(['/', '\\']).next().unwrap_or(path);
    any_compiled_match(&compiled.globs, path, base, false, template)
}

/// One path split, then every compiled glob. `glob_matches_candidate`
/// still parses and splits on each glob. That form is the behavior check.
fn any_compiled_match(
    globs: &[CompiledGlob],
    full: &str,
    base: &str,
    outside: bool,
    template: bool,
) -> Option<String> {
    let prepared = prepare_match_path(full);
    let segs: Vec<&str> = prepared.split('/').filter(|seg| !seg.is_empty()).collect();
    let mut memo = Vec::new();
    globs
        .iter()
        .find(|glob| {
            if template && is_default_env_star_glob(&glob.raw) {
                return false;
            }
            compiled_glob_matches(glob, full, &segs, base, outside, &mut memo)
        })
        .map(|glob| glob.raw.clone())
}

fn compiled_glob_matches(
    glob: &CompiledGlob,
    full: &str,
    full_segs: &[&str],
    base: &str,
    outside: bool,
    memo: &mut Vec<Option<bool>>,
) -> bool {
    glob.alts.iter().any(|alt| {
        if outside && alt.slashed && !alt.leading_recursive {
            return false;
        }
        if alt_matches_segs(alt, full_segs, memo) {
            return true;
        }
        if alt.has_backslash_lit && alt_matches_backslash(alt, full, memo) {
            return true;
        }
        if !alt.slashed {
            let prepared = prepare_match_path(base);
            let segs: Vec<&str> = prepared.split('/').filter(|seg| !seg.is_empty()).collect();
            if alt_matches_segs(alt, &segs, memo) {
                return true;
            }
            if alt.has_backslash_lit && alt_matches_backslash(alt, base, memo) {
                return true;
            }
        }
        false
    })
}

fn alt_matches_backslash(alt: &CompiledAlt, path: &str, memo: &mut Vec<Option<bool>>) -> bool {
    let folded = fold_case_keep_backslash(path);
    let segs: Vec<&str> = folded.split('/').filter(|seg| !seg.is_empty()).collect();
    alt_matches_segs(alt, &segs, memo)
}

fn alt_matches_segs(alt: &CompiledAlt, segs: &[&str], memo: &mut Vec<Option<bool>>) -> bool {
    let pat: Vec<&str> = alt.segments.iter().map(String::as_str).collect();
    match_glob_segments_into(&pat, segs, memo)
}

#[cfg(test)]
fn glob_matches_candidate(glob: &str, full: &str, base: &str, outside: bool) -> bool {
    let Ok(alts) = parse_glob_for_match(glob) else {
        return false;
    };
    alts.iter().any(|alt| {
        let slashed = alt.iter().any(|atom| matches!(atom, GlobAtom::Slash));
        let leading_recursive = matches!(alt.as_slice(), [GlobAtom::Double, GlobAtom::Slash, ..]);
        if outside && slashed && !leading_recursive {
            return false;
        }
        if alt_matches_text(alt, full) {
            return true;
        }
        !slashed && alt_matches_text(alt, base)
    })
}

#[cfg(test)]
mod compiled_glob_tests {
    use super::{
        DenyPolicy, any_compiled_match, compile_deny_globs, default_secret_denies,
        dest_deny_glob_only, glob_matches_candidate, is_default_env_star_glob,
        is_env_template_basename,
    };
    use std::time::{Duration, Instant};

    fn slow_first(globs: &[String], path: &str, outside: bool) -> Option<String> {
        let template = is_env_template_basename(path);
        let base = path.rsplit(['/', '\\']).next().unwrap_or(path);
        globs
            .iter()
            .find(|glob| {
                if template && is_default_env_star_glob(glob) {
                    return false;
                }
                glob_matches_candidate(glob, path, base, outside)
            })
            .cloned()
    }

    #[test]
    fn compiled_globs_match_the_parser_on_each_sample() {
        let globs = default_secret_denies();
        let compiled = compile_deny_globs(&globs);
        let samples = [
            ".env",
            "foo/.env",
            r"C:\ws\.env",
            "foo/.env.local",
            "foo/.env.example",
            "foo/.env.template",
            "Lib/site-packages/certifi/cacert.pem",
            "Lib/os.py",
            "id_rsa",
            "dir/id_rsa",
            "credentials.json",
            "not-credentials.json",
            "a/secrets/b.txt",
            "notes.txt",
            "auth-x.json",
            "foo/gateway/pairing.json",
            r"C:\Users\a\AppData\Local\Programs\Python\Python311\Lib\encodings\utf_8.py",
            "CACERT.PEM",
        ];
        for path in samples {
            for outside in [false, true] {
                let slow = slow_first(&globs, path, outside);
                let base = path.rsplit(['/', '\\']).next().unwrap_or(path);
                let template = is_env_template_basename(path);
                let fast = any_compiled_match(&compiled.globs, path, base, outside, template);
                assert_eq!(slow, fast, "{path} outside={outside}");
            }
        }
        let anchored = vec!["foo/*.pem".to_string(), "*.key".to_string()];
        let compiled = compile_deny_globs(&anchored);
        for path in [
            "foo/cacert.pem",
            "other/cacert.pem",
            "token.key",
            "dir/token.key",
        ] {
            for outside in [false, true] {
                let slow = slow_first(&anchored, path, outside);
                let base = path.rsplit(['/', '\\']).next().unwrap_or(path);
                let fast = any_compiled_match(&compiled.globs, path, base, outside, false);
                assert_eq!(slow, fast, "{path} outside={outside}");
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn unwalked_glob_fast_path_matches_dest_deny_glob_only() {
        let policy = DenyPolicy::default();
        let samples = [
            ".env",
            "foo/.env",
            r"C:\ws\.env",
            "foo/.env.local",
            "foo/.env.example",
            "foo/.env.template",
            "Lib/site-packages/certifi/cacert.pem",
            "Lib/os.py",
            "id_rsa",
            "dir/id_rsa",
            "credentials.json",
            "not-credentials.json",
            "a/secrets/b.txt",
            "notes.txt",
            "auth-x.json",
            "foo/gateway/pairing.json",
            r"C:\Users\a\AppData\Local\Programs\Python\Python311\Lib\encodings\utf_8.py",
            "CACERT.PEM",
            ".ssh/known_hosts",
            ".kube/config",
            ".docker/config.json",
            "id_ed25519",
            "dir/id_ed25519",
            ".gnupg/private-keys-v1.d/secret",
            "gateway/pairing.json",
        ];
        for path in samples {
            let fast = super::unwalked_win::unwalked_fast_glob(&policy, path);
            let slow = dest_deny_glob_only(std::path::Path::new(path), path.to_string(), &policy)
                .and_then(|deny| deny.matched);
            assert_eq!(fast, slow, "{path}");
        }
        let extra = DenyPolicy::with_extra(["**/notes.txt".to_string()]);
        let path = "dir/notes.txt";
        let fast = super::unwalked_win::unwalked_fast_glob(&extra, path);
        let slow = dest_deny_glob_only(std::path::Path::new(path), path.to_string(), &extra)
            .and_then(|deny| deny.matched);
        assert_eq!(fast, slow, "extra glob");
        assert!(fast.is_some(), "notes.txt was treated as a default miss");
    }

    #[test]
    fn compiled_globs_cover_a_python_sized_list_quickly() {
        let policy = DenyPolicy::default();
        let paths: Vec<std::path::PathBuf> = (0..12_000)
            .map(|i| {
                std::path::PathBuf::from(format!("C:/Py/Lib/site-packages/pkg{}/mod.py", i % 80))
            })
            .collect();
        let started = Instant::now();
        let mut hits = 0usize;
        for path in &paths {
            if dest_deny_glob_only(path, path.display().to_string(), &policy).is_some() {
                hits += 1;
            }
        }
        let took = started.elapsed();
        assert_eq!(hits, 0, "plain .py files are not secrets");
        assert!(
            took < Duration::from_secs(2),
            "glob match of {} paths took {took:?}",
            paths.len()
        );
    }
}

pub(crate) fn is_default_env_star_glob(pattern: &str) -> bool {
    pattern.trim().eq_ignore_ascii_case("**/.env.*")
}

/// Literal file and directory names to pre-create for one dest-deny glob.
///
/// Brace alternatives and backslash escapes are expanded first. A slash
/// atom, a star, or a double-star in the occupied component is not a
/// literal name.
#[cfg(any(test, target_os = "linux", feature = "docker"))]
pub(crate) fn dest_deny_occupy_names(glob: &str) -> Vec<(String, bool)> {
    let Ok(alts) = parse_deny_glob(glob) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for alt in &alts {
        let Some((name, is_dir)) = occupy_alt(alt) else {
            continue;
        };
        if let Some((_, dir)) = out.iter_mut().find(|(existing, _)| existing == &name) {
            *dir |= is_dir;
            continue;
        }
        out.push((name, is_dir));
    }
    out
}

#[cfg(any(test, target_os = "linux", feature = "docker"))]
fn occupy_alt(mut atoms: &[GlobAtom]) -> Option<(String, bool)> {
    if matches!(atoms, [GlobAtom::Double, GlobAtom::Slash, ..]) {
        atoms = &atoms[2..];
    }
    if matches!(atoms, [.., GlobAtom::Slash, GlobAtom::Double]) {
        let head = &atoms[..atoms.len() - 2];
        return literal_occupy_name(head).map(|name| (name, true));
    }
    literal_occupy_name(atoms).map(|name| (name, false))
}

#[cfg(any(test, target_os = "linux", feature = "docker"))]
fn literal_occupy_name(atoms: &[GlobAtom]) -> Option<String> {
    if atoms.is_empty() {
        return None;
    }
    let mut name = String::new();
    for atom in atoms {
        match atom {
            GlobAtom::Lit(c) => name.push(*c),
            _ => return None,
        }
    }
    if !is_plain_occupy_name(&name) {
        return None;
    }
    Some(name)
}

#[cfg(any(test, target_os = "linux", feature = "docker"))]
fn is_plain_occupy_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['*', '?', '[', '/', '\\'])
}

fn path_as_glob(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn normalize_glob_text(s: &str) -> String {
    let slashed = s.replace('\\', "/");
    #[cfg(target_os = "macos")]
    {
        macos_apfs_deny_text(&slashed)
    }
    #[cfg(not(target_os = "macos"))]
    {
        slashed.to_ascii_lowercase()
    }
}

/// One path component in APFS comparison form: NFC, then Unicode lowercase.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn macos_apfs_deny_component(seg: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    seg.nfc().collect::<String>().to_lowercase()
}

/// Slash form used by the macOS deny compare.
///
/// Empty segments stay, so `foo//bar` is still an empty-segment glob.
/// Only non-empty components are folded.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn macos_apfs_deny_text(path: &str) -> String {
    path.split('/')
        .map(|seg| {
            if seg.is_empty() {
                String::new()
            } else {
                macos_apfs_deny_component(seg)
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn match_glob_segments(pat: &[&str], path: &[&str]) -> bool {
    let mut memo = Vec::new();
    match_glob_segments_into(pat, path, &mut memo)
}

fn match_glob_segments_into(pat: &[&str], path: &[&str], memo: &mut Vec<Option<bool>>) -> bool {
    let need = (pat.len() + 1).saturating_mul(path.len() + 1);
    memo.clear();
    memo.resize(need, None);
    match_glob_at(pat, path, memo, 0, 0)
}

/// Repeated `**` segments are exponential without this table.
/// Fifteen `**` plus a final `z` did not return on a 25-segment path.
fn match_glob_at(
    pat: &[&str],
    path: &[&str],
    memo: &mut [Option<bool>],
    pat_i: usize,
    path_i: usize,
) -> bool {
    let slot = pat_i * (path.len() + 1) + path_i;
    if let Some(done) = memo[slot] {
        return done;
    }
    let matched = match pat.get(pat_i) {
        None => path_i == path.len(),
        Some(&"**") => {
            if pat_i + 1 == pat.len() {
                true
            } else {
                (path_i..=path.len()).any(|next| match_glob_at(pat, path, memo, pat_i + 1, next))
            }
        }
        Some(segment) => {
            path_i < path.len()
                && glob_segment(segment, path[path_i])
                && match_glob_at(pat, path, memo, pat_i + 1, path_i + 1)
        }
    };
    memo[slot] = Some(matched);
    matched
}

fn glob_segment(pat: &str, text: &str) -> bool {
    match_star(pat.as_bytes(), text.as_bytes())
}

/// `*` is the only wildcard. One saved star keeps this linear in the
/// pattern and the text. The recursive split of every star is exponential:
/// twenty stars and a final `z` never returns on a short name.
fn match_star(pat: &[u8], text: &[u8]) -> bool {
    let mut pat_i = 0;
    let mut text_i = 0;
    let mut star_pat: Option<usize> = None;
    let mut star_text = 0;
    while text_i < text.len() {
        if pat_i + 1 < pat.len() && pat[pat_i] == b'\\' {
            if pat[pat_i + 1] == text[text_i] {
                pat_i += 2;
                text_i += 1;
            } else if let Some(saved) = star_pat {
                star_text += 1;
                text_i = star_text;
                pat_i = saved + 1;
            } else {
                return false;
            }
        } else if pat_i < pat.len() && pat[pat_i] == b'*' {
            star_pat = Some(pat_i);
            star_text = text_i;
            pat_i += 1;
        } else if pat_i < pat.len() && pat[pat_i] == text[text_i] {
            pat_i += 1;
            text_i += 1;
        } else if let Some(saved) = star_pat {
            star_text += 1;
            text_i = star_text;
            pat_i = saved + 1;
        } else {
            return false;
        }
    }
    while pat_i < pat.len() && pat[pat_i] == b'*' {
        pat_i += 1;
    }
    pat_i == pat.len()
}

#[derive(Debug)]
enum HardlinkHit {
    Allowed,
    Denied { sibling: Option<String> },
}

/// Earliest deny glob wins. Equal globs use the basename so the
/// reported sibling does not follow directory order.
fn denied_basename_rank(
    globs: &[String],
    path: &Path,
    root: Option<&Path>,
) -> Option<(usize, String)> {
    let glob = first_matching_deny_glob_under(globs, &path_as_glob(path), root)?;
    if glob == ".." {
        return None;
    }
    let idx = globs
        .iter()
        .position(|candidate| candidate == &glob)
        .unwrap_or(usize::MAX);
    let base = path.file_name()?.to_string_lossy().into_owned();
    Some((idx, base))
}

fn prefer_sibling(best: Option<(usize, String)>, next: (usize, String)) -> Option<(usize, String)> {
    match best {
        None => Some(next),
        Some((idx, name)) if next.0 < idx || (next.0 == idx && next.1 < name) => Some(next),
        Some(kept) => Some(kept),
    }
}

fn hardlink_sibling_denied(path: &Path, canon: Option<&Path>, policy: &DenyPolicy) -> bool {
    matches!(
        hardlink_sibling_hit(path, canon, policy, None),
        HardlinkHit::Denied { .. }
    )
}

fn hardlink_sibling_hit(
    path: &Path,
    canon: Option<&Path>,
    policy: &DenyPolicy,
    root: Option<&Path>,
) -> HardlinkHit {
    #[cfg(unix)]
    {
        hardlink_sibling_hit_unix(path, canon, policy, root)
    }
    #[cfg(windows)]
    {
        hardlink_sibling_hit_windows(path, canon, policy, root)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, canon, policy, root);
        HardlinkHit::Allowed
    }
}

#[cfg(unix)]
#[derive(Clone)]
struct SiblingSeen {
    dev: u64,
    ino: u64,
    path: PathBuf,
}

#[cfg(unix)]
#[derive(Clone)]
enum ParentScan {
    Entries(Vec<SiblingSeen>),
    Unreadable,
}

#[cfg(unix)]
enum ParentStep {
    Next,
    Break,
    Deny,
}

#[cfg(unix)]
struct ParentFold {
    step: ParentStep,
    found_add: u64,
    best: Option<(usize, String)>,
}

#[cfg(unix)]
thread_local! {
    static HARDLINK_SCAN_DEPTH: Cell<u32> = const { Cell::new(0) };
    static HARDLINK_PARENT_SCANS: RefCell<Option<HashMap<PathBuf, ParentScan>>> =
        const { RefCell::new(None) };
    static HARDLINK_DIR_READS: Cell<u32> = const { Cell::new(0) };
    #[cfg(test)]
    static TEST_LINK_DIRS: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
}

/// Shares parent-directory hardlink scans for one `run` collect.
/// Nested collects keep the outer map. Dropping the outermost scope
/// drops it, so a later `why` scans its own parent again.
#[cfg(unix)]
pub(crate) struct HardlinkScanScope;

#[cfg(unix)]
impl HardlinkScanScope {
    pub(crate) fn new() -> Self {
        HARDLINK_SCAN_DEPTH.with(|depth| {
            if depth.get() == 0 {
                HARDLINK_PARENT_SCANS.with(|scans| *scans.borrow_mut() = Some(HashMap::new()));
            }
            depth.set(depth.get() + 1);
        });
        Self
    }
}

#[cfg(unix)]
impl Drop for HardlinkScanScope {
    fn drop(&mut self) {
        HARDLINK_SCAN_DEPTH.with(|depth| {
            let next = depth.get().saturating_sub(1);
            depth.set(next);
            if next == 0 {
                HARDLINK_PARENT_SCANS.with(|scans| *scans.borrow_mut() = None);
            }
        });
    }
}

#[cfg(unix)]
fn note_hardlink_dir_read() {
    HARDLINK_DIR_READS.with(|n| n.set(n.get().saturating_add(1)));
}

#[cfg(all(unix, test))]
fn reset_hardlink_dir_reads() {
    HARDLINK_DIR_READS.with(|n| n.set(0));
}

#[cfg(all(unix, test))]
fn hardlink_dir_reads() -> u32 {
    HARDLINK_DIR_READS.with(|n| n.get())
}

#[cfg(unix)]
fn read_parent_siblings(parent: &Path) -> ParentScan {
    use std::os::unix::fs::MetadataExt;

    note_hardlink_dir_read();
    let entries = match std::fs::read_dir(parent) {
        Ok(rd) => rd,
        Err(_) => return ParentScan::Unreadable,
    };
    let mut seen = Vec::new();
    for entry in entries.flatten() {
        let entry_path = entry.path();
        let sibling_meta = match std::fs::symlink_metadata(&entry_path) {
            Ok(meta) => meta,
            Err(_) => continue,
        };
        if sibling_meta.file_type().is_dir() {
            continue;
        }
        seen.push(SiblingSeen {
            dev: sibling_meta.dev(),
            ino: sibling_meta.ino(),
            path: entry_path,
        });
    }
    ParentScan::Entries(seen)
}

#[cfg(unix)]
fn with_parent_siblings<R>(parent: &Path, f: impl FnOnce(&ParentScan) -> R) -> R {
    let in_scope = HARDLINK_PARENT_SCANS.with(|slot| slot.borrow().is_some());
    if !in_scope {
        let scan = read_parent_siblings(parent);
        return f(&scan);
    }
    let hit = HARDLINK_PARENT_SCANS.with(|slot| {
        slot.borrow()
            .as_ref()
            .is_some_and(|map| map.contains_key(parent))
    });
    if hit {
        return HARDLINK_PARENT_SCANS.with(|slot| {
            let borrowed = slot.borrow();
            let scan = borrowed
                .as_ref()
                .and_then(|map| map.get(parent))
                .unwrap_or(&ParentScan::Unreadable);
            f(scan)
        });
    }
    let scan = read_parent_siblings(parent);
    let result = f(&scan);
    HARDLINK_PARENT_SCANS.with(|slot| {
        if let Some(map) = slot.borrow_mut().as_mut() {
            map.insert(parent.to_path_buf(), scan);
        }
    });
    result
}

#[cfg(unix)]
fn hardlink_sibling_hit_unix(
    path: &Path,
    canon: Option<&Path>,
    policy: &DenyPolicy,
    root: Option<&Path>,
) -> HardlinkHit {
    use std::os::unix::fs::MetadataExt;

    let meta = match canon
        .map(std::fs::metadata)
        .unwrap_or_else(|| std::fs::symlink_metadata(path))
    {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return HardlinkHit::Denied { sibling: None };
        }
        Err(_) => return HardlinkHit::Allowed,
    };
    // Directory nlink counts children, not extra names for this inode.
    if meta.file_type().is_dir() {
        return HardlinkHit::Allowed;
    }
    let nlink = meta.nlink();
    if nlink <= 1 {
        return HardlinkHit::Allowed;
    }
    let mut parents = Vec::new();
    push_scan_parent(&mut parents, path.parent());
    if let Some(c) = canon {
        push_scan_parent(&mut parents, c.parent());
    }
    if parents.is_empty() {
        return HardlinkHit::Denied { sibling: None };
    }
    let mut found = 0u64;
    let mut best: Option<(usize, String)> = None;
    for parent in &parents {
        let folded = fold_link_parent(parent, meta.dev(), meta.ino(), policy, root, best, true);
        found += folded.found_add;
        best = folded.best;
        match folded.step {
            ParentStep::Next => {}
            ParentStep::Break => break,
            ParentStep::Deny => return HardlinkHit::Denied { sibling: None },
        }
    }
    if let Some((_, sibling)) = best {
        return HardlinkHit::Denied {
            sibling: Some(sibling),
        };
    }
    if found < nlink {
        for parent in extra_link_dirs() {
            let key = std::fs::canonicalize(&parent).unwrap_or(parent);
            if parents.iter().any(|seen| seen == &key) {
                continue;
            }
            parents.push(key.clone());
            let folded = fold_link_parent(&key, meta.dev(), meta.ino(), policy, root, best, false);
            found += folded.found_add;
            best = folded.best;
            if best.is_some() || found >= nlink {
                break;
            }
        }
    }
    if let Some((_, sibling)) = best {
        return HardlinkHit::Denied {
            sibling: Some(sibling),
        };
    }
    if found < nlink {
        HardlinkHit::Denied { sibling: None }
    } else {
        HardlinkHit::Allowed
    }
}

/// PATH plus the Ubuntu cargo coreutils multicall directory.
///
/// A multicall `echo` is one inode with a name in `/usr/bin` and another
/// under `/usr/lib/cargo/bin/coreutils`. The parents of one path do not
/// list every name. An unseen name still denies when those directories
/// do not account for `nlink`.
#[cfg(unix)]
fn extra_link_dirs() -> Vec<PathBuf> {
    #[cfg(test)]
    {
        let hooked = TEST_LINK_DIRS.with(|dirs| dirs.borrow().clone());
        if !hooked.is_empty() {
            return hooked;
        }
    }
    let mut dirs = Vec::new();
    if let Some(path) = std::env::var_os("PATH") {
        dirs.extend(std::env::split_paths(&path));
    }
    for extra in [
        "/bin",
        "/usr/bin",
        "/usr/lib/cargo/bin",
        "/usr/lib/cargo/bin/coreutils",
    ] {
        dirs.push(PathBuf::from(extra));
    }
    dirs
}

#[cfg(unix)]
fn fold_link_parent(
    parent: &Path,
    dev: u64,
    ino: u64,
    policy: &DenyPolicy,
    root: Option<&Path>,
    best: Option<(usize, String)>,
    missing_denies: bool,
) -> ParentFold {
    with_parent_siblings(parent, |scan| match scan {
        ParentScan::Unreadable => {
            let step = if missing_denies && best.is_none() {
                ParentStep::Deny
            } else if missing_denies {
                ParentStep::Break
            } else {
                ParentStep::Next
            };
            ParentFold {
                step,
                found_add: 0,
                best,
            }
        }
        ParentScan::Entries(entries) => {
            let mut found_add = 0u64;
            let mut best = best;
            for sibling in entries {
                if sibling.dev != dev || sibling.ino != ino {
                    continue;
                }
                found_add += 1;
                if let Some(rank) = denied_basename_rank(policy.globs(), &sibling.path, root) {
                    best = prefer_sibling(best, rank);
                }
            }
            ParentFold {
                step: ParentStep::Next,
                found_add,
                best,
            }
        }
    })
}

#[cfg(unix)]
fn push_scan_parent(parents: &mut Vec<PathBuf>, parent: Option<&Path>) {
    let parent = match parent {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        Some(_) => PathBuf::from("."),
        None => return,
    };
    let key = std::fs::canonicalize(&parent).unwrap_or(parent);
    if !parents.iter().any(|p| p == &key) {
        parents.push(key);
    }
}

/// Win32 `ERROR_NO_MORE_FILES` (FindNextFile).
#[cfg(any(windows, test))]
const WIN_ERROR_NO_MORE_FILES: u32 = 18;
/// Win32 `ERROR_HANDLE_EOF` (FindNextFileNameW).
#[cfg(any(windows, test))]
const WIN_ERROR_HANDLE_EOF: u32 = 38;

#[cfg(any(windows, test))]
fn win_find_next_exhausted(err: u32) -> bool {
    err == WIN_ERROR_NO_MORE_FILES || err == WIN_ERROR_HANDLE_EOF
}

/// Dest-deny from NTFS names plus `nNumberOfLinks`.
/// Incomplete listing (`names.len() < nlink`) is HardlinkSibling.
#[cfg(any(windows, test))]
fn hardlink_hit_from_win_names(
    names: &[std::ffi::OsString],
    nlink: u32,
    policy: &DenyPolicy,
    root: Option<&Path>,
) -> HardlinkHit {
    if names.len() < nlink as usize {
        return HardlinkHit::Denied { sibling: None };
    }
    if names.len() <= 1 {
        return HardlinkHit::Allowed;
    }
    let mut best: Option<(usize, String)> = None;
    for n in names {
        let s = n.to_string_lossy().replace('\\', "/");
        if let Some(rank) = denied_basename_rank(policy.globs(), Path::new(&s), root) {
            best = prefer_sibling(best, rank);
        }
    }
    if let Some((_, sibling)) = best {
        return HardlinkHit::Denied {
            sibling: Some(sibling),
        };
    }
    HardlinkHit::Allowed
}

/// `MetadataExt::file_index` is unstable (`windows_by_handle`). List names
/// with FindFirstFileNameW instead.
#[cfg(windows)]
fn hardlink_sibling_hit_windows(
    path: &Path,
    canon: Option<&Path>,
    policy: &DenyPolicy,
    root: Option<&Path>,
) -> HardlinkHit {
    let probe = canon.unwrap_or(path);
    let meta = match std::fs::metadata(probe) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return HardlinkHit::Denied { sibling: None };
        }
        Err(_) => return HardlinkHit::Allowed,
    };
    if meta.is_dir() {
        return HardlinkHit::Allowed;
    }
    let nlink = match win_path_by_handle(probe) {
        Ok(info) => info.nlink,
        Err(_) => return HardlinkHit::Denied { sibling: None },
    };
    match win_hardlink_names(probe) {
        Ok(names) => hardlink_hit_from_win_names(&names, nlink, policy, root),
        Err(_) => HardlinkHit::Denied { sibling: None },
    }
}

#[cfg(windows)]
fn win_hardlink_names(path: &Path) -> std::io::Result<Vec<std::ffi::OsString>> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};

    type Handle = *mut core::ffi::c_void;
    type Dword = u32;
    const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
    const ERROR_MORE_DATA: Dword = 234;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn FindFirstFileNameW(
            lp_file_name: *const u16,
            dw_flags: Dword,
            string_length: *mut Dword,
            link_name: *mut u16,
        ) -> Handle;
        fn FindNextFileNameW(
            h_find_stream: Handle,
            string_length: *mut Dword,
            link_name: *mut u16,
        ) -> i32;
        fn FindClose(h_find_file: Handle) -> i32;
        fn GetLastError() -> Dword;
    }

    struct FindNameHandle(Handle);
    impl Drop for FindNameHandle {
        fn drop(&mut self) {
            if self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` came from FindFirstFileNameW.
                unsafe {
                    FindClose(self.0);
                }
                self.0 = INVALID_HANDLE_VALUE;
            }
        }
    }

    fn wide_to_os(buf: &[u16], claimed: usize) -> std::ffi::OsString {
        let end = buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(claimed.min(buf.len()));
        std::ffi::OsString::from_wide(&buf[..end])
    }

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut len: Dword = 256;
    let mut buf = vec![0u16; 256];
    let handle = loop {
        // SAFETY: `wide` is a NUL-terminated path; `buf` is at least `len` units.
        let h = unsafe { FindFirstFileNameW(wide.as_ptr(), 0, &mut len, buf.as_mut_ptr()) };
        if h != INVALID_HANDLE_VALUE {
            break FindNameHandle(h);
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_MORE_DATA {
            buf.resize(len as usize, 0);
            continue;
        }
        return Err(std::io::Error::from_raw_os_error(err as i32));
    };

    let mut names = vec![wide_to_os(&buf, len as usize)];
    loop {
        len = buf.len() as Dword;
        // SAFETY: `handle.0` came from FindFirstFileNameW; `buf` matches `len`.
        let ok = unsafe { FindNextFileNameW(handle.0, &mut len, buf.as_mut_ptr()) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_MORE_DATA {
                buf.resize(len as usize, 0);
                continue;
            }
            if win_find_next_exhausted(err) {
                break;
            }
            return Err(std::io::Error::from_raw_os_error(err as i32));
        }
        names.push(wide_to_os(&buf, len as usize));
    }
    Ok(names)
}

#[cfg(windows)]
struct WinHandleInfo {
    volume: u32,
    index: u64,
    nlink: u32,
}

#[cfg(all(windows, test))]
thread_local! {
    static WIN_PATH_BY_HANDLE_CALLS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    static WIN_PATH_BY_HANDLE_PATHS: std::cell::RefCell<Vec<PathBuf>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(all(windows, test))]
pub(crate) fn reset_win_path_by_handle_calls() {
    WIN_PATH_BY_HANDLE_CALLS.with(|calls| calls.set(0));
    WIN_PATH_BY_HANDLE_PATHS.with(|paths| paths.borrow_mut().clear());
}

#[cfg(all(windows, test))]
pub(crate) fn win_path_by_handle_calls() -> u32 {
    WIN_PATH_BY_HANDLE_CALLS.with(|calls| calls.get())
}

#[cfg(all(windows, test))]
pub(crate) fn win_path_by_handle_opened(path: &Path) -> bool {
    WIN_PATH_BY_HANDLE_PATHS.with(|paths| paths.borrow().iter().any(|seen| seen == path))
}

#[cfg(windows)]
fn win_path_by_handle(path: &Path) -> std::io::Result<WinHandleInfo> {
    #[cfg(test)]
    {
        WIN_PATH_BY_HANDLE_CALLS.with(|calls| calls.set(calls.get().saturating_add(1)));
        WIN_PATH_BY_HANDLE_PATHS.with(|paths| paths.borrow_mut().push(path.to_path_buf()));
    }
    use std::os::windows::ffi::OsStrExt;

    type Handle = *mut core::ffi::c_void;
    type Dword = u32;
    const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
    const FILE_READ_ATTRIBUTES: Dword = 0x0080;
    const FILE_SHARE_READ: Dword = 0x0001;
    const FILE_SHARE_WRITE: Dword = 0x0002;
    const FILE_SHARE_DELETE: Dword = 0x0004;
    const OPEN_EXISTING: Dword = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: Dword = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: Dword = 0x0020_0000;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: Dword,
            dw_share_mode: Dword,
            lp_security_attributes: *mut core::ffi::c_void,
            dw_creation_disposition: Dword,
            dw_flags_and_attributes: Dword,
            h_template_file: Handle,
        ) -> Handle;
        fn CloseHandle(h_object: Handle) -> i32;
        fn GetLastError() -> Dword;
    }

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `wide` is a NUL-terminated path.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            core::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            core::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        let err = unsafe { GetLastError() };
        return Err(std::io::Error::from_raw_os_error(err as i32));
    }
    let info = win_handle_info(handle);
    unsafe {
        CloseHandle(handle);
    }
    info
}

#[cfg(windows)]
fn win_handle_info(handle: *mut core::ffi::c_void) -> std::io::Result<WinHandleInfo> {
    type Dword = u32;

    #[repr(C)]
    struct ByHandleFileInformation {
        dw_file_attributes: Dword,
        ft_creation_time_lo: Dword,
        ft_creation_time_hi: Dword,
        ft_last_access_time_lo: Dword,
        ft_last_access_time_hi: Dword,
        ft_last_write_time_lo: Dword,
        ft_last_write_time_hi: Dword,
        dw_volume_serial_number: Dword,
        n_file_size_high: Dword,
        n_file_size_low: Dword,
        n_number_of_links: Dword,
        n_file_index_high: Dword,
        n_file_index_low: Dword,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFileInformationByHandle(
            h_file: *mut core::ffi::c_void,
            lp_file_information: *mut ByHandleFileInformation,
        ) -> i32;
        fn GetLastError() -> Dword;
    }

    let mut info = ByHandleFileInformation {
        dw_file_attributes: 0,
        ft_creation_time_lo: 0,
        ft_creation_time_hi: 0,
        ft_last_access_time_lo: 0,
        ft_last_access_time_hi: 0,
        ft_last_write_time_lo: 0,
        ft_last_write_time_hi: 0,
        dw_volume_serial_number: 0,
        n_file_size_high: 0,
        n_file_size_low: 0,
        n_number_of_links: 0,
        n_file_index_high: 0,
        n_file_index_low: 0,
    };
    // SAFETY: `handle` is an open file handle; `info` is the Win32 layout.
    let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        return Err(std::io::Error::from_raw_os_error(err as i32));
    }
    Ok(WinHandleInfo {
        volume: info.dw_volume_serial_number,
        index: (u64::from(info.n_file_index_high) << 32) | u64::from(info.n_file_index_low),
        nlink: info.n_number_of_links,
    })
}

/// File identity from the parent directory listing.
///
/// `CreateFileW` on the file can fail while a scanner holds it without
/// sharing. The parent listing still carries the 128-bit id, which is
/// the same id `FileIdInfo` returns for an open handle.
#[cfg(windows)]
#[cfg_attr(not(any(test, feature = "mxc")), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DirectoryListedId {
    pub volume: u64,
    pub file_id: u128,
    pub is_file: bool,
    pub reparse: bool,
}

/// One directory entry, queried by name. Does not open the file.
#[cfg(windows)]
#[cfg_attr(not(any(test, feature = "mxc")), allow(dead_code))]
pub(crate) fn directory_listed_identity(path: &Path) -> Option<DirectoryListedId> {
    use std::os::windows::ffi::OsStrExt;

    type Handle = *mut core::ffi::c_void;
    type Dword = u32;
    const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
    const FILE_LIST_DIRECTORY: Dword = 0x0001;
    const FILE_SHARE_READ: Dword = 0x0001;
    const FILE_SHARE_WRITE: Dword = 0x0002;
    const FILE_SHARE_DELETE: Dword = 0x0004;
    const OPEN_EXISTING: Dword = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: Dword = 0x0200_0000;
    const FILE_ATTRIBUTE_DIRECTORY: Dword = 0x10;
    const FILE_ATTRIBUTE_REPARSE_POINT: Dword = 0x400;
    const FILE_ID_EXTD: Dword = 60;
    const FILE_ID_INFO: i32 = 18;
    const STATUS_SUCCESS: u32 = 0;
    const STATUS_BUFFER_OVERFLOW: u32 = 0x8000_0005;

    #[repr(C)]
    struct IoStatus {
        status: usize,
        information: usize,
    }
    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *mut u16,
    }
    #[repr(C)]
    struct FileIdInfo {
        volume: u64,
        file_id: [u8; 16],
    }
    const _: () = assert!(std::mem::offset_of!(UnicodeString, buffer) == 8);

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileW(
            name: *const u16,
            access: Dword,
            share: Dword,
            security: *mut core::ffi::c_void,
            disposition: Dword,
            flags: Dword,
            template: Handle,
        ) -> Handle;
        fn CloseHandle(handle: Handle) -> i32;
        fn GetFileInformationByHandleEx(
            file: Handle,
            class: i32,
            buffer: *mut core::ffi::c_void,
            size: Dword,
        ) -> i32;
    }
    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtQueryDirectoryFile(
            handle: Handle,
            event: Handle,
            apc: *mut core::ffi::c_void,
            apc_ctx: *mut core::ffi::c_void,
            io: *mut core::ffi::c_void,
            buffer: *mut u8,
            length: Dword,
            class: Dword,
            single: u8,
            file_name: *mut core::ffi::c_void,
            restart: u8,
        ) -> i32;
    }

    let parent = path.parent()?;
    let name = path.file_name()?;
    let mut wide_name: Vec<u16> = name.encode_wide().collect();
    if wide_name.is_empty() || wide_name.len() > (u16::MAX as usize) / 2 {
        return None;
    }
    let wide_dir: Vec<u16> = parent
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe {
        CreateFileW(
            wide_dir.as_ptr(),
            FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            core::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            core::ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return None;
    }
    struct CloseDir(Handle);
    impl Drop for CloseDir {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
    let dir = CloseDir(handle);
    let mut id_info = std::mem::MaybeUninit::<FileIdInfo>::uninit();
    let volume_ok = unsafe {
        GetFileInformationByHandleEx(
            dir.0,
            FILE_ID_INFO,
            id_info.as_mut_ptr().cast(),
            std::mem::size_of::<FileIdInfo>() as Dword,
        )
    };
    if volume_ok == 0 {
        return None;
    }
    let volume = unsafe { id_info.assume_init() }.volume;
    let mut query_name = UnicodeString {
        length: (wide_name.len() * 2) as u16,
        maximum_length: (wide_name.len() * 2) as u16,
        buffer: wide_name.as_mut_ptr(),
    };
    let mut raw = vec![0u8; 4096];
    let mut io = IoStatus {
        status: 0,
        information: 0,
    };
    let status = unsafe {
        NtQueryDirectoryFile(
            dir.0,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            (&mut io as *mut IoStatus).cast(),
            raw.as_mut_ptr(),
            raw.len() as Dword,
            FILE_ID_EXTD,
            1,
            (&mut query_name as *mut UnicodeString).cast(),
            1,
        )
    };
    let bits = status as u32;
    if bits != STATUS_SUCCESS && bits != STATUS_BUFFER_OVERFLOW {
        return None;
    }
    let valid = io.information.min(raw.len());
    if valid < 88 {
        return None;
    }
    let bytes = &raw[..valid];
    let attrs = u32::from_le_bytes(bytes[56..60].try_into().ok()?);
    let mut file_id = [0u8; 16];
    file_id.copy_from_slice(bytes.get(72..88)?);
    let id = u128::from_le_bytes(file_id);
    if id == 0 {
        return None;
    }
    Some(DirectoryListedId {
        volume,
        file_id: id,
        is_file: attrs & FILE_ATTRIBUTE_DIRECTORY == 0,
        reparse: attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0,
    })
}

#[cfg(all(test, windows))]
#[test]
fn directory_listing_tells_two_files_apart() {
    let dir = tempfile::tempdir().expect("temp");
    let left = dir.path().join("cacert.pem");
    let right = dir.path().join("allsans.pem");
    std::fs::write(&left, b"left").expect("left");
    std::fs::write(&right, b"right").expect("right");
    let left_id = directory_listed_identity(&left).expect("left id");
    let right_id = directory_listed_identity(&right).expect("right id");
    assert_ne!(
        (left_id.volume, left_id.file_id),
        (right_id.volume, right_id.file_id)
    );
    assert!(left_id.is_file && right_id.is_file);
    assert!(!left_id.reparse && !right_id.reparse);
}

/// Ordinary files are not opened with `CreateFileW`. Streams each listed
/// id; the caller keeps only dest-deny matches. `Ok(true)` means Windows
/// class 60 (128-bit file id). Unix and class 37 return `Ok(false)`.
#[cfg(any(unix, windows))]
pub(crate) fn unwalked_file_ids(
    root: &Path,
    visit: &mut dyn FnMut(&Path, u64, u128) -> Result<(), String>,
) -> Result<bool, String> {
    #[cfg(unix)]
    {
        unwalked_file_ids_dir(root, visit)?;
        Ok(false)
    }
    #[cfg(windows)]
    {
        let mut wide_id = false;
        unwalked_file_ids_dir(root, visit, None, &mut wide_id)?;
        Ok(wide_id)
    }
}

#[cfg(unix)]
fn unwalked_file_ids_dir(
    dir: &Path,
    visit: &mut dyn FnMut(&Path, u64, u128) -> Result<(), String>,
) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let rd = std::fs::read_dir(dir).map_err(|err| format!("{}: {err}", dir.display()))?;
    for ent in rd {
        let ent = ent.map_err(|err| format!("{}: {err}", dir.display()))?;
        let path = ent.path();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if name == "." || name == ".." {
            continue;
        }
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(_) => continue,
        };
        if meta.file_type().is_dir() {
            unwalked_file_ids_dir(&path, visit)?;
            continue;
        }
        if meta.file_type().is_file() && meta.ino() != 0 {
            visit(&path, meta.dev(), meta.ino() as u128)?;
        }
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn directory_info_class_rejected(status: u32) -> bool {
    matches!(
        status,
        0xC000_0002 | // STATUS_NOT_IMPLEMENTED
        0xC000_0003 | // STATUS_INVALID_INFO_CLASS
        0xC000_000D | // STATUS_INVALID_PARAMETER
        0xC000_00BB // STATUS_NOT_SUPPORTED
    )
}

#[cfg(windows)]
fn unwalked_file_ids_dir(
    dir: &Path,
    visit: &mut dyn FnMut(&Path, u64, u128) -> Result<(), String>,
    class: Option<u32>,
    wide_id: &mut bool,
) -> Result<(), String> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};

    type Handle = *mut core::ffi::c_void;
    type Dword = u32;
    const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
    const FILE_LIST_DIRECTORY: Dword = 0x0001;
    const FILE_SHARE_READ: Dword = 0x0001;
    const FILE_SHARE_WRITE: Dword = 0x0002;
    const FILE_SHARE_DELETE: Dword = 0x0004;
    const OPEN_EXISTING: Dword = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: Dword = 0x0200_0000;
    const FILE_ATTRIBUTE_DIRECTORY: Dword = 0x10;
    const FILE_ID_BOTH: Dword = 37;
    const FILE_ID_EXTD: Dword = 60;
    const FILE_ID_INFO: i32 = 18;
    const STATUS_NO_MORE_FILES: u32 = 0x8000_0006;
    const STATUS_BUFFER_OVERFLOW: u32 = 0x8000_0005;

    #[repr(C)]
    struct IoStatus {
        status: usize,
        information: usize,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileW(
            name: *const u16,
            access: Dword,
            share: Dword,
            security: *mut core::ffi::c_void,
            disposition: Dword,
            flags: Dword,
            template: Handle,
        ) -> Handle;
        fn CloseHandle(handle: Handle) -> i32;
        fn GetFileInformationByHandleEx(
            file: Handle,
            class: i32,
            buffer: *mut core::ffi::c_void,
            size: Dword,
        ) -> i32;
    }
    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtQueryDirectoryFile(
            handle: Handle,
            event: Handle,
            apc: *mut core::ffi::c_void,
            apc_ctx: *mut core::ffi::c_void,
            io: *mut core::ffi::c_void,
            buffer: *mut u8,
            length: Dword,
            class: Dword,
            single: u8,
            file_name: *mut core::ffi::c_void,
            restart: u8,
        ) -> i32;
    }

    struct Owned(Handle);
    impl Drop for Owned {
        fn drop(&mut self) {
            if self.0 != INVALID_HANDLE_VALUE {
                unsafe { CloseHandle(self.0) };
                self.0 = INVALID_HANDLE_VALUE;
            }
        }
    }

    let wide: Vec<u16> = dir
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            core::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            core::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(format!(
            "cannot list {}; child was not started",
            dir.display()
        ));
    }
    let directory_volume = |handle: Handle, wide_id: bool| -> u64 {
        if !wide_id {
            return win_handle_info(handle)
                .map(|info| u64::from(info.volume))
                .unwrap_or(0);
        }
        #[repr(C)]
        struct FileIdInfo {
            volume: u64,
            file_id: [u8; 16],
        }
        let mut info = std::mem::MaybeUninit::<FileIdInfo>::uninit();
        let ok = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FILE_ID_INFO,
                info.as_mut_ptr().cast(),
                std::mem::size_of::<FileIdInfo>() as Dword,
            )
        };
        if ok == 0 {
            return 0;
        }
        unsafe { info.assume_init().volume }
    };
    let owned = Owned(handle);
    let mut class_id = class.unwrap_or(FILE_ID_BOTH);
    let mut volume = directory_volume(owned.0, class_id == FILE_ID_EXTD);
    let mut raw = vec![0u64; 8192];
    let mut restart = 1u8;
    let mut subdirs = Vec::new();
    let mut saw_entries = false;
    loop {
        let mut io = IoStatus {
            status: 0,
            information: 0,
        };
        let status = unsafe {
            NtQueryDirectoryFile(
                owned.0,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                (&mut io as *mut IoStatus).cast(),
                raw.as_mut_ptr().cast(),
                (raw.len() * 8) as Dword,
                class_id,
                0,
                core::ptr::null_mut(),
                restart,
            )
        };
        let bits = status as u32;
        if class.is_none()
            && !saw_entries
            && restart == 1
            && class_id == FILE_ID_BOTH
            && directory_info_class_rejected(bits)
        {
            class_id = FILE_ID_EXTD;
            *wide_id = true;
            volume = directory_volume(owned.0, true);
            continue;
        }
        restart = 0;
        if bits == STATUS_NO_MORE_FILES {
            break;
        }
        if directory_info_class_rejected(bits) || bits & 0xC000_0000 == 0xC000_0000 {
            return Err(format!(
                "cannot list {} (status {bits:#x}); child was not started",
                dir.display()
            ));
        }
        if status != 0 && bits != STATUS_BUFFER_OVERFLOW && bits != STATUS_NO_MORE_FILES {
            return Err(format!(
                "cannot list {} (status {bits:#x}); child was not started",
                dir.display()
            ));
        }
        saw_entries = true;
        let (id_off, id_len, name_off) = if class_id == FILE_ID_EXTD {
            (72usize, 16usize, 88usize)
        } else {
            (96usize, 8usize, 104usize)
        };
        let valid = io.information.min(raw.len() * 8);
        let bytes = unsafe { std::slice::from_raw_parts(raw.as_ptr().cast::<u8>(), valid) };
        let mut offset = 0usize;
        loop {
            if offset + name_off > bytes.len() {
                break;
            }
            let next = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
            let attrs = u32::from_le_bytes(bytes[offset + 56..offset + 60].try_into().unwrap());
            let name_len =
                u32::from_le_bytes(bytes[offset + 60..offset + 64].try_into().unwrap()) as usize;
            let id_at = offset + id_off;
            let name_at = offset + name_off;
            if name_at + name_len > bytes.len()
                || id_at + id_len > bytes.len()
                || !name_len.is_multiple_of(2)
            {
                break;
            }
            let file_id = if id_len == 16 {
                let mut wide_id = [0u8; 16];
                wide_id.copy_from_slice(&bytes[id_at..id_at + 16]);
                u128::from_le_bytes(wide_id)
            } else {
                u128::from(u64::from_le_bytes(
                    bytes[id_at..id_at + 8].try_into().unwrap(),
                ))
            };
            let units: Vec<u16> = bytes[name_at..name_at + name_len]
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect();
            let name = std::ffi::OsString::from_wide(&units);
            let text = name.to_string_lossy();
            if text != "." && text != ".." {
                let path = dir.join(&name);
                if attrs & FILE_ATTRIBUTE_DIRECTORY != 0 {
                    subdirs.push(path);
                } else if file_id != 0 {
                    visit(&path, volume, file_id)?;
                }
            }
            if next == 0 {
                break;
            }
            offset += next;
        }
    }
    drop(owned);
    for sub in subdirs {
        unwalked_file_ids_dir(&sub, visit, Some(class_id), wide_id)?;
    }
    Ok(())
}

#[cfg(windows)]
mod unwalked_win {
    use super::{
        DenyPolicy, DestDeny, DestDenyKind, cached_deny_glob, directory_info_class_rejected,
        loose_entry_id, loose_entry_id_extd, path_as_glob, win_handle_info,
    };
    use std::collections::{HashMap, HashSet};
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, OnceLock};

    #[cfg(test)]
    use std::cell::Cell;

    type DirHandle = *mut core::ffi::c_void;
    const INVALID_HANDLE_VALUE: DirHandle = -1isize as DirHandle;
    const FILE_LIST_DIRECTORY: u32 = 0x0001;
    const FILE_SHARE_READ: u32 = 0x0001;
    const FILE_SHARE_WRITE: u32 = 0x0002;
    const FILE_SHARE_DELETE: u32 = 0x0004;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    const FILE_ID_BOTH: u32 = 37;
    const FILE_ID_EXTD: u32 = 60;
    const FILE_ID_INFO: i32 = 18;
    /// Eight unpinned roots. Pinned test entries can raise the length.
    /// Eviction lists again later; it does not drop denies in place of a scan.
    const UNWALKED_CACHE_CAP: usize = 8;
    /// Junction cycles stop by file id. This only keeps a broken cycle off the stack.
    const UNWALKED_DEPTH_LIMIT: usize = 4096;

    #[cfg(test)]
    pub(crate) type OpenErrorHook = fn(&Path) -> Option<std::io::Error>;

    #[cfg(test)]
    thread_local! {
        static UNWALKED_DIRECTORY_LISTS: Cell<usize> = const { Cell::new(0) };
        static UNWALKED_BEFORE_DIR_TIME_RECHECK: Cell<Option<fn(&Path)>> =
            const { Cell::new(None) };
        static UNWALKED_OPEN_ERROR: Cell<Option<OpenErrorHook>> = const { Cell::new(None) };
    }

    fn note_unwalked_directory_list() {
        #[cfg(test)]
        UNWALKED_DIRECTORY_LISTS.with(|slot| slot.set(slot.get().saturating_add(1)));
    }

    fn unwalked_before_dir_time_recheck(dir: &Path) {
        #[cfg(test)]
        UNWALKED_BEFORE_DIR_TIME_RECHECK.with(|slot| {
            if let Some(hook) = slot.get() {
                hook(dir);
            }
        });
        #[cfg(not(test))]
        {
            let _ = dir;
        }
    }

    #[cfg(test)]
    pub(crate) fn reset_unwalked_directory_lists() {
        UNWALKED_DIRECTORY_LISTS.with(|slot| slot.set(0));
    }

    #[cfg(test)]
    pub(crate) fn unwalked_directory_lists() -> usize {
        UNWALKED_DIRECTORY_LISTS.with(|slot| slot.get())
    }

    #[cfg(test)]
    pub(crate) fn set_unwalked_before_dir_time_recheck(hook: Option<fn(&Path)>) {
        UNWALKED_BEFORE_DIR_TIME_RECHECK.with(|slot| slot.set(hook));
    }

    /// `Some` replaces `CreateFileW`. `None` opens for real.
    /// A process-wide hook would leak into other tests on this crate.
    fn unwalked_forced_open_error(path: &Path) -> Option<std::io::Error> {
        #[cfg(test)]
        {
            UNWALKED_OPEN_ERROR.with(|slot| slot.get().and_then(|hook| hook(path)))
        }
        #[cfg(not(test))]
        {
            let _ = path;
            None
        }
    }

    #[cfg(test)]
    pub(crate) fn set_unwalked_open_error(hook: Option<OpenErrorHook>) {
        UNWALKED_OPEN_ERROR.with(|slot| slot.set(hook));
    }

    #[derive(Clone, Debug)]
    pub(crate) struct UnwalkedRelativeDeny {
        pub relative: PathBuf,
        pub kind: DestDenyKind,
        pub matched: Option<String>,
    }

    #[derive(Debug)]
    pub(crate) enum UnwalkedWalkError {
        Io {
            dir: PathBuf,
            err: std::io::Error,
        },
        Cap {
            dir: PathBuf,
            #[allow(dead_code)]
            rows: Vec<UnwalkedRelativeDeny>,
        },
    }

    pub(crate) struct UnwalkedReadOutcome {
        pub rows: Vec<UnwalkedRelativeDeny>,
        pub root_final: PathBuf,
        /// `lexical_clean` of the caller path is the same directory the handle opened.
        pub lexical_same: bool,
    }

    fn io_at(dir: &Path, err: std::io::Error) -> UnwalkedWalkError {
        UnwalkedWalkError::Io {
            dir: dir.to_path_buf(),
            err,
        }
    }

    /// Collapse `.` and `..` without resolving symlinks or changing case.
    pub(crate) fn lexical_clean(path: &Path) -> PathBuf {
        let mut cleaned = PathBuf::new();
        for component in path.components() {
            match component {
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir => {
                    if cleaned.file_name().is_some() {
                        cleaned.pop();
                    }
                }
                other => cleaned.push(other.as_os_str()),
            }
        }
        cleaned
    }

    #[derive(Clone)]
    struct DirGen {
        relative: PathBuf,
        volume: u64,
        file_id: u128,
        write_time: u64,
        change_time: u64,
    }

    #[derive(Clone)]
    struct AliasGen {
        relative: PathBuf,
        volume: u64,
        file_id: u128,
    }

    #[derive(Clone)]
    struct NameId {
        relative: PathBuf,
        list_volume: u64,
        file_id: u128,
    }

    #[derive(Clone)]
    struct UnwalkedCacheEntry {
        root_volume: u64,
        root_file_id: u128,
        globs: std::sync::Arc<Vec<String>>,
        /// Glob rows and in-tree hardlink siblings. Outside siblings are not a
        /// property of this directory generation.
        relative_denies: Vec<UnwalkedRelativeDeny>,
        directories: Vec<DirGen>,
        aliases: Vec<AliasGen>,
        names: Vec<NameId>,
        wide: bool,
    }

    struct Slot {
        generation: u64,
        seq: u64,
        entry: UnwalkedCacheEntry,
    }

    #[derive(Default)]
    struct UnwalkedCache {
        slots: HashMap<(u64, u128), Slot>,
        pins: HashSet<(u64, u128)>,
        next_gen: u64,
        next_seq: u64,
    }

    struct Candidate {
        generation: u64,
        directories: Vec<DirGen>,
        aliases: Vec<AliasGen>,
        names: Vec<NameId>,
        denies: Vec<UnwalkedRelativeDeny>,
        wide: bool,
    }

    fn cache_lock() -> std::sync::MutexGuard<'static, UnwalkedCache> {
        static CACHE: OnceLock<Mutex<UnwalkedCache>> = OnceLock::new();
        CACHE
            .get_or_init(|| Mutex::new(UnwalkedCache::default()))
            .lock()
            .unwrap_or_else(|err| err.into_inner())
    }

    fn evict_oldest_unpinned(cache: &mut UnwalkedCache) -> bool {
        let oldest = cache
            .slots
            .iter()
            .filter(|(key, _)| !cache.pins.contains(*key))
            .min_by_key(|(_, slot)| slot.seq)
            .map(|(key, _)| *key);
        match oldest {
            Some(key) => {
                cache.slots.remove(&key);
                true
            }
            None => false,
        }
    }

    fn cache_store(volume: u64, file_id: u128, entry: UnwalkedCacheEntry) {
        let mut cache = cache_lock();
        let key = (volume, file_id);
        if !cache.slots.contains_key(&key) {
            while cache.slots.len() >= UNWALKED_CACHE_CAP {
                if !evict_oldest_unpinned(&mut cache) {
                    break;
                }
            }
        }
        let generation = cache.next_gen;
        cache.next_gen = cache.next_gen.wrapping_add(1);
        let seq = cache.next_seq;
        cache.next_seq = cache.next_seq.wrapping_add(1);
        cache.slots.insert(
            key,
            Slot {
                generation,
                seq,
                entry,
            },
        );
    }

    fn joined_relative(root: &Path, relative: &Path) -> PathBuf {
        if relative.as_os_str().is_empty() {
            root.to_path_buf()
        } else {
            root.join(relative)
        }
    }

    fn directories_match(root: &Path, dirs: &[DirGen]) -> bool {
        for dir in dirs {
            // Do not lexical-clean. `..` across a junction is a different object.
            let path = joined_relative(root, &dir.relative);
            let Ok(id) = open_dir_identity(&path) else {
                return false;
            };
            if id.volume != dir.volume
                || id.file_id != dir.file_id
                || id.write_time != dir.write_time
                || id.change_time != dir.change_time
            {
                return false;
            }
        }
        true
    }

    fn aliases_match(root: &Path, aliases: &[AliasGen]) -> bool {
        for alias in aliases {
            let path = joined_relative(root, &alias.relative);
            let Ok(id) = open_dir_key(&path) else {
                return false;
            };
            if id.volume != alias.volume || id.file_id != alias.file_id {
                return false;
            }
        }
        true
    }

    fn cache_hit(
        root: &Path,
        volume: u64,
        file_id: u128,
        policy: &DenyPolicy,
    ) -> Option<Candidate> {
        let key = (volume, file_id);
        let copied = {
            let cache = cache_lock();
            let slot = cache.slots.get(&key)?;
            if slot.entry.root_volume != volume
                || slot.entry.root_file_id != file_id
                || slot.entry.globs.as_slice() != policy.globs()
            {
                return None;
            }
            Candidate {
                generation: slot.generation,
                directories: slot.entry.directories.clone(),
                aliases: slot.entry.aliases.clone(),
                names: slot.entry.names.clone(),
                denies: slot.entry.relative_denies.clone(),
                wide: slot.entry.wide,
            }
        };
        if !directories_match(root, &copied.directories) || !aliases_match(root, &copied.aliases) {
            return None;
        }
        let cache = cache_lock();
        let slot = cache.slots.get(&key)?;
        if slot.generation != copied.generation || slot.entry.globs.as_slice() != policy.globs() {
            return None;
        }
        Some(copied)
    }

    struct DirKey {
        volume: u64,
        file_id: u128,
    }

    struct DirIdentity {
        volume: u64,
        file_id: u128,
        write_time: u64,
        change_time: u64,
    }

    struct OwnedDir(DirHandle);

    impl Drop for OwnedDir {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe { CloseHandle(self.0) };
                self.0 = INVALID_HANDLE_VALUE;
            }
        }
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            security: *mut core::ffi::c_void,
            disposition: u32,
            flags: u32,
            template: DirHandle,
        ) -> DirHandle;
        fn CloseHandle(handle: DirHandle) -> i32;
        fn GetFileInformationByHandleEx(
            file: DirHandle,
            class: i32,
            buffer: *mut core::ffi::c_void,
            size: u32,
        ) -> i32;
        fn GetFinalPathNameByHandleW(
            file: DirHandle,
            buffer: *mut u16,
            size: u32,
            flags: u32,
        ) -> u32;
    }

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtQueryDirectoryFile(
            handle: DirHandle,
            event: DirHandle,
            apc: *mut core::ffi::c_void,
            apc_ctx: *mut core::ffi::c_void,
            io: *mut core::ffi::c_void,
            buffer: *mut u8,
            length: u32,
            class: u32,
            single: u8,
            file_name: *mut core::ffi::c_void,
            restart: u8,
        ) -> i32;
    }

    /// Wide name passed to `CreateFileW`, including the NUL.
    /// `capable` is true only when that pointer can name the object.
    /// `verbatim_component` is a trailing dot or space that is not `.` or `..`.
    pub(crate) struct DirectoryOpenName {
        pub(crate) wide: Vec<u16>,
        pub(crate) capable: bool,
        /// Read by write-deny admit. Unused when the `nono` feature is off.
        #[cfg_attr(not(feature = "nono"), allow(dead_code))]
        pub(crate) verbatim_component: bool,
    }

    /// `MAX_PATH` is 260 UTF-16 units including the NUL.
    const MAX_PATH_WITHOUT_NUL: usize = 259;

    /// One name for the open and for the `NotFound` skip.
    /// Do not lexical-clean: `..` across a junction is a different object.
    pub(crate) fn directory_open_name(path: &Path) -> DirectoryOpenName {
        let raw: Vec<u16> = path.as_os_str().encode_wide().collect();
        if starts_with_verbatim(&raw) {
            let capable = !raw.contains(&u16::from(b'/'));
            let needs = component_needs_verbatim(&raw);
            return finish_open_name(raw, capable, needs);
        }
        let units: Vec<u16> = raw
            .into_iter()
            .map(|unit| {
                if unit == u16::from(b'/') {
                    u16::from(b'\\')
                } else {
                    unit
                }
            })
            .collect();
        // `//?/` becomes `\\?\` here. Do not add a second prefix.
        if starts_with_verbatim(&units) {
            let needs = component_needs_verbatim(&units);
            return finish_open_name(units, true, needs);
        }
        let long = units.len() > MAX_PATH_WITHOUT_NUL;
        let dot = has_dot_component(&units);
        let needs = component_needs_verbatim(&units);
        let drive = is_drive_absolute(&units) || is_unc_absolute(&units);
        // A path that is only `.` or `..` stays unprefixed so Win32 still
        // resolves a junction. A trailing dot next to `..` is not that path:
        // leaving it capable would skip the real directory as NotFound.
        if dot && needs {
            return finish_open_name(units, false, needs);
        }
        if dot {
            return finish_open_name(units, !long, needs);
        }
        if drive && (long || needs) {
            return finish_open_name(prefix_verbatim(&units), true, needs);
        }
        // `\\?\` cannot name a relative path. Fail closed so Win32 cannot
        // strip a trailing dot or space and open a different object.
        if needs {
            return finish_open_name(units, false, needs);
        }
        if long {
            return finish_open_name(units, false, needs);
        }
        finish_open_name(units, true, needs)
    }

    fn finish_open_name(
        mut units: Vec<u16>,
        capable: bool,
        verbatim_component: bool,
    ) -> DirectoryOpenName {
        units.push(0);
        DirectoryOpenName {
            wide: units,
            capable,
            verbatim_component,
        }
    }

    fn starts_with_verbatim(units: &[u16]) -> bool {
        units.len() >= 4
            && units[0] == u16::from(b'\\')
            && units[1] == u16::from(b'\\')
            && units[2] == u16::from(b'?')
            && units[3] == u16::from(b'\\')
    }

    fn is_drive_absolute(units: &[u16]) -> bool {
        let Some(lead) = units
            .first()
            .copied()
            .and_then(|unit| u8::try_from(unit).ok())
        else {
            return false;
        };
        units.len() >= 3
            && lead.is_ascii_alphabetic()
            && units[1] == u16::from(b':')
            && units[2] == u16::from(b'\\')
    }

    fn is_unc_absolute(units: &[u16]) -> bool {
        if units.len() < 5 || units[0] != u16::from(b'\\') || units[1] != u16::from(b'\\') {
            return false;
        }
        if units[2] == u16::from(b'?') || units[2] == u16::from(b'.') {
            return false;
        }
        let rest = &units[2..];
        let Some(server_end) = rest.iter().position(|unit| *unit == u16::from(b'\\')) else {
            return false;
        };
        if server_end == 0 {
            return false;
        }
        let share = &rest[server_end + 1..];
        !share.is_empty() && share[0] != u16::from(b'\\')
    }

    fn has_dot_component(units: &[u16]) -> bool {
        let mut start = 0usize;
        for (index, unit) in units.iter().copied().enumerate() {
            if unit == u16::from(b'\\') {
                if is_dot_segment(&units[start..index]) {
                    return true;
                }
                start = index + 1;
            }
        }
        is_dot_segment(&units[start..])
    }

    fn is_dot_segment(segment: &[u16]) -> bool {
        segment == [u16::from(b'.')] || segment == [u16::from(b'.'), u16::from(b'.')]
    }

    fn component_needs_verbatim(units: &[u16]) -> bool {
        let mut start = 0usize;
        let mut needs = false;
        for (index, unit) in units.iter().copied().enumerate() {
            if unit == u16::from(b'\\') {
                if segment_needs_verbatim(&units[start..index]) {
                    needs = true;
                }
                start = index + 1;
            }
        }
        needs || segment_needs_verbatim(&units[start..])
    }

    fn segment_needs_verbatim(segment: &[u16]) -> bool {
        if segment.is_empty() || is_dot_segment(segment) {
            return false;
        }
        matches!(
            segment.last().copied(),
            Some(unit) if unit == u16::from(b'.') || unit == u16::from(b' ')
        )
    }

    fn prefix_verbatim(units: &[u16]) -> Vec<u16> {
        let mut out = Vec::with_capacity(units.len() + 8);
        if is_unc_absolute(units) {
            out.extend_from_slice(&[
                u16::from(b'\\'),
                u16::from(b'\\'),
                u16::from(b'?'),
                u16::from(b'\\'),
                u16::from(b'U'),
                u16::from(b'N'),
                u16::from(b'C'),
                u16::from(b'\\'),
            ]);
            out.extend_from_slice(&units[2..]);
        } else {
            out.extend_from_slice(&[
                u16::from(b'\\'),
                u16::from(b'\\'),
                u16::from(b'?'),
                u16::from(b'\\'),
            ]);
            out.extend_from_slice(units);
        }
        out
    }

    fn open_directory_wide(path: &Path, opened: &DirectoryOpenName) -> std::io::Result<OwnedDir> {
        // An unprefixed `..\d.` resolves `..` and strips the dot, so CreateFileW
        // would bind a different directory. Fail before that open.
        if !opened.capable {
            return Err(std::io::Error::other(format!(
                "directory open path is not capable: {}",
                path.display()
            )));
        }
        if let Some(err) = unwalked_forced_open_error(path) {
            return Err(err);
        }
        // No FILE_FLAG_OPEN_REPARSE_POINT: the handle is the target.
        let handle = unsafe {
            CreateFileW(
                opened.wide.as_ptr(),
                FILE_LIST_DIRECTORY,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                std::ptr::null_mut(),
            )
        };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }
        Ok(OwnedDir(handle))
    }

    fn open_list_dir(path: &Path) -> std::io::Result<OwnedDir> {
        let opened = directory_open_name(path);
        open_directory_wide(path, &opened)
    }

    fn read_file_id_info(handle: DirHandle) -> std::io::Result<(u64, u128)> {
        #[repr(C)]
        struct FileIdInfo {
            volume: u64,
            file_id: [u8; 16],
        }
        let mut info = std::mem::MaybeUninit::<FileIdInfo>::uninit();
        let ok = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FILE_ID_INFO,
                info.as_mut_ptr().cast(),
                std::mem::size_of::<FileIdInfo>() as u32,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let info = unsafe { info.assume_init() };
        Ok((info.volume, u128::from_le_bytes(info.file_id)))
    }

    fn open_dir_key(path: &Path) -> std::io::Result<DirKey> {
        let owned = open_list_dir(path)?;
        let (volume, file_id) = read_file_id_info(owned.0)?;
        Ok(DirKey { volume, file_id })
    }

    fn basic_times(handle: DirHandle) -> std::io::Result<(u64, u64)> {
        #[repr(C)]
        struct Basic {
            _create: i64,
            _access: i64,
            write: i64,
            change: i64,
            _attr: u32,
        }
        let mut info = std::mem::MaybeUninit::<Basic>::uninit();
        let ok = unsafe {
            GetFileInformationByHandleEx(
                handle,
                0,
                info.as_mut_ptr().cast(),
                std::mem::size_of::<Basic>() as u32,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let info = unsafe { info.assume_init() };
        Ok((info.write as u64, info.change as u64))
    }

    fn final_path_name(handle: DirHandle) -> std::io::Result<PathBuf> {
        let mut buf = vec![0u16; 512];
        loop {
            let n =
                unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, 0) };
            if n == 0 {
                return Err(std::io::Error::last_os_error());
            }
            if n as usize >= buf.len() {
                buf.resize(n as usize + 1, 0);
                continue;
            }
            buf.truncate(n as usize);
            return Ok(PathBuf::from(std::ffi::OsString::from_wide(&buf)));
        }
    }

    fn open_dir_identity(path: &Path) -> std::io::Result<DirIdentity> {
        let owned = open_list_dir(path)?;
        let (volume, file_id) = read_file_id_info(owned.0)?;
        let (write_time, change_time) = basic_times(owned.0)?;
        Ok(DirIdentity {
            volume,
            file_id,
            write_time,
            change_time,
        })
    }

    #[cfg(test)]
    fn remember_pin(path: &Path, insert: bool) {
        let Ok(id) = open_dir_key(path) else {
            return;
        };
        let mut cache = cache_lock();
        let key = (id.volume, id.file_id);
        if insert {
            cache.pins.insert(key);
        } else {
            cache.pins.remove(&key);
        }
    }

    #[cfg(test)]
    pub(crate) fn pin_unwalked_read_cache(path: &Path) {
        remember_pin(path, true);
    }

    #[cfg(test)]
    pub(crate) fn unpin_unwalked_read_cache(path: &Path) {
        remember_pin(path, false);
    }

    #[cfg(test)]
    pub(crate) fn drop_unwalked_read_cache(path: &Path) {
        let Ok(id) = open_dir_key(path) else {
            return;
        };
        cache_lock().slots.remove(&(id.volume, id.file_id));
    }

    #[derive(Clone, Copy)]
    struct NameRef {
        list_volume: u64,
        file_id: u128,
        dir_index: u32,
        name_off: u32,
        name_len: u32,
    }

    struct ListedDir {
        relative: PathBuf,
        volume: u64,
        file_id: u128,
        write_time: u64,
        change_time: u64,
    }

    struct Alias {
        source_index: usize,
        onto: PathBuf,
        volume: u64,
        file_id: u128,
    }

    #[derive(Clone)]
    struct ReplayedName {
        relative: PathBuf,
        list_volume: u64,
        file_id: u128,
    }

    struct RawEntry {
        units: Vec<u16>,
        attrs: u32,
        file_id: u128,
    }

    struct SubDir {
        path: PathBuf,
        relative: PathBuf,
        reparse: bool,
        sensitive: bool,
    }

    struct Walk<'a> {
        root: &'a Path,
        policy: &'a DenyPolicy,
        limit: usize,
        class: u32,
        wide: bool,
        publish: bool,
        fast_miss: bool,
        glob_hits: usize,
        arena: Vec<u16>,
        entries: Vec<NameRef>,
        dirs: Vec<ListedDir>,
        visited: HashMap<(u64, u128), usize>,
        aliases: Vec<Alias>,
        replayed: Vec<ReplayedName>,
        root_final: Option<PathBuf>,
        denies: Vec<UnwalkedRelativeDeny>,
        denied_paths: HashSet<PathBuf>,
        denied_ids: HashMap<(u64, u128), String>,
    }

    fn read_u32(bytes: &[u8], at: usize) -> Option<u32> {
        let end = at.checked_add(4)?;
        let raw: [u8; 4] = bytes.get(at..end)?.try_into().ok()?;
        Some(u32::from_le_bytes(raw))
    }

    fn parse_dir_entries(bytes: &[u8], class: u32) -> Vec<RawEntry> {
        let (id_off, id_len, name_off) = if class == FILE_ID_EXTD {
            (72usize, 16usize, 88usize)
        } else {
            (96usize, 8usize, 104usize)
        };
        let mut out = Vec::new();
        let mut offset = 0usize;
        loop {
            if offset.saturating_add(name_off) > bytes.len() {
                break;
            }
            let Some(next) = read_u32(bytes, offset) else {
                break;
            };
            let Some(attrs) = read_u32(bytes, offset + 56) else {
                break;
            };
            let Some(name_len_u) = read_u32(bytes, offset + 60) else {
                break;
            };
            let name_len = name_len_u as usize;
            let id_at = offset + id_off;
            let name_at = offset + name_off;
            if name_at.saturating_add(name_len) > bytes.len()
                || id_at.saturating_add(id_len) > bytes.len()
                || !name_len.is_multiple_of(2)
            {
                break;
            }
            let file_id = if id_len == 16 {
                let mut wide_id = [0u8; 16];
                wide_id.copy_from_slice(&bytes[id_at..id_at + 16]);
                u128::from_le_bytes(wide_id)
            } else {
                let mut narrow = [0u8; 8];
                narrow.copy_from_slice(&bytes[id_at..id_at + 8]);
                u128::from(u64::from_le_bytes(narrow))
            };
            let units: Vec<u16> = bytes[name_at..name_at + name_len]
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect();
            out.push(RawEntry {
                units,
                attrs,
                file_id,
            });
            if next == 0 {
                break;
            }
            let next_offset = offset.saturating_add(next as usize);
            if next_offset <= offset {
                break;
            }
            offset = next_offset;
        }
        out
    }

    fn list_entries(
        handle: DirHandle,
        class: &mut u32,
        wide: &mut bool,
        allow_fallback: bool,
    ) -> std::io::Result<Vec<RawEntry>> {
        const STATUS_NO_MORE_FILES: u32 = 0x8000_0006;
        const STATUS_BUFFER_OVERFLOW: u32 = 0x8000_0005;
        #[repr(C)]
        struct IoStatus {
            status: usize,
            information: usize,
        }
        let mut raw = vec![0u64; 8192];
        let mut restart = 1u8;
        let mut out = Vec::new();
        let mut saw = false;
        loop {
            let mut io = IoStatus {
                status: 0,
                information: 0,
            };
            note_unwalked_directory_list();
            let status = unsafe {
                NtQueryDirectoryFile(
                    handle,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    (&raw mut io).cast::<core::ffi::c_void>(),
                    raw.as_mut_ptr().cast::<u8>(),
                    (raw.len() * 8) as u32,
                    *class,
                    0,
                    std::ptr::null_mut(),
                    restart,
                )
            };
            let bits = status as u32;
            if allow_fallback
                && !saw
                && restart == 1
                && *class == FILE_ID_BOTH
                && directory_info_class_rejected(bits)
            {
                *class = FILE_ID_EXTD;
                *wide = true;
                continue;
            }
            restart = 0;
            if bits == STATUS_NO_MORE_FILES {
                break;
            }
            if directory_info_class_rejected(bits) || bits & 0xC000_0000 == 0xC000_0000 {
                return Err(std::io::Error::other(format!("status {bits:#x}")));
            }
            if status != 0 && bits != STATUS_BUFFER_OVERFLOW {
                return Err(std::io::Error::other(format!("status {bits:#x}")));
            }
            if io.information == 0 {
                break;
            }
            saw = true;
            let valid = io.information.min(raw.len() * 8);
            let bytes = unsafe { std::slice::from_raw_parts(raw.as_ptr().cast::<u8>(), valid) };
            out.extend(parse_dir_entries(bytes, *class));
        }
        Ok(out)
    }

    fn is_dot_or_dotdot(units: &[u16]) -> bool {
        units == [u16::from(b'.')] || units == [u16::from(b'.'), u16::from(b'.')]
    }

    fn same_listing(left: &[RawEntry], right: &[RawEntry]) -> bool {
        let mut left: Vec<_> = left
            .iter()
            .map(|entry| (&entry.units, entry.file_id, entry.attrs))
            .collect();
        let mut right: Vec<_> = right
            .iter()
            .map(|entry| (&entry.units, entry.file_id, entry.attrs))
            .collect();
        left.sort();
        right.sort();
        left == right
    }

    fn append_units(out: &mut String, units: &[u16]) {
        if units.iter().all(|unit| *unit < 128) {
            for unit in units {
                out.push(*unit as u8 as char);
            }
            return;
        }
        out.push_str(&OsString::from_wide(units).to_string_lossy());
    }

    fn units_to_string(units: &[u16]) -> String {
        if units.iter().all(|unit| *unit < 128) {
            return units.iter().map(|unit| *unit as u8 as char).collect();
        }
        OsString::from_wide(units).to_string_lossy().into_owned()
    }

    fn child_relative(parent: &Path, name: &OsString) -> PathBuf {
        if parent.as_os_str().is_empty() {
            PathBuf::from(name)
        } else {
            parent.join(name)
        }
    }

    fn rewrite_relative(path: &Path, source: &Path, onto: &Path) -> Option<PathBuf> {
        let path: Vec<_> = path.components().collect();
        let source: Vec<_> = source.components().collect();
        if path.len() < source.len() || path[..source.len()] != source[..] {
            return None;
        }
        let mut out = onto.to_path_buf();
        for component in &path[source.len()..] {
            out.push(component.as_os_str());
        }
        Some(out)
    }

    fn push_deny(
        state: &mut Walk<'_>,
        row: UnwalkedRelativeDeny,
        counts: bool,
        cap_dir: &Path,
    ) -> Result<bool, UnwalkedWalkError> {
        if state.denied_paths.contains(&row.relative) {
            return Ok(false);
        }
        if counts && state.glob_hits >= state.limit {
            return Err(UnwalkedWalkError::Cap {
                dir: cap_dir.to_path_buf(),
                rows: Vec::new(),
            });
        }
        if counts {
            state.glob_hits += 1;
        }
        state.denied_paths.insert(row.relative.clone());
        state.denies.push(row);
        Ok(true)
    }

    fn win_path_key(path: &Path) -> String {
        let text = path.to_string_lossy().replace('/', "\\");
        let stripped = if let Some(rest) = text.strip_prefix("\\\\?\\UNC\\") {
            format!("\\\\{rest}")
        } else if let Some(rest) = text.strip_prefix("\\\\?\\") {
            rest.to_string()
        } else {
            text
        };
        stripped.trim_end_matches('\\').to_ascii_lowercase()
    }

    fn win_path_under(path: &Path, root: &Path) -> bool {
        let path = win_path_key(path);
        let root = win_path_key(root);
        path == root || path.starts_with(&format!("{root}\\"))
    }

    fn is_drive_prefix(segment: &str) -> bool {
        let bytes = segment.as_bytes();
        bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
    }

    fn segment_is_plain(segment: &str) -> bool {
        !segment.is_empty()
            && segment.is_ascii()
            && !segment.ends_with([' ', '.'])
            && !segment.as_bytes().contains(&b':')
    }

    fn ends_with_ignore(segment: &str, suffix: &str) -> bool {
        segment.len() >= suffix.len()
            && segment[segment.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
    }

    fn starts_with_ignore(segment: &str, prefix: &str) -> bool {
        segment.len() >= prefix.len() && segment[..prefix.len()].eq_ignore_ascii_case(prefix)
    }

    fn segment_is_sensitive(segment: &str) -> bool {
        const NAMES: &[&str] = &[
            ".ssh",
            ".docker",
            ".kube",
            ".gnupg",
            ".aws",
            "secrets",
            "credentials",
            "gateway",
            "private-keys-v1.d",
        ];
        NAMES.iter().any(|name| segment.eq_ignore_ascii_case(name))
    }

    /// `true` when this one segment can match the default deny globs.
    /// A non-plain name is unsure, so the compiled matcher still runs.
    fn segment_might_match(segment: &str) -> bool {
        if !segment_is_plain(segment) || segment_is_sensitive(segment) {
            return true;
        }
        if segment.eq_ignore_ascii_case(".env") {
            return true;
        }
        if starts_with_ignore(segment, ".env.") {
            return !super::is_env_template_basename(segment);
        }
        if [".pem", ".key", ".p12", ".pfx"]
            .iter()
            .any(|ext| ends_with_ignore(segment, ext))
        {
            return true;
        }
        const EXACT: &[&str] = &[
            "id_rsa",
            "id_ed25519",
            "id_ecdsa",
            "id_dsa",
            "id_eddsa",
            ".npmrc",
            ".pypirc",
            ".netrc",
            "kubeconfig",
            "secrets.json",
            "token.json",
            "secring.gpg",
            "credentials.json",
            "auth.json",
        ];
        if EXACT.iter().any(|name| segment.eq_ignore_ascii_case(name)) {
            return true;
        }
        if starts_with_ignore(segment, "service-account") && ends_with_ignore(segment, ".json") {
            return true;
        }
        starts_with_ignore(segment, "auth-") && ends_with_ignore(segment, ".json")
    }

    #[cfg(test)]
    fn path_is_default_miss(path: &str) -> bool {
        for (index, segment) in path
            .split(['/', '\\'])
            .filter(|segment| !segment.is_empty())
            .enumerate()
        {
            if index == 0 && is_drive_prefix(segment) {
                continue;
            }
            if segment_might_match(segment) {
                return false;
            }
        }
        true
    }

    fn root_is_sensitive(path: &Path) -> bool {
        path_as_glob(path)
            .split(['/', '\\'])
            .filter(|segment| !segment.is_empty())
            .any(|segment| !is_drive_prefix(segment) && segment_is_sensitive(segment))
    }

    fn name_is_definite_miss(units: &[u16]) -> bool {
        if units.len() > 128 || units.iter().any(|unit| *unit >= 128) {
            return false;
        }
        let mut buf = [0u8; 128];
        for (index, unit) in units.iter().enumerate() {
            buf[index] = *unit as u8;
        }
        let Ok(name) = std::str::from_utf8(&buf[..units.len()]) else {
            return false;
        };
        !segment_might_match(name)
    }

    fn units_are_sensitive(units: &[u16]) -> bool {
        if units.len() > 128 || units.iter().any(|unit| *unit >= 128) {
            return true;
        }
        let mut buf = [0u8; 128];
        for (index, unit) in units.iter().enumerate() {
            buf[index] = *unit as u8;
        }
        let Ok(name) = std::str::from_utf8(&buf[..units.len()]) else {
            return true;
        };
        segment_is_sensitive(name)
    }

    /// Same default-glob skip as the walker, on a full path string.
    #[cfg(test)]
    pub(super) fn unwalked_fast_glob(policy: &DenyPolicy, path: &str) -> Option<String> {
        if policy.globs() == super::default_secret_denies().as_slice() && path_is_default_miss(path)
        {
            return None;
        }
        super::cached_deny_glob(policy, path, None)
    }

    fn name_needs_verbatim(units: &[u16]) -> bool {
        segment_needs_verbatim(units)
    }

    fn child_open_path(parent: &Path, parent_final: &Path, name: &OsString) -> PathBuf {
        let literal = parent.join(name);
        if name_needs_verbatim(&name.encode_wide().collect::<Vec<_>>()) {
            // The opened parent's final path has no literal `..`, so a
            // trailing dot or space still receives `\\?\`.
            return parent_final.join(name);
        }
        literal
    }

    fn record_children(
        state: &mut Walk<'_>,
        dir: &Path,
        parent_final: &Path,
        parent_relative: &Path,
        parent_index: usize,
        list_volume: u64,
        entries: &[RawEntry],
        dir_sensitive: bool,
        depth: usize,
    ) -> Result<(), UnwalkedWalkError> {
        let mut prefix = path_as_glob(dir);
        if !prefix.ends_with('/') {
            prefix.push('/');
        }
        let mut slashed = String::new();
        let mut subs = Vec::new();
        let parent_index = u32::try_from(parent_index)
            .map_err(|_| io_at(dir, std::io::Error::other("too many directories")))?;
        let mut kept = Vec::new();
        for entry in entries {
            if is_dot_or_dotdot(&entry.units) {
                continue;
            }
            if state.arena.len() > u32::MAX as usize || entry.units.len() > u32::MAX as usize {
                return Err(io_at(
                    dir,
                    std::io::Error::other("directory name table is too large"),
                ));
            }
            let name_off = state.arena.len() as u32;
            let name_len = entry.units.len() as u32;
            state.arena.extend_from_slice(&entry.units);
            state.entries.push(NameRef {
                list_volume,
                file_id: entry.file_id,
                dir_index: parent_index,
                name_off,
                name_len,
            });
            kept.push(entry);
        }
        for entry in kept {
            let is_dir = entry.attrs & FILE_ATTRIBUTE_DIRECTORY != 0;
            let definite_miss =
                state.fast_miss && !dir_sensitive && name_is_definite_miss(&entry.units);
            if !definite_miss {
                slashed.clear();
                slashed.push_str(&prefix);
                append_units(&mut slashed, &entry.units);
            }
            if !definite_miss && let Some(glob) = cached_deny_glob(state.policy, &slashed, None) {
                let name = OsString::from_wide(&entry.units);
                let relative = child_relative(parent_relative, &name);
                let added = push_deny(
                    state,
                    UnwalkedRelativeDeny {
                        relative,
                        kind: DestDenyKind::DenyGlob,
                        matched: Some(glob),
                    },
                    true,
                    dir,
                )?;
                if added && entry.file_id != 0 {
                    state
                        .denied_ids
                        .entry((list_volume, entry.file_id))
                        .or_insert_with(|| units_to_string(&entry.units));
                }
            }
            if is_dir {
                let name = OsString::from_wide(&entry.units);
                subs.push(SubDir {
                    path: child_open_path(dir, parent_final, &name),
                    relative: child_relative(parent_relative, &name),
                    reparse: entry.attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0,
                    sensitive: dir_sensitive || units_are_sensitive(&entry.units),
                });
            }
        }
        // Real directories first, so a junction is the second name and replays.
        subs.sort_by_key(|sub| sub.reparse);
        for sub in subs {
            visit(state, &sub.path, &sub.relative, sub.sensitive, depth + 1)?;
        }
        Ok(())
    }

    fn record_listed_secret_ids(state: &mut Walk<'_>) {
        let entries = state.entries.clone();
        for entry in entries {
            if entry.file_id == 0 || entry.dir_index as usize >= state.dirs.len() {
                continue;
            }
            let name = arena_name(&state.arena, entry);
            let parent = state.dirs[entry.dir_index as usize].relative.clone();
            let relative = child_relative(&parent, &name);
            let full = joined_relative(state.root, &relative);
            if cached_deny_glob(state.policy, &path_as_glob(&full), None).is_none() {
                continue;
            }
            let matched = name.to_string_lossy().into_owned();
            state
                .denied_ids
                .entry((entry.list_volume, entry.file_id))
                .or_insert(matched);
        }
    }

    fn visit(
        state: &mut Walk<'_>,
        path: &Path,
        relative: &Path,
        dir_sensitive: bool,
        depth: usize,
    ) -> Result<(), UnwalkedWalkError> {
        if depth >= UNWALKED_DEPTH_LIMIT {
            return Err(io_at(path, std::io::Error::other("directory depth limit")));
        }
        let opened = directory_open_name(path);
        let owned = match open_directory_wide(path, &opened) {
            Ok(owned) => owned,
            Err(err)
                if !relative.as_os_str().is_empty()
                    && opened.capable
                    && err.kind() == std::io::ErrorKind::NotFound =>
            {
                // A vanished child is not a full generation. The next call lists.
                // Names the parent already listed keep their file ids, so a
                // hardlink of a secret in that listing is still denied.
                record_listed_secret_ids(state);
                state.publish = false;
                return Ok(());
            }
            Err(err) => return Err(io_at(path, err)),
        };
        // Listing ids name the reparse. This handle is the opened target.
        let (volume, file_id) = read_file_id_info(owned.0).map_err(|err| io_at(path, err))?;
        let key = (volume, file_id);
        if let Some(&source_index) = state.visited.get(&key) {
            state.aliases.push(Alias {
                source_index,
                onto: relative.to_path_buf(),
                volume,
                file_id,
            });
            return Ok(());
        }
        let source_index = state.dirs.len();
        state.visited.insert(key, source_index);
        let opened_final = final_path_name(owned.0).map_err(|err| io_at(path, err))?;
        if source_index == 0 {
            state.root_final = Some(opened_final.clone());
        }
        state.dirs.push(ListedDir {
            relative: relative.to_path_buf(),
            volume,
            file_id,
            write_time: 0,
            change_time: 0,
        });
        let before_info = win_handle_info(owned.0).ok();
        let before_times = basic_times(owned.0).ok();
        let entries = list_entries(
            owned.0,
            &mut state.class,
            &mut state.wide,
            source_index == 0,
        )
        .map_err(|err| io_at(path, err))?;
        unwalked_before_dir_time_recheck(path);
        let after_times = basic_times(owned.0).ok();
        // A create during the query often leaves both times unchanged on this
        // handle. A second listing is the check that sees the new name.
        let confirm = list_entries(owned.0, &mut state.class, &mut state.wide, false)
            .map_err(|err| io_at(path, err))?;
        let stable = match (before_times, after_times) {
            (Some(before), Some(after)) if before == after => Some(before),
            _ => None,
        };
        if stable.is_none() || !same_listing(&entries, &confirm) {
            state.publish = false;
        }
        if let Some((write_time, change_time)) = stable {
            state.dirs[source_index].write_time = write_time;
            state.dirs[source_index].change_time = change_time;
        }
        let list_volume = if state.class == FILE_ID_EXTD {
            volume
        } else {
            before_info
                .as_ref()
                .map(|info| u64::from(info.volume))
                .unwrap_or(0)
        };
        drop(owned);
        let parent_relative = state.dirs[source_index].relative.clone();
        record_children(
            state,
            path,
            &opened_final,
            &parent_relative,
            source_index,
            list_volume,
            &entries,
            dir_sensitive,
            depth,
        )
    }

    fn add_outside_ids(state: &mut Walk<'_>, existing: &[DestDeny]) {
        for deny in existing {
            if win_path_under(&deny.path, state.root) {
                continue;
            }
            let opened = if state.wide {
                loose_entry_id_extd(&deny.path)
            } else {
                loose_entry_id(&deny.path).map(|(volume, file_id, _)| (volume, u128::from(file_id)))
            };
            let Some((volume, file_id)) = opened else {
                continue;
            };
            if file_id == 0 {
                continue;
            }
            let basename = deny
                .path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            state
                .denied_ids
                .entry((volume, file_id))
                .or_insert(basename);
        }
    }

    fn arena_name(arena: &[u16], entry: NameRef) -> OsString {
        let start = entry.name_off as usize;
        let end = start + entry.name_len as usize;
        OsString::from_wide(&arena[start..end])
    }

    fn sibling_pass(state: &mut Walk<'_>) -> Result<(), UnwalkedWalkError> {
        let hits: Vec<(NameRef, String)> = state
            .entries
            .iter()
            .filter_map(|entry| {
                if entry.file_id == 0 {
                    return None;
                }
                let matched = state
                    .denied_ids
                    .get(&(entry.list_volume, entry.file_id))?
                    .clone();
                Some((*entry, matched))
            })
            .collect();
        let cap_dir = state.root.to_path_buf();
        for (entry, matched) in hits {
            let name = arena_name(&state.arena, entry);
            let parent = state.dirs[entry.dir_index as usize].relative.clone();
            let relative = child_relative(&parent, &name);
            push_sibling(state, relative, matched, &cap_dir)?;
        }
        let replayed = state.replayed.clone();
        for name in replayed {
            if name.file_id == 0 {
                continue;
            }
            let Some(matched) = state
                .denied_ids
                .get(&(name.list_volume, name.file_id))
                .cloned()
            else {
                continue;
            };
            push_sibling(state, name.relative, matched, &cap_dir)?;
        }
        Ok(())
    }

    fn push_sibling(
        state: &mut Walk<'_>,
        relative: PathBuf,
        matched: String,
        cap_dir: &Path,
    ) -> Result<(), UnwalkedWalkError> {
        push_deny(
            state,
            UnwalkedRelativeDeny {
                relative,
                kind: DestDenyKind::HardlinkSibling,
                matched: Some(matched),
            },
            false,
            cap_dir,
        )?;
        Ok(())
    }

    fn replay_aliases(state: &mut Walk<'_>) -> Result<(), UnwalkedWalkError> {
        let aliases = std::mem::take(&mut state.aliases);
        let entries = state.entries.clone();
        let cap_dir = state.root.to_path_buf();
        for alias in &aliases {
            let source = state.dirs[alias.source_index].relative.clone();
            // The junction's own name can match a directory glob the target name did not.
            glob_one(state, &alias.onto, None, &cap_dir)?;
            for entry in &entries {
                let parent = state.dirs[entry.dir_index as usize].relative.clone();
                if parent != source && rewrite_relative(&parent, &source, Path::new("x")).is_none()
                {
                    continue;
                }
                let name = arena_name(&state.arena, *entry);
                let old_rel = child_relative(&parent, &name);
                let Some(relative) = rewrite_relative(&old_rel, &source, &alias.onto) else {
                    continue;
                };
                state.replayed.push(ReplayedName {
                    relative: relative.clone(),
                    list_volume: entry.list_volume,
                    file_id: entry.file_id,
                });
                glob_one(
                    state,
                    &relative,
                    Some((entry.list_volume, entry.file_id)),
                    &cap_dir,
                )?;
            }
        }
        state.aliases = aliases;
        Ok(())
    }

    fn glob_one(
        state: &mut Walk<'_>,
        relative: &Path,
        id: Option<(u64, u128)>,
        cap_dir: &Path,
    ) -> Result<(), UnwalkedWalkError> {
        let full = joined_relative(state.root, relative);
        let slashed = path_as_glob(&full);
        let Some(glob) = cached_deny_glob(state.policy, &slashed, None) else {
            return Ok(());
        };
        let added = push_deny(
            state,
            UnwalkedRelativeDeny {
                relative: relative.to_path_buf(),
                kind: DestDenyKind::DenyGlob,
                matched: Some(glob),
            },
            true,
            cap_dir,
        )?;
        if added
            && let Some((volume, file_id)) = id
            && file_id != 0
        {
            let basename = relative
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            state
                .denied_ids
                .entry((volume, file_id))
                .or_insert(basename);
        }
        Ok(())
    }

    fn name_index(state: &Walk<'_>) -> Vec<NameId> {
        let mut names = Vec::with_capacity(state.entries.len() + state.replayed.len());
        for entry in &state.entries {
            let name = arena_name(&state.arena, *entry);
            let parent = &state.dirs[entry.dir_index as usize].relative;
            names.push(NameId {
                relative: child_relative(parent, &name),
                list_volume: entry.list_volume,
                file_id: entry.file_id,
            });
        }
        for name in &state.replayed {
            names.push(NameId {
                relative: name.relative.clone(),
                list_volume: name.list_volume,
                file_id: name.file_id,
            });
        }
        names
    }

    fn outside_sibling_rows(
        names: &[NameId],
        existing: &[DestDeny],
        root: &Path,
        wide: bool,
    ) -> Vec<UnwalkedRelativeDeny> {
        let mut rows = Vec::new();
        let mut seen = HashSet::new();
        for deny in existing {
            if win_path_under(&deny.path, root) {
                continue;
            }
            let opened = if wide {
                loose_entry_id_extd(&deny.path)
            } else {
                loose_entry_id(&deny.path).map(|(volume, file_id, _)| (volume, u128::from(file_id)))
            };
            let Some((volume, file_id)) = opened else {
                continue;
            };
            if file_id == 0 {
                continue;
            }
            let matched = deny
                .path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            for name in names {
                if name.file_id != file_id || name.list_volume != volume {
                    continue;
                }
                if !seen.insert(name.relative.clone()) {
                    continue;
                }
                rows.push(UnwalkedRelativeDeny {
                    relative: name.relative.clone(),
                    kind: DestDenyKind::HardlinkSibling,
                    matched: Some(matched.clone()),
                });
            }
        }
        rows
    }

    fn lexical_same_dir(root: &Path, opened: &DirKey) -> bool {
        let lexical = lexical_clean(root);
        if lexical == root {
            return true;
        }
        open_dir_key(&lexical)
            .map(|key| key.volume == opened.volume && key.file_id == opened.file_id)
            .unwrap_or(false)
    }

    fn outcome(
        root: &Path,
        opened: &DirKey,
        root_final: PathBuf,
        rows: Vec<UnwalkedRelativeDeny>,
    ) -> UnwalkedReadOutcome {
        UnwalkedReadOutcome {
            lexical_same: lexical_same_dir(root, opened),
            root_final,
            rows,
        }
    }

    pub(crate) fn unwalked_read_denies(
        root: &Path,
        policy: &DenyPolicy,
        existing: &[DestDeny],
        limit: usize,
    ) -> Result<UnwalkedReadOutcome, UnwalkedWalkError> {
        let owned = open_list_dir(root).map_err(|err| io_at(root, err))?;
        let (volume, file_id) = read_file_id_info(owned.0).map_err(|err| io_at(root, err))?;
        let root_final = final_path_name(owned.0).map_err(|err| io_at(root, err))?;
        drop(owned);
        let opened = DirKey { volume, file_id };
        if let Some(hit) = cache_hit(root, volume, file_id, policy) {
            let mut rows = hit.denies;
            for row in outside_sibling_rows(&hit.names, existing, root, hit.wide) {
                if rows.iter().any(|have| have.relative == row.relative) {
                    continue;
                }
                rows.push(row);
            }
            return Ok(outcome(root, &opened, root_final, rows));
        }
        let mut state = Walk {
            root,
            policy,
            limit,
            class: FILE_ID_BOTH,
            wide: false,
            publish: true,
            glob_hits: 0,
            fast_miss: policy.globs() == super::default_secret_denies().as_slice(),
            arena: Vec::new(),
            entries: Vec::new(),
            dirs: Vec::new(),
            visited: HashMap::new(),
            aliases: Vec::new(),
            replayed: Vec::new(),
            root_final: None,
            denies: Vec::new(),
            denied_paths: HashSet::new(),
            denied_ids: HashMap::new(),
        };
        if let Err(err) = visit(&mut state, root, Path::new(""), root_is_sensitive(root), 0) {
            if let UnwalkedWalkError::Cap { dir, .. } = err {
                sibling_pass(&mut state)?;
                return Err(UnwalkedWalkError::Cap {
                    dir,
                    rows: state.denies,
                });
            }
            return Err(err);
        }
        replay_aliases(&mut state)?;
        sibling_pass(&mut state)?;
        let tree_denies = state.denies.clone();
        let names = name_index(&state);
        add_outside_ids(&mut state, existing);
        sibling_pass(&mut state)?;
        if state.publish && !state.dirs.is_empty() {
            let root_volume = state.dirs[0].volume;
            let root_file_id = state.dirs[0].file_id;
            cache_store(
                root_volume,
                root_file_id,
                UnwalkedCacheEntry {
                    root_volume,
                    root_file_id,
                    globs: policy.globs_arc(),
                    relative_denies: tree_denies,
                    directories: state
                        .dirs
                        .iter()
                        .map(|dir| DirGen {
                            relative: dir.relative.clone(),
                            volume: dir.volume,
                            file_id: dir.file_id,
                            write_time: dir.write_time,
                            change_time: dir.change_time,
                        })
                        .collect(),
                    aliases: state
                        .aliases
                        .iter()
                        .map(|alias| AliasGen {
                            relative: alias.onto.clone(),
                            volume: alias.volume,
                            file_id: alias.file_id,
                        })
                        .collect(),
                    names,
                    wide: state.wide,
                },
            );
        }
        let root_final = state.root_final.unwrap_or(root_final);
        Ok(outcome(root, &opened, root_final, state.denies))
    }

    #[cfg(test)]
    pub(crate) fn unwalked_list_class(
        dir: &Path,
        class: u32,
    ) -> Result<Vec<(PathBuf, u128)>, String> {
        let owned = open_list_dir(dir).map_err(|err| err.to_string())?;
        let mut class = class;
        let mut wide = class == FILE_ID_EXTD;
        let entries = list_entries(owned.0, &mut class, &mut wide, false).map_err(|err| {
            let message = err.to_string();
            if class_was_rejected(&message) {
                format!("class rejected: {message}")
            } else {
                message
            }
        })?;
        let mut out = Vec::new();
        for entry in entries {
            if is_dot_or_dotdot(&entry.units) {
                continue;
            }
            out.push((
                PathBuf::from(OsString::from_wide(&entry.units)),
                entry.file_id,
            ));
        }
        Ok(out)
    }

    #[cfg(test)]
    fn class_was_rejected(message: &str) -> bool {
        let Some(rest) = message.split("status ").nth(1) else {
            return false;
        };
        let token = rest.split_whitespace().next().unwrap_or("");
        let token = token.trim_start_matches("0x");
        let Ok(status) = u32::from_str_radix(token, 16) else {
            return false;
        };
        super::directory_info_class_rejected(status)
    }

    #[cfg(test)]
    #[test]
    fn lexical_clean_collapses_parent_segments() {
        let cleaned = lexical_clean(Path::new(r"C:\Python\Lib\encodings\..\encodings\.env"));
        assert_eq!(cleaned, PathBuf::from(r"C:\Python\Lib\encodings\.env"));
    }

    #[cfg(test)]
    fn missing_gone(path: &Path) -> Option<std::io::Error> {
        if path.file_name().is_some_and(|name| name == "gone") {
            Some(std::io::Error::new(std::io::ErrorKind::NotFound, "gone"))
        } else {
            None
        }
    }

    #[cfg(test)]
    fn denied_gone(path: &Path) -> Option<std::io::Error> {
        if path.file_name().is_some_and(|name| name == "gone") {
            Some(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "gone",
            ))
        } else {
            None
        }
    }

    #[cfg(test)]
    struct ClearOpen;

    #[cfg(test)]
    impl Drop for ClearOpen {
        fn drop(&mut self) {
            set_unwalked_open_error(None);
        }
    }

    #[cfg(test)]
    fn row_is(row: &UnwalkedRelativeDeny, kind: DestDenyKind, relative: &str) -> bool {
        row.kind == kind && row.relative.as_os_str() == std::ffi::OsStr::new(relative)
    }

    #[cfg(test)]
    #[test]
    fn unwalked_read_skips_a_child_that_disappears() {
        let root = tempfile::tempdir().expect("temp");
        let lib = root.path().join("Lib");
        let gone = lib.join("gone");
        std::fs::create_dir_all(&gone).expect("gone");
        std::fs::write(lib.join(".env"), b"SECRET=1\n").expect("env");
        std::fs::write(gone.join(".env"), b"SECRET=1\n").expect("nested");
        let outside = root.path().join("outside");
        std::fs::create_dir_all(&outside).expect("outside");
        let secret = outside.join(".env");
        std::fs::write(&secret, b"SECRET=1\n").expect("outside env");
        std::fs::hard_link(&secret, lib.join("keep.txt")).expect("link");
        let existing = super::DestDeny {
            kind: DestDenyKind::DenyGlob,
            path: secret.clone(),
            display: secret.display().to_string(),
            matched: Some("**/.env".into()),
        };
        set_unwalked_open_error(Some(missing_gone));
        let _clear = ClearOpen;
        let policy = super::DenyPolicy::default();
        let first = unwalked_read_denies(&lib, &policy, std::slice::from_ref(&existing), 64)
            .expect("first");
        assert!(
            first
                .rows
                .iter()
                .any(|row| row_is(row, DestDenyKind::DenyGlob, ".env")),
            "sibling .env missing: {:?}",
            first.rows
        );
        assert!(
            first
                .rows
                .iter()
                .all(|row| row.relative.as_os_str() != std::ffi::OsStr::new(r"gone\.env")),
            "skipped child was recorded: {:?}",
            first.rows
        );
        assert!(
            first
                .rows
                .iter()
                .any(|row| row_is(row, DestDenyKind::HardlinkSibling, "keep.txt")),
            "keep.txt hardlink missing: {:?}",
            first.rows
        );
        set_unwalked_open_error(None);
        reset_unwalked_directory_lists();
        let second = unwalked_read_denies(&lib, &policy, std::slice::from_ref(&existing), 64)
            .expect("second");
        assert!(
            unwalked_directory_lists() > 0,
            "a published skip hid the child"
        );
        assert!(
            second
                .rows
                .iter()
                .any(|row| row_is(row, DestDenyKind::DenyGlob, r"gone\.env")),
            "gone\\.env missing on the second list: {:?}",
            second.rows
        );
    }

    #[cfg(test)]
    #[test]
    fn unwalked_read_access_denied_child_fails() {
        let root = tempfile::tempdir().expect("temp");
        let lib = root.path().join("Lib");
        let gone = lib.join("gone");
        std::fs::create_dir_all(&gone).expect("gone");
        std::fs::write(lib.join(".env"), b"SECRET=1\n").expect("env");
        set_unwalked_open_error(Some(denied_gone));
        let _clear = ClearOpen;
        let err = match unwalked_read_denies(&lib, &super::DenyPolicy::default(), &[], 64) {
            Err(err) => err,
            Ok(_) => panic!("access denied child returned Ok"),
        };
        match err {
            UnwalkedWalkError::Io { dir, err } => {
                assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
                assert_eq!(dir, gone);
            }
            other => panic!("expected Io, got {other:?}"),
        }
    }

    #[cfg(test)]
    #[test]
    fn unwalked_read_missing_root_names_that_root() {
        let root = tempfile::tempdir().expect("temp");
        let missing = root.path().join("never-created");
        let err = match unwalked_read_denies(&missing, &super::DenyPolicy::default(), &[], 64) {
            Err(err) => err,
            Ok(_) => panic!("missing root returned Ok"),
        };
        match err {
            UnwalkedWalkError::Io { dir, .. } => assert_eq!(dir, missing),
            other => panic!("expected Io, got {other:?}"),
        }
    }

    #[cfg(test)]
    #[test]
    fn unwalked_read_denies_a_file_past_max_path() {
        let root = tempfile::tempdir().expect("temp");
        let mut dir = root.path().to_path_buf();
        let segment = "d".repeat(40);
        while dir.as_os_str().encode_wide().count() <= MAX_PATH_WITHOUT_NUL {
            dir.push(&segment);
            std::fs::create_dir(&dir).expect("nested");
        }
        let env = dir.join(".env");
        std::fs::write(&env, b"SECRET=1\n").expect("env");
        assert!(
            dir.components()
                .all(|component| { component.as_os_str().encode_wide().count() <= 255 }),
            "a component is longer than 255"
        );
        let opened = directory_open_name(&dir);
        assert!(opened.capable, "long drive path was not capable");
        assert!(
            starts_with_verbatim(&opened.wide),
            "long directory was not prefixed"
        );
        let file_opened = directory_open_name(&env);
        assert!(file_opened.capable);
        assert!(starts_with_verbatim(&file_opened.wide));
        let with_parent = dir.join("..");
        let parent_opened = directory_open_name(&with_parent);
        assert!(!parent_opened.capable, "a long path with .. was capable");
        assert!(
            !starts_with_verbatim(&parent_opened.wide),
            "an incapable path was prefixed"
        );
        let short_parent = directory_open_name(Path::new(r"C:\Windows\..\Windows"));
        assert!(short_parent.capable);
        assert!(
            !starts_with_verbatim(&short_parent.wide),
            "a short path with .. was prefixed"
        );
        let outcome = unwalked_read_denies(root.path(), &super::DenyPolicy::default(), &[], 64)
            .expect("walk");
        assert!(
            outcome.rows.iter().any(|row| {
                row.kind == DestDenyKind::DenyGlob
                    && row.relative.file_name().is_some_and(|name| name == ".env")
            }),
            "long .env missing: {:?}",
            outcome.rows
        );
    }

    #[cfg(test)]
    fn create_dir_capable(path: &Path) {
        unsafe extern "system" {
            fn CreateDirectoryW(name: *const u16, security: *mut core::ffi::c_void) -> i32;
        }
        let opened = directory_open_name(path);
        assert!(opened.capable, "cannot create {path:?}");
        let ok = unsafe { CreateDirectoryW(opened.wide.as_ptr(), std::ptr::null_mut()) };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            assert_eq!(err.raw_os_error(), Some(183), "{err} path={path:?}");
        }
    }

    #[cfg(test)]
    fn write_file_capable(path: &Path, bytes: &[u8]) {
        const GENERIC_WRITE: u32 = 0x4000_0000;
        const CREATE_ALWAYS: u32 = 2;
        let opened = directory_open_name(path);
        assert!(opened.capable, "cannot write {path:?}");
        let handle = unsafe {
            CreateFileW(
                opened.wide.as_ptr(),
                GENERIC_WRITE,
                0,
                std::ptr::null_mut(),
                CREATE_ALWAYS,
                FILE_FLAG_BACKUP_SEMANTICS,
                std::ptr::null_mut(),
            )
        };
        assert!(
            !handle.is_null() && handle != INVALID_HANDLE_VALUE,
            "create {path:?} failed {}",
            std::io::Error::last_os_error()
        );
        let mut wrote = 0u32;
        unsafe extern "system" {
            fn WriteFile(
                file: DirHandle,
                buffer: *const u8,
                len: u32,
                wrote: *mut u32,
                overlapped: *mut core::ffi::c_void,
            ) -> i32;
            fn CloseHandle(handle: DirHandle) -> i32;
        }
        let ok = unsafe {
            WriteFile(
                handle,
                bytes.as_ptr(),
                bytes.len() as u32,
                &mut wrote,
                std::ptr::null_mut(),
            )
        };
        let err = std::io::Error::last_os_error();
        unsafe { CloseHandle(handle) };
        assert_ne!(ok, 0, "{err}");
        assert_eq!(wrote as usize, bytes.len());
    }

    #[cfg(test)]
    fn hardlink_capable(existing: &Path, link: &Path) {
        unsafe extern "system" {
            fn CreateHardLinkW(
                link: *const u16,
                existing: *const u16,
                security: *mut core::ffi::c_void,
            ) -> i32;
        }
        let from = directory_open_name(existing);
        let to = directory_open_name(link);
        assert!(from.capable && to.capable, "hardlink names must be capable");
        let ok =
            unsafe { CreateHardLinkW(to.wide.as_ptr(), from.wide.as_ptr(), std::ptr::null_mut()) };
        assert_ne!(ok, 0, "{}", std::io::Error::last_os_error());
    }

    #[cfg(test)]
    #[test]
    fn unwalked_read_denies_a_trailing_dot_directory() {
        let root = tempfile::tempdir().expect("temp");
        let lib = root.path().join("Lib");
        std::fs::create_dir_all(&lib).expect("lib");
        let dotted = lib.join("d.");
        create_dir_capable(&dotted);
        let secret = dotted.join(".env");
        write_file_capable(&secret, b"SECRET=1\n");
        let notes = lib.join("notes.txt");
        hardlink_capable(&secret, &notes);
        let outcome =
            unwalked_read_denies(&lib, &super::DenyPolicy::default(), &[], 64).expect("walk");
        assert!(
            outcome
                .rows
                .iter()
                .any(|row| row_is(row, DestDenyKind::DenyGlob, r"d.\.env")),
            "d.\\.env missing: {:?}",
            outcome.rows
        );
        assert!(
            outcome
                .rows
                .iter()
                .any(|row| row_is(row, DestDenyKind::HardlinkSibling, "notes.txt")),
            "notes.txt hardlink missing: {:?}",
            outcome.rows
        );
    }

    #[cfg(test)]
    #[test]
    fn unwalked_read_dotdot_parent_denies_a_trailing_dot_child() {
        let root = tempfile::tempdir().expect("temp");
        let anchor = root.path().join("anchor");
        std::fs::create_dir(&anchor).expect("anchor");
        let walk = anchor.join("..").join("anchor");
        let dotted = anchor.join("d.");
        create_dir_capable(&dotted);
        let secret = dotted.join(".env");
        write_file_capable(&secret, b"SECRET=1\n");
        let notes = anchor.join("notes.txt");
        hardlink_capable(&secret, &notes);
        let mixed = walk.join("d.");
        assert!(
            !directory_open_name(&mixed).capable,
            "a .. path with a trailing dot was capable"
        );
        let outcome =
            unwalked_read_denies(&walk, &super::DenyPolicy::default(), &[], 64).expect("walk");
        assert!(
            outcome
                .rows
                .iter()
                .any(|row| row_is(row, DestDenyKind::DenyGlob, r"d.\.env")),
            "d.\\.env missing: {:?}",
            outcome.rows
        );
        assert!(
            outcome
                .rows
                .iter()
                .any(|row| row_is(row, DestDenyKind::HardlinkSibling, "notes.txt")),
            "notes.txt hardlink missing: {:?}",
            outcome.rows
        );
    }

    #[cfg(test)]
    #[test]
    fn unwalked_read_mixed_dot_root_does_not_open_the_stripped_directory() {
        let root = tempfile::tempdir().expect("temp");
        let anchor = root.path().join("anchor");
        std::fs::create_dir(&anchor).expect("anchor");
        let stripped = anchor.join("d");
        create_dir_capable(&stripped);
        write_file_capable(&stripped.join(".env"), b"STRIPPED=1\n");
        write_file_capable(&stripped.join("plain.txt"), b"stripped");
        let dotted = anchor.join("d.");
        create_dir_capable(&dotted);
        write_file_capable(&dotted.join(".env"), b"REAL=1\n");
        let mixed = anchor.join("..").join("anchor").join("d.");
        assert!(
            !directory_open_name(&mixed).capable,
            "mixed root was capable"
        );
        let err = match unwalked_read_denies(&mixed, &super::DenyPolicy::default(), &[], 64) {
            Err(err) => err,
            Ok(outcome) => panic!("mixed root listed a directory: {:?}", outcome.rows),
        };
        match err {
            UnwalkedWalkError::Io { dir, err } => {
                assert_eq!(dir, mixed);
                let text = err.to_string();
                assert!(text.contains("not capable"), "open was attempted: {text}");
                assert!(
                    text.contains(&mixed.display().to_string()),
                    "mixed path missing: {text}"
                );
            }
            other => panic!("expected Io, got {other:?}"),
        }
    }

    #[cfg(test)]
    fn dotted_gone(path: &Path) -> Option<std::io::Error> {
        if path.file_name().is_some_and(|name| name == "gone.") {
            Some(std::io::Error::new(std::io::ErrorKind::NotFound, "gone."))
        } else {
            None
        }
    }

    #[cfg(test)]
    #[test]
    fn unwalked_read_prefixed_not_found_still_skips_and_keeps_listed_ids() {
        let root = tempfile::tempdir().expect("temp");
        let lib = root.path().join("Lib");
        std::fs::create_dir_all(&lib).expect("lib");
        let gone = lib.join("gone.");
        create_dir_capable(&gone);
        write_file_capable(&gone.join(".env"), b"SECRET=1\n");
        std::fs::write(lib.join(".env"), b"SECRET=1\n").expect("env");
        std::fs::hard_link(lib.join(".env"), lib.join("keep.txt")).expect("link");
        let opened = directory_open_name(&gone);
        assert!(opened.capable, "trailing-dot directory was not capable");
        assert!(
            starts_with_verbatim(&opened.wide),
            "trailing-dot directory was not prefixed"
        );
        set_unwalked_open_error(Some(dotted_gone));
        let _clear = ClearOpen;
        let first =
            unwalked_read_denies(&lib, &super::DenyPolicy::default(), &[], 64).expect("skip");
        assert!(
            first
                .rows
                .iter()
                .any(|row| row_is(row, DestDenyKind::DenyGlob, ".env")),
            "listed .env missing: {:?}",
            first.rows
        );
        assert!(
            first
                .rows
                .iter()
                .any(|row| row_is(row, DestDenyKind::HardlinkSibling, "keep.txt")),
            "listed hardlink missing: {:?}",
            first.rows
        );
        assert!(
            first
                .rows
                .iter()
                .all(|row| !row.relative.starts_with("gone.")),
            "skipped child was recorded: {:?}",
            first.rows
        );
        set_unwalked_open_error(None);
        reset_unwalked_directory_lists();
        let second =
            unwalked_read_denies(&lib, &super::DenyPolicy::default(), &[], 64).expect("second");
        assert!(
            unwalked_directory_lists() > 0,
            "a published skip hid the child"
        );
        assert!(
            second
                .rows
                .iter()
                .any(|row| row_is(row, DestDenyKind::DenyGlob, r"gone.\.env")),
            "gone.\\.env missing on the second list: {:?}",
            second.rows
        );
    }

    #[cfg(test)]
    fn long_dotdot_missing(path: &Path) -> Option<std::io::Error> {
        let long = path.as_os_str().encode_wide().count() > MAX_PATH_WITHOUT_NUL;
        let dot = path
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir));
        if long && dot {
            Some(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "long dotdot",
            ))
        } else {
            None
        }
    }

    #[cfg(test)]
    #[test]
    fn unwalked_read_long_dotdot_child_is_not_a_skip() {
        let root = tempfile::tempdir().expect("temp");
        let anchor = root.path().join("anchor");
        std::fs::create_dir(&anchor).expect("anchor");
        let walk = anchor.join("..").join("anchor");
        let walk_open = directory_open_name(&walk);
        assert!(walk_open.capable, "dotdot root was not capable");
        assert!(
            !starts_with_verbatim(&walk_open.wide),
            "a short path with .. was prefixed"
        );
        let segment = "n".repeat(40);
        let mut rel = PathBuf::new();
        let child_rel = loop {
            let next = if rel.as_os_str().is_empty() {
                PathBuf::from(&segment)
            } else {
                rel.join(&segment)
            };
            let candidate = walk.join(&next);
            if candidate.as_os_str().encode_wide().count() > MAX_PATH_WITHOUT_NUL {
                break next;
            }
            std::fs::create_dir(anchor.join(&next)).expect("nest");
            rel = next;
        };
        let child = walk.join(&child_rel);
        assert!(child.as_os_str().encode_wide().count() > MAX_PATH_WITHOUT_NUL);
        assert!(
            !directory_open_name(&child).capable,
            "long .. path was capable"
        );
        // The real path is still under MAX_PATH, but 8.3 generation makes
        // an unprefixed CreateDirectoryW return 206. The walk name is longer
        // because it still contains `..`.
        let real = anchor.join(&child_rel);
        let units: Vec<u16> = real.as_os_str().encode_wide().collect();
        let mut wide = prefix_verbatim(&units);
        wide.push(0);
        unsafe extern "system" {
            fn CreateDirectoryW(name: *const u16, security: *mut core::ffi::c_void) -> i32;
        }
        let ok = unsafe { CreateDirectoryW(wide.as_ptr(), std::ptr::null_mut()) };
        assert_ne!(ok, 0, "{}", std::io::Error::last_os_error());
        set_unwalked_open_error(Some(long_dotdot_missing));
        let _clear = ClearOpen;
        let err = match unwalked_read_denies(&walk, &super::DenyPolicy::default(), &[], 64) {
            Err(err) => err,
            Ok(outcome) => panic!("long .. child was skipped: {:?}", outcome.rows),
        };
        match err {
            UnwalkedWalkError::Io { dir, err } => {
                assert_eq!(dir, child);
                let text = err.to_string();
                assert!(text.contains("not capable"), "open was attempted: {text}");
                assert!(
                    text.contains(&child.display().to_string()),
                    "child path missing: {text}"
                );
            }
            other => panic!("expected Io, got {other:?}"),
        }
    }

    #[cfg(test)]
    #[test]
    fn directory_open_name_prefixes_slash_drive_unc_and_rejects_verbatim_slash() {
        let mut drive = String::from("C:/");
        while drive.encode_utf16().count() <= MAX_PATH_WITHOUT_NUL {
            drive.push_str(&"n".repeat(40));
            drive.push('/');
        }
        let opened = directory_open_name(Path::new(&drive));
        assert!(opened.capable, "long slash drive path was not capable");
        assert!(starts_with_verbatim(&opened.wide));
        assert!(
            !opened.wide.contains(&u16::from(b'/')),
            "slash survived the drive prefix"
        );
        let mut unc = String::from("//server/share/");
        while unc.encode_utf16().count() <= MAX_PATH_WITHOUT_NUL {
            unc.push_str(&"n".repeat(40));
            unc.push('/');
        }
        let opened = directory_open_name(Path::new(&unc));
        assert!(opened.capable, "long UNC path was not capable");
        let prefix: Vec<u16> = "\\\\?\\UNC\\".encode_utf16().collect();
        assert!(
            opened.wide.starts_with(&prefix),
            "UNC prefix missing: {}",
            String::from_utf16_lossy(&opened.wide)
        );
        assert!(!opened.wide.contains(&u16::from(b'/')));
        let verbatim = Path::new(r"\\?\C:\Windows/System32");
        let opened = directory_open_name(verbatim);
        assert!(!opened.capable, "verbatim path with a slash was capable");
        let dotted = directory_open_name(Path::new(r"C:\temp\d."));
        assert!(dotted.capable);
        assert!(starts_with_verbatim(&dotted.wide));
        let spaced = directory_open_name(Path::new(r"C:\temp\d "));
        assert!(spaced.capable);
        assert!(starts_with_verbatim(&spaced.wide));
    }

    #[cfg(test)]
    #[test]
    fn directory_open_name_rejects_relative_trailing_dot_or_space() {
        let dotted = directory_open_name(Path::new(r"Lib\d."));
        assert!(!dotted.capable, "Lib\\d. was capable");
        assert!(
            !starts_with_verbatim(&dotted.wide),
            "a relative trailing dot was prefixed"
        );
        let spaced = directory_open_name(Path::new("notes "));
        assert!(!spaced.capable, "a name ending in a space was capable");
        assert!(
            !starts_with_verbatim(&spaced.wide),
            "a relative trailing space was prefixed"
        );
        let here = directory_open_name(Path::new("."));
        assert!(here.capable, ". was not capable");
        assert!(!starts_with_verbatim(&here.wide), ". was prefixed");
        let parent = directory_open_name(Path::new(".."));
        assert!(parent.capable, ".. was not capable");
        assert!(!starts_with_verbatim(&parent.wide), ".. was prefixed");
    }
}

#[cfg(windows)]
pub(crate) use unwalked_win::{
    DirectoryOpenName, UnwalkedReadOutcome, UnwalkedWalkError, directory_open_name, lexical_clean,
    unwalked_read_denies,
};
#[cfg(all(windows, test))]
pub(crate) use unwalked_win::{
    drop_unwalked_read_cache, pin_unwalked_read_cache, reset_unwalked_directory_lists,
    set_unwalked_before_dir_time_recheck, set_unwalked_open_error, unpin_unwalked_read_cache,
    unwalked_directory_lists, unwalked_list_class,
};

fn peel_shell_meta(s: &str) -> &str {
    s.trim_matches(|c: char| matches!(c, ';' | '|' | '&' | ')' | '(' | '<' | '>' | '`' | ','))
}

fn peel_shell_parts(s: &str) -> impl Iterator<Item = &str> {
    s.split([';', '|', '&', ')', '(', '<', '>', '`', ','])
        .map(peel_shell_meta)
        .filter(|p| !p.is_empty())
}

fn command_path_tokens(command: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    collect_function_calls(command, &mut out);
    collect_quoted_and_words(command, &mut out);
    out
}

fn collect_function_calls(s: &str, out: &mut Vec<(String, String)>) {
    let mut pos = 0;
    while let Some((end, display, path)) = next_function_call(s, pos) {
        out.push((display, path));
        pos = end;
    }
    // Quote-only `+` is not decoded. `chr(46)+'env'` is.
    // Node `fromCharCode`, `Buffer.from` base64, Ruby `Integer#chr`, and Perl `chr.q` are too.
    collect_chr_joins(s, out);
    collect_b64_calls(s, out);
    collect_buffer_from_b64(s, out);
    collect_ruby_chr(s, out);
}

fn next_function_call(s: &str, from: usize) -> Option<(usize, String, String)> {
    let bytes = s.as_bytes();
    let mut i = from;
    while i < bytes.len() {
        if is_ident_start(bytes[i]) {
            let start = i;
            i += 1;
            while i < bytes.len() && is_ident_cont(bytes[i]) {
                i += 1;
            }
            let ident_end = i;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'(' {
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i < bytes.len() && (bytes[i] == b'\'' || bytes[i] == b'"') {
                    let q = bytes[i];
                    i += 1;
                    let path_start = i;
                    while i < bytes.len() && bytes[i] != q {
                        i += 1;
                    }
                    if i < bytes.len() && bytes[i] == q {
                        let path = s[path_start..i].to_string();
                        i += 1;
                        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                            i += 1;
                        }
                        // A comma is another argument. The quoted path is still a dest.
                        if i < bytes.len() && (bytes[i] == b')' || bytes[i] == b',') {
                            if bytes[i] == b')' {
                                i += 1;
                            }
                            let display = s[start..i].to_string();
                            return Some((i, display, path));
                        }
                    }
                }
            }
            i = ident_end.max(start + 1);
            continue;
        }
        i += 1;
    }
    None
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn collect_b64_calls(s: &str, out: &mut Vec<(String, String)>) {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if let Some((name_end, urlsafe)) = b64_name_at(bytes, i)
            && let Some((end, path)) = parse_b64_call(s, name_end, urlsafe)
        {
            out.push((s[i..end].to_string(), path));
            i = end.max(i + 1);
            continue;
        }
        i += 1;
    }
}

fn b64_name_at(bytes: &[u8], i: usize) -> Option<(usize, bool)> {
    if i > 0 && is_ident_cont(bytes[i - 1]) {
        return None;
    }
    let rest = bytes.get(i..)?;
    let (name, urlsafe): (&[u8], bool) = if rest.starts_with(b"urlsafe_b64decode") {
        (b"urlsafe_b64decode", true)
    } else if rest.starts_with(b"standard_b64decode") {
        (b"standard_b64decode", false)
    } else if rest.starts_with(b"b64decode") {
        (b"b64decode", false)
    } else {
        return None;
    };
    let end = i + name.len();
    if bytes.get(end).is_some_and(|b| is_ident_cont(*b)) {
        return None;
    }
    Some((end, urlsafe))
}

/// First string argument of a base64 decode call. Python drops
/// non-alphabet bytes. A `b` prefix and later arguments stay on that call.
fn parse_b64_call(s: &str, name_end: usize, urlsafe: bool) -> Option<(usize, String)> {
    let bytes = s.as_bytes();
    let mut j = skip_py_gap(bytes, name_end);
    if bytes.get(j) != Some(&b'(') {
        return None;
    }
    j = skip_py_gap(bytes, j + 1);
    let (j, text) = parse_py_concat(s, j)?;
    let path = python_b64_path(&text, urlsafe)?;
    Some((j, path))
}

/// One Python string, including a prefix and a triple quote.
///
/// A raw prefix keeps the source bytes. Other prefixes use the same
/// escapes as a `chr` term. `\N{name}` is not a name lookup.
fn parse_py_string(s: &str, i: usize) -> Option<(usize, String)> {
    let bytes = s.as_bytes();
    let prefix = py_string_prefix_len(bytes, i);
    let raw = bytes[i..i + prefix]
        .iter()
        .any(|b| *b == b'r' || *b == b'R');
    let mut j = i + prefix;
    let quote = *bytes.get(j)?;
    if quote != b'\'' && quote != b'"' {
        return None;
    }
    j += 1;
    let triple = bytes.get(j) == Some(&quote) && bytes.get(j + 1) == Some(&quote);
    if triple {
        j += 2;
    }
    let start = j;
    if triple {
        while j + 2 < bytes.len()
            && !(bytes[j] == quote && bytes[j + 1] == quote && bytes[j + 2] == quote)
        {
            j += 1;
        }
        if j + 2 >= bytes.len() {
            return None;
        }
        j += 3;
    } else {
        while j < bytes.len() && bytes[j] != quote {
            if !raw {
                let join = bash_line_join(bytes, j);
                if join > 0 {
                    j += join;
                    continue;
                }
                if bytes[j] == b'\\' && j + 1 < bytes.len() {
                    j += 2;
                    continue;
                }
            }
            j += 1;
        }
        if j >= bytes.len() {
            return None;
        }
        j += 1;
    }
    let inner = &s[start..j - if triple { 3 } else { 1 }];
    let text = if raw {
        inner.to_string()
    } else {
        unescape_python_string(inner)
    };
    Some((j, text))
}

/// One literal, or parentheses around a `+` of literals.
fn parse_py_grouped(s: &str, i: usize) -> Option<(usize, String)> {
    let bytes = s.as_bytes();
    let mut j = i;
    let mut wraps = 0usize;
    while bytes.get(j) == Some(&b'(') {
        wraps += 1;
        j = skip_py_gap(bytes, j + 1);
    }
    if wraps == 0 {
        return parse_py_string(s, i);
    }
    let (mut end, text) = parse_py_concat(s, j)?;
    for _ in 0..wraps {
        end = skip_py_gap(bytes, end);
        if bytes.get(end) != Some(&b')') {
            return None;
        }
        end += 1;
    }
    Some((end, text))
}

/// Adjacent literals and a `+` of literals. A `+` may cross grouping parentheses.
///
/// Stops at a non-string. A backslash-newline between pieces is skipped by `skip_ascii_ws`.
fn parse_py_concat(s: &str, i: usize) -> Option<(usize, String)> {
    let bytes = s.as_bytes();
    let (mut j, mut text) = parse_py_grouped(s, skip_py_gap(bytes, i))?;
    loop {
        let k = skip_py_gap(bytes, j);
        if bytes.get(k) == Some(&b'+') {
            let next = skip_py_gap(bytes, k + 1);
            if let Some((end, piece)) = parse_py_grouped(s, next)
                && end > j
            {
                text.push_str(&piece);
                j = end;
                continue;
            }
            break;
        }
        if let Some((end, piece)) = parse_py_string(s, k)
            && end > j
        {
            text.push_str(&piece);
            j = end;
            continue;
        }
        break;
    }
    Some((j, text))
}

/// `r`, `b`, `f`, `u`, and those letters combined, only when a quote follows.
fn py_string_prefix_len(bytes: &[u8], j: usize) -> usize {
    let is_prefix = |b: u8| matches!(b, b'r' | b'R' | b'u' | b'U' | b'b' | b'B' | b'f' | b'F');
    for n in [2usize, 1] {
        if j + n <= bytes.len()
            && bytes[j..j + n].iter().copied().all(is_prefix)
            && matches!(bytes.get(j + n), Some(b'\'' | b'"'))
        {
            return n;
        }
    }
    0
}

fn python_b64_path(text: &str, urlsafe: bool) -> Option<String> {
    let mut filtered = Vec::new();
    for byte in text.bytes() {
        let byte = if urlsafe && byte == b'-' {
            b'+'
        } else if urlsafe && byte == b'_' {
            b'/'
        } else {
            byte
        };
        if matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' | b'=') {
            filtered.push(byte);
        }
    }
    while filtered.len() % 4 != 0 {
        if filtered.len() % 4 == 1 {
            return None;
        }
        filtered.push(b'=');
    }
    let bytes = decode_rfc4648_base64(&filtered)?;
    let path = String::from_utf8(bytes).ok()?;
    if path.is_empty() { None } else { Some(path) }
}

fn collect_chr_joins(s: &str, out: &mut Vec<(String, String)>) {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if chr_call_at(bytes, i) || from_char_code_at(bytes, i) {
            let origin = if chr_call_at(bytes, i) {
                chr_term_origin(bytes, i)
            } else {
                i
            };
            let start = plus_chain_start(bytes, origin);
            if let Some((end, path)) = parse_chr_plus_chain(s, start)
                && end > i
            {
                out.push((s[start..end].to_string(), path));
                i = end;
                continue;
            }
            if chr_call_at(bytes, i)
                && let Some((end, path)) = parse_perl_chr_q(s, i)
            {
                out.push((s[i..end].to_string(), path));
                i = end;
                continue;
            }
        }
        i += 1;
    }
}

fn from_char_code_at(bytes: &[u8], i: usize) -> bool {
    if i > 0 && is_ident_cont(bytes[i - 1]) {
        return false;
    }
    let name = b"fromCharCode";
    if bytes.get(i..i + name.len()) != Some(name.as_slice()) {
        return false;
    }
    if bytes.get(i + name.len()).is_some_and(|b| is_ident_cont(*b)) {
        return false;
    }
    let paren = skip_py_gap(bytes, i + name.len());
    bytes.get(paren) == Some(&b'(')
}

fn chr_call_at(bytes: &[u8], i: usize) -> bool {
    if i > 0 && is_ident_cont(bytes[i - 1]) {
        return false;
    }
    let Some(rest) = bytes.get(i..i + 3) else {
        return false;
    };
    if rest != b"chr" {
        return false;
    }
    let after_name = i + 3;
    if bytes.get(after_name).is_some_and(|b| is_ident_cont(*b)) {
        return false;
    }
    let paren = skip_py_gap(bytes, after_name);
    bytes.get(paren) == Some(&b'(')
}

fn skip_ascii_ws(bytes: &[u8], mut i: usize) -> usize {
    loop {
        if bytes.get(i).is_some_and(|b| b.is_ascii_whitespace()) {
            i += 1;
            continue;
        }
        let join = bash_line_join(bytes, i);
        if join > 0 {
            i += join;
            continue;
        }
        break;
    }
    i
}

/// Whitespace, a deleted `\` newline, or a `#` comment through LF, CR LF, or a lone CR.
///
/// Used before the first literal and between literals. A `#` inside quotes never reaches this.
fn skip_py_gap(bytes: &[u8], mut i: usize) -> usize {
    loop {
        i = skip_ascii_ws(bytes, i);
        if bytes.get(i) != Some(&b'#') {
            return i;
        }
        i += 1;
        while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
            i += 1;
        }
    }
}

/// Same gaps as [`skip_py_gap`], walking toward the start of the chain.
fn skip_py_gap_left(bytes: &[u8], mut i: usize) -> usize {
    loop {
        let ws = skip_ascii_ws_left(bytes, i);
        let comment = comment_hash_left(bytes, ws);
        if comment == ws {
            return ws;
        }
        i = comment;
    }
}

/// Index of a `#` whose comment ends at the newline under `i`, when that `#` is not inside quotes.
fn comment_hash_left(bytes: &[u8], i: usize) -> usize {
    let nl = if i < bytes.len() && (bytes[i] == b'\n' || bytes[i] == b'\r') {
        i
    } else {
        return i;
    };
    let mut j = nl;
    while j > 0 && bytes[j - 1] != b'#' && bytes[j - 1] != b'\n' && bytes[j - 1] != b'\r' {
        j -= 1;
    }
    if j == 0 || bytes[j - 1] != b'#' || hash_inside_quotes(bytes, j - 1) {
        return i;
    }
    j - 1
}

fn hash_inside_quotes(bytes: &[u8], hash: usize) -> bool {
    let mut i = hash;
    while i > 0 && bytes[i - 1] != b'\n' && bytes[i - 1] != b'\r' {
        i -= 1;
    }
    let mut quote = 0u8;
    while i < hash {
        if bytes[i] == b'\\' && i + 1 < hash {
            i += 2;
            continue;
        }
        if quote == 0 && (bytes[i] == b'\'' || bytes[i] == b'"') {
            quote = bytes[i];
        } else if quote != 0 && bytes[i] == quote {
            quote = 0;
        }
        i += 1;
    }
    quote != 0
}

fn skip_ascii_ws_left(bytes: &[u8], mut i: usize) -> usize {
    while i > 0 {
        // The cursor sits after the join, so the helper is tried at the backslash.
        if i >= 3 && bash_line_join(bytes, i - 3) == 3 {
            i -= 3;
            continue;
        }
        if i >= 2 && bash_line_join(bytes, i - 2) == 2 {
            i -= 2;
            continue;
        }
        if bytes[i - 1].is_ascii_whitespace() {
            i -= 1;
            continue;
        }
        break;
    }
    i
}

/// Start of a `+` chain that contains the `chr` call at `chr_at`.
///
/// A quoted literal on either side is part of the chain. A `+` of two
/// quotes with no `chr` never starts here.
fn plus_chain_start(bytes: &[u8], chr_at: usize) -> usize {
    let mut start = chr_at;
    loop {
        let mut j = skip_py_gap_left(bytes, start);
        if j == 0 || bytes[j - 1] != b'+' {
            return start;
        }
        j = skip_py_gap_left(bytes, j - 1);
        let Some(term_at) = plus_term_ending_at(bytes, j) else {
            return start;
        };
        if term_at >= start {
            return start;
        }
        start = term_at;
    }
}

fn plus_term_ending_at(bytes: &[u8], end: usize) -> Option<usize> {
    if end == 0 {
        return None;
    }
    match bytes[end - 1] {
        quote @ (b'\'' | b'"') => bytes[..end - 1].iter().rposition(|b| *b == quote),
        b')' => chr_call_ending_at(bytes, end),
        _ => None,
    }
}

fn chr_call_ending_at(bytes: &[u8], end: usize) -> Option<usize> {
    let open = bytes[..end - 1].iter().rposition(|b| *b == b'(')?;
    let name_end = skip_py_gap_left(bytes, open);
    if name_end < 3 || &bytes[name_end - 3..name_end] != b"chr" {
        return None;
    }
    let name_at = name_end - 3;
    if name_at > 0 && is_ident_cont(bytes[name_at - 1]) {
        return None;
    }
    Some(name_at)
}

fn parse_chr_plus_chain(s: &str, start: usize) -> Option<(usize, String)> {
    let bytes = s.as_bytes();
    let mut i = skip_py_gap(bytes, start);
    let mut path = String::new();
    let mut terms = 0usize;
    let mut saw_chr = false;
    while let Some((next, piece, is_chr)) = parse_plus_term(s, i) {
        path.push_str(&piece);
        saw_chr |= is_chr;
        terms += 1;
        i = next;
        let after = skip_py_gap(bytes, i);
        if bytes.get(after) != Some(&b'+') {
            break;
        }
        let next_term = skip_py_gap(bytes, after + 1);
        if parse_plus_term(s, next_term).is_none() {
            break;
        }
        i = next_term;
    }
    if saw_chr && terms >= 2 && !path.is_empty() {
        Some((i, path))
    } else {
        None
    }
}

fn chr_term_origin(bytes: &[u8], chr_at: usize) -> usize {
    let mut origin = chr_at;
    loop {
        let before = skip_py_gap_left(bytes, origin);
        if before == 0 || bytes[before - 1] != b'(' {
            return origin;
        }
        let pre = skip_py_gap_left(bytes, before - 1);
        if pre > 0 && is_ident_cont(bytes[pre - 1]) {
            return origin;
        }
        origin = before - 1;
    }
}

fn parse_plus_term(s: &str, i: usize) -> Option<(usize, String, bool)> {
    let bytes = s.as_bytes();
    let mut j = i;
    let mut wraps = 0usize;
    while bytes.get(j) == Some(&b'(') {
        wraps += 1;
        j = skip_py_gap(bytes, j + 1);
    }
    if let Some((mut end, piece)) = parse_chr_term(s, j) {
        let gap = skip_py_gap(bytes, end);
        // `(chr(46) # comment` then `+` is still the chain. The paren closes after it.
        if wraps > 0 && bytes.get(gap) == Some(&b'+') {
            return Some((end, piece, true));
        }
        for _ in 0..wraps {
            end = skip_py_gap(bytes, end);
            if bytes.get(end) != Some(&b')') {
                return None;
            }
            end += 1;
        }
        return Some((end, piece, true));
    }
    // `('env')` is a literal. Grouping parens are not a failed `chr` term.
    parse_py_concat(s, i).map(|(end, piece)| (end, piece, false))
}

fn parse_chr_term(s: &str, i: usize) -> Option<(usize, String)> {
    let bytes = s.as_bytes();
    let name_len = if from_char_code_at(bytes, i) {
        b"fromCharCode".len()
    } else if chr_call_at(bytes, i) {
        3
    } else {
        return None;
    };
    let mut j = skip_py_gap(bytes, i + name_len);
    if bytes.get(j) != Some(&b'(') {
        return None;
    }
    j = skip_py_gap(bytes, j + 1);
    if bytes.get(j) == Some(&b'+') {
        j = skip_py_gap(bytes, j + 1);
    }
    let (mut j, code) = parse_python_int(bytes, j)?;
    j = skip_py_gap(bytes, j);
    if bytes.get(j) != Some(&b')') {
        return None;
    }
    let ch = char::from_u32(code)?;
    Some((j + 1, ch.to_string()))
}

/// Perl `chr(46).q(env)`. A `+` join stays on the Python walker.
fn parse_perl_chr_q(s: &str, i: usize) -> Option<(usize, String)> {
    let bytes = s.as_bytes();
    let (mut j, ch) = parse_chr_term(s, i)?;
    j = skip_py_gap(bytes, j);
    if bytes.get(j) != Some(&b'.') {
        return None;
    }
    j = skip_py_gap(bytes, j + 1);
    if bytes.get(j) != Some(&b'q') {
        return None;
    }
    if bytes.get(j + 1).is_some_and(|b| is_ident_cont(*b)) {
        return None;
    }
    j = skip_py_gap(bytes, j + 1);
    if bytes.get(j) != Some(&b'(') {
        return None;
    }
    let start = j + 1;
    let mut end = start;
    while end < bytes.len() && bytes[end] != b')' {
        end += 1;
    }
    if end >= bytes.len() {
        return None;
    }
    let mut path = ch;
    path.push_str(&s[start..end]);
    if path.is_empty() {
        None
    } else {
        Some((end + 1, path))
    }
}

/// Node `Buffer.from('...', 'base64')`. The first string is the payload.
fn collect_buffer_from_b64(s: &str, out: &mut Vec<(String, String)>) {
    let bytes = s.as_bytes();
    let name = b"Buffer.from";
    let mut i = 0;
    while i < bytes.len() {
        if (i == 0 || !is_ident_cont(bytes[i - 1]))
            && bytes.get(i..i + name.len()) == Some(name)
            && !bytes
                .get(i + name.len())
                .is_some_and(|byte| is_ident_cont(*byte))
            && let Some((end, path)) = parse_buffer_from_b64(s, i + name.len())
        {
            out.push((s[i..end].to_string(), path));
            i = end.max(i + 1);
            continue;
        }
        i += 1;
    }
}

fn parse_buffer_from_b64(s: &str, name_end: usize) -> Option<(usize, String)> {
    let bytes = s.as_bytes();
    let mut j = skip_py_gap(bytes, name_end);
    if bytes.get(j) != Some(&b'(') {
        return None;
    }
    j = skip_py_gap(bytes, j + 1);
    let (mut j, text) = parse_py_string(s, j)?;
    j = skip_py_gap(bytes, j);
    if bytes.get(j) != Some(&b',') {
        return None;
    }
    j = skip_py_gap(bytes, j + 1);
    let (end, label) = parse_py_string(s, j)?;
    if label != "base64" {
        return None;
    }
    let path = python_b64_path(&text, false)?;
    Some((end, path))
}

/// Ruby `46.chr + 'env'`. A quote-only `+` is not this call.
fn collect_ruby_chr(s: &str, out: &mut Vec<(String, String)>) {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes.get(i..i + 4) == Some(b".chr")
            && !bytes.get(i + 4).is_some_and(|byte| is_ident_cont(*byte))
            && let Some((start, end, path)) = parse_ruby_chr(s, i)
        {
            out.push((s[start..end].to_string(), path));
            i = end;
            continue;
        }
        i += 1;
    }
}

fn parse_ruby_chr(s: &str, dot: usize) -> Option<(usize, usize, String)> {
    let bytes = s.as_bytes();
    if dot == 0 {
        return None;
    }
    let mut start = dot;
    while start > 0 && bytes[start - 1].is_ascii_digit() {
        start -= 1;
    }
    if start == dot || (start > 0 && is_ident_cont(bytes[start - 1])) {
        return None;
    }
    let (num_end, code) = parse_python_int(bytes, start)?;
    if num_end != dot {
        return None;
    }
    let ch = char::from_u32(code)?;
    let mut j = skip_py_gap(bytes, dot + 4);
    if bytes.get(j) == Some(&b'(') {
        j = skip_py_gap(bytes, j + 1);
        if bytes.get(j) != Some(&b')') {
            return None;
        }
        j = skip_py_gap(bytes, j + 1);
    }
    if bytes.get(j) != Some(&b'+') {
        return None;
    }
    j = skip_py_gap(bytes, j + 1);
    let (end, piece) = parse_py_concat(s, j)?;
    let mut path = ch.to_string();
    path.push_str(&piece);
    if path.is_empty() {
        None
    } else {
        Some((start, end, path))
    }
}

/// Decimal, `0x`, `0o`, `0b`, and underscores. A bad literal is `None`, not a panic.
fn parse_python_int(bytes: &[u8], i: usize) -> Option<(usize, u32)> {
    if i >= bytes.len() {
        return None;
    }
    let (radix, mut i) = if bytes[i] == b'0' {
        match bytes.get(i + 1).copied() {
            Some(b'x' | b'X') => (16u32, i + 2),
            Some(b'o' | b'O') => (8, i + 2),
            Some(b'b' | b'B') => (2, i + 2),
            _ => (10, i),
        }
    } else {
        (10, i)
    };
    let mut value = 0u32;
    let mut any = false;
    let mut prev_underscore = false;
    while i < bytes.len() {
        let byte = bytes[i];
        if byte == b'_' {
            if !any || prev_underscore {
                return None;
            }
            prev_underscore = true;
            i += 1;
            continue;
        }
        let Some(digit) = (match radix {
            16 => hex_val(byte),
            8 if (b'0'..=b'7').contains(&byte) => Some(u32::from(byte - b'0')),
            2 if byte == b'0' || byte == b'1' => Some(u32::from(byte - b'0')),
            10 if byte.is_ascii_digit() => Some(u32::from(byte - b'0')),
            _ => None,
        }) else {
            break;
        };
        prev_underscore = false;
        any = true;
        value = value.checked_mul(radix)?.checked_add(digit)?;
        i += 1;
    }
    if !any || prev_underscore {
        return None;
    }
    Some((i, value))
}

/// Python literal escapes inside a `chr` or base64 string. A chain with no `chr` never calls this, and a quote that is not a base64 argument never calls this.
fn unescape_python_string(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'\\' || i + 1 >= bytes.len() {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        // A real newline after `\` is a deleted line join. The letter n is the `\n` escape below.
        let join = bash_line_join(bytes, i);
        if join > 0 {
            i += join;
            continue;
        }
        let esc = bytes[i + 1];
        match esc {
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'a' => out.push(0x07),
            b'b' => out.push(0x08),
            b'f' => out.push(0x0c),
            b'v' => out.push(0x0b),
            b'\\' | b'\'' | b'"' => out.push(esc),
            b'x' | b'u' | b'U' => {
                let limit: u8 = if esc == b'x' {
                    2
                } else if esc == b'u' {
                    4
                } else {
                    8
                };
                let mut hex_at = i + 2;
                if hex_val(bytes.get(hex_at).copied().unwrap_or(0)).is_none() {
                    out.push(b'\\');
                    out.push(esc);
                } else {
                    let mut value = 0u32;
                    let mut digits = 0u8;
                    while digits < limit
                        && hex_val(bytes.get(hex_at).copied().unwrap_or(0)).is_some()
                    {
                        value = value * 16 + hex_val(bytes[hex_at]).unwrap_or(0);
                        hex_at += 1;
                        digits += 1;
                    }
                    if esc == b'x' {
                        out.push(value as u8);
                    } else if let Some(ch) = char::from_u32(value) {
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    } else {
                        out.push(b'\\');
                        out.push(esc);
                        out.extend_from_slice(&bytes[i + 2..hex_at]);
                    }
                    i = hex_at;
                    continue;
                }
            }
            b'0'..=b'7' => {
                let mut value = u32::from(esc - b'0');
                let mut oct_at = i + 2;
                let mut digits = 1u8;
                while digits < 3 && matches!(bytes.get(oct_at).copied(), Some(b'0'..=b'7')) {
                    value = value * 8 + u32::from(bytes[oct_at] - b'0');
                    oct_at += 1;
                    digits += 1;
                }
                out.push((value & 0xff) as u8);
                i = oct_at;
                continue;
            }
            _ => {
                out.push(b'\\');
                out.push(esc);
            }
        }
        i += 2;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn push_command_token(out: &mut Vec<(String, String)>, raw: &str, token: &str) {
    out.push((raw.to_string(), token.to_string()));
    // Flag values are classified on their own. The suffix of
    // `--file=https://example.com/.env` is `//example.com/.env`.
    // A comparison or an assignment does not push that suffix.
    // `check_argv_token` classifies the value.
    let suffix_from = attached_flag_dest(token).unwrap_or(token);
    if is_comparison(suffix_from) || assignment_dest_value(suffix_from).is_some() {
        return;
    }
    if let Some((_, after)) = suffix_from.rsplit_once(':')
        && is_filesystem_dest(suffix_from)
        && is_filesystem_dest(after)
    {
        out.push((raw.to_string(), after.to_string()));
    }
}

fn collect_quoted_and_words(s: &str, out: &mut Vec<(String, String)>) {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        let word_end = bash_word_end(bytes, i);
        let raw_word = &s[i..word_end];
        if contains_dollar_quote(raw_word.as_bytes()) {
            let peeled = peel_shell_meta(raw_word);
            // A word with `$ '...'` joins adjacent quotes. `"$'.env'"` stays
            // literal because the dollar quote is inside double quotes.
            // `$'cat .env'` is one path, not a new script.
            if let Some(decoded) = decode_bash_dollar_word(peeled) {
                push_command_token(out, raw_word, &decoded);
                i = word_end;
                continue;
            }
        }
        if bytes[i] == b'\'' || bytes[i] == b'"' {
            let q = bytes[i];
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != q {
                i += 1;
            }
            let inner = &s[start..i];
            if i < bytes.len() {
                i += 1;
            }
            collect_function_calls(inner, out);
            collect_quoted_and_words(inner, out);
            out.push((inner.to_string(), inner.to_string()));
            continue;
        }
        let start = i;
        i = end_of_shell_word(bytes, i);
        let raw = &s[start..i];
        let peeled = peel_shell_meta(raw);
        let decoded = decode_bash_dollar_word(peeled);
        let token = decoded.as_deref().unwrap_or(peeled);
        push_command_token(out, raw, token);
    }
}

/// v1 list is byte-identical to Bline `default_secret_denies()`.
/// Do not add `**/.azure/**` or `**/.config/gh/**`.
pub fn default_secret_denies() -> Vec<String> {
    vec![
        "**/.env".into(),
        "**/.env.*".into(),
        "**/*.pem".into(),
        "**/*.key".into(),
        "**/*.p12".into(),
        "**/*.pfx".into(),
        "**/id_rsa".into(),
        "**/id_ed25519".into(),
        "**/id_ecdsa".into(),
        "**/id_dsa".into(),
        "**/id_eddsa".into(),
        "**/.npmrc".into(),
        "**/.pypirc".into(),
        "**/.docker/config.json".into(),
        "**/kubeconfig".into(),
        "**/.kube/config".into(),
        "**/secrets.json".into(),
        "**/service-account*.json".into(),
        "**/.ssh/**".into(),
        "**/token.json".into(),
        "**/secring.gpg".into(),
        "**/.gnupg/private-keys-v1.d/**".into(),
        "**/credentials.json".into(),
        "**/.aws/credentials".into(),
        "**/.netrc".into(),
        "**/secrets/**".into(),
        "**/credentials/**".into(),
        "**/gateway/pairing.json".into(),
        "**/auth.json".into(),
        "**/auth-*.json".into(),
    ]
}

#[cfg(test)]
mod classify_hardlink_tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn hardlink_denied_when_canon_is_missing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let env = dir.path().join(".env");
        std::fs::write(&env, "API_KEY=secret\n").expect("write .env");
        let sibling = dir.path().join("notes.txt");
        std::fs::hard_link(&env, &sibling).expect("hardlink");
        let policy = DenyPolicy::default();
        assert!(
            hardlink_sibling_denied(&sibling, None, &policy),
            "nlink > 1 must dest-deny when canonicalize is unavailable"
        );
        assert!(!hardlink_sibling_denied(
            Path::new("no-such-workpen-hardlink-xyz"),
            None,
            &policy
        ));
    }

    #[cfg(unix)]
    #[test]
    fn hardlink_directory_is_scanned_once_inside_a_collect_scope() {
        let dir = tempfile::tempdir().expect("tempdir");
        let plain = dir.path().join("plain.txt");
        std::fs::write(&plain, b"ok").expect("plain");
        for i in 0..24 {
            std::fs::hard_link(&plain, dir.path().join(format!("link-{i}"))).expect("link");
        }
        std::fs::hard_link(&plain, dir.path().join(".env")).expect("secret name");
        let policy = DenyPolicy::default();
        reset_hardlink_dir_reads();
        {
            let _scope = HardlinkScanScope::new();
            for i in 0..24 {
                let path = dir.path().join(format!("link-{i}"));
                assert!(
                    hardlink_sibling_denied(&path, None, &policy),
                    "link-{i} shares an inode with .env"
                );
            }
        }
        let scoped = hardlink_dir_reads();
        assert!(
            scoped <= 2,
            "one collect scans the directory once, got {scoped}"
        );
        // A slash glob that is not `**/` is suppressed while the path is
        // outside `root`, and matches the absolute path with no root.
        // The cached directory must be ranked again for that second root.
        // The scan stores the canonical parent, so the glob uses that spelling.
        let outside = tempfile::tempdir().expect("outside root");
        let canon_dir = std::fs::canonicalize(dir.path()).expect("canon dir");
        let slash = path_as_glob(&canon_dir.join(".env"));
        let custom = DenyPolicy::new(vec![slash]);
        reset_hardlink_dir_reads();
        {
            let _scope = HardlinkScanScope::new();
            assert!(
                classify_dest_hit_root(&plain, &custom, Some(outside.path())).is_none(),
                "outside a non-** slash glob the hardlink is not a secret yet"
            );
            let reads = hardlink_dir_reads();
            assert!(
                classify_dest_hit_root(&plain, &custom, None).is_some(),
                "the same scan must dest-deny plain.txt once the root is unset"
            );
            assert_eq!(
                hardlink_dir_reads(),
                reads,
                "the second root reuses the directory read"
            );
        }
        reset_hardlink_dir_reads();
        for i in 0..24 {
            let path = dir.path().join(format!("link-{i}"));
            assert!(hardlink_sibling_denied(&path, None, &policy));
        }
        let unscoped = hardlink_dir_reads();
        assert!(
            unscoped >= 24,
            "without a collect scope each name scans the directory, got {unscoped}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn multicall_names_in_another_directory_are_not_a_denied_sibling() {
        let dir = tempfile::tempdir().expect("tempdir");
        let lib = dir.path().join("coreutils");
        let bin = dir.path().join("bin");
        std::fs::create_dir(&lib).expect("lib");
        std::fs::create_dir(&bin).expect("bin");
        let echo_lib = lib.join("echo");
        std::fs::write(&echo_lib, b"echo").expect("echo");
        std::fs::hard_link(&echo_lib, lib.join("sleep")).expect("sleep");
        std::fs::hard_link(&echo_lib, lib.join("printenv")).expect("printenv");
        let echo_bin = bin.join("echo");
        std::fs::hard_link(&echo_lib, &echo_bin).expect("bin echo");
        let policy = DenyPolicy::default();
        assert_eq!(
            classify_dest(&echo_bin, &policy),
            Some(DestDenyKind::HardlinkSibling),
            "unseen multicall names must still fail closed"
        );
        TEST_LINK_DIRS.with(|dirs| dirs.borrow_mut().push(lib.clone()));
        struct ClearHook;
        impl Drop for ClearHook {
            fn drop(&mut self) {
                TEST_LINK_DIRS.with(|dirs| dirs.borrow_mut().clear());
            }
        }
        let _clear = ClearHook;
        assert_eq!(
            classify_dest(&echo_bin, &policy),
            None,
            "scanning the other multicall directory must allow echo"
        );
        std::fs::hard_link(&echo_lib, lib.join(".env")).expect("secret name");
        assert_eq!(
            classify_dest(&echo_bin, &policy),
            Some(DestDenyKind::HardlinkSibling),
            "a .env name on the multicall inode must stay denied"
        );
    }

    #[cfg(unix)]
    #[test]
    fn program_link_dirs_include_cargo_coreutils() {
        let dirs = extra_link_dirs();
        assert!(
            dirs.iter()
                .any(|dir| dir == Path::new("/usr/lib/cargo/bin/coreutils")),
            "ubuntu multicall dir missing from the hardlink scan"
        );
    }

    #[test]
    fn win_find_next_exhausted_is_eof_not_other_errors() {
        assert!(win_find_next_exhausted(WIN_ERROR_NO_MORE_FILES));
        assert!(win_find_next_exhausted(WIN_ERROR_HANDLE_EOF));
        assert!(!win_find_next_exhausted(5));
        assert!(!win_find_next_exhausted(234));
    }

    #[test]
    fn win_names_shorter_than_nlink_is_hardlink_sibling() {
        let policy = DenyPolicy::default();
        let names = [std::ffi::OsString::from(r"C:\ws\notes.txt")];
        match hardlink_hit_from_win_names(&names, 2, &policy, None) {
            HardlinkHit::Denied { sibling: None } => {}
            other => panic!("incomplete name list must deny, got {other:?}"),
        }
    }

    #[test]
    fn win_names_matching_nlink_without_deny_glob_is_allowed() {
        let policy = DenyPolicy::default();
        let names = [std::ffi::OsString::from(r"C:\ws\notes.txt")];
        match hardlink_hit_from_win_names(&names, 1, &policy, None) {
            HardlinkHit::Allowed => {}
            other => panic!("single name and nlink 1 must allow, got {other:?}"),
        }
        let two = [
            std::ffi::OsString::from(r"C:\ws\a.txt"),
            std::ffi::OsString::from(r"C:\ws\b.txt"),
        ];
        match hardlink_hit_from_win_names(&two, 2, &policy, None) {
            HardlinkHit::Allowed => {}
            other => panic!("listed names with no deny glob must allow, got {other:?}"),
        }
    }

    #[test]
    fn win_names_denied_glob_reports_sibling_basename() {
        let policy = DenyPolicy::default();
        let names = [
            std::ffi::OsString::from(r"C:\ws\.env"),
            std::ffi::OsString::from(r"C:\ws\notes.txt"),
        ];
        match hardlink_hit_from_win_names(&names, 2, &policy, None) {
            HardlinkHit::Denied {
                sibling: Some(name),
            } => assert_eq!(name, ".env"),
            other => panic!("hardlink of .env must name sibling, got {other:?}"),
        }
    }

    #[test]
    fn win_names_prefer_earlier_deny_glob_over_list_order() {
        let policy = DenyPolicy::default();
        let names = [
            std::ffi::OsString::from(r"C:\ws\.env.example-link"),
            std::ffi::OsString::from(r"C:\ws\notes.txt"),
            std::ffi::OsString::from(r"C:\ws\.env"),
        ];
        match hardlink_hit_from_win_names(&names, 3, &policy, None) {
            HardlinkHit::Denied {
                sibling: Some(name),
            } => assert_eq!(name, ".env"),
            other => panic!("earlier deny glob must win, got {other:?}"),
        }
    }

    fn plant_loose(root: &std::path::Path, tail: &str) -> std::path::PathBuf {
        let path = root.join("objects").join("ab").join(tail);
        std::fs::create_dir_all(path.parent().expect("shard")).expect("shard");
        if !path.exists() {
            std::fs::write(&path, b"blob").expect("object");
        }
        path
    }

    #[test]
    fn loose_object_path_is_shard_and_hash_tail_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tail = "a".repeat(38);
        let object = plant_loose(dir.path(), &tail);
        assert!(is_loose_object_path(&object));
        let notes = dir.path().join("objects").join("ab").join("notes.txt");
        std::fs::write(&notes, b"no").expect("notes");
        assert!(!is_loose_object_path(&notes));
        let pack = dir
            .path()
            .join("objects")
            .join("pack")
            .join(format!("pack-{tail}.pack"));
        std::fs::create_dir_all(pack.parent().expect("pack dir")).expect("pack dir");
        std::fs::write(&pack, b"pack").expect("pack");
        assert!(!is_loose_object_path(&pack));
    }

    #[test]
    fn short_list_is_not_a_complete_loose_union() {
        let dir = tempfile::tempdir().expect("tempdir");
        let object = plant_loose(dir.path(), &"b".repeat(38));
        let policy = DenyPolicy::default();
        assert!(!loose_object_union_is_complete(&[object], 2, &policy, None));
    }

    #[test]
    fn notes_txt_keeps_a_loose_union_incomplete() {
        let dir = tempfile::tempdir().expect("tempdir");
        let object = plant_loose(dir.path(), &"c".repeat(38));
        let notes = dir.path().join("objects").join("ab").join("notes.txt");
        std::fs::write(&notes, b"notes").expect("notes");
        let policy = DenyPolicy::default();
        assert!(!loose_object_union_is_complete(
            &[object, notes],
            2,
            &policy,
            None
        ));
    }

    #[cfg(windows)]
    #[test]
    fn two_spellings_of_one_loose_object_are_not_two_links() {
        let dir = tempfile::tempdir().expect("tempdir");
        let object = plant_loose(dir.path(), &"f".repeat(38));
        let text = object.display().to_string();
        let other = if let Some(rest) = text.strip_prefix(r"\\?\") {
            std::path::PathBuf::from(rest)
        } else {
            std::path::PathBuf::from(format!(r"\\?\{text}"))
        };
        assert!(is_loose_object_path(&object));
        assert!(is_loose_object_path(&other));
        let policy = DenyPolicy::default();
        assert!(
            !loose_object_union_is_complete(&[object, other], 2, &policy, None),
            "two spellings of one loose object must not satisfy nlink 2"
        );
    }

    #[test]
    fn two_loose_objects_complete_the_union() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tail = "d".repeat(38);
        let left = plant_loose(&dir.path().join("repo"), &tail);
        let right = plant_loose(&dir.path().join("other"), &tail);
        let policy = DenyPolicy::default();
        assert!(loose_object_union_is_complete(
            &[left, right],
            2,
            &policy,
            None
        ));
    }

    #[test]
    fn complete_notes_list_stays_allowed() {
        let policy = DenyPolicy::default();
        let tail = "e".repeat(38);
        let names = [
            std::ffi::OsString::from(format!(r"C:\ws\objects\ab\{tail}")),
            std::ffi::OsString::from(r"C:\ws\objects\ab\notes.txt"),
        ];
        match hardlink_hit_from_win_names(&names, 2, &policy, None) {
            HardlinkHit::Allowed => {}
            other => panic!("complete notes list must stay allowed, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod glob_atom_tests {
    use super::{
        atoms_to_segments, dest_deny_occupy_names, match_star, parse_deny_glob,
        path_matches_deny_glob, validate_deny_glob,
    };

    #[test]
    fn absolute_glob_matches_and_stays_invalid_for_agent_lock() {
        assert!(path_matches_deny_glob("/tmp/ws/.env", "/tmp/ws/.env"));
        assert!(!path_matches_deny_glob("/tmp/ws/.env", "/tmp/other/.env"));
        assert!(path_matches_deny_glob("//?/C:/ws/.env", r"\\?\C:\ws\.env"));
        assert!(!path_matches_deny_glob("foo//bar", "foo/bar"));
        assert!(validate_deny_glob("/tmp/ws/.env").is_err());
    }

    #[test]
    fn literal_backslash_is_a_byte_in_the_segment() {
        let alts = parse_deny_glob(r"\\secret").expect("parse");
        let segs = atoms_to_segments(&alts[0]);
        assert!(match_star(segs[0].as_bytes(), br"\secret"));
        assert!(!match_star(segs[0].as_bytes(), b"secret"));
        let star = parse_deny_glob(r"\\*").expect("parse");
        let star_segs = atoms_to_segments(&star[0]);
        assert!(match_star(star_segs[0].as_bytes(), br"\hello"));
        assert!(!match_star(star_segs[0].as_bytes(), b"*"));
    }

    #[test]
    fn occupy_expands_braces_and_escapes() {
        let both = dest_deny_occupy_names("{.env,id_rsa}");
        assert!(both.contains(&(".env".into(), false)));
        assert!(both.contains(&("id_rsa".into(), false)));
        assert_eq!(
            dest_deny_occupy_names(r"secret\.env"),
            vec![("secret.env".into(), false)]
        );
        assert!(dest_deny_occupy_names("{.env,src/.env}").contains(&(".env".into(), false)));
        assert!(
            !dest_deny_occupy_names("{.env,src/.env}")
                .iter()
                .any(|(name, _)| name.contains('/'))
        );
        let defaults = dest_deny_occupy_names("**/.ssh/**");
        assert_eq!(defaults, vec![(".ssh".into(), true)]);
        assert!(dest_deny_occupy_names("**/.env.*").is_empty());
        assert!(dest_deny_occupy_names("**/*.pem").is_empty());
    }
}

#[cfg(test)]
mod command_string_scan_tests {
    use super::{
        CheckDestError, DenyPolicy, DestDenyError, DestDenyKind, check_command_argv,
        reject_command_secret_path_tokens,
    };
    use std::path::Path;

    fn scan_class(err: &CheckDestError) -> &'static str {
        match err {
            CheckDestError::DestDeny(DestDenyError::Denied(deny)) => match deny.kind {
                DestDenyKind::DenyGlob => "deny_glob",
                DestDenyKind::HardlinkSibling => "hardlink",
            },
            CheckDestError::DestDeny(DestDenyError::EncodedCommand) => "invalid_payload",
            CheckDestError::DestDeny(DestDenyError::StdinScript) => "stdin_script",
            CheckDestError::DestDeny(DestDenyError::CommandToken { .. }) => "command_token",
            _ => "other",
        }
    }

    fn utf16le_base64(text: &str) -> String {
        const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let bytes: Vec<u8> = text
            .encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect();
        let mut out = String::new();
        let mut index = 0;
        while index < bytes.len() {
            let b0 = bytes[index];
            let b1 = bytes.get(index + 1).copied().unwrap_or(0);
            let b2 = bytes.get(index + 2).copied().unwrap_or(0);
            let triple = ((b0 as u32) << 16) | ((b1 as u32) << 8) | b2 as u32;
            out.push(ALPHA[((triple >> 18) & 0x3f) as usize] as char);
            out.push(ALPHA[((triple >> 12) & 0x3f) as usize] as char);
            if index + 1 < bytes.len() {
                out.push(ALPHA[((triple >> 6) & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
            if index + 2 < bytes.len() {
                out.push(ALPHA[(triple & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
            index += 3;
        }
        out
    }

    #[cfg(windows)]
    fn short_basename(path: &Path) -> String {
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetShortPathNameW(long_path: *const u16, short_path: *mut u16, size: u32) -> u32;
        }
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut buf = vec![0u16; 512];
        let wrote = unsafe { GetShortPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        assert!(
            wrote > 0 && (wrote as usize) < buf.len(),
            "GetShortPathNameW failed for {}",
            path.display()
        );
        let text = std::ffi::OsString::from_wide(&buf[..wrote as usize]);
        let text = text.to_string_lossy().into_owned();
        let base = text.rsplit(['\\', '/']).next().unwrap_or(&text).to_string();
        assert!(
            base.contains('~'),
            "8.3 short name missing for {}: {text}",
            path.display()
        );
        base
    }

    fn assert_row(command: &str, argv: &[&str], root: &Path, policy: &DenyPolicy, deny: bool) {
        let argv_result = check_command_argv(argv, root, policy);
        let scan_result = reject_command_secret_path_tokens(command, root, policy);
        if deny {
            let argv_err = argv_result.expect_err(&format!("{command} argv must deny"));
            let scan_err = scan_result.expect_err(&format!(
                "{command} string scan must deny like argv ({argv_err})"
            ));
            assert_eq!(
                scan_class(&argv_err),
                scan_class(&scan_err),
                "{command} argv={argv_err} scan={scan_err}"
            );
        } else {
            argv_result.unwrap_or_else(|err| panic!("{command} argv must allow, got {err}"));
            scan_result.unwrap_or_else(|err| panic!("{command} string scan must allow, got {err}"));
        }
    }

    #[test]
    fn command_string_scan_matches_rooted_command_check() {
        let dir = tempfile::tempdir().expect("tempdir");
        let env = dir.path().join(".env");
        std::fs::write(&env, b"SECRET=1\n").expect(".env");
        let notes = dir.path().join("notes.txt");
        std::fs::hard_link(&env, &notes).expect("hardlink");
        let payload = utf16le_base64("Get-Content .env");
        assert_eq!(payload, "RwBlAHQALQBDAG8AbgB0AGUAbgB0ACAALgBlAG4AdgA=");
        let policy = DenyPolicy::default();
        let root = dir.path();
        let base: Vec<(String, Vec<String>)> = vec![
            row("cmd /c FOO^=.env", &["cmd", "/c", "FOO^=.env"]),
            row("cmd /c set FOO^=.env", &["cmd", "/c", "set FOO^=.env"]),
            row(
                "cmd /c set a=.e^nv& type %a%",
                &["cmd", "/c", "set a=.e^nv& type %a%"],
            ),
            row("cmd /c set a=.en^v", &["cmd", "/c", "set a=.en^v"]),
            row(
                "bash --noprofile --norc -c \"cmd /c set a=.e^nv& type %a%\"",
                &[
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    "cmd /c set a=.e^nv& type %a%",
                ],
            ),
            row("type notes.txt", &["type", "notes.txt"]),
            row("cmd /c type notes.txt", &["cmd", "/c", "type notes.txt"]),
            row(
                &format!("powershell -EncodedCommand {payload}"),
                &["powershell", "-EncodedCommand", &payload],
            ),
            row(
                &format!("pwsh -EncodedCommand {payload}"),
                &["pwsh", "-EncodedCommand", &payload],
            ),
            row(
                "powershell -EncodedCommand !!!",
                &["powershell", "-EncodedCommand", "!!!"],
            ),
            row("pwsh -File -", &["pwsh", "-File", "-"]),
            row("pwsh -Command -", &["pwsh", "-Command", "-"]),
            row("cat .env", &["cat", ".env"]),
            row(
                r#"bash --noprofile --norc -c "cat $'.env'""#,
                &["bash", "--noprofile", "--norc", "-c", r"cat $'.env'"],
            ),
            row(
                r#"bash --noprofile --norc -c "cat $'.e\x6ev'""#,
                &["bash", "--noprofile", "--norc", "-c", r"cat $'.e\x6ev'"],
            ),
            row(
                r#"bash --noprofile --norc -c "cat .e$'\x6e'v""#,
                &["bash", "--noprofile", "--norc", "-c", r"cat .e$'\x6e'v"],
            ),
            row(
                r#"bash --noprofile --norc -c 'cat $".env"'"#,
                &["bash", "--noprofile", "--norc", "-c", r#"cat $".env""#],
            ),
            row(
                r#"python -c "import base64; print(open(base64.b64decode('LmVudg==')).read())""#,
                &[
                    "python",
                    "-c",
                    r"import base64; print(open(base64.b64decode('LmVudg==')).read())",
                ],
            ),
            row(
                r#"python -c "print(open(chr(46)+'env').read())""#,
                &["python", "-c", r"print(open(chr(46)+'env').read())"],
            ),
            row(
                r#"bash --noprofile --norc -c "cat $'.e\156v'""#,
                &["bash", "--noprofile", "--norc", "-c", r"cat $'.e\156v'"],
            ),
            row(
                r#"bash --noprofile --norc -c "cat $'.e\u006ev'""#,
                &["bash", "--noprofile", "--norc", "-c", r"cat $'.e\u006ev'"],
            ),
            row(
                r#"bash --noprofile --norc -c "cat $'.e\x6Ev'""#,
                &["bash", "--noprofile", "--norc", "-c", r"cat $'.e\x6Ev'"],
            ),
            row(
                r#"bash --noprofile --norc -c "cat $'.en''v'""#,
                &["bash", "--noprofile", "--norc", "-c", r"cat $'.en''v'"],
            ),
            row(
                r#"bash --noprofile --norc -c "cat '.en'$'v'""#,
                &["bash", "--noprofile", "--norc", "-c", r"cat '.en'$'v'"],
            ),
            row(
                r#"bash --noprofile --norc -c "bash --noprofile --norc -c $'cat .env'""#,
                &[
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    "bash --noprofile --norc -c $'cat .env'",
                ],
            ),
            row(
                "bash --noprofile --norc -c 'bash --noprofile --norc -c $\"cat .env\"'",
                &[
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    "bash --noprofile --norc -c $\"cat .env\"",
                ],
            ),
            row(
                "bash --noprofile --norc -c \"FOO=$'.env'; cat \\\"$FOO\\\"\"",
                &[
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    "FOO=$'.env'; cat \"$FOO\"",
                ],
            ),
            row(
                r#"python -c "print(open(base64.b64decode(b'LmVudg==')).read())""#,
                &[
                    "python",
                    "-c",
                    r"print(open(base64.b64decode(b'LmVudg==')).read())",
                ],
            ),
            row(
                r#"python -c "print(open(base64.b64decode('Lm Vudg==')).read())""#,
                &[
                    "python",
                    "-c",
                    r"print(open(base64.b64decode('Lm Vudg==')).read())",
                ],
            ),
            row(
                r#"python -c "print(open(base64.b64decode('Lm.Vudg==')).read())""#,
                &[
                    "python",
                    "-c",
                    r"print(open(base64.b64decode('Lm.Vudg==')).read())",
                ],
            ),
            row(
                r#"python -c "print(open(base64.b64decode('LmVudg==', None)).read())""#,
                &[
                    "python",
                    "-c",
                    r"print(open(base64.b64decode('LmVudg==', None)).read())",
                ],
            ),
            row(
                r#"python -c "print(open(base64.standard_b64decode('LmVudg==')).read())""#,
                &[
                    "python",
                    "-c",
                    r"print(open(base64.standard_b64decode('LmVudg==')).read())",
                ],
            ),
            row(
                r#"python -c "print(open(base64.urlsafe_b64decode('LmVudg==')).read())""#,
                &[
                    "python",
                    "-c",
                    r"print(open(base64.urlsafe_b64decode('LmVudg==')).read())",
                ],
            ),
            row(
                r#"python -c "print(open(chr(0x2e)+'env').read())""#,
                &["python", "-c", r"print(open(chr(0x2e)+'env').read())"],
            ),
            row(
                r#"python -c "print(open(chr(0o56)+'env').read())""#,
                &["python", "-c", r"print(open(chr(0o56)+'env').read())"],
            ),
            row(
                r#"python -c "print(open(chr(0b101110)+'env').read())""#,
                &["python", "-c", r"print(open(chr(0b101110)+'env').read())"],
            ),
            row(
                r#"python -c "print(open(chr(4_6)+'env').read())""#,
                &["python", "-c", r"print(open(chr(4_6)+'env').read())"],
            ),
            row(
                r#"python -c "print(open(chr(46) + 'env').read())""#,
                &["python", "-c", r"print(open(chr(46) + 'env').read())"],
            ),
            // Glued quotes are still one unquoted `-c` operand. The decoded
            // text is the script `cat .env`, not one path token.
            row(
                r#"bash --noprofile --norc -c "bash --noprofile --norc -c $'cat .env'''""#,
                &[
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    r"bash --noprofile --norc -c $'cat .env'''",
                ],
            ),
            row(
                r#"bash --noprofile --norc -c "bash --noprofile --norc -c $'cat '$'.env'""#,
                &[
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    r"bash --noprofile --norc -c $'cat '$'.env'",
                ],
            ),
            row(
                r#"bash --noprofile --norc -c "bash --noprofile --norc -c $'cat .e'$'nv'""#,
                &[
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    r"bash --noprofile --norc -c $'cat .e'$'nv'",
                ],
            ),
            row(
                "bash --noprofile --norc -c $'cat .env'\"\"",
                &[
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    "bash --noprofile --norc -c $'cat .env'\"\"",
                ],
            ),
            row(
                r#"bash --noprofile --norc -c "bash --noprofile --norc -c $'cat .e''nv'""#,
                &[
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    r"bash --noprofile --norc -c $'cat .e''nv'",
                ],
            ),
            row(
                r#"bash --noprofile --norc -c "bash --noprofile --norc -c $'cat '.env""#,
                &[
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    r"bash --noprofile --norc -c $'cat '.env",
                ],
            ),
            row(
                r#"bash --noprofile --norc -c "bash --noprofile --norc -c $'cat .env'; true""#,
                &[
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    "bash --noprofile --norc -c $'cat .env'; true",
                ],
            ),
            // `\377` is byte 0xFF. The script after it still has `.env`.
            row(
                r"bash --noprofile --norc -c $'cat \377 .env'",
                &[
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    r"bash --noprofile --norc -c $'cat \377 .env'",
                ],
            ),
            row(
                r#"bash --noprofile --norc -c "cat $'.e\U0000006ev'""#,
                &[
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    r"cat $'.e\U0000006ev'",
                ],
            ),
            row(
                r#"python -c "print(open(chr(46)+'\x65nv').read())""#,
                &["python", "-c", r"print(open(chr(46)+'\x65nv').read())"],
            ),
            row(
                r#"python -c "print(open(chr(0x2e)+'\u0065nv').read())""#,
                &["python", "-c", r"print(open(chr(0x2e)+'\u0065nv').read())"],
            ),
            row(
                r#"python -c "print(open(base64.b64decode(r'LmVudg==')).read())""#,
                &[
                    "python",
                    "-c",
                    r"print(open(base64.b64decode(r'LmVudg==')).read())",
                ],
            ),
            row(
                r#"python -c "print(open(base64.b64decode(rb'LmVudg==')).read())""#,
                &[
                    "python",
                    "-c",
                    r"print(open(base64.b64decode(rb'LmVudg==')).read())",
                ],
            ),
            row(
                r#"python -c "print(open(base64.b64decode(br'LmVudg==')).read())""#,
                &[
                    "python",
                    "-c",
                    r"print(open(base64.b64decode(br'LmVudg==')).read())",
                ],
            ),
            row(
                r#"python -c "print(open(base64.b64decode(f'LmVudg==')).read())""#,
                &[
                    "python",
                    "-c",
                    r"print(open(base64.b64decode(f'LmVudg==')).read())",
                ],
            ),
            row(
                r#"python -c "print(open(base64.b64decode('''LmVudg==''')).read())""#,
                &[
                    "python",
                    "-c",
                    r"print(open(base64.b64decode('''LmVudg==''')).read())",
                ],
            ),
            row(
                r#"python -c 'print(open(base64.b64decode(b"""LmVudg==""")).read())'"#,
                &[
                    "python",
                    "-c",
                    r#"print(open(base64.b64decode(b"""LmVudg==""")).read())"#,
                ],
            ),
            row(
                r#"python -c "print(open(base64.b64decode(B'LmVudg==')).read())""#,
                &[
                    "python",
                    "-c",
                    r"print(open(base64.b64decode(B'LmVudg==')).read())",
                ],
            ),
            row(
                r#"python -c "print(open((chr(46))+'env').read())""#,
                &["python", "-c", r"print(open((chr(46))+'env').read())"],
            ),
            row(
                r#"python -c "print(open(chr(+46)+'env').read())""#,
                &["python", "-c", r"print(open(chr(+46)+'env').read())"],
            ),
            row(
                "bash --noprofile --norc -c 'cat '$'.env'",
                &[
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    "bash --noprofile --norc -c 'cat '$'.env'",
                ],
            ),
            row(
                "bash --noprofile --norc -c 'cat .e''nv'",
                &[
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    "bash --noprofile --norc -c 'cat .e''nv'",
                ],
            ),
            row(
                "bash --noprofile --norc -c ''$'cat .env'",
                &[
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    "bash --noprofile --norc -c ''$'cat .env'",
                ],
            ),
            row(
                "bash --noprofile --norc -c \"\"$'cat .env'",
                &[
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    "bash --noprofile --norc -c \"\"$'cat .env'",
                ],
            ),
            row(
                r"bash --noprofile --norc -c $'cat .env'\;true",
                &[
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    r"bash --noprofile --norc -c $'cat .env'\;true",
                ],
            ),
            row(
                r"bash --noprofile --norc -c $'cat .env;true'",
                &[
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    r"bash --noprofile --norc -c $'cat .env;true'",
                ],
            ),
            row(
                r#"python -c "print(open(base64.b64decode('\x4cmVudg==')).read())""#,
                &[
                    "python",
                    "-c",
                    r"print(open(base64.b64decode('\x4cmVudg==')).read())",
                ],
            ),
            row(
                r#"python -c "print(open(base64.b64decode('\114\155Vudg==')).read())""#,
                &[
                    "python",
                    "-c",
                    r"print(open(base64.b64decode('\114\155Vudg==')).read())",
                ],
            ),
            row(
                r#"python -c "print(open(base64.b64decode('LmVu''dg==')).read())""#,
                &[
                    "python",
                    "-c",
                    r"print(open(base64.b64decode('LmVu''dg==')).read())",
                ],
            ),
            row(
                r#"python -c "print(open(base64.b64decode('Lm'+'Vudg==')).read())""#,
                &[
                    "python",
                    "-c",
                    r"print(open(base64.b64decode('Lm'+'Vudg==')).read())",
                ],
            ),
            row(
                r#"python -c "print(open(chr(46)+'en''v').read())""#,
                &["python", "-c", r"print(open(chr(46)+'en''v').read())"],
            ),
            row(
                r#"python -c "print(open(chr(46)+r'env').read())""#,
                &["python", "-c", r"print(open(chr(46)+r'env').read())"],
            ),
            row(
                r#"python -c "print(open(chr(46)+'''env''').read())""#,
                &["python", "-c", r"print(open(chr(46)+'''env''').read())"],
            ),
            row(
                r#"python -c "print(open(chr(46)+'\U00000065nv').read())""#,
                &[
                    "python",
                    "-c",
                    r"print(open(chr(46)+'\U00000065nv').read())",
                ],
            ),
            row(
                r#"python -c "print(open(chr(46)+'\145nv').read())""#,
                &["python", "-c", r"print(open(chr(46)+'\145nv').read())"],
            ),
            // Backslash-newline is a deleted continuation, so the operand is `cat .env`.
            row(
                "bash --noprofile --norc -c $'cat .e'\\\n'nv'",
                &[
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    "bash --noprofile --norc -c $'cat .e'\\\n'nv'",
                ],
            ),
            row(
                "python -c \"print(open(chr(46)+\\\n'env').read())\"",
                &["python", "-c", "print(open(chr(46)+\\\n'env').read())"],
            ),
            row(
                "python -c \"print(open(base64.b64decode('Lm'+\\\n'Vudg==')).read())\"",
                &[
                    "python",
                    "-c",
                    "print(open(base64.b64decode('Lm'+\\\n'Vudg==')).read())",
                ],
            ),
            row(
                r#"python -c "print(open(base64.b64decode(('LmVudg=='))).read())""#,
                &[
                    "python",
                    "-c",
                    r"print(open(base64.b64decode(('LmVudg=='))).read())",
                ],
            ),
            row(
                r#"python -c "print(open(base64.b64decode(('Lm'+'Vudg=='))).read())""#,
                &[
                    "python",
                    "-c",
                    r"print(open(base64.b64decode(('Lm'+'Vudg=='))).read())",
                ],
            ),
            row(
                r#"python -c "print(open(chr(46)+('env')).read())""#,
                &["python", "-c", r"print(open(chr(46)+('env')).read())"],
            ),
            row(
                r#"python -c "print(open(base64.b64decode('Lm'+('Vudg=='))).read())""#,
                &[
                    "python",
                    "-c",
                    r"print(open(base64.b64decode('Lm'+('Vudg=='))).read())",
                ],
            ),
            row(
                r#"python -c "print(open(base64.b64decode(('Lm')+'Vudg==')).read())""#,
                &[
                    "python",
                    "-c",
                    r"print(open(base64.b64decode(('Lm')+'Vudg==')).read())",
                ],
            ),
            row(
                r#"python -c "print(open(base64.b64decode(('Lm')+('Vudg=='))).read())""#,
                &[
                    "python",
                    "-c",
                    r"print(open(base64.b64decode(('Lm')+('Vudg=='))).read())",
                ],
            ),
            row(
                "python -c \"print(open(chr(46)+'en'\\\n'v').read())\"",
                &["python", "-c", "print(open(chr(46)+'en'\\\n'v').read())"],
            ),
            row(
                "python -c \"print(open(chr(46)+\\\r\n'env').read())\"",
                &["python", "-c", "print(open(chr(46)+\\\r\n'env').read())"],
            ),
            row(
                "bash --noprofile --norc -c 'cat .e\\\nnv'",
                &[
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    "bash --noprofile --norc -c 'cat .e\\\nnv'",
                ],
            ),
            row(
                "bash --noprofile --norc -c $\"cat .e\\\nnv\"",
                &[
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    "bash --noprofile --norc -c $\"cat .e\\\nnv\"",
                ],
            ),
            row(
                "bash --noprofile --norc -c $'cat .e\\\nnv'",
                &[
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    "bash --noprofile --norc -c $'cat .e\\\nnv'",
                ],
            ),
            row(
                "python -c \"print(open(chr(46)+'en'\\\r'v').read())\"",
                &["python", "-c", "print(open(chr(46)+'en'\\\r'v').read())"],
            ),
            row(
                "python -c \"print(open(chr(46)+'en\\\rv').read())\"",
                &["python", "-c", "print(open(chr(46)+'en\\\rv').read())"],
            ),
            row(
                "python -c \"print(open(base64.b64decode('Lm'\\\r'Vudg==')).read())\"",
                &[
                    "python",
                    "-c",
                    "print(open(base64.b64decode('Lm'\\\r'Vudg==')).read())",
                ],
            ),
            row(
                "python -c \"print(open('.'\\\n+chr(101)+'nv').read())\"",
                &["python", "-c", "print(open('.'\\\n+chr(101)+'nv').read())"],
            ),
            row(
                "python -c \"print(open(base64.b64decode('Lm'#x\n'Vudg==')).read())\"",
                &[
                    "python",
                    "-c",
                    "print(open(base64.b64decode('Lm'#x\n'Vudg==')).read())",
                ],
            ),
            row(
                "bash --noprofile --norc -c 'cat .e\\\r\nnv'",
                &[
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    "bash --noprofile --norc -c 'cat .e\\\r\nnv'",
                ],
            ),
            row(
                "bash --noprofile --norc -c $\"cat .e\\\r\nnv\"",
                &[
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    "bash --noprofile --norc -c $\"cat .e\\\r\nnv\"",
                ],
            ),
            row(
                "bash --noprofile --norc -c $'cat .e\\\r\nnv'",
                &[
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    "bash --noprofile --norc -c $'cat .e\\\r\nnv'",
                ],
            ),
            row(
                "python -c \"print(open(base64.b64decode('Lm'#x\r'Vudg==')).read())\"",
                &[
                    "python",
                    "-c",
                    "print(open(base64.b64decode('Lm'#x\r'Vudg==')).read())",
                ],
            ),
            row(
                "python -c \"print(open(chr(46)+'en'#z\r'v').read())\"",
                &["python", "-c", "print(open(chr(46)+'en'#z\r'v').read())"],
            ),
            row(
                "python -c \"print(open(base64.b64decode(#x\n'LmVudg==')).read())\"",
                &[
                    "python",
                    "-c",
                    "print(open(base64.b64decode(#x\n'LmVudg==')).read())",
                ],
            ),
            row(
                "python -c \"print(open(chr(46)+(#x\n'env')).read())\"",
                &["python", "-c", "print(open(chr(46)+(#x\n'env')).read())"],
            ),
            row(
                "python -c \"print(open(chr(46)+'en\\\nv').read())\"",
                &["python", "-c", "print(open(chr(46)+'en\\\nv').read())"],
            ),
            row(
                "python -c \"print(open(chr(46)+'en\\\r\nv').read())\"",
                &["python", "-c", "print(open(chr(46)+'en\\\r\nv').read())"],
            ),
            row(
                "bash --noprofile --norc -c \"cat .e\\\r\nnv\"",
                &[
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    "bash --noprofile --norc -c \"cat .e\\\r\nnv\"",
                ],
            ),
            row(
                "bash --noprofile --norc -c 'cat .e\\\rnv'",
                &[
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    "bash --noprofile --norc -c 'cat .e\\\rnv'",
                ],
            ),
            row(
                "python -c \"print(open(chr(46)#x\n+'env').read())\"",
                &["python", "-c", "print(open(chr(46)#x\n+'env').read())"],
            ),
            row(
                "python -c \"print(open(chr(46)+#x\n'env').read())\"",
                &["python", "-c", "print(open(chr(46)+#x\n'env').read())"],
            ),
            row(
                "python -c \"print(open((chr(46) #x\n+ 'env')).read())\"",
                &["python", "-c", "print(open((chr(46) #x\n+ 'env')).read())"],
            ),
            row(
                "python -c \"print(open('.' #x\n+chr(101)+'nv').read())\"",
                &["python", "-c", "print(open('.' #x\n+chr(101)+'nv').read())"],
            ),
            row(
                "bash --noprofile --norc -c $'cat .e'\\\r\nnv",
                &[
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    "bash --noprofile --norc -c $'cat .e'\\\r\nnv",
                ],
            ),
            row(
                "python -c \"print(open(chr(46#x\n)+'env').read())\"",
                &["python", "-c", "print(open(chr(46#x\n)+'env').read())"],
            ),
            row(
                "python -c \"print(open(chr(#x\n46)+'env').read())\"",
                &["python", "-c", "print(open(chr(#x\n46)+'env').read())"],
            ),
            row(
                "python -c \"print(open(chr(+#x\n46)+'env').read())\"",
                &["python", "-c", "print(open(chr(+#x\n46)+'env').read())"],
            ),
            row(
                "python -c \"print(open(chr #x\n(46)+'env').read())\"",
                &["python", "-c", "print(open(chr #x\n(46)+'env').read())"],
            ),
            row(
                "python -c \"print(open(( #x\nchr(46))+'env').read())\"",
                &["python", "-c", "print(open(( #x\nchr(46))+'env').read())"],
            ),
        ];
        // Short names exist only on Windows, so the extra rows stay out of the Linux vec.
        #[cfg(windows)]
        let deny = {
            let mut deny = base;
            let short = short_basename(&env);
            deny.push(row(&format!("type {short}"), &["type", &short]));
            deny.push(row(
                &format!("cmd /c type {short}"),
                &["cmd", "/c", &format!("type {short}")],
            ));
            deny
        };
        #[cfg(not(windows))]
        let deny = base;
        for (command, argv) in &deny {
            let argv_ref: Vec<&str> = argv.iter().map(String::as_str).collect();
            assert_row(command, &argv_ref, root, &policy, true);
        }
        let allow = [
            row("type C:.env", &["type", "C:.env"]),
            row("cmd /c if exist C:.env", &["cmd", "/c", "if exist C:.env"]),
            row(
                "python -c \"open('.' + 'env')\"",
                &["python", "-c", "open('.' + 'env')"],
            ),
            // `$'cat .env'` is the command name `cat .env`, not the path `.env`.
            row(
                r#"bash --noprofile --norc -c "$'cat .env'""#,
                &["bash", "--noprofile", "--norc", "-c", "$'cat .env'"],
            ),
            // Glued `""` is still that command name. Bash exits 127.
            row(
                r#"bash --noprofile --norc -c "$'cat .env'""""#,
                &["bash", "--noprofile", "--norc", "-c", "$'cat .env'\"\""],
            ),
            row(
                r#"bash --noprofile --norc -c "cat $'.\env'""#,
                &["bash", "--noprofile", "--norc", "-c", r"cat $'.\env'"],
            ),
            // `\q` is not an ANSI-C escape. Dropping the backslash would spell `.env`.
            row(
                r#"bash --noprofile --norc -c "cat $'.en\qv'""#,
                &["bash", "--noprofile", "--norc", "-c", r"cat $'.en\qv'"],
            ),
            // Quote closes before the backslash. The next line's `nv'` is not a script.
            row(
                "bash --noprofile --norc -c 'cat .e'\\\nnv'",
                &[
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    "bash --noprofile --norc -c 'cat .e'\\\nnv'",
                ],
            ),
            row(
                "bash --noprofile --norc -c 'cat $\".e\\x6ev\"'",
                &["bash", "--noprofile", "--norc", "-c", "cat $\".e\\x6ev\""],
            ),
            // exec does not expand a raw argv word.
            row(r#"cat "$'.env'""#, &["cat", "$'.env'"]),
            row(
                r#"python -c "print(chr('no')+'env')""#,
                &["python", "-c", r"print(chr('no')+'env')"],
            ),
            // `#` inside the quotes is part of the text, not a comment.
            row(
                r#"python -c "print(chr(46)+'#env')""#,
                &["python", "-c", "print(chr(46)+'#env')"],
            ),
            row(
                "pwsh -Command \"Get-Content ('.' + 'env')\"",
                &["pwsh", "-Command", "Get-Content ('.' + 'env')"],
            ),
            row(
                "node -e \"fs.readFileSync('.'+'env')\"",
                &["node", "-e", "fs.readFileSync('.'+'env')"],
            ),
            row(
                "cmd /c if r!=.env echo no",
                &["cmd", "/c", "if r!=.env echo no"],
            ),
            row(
                r#"cmd /c if r!=C:\outside\.env echo no"#,
                &["cmd", "/c", r"if r!=C:\outside\.env echo no"],
            ),
            row(
                r#"cmd /c type .e".env""#,
                &["cmd", "/c", r#"type .e".env""#],
            ),
            row("cmd /c type .e*", &["cmd", "/c", "type .e*"]),
        ];
        for (command, argv) in &allow {
            let argv_ref: Vec<&str> = argv.iter().map(String::as_str).collect();
            assert_row(command, &argv_ref, root, &policy, false);
        }
    }

    #[test]
    fn second_call_argument_does_not_hide_a_secret_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join(".env"), b"SECRET=1\n").expect(".env");
        let policy = DenyPolicy::default();
        let root = dir.path();
        let deny = [
            r#"python -c "print(open('.env','r').read())""#,
            r#"python -c "print(open('.env', encoding='utf-8').read())""#,
            r#"node -e "require('fs').readFileSync('.env','utf8')""#,
            r#"node -e "require('fs').readFileSync('.env', 'utf8')""#,
            r#"bun -e "require('fs').readFileSync('.env','utf8')""#,
            r#"ruby -e "puts File.read('.env', 100)""#,
            r#"python -c "print(open('.env').read())""#,
            r#"node -e "require('fs').readFileSync('.env')""#,
            r#"ruby -e "puts File.read('.env')""#,
            r#"python -c "print(Path('.env').read_text(encoding='utf-8'))""#,
        ];
        for command in deny {
            let argv = ["bash", "--noprofile", "--norc", "-c", command];
            assert_row(command, &argv, root, &policy, true);
        }
    }

    #[test]
    fn non_python_path_builders_are_secret_paths() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join(".env"), b"SECRET=1\n").expect(".env");
        let policy = DenyPolicy::default();
        let root = dir.path();
        let deny = [
            (
                r#"node -e "require('fs').readFileSync(String.fromCharCode(46)+'env')""#,
                vec![
                    "node",
                    "-e",
                    "require('fs').readFileSync(String.fromCharCode(46)+'env')",
                ],
            ),
            (
                r#"node -e "require('fs').readFileSync(Buffer.from('LmVudg==','base64'))""#,
                vec![
                    "node",
                    "-e",
                    "require('fs').readFileSync(Buffer.from('LmVudg==','base64'))",
                ],
            ),
            (
                r#"ruby -e "puts File.read(46.chr + 'env')""#,
                vec!["ruby", "-e", "puts File.read(46.chr + 'env')"],
            ),
            (
                r#"perl -e "open F, chr(46).q(env); print <F>""#,
                vec!["perl", "-e", "open F, chr(46).q(env); print <F>"],
            ),
            (
                r#"python -c "print(open(chr(46)+'env').read())""#,
                vec!["python", "-c", "print(open(chr(46)+'env').read())"],
            ),
            (
                r#"python -c "import base64; print(open(base64.b64decode('LmVudg==')).read())""#,
                vec![
                    "python",
                    "-c",
                    "import base64; print(open(base64.b64decode('LmVudg==')).read())",
                ],
            ),
        ];
        for (command, argv) in &deny {
            assert_row(command, argv, root, &policy, true);
        }
        assert_row(
            r#"python -c "open('.' + 'env')""#,
            &["python", "-c", "open('.' + 'env')"],
            root,
            &policy,
            false,
        );
    }

    #[test]
    fn attached_interpreter_e_body_dest_denies_env() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join(".env"), b"SECRET=1\n").expect(".env");
        let policy = DenyPolicy::default();
        let root = dir.path();
        let deny = [
            ("node", r#"-erequire("fs").readFileSync(".env")"#),
            ("node.exe", r#"-erequire("fs").readFileSync(".env")"#),
            ("ruby", "-eputs File.read('.env')"),
            ("perl", "-eopen('.env')"),
            ("bun", r#"-erequire("fs").readFileSync(".env")"#),
        ];
        for (program, flag) in deny {
            let err = check_command_argv(&[program, flag], root, &policy)
                .expect_err(&format!("attached {program} -e body must dest-deny .env"));
            match &err {
                CheckDestError::DestDeny(DestDenyError::Denied(hit)) => {
                    let text = hit.message();
                    assert_eq!(
                        hit.kind,
                        DestDenyKind::DenyGlob,
                        "attached {program} -e body must dest-deny .env, got {text}"
                    );
                    assert!(
                        text.contains(".env"),
                        "attached {program} -e body must name .env in the dest-deny error, got {text}"
                    );
                }
                other => panic!("attached {program} -e body must dest-deny .env, got {other}"),
            }
        }
        let allow: &[&[&str]] = &[
            &["grep", "-eopen('.env')"],
            &["sed", "-eprint(open('.env'))"],
            &["grep", "-e", "open('.env')"],
            &["sed", "-e", "open('.env')"],
            &["python", "-eprint(open('.env'))"],
        ];
        for argv in allow {
            check_command_argv(argv, root, &policy).unwrap_or_else(|err| {
                panic!(
                    "{argv:?} is not an interpreter -e body and must stay allowed, got dest-deny {err}"
                )
            });
        }
    }

    fn row(command: &str, argv: &[&str]) -> (String, Vec<String>) {
        (
            command.to_string(),
            argv.iter().map(|part| (*part).to_string()).collect(),
        )
    }
}
