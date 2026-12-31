//! Process-jail wrap. Feature `nono`.
//!
//! Unix uses pinned nono (Landlock / Seatbelt). Windows `run_child`
//! follows [`crate::WindowsBackend`]. `None` is userspace only.
//! `Token` uses a write-restricted token. `Mxc` and `Wslc` need feature
//! `mxc`. On Windows that links `mxc-sdk`. Feature `wslc` also enables
//! SDK feature `wslc`, and a Windows build then downloads `wslcsdk.dll`.
//! Without feature `wslc` the build does not download that DLL and
//! `run_child` returns `wslc backend is not compiled`. `Docker` (feature `docker`) builds
//! `docker run` argv. Spawn probes the local CLI and daemon, and it
//! does not pull. It is not the default. A read-write mount does not
//! hide a secret file inside it. A later read-only mount covers that
//! name, or the child is not started. [`KernelPolicy::spawn_reexec`] is a
//! separate long-lived AppContainer with outbound network. Never grant
//! filesystem root (`/` or a
//! Windows drive root) or the current user's home directory. Inspect
//! [`KernelPolicy::grants`]; do not parse nono internals. Do not call
//! [`KernelPolicy::apply`] from unit tests (`Sandbox::apply_auto` is
//! irreversible). [`KernelPolicy::apply_pre_exec`] only installs a Unix
//! child hook. Hosts that need a jail on every OS call
//! [`KernelPolicy::run_child`]. Unix and Windows `Token` error instead
//! of spawning when that jail cannot apply. Windows `None` still spawns.
//! The default crate (`default = []`) does not
//! compile this module. nono is pinned with `default-features = false`.
//! That build does not depend on `reqwest`. nono still depends on
//! `sigstore-verify` 0.15.1, which does not link `aws-lc-sys`. There is
//! no nono feature that drops `sigstore-verify`. Do not enable nono's
//! default features, and do not fork nono.

use std::ffi::{OsStr, OsString};
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

use crate::deny::{
    CheckDestError, DenyPolicy, DestDeny, DestDenyKind, dest_deny_at, dest_deny_at_root,
    dest_deny_glob_only,
};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod linux_landlock;
#[cfg(target_os = "linux")]
mod linux_secret;
#[cfg(unix)]
mod pty;
#[cfg(unix)]
mod reaper;
#[cfg(target_os = "macos")]
mod seatbelt_extra;
#[cfg(windows)]
mod windows;
// Windows hosts compile this with feature `mxc`. Unit tests also
// compile it off Windows so one process can see both probe answers.
#[cfg(feature = "docker")]
mod windows_docker;

#[cfg(all(feature = "docker", feature = "jail-corpus"))]
pub(crate) use windows_docker::open_docker_argv_uses_host_network;
#[cfg(feature = "docker")]
pub use windows_docker::{
    DockerCliStart, DockerDoctorReport, collect_docker_doctor, docker_child_program,
    docker_doctor_fails, docker_doctor_lines, docker_policy_lines,
};
#[cfg(all(windows, feature = "mxc"))]
#[path = "psec_pool.rs"]
mod psec_pool;
#[cfg(all(feature = "mxc", any(windows, test)))]
mod windows_mxc;
#[cfg(all(windows, feature = "mxc"))]
mod wslc;
#[cfg(all(windows, feature = "mxc", feature = "jail-corpus"))]
pub(crate) use psec_pool::take_link_source;
#[cfg(all(windows, feature = "mxc", feature = "jail-corpus"))]
pub(crate) use windows_mxc::{MxcOneLock, lock_mxc_one};
#[cfg(all(windows, feature = "mxc"))]
pub use wslc::{wslc_doctor_lines, wslc_policy_lines};
// The decision is tested without feature `mxc`. The MXC launch calls it
// only when that feature is on, so a Windows lib build without `mxc`
// does not compile an unused helper.
#[cfg(any(all(windows, feature = "mxc"), test))]
mod mxc_powershell;

/// Access granted for one path. Hosts branch on this; do not parse messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelAccess {
    Read,
    ReadWrite,
}

/// One grant we will hand to the kernel backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelGrant {
    pub path: PathBuf,
    pub access: KernelAccess,
}

/// Put back DACL edits whose writer process is not running.
///
/// Windows only. Other platforms return `Ok`. The journal lives in
/// `%LOCALAPPDATA%\workpen\acl-journal` and is not a profile scan.
/// A live writer is left alone. `workpen-cli` calls this before a jail.
pub fn repair_abandoned_acl_journals() -> Result<(), KernelError> {
    #[cfg(windows)]
    {
        return windows::repair_abandoned_acl_journals();
    }
    #[cfg(not(windows))]
    Ok(())
}

/// Directory that holds the Windows ACL journal. Not a jail grant.
#[doc(hidden)]
#[cfg(windows)]
pub fn acl_journal_directory() -> Result<PathBuf, KernelError> {
    windows::acl_journal_directory()
}

/// Keeps other jails from changing the window-station clipboard deny.
///
/// Tests hold this across the parent clipboard read. The jail nests
/// on the same thread.
#[doc(hidden)]
#[cfg(windows)]
pub struct WindowsClipboardStationLock {
    _inner: windows::WindowsClipboardStationLock,
}

#[doc(hidden)]
#[cfg(windows)]
pub fn lock_windows_clipboard_station() -> Result<WindowsClipboardStationLock, KernelError> {
    Ok(WindowsClipboardStationLock {
        _inner: windows::lock_windows_clipboard_station()?,
    })
}

/// Drop the process-wide Windows AppContainer cache.
///
/// Dynamic WFP filters die with the session handle. The profile is
/// deleted here. Other platforms do nothing. This drops the
/// network-blocked cache only. The network-open re-exec profile lives
/// until the process exits.
pub fn shutdown_process_jail() {
    #[cfg(windows)]
    windows::shutdown_jail_cache();
}

/// How many times this process called `CreateAppContainerProfile`.
/// Tests reset this. Not a stable host metric.
#[doc(hidden)]
#[cfg(windows)]
pub fn windows_appcontainer_creates() -> u32 {
    windows::appcontainer_creates()
}

/// Zero the `CreateAppContainerProfile` counter. Tests only.
#[doc(hidden)]
#[cfg(windows)]
pub fn reset_windows_appcontainer_creates() {
    windows::reset_appcontainer_creates();
}

/// Literal dest-deny basenames (`**/.env`, `**/.ssh/**`). Globs in the
/// last component (`**/.env.*`, `**/*.pem`) are not occupied.
#[cfg(any(target_os = "linux", feature = "docker"))]
pub(super) fn occupy_basenames(globs: &[String]) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    for glob in globs {
        for (name, is_dir) in crate::deny::dest_deny_occupy_names(glob) {
            push_occupy_name(&mut out, &name, is_dir);
        }
    }
    out
}

#[cfg(any(target_os = "linux", feature = "docker"))]
fn push_occupy_name(out: &mut Vec<(String, bool)>, name: &str, is_dir: bool) {
    if let Some((_, dir)) = out.iter_mut().find(|(n, _)| n == name) {
        *dir |= is_dir;
        return;
    }
    out.push((name.to_string(), is_dir));
}

/// Process-jail policy. Workspace RW, extra roots RW, existing system dirs Read.
///
/// Dest-deny names are a second list, not a grant of `/`. Linux Landlock
/// cannot dest-deny a file inside an allowed tree
/// ([nono #1592](https://github.com/nolabs-ai/nono/discussions/1592)).
/// macOS `run_child` applies Seatbelt denies for `file-read*`,
/// `file-write*` (and the specific write actions), `file-map-executable`,
/// `file-ioctl`, `process-exec*`, and `network-outbound` via nono
/// `add_platform_rule`. The read-write grant allows map, ioctl, and exec
/// before those rules, so the denies have to name them. `network-outbound`
/// covers `connect(2)` to a Unix socket, which Seatbelt does not treat as
/// a file operation.
/// Linux `run_child` bind-overs dest-deny paths in a private mount ns
/// when unprivileged user namespaces are available, remounts those binds
/// read-only, and clears the user namespace capabilities. A real enter
/// also covers `/run/WSL` when that path is already a directory. If
/// `unshare` is denied, remount is skipped and Landlock still applies
/// (in-tree dest-deny stays a hole). Windows `run_child` adds a DENY ACE on
/// dest-deny paths for the Restricted SID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelPolicy {
    grants: Vec<KernelGrant>,
    dest_denies: Vec<DestDeny>,
    deny_policy: DenyPolicy,
    network_blocked: bool,
    /// Selected by [`Self::with_windows_backend`], or [`crate::default_windows_backend`].
    /// Unix `run_child` uses Seatbelt or Landlock unless this is
    /// [`crate::WindowsBackend::Docker`], which starts the guest.
    windows_backend: crate::WindowsBackend,
    /// `Some` is localhost TCP to that port. It replaces [`Self::network_blocked`].
    network_proxy: Option<u16>,
    /// Directories kept readable while writes are denied.
    /// Other platforms do not store these.
    #[cfg(any(target_os = "macos", windows, target_os = "linux"))]
    write_denies: Vec<PathBuf>,
    /// Directories whose existing files become read-write paths at spawn.
    /// `bool` is recursive. Windows only.
    #[cfg(windows)]
    replace_existing: Vec<(PathBuf, bool)>,
    /// Directories passed to [`Self::with_read_root_unwalked`].
    /// `grant_package_read` may stamp once and reuse the allows while
    /// the directory generation and the SID match. An interior directory
    /// does not get a second stamp, and the child still starts. The
    /// profile is refused before the scan. The builder method itself
    /// does not stamp. `grant_package_root` and `grant_write_ace` still
    /// do not stamp an unwalked workspace root.
    #[cfg(windows)]
    unwalked_reads: Vec<PathBuf>,
    /// Ancestors the child may search, without a read or write of the directory.
    #[cfg(target_os = "macos")]
    search_only: Vec<PathBuf>,
    /// Guest image for [`crate::WindowsBackend::Docker`]. Unset means `ubuntu:24.04`.
    /// Other backends ignore it.
    docker_image: Option<String>,
    /// Numeric `--user` for Docker. Other backends ignore it.
    docker_user: Option<String>,
    /// Read by [`Self::require_spawn`] on Unix. Windows has no remount.
    #[cfg_attr(not(unix), allow(dead_code))]
    require_dest_hide: bool,
    /// Parent directories of one-file grants and create-files directories.
    /// The bool is true for that parent (the ACE is required) and false
    /// for higher ancestors (access denied is skipped).
    #[cfg(windows)]
    traverse_dirs: Vec<(PathBuf, bool)>,
    /// Files this builder created. Removed on a hard grant failure.
    created: Vec<CreatedGrant>,
    /// Directories where the child may create regular files. Not a
    /// read-write root and not a dest-deny walk.
    create_files: Vec<CreateFiles>,
    /// Guest image for [`crate::WindowsBackend::Wslc`]. Unset means `alpine:latest`.
    wslc_image: Option<String>,
    /// Local tar imported when [`Self::wslc_image`] is not already cached.
    wslc_image_tar: Option<PathBuf>,
    /// How WSLC builds the guest environment. Other backends ignore it.
    wslc_env_scope: WslcEnvScope,
    /// Pairs from `--env` for WSLC. Not the Windows process environment.
    wslc_env: Vec<(String, String)>,
}

/// Guest environment for [`crate::WindowsBackend::Wslc`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WslcEnvScope {
    /// Image defaults. No caller pairs.
    Image,
    /// Caller pairs layered on the image.
    Merge,
    /// Only the caller pairs (`env -i`).
    Replace,
}

/// Result of applying the jail. Hosts match the variant, not English.
///
/// New variants are breaking for exhaustive hosts even in 0.x. See
/// [`crate::threat_model`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelApply {
    /// Kernel jail is active in this process, or hooked/spawned for the child.
    /// Linux remount ran when dest-deny paths existed. Windows WFP ran
    /// when [`KernelPolicy::network_blocked`] and the token could add
    /// filters.
    Applied,
    /// Landlock/Seatbelt applied. Dest-deny remount was skipped
    /// (unshare / maps / `MS_PRIVATE` denied). Opens of dest-deny names
    /// are still refused. Extra-root dests still fail-closed.
    RemountSkipped,
    /// Write-restricted token and AppContainer applied. WFP filters
    /// were skipped (`ERROR_ACCESS_DENIED`, win32 5). AppContainer
    /// network deny is still on.
    WfpSkipped,
    /// Platform has no kernel backend, or Windows [`crate::WindowsBackend::None`]
    /// spawned with userspace dest-deny only.
    UserspaceOnly,
}

/// Hosts match the variant, not English. New variants are breaking
/// for exhaustive hosts even in 0.x.
#[derive(Debug, thiserror::Error)]
pub enum KernelError {
    #[error("kernel wrap root is not usable: {0}")]
    Root(String),
    #[error("kernel wrap refused filesystem root {0}; use a subdirectory, not `/`")]
    FsRoot(PathBuf),
    #[error("kernel wrap refused home directory {0}; use a project subdirectory, not $HOME")]
    Home(PathBuf),
    #[error("kernel wrap apply failed: {0}")]
    Apply(String),
    /// Argv dest-deny before spawn. Hosts match [`CheckDestError`] /
    /// [`crate::DestDenyError`], not English.
    #[error("kernel wrap dest-deny: {0}")]
    DestDeny(#[from] CheckDestError),
    /// The child was killed after the deadline.
    #[error("kernel wrap child was killed after the deadline")]
    Timeout,
    /// Child finished; DACL restore failed. Hosts match this, not English.
    #[error("kernel wrap restore failed: {0}")]
    Restore(String),
    /// A descendant pid did not fit in the recorded set, or macOS left
    /// a recorded pid running. macOS also returns this when a live
    /// session leader with the command's name is outside that set.
    /// That session leader called `setsid`.
    /// [`KernelPolicy::run_child`] returns this instead of the child
    /// status. Hosts that spawn after [`KernelPolicy::apply_pre_exec`]
    /// get it from [`KernelPolicy::finish_pre_exec`] on that same thread.
    /// Hosts that wait on another thread, including after `.await`, get
    /// it from [`PreExecReport::finish`]. The CLI exits 4.
    #[error("kernel wrap did not track every descendant")]
    Descendants,
    /// One-file grant failed. Hosts match [`FileGrantReason`], not the sentence.
    #[error("kernel wrap file grant failed for {path}: {reason}")]
    FileGrant {
        path: PathBuf,
        reason: FileGrantReason,
    },
    /// Windows backend cannot jail this child. The child was not started
    /// and no ACL journal record was written. `run_child` with
    /// [`crate::WindowsBackend::None`] is not this error.
    #[error("{0}")]
    WindowsBackend(String),
}

/// Why a one-file grant did not add that path.
///
/// Hosts match this. The `Display` text is for logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileGrantReason {
    /// `create` was false, or the read grant's file is not there.
    Missing,
    /// The path exists and is not a regular file.
    NotRegular,
    /// The final component is a symlink. The parent may still be a junction.
    Symlink,
    /// Windows reserved device, including `NUL.txt`. `notes.NUL` is not one.
    ReservedDevice,
    /// The immediate parent does not exist. The grant does not create it.
    ParentMissing,
    /// The immediate parent exists and is not a directory.
    ParentNotDirectory,
    /// This kernel cannot grant new names in one directory without also
    /// granting the files beneath it. Linux Landlock is that kernel.
    Unsupported,
    /// Linux write-deny needs a private mount namespace. The host
    /// could not enter one, so the child is not started.
    RemountUnavailable,
}

impl std::fmt::Display for FileGrantReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Missing => "file does not exist",
            Self::NotRegular => "is not a regular file",
            Self::Symlink => "is a symlink",
            Self::ReservedDevice => "is a reserved device name",
            Self::ParentMissing => "parent directory does not exist",
            Self::ParentNotDirectory => "parent is not a directory",
            Self::Unsupported => {
                "this kernel cannot create new files in one directory without granting the files beneath it"
            }
            Self::RemountUnavailable => {
                "write-deny remount unavailable; child was not started"
            }
        })
    }
}

/// Result of [`KernelPolicy::try_write_file`] or [`KernelPolicy::try_read_file`].
///
/// [`FileGrantAttempt::Skipped`] keeps files this builder already created.
/// [`FileGrantAttempt::Failed`] has removed them. Dropping a [`Granted`](Self::Granted)
/// policy does not remove them: a failed spawn still leaves the new lock,
/// with mode 0600 on Unix and an owner-only DACL on Windows.
#[derive(Debug)]
pub enum FileGrantAttempt {
    Granted(KernelPolicy),
    Skipped {
        policy: KernelPolicy,
        path: PathBuf,
        reason: FileGrantReason,
    },
    Failed(KernelError),
}

/// Landlock path-beneath rules apply to the inode and everything under it.
///
/// Creating `auth.json` needs `MakeReg` on the directory, which also
/// creates a regular file in every existing descendant, so
/// `sessions/page` succeeds when `sessions` exists. Reading that file
/// back needs `ReadFile` on the directory, which also reads every
/// existing file, including `notes.txt`. Omitting `MakeDir` stops
/// `mkdir`, not a file in a directory that already exists. A name
/// prefix has no Landlock right.
#[cfg(target_os = "linux")]
fn linux_create_files_unsupported(policy: KernelPolicy, dir: &Path) -> FileGrantAttempt {
    debug_assert!(linux_create_files_limit().contains("Landlock"));
    FileGrantAttempt::Skipped {
        policy,
        path: dir.to_path_buf(),
        reason: FileGrantReason::Unsupported,
    }
}

/// Sentence for a Linux create-files skip. Not [`FileGrantReason`]'s display.
#[cfg(target_os = "linux")]
fn linux_create_files_limit() -> &'static str {
    "Landlock cannot grant a new file name in one directory without also granting the files beneath it"
}

/// Sentence for a Windows prefixed create-files skip.
#[cfg(windows)]
pub(super) fn windows_create_files_prefix_limit() -> &'static str {
    "a directory ACE cannot limit a new file name, and granting the directory would allow every new name"
}

#[cfg(not(target_os = "linux"))]
enum CreateFilesAdd {
    Added,
    #[cfg(windows)]
    PrefixUnsupported,
}

/// One directory the child may create regular files in.
///
/// Not a read-write root. [`KernelPolicy::grants`] does not list it.
/// Dest-deny does not walk it. `prefix` limits names on macOS.
/// On Windows, `None` allows any new file name and does not open
/// files that were already there. A Windows prefix is not stored.
/// Linux returns [`FileGrantReason::Unsupported`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateFiles {
    pub directory: PathBuf,
    pub prefix: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CreatedGrant {
    path: PathBuf,
    id: FileId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileId {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(windows)]
    volume: u32,
    #[cfg(windows)]
    index_high: u32,
    #[cfg(windows)]
    index_low: u32,
}

impl FileGrantAttempt {
    /// Turn a skip or a failure into [`KernelError::FileGrant`].
    ///
    /// A skip leaves files this builder created. Call
    /// [`KernelPolicy::discard_created_files`] on the skipped policy
    /// when the host wants those files removed. A failure already
    /// removed them.
    pub fn strict(self) -> Result<KernelPolicy, KernelError> {
        match self {
            Self::Granted(policy) => Ok(policy),
            Self::Skipped {
                policy: _,
                path,
                reason,
            } => Err(KernelError::FileGrant { path, reason }),
            Self::Failed(err) => Err(err),
        }
    }
}

/// Owns the reaper report for one [`KernelPolicy::apply_pre_exec_report`].
///
/// `Send`, so the host can move it across an `.await` or onto another
/// thread with the child wait. [`Self::finish`] reads the pipe.
/// [`Self::discard`] and `Drop` close it, so a cancelled task does not
/// leave the descriptor open. This value is not the thread-local report
/// used by [`KernelPolicy::finish_pre_exec`].
#[must_use = "finish the report or drop it to close the reaper pipe"]
pub struct PreExecReport {
    #[cfg(unix)]
    pipe: reaper::ReportPipe,
    /// Open supervisor for dest-deny names. Dropped when the report is
    /// finished, so a child blocked in `open` is released only after the
    /// wait, or when the host drops the report.
    #[cfg(target_os = "linux")]
    secrets: Option<linux_secret::Supervisor>,
    #[cfg(not(unix))]
    _private: (),
}

impl PreExecReport {
    #[cfg(target_os = "linux")]
    fn from_pipe(pipe: reaper::ReportPipe, secrets: Option<linux_secret::Supervisor>) -> Self {
        Self { pipe, secrets }
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    fn from_pipe(pipe: reaper::ReportPipe) -> Self {
        Self { pipe }
    }

    fn unarmed() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self {
                pipe: reaper::unarmed_report(),
                secrets: None,
            }
        }
        #[cfg(all(unix, not(target_os = "linux")))]
        {
            Self {
                pipe: reaper::unarmed_report(),
            }
        }
        #[cfg(not(unix))]
        {
            Self { _private: () }
        }
    }

    /// Keep an armed pipe for [`KernelPolicy::finish_pre_exec`].
    /// An unarmed pipe is not a report, so it is not stored.
    fn stash(self) {
        #[cfg(target_os = "linux")]
        {
            let pipe = self.pipe;
            let secrets = self.secrets;
            linux_secret::stash_supervisor(secrets);
            if pipe.armed {
                reaper::stash_report(pipe);
            }
        }
        #[cfg(all(unix, not(target_os = "linux")))]
        {
            let pipe = self.pipe;
            if pipe.armed {
                reaper::stash_report(pipe);
            }
        }
        #[cfg(not(unix))]
        {
            let _ = self;
        }
    }

    /// Read the descendant report.
    ///
    /// `Ok(status)` means every descendant was tracked, or no reaper was
    /// installed. [`KernelError::Descendants`] means the reaper reported
    /// a miss, the pipe was missing, or it wrote nothing. Pass
    /// `timed_out: true` when the host deadline already fired. The
    /// deadline wins and this returns `Ok(status)`.
    pub fn finish(self, status: ExitStatus, timed_out: bool) -> Result<ExitStatus, KernelError> {
        #[cfg(unix)]
        {
            if self.pipe.tracked(timed_out) {
                Ok(status)
            } else {
                Err(KernelError::Descendants)
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (self, timed_out);
            Ok(status)
        }
    }

    /// Close the reaper pipe without reading it.
    ///
    /// Same as dropping the report. Use this when spawn failed.
    pub fn discard(self) {
        drop(self);
    }
}

/// Merge spawn and DACL-restore results. Timeout stays Timeout.
/// A successful child plus restore failure is Restore that names the exit.
#[cfg(any(windows, test))]
pub(crate) fn combine_spawn_restore(
    result: Result<(KernelApply, ExitStatus), KernelError>,
    restore: Result<(), KernelError>,
) -> Result<(KernelApply, ExitStatus), KernelError> {
    match (result, restore) {
        (ok, Ok(())) => ok,
        (Err(KernelError::Timeout), Err(_)) => Err(KernelError::Timeout),
        (Err(spawn), Err(restore_err)) => Err(KernelError::Apply(format!(
            "{}; {}",
            apply_detail(&spawn),
            apply_detail(&restore_err)
        ))),
        (Ok((_, status)), Err(restore_err)) => {
            let code = status
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "signal".into());
            Err(KernelError::Restore(format!(
                "child exited {code}; {}",
                apply_detail(&restore_err)
            )))
        }
    }
}

#[cfg(any(windows, test))]
fn apply_detail(err: &KernelError) -> String {
    match err {
        KernelError::Apply(msg) | KernelError::Restore(msg) => msg.clone(),
        KernelError::DestDeny(err) => err.to_string(),
        other => other.to_string(),
    }
}

/// Drain stdout/stderr on helper threads while waiting so a chatty child
/// cannot fill the pipe (~64KiB) and block until the deadline.
///
/// The bool is `timed_out`. Deadline still returns the drained bytes so
/// callers can write them before GNU timeout 124. [`KernelError::Timeout`]
/// stays a unit variant on [`KernelPolicy::run_child_timeout`].
/// The child is an unreaped zombie (`WNOWAIT`), so its pid cannot be
/// recycled. Signal its process group before the reap when this pid
/// leads that group. A `setsid` grandchild is stopped by the pre_exec
/// reaper, not by this `killpg`.
#[cfg(unix)]
fn kill_group_if_zombie(pid: libc::pid_t) -> bool {
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::waitid(
            libc::P_PID,
            pid as libc::id_t,
            &mut info,
            libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
        )
    };
    if rc != 0 || info.si_signo != libc::SIGCHLD {
        return false;
    }
    if reaper::is_group_leader(pid) {
        unsafe {
            libc::killpg(pid, libc::SIGKILL);
        }
    }
    true
}

/// Wait until the direct child exits or `timeout` elapses, then signal
/// its process group. `true` means the deadline fired.
#[cfg(unix)]
fn reap_process_group(
    child: &mut std::process::Child,
    timeout: Option<Duration>,
) -> Result<(ExitStatus, bool), KernelError> {
    use std::time::Instant;

    let pid = child.id() as libc::pid_t;
    let deadline = match timeout {
        None => None,
        Some(limit) => match timeout_deadline(limit) {
            Ok(end) => Some(end),
            Err(err) => {
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
                if reaper::is_group_leader(pid) {
                    unsafe {
                        libc::killpg(pid, libc::SIGKILL);
                    }
                }
                let _ = wait_reaped(child);
                reaper::discard_report();
                return Err(err);
            }
        },
    };
    loop {
        if kill_group_if_zombie(pid) {
            let status = wait_reaped(child)?;
            return finish_reap(status, false);
        }
        if deadline.is_some_and(|end| Instant::now() >= end) {
            // Ask the reaper to kill the command and any `setsid`
            // descendant, then exit. SIGKILL would skip that cleanup.
            unsafe {
                libc::kill(pid, libc::SIGTERM);
            }
            let grace = Instant::now() + Duration::from_millis(300);
            loop {
                if kill_group_if_zombie(pid) {
                    let status = wait_reaped(child)?;
                    return finish_reap(status, true);
                }
                if Instant::now() >= grace {
                    unsafe {
                        libc::kill(pid, libc::SIGKILL);
                    }
                    if reaper::is_group_leader(pid) {
                        unsafe {
                            libc::killpg(pid, libc::SIGKILL);
                        }
                    }
                    let status = wait_reaped(child)?;
                    return finish_reap(status, true);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// `Instant + duration` panics when the sum does not fit.
#[cfg(unix)]
fn timeout_deadline(limit: Duration) -> Result<std::time::Instant, KernelError> {
    std::time::Instant::now()
        .checked_add(limit)
        .ok_or_else(|| KernelError::Apply("timeout does not fit on the clock".into()))
}

#[cfg(unix)]
fn wait_reaped(child: &mut std::process::Child) -> Result<ExitStatus, KernelError> {
    child.wait().map_err(|err| {
        reaper::discard_report();
        KernelError::Apply(err.to_string())
    })
}

#[cfg(unix)]
fn finish_reap(status: ExitStatus, timed_out: bool) -> Result<(ExitStatus, bool), KernelError> {
    let outcome = reaper::take_report(timed_out);
    if outcome == reaper::ReportOutcome::Miss {
        return Err(KernelError::Descendants);
    }
    let timed_out = timed_out || outcome == reaper::ReportOutcome::PreexecDeadline;
    Ok((status, timed_out))
}

#[cfg(unix)]
fn spawn_jailed(cmd: &mut Command) -> Result<std::process::Child, KernelError> {
    spawn_jailed_deadline(cmd, None)
}

/// `timeout` is copied into the forked reaper so a pre-exec stall
/// cannot outlive it. The guard drops on this thread after spawn.
#[cfg(unix)]
fn spawn_jailed_deadline(
    cmd: &mut Command,
    timeout: Option<Duration>,
) -> Result<std::process::Child, KernelError> {
    let _guard = timeout.map(reaper::arm_spawn_deadline);
    match cmd.spawn() {
        Ok(child) => {
            reaper::close_parent_report_write();
            Ok(child)
        }
        Err(err) => {
            reaper::discard_report();
            Err(KernelError::Apply(err.to_string()))
        }
    }
}

#[cfg(unix)]
fn wait_until_deadline(
    child: &mut std::process::Child,
    timeout: Duration,
) -> Result<(ExitStatus, bool), KernelError> {
    reap_process_group(child, Some(timeout))
}

#[cfg(unix)]
fn wait_child_timeout_output(
    mut child: std::process::Child,
    timeout: Duration,
) -> Result<(std::process::Output, bool), KernelError> {
    let stdout = child.stdout.take().map(drain_pipe);
    let stderr = child.stderr.take().map(drain_pipe);
    let (status, timed_out) = wait_until_deadline(&mut child, timeout)?;
    Ok((
        std::process::Output {
            status,
            stdout: join_drain(stdout),
            stderr: join_drain(stderr),
        },
        timed_out,
    ))
}

/// Copy child pipes to this process as bytes arrive. No unbounded `Vec`.
#[cfg(unix)]
fn wait_child_timeout_forward(
    mut child: std::process::Child,
    timeout: Duration,
) -> Result<(std::process::ExitStatus, bool), KernelError> {
    let started = Instant::now();
    let stop = forward_stop();
    let stdout = child
        .stdout
        .take()
        .map(|p| copy_pipe(p, std::io::stdout(), Arc::clone(&stop)));
    let stderr = child
        .stderr
        .take()
        .map(|p| copy_pipe(p, std::io::stderr(), Arc::clone(&stop)));
    let (status, mut timed_out) = wait_until_deadline(&mut child, timeout)?;
    // The child can exit while the last chunk is still stuck on a
    // reader that stopped. Joining that write would ignore the deadline.
    if finish_copies(&stop, stdout, stderr, started + timeout) {
        timed_out = true;
    }
    Ok((status, timed_out))
}

#[cfg(unix)]
fn drain_pipe(mut pipe: impl std::io::Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = std::io::Read::read_to_end(&mut pipe, &mut buf);
        buf
    })
}

#[cfg(unix)]
fn forward_stop() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}

/// Stdout's buffer flushes 8KiB. Linux also reports `POLLOUT` when a
/// single byte is free, so a blocking `PIPE_BUF` write can still wait.
#[cfg(unix)]
fn forward_chunk(fd: std::os::fd::RawFd) -> usize {
    let mut stat = unsafe { std::mem::zeroed::<libc::stat>() };
    // SAFETY: stat is a live object. A regular file never blocks a
    // short write, so the copy can keep the previous 16KiB chunk.
    let rc = unsafe { libc::fstat(fd, &mut stat) };
    if rc == 0 && stat.st_mode & libc::S_IFMT == libc::S_IFREG {
        16 * 1024
    } else {
        512
    }
}

#[cfg(unix)]
enum PollOut {
    Ready,
    Later,
    Stop,
}

/// One poll. `Later` means the caller should drop any write lock and
/// try again, so the other stream can use the pipe.
#[cfg(unix)]
fn poll_out_once(fd: std::os::fd::RawFd, stop: &AtomicBool) -> PollOut {
    if stop.load(Ordering::Relaxed) {
        return PollOut::Stop;
    }
    let mut poll_fd = libc::pollfd {
        fd,
        events: libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: poll_fd is a live one-slot array. The 50ms cap lets the
    // deadline flag win over a reader that stopped.
    let rc = unsafe { libc::poll(&mut poll_fd, 1, 50) };
    if stop.load(Ordering::Relaxed) {
        return PollOut::Stop;
    }
    if rc == 0 {
        return PollOut::Later;
    }
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            return PollOut::Later;
        }
        return PollOut::Stop;
    }
    // macOS kqueue reports `POLLNVAL` for `/dev/null`. The write itself
    // still succeeds, so treat that as writable.
    if poll_fd.revents & (libc::POLLNVAL | libc::POLLOUT) != 0 {
        return PollOut::Ready;
    }
    let bad = libc::POLLERR | libc::POLLHUP;
    if poll_fd.revents & bad != 0 {
        return PollOut::Stop;
    }
    PollOut::Later
}

/// The deadline line. A full `2>&1` pipe must not block this write.
pub fn write_timeout_notice() {
    #[cfg(not(unix))]
    {
        eprintln!("child killed after the deadline");
    }
    #[cfg(unix)]
    {
        let msg = b"child killed after the deadline\n";
        let fd = std::io::stderr().as_raw_fd();
        // SAFETY: stderr is open for the life of the process.
        if unsafe { libc::isatty(fd) } == 1 {
            eprintln!("child killed after the deadline");
            return;
        }
        let idle = AtomicBool::new(false);
        for &byte in msg {
            if !matches!(poll_out_once(fd, &idle), PollOut::Ready) {
                return;
            }
            let buf = [byte];
            // SAFETY: `buf` is one live byte.
            let rc = unsafe { libc::write(fd, buf.as_ptr().cast(), 1) };
            if rc <= 0 {
                return;
            }
        }
    }
}

#[cfg(unix)]
enum ForwardWrite {
    Wrote(usize),
    /// `O_NONBLOCK` refused the write. Linux `POLLOUT` means one byte
    /// fits, so retrying this chunk spins. Callers write one byte or wait.
    Again,
}

#[cfg(unix)]
enum PushNonblock {
    Wrote(usize),
    Wait,
    Stop,
}

/// Write up to `chunk` bytes. On `EAGAIN`, write one byte. A second
/// refusal waits. It does not retry the same chunk.
#[cfg(unix)]
fn push_nonblock(
    buf: &[u8],
    chunk: usize,
    mut write: impl FnMut(&[u8]) -> Option<ForwardWrite>,
) -> PushNonblock {
    if buf.is_empty() {
        return PushNonblock::Wrote(0);
    }
    let take = buf.len().min(chunk.max(1));
    match write(&buf[..take]) {
        Some(ForwardWrite::Wrote(n)) if n > 0 => PushNonblock::Wrote(n),
        Some(ForwardWrite::Again) if take > 1 => match write(&buf[..1]) {
            Some(ForwardWrite::Wrote(n)) if n > 0 => PushNonblock::Wrote(n),
            Some(ForwardWrite::Again) => PushNonblock::Wait,
            _ => PushNonblock::Stop,
        },
        Some(ForwardWrite::Again) => PushNonblock::Wait,
        _ => PushNonblock::Stop,
    }
}

#[cfg(all(test, unix))]
mod push_nonblock_tests {
    use super::{ForwardWrite, PushNonblock, push_nonblock};

    #[test]
    fn short_pipe_writes_one_byte_instead_of_retrying_the_chunk() {
        let data = vec![7u8; 2_000];
        let mut off = 0;
        let mut big_writes = 0u32;
        let mut steps = 0u32;
        while off < data.len() {
            steps += 1;
            assert!(steps < 10_000, "forward spun without progress");
            match push_nonblock(&data[off..], 512, |slice| {
                if slice.len() > 1 {
                    big_writes += 1;
                    Some(ForwardWrite::Again)
                } else {
                    Some(ForwardWrite::Wrote(1))
                }
            }) {
                PushNonblock::Wrote(n) => off += n,
                PushNonblock::Wait => panic!("one free byte must be written"),
                PushNonblock::Stop => panic!("forward stopped"),
            }
        }
        assert_eq!(off, data.len());
        assert!(big_writes < 5_000, "chunk retries ran away: {big_writes}");
    }

    #[test]
    fn one_byte_refusal_waits_instead_of_another_chunk() {
        let mut calls = 0u32;
        let step = push_nonblock(&[0u8; 512], 512, |slice| {
            calls += 1;
            assert!(slice.len() <= 512);
            Some(ForwardWrite::Again)
        });
        assert!(matches!(step, PushNonblock::Wait));
        assert_eq!(calls, 2, "one chunk attempt, then one byte, then wait");
    }
}

/// One `write`. `EINTR` retries. `WouldBlock` asks the caller to wait.
#[cfg(unix)]
fn write_once(fd: std::os::fd::RawFd, buf: &[u8]) -> Option<ForwardWrite> {
    loop {
        // SAFETY: `buf` is a live slice. The length is the byte count.
        let rc = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
        if rc > 0 {
            return Some(ForwardWrite::Wrote(rc as usize));
        }
        if rc == 0 {
            return None;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if err.kind() == std::io::ErrorKind::WouldBlock {
            return Some(ForwardWrite::Again);
        }
        return None;
    }
}

/// `write` while this fd is non-blocking, then put the old flags back.
///
/// `toggle` stays false for a terminal. Its stdin and stdout share one
/// open-file description, so `O_NONBLOCK` on stdout would make stdin
/// return `EAGAIN`. Pipe ends do not share that description.
/// Callers hold [`forward_write_lock`] across the poll and this write.
/// Two threads that both saw `POLLOUT` would otherwise block in `write`
/// when the pipe has room for only one `PIPE_BUF`.
#[cfg(unix)]
fn forward_write_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|err| err.into_inner())
}

#[cfg(unix)]
fn write_fd(fd: std::os::fd::RawFd, buf: &[u8], toggle: bool) -> Option<ForwardWrite> {
    if !toggle {
        return write_once(fd, buf);
    }
    // SAFETY: `F_GETFL` reads this fd's status flags.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return None;
    }
    let added = flags & libc::O_NONBLOCK == 0;
    if added {
        // SAFETY: `flags` came from `F_GETFL` on this fd.
        let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        if rc < 0 {
            return None;
        }
    }
    let write_result = write_once(fd, buf);
    if added {
        // SAFETY: restore the flags this function observed.
        unsafe { libc::fcntl(fd, libc::F_SETFL, flags) };
    }
    write_result
}

/// A second open of the tty. Its `O_NONBLOCK` is not the shell's stdin.
#[cfg(unix)]
struct PrivateOut(std::os::fd::RawFd);

#[cfg(unix)]
impl Drop for PrivateOut {
    fn drop(&mut self) {
        // SAFETY: this fd came from `open` below and is still open.
        unsafe { libc::close(self.0) };
    }
}

/// Linux `/proc/self/fd` opens a new description. If this platform
/// instead shares flags with `fd`, restore them and give up.
#[cfg(target_os = "linux")]
fn open_private_nonblock(fd: std::os::fd::RawFd) -> Option<PrivateOut> {
    let mut stat = unsafe { std::mem::zeroed::<libc::stat>() };
    // SAFETY: `stat` is a live object. A regular file must keep its
    // offset, so only pipes and sockets get a second description.
    let rc = unsafe { libc::fstat(fd, &mut stat) };
    if rc != 0 {
        return None;
    }
    let kind = stat.st_mode & libc::S_IFMT;
    if kind != libc::S_IFIFO && kind != libc::S_IFSOCK {
        return None;
    }
    let path = std::ffi::CString::new(format!("/proc/self/fd/{fd}")).ok()?;
    // SAFETY: `F_GETFL` reads this fd's status flags.
    let before = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if before < 0 {
        return None;
    }
    // SAFETY: `path` is a NUL-terminated `/proc/self/fd/N`.
    let opened = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_WRONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if opened < 0 {
        return None;
    }
    // SAFETY: same fd as `before`.
    let after = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if before & libc::O_NONBLOCK == 0 && after & libc::O_NONBLOCK != 0 {
        unsafe {
            libc::fcntl(fd, libc::F_SETFL, before);
            libc::close(opened);
        }
        return None;
    }
    Some(PrivateOut(opened))
}

#[cfg(unix)]
fn open_private_tty(fd: std::os::fd::RawFd) -> Option<PrivateOut> {
    // SAFETY: `isatty` only reads the fd type.
    if unsafe { libc::isatty(fd) } != 1 {
        return None;
    }
    let mut name = [0 as libc::c_char; 1024];
    // SAFETY: `name` is a live buffer of that length.
    let rc = unsafe { libc::ttyname_r(fd, name.as_mut_ptr(), name.len()) };
    if rc != 0 {
        return None;
    }
    let path = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) };
    // SAFETY: `path` is the NUL-terminated tty name just written.
    let opened = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_WRONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if opened < 0 {
        None
    } else {
        Some(PrivateOut(opened))
    }
}

#[cfg(unix)]
fn copy_pipe(
    mut src: impl std::io::Read + Send + 'static,
    mut dst: impl std::io::Write + AsRawFd + Send + 'static,
    stop: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let fd = dst.as_raw_fd();
        #[cfg(target_os = "linux")]
        let private = open_private_tty(fd).or_else(|| open_private_nonblock(fd));
        #[cfg(not(target_os = "linux"))]
        let private = open_private_tty(fd);
        let out_fd = private.as_ref().map(|out| out.0).unwrap_or(fd);
        // macOS `POLLOUT` already means a 512-byte write will not block,
        // so pipes there do not need `O_NONBLOCK`. Linux falls back to
        // the toggle only when a private descriptor is unavailable.
        // SAFETY: `fd` is the destination stdout or stderr handle.
        let toggle =
            cfg!(target_os = "linux") && private.is_none() && unsafe { libc::isatty(fd) } != 1;
        let chunk = forward_chunk(out_fd);
        // Push any prefix already sitting in the stdout buffer. Later
        // writes go to the fd, so a drop flush cannot block after stop.
        let _ = std::io::Write::flush(&mut dst);
        let mut buf = [0u8; 16 * 1024];
        loop {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            let n = match std::io::Read::read(&mut src, &mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let mut off = 0;
            while off < n {
                let _guard = forward_write_lock();
                match poll_out_once(out_fd, &stop) {
                    PollOut::Stop => return,
                    PollOut::Later => continue,
                    PollOut::Ready => {
                        match push_nonblock(&buf[off..n], chunk, |slice| {
                            write_fd(out_fd, slice, toggle)
                        }) {
                            // A match guard is not exhaustive, so zero is its own arm.
                            PushNonblock::Wrote(0) | PushNonblock::Stop => return,
                            PushNonblock::Wait => continue,
                            PushNonblock::Wrote(wrote) => off += wrote,
                        }
                    }
                }
            }
        }
        if !stop.load(Ordering::Relaxed) {
            let _ = std::io::Write::flush(&mut dst);
        }
    })
}

#[cfg(unix)]
fn join_drain(handle: Option<std::thread::JoinHandle<Vec<u8>>>) -> Vec<u8> {
    handle.and_then(|h| h.join().ok()).unwrap_or_default()
}

#[cfg(unix)]
fn join_copy(handle: Option<std::thread::JoinHandle<()>>) {
    if let Some(h) = handle {
        let _ = h.join();
    }
}

#[cfg(unix)]
fn copy_finished(handle: &Option<std::thread::JoinHandle<()>>) -> bool {
    match handle {
        None => true,
        Some(handle) => handle.is_finished(),
    }
}

/// Stop the copies at `deadline` if a stalled reader is still blocking
/// them. True means the deadline, not the child, ended the forward.
#[cfg(unix)]
fn finish_copies(
    stop: &AtomicBool,
    stdout: Option<std::thread::JoinHandle<()>>,
    stderr: Option<std::thread::JoinHandle<()>>,
    deadline: Instant,
) -> bool {
    let mut forced = false;
    loop {
        if copy_finished(&stdout) && copy_finished(&stderr) {
            break;
        }
        if Instant::now() >= deadline {
            stop.store(true, Ordering::Relaxed);
            forced = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    join_copy(stdout);
    join_copy(stderr);
    forced
}

/// Inputs for [`doctor_fails`] and [`enforcement_class`].
/// Remount is Linux-only. WFP is Windows-only.
/// [`doctor_fails`] does not read `docker_doctor_failed` or `wfp_skipped`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DoctorFacts {
    pub kernel_supported: bool,
    /// `Some` only on Linux. `false` means `workpen run` will not start a child.
    pub remount_available: Option<bool>,
    /// `Some(true)` when Windows WFP returned access denied. `None` off Windows.
    pub wfp_skipped: Option<bool>,
    /// Probe setup failed, so a child would not start.
    pub setup_failed: bool,
    /// `docker` doctor probe failed. Does not start a container.
    pub docker_doctor_failed: bool,
}

/// Exit 1 when the kernel is missing, Linux remount is unavailable, or
/// Windows jail setup failed. WFP skip alone is not a failure.
#[must_use]
pub fn doctor_fails(facts: DoctorFacts) -> bool {
    !facts.kernel_supported || facts.setup_failed || facts.remount_available == Some(false)
}

/// Whether the selected jail is the one a host can keep.
///
/// `partial` is no OS jail, the Windows ACL token, a Landlock ABI below
/// V6, a probe that cannot hide secret names, or a named `wslc` or
/// `docker` backend whose doctor probe fails. `doctor` still exits 0
/// when Windows WFP is skipped. The host reads this class and decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enforcement {
    Full,
    Partial,
}

impl Enforcement {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Partial => "partial",
        }
    }
}

/// `platform_windows` is `cfg!(windows)` at the call site so tests can
/// cover both branches. `landlock_full` is ignored on Windows.
#[must_use]
pub fn enforcement_class(
    facts: DoctorFacts,
    backend: crate::WindowsBackend,
    platform_windows: bool,
    landlock_full: bool,
) -> Enforcement {
    if !facts.kernel_supported || facts.setup_failed || facts.remount_available == Some(false) {
        return Enforcement::Partial;
    }
    if backend == crate::WindowsBackend::Wslc && wslc_doctor_lines("alpine:latest").1 {
        return Enforcement::Partial;
    }
    if backend == crate::WindowsBackend::Docker && facts.docker_doctor_failed {
        return Enforcement::Partial;
    }
    if platform_windows {
        return match backend {
            crate::WindowsBackend::None | crate::WindowsBackend::Token => Enforcement::Partial,
            crate::WindowsBackend::Mxc
            | crate::WindowsBackend::Wslc
            | crate::WindowsBackend::Docker => Enforcement::Full,
        };
    }
    if backend == crate::WindowsBackend::Docker {
        return Enforcement::Full;
    }
    if landlock_full {
        Enforcement::Full
    } else {
        Enforcement::Partial
    }
}

/// Enforcement for this machine and the backend `run` would use.
#[must_use]
pub fn current_enforcement(facts: DoctorFacts, backend: crate::WindowsBackend) -> Enforcement {
    enforcement_class(facts, backend, cfg!(windows), current_landlock_full())
}

/// Enforcement for a policy print. Does not probe Windows WFP and does not start a child.
///
/// The docker doctor probe shells out, so this leaves `docker_doctor_failed`
/// false. `workpen doctor` reports that probe.
#[must_use]
pub fn policy_enforcement(backend: crate::WindowsBackend) -> Enforcement {
    let facts = DoctorFacts {
        kernel_supported: kernel_supported(),
        #[cfg(target_os = "linux")]
        remount_available: Some(linux::dest_remount_available()),
        #[cfg(not(target_os = "linux"))]
        remount_available: None,
        wfp_skipped: None,
        setup_failed: false,
        docker_doctor_failed: false,
    };
    current_enforcement(facts, backend)
}

/// Marker a probe child prints when it reads the outside file.
pub const PROBE_MARKER: &str = "workpen-probe-marker";

/// Whether [`probe_policy`] saw the outside file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeVerdict {
    /// The child ran and did not print [`PROBE_MARKER`].
    Hidden,
    /// The child ran and printed [`PROBE_MARKER`].
    Visible,
    /// The child did not run.
    NotStarted,
}

impl ProbeVerdict {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hidden => "hidden",
            Self::Visible => "visible",
            Self::NotStarted => "not-started",
        }
    }
}

/// `Visible` when `stdout` contains [`PROBE_MARKER`]. Otherwise `Hidden`.
#[must_use]
pub fn probe_stdout_verdict(stdout: &[u8]) -> ProbeVerdict {
    if String::from_utf8_lossy(stdout).contains(PROBE_MARKER) {
        ProbeVerdict::Visible
    } else {
        ProbeVerdict::Hidden
    }
}

/// Run `command` under `policy`.
///
/// The child is the caller's program. The policy is the caller's
/// [`KernelPolicy`]: grants, write-denies, network, and Windows backend.
/// [`ProbeVerdict::Visible`] means stdout contained [`PROBE_MARKER`].
/// [`ProbeVerdict::Hidden`] means the child ran without that marker.
/// [`ProbeVerdict::NotStarted`] means the child did not run. The second
/// value is the start error when the child did not run, and `None`
/// when the child ran. This does not spawn the `workpen` binary.
#[must_use]
pub fn probe_policy(policy: &KernelPolicy, command: Command) -> (ProbeVerdict, Option<String>) {
    match policy.run_child_output(command) {
        Err(err) => (ProbeVerdict::NotStarted, Some(err.to_string())),
        Ok((_, output)) => (probe_stdout_verdict(&output.stdout), None),
    }
}

fn current_landlock_full() -> bool {
    #[cfg(target_os = "linux")]
    {
        linux_landlock::landlock_is_full()
    }
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
}

/// Probe this machine. Uses a private temp directory, not the user
/// workspace, and does not plant `.env` or start a user command.
pub fn collect_doctor_facts() -> DoctorFacts {
    let kernel_supported = kernel_supported();
    let dir = private_probe_dir().ok();
    let _remove = dir.as_ref().map(|path| RemoveProbeDir(path.clone()));
    #[cfg(target_os = "linux")]
    let remount_available = Some(linux::dest_remount_available());
    #[cfg(not(target_os = "linux"))]
    let remount_available = None;
    #[cfg(windows)]
    let (wfp_skipped, setup_failed) = if kernel_supported {
        match dir.as_deref() {
            Some(path) => match windows::probe_wfp_skipped(path) {
                Ok(skipped) => (Some(skipped), false),
                Err(_) => (None, true),
            },
            None => (None, true),
        }
    } else {
        (None, false)
    };
    #[cfg(not(windows))]
    let (wfp_skipped, setup_failed) = (None, false);
    DoctorFacts {
        kernel_supported,
        remount_available,
        wfp_skipped,
        setup_failed,
        docker_doctor_failed: false,
    }
}

/// Doctor lines when this build has no Windows WSLC SDK.
///
/// Feature `mxc` on Windows uses the real probe. Every other build
/// fails closed so `enforcement_class` does not report `full`.
#[cfg(not(all(windows, feature = "mxc")))]
pub fn wslc_doctor_lines(image: &str) -> (Vec<String>, bool) {
    let error = if cfg!(windows) {
        "wslc backend is not compiled"
    } else {
        "wslc sdk is not linked"
    };
    (
        vec![
            format!("wslc-image: {image}"),
            "wslc-pull: never".into(),
            format!("wslc-error: {error}"),
        ],
        true,
    )
}

fn private_probe_dir() -> std::io::Result<PathBuf> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("workpen-doctor-{}-{nanos}", std::process::id()));
    std::fs::create_dir(&dir)?;
    Ok(dir)
}

struct RemoveProbeDir(PathBuf);

impl Drop for RemoveProbeDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// How many times this process created the Windows re-exec AppContainer.
///
/// A second [`KernelPolicy::spawn_reexec`] or network-open
/// [`KernelPolicy::run_child`] in the same process does not increment
/// this again. Other platforms stay at zero. A network-blocked
/// `run_child` uses the blocked-profile counter instead.
#[must_use]
pub fn reexec_profile_creates() -> u64 {
    #[cfg(windows)]
    {
        windows::reexec_profile_creates()
    }
    #[cfg(not(windows))]
    {
        0
    }
}

/// Whether this OS can apply a kernel jail.
#[must_use]
pub fn kernel_supported() -> bool {
    #[cfg(unix)]
    {
        nono::Sandbox::is_supported()
    }
    #[cfg(windows)]
    {
        windows::write_restricted_supported()
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

/// Build a process-jail policy. Does not apply it.
///
/// Refuses filesystem root and the current user's home directory as the
/// workspace or as an extra-root. Extra-roots may still be an explicit
/// `/tmp` or a subdirectory of home.
///
/// Dest-deny names default to [`crate::default_secret_denies()`] plus
/// workspace `agent.lock` extras, resolved under the workspace and
/// each extra-root (except `/tmp` / `/var/tmp`; those trees are too
/// large to walk). An extra-root with a cache dir name
/// (`target`, `node_modules`, `.venv`, `dist`, `__pycache__`)
/// in any path component uses the glob-name cache walk, same as a
/// workspace `target/` (no hardlink sibling scan of rustc
/// artifacts). That includes `--extra-root …/target/debug`.
/// Missing lock equals defaults. Invalid
/// lock is [`KernelError::Apply`]. Hosts match [`crate::DestDenyKind`],
/// not English.
pub fn process_jail(
    workspace: impl AsRef<Path>,
    extra: impl IntoIterator<Item = impl AsRef<Path>>,
) -> Result<KernelPolicy, KernelError> {
    let workspace = workspace.as_ref();
    let policy =
        DenyPolicy::from_workspace(workspace).map_err(|err| KernelError::Apply(err.to_string()))?;
    process_jail_with_policy(workspace, extra, &policy)
}

/// Same as [`process_jail`] with a host [`DenyPolicy`].
///
/// The host policy wins. Hosts that pass a policy own the merge,
/// including whether to load workspace `agent.lock`. This function
/// does not read the lock.
pub fn process_jail_with_policy(
    workspace: impl AsRef<Path>,
    extra: impl IntoIterator<Item = impl AsRef<Path>>,
    policy: &DenyPolicy,
) -> Result<KernelPolicy, KernelError> {
    refuse_home_workspace(workspace.as_ref())?;
    let extras: Vec<PathBuf> = extra
        .into_iter()
        .map(|p| p.as_ref().to_path_buf())
        .collect();
    let mut grants = Vec::new();
    add_rw(&mut grants, workspace.as_ref())?;
    for extra in &extras {
        add_rw(&mut grants, extra)?;
    }
    for dir in system_read_dirs() {
        add_read_if_dir(&mut grants, &dir);
    }
    // One hardlink-directory scan for the workspace and every extra root.
    #[cfg(unix)]
    let _hardlink_scans = crate::deny::HardlinkScanScope::new();
    let mut search_roots = vec![workspace.as_ref().to_path_buf()];
    search_roots.extend(extras.iter().cloned());
    let loose_objects = crate::deny::loose_object_index(&search_roots, DEST_DENY_WALK_LIMIT);
    let mut dest_denies = Vec::new();
    let mut remaining = DEST_DENY_WALK_LIMIT;
    walk_dest_denies(
        workspace.as_ref(),
        Some(workspace.as_ref()),
        policy,
        &mut dest_denies,
        &mut remaining,
        DestWalk {
            limit: DEST_DENY_WALK_LIMIT,
            loose_objects: &loose_objects,
            missing: MissingDir::Fail,
        },
    )?;
    for extra in &extras {
        append_extra_dest_denies(
            extra,
            policy,
            &mut dest_denies,
            &mut remaining,
            &loose_objects,
        )?;
    }
    if let Some(null_dev) = null_device_grant() {
        push_grant(&mut grants, null_dev, KernelAccess::ReadWrite);
    }
    Ok(KernelPolicy {
        grants,
        dest_denies,
        deny_policy: policy.clone(),
        network_blocked: true,
        windows_backend: default_windows_backend(),
        network_proxy: None,
        #[cfg(any(target_os = "macos", windows, target_os = "linux"))]
        write_denies: Vec::new(),
        #[cfg(windows)]
        replace_existing: Vec::new(),
        #[cfg(windows)]
        unwalked_reads: Vec::new(),
        #[cfg(target_os = "macos")]
        search_only: Vec::new(),
        docker_image: None,
        docker_user: None,
        require_dest_hide: false,
        #[cfg(windows)]
        traverse_dirs: Vec::new(),
        created: Vec::new(),
        create_files: Vec::new(),
        wslc_image: None,
        wslc_image_tar: None,
        wslc_env_scope: WslcEnvScope::Image,
        wslc_env: Vec::new(),
    })
}

/// Read-write on the null device file only, when that path is still a
/// character device. Missing path and a symlink to a regular file get
/// no grant. `/dev` itself stays a read grant.
fn null_device_grant() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        let path = PathBuf::from("/dev/null");
        if crate::deny::is_null_device(&path) {
            return Some(path);
        }
    }
    None
}

fn file_grant(path: &Path, reason: FileGrantReason) -> KernelError {
    KernelError::FileGrant {
        path: path.to_path_buf(),
        reason,
    }
}

fn require_grant_file_name(path: &Path) -> Result<(), KernelError> {
    match path.file_name() {
        Some(name) if !name.is_empty() && name != "." && name != ".." => Ok(()),
        _ => Err(file_grant(path, FileGrantReason::NotRegular)),
    }
}

/// The immediate parent must be a directory. A symlink or junction is
/// followed. A missing parent is not created.
fn require_grant_parent_dir(path: &Path) -> Result<(), KernelError> {
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.to_path_buf(),
        Some(_) => PathBuf::from("."),
        None => return Err(file_grant(path, FileGrantReason::ParentMissing)),
    };
    match std::fs::symlink_metadata(&parent) {
        Ok(meta) if meta.file_type().is_symlink() => match std::fs::metadata(&parent) {
            Ok(followed) if followed.is_dir() => Ok(()),
            Ok(_) => Err(file_grant(path, FileGrantReason::ParentNotDirectory)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Err(file_grant(path, FileGrantReason::ParentMissing))
            }
            Err(_) => Err(file_grant(path, FileGrantReason::ParentNotDirectory)),
        },
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err(file_grant(path, FileGrantReason::ParentNotDirectory)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            Err(file_grant(path, FileGrantReason::ParentMissing))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotADirectory => {
            Err(file_grant(path, FileGrantReason::ParentNotDirectory))
        }
        Err(err) => Err(KernelError::Root(format!("{}: {err}", path.display()))),
    }
}

enum GrantAdd {
    Added,
    Skip(FileGrantReason),
}

enum FileMode {
    Write { create: bool },
    Read,
}

impl FileMode {
    fn access(self) -> KernelAccess {
        match self {
            Self::Write { .. } => KernelAccess::ReadWrite,
            Self::Read => KernelAccess::Read,
        }
    }
}

fn create_empty_grant_file(path: &Path) -> Result<Option<CreatedGrant>, KernelError> {
    #[cfg(unix)]
    {
        create_empty_grant_file_unix(path)
    }
    #[cfg(windows)]
    {
        windows::create_owner_file(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Err(KernelError::Apply(
            "file grants are not available on this platform".into(),
        ))
    }
}

#[cfg(unix)]
fn create_empty_grant_file_unix(path: &Path) -> Result<Option<CreatedGrant>, KernelError> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).read(true).create_new(true).mode(0o600);
    let file = match opts.open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => return Ok(None),
        Err(err) => {
            return Err(KernelError::Root(format!("{}: {err}", path.display())));
        }
    };
    let rc = unsafe { libc::fchmod(file.as_raw_fd(), 0o600) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if let Ok(id) = unix_file_id(&file) {
            remove_created(&CreatedGrant {
                path: path.to_path_buf(),
                id,
            });
        }
        return Err(KernelError::Root(format!("{}: {err}", path.display())));
    }
    let id = unix_file_id(&file)?;
    if path_file_id(path) != Some(id) {
        return Err(file_grant(path, FileGrantReason::NotRegular));
    }
    Ok(Some(CreatedGrant {
        path: path.to_path_buf(),
        id,
    }))
}

#[cfg(unix)]
fn unix_file_id(file: &std::fs::File) -> Result<FileId, KernelError> {
    use std::os::unix::fs::MetadataExt;
    let meta = file
        .metadata()
        .map_err(|err| KernelError::Root(format!("grant file: {err}")))?;
    Ok(FileId {
        dev: meta.dev(),
        ino: meta.ino(),
    })
}

fn path_file_id(path: &Path) -> Option<FileId> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::symlink_metadata(path).ok()?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return None;
        }
        Some(FileId {
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
    #[cfg(windows)]
    {
        windows::path_grant_file_id(path).ok().flatten()
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        None
    }
}

fn remove_created(created: &CreatedGrant) {
    if path_file_id(&created.path) == Some(created.id) {
        let _ = std::fs::remove_file(&created.path);
    }
}

enum ReexecIo {
    Inherit,
    Collect,
    Forward,
}

#[cfg(windows)]
enum WindowsChildIo {
    Inherit,
    Collect,
    Forward,
}

/// Windows backend for a new policy when the caller did not set one.
///
/// With feature `mxc` on Windows, this is [`crate::WindowsBackend::Mxc`]
/// when the process-container probe succeeds. Otherwise it is
/// [`crate::WindowsBackend::None`].
#[must_use]
pub fn default_windows_backend() -> crate::WindowsBackend {
    #[cfg(all(feature = "mxc", any(windows, test)))]
    {
        windows_mxc::default_backend()
    }
    #[cfg(not(all(feature = "mxc", any(windows, test))))]
    {
        crate::WindowsBackend::None
    }
}

/// `None` means this backend may spawn. `Docker` names its feature.
/// On Windows with `mxc`, `Mxc` and `Wslc` reach `v1::run`. Off Windows
/// the same feature still reports that the SDK is not linked.
///
/// Feature `docker` returns `None` here. The spawn path still builds
/// argv and refuses until the daemon hook says the daemon is up.
/// The default hook does not spawn.
#[cfg(any(windows, test))]
fn mxc_backend_detail() -> Option<&'static str> {
    #[cfg(not(feature = "mxc"))]
    {
        Some("feature mxc is off")
    }
    #[cfg(all(feature = "mxc", windows))]
    {
        None
    }
    #[cfg(all(feature = "mxc", not(windows)))]
    {
        Some(windows_mxc::MXC_SDK_MISSING)
    }
}

/// Windows detail when WSLC is named and this build did not link it.
///
/// Feature `wslc` is opt-in. The default graph does not download
/// `wslcsdk.dll`. This string is the feature-off Windows detail.
///
/// Workspace tests turn feature `mxc` on through the CLI. A Linux test
/// build then uses `wslc sdk is not linked` and must not compile this
/// const. The feature-off arm and the Windows SDK map are the callers.
#[cfg(any(
    all(not(feature = "mxc"), any(windows, test)),
    all(feature = "mxc", windows)
))]
#[cfg_attr(feature = "wslc", allow(dead_code))]
pub(crate) const WSLC_NOT_COMPILED: &str = "wslc backend is not compiled";

#[cfg(any(windows, test))]
fn wslc_backend_detail() -> Option<&'static str> {
    #[cfg(not(feature = "mxc"))]
    {
        Some(WSLC_NOT_COMPILED)
    }
    #[cfg(all(feature = "mxc", windows))]
    {
        None
    }
    #[cfg(all(feature = "mxc", not(windows)))]
    {
        Some(windows_mxc::WSLC_SDK_MISSING)
    }
}

#[cfg(any(windows, test))]
fn windows_backend_run_error(backend: crate::WindowsBackend) -> Option<&'static str> {
    match backend {
        crate::WindowsBackend::None | crate::WindowsBackend::Token => None,
        crate::WindowsBackend::Mxc => mxc_backend_detail(),
        crate::WindowsBackend::Wslc => wslc_backend_detail(),
        crate::WindowsBackend::Docker => {
            #[cfg(feature = "docker")]
            {
                None
            }
            #[cfg(not(feature = "docker"))]
            {
                Some("feature docker is off")
            }
        }
    }
}

/// `Token` keeps re-exec. Every other backend refuses before a journal write.
///
/// Docker never re-execs. With the feature off the detail is the missing
/// feature. With the feature on it still refuses before a journal write.
#[cfg(any(windows, test))]
fn windows_backend_reexec_error(backend: crate::WindowsBackend) -> Option<&'static str> {
    match backend {
        crate::WindowsBackend::Token => None,
        crate::WindowsBackend::None => Some("windows backend none does not re-exec"),
        // Re-exec is the token helper. The container backends must not take it.
        crate::WindowsBackend::Docker => docker_reexec_detail(),
        crate::WindowsBackend::Mxc => {
            if mxc_backend_detail().is_none() {
                Some("windows backend mxc does not re-exec")
            } else {
                mxc_backend_detail()
            }
        }
        crate::WindowsBackend::Wslc => {
            if wslc_backend_detail().is_none() {
                Some("windows backend wslc does not re-exec")
            } else {
                wslc_backend_detail()
            }
        }
    }
}

#[cfg(any(windows, test))]
fn docker_reexec_detail() -> Option<&'static str> {
    #[cfg(feature = "docker")]
    {
        Some("docker backend does not re-exec")
    }
    #[cfg(not(feature = "docker"))]
    {
        Some("feature docker is off")
    }
}

#[cfg(windows)]
fn write_captured_to(
    output: &std::process::Output,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) {
    let _ = out.write_all(&output.stdout);
    let _ = err.write_all(&output.stderr);
}

#[cfg(windows)]
fn write_captured_stdio(output: &std::process::Output) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    let mut err = std::io::stderr().lock();
    write_captured_to(output, &mut out, &mut err);
    let _ = out.flush();
    let _ = err.flush();
}

#[cfg(all(test, windows))]
#[test]
fn write_captured_to_keeps_both_streams() {
    let output = std::process::Output {
        status: std::os::windows::process::ExitStatusExt::from_raw(0),
        stdout: b"hi\n".to_vec(),
        stderr: b"nope\n".to_vec(),
    };
    let mut out = Vec::new();
    let mut err = Vec::new();
    write_captured_to(&output, &mut out, &mut err);
    assert_eq!(out, b"hi\n");
    assert_eq!(err, b"nope\n");
}

#[cfg(windows)]
fn dispatch_windows_child(
    policy: &KernelPolicy,
    cmd: &mut Command,
    timeout: Option<Duration>,
    io: WindowsChildIo,
) -> Result<(KernelApply, ExitStatus, Option<std::process::Output>, bool), KernelError> {
    match policy.windows_backend {
        crate::WindowsBackend::None => {
            scrub_child_command(cmd);
            spawn_userspace(cmd, timeout, io)
        }
        crate::WindowsBackend::Token => {
            if !kernel_supported() {
                return Err(KernelError::Apply(
                    "write-restricted token is not available".into(),
                ));
            }
            match io {
                WindowsChildIo::Inherit => windows::spawn_write_restricted(policy, cmd, timeout)
                    .map(|(applied, status)| (applied, status, None, false)),
                WindowsChildIo::Collect => windows::spawn_write_restricted_output(
                    policy, cmd, timeout,
                )
                .map(|(applied, output, timed_out)| {
                    let status = output.status;
                    (applied, status, Some(output), timed_out)
                }),
                WindowsChildIo::Forward => {
                    windows::spawn_write_restricted_forward(policy, cmd, timeout)
                        .map(|(applied, status, timed_out)| (applied, status, None, timed_out))
                }
            }
        }
        #[cfg(feature = "mxc")]
        crate::WindowsBackend::Mxc => windows_mxc::run_mxc(policy, cmd, timeout),
        #[cfg(feature = "mxc")]
        crate::WindowsBackend::Wslc => {
            let capture = matches!(io, WindowsChildIo::Collect);
            windows_mxc::set_wslc_capture(capture);
            let result = windows_mxc::run_wslc(policy, cmd, timeout);
            windows_mxc::set_wslc_capture(true);
            result
        }
        #[cfg(feature = "docker")]
        crate::WindowsBackend::Docker => spawn_confirmed_docker(policy, cmd, timeout, io),
        // With mxc and docker both on, every variant is already named.
        // The catch-all is the backend this build left uncompiled.
        #[cfg(not(all(feature = "mxc", feature = "docker")))]
        other => Err(KernelError::WindowsBackend(
            windows_backend_run_error(other)
                .expect("unbuilt windows backend names its feature")
                .into(),
        )),
    }
}

/// Feature `docker` only. Argv is built first. The default hook returns
/// before [`std::process::Command::new`], so a down or unchecked daemon
/// does not spawn. Up uses the same Windows runner as backend `None`
/// (no ACL journal).
#[cfg(all(windows, feature = "docker"))]
fn spawn_confirmed_docker(
    policy: &KernelPolicy,
    cmd: &mut Command,
    timeout: Option<Duration>,
    io: WindowsChildIo,
) -> Result<(KernelApply, ExitStatus, Option<std::process::Output>, bool), KernelError> {
    let prepared = windows_docker::prepare_docker_run(policy, cmd, timeout)?;
    let paths = windows::dacl_world_deny_paths(policy);
    let _hide = windows::hold_world_dest_files(&paths)?;
    let capture = match io {
        WindowsChildIo::Inherit => windows::StdioCapture::Inherit,
        WindowsChildIo::Collect => windows::StdioCapture::Collect,
        WindowsChildIo::Forward => windows::StdioCapture::Forward,
    };
    let mut docker = std::process::Command::new(&prepared.cli);
    docker.args(&prepared.args);
    docker.env_clear();
    for (key, value) in &prepared.cli_env {
        docker.env(key, value);
    }
    docker.current_dir(&prepared.workspace);
    let ran = windows::run_userspace(&mut docker, timeout, capture);
    // Timeout is Err after the CLI has run. Always rm; a missing name
    // is success. Cleanup failure replaces that timeout and a success.
    let cleanup = windows_docker::cleanup_docker_run(&prepared, true);
    let ran = windows_docker::finish_docker_attempt(ran, cleanup)?;
    if ran.timed_out && matches!(io, WindowsChildIo::Inherit) {
        return Err(KernelError::Timeout);
    }
    Ok((KernelApply::Applied, ran.status, ran.output, ran.timed_out))
}

#[cfg(windows)]
fn spawn_userspace(
    cmd: &mut Command,
    timeout: Option<Duration>,
    io: WindowsChildIo,
) -> Result<(KernelApply, ExitStatus, Option<std::process::Output>, bool), KernelError> {
    let capture = match io {
        WindowsChildIo::Inherit => windows::StdioCapture::Inherit,
        WindowsChildIo::Collect => windows::StdioCapture::Collect,
        WindowsChildIo::Forward => windows::StdioCapture::Forward,
    };
    // CreateProcessW is suspended until the kill job is assigned.
    let ran = windows::run_userspace(cmd, timeout, capture)?;
    if ran.timed_out && matches!(io, WindowsChildIo::Inherit) {
        return Err(KernelError::Timeout);
    }
    Ok((
        KernelApply::UserspaceOnly,
        ran.status,
        ran.output,
        ran.timed_out,
    ))
}

impl KernelPolicy {
    pub fn grants(&self) -> &[KernelGrant] {
        &self.grants
    }

    /// Directories the child may create regular files in.
    ///
    /// These are not [`Self::grants`] and they are not dest-deny walks.
    pub fn create_files(&self) -> &[CreateFiles] {
        &self.create_files
    }

    /// Remove files this builder created and keep files that were already there.
    pub fn discard_created_files(mut self) {
        self.rollback_created();
    }

    /// Dest-deny paths collected under the workspace and extra-roots.
    /// Not a filesystem grant.
    pub fn dest_denies(&self) -> &[DestDeny] {
        &self.dest_denies
    }

    /// When `blocked` is false, Unix `to_capability_set` does not call
    /// `block_network()` or `block_dns()`. The default from [`process_jail`]
    /// stays blocked. macOS then omits the `mDNSResponder` allow, so a name
    /// lookup is blocked with the sockets.
    ///
    /// This clears [`Self::with_network_proxy`].
    #[must_use]
    pub fn with_network(mut self, blocked: bool) -> Self {
        self.network_blocked = blocked;
        self.network_proxy = None;
        self
    }

    /// Allow outbound TCP only to `localhost:port`.
    ///
    /// macOS uses nono `proxy_only` (`network-outbound` to that TCP port)
    /// and `block_dns`, so the resolver socket stays closed. Linux applies
    /// the file and the localhost port on one Landlock ruleset. Ancestor
    /// execute stays execute-only. The blocked-network seccomp filter is
    /// not installed. The TCP-only baseline is installed, matching a
    /// directory grant.
    ///
    /// Port `0` is [`KernelError::Apply`]. Windows returns
    /// [`KernelError::Apply`] and does not start a child.
    /// Workpen does not listen and does not set proxy variables.
    /// A later [`Self::with_network`] clears this mode.
    pub fn with_network_proxy(self, port: u16) -> Result<Self, KernelError> {
        if port == 0 {
            return Err(KernelError::Apply(
                "network proxy port must be 1 through 65535".into(),
            ));
        }
        #[cfg(windows)]
        {
            let _ = self;
            Err(KernelError::Apply(
                "network proxy is not supported on Windows".into(),
            ))
        }
        #[cfg(not(windows))]
        {
            let mut policy = self;
            policy.network_blocked = false;
            policy.network_proxy = Some(port);
            Ok(policy)
        }
    }

    /// Localhost TCP port from [`Self::with_network_proxy`].
    #[must_use]
    pub fn network_proxy_port(&self) -> Option<u16> {
        self.network_proxy
    }

    /// Refuse writes under `path` while leaving reads in place.
    ///
    /// `path` must sit strictly inside a read-write grant. The grant
    /// root itself is refused. A missing path is not created.
    /// On macOS, a directory is a subpath deny. Any other path, including
    /// one that does not exist yet, is a literal deny. macOS emits write
    /// denies, including `file-write-create`, after the workspace allow.
    /// On Linux, a symlink is followed while each hop stays inside a
    /// read-write grant and the final target is a regular file or
    /// directory. A symlink whose target is another symlink inside the
    /// grant still starts the child, and the denied name stays
    /// unwritable. A symlink to a directory inside the grant pins that
    /// name as well as the directory. The name is an empty file mount,
    /// so a read through it does not see the directory. The directory
    /// inode stays a separate read-only bind. A file symlink name is
    /// pinned with a read-only mount of that file. A symlink with a
    /// later name or `..` is refused even outside the grant, so `..`
    /// is not collapsed across a symlink that was not followed. The
    /// final component is the next hop only when that symlink is inside
    /// a grant and the text has no `..`. A missing component in that
    /// text does not start the child.
    /// A loop, a symlink ancestor inside the grant, a missing target, or
    /// a target outside the grant does not start the child. A lexical
    /// inside check is not a containment proof.
    /// A missing write-deny path is skipped and is not created. No private
    /// mount namespace returns [`FileGrantReason::RemountUnavailable`] and does
    /// not start the child. A dest-deny path, including the symlink path
    /// itself, stays the empty hide. Landlock does not subtract the write.
    /// On Windows, the read-only attribute is set on a file before the
    /// write deny, so a parent delete-child grant cannot remove that file.
    /// The journal restores the previous attributes when the last jail
    /// exits. A file that was already read-only stays read-only. A
    /// symlink file is denied as the reparse point. The target's
    /// attributes are not changed, and a follow of the name cannot
    /// change the target bytes. The denied name cannot be renamed or
    /// deleted. A directory reparse whose target is outside the denied
    /// tree is not a way to write or create there. A directory reparse
    /// whose target is inside that tree stamps the children the walk
    /// would have stamped. A reparse point under a denied directory
    /// does not cancel the child. A directory deny does not
    /// set the attribute. It denies a new name and delete-child. The
    /// process container also lists the path read-only. The token jail
    /// denies write on that path.
    pub fn with_write_deny(self, path: &Path) -> Result<Self, KernelError> {
        #[cfg(target_os = "linux")]
        {
            if !linux::write_deny_namespace_available() {
                return Err(KernelError::FileGrant {
                    path: path.to_path_buf(),
                    reason: FileGrantReason::RemountUnavailable,
                });
            }
            let mut policy = self;
            policy.push_write_deny(path)?;
            Ok(policy)
        }
        #[cfg(any(target_os = "macos", windows))]
        {
            let mut policy = self;
            policy.push_write_deny(path)?;
            Ok(policy)
        }
        #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
        {
            Err(KernelError::FileGrant {
                path: path.to_path_buf(),
                reason: FileGrantReason::Unsupported,
            })
        }
    }

    /// On Windows, existing files under `dir` become writable when the
    /// child starts. Other platforms keep the policy unchanged.
    /// `recursive` false lists only the files in `dir`. `recursive` true
    /// stays inside `dir`. The directory must already be a read-write
    /// grant, or sit inside one. [`Self::read_only`] clears this list.
    pub fn with_replace_existing(self, dir: &Path, recursive: bool) -> Result<Self, KernelError> {
        #[cfg(windows)]
        {
            if self.windows_backend() == crate::WindowsBackend::Wslc {
                let _ = (dir, recursive);
                return Ok(self);
            }
            let mut policy = self;
            let resolved = policy.admit_replace_existing(dir)?;
            policy.replace_existing.push((resolved, recursive));
            return Ok(policy);
        }
        #[cfg(not(windows))]
        {
            let _ = (dir, recursive);
            Ok(self)
        }
    }

    #[cfg(windows)]
    fn admit_replace_existing(&self, dir: &Path) -> Result<PathBuf, KernelError> {
        let meta = std::fs::symlink_metadata(dir).map_err(|_| {
            KernelError::Apply(format!(
                "replace existing needs a directory: {}",
                dir.display()
            ))
        })?;
        if !meta.is_dir() || meta.file_type().is_symlink() || windows_reparse(&meta) {
            return Err(KernelError::Apply(format!(
                "replace existing needs a real directory: {}",
                dir.display()
            )));
        }
        let resolved = dunce::canonicalize(dir).map_err(|_| {
            KernelError::Apply(format!(
                "replace existing needs a directory: {}",
                dir.display()
            ))
        })?;
        let covered = self.grants.iter().any(|grant| {
            grant.access == KernelAccess::ReadWrite && replace_dir_covered(&resolved, &grant.path)
        });
        if !covered {
            return Err(KernelError::Apply(format!(
                "replace existing must sit in a read-write grant: {}",
                dir.display()
            )));
        }
        Ok(resolved)
    }

    /// Files that existed under an opted-in directory. Empty when the
    /// covering grant is no longer read-write. Launch does not grant
    /// from this list.
    #[cfg(windows)]
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn replace_readwrite_files(&self) -> Result<Vec<PathBuf>, KernelError> {
        let mut out = Vec::new();
        for (dir, recursive) in &self.replace_existing {
            if !self.grants.iter().any(|grant| {
                grant.access == KernelAccess::ReadWrite && replace_dir_covered(dir, &grant.path)
            }) {
                continue;
            }
            collect_replace_files(
                dir,
                *recursive,
                self.write_denies(),
                self.dest_denies(),
                &mut out,
            )?;
        }
        Ok(out)
    }

    /// Paths from [`Self::with_write_deny`]. Empty when this platform
    /// does not store them.
    #[must_use]
    pub fn write_denies(&self) -> &[PathBuf] {
        #[cfg(any(target_os = "macos", windows, target_os = "linux"))]
        {
            &self.write_denies
        }
        #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
        {
            &[]
        }
    }

    #[cfg(any(target_os = "macos", windows, target_os = "linux"))]
    fn push_write_deny(&mut self, path: &Path) -> Result<(), KernelError> {
        // Unix hosts match `FsRoot` for a bare relative name. Windows
        // `.` and `..` still have to reach the inside-grant check, and
        // `keep.txt` is a file name on that platform.
        #[cfg(not(windows))]
        let rooted = is_fs_root(path);
        #[cfg(windows)]
        let rooted = path.parent().is_none();
        if rooted {
            return Err(KernelError::FsRoot(path.to_path_buf()));
        }
        if let Some(raw) = std::env::var_os("HOME") {
            let home = PathBuf::from(raw);
            if path == home {
                return Err(KernelError::Home(home));
            }
        }
        #[cfg(windows)]
        let resolved = resolve_write_deny_path(path, &self.grants)?;
        #[cfg(not(windows))]
        let resolved = resolve_write_deny_path(path);
        let inside = self.grants.iter().any(|grant| {
            grant.access == KernelAccess::ReadWrite && deny_path_inside(&resolved, &grant.path)
        });
        if !inside {
            return Err(KernelError::Apply(format!(
                "write deny must sit inside a read-write grant: {}",
                resolved.display()
            )));
        }
        if self
            .write_denies
            .iter()
            .any(|got| deny_path_key(got) == deny_path_key(&resolved))
        {
            return Ok(());
        }
        self.write_denies.push(resolved);
        Ok(())
    }

    /// Choose the Windows jail. A new policy uses [`crate::default_windows_backend`].
    ///
    /// Unix `run_child` stores this and still uses Landlock or Seatbelt.
    /// WSLC drops create-files and replace-existing only on Windows, so a
    /// macOS Seatbelt create-files grant stays when the backend is stored.
    #[must_use]
    pub fn with_windows_backend(mut self, backend: crate::WindowsBackend) -> Self {
        #[cfg(windows)]
        if backend == crate::WindowsBackend::Wslc {
            self.create_files.clear();
            self.replace_existing.clear();
        }
        self.windows_backend = backend;
        self
    }

    #[cfg(all(windows, test))]
    #[must_use]
    pub(crate) fn replace_existing_entries(&self) -> &[(PathBuf, bool)] {
        &self.replace_existing
    }

    /// Backend from [`Self::with_windows_backend`], or [`crate::default_windows_backend`].
    #[must_use]
    pub fn windows_backend(&self) -> crate::WindowsBackend {
        self.windows_backend
    }

    /// Deny globs used to plan Docker exclusions and WSLC omissions.
    #[cfg(any(feature = "docker", all(windows, feature = "mxc")))]
    pub(super) fn deny_policy(&self) -> &DenyPolicy {
        &self.deny_policy
    }

    /// Guest image for Docker. Unset means `ubuntu:24.04`.
    ///
    /// The string is not checked here. `docker run` checks it.
    #[must_use]
    pub fn with_docker_image(mut self, image: impl Into<String>) -> Self {
        self.docker_image = Some(image.into());
        self
    }

    /// Image from [`Self::with_docker_image`], or `ubuntu:24.04`.
    #[must_use]
    pub fn docker_image(&self) -> &str {
        self.docker_image.as_deref().unwrap_or("ubuntu:24.04")
    }

    /// Numeric Docker user. `root` is rejected when the argv is built.
    #[must_use]
    pub fn with_docker_user(mut self, user: impl Into<String>) -> Self {
        self.docker_user = Some(user.into());
        self
    }

    /// User from [`Self::with_docker_user`].
    #[must_use]
    pub fn docker_user(&self) -> Option<&str> {
        self.docker_user.as_deref()
    }

    /// Guest image for WSLC. Unset means `alpine:latest`.
    #[must_use]
    pub fn with_wslc_image(mut self, image: impl Into<String>) -> Self {
        self.wslc_image = Some(image.into());
        self
    }

    /// Image from [`Self::with_wslc_image`], or `alpine:latest`.
    #[must_use]
    pub fn wslc_image(&self) -> &str {
        self.wslc_image.as_deref().unwrap_or("alpine:latest")
    }

    /// Tar imported when the image name is not cached.
    #[must_use]
    pub fn with_wslc_image_tar(mut self, path: impl Into<PathBuf>) -> Self {
        self.wslc_image_tar = Some(path.into());
        self
    }

    /// Tar from [`Self::with_wslc_image_tar`].
    #[must_use]
    pub fn wslc_image_tar(&self) -> Option<&Path> {
        self.wslc_image_tar.as_deref()
    }

    /// Explicit WSLC environment. Other backends ignore it.
    #[must_use]
    pub fn with_wslc_env(mut self, scope: WslcEnvScope, pairs: Vec<(String, String)>) -> Self {
        self.wslc_env_scope = scope;
        self.wslc_env = pairs;
        self
    }

    /// Scope from [`Self::with_wslc_env`].
    #[must_use]
    pub fn wslc_env_scope(&self) -> WslcEnvScope {
        self.wslc_env_scope
    }

    /// Pairs from [`Self::with_wslc_env`].
    #[must_use]
    pub fn wslc_env_pairs(&self) -> &[(String, String)] {
        &self.wslc_env
    }

    /// Downgrade read-write grants to read. The null device stays writable.
    /// Dest-deny still uses the workspace directory, not that device.
    /// Create-files entries are removed. A later
    /// [`Self::with_create_files`] is a new grant.
    ///
    /// On Windows this is the read-only jail: no write ACE is added, so
    /// the restricting SID denies creates in the workspace. Network is
    /// unchanged. Call [`Self::with_network`] when the profile should
    /// also block sockets. A status check starts a new policy and calls
    /// [`Self::with_read_file`].
    #[must_use]
    pub fn read_only(mut self) -> Self {
        for grant in &mut self.grants {
            #[cfg(unix)]
            if crate::deny::is_null_device(&grant.path) {
                continue;
            }
            if grant.access == KernelAccess::ReadWrite {
                grant.access = KernelAccess::Read;
            }
        }
        self.create_files.clear();
        #[cfg(windows)]
        self.replace_existing.clear();
        self
    }

    /// Read-only grant for one extra directory. Home and filesystem root
    /// are refused the same way as a read-write extra root. Dest-deny for
    /// that tree is recorded after the allow.
    ///
    /// On Windows, this is the read root that stamp-walks. The preflight
    /// runs only when the backend selected so far is
    /// [`crate::WindowsBackend::Token`]. That walk has no entry cap. It
    /// still fails before the child starts when a directory cannot be
    /// listed or the depth passes 64. The error names the directory.
    /// System32 and Program Files are not walked. Other backends do not
    /// walk the tree to stamp ACEs. Set `Token` before this call when
    /// the host wants that preflight. A later switch to `Token` does not
    /// repeat it. Token spawn still stamps and still fails closed when
    /// the walk cannot finish.
    /// [`Self::with_read_root_unwalked`] does not stamp.
    /// This call clears an earlier unwalked mark on the same paths, so
    /// the last method wins and spawn stamps those paths again.
    pub fn with_read_root(mut self, path: &Path) -> Result<Self, KernelError> {
        add_read_grant(&mut self.grants, path)?;
        #[cfg(windows)]
        clear_unwalked_read(&mut self, path);
        #[cfg(windows)]
        if self.windows_backend == crate::WindowsBackend::Token {
            windows::ensure_read_root_stampable(path)?;
        }
        let mut remaining = DEST_DENY_WALK_LIMIT;
        let search_roots: Vec<PathBuf> =
            self.grants.iter().map(|grant| grant.path.clone()).collect();
        let loose_objects = crate::deny::loose_object_index(&search_roots, DEST_DENY_WALK_LIMIT);
        append_extra_dest_denies(
            path,
            &self.deny_policy,
            &mut self.dest_denies,
            &mut remaining,
            &loose_objects,
        )?;
        Ok(self)
    }

    /// Read-only root that does not open each file to probe hardlinks.
    ///
    /// Secret basenames stay denied. Another listed name with the same
    /// file id is denied too. Outside file ids are matched on every call,
    /// including when a later call's outside deny list names a new file id.
    /// [`Self::with_read_root`] still opens files and is the call that
    /// stamp-walks on a Windows token jail. This method does not run that
    /// stamp. `grant_package_read` may stamp a sibling tree once and reuse
    /// those allows while the directory generation and the SID match.
    /// An interior unwalked directory does not get a second stamp, and the
    /// child still starts. The workspace root, the user profile, System32,
    /// and Program Files stay refused or unstamped as they are today.
    /// `grant_package_root` and `grant_write_ace` on an unwalked workspace
    /// root still fail closed, and the child is not started.
    /// System32 and Program Files are marked and stay
    /// readable. They are not deny-scanned. A later call lists again when
    /// a visited directory's file id, write time, or change time differs,
    /// or when a junction target's file id differs. Each alias target is
    /// opened again for that comparison.
    pub fn with_read_root_unwalked(mut self, path: &Path) -> Result<Self, KernelError> {
        // The profile walk dies on an unreadable child before spawn.
        // Home lets the host omit that directory. A subdirectory is not it.
        #[cfg(windows)]
        if windows::unwalked_is_profile(path) {
            return Err(KernelError::Home(path.to_path_buf()));
        }
        add_read_grant(&mut self.grants, path)?;
        #[cfg(windows)]
        mark_unwalked_read(&mut self, path);
        #[cfg(windows)]
        if !windows::is_system_root_grant(path) {
            collect_unwalked_read_denies(path, &self.deny_policy, &mut self.dest_denies)?;
        }
        #[cfg(not(windows))]
        {
            let mut remaining = DEST_DENY_WALK_LIMIT;
            walk_cache_dest_denies(
                path,
                &self.deny_policy,
                &mut self.dest_denies,
                &mut remaining,
                DEST_DENY_WALK_LIMIT,
                MissingDir::Fail,
            )?;
            append_unwalked_aliases(
                path,
                &mut self.dest_denies,
                &mut remaining,
                DEST_DENY_WALK_LIMIT,
            )?;
        }
        Ok(self)
    }

    /// Read-write grant for one regular file.
    ///
    /// A missing name whose parent directory already exists is created
    /// empty, mode 0600 on Unix, and then granted. The parent is not
    /// created. An existing regular file is not truncated and keeps its
    /// mode and ACL. A symlink or a directory is refused, as is a
    /// Windows reserved device name, including `NUL.txt`.
    ///
    /// Same as [`Self::with_write_file_create`] with `create` true.
    /// Pass `create` false to grant a file that must already exist.
    /// [`Self::try_write_file`] returns the policy when the host should
    /// skip that path and keep going. The `Result` methods return
    /// [`KernelError::FileGrant`] for that skip and leave files this
    /// builder already created. A hard failure removes every file
    /// this builder created and leaves files that were already there.
    /// [`Self::discard_created_files`] removes only the new files.
    ///
    /// Does not walk the parent, so a sibling tree such as
    /// `~/.grok/sessions` is not charged against the dest-deny
    /// entry cap. The parent is not a read-write root. A symlink or
    /// junction parent is followed, and only the canonical file is
    /// granted. Windows adds traverse on that parent and a write ACE
    /// on the file. A file this call created gets an owner-only DACL
    /// before the call returns, so a failed spawn does not leave the
    /// parent directory's ACL on it. Linux adds execute on each
    /// ancestor directory in the same Landlock ruleset. Landlock has
    /// no access right that walks a directory without that execute. A
    /// path-beneath rule with that right also allows executing other
    /// files beneath the directory. That does not grant listing or
    /// reading children. Siblings stay outside the grant.
    ///
    /// A deny glob that matches this file (`**/auth.json`) is not
    /// applied to it. The host asked for this file.
    pub fn with_write_file(self, path: &Path) -> Result<Self, KernelError> {
        self.with_write_file_create(path, true)
    }

    /// [`Self::with_write_file`] when `create` is true.
    ///
    /// When `create` is false, a missing file is
    /// [`FileGrantReason::Missing`] and nothing is created. Files this
    /// builder already created stay.
    pub fn with_write_file_create(self, path: &Path, create: bool) -> Result<Self, KernelError> {
        self.try_write_file(path, create).strict()
    }

    /// Grant one file, or skip a path the host can ignore.
    ///
    /// [`FileGrantReason::Symlink`], [`FileGrantReason::ReservedDevice`],
    /// and [`FileGrantReason::Missing`] (when `create` is false) keep the
    /// policy and the files already created. [`FileGrantReason::ParentMissing`]
    /// does too, so the host can create that one directory and retry.
    /// [`FileGrantReason::ParentNotDirectory`] and other errors remove
    /// files this builder created.
    pub fn try_write_file(self, path: &Path, create: bool) -> FileGrantAttempt {
        self.try_one_file(path, FileMode::Write { create })
    }

    /// Read-only grant for one existing regular file.
    ///
    /// Does not create a missing file. Does not walk the parent and does
    /// not grant it. The same ancestor execute rule as
    /// [`Self::with_write_file`] applies on Linux. Landlock has no access
    /// right that walks a directory without that execute.
    pub fn with_read_file(self, path: &Path) -> Result<Self, KernelError> {
        self.try_read_file(path).strict()
    }

    /// [`Self::with_read_file`] that keeps the policy when the file is
    /// missing, a symlink, or a reserved device name.
    pub fn try_read_file(self, path: &Path) -> FileGrantAttempt {
        self.try_one_file(path, FileMode::Read)
    }

    /// Let the child create regular files directly in `dir`.
    ///
    /// The directory is not a read-write root and is not dest-deny
    /// walked. Subdirectories are not granted, so `sessions` cannot be
    /// created and files already inside it are not opened. Existing
    /// siblings such as `notes.txt` are not granted. `prefix` limits
    /// the name on macOS (`auth` allows `auth.json` and not
    /// `notes.txt`). On Windows, `None` allows any new file name in
    /// that directory and still does not open files that were already
    /// there. A Windows prefix returns [`FileGrantReason::Unsupported`]
    /// and does not grant the directory. The Windows sentence is
    /// `a directory ACE cannot limit a new file name, and granting the directory would allow every new name`.
    /// Linux returns [`FileGrantReason::Unsupported`] because a Landlock
    /// path-beneath rule cannot grant one new name without also granting
    /// the files beneath that directory. Those sentences are not
    /// [`FileGrantReason`]'s [`Display`](std::fmt::Display). Hosts match
    /// the enum.
    ///
    /// A missing directory is [`FileGrantReason::ParentMissing`] except
    /// on Linux, where every create-files call is unsupported. This
    /// call does not create the directory.
    pub fn with_create_files(self, dir: &Path, prefix: Option<&str>) -> Result<Self, KernelError> {
        self.try_create_files(dir, prefix).strict()
    }

    /// [`Self::with_create_files`] that keeps earlier files when the
    /// directory is missing or this kernel cannot express the grant.
    pub fn try_create_files(self, dir: &Path, prefix: Option<&str>) -> FileGrantAttempt {
        self.try_add_create_files(dir, prefix)
    }

    fn try_one_file(mut self, path: &Path, mode: FileMode) -> FileGrantAttempt {
        match self.grant_one_file(path, mode) {
            Ok(GrantAdd::Added) => FileGrantAttempt::Granted(self),
            Ok(GrantAdd::Skip(reason)) => FileGrantAttempt::Skipped {
                policy: self,
                path: path.to_path_buf(),
                reason,
            },
            Err(err) => {
                self.rollback_created();
                FileGrantAttempt::Failed(err)
            }
        }
    }

    fn try_add_create_files(self, dir: &Path, prefix: Option<&str>) -> FileGrantAttempt {
        #[cfg(target_os = "linux")]
        {
            let _ = prefix;
            linux_create_files_unsupported(self, dir)
        }
        #[cfg(windows)]
        if self.windows_backend() == crate::WindowsBackend::Wslc {
            let _ = prefix;
            return FileGrantAttempt::Skipped {
                policy: self,
                path: dir.to_path_buf(),
                reason: FileGrantReason::Unsupported,
            };
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut policy = self;
            match policy.add_create_files(dir, prefix) {
                Ok(CreateFilesAdd::Added) => FileGrantAttempt::Granted(policy),
                #[cfg(windows)]
                Ok(CreateFilesAdd::PrefixUnsupported) => FileGrantAttempt::Skipped {
                    policy,
                    path: dir.to_path_buf(),
                    reason: FileGrantReason::Unsupported,
                },
                Err(err) => match err {
                    KernelError::FileGrant {
                        reason: FileGrantReason::ParentMissing,
                        path,
                    } => FileGrantAttempt::Skipped {
                        policy,
                        path,
                        reason: FileGrantReason::ParentMissing,
                    },
                    err => {
                        policy.rollback_created();
                        FileGrantAttempt::Failed(err)
                    }
                },
            }
        }
    }

    fn grant_one_file(&mut self, path: &Path, mode: FileMode) -> Result<GrantAdd, KernelError> {
        if crate::deny::is_reserved_grant_device(path) {
            return Ok(GrantAdd::Skip(FileGrantReason::ReservedDevice));
        }
        require_grant_file_name(path)?;
        if let Err(err) = require_grant_parent_dir(path) {
            if let KernelError::FileGrant {
                reason: FileGrantReason::ParentMissing,
                ..
            } = err
            {
                return Ok(GrantAdd::Skip(FileGrantReason::ParentMissing));
            }
            return Err(err);
        }
        let create = match mode {
            FileMode::Write { create } => create,
            FileMode::Read => false,
        };
        match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                Ok(GrantAdd::Skip(FileGrantReason::Symlink))
            }
            Ok(meta) if !meta.is_file() => Err(file_grant(path, FileGrantReason::NotRegular)),
            Ok(_) => {
                self.push_file_grant(path, mode.access())?;
                Ok(GrantAdd::Added)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound && !create => {
                Ok(GrantAdd::Skip(FileGrantReason::Missing))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                match create_empty_grant_file(path)? {
                    Some(created) => {
                        let granted = self.push_file_grant(path, mode.access());
                        if granted.is_err() {
                            remove_created(&created);
                            return granted.map(|_| GrantAdd::Added);
                        }
                        self.created.push(created);
                        Ok(GrantAdd::Added)
                    }
                    None => match std::fs::symlink_metadata(path) {
                        Ok(meta) if meta.file_type().is_symlink() => {
                            Ok(GrantAdd::Skip(FileGrantReason::Symlink))
                        }
                        Ok(meta) if meta.is_file() => {
                            self.push_file_grant(path, mode.access())?;
                            Ok(GrantAdd::Added)
                        }
                        _ => Err(file_grant(path, FileGrantReason::NotRegular)),
                    },
                }
            }
            Err(err) => Err(KernelError::Root(format!("{}: {err}", path.display()))),
        }
    }

    fn push_file_grant(&mut self, path: &Path, access: KernelAccess) -> Result<(), KernelError> {
        let resolved = std::fs::canonicalize(path)
            .map_err(|err| KernelError::Root(format!("{}: {err}", path.display())))?;
        if is_fs_root(&resolved) || is_drive_root(&resolved) {
            return Err(KernelError::FsRoot(resolved));
        }
        let resolved_meta = std::fs::symlink_metadata(&resolved)
            .map_err(|err| KernelError::Root(format!("{}: {err}", resolved.display())))?;
        if resolved_meta.file_type().is_symlink() || !resolved_meta.is_file() {
            return Err(file_grant(path, FileGrantReason::NotRegular));
        }
        self.dest_denies.retain(|deny| {
            !same_existing_path(&deny.path, path) && !same_existing_path(&deny.path, &resolved)
        });
        #[cfg(windows)]
        {
            record_file_traverse(&mut self.traverse_dirs, &resolved);
            if path != resolved.as_path() {
                record_file_traverse(&mut self.traverse_dirs, path);
            }
        }
        push_grant(&mut self.grants, resolved, access);
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    fn add_create_files(
        &mut self,
        dir: &Path,
        prefix: Option<&str>,
    ) -> Result<CreateFilesAdd, KernelError> {
        if let Some(prefix) = prefix
            && (prefix.is_empty()
                || prefix.contains('/')
                || prefix.contains('\\')
                || prefix.contains('\0')
                || prefix == "."
                || prefix == "..")
        {
            return Err(KernelError::Apply(format!(
                "create-files prefix is not a single name: {prefix} ({})",
                dir.display()
            )));
        }
        // The reported path is the directory. A synthetic child would
        // make the host create `dir/name` when it retries.
        if let Err(err) = require_grant_parent_dir(&dir.join("name")) {
            return Err(match err {
                KernelError::FileGrant { reason, .. } => file_grant(dir, reason),
                other => other,
            });
        }
        let resolved = std::fs::canonicalize(dir)
            .map_err(|err| KernelError::Root(format!("{}: {err}", dir.display())))?;
        if is_fs_root(&resolved) || is_drive_root(&resolved) {
            return Err(KernelError::FsRoot(resolved));
        }
        let meta = std::fs::symlink_metadata(&resolved)
            .map_err(|err| KernelError::Root(format!("{}: {err}", resolved.display())))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(file_grant(dir, FileGrantReason::ParentNotDirectory));
        }
        // A Windows prefix cannot be an ACE condition. Returning here,
        // before traverse and before the stored-prefix check, leaves a
        // `None` grant in place and does not roll back files this
        // builder created.
        #[cfg(windows)]
        if prefix.is_some() {
            debug_assert!(windows_create_files_prefix_limit().contains("directory ACE"));
            return Ok(CreateFilesAdd::PrefixUnsupported);
        }
        if let Some(existing) = self
            .create_files
            .iter()
            .find(|grant| grant.directory == resolved)
        {
            if existing.prefix.as_deref() == prefix {
                return Ok(CreateFilesAdd::Added);
            }
            return Err(KernelError::Apply(format!(
                "create-files prefix does not match the prefix already set for {}",
                resolved.display()
            )));
        }
        #[cfg(windows)]
        {
            record_file_traverse(&mut self.traverse_dirs, &resolved.join("name"));
            if dir != resolved.as_path() {
                record_file_traverse(&mut self.traverse_dirs, &dir.join("name"));
            }
        }
        self.create_files.push(CreateFiles {
            directory: resolved,
            prefix: prefix.map(str::to_string),
        });
        Ok(CreateFilesAdd::Added)
    }

    fn rollback_created(&mut self) {
        for created in self.created.drain(..) {
            remove_created(&created);
        }
    }

    /// Fail closed when Linux dest-deny remount is skipped.
    ///
    /// Default `run_child` still starts the child and returns
    /// [`KernelApply::RemountSkipped`]. `workpen run` uses this so a
    /// child that can open in-tree secrets is not started.
    #[must_use]
    pub fn with_require_dest_hide(mut self) -> Self {
        self.require_dest_hide = true;
        self
    }

    #[cfg(unix)]
    fn require_spawn(&self, applied: KernelApply) -> Result<KernelApply, KernelError> {
        if self.require_dest_hide {
            require_dest_hide(applied)
        } else {
            require_applied(applied)
        }
    }

    /// Add host dest-deny paths. Existing files are classified (glob or
    /// hardlink). Missing paths are still recorded as [`DestDenyKind::DenyGlob`].
    pub fn with_dest_deny_paths(
        mut self,
        paths: impl IntoIterator<Item = impl AsRef<Path>>,
    ) -> Self {
        for path in paths {
            push_dest_deny(
                &mut self.dest_denies,
                dest_deny_from_path(path.as_ref(), &self.deny_policy),
            );
        }
        self
    }

    /// True when the policy asked the kernel backend to block sockets.
    ///
    /// Unix `run_child` passes this to nono `block_network()` and
    /// `block_dns()`. On Linux the child also gets the seccomp network
    /// baseline: UDP, raw sockets, non-Unix families, and `io_uring_setup`
    /// are denied, and `AF_UNIX` stays allowed. When this
    /// flag is set, Windows `run_child` wraps the command in a helper PE
    /// and an AppContainer with no network capabilities. Those blocked
    /// calls share one profile and one dynamic WFP session in this
    /// process. Fail closed if the AppContainer cannot be created.
    /// WFP `ERROR_ACCESS_DENIED` (win32 5) is skipped: package filters
    /// need an elevated token. The child still starts with AppContainer
    /// network deny. `with_network(false)` does not create that blocked
    /// profile. Open `run_child` uses the network-open re-exec container
    /// instead: no helper, and the internet client capability.
    pub fn network_blocked(&self) -> bool {
        self.network_blocked
    }

    /// Apply Landlock/Seatbelt for this process. Irreversible. Not for tests.
    ///
    /// Uses `SignalMode::AllowAll` so a jailed parent can still signal children.
    /// Windows cannot retoken the current process; this stays
    /// [`KernelApply::UserspaceOnly`].
    pub fn apply(&self) -> Result<KernelApply, KernelError> {
        if !kernel_supported() {
            return Ok(KernelApply::UserspaceOnly);
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let caps = self.to_capability_set(nono::SignalMode::AllowAll)?;
            apply_kernel_caps(&caps)?;
            Ok(KernelApply::Applied)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            Ok(KernelApply::UserspaceOnly)
        }
    }

    /// Install Landlock/Seatbelt in the child `pre_exec` hook.
    ///
    /// Dest-denies `cmd` argv first ([`Self::dest_deny_command`]), same
    /// rules as [`Self::run_child`]. Builds the capability set in the
    /// parent (allocation is not safe after fork). Uses
    /// `SignalMode::Isolated` so the child cannot signal the parent.
    /// A one-file grant that installs the ancestor ruleset uses that
    /// same mode. When the kernel has no Landlock signal scope, the
    /// pre-exec hook returns [`KernelError::Apply`] and does not start
    /// the child. The error text is `signal scope needs Landlock ABI
    /// V6, which this kernel does not provide`.
    /// Does not jail this process. Windows has no `pre_exec`; this stays
    /// [`KernelApply::UserspaceOnly`]. Use [`Self::run_child`] to jail a child.
    ///
    /// On Linux, dest-deny remount skip is [`KernelApply::RemountSkipped`]
    /// when dest-deny paths exist and a private mount ns cannot be
    /// entered. Extra-root dests still fail-closed. If the parent probe
    /// returned [`KernelApply::Applied`], the child fail-closes when
    /// enter fails.
    ///
    /// The hook forks a reaper. After the host waits for the spawned
    /// child, call [`Self::finish_pre_exec`] on this same thread. A miss
    /// is [`KernelError::Descendants`], not the child status. Call
    /// [`Self::discard_pre_exec`] when spawn fails or the host does not
    /// wait. [`Self::run_child`] waits and finishes itself.
    ///
    /// The report is one pipe per thread, not per policy value. A second
    /// `apply_pre_exec` on this thread drops an unread report. A wait
    /// that resumes on another thread, including after `.await`, must
    /// use [`Self::apply_pre_exec_report`] instead. [`Self::finish_pre_exec`]
    /// on that other thread is [`KernelError::Descendants`] even when
    /// the command had no grandchildren.
    pub fn apply_pre_exec(&self, cmd: &mut Command) -> Result<KernelApply, KernelError> {
        let (applied, report) = self.apply_pre_exec_dests(cmd, Vec::new())?;
        report.stash();
        Ok(applied)
    }

    /// Same hook as [`Self::apply_pre_exec`]. The [`PreExecReport`] owns
    /// the reaper pipe and is `Send`.
    ///
    /// Move the report with the child. [`PreExecReport::finish`] reads
    /// it on whichever thread resumed. [`PreExecReport::discard`] and
    /// `Drop` close the pipe. This does not store a thread-local, and it
    /// does not drop a report the host still holds.
    pub fn apply_pre_exec_report(
        &self,
        cmd: &mut Command,
    ) -> Result<(KernelApply, PreExecReport), KernelError> {
        self.apply_pre_exec_dests(cmd, Vec::new())
    }

    /// Read the descendant report for a child spawned after
    /// [`Self::apply_pre_exec`] on this same thread.
    ///
    /// Call this once, after the host's own wait. `Ok(status)` means the
    /// reaper tracked every descendant. [`KernelError::Descendants`]
    /// means it did not: the report was a miss, the pipe was missing, or
    /// the reaper wrote nothing. That includes calling this on a
    /// different thread from [`Self::apply_pre_exec`]. Use
    /// [`PreExecReport::finish`] to read a report that moved. Pass
    /// `timed_out: true` when the host's deadline already fired. The
    /// deadline wins and this returns `Ok(status)`, same as
    /// [`Self::run_child_timeout`].
    ///
    /// Closes the report pipe. Leaving it unread holds that pipe until
    /// the next [`Self::apply_pre_exec`] on this thread.
    pub fn finish_pre_exec(
        &self,
        status: ExitStatus,
        timed_out: bool,
    ) -> Result<ExitStatus, KernelError> {
        let _ = self;
        #[cfg(unix)]
        {
            finish_reap(status, timed_out).map(|(status, _)| status)
        }
        #[cfg(not(unix))]
        {
            let _ = timed_out;
            Ok(status)
        }
    }

    /// Drop the thread-local descendant report without reading it.
    ///
    /// Use this when [`Self::apply_pre_exec`] succeeded but the host did
    /// not wait (spawn failed, or the host gave up). The next
    /// `apply_pre_exec` also drops an unread pipe. A later
    /// [`Self::finish_pre_exec`] on this thread then has no report.
    /// [`PreExecReport::discard`] is the same close for a report the
    /// host holds.
    pub fn discard_pre_exec(&self) {
        let _ = self;
        #[cfg(unix)]
        reaper::discard_report();
    }

    fn apply_pre_exec_dests(
        &self,
        cmd: &mut Command,
        extra_dests: Vec<PathBuf>,
    ) -> Result<(KernelApply, PreExecReport), KernelError> {
        self.dest_deny_command(cmd)?;
        if !kernel_supported() {
            return Ok((KernelApply::UserspaceOnly, PreExecReport::unarmed()));
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let caps = self.to_capability_set(nono::SignalMode::Isolated)?;
            let mut dests: Vec<PathBuf> = self.dest_denies.iter().map(|d| d.path.clone()).collect();
            dests.extend(extra_dests);
            let workspace = self
                .grant_workspace()
                .map(Path::to_path_buf)
                .unwrap_or_default();
            #[cfg(target_os = "linux")]
            let remount = linux::remount_status(&dests, &workspace)?;
            #[cfg(not(target_os = "linux"))]
            let remount = KernelApply::Applied;
            #[cfg(target_os = "linux")]
            let require_remount = remount == KernelApply::Applied;
            #[cfg(target_os = "linux")]
            let write_denies = self.write_denies.clone();
            #[cfg(target_os = "linux")]
            let writes: Vec<PathBuf> = self
                .grants()
                .iter()
                .filter(|grant| grant.access == KernelAccess::ReadWrite)
                .map(|grant| grant.path.clone())
                .collect();
            #[cfg(target_os = "linux")]
            let (secret_sock, secrets) =
                linux_secret::prepare(&dests, self.deny_policy.globs(), &writes).map_err(
                    |err| {
                        KernelError::Apply(format!(
                            "dest-deny open filter: {err}; child was not started"
                        ))
                    },
                )?;
            // Safety: the set and dest list are built in the parent; the hook
            // only applies them and maps failure to io::Error.
            // The write fd is captured by value. The parent keeps the
            // `OwnedFd`. `fork` gives the child its own copy.
            let report = reaper::open_report();
            let report_fd = report.write_raw();
            let expected_comm = reaper::expected_comm_bytes(cmd.get_program());
            unsafe {
                use std::os::unix::process::CommandExt;
                cmd.pre_exec(move || {
                    // Mark inherited descriptors before the reaper fork so a
                    // soft limit that cannot be covered fails spawn here.
                    reaper::cloexec_inherited_fds()?;
                    reaper::supervise_or_continue(report_fd, expected_comm)?;
                    #[cfg(target_os = "linux")]
                    linux::apply_namespace_mounts(
                        &dests,
                        &write_denies,
                        &writes,
                        &workspace,
                        require_remount,
                    )?;
                    #[cfg(not(target_os = "linux"))]
                    let _ = (&dests, &workspace);
                    apply_child_hardening()?;
                    apply_kernel_caps(&caps)
                        .map_err(|err| std::io::Error::other(err.to_string()))?;
                    // After Landlock. A parent-opened fd would skip that
                    // ruleset, so the supervisor only allows the child's
                    // own open to continue.
                    #[cfg(target_os = "linux")]
                    linux_secret::install_and_send(secret_sock)?;
                    Ok(())
                });
            }
            #[cfg(target_os = "linux")]
            {
                Ok((remount, PreExecReport::from_pipe(report, secrets)))
            }
            #[cfg(not(target_os = "linux"))]
            {
                Ok((remount, PreExecReport::from_pipe(report)))
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = extra_dests;
            Ok((KernelApply::UserspaceOnly, PreExecReport::unarmed()))
        }
    }

    #[cfg(target_os = "linux")]
    fn occupy_and_hook(
        &self,
        cmd: &mut Command,
    ) -> Result<(KernelApply, linux::OccupiedDests), KernelError> {
        let occupy = linux::occupy_missing(&self.occupy_roots(), self.deny_policy.globs())
            .map_err(|e| KernelError::Apply(e.to_string()))?;
        let extra = occupy.paths().to_vec();
        let (applied, report) = self.apply_pre_exec_dests(cmd, extra)?;
        report.stash();
        let applied = self
            .require_spawn(applied)
            .inspect_err(|_| reaper::discard_report())?;
        Ok((applied, occupy))
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    fn hook_ready(&self, cmd: &mut Command) -> Result<KernelApply, KernelError> {
        let applied = self.apply_pre_exec(cmd)?;
        self.require_spawn(applied)
            .inspect_err(|_| reaper::discard_report())
    }

    #[cfg(target_os = "linux")]
    fn occupy_roots(&self) -> Vec<PathBuf> {
        self.grants
            .iter()
            .filter(|g| g.access == KernelAccess::ReadWrite && !is_system_temp_root(&g.path))
            .map(|g| g.path.clone())
            .collect()
    }

    /// Spawn `cmd` into a long-lived Windows jail.
    ///
    /// Read and read-write roots come from this policy.
    /// [`process_jail`] adds `SystemRoot` and `ProgramFiles` as read
    /// roots and refuses filesystem root and the user home as a
    /// read-write root. [`Self::with_read_root`] refuses those too.
    ///
    /// The call follows [`Self::network_blocked`]. A blocked policy
    /// uses an AppContainer with no internet client capability and no
    /// loopback exemption, so a connect to a public address fails.
    /// `with_network(false)` keeps outbound network open: the container
    /// has the internet client capability and this function does not
    /// add a WFP BLOCK. [`Self::run_child`] with the network left open
    /// uses this same container, so a read outside the granted roots
    /// fails. `network_blocked` still uses the blocked container, which
    /// has no network capability.
    ///
    /// When `.ssh`, `.aws`, `.gnupg`, `.azure`, `.config\gh`, `.docker`,
    /// or `.kube` exist under the user profile, they get a package-SID
    /// deny. The deny is not Everyone. Missing directories are skipped.
    /// The profile is not walked.
    ///
    /// The AppContainer is created once in this process and reused.
    /// [`reexec_profile_creates`] counts that create. The profile name is
    /// per Windows user, so a second process derives the same container.
    /// It lives until this process exits. [`KernelApply::Applied`] means the
    /// container is active. It does not mean WFP ran. A denied open of
    /// `\BaseNamedObjects` skips that ACE and is not printed.
    ///
    /// Unix returns [`KernelError::Apply`] and does not start `cmd`.
    /// Windows does the same when the container cannot be created.
    /// A backend other than [`crate::WindowsBackend::Token`] returns
    /// [`KernelError::WindowsBackend`] and does not write a journal.
    /// Outbound TCP to a public address is not proof that the child can
    /// connect to `127.0.0.1`. The package is on the loopback exemption
    /// list for this process. `ping.exe` is refused before it starts.
    pub fn spawn_reexec(&self, cmd: Command) -> Result<(KernelApply, ExitStatus), KernelError> {
        self.spawn_reexec_dispatch(cmd, ReexecIo::Inherit, None)
            .map(|(applied, status, _, _)| (applied, status))
    }

    /// [`Self::spawn_reexec`] with stdout and stderr collected.
    pub fn spawn_reexec_output(
        &self,
        cmd: Command,
    ) -> Result<(KernelApply, std::process::Output), KernelError> {
        self.spawn_reexec_dispatch(cmd, ReexecIo::Collect, None)
            .and_then(|(applied, status, output, _)| {
                output.map(|output| (applied, output)).ok_or_else(|| {
                    KernelError::Apply(format!(
                        "re-exec child produced no output (status {status})"
                    ))
                })
            })
    }

    /// [`Self::spawn_reexec`] with a deadline.
    ///
    /// The child is killed when `timeout` elapses and this returns
    /// [`KernelError::Timeout`]. Unix still returns [`KernelError::Apply`]
    /// and does not start `cmd`.
    pub fn spawn_reexec_timeout(
        &self,
        cmd: Command,
        timeout: Duration,
    ) -> Result<(KernelApply, ExitStatus), KernelError> {
        let (applied, status, _, timed_out) =
            self.spawn_reexec_dispatch(cmd, ReexecIo::Inherit, Some(timeout))?;
        if timed_out {
            return Err(KernelError::Timeout);
        }
        Ok((applied, status))
    }

    /// [`Self::spawn_reexec_output`] with a deadline.
    ///
    /// Returns `(applied, output, timed_out)`. When `timed_out` is true,
    /// `output` still holds the stdout and stderr drained before the
    /// child was killed. [`KernelError::Timeout`] stays on
    /// [`Self::spawn_reexec_timeout`]. Unix returns [`KernelError::Apply`]
    /// and does not start `cmd`.
    pub fn spawn_reexec_timeout_output(
        &self,
        cmd: Command,
        timeout: Duration,
    ) -> Result<(KernelApply, std::process::Output, bool), KernelError> {
        let (applied, status, output, timed_out) =
            self.spawn_reexec_dispatch(cmd, ReexecIo::Collect, Some(timeout))?;
        let output = output.unwrap_or_else(|| std::process::Output {
            status,
            stdout: Vec::new(),
            stderr: Vec::new(),
        });
        Ok((applied, output, timed_out))
    }

    /// [`Self::spawn_reexec`] copying stdout and stderr to this process
    /// as they arrive. Unix returns [`KernelError::Apply`].
    pub fn spawn_reexec_forward(
        &self,
        cmd: Command,
    ) -> Result<(KernelApply, ExitStatus), KernelError> {
        self.spawn_reexec_dispatch(cmd, ReexecIo::Forward, None)
            .map(|(applied, status, _, _)| (applied, status))
    }

    /// [`Self::spawn_reexec_forward`] with a deadline.
    ///
    /// Returns `(applied, status, timed_out)`. [`KernelError::Timeout`]
    /// stays on [`Self::spawn_reexec_timeout`]. Unix returns
    /// [`KernelError::Apply`].
    pub fn spawn_reexec_timeout_forward(
        &self,
        cmd: Command,
        timeout: Duration,
    ) -> Result<(KernelApply, ExitStatus, bool), KernelError> {
        self.spawn_reexec_dispatch(cmd, ReexecIo::Forward, Some(timeout))
            .map(|(applied, status, _, timed_out)| (applied, status, timed_out))
    }

    fn spawn_reexec_dispatch(
        &self,
        cmd: Command,
        io: ReexecIo,
        timeout: Option<Duration>,
    ) -> Result<(KernelApply, ExitStatus, Option<std::process::Output>, bool), KernelError> {
        self.dest_deny_command(&cmd)?;
        #[cfg(windows)]
        {
            if let Some(detail) = windows_backend_reexec_error(self.windows_backend) {
                return Err(KernelError::WindowsBackend(detail.into()));
            }
            if !kernel_supported() {
                return Err(KernelError::Apply(
                    "write-restricted token is not available".into(),
                ));
            }
            let mut cmd = cmd;
            scrub_child_command(&mut cmd);
            return match (io, timeout) {
                (ReexecIo::Inherit, None) => windows::spawn_reexec(self, &mut cmd)
                    .map(|(applied, status)| (applied, status, None, false)),
                (ReexecIo::Inherit, Some(limit)) => {
                    windows::spawn_reexec_timeout(self, &mut cmd, limit)
                        .map(|(applied, status)| (applied, status, None, false))
                }
                (ReexecIo::Collect, None) => windows::spawn_reexec_output(self, &mut cmd)
                    .map(|(applied, output)| (applied, output.status, Some(output), false)),
                (ReexecIo::Collect, Some(limit)) => windows::spawn_reexec_timeout_output(
                    self, &mut cmd, limit,
                )
                .map(|(applied, output, timed_out)| {
                    (applied, output.status, Some(output), timed_out)
                }),
                (ReexecIo::Forward, limit) => windows::spawn_reexec_forward(self, &mut cmd, limit)
                    .map(|(applied, status, timed_out)| (applied, status, None, timed_out)),
            };
        }
        #[cfg(not(windows))]
        {
            let _ = (cmd, io, timeout);
            Err(KernelError::Apply(
                "long-lived re-exec jail is Windows-only; child was not started".into(),
            ))
        }
    }

    #[cfg(unix)]
    fn begin_unix(
        &self,
        cmd: &mut Command,
        timeout: Option<Duration>,
        io: UnixDockerIo,
    ) -> Result<UnixStart, KernelError> {
        if self.windows_backend == crate::WindowsBackend::Docker {
            return Ok(UnixStart::Docker(run_unix_docker(self, cmd, timeout, io)?));
        }
        let mut policy = self.clone();
        let temp = attach_private_temp(&mut policy, cmd)?;
        let inodes = DestInodeHide::seatbelt(&policy)?;
        Ok(UnixStart::Seatbelt(Box::new(UnixHold {
            policy,
            _temp: temp,
            _inodes: inodes,
        })))
    }

    /// Spawn `cmd` under the kernel jail and wait for it.
    ///
    /// Dest-denies the `Command` program plus args with
    /// [`crate::check_command_argv`] (same rules as `workpen run`)
    /// before spawn. Invalid `-EncodedCommand` is
    /// [`crate::DestDenyError::EncodedCommand`] via
    /// [`KernelError::DestDeny`]. The child is not started.
    ///
    /// Unix installs `pre_exec` then `status` and ignores
    /// [`Self::windows_backend`]. Windows [`crate::WindowsBackend::None`]
    /// (the default) spawns after dest-deny and child-env scrub and
    /// returns [`KernelApply::UserspaceOnly`]. It does not write an ACL
    /// journal and does not refuse because the token probe failed.
    /// The `workpen` CLI refuses omitted-backend [`crate::WindowsBackend::None`] on Windows before spawn, and this method still starts the child and returns [`KernelApply::UserspaceOnly`].
    /// [`crate::WindowsBackend::Token`] creates a write-restricted token
    /// and `CreateProcessAsUserW`. When [`Self::network_blocked`] is set,
    /// that path also wraps the command through a unique helper PE in an
    /// AppContainer and a package-SID WFP BLOCK when the token can add
    /// filters. WFP win32 5 is skipped (needs admin). If AppContainer or
    /// the token cannot apply, this returns [`KernelError::Apply`] and
    /// does not start the child. `Mxc` starts a process container when
    /// feature `mxc` is on. `Wslc` starts the guest when feature `wslc`
    /// is on and the program is not a Windows path. Without that feature
    /// it returns `wslc backend is not compiled` and does not start the
    /// child. `Docker` starts a container only after argv policy succeeds and
    /// the local CLI, daemon, and image are confirmed. A test hook can
    /// skip that probe or force it down. `--pull never` does not
    /// download an image. Docker does not hide a secret file inside a
    /// read-write mount. A later read-only mount covers that name, or
    /// the child is not started. It is not the default backend.
    ///
    /// Windows token and userspace spawn inherit parent stdio, or grant
    /// NUL so a console child does not block on a null handle. `Mxc`
    /// writes those captured bytes when the child exits, and does not
    /// inherit the console live. [`Command`]
    /// [`std::process::Stdio::piped`] is not readable after this wait.
    /// Hosts that need the bytes as a value still use
    /// [`Self::run_child_output`].
    ///
    /// Blocking wait has no host-visible kill; use
    /// [`Self::run_child_timeout`].
    pub fn run_child(&self, cmd: Command) -> Result<(KernelApply, ExitStatus), KernelError> {
        self.dest_deny_command(&cmd)?;
        #[cfg(unix)]
        {
            if !kernel_supported() {
                return Err(KernelError::Apply(
                    "kernel jail is not available; child was not started".into(),
                ));
            }
            use std::os::unix::process::CommandExt;

            let mut cmd = cmd;
            scrub_child_command(&mut cmd);
            let start = self.begin_unix(&mut cmd, None, UnixDockerIo::Inherit)?;
            let hold = match start {
                UnixStart::Docker((applied, status, _, timed_out)) => {
                    if timed_out {
                        return Err(KernelError::Timeout);
                    }
                    return Ok((applied, status));
                }
                UnixStart::Seatbelt(hold) => hold,
            };
            #[cfg(target_os = "linux")]
            let (applied, _occupy) = hold.policy.occupy_and_hook(&mut cmd)?;
            #[cfg(not(target_os = "linux"))]
            let applied = hold.policy.hook_ready(&mut cmd)?;
            cmd.process_group(0);
            let mut child = spawn_jailed(&mut cmd)?;
            let (status, _) = reap_process_group(&mut child, None)?;
            Ok((applied, status))
        }
        #[cfg(windows)]
        {
            let mut cmd = cmd;
            dispatch_windows_child(self, &mut cmd, None, WindowsChildIo::Inherit).map(
                |(applied, status, output, _)| {
                    // MXC returns the child's bytes. Token inherit is None
                    // and already inherited the console.
                    if let Some(output) = output.as_ref() {
                        write_captured_stdio(output);
                    }
                    (applied, status)
                },
            )
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = cmd;
            Err(KernelError::Apply(
                "no kernel backend on this platform".into(),
            ))
        }
    }

    /// Spawn `cmd` under the kernel jail and collect stdout/stderr.
    ///
    /// Same dest-deny and fail-closed setup as [`Self::run_child`].
    /// Windows creates anonymous pipes. Unix inherits stdin and pipes
    /// stdout/stderr (`Command::output` would close stdin).
    pub fn run_child_output(
        &self,
        cmd: Command,
    ) -> Result<(KernelApply, std::process::Output), KernelError> {
        self.dest_deny_command(&cmd)?;
        #[cfg(unix)]
        {
            if !kernel_supported() {
                return Err(KernelError::Apply(
                    "kernel jail is not available; child was not started".into(),
                ));
            }
            use std::os::unix::process::CommandExt;

            let mut cmd = cmd;
            scrub_child_command(&mut cmd);
            let start = self.begin_unix(&mut cmd, None, UnixDockerIo::Collect)?;
            let hold = match start {
                UnixStart::Docker((applied, status, output, _)) => {
                    return Ok((
                        applied,
                        output.unwrap_or(std::process::Output {
                            status,
                            stdout: Vec::new(),
                            stderr: Vec::new(),
                        }),
                    ));
                }
                UnixStart::Seatbelt(hold) => hold,
            };
            #[cfg(target_os = "linux")]
            let (applied, _occupy) = hold.policy.occupy_and_hook(&mut cmd)?;
            #[cfg(not(target_os = "linux"))]
            let applied = hold.policy.hook_ready(&mut cmd)?;
            cmd.stdin(std::process::Stdio::inherit());
            cmd.stdout(std::process::Stdio::piped());
            cmd.stderr(std::process::Stdio::piped());
            cmd.process_group(0);
            let mut child = spawn_jailed(&mut cmd)?;
            let stdout = child.stdout.take().map(drain_pipe);
            let stderr = child.stderr.take().map(drain_pipe);
            let (status, _) = reap_process_group(&mut child, None)?;
            let output = std::process::Output {
                status,
                stdout: join_drain(stdout),
                stderr: join_drain(stderr),
            };
            Ok((applied, output))
        }
        #[cfg(windows)]
        {
            let mut cmd = cmd;
            dispatch_windows_child(self, &mut cmd, None, WindowsChildIo::Collect).map(
                |(applied, status, output, _)| {
                    (
                        applied,
                        output.unwrap_or(std::process::Output {
                            status,
                            stdout: Vec::new(),
                            stderr: Vec::new(),
                        }),
                    )
                },
            )
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = cmd;
            Err(KernelError::Apply(
                "no kernel backend on this platform".into(),
            ))
        }
    }

    /// Same as [`Self::run_child_output`] with a deadline.
    ///
    /// Stdout and stderr are drained while waiting so a chatty child
    /// cannot fill the pipe and block until this deadline.
    ///
    /// Returns `(applied, output, timed_out)`. When `timed_out` is true,
    /// `output` still holds drained stdout/stderr. [`KernelError::Timeout`]
    /// stays a unit variant on [`Self::run_child_timeout`].
    pub fn run_child_timeout_output(
        &self,
        cmd: Command,
        timeout: Duration,
    ) -> Result<(KernelApply, std::process::Output, bool), KernelError> {
        self.dest_deny_command(&cmd)?;
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;

            if !kernel_supported() {
                return Err(KernelError::Apply(
                    "kernel jail is not available; child was not started".into(),
                ));
            }
            let mut cmd = cmd;
            scrub_child_command(&mut cmd);
            let start = self.begin_unix(&mut cmd, Some(timeout), UnixDockerIo::Collect)?;
            let hold = match start {
                UnixStart::Docker((applied, status, output, timed_out)) => {
                    return Ok((
                        applied,
                        output.unwrap_or(std::process::Output {
                            status,
                            stdout: Vec::new(),
                            stderr: Vec::new(),
                        }),
                        timed_out,
                    ));
                }
                UnixStart::Seatbelt(hold) => hold,
            };
            #[cfg(target_os = "linux")]
            let (applied, _occupy) = hold.policy.occupy_and_hook(&mut cmd)?;
            #[cfg(not(target_os = "linux"))]
            let applied = hold.policy.hook_ready(&mut cmd)?;
            cmd.stdout(std::process::Stdio::piped());
            cmd.stderr(std::process::Stdio::piped());
            cmd.process_group(0);
            let child = spawn_jailed_deadline(&mut cmd, Some(timeout))?;
            let (output, timed_out) = wait_child_timeout_output(child, timeout)?;
            Ok((applied, output, timed_out))
        }
        #[cfg(windows)]
        {
            let mut cmd = cmd;
            dispatch_windows_child(self, &mut cmd, Some(timeout), WindowsChildIo::Collect).map(
                |(applied, status, output, timed_out)| {
                    (
                        applied,
                        output.unwrap_or(std::process::Output {
                            status,
                            stdout: Vec::new(),
                            stderr: Vec::new(),
                        }),
                        timed_out,
                    )
                },
            )
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (cmd, timeout);
            Err(KernelError::Apply(
                "no kernel backend on this platform".into(),
            ))
        }
    }

    /// Spawn `cmd` and copy stdout/stderr to this process as they arrive.
    ///
    /// Unlike [`Self::run_child_output`], this does not buffer the whole
    /// stream in a `Vec`. The CLI uses it so a chatty child cannot grow
    /// parent RSS without bound. Redirects outside `--root` stay parent
    /// writes (Seatbelt/DACL).
    pub fn run_child_forward(
        &self,
        cmd: Command,
    ) -> Result<(KernelApply, ExitStatus), KernelError> {
        self.dest_deny_command(&cmd)?;
        #[cfg(unix)]
        {
            if !kernel_supported() {
                return Err(KernelError::Apply(
                    "kernel jail is not available; child was not started".into(),
                ));
            }
            use std::os::unix::process::CommandExt;

            let mut cmd = cmd;
            scrub_child_command(&mut cmd);
            let start = self.begin_unix(&mut cmd, None, UnixDockerIo::Forward)?;
            let hold = match start {
                UnixStart::Docker((applied, status, _, timed_out)) => {
                    if timed_out {
                        return Err(KernelError::Timeout);
                    }
                    return Ok((applied, status));
                }
                UnixStart::Seatbelt(hold) => hold,
            };
            #[cfg(target_os = "linux")]
            let (applied, _occupy) = hold.policy.occupy_and_hook(&mut cmd)?;
            #[cfg(not(target_os = "linux"))]
            let applied = hold.policy.hook_ready(&mut cmd)?;
            cmd.stdin(std::process::Stdio::inherit());
            cmd.stdout(std::process::Stdio::piped());
            cmd.stderr(std::process::Stdio::piped());
            cmd.process_group(0);
            let mut child = spawn_jailed(&mut cmd)?;
            let stop = forward_stop();
            let stdout = child
                .stdout
                .take()
                .map(|p| copy_pipe(p, std::io::stdout(), Arc::clone(&stop)));
            let stderr = child
                .stderr
                .take()
                .map(|p| copy_pipe(p, std::io::stderr(), Arc::clone(&stop)));
            let (status, _) = reap_process_group(&mut child, None)?;
            join_copy(stdout);
            join_copy(stderr);
            Ok((applied, status))
        }
        #[cfg(windows)]
        {
            let mut cmd = cmd;
            dispatch_windows_child(self, &mut cmd, None, WindowsChildIo::Forward).map(
                |(applied, status, output, _)| {
                    // MXC returns the child's bytes. Token, WSLC, and
                    // Docker forward already copied them and return None.
                    if let Some(output) = output.as_ref() {
                        write_captured_stdio(output);
                    }
                    (applied, status)
                },
            )
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = cmd;
            Err(KernelError::Apply(
                "no kernel backend on this platform".into(),
            ))
        }
    }

    /// Same as [`Self::run_child_forward`] with a deadline.
    ///
    /// Returns `(applied, status, timed_out)`. Bytes are copied to this
    /// process as they arrive. [`KernelError::Timeout`] stays a unit
    /// variant on [`Self::run_child_timeout`].
    pub fn run_child_timeout_forward(
        &self,
        cmd: Command,
        timeout: Duration,
    ) -> Result<(KernelApply, ExitStatus, bool), KernelError> {
        self.dest_deny_command(&cmd)?;
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;

            if !kernel_supported() {
                return Err(KernelError::Apply(
                    "kernel jail is not available; child was not started".into(),
                ));
            }
            let mut cmd = cmd;
            scrub_child_command(&mut cmd);
            let start = self.begin_unix(&mut cmd, Some(timeout), UnixDockerIo::Forward)?;
            let hold = match start {
                UnixStart::Docker((applied, status, _, timed_out)) => {
                    return Ok((applied, status, timed_out));
                }
                UnixStart::Seatbelt(hold) => hold,
            };
            #[cfg(target_os = "linux")]
            let (applied, _occupy) = hold.policy.occupy_and_hook(&mut cmd)?;
            #[cfg(not(target_os = "linux"))]
            let applied = hold.policy.hook_ready(&mut cmd)?;
            cmd.stdin(std::process::Stdio::inherit());
            cmd.stdout(std::process::Stdio::piped());
            cmd.stderr(std::process::Stdio::piped());
            cmd.process_group(0);
            let child = spawn_jailed_deadline(&mut cmd, Some(timeout))?;
            let (status, timed_out) = wait_child_timeout_forward(child, timeout)?;
            Ok((applied, status, timed_out))
        }
        #[cfg(windows)]
        {
            let mut cmd = cmd;
            dispatch_windows_child(self, &mut cmd, Some(timeout), WindowsChildIo::Forward).map(
                |(applied, status, output, timed_out)| {
                    if let Some(output) = output.as_ref() {
                        write_captured_stdio(output);
                    }
                    (applied, status, timed_out)
                },
            )
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (cmd, timeout);
            Err(KernelError::Apply(
                "no kernel backend on this platform".into(),
            ))
        }
    }

    /// Same as [`Self::run_child_forward`] with a PTY for the child.
    ///
    /// Unix only. Windows returns [`KernelError::Apply`]. stdin/stdout/
    /// stderr are the slave. The parent copies the master to this
    /// process. `setsid` is the child's process group (no extra
    /// `process_group(0)`).
    pub fn run_child_forward_pty(
        &self,
        cmd: Command,
    ) -> Result<(KernelApply, ExitStatus), KernelError> {
        self.run_child_pty(cmd, None).map(|(a, s, _)| (a, s))
    }

    /// Same as [`Self::run_child_timeout_forward`] with a PTY.
    pub fn run_child_timeout_forward_pty(
        &self,
        cmd: Command,
        timeout: Duration,
    ) -> Result<(KernelApply, ExitStatus, bool), KernelError> {
        self.run_child_pty(cmd, Some(timeout))
    }

    fn run_child_pty(
        &self,
        cmd: Command,
        timeout: Option<Duration>,
    ) -> Result<(KernelApply, ExitStatus, bool), KernelError> {
        self.dest_deny_command(&cmd)?;
        #[cfg(unix)]
        {
            if !kernel_supported() {
                return Err(KernelError::Apply(
                    "kernel jail is not available; child was not started".into(),
                ));
            }
            let mut cmd = cmd;
            scrub_child_command(&mut cmd);
            let start = self.begin_unix(&mut cmd, timeout, UnixDockerIo::Pty)?;
            let hold = match start {
                UnixStart::Docker((applied, status, _, timed_out)) => {
                    return Ok((applied, status, timed_out));
                }
                UnixStart::Seatbelt(hold) => hold,
            };
            let pty = pty::open_pty().map_err(|e| KernelError::Apply(e.to_string()))?;
            // unshare/Landlock before setsid/TIOCSCTTY. Linux userns
            // after a controlling TTY can stop the child on SIGTTIN.
            #[cfg(target_os = "linux")]
            let (applied, _occupy) = hold.policy.occupy_and_hook(&mut cmd)?;
            #[cfg(not(target_os = "linux"))]
            let applied = hold.policy.hook_ready(&mut cmd)?;
            pty::attach_pty(&mut cmd, pty.slave).map_err(|e| {
                reaper::discard_report();
                KernelError::Apply(e.to_string())
            })?;
            let mut child = spawn_jailed_deadline(&mut cmd, timeout)?;
            // The spawned pid is the reaper. Foreground the command
            // after it becomes a session leader. The child also calls
            // tcsetpgrp; this covers the Linux race the other way.
            #[cfg(unix)]
            if let Some(leader) = reaper::leader_pid(child.id() as libc::pid_t) {
                let _ = unsafe { libc::tcsetpgrp(pty.master.as_raw_fd(), leader) };
            }
            // Command keeps the slave File after spawn. Linux master
            // read does not EOF while that fd stays open in the parent.
            drop(cmd);
            let started = Instant::now();
            let stop = forward_stop();
            // Linux sends SIGHUP when the last PTY master closes. The
            // copy thread can drop its master before wait records the
            // child's exit, which turns a finished `cat` into 129.
            let master_hold = pty.master.try_clone().map_err(|e| {
                reaper::discard_report();
                KernelError::Apply(e.to_string())
            })?;
            let (out_th, master_write) = pty::pump_master(pty.master, &stop).map_err(|e| {
                reaper::discard_report();
                KernelError::Apply(e.to_string())
            })?;
            let _stdin_th = pty::pump_stdin(master_write);
            let (status, mut timed_out) = reap_process_group(&mut child, timeout)?;
            drop(master_hold);
            if let Some(limit) = timeout {
                if finish_copies(&stop, Some(out_th), None, started + limit) {
                    timed_out = true;
                }
            } else {
                join_copy(Some(out_th));
            }
            Ok((applied, status, timed_out))
        }
        #[cfg(windows)]
        {
            #[cfg(feature = "docker")]
            if self.windows_backend == crate::WindowsBackend::Docker {
                windows_docker::docker_child_argv(self, &cmd)?;
                let _ = (cmd, timeout);
                return Err(KernelError::Apply(
                    "tty is not available on Windows; child was not started".into(),
                ));
            }
            if let Some(detail) = windows_backend_run_error(self.windows_backend) {
                return Err(KernelError::WindowsBackend(detail.into()));
            }
            let _ = (cmd, timeout);
            Err(KernelError::Apply(
                "tty is not available on Windows; child was not started".into(),
            ))
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (cmd, timeout);
            Err(KernelError::Apply(
                "tty is not available on this platform; child was not started".into(),
            ))
        }
    }

    /// Spawn `cmd` under the kernel jail and kill it after `timeout`.
    ///
    /// On macOS the deadline is armed again when the pre-exec handshake
    /// arrives, which is before Seatbelt. A startup that never reaches
    /// apply is killed at that limit, and this returns
    /// [`KernelError::Timeout`]. Apply itself may run longer than that
    /// limit. After exec, `timeout` is a new full wait for the command.
    ///
    /// Same fail-closed setup as [`Self::run_child`]. Unix places the
    /// child in its own process group and `killpg`s that group when the
    /// leader exits and again on the deadline. A grandchild that called
    /// `setsid` is stopped by the pre_exec reaper before this wait
    /// returns. A pid that was not stored is
    /// [`KernelError::Descendants`] instead of the child status.
    /// [`crate::WindowsBackend::Token`] closes its jail job when the
    /// deadline passes so the child is stopped. That spawn does not
    /// take the window station mutex. The clipboard block is the
    /// `OpenClipboard` patch. [`crate::WindowsBackend::None`] closes a
    /// separate kill-on-close job, which stops the child and its
    /// descendants, and does not write an ACL journal or apply those
    /// clipboard limits. A child that is still running after that kill
    /// is [`KernelError::Timeout`].
    pub fn run_child_timeout(
        &self,
        cmd: Command,
        timeout: Duration,
    ) -> Result<(KernelApply, ExitStatus), KernelError> {
        self.dest_deny_command(&cmd)?;
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;

            if !kernel_supported() {
                return Err(KernelError::Apply(
                    "kernel jail is not available; child was not started".into(),
                ));
            }
            let mut cmd = cmd;
            scrub_child_command(&mut cmd);
            let start = self.begin_unix(&mut cmd, Some(timeout), UnixDockerIo::Inherit)?;
            let hold = match start {
                UnixStart::Docker((applied, status, _, timed_out)) => {
                    if timed_out {
                        return Err(KernelError::Timeout);
                    }
                    return Ok((applied, status));
                }
                UnixStart::Seatbelt(hold) => hold,
            };
            #[cfg(target_os = "linux")]
            let (applied, _occupy) = hold.policy.occupy_and_hook(&mut cmd)?;
            #[cfg(not(target_os = "linux"))]
            let applied = hold.policy.hook_ready(&mut cmd)?;
            cmd.process_group(0);
            let mut child = spawn_jailed_deadline(&mut cmd, Some(timeout))?;
            let (status, timed_out) = reap_process_group(&mut child, Some(timeout))?;
            if timed_out {
                return Err(KernelError::Timeout);
            }
            Ok((applied, status))
        }
        #[cfg(windows)]
        {
            let mut cmd = cmd;
            let (applied, status, output, timed_out) =
                dispatch_windows_child(self, &mut cmd, Some(timeout), WindowsChildIo::Inherit)?;
            // Same captured bytes as run_child, including when the wait
            // times out. Write them before Timeout. Token inherit is None.
            if let Some(output) = output.as_ref() {
                write_captured_stdio(output);
            }
            if timed_out {
                return Err(KernelError::Timeout);
            }
            Ok((applied, status))
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (cmd, timeout);
            Err(KernelError::Apply(
                "no kernel backend on this platform".into(),
            ))
        }
    }

    #[cfg(unix)]
    fn to_capability_set(
        &self,
        signal: nono::SignalMode,
    ) -> Result<nono::CapabilitySet, KernelError> {
        let mut caps = nono::CapabilitySet::new();
        for grant in &self.grants {
            let mode = match grant.access {
                KernelAccess::Read => nono::AccessMode::Read,
                KernelAccess::ReadWrite => nono::AccessMode::ReadWrite,
            };
            caps = if grant.path.is_dir() {
                caps.allow_path(&grant.path, mode)
            } else {
                caps.allow_file(&grant.path, mode)
            }
            .map_err(|e| KernelError::Apply(e.to_string()))?;
        }
        #[cfg(target_os = "macos")]
        {
            let rw: Vec<&Path> = self
                .grants
                .iter()
                .filter(|g| g.access == KernelAccess::ReadWrite)
                .map(|g| g.path.as_path())
                .collect();
            add_macos_dest_deny_rules(&mut caps, &self.dest_denies, &rw, self.deny_policy.globs())?;
            for grant in &self.create_files {
                add_macos_create_file_rules(&mut caps, grant)?;
            }
            seatbelt_extra::add_container_denies(&mut caps)?;
            seatbelt_extra::add_write_denies(&mut caps, &self.write_denies)?;
            seatbelt_extra::add_search_allows(&mut caps, &self.search_only)?;
            let grant_roots: Vec<PathBuf> = self.grants.iter().map(|g| g.path.clone()).collect();
            add_macos_ancestor_node_denies(&mut caps, &self.dest_denies, &grant_roots)?;
        }
        let caps = if let Some(port) = self.network_proxy {
            // Proxy-only is not the blocked-network seccomp filter.
            // That filter would deny this port too.
            caps.proxy_only(port).block_dns()
        } else if self.network_blocked {
            // `block_dns` is the macOS resolver socket. On Linux it does not
            // change Landlock; the seccomp baseline below is what denies UDP.
            caps.block_network().block_dns()
        } else {
            caps
        };
        Ok(caps.set_signal_mode(signal))
    }
}

/// Landlock or Seatbelt for `caps`.
///
/// Linux uses nono `SeccompOpts::network_baseline`, so a blocked network
/// denies UDP and raw sockets on kernels that already have Landlock TCP.
/// A one-file grant cannot use that entry point: `apply_seccomp` would add
/// a second Landlock layer, and a later layer cannot grant the ancestor
/// execute the file grant needs. A blocked network installs the same block
/// filter after its own ruleset. Proxy-only installs the TCP-only baseline
/// instead. The block filter would deny the proxy port.
#[cfg(unix)]
fn apply_kernel_caps(caps: &nono::CapabilitySet) -> Result<(), KernelError> {
    #[cfg(target_os = "linux")]
    {
        let ancestors = uncovered_file_ancestors(caps);
        if ancestors.is_empty() {
            nono::Sandbox::apply_seccomp(caps, nono::SeccompOpts::network_baseline())
                .map(|_| ())
                .map_err(|err| KernelError::Apply(err.to_string()))
        } else {
            linux_landlock::apply_landlock_with_ancestors(caps, &ancestors)?;
            match caps.network_mode() {
                nono::NetworkMode::Blocked => linux::install_blocked_network_seccomp()
                    .map_err(|err| KernelError::Apply(err.to_string()))?,
                nono::NetworkMode::ProxyOnly { .. } => linux::install_tcp_only_network_seccomp()
                    .map_err(|err| KernelError::Apply(err.to_string()))?,
                nono::NetworkMode::AllowAll => {}
            }
            Ok(())
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        nono::Sandbox::apply_auto(caps).map_err(|err| KernelError::Apply(err.to_string()))
    }
}

/// Ancestor directories of file grants that no directory grant already covers.
///
/// A directory grant includes execute for that directory and everything
/// beneath it. Higher directories still need their own execute right, or
/// an absolute open stops there. Landlock has no access right that walks
/// a directory without that execute. `/` is omitted: executing `/bin/sh`
/// already works without a rule on the filesystem root.
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn uncovered_file_ancestors(caps: &nono::CapabilitySet) -> Vec<PathBuf> {
    let dirs: Vec<&Path> = caps
        .fs_capabilities()
        .iter()
        .filter(|cap| !cap.is_file)
        .map(|cap| cap.resolved.as_path())
        .collect();
    let mut out = Vec::new();
    for cap in caps.fs_capabilities() {
        if !cap.is_file {
            continue;
        }
        let mut cursor = cap.resolved.parent();
        while let Some(dir) = cursor {
            if is_fs_root(dir) {
                break;
            }
            let covered = dirs
                .iter()
                .any(|root| dir == *root || dir.starts_with(root));
            if !covered && !out.iter().any(|got| got == dir) {
                out.push(dir.to_path_buf());
            }
            cursor = dir.parent();
        }
    }
    out
}

impl KernelPolicy {
    /// Dest-deny `cmd` argv with the jail [`DenyPolicy`] before spawn.
    ///
    /// Relative dests resolve against `cmd.current_dir()` when set, else
    /// the jail workspace. That directory stays the root after
    /// [`Self::read_only`]. The null device stays writable and is not
    /// the root. Same rules as
    /// [`crate::check_command_argv`] on program plus args. A program or
    /// argument that is not valid UTF-8 is [`KernelError::DestDeny`]
    /// of [`CheckDestError::NonUtf8`] before spawn. Hosts that
    /// jail writes in a capture dir still dest-deny argv against the
    /// user cwd when they set `current_dir`. Hosts that cannot use
    /// [`Self::run_child`] call this, then [`Self::apply_pre_exec`]
    /// (which also calls it) or their own spawn. Hosts match
    /// [`KernelError::DestDeny`], not English.
    pub fn dest_deny_command(&self, cmd: &Command) -> Result<(), KernelError> {
        let from_cwd = cmd.get_current_dir();
        let workspace = from_cwd.or_else(|| self.grant_workspace()).ok_or_else(|| {
            KernelError::Apply("dest-deny argv needs a current_dir or ReadWrite grant".into())
        })?;
        let argv = command_argv(cmd)?;
        crate::check_command_argv(&argv, workspace, &self.deny_policy)?;
        Ok(())
    }

    /// Directory this jail was built on.
    ///
    /// [`Self::read_only`] turns that directory into a read grant and
    /// leaves the null device writable. Dest-deny and the Linux remount
    /// probe still need the directory, not the device.
    fn grant_workspace(&self) -> Option<&Path> {
        self.grants.iter().find_map(|grant| {
            if is_null_grant(&grant.path) {
                None
            } else {
                Some(grant.path.as_path())
            }
        })
    }
}

fn is_null_grant(path: &Path) -> bool {
    #[cfg(unix)]
    {
        crate::deny::is_null_device(path)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

fn command_argv(cmd: &Command) -> Result<Vec<String>, CheckDestError> {
    let mut out = Vec::with_capacity(1 + cmd.get_args().len());
    out.push(utf8_arg(cmd.get_program())?);
    for arg in cmd.get_args() {
        out.push(utf8_arg(arg)?);
    }
    Ok(out)
}

fn utf8_arg(arg: &OsStr) -> Result<String, CheckDestError> {
    arg.to_str()
        .map(str::to_owned)
        .ok_or(CheckDestError::NonUtf8)
}

/// Win32 `ERROR_ACCESS_DENIED`. Package WFP filters need an elevated token.
#[cfg(any(windows, test))]
pub(crate) const WFP_ERROR_ACCESS_DENIED: u32 = 5;

/// True when a WFP engine or filter call returned access denied.
#[cfg(any(windows, test))]
#[must_use]
pub(crate) fn wfp_skip_access_denied(code: u32) -> bool {
    code == WFP_ERROR_ACCESS_DENIED
}

/// Names `run_child` strips from the child environment.
#[must_use]
pub fn child_env_deny_names() -> &'static [&'static str] {
    &[
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "BASH_ENV",
        "ENV",
        "NODE_OPTIONS",
        "NODE_PATH",
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONSTARTUP",
        "PERL5OPT",
        "RUBYOPT",
        "LD_LIBRARY_PATH",
        "XAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_ACCESS_KEY_ID",
        "TMPDIR",
        "TEMP",
        "TMP",
    ]
}

/// True when `name` must not be inherited by the child.
///
/// Exact denylist names, plus a final `_TOKEN` / `_SECRET` / `_PASSWORD`
/// segment and a final `_API_KEY`. The underscore is required.
/// `_KEY` alone is not enough: `CACHE_KEY` and `GIT_CONFIG_KEY_0` stay.
/// A `_KEY` name that contains `_PUBLIC_` or `_ANON_`, or that ends with
/// `_PUBLIC_KEY` or `_PUB_KEY`, stays. `_TOKEN` stays denied even then.
#[must_use]
pub fn is_denied_child_env(name: impl AsRef<OsStr>) -> bool {
    let raw = name.as_ref().to_string_lossy();
    if raw.is_empty() {
        return false;
    }
    if child_env_deny_names()
        .iter()
        .any(|n| raw.eq_ignore_ascii_case(n))
    {
        return true;
    }
    let upper = raw.to_ascii_uppercase();
    let last = upper.rsplit('_').next().unwrap_or(upper.as_str());
    if matches!(last, "TOKEN" | "SECRET" | "PASSWORD") {
        return true;
    }
    upper.ends_with("_API_KEY") && !public_key_env_exception(&upper)
}

fn public_key_env_exception(upper: &str) -> bool {
    upper.contains("_PUBLIC_")
        || upper.contains("_ANON_")
        || upper.ends_with("_PUBLIC_KEY")
        || upper.ends_with("_PUB_KEY")
}

/// Loader and script-execution names. `--env` cannot put these back.
pub(crate) fn is_child_env_loader(name: &OsStr) -> bool {
    let raw = name.to_string_lossy();
    const LOADERS: &[&str] = &[
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "BASH_ENV",
        "ENV",
        "NODE_OPTIONS",
        "NODE_PATH",
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONSTARTUP",
        "PERL5OPT",
        "RUBYOPT",
        "LD_LIBRARY_PATH",
    ];
    LOADERS.iter().any(|n| raw.eq_ignore_ascii_case(n))
}

/// Remove denied inherited names. An explicit `cmd.env` is kept, except loaders.
pub fn scrub_child_command(cmd: &mut Command) {
    let explicit: Vec<(OsString, bool)> = cmd
        .get_envs()
        .map(|(key, value)| (key.to_os_string(), value.is_some()))
        .collect();
    let kept: Vec<OsString> = explicit
        .iter()
        .filter(|(_, set)| *set)
        .map(|(key, _)| key.clone())
        .filter(|key| !is_child_env_loader(key))
        .collect();
    for (key, _) in std::env::vars_os() {
        if is_denied_child_env(&key) && !kept.iter().any(|kept| kept == &key) {
            cmd.env_remove(&key);
        }
    }
    for (key, set) in &explicit {
        if *set && is_child_env_loader(key) {
            cmd.env_remove(key);
        }
    }
}

/// Pairs for the Windows environment block.
///
/// `Command::get_envs` omits inherited names after `env_clear`, and
/// `env_remove` after `env_clear` does not record the name. A fresh
/// `env_remove` is listed only when the child still inherits.
#[cfg(any(windows, test))]
fn child_env_pairs(cmd: &mut Command) -> Vec<(OsString, OsString)> {
    let cleared = command_clears_env(cmd);
    let mut pairs: Vec<(OsString, OsString)> = if cleared {
        Vec::new()
    } else {
        std::env::vars_os().collect()
    };
    let mut explicit_keep = Vec::new();
    for (key, value) in cmd.get_envs() {
        pairs.retain(|(existing, _)| !env_key_eq(existing, key));
        if let Some(value) = value
            && !is_child_env_loader(key)
        {
            explicit_keep.push(key.to_os_string());
            pairs.push((key.to_os_string(), value.to_os_string()));
        }
    }
    pairs.retain(|(key, _)| {
        !is_denied_child_env(key) || explicit_keep.iter().any(|keep| env_key_eq(keep, key))
    });
    pairs
}

#[cfg(any(windows, test))]
fn command_clears_env(cmd: &mut Command) -> bool {
    let sentinel = fresh_clear_probe(cmd);
    cmd.env_remove(&sentinel);
    !cmd.get_envs().any(|(key, _)| env_key_eq(key, &sentinel))
}

#[cfg(any(windows, test))]
fn fresh_clear_probe(cmd: &Command) -> OsString {
    let mut n = 0u32;
    loop {
        let name = OsString::from(format!("WP_ENV_CLEAR_PROBE_{n}"));
        let in_cmd = cmd.get_envs().any(|(key, _)| env_key_eq(key, &name));
        let in_parent = std::env::vars_os().any(|(key, _)| env_key_eq(&key, &name));
        if !in_cmd && !in_parent {
            return name;
        }
        n += 1;
    }
}

#[cfg(any(windows, test))]
fn env_key_eq(left: &OsStr, right: &OsStr) -> bool {
    left.to_string_lossy()
        .eq_ignore_ascii_case(&right.to_string_lossy())
}

/// Insert quiet startup flags after the shell token.
///
/// Bash gets `--noprofile` and `--norc`. zsh gets `-f`, and fish gets
/// `--no-config`, in front of the existing arguments.
///
/// When argv0 is `env`/`env.exe`, drop `NAME=value` assignments whose name
/// is on the child-env denylist, including leftover tokens inside a `-S` /
/// `--split-string` operand, then insert after the first non-flag operand
/// that is bash, zsh, or fish. The inserted flags are that shell's flags,
/// not always `--noprofile` and `--norc`. Walks clustered shorts
/// (`-iC /tmp`) and value flags (`-u NAME`, `-f FILE`, `--file FILE`).
/// Attached forms stay one token.
///
/// When argv0 is `timeout`/`nohup`/`nice`/`time`/`stdbuf` (or `.exe`),
/// skip wrapper flags plus the timeout duration or `nice -n N`. If the
/// remaining argv starts with env, drop denylist assignments on that env
/// argv, then insert after the first bash, zsh, or fish operand (wrapper
/// shell or env shell). The inserted flags are that shell's flags, not
/// always `--noprofile` and `--norc`. An `env`/`env.exe` token after any
/// other prefix is walked the same way. Commands that are not bash, zsh,
/// or fish (`timeout 30 echo hi`) stay unchanged.
#[must_use]
pub fn with_bash_noprofile(
    program: impl AsRef<OsStr>,
    args: impl IntoIterator<Item = impl AsRef<OsStr>>,
) -> (OsString, Vec<OsString>) {
    let program = program.as_ref().to_os_string();
    let mut args: Vec<OsString> = args
        .into_iter()
        .map(|a| a.as_ref().to_os_string())
        .collect();
    if is_env_argv0(&program) {
        drop_denied_env_assignments(&mut args, 0);
    } else if let Some(i) = first_env_arg(&args) {
        drop_denied_env_assignments(&mut args, i + 1);
    }
    if let Some(shell) = quiet_shell(&program) {
        insert_quiet_flags(shell, &mut args, 0);
    } else if is_env_argv0(&program)
        && let Some((idx, shell)) = first_env_shell_operand(&args)
    {
        insert_quiet_flags(shell, &mut args, idx + 1);
    } else if let Some(kind) = cmd_wrapper(&program)
        && let Some((idx, shell)) = first_wrapper_shell_operand(kind, &args)
    {
        insert_quiet_flags(shell, &mut args, idx + 1);
    } else if let Some(env_i) = first_env_arg(&args)
        && let Some((idx, shell)) = first_env_shell_operand(&args[env_i + 1..])
    {
        insert_quiet_flags(shell, &mut args, env_i + 1 + idx + 1);
    }
    (program, args)
}

fn drop_denied_env_assignments(args: &mut Vec<OsString>, mut i: usize) {
    let mut options_done = false;
    while i < args.len() {
        let raw = args[i].to_string_lossy().into_owned();
        if !options_done {
            if raw == "--" {
                options_done = true;
                i += 1;
                continue;
            }
            if let Some(skip) = env_flag_skip(&raw) {
                rewrite_denied_in_env_s(args, i);
                i = i.saturating_add(skip);
                continue;
            }
        }
        if let Some(eq) = raw.find('=') {
            let name = &raw[..eq];
            if !name.is_empty() && is_denied_child_env(name) {
                args.remove(i);
                continue;
            }
            i += 1;
            continue;
        }
        break;
    }
}

fn rewrite_denied_in_env_s(args: &mut [OsString], i: usize) {
    let raw = args[i].to_string_lossy().into_owned();
    if let Some(value) = raw.strip_prefix("--split-string=") {
        let dropped = drop_denied_from_split_string(value);
        args[i] = OsString::from(format!("--split-string={dropped}"));
        return;
    }
    if raw == "--split-string" {
        rewrite_next_s_operand(args, i);
        return;
    }
    if let Some((prefix, attached)) = env_s_cluster(&raw) {
        if attached.is_empty() {
            rewrite_next_s_operand(args, i);
        } else {
            let dropped = drop_denied_from_split_string(attached);
            args[i] = OsString::from(format!("{prefix}{dropped}"));
        }
    }
}

fn rewrite_next_s_operand(args: &mut [OsString], i: usize) {
    if let Some(op) = args.get_mut(i + 1) {
        let dropped = drop_denied_from_split_string(&op.to_string_lossy());
        *op = OsString::from(dropped);
    }
}

/// Clustered `-*S` / `-S` (not `--`). Prefix includes `S`; rest is attached.
fn env_s_cluster(arg: &str) -> Option<(&str, &str)> {
    if !arg.starts_with('-') || arg.starts_with("--") || arg == "-" {
        return None;
    }
    let rest = &arg[1..];
    let mut idx = 0;
    for c in rest.chars() {
        if c == 'S' {
            let prefix_end = 1 + idx + c.len_utf8();
            return Some((&arg[..prefix_end], &arg[prefix_end..]));
        }
        if crate::deny::env_takes_value(c) {
            return None;
        }
        idx += c.len_utf8();
    }
    None
}

fn drop_denied_from_split_string(s: &str) -> String {
    let tokens: Vec<&str> = s.split_whitespace().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        let raw = tokens[i];
        if raw == "--" || raw == "-" {
            out.extend_from_slice(&tokens[i..]);
            break;
        }
        if let Some(skip) = env_flag_skip(raw) {
            let end = (i + skip).min(tokens.len());
            out.extend_from_slice(&tokens[i..end]);
            i = end;
            continue;
        }
        if let Some(eq) = raw.find('=') {
            let name = &raw[..eq];
            if !name.is_empty() && is_denied_child_env(name) {
                i += 1;
                continue;
            }
            out.push(raw);
            i += 1;
            continue;
        }
        out.extend_from_slice(&tokens[i..]);
        break;
    }
    out.join(" ")
}

fn insert_bash_noprofile(args: &mut Vec<OsString>, at: usize) {
    let has_noprofile = args[at..].iter().any(|a| a == "--noprofile");
    let has_norc = args[at..].iter().any(|a| a == "--norc");
    if !has_noprofile {
        args.insert(at, OsString::from("--noprofile"));
    }
    if !has_norc {
        let idx = args[at..]
            .iter()
            .position(|a| a == "--noprofile")
            .map(|i| at + i + 1)
            .unwrap_or(at);
        args.insert(idx, OsString::from("--norc"));
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum QuietShell {
    Bash,
    Zsh,
    Fish,
}

fn quiet_shell(program: &OsStr) -> Option<QuietShell> {
    let raw = program.to_string_lossy();
    let name = raw.rsplit(['/', '\\']).next().unwrap_or(raw.as_ref());
    if name.eq_ignore_ascii_case("bash") || name.eq_ignore_ascii_case("bash.exe") {
        Some(QuietShell::Bash)
    } else if name.eq_ignore_ascii_case("zsh") || name.eq_ignore_ascii_case("zsh.exe") {
        Some(QuietShell::Zsh)
    } else if name.eq_ignore_ascii_case("fish") || name.eq_ignore_ascii_case("fish.exe") {
        Some(QuietShell::Fish)
    } else {
        None
    }
}

fn insert_quiet_flags(shell: QuietShell, args: &mut Vec<OsString>, at: usize) {
    match shell {
        QuietShell::Bash => insert_bash_noprofile(args, at),
        QuietShell::Zsh => insert_zsh_f(args, at),
        QuietShell::Fish => insert_exact_flag(args, at, "--no-config"),
    }
}

fn insert_exact_flag(args: &mut Vec<OsString>, at: usize, flag: &str) {
    if args[at..].iter().any(|a| a == flag) {
        return;
    }
    args.insert(at, OsString::from(flag));
}

fn zsh_arg_is(args: &[OsString], index: usize, flag: &str) -> bool {
    args.get(index).is_some_and(|arg| arg == flag)
}

struct ZshOptScan {
    reenable_end: Option<usize>,
    c_at: Option<usize>,
    operand_at: Option<usize>,
    f_after_reenable: bool,
    f_in_region: bool,
}

fn zsh_plus_f_cluster(arg: &OsString) -> bool {
    let raw = arg.to_string_lossy();
    let Some(rest) = raw.strip_prefix('+') else {
        return false;
    };
    !rest.is_empty()
        && rest.chars().all(|ch| ch.is_ascii_alphabetic())
        && rest.contains('f')
        && !rest.contains('o')
}

fn zsh_reenable_word(arg: &OsString) -> bool {
    arg == "--rcs"
        || arg == "-oRCS"
        || arg == "+oNO_RCS"
        || arg == "+ono_rcs"
        || zsh_plus_f_cluster(arg)
}

fn zsh_c_cluster(arg: &OsString) -> bool {
    let raw = arg.to_string_lossy();
    let Some(rest) = raw.strip_prefix('-') else {
        return false;
    };
    if rest.is_empty() || rest.starts_with('-') || rest.eq_ignore_ascii_case("cwa") {
        return false;
    }
    (1..=4).contains(&rest.len())
        && rest.contains('c')
        && rest.chars().all(|ch| ch.is_ascii_alphabetic())
}

fn zsh_is_option(arg: &OsString) -> bool {
    let raw = arg.to_string_lossy();
    raw != "-" && raw != "+" && (raw.starts_with('-') || raw.starts_with('+'))
}

fn zsh_mark_reenable(scan: &mut ZshOptScan, end: usize) {
    scan.reenable_end = Some(end);
    scan.f_after_reenable = false;
}

/// Options end at the command word, at `--`, or at the end. `-o`, `+o`, and
/// `--emulate` consume one operand. A re-enable after the command word is an argument.
fn scan_zsh_options(args: &[OsString], at: usize) -> ZshOptScan {
    let mut scan = ZshOptScan {
        reenable_end: None,
        c_at: None,
        operand_at: None,
        f_after_reenable: false,
        f_in_region: false,
    };
    let mut i = at;
    while i < args.len() {
        if zsh_arg_is(args, i, "--") {
            break;
        }
        if zsh_arg_is(args, i, "--emulate") {
            i += 1;
            if i < args.len() {
                i += 1;
            }
            continue;
        }
        if zsh_reenable_word(&args[i]) {
            i += 1;
            zsh_mark_reenable(&mut scan, i);
            continue;
        }
        if zsh_arg_is(args, i, "-o") || zsh_arg_is(args, i, "+o") {
            let plus = zsh_arg_is(args, i, "+o");
            i += 1;
            if i < args.len() {
                let name_reenable = if plus {
                    zsh_arg_is(args, i, "NO_RCS") || zsh_arg_is(args, i, "no_rcs")
                } else {
                    zsh_arg_is(args, i, "RCS") || zsh_arg_is(args, i, "rcs")
                };
                i += 1;
                if name_reenable {
                    zsh_mark_reenable(&mut scan, i);
                }
            }
            continue;
        }
        if zsh_c_cluster(&args[i]) {
            if scan.c_at.is_none() {
                scan.c_at = Some(i);
            }
            i += 1;
            continue;
        }
        if zsh_arg_is(args, i, "-f") {
            scan.f_in_region = true;
            if scan.reenable_end.is_some() {
                scan.f_after_reenable = true;
            }
            i += 1;
            continue;
        }
        if zsh_is_option(&args[i]) {
            i += 1;
            continue;
        }
        scan.operand_at = Some(i);
        break;
    }
    scan
}

fn insert_zsh_f(args: &mut Vec<OsString>, at: usize) {
    let scan = scan_zsh_options(args, at);
    if let Some(mut after) = scan.reenable_end {
        let mut operand_at = scan.operand_at;
        let move_c = scan
            .c_at
            .is_some_and(|c| operand_at.is_some_and(|op| after > c && op > c));
        if move_c {
            let c = scan.c_at.expect("c cluster");
            let cluster = args.remove(c);
            if after > c {
                after -= 1;
            }
            if let Some(op) = operand_at.as_mut()
                && *op > c
            {
                *op -= 1;
            }
            if !scan.f_after_reenable {
                args.insert(after, OsString::from("-f"));
                if let Some(op) = operand_at.as_mut()
                    && *op >= after
                {
                    *op += 1;
                }
            }
            if let Some(op) = operand_at {
                args.insert(op, cluster);
            }
            return;
        }
        if !scan.f_after_reenable {
            args.insert(after, OsString::from("-f"));
        }
        return;
    }
    // An `-f` after a script name is an argument. An `-f` after a `-c` operand still suppresses.
    if scan.f_in_region || (scan.c_at.is_some() && args[at..].iter().any(|arg| arg == "-f")) {
        return;
    }
    args.insert(at, OsString::from("-f"));
}

fn is_env_argv0(program: &OsStr) -> bool {
    crate::deny::is_env_program(program)
}

fn first_env_arg(args: &[OsString]) -> Option<usize> {
    args.iter().position(|a| is_env_argv0(a.as_os_str()))
}

fn first_env_shell_operand(args: &[OsString]) -> Option<(usize, QuietShell)> {
    let mut i = 0;
    while i < args.len() {
        let raw = args[i].to_string_lossy();
        if raw == "--" {
            return args
                .get(i + 1)
                .and_then(|a| quiet_shell(a.as_os_str()))
                .map(|shell| (i + 1, shell));
        }
        if let Some(skip) = env_flag_skip(&raw) {
            i = i.saturating_add(skip);
            continue;
        }
        if raw.contains('=') {
            i += 1;
            continue;
        }
        if let Some(shell) = quiet_shell(args[i].as_os_str()) {
            return Some((i, shell));
        }
        return None;
    }
    None
}

fn cmd_wrapper(program: &OsStr) -> Option<crate::deny::CmdWrapper> {
    crate::deny::cmd_wrapper(program)
}

fn skip_wrapper_os(kind: crate::deny::CmdWrapper, args: &[OsString]) -> usize {
    let raws: Vec<String> = args
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    crate::deny::skip_wrapper_prefix(kind, &raws)
}

fn first_wrapper_shell_operand(
    kind: crate::deny::CmdWrapper,
    args: &[OsString],
) -> Option<(usize, QuietShell)> {
    let start = skip_wrapper_os(kind, args);
    let rest = args.get(start..)?;
    if let Some(shell) = rest.first().and_then(|a| quiet_shell(a.as_os_str())) {
        return Some((start, shell));
    }
    if rest.first().is_some_and(|a| is_env_argv0(a.as_os_str())) {
        return first_env_shell_operand(&rest[1..]).map(|(i, shell)| (start + 1 + i, shell));
    }
    None
}

fn env_flag_skip(arg: &str) -> Option<usize> {
    crate::deny::env_flag_skip(arg)
}

/// Call `spawn` only when token or job setup succeeded.
pub fn spawn_after_setup<T>(
    setup: Result<T, KernelError>,
    spawn: impl FnOnce(T) -> Result<(KernelApply, ExitStatus), KernelError>,
) -> Result<(KernelApply, ExitStatus), KernelError> {
    spawn(setup?)
}

/// Refuse a userspace-only inspect result on the spawn path.
///
/// [`KernelApply::RemountSkipped`] and [`KernelApply::WfpSkipped`] still
/// start the child. Hosts that require remount or WFP match those
/// variants themselves, or call [`require_dest_hide`].
pub fn require_applied(applied: KernelApply) -> Result<KernelApply, KernelError> {
    match applied {
        KernelApply::Applied | KernelApply::RemountSkipped | KernelApply::WfpSkipped => Ok(applied),
        KernelApply::UserspaceOnly => Err(KernelError::Apply(
            "kernel jail did not apply; child was not started".into(),
        )),
    }
}

/// Refuse a spawn when Linux dest-deny remount did not hide in-tree dests.
///
/// [`KernelApply::WfpSkipped`] still starts the child (AppContainer is
/// the Windows net deny). [`KernelApply::RemountSkipped`] does not.
pub fn require_dest_hide(applied: KernelApply) -> Result<KernelApply, KernelError> {
    match applied {
        KernelApply::Applied | KernelApply::WfpSkipped => Ok(applied),
        KernelApply::RemountSkipped => Err(KernelError::Apply(
            "dest-deny remount unavailable (unshare, user-namespace id map, or private remount of /); child was not started".into(),
        )),
        KernelApply::UserspaceOnly => Err(KernelError::Apply(
            "kernel jail did not apply; child was not started".into(),
        )),
    }
}

const DEST_DENY_WALK_LIMIT: usize = 65_536;
/// Duplicated from gc (feature-gated). Do not import `gc::CACHE_DIR_NAMES`.
const DEST_DENY_CACHE_DIR_NAMES: &[&str] =
    &["target", "node_modules", ".venv", "dist", "__pycache__"];

/// Existing dest-deny files and glob directories under `workspace`,
/// including hardlink siblings. Each directory is read once per call,
/// not once per hardlinked name.
///
/// Does not apply the jail. Does not follow directory symlinks. Does
/// not descend `.git`. Cache directories stay on the glob-only walk.
/// Ordinary files that are not dest-deny names do not consume the cap.
/// A directory with more entries than the cap uses that glob-only walk,
/// then records a hardlink of a secret name from file ids. Walk failure,
/// or a cap exhausted by dest-deny matches, is [`KernelError::Root`].
pub fn collect_workspace_dest_denies(
    workspace: &Path,
    policy: &DenyPolicy,
) -> Result<Vec<DestDeny>, KernelError> {
    collect_workspace_dest_denies_limited(workspace, policy, DEST_DENY_WALK_LIMIT)
}

/// Same as [`collect_workspace_dest_denies`] with a host-chosen entry cap.
pub fn collect_workspace_dest_denies_limited(
    workspace: &Path,
    policy: &DenyPolicy,
    limit: usize,
) -> Result<Vec<DestDeny>, KernelError> {
    #[cfg(unix)]
    let _hardlink_scans = crate::deny::HardlinkScanScope::new();
    let mut out = Vec::new();
    let mut remaining = limit;
    let loose_objects = crate::deny::loose_object_index(&[workspace], limit);
    walk_dest_denies(
        workspace,
        Some(workspace),
        policy,
        &mut out,
        &mut remaining,
        DestWalk {
            limit,
            loose_objects: &loose_objects,
            missing: MissingDir::Fail,
        },
    )?;
    Ok(out)
}

fn dest_deny_walk_cap(dir: &Path, limit: usize) -> KernelError {
    KernelError::Root(format!(
        "dest-deny walk exceeded {limit} entries under {}",
        dir.display()
    ))
}

fn dest_deny_walk_io(dir: &Path, err: std::io::Error) -> KernelError {
    KernelError::Root(format!("dest-deny walk {}: {err}", dir.display()))
}

/// `NotFound` is the only walk error that can mean the directory
/// disappeared. Permission and other I/O errors stay fail-closed.
fn walk_error_is_missing(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::NotFound
}

#[cfg(test)]
type DestWalkStatHook = fn(&Path) -> Option<std::io::Error>;

#[cfg(test)]
thread_local! {
    /// `DirEntry::file_type` keeps the listing. A deleted name does not
    /// come back as `NotFound` on Windows. `None` uses the real type.
    static DEST_WALK_STAT_ERROR: std::cell::Cell<Option<DestWalkStatHook>> =
        const { std::cell::Cell::new(None) };
    static DEST_WALK_LISTING_PEAK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn set_dest_walk_stat_error(hook: Option<fn(&Path) -> Option<std::io::Error>>) {
    DEST_WALK_STAT_ERROR.with(|slot| slot.set(hook));
}

#[cfg(test)]
fn reset_dest_walk_listing_peak() {
    DEST_WALK_LISTING_PEAK.with(|peak| peak.set(0));
}

#[cfg(test)]
fn dest_walk_listing_peak() -> usize {
    DEST_WALK_LISTING_PEAK.with(|peak| peak.get())
}

fn walk_entry_file_type(ent: &std::fs::DirEntry) -> std::io::Result<std::fs::FileType> {
    #[cfg(test)]
    if let Some(err) =
        DEST_WALK_STAT_ERROR.with(|slot| slot.get().and_then(|hook| hook(&ent.path())))
    {
        return Err(err);
    }
    ent.file_type()
}

/// A host-passed root still fails when it is missing. A child that
/// vanishes after its parent was listed does not fail the jail.
#[derive(Clone, Copy, PartialEq, Eq)]
enum MissingDir {
    Fail,
    Skip,
}

/// Cap, hardlink index, and whether a missing directory fails the walk.
#[derive(Clone, Copy)]
struct DestWalk<'a> {
    limit: usize,
    loose_objects: &'a crate::deny::LooseObjectIndex,
    missing: MissingDir,
}

fn read_dir_for_walk(
    dir: &Path,
    missing: MissingDir,
) -> Result<Option<std::fs::ReadDir>, KernelError> {
    match std::fs::read_dir(dir) {
        Ok(rd) => Ok(Some(rd)),
        Err(err) if missing == MissingDir::Skip && walk_error_is_missing(&err) => Ok(None),
        Err(err) => Err(dest_deny_walk_io(dir, err)),
    }
}

/// `Ok(false)` means the directory vanished mid-iteration. Keep the
/// entries already listed and do not fail the jail.
fn take_walk_entry(
    ent: Result<std::fs::DirEntry, std::io::Error>,
    dir: &Path,
    missing: MissingDir,
    out: &mut Vec<std::fs::DirEntry>,
) -> Result<bool, KernelError> {
    match ent {
        Ok(ent) => {
            out.push(ent);
            #[cfg(test)]
            DEST_WALK_LISTING_PEAK.with(|peak| {
                let n = out.len();
                if n > peak.get() {
                    peak.set(n);
                }
            });
            Ok(true)
        }
        Err(err) if missing == MissingDir::Skip && walk_error_is_missing(&err) => Ok(false),
        Err(err) => Err(dest_deny_walk_io(dir, err)),
    }
}

fn entry_file_name(path: &Path) -> &str {
    path.file_name().and_then(|n| n.to_str()).unwrap_or("")
}

fn is_git_dir_name(name: &str) -> bool {
    name.eq_ignore_ascii_case(".git")
}

fn is_dest_deny_cache_dir_name(name: &str) -> bool {
    DEST_DENY_CACHE_DIR_NAMES
        .iter()
        .any(|n| name.eq_ignore_ascii_case(n))
}

/// Extra-root is a cache tree when any path component is a cache
/// dir name. Basename-only misses `--extra-root …/target/debug`.
fn extra_root_is_cache_tree(path: &Path) -> bool {
    path.components().any(|c| match c {
        std::path::Component::Normal(s) => is_dest_deny_cache_dir_name(&s.to_string_lossy()),
        _ => false,
    })
}

/// Dest-deny a real directory. Directory symlinks are not followed
/// (`false`). Shared so every walk dest-denies the dir before recurse.
fn dest_deny_if_real_dir(
    path: &Path,
    ft: std::fs::FileType,
    policy: &DenyPolicy,
    out: &mut Vec<DestDeny>,
    glob_root: Option<&Path>,
) -> bool {
    if !ft.is_dir() || ft.is_symlink() {
        return false;
    }
    if let Some(deny) = dest_deny_at_root(path, path.display().to_string(), policy, glob_root) {
        push_dest_deny(out, deny);
    }
    true
}

fn record_dest_deny(
    dir: &Path,
    out: &mut Vec<DestDeny>,
    remaining: &mut usize,
    limit: usize,
    deny: DestDeny,
) -> Result<(), KernelError> {
    let before = out.len();
    push_dest_deny(out, deny);
    if out.len() == before {
        return Ok(());
    }
    if *remaining == 0 {
        out.pop();
        return Err(dest_deny_walk_cap(dir, limit));
    }
    *remaining -= 1;
    Ok(())
}

fn walk_dest_denies(
    dir: &Path,
    glob_root: Option<&Path>,
    policy: &DenyPolicy,
    out: &mut Vec<DestDeny>,
    remaining: &mut usize,
    walk: DestWalk<'_>,
) -> Result<(), KernelError> {
    let Some(rd) = read_dir_for_walk(dir, walk.missing)? else {
        return Ok(());
    };
    let mut entries = Vec::new();
    let mut visited = 0usize;
    for ent in rd {
        if !take_walk_entry(ent, dir, walk.missing, &mut entries)? {
            break;
        }
        let Some(last) = entries.last() else {
            continue;
        };
        if is_git_dir_name(entry_file_name(&last.path())) {
            continue;
        }
        visited += 1;
        if visited > walk.limit {
            // limit+1 DirEntrys is enough to detect overflow. Drop them
            // so a huge ordinary directory cannot keep N listings.
            entries.clear();
            walk_cache_dest_denies(dir, policy, out, remaining, walk.limit, walk.missing)?;
            append_unwalked_aliases(dir, out, remaining, walk.limit)?;
            return Ok(());
        }
    }
    for ent in entries {
        let path = ent.path();
        let name = entry_file_name(&path);
        if is_git_dir_name(name) {
            continue;
        }
        let ft = match walk_entry_file_type(&ent) {
            Ok(ft) => ft,
            // The name was listed. A deny basename is recorded before
            // the stat failure, so deleting `.env` cannot drop it.
            Err(err) if walk_error_is_missing(&err) => {
                if let Some(deny) =
                    dest_deny_at_root(&path, path.display().to_string(), policy, glob_root)
                {
                    record_dest_deny(dir, out, remaining, walk.limit, deny)?;
                }
                continue;
            }
            Err(err) => return Err(dest_deny_walk_io(&path, err)),
        };
        if is_dest_deny_cache_dir_name(name) && ft.is_dir() && !ft.is_symlink() {
            walk_cache_dest_denies(&path, policy, out, remaining, walk.limit, MissingDir::Skip)?;
            continue;
        }
        if ft.is_dir() && !ft.is_symlink() {
            if let Some(deny) =
                dest_deny_at_root(&path, path.display().to_string(), policy, glob_root)
            {
                record_dest_deny(dir, out, remaining, walk.limit, deny)?;
            }
            walk_dest_denies(
                &path,
                glob_root,
                policy,
                out,
                remaining,
                DestWalk {
                    missing: MissingDir::Skip,
                    ..walk
                },
            )?;
            continue;
        }
        if let Some(deny) = crate::deny::dest_deny_for_walk(
            &path,
            path.display().to_string(),
            policy,
            glob_root,
            walk.loose_objects,
        ) {
            record_dest_deny(dir, out, remaining, walk.limit, deny)?;
        }
    }
    Ok(())
}

fn is_system_read_extra(path: &Path) -> bool {
    system_read_dirs()
        .iter()
        .any(|d| path == d || path.starts_with(d))
}

/// Dest-deny scan of `/tmp` (and host temp). Immediate dest-deny names
/// plus dest-deny directory names. Ordinary subdirectories are walked
/// for dest-deny names only (same as cache walk). Do not follow
/// directory symlinks. Do not walk every file under `/tmp`.
fn collect_system_temp_dest_denies(
    extra: &Path,
    policy: &DenyPolicy,
    out: &mut Vec<DestDeny>,
    remaining: &mut usize,
    limit: usize,
) -> Result<(), KernelError> {
    let rd = std::fs::read_dir(extra).map_err(|e| dest_deny_walk_io(extra, e))?;
    for ent in rd {
        let ent = ent.map_err(|e| dest_deny_walk_io(extra, e))?;
        let path = ent.path();
        let name = entry_file_name(&path);
        if is_git_dir_name(name) {
            continue;
        }
        let ft = ent.file_type().map_err(|e| dest_deny_walk_io(&path, e))?;
        if dest_deny_if_real_dir(&path, ft, policy, out, None) {
            if is_dest_deny_dir_name(name) {
                walk_temp_dest_denies(&path, policy, out, remaining, limit)?;
            } else {
                collect_temp_dir_dest_names(&path, policy, out, remaining, limit)?;
            }
            continue;
        }
        if let Some(deny) = dest_deny_at(&path, path.display().to_string(), policy) {
            if *remaining == 0 {
                return Err(dest_deny_walk_cap(extra, limit));
            }
            *remaining -= 1;
            push_dest_deny(out, deny);
        }
    }
    Ok(())
}

fn is_dest_deny_dir_name(name: &str) -> bool {
    matches!(
        name,
        ".ssh" | ".aws" | ".kube" | ".gnupg" | ".docker" | "secrets" | "credentials" | "gateway"
    )
}

fn is_system_temp_root(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if !name.eq_ignore_ascii_case("tmp") && !name.eq_ignore_ascii_case("temp") {
        return false;
    }
    let Some(parent) = path.parent() else {
        return true;
    };
    parent == Path::new("/")
        || parent == Path::new("\\")
        || parent.ends_with("private")
        || parent.ends_with("var")
}

/// One extra level under an ordinary `/tmp` subdirectory. Catches
/// `/tmp/proj/.env` without walking `/tmp/proj/node_modules`. Dest-deny
/// directory names still recurse. Skip unreadable entries.
fn collect_temp_dir_dest_names(
    dir: &Path,
    policy: &DenyPolicy,
    out: &mut Vec<DestDeny>,
    remaining: &mut usize,
    limit: usize,
) -> Result<(), KernelError> {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => return Ok(()),
    };
    for ent in rd {
        let ent = match ent {
            Ok(ent) => ent,
            Err(_) => continue,
        };
        let path = ent.path();
        let name = entry_file_name(&path);
        if is_git_dir_name(name) {
            continue;
        }
        let ft = match ent.file_type() {
            Ok(ft) => ft,
            Err(_) => continue,
        };
        if dest_deny_if_real_dir(&path, ft, policy, out, None) {
            if is_dest_deny_dir_name(name) {
                walk_temp_dest_denies(&path, policy, out, remaining, limit)?;
            }
            continue;
        }
        if ft.is_dir() {
            continue;
        }
        if let Some(deny) = dest_deny_at(&path, path.display().to_string(), policy) {
            if *remaining == 0 {
                return Err(dest_deny_walk_cap(dir, limit));
            }
            *remaining -= 1;
            push_dest_deny(out, deny);
        }
    }
    Ok(())
}

/// Like [`walk_cache_dest_denies`], but skip unreadable dirs. `/tmp`
/// has other-user 0700 trees; those are not a dest-deny walk failure.
fn walk_temp_dest_denies(
    dir: &Path,
    policy: &DenyPolicy,
    out: &mut Vec<DestDeny>,
    remaining: &mut usize,
    limit: usize,
) -> Result<(), KernelError> {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => return Ok(()),
    };
    for ent in rd {
        let ent = match ent {
            Ok(ent) => ent,
            Err(_) => continue,
        };
        let path = ent.path();
        let name = entry_file_name(&path);
        if is_git_dir_name(name) {
            continue;
        }
        let ft = match ent.file_type() {
            Ok(ft) => ft,
            Err(_) => continue,
        };
        if dest_deny_if_real_dir(&path, ft, policy, out, None) {
            walk_temp_dest_denies(&path, policy, out, remaining, limit)?;
            continue;
        }
        if let Some(deny) = dest_deny_at(&path, path.display().to_string(), policy) {
            if *remaining == 0 {
                return Err(dest_deny_walk_cap(dir, limit));
            }
            *remaining -= 1;
            push_dest_deny(out, deny);
        }
    }
    Ok(())
}

/// Hardlinks of already dest-denied names. Streams file ids so one
/// directory cannot keep an id-row per child. Dest-deny matches charge
/// `remaining`; ordinary names do not.
fn append_unwalked_aliases(
    root: &Path,
    denies: &mut Vec<DestDeny>,
    remaining: &mut usize,
    limit: usize,
) -> Result<(), KernelError> {
    let mut ids: Vec<(u64, u128, String)> = Vec::new();
    let mut listed: Vec<PathBuf> = Vec::new();
    let wide = crate::deny::unwalked_file_ids(root, &mut |path, dev, ino| {
        if ino == 0 || denies.iter().all(|deny| deny.path != *path) {
            return Ok(());
        }
        let Some(name) = path.file_name() else {
            return Ok(());
        };
        listed.push(path.to_path_buf());
        ids.push((dev, ino, name.to_string_lossy().into_owned()));
        Ok(())
    })
    .map_err(KernelError::Apply)?;
    for deny in denies.iter() {
        if listed.iter().any(|path| path == &deny.path) {
            continue;
        }
        let opened = if wide {
            #[cfg(windows)]
            {
                crate::deny::loose_entry_id_extd(&deny.path)
            }
            #[cfg(not(windows))]
            {
                None
            }
        } else {
            crate::deny::loose_entry_id(&deny.path).map(|(dev, ino, _)| (dev, u128::from(ino)))
        };
        let Some((dev, ino)) = opened else {
            continue;
        };
        if ino == 0
            || ids
                .iter()
                .any(|(seen_dev, seen_ino, _)| *seen_dev == dev && *seen_ino == ino)
        {
            continue;
        }
        let name = deny
            .path
            .file_name()
            .map(|item| item.to_string_lossy().into_owned())
            .unwrap_or_default();
        ids.push((dev, ino, name));
    }
    let mut extra = Vec::new();
    crate::deny::unwalked_file_ids(root, &mut |path, dev, ino| {
        if ino == 0 || denies.iter().any(|deny| deny.path == *path) {
            return Ok(());
        }
        let Some((_, _, name)) = ids
            .iter()
            .find(|(seen_dev, seen_ino, _)| *seen_dev == dev && *seen_ino == ino)
        else {
            return Ok(());
        };
        if extra.len() > *remaining {
            return Ok(());
        }
        extra.push(DestDeny {
            kind: DestDenyKind::HardlinkSibling,
            display: path.display().to_string(),
            path: path.to_path_buf(),
            matched: Some(name.clone()),
        });
        Ok(())
    })
    .map_err(KernelError::Apply)?;
    if extra.len() > *remaining {
        return Err(dest_deny_walk_cap(root, limit));
    }
    for deny in extra {
        record_dest_deny(root, denies, remaining, limit, deny)?;
    }
    Ok(())
}

/// Walk a cache tree for dest-deny glob names only. Non-deny files are
/// not charged to the entry cap. Does not follow directory symlinks.
/// Does not canonicalize or hardlink-scan rustc artifacts (`nlink` in
/// `target/debug/deps` is O(entries^2) and stalls `run --root` on a
/// populated cargo tree).
fn walk_cache_dest_denies(
    dir: &Path,
    policy: &DenyPolicy,
    out: &mut Vec<DestDeny>,
    remaining: &mut usize,
    limit: usize,
    missing: MissingDir,
) -> Result<(), KernelError> {
    let Some(rd) = read_dir_for_walk(dir, missing)? else {
        return Ok(());
    };
    for ent in rd {
        let ent = match ent {
            Ok(ent) => ent,
            Err(err) if missing == MissingDir::Skip && walk_error_is_missing(&err) => break,
            Err(err) => return Err(dest_deny_walk_io(dir, err)),
        };
        let path = ent.path();
        let name = entry_file_name(&path);
        if is_git_dir_name(name) {
            continue;
        }
        let ft = match ent.file_type() {
            Ok(ft) => ft,
            Err(err) if walk_error_is_missing(&err) => {
                if let Some(deny) = dest_deny_glob_only(&path, path.display().to_string(), policy) {
                    if *remaining == 0 {
                        return Err(dest_deny_walk_cap(dir, limit));
                    }
                    *remaining -= 1;
                    push_dest_deny(out, deny);
                }
                continue;
            }
            Err(err) => return Err(dest_deny_walk_io(&path, err)),
        };
        if dest_deny_if_real_dir(&path, ft, policy, out, None) {
            walk_cache_dest_denies(&path, policy, out, remaining, limit, MissingDir::Skip)?;
            continue;
        }
        if let Some(deny) = dest_deny_glob_only(&path, path.display().to_string(), policy) {
            if *remaining == 0 {
                return Err(dest_deny_walk_cap(dir, limit));
            }
            *remaining -= 1;
            push_dest_deny(out, deny);
        }
    }
    Ok(())
}

fn dest_deny_from_path(path: &Path, policy: &DenyPolicy) -> DestDeny {
    dest_deny_at(path, path.display().to_string(), policy).unwrap_or(DestDeny {
        kind: DestDenyKind::DenyGlob,
        path: path.to_path_buf(),
        display: path.display().to_string(),
        matched: None,
    })
}

fn push_dest_deny(out: &mut Vec<DestDeny>, deny: DestDeny) {
    if out
        .iter()
        .any(|d| d.path == deny.path && d.kind == deny.kind)
    {
        return;
    }
    out.push(deny);
}

/// New files directly in `dir`. A prefix limits the name. No subpath.
#[cfg(target_os = "macos")]
fn add_macos_create_file_rules(
    caps: &mut nono::CapabilitySet,
    grant: &CreateFiles,
) -> Result<(), KernelError> {
    let Some(raw) = grant.directory.to_str() else {
        return Err(KernelError::Apply(format!(
            "create-files path is not UTF-8: {}",
            grant.directory.display()
        )));
    };
    let escaped_dir = escape_sbpl_literal(raw);
    for action in ["file-read-metadata", "file-write-create"] {
        let rule = format!("(allow {action} (literal \"{escaped_dir}\"))");
        caps.add_platform_rule(&rule)
            .map_err(|err| KernelError::Apply(err.to_string()))?;
    }
    let dir = escape_regex_literal(raw);
    let name = match grant.prefix.as_deref() {
        Some(prefix) => format!("{}[^/]*", escape_regex_literal(prefix)),
        None => "[^/]+".to_string(),
    };
    let regex = escape_sbpl_literal(&format!("^{dir}/{name}$"));
    // Seatbelt does not treat `file-write*` as `file-write-create`.
    // The regex also matches names that already exist. The deny below
    // is emitted later and has to name each of these write actions, or
    // that allow stays the last match.
    let mut actions = macos_create_name_write_actions().to_vec();
    if grant.prefix.is_some() {
        actions.push("file-read*");
    } else {
        actions.push("file-read-metadata");
    }
    for action in actions {
        let rule = format!("(allow {action} (regex \"{regex}\"))");
        caps.add_platform_rule(&rule)
            .map_err(|err| KernelError::Apply(err.to_string()))?;
    }
    deny_existing_create_file_names(caps, grant)?;
    Ok(())
}

/// Write actions the create-files allow opens on a matching name.
/// Seatbelt's `file-write*` does not cover `file-write-create`.
#[cfg(any(test, target_os = "macos"))]
fn macos_create_name_write_actions() -> &'static [&'static str] {
    &["file-write*", "file-write-create", "file-write-data"]
}

/// Denies for a name that already exists in a create-files directory.
/// Emitted after the allow. Each [`macos_create_name_write_actions`]
/// entry has to appear here, or that allow stays the last match.
/// Map, ioctl, and exec are denied too: the directory read-write grant
/// allows them before these platform rules.
#[cfg(any(test, target_os = "macos"))]
fn macos_existing_create_deny_actions() -> &'static [&'static str] {
    &[
        "file-write*",
        "file-write-data",
        "file-write-create",
        "file-read*",
        "file-read-metadata",
        "file-map-executable",
        "file-ioctl",
        "process-exec*",
    ]
}

#[cfg(target_os = "macos")]
fn deny_existing_create_file_names(
    caps: &mut nono::CapabilitySet,
    grant: &CreateFiles,
) -> Result<(), KernelError> {
    let entries = std::fs::read_dir(&grant.directory).map_err(|err| {
        KernelError::Apply(format!(
            "create-files directory {}: {err}",
            grant.directory.display()
        ))
    })?;
    for entry in entries {
        let entry = entry.map_err(|err| {
            KernelError::Apply(format!(
                "create-files directory {}: {err}",
                grant.directory.display()
            ))
        })?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return Err(KernelError::Apply(format!(
                "create-files name is not UTF-8 in {}",
                grant.directory.display()
            )));
        };
        if grant
            .prefix
            .as_deref()
            .is_some_and(|prefix| !name.starts_with(prefix))
        {
            continue;
        }
        let path = entry.path();
        let Some(raw) = path.to_str() else {
            return Err(KernelError::Apply(format!(
                "create-files path is not UTF-8: {}",
                path.display()
            )));
        };
        let escaped = escape_sbpl_literal(raw);
        for action in macos_existing_create_deny_actions() {
            let rule = format!("(deny {action} (literal \"{escaped}\"))");
            caps.add_platform_rule(&rule)
                .map_err(|err| KernelError::Apply(err.to_string()))?;
        }
    }
    Ok(())
}

/// Seatbelt dest-deny of workspace secrets. Platform rules emit last so
/// they win over the workspace ReadWrite allow (nono last-rule-wins).
/// Do not use `require-not` inside deny (invalid SBPL).
#[cfg(target_os = "macos")]
fn add_macos_dest_deny_rules(
    caps: &mut nono::CapabilitySet,
    denies: &[DestDeny],
    rw_roots: &[&Path],
    globs: &[String],
) -> Result<(), KernelError> {
    for deny in denies {
        for path in dest_deny_rule_paths(&deny.path) {
            let Some(raw) = path.to_str() else {
                return Err(KernelError::Apply(format!(
                    "dest-deny path is not UTF-8: {}",
                    path.display()
                )));
            };
            let escaped = escape_sbpl_literal(raw);
            let filter = if path.is_dir() {
                format!("subpath \"{escaped}\"")
            } else {
                format!("literal \"{escaped}\"")
            };
            for action in macos_dest_deny_actions() {
                let rule = format!("(deny {action} ({filter}))");
                caps.add_platform_rule(&rule)
                    .map_err(|e| KernelError::Apply(e.to_string()))?;
            }
        }
    }
    for root in rw_roots {
        add_macos_post_create_rules(caps, root, globs)?;
    }
    for command in macos_dest_deny_fcntl_commands() {
        caps.add_platform_rule(format!("(deny system-fcntl (fcntl-command {command}))"))
            .map_err(|e| KernelError::Apply(e.to_string()))?;
    }
    Ok(())
}

/// Literal `file-write-unlink` on a nested dest-deny parent.
///
/// Not `file-write-create`: that is the create-files allow on the directory.
/// Grant roots, including read-only extra roots, are skipped.
#[cfg(any(test, target_os = "macos"))]
fn macos_ancestor_unlink_rules(
    denies: &[crate::deny::DestDeny],
    grant_roots: &[PathBuf],
) -> Vec<String> {
    let mut rules = Vec::new();
    let mut seen = Vec::new();
    let push = |path: &Path, rules: &mut Vec<String>, seen: &mut Vec<String>| {
        if is_fs_root(path) || grant_root_matches(path, grant_roots) {
            return;
        }
        let Some(raw) = path.to_str() else {
            return;
        };
        let escaped = escape_sbpl_literal(raw);
        let rule = format!("(deny file-write-unlink (literal \"{escaped}\"))");
        if seen.iter().any(|got| got == &rule) {
            return;
        }
        seen.push(rule.clone());
        rules.push(rule);
    };
    for deny in denies {
        for path in dest_deny_rule_paths(&deny.path) {
            if path.is_dir() {
                push(&path, &mut rules, &mut seen);
            }
            if let Some(parent) = path.parent() {
                push(parent, &mut rules, &mut seen);
            }
        }
    }
    rules
}

#[cfg(any(test, target_os = "macos"))]
fn grant_root_matches(path: &Path, grant_roots: &[PathBuf]) -> bool {
    let forms = dest_deny_rule_paths(path);
    grant_roots.iter().any(|root| {
        let roots = dest_deny_rule_paths(root);
        forms
            .iter()
            .any(|form| roots.iter().any(|root| form == root))
    })
}

#[cfg(target_os = "macos")]
fn add_macos_ancestor_node_denies(
    caps: &mut nono::CapabilitySet,
    denies: &[crate::deny::DestDeny],
    grant_roots: &[PathBuf],
) -> Result<(), KernelError> {
    for rule in macos_ancestor_unlink_rules(denies, grant_roots) {
        caps.add_platform_rule(rule)
            .map_err(|e| KernelError::Apply(e.to_string()))?;
    }
    Ok(())
}

/// Name-based denies so a child `touch .env` then `cat .env` is still blocked.
#[cfg(target_os = "macos")]
fn add_macos_post_create_rules(
    caps: &mut nono::CapabilitySet,
    workspace: &Path,
    globs: &[String],
) -> Result<(), KernelError> {
    for workspace in dest_deny_rule_paths(workspace) {
        let Some(raw) = workspace.to_str() else {
            return Err(KernelError::Apply(format!(
                "workspace path is not UTF-8: {}",
                workspace.display()
            )));
        };
        let prefix = escape_regex_literal(raw);
        // One filter only. Combined (subpath)(regex) denied the whole tree.
        let mut regexes = macos_post_create_env_regexes(&prefix);
        for glob in globs {
            // Default `**/.env.*` is replaced by the template-aware segment
            // regexes. Any other glob, including a custom dotenv pattern,
            // still becomes a Seatbelt regex.
            if crate::deny::is_default_env_star_glob(glob) {
                continue;
            }
            if let Some(list) = crate::deny::dest_deny_glob_regexes(&prefix, glob) {
                regexes.extend(list);
            }
        }
        for regex in regexes {
            let regex = escape_sbpl_literal(&regex);
            for action in macos_dest_deny_actions() {
                let rule = format!("(deny {action} (regex \"{regex}\"))");
                caps.add_platform_rule(&rule)
                    .map_err(|e| KernelError::Apply(e.to_string()))?;
            }
        }
    }
    Ok(())
}

/// As-given path, canonicalize, and `/private` firmlink aliases.
/// Used for Seatbelt literals and Linux remount dests under `/tmp` /
/// `/var` / `/etc`.
#[cfg(any(unix, test))]
fn dest_deny_rule_paths(path: &Path) -> Vec<PathBuf> {
    let mut out = vec![path.to_path_buf()];
    if let Ok(canon) = dunce::canonicalize(path)
        && canon != path
    {
        out.push(canon);
    }
    let aliases: Vec<PathBuf> = out.iter().filter_map(|p| firmlink_alias(p)).collect();
    for alias in aliases {
        if !out.iter().any(|p| p == &alias) {
            out.push(alias);
        }
    }
    out
}

/// `/tmp` ↔ `/private/tmp`, `/var` ↔ `/private/var`, `/etc` ↔ `/private/etc`.
#[cfg(any(unix, test))]
fn firmlink_alias(path: &Path) -> Option<PathBuf> {
    let raw = path.to_str()?;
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

#[cfg(target_os = "macos")]
fn macos_post_create_env_regexes(prefix: &str) -> Vec<String> {
    let star = env_star_segment();
    vec![
        format!("^{prefix}/[.][Ee][Nn][Vv]$"),
        format!("^{prefix}/.*/[.][Ee][Nn][Vv]$"),
        format!("^{prefix}/{star}$"),
        format!("^{prefix}/.*/{star}$"),
    ]
}

/// One path segment: `.env` or `.env.<tail>` where the tail's last
/// dot-segment is not exactly `example`, `sample`, or `template`.
#[cfg(target_os = "macos")]
fn env_star_segment() -> String {
    let last = format!(
        "({one}|{two}|{three}|{four}|{five}|{sample}|{example}|{template}|{nine})",
        one = "[^.]",
        two = "[^.][^.]?",
        three = "[^.][^.][^.]?",
        four = "[^.][^.][^.][^.]?",
        five = "[^.][^.][^.][^.][^.]?",
        sample = not_exact_segment("sample"),
        example = not_exact_segment("example"),
        template = not_exact_segment("template"),
        nine = "[^.][^.][^.][^.][^.][^.][^.][^.][^.][^.]*",
    );
    format!(
        "[.][Ee][Nn][Vv]([.]([^.]{plus}\\.)*{last_seg})?",
        plus = "+",
        last_seg = last
    )
}

#[cfg(target_os = "macos")]
fn not_exact_segment(word: &str) -> String {
    let mut alts = Vec::new();
    let chars: Vec<char> = word.chars().collect();
    for (i, ch) in chars.iter().enumerate() {
        let mut part = String::new();
        for prev in &chars[..i] {
            part.push_str(&letter_class(*prev));
        }
        part.push_str(&neg_letter(*ch));
        for _ in 0..(chars.len() - i - 1) {
            part.push_str("[^.]");
        }
        alts.push(part);
    }
    format!("({})", alts.join("|"))
}

#[cfg(target_os = "macos")]
fn letter_class(ch: char) -> String {
    format!("[{}{}]", ch.to_ascii_uppercase(), ch.to_ascii_lowercase())
}

#[cfg(target_os = "macos")]
fn neg_letter(ch: char) -> String {
    format!("[^{}{}.]", ch.to_ascii_uppercase(), ch.to_ascii_lowercase())
}

/// File operations plus `network-outbound`.
///
/// A read-write grant allows `file-map-executable`, `file-ioctl`, and
/// `process-exec*` on that tree before platform rules. Seatbelt is
/// last-match, so a dest-deny that omits them leaves a secret executable.
/// `network-outbound` covers `connect(2)` to a Unix socket, which Seatbelt
/// does not treat as a file operation. `--net` must not open a socket
/// under a dest-denied path.
#[cfg(any(test, target_os = "macos"))]
fn macos_dest_deny_actions() -> &'static [&'static str] {
    &[
        "file-read*",
        "file-write*",
        "file-write-data",
        "file-write-create",
        "file-write-unlink",
        "file-write-mode",
        "file-write-owner",
        "file-write-flags",
        "file-write-times",
        "file-write-setugid",
        "file-map-executable",
        "file-ioctl",
        "process-exec*",
        "network-outbound",
    ]
}

/// `F_MAKECOMPRESSED` and `F_TRANSFEREXTENTS`. Deny-default does not stop them.
#[cfg(any(test, target_os = "macos"))]
fn macos_dest_deny_fcntl_commands() -> &'static [i32] {
    &[80, 110]
}

/// Child-only hardening after remount, before Landlock and exec.
/// `RLIMIT_CORE=0` survives exec. Linux dumpable does not.
#[cfg(unix)]
fn apply_child_hardening() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: RLIMIT_CORE on this thread, which is the forked child.
        if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: PR_SET_DUMPABLE on this thread, the forked child.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    #[cfg(target_os = "macos")]
    {
        const PT_DENY_ATTACH: libc::c_int = 31;
        // SAFETY: ptrace PT_DENY_ATTACH on this process, the forked child.
        if unsafe { libc::ptrace(PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(any(test, target_os = "macos"))]
fn escape_sbpl_literal(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(target_os = "macos")]
fn escape_regex_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(
            c,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '^' | '$'
        ) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn refuse_home_workspace(workspace: &Path) -> Result<(), KernelError> {
    let resolved = match std::fs::canonicalize(workspace) {
        Ok(p) => p,
        Err(_) => return Ok(()),
    };
    if crate::guard::is_user_home_dir(&resolved) {
        return Err(KernelError::Home(resolved));
    }
    Ok(())
}

/// Directories a fresh [`process_jail`] tries to grant as read.
///
/// The caller skips a path that is missing or not a directory.
pub fn system_read_dirs() -> Vec<PathBuf> {
    #[cfg(unix)]
    {
        [
            "/usr",
            "/bin",
            "/lib",
            "/lib64",
            "/sbin",
            "/System",
            "/Library",
            "/dev",
            "/proc",
            "/etc",
            "/opt/homebrew",
            "/usr/local",
            "/var/select",
            "/private/var/select",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect()
    }
    #[cfg(windows)]
    {
        let mut dirs = Vec::new();
        if let Some(root) = std::env::var_os("SystemRoot") {
            let root = PathBuf::from(root);
            dirs.push(root.join("System32"));
            dirs.push(root);
        }
        if let Some(pf) = std::env::var_os("ProgramFiles") {
            dirs.push(PathBuf::from(pf));
        }
        dirs
    }
    #[cfg(not(any(unix, windows)))]
    {
        Vec::new()
    }
}

fn append_extra_dest_denies(
    extra: &Path,
    policy: &DenyPolicy,
    dest_denies: &mut Vec<DestDeny>,
    remaining: &mut usize,
    loose_objects: &crate::deny::LooseObjectIndex,
) -> Result<(), KernelError> {
    #[cfg(unix)]
    let _hardlink_scans = crate::deny::HardlinkScanScope::new();
    if is_system_read_extra(extra) {
        return Ok(());
    }
    if is_system_temp_root(extra) {
        collect_system_temp_dest_denies(
            extra,
            policy,
            dest_denies,
            remaining,
            DEST_DENY_WALK_LIMIT,
        )?;
        return Ok(());
    }
    if extra_root_is_cache_tree(extra) {
        walk_cache_dest_denies(
            extra,
            policy,
            dest_denies,
            remaining,
            DEST_DENY_WALK_LIMIT,
            MissingDir::Fail,
        )?;
        return Ok(());
    }
    walk_dest_denies(
        extra,
        None,
        policy,
        dest_denies,
        remaining,
        DestWalk {
            limit: DEST_DENY_WALK_LIMIT,
            loose_objects,
            missing: MissingDir::Fail,
        },
    )
}

#[cfg(windows)]
fn read_grant_spellings(path: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(resolved) = canonicalize_dir(path) {
        if !is_fs_root(path) && path != resolved.as_path() {
            out.push(path.to_path_buf());
        }
        out.push(resolved);
    } else if !is_fs_root(path) {
        out.push(path.to_path_buf());
    }
    out
}

#[cfg(all(windows, test))]
fn push_unwalked_read_for_test(policy: &mut KernelPolicy, path: &Path) {
    policy.unwalked_reads.push(path.to_path_buf());
}

#[cfg(windows)]
fn mark_unwalked_read(policy: &mut KernelPolicy, path: &Path) {
    for spelling in read_grant_spellings(path) {
        if !policy
            .unwalked_reads
            .iter()
            .any(|have| windows::normalize_win_path(have) == windows::normalize_win_path(&spelling))
        {
            policy.unwalked_reads.push(spelling);
        }
    }
}

#[cfg(windows)]
fn clear_unwalked_read(policy: &mut KernelPolicy, path: &Path) {
    let spellings = read_grant_spellings(path);
    policy.unwalked_reads.retain(|have| {
        !spellings.iter().any(|spelling| {
            windows::normalize_win_path(have) == windows::normalize_win_path(spelling)
        })
    });
}

#[cfg(windows)]
fn collect_unwalked_read_denies(
    path: &Path,
    policy: &crate::deny::DenyPolicy,
    dest_denies: &mut Vec<DestDeny>,
) -> Result<(), KernelError> {
    let outcome: crate::deny::UnwalkedReadOutcome =
        crate::deny::unwalked_read_denies(path, policy, dest_denies, DEST_DENY_WALK_LIMIT)
            .map_err(|err| match err {
                crate::deny::UnwalkedWalkError::Io { dir, err } => dest_deny_walk_io(&dir, err),
                crate::deny::UnwalkedWalkError::Cap { dir, .. } => {
                    dest_deny_walk_cap(&dir, DEST_DENY_WALK_LIMIT)
                }
            })?;
    for row in outcome.rows {
        let mut spellings = Vec::new();
        let final_path = crate::deny::lexical_clean(&outcome.root_final.join(&row.relative));
        spellings.push(final_path);
        if outcome.lexical_same {
            let caller = if row.relative.as_os_str().is_empty() {
                crate::deny::lexical_clean(path)
            } else {
                crate::deny::lexical_clean(&path.join(&row.relative))
            };
            if caller != spellings[0] {
                spellings.push(caller);
            }
        }
        for full in spellings {
            let display = full.display().to_string();
            push_dest_deny(
                dest_denies,
                DestDeny {
                    kind: row.kind,
                    path: full,
                    display,
                    matched: row.matched.clone(),
                },
            );
        }
    }
    Ok(())
}

fn add_read_grant(grants: &mut Vec<KernelGrant>, path: &Path) -> Result<(), KernelError> {
    let resolved = canonicalize_dir(path)?;
    if crate::guard::is_user_home_dir(&resolved) {
        return Err(KernelError::Home(resolved));
    }
    if !is_fs_root(path) && path != resolved.as_path() {
        push_grant(grants, path.to_path_buf(), KernelAccess::Read);
    }
    if let Some(alias) = macos_public_alias(&resolved)
        && !is_fs_root(&alias)
        && alias != resolved
    {
        push_grant(grants, alias, KernelAccess::Read);
    }
    push_grant(grants, resolved, KernelAccess::Read);
    Ok(())
}

fn add_rw(grants: &mut Vec<KernelGrant>, path: &Path) -> Result<(), KernelError> {
    let resolved = canonicalize_dir(path)?;
    if crate::guard::is_user_home_dir(&resolved) {
        return Err(KernelError::Home(resolved));
    }
    // Grant the path as given so symlink lookups (`/tmp` -> `/private/tmp`) work.
    if !is_fs_root(path) && path != resolved.as_path() {
        push_grant(grants, path.to_path_buf(), KernelAccess::ReadWrite);
    }
    // CLI resolve_workspace_root returns canon only. On macOS, `/tmp/ws`
    // and `/var/folders/...` still appear on argv as the unprefixed form.
    if let Some(alias) = macos_public_alias(&resolved)
        && !is_fs_root(&alias)
        && alias != resolved
    {
        push_grant(grants, alias, KernelAccess::ReadWrite);
    }
    push_grant(grants, resolved, KernelAccess::ReadWrite);
    Ok(())
}

#[cfg(target_os = "macos")]
fn macos_public_alias(path: &Path) -> Option<PathBuf> {
    let s = path.to_str()?;
    s.strip_prefix("/private/")
        .map(|rest| PathBuf::from(format!("/{rest}")))
}

#[cfg(not(target_os = "macos"))]
fn macos_public_alias(_path: &Path) -> Option<PathBuf> {
    None
}

#[cfg(target_os = "macos")]
fn public_spelling(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    if let Some(rest) = text.strip_prefix("/private/") {
        return PathBuf::from(format!("/{rest}"));
    }
    path.to_path_buf()
}

#[cfg(target_os = "macos")]
fn deny_path_key(path: &Path) -> PathBuf {
    public_spelling(path)
}

#[cfg(windows)]
fn deny_path_key(path: &Path) -> PathBuf {
    dunce::simplified(path).to_path_buf()
}

/// `\\?\C:\repo` and `C:\repo` are one path. `starts_with` is not.
#[cfg(windows)]
fn win_spell(path: &Path) -> PathBuf {
    dunce::simplified(path).to_path_buf()
}

/// Canonical path equality or a real child. `..` is resolved first, so
/// `ws\..\outside` is not inside `ws`.
#[cfg(windows)]
fn replace_dir_covered(dir: &Path, grant: &Path) -> bool {
    let dir = dunce::canonicalize(dir).unwrap_or_else(|_| win_spell(dir));
    let grant = dunce::canonicalize(grant).unwrap_or_else(|_| win_spell(grant));
    dir == grant || dir.starts_with(&grant)
}

#[cfg(target_os = "macos")]
fn deny_path_inside(path: &Path, root: &Path) -> bool {
    path_strictly_inside(path, root)
}

#[cfg(windows)]
fn deny_path_inside(path: &Path, root: &Path) -> bool {
    // `dunce::simplified` keeps `\\?\` when a component ends in `.` or
    // ` `. Compare that object without dropping the last character.
    if crate::deny::directory_open_name(path).verbatim_component
        || crate::deny::directory_open_name(root).verbatim_component
    {
        let path = windows::normalize_win_path(path);
        let root = windows::normalize_win_path(root);
        return path != root && path.starts_with(&format!("{root}\\"));
    }
    let path = win_spell(path);
    let root = win_spell(root);
    path != root && path.starts_with(&root)
}

#[cfg(windows)]
fn windows_reparse(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_attributes() & 0x400 != 0
}

#[cfg(windows)]
#[cfg_attr(not(test), allow(dead_code))]
fn collect_replace_files(
    dir: &Path,
    recursive: bool,
    write_denies: &[PathBuf],
    dest_denies: &[crate::DestDeny],
    out: &mut Vec<PathBuf>,
) -> Result<(), KernelError> {
    let rd = std::fs::read_dir(dir)
        .map_err(|err| KernelError::Apply(format!("replace existing {}: {err}", dir.display())))?;
    for ent in rd {
        let ent = ent.map_err(|err| {
            KernelError::Apply(format!("replace existing {}: {err}", dir.display()))
        })?;
        let path = ent.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_dir() && !replace_file_skipped(&path, &meta, write_denies, dest_denies) {
            if recursive {
                collect_replace_files(&path, true, write_denies, dest_denies, out)?;
            }
            continue;
        }
        if replace_file_skipped(&path, &meta, write_denies, dest_denies) {
            continue;
        }
        out.push(path);
    }
    Ok(())
}

/// Skip a symlink, a reparse point, a dest-deny file, or a write-deny
/// file. A real directory is not skipped, so the caller can descend.
#[cfg(windows)]
fn replace_file_skipped(
    path: &Path,
    meta: &std::fs::Metadata,
    write_denies: &[PathBuf],
    dest_denies: &[DestDeny],
) -> bool {
    if meta.file_type().is_symlink() || windows_reparse(meta) {
        return true;
    }
    if meta.is_dir() {
        return false;
    }
    if !meta.is_file() {
        return true;
    }
    let spelled = win_spell(path);
    if dest_denies
        .iter()
        .any(|deny| win_spell(&deny.path) == spelled)
    {
        return true;
    }
    write_denies.iter().any(|deny| {
        let deny = win_spell(deny);
        spelled == deny || spelled.starts_with(&deny)
    })
}

#[cfg(target_os = "macos")]
fn path_strictly_inside(path: &Path, root: &Path) -> bool {
    let path = public_spelling(path);
    let root = public_spelling(root);
    path.starts_with(&root) && path != root
}

#[cfg(target_os = "macos")]
fn resolve_write_deny_path(path: &Path) -> PathBuf {
    if let Ok(canon) = path.canonicalize() {
        return canon;
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name())
        && let Ok(parent) = parent.canonicalize()
    {
        return parent.join(name);
    }
    path.to_path_buf()
}

#[cfg(windows)]
fn resolve_write_deny_path(path: &Path, grants: &[KernelGrant]) -> Result<PathBuf, KernelError> {
    let opened = crate::deny::directory_open_name(path);
    if !opened.capable {
        return Err(KernelError::Apply(format!(
            "write deny path is not capable: {}",
            path.display()
        )));
    }
    if opened.verbatim_component {
        // `dunce::canonicalize` on the whole path strips a trailing dot.
        // A lexical `\\?\` prefix still follows a parent junction, and
        // `SetFileAttributesW` would then land outside the grant.
        return windows::seal_verbatim_write_deny(path, grants);
    }
    // `canonicalize` follows a symlink, so a deny of the link would
    // stamp the target. Keep the reparse leaf.
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || windows_reparse(&meta))
    {
        if let (Some(parent), Some(name)) = (path.parent(), path.file_name())
            && let Ok(parent) = dunce::canonicalize(parent)
        {
            return Ok(parent.join(name));
        }
        return Ok(win_spell(path));
    }
    if let Ok(canon) = dunce::canonicalize(path) {
        return Ok(canon);
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name())
        && let Ok(parent) = dunce::canonicalize(parent)
    {
        return Ok(parent.join(name));
    }
    Ok(win_spell(path))
}

#[cfg(target_os = "linux")]
fn deny_path_inside(path: &Path, root: &Path) -> bool {
    path != root && path.starts_with(root)
}

#[cfg(target_os = "linux")]
fn deny_path_key(path: &Path) -> PathBuf {
    path.to_path_buf()
}

/// Parent resolved, final component kept. A symlink leaf stays a symlink.
#[cfg(any(test, target_os = "linux"))]
fn write_deny_stored_path(path: &Path) -> PathBuf {
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name())
        && let Ok(parent) = std::fs::canonicalize(parent)
    {
        return parent.join(name);
    }
    path.to_path_buf()
}

#[cfg(target_os = "linux")]
fn resolve_write_deny_path(path: &Path) -> PathBuf {
    write_deny_stored_path(path)
}

/// How a stored write deny is applied.
///
/// `SelfBind` mounts `inode` read-only. `link` is the denied symlink
/// name, pinned so it cannot be replaced. A directory mount on that
/// name returns EINVAL, so the name is pinned with a file mount.
#[cfg(any(test, target_os = "linux"))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct WriteDenyMount {
    inode: PathBuf,
    link: Option<PathBuf>,
    directory: bool,
}

#[cfg(any(test, target_os = "linux"))]
#[derive(Debug, Clone, PartialEq, Eq)]
enum WriteDenyPlan {
    SkipMissing,
    AlreadyHidden,
    /// Empty read-only node on the symlink path. The hidden target
    /// inode is not self-bound.
    CoverLink(PathBuf),
    SelfBind(WriteDenyMount),
}

#[cfg(any(test, target_os = "linux"))]
fn refuse_symlink_hop() -> std::io::Error {
    std::io::Error::other("write-deny symlink chain was refused; child was not started")
}

/// One `read_link`, joined and not yet normalized.
/// `canonicalize` would follow every later hop.
#[cfg(any(test, target_os = "linux"))]
fn join_link_text(link: &Path, raw: &Path) -> PathBuf {
    if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        match link.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join(raw),
            _ => raw.to_path_buf(),
        }
    }
}

/// Stat each component of the joined link text before `..` is popped.
/// A symlink followed by `..` is a hop, including one outside a grant,
/// because a lexical pop would apply to the link path. A symlink inside
/// a grant followed by another name is a hop. A symlink outside the
/// grant followed only by normal names is a directory prefix (`/var` on
/// macOS) and is not a hop. The final component is the next hop only
/// when it is inside a grant and the text has no `..`. A missing
/// component refuses the hop.
#[cfg(any(test, target_os = "linux"))]
fn link_text_has_symlink(joined: &Path, grants: &[PathBuf]) -> std::io::Result<bool> {
    let components: Vec<std::path::Component<'_>> = joined.components().collect();
    let has_parent = components
        .iter()
        .any(|component| matches!(component, std::path::Component::ParentDir));
    let mut current = PathBuf::new();
    for (index, component) in components.iter().copied().enumerate() {
        match component {
            std::path::Component::Prefix(prefix) => {
                current.push(prefix.as_os_str());
            }
            std::path::Component::RootDir => {
                current.push(component.as_os_str());
            }
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => match current.components().next_back() {
                Some(std::path::Component::Normal(_)) => {
                    current.pop();
                }
                Some(std::path::Component::ParentDir) | None => current.push(".."),
                _ => {}
            },
            std::path::Component::Normal(name) => {
                current.push(name);
                let rest = &components[index + 1..];
                let later_parent = rest
                    .iter()
                    .any(|next| matches!(next, std::path::Component::ParentDir));
                let more_normal = rest
                    .iter()
                    .any(|next| matches!(next, std::path::Component::Normal(_)));
                match std::fs::symlink_metadata(&current) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        let inside_grant =
                            grants.iter().any(|grant| deny_path_inside(&current, grant));
                        // `..` after a symlink is the wrong inode if it is
                        // popped lexically. A name after an in-grant symlink
                        // can leave the grant (`alias/ext.txt`). A prefix
                        // such as `/var` is outside the grant and has no `..`.
                        if later_parent || (more_normal && inside_grant) {
                            return Ok(true);
                        }
                        if !more_normal && (!inside_grant || has_parent) {
                            return Ok(true);
                        }
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        return Err(refuse_symlink_hop());
                    }
                    Err(err) => return Err(err),
                }
            }
        }
    }
    Ok(false)
}

#[cfg(any(test, target_os = "linux"))]
fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => match out.components().next_back() {
                Some(std::path::Component::Normal(_)) => {
                    out.pop();
                }
                Some(std::path::Component::ParentDir) | None => out.push(".."),
                _ => {}
            },
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[cfg(any(test, target_os = "linux"))]
fn hidden_contains(path: &Path, hidden: &[PathBuf]) -> bool {
    let key = lexical_normalize(path);
    hidden
        .iter()
        .any(|deny| deny == path || lexical_normalize(deny) == key)
}

/// True when a parent strictly inside a grant is a symlink.
/// The walk stops at the grant. A symlink above that root is not a hop.
#[cfg(any(test, target_os = "linux"))]
fn symlink_ancestor(path: &Path, grants: &[PathBuf]) -> std::io::Result<bool> {
    let mut current = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => return Ok(false),
    };
    loop {
        if !grants.iter().any(|grant| deny_path_inside(&current, grant)) {
            return Ok(false);
        }
        match std::fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => return Ok(true),
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(err),
        }
        match current.parent() {
            Some(parent) if parent != current && !parent.as_os_str().is_empty() => {
                current = parent.to_path_buf();
            }
            _ => return Ok(false),
        }
    }
}

#[cfg(any(test, target_os = "linux"))]
fn write_deny_mount_plan(
    path: &Path,
    grants: &[PathBuf],
    hidden: &[PathBuf],
) -> std::io::Result<WriteDenyPlan> {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Ok(WriteDenyPlan::SkipMissing);
    };
    if !meta.file_type().is_symlink() {
        if hidden_contains(path, hidden) {
            return Ok(WriteDenyPlan::AlreadyHidden);
        }
        return Ok(WriteDenyPlan::SelfBind(WriteDenyMount {
            inode: path.to_path_buf(),
            link: None,
            directory: meta.is_dir(),
        }));
    }
    if hidden_contains(path, hidden) {
        return Ok(WriteDenyPlan::AlreadyHidden);
    }
    // 40 matches the kernel's symlink walk. One more hop is a loop.
    let mut current = path.to_path_buf();
    let mut seen = vec![lexical_normalize(path)];
    let target = loop {
        if seen.len() > 40 {
            return Err(refuse_symlink_hop());
        }
        let raw = std::fs::read_link(&current).map_err(|_| refuse_symlink_hop())?;
        let joined = join_link_text(&current, &raw);
        // `jump/../secret.txt` must stat `jump` before `..` pops it.
        // `..` after a symlink is still a hop outside the grant.
        // A directory prefix outside the grant, such as `/var`, is not.
        if link_text_has_symlink(&joined, grants).map_err(|_| refuse_symlink_hop())? {
            return Err(refuse_symlink_hop());
        }
        let target = lexical_normalize(&joined);
        if seen.contains(&target) {
            return Err(refuse_symlink_hop());
        }
        // An ancestor symlink inside a grant is resolved by a later stat.
        // Refuse before that stat. The walk stops at the grant root.
        if symlink_ancestor(&target, grants).map_err(|_| refuse_symlink_hop())? {
            return Err(refuse_symlink_hop());
        }
        let target_meta = match std::fs::symlink_metadata(&target) {
            Ok(meta) => meta,
            Err(_) => return Err(refuse_symlink_hop()),
        };
        let inside = grants.iter().any(|grant| deny_path_inside(&target, grant));
        if !inside {
            return Err(refuse_symlink_hop());
        }
        if target_meta.file_type().is_symlink() {
            seen.push(target.clone());
            current = target;
            continue;
        }
        if !target_meta.is_file() && !target_meta.is_dir() {
            return Err(refuse_symlink_hop());
        }
        break (target, target_meta.is_dir());
    };
    let (target, directory) = target;
    if hidden_contains(&target, hidden) {
        // The dest-deny hide covers the inode. Cover the symlink name
        // too, and do not self-bind the hidden file.
        return Ok(WriteDenyPlan::CoverLink(path.to_path_buf()));
    }
    Ok(WriteDenyPlan::SelfBind(WriteDenyMount {
        inode: target,
        link: Some(path.to_path_buf()),
        directory,
    }))
}

#[cfg(unix)]
enum UnixDockerIo {
    Inherit,
    Collect,
    Forward,
    Pty,
}

#[cfg(unix)]
enum UnixStart {
    Docker((KernelApply, ExitStatus, Option<std::process::Output>, bool)),
    Seatbelt(Box<UnixHold>),
}

#[cfg(unix)]
struct UnixHold {
    policy: KernelPolicy,
    _temp: PrivateTemp,
    _inodes: DestInodeHide,
}

/// Clears the read bits on existing dest-deny files for the jail lifetime.
///
/// A hard link created after launch shares the inode, so the new name
/// cannot be read. Landlock, Seatbelt, and the Docker guest all use
/// this. Overlapping jails share one saved mode and restore it when
/// the last holder drops.
#[cfg(unix)]
struct DestInodeHide {
    paths: Vec<PathBuf>,
}

#[cfg(unix)]
impl DestInodeHide {
    fn seatbelt(policy: &KernelPolicy) -> Result<Self, KernelError> {
        Self::hide(policy)
    }

    #[cfg(feature = "docker")]
    fn docker(policy: &KernelPolicy) -> Result<Self, KernelError> {
        Self::hide(policy)
    }

    fn hide(policy: &KernelPolicy) -> Result<Self, KernelError> {
        let paths: Vec<PathBuf> = policy
            .dest_denies()
            .iter()
            .map(|deny| deny.path.clone())
            .collect();
        Self::hide_paths(&paths)
    }
}

#[cfg(unix)]
struct ModeHold {
    count: usize,
}

#[cfg(unix)]
fn mode_table() -> &'static std::sync::Mutex<Vec<(PathBuf, ModeHold)>> {
    static TABLE: std::sync::Mutex<Vec<(PathBuf, ModeHold)>> = std::sync::Mutex::new(Vec::new());
    &TABLE
}

#[cfg(unix)]
fn same_inode(left: &Path, right: &Path) -> bool {
    if left == right {
        return true;
    }
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(left), std::fs::metadata(right)) {
        (Ok(left_meta), Ok(right_meta)) => {
            left_meta.dev() == right_meta.dev() && left_meta.ino() == right_meta.ino()
        }
        _ => false,
    }
}

#[cfg(unix)]
fn acquire_mode(path: &Path) -> Result<bool, KernelError> {
    use std::os::unix::fs::PermissionsExt;
    let mut table = mode_table().lock().unwrap_or_else(|err| err.into_inner());
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(KernelError::Apply(format!(
                "{}: {err}; child was not started",
                path.display()
            )));
        }
    };
    if !meta.file_type().is_file() {
        return Ok(false);
    }
    if let Some((_, slot)) = table.iter_mut().find(|(got, _)| same_inode(got, path)) {
        slot.count = slot.count.saturating_add(1);
        return Ok(true);
    }
    let mode = meta.permissions().mode() & 0o7777;
    hold_mode_across_processes(path, &meta, mode, std::process::id())?;
    table.push((path.to_path_buf(), ModeHold { count: 1 }));
    Ok(true)
}

#[cfg(unix)]
fn release_mode(path: &Path) {
    let mut table = mode_table().lock().unwrap_or_else(|err| err.into_inner());
    let Some(index) = table.iter().position(|(got, _)| same_inode(got, path)) else {
        return;
    };
    if table[index].1.count > 1 {
        table[index].1.count -= 1;
        return;
    }
    let (saved_path, _hold) = table.swap_remove(index);
    drop(table);
    release_mode_across_processes(&saved_path, std::process::id());
}

#[cfg(unix)]
fn hold_mode_across_processes(
    path: &Path,
    meta: &std::fs::Metadata,
    current_mode: u32,
    pid: u32,
) -> Result<u32, KernelError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let saved = with_mode_record(meta.dev(), meta.ino(), |record| {
        record
            .pids
            .retain(|holder| mode_pid_running(*holder) || *holder == pid);
        let saved = if record.pids.is_empty() {
            if record.existed && current_mode & 0o777 == 0 {
                record.mode
            } else {
                current_mode & 0o7777
            }
        } else {
            record.mode
        };
        if !record.pids.contains(&pid) {
            record.pids.push(pid);
        }
        record.mode = saved;
        Ok(saved)
    })?;
    // The record is durable before the hide. A failed chmod only removes
    // this pid from the record. Restoring the file mode uses the same
    // chmod, and a second failure would leave the pid in place.
    let mut perms = meta.permissions();
    perms.set_mode(0o0);
    if let Err(err) = std::fs::set_permissions(path, perms) {
        return Err(match drop_mode_pid(meta.dev(), meta.ino(), pid) {
            Ok(()) => {
                KernelError::Apply(format!("{}: {err}; child was not started", path.display()))
            }
            Err(roll_err) => KernelError::Apply(format!(
                "{}: {err}; mode hold rollback failed: {roll_err}; child was not started",
                path.display()
            )),
        });
    }
    Ok(saved)
}

#[cfg(unix)]
fn drop_mode_pid(dev: u64, ino: u64, pid: u32) -> Result<(), KernelError> {
    with_mode_record(dev, ino, |record| {
        record
            .pids
            .retain(|holder| mode_pid_running(*holder) && *holder != pid);
        if record.pids.is_empty() {
            record.delete = true;
        }
        Ok(())
    })
}

#[cfg(unix)]
fn release_mode_across_processes(path: &Path, pid: u32) {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    let _ = with_mode_record(meta.dev(), meta.ino(), |record| {
        record
            .pids
            .retain(|holder| mode_pid_running(*holder) && *holder != pid);
        if record.pids.is_empty() {
            let mut perms = meta.permissions();
            perms.set_mode(record.mode & 0o7777);
            std::fs::set_permissions(path, perms)
                .map_err(|err| KernelError::Apply(format!("{}: {err}", path.display())))?;
            record.delete = true;
        }
        Ok(())
    });
}

#[cfg(unix)]
struct ModeRecord {
    mode: u32,
    pids: Vec<u32>,
    existed: bool,
    delete: bool,
}

#[cfg(unix)]
fn mode_hold_dir() -> PathBuf {
    #[cfg(test)]
    if let Some(dir) = MODE_HOLD_DIR.with(|slot| slot.borrow().clone()) {
        return dir;
    }
    let mut dir = std::env::temp_dir();
    dir.push("workpen-mode-hold");
    dir
}

#[cfg(unix)]
fn ensure_mode_hold_dir() -> Result<(), KernelError> {
    use std::os::unix::fs::OpenOptionsExt;
    let dir = mode_hold_dir();
    match std::fs::create_dir(&dir) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(KernelError::Apply(format!("mode hold: {err}"))),
    }
    // O_NOFOLLOW rejects a symlink at this path. fchmod changes that
    // directory inode, not a directory the link points at.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(&dir)
        .map_err(|err| KernelError::Apply(format!("mode hold: {err}")))?;
    let rc = unsafe { libc::fchmod(file.as_raw_fd(), 0o700) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(KernelError::Apply(format!("mode hold: {err}")));
    }
    Ok(())
}

#[cfg(unix)]
fn with_mode_record<T>(
    dev: u64,
    ino: u64,
    body: impl FnOnce(&mut ModeRecord) -> Result<T, KernelError>,
) -> Result<T, KernelError> {
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::unix::io::AsRawFd;
    ensure_mode_hold_dir()?;
    let path = mode_hold_dir().join(format!("{dev:x}-{ino:x}"));
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .map_err(|err| KernelError::Apply(format!("mode hold: {err}")))?;
    let locked = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if locked != 0 {
        return Err(KernelError::Apply("mode hold lock failed".into()));
    }
    let mut text = String::new();
    file.read_to_string(&mut text)
        .map_err(|err| KernelError::Apply(format!("mode hold: {err}")))?;
    let mut record = parse_mode_record(&text);
    let result = body(&mut record);
    if result.is_ok() {
        let written = if record.delete {
            std::fs::remove_file(&path).or_else(|err| {
                if err.kind() == std::io::ErrorKind::NotFound {
                    Ok(())
                } else {
                    Err(err)
                }
            })
        } else {
            let bytes = format_mode_record(&record);
            file.seek(SeekFrom::Start(0))
                .and_then(|_| file.write_all(bytes.as_bytes()))
                .and_then(|_| file.set_len(bytes.len() as u64))
        };
        if let Err(err) = written {
            // A failed write can leave a prefix of the new record. Put the
            // previous bytes back before returning the error.
            if !record.delete {
                let _ = file
                    .seek(SeekFrom::Start(0))
                    .and_then(|_| file.write_all(text.as_bytes()))
                    .and_then(|_| file.set_len(text.len() as u64));
            }
            unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
            return Err(KernelError::Apply(format!("mode hold: {err}")));
        }
    }
    unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
    result
}

#[cfg(unix)]
fn parse_mode_record(text: &str) -> ModeRecord {
    let mut mode = 0u32;
    let mut pids = Vec::new();
    let mut existed = false;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("mode ") {
            if let Ok(value) = u32::from_str_radix(rest.trim(), 8) {
                mode = value;
                existed = true;
            }
        } else if let Some(rest) = line.strip_prefix("pid ")
            && let Ok(pid) = rest.trim().parse::<u32>()
        {
            pids.push(pid);
        }
    }
    ModeRecord {
        mode,
        pids,
        existed,
        delete: false,
    }
}

#[cfg(unix)]
fn format_mode_record(record: &ModeRecord) -> String {
    let mut out = format!("mode {:o}\n", record.mode);
    for pid in &record.pids {
        out.push_str(&format!("pid {pid}\n"));
    }
    out
}

#[cfg(unix)]
fn mode_pid_running(pid: u32) -> bool {
    #[cfg(test)]
    if let Some(alive) = MODE_ALIVE.with(|slot| slot.borrow().clone()) {
        return alive.contains(&pid);
    }
    if pid == 0 {
        return false;
    }
    let rc = unsafe { libc::kill(pid as i32, 0) };
    rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(all(test, unix))]
thread_local! {
    static MODE_ALIVE: std::cell::RefCell<Option<Vec<u32>>> = const { std::cell::RefCell::new(None) };
    static MODE_HOLD_DIR: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

#[cfg(unix)]
impl DestInodeHide {
    fn hide_paths(paths: &[PathBuf]) -> Result<Self, KernelError> {
        let mut held = Vec::new();
        for path in paths {
            match acquire_mode(path) {
                Ok(true) => held.push(path.clone()),
                Ok(false) => {}
                Err(err) => {
                    for path in held.iter().rev() {
                        release_mode(path);
                    }
                    return Err(err);
                }
            }
        }
        Ok(Self { paths: held })
    }
}

#[cfg(unix)]
impl Drop for DestInodeHide {
    fn drop(&mut self) {
        for path in self.paths.drain(..).rev() {
            release_mode(&path);
        }
    }
}

#[cfg(all(test, unix))]
mod inode_hide_tests {
    use std::os::unix::fs::PermissionsExt;

    use super::DestInodeHide;

    struct ResetHoldDir;
    impl Drop for ResetHoldDir {
        fn drop(&mut self) {
            super::MODE_HOLD_DIR.with(|slot| *slot.borrow_mut() = None);
        }
    }

    #[test]
    fn overlapping_hides_restore_after_the_last_drop() {
        let dir = tempfile::tempdir().expect("temp");
        // A leftover hold file in the shared temp directory can keep
        // another pid on a reused inode, so this test uses its own.
        super::MODE_HOLD_DIR.with(|slot| *slot.borrow_mut() = Some(dir.path().join("mode-hold")));
        let _reset = ResetHoldDir;
        let path = dir.path().join(".env");
        std::fs::write(&path, b"secret").expect("write");
        let mut perms = std::fs::metadata(&path).expect("meta").permissions();
        perms.set_mode(0o644);
        std::fs::set_permissions(&path, perms).expect("mode");
        let first = DestInodeHide::hide_paths(std::slice::from_ref(&path)).expect("first");
        let second = DestInodeHide::hide_paths(std::slice::from_ref(&path)).expect("second");
        drop(first);
        let mid = std::fs::metadata(&path).expect("mid").permissions().mode() & 0o777;
        assert_eq!(
            mid, 0,
            "first drop restored the file while the second hide remained"
        );
        drop(second);
        let end = std::fs::metadata(&path).expect("end").permissions().mode() & 0o777;
        assert_eq!(end, 0o644);
    }

    #[test]
    fn mode_hold_keeps_setuid_until_the_last_pid() {
        let dir = tempfile::tempdir().expect("temp");
        let path = dir.path().join(".env");
        std::fs::write(&path, b"secret").expect("write");
        let mut perms = std::fs::metadata(&path).expect("meta").permissions();
        perms.set_mode(0o4755);
        std::fs::set_permissions(&path, perms).expect("mode");
        let meta = std::fs::symlink_metadata(&path).expect("meta");
        let _guard = AlivePids::new(vec![11, 22]);
        let saved = super::hold_mode_across_processes(&path, &meta, 0o4755, 11).expect("hold");
        assert_eq!(saved, 0o4755);
        assert_eq!(mode_of(&path), 0);
        let meta = std::fs::symlink_metadata(&path).expect("meta");
        let saved = super::hold_mode_across_processes(&path, &meta, 0, 22).expect("join");
        assert_eq!(saved, 0o4755);
        super::release_mode_across_processes(&path, 11);
        assert_eq!(mode_of(&path), 0);
        super::release_mode_across_processes(&path, 22);
        assert_eq!(mode_of(&path), 0o4755);
    }

    #[test]
    fn dead_mode_holder_does_not_sample_the_hidden_mode() {
        let dir = tempfile::tempdir().expect("temp");
        let path = dir.path().join(".env");
        std::fs::write(&path, b"secret").expect("write");
        let mut perms = std::fs::metadata(&path).expect("meta").permissions();
        perms.set_mode(0o4755);
        std::fs::set_permissions(&path, perms).expect("mode");
        let meta = std::fs::symlink_metadata(&path).expect("meta");
        let _guard = AlivePids::new(vec![11]);
        super::hold_mode_across_processes(&path, &meta, 0o4755, 11).expect("hold");
        assert_eq!(mode_of(&path), 0);
        let _guard = AlivePids::new(vec![22]);
        let meta = std::fs::symlink_metadata(&path).expect("meta");
        let saved = super::hold_mode_across_processes(&path, &meta, 0, 22).expect("revive");
        assert_eq!(saved, 0o4755);
        assert_eq!(mode_of(&path), 0);
        super::release_mode_across_processes(&path, 22);
        assert_eq!(mode_of(&path), 0o4755);
    }

    #[test]
    fn failed_hide_drops_the_pid_and_keeps_the_file_mode() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().expect("temp");
        let path = dir.path().join(".env");
        std::fs::write(&path, b"secret").expect("write");
        let mut perms = std::fs::metadata(&path).expect("meta").permissions();
        perms.set_mode(0o644);
        std::fs::set_permissions(&path, perms).expect("mode");
        let meta = std::fs::symlink_metadata(&path).expect("meta");
        let record = super::mode_hold_dir().join(format!("{:x}-{:x}", meta.dev(), meta.ino()));
        let _guard = AlivePids::new(vec![11, 22]);
        super::with_mode_record(meta.dev(), meta.ino(), |slot| {
            slot.mode = 0o4755;
            slot.pids.push(22);
            Ok(())
        })
        .expect("seed");
        let missing = dir.path().join("missing");
        let err = super::hold_mode_across_processes(&missing, &meta, 0o644, 11).expect_err("chmod");
        assert_eq!(mode_of(&path), 0o644, "{err}");
        let text = std::fs::read_to_string(&record).expect("record");
        assert!(text.contains("pid 22"), "{err} {text}");
        assert!(!text.contains("pid 11"), "{err} {text}");
        assert!(text.contains("mode 4755"), "{err} {text}");
    }

    #[test]
    fn mode_hold_directory_symlink_is_not_followed() {
        let root = tempfile::tempdir().expect("temp");
        let target = root.path().join("target");
        std::fs::create_dir(&target).expect("target");
        let mut perms = std::fs::metadata(&target).expect("meta").permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&target, perms).expect("mode");
        let link = root.path().join("hold");
        std::os::unix::fs::symlink(&target, &link).expect("link");
        let _guard = HoldDir::new(link);
        let err = super::with_mode_record(1, 2, |_record| Ok(())).expect_err("symlink");
        let mode = std::fs::metadata(&target)
            .expect("target")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755, "{err}");
        assert!(target.read_dir().expect("read").next().is_none(), "{err}");
    }

    fn mode_of(path: &std::path::Path) -> u32 {
        std::fs::symlink_metadata(path)
            .expect("meta")
            .permissions()
            .mode()
            & 0o7777
    }

    struct AlivePids;

    impl AlivePids {
        fn new(pids: Vec<u32>) -> Self {
            super::MODE_ALIVE.with(|slot| *slot.borrow_mut() = Some(pids));
            Self
        }
    }

    impl Drop for AlivePids {
        fn drop(&mut self) {
            super::MODE_ALIVE.with(|slot| *slot.borrow_mut() = None);
        }
    }

    struct HoldDir;

    impl HoldDir {
        fn new(path: std::path::PathBuf) -> Self {
            super::MODE_HOLD_DIR.with(|slot| *slot.borrow_mut() = Some(path));
            Self
        }
    }

    impl Drop for HoldDir {
        fn drop(&mut self) {
            super::MODE_HOLD_DIR.with(|slot| *slot.borrow_mut() = None);
        }
    }
}

#[cfg(unix)]
struct PrivateTemp {
    path: Option<PathBuf>,
}

#[cfg(unix)]
impl Drop for PrivateTemp {
    fn drop(&mut self) {
        let Some(path) = self.path.take() else {
            return;
        };
        let owned = path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("workpen-child-temp-"));
        if owned {
            let _ = std::fs::remove_dir_all(path);
        }
    }
}

#[cfg(unix)]
static PRIVATE_TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(unix)]
fn child_sets_temp(cmd: &Command) -> bool {
    const NAMES: &[&str] = &["TMPDIR", "TEMP", "TMP"];
    cmd.get_envs().any(|(key, value)| {
        value.is_some()
            && NAMES
                .iter()
                .any(|name| key.to_string_lossy().eq_ignore_ascii_case(name))
    })
}

#[cfg(unix)]
fn attach_private_temp(
    policy: &mut KernelPolicy,
    cmd: &mut Command,
) -> Result<PrivateTemp, KernelError> {
    if child_sets_temp(cmd) {
        return Ok(PrivateTemp { path: None });
    }
    let seq = PRIVATE_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let path =
        std::env::temp_dir().join(format!("workpen-child-temp-{}-{seq}", std::process::id()));
    std::fs::create_dir(&path).map_err(|err| KernelError::Apply(format!("private temp: {err}")))?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
        .map_err(|err| KernelError::Apply(format!("private temp: {err}")))?;
    let text = path.to_string_lossy().to_string();
    cmd.env("TMPDIR", &text);
    cmd.env("TEMP", &text);
    cmd.env("TMP", &text);
    if let Err(err) = add_rw(&mut policy.grants, &path) {
        let _ = std::fs::remove_dir_all(&path);
        return Err(err);
    }
    #[cfg(target_os = "macos")]
    {
        policy.search_only = search_ancestors(&path);
    }
    Ok(PrivateTemp { path: Some(path) })
}

#[cfg(target_os = "macos")]
fn search_ancestors(path: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut cursor = path.parent();
    while let Some(dir) = cursor {
        if is_fs_root(dir) {
            break;
        }
        for spelling in dest_deny_rule_paths(dir) {
            if !out.iter().any(|got| got == &spelling) {
                out.push(spelling);
            }
        }
        cursor = dir.parent();
    }
    out
}

#[cfg(unix)]
fn run_unix_docker(
    policy: &KernelPolicy,
    cmd: &mut Command,
    timeout: Option<Duration>,
    io: UnixDockerIo,
) -> Result<(KernelApply, ExitStatus, Option<std::process::Output>, bool), KernelError> {
    if matches!(io, UnixDockerIo::Pty) {
        return Err(KernelError::Apply(
            "tty is not available with the docker backend; child was not started".into(),
        ));
    }
    #[cfg(not(feature = "docker"))]
    {
        let _ = (policy, cmd, timeout, io);
        Err(KernelError::WindowsBackend("feature docker is off".into()))
    }
    #[cfg(feature = "docker")]
    {
        let prepared = windows_docker::prepare_docker_run(policy, cmd, timeout)?;
        let _hide = DestInodeHide::docker(policy)?;
        let mut docker = Command::new(&prepared.cli);
        docker.args(&prepared.args);
        docker.env_clear();
        for (key, value) in &prepared.cli_env {
            docker.env(key, value);
        }
        docker.current_dir(&prepared.workspace);
        if matches!(io, UnixDockerIo::Collect | UnixDockerIo::Forward) {
            docker.stdout(std::process::Stdio::piped());
            docker.stderr(std::process::Stdio::piped());
        }
        let mut child = match docker.spawn() {
            Ok(child) => child,
            Err(err) => {
                let _ = windows_docker::cleanup_docker_run(&prepared, false);
                return Err(KernelError::Apply(err.to_string()));
            }
        };
        let ran = match io {
            UnixDockerIo::Inherit => wait_docker_status(&mut child, timeout)
                .map(|(status, timed_out)| (status, None, timed_out)),
            UnixDockerIo::Collect => {
                let stdout = child.stdout.take().map(drain_pipe);
                let stderr = child.stderr.take().map(drain_pipe);
                wait_docker_status(&mut child, timeout).map(|(status, timed_out)| {
                    (
                        status,
                        Some(std::process::Output {
                            status,
                            stdout: join_drain(stdout),
                            stderr: join_drain(stderr),
                        }),
                        timed_out,
                    )
                })
            }
            UnixDockerIo::Forward => {
                let started = Instant::now();
                let stop = forward_stop();
                let stdout = child
                    .stdout
                    .take()
                    .map(|pipe| copy_pipe(pipe, std::io::stdout(), Arc::clone(&stop)));
                let stderr = child
                    .stderr
                    .take()
                    .map(|pipe| copy_pipe(pipe, std::io::stderr(), Arc::clone(&stop)));
                let waited = wait_docker_status(&mut child, timeout);
                let copy_late = if let Some(limit) = timeout {
                    finish_copies(&stop, stdout, stderr, started + limit)
                } else {
                    join_copy(stdout);
                    join_copy(stderr);
                    false
                };
                waited.map(|(status, timed_out)| (status, None, timed_out || copy_late))
            }
            UnixDockerIo::Pty => unreachable!("pty returns before docker spawn"),
        };
        let cleanup = windows_docker::cleanup_docker_run(&prepared, true);
        let (status, output, timed_out) = windows_docker::finish_docker_attempt(ran, cleanup)?;
        Ok((KernelApply::Applied, status, output, timed_out))
    }
}

#[cfg(all(unix, feature = "docker"))]
fn wait_docker_status(
    child: &mut std::process::Child,
    timeout: Option<Duration>,
) -> Result<(ExitStatus, bool), KernelError> {
    let Some(limit) = timeout else {
        let status = child
            .wait()
            .map_err(|err| KernelError::Apply(err.to_string()))?;
        return Ok((status, false));
    };
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok((status, false)),
            Ok(None) if started.elapsed() >= limit => {
                let _ = child.kill();
                let status = child
                    .wait()
                    .map_err(|err| KernelError::Apply(err.to_string()))?;
                return Ok((status, true));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(err) => return Err(KernelError::Apply(err.to_string())),
        }
    }
}

fn add_read_if_dir(grants: &mut Vec<KernelGrant>, path: &Path) {
    let Ok(meta) = std::fs::metadata(path) else {
        return;
    };
    if !meta.is_dir() {
        return;
    }
    let resolved = std::fs::canonicalize(path).ok();
    if resolved.as_ref().is_some_and(|p| is_fs_root(p)) {
        return;
    }
    // Grant the path as given so symlink lookups (`/etc` -> `/private/etc`) work.
    if !is_fs_root(path) {
        push_grant(grants, path.to_path_buf(), KernelAccess::Read);
    }
    if let Some(resolved) = resolved {
        push_grant(grants, resolved, KernelAccess::Read);
    }
}

fn push_grant(grants: &mut Vec<KernelGrant>, path: PathBuf, access: KernelAccess) {
    if let Some(existing) = grants.iter_mut().find(|g| g.path == path) {
        if access == KernelAccess::ReadWrite {
            existing.access = KernelAccess::ReadWrite;
        }
        return;
    }
    grants.push(KernelGrant { path, access });
}

fn canonicalize_dir(path: &Path) -> Result<PathBuf, KernelError> {
    let resolved = std::fs::canonicalize(path)
        .map_err(|e| KernelError::Root(format!("{}: {e}", path.display())))?;
    if !resolved.is_dir() {
        return Err(KernelError::Root(format!(
            "{} is not a directory",
            path.display()
        )));
    }
    if is_fs_root(&resolved) {
        return Err(KernelError::FsRoot(resolved));
    }
    Ok(resolved)
}

fn is_fs_root(path: &Path) -> bool {
    match path.parent() {
        None => true,
        Some(parent) => parent.as_os_str().is_empty(),
    }
}

/// `C:\` and `\\?\C:\`. Those are not file parents we can jail.
pub(super) fn is_drive_root(path: &Path) -> bool {
    let text = path.to_string_lossy().replace('/', "\\");
    let text = text
        .strip_prefix("\\\\?\\")
        .unwrap_or(text.as_str())
        .trim_end_matches('\\');
    text.len() == 2 && text.as_bytes().get(1) == Some(&b':')
}

fn same_existing_path(left: &Path, right: &Path) -> bool {
    if left == right {
        return true;
    }
    match (std::fs::canonicalize(left), std::fs::canonicalize(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

/// The file's parent only.
///
/// Higher directories such as the user profile are not rewritten.
/// `SetNamedSecurityInfo` on those trees is slow, and a jail that can
/// already open a temp workspace can traverse them.
#[cfg(windows)]
fn file_ancestor_dirs(file: &Path) -> Vec<PathBuf> {
    match file.parent() {
        Some(dir) if !is_fs_root(dir) && !is_drive_root(dir) && !dir.as_os_str().is_empty() => {
            vec![dir.to_path_buf()]
        }
        _ => Vec::new(),
    }
}

#[cfg(windows)]
fn record_file_traverse(dirs: &mut Vec<(PathBuf, bool)>, file: &Path) {
    let mut required = true;
    for dir in file_ancestor_dirs(file) {
        if let Some(existing) = dirs.iter_mut().find(|(path, _)| path == &dir) {
            if required {
                existing.1 = true;
            }
        } else {
            dirs.push((dir, required));
        }
        required = false;
    }
}

#[cfg(all(test, unix))]
mod timeout_deadline_tests {
    use std::time::Duration;

    use super::{KernelError, timeout_deadline};

    #[test]
    fn one_second_fits() {
        let _ = timeout_deadline(Duration::from_secs(1)).expect("one second fits");
    }

    #[test]
    fn max_seconds_does_not_fit() {
        let err = timeout_deadline(Duration::from_secs(u64::MAX)).expect_err("overflow");
        assert!(
            matches!(err, KernelError::Apply(ref msg) if msg.contains("does not fit")),
            "{err:?}"
        );
    }
}

#[cfg(test)]
mod child_env_pairs_tests {
    use super::{child_env_pairs, is_denied_child_env};
    use std::ffi::OsString;
    use std::process::Command;

    fn inherited_marker() -> Option<(OsString, OsString)> {
        std::env::vars_os().find(|(name, value)| {
            !value.is_empty()
                && !is_denied_child_env(name)
                && !name.to_string_lossy().eq_ignore_ascii_case("PATH")
                && !name.to_string_lossy().eq_ignore_ascii_case("SystemRoot")
        })
    }

    fn has_key(pairs: &[(OsString, OsString)], key: &str) -> bool {
        pairs
            .iter()
            .any(|(name, _)| name.to_string_lossy().eq_ignore_ascii_case(key))
    }

    #[test]
    fn env_clear_drops_inherited_names_and_keeps_explicit_inserts() {
        let Some((key, _)) = inherited_marker() else {
            return;
        };
        let name = key.to_string_lossy().into_owned();
        let mut cmd = Command::new("cmd");
        cmd.env_clear();
        if let Some(path) = std::env::var_os("PATH") {
            cmd.env("PATH", path);
        }
        cmd.env("CUSTOM_API_KEY", "kept-explicit");
        cmd.env("LD_PRELOAD", "/tmp/nope");
        let pairs = child_env_pairs(&mut cmd);
        assert!(!has_key(&pairs, &name), "{name} stayed after env_clear");
        assert!(
            !has_key(&pairs, "SystemRoot"),
            "SystemRoot stayed without being set again"
        );
        if std::env::var_os("PATH").is_some() {
            assert!(has_key(&pairs, "PATH"), "explicit PATH was dropped");
        }
        assert!(
            pairs
                .iter()
                .any(|(k, v)| k == "CUSTOM_API_KEY" && v == "kept-explicit"),
            "explicit CUSTOM_API_KEY was dropped after env_clear"
        );
        assert!(
            !has_key(&pairs, "LD_PRELOAD"),
            "loader must stay dropped after env_clear"
        );
    }

    #[test]
    fn inherited_name_stays_without_env_clear() {
        let Some(path) = std::env::var_os("PATH") else {
            return;
        };
        let mut cmd = Command::new("cmd");
        let pairs = child_env_pairs(&mut cmd);
        assert!(
            pairs.iter().any(
                |(key, value)| key.to_string_lossy().eq_ignore_ascii_case("PATH") && value == &path
            ),
            "PATH was dropped from an inheriting command"
        );
    }
}

#[cfg(test)]
mod noprofile_tests {
    use super::with_bash_noprofile;

    #[test]
    fn with_bash_noprofile_quiets_zsh_and_fish() {
        let (got, args) = with_bash_noprofile("zsh", ["-c", "echo"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["-f", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("/bin/zsh", ["-o", "NO_NOMATCH", "-c", "echo"]);
        assert_eq!(got, "/bin/zsh");
        assert_eq!(args, ["-f", "-o", "NO_NOMATCH", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("fish", ["-c", "echo"]);
        assert_eq!(got, "fish");
        assert_eq!(args, ["--no-config", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("bash", ["-c", "echo"]);
        assert_eq!(got, "bash");
        assert_eq!(args, ["--noprofile", "--norc", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("zsh", [] as [&str; 0]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["-f"]);
        let (got, args) = with_bash_noprofile("fish", [] as [&str; 0]);
        assert_eq!(got, "fish");
        assert_eq!(args, ["--no-config"]);
        let (got, args) = with_bash_noprofile("bash", [] as [&str; 0]);
        assert_eq!(got, "bash");
        assert_eq!(args, ["--noprofile", "--norc"]);
    }

    #[test]
    fn with_bash_noprofile_quiets_shell_paths_and_exe() {
        let (got, args) = with_bash_noprofile("/usr/local/bin/fish", ["-c", "echo"]);
        assert_eq!(got, "/usr/local/bin/fish");
        assert_eq!(args, ["--no-config", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("ZSH.EXE", ["-c", "echo"]);
        assert_eq!(got, "ZSH.EXE");
        assert_eq!(args, ["-f", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("FISH.EXE", ["-c", "echo"]);
        assert_eq!(got, "FISH.EXE");
        assert_eq!(args, ["--no-config", "-c", "echo"]);

        let (got, args) = with_bash_noprofile(r"C:\msys64\usr\bin\zsh.exe", ["-c", "echo"]);
        assert_eq!(got, r"C:\msys64\usr\bin\zsh.exe");
        assert_eq!(args, ["-f", "-c", "echo"]);
    }

    #[test]
    fn with_bash_noprofile_quiets_shell_after_env_and_wrappers() {
        let (got, args) = with_bash_noprofile("env", ["zsh", "-o", "NO_NOMATCH", "-c", "echo"]);
        assert_eq!(got, "env");
        assert_eq!(args, ["zsh", "-f", "-o", "NO_NOMATCH", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("env", ["fish", "-c", "echo"]);
        assert_eq!(got, "env");
        assert_eq!(args, ["fish", "--no-config", "-c", "echo"]);

        let (got, args) =
            with_bash_noprofile("/usr/bin/env", ["-i", "-u", "FOO", "zsh", "-c", "echo"]);
        assert_eq!(got, "/usr/bin/env");
        assert_eq!(args, ["-i", "-u", "FOO", "zsh", "-f", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("env", ["-f", "dotenv", "zsh", "-c", "echo"]);
        assert_eq!(got, "env");
        assert_eq!(args, ["-f", "dotenv", "zsh", "-f", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("env", ["BASH_ENV=.env", "zsh", "-c", "echo"]);
        assert_eq!(got, "env");
        assert_eq!(args, ["zsh", "-f", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("time", ["zsh", "-c", "echo"]);
        assert_eq!(got, "time");
        assert_eq!(args, ["zsh", "-f", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("stdbuf", ["-o0", "fish", "-c", "echo"]);
        assert_eq!(got, "stdbuf");
        assert_eq!(args, ["-o0", "fish", "--no-config", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("timeout", ["30", "zsh", "-c", "echo"]);
        assert_eq!(got, "timeout");
        assert_eq!(args, ["30", "zsh", "-f", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("nice", ["-n", "10", "fish", "-c", "echo"]);
        assert_eq!(got, "nice");
        assert_eq!(args, ["-n", "10", "fish", "--no-config", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("nohup", ["zsh", "-c", "echo"]);
        assert_eq!(got, "nohup");
        assert_eq!(args, ["zsh", "-f", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("timeout", ["30", "env", "zsh", "-c", "echo"]);
        assert_eq!(got, "timeout");
        assert_eq!(args, ["30", "env", "zsh", "-f", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("watch", ["env", "fish", "-c", "echo"]);
        assert_eq!(got, "watch");
        assert_eq!(args, ["env", "fish", "--no-config", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("watch", ["zsh", "-c", "echo"]);
        assert_eq!(got, "watch");
        assert_eq!(args, ["zsh", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("cmd.exe", ["/C", "zsh", "-c", "echo"]);
        assert_eq!(got, "cmd.exe");
        assert_eq!(args, ["/C", "zsh", "-c", "echo"]);
    }

    #[test]
    fn with_bash_noprofile_does_not_duplicate_zsh_or_fish_quiet_flag() {
        let (got, args) = with_bash_noprofile("zsh", ["-f", "-c", "echo"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["-f", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("fish", ["--no-config", "-c", "echo"]);
        assert_eq!(got, "fish");
        assert_eq!(args, ["--no-config", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("zsh", ["--no-rcs", "-c", "echo"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["-f", "--no-rcs", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("fish", ["-N", "-c", "echo"]);
        assert_eq!(got, "fish");
        assert_eq!(args, ["--no-config", "-N", "-c", "echo"]);

        // Exact-token skip is not already quiet on every row. After the
        // operand, `-f` is `$0` and `.zshenv` runs. `zsh -c -f` takes `-f`
        // as NO_RCS and errors, so `.zshenv` does not run. fish still honors
        // `--no-config` after the operand, so `config.fish` does not run.
        // `fish -c --no-config` uses that token as the command, so it does.
        let (got, args) = with_bash_noprofile("zsh", ["-c", "echo", "-f"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["-c", "echo", "-f"]);

        let (got, args) = with_bash_noprofile("zsh", ["-c", "-f"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["-c", "-f"]);

        let (got, args) = with_bash_noprofile("fish", ["-c", "echo", "--no-config"]);
        assert_eq!(got, "fish");
        assert_eq!(args, ["-c", "echo", "--no-config"]);

        let (got, args) = with_bash_noprofile("fish", ["-c", "--no-config"]);
        assert_eq!(got, "fish");
        assert_eq!(args, ["-c", "--no-config"]);
    }

    #[test]
    fn with_bash_noprofile_puts_zsh_f_after_rcs_reenable() {
        let (got, args) = with_bash_noprofile("zsh", ["+f", "-c", "echo"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["+f", "-f", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("zsh", ["--rcs", "-c", "echo"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["--rcs", "-f", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("zsh", ["-o", "RCS", "-c", "echo"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["-o", "RCS", "-f", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("zsh", ["-oRCS", "-c", "echo"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["-oRCS", "-f", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("zsh", ["-o", "rcs", "-c", "echo"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["-o", "rcs", "-f", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("zsh", ["+o", "NO_RCS", "-c", "echo"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["+o", "NO_RCS", "-f", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("zsh", ["+o", "no_rcs", "-c", "echo"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["+o", "no_rcs", "-f", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("env", ["zsh", "--rcs", "-c", "echo"]);
        assert_eq!(got, "env");
        assert_eq!(args, ["zsh", "--rcs", "-f", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("zsh", ["-o", "NO_NOMATCH", "-c", "echo"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["-f", "-o", "NO_NOMATCH", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("zsh", ["--rcs", "-f", "-c", "echo"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["--rcs", "-f", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("zsh", ["-f", "+f", "-c", "echo"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["-f", "+f", "-f", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("zsh", ["--emulate", "sh", "-c", "echo"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["-f", "--emulate", "sh", "-c", "echo"]);

        let (got, args) =
            with_bash_noprofile("env", ["-f", "dotenv", "zsh", "--rcs", "-c", "echo"]);
        assert_eq!(got, "env");
        assert_eq!(args, ["-f", "dotenv", "zsh", "--rcs", "-f", "-c", "echo"]);
    }

    #[test]
    fn with_bash_noprofile_stops_zsh_options_at_command() {
        let (got, args) = with_bash_noprofile("zsh", ["script.zsh", "+f"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["-f", "script.zsh", "+f"]);

        let (got, args) = with_bash_noprofile("zsh", ["script.zsh", "--rcs"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["-f", "script.zsh", "--rcs"]);

        let (got, args) = with_bash_noprofile("zsh", ["-oRCS", "script.zsh", "+f"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["-oRCS", "-f", "script.zsh", "+f"]);

        let (got, args) = with_bash_noprofile("zsh", ["./script.sh", "--rcs", "-f"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["-f", "./script.sh", "--rcs", "-f"]);

        let (got, args) = with_bash_noprofile("env", ["zsh", "script", "--rcs"]);
        assert_eq!(got, "env");
        assert_eq!(args, ["zsh", "-f", "script", "--rcs"]);

        let (got, args) = with_bash_noprofile("zsh", ["script.zsh", "+xf"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["-f", "script.zsh", "+xf"]);

        let (got, args) = with_bash_noprofile("zsh", ["+oNO_RCS", "-c", "echo"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["+oNO_RCS", "-f", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("zsh", ["+ono_rcs", "-c", "echo"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["+ono_rcs", "-f", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("zsh", ["+xf", "-c", "echo"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["+xf", "-f", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("zsh", ["+fx", "-c", "echo"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["+fx", "-f", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("zsh", ["+af", "-c", "echo"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["+af", "-f", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("zsh", ["+of", "-c", "echo"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["-f", "+of", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("zsh", ["-c", "+f", "echo"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["+f", "-f", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("zsh", ["-c", "--rcs", "echo"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["--rcs", "-f", "-c", "echo"]);

        let (got, args) = with_bash_noprofile("zsh", ["-lc", "+f", "echo"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["+f", "-f", "-lc", "echo"]);

        let (got, args) = with_bash_noprofile("zsh", ["-ic", "+f", "echo"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["+f", "-f", "-ic", "echo"]);

        let (got, args) = with_bash_noprofile("zsh", ["-cl", "+f", "echo"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["+f", "-f", "-cl", "echo"]);

        let (got, args) = with_bash_noprofile("zsh", ["-c", "echo", "+f"]);
        assert_eq!(got, "zsh");
        assert_eq!(args, ["-f", "-c", "echo", "+f"]);
    }

    #[test]
    fn with_bash_noprofile_leaves_other_shells_unchanged() {
        for program in [
            "ksh",
            "dash",
            "sh",
            "csh",
            "tcsh",
            "nu",
            "elvish",
            "pwsh",
            "powershell",
            "rbash",
            "zsh-5.9",
            "rzsh",
            "fishlogin",
        ] {
            let (got, args) = with_bash_noprofile(program, ["-c", "echo"]);
            assert_eq!(got, program, "{program}");
            assert_eq!(args, ["-c", "echo"], "{program}");
        }
    }

    #[test]
    fn env_after_unknown_prefix_inserts_after_bash() {
        let (_got, args) = with_bash_noprofile("watch", ["env", "bash", "-c", "true"]);
        assert_eq!(args, ["env", "bash", "--noprofile", "--norc", "-c", "true"]);
        let (_got, args) =
            with_bash_noprofile("watch", ["env", "BASH_ENV=.env", "bash", "-c", "true"]);
        assert_eq!(args, ["env", "bash", "--noprofile", "--norc", "-c", "true"]);
        let (_got, args) = with_bash_noprofile("watch", ["bash", "-c", "true"]);
        assert_eq!(
            args,
            ["bash", "-c", "true"],
            "watch bash without env must not invent noprofile"
        );
    }
}

#[cfg(test)]
mod combine_spawn_restore_tests {
    #[cfg(target_os = "macos")]
    use super::macos_post_create_env_regexes;
    use super::{
        KernelApply, KernelError, WFP_ERROR_ACCESS_DENIED, combine_spawn_restore,
        dest_deny_rule_paths, process_jail, require_applied, require_dest_hide,
        wfp_skip_access_denied,
    };
    use std::path::Path;
    use std::process::ExitStatus;

    fn status(code: i32) -> ExitStatus {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            ExitStatus::from_raw(code << 8)
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::ExitStatusExt;
            ExitStatus::from_raw(code as u32)
        }
    }

    #[test]
    fn timeout_wins_over_restore_failure() {
        let err = combine_spawn_restore(
            Err(KernelError::Timeout),
            Err(KernelError::Apply("restore DACL failed (win32 5)".into())),
        )
        .expect_err("timeout must stay timeout");
        assert!(
            matches!(err, KernelError::Timeout),
            "Timeout plus restore failure must stay Timeout, got {err}"
        );
    }

    #[test]
    fn spawn_apply_keeps_apply_and_names_restore() {
        let err = combine_spawn_restore(
            Err(KernelError::Apply(
                "CreateProcessAsUserW failed (win32 5)".into(),
            )),
            Err(KernelError::Apply("restore DACL failed (win32 5)".into())),
        )
        .expect_err("combined apply");
        let KernelError::Apply(msg) = err else {
            panic!("expected Apply, got {err}");
        };
        assert!(
            msg.contains("CreateProcessAsUserW"),
            "spawn Apply must not be dropped: {msg}"
        );
        assert!(
            msg.contains("restore DACL"),
            "restore failure must be named: {msg}"
        );
    }

    #[test]
    fn successful_child_plus_restore_failure_names_exit() {
        let err = combine_spawn_restore(
            Ok((KernelApply::Applied, status(0))),
            Err(KernelError::Apply("restore DACL failed (win32 5)".into())),
        )
        .expect_err("restore after success");
        let KernelError::Restore(msg) = err else {
            panic!("expected Restore, got {err}");
        };
        assert!(
            msg.contains("child exited 0"),
            "successful child must name exit: {msg}"
        );
        assert!(
            msg.contains("restore DACL"),
            "restore failure must be named: {msg}"
        );
    }

    #[test]
    fn wfp_access_denied_is_skip_and_other_codes_are_not() {
        assert!(wfp_skip_access_denied(WFP_ERROR_ACCESS_DENIED));
        assert!(wfp_skip_access_denied(5));
        assert!(!wfp_skip_access_denied(0));
        assert!(!wfp_skip_access_denied(2));
        assert!(!wfp_skip_access_denied(87));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_post_create_env_regexes_match_dot_env_any_case() {
        let got = macos_post_create_env_regexes("/ws");
        assert_eq!(got.len(), 4, "{got:?}");
        assert!(got[0].contains("[.][Ee][Nn][Vv]$"), "{got:?}");
        assert!(got[2].contains("[.][Ee][Nn][Vv]"), "{got:?}");
        assert!(
            !got[2].contains("[.].*$"),
            "star regex must not be an open .env.* : {got:?}"
        );
        assert_env_star_regex_skips_templates(&got[2]);
    }

    #[cfg(target_os = "macos")]
    fn assert_env_star_regex_skips_templates(star_anchored: &str) {
        let mut re = unsafe { std::mem::zeroed::<libc::regex_t>() };
        let c = std::ffi::CString::new(star_anchored).expect("regex");
        let rc =
            unsafe { libc::regcomp(&mut re, c.as_ptr(), libc::REG_EXTENDED | libc::REG_NOSUB) };
        assert_eq!(rc, 0, "seatbelt env-star regex must compile");
        let check = |name: &str, want: bool| {
            let path = std::ffi::CString::new(format!("/ws/{name}")).expect("path");
            let hit = unsafe { libc::regexec(&re, path.as_ptr(), 0, std::ptr::null_mut(), 0) } == 0;
            assert_eq!(
                hit, want,
                "{name} match={hit} want={want} re={star_anchored}"
            );
        };
        check(".env.local", true);
        check(".env.production", true);
        check(".ENV.LOCAL", true);
        check(".env.example", false);
        check(".env.EXAMPLE", false);
        check(".env.sample", false);
        check(".env.template", false);
        check(".env.local.example", false);
        check("readme.md", false);
        unsafe { libc::regfree(&mut re) };
    }

    #[test]
    fn dest_deny_rule_paths_emits_firmlink_aliases() {
        let got = dest_deny_rule_paths(Path::new("/tmp/.env"));
        assert!(
            got.iter().any(|p| p == Path::new("/tmp/.env")),
            "as-given /tmp/.env must stay: {got:?}"
        );
        assert!(
            got.iter().any(|p| p == Path::new("/private/tmp/.env")),
            "/tmp/.env must also deny /private/tmp/.env: {got:?}"
        );
        let got = dest_deny_rule_paths(Path::new("/private/var/folders/x/.env"));
        assert!(
            got.iter().any(|p| p == Path::new("/var/folders/x/.env")),
            "/private/var must also deny /var: {got:?}"
        );
        let got = dest_deny_rule_paths(Path::new("/etc/ssh/ssh_host_rsa_key"));
        assert!(
            got.iter()
                .any(|p| p == Path::new("/private/etc/ssh/ssh_host_rsa_key")),
            "/etc must also deny /private/etc: {got:?}"
        );
    }

    #[test]
    fn require_applied_accepts_remount_and_wfp_skip() {
        assert_eq!(
            require_applied(KernelApply::RemountSkipped).expect("remount skip"),
            KernelApply::RemountSkipped
        );
        assert_eq!(
            require_applied(KernelApply::WfpSkipped).expect("wfp skip"),
            KernelApply::WfpSkipped
        );
    }

    #[test]
    fn require_dest_hide_rejects_remount_skip() {
        let err = require_dest_hide(KernelApply::RemountSkipped).expect_err("remount skip");
        match err {
            KernelError::Apply(msg) => {
                assert!(
                    msg.contains("remount unavailable"),
                    "error must name remount: {msg}"
                );
                assert!(
                    msg.contains("child was not started"),
                    "error must say child was not started: {msg}"
                );
                for phrase in ["unshare", "user-namespace id map", "private remount of /"] {
                    assert!(
                        msg.contains(phrase),
                        "remount refusal must name {phrase}: {msg}"
                    );
                }
            }
            other => panic!("expected Apply, got {other}"),
        }
        assert_eq!(
            require_dest_hide(KernelApply::Applied).expect("Applied"),
            KernelApply::Applied
        );
        assert_eq!(
            require_dest_hide(KernelApply::WfpSkipped).expect("wfp skip"),
            KernelApply::WfpSkipped
        );
    }

    #[test]
    fn extra_root_temp_collects_nested_dest_deny_names() {
        let ws = tempfile::TempDir::new().expect("ws");
        let extra = tempfile::TempDir::new().expect("extra");
        let tmp = extra.path().join("private").join("tmp");
        let proj = tmp.join("proj");
        std::fs::create_dir_all(&proj).expect("proj");
        std::fs::write(proj.join(".env"), "SECRET=1\n").expect(".env");
        std::fs::write(tmp.join("readme.md"), "ok\n").expect("readme");
        let policy = process_jail(ws.path(), [tmp.as_path()]).expect("jail");
        assert!(
            policy
                .dest_denies()
                .iter()
                .any(|d| d.path.ends_with(Path::new("proj/.env"))
                    || d.path.ends_with(Path::new("proj\\.env"))),
            "nested extra-root /tmp dest-deny name must be collected: {:?}",
            policy.dest_denies()
        );
        assert!(
            !policy
                .dest_denies()
                .iter()
                .any(|d| d.path.ends_with("readme.md")),
            "non-deny extra-root file must not be collected"
        );
    }

    #[test]
    fn extra_root_temp_collects_ssh_directory() {
        let ws = tempfile::TempDir::new().expect("ws");
        let extra = tempfile::TempDir::new().expect("extra");
        let tmp = extra.path().join("private").join("tmp");
        let proj = tmp.join("proj");
        let ssh = proj.join(".ssh");
        std::fs::create_dir_all(&ssh).expect("proj/.ssh");
        std::fs::write(ssh.join("id_ed25519"), "SECRET=1\n").expect("key");
        let policy = process_jail(ws.path(), [tmp.as_path()]).expect("jail");
        assert!(
            policy.dest_denies().iter().any(|d| d.path == ssh),
            "extra-root /tmp proj/.ssh directory must dest-deny: {:?}",
            policy.dest_denies()
        );
        assert!(
            policy
                .dest_denies()
                .iter()
                .any(|d| d.path == ssh.join("id_ed25519")),
            "nested extra-root .ssh file must still dest-deny: {:?}",
            policy.dest_denies()
        );
    }
}

#[cfg(test)]
mod dest_deny_walk_tests {
    use super::{
        collect_workspace_dest_denies_limited, dest_walk_listing_peak, reset_dest_walk_listing_peak,
    };
    use crate::deny::DenyPolicy;

    /// Ordinary files do not consume the dest-deny cap. A `.env` beside
    /// that tree is still denied.
    #[test]
    fn ordinary_tree_does_not_exhaust_dest_deny_walk() {
        let dir = tempfile::tempdir().expect("temp");
        let ordinary = dir.path().join("notes");
        std::fs::create_dir(&ordinary).expect("notes");
        for index in 0..11 {
            std::fs::write(ordinary.join(format!("note-{index}.txt")), b"ok\n").expect("note");
        }
        let env = dir.path().join(".env");
        std::fs::write(&env, b"SECRET=1\n").expect(".env");
        let found = collect_workspace_dest_denies_limited(dir.path(), &DenyPolicy::default(), 10)
            .expect("ordinary files must not exhaust the dest-deny walk");
        assert!(
            found.iter().any(|deny| deny.path == env),
            ".env beside the ordinary tree must be denied: {found:?}"
        );
        assert!(
            found
                .iter()
                .all(|deny| deny.path.extension().is_none_or(|ext| ext != "txt")),
            "ordinary notes must not be dest-deny names: {found:?}"
        );
    }

    #[test]
    fn hardlink_sibling_past_the_walk_cap_is_denied() {
        let dir = tempfile::tempdir().expect("temp");
        let env = dir.path().join(".env");
        std::fs::write(&env, b"SECRET=1\n").expect(".env");
        let notes = dir.path().join("notes.txt");
        std::fs::hard_link(&env, &notes).expect("hardlink");
        for index in 0..5 {
            std::fs::write(dir.path().join(format!("plain-{index}.txt")), b"ok\n").expect("plain");
        }
        let policy = DenyPolicy::default();
        let over = collect_workspace_dest_denies_limited(dir.path(), &policy, 2)
            .expect("over-cap walk must still return");
        assert!(
            over.iter().any(|deny| deny.path == env),
            ".env must be denied past the cap: {over:?}"
        );
        assert!(
            over.iter().any(|deny| deny.path == notes),
            "hardlink notes.txt must be denied past the cap: {over:?}"
        );
        assert!(
            over.iter().all(|deny| deny
                .path
                .file_name()
                .is_none_or(|name| name != "plain-0.txt")),
            "ordinary files stay off the deny list: {over:?}"
        );
        let under = collect_workspace_dest_denies_limited(dir.path(), &policy, 100)
            .expect("under-cap walk");
        assert!(
            under.iter().any(|deny| deny.path == notes),
            "hardlink under the cap must stay denied: {under:?}"
        );
    }

    #[test]
    fn over_cap_directory_does_not_keep_every_listing() {
        reset_dest_walk_listing_peak();
        let dir = tempfile::tempdir().expect("temp");
        let env = dir.path().join(".env");
        std::fs::write(&env, b"SECRET=1\n").expect(".env");
        for index in 0..20 {
            std::fs::write(dir.path().join(format!("plain-{index}.txt")), b"ok\n").expect("plain");
        }
        let policy = DenyPolicy::default();
        let over = collect_workspace_dest_denies_limited(dir.path(), &policy, 2)
            .expect("over-cap walk must still return");
        assert!(
            over.iter().any(|deny| deny.path == env),
            ".env must be denied past the cap: {over:?}"
        );
        assert!(
            over.iter().all(|deny| deny
                .path
                .file_name()
                .is_none_or(|name| name != "plain-0.txt")),
            "ordinary files stay off the deny list: {over:?}"
        );
        let peak = dest_walk_listing_peak();
        assert!(
            peak <= 3,
            "listing peak {peak} must stay near the cap (limit+1=3), not one DirEntry per child"
        );
    }
}

#[cfg(test)]
mod probe_policy_tests {
    use std::process::Command;

    use super::{ProbeVerdict, probe_policy, process_jail};

    #[test]
    fn probe_verdict_is_public() {
        let dir = tempfile::tempdir().expect("temp");
        let policy = process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::None);
        let (missing, missing_err) =
            probe_policy(&policy, Command::new("workpen-missing-probe-bin"));
        assert_eq!(
            missing,
            ProbeVerdict::NotStarted,
            "{missing:?} {missing_err:?}"
        );
        assert!(
            missing_err.as_ref().is_some_and(|err| !err.is_empty()),
            "{missing_err:?}"
        );
        let command = if cfg!(windows) {
            let mut cmd = Command::new("cmd");
            cmd.args(["/d", "/c", "exit"]);
            cmd
        } else {
            Command::new("/bin/true")
        };
        let (verdict, start_error) = probe_policy(&policy, command);
        assert_ne!(
            verdict,
            ProbeVerdict::Visible,
            "{verdict:?} {start_error:?}"
        );
        #[cfg(windows)]
        {
            assert_eq!(verdict, ProbeVerdict::Hidden, "{verdict:?}");
            assert!(start_error.is_none(), "{start_error:?}");
        }
        #[cfg(not(windows))]
        {
            if verdict == ProbeVerdict::NotStarted {
                assert!(start_error.is_some(), "{start_error:?}");
            } else {
                assert!(start_error.is_none(), "{verdict:?} {start_error:?}");
            }
        }
    }
}

#[cfg(test)]
mod doctor_facts_tests {
    use super::{DoctorFacts, Enforcement, doctor_fails, enforcement_class};
    use crate::WindowsBackend;

    fn facts(
        kernel_supported: bool,
        remount_available: Option<bool>,
        wfp_skipped: Option<bool>,
        setup_failed: bool,
    ) -> DoctorFacts {
        DoctorFacts {
            kernel_supported,
            remount_available,
            wfp_skipped,
            setup_failed,
            docker_doctor_failed: false,
        }
    }

    #[test]
    fn unsupported_kernel_fails() {
        assert!(doctor_fails(facts(false, None, None, false)));
    }

    #[test]
    fn wfp_skip_alone_succeeds() {
        assert!(!doctor_fails(facts(true, None, Some(true), false)));
    }

    #[test]
    fn wfp_applied_succeeds() {
        assert!(!doctor_fails(facts(true, None, Some(false), false)));
    }

    #[test]
    fn linux_remount_unavailable_fails_even_when_kernel_works() {
        assert!(doctor_fails(facts(true, Some(false), None, false)));
    }

    #[test]
    fn linux_remount_available_succeeds() {
        assert!(!doctor_fails(facts(true, Some(true), None, false)));
    }

    #[test]
    fn setup_failure_fails() {
        assert!(doctor_fails(facts(true, None, None, true)));
    }

    #[test]
    fn windows_none_and_token_are_partial() {
        let ready = facts(true, None, Some(false), false);
        assert_eq!(
            enforcement_class(ready, WindowsBackend::None, true, true),
            Enforcement::Partial
        );
        assert_eq!(
            enforcement_class(ready, WindowsBackend::Token, true, true),
            Enforcement::Partial
        );
    }

    #[test]
    fn windows_mxc_stays_full_when_wfp_is_skipped() {
        let skipped = facts(true, None, Some(true), false);
        assert!(!doctor_fails(skipped));
        assert_eq!(
            enforcement_class(skipped, WindowsBackend::Mxc, true, true),
            Enforcement::Full
        );
        assert_eq!(
            enforcement_class(skipped, WindowsBackend::Token, true, true),
            Enforcement::Partial
        );
    }

    #[test]
    fn landlock_below_v6_is_partial_and_v6_is_full() {
        let ready = facts(true, Some(true), None, false);
        assert_eq!(
            enforcement_class(ready, WindowsBackend::None, false, false),
            Enforcement::Partial
        );
        assert_eq!(
            enforcement_class(ready, WindowsBackend::None, false, true),
            Enforcement::Full
        );
    }

    #[test]
    fn missing_kernel_is_partial_even_for_mxc() {
        assert_eq!(
            enforcement_class(
                facts(false, None, None, false),
                WindowsBackend::Mxc,
                true,
                true
            ),
            Enforcement::Partial
        );
    }

    #[test]
    fn enforcement_follows_wslc_doctor() {
        let ready = facts(true, None, Some(false), false);
        let (_lines, failed) = super::wslc_doctor_lines("alpine:latest");
        let class = enforcement_class(ready, WindowsBackend::Wslc, true, true);
        if failed {
            assert_eq!(class, Enforcement::Partial);
        } else {
            assert_eq!(class, Enforcement::Full);
        }
        let mut docker_down = ready;
        docker_down.docker_doctor_failed = true;
        assert_eq!(
            enforcement_class(docker_down, WindowsBackend::Docker, true, true),
            Enforcement::Partial
        );
        assert_eq!(
            enforcement_class(docker_down, WindowsBackend::Docker, false, true),
            Enforcement::Partial
        );
        assert_eq!(
            enforcement_class(ready, WindowsBackend::Docker, true, true),
            Enforcement::Full
        );
        assert_eq!(
            enforcement_class(ready, WindowsBackend::Mxc, true, true),
            Enforcement::Full
        );
    }
}

#[cfg(test)]
mod write_file_grant_tests {
    use std::path::Path;

    use super::{KernelAccess, process_jail};

    fn grant_is_file(policy: &super::KernelPolicy, file: &Path) -> bool {
        grant_has(policy, file, KernelAccess::ReadWrite)
    }

    fn grant_has(policy: &super::KernelPolicy, file: &Path, access: KernelAccess) -> bool {
        let want = std::fs::canonicalize(file).ok();
        policy.grants().iter().any(|grant| {
            grant.access == access
                && (grant.path == file || want.as_ref().is_some_and(|p| grant.path == *p))
        })
    }

    fn file_grant_reason(err: super::KernelError) -> super::FileGrantReason {
        match err {
            super::KernelError::FileGrant { reason, .. } => reason,
            other => panic!("expected FileGrant, got {other}"),
        }
    }

    fn only_canonical(policy: &super::KernelPolicy, spelled: &Path) -> bool {
        let canon = std::fs::canonicalize(spelled).expect("canon");
        let hits: Vec<_> = policy
            .grants()
            .iter()
            .filter(|grant| grant.path == spelled || grant.path == canon)
            .map(|grant| grant.path.clone())
            .collect();
        hits == vec![canon]
    }

    #[test]
    fn write_file_does_not_grant_or_walk_the_parent() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let grok = root.path().join("grok");
        let sessions = grok.join("sessions");
        std::fs::create_dir_all(&sessions).expect("sessions");
        std::fs::create_dir_all(&workspace).expect("ws");
        let auth = grok.join("auth.json");
        std::fs::write(&auth, b"{}\n").expect("auth");
        std::fs::write(sessions.join("one.log"), b"log\n").expect("log");
        let policy = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_file(&auth)
            .expect("file grant");
        assert!(grant_is_file(&policy, &auth), "auth.json must be writable");
        let grok_canon = std::fs::canonicalize(&grok).expect("grok");
        assert!(
            policy
                .grants()
                .iter()
                .all(|grant| grant.path != grok && grant.path != grok_canon),
            "the parent directory must not be a grant: {:?}",
            policy.grants()
        );
        assert!(
            policy
                .dest_denies()
                .iter()
                .all(|deny| !deny.path.starts_with(&sessions) && !deny.path.ends_with("auth.json")),
            "sessions and auth.json must not be dest-deny walked: {:?}",
            policy.dest_denies()
        );
        #[cfg(windows)]
        {
            assert!(
                policy
                    .traverse_dirs
                    .iter()
                    .any(|(dir, required)| dir == &grok_canon && *required),
                "the parent needs traverse, not a write root"
            );
        }
        let err = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_file(&grok)
            .expect_err("a directory is not a file grant");
        assert_eq!(
            file_grant_reason(err),
            super::FileGrantReason::NotRegular,
            "a directory is not a regular file"
        );
    }

    #[test]
    fn remount_unavailable_names_the_mount_namespace() {
        assert_eq!(
            super::FileGrantReason::RemountUnavailable.to_string(),
            "write-deny remount unavailable; child was not started"
        );
    }

    #[test]
    fn write_file_clears_a_deny_glob_on_that_file() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        std::fs::create_dir_all(&workspace).expect("ws");
        let auth = workspace.join("auth.json");
        std::fs::write(&auth, b"{}\n").expect("auth");
        let walked = process_jail(&workspace, std::iter::empty::<&Path>()).expect("jail");
        assert!(
            walked
                .dest_denies()
                .iter()
                .any(|deny| deny.path.ends_with("auth.json")),
            "workspace walk must still dest-deny auth.json before the file grant"
        );
        let granted = walked.with_write_file(&auth).expect("file grant");
        assert!(
            granted
                .dest_denies()
                .iter()
                .all(|deny| !deny.path.ends_with("auth.json")),
            "the explicit file grant must drop the auth.json deny: {:?}",
            granted.dest_denies()
        );
        assert!(grant_is_file(&granted, &auth));
    }

    #[test]
    fn write_file_refuses_a_symlink() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        std::fs::create_dir_all(&workspace).expect("ws");
        let auth = workspace.join("auth.json");
        std::fs::write(&auth, b"{}\n").expect("auth");
        let link = workspace.join("link.json");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&auth, &link).expect("symlink");
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&auth, &link).expect("symlink");
        #[cfg(not(any(unix, windows)))]
        return;
        let err = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_file(&link)
            .expect_err("symlink");
        assert_eq!(file_grant_reason(err), super::FileGrantReason::Symlink);
    }

    #[cfg(unix)]
    #[test]
    fn write_file_traverse_dirs_are_not_grants() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let grok = root.path().join("grok");
        std::fs::create_dir_all(&grok).expect("grok");
        std::fs::create_dir_all(&workspace).expect("ws");
        let auth = grok.join("auth.json");
        std::fs::write(&auth, b"{}\n").expect("auth");
        let policy = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_file(&auth)
            .expect("file grant");
        let caps = policy
            .to_capability_set(nono::SignalMode::Isolated)
            .expect("caps");
        let extra = super::uncovered_file_ancestors(&caps);
        let grok_canon = std::fs::canonicalize(&grok).expect("grok");
        assert!(
            extra.iter().any(|dir| dir == &grok_canon),
            "the parent directory needs traverse: {extra:?}"
        );
        assert!(
            extra
                .iter()
                .all(|dir| policy.grants().iter().all(|grant| grant.path != *dir)),
            "traverse directories must not be grants: {extra:?} {:?}",
            policy.grants()
        );
    }

    #[test]
    fn write_file_creates_a_missing_name_and_leaves_the_parent_closed() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let grok = root.path().join("grok");
        std::fs::create_dir_all(&grok).expect("grok");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::write(grok.join("notes.txt"), b"sibling\n").expect("notes");
        let auth = grok.join("auth.json");
        let policy = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_file(&auth)
            .expect("missing file grant");
        assert!(grant_is_file(&policy, &auth), "auth.json must be writable");
        assert_eq!(std::fs::read(&auth).expect("auth bytes"), b"");
        let grok_canon = std::fs::canonicalize(&grok).expect("grok");
        assert!(
            policy
                .grants()
                .iter()
                .all(|grant| grant.path != grok && grant.path != grok_canon),
            "the parent directory must not be a grant: {:?}",
            policy.grants()
        );
        assert!(
            policy.grants().iter().all(|grant| {
                grant.path != grok.join("notes.txt") && grant.path != grok_canon.join("notes.txt")
            }),
            "a sibling must stay outside the grant: {:?}",
            policy.grants()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&auth).expect("meta").permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o600,
                "a new grant file must be owner read-write only"
            );
        }
        #[cfg(windows)]
        {
            assert!(
                policy
                    .traverse_dirs
                    .iter()
                    .any(|(dir, required)| dir == &grok_canon && *required),
                "the parent needs traverse, not a write root"
            );
        }
    }

    #[test]
    fn write_file_refuses_a_missing_parent() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        std::fs::create_dir_all(&workspace).expect("ws");
        let parent = root.path().join("missing");
        let auth = parent.join("auth.json");
        let err = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_file(&auth)
            .expect_err("missing parent");
        assert_eq!(
            file_grant_reason(err),
            super::FileGrantReason::ParentMissing
        );
        assert!(!parent.exists(), "the parent directory must not be created");
        assert!(!auth.exists(), "the file must not be created");
    }

    #[cfg(windows)]
    #[test]
    fn write_file_refuses_a_reserved_device_name() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let grok = root.path().join("grok");
        std::fs::create_dir_all(&grok).expect("grok");
        std::fs::create_dir_all(&workspace).expect("ws");
        for name in ["NUL", "CON"] {
            let path = grok.join(name);
            let err = process_jail(&workspace, std::iter::empty::<&Path>())
                .expect("jail")
                .with_write_file(&path)
                .expect_err(name);
            assert_eq!(
                file_grant_reason(err),
                super::FileGrantReason::ReservedDevice,
                "{name}"
            );
        }
        let listed: Vec<_> = std::fs::read_dir(&grok)
            .expect("list")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        assert!(
            listed.is_empty(),
            "device names must not create files: {listed:?}"
        );
    }

    #[test]
    fn write_file_create_false_does_not_plant_a_missing_login() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let grok = root.path().join("grok");
        std::fs::create_dir_all(&grok).expect("grok");
        std::fs::create_dir_all(&workspace).expect("ws");
        let auth = grok.join("auth.json");
        let err = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_file_create(&auth, false)
            .expect_err("missing login");
        assert_eq!(file_grant_reason(err), super::FileGrantReason::Missing);
        assert!(!auth.exists(), "a missing login file must not be created");
        std::fs::write(&auth, b"{token}\n").expect("auth");
        let policy = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_file_create(&auth, false)
            .expect("existing login");
        assert!(grant_is_file(&policy, &auth));
        assert_eq!(std::fs::read(&auth).expect("bytes"), b"{token}\n");
    }

    #[test]
    fn write_file_symlink_keeps_files_this_builder_created() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let grok = root.path().join("grok");
        std::fs::create_dir_all(&grok).expect("grok");
        std::fs::create_dir_all(&workspace).expect("ws");
        let auth = grok.join("auth.json");
        std::fs::write(&auth, b"{token}\n").expect("auth");
        let lock = grok.join("auth.lock");
        let link = grok.join("auth-work.lock");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&auth, &link).expect("symlink");
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&auth, &link).expect("symlink");
        #[cfg(not(any(unix, windows)))]
        return;
        let err = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_file(&lock)
            .expect("create lock")
            .with_write_file(&link)
            .expect_err("symlink lock");
        assert_eq!(file_grant_reason(err), super::FileGrantReason::Symlink);
        assert!(
            lock.exists(),
            "a skipped symlink must not remove the new lock"
        );
        assert_eq!(std::fs::read(&lock).expect("lock"), b"");
        assert_eq!(std::fs::read(&auth).expect("auth"), b"{token}\n");
        assert!(
            link.symlink_metadata()
                .expect("link")
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn write_file_not_regular_removes_only_files_this_builder_created() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let grok = root.path().join("grok");
        std::fs::create_dir_all(&grok).expect("grok");
        std::fs::create_dir_all(&workspace).expect("ws");
        let auth = grok.join("auth.json");
        std::fs::write(&auth, b"{token}\n").expect("auth");
        let lock = grok.join("auth.lock");
        let err = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_file(&lock)
            .expect("create lock")
            .with_write_file(&grok)
            .expect_err("directory");
        assert_eq!(file_grant_reason(err), super::FileGrantReason::NotRegular);
        assert!(!lock.exists(), "a hard failure removes the new lock");
        assert_eq!(std::fs::read(&auth).expect("auth"), b"{token}\n");
    }

    #[test]
    fn strict_missing_login_keeps_the_lock_this_builder_created() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let grok = root.path().join("grok");
        std::fs::create_dir_all(&grok).expect("grok");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::write(grok.join("notes.txt"), b"sibling\n").expect("notes");
        let lock = grok.join("auth.lock");
        let auth = grok.join("auth.json");
        let err = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_file(&lock)
            .expect("create lock")
            .with_write_file_create(&auth, false)
            .expect_err("missing login");
        assert_eq!(file_grant_reason(err), super::FileGrantReason::Missing);
        assert!(
            lock.exists(),
            "a missing login must not delete the lock from this builder"
        );
        assert_eq!(std::fs::read(&lock).expect("lock"), b"");
        assert!(!auth.exists(), "a missing login file must not be created");
        assert_eq!(
            std::fs::read(grok.join("notes.txt")).expect("notes"),
            b"sibling\n"
        );
    }

    #[test]
    fn discard_created_files_removes_only_the_new_lock() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let grok = root.path().join("grok");
        std::fs::create_dir_all(&grok).expect("grok");
        std::fs::create_dir_all(&workspace).expect("ws");
        let auth = grok.join("auth.json");
        std::fs::write(&auth, b"{token}\n").expect("auth");
        let lock = grok.join("auth.lock");
        process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_file(&lock)
            .expect("create lock")
            .discard_created_files();
        assert!(!lock.exists(), "the host asked to remove the new lock");
        assert_eq!(std::fs::read(&auth).expect("auth"), b"{token}\n");
    }

    #[test]
    fn try_write_file_skips_a_symlink_and_keeps_the_new_lock() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let grok = root.path().join("grok");
        std::fs::create_dir_all(&grok).expect("grok");
        std::fs::create_dir_all(&workspace).expect("ws");
        let auth = grok.join("auth.json");
        std::fs::write(&auth, b"{token}\n").expect("auth");
        let lock = grok.join("auth.lock");
        let link = grok.join("auth-work.lock");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&auth, &link).expect("symlink");
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&auth, &link).expect("symlink");
        #[cfg(not(any(unix, windows)))]
        return;
        let started = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_file(&lock)
            .expect("create lock");
        let skipped = started.try_write_file(&link, true);
        let super::FileGrantAttempt::Skipped { policy, reason, .. } = skipped else {
            panic!("symlink lock should be skipped");
        };
        assert_eq!(reason, super::FileGrantReason::Symlink);
        assert!(lock.exists(), "a skipped path must not remove the new lock");
        assert!(grant_is_file(&policy, &lock));
    }

    #[test]
    fn try_write_file_reports_a_missing_parent_without_creating_it() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        std::fs::create_dir_all(&workspace).expect("ws");
        let grok = root.path().join("grok");
        let auth = grok.join("auth.json");
        let attempt = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .try_write_file(&auth, true);
        let super::FileGrantAttempt::Skipped { reason, .. } = attempt else {
            panic!("missing parent should be skipped so the host can retry");
        };
        assert_eq!(reason, super::FileGrantReason::ParentMissing);
        assert!(!grok.exists());
        assert!(!auth.exists());
    }

    #[test]
    fn write_file_follows_a_directory_link_and_grants_one_file() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let real = root.path().join("real");
        let link = root.path().join("link");
        std::fs::create_dir_all(&real).expect("real");
        std::fs::create_dir_all(&workspace).expect("ws");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real, &link).expect("symlink dir");
        #[cfg(windows)]
        std::os::windows::fs::symlink_dir(&real, &link).expect("junction");
        #[cfg(not(any(unix, windows)))]
        return;
        let spelled = link.join("auth.lock");
        let policy = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_file(&spelled)
            .expect("grant through the directory link");
        assert!(only_canonical(&policy, &spelled));
        assert_eq!(std::fs::read(real.join("auth.lock")).expect("bytes"), b"");
    }

    #[test]
    fn read_file_does_not_create_or_walk_or_grant_write() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let grok = root.path().join("grok");
        let sessions = grok.join("sessions");
        std::fs::create_dir_all(&sessions).expect("sessions");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::write(sessions.join("one.log"), b"log\n").expect("log");
        std::fs::write(grok.join("notes.txt"), b"notes\n").expect("notes");
        let missing = grok.join("auth.json");
        let err = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_read_file(&missing)
            .expect_err("missing");
        assert_eq!(file_grant_reason(err), super::FileGrantReason::Missing);
        assert!(!missing.exists());
        let dir_err = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_read_file(&grok)
            .expect_err("directory");
        assert_eq!(
            file_grant_reason(dir_err),
            super::FileGrantReason::NotRegular
        );
        std::fs::write(&missing, b"{exp}\n").expect("auth");
        let policy = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_read_file(&missing)
            .expect("read");
        assert!(grant_has(&policy, &missing, KernelAccess::Read));
        assert!(
            !grant_is_file(&policy, &missing),
            "read must not grant write"
        );
        assert_eq!(std::fs::read(&missing).expect("bytes"), b"{exp}\n");
        let link = grok.join("link.json");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&missing, &link).expect("symlink");
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&missing, &link).expect("symlink");
        #[cfg(any(unix, windows))]
        {
            let link_err = process_jail(&workspace, std::iter::empty::<&Path>())
                .expect("jail")
                .with_read_file(&link)
                .expect_err("symlink");
            assert_eq!(file_grant_reason(link_err), super::FileGrantReason::Symlink);
        }
        let grok_canon = std::fs::canonicalize(&grok).expect("grok");
        assert!(policy.grants().iter().all(|grant| {
            grant.path != grok
                && grant.path != grok_canon
                && grant.path != grok.join("notes.txt")
                && !grant.path.starts_with(&sessions)
        }));
        assert!(policy.dest_denies().iter().all(|deny| {
            !deny.path.starts_with(&sessions) && !deny.path.ends_with("notes.txt")
        }));
    }

    #[test]
    fn create_files_does_not_walk_or_grant_the_directory() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let grok = root.path().join("grok");
        let sessions = grok.join("sessions");
        std::fs::create_dir_all(&sessions).expect("sessions");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::write(grok.join("notes.txt"), b"notes\n").expect("notes");
        for index in 0..8 {
            std::fs::write(sessions.join(format!("f{index}.log")), b"x").expect("log");
        }
        let missing = root.path().join("absent");
        let missing_err = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_create_files(&missing, Some("auth"))
            .expect_err("missing dir");
        let super::KernelError::FileGrant { path, reason } = &missing_err else {
            panic!("expected FileGrant, got {missing_err}");
        };
        assert_eq!(path, &missing, "the error path is the directory");
        #[cfg(target_os = "linux")]
        assert_eq!(*reason, super::FileGrantReason::Unsupported);
        #[cfg(not(target_os = "linux"))]
        assert_eq!(*reason, super::FileGrantReason::ParentMissing);
        assert!(!missing.exists());
        #[cfg(not(windows))]
        let result = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_create_files(&grok, Some("auth"));
        #[cfg(target_os = "linux")]
        {
            assert_eq!(
                file_grant_reason(result.expect_err("landlock")),
                super::FileGrantReason::Unsupported
            );
        }
        #[cfg(target_os = "macos")]
        {
            let policy = result.expect("create files");
            let grok_canon = std::fs::canonicalize(&grok).expect("grok");
            assert!(policy.grants().iter().all(|grant| {
                grant.path != grok
                    && grant.path != grok_canon
                    && grant.path != grok.join("notes.txt")
            }));
            assert!(policy.dest_denies().iter().all(|deny| {
                !deny.path.starts_with(&sessions) && !deny.path.ends_with("notes.txt")
            }));
            assert_eq!(policy.create_files().len(), 1);
            assert_eq!(policy.create_files()[0].directory, grok_canon);
            assert_eq!(policy.create_files()[0].prefix.as_deref(), Some("auth"));
            let again = policy
                .with_create_files(&grok, Some("auth"))
                .expect("same prefix");
            assert_eq!(again.create_files()[0].prefix.as_deref(), Some("auth"));
            let err = again
                .with_create_files(&grok, None)
                .expect_err("wider prefix");
            assert!(
                matches!(err, super::KernelError::Apply(ref msg) if msg.contains("prefix")),
                "{err}"
            );
        }
        #[cfg(windows)]
        {
            let started = process_jail(&workspace, std::iter::empty::<&Path>()).expect("jail");
            let before = started.traverse_dirs.len();
            let skipped = started.try_create_files(&grok, Some("auth"));
            let super::FileGrantAttempt::Skipped {
                policy,
                reason,
                path,
            } = skipped
            else {
                panic!("a Windows prefix is unsupported");
            };
            assert_eq!(reason, super::FileGrantReason::Unsupported);
            assert_eq!(path, grok);
            assert!(policy.create_files().is_empty());
            assert_eq!(
                policy.traverse_dirs.len(),
                before,
                "a skipped prefix must not record traverse"
            );
            let granted = policy.try_create_files(&grok, None);
            let super::FileGrantAttempt::Granted(granted) = granted else {
                panic!("None still grants create-files");
            };
            let grok_canon = std::fs::canonicalize(&grok).expect("grok");
            assert_eq!(granted.create_files().len(), 1);
            assert_eq!(granted.create_files()[0].directory, grok_canon);
            assert_eq!(granted.create_files()[0].prefix, None);
            assert!(
                granted
                    .traverse_dirs
                    .iter()
                    .any(|(dir, _)| dir.starts_with(&grok_canon)),
                "a None grant still records traverse"
            );
        }
    }

    #[test]
    fn read_only_drops_create_files() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let grok = root.path().join("grok");
        std::fs::create_dir_all(&grok).expect("grok");
        std::fs::create_dir_all(&workspace).expect("ws");
        let policy = process_jail(&workspace, std::iter::empty::<&Path>()).expect("jail");
        #[cfg(target_os = "linux")]
        {
            let skipped = policy.try_create_files(&grok, None);
            let super::FileGrantAttempt::Skipped { policy, .. } = skipped else {
                panic!("linux create-files stays unsupported");
            };
            let cleared = policy.read_only();
            assert!(cleared.create_files().is_empty());
        }
        #[cfg(not(target_os = "linux"))]
        {
            let granted = policy
                .try_create_files(&grok, None)
                .strict()
                .expect("create files");
            assert_eq!(granted.create_files().len(), 1);
            let cleared = granted.read_only();
            assert!(
                cleared.create_files().is_empty(),
                "read_only removes create-files entries"
            );
            let again = cleared
                .try_create_files(&grok, None)
                .strict()
                .expect("a later create-files call is a new grant");
            assert_eq!(again.create_files().len(), 1);
        }
    }

    #[cfg(windows)]
    #[test]
    fn wslc_create_files_is_unsupported_when_the_backend_is_already_wslc() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let notes = root.path().join("notes");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&notes).expect("notes");
        let skipped = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Wslc)
            .try_create_files(&notes, None);
        let super::FileGrantAttempt::Skipped { policy, reason, .. } = skipped else {
            panic!("wslc create-files is unsupported");
        };
        assert_eq!(reason, super::FileGrantReason::Unsupported);
        assert!(policy.create_files().is_empty());
        let granted = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Mxc)
            .try_create_files(&notes, None);
        let super::FileGrantAttempt::Granted(granted) = granted else {
            panic!("mxc create-files still grants");
        };
        assert_eq!(granted.create_files().len(), 1);
        let replaced = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Wslc)
            .with_replace_existing(&workspace.join("missing"), false);
        let replaced = replaced.expect("wslc replace-existing is a no-op");
        assert!(replaced.replace_existing_entries().is_empty());
    }

    #[cfg(all(windows, feature = "mxc"))]
    #[test]
    fn switching_to_wslc_clears_create_files_and_does_not_refuse_spawn() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let notes = workspace.join("notes");
        std::fs::create_dir_all(&notes).expect("notes");
        let switched = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_create_files(&notes, None)
            .expect("create-files")
            .with_replace_existing(&notes, false)
            .expect("replace")
            .with_windows_backend(crate::WindowsBackend::Wslc);
        assert!(switched.create_files().is_empty());
        assert!(switched.replace_existing_entries().is_empty());
        let lines = super::wslc::wslc_policy_lines(&switched).expect("policy lines");
        let text = lines.join("\n");
        assert!(!text.contains("does not grant"), "{text}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_create_files_grants_a_new_name() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let grok = root.path().join("grok");
        std::fs::create_dir_all(&grok).expect("grok");
        std::fs::create_dir_all(&workspace).expect("ws");
        let attempt = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .try_create_files(&grok, Some("auth"));
        let super::FileGrantAttempt::Skipped { policy, reason, .. } = attempt else {
            panic!("a prefixed create is not a Landlock ruleset");
        };
        // A prefixed create that the child can read back would be the
        // other outcome. Landlock has no filename right, so this stays
        // unsupported instead of granting the directory.
        assert_eq!(reason, super::FileGrantReason::Unsupported);
        assert!(policy.create_files().is_empty());
        let sentence = super::linux_create_files_limit();
        assert!(sentence.contains("Landlock"), "{sentence}");
        assert!(sentence.contains("beneath"), "{sentence}");
        assert_ne!(reason.to_string(), sentence);
    }

    #[cfg(unix)]
    #[test]
    fn unix_wslc_backend_keeps_create_files() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let notes = root.path().join("notes");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&notes).expect("notes");
        let mut policy = process_jail(&workspace, std::iter::empty::<&Path>()).expect("jail");
        // Linux `try_create_files` cannot record a grant. Push the same
        // field a successful grant stores so an empty clear is not a pass.
        let directory = std::fs::canonicalize(&notes).unwrap_or(notes);
        policy.create_files.push(super::CreateFiles {
            directory: directory.clone(),
            prefix: None,
        });
        assert_eq!(policy.create_files().len(), 1);
        let switched = policy.with_windows_backend(crate::WindowsBackend::Wslc);
        assert_eq!(switched.windows_backend(), crate::WindowsBackend::Wslc);
        assert_eq!(
            switched.create_files().len(),
            1,
            "unix create-files stay when the WSLC backend is stored"
        );
        assert_eq!(switched.create_files()[0].directory, directory);
        assert_eq!(switched.create_files()[0].prefix, None);
    }

    #[test]
    fn existing_create_deny_names_every_create_write_action() {
        let deny = super::macos_existing_create_deny_actions();
        for action in super::macos_create_name_write_actions() {
            assert!(
                deny.contains(action),
                "existing-name deny omits {action}, so the create allow stays last"
            );
        }
    }

    #[test]
    fn dest_deny_names_flags_times_and_setugid() {
        for action in ["file-write-flags", "file-write-times", "file-write-setugid"] {
            assert!(
                super::macos_dest_deny_actions().contains(&action),
                "dest-deny omits {action}"
            );
        }
    }

    #[test]
    fn dest_deny_fcntl_commands_are_80_and_110() {
        assert_eq!(super::macos_dest_deny_fcntl_commands(), &[80, 110]);
    }

    #[test]
    fn macos_apfs_fold_keeps_empty_segments() {
        let nfc = "caf\u{00e9}";
        let nfd = "cafe\u{0301}";
        assert_eq!(
            crate::deny::macos_apfs_deny_text(nfc),
            crate::deny::macos_apfs_deny_text(nfd)
        );
        assert_eq!(
            crate::deny::macos_apfs_deny_component("\u{00C9}"),
            crate::deny::macos_apfs_deny_component("E\u{0301}")
        );
        assert_eq!(
            crate::deny::macos_apfs_deny_component("\u{00C9}"),
            crate::deny::macos_apfs_deny_component("\u{00e9}")
        );
        assert_eq!(crate::deny::macos_apfs_deny_text("foo//bar"), "foo//bar");
        assert_eq!(crate::deny::macos_apfs_deny_text("/foo//bar"), "/foo//bar");
        assert!(crate::deny::validate_deny_glob("foo//bar").is_err());
    }

    #[test]
    fn ancestor_unlink_skips_grant_roots_and_does_not_deny_create() {
        let nested = std::path::PathBuf::from("/ws/nested/.env");
        let denies = vec![crate::deny::DestDeny {
            kind: crate::deny::DestDenyKind::DenyGlob,
            path: nested,
            display: "/ws/nested/.env".into(),
            matched: Some("**/.env".into()),
        }];
        let roots = vec![
            std::path::PathBuf::from("/ws"),
            std::path::PathBuf::from("/tmp/ro"),
        ];
        let rules = super::macos_ancestor_unlink_rules(&denies, &roots);
        assert!(
            rules.iter().any(|rule| rule.contains("/ws/nested")
                && rule.contains("file-write-unlink")
                && !rule.contains("file-write-create")),
            "{rules:?}"
        );
        assert!(
            rules.iter().all(|rule| !rule.contains("file-write-create")),
            "{rules:?}"
        );
        assert!(
            !rules.iter().any(|rule| rule.contains("literal \"/ws\"")),
            "{rules:?}"
        );
        let root_env = vec![crate::deny::DestDeny {
            kind: crate::deny::DestDenyKind::DenyGlob,
            path: std::path::PathBuf::from("/ws/.env"),
            display: "/ws/.env".into(),
            matched: Some("**/.env".into()),
        }];
        let root_rules = super::macos_ancestor_unlink_rules(&root_env, &roots);
        assert!(
            root_rules.is_empty(),
            "workspace-root .env must not unlink the grant root: {root_rules:?}"
        );
        let ro_child = vec![crate::deny::DestDeny {
            kind: crate::deny::DestDenyKind::DenyGlob,
            path: std::path::PathBuf::from("/tmp/ro/sub/.env"),
            display: "/tmp/ro/sub/.env".into(),
            matched: Some("**/.env".into()),
        }];
        let ro_rules = super::macos_ancestor_unlink_rules(&ro_child, &roots);
        assert!(
            ro_rules.iter().any(|rule| rule.contains("/tmp/ro/sub")),
            "{ro_rules:?}"
        );
        assert!(
            !ro_rules
                .iter()
                .any(|rule| rule.contains("literal \"/tmp/ro\"")
                    || rule.contains("literal \"/private/tmp/ro\"")),
            "{ro_rules:?}"
        );
    }

    #[test]
    fn dest_deny_closes_map_ioctl_and_exec() {
        for action in ["file-map-executable", "file-ioctl", "process-exec*"] {
            assert!(
                super::macos_dest_deny_actions().contains(&action),
                "dest-deny omits {action}"
            );
            assert!(
                super::macos_existing_create_deny_actions().contains(&action),
                "existing create-files name omits {action}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn blocked_network_also_blocks_dns() {
        let dir = tempfile::tempdir().expect("temp");
        let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        let caps = policy
            .to_capability_set(nono::SignalMode::Isolated)
            .expect("caps");
        assert!(
            matches!(caps.network_mode(), nono::NetworkMode::Blocked),
            "process_jail blocks the network"
        );
        assert!(
            !caps.dns_enabled(),
            "a blocked network omits the macOS resolver socket"
        );
        let open = policy.with_network(false);
        let caps = open
            .to_capability_set(nono::SignalMode::Isolated)
            .expect("open caps");
        assert!(matches!(caps.network_mode(), nono::NetworkMode::AllowAll));
        assert!(
            caps.dns_enabled(),
            "with_network(false) does not call block_dns"
        );
    }

    #[cfg(unix)]
    #[test]
    fn proxy_only_sets_the_port_and_blocks_dns() {
        let dir = tempfile::tempdir().expect("temp");
        let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        let err = policy.clone().with_network_proxy(0).expect_err("port 0");
        assert!(matches!(err, super::KernelError::Apply(_)), "{err}");
        let proxy = policy.with_network_proxy(9).expect("proxy");
        assert_eq!(proxy.network_proxy_port(), Some(9));
        assert!(!proxy.network_blocked());
        let caps = proxy
            .to_capability_set(nono::SignalMode::Isolated)
            .expect("caps");
        match caps.network_mode() {
            nono::NetworkMode::ProxyOnly { port, bind_ports } => {
                assert_eq!(*port, 9);
                assert!(bind_ports.is_empty());
            }
            other => panic!("expected proxy-only, got {other}"),
        }
        assert!(!caps.dns_enabled(), "proxy-only omits the resolver socket");
        let cleared = proxy.with_network(true);
        assert!(cleared.network_proxy_port().is_none());
        assert!(cleared.network_blocked());
        #[cfg(target_os = "macos")]
        {
            let rules = caps.platform_rules();
            assert!(
                rules
                    .iter()
                    .any(|rule| rule.contains("/var/run/docker.sock")),
                "container socket deny missing: {rules:?}"
            );
            assert!(
                rules
                    .iter()
                    .any(|rule| rule.contains("global-name-prefix \"com.docker.\"")),
                "mach deny missing"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn container_denies_are_in_every_network_mode() {
        let dir = tempfile::tempdir().expect("temp");
        let base = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        let modes = [
            base.clone(),
            base.clone().with_network(false),
            base.with_network_proxy(9).expect("proxy"),
        ];
        let mut needles: Vec<String> = [
            "(literal \"/var/run/docker.sock\")",
            "(literal \"/var/run/docker.sock.raw\")",
            "(literal \"/private/var/run/docker.sock\")",
            "(literal \"/private/var/run/docker.sock.raw\")",
            "(subpath \"/var/run/docker\")",
            "(subpath \"/private/var/run/docker\")",
            "(subpath \"/Users/Shared/.docker\")",
            "(literal \"/usr/local/bin/docker\")",
            "(literal \"/usr/local/bin/dockerd\")",
            "(literal \"/usr/local/bin/docker-compose\")",
            "(literal \"/usr/bin/docker\")",
            "(literal \"/opt/homebrew/bin/docker\")",
            "(literal \"/opt/homebrew/bin/dockerd\")",
            "(literal \"/opt/homebrew/bin/docker-compose\")",
            "(literal \"/opt/homebrew/bin/podman\")",
            "(literal \"/usr/local/bin/podman\")",
            "(literal \"/opt/homebrew/bin/colima\")",
            "(literal \"/usr/local/bin/colima\")",
            "(literal \"/opt/homebrew/bin/orb\")",
            "(literal \"/Applications/Docker.app/Contents/Resources/bin/docker\")",
            "(subpath \"/Applications/Docker.app/Contents/MacOS/\")",
            "(subpath \"/Applications/OrbStack.app/Contents/MacOS/\")",
            "(subpath \"/Applications/Rancher Desktop.app/Contents/MacOS/\")",
            "(deny mach-lookup (xpc-service-name-prefix \"com.docker.\"))",
            "(deny mach-lookup (global-name-prefix \"com.docker.\"))",
            "(deny mach-lookup (global-name-prefix \"dev.kdrag0n.OrbStack\"))",
            "(deny ipc-posix-shm* (ipc-posix-name-prefix \"docker\"))",
            "(deny ipc-posix-shm* (ipc-posix-name-prefix \"com.docker.\"))",
            "(deny network-outbound (literal \"/var/run/docker.sock\"))",
            "(deny network-outbound (literal \"/private/var/run/docker.sock\"))",
            "(deny file-read*",
            "(deny file-write*",
            "(deny process-exec (literal \"/opt/homebrew/bin/docker\"))",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        if let Some(home) = std::env::var_os("HOME") {
            let home = std::path::PathBuf::from(home);
            for suffix in [
                ".docker/run",
                ".docker/desktop",
                ".colima",
                ".orbstack/run",
                ".rd",
            ] {
                needles.push(format!(
                    "(subpath \"{}\")",
                    home.join(suffix).to_string_lossy()
                ));
            }
        }
        for policy in modes {
            let caps = policy
                .to_capability_set(nono::SignalMode::Isolated)
                .expect("caps");
            let flat = caps.platform_rules().join("\n");
            for needle in &needles {
                assert!(flat.contains(needle), "missing {needle}");
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn proxy_port_is_refused_on_windows() {
        let dir = tempfile::tempdir().expect("temp");
        let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        let err = policy.with_network_proxy(9).expect_err("windows");
        assert!(matches!(err, super::KernelError::Apply(_)), "{err}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn write_deny_is_a_write_rule_after_the_workspace_allow() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        std::fs::create_dir(&workspace).expect("ws");
        let git = workspace.join(".git");
        std::fs::create_dir(&git).expect("git");
        std::fs::write(git.join("config"), b"x").expect("config");
        let policy = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_deny(&git)
            .expect("deny");
        assert_eq!(policy.write_denies().len(), 1);
        let caps = policy
            .to_capability_set(nono::SignalMode::Isolated)
            .expect("caps");
        let rules = caps.platform_rules();
        assert!(
            rules
                .iter()
                .any(|rule| { rule.contains("(deny file-write-create") && rule.contains(".git") }),
            "{rules:?}"
        );
        assert!(
            rules
                .iter()
                .all(|rule| !(rule.contains("(deny file-read*") && rule.contains(".git"))),
            "write deny must not hide .git: {rules:?}"
        );
    }

    #[cfg(not(any(target_os = "macos", windows)))]
    #[test]
    fn write_deny_follows_the_mount_probe() {
        let dir = tempfile::tempdir().expect("temp");
        let workspace = dir.path().join("ws");
        std::fs::create_dir(&workspace).expect("ws");
        let missing = workspace.join(".git");
        #[cfg(target_os = "linux")]
        let probe = super::linux::write_deny_namespace_available();
        #[cfg(not(target_os = "linux"))]
        let probe = false;
        let got = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_deny(&missing);
        if !probe {
            let err = got.expect_err("unsupported");
            assert!(
                matches!(
                    err,
                    super::KernelError::FileGrant {
                        reason: super::FileGrantReason::RemountUnavailable,
                        ..
                    }
                ),
                "{err}"
            );
            assert!(
                process_jail(&workspace, std::iter::empty::<&Path>())
                    .expect("jail")
                    .write_denies()
                    .is_empty()
            );
            return;
        }
        let policy = got.expect("stored");
        assert_eq!(policy.write_denies().len(), 1);
        assert!(
            !missing.exists(),
            "a missing write deny must not be created"
        );
    }

    #[test]
    fn write_deny_plan_skips_missing_and_does_not_use_an_empty_hide() {
        let root = tempfile::tempdir().expect("temp");
        let parent = root.path().join("parent");
        std::fs::create_dir(&parent).expect("parent");
        let file = parent.join("note.txt");
        std::fs::write(&file, b"x").expect("file");
        let dir = parent.join("sub");
        std::fs::create_dir(&dir).expect("sub");
        let missing = parent.join("missing");
        let link = parent.join("link");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&file, &link).expect("symlink");
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&file, &link).expect("symlink");
        let stored = super::write_deny_stored_path(&link);
        assert_eq!(stored.file_name(), link.file_name());
        assert!(
            std::fs::symlink_metadata(&stored)
                .expect("stored leaf")
                .file_type()
                .is_symlink(),
            "admission must keep the symlink leaf, not {}",
            stored.display()
        );
        let grants = [parent.clone()];
        assert_eq!(
            super::write_deny_mount_plan(&stored, &grants, &[]).expect("one hop"),
            super::WriteDenyPlan::SelfBind(super::WriteDenyMount {
                inode: file.clone(),
                link: Some(stored.clone()),
                directory: false,
            })
        );
        let outside = tempfile::tempdir().expect("outside");
        std::fs::write(outside.path().join("ext.txt"), b"out").expect("ext");
        let alias = parent.join("alias");
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.path(), &alias).expect("alias");
        #[cfg(windows)]
        std::os::windows::fs::symlink_dir(outside.path(), &alias).expect("alias");
        let via = parent.join("via");
        #[cfg(unix)]
        std::os::unix::fs::symlink(alias.join("ext.txt"), &via).expect("via");
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(alias.join("ext.txt"), &via).expect("via");
        let err = super::write_deny_mount_plan(&via, &grants, &[])
            .expect_err("alias/ext.txt must not start the child");
        assert!(err.to_string().contains("child was not started"), "{err}");
        let secret = parent.join("secret.txt");
        std::fs::write(&secret, b"secret").expect("secret");
        let jump = parent.join("jump");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&secret, &jump).expect("jump");
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&secret, &jump).expect("jump");
        let hop = parent.join("hop");
        #[cfg(unix)]
        std::os::unix::fs::symlink("jump/../secret.txt", &hop).expect("hop");
        #[cfg(windows)]
        std::os::windows::fs::symlink_file("jump/../secret.txt", &hop).expect("hop");
        let err = super::write_deny_mount_plan(&hop, &grants, &[])
            .expect_err("jump/../secret.txt must not start the child");
        assert!(err.to_string().contains("child was not started"), "{err}");
        let loop_path = parent.join("loop");
        #[cfg(unix)]
        std::os::unix::fs::symlink("loop", &loop_path).expect("loop");
        #[cfg(windows)]
        std::os::windows::fs::symlink_file("loop", &loop_path).expect("loop");
        let err = super::write_deny_mount_plan(&loop_path, &grants, &[])
            .expect_err("a symlink loop must not start the child");
        assert!(err.to_string().contains("child was not started"), "{err}");
        assert_eq!(
            super::write_deny_mount_plan(&missing, &grants, &[]).expect("missing"),
            super::WriteDenyPlan::SkipMissing
        );
        assert_eq!(
            super::write_deny_mount_plan(&file, &grants, std::slice::from_ref(&file))
                .expect("hidden"),
            super::WriteDenyPlan::AlreadyHidden
        );
        assert_eq!(
            super::write_deny_mount_plan(&file, &grants, &[]).expect("file"),
            super::WriteDenyPlan::SelfBind(super::WriteDenyMount {
                inode: file.clone(),
                link: None,
                directory: false,
            })
        );
        assert_eq!(
            super::write_deny_mount_plan(&dir, &grants, &[]).expect("dir"),
            super::WriteDenyPlan::SelfBind(super::WriteDenyMount {
                inode: dir.clone(),
                link: None,
                directory: true,
            })
        );
        let dir_link = parent.join("dir-link");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&dir, &dir_link).expect("dir link");
        #[cfg(windows)]
        std::os::windows::fs::symlink_dir(&dir, &dir_link).expect("dir link");
        assert_eq!(
            super::write_deny_mount_plan(&dir_link, &grants, &[]).expect("directory hop"),
            super::WriteDenyPlan::SelfBind(super::WriteDenyMount {
                inode: dir.clone(),
                link: Some(dir_link.clone()),
                directory: true,
            }),
            "a directory symlink pins the name as well as the directory"
        );
        let env = parent.join(".env");
        std::fs::write(&env, b"SECRET").expect("env");
        let gap = parent.join("gap");
        #[cfg(unix)]
        std::os::unix::fs::symlink("missing/../.env", &gap).expect("gap");
        #[cfg(windows)]
        std::os::windows::fs::symlink_file("missing/../.env", &gap).expect("gap");
        let err = super::write_deny_mount_plan(&gap, &grants, std::slice::from_ref(&env))
            .expect_err("missing/../.env must not start the child");
        assert!(err.to_string().contains("child was not started"), "{err}");
        let env_link = parent.join("env-link");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&env, &env_link).expect("env link");
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&env, &env_link).expect("env link");
        assert_eq!(
            super::write_deny_mount_plan(&env_link, &grants, std::slice::from_ref(&env))
                .expect("link to hidden env"),
            super::WriteDenyPlan::CoverLink(env_link),
            "the hidden inode is not self-bound"
        );
        assert_ne!(
            super::WriteDenyPlan::SelfBind(super::WriteDenyMount {
                inode: file.clone(),
                link: None,
                directory: false,
            }),
            super::WriteDenyPlan::AlreadyHidden,
            "a self bind is not the empty dest-deny hide"
        );
    }

    fn symlink_to(target: &std::path::Path, link: &std::path::Path, directory: bool) {
        #[cfg(unix)]
        {
            let _ = directory;
            std::os::unix::fs::symlink(target, link).expect("symlink");
        }
        #[cfg(windows)]
        {
            if directory {
                std::os::windows::fs::symlink_dir(target, link).expect("symlink");
            } else {
                std::os::windows::fs::symlink_file(target, link).expect("symlink");
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (target, link, directory);
            panic!("symlink");
        }
    }

    #[test]
    fn write_deny_second_symlink_hop_pins_the_link_and_starts() {
        let root = tempfile::tempdir().expect("temp");
        let grant = root.path().join("grant");
        std::fs::create_dir(&grant).expect("grant");
        let secret = grant.join("secret.txt");
        std::fs::write(&secret, b"secret").expect("secret");
        let mid = grant.join("mid");
        symlink_to(&secret, &mid, false);
        let link = grant.join("link");
        symlink_to(&mid, &link, false);
        let grants = [grant.clone()];
        assert_eq!(
            super::write_deny_mount_plan(&link, &grants, &[]).expect("second hop"),
            super::WriteDenyPlan::SelfBind(super::WriteDenyMount {
                inode: secret.clone(),
                link: Some(link.clone()),
                directory: false,
            })
        );
        #[cfg(target_os = "linux")]
        {
            // ubuntu-latest cannot enter a private mount namespace. The plan
            // assertion above still runs. The child proof runs only when the
            // probe succeeds, and a missing namespace must refuse the child.
            if !super::linux::write_deny_namespace_available() {
                let err = process_jail(&grant, std::iter::empty::<&std::path::Path>())
                    .expect("jail")
                    .with_write_deny(&link)
                    .expect_err("a host without a mount namespace must not start the child");
                assert!(
                    matches!(
                        err,
                        super::KernelError::FileGrant {
                            reason: super::FileGrantReason::RemountUnavailable,
                            ..
                        }
                    ),
                    "{err}"
                );
                return;
            }
            let policy = process_jail(&grant, std::iter::empty::<&std::path::Path>())
                .expect("jail")
                .with_write_deny(&link)
                .expect("policy");
            let script = format!(
                "fail=0; \
                 classify() {{ \
                   label=$1; status=$2; err=$3; \
                   if [ \"$status\" -eq 0 ]; then echo \"${{label}}_OK\"; return 1; fi; \
                   case \"$err\" in \
                     *'Permission denied'*|*'Read-only file system'*|*'Operation not permitted'*) \
                       echo \"${{label}}_FAIL\"; return 0 ;; \
                     *) echo \"${{label}}_BAD\"; printf '%s\\n' \"$err\"; return 1 ;; \
                   esac; \
                 }}; \
                 rm_err=$(rm -- '{link}' 2>&1); rm_status=$?; \
                 classify RM \"$rm_status\" \"$rm_err\" || fail=1; \
                 ln_err=$(ln -sf /tmp '{link}' 2>&1); ln_status=$?; \
                 classify LN \"$ln_status\" \"$ln_err\" || fail=1; \
                 secret_err=$(printf x >> '{secret}' 2>&1); secret_status=$?; \
                 classify SECRET \"$secret_status\" \"$secret_err\" || fail=1; \
                 link_err=$(printf x >> '{link}' 2>&1); link_status=$?; \
                 classify LINK \"$link_status\" \"$link_err\" || fail=1; \
                 mid_err=$(printf x >> '{mid}' 2>&1); mid_status=$?; \
                 classify MID \"$mid_status\" \"$mid_err\" || fail=1; \
                 exit $fail",
                link = link.display(),
                secret = secret.display(),
                mid = mid.display(),
            );
            let mut cmd = std::process::Command::new("/bin/sh");
            cmd.arg("-c").arg(&script);
            let (applied, output) = policy.run_child_output(cmd).expect("child starts");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(applied, super::KernelApply::Applied, "{stderr}");
            assert!(
                output.status.success(),
                "writes must fail with a permission or read-only error: {stdout} {stderr}"
            );
            assert!(stdout.contains("RM_FAIL"), "{stdout} {stderr}");
            assert!(stdout.contains("LN_FAIL"), "{stdout} {stderr}");
            assert!(stdout.contains("SECRET_FAIL"), "{stdout} {stderr}");
            assert!(stdout.contains("LINK_FAIL"), "{stdout} {stderr}");
            assert!(stdout.contains("MID_FAIL"), "{stdout} {stderr}");
            assert!(
                !stdout.contains("_BAD") && !stdout.contains("_OK"),
                "{stdout} {stderr}"
            );
            assert_eq!(
                std::fs::read_link(&link).expect("link text"),
                mid,
                "the denied name must still point at the next hop"
            );
            assert_eq!(std::fs::read_link(&mid).expect("mid text"), secret);
            assert_eq!(std::fs::read(&secret).expect("secret"), b"secret");
        }
    }

    #[test]
    fn write_deny_directory_symlink_pins_the_name() {
        let root = tempfile::tempdir().expect("temp");
        let grant = root.path().join("grant");
        std::fs::create_dir(&grant).expect("grant");
        let dir = grant.join("dir");
        std::fs::create_dir(&dir).expect("dir");
        let link = grant.join("link");
        symlink_to(&dir, &link, true);
        let grants = [grant.clone()];
        assert_eq!(
            super::write_deny_mount_plan(&link, &grants, &[]).expect("directory hop"),
            super::WriteDenyPlan::SelfBind(super::WriteDenyMount {
                inode: dir.clone(),
                link: Some(link.clone()),
                directory: true,
            })
        );
        #[cfg(target_os = "linux")]
        {
            // Same host limit as the second-hop test. The plan assertion
            // above still runs.
            if !super::linux::write_deny_namespace_available() {
                let err = process_jail(&grant, std::iter::empty::<&std::path::Path>())
                    .expect("jail")
                    .with_write_deny(&link)
                    .expect_err("a host without a mount namespace must not start the child");
                assert!(
                    matches!(
                        err,
                        super::KernelError::FileGrant {
                            reason: super::FileGrantReason::RemountUnavailable,
                            ..
                        }
                    ),
                    "{err}"
                );
                return;
            }
            let policy = process_jail(&grant, std::iter::empty::<&std::path::Path>())
                .expect("jail")
                .with_write_deny(&link)
                .expect("policy");
            let created = dir.join("new.txt");
            let seen = dir.join("seen.txt");
            std::fs::write(&seen, b"DIRECTORY-BODY").expect("seen");
            let script = format!(
                "fail=0; \
                 classify() {{ \
                   label=$1; status=$2; err=$3; \
                   if [ \"$status\" -eq 0 ]; then echo \"${{label}}_OK\"; return 1; fi; \
                   case \"$err\" in \
                     *'Permission denied'*|*'Read-only file system'*|*'Operation not permitted'*) \
                       echo \"${{label}}_FAIL\"; return 0 ;; \
                     *) echo \"${{label}}_BAD\"; printf '%s\\n' \"$err\"; return 1 ;; \
                   esac; \
                 }}; \
                 rm_err=$(rm -- '{link}' 2>&1); rm_status=$?; \
                 classify RM \"$rm_status\" \"$rm_err\" || fail=1; \
                 ln_err=$(ln -sf /tmp '{link}' 2>&1); ln_status=$?; \
                 classify LN \"$ln_status\" \"$ln_err\" || fail=1; \
                 dir_err=$(printf x > '{created}' 2>&1); dir_status=$?; \
                 classify DIR \"$dir_status\" \"$dir_err\" || fail=1; \
                 if cat -- '{link}' 2>/dev/null | grep -F DIRECTORY-BODY >/dev/null; then \
                   echo SAW; fail=1; else echo NAME_EMPTY; fi; \
                 if cat -- '{link}/seen.txt' 2>/dev/null | grep -F DIRECTORY-BODY >/dev/null; then \
                   echo SAW_CHILD; fail=1; else echo CHILD_HIDDEN; fi; \
                 exit $fail",
                link = link.display(),
                created = created.display(),
            );
            let mut cmd = std::process::Command::new("/bin/sh");
            cmd.arg("-c").arg(&script);
            let (applied, output) = policy.run_child_output(cmd).expect("child starts");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(applied, super::KernelApply::Applied, "{stderr}");
            assert!(
                output.status.success(),
                "replace and writes must fail with a permission or read-only error: {stdout} {stderr}"
            );
            assert!(stdout.contains("RM_FAIL"), "{stdout} {stderr}");
            assert!(stdout.contains("LN_FAIL"), "{stdout} {stderr}");
            assert!(stdout.contains("DIR_FAIL"), "{stdout} {stderr}");
            assert!(stdout.contains("NAME_EMPTY"), "{stdout} {stderr}");
            assert!(stdout.contains("CHILD_HIDDEN"), "{stdout} {stderr}");
            assert!(
                !stdout.contains("SAW") && !stdout.contains("_BAD") && !stdout.contains("_OK"),
                "{stdout} {stderr}"
            );
            assert_eq!(
                std::fs::read_link(&link).expect("link text"),
                dir,
                "the denied name must still point at the directory"
            );
            assert_eq!(
                std::fs::read(&seen).expect("directory bytes"),
                b"DIRECTORY-BODY"
            );
            assert!(!created.exists(), "a write inside dir must fail");
        }
    }

    #[test]
    fn write_deny_outside_symlink_parent_does_not_start() {
        let root = tempfile::tempdir().expect("temp");
        let grant = root.path().join("workspace");
        let nest = grant.join("a").join("b");
        std::fs::create_dir_all(&nest).expect("nest");
        let secret = grant.join("secret.txt");
        std::fs::write(&secret, b"secret").expect("secret");
        let outside = root.path().join("outside");
        std::fs::create_dir(&outside).expect("outside");
        let outsym = outside.join("outsym");
        symlink_to(&nest, &outsym, true);
        let depth = outsym
            .components()
            .filter(|component| matches!(component, std::path::Component::Normal(_)))
            .count();
        // A relative target. Windows drops `..` from an absolute symlink.
        let mut relative = std::path::PathBuf::from("..");
        relative.push(outside.file_name().expect("outside name"));
        relative.push(outsym.file_name().expect("outsym name"));
        for _ in 0..depth {
            relative.push("..");
        }
        for component in secret.components() {
            if let std::path::Component::Normal(name) = component {
                relative.push(name);
            }
        }
        let link = grant.join("link");
        symlink_to(&relative, &link, false);
        let stored = std::fs::read_link(&link).expect("stored text");
        assert!(
            stored
                .components()
                .any(|component| { matches!(component, std::path::Component::ParentDir) }),
            "read_link dropped .. from {stored:?}"
        );
        let grants = [grant.clone()];
        let err = super::write_deny_mount_plan(&link, &grants, &[])
            .expect_err("an outside symlink followed by .. must not start the child");
        assert!(err.to_string().contains("child was not started"), "{err}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_create_files_denies_an_existing_prefixed_sibling() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let grok = root.path().join("grok");
        std::fs::create_dir_all(&grok).expect("grok");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::write(grok.join("notes.txt"), b"keep\n").expect("notes");
        std::fs::write(grok.join("auth.json"), b"{}\n").expect("auth");
        let policy = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_create_files(&grok, Some("auth"))
            .expect("create files");
        let caps = policy
            .to_capability_set(nono::SignalMode::Isolated)
            .expect("caps");
        let rules = caps.platform_rules();
        let allow = rules
            .iter()
            .position(|rule| rule.contains("(allow file-write*") && rule.contains("auth"))
            .expect("allow regex");
        let deny = rules
            .iter()
            .position(|rule| rule.contains("(deny file-write*") && rule.contains("auth.json"))
            .expect("existing auth.json stays closed");
        assert!(
            deny > allow,
            "the existing-file deny must follow the create allow"
        );
        let allow_create = rules
            .iter()
            .position(|rule| rule.contains("(allow file-write-create") && rule.contains("auth"))
            .expect("allow file-write-create");
        let deny_create = rules
            .iter()
            .position(|rule| {
                rule.contains("(deny file-write-create (literal") && rule.contains("auth.json")
            })
            .expect("existing auth.json denies file-write-create");
        assert!(
            deny_create > allow_create,
            "the file-write-create deny must follow the create allow"
        );
        assert!(
            rules.iter().all(|rule| {
                !(rule.contains("notes.txt")
                    && (rule.contains("(deny file-write*")
                        || rule.contains("(deny file-write-create")))
            }),
            "a name outside the prefix is not granted, so it is not denied here"
        );
    }

    #[cfg(windows)]
    #[test]
    fn write_file_refuses_a_reserved_device_name_with_an_extension() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let grok = root.path().join("grok");
        std::fs::create_dir_all(&grok).expect("grok");
        std::fs::create_dir_all(&workspace).expect("ws");
        for name in ["NUL.txt", "AUX.json", "COM1.txt"] {
            let path = grok.join(name);
            let err = process_jail(&workspace, std::iter::empty::<&Path>())
                .expect("jail")
                .with_write_file(&path)
                .expect_err(name);
            assert_eq!(
                file_grant_reason(err),
                super::FileGrantReason::ReservedDevice,
                "{name}"
            );
        }
        let notes = grok.join("notes.NUL");
        process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_file(&notes)
            .expect("notes.NUL is not a device");
        assert!(notes.is_file());
        let _ = std::fs::remove_file(&notes);
        let listed: Vec<_> = std::fs::read_dir(&grok)
            .expect("list")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        assert!(
            listed.is_empty(),
            "extended device names must not create files: {listed:?}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn write_file_sets_an_owner_only_dacl_on_a_new_file() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let grok = root.path().join("grok");
        std::fs::create_dir_all(&grok).expect("grok");
        std::fs::create_dir_all(&workspace).expect("ws");
        let lock = grok.join("auth.lock");
        process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_file(&lock)
            .expect("lock");
        assert!(
            super::windows::dacl_is_protected(&lock).expect("dacl"),
            "a new lock must not keep the parent ACL"
        );
        assert_eq!(std::fs::read(&lock).expect("lock bytes"), b"");
        std::fs::write(grok.join("auth.json"), b"{token}\n").expect("auth");
        let auth = grok.join("auth.json");
        process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_file_create(&auth, false)
            .expect("existing");
        assert_eq!(std::fs::read(&auth).expect("bytes"), b"{token}\n");
        assert!(
            !super::windows::dacl_is_protected(&auth).expect("existing dacl"),
            "an existing login file must keep its ACL"
        );
    }

    #[test]
    fn first_login_creates_the_file_after_the_host_creates_the_directory() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        std::fs::create_dir_all(&workspace).expect("ws");
        let grok = root.path().join("grok");
        let auth = grok.join("auth.json");
        let sessions = grok.join("sessions");
        let err = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_file(&auth)
            .expect_err("no directory yet");
        assert_eq!(
            file_grant_reason(err),
            super::FileGrantReason::ParentMissing
        );
        assert!(!grok.exists());
        std::fs::create_dir(&grok).expect("host creates the directory");
        let policy = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_file(&auth)
            .expect("login file");
        assert!(grant_is_file(&policy, &auth));
        assert_eq!(std::fs::read(&auth).expect("bytes"), b"");
        assert!(!sessions.exists(), "sessions must not be created");
        assert!(policy.grants().iter().all(|grant| {
            let canon = std::fs::canonicalize(&grok).expect("grok");
            grant.path != grok && grant.path != canon
        }));
    }

    #[test]
    fn later_missing_parent_keeps_the_new_lock() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let grok = root.path().join("grok");
        std::fs::create_dir_all(&grok).expect("grok");
        std::fs::create_dir_all(&workspace).expect("ws");
        let auth = grok.join("auth.json");
        std::fs::write(&auth, b"{token}\n").expect("auth");
        let lock = grok.join("auth.lock");
        let other = root.path().join("missing").join("auth.lock");
        let err = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_file(&lock)
            .expect("create lock")
            .with_write_file(&other)
            .expect_err("missing parent");
        assert_eq!(
            file_grant_reason(err),
            super::FileGrantReason::ParentMissing
        );
        assert!(
            lock.exists(),
            "a skipped missing parent must not remove the new lock"
        );
        assert_eq!(std::fs::read(&lock).expect("lock"), b"");
        assert!(!other.parent().expect("parent").exists());
        assert_eq!(std::fs::read(&auth).expect("auth"), b"{token}\n");
    }

    #[test]
    fn try_write_file_keeps_the_lock_when_the_next_parent_is_missing() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let grok = root.path().join("grok");
        std::fs::create_dir_all(&grok).expect("grok");
        std::fs::create_dir_all(&workspace).expect("ws");
        let lock = grok.join("auth.lock");
        let other = root.path().join("missing").join("auth.lock");
        let started = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_file(&lock)
            .expect("create lock");
        let skipped = started.try_write_file(&other, true);
        let super::FileGrantAttempt::Skipped { policy, reason, .. } = skipped else {
            panic!("missing parent should be skipped");
        };
        assert_eq!(reason, super::FileGrantReason::ParentMissing);
        assert!(lock.exists(), "a skipped path must not remove the new lock");
        assert!(grant_is_file(&policy, &lock));
        assert!(!other.parent().expect("parent").exists());
    }

    #[test]
    fn write_file_refuses_a_parent_that_is_a_file() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let grok = root.path().join("grok");
        std::fs::create_dir_all(&grok).expect("grok");
        std::fs::create_dir_all(&workspace).expect("ws");
        let parent = grok.join("not-a-dir");
        std::fs::write(&parent, b"x").expect("file");
        let auth = parent.join("auth.json");
        let err = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_file(&auth)
            .expect_err("parent file");
        assert_eq!(
            file_grant_reason(err),
            super::FileGrantReason::ParentNotDirectory
        );
        assert!(!auth.exists());
        assert_eq!(std::fs::read(&parent).expect("bytes"), b"x");
    }

    #[test]
    fn write_file_parent_not_directory_removes_the_new_lock() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let grok = root.path().join("grok");
        std::fs::create_dir_all(&grok).expect("grok");
        std::fs::create_dir_all(&workspace).expect("ws");
        let auth = grok.join("auth.json");
        std::fs::write(&auth, b"{token}\n").expect("auth");
        let lock = grok.join("auth.lock");
        let parent = grok.join("not-a-dir");
        std::fs::write(&parent, b"x").expect("file");
        let child = parent.join("auth.json");
        let err = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_file(&lock)
            .expect("create lock")
            .with_write_file(&child)
            .expect_err("parent file");
        assert_eq!(
            file_grant_reason(err),
            super::FileGrantReason::ParentNotDirectory
        );
        assert!(!lock.exists(), "a hard failure removes the new lock");
        assert!(!child.exists());
        assert_eq!(std::fs::read(&parent).expect("bytes"), b"x");
        assert_eq!(std::fs::read(&auth).expect("auth"), b"{token}\n");
    }

    #[test]
    fn create_files_skip_keeps_the_lock_this_builder_created() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let grok = root.path().join("grok");
        std::fs::create_dir_all(&grok).expect("grok");
        std::fs::create_dir_all(&workspace).expect("ws");
        let auth = grok.join("auth.json");
        std::fs::write(&auth, b"{token}\n").expect("auth");
        let lock = grok.join("auth.lock");
        let missing = root.path().join("absent");
        let started = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_file(&lock)
            .expect("create lock");
        let skipped = started.try_create_files(&missing, Some("auth"));
        let super::FileGrantAttempt::Skipped {
            policy,
            reason,
            path,
        } = skipped
        else {
            panic!("a missing create-files directory should be skipped");
        };
        #[cfg(target_os = "linux")]
        assert_eq!(reason, super::FileGrantReason::Unsupported);
        #[cfg(not(target_os = "linux"))]
        assert_eq!(reason, super::FileGrantReason::ParentMissing);
        assert_eq!(path, missing);
        assert!(
            lock.exists(),
            "a skipped create-files grant must keep the lock"
        );
        assert_eq!(std::fs::read(&lock).expect("lock"), b"");
        assert!(grant_is_file(&policy, &lock));
        assert!(!missing.exists());
        assert_eq!(std::fs::read(&auth).expect("auth"), b"{token}\n");
        #[cfg(target_os = "linux")]
        {
            let again = policy.try_create_files(&grok, Some("auth"));
            let super::FileGrantAttempt::Skipped { reason, .. } = again else {
                panic!("linux create-files should stay unsupported");
            };
            assert_eq!(reason, super::FileGrantReason::Unsupported);
            assert!(lock.exists(), "an unsupported grant must keep the lock");
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn create_files_hard_failure_removes_the_new_lock() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let grok = root.path().join("grok");
        std::fs::create_dir_all(&grok).expect("grok");
        std::fs::create_dir_all(&workspace).expect("ws");
        let auth = grok.join("auth.json");
        std::fs::write(&auth, b"{token}\n").expect("auth");
        let notes = grok.join("notes.txt");
        std::fs::write(&notes, b"notes\n").expect("notes");
        let lock = grok.join("auth.lock");
        let err = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_file(&lock)
            .expect("create lock")
            .with_create_files(&notes, Some("auth"))
            .expect_err("file");
        assert_eq!(
            file_grant_reason(err),
            super::FileGrantReason::ParentNotDirectory
        );
        assert!(
            !lock.exists(),
            "a hard create-files failure removes the new lock"
        );
        assert_eq!(std::fs::read(&notes).expect("notes"), b"notes\n");
        assert_eq!(std::fs::read(&auth).expect("auth"), b"{token}\n");
        let lock = grok.join("auth.lock");
        let bad = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_file(&lock)
            .expect("create lock")
            .with_create_files(&grok, Some(""))
            .expect_err("prefix");
        assert!(
            matches!(bad, super::KernelError::Apply(ref msg) if msg.contains("prefix")),
            "{bad}"
        );
        assert!(
            !lock.exists(),
            "a rejected create-files prefix removes the new lock"
        );
        assert_eq!(std::fs::read(&auth).expect("auth"), b"{token}\n");
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn create_files_rejects_a_file_and_an_empty_prefix() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let grok = root.path().join("grok");
        std::fs::create_dir_all(&grok).expect("grok");
        std::fs::create_dir_all(&workspace).expect("ws");
        let notes = grok.join("notes.txt");
        std::fs::write(&notes, b"notes\n").expect("notes");
        let err = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_create_files(&notes, Some("auth"))
            .expect_err("file");
        assert!(
            matches!(
                &err,
                super::KernelError::FileGrant { path, reason }
                    if path == &notes && *reason == super::FileGrantReason::ParentNotDirectory
            ),
            "{err}"
        );
        let bad = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_create_files(&grok, Some(""))
            .expect_err("prefix");
        assert!(
            matches!(bad, super::KernelError::Apply(ref msg) if msg.contains("prefix")),
            "{bad}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn read_only_remount_probe_uses_the_workspace() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::write(workspace.join(".env"), "SECRET=1\n").expect("env");
        let policy = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .read_only();
        assert!(
            policy
                .dest_denies()
                .iter()
                .any(|deny| deny.path.ends_with(".env")),
            "the probe needs a workspace dest: {:?}",
            policy.dest_denies()
        );
        let _guard = super::linux::RemountEnterGuard::deny();
        let mut cmd = std::process::Command::new("true");
        let (apply, report) = policy
            .apply_pre_exec_dests(&mut cmd, Vec::new())
            .expect("a /dev/null remount root treats the workspace secret as extra-root");
        assert_eq!(apply, super::KernelApply::RemountSkipped);
        report.discard();
    }

    #[cfg(windows)]
    #[test]
    fn write_file_follows_a_junction_and_grants_one_file() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let real = root.path().join("real");
        let link = root.path().join("link");
        std::fs::create_dir_all(&real).expect("real");
        std::fs::create_dir_all(&workspace).expect("ws");
        let status = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&link)
            .arg(&real)
            .status()
            .expect("mklink");
        assert!(status.success(), "mklink /J");
        let spelled = link.join("auth.lock");
        let policy = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_file(&spelled)
            .expect("grant through the junction");
        assert!(only_canonical(&policy, &spelled));
        assert_eq!(std::fs::read(real.join("auth.lock")).expect("bytes"), b"");
    }

    #[cfg(windows)]
    #[test]
    fn write_file_creates_a_verbatim_nul_as_a_literal_file() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let grok = root.path().join("grok");
        std::fs::create_dir_all(&grok).expect("grok");
        std::fs::create_dir_all(&workspace).expect("ws");
        assert!(crate::deny::is_reserved_grant_device(std::path::Path::new(
            r"\\?\NUL"
        )));
        let grok_abs = std::fs::canonicalize(&grok).expect("canon");
        let text = grok_abs.display().to_string();
        let verbatim_dir = if text.starts_with(r"\\?\") {
            grok_abs
        } else {
            std::path::PathBuf::from(format!(r"\\?\{text}"))
        };
        let literal = verbatim_dir.join("NUL");
        assert!(!crate::deny::is_reserved_grant_device(&literal));
        let policy = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_file(&literal)
            .expect("literal NUL");
        assert!(only_canonical(&policy, &literal));
        assert!(std::fs::metadata(&literal).expect("meta").is_file());
        std::fs::remove_file(&literal).expect("remove literal");
    }

    #[cfg(windows)]
    #[test]
    fn read_file_refuses_an_extended_device_name() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let grok = root.path().join("grok");
        std::fs::create_dir_all(&grok).expect("grok");
        std::fs::create_dir_all(&workspace).expect("ws");
        let path = grok.join("NUL.txt");
        let err = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_read_file(&path)
            .expect_err("NUL.txt");
        assert_eq!(
            file_grant_reason(err),
            super::FileGrantReason::ReservedDevice
        );
        assert!(!path.exists());
    }
}

#[cfg(test)]
mod windows_backend_tests {
    use super::{windows_backend_reexec_error, windows_backend_run_error};

    #[test]
    fn unbuilt_backends_name_the_feature() {
        #[cfg(not(feature = "mxc"))]
        {
            assert_eq!(
                windows_backend_run_error(crate::WindowsBackend::Mxc),
                Some("feature mxc is off")
            );
            assert_eq!(
                windows_backend_run_error(crate::WindowsBackend::Wslc),
                Some("wslc backend is not compiled")
            );
        }
        #[cfg(all(feature = "mxc", not(windows)))]
        {
            assert_eq!(
                windows_backend_run_error(crate::WindowsBackend::Mxc),
                Some("mxc sdk is not linked")
            );
            assert_eq!(
                windows_backend_run_error(crate::WindowsBackend::Wslc),
                Some("wslc sdk is not linked")
            );
            assert_eq!(
                windows_backend_reexec_error(crate::WindowsBackend::Mxc),
                windows_backend_run_error(crate::WindowsBackend::Mxc)
            );
            assert_eq!(
                windows_backend_reexec_error(crate::WindowsBackend::Wslc),
                windows_backend_run_error(crate::WindowsBackend::Wslc)
            );
        }
        #[cfg(all(feature = "mxc", windows))]
        {
            assert_eq!(windows_backend_run_error(crate::WindowsBackend::Mxc), None);
            assert_eq!(windows_backend_run_error(crate::WindowsBackend::Wslc), None);
            assert_eq!(
                windows_backend_reexec_error(crate::WindowsBackend::Mxc),
                Some("windows backend mxc does not re-exec")
            );
            assert_eq!(
                windows_backend_reexec_error(crate::WindowsBackend::Wslc),
                Some("windows backend wslc does not re-exec")
            );
        }
        #[cfg(not(feature = "mxc"))]
        {
            assert_eq!(
                windows_backend_reexec_error(crate::WindowsBackend::Mxc),
                windows_backend_run_error(crate::WindowsBackend::Mxc)
            );
            assert_eq!(
                windows_backend_reexec_error(crate::WindowsBackend::Wslc),
                windows_backend_run_error(crate::WindowsBackend::Wslc)
            );
        }
        #[cfg(not(feature = "docker"))]
        {
            assert_eq!(
                windows_backend_run_error(crate::WindowsBackend::Docker),
                Some("feature docker is off")
            );
        }
        #[cfg(feature = "docker")]
        {
            assert_eq!(
                windows_backend_run_error(crate::WindowsBackend::Docker),
                None
            );
        }
        assert_eq!(windows_backend_run_error(crate::WindowsBackend::None), None);
        assert_eq!(
            windows_backend_run_error(crate::WindowsBackend::Token),
            None
        );
        assert_eq!(
            windows_backend_reexec_error(crate::WindowsBackend::None),
            Some("windows backend none does not re-exec")
        );
        #[cfg(not(feature = "docker"))]
        {
            assert_eq!(
                windows_backend_reexec_error(crate::WindowsBackend::Docker),
                Some("feature docker is off")
            );
        }
        #[cfg(feature = "docker")]
        {
            assert_eq!(
                windows_backend_reexec_error(crate::WindowsBackend::Docker),
                Some("docker backend does not re-exec")
            );
        }
        assert_eq!(
            windows_backend_reexec_error(crate::WindowsBackend::Token),
            None
        );
    }

    #[test]
    fn policy_defaults_to_none() {
        let dir = tempfile::tempdir().expect("temp");
        let policy =
            super::process_jail(dir.path(), std::iter::empty::<&std::path::Path>()).expect("jail");
        assert_eq!(policy.windows_backend(), crate::WindowsBackend::None);
        assert_eq!(
            policy
                .with_windows_backend(crate::WindowsBackend::Token)
                .windows_backend(),
            crate::WindowsBackend::Token
        );
    }
}

#[cfg(test)]
mod dest_deny_missing_tests {
    use super::{
        DEST_DENY_WALK_LIMIT, DestWalk, MissingDir, walk_dest_denies, walk_error_is_missing,
    };
    use crate::DenyPolicy;
    use crate::deny::loose_object_index;

    #[test]
    fn not_found_is_the_only_skipped_walk_error() {
        let missing = std::io::Error::new(std::io::ErrorKind::NotFound, "gone");
        let denied = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");
        assert!(walk_error_is_missing(&missing));
        assert!(!walk_error_is_missing(&denied));
    }

    #[test]
    fn vanished_child_directory_does_not_fail_the_walk() {
        let root = tempfile::tempdir().expect("temp");
        let child = root.path().join("gone");
        std::fs::create_dir(&child).expect("child");
        std::fs::write(root.path().join(".env"), b"secret").expect("env");
        std::fs::remove_dir(&child).expect("remove");
        let policy = DenyPolicy::from_workspace(root.path()).expect("policy");
        let index = loose_object_index(&[root.path()], DEST_DENY_WALK_LIMIT);
        let mut out = Vec::new();
        let mut remaining = DEST_DENY_WALK_LIMIT;
        walk_dest_denies(
            root.path(),
            Some(root.path()),
            &policy,
            &mut out,
            &mut remaining,
            DestWalk {
                limit: DEST_DENY_WALK_LIMIT,
                loose_objects: &index,
                missing: MissingDir::Fail,
            },
        )
        .expect("walk");
        assert!(
            out.iter().any(|deny| deny.path.ends_with(".env")),
            "{out:?}"
        );

        let mut skipped = Vec::new();
        let mut remaining = DEST_DENY_WALK_LIMIT;
        walk_dest_denies(
            &child,
            None,
            &policy,
            &mut skipped,
            &mut remaining,
            DestWalk {
                limit: DEST_DENY_WALK_LIMIT,
                loose_objects: &index,
                missing: MissingDir::Skip,
            },
        )
        .expect("skip missing child");
        assert!(skipped.is_empty(), "{skipped:?}");

        let err = walk_dest_denies(
            &child,
            None,
            &policy,
            &mut skipped,
            &mut remaining,
            DestWalk {
                limit: DEST_DENY_WALK_LIMIT,
                loose_objects: &index,
                missing: MissingDir::Fail,
            },
        )
        .expect_err("explicit root");
        let text = err.to_string();
        assert!(text.contains("dest-deny walk"), "{text}");
    }
}

#[cfg(test)]
mod unwalked_read_root_tests {
    use super::process_jail;
    use crate::DestDenyKind;
    use crate::KernelAccess;
    use std::path::Path;
    #[cfg(windows)]
    use std::path::PathBuf;

    #[test]
    fn unwalked_read_root_records_env_and_does_not_open_ordinary_files() {
        let root = tempfile::tempdir().expect("tempdir");
        let workspace = root.path().join("ws");
        let tool = root.path().join("tool");
        let lib = tool.join("Lib");
        let bin = tool.join("bin");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&lib).expect("lib");
        std::fs::create_dir_all(&bin).expect("bin");
        let env = lib.join(".env");
        let readme = bin.join("README");
        let plain = bin.join("plain.txt");
        std::fs::write(&env, b"SECRET=1\n").expect("env");
        std::fs::write(&plain, b"plain").expect("plain");
        std::fs::hard_link(&env, &readme).expect("alias");
        #[cfg(windows)]
        crate::deny::reset_win_path_by_handle_calls();
        let policy = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_read_root_unwalked(&tool)
            .expect("unwalked");
        assert!(
            policy.dest_denies().iter().any(|deny| {
                deny.kind == DestDenyKind::DenyGlob && deny.path.file_name() == env.file_name()
            }),
            "toolchain .env must stay a deny glob: {:?}",
            policy.dest_denies()
        );
        assert!(
            policy.dest_denies().iter().any(|deny| {
                deny.kind == DestDenyKind::HardlinkSibling
                    && deny.path.file_name() == readme.file_name()
            }),
            "README sharing .env file id must be a hardlink sibling: {:?}",
            policy.dest_denies()
        );
        assert!(
            policy
                .dest_denies()
                .iter()
                .all(|deny| deny.path.file_name() != plain.file_name()),
            "an ordinary file must not be denied"
        );
        assert!(
            policy.grants().iter().any(|grant| {
                grant.access == KernelAccess::Read && grant.path.ends_with("tool")
            })
        );
        #[cfg(windows)]
        {
            assert_eq!(crate::deny::win_path_by_handle_calls(), 0);
            assert!(!crate::deny::win_path_by_handle_opened(&plain));
            assert!(!crate::deny::win_path_by_handle_opened(&readme));
            assert!(!crate::deny::win_path_by_handle_opened(&env));
        }
    }

    #[cfg(windows)]
    #[test]
    fn with_read_root_still_opens_ordinary_files() {
        let root = tempfile::tempdir().expect("tempdir");
        let workspace = root.path().join("ws");
        let tool = root.path().join("tool");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&tool).expect("tool");
        std::fs::write(tool.join("plain.txt"), b"plain").expect("plain");
        crate::deny::reset_win_path_by_handle_calls();
        process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_read_root(&tool)
            .expect("read root");
        assert!(crate::deny::win_path_by_handle_calls() > 0);
    }

    #[cfg(windows)]
    #[test]
    fn unwalked_matches_a_workspace_secret_file_id() {
        let root = tempfile::tempdir().expect("tempdir");
        let workspace = root.path().join("ws");
        let tool = root.path().join("tool");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&tool).expect("tool");
        let env = workspace.join(".env");
        let readme = tool.join("README");
        std::fs::write(&env, b"SECRET=1\n").expect("env");
        std::fs::hard_link(&env, &readme).expect("alias");
        let policy = process_jail(&workspace, std::iter::empty::<&Path>()).expect("jail");
        crate::deny::reset_win_path_by_handle_calls();
        let policy = policy.with_read_root_unwalked(&tool).expect("unwalked");
        assert!(
            policy
                .dest_denies()
                .iter()
                .any(|deny| { deny.kind == DestDenyKind::HardlinkSibling && deny.path == readme }),
            "toolchain name of a workspace .env must be denied: {:?}",
            policy.dest_denies()
        );
        assert!(!crate::deny::win_path_by_handle_opened(&readme));
        assert!(crate::deny::win_path_by_handle_opened(&env));
    }

    #[cfg(windows)]
    #[test]
    fn unwalked_class_60_uses_the_full_file_id_when_the_volume_accepts_it() {
        assert!(crate::deny::directory_info_class_rejected(0xC000_0003));
        assert!(!crate::deny::directory_info_class_rejected(0));
        assert!(!crate::deny::directory_info_class_rejected(0x8000_0006));
        let root = tempfile::tempdir().expect("tempdir");
        let env = root.path().join(".env");
        std::fs::write(&env, b"x").expect("env");
        std::fs::write(root.path().join("README"), b"hi").expect("readme");
        match crate::deny::unwalked_list_class(root.path(), 60) {
            Err(err) if err.starts_with("class rejected:") => {
                eprintln!("skip: {err}");
            }
            Err(err) => panic!("class 60 list failed: {err}"),
            Ok(entries) => {
                let listed = entries
                    .iter()
                    .find(|(name, _)| name == std::path::Path::new(".env"))
                    .expect("env listed");
                let opened = crate::deny::loose_entry_id_extd(&env).expect("file id");
                assert_eq!(listed.1, opened.1, "class 60 file id was truncated");
                assert_ne!(listed.1, 0);
            }
        }
    }

    #[cfg(windows)]
    struct UnpinCache<'a>(&'a std::path::Path);

    #[cfg(windows)]
    impl Drop for UnpinCache<'_> {
        fn drop(&mut self) {
            crate::deny::unpin_unwalked_read_cache(self.0);
        }
    }

    #[cfg(windows)]
    #[test]
    fn token_and_mxc_unwalked_denies_match() {
        super::windows::reset_read_grant_dir_reads();
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let lib = root.path().join("Lib");
        let encodings = lib.join("encodings");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&encodings).expect("encodings");
        let ws_env = workspace.join(".env");
        let env = encodings.join(".env");
        let readme = lib.join("README");
        std::fs::write(&ws_env, b"SECRET=1\n").expect("ws env");
        std::fs::write(&env, b"SECRET=1\n").expect("env");
        std::fs::write(lib.join("plain.txt"), b"plain").expect("plain");
        std::fs::hard_link(&ws_env, &readme).expect("alias");
        let token = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root_unwalked(&lib)
            .expect("token");
        let mxc = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Mxc)
            .with_read_root_unwalked(&lib)
            .expect("mxc");
        assert_eq!(super::windows::read_grant_dir_reads(), 0);
        assert_eq!(deny_name_kinds(&token), deny_name_kinds(&mxc));
    }

    #[cfg(windows)]
    fn deny_name_kinds(policy: &super::KernelPolicy) -> Vec<(DestDenyKind, String)> {
        let mut names: Vec<_> = policy
            .dest_denies()
            .iter()
            .map(|deny| {
                (
                    deny.kind,
                    deny.path
                        .file_name()
                        .map(|name| name.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                )
            })
            .collect();
        names.sort_by(|left, right| {
            left.1
                .cmp(&right.1)
                .then_with(|| format!("{:?}", left.0).cmp(&format!("{:?}", right.0)))
        });
        names
    }

    #[cfg(windows)]
    #[test]
    fn unwalked_second_call_does_not_list_the_same_directory() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let lib = root.path().join("Lib");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(lib.join("encodings")).expect("lib");
        std::fs::write(lib.join("encodings").join(".env"), b"SECRET=1\n").expect("env");
        crate::deny::pin_unwalked_read_cache(&lib);
        let _unpin = UnpinCache(&lib);
        let first = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_read_root_unwalked(&lib)
            .expect("first");
        crate::deny::reset_unwalked_directory_lists();
        let second = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_read_root_unwalked(&lib)
            .expect("second");
        assert_eq!(crate::deny::unwalked_directory_lists(), 0);
        assert_eq!(second.dest_denies(), first.dest_denies());
    }

    #[cfg(windows)]
    #[test]
    fn unwalked_planted_secret_is_denied_on_the_next_call() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let lib = root.path().join("Lib");
        let encodings = lib.join("encodings");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&encodings).expect("encodings");
        std::fs::write(encodings.join("plain.txt"), b"plain").expect("plain");
        crate::deny::pin_unwalked_read_cache(&lib);
        let _unpin = UnpinCache(&lib);
        process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_read_root_unwalked(&lib)
            .expect("first");
        let before = std::fs::metadata(&lib)
            .expect("meta")
            .modified()
            .expect("write time");
        let enc_before = std::fs::metadata(&encodings)
            .expect("enc meta")
            .modified()
            .expect("enc write time");
        let env = encodings.join(".env");
        std::fs::write(&env, b"SECRET=1\n").expect("plant");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let enc_now = std::fs::metadata(&encodings)
                .expect("enc meta")
                .modified()
                .expect("enc write time");
            if enc_now != enc_before {
                break;
            }
            if std::time::Instant::now() > deadline {
                panic!("encodings LastWriteTime did not change");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let after = std::fs::metadata(&lib)
            .expect("meta")
            .modified()
            .expect("write time");
        assert_eq!(before, after, "root LastWriteTime changed");
        crate::deny::reset_unwalked_directory_lists();
        let policy = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_read_root_unwalked(&lib)
            .expect("second");
        assert!(
            policy
                .dest_denies()
                .iter()
                .any(|deny| { deny.kind == DestDenyKind::DenyGlob && deny.path == env }),
            "planted .env must be DenyGlob: {:?}",
            policy.dest_denies()
        );
        assert!(
            crate::deny::unwalked_directory_lists() > 0,
            "a root-key hit hid the planted file"
        );
    }

    #[cfg(windows)]
    fn plant_encodings_env(dir: &Path) {
        if dir.file_name().is_some_and(|name| name == "encodings") {
            std::fs::write(dir.join(".env"), b"SECRET=1\n").expect("plant during list");
        }
    }

    #[cfg(windows)]
    struct ClearRecheck;

    #[cfg(windows)]
    impl Drop for ClearRecheck {
        fn drop(&mut self) {
            crate::deny::set_unwalked_before_dir_time_recheck(None);
        }
    }

    #[cfg(windows)]
    #[test]
    fn unwalked_create_during_list_is_not_cached() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let lib = root.path().join("Lib");
        let encodings = lib.join("encodings");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&encodings).expect("encodings");
        std::fs::write(encodings.join("plain.txt"), b"plain").expect("plain");
        let env = encodings.join(".env");
        crate::deny::set_unwalked_before_dir_time_recheck(Some(plant_encodings_env));
        let _clear = ClearRecheck;
        let first = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_read_root_unwalked(&lib)
            .expect("first");
        assert!(
            first.dest_denies().iter().all(|deny| deny.path != env),
            "the plant was visible to NtQueryDirectoryFile: {:?}",
            first.dest_denies()
        );
        crate::deny::set_unwalked_before_dir_time_recheck(None);
        crate::deny::reset_unwalked_directory_lists();
        let second = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_read_root_unwalked(&lib)
            .expect("second");
        assert!(
            second
                .dest_denies()
                .iter()
                .any(|deny| { deny.kind == DestDenyKind::DenyGlob && deny.path == env }),
            "the planted .env must be denied on the next call: {:?}",
            second.dest_denies()
        );
        assert!(crate::deny::unwalked_directory_lists() > 0);
    }

    #[cfg(windows)]
    #[test]
    fn unwalked_alias_path_reuses_the_directory_cache() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let lib = root.path().join("Lib");
        let encodings = lib.join("encodings");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&encodings).expect("encodings");
        std::fs::write(encodings.join(".env"), b"SECRET=1\n").expect("env");
        crate::deny::pin_unwalked_read_cache(&lib);
        let _unpin = UnpinCache(&lib);
        process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_read_root_unwalked(&lib)
            .expect("first");
        let alias = lib.join("encodings").join("..");
        let root_id = crate::deny::loose_entry_id_extd(&lib).expect("root id");
        let alias_id = crate::deny::loose_entry_id_extd(&alias).expect("alias id");
        assert_eq!(root_id, alias_id, "encodings/.. is a different directory");
        crate::deny::reset_unwalked_directory_lists();
        let policy = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_read_root_unwalked(&alias)
            .expect("alias");
        assert_eq!(crate::deny::unwalked_directory_lists(), 0);
        let expected = crate::deny::lexical_clean(&alias.join("encodings").join(".env"));
        let also = crate::deny::lexical_clean(&lib.join("encodings").join(".env"));
        assert_eq!(expected, also);
        assert!(
            policy
                .dest_denies()
                .iter()
                .any(|deny| { deny.kind == DestDenyKind::DenyGlob && deny.path == expected }),
            "alias deny path {expected:?} missing from {:?}",
            policy.dest_denies()
        );
    }

    #[cfg(windows)]
    #[test]
    fn unwalked_replaced_directory_does_not_reuse_denies() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let lib = root.path().join("Lib");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir(&lib).expect("lib");
        std::fs::write(lib.join("plain.txt"), b"plain").expect("plain");
        process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_read_root_unwalked(&lib)
            .expect("first");
        std::fs::remove_dir_all(&lib).expect("remove");
        std::fs::create_dir(&lib).expect("recreate");
        let env = lib.join(".env");
        std::fs::write(&env, b"SECRET=1\n").expect("env");
        let policy = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_read_root_unwalked(&lib)
            .expect("second");
        assert!(
            policy
                .dest_denies()
                .iter()
                .any(|deny| { deny.kind == DestDenyKind::DenyGlob && deny.path == env }),
            "the replaced directory's .env must be denied: {:?}",
            policy.dest_denies()
        );
    }

    #[cfg(windows)]
    #[test]
    fn unwalked_directory_basename_is_a_deny_row() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let lib = root.path().join("Lib");
        let ssh = lib.join(".ssh");
        let env_dir = lib.join(".env");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&ssh).expect("ssh");
        std::fs::create_dir_all(&env_dir).expect("env dir");
        std::fs::write(ssh.join("id_rsa"), b"key").expect("key");
        std::fs::write(env_dir.join("note.txt"), b"n").expect("note");
        let policy = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_read_root_unwalked(&lib)
            .expect("unwalked");
        assert!(
            policy
                .dest_denies()
                .iter()
                .any(|deny| { deny.kind == DestDenyKind::DenyGlob && deny.path == ssh }),
            ".ssh directory must be DenyGlob: {:?}",
            policy.dest_denies()
        );
        assert!(
            policy
                .dest_denies()
                .iter()
                .any(|deny| { deny.kind == DestDenyKind::DenyGlob && deny.path == env_dir }),
            ".env directory must be DenyGlob: {:?}",
            policy.dest_denies()
        );
    }

    #[cfg(windows)]
    fn make_junction(link: &Path, target: &Path) -> Result<(), String> {
        let output = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .map_err(|err| err.to_string())?;
        if output.status.success() {
            return Ok(());
        }
        let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&output.stderr));
        if text.is_empty() {
            text = format!("mklink exit {}", output.status);
        }
        Err(text)
    }

    #[cfg(windows)]
    #[test]
    fn unwalked_second_directory_name_replays_denies() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let lib = root.path().join("Lib");
        let source = lib.join("a");
        let sub = source.join("sub");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&sub).expect("sub");
        std::fs::write(source.join(".env"), b"SECRET=1\n").expect("env");
        std::fs::write(sub.join(".env"), b"SECRET=1\n").expect("nested");
        make_junction(&lib.join("b"), &source).expect("junction b");
        make_junction(&source.join("loop"), &source).expect("junction loop");
        let data = lib.join("data");
        std::fs::create_dir_all(&data).expect("data");
        std::fs::write(data.join("config.json"), b"{}\n").expect("config");
        make_junction(&lib.join(".docker"), &data).expect("junction .docker");
        let policy = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_read_root_unwalked(&lib)
            .expect("unwalked");
        for path in [
            source.join(".env"),
            lib.join("b").join(".env"),
            lib.join("b").join("sub").join(".env"),
            source.join("loop").join(".env"),
            source.join("loop").join("sub").join(".env"),
            lib.join(".docker").join("config.json"),
        ] {
            assert!(
                policy
                    .dest_denies()
                    .iter()
                    .any(|deny| { deny.kind == DestDenyKind::DenyGlob && deny.path == path }),
                "missing DenyGlob {}: {:?}",
                path.display(),
                policy.dest_denies()
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn unwalked_junction_parent_publishes_the_opened_object() {
        let root = tempfile::tempdir().expect("temp");
        let work = root.path().join("work");
        let vault_lib = work.join("vault").join("Lib");
        let inner = work.join("vault").join("inner");
        let decoy = work.join("Lib");
        std::fs::create_dir_all(vault_lib.join("encodings")).expect("vault");
        std::fs::create_dir_all(&inner).expect("inner");
        std::fs::create_dir_all(decoy.join("encodings")).expect("decoy");
        let secret = vault_lib.join("encodings").join(".env");
        let decoy_secret = decoy.join("encodings").join(".env");
        std::fs::write(&secret, b"SECRET=1\n").expect("secret");
        std::fs::write(&decoy_secret, b"DECOY=1\n").expect("decoy secret");
        make_junction(&work.join("link"), &work.join("vault")).expect("junction link");
        // Caller spelling contains `..` after the junction. The opened object is vault\Lib.
        let caller = work.join("link").join("Lib").join("encodings").join("..");
        let workspace = root.path().join("ws");
        std::fs::create_dir_all(&workspace).expect("ws");
        let policy = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_read_root_unwalked(&caller)
            .expect("unwalked");
        let secret_file = same_opened_file(&secret);
        let decoy_file = same_opened_file(&decoy_secret);
        let published: Vec<_> = policy
            .dest_denies()
            .iter()
            .filter(|deny| deny.kind == DestDenyKind::DenyGlob)
            .map(|deny| same_opened_file(&deny.path))
            .collect();
        assert!(
            published.iter().any(|path| path == &secret_file),
            "opened .env missing from {published:?}"
        );
        assert!(
            published.iter().all(|path| path != &decoy_file),
            "lexical decoy was published: {published:?}"
        );
    }

    #[cfg(windows)]
    fn same_opened_file(path: &Path) -> PathBuf {
        // GitHub's Windows temp path is an 8.3 name. The opened object is the long path.
        match std::fs::canonicalize(path) {
            Ok(full) => strip_verbatim(&full),
            Err(_) => strip_verbatim(path),
        }
    }

    #[cfg(windows)]
    fn strip_verbatim(path: &Path) -> PathBuf {
        let text = path.to_string_lossy().replace('/', "\\");
        let text = text.strip_prefix(r"\\?\").unwrap_or(&text);
        PathBuf::from(text)
    }

    #[cfg(windows)]
    #[test]
    fn unwalked_hit_applies_a_new_outside_file_id() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let lib = root.path().join("Lib");
        let outside = root.path().join("outside");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&lib).expect("lib");
        std::fs::create_dir_all(&outside).expect("outside");
        let secret = outside.join(".env");
        let readme = lib.join("README");
        std::fs::write(&secret, b"SECRET=1\n").expect("secret");
        std::fs::hard_link(&secret, &readme).expect("link");
        crate::deny::pin_unwalked_read_cache(&lib);
        let _unpin = UnpinCache(&lib);
        let policy = crate::deny::DenyPolicy::default();
        crate::deny::unwalked_read_denies(&lib, &policy, &[], 64).expect("cold");
        crate::deny::reset_unwalked_directory_lists();
        let outside_deny = crate::DestDeny {
            kind: DestDenyKind::DenyGlob,
            path: secret.clone(),
            display: secret.display().to_string(),
            matched: Some("**/.env".into()),
        };
        let again =
            crate::deny::unwalked_read_denies(&lib, &policy, &[outside_deny], 64).expect("hit");
        assert_eq!(crate::deny::unwalked_directory_lists(), 0);
        assert!(
            again.rows.iter().any(|row| {
                row.kind == DestDenyKind::HardlinkSibling && row.relative.as_os_str() == "README"
            }),
            "new outside id did not mark README: {:?}",
            again.rows
        );
    }

    #[cfg(windows)]
    #[test]
    fn unwalked_custom_glob_is_not_a_default_miss() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let lib = root.path().join("Lib");
        let ssh = lib.join(".ssh");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&ssh).expect("ssh");
        let known = ssh.join("known_hosts");
        let notes = lib.join("notes.txt");
        std::fs::write(&known, b"host key\n").expect("known");
        std::fs::write(&notes, b"notes\n").expect("notes");
        let policy = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_read_root_unwalked(&lib)
            .expect("default");
        assert!(
            policy
                .dest_denies()
                .iter()
                .any(|deny| { deny.kind == DestDenyKind::DenyGlob && deny.path == known }),
            "known_hosts missing: {:?}",
            policy.dest_denies()
        );
        let custom = crate::deny::DenyPolicy::with_extra(["**/notes.txt".to_string()]);
        let custom =
            super::process_jail_with_policy(&workspace, std::iter::empty::<&Path>(), &custom)
                .expect("custom jail")
                .with_read_root_unwalked(&lib)
                .expect("custom");
        assert!(
            custom
                .dest_denies()
                .iter()
                .any(|deny| { deny.kind == DestDenyKind::DenyGlob && deny.path == notes }),
            "notes.txt missing under an extra glob: {:?}",
            custom.dest_denies()
        );
    }

    #[cfg(windows)]
    #[test]
    fn unwalked_cache_evicts_the_oldest_unpinned_root() {
        let root = tempfile::tempdir().expect("temp");
        let mut dirs = Vec::new();
        for index in 0..8 {
            let dir = root.path().join(format!("root-{index}"));
            std::fs::create_dir_all(dir.join("child")).expect("dir");
            std::fs::write(dir.join("child").join(".env"), b"x").expect("env");
            dirs.push(dir);
        }
        // Pin before the publish. The cache is process-wide, and an unpinned
        // slot can be evicted by another test before a later pin runs.
        crate::deny::pin_unwalked_read_cache(&dirs[0]);
        let _unpin = UnpinCache(&dirs[0]);
        for dir in &dirs {
            crate::deny::drop_unwalked_read_cache(dir);
            crate::deny::unwalked_read_denies(dir, &crate::deny::DenyPolicy::default(), &[], 64)
                .expect("fill");
        }
        for index in 8..40 {
            let dir = root.path().join(format!("root-{index}"));
            std::fs::create_dir(&dir).expect("extra");
            crate::deny::unwalked_read_denies(&dir, &crate::deny::DenyPolicy::default(), &[], 64)
                .expect("evict");
        }
        crate::deny::reset_unwalked_directory_lists();
        let pinned = crate::deny::unwalked_read_denies(
            &dirs[0],
            &crate::deny::DenyPolicy::default(),
            &[],
            64,
        )
        .expect("pinned");
        assert_eq!(
            crate::deny::unwalked_directory_lists(),
            0,
            "pinned root was evicted"
        );
        assert!(
            pinned.rows.iter().any(|row| {
                row.kind == DestDenyKind::DenyGlob
                    && row.relative.as_os_str() == std::ffi::OsStr::new("child\\.env")
            }),
            "pinned hit dropped the cached child secret: {:?}",
            pinned.rows
        );
        crate::deny::reset_unwalked_directory_lists();
        crate::deny::unwalked_read_denies(&dirs[1], &crate::deny::DenyPolicy::default(), &[], 64)
            .expect("oldest unpinned");
        assert!(
            crate::deny::unwalked_directory_lists() > 0,
            "oldest unpinned root was kept"
        );
        let notes = dirs[0].join("notes.txt");
        std::fs::write(&notes, b"n").expect("notes");
        let custom = crate::deny::DenyPolicy::new(vec!["**/notes.txt".to_string()]);
        crate::deny::reset_unwalked_directory_lists();
        let again = crate::deny::unwalked_read_denies(&dirs[0], &custom, &[], 64).expect("custom");
        assert!(crate::deny::unwalked_directory_lists() > 0);
        assert!(
            again.rows.iter().any(|row| {
                row.kind == DestDenyKind::DenyGlob && row.relative.as_os_str() == "notes.txt"
            }),
            "custom glob reused default rows: {:?}",
            again.rows
        );
        assert!(
            again
                .rows
                .iter()
                .all(|row| { row.relative.file_name().is_none_or(|name| name != ".env") }),
            "default .env deny survived the custom policy: {:?}",
            again.rows
        );
    }

    #[cfg(windows)]
    #[test]
    fn unwalked_missing_root_and_unlistable_child_are_root_errors() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        std::fs::create_dir_all(&workspace).expect("ws");
        let missing = root.path().join("missing-lib");
        let missing_err = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_read_root_unwalked(&missing)
            .expect_err("missing");
        match missing_err {
            super::KernelError::Root(text) => {
                assert!(text.contains(&missing.display().to_string()), "{text}");
            }
            other => panic!("missing root returned {other}"),
        }
        let file = root.path().join("not-a-dir");
        std::fs::write(&file, b"x").expect("file");
        let file_err = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_read_root_unwalked(&file)
            .expect_err("file");
        match file_err {
            super::KernelError::Root(text) => {
                assert!(text.contains(&file.display().to_string()), "{text}");
            }
            other => panic!("file root returned {other}"),
        }
        let lib = root.path().join("Lib");
        let blocked = lib.join("blocked");
        std::fs::create_dir_all(&blocked).expect("blocked");
        std::fs::write(blocked.join(".env"), b"SECRET=1\n").expect("env");
        let _hold = hold_directory_exclusive(&blocked);
        assert!(
            std::fs::read_dir(&blocked).is_err(),
            "fixture must hide the child"
        );
        let child_err = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_read_root_unwalked(&lib)
            .expect_err("unlistable");
        match child_err {
            super::KernelError::Root(text) => {
                assert!(text.contains(&blocked.display().to_string()), "{text}");
            }
            other => panic!("unlistable child returned {other}"),
        }
    }

    #[cfg(windows)]
    fn hold_directory_exclusive(dir: &Path) -> std::os::windows::io::OwnedHandle {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::io::FromRawHandle;
        type Handle = *mut core::ffi::c_void;
        const FILE_LIST_DIRECTORY: u32 = 1;
        const OPEN_EXISTING: u32 = 3;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        const INVALID: Handle = -1isize as Handle;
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
                0,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                std::ptr::null_mut(),
            )
        };
        assert!(handle != INVALID && !handle.is_null(), "exclusive open");
        unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(handle) }
    }

    #[cfg(windows)]
    #[test]
    fn unwalked_glob_cap_keeps_a_hardlink_sibling_and_a_long_directory_pages() {
        let root = tempfile::tempdir().expect("temp");
        let lib = root.path().join("Lib");
        let sub = lib.join("sub");
        std::fs::create_dir_all(&sub).expect("sub");
        let env = lib.join(".env");
        std::fs::write(&env, b"SECRET=1\n").expect("env");
        std::fs::hard_link(&env, lib.join("README")).expect("readme");
        std::fs::hard_link(&env, sub.join(".env")).expect("nested env");
        let capped = match crate::deny::unwalked_read_denies(
            &lib,
            &crate::deny::DenyPolicy::default(),
            &[],
            1,
        ) {
            Err(err) => err,
            Ok(_) => panic!("glob cap did not trip"),
        };
        match capped {
            crate::deny::UnwalkedWalkError::Cap { dir, rows } => {
                assert!(
                    dir == lib || dir.ends_with("sub") || dir.ends_with("Lib"),
                    "{}",
                    dir.display()
                );
                assert!(
                    rows.iter().any(|row| {
                        row.kind == DestDenyKind::HardlinkSibling
                            && row.relative.as_os_str() == "README"
                    }),
                    "sibling missing at the glob cap: {rows:?}"
                );
            }
            other => panic!("cap returned {other:?}"),
        }
        let wide = root.path().join("wide");
        std::fs::create_dir_all(&wide).expect("wide");
        for index in 0..900 {
            std::fs::write(wide.join(format!("f{index:04}.txt")), b"x").expect("file");
        }
        crate::deny::drop_unwalked_read_cache(&wide);
        crate::deny::reset_unwalked_directory_lists();
        crate::deny::unwalked_read_denies(&wide, &crate::deny::DenyPolicy::default(), &[], 65_536)
            .expect("page");
        assert!(
            crate::deny::unwalked_directory_lists() >= 6,
            "900 names fit in one page plus the confirm pair: {}",
            crate::deny::unwalked_directory_lists()
        );
    }

    /// A real interpreter `Lib` is tens of thousands of files. The grant
    /// still records secret names. It must not spend a minute reparsing
    /// deny globs for every file.
    #[cfg(windows)]
    #[test]
    fn unwalked_python_lib_on_path_stays_under_the_hang_guard() {
        let Some(lib) = python_lib_on_path() else {
            eprintln!("skip: python Lib is not on PATH");
            return;
        };
        let entries = count_tree_entries(&lib, 10_000);
        if entries < 10_000 {
            eprintln!("skip: python Lib has {entries} entries");
            return;
        }
        let root = tempfile::tempdir().expect("tempdir");
        let workspace = root.path().join("ws");
        std::fs::create_dir_all(&workspace).expect("ws");
        crate::deny::drop_unwalked_read_cache(&lib);
        crate::deny::pin_unwalked_read_cache(&lib);
        crate::deny::reset_unwalked_directory_lists();
        let _unpin = UnpinCache(&lib);
        let base = process_jail(&workspace, std::iter::empty::<&Path>()).expect("jail");
        let started = std::time::Instant::now();
        let policy = base.with_read_root_unwalked(&lib).expect("unwalked");
        let cold_lists = crate::deny::unwalked_directory_lists();
        let took = started.elapsed();
        assert!(
            policy
                .grants()
                .iter()
                .any(|grant| { grant.access == KernelAccess::Read && grant.path.ends_with("Lib") }),
            "Lib must be a read grant"
        );
        if lib_has_certificate(&lib) {
            assert!(
                policy.dest_denies().iter().any(|deny| {
                    deny.path
                        .file_name()
                        .is_some_and(|name| name.eq_ignore_ascii_case("cacert.pem"))
                }),
                "cacert.pem must stay denied"
            );
        }
        let dirs = count_tree_directories(&lib);
        assert!(
            cold_lists >= dirs,
            "cold call listed {cold_lists} times for {dirs} directories"
        );
        // A small directory is four queries: the name page, STATUS_NO_MORE_FILES,
        // then that pair again to confirm the page did not grow.
        assert!(
            cold_lists
                < dirs
                    .saturating_mul(4)
                    .saturating_add(dirs / 2)
                    .saturating_add(64),
            "cold call listed {cold_lists} times for {dirs} directories"
        );
        assert!(
            took < std::time::Duration::from_secs(2),
            "name scan of {} took {took:?}",
            lib.display()
        );
        crate::deny::reset_unwalked_directory_lists();
        process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_read_root_unwalked(&lib)
            .expect("cached");
        assert_eq!(crate::deny::unwalked_directory_lists(), 0);
    }

    #[cfg(windows)]
    fn python_lib_on_path() -> Option<std::path::PathBuf> {
        let path = std::env::var_os("PATH")?;
        for dir in std::env::split_paths(&path) {
            if dir.components().any(|component| {
                matches!(
                    component,
                    std::path::Component::Normal(part) if part.eq_ignore_ascii_case("WindowsApps")
                )
            }) {
                continue;
            }
            let exe = dir.join("python.exe");
            if !exe.is_file() {
                continue;
            }
            let lib = dir.join("Lib");
            if lib.is_dir() {
                return Some(lib);
            }
        }
        None
    }

    #[cfg(windows)]
    fn count_tree_directories(dir: &Path) -> usize {
        let mut count = 0usize;
        let mut stack = vec![dir.to_path_buf()];
        while let Some(current) = stack.pop() {
            count += 1;
            let Ok(read) = std::fs::read_dir(&current) else {
                continue;
            };
            for entry in read.flatten() {
                let Ok(kind) = entry.file_type() else {
                    continue;
                };
                if kind.is_dir() && !kind.is_symlink() {
                    stack.push(entry.path());
                }
            }
        }
        count
    }

    #[cfg(windows)]
    fn count_tree_entries(dir: &Path, floor: usize) -> usize {
        let mut count = 0usize;
        let mut stack = vec![dir.to_path_buf()];
        while let Some(current) = stack.pop() {
            let Ok(read) = std::fs::read_dir(&current) else {
                continue;
            };
            for entry in read.flatten() {
                count += 1;
                if count >= floor {
                    return count;
                }
                let Ok(kind) = entry.file_type() else {
                    continue;
                };
                if kind.is_dir() && !kind.is_symlink() {
                    stack.push(entry.path());
                }
            }
        }
        count
    }

    #[cfg(windows)]
    fn lib_has_certificate(lib: &Path) -> bool {
        for rel in [
            "site-packages/pip/_vendor/certifi/cacert.pem",
            "site-packages/certifi/cacert.pem",
        ] {
            if lib.join(rel).is_file() {
                return true;
            }
        }
        false
    }

    #[cfg(windows)]
    struct RestoreHome(Option<std::ffi::OsString>);

    #[cfg(windows)]
    impl Drop for RestoreHome {
        fn drop(&mut self) {
            match self.0.take() {
                Some(value) => unsafe { std::env::set_var("HOME", value) },
                None => unsafe { std::env::remove_var("HOME") },
            }
        }
    }

    #[cfg(windows)]
    fn denied_unwalked_child(path: &Path) -> Option<std::io::Error> {
        if path.file_name().is_some_and(|name| name == "gone") {
            Some(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "gone",
            ))
        } else {
            None
        }
    }

    #[cfg(windows)]
    struct ClearUnwalkedOpen;

    #[cfg(windows)]
    impl Drop for ClearUnwalkedOpen {
        fn drop(&mut self) {
            crate::deny::set_unwalked_open_error(None);
        }
    }

    #[cfg(windows)]
    #[test]
    fn unwalked_permission_denied_child_fails_the_grant() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let lib = root.path().join("Lib");
        let gone = lib.join("gone");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&gone).expect("gone");
        std::fs::write(lib.join(".env"), b"SECRET=1\n").expect("env");
        crate::deny::set_unwalked_open_error(Some(denied_unwalked_child));
        let _clear = ClearUnwalkedOpen;
        let err = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_read_root_unwalked(&lib)
            .expect_err("permission denied child was admitted");
        match err {
            super::KernelError::Root(text) => {
                assert!(
                    text.contains(&gone.display().to_string()),
                    "permission denied child was admitted: {text}"
                );
            }
            other => panic!("permission denied child was admitted: {other}"),
        }
    }

    #[cfg(windows)]
    #[test]
    fn unwalked_user_profile_is_refused_before_the_walk() {
        let root = tempfile::tempdir().expect("temp");
        let home = tempfile::tempdir().expect("home");
        let workspace = root.path().join("ws");
        std::fs::create_dir_all(&workspace).expect("ws");
        let note = workspace.join("note.txt");
        std::fs::write(&note, b"n").expect("note");
        let previous = std::env::var_os("HOME");
        unsafe { std::env::set_var("HOME", home.path()) };
        let _home = RestoreHome(previous);
        let profile = PathBuf::from(std::env::var_os("USERPROFILE").expect("USERPROFILE"));
        crate::deny::reset_unwalked_directory_lists();
        let err = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_read_root_unwalked(&profile)
            .expect_err("profile walk listed a child");
        assert!(
            matches!(err, super::KernelError::Home(_)),
            "profile was admitted for a stamp: {err}"
        );
        assert!(err.to_string().contains("refused home directory"), "{err}");
        assert_eq!(
            crate::deny::unwalked_directory_lists(),
            0,
            "profile walk listed a child"
        );
        let child = profile.join(format!("workpen-unwalked-child-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&child);
        std::fs::create_dir(&child).expect("profile child");
        struct RemoveChild(PathBuf);
        impl Drop for RemoveChild {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _child = RemoveChild(child.clone());
        process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_read_root_unwalked(&child)
            .expect("a profile subdirectory was refused as the profile");
        unsafe { std::env::set_var("HOME", &profile) };
        crate::deny::reset_unwalked_directory_lists();
        let again = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_read_root_unwalked(&profile)
            .expect_err("profile walk listed a child");
        assert!(
            matches!(again, super::KernelError::Home(_)),
            "profile was admitted for a stamp: {again}"
        );
        assert!(
            again.to_string().contains("refused home directory"),
            "{again}"
        );
        assert_eq!(
            crate::deny::unwalked_directory_lists(),
            0,
            "profile walk listed a child"
        );
        let denied = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_deny(&note)
            .expect("write-deny is unchanged");
        assert_eq!(denied.write_denies().len(), 1, "write-deny is unchanged");
    }
}

#[cfg(all(test, windows))]
mod replace_existing_tests {
    use super::process_jail;
    use std::path::Path;

    fn git_fixture(root: &Path) -> std::path::PathBuf {
        let git = root.join("repo");
        std::fs::create_dir_all(git.join("refs").join("heads")).expect("refs");
        std::fs::create_dir_all(git.join("objects").join("ab")).expect("objects");
        std::fs::create_dir_all(git.join("hooks")).expect("hooks");
        std::fs::write(git.join("HEAD"), b"ref: refs/heads/main\n").expect("HEAD");
        std::fs::write(git.join("refs").join("heads").join("main"), b"abc\n").expect("main");
        let tail = "a".repeat(38);
        std::fs::write(git.join("objects").join("ab").join(&tail), b"blob").expect("object");
        std::fs::write(git.join("hooks").join("pre-commit"), b"#!/bin/sh\n").expect("hook");
        std::fs::write(git.join("config"), b"keep\n").expect("config");
        git
    }

    #[test]
    fn replace_existing_paths_keep_launch_files_and_skip_write_denies() {
        let root = tempfile::tempdir().expect("tempdir");
        let git = git_fixture(root.path());
        let policy = process_jail(&git, std::iter::empty::<&Path>())
            .expect("jail")
            .with_replace_existing(&git, false)
            .expect("head")
            .with_replace_existing(&git.join("refs"), true)
            .expect("refs")
            .with_write_deny(&git.join("hooks"))
            .expect("hooks")
            .with_write_deny(&git.join("config"))
            .expect("config");
        let files = policy.replace_readwrite_files().expect("snapshot");
        assert!(files.iter().any(|path| path.ends_with("HEAD")), "{files:?}");
        assert!(files.iter().any(|path| path.ends_with("main")), "{files:?}");
        assert!(
            files
                .iter()
                .all(|path| !path.components().any(|part| part.as_os_str() == "objects")),
            "{files:?}"
        );
        assert!(
            files
                .iter()
                .all(|path| !path.components().any(|part| part.as_os_str() == "hooks")),
            "{files:?}"
        );
        assert!(
            files
                .iter()
                .all(|path| path.file_name().is_none_or(|name| name != "config")),
            "{files:?}"
        );
        assert!(
            policy
                .write_denies()
                .iter()
                .any(|path| path.ends_with("hooks"))
        );
    }

    #[test]
    fn replace_existing_rejects_a_dotdot_escape() {
        let root = tempfile::tempdir().expect("tempdir");
        let workspace = root.path().join("ws");
        let outside = root.path().join("outside");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&outside).expect("outside");
        let escaped = workspace.join("..").join("outside");
        let err = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_replace_existing(&escaped, false)
            .expect_err("escape");
        assert!(err.to_string().contains("read-write"), "{err}");
    }

    #[test]
    fn replace_existing_refuses_a_read_root() {
        let root = tempfile::tempdir().expect("tempdir");
        let workspace = root.path().join("ws");
        let tool = root.path().join("tool");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&tool).expect("tool");
        let err = process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_read_root(&tool)
            .expect("read")
            .with_replace_existing(&tool, false)
            .expect_err("read root");
        assert!(err.to_string().contains("read-write"), "{err}");
    }

    #[test]
    fn read_only_drops_replace_paths() {
        let root = tempfile::tempdir().expect("tempdir");
        let git = git_fixture(root.path());
        let cleared = process_jail(&git, std::iter::empty::<&Path>())
            .expect("jail")
            .with_replace_existing(&git, false)
            .expect("replace")
            .read_only();
        assert!(cleared.replace_readwrite_files().expect("empty").is_empty());
        let err = process_jail(&git, std::iter::empty::<&Path>())
            .expect("jail")
            .read_only()
            .with_replace_existing(&git, false)
            .expect_err("already read");
        assert!(err.to_string().contains("read-write"), "{err}");
    }

    #[test]
    fn replace_existing_over_1024_files_is_not_apply() {
        let root = tempfile::tempdir().expect("tempdir");
        let dir = root.path().join("wide");
        std::fs::create_dir_all(&dir).expect("dir");
        for index in 0..1025 {
            std::fs::write(dir.join(format!("f{index}")), b"x").expect("file");
        }
        let got = process_jail(&dir, std::iter::empty::<&Path>())
            .expect("jail")
            .with_replace_existing(&dir, false)
            .expect("replace")
            .replace_readwrite_files();
        if let Err(err) = &got {
            assert!(
                !err.to_string().contains("1024"),
                "the cap must not refuse the snapshot: {err}"
            );
        }
        let files = got.expect("uncapped");
        assert_eq!(files.len(), 1025);
    }
}

#[cfg(test)]
mod grant_object_matrix {
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};

    static ORDINARY_STAT_HIT: AtomicBool = AtomicBool::new(false);

    fn ordinary_name_missing(path: &Path) -> Option<std::io::Error> {
        if path.file_name().is_some_and(|name| name == "readme.txt") {
            ORDINARY_STAT_HIT.store(true, Ordering::SeqCst);
            Some(std::io::Error::new(std::io::ErrorKind::NotFound, "readme"))
        } else {
            None
        }
    }

    #[cfg(windows)]
    fn is_hide_env(relative: &Path) -> bool {
        let text = relative.as_os_str();
        text == std::ffi::OsStr::new(r"hide\.env") || text == std::ffi::OsStr::new("hide/.env")
    }

    struct GrantRow {
        name: &'static str,
        deny_scan: &'static str,
        token_stamp: &'static str,
        write_deny: &'static str,
        /// (path relative to this crate, existing test or walk function).
        locks: &'static [(&'static str, &'static str)],
    }

    fn rows() -> &'static [GrantRow] {
        &[
            GrantRow {
                name: "missing-child-directory",
                deny_scan: "A capable child whose open returns NotFound is skipped, and that generation is not cached.",
                token_stamp: "A listed child directory that is missing writes no file allow in that root, and the hold is not cached.",
                write_deny: "A missing path is skipped. No deny ACE is written for it, and the path is not created.",
                locks: &[
                    (
                        "src/deny.rs",
                        "unwalked_read_prefixed_not_found_still_skips_and_keeps_listed_ids",
                    ),
                    (
                        "src/wrap/windows.rs",
                        "token_unwalked_vanished_child_grants_no_file_in_the_root",
                    ),
                    (
                        "tests/windows_jail.rs",
                        "a_file_write_deny_survives_delete_child",
                    ),
                    (
                        "src/wrap/mod.rs",
                        "write_deny_plan_skips_missing_and_does_not_use_an_empty_hide",
                    ),
                ],
            },
            GrantRow {
                name: "existing-subdirectory",
                deny_scan: "A real subdirectory is walked. A secret file inside it is dest-denied.",
                token_stamp: "A real subdirectory outside a read-write root is opened, and an ordinary file there can receive a file allow. Inside a read-write root, grant_package_read returns Ok and does not stamp. A read-write grant whose final path does not resolve is skipped, and an outside directory is still stamped. The unwalked directory's own unresolved final path is the only None, and that error does not say inside a read-write grant.",
                write_deny: "The existing subdirectory gets its own deny ACE, not only the top directory.",
                locks: &[
                    (
                        "src/wrap/windows.rs",
                        "write_deny_blocks_a_new_file_under_an_existing_subdirectory",
                    ),
                    (
                        "src/wrap/windows.rs",
                        "token_unwalked_parent_drop_keeps_a_nested_unwalked_root",
                    ),
                    (
                        "src/wrap/windows.rs",
                        "token_unwalked_child_of_workspace_is_not_stamped",
                    ),
                    (
                        "src/wrap/windows.rs",
                        "unwalked_inside_check_skips_a_grant_that_does_not_open",
                    ),
                ],
            },
            GrantRow {
                name: "symlink-hops",
                deny_scan: "A directory symlink is not followed onto the target.",
                token_stamp: "A live symlink is not granted a file allow. Secret file ids may be recorded without that allow.",
                write_deny: "Windows denies the link name and leaves an outside target's attributes unchanged. A file target still receives a deny ACE. A directory reparse outside the denied tree is covered and not walked. Linux one hop self-binds the target inode and pins the link. Linux two hops self-bind the final inode and pin the first link, so the middle hop is not left writable. That child proof is Linux-only.",
                locks: &[
                    (
                        "tests/nono_corpus.rs",
                        "dest_deny_walk_skips_directory_symlink",
                    ),
                    (
                        "src/wrap/windows.rs",
                        "token_unwalked_live_env_symlink_is_not_granted",
                    ),
                    (
                        "src/wrap/windows.rs",
                        "write_deny_file_symlink_leaves_the_target_attributes",
                    ),
                    (
                        "src/wrap/windows.rs",
                        "write_deny_reparse_child_still_starts",
                    ),
                    (
                        "src/wrap/mod.rs",
                        "write_deny_plan_skips_missing_and_does_not_use_an_empty_hide",
                    ),
                    (
                        "src/wrap/mod.rs",
                        "write_deny_second_symlink_hop_pins_the_link_and_starts",
                    ),
                ],
            },
            GrantRow {
                name: "hardlink-past-walk-cap",
                deny_scan: "When ordinary files pass the entry cap, the hardlink sibling of .env is still dest-denied.",
                token_stamp: "Token stamp does not use the dest-deny entry cap. A hardlink of a deny-glob name still gets no file allow.",
                write_deny: "The write-deny budget refuses to start the child. It does not drop a sibling to stay under the dest-deny cap.",
                locks: &[
                    (
                        "src/wrap/mod.rs",
                        "hardlink_sibling_past_the_walk_cap_is_denied",
                    ),
                    (
                        "src/wrap/windows.rs",
                        "token_unwalked_vanished_secret_file_grants_no_file",
                    ),
                    (
                        "src/wrap/windows.rs",
                        "write_deny_directory_budget_does_not_start_the_child",
                    ),
                ],
            },
            GrantRow {
                name: "missing-deny-glob-name",
                deny_scan: "A deny-glob name that was never listed is not a dest-deny row. A listed name whose stat is NotFound is still recorded.",
                token_stamp: "A listed deny-glob name that is missing blocks every file allow in that root, and the hold is not cached.",
                write_deny: "No ACE is written for a deny-glob name that is not on disk.",
                locks: &[(
                    "src/wrap/windows.rs",
                    "token_unwalked_vanished_secret_file_grants_no_file",
                )],
            },
            GrantRow {
                name: "missing-ordinary-file",
                deny_scan: "A missing ordinary file is not a dest-deny, and the walk does not fail closed for it.",
                token_stamp: "A listed ordinary file that is missing is skipped. Other files in that root are still granted, and the hold is not cached.",
                write_deny: "A missing ordinary file is skipped. No ACE is written for it.",
                locks: &[(
                    "src/wrap/windows.rs",
                    "token_unwalked_vanished_ordinary_file_still_grants_plain",
                )],
            },
            GrantRow {
                name: "relative-trailing-dot-or-space",
                deny_scan: "On Windows, a relative name ending in a dot or a space is not capable, so the deny scan does not open it.",
                token_stamp: "On Windows, the token stamp open uses that same relative name and does not open it.",
                write_deny: "Admit refuses an incapable relative name and does not store the stripped path. A capable absolute name that needs a verbatim prefix is stored without stripping.",
                locks: &[
                    (
                        "src/deny.rs",
                        "directory_open_name_rejects_relative_trailing_dot_or_space",
                    ),
                    (
                        "src/wrap/windows.rs",
                        "write_deny_refuses_relative_trailing_dot_or_space",
                    ),
                ],
            },
            GrantRow {
                name: "unwalked-user-profile",
                deny_scan: "An unwalked read of the user profile returns KernelError::Home before any child open.",
                token_stamp: "The profile is not on the policy, so grant_package_read is not asked to stamp it. A policy that pushed the profile only through the test helper still refuses the stamp.",
                write_deny: "The profile is not admitted as an unwalked read. Write-deny is unchanged.",
                locks: &[
                    (
                        "src/wrap/mod.rs",
                        "unwalked_user_profile_is_refused_before_the_walk",
                    ),
                    (
                        "src/wrap/windows.rs",
                        "token_unwalked_profile_is_not_stamped",
                    ),
                ],
            },
        ]
    }

    fn crate_source(relative: &str) -> String {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
        std::fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("read {}: {err}", path.display()))
    }

    fn require_fn(relative: &str, name: &str) {
        let text = crate_source(relative);
        let needle = format!("fn {name}(");
        assert!(text.contains(&needle), "{relative} is missing {needle}");
    }

    fn require_expect(relative: &str, name: &str, expect: &str) {
        let text = crate_source(relative);
        let body = function_body(&text, name);
        assert!(body.contains(expect), "{name} lost its expect {expect:?}");
    }

    fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
        let at = text
            .find(start)
            .unwrap_or_else(|| panic!("missing start {start:?}"));
        let rest = &text[at..];
        let end_at = rest
            .find(end)
            .unwrap_or_else(|| panic!("missing end {end:?} after {start:?}"));
        &rest[..end_at]
    }

    fn function_body<'a>(text: &'a str, name: &str) -> &'a str {
        let needle = format!("fn {name}(");
        let start = text
            .find(&needle)
            .unwrap_or_else(|| panic!("missing {needle}"));
        let line_start = text[..start]
            .rfind('\n')
            .map(|index| index + 1)
            .unwrap_or(0);
        let indent = " ".repeat(start - line_start);
        let rest = &text[start + needle.len()..];
        let marker = format!("\n{indent}fn ");
        let next = rest.find(&marker).unwrap_or(rest.len());
        &text[start..start + needle.len() + next]
    }

    #[test]
    fn grant_object_matrix_covers_every_column() {
        let required = [
            "missing-child-directory",
            "existing-subdirectory",
            "symlink-hops",
            "hardlink-past-walk-cap",
            "missing-deny-glob-name",
            "missing-ordinary-file",
            "relative-trailing-dot-or-space",
            "unwalked-user-profile",
        ];
        let table = rows();
        assert_eq!(
            table.len(),
            required.len(),
            "a grant row was added or dropped"
        );
        for name in required {
            let row = table
                .iter()
                .find(|row| row.name == name)
                .unwrap_or_else(|| panic!("grant matrix is missing {name}"));
            assert!(!row.deny_scan.is_empty(), "{name} deny scan is blank");
            assert!(!row.token_stamp.is_empty(), "{name} token stamp is blank");
            assert!(!row.write_deny.is_empty(), "{name} write-deny is blank");
            assert!(!row.locks.is_empty(), "{name} names no lock");
            for (file, func) in row.locks {
                require_fn(file, func);
            }
        }

        let mut proved: Vec<(&str, &str)> = Vec::new();
        let deny_src = crate_source("src/deny.rs");
        let windows = crate_source("src/wrap/windows.rs");
        let wrap_src = crate_source("src/wrap/mod.rs");

        let visit = function_body(&deny_src, "visit");
        let not_found = between(
            visit,
            "ErrorKind::NotFound =>",
            "Err(err) => return Err(io_at",
        );
        assert!(
            not_found.contains("A vanished child is not a full generation"),
            "the NotFound arm no longer skips a vanished child"
        );
        assert!(
            not_found.contains("state.publish = false"),
            "the NotFound arm still publishes the generation"
        );
        require_expect(
            "src/deny.rs",
            "unwalked_read_prefixed_not_found_still_skips_and_keeps_listed_ids",
            "a published skip hid the child",
        );
        let walk_body = function_body(&wrap_src, "walk_dest_denies");
        assert!(
            walk_body.contains("missing: MissingDir::Skip"),
            "the parent recurse no longer selects Skip for a child directory"
        );
        proved.push(("missing-child-directory", "deny_scan"));

        require_expect(
            "src/wrap/windows.rs",
            "token_unwalked_vanished_child_grants_no_file_in_the_root",
            r"a vanished child still granted kept\\plain.txt",
        );
        proved.push(("missing-child-directory", "token_stamp"));

        let tree = function_body(&windows, "write_deny_tree");
        let meta_arm = between(tree, "symlink_metadata(path)", "path_is_reparse");
        assert!(
            meta_arm.contains("ErrorKind::NotFound") && meta_arm.contains("return Ok(())"),
            "symlink_metadata NotFound no longer skips the missing path"
        );
        assert!(
            !tree.contains("directory_open_name"),
            "write_deny_tree must not open through directory_open_name"
        );
        require_expect(
            "src/wrap/mod.rs",
            "write_deny_plan_skips_missing_and_does_not_use_an_empty_hide",
            "WriteDenyPlan::SkipMissing",
        );
        proved.push(("missing-child-directory", "write_deny"));
        proved.push(("missing-deny-glob-name", "write_deny"));
        proved.push(("missing-ordinary-file", "write_deny"));

        let listed_missing = between(
            walk_body,
            "deleting `.env` cannot drop it",
            "Err(err) => return Err(dest_deny_walk_io",
        );
        assert!(
            listed_missing.contains("dest_deny_at_root")
                && listed_missing.contains("record_dest_deny"),
            "a listed deny-glob name whose stat is NotFound is no longer recorded"
        );
        proved.push(("missing-deny-glob-name", "deny_scan"));

        let stamp_child = function_body(&windows, "stamp_child");
        let missing_arm = between(
            stamp_child,
            "Err(StampMeta::Missing)",
            "Err(StampMeta::Fail",
        );
        let else_at = missing_arm
            .find("} else {")
            .expect("StampMeta::Missing needs an else");
        let secret_arm = &missing_arm[..else_at];
        let ordinary_arm = &missing_arm[else_at..];
        assert!(
            secret_arm.contains("stamp_secret_path") && secret_arm.contains("note_vanished_child"),
            "a missing deny-glob name must block file allows"
        );
        assert!(
            !secret_arm.contains("walk.publish = false"),
            "the secret arm must go through note_vanished_child, not a bare publish flag"
        );
        assert!(
            ordinary_arm.contains("walk.publish = false")
                && !ordinary_arm.contains("note_vanished_child"),
            "a missing ordinary file must not block every file allow"
        );
        require_expect(
            "src/wrap/windows.rs",
            "token_unwalked_vanished_secret_file_grants_no_file",
            "a vanished secret name still granted plain.txt",
        );
        proved.push(("missing-deny-glob-name", "token_stamp"));
        require_expect(
            "src/wrap/windows.rs",
            "token_unwalked_vanished_ordinary_file_still_grants_plain",
            "an ordinary missing file blocked plain.txt",
        );
        proved.push(("missing-ordinary-file", "token_stamp"));

        require_expect(
            "src/wrap/windows.rs",
            "token_unwalked_parent_drop_keeps_a_nested_unwalked_root",
            "nested note.txt in LibExtra was not granted",
        );
        require_expect(
            "src/wrap/windows.rs",
            "token_unwalked_child_of_workspace_is_not_stamped",
            "interior unwalked read must not stamp",
        );
        require_expect(
            "src/wrap/windows.rs",
            "token_unwalked_child_of_workspace_is_not_stamped",
            "interior file gained FILE_READ_EXECUTE",
        );
        require_expect(
            "src/wrap/windows.rs",
            "token_unwalked_child_of_workspace_is_not_stamped",
            "dest deny was dropped after the stamp skip",
        );
        require_expect(
            "src/wrap/windows.rs",
            "unwalked_inside_check_skips_a_grant_that_does_not_open",
            "sibling lib was not stamped after a grant that does not open",
        );
        require_expect(
            "src/wrap/windows.rs",
            "unwalked_inside_check_skips_a_grant_that_does_not_open",
            "unresolved unwalked directory was called inside a read-write grant",
        );
        proved.push(("existing-subdirectory", "token_stamp"));
        require_expect(
            "tests/windows_jail.rs",
            "a_file_write_deny_survives_delete_child",
            "token jail",
        );
        require_expect(
            "tests/windows_jail.rs",
            "file_write_deny_survives_delete_child",
            "with_write_deny must not create a missing path",
        );
        require_expect(
            "tests/windows_jail.rs",
            "file_write_deny_survives_delete_child",
            "the child must not create the missing path",
        );
        require_expect(
            "src/wrap/windows.rs",
            "write_deny_blocks_a_new_file_under_an_existing_subdirectory",
            "an existing subdirectory needs its own deny ACE",
        );
        proved.push(("existing-subdirectory", "write_deny"));

        require_expect(
            "tests/nono_corpus.rs",
            "dest_deny_walk_skips_directory_symlink",
            "must not follow dir symlink to outside dest-deny",
        );
        proved.push(("symlink-hops", "deny_scan"));
        require_expect(
            "src/wrap/windows.rs",
            "token_unwalked_live_env_symlink_is_not_granted",
            "symlink .env was granted",
        );
        proved.push(("symlink-hops", "token_stamp"));
        require_expect(
            "src/wrap/windows.rs",
            "write_deny_file_symlink_leaves_the_target_attributes",
            "the target attributes must stay unchanged while the link is denied",
        );
        require_expect(
            "src/wrap/windows.rs",
            "write_deny_reparse_child_still_starts",
            "a directory reparse inside the denied tree stamps that file",
        );
        require_expect(
            "src/wrap/mod.rs",
            "write_deny_second_symlink_hop_pins_the_link_and_starts",
            "the denied name must still point at the next hop",
        );
        proved.push(("symlink-hops", "write_deny"));

        require_expect(
            "src/wrap/mod.rs",
            "hardlink_sibling_past_the_walk_cap_is_denied",
            "hardlink notes.txt must be denied past the cap",
        );
        for name in ["stamp_level", "stamp_child", "stamp_unwalked"] {
            let body = function_body(&windows, name);
            assert!(
                !body.contains("DEST_DENY_WALK_LIMIT"),
                "{name} uses the dest-deny entry cap"
            );
        }
        proved.push(("hardlink-past-walk-cap", "token_stamp"));
        require_expect(
            "src/wrap/windows.rs",
            "write_deny_directory_budget_does_not_start_the_child",
            "a budget failure must not start the child",
        );
        proved.push(("hardlink-past-walk-cap", "write_deny"));

        require_expect(
            "src/deny.rs",
            "directory_open_name_rejects_relative_trailing_dot_or_space",
            r"Lib\\d. was capable",
        );
        require_expect(
            "src/wrap/windows.rs",
            "token_unwalked_mixed_root_does_not_stamp_the_stripped_directory",
            r"anchor\\d\\plain.txt was stamped",
        );

        let dir = tempfile::tempdir().expect("temp");
        let policy = crate::DenyPolicy::default();
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).expect("sub");
        let nested = sub.join(".env");
        std::fs::write(&nested, b"SECRET=1\n").expect("nested");
        let found = super::collect_workspace_dest_denies(dir.path(), &policy).expect("walk");
        assert!(
            found.iter().any(|deny| deny.path == nested),
            "existing subdirectory was not dest-denied: {found:?}"
        );
        proved.push(("existing-subdirectory", "deny_scan"));

        let plain = tempfile::tempdir().expect("plain");
        let readme = plain.path().join("readme.txt");
        std::fs::write(&readme, b"ok").expect("readme");
        ORDINARY_STAT_HIT.store(false, Ordering::SeqCst);
        super::set_dest_walk_stat_error(Some(ordinary_name_missing));
        struct ClearStat;
        impl Drop for ClearStat {
            fn drop(&mut self) {
                super::set_dest_walk_stat_error(None);
            }
        }
        let _clear_stat = ClearStat;
        let ordinary = super::collect_workspace_dest_denies(plain.path(), &policy)
            .expect("a listed ordinary name whose stat is NotFound must not fail the walk");
        assert!(
            ORDINARY_STAT_HIT.load(Ordering::SeqCst),
            "the walk did not stat the listed ordinary name"
        );
        assert!(
            ordinary.iter().all(|deny| deny.path != readme),
            "a missing ordinary name was dest-denied: {ordinary:?}"
        );
        drop(_clear_stat);
        proved.push(("missing-ordinary-file", "deny_scan"));

        let capped = tempfile::tempdir().expect("temp");
        let env = capped.path().join(".env");
        std::fs::write(&env, b"SECRET=1\n").expect(".env");
        let notes = capped.path().join("notes.txt");
        std::fs::hard_link(&env, &notes).expect("hardlink");
        for index in 0..5 {
            std::fs::write(capped.path().join(format!("plain-{index}.txt")), b"ok").expect("plain");
        }
        let over =
            super::collect_workspace_dest_denies_limited(capped.path(), &policy, 2).expect("cap");
        assert!(
            over.iter().any(|deny| deny.path == env),
            ".env past the cap: {over:?}"
        );
        assert!(
            over.iter().any(|deny| deny.path == notes),
            "hardlink sibling past the cap: {over:?}"
        );
        proved.push(("hardlink-past-walk-cap", "deny_scan"));

        #[cfg(windows)]
        {
            let dotted = crate::deny::directory_open_name(Path::new(r"Lib\d."));
            assert!(!dotted.capable, "deny scan opened a relative trailing dot");
            let spaced = crate::deny::directory_open_name(Path::new("notes "));
            assert!(
                !spaced.capable,
                "deny scan opened a relative trailing space"
            );
            assert!(
                super::windows::stamp_open_refuses(Path::new(r"Lib\d.")),
                "token stamp opened a relative trailing dot"
            );
            assert!(
                super::windows::stamp_open_refuses(Path::new("notes ")),
                "token stamp opened a relative trailing space"
            );

            let parent_dir = tempfile::tempdir().expect("parent");
            let parent = parent_dir.path().join("parent");
            let hide = parent.join("hide");
            std::fs::create_dir_all(&hide).expect("hide");
            std::fs::write(hide.join(".env"), b"SECRET=1\n").expect("nested");
            std::fs::write(parent.join(".env"), b"SECRET=1\n").expect("env");
            fn hide_missing(path: &Path) -> Option<std::io::Error> {
                if path.file_name().is_some_and(|name| name == "hide") {
                    Some(std::io::Error::new(std::io::ErrorKind::NotFound, "hide"))
                } else {
                    None
                }
            }
            struct ClearOpen;
            impl Drop for ClearOpen {
                fn drop(&mut self) {
                    crate::deny::set_unwalked_open_error(None);
                }
            }
            crate::deny::set_unwalked_open_error(Some(hide_missing));
            let _clear = ClearOpen;
            let first = crate::deny::unwalked_read_denies(&parent, &policy, &[], 64).expect("skip");
            assert!(
                first
                    .rows
                    .iter()
                    .any(|row| row.relative == Path::new(".env")),
                "parent listing lost .env: {:?}",
                first.rows
            );
            assert!(
                first.rows.iter().all(|row| !is_hide_env(&row.relative)),
                "first list recorded hide/.env: {:?}",
                first.rows
            );
            crate::deny::set_unwalked_open_error(None);
            crate::deny::reset_unwalked_directory_lists();
            let second =
                crate::deny::unwalked_read_denies(&parent, &policy, &[], 64).expect("second");
            assert!(
                crate::deny::unwalked_directory_lists() > 0,
                "a published skip hid the child"
            );
            assert!(
                second.rows.iter().any(|row| is_hide_env(&row.relative)),
                "second list missed hide/.env: {:?}",
                second.rows
            );
        }
        proved.push(("relative-trailing-dot-or-space", "deny_scan"));
        proved.push(("relative-trailing-dot-or-space", "token_stamp"));
        require_expect(
            "src/wrap/windows.rs",
            "write_deny_refuses_relative_trailing_dot_or_space",
            "stripped path was stored for keep.txt.",
        );
        require_expect(
            "src/wrap/windows.rs",
            "write_deny_refuses_relative_trailing_dot_or_space",
            "stripped path was stored for keep.txt ",
        );
        require_expect(
            "src/wrap/windows.rs",
            "write_deny_refuses_relative_trailing_dot_or_space",
            "stored the stripped dot name",
        );
        require_expect(
            "src/wrap/windows.rs",
            "write_deny_refuses_relative_trailing_dot_or_space",
            "stored the stripped space name",
        );
        proved.push(("relative-trailing-dot-or-space", "write_deny"));
        require_expect(
            "src/wrap/mod.rs",
            "unwalked_user_profile_is_refused_before_the_walk",
            "profile walk listed a child",
        );
        proved.push(("unwalked-user-profile", "deny_scan"));
        require_expect(
            "src/wrap/mod.rs",
            "unwalked_user_profile_is_refused_before_the_walk",
            "profile was admitted for a stamp",
        );
        require_expect(
            "src/wrap/windows.rs",
            "token_unwalked_profile_is_not_stamped",
            "user profile",
        );
        proved.push(("unwalked-user-profile", "token_stamp"));
        require_expect(
            "src/wrap/mod.rs",
            "unwalked_user_profile_is_refused_before_the_walk",
            "write-deny is unchanged",
        );
        proved.push(("unwalked-user-profile", "write_deny"));

        for name in required {
            for column in ["deny_scan", "token_stamp", "write_deny"] {
                assert!(
                    proved.contains(&(name, column)),
                    "{name} {column} has no lock and no live assert"
                );
            }
        }
    }
}
