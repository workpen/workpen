//! MXC and WSLC child dispatch.
//!
//! Windows release builds compile this with feature `mxc` and link
//! `mxc-sdk` 1.2.0. Unit tests also compile it off Windows. Those
//! builds do not link the SDK. These functions do not spawn the token
//! jail and do not write an ACL journal.

#[cfg(test)]
use std::cell::Cell;
#[cfg(test)]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// `run_mxc` detail when the SDK is not linked.
#[cfg(not(windows))]
pub const MXC_SDK_MISSING: &str = "mxc sdk is not linked";
/// `run_wslc` detail when the SDK is not linked.
#[cfg(not(windows))]
pub const WSLC_SDK_MISSING: &str = "wslc sdk is not linked";

#[cfg(test)]
thread_local! {
    static THREAD_TOKEN: Cell<u64> = const { Cell::new(0) };
}

/// 0 means no test hook. Otherwise the thread that stored [`HOOK_VALUE`].
/// Not a `OnceLock`: that thread can store true, then false.
#[cfg(test)]
static HOOK_OWNER: AtomicU64 = AtomicU64::new(0);
#[cfg(test)]
static HOOK_VALUE: AtomicBool = AtomicBool::new(false);

#[cfg(test)]
fn thread_token() -> u64 {
    THREAD_TOKEN.with(|token| {
        let current = token.get();
        if current != 0 {
            current
        } else {
            static NEXT: AtomicU64 = AtomicU64::new(1);
            let assigned = NEXT.fetch_add(1, Ordering::Relaxed);
            token.set(assigned);
            assigned
        }
    })
}

/// Force the probe on this thread. `None` clears it.
///
/// Other threads keep the real probe. The stored answer is not frozen.
#[cfg(test)]
pub(crate) fn set_probe_hook(available: Option<bool>) {
    match available {
        Some(value) => {
            HOOK_VALUE.store(value, Ordering::SeqCst);
            HOOK_OWNER.store(thread_token(), Ordering::SeqCst);
        }
        None => {
            if HOOK_OWNER.load(Ordering::SeqCst) == thread_token() {
                HOOK_OWNER.store(0, Ordering::SeqCst);
            }
        }
    }
}

/// Whether a process container can jail a child.
///
/// A test hook on this thread can force either answer. The first call
/// does not stick. Off Windows the SDK is not linked, so the real probe
/// is false.
#[must_use]
pub fn probe_available() -> bool {
    #[cfg(test)]
    {
        let owner = HOOK_OWNER.load(Ordering::SeqCst);
        if owner != 0 && owner == thread_token() {
            return HOOK_VALUE.load(Ordering::SeqCst);
        }
    }
    #[cfg(windows)]
    {
        let support = mxc_sdk::v1::platform_support();
        support.is_supported
            && support
                .available_methods
                .iter()
                .any(|method| method.eq_ignore_ascii_case("processcontainer"))
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// [`crate::WindowsBackend::Mxc`] when this build can run a container and
/// the probe says the host can. Otherwise [`crate::WindowsBackend::None`].
#[must_use]
pub fn default_backend() -> crate::WindowsBackend {
    // `run_mxc` calls `v1::run` only on Windows. A macOS test build must
    // not report `Mxc` from a forced probe.
    #[cfg(windows)]
    if probe_available() {
        return crate::WindowsBackend::Mxc;
    }
    #[cfg(not(windows))]
    let _ = probe_available();
    crate::WindowsBackend::None
}

type ChildRun = Result<
    (
        super::KernelApply,
        std::process::ExitStatus,
        Option<std::process::Output>,
        bool,
    ),
    super::KernelError,
>;

/// Run `cmd` in a process container. Does not apply a token or write a journal.
pub fn run_mxc(
    policy: &super::KernelPolicy,
    cmd: &mut std::process::Command,
    timeout: Option<std::time::Duration>,
) -> ChildRun {
    #[cfg(windows)]
    {
        let program = mxc_launch_program(cmd.get_program());
        // An image next to msys-2.0.dll cannot create
        // `\BaseNamedObjects`. The helper retargets the directory
        // and the signal pipe into the package namespace and maps
        // the DLL at its preferred base. A pipe starts another image,
        // so the helper installs that retarget before the new image runs.
        // The default UI policy disables Win32k, so `USER32` fails in
        // `DllMain` and `bash.exe` or `git.exe` exits `0xC0000142`.
        // `printf.exe` does not load `USER32`. Container isolation
        // also sets `JOB_OBJECT_UILIMIT_HANDLES`. This container
        // leaves Win32k enabled, uses desktop isolation, and keeps
        // the clipboard block. A Git `git.exe` that does not sit
        // beside `msys-2.0.dll` uses this container without the
        // helper. `git --version` exits 0.
        let helper = if msys_beside(std::path::Path::new(&program)) {
            let dir = msys_helper_dir(policy, cmd)?;
            Some(MsysLauncher::install(&dir)?)
        } else {
            None
        };
        let leader = helper.as_ref().map(|file| file.path().to_path_buf());
        let started = run_sdk(
            policy,
            cmd,
            timeout,
            process_containment(),
            &program,
            leader.as_deref(),
        );
        drop(helper);
        started
    }
    #[cfg(not(windows))]
    {
        let _ = (policy, cmd, timeout);
        Err(super::KernelError::WindowsBackend(MXC_SDK_MISSING.into()))
    }
}

/// Run `cmd` in a WSL container. Does not apply a token or write a journal.
///
/// Does not install the MXC MSYS launcher. `leader` stays `None`.
pub fn run_wslc(
    policy: &super::KernelPolicy,
    cmd: &mut std::process::Command,
    timeout: Option<std::time::Duration>,
) -> ChildRun {
    #[cfg(windows)]
    {
        // WSLC does not rewrite a Windows PowerShell path. The
        // packaged-image swap and the MSYS launcher are the process
        // container only.
        let program = cmd.get_program().to_os_string();
        let request = sdk_container_request(
            policy,
            cmd,
            timeout,
            mxc_sdk::v1::Containment::Wslc(mxc_sdk::v1::configs::WslcConfig::default()),
            &program,
            None,
        );
        finish_sdk_run(
            mxc_sdk::v1::run(request, mxc_sdk::v1::RunOptions::default()).map_err(|err| {
                if err.code == mxc_sdk::v1::ErrorCode::UnsupportedContainment
                    && err.message.starts_with("WSLC backend not compiled")
                {
                    super::KernelError::WindowsBackend(super::WSLC_NOT_COMPILED.into())
                } else {
                    super::KernelError::WindowsBackend(err.to_string())
                }
            }),
        )
    }
    #[cfg(not(windows))]
    {
        let _ = (policy, cmd, timeout);
        Err(super::KernelError::WindowsBackend(WSLC_SDK_MISSING.into()))
    }
}

/// Process container that can load `USER32`.
///
/// Default isolation is `container`, which sets
/// `JOB_OBJECT_UILIMIT_HANDLES`. Desktop isolation does not.
/// Clipboard, system-parameter, and logoff limits stay.
#[cfg(windows)]
fn process_containment() -> mxc_sdk::v1::Containment {
    let mut config = mxc_sdk::v1::configs::ProcessContainerConfig::default();
    if let Some(ui) = config.ui.as_mut() {
        ui.isolation = mxc_sdk::v1::configs::ProcessContainerUiIsolation::Desktop;
    }
    mxc_sdk::v1::Containment::ProcessContainer(config)
}

#[cfg(windows)]
fn run_sdk(
    policy: &super::KernelPolicy,
    cmd: &mut std::process::Command,
    timeout: Option<std::time::Duration>,
    containment: mxc_sdk::v1::Containment,
    program: &std::ffi::OsStr,
    leader: Option<&std::path::Path>,
) -> ChildRun {
    let request = sdk_container_request(policy, cmd, timeout, containment, program, leader);
    finish_sdk_run(
        mxc_sdk::v1::run(request, mxc_sdk::v1::RunOptions::default())
            .map_err(|err| super::KernelError::WindowsBackend(err.to_string())),
    )
}

#[cfg(windows)]
fn sdk_container_request(
    policy: &super::KernelPolicy,
    cmd: &std::process::Command,
    timeout: Option<std::time::Duration>,
    containment: mxc_sdk::v1::Containment,
    program: &std::ffi::OsStr,
    leader: Option<&std::path::Path>,
) -> mxc_sdk::v1::ContainerRequest {
    let line = match leader {
        Some(helper) => helper_command_line(helper, program, cmd),
        None => command_line(program, cmd),
    };
    let mut request = mxc_sdk::v1::ContainerRequest::new(line);
    let allow_user32 = matches!(containment, mxc_sdk::v1::Containment::ProcessContainer(_));
    request.containment = containment;
    if allow_user32 {
        // The default UI policy disables Win32k. `USER32` then fails in
        // `DllMain` (os error 1114) and the process exits `0xC0000142`.
        // Clipboard stays blocked. `printf` does not need this.
        let mut ui = mxc_sdk::v1::UiPolicy::default();
        ui.disable = false;
        request.ui = Some(ui);
        // Explicit `Command` entries are the CreateProcess environment.
        // A cleared environment includes `SYSTEMROOT`. Layer anything
        // smaller on the user environment so the container can start.
        let env = command_environment(cmd);
        let replaces = env
            .iter()
            .any(|(key, _)| key.eq_ignore_ascii_case("SYSTEMROOT"));
        request.environment = Some(env);
        request.inherit_default_environment = Some(!replaces);
    }
    request.timeout_ms = timeout.and_then(|limit| u32::try_from(limit.as_millis()).ok());
    request.working_directory = cmd.get_current_dir().map(|dir| dir.display().to_string());
    request.filesystem = Some(filesystem_policy(policy, leader));
    request.network = sdk_network(policy, allow_user32);
    request
}

#[cfg(windows)]
fn command_environment(cmd: &std::process::Command) -> Vec<(String, String)> {
    cmd.get_envs()
        .filter_map(|(key, value)| {
            let value = value?;
            Some((
                key.to_string_lossy().into_owned(),
                value.to_string_lossy().into_owned(),
            ))
        })
        .collect()
}

/// `process_container` is the MXC process container. An open network
/// there must set ingress `host_loopback` to allow, or the container
/// has no `networkLoopback` capability and cannot connect to
/// `127.0.0.1`. WSLC keeps an empty policy when the network is open.
/// A blocked network never sets that loopback allow.
#[cfg(windows)]
fn sdk_network(
    policy: &super::KernelPolicy,
    process_container: bool,
) -> Option<mxc_sdk::v1::NetworkPolicy> {
    if policy.network_blocked() {
        return Some(mxc_sdk::v1::NetworkPolicy {
            egress: Some(mxc_sdk::v1::NetworkEgressPolicy {
                default: Some(mxc_sdk::v1::NetworkAction::Deny),
                ..mxc_sdk::v1::NetworkEgressPolicy::default()
            }),
            ..mxc_sdk::v1::NetworkPolicy::default()
        });
    }
    if !process_container {
        return None;
    }
    Some(mxc_sdk::v1::NetworkPolicy {
        egress: Some(mxc_sdk::v1::NetworkEgressPolicy {
            default: Some(mxc_sdk::v1::NetworkAction::Allow),
            ..mxc_sdk::v1::NetworkEgressPolicy::default()
        }),
        ingress: Some(mxc_sdk::v1::NetworkIngressPolicy {
            default: Some(mxc_sdk::v1::NetworkAction::Allow),
            host_loopback: Some(mxc_sdk::v1::NetworkAction::Allow),
        }),
        ..mxc_sdk::v1::NetworkPolicy::default()
    })
}

#[cfg(windows)]
fn finish_sdk_run(result: Result<mxc_sdk::v1::ExecutionResult, super::KernelError>) -> ChildRun {
    let result = result?;
    let (code, timed_out) = match result.outcome {
        mxc_sdk::v1::WaitResult::Exited(code) => (code, false),
        mxc_sdk::v1::WaitResult::TimedOut => (1, true),
    };
    let status = std::os::windows::process::ExitStatusExt::from_raw(code as u32);
    let output = std::process::Output {
        status,
        stdout: result.stdout,
        stderr: result.stderr,
    };
    Ok((super::KernelApply::Applied, status, Some(output), timed_out))
}

#[cfg(windows)]
fn mxc_launch_program(program: &std::ffi::OsStr) -> std::ffi::OsString {
    let resolved = super::windows::resolve_program(program)
        .unwrap_or_else(|_| std::path::PathBuf::from(program));
    let msi = powershell_msi();
    let inbox = powershell_inbox();
    super::mxc_powershell::mxc_powershell_program(
        crate::WindowsBackend::Mxc,
        std::path::Path::new(program),
        &resolved,
        msi.is_file(),
        &msi,
        &inbox,
    )
    .into_os_string()
}

/// PowerShell 7 from the MSI layout. `ProgramW6432` stays the 64-bit
/// Program Files directory when this process is 32-bit.
#[cfg(windows)]
fn powershell_msi() -> std::path::PathBuf {
    let root = std::env::var_os("ProgramW6432")
        .or_else(|| std::env::var_os("ProgramFiles"))
        .unwrap_or_else(|| std::ffi::OsString::from(r"C:\Program Files"));
    std::path::PathBuf::from(root)
        .join("PowerShell")
        .join("7")
        .join("pwsh.exe")
}

#[cfg(windows)]
fn powershell_inbox() -> std::path::PathBuf {
    let root =
        std::env::var_os("SystemRoot").unwrap_or_else(|| std::ffi::OsString::from(r"C:\Windows"));
    std::path::PathBuf::from(root)
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe")
}

fn msys_beside(program: &std::path::Path) -> bool {
    program
        .parent()
        .is_some_and(|dir| dir.join("msys-2.0.dll").is_file())
}

/// Directory for `.wpmsys-*.exe`. A read-write grant is the workspace,
/// and `git status` lists a file written there. This directory is a
/// sibling of that grant.
#[cfg(windows)]
fn msys_helper_dir(
    policy: &super::KernelPolicy,
    cmd: &std::process::Command,
) -> Result<std::path::PathBuf, super::KernelError> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let name = format!("workpen-msys-{}-{n}", std::process::id());
    let mut parents = vec![std::env::temp_dir()];
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        parents.push(parent.to_path_buf());
    }
    for parent in parents {
        let dir = parent.join(&name);
        if launcher_dir_is_visible(&dir, policy, cmd) {
            continue;
        }
        std::fs::create_dir_all(&dir).map_err(|err| {
            super::KernelError::Apply(format!(
                "create msys launcher directory {}: {err}",
                dir.display()
            ))
        })?;
        return Ok(dir);
    }
    Err(super::KernelError::Apply(
        "msys launcher directory is inside the workspace; child was not started".into(),
    ))
}

#[cfg(windows)]
fn launcher_dir_is_visible(
    dir: &std::path::Path,
    policy: &super::KernelPolicy,
    cmd: &std::process::Command,
) -> bool {
    let inside = |root: &std::path::Path| windows_path_contains(root, dir);
    if cmd.get_current_dir().is_some_and(inside) {
        return true;
    }
    policy.grants().iter().any(|grant| inside(&grant.path))
}

/// `\\?\C:\proj` and `C:\proj` name the same directory. `starts_with`
/// does not, and a canonical grant would miss a temp directory inside it.
#[cfg(windows)]
fn windows_path_contains(root: &std::path::Path, dir: &std::path::Path) -> bool {
    let root = windows_path_key(root);
    let dir = windows_path_key(dir);
    dir == root || dir.starts_with(&format!("{root}\\"))
}

#[cfg(windows)]
fn windows_path_key(path: &std::path::Path) -> String {
    let text = path.to_string_lossy().replace('/', "\\");
    let text = if let Some(rest) = text.strip_prefix("\\\\?\\UNC\\") {
        format!("\\\\{rest}")
    } else if let Some(rest) = text.strip_prefix("\\\\?\\") {
        rest.to_string()
    } else {
        text
    };
    text.trim_end_matches('\\').to_ascii_lowercase()
}

fn helper_command_line(
    helper: &std::path::Path,
    program: &std::ffi::OsStr,
    cmd: &std::process::Command,
) -> String {
    let mut parts = Vec::new();
    parts.push(quote_arg(&helper.to_string_lossy()));
    parts.push(quote_arg(&program.to_string_lossy()));
    for arg in cmd.get_args() {
        parts.push(quote_arg(&arg.to_string_lossy()));
    }
    parts.join(" ")
}

#[cfg(windows)]
const MSYS_LAUNCHER: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/workpen-msys-launch.exe"));

#[cfg(windows)]
struct MsysLauncher {
    path: std::path::PathBuf,
}

#[cfg(windows)]
impl MsysLauncher {
    fn install(dir: &std::path::Path) -> Result<Self, super::KernelError> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!(".wpmsys-{}-{n}.exe", std::process::id()));
        if let Err(err) = std::fs::write(&path, MSYS_LAUNCHER) {
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_dir(dir);
            return Err(super::KernelError::Apply(format!(
                "write msys launcher {}: {err}",
                path.display()
            )));
        }
        Ok(Self { path })
    }

    fn path(&self) -> &std::path::Path {
        &self.path
    }
}

#[cfg(windows)]
impl Drop for MsysLauncher {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        if let Some(dir) = self.path.parent() {
            let _ = std::fs::remove_dir(dir);
        }
    }
}

fn command_line(program: &std::ffi::OsStr, cmd: &std::process::Command) -> String {
    let mut parts = Vec::new();
    parts.push(quote_arg(&program.to_string_lossy()));
    for arg in cmd.get_args() {
        parts.push(quote_arg(&arg.to_string_lossy()));
    }
    parts.join(" ")
}

fn quote_arg(arg: &str) -> String {
    if arg.is_empty() || arg.contains([' ', '\t', '"']) {
        format!("\"{}\"", arg.replace('"', "\\\""))
    } else {
        arg.to_string()
    }
}

#[cfg(windows)]
fn filesystem_policy(
    policy: &super::KernelPolicy,
    leader: Option<&std::path::Path>,
) -> mxc_sdk::v1::FilesystemPolicy {
    let mut readwrite_paths = Vec::new();
    let mut readonly_paths = Vec::new();
    for grant in policy.grants() {
        let path = grant.path.display().to_string();
        match grant.access {
            super::KernelAccess::ReadWrite => readwrite_paths.push(path),
            super::KernelAccess::Read => readonly_paths.push(path),
        }
    }
    if let Some(dir) = leader.and_then(|path| path.parent()) {
        let shown = dir.display().to_string();
        if !readwrite_paths.iter().any(|path| path == &shown)
            && !readonly_paths.iter().any(|path| path == &shown)
        {
            readonly_paths.push(shown);
        }
    }
    mxc_sdk::v1::FilesystemPolicy {
        readwrite_paths,
        readonly_paths,
        denied_paths: policy
            .dest_denies()
            .iter()
            .map(|deny| deny.path.display().to_string())
            .collect(),
        clear_policy_on_exit: Some(true),
    }
}

/// Grants the test built itself, so the filesystem lists are exact.
#[cfg(all(test, windows))]
fn wslc_request_parts(
    workspace: &std::path::Path,
    blocked: bool,
) -> (
    mxc_sdk::v1::ContainerRequest,
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
) {
    let rw = workspace.join("rw");
    let ro = workspace.join("ro");
    let denied = workspace.join("secret.env");
    let mut policy =
        super::process_jail(workspace, std::iter::empty::<&std::path::Path>()).expect("jail");
    policy.grants = vec![
        super::KernelGrant {
            path: rw.clone(),
            access: super::KernelAccess::ReadWrite,
        },
        super::KernelGrant {
            path: ro.clone(),
            access: super::KernelAccess::Read,
        },
    ];
    policy.dest_denies = vec![crate::deny::DestDeny {
        kind: crate::deny::DestDenyKind::DenyGlob,
        path: denied.clone(),
        display: denied.display().to_string(),
        matched: Some("secret".into()),
    }];
    policy.network_blocked = blocked;
    let program = std::ffi::OsStr::new(
        r"C:\Program Files\WindowsApps\Microsoft.PowerShell_9.9.9.9_x64__8wekyb3d8bbwe\pwsh.exe",
    );
    let mut cmd = std::process::Command::new(program);
    cmd.current_dir(workspace);
    let request = sdk_container_request(
        &policy,
        &cmd,
        Some(std::time::Duration::from_secs(1)),
        mxc_sdk::v1::Containment::Wslc(mxc_sdk::v1::configs::WslcConfig::default()),
        program,
        None,
    );
    (request, rw, ro, denied)
}

#[cfg(test)]
mod tests {
    #[cfg(not(windows))]
    use super::super::KernelError;
    use super::super::{default_windows_backend, process_jail};
    use super::{default_backend, probe_available, set_probe_hook};
    #[cfg(not(windows))]
    use super::{run_mxc, run_wslc};

    /// One process container at a time. Overlapping `mxc` runs make
    /// `printf.exe` exit `0xC0000142` on this host.
    #[cfg(windows)]
    fn lock_mxc_container() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock().unwrap_or_else(|poison| poison.into_inner())
    }

    #[test]
    fn probe_hook_stays_none_until_run_mxc_can_succeed() {
        struct Clear;
        impl Drop for Clear {
            fn drop(&mut self) {
                set_probe_hook(None);
            }
        }
        let _clear = Clear;

        set_probe_hook(Some(true));
        assert!(probe_available());
        // The SDK call exists only on Windows. A forced probe there may
        // select Mxc. A macOS build still cannot return Ok from run_mxc.
        #[cfg(windows)]
        {
            assert_eq!(default_backend(), crate::WindowsBackend::Mxc);
            assert_eq!(default_windows_backend(), crate::WindowsBackend::Mxc);
        }
        #[cfg(not(windows))]
        {
            assert_eq!(default_backend(), crate::WindowsBackend::None);
            assert_eq!(default_windows_backend(), crate::WindowsBackend::None);
        }
        assert_ne!(default_backend(), crate::WindowsBackend::Wslc);
        let dir = tempfile::tempdir().expect("temp");
        let policy =
            process_jail(dir.path(), std::iter::empty::<&std::path::Path>()).expect("jail");
        #[cfg(windows)]
        assert_eq!(policy.windows_backend(), crate::WindowsBackend::Mxc);
        #[cfg(not(windows))]
        assert_eq!(policy.windows_backend(), crate::WindowsBackend::None);

        set_probe_hook(Some(false));
        assert!(!probe_available());
        assert_eq!(default_backend(), crate::WindowsBackend::None);
        assert_eq!(default_windows_backend(), crate::WindowsBackend::None);
        assert_ne!(default_backend(), crate::WindowsBackend::Wslc);
        let disarmed =
            process_jail(dir.path(), std::iter::empty::<&std::path::Path>()).expect("jail");
        assert_eq!(disarmed.windows_backend(), crate::WindowsBackend::None);

        #[cfg(not(windows))]
        {
            let mut cmd = std::process::Command::new("workpen-mxc-not-spawned");
            let err = run_mxc(&policy, &mut cmd, Some(std::time::Duration::from_millis(1)))
                .expect_err("unlinked mxc");
            match err {
                KernelError::WindowsBackend(detail) => {
                    assert_eq!(detail, "mxc sdk is not linked");
                }
                other => panic!("expected WindowsBackend, got {other}"),
            }
            let err = run_wslc(&disarmed, &mut cmd, None).expect_err("unlinked wslc");
            match err {
                KernelError::WindowsBackend(detail) => {
                    assert_eq!(detail, "wslc sdk is not linked");
                }
                other => panic!("expected WindowsBackend, got {other}"),
            }
        }
    }

    #[test]
    fn command_line_quotes_spaces() {
        let mut cmd = std::process::Command::new("cmd");
        cmd.arg("/c").arg("echo hi");
        assert_eq!(
            super::command_line(cmd.get_program(), &cmd),
            "cmd /c \"echo hi\""
        );
    }

    #[cfg(windows)]
    #[test]
    fn mxc_launch_program_rewrites_a_missing_store_path() {
        let store = std::ffi::OsStr::new(
            r"C:\Program Files\WindowsApps\Microsoft.PowerShell_9.9.9.9_x64__8wekyb3d8bbwe\pwsh.exe",
        );
        let got = super::mxc_launch_program(store);
        let text = got.to_string_lossy().to_ascii_lowercase();
        assert!(
            !text.contains("windowsapps"),
            "packaged path must be replaced, got {text}"
        );
        assert!(
            text.ends_with(r"powershell\7\pwsh.exe") || text.ends_with(r"powershell.exe"),
            "got {text}"
        );
    }

    #[test]
    fn command_line_keeps_powershell_args() {
        let mut cmd = std::process::Command::new(
            r"C:\Program Files\WindowsApps\Microsoft.PowerShell_7.6.1.0_x64__8wekyb3d8bbwe\pwsh.exe",
        );
        cmd.arg("-Command").arg("Write-Output PS_OK");
        let image = std::ffi::OsStr::new(r"C:\Program Files\PowerShell\7\pwsh.exe");
        assert_eq!(
            super::command_line(image, &cmd),
            "\"C:\\Program Files\\PowerShell\\7\\pwsh.exe\" -Command \"Write-Output PS_OK\""
        );
    }

    #[test]
    fn msys_beside_follows_the_dll() {
        let dir = tempfile::tempdir().expect("temp");
        let exe = dir.path().join("printf.exe");
        std::fs::write(&exe, b"not-a-real-image").expect("exe");
        assert!(!super::msys_beside(&exe));
        std::fs::write(dir.path().join("msys-2.0.dll"), b"not-a-real-dll").expect("dll");
        assert!(super::msys_beside(&exe));
    }

    #[test]
    fn helper_command_line_keeps_the_msys_program() {
        let mut cmd = std::process::Command::new("ignored");
        cmd.arg("MXC_PRINTF");
        let line = super::helper_command_line(
            std::path::Path::new(r"C:\jail\.wpnh-test.exe"),
            std::ffi::OsStr::new(r"C:\Program Files\Git\usr\bin\printf.exe"),
            &cmd,
        );
        assert_eq!(
            line,
            r#"C:\jail\.wpnh-test.exe "C:\Program Files\Git\usr\bin\printf.exe" MXC_PRINTF"#
        );
    }

    /// Git `usr\bin` loads `msys-2.0.dll`. On a host whose probe is
    /// `Mxc`, that image has to print and exit 0. A host with no
    /// process container, or without this Git install, does not run
    /// the container. `bash.exe` is not this test.
    #[cfg(windows)]
    #[test]
    fn mxc_git_usr_bin_printf_prints() {
        if !super::probe_available() {
            return;
        }
        let printf = std::path::Path::new(r"C:\Program Files\Git\usr\bin\printf.exe");
        if !printf.is_file() || !super::msys_beside(printf) {
            return;
        }
        let _one = lock_mxc_container();
        let dir = tempfile::tempdir().expect("temp");
        let policy = process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Mxc);
        let mut cmd = std::process::Command::new(printf);
        cmd.arg("MXC_PRINTF").current_dir(dir.path());
        let (applied, output, timed_out) = policy
            .run_child_timeout_output(cmd, std::time::Duration::from_secs(30))
            .expect("mxc printf");
        assert_eq!(applied, super::super::KernelApply::Applied);
        assert!(!timed_out, "container deadline");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(0),
            "stdout={stdout} stderr={stderr}"
        );
        assert!(
            stdout.contains("MXC_PRINTF"),
            "stdout={stdout} stderr={stderr}"
        );
    }

    /// `ls.exe` is the container root. Bash is not in front of it, so this
    /// does not fork.
    #[cfg(windows)]
    #[test]
    fn mxc_direct_ls_lists_a_workspace_file() {
        if !super::probe_available() {
            return;
        }
        let ls = std::path::Path::new(r"C:\Program Files\Git\usr\bin\ls.exe");
        if !ls.is_file() || !super::msys_beside(ls) {
            return;
        }
        let _one = lock_mxc_container();
        let dir = tempfile::tempdir().expect("temp");
        std::fs::write(dir.path().join("inside.txt"), "INSIDE\n").expect("file");
        let policy = process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Mxc);
        let mut cmd = std::process::Command::new(ls);
        cmd.arg("inside.txt").current_dir(dir.path());
        let (applied, output, timed_out) = policy
            .run_child_timeout_output(cmd, std::time::Duration::from_secs(45))
            .expect("mxc ls");
        assert_eq!(applied, super::super::KernelApply::Applied);
        assert!(!timed_out, "container deadline");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains("inside.txt"),
            "stdout={stdout} stderr={stderr} code={:?}",
            output.status.code()
        );
    }

    /// Git bash loads `USER32`. Desktop UI isolation has to let it print.
    #[cfg(windows)]
    #[test]
    fn mxc_git_usr_bin_bash_prints() {
        if !super::probe_available() {
            return;
        }
        let bash = std::path::Path::new(r"C:\Program Files\Git\usr\bin\bash.exe");
        if !bash.is_file() || !super::msys_beside(bash) {
            return;
        }
        let _one = lock_mxc_container();
        let dir = tempfile::tempdir().expect("temp");
        let policy = process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Mxc);
        let mut cmd = std::process::Command::new(bash);
        cmd.args(["--noprofile", "--norc", "-c", "printf BASH_OK"])
            .current_dir(dir.path());
        let (applied, output, timed_out) = policy
            .run_child_timeout_output(cmd, std::time::Duration::from_secs(45))
            .expect("mxc bash");
        assert_eq!(applied, super::super::KernelApply::Applied);
        assert!(!timed_out, "container deadline");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(0),
            "stdout={stdout} stderr={stderr} code={:?}",
            output.status.code()
        );
        assert!(
            stdout.contains("BASH_OK"),
            "stdout={stdout} stderr={stderr}"
        );
        let mut git = std::process::Command::new(bash);
        git.args(["--noprofile", "--norc", "-c", "git --version"])
            .current_dir(dir.path());
        let path = std::env::var_os("PATH").unwrap_or_default();
        let mut git_path = std::ffi::OsString::from(r"C:\Program Files\Git\cmd;");
        git_path.push(r"C:\Program Files\Git\mingw64\bin;");
        git_path.push(path);
        git.env("PATH", git_path);
        let (_applied, output, timed_out) = policy
            .run_child_timeout_output(git, std::time::Duration::from_secs(45))
            .expect("mxc bash git");
        assert!(!timed_out, "git deadline");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains("git version"),
            "stdout={stdout} stderr={stderr} code={:?}",
            output.status.code()
        );
    }

    /// A pipeline stays one bash. `echo hi | cat` has to print and exit.
    /// `ls | cat` has to list the workspace file. A host with no process
    /// container, or without this Git install, does not run the container.
    #[cfg(windows)]
    #[test]
    fn mxc_git_bash_pipe_prints() {
        if !super::probe_available() {
            return;
        }
        let bash = std::path::Path::new(r"C:\Program Files\Git\usr\bin\bash.exe");
        if !bash.is_file() || !super::msys_beside(bash) {
            return;
        }
        let _one = lock_mxc_container();
        let dir = tempfile::tempdir().expect("temp");
        std::fs::write(dir.path().join("inside.txt"), "INSIDE\n").expect("file");
        let policy = process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Mxc);
        let run = |script: &str| {
            let mut cmd = std::process::Command::new(bash);
            cmd.args(["--noprofile", "--norc", "-c", script])
                .current_dir(dir.path());
            policy
                .run_child_timeout_output(cmd, std::time::Duration::from_secs(45))
                .unwrap_or_else(|err| panic!("{script}: {err}"))
        };
        let (applied, output, timed_out) = run("echo hi | cat");
        assert_eq!(applied, super::super::KernelApply::Applied);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !timed_out && output.status.success() && stdout.contains("hi"),
            "stdout={stdout} stderr={stderr} code={:?} timeout={timed_out}",
            output.status.code()
        );
        let (_applied, output, timed_out) = run("ls | cat");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !timed_out && output.status.success() && stdout.contains("inside.txt"),
            "stdout={stdout} stderr={stderr} code={:?} timeout={timed_out}",
            output.status.code()
        );
        let (_applied, output, timed_out) = run("echo hi > out.txt && cat out.txt");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !timed_out && output.status.success() && stdout.contains("hi"),
            "stdout={stdout} stderr={stderr} code={:?} timeout={timed_out}",
            output.status.code()
        );
    }

    /// `echo hi | cat` must not report a dead fork. One retry used to
    /// exit 0 while stderr still contained `dofork`.
    #[cfg(windows)]
    #[test]
    fn mxc_git_bash_pipe_stderr_has_no_fork_crash() {
        if !super::probe_available() {
            return;
        }
        let bash = std::path::Path::new(r"C:\Program Files\Git\usr\bin\bash.exe");
        if !bash.is_file() || !super::msys_beside(bash) {
            return;
        }
        let _one = lock_mxc_container();
        let dir = tempfile::tempdir().expect("temp");
        let policy = process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
            .expect("jail")
            .with_network(false)
            .with_windows_backend(crate::WindowsBackend::Mxc);
        for run in 1..=12 {
            let mut cmd = std::process::Command::new(bash);
            cmd.args(["--noprofile", "--norc", "-c", "echo hi | cat"])
                .current_dir(dir.path());
            let (applied, output, timed_out) = policy
                .run_child_timeout_output(cmd, std::time::Duration::from_secs(30))
                .unwrap_or_else(|err| panic!("run {run}: {err}"));
            assert_eq!(applied, super::super::KernelApply::Applied);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                !timed_out && output.status.success() && stdout.contains("hi"),
                "run {run} stdout={stdout} stderr={stderr} code={:?} timeout={timed_out}",
                output.status.code()
            );
            assert!(
                !stderr.contains("dofork") && !stderr.contains("mxc exe map"),
                "run {run} stderr={stderr}"
            );
        }
    }

    /// Two process containers run Git bash at the same time. A host with
    /// no process container, or without this Git install, does not run them.
    #[cfg(windows)]
    #[test]
    fn mxc_two_git_bash_overlap() {
        if !super::probe_available() {
            return;
        }
        let bash = std::path::Path::new(r"C:\Program Files\Git\usr\bin\bash.exe");
        if !bash.is_file() || !super::msys_beside(bash) {
            return;
        }
        let _one = lock_mxc_container();
        let left = tempfile::tempdir().expect("left");
        let right = tempfile::tempdir().expect("right");
        let bash = std::sync::Arc::new(bash.to_path_buf());
        let start = std::sync::Arc::new(std::sync::Barrier::new(2));
        let mut outcomes = [None, None];
        std::thread::scope(|scope| {
            let mut joins = Vec::new();
            for dir in [left.path(), right.path()] {
                let bash = std::sync::Arc::clone(&bash);
                let start = std::sync::Arc::clone(&start);
                let dir = dir.to_path_buf();
                joins.push(scope.spawn(move || {
                    let policy = process_jail(&dir, std::iter::empty::<&std::path::Path>())
                        .expect("jail")
                        .with_network(false)
                        .with_windows_backend(crate::WindowsBackend::Mxc);
                    start.wait();
                    let mut cmd = std::process::Command::new(bash.as_path());
                    cmd.args(["--noprofile", "--norc", "-c", "echo SIDE"])
                        .current_dir(&dir);
                    policy.run_child_timeout_output(cmd, std::time::Duration::from_secs(45))
                }));
            }
            for (slot, join) in outcomes.iter_mut().zip(joins) {
                *slot = Some(join.join().expect("overlap thread"));
            }
        });
        for (index, outcome) in outcomes.into_iter().enumerate() {
            let (applied, output, timed_out) = outcome
                .expect("outcome")
                .unwrap_or_else(|err| panic!("bash {index}: {err}"));
            assert_eq!(applied, super::super::KernelApply::Applied);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                !timed_out && output.status.success() && stdout.contains("SIDE"),
                "bash {index} stdout={stdout} stderr={stderr} code={:?} timeout={timed_out}",
                output.status.code()
            );
            assert!(
                !stderr.contains("dofork") && !stderr.contains("0xC0000142"),
                "bash {index} stderr={stderr}"
            );
        }
    }

    /// A canonical `\\?\` grant still counts as containing the Win32 temp path.
    #[cfg(windows)]
    #[test]
    fn launcher_dir_inside_a_verbatim_grant_is_visible() {
        let root = tempfile::tempdir().expect("temp");
        let child = root.path().join("workpen-msys-1-1");
        let verbatim = std::path::PathBuf::from(format!(r"\\?\{}", root.path().display()));
        let mut policy =
            process_jail(root.path(), std::iter::empty::<&std::path::Path>()).expect("jail");
        policy.grants = vec![super::super::KernelGrant {
            path: verbatim,
            access: super::super::KernelAccess::ReadWrite,
        }];
        let mut cmd = std::process::Command::new("cmd");
        cmd.current_dir(r"C:\Windows");
        assert!(
            super::launcher_dir_is_visible(&child, &policy, &cmd),
            "verbatim grant must hide a launcher placed inside it"
        );
    }

    /// The launcher is not a file in the workspace. `git status` and
    /// `ls -a` must not list `.wpmsys-`.
    #[cfg(windows)]
    #[test]
    fn mxc_git_status_does_not_list_the_launcher() {
        if !super::probe_available() {
            return;
        }
        let bash = std::path::Path::new(r"C:\Program Files\Git\usr\bin\bash.exe");
        let git = std::path::Path::new(r"C:\Program Files\Git\cmd\git.exe");
        if !bash.is_file() || !super::msys_beside(bash) || !git.is_file() {
            return;
        }
        let _one = lock_mxc_container();
        let dir = tempfile::tempdir().expect("temp");
        std::fs::write(dir.path().join("inside.txt"), "INSIDE\n").expect("file");
        let config = dir.path().join("empty.gitconfig");
        std::fs::write(&config, b"").expect("gitconfig");
        let git_run = |args: &[&str]| {
            let status = std::process::Command::new(git)
                .args(args)
                .current_dir(dir.path())
                .env("GIT_AUTHOR_NAME", "Workpen")
                .env("GIT_AUTHOR_EMAIL", "workpen@example.com")
                .env("GIT_COMMITTER_NAME", "Workpen")
                .env("GIT_COMMITTER_EMAIL", "workpen@example.com")
                .status()
                .expect("git");
            assert!(status.success(), "git {args:?}");
        };
        git_run(&["init"]);
        git_run(&["add", "inside.txt"]);
        git_run(&["commit", "-m", "inside"]);
        let policy = process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
            .expect("jail")
            .with_network(false)
            .with_windows_backend(crate::WindowsBackend::Mxc)
            .try_write_file(&config, false)
            .strict()
            .expect("gitconfig");
        let mut cmd = std::process::Command::new(bash);
        cmd.args([
            "--noprofile",
            "--norc",
            "-c",
            "git -c safe.directory='*' status --short --untracked-files=all; ls -a",
        ])
        .current_dir(dir.path())
        .env("GIT_CONFIG_GLOBAL", &config)
        .env("GIT_CONFIG_SYSTEM", &config);
        let path = std::env::var_os("PATH").unwrap_or_default();
        let mut git_path = std::ffi::OsString::from(r"C:\Program Files\Git\cmd;");
        git_path.push(r"C:\Program Files\Git\mingw64\bin;");
        git_path.push(path);
        cmd.env("PATH", git_path);
        let (applied, output, timed_out) = policy
            .run_child_timeout_output(cmd, std::time::Duration::from_secs(45))
            .expect("mxc git status");
        assert_eq!(applied, super::super::KernelApply::Applied);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !timed_out && output.status.success(),
            "stdout={stdout} stderr={stderr} code={:?} timeout={timed_out}",
            output.status.code()
        );
        assert!(
            !stdout.contains(".wpmsys-") && !stderr.contains(".wpmsys-"),
            "launcher listed: stdout={stdout} stderr={stderr}"
        );
        for entry in std::fs::read_dir(dir.path()).expect("workspace") {
            let name = entry.expect("entry").file_name();
            let name = name.to_string_lossy();
            assert!(
                !name.starts_with(".wpmsys-"),
                "launcher left in the workspace: {name}"
            );
        }
    }

    /// `mingw64\bin\git.exe` has no sibling `msys-2.0.dll` and loads `USER32`.
    #[cfg(windows)]
    #[test]
    fn mxc_git_version_exits_zero() {
        if !super::probe_available() {
            return;
        }
        let git = std::path::Path::new(r"C:\Program Files\Git\mingw64\bin\git.exe");
        if !git.is_file() {
            return;
        }
        let _one = lock_mxc_container();
        let dir = tempfile::tempdir().expect("temp");
        let policy = process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Mxc);
        let mut cmd = std::process::Command::new(git);
        cmd.arg("--version").current_dir(dir.path());
        let (applied, output, timed_out) = policy
            .run_child_timeout_output(cmd, std::time::Duration::from_secs(45))
            .expect("mxc git");
        assert_eq!(applied, super::super::KernelApply::Applied);
        assert!(!timed_out, "container deadline");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_ne!(output.status.code(), Some(-1073741502), "{stdout} {stderr}");
        assert!(
            output.status.success(),
            "stdout={stdout} stderr={stderr} code={:?}",
            output.status.code()
        );
        assert!(
            stdout.contains("git version"),
            "stdout={stdout} stderr={stderr}"
        );
        let cmd_git = std::path::Path::new(r"C:\Program Files\Git\cmd\git.exe");
        if cmd_git.is_file() {
            let mut wrapped = std::process::Command::new(cmd_git);
            wrapped.arg("--version").current_dir(dir.path());
            let (_applied, output, timed_out) = policy
                .run_child_timeout_output(wrapped, std::time::Duration::from_secs(45))
                .expect("mxc cmd git");
            assert!(!timed_out, "cmd git deadline");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_ne!(output.status.code(), Some(-1073741502), "{stdout} {stderr}");
            assert!(
                output.status.success() && stdout.contains("git version"),
                "stdout={stdout} stderr={stderr} code={:?}",
                output.status.code()
            );
        }
    }

    /// Win32k stays on for the process container only. Clipboard stays off.
    #[cfg(windows)]
    #[test]
    fn process_container_enables_win32k_and_blocks_clipboard() {
        let dir = tempfile::tempdir().expect("temp");
        let policy = process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Mxc);
        let mut cmd = std::process::Command::new("git");
        cmd.current_dir(dir.path());
        let request = super::sdk_container_request(
            &policy,
            &cmd,
            None,
            super::process_containment(),
            cmd.get_program(),
            None,
        );
        let ui = request.ui.expect("process container sets a UI policy");
        assert!(!ui.disable);
        assert_eq!(ui.clipboard, mxc_sdk::v1::ClipboardPolicy::None);
        assert!(!ui.allow_input_injection);
        match request.containment {
            mxc_sdk::v1::Containment::ProcessContainer(config) => {
                assert_eq!(
                    config.ui.expect("ui").isolation,
                    mxc_sdk::v1::configs::ProcessContainerUiIsolation::Desktop
                );
            }
            other => panic!("expected ProcessContainer, got {other:?}"),
        }
        let wslc = super::sdk_container_request(
            &policy,
            &cmd,
            None,
            mxc_sdk::v1::Containment::Wslc(mxc_sdk::v1::configs::WslcConfig::default()),
            cmd.get_program(),
            None,
        );
        assert!(wslc.ui.is_none(), "wslc must not enable Win32k");
        assert!(
            wslc.environment.is_none(),
            "wslc must not replace the environment"
        );
        let mut cleared = std::process::Command::new("git");
        cleared.env_clear();
        cleared.env("PATH", "MXC_PATH_SENTINEL");
        cleared.env_remove("NOT_SET");
        let passed = super::sdk_container_request(
            &policy,
            &cleared,
            None,
            super::process_containment(),
            cleared.get_program(),
            None,
        );
        let env = passed
            .environment
            .expect("process container keeps the command env");
        assert!(
            env.iter()
                .any(|(key, value)| key == "PATH" && value == "MXC_PATH_SENTINEL"),
            "{env:?}"
        );
        assert!(env.iter().all(|(key, _)| key != "NOT_SET"));
        assert_eq!(passed.inherit_default_environment, Some(true));
        cleared.env("SYSTEMROOT", r"C:\Windows");
        let replaced = super::sdk_container_request(
            &policy,
            &cleared,
            None,
            super::process_containment(),
            cleared.get_program(),
            None,
        );
        assert_eq!(replaced.inherit_default_environment, Some(false));
    }

    #[cfg(windows)]
    #[test]
    fn wslc_request_keeps_caller_program_and_grants() {
        let dir = tempfile::tempdir().expect("temp");
        let (request, rw, ro, denied) = super::wslc_request_parts(dir.path(), true);
        let line = request.command.clone();
        assert!(
            line.contains("WindowsApps"),
            "caller path must stay, got {line}"
        );
        assert!(
            !line.to_ascii_lowercase().contains(r"powershell\7\pwsh.exe"),
            "wslc must not rewrite PowerShell, got {line}"
        );
        assert!(
            !line.contains(".wpmsys-"),
            "wslc must not use the launcher, got {line}"
        );
        let files = request.filesystem.expect("filesystem");
        assert_eq!(files.readwrite_paths, vec![rw.display().to_string()]);
        assert_eq!(files.readonly_paths, vec![ro.display().to_string()]);
        assert_eq!(files.denied_paths, vec![denied.display().to_string()]);
        assert_eq!(files.clear_policy_on_exit, Some(true));
        let network = request.network.expect("blocked network");
        assert!(network.ingress.is_none());
        assert_eq!(
            network.egress.and_then(|egress| egress.default),
            Some(mxc_sdk::v1::NetworkAction::Deny)
        );
        match request.containment {
            mxc_sdk::v1::Containment::Wslc(config) => {
                assert_eq!(config.image, "alpine:latest");
                assert!(config.image_tar_path.is_none());
                assert!(config.port_mappings.is_empty());
                assert!(!config.gpu);
            }
            other => panic!("expected Wslc, got {other:?}"),
        }
        assert!(request.environment.is_none());
        assert_eq!(request.timeout_ms, Some(1000));
        assert_eq!(
            request.working_directory.as_deref(),
            Some(dir.path().display().to_string()).as_deref()
        );
    }

    #[cfg(windows)]
    #[test]
    fn wslc_open_network_sets_no_policy() {
        let dir = tempfile::tempdir().expect("temp");
        let (request, _, _, _) = super::wslc_request_parts(dir.path(), false);
        assert!(request.network.is_none());
    }

    /// An open process container allows egress and host loopback.
    /// A blocked container does not set `host_loopback` to allow.
    #[cfg(windows)]
    #[test]
    fn open_process_container_allows_host_loopback() {
        let dir = tempfile::tempdir().expect("temp");
        let open = process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
            .expect("jail")
            .with_network(false);
        let policy = super::sdk_network(&open, true).expect("open network");
        assert_eq!(
            policy.egress.and_then(|egress| egress.default),
            Some(mxc_sdk::v1::NetworkAction::Allow)
        );
        let ingress = policy.ingress.expect("ingress");
        assert_eq!(
            ingress.host_loopback,
            Some(mxc_sdk::v1::NetworkAction::Allow)
        );
        assert!(super::sdk_network(&open, false).is_none());
        let blocked = open.with_network(true);
        let policy = super::sdk_network(&blocked, true).expect("blocked network");
        assert_ne!(
            policy.ingress.and_then(|ingress| ingress.host_loopback),
            Some(mxc_sdk::v1::NetworkAction::Allow)
        );
    }

    #[cfg(windows)]
    fn assert_wslc_not_compiled(err: super::super::KernelError) {
        match err {
            super::super::KernelError::WindowsBackend(detail) => {
                assert_eq!(detail, "wslc backend is not compiled");
                assert!(!detail.contains("Rebuild"), "{detail}");
                assert!(!detail.contains("--features"), "{detail}");
                assert!(!detail.contains("feature wslc"), "{detail}");
            }
            other => panic!("expected WindowsBackend, got {other}"),
        }
    }

    #[cfg(windows)]
    #[test]
    fn wslc_explicit_run_does_not_start_a_child() {
        let dir = tempfile::tempdir().expect("temp");
        let marker = dir.path().join("wslc-ran.txt");
        let policy = process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Wslc);
        let script = format!("echo ran>{}", marker.display());
        let mut cmd = std::process::Command::new("cmd");
        cmd.args(["/C", &script]).current_dir(dir.path());
        assert_wslc_not_compiled(
            super::run_wslc(&policy, &mut cmd, Some(std::time::Duration::from_secs(1)))
                .expect_err("run_wslc"),
        );
        assert!(!marker.exists(), "run_wslc started the child");
        assert_wslc_not_compiled(
            policy
                .run_child({
                    let mut command = std::process::Command::new("cmd");
                    command.args(["/C", &script]).current_dir(dir.path());
                    command
                })
                .expect_err("run_child"),
        );
        assert_wslc_not_compiled(
            policy
                .run_child_output({
                    let mut command = std::process::Command::new("cmd");
                    command.args(["/C", &script]).current_dir(dir.path());
                    command
                })
                .expect_err("run_child_output"),
        );
        assert_wslc_not_compiled(
            policy
                .run_child_forward({
                    let mut command = std::process::Command::new("cmd");
                    command.args(["/C", &script]).current_dir(dir.path());
                    command
                })
                .expect_err("run_child_forward"),
        );
        assert!(!marker.exists(), "a wslc entry started the child");
    }

    #[cfg(windows)]
    #[test]
    fn wslc_pty_does_not_call_the_sdk_when_linked() {
        let dir = tempfile::tempdir().expect("temp");
        let marker = dir.path().join("wslc-pty.txt");
        let policy = process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Wslc);
        let script = format!("echo ran>{}", marker.display());
        let mut cmd = std::process::Command::new("cmd");
        cmd.args(["/C", &script]).current_dir(dir.path());
        let err = policy.run_child_forward_pty(cmd).expect_err("pty");
        let shown = err.to_string();
        assert!(
            matches!(err, super::super::KernelError::Apply(_)),
            "{shown}"
        );
        assert!(shown.contains("tty is not available on Windows"), "{shown}");
        assert!(!shown.contains("wslc backend is not compiled"), "{shown}");
        assert!(!marker.exists(), "pty started the child");
    }
}
