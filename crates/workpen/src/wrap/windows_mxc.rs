//! MXC and WSLC child dispatch.
//!
//! Windows release builds compile this with feature `mxc` and link
//! `mxc-sdk` 1.3.0. Unit tests also compile it off Windows. Those
//! builds do not link the SDK. These functions do not spawn the token
//! jail. The process container holds the current-user write-deny
//! journal for the `run_sdk` call and restores it when that call returns.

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

/// Run `cmd` in a process container. Does not apply a token.
/// The process container holds the current-user write-deny journal for
/// the `run_sdk` call and restores it when that call returns, including
/// when start fails. If restore also fails, the error stays
/// [`super::KernelError::Restore`] and the start text is kept.
pub fn run_mxc(
    policy: &super::KernelPolicy,
    cmd: &mut std::process::Command,
    timeout: Option<std::time::Duration>,
) -> ChildRun {
    #[cfg(windows)]
    {
        // A missing host value must not create the launcher directory.
        host_env_string("SystemDrive")?;
        host_env_string("LOCALAPPDATA")?;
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
        // the clipboard block. Every container root, including a Git
        // `git.exe` that does not sit beside `msys-2.0.dll`, is started
        // by this launcher. That image gets the native object hooks,
        // not the MSYS file, map, or cygheap hooks. `git --version`
        // exits 0.
        let dir = msys_helper_dir(policy, cmd)?;
        let helper = MsysLauncher::install(&dir)?;
        let leader = helper.path().to_path_buf();
        let ksec = super::windows::open_ksec();
        if super::windows::ksec_is_null(&ksec) {
            eprintln!("workpen: ksec device open failed");
        }
        let _ksec_slot = super::psec_pool::MxcKsecSlot::arm(super::windows::ksec_raw(&ksec));
        let mut write_deny = super::windows::UserWriteDenySession::arm(policy)?;
        let started = run_sdk(
            policy,
            cmd,
            timeout,
            process_containment(),
            &program,
            Some(leader.as_path()),
        );
        let finished = finish_mxc_run(started, &mut write_deny);
        drop(helper);
        finished
    }
    #[cfg(not(windows))]
    {
        let _ = (policy, cmd, timeout);
        Err(super::KernelError::WindowsBackend(MXC_SDK_MISSING.into()))
    }
}

/// A failed restore or projection delete wins. A copy-back error is
/// kept in the same string when both fail.
#[cfg(any(feature = "wslc", test))]
fn wslc_run_error(
    copy_back: Option<super::KernelError>,
    finish: Result<(), super::KernelError>,
) -> Result<(), super::KernelError> {
    match (finish, copy_back) {
        (Err(finish_err), Some(copy_err)) => Err(finish_with_copy(finish_err, &copy_err)),
        (Err(finish_err), None) => Err(finish_err),
        (Ok(()), Some(copy_err)) => Err(copy_err),
        (Ok(()), None) => Ok(()),
    }
}

/// `run_mxc` always finishes the write-deny session, then combines that
/// result with the start result. A failed start still calls `finish`.
#[cfg(windows)]
fn finish_mxc_run<T>(
    started: Result<T, super::KernelError>,
    write_deny: &mut super::windows::UserWriteDenySession,
) -> Result<T, super::KernelError> {
    mxc_run_error(started, write_deny.finish())
}

/// Spawn plus write-deny restore. Same pairing as `wslc_run_error`:
/// restore wins when both fail, and the spawn text stays on that error.
fn mxc_run_error<T>(
    started: Result<T, super::KernelError>,
    finished: Result<(), super::KernelError>,
) -> Result<T, super::KernelError> {
    match (finished, started) {
        (Ok(()), started) => started,
        (Err(finish), Ok(_)) => Err(finish),
        (Err(finish), Err(spawn)) => Err(finish_with_copy(finish, &spawn)),
    }
}

/// Hosts match `Restore` to see that a DACL may still be open.
/// A copy-back or spawn failure must not hide that variant.
fn finish_with_copy(finish: super::KernelError, copy: &super::KernelError) -> super::KernelError {
    let note = format!(" ({copy})");
    match finish {
        super::KernelError::Restore(msg) => super::KernelError::Restore(format!("{msg}{note}")),
        super::KernelError::WindowsBackend(msg) => {
            super::KernelError::WindowsBackend(format!("{msg}{note}"))
        }
        super::KernelError::Apply(msg) => super::KernelError::Apply(format!("{msg}{note}")),
        super::KernelError::Root(msg) => super::KernelError::Root(format!("{msg}{note}")),
        other => other,
    }
}

/// Run `cmd` in a WSL container. Does not apply a token.
/// A write-deny ACE writes the same ACL journal the token jail writes.
///
/// Does not install the MXC MSYS launcher. `leader` stays `None`.
pub fn run_wslc(
    policy: &super::KernelPolicy,
    cmd: &mut std::process::Command,
    timeout: Option<std::time::Duration>,
) -> ChildRun {
    #[cfg(windows)]
    {
        if super::wslc::windows_argv(cmd.get_program()) {
            return Err(super::KernelError::WindowsBackend(
                "wslc child program is a windows path".into(),
            ));
        }
        super::wslc::refuse_unsupported(policy)?;
        #[cfg(not(feature = "wslc"))]
        {
            let _ = timeout;
            Err(super::KernelError::WindowsBackend(
                super::WSLC_NOT_COMPILED.into(),
            ))
        }
        #[cfg(feature = "wslc")]
        {
            if !super::wslc::dll_present() {
                return Err(super::KernelError::WindowsBackend(
                    "wslc sdk dll is absent".into(),
                ));
            }
            let (request, volumes) = prepare_wslc(policy, cmd, timeout)?;
            let mut session = match super::windows::WslcWriteSession::arm(policy, &volumes) {
                Ok(session) => session,
                Err(err) => {
                    for volume in &volumes {
                        if volume.projection_for.is_some() {
                            let _ = std::fs::remove_dir_all(&volume.host);
                        }
                    }
                    return Err(err);
                }
            };
            let started = spawn_wslc(request);
            let mut copy_err = None;
            if started.is_ok() {
                for volume in &volumes {
                    if let Err(err) = super::wslc::copy_back(volume, policy)
                        && copy_err.is_none()
                    {
                        copy_err = Some(err);
                    }
                }
            }
            if let Err(err) = wslc_run_error(copy_err, session.finish()) {
                return Err(err);
            }
            started
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (policy, cmd, timeout);
        Err(super::KernelError::WindowsBackend(WSLC_SDK_MISSING.into()))
    }
}

#[cfg(all(windows, feature = "wslc"))]
fn spawn_wslc(request: mxc_sdk::v1::ContainerRequest) -> ChildRun {
    let mut process =
        mxc_sdk::v1::spawn(request, mxc_sdk::v1::SpawnOptions::default()).map_err(|err| {
            super::KernelError::WindowsBackend(super::wslc::map_sdk_error(&err.to_string()))
        })?;
    let capture = wslc_capture();
    let stdout = process.take_stdout();
    let stderr = process.take_stderr();
    let out_thread = std::thread::spawn(move || copy_wslc_pipe(stdout, capture, true));
    let err_thread = std::thread::spawn(move || copy_wslc_pipe(stderr, capture, false));
    let stdin_thread = process.take_stdin().and_then(|mut stdin| {
        if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
            drop(stdin);
            None
        } else {
            Some(std::thread::spawn(move || {
                let _ = std::io::copy(&mut std::io::stdin(), &mut stdin);
            }))
        }
    });
    let waited = process.wait().map_err(|err| {
        super::KernelError::WindowsBackend(super::wslc::map_sdk_error(&err.to_string()))
    })?;
    let (code, timed_out) = match waited {
        mxc_sdk::v1::WaitResult::Exited(code) => (code, false),
        mxc_sdk::v1::WaitResult::TimedOut => {
            let _ = process.kill_for_timeout();
            (1, true)
        }
    };
    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();
    if let Some(thread) = stdin_thread {
        let _ = thread.join();
    }
    let status = std::os::windows::process::ExitStatusExt::from_raw(code as u32);
    let output = if capture {
        Some(std::process::Output {
            status,
            stdout,
            stderr,
        })
    } else {
        None
    };
    Ok((super::KernelApply::Applied, status, output, timed_out))
}

#[cfg(all(windows, feature = "wslc"))]
fn copy_wslc_pipe(pipe: Option<impl std::io::Read + Send>, capture: bool, stdout: bool) -> Vec<u8> {
    let Some(mut pipe) = pipe else {
        return Vec::new();
    };
    if capture {
        let mut buf = Vec::new();
        let _ = std::io::copy(&mut pipe, &mut buf);
        return buf;
    }
    if stdout {
        let _ = std::io::copy(&mut pipe, &mut std::io::stdout());
    } else {
        let _ = std::io::copy(&mut pipe, &mut std::io::stderr());
    }
    Vec::new()
}

#[cfg(windows)]
std::thread_local! {
    static WSLC_CAPTURE: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
}

#[cfg(windows)]
pub(super) fn set_wslc_capture(capture: bool) {
    WSLC_CAPTURE.with(|slot| slot.set(capture));
}

#[cfg(all(windows, feature = "wslc"))]
fn wslc_capture() -> bool {
    WSLC_CAPTURE.with(|slot| slot.get())
}

/// Process container that can load `USER32`.
///
/// Default isolation is `container`, which sets
/// `JOB_OBJECT_UILIMIT_HANDLES`. Desktop isolation does not.
/// Clipboard, system-parameter, and logoff limits stay.
#[cfg(all(windows, test))]
fn arm_hooks_for_test() {
    super::psec_pool::MxcArm::enter(Vec::new()).expect("process container hooks");
}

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
    let paths = super::windows::dacl_world_deny_paths(policy);
    let request = sdk_container_request(policy, cmd, timeout, containment, program, leader)?;
    let _arm = super::psec_pool::MxcArm::enter(paths)?;
    finish_sdk_run(
        mxc_sdk::v1::run(request, mxc_sdk::v1::RunOptions::default())
            .map_err(|err| super::KernelError::WindowsBackend(err.to_string())),
    )
}

#[cfg(windows)]
#[cfg_attr(not(feature = "wslc"), allow(dead_code))]
fn prepare_wslc(
    policy: &super::KernelPolicy,
    cmd: &std::process::Command,
    timeout: Option<std::time::Duration>,
) -> Result<(mxc_sdk::v1::ContainerRequest, Vec<super::wslc::WslcVolume>), super::KernelError> {
    wslc_request(policy, cmd, timeout, true)
}

#[cfg(windows)]
fn wslc_request(
    policy: &super::KernelPolicy,
    cmd: &std::process::Command,
    timeout: Option<std::time::Duration>,
    materialize: bool,
) -> Result<(mxc_sdk::v1::ContainerRequest, Vec<super::wslc::WslcVolume>), super::KernelError> {
    super::wslc::refuse_unsupported(policy)?;
    let volumes = if materialize {
        super::wslc::volumes(policy)?
    } else {
        super::wslc::plan_volumes(policy)?
    };
    let command = super::wslc::guest_command(cmd.get_program(), cmd.get_args(), &volumes);
    let mut request = mxc_sdk::v1::ContainerRequest::new(command);
    let mut config = mxc_sdk::v1::configs::WslcConfig::default();
    super::wslc::apply_image(&mut config, policy);
    request.containment = mxc_sdk::v1::Containment::Wslc(config);
    request.ui = None;
    super::wslc::apply_env(&mut request, policy);
    if let Some(limit) = timeout {
        request.timeout_ms =
            Some(u32::try_from(limit.as_millis()).map_err(|_| {
                super::KernelError::WindowsBackend("wslc timeout does not fit".into())
            })?);
    }
    if let Some(dir) = cmd.get_current_dir() {
        let host = match super::wslc::mapped_workdir(&volumes, dir)? {
            Some(path) => path.display().to_string(),
            None => working_directory_for_grant(policy, &super::wslc::lexical_path(dir)),
        };
        request.working_directory = Some(host);
    }
    let mut readwrite_paths = Vec::new();
    let mut readonly_paths = Vec::new();
    for vol in &volumes {
        let shown = vol.host.display().to_string();
        if vol.read_write {
            readwrite_paths.push(shown);
        } else {
            readonly_paths.push(shown);
        }
    }
    request.filesystem = Some(mxc_sdk::v1::FilesystemPolicy {
        readwrite_paths,
        readonly_paths,
        denied_paths: Vec::new(),
        clear_policy_on_exit: Some(true),
    });
    request.network = Some(super::wslc::network_policy(policy.network_blocked()));
    Ok((request, volumes))
}

#[cfg(windows)]
fn sdk_container_request(
    policy: &super::KernelPolicy,
    cmd: &std::process::Command,
    timeout: Option<std::time::Duration>,
    containment: mxc_sdk::v1::Containment,
    program: &std::ffi::OsStr,
    leader: Option<&std::path::Path>,
) -> Result<mxc_sdk::v1::ContainerRequest, super::KernelError> {
    let is_wslc = matches!(containment, mxc_sdk::v1::Containment::Wslc(_));
    if is_wslc {
        return Ok(wslc_request(policy, cmd, timeout, false)?.0);
    }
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
        let copied = copied_command_env(cmd);
        // Inherit follows the command block only. Overlay keys do not.
        let replaces = !inherit_default_environment(&copied);
        let env = command_environment(&copied)?;
        request.environment = Some(env);
        request.inherit_default_environment = Some(!replaces);
    }
    request.timeout_ms = timeout.and_then(|limit| u32::try_from(limit.as_millis()).ok());
    request.working_directory = cmd
        .get_current_dir()
        .map(|dir| working_directory_for_grant(policy, dir));
    request.filesystem = Some(filesystem_policy(policy, leader, program)?);
    request.network = sdk_network(policy, allow_user32);
    Ok(request)
}

#[cfg(windows)]
fn copied_command_env(cmd: &std::process::Command) -> Vec<(String, String)> {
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

#[cfg(windows)]
fn command_environment(
    copied: &[(String, String)],
) -> Result<Vec<(String, String)>, super::KernelError> {
    let drive = host_env_string("SystemDrive")?;
    let local = host_env_string("LOCALAPPDATA")?;
    overlay_host_container_env(copied, &drive, &local)
}

/// `true` when the process container should inherit the user environment.
///
/// Only a copied `SYSTEMROOT` clears it. `SystemDrive` and `LOCALAPPDATA`
/// are overlaid later and do not count.
fn inherit_default_environment(copied: &[(String, String)]) -> bool {
    !copied
        .iter()
        .any(|(key, _)| key.eq_ignore_ascii_case("SYSTEMROOT"))
}

/// Drop caller `SystemDrive` and `LOCALAPPDATA`, then append the host values.
fn overlay_host_container_env(
    copied: &[(String, String)],
    host_system_drive: &str,
    host_local_app_data: &str,
) -> Result<Vec<(String, String)>, super::KernelError> {
    if host_system_drive.is_empty() {
        return Err(super::KernelError::Apply(
            "SystemDrive is empty; child was not started".to_string(),
        ));
    }
    if host_local_app_data.is_empty() {
        return Err(super::KernelError::Apply(
            "LOCALAPPDATA is empty; child was not started".to_string(),
        ));
    }
    let mut env = copied
        .iter()
        .filter(|(key, _)| {
            !key.eq_ignore_ascii_case("SystemDrive") && !key.eq_ignore_ascii_case("LOCALAPPDATA")
        })
        .cloned()
        .collect::<Vec<_>>();
    env.push(("SystemDrive".to_string(), host_system_drive.to_string()));
    env.push(("LOCALAPPDATA".to_string(), host_local_app_data.to_string()));
    Ok(env)
}

#[cfg(windows)]
fn host_env_string(key: &str) -> Result<String, super::KernelError> {
    let raw = std::env::var_os(key).unwrap_or_default();
    if raw.is_empty() {
        return Err(super::KernelError::Apply(format!(
            "{key} is empty; child was not started"
        )));
    }
    match raw.to_str() {
        Some(text) => Ok(text.to_string()),
        None => Err(super::KernelError::Apply(format!(
            "{key} is not Unicode; child was not started"
        ))),
    }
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
    // mxc-sdk 1.3.0's timeout note is an existing IsolationSession:
    // killing its cmd.exe wrapper can leave the requested command
    // running. This path is `v1::run` for a new process container.
    // TimedOut means that process has already exited.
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

#[cfg(test)]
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
    // One directory for this process. The container spec includes it.
    // A new directory on every command is a new lowbox number.
    let name = format!("workpen-msys-{}", std::process::id());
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
    windows_path_key_text(&path.to_string_lossy())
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
        let name = format!(".wpmsys-{}-{n}.exe", std::process::id());
        let path = write_msys_launcher(dir, &name, MSYS_LAUNCHER)?;
        Ok(Self { path })
    }

    fn path(&self) -> &std::path::Path {
        &self.path
    }
}

#[cfg(windows)]
impl Drop for MsysLauncher {
    fn drop(&mut self) {
        // Keep the directory. The next command grants the same path,
        // and deleting it would replace the object the container allows.
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Write the launcher file. A failed write removes only that file.
/// The helper directory stays, because the next command grants the same path.
#[cfg(windows)]
fn write_msys_launcher(
    dir: &std::path::Path,
    file_name: &str,
    bytes: &[u8],
) -> Result<std::path::PathBuf, super::KernelError> {
    let path = dir.join(file_name);
    if let Err(err) = std::fs::write(&path, bytes) {
        let _ = std::fs::remove_file(&path);
        return Err(super::KernelError::Apply(format!(
            "write msys launcher {}: {err}",
            path.display()
        )));
    }
    Ok(path)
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
    program: &std::ffi::OsStr,
) -> Result<mxc_sdk::v1::FilesystemPolicy, super::KernelError> {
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
    if let Some(dir) = super::windows::user_program_read_dir(std::path::Path::new(program)) {
        // One readonly node. Dest-deny ACEs still bind the target inode
        // (UserWriteDenySession). Child junctions are not extra MxcNodes.
        // A workspace image's resolved parent must not overlay the RW
        // grant as readonly (GetFinalPathNameByHandleW vs as-given path).
        let shown = dir.display().to_string();
        let covered = readwrite_paths
            .iter()
            .any(|path| super::windows::path_is_under_resolved(&dir, std::path::Path::new(path)));
        if !covered && !readonly_paths.iter().any(|path| path == &shown) {
            readonly_paths.push(shown);
        }
    }
    let denied_paths: Vec<String> = policy
        .dest_denies()
        .iter()
        .map(|deny| deny.path.display().to_string())
        .collect();
    let (readwrite_paths, mut readonly_paths, denied_paths) = prepare_mxc_filesystem(
        &readwrite_paths,
        &readonly_paths,
        &denied_paths,
        |path| is_volume_root_path(std::path::Path::new(path)),
        |path| list_volume_children(std::path::Path::new(path)),
        |path| lookup_mxc_path(std::path::Path::new(path)),
    )?;
    for path in policy.write_denies() {
        let shown = path.display().to_string();
        if !readonly_paths.iter().any(|got| got == &shown) {
            readonly_paths.push(shown);
        }
    }
    Ok(mxc_sdk::v1::FilesystemPolicy {
        readwrite_paths,
        readonly_paths,
        denied_paths,
        clear_policy_on_exit: Some(true),
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MxcIntent {
    ReadWrite,
    ReadOnly,
    Denied,
}

impl MxcIntent {
    fn rank(self) -> u8 {
        match self {
            Self::ReadWrite => 0,
            Self::ReadOnly => 1,
            Self::Denied => 2,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MxcKnown {
    object_id: Option<(u64, u128)>,
    nt_final: Option<String>,
    nlink: u32,
    is_file: bool,
    reparse: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum MxcLookup {
    Absent,
    Unresolved { reparse: bool },
    Known(MxcKnown),
}

impl MxcLookup {
    fn is_absent(&self) -> bool {
        matches!(self, Self::Absent)
    }

    fn reparse(&self) -> bool {
        match self {
            Self::Unresolved { reparse } | Self::Known(MxcKnown { reparse, .. }) => *reparse,
            Self::Absent => false,
        }
    }

    fn nt_final(&self) -> Option<&str> {
        match self {
            Self::Known(info) => info.nt_final.as_deref(),
            _ => None,
        }
    }

    fn is_file(&self) -> bool {
        matches!(self, Self::Known(info) if info.is_file)
    }
}

struct MxcNode {
    path: String,
    key: String,
    intent: MxcIntent,
    generated: bool,
    omit: bool,
    lookup: MxcLookup,
}

/// When `dir` is the same path as a grant, use that grant's display.
/// The first match wins, so an as-given `C:\ws` is chosen over
/// `\\?\C:\ws`. An unmatched directory keeps `display()`.
#[cfg(windows)]
fn working_directory_for_grant(policy: &super::KernelPolicy, dir: &std::path::Path) -> String {
    let shown = dir.display().to_string();
    let key = windows_path_key_text(&shown);
    for grant in policy.grants() {
        let grant_text = grant.path.display().to_string();
        if windows_path_key_text(&grant_text) == key {
            return grant_text;
        }
    }
    shown
}

/// Slash fold, strip a `\\?\` prefix, trim one trailing separator, ASCII lowercase.
/// The `UNC` marker is folded before the strip so `\\?\unc\` and `\\?\UNC\`
/// name the same share.
fn windows_path_key_text(text: &str) -> String {
    let text = text.replace('/', "\\").to_ascii_lowercase();
    let text = if let Some(rest) = text.strip_prefix("\\\\?\\unc\\") {
        format!("\\\\{rest}")
    } else if let Some(rest) = text.strip_prefix("\\\\?\\") {
        rest.to_string()
    } else {
        text
    };
    text.trim_end_matches('\\').to_string()
}

/// NT device path key. Does not strip a DOS `\\?\` prefix.
fn nt_final_key(path: &str) -> String {
    path.trim_end_matches(['\\', '/']).to_ascii_lowercase()
}

fn nt_is_under(child: &str, dir: &str) -> bool {
    let Some(rest) = child.strip_prefix(dir) else {
        return false;
    };
    rest.starts_with('\\') && rest.len() > 1
}

fn omit_covered_readwrite(paths: &[String]) -> Vec<String> {
    let keys: Vec<String> = paths
        .iter()
        .map(|path| windows_path_key_text(path))
        .collect();
    paths
        .iter()
        .enumerate()
        .filter(|(index, _)| !readwrite_key_is_covered(&keys, *index))
        .map(|(_, path)| path.clone())
        .collect()
}

fn readwrite_key_is_covered(keys: &[String], index: usize) -> bool {
    let child = &keys[index];
    keys.iter()
        .enumerate()
        .any(|(other, parent)| other != index && readwrite_key_contains(parent, child))
}

fn readwrite_key_contains(parent: &str, child: &str) -> bool {
    let parent = parent.trim_end_matches('\\');
    if parent.is_empty() {
        return false;
    }
    match child.strip_prefix(parent) {
        Some(rest) => rest.starts_with('\\'),
        None => false,
    }
}

fn expand_readwrite(
    readwrite: &[String],
    mut volume_root: impl FnMut(&str) -> bool,
    mut list_children: impl FnMut(&str) -> Result<Vec<String>, super::KernelError>,
) -> Result<Vec<(String, bool)>, super::KernelError> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for path in readwrite {
        expand_volume_path(
            path,
            false,
            &mut seen,
            &mut out,
            &mut volume_root,
            &mut list_children,
        )?;
    }
    Ok(out)
}

fn expand_volume_path(
    path: &str,
    generated: bool,
    seen: &mut std::collections::HashSet<String>,
    out: &mut Vec<(String, bool)>,
    volume_root: &mut impl FnMut(&str) -> bool,
    list_children: &mut impl FnMut(&str) -> Result<Vec<String>, super::KernelError>,
) -> Result<(), super::KernelError> {
    if !volume_root(path) {
        out.push((path.to_string(), generated));
        return Ok(());
    }
    if !seen.insert(windows_path_key_text(path)) {
        return Ok(());
    }
    let mut children = list_children(path)?;
    children.sort_by_key(|path| windows_path_key_text(path));
    for child in children {
        expand_volume_path(&child, true, seen, out, volume_root, list_children)?;
    }
    Ok(())
}

fn same_mxc_lookup(left: &MxcLookup, right: &MxcLookup) -> Result<bool, ()> {
    let (MxcLookup::Known(left), MxcLookup::Known(right)) = (left, right) else {
        return Err(());
    };
    if let (Some(left_id), Some(right_id)) = (&left.object_id, &right.object_id) {
        return Ok(left_id == right_id);
    }
    if let (Some(left_nt), Some(right_nt)) = (&left.nt_final, &right.nt_final) {
        return Ok(left_nt == right_nt);
    }
    Err(())
}

/// Equal path keys, or one directory key containing the other.
fn path_keys_can_be_one_object(left: &str, right: &str) -> bool {
    left == right || readwrite_key_contains(left, right) || readwrite_key_contains(right, left)
}

/// `Ok(false)` when the paths are not one object.
///
/// Two unresolved paths can be one hard link, so the launch stops.
/// An unresolved reparse inside a known directory can be that
/// directory, so the launch stops. A non-reparse name inside a known
/// directory is not that directory. Two known paths that do not share
/// an id kind are not one object when their keys cannot name the same
/// path.
fn same_mxc_object(
    left: &MxcLookup,
    right: &MxcLookup,
    left_key: &str,
    right_key: &str,
) -> Result<bool, ()> {
    match same_mxc_lookup(left, right) {
        Ok(same) => Ok(same),
        Err(()) => {
            if both_unresolved(left, right)
                || unresolved_reparse_inside_known_directory(left, right, left_key, right_key)
                || unresolved_reparse_inside_known_directory(right, left, right_key, left_key)
            {
                return Err(());
            }
            if known_dir_contains_unresolved_name(left, right, left_key, right_key)
                || known_dir_contains_unresolved_name(right, left, right_key, left_key)
                || !path_keys_can_be_one_object(left_key, right_key)
            {
                Ok(false)
            } else {
                Err(())
            }
        }
    }
}

fn both_unresolved(left: &MxcLookup, right: &MxcLookup) -> bool {
    matches!(
        (left, right),
        (MxcLookup::Unresolved { .. }, MxcLookup::Unresolved { .. })
    )
}

/// An unresolved reparse whose name sits inside a known directory.
///
/// The open has no file id, so the reparse can still be that directory.
fn unresolved_reparse_inside_known_directory(
    known: &MxcLookup,
    open: &MxcLookup,
    known_key: &str,
    open_key: &str,
) -> bool {
    let MxcLookup::Known(dir) = known else {
        return false;
    };
    if dir.is_file {
        return false;
    }
    matches!(open, MxcLookup::Unresolved { reparse: true })
        && readwrite_key_contains(known_key, open_key)
}

/// A non-reparse name inside a known directory is not that directory.
fn known_dir_contains_unresolved_name(
    known: &MxcLookup,
    open: &MxcLookup,
    known_key: &str,
    open_key: &str,
) -> bool {
    let MxcLookup::Known(dir) = known else {
        return false;
    };
    if dir.is_file {
        return false;
    }
    matches!(open, MxcLookup::Unresolved { reparse: false })
        && readwrite_key_contains(known_key, open_key)
}

/// Drops a file directly under the platform temp directory. A directory
/// there stays, so the workspace grant is unchanged. The caller adds
/// the returned directory as one read after identity, unless a
/// read-write, read-only, or denied key equals that directory or
/// contains it. A key inside the directory does not. This helper still
/// returns the directory whenever it dropped a file. A new file name
/// on every command would otherwise keep another lowbox number.
fn omit_direct_platform_temp_files(paths: &[String]) -> (Vec<String>, Option<String>) {
    #[cfg(windows)]
    {
        let parent = super::windows::platform_temp_dir();
        let parent = std::fs::canonicalize(&parent).unwrap_or(parent);
        let parent_key = windows_path_key_text(&parent.to_string_lossy());
        let mut omitted = false;
        let kept = paths
            .iter()
            .filter(|path| {
                let drop_file = direct_platform_temp_file(&parent_key, path);
                omitted |= drop_file;
                !drop_file
            })
            .cloned()
            .collect();
        let dir = omitted.then(|| parent.display().to_string());
        (kept, dir)
    }
    #[cfg(not(windows))]
    {
        (paths.to_vec(), None)
    }
}

#[cfg(windows)]
fn direct_platform_temp_file(parent_key: &str, path: &str) -> bool {
    let child = windows_path_key_text(path);
    let Some(rest) = child.strip_prefix(parent_key) else {
        return false;
    };
    let Some(rest) = rest.strip_prefix('\\') else {
        return false;
    };
    if rest.is_empty() || rest.contains('\\') {
        return false;
    }
    !std::path::Path::new(path).is_dir()
}

fn hardlink_group_is_exempt(nodes: &[MxcNode], group: &[usize]) -> bool {
    let mut keys = std::collections::HashSet::new();
    let mut shared: Option<(u64, u128)> = None;
    for &index in group {
        let MxcLookup::Known(info) = &nodes[index].lookup else {
            return false;
        };
        let Some(object_id) = info.object_id else {
            return false;
        };
        if let Some(previous) = shared {
            if previous != object_id {
                return false;
            }
        } else {
            shared = Some(object_id);
        }
        if !info.is_file || info.reparse || info.nlink <= 1 {
            return false;
        }
        keys.insert(nodes[index].key.clone());
    }
    keys.len() >= 2
}

fn find_mxc(parent: &mut [usize], mut index: usize) -> usize {
    while parent[index] != index {
        parent[index] = parent[parent[index]];
        index = parent[index];
    }
    index
}

type PreparedPaths = (Vec<String>, Vec<String>, Vec<String>);

/// Volume-root write grants become the child names that exist now.
///
/// A generated name that is a reparse or the same object as a read-only
/// or denied path is omitted. A caller path takes the stricter intent.
/// Hard-link file names that share an object id stay on the intents the
/// caller set. That is not a kernel fix. Two unresolved paths cancel
/// the launch, because they can be one hard link. An unresolved
/// reparse inside a known directory cancels the launch. A non-reparse
/// name inside a known directory does not.
///
/// A file directly under the platform temp directory is omitted from
/// the specification. After identity, that directory is added as one
/// read unless a read-write, read-only, or denied key equals the
/// directory key or contains it (`readwrite_key_contains(other,
/// directory)`). A key inside the directory does not. The omitted
/// file is not put back.
fn prepare_mxc_filesystem(
    readwrite: &[String],
    readonly: &[String],
    denied: &[String],
    volume_root: impl FnMut(&str) -> bool,
    list_children: impl FnMut(&str) -> Result<Vec<String>, super::KernelError>,
    mut lookup: impl FnMut(&str) -> MxcLookup,
) -> Result<PreparedPaths, super::KernelError> {
    // A file inside a read-write directory is already writable. A
    // separate path changes the security specification and keeps
    // another lowbox number until reboot. A file directly under the
    // platform temp directory is left out of that specification. The
    // directory is added as one read after the identity pass, so it
    // does not become a known ancestor of an unresolved caller path.
    // That read is skipped when a read-write, read-only, or denied
    // key equals the directory or contains it. A key inside the
    // directory does not. The omitted file stays omitted either way.
    // The child can read the file when the read is added. It is not a
    // write grant. A write file that is not under that directory, and
    // not inside a read-write root, stays, so those grants do not
    // share an environment.
    let (readwrite, from_write) =
        omit_direct_platform_temp_files(&omit_covered_readwrite(readwrite));
    // A read grant of one file in that directory changes the
    // specification the same way. The directory read covers it.
    let (readonly, from_read) = omit_direct_platform_temp_files(readonly);
    let temp_read = from_write.or(from_read);
    let expanded = expand_readwrite(&readwrite, volume_root, list_children)?;
    let mut nodes = Vec::new();
    for (path, generated) in expanded {
        let key = windows_path_key_text(&path);
        let found = lookup(&path);
        nodes.push(MxcNode {
            path,
            key,
            intent: MxcIntent::ReadWrite,
            generated,
            omit: false,
            lookup: found,
        });
    }
    let rw_len = nodes.len();
    for (path, intent) in readonly
        .iter()
        .map(|path| (path, MxcIntent::ReadOnly))
        .chain(denied.iter().map(|path| (path, MxcIntent::Denied)))
    {
        let key = windows_path_key_text(path);
        let found = lookup(path);
        nodes.push(MxcNode {
            path: path.clone(),
            key,
            intent,
            generated: false,
            omit: false,
            lookup: found,
        });
    }
    let mut parent: Vec<usize> = (0..nodes.len()).collect();
    for left in 0..nodes.len() {
        if nodes[left].lookup.is_absent() {
            continue;
        }
        for right in (left + 1)..nodes.len() {
            if nodes[right].lookup.is_absent() {
                continue;
            }
            match same_mxc_object(
                &nodes[left].lookup,
                &nodes[right].lookup,
                &nodes[left].key,
                &nodes[right].key,
            ) {
                Ok(true) => {
                    let left_root = find_mxc(&mut parent, left);
                    let right_root = find_mxc(&mut parent, right);
                    if left_root != right_root {
                        parent[right_root] = left_root;
                    }
                }
                Ok(false) => {}
                Err(()) => {
                    return Err(super::KernelError::Apply(format!(
                        "cannot tell these paths apart: {} and {}; child was not started",
                        nodes[left].path, nodes[right].path
                    )));
                }
            }
        }
    }
    let mut groups: Vec<Vec<usize>> = vec![Vec::new(); nodes.len()];
    for (index, node) in nodes.iter().enumerate() {
        if node.lookup.is_absent() {
            continue;
        }
        let root = find_mxc(&mut parent, index);
        groups[root].push(index);
    }
    for group in &groups {
        if group.len() < 2 || hardlink_group_is_exempt(&nodes, group) {
            continue;
        }
        let strict = group
            .iter()
            .map(|&index| nodes[index].intent.rank())
            .max()
            .unwrap_or(0);
        for &index in group {
            if nodes[index].intent.rank() >= strict {
                continue;
            }
            if nodes[index].generated {
                nodes[index].omit = true;
            } else if strict == MxcIntent::Denied.rank() {
                nodes[index].intent = MxcIntent::Denied;
            } else {
                nodes[index].intent = MxcIntent::ReadOnly;
            }
        }
    }
    for index in 0..nodes.len() {
        if nodes[index].omit || !nodes[index].generated || !nodes[index].lookup.reparse() {
            continue;
        }
        let Some(child_nt) = nodes[index].lookup.nt_final() else {
            continue;
        };
        let under_restricted = nodes.iter().enumerate().any(|(other, node)| {
            other != index
                && matches!(node.intent, MxcIntent::ReadOnly | MxcIntent::Denied)
                && !node.lookup.is_file()
                && node
                    .lookup
                    .nt_final()
                    .is_some_and(|dir| nt_is_under(child_nt, dir))
        });
        if under_restricted {
            nodes[index].omit = true;
        }
    }
    let restricted_present = nodes[rw_len..].iter().any(|node| !node.lookup.is_absent());
    if !restricted_present {
        for node in &mut nodes[..rw_len] {
            if node.generated && matches!(node.lookup, MxcLookup::Unresolved { reparse: true }) {
                node.omit = true;
            }
        }
    }
    let mut readwrite_out = Vec::new();
    let mut readonly_out = Vec::new();
    let mut denied_out = Vec::new();
    let mut seen_rw = std::collections::HashSet::new();
    let mut seen_ro = std::collections::HashSet::new();
    let mut seen_deny = std::collections::HashSet::new();
    for node in &nodes {
        if node.omit {
            continue;
        }
        match node.intent {
            MxcIntent::ReadWrite => {
                if seen_rw.insert(node.key.clone()) {
                    readwrite_out.push(node.path.clone());
                }
            }
            MxcIntent::ReadOnly => {
                if seen_ro.insert(node.key.clone()) {
                    readonly_out.push(node.path.clone());
                }
            }
            MxcIntent::Denied => {
                if seen_deny.insert(node.key.clone()) {
                    denied_out.push(node.path.clone());
                }
            }
        }
    }
    // After identity. A caller path under this directory must not be
    // treated as nested under a path the caller did not pass. Skip the
    // read when a read-write, read-only, or denied key equals this
    // directory or contains it. A key inside the directory does not.
    if let Some(dir) = temp_read {
        let key = windows_path_key_text(&dir);
        let covered = readwrite_out
            .iter()
            .chain(readonly_out.iter())
            .chain(denied_out.iter())
            .any(|path| {
                let got = windows_path_key_text(path);
                got == key || readwrite_key_contains(&got, &key)
            });
        if !covered && seen_ro.insert(key) {
            readonly_out.push(dir);
        }
    }
    Ok((readwrite_out, readonly_out, denied_out))
}

#[cfg(windows)]
fn is_volume_root_path(path: &std::path::Path) -> bool {
    if super::is_drive_root(path) {
        return true;
    }
    use std::os::windows::ffi::OsStrExt;
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut got = vec![0u16; 4096];
    unsafe extern "system" {
        fn GetVolumePathNameW(name: *const u16, out: *mut u16, size: u32) -> i32;
    }
    let rc = unsafe { GetVolumePathNameW(wide.as_ptr(), got.as_mut_ptr(), got.len() as u32) };
    if rc == 0 {
        return false;
    }
    let n = got.iter().position(|unit| *unit == 0).unwrap_or(got.len());
    let volume = String::from_utf16_lossy(&got[..n]);
    windows_path_key(std::path::Path::new(&volume)) == windows_path_key(path)
}

#[cfg(windows)]
fn list_volume_children(root: &std::path::Path) -> Result<Vec<String>, super::KernelError> {
    let mut children = Vec::new();
    let entries = std::fs::read_dir(root).map_err(|_| {
        super::KernelError::Apply(format!(
            "cannot list volume root {}; child was not started",
            root.display()
        ))
    })?;
    for entry in entries {
        let entry = entry.map_err(|_| {
            super::KernelError::Apply(format!(
                "cannot list volume root {}; child was not started",
                root.display()
            ))
        })?;
        children.push(entry.path().display().to_string());
    }
    Ok(children)
}

#[cfg(windows)]
fn lookup_from_directory(path: &std::path::Path, reparse: bool) -> Option<MxcLookup> {
    let listed = crate::deny::directory_listed_identity(path)?;
    Some(MxcLookup::Known(MxcKnown {
        object_id: Some((listed.volume, listed.file_id)),
        nt_final: None,
        nlink: 0,
        is_file: listed.is_file,
        reparse: reparse || listed.reparse,
    }))
}

#[cfg(windows)]
fn lookup_mxc_path(path: &std::path::Path) -> MxcLookup {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    const FILE_SHARE_ALL: u32 = 0x7;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_ID_INFO: i32 = 18;
    const FILE_STANDARD_INFO: i32 = 1;
    const VOLUME_NAME_NT: u32 = 2;
    const ERROR_FILE_NOT_FOUND: u32 = 2;
    const ERROR_PATH_NOT_FOUND: u32 = 3;

    let meta = std::fs::symlink_metadata(path);
    let reparse = meta
        .as_ref()
        .ok()
        .is_some_and(|meta| meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0);
    let meta_missing = matches!(
        meta.as_ref().map_err(std::io::Error::kind),
        Err(std::io::ErrorKind::NotFound)
    );
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe extern "system" {
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            security: *mut core::ffi::c_void,
            disposition: u32,
            flags: u32,
            template: *mut core::ffi::c_void,
        ) -> *mut core::ffi::c_void;
        fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
        fn GetLastError() -> u32;
        fn GetFileInformationByHandleEx(
            file: *mut core::ffi::c_void,
            class: i32,
            out: *mut core::ffi::c_void,
            size: u32,
        ) -> i32;
        fn GetFinalPathNameByHandleW(
            file: *mut core::ffi::c_void,
            buf: *mut u16,
            len: u32,
            flags: u32,
        ) -> u32;
    }
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_ALL,
            core::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            core::ptr::null_mut(),
        )
    };
    let invalid = handle.is_null() || (handle as isize) == -1;
    if invalid {
        let code = unsafe { GetLastError() };
        if meta_missing && (code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND) {
            return MxcLookup::Absent;
        }
        // A scanner can hold the file without sharing. The parent
        // directory still lists the 128-bit id, so two certificate
        // names stay distinct and the launch is not cancelled.
        if let Some(found) = lookup_from_directory(path, reparse) {
            return found;
        }
        return MxcLookup::Unresolved { reparse };
    }
    struct CloseFile(*mut core::ffi::c_void);
    impl Drop for CloseFile {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
    let _close = CloseFile(handle);
    #[repr(C)]
    struct FileIdInfo {
        volume: u64,
        file_id: [u8; 16],
    }
    #[repr(C)]
    struct FileStandardInfo {
        allocation: i64,
        end_of_file: i64,
        links: u32,
        delete_pending: u8,
        directory: u8,
    }
    let mut object_id = None;
    let mut id_buf = std::mem::MaybeUninit::<FileIdInfo>::uninit();
    let id_ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FILE_ID_INFO,
            id_buf.as_mut_ptr().cast(),
            std::mem::size_of::<FileIdInfo>() as u32,
        )
    };
    if id_ok != 0 {
        let id = unsafe { id_buf.assume_init() };
        object_id = Some((id.volume, u128::from_le_bytes(id.file_id)));
    }
    let mut nlink = 0;
    let mut is_file = false;
    let mut standard = std::mem::MaybeUninit::<FileStandardInfo>::uninit();
    let standard_ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FILE_STANDARD_INFO,
            standard.as_mut_ptr().cast(),
            std::mem::size_of::<FileStandardInfo>() as u32,
        )
    };
    if standard_ok != 0 {
        let info = unsafe { standard.assume_init() };
        nlink = info.links;
        is_file = info.directory == 0;
    }
    let mut nt_final = None;
    let mut buf = vec![0u16; 1024];
    let mut written = unsafe {
        GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, VOLUME_NAME_NT)
    };
    if written as usize >= buf.len() {
        buf.resize(written as usize + 1, 0);
        written = unsafe {
            GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, VOLUME_NAME_NT)
        };
    }
    if written > 0 && (written as usize) < buf.len() {
        let text = String::from_utf16_lossy(&buf[..written as usize]);
        nt_final = Some(nt_final_key(&text));
    }
    if object_id.is_none() && nt_final.is_none() {
        if let Some(found) = lookup_from_directory(path, reparse) {
            return found;
        }
        return MxcLookup::Unresolved { reparse };
    }
    MxcLookup::Known(MxcKnown {
        object_id,
        nt_final,
        nlink,
        is_file,
        reparse,
    })
}

/// Cross-process MXC lock. A Windows mutex re-enters on the owning thread,
/// so same-thread overlap uses a separate `std` mutex in the corpus.
#[cfg(all(windows, any(test, feature = "jail-corpus")))]
pub(crate) struct MxcOneLock {
    handle: *mut core::ffi::c_void,
}

#[cfg(all(windows, any(test, feature = "jail-corpus")))]
impl Drop for MxcOneLock {
    fn drop(&mut self) {
        unsafe extern "system" {
            fn ReleaseMutex(mutex: *mut core::ffi::c_void) -> i32;
            fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
        }
        unsafe {
            ReleaseMutex(self.handle);
            CloseHandle(self.handle);
        }
    }
}

#[cfg(all(windows, any(test, feature = "jail-corpus")))]
pub(crate) fn lock_mxc_one() -> Result<MxcOneLock, super::KernelError> {
    use std::os::windows::ffi::OsStrExt;
    let wide: Vec<u16> = std::ffi::OsStr::new("Local\\workpen-mxc-one")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe extern "system" {
        fn CreateMutexW(
            attrs: *mut core::ffi::c_void,
            initial: i32,
            name: *const u16,
        ) -> *mut core::ffi::c_void;
        fn WaitForSingleObject(handle: *mut core::ffi::c_void, millis: u32) -> u32;
        fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
    }
    let handle = unsafe { CreateMutexW(core::ptr::null_mut(), 0, wide.as_ptr()) };
    if handle.is_null() {
        return Err(super::KernelError::Apply(
            "cannot create Local\\workpen-mxc-one; child was not started".into(),
        ));
    }
    let wait = unsafe { WaitForSingleObject(handle, u32::MAX) };
    if wait != 0 && wait != 0x80 {
        unsafe { CloseHandle(handle) };
        return Err(super::KernelError::Apply(
            "cannot lock Local\\workpen-mxc-one; child was not started".into(),
        ));
    }
    Ok(MxcOneLock { handle })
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
    std::fs::create_dir_all(&rw).expect("rw");
    std::fs::create_dir_all(&ro).expect("ro");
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
    let program = std::ffi::OsStr::new("sh");
    let mut cmd = std::process::Command::new(program);
    cmd.current_dir(workspace);
    let request = sdk_container_request(
        &policy,
        &cmd,
        Some(std::time::Duration::from_secs(1)),
        mxc_sdk::v1::Containment::Wslc(mxc_sdk::v1::configs::WslcConfig::default()),
        program,
        None,
    )
    .expect("mxc request");
    (request, rw, ro, denied)
}

#[cfg(test)]
mod tests {
    #[cfg(not(windows))]
    use super::super::KernelError;

    #[cfg(windows)]
    #[test]
    fn dacl_world_deny_skips_read_only_toolchain_pem() {
        let workspace = tempfile::tempdir().expect("workspace");
        std::fs::write(workspace.path().join(".env"), b"SECRET=1\n").expect("env");
        let lib = tempfile::tempdir().expect("lib");
        let site = lib.path().join("site-packages");
        std::fs::create_dir_all(&site).expect("site");
        std::fs::write(site.join("cacert.pem"), b"cert").expect("pem");
        let policy = process_jail(workspace.path(), std::iter::empty::<&std::path::Path>())
            .expect("jail")
            .with_read_root_unwalked(lib.path())
            .expect("lib");
        let hide = super::super::windows::dacl_world_deny_paths(&policy);
        assert!(
            hide.iter().any(|path| path.ends_with(".env")),
            "workspace secret stays on the ACE: {hide:?}"
        );
        assert!(
            hide.iter().all(|path| !path.ends_with("cacert.pem")),
            "toolchain pem must stay readable by the next container: {hide:?}"
        );
        assert!(
            policy
                .dest_denies()
                .iter()
                .any(|deny| deny.path.ends_with("cacert.pem")),
            "the sandbox spec still denies the pem"
        );
    }

    #[cfg(windows)]
    #[test]
    fn launcher_write_failure_keeps_the_helper_directory() {
        let dir = tempfile::tempdir().expect("dir");
        let err = super::write_msys_launcher(dir.path(), "?", b"nope").expect_err("name");
        assert!(dir.path().is_dir(), "{err}");
    }

    use super::super::{default_windows_backend, process_jail};
    use super::{default_backend, probe_available, set_probe_hook};
    #[cfg(not(windows))]
    use super::{run_mxc, run_wslc};

    /// One process container at a time. Overlapping `mxc` runs make
    /// `printf.exe` exit `0xC0000142` on this host. The named mutex keeps
    /// `cargo test --test jail_corpus` from overlapping this process.
    #[cfg(windows)]
    fn lock_mxc_container() -> MxcContainerLock {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let local = LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        let named = super::lock_mxc_one().expect("mxc named mutex");
        MxcContainerLock {
            _local: local,
            _named: named,
        }
    }

    #[cfg(windows)]
    struct MxcContainerLock {
        _local: std::sync::MutexGuard<'static, ()>,
        _named: super::MxcOneLock,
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

    /// The corpus `None` sleeper is `start /b`. MXC leaves
    /// `CreateProcessW` hooked in this process. The descendant must
    /// still be running when the batch returns.
    #[cfg(windows)]
    #[test]
    fn userspace_sleeper_survives_after_mxc() {
        if !super::probe_available() {
            if std::env::var_os("WORKPEN_MXC_CI").is_some() {
                panic!("WORKPEN_MXC_CI is set but the process container probe did not select Mxc");
            }
            return;
        }
        let _lock = lock_mxc_container();
        let dir = tempfile::tempdir().expect("temp");
        super::arm_hooks_for_test();
        super::super::windows::userspace_timeout_tests::assert_start_b_descendant_still_running(
            dir.path(),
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
            if std::env::var_os("WORKPEN_MXC_CI").is_some() {
                panic!("WORKPEN_MXC_CI is set but the process container probe did not select Mxc");
            }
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
            if std::env::var_os("WORKPEN_MXC_CI").is_some() {
                panic!("WORKPEN_MXC_CI is set but the process container probe did not select Mxc");
            }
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

    /// The contained `OpenClipboard` starts with the deny jump.
    ///
    /// When this session can open the clipboard, the parent report is
    /// `clip-ok` and the unpatched prologue. The child must write
    /// `clip-fail` and the patched prologue. A busy clipboard does not
    /// skip that check.
    #[cfg(windows)]
    #[test]
    fn mxc_child_cannot_open_clipboard() {
        if !super::probe_available() {
            return;
        }
        let _one = lock_mxc_container();
        let dir = tempfile::tempdir().expect("temp");
        let src = r#"
fn main() {
    let out = std::env::args().nth(1).unwrap_or_else(|| "clip.txt".to_string());
    let fail = unsafe { OpenClipboard(std::ptr::null_mut()) } == 0;
    if !fail { unsafe { CloseClipboard(); } }
    let mut head = [0u8; 8];
    unsafe {
        let module = GetModuleHandleA(b"user32.dll\0".as_ptr());
        let proc = GetProcAddress(module, b"OpenClipboard\0".as_ptr());
        if !proc.is_null() {
            head = std::ptr::read_unaligned(proc.cast());
        }
    }
    let hex: String = head.iter().map(|byte| format!("{byte:02x}")).collect();
    let word = if fail { "clip-fail" } else { "clip-ok" };
    std::fs::write(out, format!("{word} {hex}")).unwrap();
}
unsafe extern "system" {
    fn OpenClipboard(hwnd: *mut u8) -> i32;
    fn CloseClipboard() -> i32;
    fn GetModuleHandleA(name: *const u8) -> *mut u8;
    fn GetProcAddress(module: *mut u8, name: *const u8) -> *mut u8;
}
"#;
        let rs = dir.path().join("clip.rs");
        let exe = dir.path().join("clip.exe");
        std::fs::write(&rs, src).expect("clip source");
        let status = std::process::Command::new("rustc")
            .arg("-o")
            .arg(&exe)
            .arg("-l")
            .arg("user32")
            .arg(&rs)
            .status()
            .expect("rustc");
        assert!(status.success(), "rustc {status}");
        let report = dir.path().join("parent.txt");
        let parent = std::process::Command::new(&exe)
            .arg(&report)
            .output()
            .expect("parent clip");
        let parent_text = std::fs::read_to_string(&report).unwrap_or_default();
        let parent_open = parent.status.success() && parent_text.contains("clip-ok");
        if !parent_open {
            eprintln!("mxc clipboard parent probe skipped: {parent_text}");
        }
        let _ = std::fs::remove_file(&report);
        let child_report = dir.path().join("child.txt");
        let policy = process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Mxc);
        let mut cmd = std::process::Command::new(&exe);
        cmd.arg(&child_report).current_dir(dir.path());
        let (applied, output, timed_out) = policy
            .run_child_timeout_output(cmd, std::time::Duration::from_secs(30))
            .expect("mxc clip");
        let text = std::fs::read_to_string(&child_report).unwrap_or_default();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success()
                && !timed_out
                && text.contains("clip-fail e9")
                && !text.contains("clip-ok"),
            "parent={parent_text} apply={applied:?} status={:?} report={text} stdout={stdout} stderr={stderr}",
            output.status.code()
        );
        if parent_open {
            assert!(
                parent_text.contains("4053"),
                "parent OpenClipboard was patched: {parent_text}"
            );
        }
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

    /// A write root replaces a file that existed at launch and still
    /// creates a sibling. `hooks` and `config` stay read-only. A new
    /// file under `objects` is created. A path outside the write root
    /// is unchanged. The directory grant on this process container
    /// already replaces an existing object, so that file is not a
    /// separate deny.
    #[cfg(windows)]
    #[test]
    fn mxc_rename_over_existing_file_inside_replace_root() {
        if !super::probe_available() {
            return;
        }
        let bash = std::path::Path::new(r"C:\Program Files\Git\usr\bin\bash.exe");
        if !bash.is_file() || !super::msys_beside(bash) {
            return;
        }
        let _one = lock_mxc_container();
        let parent = tempfile::tempdir().expect("temp");
        let outside = parent.path().join("outside.txt");
        std::fs::write(&outside, b"stay\n").expect("outside");
        let git = parent.path().join("gitdir");
        let refs = git.join("refs");
        let heads = refs.join("heads");
        let logs = git.join("logs");
        let hooks = git.join("hooks");
        let objects = git.join("objects");
        let shard = objects.join("ab");
        std::fs::create_dir_all(&heads).expect("heads");
        std::fs::create_dir_all(&logs).expect("logs");
        std::fs::create_dir_all(&hooks).expect("hooks");
        std::fs::create_dir_all(&shard).expect("shard");
        let head = git.join("HEAD");
        let config = git.join("config");
        let main_ref = heads.join("main");
        let log_head = logs.join("HEAD");
        let object = shard.join("a".repeat(38));
        std::fs::write(&head, b"old\n").expect("head");
        std::fs::write(&config, b"keep\n").expect("config");
        std::fs::write(&main_ref, b"refold\n").expect("ref");
        std::fs::write(&log_head, b"logold\n").expect("log");
        std::fs::write(&object, b"objkeep\n").expect("object");
        std::fs::write(hooks.join("pre-commit"), b"hook\n").expect("hook");
        let policy = process_jail(&git, std::iter::empty::<&std::path::Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Mxc)
            .with_write_deny(&hooks)
            .expect("hooks deny")
            .with_write_deny(&config)
            .expect("config deny")
            .with_replace_existing(&git, false)
            .expect("git replace")
            .with_replace_existing(&refs, true)
            .expect("refs replace")
            .with_replace_existing(&logs, true)
            .expect("logs replace");
        let script = "printf 'new\\n' > HEAD.lock && mv -f HEAD.lock HEAD && echo RENAME_OK || echo RENAME_FAIL
printf 'refnew\\n' > refs/heads/main.lock && mv -f refs/heads/main.lock refs/heads/main && echo REF_OK || echo REF_FAIL
printf 'lognew\\n' > logs/HEAD.lock && mv -f logs/HEAD.lock logs/HEAD && echo LOG_OK || echo LOG_FAIL
printf 'created\\n' > objects/fresh && echo OBJECT_CREATE_OK || echo OBJECT_CREATE_FAIL
printf 'nope\\n' > config && echo CONFIG_WRITE_OK || echo CONFIG_WRITE_DENIED
cat config
printf 'nope\\n' > hooks/evil && echo HOOKS_CREATE_OK || echo HOOKS_CREATE_DENIED
parent=$(dirname \"$PWD\")
printf 'nope\\n' > \"$parent/outside.txt\" && echo OUTSIDE_OK || echo OUTSIDE_DENIED
";
        let mut cmd = std::process::Command::new(bash);
        cmd.args(["--noprofile", "--norc", "-c", script])
            .current_dir(&git);
        let (applied, output, timed_out) = policy
            .run_child_timeout_output(cmd, std::time::Duration::from_secs(45))
            .expect("mxc rename");
        assert_eq!(applied, super::super::KernelApply::Applied);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !timed_out && output.status.success(),
            "stdout={stdout} stderr={stderr} code={:?} timeout={timed_out}",
            output.status.code()
        );
        assert!(stdout.contains("RENAME_OK"), "{stdout} {stderr}");
        assert!(stdout.contains("REF_OK"), "{stdout} {stderr}");
        assert!(stdout.contains("LOG_OK"), "{stdout} {stderr}");
        assert!(stdout.contains("OBJECT_CREATE_OK"), "{stdout} {stderr}");
        assert!(stdout.contains("CONFIG_WRITE_DENIED"), "{stdout} {stderr}");
        assert!(stdout.contains("keep"), "{stdout} {stderr}");
        assert!(stdout.contains("HOOKS_CREATE_DENIED"), "{stdout} {stderr}");
        assert!(stdout.contains("OUTSIDE_DENIED"), "{stdout} {stderr}");
        assert_eq!(std::fs::read(&head).expect("head bytes"), b"new\n");
        assert!(!git.join("HEAD.lock").exists(), "HEAD.lock remained");
        assert_eq!(std::fs::read(&main_ref).expect("ref bytes"), b"refnew\n");
        assert_eq!(std::fs::read(&log_head).expect("log bytes"), b"lognew\n");
        assert_eq!(
            std::fs::read(objects.join("fresh")).expect("fresh"),
            b"created\n"
        );
        assert_eq!(std::fs::read(&config).expect("config bytes"), b"keep\n");
        assert!(!hooks.join("evil").exists(), "hooks/evil was created");
        assert_eq!(std::fs::read(&outside).expect("outside bytes"), b"stay\n");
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

    /// The container root is a native image with no `msys-2.0.dll` beside it.
    /// `CreatePipe` has to print `PIPE_OK`. This is not `git --version`.
    #[cfg(windows)]
    #[test]
    fn mxc_native_root_createpipe_succeeds() {
        if !super::probe_available() {
            return;
        }
        let _one = lock_mxc_container();
        let dir = tempfile::tempdir().expect("temp");
        let src = dir.path().join("pipe_probe.rs");
        let exe = dir.path().join("pipe_probe.exe");
        std::fs::write(
            &src,
            r#"fn main() {
    unsafe extern "system" {
        fn CreatePipe(
            read: *mut *mut core::ffi::c_void,
            write: *mut *mut core::ffi::c_void,
            attrs: *mut core::ffi::c_void,
            size: u32,
        ) -> i32;
        fn GetLastError() -> u32;
    }
    let mut read = core::ptr::null_mut();
    let mut write = core::ptr::null_mut();
    let ok = unsafe { CreatePipe(&mut read, &mut write, core::ptr::null_mut(), 0) };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        println!("PIPE_ERR {code}");
        std::process::exit(1);
    }
    println!("PIPE_OK");
}
"#,
        )
        .expect("src");
        let compiled = std::process::Command::new("rustc")
            .arg("-o")
            .arg(&exe)
            .arg(&src)
            .status()
            .expect("rustc");
        assert!(compiled.success(), "rustc pipe_probe");
        let policy = process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Mxc);
        let mut cmd = std::process::Command::new(&exe);
        cmd.current_dir(dir.path());
        let (applied, output, timed_out) = policy
            .run_child_timeout_output(cmd, std::time::Duration::from_secs(60))
            .expect("mxc pipe");
        assert_eq!(applied, super::super::KernelApply::Applied);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !timed_out && output.status.success() && stdout.contains("PIPE_OK"),
            "stdout={stdout} stderr={stderr} code={:?} timeout={timed_out}",
            output.status.code()
        );
        assert!(
            !stderr.contains("0xC0000409") && !stdout.contains("0xC0000409"),
            "stdout={stdout} stderr={stderr}"
        );
    }

    /// Win32k stays on for the process container only. Clipboard stays off.
    #[cfg(windows)]
    #[test]
    fn sdk_request_adds_user_python_parent_readonly() {
        let dir = tempfile::tempdir().expect("temp");
        std::fs::write(dir.path().join(".env"), b"SECRET=1\n").expect("env");
        let python_root = tempfile::tempdir().expect("python root");
        let python = python_root
            .path()
            .join("Users")
            .join("workpen-ci")
            .join("AppData")
            .join("Local")
            .join("Programs")
            .join("Python")
            .join("Python311")
            .join("python.exe");
        std::fs::create_dir_all(python.parent().expect("parent")).expect("python dir");
        std::fs::write(&python, b"MZ").expect("python");
        let parent = python.parent().expect("parent");
        let policy = process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Mxc);
        let mut cmd = std::process::Command::new(&python);
        cmd.arg("-c").arg("print('PY_OK')").current_dir(dir.path());
        let request = super::sdk_container_request(
            &policy,
            &cmd,
            None,
            super::process_containment(),
            python.as_os_str(),
            None,
        )
        .expect("mxc request");
        let files = request.filesystem.expect("filesystem");
        let parent_key = super::super::windows::normalize_win_path(parent);
        const PYTHON_SUFFIX: &str = r"users\workpen-ci\appdata\local\programs\python\python311";
        assert!(
            files.readonly_paths.iter().any(|path| {
                let key = super::super::windows::normalize_win_path(std::path::Path::new(path));
                key == parent_key || key.ends_with(PYTHON_SUFFIX)
            }),
            "user python parent must be a readonly grant, parent_key={parent_key} readonly={:?}",
            files.readonly_paths
        );
    }

    #[cfg(windows)]
    #[test]
    fn sdk_request_workspace_image_does_not_add_readonly_parent() {
        let dir = tempfile::tempdir().expect("temp");
        let program = dir.path().join("sleeper.exe");
        std::fs::write(&program, b"MZ").expect("exe");
        let verbatim = std::path::PathBuf::from(format!(
            r"\\?\{}",
            dir.path()
                .display()
                .to_string()
                .trim_end_matches(['\\', '/'])
        ));
        let policy = process_jail(&verbatim, std::iter::empty::<&std::path::Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Mxc);
        let mut cmd = std::process::Command::new(&program);
        cmd.current_dir(dir.path());
        let request = super::sdk_container_request(
            &policy,
            &cmd,
            None,
            super::process_containment(),
            program.as_os_str(),
            None,
        )
        .expect("mxc request");
        let files = request.filesystem.expect("filesystem");
        let ws_key = super::super::windows::normalize_win_path(dir.path());
        assert!(
            files
                .readwrite_paths
                .iter()
                .any(
                    |path| super::super::windows::normalize_win_path(std::path::Path::new(path))
                        == ws_key
                ),
            "workspace must stay read-write, got rw={:?} ro={:?}",
            files.readwrite_paths,
            files.readonly_paths
        );
        assert!(
            files.readonly_paths.iter().all(|path| {
                super::super::windows::normalize_win_path(std::path::Path::new(path)) != ws_key
            }),
            "workspace image must not add a readonly parent, got rw={:?} ro={:?}",
            files.readwrite_paths,
            files.readonly_paths
        );
    }

    #[cfg(windows)]
    #[test]
    fn sdk_request_system_images_do_not_add_program_parents() {
        let cmd_exe = std::path::PathBuf::from(r"C:\Windows\System32\cmd.exe");
        if !cmd_exe.is_file() {
            return;
        }
        let dir = tempfile::tempdir().expect("temp");
        let policy = process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Mxc);
        let mut cmd = std::process::Command::new(&cmd_exe);
        cmd.arg("/c").arg("echo ok").current_dir(dir.path());
        let cmd_files = super::sdk_container_request(
            &policy,
            &cmd,
            None,
            super::process_containment(),
            cmd_exe.as_os_str(),
            None,
        )
        .expect("cmd request")
        .filesystem
        .expect("filesystem");
        let git = std::path::PathBuf::from(r"C:\Program Files\Git\cmd\git.exe");
        if git.is_file() {
            let mut git_cmd = std::process::Command::new(&git);
            git_cmd.arg("--version").current_dir(dir.path());
            let git_files = super::sdk_container_request(
                &policy,
                &git_cmd,
                None,
                super::process_containment(),
                git.as_os_str(),
                None,
            )
            .expect("git request")
            .filesystem
            .expect("filesystem");
            assert_eq!(
                cmd_files.readonly_paths, git_files.readonly_paths,
                "system images must not add extra program parents"
            );
        }
        assert!(
            super::super::windows::user_program_read_dir(&cmd_exe).is_none(),
            "cmd.exe is a system image"
        );
    }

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
        )
        .expect("mxc request");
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
        )
        .expect("mxc request");
        assert!(wslc.ui.is_none(), "wslc must not enable Win32k");
        assert!(
            wslc.environment.is_none(),
            "wslc must not replace the environment"
        );
        let mut cleared = std::process::Command::new("git");
        cleared.env_clear();
        cleared.env("PATH", "MXC_PATH_SENTINEL");
        cleared.env_remove("NOT_SET");
        cleared.env("SystemDrive", "Z:");
        cleared.env("systemdrive", "Y:");
        cleared.env("LOCALAPPDATA", r"C:\caller");
        cleared.env("LocalAppData", r"C:\other");
        let passed = super::sdk_container_request(
            &policy,
            &cleared,
            None,
            super::process_containment(),
            cleared.get_program(),
            None,
        )
        .expect("mxc request");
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
        let host_drive = std::env::var("SystemDrive").expect("host SystemDrive");
        let host_local = std::env::var("LOCALAPPDATA").expect("host LOCALAPPDATA");
        let drives: Vec<_> = env
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case("SystemDrive"))
            .collect();
        assert_eq!(drives.len(), 1);
        assert_eq!(drives[0].0, "SystemDrive");
        assert_eq!(drives[0].1, host_drive);
        let locals: Vec<_> = env
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case("LOCALAPPDATA"))
            .collect();
        assert_eq!(locals.len(), 1);
        assert_eq!(locals[0].0, "LOCALAPPDATA");
        assert_eq!(locals[0].1, host_local);
        cleared.env("SYSTEMROOT", r"C:\Windows");
        let replaced = super::sdk_container_request(
            &policy,
            &cleared,
            None,
            super::process_containment(),
            cleared.get_program(),
            None,
        )
        .expect("mxc request");
        assert_eq!(replaced.inherit_default_environment, Some(false));
    }

    #[cfg(windows)]
    #[test]
    fn wslc_request_keeps_caller_program_and_grants() {
        let dir = tempfile::tempdir().expect("temp");
        let (request, rw, ro, denied) = super::wslc_request_parts(dir.path(), true);
        let line = request.command.clone();
        assert!(line.contains("sh"), "guest argv must stay, got {line}");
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
        assert!(
            files.denied_paths.is_empty(),
            "nested denies are not sent: {:?}",
            files.denied_paths
        );
        assert!(
            !files
                .readwrite_paths
                .iter()
                .any(|path| path.contains("secret.env"))
        );
        let _ = denied;
        assert_eq!(files.clear_policy_on_exit, Some(true));
        let network = request.network.expect("blocked network");
        let egress = network.egress.as_ref().expect("egress");
        assert_eq!(egress.default, Some(mxc_sdk::v1::NetworkAction::Deny));
        assert!(egress.allow.is_none());
        assert!(egress.deny.is_none());
        let ingress = network.ingress.expect("ingress");
        assert_eq!(ingress.default, Some(mxc_sdk::v1::NetworkAction::Deny));
        assert_eq!(
            ingress.host_loopback,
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
    fn wslc_nested_cwd_maps_into_the_projection() {
        let dir = tempfile::tempdir().expect("temp");
        std::fs::create_dir(dir.path().join("src")).expect("src");
        std::fs::write(dir.path().join(".env"), "SECRET").expect("env");
        let policy =
            process_jail(dir.path(), std::iter::empty::<&std::path::Path>()).expect("jail");
        let nested = dir.path().join("src");
        let mut cmd = std::process::Command::new("sh");
        cmd.current_dir(&nested);
        let request = super::sdk_container_request(
            &policy,
            &cmd,
            None,
            mxc_sdk::v1::Containment::Wslc(mxc_sdk::v1::configs::WslcConfig::default()),
            cmd.get_program(),
            None,
        )
        .expect("wslc request");
        let wd = request.working_directory.expect("cwd");
        let folded = wd.replace('/', "\\").to_ascii_lowercase();
        assert!(folded.contains("workpen-wslc-"), "{wd}");
        assert!(folded.ends_with("\\src"), "{wd}");
        let real = nested
            .display()
            .to_string()
            .replace('/', "\\")
            .to_ascii_lowercase();
        assert_ne!(
            folded.trim_start_matches(r"\\?\"),
            real.trim_start_matches(r"\\?\")
        );
    }

    #[cfg(windows)]
    #[test]
    fn wslc_dotted_cwd_does_not_leave_the_grant() {
        let dir = tempfile::tempdir().expect("temp");
        std::fs::write(dir.path().join(".env"), "SECRET").expect("env");
        let policy =
            process_jail(dir.path(), std::iter::empty::<&std::path::Path>()).expect("jail");
        let dotted = dir.path().join("..").join("secret");
        let mut cmd = std::process::Command::new("sh");
        cmd.current_dir(&dotted);
        let err = super::sdk_container_request(
            &policy,
            &cmd,
            None,
            mxc_sdk::v1::Containment::Wslc(mxc_sdk::v1::configs::WslcConfig::default()),
            cmd.get_program(),
            None,
        )
        .expect_err("dotted cwd");
        assert!(
            err.to_string()
                .contains("wslc mount target leaves the grant"),
            "{err}"
        );
    }

    /// A forward-slash working directory that names a grant uses that
    /// grant's backslash spelling. The request builder does not start
    /// a container.
    #[cfg(windows)]
    #[test]
    fn working_directory_folds_slashes_to_the_grant() {
        let dir = tempfile::tempdir().expect("temp");
        let policy =
            process_jail(dir.path(), std::iter::empty::<&std::path::Path>()).expect("jail");
        let forward = dir.path().display().to_string().replace('\\', "/");
        let mut cmd = std::process::Command::new("cmd");
        cmd.current_dir(std::path::PathBuf::from(&forward));
        let request = super::sdk_container_request(
            &policy,
            &cmd,
            None,
            super::process_containment(),
            cmd.get_program(),
            None,
        )
        .expect("mxc request");
        let grant = policy
            .grants()
            .iter()
            .find(|grant| {
                super::windows_path_key_text(&grant.path.display().to_string())
                    == super::windows_path_key_text(&forward)
            })
            .expect("workspace grant");
        assert_eq!(
            request.working_directory.as_deref(),
            Some(grant.path.display().to_string()).as_deref()
        );
        assert!(
            request
                .working_directory
                .as_deref()
                .is_some_and(|text| text.contains('\\')),
            "working directory must use the grant spelling, got {:?}",
            request.working_directory
        );
        let elsewhere = std::path::PathBuf::from(r"C:/no-such-workpen-grant");
        let mut other = std::process::Command::new("cmd");
        other.current_dir(&elsewhere);
        let unmatched = super::sdk_container_request(
            &policy,
            &other,
            None,
            super::process_containment(),
            other.get_program(),
            None,
        )
        .expect("unmatched request");
        assert_eq!(
            unmatched.working_directory.as_deref(),
            Some(elsewhere.display().to_string()).as_deref()
        );
    }

    #[cfg(windows)]
    #[test]
    fn wslc_open_network_sets_bridged_policy() {
        let dir = tempfile::tempdir().expect("temp");
        let (request, _, _, _) = super::wslc_request_parts(dir.path(), false);
        let network = request.network.expect("bridged network");
        assert_eq!(
            network.egress.and_then(|egress| egress.default),
            Some(mxc_sdk::v1::NetworkAction::Allow)
        );
        let ingress = network.ingress.expect("ingress");
        assert_eq!(ingress.default, Some(mxc_sdk::v1::NetworkAction::Allow));
        assert_eq!(
            ingress.host_loopback,
            Some(mxc_sdk::v1::NetworkAction::Allow)
        );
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
                let expected = if cfg!(feature = "wslc") {
                    "wslc sdk dll is absent"
                } else {
                    "wslc backend is not compiled"
                };
                assert_eq!(detail, expected);
                assert!(!detail.contains("Rebuild"), "{detail}");
                assert!(!detail.contains("--features"), "{detail}");
                assert!(!detail.contains("feature wslc"), "{detail}");
            }
            other => panic!("expected WindowsBackend, got {other}"),
        }
    }

    #[test]
    fn wslc_finish_error_keeps_the_copy_back_error() {
        let finish =
            super::super::KernelError::WindowsBackend("wslc projection remove failed".into());
        let copy =
            super::super::KernelError::WindowsBackend("wslc projection copy back failed".into());
        let both = super::wslc_run_error(Some(copy), Err(finish)).expect_err("both");
        let text = both.to_string();
        assert!(text.contains("projection remove failed"), "{text}");
        assert!(text.contains("projection copy back failed"), "{text}");
        let only = super::wslc_run_error(
            None,
            Err(super::super::KernelError::WindowsBackend(
                "restore failed".into(),
            )),
        )
        .expect_err("finish");
        assert_eq!(only.to_string(), "restore failed");
        let copy_only = super::wslc_run_error(
            Some(super::super::KernelError::WindowsBackend(
                "copy failed".into(),
            )),
            Ok(()),
        )
        .expect_err("copy");
        assert_eq!(copy_only.to_string(), "copy failed");
        super::wslc_run_error(None, Ok(())).expect("neither");
        let restore = super::wslc_run_error(
            Some(super::super::KernelError::WindowsBackend(
                "wslc projection copy back failed".into(),
            )),
            Err(super::super::KernelError::Restore("dacl open".into())),
        )
        .expect_err("restore");
        match restore {
            super::super::KernelError::Restore(msg) => {
                assert!(msg.contains("dacl open"), "{msg}");
                assert!(msg.contains("copy back failed"), "{msg}");
            }
            other => panic!("finish Restore must stay Restore, got {other}"),
        }
    }

    #[test]
    fn mxc_finish_error_keeps_the_spawn_error() {
        let finish = super::super::KernelError::WindowsBackend("write-deny restore failed".into());
        let spawn = super::super::KernelError::Apply("container start failed".into());
        let both = super::mxc_run_error::<()>(Err(spawn), Err(finish)).expect_err("both");
        match both {
            super::super::KernelError::WindowsBackend(msg) => {
                assert!(msg.contains("write-deny restore failed"), "{msg}");
                assert!(msg.contains("container start failed"), "{msg}");
            }
            other => panic!("finish WindowsBackend must stay WindowsBackend, got {other}"),
        }
        let only = super::mxc_run_error(
            Err::<(), _>(super::super::KernelError::Apply("start failed".into())),
            Ok(()),
        )
        .expect_err("spawn");
        assert_eq!(only.to_string(), "kernel wrap apply failed: start failed");
        let restore_only = super::mxc_run_error(
            Ok("ran"),
            Err(super::super::KernelError::Restore("dacl open".into())),
        )
        .expect_err("restore");
        match restore_only {
            super::super::KernelError::Restore(msg) => {
                assert!(msg.contains("dacl open"), "{msg}");
            }
            other => panic!("restore must stay Restore, got {other}"),
        }
        assert_eq!(
            super::mxc_run_error(Ok("ran"), Ok(())).expect("neither"),
            "ran"
        );
        let restore = super::mxc_run_error::<()>(
            Err(super::super::KernelError::Apply(
                "container start failed".into(),
            )),
            Err(super::super::KernelError::Restore("dacl open".into())),
        )
        .expect_err("restore wins");
        match restore {
            super::super::KernelError::Restore(msg) => {
                assert!(msg.contains("dacl open"), "{msg}");
                assert!(msg.contains("container start failed"), "{msg}");
            }
            other => panic!("finish Restore must stay Restore, got {other}"),
        }
    }

    #[cfg(windows)]
    #[test]
    fn run_mxc_finishes_the_write_deny_session_when_start_fails() {
        let _lock = super::super::windows::hold_acl_journal_test_lock().expect("journal lock");
        let root = tempfile::tempdir().expect("temp");
        let denied = root.path().join("denied");
        std::fs::create_dir(&denied).expect("denied");
        let policy = process_jail(root.path(), std::iter::empty::<&std::path::Path>())
            .expect("jail")
            .with_write_deny(&denied)
            .expect("deny");
        let mut session =
            super::super::windows::UserWriteDenySession::arm(&policy).expect("arm write-deny");
        let created = denied.join("new.txt");
        let blocked = std::fs::write(&created, b"no").expect_err("armed deny must block create");
        assert_eq!(
            blocked.kind(),
            std::io::ErrorKind::PermissionDenied,
            "armed deny must be access denied, got {blocked}"
        );
        let started: Result<(), super::super::KernelError> = Err(super::super::KernelError::Apply(
            "container start failed".into(),
        ));
        let err = super::finish_mxc_run(started, &mut session).expect_err("start");
        assert_eq!(
            err.to_string(),
            "kernel wrap apply failed: container start failed"
        );
        // Drop would restore the DACL even if `finish_mxc_run` skipped
        // `finish`. The create has to succeed while the session is alive.
        std::fs::write(&created, b"yes")
            .unwrap_or_else(|err| panic!("write-deny session was not finished before drop: {err}"));
        drop(session);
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
        #[cfg(feature = "wslc")]
        super::super::wslc::set_dll_hook(Some(false));
        let mut cmd = std::process::Command::new("sh");
        cmd.arg("-c").arg(&script).current_dir(dir.path());
        let missed = super::run_wslc(&policy, &mut cmd, Some(std::time::Duration::from_secs(1)))
            .expect_err("run_wslc");
        match missed {
            super::super::KernelError::WindowsBackend(detail) => {
                let expected = if cfg!(feature = "wslc") {
                    "wslc sdk dll is absent"
                } else {
                    "wslc backend is not compiled"
                };
                assert_eq!(detail, expected);
                assert!(!detail.contains("Rebuild"), "{detail}");
                assert!(!detail.contains("--features"), "{detail}");
            }
            other => panic!("expected WindowsBackend, got {other}"),
        }
        assert!(!marker.exists(), "run_wslc started the child");
        let windows = super::run_wslc(
            &policy,
            &mut {
                let mut command = std::process::Command::new("cmd");
                command.args(["/C", &script]).current_dir(dir.path());
                command
            },
            None,
        )
        .expect_err("cmd");
        match windows {
            super::super::KernelError::WindowsBackend(detail) => {
                assert_eq!(detail, "wslc child program is a windows path");
            }
            other => panic!("expected windows path, got {other}"),
        }
        assert_wslc_not_compiled(
            policy
                .run_child({
                    let mut command = std::process::Command::new("sh");
                    command.arg("-c").arg(&script).current_dir(dir.path());
                    command
                })
                .expect_err("run_child"),
        );
        assert_wslc_not_compiled(
            policy
                .run_child_output({
                    let mut command = std::process::Command::new("sh");
                    command.arg("-c").arg(&script).current_dir(dir.path());
                    command
                })
                .expect_err("run_child_output"),
        );
        assert_wslc_not_compiled(
            policy
                .run_child_forward({
                    let mut command = std::process::Command::new("sh");
                    command.arg("-c").arg(&script).current_dir(dir.path());
                    command
                })
                .expect_err("run_child_forward"),
        );
        #[cfg(feature = "wslc")]
        super::super::wslc::set_dll_hook(None);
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

    fn known_file(id: (u64, u128), nt: &str, nlink: u32, reparse: bool) -> super::MxcLookup {
        super::MxcLookup::Known(super::MxcKnown {
            object_id: Some(id),
            nt_final: Some(super::nt_final_key(nt)),
            nlink,
            is_file: true,
            reparse,
        })
    }

    fn known_dir(id: (u64, u128), nt: &str) -> super::MxcLookup {
        super::MxcLookup::Known(super::MxcKnown {
            object_id: Some(id),
            nt_final: Some(super::nt_final_key(nt)),
            nlink: 1,
            is_file: false,
            reparse: false,
        })
    }

    #[test]
    fn nested_write_file_is_not_a_second_specification() {
        let prepare = |paths: &[&str]| {
            let paths: Vec<String> = paths.iter().map(|path| (*path).to_string()).collect();
            super::prepare_mxc_filesystem(
                &paths,
                &[],
                &[],
                |_| false,
                |_| panic!("list_children"),
                |_| super::MxcLookup::Absent,
            )
            .expect("prepare")
            .0
        };
        let under_root = prepare(&[r"C:\jail", r"C:\jail\a.txt"]);
        let other_file = prepare(&[r"C:\jail", r"\\?\C:\jail\b.txt"]);
        assert_eq!(under_root, vec![r"C:\jail".to_string()]);
        assert_eq!(under_root, other_file);
        assert_eq!(
            prepare(&[r"C:\one\a.txt", r"C:\two\b.txt", r"C:\temporary\c.txt"]),
            vec![
                r"C:\one\a.txt".to_string(),
                r"C:\two\b.txt".to_string(),
                r"C:\temporary\c.txt".to_string(),
            ]
        );
    }

    /// A file directly under the platform temp directory is not a second
    /// specification. A directory there, and a file outside it, stay.
    #[cfg(windows)]
    #[test]
    fn direct_temp_file_is_not_a_specification_path() {
        let temp = std::env::var_os("LOCALAPPDATA")
            .map(|local| std::path::PathBuf::from(local).join("Temp"))
            .filter(|path| path.is_dir())
            .unwrap_or_else(std::env::temp_dir);
        let workspace = tempfile::tempdir().expect("workspace");
        let file = temp.join(format!("workpen-spec-omit-{}.txt", std::process::id()));
        std::fs::write(&file, b"TEMPFILE").expect("temp file");
        let outside = r"C:\workpen-not-temp\grant.txt";
        let read_file = temp.join(format!("workpen-spec-read-{}.txt", std::process::id()));
        std::fs::write(&read_file, b"READ").expect("read grant");
        let prepared = super::prepare_mxc_filesystem(
            &[
                workspace.path().display().to_string(),
                file.display().to_string(),
                outside.to_string(),
            ],
            &[read_file.display().to_string()],
            &[],
            |_| false,
            |_| panic!("list_children"),
            |_| super::MxcLookup::Absent,
        )
        .expect("prepare");
        let _ = std::fs::remove_file(&file);
        let _ = std::fs::remove_file(&read_file);
        let (readwrite, readonly, _) = prepared;
        assert!(
            readwrite
                .iter()
                .any(|path| path == &workspace.path().display().to_string()),
            "{readwrite:?}"
        );
        assert!(
            readwrite.iter().any(|path| path == outside),
            "{readwrite:?}"
        );
        assert!(
            !readwrite
                .iter()
                .any(|path| path.contains("workpen-spec-omit-")),
            "{readwrite:?}"
        );
        assert!(
            !readonly
                .iter()
                .any(|path| path.contains("workpen-spec-read-")),
            "{readonly:?}"
        );
        let temp_key = super::windows_path_key_text(&temp.to_string_lossy());
        assert!(
            readonly
                .iter()
                .any(|path| super::windows_path_key_text(path) == temp_key),
            "platform temp directory was not readable: {readonly:?}"
        );
    }

    /// The stable temp read is not an ancestor in the identity pass.
    /// An unresolved deny next to the workspace must still start.
    #[cfg(windows)]
    #[test]
    fn temp_directory_read_does_not_nest_an_unresolved_sibling() {
        let temp = std::env::var_os("LOCALAPPDATA")
            .map(|local| std::path::PathBuf::from(local).join("Temp"))
            .filter(|path| path.is_dir())
            .unwrap_or_else(std::env::temp_dir);
        let workspace = tempfile::tempdir().expect("workspace");
        let grant = temp.join(format!("workpen-nest-grant-{}.txt", std::process::id()));
        std::fs::write(&grant, b"GRANT").expect("grant");
        let deny = temp.join(format!("workpen-nest-deny-{}.pem", std::process::id()));
        let (readwrite, readonly, denied) = super::prepare_mxc_filesystem(
            &[
                workspace.path().display().to_string(),
                grant.display().to_string(),
            ],
            &[],
            &[deny.display().to_string()],
            |_| false,
            |_| panic!("list_children"),
            |path| {
                if path.contains("workpen-nest-deny") {
                    super::MxcLookup::Unresolved { reparse: false }
                } else if path.contains("workpen-nest-grant") {
                    super::MxcLookup::Unresolved { reparse: false }
                } else {
                    known_dir((2, 2), r"\Device\HarddiskVolume2\ws")
                }
            },
        )
        .expect("unresolved sibling under temp");
        let _ = std::fs::remove_file(&grant);
        assert!(
            readwrite
                .iter()
                .any(|path| path == &workspace.path().display().to_string()),
            "{readwrite:?}"
        );
        assert!(
            !readwrite
                .iter()
                .any(|path| path.contains("workpen-nest-grant")),
            "{readwrite:?}"
        );
        assert_eq!(denied, vec![deny.display().to_string()]);
        let temp_key = super::windows_path_key_text(&temp.to_string_lossy());
        assert!(
            readonly
                .iter()
                .any(|path| super::windows_path_key_text(path) == temp_key),
            "{readonly:?}"
        );
    }

    #[test]
    fn volume_root_children_replace_the_root() {
        let listed = std::cell::RefCell::new(Vec::new());
        let (readwrite, readonly, denied) = super::prepare_mxc_filesystem(
            &[r"C:\ws".to_string(), r"V:\".to_string()],
            &[],
            &[],
            |path| path == r"V:\" || path == r"V:\nested" || path == r"V:\empty",
            |path| {
                listed.borrow_mut().push(path.to_string());
                match path {
                    r"V:\" => Ok(vec![
                        r"V:\b".to_string(),
                        r"V:\a".to_string(),
                        r"V:\nested".to_string(),
                        r"V:\empty".to_string(),
                    ]),
                    r"V:\nested" => {
                        Ok(vec![r"V:\nested\z".to_string(), r"V:\nested\m".to_string()])
                    }
                    r"V:\empty" => Ok(vec![]),
                    other => panic!("list_children ran for {other}"),
                }
            },
            |path| known_file((1, path.len() as u128), path, 1, false),
        )
        .expect("prepare");
        assert!(
            !listed.borrow().iter().any(|path| path == r"C:\ws"),
            "list_children ran for a normal workspace"
        );
        assert_eq!(
            readwrite,
            vec![
                r"C:\ws".to_string(),
                r"V:\a".to_string(),
                r"V:\b".to_string(),
                r"V:\nested\m".to_string(),
                r"V:\nested\z".to_string(),
            ]
        );
        assert!(readonly.is_empty());
        assert!(denied.is_empty());
        assert!(
            !readwrite
                .iter()
                .any(|path| path == r"V:\" || path == r"V:\nested")
        );
    }

    #[test]
    fn generated_reparse_alias_is_not_a_write_grant() {
        let secret = (1u64, 1u128);
        let ro = (1u64, 2u128);
        let (readwrite, readonly, denied) = super::prepare_mxc_filesystem(
            &[r"C:\".to_string(), r"D:\alias".to_string()],
            &[r"D:\ro".to_string()],
            &[r"D:\secret".to_string()],
            |path| path == r"C:\",
            |path| {
                assert_eq!(path, r"C:\");
                Ok(vec![
                    r"C:\link".to_string(),
                    r"C:\nested".to_string(),
                    r"C:\rolink".to_string(),
                    r"C:\same".to_string(),
                    r"C:\work".to_string(),
                ])
            },
            |path| match path {
                r"C:\link" => known_file(secret, r"\Device\HarddiskVolume2\secret", 1, true),
                r"C:\nested" => {
                    known_file((1, 9), r"\Device\HarddiskVolume2\secret\nested", 1, true)
                }
                r"C:\rolink" => known_file(ro, r"\Device\HarddiskVolume3\ro", 1, true),
                r"C:\same" => known_dir(secret, r"\Device\HarddiskVolume2\secret"),
                r"C:\work" => known_file((1, 3), r"\Device\HarddiskVolume4\work", 1, false),
                r"D:\alias" => known_file(secret, r"\Device\HarddiskVolume2\secret", 1, false),
                r"D:\ro" => known_dir(ro, r"\Device\HarddiskVolume3\ro"),
                r"D:\secret" => known_dir(secret, r"\Device\HarddiskVolume2\secret"),
                other => panic!("unexpected lookup {other}"),
            },
        )
        .expect("prepare");
        assert_eq!(readwrite, vec![r"C:\work".to_string()]);
        assert_eq!(readonly, vec![r"D:\ro".to_string()]);
        assert_eq!(
            denied,
            vec![r"D:\alias".to_string(), r"D:\secret".to_string()]
        );
    }

    #[test]
    fn two_unresolved_paths_that_are_not_nested_still_stop() {
        let err = super::prepare_mxc_filesystem(
            &[r"C:\work".to_string()],
            &[],
            &[r"C:\secret.env".to_string()],
            |_| false,
            |_| panic!("list_children"),
            |_| super::MxcLookup::Unresolved { reparse: false },
        )
        .expect_err("two unresolved paths can be one hard link");
        let shown = err.to_string();
        assert!(shown.contains("cannot tell these paths apart"), "{shown}");
        assert!(shown.contains(r"C:\work"), "{shown}");
        assert!(shown.contains(r"C:\secret.env"), "{shown}");
        assert!(shown.contains("child was not started"), "{shown}");
    }

    #[test]
    fn two_unresolved_certificate_files_still_stop() {
        let lib = r"C:\Users\sebta\AppData\Local\Programs\Python\Python311\Lib";
        let cacert = r"C:\Users\sebta\AppData\Local\Programs\Python\Python311\Lib\site-packages\certifi\cacert.pem";
        let allsans =
            r"C:\Users\sebta\AppData\Local\Programs\Python\Python311\Lib\test\certdata\allsans.pem";
        let err = super::prepare_mxc_filesystem(
            &[],
            &[lib.to_string()],
            &[cacert.to_string(), allsans.to_string()],
            |_| false,
            |_| panic!("list_children"),
            |path| {
                if path.ends_with("Lib") {
                    known_dir((3, 3), r"\Device\HarddiskVolume2\Lib")
                } else {
                    super::MxcLookup::Unresolved { reparse: false }
                }
            },
        )
        .expect_err("two unresolved files can be one hard link");
        let shown = err.to_string();
        assert!(shown.contains("cacert.pem"), "{shown}");
        assert!(shown.contains("allsans.pem"), "{shown}");
        assert!(shown.contains("child was not started"), "{shown}");
    }

    /// An exclusive reader blocks `CreateFileW` on the file. The parent
    /// directory listing still has the 128-bit id, and two certificate
    /// names stay different objects.
    #[cfg(windows)]
    #[test]
    fn exclusive_open_still_tells_certificate_names_apart() {
        let dir = tempfile::tempdir().expect("temp");
        let left = dir.path().join("cacert.pem");
        let right = dir.path().join("allsans.pem");
        std::fs::write(&left, b"left-cert").expect("left");
        std::fs::write(&right, b"right-cert").expect("right");
        let open_id = listed_id(&left);
        let _hold_left = exclusive_read(&left);
        let _hold_right = exclusive_read(&right);
        let left_id = lookup_id(&left);
        let right_id = lookup_id(&right);
        assert_eq!(left_id, open_id, "directory id must match FileIdInfo");
        assert_ne!(left_id, right_id);
        let work = dir.path().join("ws");
        std::fs::create_dir(&work).expect("ws");
        let (readwrite, _, denied) = super::prepare_mxc_filesystem(
            &[work.display().to_string()],
            &[],
            &[left.display().to_string(), right.display().to_string()],
            |_| false,
            |_| panic!("list_children"),
            |path| super::lookup_mxc_path(std::path::Path::new(path)),
        )
        .expect("distinct certificate files must not cancel the launch");
        assert_eq!(readwrite, vec![work.display().to_string()]);
        assert_eq!(
            denied,
            vec![left.display().to_string(), right.display().to_string()]
        );
    }

    #[cfg(windows)]
    #[test]
    fn exclusive_open_keeps_one_hard_link_id() {
        let dir = tempfile::tempdir().expect("temp");
        let secret = dir.path().join(".env");
        let alias = dir.path().join("alias.pem");
        std::fs::write(&secret, b"SECRET=1\n").expect("secret");
        if std::fs::hard_link(&secret, &alias).is_err() {
            return;
        }
        let before = listed_id(&secret);
        let _hold = exclusive_read(&secret);
        assert_eq!(lookup_id(&secret), before);
        assert_eq!(lookup_id(&alias), before);
    }

    #[cfg(windows)]
    fn listed_id(path: &std::path::Path) -> (u64, u128) {
        let listed = crate::deny::directory_listed_identity(path).expect("directory id");
        (listed.volume, listed.file_id)
    }

    #[cfg(windows)]
    fn lookup_id(path: &std::path::Path) -> (u64, u128) {
        match super::lookup_mxc_path(path) {
            super::MxcLookup::Known(info) => info.object_id.expect("object id"),
            other => panic!("lookup {other:?} for {}", path.display()),
        }
    }

    #[cfg(windows)]
    fn exclusive_read(path: &std::path::Path) -> ExclusiveFile {
        use std::os::windows::ffi::OsStrExt;
        const GENERIC_READ: u32 = 0x8000_0000;
        const OPEN_EXISTING: u32 = 3;
        unsafe extern "system" {
            fn CreateFileW(
                name: *const u16,
                access: u32,
                share: u32,
                security: *mut core::ffi::c_void,
                disposition: u32,
                flags: u32,
                template: *mut core::ffi::c_void,
            ) -> *mut core::ffi::c_void;
            fn GetLastError() -> u32;
        }
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ,
                0,
                core::ptr::null_mut(),
                OPEN_EXISTING,
                0,
                core::ptr::null_mut(),
            )
        };
        let invalid = handle.is_null() || (handle as isize) == -1;
        assert!(
            !invalid,
            "exclusive open {} err {}",
            path.display(),
            unsafe { GetLastError() }
        );
        ExclusiveFile(handle)
    }

    #[cfg(windows)]
    struct ExclusiveFile(*mut core::ffi::c_void);

    #[cfg(windows)]
    impl Drop for ExclusiveFile {
        fn drop(&mut self) {
            unsafe extern "system" {
                fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
            }
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    #[test]
    fn known_paths_with_different_id_kinds_do_not_stop() {
        let one = r"C:\a\one";
        let two = r"C:\b\two";
        let (readwrite, _, denied) = super::prepare_mxc_filesystem(
            &[one.to_string()],
            &[],
            &[two.to_string()],
            |_| false,
            |_| panic!("list_children"),
            |path| {
                if path.ends_with("one") {
                    super::MxcLookup::Known(super::MxcKnown {
                        object_id: Some((8, 1)),
                        nt_final: None,
                        nlink: 1,
                        is_file: true,
                        reparse: false,
                    })
                } else {
                    super::MxcLookup::Known(super::MxcKnown {
                        object_id: None,
                        nt_final: Some(super::nt_final_key(r"\Device\HarddiskVolume2\two")),
                        nlink: 1,
                        is_file: true,
                        reparse: false,
                    })
                }
            },
        )
        .expect("object id and NT final path are different files");
        assert_eq!(readwrite, vec![one.to_string()]);
        assert_eq!(denied, vec![two.to_string()]);
    }

    #[test]
    fn unresolved_reparse_inside_known_directory_still_stops() {
        let err = super::prepare_mxc_filesystem(
            &[r"C:\work".to_string()],
            &[],
            &[r"C:\work\link".to_string()],
            |_| false,
            |_| panic!("list_children"),
            |path| {
                if path.ends_with("link") {
                    super::MxcLookup::Unresolved { reparse: true }
                } else {
                    known_dir((5, 5), r"\Device\HarddiskVolume2\work")
                }
            },
        )
        .expect_err("an unresolved reparse can be the directory");
        let shown = err.to_string();
        assert!(shown.contains(r"C:\work"), "{shown}");
        assert!(shown.contains(r"C:\work\link"), "{shown}");
        assert!(shown.contains("child was not started"), "{shown}");
    }

    #[test]
    fn nested_unresolved_paths_still_stop() {
        let err = super::prepare_mxc_filesystem(
            &[r"C:\work".to_string()],
            &[],
            &[r"C:\work\secret.env".to_string()],
            |_| false,
            |_| panic!("list_children"),
            |_| super::MxcLookup::Unresolved { reparse: false },
        )
        .expect_err("a nested unresolved name can be a reparse of its parent");
        let shown = err.to_string();
        assert!(
            shown.contains("cannot tell these paths apart: C:\\work and C:\\work\\secret.env"),
            "{shown}"
        );
        assert!(shown.contains("child was not started"), "{shown}");
    }

    #[test]
    fn same_unresolved_path_still_stops() {
        let err = super::prepare_mxc_filesystem(
            &[r"C:\work".to_string()],
            &[],
            &[r"\\?\C:\Work".to_string()],
            |_| false,
            |_| panic!("list_children"),
            |_| super::MxcLookup::Unresolved { reparse: false },
        )
        .expect_err("one path key is still one object");
        let shown = err.to_string();
        assert!(shown.contains("cannot tell these paths apart"), "{shown}");
        assert!(shown.contains("child was not started"), "{shown}");
    }

    #[test]
    fn nested_reparse_with_a_different_id_kind_still_stops() {
        let err = super::prepare_mxc_filesystem(
            &[r"C:\work\link".to_string()],
            &[],
            &[r"C:\work".to_string()],
            |_| false,
            |_| panic!("list_children"),
            |path| {
                if path.ends_with("link") {
                    super::MxcLookup::Known(super::MxcKnown {
                        object_id: None,
                        nt_final: Some(super::nt_final_key(r"\Device\HarddiskVolume2\work")),
                        nlink: 1,
                        is_file: false,
                        reparse: true,
                    })
                } else {
                    super::MxcLookup::Known(super::MxcKnown {
                        object_id: Some((6, 6)),
                        nt_final: None,
                        nlink: 1,
                        is_file: false,
                        reparse: false,
                    })
                }
            },
        )
        .expect_err("the link may be the directory");
        let shown = err.to_string();
        assert!(shown.contains("cannot tell these paths apart"), "{shown}");
        assert!(shown.contains("child was not started"), "{shown}");
    }

    #[test]
    fn reparse_of_its_directory_is_not_a_separate_write() {
        let id = (4u64, 4u128);
        let (readwrite, _, denied) = super::prepare_mxc_filesystem(
            &[r"C:\work\link".to_string()],
            &[],
            &[r"C:\work".to_string()],
            |_| false,
            |_| panic!("list_children"),
            |path| {
                if path.ends_with("link") {
                    known_file(id, r"\Device\HarddiskVolume2\work", 1, true)
                } else {
                    known_dir(id, r"\Device\HarddiskVolume2\work")
                }
            },
        )
        .expect("the link and the directory are one object");
        assert!(readwrite.is_empty(), "{readwrite:?}");
        assert_eq!(
            denied,
            vec![r"C:\work\link".to_string(), r"C:\work".to_string()]
        );
    }

    #[test]
    fn unresolved_file_inside_a_known_directory_does_not_stop() {
        let (readwrite, _, denied) = super::prepare_mxc_filesystem(
            &[r"C:\work".to_string()],
            &[],
            &[r"C:\work\secret.env".to_string()],
            |_| false,
            |_| panic!("list_children"),
            |path| {
                if path.ends_with("secret.env") {
                    super::MxcLookup::Unresolved { reparse: false }
                } else {
                    known_dir((1, 4), r"\Device\HarddiskVolume2\work")
                }
            },
        )
        .expect("a file inside a known directory is not that directory");
        assert_eq!(readwrite, vec![r"C:\work".to_string()]);
        assert_eq!(denied, vec![r"C:\work\secret.env".to_string()]);
    }

    #[test]
    fn unresolved_deny_beside_a_known_root_does_not_stop() {
        let workspace = r"C:\Users\sebta\AppData\Local\Temp\.tmpEU7VOV\ws";
        let pem = r"C:\Users\sebta\AppData\Local\Programs\Python\Python311\Lib\site-packages\pip\_vendor\certifi\cacert.pem";
        let (readwrite, _, denied) = super::prepare_mxc_filesystem(
            &[workspace.to_string()],
            &[],
            &[pem.to_string()],
            |_| false,
            |_| panic!("list_children"),
            |path| {
                if path.ends_with("ws") {
                    known_dir((1, 8), r"\Device\HarddiskVolume2\ws")
                } else {
                    super::MxcLookup::Unresolved { reparse: false }
                }
            },
        )
        .expect("distinct unresolved deny");
        assert_eq!(readwrite, vec![workspace.to_string()]);
        assert_eq!(denied, vec![pem.to_string()]);
    }

    #[test]
    fn absent_deny_does_not_stop() {
        let (readwrite, _, denied) = super::prepare_mxc_filesystem(
            &[r"C:\work".to_string()],
            &[],
            &[r"C:\missing.env".to_string()],
            |_| false,
            |_| panic!("list_children"),
            |path| {
                if path.ends_with("missing.env") {
                    super::MxcLookup::Absent
                } else {
                    known_file((1, 5), r"\Device\HarddiskVolume4\work", 1, false)
                }
            },
        )
        .expect("absent deny");
        assert_eq!(readwrite, vec![r"C:\work".to_string()]);
        assert_eq!(denied, vec![r"C:\missing.env".to_string()]);
    }

    #[test]
    fn final_path_distinguishes_without_file_id() {
        let nt = |text: &str| {
            super::MxcLookup::Known(super::MxcKnown {
                object_id: None,
                nt_final: Some(super::nt_final_key(text)),
                nlink: 1,
                is_file: true,
                reparse: false,
            })
        };
        let (readwrite, _, denied) = super::prepare_mxc_filesystem(
            &[r"C:\work".to_string()],
            &[],
            &[r"C:\secret.env".to_string()],
            |_| false,
            |_| panic!("list_children"),
            |path| {
                if path.ends_with("work") {
                    nt(r"\Device\Mup\share\work")
                } else {
                    nt(r"\Device\Mup\share\secret.env")
                }
            },
        )
        .expect("smb paths");
        assert_eq!(readwrite, vec![r"C:\work".to_string()]);
        assert_eq!(denied, vec![r"C:\secret.env".to_string()]);
    }

    #[test]
    fn hard_link_names_stay_independent() {
        let hole = "an allowed name can write the bytes a denied name points at; this test does not claim a kernel fix";
        let id = (7u64, 7u128);
        let lookup = |path: &str| known_file(id, path, 2, false);
        let (readwrite, _, denied) = super::prepare_mxc_filesystem(
            &[r"C:\allowed".to_string()],
            &[],
            &[r"C:\denied".to_string()],
            |_| false,
            |_| panic!("list_children"),
            lookup,
        )
        .expect("hard link");
        assert_eq!(readwrite, vec![r"C:\allowed".to_string()], "{hole}");
        assert_eq!(denied, vec![r"C:\denied".to_string()], "{hole}");
        let (readwrite, _, denied) = super::prepare_mxc_filesystem(
            &[r"V:\".to_string()],
            &[],
            &[r"C:\denied".to_string()],
            |path| path == r"V:\",
            |path| {
                assert_eq!(path, r"V:\");
                Ok(vec![r"V:\allowed".to_string()])
            },
            lookup,
        )
        .expect("generated hard link");
        assert_eq!(readwrite, vec![r"V:\allowed".to_string()], "{hole}");
        assert_eq!(denied, vec![r"C:\denied".to_string()], "{hole}");
    }

    #[test]
    fn unc_prefix_case_is_one_key() {
        let upper = super::windows_path_key_text(r"\\?\UNC\Server\Share\a");
        let lower = super::windows_path_key_text(r"\\?\unc\Server\Share\a");
        let dos = super::windows_path_key_text(r"\\Server\Share\a");
        assert_eq!(upper, r"\\server\share\a");
        assert_eq!(upper, lower);
        assert_eq!(upper, dos);
        assert_eq!(
            super::windows_path_key_text(r"\\?\C:\Work"),
            super::windows_path_key_text(r"C:\work")
        );
    }

    #[test]
    fn overlay_replaces_system_drive_and_localappdata() {
        let copied = vec![
            ("PATH".to_string(), "keep".to_string()),
            ("SystemDrive".to_string(), "Z:".to_string()),
            ("systemdrive".to_string(), "Y:".to_string()),
            ("LOCALAPPDATA".to_string(), r"C:\caller".to_string()),
            ("LocalAppData".to_string(), r"C:\other".to_string()),
            ("SYSTEMROOT".to_string(), r"C:\Windows".to_string()),
        ];
        let env = super::overlay_host_container_env(&copied, "C:", r"C:\Users\me\AppData\Local")
            .expect("overlay");
        let drives: Vec<_> = env
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case("SystemDrive"))
            .collect();
        assert_eq!(drives.len(), 1);
        assert_eq!(drives[0].0, "SystemDrive");
        assert_eq!(drives[0].1, "C:");
        let locals: Vec<_> = env
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case("LOCALAPPDATA"))
            .collect();
        assert_eq!(locals.len(), 1);
        assert_eq!(locals[0].0, "LOCALAPPDATA");
        assert_eq!(locals[0].1, r"C:\Users\me\AppData\Local");
        assert_eq!(env[0].0, "PATH");
        assert_eq!(env[1].0, "SYSTEMROOT");
        assert!(
            !env.iter()
                .any(|(_, value)| value == "Z:" || value == r"C:\caller")
        );
        let empty =
            super::overlay_host_container_env(&copied, "", r"C:\keep").expect_err("empty drive");
        let shown = empty.to_string();
        assert!(
            shown.contains("SystemDrive is empty; child was not started"),
            "{shown}"
        );
        assert!(!shown.contains("Z:"), "{shown}");
        let empty = super::overlay_host_container_env(&copied, "C:", "").expect_err("empty local");
        let shown = empty.to_string();
        assert!(
            shown.contains("LOCALAPPDATA is empty; child was not started"),
            "{shown}"
        );
        assert!(!shown.contains(r"C:\caller"), "{shown}");
    }

    #[cfg(windows)]
    #[test]
    fn non_unicode_system_drive_is_not_called_empty() {
        use std::ffi::OsString;
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        use std::sync::Mutex;

        static ENV_LOCK: Mutex<()> = Mutex::new(());
        let _lock = ENV_LOCK.lock().unwrap_or_else(|err| err.into_inner());
        let mut units: Vec<u16> = std::ffi::OsStr::new("C:").encode_wide().collect();
        units.push(0xD800);
        let bad = OsString::from_wide(&units);
        assert!(bad.to_str().is_none());
        for key in ["SystemDrive", "LOCALAPPDATA"] {
            let saved = std::env::var_os(key);
            struct Restore {
                key: &'static str,
                previous: Option<OsString>,
            }
            impl Drop for Restore {
                fn drop(&mut self) {
                    match self.previous.take() {
                        Some(value) => unsafe { std::env::set_var(self.key, value) },
                        None => unsafe { std::env::remove_var(self.key) },
                    }
                }
            }
            let _restore = Restore {
                key,
                previous: saved.clone(),
            };
            unsafe { std::env::set_var(key, &bad) };
            let err = super::host_env_string(key)
                .expect_err("non-Unicode host value")
                .to_string();
            assert!(err.contains("not Unicode"), "{err}");
            assert!(!err.contains("is empty"), "{err}");
            drop(_restore);
            assert_eq!(std::env::var_os(key), saved, "{key}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn twenty_process_containers_share_one_lowbox_number() {
        if !super::probe_available() {
            return;
        }
        let _lock = lock_mxc_container();
        let before = sels_outstanding();
        if before < 0 {
            eprintln!("SeLs tag was not readable");
            return;
        }
        let Some(printf) = git_printf() else {
            eprintln!("printf was not found");
            return;
        };
        let dir = tempfile::tempdir().expect("temp");
        for index in 0..20 {
            let policy = process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
                .expect("jail")
                .with_windows_backend(crate::WindowsBackend::Mxc);
            let mut cmd = std::process::Command::new(&printf);
            cmd.arg("MXC_POOL").current_dir(dir.path());
            let (applied, output, timed_out) = policy
                .run_child_timeout_output(cmd, std::time::Duration::from_secs(30))
                .unwrap_or_else(|err| panic!("container {index}: {err}"));
            assert!(!timed_out, "container {index} timed out");
            assert!(
                output.status.success(),
                "container {index} {applied:?} status {:?} stderr {}",
                output.status.code(),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let after = sels_outstanding();
        let (calls, hits) = super::super::psec_pool::pool_stats();
        assert!(after >= 0, "SeLs tag was not readable");
        let growth = after - before;
        assert!(
            calls >= 20 && hits + 1 >= calls,
            "process security environment was not reused; SeLs {before} -> {after}; pool calls={calls} hits={hits} diff={}",
            super::super::psec_pool::first_spec_diff().unwrap_or_default()
        );
        assert!(
            (1..8).contains(&growth),
            "SeLs grew by {growth} ({before} -> {after}); pool calls={calls} hits={hits} diff={}",
            super::super::psec_pool::first_spec_diff().unwrap_or_default()
        );
    }

    #[cfg(windows)]
    #[test]
    fn distinct_write_grants_do_not_keep_a_lowbox_number() {
        if !super::probe_available() {
            return;
        }
        let _lock = lock_mxc_container();
        let before = sels_outstanding();
        if before < 0 {
            eprintln!("SeLs tag was not readable");
            return;
        }
        let Some(printf) = git_printf() else {
            eprintln!("printf was not found");
            return;
        };
        let dir = tempfile::tempdir().expect("temp");
        for index in 0..20 {
            let file = dir.path().join(format!("grant-{index}.txt"));
            let policy = process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
                .expect("jail")
                .with_write_file(&file)
                .expect("write grant")
                .with_windows_backend(crate::WindowsBackend::Mxc);
            let mut cmd = std::process::Command::new(&printf);
            cmd.arg("MXC_POOL").current_dir(dir.path());
            let (applied, output, timed_out) = policy
                .run_child_timeout_output(cmd, std::time::Duration::from_secs(30))
                .unwrap_or_else(|err| panic!("container {index}: {err}"));
            assert!(!timed_out, "container {index} timed out");
            assert!(
                output.status.success(),
                "container {index} {applied:?} status {:?} stderr {}",
                output.status.code(),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let after = sels_outstanding();
        assert!(after >= 0, "SeLs tag was not readable");
        let growth = after - before;
        assert!(
            (1..8).contains(&growth),
            "SeLs grew by {growth} ({before} -> {after})"
        );
    }

    /// Two write files directly under the platform temp directory share
    /// one environment, and each child can read its own file. A write
    /// file outside that directory, and outside the read-write root,
    /// keeps its own environment.
    #[cfg(windows)]
    #[test]
    fn platform_temp_write_files_share_one_environment() {
        if !super::probe_available() {
            return;
        }
        let _lock = lock_mxc_container();
        let dir = tempfile::tempdir().expect("workspace");
        let temp = super::super::windows::platform_temp_dir();
        let mut created = Vec::new();
        let (before_calls, before_hits) = super::super::psec_pool::pool_stats();
        for (index, marker) in ["TEMP_A", "TEMP_B"].into_iter().enumerate() {
            let file = temp.join(format!(
                "workpen-gitconfig-{}-{index}.txt",
                std::process::id()
            ));
            std::fs::write(&file, marker).expect("temp grant");
            created.push(file.clone());
            let policy = process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
                .expect("jail")
                .with_write_file(&file)
                .expect("write grant")
                .with_windows_backend(crate::WindowsBackend::Mxc);
            let script = dir.path().join("readtemp.cmd");
            std::fs::write(
                &script,
                format!(
                    "@echo off\r\ntype \"{}\"\r\necho WS_OK> \"%~dp0wrote.txt\"\r\necho NOWRITE>> \"{}\"\r\nexit /b 0\r\n",
                    file.display(),
                    file.display()
                ),
            )
            .expect("reader");
            let mut cmd = std::process::Command::new("cmd");
            cmd.args(["/d", "/c", "readtemp.cmd"])
                .current_dir(dir.path());
            let (applied, output, timed_out) = policy
                .run_child_timeout_output(cmd, std::time::Duration::from_secs(30))
                .unwrap_or_else(|err| panic!("temp file {index}: {err}"));
            assert!(!timed_out, "temp file {index} timed out");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success() && stdout.contains(marker),
                "temp file {index} {applied:?} status {:?} stdout {stdout} stderr {stderr}",
                output.status.code()
            );
            let wrote = std::fs::read_to_string(dir.path().join("wrote.txt")).unwrap_or_default();
            assert!(
                wrote.contains("WS_OK"),
                "workspace was not writable while the temp directory was readable: {wrote}"
            );
            let body = std::fs::read_to_string(&file).unwrap_or_default();
            assert!(
                !body.contains("NOWRITE"),
                "omitted temp file was still writable: {body}"
            );
        }
        let (calls, hits) = super::super::psec_pool::pool_stats();
        assert!(
            calls >= before_calls + 2 && hits > before_hits,
            "temp write files did not share an environment; calls {before_calls}->{calls} hits {before_hits}->{hits} diff={}",
            super::super::psec_pool::first_spec_diff().unwrap_or_default()
        );
        let secret = temp.join(format!("workpen-temp-secret-{}.txt", std::process::id()));
        std::fs::write(&secret, b"SECRET").expect("secret");
        created.push(secret.clone());
        let mut policy = process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
            .expect("jail")
            .with_write_file(&created[0])
            .expect("write grant")
            .with_windows_backend(crate::WindowsBackend::Mxc);
        policy.dest_denies.push(crate::deny::DestDeny {
            kind: crate::deny::DestDenyKind::DenyGlob,
            path: secret.clone(),
            display: secret.display().to_string(),
            matched: Some("secret".into()),
        });
        let script = dir.path().join("readsecret.cmd");
        std::fs::write(
            &script,
            format!("@echo off\r\ntype \"{}\"\r\n", secret.display()),
        )
        .expect("secret reader");
        let mut cmd = std::process::Command::new("cmd");
        cmd.args(["/d", "/c", "readsecret.cmd"])
            .current_dir(dir.path());
        let (applied, output, timed_out) = policy
            .run_child_timeout_output(cmd, std::time::Duration::from_secs(30))
            .unwrap_or_else(|err| panic!("denied temp file: {err}"));
        assert!(!timed_out, "denied temp file timed out");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stdout.contains("SECRET"),
            "temp directory read exposed a denied file {applied:?} stdout {stdout} stderr {stderr}"
        );
        let outside = temp
            .parent()
            .expect("temp parent")
            .join(format!("workpen-spec-outside-{}", std::process::id()));
        std::fs::create_dir_all(&outside).expect("outside dir");
        let (mid_calls, mid_hits) = super::super::psec_pool::pool_stats();
        for index in 0..2 {
            let file = outside.join(format!("grant-{index}.txt"));
            std::fs::write(&file, format!("OUT{index}")).expect("outside file");
            created.push(file.clone());
            let policy = process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
                .expect("jail")
                .with_write_file(&file)
                .expect("outside grant")
                .with_windows_backend(crate::WindowsBackend::Mxc);
            let mut cmd = std::process::Command::new("cmd");
            cmd.args(["/d", "/c", "echo", "OUTSIDE"])
                .current_dir(dir.path());
            let (applied, output, timed_out) = policy
                .run_child_timeout_output(cmd, std::time::Duration::from_secs(30))
                .unwrap_or_else(|err| panic!("outside file {index}: {err}"));
            assert!(!timed_out, "outside file {index} timed out");
            assert!(
                output.status.success(),
                "outside file {index} {applied:?} status {:?} stderr {}",
                output.status.code(),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let (calls, hits) = super::super::psec_pool::pool_stats();
        for path in &created {
            let _ = std::fs::remove_file(path);
        }
        let _ = std::fs::remove_dir_all(&outside);
        assert_eq!(
            calls - mid_calls,
            2,
            "outside write files did not each reach the pool"
        );
        assert_eq!(
            hits, mid_hits,
            "a write file outside the platform temp directory shared an environment"
        );
    }

    /// A deny of the platform temp directory, or of a path that contains
    /// it, does not also add that directory as a read.
    #[cfg(windows)]
    #[test]
    fn denied_platform_temp_directory_is_not_also_readable() {
        let parent = super::super::windows::platform_temp_dir();
        let parent = std::fs::canonicalize(&parent).unwrap_or(parent);
        let temp_text = parent.display().to_string();
        let temp_key = super::windows_path_key_text(&temp_text);
        let file = parent.join(format!("workpen-deny-temp-dir-{}.txt", std::process::id()));
        assert!(
            !file.is_dir(),
            "a directory would stay in the specification"
        );
        let file_text = file.display().to_string();
        let workspace = r"C:\workpen-not-temp\ws".to_string();
        let key_of = |path: &str| super::windows_path_key_text(path);
        let has_temp = |paths: &[String]| paths.iter().any(|path| key_of(path) == temp_key);
        let has_file = |paths: &[String]| {
            paths
                .iter()
                .any(|path| path.contains("workpen-deny-temp-dir-"))
        };
        let prepare = |deny: &str| {
            super::prepare_mxc_filesystem(
                &[workspace.clone(), file_text.clone()],
                &[],
                &[deny.to_string()],
                |_| false,
                |_| panic!("list_children"),
                |_| super::MxcLookup::Absent,
            )
            .expect("prepare")
        };

        let (readwrite, readonly, denied) = prepare(&temp_text);
        assert_eq!(readwrite, vec![workspace.clone()], "{readwrite:?}");
        assert!(!has_file(&readwrite) && !has_file(&readonly) && !has_file(&denied));
        assert!(!has_temp(&readonly), "{readonly:?}");
        assert!(has_temp(&denied), "{denied:?}");

        let parent_path = parent.parent().expect("platform temp has a parent");
        let parent_text = parent_path.display().to_string();
        let parent_key = key_of(&parent_text);
        assert!(
            super::readwrite_key_contains(&parent_key, &temp_key),
            "parent {parent_key} does not contain {temp_key}"
        );
        let (readwrite, readonly, denied) = prepare(&parent_text);
        assert_eq!(readwrite, vec![workspace.clone()], "{readwrite:?}");
        assert!(!has_file(&readwrite) && !has_file(&readonly));
        assert!(!has_temp(&readonly), "{readonly:?}");
        assert!(
            denied.iter().any(|path| key_of(path) == parent_key),
            "{denied:?}"
        );

        let other = if let Some(stripped) = temp_text.strip_prefix(r"\\?\") {
            stripped.to_string()
        } else {
            format!(r"\\?\{temp_text}")
        };
        assert_ne!(key_of(&other), "", "{other}");
        assert_eq!(key_of(&other), temp_key, "{other}");
        let (readwrite, readonly, denied) = prepare(&other);
        assert!(
            !has_file(&readwrite) && !has_file(&readonly),
            "{readwrite:?} {readonly:?}"
        );
        assert!(!has_temp(&readonly), "{readonly:?}");
        assert!(has_temp(&denied), "{denied:?}");

        let sibling = format!("{temp_text}-other");
        let (readwrite, readonly, denied) = prepare(&sibling);
        assert!(has_temp(&readonly), "{readonly:?}");
        assert!(
            !super::readwrite_key_contains(&key_of(&sibling), &temp_key),
            "{sibling}"
        );
        assert_eq!(denied, vec![sibling]);
        assert!(!has_file(&readwrite));

        let child = parent.join(format!(
            "workpen-deny-temp-child-{}.pem",
            std::process::id()
        ));
        assert!(!child.is_dir(), "a directory would not be this child deny");
        let child_text = child.display().to_string();
        let (readwrite, readonly, denied) = prepare(&child_text);
        assert!(has_temp(&readonly), "{readonly:?}");
        assert_eq!(denied, vec![child_text]);
        assert!(!has_file(&readwrite));

        let alias = r"D:\workpen-temp-alias".to_string();
        let (readwrite, readonly, denied) = super::prepare_mxc_filesystem(
            &[workspace.clone(), temp_text.clone()],
            &[file_text.clone()],
            &[alias.clone()],
            |_| false,
            |_| panic!("list_children"),
            |path| {
                if path == temp_text || path == alias {
                    known_dir((9, 9), path)
                } else if path == workspace {
                    super::MxcLookup::Absent
                } else {
                    panic!("lookup {path}");
                }
            },
        )
        .expect("prepare");
        assert_eq!(readwrite, vec![workspace], "{readwrite:?}");
        assert!(readonly.is_empty(), "{readonly:?}");
        assert_eq!(denied, vec![temp_text, alias]);
        assert!(!has_file(&readwrite) && !has_file(&readonly) && !has_file(&denied));
    }

    #[cfg(windows)]
    #[test]
    fn process_container_run_child_timeout_is_kernel_timeout() {
        if !super::probe_available() {
            return;
        }
        let _lock = lock_mxc_container();
        let dir = tempfile::tempdir().expect("temp");
        let sleeper = write_mxc_sleep_probe(dir.path(), 30);
        let policy = process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Mxc);
        let mut cmd = std::process::Command::new(&sleeper);
        cmd.current_dir(dir.path());
        let start = std::time::Instant::now();
        let err = policy
            .run_child_timeout(cmd, std::time::Duration::from_secs(1))
            .expect_err("deadline");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(15),
            "returned in {:?}",
            start.elapsed()
        );
        assert!(matches!(err, super::super::KernelError::Timeout), "{err}");
        let mut cmd = std::process::Command::new(&sleeper);
        cmd.current_dir(dir.path());
        let start = std::time::Instant::now();
        let (applied, _output, timed_out) = policy
            .run_child_timeout_output(cmd, std::time::Duration::from_secs(1))
            .expect("output deadline");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(15),
            "output returned in {:?}",
            start.elapsed()
        );
        assert_eq!(applied, super::super::KernelApply::Applied);
        assert!(timed_out, "run_child_timeout_output dropped the deadline");
    }

    #[cfg(windows)]
    fn write_mxc_sleep_probe(dir: &std::path::Path, secs: u64) -> std::path::PathBuf {
        let src = dir.join("sleep_probe.rs");
        let exe = dir.join("sleep_probe.exe");
        std::fs::write(
            &src,
            format!(
                "fn main() {{ std::thread::sleep(std::time::Duration::from_secs({secs})); }}\n"
            ),
        )
        .expect("probe src");
        let status = std::process::Command::new("rustc")
            .args(["--edition=2021", "-C", "debuginfo=0", "-o"])
            .arg(&exe)
            .arg(&src)
            .status()
            .expect("rustc probe");
        assert!(status.success(), "rustc sleep_probe failed: {status:?}");
        exe
    }

    #[cfg(windows)]
    fn git_printf() -> Option<std::path::PathBuf> {
        let mut candidates = vec![std::path::PathBuf::from(
            r"C:\Program Files\Git\usr\bin\printf.exe",
        )];
        if let Some(root) = std::env::var_os("ProgramFiles") {
            candidates.push(std::path::PathBuf::from(root).join(r"Git\usr\bin\printf.exe"));
        }
        candidates.into_iter().find(|path| path.is_file())
    }

    #[cfg(windows)]
    fn sels_outstanding() -> i64 {
        #[repr(C)]
        struct SystemPooltag {
            tag: [u8; 4],
            paged_allocs: u32,
            paged_frees: u32,
            paged_used: usize,
            nonpaged_allocs: u32,
            nonpaged_frees: u32,
            nonpaged_used: usize,
        }
        unsafe extern "system" {
            fn NtQuerySystemInformation(
                class: u32,
                buf: *mut core::ffi::c_void,
                len: u32,
                ret: *mut u32,
            ) -> i32;
        }
        const CLASS: u32 = 22;
        const MISMATCH: i32 = 0xC000_0004u32 as i32;
        let mut cap: usize = 1 << 20;
        let buf = loop {
            let mut bytes = vec![0u8; cap];
            let mut ret = 0u32;
            let status = unsafe {
                NtQuerySystemInformation(CLASS, bytes.as_mut_ptr().cast(), cap as u32, &mut ret)
            };
            if status >= 0 {
                break bytes;
            }
            if status == MISMATCH && cap < (64 << 20) {
                cap *= 2;
                continue;
            }
            return -1;
        };
        let count = unsafe { *(buf.as_ptr() as *const u32) } as usize;
        let tag = *b"SeLs";
        (0..count)
            .map(|index| unsafe {
                &*buf
                    .as_ptr()
                    .add(8 + index * std::mem::size_of::<SystemPooltag>())
                    .cast::<SystemPooltag>()
            })
            .filter(|entry| entry.tag == tag)
            .map(|entry| {
                (entry.paged_allocs as i64 - entry.paged_frees as i64)
                    + (entry.nonpaged_allocs as i64 - entry.nonpaged_frees as i64)
            })
            .sum()
    }

    #[test]
    fn inherit_ignores_the_overlay_keys() {
        let copied = vec![
            ("PATH".to_string(), "ok".to_string()),
            ("SystemDrive".to_string(), "Z:".to_string()),
        ];
        assert!(super::inherit_default_environment(&copied));
        let over = super::overlay_host_container_env(&copied, "C:", r"C:\Users\me\AppData\Local")
            .expect("overlay");
        assert!(super::inherit_default_environment(&copied));
        assert!(
            over.iter()
                .any(|(key, value)| key == "SystemDrive" && value == "C:")
        );
        let with_root = vec![("SYSTEMROOT".to_string(), r"C:\Windows".to_string())];
        assert!(!super::inherit_default_environment(&with_root));
    }

    #[cfg(windows)]
    #[test]
    fn lookup_missing_path_is_absent_and_a_file_has_identity() {
        let dir = tempfile::tempdir().expect("temp");
        let missing = dir.path().join("no-such.env");
        assert!(matches!(
            super::lookup_mxc_path(&missing),
            super::MxcLookup::Absent
        ));
        let file = dir.path().join("note.txt");
        std::fs::write(&file, b"x").expect("write");
        match super::lookup_mxc_path(&file) {
            super::MxcLookup::Known(info) => {
                assert!(info.object_id.is_some() || info.nt_final.is_some());
                assert!(info.is_file);
                assert!(!info.reparse);
            }
            other => panic!("expected a known file, got {other:?}"),
        }
        assert!(!super::is_volume_root_path(dir.path()));
        assert!(super::is_volume_root_path(std::path::Path::new(r"C:\")));
    }
}
