//! MXC and WSLC child dispatch.
//!
//! Windows release builds compile this with feature `mxc` and link
//! `mxc-sdk` 1.1.0. Unit tests also compile it off Windows. Those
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
        run_sdk(policy, cmd, timeout, mxc_sdk::v1::Containment::Process)
    }
    #[cfg(not(windows))]
    {
        let _ = (policy, cmd, timeout);
        Err(super::KernelError::WindowsBackend(MXC_SDK_MISSING.into()))
    }
}

/// Run `cmd` in a WSL container. Does not apply a token or write a journal.
pub fn run_wslc(
    policy: &super::KernelPolicy,
    cmd: &mut std::process::Command,
    timeout: Option<std::time::Duration>,
) -> ChildRun {
    #[cfg(windows)]
    {
        run_sdk(
            policy,
            cmd,
            timeout,
            mxc_sdk::v1::Containment::Wslc(mxc_sdk::v1::configs::WslcConfig::default()),
        )
    }
    #[cfg(not(windows))]
    {
        let _ = (policy, cmd, timeout);
        Err(super::KernelError::WindowsBackend(WSLC_SDK_MISSING.into()))
    }
}

#[cfg(windows)]
fn run_sdk(
    policy: &super::KernelPolicy,
    cmd: &mut std::process::Command,
    timeout: Option<std::time::Duration>,
    containment: mxc_sdk::v1::Containment,
) -> ChildRun {
    let mut request = mxc_sdk::v1::ContainerRequest::new(command_line(cmd));
    request.containment = containment;
    request.timeout_ms = timeout.and_then(|limit| u32::try_from(limit.as_millis()).ok());
    request.working_directory = cmd.get_current_dir().map(|dir| dir.display().to_string());
    request.filesystem = Some(filesystem_policy(policy));
    if policy.network_blocked() {
        request.network = Some(mxc_sdk::v1::NetworkPolicy {
            egress: Some(mxc_sdk::v1::NetworkEgressPolicy {
                default: Some(mxc_sdk::v1::NetworkAction::Deny),
                ..mxc_sdk::v1::NetworkEgressPolicy::default()
            }),
            ..mxc_sdk::v1::NetworkPolicy::default()
        });
    }
    let result = mxc_sdk::v1::run(request, mxc_sdk::v1::RunOptions::default())
        .map_err(|err| super::KernelError::WindowsBackend(err.to_string()))?;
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

fn command_line(cmd: &std::process::Command) -> String {
    let mut parts = Vec::new();
    parts.push(quote_arg(&cmd.get_program().to_string_lossy()));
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
fn filesystem_policy(policy: &super::KernelPolicy) -> mxc_sdk::v1::FilesystemPolicy {
    let mut readwrite_paths = Vec::new();
    let mut readonly_paths = Vec::new();
    for grant in policy.grants() {
        let path = grant.path.display().to_string();
        match grant.access {
            super::KernelAccess::ReadWrite => readwrite_paths.push(path),
            super::KernelAccess::Read => readonly_paths.push(path),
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

#[cfg(test)]
mod tests {
    #[cfg(not(windows))]
    use super::super::KernelError;
    use super::super::{default_windows_backend, process_jail};
    use super::{default_backend, probe_available, set_probe_hook};
    #[cfg(not(windows))]
    use super::{run_mxc, run_wslc};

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
        assert_eq!(super::command_line(&cmd), "cmd /c \"echo hi\"");
    }
}
