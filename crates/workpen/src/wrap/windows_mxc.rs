//! MXC and WSLC child dispatch.
//!
//! Windows release builds compile this with feature `mxc`. Unit tests
//! also compile it off Windows so one process can see both probe
//! answers. Feature `nono` owns the parent module. No MXC SDK crate is
//! linked. These functions do not spawn the token jail and do not write
//! an ACL journal.

#[cfg(test)]
use std::cell::Cell;
#[cfg(test)]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// `run_mxc` detail when the SDK is not linked.
pub const MXC_SDK_MISSING: &str = "mxc sdk is not linked";
/// `run_wslc` detail when the SDK is not linked.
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

/// Whether MXC can jail a child. False while the SDK is not linked.
///
/// A test hook on this thread can force either answer. The first call
/// does not stick.
#[must_use]
pub fn probe_available() -> bool {
    #[cfg(test)]
    {
        let owner = HOOK_OWNER.load(Ordering::SeqCst);
        if owner != 0 && owner == thread_token() {
            return HOOK_VALUE.load(Ordering::SeqCst);
        }
    }
    false
}

/// [`crate::WindowsBackend::None`] while `run_mxc` cannot return `Ok`.
#[must_use]
pub fn default_backend() -> crate::WindowsBackend {
    // The probe may select Mxc only when `run_mxc` can return Ok.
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

/// Fail closed. Does not start `cmd`, apply a token, or write a journal.
pub fn run_mxc(
    policy: &super::KernelPolicy,
    cmd: &mut std::process::Command,
    timeout: Option<std::time::Duration>,
) -> ChildRun {
    // The SDK is not linked. Do not call the token spawn.
    let _ = (policy, cmd, timeout);
    Err(super::KernelError::WindowsBackend(MXC_SDK_MISSING.into()))
}

/// Fail closed. Does not start `cmd`, apply a token, or write a journal.
pub fn run_wslc(
    policy: &super::KernelPolicy,
    cmd: &mut std::process::Command,
    timeout: Option<std::time::Duration>,
) -> ChildRun {
    let _ = (policy, cmd, timeout);
    Err(super::KernelError::WindowsBackend(WSLC_SDK_MISSING.into()))
}

#[cfg(test)]
mod tests {
    use super::super::{KernelError, default_windows_backend, process_jail};
    use super::{default_backend, probe_available, run_mxc, run_wslc, set_probe_hook};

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
        assert_eq!(default_backend(), crate::WindowsBackend::None);
        assert_eq!(default_windows_backend(), crate::WindowsBackend::None);
        let dir = tempfile::tempdir().expect("temp");
        let policy =
            process_jail(dir.path(), std::iter::empty::<&std::path::Path>()).expect("jail");
        assert_eq!(policy.windows_backend(), crate::WindowsBackend::None);

        set_probe_hook(Some(false));
        assert!(!probe_available());
        assert_eq!(default_backend(), crate::WindowsBackend::None);
        assert_eq!(default_windows_backend(), crate::WindowsBackend::None);
        let disarmed =
            process_jail(dir.path(), std::iter::empty::<&std::path::Path>()).expect("jail");
        assert_eq!(disarmed.windows_backend(), crate::WindowsBackend::None);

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
