//! Which Windows jail `run_child` uses. Feature `nono` is not required
//! to name a backend. Applying one is.

/// Windows jail for `KernelPolicy::run_child` (feature `nono`).
///
/// Auto follows `default_windows_backend`: [`Self::Mxc`] when the
/// process-container probe succeeds, and [`Self::None`] otherwise.
/// Unix `run_child` stores the value and still uses Landlock or
/// Seatbelt, except [`Self::Docker`], which starts the guest when
/// feature `docker` is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WindowsBackend {
    /// No OS jail after argv dest-deny and child-env scrub.
    #[default]
    None,
    /// Microsoft process container. Feature `mxc` links `mxc-sdk` on Windows.
    Mxc,
    /// WSL container through the same SDK. Not the automatic choice.
    Wslc,
    /// Docker CLI (`docker run`, feature `docker`). Not the default.
    /// A read-write mount does not hide a secret file inside it.
    /// Spawn probes the local CLI, daemon, and image. It does not pull.
    /// A test hook can skip that probe or force it down.
    Docker,
    /// Write-restricted token, AppContainer, and the ACL journal.
    Token,
}
