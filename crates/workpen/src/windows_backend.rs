//! Which Windows jail `run_child` uses. Feature `nono` is not required
//! to name a backend. Applying one is.

/// Windows jail for `KernelPolicy::run_child` (feature `nono`).
///
/// Auto is [`Self::None`] in this release. Unix `run_child` stores the
/// value and still uses Landlock or Seatbelt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WindowsBackend {
    /// No OS jail after argv dest-deny and child-env scrub.
    #[default]
    None,
    /// Microsoft extension container. Not built.
    Mxc,
    /// WSL container. Not built.
    Wslc,
    /// Docker. Not built.
    Docker,
    /// Write-restricted token, AppContainer, and the ACL journal.
    Token,
}
