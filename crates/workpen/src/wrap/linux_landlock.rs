//! Linux Landlock for a one-file grant.
//!
//! nono `AccessMode` is read, write, or both. Read on a directory is
//! list plus read of every child. A second Landlock layer cannot add
//! traverse after that ruleset already handles execute and denies it.
//! This path builds one ruleset: the same file and directory rights
//! nono would install, plus execute on ancestor directories that are
//! not already covered by a directory grant.
//!
//! Landlock has no access right that walks a directory without that
//! execute. A path-beneath rule with that right also allows executing
//! other files beneath the directory. The ancestor rule stays execute.
//!
//! A blocked network with an empty `AccessNet` set does not fail this
//! ruleset. The caller installs the seccomp block that denies non-Unix
//! sockets. Kernels that do have `AccessNet` still handle TCP here, and
//! the caller adds the same seccomp block on top.
//!
//! Proxy-only is not that block. An empty `AccessNet` set returns before
//! `restrict_self`. When the set is present, the proxy port is one
//! `ConnectTcp` rule on this ruleset. The caller then installs the
//! TCP-only baseline. That baseline allows the socket. Landlock still
//! chooses the port.

use std::os::fd::{AsFd, OwnedFd};

use landlock::{
    Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, NetPort, PathBeneath, PathFd,
    Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus, Scope,
};

use super::KernelError;

/// Signal scope needs Landlock ABI V6. An older kernel is partial enforcement.
pub(super) fn landlock_is_full() -> bool {
    match nono::detect_abi() {
        Ok(detected) => detected.enforced_abi() >= landlock::ABI::V6,
        Err(_) => false,
    }
}

pub(super) fn apply_landlock_with_ancestors(
    caps: &nono::CapabilitySet,
    ancestors: &[std::path::PathBuf],
) -> Result<(), KernelError> {
    let detected = nono::detect_abi().map_err(|err| KernelError::Apply(err.to_string()))?;
    let abi = detected.enforced_abi();
    let mut built = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(abi))
        .map_err(|err| KernelError::Apply(format!("filesystem rights: {err}")))?;
    let mut connect_port = None;
    let mut bind_ports = Vec::new();
    match caps.network_mode() {
        nono::NetworkMode::AllowAll => {}
        nono::NetworkMode::Blocked => {
            let net = AccessNet::from_all(abi);
            if !net.is_empty() {
                built = built
                    .set_compatibility(CompatLevel::HardRequirement)
                    .handle_access(net)
                    .map_err(|err| KernelError::Apply(format!("network rights: {err}")))?;
            }
        }
        nono::NetworkMode::ProxyOnly {
            port,
            bind_ports: binds,
        } => {
            let net = AccessNet::from_all(abi);
            if net.is_empty() {
                return Err(KernelError::Apply(
                    "proxy-only on a file grant needs Landlock network rights (ABI V4); child was not started"
                        .into(),
                ));
            }
            built = built
                .set_compatibility(CompatLevel::HardRequirement)
                .handle_access(net)
                .map_err(|err| KernelError::Apply(format!("network rights: {err}")))?;
            connect_port = Some(*port);
            bind_ports = binds.clone();
        }
    }
    let scopes = landlock_scopes(caps, abi)?;
    if !scopes.is_empty() {
        built = built
            .set_compatibility(CompatLevel::HardRequirement)
            .scope(scopes)
            .map_err(|err| KernelError::Apply(format!("landlock scope: {err}")))?;
    }
    let mut ruleset = built
        .create()
        .map_err(|err| KernelError::Apply(format!("create ruleset: {err}")))?;
    for cap in caps.fs_capabilities() {
        let fd = PathFd::new(&cap.resolved)
            .map_err(|err| KernelError::Apply(format!("{}: {err}", cap.resolved.display())))?;
        let meta = fstat_path_fd(&fd, &cap.resolved)?;
        if meta.is_dir() == cap.is_file {
            return Err(KernelError::Apply(format!(
                "{}: grant type does not match the inode",
                cap.resolved.display()
            )));
        }
        let access = path_access(cap, abi, &meta)?;
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, access))
            .map_err(|err| KernelError::Apply(format!("{}: {err}", cap.resolved.display())))?;
    }
    let traverse = ancestor_walk_access();
    for dir in ancestors {
        let fd = PathFd::new(dir)
            .map_err(|err| KernelError::Apply(format!("{}: {err}", dir.display())))?;
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, traverse))
            .map_err(|err| KernelError::Apply(format!("{}: {err}", dir.display())))?;
    }
    if let Some(port) = connect_port {
        ruleset = ruleset
            .add_rule(NetPort::new(port, AccessNet::ConnectTcp))
            .map_err(|err| KernelError::Apply(format!("connect port {port}: {err}")))?;
        for port in bind_ports {
            ruleset = ruleset
                .add_rule(NetPort::new(port, AccessNet::BindTcp))
                .map_err(|err| KernelError::Apply(format!("bind port {port}: {err}")))?;
        }
    }
    let status = ruleset
        .restrict_self()
        .map_err(|err| KernelError::Apply(format!("landlock restrict: {err}")))?;
    if status.ruleset == RulesetStatus::NotEnforced {
        return Err(KernelError::Apply(
            "Landlock ruleset was not enforced".into(),
        ));
    }
    Ok(())
}

/// Walk right for an ancestor of a one-file grant.
///
/// Landlock has no access right that walks a directory without that
/// execute.
fn ancestor_walk_access() -> BitFlags<AccessFs> {
    AccessFs::Execute.into()
}

fn landlock_scopes(
    caps: &nono::CapabilitySet,
    abi: landlock::ABI,
) -> Result<BitFlags<Scope>, KernelError> {
    scopes_for_signal(caps.signal_mode(), caps.ipc_mode(), Scope::from_all(abi))
}

fn scopes_for_signal(
    signal: nono::SignalMode,
    ipc: nono::IpcMode,
    available: BitFlags<Scope>,
) -> Result<BitFlags<Scope>, KernelError> {
    let mut scopes = BitFlags::empty();
    match signal {
        nono::SignalMode::AllowAll => {}
        nono::SignalMode::AllowSameSandbox | nono::SignalMode::Isolated if available.is_empty() => {
            return Err(KernelError::Apply(
                "signal scope needs Landlock ABI V6, which this kernel does not provide".into(),
            ));
        }
        nono::SignalMode::Isolated | nono::SignalMode::AllowSameSandbox => {
            scopes |= Scope::Signal;
        }
    }
    if ipc == nono::IpcMode::SharedMemoryOnly && !available.is_empty() {
        scopes |= Scope::AbstractUnixSocket;
    }
    Ok(scopes)
}

/// `stat` the inode `PathFd` will install. `O_PATH` still allows `fstat`.
fn fstat_path_fd(fd: &PathFd, path: &std::path::Path) -> Result<std::fs::Metadata, KernelError> {
    let owned: OwnedFd = fd
        .as_fd()
        .try_clone_to_owned()
        .map_err(|err| KernelError::Apply(format!("{}: {err}", path.display())))?;
    std::fs::File::from(owned)
        .metadata()
        .map_err(|err| KernelError::Apply(format!("{}: {err}", path.display())))
}

fn path_access(
    cap: &nono::FsCapability,
    abi: landlock::ABI,
    meta: &std::fs::Metadata,
) -> Result<BitFlags<AccessFs>, KernelError> {
    let available = AccessFs::from_all(abi);
    let read = AccessFs::ReadFile | AccessFs::ReadDir | AccessFs::Execute;
    let write = AccessFs::WriteFile
        | AccessFs::RemoveFile
        | AccessFs::RemoveDir
        | AccessFs::MakeChar
        | AccessFs::MakeDir
        | AccessFs::MakeReg
        | AccessFs::MakeSock
        | AccessFs::MakeFifo
        | AccessFs::MakeBlock
        | AccessFs::MakeSym
        | AccessFs::Refer
        | AccessFs::Truncate;
    let mut access = match cap.access {
        nono::AccessMode::Read => read,
        nono::AccessMode::Write => write,
        nono::AccessMode::ReadWrite => read | write,
    };
    access &= available;
    let is_dir = meta.is_dir();
    if !is_dir {
        access &= AccessFs::from_file(abi);
    }
    {
        use std::os::unix::fs::FileTypeExt;
        let kind = meta.file_type();
        let device = kind.is_char_device() || kind.is_block_device();
        let dev_dir = is_dir && cap.resolved.starts_with("/dev");
        let write = matches!(
            cap.access,
            nono::AccessMode::Write | nono::AccessMode::ReadWrite
        );
        if (device || dev_dir) && write && available.contains(AccessFs::IoctlDev) {
            access |= AccessFs::IoctlDev;
        }
    }
    if access.is_empty() {
        return Err(KernelError::Apply(format!(
            "no Landlock rights for {}",
            cap.resolved.display()
        )));
    }
    Ok(access)
}

#[cfg(test)]
mod tests {
    use landlock::{AccessFs, BitFlags};

    use super::ancestor_walk_access;

    #[test]
    fn ancestor_walk_is_execute_only() {
        let execute: BitFlags<AccessFs> = AccessFs::Execute.into();
        assert_eq!(ancestor_walk_access(), execute);
    }

    #[test]
    fn isolated_without_signal_scope_is_an_error() {
        use landlock::Scope;

        let empty = BitFlags::<Scope>::empty();
        let err = super::scopes_for_signal(
            nono::SignalMode::Isolated,
            nono::IpcMode::SharedMemoryOnly,
            empty,
        )
        .expect_err("isolated without a signal scope");
        assert!(
            err.to_string()
                .contains("signal scope needs Landlock ABI V6"),
            "{err}"
        );
        let err = super::scopes_for_signal(
            nono::SignalMode::AllowSameSandbox,
            nono::IpcMode::SharedMemoryOnly,
            empty,
        )
        .expect_err("same-sandbox without a signal scope");
        assert!(
            err.to_string()
                .contains("signal scope needs Landlock ABI V6"),
            "{err}"
        );
        let available: BitFlags<Scope> = Scope::Signal.into();
        let got = super::scopes_for_signal(
            nono::SignalMode::Isolated,
            nono::IpcMode::SharedMemoryOnly,
            available,
        )
        .expect("isolated with a signal scope");
        assert!(got.contains(Scope::Signal));
        let got = super::scopes_for_signal(
            nono::SignalMode::AllowAll,
            nono::IpcMode::SharedMemoryOnly,
            empty,
        )
        .expect("allow-all");
        assert!(got.is_empty());
    }
}
