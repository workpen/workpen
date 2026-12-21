//! Linux dest-deny via a private mount namespace and bind-over.
//!
//! Landlock cannot name one file inside an allowed tree. This backend
//! bind-overs existing dest-deny paths (and hardlink names collected by
//! the list API), remounts those binds read-only, and clears the user
//! namespace capabilities. The open supervisor also refuses a dest-deny
//! leaf and an inode that was dest-denied at launch, including a hard
//! link created after launch. A mode `000` hide then stays unread even when
//! the namespace starts with `CAP_DAC_OVERRIDE`. If unshare is denied,
//! remount is skipped unless the parent probe already returned Applied
//! (`require_remount`). Hide, bind-over, read-only remount, or capability
//! drop errors after a successful unshare fail closed. When that
//! enter succeeds and `/run/WSL` is already a real directory, the same
//! mode `000` directory is bound over it and remounted read-only.
//! A missing directory, a symlink, or a skipped enter adds no mount.

use std::io;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

#[cfg(test)]
use std::cell::Cell;

#[cfg(test)]
thread_local! {
    static TEST_ENTER: Cell<Option<bool>> = const { Cell::new(None) };
    static TEST_HIDE_FAIL: Cell<bool> = const { Cell::new(false) };
    static TEST_BIND_FAIL: Cell<bool> = const { Cell::new(false) };
    static TEST_WSL_DIR: Cell<Option<bool>> = const { Cell::new(None) };
}

/// Interop directory. Not read from the environment.
const WSL_INTEROP_DIR: &str = "/run/WSL";

fn is_ns_unavailable(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::PermissionDenied
        || err.raw_os_error() == Some(libc::ENOSYS)
        || err.raw_os_error() == Some(libc::EPERM)
        || err.raw_os_error() == Some(libc::EACCES)
        // ubuntu-latest unshare/MS_PRIVATE remount of / can return EINVAL
        // (os error 22) when the runner cannot enter a private mount ns.
        || err.raw_os_error() == Some(libc::EINVAL)
}

/// Parent-side remount probe. Extra-root dests fail-closed when remount
/// is unavailable. Workspace dests become [`super::KernelApply::RemountSkipped`].
pub(super) fn remount_status(
    paths: &[PathBuf],
    workspace: &Path,
) -> Result<super::KernelApply, super::KernelError> {
    if paths.is_empty() {
        return Ok(super::KernelApply::Applied);
    }
    if remount_available() {
        return Ok(super::KernelApply::Applied);
    }
    if paths.iter().any(|p| !p.starts_with(workspace)) {
        return Err(super::KernelError::Apply(
            "extra-root dest-deny remount unavailable; child was not started".into(),
        ));
    }
    Ok(super::KernelApply::RemountSkipped)
}

fn remount_available() -> bool {
    #[cfg(test)]
    if let Some(entered) = TEST_ENTER.with(Cell::get) {
        return entered;
    }
    probe_private_mount_ns()
}

/// Real unshare probe. Ignores the test override used by remount unit tests.
pub(super) fn dest_remount_available() -> bool {
    probe_private_mount_ns()
}

/// One probe per process. Later [`super::KernelPolicy::with_write_deny`]
/// calls reuse it. Not a field on the policy, and not [`TEST_ENTER`].
pub(super) fn write_deny_namespace_available() -> bool {
    static CACHE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *CACHE.get_or_init(dest_remount_available)
}

/// Fork, try enter, exit. Does not change the parent namespace.
fn probe_private_mount_ns() -> bool {
    // SAFETY: child only tries enter then `_exit`; parent waitpid reaps it.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return false;
    }
    if pid == 0 {
        // The real enter, not the unit-test stub. A stubbed success would
        // report the namespace available without calling unshare.
        let ok = matches!(
            enter_private_mount_ns_real().unwrap_or(NsEnter::Unavailable),
            NsEnter::Entered
        );
        unsafe { libc::_exit(if ok { 0 } else { 1 }) };
    }
    let mut status = 0;
    // SAFETY: pid is the child we just forked.
    let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
    waited == pid && libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
}

#[cfg(test)]
pub(super) fn apply_dest_deny_remounts(
    paths: &[PathBuf],
    workspace: &Path,
    require_remount: bool,
) -> io::Result<()> {
    apply_namespace_mounts(paths, &[], &[], workspace, require_remount)
}

pub(super) fn apply_namespace_mounts(
    dests: &[PathBuf],
    write_denies: &[PathBuf],
    grants: &[PathBuf],
    workspace: &Path,
    require_remount: bool,
) -> io::Result<()> {
    if dests.is_empty() && write_denies.is_empty() {
        return Ok(());
    }
    let expanded: Vec<PathBuf> = dests
        .iter()
        .flat_map(|p| super::dest_deny_rule_paths(p))
        .collect();
    // Create hide nodes before unshare so a planted shared temp path
    // cannot make hide_node fail after the namespace exists. A write
    // deny with no dest list does not need an empty hide.
    let hides = if dests.is_empty() {
        None
    } else {
        let root = unique_hide_root()?;
        let hide_file = hide_node(&root, false)?;
        let hide_dir = hide_node(&root, true)?;
        Some((hide_file, hide_dir))
    };
    mount_in_namespace(
        dests,
        &expanded,
        write_denies,
        grants,
        workspace,
        hides.as_ref(),
        require_remount,
    )
}

fn mount_in_namespace(
    original: &[PathBuf],
    paths: &[PathBuf],
    write_denies: &[PathBuf],
    grants: &[PathBuf],
    workspace: &Path,
    hides: Option<&(PathBuf, PathBuf)>,
    require_remount: bool,
) -> io::Result<()> {
    let real_ns = match enter_private_mount_ns()? {
        NsEnter::Unavailable => {
            if !write_denies.is_empty() {
                return Err(io::Error::other(
                    "write-deny read-only bind unavailable; child was not started",
                ));
            }
            if require_remount {
                return Err(io::Error::other(
                    "dest-deny remount unavailable; child was not started",
                ));
            }
            if original.iter().any(|p| !p.starts_with(workspace)) {
                return Err(io::Error::other(
                    "extra-root dest-deny remount unavailable; child was not started",
                ));
            }
            return Ok(());
        }
        NsEnter::Entered => true,
        // Unit tests force this without unshare. Do not remount or drop
        // capabilities in that process.
        #[cfg(test)]
        NsEnter::Stub => false,
    };
    let mut hidden = original.to_vec();
    hidden.extend(paths.iter().cloned());
    let mut dir_binds = Vec::new();
    let mut file_binds = Vec::new();
    let mut link_binds: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut dir_link_pins = Vec::new();
    let mut cover_links = Vec::new();
    for path in write_denies {
        match super::write_deny_mount_plan(path, grants, &hidden)? {
            super::WriteDenyPlan::SkipMissing | super::WriteDenyPlan::AlreadyHidden => {}
            super::WriteDenyPlan::CoverLink(link) => cover_links.push(link),
            super::WriteDenyPlan::SelfBind(mount) => {
                if mount.directory {
                    dir_binds.push(mount.inode.clone());
                    // A directory mount on a symlink returns EINVAL.
                    if let Some(link) = mount.link {
                        dir_link_pins.push(link);
                    }
                } else {
                    file_binds.push(mount.inode.clone());
                    if let Some(link) = mount.link {
                        link_binds.push((mount.inode, link));
                    }
                }
            }
        }
    }
    // Directory self-binds first, so a dest-deny inside that directory
    // can be mounted on top. A stub enter must not mount the host.
    if real_ns {
        for path in &dir_binds {
            bind_self(path)?;
        }
    }
    if let Some((hide_file, hide_dir)) = hides {
        for path in paths {
            let hide = if path.is_dir() { hide_dir } else { hide_file };
            bind_over(path, hide)?;
        }
    }
    // Cover only after a real enter whose dest list is non-empty.
    // A write deny alone does not cover `/run/WSL`.
    let cover = if original.is_empty() {
        None
    } else {
        wsl_interop_cover(real_ns)
    };
    if let (Some(path), Some((_, hide_dir))) = (cover, hides)
        && let Err(err) = mount_bind(path, hide_dir)
        && path.exists()
    {
        return Err(io::Error::other(format!(
            "WSL interop cover failed for {}: {err}",
            path.display()
        )));
    }
    if real_ns {
        for path in &file_binds {
            bind_self(path)?;
        }
        for (inode, link) in &link_binds {
            bind_target_onto_link(inode, link)?;
        }
        if !dir_link_pins.is_empty() {
            pin_directory_symlink_names(&dir_link_pins)?;
        }
        if !cover_links.is_empty() {
            let Some((hide_file, _)) = hides else {
                return Err(io::Error::other(
                    "write-deny symlink cover unavailable; child was not started",
                ));
            };
            for link in &cover_links {
                bind_target_onto_link(hide_file, link)?;
            }
        }
    }
    // `lock_namespaces` EPERMs `mount`, so the read-only remount has to
    // land first. Capability drop is last: Landlock and seccomp do not
    // need the user-namespace set, and `CAP_DAC_OVERRIDE` would otherwise
    // read the mode `000` hide.
    if real_ns {
        let mut readonly = paths.to_vec();
        if let Some(path) = cover {
            readonly.push(path.to_path_buf());
        }
        remount_binds_readonly(&readonly)?;
        let mut self_binds = dir_binds;
        self_binds.extend(file_binds);
        remount_write_deny_binds(&self_binds)?;
    }
    lock_namespaces()?;
    if real_ns {
        drop_user_namespace_caps()?;
    }
    Ok(())
}

/// Bind `source` onto `link` without following `link`.
///
/// `mount` follows a symlink and would leave the denied name replaceable.
/// `move_mount` without `MOVE_MOUNT_T_SYMLINKS` attaches to that name.
/// The clone is read-only before it is attached.
fn bind_link_error(link: &Path, err: io::Error) -> io::Error {
    io::Error::other(format!(
        "write-deny read-only bind failed for {}: {err}; child was not started",
        link.display()
    ))
}

fn bind_target_onto_link(source: &Path, link: &Path) -> io::Result<()> {
    let source_c = std::ffi::CString::new(source.as_os_str().as_encoded_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "write-deny path contains NUL"))
        .map_err(|err| bind_link_error(link, err))?;
    let link_c = std::ffi::CString::new(link.as_os_str().as_encoded_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "write-deny path contains NUL"))
        .map_err(|err| bind_link_error(link, err))?;
    let flags = libc::OPEN_TREE_CLONE
        | libc::OPEN_TREE_CLOEXEC
        | (libc::AT_NO_AUTOMOUNT as libc::c_uint)
        | (libc::AT_SYMLINK_NOFOLLOW as libc::c_uint);
    let fd = unsafe {
        libc::syscall(
            libc::SYS_open_tree,
            libc::AT_FDCWD,
            source_c.as_ptr(),
            flags,
        )
    } as libc::c_int;
    if fd < 0 {
        return Err(bind_link_error(link, io::Error::last_os_error()));
    }
    let mut attr = libc::mount_attr {
        attr_set: libc::MOUNT_ATTR_RDONLY,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    let set = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            fd,
            c"".as_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
            &mut attr as *mut libc::mount_attr,
            std::mem::size_of::<libc::mount_attr>(),
        )
    };
    if set != 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(bind_link_error(link, err));
    }
    let moved = unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            fd,
            c"".as_ptr(),
            libc::AT_FDCWD,
            link_c.as_ptr(),
            libc::MOVE_MOUNT_F_EMPTY_PATH,
        )
    };
    let move_err = if moved != 0 {
        Some(io::Error::last_os_error())
    } else {
        None
    };
    unsafe { libc::close(fd) };
    if let Some(err) = move_err {
        return Err(bind_link_error(link, err));
    }
    Ok(())
}

/// A directory mount on a symlink returns EINVAL. Pin the name with an
/// empty file, then drop the host path. The mount keeps that inode, so
/// a read through the denied name sees the empty file, not the directory.
fn pin_directory_symlink_names(links: &[PathBuf]) -> io::Result<()> {
    let root = unique_hide_root().map_err(|err| {
        io::Error::other(format!(
            "write-deny directory symlink pin failed: {err}; child was not started"
        ))
    })?;
    let pin = root.join("name");
    if let Err(err) = std::fs::write(&pin, []) {
        let _ = std::fs::remove_dir(&root);
        return Err(io::Error::other(format!(
            "write-deny directory symlink pin failed: {err}; child was not started"
        )));
    }
    let mounted = links
        .iter()
        .try_for_each(|link| bind_target_onto_link(&pin, link));
    let _ = std::fs::remove_file(&pin);
    let _ = std::fs::remove_dir(&root);
    mounted
}

fn bind_self(path: &Path) -> io::Result<()> {
    if !path.exists() {
        return Ok(());
    }
    let path_c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "write-deny path contains NUL"))?;
    let rc = unsafe {
        libc::mount(
            path_c.as_ptr(),
            path_c.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        return Err(io::Error::other(format!(
            "write-deny read-only bind failed for {}: {err}; child was not started",
            path.display()
        )));
    }
    Ok(())
}

fn remount_write_deny_binds(paths: &[PathBuf]) -> io::Result<()> {
    for path in paths {
        if !path.exists() {
            continue;
        }
        let dest_c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "write-deny path contains NUL")
        })?;
        let rc = unsafe {
            libc::mount(
                std::ptr::null(),
                dest_c.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY,
                std::ptr::null(),
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            return Err(io::Error::other(format!(
                "write-deny read-only bind failed for {}: {err}; child was not started",
                path.display()
            )));
        }
    }
    Ok(())
}

fn sys_umount_nr() -> Option<u32> {
    // SYS_umount (not umount2) exists on some 32-bit and ppc/s390x libc
    // targets. x86_64/aarch64/riscv64 expose SYS_umount2 only.
    #[cfg(any(
        target_arch = "x86",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
        target_arch = "sparc",
        target_arch = "sparc64",
        target_arch = "m68k",
        target_arch = "mips",
        target_arch = "mips32r6",
    ))]
    {
        Some(libc::SYS_umount as u32)
    }
    #[cfg(not(any(
        target_arch = "x86",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
        target_arch = "sparc",
        target_arch = "sparc64",
        target_arch = "m68k",
        target_arch = "mips",
        target_arch = "mips32r6",
    )))]
    {
        None
    }
}

fn eperm_syscall_nrs() -> Vec<u32> {
    let mut nrs = vec![
        libc::SYS_unshare as u32,
        libc::SYS_setns as u32,
        libc::SYS_mount as u32,
        libc::SYS_umount2 as u32,
        libc::SYS_pivot_root as u32,
        libc::SYS_fsopen as u32,
        libc::SYS_fsconfig as u32,
        libc::SYS_fsmount as u32,
        libc::SYS_move_mount as u32,
        libc::SYS_open_tree as u32,
        libc::SYS_mount_setattr as u32,
    ];
    nrs.extend(sys_umount_nr());
    nrs
}

fn ret_errno(errno: u32) -> u32 {
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    SECCOMP_RET_ERRNO | errno
}

/// Native `seccomp_data.arch` (`linux/audit.h`). libc 0.2 has no `AUDIT_ARCH_*`.
#[cfg(target_arch = "x86_64")]
const fn expected_audit_arch() -> u32 {
    0xC000_003E // AUDIT_ARCH_X86_64
}

/// Native `seccomp_data.arch` (`linux/audit.h`). libc 0.2 has no `AUDIT_ARCH_*`.
#[cfg(target_arch = "aarch64")]
const fn expected_audit_arch() -> u32 {
    0xC000_00B7 // AUDIT_ARCH_AARCH64
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn expected_audit_arch() -> u32 {
    compile_error!("namespace lockdown needs linux/audit.h AUDIT_ARCH_* for this target");
}

fn namespace_lock_filter() -> Vec<libc::sock_filter> {
    // BPF: load arch (offset 4); mismatch -> EPERM; load nr; listed nrs ->
    // EPERM; clone3 -> ENOSYS; else allow. clone stays allowed so threads
    // still work. x86_64 i386 `int $0x80` umount2 is a different AUDIT_ARCH.
    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_DATA_NR: u32 = 0;
    const SECCOMP_DATA_ARCH: u32 = 4;
    let eperm = libc::EPERM as u32;
    let enosys = libc::ENOSYS as u32;
    let mut filter = vec![
        libc::sock_filter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_ARCH,
        },
        libc::sock_filter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: expected_audit_arch(),
        },
        libc::sock_filter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: ret_errno(eperm),
        },
        libc::sock_filter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_NR,
        },
    ];
    for nr in eperm_syscall_nrs() {
        filter.push(libc::sock_filter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 1,
            k: nr,
        });
        filter.push(libc::sock_filter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: ret_errno(eperm),
        });
    }
    filter.push(libc::sock_filter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 0,
        jf: 1,
        k: libc::SYS_clone3 as u32,
    });
    filter.push(libc::sock_filter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: ret_errno(enosys),
    });
    filter.push(libc::sock_filter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });
    filter
}

/// After a successful remount enter and dest bind-over, block nested
/// userns/mount ns and remount of dest-deny binds. Fail-closed if the
/// filter cannot be installed.
fn lock_namespaces() -> io::Result<()> {
    const SECCOMP_SET_MODE_FILTER: u32 = 1;
    const SECCOMP_FILTER_FLAG_TSYNC: u32 = 1;
    const PR_SET_NO_NEW_PRIVS: libc::c_int = 38;

    let mut filter = namespace_lock_filter();
    let prog = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: child thread after fork; no_new_privs then TSYNC filter.
    let nnp = unsafe { libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if nnp != 0 {
        return Err(io::Error::last_os_error());
    }
    let rc = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            SECCOMP_FILTER_FLAG_TSYNC,
            &prog as *const libc::sock_fprog,
        )
    };
    if rc != 0 {
        return Err(io::Error::other(format!(
            "namespace lockdown seccomp failed ({})",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// Block non-Unix sockets after a one-file Landlock ruleset.
///
/// nono `SeccompOpts::network_baseline` installs this for `NetworkMode::Blocked`
/// with no port grants, but that entry point also adds a Landlock layer.
/// A second layer cannot grant ancestor execute, so the file-grant path
/// builds its own ruleset and then this filter. `AF_UNIX` stays allowed.
/// A non-native audit architecture, including a 32-bit compat syscall,
/// returns `EPERM`.
pub(super) fn install_blocked_network_seccomp() -> io::Result<()> {
    install_network_seccomp(blocked_network_filter(), "blocked-network")
}

/// TCP-only seccomp after a one-file Landlock ruleset that already has the proxy port.
///
/// nono `StaticNetworkFilter::TcpOnly` is this program. `apply_seccomp` would
/// add a second Landlock layer and drop ancestor execute, so the file-grant
/// path installs the filter itself. The 23-instruction tail is nono 0.84
/// `build_seccomp_tcp_only_network_filter`. The six-instruction arch guard
/// is prepended once, the same way [`blocked_network_filter`] inlines its prologue.
pub(super) fn install_tcp_only_network_seccomp() -> io::Result<()> {
    install_network_seccomp(tcp_only_network_filter(), "tcp-only network")
}

fn install_network_seccomp(mut filter: Vec<libc::sock_filter>, label: &str) -> io::Result<()> {
    const SECCOMP_SET_MODE_FILTER: u32 = 1;
    const PR_SET_NO_NEW_PRIVS: libc::c_int = 38;

    let prog = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: this thread is the forked child. no_new_privs, then a filter
    // on this thread only. Descendants inherit it across clone and exec.
    let nnp = unsafe { libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if nnp != 0 {
        return Err(io::Error::last_os_error());
    }
    let rc = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            0u32,
            &prog as *const libc::sock_fprog,
        )
    };
    if rc != 0 {
        return Err(io::Error::other(format!(
            "{label} seccomp failed ({})",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// Six-instruction architecture prologue plus the ten-instruction block.
///
/// Jump offsets match nono 0.84 `build_seccomp_block_network_filter`:
/// `socket` and `socketpair` land on the address-family check, and only
/// `AF_UNIX` is allowed. `io_uring_setup` is `EPERM`.
fn blocked_network_filter() -> Vec<libc::sock_filter> {
    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_JSET: u16 = 0x40;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const X32_SYSCALL_BIT: u32 = 0x4000_0000;
    let eperm = ret_errno(libc::EPERM as u32);
    let load = BPF_LD | BPF_W | BPF_ABS;
    let jeq = BPF_JMP | BPF_JEQ | BPF_K;
    let ret = BPF_RET | BPF_K;
    vec![
        libc::sock_filter {
            code: load,
            jt: 0,
            jf: 0,
            k: 4,
        },
        libc::sock_filter {
            code: jeq,
            jt: 1,
            jf: 0,
            k: expected_audit_arch(),
        },
        libc::sock_filter {
            code: ret,
            jt: 0,
            jf: 0,
            k: eperm,
        },
        libc::sock_filter {
            code: load,
            jt: 0,
            jf: 0,
            k: 0,
        },
        libc::sock_filter {
            code: BPF_JMP | BPF_JSET | BPF_K,
            jt: 0,
            jf: 1,
            k: X32_SYSCALL_BIT,
        },
        libc::sock_filter {
            code: ret,
            jt: 0,
            jf: 0,
            k: eperm,
        },
        libc::sock_filter {
            code: load,
            jt: 0,
            jf: 0,
            k: 0,
        },
        libc::sock_filter {
            code: jeq,
            jt: 4,
            jf: 0,
            k: libc::SYS_socket as u32,
        },
        libc::sock_filter {
            code: jeq,
            jt: 3,
            jf: 0,
            k: libc::SYS_socketpair as u32,
        },
        libc::sock_filter {
            code: jeq,
            jt: 1,
            jf: 0,
            k: libc::SYS_io_uring_setup as u32,
        },
        libc::sock_filter {
            code: ret,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
        libc::sock_filter {
            code: ret,
            jt: 0,
            jf: 0,
            k: eperm,
        },
        libc::sock_filter {
            code: load,
            jt: 0,
            jf: 0,
            k: 16,
        },
        libc::sock_filter {
            code: jeq,
            jt: 1,
            jf: 0,
            k: libc::AF_UNIX as u32,
        },
        libc::sock_filter {
            code: ret,
            jt: 0,
            jf: 0,
            k: eperm,
        },
        libc::sock_filter {
            code: ret,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
    ]
}

/// Six-instruction arch prologue plus the 23-instruction TCP-only tail.
///
/// Jump offsets are the nono 0.84 tail. They are relative to the next
/// instruction, so they stay valid when this prologue is the only one prepended.
fn tcp_only_network_filter() -> Vec<libc::sock_filter> {
    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_JSET: u16 = 0x40;
    const BPF_ALU: u16 = 0x04;
    const BPF_AND: u16 = 0x50;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const X32_SYSCALL_BIT: u32 = 0x4000_0000;
    const SOCK_TYPE_MASK: u32 = 0xf;
    let eperm = ret_errno(libc::EPERM as u32);
    let load = BPF_LD | BPF_W | BPF_ABS;
    let jeq = BPF_JMP | BPF_JEQ | BPF_K;
    let ret = BPF_RET | BPF_K;
    vec![
        libc::sock_filter {
            code: load,
            jt: 0,
            jf: 0,
            k: 4,
        },
        libc::sock_filter {
            code: jeq,
            jt: 1,
            jf: 0,
            k: expected_audit_arch(),
        },
        libc::sock_filter {
            code: ret,
            jt: 0,
            jf: 0,
            k: eperm,
        },
        libc::sock_filter {
            code: load,
            jt: 0,
            jf: 0,
            k: 0,
        },
        libc::sock_filter {
            code: BPF_JMP | BPF_JSET | BPF_K,
            jt: 0,
            jf: 1,
            k: X32_SYSCALL_BIT,
        },
        libc::sock_filter {
            code: ret,
            jt: 0,
            jf: 0,
            k: eperm,
        },
        libc::sock_filter {
            code: load,
            jt: 0,
            jf: 0,
            k: 0,
        },
        libc::sock_filter {
            code: jeq,
            jt: 4,
            jf: 0,
            k: libc::SYS_socket as u32,
        },
        libc::sock_filter {
            code: jeq,
            jt: 16,
            jf: 0,
            k: libc::SYS_socketpair as u32,
        },
        libc::sock_filter {
            code: jeq,
            jt: 1,
            jf: 0,
            k: libc::SYS_io_uring_setup as u32,
        },
        libc::sock_filter {
            code: ret,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
        libc::sock_filter {
            code: ret,
            jt: 0,
            jf: 0,
            k: eperm,
        },
        libc::sock_filter {
            code: load,
            jt: 0,
            jf: 0,
            k: 16,
        },
        libc::sock_filter {
            code: jeq,
            jt: 14,
            jf: 0,
            k: libc::AF_UNIX as u32,
        },
        libc::sock_filter {
            code: jeq,
            jt: 2,
            jf: 0,
            k: libc::AF_INET as u32,
        },
        libc::sock_filter {
            code: jeq,
            jt: 1,
            jf: 0,
            k: libc::AF_INET6 as u32,
        },
        libc::sock_filter {
            code: ret,
            jt: 0,
            jf: 0,
            k: eperm,
        },
        libc::sock_filter {
            code: load,
            jt: 0,
            jf: 0,
            k: 24,
        },
        libc::sock_filter {
            code: BPF_ALU | BPF_AND | BPF_K,
            jt: 0,
            jf: 0,
            k: SOCK_TYPE_MASK,
        },
        libc::sock_filter {
            code: jeq,
            jt: 1,
            jf: 0,
            k: libc::SOCK_STREAM as u32,
        },
        libc::sock_filter {
            code: ret,
            jt: 0,
            jf: 0,
            k: eperm,
        },
        libc::sock_filter {
            code: load,
            jt: 0,
            jf: 0,
            k: 32,
        },
        libc::sock_filter {
            code: jeq,
            jt: 5,
            jf: 0,
            k: 0,
        },
        libc::sock_filter {
            code: jeq,
            jt: 4,
            jf: 0,
            k: libc::IPPROTO_TCP as u32,
        },
        libc::sock_filter {
            code: ret,
            jt: 0,
            jf: 0,
            k: eperm,
        },
        libc::sock_filter {
            code: load,
            jt: 0,
            jf: 0,
            k: 16,
        },
        libc::sock_filter {
            code: jeq,
            jt: 1,
            jf: 0,
            k: libc::AF_UNIX as u32,
        },
        libc::sock_filter {
            code: ret,
            jt: 0,
            jf: 0,
            k: eperm,
        },
        libc::sock_filter {
            code: ret,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
    ]
}

enum NsEnter {
    Unavailable,
    Entered,
    /// [`TEST_ENTER`] forced success without `unshare`.
    #[cfg(test)]
    Stub,
}

/// Returns [`NsEnter::Unavailable`] when the private mount ns cannot be
/// created. Hide or bind-over failure after a successful enter is still
/// an error.
fn enter_private_mount_ns() -> io::Result<NsEnter> {
    #[cfg(test)]
    if let Some(entered) = TEST_ENTER.with(Cell::get) {
        return Ok(if entered {
            NsEnter::Stub
        } else {
            NsEnter::Unavailable
        });
    }
    enter_private_mount_ns_real()
}

fn enter_private_mount_ns_real() -> io::Result<NsEnter> {
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    // Safety: unshare only this thread, which is the forked child before exec.
    let rc = unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if is_ns_unavailable(&err) {
            return Ok(NsEnter::Unavailable);
        }
        return Err(err);
    }
    if let Err(err) = write_id_maps(uid, gid) {
        if is_ns_unavailable(&err) {
            return Ok(NsEnter::Unavailable);
        }
        return Err(err);
    }
    let rc = unsafe {
        libc::mount(
            c"/".as_ptr(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if is_ns_unavailable(&err) {
            return Ok(NsEnter::Unavailable);
        }
        return Err(err);
    }
    Ok(NsEnter::Entered)
}

/// Read-only bind remount. A mode `000` node is still readable by uid 0
/// until the capability drop; the read-only flag stops that uid from
/// writing the cover.
fn remount_binds_readonly(paths: &[PathBuf]) -> io::Result<()> {
    for path in paths {
        if !path.exists() {
            continue;
        }
        let dest_c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "dest-deny path contains NUL")
        })?;
        // SAFETY: `dest_c` is a NUL-terminated path that this namespace
        // just bind-mounted. `MS_BIND|MS_REMOUNT` changes only this mount.
        let rc = unsafe {
            libc::mount(
                std::ptr::null(),
                dest_c.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY,
                std::ptr::null(),
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            let sentence = if path == Path::new(WSL_INTEROP_DIR) {
                format!(
                    "WSL interop read-only remount failed for {}: {err}",
                    path.display()
                )
            } else {
                format!(
                    "dest-deny read-only remount failed for {}: {err}",
                    path.display()
                )
            };
            return Err(io::Error::other(sentence));
        }
    }
    Ok(())
}

/// Drop every capability in the user namespace this child just entered.
///
/// Ambient capabilities have to be cleared first. `capset` rejects a
/// permitted set that is not a superset of the ambient set.
fn drop_user_namespace_caps() -> io::Result<()> {
    const PR_CAP_AMBIENT: libc::c_int = 47;
    const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;
    // `_LINUX_CAPABILITY_VERSION_3` (`linux/capability.h`). Two data
    // records cover the 64-bit capability words. libc has no wrapper.
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    // SAFETY: `PR_CAP_AMBIENT_CLEAR_ALL` takes no pointers. This thread is
    // the forked child, before exec.
    if unsafe { libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) } != 0 {
        return Err(io::Error::other(format!(
            "user namespace ambient capability clear failed ({})",
            io::Error::last_os_error()
        )));
    }
    let hdr = CapHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let data = [
        CapData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        },
        CapData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        },
    ];
    // SAFETY: `hdr` and `data` match `cap_user_header_t` / `cap_user_data_t`
    // for version 3 and live for the syscall. pid 0 is the calling thread.
    let rc = unsafe { libc::syscall(libc::SYS_capset, &hdr, data.as_ptr()) };
    if rc != 0 {
        return Err(io::Error::other(format!(
            "user namespace capability drop failed ({})",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn write_id_maps(uid: libc::uid_t, gid: libc::gid_t) -> io::Result<()> {
    std::fs::write("/proc/self/setgroups", "deny")?;
    std::fs::write("/proc/self/uid_map", format!("0 {uid} 1\n"))?;
    std::fs::write("/proc/self/gid_map", format!("0 {gid} 1\n"))?;
    Ok(())
}

/// Unique directory this process owns. A planted
/// `temp_dir()/workpen-dest-deny/empty-file` cannot collide.
fn unique_hide_root() -> io::Result<PathBuf> {
    let mut template = std::env::temp_dir();
    template.push("workpen-dest-deny-XXXXXX");
    let mut buf = template.into_os_string().into_vec();
    buf.push(0);
    // Safety: `buf` is a NUL-terminated mkdtemp template; the pointer is
    // valid for the call and we rebuild the path from the same bytes.
    let ptr = unsafe { libc::mkdtemp(buf.as_mut_ptr().cast()) };
    if ptr.is_null() {
        return Err(io::Error::last_os_error());
    }
    buf.pop();
    Ok(PathBuf::from(std::ffi::OsString::from_vec(buf)))
}

fn hide_node(root: &Path, dir: bool) -> io::Result<PathBuf> {
    #[cfg(test)]
    if TEST_HIDE_FAIL.with(Cell::get) {
        return Err(io::Error::from_raw_os_error(libc::EACCES));
    }
    let path = if dir {
        root.join("empty-dir")
    } else {
        root.join("empty-file")
    };
    if dir {
        std::fs::create_dir_all(&path)?;
    } else {
        std::fs::write(&path, [])?;
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000))?;
    Ok(path)
}

fn bind_over(dest: &Path, hide: &Path) -> io::Result<()> {
    #[cfg(test)]
    if TEST_BIND_FAIL.with(Cell::get) {
        return Err(io::Error::from_raw_os_error(libc::EPERM));
    }
    if let Err(err) = mount_bind(dest, hide) {
        if !dest.exists() {
            return Ok(());
        }
        return Err(io::Error::other(format!(
            "dest-deny remount unavailable; child was not started ({err})"
        )));
    }
    Ok(())
}

/// Bind `hide` onto `dest`. `Ok` when `dest` is already gone.
fn mount_bind(dest: &Path, hide: &Path) -> io::Result<()> {
    if !dest.exists() {
        return Ok(());
    }
    let dest_c = std::ffi::CString::new(dest.as_os_str().as_encoded_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "dest-deny path contains NUL"))?;
    let hide_c = std::ffi::CString::new(hide.as_os_str().as_encoded_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "hide path contains NUL"))?;
    let rc = unsafe {
        libc::mount(
            hide_c.as_ptr(),
            dest_c.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Real directory at `/run/WSL`. A symlink is not present.
fn wsl_interop_dir_is_present() -> bool {
    #[cfg(test)]
    if let Some(present) = TEST_WSL_DIR.with(Cell::get) {
        return present;
    }
    match std::fs::symlink_metadata(WSL_INTEROP_DIR) {
        Ok(meta) => meta.file_type().is_dir(),
        Err(_) => false,
    }
}

/// `/run/WSL` only after a real private mount-namespace enter.
fn wsl_interop_cover(real_ns: bool) -> Option<&'static Path> {
    if real_ns && wsl_interop_dir_is_present() {
        Some(Path::new(WSL_INTEROP_DIR))
    } else {
        None
    }
}

/// Empty dest-deny names created so bind-over has a mount point.
/// Dropped after the child exits so the host is not left with plants.
#[derive(Default)]
pub(super) struct OccupiedDests {
    paths: Vec<PathBuf>,
}

impl OccupiedDests {
    pub(super) fn paths(&self) -> &[PathBuf] {
        &self.paths
    }
}

impl Drop for OccupiedDests {
    fn drop(&mut self) {
        for path in self.paths.drain(..) {
            if path.is_dir() {
                let _ = std::fs::remove_dir(&path);
            } else {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
}

/// Create missing dest-deny basenames at `roots` when remount can apply.
/// Not `create_dir_all` on a nested deny path.
pub(super) fn occupy_missing(roots: &[PathBuf], globs: &[String]) -> io::Result<OccupiedDests> {
    if !remount_available() {
        return Ok(OccupiedDests::default());
    }
    let names = super::occupy_basenames(globs);
    let mut occupied = OccupiedDests::default();
    for root in roots {
        // `/dev/null` is a read-write file grant. Planting `.env` under a
        // file returns ENOTDIR and the child never starts.
        if !root.is_dir() {
            continue;
        }
        for (name, is_dir) in &names {
            let path = root.join(name);
            if path.exists() {
                continue;
            }
            let created = if *is_dir {
                match std::fs::create_dir(&path) {
                    Ok(()) => true,
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => false,
                    Err(err) => return Err(err),
                }
            } else {
                match std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&path)
                {
                    Ok(_) => true,
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => false,
                    Err(err) => return Err(err),
                }
            };
            if created {
                occupied.paths.push(path);
            }
        }
    }
    Ok(occupied)
}

#[cfg(test)]
pub(super) struct RemountEnterGuard;

#[cfg(test)]
impl RemountEnterGuard {
    pub(super) fn deny() -> Self {
        TEST_ENTER.with(|cell| cell.set(Some(false)));
        Self
    }
}

#[cfg(test)]
impl Drop for RemountEnterGuard {
    fn drop(&mut self) {
        TEST_ENTER.with(|cell| cell.set(None));
    }
}

#[cfg(test)]
mod tests {
    use super::{
        TEST_BIND_FAIL, TEST_ENTER, TEST_HIDE_FAIL, TEST_WSL_DIR, apply_dest_deny_remounts,
        remount_status,
    };
    use std::path::{Path, PathBuf};

    struct Override {
        reset_hide: bool,
        reset_bind: bool,
    }

    impl Override {
        fn enter(entered: bool) -> Self {
            TEST_ENTER.with(|c| c.set(Some(entered)));
            Self {
                reset_hide: false,
                reset_bind: false,
            }
        }

        fn hide_fail() -> Self {
            TEST_HIDE_FAIL.with(|c| c.set(true));
            Self {
                reset_hide: true,
                reset_bind: false,
            }
        }

        fn bind_fail_after_enter() -> Self {
            TEST_ENTER.with(|c| c.set(Some(true)));
            TEST_BIND_FAIL.with(|c| c.set(true));
            Self {
                reset_hide: false,
                reset_bind: true,
            }
        }
    }

    impl Drop for Override {
        fn drop(&mut self) {
            TEST_ENTER.with(|c| c.set(None));
            if self.reset_hide {
                TEST_HIDE_FAIL.with(|c| c.set(false));
            }
            if self.reset_bind {
                TEST_BIND_FAIL.with(|c| c.set(false));
            }
        }
    }

    struct WslDir(bool);

    impl WslDir {
        fn set(present: bool) -> Self {
            TEST_WSL_DIR.with(|cell| cell.set(Some(present)));
            Self(true)
        }
    }

    impl Drop for WslDir {
        fn drop(&mut self) {
            if self.0 {
                TEST_WSL_DIR.with(|cell| cell.set(None));
            }
        }
    }

    #[test]
    fn wsl_cover_requires_a_real_enter_and_a_directory() {
        let _absent = WslDir::set(false);
        assert!(super::wsl_interop_cover(true).is_none());
        drop(_absent);
        let _present = WslDir::set(true);
        assert!(super::wsl_interop_cover(false).is_none());
        assert_eq!(super::wsl_interop_cover(true), Some(Path::new("/run/WSL")));
    }

    #[test]
    fn unshare_denied_ignores_a_present_wsl_dir() {
        let _wsl = WslDir::set(true);
        let _guard = Override::enter(false);
        let dest = PathBuf::from("/tmp/workpen-dest-deny-wsl-skip.env");
        apply_dest_deny_remounts(&[dest], Path::new("/tmp"), false)
            .expect("a present /run/WSL must not fail a skipped enter");
    }

    #[test]
    fn stub_enter_does_not_cover_wsl() {
        let _wsl = WslDir::set(true);
        let _guard = Override::enter(true);
        let dest = PathBuf::from("/tmp/workpen-dest-deny-wsl-stub.env");
        apply_dest_deny_remounts(&[dest], Path::new("/tmp"), true)
            .expect("stub enter must not mount /run/WSL");
        assert!(super::wsl_interop_cover(false).is_none());
    }

    #[test]
    #[ignore = "live WSL interop requires /run/WSL"]
    fn live_wsl_interop_cover_is_in_mountinfo() {
        if !super::wsl_interop_dir_is_present() {
            panic!("skip is not a pass: /run/WSL is absent");
        }
        let dir = tempfile::TempDir::new().expect("workspace");
        let policy = crate::process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        let mut cmd = std::process::Command::new("/bin/cat");
        cmd.arg("/proc/self/mountinfo");
        let (applied, output, _timed_out) = policy
            .run_child_timeout_output(cmd, std::time::Duration::from_secs(10))
            .expect("cat mountinfo");
        assert_eq!(applied, crate::KernelApply::Applied);
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(
            text.lines().any(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                fields.len() > 4
                    && fields[4] == "/run/WSL"
                    && fields[3].contains("workpen-dest-deny-")
            }),
            "{text}"
        );
    }

    #[test]
    fn write_deny_without_a_mount_namespace_does_not_apply() {
        let _guard = Override::enter(false);
        let err = super::apply_namespace_mounts(
            &[],
            &[PathBuf::from("/tmp/workpen-write-deny-note.txt")],
            &[],
            Path::new("/tmp"),
            true,
        )
        .expect_err("a write deny must not apply without a mount namespace");
        let text = err.to_string();
        assert!(
            text.contains("write-deny read-only bind unavailable"),
            "{text}"
        );
        assert!(text.contains("child was not started"), "{text}");
        assert!(
            !text.contains("dest-deny"),
            "the dest-deny sentence must not win: {text}"
        );
    }

    #[test]
    fn unshare_denied_skips_remount() {
        let _guard = Override::enter(false);
        let dest = PathBuf::from("/tmp/workpen-dest-deny-unshare-skip.env");
        apply_dest_deny_remounts(&[dest], Path::new("/tmp"), false)
            .expect("unshare denied must stay Ok (issue #92 remount skip)");
    }

    #[test]
    fn require_remount_errors_when_enter_denied_even_for_workspace() {
        let _guard = Override::enter(false);
        let dest = PathBuf::from("/tmp/workpen-dest-deny-require.env");
        apply_dest_deny_remounts(&[dest], Path::new("/tmp"), true)
            .expect_err("parent Applied must fail closed when child cannot enter");
    }

    #[test]
    fn require_remount_false_skips_workspace_only_dests() {
        let _guard = Override::enter(false);
        let dest = PathBuf::from("/tmp/workpen-dest-deny-skip.env");
        apply_dest_deny_remounts(&[dest], Path::new("/tmp"), false)
            .expect("RemountSkipped keeps workspace skip");
    }

    #[test]
    fn remount_status_is_skipped_when_dests_exist_and_enter_fails() {
        let _guard = Override::enter(false);
        let dest = PathBuf::from("/ws/.env");
        let got = remount_status(&[dest], Path::new("/ws")).expect("workspace skip");
        assert_eq!(got, crate::KernelApply::RemountSkipped);
    }

    #[test]
    fn remount_status_fails_closed_on_extra_root_when_enter_fails() {
        let _guard = Override::enter(false);
        let dest = PathBuf::from("/tmp/.env");
        remount_status(&[dest], Path::new("/ws")).expect_err("extra-root skip is Apply");
    }

    #[test]
    fn remount_status_applied_when_no_dests() {
        let _guard = Override::enter(false);
        let got = remount_status(&[], Path::new("/ws")).expect("empty dests");
        assert_eq!(got, crate::KernelApply::Applied);
    }

    #[test]
    fn hide_failure_is_error() {
        let _guard = Override::hide_fail();
        let dest = PathBuf::from("/tmp/workpen-dest-deny-hide-fail.env");
        let err = apply_dest_deny_remounts(&[dest], Path::new("/tmp"), true)
            .expect_err("hide_node EACCES must propagate");
        assert_eq!(err.raw_os_error(), Some(libc::EACCES));
    }

    #[test]
    fn bind_failure_after_enter_is_error() {
        let _guard = Override::bind_fail_after_enter();
        let dest = PathBuf::from("/tmp/workpen-dest-deny-bind-fail.env");
        let err = apply_dest_deny_remounts(&[dest], Path::new("/tmp"), true)
            .expect_err("bind_over EPERM after enter must propagate");
        assert_eq!(err.raw_os_error(), Some(libc::EPERM));
    }

    #[test]
    fn unshare_denied_extra_root_dest_is_error() {
        let _guard = Override::enter(false);
        let dest = PathBuf::from("/tmp/workpen-dest-deny-extra.env");
        apply_dest_deny_remounts(&[dest], Path::new("/workspace"), false)
            .expect_err("extra-root dest-deny without remount must fail closed");
    }

    #[test]
    fn einval_from_enter_is_ns_unavailable() {
        let err = std::io::Error::from_raw_os_error(libc::EINVAL);
        assert!(
            super::is_ns_unavailable(&err),
            "unshare/mount EINVAL is remount-skip (issue #92), not wrap apply failed"
        );
    }

    #[test]
    fn occupy_basenames_takes_literal_files_and_dirs() {
        let got = super::super::occupy_basenames(&[
            "**/.env".into(),
            "**/.env.*".into(),
            "**/*.pem".into(),
            "**/id_rsa".into(),
            "**/.ssh/**".into(),
            "**/.aws/credentials".into(),
            "**/secrets/**".into(),
        ]);
        assert!(got.contains(&(".env".into(), false)));
        assert!(got.contains(&("id_rsa".into(), false)));
        assert!(got.contains(&(".ssh".into(), true)));
        assert!(got.contains(&("secrets".into(), true)));
        assert!(!got.iter().any(|(n, _)| n.contains('*') || n == ".env.*"));
        assert!(!got.iter().any(|(n, _)| n == "credentials" || n == ".aws"));
    }

    #[test]
    fn occupy_missing_creates_then_drop_unlinks() {
        let _guard = Override::enter(true);
        let dir = tempfile::TempDir::new().expect("dir");
        let occupied = super::occupy_missing(
            &[dir.path().to_path_buf()],
            &["**/.env".into(), "**/.ssh/**".into()],
        )
        .expect("occupy");
        assert!(dir.path().join(".env").is_file());
        assert!(dir.path().join(".ssh").is_dir());
        drop(occupied);
        assert!(!dir.path().join(".env").exists());
        assert!(!dir.path().join(".ssh").exists());
    }

    #[test]
    fn occupy_missing_real_probe_creates_dotenv_when_remount_available() {
        let dir = tempfile::TempDir::new().expect("dir");
        let occupied = super::occupy_missing(&[dir.path().to_path_buf()], &["**/.env".into()])
            .expect("occupy");
        if super::remount_available() {
            assert!(
                dir.path().join(".env").is_file(),
                "remount available must occupy missing .env"
            );
        } else {
            assert!(
                occupied.paths().is_empty(),
                "remount unavailable must not plant .env"
            );
        }
    }

    #[test]
    fn occupy_missing_skips_a_file_root() {
        let _guard = Override::enter(true);
        let dir = tempfile::TempDir::new().expect("dir");
        let file = dir.path().join("null");
        std::fs::write(&file, b"").expect("file root");
        let ws = dir.path().join("ws");
        std::fs::create_dir(&ws).expect("ws");
        let occupied = super::occupy_missing(&[file, ws.clone()], &["**/.env".into()])
            .expect("a file root must not be planted");
        assert!(ws.join(".env").is_file(), "directory root still gets .env");
        assert_eq!(occupied.paths(), &[ws.join(".env")]);
    }

    #[test]
    fn occupy_missing_is_noop_when_remount_unavailable() {
        let _guard = Override::enter(false);
        let dir = tempfile::TempDir::new().expect("dir");
        let occupied = super::occupy_missing(&[dir.path().to_path_buf()], &["**/.env".into()])
            .expect("occupy");
        assert!(occupied.paths().is_empty());
        assert!(!dir.path().join(".env").exists());
    }

    #[test]
    fn hide_root_is_not_shared_workpen_dest_deny() {
        let root = super::unique_hide_root().expect("mkdtemp");
        assert_ne!(
            root,
            std::env::temp_dir().join("workpen-dest-deny"),
            "hide dir must not be the planted shared path"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn namespace_lock_eperm_includes_mount_family_not_clone() {
        let nrs = super::eperm_syscall_nrs();
        for nr in [
            libc::SYS_unshare as u32,
            libc::SYS_setns as u32,
            libc::SYS_mount as u32,
            libc::SYS_umount2 as u32,
            libc::SYS_pivot_root as u32,
            libc::SYS_fsopen as u32,
            libc::SYS_fsconfig as u32,
            libc::SYS_fsmount as u32,
            libc::SYS_move_mount as u32,
            libc::SYS_open_tree as u32,
            libc::SYS_mount_setattr as u32,
        ] {
            assert!(nrs.contains(&nr), "EPERM list must include syscall {nr}");
        }
        assert!(
            !nrs.contains(&(libc::SYS_clone as u32)),
            "clone must stay allowed for threads"
        );
        assert!(
            !nrs.contains(&(libc::SYS_clone3 as u32)),
            "clone3 is ENOSYS, not EPERM"
        );
        let filter = super::namespace_lock_filter();
        let enosys = super::ret_errno(libc::ENOSYS as u32);
        assert!(
            filter.iter().any(|ins| ins.k == libc::SYS_clone3 as u32),
            "filter must test clone3"
        );
        assert!(
            filter.iter().any(|ins| ins.k == enosys),
            "clone3 must return ENOSYS"
        );
        let eperm = super::ret_errno(libc::EPERM as u32);
        assert!(
            filter.iter().any(|ins| ins.k == libc::SYS_mount as u32),
            "filter must test mount"
        );
        assert!(
            filter.iter().any(|ins| ins.k == eperm),
            "mount family must return EPERM"
        );
    }

    #[test]
    fn namespace_lock_filter_rejects_non_native_audit_arch() {
        const BPF_LD: u16 = 0x00;
        const BPF_W: u16 = 0x00;
        const BPF_ABS: u16 = 0x20;
        const BPF_JMP: u16 = 0x05;
        const BPF_JEQ: u16 = 0x10;
        const BPF_K: u16 = 0x00;
        const BPF_RET: u16 = 0x06;
        let load_abs = BPF_LD | BPF_W | BPF_ABS;
        let filter = super::namespace_lock_filter();
        assert!(filter.len() > 4, "arch check plus nr filter");
        assert_eq!(filter[0].code, load_abs);
        assert_eq!(filter[0].k, 4, "first load is seccomp_data.arch");
        let first_non_load = filter
            .iter()
            .find(|ins| ins.code != load_abs)
            .expect("arch compare");
        assert_eq!(first_non_load.code, BPF_JMP | BPF_JEQ | BPF_K);
        assert_eq!(first_non_load.k, super::expected_audit_arch());
        assert_eq!(first_non_load.jt, 1, "native arch skips EPERM");
        assert_eq!(first_non_load.jf, 0, "mismatch falls through to EPERM");
        assert_eq!(filter[2].code, BPF_RET | BPF_K);
        assert_eq!(
            filter[2].k,
            super::ret_errno(libc::EPERM as u32),
            "arch mismatch returns EPERM"
        );
        assert_eq!(filter[3].code, load_abs);
        assert_eq!(filter[3].k, 0, "then load seccomp_data.nr");
        assert!(
            filter
                .iter()
                .any(|ins| ins.k == super::expected_audit_arch()),
            "filter must test native AUDIT_ARCH"
        );
        assert_eq!(
            super::expected_audit_arch(),
            match std::env::consts::ARCH {
                "x86_64" => 0xC000_003E,
                "aarch64" => 0xC000_00B7,
                other => panic!("native AUDIT_ARCH not cfg'd for {other}"),
            }
        );
    }

    #[test]
    fn tcp_only_network_filter_is_one_guard_plus_the_nono_tail() {
        const BPF_ALU: u16 = 0x04;
        const BPF_AND: u16 = 0x50;
        const BPF_K: u16 = 0x00;
        let filter = super::tcp_only_network_filter();
        assert_eq!(
            filter.len(),
            29,
            "six-instruction guard plus 23-instruction tail"
        );
        assert_eq!(filter[1].k, super::expected_audit_arch());
        assert_eq!(filter[7].k, libc::SYS_socket as u32);
        assert_eq!(filter[7].jt, 4, "socket() reaches the address family");
        let mask = &filter[18];
        assert_eq!(mask.code, BPF_ALU | BPF_AND | BPF_K);
        assert_eq!(mask.k, 0xf, "SOCK_TYPE_MASK keeps SOCK_STREAM|SOCK_CLOEXEC");
        assert_eq!(filter[22].k, 0, "protocol 0 lets the kernel select TCP");
        assert_eq!(filter[22].jt, 5, "protocol 0 allows the validated socket");
        assert_eq!(filter[23].k, libc::IPPROTO_TCP as u32);
        assert_eq!(filter[23].jt, 4, "TCP allows the validated socket");
    }

    #[test]
    fn blocked_network_filter_allows_only_unix_sockets() {
        const BPF_JMP: u16 = 0x05;
        const BPF_JEQ: u16 = 0x10;
        const BPF_JSET: u16 = 0x40;
        const BPF_K: u16 = 0x00;
        let filter = super::blocked_network_filter();
        assert_eq!(filter.len(), 16, "arch prologue plus ten-instruction block");
        assert_eq!(filter[1].code, BPF_JMP | BPF_JEQ | BPF_K);
        assert_eq!(filter[1].jt, 1, "native arch skips EPERM");
        assert_eq!(filter[1].k, super::expected_audit_arch());
        assert_eq!(filter[4].code, BPF_JMP | BPF_JSET | BPF_K);
        assert_eq!(filter[4].k, 0x4000_0000, "x32 syscall bit");
        assert_eq!(filter[4].jt, 0);
        assert_eq!(filter[4].jf, 1, "native syscall number falls through");
        assert_eq!(filter[7].k, libc::SYS_socket as u32);
        assert_eq!(filter[7].jt, 4, "socket() checks the address family");
        assert_eq!(filter[8].k, libc::SYS_socketpair as u32);
        assert_eq!(filter[8].jt, 3);
        assert_eq!(filter[9].k, libc::SYS_io_uring_setup as u32);
        assert_eq!(filter[9].jt, 1, "io_uring_setup is EPERM");
        assert_eq!(filter[12].k, 16, "seccomp_data.args[0]");
        assert_eq!(filter[13].k, libc::AF_UNIX as u32);
        assert_eq!(filter[13].jt, 1, "AF_UNIX is the only allowed family");
        let eperm = super::ret_errno(libc::EPERM as u32);
        assert_eq!(filter[11].k, eperm);
        assert_eq!(filter[14].k, eperm);
    }
}
