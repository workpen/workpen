//! Dest-deny opens under Landlock.
//!
//! Landlock allow rules cover every new name in a writable directory.
//! This supervisor sees `open`, `openat`, `openat2`, and `creat` before
//! they run. A dest-deny leaf is refused, and so is any path whose inode
//! is a dest-deny file that already existed. Anything else continues in
//! the child, so Landlock still decides that open. The parent does not
//! pass its own file descriptor in: that would skip the ruleset.

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, ErrorKind};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::thread::JoinHandle;

use libc::c_int;

const CONTINUE: u32 = 1;
/// `recv_notif` has already taken the id. Retry that id, then stop.
const DENY_ATTEMPTS: u32 = 3;
/// `openat2` is 437 on x86_64 and aarch64. libc does not always export it.
const SYS_OPENAT2: i32 = 437;
const SECCOMP_SET_MODE_FILTER: i64 = 1;
const SECCOMP_FILTER_FLAG_NEW_LISTENER: i64 = 8;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const PR_SET_NO_NEW_PRIVS: c_int = 38;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xC000_00B7;

#[repr(C)]
struct SeccompData {
    nr: i32,
    arch: u32,
    instruction_pointer: u64,
    args: [u64; 6],
}

#[repr(C)]
struct SeccompNotif {
    id: u64,
    pid: u32,
    flags: u32,
    data: SeccompData,
}

#[repr(C)]
struct SeccompResp {
    id: u64,
    val: i64,
    error: i32,
    flags: u32,
}

const _: () = assert!(std::mem::size_of::<SeccompNotif>() == 80);
const _: () = assert!(std::mem::size_of::<SeccompResp>() == 24);

#[repr(align(8))]
struct Ctrl([u8; 256]);

pub(super) struct Supervisor {
    shutdown_write: OwnedFd,
    /// Stays open through `spawn` so the child still has this end.
    _child_sock: OwnedFd,
    thread: Option<JoinHandle<io::Result<()>>>,
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        let byte = [1u8];
        // SAFETY: `shutdown_write` is one end of the supervisor socket.
        // `MSG_NOSIGNAL` keeps a closed peer from raising `SIGPIPE`.
        unsafe {
            libc::send(
                self.shutdown_write.as_raw_fd(),
                byte.as_ptr().cast(),
                1,
                libc::MSG_NOSIGNAL,
            );
        }
        let Some(thread) = self.thread.take() else {
            return;
        };
        // `prepare` is the parent that started this thread. Drop is where
        // that parent joins. A failed reply must not look like success.
        match thread.join() {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                panic!("workpen: secret supervisor stopped with an unanswered open: {err}")
            }
            Err(payload) => std::panic::resume_unwind(payload),
        }
    }
}

thread_local! {
    static STASHED: std::cell::RefCell<Option<Supervisor>> = const { std::cell::RefCell::new(None) };
}

pub(super) fn stash_supervisor(next: Option<Supervisor>) {
    let prev = STASHED.with(|slot| std::mem::replace(&mut *slot.borrow_mut(), next));
    drop(prev);
}

pub(super) fn shutdown_stashed() {
    let prev = STASHED.with(|slot| slot.borrow_mut().take());
    drop(prev);
}

/// Listener socket for the child, plus the thread that answers it.
///
/// `(-1, None)` means there is nothing to hide. The caller still invokes
/// [`install_and_send`] with `-1`.
pub(super) fn prepare(
    dests: &[PathBuf],
    globs: &[String],
    writes: &[PathBuf],
) -> io::Result<(i32, Option<Supervisor>)> {
    let globs = globs.to_vec();
    let inodes = secret_inodes(dests);
    let writes = granted_writes(writes);
    if globs.is_empty() && inodes.is_empty() {
        return Ok((-1, None));
    }
    let (parent_sock, child_sock) = socket_pair()?;
    let (shutdown_read, shutdown_write) = socket_pair()?;
    let child_fd = child_sock.as_raw_fd();
    let thread = std::thread::Builder::new()
        .name("workpen-secret".to_string())
        .spawn(move || serve(parent_sock, shutdown_read, globs, inodes, writes))?;
    Ok((
        child_fd,
        Some(Supervisor {
            shutdown_write,
            _child_sock: child_sock,
            thread: Some(thread),
        }),
    ))
}

/// Install the listener in the forked child and hand it to the parent.
pub(super) fn install_and_send(sock: i32) -> io::Result<()> {
    if sock < 0 {
        return Ok(());
    }
    // SAFETY: this thread is the forked child, before exec. Setting
    // no_new_privs again is a no-op when Landlock's filter already did.
    if unsafe { libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let listener = install_listener()?;
    send_fd(sock, listener.as_raw_fd())?;
    drop(listener);
    // SAFETY: `sock` is the inherited socketpair end. Closing it here
    // does not close the parent's copy.
    unsafe { libc::close(sock) };
    Ok(())
}

fn secret_inodes(dests: &[PathBuf]) -> HashSet<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let mut out = HashSet::new();
    for path in dests {
        let Ok(meta) = std::fs::metadata(path) else {
            continue;
        };
        if meta.is_file() {
            out.insert((meta.dev(), meta.ino()));
        }
    }
    out
}

fn serve(
    parent: OwnedFd,
    shutdown_read: OwnedFd,
    globs: Vec<String>,
    inodes: HashSet<(u64, u64)>,
    writes: Vec<String>,
) -> io::Result<()> {
    let Some(listener) = recv_fd_or_shutdown(parent.as_raw_fd(), shutdown_read.as_raw_fd()) else {
        return Ok(());
    };
    // SAFETY: `listener` is the seccomp notification fd. Non-blocking
    // so shutdown can be noticed between opens.
    unsafe {
        let flags = libc::fcntl(listener.as_raw_fd(), libc::F_GETFL);
        if flags >= 0 {
            libc::fcntl(
                listener.as_raw_fd(),
                libc::F_SETFL,
                flags | libc::O_NONBLOCK,
            );
        }
    }
    let fd = listener.as_raw_fd();
    loop {
        match poll_two(fd, shutdown_read.as_raw_fd()) {
            Poll::Shutdown | Poll::Gone => return Ok(()),
            Poll::Ready => {}
        }
        let Some(notif) = recv_notif(fd) else {
            continue;
        };
        if notif.data.arch != AUDIT_ARCH {
            deny_or_stop(fd, notif.id)?;
            continue;
        }
        let secret = open_is_secret(&notif, &globs, &inodes, &writes);
        if secret {
            deny_or_stop(fd, notif.id)?;
            continue;
        }
        // Continue in the child. Sending a parent fd would skip Landlock.
        // ENOENT means the task is already gone, so there is no waiter.
        match respond(fd, notif.id, 0, CONTINUE) {
            Ok(()) => {}
            Err(libc::ENOENT) => return Ok(()),
            Err(_) => deny_or_stop(fd, notif.id)?,
        }
    }
}

fn deny_or_stop(fd: i32, id: u64) -> io::Result<()> {
    for _ in 0..DENY_ATTEMPTS {
        match deny(fd, id) {
            Ok(()) => return Ok(()),
            // The kernel dropped the id. The child is not blocked on it.
            Err(libc::ENOENT) => return Ok(()),
            Err(_) => {}
        }
    }
    Err(io::Error::other("seccomp deny did not answer the open"))
}

fn open_is_secret(
    notif: &SeccompNotif,
    globs: &[String],
    inodes: &HashSet<(u64, u64)>,
    writes: &[String],
) -> bool {
    let Some((dirfd, path_addr)) = open_args(notif.data.nr, &notif.data.args) else {
        return true;
    };
    let Some(path) = remote_path(notif.pid, path_addr) else {
        // The path bytes were not readable. Landlock still applies if
        // the syscall continues. A missing path is not proof of a secret.
        return false;
    };
    let inode = child_inode(notif.pid, dirfd, &path);
    blocks_open_bytes(&path, globs, inodes, inode, writes)
}

fn granted_writes(writes: &[PathBuf]) -> Vec<String> {
    writes
        .iter()
        .filter_map(|path| normalize_open_path(&path.to_string_lossy()))
        .filter(|path| !path.is_empty() && path != "/")
        .collect()
}

fn open_args(nr: i32, args: &[u64; 6]) -> Option<(i64, u64)> {
    #[cfg(target_arch = "x86_64")]
    if nr == libc::SYS_open as i32 || nr == libc::SYS_creat as i32 {
        return Some((libc::AT_FDCWD as i64, args[0]));
    }
    if nr == libc::SYS_openat as i32 || nr == SYS_OPENAT2 {
        return Some((args[0] as i64, args[1]));
    }
    None
}

fn blocks_open_bytes(
    path: &[u8],
    globs: &[String],
    inodes: &HashSet<(u64, u64)>,
    inode: Option<(u64, u64)>,
    writes: &[String],
) -> bool {
    if let Ok(text) = std::str::from_utf8(path) {
        // An explicit write grant removed this path from the dest list.
        // The deny glob still names it. The grant wins for this path.
        if is_granted_write(text, writes) {
            return false;
        }
        if name_is_secret(globs, text) {
            return true;
        }
    } else {
        // A non-UTF-8 parent must not hide a dest-deny leaf such as `.env`.
        let lossy = String::from_utf8_lossy(path);
        if name_is_secret(globs, &lossy) {
            return true;
        }
    }
    inode.is_some_and(|key| inodes.contains(&key))
}

fn is_granted_write(path: &str, writes: &[String]) -> bool {
    let Some(path) = normalize_open_path(path) else {
        return false;
    };
    writes.iter().any(|grant| grant == &path)
}

fn name_is_secret(globs: &[String], path: &str) -> bool {
    let Some(path) = normalize_open_path(path) else {
        return false;
    };
    if path.is_empty() || path == "/" {
        return false;
    }
    if crate::deny::path_is_denied_glob(globs, &path) {
        return true;
    }
    let Some(base) = path.rsplit('/').next() else {
        return false;
    };
    base != path && crate::deny::path_is_denied_glob(globs, base)
}

fn normalize_open_path(path: &str) -> Option<String> {
    let slashed = path.replace('\\', "/");
    let absolute = slashed.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in slashed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if parts.pop().is_none() && !absolute {
                parts.push("..");
            }
            continue;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return if absolute {
            Some("/".to_string())
        } else {
            Some(String::new())
        };
    }
    let joined = parts.join("/");
    if absolute {
        Some(format!("/{joined}"))
    } else {
        Some(joined)
    }
}

fn remote_path(pid: u32, addr: u64) -> Option<Vec<u8>> {
    if addr == 0 {
        return None;
    }
    let mut buf = [0u8; 4096];
    let n = read_remote(pid, addr, &mut buf)?;
    let end = buf[..n].iter().position(|byte| *byte == 0)?;
    Some(buf[..end].to_vec())
}

fn read_remote(pid: u32, addr: u64, buf: &mut [u8]) -> Option<usize> {
    let local = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let remote = libc::iovec {
        iov_base: addr as usize as *mut libc::c_void,
        iov_len: buf.len(),
    };
    // SAFETY: `buf` is `iov_len` bytes. `addr` is the child's pointer
    // from the seccomp notification. A bad address returns an error.
    let n = unsafe { libc::process_vm_readv(pid as i32, &local, 1, &remote, 1, 0) };
    if n <= 0 { None } else { Some(n as usize) }
}

fn child_inode(pid: u32, dirfd: i64, path: &[u8]) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let mut full = if path.first() == Some(&b'/') {
        format!("/proc/{pid}/root").into_bytes()
    } else if is_cwd(dirfd) {
        format!("/proc/{pid}/cwd/").into_bytes()
    } else if (0..1_048_576).contains(&dirfd) {
        format!("/proc/{pid}/fd/{dirfd}/").into_bytes()
    } else {
        return None;
    };
    full.extend_from_slice(path);
    let text = std::ffi::OsStr::from_bytes(&full);
    let c_path = std::ffi::CString::new(text.as_bytes()).ok()?;
    // SAFETY: `c_path` is a NUL-terminated proc path. `O_PATH` does not
    // read the file. The descriptor is closed by `File`'s drop.
    let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file.metadata().ok()?;
    Some((meta.dev(), meta.ino()))
}

fn is_cwd(dirfd: i64) -> bool {
    dirfd == libc::AT_FDCWD as i64 || dirfd as u32 == 0xFFFF_FF9C
}

enum Poll {
    Ready,
    Shutdown,
    Gone,
}

fn poll_two(left: i32, right: i32) -> Poll {
    loop {
        let mut fds = [
            libc::pollfd {
                fd: left,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: right,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: `fds` is two poll slots. Infinite wait wakes on either fd.
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
        if rc < 0 {
            if io::Error::last_os_error().kind() == ErrorKind::Interrupted {
                continue;
            }
            return Poll::Gone;
        }
        if fds[1].revents != 0 {
            return Poll::Shutdown;
        }
        if fds[0].revents & libc::POLLIN != 0 {
            return Poll::Ready;
        }
        if fds[0].revents != 0 {
            return Poll::Gone;
        }
    }
}

#[cfg(test)]
struct NotifScript {
    queue: std::collections::VecDeque<SeccompNotif>,
    pulled: usize,
    sends: Vec<(u64, i32, u32)>,
    shutdown_fd: i32,
    send_errno: i32,
}

#[cfg(test)]
thread_local! {
    static NOTIF_SCRIPT: std::cell::RefCell<Option<NotifScript>> = const { std::cell::RefCell::new(None) };
}

/// `None` when this thread has no script. `Some(None)` means the queue
/// is empty: wake shutdown so a loop that ignored the error cannot spin.
#[cfg(test)]
fn take_scripted_notif() -> Option<Option<SeccompNotif>> {
    NOTIF_SCRIPT.with(|slot| {
        let mut guard = slot.borrow_mut();
        let script = guard.as_mut()?;
        if let Some(notif) = script.queue.pop_front() {
            script.pulled += 1;
            return Some(Some(notif));
        }
        let byte = [1u8];
        unsafe {
            libc::send(
                script.shutdown_fd,
                byte.as_ptr().cast(),
                1,
                libc::MSG_NOSIGNAL,
            );
        }
        Some(None)
    })
}

#[cfg(test)]
fn scripted_send_errno(id: u64, error: i32, flags: u32) -> Option<i32> {
    NOTIF_SCRIPT.with(|slot| {
        let mut guard = slot.borrow_mut();
        let script = guard.as_mut()?;
        script.sends.push((id, error, flags));
        Some(script.send_errno)
    })
}

fn recv_notif(fd: i32) -> Option<SeccompNotif> {
    #[cfg(test)]
    if let Some(scripted) = take_scripted_notif() {
        return scripted;
    }
    let mut notif = SeccompNotif {
        id: 0,
        pid: 0,
        flags: 0,
        data: SeccompData {
            nr: 0,
            arch: 0,
            instruction_pointer: 0,
            args: [0; 6],
        },
    };
    // SAFETY: `notif` matches `seccomp_notif`. The fd is the listener.
    let rc = sys_ioctl(fd, ioctl_recv(), (&mut notif as *mut SeccompNotif).cast());
    if rc < 0 { None } else { Some(notif) }
}

fn deny(fd: i32, id: u64) -> Result<(), i32> {
    // A positive errno is stored in the return register as success.
    // `open` would then come back as a live descriptor.
    respond(fd, id, -libc::EACCES, 0)
}

fn respond(fd: i32, id: u64, error: i32, flags: u32) -> Result<(), i32> {
    #[cfg(test)]
    if let Some(err) = scripted_send_errno(id, error, flags) {
        return Err(err);
    }
    let resp = SeccompResp {
        id,
        val: 0,
        error,
        flags,
    };
    // SAFETY: `resp` matches `seccomp_notif_resp`. `error` is 0 or a
    // negative errno. `CONTINUE` requires both `error` and `val` to be 0.
    let rc = sys_ioctl(
        fd,
        ioctl_send(),
        (&resp as *const SeccompResp).cast_mut().cast(),
    );
    if rc >= 0 {
        return Ok(());
    }
    Err(std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO))
}

fn recv_fd_or_shutdown(sock: i32, shutdown_read: i32) -> Option<OwnedFd> {
    match poll_two(sock, shutdown_read) {
        Poll::Ready => recv_fd(sock),
        Poll::Shutdown | Poll::Gone => None,
    }
}

fn recv_fd(sock: i32) -> Option<OwnedFd> {
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let mut ctrl = Ctrl([0u8; 256]);
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov as *mut libc::iovec;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl.0.as_mut_ptr().cast();
    msg.msg_controllen = std::mem::size_of::<Ctrl>() as _;
    // SAFETY: `msg` points at `iov` and `ctrl`, both live for the call.
    // `MSG_CMSG_CLOEXEC` keeps the received listener out of exec.
    let n = unsafe { libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC) };
    if n < 1 {
        return None;
    }
    // SAFETY: `recvmsg` filled `msg`. `CMSG_FIRSTHDR` is null when the
    // control buffer has no header.
    let hdr = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    if hdr.is_null() {
        return None;
    }
    // SAFETY: `hdr` came from `CMSG_FIRSTHDR` for this `msg`.
    let hdr_ref = unsafe { &*hdr };
    if hdr_ref.cmsg_level != libc::SOL_SOCKET || hdr_ref.cmsg_type != libc::SCM_RIGHTS {
        return None;
    }
    // SAFETY: `CMSG_DATA` points at the fd payload inside `ctrl`.
    let raw = unsafe { std::ptr::read_unaligned(libc::CMSG_DATA(hdr) as *const i32) };
    if raw < 0 {
        return None;
    }
    Some(unsafe { OwnedFd::from_raw_fd(raw) })
}

fn send_fd(sock: i32, fd: i32) -> io::Result<()> {
    let mut byte = [0u8; 1];
    let iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let mut ctrl = Ctrl([0u8; 256]);
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &iov as *const libc::iovec as *mut libc::iovec;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl.0.as_mut_ptr().cast();
    // SAFETY: `CMSG_SPACE` only computes a byte count.
    let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<i32>() as libc::c_uint) };
    msg.msg_controllen = space as _;
    // SAFETY: `msg_control` points at `ctrl`.
    let hdr = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    if hdr.is_null() {
        return Err(io::Error::other("dest-deny open filter has no cmsg"));
    }
    unsafe {
        (*hdr).cmsg_level = libc::SOL_SOCKET;
        (*hdr).cmsg_type = libc::SCM_RIGHTS;
        (*hdr).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<i32>() as libc::c_uint) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(hdr) as *mut i32, fd);
    }
    // SAFETY: `msg` points at `iov` and `ctrl` for this call.
    let n = unsafe { libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn install_listener() -> io::Result<OwnedFd> {
    let mut filter = open_filter();
    let prog = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: `prog` points at `filter` for this call. The return value
    // is the listener fd, not a syscall result of 0.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            SECCOMP_FILTER_FLAG_NEW_LISTENER,
            &prog as *const libc::sock_fprog,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(rc as i32) })
}

fn open_filter() -> Vec<libc::sock_filter> {
    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;
    let mut filter = vec![
        libc::sock_filter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 4,
        },
        libc::sock_filter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: AUDIT_ARCH,
        },
        libc::sock_filter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO | (libc::EPERM as u32),
        },
        libc::sock_filter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 0,
        },
    ];
    for nr in trapped_syscalls() {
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
            k: SECCOMP_RET_USER_NOTIF,
        });
    }
    filter.push(libc::sock_filter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });
    filter
}

fn trapped_syscalls() -> Vec<u32> {
    let mut out = vec![libc::SYS_openat as u32, SYS_OPENAT2 as u32];
    #[cfg(target_arch = "x86_64")]
    {
        out.push(libc::SYS_open as u32);
        out.push(libc::SYS_creat as u32);
    }
    out
}

fn sys_ioctl(fd: i32, request: u64, arg: *mut libc::c_void) -> i64 {
    // SAFETY: caller passes a live seccomp notification buffer or response.
    unsafe { libc::syscall(libc::SYS_ioctl, fd as i64, request as i64, arg as i64) }
}

fn ioctl_recv() -> u64 {
    ioc(3, 0, std::mem::size_of::<SeccompNotif>() as u32)
}

fn ioctl_send() -> u64 {
    ioc(3, 1, std::mem::size_of::<SeccompResp>() as u32)
}

const fn ioc(dir: u32, nr: u32, size: u32) -> u64 {
    ((dir << 30) | (size << 16) | (b'!' as u32) << 8 | nr) as u64
}

fn socket_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    // SAFETY: `fds` receives two new descriptors. Both are `CLOEXEC`.
    let rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::os::fd::AsRawFd;

    use super::{blocks_open_bytes, name_is_secret};
    use crate::deny::default_secret_denies;

    #[test]
    fn nested_env_is_secret_and_a_later_hardlink_name_is_not() {
        let globs = default_secret_denies();
        assert!(name_is_secret(&globs, "sub/.env"));
        assert!(name_is_secret(&globs, "sub/.ENV"));
        assert!(name_is_secret(&globs, "./.env"));
        assert!(name_is_secret(&globs, "sub/../.env"));
        assert!(!name_is_secret(&globs, "late.txt"));
        assert!(!name_is_secret(&globs, "notes.txt"));
        assert!(!name_is_secret(&globs, "readme.md"));
        let mut inodes = HashSet::new();
        inodes.insert((7, 11));
        assert!(blocks_open_bytes(
            b"late.txt",
            &globs,
            &inodes,
            Some((7, 11)),
            &[]
        ));
        assert!(!blocks_open_bytes(
            b"notes.txt",
            &globs,
            &inodes,
            Some((1, 2)),
            &[]
        ));
        assert!(blocks_open_bytes(b"sub/.env", &globs, &inodes, None, &[]));
        assert!(blocks_open_bytes(
            b"\xff/.env",
            &globs,
            &HashSet::new(),
            None,
            &[]
        ));
        assert!(!blocks_open_bytes(
            b"\xff/notes.txt",
            &globs,
            &HashSet::new(),
            None,
            &[]
        ));
        let writes = vec!["/tmp/grok/auth.json".to_string()];
        assert!(blocks_open_bytes(
            b"/tmp/grok/auth.json",
            &globs,
            &inodes,
            None,
            &[]
        ));
        assert!(!blocks_open_bytes(
            b"/tmp/grok/auth.json",
            &globs,
            &inodes,
            Some((7, 11)),
            &writes
        ));
    }

    fn notif(id: u64, arch: u32, nr: i32, arg0: u64, arg1: u64) -> super::SeccompNotif {
        super::SeccompNotif {
            id,
            pid: 0,
            flags: 0,
            data: super::SeccompData {
                nr,
                arch,
                instruction_pointer: 0,
                args: [arg0, arg1, 0, 0, 0, 0],
            },
        }
    }

    struct ClearNotifScript;

    impl Drop for ClearNotifScript {
        fn drop(&mut self) {
            super::NOTIF_SCRIPT.with(|slot| *slot.borrow_mut() = None);
        }
    }

    fn unanswered(label: &str, first: super::SeccompNotif) -> Vec<(u64, i32, u32)> {
        let _clear = ClearNotifScript;
        let (serve_sock, setup_sock) = super::socket_pair().expect("serve socket");
        let (shutdown_read, shutdown_write) = super::socket_pair().expect("shutdown socket");
        let (listener, peer) = super::socket_pair().expect("listener");
        let byte = [1u8];
        let wrote = unsafe {
            libc::send(
                peer.as_raw_fd(),
                byte.as_ptr().cast(),
                1,
                libc::MSG_NOSIGNAL,
            )
        };
        assert_eq!(wrote, 1, "{label} listener must be readable");
        super::send_fd(setup_sock.as_raw_fd(), listener.as_raw_fd()).expect("send listener");
        drop(setup_sock);
        let follower = notif(first.id + 1_000, super::AUDIT_ARCH, -1, 0, 0);
        super::NOTIF_SCRIPT.with(|slot| {
            *slot.borrow_mut() = Some(super::NotifScript {
                queue: std::collections::VecDeque::from([first, follower]),
                pulled: 0,
                sends: Vec::new(),
                shutdown_fd: shutdown_write.as_raw_fd(),
                send_errno: libc::EIO,
            });
        });
        let result = super::serve(
            serve_sock,
            shutdown_read,
            Vec::new(),
            HashSet::new(),
            Vec::new(),
        );
        let err = match result {
            Err(err) => err,
            Ok(()) => panic!("{label}: failed deny returned success and the loop continued"),
        };
        assert_eq!(
            err.to_string(),
            "seccomp deny did not answer the open",
            "{label}"
        );
        super::NOTIF_SCRIPT.with(|slot| {
            let script = slot.borrow();
            let script = script.as_ref().expect("script");
            assert_eq!(
                script.pulled, 1,
                "{label} must not read the next notification"
            );
            script.sends.clone()
        })
    }

    #[test]
    fn wrong_arch_deny_failure_stops_before_the_next_notification() {
        let id = 11;
        let sends = unanswered(
            "wrong arch",
            notif(
                id,
                super::AUDIT_ARCH.wrapping_add(1),
                libc::SYS_openat as i32,
                0,
                0,
            ),
        );
        assert_eq!(
            sends,
            vec![
                (id, -libc::EACCES, 0),
                (id, -libc::EACCES, 0),
                (id, -libc::EACCES, 0),
            ]
        );
    }

    #[test]
    fn secret_deny_failure_stops_before_the_next_notification() {
        let id = 22;
        let sends = unanswered("secret", notif(id, super::AUDIT_ARCH, -1, 0, 0));
        assert_eq!(
            sends,
            vec![
                (id, -libc::EACCES, 0),
                (id, -libc::EACCES, 0),
                (id, -libc::EACCES, 0),
            ]
        );
    }

    #[test]
    fn continue_failure_deny_stops_before_the_next_notification() {
        let id = 33;
        let sends = unanswered(
            "continue",
            notif(id, super::AUDIT_ARCH, libc::SYS_openat as i32, 0, 0),
        );
        assert_eq!(
            sends,
            vec![
                (id, 0, super::CONTINUE),
                (id, -libc::EACCES, 0),
                (id, -libc::EACCES, 0),
                (id, -libc::EACCES, 0),
            ]
        );
    }

    #[test]
    fn gone_notification_is_not_an_unanswered_open() {
        let _clear = ClearNotifScript;
        let (serve_sock, setup_sock) = super::socket_pair().expect("serve socket");
        let (shutdown_read, shutdown_write) = super::socket_pair().expect("shutdown socket");
        let (listener, peer) = super::socket_pair().expect("listener");
        let byte = [1u8];
        let wrote = unsafe {
            libc::send(
                peer.as_raw_fd(),
                byte.as_ptr().cast(),
                1,
                libc::MSG_NOSIGNAL,
            )
        };
        assert_eq!(wrote, 1, "listener must be readable");
        super::send_fd(setup_sock.as_raw_fd(), listener.as_raw_fd()).expect("send listener");
        drop(setup_sock);
        let id = 55;
        super::NOTIF_SCRIPT.with(|slot| {
            *slot.borrow_mut() = Some(super::NotifScript {
                queue: std::collections::VecDeque::from([notif(
                    id,
                    super::AUDIT_ARCH.wrapping_add(1),
                    libc::SYS_openat as i32,
                    0,
                    0,
                )]),
                pulled: 0,
                sends: Vec::new(),
                shutdown_fd: shutdown_write.as_raw_fd(),
                send_errno: libc::ENOENT,
            });
        });
        let result = super::serve(
            serve_sock,
            shutdown_read,
            Vec::new(),
            HashSet::new(),
            Vec::new(),
        );
        assert!(
            result.is_ok(),
            "a gone notification is not an unanswered open"
        );
        let sends = super::NOTIF_SCRIPT.with(|slot| {
            slot.borrow()
                .as_ref()
                .map(|script| script.sends.clone())
                .unwrap_or_default()
        });
        assert_eq!(sends, vec![(id, -libc::EACCES, 0)]);
    }

    #[test]
    fn failed_deny_is_visible_when_the_parent_joins() {
        let id = 44;
        let (serve_sock, setup_sock) = super::socket_pair().expect("serve socket");
        let (shutdown_read, shutdown_write) = super::socket_pair().expect("shutdown socket");
        let (listener, peer) = super::socket_pair().expect("listener");
        let byte = [1u8];
        let wrote = unsafe {
            libc::send(
                peer.as_raw_fd(),
                byte.as_ptr().cast(),
                1,
                libc::MSG_NOSIGNAL,
            )
        };
        assert_eq!(wrote, 1, "listener must be readable");
        super::send_fd(setup_sock.as_raw_fd(), listener.as_raw_fd()).expect("send listener");
        drop(setup_sock);
        let shutdown_fd = shutdown_write.as_raw_fd();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let thread = std::thread::Builder::new()
            .name("workpen-secret".to_string())
            .spawn(move || {
                super::NOTIF_SCRIPT.with(|slot| {
                    *slot.borrow_mut() = Some(super::NotifScript {
                        queue: std::collections::VecDeque::from([
                            notif(
                                id,
                                super::AUDIT_ARCH.wrapping_add(1),
                                libc::SYS_openat as i32,
                                0,
                                0,
                            ),
                            notif(id + 1_000, super::AUDIT_ARCH, -1, 0, 0),
                        ]),
                        pulled: 0,
                        sends: Vec::new(),
                        shutdown_fd,
                        send_errno: libc::EIO,
                    });
                });
                let result = super::serve(
                    serve_sock,
                    shutdown_read,
                    Vec::new(),
                    HashSet::new(),
                    Vec::new(),
                );
                let _ = done_tx.send(result.as_ref().err().map(|err| err.to_string()));
                result
            })
            .expect("spawn supervisor");
        let message = done_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("supervisor did not finish");
        assert_eq!(
            message.as_deref(),
            Some("seccomp deny did not answer the open")
        );
        let supervisor = super::Supervisor {
            shutdown_write,
            _child_sock: listener,
            thread: Some(thread),
        };
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(supervisor)));
        let payload = panicked.expect_err("parent join must surface the unanswered open");
        let text = payload
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| payload.downcast_ref::<&str>().copied())
            .unwrap_or("");
        assert_eq!(
            text,
            "workpen: secret supervisor stopped with an unanswered open: seccomp deny did not answer the open"
        );
        drop(peer);
    }
}
