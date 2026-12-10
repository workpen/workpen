//! Docker guest entrypoint. Denies `open`, `openat`, and `openat2` whose
//! final component is `.env` in any ASCII case, then execs the real program.
//!
//! The filter is inherited across exec, so a direct syscall is checked too.
//! The default Docker profile rejects `clone3`, `pidfd_getfd`, and
//! `process_vm_readv` when every capability is dropped. This process uses
//! `fork` (or `clone` with `SIGCHLD`), passes the listener with
//! `SCM_RIGHTS`, and reads the child through `/proc`.
//! Build with `panic=abort`, `opt-level=s`, `codegen-units=1`,
//! `linker-flavor=ld.lld`, `-nostdlib`, and `--remap-path-prefix`.

#![no_std]
#![no_main]

include!("guest_leaf.rs");

const AT_FDCWD: i64 = -100;
const EACCES: i64 = 13;
const EINTR: i64 = 4;
const EIO: i64 = 5;
const O_CLOEXEC: i64 = 0x80000;
const O_DIRECTORY: i64 = 0x10000;
const O_PATH: i64 = 0x200000;
const AF_UNIX: i64 = 1;
const SOCK_STREAM: i64 = 1;
const SOL_SOCKET: i32 = 1;
const SCM_RIGHTS: i32 = 1;
const POLLIN: i16 = 1;
const SIG_BLOCK: i64 = 0;
const WNOHANG: i64 = 1;

#[cfg(target_arch = "x86_64")]
const ARCH: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const ARCH: u32 = 0xC000_00B7;

#[cfg(target_arch = "x86_64")]
const SYS_READ: i64 = 0;
#[cfg(target_arch = "aarch64")]
const SYS_READ: i64 = 63;
#[cfg(target_arch = "x86_64")]
const SYS_WRITE: i64 = 1;
#[cfg(target_arch = "aarch64")]
const SYS_WRITE: i64 = 64;
#[cfg(target_arch = "x86_64")]
const SYS_CLOSE: i64 = 3;
#[cfg(target_arch = "aarch64")]
const SYS_CLOSE: i64 = 57;
#[cfg(target_arch = "x86_64")]
const SYS_PPOLL: i64 = 271;
#[cfg(target_arch = "aarch64")]
const SYS_PPOLL: i64 = 73;
#[cfg(target_arch = "x86_64")]
const SYS_SIGNALFD4: i64 = 289;
#[cfg(target_arch = "aarch64")]
const SYS_SIGNALFD4: i64 = 74;
#[cfg(target_arch = "x86_64")]
const SYS_RT_SIGPROCMASK: i64 = 14;
#[cfg(target_arch = "aarch64")]
const SYS_RT_SIGPROCMASK: i64 = 135;
#[cfg(target_arch = "x86_64")]
const SYS_EXIT_GROUP: i64 = 231;
#[cfg(target_arch = "aarch64")]
const SYS_EXIT_GROUP: i64 = 94;
#[cfg(target_arch = "x86_64")]
const SYS_WAIT4: i64 = 61;
#[cfg(target_arch = "aarch64")]
const SYS_WAIT4: i64 = 260;
#[cfg(target_arch = "x86_64")]
const SYS_EXECVE: i64 = 59;
#[cfg(target_arch = "aarch64")]
const SYS_EXECVE: i64 = 221;
#[cfg(target_arch = "x86_64")]
const SYS_FORK: i64 = 57;
#[cfg(target_arch = "aarch64")]
const SYS_CLONE: i64 = 220;
#[cfg(target_arch = "x86_64")]
const SYS_SOCKETPAIR: i64 = 53;
#[cfg(target_arch = "aarch64")]
const SYS_SOCKETPAIR: i64 = 199;
#[cfg(target_arch = "x86_64")]
const SYS_SENDMSG: i64 = 46;
#[cfg(target_arch = "aarch64")]
const SYS_SENDMSG: i64 = 211;
#[cfg(target_arch = "x86_64")]
const SYS_RECVMSG: i64 = 47;
#[cfg(target_arch = "aarch64")]
const SYS_RECVMSG: i64 = 207;
#[cfg(target_arch = "x86_64")]
const SYS_PREAD64: i64 = 17;
#[cfg(target_arch = "aarch64")]
const SYS_PREAD64: i64 = 67;
#[cfg(target_arch = "x86_64")]
const SYS_PIPE2: i64 = 293;
#[cfg(target_arch = "aarch64")]
const SYS_PIPE2: i64 = 59;
#[cfg(target_arch = "x86_64")]
const SYS_OPENAT: i64 = 257;
#[cfg(target_arch = "aarch64")]
const SYS_OPENAT: i64 = 56;
const SYS_OPENAT2: i64 = 437;
#[cfg(target_arch = "x86_64")]
const SYS_OPEN: i64 = 2;
#[cfg(target_arch = "x86_64")]
const SYS_CREAT: i64 = 85;
#[cfg(target_arch = "x86_64")]
const SYS_SECCOMP: i64 = 317;
#[cfg(target_arch = "aarch64")]
const SYS_SECCOMP: i64 = 277;
#[cfg(target_arch = "x86_64")]
const SYS_PRCTL: i64 = 157;
#[cfg(target_arch = "aarch64")]
const SYS_PRCTL: i64 = 167;
#[cfg(target_arch = "x86_64")]
const SYS_IOCTL: i64 = 16;
#[cfg(target_arch = "aarch64")]
const SYS_IOCTL: i64 = 29;
#[cfg(target_arch = "x86_64")]
const SYS_KILL: i64 = 62;
#[cfg(target_arch = "aarch64")]
const SYS_KILL: i64 = 129;

const PR_SET_NO_NEW_PRIVS: i64 = 38;
const SECCOMP_SET_MODE_FILTER: i64 = 1;
const SECCOMP_FILTER_FLAG_NEW_LISTENER: i64 = 8;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const ADDFD_FLAG_SEND: u32 = 2;

#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

#[repr(C)]
struct TimeSpec {
    sec: i64,
    nsec: i64,
}

#[repr(C)]
struct IoVec {
    base: *mut u8,
    len: usize,
}

#[repr(C)]
struct MsgHdr {
    name: usize,
    namelen: i32,
    pad0: i32,
    iov: usize,
    iovlen: usize,
    control: usize,
    controllen: usize,
    flags: i32,
    pad1: i32,
}

#[repr(C)]
struct Rights {
    len: usize,
    level: i32,
    kind: i32,
    fd: i32,
    pad: i32,
}

const _: () = assert!(core::mem::size_of::<MsgHdr>() == 56);
const _: () = assert!(core::mem::offset_of!(MsgHdr, iov) == 16);
const _: () = assert!(core::mem::offset_of!(MsgHdr, control) == 32);
const _: () = assert!(core::mem::size_of::<Rights>() == 24);
const _: () = assert!(core::mem::offset_of!(Rights, fd) == 16);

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

#[repr(C)]
struct AddFd {
    id: u64,
    flags: u32,
    srcfd: u32,
    newfd: u32,
    newfd_flags: u32,
}

const fn ioc(dir: u32, nr: u32, size: u32) -> u64 {
    ((dir << 30) | (size << 16) | (b'!' as u32) << 8 | nr) as u64
}

fn ioctl_recv() -> u64 {
    ioc(3, 0, core::mem::size_of::<SeccompNotif>() as u32)
}

fn ioctl_send() -> u64 {
    ioc(3, 1, core::mem::size_of::<SeccompResp>() as u32)
}

fn ioctl_addfd() -> u64 {
    ioc(1, 3, core::mem::size_of::<AddFd>() as u32)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    exit(2);
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_eh_personality() {}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn memcpy(dst: *mut u8, src: *const u8, len: usize) -> *mut u8 {
    let mut index = 0usize;
    while index < len {
        unsafe { *dst.add(index) = *src.add(index) };
        index += 1;
    }
    dst
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn memmove(dst: *mut u8, src: *const u8, len: usize) -> *mut u8 {
    if (dst as usize) <= (src as usize) {
        unsafe { memcpy(dst, src, len) }
    } else {
        let mut index = len;
        while index > 0 {
            index -= 1;
            unsafe { *dst.add(index) = *src.add(index) };
        }
        dst
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn memset(dst: *mut u8, value: i32, len: usize) -> *mut u8 {
    let mut index = 0usize;
    while index < len {
        unsafe { *dst.add(index) = value as u8 };
        index += 1;
    }
    dst
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn memcmp(left: *const u8, right: *const u8, len: usize) -> i32 {
    let mut index = 0usize;
    while index < len {
        let a = unsafe { *left.add(index) };
        let b = unsafe { *right.add(index) };
        if a != b {
            return a as i32 - b as i32;
        }
        index += 1;
    }
    0
}

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
unsafe extern "C" fn _start() -> ! {
    core::arch::naked_asm!(
        "mov rdi, rsp",
        "call {main}",
        "ud2",
        main = sym guard_main,
    );
}

#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
unsafe extern "C" fn _start() -> ! {
    core::arch::naked_asm!(
        "mov x0, sp",
        "bl {main}",
        "udf #0",
        main = sym guard_main,
    );
}

unsafe fn syscall(nr: i64, a0: i64, a1: i64, a2: i64, a3: i64, a4: i64, a5: i64) -> i64 {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let mut ret = nr;
        core::arch::asm!(
            "syscall",
            inout("rax") ret,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            in("r10") a3,
            in("r8") a4,
            in("r9") a5,
            out("rcx") _,
            out("r11") _,
        );
        ret
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let mut ret = a0;
        core::arch::asm!(
            "svc #0",
            in("x8") nr,
            inout("x0") ret,
            in("x1") a1,
            in("x2") a2,
            in("x3") a3,
            in("x4") a4,
            in("x5") a5,
        );
        ret
    }
}

fn exit(code: i32) -> ! {
    unsafe {
        syscall(SYS_EXIT_GROUP, code as i64, 0, 0, 0, 0, 0);
    }
    loop {}
}

fn eprint(text: &[u8]) {
    unsafe {
        syscall(
            SYS_WRITE,
            2,
            text.as_ptr() as i64,
            text.len() as i64,
            0,
            0,
            0,
        );
    }
}

fn close_fd(fd: i32) {
    if fd >= 0 {
        unsafe { syscall(SYS_CLOSE, fd as i64, 0, 0, 0, 0, 0) };
    }
}

fn read_full(fd: i32, buf: &mut [u8]) -> bool {
    let mut got = 0usize;
    while got < buf.len() {
        let n = unsafe {
            syscall(
                SYS_READ,
                fd as i64,
                buf[got..].as_mut_ptr() as i64,
                (buf.len() - got) as i64,
                0,
                0,
                0,
            )
        };
        if n == -EINTR {
            continue;
        }
        if n <= 0 {
            return false;
        }
        got += n as usize;
    }
    true
}

fn write_full(fd: i32, buf: &[u8]) -> bool {
    let mut sent = 0usize;
    while sent < buf.len() {
        let n = unsafe {
            syscall(
                SYS_WRITE,
                fd as i64,
                buf[sent..].as_ptr() as i64,
                (buf.len() - sent) as i64,
                0,
                0,
                0,
            )
        };
        if n == -EINTR {
            continue;
        }
        if n <= 0 {
            return false;
        }
        sent += n as usize;
    }
    true
}

fn fail_child(child: i32, code: i32) -> ! {
    if child > 0 {
        unsafe { syscall(SYS_KILL, child as i64, 9, 0, 0, 0, 0) };
        let mut status = 0i32;
        unsafe {
            syscall(
                SYS_WAIT4,
                child as i64,
                &mut status as *mut i32 as i64,
                0,
                0,
                0,
                0,
            )
        };
    }
    exit(code);
}

fn stmt(k: u32) -> SockFilter {
    SockFilter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k,
    }
}

fn load_abs(offset: u32) -> SockFilter {
    SockFilter {
        code: 0x20,
        jt: 0,
        jf: 0,
        k: offset,
    }
}

fn jeq(value: u32, yes: u8, no: u8) -> SockFilter {
    SockFilter {
        code: 0x15,
        jt: yes,
        jf: no,
        k: value,
    }
}

fn install_listener() -> i32 {
    let mut filters = [SockFilter {
        code: 0,
        jt: 0,
        jf: 0,
        k: 0,
    }; 16];
    let mut count = 0usize;
    let mut push = |item: SockFilter| {
        filters[count] = item;
        count += 1;
    };
    push(load_abs(4));
    push(jeq(ARCH, 1, 0));
    push(stmt(SECCOMP_RET_ERRNO | 13));
    push(load_abs(0));
    for number in TRAPPED {
        push(jeq(number as u32, 0, 1));
        push(stmt(SECCOMP_RET_USER_NOTIF));
    }
    push(stmt(SECCOMP_RET_ALLOW));
    let prog = SockFprog {
        len: count as u16,
        filter: filters.as_ptr(),
    };
    let fd = unsafe {
        syscall(
            SYS_SECCOMP,
            SECCOMP_SET_MODE_FILTER,
            SECCOMP_FILTER_FLAG_NEW_LISTENER,
            &prog as *const SockFprog as i64,
            0,
            0,
            0,
        )
    };
    fd as i32
}

#[cfg(target_arch = "x86_64")]
const TRAPPED: [i64; 4] = [SYS_OPEN, SYS_CREAT, SYS_OPENAT, SYS_OPENAT2];
#[cfg(target_arch = "aarch64")]
const TRAPPED: [i64; 2] = [SYS_OPENAT, SYS_OPENAT2];

unsafe extern "C" fn guard_main(sp: *const usize) -> ! {
    unsafe {
        let argc = *sp;
        if argc < 2 {
            eprint(b"workpen: guest supervisor needs the child program\n");
            exit(2);
        }
        let argv = sp.add(1);
        let envp = argv.add(argc + 1);
        let mut socks = [0i32; 2];
        let mut go = [0i32; 2];
        if syscall(
            SYS_SOCKETPAIR,
            AF_UNIX,
            SOCK_STREAM | O_CLOEXEC,
            0,
            socks.as_mut_ptr() as i64,
            0,
            0,
        ) < 0
            || syscall(SYS_PIPE2, go.as_mut_ptr() as i64, O_CLOEXEC, 0, 0, 0, 0) < 0
        {
            eprint(b"workpen: guest supervisor pipe failed\n");
            exit(10);
        }
        let pid = fork_child();
        if pid < 0 {
            eprint(b"workpen: guest supervisor fork failed\n");
            exit(11);
        }
        if pid == 0 {
            close_fd(socks[0]);
            close_fd(go[1]);
            child_exec(
                socks[1],
                go[0],
                argv.add(1) as *const *const u8,
                envp as *const *const u8,
            );
        }
        close_fd(socks[1]);
        close_fd(go[0]);
        parent(pid as i32, socks[0], go[1]);
    }
}

fn child_exec(report: i32, go: i32, argv: *const *const u8, envp: *const *const u8) -> ! {
    let ready = unsafe { syscall(SYS_PRCTL, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0) };
    if ready < 0 {
        exit(14);
    }
    let listener = install_listener();
    if listener < 0 {
        eprint(b"workpen: guest supervisor seccomp failed\n");
        exit(14);
    }
    if !send_fd(report, listener) || !read_full(go, &mut [0u8; 1]) {
        exit(12);
    }
    close_fd(listener);
    close_fd(report);
    close_fd(go);
    let program = unsafe { *argv };
    unsafe {
        syscall(
            SYS_EXECVE,
            program as i64,
            argv as i64,
            envp as i64,
            0,
            0,
            0,
        );
    }
    eprint(b"workpen: guest supervisor exec failed\n");
    exit(15);
}

fn parent(child: i32, report: i32, go: i32) -> ! {
    let listener = recv_fd(report);
    if listener < 0 {
        eprint(b"workpen: guest supervisor could not take the listener\n");
        fail_child(child, 13);
    }
    if !write_full(go, &[1]) {
        fail_child(child, 12);
    }
    close_fd(report);
    close_fd(go);
    let mut mask = 0u64;
    for signal in [1u32, 2, 3, 15] {
        mask |= 1u64 << (signal - 1);
    }
    unsafe {
        syscall(
            SYS_RT_SIGPROCMASK,
            SIG_BLOCK,
            &mask as *const u64 as i64,
            0,
            8,
            0,
            0,
        )
    };
    let signals = unsafe {
        syscall(
            SYS_SIGNALFD4,
            -1,
            &mask as *const u64 as i64,
            8,
            O_CLOEXEC,
            0,
            0,
        )
    };
    if signals < 0 {
        eprint(b"workpen: guest supervisor signalfd failed\n");
        fail_child(child, 13);
    }
    supervise(listener as i32, child, signals as i32);
}

fn supervise(listener: i32, child: i32, signals: i32) -> ! {
    loop {
        let mut fds = [
            PollFd {
                fd: listener,
                events: POLLIN,
                revents: 0,
            },
            PollFd {
                fd: signals,
                events: POLLIN,
                revents: 0,
            },
        ];
        let timeout = TimeSpec {
            sec: 0,
            nsec: 200_000_000,
        };
        let polled = unsafe {
            syscall(
                SYS_PPOLL,
                fds.as_mut_ptr() as i64,
                2,
                &timeout as *const TimeSpec as i64,
                0,
                0,
                0,
            )
        };
        if polled < 0 && polled != -EINTR {
            fail_child(child, 13);
        }
        if fds[1].revents & POLLIN != 0 {
            forward_signal(signals, child);
        }
        if fds[0].revents & POLLIN != 0 {
            handle_one(listener);
        }
        if let Some(code) = reap(child) {
            close_fd(listener);
            close_fd(signals);
            exit(code);
        }
    }
}

fn forward_signal(signals: i32, child: i32) {
    let mut info = [0u8; 128];
    if !read_full(signals, &mut info) {
        return;
    }
    let signo = u32::from_le_bytes([info[0], info[1], info[2], info[3]]);
    if signo != 0 {
        unsafe { syscall(SYS_KILL, child as i64, signo as i64, 0, 0, 0, 0) };
    }
}

fn reap(child: i32) -> Option<i32> {
    let mut status = 0i32;
    let pid = unsafe {
        syscall(
            SYS_WAIT4,
            child as i64,
            &mut status as *mut i32 as i64,
            WNOHANG,
            0,
            0,
            0,
        )
    };
    if pid == 0 {
        return None;
    }
    if pid < 0 {
        return Some(1);
    }
    let signal = status & 0x7f;
    if signal == 0 {
        Some((status >> 8) & 0xff)
    } else {
        Some(128 + signal)
    }
}

fn handle_one(listener: i32) {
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
    let received = unsafe {
        syscall(
            SYS_IOCTL,
            listener as i64,
            ioctl_recv() as i64,
            &mut notif as *mut SeccompNotif as i64,
            0,
            0,
            0,
        )
    };
    if received < 0 {
        return;
    }
    if notif.data.arch != ARCH {
        respond(listener, notif.id, -EACCES);
        return;
    }
    let decision = decide(&notif);
    match decision {
        Decision::Deny => respond(listener, notif.id, -EACCES),
        Decision::Fail(err) => respond(listener, notif.id, err),
        Decision::Allow(fd, cloexec) => {
            let add = AddFd {
                id: notif.id,
                flags: ADDFD_FLAG_SEND,
                srcfd: fd as u32,
                newfd: 0,
                newfd_flags: if cloexec { O_CLOEXEC as u32 } else { 0 },
            };
            let added = unsafe {
                syscall(
                    SYS_IOCTL,
                    listener as i64,
                    ioctl_addfd() as i64,
                    &add as *const AddFd as i64,
                    0,
                    0,
                    0,
                )
            };
            close_fd(fd);
            if added < 0 {
                respond(listener, notif.id, -EIO);
            }
        }
    }
}

enum Decision {
    Deny,
    Fail(i64),
    Allow(i32, bool),
}

fn decide(notif: &SeccompNotif) -> Decision {
    let nr = notif.data.nr as i64;
    let pid = notif.pid as i32;
    #[cfg(target_arch = "x86_64")]
    if nr == SYS_OPEN {
        return open_copy(
            pid,
            AT_FDCWD,
            notif.data.args[0],
            notif.data.args[1],
            notif.data.args[2],
            None,
        );
    }
    #[cfg(target_arch = "x86_64")]
    if nr == SYS_CREAT {
        return open_copy(
            pid,
            AT_FDCWD,
            notif.data.args[0],
            0x241,
            notif.data.args[1],
            None,
        );
    }
    if nr == SYS_OPENAT {
        return open_copy(
            pid,
            notif.data.args[0] as i64,
            notif.data.args[1],
            notif.data.args[2],
            notif.data.args[3],
            None,
        );
    }
    if nr == SYS_OPENAT2 {
        return open_copy(
            pid,
            notif.data.args[0] as i64,
            notif.data.args[1],
            0,
            0,
            Some((notif.data.args[2], notif.data.args[3] as i64)),
        );
    }
    Decision::Deny
}

fn open_copy(
    pid: i32,
    dirfd: i64,
    path_ptr: u64,
    flags: u64,
    mode: u64,
    how: Option<(u64, i64)>,
) -> Decision {
    let mut buf = [0u8; 4096];
    let n = read_remote(pid, path_ptr, &mut buf);
    if n <= 0 {
        return Decision::Deny;
    }
    let Some(len) = buf[..n as usize].iter().position(|byte| *byte == 0) else {
        return Decision::Deny;
    };
    if leaf_is_env(&buf[..len]) {
        return Decision::Deny;
    }
    let cloexec = cloexec_requested(pid, flags, how);
    let mut path = [0u8; 4097];
    let mut index = 0usize;
    while index < len {
        path[index] = buf[index];
        index += 1;
    }
    path[len] = 0;
    let absolute = path[0] == b'/';
    let opened = if let Some((how_ptr, how_size)) = how {
        openat2_copy(pid, dirfd, absolute, &path, how_ptr, how_size)
    } else {
        openat_copy(pid, dirfd, absolute, &path, flags as i64, mode as i64)
    };
    match opened {
        Ok(fd) => Decision::Allow(fd, cloexec),
        Err(err) => Decision::Fail(err),
    }
}

fn cloexec_requested(pid: i32, flags: u64, how: Option<(u64, i64)>) -> bool {
    if let Some((ptr, size)) = how {
        if size >= 8 {
            let mut raw = [0u8; 8];
            if read_remote(pid, ptr, &mut raw) >= 8 {
                return u64::from_le_bytes(raw) & (O_CLOEXEC as u64) != 0;
            }
        }
        return false;
    }
    flags & (O_CLOEXEC as u64) != 0
}

fn openat_copy(
    pid: i32,
    dirfd: i64,
    absolute: bool,
    path: &[u8],
    flags: i64,
    mode: i64,
) -> Result<i32, i64> {
    let (fd, owned) = child_dir(pid, dirfd, absolute)?;
    let opened = unsafe {
        syscall(
            SYS_OPENAT,
            fd as i64,
            path.as_ptr() as i64,
            flags,
            mode,
            0,
            0,
        )
    };
    if owned {
        close_fd(fd);
    }
    if opened < 0 {
        Err(opened)
    } else {
        Ok(opened as i32)
    }
}

fn openat2_copy(
    pid: i32,
    dirfd: i64,
    absolute: bool,
    path: &[u8],
    how_ptr: u64,
    how_size: i64,
) -> Result<i32, i64> {
    if how_size < 24 || how_size > 256 {
        return Err(-EACCES);
    }
    let mut how = [0u8; 256];
    let n = read_remote(pid, how_ptr, &mut how[..how_size as usize]);
    if (n as i64) < how_size {
        return Err(-EACCES);
    }
    let (fd, owned) = child_dir(pid, dirfd, absolute)?;
    let opened = unsafe {
        syscall(
            SYS_OPENAT2,
            fd as i64,
            path.as_ptr() as i64,
            how.as_ptr() as i64,
            how_size,
            0,
            0,
        )
    };
    if owned {
        close_fd(fd);
    }
    if opened < 0 {
        Err(opened)
    } else {
        Ok(opened as i32)
    }
}

fn is_cwd(dirfd: i64) -> bool {
    // glibc passes AT_FDCWD in the low 32 bits. The high half is not
    // always sign-extended, so a full-width compare misses it.
    dirfd == AT_FDCWD || dirfd as u32 == 0xFFFF_FF9C
}

fn child_dir(pid: i32, dirfd: i64, absolute: bool) -> Result<(i32, bool), i64> {
    if absolute {
        return Ok((AT_FDCWD as i32, false));
    }
    if is_cwd(dirfd) {
        let fd = open_proc(pid, b"/cwd", O_PATH | O_DIRECTORY | O_CLOEXEC)?;
        return Ok((fd, true));
    }
    if !(0..1_048_576).contains(&dirfd) {
        return Err(-EACCES);
    }
    let mut leaf = [0u8; 24];
    let mut n = 0usize;
    for byte in b"/fd/" {
        leaf[n] = *byte;
        n += 1;
    }
    n = push_uint(&mut leaf, n, dirfd as u32);
    leaf[n] = 0;
    let fd = open_proc(pid, &leaf[..n], O_PATH | O_DIRECTORY | O_CLOEXEC)?;
    Ok((fd, true))
}

fn read_remote(pid: i32, addr: u64, buf: &mut [u8]) -> isize {
    let mem = match open_proc(pid, b"/mem", O_CLOEXEC) {
        Ok(fd) => fd,
        Err(err) => return err as isize,
    };
    let n = unsafe {
        syscall(
            SYS_PREAD64,
            mem as i64,
            buf.as_mut_ptr() as i64,
            buf.len() as i64,
            addr as i64,
            0,
            0,
        )
    };
    close_fd(mem);
    n as isize
}

fn fork_child() -> i64 {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        syscall(SYS_FORK, 0, 0, 0, 0, 0, 0)
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        // `SIGCHLD` and a null stack. The address space is copied, so the
        // child keeps this stack. `clone3` is ENOSYS under the default
        // Docker profile when `CAP_SYS_ADMIN` is absent.
        syscall(SYS_CLONE, 17, 0, 0, 0, 0, 0)
    }
}

fn send_fd(sock: i32, fd: i32) -> bool {
    let mut byte = [1u8];
    let iov = IoVec {
        base: byte.as_mut_ptr(),
        len: 1,
    };
    let mut rights = Rights {
        len: 20,
        level: SOL_SOCKET,
        kind: SCM_RIGHTS,
        fd,
        pad: 0,
    };
    let msg = MsgHdr {
        name: 0,
        namelen: 0,
        pad0: 0,
        iov: &iov as *const IoVec as usize,
        iovlen: 1,
        control: &mut rights as *mut Rights as usize,
        controllen: 24,
        flags: 0,
        pad1: 0,
    };
    unsafe {
        syscall(
            SYS_SENDMSG,
            sock as i64,
            &msg as *const MsgHdr as i64,
            0,
            0,
            0,
            0,
        ) == 1
    }
}

fn recv_fd(sock: i32) -> i32 {
    let mut byte = [0u8; 1];
    let iov = IoVec {
        base: byte.as_mut_ptr(),
        len: 1,
    };
    let mut rights = Rights {
        len: 0,
        level: 0,
        kind: 0,
        fd: -1,
        pad: 0,
    };
    let mut msg = MsgHdr {
        name: 0,
        namelen: 0,
        pad0: 0,
        iov: &iov as *const IoVec as usize,
        iovlen: 1,
        control: &mut rights as *mut Rights as usize,
        controllen: 24,
        flags: 0,
        pad1: 0,
    };
    let n = unsafe {
        syscall(
            SYS_RECVMSG,
            sock as i64,
            &mut msg as *mut MsgHdr as i64,
            0,
            0,
            0,
            0,
        )
    };
    if n < 1 || msg.flags & 8 != 0 || rights.level != SOL_SOCKET || rights.kind != SCM_RIGHTS {
        return -1;
    }
    rights.fd
}

fn open_proc(pid: i32, leaf: &[u8], flags: i64) -> Result<i32, i64> {
    let mut buf = [0u8; 64];
    let mut n = 0usize;
    for byte in b"/proc/" {
        buf[n] = *byte;
        n += 1;
    }
    n = push_uint(&mut buf, n, pid as u32);
    let mut index = 0usize;
    while index < leaf.len() && n + 1 < buf.len() {
        buf[n] = leaf[index];
        n += 1;
        index += 1;
    }
    buf[n] = 0;
    let fd = unsafe { syscall(SYS_OPENAT, AT_FDCWD, buf.as_ptr() as i64, flags, 0, 0, 0) };
    if fd < 0 { Err(fd) } else { Ok(fd as i32) }
}

fn push_uint(buf: &mut [u8], at: usize, mut value: u32) -> usize {
    let mut tmp = [0u8; 10];
    let mut n = 0usize;
    if value == 0 {
        tmp[0] = b'0';
        n = 1;
    } else {
        while value > 0 {
            tmp[n] = b'0' + (value % 10) as u8;
            value /= 10;
            n += 1;
        }
    }
    let mut out = at;
    while n > 0 && out + 1 < buf.len() {
        n -= 1;
        buf[out] = tmp[n];
        out += 1;
    }
    out
}

fn respond(listener: i32, id: u64, error: i64) {
    let resp = SeccompResp {
        id,
        val: 0,
        error: error as i32,
        flags: 0,
    };
    unsafe {
        syscall(
            SYS_IOCTL,
            listener as i64,
            ioctl_send() as i64,
            &resp as *const SeccompResp as i64,
            0,
            0,
            0,
        )
    };
}
