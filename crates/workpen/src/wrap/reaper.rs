//! Keep descendants from outliving the jailed command.
//!
//! `Command::process_group(0)` and a later `setsid` put the command in
//! its own group, so `killpg` of that group stops ordinary grandchildren.
//! A grandchild that calls `setsid` leaves the group. This module forks
//! once inside `pre_exec`: the parent is a reaper, the child is the
//! command. The reaper exits only after that command and the descendants
//! it can still see are gone.
//!
//! Linux sets `PR_SET_CHILD_SUBREAPER` before the reaper forks, so a
//! `setsid` grandchild is reparented here even when the command exits
//! before the first poll. An empty `/proc/.../children` read is not
//! proof that no child exists. macOS has no subreaper. The reaper
//! stops the command with `kill(pid, SIGSTOP)` until a fork watch is
//! armed, then continues it. A stop `proc_pidinfo` already reports is
//! continued on that scan, even when `waitpid` has not reported it.
//! The wait bound is only for a stop that is still invisible.
//! `raise(SIGSTOP)` is not used: it is
//! `pthread_kill`, which can stay runnable without `SSTOP` and block
//! `Command::spawn` on the exec pipe. After the continue, the command
//! writes one handshake byte before Seatbelt or nono run, then a
//! second byte once apply is about to start. If the first byte is
//! still missing when the wait bound passes, the reaper kills the
//! command so spawn returns. A `--timeout` that expires before the
//! handshake is that same kill. When the first byte arrives, that
//! limit starts again. A startup that never writes the second byte
//! still dies at that limit. The second byte means Seatbelt may run
//! longer than the caller's limit, up to at least the pre-exec stop
//! cap, and the command is not killed for being inside apply. After
//! exec, the caller's wait is a new full timeout for the command. A
//! missed wait is continued only
//! while that process is stopped and has not called exec. The reaper
//! records descendants from that watch and from walks, and signals those
//! pids. On macOS the report waits until each signaled pid no longer
//! answers `kill(pid, 0)`. A recorded pid that is still running is
//! reported too. A pid that does not fit in the recorded set is reported
//! on `report_fd`. On macOS a fork whose parent has exited is reported
//! the same way when a live session leader with that command's name
//! is still outside the recorded set. That process called `setsid`.
//! The name is read after exec. If that process has already exited,
//! the name is the program file name and the start time is the one
//! taken while it was stopped. A child the parent already waited for
//! is not. The host turns that byte into `KernelError::Descendants`.

use std::cell::RefCell;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::Duration;

const MAX_PIDS: usize = 128;
const LIST_MAX: usize = 1024;
const SCAN_NS: libc::c_long = 2_000_000;
/// `kill(pid, 0)` can stay successful after `SIGKILL` until launchd
/// reaps that pid. A clean report waits this long, then is a miss.
#[cfg(target_os = "macos")]
const SETTLE_NS: u64 = 50_000_000;
/// Empty child-list reads after the command has exited. One snapshot
/// can miss a grandchild that was reparented in that same exit.
#[cfg(target_os = "linux")]
const EMPTY_CHILD_POLLS: u32 = 4;
/// Polls of `proc_pidinfo` after continue. A short command can exit
/// before the reaper runs again, and a zombie no longer answers.
#[cfg(target_os = "macos")]
const IDENTITY_POLLS: usize = 4096;
/// A pre-exec stop that neither `waitpid` nor `proc_pidinfo` has shown
/// after this long is killed. It is also the floor for the deadline
/// after the apply byte. A caller timeout shorter than Seatbelt on a
/// slow runner must not kill that apply. A loaded machine can take
/// more than a couple of seconds to schedule the stop, so the bound
/// stays well above that and well under an unbounded spawn.
#[cfg(target_os = "macos")]
const PREEXEC_STOP_BOUND_NS: u64 = 30_000_000_000;
/// Tests that pause instead of stopping use a shorter bound.
#[cfg(all(test, target_os = "macos"))]
const PREEXEC_STALL_BOUND_NS: u64 = 1_000_000_000;
/// Report byte. The parent maps it to a timeout, not a descendant miss.
#[cfg(target_os = "macos")]
const REPORT_PREEXEC_DEADLINE: u8 = 2;

static STOP: AtomicI32 = AtomicI32::new(0);
static mut MISSED: u8 = 0;
/// Absolute `CLOCK_MONOTONIC` deadline copied from the spawning thread.
/// Zero means the caller did not set a timeout.
#[cfg(target_os = "macos")]
static mut SPAWN_DEADLINE_NS: u64 = 0;
/// The caller's timeout, in nanoseconds. Copied with the deadline so
/// the handshake can start that limit again before apply.
#[cfg(target_os = "macos")]
static mut SPAWN_LIMIT_NS: u64 = 0;
/// Set when that deadline expires before exec.
#[cfg(target_os = "macos")]
static mut SPAWN_DEADLINE_HIT: u8 = 0;
/// The command was killed before exec. Skip the identity spin.
#[cfg(target_os = "macos")]
static mut PREEXEC_KILLED: u8 = 0;

#[cfg(target_os = "macos")]
thread_local! {
    static SPAWN_DEADLINE_TLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static SPAWN_LIMIT_TLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Remember a timeout across `fork` so the reaper can enforce it
/// before `Command::spawn` returns. Drop clears this thread only.
pub(super) struct SpawnDeadlineGuard;

impl Drop for SpawnDeadlineGuard {
    fn drop(&mut self) {
        #[cfg(target_os = "macos")]
        {
            SPAWN_DEADLINE_TLS.with(|cell| cell.set(0));
            SPAWN_LIMIT_TLS.with(|cell| cell.set(0));
        }
    }
}

pub(super) fn arm_spawn_deadline(limit: Duration) -> SpawnDeadlineGuard {
    #[cfg(target_os = "macos")]
    if let Some(now) = mono_ns() {
        let add = u64::try_from(limit.as_nanos()).unwrap_or(u64::MAX);
        SPAWN_LIMIT_TLS.with(|cell| cell.set(add));
        SPAWN_DEADLINE_TLS.with(|cell| cell.set(now.saturating_add(add)));
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = limit;
    }
    SpawnDeadlineGuard
}

/// Parent ends of the reaper status pipe. `Send` so a host can finish
/// on another thread. `armed` is false when no reaper was installed.
pub(super) struct ReportPipe {
    read: Option<OwnedFd>,
    write: Option<OwnedFd>,
    pub(super) armed: bool,
}

thread_local! {
    static STASHED: RefCell<Option<ReportPipe>> = const { RefCell::new(None) };
}

#[derive(Clone, Copy)]
struct Row {
    pid: libc::pid_t,
    // Start time is only compared on macOS. Linux identifies orphans
    // by `/proc` after they are reparented, so these fields are unused
    // there and `-D dead-code` rejects them.
    #[cfg(target_os = "macos")]
    sec: u64,
    #[cfg(target_os = "macos")]
    usec: u64,
}

struct Table {
    n: usize,
    rows: [Row; MAX_PIDS],
}

static mut TABLE: Table = Table {
    n: 0,
    rows: [Row {
        pid: 0,
        #[cfg(target_os = "macos")]
        sec: 0,
        #[cfg(target_os = "macos")]
        usec: 0,
    }; MAX_PIDS],
};

#[cfg(target_os = "macos")]
struct Overflow {
    n: usize,
    rows: [Row; LIST_MAX],
}

#[cfg(target_os = "macos")]
static mut OVERFLOW: Overflow = Overflow {
    n: 0,
    rows: [Row {
        pid: 0,
        sec: 0,
        usec: 0,
    }; LIST_MAX],
};

#[cfg(target_os = "macos")]
struct PidSet {
    n: usize,
    pids: [libc::pid_t; MAX_PIDS + 1],
}

#[cfg(target_os = "macos")]
static mut CMD_PID: libc::pid_t = 0;

/// Program name used to recognize a reparented child. The post-exec
/// image is preferred. The reaper's own name is the pre-exec image,
/// so it must not be stored here.
#[cfg(target_os = "macos")]
#[derive(Clone, Copy)]
struct Identity {
    ready: u8,
    comm: [u8; 16],
    uid: u32,
    sec: u64,
    usec: u64,
}

/// File name `exec` will run, truncated to 16 bytes. Set before the
/// reaper forks. `reset_tracking` does not clear it.
#[cfg(target_os = "macos")]
static mut EXPECTED_COMM: [u8; 16] = [0; 16];

#[cfg(target_os = "macos")]
static mut IDENT: Identity = Identity {
    ready: 0,
    comm: [0; 16],
    uid: 0,
    sec: 0,
    usec: 0,
};

#[cfg(target_os = "macos")]
static mut REAPER_COMM: [u8; 16] = [0; 16];

#[cfg(target_os = "macos")]
static mut REAPER_COMM_READY: u8 = 0;

#[cfg(target_os = "macos")]
static mut SEEN: PidSet = PidSet {
    n: 0,
    pids: [0; MAX_PIDS + 1],
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Remember {
    Stored,
    Already,
    Full,
}

impl ReportPipe {
    pub(super) fn write_raw(&self) -> i32 {
        self.write.as_ref().map(AsRawFd::as_raw_fd).unwrap_or(-1)
    }

    fn close_write(&mut self) {
        self.write.take();
    }

    fn outcome(mut self, timed_out: bool) -> ReportOutcome {
        if !self.armed {
            return ReportOutcome::Tracked;
        }
        let read = self.read.take();
        drop(self.write.take());
        if timed_out {
            drop(read);
            return ReportOutcome::Tracked;
        }
        let Some(read) = read else {
            return ReportOutcome::Miss;
        };
        let fd = read.as_raw_fd();
        let mut buf = [0u8; 1];
        let n = loop {
            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), 1) };
            if n < 0 && errno() == libc::EINTR {
                continue;
            }
            break n;
        };
        drop(read);
        if n != 1 {
            return ReportOutcome::Miss;
        }
        match buf[0] {
            0 => ReportOutcome::Tracked,
            2 => ReportOutcome::PreexecDeadline,
            _ => ReportOutcome::Miss,
        }
    }

    /// `true` when the reaper reported a fully tracked tree.
    /// A timeout ignores the byte: the deadline result wins.
    /// An unarmed pipe is not a miss. Drop closes either way.
    pub(super) fn tracked(self, timed_out: bool) -> bool {
        self.outcome(timed_out) != ReportOutcome::Miss
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum ReportOutcome {
    Tracked,
    Miss,
    PreexecDeadline,
}

impl Drop for ReportPipe {
    fn drop(&mut self) {
        self.write.take();
        self.read.take();
    }
}

/// Parent end of the reaper's one-byte status pipe.
/// `armed` even when `pipe` failed, so finish reports a miss.
pub(super) fn open_report() -> ReportPipe {
    let mut fds = [0; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return ReportPipe {
            read: None,
            write: None,
            armed: true,
        };
    }
    set_cloexec(fds[0]);
    set_cloexec(fds[1]);
    set_nonblock(fds[0]);
    // Safety: `pipe` just created both ends and no other owner exists.
    let read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let write = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    ReportPipe {
        read: Some(read),
        write: Some(write),
        armed: true,
    }
}

pub(super) fn unarmed_report() -> ReportPipe {
    ReportPipe {
        read: None,
        write: None,
        armed: false,
    }
}

/// Same-thread `apply_pre_exec` keeps the pipe here. A second stash
/// drops the previous pipe. The `Send` report path does not call this.
pub(super) fn stash_report(report: ReportPipe) {
    let prev = STASHED.with(|slot| slot.borrow_mut().replace(report));
    drop(prev);
}

pub(super) fn close_parent_report_write() {
    STASHED.with(|slot| {
        if let Some(report) = slot.borrow_mut().as_mut() {
            report.close_write();
        }
    });
}

pub(super) fn discard_report() {
    #[cfg(target_os = "linux")]
    super::linux_secret::shutdown_stashed();
    let prev = STASHED.with(|slot| slot.borrow_mut().take());
    drop(prev);
}

/// One read of the reaper's status byte.
/// A timeout ignores the byte: the deadline result wins.
/// No stashed pipe is a miss, unless the deadline already fired.
pub(super) fn take_report(timed_out: bool) -> ReportOutcome {
    let outcome = match STASHED.with(|slot| slot.borrow_mut().take()) {
        Some(report) => report.outcome(timed_out),
        None if timed_out => ReportOutcome::Tracked,
        None => ReportOutcome::Miss,
    };
    // The command has exited. Release the open supervisor after the
    // reaper byte is read, so a blocked `open` cannot outlive the wait.
    #[cfg(target_os = "linux")]
    super::linux_secret::shutdown_stashed();
    outcome
}

/// Program file name in the shape macOS stores in `pbi_comm`.
///
/// The field is 16 bytes. The kernel copies with `strlcpy`, so the
/// name is at most 15 bytes and the last byte stays NUL. Copying all
/// 16 file-name bytes leaves no NUL, so that session leader does not
/// match. A shebang's kernel name is the interpreter. Sealing the
/// interpreter would match every other session leader with that name,
/// so this stays the program file name.
pub(super) fn expected_comm_bytes(program: &std::ffi::OsStr) -> [u8; 16] {
    use std::os::unix::ffi::OsStrExt;
    let name = std::path::Path::new(program).file_name().unwrap_or(program);
    let bytes = name.as_bytes();
    let mut out = [0u8; 16];
    let n = bytes.len().min(out.len() - 1);
    out[..n].copy_from_slice(&bytes[..n]);
    out
}

/// Fork a reaper. The command child returns `Ok`. The reaper does not
/// return.
///
/// Called only from `pre_exec`, which is already the single thread left
/// after `Command`'s fork. The reaper side uses libc only and `_exit`s.
/// `report_fd` is the write end, captured by value. The parent's
/// `OwnedFd` stays in the parent. After `fork` the child has its own
/// copy of that descriptor.
pub(super) fn supervise_or_continue(report_fd: i32, expected_comm: [u8; 16]) -> io::Result<()> {
    // `fork` returns into the command immediately. This process is the
    // reaper, so the subreaper flag has to be set first or a `setsid`
    // grandchild whose parent exits in that window is reparented to
    // pid 1. The child list stays empty and the reaper exits 0.
    // The command inherits `has_child_subreaper`, which is what makes
    // the kernel walk up to this process.
    #[cfg(target_os = "macos")]
    unsafe {
        std::ptr::addr_of_mut!(EXPECTED_COMM).write(expected_comm);
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = expected_comm;
    }
    #[cfg(target_os = "linux")]
    if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(target_os = "macos")]
    let hand = macos_handshake_pipe()?;
    #[cfg(not(target_os = "macos"))]
    let hand = [-1, -1];
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        close_pair(hand);
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        // Stop before any later `pre_exec` hook or the command's own
        // fork. The reaper arms a watch, then continues this process.
        // `kill` stops the process. `raise(SIGSTOP)` is `pthread_kill`
        // on this thread, and that call can stay `SRUN` forever, so
        // the reaper never sees `SSTOP`. The byte after the stop is
        // how the reaper tells this apart from Seatbelt or nono.
        #[cfg(target_os = "macos")]
        unsafe {
            libc::close(hand[0]);
            if delay_stop() {
                let req = libc::timespec {
                    tv_sec: 2,
                    tv_nsec: 0,
                };
                libc::nanosleep(&req, std::ptr::null_mut());
            }
            if !stalled_stop() {
                libc::kill(libc::getpid(), libc::SIGSTOP);
            } else {
                loop {
                    libc::pause();
                }
            }
            let previous = libc::signal(libc::SIGPIPE, libc::SIG_IGN);
            // First byte: stopped, and Seatbelt has not started. A
            // missing second byte is the stuck-startup test.
            write_preexec_byte(hand[1]);
            if !stall_after_handshake() {
                write_preexec_byte(hand[1]);
            }
            if previous != libc::SIG_ERR {
                libc::signal(libc::SIGPIPE, previous);
            }
            libc::close(hand[1]);
            if stall_after_handshake() {
                loop {
                    libc::pause();
                }
            }
            if hold_apply() {
                let req = libc::timespec {
                    tv_sec: 2,
                    tv_nsec: 0,
                };
                libc::nanosleep(&req, std::ptr::null_mut());
            }
        }
        return Ok(());
    }
    if hand[1] >= 0 {
        unsafe { libc::close(hand[1]) };
    }
    reaper_main(pid, report_fd, hand[0]);
}

fn close_pair(fds: [i32; 2]) {
    for fd in fds {
        if fd >= 0 {
            unsafe { libc::close(fd) };
        }
    }
}

#[cfg(target_os = "macos")]
fn macos_handshake_pipe() -> io::Result<[i32; 2]> {
    let mut fds = [0; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    set_cloexec(fds[0]);
    set_cloexec(fds[1]);
    set_nonblock(fds[0]);
    Ok(fds)
}

fn reaper_main(cmd: libc::pid_t, report_fd: i32, hand_fd: i32) -> ! {
    // Own process group so a later `killpg` of this pid cannot signal
    // the host. The command already inherited the previous group; PTY
    // `setsid` moves it again.
    unsafe {
        libc::setpgid(0, 0);
    }
    // Subreaper was set before the fork. Setting it here is after the
    // command is already running.
    reset_tracking();
    #[cfg(target_os = "macos")]
    unsafe {
        std::ptr::addr_of_mut!(CMD_PID).write(cmd);
        capture_spawn_deadline();
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = hand_fd;
    }
    install_stop_handler();
    detach_stdio();
    let (kq, saw_stop) = watch_command(cmd, report_fd);
    // `Command::spawn` reads a CLOEXEC error pipe until exec. This
    // process does not exec, so close every extra fd or the parent
    // blocks in `spawn` until we exit. Keep the report, the watch,
    // and the handshake read end. On macOS the command stays stopped
    // through this walk when the watch saw the stop. Continuing first
    // lets a setsid child exit during the walk. A `SIGCONT` sent
    // before the stop is discarded, and the later `SIGSTOP` then
    // sticks, so continue only after the stop was observed.
    close_extra_fds(report_fd, kq, hand_fd);
    #[cfg(target_os = "macos")]
    {
        if saw_stop {
            // Exec does not change this start time. Read it before the
            // command can fork, exit, and disappear from `proc_pidinfo`.
            capture_command_start(cmd);
            let expired = mono_ns().is_some_and(user_deadline_reached);
            if expired {
                // The fd walk can outlast `--timeout`. Continuing now
                // would start Seatbelt after the deadline.
                kill_preexec(cmd, true);
            } else {
                unsafe { libc::kill(cmd, libc::SIGCONT) };
            }
        }
        if preexec_killed() {
            if hand_fd >= 0 {
                unsafe { libc::close(hand_fd) };
            }
        } else {
            let _ = await_handshake(cmd, hand_fd);
        }
        // Drain while polling. A setsid child can otherwise fork and
        // lose its parent before the first watch read. A missed stop
        // is continued from that poll only while the process is
        // stopped and has not called exec.
        if !preexec_killed() {
            cache_command_identity(cmd, kq);
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = saw_stop;
    }
    drain_proc_events(kq);
    let mut status = 0;
    loop {
        if STOP.load(Ordering::Relaxed) != 0 {
            stop_for_signal(cmd, report_fd, kq);
        }
        drain_proc_events(kq);
        remember_tree(cmd, kq);
        #[cfg(target_os = "macos")]
        {
            enforce_user_deadline(cmd);
            continue_stopped_preexec(cmd);
            remember_identity(cmd);
        }
        let waited = unsafe { libc::waitpid(cmd, &mut status, libc::WNOHANG) };
        if waited == cmd {
            finish(cmd, status, report_fd, kq);
        }
        if waited < 0 && errno() == libc::ECHILD {
            kill_recorded();
            kill_adopted();
            drain_zombies();
            write_report(report_fd);
            close_kq(kq);
            unsafe { libc::_exit(1) }
        }
        block_until_scan(kq);
    }
}

fn stop_for_signal(cmd: libc::pid_t, report_fd: i32, kq: i32) -> ! {
    drain_proc_events(kq);
    remember_tree(cmd, kq);
    kill_recorded();
    unsafe {
        libc::kill(cmd, libc::SIGKILL);
    }
    let mut status = 0;
    for _ in 0..20 {
        let waited = unsafe { libc::waitpid(cmd, &mut status, libc::WNOHANG) };
        if waited == cmd {
            break;
        }
        block_until_scan(kq);
        drain_proc_events(kq);
        remember_tree(cmd, kq);
    }
    kill_adopted();
    drain_zombies();
    write_report(report_fd);
    close_kq(kq);
    unsafe { libc::_exit(128 + libc::SIGTERM) }
}

fn finish(cmd: libc::pid_t, status: libc::c_int, report_fd: i32, kq: i32) -> ! {
    drain_proc_events(kq);
    remember_tree(cmd, kq);
    kill_recorded();
    kill_adopted();
    drain_zombies();
    write_report(report_fd);
    close_kq(kq);
    exit_like_command(status);
}

fn exit_like_command(status: libc::c_int) -> ! {
    if libc::WIFEXITED(status) {
        unsafe { libc::_exit(libc::WEXITSTATUS(status)) }
    }
    if libc::WIFSIGNALED(status) {
        let sig = libc::WTERMSIG(status);
        unsafe {
            libc::signal(sig, libc::SIG_DFL);
            libc::raise(sig);
            libc::_exit(128 + sig);
        }
    }
    unsafe { libc::_exit(1) }
}

fn watch_command(cmd: libc::pid_t, report_fd: i32) -> (i32, bool) {
    #[cfg(target_os = "macos")]
    {
        watch_command_macos(cmd, report_fd)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (cmd, report_fd);
        (-1, false)
    }
}

#[cfg(target_os = "macos")]
fn watch_command_macos(cmd: libc::pid_t, report_fd: i32) -> (i32, bool) {
    let Some(status) = wait_until_stopped(cmd) else {
        // No fork watch. Polling alone can miss a setsid child.
        // Leave the command stopped if it reaches `SIGSTOP` later.
        // `SIGKILL` from the host stop path still works on a stopped
        // process. A continue here would be discarded. A command this
        // wait already killed is not an untracked descendant.
        if !preexec_killed() {
            mark_missed();
        }
        if STOP.load(Ordering::Relaxed) != 0 {
            stop_for_signal(cmd, report_fd, -1);
        }
        return (-1, false);
    };
    if !libc::WIFSTOPPED(status) {
        finish(cmd, status, report_fd, -1);
    }
    let kq = unsafe { libc::kqueue() };
    if kq < 0 || !arm_knote_macos(kq, cmd) {
        mark_missed();
        if kq >= 0 {
            unsafe { libc::close(kq) };
        }
        // The stop was observed. The caller continues after the fd walk.
        return (-1, true);
    }
    (kq, true)
}

/// `WNOHANG | WUNTRACED`. A test can force 0 after the stop is visible
/// so the scan has to read `proc_pidinfo`.
#[cfg(target_os = "macos")]
fn wait_preexec(cmd: libc::pid_t, status: &mut libc::c_int) -> libc::pid_t {
    if hide_stopped_wait() && bsdinfo(cmd).is_some_and(|info| preexec_stop_needs_continue(&info)) {
        return 0;
    }
    unsafe { libc::waitpid(cmd, status, libc::WNOHANG | libc::WUNTRACED) }
}

#[cfg(target_os = "macos")]
fn wait_until_stopped(cmd: libc::pid_t) -> Option<libc::c_int> {
    #[cfg(test)]
    if test_misses_stop() {
        return None;
    }
    let started = mono_ns().unwrap_or(0);
    let mut status = 0;
    loop {
        if STOP.load(Ordering::Relaxed) != 0 {
            return None;
        }
        let waited = wait_preexec(cmd, &mut status);
        if waited == cmd {
            if libc::WIFSTOPPED(status) && mono_ns().is_some_and(user_deadline_reached) {
                kill_preexec(cmd, true);
                return None;
            }
            return Some(status);
        }
        if waited < 0 && errno() == libc::EINTR {
            continue;
        }
        if waited < 0 {
            return None;
        }
        let Some(now) = mono_ns() else {
            sleep_scan();
            continue;
        };
        // `waitpid` can return 0 while this process is already `SSTOP`.
        // The bound is for a stop that is still invisible, not for one
        // `proc_pidinfo` can already see.
        let info = bsdinfo(cmd);
        if let Some(info) = info.as_ref() {
            if preexec_stop_needs_continue(info) {
                if user_deadline_reached(now) {
                    kill_preexec(cmd, true);
                    return None;
                }
                return Some(stopped_wait_status(libc::SIGSTOP));
            }
        }
        if !preexec_bound_hit(started, now) {
            sleep_scan();
            continue;
        }
        if info.as_ref().is_some_and(|info| exec_flag_set(info)) {
            return None;
        }
        // Bound reached and the stop is still invisible. Kill,
        // including a stop that showed up only after `--timeout`,
        // and including an unreadable status. Leaving either one
        // continues the hang.
        kill_preexec(cmd, user_deadline_reached(now));
        return None;
    }
}

#[cfg(target_os = "macos")]
enum PreexecByte {
    Got,
    Closed,
    Killed,
}

#[cfg(target_os = "macos")]
fn write_preexec_byte(fd: i32) {
    let token = [1u8];
    loop {
        let n = unsafe { libc::write(fd, token.as_ptr().cast(), 1) };
        if n >= 0 || errno() != libc::EINTR {
            break;
        }
    }
}

#[cfg(target_os = "macos")]
fn read_preexec_byte(cmd: libc::pid_t, hand_fd: i32) -> PreexecByte {
    let started = mono_ns().unwrap_or(0);
    loop {
        if STOP.load(Ordering::Relaxed) != 0 {
            return PreexecByte::Closed;
        }
        let mut buf = [0u8; 1];
        let n = unsafe { libc::read(hand_fd, buf.as_mut_ptr().cast(), 1) };
        if n > 0 {
            return PreexecByte::Got;
        }
        if n == 0 {
            return PreexecByte::Closed;
        }
        if errno() == libc::EINTR {
            continue;
        }
        if errno() != libc::EAGAIN && errno() != libc::EWOULDBLOCK {
            return PreexecByte::Closed;
        }
        let Some(now) = mono_ns() else {
            sleep_scan();
            continue;
        };
        if preexec_bound_hit(started, now) {
            if bsdinfo(cmd).is_some_and(|info| exec_flag_set(&info)) {
                return PreexecByte::Closed;
            }
            kill_preexec(cmd, user_deadline_reached(now));
            return PreexecByte::Killed;
        }
        if bsdinfo(cmd).is_some_and(|info| preexec_stop_needs_continue(&info)) {
            unsafe { libc::kill(cmd, libc::SIGCONT) };
        }
        sleep_scan();
    }
}

#[cfg(target_os = "macos")]
fn await_handshake(cmd: libc::pid_t, hand_fd: i32) -> bool {
    if hand_fd < 0 {
        return true;
    }
    if !matches!(read_preexec_byte(cmd, hand_fd), PreexecByte::Got) {
        unsafe { libc::close(hand_fd) };
        return !preexec_killed();
    }
    // Seatbelt has not run yet. Restart so a stall before apply still
    // dies at the caller limit. The second byte is apply starting.
    restart_deadline_for_apply();
    let apply_started = matches!(read_preexec_byte(cmd, hand_fd), PreexecByte::Got);
    unsafe { libc::close(hand_fd) };
    if preexec_killed() {
        return false;
    }
    if apply_started {
        relax_deadline_while_apply_runs();
    }
    true
}

#[cfg(target_os = "macos")]
fn enforce_user_deadline(cmd: libc::pid_t) {
    if preexec_killed() {
        return;
    }
    let Some(now) = mono_ns() else {
        return;
    };
    if !user_deadline_reached(now) {
        return;
    }
    let Some(info) = bsdinfo(cmd) else {
        return;
    };
    if exec_flag_set(&info) {
        return;
    }
    kill_preexec(cmd, true);
}

#[cfg(target_os = "macos")]
fn capture_spawn_deadline() {
    let ns = SPAWN_DEADLINE_TLS.with(|cell| cell.get());
    let limit = SPAWN_LIMIT_TLS.with(|cell| cell.get());
    unsafe {
        std::ptr::addr_of_mut!(SPAWN_DEADLINE_NS).write(ns);
        std::ptr::addr_of_mut!(SPAWN_LIMIT_NS).write(limit);
    }
}

/// Handshake arrived before Seatbelt. Start the caller's limit again.
#[cfg(target_os = "macos")]
fn restart_deadline_for_apply() {
    let limit = unsafe { std::ptr::addr_of!(SPAWN_LIMIT_NS).read() };
    if limit == 0 {
        return;
    }
    let Some(now) = mono_ns() else {
        return;
    };
    unsafe {
        std::ptr::addr_of_mut!(SPAWN_DEADLINE_NS).write(now.saturating_add(limit));
        std::ptr::addr_of_mut!(SPAWN_DEADLINE_HIT).write(0);
    }
}

/// Apply is about to start. A short caller limit must not kill Seatbelt.
/// The floor is the pre-exec stop cap. A longer caller limit stays.
#[cfg(target_os = "macos")]
fn relax_deadline_while_apply_runs() {
    let limit = unsafe { std::ptr::addr_of!(SPAWN_LIMIT_NS).read() };
    if limit == 0 {
        return;
    }
    let Some(now) = mono_ns() else {
        return;
    };
    let cap = limit.max(PREEXEC_STOP_BOUND_NS);
    unsafe {
        std::ptr::addr_of_mut!(SPAWN_DEADLINE_NS).write(now.saturating_add(cap));
        std::ptr::addr_of_mut!(SPAWN_DEADLINE_HIT).write(0);
    }
}

#[cfg(target_os = "macos")]
fn preexec_killed() -> bool {
    unsafe { std::ptr::addr_of!(PREEXEC_KILLED).read() != 0 }
}

#[cfg(target_os = "macos")]
fn user_deadline_ns() -> u64 {
    unsafe { std::ptr::addr_of!(SPAWN_DEADLINE_NS).read() }
}

#[cfg(target_os = "macos")]
fn user_deadline_reached(now: u64) -> bool {
    let end = user_deadline_ns();
    end != 0 && now >= end
}

#[cfg(target_os = "macos")]
fn preexec_stop_bound_ns() -> u64 {
    #[cfg(test)]
    if stalled_stop() {
        return PREEXEC_STALL_BOUND_NS;
    }
    PREEXEC_STOP_BOUND_NS
}

#[cfg(target_os = "macos")]
fn preexec_bound_hit(started: u64, now: u64) -> bool {
    // An armed `--timeout` is the only cap. The internal bound is for
    // a run that would otherwise wait forever.
    if user_deadline_ns() != 0 {
        return user_deadline_reached(now);
    }
    now.saturating_sub(started) >= preexec_stop_bound_ns()
}

#[cfg(target_os = "macos")]
fn kill_preexec(cmd: libc::pid_t, user_deadline: bool) {
    if cmd > 0 {
        unsafe { libc::kill(cmd, libc::SIGKILL) };
    }
    unsafe {
        std::ptr::addr_of_mut!(PREEXEC_KILLED).write(1);
        if user_deadline {
            std::ptr::addr_of_mut!(SPAWN_DEADLINE_HIT).write(1);
        }
    }
}

#[cfg(target_os = "macos")]
fn exec_flag_set(info: &[u8]) -> bool {
    if info.len() < 4 {
        return false;
    }
    let flags = u32::from_ne_bytes(info[0..4].try_into().unwrap_or([0; 4]));
    flags & PROC_FLAG_EXEC != 0
}

/// `W_STOPCODE`. `_WSTOPPED` is `0177`.
#[cfg(target_os = "macos")]
fn stopped_wait_status(sig: libc::c_int) -> libc::c_int {
    (sig << 8) | 0o177
}

// Set only on the spawning thread. `Command::spawn` forks that thread,
// and the reaper forks again, so the flag is visible there. A
// process-global flag would skip the handshake for every other test.
#[cfg(all(test, target_os = "macos"))]
thread_local! {
    static MISS_STOP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(all(test, target_os = "macos"))]
fn test_misses_stop() -> bool {
    MISS_STOP.with(|flag| flag.get())
}

#[cfg(all(test, target_os = "macos"))]
fn arm_missed_stop() -> MissedStopGuard {
    MISS_STOP.with(|flag| flag.set(true));
    MissedStopGuard
}

// The command child pauses instead of stopping. Fork copies this
// thread's flag. Production builds never set it.
#[cfg(all(test, target_os = "macos"))]
thread_local! {
    static STALL_STOP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(target_os = "macos")]
fn stalled_stop() -> bool {
    #[cfg(test)]
    {
        STALL_STOP.with(|flag| flag.get())
    }
    #[cfg(not(test))]
    {
        false
    }
}

#[cfg(all(test, target_os = "macos"))]
thread_local! {
    static STALL_AFTER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(all(test, target_os = "macos"))]
thread_local! {
    static DELAY_STOP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(target_os = "macos")]
fn delay_stop() -> bool {
    #[cfg(test)]
    {
        DELAY_STOP.with(|flag| flag.get())
    }
    #[cfg(not(test))]
    {
        false
    }
}

#[cfg(all(test, target_os = "macos"))]
struct DelayStopGuard;

#[cfg(all(test, target_os = "macos"))]
fn arm_delay_stop() -> DelayStopGuard {
    DELAY_STOP.with(|flag| flag.set(true));
    DelayStopGuard
}

#[cfg(all(test, target_os = "macos"))]
thread_local! {
    static HIDE_STOPPED_WAIT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(target_os = "macos")]
fn hide_stopped_wait() -> bool {
    #[cfg(test)]
    {
        HIDE_STOPPED_WAIT.with(|flag| flag.get())
    }
    #[cfg(not(test))]
    {
        false
    }
}

#[cfg(all(test, target_os = "macos"))]
struct HideStoppedWaitGuard;

#[cfg(all(test, target_os = "macos"))]
fn arm_hide_stopped_wait() -> HideStoppedWaitGuard {
    HIDE_STOPPED_WAIT.with(|flag| flag.set(true));
    HideStoppedWaitGuard
}

#[cfg(all(test, target_os = "macos"))]
impl Drop for HideStoppedWaitGuard {
    fn drop(&mut self) {
        HIDE_STOPPED_WAIT.with(|flag| flag.set(false));
    }
}

#[cfg(all(test, target_os = "macos"))]
impl Drop for DelayStopGuard {
    fn drop(&mut self) {
        DELAY_STOP.with(|flag| flag.set(false));
    }
}

#[cfg(target_os = "macos")]
fn stall_after_handshake() -> bool {
    #[cfg(test)]
    {
        STALL_AFTER.with(|flag| flag.get())
    }
    #[cfg(not(test))]
    {
        false
    }
}

#[cfg(all(test, target_os = "macos"))]
thread_local! {
    static HOLD_APPLY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Sleep after the apply byte so a 1s timeout would fire inside apply.
#[cfg(target_os = "macos")]
fn hold_apply() -> bool {
    #[cfg(test)]
    {
        HOLD_APPLY.with(|flag| flag.get())
    }
    #[cfg(not(test))]
    {
        false
    }
}

#[cfg(all(test, target_os = "macos"))]
struct HoldApplyGuard;

#[cfg(all(test, target_os = "macos"))]
fn arm_hold_apply() -> HoldApplyGuard {
    HOLD_APPLY.with(|flag| flag.set(true));
    HoldApplyGuard
}

#[cfg(all(test, target_os = "macos"))]
impl Drop for HoldApplyGuard {
    fn drop(&mut self) {
        HOLD_APPLY.with(|flag| flag.set(false));
    }
}

#[cfg(all(test, target_os = "macos"))]
struct StallAfterGuard;

#[cfg(all(test, target_os = "macos"))]
fn arm_stall_after_handshake() -> StallAfterGuard {
    STALL_AFTER.with(|flag| flag.set(true));
    StallAfterGuard
}

#[cfg(all(test, target_os = "macos"))]
impl Drop for StallAfterGuard {
    fn drop(&mut self) {
        STALL_AFTER.with(|flag| flag.set(false));
    }
}

#[cfg(all(test, target_os = "macos"))]
struct StalledStopGuard;

#[cfg(all(test, target_os = "macos"))]
fn arm_stalled_stop() -> StalledStopGuard {
    STALL_STOP.with(|flag| flag.set(true));
    StalledStopGuard
}

#[cfg(all(test, target_os = "macos"))]
impl Drop for StalledStopGuard {
    fn drop(&mut self) {
        STALL_STOP.with(|flag| flag.set(false));
    }
}

// Skip the post-exec name read, and hide the command's children.
// The reaper then has only the program file name to go on. Set on
// the spawning thread so both forks still see it.
#[cfg(all(test, target_os = "macos"))]
thread_local! {
    static SKIP_LIVE_IDENTITY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static HIDE_COMMAND_CHILDREN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(all(test, target_os = "macos"))]
fn skip_live_identity() -> bool {
    SKIP_LIVE_IDENTITY.with(|flag| flag.get())
}

#[cfg(all(test, target_os = "macos"))]
fn hide_command_children() -> bool {
    HIDE_COMMAND_CHILDREN.with(|flag| flag.get())
}

#[cfg(all(test, target_os = "macos"))]
struct UnsampledNameGuard;

#[cfg(all(test, target_os = "macos"))]
fn arm_unsampled_name() -> UnsampledNameGuard {
    SKIP_LIVE_IDENTITY.with(|flag| flag.set(true));
    HIDE_COMMAND_CHILDREN.with(|flag| flag.set(true));
    UnsampledNameGuard
}

#[cfg(all(test, target_os = "macos"))]
impl Drop for UnsampledNameGuard {
    fn drop(&mut self) {
        SKIP_LIVE_IDENTITY.with(|flag| flag.set(false));
        HIDE_COMMAND_CHILDREN.with(|flag| flag.set(false));
    }
}

#[cfg(all(test, target_os = "macos"))]
struct MissedStopGuard;

#[cfg(all(test, target_os = "macos"))]
impl Drop for MissedStopGuard {
    fn drop(&mut self) {
        MISS_STOP.with(|flag| flag.set(false));
    }
}

/// Pid of the command process under `reaper`, once it is a group leader.
/// PTY setup uses this for `tcsetpgrp`. `None` if it never appears.
pub(super) fn leader_pid(reaper: libc::pid_t) -> Option<libc::pid_t> {
    for _ in 0..50 {
        if let Some(pid) = first_child(reaper) {
            let pg = unsafe { libc::getpgid(pid) };
            if pg == pid {
                return Some(pid);
            }
        }
        sleep_scan();
    }
    None
}

/// `true` when `pid` leads the process group `killpg` must target.
pub(super) fn is_group_leader(pid: libc::pid_t) -> bool {
    let pg = unsafe { libc::getpgid(pid) };
    pg == pid
}

fn first_child(pid: libc::pid_t) -> Option<libc::pid_t> {
    let mut kids = [0; 8];
    let (n, _) = direct_children(pid, &mut kids);
    if n == 0 { None } else { Some(kids[0]) }
}

fn install_stop_handler() {
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = on_stop as *const () as libc::sighandler_t;
        libc::sigemptyset(&mut action.sa_mask);
        libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut());
    }
}

unsafe extern "C" fn on_stop(_sig: libc::c_int) {
    STOP.store(1, Ordering::Relaxed);
}

/// Exclusive end of a numeric inherited-fd scan.
///
/// The soft limit is the bound. A limit of 65536 visits fd 65535. A
/// limit of 1048576 visits fd 65536. `RLIM_INFINITY` does not fit in a
/// descriptor number. The result is then `c_int::MAX`, and
/// `numeric_scan_end` refuses that walk.
pub(super) fn inherited_fd_scan_end(rlim_cur: libc::rlim_t) -> libc::c_int {
    if rlim_cur <= 3 {
        return 3;
    }
    if rlim_cur > libc::c_int::MAX as libc::rlim_t {
        return libc::c_int::MAX;
    }
    libc::c_int::try_from(rlim_cur).unwrap_or(libc::c_int::MAX)
}

fn numeric_scan_end(rlim_cur: libc::rlim_t) -> Option<libc::c_int> {
    if rlim_cur > libc::c_int::MAX as libc::rlim_t {
        None
    } else {
        Some(inherited_fd_scan_end(rlim_cur))
    }
}

fn soft_nofile() -> libc::rlim_t {
    let mut limit = libc::rlimit {
        rlim_cur: 1024,
        rlim_max: 1024,
    };
    unsafe {
        libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit);
    }
    limit.rlim_cur
}

/// Inclusive ranges passed to `close_range`. Keeps below `first` are
/// ignored. A keep of `c_int::MAX` has no range above it.
#[cfg(any(test, target_os = "linux"))]
fn close_ranges(first: i32, keep_a: i32, keep_b: i32) -> ([(u32, u32); 3], usize) {
    let mut ranges = [(0u32, 0u32); 3];
    let mut n = 0usize;
    if first < 0 {
        return (ranges, 0);
    }
    let mut keeps = [keep_a, keep_b];
    keeps.sort_unstable();
    let mut cursor = first;
    for keep in keeps {
        if keep < cursor {
            continue;
        }
        if keep > cursor {
            let Ok(start) = u32::try_from(cursor) else {
                return (ranges, n);
            };
            let Ok(last) = u32::try_from(keep - 1) else {
                return (ranges, n);
            };
            ranges[n] = (start, last);
            n += 1;
        }
        cursor = match keep.checked_add(1) {
            Some(next) => next,
            None => return (ranges, n),
        };
    }
    if n < ranges.len()
        && let Ok(start) = u32::try_from(cursor)
    {
        ranges[n] = (start, u32::MAX);
        n += 1;
    }
    (ranges, n)
}

#[cfg(target_os = "linux")]
fn linux_close_range(first: u32, last: u32, flags: libc::c_int) -> bool {
    #[cfg(target_env = "gnu")]
    let rc = unsafe { libc::close_range(first, last, flags) };
    #[cfg(not(target_env = "gnu"))]
    let rc = unsafe { libc::syscall(libc::SYS_close_range, first, last, flags) as libc::c_int };
    rc == 0
}

#[cfg(target_os = "linux")]
fn linux_cloexec_from(first: i32) -> bool {
    let Ok(start) = u32::try_from(first) else {
        return false;
    };
    linux_close_range(start, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as libc::c_int)
}

#[cfg(target_os = "linux")]
fn linux_close_from_except(first: i32, keep_a: i32, keep_b: i32) -> bool {
    let (ranges, n) = close_ranges(first, keep_a, keep_b);
    ranges
        .iter()
        .take(n)
        .all(|&(start, last)| linux_close_range(start, last, 0))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn parse_fd_name(name: &[u8]) -> Option<i32> {
    if name.is_empty() {
        return None;
    }
    let mut n: i32 = 0;
    for byte in name {
        if !byte.is_ascii_digit() {
            return None;
        }
        n = n.checked_mul(10)?.checked_add(i32::from(byte - b'0'))?;
    }
    Some(n)
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn getdirentries(
        fd: libc::c_int,
        buf: *mut libc::c_char,
        nbytes: libc::c_int,
        basep: *mut libc::c_long,
    ) -> libc::ssize_t;
}

#[cfg(target_os = "macos")]
fn macos_dirent_name(buf: &[u8], off: usize) -> Option<(usize, &[u8])> {
    if off + 8 > buf.len() {
        return None;
    }
    let reclen = usize::from(u16::from_le_bytes([buf[off + 4], buf[off + 5]]));
    if reclen < 8 || off + reclen > buf.len() {
        return None;
    }
    let namlen = usize::from(buf[off + 7]);
    if namlen > reclen - 8 {
        return None;
    }
    Some((reclen, &buf[off + 8..off + 8 + namlen]))
}

#[cfg(target_os = "macos")]
fn walk_dev_fd(mut f: impl FnMut(i32)) -> bool {
    let dir = unsafe { libc::open(c"/dev/fd".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if dir < 0 {
        return false;
    }
    let mut buf = [0u8; 4096];
    let mut base: libc::c_long = 0;
    loop {
        let nread = unsafe {
            getdirentries(
                dir,
                buf.as_mut_ptr().cast(),
                buf.len() as libc::c_int,
                &mut base,
            )
        };
        if nread < 0 {
            unsafe { libc::close(dir) };
            return false;
        }
        if nread == 0 {
            break;
        }
        let nread = usize::try_from(nread).unwrap_or(0);
        if nread == 0 || nread > buf.len() {
            unsafe { libc::close(dir) };
            return false;
        }
        let mut off = 0usize;
        while off + 8 <= nread {
            let Some((reclen, name)) = macos_dirent_name(&buf, off) else {
                unsafe { libc::close(dir) };
                return false;
            };
            if let Some(fd) = parse_fd_name(name)
                && fd >= 3
                && fd != dir
            {
                f(fd);
            }
            off += reclen;
        }
    }
    unsafe { libc::close(dir) };
    true
}

#[cfg(target_os = "linux")]
fn walk_proc_fd(mut f: impl FnMut(i32)) -> bool {
    let dir = unsafe {
        libc::open(
            c"/proc/self/fd".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if dir < 0 {
        return false;
    }
    let mut buf = [0u8; 4096];
    loop {
        let nread = unsafe {
            libc::syscall(
                libc::SYS_getdents64,
                dir,
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len() as libc::c_long,
            )
        };
        if nread < 0 {
            unsafe { libc::close(dir) };
            return false;
        }
        if nread == 0 {
            break;
        }
        let nread = usize::try_from(nread).unwrap_or(usize::MAX);
        if nread > buf.len() {
            unsafe { libc::close(dir) };
            return false;
        }
        let mut off = 0usize;
        while off + 19 <= nread {
            let reclen = usize::from(u16::from_le_bytes([buf[off + 16], buf[off + 17]]));
            if reclen < 19 || off + reclen > nread {
                unsafe { libc::close(dir) };
                return false;
            }
            let name = &buf[off + 19..off + reclen];
            let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
            if let Some(fd) = parse_fd_name(&name[..end])
                && fd >= 3
                && fd != dir
            {
                f(fd);
            }
            off += reclen;
        }
    }
    unsafe { libc::close(dir) };
    true
}

#[cfg(target_os = "macos")]
fn walk_open_fds(f: impl FnMut(i32)) -> bool {
    walk_dev_fd(f)
}

#[cfg(target_os = "linux")]
fn walk_open_fds(f: impl FnMut(i32)) -> bool {
    walk_proc_fd(f)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn walk_open_fds(f: impl FnMut(i32)) -> bool {
    let _ = f;
    false
}

fn mark_listed_fds() -> bool {
    walk_open_fds(set_cloexec)
}

fn close_listed_fds(mut pred: impl FnMut(i32) -> bool) -> bool {
    loop {
        let mut batch = [0i32; 128];
        let mut n = 0usize;
        let mut more = false;
        let ok = walk_open_fds(|fd| {
            if !pred(fd) {
                return;
            }
            if n == batch.len() {
                more = true;
                return;
            }
            batch[n] = fd;
            n += 1;
        });
        if !ok {
            return false;
        }
        if n == 0 {
            return true;
        }
        let mut closed = false;
        for fd in &batch[..n] {
            if unsafe { libc::close(*fd) } == 0 {
                closed = true;
            }
        }
        if !more {
            return closed;
        }
        if !closed {
            return false;
        }
    }
}

/// Set `FD_CLOEXEC` on inherited descriptors above stdio.
///
/// `exec` drops them, so `cat <&3` cannot read a secret the parent
/// still has open. This runs before the reaper fork, so the report
/// pipe and Rust's exec-error pipe stay open; only `FD_CLOEXEC` is
/// set. Linux marks the whole range with `close_range`. Otherwise
/// every open descriptor is visited. When that list is unavailable,
/// the soft `RLIMIT_NOFILE` is scanned in full, including descriptor
/// 65536 when the limit allows it. A limit that does not fit in a
/// descriptor number fails the spawn.
pub(super) fn cloexec_inherited_fds() -> io::Result<()> {
    #[cfg(target_os = "linux")]
    if linux_cloexec_from(3) {
        return Ok(());
    }
    if mark_listed_fds() {
        return Ok(());
    }
    let Some(end) = numeric_scan_end(soft_nofile()) else {
        return Err(io::Error::other(
            "could not mark inherited descriptors close-on-exec",
        ));
    };
    for fd in 3..end {
        set_cloexec(fd);
    }
    Ok(())
}

fn close_extra_fds(keep_a: i32, keep_b: i32, keep_c: i32) {
    #[cfg(target_os = "linux")]
    if linux_close_from_except(3, keep_a, keep_b) {
        return;
    }
    let keep = |fd: i32| fd == keep_a || fd == keep_b || fd == keep_c;
    if close_listed_fds(|fd| !keep(fd)) {
        return;
    }
    let Some(end) = numeric_scan_end(soft_nofile()) else {
        for fd in 3..4096 {
            if !keep(fd) {
                unsafe {
                    libc::close(fd);
                }
            }
        }
        return;
    };
    for fd in 3..end {
        if keep(fd) {
            continue;
        }
        unsafe {
            libc::close(fd);
        }
    }
}

/// Close descriptors above stdio that already have `FD_CLOEXEC`.
///
/// Rust's spawn error pipe is one of them. The PTY hook closes it so
/// the parent can return from `spawn` before `exec`. This runs after
/// the sandbox, which can hide `/proc`. The numeric fallback stays at
/// 4096 so a missing fd list does not walk a million slots. Inherited
/// secrets are already `FD_CLOEXEC` from `cloexec_inherited_fds`.
pub(super) fn close_cloexec_above_stdio() {
    if close_listed_fds(|fd| {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        flags >= 0 && flags & libc::FD_CLOEXEC != 0
    }) {
        return;
    }
    let end = numeric_scan_end(soft_nofile()).unwrap_or(4096).min(4096);
    for fd in 3..end {
        close_if_cloexec(fd);
    }
}

fn close_if_cloexec(fd: i32) {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags >= 0 && flags & libc::FD_CLOEXEC != 0 {
        unsafe {
            libc::close(fd);
        }
    }
}

fn detach_stdio() {
    let fd = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDWR) };
    if fd < 0 {
        return;
    }
    unsafe {
        libc::dup2(fd, 0);
        libc::dup2(fd, 1);
        libc::dup2(fd, 2);
        if fd > 2 {
            libc::close(fd);
        }
    }
}

fn sleep_scan() {
    let req = libc::timespec {
        tv_sec: 0,
        tv_nsec: SCAN_NS,
    };
    let mut rem = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe {
        libc::nanosleep(&req, &mut rem);
    }
}

fn remember_tree(root: libc::pid_t, kq: i32) {
    let mut stack = [0; LIST_MAX];
    let mut sp = 0usize;
    let mut kids = [0; LIST_MAX];
    push_children(root, kq, &mut kids, &mut stack, &mut sp);
    while sp > 0 {
        sp -= 1;
        let pid = stack[sp];
        note_pid(pid, kq);
        push_children(pid, kq, &mut kids, &mut stack, &mut sp);
    }
}

fn push_children(
    pid: libc::pid_t,
    kq: i32,
    kids: &mut [libc::pid_t; LIST_MAX],
    stack: &mut [libc::pid_t; LIST_MAX],
    sp: &mut usize,
) {
    let (n, trunc) = direct_children(pid, kids);
    if trunc {
        mark_missed();
    }
    if n > 0 {
        #[cfg(target_os = "macos")]
        note_seen(pid);
    }
    for kid in kids.iter().take(n).copied() {
        if *sp < stack.len() {
            stack[*sp] = kid;
            *sp += 1;
        } else {
            note_pid(kid, kq);
            mark_missed();
        }
    }
}

fn note_pid(pid: libc::pid_t, kq: i32) -> Remember {
    let stored = remember(pid);
    if stored == Remember::Stored && !arm_knote(kq, pid) {
        // This pid can fork again. Without a knote, that child is untracked.
        mark_missed();
    }
    stored
}

fn remember(pid: libc::pid_t) -> Remember {
    if pid <= 0 {
        return Remember::Already;
    }
    let table = unsafe { &mut *std::ptr::addr_of_mut!(TABLE) };
    if table.rows.iter().take(table.n).any(|row| row.pid == pid) {
        return Remember::Already;
    }
    if table.n >= MAX_PIDS {
        mark_missed();
        save_overflow(pid);
        return Remember::Full;
    }
    #[cfg(target_os = "macos")]
    let (sec, usec) = start_time(pid).unwrap_or((0, 0));
    table.rows[table.n] = Row {
        pid,
        #[cfg(target_os = "macos")]
        sec,
        #[cfg(target_os = "macos")]
        usec,
    };
    table.n += 1;
    Remember::Stored
}

fn save_overflow(pid: libc::pid_t) {
    #[cfg(target_os = "macos")]
    {
        let over = unsafe { &mut *std::ptr::addr_of_mut!(OVERFLOW) };
        if over.rows.iter().take(over.n).any(|row| row.pid == pid) {
            return;
        }
        if over.n >= LIST_MAX {
            unsafe { libc::kill(pid, libc::SIGKILL) };
            return;
        }
        let (sec, usec) = start_time(pid).unwrap_or((0, 0));
        over.rows[over.n] = Row { pid, sec, usec };
        over.n += 1;
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = pid;
    }
}

fn errno() -> libc::c_int {
    #[cfg(target_os = "linux")]
    unsafe {
        *libc::__errno_location()
    }
    #[cfg(target_os = "macos")]
    unsafe {
        *libc::__error()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        0
    }
}

fn kill_recorded() {
    #[cfg(not(target_os = "macos"))]
    return;
    #[cfg(target_os = "macos")]
    {
        kill_recorded_macos();
    }
}

#[cfg(target_os = "macos")]
fn kill_recorded_macos() {
    let table = unsafe { &*std::ptr::addr_of!(TABLE) };
    let recorded: [Row; MAX_PIDS] = table.rows;
    let recorded_n = table.n;
    kill_rows(&recorded[..recorded_n]);
    let over = unsafe { &*std::ptr::addr_of!(OVERFLOW) };
    let n = over.n;
    for i in 0..n {
        let row = unsafe { (*std::ptr::addr_of!(OVERFLOW)).rows[i] };
        kill_row(row);
    }
}

#[cfg(target_os = "macos")]
fn kill_rows(rows: &[Row]) {
    for row in rows {
        kill_row(*row);
    }
}

#[cfg(target_os = "macos")]
fn kill_row(row: Row) {
    if row.pid <= 0 || !same_process(row) {
        return;
    }
    unsafe {
        libc::kill(row.pid, libc::SIGKILL);
    }
}

#[cfg(target_os = "macos")]
fn same_process(row: Row) -> bool {
    if row.sec == 0 && row.usec == 0 {
        // No start time. Only kill it while it is still our child or
        // the command's child. A recycled pid whose parent is init is
        // left alone.
        return parent_is_us_or_command(row.pid);
    }
    match start_time(row.pid) {
        Some((sec, usec)) => sec == row.sec && usec == row.usec,
        None => false,
    }
}

#[cfg(target_os = "macos")]
fn parent_is_us_or_command(pid: libc::pid_t) -> bool {
    let ppid = parent_pid(pid);
    if ppid <= 0 {
        return false;
    }
    ppid == unsafe { libc::getpid() } || child_of_command(ppid)
}

#[cfg(target_os = "macos")]
fn child_of_command(pid: libc::pid_t) -> bool {
    let me = unsafe { libc::getpid() };
    let mut kids = [0; LIST_MAX];
    let (n, trunc) = direct_children(me, &mut kids);
    if trunc {
        mark_missed();
    }
    kids.into_iter().take(n).any(|kid| kid == pid)
}

fn kill_adopted() {
    // Linux subreaper: after the command exits, its orphans are our
    // children. Repeat so a grandchild's own children are adopted and
    // killed too. macOS does not reparent them here; `kill_recorded`
    // covers the pids observed earlier.
    //
    // A count above MAX_PIDS did not fit in the recorded set, even
    // when the poll never saw those pids before the command exited.
    let mut kills = 0u32;
    let mut empty = 0u32;
    let empty_limit = empty_child_polls();
    while kills < 32 {
        let mut kids = [0; LIST_MAX];
        let (n, trunc) = direct_children(unsafe { libc::getpid() }, &mut kids);
        if trunc || n > MAX_PIDS {
            mark_missed();
        }
        if n == 0 {
            if empty >= empty_limit {
                break;
            }
            empty += 1;
            sleep_scan();
            continue;
        }
        empty = 0;
        kills += 1;
        for kid in kids.into_iter().take(n) {
            unsafe {
                libc::kill(kid, libc::SIGKILL);
            }
        }
        drain_zombies();
        sleep_scan();
    }
}

fn empty_child_polls() -> u32 {
    #[cfg(target_os = "linux")]
    {
        EMPTY_CHILD_POLLS
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

fn drain_zombies() {
    loop {
        let mut status = 0;
        let waited = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
        if waited <= 0 {
            break;
        }
    }
}

fn direct_children(pid: libc::pid_t, out: &mut [libc::pid_t]) -> (usize, bool) {
    #[cfg(target_os = "macos")]
    {
        direct_children_macos(pid, out)
    }
    #[cfg(target_os = "linux")]
    {
        direct_children_linux(pid, out)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (pid, out);
        (0, false)
    }
}

#[cfg(target_os = "macos")]
fn direct_children_macos(pid: libc::pid_t, out: &mut [libc::pid_t]) -> (usize, bool) {
    if out.is_empty() {
        return (0, true);
    }
    #[cfg(test)]
    if hide_command_children() {
        let cmd = unsafe { std::ptr::addr_of!(CMD_PID).read() };
        if cmd > 0 && pid == cmd {
            return (0, false);
        }
    }
    let n = unsafe {
        proc_listchildpids(
            pid,
            out.as_mut_ptr().cast(),
            std::mem::size_of_val(out) as libc::c_int,
        )
    };
    if n <= 0 {
        return (0, false);
    }
    let n = n as usize;
    if n > out.len() {
        (out.len(), true)
    } else {
        (n, false)
    }
}

#[cfg(target_os = "linux")]
fn direct_children_linux(pid: libc::pid_t, out: &mut [libc::pid_t]) -> (usize, bool) {
    let mut path = [0u8; 80];
    let Some(path) = children_path(pid, &mut path) else {
        return (0, false);
    };
    let fd = unsafe { libc::open(path, libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return (0, false);
    }
    let mut bytes = [0u8; 4096];
    let n = unsafe { libc::read(fd, bytes.as_mut_ptr().cast(), bytes.len()) };
    unsafe {
        libc::close(fd);
    }
    if n <= 0 {
        return (0, false);
    }
    let nread = n as usize;
    let filled = nread == bytes.len();
    let (count, overflow) = parse_pid_list(&bytes[..nread], out);
    (count, overflow || filled)
}

#[cfg(target_os = "linux")]
fn children_path(pid: libc::pid_t, buf: &mut [u8; 80]) -> Option<*const libc::c_char> {
    let mut n = 0usize;
    for b in b"/proc/" {
        buf[n] = *b;
        n += 1;
    }
    push_u32(buf, &mut n, pid as u32);
    for b in b"/task/" {
        buf[n] = *b;
        n += 1;
    }
    push_u32(buf, &mut n, pid as u32);
    for b in b"/children\0" {
        buf[n] = *b;
        n += 1;
    }
    Some(buf.as_ptr().cast())
}

#[cfg(target_os = "linux")]
fn push_u32(buf: &mut [u8], n: &mut usize, mut value: u32) {
    let mut tmp = [0u8; 10];
    let mut i = 0usize;
    if value == 0 {
        tmp[0] = b'0';
        i = 1;
    } else {
        while value > 0 {
            tmp[i] = b'0' + (value % 10) as u8;
            i += 1;
            value /= 10;
        }
    }
    while i > 0 {
        i -= 1;
        buf[*n] = tmp[i];
        *n += 1;
    }
}

#[cfg(any(test, target_os = "linux"))]
fn parse_pid_list(bytes: &[u8], out: &mut [libc::pid_t]) -> (usize, bool) {
    let mut n = 0usize;
    let mut cur: libc::pid_t = 0;
    let mut in_num = false;
    let mut overflow = false;
    for byte in bytes {
        if byte.is_ascii_digit() {
            in_num = true;
            cur = cur
                .saturating_mul(10)
                .saturating_add((byte - b'0') as libc::pid_t);
        } else if in_num {
            if n < out.len() {
                out[n] = cur;
                n += 1;
            } else {
                overflow = true;
            }
            cur = 0;
            in_num = false;
        }
    }
    if in_num {
        if n < out.len() {
            out[n] = cur;
            n += 1;
        } else {
            overflow = true;
        }
    }
    (n, overflow)
}

fn drain_proc_events(kq: i32) {
    #[cfg(target_os = "macos")]
    {
        if kq < 0 {
            return;
        }
        let zero = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        for _ in 0..256 {
            if !next_event(kq, &zero) {
                break;
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = kq;
    }
}

fn block_until_scan(kq: i32) {
    if waited_on_kqueue(kq) {
        return;
    }
    sleep_scan();
}

fn waited_on_kqueue(kq: i32) -> bool {
    #[cfg(target_os = "macos")]
    {
        if kq < 0 {
            return false;
        }
        let ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: SCAN_NS,
        };
        let _ = next_event(kq, &ts);
        true
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = kq;
        false
    }
}

fn arm_knote(kq: i32, pid: libc::pid_t) -> bool {
    #[cfg(target_os = "macos")]
    {
        arm_knote_macos(kq, pid)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (kq, pid);
        true
    }
}

#[cfg(target_os = "macos")]
fn arm_knote_macos(kq: i32, pid: libc::pid_t) -> bool {
    if kq < 0 || pid <= 0 {
        return false;
    }
    let mut ev: libc::kevent = unsafe { std::mem::zeroed() };
    unsafe {
        std::ptr::addr_of_mut!(ev.ident).write(pid as libc::uintptr_t);
        std::ptr::addr_of_mut!(ev.filter).write(libc::EVFILT_PROC);
        std::ptr::addr_of_mut!(ev.flags).write(libc::EV_ADD | libc::EV_ENABLE | libc::EV_CLEAR);
        std::ptr::addr_of_mut!(ev.fflags).write(libc::NOTE_FORK | libc::NOTE_EXIT);
    }
    let rc = unsafe {
        libc::kevent(
            kq,
            std::ptr::addr_of!(ev),
            1,
            std::ptr::null_mut(),
            0,
            std::ptr::null(),
        )
    };
    if rc == 0 || (rc < 0 && errno() == libc::EEXIST) {
        return true;
    }
    // A zombie still answers `kill(pid, 0)`, and `proc_pidinfo` returns
    // nothing. It cannot fork. A pid that is already gone was reaped.
    // Treating that as a failed watch made `fork` plus `wait` a miss
    // when the pid disappeared before `kevent`. A `setsid` process it
    // left is reported by the name scan, as a fork this watch never saw.
    if rc < 0 && errno() == libc::ESRCH {
        let cmd = unsafe { std::ptr::addr_of!(CMD_PID).read() };
        if pid != cmd && (proc_info_missing(pid) || !pid_alive(pid)) {
            return true;
        }
    }
    false
}

#[cfg(target_os = "macos")]
fn next_event(kq: i32, timeout: *const libc::timespec) -> bool {
    let mut ev: libc::kevent = unsafe { std::mem::zeroed() };
    let n = unsafe {
        libc::kevent(
            kq,
            std::ptr::null(),
            0,
            std::ptr::addr_of_mut!(ev),
            1,
            timeout,
        )
    };
    if n <= 0 {
        return false;
    }
    handle_event(&ev, kq);
    true
}

#[cfg(target_os = "macos")]
fn handle_event(ev: &libc::kevent, kq: i32) {
    let flags = unsafe { std::ptr::addr_of!(ev.flags).read() };
    if flags & libc::EV_ERROR != 0 {
        return;
    }
    let fflags = unsafe { std::ptr::addr_of!(ev.fflags).read() };
    let ident = unsafe { std::ptr::addr_of!(ev.ident).read() } as libc::pid_t;
    let note_fork = fflags & libc::NOTE_FORK != 0;
    let note_exit = fflags & libc::NOTE_EXIT != 0;
    if note_fork {
        on_fork(ident, kq, note_exit);
    }
}

#[cfg(target_os = "macos")]
fn on_fork(parent: libc::pid_t, kq: i32, also_exit: bool) {
    remember_identity(parent);
    let cmd = unsafe { std::ptr::addr_of!(CMD_PID).read() };
    remember_identity(cmd);
    let mut kids = [0; LIST_MAX];
    let (mut n, trunc) = direct_children(parent, &mut kids);
    if trunc {
        mark_missed();
    }
    if n == 0 && !also_exit && !parent_is_gone(parent) {
        // The child may not be linked yet. A few rereads catch that.
        // A helper the parent already waited for stays absent.
        for _ in 0..16 {
            let (n2, trunc2) = direct_children(parent, &mut kids);
            if trunc2 {
                mark_missed();
            }
            if n2 > 0 {
                n = n2;
                break;
            }
            if parent_is_gone(parent) {
                break;
            }
        }
    }
    if n > 0 {
        note_seen(parent);
        for kid in kids.into_iter().take(n) {
            note_pid(kid, kq);
        }
        return;
    }
    // setsid does not drop a live child while this parent still exists.
    if !also_exit && !parent_is_gone(parent) {
        return;
    }
    // Reparented. Report only a live session leader that still has
    // this command's name. Do not signal an unmatched pid.
    if untracked_same_name(parent) {
        mark_missed();
    }
}

#[cfg(target_os = "macos")]
fn note_seen(pid: libc::pid_t) {
    let seen = unsafe { &mut *std::ptr::addr_of_mut!(SEEN) };
    if !pidset_insert(seen, pid) {
        mark_missed();
    }
}

#[cfg(target_os = "macos")]
fn pidset_contains(set: &PidSet, pid: libc::pid_t) -> bool {
    set.pids[..set.n].contains(&pid)
}

#[cfg(target_os = "macos")]
fn pidset_insert(set: &mut PidSet, pid: libc::pid_t) -> bool {
    if pid <= 0 || pidset_contains(set, pid) {
        return true;
    }
    if set.n >= set.pids.len() {
        return false;
    }
    set.pids[set.n] = pid;
    set.n += 1;
    true
}

#[cfg(target_os = "macos")]
fn start_time(pid: libc::pid_t) -> Option<(u64, u64)> {
    let mut buf = [0u8; 136];
    let n = unsafe {
        proc_pidinfo(
            pid as libc::c_int,
            3,
            0,
            buf.as_mut_ptr().cast(),
            buf.len() as libc::c_int,
        )
    };
    if n < 136 {
        return None;
    }
    let sec = u64::from_ne_bytes(buf[120..128].try_into().ok()?);
    let usec = u64::from_ne_bytes(buf[128..136].try_into().ok()?);
    Some((sec, usec))
}

/// `false` when the pid is gone. `EPERM` still counts as alive.
#[cfg(target_os = "macos")]
fn pid_alive(pid: libc::pid_t) -> bool {
    if pid <= 0 {
        return false;
    }
    if unsafe { libc::kill(pid, 0) } == 0 {
        return true;
    }
    errno() != libc::ESRCH
}

#[cfg(target_os = "macos")]
fn proc_info_missing(pid: libc::pid_t) -> bool {
    if pid <= 0 || unsafe { libc::kill(pid, 0) } != 0 {
        return false;
    }
    let mut buf = [0u8; 136];
    let n = unsafe {
        proc_pidinfo(
            pid as libc::c_int,
            3,
            0,
            buf.as_mut_ptr().cast(),
            buf.len() as libc::c_int,
        )
    };
    n < 8
}

#[cfg(target_os = "macos")]
fn parent_is_gone(pid: libc::pid_t) -> bool {
    if pid <= 0 {
        return true;
    }
    if unsafe { libc::kill(pid, 0) } != 0 {
        return true;
    }
    // Second `u32` of `proc_bsdinfo` is `pbi_status`. 5 is `SZOMB`.
    let mut buf = [0u8; 8];
    let n = unsafe {
        proc_pidinfo(
            pid as libc::c_int,
            3,
            0,
            buf.as_mut_ptr().cast(),
            buf.len() as libc::c_int,
        )
    };
    if n < 8 {
        return false;
    }
    u32::from_ne_bytes([buf[4], buf[5], buf[6], buf[7]]) == 5
}

#[cfg(target_os = "macos")]
fn parent_pid(pid: libc::pid_t) -> libc::pid_t {
    let mut buf = [0u8; 136];
    let n = unsafe {
        proc_pidinfo(
            pid as libc::c_int,
            3,
            0,
            buf.as_mut_ptr().cast(),
            buf.len() as libc::c_int,
        )
    };
    if n < 20 {
        return 0;
    }
    libc::pid_t::from_ne_bytes(buf[16..20].try_into().unwrap_or([0; 4]))
}

#[cfg(target_os = "macos")]
#[link(name = "proc")]
unsafe extern "C" {
    fn proc_listchildpids(
        ppid: libc::pid_t,
        buffer: *mut libc::c_void,
        buffersize: libc::c_int,
    ) -> libc::c_int;
    fn proc_pidinfo(
        pid: libc::c_int,
        flavor: libc::c_int,
        arg: u64,
        buffer: *mut libc::c_void,
        buffersize: libc::c_int,
    ) -> libc::c_int;
}

#[cfg(target_os = "macos")]
fn identity_ready() -> bool {
    unsafe { std::ptr::addr_of!(IDENT).read().ready != 0 }
}

/// `proc_pidinfo` on a zombie returns nothing. Read the name while the
/// command is still alive, and skip the pre-exec image.
#[cfg(target_os = "macos")]
fn remember_identity(pid: libc::pid_t) {
    #[cfg(test)]
    if skip_live_identity() {
        return;
    }
    if pid <= 0 || identity_ready() {
        return;
    }
    let Some(info) = bsdinfo(pid) else {
        return;
    };
    let comm = &info[48..64];
    if comm.iter().all(|byte| *byte == 0) {
        return;
    }
    let Some(mine) = reaper_comm() else {
        return;
    };
    if comm == mine.as_slice() {
        return;
    }
    let sec = u64::from_ne_bytes(info[120..128].try_into().unwrap_or([0; 8]));
    let usec = u64::from_ne_bytes(info[128..136].try_into().unwrap_or([0; 8]));
    // A zero start would match every later process with this name.
    if sec == 0 && usec == 0 {
        return;
    }
    unsafe {
        let ident = &mut *std::ptr::addr_of_mut!(IDENT);
        ident.comm.copy_from_slice(comm);
        ident.uid = u32::from_ne_bytes(info[20..24].try_into().unwrap_or([0; 4]));
        ident.sec = sec;
        ident.usec = usec;
        ident.ready = 1;
    }
}

#[cfg(target_os = "macos")]
fn reaper_comm() -> Option<[u8; 16]> {
    unsafe {
        if std::ptr::addr_of!(REAPER_COMM_READY).read() == 0 {
            let info = bsdinfo(libc::getpid())?;
            (*std::ptr::addr_of_mut!(REAPER_COMM)).copy_from_slice(&info[48..64]);
            std::ptr::addr_of_mut!(REAPER_COMM_READY).write(1);
        }
        Some(std::ptr::addr_of!(REAPER_COMM).read())
    }
}

/// `true` when `pbi_status` in a `PROC_PIDTBSDINFO` buffer is `SSTOP`.
#[cfg(target_os = "macos")]
fn bsd_status_is_stop(info: &[u8]) -> bool {
    if info.len() < 8 {
        return false;
    }
    let status = u32::from_ne_bytes(info[4..8].try_into().unwrap_or([0; 4]));
    status == libc::SSTOP
}

/// `<sys/proc_info.h>` `PROC_FLAG_EXEC`. `fork` leaves it clear.
/// Exec sets it on this process only.
#[cfg(target_os = "macos")]
const PROC_FLAG_EXEC: u32 = 0x4000;

/// `<sys/proc_info.h>` `PROC_FLAG_SLEADER`. `setsid` sets it.
/// A fork the parent waited for stays in that parent's group.
#[cfg(target_os = "macos")]
const PROC_FLAG_SLEADER: u32 = 0x20;

/// `true` when this `PROC_PIDTBSDINFO` buffer is a pre-exec `SSTOP`.
#[cfg(target_os = "macos")]
fn preexec_stop_needs_continue(info: &[u8]) -> bool {
    if info.len() < 8 || !bsd_status_is_stop(info) {
        return false;
    }
    let flags = u32::from_ne_bytes(info[0..4].try_into().unwrap_or([0; 4]));
    flags & PROC_FLAG_EXEC == 0
}

/// `true` when `proc_pidinfo` reports `SSTOP`.
#[cfg(all(test, target_os = "macos"))]
fn command_is_stopped(pid: libc::pid_t) -> bool {
    bsdinfo(pid).is_some_and(|info| bsd_status_is_stop(&info))
}

/// Continue a pre-exec stop the handshake missed.
///
/// A stop after exec stays stopped, including when the command name
/// still matches this process.
#[cfg(target_os = "macos")]
fn continue_stopped_preexec(cmd: libc::pid_t) {
    if cmd <= 0 {
        return;
    }
    let Some(info) = bsdinfo(cmd) else {
        return;
    };
    if !preexec_stop_needs_continue(&info) {
        return;
    }
    unsafe { libc::kill(cmd, libc::SIGCONT) };
}

/// Uid and start time of the stopped command, before `SIGCONT`.
/// Exec does not change the start time. A zero start is left unset
/// so a later same-named process is not treated as this command's child.
#[cfg(target_os = "macos")]
fn capture_command_start(cmd: libc::pid_t) {
    if identity_ready() {
        return;
    }
    let Some(info) = bsdinfo(cmd) else {
        return;
    };
    let sec = u64::from_ne_bytes(info[120..128].try_into().unwrap_or([0; 8]));
    let usec = u64::from_ne_bytes(info[128..136].try_into().unwrap_or([0; 8]));
    if sec == 0 && usec == 0 {
        return;
    }
    unsafe {
        let ident = &mut *std::ptr::addr_of_mut!(IDENT);
        ident.uid = u32::from_ne_bytes(info[20..24].try_into().unwrap_or([0; 4]));
        ident.sec = sec;
        ident.usec = usec;
    }
}

/// Use the program file name when the post-exec name was never read.
#[cfg(target_os = "macos")]
fn seal_expected_comm() {
    if identity_ready() {
        return;
    }
    let expected = unsafe { std::ptr::addr_of!(EXPECTED_COMM).read() };
    if expected.iter().all(|byte| *byte == 0) {
        return;
    }
    unsafe {
        let ident = &mut *std::ptr::addr_of_mut!(IDENT);
        if ident.sec == 0 && ident.usec == 0 {
            return;
        }
        ident.comm = expected;
        ident.ready = 1;
    }
}

#[cfg(target_os = "macos")]
fn cache_command_identity(cmd: libc::pid_t, kq: i32) {
    for _ in 0..IDENTITY_POLLS {
        continue_stopped_preexec(cmd);
        drain_proc_events(kq);
        if identity_ready() {
            return;
        }
        remember_identity(cmd);
        if identity_ready() {
            return;
        }
        if unsafe { libc::kill(cmd, 0) } != 0 {
            drain_proc_events(kq);
            return;
        }
    }
}

/// `pbi_comm` is 16 bytes and is not cleared past the terminating NUL.
/// Compare the name, not the leftover bytes.
#[cfg(target_os = "macos")]
fn same_comm(left: &[u8], right: &[u8]) -> bool {
    fn name(raw: &[u8]) -> &[u8] {
        match raw.iter().position(|byte| *byte == 0) {
            Some(i) => &raw[..i],
            None => raw,
        }
    }
    let left = name(left);
    let right = name(right);
    !left.is_empty() && left == right
}

/// Live launchd session leader with this command's name, started with
/// the command. `setsid` is what makes that process a session leader.
/// A same-group child is not one. A recorded pid is skipped: the exit
/// path signals those rows, and a mid-run fork note must not stick a
/// miss for a pid that kill still reaps. A full child buffer is a miss.
/// The orphan may sit past the end.
#[cfg(target_os = "macos")]
fn untracked_same_name(parent: libc::pid_t) -> bool {
    remember_identity(parent);
    let cmd = unsafe { std::ptr::addr_of!(CMD_PID).read() };
    remember_identity(cmd);
    if !identity_ready() {
        seal_expected_comm();
    }
    if !identity_ready() {
        return false;
    }
    let ident = unsafe { std::ptr::addr_of!(IDENT).read() };
    if ident.sec == 0 && ident.usec == 0 {
        return false;
    }
    let me = unsafe { libc::getpid() };
    let mut kids = [0; 4096];
    let (n, trunc) = direct_children(1, &mut kids);
    for pid in kids.into_iter().take(n) {
        if pid <= 0 || pid == cmd || pid == me || pid == parent {
            continue;
        }
        if is_recorded(pid) {
            continue;
        }
        let Some(info) = bsdinfo(pid) else {
            continue;
        };
        let flags = u32::from_ne_bytes(info[0..4].try_into().unwrap_or([0; 4]));
        if flags & PROC_FLAG_SLEADER == 0 {
            continue;
        }
        let status = u32::from_ne_bytes(info[4..8].try_into().unwrap_or([0; 4]));
        if status == 5 || !same_comm(&info[48..64], &ident.comm) {
            continue;
        }
        let ouid = u32::from_ne_bytes(info[20..24].try_into().unwrap_or([0; 4]));
        if ouid != ident.uid {
            continue;
        }
        let stamp = (
            u64::from_ne_bytes(info[120..128].try_into().unwrap_or([0; 8])),
            u64::from_ne_bytes(info[128..136].try_into().unwrap_or([0; 8])),
        );
        if stamp.0 == 0 && stamp.1 == 0 {
            continue;
        }
        if stamp >= (ident.sec, ident.usec) {
            return true;
        }
    }
    trunc
}

#[cfg(target_os = "macos")]
fn bsdinfo(pid: libc::pid_t) -> Option<[u8; 136]> {
    if pid <= 0 {
        return None;
    }
    let mut buf = [0u8; 136];
    let n = unsafe {
        proc_pidinfo(
            pid as libc::c_int,
            3,
            0,
            buf.as_mut_ptr().cast(),
            buf.len() as libc::c_int,
        )
    };
    if n < 136 { None } else { Some(buf) }
}

#[cfg(target_os = "macos")]
fn is_recorded(pid: libc::pid_t) -> bool {
    let table = unsafe { &*std::ptr::addr_of!(TABLE) };
    if table.rows[..table.n].iter().any(|row| row.pid == pid) {
        return true;
    }
    let over = unsafe { &*std::ptr::addr_of!(OVERFLOW) };
    over.rows[..over.n].iter().any(|row| row.pid == pid)
}

fn reset_tracking() {
    unsafe {
        std::ptr::addr_of_mut!(MISSED).write(0);
        #[cfg(target_os = "macos")]
        {
            std::ptr::addr_of_mut!(SPAWN_DEADLINE_NS).write(0);
            std::ptr::addr_of_mut!(SPAWN_LIMIT_NS).write(0);
            std::ptr::addr_of_mut!(SPAWN_DEADLINE_HIT).write(0);
            std::ptr::addr_of_mut!(PREEXEC_KILLED).write(0);
        }
        let table = &mut *std::ptr::addr_of_mut!(TABLE);
        table.n = 0;
        #[cfg(target_os = "macos")]
        {
            (*std::ptr::addr_of_mut!(OVERFLOW)).n = 0;
            (*std::ptr::addr_of_mut!(SEEN)).n = 0;
            std::ptr::addr_of_mut!(CMD_PID).write(0);
            std::ptr::addr_of_mut!(IDENT).write(Identity {
                ready: 0,
                comm: [0; 16],
                uid: 0,
                sec: 0,
                usec: 0,
            });
        }
    }
}

fn mark_missed() {
    unsafe { std::ptr::addr_of_mut!(MISSED).write(1) }
}

fn missed() -> bool {
    unsafe { std::ptr::addr_of!(MISSED).read() != 0 }
}

/// Signal every recorded pid whose start time still matches, then wait
/// once. A start of `0,0` is skipped: that row has no identity to tell
/// a recycled pid apart. An unreadable start is not signaled for the
/// same reason. A changed start means the pid was reused, so it is
/// left alone. One deadline covers the whole table. `SIGTERM` stops
/// the wait so the reaper can still write the report.
#[cfg(target_os = "macos")]
fn settle_recorded() {
    let deadline = mono_ns().map(|now| now.saturating_add(SETTLE_NS));
    for_each_recorded(|row| {
        if row_matches_start(row) {
            unsafe { libc::kill(row.pid, libc::SIGKILL) };
        }
    });
    wait_matching_rows(deadline);
}

#[cfg(target_os = "macos")]
fn for_each_recorded(mut body: impl FnMut(Row)) {
    let n = unsafe { (*std::ptr::addr_of!(TABLE)).n };
    for i in 0..n {
        let row = unsafe { (*std::ptr::addr_of!(TABLE)).rows[i] };
        body(row);
    }
    let n = unsafe { (*std::ptr::addr_of!(OVERFLOW)).n };
    for i in 0..n {
        let row = unsafe { (*std::ptr::addr_of!(OVERFLOW)).rows[i] };
        body(row);
    }
}

/// Stored start is real and `proc_pidinfo` still reports that same start.
#[cfg(target_os = "macos")]
fn row_matches_start(row: Row) -> bool {
    if row.pid <= 0 || (row.sec == 0 && row.usec == 0) || !pid_alive(row.pid) {
        return false;
    }
    match start_time(row.pid) {
        Some((sec, usec)) => sec == row.sec && usec == row.usec,
        None => false,
    }
}

/// Still the signaled process, including the window where `kill(pid, 0)`
/// works and `proc_pidinfo` does not.
#[cfg(target_os = "macos")]
fn row_pending(row: Row) -> bool {
    if row.pid <= 0 || (row.sec == 0 && row.usec == 0) || !pid_alive(row.pid) {
        return false;
    }
    match start_time(row.pid) {
        Some((sec, usec)) => sec == row.sec && usec == row.usec,
        None => true,
    }
}

#[cfg(target_os = "macos")]
fn any_pending() -> bool {
    let mut pending = false;
    for_each_recorded(|row| {
        if row_pending(row) {
            pending = true;
        }
    });
    pending
}

#[cfg(target_os = "macos")]
fn wait_matching_rows(deadline: Option<u64>) {
    let mut spins = 0u32;
    loop {
        if STOP.load(Ordering::Relaxed) != 0 || !any_pending() {
            break;
        }
        if let Some(end) = deadline {
            match mono_ns() {
                Some(now) if now >= end => break,
                Some(_) => sleep_scan(),
                None => {
                    if yield_until_missed(&mut spins) {
                        return;
                    }
                }
            }
        } else if yield_until_missed(&mut spins) {
            return;
        }
    }
    if any_pending() {
        mark_missed();
    }
}

/// A recorded pid with no start time is not signaled. If it is still
/// running and readable, the report is a miss. A zombie `proc_pidinfo`
/// cannot describe is not that pid.
#[cfg(target_os = "macos")]
fn recorded_left_running() -> bool {
    let mut left = false;
    for_each_recorded(|row| {
        if row.pid <= 0 || row.sec != 0 || row.usec != 0 {
            return;
        }
        if pid_alive(row.pid) && !proc_info_missing(row.pid) {
            left = true;
        }
    });
    left
}

#[cfg(target_os = "macos")]
fn yield_until_missed(spins: &mut u32) -> bool {
    *spins += 1;
    if *spins >= 100_000 {
        mark_missed();
        return true;
    }
    unsafe { libc::sched_yield() };
    false
}

#[cfg(target_os = "macos")]
fn mono_ns() -> Option<u64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0 {
        return None;
    }
    Some(
        (ts.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec as u64),
    )
}

fn report_status_byte() -> u8 {
    #[cfg(target_os = "macos")]
    if unsafe { std::ptr::addr_of!(SPAWN_DEADLINE_HIT).read() } != 0 {
        return REPORT_PREEXEC_DEADLINE;
    }
    u8::from(missed())
}

fn write_report(fd: i32) {
    #[cfg(target_os = "macos")]
    {
        // `SIGKILL` does not reap a launchd child. `kill(pid, 0)` stays
        // successful until launchd does. A clean report waits that out.
        // One launchd snapshot can also miss a child that was reparented
        // in this same exit.
        settle_recorded();
        if recorded_left_running() {
            mark_missed();
        }
        for poll in 0..4 {
            if untracked_same_name(0) {
                mark_missed();
                break;
            }
            if poll == 3 {
                break;
            }
            sleep_scan();
        }
    }
    if fd < 0 {
        return;
    }
    let byte = [report_status_byte()];
    let mut off = 0usize;
    while off < byte.len() {
        let n = unsafe { libc::write(fd, byte[off..].as_ptr().cast(), byte.len() - off) };
        if n < 0 {
            if errno() == libc::EINTR {
                continue;
            }
            break;
        }
        if n == 0 {
            break;
        }
        off += n as usize;
    }
    unsafe { libc::close(fd) };
}

fn close_kq(kq: i32) {
    if kq >= 0 {
        unsafe { libc::close(kq) };
    }
}

fn set_cloexec(fd: i32) {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
    }
}

fn set_nonblock(fd: i32) {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parse_pid_list;

    #[test]
    fn parse_proc_children_list() {
        let mut out = [0; 4];
        let (n, overflow) = parse_pid_list(b"12 34 56\n", &mut out);
        assert_eq!(n, 3);
        assert!(!overflow);
        assert_eq!(&out[..3], &[12, 34, 56]);
    }

    #[test]
    fn parse_proc_children_ignores_empty() {
        let mut out = [7; 2];
        let (n, overflow) = parse_pid_list(b" \n", &mut out);
        assert_eq!(n, 0);
        assert!(!overflow);
    }

    #[test]
    fn parse_proc_children_reports_overflow() {
        let mut out = [0; 2];
        let (n, overflow) = parse_pid_list(b"12 34 56\n", &mut out);
        assert_eq!(n, 2);
        assert!(overflow);
        assert_eq!(&out[..2], &[12, 34]);
    }

    #[test]
    fn report_byte_zero_is_tracked_and_one_is_a_miss() {
        let report = super::open_report();
        let write = report.write_raw();
        let ok = [0u8];
        assert_eq!(unsafe { libc::write(write, ok.as_ptr().cast(), 1) }, 1);
        assert!(report.tracked(false));

        let report = super::open_report();
        let write = report.write_raw();
        let miss = [1u8];
        assert_eq!(unsafe { libc::write(write, miss.as_ptr().cast(), 1) }, 1);
        assert!(!report.tracked(false));

        let report = super::open_report();
        let write = report.write_raw();
        let deadline = [2u8];
        assert_eq!(
            unsafe { libc::write(write, deadline.as_ptr().cast(), 1) },
            1
        );
        assert_eq!(report.outcome(false), super::ReportOutcome::PreexecDeadline);
    }

    #[test]
    fn report_timeout_and_unarmed_pipe_are_not_misses() {
        let report = super::open_report();
        assert!(report.tracked(true));
        assert!(super::unarmed_report().tracked(false));
    }

    /// #257 raised a hard cap to 65536 and tested fd 5000. The loop was
    /// `3..end` with `end = min(soft, 65536)`, so fd 65536 was outside it.
    /// macOS and Linux CI soft limits sit under that cap, so the branch
    /// never ran.
    #[test]
    fn inherited_fd_scan_includes_the_fd_at_the_old_cap() {
        assert_eq!(super::inherited_fd_scan_end(1024), 1024);
        assert_eq!(super::inherited_fd_scan_end(65536), 65536);
        assert!(!(3..super::inherited_fd_scan_end(65536)).contains(&65536));
        let end = super::inherited_fd_scan_end(1_048_576);
        assert_eq!(end, 1_048_576);
        assert!((3..end).contains(&65536));
        assert_eq!(
            super::inherited_fd_scan_end(libc::RLIM_INFINITY),
            libc::c_int::MAX
        );
        assert!(super::numeric_scan_end(libc::RLIM_INFINITY).is_none());
        assert_eq!(super::numeric_scan_end(1_048_576), Some(1_048_576));
    }

    #[test]
    fn close_ranges_skip_keepers_and_a_negative_watch() {
        let (ranges, n) = super::close_ranges(3, 7, -1);
        assert_eq!(&ranges[..n], &[(3, 6), (8, u32::MAX)]);

        let (ranges, n) = super::close_ranges(3, 5, 5);
        assert_eq!(&ranges[..n], &[(3, 4), (6, u32::MAX)]);

        let (ranges, n) = super::close_ranges(3, 3, 4);
        assert_eq!(&ranges[..n], &[(5, u32::MAX)]);

        let (ranges, n) = super::close_ranges(3, 9, 4);
        assert_eq!(&ranges[..n], &[(3, 3), (5, 8), (10, u32::MAX)]);

        let (ranges, n) = super::close_ranges(3, libc::c_int::MAX, -1);
        let last = u32::try_from(libc::c_int::MAX - 1).expect("last");
        assert_eq!(&ranges[..n], &[(3, last)]);
    }

    #[test]
    fn snapshot_lists_an_fd_at_65536() {
        const HIGH: libc::c_int = 65536;
        struct Restore(Option<libc::rlimit>);
        impl Drop for Restore {
            fn drop(&mut self) {
                if let Some(prev) = self.0 {
                    unsafe {
                        libc::setrlimit(libc::RLIMIT_NOFILE, &prev);
                    }
                }
            }
        }
        struct Close(Option<libc::c_int>);
        impl Drop for Close {
            fn drop(&mut self) {
                if let Some(fd) = self.0 {
                    unsafe {
                        libc::close(fd);
                    }
                }
            }
        }
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
            0
        );
        let need = libc::rlim_t::try_from(HIGH).expect("fd") + 1;
        let mut restore = Restore(None);
        if limit.rlim_cur < need {
            if limit.rlim_max < need {
                return;
            }
            let prev = limit;
            limit.rlim_cur = need;
            assert_eq!(
                unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) },
                0,
                "setrlimit"
            );
            restore.0 = Some(prev);
        }
        let low = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY) };
        assert!(low >= 0, "open");
        let duped = unsafe { libc::dup2(low, HIGH) };
        // GitHub's macOS runners report a soft limit that includes this
        // fd, then `dup2` returns EBADF (`kern.maxfilesperproc` is lower).
        if duped != HIGH {
            let err = std::io::Error::last_os_error().raw_os_error();
            unsafe { libc::close(low) };
            if matches!(
                err,
                Some(libc::EBADF) | Some(libc::EMFILE) | Some(libc::EINVAL)
            ) {
                return;
            }
            panic!("dup2 errno={err:?}");
        }
        unsafe { libc::close(low) };
        let _held = Close(Some(HIGH));
        let mut saw = false;
        assert!(
            super::walk_open_fds(|fd| {
                if fd == HIGH {
                    saw = true;
                }
            }),
            "open-fd list"
        );
        assert!(saw, "fd {HIGH} missing from the open-fd list");
        let _ = restore;
    }

    /// A full `proc_pidinfo` buffer used to stop the walk at 1024 and
    /// then refuse an unlimited soft limit. The directory walk has no
    /// such cap.
    #[test]
    fn open_fd_walk_passes_1024_descriptors() {
        const EXTRA: usize = 1100;
        struct Restore(Option<libc::rlimit>);
        impl Drop for Restore {
            fn drop(&mut self) {
                if let Some(prev) = self.0 {
                    unsafe {
                        libc::setrlimit(libc::RLIMIT_NOFILE, &prev);
                    }
                }
            }
        }
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
            0
        );
        let need = limit.rlim_cur.saturating_add(EXTRA as libc::rlim_t);
        let mut restore = Restore(None);
        if limit.rlim_cur < need {
            if limit.rlim_max < need {
                return;
            }
            let prev = limit;
            limit.rlim_cur = need;
            assert_eq!(
                unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) },
                0,
                "setrlimit"
            );
            restore.0 = Some(prev);
        }
        let mut opened = Vec::with_capacity(EXTRA);
        for _ in 0..EXTRA {
            let fd = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY) };
            assert!(fd >= 0, "open");
            opened.push(fd);
        }
        let mut n = 0usize;
        let ok = super::walk_open_fds(|_| n += 1);
        for fd in opened {
            unsafe { libc::close(fd) };
        }
        let _ = restore;
        assert!(ok, "open-fd list");
        assert!(
            n >= EXTRA,
            "walk saw {n} fds above stdio, wanted at least {EXTRA}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn command_is_stopped_sees_sigstop() {
        let child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .expect("sleep");
        let pid = child.id() as libc::pid_t;
        struct Reap(std::process::Child);
        impl Drop for Reap {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let reap = Reap(child);
        assert_eq!(unsafe { libc::kill(pid, libc::SIGSTOP) }, 0, "SIGSTOP");
        let start = std::time::Instant::now();
        let mut status = 0;
        let mut waited = 0;
        while start.elapsed() < std::time::Duration::from_secs(2) {
            waited = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG | libc::WUNTRACED) };
            if waited == pid {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(waited, pid, "sleep did not stop");
        assert!(libc::WIFSTOPPED(status), "status {status}");
        assert!(super::command_is_stopped(pid));
        let info = super::bsdinfo(pid).expect("bsdinfo");
        assert!(
            !super::preexec_stop_needs_continue(&info),
            "stopped /bin/sleep has already exec'd"
        );
        drop(reap);
    }

    /// A `SIGCONT` sent before `raise(SIGSTOP)` is discarded. The stop
    /// then sticks, `Command::spawn` blocks on the exec pipe, and
    /// `--timeout` never starts. The flag is on this thread only.
    #[cfg(target_os = "macos")]
    #[test]
    fn missed_preexec_stop_is_continued() {
        if !crate::kernel_supported() {
            return;
        }
        let _miss = super::arm_missed_stop();
        let dir = tempfile::tempdir().expect("temp");
        let policy = crate::process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
            .expect("policy");
        let mut cmd = std::process::Command::new("/bin/echo");
        cmd.arg("ok");
        cmd.stdout(std::process::Stdio::null());
        cmd.stderr(std::process::Stdio::null());
        let err = policy.run_child(cmd).expect_err("skipped stop watch");
        assert!(matches!(err, crate::KernelError::Descendants), "{err}");
    }

    /// A pre-exec stop that never becomes `SSTOP` used to block
    /// `Command::spawn` on the exec pipe. `--timeout` never started.
    /// The reaper kills that process so spawn returns.
    #[cfg(target_os = "macos")]
    #[test]
    fn stalled_preexec_stop_does_not_block_spawn() {
        if !crate::kernel_supported() {
            return;
        }
        let _stall = super::arm_stalled_stop();
        let dir = tempfile::tempdir().expect("temp");
        let policy = crate::process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
            .expect("policy");
        let mut cmd = std::process::Command::new("/bin/echo");
        cmd.arg("ran");
        cmd.stdout(std::process::Stdio::null());
        cmd.stderr(std::process::Stdio::null());
        let started = std::time::Instant::now();
        let outcome = policy.run_child(cmd);
        let elapsed = started.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(8),
            "pre-exec stall blocked spawn for {elapsed:?}: {outcome:?}"
        );
        match outcome {
            Ok((_, status)) => {
                assert!(!status.success(), "stalled command ran: {status}");
            }
            Err(crate::KernelError::Descendants) | Err(crate::KernelError::Timeout) => {}
            Err(err) => panic!("stalled pre-exec returned {err}"),
        }
    }

    /// The handshake byte was written, then pre-exec stalled. That is
    /// the Seatbelt or nono window. `--timeout` still ends the run.
    #[cfg(target_os = "macos")]
    #[test]
    fn preexec_after_handshake_times_out() {
        if !crate::kernel_supported() {
            return;
        }
        let _stall = super::arm_stall_after_handshake();
        let dir = tempfile::tempdir().expect("temp");
        let marker = dir.path().join("ran");
        let policy = crate::process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
            .expect("policy");
        let mut cmd = std::process::Command::new("/usr/bin/touch");
        cmd.arg(&marker);
        cmd.stdout(std::process::Stdio::null());
        cmd.stderr(std::process::Stdio::null());
        let started = std::time::Instant::now();
        let err = policy
            .run_child_timeout(cmd, std::time::Duration::from_secs(1))
            .expect_err("pre-exec past the handshake");
        let elapsed = started.elapsed();
        assert!(
            matches!(err, crate::KernelError::Timeout),
            "{err} after {elapsed:?}"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(6),
            "timeout did not cover post-handshake pre-exec: {elapsed:?}"
        );
        assert!(!marker.exists(), "command reached exec: {err}");
    }

    /// Seatbelt on a slow runner can take longer than 1 second. That
    /// window must not consume the caller timeout. The hold sleeps 2
    /// seconds after the apply byte, then the command runs.
    #[cfg(target_os = "macos")]
    #[test]
    fn slow_apply_is_not_cut_by_one_second_timeout() {
        if !crate::kernel_supported() {
            return;
        }
        let _hold = super::arm_hold_apply();
        let dir = tempfile::tempdir().expect("temp");
        let marker = dir.path().join("ran");
        let policy = crate::process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
            .expect("policy");
        let mut cmd = std::process::Command::new("/usr/bin/touch");
        cmd.arg(&marker);
        cmd.stdout(std::process::Stdio::null());
        cmd.stderr(std::process::Stdio::null());
        let started = std::time::Instant::now();
        let outcome = policy
            .run_child_timeout(cmd, std::time::Duration::from_secs(1))
            .expect("apply longer than the timeout");
        let elapsed = started.elapsed();
        assert!(outcome.1.success(), "command did not run: {outcome:?}");
        assert!(marker.exists(), "command did not reach exec");
        assert!(
            elapsed >= std::time::Duration::from_millis(1500),
            "hold did not run: {elapsed:?}"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(8),
            "apply window ran away: {elapsed:?}"
        );
    }

    /// `--timeout` covers the pre-exec stop. A stall must be exit 124,
    /// not a spawn that waits with no deadline.
    #[cfg(target_os = "macos")]
    #[test]
    fn stalled_preexec_stop_times_out() {
        if !crate::kernel_supported() {
            return;
        }
        let _stall = super::arm_stalled_stop();
        let dir = tempfile::tempdir().expect("temp");
        let policy = crate::process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
            .expect("policy");
        let mut cmd = std::process::Command::new("/bin/echo");
        cmd.arg("ok");
        cmd.stdout(std::process::Stdio::null());
        cmd.stderr(std::process::Stdio::null());
        let started = std::time::Instant::now();
        let err = policy
            .run_child_timeout(cmd, std::time::Duration::from_secs(1))
            .expect_err("stalled pre-exec");
        let elapsed = started.elapsed();
        assert!(
            matches!(err, crate::KernelError::Timeout),
            "{err} after {elapsed:?}"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(6),
            "timeout did not cover pre-exec: {elapsed:?}"
        );
    }

    /// A timeout longer than the no-timeout stop cap must wait for the
    /// timeout. Killing at the cap used to report descendants.
    #[cfg(target_os = "macos")]
    #[test]
    fn stalled_preexec_respects_timeout_longer_than_stop_cap() {
        if !crate::kernel_supported() {
            return;
        }
        let _stall = super::arm_stalled_stop();
        let dir = tempfile::tempdir().expect("temp");
        let policy = crate::process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
            .expect("policy");
        let mut cmd = std::process::Command::new("/bin/echo");
        cmd.arg("ok");
        cmd.stdout(std::process::Stdio::null());
        cmd.stderr(std::process::Stdio::null());
        let started = std::time::Instant::now();
        let err = policy
            .run_child_timeout(cmd, std::time::Duration::from_secs(3))
            .expect_err("stalled pre-exec");
        let elapsed = started.elapsed();
        assert!(
            matches!(err, crate::KernelError::Timeout),
            "{err} after {elapsed:?}"
        );
        assert!(
            elapsed >= std::time::Duration::from_secs(2),
            "stopped at the internal cap instead of the timeout: {elapsed:?}"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(8),
            "timeout did not cover pre-exec: {elapsed:?}"
        );
    }

    /// The command sleeps, then stops. The timeout must kill that
    /// sleep. Waiting for the late stop would continue it.
    #[cfg(target_os = "macos")]
    #[test]
    fn late_preexec_stop_does_not_outrun_timeout() {
        if !crate::kernel_supported() {
            return;
        }
        let _delay = super::arm_delay_stop();
        let dir = tempfile::tempdir().expect("temp");
        let policy = crate::process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
            .expect("policy");
        let mut cmd = std::process::Command::new("/bin/echo");
        cmd.arg("late");
        cmd.stdout(std::process::Stdio::null());
        cmd.stderr(std::process::Stdio::null());
        let started = std::time::Instant::now();
        let err = policy
            .run_child_timeout(cmd, std::time::Duration::from_secs(1))
            .expect_err("late pre-exec stop");
        let elapsed = started.elapsed();
        assert!(
            matches!(err, crate::KernelError::Timeout),
            "{err} after {elapsed:?}"
        );
        assert!(
            elapsed < std::time::Duration::from_millis(1800),
            "waited for the late stop: {elapsed:?}"
        );
    }

    /// `waitpid` returns 0 while `proc_pidinfo` already shows the
    /// pre-exec stop. The command must finish without the stop bound.
    #[cfg(target_os = "macos")]
    #[test]
    fn hidden_waitpid_preexec_stop_finishes() {
        if !crate::kernel_supported() {
            return;
        }
        let _hide = super::arm_hide_stopped_wait();
        let dir = tempfile::tempdir().expect("temp");
        let policy = crate::process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
            .expect("policy");
        let mut cmd = std::process::Command::new("/bin/echo");
        cmd.arg("ok");
        cmd.stdout(std::process::Stdio::null());
        cmd.stderr(std::process::Stdio::null());
        let started = std::time::Instant::now();
        let outcome = policy.run_child(cmd).expect("pre-exec continued");
        let elapsed = started.elapsed();
        assert!(outcome.1.success(), "command did not run: {outcome:?}");
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "visible pre-exec stop waited out the bound: {elapsed:?}"
        );
    }

    /// After exec, a stop of a command whose 16-byte name still matches
    /// the reaper must stay stopped. Nested `workpen` is that case.
    #[cfg(target_os = "macos")]
    #[test]
    fn post_exec_same_name_stop_stays_stopped() {
        if !crate::kernel_supported() {
            return;
        }
        let self_info = super::bsdinfo(unsafe { libc::getpid() }).expect("self bsdinfo");
        let comm = &self_info[48..64];
        let name_len = comm
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(comm.len());
        assert!(name_len > 0, "empty command name");
        let name = std::str::from_utf8(&comm[..name_len]).expect("command name");

        let dir = tempfile::tempdir().expect("temp");
        let src = dir.path().join("stop.c");
        let bin = dir.path().join(name);
        let pidfile = dir.path().join("pid");
        let marker = dir.path().join("continued");
        std::fs::write(
            &src,
            r#"
#include <signal.h>
#include <stdio.h>
#include <unistd.h>
int main(int argc, char **argv) {
    FILE *out;
    if (argc != 3) return 2;
    out = fopen(argv[1], "w");
    if (!out) return 3;
    fprintf(out, "%ld\n", (long)getpid());
    if (fclose(out) != 0) return 4;
    raise(SIGSTOP);
    out = fopen(argv[2], "w");
    if (!out) return 5;
    fputs("continued\n", out);
    fclose(out);
    return 0;
}
"#,
        )
        .expect("write helper");
        let compiled = std::process::Command::new("cc")
            .arg("-o")
            .arg(&bin)
            .arg(&src)
            .status()
            .expect("cc");
        assert!(compiled.success(), "cc {compiled}");

        let dir_path = dir.path().to_path_buf();
        let bin_path = bin.clone();
        let pid_path = pidfile.clone();
        let marker_path = marker.clone();
        let ran = std::thread::spawn(move || {
            let policy = crate::process_jail(&dir_path, std::iter::empty::<&std::path::Path>())
                .expect("policy");
            let mut cmd = std::process::Command::new(bin_path);
            cmd.arg(&pid_path);
            cmd.arg(&marker_path);
            cmd.stdout(std::process::Stdio::null());
            cmd.stderr(std::process::Stdio::null());
            policy.run_child(cmd)
        });

        let start = std::time::Instant::now();
        let mut cmd_pid = 0;
        while start.elapsed() < std::time::Duration::from_secs(3) {
            if let Ok(text) = std::fs::read_to_string(&pidfile)
                && let Ok(pid) = text.trim().parse::<i32>()
                && pid > 0
            {
                cmd_pid = pid;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        if cmd_pid == 0 {
            let outcome = ran.join().expect("run thread");
            panic!("command never exec'd: {outcome:?}");
        }

        let watch = std::time::Instant::now();
        let mut saw_stop = false;
        while watch.elapsed() < std::time::Duration::from_millis(800) {
            if marker.exists() {
                break;
            }
            if super::command_is_stopped(cmd_pid) {
                saw_stop = true;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let continued = marker.exists();
        if super::command_is_stopped(cmd_pid) {
            saw_stop = true;
        }
        let reaper = super::parent_pid(cmd_pid);
        unsafe {
            libc::kill(cmd_pid, libc::SIGKILL);
            if reaper > 1 {
                libc::kill(reaper, libc::SIGKILL);
            }
        }
        let outcome = ran.join().expect("run thread");
        assert!(!continued, "post-exec stop was continued: {outcome:?}");
        assert!(saw_stop, "post-exec stop was not visible: {outcome:?}");
    }

    #[cfg(target_os = "macos")]
    fn cc_bin(dir: &std::path::Path, name: &str, source: &str) -> Option<std::path::PathBuf> {
        let src = dir.join(format!("{name}.c"));
        let bin = dir.join(name);
        std::fs::write(&src, source).ok()?;
        let compiled = std::process::Command::new("cc")
            .arg("-O2")
            .arg("-o")
            .arg(&bin)
            .arg(&src)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .ok()?;
        compiled.success().then_some(bin)
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn expected_comm_matches_kernel_image() {
        let dir = tempfile::tempdir().expect("temp");
        let Some(bin) = cc_bin(
            dir.path(),
            "wpcommatch",
            "#include <unistd.h>\nint main(void) { for (;;) pause(); }\n",
        ) else {
            return;
        };
        let mut child = std::process::Command::new(&bin)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn");
        let pid = child.id() as libc::pid_t;
        let info = super::bsdinfo(pid);
        let _ = child.kill();
        let _ = child.wait();
        let info = info.expect("bsdinfo");
        let want = super::expected_comm_bytes(bin.as_os_str());
        assert!(
            super::same_comm(&info[48..64], &want),
            "kernel comm {:02x?} wanted {:02x?}",
            &info[48..64],
            &want
        );
        assert!(super::same_comm(b"wpcommatch\0garbage!", &want));
        // `pbi_comm` keeps 15 bytes plus NUL. A 16-byte file name must
        // still match the live kernel name, or the unsampled setsid
        // scan misses that session leader.
        for name in ["abcdefghijklmnop", "abcdefghijklmnopq"] {
            let Some(wide) = cc_bin(
                dir.path(),
                name,
                "#include <unistd.h>\nint main(void) { for (;;) pause(); }\n",
            ) else {
                return;
            };
            let mut wide_child = std::process::Command::new(&wide)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("spawn long name");
            let wide_pid = wide_child.id() as libc::pid_t;
            let wide_info = super::bsdinfo(wide_pid);
            let _ = wide_child.kill();
            let _ = wide_child.wait();
            let wide_info = wide_info.expect("bsdinfo");
            let wide_want = super::expected_comm_bytes(wide.as_os_str());
            assert!(
                super::same_comm(&wide_info[48..64], &wide_want),
                "kernel comm {:02x?} wanted {:02x?} for {name}",
                &wide_info[48..64],
                &wide_want
            );
        }
        let long = super::expected_comm_bytes(std::ffi::OsStr::new("abcdefghijklmnopqrstuvwxyz"));
        assert_eq!(&long[..], b"abcdefghijklmno\0");
    }

    #[test]
    fn expected_comm_stores_fifteen_bytes_and_a_nul() {
        let long = super::expected_comm_bytes(std::ffi::OsStr::new("abcdefghijklmnopqrstuvwxyz"));
        assert_eq!(&long[..], b"abcdefghijklmno\0");
    }

    /// No post-exec name, and the command's child list stays empty.
    /// A `setsid` orphan must not come back as success. A command that
    /// does not fork must not come back as `Descendants`.
    #[cfg(target_os = "macos")]
    #[test]
    fn unsampled_name_reports_a_setsid_orphan_and_keeps_a_quiet_command() {
        if !crate::kernel_supported() {
            return;
        }
        let dir = tempfile::tempdir().expect("temp");
        let Some(quiet) = cc_bin(dir.path(), "wpquietcmd", "int main(void) { return 0; }\n") else {
            return;
        };
        let Some(racer) = cc_bin(
            dir.path(),
            "wpracer16",
            r#"
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
int main(int argc, char **argv) {
    pid_t pid;
    FILE *handle;
    int fd;
    if (argc < 2) return 2;
    pid = fork();
    if (pid < 0) return 1;
    if (pid == 0) {
        if (setsid() < 0) _exit(1);
        fd = open("/dev/null", O_RDWR);
        if (fd >= 0) {
            dup2(fd, 0);
            dup2(fd, 1);
            dup2(fd, 2);
            if (fd > 2) close(fd);
        }
        for (;;) pause();
    }
    handle = fopen(argv[1], "w");
    if (handle == 0) _exit(1);
    fprintf(handle, "%ld\n", (long)pid);
    fclose(handle);
    _exit(0);
}
"#,
        ) else {
            return;
        };

        let _guard = super::arm_unsampled_name();
        let policy = crate::process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
            .expect("policy");
        let mut quiet_cmd = std::process::Command::new(&quiet);
        quiet_cmd
            .current_dir(dir.path())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        policy
            .apply_pre_exec(&mut quiet_cmd)
            .expect("quiet pre_exec");
        let mut quiet_child = match quiet_cmd.spawn() {
            Ok(child) => child,
            Err(err) => {
                policy.discard_pre_exec();
                panic!("quiet spawn: {err}");
            }
        };
        let quiet_status = quiet_child.wait().expect("quiet wait");
        let quiet_finish = policy
            .finish_pre_exec(quiet_status, false)
            .expect("a command that does not fork is not a descendant miss");
        assert!(quiet_finish.success(), "{quiet_finish}");

        let pid_path = dir.path().join("child.pid");
        let mut race = std::process::Command::new(&racer);
        race.current_dir(dir.path())
            .arg(&pid_path)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        policy.apply_pre_exec(&mut race).expect("race pre_exec");
        let mut race_child = match race.spawn() {
            Ok(child) => child,
            Err(err) => {
                policy.discard_pre_exec();
                panic!("race spawn: {err}");
            }
        };
        let race_status = race_child.wait().expect("race wait");
        let recorded = std::fs::read_to_string(&pid_path).unwrap_or_default();
        let recorded = recorded.trim().to_string();
        let alive = !recorded.is_empty()
            && std::process::Command::new("/bin/kill")
                .args(["-0", &recorded])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|status| status.success());
        let finished = policy.finish_pre_exec(race_status, false);
        if !recorded.is_empty() {
            let _ = std::process::Command::new("/bin/kill")
                .args(["-9", &recorded])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
        assert!(
            alive,
            "hiding the command's children must leave pid {recorded} alive"
        );
        assert!(
            matches!(finished, Err(crate::KernelError::Descendants)),
            "an unreaped setsid child must be Descendants, got {finished:?}"
        );
    }

    /// Same missing name sample. The orphan did not call `setsid`, so
    /// it is not a session leader. It stays alive and is not
    /// `Descendants`.
    #[cfg(target_os = "macos")]
    #[test]
    fn unsampled_name_keeps_a_non_setsid_orphan() {
        if !crate::kernel_supported() {
            return;
        }
        let dir = tempfile::tempdir().expect("temp");
        let Some(plain) = cc_bin(
            dir.path(),
            "wpplain16",
            r#"
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
int main(int argc, char **argv) {
    pid_t pid;
    FILE *handle;
    int fd;
    if (argc < 2) return 2;
    pid = fork();
    if (pid < 0) return 1;
    if (pid == 0) {
        fd = open("/dev/null", O_RDWR);
        if (fd >= 0) {
            dup2(fd, 0);
            dup2(fd, 1);
            dup2(fd, 2);
            if (fd > 2) close(fd);
        }
        for (;;) pause();
    }
    handle = fopen(argv[1], "w");
    if (handle == 0) _exit(1);
    fprintf(handle, "%ld\n", (long)pid);
    fclose(handle);
    _exit(0);
}
"#,
        ) else {
            return;
        };

        let _guard = super::arm_unsampled_name();
        let policy = crate::process_jail(dir.path(), std::iter::empty::<&std::path::Path>())
            .expect("policy");
        let pid_path = dir.path().join("child.pid");
        let mut cmd = std::process::Command::new(&plain);
        cmd.current_dir(dir.path())
            .arg(&pid_path)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        policy.apply_pre_exec(&mut cmd).expect("pre_exec");
        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(err) => {
                policy.discard_pre_exec();
                panic!("spawn: {err}");
            }
        };
        let status = child.wait().expect("wait");
        let recorded = std::fs::read_to_string(&pid_path).unwrap_or_default();
        let recorded = recorded.trim().to_string();
        let recorded_pid = recorded.parse::<libc::pid_t>().unwrap_or(0);
        let alive = recorded_pid > 0
            && std::process::Command::new("/bin/kill")
                .args(["-0", &recorded])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|status| status.success());
        let leader = super::bsdinfo(recorded_pid).is_some_and(|info| {
            let flags = u32::from_ne_bytes(info[0..4].try_into().unwrap_or([0; 4]));
            flags & super::PROC_FLAG_SLEADER != 0
        });
        let finished = policy.finish_pre_exec(status, false);
        if recorded_pid > 0 {
            let _ = std::process::Command::new("/bin/kill")
                .args(["-9", &recorded])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
        assert!(
            alive,
            "the non-setsid orphan must still be alive, pid {recorded}"
        );
        assert!(!leader, "the fixture must not be a session leader");
        assert!(
            finished.is_ok(),
            "a live orphan that did not call setsid must not be Descendants, got {finished:?}"
        );
    }

    /// `fork` plus `wait` leaves no pid to watch. That must not fail the
    /// knote: the parent already reaped the child.
    #[cfg(target_os = "macos")]
    #[test]
    fn waited_pid_does_not_fail_the_fork_watch() {
        let mut status = 0;
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork");
        if pid == 0 {
            unsafe { libc::_exit(0) };
        }
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(waited, pid);
        let kq = unsafe { libc::kqueue() };
        assert!(kq >= 0, "kqueue");
        let armed = super::arm_knote_macos(kq, pid);
        unsafe { libc::close(kq) };
        assert!(
            armed,
            "a pid the parent already waited for must not fail the watch"
        );
    }

    /// A recorded `setsid` orphan is outside `killpg`. The report is
    /// clean only when that pid is already gone.
    #[cfg(target_os = "macos")]
    #[test]
    fn recorded_live_setsid_orphan_is_not_a_clean_report() {
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "pipe");
        let mid = unsafe { libc::fork() };
        assert!(mid >= 0, "fork");
        if mid == 0 {
            unsafe {
                libc::close(fds[0]);
                // The grandchild publishes its pid after setsid. A write
                // from here races that call, and the flag check fails.
                let grand = libc::fork();
                if grand == 0 {
                    if libc::setsid() < 0 {
                        libc::_exit(1);
                    }
                    let bytes = libc::getpid().to_ne_bytes();
                    let wrote = libc::write(fds[1], bytes.as_ptr().cast(), bytes.len());
                    if wrote != bytes.len() as isize {
                        libc::_exit(1);
                    }
                    loop {
                        libc::pause();
                    }
                }
                libc::close(fds[1]);
                libc::_exit(0);
            }
        }
        unsafe { libc::close(fds[1]) };
        let mut raw = [0u8; std::mem::size_of::<libc::pid_t>()];
        let n = unsafe { libc::read(fds[0], raw.as_mut_ptr().cast(), raw.len()) };
        unsafe { libc::close(fds[0]) };
        assert_eq!(n, raw.len() as isize, "child pid");
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(mid, &mut status, 0) }, mid);
        let pid = libc::pid_t::from_ne_bytes(raw);
        struct KillOnDrop(libc::pid_t);
        impl Drop for KillOnDrop {
            fn drop(&mut self) {
                if self.0 > 0 {
                    unsafe { libc::kill(self.0, libc::SIGKILL) };
                }
            }
        }
        let _kill = KillOnDrop(pid);
        let info = super::bsdinfo(pid).expect("orphan is visible");
        let flags = u32::from_ne_bytes(info[0..4].try_into().unwrap_or([0; 4]));
        assert_ne!(
            flags & super::PROC_FLAG_SLEADER,
            0,
            "fixture must be a session leader"
        );
        let ppid = libc::pid_t::from_ne_bytes(info[16..20].try_into().unwrap_or([0; 4]));
        assert_eq!(ppid, 1, "orphan must already belong to launchd");
        super::reset_tracking();
        unsafe {
            let ident = &mut *std::ptr::addr_of_mut!(super::IDENT);
            ident.comm.copy_from_slice(&info[48..64]);
            ident.uid = u32::from_ne_bytes(info[20..24].try_into().unwrap_or([0; 4]));
            ident.sec = u64::from_ne_bytes(info[120..128].try_into().unwrap_or([0; 8]));
            ident.usec = u64::from_ne_bytes(info[128..136].try_into().unwrap_or([0; 8]));
            ident.ready = 1;
        }
        assert!(super::remember(pid) == super::Remember::Stored);
        assert!(super::is_recorded(pid));
        // The fork note can arrive after this pid is recorded and
        // launchd has adopted it. Killing it at exit must not leave
        // the miss that scan set.
        super::on_fork(mid, -1, true);
        super::write_report(-1);
        let still = super::pid_alive(pid);
        let missed = super::missed();
        super::reset_tracking();
        assert!(
            !still,
            "a recorded setsid orphan must be gone before a clean report"
        );
        assert!(
            !missed,
            "a recorded setsid orphan that was reaped must not stick as a miss"
        );
    }
}
