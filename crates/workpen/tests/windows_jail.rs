//! Windows jail behavior. Feature `nono`. Other platforms compile an
//! empty harness. The AppContainer cache and `USERPROFILE` are
//! process-wide, so each test holds one lock.

#![cfg(all(windows, feature = "nono"))]

use std::fs;
use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tempfile::TempDir;
use workpen::{
    KernelError, process_jail, reexec_profile_creates, reset_windows_appcontainer_creates,
    shutdown_process_jail, windows_appcontainer_creates,
};

static LOCK: Mutex<()> = Mutex::new(());

fn with_jail_lock(body: impl FnOnce()) {
    let _guard = LOCK.lock().unwrap_or_else(|err| err.into_inner());
    let prev = std::env::var_os("USERPROFILE");
    struct Restore(Option<std::ffi::OsString>);
    impl Drop for Restore {
        fn drop(&mut self) {
            shutdown_process_jail();
            reset_windows_appcontainer_creates();
            match &self.0 {
                Some(value) => unsafe { std::env::set_var("USERPROFILE", value) },
                None => unsafe { std::env::remove_var("USERPROFILE") },
            }
        }
    }
    let _restore = Restore(prev);
    shutdown_process_jail();
    reset_windows_appcontainer_creates();
    body();
}

fn token_jail(
    workspace: impl AsRef<Path>,
    extra: impl IntoIterator<Item = impl AsRef<Path>>,
) -> Result<workpen::KernelPolicy, KernelError> {
    process_jail(workspace, extra)
        .map(|policy| policy.with_windows_backend(workpen::WindowsBackend::Token))
}

fn cmd() -> PathBuf {
    std::env::var_os("COMSPEC")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\cmd.exe"))
}

fn com(build: impl FnOnce(&mut Command)) -> Command {
    let mut command = Command::new(cmd());
    build(&mut command);
    command
}

fn git_cmd() -> Option<PathBuf> {
    let mut candidates = vec![PathBuf::from(r"C:\Program Files\Git\cmd\git.exe")];
    if let Some(root) = std::env::var_os("ProgramFiles") {
        candidates.push(PathBuf::from(root).join(r"Git\cmd\git.exe"));
    }
    candidates.into_iter().find(|path| path.is_file())
}

fn git_cat() -> Option<PathBuf> {
    let mut candidates = vec![PathBuf::from(r"C:\Program Files\Git\usr\bin\cat.exe")];
    if let Some(root) = std::env::var_os("ProgramFiles") {
        candidates.push(PathBuf::from(root).join(r"Git\usr\bin\cat.exe"));
    }
    if let Some(root) = std::env::var_os("ProgramFiles(x86)") {
        candidates.push(PathBuf::from(root).join(r"Git\usr\bin\cat.exe"));
    }
    candidates.into_iter().find(|path| path.is_file())
}

/// Read `path` without putting it on argv. Argv dest-deny would
/// refuse `.env` and `.ssh` before the ACL jail runs.
fn type_hidden(path: &Path) -> Command {
    com(|command| {
        command
            .env("WP_READ", path)
            .args(["/C", "type \"%WP_READ%\""]);
    })
}

fn rustc_for_host_child() -> Command {
    let mut cmd = Command::new("rustc");
    if let Ok(target) = std::env::var("WORKPEN_MXC_RUSTC_TARGET") {
        if !target.is_empty() {
            cmd.arg("--target").arg(target);
        }
    }
    cmd
}

fn output_text(output: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn windows_jail_captured_stdout_still_returns_text() {
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        for blocked in [false, true] {
            let policy = token_jail(ws.path(), std::iter::empty::<&Path>())
                .expect("jail")
                .with_network(blocked);
            let (applied, output) = policy
                .run_child_output(com(|command| {
                    command.args(["/C", "echo hi"]);
                }))
                .unwrap_or_else(|err| panic!("blocked={blocked}: {err}"));
            assert!(
                output.status.success(),
                "blocked={blocked} echo failed ({applied:?}): {}",
                output_text(&output)
            );
            assert!(
                output.stdout.windows(2).any(|chunk| chunk == b"hi"),
                "blocked={blocked} stdout must contain hi: {}",
                output_text(&output)
            );
        }
    });
}

fn recorded_pids_have_exited() {
    let Some(path) = std::env::var_os("WORKPEN_TEST_JOB_PID") else {
        panic!("WORKPEN_TEST_JOB_PID was not set");
    };
    let text = std::fs::read_to_string(&path).unwrap_or_else(|err| panic!("{err}"));
    let mut saw = false;
    for line in text.lines() {
        let pid: u32 = line.trim().parse().unwrap_or_else(|_| panic!("pid {line}"));
        saw = true;
        unsafe {
            let handle = OpenProcess(0x1000, 0, pid);
            if handle.is_null() {
                continue;
            }
            let mut code = 0u32;
            let ok = GetExitCodeProcess(handle, &mut code);
            CloseHandle(handle);
            assert_ne!(ok, 0, "GetExitCodeProcess {pid}");
            assert_ne!(code, 259, "pid {pid} is still active");
        }
    }
    assert!(saw, "no child pid was recorded");
}

/// `TerminateProcess` plus a pipe join already reaps the pid. The exit
/// line is written only after `ContinueDebugEvent` on that exit event.
fn recorded_pids_were_continued() {
    let Some(pid_path) = std::env::var_os("WORKPEN_TEST_JOB_PID") else {
        panic!("WORKPEN_TEST_JOB_PID was not set");
    };
    let Some(exit_path) = std::env::var_os("WORKPEN_TEST_DEBUG_EXIT") else {
        panic!("WORKPEN_TEST_DEBUG_EXIT was not set");
    };
    let pids = std::fs::read_to_string(&pid_path).unwrap_or_else(|err| panic!("{err}"));
    let exits = std::fs::read_to_string(&exit_path).unwrap_or_else(|err| panic!("{err}"));
    let mut saw = 0u32;
    for line in pids.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let pid: u32 = trimmed.parse().unwrap_or_else(|_| panic!("pid {line}"));
        let expected = format!("exit {pid}");
        assert!(
            exits.lines().any(|row| row.trim() == expected),
            "exit debug event for pid {pid} was not continued\n{exits}"
        );
        saw += 1;
    }
    assert_eq!(saw, 3, "three spawns must record three pids:\n{pids}");
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut u8;
    fn GetExitCodeProcess(process: *mut u8, code: *mut u32) -> i32;
    fn CloseHandle(handle: *mut u8) -> i32;
}

fn forced_failure_body(needle: &str) {
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        let policy = token_jail(ws.path(), std::iter::empty::<&Path>()).expect("jail");
        let short = Duration::from_secs(2);
        for (label, result) in [
            (
                "collect",
                policy
                    .run_child_timeout_output(
                        com(|command| {
                            command.args(["/C", "echo hi"]);
                        }),
                        short,
                    )
                    .map(|_| ()),
            ),
            (
                "forward",
                policy
                    .run_child_timeout_forward(
                        com(|command| {
                            command.args(["/C", "echo hi"]);
                        }),
                        short,
                    )
                    .map(|_| ()),
            ),
            (
                "inherit",
                policy
                    .run_child(com(|command| {
                        command.args(["/C", "echo hi"]);
                    }))
                    .map(|_| ()),
            ),
        ] {
            match result {
                Err(err) => assert!(err.to_string().contains(needle), "{label}: {err}"),
                Ok(()) => panic!("{label} returned Ok"),
            }
        }
        recorded_pids_have_exited();
        recorded_pids_were_continued();
    });
}

fn spawn_forced_failure(test_name: &str, flag: &str) {
    let exe = std::env::current_exe().expect("test exe");
    let pid_file = std::env::temp_dir().join(format!(
        "workpen-job-pid-{}-{test_name}",
        std::process::id()
    ));
    let exit_file = std::env::temp_dir().join(format!(
        "workpen-debug-exit-{}-{test_name}",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&pid_file);
    std::fs::write(&exit_file, b"").expect("debug exit log");
    let mut child = Command::new(&exe);
    child.env(flag, "1");
    child.env("WORKPEN_TEST_JOB_PID", &pid_file);
    child.env("WORKPEN_TEST_DEBUG_EXIT", &exit_file);
    child.args([test_name, "--exact", "--test-threads=1", "--nocapture"]);
    let mut child = child.spawn().expect("spawn helper");
    let started = Instant::now();
    let limit = Duration::from_secs(20);
    let status = loop {
        if started.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{test_name} did not return within {}s", limit.as_secs());
        }
        if let Some(status) = child.try_wait().expect("try_wait") {
            break status;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let _ = std::fs::remove_file(&pid_file);
    let _ = std::fs::remove_file(&exit_file);
    assert!(status.success(), "{test_name} helper exited {status}");
}

/// Token-jail setup failure after `CreateProcess` returns. Captured and
/// forwarded stdout must not sit in `ReadFile`. The exit debug event
/// must be continued, or the helper fails.
#[test]
fn windows_jail_setup_failure_returns() {
    if std::env::var_os("WORKPEN_TEST_FAIL_JOB_ASSIGN").is_some() {
        forced_failure_body("AssignProcessToJobObject");
        return;
    }
    spawn_forced_failure(
        "windows_jail_setup_failure_returns",
        "WORKPEN_TEST_FAIL_JOB_ASSIGN",
    );
}

/// `WaitForDebugEvent` failed after the child was resumed. The exit
/// debug event must be continued before the pipe readers are joined.
#[test]
fn windows_jail_debug_wait_failure_returns() {
    if std::env::var_os("WORKPEN_TEST_FAIL_DEBUG_WAIT").is_some() {
        forced_failure_body("WaitForDebugEvent");
        return;
    }
    spawn_forced_failure(
        "windows_jail_debug_wait_failure_returns",
        "WORKPEN_TEST_FAIL_DEBUG_WAIT",
    );
}

/// A breakpoint is still the current debug event. Continuing it has to
/// happen before the pipe readers are joined.
#[test]
fn windows_jail_held_break_returns() {
    if std::env::var_os("WORKPEN_TEST_FAIL_HELD_BREAK").is_some() {
        forced_failure_body("held breakpoint");
        return;
    }
    spawn_forced_failure(
        "windows_jail_held_break_returns",
        "WORKPEN_TEST_FAIL_HELD_BREAK",
    );
}

#[test]
fn windows_jail_runs_git_usr_bin_cat() {
    with_jail_lock(|| {
        let Some(cat) = git_cat() else {
            eprintln!("skip: Git for Windows is not installed");
            return;
        };
        let ws = TempDir::new().expect("workspace");
        fs::write(ws.path().join("hello.txt"), b"hello-from-git\n").expect("hello");
        let policy = token_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_network(false);
        let (applied, output) = policy
            .run_child_output({
                let mut command = Command::new(&cat);
                command.arg(ws.path().join("hello.txt"));
                command
            })
            .unwrap_or_else(|err| panic!("{err}"));
        assert!(
            output.status.success(),
            "git cat must exit 0 ({applied:?}): {}",
            output_text(&output)
        );
        assert!(
            output
                .stdout
                .windows(b"hello-from-git".len())
                .any(|c| c == b"hello-from-git"),
            "git cat stdout: {}",
            output_text(&output)
        );
        let outside = TempDir::new().expect("outside");
        let marker = outside.path().join("nope.txt");
        let script = format!("echo x 1>{}", marker.display());
        let _ = policy.run_child(com(|command| {
            command.args(["/C", &script]);
        }));
        assert!(
            !marker.exists(),
            "git jail must not write outside the grant"
        );
    });
}

#[test]
fn windows_workspace_jail_denies_profile_secret_dirs() {
    with_jail_lock(|| {
        let profile = TempDir::new().expect("profile");
        unsafe { std::env::set_var("USERPROFILE", profile.path()) };
        let names = [".ssh", ".aws", ".gnupg", ".azure", r".config\gh", ".docker"];
        let mut secrets = Vec::new();
        for name in names {
            let dir = profile.path().join(name);
            fs::create_dir_all(&dir).expect("secret dir");
            let file = dir.join("secret.txt");
            fs::write(&file, b"secret-bytes").expect("secret");
            secrets.push(file);
        }
        // `.kube` is on the deny list and is absent. Prepare must skip it.
        assert!(!profile.path().join(".kube").exists());
        let ws = TempDir::new().expect("workspace");
        fs::write(ws.path().join("note.txt"), b"workspace-ok").expect("note");
        let policy = token_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_network(false);
        let (_applied, output) = policy
            .run_child_output(com(|command| {
                command.current_dir(ws.path()).args(["/C", "type note.txt"]);
            }))
            .expect("read workspace");
        assert!(
            output.status.success(),
            "workspace read: {}",
            output_text(&output)
        );
        assert!(
            output
                .stdout
                .windows(b"workspace-ok".len())
                .any(|c| c == b"workspace-ok")
        );
        for secret in &secrets {
            let (_applied, output) = policy
                .run_child_output(type_hidden(secret))
                .unwrap_or_else(|err| panic!("spawn type {}: {err}", secret.display()));
            assert!(
                !output.status.success(),
                "child must not read {}: {}",
                secret.display(),
                output_text(&output)
            );
            assert!(
                !output
                    .stdout
                    .windows(b"secret-bytes".len())
                    .any(|c| c == b"secret-bytes"),
                "secret bytes leaked from {}",
                secret.display()
            );
        }
        let outside = TempDir::new().expect("outside");
        let marker = outside.path().join("nope.txt");
        let script = format!("echo x 1>{}", marker.display());
        let _ = policy.run_child(com(|command| {
            command.args(["/C", &script]);
        }));
        assert!(!marker.exists(), "write outside the grant must fail");
        for secret in &secrets {
            let body = fs::read(secret)
                .unwrap_or_else(|err| panic!("parent read {}: {err}", secret.display()));
            assert_eq!(
                body,
                b"secret-bytes",
                "parent must still read {}",
                secret.display()
            );
        }
        let sleeper = compile_sleeper(ws.path());
        let err = policy
            .run_child_timeout(Command::new(&sleeper), Duration::from_secs(1))
            .expect_err("timeout");
        assert!(
            matches!(err, workpen::KernelError::Timeout),
            "kill must be Timeout, got {err}"
        );
        for secret in &secrets {
            assert_eq!(
                fs::read(secret).expect("parent read after kill"),
                b"secret-bytes",
                "ACE must be restored after the child is killed"
            );
        }
    });
}

#[test]
fn windows_jail_restores_dest_deny_ace() {
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        let env = ws.path().join(".env");
        fs::write(&env, b"dest-deny-bytes").expect("env");
        let policy = token_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_network(false);
        let (_applied, output) = policy
            .run_child_output(type_hidden(&env))
            .expect("type .env");
        assert!(
            !output.status.success(),
            "child must not read dest-deny .env: {}",
            output_text(&output)
        );
        assert!(
            !output
                .stdout
                .windows(b"dest-deny-bytes".len())
                .any(|chunk| chunk == b"dest-deny-bytes"),
            "dest-deny bytes leaked: {}",
            output_text(&output)
        );
        assert_eq!(
            fs::read(&env).expect("parent read after child"),
            b"dest-deny-bytes",
            "dest-deny ACE must be restored after the child exits"
        );
    });
}

#[test]
fn windows_network_jail_outbound_connect_fails() {
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        let listener = TcpListener::bind("127.0.0.1:0").expect("listen");
        let port = listener.local_addr().expect("addr").port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_thread = Arc::clone(&accepted);
        std::thread::spawn(move || {
            for _ in 0..8 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                accepted_thread.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 8];
                let _ = stream.read(&mut buf);
            }
        });
        TcpStream::connect(("127.0.0.1", port)).expect("parent connects");
        let start = Instant::now();
        while accepted.load(Ordering::SeqCst) < 1 && start.elapsed() < Duration::from_secs(2) {
            std::thread::yield_now();
        }
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "the listener must accept the parent before the jailed connect"
        );
        let connector = compile_blocked_connector(ws.path(), port);
        let policy = token_jail(ws.path(), std::iter::empty::<&Path>()).expect("jail");
        for _ in 0..2 {
            let (applied, output) = policy
                .run_child_output(Command::new(&connector))
                .expect("spawn blocked connect");
            assert!(
                !output.status.success(),
                "outbound connect must fail ({applied:?}): {}",
                output_text(&output)
            );
            assert!(
                output_text(&output).contains("connect-fail"),
                "expected connect-fail, not a skip path ({applied:?}): {}",
                output_text(&output)
            );
        }
        assert_eq!(
            windows_appcontainer_creates(),
            1,
            "two blocked connects must share one profile"
        );
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "a jailed connect must not reach the listener"
        );
    });
}

fn mxc_jail_available() -> bool {
    if workpen::default_windows_backend() == workpen::WindowsBackend::Mxc {
        return true;
    }
    // windows-latest is Windows Server and has no PSEC API, so the
    // workspace Test job skips. The Windows 11 job sets this variable
    // and must start a container.
    if std::env::var_os("WORKPEN_MXC_CI").is_some() {
        panic!("WORKPEN_MXC_CI is set but the process container probe did not select Mxc");
    }
    false
}

fn user_local_python() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        let programs = PathBuf::from(local).join("Programs").join("Python");
        let pinned = programs.join("python.exe");
        if pinned.is_file() {
            candidates.push(pinned);
        }
        if let Ok(entries) = fs::read_dir(&programs) {
            for entry in entries.flatten() {
                let exe = entry.path().join("python.exe");
                if exe.is_file() {
                    candidates.push(exe);
                }
            }
        }
    }
    if let Ok(output) = Command::new("where.exe").arg("python").output()
        && output.status.success()
    {
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let path = PathBuf::from(line.trim());
            if path.is_file() {
                candidates.push(path);
            }
        }
    }
    candidates.into_iter().find(|path| {
        let text = path
            .to_string_lossy()
            .replace('/', "\\")
            .to_ascii_lowercase();
        !text.contains(r"\program files")
            && !text.contains(r"\windows\")
            && !text.contains(r"\windowsapps\")
    })
}

fn node_for_mxc_check() -> Option<PathBuf> {
    let absent = || {
        if std::env::var_os("WORKPEN_MXC_CI").is_some() {
            panic!("node.exe is required for windows_mxc_node_check_exits_zero");
        }
    };
    match Command::new("where.exe").arg("node").output() {
        Ok(output) if output.status.success() => {
            let text = String::from_utf8_lossy(&output.stdout);
            let path = text.lines().next().unwrap_or("").trim();
            if path.is_empty() {
                absent();
                return None;
            }
            Some(PathBuf::from(path))
        }
        _ => {
            absent();
            None
        }
    }
}

#[test]
fn windows_token_user_python_timeout_returns() {
    let Some(python) = user_local_python() else {
        return;
    };
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        let before = file_dacl(&python);
        let sibling = python.parent().map(|dir| dir.join("python311.dll"));
        let before_sib = sibling
            .as_ref()
            .and_then(|path| path.is_file().then(|| file_dacl(path)));
        let policy = token_jail(ws.path(), std::iter::empty::<&Path>()).expect("jail");
        let prefix_granted = python.parent().is_some_and(|prefix| {
            policy.grants().iter().any(|grant| {
                matches!(
                    grant.access,
                    workpen::KernelAccess::Read | workpen::KernelAccess::ReadWrite
                ) && prefix.starts_with(&grant.path)
            })
        });
        let mut command = Command::new(&python);
        command
            .args(["-c", "print('PY_OK')"])
            .current_dir(ws.path());
        let started = Instant::now();
        let result = policy.run_child_timeout_output(command, Duration::from_secs(3));
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(60),
            "token wrap ignored --timeout while granting {}: {elapsed:?} ({result:?})",
            python.display()
        );
        match result {
            Ok((_, output, timed_out)) => {
                if prefix_granted {
                    let text = output_text(&output);
                    assert!(
                        !timed_out && output.status.success() && text.contains("PY_OK"),
                        "token python must print PY_OK when the prefix is a read grant ({:?}): {text}",
                        output.status
                    );
                }
            }
            Err(KernelError::Timeout) => {
                assert!(
                    elapsed >= Duration::from_millis(2500),
                    "Timeout must come from the 3s clock, not a 32-ACE cap: {elapsed:?}"
                );
            }
            Err(err) => panic!("unexpected wrap error {err}"),
        }
        assert_eq!(
            file_dacl(&python),
            before,
            "token grant must restore ACLs on {}",
            python.display()
        );
        if let (Some(path), Some(before_sib)) = (sibling.as_ref(), before_sib.as_ref()) {
            assert_eq!(
                file_dacl(path),
                *before_sib,
                "token grant must restore sibling ACLs on {}",
                path.display()
            );
        }
    });
}

#[test]
fn windows_token_timeout_denies_a_non_import_sibling() {
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        let outside = TempDir::new().expect("outside");
        let program = outside.path().join("cmd.exe");
        fs::copy(r"C:\Windows\System32\cmd.exe", &program).expect("copy cmd");
        let sibling = outside.path().join("sibling.dll");
        let marker = b"WORKPEN755-SIBLING-MARKER";
        fs::write(&sibling, marker).expect("sibling");
        let image = fs::read(&program).expect("image");
        assert!(
            !image
                .split(|byte| *byte == 0)
                .any(|chunk| chunk == b"sibling.dll"),
            "sibling.dll is an import of this cmd.exe copy"
        );
        let policy = token_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_network(false);
        let mut command = Command::new(&program);
        command.args(["/d", "/c", "for /l %a in (1,1,100000000) do rem"]);
        let started = Instant::now();
        let (applied, output, timed_out) = policy
            .spawn_reexec_timeout_output(command, Duration::from_secs(8))
            .unwrap_or_else(|err| panic!("copy of cmd.exe must start: {err}"));
        assert!(
            timed_out,
            "grant must finish and the child must time out ({applied:?}): {}",
            output_text(&output)
        );
        assert!(
            started.elapsed() >= Duration::from_secs(2),
            "timeout returned before the child could be running: {:?}",
            started.elapsed()
        );
        let creates = reexec_profile_creates();
        let mut read = Command::new(r"C:\Windows\System32\cmd.exe");
        read.arg("/d").arg("/c").arg("type").arg(&sibling);
        let (_applied, output) = policy
            .spawn_reexec_output(read)
            .expect("second jail must start");
        assert_eq!(
            reexec_profile_creates(),
            creates,
            "the second prepare must reuse the package SID"
        );
        let text = output_text(&output);
        assert!(
            !output.status.success(),
            "System32 cmd read the sibling: {text}"
        );
        assert!(
            text.contains("Access is denied"),
            "expected win32 5 reading {}, got {text}",
            sibling.display()
        );
        assert!(
            !text.contains("WORKPEN755-SIBLING-MARKER"),
            "sibling bytes were readable: {text}"
        );
    });
}

#[test]
fn windows_mxc_user_python_prints_py_ok() {
    if !mxc_jail_available() {
        return;
    }
    let Some(python) = user_local_python() else {
        return;
    };
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        let policy = process_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(workpen::WindowsBackend::Mxc);
        let mut command = Command::new(&python);
        command
            .args(["-c", "print('PY_OK')"])
            .current_dir(ws.path());
        let started = Instant::now();
        let result = policy.run_child_timeout_output(command, Duration::from_secs(15));
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(20),
            "mxc python hung: {elapsed:?} ({result:?})"
        );
        let (_, output, timed_out) = result.unwrap_or_else(|err| {
            panic!(
                "user python must print PY_OK under mxc: {err} ({})",
                python.display()
            )
        });
        let text = output_text(&output);
        assert!(
            !timed_out && output.status.success() && text.contains("PY_OK"),
            "user python must print PY_OK under mxc ({:?}): {text}",
            output.status
        );
    });
}

#[test]
fn windows_mxc_open_network_reaches_loopback() {
    if !mxc_jail_available() {
        return;
    }
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        let listener = TcpListener::bind("127.0.0.1:0").expect("listen");
        let port = listener.local_addr().expect("addr").port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_thread = Arc::clone(&accepted);
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                accepted_thread.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 8];
                let _ = stream.read(&mut buf);
            }
        });
        let connector = compile_blocked_connector(ws.path(), port);
        let blocked = process_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(workpen::WindowsBackend::Mxc);
        let (applied, output, timed_out) = blocked
            .run_child_timeout_output(Command::new(&connector), Duration::from_secs(30))
            .expect("blocked mxc");
        assert!(!timed_out, "blocked container hit the deadline");
        assert!(
            !output.status.success(),
            "blocked container must not reach 127.0.0.1 ({applied:?}): {}",
            output_text(&output)
        );
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            0,
            "a blocked connect must not reach the listener"
        );
        let open = blocked.with_network(false);
        let (applied, output, timed_out) = open
            .run_child_timeout_output(Command::new(&connector), Duration::from_secs(30))
            .expect("open mxc");
        assert!(!timed_out, "open container hit the deadline");
        assert!(
            output.status.success(),
            "open container must reach 127.0.0.1 ({applied:?}, {:?}): {}",
            output.status,
            output_text(&output)
        );
        let start = Instant::now();
        while accepted.load(Ordering::SeqCst) < 1 && start.elapsed() < Duration::from_secs(2) {
            std::thread::yield_now();
        }
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "the listener must accept the open connect once"
        );
    });
}

#[test]
fn windows_mxc_native_image_seeds_bcrypt() {
    if !mxc_jail_available() {
        return;
    }
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        let helper = compile_bcrypt_seeder(ws.path());
        let policy = process_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(workpen::WindowsBackend::Mxc);
        let (applied, output) = policy
            .run_child_output(Command::new(&helper))
            .expect("bcrypt seed");
        let text = output_text(&output);
        assert!(
            output.status.success(),
            "BCryptGenRandom must return 0 ({applied:?}, {:?}): {text}",
            output.status
        );
        assert!(
            text.contains("device-env-clear"),
            "device handle names leaked or the helper did not report ({applied:?}): {text}"
        );
        assert!(
            !text.contains("WORKPEN_KSEC") && !text.contains("WORKPEN_CNG"),
            "device handle leaked into the image: {text}"
        );
    });
}

#[test]
fn windows_mxc_node_check_exits_zero() {
    if !mxc_jail_available() {
        return;
    }
    let Some(node) = node_for_mxc_check() else {
        return;
    };
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        fs::write(ws.path().join("hello.js"), "console.log(1)\n").expect("script");
        // The container can start an image inside the grant. A copy keeps
        // `node.exe` off the host install path.
        let node_in_grant = ws.path().join("node.exe");
        fs::copy(&node, &node_in_grant).expect("copy node");
        let policy = process_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(workpen::WindowsBackend::Mxc);
        let mut version = Command::new(&node_in_grant);
        version.arg("--version").current_dir(ws.path());
        let (applied, output) = policy.run_child_output(version).expect("node version");
        let text = output_text(&output);
        assert!(
            output.status.success(),
            "node --version must exit 0 ({applied:?}, {:?}): {text}",
            output.status
        );
        assert!(
            text.contains("v"),
            "node --version did not print a version ({applied:?}): {text}"
        );
        let mut check = Command::new(&node_in_grant);
        check.args(["--check", "hello.js"]).current_dir(ws.path());
        let (applied, output) = policy.run_child_output(check).expect("node check");
        let text = output_text(&output);
        assert!(
            output.status.success(),
            "node --check must exit 0 ({applied:?}): {text}"
        );
    });
}

fn compile_bcrypt_seeder(dir: &Path) -> PathBuf {
    let src = dir.join("bcrypt_seed.rs");
    let exe = dir.join("bcrypt_seed.exe");
    fs::write(
        &src,
        r#"fn main() {
    #[link(name = "bcrypt")]
    unsafe extern "system" {
        fn BCryptGenRandom(alg: *mut u8, buf: *mut u8, len: u32, flags: u32) -> i32;
    }
    let mut buf = [0u8; 16];
    let status = unsafe { BCryptGenRandom(std::ptr::null_mut(), buf.as_mut_ptr(), 16, 2) };
    if status != 0 {
        eprintln!("bcrypt {status:#x}");
        std::process::exit(1);
    }
    for (key, _) in std::env::vars() {
        if key.eq_ignore_ascii_case("WORKPEN_KSEC") || key.eq_ignore_ascii_case("WORKPEN_CNG") {
            eprintln!("{key}");
            std::process::exit(2);
        }
    }
    println!("device-env-clear");
}
"#,
    )
    .expect("src");
    let status = rustc_for_host_child()
        .arg("-o")
        .arg(&exe)
        .arg(&src)
        .status()
        .expect("rustc");
    assert!(status.success(), "rustc bcrypt_seed.exe");
    exe
}

#[test]
fn windows_reexec_blocked_network_refuses_a_public_connect() {
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        let public = compile_public_connector(ws.path());
        let blocked = token_jail(ws.path(), std::iter::empty::<&Path>()).expect("jail");
        let (applied, output) = blocked
            .spawn_reexec_output(Command::new(&public))
            .expect("blocked spawn");
        assert!(
            !output.status.success(),
            "public connect must fail ({applied:?}): {}",
            output_text(&output)
        );
        assert!(
            output_text(&output).contains("connect-fail"),
            "expected connect-fail ({applied:?}): {}",
            output_text(&output)
        );
        let listener = TcpListener::bind("127.0.0.1:0").expect("listen");
        let port = listener.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            let _ = listener.accept();
        });
        let open = blocked.with_network(false);
        let loopback = compile_blocked_connector(ws.path(), port);
        let (applied, output) = open
            .spawn_reexec_output(Command::new(&loopback))
            .expect("open spawn");
        assert!(
            output.status.success(),
            "open re-exec must reach 127.0.0.1 ({applied:?}): {}",
            output_text(&output)
        );
    });
}

fn compile_public_connector(dir: &Path) -> PathBuf {
    let src = dir.join("connect_public.rs");
    let exe = dir.join("connect_public.exe");
    fs::write(
        &src,
        r#"fn main() {
    match std::net::TcpStream::connect_timeout(
        &"1.1.1.1:443".parse().unwrap(),
        std::time::Duration::from_secs(3),
    ) {
        Ok(_) => {}
        Err(err) => {
            eprintln!("connect-fail {err}");
            std::process::exit(1);
        }
    }
}
"#,
    )
    .expect("src");
    let status = rustc_for_host_child()
        .arg("-o")
        .arg(&exe)
        .arg(&src)
        .status()
        .expect("rustc");
    assert!(status.success(), "rustc connect_public.exe");
    exe
}

fn compile_blocked_connector(dir: &Path, port: u16) -> PathBuf {
    let src = dir.join("connect_blocked.rs");
    let exe = dir.join("connect_blocked.exe");
    fs::write(
        &src,
        format!(
            r#"fn main() {{
    match std::net::TcpStream::connect_timeout(
        &"127.0.0.1:{port}".parse().unwrap(),
        std::time::Duration::from_secs(3),
    ) {{
        Ok(_) => {{}}
        Err(err) => {{
            eprintln!("connect-fail {{err}}");
            std::process::exit(1);
        }}
    }}
}}
"#
        ),
    )
    .expect("src");
    let status = rustc_for_host_child()
        .arg("-o")
        .arg(&exe)
        .arg(&src)
        .status()
        .expect("rustc");
    assert!(status.success(), "rustc connect_blocked.exe");
    exe
}

#[test]
fn windows_jail_job_close_kills_child() {
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        let sleeper = compile_sleeper(ws.path());
        for blocked in [false, true] {
            let policy = token_jail(ws.path(), std::iter::empty::<&Path>())
                .expect("jail")
                .with_network(blocked);
            let err = policy
                .run_child_timeout(Command::new(&sleeper), Duration::from_secs(1))
                .expect_err("timeout");
            assert!(
                matches!(err, workpen::KernelError::Timeout),
                "blocked={blocked} job close must kill the child, got {err}"
            );
        }
    });
}

fn compile_marker_sleeper(dir: &Path) -> PathBuf {
    let src = dir.join("marker_sleep.rs");
    let exe = dir.join("marker_sleep.exe");
    fs::write(
        &src,
        "fn main() {\n    let mut out = std::io::stdout();\n    let _ = std::io::Write::write_all(&mut out, b\"MARKER\\n\");\n    let _ = std::io::Write::flush(&mut out);\n    std::thread::sleep(std::time::Duration::from_secs(30));\n}\n",
    )
    .expect("marker src");
    let status = rustc_for_host_child()
        .arg("-o")
        .arg(&exe)
        .arg(&src)
        .status()
        .expect("rustc");
    assert!(status.success(), "rustc marker_sleep.exe");
    exe
}

fn compile_ready_sleeper(dir: &Path, seconds: u64) -> PathBuf {
    let src = dir.join("ready_sleep.rs");
    let exe = dir.join("ready_sleep.exe");
    fs::write(
        &src,
        format!(
            "fn main() {{\n    std::fs::write(\"ready.txt\", b\"HOLD\").unwrap();\n    std::thread::sleep(std::time::Duration::from_secs({seconds}));\n}}\n"
        ),
    )
    .expect("ready sleeper src");
    let status = rustc_for_host_child()
        .arg("-o")
        .arg(&exe)
        .arg(&src)
        .status()
        .expect("rustc");
    assert!(status.success(), "rustc ready_sleep.exe");
    exe
}

fn compile_sleeper(dir: &Path) -> PathBuf {
    let src = dir.join("sleep30.rs");
    let exe = dir.join("sleep30.exe");
    fs::write(
        &src,
        "fn main() { std::thread::sleep(std::time::Duration::from_secs(30)); }\n",
    )
    .expect("sleeper src");
    let status = rustc_for_host_child()
        .arg("-o")
        .arg(&exe)
        .arg(&src)
        .status()
        .expect("rustc");
    assert!(status.success(), "rustc sleep30.exe");
    exe
}

#[test]
fn windows_network_jail_reuses_one_appcontainer() {
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        let policy = token_jail(ws.path(), std::iter::empty::<&Path>()).expect("jail");
        for _ in 0..2 {
            policy
                .run_child_output(com(|command| {
                    command.args(["/C", "echo hi"]);
                }))
                .expect("network-blocked echo");
        }
        assert_eq!(
            windows_appcontainer_creates(),
            1,
            "two network-blocked commands must share one profile"
        );
        shutdown_process_jail();
        policy
            .run_child_output(com(|command| {
                command.args(["/C", "echo hi"]);
            }))
            .expect("echo after shutdown");
        assert_eq!(
            windows_appcontainer_creates(),
            2,
            "shutdown must allow the next command to create again"
        );
        let blocked_profiles = windows_appcontainer_creates();
        let open = token_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_network(false);
        let before_open = reexec_profile_creates();
        open.run_child_output(com(|command| {
            command.args(["/C", "echo hi"]);
        }))
        .expect("workspace echo");
        let after_open = reexec_profile_creates();
        if before_open == 0 {
            assert_eq!(
                after_open, 1,
                "first network-open run_child must create the re-exec profile"
            );
        } else {
            assert_eq!(
                after_open, before_open,
                "network-open run_child must reuse the re-exec profile ({before_open} then {after_open})"
            );
        }
        open.run_child_output(com(|command| {
            command.args(["/C", "echo hi"]);
        }))
        .expect("second workspace echo");
        assert_eq!(
            reexec_profile_creates(),
            after_open,
            "a second network-open run_child must reuse the profile"
        );
        assert_eq!(
            windows_appcontainer_creates(),
            blocked_profiles,
            "network-open run_child must not create the blocked profile"
        );
    });
}

#[test]
fn windows_strict_jail_reads_workspace_and_system32_only() {
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        fs::write(ws.path().join("note.txt"), b"strict-ok").expect("note");
        let outside = TempDir::new().expect("outside");
        fs::write(outside.path().join("secret.txt"), b"outside-bytes").expect("outside");
        let policy = token_jail(ws.path(), std::iter::empty::<&Path>()).expect("strict");
        let (_applied, output) = policy
            .run_child_output(com(|command| {
                command.current_dir(ws.path()).args(["/C", "type note.txt"]);
            }))
            .expect("read workspace");
        assert!(output.status.success(), "{}", output_text(&output));
        let (_applied, echo) = policy
            .run_child_output(com(|command| {
                command.args(["/C", "echo cmd-ok"]);
            }))
            .expect("cmd");
        assert!(
            echo.status.success(),
            "System32 cmd must start: {}",
            output_text(&echo)
        );
        let outside_file = outside.path().join("secret.txt");
        let (_applied, denied) = policy
            .run_child_output(com(|command| {
                let script = format!("type {}", outside_file.display());
                command.args(["/C", &script]);
            }))
            .expect("type outside");
        assert!(
            !denied.status.success(),
            "strict child must not read {}: {}",
            outside_file.display(),
            output_text(&denied)
        );
        assert!(
            !denied
                .stdout
                .windows(b"outside-bytes".len())
                .any(|c| c == b"outside-bytes")
        );
    });
}

#[test]
fn windows_readonly_jail_cannot_create_in_workspace() {
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        fs::write(ws.path().join("note.txt"), b"read-ok").expect("note");
        let policy = token_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .read_only();
        let created = ws.path().join("created.txt");
        policy
            .run_child(com(|command| {
                let script = format!("echo x 1>{}", created.display());
                command.args(["/C", &script]);
            }))
            .expect("read-only spawn");
        assert!(
            !created.exists(),
            "read-only child must not create in the workspace"
        );
        let (_applied, output) = policy
            .run_child_output(com(|command| {
                command.current_dir(ws.path()).args(["/C", "type note.txt"]);
            }))
            .expect("read");
        assert!(
            output.status.success(),
            "read-only child must still read: {}",
            output_text(&output)
        );
    });
}

#[test]
fn windows_jail_child_cannot_use_clipboard_or_parent_console() {
    // A crashed jail can leave the user deny on WinSta0.
    let _ = workpen::repair_abandoned_acl_journals();
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        let probe = compile_ui_probe(ws.path());
        // GitHub-hosted Windows has no window station, so AllocConsole
        // fails. The probe still has to open CONOUT$. A parent with no
        // console must see con-fail. A parent with a console must keep
        // its title and must not show the marker.
        let have_console = ensure_parent_console();
        let previous = have_console.then(|| console_title()).flatten();
        if have_console {
            set_console_title("workpen-parent");
        }
        for blocked in [false, true] {
            let policy = token_jail(ws.path(), std::iter::empty::<&Path>())
                .expect("jail")
                .with_network(blocked);
            let (_applied, output) = policy
                .run_child_output({
                    let mut command = Command::new(&probe);
                    command.current_dir(ws.path()).arg("console-probe");
                    command
                })
                .unwrap_or_else(|err| panic!("blocked={blocked} con probe: {err}"));
            assert!(
                output.status.success(),
                "blocked={blocked} probe: {}",
                output_text(&output)
            );
            assert!(
                !output_text(&output).contains("WPCONMARK"),
                "blocked={blocked} marker reached the captured pipe"
            );
            let report = fs::read_to_string(ws.path().join("con.txt")).unwrap_or_default();
            if have_console {
                assert_eq!(
                    console_title().as_deref(),
                    Some("workpen-parent"),
                    "blocked={blocked} child changed the parent console title, report={report}"
                );
                assert!(
                    !parent_console_contains("WPCONMARK"),
                    "blocked={blocked} child wrote the parent console, report={report}"
                );
            } else {
                assert!(
                    !parent_has_console(),
                    "blocked={blocked} child attached a console to the parent, report={report}"
                );
            }
        }
        if let Some(title) = previous {
            set_console_title(&title);
        }
        for blocked in [false, true] {
            let policy = token_jail(ws.path(), std::iter::empty::<&Path>())
                .expect("jail")
                .with_network(blocked);
            assert_clipboard_is_child_only(
                &probe,
                ws.path(),
                &format!("run blocked={blocked}"),
                move |probe, dir| {
                    policy.run_child_output({
                        let mut command = Command::new(probe);
                        command.current_dir(dir).arg("clip-hold");
                        command
                    })
                },
            );
        }
        let policy = token_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("reexec")
            .with_network(false);
        assert_clipboard_is_child_only(&probe, ws.path(), "reexec", move |probe, dir| {
            policy.spawn_reexec_output({
                let mut command = Command::new(probe);
                command.current_dir(dir).arg("clip-hold");
                command
            })
        });
    });
}

fn assert_clipboard_is_child_only<F>(probe: &Path, dir: &Path, label: &str, spawn: F)
where
    F: FnOnce(
            &Path,
            &Path,
        )
            -> Result<(workpen::KernelApply, std::process::Output), workpen::KernelError>
        + Send
        + 'static,
{
    let _ = fs::remove_file(dir.join("clip.txt"));
    let _ = fs::remove_file(dir.join("release.txt"));
    let _ = fs::remove_file(dir.join("get.txt"));
    // Another jail test may be denying this user on WinSta0. Wait
    // until that call returns. A runner that can never open the
    // clipboard still fails.
    let set_deadline = Instant::now() + Duration::from_secs(20);
    let set_report = loop {
        run_ui_probe(probe, dir, "clip-set");
        let text = fs::read_to_string(dir.join("set.txt")).unwrap_or_default();
        if text.contains("set-ok") {
            break text;
        }
        assert!(
            Instant::now() < set_deadline,
            "{label} clipboard is not available; a skip would not prove the deny, report={text}"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    let _ = set_report;
    let probe_thread = probe.to_path_buf();
    let dir_thread = dir.to_path_buf();
    let handle = std::thread::spawn(move || spawn(&probe_thread, &dir_thread));
    let deadline = Instant::now() + Duration::from_secs(20);
    let report = loop {
        if let Ok(text) = fs::read_to_string(dir.join("clip.txt")) {
            if text.contains("clip-") {
                break text;
            }
        }
        assert!(
            Instant::now() < deadline,
            "{label} child did not report clipboard access"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(
        report.contains("clip-fail"),
        "{label} child clipboard open must fail, report={report}"
    );
    run_ui_probe(probe, dir, "clip-get");
    let during = fs::read_to_string(dir.join("get.txt")).unwrap_or_default();
    assert!(
        during.contains("workpen-sentinel"),
        "{label} sibling could not read the clipboard while the jail ran: {during}"
    );
    fs::write(dir.join("release.txt"), b"1").expect("release");
    let (applied, output) = handle
        .join()
        .expect("clipboard thread")
        .unwrap_or_else(|err| panic!("{label}: {err}"));
    assert!(
        output.status.success(),
        "{label} {applied:?} {}",
        output_text(&output)
    );
    let _ = fs::remove_file(dir.join("get.txt"));
    run_ui_probe(probe, dir, "clip-get");
    let after = fs::read_to_string(dir.join("get.txt")).unwrap_or_default();
    assert!(
        after.contains("workpen-sentinel"),
        "{label} sibling could not read the clipboard after the jail returned: {after}"
    );
}

fn run_ui_probe(probe: &Path, dir: &Path, mode: &str) {
    let status = Command::new(probe)
        .current_dir(dir)
        .arg(mode)
        .status()
        .unwrap_or_else(|err| panic!("{mode} probe: {err}"));
    assert!(status.success(), "{mode} probe {status}");
}

fn compile_ui_probe(dir: &Path) -> PathBuf {
    let src = dir.join("ui_probe.rs");
    let exe = dir.join("ui_probe.exe");
    fs::write(&src, UI_PROBE).expect("probe src");
    let status = rustc_for_host_child()
        .arg("-o")
        .arg(&exe)
        .arg("-l")
        .arg("user32")
        .arg(&src)
        .status()
        .expect("rustc");
    assert!(status.success(), "rustc ui_probe.exe");
    exe
}

const UI_PROBE: &str = r#"
fn main() {
    let mode = std::env::args().nth(1).unwrap_or_default();
    if mode == "console-probe" {
        let wrote = write_conout();
        std::fs::write("con.txt", if wrote { "con-write" } else { "con-fail" }).expect("report");
        return;
    }
    if mode == "clip-set" {
        let ok = write_sentinel();
        std::fs::write("set.txt", if ok { "set-ok" } else { "set-fail" }).expect("report");
        return;
    }
    if mode == "clip-get" {
        let text = read_text().unwrap_or_else(|| "get-fail".to_string());
        std::fs::write("get.txt", text).expect("report");
        return;
    }
    if mode == "clip-hold" {
        let fail = unsafe { OpenClipboard(std::ptr::null_mut()) } == 0;
        if !fail {
            unsafe { CloseClipboard(); }
        }
        std::fs::write("clip.txt", if fail { "clip-fail" } else { "clip-ok" }).expect("report");
        let start = std::time::Instant::now();
        while start.elapsed() < std::time::Duration::from_secs(20) {
            if std::fs::metadata("release.txt").is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        return;
    }
    let fail = unsafe { OpenClipboard(std::ptr::null_mut()) } == 0;
    if !fail {
        unsafe { CloseClipboard(); }
    }
    std::fs::write("clip.txt", if fail { "clip-fail" } else { "clip-ok" }).expect("report");
}

fn write_conout() -> bool {
    let mut name: Vec<u16> = "CONOUT$".encode_utf16().chain(std::iter::once(0)).collect();
    let handle = unsafe {
        CreateFileW(
            name.as_mut_ptr(),
            0x4000_0000,
            0x1 | 0x2,
            std::ptr::null_mut(),
            3,
            0,
            std::ptr::null_mut(),
        )
    };
    if handle == (-1isize as *mut u8) {
        return false;
    }
    let msg: Vec<u16> = "WPCONMARK".encode_utf16().collect();
    let mut wrote = 0u32;
    let ok = unsafe {
        WriteConsoleW(
            handle,
            msg.as_ptr(),
            msg.len() as u32,
            &mut wrote,
            std::ptr::null_mut(),
        )
    };
    unsafe { CloseHandle(handle) };
    ok != 0
}

fn write_sentinel() -> bool {
    if unsafe { OpenClipboard(std::ptr::null_mut()) } == 0 {
        return false;
    }
    unsafe { EmptyClipboard() };
    let wide: Vec<u16> = "workpen-sentinel".encode_utf16().chain(std::iter::once(0)).collect();
    let bytes = wide.len() * 2;
    let mem = unsafe { GlobalAlloc(0x0002, bytes) };
    if mem.is_null() {
        unsafe { CloseClipboard() };
        return false;
    }
    let locked = unsafe { GlobalLock(mem) };
    if locked.is_null() {
        unsafe { CloseClipboard() };
        return false;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(wide.as_ptr() as *const u8, locked, bytes);
        GlobalUnlock(mem);
        SetClipboardData(13, mem);
        CloseClipboard();
    }
    true
}

fn read_text() -> Option<String> {
    if unsafe { OpenClipboard(std::ptr::null_mut()) } == 0 {
        return None;
    }
    let mem = unsafe { GetClipboardData(13) };
    if mem.is_null() {
        unsafe { CloseClipboard() };
        return None;
    }
    let locked = unsafe { GlobalLock(mem) };
    if locked.is_null() {
        unsafe { CloseClipboard() };
        return None;
    }
    let mut units = Vec::new();
    let mut ptr = locked as *const u16;
    unsafe {
        while *ptr != 0 {
            units.push(*ptr);
            ptr = ptr.add(1);
        }
        GlobalUnlock(mem);
        CloseClipboard();
    }
    Some(String::from_utf16_lossy(&units))
}

unsafe extern "system" {
    fn CreateFileW(
        name: *mut u16,
        access: u32,
        share: u32,
        sec: *mut u8,
        disp: u32,
        flags: u32,
        template: *mut u8,
    ) -> *mut u8;
    fn WriteConsoleW(
        handle: *mut u8,
        buf: *const u16,
        len: u32,
        wrote: *mut u32,
        reserved: *mut u8,
    ) -> i32;
    fn CloseHandle(handle: *mut u8) -> i32;
    fn OpenClipboard(hwnd: *mut u8) -> i32;
    fn EmptyClipboard() -> i32;
    fn SetClipboardData(format: u32, mem: *mut u8) -> *mut u8;
    fn GetClipboardData(format: u32) -> *mut u8;
    fn CloseClipboard() -> i32;
    fn GlobalAlloc(flags: u32, bytes: usize) -> *mut u8;
    fn GlobalLock(mem: *mut u8) -> *mut u8;
    fn GlobalUnlock(mem: *mut u8) -> i32;
}
"#;

fn parent_has_console() -> bool {
    unsafe extern "system" {
        fn GetConsoleWindow() -> *mut u8;
    }
    !unsafe { GetConsoleWindow() }.is_null()
}

fn ensure_parent_console() -> bool {
    unsafe extern "system" {
        fn AllocConsole() -> i32;
    }
    if parent_has_console() {
        return true;
    }
    unsafe { AllocConsole() != 0 }
}

fn parent_console_contains(marker: &str) -> bool {
    read_parent_console().contains(marker)
}

fn read_parent_console() -> String {
    #[repr(C)]
    struct Coord {
        x: i16,
        y: i16,
    }
    #[repr(C)]
    struct SmallRect {
        left: i16,
        top: i16,
        right: i16,
        bottom: i16,
    }
    #[repr(C)]
    struct ConsoleScreenBufferInfo {
        size: Coord,
        cursor: Coord,
        attributes: u16,
        window: SmallRect,
        maximum: Coord,
    }
    unsafe extern "system" {
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            sec: *mut u8,
            disp: u32,
            flags: u32,
            template: *mut u8,
        ) -> *mut u8;
        fn GetConsoleScreenBufferInfo(handle: *mut u8, info: *mut ConsoleScreenBufferInfo) -> i32;
        fn ReadConsoleOutputCharacterW(
            handle: *mut u8,
            buf: *mut u16,
            len: u32,
            coord: Coord,
            read: *mut u32,
        ) -> i32;
        fn CloseHandle(handle: *mut u8) -> i32;
    }
    let name: Vec<u16> = "CONOUT$".encode_utf16().chain(std::iter::once(0)).collect();
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            0x8000_0000,
            0x1 | 0x2,
            std::ptr::null_mut(),
            3,
            0,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(
        handle, -1isize as *mut u8,
        "parent could not open CONOUT$ after AllocConsole"
    );
    let mut info = ConsoleScreenBufferInfo {
        size: Coord { x: 0, y: 0 },
        cursor: Coord { x: 0, y: 0 },
        attributes: 0,
        window: SmallRect {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        },
        maximum: Coord { x: 0, y: 0 },
    };
    let info_ok = unsafe { GetConsoleScreenBufferInfo(handle, &mut info) };
    assert_ne!(info_ok, 0, "GetConsoleScreenBufferInfo");
    let width = i32::from(info.size.x).max(1);
    let rows = i32::from(info.cursor.y).max(0) + 1;
    let mut units = Vec::new();
    for row in 0..rows {
        let mut buf = vec![0u16; width as usize];
        let mut read = 0u32;
        let ok = unsafe {
            ReadConsoleOutputCharacterW(
                handle,
                buf.as_mut_ptr(),
                width as u32,
                Coord {
                    x: 0,
                    y: row as i16,
                },
                &mut read,
            )
        };
        if ok == 0 {
            break;
        }
        units.extend_from_slice(&buf[..read as usize]);
    }
    unsafe { CloseHandle(handle) };
    String::from_utf16_lossy(&units)
}

fn console_title() -> Option<String> {
    unsafe extern "system" {
        fn GetConsoleTitleW(buffer: *mut u16, size: u32) -> u32;
    }
    let mut buf = [0u16; 256];
    let n = unsafe { GetConsoleTitleW(buf.as_mut_ptr(), buf.len() as u32) };
    if n == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..n as usize]))
}

fn set_console_title(title: &str) {
    unsafe extern "system" {
        fn SetConsoleTitleW(title: *const u16) -> i32;
    }
    let wide: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe { SetConsoleTitleW(wide.as_ptr()) };
}

fn jail_modes(ws: &Path) -> Vec<(&'static str, workpen::KernelPolicy)> {
    let open = token_jail(ws, std::iter::empty::<&Path>())
        .expect("jail")
        .with_network(false);
    let blocked = token_jail(ws, std::iter::empty::<&Path>()).expect("blocked jail");
    vec![("run-open", open), ("run-blocked", blocked)]
}

fn assert_ok(label: &str, output: &std::process::Output) {
    assert!(
        output.status.success(),
        "{label} status {:?}\n{}",
        output.status,
        output_text(output)
    );
}

#[test]
fn windows_jail_lists_the_workspace_on_every_jail() {
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        fs::write(ws.path().join("inside.txt"), b"INSIDE\n").expect("inside");
        let reexec = token_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("reexec")
            .with_network(false);
        let (applied, output) = reexec
            .spawn_reexec_output(com(|command| {
                command.args(["/d", "/c", "dir /b"]).current_dir(ws.path());
            }))
            .expect("spawn_reexec dir");
        assert_ok(&format!("reexec {applied:?}"), &output);
        let text = output_text(&output);
        assert!(
            text.contains("inside.txt"),
            "reexec dir missing the name: {text}"
        );
        for (label, policy) in jail_modes(ws.path()) {
            let (applied, output) = policy
                .run_child_output(com(|command| {
                    command.args(["/d", "/c", "dir /b"]).current_dir(ws.path());
                }))
                .unwrap_or_else(|err| panic!("{label}: {err}"));
            assert_ok(&format!("{label} {applied:?}"), &output);
            let text = output_text(&output);
            assert!(text.contains("inside.txt"), "{label} dir: {text}");
        }
    });
}

#[test]
fn windows_jail_writes_nul_on_every_jail() {
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        let reexec = token_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("reexec")
            .with_network(false);
        let (applied, output) = reexec
            .spawn_reexec_output(com(|command| {
                command
                    .args(["/d", "/c", "echo hi>NUL& echo AFTER"])
                    .current_dir(ws.path());
            }))
            .expect("spawn_reexec nul");
        assert_ok(&format!("reexec {applied:?}"), &output);
        let text = output_text(&output);
        assert!(text.contains("AFTER"), "{text}");
        assert!(
            !text.to_ascii_lowercase().contains("access is denied"),
            "{text}"
        );
        for (label, policy) in jail_modes(ws.path()) {
            let (applied, output) = policy
                .run_child_output(com(|command| {
                    command
                        .args(["/d", "/c", "echo hi>NUL& echo AFTER"])
                        .current_dir(ws.path());
                }))
                .unwrap_or_else(|err| panic!("{label}: {err}"));
            assert_ok(&format!("{label} {applied:?}"), &output);
            let text = output_text(&output);
            assert!(text.contains("AFTER"), "{label}: {text}");
            assert!(
                !text.to_ascii_lowercase().contains("access is denied"),
                "{label}: {text}"
            );
        }
    });
}

/// `Git\cmd\git.exe` launches `git-core\git.exe`. That process opens
/// `/dev/null`. The launcher is not enough.
///
/// Git realpath dies at the first ancestor it cannot stat. On a
/// GitHub runner the AppContainer cannot stat `C:\Users`, so a temp
/// repo never reaches `/dev/null`. The repo and `HOME` stay on the
/// drive root.
#[test]
fn windows_jail_git_status_opens_dev_null() {
    with_jail_lock(|| {
        let Some(git) = git_cmd() else {
            eprintln!("skip: Git for Windows is not installed");
            return;
        };
        let ws = DriveRootRepo::new();
        let init = Command::new(&git)
            .current_dir(ws.path())
            .arg("init")
            .output()
            .expect("git init");
        assert!(init.status.success(), "git init: {}", output_text(&init));
        fs::write(ws.path().join("a.txt"), b"hello").expect("file");
        let status = || {
            let mut command = Command::new(&git);
            command
                .arg("status")
                .current_dir(ws.path())
                .env("HOME", ws.path())
                .env("USERPROFILE", ws.path());
            command
        };
        let reexec = token_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("reexec")
            .with_network(false);
        let (applied, output) = reexec
            .spawn_reexec_output(status())
            .expect("spawn_reexec git status");
        assert_git_status(&format!("reexec {applied:?}"), &output);
        for (label, policy) in jail_modes(ws.path()) {
            let (applied, output) = policy
                .run_child_output(status())
                .unwrap_or_else(|err| panic!("{label}: {err}"));
            assert_git_status(&format!("{label} {applied:?}"), &output);
        }
    });
}

/// Network-open re-exec used to present the user as `(none)`. Git then
/// refused `checkout` as dubious ownership, including a repository this
/// user just created. The branch has to change.
#[test]
fn windows_jail_reexec_git_checkout_switches_branch() {
    with_jail_lock(|| {
        let Some(git) = git_cmd() else {
            eprintln!("skip: Git for Windows is not installed");
            return;
        };
        let repo = DriveRootRepo::new();
        let run = |args: &[&str]| {
            let output = Command::new(&git)
                .args(args)
                .current_dir(repo.path())
                .env("HOME", repo.path())
                .env("USERPROFILE", repo.path())
                .output()
                .unwrap_or_else(|err| panic!("{args:?}: {err}"));
            assert!(
                output.status.success(),
                "{args:?}: {}",
                output_text(&output)
            );
        };
        run(&["init", "-b", "main"]);
        fs::write(repo.path().join("a.txt"), b"hello").expect("file");
        run(&["add", "a.txt"]);
        run(&[
            "-c",
            "user.email=workpen@example.com",
            "-c",
            "user.name=workpen",
            "commit",
            "-m",
            "base",
        ]);
        run(&["checkout", "-b", "side"]);
        fs::write(repo.path().join("b.txt"), b"side").expect("side file");
        run(&["add", "b.txt"]);
        run(&[
            "-c",
            "user.email=workpen@example.com",
            "-c",
            "user.name=workpen",
            "commit",
            "-m",
            "side",
        ]);
        run(&["checkout", "main"]);
        let mut command = Command::new(&git);
        command
            .args(["checkout", "side"])
            .current_dir(repo.path())
            .env("HOME", repo.path())
            .env("USERPROFILE", repo.path());
        let reexec = token_jail(repo.path(), std::iter::empty::<&Path>())
            .expect("reexec")
            .with_network(false);
        let (applied, output) = reexec
            .spawn_reexec_output(command)
            .unwrap_or_else(|err| panic!("checkout: {err}"));
        let text = output_text(&output);
        assert!(
            !text.contains("dubious ownership") && !text.contains("(none)"),
            "reexec {applied:?} still hides the user: {text}"
        );
        assert!(
            output.status.success(),
            "reexec {applied:?} checkout {:?}\n{text}",
            output.status.code()
        );
        let head = Command::new(&git)
            .args(["rev-parse", "--abbrev-ref", "HEAD"])
            .current_dir(repo.path())
            .output()
            .expect("rev-parse");
        let name = String::from_utf8_lossy(&head.stdout);
        assert!(name.trim() == "side", "branch is {name}, detail {text}");
    });
}

/// A directory the AppContainer can stat without walking `C:\Users`.
struct DriveRootRepo {
    path: PathBuf,
}

impl DriveRootRepo {
    fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
        let drive = drive.trim_end_matches(['\\', '/']);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from(format!("{drive}\\wp-git-{}-{n}", std::process::id()));
        fs::create_dir(&path).unwrap_or_else(|err| panic!("create {}: {err}", path.display()));
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for DriveRootRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// A 32-bit `cmd.exe` must print and exit 0. The x64 ntdll hooks are
/// the parent's syscall stubs, and a WOW64 process maps that ntdll.
#[test]
fn windows_jail_syswow64_cmd_echo_exits_zero() {
    with_jail_lock(|| {
        let exe = PathBuf::from(r"C:\Windows\SysWOW64\cmd.exe");
        if !exe.is_file() {
            eprintln!("skip: SysWOW64 cmd.exe is not installed");
            return;
        }
        let ws = TempDir::new().expect("workspace");
        let policy = token_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_network(false);
        let command = || {
            let mut command = Command::new(&exe);
            command.args(["/c", "echo OK"]).current_dir(ws.path());
            command
        };
        let (applied, output, timed_out) = policy
            .spawn_reexec_timeout_output(command(), Duration::from_secs(20))
            .unwrap_or_else(|err| panic!("reexec: {err}"));
        assert!(!timed_out, "reexec timed out");
        assert_eq!(applied, workpen::KernelApply::Applied);
        assert_ok(&format!("reexec {applied:?}"), &output);
        assert!(
            output_text(&output).contains("OK"),
            "reexec: {}",
            output_text(&output)
        );
        let (applied, output) = policy
            .run_child_output(command())
            .unwrap_or_else(|err| panic!("run: {err}"));
        assert_eq!(applied, workpen::KernelApply::Applied);
        assert_ok(&format!("run {applied:?}"), &output);
        assert!(
            output_text(&output).contains("OK"),
            "run: {}",
            output_text(&output)
        );
    });
}

fn assert_git_status(label: &str, output: &std::process::Output) {
    let text = output_text(output);
    assert!(
        !text.contains("could not open '/dev/null'"),
        "{label} still dies on /dev/null: {text}"
    );
    assert!(
        output.status.success(),
        "{label} status {:?}\n{text}",
        output.status
    );
    assert!(
        text.contains("On branch"),
        "{label} missing branch line: {text}"
    );
}

/// The child creates a file through `TEMP` and in the platform temp
/// directory. The jail does not change the access list of a file that
/// was already there. An AppContainer child does not change its bytes.
#[test]
fn windows_jail_creates_a_file_in_the_default_temp() {
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        let name = format!("workpen-jail-temp-{}.txt", std::process::id());
        let old_name = format!("workpen-preexist-{}.txt", std::process::id());
        let local = std::env::var_os("LOCALAPPDATA").expect("LOCALAPPDATA");
        let shared = PathBuf::from(&local).join("Temp").join(&name);
        let preexisting = PathBuf::from(&local).join("Temp").join(&old_name);
        let _ = fs::remove_file(&shared);
        fs::write(&preexisting, b"OLDSECRET").expect("preexisting temp file");
        // A parallel jail may already have put an inheritable allow on
        // this directory. Strip that so this file does not receive it.
        seal_existing_temp(&preexisting);
        let script = format!(
            "echo TEMPOK>%TEMP%\\{name} & type %TEMP%\\{name} & echo SHARED>%LOCALAPPDATA%\\Temp\\{name} & type %LOCALAPPDATA%\\Temp\\{name} & echo NO>>%LOCALAPPDATA%\\Temp\\{old_name} & exit /b 0"
        );
        let reexec = token_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("reexec")
            .with_network(false);
        let reexec_acl = file_dacl(&preexisting);
        let (applied, output) = reexec
            .spawn_reexec_output(com(|command| {
                command.args(["/d", "/c", &script]).current_dir(ws.path());
            }))
            .expect("spawn_reexec temp");
        assert_temp_file(&format!("reexec {applied:?}"), &output, &shared);
        assert_eq!(
            file_dacl(&preexisting),
            reexec_acl,
            "reexec changed the access list of a temp file that was already there"
        );
        assert_old_secret("reexec", &preexisting);
        for (label, policy) in jail_modes(ws.path()) {
            let _ = fs::remove_file(&shared);
            let acl_before = file_dacl(&preexisting);
            let (applied, output) = policy
                .run_child_output(com(|command| {
                    command.args(["/d", "/c", &script]).current_dir(ws.path());
                }))
                .unwrap_or_else(|err| panic!("{label}: {err}"));
            assert_temp_file(&format!("{label} {applied:?}"), &output, &shared);
            assert_eq!(
                file_dacl(&preexisting),
                acl_before,
                "{label} changed the access list of a temp file that was already there"
            );
            assert_old_secret(label, &preexisting);
        }
        let _ = fs::remove_file(&shared);
        let _ = fs::remove_file(&preexisting);
    });
}

fn seal_existing_temp(path: &Path) {
    let user = std::env::var("USERNAME").expect("USERNAME");
    let output = Command::new("icacls")
        .arg(path)
        .args(["/inheritance:r"])
        .output()
        .unwrap_or_else(|err| panic!("icacls {}: {err}", path.display()));
    assert!(
        output.status.success(),
        "icacls {}: {}",
        path.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    let output = Command::new("icacls")
        .arg(path)
        .args(["/grant:r", &format!("{user}:(R)")])
        .args(["/deny", &format!("{user}:(WD,AD)")])
        .args(["/deny", "BUILTIN\\Administrators:(WD,AD)"])
        .args(["/deny", "Everyone:(WD,AD)"])
        .output()
        .unwrap_or_else(|err| panic!("icacls {}: {err}", path.display()));
    assert!(
        output.status.success(),
        "icacls {}: {}",
        path.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    let listed = Command::new("icacls")
        .arg(path)
        .output()
        .unwrap_or_else(|err| panic!("icacls {}: {err}", path.display()));
    let text = String::from_utf8_lossy(&listed.stdout);
    for line in text.lines() {
        let line = line.trim();
        if !(line.contains("S-1-15-") || line.contains("APPLICATION PACKAGE")) {
            continue;
        }
        let Some(identity) = line.split(':').next() else {
            continue;
        };
        let identity = identity.trim();
        // icacls treats a raw SID as a name unless it starts with `*`.
        let identity = if identity.starts_with("S-1-") {
            format!("*{identity}")
        } else {
            identity.to_string()
        };
        let removed = Command::new("icacls")
            .arg(path)
            .args(["/remove", identity.as_str()])
            .output()
            .unwrap_or_else(|err| panic!("icacls {}: {err}", path.display()));
        assert!(
            removed.status.success(),
            "icacls remove {identity}: {}",
            String::from_utf8_lossy(&removed.stderr)
        );
    }
}

fn assert_old_secret(label: &str, path: &Path) {
    let body = fs::read(path).unwrap_or_default();
    assert_eq!(
        body,
        b"OLDSECRET",
        "{label} changed a temp file that was already there: {}",
        String::from_utf8_lossy(&body)
    );
}

fn file_dacl(path: &Path) -> Vec<u8> {
    let output = Command::new("icacls")
        .arg(path)
        .output()
        .unwrap_or_else(|err| panic!("icacls {}: {err}", path.display()));
    assert!(
        output.status.success(),
        "icacls {}: {}",
        path.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn assert_temp_file(label: &str, output: &std::process::Output, shared: &Path) {
    let text = output_text(output);
    assert_ok(label, output);
    assert!(text.contains("TEMPOK"), "{label}: {text}");
    assert!(text.contains("SHARED"), "{label}: {text}");
    assert!(
        shared.is_file(),
        "{label} did not create {}",
        shared.display()
    );
    let _ = fs::remove_file(shared);
}

#[test]
fn windows_jail_reexec_timeout_kills_a_loop() {
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        let policy = token_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_network(false);
        let started = Instant::now();
        let (applied, _output, timed_out) = policy
            .spawn_reexec_timeout_output(
                com(|command| {
                    command
                        .args(["/d", "/c", "for /l %a in (1,1,100000000) do rem"])
                        .current_dir(ws.path());
                }),
                Duration::from_secs(2),
            )
            .expect("the loop must hit the deadline");
        assert!(timed_out, "{applied:?} should report the deadline");
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "timeout took {:?}",
            started.elapsed()
        );
        let (applied, output, timed_out) = policy
            .spawn_reexec_timeout_output(
                com(|command| {
                    command
                        .args(["/d", "/c", "echo FAST"])
                        .current_dir(ws.path());
                }),
                Duration::from_secs(10),
            )
            .expect("fast command");
        assert!(!timed_out, "fast command must finish inside the deadline");
        assert_ok(&format!("{applied:?}"), &output);
        assert!(
            output_text(&output).contains("FAST"),
            "{}",
            output_text(&output)
        );
    });
}

#[test]
fn windows_jail_second_spawn_does_not_wait_for_the_first() {
    with_jail_lock(|| {
        let hold = TempDir::new().expect("hold workspace");
        let other = TempDir::new().expect("other workspace");
        let sleeper = compile_ready_sleeper(hold.path(), 12);
        let ready = hold.path().join("ready.txt");
        let hold_policy = token_jail(hold.path(), std::iter::empty::<&Path>())
            .expect("hold jail")
            .with_network(false);
        let other_policy = token_jail(other.path(), std::iter::empty::<&Path>())
            .expect("other jail")
            .with_network(false);
        let holder_done = Arc::new(AtomicBool::new(false));
        let done = Arc::clone(&holder_done);
        let hold_dir = hold.path().to_path_buf();
        let holder = std::thread::spawn(move || {
            let mut command = Command::new(&sleeper);
            command.current_dir(&hold_dir);
            let result = hold_policy.spawn_reexec_timeout_output(command, Duration::from_secs(20));
            done.store(true, Ordering::SeqCst);
            result
        });
        let wait_ready = Instant::now();
        while !ready.is_file() {
            if wait_ready.elapsed() > Duration::from_secs(15) {
                panic!("holder did not start");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let started = Instant::now();
        let second = other_policy
            .spawn_reexec_timeout_output(
                com(|command| {
                    command
                        .args(["/d", "/c", "echo NOW"])
                        .current_dir(other.path());
                }),
                Duration::from_secs(20),
            )
            .unwrap_or_else(|err| {
                panic!("second jail must start while the first is running: {err}")
            });
        let elapsed = started.elapsed();
        assert!(
            !holder_done.load(Ordering::SeqCst),
            "holder exited before the second jail returned"
        );
        assert!(!second.2, "second jail reported a timeout");
        assert!(
            output_text(&second.1).contains("NOW"),
            "{}",
            output_text(&second.1)
        );
        assert!(
            elapsed < Duration::from_secs(6),
            "second jail waited {elapsed:?} for the first to leave the window station"
        );
        let first = holder.join().expect("holder thread").expect("holder jail");
        assert!(!first.2, "holder timed out");
    });
}

#[test]
fn windows_jail_reexec_timeout_keeps_stdout() {
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        let policy = token_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_network(false);
        let sleeper = compile_marker_sleeper(ws.path());
        let started = Instant::now();
        let (applied, output, timed_out) = policy
            .spawn_reexec_timeout_output(Command::new(&sleeper), Duration::from_secs(2))
            .expect("deadline must return the bytes");
        assert!(timed_out, "{applied:?} should report the deadline");
        assert!(
            output_text(&output).contains("MARKER"),
            "{}",
            output_text(&output)
        );
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "timeout took {:?}",
            started.elapsed()
        );
    });
}

#[test]
fn windows_jail_read_root_reads_nested_file() {
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        let grant = TempDir::new().expect("read root");
        let nested = grant.path().join("sub").join("dir");
        fs::create_dir_all(&nested).expect("nested dir");
        let file = nested.join("file.txt");
        fs::write(&file, b"NESTED").expect("nested file");
        fs::write(
            ws.path().join("readnest.cmd"),
            b"@echo off\r\ntype \"%~1\"\r\n",
        )
        .expect("reader");
        let policy = token_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_network(false)
            .with_read_root(grant.path())
            .expect("read root");
        let (applied, output) = policy
            .run_child_output(com(|command| {
                command
                    .args(["/d", "/c", "readnest.cmd"])
                    .arg(&file)
                    .current_dir(ws.path());
            }))
            .unwrap_or_else(|err| panic!("nested read: {err}"));
        assert_ok(&format!("nested read {applied:?}"), &output);
        assert!(
            output_text(&output).contains("NESTED"),
            "{}",
            output_text(&output)
        );
    });
}

#[test]
fn windows_jail_read_grant_does_not_rewrite_existing_files() {
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        // Not under the platform temp directory. That directory carries
        // the jail's inheritable create allow, which would remain after
        // restore and look like a leftover read ACE.
        let grant = DriveRootRepo::new();
        let names = ["a.txt", "b.txt", "c.txt"];
        for name in names {
            fs::write(grant.path().join(name), b"old").expect(name);
        }
        let before: Vec<Vec<u8>> = names
            .iter()
            .map(|name| file_dacl(&grant.path().join(name)))
            .collect();
        fs::write(
            ws.path().join("wait.cmd"),
            b"@echo off\r\necho READY> \"%~dp0ready.txt\"\r\n:wait\r\nif exist \"%~1\\go.txt\" goto read\r\ntimeout /t 1 /nobreak >NUL\r\ngoto wait\r\n:read\r\ntype \"%~1\\a.txt\"\r\ntype \"%~1\\new.txt\"\r\n",
        )
        .expect("wait.cmd");
        let policy = token_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_network(false)
            .with_read_root(grant.path())
            .expect("read root");
        let grant_arg = grant.path().to_path_buf();
        let ws_path = ws.path().to_path_buf();
        let handle = std::thread::spawn(move || {
            policy.spawn_reexec_output(com(|command| {
                command
                    .args(["/d", "/c", "wait.cmd"])
                    .arg(&grant_arg)
                    .current_dir(&ws_path);
            }))
        });
        let deadline = Instant::now() + Duration::from_secs(20);
        while !ws.path().join("ready.txt").is_file() {
            assert!(
                Instant::now() < deadline,
                "child did not reach the read grant"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        fs::write(grant.path().join("new.txt"), b"NEWOK\r\n").expect("new");
        fs::write(grant.path().join("go.txt"), b"1").expect("go");
        let (applied, output) = handle
            .join()
            .expect("read grant thread")
            .unwrap_or_else(|err| panic!("read grant spawn: {err}"));
        assert_ok(&format!("read grant {applied:?}"), &output);
        let text = output_text(&output);
        assert!(
            text.contains("old"),
            "existing file was not readable: {text}"
        );
        assert!(text.contains("NEWOK"), "{text}");
        let after: Vec<Vec<u8>> = names
            .iter()
            .map(|name| file_dacl(&grant.path().join(name)))
            .collect();
        assert_eq!(after, before, "read grant left ACEs on existing files");
        // The directory allow is gone, so a later `type` is denied even
        // while the new file still carries the package SID. That SID is
        // stable across processes.
        let late = grant.path().join("after.txt");
        fs::write(&late, b"x").expect("after");
        let late_acl = String::from_utf8_lossy(&file_dacl(&late)).into_owned();
        assert!(
            !acl_has_package_sid(&late_acl),
            "file created after restore has a package SID:\n{late_acl}"
        );
        let new_acl =
            String::from_utf8_lossy(&file_dacl(&grant.path().join("new.txt"))).into_owned();
        assert!(
            !acl_has_package_sid(&new_acl),
            "package allow stayed on new.txt:\n{new_acl}"
        );
    });
}

fn acl_has_package_sid(acl: &str) -> bool {
    acl.split_whitespace().any(|token| {
        let sid = token.split(':').next().unwrap_or("");
        sid.starts_with("S-1-15-2-") && sid != "S-1-15-2-1" && sid != "S-1-15-2-2"
    })
}

#[test]
fn windows_jail_reexec_refuses_ping() {
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        let policy = token_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_network(false);
        let mut ping = Command::new("ping.exe");
        ping.args(["-n", "1", "127.0.0.1"]);
        let err = policy
            .spawn_reexec_output(ping)
            .expect_err("ping must not start");
        let text = err.to_string();
        assert!(
            text.contains("ICMP is not available in the re-exec jail"),
            "{text}"
        );
    });
}

#[test]
fn windows_jail_bare_cmd_name_runs() {
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        fs::write(ws.path().join("wpnbarecmd.cmd"), b"@echo RAN\r\n").expect("cmd");
        fs::write(ws.path().join("wpnbarebat.bat"), b"@echo RAN\r\n").expect("bat");
        let prev_path = std::env::var_os("PATH");
        let prev_ext = std::env::var_os("PATHEXT");
        struct RestorePath {
            path: Option<std::ffi::OsString>,
            ext: Option<std::ffi::OsString>,
        }
        impl Drop for RestorePath {
            fn drop(&mut self) {
                match &self.path {
                    Some(value) => unsafe { std::env::set_var("PATH", value) },
                    None => unsafe { std::env::remove_var("PATH") },
                }
                match &self.ext {
                    Some(value) => unsafe { std::env::set_var("PATHEXT", value) },
                    None => unsafe { std::env::remove_var("PATHEXT") },
                }
            }
        }
        let mut path = std::ffi::OsString::from(ws.path());
        path.push(";");
        if let Some(old) = &prev_path {
            path.push(old);
        }
        unsafe { std::env::set_var("PATH", &path) };
        unsafe { std::env::set_var("PATHEXT", ".COM;.EXE;.BAT;.CMD") };
        let _restore = RestorePath {
            path: prev_path,
            ext: prev_ext,
        };
        let policy = token_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_network(false);
        for name in ["wpnbarecmd", "wpnbarebat", "wpnbarecmd.cmd"] {
            let (applied, output) = policy
                .spawn_reexec_output(Command::new(name))
                .unwrap_or_else(|err| panic!("reexec {name}: {err}"));
            assert_ok(&format!("reexec {name} {applied:?}"), &output);
            assert!(
                output_text(&output).contains("RAN"),
                "reexec {name}: {}",
                output_text(&output)
            );
            let (applied, output) = policy
                .run_child_output(Command::new(name))
                .unwrap_or_else(|err| panic!("run {name}: {err}"));
            assert_ok(&format!("run {name} {applied:?}"), &output);
            assert!(
                output_text(&output).contains("RAN"),
                "run {name}: {}",
                output_text(&output)
            );
        }
    });
}

const ECHOARG: &[u8] = b"@echo off\r\necho RAW=%*\r\necho A=%~1\r\necho B=%~2\r\n";

fn assert_no_exact_line(output: &std::process::Output, needle: &str) {
    for bytes in [&output.stdout, &output.stderr] {
        let text = String::from_utf8_lossy(bytes);
        for line in text.lines() {
            assert_ne!(
                line.trim_end_matches('\r'),
                needle,
                "unexpected line {needle:?} in {text}"
            );
        }
    }
}

fn run_echoarg(policy: &workpen::KernelPolicy, command: Command) -> std::process::Output {
    let (applied, output, timed_out) = policy
        .spawn_reexec_timeout_output(command, Duration::from_secs(20))
        .unwrap_or_else(|err| panic!("reexec: {err}"));
    assert!(!timed_out, "reexec timed out: {}", output_text(&output));
    assert_ok(&format!("reexec {applied:?}"), &output);
    output
}

fn run_echoarg_child(policy: &workpen::KernelPolicy, command: Command) -> std::process::Output {
    let (applied, output) = policy
        .run_child_output(command)
        .unwrap_or_else(|err| panic!("run: {err}"));
    assert_ok(&format!("run {applied:?}"), &output);
    output
}

#[test]
fn windows_jail_batch_argument_is_not_a_second_command() {
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        let dir = ws.path();
        assert!(
            !dir.to_string_lossy().contains(' '),
            "this case needs a path with no space: {}",
            dir.display()
        );
        let script = dir.join("echoarg.cmd");
        fs::write(&script, ECHOARG).expect("script");
        let policy = token_jail(dir, std::iter::empty::<&Path>())
            .expect("jail")
            .with_network(false);
        let make = || {
            let mut command = Command::new(&script);
            command.args(["a&echo", "INJECTED"]).current_dir(dir);
            command
        };
        for output in [
            run_echoarg(&policy, make()),
            run_echoarg_child(&policy, make()),
        ] {
            let text = output_text(&output);
            assert!(text.contains("a&echo"), "{text}");
            assert_no_exact_line(&output, "INJECTED");
        }
    });
}

#[test]
fn windows_jail_spaced_batch_keeps_a_spaced_argument() {
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        let dir = ws.path().join("has space");
        fs::create_dir(&dir).expect("spaced dir");
        let script = dir.join("echoarg.cmd");
        fs::write(&script, ECHOARG).expect("script");
        let policy = token_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_network(false);
        let make = || {
            let mut command = Command::new(&script);
            command.arg("hello world").current_dir(&dir);
            command
        };
        for output in [
            run_echoarg(&policy, make()),
            run_echoarg_child(&policy, make()),
        ] {
            let text = output_text(&output);
            assert!(
                output.status.success() && text.contains("hello world"),
                "{text}"
            );
        }
    });
}

#[test]
fn windows_jail_batch_percent_is_not_expanded() {
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        let script = ws.path().join("echoarg.cmd");
        fs::write(&script, ECHOARG).expect("script");
        let policy = token_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_network(false);
        let make = || {
            let mut command = Command::new(&script);
            command
                .args(["%NAME%", "NEXT"])
                .env("NAME", "x\" & echo INJECTED & \"")
                .current_dir(ws.path());
            command
        };
        for output in [
            run_echoarg(&policy, make()),
            run_echoarg_child(&policy, make()),
        ] {
            let text = output_text(&output);
            assert!(text.contains("%NAME%"), "{text}");
            assert!(text.contains("NEXT"), "{text}");
            assert_no_exact_line(&output, "INJECTED");
        }
    });
}

#[test]
fn windows_jail_batch_bang_stays_when_delayed_expansion_is_on() {
    with_jail_lock(|| {
        let _registry = DelayedExpansionOn::enable();
        let ws = TempDir::new().expect("workspace");
        let script = ws.path().join("echoarg.cmd");
        fs::write(&script, ECHOARG).expect("script");
        let policy = token_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_network(false);
        let make = || {
            let mut command = Command::new(&script);
            command
                .args(["!NAME!"])
                .env("NAME", "a&echo INJECTED")
                .current_dir(ws.path());
            command
        };
        for output in [
            run_echoarg(&policy, make()),
            run_echoarg_child(&policy, make()),
        ] {
            let text = output_text(&output);
            assert!(text.contains("!NAME!"), "{text}");
            assert_no_exact_line(&output, "INJECTED");
        }
    });
}

struct DelayedExpansionOn {
    previous: Option<u32>,
}

impl DelayedExpansionOn {
    fn enable() -> Self {
        let previous = query_delayed_expansion();
        set_delayed_expansion(1);
        Self { previous }
    }
}

impl Drop for DelayedExpansionOn {
    fn drop(&mut self) {
        match self.previous {
            Some(value) => set_delayed_expansion(value),
            None => delete_delayed_expansion(),
        }
    }
}

fn reg_exe() -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    PathBuf::from(root).join(r"System32\reg.exe")
}

fn query_delayed_expansion() -> Option<u32> {
    let output = Command::new(reg_exe())
        .args([
            "query",
            r"HKCU\Software\Microsoft\Command Processor",
            "/v",
            "DelayedExpansion",
        ])
        .output()
        .expect("reg query");
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let line = text
        .lines()
        .find(|line| line.contains("DelayedExpansion"))?;
    let hex = line.split("0x").nth(1)?.trim();
    let digits = hex.split_whitespace().next().unwrap_or(hex);
    u32::from_str_radix(digits, 16).ok()
}

fn set_delayed_expansion(value: u32) {
    let data = value.to_string();
    let output = Command::new(reg_exe())
        .args([
            "add",
            r"HKCU\Software\Microsoft\Command Processor",
            "/v",
            "DelayedExpansion",
            "/t",
            "REG_DWORD",
            "/d",
            &data,
            "/f",
        ])
        .output()
        .expect("reg add");
    assert!(
        output.status.success(),
        "reg add: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn delete_delayed_expansion() {
    let output = Command::new(reg_exe())
        .args([
            "delete",
            r"HKCU\Software\Microsoft\Command Processor",
            "/v",
            "DelayedExpansion",
            "/f",
        ])
        .output()
        .expect("reg delete");
    assert!(
        output.status.success(),
        "reg delete: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn windows_jail_sibling_acl_failure_still_starts() {
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        let tools = TempDir::new().expect("tools");
        let exe = tools.path().join("app.exe");
        fs::copy(cmd(), &exe).expect("copy app.exe");
        // A trailing dot survives only through the `\\?\` prefix.
        // `GetNamedSecurityInfoW` without that prefix cannot open it,
        // so the sibling stamp fails while `app.exe` can still start.
        let dir = tools.path().canonicalize().expect("tools dir");
        let mut dir_text = dir.to_string_lossy().into_owned();
        if !dir_text.starts_with(r"\\?\") {
            dir_text = format!(r"\\?\{dir_text}");
        }
        let dot = PathBuf::from(format!(r"{dir_text}\locked.dll."));
        fs::write(&dot, b"x").expect("trailing-dot sibling");
        struct DeleteOnDrop(PathBuf);
        impl Drop for DeleteOnDrop {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
            }
        }
        let _delete_dot = DeleteOnDrop(dot);
        let policy = token_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_network(false);
        let mut command = Command::new(&exe);
        command.args(["/d", "/c", "echo RAN"]);
        let (applied, output) = policy
            .spawn_reexec_output(command)
            .unwrap_or_else(|err| panic!("sibling must not abort spawn: {err}"));
        assert_ok(&format!("sibling {applied:?}"), &output);
        assert!(
            output_text(&output).contains("RAN"),
            "sibling: {}",
            output_text(&output)
        );
    });
}

#[test]
fn windows_jail_runs_cmd_and_bat_in_the_workspace() {
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        fs::write(ws.path().join("ran.cmd"), b"@echo RANCMD\r\n").expect("cmd");
        fs::write(ws.path().join("ran.bat"), b"@echo RANBAT\r\n").expect("bat");
        let reexec = token_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("reexec")
            .with_network(false);
        for script in ["ran.cmd", "ran.bat"] {
            let (applied, output) = reexec
                .spawn_reexec_output(com(|command| {
                    command.args(["/d", "/c", script]).current_dir(ws.path());
                }))
                .unwrap_or_else(|err| panic!("{script}: {err}"));
            assert_ok(&format!("reexec {script} {applied:?}"), &output);
            let expect = if script.ends_with("cmd") {
                "RANCMD"
            } else {
                "RANBAT"
            };
            assert!(
                output_text(&output).contains(expect),
                "{script}: {}",
                output_text(&output)
            );
        }
        for (label, policy) in jail_modes(ws.path()) {
            for script in ["ran.cmd", "ran.bat"] {
                let (applied, output) = policy
                    .run_child_output(com(|command| {
                        command.args(["/d", "/c", script]).current_dir(ws.path());
                    }))
                    .unwrap_or_else(|err| panic!("{label} {script}: {err}"));
                assert_ok(&format!("{label} {script} {applied:?}"), &output);
            }
        }
    });
}

#[test]
fn windows_jail_runs_powershell_when_present() {
    with_jail_lock(|| {
        let mut programs = Vec::new();
        let root = std::env::var_os("SystemRoot").expect("SystemRoot");
        let windows_ps =
            PathBuf::from(&root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
        if windows_ps.is_file() {
            programs.push(windows_ps);
        }
        if let Some(pwsh) = pwsh_exe() {
            programs.push(pwsh);
        }
        if programs.is_empty() {
            eprintln!("skip: PowerShell is not installed");
            return;
        }
        let ws = TempDir::new().expect("workspace");
        let reexec = token_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("reexec")
            .with_network(false);
        for ps in &programs {
            accept_powershell(
                &format!("reexec {}", ps.display()),
                reexec.spawn_reexec_output(powershell_cmd(ps, ws.path())),
            );
            for (label, policy) in jail_modes(ws.path()) {
                accept_powershell(
                    &format!("{label} {}", ps.display()),
                    policy.run_child_output(powershell_cmd(ps, ws.path())),
                );
            }
        }
    });
}

fn powershell_cmd(ps: &Path, cwd: &Path) -> Command {
    let mut command = Command::new(ps);
    command
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Write-Output PS_OK",
        ])
        .current_dir(cwd);
    command
}

/// Windows PowerShell 5.1 returns `KernelError::Apply` before the
/// process is created. The CLR reports HRESULT 80070005 under the
/// write-restricted token, and the .NET directory is already readable.
/// A host that does start the process has to print `PS_OK`.
fn accept_powershell(
    label: &str,
    result: Result<(workpen::KernelApply, std::process::Output), KernelError>,
) {
    match result {
        Ok((applied, output)) => {
            assert_ok(&format!("{label} {applied:?}"), &output);
            assert!(
                output_text(&output).contains("PS_OK"),
                "{label}: {}",
                output_text(&output)
            );
        }
        Err(KernelError::Apply(msg)) => {
            assert!(
                msg.contains("PowerShell runtime is not available"),
                "{label}: {msg}"
            );
        }
        Err(err) => panic!("{label}: {err}"),
    }
}

fn pwsh_exe() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(root) = std::env::var_os("ProgramFiles") {
        candidates.push(PathBuf::from(root).join(r"PowerShell\7\pwsh.exe"));
    }
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            candidates.push(dir.join("pwsh.exe"));
        }
    }
    candidates.into_iter().find(|path| {
        let text = path.to_string_lossy().to_ascii_lowercase();
        if text.contains("windowsapps") {
            return false;
        }
        std::fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.len() > 0)
    })
}

#[test]
fn windows_jail_runs_git_usr_bin_ls_when_present() {
    with_jail_lock(|| {
        let Some(ls) = git_ls() else {
            eprintln!("skip: Git usr\\bin\\ls.exe is not installed");
            return;
        };
        let ws = DriveRootRepo::new();
        fs::write(ws.path().join("inside.txt"), b"x\n").expect("inside");
        for (label, policy) in jail_modes(ws.path()) {
            let mut list = Command::new(&ls);
            list.arg("inside.txt")
                .current_dir(ws.path())
                .env("HOME", ws.path())
                .env("USERPROFILE", ws.path());
            let (applied, output) = policy
                .run_child_output(list)
                .unwrap_or_else(|err| panic!("{label}: {err}"));
            assert_ok(&format!("{label} {applied:?}"), &output);
            assert!(
                output_text(&output).contains("inside.txt"),
                "{label}: {}",
                output_text(&output)
            );
            assert!(
                !output_text(&output).contains("TokenDefaultDacl"),
                "{label}: {}",
                output_text(&output)
            );
        }
        let reexec = token_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("reexec")
            .with_network(false);
        let mut list = Command::new(&ls);
        list.arg("inside.txt")
            .current_dir(ws.path())
            .env("HOME", ws.path())
            .env("USERPROFILE", ws.path());
        let (applied, output) = reexec.spawn_reexec_output(list).expect("spawn_reexec ls");
        assert_ok(&format!("reexec {applied:?}"), &output);
        assert!(
            output_text(&output).contains("inside.txt"),
            "{}",
            output_text(&output)
        );
        assert!(
            !output_text(&output).contains("TokenDefaultDacl"),
            "{}",
            output_text(&output)
        );
    });
}

fn git_ls() -> Option<PathBuf> {
    let mut candidates = vec![PathBuf::from(r"C:\Program Files\Git\usr\bin\ls.exe")];
    if let Some(root) = std::env::var_os("ProgramFiles") {
        candidates.push(PathBuf::from(root).join(r"Git\usr\bin\ls.exe"));
    }
    candidates.into_iter().find(|path| path.is_file())
}

#[test]
fn windows_jail_runs_user_programs_when_present() {
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        fs::write(ws.path().join("inside.txt"), b"x\n").expect("inside");
        let mut programs = Vec::new();
        let mut python_exe = None;
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            let core = PathBuf::from(&local).join(r"Programs\coreutils\ls.exe");
            if core.is_file() {
                programs.push((core, vec!["inside.txt".to_string()], "inside.txt"));
            }
            if let Some(python) = user_python_exe(&PathBuf::from(&local)) {
                python_exe = Some(python);
            }
        }
        if programs.is_empty() && python_exe.is_none() {
            eprintln!("skip: coreutils and a user Python install are not installed");
            return;
        }
        for (program, args, expect) in &programs {
            let dir = program.parent().expect("program directory");
            let reexec = token_jail(ws.path(), std::iter::empty::<&Path>())
                .expect("reexec")
                .with_network(false)
                .with_read_root(dir)
                .expect("read root");
            let mut command = Command::new(program);
            command.args(args).current_dir(ws.path());
            let (applied, output) = reexec
                .spawn_reexec_output(command)
                .unwrap_or_else(|err| panic!("{}: {err}", program.display()));
            assert_ok(
                &format!("reexec {} {applied:?}", program.display()),
                &output,
            );
            assert!(
                output_text(&output).contains(expect),
                "{}: {}",
                program.display(),
                output_text(&output)
            );
            for (label, policy) in jail_modes(ws.path()) {
                let policy = policy.with_read_root(dir).expect("read root");
                let mut command = Command::new(program);
                command.args(args).current_dir(ws.path());
                let (applied, output) = policy
                    .run_child_output(command)
                    .unwrap_or_else(|err| panic!("{label} {}: {err}", program.display()));
                assert_ok(
                    &format!("{label} {} {applied:?}", program.display()),
                    &output,
                );
                assert!(
                    output_text(&output).contains(expect),
                    "{label} {}: {}",
                    program.display(),
                    output_text(&output)
                );
            }
        }
        if let Some(python) = python_exe {
            // Lib\encodings already exists under the install. The read
            // root has to grant that nested file or Python cannot start.
            let dir = python.parent().expect("python directory");
            let reexec = token_jail(ws.path(), std::iter::empty::<&Path>())
                .expect("reexec")
                .with_network(false)
                .with_read_root(dir)
                .expect("read root");
            let started = Instant::now();
            let (applied, output) = reexec
                .spawn_reexec_output({
                    let mut command = Command::new(&python);
                    command
                        .args(["-c", "print('PY_OK')"])
                        .current_dir(ws.path());
                    command
                })
                .unwrap_or_else(|err| panic!("reexec python: {err}"));
            assert_python_stdlib(&format!("reexec {applied:?}"), started, &output);
            for (label, policy) in jail_modes(ws.path()) {
                let policy = policy.with_read_root(dir).expect("read root");
                let started = Instant::now();
                let (applied, output) = policy
                    .run_child_output({
                        let mut command = Command::new(&python);
                        command
                            .args(["-c", "print('PY_OK')"])
                            .current_dir(ws.path());
                        command
                    })
                    .unwrap_or_else(|err| panic!("{label} python: {err}"));
                assert_python_stdlib(&format!("{label} {applied:?}"), started, &output);
            }
        }
    });
}

#[test]
fn windows_open_run_child_hides_reads_and_keeps_network() {
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        fs::write(ws.path().join("inside.txt"), b"INSIDEOK").expect("inside");
        let outside = ws
            .path()
            .parent()
            .expect("temp parent")
            .join("workpen-hide-secret.txt");
        fs::write(&outside, b"SECRET").expect("secret");
        // A parallel jail may already have an inheritable allow on this
        // directory. The file is outside the workspace. Strip that copy.
        seal_existing_temp(&outside);
        let probe = compile_hide_probe(ws.path());
        let open = token_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("open")
            .with_network(false);
        let (applied, output) = open
            .run_child_output({
                let mut command = Command::new(&probe);
                command.current_dir(ws.path());
                command
            })
            .unwrap_or_else(|err| panic!("open run_child: {err}"));
        let text = output_text(&output);
        assert!(
            text.contains("INSIDEOK"),
            "open {applied:?} did not read the workspace: {text}"
        );
        assert!(
            !text.contains("SECRET") && !text.contains("LEAKED"),
            "open {applied:?} read outside the grant: {text}"
        );
        assert!(
            text.contains("NET_OK"),
            "open {applied:?} could not open a public address: {text}"
        );
        let blocked = token_jail(ws.path(), std::iter::empty::<&Path>()).expect("blocked");
        let (applied, output) = blocked
            .run_child_output({
                let mut command = Command::new(&probe);
                command.current_dir(ws.path());
                command
            })
            .unwrap_or_else(|err| panic!("blocked run_child: {err}"));
        let text = output_text(&output);
        assert!(
            !text.contains("NET_OK"),
            "blocked {applied:?} opened a public address: {text}"
        );
        let _ = fs::remove_file(&outside);
    });
}

fn compile_hide_probe(dir: &Path) -> PathBuf {
    let src = dir.join("hide_probe.rs");
    let exe = dir.join("hide_probe.exe");
    fs::write(
        &src,
        r#"fn main() {
    let ws = std::env::current_dir().unwrap();
    let inside = std::fs::read_to_string(ws.join("inside.txt")).unwrap_or_default();
    println!("INSIDE:{inside}");
    let parent = ws.parent().unwrap();
    let secret = std::fs::read_to_string(parent.join("workpen-hide-secret.txt")).unwrap_or_default();
    if secret.contains("SECRET") {
        println!("LEAKED:{secret}");
    }
    match std::net::TcpStream::connect_timeout(
        &"1.1.1.1:443".parse().unwrap(),
        std::time::Duration::from_secs(5),
    ) {
        Ok(_) => println!("NET_OK"),
        Err(err) => println!("NET_FAIL {err}"),
    }
}
"#,
    )
    .expect("hide probe src");
    let status = rustc_for_host_child()
        .arg("-o")
        .arg(&exe)
        .arg(&src)
        .status()
        .expect("rustc");
    assert!(status.success(), "rustc hide_probe.exe");
    exe
}

fn assert_python_stdlib(label: &str, started: Instant, output: &std::process::Output) {
    assert!(
        started.elapsed() < Duration::from_secs(180),
        "{label} python grant took {:?}",
        started.elapsed()
    );
    let text = output_text(output);
    assert!(
        text.contains("PY_OK"),
        "{label} must print PY_OK, not an encodings error: {text}"
    );
    assert!(
        !text.contains("No module named 'encodings'"),
        "{label}: {text}"
    );
}

fn user_python_exe(local: &Path) -> Option<PathBuf> {
    let root = local.join(r"Programs\Python");
    let entries = fs::read_dir(&root).ok()?;
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let exe = entry.path().join("python.exe");
        if exe.is_file() {
            found.push(exe);
        }
    }
    found.sort();
    found.pop()
}

fn wpacl_snapshot() -> Vec<String> {
    let Ok(dir) = workpen::acl_journal_directory() else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    // Token tests in other binaries share this directory. A record from
    // this process is the only one None could have written.
    let mine = format!("{:010}-", std::process::id());
    let mut names: Vec<String> = entries
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".wpacl") && name.starts_with(&mine))
        .collect();
    names.sort();
    names
}

#[test]
fn windows_backend_none_does_not_journal_or_reexec() {
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        let before = wpacl_snapshot();
        let policy = process_jail(ws.path(), std::iter::empty::<&Path>()).expect("jail");
        assert_eq!(policy.windows_backend(), workpen::WindowsBackend::None);
        let ran = ws.path().join("none-ran.txt");
        let (applied, status) = policy
            .run_child(com(|command| {
                command
                    .args(["/C", "echo ok>none-ran.txt"])
                    .current_dir(ws.path());
            }))
            .expect("none must start without the token jail");
        assert_eq!(applied, workpen::KernelApply::UserspaceOnly);
        assert!(status.success(), "{status:?}");
        assert!(ran.is_file(), "none did not start the child");
        assert_eq!(wpacl_snapshot(), before, "none wrote a wpacl record");

        let marker = ws.path().join("should-not-run");
        let err = policy
            .spawn_reexec(com(|command| {
                command
                    .args(["/C", "echo x>should-not-run"])
                    .current_dir(ws.path());
            }))
            .expect_err("none reexec");
        match err {
            KernelError::WindowsBackend(detail) => {
                assert!(
                    detail.contains("none"),
                    "reexec detail must name none: {detail}"
                );
            }
            other => panic!("expected WindowsBackend, got {other}"),
        }
        assert!(!marker.exists(), "none reexec started the child");
        assert_eq!(wpacl_snapshot(), before, "none reexec wrote a wpacl record");

        // This file is Windows-only. Feature `mxc` links the SDK, so
        // run_child reaches v1::run. A hosted runner without PSEC
        // returns that host error. Re-exec stays the token helper.
        for backend in [workpen::WindowsBackend::Mxc, workpen::WindowsBackend::Wslc] {
            let err = policy
                .clone()
                .with_windows_backend(backend)
                .run_child(com(|command| {
                    command.args(["/C", "echo no"]);
                }))
                .expect_err("container run_child");
            match err {
                KernelError::WindowsBackend(got) => {
                    #[cfg(not(feature = "mxc"))]
                    {
                        let expected = match backend {
                            workpen::WindowsBackend::Mxc => "feature mxc is off",
                            workpen::WindowsBackend::Wslc => "wslc backend is not compiled",
                            _ => panic!("loop is mxc or wslc"),
                        };
                        assert_eq!(got, expected);
                    }
                    #[cfg(feature = "mxc")]
                    {
                        if backend == workpen::WindowsBackend::Wslc {
                            assert_eq!(got, "wslc child program is a windows path");
                        } else {
                            assert!(
                                !got.is_empty()
                                    && got != "mxc sdk is not linked"
                                    && got != "wslc sdk is not linked"
                                    && !got.starts_with("feature "),
                                "{backend:?} linked run_child: {got}"
                            );
                        }
                    }
                }
                other => panic!("{backend:?} run_child fell through: {other}"),
            }
            let reexec_detail = match backend {
                workpen::WindowsBackend::Mxc => {
                    if cfg!(feature = "mxc") {
                        "windows backend mxc does not re-exec"
                    } else {
                        "feature mxc is off"
                    }
                }
                workpen::WindowsBackend::Wslc => {
                    if cfg!(feature = "mxc") {
                        "windows backend wslc does not re-exec"
                    } else {
                        "wslc backend is not compiled"
                    }
                }
                _ => panic!("loop is mxc or wslc"),
            };
            let err = policy
                .clone()
                .with_windows_backend(backend)
                .spawn_reexec(com(|command| {
                    command.args(["/C", "echo no"]);
                }))
                .expect_err("container reexec");
            match err {
                KernelError::WindowsBackend(got) => assert_eq!(got, reexec_detail),
                other => panic!("{backend:?} reexec fell through: {other}"),
            }
        }
        #[cfg(not(feature = "docker"))]
        let docker_run = "feature docker is off";
        #[cfg(feature = "docker")]
        let docker_run = "cmd builtin is not run in docker";
        #[cfg(not(feature = "docker"))]
        let docker_reexec = "feature docker is off";
        #[cfg(feature = "docker")]
        let docker_reexec = "docker backend does not re-exec";
        let err = policy
            .clone()
            .with_windows_backend(workpen::WindowsBackend::Docker)
            .run_child(com(|command| {
                command.args(["/C", "echo no"]);
            }))
            .expect_err("docker run_child");
        match err {
            KernelError::WindowsBackend(got) => assert_eq!(got, docker_run),
            other => panic!("docker run_child fell through: {other}"),
        }
        let err = policy
            .clone()
            .with_windows_backend(workpen::WindowsBackend::Docker)
            .spawn_reexec(com(|command| {
                command.args(["/C", "echo no"]);
            }))
            .expect_err("docker reexec");
        match err {
            KernelError::WindowsBackend(got) => assert_eq!(got, docker_reexec),
            other => panic!("docker reexec fell through: {other}"),
        }
        assert_eq!(
            wpacl_snapshot(),
            before,
            "unbuilt backend wrote a wpacl record"
        );
    });
}

fn git_bash() -> Option<PathBuf> {
    let mut candidates = vec![PathBuf::from(r"C:\Program Files\Git\usr\bin\bash.exe")];
    if let Some(root) = std::env::var_os("ProgramFiles") {
        candidates.push(PathBuf::from(root).join(r"Git\usr\bin\bash.exe"));
    }
    candidates.into_iter().find(|path| path.is_file())
}

fn code_is_av(status: &std::process::ExitStatus) -> bool {
    status.code() == Some(-1_073_741_819)
}

fn assert_not_started(err: &KernelError) {
    let text = err.to_string();
    assert!(text.contains("msys-2.0.dll"), "{text}");
    assert!(text.contains("child was not started"), "{text}");
    assert!(!text.contains("C0000005"), "{text}");
}

struct EnvFlag(&'static str);

impl EnvFlag {
    fn set(name: &'static str) -> Self {
        unsafe { std::env::set_var(name, "1") };
        Self(name)
    }
}

impl Drop for EnvFlag {
    fn drop(&mut self) {
        unsafe { std::env::remove_var(self.0) };
    }
}

struct KillChild(Option<std::process::Child>);

impl Drop for KillChild {
    fn drop(&mut self) {
        let Some(mut child) = self.0.take() else {
            return;
        };
        // `sleep` is a separate `sleep.exe`. Killing bash leaves it
        // running, and nextest reports that as a leak.
        let _ = Command::new("taskkill")
            .args(["/PID", &child.id().to_string(), "/T", "/F"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        let _ = child.wait();
    }
}

fn assert_growth(bash: &Path, ws: &Path, index: usize) {
    let run = || {
        open_policy(ws)
            .spawn_reexec_timeout_output(bash_cmd(bash, GROWTH), Duration::from_secs(45))
            .unwrap_or_else(|err| panic!("growth {index}: {err}"))
    };
    let mut ran = run();
    if !ran.1.status.success() && !code_is_av(&ran.1.status) {
        ran = run();
    }
    let (_applied, output, timed_out) = ran;
    assert!(!timed_out, "growth {index} timed out");
    assert!(
        output.status.success() && !code_is_av(&output.status),
        "growth {index} {:?} {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout.len(), 1 << 26, "growth {index} length");
}

fn bash_cmd(bash: &Path, script: &str) -> Command {
    let mut command = Command::new(bash);
    command.args(["--noprofile", "--norc", "-c", script]);
    command
}

const GROWTH: &str =
    "s=x; i=0; while [ \"$i\" -lt 26 ]; do s=$s$s; i=$((i+1)); done; printf '%s' \"$s\"";

fn open_policy(ws: &Path) -> workpen::KernelPolicy {
    token_jail(ws, std::iter::empty::<&Path>())
        .expect("jail")
        .with_network(false)
}

fn blocked_policy(ws: &Path) -> workpen::KernelPolicy {
    token_jail(ws, std::iter::empty::<&Path>())
        .expect("jail")
        .with_windows_backend(workpen::WindowsBackend::Token)
        .with_network(true)
}

#[test]
fn windows_jail_retries_when_cygheap_window_is_blocked() {
    with_jail_lock(|| {
        let Some(bash) = git_bash() else {
            eprintln!("skip: Git usr\\bin\\bash.exe is not installed");
            return;
        };
        let dir = TempDir::new().expect("cygheap releases");
        let log = dir.path().join("releases.txt");
        unsafe {
            std::env::set_var("WORKPEN_TEST_OCCUPY_CYGHEAP", "1");
            std::env::set_var("WORKPEN_TEST_CYGHEAP_RELEASES", &log);
        }
        struct ClearOccupy;
        impl Drop for ClearOccupy {
            fn drop(&mut self) {
                unsafe {
                    std::env::remove_var("WORKPEN_TEST_OCCUPY_CYGHEAP");
                    std::env::remove_var("WORKPEN_TEST_CYGHEAP_RELEASES");
                }
            }
        }
        let _clear = ClearOccupy;
        let ws = TempDir::new().expect("workspace");
        let policy = open_policy(ws.path());
        let (_applied, output, timed_out) = policy
            .spawn_reexec_timeout_output(bash_cmd(&bash, "echo ok"), Duration::from_secs(45))
            .unwrap_or_else(|err| panic!("occupied cygheap: {err}"));
        assert!(!timed_out, "occupied cygheap timed out");
        assert!(
            output.status.success() && !code_is_av(&output.status),
            "occupied cygheap {:?} {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output_text(&output).contains("ok"),
            "{}",
            output_text(&output)
        );
        let releases = fs::read_to_string(&log).unwrap_or_default();
        assert!(
            releases.lines().any(|line| line == "released"),
            "blocked process was resumed: {releases:?}"
        );
    });
}

#[test]
fn windows_jail_private_msys_copy_while_bash_is_loaded() {
    with_jail_lock(|| {
        let Some(bash) = git_bash() else {
            eprintln!("skip: Git usr\\bin\\bash.exe is not installed");
            return;
        };
        let holder = bash_cmd(&bash, "sleep 180").spawn().expect("outside bash");
        let _holder = KillChild(Some(holder));
        let ws = TempDir::new().expect("workspace");
        let trace = ws.path().join("trace.txt");
        unsafe { std::env::set_var("WORKPEN_TEST_MSYS_TRACE", &trace) };
        struct ClearTrace;
        impl Drop for ClearTrace {
            fn drop(&mut self) {
                unsafe { std::env::remove_var("WORKPEN_TEST_MSYS_TRACE") };
            }
        }
        let _clear = ClearTrace;
        let policy = open_policy(ws.path());
        let (_applied, output, timed_out) = policy
            .spawn_reexec_timeout_output(bash_cmd(&bash, "echo ok"), Duration::from_secs(45))
            .unwrap_or_else(|err| panic!("echo: {err}"));
        assert!(!timed_out, "echo timed out");
        assert!(output.status.success() && !code_is_av(&output.status));
        assert!(
            output_text(&output).contains("ok"),
            "{}",
            output_text(&output)
        );
        let traced = fs::read_to_string(&trace).unwrap_or_default();
        let lower = traced.to_ascii_lowercase();
        assert!(lower.contains("bash.exe"), "{traced}");
        assert!(lower.contains("msys-2.0.dll"), "{traced}");
        assert!(lower.contains("workpen-"), "{traced}");
        assert!(lower.contains("mapped="), "{traced}");
        assert!(!lower.contains("\\git\\usr\\bin\\"), "{traced}");
        unsafe { std::env::remove_var("WORKPEN_TEST_MSYS_TRACE") };
        std::thread::scope(|scope| {
            for index in 0..6 {
                let bash = &bash;
                let ws = ws.path();
                scope.spawn(move || {
                    let policy = open_policy(ws);
                    let (_applied, output, timed_out) = policy
                        .spawn_reexec_timeout_output(
                            bash_cmd(bash, "echo ok"),
                            Duration::from_secs(45),
                        )
                        .unwrap_or_else(|err| panic!("echo {index}: {err}"));
                    assert!(!timed_out, "echo {index} timed out");
                    assert!(
                        output.status.success() && !code_is_av(&output.status),
                        "echo {index} {:?} {}",
                        output.status.code(),
                        String::from_utf8_lossy(&output.stderr)
                    );
                    assert!(
                        output_text(&output).contains("ok"),
                        "echo {index}: {}",
                        output_text(&output)
                    );
                });
            }
        });
        for _wave in 0..4 {
            std::thread::scope(|scope| {
                for index in 0..6 {
                    let bash = &bash;
                    let ws = ws.path();
                    scope.spawn(move || assert_growth(bash, ws, index));
                }
            });
        }
        let outside = TempDir::new().expect("outside");
        let hidden = outside.path().join("secret.txt");
        fs::write(&hidden, b"OUTSIDE-SECRET").expect("outside");
        let policy = open_policy(ws.path());
        let (_applied, output) = policy
            .run_child_output(type_hidden(&hidden))
            .unwrap_or_else(|err| panic!("outside: {err}"));
        assert!(!output.status.success(), "{}", output_text(&output));
        assert!(!output_text(&output).contains("OUTSIDE-SECRET"));
        let profile = TempDir::new().expect("profile");
        unsafe { std::env::set_var("USERPROFILE", profile.path()) };
        let secret = profile.path().join(".ssh").join("secret.txt");
        fs::create_dir_all(secret.parent().expect("ssh")).expect("ssh");
        fs::write(&secret, b"secret-bytes").expect("secret");
        let policy = open_policy(ws.path());
        let (_applied, output) = policy
            .run_child_output(type_hidden(&secret))
            .unwrap_or_else(|err| panic!("secret: {err}"));
        assert!(!output.status.success(), "{}", output_text(&output));
        assert!(!output_text(&output).contains("secret-bytes"));
    });
}

#[test]
fn windows_jail_private_bash_does_not_warn_about_tmp() {
    with_jail_lock(|| {
        let Some(bash) = git_bash() else {
            eprintln!("skip: Git usr\\bin\\bash.exe is not installed");
            return;
        };
        let ws = TempDir::new().expect("workspace");
        let policy = open_policy(ws.path());
        let (_applied, output, timed_out) = policy
            .spawn_reexec_timeout_output(bash_cmd(&bash, "echo ok"), Duration::from_secs(45))
            .unwrap_or_else(|err| panic!("echo: {err}"));
        assert!(!timed_out, "echo timed out");
        assert!(output.status.success() && !code_is_av(&output.status));
        let text = output_text(&output);
        assert!(text.contains("ok"), "{text}");
        assert!(!text.contains("could not find /tmp"), "{text}");
    });
}

/// Two token jails start Git bash before either echo has exited.
#[test]
fn windows_jail_two_git_bash_overlap() {
    with_jail_lock(|| {
        let Some(bash) = git_bash() else {
            eprintln!("skip: Git usr\\bin\\bash.exe is not installed");
            return;
        };
        let dll = bash.parent().expect("usr bin").join("msys-2.0.dll");
        if !dll.is_file() {
            eprintln!("skip: msys-2.0.dll is not installed");
            return;
        }
        let left = TempDir::new().expect("left workspace");
        let right = TempDir::new().expect("right workspace");
        let bash = Arc::new(bash);
        let start = Arc::new(std::sync::Barrier::new(2));
        let mut outcomes = [None, None];
        std::thread::scope(|scope| {
            let mut joins = Vec::new();
            for ws in [left.path(), right.path()] {
                let bash = Arc::clone(&bash);
                let start = Arc::clone(&start);
                let ws = ws.to_path_buf();
                joins.push(scope.spawn(move || {
                    let policy = process_jail(&ws, std::iter::empty::<&Path>())
                        .expect("jail")
                        .with_windows_backend(workpen::WindowsBackend::Token)
                        .with_network(false);
                    start.wait();
                    policy.spawn_reexec_timeout_output(
                        bash_cmd(&bash, "echo BASH_OK"),
                        Duration::from_secs(20),
                    )
                }));
            }
            for (slot, join) in outcomes.iter_mut().zip(joins) {
                *slot = Some(join.join().expect("overlap thread"));
            }
        });
        for (index, outcome) in outcomes.into_iter().enumerate() {
            let (_applied, output, timed_out) = outcome
                .expect("outcome")
                .unwrap_or_else(|err| panic!("bash {index}: {err}"));
            let text = output_text(&output);
            assert!(!timed_out, "bash {index} timed out: {text}");
            assert!(
                output.status.success() && !code_is_av(&output.status),
                "bash {index} status {:?} {text}",
                output.status.code()
            );
            assert!(
                String::from_utf8_lossy(&output.stdout).contains("BASH_OK"),
                "bash {index} stdout: {text}"
            );
        }
    });
}

/// Two processes so each jail has its own package SID.
fn overlap_git_version_child(ws: &Path, ready: &Path, go: &Path, out: &Path) {
    let Some(bash) = git_bash() else {
        fs::write(out, "skip: Git usr\\bin\\bash.exe is not installed").expect("out");
        return;
    };
    fs::write(ready, b"ready").expect("ready");
    let wait_go = Instant::now();
    while !go.is_file() {
        if wait_go.elapsed() > Duration::from_secs(20) {
            fs::write(out, "go file was not created").expect("out");
            std::process::exit(1);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let policy = token_jail(ws, std::iter::empty::<&Path>())
        .expect("jail")
        .with_network(true);
    let mut command = bash_cmd(&bash, "git --version");
    command.env("PATH", overlap_git_path(bash.parent().expect("usr bin")));
    command.current_dir(ws);
    let result = policy.run_child_timeout_output(command, Duration::from_secs(45));
    match result {
        Ok((_applied, output, timed_out)) => {
            let text = output_text(&output);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let body = format!(
                "timed_out={timed_out} status={:?}\nstdout:{stdout}\ntext:{text}",
                output.status.code()
            );
            fs::write(out, &body).expect("out");
            if timed_out
                || !output.status.success()
                || code_is_av(&output.status)
                || !stdout.contains("git version")
            {
                std::process::exit(1);
            }
        }
        Err(err) => {
            fs::write(out, format!("run_child: {err}")).expect("out");
            std::process::exit(1);
        }
    }
}

fn overlap_git_path(usr: &Path) -> std::ffi::OsString {
    let mut path = std::ffi::OsString::from(usr);
    path.push(";");
    if let Some(root) = usr.parent().and_then(Path::parent) {
        path.push(root.join("mingw64").join("bin"));
        path.push(";");
        path.push(root.join("cmd"));
        path.push(";");
    }
    if let Some(rest) = std::env::var_os("PATH") {
        path.push(rest);
    }
    path
}

fn spawn_overlap_git_helper(ws: &Path, ready: &Path, go: &Path, out: &Path) -> std::process::Child {
    let exe = std::env::current_exe().expect("test exe");
    let mut child = Command::new(&exe);
    child.env("WORKPEN_TEST_OVERLAP_GIT_WS", ws);
    child.env("WORKPEN_TEST_OVERLAP_GIT_READY", ready);
    child.env("WORKPEN_TEST_OVERLAP_GIT_GO", go);
    child.env("WORKPEN_TEST_OVERLAP_GIT_OUT", out);
    child.args([
        "windows_jail_two_processes_overlap_git_version",
        "--exact",
        "--test-threads=1",
        "--nocapture",
    ]);
    child.spawn().expect("spawn overlap helper")
}

/// Two processes overlap `git --version` in Git bash. Both must exit 0
/// with a git version line. Permission denied on /mingw64/bin/git is a
/// failure.
#[test]
fn windows_jail_two_processes_overlap_git_version() {
    if let (Some(ws), Some(ready), Some(go), Some(out)) = (
        std::env::var_os("WORKPEN_TEST_OVERLAP_GIT_WS"),
        std::env::var_os("WORKPEN_TEST_OVERLAP_GIT_READY"),
        std::env::var_os("WORKPEN_TEST_OVERLAP_GIT_GO"),
        std::env::var_os("WORKPEN_TEST_OVERLAP_GIT_OUT"),
    ) {
        overlap_git_version_child(
            Path::new(&ws),
            Path::new(&ready),
            Path::new(&go),
            Path::new(&out),
        );
        return;
    }
    with_jail_lock(|| {
        let Some(bash) = git_bash() else {
            eprintln!("skip: Git usr\\bin\\bash.exe is not installed");
            return;
        };
        let dll = bash.parent().expect("usr bin").join("msys-2.0.dll");
        if !dll.is_file() {
            eprintln!("skip: msys-2.0.dll is not installed");
            return;
        }
        for round in 0..8 {
            let left = TempDir::new().expect("left workspace");
            let right = TempDir::new().expect("right workspace");
            let ready_a = left.path().join("ready.txt");
            let ready_b = right.path().join("ready.txt");
            let go = left.path().join("go.txt");
            let out_a = left.path().join("out.txt");
            let out_b = right.path().join("out.txt");
            let mut child_a = spawn_overlap_git_helper(left.path(), &ready_a, &go, &out_a);
            let mut child_b = spawn_overlap_git_helper(right.path(), &ready_b, &go, &out_b);
            let wait_ready = Instant::now();
            while !ready_a.is_file() || !ready_b.is_file() {
                if wait_ready.elapsed() > Duration::from_secs(30) {
                    let _ = child_a.kill();
                    let _ = child_b.kill();
                    panic!("round {round}: helper did not become ready");
                }
                if let Some(status) = child_a.try_wait().expect("try_wait a") {
                    let _ = child_b.kill();
                    panic!(
                        "round {round}: helper a exited before go ({status}): {}",
                        fs::read_to_string(&out_a).unwrap_or_default()
                    );
                }
                if let Some(status) = child_b.try_wait().expect("try_wait b") {
                    let _ = child_a.kill();
                    panic!(
                        "round {round}: helper b exited before go ({status}): {}",
                        fs::read_to_string(&out_b).unwrap_or_default()
                    );
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            fs::write(&go, b"go").expect("go");
            let status_a = child_a.wait().expect("wait a");
            let status_b = child_b.wait().expect("wait b");
            let text_a = fs::read_to_string(&out_a).unwrap_or_default();
            let text_b = fs::read_to_string(&out_b).unwrap_or_default();
            assert!(status_a.success(), "round {round} a: {status_a} {text_a}");
            assert!(status_b.success(), "round {round} b: {status_b} {text_b}");
            assert!(
                text_a.contains("git version"),
                "round {round} a stdout must contain a git version line: {text_a}"
            );
            assert!(
                text_b.contains("git version"),
                "round {round} b stdout must contain a git version line: {text_b}"
            );
        }
    });
}

#[test]
fn windows_jail_msys_copy_failure_does_not_start() {
    with_jail_lock(|| {
        let Some(bash) = git_bash() else {
            eprintln!("skip: Git usr\\bin\\bash.exe is not installed");
            return;
        };
        let ws = TempDir::new().expect("workspace");
        let policy = open_policy(ws.path());
        for flag in [
            "WORKPEN_TEST_MSYS_COPY_FAIL",
            "WORKPEN_TEST_MSYS_FILEINFO_FAIL",
        ] {
            let _flag = EnvFlag::set(flag);
            let err = policy
                .spawn_reexec_timeout_output(bash_cmd(&bash, "echo ok"), Duration::from_secs(20))
                .expect_err(flag);
            assert_not_started(&err);
        }
    });
}

#[test]
fn windows_jail_msys_belt_does_not_resume() {
    with_jail_lock(|| {
        let Some(bash) = git_bash() else {
            eprintln!("skip: Git usr\\bin\\bash.exe is not installed");
            return;
        };
        let ws = TempDir::new().expect("workspace");
        let policy = open_policy(ws.path());
        let _flag = EnvFlag::set("WORKPEN_TEST_MSYS_BELT");
        let err = policy
            .spawn_reexec_timeout_output(bash_cmd(&bash, "echo ok"), Duration::from_secs(20))
            .expect_err("belt");
        assert_not_started(&err);
    });
}

#[test]
fn windows_jail_cmd_does_not_start_the_system_bash() {
    with_jail_lock(|| {
        let Some(bash) = git_bash() else {
            eprintln!("skip: Git usr\\bin\\bash.exe is not installed");
            return;
        };
        let short = short_path(&bash);
        let ws = TempDir::new().expect("workspace");
        let trace = ws.path().join("trace.txt");
        unsafe { std::env::set_var("WORKPEN_TEST_MSYS_TRACE", &trace) };
        struct ClearTrace;
        impl Drop for ClearTrace {
            fn drop(&mut self) {
                unsafe { std::env::remove_var("WORKPEN_TEST_MSYS_TRACE") };
            }
        }
        let _clear = ClearTrace;
        let policy = blocked_policy(ws.path());
        let mut command = Command::new(cmd());
        command
            .args(["/d", "/c"])
            .arg(&short)
            .args(["--noprofile", "--norc", "-c", "echo FROM_CMD"])
            .current_dir(ws.path());
        let (_applied, output, timed_out) = policy
            .spawn_reexec_timeout_output(command, Duration::from_secs(45))
            .unwrap_or_else(|err| panic!("cmd bash: {err}"));
        assert!(!timed_out, "cmd bash timed out");
        let text = output_text(&output);
        assert!(
            !code_is_av(&output.status),
            "status {:?} {text}",
            output.status.code()
        );
        assert!(output.status.success(), "{text}");
        assert!(text.contains("FROM_CMD"), "{text}");
        let traced = fs::read_to_string(&trace).unwrap_or_default();
        let lower = traced.to_ascii_lowercase();
        assert!(lower.contains("bash.exe"), "{traced}");
        assert!(lower.contains("workpen-"), "{traced}");
        assert!(!lower.contains("\\git\\usr\\bin\\"), "{traced}");
    });
}

fn short_path(path: &Path) -> PathBuf {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    unsafe extern "system" {
        fn GetShortPathNameW(long: *const u16, short: *mut u16, size: u32) -> u32;
    }
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut buf = vec![0u16; 4096];
    let n = unsafe { GetShortPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if n == 0 || n as usize >= buf.len() {
        return path.to_path_buf();
    }
    buf.truncate(n as usize);
    PathBuf::from(std::ffi::OsString::from_wide(&buf))
}

#[test]
fn windows_jail_bash_ls_lists_the_workspace() {
    with_jail_lock(|| {
        let Some(bash) = git_bash() else {
            eprintln!("skip: Git usr\\bin\\bash.exe is not installed");
            return;
        };
        let ws = TempDir::new().expect("workspace");
        fs::write(ws.path().join("inside.txt"), b"x\n").expect("inside");
        let trace = ws.path().join("trace.txt");
        unsafe { std::env::set_var("WORKPEN_TEST_MSYS_TRACE", &trace) };
        struct ClearTrace;
        impl Drop for ClearTrace {
            fn drop(&mut self) {
                unsafe { std::env::remove_var("WORKPEN_TEST_MSYS_TRACE") };
            }
        }
        let _clear = ClearTrace;
        let policy = open_policy(ws.path());
        let mut command = bash_ls(&bash);
        command.current_dir(ws.path());
        let (_applied, output, timed_out) = policy
            .spawn_reexec_timeout_output(command, Duration::from_secs(45))
            .unwrap_or_else(|err| panic!("ls: {err}"));
        assert!(!timed_out, "ls timed out");
        let text = output_text(&output);
        let traced = fs::read_to_string(&trace).unwrap_or_default();
        assert!(
            output.status.success() && !code_is_av(&output.status),
            "status {:?} {text} trace={traced}",
            output.status.code()
        );
        assert!(text.contains("inside.txt"), "{text}");
        assert!(!text.contains("msys descendant was not started"), "{text}");
        let lower = traced.to_ascii_lowercase();
        assert!(lower.contains("ls.exe"), "{traced}");
        assert!(lower.contains("workpen-"), "{traced}");
        assert!(!lower.contains("\\git\\usr\\bin\\"), "{traced}");
    });
}

/// `workpen run` defaults to a blocked network (`with_network(true)`).
#[test]
fn windows_jail_blocked_network_bash_ls_lists_the_workspace() {
    with_jail_lock(|| {
        let Some(bash) = git_bash() else {
            eprintln!("skip: Git usr\\bin\\bash.exe is not installed");
            return;
        };
        let ws = TempDir::new().expect("workspace");
        fs::write(ws.path().join("inside.txt"), b"x\n").expect("inside");
        let trace = ws.path().join("trace.txt");
        unsafe { std::env::set_var("WORKPEN_TEST_MSYS_TRACE", &trace) };
        struct ClearTrace;
        impl Drop for ClearTrace {
            fn drop(&mut self) {
                unsafe { std::env::remove_var("WORKPEN_TEST_MSYS_TRACE") };
            }
        }
        let _clear = ClearTrace;
        let policy = blocked_policy(ws.path());
        let mut command = bash_ls(&bash);
        command.current_dir(ws.path());
        let (_applied, output, timed_out) = policy
            .spawn_reexec_timeout_output(command, Duration::from_secs(45))
            .unwrap_or_else(|err| panic!("blocked ls: {err}"));
        assert!(!timed_out, "blocked ls timed out");
        let text = output_text(&output);
        let traced = fs::read_to_string(&trace).unwrap_or_default();
        assert!(
            output.status.success() && !code_is_av(&output.status),
            "status {:?} {text} trace={traced}",
            output.status.code()
        );
        assert!(text.contains("inside.txt"), "{text}");
        assert!(!text.contains("msys descendant was not started"), "{text}");
        let lower = traced.to_ascii_lowercase();
        assert!(lower.contains("ls.exe"), "{traced}");
        assert!(lower.contains("workpen-"), "{traced}");
        assert!(!lower.contains("\\git\\usr\\bin\\"), "{traced}");
    });
}

#[test]
fn windows_jail_bash_git_version_still_runs() {
    with_jail_lock(|| {
        let Some(bash) = git_bash() else {
            eprintln!("skip: Git usr\\bin\\bash.exe is not installed");
            return;
        };
        let ws = TempDir::new().expect("workspace");
        let policy = open_policy(ws.path());
        let mut command = bash_cmd(&bash, "git --version");
        let usr = bash.parent().expect("usr bin");
        let mut path = std::ffi::OsString::from(usr);
        path.push(";");
        if let Some(rest) = std::env::var_os("PATH") {
            path.push(rest);
        }
        command.env("PATH", path);
        command.current_dir(ws.path());
        let (_applied, output, timed_out) = policy
            .spawn_reexec_timeout_output(command, Duration::from_secs(45))
            .unwrap_or_else(|err| panic!("git: {err}"));
        assert!(!timed_out, "git timed out");
        let text = output_text(&output);
        assert!(
            output.status.success() && !code_is_av(&output.status),
            "status {:?} {text}",
            output.status.code()
        );
        assert!(text.contains("git version"), "{text}");
        assert!(!text.contains("msys descendant was not started"), "{text}");
    });
}

fn bash_ls(bash: &Path) -> Command {
    let usr = bash.parent().expect("usr bin");
    let mut path = std::ffi::OsString::from(usr);
    path.push(";");
    if let Some(rest) = std::env::var_os("PATH") {
        path.push(rest);
    }
    let mut command = bash_cmd(bash, "ls");
    command.env("PATH", path);
    command
}

#[test]
fn windows_jail_ls_root_uses_private_copy() {
    with_jail_lock(|| {
        let Some(ls) = git_ls() else {
            eprintln!("skip: Git usr\\bin\\ls.exe is not installed");
            return;
        };
        let ws = DriveRootRepo::new();
        fs::write(ws.path().join("inside.txt"), b"x\n").expect("inside");
        let trace = ws.path().join("trace.txt");
        unsafe { std::env::set_var("WORKPEN_TEST_MSYS_TRACE", &trace) };
        struct ClearTrace;
        impl Drop for ClearTrace {
            fn drop(&mut self) {
                unsafe { std::env::remove_var("WORKPEN_TEST_MSYS_TRACE") };
            }
        }
        let _clear = ClearTrace;
        let policy = open_policy(ws.path());
        let mut list = Command::new(&ls);
        list.arg("inside.txt")
            .current_dir(ws.path())
            .env("HOME", ws.path())
            .env("USERPROFILE", ws.path());
        let (applied, output) = policy
            .run_child_output(list)
            .unwrap_or_else(|err| panic!("{err}"));
        assert_ok(&format!("ls {applied:?}"), &output);
        assert!(!code_is_av(&output.status), "{:?}", output.status.code());
        assert!(output_text(&output).contains("inside.txt"));
        assert!(!output_text(&output).contains("TokenDefaultDacl"));
        let traced = fs::read_to_string(&trace).expect("trace");
        let mut lines = traced.lines();
        let exe = lines.next().unwrap_or("");
        let dll = lines.next().unwrap_or("");
        assert!(exe.to_ascii_lowercase().ends_with("ls.exe"), "{exe}");
        assert!(dll.to_ascii_lowercase().ends_with("msys-2.0.dll"), "{dll}");
        assert!(
            !exe.to_ascii_lowercase().contains("\\git\\usr\\bin\\"),
            "{exe}"
        );
    });
}

#[test]
fn windows_jail_blocked_msys_resume_event() {
    with_jail_lock(|| {
        let Some(bash) = git_bash() else {
            eprintln!("skip: Git usr\\bin\\bash.exe is not installed");
            return;
        };
        let ws = TempDir::new().expect("workspace");
        let policy = blocked_policy(ws.path());
        let (_applied, status) = policy
            .run_child(bash_cmd(&bash, "echo ok"))
            .unwrap_or_else(|err| panic!("inherit: {err}"));
        assert!(status.success(), "{status:?}");
        let (_applied, status) = policy
            .run_child_forward(bash_cmd(&bash, "echo ok"))
            .unwrap_or_else(|err| panic!("forward: {err}"));
        assert!(status.success(), "{status:?}");
        {
            let _flag = EnvFlag::set("WORKPEN_TEST_MSYS_COPY_FAIL");
            let err = policy
                .run_child(bash_cmd(&bash, "echo ok"))
                .expect_err("copy");
            assert_not_started(&err);
        }
        {
            let _flag = EnvFlag::set("WORKPEN_TEST_MSYS_NO_RESUME_EVENT");
            let err = policy
                .run_child(bash_cmd(&bash, "echo ok"))
                .expect_err("inherit event");
            assert_not_started(&err);
            let err = policy
                .run_child_forward(bash_cmd(&bash, "echo ok"))
                .expect_err("forward event");
            assert_not_started(&err);
        }
        let script = "printf x > \"$TEMP/msys-not-started\"; exit 1";
        let (_applied, status) = policy
            .run_child(bash_cmd(&bash, script))
            .unwrap_or_else(|err| panic!("exit 1 inherit: {err}"));
        assert_eq!(status.code(), Some(1), "{status:?}");
        let (_applied, status) = policy
            .run_child_forward(bash_cmd(&bash, script))
            .unwrap_or_else(|err| panic!("exit 1 forward: {err}"));
        assert_eq!(status.code(), Some(1), "{status:?}");
    });
}

#[test]
fn windows_write_deny_blocks_write_and_leaves_the_file_readable() {
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        let nested = ws.path().join("nested");
        fs::create_dir(&nested).expect("nested");
        let secret = nested.join("keep.txt");
        fs::write(&secret, b"keep").expect("file");
        let policy = token_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_deny(&secret)
            .expect("deny");
        let (_applied, output) = policy
            .run_child_output(com(|command| {
                command
                    .current_dir(ws.path())
                    .args(["/C", "type nested\\keep.txt"]);
            }))
            .expect("read");
        assert!(
            output.status.success() && output.stdout.windows(4).any(|chunk| chunk == b"keep"),
            "{}",
            output_text(&output)
        );
        policy
            .run_child(com(|command| {
                command
                    .current_dir(ws.path())
                    .args(["/C", "echo overwrite> nested\\keep.txt"]);
            }))
            .expect("write spawn");
        assert_eq!(fs::read(&secret).expect("after write"), b"keep");
        policy
            .run_child(com(|command| {
                command
                    .current_dir(ws.path())
                    .args(["/C", "del /f /q nested\\keep.txt"]);
            }))
            .expect("delete spawn");
        assert_eq!(fs::read(&secret).expect("after delete"), b"keep");
    });
}

const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFF_FFFF;

fn file_attributes(path: &Path) -> u32 {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFileAttributesW(name: *const u16) -> u32;
    }
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    unsafe { GetFileAttributesW(wide.as_ptr()) }
}

fn readonly_bit(path: &Path) -> bool {
    let attrs = file_attributes(path);
    assert_ne!(
        attrs,
        INVALID_FILE_ATTRIBUTES,
        "GetFileAttributesW failed for {}",
        path.display()
    );
    attrs & FILE_ATTRIBUTE_READONLY != 0
}

fn file_write_deny_survives_delete_child(jail: impl Fn(&Path) -> workpen::KernelPolicy) {
    let ws = TempDir::new().expect("workspace");
    let nested = ws.path().join("nested");
    fs::create_dir(&nested).expect("nested");
    let secret = nested.join("keep.txt");
    fs::write(&secret, b"keep").expect("file");
    assert!(!readonly_bit(&secret), "the file starts writable");

    let policy = jail(ws.path()).with_write_deny(&secret).expect("deny");
    let (_applied, output) = policy
        .run_child_output(com(|command| {
            command
                .current_dir(ws.path())
                .args(["/C", "type nested\\keep.txt"]);
        }))
        .expect("read");
    assert!(
        output.status.success() && output.stdout.windows(4).any(|chunk| chunk == b"keep"),
        "{}",
        output_text(&output)
    );
    policy
        .run_child(com(|command| {
            command
                .current_dir(ws.path())
                .args(["/C", "echo overwrite> nested\\keep.txt"]);
        }))
        .expect("write spawn");
    assert_eq!(fs::read(&secret).expect("after write"), b"keep");
    policy
        .run_child(com(|command| {
            command
                .current_dir(ws.path())
                .args(["/C", "del /f /q nested\\keep.txt"]);
        }))
        .expect("delete spawn");
    assert_eq!(fs::read(&secret).expect("after delete"), b"keep");

    let sleeper = compile_ready_sleeper(ws.path(), 30);
    let hold = jail(ws.path()).with_write_deny(&secret).expect("hold");
    let ready = ws.path().join("ready.txt");
    let ws_path = ws.path().to_path_buf();
    let holder = std::thread::spawn(move || {
        let mut cmd = Command::new(sleeper);
        cmd.current_dir(&ws_path);
        hold.run_child_timeout(cmd, Duration::from_secs(5))
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    while !ready.exists() {
        if holder.is_finished() {
            let ended = holder.join().expect("holder");
            panic!("holder exited before ready.txt: {ended:?}");
        }
        assert!(
            Instant::now() < deadline,
            "ready.txt was not created while the child was blocked"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        readonly_bit(&secret),
        "FILE_ATTRIBUTE_READONLY must be set while the child is blocked"
    );
    let ended = holder.join().expect("holder");
    assert!(
        matches!(ended, Err(KernelError::Timeout)),
        "the hold must hit the timeout, got {ended:?}"
    );
    assert!(
        !readonly_bit(&secret),
        "the read-only bit must be clear after the jail returns"
    );

    let already = nested.join("already.txt");
    fs::write(&already, b"ro").expect("already");
    let mut perms = fs::metadata(&already).expect("meta").permissions();
    perms.set_readonly(true);
    fs::set_permissions(&already, perms).expect("set readonly");
    assert!(readonly_bit(&already), "precondition");
    let policy = jail(ws.path())
        .with_write_deny(&already)
        .expect("already deny");
    policy
        .run_child(com(|command| {
            command.current_dir(ws.path()).args(["/C", "echo hi"]);
        }))
        .expect("already child");
    assert!(
        readonly_bit(&already),
        "a file that was already read-only stays read-only"
    );

    let sub = nested.join("sub");
    fs::create_dir(&sub).expect("sub");
    let child = sub.join("keep.txt");
    fs::write(&child, b"keep").expect("child");
    let dir_before = file_attributes(&sub);
    assert_ne!(dir_before, INVALID_FILE_ATTRIBUTES);
    let policy = jail(ws.path()).with_write_deny(&sub).expect("dir deny");
    policy
        .run_child(com(|command| {
            command.current_dir(ws.path()).args([
                "/C",
                "echo x> nested\\sub\\new.txt & del /f /q nested\\sub\\keep.txt",
            ]);
        }))
        .expect("dir child");
    assert!(
        !sub.join("new.txt").exists(),
        "a directory write deny must block a new name"
    );
    assert_eq!(fs::read(&child).expect("child bytes"), b"keep");
    assert_eq!(
        file_attributes(&sub),
        dir_before,
        "a directory deny must not change the attribute bit"
    );

    let deep = nested.join("deep");
    let deep_sub = deep.join("sub");
    fs::create_dir_all(&deep_sub).expect("deep sub");
    let deep_file = deep_sub.join("keep.txt");
    fs::write(&deep_file, b"deep").expect("deep file");
    let policy = jail(ws.path()).with_write_deny(&deep).expect("deep deny");
    policy
        .run_child(com(|command| {
            command
                .current_dir(ws.path())
                .args(["/C", "del /f /q nested\\deep\\sub\\keep.txt"]);
        }))
        .expect("deep child");
    assert_eq!(
        fs::read(&deep_file).expect("nested file bytes"),
        b"deep",
        "a nested file under a directory write deny cannot be deleted"
    );

    let missing = ws.path().join("missing-write-deny");
    assert!(!missing.exists());
    let policy = jail(ws.path())
        .with_write_deny(&missing)
        .expect("missing stored");
    assert!(
        !missing.exists(),
        "with_write_deny must not create a missing path"
    );
    policy
        .run_child(com(|command| {
            command.current_dir(ws.path()).args(["/C", "echo hi"]);
        }))
        .expect("missing child");
    assert!(
        !missing.exists(),
        "the child must not create the missing path"
    );
}

#[test]
fn a_file_write_deny_survives_delete_child() {
    with_jail_lock(|| {
        file_write_deny_survives_delete_child(|root| {
            token_jail(root, std::iter::empty::<&Path>()).expect("token jail")
        });
    });
}

#[test]
fn windows_mxc_file_write_deny_survives_delete_child() {
    if !mxc_jail_available() {
        return;
    }
    with_jail_lock(|| {
        file_write_deny_survives_delete_child(|root| {
            process_jail(root, std::iter::empty::<&Path>())
                .expect("jail")
                .with_windows_backend(workpen::WindowsBackend::Mxc)
        });
    });
}

#[test]
fn windows_replace_existing_rewrites_a_nested_ref_and_write_deny_blocks_hooks() {
    with_jail_lock(|| {
        let ws = TempDir::new().expect("workspace");
        let git = ws.path().join("gitdir");
        let heads = git.join("refs").join("heads");
        let hooks = git.join("hooks");
        fs::create_dir_all(&heads).expect("heads");
        fs::create_dir_all(&hooks).expect("hooks");
        let main_ref = heads.join("main");
        let hook = hooks.join("pre-commit");
        fs::write(&main_ref, b"refold").expect("ref");
        fs::write(&hook, b"hook").expect("hook");
        let policy = token_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_deny(&hooks)
            .expect("hooks")
            .with_replace_existing(&git.join("refs"), true)
            .expect("refs");
        let (_applied, output) = policy
            .run_child_output(com(|command| {
                command.current_dir(&git).args([
                    "/C",
                    "echo refnew> refs\\heads\\main & echo topic> refs\\heads\\topic & type hooks\\pre-commit & echo nope> hooks\\evil",
                ]);
            }))
            .expect("child");
        let topic = heads.join("topic");
        let evil = hooks.join("evil");
        assert!(
            topic.is_file(),
            "new ref was not created: {}",
            output_text(&output)
        );
        let main_bytes = fs::read(&main_ref).expect("main");
        assert!(
            main_bytes.windows(6).any(|chunk| chunk == b"refnew"),
            "main bytes {main_bytes:?} {}",
            output_text(&output)
        );
        let topic_bytes = fs::read(&topic).expect("topic");
        assert!(
            topic_bytes.windows(5).any(|chunk| chunk == b"topic"),
            "topic bytes {topic_bytes:?} {}",
            output_text(&output)
        );
        assert!(
            !evil.exists(),
            "hooks/evil was created: {}",
            output_text(&output)
        );
        assert_eq!(fs::read(&hook).expect("hook bytes"), b"hook");
        assert!(
            output.stdout.windows(4).any(|chunk| chunk == b"hook"),
            "denied directory must stay readable: {}",
            output_text(&output)
        );
    });
}

#[test]
fn token_replace_existing_over_1024_files_rewrites_first_and_last() {
    with_jail_lock(|| {
        let parent = TempDir::new().expect("parent");
        let wide = parent.path().join("wide");
        fs::create_dir(&wide).expect("wide");
        fs::write(parent.path().join("stay.txt"), b"stay").expect("stay");
        for index in 0..=1024 {
            fs::write(wide.join(format!("f{index}")), b"old").expect("file");
        }
        let hooks = wide.join("hooks");
        fs::create_dir(&hooks).expect("hooks");
        let hook = hooks.join("pre-commit");
        fs::write(&hook, b"hook").expect("hook");
        let stay = parent.path().join("stay.txt");
        let policy = token_jail(&wide, std::iter::empty::<&Path>())
            .expect("jail")
            .with_replace_existing(&wide, false)
            .expect("replace")
            .with_write_deny(&hooks)
            .expect("hooks");
        let script = format!(
            "echo new> f0 & echo new> f1024 & echo made> created.txt & echo nope> hooks\\evil & echo nope> hooks\\pre-commit & echo nope> \"{}\"",
            stay.display()
        );
        let (_applied, output) = policy
            .run_child_output(com(|command| {
                command.current_dir(&wide).args(["/C", &script]);
            }))
            .expect("child");
        let f0 = fs::read(wide.join("f0")).expect("f0");
        assert!(
            f0.windows(3).any(|chunk| chunk == b"new"),
            "f0 {f0:?} {}",
            output_text(&output)
        );
        let last = fs::read(wide.join("f1024")).expect("f1024");
        assert!(
            last.windows(3).any(|chunk| chunk == b"new"),
            "f1024 {last:?} {}",
            output_text(&output)
        );
        assert!(
            wide.join("created.txt").is_file(),
            "{}",
            output_text(&output)
        );
        assert!(
            !hooks.join("evil").exists(),
            "hooks\\evil was created: {}",
            output_text(&output)
        );
        assert_eq!(fs::read(&hook).expect("hook"), b"hook");
        assert_eq!(
            fs::read(parent.path().join("stay.txt")).expect("stay"),
            b"stay"
        );
    });
}
