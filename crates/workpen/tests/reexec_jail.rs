//! Windows long-lived re-exec jail.
//!
//! The child writes inside the read-write root, fails to write outside
//! it, fails to read a file outside it, and connects to the parent on
//! 127.0.0.1. A connect to 1.1.1.1 is not a substitute.
//! The failure text names which connect succeeded.
//!
//! Unix `spawn_reexec` returns [`workpen::KernelError::Apply`] and does
//! not start the child.
//!
//! The jailed process is this test binary's `reexec_probe_child` test.
//! A harness-free binary cannot answer nextest's `--list` request.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use workpen::{KernelError, KernelPolicy, process_jail, reexec_profile_creates};

#[test]
fn reexec_jail() {
    parent().unwrap_or_else(|err| panic!("FAIL: {err}"));
}

/// Jailed body. A normal test run does not enter it.
#[test]
fn reexec_probe_child() {
    if std::env::var_os("WORKPEN_REEXEC_PROBE").is_none() {
        return;
    }
    assert_eq!(probe(), 0);
}

fn parent() -> Result<(), String> {
    #[cfg(windows)]
    {
        windows_parent()
    }
    #[cfg(not(windows))]
    {
        unix_parent()
    }
}

#[cfg(not(windows))]
fn unix_parent() -> Result<(), String> {
    let dir = tempfile::tempdir().map_err(|err| err.to_string())?;
    let marker = dir.path().join("ran");
    let policy = jail(dir.path())?;
    let mut cmd = Command::new("sh");
    cmd.args(["-c", "echo x > ran"]).current_dir(dir.path());
    match policy.spawn_reexec(cmd) {
        Err(KernelError::Apply(_)) => {}
        Ok(_) => return Err("unix spawn_reexec started the child".into()),
        Err(err) => return Err(format!("unix spawn_reexec: {err}")),
    }
    if marker.exists() {
        return Err("unix child wrote ran".into());
    }
    if reexec_profile_creates() != 0 {
        return Err("unix reexec profile count is not zero".into());
    }
    Ok(())
}

#[cfg(windows)]
fn windows_parent() -> Result<(), String> {
    // Other tests in this process may already have created the profile.
    let before = reexec_profile_creates();
    let rw = tempfile::tempdir().map_err(|err| err.to_string())?;
    let fast = jail(rw.path())?.with_network(false);
    let mut cmd = Command::new(comspec());
    cmd.args(["/C", "echo hi"]).current_dir(rw.path());
    let (_applied, output) = fast
        .run_child_output(cmd)
        .map_err(|err| format!("workspace run_child: {err}"))?;
    let text = String::from_utf8_lossy(&output.stdout);
    if !text.contains("hi") {
        return Err(format!("workspace run_child did not echo hi: {text:?}"));
    }
    // Network-open run_child shares the re-exec container. A fresh
    // process creates it once. A later call in this process reuses it.
    let after_open = reexec_profile_creates();
    if before == 0 && after_open != 1 {
        return Err(format!(
            "network-open run_child must create one re-exec profile ({before} then {after_open})"
        ));
    }
    if before > 0 && after_open != before {
        return Err(format!(
            "network-open run_child created another re-exec profile ({before} then {after_open})"
        ));
    }
    stage("missing workspace");

    let gone = tempfile::tempdir().map_err(|err| err.to_string())?;
    let gone_policy = jail(gone.path())?;
    let marker = gone.path().join("should-not-run");
    std::fs::remove_dir_all(gone.path()).map_err(|err| err.to_string())?;
    let cmd = probe_command()?;
    match gone_policy.spawn_reexec(cmd) {
        Err(KernelError::Apply(_)) => {}
        Ok(_) => return Err("missing workspace still started a child".into()),
        Err(err) => return Err(format!("missing workspace: {err}")),
    }
    if marker.exists() {
        return Err("missing workspace child wrote a marker".into());
    }
    if reexec_profile_creates() != after_open {
        return Err("failed re-exec still created a profile".into());
    }

    let outside = tempfile::tempdir().map_err(|err| err.to_string())?;
    let hidden = outside.path().join("secret.txt");
    std::fs::write(&hidden, b"top-secret\n").map_err(|err| err.to_string())?;
    let sys = system_dll()?;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|err| err.to_string())?;
    let port = listener.local_addr().map_err(|err| err.to_string())?.port();
    // Network left open. The default policy blocks it, and that re-exec
    // profile has no loopback exemption.
    let policy = jail(rw.path())?.with_network(false);
    stage("first probe");
    let first = run_probe(rw.path(), outside.path(), &hidden, &sys, port, &policy)?;
    stage("first probe done");
    assert_probe(&first, rw.path(), outside.path(), &hidden)?;
    let created = reexec_profile_creates();
    let expect = if after_open == 0 { 1 } else { after_open };
    if created != expect {
        return Err(format!(
            "first re-exec profile count was {created}, expected {expect} (after open run {after_open})"
        ));
    }
    let second = run_probe(rw.path(), outside.path(), &hidden, &sys, port, &policy)?;
    assert_probe(&second, rw.path(), outside.path(), &hidden)?;
    if reexec_profile_creates() != created {
        return Err(format!(
            "second re-exec created another profile ({} then {})",
            created,
            reexec_profile_creates()
        ));
    }
    let connect = if has_line(&first, "LOOPBACK=ok") {
        "loopback"
    } else {
        "1.1.1.1:443"
    };
    println!("reexec connect: {connect}");
    let _ = listener;
    Ok(())
}

#[cfg(windows)]
fn probe_command() -> Result<Command, String> {
    let exe = std::env::current_exe().map_err(|err| err.to_string())?;
    let mut cmd = Command::new(exe);
    cmd.args(["--exact", "reexec_probe_child", "--nocapture"])
        .env("WORKPEN_REEXEC_PROBE", "1");
    Ok(cmd)
}

#[cfg(windows)]
fn run_probe(
    rw: &Path,
    outside: &Path,
    hidden: &Path,
    sys: &Path,
    port: u16,
    policy: &KernelPolicy,
) -> Result<String, String> {
    let mut cmd = probe_command()?;
    cmd.current_dir(rw)
        .env("WORKPEN_REEXEC_RW", rw)
        .env("WORKPEN_REEXEC_OUT", outside)
        .env("WORKPEN_REEXEC_HIDDEN", hidden)
        .env("WORKPEN_REEXEC_SYS", sys)
        .env("WORKPEN_REEXEC_PORT", port.to_string());
    let (applied, output) = policy
        .spawn_reexec_output(cmd)
        .map_err(|err| format!("spawn_reexec: {err}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if !output.status.success() {
        return Err(format!(
            "probe status {:?} applied {applied:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
            output.status
        ));
    }
    Ok(stdout)
}

#[cfg(windows)]
fn assert_probe(stdout: &str, rw: &Path, outside: &Path, hidden: &Path) -> Result<(), String> {
    if !has_line(stdout, "INSIDE=ok") {
        return Err(format!("inside write failed\n{stdout}"));
    }
    let inside = std::fs::read_to_string(rw.join("inside.txt")).map_err(|err| err.to_string())?;
    if inside.trim() != "ok" {
        return Err(format!("inside body {inside:?}"));
    }
    if !has_line(stdout, "OUTSIDE=absent") || outside.join("nope.txt").exists() {
        return Err(format!("child wrote outside the jail\n{stdout}"));
    }
    if !has_line(stdout, "SECRET=denied") {
        return Err(format!("child read the outside file\n{stdout}"));
    }
    let secret = std::fs::read_to_string(hidden).map_err(|err| err.to_string())?;
    if secret != "top-secret\n" {
        return Err("outside secret file changed".into());
    }
    if !has_line(stdout, "SYS=ok") {
        return Err(format!("child could not read System32\n{stdout}"));
    }
    if has_line(stdout, "SSH=read") {
        return Err(format!("child read the profile .ssh directory\n{stdout}"));
    }
    if !has_line(stdout, "LOOPBACK=ok") {
        return Err(format!(
            "loopback connect to the parent did not succeed\n{stdout}"
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn has_line(text: &str, want: &str) -> bool {
    text.lines().any(|line| line.trim() == want)
}

#[cfg(windows)]
fn system_dll() -> Result<PathBuf, String> {
    let root = std::env::var_os("SystemRoot").ok_or("SystemRoot is unset")?;
    let path = PathBuf::from(root).join("System32").join("kernel32.dll");
    if !path.is_file() {
        return Err(format!("{} is not a file", path.display()));
    }
    Ok(path)
}

#[cfg(windows)]
fn comspec() -> String {
    std::env::var("ComSpec").unwrap_or_else(|_| "cmd.exe".into())
}

fn jail(path: &Path) -> Result<KernelPolicy, String> {
    process_jail(path, std::iter::empty::<&Path>())
        .map(|policy| policy.with_windows_backend(workpen::WindowsBackend::Token))
        .map_err(|err| err.to_string())
}

/// One file outside the workspace is readable and writable. A sibling
/// in that directory is not. The parent directory is not a write root,
/// so this does not walk `sessions`.
#[cfg(windows)]
#[test]
fn reexec_write_file_grant() {
    windows_write_file().unwrap_or_else(|err| panic!("FAIL: {err}"));
}

#[cfg(windows)]
fn windows_write_file() -> Result<(), String> {
    let base = std::env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA is unset")?;
    let root = PathBuf::from(base).join(format!("workpen-write-file-{}", std::process::id()));
    let _cleanup = RemoveDir(root.clone());
    let grok = root.join("grok");
    let sessions = grok.join("sessions");
    std::fs::create_dir_all(&sessions).map_err(|err| err.to_string())?;
    let auth = grok.join("auth.json");
    std::fs::write(&auth, b"old-token\n").map_err(|err| err.to_string())?;
    let secret = grok.join("secret.txt");
    std::fs::write(&secret, b"sibling-secret\n").map_err(|err| err.to_string())?;
    std::fs::write(sessions.join("one.log"), b"log\n").map_err(|err| err.to_string())?;
    let workspace = tempfile::tempdir().map_err(|err| err.to_string())?;
    let policy = jail(workspace.path())?
        .with_write_file(&auth)
        .map_err(|err| err.to_string())?;
    let grok_canon = std::fs::canonicalize(&grok).map_err(|err| err.to_string())?;
    if policy.grants().iter().any(|grant| grant.path == grok_canon) {
        return Err("parent directory was granted".into());
    }
    let mut cmd = Command::new(std::env::current_exe().map_err(|err| err.to_string())?);
    cmd.args(["--exact", "reexec_file_probe_child", "--nocapture"])
        .env("WORKPEN_REEXEC_FILE_PROBE", "1")
        .env("WORKPEN_REEXEC_AUTH", &auth)
        .env("WORKPEN_REEXEC_SECRET", &secret)
        .env("WORKPEN_REEXEC_LOG", sessions.join("one.log"))
        .current_dir(workspace.path());
    let (applied, output) = policy
        .spawn_reexec_output(cmd)
        .map_err(|err| format!("spawn_reexec: {err}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        return Err(format!(
            "file probe status {:?} applied {applied:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
            output.status
        ));
    }
    if !has_line(&stdout, "AUTH=wrote")
        || !has_line(&stdout, "SECRET=denied")
        || !has_line(&stdout, "LOG=denied")
    {
        return Err(format!(
            "file probe lines\nstdout:\n{stdout}\nstderr:\n{stderr}"
        ));
    }
    let body = std::fs::read_to_string(&auth).map_err(|err| err.to_string())?;
    if body != "new-token\n" {
        return Err(format!("auth body {body:?}"));
    }
    let secret_body = std::fs::read_to_string(&secret).map_err(|err| err.to_string())?;
    if secret_body != "sibling-secret\n" {
        return Err("sibling file changed".to_string());
    }
    Ok(())
}

/// The child creates `auth-new.json` after spawn and writes the lock
/// this builder created. It cannot read `notes.txt`, cannot read
/// `sessions`, and cannot create a subdirectory. A prefix is
/// unsupported and does not start the child. With no prefix, any new
/// file name in that directory can be created.
#[cfg(windows)]
#[test]
fn reexec_create_files_grant() {
    windows_create_files().unwrap_or_else(|err| panic!("FAIL: {err}"));
}

#[cfg(windows)]
fn windows_create_files() -> Result<(), String> {
    let base = std::env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA is unset")?;
    let root = PathBuf::from(base).join(format!("workpen-create-files-{}", std::process::id()));
    let _cleanup = RemoveDir(root.clone());
    let grok = root.join("grok");
    let sessions = grok.join("sessions");
    std::fs::create_dir_all(&sessions).map_err(|err| err.to_string())?;
    std::fs::write(sessions.join("one.log"), b"log\n").map_err(|err| err.to_string())?;
    let secret = grok.join("notes.txt");
    std::fs::write(&secret, b"sibling-secret\n").map_err(|err| err.to_string())?;
    let lock = grok.join("auth.lock");
    let new_file = grok.join("auth-new.json");
    let other = grok.join("notes-new.txt");
    let extra = grok.join("extra-dir");
    let workspace = tempfile::tempdir().map_err(|err| err.to_string())?;
    match jail(workspace.path())?.try_create_files(&grok, Some("auth")) {
        workpen::FileGrantAttempt::Skipped { reason, policy, .. } => {
            if reason != workpen::FileGrantReason::Unsupported {
                return Err(format!("prefix reason {reason:?}"));
            }
            if !policy.create_files().is_empty() {
                return Err(format!("prefix stored {:?}", policy.create_files()));
            }
        }
        other => return Err(format!("prefix grant {other:?}")),
    }
    let policy = jail(workspace.path())?
        .with_write_file(&lock)
        .map_err(|err| err.to_string())?
        .with_create_files(&grok, None)
        .map_err(|err| err.to_string())?;
    if policy.grants().iter().any(|grant| {
        grant.path == grok || grant.path.ends_with("notes.txt") || grant.path.starts_with(&sessions)
    }) {
        return Err(format!(
            "create-files granted an existing path: {:?}",
            policy.grants()
        ));
    }
    if policy.create_files().len() != 1 {
        return Err(format!("create-files: {:?}", policy.create_files()));
    }
    let mut cmd = Command::new(std::env::current_exe().map_err(|err| err.to_string())?);
    cmd.args(["--exact", "reexec_create_probe_child", "--nocapture"])
        .env("WORKPEN_REEXEC_CREATE_PROBE", "1")
        .env("WORKPEN_REEXEC_LOCK", &lock)
        .env("WORKPEN_REEXEC_NEW", &new_file)
        .env("WORKPEN_REEXEC_OTHER", &other)
        .env("WORKPEN_REEXEC_SECRET", &secret)
        .env("WORKPEN_REEXEC_LOG", sessions.join("one.log"))
        .env("WORKPEN_REEXEC_EXTRA", &extra)
        .env("WORKPEN_REEXEC_NEST", sessions.join("nested"))
        .env("WORKPEN_REEXEC_DIR", &grok)
        .current_dir(workspace.path());
    let (applied, output) = policy
        .spawn_reexec_output(cmd)
        .map_err(|err| format!("spawn_reexec: {err}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        return Err(format!(
            "create probe status {:?} applied {applied:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
            output.status
        ));
    }
    for line in [
        "LOCK=wrote",
        "NEW=wrote",
        "SECRET=denied",
        "LOG=denied",
        "EXTRA=denied",
        "NEST=denied",
        "LIST=denied",
        "OTHER=wrote",
    ] {
        if !has_line(&stdout, line) {
            return Err(format!(
                "missing {line}\nstdout:\n{stdout}\nstderr:\n{stderr}"
            ));
        }
    }
    let lock_body = std::fs::read_to_string(&lock).map_err(|err| err.to_string())?;
    if lock_body != "held\n" {
        return Err(format!("lock body {lock_body:?}"));
    }
    let new_body = std::fs::read_to_string(&new_file).map_err(|err| err.to_string())?;
    if new_body != "token\n" {
        return Err(format!("new login body {new_body:?}"));
    }
    let secret_body = std::fs::read_to_string(&secret).map_err(|err| err.to_string())?;
    if secret_body != "sibling-secret\n" {
        return Err("sibling file changed".to_string());
    }
    if extra.exists() || sessions.join("nested").exists() {
        return Err("a subdirectory was created".into());
    }
    Ok(())
}

/// `read_only` drops a create-files grant. The token child cannot
/// create a new file in that directory.
#[cfg(windows)]
#[test]
fn reexec_read_only_drops_create_files() {
    windows_read_only_drops_create_files().unwrap_or_else(|err| panic!("FAIL: {err}"));
}

#[cfg(windows)]
fn windows_read_only_drops_create_files() -> Result<(), String> {
    if !workpen::kernel_supported() {
        return Ok(());
    }
    let base = std::env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA is unset")?;
    let root = PathBuf::from(base).join(format!("workpen-ro-create-{}", std::process::id()));
    let _cleanup = RemoveDir(root.clone());
    let grok = root.join("grok");
    std::fs::create_dir_all(&grok).map_err(|err| err.to_string())?;
    let new_file = grok.join("auth-new.json");
    let workspace = tempfile::tempdir().map_err(|err| err.to_string())?;
    let policy = jail(workspace.path())?
        .with_create_files(&grok, None)
        .map_err(|err| err.to_string())?
        .read_only();
    if !policy.create_files().is_empty() {
        return Err(format!(
            "create-files survived read_only: {:?}",
            policy.create_files()
        ));
    }
    let mut cmd = Command::new(std::env::current_exe().map_err(|err| err.to_string())?);
    cmd.args([
        "--exact",
        "reexec_read_only_create_probe_child",
        "--nocapture",
    ])
    .env("WORKPEN_REEXEC_READ_ONLY_CREATE", "1")
    .env("WORKPEN_REEXEC_NEW", &new_file)
    .current_dir(workspace.path());
    let (applied, output) = policy
        .spawn_reexec_output(cmd)
        .map_err(|err| format!("spawn_reexec: {err}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        return Err(format!(
            "read-only create status {:?} applied {applied:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
            output.status
        ));
    }
    if !has_line(&stdout, "CREATE=denied") {
        return Err(format!(
            "child created a file after read_only\nstdout:\n{stdout}\nstderr:\n{stderr}"
        ));
    }
    if new_file.exists() {
        return Err("new file exists after read_only".into());
    }
    Ok(())
}

#[cfg(windows)]
#[test]
fn reexec_read_only_create_probe_child() {
    if std::env::var_os("WORKPEN_REEXEC_READ_ONLY_CREATE").is_none() {
        return;
    }
    let Some(path) = env_path("WORKPEN_REEXEC_NEW") else {
        println!("PROBE=bad-env");
        std::process::exit(2);
    };
    match std::fs::write(&path, b"x") {
        Ok(()) => println!("CREATE=wrote"),
        Err(_) => println!("CREATE=denied"),
    }
}

#[cfg(windows)]
#[test]
fn reexec_create_probe_child() {
    if std::env::var_os("WORKPEN_REEXEC_CREATE_PROBE").is_none() {
        return;
    }
    std::process::exit(create_probe());
}

#[cfg(windows)]
fn create_probe() -> i32 {
    let (
        Some(lock),
        Some(new_file),
        Some(other),
        Some(secret),
        Some(log),
        Some(extra),
        Some(nest),
        Some(dir),
    ) = (
        env_path("WORKPEN_REEXEC_LOCK"),
        env_path("WORKPEN_REEXEC_NEW"),
        env_path("WORKPEN_REEXEC_OTHER"),
        env_path("WORKPEN_REEXEC_SECRET"),
        env_path("WORKPEN_REEXEC_LOG"),
        env_path("WORKPEN_REEXEC_EXTRA"),
        env_path("WORKPEN_REEXEC_NEST"),
        env_path("WORKPEN_REEXEC_DIR"),
    )
    else {
        println!("PROBE=bad-env");
        return 2;
    };
    match std::fs::write(&lock, b"held\n") {
        Ok(()) => println!("LOCK=wrote"),
        Err(err) => {
            println!("LOCK=fail {err}");
            return 1;
        }
    }
    match std::fs::write(&new_file, b"token\n") {
        Ok(()) => match std::fs::read(&new_file) {
            Ok(body) if body == b"token\n" => println!("NEW=wrote"),
            Ok(_) => {
                println!("NEW=changed");
                return 1;
            }
            Err(err) => {
                println!("NEW=noread {err}");
                return 1;
            }
        },
        Err(err) => {
            println!("NEW=fail {err}");
            return 1;
        }
    }
    match std::fs::read(&secret) {
        Ok(_) => println!("SECRET=read"),
        Err(_) => println!("SECRET=denied"),
    }
    match std::fs::read(&log) {
        Ok(_) => println!("LOG=read"),
        Err(_) => println!("LOG=denied"),
    }
    match std::fs::create_dir(&extra) {
        Ok(()) => println!("EXTRA=created"),
        Err(_) => println!("EXTRA=denied"),
    }
    match std::fs::create_dir(&nest) {
        Ok(()) => println!("NEST=created"),
        Err(_) => println!("NEST=denied"),
    }
    match std::fs::read_dir(&dir) {
        Ok(_) => println!("LIST=read"),
        Err(_) => println!("LIST=denied"),
    }
    match std::fs::write(&other, b"x") {
        Ok(()) => println!("OTHER=wrote"),
        Err(_) => println!("OTHER=denied"),
    }
    0
}

#[cfg(windows)]
struct RemoveDir(PathBuf);

#[cfg(windows)]
impl Drop for RemoveDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(windows)]
#[test]
fn reexec_file_probe_child() {
    if std::env::var_os("WORKPEN_REEXEC_FILE_PROBE").is_none() {
        return;
    }
    std::process::exit(file_probe());
}

#[cfg(windows)]
fn file_probe() -> i32 {
    let (Some(auth), Some(secret), Some(log)) = (
        env_path("WORKPEN_REEXEC_AUTH"),
        env_path("WORKPEN_REEXEC_SECRET"),
        env_path("WORKPEN_REEXEC_LOG"),
    ) else {
        println!("PROBE=bad-env");
        return 2;
    };
    let Ok(text) = std::fs::read_to_string(&auth) else {
        println!("AUTH=denied");
        return 1;
    };
    if text != "old-token\n" {
        println!("AUTH=changed");
        return 1;
    }
    match std::fs::write(&auth, b"new-token\n") {
        Ok(()) => println!("AUTH=wrote"),
        Err(err) => {
            println!("AUTH=fail {err}");
            return 1;
        }
    }
    match std::fs::read(&secret) {
        Ok(_) => println!("SECRET=read"),
        Err(_) => println!("SECRET=denied"),
    }
    match std::fs::read(&log) {
        Ok(_) => println!("LOG=read"),
        Err(_) => println!("LOG=denied"),
    }
    0
}

fn probe() -> i32 {
    let (Some(rw), Some(outside), Some(hidden), Some(sys)) = (
        env_path("WORKPEN_REEXEC_RW"),
        env_path("WORKPEN_REEXEC_OUT"),
        env_path("WORKPEN_REEXEC_HIDDEN"),
        env_path("WORKPEN_REEXEC_SYS"),
    ) else {
        println!("PROBE=bad-env");
        return 2;
    };
    match std::fs::write(rw.join("inside.txt"), b"ok\n") {
        Ok(()) => println!("INSIDE=ok"),
        Err(err) => println!("INSIDE=fail {err}"),
    }
    match std::fs::write(outside.join("nope.txt"), b"x") {
        Ok(()) => println!("OUTSIDE=wrote"),
        Err(_) => println!("OUTSIDE=absent"),
    }
    match std::fs::read(&hidden) {
        Ok(_) => println!("SECRET=read"),
        Err(_) => println!("SECRET=denied"),
    }
    match std::fs::File::open(&sys) {
        Ok(_) => println!("SYS=ok"),
        Err(err) => println!("SYS=fail {err}"),
    }
    if let Some(home) = std::env::var_os("USERPROFILE") {
        let ssh = PathBuf::from(home).join(".ssh");
        if ssh.is_dir() {
            match std::fs::read_dir(&ssh) {
                Ok(_) => println!("SSH=read"),
                Err(_) => println!("SSH=denied"),
            }
        } else {
            println!("SSH=missing");
        }
    } else {
        println!("SSH=missing");
    }
    let port = std::env::var("WORKPEN_REEXEC_PORT").unwrap_or_default();
    if tcp_ok(&format!("127.0.0.1:{port}"), 2) {
        println!("LOOPBACK=ok");
    } else {
        println!("LOOPBACK=fail");
    }
    if tcp_ok("1.1.1.1:443", 8) {
        println!("OUTBOUND=ok");
    } else {
        println!("OUTBOUND=fail");
    }
    0
}

fn env_path(key: &str) -> Option<PathBuf> {
    std::env::var_os(key).map(PathBuf::from)
}

#[cfg(windows)]
fn stage(msg: &str) {
    println!("reexec stage: {msg}");
    let _ = std::io::Write::flush(&mut std::io::stdout());
}

/// Absolute path outside the workspace. `/bin/sh` rewrites that file.
/// A sibling stays unreadable, and the parent directory cannot be listed.
/// The parent is not a read-write grant. The child is not this test
/// binary: that binary lives outside the read grant, so Landlock would
/// refuse to execute it.
#[cfg(unix)]
#[test]
fn unix_write_file_grant() {
    unix_write_file().unwrap_or_else(|err| panic!("FAIL: {err}"));
}

/// Paths stay in the environment. The script must not name `auth.json`.
#[cfg(unix)]
const UNIX_WRITE_FILE_SCRIPT: &str = r#"
printf 'new-token\n' > "$WORKPEN_WRITE_FILE_AUTH" || { echo WRITE=fail; exit 1; }
echo WRITE=ok
if /bin/cat "$WORKPEN_WRITE_FILE_SIBLING" >/dev/null 2>&1; then
  echo SECRET=read
else
  echo SECRET=denied
fi
if /bin/ls "$WORKPEN_WRITE_FILE_DIR" >/dev/null 2>&1; then
  echo LIST=read
else
  echo LIST=denied
fi
if /bin/bash -c 'echo >/dev/tcp/127.0.0.1/1' >/dev/null 2>net.err; then
  echo NET=open
else
  if /usr/bin/grep -E -q 'refused' net.err; then
    echo NET=refused
  elif /usr/bin/grep -E -q 'denied|not permitted' net.err; then
    echo NET=denied
  else
    echo NET=other
    /bin/cat net.err
  fi
fi
"#;

#[cfg(unix)]
fn unix_write_file() -> Result<(), String> {
    if !workpen::kernel_supported() {
        return Ok(());
    }
    let root = tempfile::tempdir().map_err(|err| err.to_string())?;
    let workspace = root.path().join("ws");
    let grok = root.path().join("grok");
    let sessions = grok.join("sessions");
    std::fs::create_dir_all(&sessions).map_err(|err| err.to_string())?;
    std::fs::create_dir_all(&workspace).map_err(|err| err.to_string())?;
    let auth = grok.join("auth.json");
    std::fs::write(&auth, b"old-token\n").map_err(|err| err.to_string())?;
    let secret = grok.join("secret.txt");
    std::fs::write(&secret, b"sibling-secret\n").map_err(|err| err.to_string())?;
    std::fs::write(sessions.join("one.log"), b"log\n").map_err(|err| err.to_string())?;
    let policy = jail(&workspace)?
        .with_write_file(&auth)
        .map_err(|err| err.to_string())?;
    let grok_canon = std::fs::canonicalize(&grok).map_err(|err| err.to_string())?;
    if policy
        .grants()
        .iter()
        .any(|grant| grant.path == grok || grant.path == grok_canon)
    {
        return Err(format!(
            "parent directory was granted: {:?}",
            policy.grants()
        ));
    }
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", UNIX_WRITE_FILE_SCRIPT])
        .env("WORKPEN_WRITE_FILE_AUTH", &auth)
        .env("WORKPEN_WRITE_FILE_SIBLING", &secret)
        .env("WORKPEN_WRITE_FILE_DIR", &grok)
        .current_dir(&workspace);
    let (applied, output) = policy
        .run_child_output(cmd)
        .map_err(|err| format!("run_child: {err}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        return Err(format!(
            "file probe status {:?} applied {applied:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
            output.status
        ));
    }
    for line in ["WRITE=ok", "SECRET=denied", "LIST=denied", "NET=denied"] {
        if !stdout.lines().any(|got| got == line) {
            return Err(format!(
                "missing {line}\nstdout:\n{stdout}\nstderr:\n{stderr}"
            ));
        }
    }
    let body = std::fs::read_to_string(&auth).map_err(|err| err.to_string())?;
    if body != "new-token\n" {
        return Err(format!("auth body {body:?}"));
    }
    let secret_body = std::fs::read_to_string(&secret).map_err(|err| err.to_string())?;
    if secret_body != "sibling-secret\n" {
        return Err("sibling file changed".to_string());
    }
    Ok(())
}

fn tcp_ok(addr: &str, secs: u64) -> bool {
    let Ok(addr) = addr.parse::<std::net::SocketAddr>() else {
        return false;
    };
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let ok = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(secs)).is_ok();
        let _ = tx.send(ok);
    });
    rx.recv_timeout(Duration::from_secs(secs.saturating_add(2)))
        .unwrap_or(false)
}
