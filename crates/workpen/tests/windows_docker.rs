//! Docker `run_child` cases that need a public `KernelPolicy`.
//!
//! The dest-deny case runs in CI. The container cases stay ignored
//! unless `WORKPEN_DOCKER_INTEGRATION=1`.

#![cfg(all(windows, feature = "docker"))]

use std::path::Path;
use std::process::Command;

use workpen::{KernelApply, KernelError, WindowsBackend, process_jail};

fn docker_jail(workspace: &Path) -> workpen::KernelPolicy {
    process_jail(workspace, std::iter::empty::<&Path>())
        .expect("jail")
        .with_windows_backend(WindowsBackend::Docker)
}

#[test]
fn docker_run_child_dest_denies_cat_env_before_spawn() {
    let dir = tempfile::tempdir().expect("temp");
    std::fs::write(dir.path().join(".env"), "SECRET_SENTINEL").expect("env");
    let mut cmd = Command::new("bash");
    cmd.args(["-lc", "cat .env"]);
    cmd.current_dir(dir.path());
    match docker_jail(dir.path()).run_child(cmd) {
        Err(KernelError::DestDeny(_)) => {}
        other => panic!("cat .env must be dest-denied before docker starts: {other:?}"),
    }
}

#[test]
fn docker_run_child_allows_cat_notes_before_spawn() {
    let dir = tempfile::tempdir().expect("temp");
    std::fs::write(dir.path().join("notes.txt"), "VISIBLE_OK").expect("notes");
    let mut cmd = Command::new("bash");
    cmd.args(["-lc", "cat notes.txt"]);
    cmd.current_dir(dir.path());
    match docker_jail(dir.path()).run_child(cmd) {
        Err(KernelError::DestDeny(_)) => {
            panic!("cat notes.txt must not be dest-denied")
        }
        Ok(_) | Err(KernelError::WindowsBackend(_)) => {}
        other => panic!("unexpected docker notes cat: {other:?}"),
    }
}

fn guest_body() -> &'static str {
    "cat notes.txt; cat .e*; if echo >/dev/tcp/1.1.1.1/443; then echo NET_OPEN; else echo NET_BLOCKED; fi"
}

fn integration_tree() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("temp");
    std::fs::write(dir.path().join(".env"), "SECRET_SENTINEL").expect("env");
    std::fs::write(dir.path().join("notes.txt"), "VISIBLE_OK").expect("notes");
    dir
}

fn assert_guest(stdout: &str, network: &str) {
    assert!(stdout.contains("VISIBLE_OK"), "{stdout}");
    assert!(stdout.contains(network), "{stdout}");
    assert!(!stdout.contains("SECRET_SENTINEL"), "{stdout}");
    assert!(!stdout.trim().is_empty());
}

#[test]
#[ignore = "set WORKPEN_DOCKER_INTEGRATION=1"]
fn docker_integration_exclusion_hides_secret_and_blocks_network() {
    let dir = integration_tree();
    let mut cmd = Command::new("bash");
    cmd.args(["-lc", guest_body()]);
    cmd.current_dir(dir.path());
    let (applied, output) = docker_jail(dir.path())
        .run_child_output(cmd)
        .expect("spawn");
    assert_eq!(applied, KernelApply::Applied);
    assert!(output.status.success(), "status {:?}", output.status);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_guest(&stdout, "NET_BLOCKED");
}

#[test]
#[ignore = "set WORKPEN_DOCKER_INTEGRATION=1"]
fn docker_integration_open_network_reaches_public() {
    let dir = integration_tree();
    let mut cmd = Command::new("bash");
    cmd.args(["-lc", guest_body()]);
    cmd.current_dir(dir.path());
    let policy = docker_jail(dir.path()).with_network(false);
    let (applied, output) = policy.run_child_output(cmd).expect("spawn");
    assert_eq!(applied, KernelApply::Applied);
    assert!(output.status.success(), "status {:?}", output.status);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_guest(&stdout, "NET_OPEN");
}

#[test]
#[ignore = "set WORKPEN_DOCKER_INTEGRATION=1"]
fn docker_integration_cleanup_removes_the_container() {
    let dir = integration_tree();
    let mut cmd = Command::new("bash");
    cmd.args(["-lc", "true"]);
    cmd.current_dir(dir.path());
    let _ = docker_jail(dir.path()).run_child(cmd).expect("spawn");
    let output = Command::new("docker")
        .args([
            "ps",
            "-a",
            "--filter",
            "label=workpen=1",
            "--format",
            "{{.Names}}",
        ])
        .output()
        .expect("docker ps");
    let names = String::from_utf8_lossy(&output.stdout);
    let prefix = format!("workpen-{}-", std::process::id());
    assert!(
        !names.lines().any(|name| name.starts_with(&prefix)),
        "{names}"
    );
}
