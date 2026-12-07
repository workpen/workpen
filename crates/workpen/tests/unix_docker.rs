//! Opt-in Docker guest on macOS and Linux.
//!
//! The container case stays ignored unless `WORKPEN_DOCKER_INTEGRATION=1`.

#![cfg(all(unix, feature = "docker"))]

use std::path::Path;
use std::process::Command;

use workpen::{KernelApply, WindowsBackend, process_jail};

fn integration_enabled() -> bool {
    std::env::var_os("WORKPEN_DOCKER_INTEGRATION").is_some()
}

#[test]
#[ignore]
fn docker_guest_echo_hides_a_file_outside_the_workspace() {
    if !integration_enabled() {
        return;
    }
    let dir = tempfile::tempdir().expect("workspace");
    std::fs::write(dir.path().join("notes.txt"), b"VISIBLE_OK").expect("notes");
    let outside = tempfile::tempdir().expect("outside");
    let secret = outside.path().join("secret.txt");
    std::fs::write(&secret, b"OUTSIDE_SECRET").expect("secret");
    let script = format!(
        "echo GUEST_OK; if [ -f {} ]; then echo SAW_OUTSIDE; fi",
        secret.display()
    );
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", &script]).current_dir(dir.path());
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>())
        .expect("jail")
        .with_windows_backend(WindowsBackend::Docker);
    let (applied, output) = policy.run_child_output(cmd).expect("guest");
    assert_eq!(applied, KernelApply::Applied);
    assert!(
        output.status.success(),
        "status {:?} stderr {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("GUEST_OK"), "{stdout}");
    assert!(!stdout.contains("SAW_OUTSIDE"), "{stdout}");
    assert!(!stdout.contains("OUTSIDE_SECRET"), "{stdout}");
}
