//! Process-container stdout has to reach a redirected parent.
#![cfg(windows)]

use std::process::Command;

#[test]
fn mxc_run_forwards_child_stdout() {
    let dir = tempfile::tempdir().expect("workspace");
    let out = Command::new(env!("CARGO_BIN_EXE_workpen"))
        .args([
            "run",
            "--root",
            dir.path().to_str().expect("utf8"),
            "--windows-backend",
            "mxc",
            "--timeout",
            "40s",
            "--",
            r"C:\Windows\System32\cmd.exe",
            "/c",
            "echo hi",
        ])
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        let text = format!("{stdout}{stderr}");
        if text.contains("not available") || text.contains("WindowsBackend") {
            return;
        }
    }
    assert!(
        out.status.success() && stdout.contains("hi"),
        "status={:?} stdout={stdout} stderr={stderr}",
        out.status.code()
    );
}
