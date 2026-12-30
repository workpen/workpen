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
    let text = format!("{stdout}{stderr}");
    // GitHub's Windows runner cannot load the process-container DLL.
    // The library MXC tests return before spawn in that case.
    if text.contains("processmodel.dll did not load") {
        if std::env::var_os("WORKPEN_MXC_CI").is_some() {
            panic!("WORKPEN_MXC_CI is set but the process container probe did not select Mxc");
        }
        return;
    }
    assert!(
        out.status.success() && stdout.contains("hi"),
        "status={:?} stdout={stdout} stderr={stderr}",
        out.status.code()
    );
}
