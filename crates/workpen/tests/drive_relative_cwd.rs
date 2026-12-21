//! Drive-relative `.env` when that file is in the drive cwd.
//!
//! Cwd is process-global. `dest_deny_corpus` reads it and has no lock.
//! This binary is separate so a chdir cannot race those tests.

#![cfg(windows)]

use std::path::{Path, PathBuf};

use workpen::{DenyPolicy, check_command_argv, reject_command_secret_path_tokens};

struct RestoreCwd(PathBuf);

impl Drop for RestoreCwd {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(&self.0);
    }
}

fn on_drive_c(path: &Path) -> bool {
    let text = path.to_string_lossy();
    let mut chars = text.chars();
    matches!((chars.next(), chars.next()), (Some('c' | 'C'), Some(':')))
}

#[test]
fn command_string_scan_allows_drive_relative_env_when_cwd_has_env() {
    let scratch = tempfile::tempdir().expect("tempdir");
    let parent = if on_drive_c(scratch.path()) {
        scratch.path().to_path_buf()
    } else {
        let cwd = std::env::current_dir().expect("cwd");
        assert!(
            on_drive_c(&cwd),
            "C:.env needs a directory on C:, temp {} cwd {}",
            scratch.path().display(),
            cwd.display()
        );
        cwd
    };
    let dir = tempfile::TempDir::new_in(&parent).expect("tempdir on C:");
    std::fs::write(dir.path().join(".env"), b"SECRET=1\n").expect("write .env");
    let prev = std::env::current_dir().expect("cwd");
    let _restore = RestoreCwd(prev);
    std::env::set_current_dir(dir.path()).expect("chdir");
    let ours = std::fs::canonicalize(dir.path().join(".env")).expect("our .env");
    let via_drive = std::fs::canonicalize("C:.env").expect("C:.env in the drive cwd");
    assert_eq!(via_drive, ours, "C:.env must be the cwd .env");
    reject_command_secret_path_tokens("cmd /c if exist C:.env", dir.path(), &DenyPolicy::default())
        .expect("cmd /c if exist C:.env stays allowed when the drive cwd has .env");
    check_command_argv(
        &["cmd", "/c", "if exist C:.env"],
        dir.path(),
        &DenyPolicy::default(),
    )
    .expect("argv if exist C:.env stays allowed when the drive cwd has .env");

    let policy = DenyPolicy::default();
    let root = dir.path();
    reject_command_secret_path_tokens("type C:.env", root, &policy)
        .expect("type C:.env stays allowed when the drive cwd has .env");
    reject_command_secret_path_tokens("type c:.env", root, &policy)
        .expect("type c:.env stays allowed when the drive cwd has .env");
    reject_command_secret_path_tokens("set D=C:.env", root, &policy)
        .expect("set D=C:.env stays allowed when the drive cwd has .env");
    reject_command_secret_path_tokens("type .env", root, &policy)
        .expect_err("type .env stays denied");
    check_command_argv(&["type", "C:.env"], root, &policy)
        .expect("argv C:.env stays allowed when the file exists");
    check_command_argv(&["set", "D=C:.env"], root, &policy)
        .expect("argv set D=C:.env stays allowed when the file exists");
}
