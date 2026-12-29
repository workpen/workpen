//! Process-jail corpus. Feature `nono`. Never grant filesystem root.
//! Does not call `KernelPolicy::apply` (irreversible). `apply_pre_exec`
//! is allowed: it only installs a child hook.

use std::fs;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::net::ToSocketAddrs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use tempfile::TempDir;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use workpen::resolve_extra_root;
use workpen::{
    AGENT_LOCK_NAME, CheckDestError, DenyPolicy, DestDenyError, DestDenyKind, KernelAccess,
    KernelApply, KernelError, PreExecReport, check_command_argv, child_env_deny_names,
    collect_workspace_dest_denies, collect_workspace_dest_denies_limited, is_denied_child_env,
    kernel_supported, load_agent_lock, process_jail, process_jail_with_policy, require_applied,
    scrub_child_command, spawn_after_setup, with_bash_noprofile,
};

fn workspace() -> TempDir {
    TempDir::new().expect("temp workspace")
}

/// Windows jail tests opt into the token backend. Unix stores it and ignores it.
fn with_token(policy: workpen::KernelPolicy) -> workpen::KernelPolicy {
    policy.with_windows_backend(workpen::WindowsBackend::Token)
}

/// Construct `.env` at runtime so argv dest-deny does not peel the name.
#[cfg(unix)]
const SH_READ_DOTENV: &str = "n=.; cat ${n}env >env.out; echo $? >env.code";
/// Construct `notes.txt` at runtime so argv dest-deny does not peel the sibling.
#[cfg(target_os = "macos")]
const SH_READ_NOTES: &str = "n=notes; cat ${n}.txt >notes.out; echo $? >notes.code";
/// Create then read `.env` without a dest-deny token in argv.
#[cfg(unix)]
const SH_POST_CREATE_DOTENV: &str =
    "n=.; printf 'SECRET=1\\n' >${n}env; echo $? >w.code; cat ${n}env >r.out; echo $? >r.code";
/// `mv .env` at runtime so argv dest-deny does not fire before Seatbelt.
#[cfg(target_os = "macos")]
const SH_MV_DOTENV: &str = "n=.; mv ${n}env leaked && cat leaked";
/// Create and rename inside the parent, then move that directory.
#[cfg(target_os = "macos")]
const SH_MV_PARENT: &str = "d=nested; n=.; echo note >\"$d\"/notes.txt; mv \"$d\"/notes.txt \"$d\"/renamed.txt; mv \"$d\" \"$d\".moved && cat \"$d\".moved/${n}env";
/// Construct `.env` at runtime for `cmd /c`.
#[cfg(windows)]
const CMD_READ_DOTENV: &str = "set n=.& type %n%env 1>env.out & echo %ERRORLEVEL% 1>env.code";

#[test]
fn kernel_access_is_read_or_readwrite_only() {
    let kinds = [KernelAccess::Read, KernelAccess::ReadWrite];
    assert_eq!(kinds.len(), 2);
}

#[test]
fn kernel_apply_is_applied_or_userspace_only() {
    let kinds = [
        KernelApply::Applied,
        KernelApply::RemountSkipped,
        KernelApply::WfpSkipped,
        KernelApply::UserspaceOnly,
    ];
    assert_eq!(kinds.len(), 4);
}

#[test]
fn process_jail_dest_denies_env_and_not_readme() {
    let dir = workspace();
    fs::write(dir.path().join(".env"), "SECRET=1\n").expect("env");
    fs::write(dir.path().join("readme.md"), "ok\n").expect("readme");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    assert!(
        policy
            .grants()
            .iter()
            .any(|g| g.access == KernelAccess::ReadWrite),
        "workspace stays ReadWrite; dest-deny is a second list"
    );
    let env = policy
        .dest_denies()
        .iter()
        .find(|d| d.path.file_name().is_some_and(|n| n == ".env"))
        .expect(".env dest-deny");
    assert_eq!(env.kind, DestDenyKind::DenyGlob);
    assert!(
        env.matched.as_deref() == Some("**/.env"),
        "hosts match DestDenyKind and matched glob, got {:?}",
        env.matched
    );
    assert!(
        policy
            .dest_denies()
            .iter()
            .all(|d| d.path.file_name().is_none_or(|n| n != "readme.md")),
        "readme.md must not be dest-denied"
    );
}

#[test]
fn run_child_dest_denies_encoded_command_argv() {
    let dir = workspace();
    fs::write(dir.path().join(".env"), "SECRET=1\n").expect("env");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut cmd = Command::new("pwsh");
    cmd.args(["-NoProfile", "-EncodedCommand", "!!!not-base64!!!"]);
    let err = policy
        .run_child(cmd)
        .expect_err("invalid EncodedCommand must fail before spawn");
    assert!(
        matches!(
            err,
            KernelError::DestDeny(CheckDestError::DestDeny(DestDenyError::EncodedCommand))
        ),
        "library spawn must name EncodedCommand, got {err}"
    );
}

#[test]
fn run_child_timeout_dest_denies_encoded_command_argv() {
    let dir = workspace();
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut cmd = Command::new("pwsh");
    cmd.args(["-EncodedCommand", "!!!not-base64!!!"]);
    let err = policy
        .run_child_timeout(cmd, Duration::from_secs(1))
        .expect_err("timeout path must dest-deny argv");
    assert!(
        matches!(
            err,
            KernelError::DestDeny(CheckDestError::DestDeny(DestDenyError::EncodedCommand))
        ),
        "run_child_timeout must name EncodedCommand, got {err}"
    );
}

#[test]
fn run_child_dest_denies_pwsh_stdin_dash() {
    let dir = workspace();
    fs::write(dir.path().join(".env"), "SECRET=1\n").expect("env");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut cmd = Command::new("pwsh");
    cmd.args(["-NoProfile", "-Command", "-"]);
    let err = policy
        .run_child(cmd)
        .expect_err("pwsh -Command - must fail before spawn");
    assert!(
        matches!(
            err,
            KernelError::DestDeny(CheckDestError::DestDeny(DestDenyError::StdinScript))
        ),
        "library spawn must name StdinScript, got {err}"
    );
}

#[test]
fn run_child_dest_denies_named_env_in_shell_c() {
    let dir = workspace();
    fs::write(dir.path().join(".env"), "SECRET=1\n").expect("env");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut cmd = Command::new("sh");
    cmd.args(["-c", "cat .env"]).current_dir(dir.path());
    let err = policy
        .run_child(cmd)
        .expect_err("named .env in -c must dest-deny before spawn");
    assert!(
        matches!(
            err,
            KernelError::DestDeny(CheckDestError::DestDeny(DestDenyError::Denied(_)))
        ),
        "library spawn must dest-deny named .env, got {err}"
    );
}

#[test]
fn process_jail_dest_denies_hardlink_sibling() {
    let dir = workspace();
    fs::write(dir.path().join(".env"), "SECRET=1\n").expect("env");
    fs::hard_link(dir.path().join(".env"), dir.path().join("notes.txt")).expect("hardlink");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let notes = policy
        .dest_denies()
        .iter()
        .find(|d| d.path.file_name().is_some_and(|n| n == "notes.txt"))
        .expect("hardlink sibling dest-deny");
    assert_eq!(notes.kind, DestDenyKind::HardlinkSibling);
}

#[test]
fn with_dest_deny_paths_records_host_path() {
    let dir = workspace();
    fs::write(dir.path().join("readme.md"), "ok\n").expect("readme");
    let extra = dir.path().join("host-secret.bin");
    fs::write(&extra, "x").expect("extra");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>())
        .expect("policy")
        .with_dest_deny_paths([&extra]);
    assert!(
        policy
            .dest_denies()
            .iter()
            .any(|d| d.path == extra && d.kind == DestDenyKind::DenyGlob),
        "host dest-deny path must be on the list: {:?}",
        policy.dest_denies()
    );
}

#[test]
fn with_dest_deny_paths_classifies_extra_glob_hardlink() {
    let dir = workspace();
    let policy = DenyPolicy::with_extra(["**/*.secret".into()]);
    let host = workspace();
    let secret = host.path().join("team.secret");
    let notes = host.path().join("notes.txt");
    fs::write(&secret, "x\n").expect("secret");
    fs::hard_link(&secret, &notes).expect("hardlink");
    let jail = process_jail_with_policy(dir.path(), std::iter::empty::<&Path>(), &policy)
        .expect("jail")
        .with_dest_deny_paths([&notes]);
    let notes_entry = jail
        .dest_denies()
        .iter()
        .find(|d| d.path == notes)
        .expect("host notes dest-deny");
    assert_eq!(
        notes_entry.kind,
        DestDenyKind::HardlinkSibling,
        "extra-glob hardlink must be HardlinkSibling, got {:?}",
        notes_entry.kind
    );
}

#[test]
fn agent_lock_names_reach_kernel_dest_deny_list() {
    let dir = workspace();
    fs::write(dir.path().join("team.secret"), "x\n").expect("secret");
    fs::write(dir.path().join(AGENT_LOCK_NAME), "**/*.secret\n").expect("lock");
    let extra = load_agent_lock(dir.path()).expect("load");
    let policy = DenyPolicy::with_extra(extra);
    let jail =
        process_jail_with_policy(dir.path(), std::iter::empty::<&Path>(), &policy).expect("jail");
    assert!(
        jail.dest_denies()
            .iter()
            .any(|d| d.path.file_name().is_some_and(|n| n == "team.secret")),
        "agent.lock glob must reach KernelPolicy dest-denies: {:?}",
        jail.dest_denies()
    );
}

#[test]
fn process_jail_merges_agent_lock_dest_denies() {
    let dir = workspace();
    fs::write(dir.path().join("team.secret"), "x\n").expect("secret");
    fs::write(dir.path().join(AGENT_LOCK_NAME), "**/*.secret\n").expect("lock");
    let jail = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
    assert!(
        jail.dest_denies()
            .iter()
            .any(|d| d.path.file_name().is_some_and(|n| n == "team.secret")),
        "process_jail must merge agent.lock dest-denies: {:?}",
        jail.dest_denies()
    );
}

#[test]
fn process_jail_with_policy_default_does_not_read_agent_lock() {
    let dir = workspace();
    fs::write(dir.path().join("team.secret"), "x\n").expect("secret");
    fs::write(dir.path().join(AGENT_LOCK_NAME), "**/*.secret\n").expect("lock");
    let jail = process_jail_with_policy(
        dir.path(),
        std::iter::empty::<&Path>(),
        &DenyPolicy::default(),
    )
    .expect("jail");
    assert!(
        jail.dest_denies()
            .iter()
            .all(|d| d.path.file_name().is_none_or(|n| n != "team.secret")),
        "process_jail_with_policy default must not read agent.lock: {:?}",
        jail.dest_denies()
    );
}

#[test]
fn collect_workspace_dest_denies_honors_extra_glob() {
    let dir = workspace();
    fs::write(dir.path().join("my.secret"), "x\n").expect("secret");
    let policy = DenyPolicy::with_extra(["**/*.secret".into()]);
    let found = collect_workspace_dest_denies(dir.path(), &policy).expect("collect");
    assert!(
        found.iter().any(|d| {
            d.path.file_name().is_some_and(|n| n == "my.secret") && d.kind == DestDenyKind::DenyGlob
        }),
        "extra glob must reach the kernel dest-deny list: {found:?}"
    );
    let jail =
        process_jail_with_policy(dir.path(), std::iter::empty::<&Path>(), &policy).expect("jail");
    assert!(
        jail.dest_denies()
            .iter()
            .any(|d| d.path.file_name().is_some_and(|n| n == "my.secret")),
        "process_jail_with_policy must use the host policy"
    );
}

#[test]
fn collect_workspace_dest_denies_honors_anchored_slash_glob() {
    let dir = workspace();
    let notes = dir.path().join("notes");
    fs::create_dir(&notes).expect("notes");
    fs::write(notes.join("page"), "x\n").expect("page");
    fs::write(dir.path().join("readme.md"), "ok\n").expect("readme");
    // Not a default `**/…` row. `notes/**` is anchored at the workspace.
    let policy = DenyPolicy::new(vec!["notes/**".into()]);
    let found = collect_workspace_dest_denies(dir.path(), &policy).expect("collect");
    assert!(
        found.iter().any(|d| d.path.ends_with("notes/page")),
        "anchored notes/** must hide the workspace file, not only argv: {found:?}"
    );
    assert!(
        found
            .iter()
            .all(|d| d.path.file_name().is_none_or(|n| n != "readme.md")),
        "readme.md is not under notes/: {found:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn run_child_cannot_read_workspace_env_linux() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    fs::write(dir.path().join(".env"), "SECRET=1\n").expect("env");
    fs::write(dir.path().join("readme.md"), "ok\n").expect("readme");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut deny_cmd = Command::new("/bin/sh");
    deny_cmd
        .args(["-c", SH_READ_DOTENV])
        .current_dir(dir.path());
    let (applied, status) = policy.run_child(deny_cmd).expect("run_child env");
    assert!(status.success(), "wrapper must finish: {status:?}");
    let leaked = fs::read_to_string(dir.path().join("env.out")).unwrap_or_default();
    if leaked.contains("SECRET") {
        assert_eq!(
            applied,
            KernelApply::RemountSkipped,
            "SECRET leak must be RemountSkipped, not Applied: {applied:?}"
        );
        return;
    }
    assert!(
        matches!(applied, KernelApply::Applied | KernelApply::RemountSkipped),
        "hidden .env should still be a kernel jail: {applied:?}"
    );
    let code = fs::read_to_string(dir.path().join("env.code")).expect("env.code");
    assert_ne!(code.trim(), "0", "cat .env must fail after remount");
    let leaked = fs::read_to_string(dir.path().join("env.out")).unwrap_or_default();
    assert!(
        !leaked.contains("SECRET"),
        "jailed child must not read .env: {leaked:?}"
    );
    let mut allow_cmd = Command::new("/bin/sh");
    allow_cmd
        .args(["-c", "cat readme.md >readme.out; echo $? >readme.code"])
        .current_dir(dir.path());
    let (_applied, status) = policy.run_child(allow_cmd).expect("readme");
    assert!(status.success(), "readme wrapper must finish: {status:?}");
    let code = fs::read_to_string(dir.path().join("readme.code")).expect("readme.code");
    assert_eq!(code.trim(), "0", "cat readme.md must succeed");
}

/// `with_require_dest_hide` must not start a child that can leak SECRET
/// when remount is skipped. When remount applies, hide still holds.
#[cfg(target_os = "linux")]
#[test]
fn run_child_require_dest_hide_does_not_spawn_on_remount_skip() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    fs::write(dir.path().join(".env"), "SECRET=1\n").expect("env");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>())
        .expect("policy")
        .with_require_dest_hide();
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", SH_READ_DOTENV]).current_dir(dir.path());
    match policy.run_child(cmd) {
        Err(KernelError::Apply(msg)) => {
            assert!(
                msg.contains("remount unavailable"),
                "error must name remount: {msg}"
            );
            assert!(
                !dir.path().join("env.out").exists(),
                "child must not start when remount is skipped"
            );
        }
        Ok((KernelApply::Applied, status)) => {
            assert!(status.success(), "wrapper must finish: {status:?}");
            let leaked = fs::read_to_string(dir.path().join("env.out")).unwrap_or_default();
            assert!(
                !leaked.contains("SECRET"),
                "jailed child must not read .env: {leaked:?}"
            );
        }
        other => panic!("must hide or refuse spawn, got {other:?}"),
    }
}

#[cfg(target_os = "linux")]
fn linux_run_child_cat_env(
    policy: &workpen::KernelPolicy,
    dir: &Path,
) -> Result<(bool, String), KernelError> {
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", SH_READ_DOTENV]).current_dir(dir);
    let (_applied, status) = policy.run_child(cmd)?;
    assert!(status.success(), "wrapper must finish: {status:?}");
    let leaked = fs::read_to_string(dir.join("env.out")).unwrap_or_default();
    Ok((leaked.contains("SECRET"), leaked))
}

/// A planted `temp_dir()/workpen-dest-deny/empty-file` must not skip dest-deny.
#[cfg(target_os = "linux")]
#[test]
fn run_child_planted_hide_path_does_not_skip_dest_deny() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    fs::write(dir.path().join(".env"), "SECRET=1\n").expect("env");
    fs::write(dir.path().join("readme.md"), "ok\n").expect("readme");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    match linux_run_child_cat_env(&policy, dir.path()) {
        Ok((leaked, body)) => {
            assert!(!leaked, "jailed child read .env: {body:?}");
        }
        Err(KernelError::Apply(_)) => {
            let leaked = fs::read_to_string(dir.path().join("env.out")).unwrap_or_default();
            assert!(
                !leaked.contains("SECRET"),
                "fail-closed remount must not start a child that reads .env: {leaked:?}"
            );
            return;
        }
        Err(other) => panic!("unexpected run_child error: {other}"),
    }

    let planted = std::env::temp_dir()
        .join("workpen-dest-deny")
        .join("empty-file");
    if let Some(parent) = planted.parent() {
        fs::create_dir_all(parent).expect("plant hide root");
    }
    fs::write(&planted, []).expect("plant empty-file");
    let mut deny = fs::metadata(&planted).expect("plant meta").permissions();
    deny.set_mode(0o000);
    fs::set_permissions(&planted, deny).expect("plant chmod");
    struct Restore(PathBuf);
    impl Drop for Restore {
        fn drop(&mut self) {
            if let Ok(meta) = fs::metadata(&self.0) {
                let mut allow = meta.permissions();
                allow.set_mode(0o644);
                let _ = fs::set_permissions(&self.0, allow);
            }
            let _ = fs::remove_file(&self.0);
        }
    }
    let _restore = Restore(planted);

    match linux_run_child_cat_env(&policy, dir.path()) {
        Ok((leaked, body)) => {
            assert!(
                !leaked,
                "planted hide path must not skip dest-deny remount: {body:?}"
            );
        }
        Err(KernelError::Apply(_)) => {
            let leaked = fs::read_to_string(dir.path().join("env.out")).unwrap_or_default();
            assert!(
                !leaked.contains("SECRET"),
                "fail-closed remount must not start a child that reads .env: {leaked:?}"
            );
        }
        Err(other) => panic!("unexpected run_child error: {other}"),
    }
}

#[cfg(target_os = "linux")]
#[test]
fn run_child_cannot_read_env_created_after_spawn() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    fs::write(dir.path().join("readme.md"), "ok\n").expect("readme");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", SH_POST_CREATE_DOTENV])
        .current_dir(dir.path());
    match policy.run_child(cmd) {
        Ok((KernelApply::RemountSkipped, status)) => {
            assert!(status.success(), "wrapper must finish: {status:?}");
            let leaked = fs::read_to_string(dir.path().join("r.out")).unwrap_or_default();
            assert!(
                !leaked.contains("SECRET"),
                "remount skip must still hide a post-spawn .env: {leaked:?}"
            );
        }
        Ok((KernelApply::Applied, status)) => {
            assert!(status.success(), "wrapper must finish: {status:?}");
            let write_code = fs::read_to_string(dir.path().join("w.code")).unwrap_or_default();
            let read_code = fs::read_to_string(dir.path().join("r.code")).unwrap_or_default();
            let leaked = fs::read_to_string(dir.path().join("r.out")).unwrap_or_default();
            assert!(
                !leaked.contains("SECRET"),
                "post-spawn .env must stay unreadable: {leaked:?}"
            );
            assert!(
                write_code.trim() != "0" || read_code.trim() != "0",
                "create or read of post-spawn .env must fail when remount applied, write={write_code:?} read={read_code:?}"
            );
            assert!(
                !dir.path().join(".env").exists(),
                "occupy node must not stay on the host after the child exits"
            );
        }
        other => panic!("must apply, skip, or refuse, got {other:?}"),
    }
}

#[cfg(target_os = "macos")]
#[test]
fn run_child_cannot_read_env_created_after_spawn() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    fs::write(dir.path().join("readme.md"), "ok\n").expect("readme");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", SH_POST_CREATE_DOTENV])
        .current_dir(dir.path());
    let (applied, status) = policy.run_child(cmd).expect("run_child");
    assert_eq!(applied, KernelApply::Applied);
    assert!(status.success(), "wrapper must finish: {status:?}");
    let write_code = fs::read_to_string(dir.path().join("w.code")).unwrap_or_default();
    let read_code = fs::read_to_string(dir.path().join("r.code")).unwrap_or_default();
    let leaked = fs::read_to_string(dir.path().join("r.out")).unwrap_or_default();
    assert!(
        write_code.trim() != "0" || read_code.trim() != "0",
        "create or read of post-spawn .env must fail, write={write_code:?} read={read_code:?}"
    );
    assert!(
        !leaked.contains("SECRET"),
        "post-create .env must not leak: {leaked:?}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn run_child_cannot_read_workspace_env() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    fs::write(dir.path().join(".env"), "SECRET=1\n").expect("env");
    fs::write(dir.path().join("readme.md"), "ok\n").expect("readme");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    assert!(
        policy
            .dest_denies()
            .iter()
            .any(|d| d.path.file_name().is_some_and(|n| n == ".env")),
        "list API must include .env before Seatbelt apply"
    );
    let mut deny_cmd = Command::new("/bin/sh");
    deny_cmd
        .args(["-c", SH_READ_DOTENV])
        .current_dir(dir.path());
    let (applied, status) = policy.run_child(deny_cmd).expect("run_child env");
    assert_eq!(applied, KernelApply::Applied);
    assert!(status.success(), "wrapper must finish: {status:?}");
    let code = fs::read_to_string(dir.path().join("env.code")).expect("env.code");
    assert_ne!(code.trim(), "0", "cat .env must fail under Seatbelt");
    let leaked = fs::read_to_string(dir.path().join("env.out")).unwrap_or_default();
    assert!(
        !leaked.contains("SECRET"),
        "jailed child must not read .env: {leaked:?}"
    );

    let mut allow_cmd = Command::new("/bin/sh");
    allow_cmd
        .args(["-c", "cat readme.md >readme.out; echo $? >readme.code"])
        .current_dir(dir.path());
    let (_applied, status) = policy.run_child(allow_cmd).expect("run_child readme");
    assert!(status.success(), "readme wrapper must finish: {status:?}");
    let code = fs::read_to_string(dir.path().join("readme.code")).expect("readme.code");
    assert_eq!(code.trim(), "0", "cat readme.md must succeed");
    let body = fs::read_to_string(dir.path().join("readme.out")).expect("readme.out");
    assert_eq!(body.trim(), "ok", "readme body={body:?}");
}

#[cfg(target_os = "macos")]
#[test]
fn run_child_cannot_read_env_hardlink_sibling() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    fs::write(dir.path().join(".env"), "SECRET=1\n").expect("env");
    fs::hard_link(dir.path().join(".env"), dir.path().join("notes.txt")).expect("hardlink");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", SH_READ_NOTES]).current_dir(dir.path());
    let (applied, status) = policy.run_child(cmd).expect("run_child notes");
    assert_eq!(applied, KernelApply::Applied);
    assert!(status.success(), "wrapper must finish: {status:?}");
    let code = fs::read_to_string(dir.path().join("notes.code")).expect("notes.code");
    assert_ne!(code.trim(), "0", "cat notes.txt hardlink must fail");
    let leaked = fs::read_to_string(dir.path().join("notes.out")).unwrap_or_default();
    assert!(
        !leaked.contains("SECRET"),
        "hardlink sibling must be dest-denied: {leaked:?}"
    );
}

/// A shell `exec 3<secret` must not survive into the jailed command.
/// Path checks never see a read of an already-open descriptor.
#[cfg(unix)]
#[test]
fn run_child_cannot_read_inherited_secret_fd() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    let env_path = dir.path().join(".env");
    fs::write(&env_path, "SECRET=1\n").expect("env");
    fs::write(dir.path().join("readme.md"), "ok\n").expect("readme");
    let file = fs::File::open(&env_path).expect("open secret");
    use std::os::fd::IntoRawFd;
    let fd = file.into_raw_fd();
    // Rust opens with CLOEXEC. A shell redirection does not.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    assert!(flags >= 0, "fcntl getfd");
    let cleared = unsafe { libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) };
    assert_eq!(cleared, 0, "clear cloexec");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let script = format!("cat <&{fd} >inherited.out; echo $? >inherited.code");
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", &script]).current_dir(dir.path());
    let (applied, status) = policy.run_child(cmd).expect("run_child");
    unsafe { libc::close(fd) };
    assert!(
        matches!(applied, KernelApply::Applied | KernelApply::RemountSkipped),
        "{applied:?}"
    );
    assert!(status.success(), "wrapper must finish: {status:?}");
    let leaked = fs::read_to_string(dir.path().join("inherited.out")).unwrap_or_default();
    assert!(
        !leaked.contains("SECRET"),
        "inherited fd must not leak: {leaked:?}"
    );
    let code = fs::read_to_string(dir.path().join("inherited.code")).unwrap_or_default();
    assert_ne!(
        code.trim(),
        "0",
        "read of inherited secret fd must fail: {code:?} leaked={leaked:?}"
    );
}

/// The first cloexec scan stopped at 4096. A descriptor above that
/// still survived `exec` (`cat <&5000` printed the secret).
///
/// Dash, which is `/bin/sh` on Ubuntu, rejects an fd number above 9
/// as a syntax error and never attempts the read. Bash accepts it.
#[cfg(unix)]
#[test]
fn run_child_cannot_read_inherited_secret_fd_past_4096() {
    if !kernel_supported() {
        return;
    }
    // A missing bash cannot name this fd. Skipping is not a pass on
    // Ubuntu or macOS CI, where `/bin/bash` is present.
    if !Path::new("/bin/bash").is_file() {
        return;
    }
    const HIGH: libc::c_int = 5000;
    let _lock = nofile_lock();
    let _limit = match raise_soft_nofile(libc::rlim_t::try_from(HIGH).expect("fd") + 1) {
        Some(limit) => limit,
        None => return,
    };
    let dir = workspace();
    let env_path = dir.path().join(".env");
    fs::write(&env_path, "SECRET=1\n").expect("env");
    let file = fs::File::open(&env_path).expect("open secret");
    use std::os::fd::IntoRawFd;
    let low = file.into_raw_fd();
    let duped = unsafe { libc::dup2(low, HIGH) };
    assert_eq!(duped, HIGH, "dup2");
    unsafe { libc::close(low) };
    let flags = unsafe { libc::fcntl(HIGH, libc::F_GETFD) };
    assert!(flags >= 0, "fcntl getfd");
    let cleared = unsafe { libc::fcntl(HIGH, libc::F_SETFD, flags & !libc::FD_CLOEXEC) };
    assert_eq!(cleared, 0, "clear cloexec");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let script = format!("cat <&{HIGH} >inherited.out; echo $? >inherited.code");
    let mut cmd = Command::new("/bin/bash");
    cmd.args(["-c", &script]).current_dir(dir.path());
    let (applied, status) = policy.run_child(cmd).expect("run_child");
    unsafe { libc::close(HIGH) };
    assert!(
        matches!(applied, KernelApply::Applied | KernelApply::RemountSkipped),
        "{applied:?}"
    );
    assert!(status.success(), "wrapper must finish: {status:?}");
    let leaked = fs::read_to_string(dir.path().join("inherited.out")).unwrap_or_default();
    assert!(
        !leaked.contains("SECRET"),
        "fd {HIGH} must not leak: {leaked:?}"
    );
    let code = fs::read_to_string(dir.path().join("inherited.code")).unwrap_or_default();
    assert_ne!(code.trim(), "0", "fd {HIGH} must fail: {code:?}");
}

/// #257 stopped the walk at 65536 (`for fd in 3..end` with `end` capped).
/// The regression test used fd 5000, which is inside that cap. CI soft
/// limits are lower still, so a secret on fd 65536 never ran.
#[cfg(unix)]
#[test]
fn run_child_cannot_read_inherited_secret_fd_at_65536() {
    if !kernel_supported() || !Path::new("/bin/bash").is_file() {
        return;
    }
    const HIGH: libc::c_int = 65536;
    let _lock = nofile_lock();
    let _limit = match raise_soft_nofile(libc::rlim_t::try_from(HIGH).expect("fd") + 1) {
        Some(limit) => limit,
        None => return,
    };
    let dir = workspace();
    // Same runner cap as the unit walk: rlimit allows the number, dup2 does not.
    let Some(_held) = hold_secret_fd(&dir, HIGH) else {
        return;
    };
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let script = format!("cat <&{HIGH} >inherited.out; echo $? >inherited.code");
    let mut cmd = Command::new("/bin/bash");
    cmd.args(["-c", &script]).current_dir(dir.path());
    let (applied, status) = policy.run_child(cmd).expect("run_child");
    assert!(
        matches!(applied, KernelApply::Applied | KernelApply::RemountSkipped),
        "{applied:?}"
    );
    assert!(status.success(), "wrapper must finish: {status:?}");
    let leaked = fs::read_to_string(dir.path().join("inherited.out")).unwrap_or_default();
    assert!(
        !leaked.contains("SECRET"),
        "fd {HIGH} must not leak: {leaked:?}"
    );
    let code = fs::read_to_string(dir.path().join("inherited.code")).unwrap_or_default();
    assert_ne!(code.trim(), "0", "fd {HIGH} must fail: {code:?}");
}

/// The reaper used to stop `close` at 4096, so it kept a high descriptor
/// until the command exited. `spawn` returns the reaper pid.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn reaper_does_not_keep_inherited_fd_at_65536() {
    if !kernel_supported() || !Path::new("/bin/bash").is_file() {
        return;
    }
    const HIGH: libc::c_int = 65536;
    let _lock = nofile_lock();
    let _limit = match raise_soft_nofile(libc::rlim_t::try_from(HIGH).expect("fd") + 1) {
        Some(limit) => limit,
        None => return,
    };
    let dir = workspace();
    let Some(_held) = hold_secret_fd(&dir, HIGH) else {
        return;
    };
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut cmd = Command::new("/bin/bash");
    cmd.args(["-c", "sleep 30"]).current_dir(dir.path());
    let applied = policy.apply_pre_exec(&mut cmd).expect("pre_exec");
    assert!(
        matches!(applied, KernelApply::Applied | KernelApply::RemountSkipped),
        "{applied:?}"
    );
    let mut child = cmd.spawn().expect("spawn reaper");
    let pid = child.id() as libc::pid_t;
    struct Kill(libc::pid_t);
    impl Drop for Kill {
        fn drop(&mut self) {
            if self.0 > 0 {
                unsafe {
                    libc::kill(self.0, libc::SIGTERM);
                }
            }
        }
    }
    let mut killer = Kill(pid);
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut last = String::new();
    let dropped = loop {
        match open_fds(pid) {
            Some(fds) if !fds.is_empty() && !fds.contains(&HIGH) => break true,
            Some(fds) => last = format!("{fds:?}"),
            None => last = "unreadable".to_string(),
        }
        if Instant::now() >= deadline {
            break false;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(dropped, "reaper still holds fd {HIGH}: {last}");
    killer.0 = 0;
    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }
    let status = child.wait().expect("wait reaper");
    policy
        .finish_pre_exec(status, false)
        .expect("reaper report");
}

#[cfg(unix)]
fn nofile_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|err| err.into_inner())
}

#[cfg(unix)]
struct SoftLimit {
    prev: libc::rlimit,
}

#[cfg(unix)]
impl Drop for SoftLimit {
    fn drop(&mut self) {
        unsafe {
            libc::setrlimit(libc::RLIMIT_NOFILE, &self.prev);
        }
    }
}

#[cfg(unix)]
fn raise_soft_nofile(need: libc::rlim_t) -> Option<SoftLimit> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let got = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) };
    assert_eq!(got, 0, "getrlimit");
    if limit.rlim_cur < need && limit.rlim_max < need {
        return None;
    }
    let prev = limit;
    if limit.rlim_cur < need {
        limit.rlim_cur = need;
        let raised = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) };
        assert_eq!(raised, 0, "setrlimit");
    }
    Some(SoftLimit { prev })
}

#[cfg(unix)]
struct HeldFd(libc::c_int);

#[cfg(unix)]
impl Drop for HeldFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

#[cfg(unix)]
fn hold_secret_fd(dir: &TempDir, high: libc::c_int) -> Option<HeldFd> {
    let env_path = dir.path().join(".env");
    fs::write(&env_path, "SECRET=1\n").expect("env");
    let file = fs::File::open(&env_path).expect("open secret");
    use std::os::fd::IntoRawFd;
    let low = file.into_raw_fd();
    let duped = unsafe { libc::dup2(low, high) };
    unsafe { libc::close(low) };
    if duped != high {
        let err = std::io::Error::last_os_error().raw_os_error();
        if matches!(
            err,
            Some(libc::EBADF) | Some(libc::EMFILE) | Some(libc::EINVAL)
        ) {
            return None;
        }
        panic!("dup2 errno={err:?}");
    }
    let flags = unsafe { libc::fcntl(high, libc::F_GETFD) };
    assert!(flags >= 0, "fcntl getfd");
    let cleared = unsafe { libc::fcntl(high, libc::F_SETFD, flags & !libc::FD_CLOEXEC) };
    assert_eq!(cleared, 0, "clear cloexec");
    Some(HeldFd(high))
}

#[cfg(target_os = "macos")]
fn open_fds(pid: libc::pid_t) -> Option<Vec<i32>> {
    const SLOT: usize = 8;
    let mut buf = [0u8; 1024 * SLOT];
    let n = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDLISTFDS,
            0,
            buf.as_mut_ptr().cast(),
            buf.len() as libc::c_int,
        )
    };
    if n < SLOT as libc::c_int {
        return None;
    }
    let n = usize::try_from(n).unwrap_or(0);
    if n > buf.len() || n % SLOT != 0 || n == buf.len() {
        return None;
    }
    let mut out = Vec::with_capacity(n / SLOT);
    for off in (0..n).step_by(SLOT) {
        out.push(i32::from_ne_bytes(buf[off..off + 4].try_into().ok()?));
    }
    Some(out)
}

#[cfg(target_os = "linux")]
fn open_fds(pid: libc::pid_t) -> Option<Vec<i32>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(format!("/proc/{pid}/fd")).ok()? {
        let name = entry.ok()?.file_name();
        out.push(name.to_str()?.parse().ok()?);
    }
    Some(out)
}

#[test]
fn dest_deny_walk_skips_git_and_does_not_charge_cache_artifacts() {
    let dir = workspace();
    fs::write(dir.path().join(".env"), "SECRET=1\n").expect("env");
    fs::write(dir.path().join("readme.md"), "ok\n").expect("readme");
    fs::create_dir_all(dir.path().join("target/deps")).expect("target/deps");
    fs::write(dir.path().join("target/.env"), "SECRET=1\n").expect("target env");
    for i in 0..30 {
        fs::write(
            dir.path()
                .join("target/deps")
                .join(format!("crate{i}.rmeta")),
            [],
        )
        .expect("dummy");
    }
    fs::create_dir_all(dir.path().join(".git")).expect("git");
    fs::write(dir.path().join(".git/config"), "[core]\n").expect("git config");
    fs::write(dir.path().join(".git/.env"), "SECRET=1\n").expect("git env");
    let found = collect_workspace_dest_denies_limited(dir.path(), &DenyPolicy::default(), 8)
        .expect("cache artifacts must not exhaust dest-deny walk");
    assert!(
        found.iter().any(|d| d.path == dir.path().join(".env")),
        "workspace .env must dest-deny: {found:?}"
    );
    assert!(
        found
            .iter()
            .any(|d| d.path == dir.path().join("target/.env")),
        "target/.env must dest-deny: {found:?}"
    );
    assert!(
        found.iter().all(|d| d.path != dir.path().join(".git/.env")),
        "must not dest-deny .git/.env: {found:?}"
    );
    assert!(
        found
            .iter()
            .all(|d| d.path.file_name().is_none_or(|n| n != "readme.md")),
        "readme.md must not dest-deny: {found:?}"
    );
}

#[cfg(unix)]
#[test]
fn dest_deny_walk_skips_directory_symlink() {
    let dir = workspace();
    let outside = TempDir::new().expect("outside");
    fs::write(outside.path().join(".env"), "SECRET=1\n").expect("outside env");
    std::os::unix::fs::symlink(outside.path(), dir.path().join("out")).expect("symlink");
    let found = collect_workspace_dest_denies(dir.path(), &DenyPolicy::default()).expect("walk");
    assert!(
        found.iter().all(|d| !d.path.starts_with(outside.path())),
        "must not follow dir symlink to outside dest-deny: {found:?}"
    );
}

#[test]
fn collect_workspace_dest_denies_includes_empty_ssh_directory() {
    let dir = workspace();
    let ssh = dir.path().join(".ssh");
    fs::create_dir_all(&ssh).expect(".ssh");
    let found = collect_workspace_dest_denies(dir.path(), &DenyPolicy::default()).expect("collect");
    assert!(
        found
            .iter()
            .any(|d| d.path == ssh && d.kind == DestDenyKind::DenyGlob),
        "empty .ssh directory must be on dest_denies: {found:?}"
    );
    let jail = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
    assert!(
        jail.dest_denies().iter().any(|d| d.path == ssh),
        "process_jail dest_denies must include .ssh: {:?}",
        jail.dest_denies()
    );
}

#[test]
fn collect_workspace_dest_denies_includes_ssh_dir_and_nested_file() {
    let dir = workspace();
    let ssh = dir.path().join(".ssh");
    fs::create_dir_all(&ssh).expect(".ssh");
    let key = ssh.join("id_ed25519");
    fs::write(&key, "SECRET=1\n").expect("key");
    let found = collect_workspace_dest_denies(dir.path(), &DenyPolicy::default()).expect("collect");
    assert!(
        found
            .iter()
            .any(|d| d.path == ssh && d.kind == DestDenyKind::DenyGlob),
        ".ssh directory must dest-deny: {found:?}"
    );
    assert!(
        found.iter().any(|d| d.path == key),
        "nested .ssh file must still dest-deny: {found:?}"
    );
    let jail = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
    assert!(
        jail.dest_denies().iter().any(|d| d.path == ssh),
        "process_jail dest_denies must include .ssh: {:?}",
        jail.dest_denies()
    );
    assert!(
        jail.dest_denies().iter().any(|d| d.path == key),
        "process_jail dest_denies must keep nested .ssh file: {:?}",
        jail.dest_denies()
    );
}

#[test]
fn collect_workspace_dest_denies_includes_cache_ssh_directory() {
    let dir = workspace();
    let ssh = dir.path().join("target").join(".ssh");
    fs::create_dir_all(&ssh).expect("target/.ssh");
    let key = ssh.join("id_ed25519");
    fs::write(&key, "SECRET=1\n").expect("key");
    let found = collect_workspace_dest_denies(dir.path(), &DenyPolicy::default()).expect("collect");
    assert!(
        found
            .iter()
            .any(|d| d.path == ssh && d.kind == DestDenyKind::DenyGlob),
        "cache-tree .ssh directory must dest-deny: {found:?}"
    );
    assert!(
        found.iter().any(|d| d.path == key),
        "nested cache .ssh file must still dest-deny: {found:?}"
    );
}

#[test]
fn cache_walk_dest_denies_glob_names_not_hardlink_siblings() {
    let dir = workspace();
    let target = dir.path().join("target");
    let deps = target.join("debug").join("deps");
    fs::create_dir_all(&deps).expect("deps");
    let env = target.join(".env");
    fs::write(&env, "SECRET=1\n").expect(".env");
    let rlib = deps.join("libfoo.rlib");
    fs::hard_link(&env, &rlib).expect("hardlink rlib");

    let found = collect_workspace_dest_denies(dir.path(), &DenyPolicy::default()).expect("collect");
    assert!(
        found
            .iter()
            .any(|d| d.path == env && d.kind == DestDenyKind::DenyGlob),
        "target/.env must dest-deny by name: {found:?}"
    );
    assert!(
        found.iter().all(|d| d.path != rlib),
        "cache walk is dest-deny names only; hardlink sibling rlib must not be planted: {found:?}"
    );
}

#[cfg(unix)]
#[test]
fn dest_deny_walk_does_not_follow_ssh_directory_symlink() {
    let dir = workspace();
    let outside = TempDir::new().expect("outside");
    fs::write(outside.path().join("id_ed25519"), "SECRET=1\n").expect("outside key");
    std::os::unix::fs::symlink(outside.path(), dir.path().join(".ssh")).expect("symlink");
    let found = collect_workspace_dest_denies(dir.path(), &DenyPolicy::default()).expect("walk");
    assert!(
        found.iter().all(|d| !d.path.starts_with(outside.path())),
        "must not follow .ssh dir symlink: {found:?}"
    );
}

#[test]
fn workspace_is_readwrite() {
    let dir = workspace();
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let root = fs::canonicalize(dir.path()).expect("canon");
    let grant = policy
        .grants()
        .iter()
        .find(|g| g.path == root)
        .expect("workspace grant");
    assert_eq!(grant.access, KernelAccess::ReadWrite);
    assert!(policy.network_blocked());
}

#[test]
fn extra_root_is_readwrite() {
    let dir = workspace();
    let extra = TempDir::new().expect("extra");
    let policy = process_jail(dir.path(), [extra.path()]).expect("policy");
    let extra_root = fs::canonicalize(extra.path()).expect("canon");
    let grant = policy
        .grants()
        .iter()
        .find(|g| g.path == extra_root)
        .expect("extra grant");
    assert_eq!(grant.access, KernelAccess::ReadWrite);
}

#[test]
fn process_jail_dest_denies_extra_root_env_and_not_ok_txt() {
    let dir = workspace();
    fs::write(dir.path().join("readme.md"), "ok\n").expect("readme");
    let extra = TempDir::new().expect("extra");
    fs::write(extra.path().join(".env"), "SECRET=1\n").expect("extra .env");
    fs::write(extra.path().join("ok.txt"), "ok\n").expect("ok.txt");
    let policy = process_jail(dir.path(), [extra.path()]).expect("policy");
    let extra_env = extra.path().join(".env");
    assert!(
        policy.dest_denies().iter().any(|d| d.path == extra_env
            || (d.path.file_name().is_some_and(|n| n == ".env")
                && d.path.starts_with(extra.path()))),
        "process_jail must dest-deny extra-root .env: {:?}",
        policy.dest_denies()
    );
    assert!(
        policy
            .dest_denies()
            .iter()
            .all(|d| d.path.file_name().is_none_or(|n| n != "ok.txt")),
        "extra-root ok.txt must not be dest-denied: {:?}",
        policy.dest_denies()
    );
}

#[test]
fn process_jail_dest_denies_extra_root_hardlink_sibling() {
    let dir = workspace();
    let extra = TempDir::new().expect("extra");
    fs::write(extra.path().join(".env"), "SECRET=1\n").expect("extra .env");
    fs::hard_link(extra.path().join(".env"), extra.path().join("notes.txt")).expect("hardlink");
    for i in 0..32 {
        fs::write(extra.path().join(format!("f{i}.txt")), "x\n").expect("bulk");
    }
    let policy = process_jail(dir.path(), [extra.path()]).expect("policy");
    let notes = extra.path().join("notes.txt");
    assert!(
        policy.dest_denies().iter().any(|d| d.path == notes
            || (d.path.file_name().is_some_and(|n| n == "notes.txt")
                && d.path.starts_with(extra.path()))),
        "process_jail must dest-deny extra-root hardlink sibling: {:?}",
        policy.dest_denies()
    );
    assert!(
        policy.dest_denies().iter().all(|d| d
            .path
            .file_name()
            .is_none_or(|n| !n.to_string_lossy().starts_with('f'))),
        "extra-root bulk files must not be dest-denied: {:?}",
        policy.dest_denies()
    );
}

#[test]
fn extra_root_named_target_is_glob_only_cache_walk() {
    let dir = workspace();
    let parent = TempDir::new().expect("parent");
    let extra = parent.path().join("target");
    fs::create_dir_all(extra.join("debug").join("deps")).expect("target/debug/deps");
    let env = extra.join(".env");
    fs::write(&env, "SECRET=1\n").expect("target/.env");
    let rlib = extra.join("debug").join("deps").join("libfoo.rlib");
    fs::hard_link(&env, &rlib).expect("hardlink rlib");
    let policy = process_jail(dir.path(), [&extra]).expect("policy");
    assert!(
        policy
            .dest_denies()
            .iter()
            .any(|d| d.path == env && d.kind == DestDenyKind::DenyGlob),
        "extra-root target/.env must dest-deny by name: {:?}",
        policy.dest_denies()
    );
    assert!(
        policy.dest_denies().iter().all(|d| d.path != rlib),
        "extra-root named target is cache glob-only; rlib hardlink sibling must not be planted: {:?}",
        policy.dest_denies()
    );
}

#[test]
fn extra_root_under_target_debug_is_glob_only_cache_walk() {
    let dir = workspace();
    let parent = TempDir::new().expect("parent");
    let extra = parent.path().join("target").join("debug");
    fs::create_dir_all(extra.join("deps")).expect("target/debug/deps");
    let env = extra.join(".env");
    fs::write(&env, "SECRET=1\n").expect("debug/.env");
    let rlib = extra.join("deps").join("libfoo.rlib");
    fs::hard_link(&env, &rlib).expect("hardlink rlib");
    let policy = process_jail(dir.path(), [&extra]).expect("policy");
    assert!(
        policy
            .dest_denies()
            .iter()
            .any(|d| d.path == env && d.kind == DestDenyKind::DenyGlob),
        "extra-root target/debug/.env must dest-deny by name: {:?}",
        policy.dest_denies()
    );
    assert!(
        policy.dest_denies().iter().all(|d| d.path != rlib),
        "extra-root under target/ is cache glob-only; rlib hardlink sibling must not be planted: {:?}",
        policy.dest_denies()
    );
}

#[cfg(target_os = "macos")]
#[test]
fn process_jail_canonical_workspace_also_grants_unprefixed() {
    let dir = workspace();
    let presented = dir.path().to_path_buf();
    let canon = fs::canonicalize(&presented).expect("canon workspace");
    if presented == canon {
        return;
    }
    let policy = process_jail(&canon, [] as [&Path; 0]).expect("policy");
    assert!(
        policy
            .grants()
            .iter()
            .any(|g| g.path == canon && g.access == KernelAccess::ReadWrite),
        "canonical workspace must stay ReadWrite: {:?}",
        policy.grants()
    );
    assert!(
        policy
            .grants()
            .iter()
            .any(|g| g.path == presented && g.access == KernelAccess::ReadWrite),
        "presented workspace alias must be ReadWrite after canon-only jail: {:?}",
        policy.grants()
    );
}

#[cfg(target_os = "macos")]
#[test]
fn extra_root_tmp_grants_presented_and_canonical() {
    let tmp = Path::new("/tmp");
    if !tmp.is_dir() {
        return;
    }
    let Ok(canon) = fs::canonicalize(tmp) else {
        return;
    };
    let dir = workspace();
    let policy = process_jail(dir.path(), [tmp]).expect("policy");
    let presented = policy
        .grants()
        .iter()
        .find(|g| g.path == tmp)
        .expect("presented /tmp grant");
    assert_eq!(presented.access, KernelAccess::ReadWrite);
    let resolved = policy
        .grants()
        .iter()
        .find(|g| g.path == canon)
        .expect("canonical /tmp grant");
    assert_eq!(resolved.access, KernelAccess::ReadWrite);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn process_jail_grants_presented_tmp_after_resolve_extra_root() {
    let tmp = Path::new("/tmp");
    if !tmp.is_dir() {
        return;
    }
    let dir = workspace();
    let canon = resolve_extra_root(dir.path(), "/tmp").expect("explicit /tmp");
    let policy = process_jail(dir.path(), [tmp]).expect("policy");
    let presented = policy
        .grants()
        .iter()
        .find(|g| g.path == tmp)
        .unwrap_or_else(|| {
            panic!(
                "presented /tmp grant after resolve_extra_root -> {}",
                canon.display()
            )
        });
    assert_eq!(presented.access, KernelAccess::ReadWrite);
}

#[test]
fn never_grants_filesystem_root() {
    let dir = workspace();
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    for grant in policy.grants() {
        assert!(
            grant.path.parent().is_some() && !grant.path.parent().unwrap().as_os_str().is_empty(),
            "grant must not be filesystem root: {}",
            grant.path.display()
        );
    }
}

#[test]
fn filesystem_root_as_workspace_is_refused() {
    #[cfg(unix)]
    {
        let err = process_jail("/", std::iter::empty::<&Path>()).expect_err("root");
        assert!(matches!(err, KernelError::FsRoot(_)));
    }
    #[cfg(windows)]
    {
        let root = Path::new(r"C:\");
        if root.exists() {
            let err = process_jail(root, std::iter::empty::<&Path>()).expect_err("root");
            assert!(matches!(err, KernelError::FsRoot(_)));
        }
    }
}

#[test]
fn extra_root_filesystem_root_is_refused() {
    let dir = workspace();
    #[cfg(unix)]
    {
        let err = process_jail(dir.path(), ["/"]).expect_err("extra root");
        assert!(matches!(err, KernelError::FsRoot(_)));
    }
    #[cfg(windows)]
    {
        let root = Path::new(r"C:\");
        if root.exists() {
            let err = process_jail(dir.path(), [root]).expect_err("extra root");
            assert!(matches!(err, KernelError::FsRoot(_)));
        }
    }
}

#[test]
fn filesystem_root_error_names_path_and_subdirectory() {
    fn assert_names_path_and_next_step(err: &KernelError, refused: &Path) {
        let msg = err.to_string();
        let path = refused.display().to_string();
        assert!(
            msg.contains(&path),
            "FsRoot must name refused path {path}: {msg}"
        );
        assert!(
            msg.to_ascii_lowercase().contains("subdirectory"),
            "FsRoot must say use a subdirectory: {msg}"
        );
    }
    #[cfg(unix)]
    {
        let refused = Path::new("/");
        let err = process_jail(refused, std::iter::empty::<&Path>()).expect_err("root");
        assert_names_path_and_next_step(&err, refused);
        let extra = process_jail(workspace().path(), [refused]).expect_err("extra root");
        assert_names_path_and_next_step(&extra, refused);
    }
    #[cfg(windows)]
    {
        let refused = Path::new(r"C:\");
        if refused.exists() {
            let err = process_jail(refused, std::iter::empty::<&Path>()).expect_err("root");
            assert_names_path_and_next_step(&err, refused);
            let extra = process_jail(workspace().path(), [refused]).expect_err("extra root");
            assert_names_path_and_next_step(&extra, refused);
        }
    }
}

#[test]
fn home_as_workspace_is_refused() {
    let Some(home) = user_home_dir() else {
        return;
    };
    if !home.is_dir() {
        return;
    }
    let err = process_jail(&home, std::iter::empty::<&Path>()).expect_err("home");
    match err {
        KernelError::Home(path) => {
            let msg = KernelError::Home(path.clone()).to_string();
            assert!(
                msg.contains(&path.display().to_string()),
                "Home must name refused path: {msg}"
            );
            assert!(
                msg.to_ascii_lowercase().contains("subdirectory"),
                "Home must say use a subdirectory: {msg}"
            );
        }
        other => panic!("expected Home, got {other}"),
    }
}

#[test]
fn home_as_extra_root_is_refused() {
    let Some(home) = user_home_dir() else {
        return;
    };
    if !home.is_dir() {
        return;
    }
    let dir = workspace();
    let err = process_jail(dir.path(), [&home]).expect_err("home extra");
    match err {
        KernelError::Home(path) => {
            let msg = KernelError::Home(path.clone()).to_string();
            assert!(
                msg.contains(&path.display().to_string()),
                "Home extra must name refused path: {msg}"
            );
            assert!(
                msg.to_ascii_lowercase().contains("subdirectory"),
                "Home extra must say use a subdirectory: {msg}"
            );
        }
        other => panic!("expected Home extra, got {other}"),
    }
}

#[test]
fn temp_workspace_is_not_home() {
    let dir = workspace();
    process_jail(dir.path(), std::iter::empty::<&Path>()).expect("temp workspace");
}

#[cfg(unix)]
#[test]
fn extra_tmp_is_not_treated_as_home() {
    if !Path::new("/tmp").is_dir() {
        return;
    }
    let dir = workspace();
    process_jail(dir.path(), ["/tmp"]).expect("explicit /tmp extra");
}

fn user_home_dir() -> Option<PathBuf> {
    let raw = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
    fs::canonicalize(raw).ok()
}

#[test]
fn missing_workspace_is_root_error() {
    let missing = PathBuf::from("/no-such-workpen-workspace-dir");
    let err = process_jail(&missing, std::iter::empty::<&Path>()).expect_err("missing");
    assert!(matches!(err, KernelError::Root(_)));
}

#[test]
fn existing_system_dirs_are_read() {
    let dir = workspace();
    let presented = dir.path();
    let policy = process_jail(presented, std::iter::empty::<&Path>()).expect("policy");
    let workspace = fs::canonicalize(presented).expect("canon");
    for grant in policy.grants() {
        if grant.path == workspace || grant.path == presented {
            continue;
        }
        if grant.path == Path::new("/dev/null") {
            assert_eq!(
                grant.access,
                KernelAccess::ReadWrite,
                "/dev/null is the one read-write device file"
            );
            continue;
        }
        assert_eq!(
            grant.access,
            KernelAccess::Read,
            "system grant must be Read: {}",
            grant.path.display()
        );
    }
    #[cfg(unix)]
    {
        if Path::new("/usr").is_dir() {
            let usr = fs::canonicalize("/usr").expect("usr");
            let grant = policy
                .grants()
                .iter()
                .find(|g| g.path == usr)
                .expect("/usr");
            assert_eq!(grant.access, KernelAccess::Read);
        }
    }
}

#[cfg(unix)]
#[test]
fn extra_root_overlapping_system_dir_stays_readwrite() {
    if !Path::new("/usr").is_dir() {
        return;
    }
    let dir = workspace();
    let policy = process_jail(dir.path(), ["/usr"]).expect("policy");
    let usr = fs::canonicalize("/usr").expect("usr");
    let grant = policy
        .grants()
        .iter()
        .find(|g| g.path == usr)
        .expect("/usr");
    assert_eq!(grant.access, KernelAccess::ReadWrite);
}

#[test]
fn kernel_supported_matches_os_backends() {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    assert!(kernel_supported());
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    assert!(!kernel_supported());
}

#[cfg(unix)]
#[test]
fn extra_system_read_dirs_are_granted_when_present() {
    let dir = workspace();
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    for candidate in [
        "/dev",
        "/etc",
        "/opt/homebrew",
        "/usr/local",
        "/var/select",
        "/private/var/select",
    ] {
        let path = Path::new(candidate);
        if !path.is_dir() {
            continue;
        }
        if path.parent().is_some() && !path.parent().unwrap().as_os_str().is_empty() {
            let grant = policy
                .grants()
                .iter()
                .find(|g| g.path == path)
                .unwrap_or_else(|| panic!("missing presented system Read grant: {candidate}"));
            assert_eq!(
                grant.access,
                KernelAccess::Read,
                "presented system grant must be Read: {candidate}"
            );
        }
        let Ok(resolved) = fs::canonicalize(path) else {
            continue;
        };
        if resolved.parent().is_none()
            || resolved.parent().is_some_and(|p| p.as_os_str().is_empty())
        {
            continue;
        }
        let grant = policy
            .grants()
            .iter()
            .find(|g| g.path == resolved)
            .unwrap_or_else(|| panic!("missing canonical system Read grant: {candidate}"));
        assert_eq!(
            grant.access,
            KernelAccess::Read,
            "canonical system grant must be Read: {candidate}"
        );
    }
}

#[test]
fn apply_pre_exec_does_not_jail_the_parent() {
    let dir = workspace();
    let outside = TempDir::new().expect("outside");
    let marker = outside.path().join("parent-still-free");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut cmd = Command::new("true");
    let applied = policy.apply_pre_exec(&mut cmd).expect("pre_exec");
    policy.discard_pre_exec();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    assert_eq!(applied, KernelApply::Applied);
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    assert_eq!(applied, KernelApply::UserspaceOnly);
    fs::write(&marker, "free").expect("parent must still write outside the workspace");
}

#[test]
fn pre_exec_report_is_send() {
    fn assert_send<T: Send>() {}
    assert_send::<PreExecReport>();
}

/// `true` has no grandchild. The report moves to the thread that waited,
/// the same migration an `.await` can do.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn pre_exec_report_finish_on_another_thread_keeps_a_clean_command() {
    let dir = workspace();
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut cmd = Command::new("true");
    let (applied, report) = policy.apply_pre_exec_report(&mut cmd).expect("pre_exec");
    assert_eq!(applied, KernelApply::Applied);
    let mut child = cmd.spawn().expect("spawn");
    let finished = std::thread::spawn(move || {
        let status = child.wait().expect("wait");
        report.finish(status, false)
    })
    .join()
    .expect("finish thread");
    let status = finished.expect("clean true must not be a missed descendant");
    assert!(status.success(), "finish must keep the child status");
}

/// Two reports stay independent. A thread-local slot would drop the first
/// pipe when the second `apply` runs.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn two_pre_exec_reports_finish_on_other_threads() {
    let dir = workspace();
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut first = Command::new("true");
    let mut second = Command::new("true");
    let (applied, report_a) = policy.apply_pre_exec_report(&mut first).expect("first");
    assert_eq!(applied, KernelApply::Applied);
    let (applied, report_b) = policy.apply_pre_exec_report(&mut second).expect("second");
    assert_eq!(applied, KernelApply::Applied);
    let mut child_a = first.spawn().expect("spawn first");
    let mut child_b = second.spawn().expect("spawn second");
    let left = std::thread::spawn(move || {
        let status = child_a.wait().expect("wait first");
        report_a.finish(status, false)
    });
    let right = std::thread::spawn(move || {
        let status = child_b.wait().expect("wait second");
        report_b.finish(status, false)
    });
    let status_a = left
        .join()
        .expect("first finish thread")
        .expect("first true must not be a missed descendant");
    let status_b = right
        .join()
        .expect("second finish thread")
        .expect("second true must not be a missed descendant");
    assert!(status_a.success() && status_b.success());
}

/// No spawn means the reaper never writes. That is still a miss unless
/// the host deadline already fired. `discard` must not stick the next pipe.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn pre_exec_report_without_spawn_is_descendants_unless_timed_out() {
    let dir = workspace();
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let status = Command::new("true").status().expect("status");
    let mut skipped = Command::new("true");
    let (applied, report) = policy
        .apply_pre_exec_report(&mut skipped)
        .expect("pre_exec");
    assert_eq!(applied, KernelApply::Applied);
    drop(skipped);
    let missed = std::thread::spawn(move || report.finish(status, false))
        .join()
        .expect("finish thread");
    assert!(
        matches!(missed, Err(KernelError::Descendants)),
        "an unread reaper must not look tracked: {missed:?}"
    );

    let mut skipped = Command::new("true");
    let (_, report) = policy
        .apply_pre_exec_report(&mut skipped)
        .expect("pre_exec");
    drop(skipped);
    let kept = std::thread::spawn(move || report.finish(status, true))
        .join()
        .expect("timeout finish thread")
        .expect("deadline keeps the status");
    assert!(kept.success(), "timeout must ignore the report");

    let mut abandoned = Command::new("true");
    let (_, report) = policy
        .apply_pre_exec_report(&mut abandoned)
        .expect("pre_exec");
    report.discard();
    drop(abandoned);

    let mut again = Command::new("true");
    let (applied, report) = policy.apply_pre_exec_report(&mut again).expect("next");
    assert_eq!(applied, KernelApply::Applied);
    let mut child = again.spawn().expect("spawn");
    let status = std::thread::spawn(move || {
        let status = child.wait().expect("wait");
        report.finish(status, false)
    })
    .join()
    .expect("next finish thread")
    .expect("discard must not stick the next command");
    assert!(status.success(), "finish must keep the child status");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn apply_pre_exec_child_can_echo() {
    let dir = workspace();
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut cmd = Command::new("/bin/echo");
    cmd.arg("ok");
    assert_eq!(
        policy.apply_pre_exec(&mut cmd).expect("pre_exec"),
        KernelApply::Applied
    );
    let out = cmd.output().expect("spawn child");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "ok");
    let status = policy
        .finish_pre_exec(out.status, false)
        .expect("tracked descendants");
    assert!(status.success(), "finish must keep the child status");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn discard_pre_exec_then_finish_is_descendants() {
    let dir = workspace();
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut cmd = Command::new("/bin/echo");
    cmd.arg("ok");
    assert_eq!(
        policy.apply_pre_exec(&mut cmd).expect("pre_exec"),
        KernelApply::Applied
    );
    let out = cmd.output().expect("spawn child");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    policy.discard_pre_exec();
    let err = policy
        .finish_pre_exec(out.status, false)
        .expect_err("discarded report");
    assert!(
        matches!(err, KernelError::Descendants),
        "a discarded report must not look like a tracked tree: {err}"
    );

    let mut again = Command::new("/bin/echo");
    again.arg("ok");
    assert_eq!(
        policy.apply_pre_exec(&mut again).expect("pre_exec"),
        KernelApply::Applied
    );
    let out = again.output().expect("spawn child");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let status = policy
        .finish_pre_exec(out.status, false)
        .expect("a later apply still tracks a child with no grandchildren");
    assert!(status.success(), "finish must keep the child status");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn finish_pre_exec_without_a_report_is_descendants_unless_timed_out() {
    let dir = workspace();
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let status = Command::new("true").status().expect("true");
    let err = policy
        .finish_pre_exec(status, false)
        .expect_err("missing report");
    assert!(
        matches!(err, KernelError::Descendants),
        "a missing report must not look like a tracked tree: {err}"
    );
    let kept = policy
        .finish_pre_exec(status, true)
        .expect("deadline keeps the status");
    assert!(kept.success(), "timeout must ignore the report");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
const HOST_RACER_C: &str = r#"
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

int main(int argc, char **argv) {
    pid_t pid;
    FILE *handle;
    int fd;
    if (argc < 2) {
        return 2;
    }
    pid = fork();
    if (pid < 0) {
        return 1;
    }
    if (pid == 0) {
        if (setsid() < 0) {
            _exit(1);
        }
        fd = open("/dev/null", O_RDWR);
        if (fd >= 0) {
            dup2(fd, 0);
            dup2(fd, 1);
            dup2(fd, 2);
            if (fd > 2) {
                close(fd);
            }
        }
        for (;;) {
            pause();
        }
    }
    handle = fopen(argv[1], "w");
    if (handle == 0) {
        _exit(1);
    }
    fprintf(handle, "%ld\n", (long)pid);
    fclose(handle);
    _exit(0);
}
"#;

#[cfg(any(target_os = "linux", target_os = "macos"))]
const HOST_CAP_C: &str = r#"
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char **argv) {
    int n;
    int i;
    FILE *handle;
    if (argc < 3) {
        return 2;
    }
    n = atoi(argv[1]);
    handle = fopen(argv[2], "w");
    if (handle == 0) {
        return 1;
    }
    for (i = 0; i < n; i++) {
        pid_t pid = fork();
        if (pid < 0) {
            return 1;
        }
        if (pid == 0) {
            int fd;
            if (setsid() < 0) {
                _exit(1);
            }
            fd = open("/dev/null", O_RDWR);
            if (fd >= 0) {
                dup2(fd, 0);
                dup2(fd, 1);
                dup2(fd, 2);
                if (fd > 2) {
                    close(fd);
                }
            }
            for (;;) {
                pause();
            }
        }
        fprintf(handle, "%ld\n", (long)pid);
    }
    if (fclose(handle) != 0) {
        return 1;
    }
    /* Stay alive so the reaper can count past the recorded set. */
    usleep(300000);
    return 0;
}
"#;

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn pid_alive(pid: &str) -> bool {
    Command::new("/bin/kill")
        .args(["-0", pid])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn kill_pid(pid: &str) {
    let _ = Command::new("/bin/kill")
        .args(["-9", pid])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

/// Kills every pid in the file when the test ends, including on panic.
#[cfg(any(target_os = "linux", target_os = "macos"))]
struct KillPidFile(PathBuf);

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Drop for KillPidFile {
    fn drop(&mut self) {
        let Ok(text) = fs::read_to_string(&self.0) else {
            return;
        };
        for pid in text.split_whitespace() {
            kill_pid(pid);
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn compile_c(dir: &Path, name: &str, source: &str) -> Option<PathBuf> {
    let src = dir.join(format!("{name}.c"));
    let bin = dir.join(name);
    fs::write(&src, source).ok()?;
    let compiled = Command::new("cc")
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

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn host_wait(policy: &workpen::KernelPolicy, cmd: &mut Command) -> std::process::ExitStatus {
    policy.apply_pre_exec(cmd).expect("pre_exec");
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            policy.discard_pre_exec();
            panic!("spawn: {err}");
        }
    };
    match child.wait() {
        Ok(status) => status,
        Err(err) => {
            policy.discard_pre_exec();
            panic!("wait: {err}");
        }
    }
}

/// The host spawned the child itself. Success from `wait` is not a
/// tracked tree: `finish_pre_exec` has to surface the miss.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn apply_pre_exec_finish_reports_when_descendant_cap_is_exceeded() {
    let dir = workspace();
    let Some(bin) = compile_c(dir.path(), "hostcap", HOST_CAP_C) else {
        return;
    };
    let pid_path = dir.path().join("pids.txt");
    let _cleanup = KillPidFile(pid_path.clone());
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut cmd = Command::new(&bin);
    cmd.current_dir(dir.path())
        .arg("129")
        .arg(&pid_path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let status = host_wait(&policy, &mut cmd);
    assert!(
        status.success(),
        "the reaper still exits with the command status, not exit 4"
    );
    let err = policy
        .finish_pre_exec(status, false)
        .expect_err("129 descendants must not fit");
    assert!(
        matches!(err, KernelError::Descendants),
        "finish must return Descendants, not the child status: {err}"
    );
    let text = fs::read_to_string(&pid_path).unwrap_or_default();
    let pids: Vec<&str> = text.split_whitespace().collect();
    assert_eq!(pids.len(), 129, "helper did not record 129 pids: {text:?}");
    let alive: Vec<&str> = pids.into_iter().filter(|pid| pid_alive(pid)).collect();
    assert!(
        alive.is_empty(),
        "finish reported the cap but left pids alive: {alive:?}"
    );
}

/// Fork, `setsid`, and exit before a poll can see the child. The host
/// uses `apply_pre_exec` plus `finish_pre_exec`, not `run_child`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn apply_pre_exec_finish_stops_or_reports_a_fast_setsid_orphan() {
    let dir = workspace();
    let Some(bin) = compile_c(dir.path(), "hostracer", HOST_RACER_C) else {
        return;
    };
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut completed = 0;
    for trial in 0..20 {
        let pid_path = dir.path().join(format!("child-{trial}.pid"));
        let _cleanup = KillPidFile(pid_path.clone());
        let mut cmd = Command::new(&bin);
        cmd.current_dir(dir.path())
            .arg(&pid_path)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let status = host_wait(&policy, &mut cmd);
        let pid = fs::read_to_string(&pid_path).unwrap_or_default();
        let pid = pid.trim();
        if pid.is_empty() {
            // A loaded suite can reap the helper before it writes the
            // pid. That scheduling miss is not a completed trial.
            let _ = policy.finish_pre_exec(status, false);
            assert!(
                !status.success(),
                "trial {trial} exited 0 without writing a pid"
            );
            continue;
        }
        completed += 1;
        let alive = pid_alive(pid);
        match policy.finish_pre_exec(status, false) {
            Ok(finished) => {
                assert!(
                    finished.success(),
                    "trial {trial} finish returned a failed status"
                );
                assert!(
                    !alive,
                    "trial {trial} returned success while pid {pid} was still alive"
                );
            }
            Err(KernelError::Descendants) => {}
            Err(err) => panic!("trial {trial} unexpected error: {err}"),
        }
    }
    assert!(
        completed >= 8,
        "{completed} trials recorded a child pid; the fixture did not write often enough"
    );
}

#[test]
fn run_child_does_not_jail_the_parent() {
    let dir = workspace();
    let outside = TempDir::new().expect("outside");
    let marker = outside.path().join("parent-still-free-run-child");
    let policy = with_token(process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy"));
    let mut cmd = inner_true_cmd();
    cmd.current_dir(dir.path());
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    {
        let (applied, status) = policy.run_child(cmd).expect("run_child");
        assert_eq!(applied, KernelApply::Applied);
        assert!(status.success(), "inner true/cmd must succeed: {status:?}");
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let err = policy.run_child(cmd).expect_err("no kernel backend");
        assert!(
            matches!(err, KernelError::Apply(_)),
            "unsupported OS must not spawn: {err}"
        );
    }
    fs::write(&marker, "free").expect("parent must still write outside the workspace");
}

#[cfg(unix)]
#[test]
fn run_child_timeout_kills_sleep() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let pid_path = dir.path().join("child.pid");
    let script = format!("echo $$ > {}; exec /bin/sleep 30", pid_path.display());
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", &script]).current_dir(dir.path());
    let start = Instant::now();
    let err = policy
        .run_child_timeout(cmd, Duration::from_secs(1))
        .expect_err("timeout");
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "timeout must return in under 10s: {:?}",
        start.elapsed()
    );
    assert!(
        matches!(err, KernelError::Timeout),
        "expected Timeout, got {err}"
    );
    let pid = fs::read_to_string(&pid_path).expect("child pid");
    let pid = pid.trim();
    assert!(!pid.is_empty(), "child must have written its pid");
    let still = Command::new("/bin/kill")
        .args(["-0", pid])
        .status()
        .expect("kill -0");
    assert!(
        !still.success(),
        "child pid {pid} must be gone after timeout"
    );
}

#[cfg(windows)]
#[test]
fn run_child_timeout_kills_sleeper() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    let policy = with_token(process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy"));
    let sleeper = write_windows_sleep_probe(dir.path(), 30);
    let mut cmd = Command::new(&sleeper);
    cmd.current_dir(dir.path());
    let start = Instant::now();
    let err = policy
        .run_child_timeout(cmd, Duration::from_secs(1))
        .expect_err("timeout");
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "timeout must return in under 10s: {:?}",
        start.elapsed()
    );
    assert!(
        matches!(err, KernelError::Timeout),
        "expected Timeout, got {err}"
    );
    let listed = Command::new("tasklist")
        .args(["/FI", "IMAGENAME eq sleep_probe.exe", "/NH"])
        .output()
        .expect("tasklist");
    let text = String::from_utf8_lossy(&listed.stdout);
    assert!(
        !text.to_ascii_lowercase().contains("sleep_probe.exe"),
        "sleeper still running after timeout: {text}"
    );
}

#[test]
fn run_child_timeout_fast_command_succeeds() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    let policy = with_token(process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy"));
    let mut cmd = inner_true_cmd();
    cmd.current_dir(dir.path());
    let (applied, status) = policy
        .run_child_timeout(cmd, Duration::from_secs(5))
        .expect("fast command");
    assert_eq!(applied, KernelApply::Applied);
    assert!(status.success(), "fast command must succeed: {status:?}");
}

#[cfg(windows)]
#[test]
fn run_child_windows_stdio_cmd_echo_does_not_hang() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    let policy = with_token(process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy"));
    let mut cmd = Command::new("cmd.exe");
    cmd.args(["/c", "echo hi"]).current_dir(dir.path());
    match policy.run_child_timeout(cmd, Duration::from_secs(5)) {
        Ok((applied, status)) => {
            assert_eq!(applied, KernelApply::Applied);
            assert!(status.success(), "cmd echo must succeed: {status:?}");
        }
        Err(KernelError::Timeout) => {
            panic!("cmd.exe /c echo hi timed out (stdio hang)")
        }
        Err(err) => panic!("cmd.exe /c echo hi failed: {err}"),
    }
}

/// `run_child` writes to this process. Libtest cannot hand that stream
/// back as a value, so a child of this harness calls `run_child` and the
/// parent reads the pipe. An early return would pass without the write.
#[cfg(all(windows, feature = "mxc"))]
#[test]
fn mxc_run_child_writes_captured_echo() {
    const MARK: &str = "WORKPEN_MXC_RUN_CHILD_ECHO";
    const TEXT: &str = "mxc-inherit-echo-ok";
    if std::env::var_os(MARK).is_some() {
        let dir = workspace();
        let policy = process_jail(dir.path(), std::iter::empty::<&Path>())
            .expect("policy")
            .with_windows_backend(workpen::WindowsBackend::Mxc);
        let mut cmd = Command::new(windows_comspec());
        cmd.args(["/C", &format!("echo {TEXT}")])
            .current_dir(dir.path());
        let (applied, status) = policy.run_child(cmd).expect("mxc run_child must start");
        assert_eq!(applied, KernelApply::Applied);
        assert!(status.success(), "echo must succeed: {status:?}");
        return;
    }
    // The workspace test build enables mxc through workpen-cli, and
    // windows-latest has no processmodel.dll.
    if std::env::var_os("WORKPEN_MXC_CI").is_none()
        && workpen::default_windows_backend() != workpen::WindowsBackend::Mxc
    {
        return;
    }
    let exe = std::env::current_exe().expect("current exe");
    let output = Command::new(exe)
        .args([
            "mxc_run_child_writes_captured_echo",
            "--exact",
            "--nocapture",
        ])
        .env(MARK, "1")
        .output()
        .expect("spawn mxc echo helper");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "mxc run_child helper failed: {stderr}{stdout}"
    );
    assert!(
        stdout.contains(TEXT),
        "run_child dropped mxc stdout: {stdout} stderr={stderr}"
    );
}

#[cfg(windows)]
#[test]
fn run_child_windows_stdio_bash_does_not_hang() {
    if !kernel_supported() {
        return;
    }
    let Some(bash) = windows_bash_exe() else {
        return;
    };
    let dir = workspace();
    let policy = with_token(process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy"));
    let mut cmd = Command::new(bash);
    cmd.args(["-c", "echo hi"]).current_dir(dir.path());
    match policy.run_child_timeout(cmd, Duration::from_secs(5)) {
        Ok((applied, _)) => {
            assert_eq!(applied, KernelApply::Applied);
        }
        Err(KernelError::Timeout) => {
            panic!("bash.exe -c echo hi timed out (stdio hang)")
        }
        Err(_) => {
            // Write-restricted token can deny MSYS
            // NtCreateDirectoryObject. That is not a stdio hang.
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn run_child_cannot_write_outside_workspace() {
    let dir = workspace();
    let outside = TempDir::new().expect("outside");
    let marker = outside.path().join("should-not-exist");
    let policy = with_token(process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy"));
    let script = format!("echo x > {}", marker.display());
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", &script]).current_dir(dir.path());
    let (applied, _) = policy.run_child(cmd).expect("run_child");
    assert_eq!(applied, KernelApply::Applied);
    assert!(
        !marker.exists(),
        "child wrote outside workspace at {}",
        marker.display()
    );
}

#[cfg(windows)]
#[test]
fn run_child_cannot_write_outside_workspace() {
    let dir = workspace();
    let outside = TempDir::new().expect("outside");
    let marker = outside.path().join("should-not-exist");
    let policy = with_token(process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy"));
    let mut cmd = Command::new(windows_comspec());
    cmd.args(["/C", &format!("echo x 1>{}", marker.display())])
        .current_dir(dir.path());
    let (applied, _) = policy.run_child(cmd).expect("run_child");
    assert_eq!(applied, KernelApply::Applied);
    assert!(
        !marker.exists(),
        "child wrote outside workspace at {}",
        marker.display()
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn run_child_can_write_inside_workspace() {
    let dir = workspace();
    let inside = dir.path().join("inside.txt");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "echo ok > inside.txt"])
        .current_dir(dir.path());
    let (applied, status) = policy.run_child(cmd).expect("run_child");
    assert_eq!(applied, KernelApply::Applied);
    assert!(status.success(), "inside write must succeed: {status:?}");
    let body = fs::read_to_string(&inside).expect("inside write");
    assert_eq!(body.trim(), "ok", "inside body={body:?}");
}

#[cfg(windows)]
#[test]
fn run_child_can_write_inside_workspace() {
    let dir = workspace();
    let inside = dir.path().join("inside.txt");
    let policy = with_token(process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy"));
    let mut cmd = Command::new(windows_comspec());
    cmd.args(["/C", "echo ok 1>inside.txt"])
        .current_dir(dir.path());
    let (applied, status) = policy.run_child(cmd).expect("run_child");
    assert_eq!(applied, KernelApply::Applied);
    assert!(status.success(), "inside write must succeed: {status:?}");
    let body = fs::read_to_string(&inside).expect("inside write");
    assert_eq!(body.trim(), "ok", "inside body={body:?}");
}

#[cfg(windows)]
#[test]
fn run_child_cannot_read_workspace_env_windows() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    fs::write(dir.path().join(".env"), "SECRET=1\n").expect("env");
    fs::write(dir.path().join("readme.md"), "ok\n").expect("readme");
    let policy = with_token(process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy"));
    let mut deny_cmd = Command::new(windows_comspec());
    deny_cmd
        .args(["/C", CMD_READ_DOTENV])
        .current_dir(dir.path());
    let (applied, status) = policy.run_child(deny_cmd).expect("run_child env");
    assert_eq!(applied, KernelApply::Applied);
    assert!(status.success(), "wrapper must finish: {status:?}");
    let leaked = fs::read_to_string(dir.path().join("env.out")).unwrap_or_default();
    assert!(
        !leaked.contains("SECRET"),
        "jailed child must not read .env: {leaked:?}"
    );
    let mut allow_cmd = Command::new(windows_comspec());
    allow_cmd
        .args(["/C", "type readme.md 1>readme.out"])
        .current_dir(dir.path());
    let (_applied, status) = policy.run_child(allow_cmd).expect("readme");
    assert!(status.success(), "readme wrapper must finish: {status:?}");
    let body = fs::read_to_string(dir.path().join("readme.out")).expect("readme.out");
    assert_eq!(body.trim(), "ok", "readme body={body:?}");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn run_child_network_blocked_tcp_fails() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    assert!(
        policy.network_blocked(),
        "process_jail must ask the kernel to block sockets"
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listen");
    let port = listener.local_addr().expect("addr").port();
    let marker = dir.path().join("tcp_started");
    let script = format!("touch tcp_started; echo >/dev/tcp/127.0.0.1/{port}");
    let mut cmd = Command::new("/bin/bash");
    cmd.args(["-c", &script]).current_dir(dir.path());
    let (applied, status) = policy.run_child(cmd).expect("run_child");
    assert_eq!(applied, KernelApply::Applied);
    assert!(marker.exists(), "probe must start before the TCP connect");
    assert!(
        !status.success(),
        "jailed child must not open TCP to 127.0.0.1:{port}: {status:?}"
    );
    listener
        .set_nonblocking(true)
        .expect("listener nonblocking");
    assert!(
        listener.accept().is_err(),
        "jailed child must not complete a TCP handshake on 127.0.0.1:{port}"
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn run_child_network_allowed_tcp_connects() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>())
        .expect("policy")
        .with_network(false);
    assert!(!policy.network_blocked());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listen");
    let port = listener.local_addr().expect("addr").port();
    let script = format!("echo >/dev/tcp/127.0.0.1/{port}");
    let mut cmd = Command::new("/bin/bash");
    cmd.args(["-c", &script]).current_dir(dir.path());
    let (_applied, status) = policy.run_child(cmd).expect("run_child");
    assert!(
        status.success(),
        "with_network(false) must allow TCP to 127.0.0.1:{port}: {status:?}"
    );
    listener
        .set_nonblocking(true)
        .expect("listener nonblocking");
    assert!(
        listener.accept().is_ok(),
        "handshake must complete on 127.0.0.1:{port}"
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn run_child_proxy_allows_one_localhost_port() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    let allowed = std::net::TcpListener::bind("127.0.0.1:0").expect("allowed");
    let blocked = std::net::TcpListener::bind("127.0.0.1:0").expect("blocked");
    let allowed_port = allowed.local_addr().expect("addr").port();
    let blocked_port = blocked.local_addr().expect("addr").port();
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>())
        .expect("policy")
        .with_network_proxy(allowed_port)
        .expect("proxy");
    let script = format!("echo >/dev/tcp/127.0.0.1/{allowed_port}");
    let mut cmd = Command::new("/bin/bash");
    cmd.args(["-c", &script]).current_dir(dir.path());
    let (_applied, status) = policy.run_child(cmd).expect("allowed connect");
    assert!(
        status.success(),
        "proxy port {allowed_port} must accept the child: {status:?}"
    );
    allowed.set_nonblocking(true).expect("allowed nonblocking");
    let _ = allowed.accept().expect("proxy handshake");

    let script = format!("echo >/dev/tcp/127.0.0.1/{blocked_port}");
    let mut cmd = Command::new("/bin/bash");
    cmd.args(["-c", &script]).current_dir(dir.path());
    let (_applied, output, timed_out) = policy
        .run_child_timeout_output(cmd, Duration::from_secs(3))
        .expect("blocked connect");
    assert!(
        !timed_out,
        "other localhost port must be a denial, not a timeout: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !output.status.success(),
        "other localhost port {blocked_port} must fail: {:?}",
        output.status
    );
    #[cfg(target_os = "macos")]
    {
        let err = String::from_utf8_lossy(&output.stderr);
        assert!(
            err.contains("Operation not permitted"),
            "other localhost port must be a Seatbelt denial: {err}"
        );
    }
    blocked.set_nonblocking(true).expect("blocked nonblocking");
    assert!(
        blocked.accept().is_err(),
        "other localhost port must not complete a handshake"
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn run_child_proxy_refuses_a_public_address() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    let allowed = std::net::TcpListener::bind("127.0.0.1:0").expect("allowed");
    let port = allowed.local_addr().expect("addr").port();
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>())
        .expect("policy")
        .with_network_proxy(port)
        .expect("proxy");
    let script = "echo >/dev/tcp/1.1.1.1/443";
    let mut cmd = Command::new("/bin/bash");
    cmd.args(["-c", script]).current_dir(dir.path());
    let (_applied, output, timed_out) = policy
        .run_child_timeout_output(cmd, Duration::from_secs(3))
        .expect("public");
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(!timed_out, "public address must fail closed: {err}");
    assert!(!output.status.success(), "public address connected: {err}");
    assert!(
        err.to_ascii_lowercase().contains("operation not permitted")
            || err.to_ascii_lowercase().contains("permission denied"),
        "public address must be the kernel denial: {err}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn run_child_proxy_refuses_a_workspace_unix_socket() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    let sock = std::env::temp_dir().join(format!("workpen-sock-{}-proxy", std::process::id()));
    let _ = std::fs::remove_file(&sock);
    let listener = std::os::unix::net::UnixListener::bind(&sock).expect("unix");
    std::fs::write(
        dir.path().join("sock.path"),
        sock.to_string_lossy().as_bytes(),
    )
    .expect("path");
    let allowed = std::net::TcpListener::bind("127.0.0.1:0").expect("tcp");
    let port = allowed.local_addr().expect("addr").port();
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>())
        .expect("policy")
        .with_network_proxy(port)
        .expect("proxy");
    let script = "perl -MSocket -e 'use Socket; my $path = do { local $/; open my $f, \"<\", \"sock.path\" or exit 2; <$f> }; socket(my $s, PF_UNIX, SOCK_STREAM, 0) or exit 2; connect($s, sockaddr_un($path)) or exit 1; exit 0'";
    let mut cmd = Command::new("/bin/bash");
    cmd.args(["-c", script]).current_dir(dir.path());
    let (_applied, status) = policy.run_child(cmd).expect("unix");
    assert!(
        !status.success(),
        "proxy-only must refuse a unix socket: {status:?}"
    );
    listener.set_nonblocking(true).expect("unix nonblocking");
    assert!(listener.accept().is_err(), "unix handshake must not finish");
}

#[cfg(target_os = "macos")]
#[test]
fn run_child_open_network_still_reaches_a_workspace_unix_socket() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    let sock = std::env::temp_dir().join(format!("workpen-sock-{}-open", std::process::id()));
    let _ = std::fs::remove_file(&sock);
    let listener = std::os::unix::net::UnixListener::bind(&sock).expect("unix");
    std::fs::write(
        dir.path().join("sock.path"),
        sock.to_string_lossy().as_bytes(),
    )
    .expect("path");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>())
        .expect("policy")
        .with_network(false);
    let script = "perl -MSocket -e 'use Socket; my $path = do { local $/; open my $f, \"<\", \"sock.path\" or exit 2; <$f> }; socket(my $s, PF_UNIX, SOCK_STREAM, 0) or exit 2; connect($s, sockaddr_un($path)) or exit 1; exit 0'";
    let mut cmd = Command::new("/bin/bash");
    cmd.args(["-c", script]).current_dir(dir.path());
    let (_applied, status) = policy.run_child(cmd).expect("unix");
    assert!(
        status.success(),
        "an open network must still connect a workspace unix socket: {status:?}"
    );
    listener.set_nonblocking(true).expect("unix nonblocking");
    let _ = listener.accept().expect("unix handshake");
}

#[cfg(target_os = "macos")]
#[test]
fn run_child_open_network_echo_prints() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>())
        .expect("policy")
        .with_network(false);
    let mut cmd = Command::new("/bin/echo");
    cmd.arg("ECHO_OK").current_dir(dir.path());
    let (_applied, output) = policy.run_child_output(cmd).expect("echo");
    assert!(output.status.success(), "{:?}", output.status);
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "ECHO_OK");
}

#[cfg(target_os = "macos")]
#[test]
fn run_child_open_network_denies_a_container_cli() {
    if !kernel_supported() {
        return;
    }
    let bin = ["/opt/homebrew/bin/docker", "/usr/local/bin/docker"]
        .into_iter()
        .find(|path| Path::new(path).is_file());
    let Some(bin) = bin else {
        return;
    };
    let dir = workspace();
    std::fs::write(dir.path().join("bin.path"), bin.as_bytes()).expect("bin path");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>())
        .expect("policy")
        .with_network(false);
    let script = r#"bin=$(cat bin.path); "$bin" version"#;
    let mut cmd = Command::new("/bin/bash");
    cmd.args(["-c", script]).current_dir(dir.path());
    let (_applied, output, timed_out) = policy
        .run_child_timeout_output(cmd, Duration::from_secs(3))
        .expect("docker");
    let err = String::from_utf8_lossy(&output.stderr);
    let out = String::from_utf8_lossy(&output.stdout);
    assert!(!timed_out, "container cli hung: {err} {out}");
    assert!(!output.status.success(), "container cli ran: {out} {err}");
    assert!(
        err.contains("Operation not permitted"),
        "container cli must be a Seatbelt denial: {err} {out}"
    );
    assert!(
        !out.contains("Client:") && !err.to_ascii_lowercase().contains("docker daemon"),
        "container cli reached the client: {out} {err}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn run_child_open_network_denies_docker_socket() {
    if !kernel_supported() {
        return;
    }
    let sock = ["/var/run/docker.sock", "/private/var/run/docker.sock"]
        .into_iter()
        .find(|path| Path::new(path).exists());
    let Some(sock) = sock else {
        return;
    };
    let dir = workspace();
    std::fs::write(dir.path().join("sock.path"), sock.as_bytes()).expect("sock path");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>())
        .expect("policy")
        .with_network(false);
    let script = "perl -MSocket -e 'use Socket; my $path = do { local $/; open my $f, \"<\", \"sock.path\" or exit 2; <$f> }; chomp $path; socket(my $s, PF_UNIX, SOCK_STREAM, 0) or do { print STDERR $!; exit 2 }; connect($s, sockaddr_un($path)) or do { print STDERR $!; exit 1 }; exit 0'";
    let mut cmd = Command::new("/bin/bash");
    cmd.args(["-c", script]).current_dir(dir.path());
    let (_applied, output, timed_out) = policy
        .run_child_timeout_output(cmd, Duration::from_secs(3))
        .expect("sock");
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(!timed_out, "docker socket connect hung: {err}");
    assert!(
        !output.status.success(),
        "docker socket connect succeeded: {err}"
    );
    assert!(
        err.contains("Operation not permitted"),
        "docker socket must be a Seatbelt denial: {err}"
    );

    let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
    let Some(home_sock) = home.map(|dir| dir.join(".docker/run/docker.sock")) else {
        return;
    };
    if !home_sock.exists() {
        return;
    }
    std::fs::write(
        dir.path().join("sock.path"),
        home_sock.to_string_lossy().as_bytes(),
    )
    .expect("home sock");
    let mut cmd = Command::new("/bin/bash");
    cmd.args(["-c", script]).current_dir(dir.path());
    let (_applied, output, timed_out) = policy
        .run_child_timeout_output(cmd, Duration::from_secs(3))
        .expect("home sock");
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(!timed_out, "home docker socket connect hung: {err}");
    assert!(
        !output.status.success(),
        "home docker socket connect succeeded: {err}"
    );
    assert!(
        err.contains("Operation not permitted"),
        "home docker socket must be a Seatbelt denial: {err}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn run_child_write_deny_keeps_git_readable() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    let git = dir.path().join(".git");
    std::fs::create_dir(&git).expect("git");
    std::fs::create_dir(git.join("hooks")).expect("hooks");
    std::fs::write(git.join("config"), b"MARKER\n").expect("config");
    std::fs::write(dir.path().join("file.txt"), b"ok\n").expect("file");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>())
        .expect("policy")
        .with_write_deny(&git)
        .expect("deny");
    let script = "cat .git/config > read.out; echo extra 2>append.err >> .git/config; rm .git/config 2>unlink.err; echo planted 2>create.err > .git/hooks/pre-commit; echo planted > new.txt";
    let mut cmd = Command::new("/bin/bash");
    cmd.args(["-c", script]).current_dir(dir.path());
    let (_applied, status) = policy.run_child(cmd).expect("run");
    assert!(
        status.success(),
        "read and workspace write must finish: {status:?}"
    );
    let body = std::fs::read_to_string(dir.path().join("read.out")).expect("read.out");
    assert!(body.contains("MARKER"), "{body:?}");
    assert_eq!(
        std::fs::read(git.join("config")).expect("config remains"),
        b"MARKER\n"
    );
    assert!(!git.join("hooks").join("pre-commit").exists());
    for name in ["append.err", "unlink.err", "create.err"] {
        let err = std::fs::read_to_string(dir.path().join(name)).expect(name);
        assert!(
            err.contains("Operation not permitted"),
            "{name} must be a Seatbelt denial: {err}"
        );
    }
    assert_eq!(
        std::fs::read_to_string(dir.path().join("new.txt")).expect("new"),
        "planted\n"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn run_child_write_deny_keeps_the_file_readable() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    let note = dir.path().join("note.txt");
    fs::write(&note, b"MARKER").expect("note");
    fs::write(dir.path().join("other.txt"), b"old").expect("other");
    fs::write(dir.path().join(".env"), b"SECRET\n").expect("env");
    let missing = dir.path().join("missing-gitdir");
    let started = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
    let policy = match started.with_write_deny(&note) {
        Err(KernelError::FileGrant {
            reason: workpen::FileGrantReason::RemountUnavailable,
            ..
        }) => {
            let again = process_jail(dir.path(), std::iter::empty::<&Path>())
                .expect("jail")
                .with_write_deny(&missing);
            assert!(
                matches!(
                    again,
                    Err(KernelError::FileGrant {
                        reason: workpen::FileGrantReason::RemountUnavailable,
                        ..
                    })
                ),
                "{again:?}"
            );
            assert!(!missing.exists(), "a missing path is not created");
            return;
        }
        Err(err) => panic!("write deny failed: {err}"),
        Ok(policy) => policy,
    };
    let policy = policy.with_write_deny(&missing).expect("missing stored");
    assert!(!missing.exists(), "a missing path is not created");
    let script = "cat note.txt > note.out; echo extra >> note.txt; : > note.txt; rm -f note.txt; echo written > other.txt; n=.; cat ${n}env >env.out; echo $? >env.code; true";
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", script]).current_dir(dir.path());
    let (_applied, status) = policy.run_child(cmd).expect("child");
    assert!(status.success(), "{status:?}");
    assert_eq!(fs::read(&note).expect("note"), b"MARKER");
    assert_eq!(
        fs::read(dir.path().join("other.txt")).expect("other"),
        b"written\n"
    );
    let leaked = fs::read_to_string(dir.path().join("env.out")).unwrap_or_default();
    assert!(!leaked.contains("SECRET"), "{leaked:?}");
    let code = fs::read_to_string(dir.path().join("env.code")).expect("env.code");
    assert_ne!(code.trim(), "0", "root .env must stay unreadable");

    let sub = dir.path().join("sub");
    fs::create_dir(&sub).expect("sub");
    fs::write(sub.join("keep.txt"), b"KEEP").expect("keep");
    fs::write(sub.join(".env"), b"SECRET\n").expect("nested env");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>())
        .expect("jail")
        .with_write_deny(&sub)
        .expect("directory deny");
    let script = "cat sub/keep.txt > keep.out; echo x > sub/new.txt; echo y > outside.txt; d=sub; n=.; cat \"$d\"/${n}env > subenv.out; echo $? > subenv.code; true";
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", script]).current_dir(dir.path());
    let (_applied, status) = policy.run_child(cmd).expect("directory child");
    assert!(status.success(), "{status:?}");
    assert_eq!(fs::read(sub.join("keep.txt")).expect("keep"), b"KEEP");
    assert!(
        !sub.join("new.txt").exists(),
        "a create inside the denied directory must fail"
    );
    assert_eq!(
        fs::read(dir.path().join("outside.txt")).expect("outside"),
        b"y\n"
    );
    let nested = fs::read_to_string(dir.path().join("subenv.out")).unwrap_or_default();
    assert!(!nested.contains("SECRET"), "{nested:?}");
    let nested_code = fs::read_to_string(dir.path().join("subenv.code")).expect("subenv.code");
    assert_ne!(nested_code.trim(), "0", "sub/.env must stay unreadable");
}

#[cfg(target_os = "linux")]
#[test]
fn a_linux_symlink_write_deny_keeps_the_target_read_only() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    let missing = dir.path().join("missing-write-deny");
    let note = dir.path().join("note.txt");
    fs::write(&note, b"MARKER").expect("note");
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&note, &link).expect("link");
    let started = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
    let policy = match started.with_write_deny(&link) {
        Err(KernelError::FileGrant {
            reason: workpen::FileGrantReason::RemountUnavailable,
            ..
        }) => {
            assert!(!missing.exists(), "a missing write deny is not created");
            let again = process_jail(dir.path(), std::iter::empty::<&Path>())
                .expect("jail")
                .with_write_deny(&missing);
            assert!(
                matches!(
                    again,
                    Err(KernelError::FileGrant {
                        reason: workpen::FileGrantReason::RemountUnavailable,
                        ..
                    })
                ),
                "{again:?}"
            );
            assert!(
                !missing.exists(),
                "unsupported write deny must not create the path"
            );
            return;
        }
        Err(err) => panic!("write deny failed: {err}"),
        Ok(policy) => policy,
    };

    let script = "cat link > link.out; echo extra >> link; rm link 2>unlink.err; echo planted > link 2>create.err; true";
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", script]).current_dir(dir.path());
    let (_applied, status) = policy.run_child(cmd).expect("one hop");
    assert!(status.success(), "{status:?}");
    let read = fs::read_to_string(dir.path().join("link.out")).expect("link.out");
    assert!(read.contains("MARKER"), "{read:?}");
    assert_eq!(fs::read(&note).expect("note bytes"), b"MARKER");
    assert!(
        std::fs::symlink_metadata(&link)
            .expect("link metadata")
            .file_type()
            .is_symlink(),
        "the denied name must still be the symlink"
    );
    let unlink_err = fs::read_to_string(dir.path().join("unlink.err")).unwrap_or_default();
    let create_err = fs::read_to_string(dir.path().join("create.err")).unwrap_or_default();
    let unlink_l = unlink_err.to_ascii_lowercase();
    let create_l = create_err.to_ascii_lowercase();
    assert!(
        unlink_l.contains("permission")
            || unlink_l.contains("read-only")
            || unlink_l.contains("busy")
            || unlink_l.contains("operation not permitted"),
        "{unlink_err}"
    );
    assert!(
        create_l.contains("permission")
            || create_l.contains("read-only")
            || create_l.contains("busy")
            || create_l.contains("operation not permitted")
            || create_l.contains("file exists"),
        "{create_err}"
    );

    let refuse = |path: &Path| {
        let policy = process_jail(dir.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_deny(path)
            .unwrap_or_else(|err| panic!("store {}: {err}", path.display()));
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "true"]).current_dir(dir.path());
        let err = policy.run_child(cmd).expect_err("child was not started");
        assert!(
            err.to_string().contains("child was not started"),
            "{path:?}: {err}"
        );
    };

    let loop_path = dir.path().join("loop");
    std::os::unix::fs::symlink(&loop_path, &loop_path).expect("loop");
    refuse(&loop_path);

    let mid = dir.path().join("mid");
    std::os::unix::fs::symlink(&note, &mid).expect("mid");
    let outer = dir.path().join("outer");
    std::os::unix::fs::symlink(&mid, &outer).expect("outer");
    refuse(&outer);

    let outside = workspace();
    let outside_file = outside.path().join("ext.txt");
    fs::write(&outside_file, b"OUT").expect("outside");
    let out_link = dir.path().join("out-link");
    std::os::unix::fs::symlink(&outside_file, &out_link).expect("out-link");
    refuse(&out_link);

    let alias = dir.path().join("alias");
    std::os::unix::fs::symlink(outside.path(), &alias).expect("alias");
    let via = dir.path().join("via");
    std::os::unix::fs::symlink(dir.path().join("alias").join("ext.txt"), &via).expect("via");
    refuse(&via);

    let secret = dir.path().join("secret.txt");
    fs::write(&secret, b"SECRET").expect("secret");
    let jump = dir.path().join("jump");
    std::os::unix::fs::symlink(&secret, &jump).expect("jump");
    let hop = dir.path().join("hop");
    std::os::unix::fs::symlink("jump/../secret.txt", &hop).expect("hop");
    refuse(&hop);

    let policy = process_jail(dir.path(), std::iter::empty::<&Path>())
        .expect("jail")
        .with_write_deny(&missing)
        .expect("missing stored");
    assert!(
        !missing.exists(),
        "with_write_deny must not create a missing path"
    );
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "true"]).current_dir(dir.path());
    policy
        .run_child(cmd)
        .expect("missing path still starts the child");
    assert!(
        !missing.exists(),
        "the child must not create the missing path"
    );

    let plain = dir.path().join("plain.txt");
    fs::write(&plain, b"PLAIN").expect("plain");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>())
        .expect("jail")
        .with_write_deny(&plain)
        .expect("plain deny");
    let mut cmd = Command::new("/bin/sh");
    cmd.args([
        "-c",
        "cat plain.txt > plain.out; echo extra >> plain.txt; true",
    ])
    .current_dir(dir.path());
    let (_applied, status) = policy.run_child(cmd).expect("plain child");
    assert!(status.success(), "{status:?}");
    assert_eq!(fs::read(&plain).expect("plain bytes"), b"PLAIN");
    assert!(
        fs::read_to_string(dir.path().join("plain.out"))
            .expect("plain.out")
            .contains("PLAIN")
    );

    fs::write(dir.path().join(".env"), b"SECRET\n").expect("env");
    let env_link = dir.path().join("env-link");
    std::os::unix::fs::symlink(dir.path().join(".env"), &env_link).expect("env-link");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>())
        .expect("jail")
        .with_write_deny(&env_link)
        .expect("env link deny");
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "n=.; cat ${n}env >env.out; echo $? >env.code; true"])
        .current_dir(dir.path());
    let (_applied, status) = policy.run_child(cmd).expect("hidden target");
    assert!(status.success(), "{status:?}");
    let leaked = fs::read_to_string(dir.path().join("env.out")).unwrap_or_default();
    assert!(!leaked.contains("SECRET"), "{leaked:?}");

    fs::remove_file(dir.path().join(".env")).expect("remove env file");
    let notes = dir.path().join("notes.txt");
    fs::write(&notes, b"SECRET\n").expect("notes");
    let env_name = dir.path().join(".env");
    std::os::unix::fs::symlink(&notes, &env_name).expect("env symlink");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>())
        .expect("jail")
        .with_write_deny(&env_name)
        .expect("dest-deny symlink");
    let mut cmd = Command::new("/bin/sh");
    cmd.args([
        "-c",
        "n=.; cat ${n}env >env-link.out; echo $? >env-link.code; true",
    ])
    .current_dir(dir.path());
    let (_applied, status) = policy.run_child(cmd).expect("hidden symlink");
    assert!(status.success(), "{status:?}");
    let leaked = fs::read_to_string(dir.path().join("env-link.out")).unwrap_or_default();
    assert!(!leaked.contains("SECRET"), "{leaked:?}");
}

#[cfg(target_os = "macos")]
#[test]
fn run_child_without_write_deny_can_append_git_config() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    let git = dir.path().join(".git");
    std::fs::create_dir(&git).expect("git");
    std::fs::write(git.join("config"), b"MARKER\n").expect("config");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut cmd = Command::new("/bin/bash");
    cmd.args(["-c", "echo extra >> .git/config"])
        .current_dir(dir.path());
    let (_applied, status) = policy.run_child(cmd).expect("run");
    assert!(status.success(), "{status:?}");
    let body = std::fs::read_to_string(git.join("config")).expect("config");
    assert!(body.contains("extra"), "{body:?}");
}

#[cfg(target_os = "macos")]
#[test]
fn run_child_write_deny_matches_the_other_tmp_spelling() {
    if !kernel_supported() {
        return;
    }
    let stamp = format!(
        "workpen-wd-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    );
    let public = PathBuf::from("/tmp").join(&stamp);
    let private = PathBuf::from("/private/tmp").join(&stamp);
    let _ = std::fs::remove_dir_all(&private);
    std::fs::create_dir_all(public.join(".git")).expect("git");
    std::fs::write(public.join(".git/config"), b"MARKER\n").expect("config");
    struct Clean(PathBuf);
    impl Drop for Clean {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _clean = Clean(private.clone());

    let policy = process_jail(&public, std::iter::empty::<&Path>())
        .expect("public jail")
        .with_write_deny(&private.join(".git"))
        .expect("private spelling");
    let mut cmd = Command::new("/bin/bash");
    cmd.args([
        "-c",
        "echo extra 2>append.err >> .git/config; echo ok > new.txt",
    ])
    .current_dir(&public);
    let (_applied, status) = policy.run_child(cmd).expect("public root");
    assert!(status.success(), "{status:?}");
    assert_eq!(
        std::fs::read(public.join(".git/config")).expect("config"),
        b"MARKER\n"
    );
    let err = std::fs::read_to_string(public.join("append.err")).expect("append.err");
    assert!(err.contains("Operation not permitted"), "{err}");

    let policy = process_jail(&private, std::iter::empty::<&Path>())
        .expect("private jail")
        .with_write_deny(&public.join(".git"))
        .expect("public spelling");
    let mut cmd = Command::new("/bin/bash");
    cmd.args(["-c", "rm .git/config 2>unlink.err; echo ok > kept.txt"])
        .current_dir(&private);
    let (_applied, status) = policy.run_child(cmd).expect("private root");
    assert!(status.success(), "{status:?}");
    assert_eq!(
        std::fs::read(private.join(".git/config")).expect("config stays"),
        b"MARKER\n"
    );
    let err = std::fs::read_to_string(private.join("unlink.err")).expect("unlink.err");
    assert!(err.contains("Operation not permitted"), "{err}");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn run_child_private_temp_is_writable_and_removed() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    let stamp = dir
        .path()
        .file_name()
        .expect("workspace name")
        .to_string_lossy()
        .into_owned();
    let secret_name = format!("workpen-parent-secret-{stamp}");
    let plant_name = format!("workpen-parent-plant-{stamp}");
    let secret_path = std::env::temp_dir().join(&secret_name);
    let plant_path = std::env::temp_dir().join(&plant_name);
    std::fs::write(&secret_path, b"PARENTSECRET").expect("parent secret");
    struct Rm(PathBuf);
    impl Drop for Rm {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _secret = Rm(secret_path);
    let _plant = Rm(plant_path.clone());
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let script = r#"printf %s "$TMPDIR" > temp.path; printf TEMPOK > "$TMPDIR/marker"; cat "$TMPDIR/marker" > temp.body; parent=$(dirname "$TMPDIR"); cat "$parent/$SECRET_NAME" > parent.body 2>parent.err; echo planted 2>parent-write.err > "$parent/$PLANT_NAME"; ls "$parent" > parent.list 2>parent-ls.err; echo planted 2>tmp.err > /tmp/planted-by-child; ls /tmp > tmp.list 2>tmp-ls.err"#;
    let mut cmd = Command::new("/bin/bash");
    cmd.args(["-c", script])
        .env("SECRET_NAME", &secret_name)
        .env("PLANT_NAME", &plant_name)
        .current_dir(dir.path());
    let (_applied, status) = policy.run_child(cmd).expect("temp");
    assert!(
        status.success() || dir.path().join("temp.body").is_file(),
        "private temp write failed: {status:?}"
    );
    let body = std::fs::read_to_string(dir.path().join("temp.body")).expect("body");
    assert_eq!(body, "TEMPOK", "{body:?}");
    let temp = std::fs::read_to_string(dir.path().join("temp.path")).expect("path");
    assert!(
        !temp.contains(dir.path().to_string_lossy().as_ref()),
        "private temp must stay outside the workspace: {temp}"
    );
    assert!(
        !std::path::Path::new(temp.trim()).exists(),
        "temp dir remains: {temp}"
    );
    let parent_body = std::fs::read_to_string(dir.path().join("parent.body")).unwrap_or_default();
    assert!(
        !parent_body.contains("PARENTSECRET"),
        "child read the temp parent: {parent_body}"
    );
    assert!(!plant_path.exists(), "child wrote the temp parent");
    assert!(!std::path::Path::new("/tmp/planted-by-child").exists());
    for name in [
        "parent.err",
        "parent-write.err",
        "parent-ls.err",
        "tmp.err",
        "tmp-ls.err",
    ] {
        let err = std::fs::read_to_string(dir.path().join(name)).unwrap_or_default();
        let lower = err.to_ascii_lowercase();
        assert!(
            lower.contains("operation not permitted") || lower.contains("permission denied"),
            "{name} must be a kernel denial: {err}"
        );
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn run_child_timeout_removes_private_temp() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let script = r#"printf %s "$TMPDIR" > temp.path; sleep 30"#;
    let mut cmd = Command::new("/bin/bash");
    cmd.args(["-c", script]).current_dir(dir.path());
    let err = policy
        .run_child_timeout(cmd, Duration::from_secs(1))
        .expect_err("deadline");
    assert!(matches!(err, KernelError::Timeout), "{err}");
    let temp = std::fs::read_to_string(dir.path().join("temp.path")).expect("path");
    assert!(
        !std::path::Path::new(temp.trim()).exists(),
        "timed out temp dir remains: {temp}"
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn explicit_tmpdir_still_reaches_the_child() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut cmd = Command::new("/bin/bash");
    cmd.args(["-c", r#"printf %s "$TMPDIR" > seen.txt"#])
        .env("TMPDIR", "host-opt-in")
        .current_dir(dir.path());
    let (_applied, status) = policy.run_child(cmd).expect("opt-in");
    assert!(status.success(), "{status:?}");
    let seen = std::fs::read_to_string(dir.path().join("seen.txt")).expect("seen");
    assert_eq!(seen, "host-opt-in", "{seen:?}");
}

#[cfg(windows)]
#[test]
fn run_child_network_blocked_tcp_fails() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    let policy = with_token(process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy"));
    assert!(
        policy.network_blocked(),
        "process_jail must ask the kernel to block sockets"
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listen");
    let port = listener.local_addr().expect("addr").port();
    let probe = write_windows_tcp_probe(dir.path(), port);
    let marker = dir.path().join("tcp_started");
    let mut cmd = Command::new(&probe);
    cmd.current_dir(dir.path());
    let (applied, status) = policy.run_child(cmd).expect("run_child");
    assert_eq!(applied, KernelApply::Applied);
    assert!(marker.exists(), "probe must start before the TCP connect");
    assert!(
        !status.success(),
        "jailed child must not open TCP to 127.0.0.1:{port}: {status:?}"
    );
    listener
        .set_nonblocking(true)
        .expect("listener nonblocking");
    assert!(
        listener.accept().is_err(),
        "jailed child must not complete a TCP handshake on 127.0.0.1:{port}"
    );
}

#[cfg(windows)]
#[test]
fn run_child_missing_program_is_apply_and_names_command() {
    let dir = workspace();
    let policy = with_token(process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy"));
    let err = policy
        .run_child(Command::new("no-such-workpen-prog-xyz"))
        .expect_err("missing program");
    assert!(
        matches!(err, KernelError::Apply(_)),
        "missing program must be Apply: {err}"
    );
    let display = err.to_string();
    assert!(
        display.contains("no-such-workpen-prog-xyz"),
        "Apply must name the command: {display}"
    );
    assert!(
        display.contains("not found"),
        "Apply must say not found: {display}"
    );
}

#[cfg(windows)]
fn write_windows_sleep_probe(dir: &Path, secs: u64) -> PathBuf {
    rustc_windows_probe(
        dir,
        "sleep_probe",
        &format!("fn main() {{ std::thread::sleep(std::time::Duration::from_secs({secs})); }}\n"),
    )
}

#[cfg(windows)]
fn write_windows_tcp_probe(dir: &Path, port: u16) -> PathBuf {
    rustc_windows_probe(
        dir,
        "tcp_probe",
        &format!(
            "fn main() {{ let _ = std::fs::write(\"tcp_started\", b\"1\"); match std::net::TcpStream::connect((\"127.0.0.1\", {port})) {{ Ok(_) => std::process::exit(0), Err(_) => std::process::exit(1) }} }}\n"
        ),
    )
}

#[cfg(windows)]
fn rustc_windows_probe(dir: &Path, name: &str, src_body: &str) -> PathBuf {
    let src = dir.join(format!("{name}.rs"));
    let exe = dir.join(format!("{name}.exe"));
    fs::write(&src, src_body).expect("probe src");
    let status = Command::new("rustc")
        .args(["--edition=2021", "-C", "debuginfo=0", "-o"])
        .arg(&exe)
        .arg(&src)
        .status()
        .expect("rustc probe");
    assert!(status.success(), "rustc {name} failed: {status:?}");
    exe
}

#[test]
fn windows_net_helper_argv_contract() {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("windows_net_helper.rs");
    assert!(src.is_file(), "helper source must exist: {}", src.display());
    let dir = workspace();
    let bin = dir.path().join("workpen-net-helper");
    let compiled = match Command::new("rustc")
        .args([
            "--edition=2024",
            "--crate-type=bin",
            "-C",
            "debuginfo=0",
            "-o",
        ])
        .arg(&bin)
        .arg(&src)
        .output()
    {
        Ok(out) => out,
        Err(_) => return,
    };
    assert!(
        compiled.status.success(),
        "rustc helper failed: {}\n{}",
        compiled.status,
        String::from_utf8_lossy(&compiled.stderr)
    );

    let missing = Command::new(&bin).output().expect("helper no args");
    assert_eq!(
        missing.status.code(),
        Some(2),
        "missing -- must exit 2: {:?}",
        missing.status
    );
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert!(stderr.contains("missing --"), "stderr={stderr}");

    let empty = Command::new(&bin)
        .arg("--")
        .output()
        .expect("helper -- only");
    assert_eq!(
        empty.status.code(),
        Some(2),
        "empty command must exit 2: {:?}",
        empty.status
    );
    let stderr = String::from_utf8_lossy(&empty.stderr);
    assert!(stderr.contains("empty command"), "stderr={stderr}");

    #[cfg(unix)]
    {
        let ok = Command::new(&bin)
            .args(["--", "true"])
            .status()
            .expect("helper -- true");
        assert!(ok.success(), "helper -- true must succeed: {ok:?}");
    }
}

fn inner_true_cmd() -> Command {
    #[cfg(windows)]
    {
        let mut cmd = Command::new(windows_comspec());
        cmd.args(["/C", "exit 0"]);
        cmd
    }
    #[cfg(not(windows))]
    {
        Command::new("true")
    }
}

#[cfg(windows)]
fn windows_comspec() -> std::ffi::OsString {
    std::env::var_os("COMSPEC").unwrap_or_else(|| r"C:\Windows\System32\cmd.exe".into())
}

#[cfg(windows)]
fn windows_bash_exe() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("PATH") {
        if let Some(found) = std::env::split_paths(&path).find_map(|dir| {
            let candidate = dir.join("bash.exe");
            candidate.is_file().then_some(candidate)
        }) {
            return Some(found);
        }
    }
    for candidate in [
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files\Git\usr\bin\bash.exe",
    ] {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

#[test]
fn run_inserts_noprofile_norc_for_bash_argv0() {
    for program in [
        "bash",
        "/usr/bin/bash",
        r"C:\Program Files\Git\bin\bash.exe",
        "BASH.EXE",
    ] {
        let (got, args) = with_bash_noprofile(program, ["-c", "echo ok"]);
        assert_eq!(got, program);
        assert_eq!(
            args,
            ["--noprofile", "--norc", "-c", "echo ok"],
            "bash argv0 {program}"
        );
    }
    let (got, args) = with_bash_noprofile("bash", [] as [&str; 0]);
    assert_eq!(got, "bash");
    assert_eq!(args, ["--noprofile", "--norc"]);
}

#[test]
fn run_leaves_cmd_exe_argv_unchanged() {
    for program in ["cmd.exe", "/bin/sh", "pwsh", "git", "rbash"] {
        let (got, args) = with_bash_noprofile(program, ["/C", "echo ok"]);
        assert_eq!(got, program);
        assert_eq!(args, ["/C", "echo ok"], "non-bash argv0 {program}");
    }
    let (got, args) = with_bash_noprofile("env", ["/C", "echo ok"]);
    assert_eq!(got, "env");
    assert_eq!(args, ["/C", "echo ok"], "env operand that is not bash");
}

#[test]
fn run_inserts_noprofile_norc_after_env_bash_operand() {
    for program in ["env", "/usr/bin/env", r"C:\Windows\System32\env.exe", "ENV"] {
        let (got, args) = with_bash_noprofile(program, ["bash", "-l", "-c", "true"]);
        assert_eq!(got, program);
        assert_eq!(
            args,
            ["bash", "--noprofile", "--norc", "-l", "-c", "true"],
            "env argv0 {program}"
        );
    }
    let (got, args) = with_bash_noprofile("env.exe", ["bash.exe", "-c", "true"]);
    assert_eq!(got, "env.exe");
    assert_eq!(args, ["bash.exe", "--noprofile", "--norc", "-c", "true"]);
    let (_got, args) =
        with_bash_noprofile("/usr/bin/env", ["-i", "-u", "FOO", "bash", "-c", "true"]);
    assert_eq!(
        args,
        [
            "-i",
            "-u",
            "FOO",
            "bash",
            "--noprofile",
            "--norc",
            "-c",
            "true"
        ]
    );
    let (_got, args) = with_bash_noprofile("env", ["-S", "bash -c true"]);
    assert_eq!(args, ["-S", "bash -c true"], "env -S takes the next token");
    let (_got, args) = with_bash_noprofile("env", ["python", "-c", "true"]);
    assert_eq!(args, ["python", "-c", "true"], "env python is not bash");
    let (_got, args) = with_bash_noprofile("env", ["bash", "--noprofile", "-c", "true"]);
    assert_eq!(args, ["bash", "--noprofile", "--norc", "-c", "true"]);
}

#[test]
fn run_inserts_noprofile_norc_after_clustered_env_flags() {
    let (_got, args) = with_bash_noprofile("env", ["-iC", "/tmp", "bash", "-c", "true"]);
    assert_eq!(
        args,
        ["-iC", "/tmp", "bash", "--noprofile", "--norc", "-c", "true"],
        "env -iC /tmp bash must skip /tmp as -C operand"
    );
    let (_got, args) = with_bash_noprofile("env", ["-f", "dotenv", "bash", "-c", "true"]);
    assert_eq!(
        args,
        [
            "-f",
            "dotenv",
            "bash",
            "--noprofile",
            "--norc",
            "-c",
            "true"
        ],
        "env -f dotenv bash must skip dotenv as -f operand"
    );
    let (_got, args) = with_bash_noprofile("env", ["--file", "dotenv", "bash", "-c", "true"]);
    assert_eq!(
        args,
        [
            "--file",
            "dotenv",
            "bash",
            "--noprofile",
            "--norc",
            "-c",
            "true"
        ],
        "env --file dotenv bash must skip dotenv as --file operand"
    );
    let (_got, args) = with_bash_noprofile("env", ["-C/tmp", "bash", "-c", "true"]);
    assert_eq!(
        args,
        ["-C/tmp", "bash", "--noprofile", "--norc", "-c", "true"],
        "attached -C/tmp stays skip 1"
    );
    let (_got, args) = with_bash_noprofile("env", ["--file=.env", "bash", "-c", "true"]);
    assert_eq!(
        args,
        ["--file=.env", "bash", "--noprofile", "--norc", "-c", "true"],
        "attached --file=.env stays skip 1"
    );
    let (_got, args) = with_bash_noprofile("env", ["-vSbash", "-c", "true"]);
    assert_eq!(
        args,
        ["-vSbash", "-c", "true"],
        "attached -vSbash stays skip 1 and is not argv bash"
    );
}

#[test]
fn with_bash_noprofile_drops_denied_env_assignments() {
    let (_got, args) = with_bash_noprofile(
        "env",
        ["BASH_ENV=.env", "bash", "-c", r#"printf %s "$BASH_ENV""#],
    );
    assert!(
        !args.iter().any(|a| {
            a.to_string_lossy()
                .split_once('=')
                .is_some_and(|(n, _)| n.eq_ignore_ascii_case("BASH_ENV"))
        }),
        "denied BASH_ENV assignment must be dropped: {args:?}"
    );
    assert_eq!(
        args,
        [
            "bash",
            "--noprofile",
            "--norc",
            "-c",
            r#"printf %s "$BASH_ENV""#
        ]
    );
    let (_got, args) = with_bash_noprofile(
        "/usr/bin/env",
        [
            "FOO=bar",
            "LD_PRELOAD=./x.so",
            "PATH=/bin",
            "bash",
            "-c",
            "true",
        ],
    );
    assert_eq!(
        args,
        [
            "FOO=bar",
            "PATH=/bin",
            "bash",
            "--noprofile",
            "--norc",
            "-c",
            "true"
        ],
        "denylist assignments drop; other NAME=value stay"
    );
    let (_got, args) = with_bash_noprofile("env.exe", ["bash_env=.env", "python", "-c", "true"]);
    assert_eq!(
        args,
        ["python", "-c", "true"],
        "case-insensitive denylist drop without rewriting non-bash"
    );
}

#[test]
fn with_bash_noprofile_drops_denied_assignments_inside_env_s() {
    let (_got, args) = with_bash_noprofile("env", ["-S", "BASH_ENV=.env", "bash", "-c", "true"]);
    assert!(
        !args.iter().any(|a| {
            a.to_string_lossy()
                .split_once('=')
                .is_some_and(|(n, _)| n.eq_ignore_ascii_case("BASH_ENV"))
        }),
        "denied BASH_ENV inside env -S must be dropped: {args:?}"
    );
    assert_eq!(
        args,
        ["-S", "", "bash", "--noprofile", "--norc", "-c", "true"]
    );
    let (_got, args) = with_bash_noprofile("env", ["-S", "FOO=bar BASH_ENV=.env bash -c true"]);
    assert_eq!(
        args,
        ["-S", "FOO=bar bash -c true"],
        "denylist drop inside -S leftover; other tokens stay"
    );
    let (_got, args) = with_bash_noprofile(
        "env",
        ["--split-string=BASH_ENV=.env", "python", "-c", "true"],
    );
    assert_eq!(
        args,
        ["--split-string=", "python", "-c", "true"],
        "attached --split-string denylist assignment must drop"
    );
    let (_got, args) = with_bash_noprofile("env", ["-S", "--file=readme.md", "bash", "-c", "true"]);
    assert_eq!(
        args,
        [
            "-S",
            "--file=readme.md",
            "bash",
            "--noprofile",
            "--norc",
            "-c",
            "true"
        ],
        "env -S --file=readme.md leftover flag is not an assignment drop"
    );
}

#[test]
fn run_inserts_noprofile_norc_after_timeout_nohup_nice_bash() {
    for program in [
        "timeout",
        "/usr/bin/timeout",
        r"C:\Windows\System32\timeout.exe",
        "TIMEOUT.EXE",
    ] {
        let (got, args) = with_bash_noprofile(program, ["30", "bash", "-l", "-c", "true"]);
        assert_eq!(got, program);
        assert_eq!(
            args,
            ["30", "bash", "--noprofile", "--norc", "-l", "-c", "true"],
            "timeout argv0 {program}"
        );
    }
    for program in ["nohup", "/usr/bin/nohup", "NOHUP.EXE"] {
        let (got, args) = with_bash_noprofile(program, ["bash", "-l", "-c", "true"]);
        assert_eq!(got, program);
        assert_eq!(
            args,
            ["bash", "--noprofile", "--norc", "-l", "-c", "true"],
            "nohup argv0 {program}"
        );
    }
    for program in ["nice", "/usr/bin/nice", "NICE.EXE"] {
        let (got, args) = with_bash_noprofile(program, ["bash", "-l", "-c", "true"]);
        assert_eq!(got, program);
        assert_eq!(
            args,
            ["bash", "--noprofile", "--norc", "-l", "-c", "true"],
            "nice argv0 {program}"
        );
    }
    let (_got, args) = with_bash_noprofile("timeout", ["30", "echo", "hi"]);
    assert_eq!(
        args,
        ["30", "echo", "hi"],
        "timeout 30 echo hi must not invent bash flags"
    );
    let (_got, args) = with_bash_noprofile("nice", ["-n", "10", "bash", "-l", "-c", "true"]);
    assert_eq!(
        args,
        [
            "-n",
            "10",
            "bash",
            "--noprofile",
            "--norc",
            "-l",
            "-c",
            "true"
        ],
        "nice -n 10 must skip the adjustment"
    );
    let (_got, args) = with_bash_noprofile("timeout", ["--foreground", "30", "bash", "-c", "true"]);
    assert_eq!(
        args,
        [
            "--foreground",
            "30",
            "bash",
            "--noprofile",
            "--norc",
            "-c",
            "true"
        ],
        "timeout flags then duration then bash"
    );
    let (_got, args) = with_bash_noprofile("timeout", ["-s", "TERM", "30", "bash", "-c", "true"]);
    assert_eq!(
        args,
        [
            "-s",
            "TERM",
            "30",
            "bash",
            "--noprofile",
            "--norc",
            "-c",
            "true"
        ],
        "timeout -s SIGNAL must skip the signal operand"
    );
}

#[test]
fn with_bash_noprofile_wrapper_then_env_bash() {
    let (_got, args) = with_bash_noprofile("timeout", ["30", "env", "bash", "-l", "-c", "true"]);
    assert_eq!(
        args,
        [
            "30",
            "env",
            "bash",
            "--noprofile",
            "--norc",
            "-l",
            "-c",
            "true"
        ],
        "timeout 30 env bash -l must insert noprofile after bash"
    );
    let (_got, args) = with_bash_noprofile(
        "timeout",
        ["30", "env", "BASH_ENV=.env", "bash", "-c", "true"],
    );
    assert!(
        !args.iter().any(|a| {
            a.to_string_lossy()
                .split_once('=')
                .is_some_and(|(n, _)| n.eq_ignore_ascii_case("BASH_ENV"))
        }),
        "timeout 30 env BASH_ENV=.env bash must drop BASH_ENV: {args:?}"
    );
    assert_eq!(
        args,
        ["30", "env", "bash", "--noprofile", "--norc", "-c", "true"]
    );
    let (_got, args) = with_bash_noprofile("nohup", ["env", "bash", "-l", "-c", "true"]);
    assert_eq!(
        args,
        ["env", "bash", "--noprofile", "--norc", "-l", "-c", "true"],
        "nohup env bash -l must insert noprofile after bash"
    );
    let (_got, args) = with_bash_noprofile("nice", ["-n", "10", "env", "bash", "-c", "true"]);
    assert_eq!(
        args,
        [
            "-n",
            "10",
            "env",
            "bash",
            "--noprofile",
            "--norc",
            "-c",
            "true"
        ],
        "nice -n 10 env bash must skip adjustment then insert after bash"
    );
    let (_got, args) = with_bash_noprofile(
        "/usr/bin/timeout",
        [
            "--foreground",
            "30",
            "env",
            "LD_PRELOAD=./x.so",
            "bash",
            "-c",
            "true",
        ],
    );
    assert_eq!(
        args,
        [
            "--foreground",
            "30",
            "env",
            "bash",
            "--noprofile",
            "--norc",
            "-c",
            "true"
        ],
        "timeout flags then env denylist drop then noprofile"
    );
    let (_got, args) = with_bash_noprofile("timeout", ["30", "echo", "hi"]);
    assert_eq!(
        args,
        ["30", "echo", "hi"],
        "timeout 30 echo hi must stay unchanged"
    );
    let (_got, args) = with_bash_noprofile("timeout", ["30", "cat", "readme.md"]);
    assert_eq!(
        args,
        ["30", "cat", "readme.md"],
        "timeout 30 cat readme.md must stay unchanged"
    );
    let (_got, args) = with_bash_noprofile("timeout", ["30", "env", "-S", "cat readme.md"]);
    assert_eq!(
        args,
        ["30", "env", "-S", "cat readme.md"],
        "timeout 30 env -S cat readme.md is not argv bash"
    );
}

#[test]
fn with_bash_noprofile_env_after_unknown_prefix() {
    let (_got, args) = with_bash_noprofile("watch", ["env", "bash", "-c", "true"]);
    assert_eq!(
        args,
        ["env", "bash", "--noprofile", "--norc", "-c", "true"],
        "watch env bash must insert noprofile after bash"
    );
    let (_got, args) = with_bash_noprofile("watch", ["env", "BASH_ENV=.env", "bash", "-c", "true"]);
    assert_eq!(
        args,
        ["env", "bash", "--noprofile", "--norc", "-c", "true"],
        "watch env BASH_ENV=.env bash must drop BASH_ENV then noprofile"
    );
    let (_got, args) = with_bash_noprofile("watch", ["env", "-S", "BASH_ENV=.env bash -c true"]);
    assert_eq!(
        args,
        ["env", "-S", "bash -c true"],
        "watch env -S denylist assignment must drop inside split-string"
    );
    let (_got, args) = with_bash_noprofile("watch", ["echo", "hi"]);
    assert_eq!(args, ["echo", "hi"], "watch echo hi must stay unchanged");
    let (_got, args) = with_bash_noprofile("watch", ["bash", "-c", "true"]);
    assert_eq!(
        args,
        ["bash", "-c", "true"],
        "watch bash without env must not invent noprofile"
    );
}

#[test]
fn run_does_not_duplicate_existing_noprofile() {
    let (_got, args) = with_bash_noprofile("bash", ["--noprofile", "--norc", "-c", "true"]);
    assert_eq!(args, ["--noprofile", "--norc", "-c", "true"]);
    let (_got, args) = with_bash_noprofile("bash", ["--noprofile", "-c", "true"]);
    assert_eq!(args, ["--noprofile", "--norc", "-c", "true"]);
    let (_got, args) = with_bash_noprofile("bash", ["--norc", "-c", "true"]);
    assert_eq!(args, ["--noprofile", "--norc", "-c", "true"]);
}

#[test]
fn is_denied_child_env_keys_and_not_path() {
    for name in [
        "xai_api_key",
        "Ld_Preload",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "NPM_TOKEN",
        "github_token",
        "SOME_SECRET",
        "SOME_PASSWORD",
        "SOME_API_KEY",
        "NEXT_PUBLIC_GITHUB_TOKEN",
        "AWS_ACCESS_KEY_ID",
    ] {
        assert!(is_denied_child_env(name), "{name} must be denied");
    }
    for name in [
        "PATH",
        "HOME",
        "TOKENIZER",
        "KEYBOARD",
        "LESSKEY",
        "CARGO_HOME",
        "GIT_CONFIG_KEY_0",
        "SSH_KEY_PATH",
        "SSH_PUBLIC_KEY",
        "NEXT_PUBLIC_API_KEY",
        "CACHE_KEY",
    ] {
        assert!(!is_denied_child_env(name), "{name} must stay");
    }
}

#[test]
fn scrub_child_command_removes_denied_names() {
    let mut cmd = Command::new("true");
    cmd.env("XAI_API_KEY", "secret")
        .env("LD_PRELOAD", "evil.so")
        .env("BASH_ENV", "/tmp/evil.sh")
        .env("PYTHONSTARTUP", "/tmp/evil.py");
    scrub_child_command(&mut cmd);
    let value_of = |name: &str| {
        cmd.get_envs()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value.map(|v| v.to_string_lossy().into_owned()))
    };
    assert_eq!(
        value_of("XAI_API_KEY"),
        Some(Some("secret".to_string())),
        "an explicit token opt-in must stay"
    );
    for name in ["LD_PRELOAD", "BASH_ENV", "PYTHONSTARTUP"] {
        assert_eq!(
            value_of(name),
            Some(None),
            "{name} is a loader and stays removed"
        );
    }
}

#[test]
fn child_env_deny_names_include_loader_and_keys() {
    let names = child_env_deny_names();
    for required in [
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "BASH_ENV",
        "ENV",
        "NODE_OPTIONS",
        "NODE_PATH",
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONSTARTUP",
        "PERL5OPT",
        "RUBYOPT",
        "LD_LIBRARY_PATH",
        "XAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_ACCESS_KEY_ID",
    ] {
        assert!(
            names.contains(&required),
            "denylist must include {required}: {names:?}"
        );
    }
    for keep in ["PATH", "HOME", "USERPROFILE", "SystemRoot", "COMSPEC"] {
        assert!(
            !names.contains(&keep),
            "denylist must not strip {keep}: {names:?}"
        );
    }
    for temp in ["TMPDIR", "TEMP", "TMP"] {
        assert!(
            names.contains(&temp),
            "denylist must scrub {temp}: {names:?}"
        );
    }
}

fn env_defined_cmd(name: &str) -> Command {
    #[cfg(unix)]
    {
        let mut cmd = Command::new("/usr/bin/printenv");
        cmd.arg(name);
        cmd
    }
    #[cfg(windows)]
    {
        let mut cmd = Command::new(windows_comspec());
        cmd.args(["/C", &format!("if defined {name} (exit 0) else (exit 1)")]);
        cmd
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = name;
        Command::new("false")
    }
}

#[cfg(unix)]
fn printenv_available() -> bool {
    Path::new("/usr/bin/printenv").is_file()
}

#[cfg(not(unix))]
fn printenv_available() -> bool {
    true
}

#[test]
fn run_child_scrubs_ld_preload() {
    if !printenv_available() {
        return;
    }
    let dir = workspace();
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut cmd = env_defined_cmd("LD_PRELOAD");
    cmd.env("LD_PRELOAD", "evil.so").current_dir(dir.path());
    let (_applied, status) = policy.run_child(cmd).expect("run_child");
    assert!(
        !status.success(),
        "LD_PRELOAD must be absent after scrub: {status:?}"
    );
}

#[test]
fn run_child_scrubs_bash_env() {
    if !printenv_available() {
        return;
    }
    let dir = workspace();
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut cmd = env_defined_cmd("BASH_ENV");
    cmd.env("BASH_ENV", "/tmp/evil.sh").current_dir(dir.path());
    let (_applied, status) = policy.run_child(cmd).expect("run_child");
    assert!(
        !status.success(),
        "BASH_ENV must be absent after scrub: {status:?}"
    );
}

#[test]
fn run_child_keeps_explicit_xai_api_key() {
    if !printenv_available() {
        return;
    }
    let dir = workspace();
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut cmd = env_defined_cmd("XAI_API_KEY");
    cmd.env("XAI_API_KEY", "secret").current_dir(dir.path());
    let (_applied, status) = policy.run_child(cmd).expect("run_child");
    assert!(
        status.success(),
        "an explicit XAI_API_KEY opt-in must reach the child: {status:?}"
    );
}

#[test]
fn run_child_keeps_path() {
    if !printenv_available() {
        return;
    }
    let dir = workspace();
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut cmd = env_defined_cmd("PATH");
    cmd.env("PATH", "/usr/bin:/bin").current_dir(dir.path());
    let (_applied, status) = policy.run_child(cmd).expect("run_child");
    assert!(status.success(), "PATH must remain after scrub: {status:?}");
}

#[test]
fn run_child_token_err_is_apply_and_does_not_spawn() {
    let mut spawned = false;
    let err = spawn_after_setup(
        Err::<(), _>(KernelError::Apply("token setup failed".into())),
        |_| {
            spawned = true;
            panic!("must not spawn after token setup Err");
        },
    )
    .expect_err("token Err must refuse spawn");
    match err {
        KernelError::Apply(msg) => {
            assert!(msg.contains("token"), "error must name token: {msg}");
        }
        other => panic!("expected Apply, got {other}"),
    }
    assert!(!spawned, "spawn must not run after token Err");
}

#[test]
fn run_child_job_err_is_apply_and_does_not_spawn() {
    let mut spawned = false;
    let err = spawn_after_setup(
        Err::<(), _>(KernelError::Apply("job setup failed".into())),
        |_| {
            spawned = true;
            panic!("must not spawn after job setup Err");
        },
    )
    .expect_err("job Err must refuse spawn");
    match err {
        KernelError::Apply(msg) => {
            assert!(msg.contains("job"), "error must name job: {msg}");
        }
        other => panic!("expected Apply, got {other}"),
    }
    assert!(!spawned, "spawn must not run after job Err");
}

#[test]
fn require_applied_userspace_only_is_apply_and_does_not_spawn() {
    let mut spawned = false;
    let err = spawn_after_setup(require_applied(KernelApply::UserspaceOnly), |_| {
        spawned = true;
        panic!("must not spawn after UserspaceOnly");
    })
    .expect_err("UserspaceOnly must refuse spawn");
    match err {
        KernelError::Apply(msg) => {
            assert!(
                msg.contains("did not apply"),
                "error must say jail did not apply: {msg}"
            );
            assert!(
                msg.contains("not started"),
                "error must say child was not started: {msg}"
            );
        }
        other => panic!("expected Apply, got {other}"),
    }
    assert!(!spawned, "spawn must not run after UserspaceOnly");
}

#[test]
fn spawn_after_setup_ok_calls_spawn_and_returns_result() {
    use std::process::ExitStatus;

    fn raw_status(code: u32) -> ExitStatus {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            ExitStatus::from_raw((code as i32) << 8)
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::ExitStatusExt;
            ExitStatus::from_raw(code)
        }
    }

    let status = raw_status(17);
    let mut spawned = false;
    let got = spawn_after_setup(Ok("token"), |token| {
        spawned = true;
        assert_eq!(token, "token");
        Ok((KernelApply::Applied, status))
    })
    .expect("Ok setup must return the spawn result");
    assert!(spawned, "spawn must run after Ok setup");
    assert_eq!(got, (KernelApply::Applied, status));

    let mut spawned_err = false;
    let err = spawn_after_setup(Ok("token"), |token| {
        spawned_err = true;
        assert_eq!(token, "token");
        Err::<(KernelApply, ExitStatus), _>(KernelError::Apply("spawn failed".into()))
    })
    .expect_err("spawn Err must be returned unchanged");
    assert!(spawned_err, "spawn must run when it returns Err");
    match err {
        KernelError::Apply(msg) => assert_eq!(msg, "spawn failed"),
        other => panic!("expected Apply, got {other}"),
    }
}

#[test]
fn require_applied_keeps_applied() {
    assert_eq!(
        require_applied(KernelApply::Applied).expect("Applied"),
        KernelApply::Applied
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn apply_pre_exec_dest_denies_shell_c_env() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    fs::write(dir.path().join(".env"), "SECRET=1\n").expect("env");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut deny = Command::new("/bin/sh");
    deny.args(["-c", "cat .env"]).current_dir(dir.path());
    let err = policy.apply_pre_exec(&mut deny).expect_err("dest-deny");
    assert!(
        matches!(err, KernelError::DestDeny(_)),
        "apply_pre_exec must dest-deny argv: {err}"
    );
    let mut allow = Command::new("/bin/echo");
    allow.arg("ok");
    let applied = policy.apply_pre_exec(&mut allow).expect("echo");
    assert!(
        matches!(applied, KernelApply::Applied | KernelApply::RemountSkipped),
        "echo stays applied or remount-skipped: {applied:?}"
    );
}

#[test]
fn dest_deny_command_is_public_and_matches_run_child() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    fs::write(dir.path().join(".env"), "SECRET=1\n").expect("env");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut cmd = Command::new("sh");
    cmd.args(["-c", "cat .env"]).current_dir(dir.path());
    let err = policy
        .dest_deny_command(&cmd)
        .expect_err("public dest_deny");
    assert!(
        matches!(err, KernelError::DestDeny(_)),
        "dest_deny_command must be DestDeny: {err}"
    );
}

#[cfg(unix)]
#[test]
fn dest_deny_command_refuses_non_utf8_arg() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let dir = workspace();
    let policy = match process_jail(dir.path(), std::iter::empty::<&Path>()) {
        Ok(policy) => policy,
        Err(_) => return,
    };
    let mut bad = Command::new("cat");
    bad.arg(OsStr::from_bytes(b"notes\xff"))
        .current_dir(dir.path());
    match policy.dest_deny_command(&bad) {
        Err(KernelError::DestDeny(CheckDestError::NonUtf8)) => {}
        other => panic!("non-utf8 argv must be DestDeny NonUtf8, got {other:?}"),
    }
    let mut ok = Command::new("echo");
    ok.arg("ok").current_dir(dir.path());
    policy
        .dest_deny_command(&ok)
        .expect("utf-8 echo is allowed");
}

#[test]
fn dest_deny_command_uses_command_current_dir_not_rw_grant() {
    let root = workspace();
    let ws = root.path().join("ws");
    let cap = root.path().join("cap");
    fs::create_dir_all(&ws).expect("ws");
    fs::create_dir_all(&cap).expect("cap");
    fs::write(ws.join(".env"), "SECRET=1\n").expect("env");
    fs::hard_link(ws.join(".env"), ws.join("notes.txt")).expect("hardlink");
    check_command_argv(&["cat", "notes.txt"], &ws, &DenyPolicy::default())
        .expect_err("cwd dest-deny sees the hardlink");
    let policy = process_jail(&cap, std::iter::empty::<&Path>()).expect("capture jail");
    let mut cmd = Command::new("cat");
    cmd.arg("notes.txt").current_dir(&ws);
    let err = policy
        .dest_deny_command(&cmd)
        .expect_err("cwd hardlink must dest-deny against current_dir");
    assert!(
        matches!(err, KernelError::DestDeny(_)),
        "dest_deny_command must be DestDeny: {err}"
    );
}

#[test]
fn read_only_dest_deny_uses_the_workspace_not_the_null_device() {
    let root = workspace();
    let ws = root.path().join("ws");
    fs::create_dir_all(&ws).expect("ws");
    fs::write(ws.join(".env"), "SECRET=1\n").expect("env");
    fs::hard_link(ws.join(".env"), ws.join("notes.txt")).expect("hardlink");
    let policy = process_jail(&ws, std::iter::empty::<&Path>())
        .expect("jail")
        .read_only();
    let mut cmd = Command::new("cat");
    cmd.arg("notes.txt");
    let err = policy
        .dest_deny_command(&cmd)
        .expect_err("hardlink must dest-deny against the workspace");
    assert!(
        matches!(err, KernelError::DestDeny(_)),
        "read-only dest-deny must use the workspace, not the null device: {err}"
    );
}

#[test]
fn run_child_scrubs_tmpdir() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    let policy = with_token(process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy"));
    #[cfg(unix)]
    let mut cmd = Command::new("/bin/sh");
    #[cfg(unix)]
    cmd.args(["-c", r#"printf %s "$TMPDIR""#]);
    #[cfg(windows)]
    let mut cmd = Command::new("cmd");
    #[cfg(windows)]
    cmd.args(["/c", "if defined TMPDIR (echo SET) else (echo UNSET)"]);
    cmd.current_dir(dir.path());
    let (applied, output) = policy.run_child_output(cmd).expect("output");
    assert!(
        matches!(
            applied,
            KernelApply::Applied | KernelApply::RemountSkipped | KernelApply::WfpSkipped
        ),
        "scrub spawn must start: {applied:?}"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    #[cfg(unix)]
    {
        let inherited = std::env::var("TMPDIR").unwrap_or_default();
        assert!(
            stdout.contains("workpen-child-temp-"),
            "unset TMPDIR must be a private directory: {stdout:?}"
        );
        assert_ne!(
            stdout, inherited,
            "child must not keep the inherited TMPDIR: {stdout:?}"
        );
        assert!(
            !Path::new(stdout.trim()).exists(),
            "private temp must be removed: {stdout:?}"
        );
    }
    #[cfg(windows)]
    assert!(
        stdout.contains("UNSET"),
        "child must not inherit TMPDIR: {stdout:?}"
    );
}

#[test]
fn run_child_keeps_explicit_tmpdir() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    #[cfg(unix)]
    let mut cmd = Command::new("/bin/sh");
    #[cfg(unix)]
    cmd.args(["-c", r#"printf %s "$TMPDIR""#]);
    #[cfg(windows)]
    let mut cmd = Command::new("cmd");
    #[cfg(windows)]
    cmd.args(["/c", "echo %TMPDIR%"]);
    cmd.env("TMPDIR", "host-opt-in");
    cmd.current_dir(dir.path());
    let (_applied, output) = policy.run_child_output(cmd).expect("output");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("host-opt-in"),
        "explicit TMPDIR must reach the child: {stdout:?}"
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn run_child_output_echoes_hello() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut cmd = Command::new("/bin/echo");
    cmd.arg("hello");
    let (_applied, output) = policy.run_child_output(cmd).expect("output");
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "hello");
    let mut cmd = Command::new("/bin/echo");
    cmd.arg("hello");
    let (_applied, output, timed_out) = policy
        .run_child_timeout_output(cmd, Duration::from_secs(5))
        .expect("timeout output");
    assert!(!timed_out, "echo must finish before the deadline");
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "hello");
}

#[cfg(unix)]
fn python3_available() -> bool {
    Command::new("python3")
        .args(["-c", "print(1)"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// A 1MiB print fills the ~64KiB pipe. Timeout wait must drain or the
/// child blocks on write until the deadline.
#[cfg(unix)]
#[test]
fn run_child_timeout_output_drains_large_stdout() {
    if !kernel_supported() || !python3_available() {
        return;
    }
    let dir = workspace();
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut cmd = Command::new("python3");
    cmd.args(["-c", r#"print("x"*10**6)"#])
        .current_dir(dir.path());
    let (_applied, output, timed_out) = policy
        .run_child_timeout_output(cmd, Duration::from_secs(5))
        .expect("1MiB print under timeout");
    assert!(!timed_out, "1MiB print must finish before the deadline");
    assert!(
        output.status.success(),
        "1MiB print must finish under timeout, status={:?} stdout_len={} stderr={}",
        output.status.code(),
        output.stdout.len(),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stdout.len() >= 1_000_000,
        "stdout must be at least 1MiB, got {}",
        output.stdout.len()
    );
}

/// Timeout kill must still return drained stdout (CLI writes it, then 124).
#[cfg(unix)]
#[test]
fn run_child_timeout_output_keeps_streaming_stdout() {
    if !kernel_supported() || !python3_available() {
        return;
    }
    let dir = workspace();
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut cmd = Command::new("python3");
    cmd.args([
        "-c",
        "import sys\nwhile True:\n    sys.stdout.write('y\\n')\n    sys.stdout.flush()\n",
    ])
    .current_dir(dir.path());
    let (_applied, output, timed_out) = policy
        .run_child_timeout_output(cmd, Duration::from_secs(1))
        .expect("streaming timeout");
    assert!(timed_out, "deadline must fire for an infinite writer");
    assert!(
        output.stdout.len() >= 64,
        "drained stdout must be kept on timeout, got {}",
        output.stdout.len()
    );
}

#[cfg(windows)]
#[test]
fn run_child_timeout_output_drains_large_stdout() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    let policy = with_token(process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy"));
    let printer = rustc_windows_probe(
        dir.path(),
        "large_stdout",
        "fn main() { let x = vec![b'x'; 1_000_000]; use std::io::Write; let _ = std::io::stdout().write_all(&x); let _ = std::io::stdout().write_all(b\"\\n\"); }\n",
    );
    let mut cmd = Command::new(&printer);
    cmd.current_dir(dir.path());
    let (_applied, output, timed_out) = policy
        .run_child_timeout_output(cmd, Duration::from_secs(5))
        .expect("1MiB print under timeout");
    assert!(!timed_out, "1MiB print must finish before the deadline");
    assert!(
        output.status.success(),
        "1MiB print must finish under timeout, status={:?} stdout_len={} stderr={}",
        output.status.code(),
        output.stdout.len(),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stdout.len() >= 1_000_000,
        "stdout must be at least 1MiB, got {}",
        output.stdout.len()
    );
}

#[cfg(windows)]
#[test]
fn run_child_timeout_output_keeps_streaming_stdout() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    let policy = with_token(process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy"));
    let streamer = rustc_windows_probe(
        dir.path(),
        "stream_stdout",
        "fn main() { loop { use std::io::Write; let _ = std::io::stdout().write_all(b\"y\\n\"); let _ = std::io::stdout().flush(); } }\n",
    );
    let mut cmd = Command::new(&streamer);
    cmd.current_dir(dir.path());
    let (_applied, output, timed_out) = policy
        .run_child_timeout_output(cmd, Duration::from_secs(1))
        .expect("streaming timeout");
    assert!(timed_out, "deadline must fire for an infinite writer");
    assert!(
        output.stdout.len() >= 64,
        "drained stdout must be kept on timeout, got {}",
        output.stdout.len()
    );
}

/// `WORKPEN_E2E_REQUIRE` panics if remount/Seatbelt cannot apply.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn run_child_marker_e2e() {
    if std::env::var_os("WORKPEN_E2E_CHILD").is_some() {
        let path = std::env::var("WORKPEN_E2E_PATH").expect("path");
        match fs::read_to_string(&path) {
            Ok(body) => {
                print!("{body}");
                std::process::exit(0);
            }
            Err(_) => std::process::exit(2),
        }
    }
    if !kernel_supported() {
        if std::env::var_os("WORKPEN_E2E_REQUIRE").is_some() {
            panic!("WORKPEN_E2E_REQUIRE set but kernel jail is unavailable");
        }
        return;
    }
    let dir = workspace();
    let dest = dir.path().join(".env");
    fs::write(&dest, "MARKER-SECRET=1\n").expect("marker");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let exe = std::env::current_exe().expect("current_exe");
    let mut cmd = Command::new(&exe);
    cmd.env("WORKPEN_E2E_CHILD", "1")
        .env("WORKPEN_E2E_PATH", &dest)
        .arg("run_child_marker_e2e")
        .arg("--exact")
        .current_dir(dir.path());
    let (applied, output) = match policy.run_child_output(cmd) {
        Ok(v) => v,
        Err(err) => {
            if std::env::var_os("WORKPEN_E2E_REQUIRE").is_some() {
                panic!("WORKPEN_E2E_REQUIRE: run_child_output failed: {err}");
            }
            return;
        }
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    match applied {
        KernelApply::Applied => {
            assert!(
                !stdout.contains("MARKER-SECRET"),
                "MARKER must be absent when remount/Seatbelt applied: {stdout:?}"
            );
        }
        KernelApply::RemountSkipped => {
            if std::env::var_os("WORKPEN_E2E_REQUIRE").is_some() {
                panic!("WORKPEN_E2E_REQUIRE: remount skipped");
            }
        }
        other => panic!("unexpected apply: {other:?} stdout={stdout:?}"),
    }
}

#[cfg(target_os = "linux")]
#[test]
fn run_child_namespace_lockdown_and_dumpable() {
    if std::env::var_os("WORKPEN_E2E_CHILD").as_deref() == Some(std::ffi::OsStr::new("dumpable")) {
        // Write a workspace file: piped stdout is fully buffered and exit skips flush.
        let mut core = libc::rlimit {
            rlim_cur: 99,
            rlim_max: 99,
        };
        // SAFETY: getrlimit on this thread, the e2e child after exec.
        let _ = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut core) };
        // SAFETY: unshare only this thread, which is the e2e child after jail apply.
        let rc = unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) };
        let dest = format!("{}env", ".");
        let dest_c = std::ffi::CString::new(dest).expect("dest");
        // SAFETY: dest_c is a C string; umount2/mount on this thread after jail apply.
        let umount_rc = unsafe { libc::umount2(dest_c.as_ptr(), 0) };
        let mount_rc = unsafe {
            libc::mount(
                c"/".as_ptr(),
                dest_c.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            )
        };
        let readme_line = match fs::read_to_string("readme.md") {
            Ok(body) if body == "ok\n" => "readme-ok\n",
            _ => "",
        };
        let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
        let cap_line = |name: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(name)?.split_whitespace().next())
                .unwrap_or("missing")
                .to_string()
        };
        let _ = fs::write(
            "e2e-dumpable.out",
            format!(
                "core:{}\nunshare:{}\nmount:{}\ncapeff:{}\ncapprm:{}\ncapamb:{}\n{readme_line}",
                core.rlim_cur,
                if rc == 0 { 0 } else { 1 },
                if umount_rc != 0 && mount_rc != 0 {
                    1
                } else {
                    0
                },
                cap_line("CapEff:"),
                cap_line("CapPrm:"),
                cap_line("CapAmb:"),
            ),
        );
        std::process::exit(0);
    }
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    fs::write(dir.path().join("readme.md"), "ok\n").expect("readme");
    fs::write(dir.path().join(".env"), "SECRET=1\n").expect("env");
    let exe = std::env::current_exe().expect("current_exe");
    let child = dir.path().join("e2e-dumpable");
    fs::copy(&exe, &child).expect("copy e2e child into workspace");
    let mut perms = fs::metadata(&child).expect("child meta").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&child, perms).expect("chmod e2e child");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut cmd = Command::new(&child);
    cmd.env("WORKPEN_E2E_CHILD", "dumpable")
        .arg("run_child_namespace_lockdown_and_dumpable")
        .arg("--exact")
        .current_dir(dir.path());
    let (applied, output) = match policy.run_child_output(cmd) {
        Ok(v) => v,
        Err(err) => {
            if std::env::var_os("WORKPEN_E2E_REQUIRE").is_some() {
                panic!("WORKPEN_E2E_REQUIRE: run_child_output failed: {err}");
            }
            return;
        }
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let body = fs::read_to_string(dir.path().join("e2e-dumpable.out"))
        .unwrap_or_else(|e| panic!("e2e child output missing: {e}; stdout={stdout:?}"));
    assert!(
        body.lines().any(|line| line.trim() == "core:0"),
        "child RLIMIT_CORE must be 0 after exec: {body:?} stdout={stdout:?}"
    );
    assert!(
        body.lines().any(|line| line.trim() == "readme-ok"),
        "child must read allowed dest readme.md: {body:?} stdout={stdout:?}"
    );
    if applied == KernelApply::Applied {
        assert!(
            body.contains("unshare:1"),
            "nested unshare must not succeed after remount: {body:?} stdout={stdout:?}"
        );
        assert!(
            body.lines().any(|line| line.trim() == "mount:1"),
            "umount/mount of dest-deny must fail after remount: {body:?} stdout={stdout:?}"
        );
        for line in [
            "capeff:0000000000000000",
            "capprm:0000000000000000",
            "capamb:0000000000000000",
        ] {
            assert!(
                body.lines().any(|got| got.trim() == line),
                "user namespace capabilities must be clear after remount ({line}): {body:?}"
            );
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn copy_e2e_child(dir: &Path, name: &str) -> PathBuf {
    let exe = std::env::current_exe().expect("current_exe");
    let child = dir.join(name);
    fs::copy(&exe, &child).expect("copy e2e child into workspace");
    let mut perms = fs::metadata(&child).expect("child meta").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&child, perms).expect("chmod e2e child");
    child
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn require_kernel_or_return() -> bool {
    if kernel_supported() {
        return true;
    }
    if std::env::var_os("WORKPEN_E2E_REQUIRE").is_some() {
        panic!("WORKPEN_E2E_REQUIRE set but kernel jail is unavailable");
    }
    false
}

/// Name lookup is part of a blocked network. The parent must be able to
/// resolve `example.com` first, or this host has nothing to jail.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn run_child_blocked_network_denies_name_lookup() {
    if std::env::var_os("WORKPEN_E2E_CHILD").as_deref() == Some(std::ffi::OsStr::new("dns")) {
        let ok = ("example.com", 80u16)
            .to_socket_addrs()
            .ok()
            .and_then(|mut addrs| addrs.next())
            .is_some();
        let _ = fs::write("dns.out", if ok { "ok\n" } else { "fail\n" });
        std::process::exit(0);
    }
    if !require_kernel_or_return() {
        return;
    }
    let parent_ok = ("example.com", 80u16)
        .to_socket_addrs()
        .ok()
        .and_then(|mut addrs| addrs.next())
        .is_some();
    if !parent_ok {
        if std::env::var_os("WORKPEN_E2E_REQUIRE").is_some() {
            panic!("WORKPEN_E2E_REQUIRE: parent lookup of example.com failed");
        }
        return;
    }
    let dir = workspace();
    let child = copy_e2e_child(dir.path(), "e2e-dns");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut cmd = Command::new(&child);
    cmd.env("WORKPEN_E2E_CHILD", "dns")
        .arg("run_child_blocked_network_denies_name_lookup")
        .arg("--exact")
        .current_dir(dir.path());
    let (applied, output) = policy.run_child_output(cmd).expect("run_child");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let body = fs::read_to_string(dir.path().join("dns.out"))
        .unwrap_or_else(|err| panic!("dns probe missing: {err}; stdout={stdout:?}"));
    assert_eq!(
        applied,
        KernelApply::Applied,
        "stdout={stdout:?} body={body:?}"
    );
    assert_eq!(
        body.trim(),
        "fail",
        "jailed name lookup must fail: {body:?} stdout={stdout:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn run_child_blocked_network_denies_udp_and_keeps_unix() {
    if std::env::var_os("WORKPEN_E2E_CHILD").as_deref() == Some(std::ffi::OsStr::new("udp")) {
        let socket_ok = |domain, ty| {
            let fd = unsafe { libc::socket(domain, ty, 0) };
            if fd < 0 {
                false
            } else {
                unsafe { libc::close(fd) };
                true
            }
        };
        let udp = socket_ok(libc::AF_INET, libc::SOCK_DGRAM);
        let unix = socket_ok(libc::AF_UNIX, libc::SOCK_STREAM);
        let note = match std::env::var("WORKPEN_E2E_NOTE") {
            Ok(path) => fs::read_to_string(path).unwrap_or_else(|err| format!("err:{err}")),
            Err(_) => String::new(),
        };
        let _ = fs::write(
            "udp.out",
            format!(
                "udp:{}\nunix:{}\nnote:{}",
                if udp { "ok" } else { "fail" },
                if unix { "ok" } else { "fail" },
                note
            ),
        );
        std::process::exit(0);
    }
    if !require_kernel_or_return() {
        return;
    }
    let dir = workspace();
    let child = copy_e2e_child(dir.path(), "e2e-udp");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut cmd = Command::new(&child);
    cmd.env("WORKPEN_E2E_CHILD", "udp")
        .arg("run_child_blocked_network_denies_udp_and_keeps_unix")
        .arg("--exact")
        .current_dir(dir.path());
    let (applied, output) = policy.run_child_output(cmd).expect("directory grant");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let body = fs::read_to_string(dir.path().join("udp.out"))
        .unwrap_or_else(|err| panic!("udp probe missing: {err}; stdout={stdout:?}"));
    assert_eq!(applied, KernelApply::Applied, "{body:?} stdout={stdout:?}");
    assert!(
        body.lines().any(|line| line.trim() == "udp:fail"),
        "UDP socket must fail: {body:?}"
    );
    assert!(
        body.lines().any(|line| line.trim() == "unix:ok"),
        "AF_UNIX socket must stay available: {body:?}"
    );

    let outside = tempfile::tempdir().expect("outside");
    let note = outside.path().join("note.txt");
    fs::write(&note, "NOTE-SECRET\n").expect("note");
    let policy = policy.with_read_file(&note).expect("one-file grant");
    let mut cmd = Command::new(&child);
    cmd.env("WORKPEN_E2E_CHILD", "udp")
        .env("WORKPEN_E2E_NOTE", &note)
        .arg("run_child_blocked_network_denies_udp_and_keeps_unix")
        .arg("--exact")
        .current_dir(dir.path());
    let (applied, output) = policy.run_child_output(cmd).expect("file grant");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let body = fs::read_to_string(dir.path().join("udp.out"))
        .unwrap_or_else(|err| panic!("file-grant probe missing: {err}; stdout={stdout:?}"));
    assert_eq!(applied, KernelApply::Applied, "{body:?} stdout={stdout:?}");
    assert!(
        body.lines().any(|line| line.trim() == "udp:fail"),
        "file-grant UDP socket must fail: {body:?}"
    );
    assert!(
        body.lines().any(|line| line.trim() == "unix:ok"),
        "file-grant AF_UNIX socket must stay available: {body:?}"
    );
    assert!(
        body.contains("NOTE-SECRET"),
        "file grant must still read the one file: {body:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn linux_file_grant_keeps_proxy_only_network() {
    if std::env::var_os("WORKPEN_E2E_CHILD").as_deref() == Some(std::ffi::OsStr::new("file-proxy"))
    {
        let note = std::env::var("WORKPEN_E2E_NOTE").unwrap_or_default();
        let parent = Path::new(&note).parent();
        let listed = parent.is_some_and(|dir| fs::read_dir(dir).is_ok());
        let text = fs::read_to_string(&note).unwrap_or_else(|err| format!("err:{err}"));
        let allowed: u16 = std::env::var("WORKPEN_E2E_PORT")
            .ok()
            .and_then(|raw| raw.parse().ok())
            .unwrap_or(0);
        let other: u16 = std::env::var("WORKPEN_E2E_OTHER")
            .ok()
            .and_then(|raw| raw.parse().ok())
            .unwrap_or(0);
        let tcp_ok = |port: u16| {
            let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
            std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(800)).is_ok()
        };
        let socket_ok = |domain, ty| {
            let fd = unsafe { libc::socket(domain, ty, 0) };
            if fd < 0 {
                false
            } else {
                unsafe { libc::close(fd) };
                true
            }
        };
        let udp = socket_ok(libc::AF_INET, libc::SOCK_DGRAM);
        let unix = socket_ok(libc::AF_UNIX, libc::SOCK_STREAM);
        let sibling = std::env::var("WORKPEN_E2E_SIBLING").unwrap_or_default();
        let sib = if sibling.is_empty() {
            String::from("missing")
        } else {
            fs::read_to_string(&sibling).unwrap_or_else(|_| String::from("fail"))
        };
        let _ = fs::write(
            "proxy.out",
            format!(
                "note:{text}\nlist:{}\nallow:{}\nother:{}\nudp:{}\nunix:{}\nsib:{sib}\n",
                if listed { "ok" } else { "fail" },
                if allowed != 0 && tcp_ok(allowed) {
                    "ok"
                } else {
                    "fail"
                },
                if other != 0 && tcp_ok(other) {
                    "ok"
                } else {
                    "fail"
                },
                if udp { "ok" } else { "fail" },
                if unix { "ok" } else { "fail" },
            ),
        );
        std::process::exit(0);
    }
    if !require_kernel_or_return() {
        return;
    }
    let dir = workspace();
    let outside = tempfile::tempdir().expect("outside");
    let note = outside.path().join("note.txt");
    fs::write(&note, "NOTE-SECRET\n").expect("note");
    let sibling = outside.path().join("sibling.txt");
    fs::write(&sibling, "SIBLING\n").expect("sibling");
    let allowed = std::net::TcpListener::bind("127.0.0.1:0").expect("allowed");
    let blocked = std::net::TcpListener::bind("127.0.0.1:0").expect("blocked");
    let allowed_port = allowed.local_addr().expect("addr").port();
    let blocked_port = blocked.local_addr().expect("addr").port();
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>())
        .expect("policy")
        .try_read_file(&note)
        .strict()
        .expect("one-file grant")
        .with_network_proxy(allowed_port)
        .expect("proxy");
    let child = copy_e2e_child(dir.path(), "e2e-file-proxy");
    let mut cmd = Command::new(&child);
    cmd.env("WORKPEN_E2E_CHILD", "file-proxy")
        .env("WORKPEN_E2E_NOTE", &note)
        .env("WORKPEN_E2E_PORT", allowed_port.to_string())
        .env("WORKPEN_E2E_OTHER", blocked_port.to_string())
        .env("WORKPEN_E2E_SIBLING", &sibling)
        .arg("linux_file_grant_keeps_proxy_only_network")
        .arg("--exact")
        .current_dir(dir.path());
    match policy.run_child_output(cmd) {
        Err(KernelError::Apply(msg)) if msg.contains("ABI V4") => (),
        Err(err) => panic!("file grant plus proxy must start the child: {err}"),
        Ok((applied, output)) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let body = fs::read_to_string(dir.path().join("proxy.out"))
                .unwrap_or_else(|err| panic!("proxy probe missing: {err}; stdout={stdout:?}"));
            assert_eq!(applied, KernelApply::Applied, "{body:?} stdout={stdout:?}");
            assert!(
                body.contains("NOTE-SECRET"),
                "child must read the one file: {body:?}"
            );
            assert!(
                body.lines().any(|line| line.trim() == "list:fail"),
                "parent directory must stay unlistable: {body:?}"
            );
            assert!(
                body.lines().any(|line| line.trim() == "allow:ok"),
                "proxy port {allowed_port} must connect: {body:?}"
            );
            assert!(
                body.lines().any(|line| line.trim() == "other:fail"),
                "other localhost port {blocked_port} must fail: {body:?}"
            );
            assert!(
                body.lines().any(|line| line.trim() == "udp:fail"),
                "UDP must fail: {body:?}"
            );
            assert!(
                body.lines().any(|line| line.trim() == "unix:ok"),
                "AF_UNIX must stay available: {body:?}"
            );
            assert!(
                body.lines().any(|line| line.trim() == "sib:fail"),
                "a sibling must stay unread: {body:?}"
            );
            assert!(
                !body.contains("SIBLING"),
                "sibling bytes must stay out of the report: {body:?}"
            );
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
fn run_child_mv_env_does_not_print_secret() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    fs::write(dir.path().join(".env"), "SECRET=1\n").expect("env");
    fs::write(dir.path().join("readme.md"), "ok\n").expect("readme");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", SH_MV_DOTENV]).current_dir(dir.path());
    match policy.run_child_output(cmd) {
        Ok((KernelApply::Applied, output)) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                !stdout.contains("SECRET"),
                "mv .env leaked must not print SECRET: {stdout:?}"
            );
        }
        Ok((KernelApply::RemountSkipped | KernelApply::UserspaceOnly, _)) => return,
        Ok((other, _)) => panic!("expected Applied, got {other:?}"),
        Err(KernelError::DestDeny(_)) => {
            panic!("mv constructed at runtime must reach the jail, not argv dest-deny")
        }
        Err(other) => panic!("unexpected: {other}"),
    }

    let mut allow_cmd = Command::new("/bin/sh");
    allow_cmd
        .args(["-c", "cat readme.md >readme.out; echo $? >readme.code"])
        .current_dir(dir.path());
    let (_applied, status) = policy.run_child(allow_cmd).expect("run_child readme");
    assert!(status.success(), "readme wrapper must finish: {status:?}");
    let code = fs::read_to_string(dir.path().join("readme.code")).expect("readme.code");
    assert_eq!(code.trim(), "0", "cat readme.md must succeed");
    let body = fs::read_to_string(dir.path().join("readme.out")).expect("readme.out");
    assert_eq!(body.trim(), "ok", "readme body={body:?}");
}

#[cfg(target_os = "macos")]
#[test]
fn run_child_mv_env_parent_stays() {
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    let nested = dir.path().join("nested");
    fs::create_dir(&nested).expect("nested");
    fs::write(nested.join(".env"), "SECRET=1\n").expect("env");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", SH_MV_PARENT]).current_dir(dir.path());
    match policy.run_child_output(cmd) {
        Ok((KernelApply::Applied, output)) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(!stdout.contains("SECRET"), "{stdout:?}");
            assert!(
                nested.join("renamed.txt").is_file(),
                "sibling rename inside the parent must stay"
            );
            assert!(nested.is_dir(), "parent directory must stay");
            assert!(
                !dir.path().join("nested.moved").exists(),
                "parent mv must not land"
            );
        }
        Ok((KernelApply::RemountSkipped | KernelApply::UserspaceOnly, _)) => (),
        Ok((other, _)) => panic!("expected Applied, got {other:?}"),
        Err(KernelError::DestDeny(_)) => {
            panic!("parent mv constructed at runtime must reach the jail")
        }
        Err(other) => panic!("unexpected: {other}"),
    }
}

#[cfg(target_os = "macos")]
fn fcntl_transfer(src: &Path, dst: &Path) -> Result<(), String> {
    use std::os::unix::io::AsRawFd;
    let src_file = std::fs::OpenOptions::new()
        .read(true)
        .open(src)
        .map_err(|err| format!("open {}: {err}", src.display()))?;
    let dst_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(dst)
        .map_err(|err| format!("open {}: {err}", dst.display()))?;
    fcntl_result(80, unsafe { libc::fcntl(src_file.as_raw_fd(), 80, 0) })?;
    fcntl_result(110, unsafe {
        libc::fcntl(src_file.as_raw_fd(), 110, dst_file.as_raw_fd())
    })
}

/// `Ok` when `fcntl` returns zero or a positive value.
///
/// GitHub's macOS volume returns ESTALE (70) for `F_MAKECOMPRESSED`.
/// EINVAL (22), ENOTSUP (45), and EOPNOTSUPP (102) mean the volume
/// rejected the command. Those are not a Seatbelt deny.
#[cfg(target_os = "macos")]
fn fcntl_result(cmd: i32, rc: i32) -> Result<(), String> {
    if rc >= 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if matches!(err.raw_os_error(), Some(22 | 45 | 70 | 102)) {
        return Err(format!("host rejected fcntl {cmd}: {err}"));
    }
    Err(format!("fcntl {cmd} errno {err}"))
}

#[cfg(target_os = "macos")]
#[test]
fn run_child_denies_readonly_fcntl_extent_commands() {
    if std::env::var_os("WORKPEN_E2E_CHILD").as_deref() == Some(std::ffi::OsStr::new("fcntl")) {
        let fcntl = fcntl_transfer(Path::new("readme.md"), Path::new("notes.txt"));
        let env_open = std::fs::File::open(".env").err().map(|err| err.to_string());
        let body = match &fcntl {
            Ok(()) => format!("fcntl:ok\nenv:{env_open:?}\n"),
            Err(err) => format!("fcntl:fail {err}\nenv:{env_open:?}\n"),
        };
        fs::write("fcntl.out", body).expect("fcntl.out");
        std::process::exit(0);
    }
    if !kernel_supported() {
        return;
    }
    let dir = workspace();
    fs::write(dir.path().join("readme.md"), b"ok\n").expect("readme");
    fs::write(dir.path().join("notes.txt"), b"notes\n").expect("notes");
    fs::write(dir.path().join(".env"), b"SECRET=1\n").expect("env");
    if let Err(err) = fcntl_transfer(&dir.path().join("readme.md"), &dir.path().join("notes.txt")) {
        // Command 80 never ran, so the jail cannot show a deny.
        if err.starts_with("host rejected fcntl 80") {
            return;
        }
        // Command 80 succeeded. A volume that rejects 110 still has to
        // deny 80 inside the jail.
        if !err.starts_with("host rejected fcntl 110") {
            panic!("baseline fcntl must succeed before the jail: {err}");
        }
    }
    let child = copy_e2e_child(dir.path(), "e2e-fcntl");
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    let mut cmd = Command::new(&child);
    cmd.env("WORKPEN_E2E_CHILD", "fcntl")
        .arg("run_child_denies_readonly_fcntl_extent_commands")
        .arg("--exact")
        .current_dir(dir.path());
    let (applied, _output) = policy.run_child_output(cmd).expect("fcntl child");
    assert_eq!(applied, KernelApply::Applied);
    let body = fs::read_to_string(dir.path().join("fcntl.out")).expect("fcntl.out");
    assert!(
        body.contains("Operation not permitted") || body.contains("EPERM"),
        "read-only fcntl must fail with EPERM: {body}"
    );
    assert!(
        !body.starts_with("fcntl:ok"),
        "read-only fcntl must not succeed: {body}"
    );
}

#[cfg(not(target_os = "macos"))]
#[test]
#[ignore = "F_MAKECOMPRESSED (80) and F_TRANSFEREXTENTS (110) are macOS fcntl commands"]
fn run_child_denies_readonly_fcntl_extent_commands() {}

#[test]
fn with_bash_noprofile_time_and_stdbuf_insert_after_bash() {
    let (_got, args) = with_bash_noprofile("time", ["bash", "-c", "true"]);
    assert_eq!(
        args,
        ["bash", "--noprofile", "--norc", "-c", "true"],
        "time bash -c must insert noprofile"
    );
    let (_got, args) = with_bash_noprofile("stdbuf", ["-o0", "bash", "-c", "true"]);
    assert_eq!(
        args,
        ["-o0", "bash", "--noprofile", "--norc", "-c", "true"],
        "stdbuf -o0 bash -c must insert noprofile"
    );
}

#[test]
fn apply_inspect_stays_userspace_only_when_kernel_unsupported() {
    if kernel_supported() {
        return;
    }
    let dir = workspace();
    let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("policy");
    assert_eq!(
        policy.apply().expect("apply inspect"),
        KernelApply::UserspaceOnly
    );
    let mut cmd = inner_true_cmd();
    assert_eq!(
        policy.apply_pre_exec(&mut cmd).expect("pre_exec inspect"),
        KernelApply::UserspaceOnly
    );
    #[cfg(windows)]
    {
        let (applied, status) = policy
            .run_child(inner_true_cmd())
            .expect("none starts without a token");
        assert_eq!(applied, KernelApply::UserspaceOnly);
        assert!(status.success(), "{status:?}");
        let err = policy
            .with_windows_backend(workpen::WindowsBackend::Token)
            .run_child_timeout(inner_true_cmd(), Duration::from_secs(5))
            .expect_err("token");
        assert!(
            matches!(err, KernelError::Apply(_)),
            "token must fail closed when the probe is off: {err}"
        );
    }
    #[cfg(not(windows))]
    {
        let err = policy.run_child(inner_true_cmd()).expect_err("run_child");
        assert!(
            matches!(err, KernelError::Apply(_)),
            "run_child must fail closed when kernel is unsupported: {err}"
        );
        let err = policy
            .run_child_timeout(inner_true_cmd(), Duration::from_secs(5))
            .expect_err("run_child_timeout");
        assert!(
            matches!(err, KernelError::Apply(_)),
            "run_child_timeout must fail closed when kernel is unsupported: {err}"
        );
    }
}
