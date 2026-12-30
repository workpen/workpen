//! CLI parse errors name the legal surface and the spawn target.

use std::fs::OpenOptions;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, SystemTime};

use tempfile::TempDir;

fn workpen() -> Command {
    Command::new(env!("CARGO_BIN_EXE_workpen"))
}

/// Network line for a policy that did not name `--windows-backend`.
///
/// On Windows the automatic backend is `none` when no process container
/// is available. That run keeps the host network, so the line is
/// `network: not applied` even with `--net`. A jail still prints
/// `blocked` or `allowed`.
fn assert_auto_network_line(stdout: &str, opened: bool) {
    #[cfg(windows)]
    {
        let doctor = workpen().arg("doctor").output().expect("doctor");
        let doc = String::from_utf8_lossy(&doctor.stdout);
        if doc.lines().any(|line| line == "windows-backend: none") {
            assert!(
                stdout.lines().any(|line| line == "network: not applied"),
                "auto backend is none: {stdout}"
            );
            return;
        }
    }
    let expected = if opened {
        "network: allowed"
    } else {
        "network: blocked"
    };
    assert!(stdout.lines().any(|line| line == expected), "{stdout}");
}

#[test]
fn init_names_an_existing_lock_and_a_new_file() {
    let ws = tempfile::tempdir().expect("workspace");
    let ws_arg = ws.path().to_string_lossy().into_owned();
    let lock = ws.path().join("agent.lock");
    std::fs::write(&lock, "keep-me\n").expect("seed");
    let again = workpen()
        .args(["init", "--root", &ws_arg])
        .output()
        .expect("spawn workpen");
    let err = String::from_utf8_lossy(&again.stderr);
    let out = String::from_utf8_lossy(&again.stdout);
    assert_eq!(again.status.code(), Some(2), "{err}");
    assert!(
        err.contains("already exists") && err.contains("does not change"),
        "{err}"
    );
    assert!(!out.contains("wrote"), "{out}");
    assert_eq!(std::fs::read_to_string(&lock).expect("read"), "keep-me\n");
    std::fs::remove_file(&lock).expect("remove seed");
    let created = workpen()
        .args(["init", "--root", &ws_arg])
        .output()
        .expect("spawn workpen");
    let created_out = String::from_utf8_lossy(&created.stdout);
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    assert!(created_out.contains("wrote"), "{created_out}");
    let body = std::fs::read_to_string(&lock).expect("template");
    assert!(body.contains("secrets/**"), "{body}");
}

#[cfg(windows)]
#[test]
fn init_does_not_follow_an_agent_lock_junction() {
    let ws = tempfile::tempdir().expect("workspace");
    let outside = tempfile::tempdir().expect("outside");
    let link = ws.path().join("agent.lock");
    let status = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(&link)
        .arg(outside.path())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .expect("mklink");
    assert!(status.success(), "mklink {status}");
    let ws_arg = ws.path().to_string_lossy().into_owned();
    let out = workpen()
        .args(["init", "--root", &ws_arg])
        .output()
        .expect("spawn workpen");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(
        err.contains("symlink") && err.contains("does not follow"),
        "{err}"
    );
    assert!(
        std::fs::read_dir(outside.path())
            .expect("outside")
            .next()
            .is_none(),
        "init must not create a file through the junction"
    );
}

#[test]
fn read_inside_workspace_is_refused() {
    let ws = tempfile::tempdir().expect("workspace");
    let secrets = ws.path().join("secrets");
    std::fs::create_dir(&secrets).expect("secrets");
    let outside = tempfile::tempdir().expect("outside");
    let ws_arg = ws.path().to_string_lossy().into_owned();
    let secrets_arg = secrets.to_string_lossy().into_owned();
    let outside_arg = outside.path().to_string_lossy().into_owned();
    let nested = workpen()
        .args(["policy", "--root", &ws_arg, "--read", &secrets_arg])
        .output()
        .expect("spawn workpen");
    let err = String::from_utf8_lossy(&nested.stderr);
    assert_eq!(nested.status.code(), Some(3), "{err}");
    assert!(
        err.contains("still be writable"),
        "nested --read must say it would still be writable: {err}"
    );
    let outer = workpen()
        .args(["policy", "--root", &ws_arg, "--read", &outside_arg])
        .output()
        .expect("spawn workpen");
    let outer_err = String::from_utf8_lossy(&outer.stderr);
    assert!(
        outer.status.success(),
        "a --read directory outside the workspace must be accepted: {outer_err}"
    );
    assert!(!outer_err.contains("still be writable"), "{outer_err}");
}

#[test]
fn help_names_why_run_and_gc() {
    for arg in ["help", "--help", "-h"] {
        let out = workpen().arg(arg).output().expect("spawn workpen");
        assert_eq!(
            out.status.code(),
            Some(0),
            "{arg} must exit 0, stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("why"),
            "{arg} stdout must name why: {stdout}"
        );
        assert!(
            stdout.contains("run"),
            "{arg} stdout must name run: {stdout}"
        );
        assert!(
            stdout.contains("gc reclaims"),
            "{arg} stdout must name gc: {stdout}"
        );
        assert!(
            stdout.contains("network") && stdout.contains("read-write"),
            "{arg} must describe the network default and extra-root access: {stdout}"
        );
        assert!(
            stdout.contains("does not spawn")
                && stdout.contains("jailed child")
                && stdout.contains(".workpen-worktrees"),
            "{arg} must describe why, run, and gc: {stdout}"
        );
        assert!(
            stdout.contains("1 is a why denial")
                && stdout.contains("3 is a policy refusal")
                && stdout.contains("124 is a timeout"),
            "{arg} must list exit codes: {stdout}"
        );
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.is_empty(),
            "{arg} must print usage on stdout, not stderr: {err}"
        );
    }
}

#[test]
fn unknown_gc_flag_names_max_age() {
    let out = workpen()
        .args(["gc", "--max_age", "7d"])
        .output()
        .expect("spawn workpen");
    assert!(
        !out.status.success(),
        "underscore max_age must fail, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("unknown"), "stderr must say unknown: {err}");
    assert!(
        err.contains("--max-age"),
        "stderr must name --max-age: {err}"
    );
    assert!(
        err.contains("--dry-run"),
        "stderr must name --dry-run: {err}"
    );
    assert!(
        err.contains("--leftover"),
        "stderr must name --leftover: {err}"
    );
}

#[test]
fn empty_argv_prints_usage() {
    let out = workpen().output().expect("spawn workpen");
    assert_eq!(
        out.status.code(),
        Some(2),
        "empty argv must exit 2, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.stdout.is_empty(),
        "empty argv must leave stdout empty: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        err.contains("usage: workpen"),
        "empty argv must print usage: {err}"
    );
    assert!(
        err.contains("network") && err.contains("read-write"),
        "empty argv must describe the default child: {err}"
    );
    assert!(
        err.contains("does not spawn")
            && err.contains(".workpen-worktrees")
            && err.contains("124 is a timeout"),
        "empty argv must include the long help: {err}"
    );
}

#[test]
fn why_empty_path_does_not_claim_escape() {
    let dir = TempDir::new().expect("workspace");
    for path in ["", " "] {
        let out = workpen()
            .args(["why", "--root"])
            .arg(dir.path())
            .arg(path)
            .output()
            .expect("spawn workpen");
        assert!(
            !out.status.success(),
            "empty why path must fail, stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            combined.to_ascii_lowercase().contains("empty"),
            "empty why path must mention empty: {combined}"
        );
        assert!(
            !combined.contains("escapes workspace"),
            "empty why path must not claim escape: {combined}"
        );
    }
}

#[cfg(unix)]
#[test]
fn why_dangling_in_tree_symlink_is_allowed() {
    let dir = TempDir::new().expect("workspace");
    std::os::unix::fs::symlink("missing-name", dir.path().join("alias")).expect("link");
    let out = workpen()
        .args(["why", "--root"])
        .arg(dir.path())
        .arg(dir.path().join("alias"))
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stdout.contains("allowed") && !stdout.contains("escapes"),
        "a dangling link to a name in the workspace is allowed: stdout={stdout} stderr={stderr}"
    );
}

#[test]
fn run_spawn_failure_names_the_command() {
    let dir = TempDir::new().expect("workspace");
    let missing = "/no-such-workpen-cmd-xyz";
    let out = workpen()
        .args(["run", "--root"])
        .arg(dir.path())
        .args(["--", missing])
        .output()
        .expect("spawn workpen");
    assert!(
        !out.status.success(),
        "missing command must fail, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.status.code(),
        Some(127),
        "missing command must exit 127, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("command not found") && err.contains(missing),
        "missing command must say command not found: {err}"
    );
    assert!(
        !err.contains("kernel wrap"),
        "missing command must not be a kernel wrap failure: {err}"
    );
}

#[test]
fn why_help_prints_usage_not_allowed() {
    for args in [vec!["why", "--help"], vec!["why", "-h"]] {
        let out = workpen().args(&args).output().expect("spawn workpen");
        assert_eq!(
            out.status.code(),
            Some(0),
            "why help {args:?} must exit 0, stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("usage: workpen why"),
            "why help {args:?} must print why usage: {stdout}"
        );
        assert!(
            stdout.contains("--json"),
            "why help {args:?} must name --json: {stdout}"
        );
        assert!(
            !stdout.to_ascii_lowercase().contains("allowed"),
            "why help {args:?} must not print allowed: {stdout}"
        );
    }
}

#[test]
fn why_equals_root_is_not_a_path() {
    let out = workpen()
        .args(["why", "--root=/ws"])
        .output()
        .expect("spawn workpen");
    assert!(
        !out.status.success(),
        "why --root=/ws must fail, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stdout.to_ascii_lowercase().contains("allowed"),
        "why --root=/ws must not print allowed: {stdout}"
    );
    assert!(
        err.contains("--root") && err.contains("DIR"),
        "why --root=/ws must name --root DIR: {err}"
    );
}

#[test]
fn run_equals_root_is_unknown_flag() {
    let out = workpen()
        .args(["run", "--root=/ws", "--", "/bin/true"])
        .output()
        .expect("spawn workpen");
    assert!(
        !out.status.success(),
        "run --root=/ws must fail, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("--root") && err.contains("DIR"),
        "run --root=/ws must name --root DIR: {err}"
    );
    assert!(
        !err.contains("failed to spawn"),
        "run --root=/ws must not spawn: {err}"
    );
}

#[test]
fn run_and_policy_missing_value_names_that_flag() {
    for cmd in ["run", "policy"] {
        for flag in ["--read", "--write"] {
            let out = workpen().args([cmd, flag]).output().expect("spawn");
            let err = String::from_utf8_lossy(&out.stderr);
            assert_eq!(
                out.status.code(),
                Some(2),
                "{cmd} {flag} must exit 2: {err}"
            );
            assert!(
                err.contains(&format!("missing {flag} value")),
                "{cmd} {flag} must name the flag: {err}"
            );
            assert!(
                !err.contains("workpen gc"),
                "{cmd} {flag} must not print gc usage: {err}"
            );
        }
    }
    let out = workpen().args(["run", "--env"]).output().expect("spawn");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "run --env must exit 2: {err}");
    assert!(
        err.contains("missing --env value"),
        "run --env must name the flag: {err}"
    );
}

#[test]
fn run_env_empty_name_is_usage() {
    let dir = TempDir::new().expect("workspace");
    let equals = workpen()
        .args(["run", "--root"])
        .arg(dir.path())
        .args(["--env", "=SECRET", "--", "echo", "hello"])
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&equals.stdout);
    let err = String::from_utf8_lossy(&equals.stderr);
    assert_eq!(
        equals.status.code(),
        Some(2),
        "run --env =SECRET must exit 2, stdout={stdout} stderr={err}"
    );
    assert!(
        err.contains("--env needs a name"),
        "run --env =SECRET must name the flag, stdout={stdout} stderr={err}"
    );
    assert!(
        stdout.is_empty(),
        "run --env =SECRET must not print stdout, stdout={stdout} stderr={err}"
    );

    let empty = workpen()
        .args(["run", "--root"])
        .arg(dir.path())
        .arg("--env")
        .arg("")
        .args(["--", "echo", "hello"])
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&empty.stdout);
    let err = String::from_utf8_lossy(&empty.stderr);
    assert_eq!(
        empty.status.code(),
        Some(2),
        "empty --env must exit 2, stdout={stdout} stderr={err}"
    );
    assert!(
        err.contains("--env needs a name"),
        "empty --env must name the flag, stdout={stdout} stderr={err}"
    );
    assert!(
        stdout.is_empty(),
        "empty --env must not print stdout, stdout={stdout} stderr={err}"
    );
}

#[test]
fn run_env_unset_name_is_usage() {
    let dir = TempDir::new().expect("workspace");
    let name = "WORKPEN_UNSET_ENV_PROBE";
    let out = workpen()
        .env_remove(name)
        .args(["run", "--root"])
        .arg(dir.path())
        .args(["--env", name, "--", "echo", "hello"])
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(2),
        "unset --env must exit 2, stdout={stdout} stderr={err}"
    );
    assert!(
        err.contains(&format!("--env {name} is not set")),
        "unset --env must name the missing variable, stdout={stdout} stderr={err}"
    );
    assert!(
        stdout.is_empty(),
        "unset --env must not print stdout, stdout={stdout} stderr={err}"
    );
}

#[test]
fn run_timeout_that_does_not_fit_on_the_clock_exits_2() {
    let dir = TempDir::new().expect("workspace");
    let out = workpen()
        .args(["run", "--root"])
        .arg(dir.path())
        .args(["--timeout", "999999999999999d", "--", "true"])
        .output()
        .expect("spawn");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(2),
        "huge --timeout must exit 2, not panic: {err}"
    );
    assert!(
        err.contains("does not fit on the clock"),
        "huge --timeout must name the clock: {err}"
    );
    assert!(!err.contains("panicked"), "{err}");
}

#[test]
fn run_timeout_missing_value_names_usage() {
    let out = workpen()
        .args(["run", "--timeout"])
        .output()
        .expect("spawn workpen");
    assert_eq!(
        out.status.code(),
        Some(2),
        "missing --timeout must exit 2, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("--timeout"),
        "missing --timeout must name the flag: {err}"
    );
}

#[test]
fn run_tty_without_command_names_usage() {
    let out = workpen()
        .args(["run", "--tty"])
        .output()
        .expect("spawn workpen");
    assert_eq!(
        out.status.code(),
        Some(2),
        "run --tty without CMD must exit 2, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("--tty"),
        "run --tty without CMD must name --tty: {err}"
    );
}

#[test]
fn run_help_without_separator_prints_usage() {
    for args in [vec!["run", "--help"], vec!["run", "-h"]] {
        let out = workpen().args(&args).output().expect("spawn workpen");
        assert_eq!(
            out.status.code(),
            Some(0),
            "run help {args:?} must exit 0, stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            stdout.contains("usage: workpen run") && stdout.contains("[--] CMD"),
            "run help {args:?} must print run usage: {stdout}"
        );
        assert!(
            !err.contains("failed to spawn"),
            "run help {args:?} must not spawn --help: {err}"
        );
    }
}

#[test]
fn policy_help_names_policy_not_run() {
    for args in [vec!["policy", "--help"], vec!["policy", "-h"]] {
        let out = workpen().args(&args).output().expect("spawn workpen");
        assert_eq!(
            out.status.code(),
            Some(0),
            "policy help {args:?} must exit 0, stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("usage: workpen policy") && stdout.contains("does not start the child"),
            "policy help {args:?} must print policy usage: {stdout}"
        );
        assert!(
            !stdout.contains("usage: workpen run"),
            "policy help {args:?} must not print run usage: {stdout}"
        );
        assert!(
            stdout.contains("--json"),
            "policy help {args:?} must name --json: {stdout}"
        );
        assert!(
            !stdout.contains("docker runs the guest"),
            "policy help must not say docker runs a guest: {stdout}"
        );
        assert!(
            stdout.contains("does not start a guest"),
            "policy help must say docker does not start a guest: {stdout}"
        );
        assert!(
            !stdout.contains("docker backend whose doctor probe fails"),
            "policy help must not claim a docker doctor probe: {stdout}"
        );
        assert!(
            stdout.contains("The enforcement line does not include a docker doctor probe."),
            "{stdout}"
        );
        assert!(
            stdout.contains("workpen doctor prints that probe."),
            "{stdout}"
        );
        assert!(
            stdout.contains("Windows rejects the flag and does not allow the port."),
            "{stdout}"
        );
    }
}

#[test]
fn policy_and_run_help_name_the_windows_net_proxy_limit() {
    for args in [
        vec!["policy", "--help"],
        vec!["run", "--help"],
        vec!["--help"],
    ] {
        let out = workpen().args(&args).output().expect("spawn");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "{args:?} stdout={stdout} stderr={stderr}"
        );
        assert!(
            stdout.contains("allows TCP only to that localhost port")
                && stdout.contains("Windows rejects the flag and does not allow the port."),
            "{args:?} must limit --net-proxy on Windows: {stdout}"
        );
    }
    let run = workpen().args(["run", "--help"]).output().expect("spawn");
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(
        stdout.contains("docker runs the guest"),
        "run help must keep the guest sentence: {stdout}"
    );
}

#[test]
fn policy_run_flags_cite_policy_usage() {
    for args in [
        vec!["policy", "--verbose"],
        vec!["policy", "--timeout"],
        vec!["policy", "--timeout", "1s"],
        vec!["policy", "--tty"],
        vec!["policy", "--env"],
        vec!["policy", "--env", "FOO=bar"],
        vec!["policy", "--env-clear"],
        vec!["policy", "--policy"],
    ] {
        let out = workpen().args(&args).output().expect("spawn");
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(2),
            "policy {args:?} must exit 2: {err}"
        );
        assert!(
            err.contains("unknown flag") && err.contains("usage: workpen policy"),
            "policy {args:?} must cite policy usage: {err}"
        );
        assert!(
            !err.contains("usage: workpen run"),
            "policy {args:?} must not cite run usage: {err}"
        );
        assert!(
            !err.contains("failed to spawn"),
            "policy {args:?} must not spawn: {err}"
        );
    }
}

#[test]
fn policy_json_home_refusal_is_json() {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .expect("home")
        .to_string_lossy()
        .into_owned();
    let out = workpen()
        .args(["policy", "--json", "--root", &home])
        .output()
        .expect("spawn");
    assert_eq!(
        out.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("\"result\":\"denied\""), "{text}");
    assert!(text.contains("\"kind\":\"path_guard\""), "{text}");
    assert!(text.contains("\"exit\":3"), "{text}");
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn run_help_after_separator_is_the_child() {
    let out = workpen()
        .args(["run", "--", "--help"])
        .output()
        .expect("spawn workpen");
    assert_ne!(
        out.status.code(),
        Some(0),
        "run -- --help must not be CLI help, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stdout.contains("usage: workpen run"),
        "run -- --help must not print run usage: {stdout}"
    );
    assert!(
        err.contains("failed to spawn") || err.contains("--help"),
        "run -- --help must treat --help as the child: stdout={stdout} stderr={err}"
    );
}

#[test]
fn gc_help_prints_usage() {
    for args in [vec!["gc", "--help"], vec!["gc", "-h"]] {
        let out = workpen().args(&args).output().expect("spawn workpen");
        assert_eq!(
            out.status.code(),
            Some(0),
            "gc help {args:?} must exit 0, stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("usage: workpen gc") && stdout.contains("--max-age"),
            "gc help {args:?} must print gc usage: {stdout}"
        );
        assert!(
            stdout.contains("left alone"),
            "gc help must say an outside worktree is left alone: {stdout}"
        );
    }
}

#[test]
fn windows_backend_rejects_an_unknown_name() {
    let dir = TempDir::new().expect("workspace");
    let out = workpen()
        .args(["run", "--root"])
        .arg(dir.path())
        .args(["--windows-backend", "podman", "--", "true"])
        .output()
        .expect("spawn");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(
        err.contains("unknown windows backend"),
        "bad backend must be named: {err}"
    );
}

#[cfg(unix)]
#[test]
fn windows_backend_flag_is_ignored_off_windows() {
    let dir = TempDir::new().expect("workspace");
    let out = workpen()
        .args(["run", "--windows-backend", "token", "--root"])
        .arg(dir.path())
        .args(["--", "/bin/echo", "ok"])
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "token on unix must still run: stdout={stdout} stderr={stderr}"
    );
    assert_eq!(stdout.trim(), "ok", "stdout={stdout} stderr={stderr}");
    assert_eq!(
        stderr
            .matches("windows backend is not used on this platform.")
            .count(),
        1,
        "stderr={stderr}"
    );
    assert!(
        !stderr.contains("windows-backend: none"),
        "unix must not print the Windows none line: {stderr}"
    );
}

#[cfg(unix)]
#[test]
fn windows_backend_none_is_not_a_windows_refusal() {
    let dir = TempDir::new().expect("workspace");
    let out = workpen()
        .args(["run", "--windows-backend", "none", "--root"])
        .arg(dir.path())
        .args(["--", "/bin/echo", "ok"])
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "none on unix must still run: stdout={stdout} stderr={stderr}"
    );
    assert_eq!(stdout.trim(), "ok", "stdout={stdout} stderr={stderr}");
    assert_eq!(
        stderr
            .matches("windows backend is not used on this platform.")
            .count(),
        1,
        "stderr={stderr}"
    );
    assert!(
        !stderr.contains("windows-backend: none"),
        "unix run must not print the Windows none line: {stderr}"
    );
    let policy = workpen()
        .args(["policy", "--windows-backend", "none", "--root"])
        .arg(dir.path())
        .output()
        .expect("spawn policy");
    let policy_out = String::from_utf8_lossy(&policy.stdout);
    let policy_err = String::from_utf8_lossy(&policy.stderr);
    assert_eq!(
        policy.status.code(),
        Some(0),
        "stdout={policy_out} stderr={policy_err}"
    );
    assert!(
        !policy_out
            .lines()
            .any(|line| line == "windows-backend: none"),
        "unix policy must not print the Windows none line: {policy_out}"
    );
    assert!(
        policy_err.contains("windows backend is not used on this platform."),
        "{policy_err}"
    );
}

#[cfg(windows)]
#[test]
fn windows_backend_wslc_run_does_not_start() {
    let dir = TempDir::new().expect("workspace");
    let marker = dir.path().join("wslc-ran.txt");
    let script = format!("echo ran>{}", marker.display());
    let windows = workpen()
        .args(["run", "--root"])
        .arg(dir.path())
        .args(["--windows-backend", "wslc", "--", "cmd", "/C", &script])
        .output()
        .expect("spawn");
    let windows_err = String::from_utf8_lossy(&windows.stderr);
    assert_eq!(windows.status.code(), Some(2), "{windows_err}");
    assert!(
        windows_err.contains("wslc child program is a windows path"),
        "{windows_err}"
    );
    assert!(!marker.exists(), "cmd wslc run started the child");
    let out = workpen()
        .args(["run", "--root"])
        .arg(dir.path())
        .args(["--windows-backend", "wslc", "--", "sh", "-c", &script])
        .output()
        .expect("spawn");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(
        err.contains("wslc backend is not compiled") && err.contains("failed to spawn"),
        "{err}"
    );
    assert!(!err.contains("Rebuild with --features wslc"), "{err}");
    assert!(!err.contains("feature wslc is off"), "{err}");
    assert!(!marker.exists(), "wslc run started the child");
}

#[cfg(windows)]
#[test]
fn policy_windows_backend_none_names_host_network() {
    let dir = TempDir::new().expect("workspace");
    let out = workpen()
        .args(["policy", "--windows-backend", "none", "--root"])
        .arg(dir.path())
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={stdout} stderr={stderr}"
    );
    assert!(stdout.contains("network: not applied"), "{stdout}");
    assert!(!stdout.contains("network: blocked"), "{stdout}");
    assert!(
        stdout.lines().any(|line| line == "enforcement: partial"),
        "{stdout}"
    );
    assert!(
        stdout.lines().any(|line| line == "windows-backend: none"),
        "policy must name backend none: {stdout}"
    );
    assert!(
        !stderr.contains("windows-backend: none"),
        "policy prints the backend line on stdout, not stderr: {stderr}"
    );
}

#[cfg(windows)]
#[test]
fn windows_backend_wslc_policy_does_not_start() {
    let dir = TempDir::new().expect("workspace");
    let marker = dir.path().join("wslc-ran.txt");
    let script = format!("echo ran>{}", marker.display());
    let out = workpen()
        .args(["policy", "--root"])
        .arg(dir.path())
        .args(["--windows-backend", "wslc", "--", "cmd", "/C", &script])
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(3),
        "stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.lines().any(|line| line == "network: blocked"),
        "{stdout}"
    );
    assert!(stdout.contains("wslc-network: blocked"), "{stdout}");
    assert!(stdout.contains("wslc-env: image"), "{stdout}");
    assert!(stdout.contains("wslc-program: refused"), "{stdout}");
    assert!(!stdout.contains("wslc backend is not compiled"), "{stdout}");
    assert!(!stderr.contains("wslc backend is not compiled"), "{stderr}");
    assert!(!marker.exists(), "wslc policy started the child");
}

#[cfg(unix)]
#[test]
fn windows_backend_wslc_flag_is_ignored_off_windows() {
    let dir = TempDir::new().expect("workspace");
    let out = workpen()
        .args(["run", "--windows-backend", "wslc", "--root"])
        .arg(dir.path())
        .args(["--", "/bin/echo", "ok"])
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "wslc on unix must still run: stdout={stdout} stderr={stderr}"
    );
    assert_eq!(stdout.trim(), "ok", "stdout={stdout} stderr={stderr}");
    assert_eq!(
        stderr
            .matches("windows backend is not used on this platform.")
            .count(),
        1,
        "stderr={stderr}"
    );
}

#[test]
fn run_leading_dash_flag_names_separator_and_cmd() {
    for args in [
        vec!["run", "-c", "echo"],
        vec!["run", "--verbose", "--", "echo"],
    ] {
        let out = workpen().args(&args).output().expect("spawn workpen");
        assert_eq!(
            out.status.code(),
            Some(2),
            "run {args:?} must exit 2, stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("unknown flag"),
            "run {args:?} must say unknown flag: {err}"
        );
        assert!(
            err.contains("[--]") && err.contains("CMD"),
            "run {args:?} must mention [--] CMD, not only --root: {err}"
        );
        assert!(
            !err.contains("failed to spawn"),
            "run {args:?} must not spawn: {err}"
        );
    }
}

#[test]
fn gc_root_after_max_age_is_not_unknown() {
    let repo = init_git_repo();
    let out = workpen()
        .args(["gc", "--max-age", "7d", "--root"])
        .arg(repo.path())
        .output()
        .expect("spawn workpen");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !err.contains("unknown"),
        "gc --max-age then --root must not say unknown: {err}"
    );
    assert!(
        out.status.success(),
        "gc --max-age 7d --root tmpdir must succeed, stdout={} stderr={err}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn gc_rejects_extra_root() {
    let out = workpen()
        .args(["gc", "--extra-root", "/tmp", "--max-age", "7d"])
        .output()
        .expect("spawn workpen");
    assert!(
        !out.status.success(),
        "gc --extra-root must fail, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("extra-root"),
        "gc --extra-root must mention extra-root: {err}"
    );
}

#[test]
fn gc_outside_a_git_repo_names_that() {
    let dir = TempDir::new().expect("dir");
    let out = workpen()
        .args(["gc", "--root"])
        .arg(dir.path())
        .args(["--max-age", "1s", "--dry-run"])
        .output()
        .expect("spawn");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(
        err.contains("not a git repository"),
        "must say it is not a git repository: {err}"
    );
    assert!(
        !err.contains("fatal:"),
        "must not pass through git fatal: {err}"
    );
}

#[test]
fn gc_leftover_flag_as_value_is_missing() {
    let out = workpen()
        .args(["gc", "--leftover", "--max-age", "7d"])
        .output()
        .expect("spawn workpen");
    assert!(
        !out.status.success(),
        "gc --leftover --max-age must fail, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("missing --leftover value"),
        "gc --leftover --max-age must say the leftover value is missing: {err}"
    );
    assert!(
        !err.contains("unknown"),
        "missing --leftover value must not call 7d unknown: {err}"
    );
}

#[test]
fn gc_honors_workspace_agent_lock_cache_secret() {
    let repo = init_git_repo();
    std::fs::write(repo.path().join("agent.lock"), b"**/*.secret\n").expect("lock");

    let old = SystemTime::now() - Duration::from_secs(2 * 3600);
    let unix = old
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("unix")
        .as_secs();
    let date = unix.to_string();
    let amend = Command::new("git")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env("GIT_AUTHOR_DATE", &date)
        .env("GIT_COMMITTER_DATE", &date)
        .args(["commit", "--amend", "--no-edit", "--date"])
        .arg(&date)
        .current_dir(repo.path())
        .output()
        .expect("amend");
    assert!(
        amend.status.success(),
        "amend: {}",
        String::from_utf8_lossy(&amend.stderr)
    );

    let leftover_dir = repo.path().join(".workpen-worktrees");
    std::fs::create_dir_all(&leftover_dir).expect("leftover dir");
    let leftover = leftover_dir.join("extra-secret");
    git_in(
        repo.path(),
        &[
            "worktree",
            "add",
            leftover.to_str().expect("utf8"),
            "-b",
            "extra-secret",
        ],
    );

    let target = leftover.join("target");
    std::fs::create_dir_all(&target).expect("target");
    std::fs::write(target.join("team.secret"), b"host extra\n").expect("secret");
    stamp_mtime_tree(&leftover, old);
    stamp_mtime_tree(&repo.path().join(".git/worktrees"), old);

    let out = workpen()
        .args(["gc", "--root"])
        .arg(repo.path())
        .args(["--max-age", "1s", "--leftover"])
        .arg(&leftover_dir)
        .output()
        .expect("spawn workpen");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let combined = format!("{stdout}{stderr}");
    assert!(
        out.status.success(),
        "gc leftover with agent.lock extra must succeed, stdout={stdout} stderr={stderr}"
    );
    assert!(
        leftover.exists(),
        "leftover with target/team.secret must stay: {combined}"
    );
    assert!(
        combined.contains("keep") && combined.contains("unique untracked files"),
        "gc must keep UniqueUntracked leftover: {combined}"
    );
    assert!(
        !combined.to_ascii_lowercase().contains("reclaimed"),
        "gc must not reclaim leftover with agent.lock extra: {combined}"
    );
    assert!(
        stdout.contains("keep") && stdout.contains("1 leftover worktree"),
        "gc must keep the row and print a count: {stdout}"
    );
}

#[test]
fn top_version_flags_print_crate_version() {
    for arg in ["--version", "-V"] {
        let out = workpen().arg(arg).output().expect("spawn");
        assert_eq!(out.status.code(), Some(0), "{arg}");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            env!("CARGO_PKG_VERSION")
        );
    }
}

#[test]
fn run_version_flag_with_no_child_prints_workpen_version() {
    let out = workpen()
        .args(["run", "--version"])
        .output()
        .expect("spawn workpen");
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.trim() == env!("CARGO_PKG_VERSION"),
        "run --version must print the crate version: {stdout}"
    );
}

#[test]
fn run_version_before_child_token_is_workpen() {
    let out = workpen()
        .args(["run", "--version", "/bin/echo", "child"])
        .output()
        .expect("spawn workpen");
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(stdout.trim(), env!("CARGO_PKG_VERSION"));
    assert!(!stdout.contains("child"));
}

#[cfg(unix)]
#[test]
fn run_dashdash_echo_version_and_short_v_are_child_args() {
    let dir = TempDir::new().expect("workspace");
    for arg in ["--version", "-V"] {
        let out = workpen()
            .args(["run", "--root"])
            .arg(dir.path())
            .args(["--", "/bin/echo", arg])
            .output()
            .expect("spawn");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            out.status.code(),
            Some(0),
            "echo {arg} must run, stdout={stdout} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_ne!(
            stdout.trim(),
            env!("CARGO_PKG_VERSION"),
            "workpen must not steal {arg}: {stdout}"
        );
        assert!(
            stdout.contains(arg) || stdout.contains("echo"),
            "the child must receive {arg}: {stdout}"
        );
    }
}

#[cfg(unix)]
#[test]
fn run_short_v_after_command_without_dashdash() {
    let dir = TempDir::new().expect("workspace");
    let bare = workpen()
        .args(["run", "--root"])
        .arg(dir.path())
        .args(["/bin/echo", "-V"])
        .output()
        .expect("spawn workpen");
    let stdout = String::from_utf8_lossy(&bare.stdout);
    assert_eq!(
        bare.status.code(),
        Some(0),
        "echo -V must run, stdout={stdout} stderr={}",
        String::from_utf8_lossy(&bare.stderr)
    );
    assert_eq!(
        stdout.trim(),
        "-V",
        "echo must print -V, not the workpen version: {stdout}"
    );
    assert!(!stdout.contains(env!("CARGO_PKG_VERSION")));
}

#[cfg(unix)]
#[test]
fn run_root_after_the_command_is_child_argv() {
    let dir = TempDir::new().expect("workspace");
    let missing = dir.path().join("not-a-workspace");
    let out = workpen()
        .args(["run", "--root"])
        .arg(dir.path())
        .args(["/bin/echo", "--root"])
        .arg(&missing)
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "echo --root must run in the first workspace: stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.contains("--root") && stdout.contains("not-a-workspace"),
        "echo must receive --root: stdout={stdout} stderr={stderr}"
    );
    assert!(
        !stderr.contains("path guard"),
        "the later --root must not replace the workspace: {stderr}"
    );

    let ordered = workpen()
        .args(["run", "--timeout", "5s", "--root"])
        .arg(dir.path())
        .args(["/bin/echo", "kept"])
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&ordered.stdout);
    assert!(
        ordered.status.success() && stdout.contains("kept"),
        "a flag before --root must still run the child: stdout={stdout} stderr={}",
        String::from_utf8_lossy(&ordered.stderr)
    );

    let extra = workpen()
        .args(["run", "--root"])
        .arg(dir.path())
        .args(["/bin/echo", "--extra-root", "/tmp/not-an-extra-root"])
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&extra.stdout);
    let stderr = String::from_utf8_lossy(&extra.stderr);
    assert!(
        extra.status.success() && stdout.contains("--extra-root"),
        "echo must receive --extra-root: stdout={stdout} stderr={stderr}"
    );
}

#[test]
fn why_extra_root_after_the_path_is_not_a_root() {
    let dir = TempDir::new().expect("workspace");
    std::fs::write(dir.path().join("notes.md"), b"ok\n").expect("notes");
    let out = workpen()
        .args(["why", "--root"])
        .arg(dir.path())
        .args(["notes.md", "--extra-root", "/tmp/not-an-extra-root"])
        .output()
        .expect("spawn");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(2),
        "a flag after the path is usage: stdout={} stderr={stderr}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        stderr.contains("unknown flag") && stderr.contains("--extra-root"),
        "{stderr}"
    );
}

#[test]
fn why_dash_path_goes_after_dashdash() {
    let dir = TempDir::new().expect("workspace");
    let out = workpen()
        .args(["why", "--root"])
        .arg(dir.path())
        .arg("--secret")
        .output()
        .expect("spawn");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(2),
        "a dest that starts with - is usage, before the jail: stdout={} stderr={stderr}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        stderr.contains("unknown flag")
            && stderr.contains("--secret")
            && stderr.contains("a path that starts with - goes after --"),
        "{stderr}"
    );
}

#[test]
fn why_dash_path_after_dashdash_is_the_dest() {
    let dir = TempDir::new().expect("workspace");
    let out = workpen()
        .args(["why", "--root"])
        .arg(dir.path())
        .args(["--", "--secret"])
        .output()
        .expect("spawn");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_ne!(
        out.status.code(),
        Some(2),
        "why -- --secret must not be usage: stdout={} stderr={stderr}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(!stderr.contains("unknown flag"), "{stderr}");
}

#[test]
fn why_json_after_dashdash_is_the_dest() {
    let dir = TempDir::new().expect("workspace");
    let out = workpen()
        .args(["why", "--root"])
        .arg(dir.path())
        .args(["--", "--json"])
        .output()
        .expect("spawn");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_ne!(
        out.status.code(),
        Some(2),
        "why -- --json must not be usage: stdout={} stderr={stderr}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(!stderr.contains("unknown flag"), "{stderr}");
}

#[test]
fn why_dashdash_after_the_path_is_a_flag() {
    let dir = TempDir::new().expect("workspace");
    std::fs::write(dir.path().join("notes.md"), b"ok\n").expect("notes");
    let out = workpen()
        .args(["why", "--root"])
        .arg(dir.path())
        .args(["notes.md", "--"])
        .output()
        .expect("spawn");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(2),
        "a -- after the path is usage: stdout={} stderr={stderr}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        stderr.contains("unknown flag") && stderr.contains("--"),
        "{stderr}"
    );
}

#[test]
fn why_json_before_dashdash_keeps_the_dest() {
    let dir = TempDir::new().expect("workspace");
    std::fs::write(dir.path().join("--json"), b"ok\n").expect("dest");
    let out = workpen()
        .args(["why", "--json", "--root"])
        .arg(dir.path())
        .args(["--", "--json"])
        .output()
        .expect("spawn");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_ne!(
        out.status.code(),
        Some(2),
        "why --json -- --json must not be usage: stdout={stdout} stderr={stderr}"
    );
    assert!(!stderr.contains("unknown flag"), "{stderr}");
    assert!(
        stdout.contains("\"result\""),
        "json before -- still selects json: {stdout}"
    );
}

#[test]
fn why_json_after_the_dest_is_a_flag() {
    let dir = TempDir::new().expect("workspace");
    let out = workpen()
        .args(["why", "--root"])
        .arg(dir.path())
        .args(["--", "notes.md", "--json"])
        .output()
        .expect("spawn");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(2),
        "json after the dest is usage: stdout={} stderr={stderr}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        stderr.contains("unknown flag")
            && stderr.contains("--json")
            && stderr.contains("flags go before the path"),
        "{stderr}"
    );
}

#[test]
fn run_dashdash_version_is_the_child_program() {
    let dir = TempDir::new().expect("workspace");
    let out = workpen()
        .args(["run", "--root"])
        .arg(dir.path())
        .args(["--", "--version"])
        .output()
        .expect("spawn workpen");
    assert_eq!(out.status.code(), Some(127));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("command not found") && err.contains("--version"),
        "run -- --version must look up a program named --version: {err}"
    );
    assert!(!err.contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn why_and_gc_version_stay_usage() {
    for args in [
        vec!["why", "--version"],
        vec!["gc", "--version"],
        vec!["version"],
    ] {
        let out = workpen().args(&args).output().expect("spawn workpen");
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?} must be usage, stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            !stdout.contains(env!("CARGO_PKG_VERSION")),
            "{args:?} must not print the version: {stdout}"
        );
    }
}

#[test]
fn run_dot_env_is_policy_exit_3() {
    let dir = TempDir::new().expect("workspace");
    std::fs::write(dir.path().join(".env"), b"SECRET=1\n").expect("env");
    let out = workpen()
        .args(["run", "--root"])
        .arg(dir.path())
        .args(["--", "/bin/cat", ".env"])
        .output()
        .expect("spawn workpen");
    assert_eq!(
        out.status.code(),
        Some(3),
        "run .env must exit 3, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!String::from_utf8_lossy(&out.stdout).contains("SECRET=1"));
    assert!(!String::from_utf8_lossy(&out.stderr).contains("SECRET=1"));
}

/// On Windows automatic none, dest-deny of `.env` must still be the
/// refusal. Exit 3 from the backend line alone must not pass.
#[cfg(windows)]
#[test]
fn run_dot_env_on_windows_none_is_dest_deny() {
    let doctor = workpen().arg("doctor").output().expect("doctor");
    let doc = String::from_utf8_lossy(&doctor.stdout);
    if !doc.lines().any(|line| line == "windows-backend: none") {
        return;
    }
    let dir = TempDir::new().expect("workspace");
    std::fs::write(dir.path().join(".env"), b"SECRET=1\n").expect("env");
    let comspec =
        std::env::var_os("COMSPEC").unwrap_or_else(|| r"C:\Windows\System32\cmd.exe".into());
    let out = workpen()
        .args(["run", "--root"])
        .arg(dir.path())
        .arg("--")
        .arg(&comspec)
        .args(["/C", "type", ".env"])
        .output()
        .expect("spawn workpen");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(3),
        "run .env must exit 3: stdout={stdout} stderr={stderr}"
    );
    assert!(
        stderr.contains("path denied by sandbox profile (matches deny glob **/.env)"),
        "dest-deny must be the refusal, not only the backend line: stdout={stdout} stderr={stderr}"
    );
    assert!(
        !stderr.contains("windows-backend: none"),
        "dest-deny returns before the backend line: {stderr}"
    );
    assert!(!stdout.contains("SECRET=1"), "{stdout}");
    assert!(!stderr.contains("SECRET=1"), "{stderr}");
}

#[test]
fn unknown_command_and_gc_without_max_age_exit_2() {
    let frob = workpen().arg("frob").output().expect("spawn");
    assert_eq!(frob.status.code(), Some(2));
    let gc = workpen().arg("gc").output().expect("spawn");
    assert_eq!(gc.status.code(), Some(2));
}

#[cfg(unix)]
#[test]
fn child_exit_2_and_3_pass_through() {
    let dir = TempDir::new().expect("workspace");
    for code in [2, 3] {
        let script = format!("exit {code}");
        let out = workpen()
            .args(["run", "--root"])
            .arg(dir.path())
            .args(["--", "/bin/sh", "-c", &script])
            .output()
            .expect("spawn");
        assert_eq!(
            out.status.code(),
            Some(code),
            "child exit {code} must pass through, stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            !err.contains("deny") && !err.contains("command not found"),
            "child exit {code} must not look like a policy refusal: {err}"
        );
    }
}

#[cfg(unix)]
#[test]
fn run_home_and_fs_root_are_policy_exit_3() {
    let home = std::env::var("HOME").expect("HOME");
    let home_out = workpen()
        .args(["run", "--root", &home, "--", "/bin/echo", "x"])
        .output()
        .expect("spawn");
    assert_eq!(
        home_out.status.code(),
        Some(3),
        "home root must exit 3, stderr={}",
        String::from_utf8_lossy(&home_out.stderr)
    );
    let fs = workpen()
        .args(["run", "--root", "/", "--", "/bin/echo", "x"])
        .output()
        .expect("spawn");
    assert_eq!(
        fs.status.code(),
        Some(3),
        "filesystem root must exit 3, stderr={}",
        String::from_utf8_lossy(&fs.stderr)
    );
}

#[test]
fn run_missing_root_stays_exit_2() {
    let out = workpen()
        .args([
            "run",
            "--root",
            "/no/such/workpen-root-xyz",
            "--",
            "/bin/echo",
            "x",
        ])
        .output()
        .expect("spawn");
    assert_eq!(
        out.status.code(),
        Some(2),
        "missing root must exit 2, stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(unix)]
#[test]
fn path_match_is_named_and_missing_file_is_not_a_wrap() {
    let ws = TempDir::new().expect("workspace");
    let hit = TempDir::new().expect("path hit");
    let miss = TempDir::new().expect("path miss");
    let program = hit.path().join("wp-marker-cmd");
    std::fs::copy("/bin/echo", &program).expect("copy echo");
    let mut perms = std::fs::metadata(&program).expect("meta").permissions();
    use std::os::unix::fs::PermissionsExt;
    perms.set_mode(0o644);
    std::fs::set_permissions(&program, perms).expect("chmod");
    let path = std::env::join_paths([miss.path(), hit.path()]).expect("PATH");
    let out = workpen()
        .env("PATH", &path)
        .args(["run", "--root"])
        .arg(ws.path())
        .args(["--", "wp-marker-cmd"])
        .output()
        .expect("spawn");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_ne!(
        out.status.code(),
        Some(0),
        "outside program must not run: {text}"
    );
    assert_ne!(out.status.code(), Some(127), "{text}");
    assert!(
        text.contains(&hit.path().display().to_string()),
        "status={:?} PATH failure must name the first existing match: {text}",
        out.status
    );
    assert!(
        text.contains("--extra-root"),
        "outside program must mention --extra-root: {text}"
    );
    assert!(!text.contains("command not found"), "{text}");
}

#[cfg(unix)]
#[test]
fn existing_file_exec_failure_stays_kernel_wrap() {
    let dir = TempDir::new().expect("workspace");
    let bin = dir.path().join("wp-not-bin");
    std::fs::write(&bin, b"\0\0\0\0not-a-mach-o").expect("write");
    let mut perms = std::fs::metadata(&bin).expect("meta").permissions();
    use std::os::unix::fs::PermissionsExt;
    perms.set_mode(0o755);
    std::fs::set_permissions(&bin, perms).expect("chmod");
    let out = workpen()
        .args(["run", "--root"])
        .arg(dir.path())
        .arg("--")
        .arg(&bin)
        .output()
        .expect("spawn");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !err.starts_with("command not found:"),
        "a file that exists must not be reported missing: {err}"
    );
    if err.contains("kernel wrap") {
        assert_eq!(out.status.code(), Some(2), "{err}");
    }
}

#[cfg(unix)]
fn leaked_scrubbed_token_key(text: &str) -> Option<&str> {
    text.lines().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        // Whole value, not a substring: GITHUB_HEAD_REF is the branch name.
        if key.eq_ignore_ascii_case("GITHUB_TOKEN") || value == "fixture" {
            Some(key)
        } else {
            None
        }
    })
}

#[cfg(unix)]
#[test]
fn run_env_scrubs_tokens_and_keeps_opt_in() {
    let dir = TempDir::new().expect("workspace");
    let inherited = workpen()
        .env("GITHUB_TOKEN", "fixture")
        .args(["run", "--root"])
        .arg(dir.path())
        .args(["--", "/usr/bin/env"])
        .output()
        .expect("spawn");
    let text = String::from_utf8_lossy(&inherited.stdout);
    assert!(
        inherited.status.success(),
        "env must run, stderr={}",
        String::from_utf8_lossy(&inherited.stderr)
    );
    let leaked = leaked_scrubbed_token_key(&text);
    assert!(
        leaked.is_none(),
        "inherited token must be absent, key={leaked:?}"
    );

    let argv = workpen()
        .args(["run", "--root"])
        .arg(dir.path())
        .args(["--", "/usr/bin/env", "GITHUB_TOKEN=fixture", "/usr/bin/env"])
        .output()
        .expect("spawn");
    let text = String::from_utf8_lossy(&argv.stdout);
    let leaked = leaked_scrubbed_token_key(&text);
    assert!(
        leaked.is_none(),
        "argv env assignment must be stripped, key={leaked:?}"
    );

    let opted = workpen()
        .env("GITHUB_TOKEN", "fixture")
        .args(["run", "--root"])
        .arg(dir.path())
        .args(["--env", "GITHUB_TOKEN", "--", "/usr/bin/env"])
        .output()
        .expect("spawn");
    let text = String::from_utf8_lossy(&opted.stdout);
    assert!(
        text.contains("GITHUB_TOKEN=fixture"),
        "opt-in must show the parent value"
    );

    let loader = workpen()
        .args(["run", "--root"])
        .arg(dir.path())
        .args(["--env", "LD_PRELOAD=/tmp/nope.so", "--", "/usr/bin/env"])
        .output()
        .expect("spawn");
    let text = String::from_utf8_lossy(&loader.stdout);
    assert!(!text.contains("LD_PRELOAD") && !text.contains("nope.so"));

    let cleared = workpen()
        .env("GITHUB_TOKEN", "fixture")
        .args(["run", "--env", "FOO=bar", "--env-clear", "--root"])
        .arg(dir.path())
        .args(["--", "echo", "ok"])
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&cleared.stdout);
    assert!(
        cleared.status.success(),
        "relative echo after --env-clear must run, stderr={}",
        String::from_utf8_lossy(&cleared.stderr)
    );
    assert_eq!(stdout.trim(), "ok", "{stdout}");

    let echo_flag = workpen()
        .args(["run", "--root"])
        .arg(dir.path())
        .args(["--", "/bin/echo", "--env"])
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&echo_flag.stdout);
    assert!(
        stdout.contains("--env") || stdout.contains("echo"),
        "run -- /bin/echo --env is the child: {stdout}"
    );
}

#[test]
fn why_and_run_json_do_not_leak_or_wrap_success() {
    let dir = TempDir::new().expect("workspace");
    std::fs::write(dir.path().join(".env"), b"SECRET=1\n").expect("env");
    std::fs::write(dir.path().join("notes.md"), b"hello notes\n").expect("notes");
    let denied = workpen()
        .args(["why", "--json", "--root"])
        .arg(dir.path())
        .arg(".env")
        .output()
        .expect("spawn");
    assert_eq!(denied.status.code(), Some(1));
    let text = String::from_utf8_lossy(&denied.stdout);
    assert!(text.contains("\"result\":\"denied\""), "{text}");
    assert!(text.contains("\"exit\":1"), "{text}");
    assert!(text.contains("\"kind\":\"deny_glob\""), "{text}");
    assert!(!text.contains("SECRET"));
    assert_eq!(text.lines().count(), 1);
    let allowed = workpen()
        .args(["why", "--json", "--root"])
        .arg(dir.path())
        .arg("notes.md")
        .output()
        .expect("spawn");
    assert_eq!(allowed.status.code(), Some(0));
    let text = String::from_utf8_lossy(&allowed.stdout);
    assert!(text.contains("\"result\":\"allowed\""), "{text}");
    assert_eq!(text.lines().count(), 1);
    let run_deny = workpen()
        .args(["run", "--json", "--root"])
        .arg(dir.path())
        .args(["--", "/bin/cat", ".env"])
        .output()
        .expect("spawn");
    assert_eq!(run_deny.status.code(), Some(3));
    let text = String::from_utf8_lossy(&run_deny.stdout);
    assert!(text.contains("\"result\":\"denied\""), "{text}");
    assert!(text.contains("\"exit\":3"), "{text}");
    assert!(!text.contains("SECRET"));
    assert!(
        run_deny.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&run_deny.stderr)
    );
    #[cfg(unix)]
    {
        // The deny cases above plant `.env`. A clean root has no dest to
        // hide, so echo starts and `--json` must not wrap its stdout.
        let clean = TempDir::new().expect("clean");
        let run_ok = workpen()
            .args(["run", "--json", "--root"])
            .arg(clean.path())
            .args(["--", "/bin/echo", "hello-json"])
            .output()
            .expect("spawn");
        let stdout = String::from_utf8_lossy(&run_ok.stdout);
        let stderr = String::from_utf8_lossy(&run_ok.stderr);
        assert!(
            run_ok.status.success()
                && stdout.contains("hello-json")
                && !stdout.contains("\"result\""),
            "success must not wrap stdout: stdout={stdout} stderr={stderr}"
        );
        let as_child = workpen()
            .args(["run", "--root"])
            .arg(clean.path())
            .args(["--", "/bin/echo", "--json"])
            .output()
            .expect("spawn");
        let child_out = String::from_utf8_lossy(&as_child.stdout);
        assert!(
            as_child.status.success()
                && child_out.contains("--json")
                && !child_out.contains("\"result\""),
            "--json after -- is the child: stdout={child_out} stderr={}",
            String::from_utf8_lossy(&as_child.stderr)
        );
        let home = std::env::var("HOME").expect("HOME");
        let home_out = workpen()
            .args(["run", "--json", "--root", &home, "--", "/bin/echo", "x"])
            .output()
            .expect("spawn");
        assert_eq!(home_out.status.code(), Some(3));
        let home_text = String::from_utf8_lossy(&home_out.stdout);
        assert!(home_text.contains("\"result\":\"denied\""), "{home_text}");
        assert!(home_text.contains("\"kind\":\"path_guard\""), "{home_text}");
        assert!(home_text.contains("\"exit\":3"), "{home_text}");
        assert!(
            home_out.stderr.is_empty(),
            "{}",
            String::from_utf8_lossy(&home_out.stderr)
        );
        let root_out = workpen()
            .args(["run", "--json", "--root", "/", "--", "/bin/echo", "x"])
            .output()
            .expect("spawn");
        assert_eq!(root_out.status.code(), Some(3));
        let root_text = String::from_utf8_lossy(&root_out.stdout);
        assert!(root_text.contains("\"kind\":\"path_guard\""), "{root_text}");
        assert!(
            root_out.stderr.is_empty(),
            "{}",
            String::from_utf8_lossy(&root_out.stderr)
        );
        let why_home = workpen()
            .args(["why", "--json", "--root", &home, "notes.md"])
            .output()
            .expect("spawn");
        assert_eq!(why_home.status.code(), Some(1));
        let why_text = String::from_utf8_lossy(&why_home.stdout);
        assert!(why_text.contains("\"kind\":\"path_guard\""), "{why_text}");
        assert!(why_text.contains("\"exit\":1"), "{why_text}");
        assert!(
            why_home.stderr.is_empty(),
            "{}",
            String::from_utf8_lossy(&why_home.stderr)
        );
    }
}

#[test]
fn why_home_root_text_is_a_denial() {
    let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) else {
        eprintln!("skip: no home directory");
        return;
    };
    let out = workpen()
        .args(["why", "--root"])
        .arg(&home)
        .arg("notes.md")
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.contains("home directory"),
        "stdout={stdout} stderr={stderr}"
    );
    assert!(stderr.is_empty(), "{stderr}");
}

#[test]
fn init_writes_comments_and_does_not_replace_an_existing_file() {
    let dir = TempDir::new().expect("workspace");
    std::fs::write(dir.path().join(".env"), b"SECRET=1\n").expect("env");
    let created = workpen()
        .args(["init", "--root"])
        .arg(dir.path())
        .output()
        .expect("spawn");
    assert_eq!(
        created.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    let path = dir.path().join("agent.lock");
    let body = std::fs::read_to_string(&path).expect("read lock");
    for line in body.lines() {
        let trimmed = line.trim();
        assert!(
            trimmed.is_empty() || trimmed.starts_with('#'),
            "init line must be a comment or blank: {line}"
        );
    }
    assert!(body.contains("# secrets/**"), "{body}");
    assert!(!body.lines().any(|line| line.trim() == "secrets/**"));
    let why = workpen()
        .args(["why", "--root"])
        .arg(dir.path())
        .arg(".env")
        .output()
        .expect("spawn");
    assert_eq!(why.status.code(), Some(1));
    let text = String::from_utf8_lossy(&why.stdout);
    assert!(text.to_ascii_lowercase().contains("deny"), "{text}");
    assert!(!text.contains("SECRET"));
    let again = workpen()
        .args(["init", "--root"])
        .arg(dir.path())
        .output()
        .expect("spawn");
    assert_eq!(again.status.code(), Some(2));
    assert_eq!(std::fs::read_to_string(&path).expect("unchanged"), body);
    let nested = TempDir::new().expect("dir lock");
    std::fs::create_dir(nested.path().join("agent.lock")).expect("dir");
    let blocked = workpen()
        .args(["init", "--root"])
        .arg(nested.path())
        .output()
        .expect("spawn");
    assert_eq!(blocked.status.code(), Some(2));
    assert!(nested.path().join("agent.lock").is_dir());
}

#[test]
fn init_rejects_extra_root_and_unknown_argument() {
    let dir = TempDir::new().expect("workspace");
    let extra = TempDir::new().expect("extra");
    let out = workpen()
        .args(["init", "--root"])
        .arg(dir.path())
        .arg("--extra-root")
        .arg(extra.path())
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(2),
        "init --extra-root must exit 2, stdout={stdout} stderr={err}"
    );
    assert!(
        err.contains("init does not take --extra-root"),
        "init --extra-root must name the refusal, stdout={stdout} stderr={err}"
    );
    assert!(
        !dir.path().join("agent.lock").exists(),
        "init --extra-root must not write agent.lock, stdout={stdout} stderr={err}"
    );

    let dry = workpen()
        .args(["init", "--root"])
        .arg(dir.path())
        .arg("--dry-run")
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&dry.stdout);
    let err = String::from_utf8_lossy(&dry.stderr);
    assert_eq!(
        dry.status.code(),
        Some(2),
        "init --dry-run must exit 2, stdout={stdout} stderr={err}"
    );
    assert!(
        err.contains("unknown argument"),
        "init --dry-run must be an unknown argument, stdout={stdout} stderr={err}"
    );
    assert!(
        !dir.path().join("agent.lock").exists(),
        "init --dry-run must not write agent.lock, stdout={stdout} stderr={err}"
    );
}

#[cfg(unix)]
#[test]
fn init_does_not_follow_an_agent_lock_symlink() {
    let dir = TempDir::new().expect("workspace");
    let outside = TempDir::new().expect("outside");
    let target = outside.path().join("pwned");
    std::os::unix::fs::symlink(&target, dir.path().join("agent.lock")).expect("link");
    let out = workpen()
        .args(["init", "--root"])
        .arg(dir.path())
        .output()
        .expect("spawn");
    assert_eq!(
        out.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("symlink"), "{err}");
    assert!(!target.exists(), "init wrote through the symlink");
    let meta = std::fs::symlink_metadata(dir.path().join("agent.lock")).expect("link remains");
    assert!(meta.file_type().is_symlink());
}

#[cfg(unix)]
#[test]
fn init_refuses_home_and_filesystem_root() {
    let home = std::env::var("HOME").expect("HOME");
    let home_out = workpen()
        .args(["init", "--root", &home])
        .output()
        .expect("spawn");
    assert_eq!(home_out.status.code(), Some(3));
    let root_out = workpen()
        .args(["init", "--root", "/"])
        .output()
        .expect("spawn");
    assert_eq!(root_out.status.code(), Some(3));
}

#[test]
fn policy_prints_jail_without_secret_bytes() {
    let dir = TempDir::new().expect("workspace");
    std::fs::write(dir.path().join(".env"), b"SECRET=1\n").expect("env");
    let out = workpen()
        .args(["policy", "--root"])
        .arg(dir.path())
        .output()
        .expect("spawn");
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_auto_network_line(&stdout, false);
    assert!(stdout.contains("read-write:"), "{stdout}");
    assert!(stdout.contains("read:"), "{stdout}");
    assert!(stdout.contains("deny: **/.env"), "{stdout}");
    assert!(
        stdout
            .lines()
            .any(|line| line.starts_with("dest-deny:") && line.ends_with(".env")),
        "{stdout}"
    );
    assert!(!stdout.contains("SECRET"));
    let would = workpen()
        .args(["policy", "--root"])
        .arg(dir.path())
        .args(["--", ".env"])
        .output()
        .expect("spawn");
    assert_eq!(
        would.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&would.stderr)
    );
    let text = String::from_utf8_lossy(&would.stdout);
    assert!(text.contains("would-deny"), "{text}");
    assert!(!text.contains("SECRET"));
    let run = workpen()
        .args(["run", "--root"])
        .arg(dir.path())
        .args(["--", ".env"])
        .output()
        .expect("spawn");
    assert_eq!(
        would.status.code(),
        run.status.code(),
        "policy would-deny must exit with the same status as run"
    );
}

#[cfg(unix)]
#[test]
fn run_refuses_a_symlink_that_why_refuses() {
    let dir = TempDir::new().expect("workspace");
    std::os::unix::fs::symlink("/etc/passwd", dir.path().join("passwd")).expect("symlink");
    let why = workpen()
        .args(["why", "--root"])
        .arg(dir.path())
        .arg("passwd")
        .output()
        .expect("why");
    let why_out = String::from_utf8_lossy(&why.stdout);
    assert_eq!(why.status.code(), Some(1), "{why_out}");
    assert!(
        why_out.contains("symlink that leaves the workspace"),
        "{why_out}"
    );
    let run = workpen()
        .args(["run", "--root"])
        .arg(dir.path())
        .args(["--", "/bin/cat", "passwd"])
        .output()
        .expect("run");
    let stdout = String::from_utf8_lossy(&run.stdout);
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert_eq!(
        run.status.code(),
        Some(3),
        "stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.is_empty(),
        "cat must not print the symlink target: {stdout}"
    );
    assert!(
        stderr.contains("symlink that leaves the workspace"),
        "{stderr}"
    );
    let shell = workpen()
        .args(["run", "--root"])
        .arg(dir.path())
        .args(["--", "/bin/bash", "-c", "cat passwd"])
        .output()
        .expect("shell");
    let shell_out = String::from_utf8_lossy(&shell.stdout);
    let shell_err = String::from_utf8_lossy(&shell.stderr);
    assert_eq!(
        shell.status.code(),
        Some(3),
        "stdout={shell_out} stderr={shell_err}"
    );
    assert!(shell_out.is_empty(), "{shell_out}");
    assert!(
        shell_err.contains("symlink that leaves the workspace"),
        "{shell_err}"
    );
    let direct = workpen()
        .args(["run", "--root"])
        .arg(dir.path())
        .args(["--", "/bin/cat", "/etc/passwd"])
        .output()
        .expect("direct");
    assert_eq!(
        direct.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&direct.stderr)
    );
    assert!(
        !direct.stdout.is_empty(),
        "absolute system path stays readable"
    );
}

#[test]
fn policy_json_formats_a_dest_deny() {
    let dir = TempDir::new().expect("workspace");
    std::fs::write(dir.path().join(".env"), b"SECRET=1\n").expect("env");
    let out = workpen()
        .args(["policy", "--json", "--root"])
        .arg(dir.path())
        .args(["--", ".env"])
        .output()
        .expect("spawn");
    assert_eq!(
        out.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("network:"),
        "policy --json stdout must be one JSON object, not a jail listing: {stdout}"
    );
    assert!(!stdout.contains("would-deny:"), "{stdout}");
    assert!(!stdout.contains("SECRET"), "{stdout}");
    assert_eq!(
        stdout.trim().lines().count(),
        1,
        "policy --json stdout must be one JSON line: {stdout}"
    );
    let line = stdout.trim();
    assert!(
        line.starts_with('{') && line.ends_with('}'),
        "policy --json stdout must be JSON: {line}"
    );
    assert!(
        line.contains("\"result\":\"denied\"")
            && line.contains("\"exit\":3")
            && line.contains("\"kind\":\"deny_glob\"")
            && line.contains("\"matched\":\"**/.env\""),
        "{line}"
    );
    let run = workpen()
        .args(["run", "--json", "--root"])
        .arg(dir.path())
        .args(["--", ".env"])
        .output()
        .expect("spawn");
    assert_eq!(
        out.status.code(),
        run.status.code(),
        "policy --json must exit with the same status as run --json"
    );
    let run_out = String::from_utf8_lossy(&run.stdout);
    assert_eq!(
        stdout.trim(),
        run_out.trim(),
        "policy --json dest-deny stdout must match run --json"
    );
}

#[test]
fn policy_json_allowed_is_one_object() {
    let dir = TempDir::new().expect("workspace");
    let out = workpen()
        .args(["policy", "--json", "--root"])
        .arg(dir.path())
        .output()
        .expect("spawn");
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("network:"),
        "policy --json allowed stdout must be one JSON object: {stdout}"
    );
    assert_eq!(
        stdout.trim().lines().count(),
        1,
        "policy --json allowed stdout must be one JSON line: {stdout}"
    );
    let line = stdout.trim();
    assert!(
        line.contains("\"result\":\"allowed\"") && line.contains("\"exit\":0"),
        "{line}"
    );
}

#[test]
fn policy_json_names_an_invalid_encoded_command() {
    let dir = TempDir::new().expect("workspace");
    let out = workpen()
        .args(["policy", "--json", "--root"])
        .arg(dir.path())
        .args(["--", "pwsh", "-EncodedCommand", "!!!not-base64!!!"])
        .output()
        .expect("spawn");
    assert_eq!(
        out.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("network:"),
        "policy --json stdout must be one JSON object: {stdout}"
    );
    let line = stdout.trim();
    assert!(
        line.contains("\"result\":\"denied\"")
            && line.contains("\"exit\":3")
            && line.contains("\"kind\":\"encoded_command\"")
            && !line.contains("\"kind\":\"path_guard\""),
        "{line}"
    );
    let run = workpen()
        .args(["run", "--json", "--root"])
        .arg(dir.path())
        .args(["--", "pwsh", "-EncodedCommand", "!!!not-base64!!!"])
        .output()
        .expect("spawn");
    assert_eq!(
        out.status.code(),
        run.status.code(),
        "policy --json must exit with the same status as run --json"
    );
}

#[test]
fn why_json_names_an_outside_path() {
    let dir = TempDir::new().expect("workspace");
    let outside = TempDir::new().expect("outside");
    let secret = outside.path().join("secret.txt");
    std::fs::write(&secret, b"OUTSIDE\n").expect("secret");
    let shown = secret.to_str().expect("utf8");
    let out = workpen()
        .args(["why", "--json", "--root"])
        .arg(dir.path())
        .arg(shown)
        .output()
        .expect("spawn");
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("\"kind\":\"path_guard\"")
            && text.contains("secret.txt")
            && !text.contains("\"path\":null"),
        "{text}"
    );
    assert!(!text.contains("OUTSIDE"), "{text}");
}

#[test]
fn policy_net_proxy_names_the_port_and_rejects_open_net() {
    let dir = TempDir::new().expect("workspace");
    let allowed = workpen()
        .args(["policy", "--net-proxy", "9", "--root"])
        .arg(dir.path())
        .output()
        .expect("spawn");
    let stderr = String::from_utf8_lossy(&allowed.stderr);
    #[cfg(windows)]
    {
        assert_eq!(allowed.status.code(), Some(3), "{stderr}");
        assert!(stderr.contains("not supported on Windows"), "{stderr}");
    }
    #[cfg(not(windows))]
    {
        let stdout = String::from_utf8_lossy(&allowed.stdout);
        assert!(allowed.status.success(), "{stderr}");
        assert!(
            stdout.contains("network: proxy-only localhost:9"),
            "{stdout}"
        );
    }
    let both = workpen()
        .args(["policy", "--net", "--net-proxy", "9", "--root"])
        .arg(dir.path())
        .output()
        .expect("spawn");
    assert_eq!(both.status.code(), Some(2), "{both:?}");
    let err = String::from_utf8_lossy(&both.stderr);
    assert!(err.contains("--net and --net-proxy"), "{err}");
    let zero = workpen()
        .args(["policy", "--net-proxy", "0", "--root"])
        .arg(dir.path())
        .output()
        .expect("spawn");
    assert_eq!(zero.status.code(), Some(2), "{zero:?}");
    let err = String::from_utf8_lossy(&zero.stderr);
    assert!(err.contains("1 through 65535"), "{err}");
    assert!(
        err.contains("usage: workpen policy"),
        "policy --net-proxy 0 must cite policy usage: {err}"
    );
    assert!(
        !err.contains("usage: workpen run"),
        "policy --net-proxy 0 must not cite run usage: {err}"
    );
}

#[test]
fn policy_docker_host_path_is_refused() {
    let dir = TempDir::new().expect("workspace");
    let out = workpen()
        .args(["policy", "--windows-backend", "docker", "--root"])
        .arg(dir.path())
        .args(["--", "/opt/homebrew/bin/git", "status"])
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(3),
        "stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.contains("docker child program is a host path"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("docker-network:"),
        "a host path must not print an allow: {stdout}"
    );
}

#[test]
fn policy_docker_net_proxy_is_refused() {
    let dir = TempDir::new().expect("workspace");
    let out = workpen()
        .args([
            "policy",
            "--windows-backend",
            "docker",
            "--net-proxy",
            "9",
            "--root",
        ])
        .arg(dir.path())
        .args(["--", "true"])
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(3),
        "stdout={stdout} stderr={stderr}"
    );
    assert!(
        !out.status.success(),
        "a refused plan must not look allowed: stdout={stdout} stderr={stderr}"
    );
    #[cfg(windows)]
    {
        assert!(
            stderr.contains("network proxy is not supported on Windows"),
            "{stderr}"
        );
        assert!(
            !stdout.contains("network:") && !stdout.contains("docker-network:"),
            "windows proxy refusal must not print an allow: {stdout}"
        );
    }
    #[cfg(not(windows))]
    {
        assert!(
            stdout.contains("docker backend does not grant a proxy port"),
            "{stdout}"
        );
        assert!(
            !stdout.contains("docker-network:") && !stdout.contains("network: allowed"),
            "docker proxy refusal must not print an allow: stdout={stdout} stderr={stderr}"
        );
    }
}

#[cfg(target_os = "macos")]
#[test]
fn policy_write_deny_prints_the_path() {
    let dir = TempDir::new().expect("workspace");
    let git = dir.path().join(".git");
    std::fs::create_dir(&git).expect("git");
    let out = workpen()
        .args(["policy", "--write-deny"])
        .arg(&git)
        .args(["--root"])
        .arg(dir.path())
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(stdout.contains("write-deny:"), "{stdout}");
    assert!(stdout.contains(".git"), "{stdout}");
}

#[cfg(windows)]
#[test]
fn policy_write_deny_prints_the_path() {
    let dir = TempDir::new().expect("workspace");
    let git = dir.path().join(".git");
    std::fs::create_dir(&git).expect("git");
    let out = workpen()
        .args(["policy", "--write-deny"])
        .arg(&git)
        .args(["--root"])
        .arg(dir.path())
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(stdout.contains("write-deny:"), "{stdout}");
    assert!(stdout.contains(".git"), "{stdout}");
}

#[cfg(target_os = "linux")]
#[test]
fn policy_write_deny_is_refused() {
    let dir = TempDir::new().expect("workspace");
    let git = dir.path().join(".git");
    std::fs::create_dir(&git).expect("git");
    let out = workpen()
        .args(["policy", "--write-deny"])
        .arg(&git)
        .args(["--root"])
        .arg(dir.path())
        .output()
        .expect("spawn");
    assert_eq!(out.status.code(), Some(3), "{out:?}");
}

#[test]
fn policy_net_is_allowed_and_dashdash_net_is_the_child() {
    let dir = TempDir::new().expect("workspace");
    let allowed = workpen()
        .args(["policy", "--net", "--root"])
        .arg(dir.path())
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&allowed.stdout);
    assert_auto_network_line(&stdout, true);
    #[cfg(unix)]
    {
        let child = workpen()
            .args(["run", "--root"])
            .arg(dir.path())
            .args(["--", "/bin/echo", "--net"])
            .output()
            .expect("spawn");
        let stdout = String::from_utf8_lossy(&child.stdout);
        assert!(
            stdout.contains("--net") || stdout.contains("echo"),
            "run -- /bin/echo --net must not enable network by stealing the arg: stdout={stdout} stderr={}",
            String::from_utf8_lossy(&child.stderr)
        );
    }
}

#[cfg(unix)]
#[test]
fn policy_home_and_fs_root_match_run_exit() {
    let home = std::env::var("HOME").expect("HOME");
    let policy_home = workpen()
        .args(["policy", "--root", &home])
        .output()
        .expect("spawn");
    let run_home = workpen()
        .args(["run", "--root", &home, "--", "/bin/echo", "x"])
        .output()
        .expect("spawn");
    assert_eq!(policy_home.status.code(), Some(3));
    assert_eq!(policy_home.status.code(), run_home.status.code());
    let policy_root = workpen()
        .args(["policy", "--root", "/"])
        .output()
        .expect("spawn");
    let run_root = workpen()
        .args(["run", "--root", "/", "--", "/bin/echo", "x"])
        .output()
        .expect("spawn");
    assert_eq!(policy_root.status.code(), Some(3));
    assert_eq!(policy_root.status.code(), run_root.status.code());
}

#[test]
fn policy_invalid_lock_exits_like_run() {
    let dir = TempDir::new().expect("workspace");
    std::fs::write(dir.path().join("agent.lock"), b"[\n").expect("lock");
    let policy = workpen()
        .args(["policy", "--root"])
        .arg(dir.path())
        .output()
        .expect("spawn");
    let run = workpen()
        .args(["run", "--root"])
        .arg(dir.path())
        .args(["--", "/bin/echo", "x"])
        .output()
        .expect("spawn");
    assert_eq!(policy.status.code(), Some(2));
    assert!(
        policy.stdout.is_empty(),
        "invalid lock must not print a partial jail"
    );
    assert_eq!(policy.status.code(), run.status.code());
}

#[test]
fn run_help_names_network_and_not_always_start() {
    let out = workpen().args(["run", "--help"]).output().expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("network"),
        "run help must name network: {stdout}"
    );
    assert!(
        stdout.contains("--timeout") && stdout.contains("--tty"),
        "run help must name --timeout and --tty: {stdout}"
    );
    assert!(
        stdout.contains("read-write"),
        "run help must name read-write: {stdout}"
    );
    assert!(
        stdout.contains("not started"),
        "run help must say the child is not always started: {stdout}"
    );
    assert!(!stdout.contains("always means"));
    assert!(
        stdout.contains("/usr/bin/python3")
            && stdout.contains("stub")
            && (stdout.contains("PATH") || stdout.contains("Homebrew")),
        "run help must name Apple's CLT python stub: {stdout}"
    );
    assert!(
        !stdout.contains("/Applications/Xcode.app"),
        "run help must not catalog Xcode.app: {stdout}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn policy_usr_bin_python3_uses_the_same_resolve() {
    if !std::path::Path::new("/usr/bin/python3").is_file() {
        return;
    }
    let dir = TempDir::new().expect("workspace");
    let out = workpen()
        .args(["policy", "--root"])
        .arg(dir.path())
        .args(["--", "/usr/bin/python3", "-c", "print(1)"])
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let err = String::from_utf8_lossy(&out.stderr);
    let clt = std::path::Path::new("/Library/Developer/CommandLineTools/usr/bin/python3");
    if clt.is_file() {
        assert_eq!(
            out.status.code(),
            Some(0),
            "policy must allow a rewritable stub: stdout={stdout} stderr={err}"
        );
        assert!(!stdout.contains("would-deny"), "{stdout}");
        return;
    }
    assert_eq!(
        out.status.code(),
        Some(3),
        "policy stub refusal must be exit 3, stdout={stdout} stderr={err}"
    );
    assert!(
        stdout.contains("would-deny") && stdout.contains("Command Line Tools stub"),
        "policy must name the stub: {stdout} {err}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn probe_usr_bin_python3_rewrites_or_names_the_stub() {
    if !std::path::Path::new("/usr/bin/python3").is_file() {
        return;
    }
    let out = workpen()
        .args(["probe", "--", "/usr/bin/python3", "-c", "print(1)"])
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let err = String::from_utf8_lossy(&out.stderr);
    let clt = std::path::Path::new("/Library/Developer/CommandLineTools/usr/bin/python3");
    if clt.is_file() {
        assert_eq!(
            out.status.code(),
            Some(0),
            "probe must start rewritten python: stdout={stdout} stderr={err}"
        );
        assert!(
            stdout.lines().any(|line| line == "probe: hidden"),
            "{stdout} {err}"
        );
        assert!(!err.contains("xcode-select"), "{err}");
        return;
    }
    assert_eq!(
        out.status.code(),
        Some(1),
        "probe stub refusal is not-started: stdout={stdout} stderr={err}"
    );
    assert!(
        stdout.lines().any(|line| line == "probe: not-started"),
        "{stdout} {err}"
    );
    assert!(
        err.contains("Command Line Tools stub"),
        "probe must name the stub: {err}"
    );
}

#[test]
fn gc_empty_names_leftover_dir_and_max_age_token() {
    let repo = init_git_repo();
    let target = repo.path().join("target");
    std::fs::create_dir_all(target.join("stale")).expect("target");
    std::fs::write(target.join("stale").join("old"), b"x").expect("target file");
    for extra in [Vec::<&str>::new(), vec!["--dry-run"]] {
        let mut args = vec![
            "gc".to_string(),
            "--root".to_string(),
            repo.path().display().to_string(),
            "--max-age".to_string(),
            "1d".to_string(),
        ];
        args.extend(extra.into_iter().map(str::to_string));
        let out = workpen().args(&args).output().expect("spawn");
        assert_eq!(
            out.status.code(),
            Some(0),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("no leftover worktrees under")
                && stdout.contains(".workpen-worktrees")
                && stdout.contains("(max-age 1d)"),
            "empty gc must name the dir and token: {stdout}"
        );
        assert!(
            !stdout.contains("keep "),
            "empty gc must not invent keep rows: {stdout}"
        );
        assert!(
            !stdout.contains("target/"),
            "gc must not report target/ as a leftover root: {stdout}"
        );
    }
}

#[test]
fn gc_dry_run_reclaim_line_stays() {
    let repo = init_git_repo();
    let old = SystemTime::now() - Duration::from_secs(2 * 3600);
    let unix = old
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("unix")
        .as_secs()
        .to_string();
    let amend = Command::new("git")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env("GIT_AUTHOR_DATE", &unix)
        .env("GIT_COMMITTER_DATE", &unix)
        .args(["commit", "--amend", "--no-edit", "--date", &unix])
        .current_dir(repo.path())
        .output()
        .expect("amend");
    assert!(
        amend.status.success(),
        "{}",
        String::from_utf8_lossy(&amend.stderr)
    );
    let leftover_dir = repo.path().join(".workpen-worktrees");
    std::fs::create_dir_all(&leftover_dir).expect("leftover dir");
    let leftover = leftover_dir.join("old-clean");
    git_in(
        repo.path(),
        &[
            "worktree",
            "add",
            leftover.to_str().expect("utf8"),
            "-b",
            "old-clean",
        ],
    );
    stamp_mtime_tree(&leftover, old);
    stamp_mtime_tree(&repo.path().join(".git/worktrees"), old);
    let out = workpen()
        .args(["gc", "--root"])
        .arg(repo.path())
        .args(["--max-age", "1s", "--dry-run", "--leftover"])
        .arg(&leftover_dir)
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("dry-run: would reclaim"),
        "reclaimable tree must keep the reclaim line: {stdout}"
    );
    assert!(stdout.contains("1 leftover worktree"), "{stdout}");
    assert!(leftover.exists(), "dry-run must not delete the worktree");
}

#[test]
fn gc_reclaim_does_not_count_a_removed_worktree() {
    let repo = init_git_repo();
    let old = SystemTime::now() - Duration::from_secs(2 * 3600);
    let unix = old
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("unix")
        .as_secs()
        .to_string();
    let amend = Command::new("git")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env("GIT_AUTHOR_DATE", &unix)
        .env("GIT_COMMITTER_DATE", &unix)
        .args(["commit", "--amend", "--no-edit", "--date", &unix])
        .current_dir(repo.path())
        .output()
        .expect("amend");
    assert!(
        amend.status.success(),
        "{}",
        String::from_utf8_lossy(&amend.stderr)
    );
    let leftover_dir = repo.path().join(".workpen-worktrees");
    std::fs::create_dir_all(&leftover_dir).expect("leftover dir");
    let leftover = leftover_dir.join("old-clean");
    git_in(
        repo.path(),
        &[
            "worktree",
            "add",
            leftover.to_str().expect("utf8"),
            "-b",
            "old-clean-real",
        ],
    );
    stamp_mtime_tree(&leftover, old);
    stamp_mtime_tree(&repo.path().join(".git/worktrees"), old);
    let out = workpen()
        .args(["gc", "--root"])
        .arg(repo.path())
        .args(["--max-age", "1s", "--leftover"])
        .arg(&leftover_dir)
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("reclaimed "),
        "old clean worktree must be reclaimed: {stdout}"
    );
    assert!(
        stdout.contains("no leftover worktrees"),
        "a removed worktree is not still leftover: {stdout}"
    );
    assert!(
        !stdout.contains("1 leftover"),
        "removed worktree must not be counted: {stdout}"
    );
    assert!(!leftover.exists(), "reclaim must remove the worktree");
}

#[test]
fn gc_leaves_a_registered_worktree_outside_the_leftover_dir() {
    let repo = init_git_repo();
    let old = SystemTime::now() - Duration::from_secs(2 * 3600);
    let unix = old
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("unix")
        .as_secs()
        .to_string();
    let amend = Command::new("git")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env("GIT_AUTHOR_DATE", &unix)
        .env("GIT_COMMITTER_DATE", &unix)
        .args(["commit", "--amend", "--no-edit", "--date", &unix])
        .current_dir(repo.path())
        .output()
        .expect("amend");
    assert!(
        amend.status.success(),
        "{}",
        String::from_utf8_lossy(&amend.stderr)
    );
    let sibling_root = TempDir::new().expect("sibling");
    let sibling = sibling_root.path().join("feature");
    git_in(
        repo.path(),
        &[
            "worktree",
            "add",
            sibling.to_str().expect("utf8"),
            "-b",
            "feature",
        ],
    );
    let leftover_dir = repo.path().join(".workpen-worktrees");
    std::fs::create_dir_all(&leftover_dir).expect("leftover dir");
    let inside = leftover_dir.join("old-clean");
    git_in(
        repo.path(),
        &[
            "worktree",
            "add",
            inside.to_str().expect("utf8"),
            "-b",
            "old-clean",
        ],
    );
    stamp_mtime_tree(&sibling, old);
    stamp_mtime_tree(&inside, old);
    stamp_mtime_tree(&repo.path().join(".git/worktrees"), old);
    let out = workpen()
        .args(["gc", "--root"])
        .arg(repo.path())
        .args(["--max-age", "1s"])
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("reclaimed ") && stdout.contains("old-clean"),
        "the leftover worktree must still be reclaimed: {stdout}"
    );
    assert!(
        !stdout.contains("feature"),
        "gc must not report the outside worktree: {stdout}"
    );
    assert!(sibling.exists(), "gc must leave the outside worktree");
    assert!(!inside.exists(), "gc must remove the leftover worktree");
}

fn git_in(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("git");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn stamp_mtime_tree(root: &Path, when: SystemTime) {
    if let Ok(rd) = std::fs::read_dir(root) {
        for ent in rd.flatten() {
            let path = ent.path();
            if path.is_dir() {
                stamp_mtime_tree(&path, when);
            } else {
                stamp_mtime(&path, when);
            }
        }
    }
    stamp_mtime(root, when);
}

fn stamp_mtime(path: &Path, when: SystemTime) {
    if let Ok(file) = OpenOptions::new().write(true).open(path) {
        let _ = file.set_modified(when);
    }
}

fn init_git_repo() -> TempDir {
    let dir = TempDir::new().expect("repo");
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .args(args)
            .current_dir(dir.path())
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init", "-b", "main"]);
    git(&["config", "user.email", "dev@example.com"]);
    git(&["config", "user.name", "dev"]);
    git(&["config", "commit.gpgsign", "false"]);
    std::fs::write(dir.path().join("README"), b"x").expect("readme");
    git(&["add", "README"]);
    git(&["commit", "-m", "init"]);
    dir
}

/// Windows rejects `"` in a file name. The helper test covers escaping
/// on every platform. This checks that `why --json` uses that helper.
#[cfg(unix)]
#[test]
fn why_json_escapes_a_quote_in_the_path() {
    let dir = TempDir::new().expect("dir");
    let file = dir.path().join("say\"hi.txt");
    std::fs::write(&file, b"ok").expect("write");
    let out = workpen()
        .args(["why", "--json", "--root"])
        .arg(dir.path())
        .arg(&file)
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "why --json should allow the file: stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.contains("say\\\"hi.txt"),
        "quote in the path must be escaped: {stdout}"
    );
    assert!(stdout.lines().count() == 1, "one JSON object: {stdout}");
}

#[test]
fn doctor_help_names_the_command() {
    let out = workpen()
        .args(["doctor", "--help"])
        .output()
        .expect("spawn");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("workpen doctor"), "{stdout}");
    assert!(stdout.contains("Does not start a command"), "{stdout}");
    assert!(stdout.contains("enforcement: full or partial"), "{stdout}");
    assert!(
        stdout.contains("[--windows-backend docker|wslc]"),
        "{stdout}"
    );
    assert!(stdout.contains("[--wslc-image NAME]"), "{stdout}");
    assert!(stdout.contains("wslc sdk is not linked"), "{stdout}");
    assert!(!stdout.contains("none|mxc"), "{stdout}");
}

#[test]
fn probe_help_says_it_starts_a_child() {
    let out = workpen().args(["probe", "--help"]).output().expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("Starts one child"), "{stdout}");
    assert!(
        stdout.contains("doctor does not start this child"),
        "{stdout}"
    );
}

#[test]
fn probe_extra_arg_cites_usage_not_help_body() {
    let out = workpen()
        .args(["probe", "not-a-flag"])
        .output()
        .expect("spawn");
    let err = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(2),
        "probe extra arg must be usage, stdout={stdout} stderr={err}"
    );
    assert!(
        err.contains("probe does not take that argument"),
        "stderr={err}"
    );
    assert!(
        err.contains("usage: workpen probe"),
        "extra arg must cite probe usage: {err}"
    );
    assert!(
        !err.contains("Starts one child"),
        "extra arg must not dump the help body: {err}"
    );
}

#[test]
fn doctor_extra_arg_cites_usage_not_help_body() {
    let out = workpen()
        .args(["doctor", "leftover"])
        .output()
        .expect("spawn");
    let err = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(2),
        "doctor extra arg must be usage, stdout={stdout} stderr={err}"
    );
    assert!(
        err.contains("doctor does not take arguments"),
        "stderr={err}"
    );
    assert!(
        err.contains("usage: workpen doctor"),
        "extra arg must cite doctor usage: {err}"
    );
    assert!(
        !err.contains("Prints the kernel probe"),
        "extra arg must not dump the help body: {err}"
    );
}

#[test]
fn probe_starts_a_child_and_keeps_the_verdict() {
    let out = workpen()
        .args(["probe", "--windows-backend", "none"])
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout
            .lines()
            .any(|line| line == "enforcement: full" || line == "enforcement: partial"),
        "{stdout} {stderr}"
    );
    assert!(
        stdout.lines().any(|line| {
            line == "probe: visible" || line == "probe: hidden" || line == "probe: not-started"
        }),
        "{stdout} {stderr}"
    );
    assert_ne!(out.status.code(), Some(2), "{stdout} {stderr}");
    #[cfg(windows)]
    {
        assert!(
            stdout.lines().any(|line| line == "enforcement: partial"),
            "{stdout} {stderr}"
        );
        assert!(
            stdout.lines().any(|line| line == "probe: visible"),
            "backend none must let the child open the outside file: {stdout} {stderr}"
        );
        assert_eq!(out.status.code(), Some(1), "{stdout} {stderr}");
    }
}

#[test]
fn probe_runs_the_caller_command() {
    #[cfg(windows)]
    let args = [
        "probe",
        "--windows-backend",
        "none",
        "--",
        "cmd",
        "/d",
        "/c",
        "exit",
    ];
    #[cfg(not(windows))]
    let args = ["probe", "--", "/usr/bin/true"];
    let out = workpen().args(args).output().expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_ne!(out.status.code(), Some(2), "{stdout} {stderr}");
    assert!(
        stdout.lines().any(|line| line == "probe: hidden"),
        "{stdout} {stderr}"
    );
    assert!(
        !stdout.lines().any(|line| line == "probe: visible"),
        "{stdout} {stderr}"
    );
    assert_eq!(out.status.code(), Some(0), "{stdout} {stderr}");
}

#[test]
fn probe_prints_not_started_and_the_start_error() {
    #[cfg(windows)]
    let args = [
        "probe",
        "--windows-backend",
        "none",
        "--",
        "workpen-missing-probe-bin",
    ];
    #[cfg(not(windows))]
    let args = ["probe", "--", "workpen-missing-probe-bin"];
    let out = workpen().args(args).output().expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.lines().any(|line| line == "probe: not-started"),
        "{stdout} {stderr}"
    );
    assert!(
        stderr.contains("command not found") && stderr.contains("workpen-missing-probe-bin"),
        "{stdout} {stderr}"
    );
    assert!(
        !stderr.contains("kernel wrap"),
        "missing probe command must not be a kernel wrap failure: {stderr}"
    );
    assert_eq!(out.status.code(), Some(1), "{stdout} {stderr}");
}

#[test]
fn probe_missing_absolute_names_command_not_found() {
    let missing = "/no-such-workpen-cmd-xyz";
    #[cfg(windows)]
    let args = ["probe", "--windows-backend", "none", "--", missing];
    #[cfg(not(windows))]
    let args = ["probe", "--", missing];
    let out = workpen().args(args).output().expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.lines().any(|line| line == "probe: not-started"),
        "{stdout} {stderr}"
    );
    assert!(
        stderr.contains("command not found") && stderr.contains(missing),
        "{stdout} {stderr}"
    );
    assert!(
        !stderr.contains("kernel wrap"),
        "missing probe command must not be a kernel wrap failure: {stderr}"
    );
    assert_eq!(out.status.code(), Some(1), "{stdout} {stderr}");
}

#[test]
fn doctor_wslc_enforcement_follows_the_probe() {
    let out = workpen()
        .args(["doctor", "--windows-backend", "wslc"])
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if stdout.contains("wslc-error:") {
        assert!(
            stdout.lines().any(|line| line == "enforcement: partial"),
            "{stdout} {stderr}"
        );
        assert_eq!(out.status.code(), Some(1), "{stdout} {stderr}");
    } else {
        assert!(
            stdout.lines().any(|line| line == "enforcement: full"),
            "{stdout} {stderr}"
        );
    }
}

#[test]
fn doctor_rejects_arguments() {
    let out = workpen()
        .args(["doctor", "--root"])
        .output()
        .expect("spawn");
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn doctor_non_docker_backend_is_not_probed() {
    let out = workpen()
        .args(["doctor", "--windows-backend", "token"])
        .output()
        .expect("spawn");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stderr.contains("doctor: --windows-backend token is not probed"),
        "{stderr}"
    );
    assert!(
        stderr.contains(
            "Only --windows-backend docker or --windows-backend wslc changes this report."
        ),
        "{stderr}"
    );
    assert_ne!(out.status.code(), Some(2), "{stdout} {stderr}");
    assert!(!stdout.contains("docker:"), "{stdout}");
}

#[test]
fn docker_image_requires_docker_backend() {
    let out = workpen()
        .args(["run", "--docker-image", "debian:12", "--", "true"])
        .output()
        .expect("spawn");
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("docker image is only used with the docker backend"),
        "{stderr}"
    );
}

#[test]
#[cfg(not(windows))]
fn doctor_docker_flag_probes_on_unix() {
    let out = workpen()
        .args(["doctor", "--windows-backend", "docker"])
        .output()
        .expect("spawn");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("windows backend is not used on this platform."),
        "{stderr}"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("docker:"), "{stdout}");
}

#[test]
#[cfg(not(windows))]
fn docker_run_refuses_a_host_program() {
    let dir = TempDir::new().expect("workspace");
    let out = workpen()
        .args(["run", "--windows-backend", "docker", "--root"])
        .arg(dir.path())
        .args(["--", "/opt/homebrew/bin/git", "status"])
        .output()
        .expect("spawn");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("host path"),
        "stdout={} stderr={stderr}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        !stderr.contains("windows backend is not used on this platform."),
        "{stderr}"
    );
    assert_ne!(out.status.code(), Some(0));
}

#[test]
fn doctor_live_reports_this_machine() {
    let cwd = TempDir::new().expect("cwd");
    let env_path = cwd.path().join(".env");
    let out = workpen()
        .arg("doctor")
        .current_dir(cwd.path())
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stdout.contains("os:"), "{stdout} {stderr}");
    assert!(stdout.contains("version:"), "{stdout}");
    #[cfg(windows)]
    assert!(
        stdout.contains("windows-backend: mxc") || stdout.contains("windows-backend: none"),
        "{stdout}"
    );
    assert!(!stdout.contains("SECRET"));
    assert!(!stdout.contains("docker:"), "{stdout}");
    assert!(!env_path.exists(), "doctor must not plant .env");
    assert!(
        stdout
            .lines()
            .any(|line| line == "enforcement: full" || line == "enforcement: partial"),
        "{stdout}"
    );
    assert!(!stdout.contains("probe:"), "{stdout}");
    assert!(
        !stdout.contains("network: open") && !stdout.contains("network: allowed"),
        "{stdout}"
    );
    #[cfg(target_os = "linux")]
    {
        if stdout.contains("remount: unavailable") {
            assert_eq!(out.status.code(), Some(1), "{stdout} {stderr}");
            assert!(stdout.contains("kernel: supported"), "{stdout}");
            assert!(stdout.contains("unshare"), "{stdout}");
            assert!(stdout.contains("user-namespace id map"), "{stdout}");
            assert!(stdout.contains("private remount of /"), "{stdout}");
        } else {
            assert!(out.status.success(), "{stdout} {stderr}");
            assert!(stdout.contains("remount: available"), "{stdout}");
        }
    }
    #[cfg(target_os = "macos")]
    {
        assert!(out.status.success(), "{stdout} {stderr}");
        assert!(stdout.contains("kernel: supported"), "{stdout}");
        assert!(!stdout.contains("remount:"), "{stdout}");
    }
    #[cfg(windows)]
    {
        assert!(!stderr.contains("kernel wrap restore failed"), "{stderr}");
        if stdout.contains("kernel: unsupported") {
            assert_eq!(out.status.code(), Some(1), "{stdout} {stderr}");
        } else {
            assert!(out.status.success(), "{stdout} {stderr}");
            assert!(stdout.contains("kernel: supported"), "{stdout}");
            assert!(
                stdout.contains("wfp: skipped") || stdout.contains("wfp: applied"),
                "{stdout}"
            );
            assert!(stdout.contains("network: blocked"), "{stdout}");
        }
    }
}

/// A command killed by SIGKILL exits 137 from a shell (`128+9`).
/// Workpen was reporting 1 because the reaper dies by that signal
/// and `ExitStatus::code` is `None`.
#[cfg(unix)]
#[test]
fn run_killed_child_exits_137() {
    let dir = TempDir::new().expect("workspace");
    let out = workpen()
        .args(["run", "--timeout", "5s", "--root"])
        .arg(dir.path())
        .args(["--", "/bin/sh", "-c", "kill -9 $$"])
        .output()
        .expect("spawn");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(137),
        "SIGKILL must be 128+9, stderr={stderr}"
    );
    assert!(
        !stderr.contains("failed to spawn"),
        "a signal is not a spawn failure: {stderr}"
    );
}

fn cli(
    args: impl IntoIterator<Item = impl AsRef<std::ffi::OsStr>>,
) -> (Option<i32>, String, String) {
    let out = workpen().args(args).output().expect("spawn");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn enforcement_line(stdout: &str) -> String {
    stdout
        .lines()
        .find(|line| line.starts_with("enforcement:"))
        .unwrap_or("")
        .to_string()
}

fn has_wslc_line(text: &str) -> bool {
    text.lines()
        .any(|line| line.starts_with("wslc-") || line.starts_with("wslc:"))
}

fn probe_verdict(stdout: &str) -> &str {
    stdout
        .lines()
        .find(|line| line.starts_with("probe:"))
        .unwrap_or("")
}

fn assert_probe_verdict(code: Option<i32>, stdout: &str, stderr: &str) {
    match probe_verdict(stdout) {
        "probe: hidden" => assert_eq!(code, Some(0), "{stdout} {stderr}"),
        "probe: visible" | "probe: not-started" => {
            assert_eq!(code, Some(1), "{stdout} {stderr}")
        }
        other => panic!("probe did not classify the child ({other}): {stdout} {stderr}"),
    }
}

fn assert_docker_host_refused(root: &std::ffi::OsStr, program: &str) {
    let program = std::ffi::OsStr::new(program);
    let (policy_code, policy_out, policy_err) = cli([
        std::ffi::OsStr::new("policy"),
        std::ffi::OsStr::new("--windows-backend"),
        std::ffi::OsStr::new("docker"),
        std::ffi::OsStr::new("--root"),
        root,
        std::ffi::OsStr::new("--"),
        program,
        std::ffi::OsStr::new("status"),
    ]);
    let (run_code, run_out, run_err) = cli([
        std::ffi::OsStr::new("run"),
        std::ffi::OsStr::new("--windows-backend"),
        std::ffi::OsStr::new("docker"),
        std::ffi::OsStr::new("--root"),
        root,
        std::ffi::OsStr::new("--"),
        program,
        std::ffi::OsStr::new("status"),
    ]);
    assert_eq!(
        policy_code,
        Some(3),
        "{program:?} policy stdout={policy_out} stderr={policy_err}"
    );
    assert_eq!(
        run_code,
        Some(3),
        "{program:?} run stdout={run_out} stderr={run_err}"
    );
    assert!(
        policy_out.contains("host path"),
        "{program:?} policy did not name the host path: {policy_out} {policy_err}"
    );
    assert!(
        run_err.contains("host path"),
        "{program:?} run did not name the host path: {run_out} {run_err}"
    );
    assert!(
        !policy_out.contains("docker-network:") && !run_out.contains("docker-network:"),
        "{program:?} printed an allow: policy={policy_out} run={run_out}"
    );
}

/// Doctor, policy, probe, and run for one fixture per backend.
/// Docker does not start a container. zsh, fish, and macOS create-files stay in their own tests.
#[test]
fn cli_agreement_matrix() {
    let spawn = workpen::DockerDoctorReport {
        cli_present: true,
        host_override: false,
        daemon_up: false,
        image: "ubuntu:24.04".to_string(),
        image_present: false,
        cli_start: Some(workpen::DockerCliStart::Spawn(
            "Access is denied (os error 5)".to_string(),
        )),
    };
    let spawn_lines = workpen::docker_doctor_lines(&spawn);
    assert!(
        spawn_lines.iter().all(|line| !line.contains("cli missing")),
        "docker spawn must not be cli missing: {spawn_lines:?}"
    );
    assert!(
        spawn_lines
            .iter()
            .any(|line| line.starts_with("docker: spawn failed")),
        "{spawn_lines:?}"
    );
    let wait = workpen::DockerDoctorReport {
        cli_start: Some(workpen::DockerCliStart::Wait(
            "The handle is invalid (os error 6)".to_string(),
        )),
        ..spawn
    };
    let wait_lines = workpen::docker_doctor_lines(&wait);
    assert!(
        wait_lines.iter().all(|line| !line.contains("cli missing")),
        "docker wait must not be cli missing: {wait_lines:?}"
    );
    assert!(
        wait_lines
            .iter()
            .any(|line| line.starts_with("docker: wait failed")),
        "{wait_lines:?}"
    );

    let dir = TempDir::new().expect("workspace");
    let root = dir.path().as_os_str();
    for program in [
        "/opt/homebrew/bin/git",
        "/opt/./homebrew/bin/git",
        "/opt/foo/../homebrew/bin/git",
        "//opt/homebrew/bin/git",
    ] {
        assert_docker_host_refused(root, program);
    }

    let (doctor_code, doctor_out, doctor_err) = cli(["doctor", "--windows-backend", "wslc"]);
    assert!(
        has_wslc_line(&doctor_out),
        "doctor has no wslc line: {doctor_out} {doctor_err}"
    );
    let doctor_enforcement = enforcement_line(&doctor_out);
    assert!(
        !doctor_enforcement.is_empty(),
        "doctor has no enforcement line: {doctor_out}"
    );
    let sdk_absent = doctor_out.contains("wslc-error:");
    if sdk_absent {
        assert_eq!(
            doctor_enforcement, "enforcement: partial",
            "doctor reported full with a wslc error: {doctor_out}"
        );
        assert_ne!(doctor_code, Some(0), "{doctor_out} {doctor_err}");
    }
    let (policy_code, policy_out, policy_err) = cli([
        std::ffi::OsStr::new("policy"),
        std::ffi::OsStr::new("--windows-backend"),
        std::ffi::OsStr::new("wslc"),
        std::ffi::OsStr::new("--root"),
        root,
    ]);
    let (probe_code, probe_out, probe_err) = cli(["probe", "--windows-backend", "wslc"]);
    assert_probe_verdict(probe_code, &probe_out, &probe_err);
    #[cfg(windows)]
    {
        assert!(
            has_wslc_line(&policy_out),
            "policy has no wslc line: {policy_out} {policy_err}"
        );
        assert_eq!(
            enforcement_line(&policy_out),
            doctor_enforcement,
            "policy and doctor disagree: policy={policy_out} doctor={doctor_out} {policy_err}"
        );
        assert_eq!(
            enforcement_line(&probe_out),
            doctor_enforcement,
            "probe and doctor disagree: {probe_out} {probe_err}"
        );
        let _ = policy_code;
        let marker = dir.path().join("wslc-ran.txt");
        let script = format!("echo ran>\"{}\"", marker.display());
        let (code, stdout, stderr) = cli([
            std::ffi::OsStr::new("run"),
            std::ffi::OsStr::new("--windows-backend"),
            std::ffi::OsStr::new("wslc"),
            std::ffi::OsStr::new("--root"),
            root,
            std::ffi::OsStr::new("--"),
            std::ffi::OsStr::new("cmd"),
            std::ffi::OsStr::new("/c"),
            std::ffi::OsStr::new(&script),
        ]);
        assert_ne!(code, Some(0), "{stdout} {stderr}");
        let shown = format!("{stdout}{stderr}");
        assert!(
            shown.contains("wslc child program is a windows path")
                || shown.contains("wslc backend is not compiled")
                || shown.contains("wslc sdk"),
            "run did not refuse wslc: {stdout} {stderr}"
        );
        assert!(
            !marker.exists(),
            "wslc run wrote {marker:?}: {stdout} {stderr}"
        );
    }
    #[cfg(not(windows))]
    {
        assert!(
            policy_err.contains("windows backend is not used on this platform."),
            "{policy_out} {policy_err}"
        );
        assert!(
            !policy_out.contains("wslc-network:"),
            "policy applied wslc off Windows: {policy_out}"
        );
        let _ = policy_code;
        let (code, stdout, stderr) = cli([
            std::ffi::OsStr::new("run"),
            std::ffi::OsStr::new("--windows-backend"),
            std::ffi::OsStr::new("wslc"),
            std::ffi::OsStr::new("--root"),
            root,
            std::ffi::OsStr::new("--"),
            std::ffi::OsStr::new("/bin/echo"),
            std::ffi::OsStr::new("ok"),
        ]);
        assert_eq!(code, Some(0), "{stdout} {stderr}");
        assert_eq!(stdout.trim(), "ok", "{stdout} {stderr}");
        assert!(
            stderr.contains("windows backend is not used on this platform."),
            "{stderr}"
        );
    }

    for (flag, backend) in [
        ("token", workpen::WindowsBackend::Token),
        ("mxc", workpen::WindowsBackend::Mxc),
    ] {
        let expect = format!(
            "enforcement: {}",
            workpen::policy_enforcement(backend).as_str()
        );
        let (_doctor_code, doctor_out, doctor_err) = cli(["doctor", "--windows-backend", flag]);
        assert!(
            doctor_err.contains(&format!("--windows-backend {flag} is not probed")),
            "{flag} doctor stderr={doctor_err} stdout={doctor_out}"
        );
        let (policy_code, policy_out, policy_err) = cli([
            std::ffi::OsStr::new("policy"),
            std::ffi::OsStr::new("--windows-backend"),
            std::ffi::OsStr::new(flag),
            std::ffi::OsStr::new("--root"),
            root,
        ]);
        assert_eq!(policy_code, Some(0), "{policy_out} {policy_err}");
        assert_eq!(enforcement_line(&policy_out), expect, "{policy_out}");
        let (run_code, run_out, run_err) = cli([
            std::ffi::OsStr::new("run"),
            std::ffi::OsStr::new("--policy"),
            std::ffi::OsStr::new("--windows-backend"),
            std::ffi::OsStr::new(flag),
            std::ffi::OsStr::new("--root"),
            root,
        ]);
        assert_eq!(run_code, policy_code, "{run_out} {run_err}");
        assert_eq!(enforcement_line(&run_out), expect, "{run_out}");
        let (probe_code, probe_out, probe_err) = cli(["probe", "--windows-backend", flag]);
        assert_eq!(
            enforcement_line(&probe_out),
            expect,
            "probe did not measure the {flag} jail: {probe_out} {probe_err}"
        );
        assert_probe_verdict(probe_code, &probe_out, &probe_err);
    }
}
