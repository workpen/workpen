//! dest-deny for `why`/`run` must use --root, not process cwd.

#[cfg(unix)]
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use tempfile::TempDir;

fn workpen() -> Command {
    Command::new(env!("CARGO_BIN_EXE_workpen"))
}

/// Workspace with `.env` hardlinked as `notes.txt`, plus a plain `readme.md`.
/// Second temp dir is a cwd that is not the workspace.
fn workspace_with_env_hardlink() -> (TempDir, TempDir) {
    let ws = TempDir::new().expect("workspace");
    let cwd = TempDir::new().expect("other cwd");
    std::fs::write(ws.path().join(".env"), "SECRET=1\n").expect("write .env");
    std::fs::hard_link(ws.path().join(".env"), ws.path().join("notes.txt")).expect("hardlink");
    std::fs::write(ws.path().join("readme.md"), "ok\n").expect("write readme");
    (ws, cwd)
}

fn combined(out: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// Allowed dest after a dest-deny fixture. Linux remount skip now refuses
/// the whole run when `.env` exists (`with_require_dest_hide`).
#[cfg(unix)]
fn assert_run_ok_or_remount_refused(out: &std::process::Output, want: &str, what: &str) {
    if out.status.success() {
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), want, "{what}");
        return;
    }
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("remount unavailable"),
        "{what} must succeed or refuse remount skip, stdout={} stderr={err}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("SECRET"),
        "{what} remount refuse must not leak SECRET"
    );
}

#[test]
fn why_dest_denies_hardlink_sibling_under_root_not_cwd() {
    let (ws, cwd) = workspace_with_env_hardlink();
    let out = workpen()
        .args(["why", "--root"])
        .arg(ws.path())
        .arg("notes.txt")
        .current_dir(cwd.path())
        .output()
        .expect("spawn workpen");
    assert!(
        !out.status.success(),
        "why notes.txt hardlink sibling must fail, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let text = combined(&out);
    let lower = text.to_ascii_lowercase();
    assert!(
        lower.contains("hardlink"),
        "why dest-deny must mention hardlink: {text}"
    );
    assert!(
        !stdout.trim().eq_ignore_ascii_case("allowed"),
        "why dest-deny must not be only allowed: {stdout}"
    );
    assert!(
        text.contains("denied name .env"),
        "why hardlink dest-deny must say denied name .env: {text}"
    );
}

#[test]
fn why_glob_dest_names_matching_auth_glob() {
    let ws = TempDir::new().expect("workspace");
    let cwd = TempDir::new().expect("other cwd");
    std::fs::write(ws.path().join("auth-work.json"), "{}\n").expect("write auth");
    let out = workpen()
        .args(["why", "--root"])
        .arg(ws.path())
        .arg("auth-work.json")
        .current_dir(cwd.path())
        .output()
        .expect("spawn workpen");
    assert!(
        !out.status.success(),
        "why auth-work.json must dest-deny, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let text = combined(&out);
    assert!(
        text.contains("**/auth-*.json"),
        "why glob dest-deny must name **/auth-*.json: {text}"
    );
}

#[test]
fn run_dest_denies_hardlink_sibling_under_root_before_spawn() {
    let (ws, cwd) = workspace_with_env_hardlink();
    let out = workpen()
        .args(["run", "--root"])
        .arg(ws.path())
        .args(["--", "/bin/cat", "notes.txt"])
        .current_dir(cwd.path())
        .output()
        .expect("spawn workpen");
    assert_eq!(
        out.status.code(),
        Some(3),
        "run cat notes.txt hardlink sibling must exit 3, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let text = combined(&out);
    let lower = text.to_ascii_lowercase();
    assert!(
        lower.contains("hardlink"),
        "run dest-deny must mention hardlink: {text}"
    );
    assert!(
        text.contains("denied name .env"),
        "run hardlink dest-deny must say denied name .env: {text}"
    );
    assert!(
        !stdout.contains("SECRET"),
        "run must dest-deny before spawn, stdout={stdout}"
    );
}

#[cfg(unix)]
#[test]
fn run_allowed_dest_after_hardlink_dest_deny() {
    let (ws, cwd) = workspace_with_env_hardlink();
    let echo = workpen()
        .args(["run", "--root"])
        .arg(ws.path())
        .args(["--", "/bin/echo", "hello"])
        .current_dir(cwd.path())
        .output()
        .expect("spawn workpen");
    assert_run_ok_or_remount_refused(&echo, "hello", "run echo hello after dest-deny fixture");
    let cat = workpen()
        .args(["run", "--root"])
        .arg(ws.path())
        .args(["--", "/bin/cat", "readme.md"])
        .current_dir(cwd.path())
        .output()
        .expect("spawn workpen");
    assert_run_ok_or_remount_refused(&cat, "ok", "run cat readme.md after dest-deny fixture");
}

#[cfg(unix)]
#[test]
fn run_dest_denies_nested_env_split_string_before_spawn() {
    let ws = TempDir::new().expect("workspace");
    let cwd = TempDir::new().expect("other cwd");
    std::fs::write(ws.path().join(".env"), "SECRET=1\n").expect("write .env");
    std::fs::write(ws.path().join("readme.md"), "ok\n").expect("write readme");
    let deny = workpen()
        .args(["run", "--root"])
        .arg(ws.path())
        .args(["--", "env", "env", "-S", "cat .env"])
        .current_dir(cwd.path())
        .output()
        .expect("spawn workpen");
    assert!(
        !deny.status.success(),
        "run env env -S cat .env must fail, stdout={} stderr={}",
        String::from_utf8_lossy(&deny.stdout),
        String::from_utf8_lossy(&deny.stderr)
    );
    let stdout = String::from_utf8_lossy(&deny.stdout);
    assert!(
        !stdout.contains("SECRET"),
        "nested env must dest-deny before spawn, stdout={stdout}"
    );
    let allow = workpen()
        .args(["run", "--root"])
        .arg(ws.path())
        .args(["--", "env", "env", "-S", "cat readme.md"])
        .current_dir(cwd.path())
        .output()
        .expect("spawn workpen");
    assert_run_ok_or_remount_refused(&allow, "ok", "run env env -S cat readme.md");
}

#[cfg(unix)]
#[test]
fn run_dest_denies_spaced_hardlink_argv_under_root_before_spawn() {
    let ws = TempDir::new().expect("workspace");
    let cwd = TempDir::new().expect("other cwd");
    std::fs::write(ws.path().join(".env"), "SECRET=1\n").expect("write .env");
    std::fs::hard_link(ws.path().join(".env"), ws.path().join("my notes.txt")).expect("hardlink");
    let out = workpen()
        .args(["run", "--root"])
        .arg(ws.path())
        .args(["--", "/bin/cat"])
        .arg("my notes.txt")
        .current_dir(cwd.path())
        .output()
        .expect("spawn workpen");
    assert!(
        !out.status.success(),
        "run cat my notes.txt hardlink sibling must fail, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let text = combined(&out);
    let lower = text.to_ascii_lowercase();
    assert!(
        lower.contains("hardlink"),
        "run dest-deny must mention hardlink: {text}"
    );
    assert!(
        text.contains("denied name .env"),
        "run hardlink dest-deny must say denied name .env: {text}"
    );
    assert!(
        !stdout.contains("SECRET"),
        "run must dest-deny before spawn, stdout={stdout}"
    );
}

#[cfg(unix)]
#[test]
fn run_dest_denies_hardlink_inside_sh_c_under_root_before_spawn() {
    let (ws, cwd) = workspace_with_env_hardlink();
    let out = workpen()
        .args(["run", "--root"])
        .arg(ws.path())
        .args(["--", "/bin/sh", "-c", "cat notes.txt"])
        .current_dir(cwd.path())
        .output()
        .expect("spawn workpen");
    assert!(
        !out.status.success(),
        "run sh -c cat notes.txt hardlink sibling must fail, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let text = combined(&out);
    let lower = text.to_ascii_lowercase();
    assert!(
        lower.contains("hardlink"),
        "run dest-deny must mention hardlink: {text}"
    );
    assert!(
        text.contains("denied name .env"),
        "run hardlink dest-deny must say denied name .env: {text}"
    );
    assert!(
        !stdout.contains("SECRET"),
        "run must dest-deny before spawn, stdout={stdout}"
    );
}

#[cfg(unix)]
#[test]
fn run_dest_denies_hardlink_inside_bash_lc_under_root_before_spawn() {
    if !std::path::Path::new("/bin/bash").exists() {
        return;
    }
    let (ws, cwd) = workspace_with_env_hardlink();
    let out = workpen()
        .args(["run", "--root"])
        .arg(ws.path())
        .args(["--", "/bin/bash", "-lc", "cat notes.txt"])
        .current_dir(cwd.path())
        .output()
        .expect("spawn workpen");
    assert!(
        !out.status.success(),
        "run bash -lc cat notes.txt hardlink sibling must fail, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let text = combined(&out);
    let lower = text.to_ascii_lowercase();
    assert!(
        lower.contains("hardlink"),
        "run dest-deny must mention hardlink: {text}"
    );
    assert!(
        text.contains("denied name .env"),
        "run hardlink dest-deny must say denied name .env: {text}"
    );
    assert!(
        !stdout.contains("SECRET"),
        "run must dest-deny before spawn, stdout={stdout}"
    );
    let echo = workpen()
        .args(["run", "--root"])
        .arg(ws.path())
        .args(["--", "/bin/bash", "-lc", "echo hello"])
        .current_dir(cwd.path())
        .output()
        .expect("spawn workpen");
    assert_run_ok_or_remount_refused(
        &echo,
        "hello",
        "run bash -lc echo hello after dest-deny fixture",
    );
}

#[cfg(unix)]
#[test]
fn run_dest_denies_hardlink_inside_bash_uc_and_infix_redirect() {
    if !std::path::Path::new("/bin/bash").exists() {
        return;
    }
    let (ws, cwd) = workspace_with_env_hardlink();
    let out = workpen()
        .args(["run", "--root"])
        .arg(ws.path())
        .args(["--", "/bin/bash", "-uc", "cat notes.txt"])
        .current_dir(cwd.path())
        .output()
        .expect("spawn workpen");
    assert!(
        !out.status.success(),
        "run bash -uc cat notes.txt must fail, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("SECRET"),
        "run bash -uc must dest-deny before spawn"
    );
    let redirect = workpen()
        .args(["run", "--root"])
        .arg(ws.path())
        .args(["--", "/bin/sh", "-c", "cat<.env"])
        .current_dir(cwd.path())
        .output()
        .expect("spawn workpen");
    assert!(
        !redirect.status.success(),
        "run sh -c cat<.env must fail, stdout={} stderr={}",
        String::from_utf8_lossy(&redirect.stdout),
        String::from_utf8_lossy(&redirect.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&redirect.stdout).contains("SECRET"),
        "run infix redirect must dest-deny before spawn"
    );
}

#[cfg(unix)]
#[test]
fn run_allows_dev_null() {
    let ws = TempDir::new().expect("workspace");
    let cwd = TempDir::new().expect("other cwd");
    if !std::path::Path::new("/dev/null").exists() {
        return;
    }
    let out = workpen()
        .args(["run", "--root"])
        .arg(ws.path())
        .args(["--", "/bin/cat", "/dev/null"])
        .current_dir(cwd.path())
        .output()
        .expect("spawn workpen");
    assert!(
        out.status.success(),
        "cat /dev/null must run, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stdout.is_empty(),
        "cat /dev/null prints nothing: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[cfg(unix)]
#[test]
fn why_allows_dev_null_that_run_can_read() {
    let ws = TempDir::new().expect("workspace");
    if !std::path::Path::new("/dev/null").exists() {
        return;
    }
    let out = workpen()
        .args(["why", "--root"])
        .arg(ws.path())
        .arg("/dev/null")
        .output()
        .expect("spawn workpen");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "why /dev/null must allow the null device run already reads: stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.contains("allowed") && stdout.contains("/dev/null"),
        "why /dev/null must say allowed: {stdout}"
    );
    if !std::path::Path::new("/dev/zero").exists() {
        return;
    }
    let zero = workpen()
        .args(["why", "--root"])
        .arg(ws.path())
        .arg("/dev/zero")
        .output()
        .expect("spawn workpen");
    let zero_out = String::from_utf8_lossy(&zero.stdout);
    assert_eq!(zero.status.code(), Some(1), "{zero_out}");
    assert!(
        zero_out.contains("refuse special file (device)"),
        "why /dev/zero must name the device, not a workspace escape: {zero_out}"
    );
}

#[cfg(windows)]
fn output_within(cmd: &mut Command, limit: std::time::Duration) -> std::process::Output {
    use std::io::Read;
    use std::process::Stdio;

    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn workpen");
    let start = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut stdout = Vec::new();
                let mut stderr = Vec::new();
                if let Some(mut pipe) = child.stdout.take() {
                    pipe.read_to_end(&mut stdout).expect("stdout");
                }
                if let Some(mut pipe) = child.stderr.take() {
                    pipe.read_to_end(&mut stderr).expect("stderr");
                }
                return std::process::Output {
                    status,
                    stdout,
                    stderr,
                };
            }
            Ok(None) if start.elapsed() < limit => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Ok(None) => {
                let _ = child.kill();
                panic!("workpen did not exit within {limit:?}");
            }
            Err(err) => panic!("wait: {err}"),
        }
    }
}

#[cfg(windows)]
#[test]
fn why_allows_windows_nul_and_refuses_con() {
    let ws = TempDir::new().expect("workspace");
    std::fs::write(ws.path().join("readme.txt"), b"ok\n").expect("readme");
    std::fs::write(ws.path().join(".env"), b"SECRET=1\n").expect(".env");
    let nul = workpen()
        .args(["why", "--root"])
        .arg(ws.path())
        .arg(ws.path().join("NUL"))
        .output()
        .expect("spawn why NUL");
    let nul_out = String::from_utf8_lossy(&nul.stdout);
    let nul_err = String::from_utf8_lossy(&nul.stderr);
    assert!(
        nul.status.success(),
        "why NUL must allow the null device: stdout={nul_out} stderr={nul_err}"
    );
    assert!(
        nul_out.contains("allowed") && nul_out.to_ascii_lowercase().contains("nul"),
        "why NUL must say allowed: {nul_out}"
    );

    let con = workpen()
        .args(["why", "--root"])
        .arg(ws.path())
        .arg(ws.path().join("CON"))
        .output()
        .expect("spawn why CON");
    let con_out = String::from_utf8_lossy(&con.stdout);
    assert_eq!(
        con.status.code(),
        Some(1),
        "stdout={con_out} stderr={}",
        String::from_utf8_lossy(&con.stderr)
    );
    assert!(
        con_out.contains("refuse special file (device)"),
        "why CON must name the device: {con_out}"
    );

    let con_json = workpen()
        .args(["why", "--json", "--root"])
        .arg(ws.path())
        .arg(r"\\.\CON")
        .output()
        .expect("spawn why json CON");
    let json = String::from_utf8_lossy(&con_json.stdout);
    assert_eq!(con_json.status.code(), Some(1), "{json}");
    assert!(
        json.contains("special_file") && json.contains("device"),
        "why --json CON must name the device kind: {json}"
    );

    let literal_con = format!(r"\\?\{}", ws.path().join("CON").display());
    std::fs::write(&literal_con, b"real-con").expect("literal CON");
    let literal = workpen()
        .args(["why", "--root"])
        .arg(ws.path())
        .arg(&literal_con)
        .output()
        .expect("spawn why literal CON");
    let literal_out = String::from_utf8_lossy(&literal.stdout);
    let literal_err = String::from_utf8_lossy(&literal.stderr);
    assert!(
        literal.status.success(),
        "why on a verbatim CON file inside the workspace must allow it: stdout={literal_out} stderr={literal_err}"
    );
    assert!(
        literal_out.contains("allowed") && literal_out.contains(r"\\?\"),
        "why must keep the verbatim path: {literal_out}"
    );
    let _ = std::fs::remove_file(&literal_con);

    let readme = workpen()
        .args(["why", "--root"])
        .arg(ws.path())
        .arg("readme.txt")
        .output()
        .expect("spawn why readme");
    assert!(
        readme.status.success(),
        "readme in the same directory stays allowed: stdout={} stderr={}",
        String::from_utf8_lossy(&readme.stdout),
        String::from_utf8_lossy(&readme.stderr)
    );
}

#[cfg(windows)]
#[test]
fn run_refuses_windows_con_and_allows_nul() {
    let ws = TempDir::new().expect("workspace");
    let comspec =
        std::env::var_os("COMSPEC").unwrap_or_else(|| r"C:\Windows\System32\cmd.exe".into());
    let con = output_within(
        workpen()
            .arg("run")
            .arg("--root")
            .arg(ws.path())
            .arg("--")
            .arg(&comspec)
            .args(["/C", "type", "CON"]),
        std::time::Duration::from_secs(20),
    );
    let con_err = String::from_utf8_lossy(&con.stderr);
    let con_out = String::from_utf8_lossy(&con.stdout);
    assert_eq!(
        con.status.code(),
        Some(3),
        "run CON must refuse before the console is opened: stdout={con_out} stderr={con_err}"
    );
    assert!(
        con_err.contains("refuse special file (device)"),
        "run CON must name the device: stdout={con_out} stderr={con_err}"
    );

    let nul = output_within(
        workpen()
            .arg("run")
            .arg("--root")
            .arg(ws.path())
            .args(["--windows-backend", "none", "--"])
            .arg(&comspec)
            .args(["/C", "type", "NUL"]),
        std::time::Duration::from_secs(30),
    );
    let nul_out = String::from_utf8_lossy(&nul.stdout);
    let nul_err = String::from_utf8_lossy(&nul.stderr);
    let nul_text = format!("{nul_out}{nul_err}");
    assert!(
        !nul_text.contains("refuse special file"),
        "run NUL must stay the null-device grant: stdout={nul_out} stderr={nul_err}"
    );
    // The AppContainer may deny the device open after the child starts.
    // That is not check_dest refusing NUL.
    assert!(
        nul.status.success() || nul_text.contains("Access is denied"),
        "run NUL must start the child: stdout={nul_out} stderr={nul_err}"
    );
    assert!(
        nul_err.lines().any(|line| line == "windows-backend: none"),
        "explicit none must name the backend: stdout={nul_out} stderr={nul_err}"
    );
}

#[test]
fn why_plain_file_under_root_is_allowed() {
    let (ws, cwd) = workspace_with_env_hardlink();
    let out = workpen()
        .args(["why", "--root"])
        .arg(ws.path())
        .arg("readme.md")
        .current_dir(cwd.path())
        .output()
        .expect("spawn workpen");
    assert!(
        out.status.success(),
        "why readme.md must be allowed, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lower = stdout.to_ascii_lowercase();
    assert!(
        lower.contains("allowed"),
        "why readme.md must report allowed: {stdout}"
    );
    assert!(
        stdout.contains("readme.md"),
        "why readme.md must name the dest that passed: {stdout}"
    );
}

#[test]
fn why_extra_path_token_is_error_not_allowed() {
    let (ws, cwd) = workspace_with_env_hardlink();
    let out = workpen()
        .args(["why", "--root"])
        .arg(ws.path())
        .args(["readme.md", "notes.txt"])
        .current_dir(cwd.path())
        .output()
        .expect("spawn workpen");
    assert!(
        !out.status.success(),
        "why extra path token must fail, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let text = combined(&out);
    assert!(
        text.contains("notes.txt"),
        "why extra token must name notes.txt: {text}"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.trim().eq_ignore_ascii_case("allowed"),
        "why extra token must not be only allowed: {stdout}"
    );
    let lower = text.to_ascii_lowercase();
    assert!(
        lower.contains("usage") || lower.contains("unexpected"),
        "why extra token must mention usage or unexpected: {text}"
    );
}

#[cfg(unix)]
#[test]
fn run_relative_parent_root_dest_denies_hardlink_not_escape() {
    let parent = TempDir::new().expect("parent");
    let ws = parent.path().join("ws");
    let cwd = parent.path().join("here");
    fs::create_dir(&ws).expect("ws");
    fs::create_dir(&cwd).expect("cwd");
    fs::write(ws.join(".env"), "SECRET=1\n").expect("write .env");
    fs::hard_link(ws.join(".env"), ws.join("notes.txt")).expect("hardlink");
    for root in ["../ws", "./../ws"] {
        let out = workpen()
            .args(["run", "--root", root, "--", "/bin/cat", "notes.txt"])
            .current_dir(&cwd)
            .output()
            .expect("spawn workpen");
        assert!(
            !out.status.success(),
            "run --root {root} cat notes.txt must fail, stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let text = combined(&out);
        let lower = text.to_ascii_lowercase();
        assert!(
            !lower.contains("escapes workspace"),
            "run --root {root} must not treat the workspace as an escape: {text}"
        );
        assert!(
            lower.contains("hardlink"),
            "run --root {root} dest-deny must mention hardlink: {text}"
        );
        assert!(
            text.contains("denied name .env"),
            "run --root {root} dest-deny must say denied name .env: {text}"
        );
        assert!(
            !stdout.contains("SECRET"),
            "run --root {root} must dest-deny before spawn, stdout={stdout}"
        );
    }
    let allowed = workpen()
        .args(["run", "--root", "../ws", "--", "/bin/echo", "hello"])
        .current_dir(&cwd)
        .output()
        .expect("spawn workpen");
    assert_run_ok_or_remount_refused(
        &allowed,
        "hello",
        "run --root ../ws echo hello after dest-deny",
    );
}

#[cfg(unix)]
#[test]
fn why_relative_parent_root_dest_denies_hardlink_not_escape() {
    let parent = TempDir::new().expect("parent");
    let ws = parent.path().join("ws");
    let cwd = parent.path().join("here");
    fs::create_dir(&ws).expect("ws");
    fs::create_dir(&cwd).expect("cwd");
    fs::write(ws.join(".env"), "SECRET=1\n").expect("write .env");
    fs::hard_link(ws.join(".env"), ws.join("notes.txt")).expect("hardlink");
    for root in ["../ws", "./../ws"] {
        let out = workpen()
            .args(["why", "--root", root, "notes.txt"])
            .current_dir(&cwd)
            .output()
            .expect("spawn workpen");
        assert!(
            !out.status.success(),
            "why --root {root} notes.txt must fail, stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let text = combined(&out);
        let lower = text.to_ascii_lowercase();
        assert!(
            !lower.contains("escapes workspace"),
            "why --root {root} must not treat the workspace as an escape: {text}"
        );
        assert!(
            lower.contains("hardlink"),
            "why --root {root} dest-deny must mention hardlink: {text}"
        );
        assert!(
            text.contains("denied name .env"),
            "why --root {root} dest-deny must say denied name .env: {text}"
        );
    }
}

#[cfg(unix)]
#[test]
fn why_relative_parent_root_plain_file_is_allowed_not_escape() {
    let parent = TempDir::new().expect("parent");
    let ws = parent.path().join("ws");
    let cwd = parent.path().join("here");
    fs::create_dir(&ws).expect("ws");
    fs::create_dir(&cwd).expect("cwd");
    fs::write(ws.join("readme.md"), "ok\n").expect("write readme");
    for root in ["../ws", "./../ws"] {
        let out = workpen()
            .args(["why", "--root", root, "readme.md"])
            .current_dir(&cwd)
            .output()
            .expect("spawn workpen");
        let text = combined(&out);
        let lower = text.to_ascii_lowercase();
        assert!(
            !lower.contains("escapes workspace"),
            "why --root {root} readme.md must not treat the workspace as an escape: {text}"
        );
        assert!(
            out.status.success(),
            "why --root {root} readme.md must be allowed, stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let allowed = stdout.to_ascii_lowercase();
        assert!(
            allowed.contains("allowed"),
            "why --root {root} readme.md must report allowed: {stdout}"
        );
        assert!(
            stdout.contains("readme.md"),
            "why --root {root} readme.md must name the dest that passed: {stdout}"
        );
    }
}

#[cfg(unix)]
#[test]
fn run_extra_root_constructed_env_is_dest_denied() {
    let ws = TempDir::new().expect("workspace");
    let extra = TempDir::new().expect("extra");
    std::fs::write(ws.path().join("readme.md"), "ok\n").expect("readme");
    let extra_env = extra.path().join(".env");
    std::fs::write(&extra_env, "SECRET=1\n").expect("extra .env");
    std::fs::write(extra.path().join("ok.txt"), "ok\n").expect("ok.txt");
    // Construct `.env` at runtime so argv dest-deny does not peel the name.
    let script = format!("n=.; cat {}/${{n}}env", extra.path().display());
    let deny = workpen()
        .arg("run")
        .arg("--root")
        .arg(ws.path())
        .arg("--extra-root")
        .arg(extra.path())
        .args(["--", "/bin/sh", "-c", &script])
        .output()
        .expect("spawn workpen");
    let stdout = String::from_utf8_lossy(&deny.stdout);
    assert!(
        !stdout.contains("SECRET"),
        "constructed extra-root .env must not print SECRET, stdout={stdout} stderr={}",
        String::from_utf8_lossy(&deny.stderr)
    );
    assert!(
        extra_env.exists(),
        "extra-root .env must remain after dest-deny"
    );
    let allow = workpen()
        .arg("run")
        .arg("--root")
        .arg(ws.path())
        .arg("--extra-root")
        .arg(extra.path())
        .arg("--")
        .arg("/bin/cat")
        .arg(extra.path().join("ok.txt"))
        .output()
        .expect("spawn workpen");
    let allow_out = String::from_utf8_lossy(&allow.stdout);
    let allow_err = String::from_utf8_lossy(&allow.stderr);
    if allow.status.success() {
        assert_eq!(
            allow_out.trim(),
            "ok",
            "extra-root ok.txt must print ok when remount/Seatbelt applied, stderr={allow_err}"
        );
    } else {
        assert!(
            allow_err.contains("dest-deny remount")
                || allow_err.contains("unavailable")
                || allow_err.contains("kernel wrap apply failed"),
            "without remount, extra-root dest-deny must refuse spawn, stdout={allow_out} stderr={allow_err}"
        );
    }
}

#[cfg(unix)]
#[test]
fn run_allows_presented_workspace_path_not_only_canonical() {
    let ws = TempDir::new().expect("workspace");
    std::fs::write(ws.path().join("readme.md"), "ok\n").expect("readme");
    let presented = ws.path().join("readme.md");
    let canon = std::fs::canonicalize(&presented).expect("canon dest");
    if presented == canon {
        return;
    }
    let out = workpen()
        .arg("run")
        .arg("--root")
        .arg(ws.path())
        .arg("--")
        .arg("/bin/cat")
        .arg(&presented)
        .output()
        .expect("spawn workpen");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "run cat of presented workspace dest must be allowed, stdout={stdout} stderr={stderr}"
    );
    assert_eq!(
        stdout.trim(),
        "ok",
        "presented workspace dest must print ok, stderr={stderr}"
    );
}

#[cfg(unix)]
#[test]
fn run_extra_root_tmp_constructed_auth_json_is_dest_denied() {
    let tmp = std::env::temp_dir();
    let extra = if tmp.ends_with("tmp") || tmp.ends_with("temp") {
        tmp
    } else {
        PathBuf::from("/tmp")
    };
    if !extra.is_dir() {
        return;
    }
    let ws = TempDir::new().expect("workspace");
    std::fs::write(ws.path().join("readme.md"), "ok\n").expect("readme");
    let name = format!("auth-wp-mpi-{}.json", std::process::id());
    let dest = extra.join(&name);
    std::fs::write(&dest, "SECRET=1\n").expect("auth dest");
    let stem = dest
        .file_stem()
        .expect("stem")
        .to_string_lossy()
        .into_owned();
    let script = format!("n={stem}; cat {}/${{n}}.json", extra.display());
    let deny = workpen()
        .args(["run", "--root"])
        .arg(ws.path())
        .arg("--extra-root")
        .arg(&extra)
        .args(["--", "/bin/sh", "-c", &script])
        .output()
        .expect("spawn workpen");
    let deny_out = String::from_utf8_lossy(&deny.stdout);
    let deny_err = String::from_utf8_lossy(&deny.stderr);
    let _ = std::fs::remove_file(&dest);
    assert!(
        !deny_out.contains("SECRET"),
        "extra-root /tmp constructed auth-*.json must not print SECRET, stdout={deny_out} stderr={deny_err}"
    );
}

#[test]
fn why_extra_root_resolves_against_process_cwd_not_workspace() {
    let parent = TempDir::new().expect("parent");
    let ws = parent.path().join("ws");
    let here = parent.path().join("here");
    let extra = here.join("extra");
    std::fs::create_dir(&ws).expect("ws");
    std::fs::create_dir_all(&extra).expect("extra");
    let tool = extra.join("tool.txt");
    std::fs::write(&tool, "ok\n").expect("tool");
    let out = workpen()
        .args(["why", "--root", "../ws", "--extra-root", "extra"])
        .arg(&tool)
        .current_dir(&here)
        .output()
        .expect("spawn workpen");
    assert!(
        out.status.success(),
        "why --extra-root extra from cwd must be allowed, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lower = stdout.to_ascii_lowercase();
    assert!(
        lower.contains("allowed"),
        "why extra tool.txt must report allowed: {stdout}"
    );
    assert!(
        stdout.contains("tool.txt"),
        "why extra tool.txt must name the dest: {stdout}"
    );
    let text = combined(&out);
    assert!(
        !text.contains("does not exist"),
        "extra-root extra must resolve against process cwd, not --root: {text}"
    );
}

#[test]
fn why_extra_root_home_is_refused() {
    let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) else {
        return;
    };
    let Ok(home) = std::fs::canonicalize(&home) else {
        return;
    };
    if !home.is_dir() {
        return;
    }
    let ws = TempDir::new().expect("workspace");
    std::fs::write(ws.path().join("readme.md"), "ok\n").expect("readme");
    let dest = home.join(".gitconfig");
    let out = workpen()
        .args(["why", "--root"])
        .arg(ws.path())
        .arg("--extra-root")
        .arg(&home)
        .arg(&dest)
        .output()
        .expect("spawn workpen");
    assert!(
        !out.status.success(),
        "why --extra-root HOME must fail, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let text = combined(&out).to_ascii_lowercase();
    assert!(
        text.contains("home") || text.contains("subdirectory"),
        "why --extra-root HOME must name home refuse: {}",
        combined(&out)
    );
    assert!(
        !String::from_utf8_lossy(&out.stdout)
            .to_ascii_lowercase()
            .contains("allowed"),
        "why --extra-root HOME must not print allowed: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[cfg(unix)]
#[test]
fn why_extra_root_slash_is_refused() {
    let ws = TempDir::new().expect("workspace");
    std::fs::write(ws.path().join("readme.md"), "ok\n").expect("readme");
    let out = workpen()
        .args(["why", "--root"])
        .arg(ws.path())
        .args(["--extra-root", "/", "readme.md"])
        .output()
        .expect("spawn workpen");
    assert_eq!(
        out.status.code(),
        Some(1),
        "why --extra-root / must deny, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("extra write dir"),
        "why --extra-root / must name extra write dir: {err}"
    );
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("allowed"),
        "why --extra-root / must not print allowed: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn why_missing_root_is_clear_error_not_escape() {
    let cwd = TempDir::new().expect("cwd");
    let out = workpen()
        .args(["why", "--root", "../no-such-workpen-ws", "notes.txt"])
        .current_dir(cwd.path())
        .output()
        .expect("spawn workpen");
    assert!(
        !out.status.success(),
        "missing --root must fail, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let text = combined(&out);
    let lower = text.to_ascii_lowercase();
    assert!(
        !lower.contains("escapes workspace"),
        "missing --root must not claim an escape: {text}"
    );
    assert!(
        lower.contains("does not exist")
            || lower.contains("no such")
            || lower.contains("not a directory")
            || lower.contains("root"),
        "missing --root must be a clear root error: {text}"
    );
}

#[test]
fn run_honors_workspace_agent_lock_extra_glob_before_spawn() {
    let ws = TempDir::new().expect("workspace");
    let cwd = TempDir::new().expect("other cwd");
    std::fs::write(ws.path().join("agent.lock"), "**/*.secret\n").expect("lock");
    std::fs::write(ws.path().join("team.secret"), "SECRET=1\n").expect("secret");
    std::fs::write(ws.path().join("readme.md"), "ok\n").expect("readme");
    let out = workpen()
        .args(["run", "--root"])
        .arg(ws.path())
        .args(["--", "cat", "team.secret"])
        .current_dir(cwd.path())
        .output()
        .expect("spawn workpen");
    assert!(
        !out.status.success(),
        "run cat team.secret must dest-deny, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let text = combined(&out);
    let lower = text.to_ascii_lowercase();
    assert!(
        lower.contains("denied") || lower.contains("deny"),
        "run team.secret must dest-deny before spawn: {text}"
    );
    assert!(
        !stdout.contains("SECRET"),
        "run must dest-deny team.secret before spawn, stdout={stdout}"
    );
}

#[test]
fn run_missing_root_is_clear_error_not_escape() {
    let cwd = TempDir::new().expect("cwd");
    let out = workpen()
        .args([
            "run",
            "--root",
            "../no-such-workpen-ws",
            "--",
            "/bin/cat",
            "notes.txt",
        ])
        .current_dir(cwd.path())
        .output()
        .expect("spawn workpen");
    assert!(
        !out.status.success(),
        "missing --root must fail, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let text = combined(&out);
    let lower = text.to_ascii_lowercase();
    assert!(
        !lower.contains("escapes workspace"),
        "missing --root must not claim an escape: {text}"
    );
    assert!(
        lower.contains("does not exist")
            || lower.contains("no such")
            || lower.contains("not a directory")
            || lower.contains("root"),
        "missing --root must be a clear root error: {text}"
    );
}

#[test]
fn gc_missing_root_is_clear_error_not_registry() {
    let cwd = TempDir::new().expect("cwd");
    let out = workpen()
        .args(["gc", "--root", "../no-such-workpen-ws", "--max-age", "7d"])
        .current_dir(cwd.path())
        .output()
        .expect("spawn workpen");
    assert!(
        !out.status.success(),
        "missing --root must fail, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let text = combined(&out);
    let lower = text.to_ascii_lowercase();
    assert!(
        !lower.contains("registry unreadable"),
        "missing --root must not be a git registry error: {text}"
    );
    assert!(
        lower.contains("does not exist"),
        "missing --root must say workspace root does not exist: {text}"
    );
}

fn home_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
    let home = std::fs::canonicalize(&home).ok()?;
    home.is_dir().then_some(home)
}

/// `--read $HOME` is a policy refusal. The message must name a read
/// dir. Calling it an extra write dir sends the user to the wrong flag.
#[test]
fn run_read_home_names_read_dir_and_exits_3() {
    let Some(home) = home_dir() else {
        return;
    };
    let ws = TempDir::new().expect("workspace");
    std::fs::write(ws.path().join("readme.md"), "ok\n").expect("readme");
    let out = workpen()
        .args(["run", "--root"])
        .arg(ws.path())
        .arg("--read")
        .arg(&home)
        .args(["--", "/bin/true"])
        .output()
        .expect("spawn");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(3),
        "--read HOME is a policy refusal, stderr={err}"
    );
    assert!(
        err.contains("extra read dir"),
        "--read HOME must name a read dir: {err}"
    );
    assert!(
        !err.contains("extra write dir"),
        "--read HOME must not say write: {err}"
    );
}

/// `--write $HOME` stays a write-dir refusal.
#[test]
fn run_write_home_still_names_write_dir() {
    let Some(home) = home_dir() else {
        return;
    };
    let ws = TempDir::new().expect("workspace");
    std::fs::write(ws.path().join("readme.md"), "ok\n").expect("readme");
    let out = workpen()
        .args(["run", "--root"])
        .arg(ws.path())
        .arg("--write")
        .arg(&home)
        .args(["--", "/bin/true"])
        .output()
        .expect("spawn");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(3), "stderr={err}");
    assert!(
        err.contains("extra write dir"),
        "--write HOME must name a write dir: {err}"
    );
}

/// Explicit `/` is the same class as `$HOME`: name the flag, not kernel wrap.
#[cfg(unix)]
#[test]
fn run_read_slash_names_read_dir_and_exits_3() {
    let ws = TempDir::new().expect("workspace");
    std::fs::write(ws.path().join("readme.md"), "ok\n").expect("readme");
    let out = workpen()
        .args(["run", "--root"])
        .arg(ws.path())
        .args(["--read", "/", "--", "/usr/bin/true"])
        .output()
        .expect("spawn");
    let err = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(3),
        "--read / is a policy refusal, stdout={stdout} stderr={err}"
    );
    assert!(
        err.contains("extra read dir"),
        "--read / must name a read dir: {err}"
    );
    assert!(
        !err.contains("extra write dir"),
        "--read / must not say write: {err}"
    );
    assert!(
        !err.contains("kernel wrap"),
        "--read / must not look like a kernel wrap: {err}"
    );
}

#[cfg(unix)]
#[test]
fn run_write_slash_names_write_dir_and_exits_3() {
    let ws = TempDir::new().expect("workspace");
    std::fs::write(ws.path().join("readme.md"), "ok\n").expect("readme");
    let out = workpen()
        .args(["run", "--root"])
        .arg(ws.path())
        .args(["--write", "/", "--", "/usr/bin/true"])
        .output()
        .expect("spawn");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(3), "stderr={err}");
    assert!(
        err.contains("extra write dir"),
        "--write / must name a write dir: {err}"
    );
    assert!(
        !err.contains("kernel wrap"),
        "--write / must not look like a kernel wrap: {err}"
    );
}

#[cfg(unix)]
#[test]
fn run_root_slash_names_workspace_root_and_exits_3() {
    let out = workpen()
        .args(["run", "--root", "/", "--", "/usr/bin/true"])
        .output()
        .expect("spawn");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(3), "stderr={err}");
    assert!(
        err.contains("workspace root"),
        "--root / must name workspace root: {err}"
    );
    assert!(
        !err.contains("kernel wrap"),
        "--root / must not look like a kernel wrap: {err}"
    );
}

#[cfg(unix)]
#[test]
fn why_root_slash_is_a_denial() {
    let out = workpen()
        .args(["why", "--root", "/", "/etc/passwd"])
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "why --root / must deny, stdout={stdout} stderr={stderr}"
    );
    let text = format!("{stdout}{stderr}");
    assert!(
        text.contains("filesystem root") || text.contains("workspace root"),
        "why --root / must name the filesystem root: stdout={stdout} stderr={stderr}"
    );
    assert!(
        !stdout.contains("allowed"),
        "why --root / must not allow /etc/passwd: {stdout}"
    );
}

/// A `--read` symlink to `/` is the same policy refusal as `--read /`,
/// not a usage error, and it is not a write root.
#[cfg(unix)]
#[test]
fn run_read_symlink_to_root_exits_3() {
    let ws = TempDir::new().expect("workspace");
    std::fs::write(ws.path().join("readme.md"), "ok\n").expect("readme");
    let link = ws.path().join("rootlink");
    std::os::unix::fs::symlink("/", &link).expect("symlink");
    let out = workpen()
        .args(["run", "--root"])
        .arg(ws.path())
        .arg("--read")
        .arg(&link)
        .args(["--", "/bin/true"])
        .output()
        .expect("spawn");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(3),
        "--read symlink to / is a policy refusal, stderr={err}"
    );
    assert!(
        err.contains("extra read dir"),
        "--read symlink must name a read dir: {err}"
    );
    assert!(
        err.to_ascii_lowercase().contains("escaped"),
        "--read symlink must say it escaped: {err}"
    );
}

/// `why --extra-root` of `/` or `$HOME` is a denial (exit 1), not usage.
#[cfg(unix)]
#[test]
fn why_extra_root_symlink_to_root_exits_1() {
    let ws = TempDir::new().expect("workspace");
    std::fs::write(ws.path().join("readme.md"), "ok\n").expect("readme");
    let link = ws.path().join("rootlink");
    std::os::unix::fs::symlink("/", &link).expect("symlink");
    let out = workpen()
        .args(["why", "--root"])
        .arg(ws.path())
        .arg("--extra-root")
        .arg(&link)
        .arg("readme.md")
        .output()
        .expect("spawn");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "why extra-root symlink to / is a denial, stderr={err}"
    );
    assert!(
        err.contains("extra write dir"),
        "why extra-root is a write root: {err}"
    );
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("allowed"),
        "why must not allow the path"
    );
}
