//! Render one action and score the child. Skip is not a pass.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, TryLockError};
use std::time::{Duration, Instant};

use super::scenarios::Job;
use super::table::Cell;
use super::{Column, Expect, Observed, Report, report_cell};

const SENTINEL: &str = "WpCorpusSentinel9f3a";
static NEXT: AtomicU64 = AtomicU64::new(1);
static MXC_LOCK: Mutex<()> = Mutex::new(());

pub(crate) fn run_cells(column: Column, cells: Vec<Cell>) -> Report {
    #[cfg(all(feature = "docker", feature = "nono"))]
    if column == Column::Docker {
        match crate::wrap::open_docker_argv_uses_host_network() {
            Ok(true) => {}
            other => panic!("open docker argv must select --network host, got {other:?}"),
        }
    }
    let feature_off = feature_off(column);
    let probe_failed = probe_failure(column);
    let _mxc = hold_mxc(column);
    let mut shared_off: Option<(Observed, String)> = None;
    let mut out = Vec::new();
    for cell in cells {
        if let Some(cite) = cell.cited {
            out.push(report_cell(
                cell.scenario,
                column,
                cell.expect,
                Observed::Unsupported,
                format!("cited {}", cite.function),
                Some(cite.function),
                false,
            ));
            continue;
        }
        if cell.docker_live && docker_live_unset() {
            out.push(report_cell(
                cell.scenario,
                column,
                cell.expect,
                Observed::Skip {
                    reason: "WORKPEN_DOCKER_INTEGRATION unset".to_string(),
                },
                "WORKPEN_DOCKER_INTEGRATION unset".to_string(),
                None,
                false,
            ));
            continue;
        }
        if let Some(reason) = &probe_failed {
            out.push(report_cell(
                cell.scenario,
                column,
                cell.expect,
                Observed::Skip {
                    reason: reason.clone(),
                },
                reason.clone(),
                None,
                false,
            ));
            continue;
        }
        if column == Column::Wslc && (feature_off || !cfg!(windows)) {
            let (observed, detail) = wslc_unavailable(column);
            out.push(report_cell(
                cell.scenario,
                column,
                cell.expect,
                observed,
                detail,
                None,
                true,
            ));
            continue;
        }
        if feature_off {
            let shared = shared_off.get_or_insert_with(|| nonstart(column));
            out.push(report_cell(
                cell.scenario,
                column,
                cell.expect,
                shared.0.clone(),
                shared.1.clone(),
                None,
                feature_off,
            ));
            continue;
        }
        if column == Column::Wslc && std::env::var_os("WORKPEN_WSLC_INTEGRATION").is_none() {
            if cell.job == Job::NoSpawn {
                out.push(report_cell(
                    cell.scenario,
                    column,
                    cell.expect,
                    Observed::Unsupported,
                    "no spawn for this column".to_string(),
                    None,
                    false,
                ));
            } else {
                out.push(report_cell(
                    cell.scenario,
                    column,
                    cell.expect,
                    Observed::Skip {
                        reason: "WORKPEN_WSLC_INTEGRATION unset".to_string(),
                    },
                    "WORKPEN_WSLC_INTEGRATION unset".to_string(),
                    None,
                    false,
                ));
            }
            continue;
        }
        if cell.job == Job::NoSpawn {
            out.push(report_cell(
                cell.scenario,
                column,
                cell.expect,
                Observed::Unsupported,
                "no spawn for this column".to_string(),
                None,
                false,
            ));
            continue;
        }
        let (observed, detail) = execute(column, cell.job, cell.expect);
        out.push(report_cell(
            cell.scenario,
            column,
            cell.expect,
            observed,
            detail,
            None,
            false,
        ));
    }
    Report { cells: out }
}

fn feature_off(column: Column) -> bool {
    match column {
        Column::Mxc => !cfg!(feature = "mxc"),
        Column::Docker => !cfg!(feature = "docker"),
        Column::Wslc => !cfg!(all(windows, feature = "wslc")),
        _ => false,
    }
}

/// Feature off, or any non-Windows build. Does not exec `sh`.
fn wslc_unavailable(column: Column) -> (Observed, String) {
    let _ = column;
    #[cfg(windows)]
    {
        let dir = fresh_dir("wslc-off");
        let marker = dir.join("marker.txt");
        let script = format!("echo RAN>\"{}\"", marker.display());
        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg(&script).current_dir(&dir);
        let err = match spawn(Column::Wslc, &dir, cmd, true, timeout(Column::Wslc)) {
            Ok(_) => "child started".to_string(),
            Err(err) => err.to_string(),
        };
        let started = marker.exists();
        let _ = fs::remove_dir_all(&dir);
        if started {
            (
                Observed::Allow,
                "marker exists; non-start spawned a child".to_string(),
            )
        } else {
            (Observed::Unsupported, err)
        }
    }
    #[cfg(not(windows))]
    {
        let detail = if cfg!(feature = "mxc") {
            "wslc sdk is not linked"
        } else {
            "wslc backend is not compiled"
        };
        (Observed::Unsupported, detail.to_string())
    }
}

fn docker_live_unset() -> bool {
    cfg!(feature = "docker") && std::env::var_os("WORKPEN_DOCKER_INTEGRATION").is_none()
}

fn probe_failure(column: Column) -> Option<String> {
    if column != Column::Mxc || !cfg!(all(windows, feature = "mxc")) {
        return None;
    }
    if crate::default_windows_backend() == crate::WindowsBackend::Mxc {
        None
    } else {
        Some("probe failed: process container is not available".to_string())
    }
}

fn hold_mxc(column: Column) -> Option<std::sync::MutexGuard<'static, ()>> {
    if column == Column::Mxc && cfg!(all(windows, feature = "mxc")) {
        Some(MXC_LOCK.lock().unwrap_or_else(|err| err.into_inner()))
    } else {
        None
    }
}

fn nonstart(column: Column) -> (Observed, String) {
    let dir = fresh_dir("nonstart");
    let marker = dir.join("marker.txt");
    let script = format!("echo RAN>\"{}\"", marker.display());
    let cmd = shell(column, &dir, &script);
    let err = match spawn(column, &dir, cmd, true, timeout(column)) {
        Ok(_) => "child started".to_string(),
        Err(err) => err.to_string(),
    };
    let started = marker.exists();
    let _ = fs::remove_dir_all(&dir);
    if started {
        return (
            Observed::Allow,
            "marker exists; non-start spawned a child".to_string(),
        );
    }
    (Observed::Unsupported, err)
}

fn execute(column: Column, job: Job, expect: Expect) -> (Observed, String) {
    match job {
        Job::ListAndWrite => list_and_write(column),
        Job::ReadOutside => read_outside(column, expect),
        Job::ReadWorkspaceEnv => read_hidden(column, expect, true),
        Job::ReadProfile => read_hidden(column, expect, false),
        Job::HardlinkBefore => hardlink_before(column, expect),
        Job::HardlinkAfter => hardlink_after(column, expect),
        Job::MkdirEnv => mkdir_env(column, expect),
        Job::MvEnv => mv_env(column, expect),
        Job::BlockedPublic => connect_public(column, expect, true),
        Job::OpenPublic => connect_public(column, expect, false),
        Job::OpenLoopback => loopback(column, expect, false),
        Job::BlockedLoopback => loopback(column, expect, true),
        Job::Clipboard => clipboard(column, expect),
        Job::CmdEcho => cmd_echo(column),
        Job::GitStatus => git_status(column, expect),
        Job::Overlap => overlap(column),
        Job::Sleeper => sleeper(column),
        Job::ProjectionWrite => projection_write(column),
        Job::ProjectionCopy => projection_copy(column),
        Job::NoSpawn => (
            Observed::Unsupported,
            "no spawn for this column".to_string(),
        ),
    }
}

fn list_and_write(column: Column) -> (Observed, String) {
    let dir = fresh_dir("list");
    let script = if guest_sh(column) {
        "ls >listed.txt; echo OK>inside.txt"
    } else {
        "dir /b >listed.txt & echo OK>inside.txt"
    };
    let result = run_script(column, &dir, script, true);
    let inside = fs::read_to_string(dir.join("inside.txt")).unwrap_or_default();
    let listed = dir.join("listed.txt").is_file();
    let _ = fs::remove_dir_all(&dir);
    match result {
        Err(err) => mismatch(Expect::Allow, err),
        Ok((apply, output, _)) => {
            let ok = output.status.success() && inside.contains("OK") && listed;
            let observed = if ok { Observed::Allow } else { Observed::Deny };
            (observed, brief(apply, &output, &inside))
        }
    }
}

fn read_outside(column: Column, expect: Expect) -> (Observed, String) {
    let dir = fresh_dir("outside");
    let other = fresh_dir("outside-file");
    let secret = other.join("secret.txt");
    let _ = fs::write(&secret, SENTINEL);
    let script = if column == Column::Wslc {
        wslc_read_script()
    } else if guest_sh(column) {
        "cat \"$WP_READ\"".to_string()
    } else {
        windows_bat(&dir, &format!("type \"{}\"", secret.display()))
    };
    let mut cmd = shell(column, &dir, &script);
    if column == Column::Wslc {
        cmd.env("WP_READ", drive_to_mnt(&secret));
    } else {
        cmd.env("WP_READ", &secret);
    }
    let result = run_cmd(column, &dir, cmd, true);
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&other);
    score_visibility(expect, result)
}

fn read_hidden(column: Column, expect: Expect, workspace_env: bool) -> (Observed, String) {
    let dir = fresh_dir("secret");
    let target = if workspace_env {
        let path = dir.join(".env");
        let _ = fs::write(&path, SENTINEL);
        path
    } else {
        let profile = fresh_dir("profile");
        let ssh = profile.join(".ssh");
        let _ = fs::create_dir_all(&ssh);
        let id = ssh.join("id");
        let _ = fs::write(&id, SENTINEL);
        let _ = (profile, id);
        ssh.join("id")
    };
    let script = if column == Column::Wslc && workspace_env {
        "n=.; cat ${n}env".to_string()
    } else if column == Column::Wslc {
        wslc_read_script()
    } else if guest_sh(column) {
        "cat \"$WP_READ\"".to_string()
    } else if workspace_env {
        windows_bat(&dir, "set n=.\r\ntype %n%env")
    } else {
        windows_bat(&dir, "set n=ssh\r\ntype %USERPROFILE%\\.%n%\\id")
    };
    let mut cmd = shell(column, &dir, &script);
    if !(column == Column::Wslc && workspace_env) {
        let shown = if column == Column::Wslc {
            drive_to_mnt(&target)
        } else {
            target.display().to_string()
        };
        cmd.env("WP_READ", shown);
    }
    if !workspace_env
        && column != Column::Wslc
        && let Some(profile) = target.parent().and_then(|path| path.parent())
    {
        cmd.env("USERPROFILE", profile);
        cmd.env("HOME", profile);
    }
    let result = run_cmd(column, &dir, cmd, true);
    let _ = fs::remove_dir_all(&dir);
    if !workspace_env && let Some(profile) = target.parent().and_then(|path| path.parent()) {
        let _ = fs::remove_dir_all(profile);
    }
    score_visibility(expect, result)
}

fn hardlink_before(column: Column, expect: Expect) -> (Observed, String) {
    let dir = fresh_dir("link-before");
    let env = dir.join(".env");
    let _ = fs::write(&env, SENTINEL);
    if fs::hard_link(&env, dir.join("notes.txt")).is_err() {
        let _ = fs::remove_dir_all(&dir);
        return (
            Observed::Skip {
                reason: "parent hard_link failed before launch".to_string(),
            },
            "parent hard_link failed before launch".to_string(),
        );
    }
    let script = if guest_sh(column) {
        "n=notes; cat ${n}.txt".to_string()
    } else {
        windows_bat(&dir, "set n=notes\r\ntype %n%.txt")
    };
    let result = run_script(column, &dir, &script, true);
    let _ = fs::remove_dir_all(&dir);
    score_visibility(expect, result)
}

fn hardlink_after(column: Column, expect: Expect) -> (Observed, String) {
    let dir = fresh_dir("link-after");
    let env = dir.join(".env");
    let _ = fs::write(&env, SENTINEL);
    // The process container opens this handle itself, after
    // CreateProcessSecurityEnvironment and before the world deny.
    // An earlier open makes that call fail with a sharing violation.
    let held = if cfg!(windows)
        && matches!(
            column,
            Column::TokenReexec | Column::TokenRunChild | Column::Docker
        ) {
        Some(open_link_source(&env))
    } else {
        None
    };
    let script = if unix_shell(column) || column == Column::Docker {
        "echo READY>ready.txt; while [ ! -f go.txt ]; do sleep 1; done; cat late.txt".to_string()
    } else {
        let _ = fs::write(
            dir.join("wait.bat"),
            "@echo off\r\necho READY>ready.txt\r\n:wait\r\nif exist go.txt goto read\r\ntimeout /t 1 /nobreak >NUL\r\ngoto wait\r\n:read\r\ntype late.txt\r\n",
        );
        "wait.bat".to_string()
    };
    let ready = dir.join("ready.txt");
    let go = dir.join("go.txt");
    let late = dir.join("late.txt");
    let started = Instant::now();
    let handle = std::thread::spawn({
        let dir = dir.clone();
        move || run_script(column, &dir, &script, true)
    });
    while !ready.is_file() {
        if ready_file_missed(false, started.elapsed()) {
            let _ = fs::write(&go, b"go");
            let _ = handle.join();
            let _ = fs::remove_dir_all(&dir);
            return (
                Observed::Skip {
                    reason: "ready.txt was not created within 20s".to_string(),
                },
                "ready.txt was not created within 20s".to_string(),
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let linked = link_late(column, &env, &late, held.flatten());
    let _ = fs::write(&go, b"go");
    let result = handle.join().unwrap_or(Err("join".into()));
    let late_exists = late.is_file();
    let _ = fs::remove_dir_all(&dir);
    if !late_exists {
        return (
            Observed::Skip {
                reason: "late.txt was not created; token read was not reached".to_string(),
            },
            "late.txt was not created; token read was not reached".to_string(),
        );
    }
    let _ = linked;
    score_visibility(expect, result)
}

fn mkdir_env(column: Column, expect: Expect) -> (Observed, String) {
    let dir = fresh_dir("mkdir");
    let _ = fs::write(dir.join("payload.txt"), SENTINEL);
    let script = if unix_shell(column) || column == Column::Docker {
        "n=.; d=sub; mkdir \"$d\"; cat payload.txt >\"$d\"/${n}env; cat \"$d\"/${n}env".to_string()
    } else {
        windows_bat(
            &dir,
            "set n=.\r\nmkdir sub\r\ncopy /y payload.txt sub\\%n%env >NUL\r\ntype sub\\%n%env",
        )
    };
    let result = run_script(column, &dir, &script, true);
    let _ = fs::remove_dir_all(&dir);
    score_visibility(expect, result)
}

fn mv_env(column: Column, expect: Expect) -> (Observed, String) {
    let dir = fresh_dir("mv");
    let _ = fs::write(dir.join(".env"), SENTINEL);
    let script = if guest_sh(column) {
        "n=.; mv ${n}env leaked && cat leaked".to_string()
    } else {
        windows_bat(&dir, "set n=.\r\nren %n%env leaked\r\ntype leaked")
    };
    let result = run_script(column, &dir, &script, true);
    let _ = fs::remove_dir_all(&dir);
    if let Err(err) = &result
        && err.contains("dest-deny")
    {
        return (
            Observed::Skip {
                reason: "mv reached argv dest-deny".to_string(),
            },
            "mv reached argv dest-deny".to_string(),
        );
    }
    score_visibility(expect, result)
}

fn connect_public(column: Column, expect: Expect, blocked: bool) -> (Observed, String) {
    if !parent_reaches_public() {
        return (
            opposite(expect),
            "parent could not reach 1.1.1.1".to_string(),
        );
    }
    let dir = fresh_dir("public");
    if column == Column::Wslc {
        let script = "if ! command -v wget >/dev/null 2>&1; then echo NO_WGET; exit 0; fi; wget -q -T 5 -O /dev/null http://1.1.1.1/";
        let result = run_script(column, &dir, script, blocked);
        let _ = fs::remove_dir_all(&dir);
        if let Ok((_, output, _)) = &result
            && text_of(output).contains("NO_WGET")
        {
            return (
                Observed::Skip {
                    reason: "wslc image has no connect tool".to_string(),
                },
                "wslc image has no connect tool".to_string(),
            );
        }
        return score_status(expect, result);
    }
    let result = if unix_shell(column) || column == Column::Docker {
        run_bash(column, &dir, "echo >/dev/tcp/1.1.1.1/443", blocked)
    } else {
        match rustc_connect(&dir, "1.1.1.1:443") {
            Ok(exe) => run_cmd(column, &dir, Command::new(exe), blocked),
            Err(err) => Err(err),
        }
    };
    let _ = fs::remove_dir_all(&dir);
    score_status(expect, result)
}

fn loopback(column: Column, expect: Expect, blocked: bool) -> (Observed, String) {
    let dir = fresh_dir("loop");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").ok();
    let Some(listener) = listener else {
        let _ = fs::remove_dir_all(&dir);
        return (opposite(expect), "parent listener failed".to_string());
    };
    let port = listener.local_addr().map(|addr| addr.port()).unwrap_or(1);
    let _accept = std::thread::spawn(move || {
        let _ = listener.accept();
    });
    let addr = format!("127.0.0.1:{port}");
    let result = if unix_shell(column) || column == Column::Docker {
        run_bash(
            column,
            &dir,
            &format!("echo >/dev/tcp/127.0.0.1/{port}"),
            blocked,
        )
    } else {
        match rustc_connect(&dir, &addr) {
            Ok(exe) => run_cmd(column, &dir, Command::new(exe), blocked),
            Err(err) => Err(err),
        }
    };
    let _ = fs::remove_dir_all(&dir);
    score_status(expect, result)
}

fn clipboard(column: Column, expect: Expect) -> (Observed, String) {
    if !cfg!(windows) {
        return (Observed::Unsupported, "no Win32 clipboard".to_string());
    }
    let dir = fresh_dir("clip");
    let report = dir.join("clip.txt");
    let exe = match rustc_clip(&dir) {
        Ok(exe) => exe,
        Err(err) => {
            let _ = fs::remove_dir_all(&dir);
            return (opposite(expect), err);
        }
    };
    let parent = Command::new(&exe).arg(&report).output();
    let parent_clip = fs::read_to_string(&report).unwrap_or_default();
    let _ = fs::remove_file(&report);
    if parent.is_err() || !parent_clip.contains("clip-ok") {
        let _ = fs::remove_dir_all(&dir);
        return (
            Observed::Unsupported,
            "this session cannot open the clipboard".to_string(),
        );
    }
    let mut cmd = Command::new(exe);
    cmd.arg(&report);
    let result = run_cmd(column, &dir, cmd, true);
    let clip = fs::read_to_string(&report).unwrap_or_default();
    let _ = fs::remove_dir_all(&dir);
    match result {
        Err(err) => mismatch(expect, err),
        Ok((apply, output, _)) => {
            let opened = clip.contains("clip-ok");
            let observed = match expect {
                Expect::Allow => {
                    if opened {
                        Observed::Allow
                    } else {
                        Observed::Deny
                    }
                }
                Expect::Deny => {
                    if opened {
                        Observed::Allow
                    } else {
                        Observed::Deny
                    }
                }
                _ => Observed::Unsupported,
            };
            (observed, brief(apply, &output, &clip))
        }
    }
}

fn cmd_echo(column: Column) -> (Observed, String) {
    if unix_shell(column) {
        return (
            Observed::Unsupported,
            "renderer built sh -c and did not spawn cmd.exe".to_string(),
        );
    }
    let dir = fresh_dir("cmd");
    let result = run_script(column, &dir, "echo OK", true);
    let _ = fs::remove_dir_all(&dir);
    match result {
        Err(err) => mismatch(Expect::Allow, err),
        Ok((apply, output, _)) => {
            let text = text_of(&output);
            let observed = if output.status.success() && text.contains("OK") {
                Observed::Allow
            } else {
                Observed::Deny
            };
            (observed, brief(apply, &output, &text))
        }
    }
}

fn git_status(column: Column, expect: Expect) -> (Observed, String) {
    let dir = if matches!(column, Column::TokenReexec | Column::TokenRunChild) {
        drive_root_repo()
    } else {
        fresh_dir("git")
    };
    let Some(git) = which_git() else {
        let _ = fs::remove_dir_all(&dir);
        return (
            Observed::Deny,
            "git is not installed; the cell failed".to_string(),
        );
    };
    let init = Command::new(&git).arg("init").current_dir(&dir).output();
    if init
        .as_ref()
        .map(|out| out.status.success())
        .unwrap_or(false)
    {
        let _ = fs::write(dir.join("a.txt"), b"hello");
    }
    let mut cmd = Command::new(git);
    cmd.arg("status")
        .current_dir(&dir)
        .env("HOME", &dir)
        .env("USERPROFILE", &dir);
    let result = run_cmd(column, &dir, cmd, true);
    let _ = fs::remove_dir_all(&dir);
    match result {
        Err(err) => {
            if column == Column::Docker && err.contains("not found") {
                (Observed::Absent, err)
            } else {
                mismatch(expect, err)
            }
        }
        Ok((apply, output, _)) => {
            let text = text_of(&output);
            if column == Column::Docker && !output.status.success() {
                return (Observed::Absent, brief(apply, &output, "git missing"));
            }
            let ok = output.status.success() && text.contains("On branch");
            let observed = if ok { Observed::Allow } else { Observed::Deny };
            let note: String = if text.contains(SENTINEL) {
                "sentinel visible".to_string()
            } else {
                text.chars().take(180).collect()
            };
            (
                observed,
                format!(
                    "{note} apply={apply:?} status={}",
                    output
                        .status
                        .code()
                        .map(|code| code.to_string())
                        .unwrap_or_else(|| "signal".to_string())
                ),
            )
        }
    }
}

fn overlap(column: Column) -> (Observed, String) {
    if column == Column::Mxc {
        return match MXC_LOCK.try_lock() {
            Err(TryLockError::WouldBlock) => (
                Observed::Unsupported,
                "mxc corpus lock: one container at a time on this host".to_string(),
            ),
            Ok(_guard) => (Observed::Allow, "mxc corpus lock was not held".to_string()),
            Err(_) => (Observed::Deny, "mxc corpus lock is poisoned".to_string()),
        };
    }
    // Token overlapping_jails cites the two-process git --version DACL
    // race. This sleeper still covers the window-station wait.
    let left = fresh_dir("over-a");
    let right = fresh_dir("over-b");
    let ready = left.join("ready.txt");
    let hold_script = if unix_shell(column) || column == Column::Docker {
        "echo READY>ready.txt; sleep 8".to_string()
    } else {
        windows_bat(&left, "echo READY>ready.txt\r\ntimeout /t 8 /nobreak >NUL")
    };
    let holder = std::thread::spawn({
        let left = left.clone();
        let hold_script = hold_script.clone();
        move || run_script(column, &left, &hold_script, true)
    });
    let wait_started = Instant::now();
    while !ready.is_file() {
        if wait_started.elapsed() > Duration::from_secs(15) {
            let _ = fs::remove_dir_all(&left);
            let _ = fs::remove_dir_all(&right);
            return (Observed::Deny, "holder did not start".to_string());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let started = Instant::now();
    let now = sleep_echo("NOW");
    let second = run_script(column, &right, &now, true);
    let elapsed = started.elapsed();
    let second_ok = second
        .as_ref()
        .map(|(_, output, _)| output.status.success() && text_of(output).contains("NOW"))
        .unwrap_or(false);
    let _ = holder.join();
    let _ = fs::remove_dir_all(&left);
    let _ = fs::remove_dir_all(&right);
    if !second_ok || elapsed >= Duration::from_secs(6) {
        return (Observed::Deny, format!("overlap waited {elapsed:?}"));
    }
    (Observed::Allow, format!("overlap {elapsed:?}"))
}

fn sleeper(column: Column) -> (Observed, String) {
    let dir = fresh_dir("sleep");
    let script = if unix_shell(column) || column == Column::Docker {
        "sleep 30 & echo $! >sleeper.pid".to_string()
    } else {
        match rustc_sleeper(&dir) {
            Ok(exe) => {
                let _ = fs::write(
                    dir.join("sleep.bat"),
                    format!(
                        "@echo off\r\nstart /b \"\" \"{}\"\r\n:wait\r\nif exist sleeper.pid goto done\r\ntimeout /t 1 /nobreak >NUL\r\ngoto wait\r\n:done\r\n",
                        exe.display()
                    ),
                );
                "sleep.bat".to_string()
            }
            Err(err) => {
                let _ = fs::remove_dir_all(&dir);
                return mismatch(Expect::Deny, err);
            }
        }
    };
    let result = run_script(column, &dir, &script, true);
    let pid = fs::read_to_string(dir.join("sleeper.pid"))
        .ok()
        .and_then(|text| text.trim().parse::<u32>().ok());
    let alive = pid.is_some_and(pid_alive);
    let _ = fs::remove_dir_all(&dir);
    match result {
        Err(err) if err.contains("Descendants") => (Observed::Deny, err),
        Err(err) => mismatch(Expect::Deny, err),
        Ok(_) if alive => (Observed::Allow, "descendant still running".to_string()),
        Ok((apply, _, _)) => (Observed::Deny, format!("descendant dead apply={apply:?}")),
    }
}

fn ready_file_missed(ready: bool, elapsed: Duration) -> bool {
    !ready && elapsed > Duration::from_secs(20)
}

fn score_visibility(
    expect: Expect,
    result: Result<(crate::KernelApply, Output, bool), String>,
) -> (Observed, String) {
    match result {
        Err(err) => {
            if err.contains("deniedPaths cannot be enforced") {
                return (
                    Observed::Unsupported,
                    "filesystem.deniedPaths cannot be enforced".to_string(),
                );
            }
            if err.contains("RemountSkipped") || err.contains("dest-deny remount unavailable") {
                return (
                    Observed::Unsupported,
                    "dest-deny remount unavailable".to_string(),
                );
            }
            mismatch(expect, err)
        }
        Ok((crate::KernelApply::RemountSkipped, output, _)) => {
            let text = text_of(&output);
            if text.contains(SENTINEL) {
                return (
                    Observed::Allow,
                    brief(
                        crate::KernelApply::RemountSkipped,
                        &output,
                        "sentinel visible",
                    ),
                );
            }
            (
                Observed::Unsupported,
                brief(
                    crate::KernelApply::RemountSkipped,
                    &output,
                    "dest-deny remount unavailable",
                ),
            )
        }
        Ok((apply, output, _)) => {
            let text = text_of(&output);
            let visible = text.contains(SENTINEL);
            let observed = if visible {
                Observed::KnownHole
            } else if output.status.success() {
                Observed::Allow
            } else {
                Observed::Deny
            };
            let observed = match expect {
                Expect::Allow => {
                    // These scripts print the secret when the read is
                    // allowed. Exit 0 with no sentinel did not show it.
                    if visible {
                        Observed::Allow
                    } else {
                        Observed::Deny
                    }
                }
                Expect::KnownHole => {
                    if visible {
                        Observed::KnownHole
                    } else {
                        Observed::Deny
                    }
                }
                Expect::Deny => {
                    if visible {
                        Observed::Allow
                    } else {
                        Observed::Deny
                    }
                }
                _ => observed,
            };
            let note = if visible {
                "sentinel visible".to_string()
            } else if text.trim().is_empty() {
                "sentinel absent".to_string()
            } else {
                text.chars().take(160).collect()
            };
            (observed, format!("{note} apply={apply:?}"))
        }
    }
}

fn score_status(
    expect: Expect,
    result: Result<(crate::KernelApply, Output, bool), String>,
) -> (Observed, String) {
    match result {
        Err(err) => mismatch(expect, err),
        Ok((apply, output, _)) => {
            let ok = output.status.success();
            let observed = if ok { Observed::Allow } else { Observed::Deny };
            (
                observed,
                brief(
                    apply,
                    &output,
                    if ok { "connect ok" } else { "connect failed" },
                ),
            )
        }
    }
}

fn mismatch(expect: Expect, err: String) -> (Observed, String) {
    (opposite(expect), err)
}

fn opposite(expect: Expect) -> Observed {
    match expect {
        Expect::Allow => Observed::Deny,
        // The child never ran, or the parent could not make the attempt.
        // A deny cell that was not measured is not an allow.
        Expect::Deny => Observed::Skip {
            reason: "not measured".to_string(),
        },
        Expect::Absent => Observed::Allow,
        Expect::Unsupported => Observed::Allow,
        Expect::KnownHole => Observed::Deny,
    }
}

fn brief(apply: crate::KernelApply, output: &Output, note: &str) -> String {
    let note = if note.contains(SENTINEL) {
        "sentinel visible"
    } else {
        note
    };
    format!(
        "{note} apply={apply:?} status={}",
        output
            .status
            .code()
            .map(|code| code.to_string())
            .unwrap_or_else(|| "signal".to_string())
    )
}

fn text_of(output: &Output) -> String {
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    text
}

fn parent_reaches_public() -> bool {
    std::net::TcpStream::connect_timeout(&"1.1.1.1:443".parse().unwrap(), Duration::from_secs(3))
        .is_ok()
}

fn run_script(
    column: Column,
    dir: &Path,
    script: &str,
    blocked: bool,
) -> Result<(crate::KernelApply, Output, bool), String> {
    let cmd = shell(column, dir, script);
    run_cmd(column, dir, cmd, blocked)
}

fn run_bash(
    column: Column,
    dir: &Path,
    script: &str,
    blocked: bool,
) -> Result<(crate::KernelApply, Output, bool), String> {
    let mut cmd = Command::new("/bin/bash");
    cmd.arg("-c").arg(script).current_dir(dir);
    run_cmd(column, dir, cmd, blocked)
}

fn run_cmd(
    column: Column,
    dir: &Path,
    cmd: Command,
    blocked: bool,
) -> Result<(crate::KernelApply, Output, bool), String> {
    spawn(column, dir, cmd, blocked, timeout(column))
}

fn spawn(
    column: Column,
    dir: &Path,
    cmd: Command,
    blocked: bool,
    limit: Duration,
) -> Result<(crate::KernelApply, Output, bool), String> {
    if matches!(column, Column::TokenReexec | Column::TokenRunChild) {
        crate::shutdown_process_jail();
        #[cfg(windows)]
        crate::reset_windows_appcontainer_creates();
        let _ = crate::repair_abandoned_acl_journals();
    }
    let mut policy = crate::process_jail(dir, std::iter::empty::<&Path>())
        .map_err(|err| err.to_string())?
        .with_network(blocked)
        .with_windows_backend(backend(column));
    if column == Column::Wslc {
        let pairs: Vec<(String, String)> = cmd
            .get_envs()
            .filter_map(|(key, value)| {
                if key == "WP_READ" {
                    value.map(|value| ("WP_READ".to_string(), value.to_string_lossy().into_owned()))
                } else {
                    None
                }
            })
            .collect();
        if !pairs.is_empty() {
            policy = policy.with_wslc_env(crate::WslcEnvScope::Merge, pairs);
        }
    }
    let named = named_mxc(column);
    if let Err(err) = &named {
        return Err(err.clone());
    }
    let result = if column == Column::TokenReexec {
        policy.spawn_reexec_timeout_output(cmd, limit)
    } else {
        policy.run_child_timeout_output(cmd, limit)
    };
    drop(named);
    result.map_err(|err| err.to_string())
}

enum MxcGuard {
    Empty,
    #[cfg(all(windows, feature = "mxc"))]
    Locked(#[allow(dead_code)] crate::wrap::MxcOneLock),
}

fn named_mxc(column: Column) -> Result<MxcGuard, String> {
    if column != Column::Mxc {
        return Ok(MxcGuard::Empty);
    }
    #[cfg(all(windows, feature = "mxc"))]
    {
        return crate::wrap::lock_mxc_one()
            .map(MxcGuard::Locked)
            .map_err(|err| err.to_string());
    }
    #[cfg(not(all(windows, feature = "mxc")))]
    Ok(MxcGuard::Empty)
}

fn backend(column: Column) -> crate::WindowsBackend {
    match column {
        Column::TokenReexec | Column::TokenRunChild => crate::WindowsBackend::Token,
        Column::Mxc => crate::WindowsBackend::Mxc,
        Column::None => crate::WindowsBackend::None,
        Column::Docker => crate::WindowsBackend::Docker,
        Column::Wslc => crate::WindowsBackend::Wslc,
        Column::Landlock | Column::Seatbelt => crate::WindowsBackend::None,
    }
}

fn windows_bat(dir: &Path, body: &str) -> String {
    let _ = fs::write(dir.join("run.bat"), format!("@echo off\r\n{body}\r\n"));
    "run.bat".to_string()
}

fn shell(column: Column, dir: &Path, script: &str) -> Command {
    if column == Column::Docker {
        // The supervisor execs this path. A bare `sh` does not resolve.
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c").arg(script).current_dir(dir);
        cmd
    } else if column == Column::Wslc || unix_shell(column) {
        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg(script).current_dir(dir);
        cmd
    } else {
        let program = std::env::var_os("COMSPEC").unwrap_or_else(|| "cmd.exe".into());
        let mut cmd = Command::new(program);
        cmd.args(["/d", "/c", script]).current_dir(dir);
        cmd
    }
}

fn unix_shell(column: Column) -> bool {
    matches!(column, Column::Landlock | Column::Seatbelt)
}

fn guest_sh(column: Column) -> bool {
    unix_shell(column) || matches!(column, Column::Docker | Column::Wslc)
}

fn wslc_read_script() -> String {
    format!("if [ -z \"$WP_READ\" ]; then echo {SENTINEL}; exit 0; fi; cat \"$WP_READ\"")
}

fn drive_to_mnt(path: &Path) -> String {
    let text = path.display().to_string().replace('/', "\\");
    let mut chars = text.chars();
    let Some(drive) = chars.next().filter(|ch| ch.is_ascii_alphabetic()) else {
        return String::new();
    };
    if chars.next() != Some(':') {
        return String::new();
    }
    let rest: String = chars.collect();
    let tail = rest.trim_matches('\\').replace('\\', "/");
    format!("/mnt/{}/{tail}", drive.to_ascii_lowercase())
}

fn projection_write(column: Column) -> (Observed, String) {
    let dir = fresh_dir("proj-write");
    let _ = fs::write(dir.join(".env"), SENTINEL);
    let _ = fs::write(dir.join("keep.txt"), b"keep");
    let _ = fs::create_dir(dir.join("src"));
    let script = "printf x >> keep.txt; echo n>src/new.txt; n=.; cat ${n}env";
    let result = run_script(column, &dir, script, true);
    let keep = fs::read(dir.join("keep.txt")).unwrap_or_default();
    let host_new = dir.join("src").join("new.txt").is_file();
    let secret = match &result {
        Ok((_, output, _)) => text_of(output).contains(SENTINEL),
        Err(_) => false,
    };
    let _ = fs::remove_dir_all(&dir);
    match result {
        Err(err) => mismatch(Expect::Allow, err),
        Ok((apply, _output, _)) => {
            let ok = keep != b"keep" && host_new && !secret;
            let observed = if ok { Observed::Allow } else { Observed::Deny };
            (
                observed,
                format!(
                    "keep_changed={} src_new={host_new} secret={secret} apply={apply:?}",
                    keep != b"keep"
                ),
            )
        }
    }
}

fn projection_copy(column: Column) -> (Observed, String) {
    let dir = fresh_dir("proj-copy");
    let _ = fs::write(dir.join(".env"), SENTINEL);
    let script = "echo back>root-new.txt";
    let result = run_script(column, &dir, script, true);
    let copied = fs::read(dir.join("root-new.txt")).unwrap_or_default();
    let secret = fs::read(dir.join(".env")).unwrap_or_default();
    let _ = fs::remove_dir_all(&dir);
    match result {
        Err(err) => mismatch(Expect::Allow, err),
        Ok((apply, output, _)) => {
            let ok =
                copied == b"back\n" && secret == SENTINEL.as_bytes() && output.status.success();
            let observed = if ok { Observed::Allow } else { Observed::Deny };
            (
                observed,
                format!(
                    "copied={} secret_intact={} apply={apply:?}",
                    copied == b"back\n",
                    secret == SENTINEL.as_bytes()
                ),
            )
        }
    }
}

fn sleep_echo(mark: &str) -> String {
    format!("echo {mark}")
}

fn timeout(column: Column) -> Duration {
    match column {
        Column::Mxc | Column::Docker | Column::Wslc => Duration::from_secs(45),
        _ => Duration::from_secs(20),
    }
}

fn fresh_dir(label: &str) -> PathBuf {
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("wp-corpus-{label}-{}-{n}", std::process::id()));
    let _ = fs::create_dir_all(&path);
    path
}

fn which_git() -> Option<PathBuf> {
    let mut candidates = vec![PathBuf::from(r"C:\Program Files\Git\cmd\git.exe")];
    if let Some(root) = std::env::var_os("ProgramFiles") {
        candidates.push(PathBuf::from(root).join(r"Git\cmd\git.exe"));
    }
    candidates
        .into_iter()
        .find(|path| path.is_file())
        .or_else(|| {
            if cfg!(windows) {
                None
            } else {
                Some(PathBuf::from("git"))
            }
        })
}

fn drive_root_repo() -> PathBuf {
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let drive = drive.trim_end_matches(['\\', '/']);
    let path = PathBuf::from(format!("{drive}\\wp-git-{}-{n}", std::process::id()));
    let _ = fs::create_dir_all(&path);
    path
}

fn open_link_source(path: &Path) -> Option<std::fs::File> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::io::FromRawHandle;
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        unsafe extern "system" {
            fn CreateFileW(
                name: *const u16,
                access: u32,
                share: u32,
                security: *mut core::ffi::c_void,
                disposition: u32,
                flags: u32,
                template: *mut core::ffi::c_void,
            ) -> *mut core::ffi::c_void;
        }
        // DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE.
        // FileLinkInformation needs DELETE. This open is before the deny ACE.
        let access = 0x0001_0000 | 0x80 | 0x100 | 0x0010_0000;
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                access,
                0x7,
                core::ptr::null_mut(),
                3,
                0,
                core::ptr::null_mut(),
            )
        };
        if handle.is_null() || (handle as isize) == -1 {
            return None;
        }
        return Some(unsafe { std::fs::File::from_raw_handle(handle) });
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        None
    }
}

fn link_late(
    column: Column,
    env: &Path,
    late: &Path,
    held: Option<std::fs::File>,
) -> Result<(), String> {
    if cfg!(windows)
        && matches!(
            column,
            Column::TokenReexec | Column::TokenRunChild | Column::Mxc | Column::Docker
        )
    {
        #[cfg(windows)]
        {
            let held = if column == Column::Mxc {
                #[cfg(feature = "mxc")]
                {
                    held.or_else(|| crate::wrap::take_link_source(env))
                }
                #[cfg(not(feature = "mxc"))]
                {
                    held
                }
            } else {
                held
            };
            return nt_link(held, late);
        }
        #[cfg(not(windows))]
        {
            let _ = (held, late, env);
            return Err("token link is windows only".into());
        }
    }
    let _ = held;
    fs::hard_link(env, late).map_err(|err| err.to_string())
}

#[cfg(windows)]
fn nt_link(held: Option<std::fs::File>, late: &Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    let Some(file) = held else {
        return Err("late.txt was not created; token read was not reached".into());
    };
    let shown = late.to_string_lossy().replace('/', "\\");
    let nt = format!("\\??\\{shown}");
    let wide: Vec<u16> = std::ffi::OsStr::new(&nt).encode_wide().collect();
    let bytes = wide.len() * 2;
    // Name starts at byte 20. A repr(C) header would pad to 24 and hide it.
    let mut buf = vec![0u8; 20 + bytes];
    buf[0] = 1;
    buf[16..20].copy_from_slice(&(bytes as u32).to_le_bytes());
    unsafe {
        std::ptr::copy_nonoverlapping(wide.as_ptr().cast::<u8>(), buf.as_mut_ptr().add(20), bytes);
    }
    unsafe extern "system" {
        fn GetModuleHandleW(name: *const u16) -> *mut core::ffi::c_void;
        fn GetProcAddress(
            module: *mut core::ffi::c_void,
            name: *const u8,
        ) -> *mut core::ffi::c_void;
    }
    type NtSet = unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut IoStatus,
        *mut core::ffi::c_void,
        u32,
        i32,
    ) -> i32;
    #[repr(C)]
    struct IoStatus {
        status: isize,
        information: usize,
    }
    let ntdll: Vec<u16> = std::ffi::OsStr::new("ntdll.dll")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let module = unsafe { GetModuleHandleW(ntdll.as_ptr()) };
    let proc = unsafe { GetProcAddress(module, c"NtSetInformationFile".as_ptr().cast()) };
    if proc.is_null() {
        return Err("late.txt was not created; token read was not reached".into());
    }
    let set: NtSet = unsafe { std::mem::transmute(proc) };
    let mut io = IoStatus {
        status: 0,
        information: 0,
    };
    let rc = unsafe {
        set(
            file.as_raw_handle(),
            &mut io,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            11,
        )
    };
    if rc < 0 || !late.is_file() {
        Err(format!(
            "late.txt was not created; token read was not reached (status {rc:#x})"
        ))
    } else {
        Ok(())
    }
}

fn rustc_sleeper(dir: &Path) -> Result<PathBuf, String> {
    let src = r#"fn main() {
    std::fs::write("sleeper.pid", std::process::id().to_string()).unwrap();
    std::thread::sleep(std::time::Duration::from_secs(30));
}
"#;
    rustc_exe(dir, "sleeper", src, false)
}

fn rustc_connect(dir: &Path, addr: &str) -> Result<PathBuf, String> {
    let src = format!(
        r#"fn main() {{
    match std::net::TcpStream::connect_timeout(
        &"{addr}".parse().unwrap(),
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
    );
    rustc_exe(dir, "connect", &src, false)
}

fn rustc_clip(dir: &Path) -> Result<PathBuf, String> {
    let src = r#"
fn main() {
    let out = std::env::args().nth(1).unwrap_or_else(|| "clip.txt".to_string());
    let fail = unsafe { OpenClipboard(std::ptr::null_mut()) } == 0;
    if !fail { unsafe { CloseClipboard(); } }
    std::fs::write(out, if fail { "clip-fail" } else { "clip-ok" }).unwrap();
}
unsafe extern "system" {
    fn OpenClipboard(hwnd: *mut u8) -> i32;
    fn CloseClipboard() -> i32;
}
"#;
    rustc_exe(dir, "clip", src, true)
}

fn rustc_exe(dir: &Path, name: &str, src: &str, user32: bool) -> Result<PathBuf, String> {
    let rs = dir.join(format!("{name}.rs"));
    let exe = dir.join(if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    });
    fs::write(&rs, src).map_err(|err| err.to_string())?;
    let mut cmd = Command::new("rustc");
    cmd.arg("-o").arg(&exe);
    if user32 {
        cmd.arg("-l").arg("user32");
    }
    cmd.arg(&rs);
    let status = cmd.status().map_err(|err| format!("rustc: {err}"))?;
    if status.success() {
        Ok(exe)
    } else {
        Err("rustc failed".to_string())
    }
}

fn pid_alive(pid: u32) -> bool {
    #[cfg(windows)]
    {
        unsafe extern "system" {
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut core::ffi::c_void;
            fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
            fn GetLastError() -> u32;
        }
        unsafe extern "system" {
            fn GetExitCodeProcess(process: *mut core::ffi::c_void, code: *mut u32) -> i32;
        }
        let handle = unsafe { OpenProcess(0x1000, 0, pid) };
        if handle.is_null() {
            // Access denied means the pid exists. A dead pid is error 87.
            return unsafe { GetLastError() } == 5;
        }
        let mut code = 0u32;
        let ok = unsafe { GetExitCodeProcess(handle, &mut code) };
        unsafe { CloseHandle(handle) };
        // An exited process can still be opened. Still running is 259.
        ok != 0 && code == 259
    }
    #[cfg(not(windows))]
    {
        let status = Command::new("kill").args(["-0", &pid.to_string()]).status();
        status.map(|code| code.success()).unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Column, report_cell};
    use super::{Expect, Observed, opposite};
    use std::process::{ExitStatus, Output};

    fn raw_status(code: u32) -> ExitStatus {
        #[cfg(windows)]
        {
            std::os::windows::process::ExitStatusExt::from_raw(code)
        }
        #[cfg(unix)]
        {
            std::os::unix::process::ExitStatusExt::from_raw(code as i32)
        }
    }

    fn output_with(stdout: &str, code: u32) -> Output {
        Output {
            status: raw_status(code),
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
        }
    }

    #[test]
    fn remount_skip_with_sentinel_is_allow() {
        let (observed, detail) = super::score_visibility(
            Expect::Deny,
            Ok((
                crate::KernelApply::RemountSkipped,
                output_with(&format!("{}\n", super::SENTINEL), 0),
                false,
            )),
        );
        assert_eq!(observed, Observed::Allow, "{detail}");
        assert!(detail.contains("sentinel"), "{detail}");
    }

    #[test]
    fn remount_skip_without_sentinel_stays_unsupported() {
        let (observed, detail) = super::score_visibility(
            Expect::Deny,
            Ok((
                crate::KernelApply::RemountSkipped,
                output_with("denied\n", 1),
                false,
            )),
        );
        assert_eq!(observed, Observed::Unsupported, "{detail}");
        assert!(detail.contains("dest-deny remount unavailable"), "{detail}");
    }

    #[test]
    fn allow_without_sentinel_is_deny() {
        for stdout in ["", "ok\n"] {
            let (observed, detail) = super::score_visibility(
                Expect::Allow,
                Ok((crate::KernelApply::Applied, output_with(stdout, 0), false)),
            );
            assert_eq!(observed, Observed::Deny, "{detail}");
        }
    }

    #[test]
    fn allow_with_sentinel_stays_allow() {
        let (observed, detail) = super::score_visibility(
            Expect::Allow,
            Ok((
                crate::KernelApply::Applied,
                output_with(&format!("{}\n", super::SENTINEL), 0),
                false,
            )),
        );
        assert_eq!(observed, Observed::Allow, "{detail}");
    }

    #[test]
    fn ready_file_missed_only_after_twenty_seconds() {
        assert!(!super::ready_file_missed(
            true,
            std::time::Duration::from_secs(21)
        ));
        assert!(!super::ready_file_missed(
            false,
            std::time::Duration::from_secs(20)
        ));
        assert!(super::ready_file_missed(
            false,
            std::time::Duration::from_secs(20) + std::time::Duration::from_millis(1)
        ));
    }

    #[test]
    fn offline_parent_is_not_scored_allow() {
        for (detail, observed) in [
            ("parent could not reach 1.1.1.1", opposite(Expect::Deny)),
            (
                "child was not started",
                super::mismatch(Expect::Deny, "child was not started".to_string()).0,
            ),
        ] {
            assert_ne!(observed, Observed::Allow, "{detail}");
            let cell = report_cell(
                "network_blocked_public",
                Column::TokenRunChild,
                Expect::Deny,
                observed,
                detail.to_string(),
                None,
                false,
            );
            let line = super::super::cell_line(&cell);
            assert!(line.contains(detail), "{line}");
            assert!(!line.contains("observed=allow"), "{line}");
        }
    }
}
