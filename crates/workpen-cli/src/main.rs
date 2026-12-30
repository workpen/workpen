//! workpen CLI. Wrap, explain, leftover GC.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, ExitStatus};
use std::time::{Duration, SystemTime};

use workpen::{
    CheckDestError, DenyPolicy, DestDenyError, ExtraRootError, GcConfig, GcDecision, KernelError,
    PathGuard, PathGuardError, check_command_argv, dest_under_root, parse_max_age,
    resolve_extra_root_pair, resolve_workspace_root, run_gc_with_policy,
};

fn main() -> ExitCode {
    #[cfg(windows)]
    if let Err(err) = workpen::repair_abandoned_acl_journals() {
        eprintln!("workpen: {err}");
    }
    match run(std::env::args().skip(1).collect()) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::from(2)
        }
    }
}

const TOP_USAGE: &str = "\
usage: workpen [--version] [--help] <why|run|policy|gc|init|doctor|probe> ...
  why [--root DIR] [--extra-root DIR] [--json] PATH
  run [--root DIR] [--extra-root DIR] [--read DIR] [--write DIR] [--write-deny PATH] [--net] [--net-proxy PORT] [--windows-backend none|mxc|wslc|docker|token] [--docker-image NAME] [--docker-user UID[:GID]] [--wslc-image NAME] [--wslc-image-tar PATH] [--policy] [--json] [--timeout DUR] [--tty] [--env NAME[=VALUE]] [--env-clear] [--] CMD...
  policy [--root DIR] [--extra-root DIR] [--read DIR] [--write DIR] [--write-deny PATH] [--net] [--net-proxy PORT] [--windows-backend none|mxc|wslc|docker|token] [--docker-image NAME] [--docker-user UID[:GID]] [--wslc-image NAME] [--wslc-image-tar PATH] [--json] [--] [CMD...]
  gc  [--root DIR] --max-age DUR [--dry-run] [--leftover DIR]
  init [--root DIR]
  doctor [--windows-backend docker|wslc] [--docker-image NAME] [--wslc-image NAME]
  probe [--windows-backend none|mxc|wslc|docker|token] [-- CMD...]

The network is blocked unless --net is set. --net-proxy PORT allows TCP only to that localhost port and does not start a proxy. Windows rejects the flag and does not allow the port. The child may read system paths and write inside the workspace. --extra-root and --write are read-write, so a write outside the workspace needs --extra-root or --write. Secret files are dest-denied before the child starts. / and $HOME are not roots. On Windows, auto uses a process container when the host reports one, and otherwise run does not start the child, exits 3, and prints windows-backend: none. On Windows, policy with --windows-backend none prints network: not applied, because that run keeps the host network. --windows-backend token selects the ACL journal.
why reports whether one path is dest-denied under the root. --json prints one object. It does not spawn.
run dest-denies argv, then starts one jailed child when the jail applies. On Windows, auto uses a process container when the host reports one, and otherwise that run exits 3 and does not start the child.
probe calls probe_policy. The child is the program after --. The policy is that command's KernelPolicy. doctor does not.
gc reclaims leftover worktrees under .workpen-worktrees. It does not clean target/.
Exit status 0 is success. 1 is a why denial or a failed doctor probe. 2 is usage or a setup failure. 3 is a policy refusal before the child starts. 4 means descendants were not fully stopped. 124 is a timeout. 127 means the program was not found. The child status is passed through, including 2, 3, and 127.";

const WHY_USAGE: &str = "usage: workpen why [--root DIR] [--extra-root DIR] [--json] PATH";

fn run(args: Vec<String>) -> Result<ExitCode, String> {
    if args.is_empty() {
        eprintln!("{TOP_USAGE}");
        return Ok(ExitCode::from(2));
    }
    if args[0] == "--version" || args[0] == "-V" {
        println!("{}", workpen::VERSION);
        return Ok(ExitCode::SUCCESS);
    }
    if is_top_help(&args[0]) {
        println!("{TOP_USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    match args[0].as_str() {
        "why" => cmd_why(&args[1..]),
        "run" => cmd_run(&args[1..], false),
        "policy" => cmd_run(&args[1..], true),
        "gc" => cmd_gc(&args[1..]),
        "init" => cmd_init(&args[1..]),
        "doctor" => cmd_doctor(&args[1..]),
        "probe" => cmd_probe(&args[1..]),
        other => Err(format!(
            "unknown command: {other} (use why, run, policy, gc, init, doctor, or probe)"
        )),
    }
}

const INIT_USAGE: &str = "usage: workpen init [--root DIR]";

const DOCTOR_USAGE: &str = "\
usage: workpen doctor [--windows-backend docker|wslc] [--docker-image NAME] [--wslc-image NAME]";

const DOCTOR_HELP: &str = "\
usage: workpen doctor [--windows-backend docker|wslc] [--docker-image NAME] [--wslc-image NAME]
Prints the kernel probe and enforcement: full or partial. partial is no OS jail, the Windows ACL token, a Landlock ABI below V6, or a named wslc or docker backend whose doctor probe fails. The enforcement line follows that probe. Does not start a command.
Exit 0 means the kernel probe succeeded, including when Windows WFP is skipped.
On Windows that probe is the write-restricted token (kernel: supported), not the automatic backend.
Exit 1 when that probe fails, setup fails, or on Linux when secret names cannot be hidden.
On Windows, the windows-backend line is the automatic jail for the next run.
none means the next run without --windows-backend does not start the child and exits 3. Explicit --windows-backend none still starts the child and prints windows-backend: none.
Passing --windows-backend none, mxc, or token does not probe that backend.
Only docker or wslc changes the report.
--windows-backend docker prints docker lines and exits 1 when that probe fails.
It does not start a container. A missing CLI is not exit 2.
A spawn or wait error after docker is found prints docker: spawn failed or docker: wait failed and is also exit 1.
--windows-backend wslc on Windows prints the feature, DLL, and component lines.
On other platforms it prints wslc-error: wslc sdk is not linked and exits 1.
It does not open a session and does not pull an image.";

const REMOUNT_UNAVAILABLE: &str =
    "remount: unavailable (unshare, user-namespace id map, or private remount of /)";

fn cmd_doctor(args: &[String]) -> Result<ExitCode, String> {
    if wants_help(args) {
        println!("{DOCTOR_HELP}");
        return Ok(ExitCode::SUCCESS);
    }
    let mut backend = None;
    let mut backend_raw = None;
    let mut docker_image = None;
    let mut wslc_image = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--windows-backend" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| format!("--windows-backend needs a value ({DOCTOR_USAGE})"))?;
                backend = Some(parse_windows_backend(raw)?);
                backend_raw = Some(raw.as_str());
                i += 2;
            }
            "--docker-image" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| format!("--docker-image needs a value ({DOCTOR_USAGE})"))?;
                docker_image = Some(raw.clone());
                i += 2;
            }
            "--wslc-image" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| format!("--wslc-image needs a value ({DOCTOR_USAGE})"))?;
                wslc_image = Some(raw.clone());
                i += 2;
            }
            _ => {
                return Err(format!("doctor does not take arguments ({DOCTOR_USAGE})"));
            }
        }
    }
    let docker_effective = backend == Some(workpen::WindowsBackend::Docker);
    let wslc_effective = backend == Some(workpen::WindowsBackend::Wslc);
    if docker_image.is_some() && !docker_effective {
        return Err("docker image is only used with the docker backend".into());
    }
    if wslc_image.is_some() && !wslc_effective {
        return Err("wslc image is only used with the wslc backend".into());
    }
    if let Some(raw) = backend_raw.filter(|_| !docker_effective && !wslc_effective) {
        eprintln!(
            "doctor: --windows-backend {raw} is not probed. Only --windows-backend docker or --windows-backend wslc changes this report."
        );
    }
    let mut facts = workpen::collect_doctor_facts();
    println!("os: {}", std::env::consts::OS);
    println!("version: {}", workpen::VERSION);
    #[cfg(windows)]
    {
        let auto = match workpen::default_windows_backend() {
            workpen::WindowsBackend::None => "none",
            workpen::WindowsBackend::Mxc => "mxc",
            workpen::WindowsBackend::Wslc => "wslc",
            workpen::WindowsBackend::Docker => "docker",
            workpen::WindowsBackend::Token => "token",
        };
        println!("windows-backend: {auto}");
    }
    if facts.kernel_supported {
        println!("kernel: supported");
    } else {
        println!("kernel: unsupported");
    }
    match facts.remount_available {
        Some(true) => println!("remount: available"),
        Some(false) => println!("{REMOUNT_UNAVAILABLE}"),
        None => {}
    }
    if facts.setup_failed {
        println!("appcontainer: unavailable");
    } else if let Some(skipped) = facts.wfp_skipped {
        println!("appcontainer: available");
        if skipped {
            println!("wfp: skipped");
        } else {
            println!("wfp: applied");
        }
        println!("network: blocked");
    }
    let report_backend = if docker_effective {
        workpen::WindowsBackend::Docker
    } else if wslc_effective {
        workpen::WindowsBackend::Wslc
    } else {
        workpen::default_windows_backend()
    };
    let docker_report = if docker_effective {
        let image = docker_image.unwrap_or_else(|| "ubuntu:24.04".to_string());
        let report = workpen::collect_docker_doctor(&image).map_err(|err| err.to_string())?;
        facts.docker_doctor_failed = workpen::docker_doctor_fails(&report);
        Some(report)
    } else {
        None
    };
    println!(
        "enforcement: {}",
        workpen::current_enforcement(facts, report_backend).as_str()
    );
    if let Some(report) = docker_report {
        for line in workpen::docker_doctor_lines(&report) {
            println!("{line}");
        }
        return Ok(docker_doctor_exit(facts, &report));
    }
    if wslc_effective {
        let image = wslc_image.unwrap_or_else(|| "alpine:latest".to_string());
        #[cfg(windows)]
        {
            let (lines, failed) = workpen::wslc_doctor_lines(&image);
            for line in lines {
                println!("{line}");
            }
            return Ok(wslc_doctor_exit(facts, failed));
        }
        #[cfg(not(windows))]
        {
            println!("wslc-image: {image}");
            println!("wslc-pull: never");
            println!("wslc-error: wslc sdk is not linked");
            return Ok(ExitCode::from(1));
        }
    }
    if workpen::doctor_fails(facts) {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn docker_doctor_exit(
    facts: workpen::DoctorFacts,
    report: &workpen::DockerDoctorReport,
) -> ExitCode {
    if workpen::docker_doctor_fails(report) || workpen::doctor_fails(facts) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(any(windows, test))]
fn wslc_doctor_exit(facts: workpen::DoctorFacts, probe_failed: bool) -> ExitCode {
    if probe_failed || workpen::doctor_fails(facts) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

const AGENT_LOCK_TEMPLATE: &str = "\
# extra dest-deny globs, one per line
# A line that starts with # is a comment. Blank lines are skipped.
# secrets/**
";

fn cmd_init(args: &[String]) -> Result<ExitCode, String> {
    let (root, extras, rest) = parse_roots(args, &[], &[])?;
    if wants_help(&rest) {
        println!("{INIT_USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    if !extras.is_empty() {
        return Err(format!("init does not take --extra-root ({INIT_USAGE})"));
    }
    if let Some(flag) = rest.first() {
        return Err(format!("unknown argument: {flag} ({INIT_USAGE})"));
    }
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    let root = match resolve_workspace_root(&cwd, &root.to_string_lossy()) {
        Ok(root) => root,
        Err(err @ PathGuardError::Home(_)) | Err(err @ PathGuardError::FsRoot(_)) => {
            return refuse(err);
        }
        Err(err) => return Err(err.to_string()),
    };
    if path_is_filesystem_root(&root) {
        return refuse(format!(
            "refused filesystem root {}; use a subdirectory, not `/`",
            root.display()
        ));
    }
    let path = root.join(workpen::AGENT_LOCK_NAME);
    // exists() follows a dangling symlink, and fs::write then creates the
    // target outside the workspace. create_new fails if the final component
    // is already a symlink.
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!(
                "agent.lock at {} is a symlink; init does not follow it",
                path.display()
            ));
        }
        Ok(_) => {
            return Err(format!(
                "agent.lock already exists at {}; init does not change it",
                path.display()
            ));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!(
                "cannot inspect agent.lock at {}: {err}",
                path.display()
            ));
        }
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|err| {
            if err.kind() == std::io::ErrorKind::AlreadyExists {
                format!(
                    "agent.lock already exists at {}; init does not change it",
                    path.display()
                )
            } else {
                format!("cannot create agent.lock at {}: {err}", path.display())
            }
        })?;
    if let Err(err) = std::io::Write::write_all(&mut file, AGENT_LOCK_TEMPLATE.as_bytes()) {
        return Err(match std::fs::remove_file(&path) {
            Ok(()) => format!(
                "could not write the agent.lock template at {}: {err}",
                path.display()
            ),
            Err(remove_err) => format!(
                "could not write the agent.lock template at {}: {err}; left {} in place ({remove_err})",
                path.display(),
                path.display()
            ),
        });
    }
    println!("wrote {}", path.display());
    Ok(ExitCode::SUCCESS)
}

fn cmd_why(args: &[String]) -> Result<ExitCode, String> {
    let (root, extras, rest) = parse_roots(args, &[], &["--json"])?;
    if wants_help(&rest) {
        println!("{WHY_USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    // A `--` that starts the path keeps later `--json` tokens. A `--`
    // after a path is still a flag, same as any other dash token.
    let split = rest.iter().position(|token| token == "--");
    let dest_marker = split.is_some_and(|i| rest[..i].iter().all(|token| token == "--json"));
    let (json, rest, dest_at) = if let Some(i) = split.filter(|_| dest_marker) {
        let json = rest[..i].iter().any(|token| token == "--json");
        let kept = rest[i + 1..].to_vec();
        (json, kept, Some(0))
    } else {
        let json = rest.iter().any(|token| token == "--json");
        let kept: Vec<String> = rest
            .into_iter()
            .filter(|token| token.as_str() != "--json")
            .collect();
        (json, kept, None)
    };
    if let Some((_, flag)) = rest
        .iter()
        .enumerate()
        .find(|(idx, token)| dest_at != Some(*idx) && token.starts_with('-'))
    {
        let hint = if flag == "--root" || flag == "--extra-root" || flag == "--json" {
            "flags go before the path"
        } else if flag.starts_with("--root=")
            || flag.starts_with("--extra-root=")
            || flag.starts_with("--json=")
        {
            "use --root DIR or --extra-root DIR"
        } else {
            "a path that starts with - goes after --"
        };
        return Err(format!("unknown flag: {flag} ({hint})"));
    }
    if rest.len() > 1 {
        return Err(format!("unexpected argument: {} ({WHY_USAGE})", rest[1]));
    }
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    let root = match resolve_workspace_root(&cwd, &root.to_string_lossy()) {
        Ok(root) => root,
        Err(PathGuardError::Home(path)) => {
            if json {
                return json_guard(1, &path);
            }
            println!("{}", PathGuardError::Home(path));
            return Ok(ExitCode::from(1));
        }
        Err(PathGuardError::FsRoot(path)) => {
            if json {
                return json_guard(1, &path);
            }
            println!("{}", PathGuardError::FsRoot(path));
            return Ok(ExitCode::from(1));
        }
        Err(err) => return Err(err.to_string()),
    };
    let (extras, _presented) = match resolve_extras(&cwd, &extras) {
        Ok(pair) => pair,
        Err(err) => return finish_extra(err, false, json, 1),
    };
    let path = rest.first().ok_or_else(|| WHY_USAGE.to_string())?;
    let guard = PathGuard::with_extra_roots(&root, &extras).map_err(|e| e.to_string())?;
    let dest = why_dest(&root, path);
    let policy = DenyPolicy::from_workspace(&root).map_err(|e| e.to_string())?;
    match workpen::check_dest(&dest.to_string_lossy(), &policy, Some(&guard)) {
        Ok(resolved) => {
            if json {
                let shown = resolved.display().to_string();
                println!("{}", json_line("allowed", 0, Some(&shown), None, None));
            } else {
                println!("allowed {}", resolved.display());
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(err @ CheckDestError::DestDeny(_)) | Err(err @ CheckDestError::PathGuard(_)) => {
            check_dest_status(json, 1, &err)
        }
        Err(err @ CheckDestError::SpecialFile { .. }) => check_dest_status(json, 1, &err),
        Err(e) => Err(e.to_string()),
    }
}

const RUN_USAGE: &str = "\
usage: workpen run [--root DIR] [--extra-root DIR] [--read DIR] [--write DIR] [--write-deny PATH] [--net] [--net-proxy PORT] \
[--windows-backend none|mxc|wslc|docker|token] [--docker-image NAME] [--docker-user UID[:GID]] [--wslc-image NAME] [--wslc-image-tar PATH] [--policy] [--json] \
[--timeout DUR] [--tty] [--env NAME[=VALUE]] [--env-clear] [--] CMD...";

const RUN_HELP: &str = "\
usage: workpen run [--root DIR] [--extra-root DIR] [--read DIR] [--write DIR] [--write-deny PATH] [--net] [--net-proxy PORT] \
[--windows-backend none|mxc|wslc|docker|token] [--docker-image NAME] [--docker-user UID[:GID]] [--wslc-image NAME] [--wslc-image-tar PATH] [--policy] [--json] \
[--timeout DUR] [--tty] [--env NAME[=VALUE]] [--env-clear] [--] CMD...
workpen run --timeout 30s -- python3 plugin.py
The working directory is the script directory or a scratch directory. Middle adds --read for a directory outside that root, --write-deny for a file inside it, --timeout, and --env-clear.
The network is blocked unless --net is set. --net-proxy PORT allows TCP only to that localhost port and does not start a proxy. Windows rejects the flag and does not allow the port. --net and --net-proxy together are a usage error. --extra-root and --write are read-write. --read is read-only. A --read directory inside the workspace or another writable directory is refused, because it would still be writable. --write-deny PATH stays readable and refuses writes. It must sit inside a read-write root. Linux bind-mounts the path read-only when a private mount namespace is available, and does not start the child when it is not. Windows accepts it when the path sits inside a read-write root. Dest-deny runs before the child starts, and on Linux the child is not started when secret names cannot be hidden. --policy prints the jail and does not start the child. It exits 3 when that command would be refused. Exit 124 means the timeout fired. --env opts a name back in. A name with no equals sign must already be set. --env-clear drops inherited names except PATH, and on Windows also SystemRoot, then applies every --env. Loaders such as LD_PRELOAD stay removed. --windows-backend selects none, mxc, wslc, docker, or token. Omitted uses that auto choice. On Windows, an omitted backend that is none does not start the child, exits 3, and prints windows-backend: none. Explicit --windows-backend none still starts the child and prints that line. On Windows, none prints network: not applied and keeps the host network. On non-Windows, docker runs the guest and the other names print one stderr line and still use the Unix jail. On macOS, Apple's /usr/bin/python3 is a Command Line Tools stub. run uses /Library/Developer/CommandLineTools/usr/bin/python3 when that file exists, and otherwise does not start the child; use python3 on PATH or Homebrew.";

const POLICY_USAGE: &str = "\
usage: workpen policy [--root DIR] [--extra-root DIR] [--read DIR] [--write DIR] [--write-deny PATH] [--net] [--net-proxy PORT] [--windows-backend none|mxc|wslc|docker|token] [--docker-image NAME] [--docker-user UID[:GID]] [--wslc-image NAME] [--wslc-image-tar PATH] [--json] [--] [CMD...]";

const POLICY_HELP: &str = "\
usage: workpen policy [--root DIR] [--extra-root DIR] [--read DIR] [--write DIR] [--write-deny PATH] [--net] [--net-proxy PORT] [--windows-backend none|mxc|wslc|docker|token] [--docker-image NAME] [--docker-user UID[:GID]] [--wslc-image NAME] [--wslc-image-tar PATH] [--json] [--] [CMD...]
Prints the jail and does not start the child. The network is blocked unless --net is set. --net-proxy PORT allows TCP only to that localhost port and does not start a proxy. Windows rejects the flag and does not allow the port. enforcement is full or partial. partial is no OS jail, the Windows ACL token, a Landlock ABI below V6, or a named wslc backend whose doctor probe fails. The enforcement line does not include a docker doctor probe. workpen doctor prints that probe. A command after -- is checked only. would-deny names an argv the jail would refuse, and the process exits 3, the same status run would return. Exit 0 means that command is allowed, or no command was given. --json prints one JSON object on stdout and does not print the jail listing. A refusal uses the same exit field as run. An allowed command, or no command, uses result allowed and exit 0. --timeout, --tty, --env, and --env-clear are run flags. --windows-backend selects none, mxc, wslc, docker, or token. Omitted uses that auto choice. On Windows, none prints windows-backend: none and network: not applied and keeps the host network. On non-Windows, docker prints docker lines and does not start a guest. The other names print one stderr line and still use the Unix jail.";

fn cmd_run(args: &[String], force_report: bool) -> Result<ExitCode, String> {
    let (valued, switches): (&[&str], &[&str]) = if force_report {
        (
            &[
                "--read",
                "--write",
                "--write-deny",
                "--net-proxy",
                "--windows-backend",
                "--docker-image",
                "--docker-user",
                "--wslc-image",
                "--wslc-image-tar",
            ],
            &["--net", "--json"],
        )
    } else {
        (
            &[
                "--timeout",
                "--env",
                "--read",
                "--write",
                "--write-deny",
                "--net-proxy",
                "--windows-backend",
                "--docker-image",
                "--docker-user",
                "--wslc-image",
                "--wslc-image-tar",
            ],
            &["--tty", "--env-clear", "--policy", "--net", "--json"],
        )
    };
    let (root, extras, rest) = parse_roots(args, valued, switches)?;
    if wants_help(&rest) {
        if force_report {
            println!("{POLICY_HELP}");
        } else {
            println!("{RUN_HELP}");
        }
        return Ok(ExitCode::SUCCESS);
    }
    let usage = if force_report {
        POLICY_USAGE
    } else {
        RUN_USAGE
    };
    let flags = peel_run_flags(&rest, force_report)?;
    let timeout = flags.timeout;
    let tty = flags.tty;
    let env_clear = flags.env_clear;
    let env_sets = flags.env;
    let report = force_report || flags.report;
    let allow_net = flags.allow_net;
    let net_proxy = flags.net_proxy;
    let write_deny = flags.write_deny;
    let json = flags.json;
    let read_roots = flags.read;
    let write_roots = flags.write;
    let windows_backend = flags.windows_backend;
    let docker_image = flags.docker_image;
    let docker_user = flags.docker_user;
    let wslc_image = flags.wslc_image;
    let wslc_image_tar = flags.wslc_image_tar;
    let rest = flags.rest;
    let saw_dashdash = rest.first().map(String::as_str) == Some("--");
    let cmd_preview: &[String] = if saw_dashdash { &rest[1..] } else { rest };
    if !saw_dashdash && version_flag_before_child(cmd_preview) {
        println!("{}", workpen::VERSION);
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(flag) = rest.first().filter(|t| t.starts_with('-') && *t != "--") {
        return Err(format!("unknown flag: {flag} ({usage})"));
    }
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    let root = match resolve_workspace_root(&cwd, &root.to_string_lossy()) {
        Ok(root) => root,
        Err(PathGuardError::Home(path)) => return refuse_home(json, path),
        Err(PathGuardError::FsRoot(path)) => {
            if json {
                return json_guard(3, &path);
            }
            return refuse(PathGuardError::FsRoot(path));
        }
        Err(err) => return Err(err.to_string()),
    };
    let (mut extras, mut presented) = match resolve_extras(&cwd, &extras) {
        Ok(pair) => pair,
        Err(err) => return finish_extra(err, false, json, 3),
    };
    for write in &write_roots {
        match resolve_extra_root_pair(&cwd, &write.to_string_lossy()) {
            Ok((shown, canon)) => {
                presented.push(shown);
                extras.push(canon);
            }
            Err(err) => return finish_extra(err, false, json, 3),
        }
    }
    let mut read_canon = Vec::new();
    for read in &read_roots {
        match resolve_extra_root_pair(&cwd, &read.to_string_lossy()) {
            Ok((_shown, canon)) => read_canon.push(canon),
            Err(err) => return finish_extra(err, true, json, 3),
        }
    }
    let mut writable = vec![root.clone()];
    writable.extend(extras.iter().cloned());
    for read in &read_canon {
        if let Some(parent) = writable.iter().find(|dir| read.starts_with(dir)) {
            eprintln!(
                "--read {} is inside writable directory {}; it would still be writable",
                read.display(),
                parent.display()
            );
            if json {
                return json_guard(3, read);
            }
            return Ok(ExitCode::from(3));
        }
    }
    let cmd = if rest.first().map(String::as_str) == Some("--") {
        &rest[1..]
    } else {
        rest
    };
    if cmd.is_empty() && !report {
        return Err(RUN_USAGE.into());
    }
    let policy = DenyPolicy::from_workspace(&root).map_err(|e| e.to_string())?;
    let guard = match PathGuard::with_extra_roots(&root, &extras) {
        Ok(guard) => guard,
        Err(PathGuardError::Home(path)) => return refuse_home(json, path),
        Err(err) => return Err(err.to_string()),
    };
    if allow_net && net_proxy.is_some() {
        return Err(format!(
            "--net and --net-proxy together are a usage error ({usage})"
        ));
    }
    let mut jail = match workpen::process_jail(guard.canon_root(), &presented) {
        Ok(policy) => policy.with_require_dest_hide(),
        Err(err @ KernelError::Home(_))
        | Err(err @ KernelError::FsRoot(_))
        | Err(err @ KernelError::DestDeny(_)) => return refuse_kernel(json, err),
        Err(err) => return Err(err.to_string()),
    };
    jail = if let Some(port) = net_proxy {
        match jail.with_network_proxy(port) {
            Ok(jail) => jail,
            Err(err) => return refuse(err),
        }
    } else {
        jail.with_network(!allow_net)
    };
    for read in &read_canon {
        jail = match jail.with_read_root(read) {
            Ok(jail) => jail,
            Err(err @ KernelError::Home(_))
            | Err(err @ KernelError::FsRoot(_))
            | Err(err @ KernelError::DestDeny(_)) => return refuse_kernel(json, err),
            Err(err) => return Err(err.to_string()),
        };
    }
    let docker_effective = windows_backend == Some(workpen::WindowsBackend::Docker);
    if docker_image.is_some() && !docker_effective {
        return Err("docker image is only used with the docker backend".into());
    }
    if docker_user.is_some() && !docker_effective {
        return Err("docker user is only used with the docker backend".into());
    }
    if let Some(backend) = windows_backend {
        if backend == workpen::WindowsBackend::Docker || cfg!(windows) {
            jail = jail.with_windows_backend(backend);
        } else {
            eprintln!("windows backend is not used on this platform.");
        }
    }
    for raw in &write_deny {
        let path = if raw.is_absolute() {
            raw.clone()
        } else {
            cwd.join(raw)
        };
        jail = match jail.with_write_deny(&path) {
            Ok(jail) => jail,
            Err(err) => return refuse(err),
        };
    }
    if let Some(image) = docker_image {
        jail = jail.with_docker_image(image);
    }
    if let Some(user) = docker_user {
        jail = jail.with_docker_user(user);
    }
    let wslc_effective = windows_backend == Some(workpen::WindowsBackend::Wslc);
    if (wslc_image.is_some() || wslc_image_tar.is_some()) && !wslc_effective {
        return Err("wslc image is only used with the wslc backend".into());
    }
    if let Some(image) = wslc_image {
        jail = jail.with_wslc_image(image);
    }
    if let Some(tar) = wslc_image_tar {
        jail = jail.with_wslc_image_tar(tar);
    }
    if wslc_effective {
        let (scope, pairs) = wslc_env_record(env_clear, &env_sets);
        jail = jail.with_wslc_env(scope, pairs);
    }
    if report {
        if !json {
            print_policy(&jail, &policy);
        }
        if docker_effective {
            if !cmd.is_empty() {
                let args: Vec<&str> = cmd[1..].iter().map(String::as_str).collect();
                // Same program check `run` uses. A host path must not look allowed.
                if let Err(err) = workpen::docker_child_program(&cmd[0], &args) {
                    return report_backend_err(json, "docker", err);
                }
            }
            match workpen::docker_policy_lines(&jail) {
                Ok(lines) => {
                    if !json {
                        for line in lines {
                            println!("{line}");
                        }
                    }
                }
                Err(err) => return report_backend_err(json, "docker", err),
            }
        }
        #[cfg(windows)]
        if wslc_effective {
            match workpen::wslc_policy_lines(&jail) {
                Ok(lines) => {
                    if !json {
                        for line in lines {
                            println!("{line}");
                        }
                    }
                }
                Err(err) => {
                    // Run uses this plan. Err means the guest does not start.
                    return report_backend_err(json, "wslc", err);
                }
            }
            if !cmd.is_empty() {
                let refused = wslc_child_is_windows(&cmd[0]);
                if !json {
                    let program = if refused { "refused" } else { "guest" };
                    println!("wslc-program: {program}");
                }
                if refused {
                    // A Windows program is not a guest. Exit 0 would say it is allowed.
                    // Run still reports this library error as a spawn failure.
                    if json {
                        println!("{}", json_line("denied", 3, None, None, None));
                    }
                    return Ok(ExitCode::from(3));
                }
            }
        }
        if !cmd.is_empty()
            && let Err(err) = check_command_argv(cmd, guard.canon_root(), &policy)
        {
            if json {
                println!("{}", check_dest_json(3, &err));
            } else {
                println!("would-deny: {err}");
            }
            return Ok(ExitCode::from(3));
        }
        #[cfg(target_os = "macos")]
        if !cmd.is_empty()
            && !docker_effective
            && let Err(ChildProgramError::AppleCltPythonStub) =
                resolve_child_program(&cmd[0], guard.canon_root())
        {
            if json {
                println!("{}", json_line("denied", 3, None, None, None));
            } else {
                println!("would-deny: {APPLE_CLT_PYTHON_STUB}");
            }
            return Ok(ExitCode::from(3));
        }
        if json {
            println!("{}", json_line("allowed", 0, None, None, None));
        }
        return Ok(ExitCode::SUCCESS);
    }
    // Policy returns 3 before any docker process. Exit 2 would call this a setup failure.
    if docker_effective && !cmd.is_empty() {
        let args: Vec<&str> = cmd[1..].iter().map(String::as_str).collect();
        if let Err(err) = workpen::docker_child_program(&cmd[0], &args) {
            eprintln!("docker: {err}");
            return Ok(ExitCode::from(3));
        }
    }
    if let Err(err) = check_command_argv(cmd, guard.canon_root(), &policy) {
        return check_dest_status(json, 3, &err);
    }
    let program_path;
    let (program, args) = if docker_effective || (wslc_effective && cfg!(windows)) {
        program_path = PathBuf::from(&cmd[0]);
        workpen::with_bash_noprofile(&program_path, &cmd[1..])
    } else {
        let resolved = match resolve_child_program(&cmd[0], guard.canon_root()) {
            Ok(path) => path,
            Err(ChildProgramError::NotFound) => {
                eprintln!("command not found: {}", cmd[0]);
                return Ok(ExitCode::from(127));
            }
            #[cfg(target_os = "macos")]
            Err(ChildProgramError::AppleCltPythonStub) => {
                eprintln!("{APPLE_CLT_PYTHON_STUB}");
                return Ok(ExitCode::from(3));
            }
        };
        program_path = resolved;
        workpen::with_bash_noprofile(&program_path, &cmd[1..])
    };
    // A missing program already returned 127. Automatic Windows none is
    // not a jail, so do not start the child. Explicit none still spawns.
    let auto_none = cfg!(windows)
        && windows_backend.is_none()
        && jail.windows_backend() == workpen::WindowsBackend::None;
    if auto_none {
        eprintln!("windows-backend: none");
        if json {
            println!(
                "{}",
                json_line("denied", 3, None, None, Some("windows_backend_none"))
            );
        }
        return Ok(ExitCode::from(3));
    }
    #[cfg(windows)]
    if windows_backend == Some(workpen::WindowsBackend::None) {
        eprintln!("windows-backend: none");
    }
    let mut child = Command::new(program);
    child.args(args).current_dir(guard.canon_root());
    apply_child_env(&mut child, env_clear, &env_sets, !wslc_effective);
    // Copy child pipes to this process as bytes arrive. A Vec of the whole
    // stream would grow without bound (`yes` under --timeout). Inherited
    // child stdout to a file outside --root is a Seatbelt/DACL dest write.
    let result = match (timeout, tty) {
        (Some(limit), true) => jail.run_child_timeout_forward_pty(child, limit),
        (None, true) => jail
            .run_child_forward_pty(child)
            .map(|(applied, status)| (applied, status, false)),
        (Some(limit), false) => jail.run_child_timeout_forward(child, limit),
        (None, false) => jail
            .run_child_forward(child)
            .map(|(applied, status)| (applied, status, false)),
    };
    let (_applied, status, timed_out) = match result {
        Err(KernelError::Timeout) => {
            workpen::write_timeout_notice();
            return Ok(ExitCode::from(124));
        }
        Err(KernelError::Restore(e)) => {
            return Err(format!(
                "child finished but {e}; workspace ACL may still grant the write-restricted SID"
            ));
        }
        Err(KernelError::Descendants) => {
            if json {
                println!(
                    "{}",
                    json_line("denied", 4, None, None, Some("descendants"))
                );
            }
            eprintln!("descendants were not fully stopped");
            return Ok(ExitCode::from(4));
        }
        Err(err @ KernelError::DestDeny(_))
        | Err(err @ KernelError::Home(_))
        | Err(err @ KernelError::FsRoot(_)) => return refuse_kernel(json, err),
        Err(e) => {
            return Err(spawn_failure_message(
                &program_path,
                &e,
                program_outside_roots(&program_path, guard.canon_root(), &presented, &read_canon),
            ));
        }
        Ok(ok) => ok,
    };
    if timed_out {
        workpen::write_timeout_notice();
        return Ok(ExitCode::from(124));
    }
    // A signal is 128+signal. The child was spawned, so this is not a
    // failed spawn and not a request for --extra-root.
    let code = child_process_exit_code(status);
    let _ = std::io::Write::flush(&mut std::io::stdout());
    let _ = std::io::Write::flush(&mut std::io::stderr());
    std::process::exit(code);
}

/// Status passed to `process::exit` for the child.
///
/// Windows keeps the full code (`9009` is command not found).
/// A signal has no exit code. Shells report `128+signal`, so
/// SIGKILL is 137. `None` with no signal stays 1.
fn child_process_exit_code(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return 128 + sig;
        }
    }
    1
}

struct RunFlags<'a> {
    timeout: Option<Duration>,
    tty: bool,
    env_clear: bool,
    env: Vec<(String, String)>,
    report: bool,
    allow_net: bool,
    net_proxy: Option<u16>,
    write_deny: Vec<PathBuf>,
    json: bool,
    read: Vec<PathBuf>,
    write: Vec<PathBuf>,
    windows_backend: Option<workpen::WindowsBackend>,
    docker_image: Option<String>,
    docker_user: Option<String>,
    wslc_image: Option<String>,
    wslc_image_tar: Option<PathBuf>,
    rest: &'a [String],
}

fn peel_run_flags(rest: &[String], policy_cmd: bool) -> Result<RunFlags<'_>, String> {
    let mut timeout = None;
    let mut tty = false;
    let mut env_clear = false;
    let mut env_sets = Vec::new();
    let mut report = false;
    let mut allow_net = false;
    let mut net_proxy = None;
    let mut write_deny = Vec::new();
    let mut json = false;
    let mut read = Vec::new();
    let mut write = Vec::new();
    let mut windows_backend = None;
    let mut docker_image = None;
    let mut docker_user = None;
    let mut wslc_image = None;
    let mut wslc_image_tar = None;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--timeout" | "--tty" | "--env-clear" | "--env" | "--policy" if policy_cmd => {
                return Err(format!("unknown flag: {} ({POLICY_USAGE})", rest[i]));
            }
            "--timeout" => {
                let raw = flag_value(rest, i, "--timeout")?;
                timeout = Some(parse_max_age(raw).map_err(|e| e.to_string())?);
                i += 2;
            }
            "--tty" => {
                tty = true;
                i += 1;
            }
            "--env-clear" => {
                env_clear = true;
                i += 1;
            }
            "--env" => {
                let raw = flag_value(rest, i, "--env")?;
                env_sets.push(parse_env_set(raw)?);
                i += 2;
            }
            "--policy" => {
                report = true;
                i += 1;
            }
            "--net" => {
                allow_net = true;
                i += 1;
            }
            "--net-proxy" => {
                let raw = flag_value(rest, i, "--net-proxy")?;
                let usage = if policy_cmd { POLICY_USAGE } else { RUN_USAGE };
                let port: u16 = raw.parse().map_err(|_| {
                    format!("--net-proxy needs a port from 1 through 65535 ({usage})")
                })?;
                if port == 0 {
                    return Err(format!(
                        "--net-proxy needs a port from 1 through 65535 ({usage})"
                    ));
                }
                net_proxy = Some(port);
                i += 2;
            }
            "--write-deny" => {
                write_deny.push(PathBuf::from(flag_value(rest, i, "--write-deny")?));
                i += 2;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            "--read" => {
                read.push(PathBuf::from(flag_value(rest, i, "--read")?));
                i += 2;
            }
            "--write" => {
                write.push(PathBuf::from(flag_value(rest, i, "--write")?));
                i += 2;
            }
            "--windows-backend" => {
                let raw = flag_value(rest, i, "--windows-backend")?;
                windows_backend = Some(parse_windows_backend(raw)?);
                i += 2;
            }
            "--docker-image" => {
                docker_image = Some(flag_value(rest, i, "--docker-image")?.to_string());
                i += 2;
            }
            "--docker-user" => {
                docker_user = Some(flag_value(rest, i, "--docker-user")?.to_string());
                i += 2;
            }
            "--wslc-image" => {
                wslc_image = Some(flag_value(rest, i, "--wslc-image")?.to_string());
                i += 2;
            }
            "--wslc-image-tar" => {
                wslc_image_tar = Some(PathBuf::from(flag_value(rest, i, "--wslc-image-tar")?));
                i += 2;
            }
            _ => break,
        }
    }
    Ok(RunFlags {
        timeout,
        tty,
        env_clear,
        env: env_sets,
        report,
        allow_net,
        net_proxy,
        write_deny,
        json,
        read,
        write,
        windows_backend,
        docker_image,
        docker_user,
        wslc_image,
        wslc_image_tar,
        rest: &rest[i..],
    })
}

fn parse_windows_backend(raw: &str) -> Result<workpen::WindowsBackend, String> {
    match raw {
        "none" => Ok(workpen::WindowsBackend::None),
        "mxc" => Ok(workpen::WindowsBackend::Mxc),
        "wslc" => Ok(workpen::WindowsBackend::Wslc),
        "docker" => Ok(workpen::WindowsBackend::Docker),
        "token" => Ok(workpen::WindowsBackend::Token),
        _ => Err(format!(
            "unknown windows backend: {raw} (use none, mxc, wslc, docker, or token)"
        )),
    }
}

fn print_policy(jail: &workpen::KernelPolicy, policy: &DenyPolicy) {
    for grant in jail.grants() {
        let access = match grant.access {
            workpen::KernelAccess::ReadWrite => "read-write",
            workpen::KernelAccess::Read => "read",
        };
        println!("{access}: {}", grant.path.display());
    }
    let network = if cfg!(windows) && jail.windows_backend() == workpen::WindowsBackend::None {
        "not applied".to_string()
    } else if let Some(port) = jail.network_proxy_port() {
        format!("proxy-only localhost:{port}")
    } else if jail.network_blocked() {
        "blocked".to_string()
    } else {
        "allowed".to_string()
    };
    println!("network: {network}");
    #[cfg(windows)]
    if jail.windows_backend() == workpen::WindowsBackend::None {
        println!("windows-backend: none");
    }
    println!(
        "enforcement: {}",
        workpen::policy_enforcement(jail.windows_backend()).as_str()
    );
    for path in jail.write_denies() {
        println!("write-deny: {}", path.display());
    }
    for deny in jail.dest_denies() {
        println!("dest-deny: {}", deny.path.display());
    }
    for glob in policy.globs() {
        println!("deny: {glob}");
    }
}

const PROBE_USAGE: &str = "\
usage: workpen probe [--windows-backend none|mxc|wslc|docker|token] [-- CMD...]";

const PROBE_HELP: &str = "\
usage: workpen probe [--windows-backend none|mxc|wslc|docker|token] [-- CMD...]
Starts one child. Calls probe_policy. The child is the program after --. When -- is omitted, the child reads one file outside the workspace.
The policy is the caller's KernelPolicy (grants, write-denies, network, and Windows backend). This command builds that policy for a private workspace and applies --windows-backend when it is set.
probe: hidden means that open failed. Exit 0.
probe: visible means the child opened the file. Exit 1.
probe: not-started means the child did not run. The start error is on stderr. Exit 1.
enforcement is the same full or partial class as policy.
doctor does not start this child.";

fn cmd_probe(args: &[String]) -> Result<ExitCode, String> {
    if wants_help(args) {
        println!("{PROBE_HELP}");
        return Ok(ExitCode::SUCCESS);
    }
    let mut backend = None;
    let mut command = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--windows-backend" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| format!("--windows-backend needs a value ({PROBE_USAGE})"))?;
                backend = Some(parse_windows_backend(raw)?);
                i += 2;
            }
            "--" => {
                let rest = &args[i + 1..];
                if rest.is_empty() {
                    return Err(format!("probe needs a command after -- ({PROBE_USAGE})"));
                }
                command = Some(rest);
                break;
            }
            _ => return Err(format!("probe does not take that argument ({PROBE_USAGE})")),
        }
    }
    let root = probe_dir("workspace")?;
    let outside = probe_dir("outside")?;
    let sentinel = outside.join("probe-sentinel.txt");
    let _cleanup = ProbeCleanup {
        root: root.clone(),
        outside: outside.clone(),
    };
    std::fs::write(&sentinel, workpen::PROBE_MARKER.as_bytes()).map_err(|err| err.to_string())?;
    let mut jail =
        workpen::process_jail(&root, std::iter::empty::<&Path>()).map_err(|err| err.to_string())?;
    if let Some(backend) = backend {
        jail = jail.with_windows_backend(backend);
    }
    println!(
        "enforcement: {}",
        workpen::policy_enforcement(jail.windows_backend()).as_str()
    );
    let child = if let Some(argv) = command {
        // Same parent lookup as `run`. A missing program is not-started,
        // not a kernel wrap apply failure.
        let cwd = std::env::current_dir().unwrap_or_else(|_| root.clone());
        let program = match resolve_child_program(&argv[0], &cwd) {
            Ok(path) => path,
            Err(ChildProgramError::NotFound) => {
                eprintln!("workpen: command not found: {}", argv[0]);
                println!("probe: not-started");
                return Ok(ExitCode::from(1));
            }
            #[cfg(target_os = "macos")]
            Err(ChildProgramError::AppleCltPythonStub) => {
                eprintln!("workpen: {APPLE_CLT_PYTHON_STUB}");
                println!("probe: not-started");
                return Ok(ExitCode::from(1));
            }
        };
        let mut cmd = Command::new(program);
        cmd.args(&argv[1..]);
        cmd
    } else {
        probe_reader(&sentinel)
    };
    let (verdict, start_error) = workpen::probe_policy(&jail, child);
    if let Some(err) = start_error {
        eprintln!("workpen: {err}");
    }
    println!("probe: {}", verdict.as_str());
    match verdict {
        workpen::ProbeVerdict::Hidden => Ok(ExitCode::SUCCESS),
        workpen::ProbeVerdict::Visible | workpen::ProbeVerdict::NotStarted => Ok(ExitCode::from(1)),
    }
}

fn probe_reader(sentinel: &Path) -> Command {
    #[cfg(windows)]
    {
        let mut cmd = Command::new("cmd");
        cmd.args(["/d", "/c", "type"]);
        cmd.arg(sentinel);
        cmd
    }
    #[cfg(not(windows))]
    {
        let mut cmd = Command::new("/bin/cat");
        cmd.arg(sentinel);
        cmd
    }
}

fn probe_dir(name: &str) -> Result<PathBuf, String> {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "workpen-probe-{name}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).map_err(|err| err.to_string())?;
    Ok(dir)
}

struct ProbeCleanup {
    root: PathBuf,
    outside: PathBuf,
}

impl Drop for ProbeCleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
        let _ = std::fs::remove_dir_all(&self.outside);
    }
}

fn parse_env_set(raw: &str) -> Result<(String, String), String> {
    if let Some((name, value)) = raw.split_once('=') {
        if name.is_empty() {
            return Err(format!("--env needs a name ({RUN_USAGE})"));
        }
        return Ok((name.to_string(), value.to_string()));
    }
    if raw.is_empty() {
        return Err(format!("--env needs a name ({RUN_USAGE})"));
    }
    let value = std::env::var(raw)
        .map_err(|_| format!("--env {raw} is not set in the parent ({RUN_USAGE})"))?;
    Ok((raw.to_string(), value))
}

fn wslc_env_record(
    env_clear: bool,
    env_sets: &[(String, String)],
) -> (workpen::WslcEnvScope, Vec<(String, String)>) {
    let scope = if env_clear {
        workpen::WslcEnvScope::Replace
    } else if env_sets.is_empty() {
        workpen::WslcEnvScope::Image
    } else {
        workpen::WslcEnvScope::Merge
    };
    let pairs = env_sets
        .iter()
        .filter(|(name, _)| wslc_keeps_explicit_env(name))
        .cloned()
        .collect();
    (scope, pairs)
}

fn wslc_keeps_explicit_env(name: &str) -> bool {
    !workpen::is_denied_child_env(name)
}

#[cfg(windows)]
fn wslc_child_is_windows(program: &str) -> bool {
    let lower = program.to_ascii_lowercase();
    if lower.ends_with(".exe")
        || lower.ends_with(".bat")
        || lower.ends_with(".cmd")
        || lower.ends_with(".com")
    {
        return true;
    }
    if lower.starts_with("\\\\?\\") || lower.starts_with("\\\\.\\") || lower.starts_with("\\\\") {
        return true;
    }
    let bytes = lower.as_bytes();
    if bytes.len() >= 3 && bytes[1] == b':' && (bytes[2] == b'\\' || bytes[2] == b'/') {
        return true;
    }
    let name = Path::new(program)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(program)
        .to_ascii_lowercase();
    matches!(name.as_str(), "cmd" | "powershell" | "pwsh")
}

fn apply_child_env(
    child: &mut Command,
    env_clear: bool,
    env_sets: &[(String, String)],
    keep_windows_loader_env: bool,
) {
    if env_clear {
        // Unix `env_clear` is enough. On Windows, `env_clear` hides a
        // later `env_remove` from `get_envs`, so each inherited name is
        // removed on its own. The jail also honors `env_clear` itself.
        #[cfg(not(windows))]
        {
            let _ = keep_windows_loader_env;
            child.env_clear();
            if let Some(path) = std::env::var_os("PATH") {
                child.env("PATH", path);
            }
        }
        #[cfg(windows)]
        {
            let path = std::env::var_os("PATH");
            let system_root = std::env::var_os("SystemRoot");
            for (key, _) in std::env::vars_os() {
                child.env_remove(&key);
            }
            if keep_windows_loader_env {
                if let Some(path) = path {
                    child.env("PATH", path);
                }
                if let Some(root) = system_root {
                    child.env("SystemRoot", root);
                }
            }
        }
    }
    for (name, value) in env_sets {
        child.env(name, value);
    }
}

fn cmd_gc(args: &[String]) -> Result<ExitCode, String> {
    let (root, extras, rest) = parse_roots(args, &["--max-age", "--leftover"], &["--dry-run"])?;
    if wants_help(&rest) {
        println!("{}", gc_usage());
        println!(
            "gc looks under .workpen-worktrees, or the directory named by --leftover. A registered worktree outside that directory is left alone. It is not a target/ cleaner. When nothing is left, it prints that directory and the max-age token."
        );
        return Ok(ExitCode::SUCCESS);
    }
    if !extras.is_empty() {
        return Err("gc does not take --extra-root".into());
    }
    let mut max_age = None;
    let mut max_age_token = None;
    let mut leftover = None;
    let mut dry_run = false;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--max-age" => {
                let raw = flag_value(&rest, i, "--max-age")?;
                max_age = Some(parse_max_age(raw).map_err(|e| e.to_string())?);
                max_age_token = Some(raw.to_string());
                i += 2;
            }
            "--leftover" => {
                leftover = Some(PathBuf::from(flag_value(&rest, i, "--leftover")?));
                i += 2;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            other => {
                return Err(format!(
                    "unknown gc flag: {other} (use --max-age, --dry-run, or --leftover)"
                ));
            }
        }
    }
    let max_age = max_age.ok_or_else(gc_usage)?;
    let max_age_token = max_age_token.ok_or_else(gc_usage)?;
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    let root = resolve_workspace_root(&cwd, &root.to_string_lossy()).map_err(|e| e.to_string())?;
    let policy = DenyPolicy::from_workspace(&root).map_err(|e| e.to_string())?;
    let mut cfg = GcConfig::new(&root, max_age);
    cfg.now = SystemTime::now();
    cfg.dry_run = dry_run;
    if let Some(dir) = leftover {
        cfg.leftover_dir = if dir.is_absolute() {
            dir
        } else {
            root.join(dir)
        };
    }
    let rows = run_gc_with_policy(&root, &cfg, &policy).map_err(|e| e.to_string())?;
    if rows.is_empty() {
        println!(
            "no leftover worktrees under {} (max-age {max_age_token})",
            cfg.leftover_dir.display()
        );
    } else {
        for (path, decision) in &rows {
            match decision {
                GcDecision::Keep { reason } => {
                    println!("keep {} ({})", path.display(), reason.as_str());
                }
                GcDecision::Reclaim { .. } if dry_run => {
                    println!("dry-run: would reclaim {}", path.display());
                }
                GcDecision::Reclaim { .. } => {
                    println!("reclaimed {}", path.display());
                }
            }
        }
        // A real reclaim is gone. Dry-run leaves the directory in place.
        let remaining = rows
            .iter()
            .filter(|(_, decision)| match decision {
                GcDecision::Reclaim { .. } => dry_run,
                GcDecision::Keep { .. } => true,
            })
            .count();
        match remaining {
            0 => println!("no leftover worktrees"),
            1 => println!("1 leftover worktree"),
            n => println!("{n} leftover worktrees"),
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Policy refusal. `Ok(3)` so `main` does not turn the status into 2.
fn refuse(err: impl std::fmt::Display) -> Result<ExitCode, String> {
    eprintln!("{err}");
    Ok(ExitCode::from(3))
}

fn report_backend_err(
    json: bool,
    backend: &str,
    err: impl std::fmt::Display,
) -> Result<ExitCode, String> {
    if json {
        eprintln!("{backend}: {err}");
        println!("{}", json_line("denied", 3, None, None, None));
    } else {
        println!("{backend}: {err}");
    }
    Ok(ExitCode::from(3))
}

fn path_is_filesystem_root(path: &Path) -> bool {
    match path.parent() {
        None => true,
        Some(parent) => parent.as_os_str().is_empty(),
    }
}

fn json_guard(code: u8, path: &Path) -> Result<ExitCode, String> {
    let shown = path.display().to_string();
    println!(
        "{}",
        json_line("denied", code, Some(&shown), None, Some("path_guard"))
    );
    Ok(ExitCode::from(code))
}

fn refuse_home(json: bool, path: PathBuf) -> Result<ExitCode, String> {
    if json {
        return json_guard(3, &path);
    }
    refuse(PathGuardError::Home(path))
}

fn extra_message(err: &ExtraRootError, read: bool) -> String {
    let text = err.to_string();
    if read {
        text.replace("extra write dir", "extra read dir")
    } else {
        text
    }
}

/// `$HOME` and a path that canonicalizes to `/` are policy refusals.
/// `--read` must not call that path a write dir. Missing paths stay usage.
fn finish_extra(
    err: ExtraRootError,
    read: bool,
    json: bool,
    policy_code: u8,
) -> Result<ExitCode, String> {
    let text = extra_message(&err, read);
    match err {
        ExtraRootError::Home(path) | ExtraRootError::FsRoot(path) => {
            if json {
                json_guard(policy_code, &path)
            } else {
                eprintln!("{text}");
                Ok(ExitCode::from(policy_code))
            }
        }
        ExtraRootError::EscapedToRoot { resolved, .. } => {
            if json {
                json_guard(policy_code, Path::new(&resolved))
            } else {
                eprintln!("{text}");
                Ok(ExitCode::from(policy_code))
            }
        }
        _ => Err(text),
    }
}

fn refuse_kernel(json: bool, err: KernelError) -> Result<ExitCode, String> {
    if !json {
        return refuse(err);
    }
    match err {
        KernelError::Home(path) | KernelError::FsRoot(path) => json_guard(3, &path),
        KernelError::DestDeny(inner) => check_dest_status(true, 3, &inner),
        other => refuse(other),
    }
}

fn check_dest_status(json: bool, code: u8, err: &CheckDestError) -> Result<ExitCode, String> {
    if json {
        println!("{}", check_dest_json(code, err));
        return Ok(ExitCode::from(code));
    }
    if code == 1 {
        println!("{err}");
        Ok(ExitCode::from(1))
    } else {
        eprintln!("{err}");
        Ok(ExitCode::from(code))
    }
}

fn check_dest_json(code: u8, err: &CheckDestError) -> String {
    match err {
        CheckDestError::DestDeny(DestDenyError::Denied(deny)) => {
            let kind = match deny.kind {
                workpen::DestDenyKind::DenyGlob => "deny_glob",
                workpen::DestDenyKind::HardlinkSibling => "hardlink_sibling",
            };
            json_line(
                "denied",
                code,
                Some(&deny.display),
                deny.matched.as_deref(),
                Some(kind),
            )
        }
        CheckDestError::PathGuard(PathGuardError::Home(path))
        | CheckDestError::PathGuard(PathGuardError::FsRoot(path)) => {
            let shown = path.display().to_string();
            json_line("denied", code, Some(&shown), None, Some("path_guard"))
        }
        CheckDestError::PathGuard(PathGuardError::Denied(deny)) => json_line(
            "denied",
            code,
            Some(&deny.display),
            None,
            Some("path_guard"),
        ),
        CheckDestError::SpecialFile { path, kind } => {
            json_line("denied", code, Some(path), Some(kind), Some("special_file"))
        }
        CheckDestError::DestDeny(DestDenyError::CommandToken { token }) => {
            json_line("denied", code, Some(token), None, Some("command_token"))
        }
        CheckDestError::DestDeny(DestDenyError::EncodedCommand) => {
            json_line("denied", code, None, None, Some("encoded_command"))
        }
        CheckDestError::DestDeny(DestDenyError::StdinScript) => {
            json_line("denied", code, None, None, Some("stdin_script"))
        }
        CheckDestError::DestDeny(DestDenyError::LateHardlink { path }) => {
            json_line("denied", code, Some(path), None, Some("late_hardlink"))
        }
        CheckDestError::DestDeny(DestDenyError::Toctou { path }) => {
            json_line("denied", code, Some(path), None, Some("toctou"))
        }
        CheckDestError::DestDeny(DestDenyError::ToctouStat(message)) => {
            json_line("denied", code, Some(message), None, Some("toctou_stat"))
        }
        CheckDestError::PathGuard(PathGuardError::EmptyPath) => {
            json_line("denied", code, None, None, Some("empty_path"))
        }
        CheckDestError::PathGuard(PathGuardError::AbsolutePath(path)) => {
            json_line("denied", code, Some(path), None, Some("absolute_path"))
        }
        CheckDestError::PathGuard(PathGuardError::Root(path)) => {
            json_line("denied", code, Some(path), None, Some("guard_root"))
        }
        CheckDestError::PathGuard(PathGuardError::Canonicalize { path, .. }) => {
            json_line("denied", code, Some(path), None, Some("canonicalize"))
        }
        CheckDestError::Nul => json_line("denied", code, None, None, Some("nul")),
        CheckDestError::Directory { path } => {
            json_line("denied", code, Some(path), None, Some("directory"))
        }
        CheckDestError::Io(message) => json_line("denied", code, Some(message), None, Some("io")),
        CheckDestError::NonUtf8 => json_line("denied", code, None, None, Some("non_utf8")),
    }
}

fn json_line(
    result: &str,
    code: u8,
    path: Option<&str>,
    matched: Option<&str>,
    kind: Option<&str>,
) -> String {
    format!(
        "{{\"result\":{},\"exit\":{code},\"path\":{},\"matched\":{},\"kind\":{}}}",
        json_string(result),
        json_opt(path),
        json_opt(matched),
        json_opt(kind),
    )
}

fn json_opt(value: Option<&str>) -> String {
    value.map(json_string).unwrap_or_else(|| "null".to_string())
}

fn json_string(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if ch.is_control() => out.push_str(&format!("\\u{:04x}", ch as u32)),
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

/// `--version` / `-V` in the program slot is Workpen's version.
/// A token after the program, or after `--`, belongs to the child.
fn version_flag_before_child(cmd: &[String]) -> bool {
    matches!(
        cmd.first().map(String::as_str),
        Some("--version") | Some("-V")
    )
}

/// Permission failures outside the workspace can be a missing readable
/// root. Other spawn errors keep their own sentence.
fn extra_root_hint(err: &workpen::KernelError) -> bool {
    let workpen::KernelError::Apply(msg) = err else {
        return false;
    };
    let lower = msg.to_ascii_lowercase();
    lower.contains("not permitted")
        || lower.contains("permission denied")
        || lower.contains("access is denied")
}

fn spawn_failure_message(program: &Path, err: &workpen::KernelError, outside: bool) -> String {
    let mut msg = format!("failed to spawn {}: {err}", program.display());
    if outside && extra_root_hint(err) {
        msg.push_str(
            "; pass --read for that directory if the program should run (--extra-root and --write are read-write)",
        );
    }
    msg
}

fn program_outside_roots(
    program: &Path,
    root: &Path,
    extras: &[PathBuf],
    reads: &[PathBuf],
) -> bool {
    let canon = std::fs::canonicalize(program).unwrap_or_else(|_| program.to_path_buf());
    let mut bases = Vec::with_capacity(1 + extras.len());
    bases.push(std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf()));
    for extra in extras {
        bases.push(std::fs::canonicalize(extra).unwrap_or_else(|_| extra.clone()));
    }
    // `std::fs::canonicalize` adds `\\?\` on Windows. A raw or dunce
    // string does not match that prefix, so skip a directory it cannot open.
    for dir in workpen::system_read_dirs() {
        if let Ok(base) = std::fs::canonicalize(&dir) {
            bases.push(base);
        }
    }
    for read in reads {
        if let Ok(base) = std::fs::canonicalize(read) {
            bases.push(base);
        }
    }
    !bases.iter().any(|base| canon.starts_with(base))
}

#[cfg(target_os = "macos")]
const APPLE_CLT_PYTHON_STUB: &str = "\
Apple's /usr/bin/python3 is a Command Line Tools stub; it runs xcode-select inside the jail. Use a real interpreter (python3 on PATH or Homebrew).";

enum ChildProgramError {
    NotFound,
    #[cfg(target_os = "macos")]
    AppleCltPythonStub,
}

/// Find the program in the parent. A slash path is relative to the child cwd.
/// A bare name uses the parent's `PATH`, keeping the first match's spelling.
///
/// Apple's `/usr/bin/python3` is a CLT stub. Mapping it here keeps
/// `xcode-select` out of the Seatbelt child.
fn resolve_child_program(argv0: &str, child_cwd: &Path) -> Result<PathBuf, ChildProgramError> {
    let raw = Path::new(argv0);
    let has_sep = argv0.contains('/') || argv0.contains('\\');
    let found = if raw.is_absolute() || has_sep {
        let candidate = if raw.is_absolute() {
            raw.to_path_buf()
        } else {
            child_cwd.join(raw)
        };
        first_existing_name(&candidate).map_err(|_| ChildProgramError::NotFound)?
    } else {
        let path_var = std::env::var_os("PATH").unwrap_or_else(|| OsStr::new("").to_os_string());
        let mut found = None;
        for dir in std::env::split_paths(&path_var) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            if let Ok(path) = first_existing_name(&dir.join(argv0)) {
                found = Some(path);
                break;
            }
        }
        #[cfg(windows)]
        if found.is_none()
            && let Some(root) = std::env::var_os("SystemRoot")
        {
            let root = PathBuf::from(root);
            for dir in [root.join("System32"), root] {
                if let Ok(path) = first_existing_name(&dir.join(argv0)) {
                    found = Some(path);
                    break;
                }
            }
        }
        found.ok_or(ChildProgramError::NotFound)?
    };
    #[cfg(target_os = "macos")]
    let found = map_macos_clt_python_stub(found)?;
    Ok(found)
}

#[cfg(target_os = "macos")]
fn map_macos_clt_python_stub(program: PathBuf) -> Result<PathBuf, ChildProgramError> {
    if !is_apple_clt_python_stub(&program) {
        return Ok(program);
    }
    let name = program.file_name().unwrap_or_else(|| OsStr::new("python3"));
    let clt = Path::new("/Library/Developer/CommandLineTools/usr/bin").join(name);
    if clt.is_file() {
        Ok(clt)
    } else {
        Err(ChildProgramError::AppleCltPythonStub)
    }
}

#[cfg(target_os = "macos")]
fn is_apple_clt_python_stub(program: &Path) -> bool {
    let canon = std::fs::canonicalize(program).unwrap_or_else(|_| program.to_path_buf());
    let name = canon.file_name().and_then(|n| n.to_str());
    matches!(name, Some("python") | Some("python3"))
        && canon.parent() == Some(Path::new("/usr/bin"))
}

/// `cmd` on Windows is `cmd.exe`. Keep the first spelling that exists.
fn first_existing_name(candidate: &Path) -> Result<PathBuf, ()> {
    if candidate.is_file() {
        return Ok(candidate.to_path_buf());
    }
    #[cfg(windows)]
    if candidate.extension().is_none() {
        let pathext = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
        let stem = candidate
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        for ext in pathext.split(';') {
            let ext = ext.trim();
            if ext.is_empty() {
                continue;
            }
            let ext = if ext.starts_with('.') {
                ext.to_string()
            } else {
                format!(".{ext}")
            };
            let with_ext = candidate.with_file_name(format!("{stem}{ext}"));
            if with_ext.is_file() {
                return Ok(with_ext);
            }
        }
    }
    Err(())
}

/// Blank `why` PATH stays blank so PathGuard reports empty, not the workspace.
fn why_dest(root: &Path, path: &str) -> PathBuf {
    if path.trim().is_empty() {
        PathBuf::from(path)
    } else {
        dest_under_root(root, path)
    }
}

fn resolve_extras(
    cwd: &Path,
    extras: &[PathBuf],
) -> Result<(Vec<PathBuf>, Vec<PathBuf>), ExtraRootError> {
    let mut canon = Vec::with_capacity(extras.len());
    let mut presented = Vec::with_capacity(extras.len());
    for extra in extras {
        let (presented_abs, resolved) = resolve_extra_root_pair(cwd, &extra.to_string_lossy())?;
        presented.push(presented_abs);
        canon.push(resolved);
    }
    Ok((canon, presented))
}

fn gc_usage() -> String {
    "usage: workpen gc [--root DIR] --max-age DUR [--dry-run] [--leftover DIR]".to_string()
}

fn is_top_help(arg: &str) -> bool {
    matches!(arg, "help" | "--help" | "-h")
}

fn is_help_flag(arg: &str) -> bool {
    matches!(arg, "--help" | "-h")
}

/// `--help` / `-h` before `--` is CLI help. After `--` it is the child.
fn wants_help(tokens: &[String]) -> bool {
    tokens
        .iter()
        .take_while(|t| t.as_str() != "--")
        .any(|t| is_help_flag(t))
}

/// Next token after a flag, or error if missing or another `--` flag.
fn flag_value<'a>(args: &'a [String], i: usize, flag: &str) -> Result<&'a str, String> {
    match args.get(i + 1) {
        Some(v) if !v.starts_with("--") => Ok(v.as_str()),
        _ => Err(format!("missing {flag} value")),
    }
}

/// `--root` and `--extra-root` apply only before the command.
/// `valued` and `switches` are that subcommand's other flags, so
/// `run --timeout 5s --root DIR cmd` still sees `--root`.
/// A later `--root` stays in `rest` for the child.
fn parse_roots(
    args: &[String],
    valued: &[&str],
    switches: &[&str],
) -> Result<(PathBuf, Vec<PathBuf>, Vec<String>), String> {
    let mut root = std::env::current_dir().map_err(|e| e.to_string())?;
    let mut extras = Vec::new();
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let token = args[i].as_str();
        if token == "--" {
            rest.extend(args[i..].iter().cloned());
            break;
        }
        if token == "--root" {
            root = PathBuf::from(flag_value(args, i, "--root")?);
            i += 2;
            continue;
        }
        if token == "--extra-root" {
            extras.push(PathBuf::from(flag_value(args, i, "--extra-root")?));
            i += 2;
            continue;
        }
        if valued.contains(&token) {
            let value = flag_value(args, i, token)?;
            rest.push(args[i].clone());
            rest.push(value.to_string());
            i += 2;
            continue;
        }
        if switches.contains(&token) {
            rest.push(args[i].clone());
            i += 1;
            continue;
        }
        rest.extend(args[i..].iter().cloned());
        break;
    }
    Ok((root, extras, rest))
}

#[cfg(test)]
mod policy_usage_tests {
    use super::{POLICY_HELP, POLICY_USAGE, RUN_HELP, TOP_USAGE};

    #[test]
    fn policy_help_and_top_usage_share_the_policy_line() {
        assert!(
            POLICY_HELP.starts_with(POLICY_USAGE),
            "policy help must start with the policy usage line"
        );
        let line = POLICY_USAGE.trim_start_matches("usage: workpen ");
        assert!(
            TOP_USAGE.contains(line),
            "top usage must list the same policy flags"
        );
    }

    #[test]
    fn top_usage_says_net_opens_the_network() {
        assert!(
            TOP_USAGE.contains("The network is blocked unless --net is set."),
            "{TOP_USAGE}"
        );
        assert!(TOP_USAGE.contains("network: not applied"), "{TOP_USAGE}");
        assert!(
            !TOP_USAGE.contains("cannot use the network"),
            "top usage still says the network cannot be opened"
        );
    }

    #[test]
    fn policy_help_does_not_claim_a_docker_guest_or_probe() {
        assert!(
            !POLICY_HELP.contains("docker runs the guest"),
            "{POLICY_HELP}"
        );
        assert!(
            POLICY_HELP.contains("does not start a guest"),
            "{POLICY_HELP}"
        );
        assert!(
            !POLICY_HELP.contains("docker backend whose doctor probe fails"),
            "{POLICY_HELP}"
        );
        assert!(
            POLICY_HELP.contains("a named wslc backend whose doctor probe fails"),
            "{POLICY_HELP}"
        );
        assert!(
            POLICY_HELP.contains("The enforcement line does not include a docker doctor probe."),
            "{POLICY_HELP}"
        );
        assert!(
            POLICY_HELP.contains("workpen doctor prints that probe."),
            "{POLICY_HELP}"
        );
        for help in [POLICY_HELP, TOP_USAGE, RUN_HELP] {
            assert!(
                help.contains("allows TCP only to that localhost port"),
                "{help}"
            );
            assert!(
                help.contains("Windows rejects the flag and does not allow the port."),
                "{help}"
            );
        }
        assert!(
            RUN_HELP.contains("docker runs the guest"),
            "run help must keep the guest sentence"
        );
    }
}

#[cfg(test)]
mod json_escape_tests {
    use super::json_string;

    #[test]
    fn json_string_escapes_quote_backslash_and_controls() {
        assert_eq!(json_string("say\"hi\\there"), "\"say\\\"hi\\\\there\"");
        assert_eq!(json_string("a\nb\rc\td"), "\"a\\nb\\rc\\td\"");
        assert_eq!(json_string("\u{0001}"), "\"\\u0001\"");
    }
}

#[cfg(test)]
mod child_exit_tests {
    use super::child_process_exit_code;
    use std::process::ExitStatus;

    fn exited(code: u32) -> ExitStatus {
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

    #[test]
    fn child_exit_code_is_passed_through() {
        assert_eq!(child_process_exit_code(exited(2)), 2);
        // Unix wait status only keeps 8 bits. Windows `code()` can be 9009.
        #[cfg(windows)]
        assert_eq!(child_process_exit_code(exited(9009)), 9009);
    }

    #[cfg(unix)]
    #[test]
    fn signaled_child_is_128_plus_signal() {
        use std::os::unix::process::ExitStatusExt;
        let status = ExitStatus::from_raw(9);
        assert_eq!(status.code(), None);
        assert_eq!(child_process_exit_code(status), 137);
    }
}

#[cfg(test)]
mod spawn_failure_tests {
    use super::spawn_failure_message;
    use std::path::Path;
    use workpen::KernelError;

    #[test]
    fn permission_outside_roots_names_extra_root() {
        let msg = spawn_failure_message(
            Path::new("/opt/tool"),
            &KernelError::Apply("Operation not permitted".into()),
            true,
        );
        assert!(msg.contains("--read"), "{msg}");
        assert!(msg.contains("read-write"), "{msg}");
        assert!(msg.contains("--extra-root"), "{msg}");
        assert!(msg.contains("--write"), "{msg}");
        assert!(msg.contains("not permitted"), "{msg}");
        let ws = tempfile::tempdir().expect("workspace");
        assert!(
            super::program_outside_roots(Path::new("/opt/tool"), ws.path(), &[], &[]),
            "/opt/tool must stay outside the readable roots"
        );
    }

    #[test]
    fn missing_interpreter_is_not_an_extra_root_refusal() {
        let msg = spawn_failure_message(
            Path::new("/opt/tool"),
            &KernelError::Apply("No such file or directory".into()),
            true,
        );
        assert!(msg.contains("No such file"), "{msg}");
        assert!(!msg.contains("pass --extra-root"), "{msg}");
        assert!(!msg.contains("--read"), "{msg}");
        assert!(!msg.contains("readable roots"), "{msg}");
    }

    #[cfg(windows)]
    #[test]
    fn windows_system_root_is_not_outside() {
        use super::program_outside_roots;
        use std::path::PathBuf;

        let Some(system_root) = std::env::var_os("SystemRoot") else {
            return;
        };
        let cmd = PathBuf::from(&system_root).join("System32").join("cmd.exe");
        if !cmd.is_file() {
            return;
        }
        let ws = tempfile::tempdir().expect("workspace");
        assert!(
            !program_outside_roots(&cmd, ws.path(), &[], &[]),
            "{cmd:?} under {system_root:?}"
        );
    }

    #[cfg(windows)]
    fn first_file_under(root: &Path) -> Option<std::path::PathBuf> {
        let root_canon = std::fs::canonicalize(root).ok()?;
        let mut stack = vec![root.to_path_buf()];
        let mut seen = 0u32;
        while let Some(dir) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for ent in rd.flatten() {
                seen += 1;
                if seen > 400 {
                    return None;
                }
                let path = ent.path();
                if path.is_file()
                    && std::fs::canonicalize(&path)
                        .is_ok_and(|canon| canon.starts_with(&root_canon))
                {
                    return Some(path);
                }
                if path.is_dir() && stack.len() < 40 {
                    stack.push(path);
                }
            }
        }
        None
    }

    #[cfg(windows)]
    #[test]
    fn windows_program_files_is_not_outside() {
        use super::program_outside_roots;
        use std::path::PathBuf;

        let Some(program_files) = std::env::var_os("ProgramFiles") else {
            return;
        };
        let program_files = PathBuf::from(program_files);
        let Some(file) = first_file_under(&program_files) else {
            return;
        };
        let ws = tempfile::tempdir().expect("workspace");
        let shown = std::fs::canonicalize(&file).unwrap_or_else(|_| file.clone());
        assert!(
            !program_outside_roots(&file, ws.path(), &[], &[]),
            "{shown:?} under {} must be inside; raw prefix match is {}",
            program_files.display(),
            shown.starts_with(&program_files)
        );
    }

    #[cfg(windows)]
    #[test]
    fn read_root_passed_as_dunce_canon_is_not_outside() {
        use super::program_outside_roots;

        let ws = tempfile::tempdir().expect("workspace");
        let books = tempfile::tempdir().expect("books");
        let file = books.path().join("tool.bin");
        std::fs::write(&file, b"x").expect("tool");
        let books_arg = books.path().to_str().expect("utf8 books");
        let (_shown, dunce_dir) =
            workpen::resolve_extra_root_pair(ws.path(), books_arg).expect("dunce canon");
        assert!(
            program_outside_roots(&file, ws.path(), &[], &[]),
            "without --read the books file must stay outside: {file:?}"
        );
        assert!(
            !program_outside_roots(&file, ws.path(), &[], std::slice::from_ref(&dunce_dir)),
            "dunce --read root {dunce_dir:?} must cover {file:?}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn env_clear_removes_inherited_names() {
        use std::process::Command;

        let mut cmd = Command::new("cmd");
        super::apply_child_env(&mut cmd, true, &[], true);
        let mut removed_user = false;
        let mut path_kept = false;
        for (key, value) in cmd.get_envs() {
            let name = key.to_string_lossy();
            if name.eq_ignore_ascii_case("USERNAME") && value.is_none() {
                removed_user = true;
            }
            if name.eq_ignore_ascii_case("PATH") && value.is_some() {
                path_kept = true;
            }
        }
        if std::env::var_os("USERNAME").is_some() {
            assert!(removed_user, "USERNAME was not removed");
        }
        if std::env::var_os("PATH").is_some() {
            assert!(path_kept, "PATH was not restored");
        }
    }

    #[test]
    fn help_text_matches_doctor_and_env_clear() {
        use super::{DOCTOR_HELP, DOCTOR_USAGE, RUN_HELP, TOP_USAGE};

        assert!(
            TOP_USAGE.contains("a write outside the workspace needs --extra-root or --write"),
            "{TOP_USAGE}"
        );
        assert!(!TOP_USAGE.contains("1 is a why denial."), "{TOP_USAGE}");
        assert!(
            TOP_USAGE.contains("1 is a why denial or a failed doctor probe."),
            "{TOP_USAGE}"
        );
        assert!(
            RUN_HELP.contains("SystemRoot"),
            "run help must name SystemRoot"
        );
        assert!(
            RUN_HELP.contains("except PATH, and on Windows also SystemRoot"),
            "{RUN_HELP}"
        );
        assert!(DOCTOR_USAGE.contains("windows-backend"), "{DOCTOR_USAGE}");
        assert!(
            !DOCTOR_USAGE.contains("Prints the kernel probe"),
            "{DOCTOR_USAGE}"
        );
        assert!(DOCTOR_HELP.contains("windows-backend"), "{DOCTOR_HELP}");
        assert!(DOCTOR_HELP.contains("none"), "{DOCTOR_HELP}");
        assert!(
            !DOCTOR_HELP.contains("none, mxc, and token are not probed."),
            "{DOCTOR_HELP}"
        );
        assert!(
            !DOCTOR_HELP.contains("a child can be jailed"),
            "{DOCTOR_HELP}"
        );
        assert!(DOCTOR_HELP.contains("kernel: supported"), "{DOCTOR_HELP}");
        assert!(
            !DOCTOR_HELP.contains("does not apply an OS jail"),
            "{DOCTOR_HELP}"
        );
        assert!(
            DOCTOR_HELP.contains(
                "none means the next run without --windows-backend does not start the child and exits 3."
            ),
            "{DOCTOR_HELP}"
        );
        assert!(
            DOCTOR_HELP.contains(
                "Explicit --windows-backend none still starts the child and prints windows-backend: none."
            ),
            "{DOCTOR_HELP}"
        );
        assert!(
            TOP_USAGE.contains("exits 3, and prints windows-backend: none"),
            "{TOP_USAGE}"
        );
        assert!(
            !TOP_USAGE.contains("does not apply an OS jail"),
            "{TOP_USAGE}"
        );
        assert!(
            RUN_HELP.contains("workpen run --timeout 30s -- python3 plugin.py"),
            "{RUN_HELP}"
        );
        assert!(
            RUN_HELP.contains("Apple's /usr/bin/python3 is a Command Line Tools stub"),
            "{RUN_HELP}"
        );
        assert!(
            RUN_HELP.contains("python3 on PATH or Homebrew"),
            "{RUN_HELP}"
        );
        assert!(!RUN_HELP.contains("/Applications/Xcode.app"), "{RUN_HELP}");
        assert!(TOP_USAGE.contains("jailed child"), "{TOP_USAGE}");
        assert!(
            DOCTOR_HELP.contains(
                "A spawn or wait error after docker is found prints docker: spawn failed or docker: wait failed and is also exit 1."
            ),
            "{DOCTOR_HELP}"
        );
    }
}

#[cfg(test)]
mod check_dest_json_tests {
    use super::check_dest_json;
    use workpen::CheckDestError;

    #[test]
    fn directory_and_io_keep_kind_and_path() {
        let directory = check_dest_json(
            3,
            &CheckDestError::Directory {
                path: "notes/secret".into(),
            },
        );
        assert_eq!(
            directory,
            r#"{"result":"denied","exit":3,"path":"notes/secret","matched":null,"kind":"directory"}"#
        );
        assert!(!directory.contains("\"path\":null"), "{directory}");
        assert!(!directory.contains("\"kind\":null"), "{directory}");

        let io = check_dest_json(3, &CheckDestError::Io("permission denied".into()));
        assert_eq!(
            io,
            r#"{"result":"denied","exit":3,"path":"permission denied","matched":null,"kind":"io"}"#
        );
        assert!(!io.contains("\"path\":null"), "{io}");
        assert!(!io.contains("\"kind\":null"), "{io}");
    }

    #[test]
    fn nul_and_non_utf8_keep_a_kind() {
        assert_eq!(
            check_dest_json(3, &CheckDestError::Nul),
            r#"{"result":"denied","exit":3,"path":null,"matched":null,"kind":"nul"}"#
        );
        assert_eq!(
            check_dest_json(3, &CheckDestError::NonUtf8),
            r#"{"result":"denied","exit":3,"path":null,"matched":null,"kind":"non_utf8"}"#
        );
    }
}

#[cfg(test)]
mod clt_python_stub_tests {
    #[cfg(target_os = "macos")]
    use super::APPLE_CLT_PYTHON_STUB;
    use super::RUN_HELP;
    #[cfg(target_os = "macos")]
    use std::path::Path;

    #[test]
    fn stub_message_names_the_stub_and_a_real_interpreter() {
        assert!(RUN_HELP.contains("/usr/bin/python3"));
        assert!(RUN_HELP.contains("Command Line Tools stub"));
        assert!(RUN_HELP.contains("python3 on PATH or Homebrew"));
        assert!(!RUN_HELP.contains("/Applications/Xcode.app"));
        assert!(
            RUN_HELP.contains("/Library/Developer/CommandLineTools/usr/bin/python3"),
            "{RUN_HELP}"
        );
        #[cfg(target_os = "macos")]
        {
            assert!(APPLE_CLT_PYTHON_STUB.contains("/usr/bin/python3"));
            assert!(APPLE_CLT_PYTHON_STUB.contains("Command Line Tools stub"));
            assert!(APPLE_CLT_PYTHON_STUB.contains("python3 on PATH or Homebrew"));
            assert!(!APPLE_CLT_PYTHON_STUB.contains("/Applications/Xcode.app"));
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn only_usr_bin_python_is_the_apple_stub() {
        assert!(super::is_apple_clt_python_stub(Path::new(
            "/usr/bin/python"
        )));
        assert!(super::is_apple_clt_python_stub(Path::new(
            "/usr/bin/python3"
        )));
        assert!(!super::is_apple_clt_python_stub(Path::new(
            "/opt/homebrew/bin/python3"
        )));
        assert!(!super::is_apple_clt_python_stub(Path::new("/usr/bin/git")));
        assert!(!super::is_apple_clt_python_stub(Path::new(
            "/Library/Developer/CommandLineTools/usr/bin/python3"
        )));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn resolve_rewrites_or_refuses_the_stub() {
        let cwd = Path::new("/");
        let clt = Path::new("/Library/Developer/CommandLineTools/usr/bin/python3");
        match super::resolve_child_program("/usr/bin/python3", cwd) {
            Ok(path) => {
                assert!(
                    clt.is_file(),
                    "rewrite must only happen when CLT python exists"
                );
                assert_eq!(path, clt, "rewrite must be the CLT interpreter");
            }
            Err(super::ChildProgramError::AppleCltPythonStub) => {
                assert!(
                    !clt.is_file(),
                    "CLT python exists, so /usr/bin/python3 must rewrite"
                );
            }
            Err(super::ChildProgramError::NotFound) => {
                panic!("/usr/bin/python3 must exist or refuse as a CLT stub")
            }
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn path_usr_bin_python3_maps_the_stub() {
        if !Path::new("/usr/bin/python3").is_file() {
            return;
        }
        let _g = PATH_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let old = std::env::var_os("PATH");
        // Isolated PATH so the first hit is the Apple stub. Restored below.
        unsafe { std::env::set_var("PATH", "/usr/bin") };
        let got = super::resolve_child_program("python3", Path::new("/"));
        unsafe {
            if let Some(old) = old {
                std::env::set_var("PATH", old);
            } else {
                std::env::remove_var("PATH");
            }
        }
        let clt = Path::new("/Library/Developer/CommandLineTools/usr/bin/python3");
        match got {
            Ok(path) => {
                assert!(clt.is_file(), "PATH stub rewrite needs CLT python");
                assert_eq!(path, clt);
            }
            Err(super::ChildProgramError::AppleCltPythonStub) => {
                assert!(
                    !clt.is_file(),
                    "PATH stub must rewrite when CLT python exists"
                );
            }
            Err(super::ChildProgramError::NotFound) => {
                panic!("PATH=/usr/bin python3 must find the stub")
            }
        }
    }

    #[cfg(target_os = "macos")]
    static PATH_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
}

#[cfg(test)]
mod doctor_probe_exit_tests {
    use super::{docker_doctor_exit, wslc_doctor_exit};
    use std::process::ExitCode;
    use workpen::{DockerDoctorReport, DoctorFacts};

    fn facts(kernel_supported: bool) -> DoctorFacts {
        DoctorFacts {
            kernel_supported,
            remount_available: Some(true),
            wfp_skipped: Some(true),
            setup_failed: false,
            docker_doctor_failed: false,
        }
    }

    fn report(probe_ok: bool) -> DockerDoctorReport {
        DockerDoctorReport {
            cli_present: probe_ok,
            host_override: false,
            daemon_up: probe_ok,
            image: "ubuntu:24.04".into(),
            image_present: probe_ok,
            cli_start: None,
        }
    }

    #[test]
    fn successful_probe_does_not_hide_kernel_facts() {
        let src = include_str!("main.rs");
        assert_eq!(
            src.matches("docker_doctor_exit(facts, &report)").count(),
            2,
            "docker return must call docker_doctor_exit"
        );
        assert_eq!(
            src.matches("wslc_doctor_exit(facts, failed)").count(),
            2,
            "wslc return must call wslc_doctor_exit"
        );
        let unlinked = src
            .split("println!(\"wslc-error: wslc sdk is not linked\");")
            .nth(1)
            .expect("unlinked wslc");
        let unlinked = unlinked
            .split("fn docker_doctor_exit")
            .next()
            .expect("tail");
        assert!(
            unlinked.contains("return Ok(ExitCode::from(1));"),
            "{unlinked}"
        );

        assert_eq!(
            docker_doctor_exit(facts(false), &report(true)),
            ExitCode::from(1)
        );
        assert_eq!(
            docker_doctor_exit(facts(true), &report(false)),
            ExitCode::from(1)
        );
        assert_eq!(
            docker_doctor_exit(facts(true), &report(true)),
            ExitCode::SUCCESS
        );
        let mut remount_down = facts(true);
        remount_down.remount_available = Some(false);
        assert_eq!(
            docker_doctor_exit(remount_down, &report(true)),
            ExitCode::from(1)
        );
        let mut setup_down = facts(true);
        setup_down.setup_failed = true;
        assert_eq!(
            docker_doctor_exit(setup_down, &report(true)),
            ExitCode::from(1)
        );
        assert_eq!(wslc_doctor_exit(facts(false), false), ExitCode::from(1));
        assert_eq!(wslc_doctor_exit(facts(true), true), ExitCode::from(1));
        assert_eq!(wslc_doctor_exit(facts(true), false), ExitCode::SUCCESS);
    }
}
