//! Docker CLI argv for [`crate::WindowsBackend::Docker`].
//!
//! These functions do not start `docker` and do not read the parent
//! environment. Checking the daemon would spawn a host child, so the
//! library does not do that. [`docker_preflight_error`] is the gate.
//! The default hook is not checked: the spawn path builds this argv,
//! returns [`super::KernelError::WindowsBackend`] with
//! `docker daemon was not confirmed`, and does not call
//! [`std::process::Command::new`]. A test can set the hook to down
//! (same refusal, no spawn) or up (Windows may then run `docker`).
//! The CLI can replace the hook with a real preflight later.
//!
//! Docker does not hide a secret file inside a read-write mount, and
//! it is not the default backend. A secret file that already lives in
//! a mounted read-write tree is visible in the guest.

use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicU8, Ordering};

use super::KernelError;

const DEFAULT_DOCKER_IMAGE: &str = "ubuntu:24.04";
const HOOK_NOT_CHECKED: u8 = 0;
const HOOK_DOWN: u8 = 1;
const HOOK_UP: u8 = 2;

static DOCKER_DAEMON_HOOK: AtomicU8 = AtomicU8::new(HOOK_NOT_CHECKED);

/// What the library believes about the Docker daemon.
///
/// Library builds stay [`Self::NotChecked`]. That is not a probe.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DockerDaemonHook {
    /// No probe has run. Spawn must not start `docker`.
    NotChecked,
    /// A test says the daemon is down. Spawn must not start `docker`.
    Down,
    /// A test says the daemon is up. Windows may start `docker`.
    Up,
}

/// Install [`DockerDaemonHook`]. Tests use this. The CLI can later.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn set_docker_daemon_hook(hook: DockerDaemonHook) {
    let value = match hook {
        DockerDaemonHook::NotChecked => HOOK_NOT_CHECKED,
        DockerDaemonHook::Down => HOOK_DOWN,
        DockerDaemonHook::Up => HOOK_UP,
    };
    DOCKER_DAEMON_HOOK.store(value, Ordering::Relaxed);
}

/// `Some` when the spawn path must not start a host `docker` process.
///
/// Not checked and down are both `Some`. Up is `None`.
pub(super) fn docker_preflight_error() -> Option<KernelError> {
    let detail = match DOCKER_DAEMON_HOOK.load(Ordering::Relaxed) {
        HOOK_DOWN => "docker daemon is down",
        HOOK_UP => return None,
        _ => "docker daemon was not confirmed",
    };
    Some(KernelError::WindowsBackend(detail.to_string()))
}

/// Inputs for [`docker_run_args`]. Paths are not opened.
pub(super) struct DockerRunArgs<'a> {
    pub workspace: &'a Path,
    pub write_roots: &'a [&'a Path],
    pub read_roots: &'a [&'a Path],
    pub network_blocked: bool,
    /// `None` selects `ubuntu:24.04`.
    pub image: Option<&'a str>,
    /// Explicit pairs only. `-e` keeps `PATH`, `LANG`, `LC_ALL`, and
    /// names that start with `WORKPEN_`. Every other name is dropped.
    /// The parent environment is not read.
    pub env: &'a [(&'a str, &'a str)],
    pub program: &'a str,
    pub args: &'a [&'a str],
}

/// `docker run --rm` argv, including the `docker` program name.
///
/// Read-write mounts are the workspace and `write_roots`. Read-only
/// mounts are `read_roots`. Network blocked adds `--network none`.
/// The argv has no Docker socket path and no `--privileged`.
/// Mounts, image names, and env values are refused when they name
/// `docker.sock`, `docker_engine`, `\\.\pipe\docker`, or a parent of
/// the daemon socket such as `/var/run`. `.`, `..`, `\\?\`, and
/// `\\.\` are normalized before the root check. `/`, `\`, and drive
/// roots (`/.`, `C:\foo\..`, `\\.\C:\`) are
/// [`KernelError::WindowsBackend`].
/// `cmd.exe /C` one script becomes `bash -lc`. A script that is only
/// a cmd builtin (`echo`, `dir`, `type`, `cd`, `set`) is
/// [`KernelError::WindowsBackend`]. `bash.exe -c` becomes `bash -lc`.
pub(super) fn docker_run_args(spec: &DockerRunArgs<'_>) -> Result<Vec<String>, KernelError> {
    let image = docker_image(spec.image)?;
    let command = container_command(spec.program, spec.args)?;
    let mut argv = vec!["docker".to_string(), "run".to_string(), "--rm".to_string()];
    let mut seen = Vec::new();
    push_mount(&mut argv, &mut seen, spec.workspace, "/work", "rw")?;
    for (index, root) in spec.write_roots.iter().enumerate() {
        let guest = format!("/mnt/write/{index}");
        push_mount(&mut argv, &mut seen, root, &guest, "rw")?;
    }
    for (index, root) in spec.read_roots.iter().enumerate() {
        let guest = format!("/mnt/read/{index}");
        push_mount(&mut argv, &mut seen, root, &guest, "ro")?;
    }
    if spec.network_blocked {
        argv.push("--network".to_string());
        argv.push("none".to_string());
    }
    for (name, value) in spec.env {
        if value.contains('\0') || value.contains('\n') {
            continue;
        }
        if is_daemon_socket_text(value) {
            return Err(KernelError::WindowsBackend(
                "docker socket is not passed in the environment".into(),
            ));
        }
        if !env_name_allowed(name) {
            continue;
        }
        argv.push("-e".to_string());
        argv.push(format!("{name}={value}"));
    }
    argv.push("-w".to_string());
    argv.push("/work".to_string());
    argv.push(image);
    argv.extend(command);
    Ok(argv)
}

/// Policy argv, then the daemon gate. `Err` means the caller must not
/// construct a host `docker` command.
pub(super) fn confirmed_docker_argv(
    policy: &super::KernelPolicy,
    cmd: &Command,
) -> Result<Vec<String>, KernelError> {
    let argv = docker_child_argv(policy, cmd)?;
    if let Some(err) = docker_preflight_error() {
        return Err(err);
    }
    Ok(argv)
}

fn docker_child_argv(
    policy: &super::KernelPolicy,
    cmd: &Command,
) -> Result<Vec<String>, KernelError> {
    let mut writes = Vec::new();
    let mut reads = Vec::new();
    for grant in policy.grants() {
        match grant.access {
            super::KernelAccess::ReadWrite => writes.push(grant.path.as_path()),
            super::KernelAccess::Read => reads.push(grant.path.as_path()),
        }
    }
    let Some(workspace) = writes.first().copied() else {
        return Err(KernelError::WindowsBackend(
            "docker backend needs a read-write workspace".into(),
        ));
    };
    let write_roots = if writes.len() > 1 { &writes[1..] } else { &[] };
    let env = explicit_env(cmd);
    let env_pairs: Vec<(&str, &str)> = env
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    let program = cmd
        .get_program()
        .to_str()
        .ok_or_else(|| KernelError::WindowsBackend("docker child program is not utf-8".into()))?;
    let mut owned_args = Vec::new();
    for arg in cmd.get_args() {
        let Some(arg) = arg.to_str() else {
            return Err(KernelError::WindowsBackend(
                "docker child argument is not utf-8".into(),
            ));
        };
        owned_args.push(arg.to_string());
    }
    let arg_refs: Vec<&str> = owned_args.iter().map(String::as_str).collect();
    docker_run_args(&DockerRunArgs {
        workspace,
        write_roots,
        read_roots: &reads,
        network_blocked: policy.network_blocked(),
        image: None,
        env: &env_pairs,
        program,
        args: &arg_refs,
    })
}

fn explicit_env(cmd: &Command) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (key, value) in cmd.get_envs() {
        let Some(key) = key.to_str() else {
            continue;
        };
        let Some(value) = value.and_then(|value| value.to_str()) else {
            continue;
        };
        out.push((key.to_string(), value.to_string()));
    }
    out
}

fn docker_image(image: Option<&str>) -> Result<String, KernelError> {
    let image = image.unwrap_or(DEFAULT_DOCKER_IMAGE);
    if image.is_empty()
        || image.chars().any(char::is_whitespace)
        || image.starts_with('-')
        || image.contains('\0')
        || is_daemon_socket_text(image)
    {
        return Err(KernelError::WindowsBackend(format!(
            "docker image is not usable: {image}"
        )));
    }
    Ok(image.to_string())
}

fn push_mount(
    argv: &mut Vec<String>,
    seen: &mut Vec<String>,
    host: &Path,
    guest: &str,
    mode: &str,
) -> Result<(), KernelError> {
    refuse_mount_path(host)?;
    let source = host.to_string_lossy().into_owned();
    if seen.iter().any(|existing| existing == &source) {
        return Ok(());
    }
    seen.push(source.clone());
    argv.push("-v".to_string());
    argv.push(format!("{source}:{guest}:{mode}"));
    Ok(())
}

fn refuse_mount_path(path: &Path) -> Result<(), KernelError> {
    if path.as_os_str().is_empty() {
        return Err(KernelError::WindowsBackend(
            "docker mount refuses drive root".into(),
        ));
    }
    let norm = normalize_mount(path);
    if is_rejected_root(&norm) {
        return Err(KernelError::WindowsBackend(format!(
            "docker mount refuses drive root {}",
            path.display()
        )));
    }
    if is_daemon_socket_text(&path.to_string_lossy()) || is_socket_parent(&norm) {
        return Err(KernelError::WindowsBackend(
            "docker socket is not mounted".into(),
        ));
    }
    Ok(())
}

/// Lexical form used for the root and socket-parent checks.
///
/// Slashes are `\`. `\\?\` and `\\.\` are removed. `.` is dropped and
/// `..` pops a component. The returned text is not what `-v` prints.
fn normalize_mount(path: &Path) -> String {
    let unified = path.to_string_lossy().replace('/', "\\");
    lexical_normalize(&strip_device_prefixes(&unified))
}

fn strip_device_prefixes(text: &str) -> String {
    let mut rest = text.to_string();
    loop {
        let lower = rest.to_ascii_lowercase();
        if lower.starts_with(r"\\?\") || lower.starts_with(r"\\.\") {
            rest = rest[4..].to_string();
            continue;
        }
        break;
    }
    rest
}

fn lexical_normalize(text: &str) -> String {
    if text.is_empty() {
        return "\\".to_string();
    }
    let bytes = text.as_bytes();
    let (drive, rest) = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        (Some(&text[..2]), &text[2..])
    } else {
        (None, text)
    };
    let absolute = drive.is_some() || rest.starts_with('\\');
    let mut parts: Vec<&str> = Vec::new();
    for comp in rest.split('\\') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            if parts.pop().is_none() && !absolute {
                parts.push("..");
            }
            continue;
        }
        parts.push(comp);
    }
    match drive {
        Some(letter) if parts.is_empty() => format!("{letter}\\"),
        Some(letter) => format!("{letter}\\{}", parts.join("\\")),
        None if absolute && parts.is_empty() => "\\".to_string(),
        None if absolute => format!("\\{}", parts.join("\\")),
        None if parts.is_empty() => ".".to_string(),
        None => parts.join("\\"),
    }
}

fn is_rejected_root(norm: &str) -> bool {
    if norm.is_empty() || norm == "\\" || norm == "/" {
        return true;
    }
    let path = Path::new(norm);
    super::is_drive_root(path) || is_slash_root(path)
}

/// `/` and `\`. A one-component relative path is not a drive root.
fn is_slash_root(path: &Path) -> bool {
    let text = path.to_string_lossy();
    let trimmed = text.trim_end_matches(['/', '\\']);
    trimmed.is_empty() && !text.is_empty()
}

fn is_socket_parent(norm: &str) -> bool {
    let slash = norm.replace('\\', "/").to_ascii_lowercase();
    let trimmed = slash.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        return false;
    }
    const SOCKETS: &[&str] = &[
        "/var/run/docker.sock",
        "/run/docker.sock",
        "/private/var/run/docker.sock",
    ];
    SOCKETS
        .iter()
        .any(|sock| sock.starts_with(trimmed) && sock.as_bytes().get(trimmed.len()) == Some(&b'/'))
}

fn is_daemon_socket_text(text: &str) -> bool {
    let unified = text.replace('/', "\\").to_ascii_lowercase();
    if unified.contains("docker.sock")
        || unified.contains("docker_engine")
        || unified.contains(r"\\.\pipe\docker")
        || unified.contains(r"\\?\pipe\docker")
    {
        return true;
    }
    let pipe = unified.trim_end_matches('\\');
    if pipe == r"\\.\pipe" || pipe == r"\\?\pipe" {
        return true;
    }
    let norm = lexical_normalize(&strip_device_prefixes(&unified));
    is_socket_parent(&norm)
}

/// `PATH`, `LANG`, `LC_ALL`, and a `WORKPEN_` prefix. Nothing else.
fn env_name_allowed(name: &str) -> bool {
    if name.is_empty() || name.contains('=') || name.contains('\0') || name.contains('\n') {
        return false;
    }
    if name.eq_ignore_ascii_case("PATH")
        || name.eq_ignore_ascii_case("LANG")
        || name.eq_ignore_ascii_case("LC_ALL")
    {
        return true;
    }
    name.get(.."WORKPEN_".len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("WORKPEN_"))
}

fn container_command(program: &str, args: &[&str]) -> Result<Vec<String>, KernelError> {
    if is_cmd_program(program) {
        let script = cmd_script(args)?;
        if script.trim().is_empty() {
            return Err(KernelError::WindowsBackend(
                "cmd.exe /C script is empty".into(),
            ));
        }
        if only_cmd_builtin(&script) {
            return Err(KernelError::WindowsBackend(
                "cmd builtin is not run in docker".into(),
            ));
        }
        return Ok(vec!["bash".to_string(), "-lc".to_string(), script]);
    }
    if is_bash_program(program) {
        let mut out = Vec::with_capacity(1 + args.len());
        out.push("bash".to_string());
        for arg in args {
            if *arg == "-c" {
                out.push("-lc".to_string());
            } else {
                out.push((*arg).to_string());
            }
        }
        return Ok(out);
    }
    let mut out = Vec::with_capacity(1 + args.len());
    out.push(program.to_string());
    out.extend(args.iter().map(|arg| (*arg).to_string()));
    Ok(out)
}

fn cmd_script(args: &[&str]) -> Result<String, KernelError> {
    let mut index = 0;
    if args
        .get(index)
        .is_some_and(|arg| arg.eq_ignore_ascii_case("/d"))
    {
        index += 1;
    }
    let Some(flag) = args.get(index) else {
        return Err(KernelError::WindowsBackend(
            "cmd.exe /C needs one script".into(),
        ));
    };
    if !flag.eq_ignore_ascii_case("/c") {
        return Err(KernelError::WindowsBackend(
            "cmd.exe /C needs one script".into(),
        ));
    }
    let Some(script) = args.get(index + 1) else {
        return Err(KernelError::WindowsBackend(
            "cmd.exe /C needs one script".into(),
        ));
    };
    if args.len() != index + 2 {
        return Err(KernelError::WindowsBackend(
            "cmd.exe /C needs one script".into(),
        ));
    }
    Ok((*script).to_string())
}

fn only_cmd_builtin(script: &str) -> bool {
    let script = script.trim();
    if script.is_empty() || script.contains('&') || script.contains('|') {
        return false;
    }
    let token = first_cmd_token(script);
    matches!(
        token.to_ascii_lowercase().as_str(),
        "echo" | "dir" | "type" | "cd" | "set"
    )
}

fn first_cmd_token(script: &str) -> &str {
    let script = script.trim().trim_start_matches('@').trim();
    let bytes = script.as_bytes();
    if bytes.first() == Some(&b'"') {
        let end = script[1..]
            .find('"')
            .map(|index| index + 1)
            .unwrap_or(script.len());
        return &script[1..end];
    }
    let end = script
        .find(|ch: char| ch.is_ascii_whitespace() || matches!(ch, '>' | '<'))
        .unwrap_or(script.len());
    &script[..end]
}

fn is_cmd_program(program: &str) -> bool {
    let base = base_name(program);
    base.eq_ignore_ascii_case("cmd") || base.eq_ignore_ascii_case("cmd.exe")
}

fn is_bash_program(program: &str) -> bool {
    let base = base_name(program);
    base.eq_ignore_ascii_case("bash") || base.eq_ignore_ascii_case("bash.exe")
}

fn base_name(program: &str) -> &str {
    program.rsplit(['/', '\\']).next().unwrap_or(program)
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::process::Command;

    use super::{
        DockerDaemonHook, DockerRunArgs, confirmed_docker_argv, docker_preflight_error,
        docker_run_args, set_docker_daemon_hook,
    };
    use crate::wrap::KernelError;

    const ALLOWED_ENV: &[(&str, &str)] = &[
        ("PATH", "/usr/bin"),
        ("LANG", "C"),
        ("LC_ALL", "C"),
        ("WORKPEN_TEST", "1"),
    ];

    fn cmd_at(
        workspace: &Path,
        write_roots: &[&Path],
        read_roots: &[&Path],
        program: &str,
        args: &[&str],
    ) -> Result<Vec<String>, KernelError> {
        docker_run_args(&DockerRunArgs {
            workspace,
            write_roots,
            read_roots,
            network_blocked: true,
            image: None,
            env: &[],
            program,
            args,
        })
    }

    fn sample(network_blocked: bool, env: &[(&str, &str)]) -> Vec<String> {
        let write_roots = [Path::new("/tmp/extra")];
        let read_roots = [Path::new("/usr")];
        docker_run_args(&DockerRunArgs {
            workspace: Path::new("/tmp/ws"),
            write_roots: &write_roots,
            read_roots: &read_roots,
            network_blocked,
            image: None,
            env,
            program: "cmd.exe",
            args: &["/C", "git status"],
        })
        .expect("argv")
    }

    #[test]
    fn network_blocked_contains_network_none() {
        let args = sample(true, ALLOWED_ENV);
        assert!(
            args.windows(2)
                .any(|pair| pair[0] == "--network" && pair[1] == "none"),
            "{args:?}"
        );
        let open = sample(false, ALLOWED_ENV);
        assert!(
            !open.iter().any(|arg| arg == "--network" || arg == "none"),
            "{open:?}"
        );
    }

    #[test]
    fn drive_root_is_windows_backend_error() {
        for path in [
            Path::new("/"),
            Path::new(r"\"),
            Path::new("/."),
            Path::new("/.."),
            Path::new(r"C:\"),
            Path::new("C:/"),
            Path::new(r"C:\."),
            Path::new(r"C:\.."),
            Path::new(r"C:\foo\.."),
            Path::new(r"\\?\C:\"),
            Path::new(r"\\.\C:\"),
        ] {
            let err = cmd_at(path, &[], &[], "cmd.exe", &["/C", "git status"])
                .expect_err("workspace drive root");
            assert!(
                matches!(err, KernelError::WindowsBackend(_)),
                "{path:?} {err}"
            );
        }
        let err = cmd_at(
            Path::new("/tmp/ws"),
            &[Path::new("/.")],
            &[],
            "cmd.exe",
            &["/C", "git status"],
        )
        .expect_err("write root");
        assert!(matches!(err, KernelError::WindowsBackend(_)), "{err}");
        let err = cmd_at(
            Path::new("/tmp/ws"),
            &[],
            &[Path::new(r"C:\foo\..")],
            "cmd.exe",
            &["/C", "git status"],
        )
        .expect_err("read root");
        assert!(matches!(err, KernelError::WindowsBackend(_)), "{err}");
    }

    #[test]
    fn args_do_not_contain_docker_sock_or_privileged() {
        let args = sample(true, ALLOWED_ENV);
        assert!(
            !args.iter().any(|arg| arg.contains("docker.sock")
                || arg.contains("docker_engine")
                || arg.contains("/var/run")
                || arg.to_ascii_lowercase().contains(r"\pipe\docker")),
            "{args:?}"
        );
        assert!(!args.iter().any(|arg| arg == "--privileged"), "{args:?}");
        assert_eq!(args[0], "docker");
        assert_eq!(args[1], "run");
        assert_eq!(args[2], "--rm");
        for path in [
            Path::new("/var/run/docker.sock"),
            Path::new("/var/run"),
            Path::new("/run"),
            Path::new(r"\\.\pipe\docker_engine"),
            Path::new(r"\\.\pipe\docker"),
            Path::new(r"\\.\pipe\dockerDesktopLinuxEngine"),
            Path::new("/tmp/docker_engine"),
        ] {
            let err =
                cmd_at(path, &[], &[], "cmd.exe", &["/C", "git status"]).expect_err("socket mount");
            assert!(
                matches!(err, KernelError::WindowsBackend(_)),
                "{path:?} {err}"
            );
        }
        let image_err = docker_run_args(&DockerRunArgs {
            workspace: Path::new("/tmp/ws"),
            write_roots: &[],
            read_roots: &[],
            network_blocked: true,
            image: Some("org/docker.sock:latest"),
            env: &[],
            program: "cmd.exe",
            args: &["/C", "git status"],
        })
        .expect_err("socket image");
        assert!(matches!(image_err, KernelError::WindowsBackend(_)));
        let env_err = docker_run_args(&DockerRunArgs {
            workspace: Path::new("/tmp/ws"),
            write_roots: &[],
            read_roots: &[],
            network_blocked: true,
            image: None,
            env: &[("PATH", r"\\.\pipe\docker_engine")],
            program: "cmd.exe",
            args: &["/C", "git status"],
        })
        .expect_err("socket env");
        assert!(matches!(env_err, KernelError::WindowsBackend(_)));
        let parent_env = docker_run_args(&DockerRunArgs {
            workspace: Path::new("/tmp/ws"),
            write_roots: &[],
            read_roots: &[],
            network_blocked: true,
            image: None,
            env: &[("WORKPEN_TEST", "/var/run")],
            program: "cmd.exe",
            args: &["/C", "git status"],
        })
        .expect_err("socket parent env");
        assert!(matches!(parent_env, KernelError::WindowsBackend(_)));
    }

    #[test]
    fn env_is_fixed_allowlist_not_a_secret_dump() {
        let mut env = ALLOWED_ENV.to_vec();
        env.push(("FOO", "bar"));
        env.push(("HOME", "/Users/me"));
        env.push(("SSH_AUTH_SOCK", "/tmp/agent.sock"));
        env.push(("DOCKER_HOST", "tcp://127.0.0.1:2375"));
        env.push(("GIT_ASKPASS", "/tmp/askpass"));
        env.push(("KUBECONFIG", "/tmp/kube"));
        env.push(("AWS_SECRET_ACCESS_KEY", "parent-secret-value"));
        env.push(("OPENAI_API_KEY", "sk-parent"));
        env.push(("MY_PASSWORD", "hunter2"));
        env.push(("LD_PRELOAD", "/tmp/libevil.so"));
        let args = sample(true, &env);
        let passed: Vec<&str> = args
            .windows(2)
            .filter(|pair| pair[0] == "-e")
            .map(|pair| pair[1].as_str())
            .collect();
        assert_eq!(
            passed,
            vec!["PATH=/usr/bin", "LANG=C", "LC_ALL=C", "WORKPEN_TEST=1",]
        );
        let flat = args.join("\n");
        for secret in [
            "FOO",
            "HOME",
            "SSH_AUTH_SOCK",
            "DOCKER_HOST",
            "GIT_ASKPASS",
            "KUBECONFIG",
            "parent-secret-value",
            "sk-parent",
            "hunter2",
            "AWS_SECRET_ACCESS_KEY",
            "OPENAI_API_KEY",
            "MY_PASSWORD",
            "LD_PRELOAD",
            "libevil",
            "/Users/me",
            "tcp://127.0.0.1:2375",
        ] {
            assert!(
                !flat.contains(secret),
                "docker argv copied a denied env name or value"
            );
        }
    }

    #[test]
    fn mounts_modes_and_default_image() {
        let args = sample(true, ALLOWED_ENV);
        assert_eq!(
            args,
            vec![
                "docker",
                "run",
                "--rm",
                "-v",
                "/tmp/ws:/work:rw",
                "-v",
                "/tmp/extra:/mnt/write/0:rw",
                "-v",
                "/usr:/mnt/read/0:ro",
                "--network",
                "none",
                "-e",
                "PATH=/usr/bin",
                "-e",
                "LANG=C",
                "-e",
                "LC_ALL=C",
                "-e",
                "WORKPEN_TEST=1",
                "-w",
                "/work",
                "ubuntu:24.04",
                "bash",
                "-lc",
                "git status",
            ]
        );
        let custom = docker_run_args(&DockerRunArgs {
            workspace: Path::new("/tmp/ws"),
            write_roots: &[],
            read_roots: &[],
            network_blocked: false,
            image: Some("debian:12"),
            env: &[],
            program: "cmd",
            args: &["/C", "git status"],
        })
        .expect("image");
        assert!(custom.iter().any(|arg| arg == "debian:12"), "{custom:?}");
        assert!(!custom.iter().any(|arg| arg == "ubuntu:24.04"));
    }

    #[test]
    fn cmd_builtin_is_refused_and_bash_exe_c_becomes_bash_lc() {
        for body in [
            "echo",
            "echo hi",
            "dir",
            "dir /b",
            "type notes.md",
            "cd",
            r"cd /d C:\temp",
            "set",
            "SET NAME=1",
        ] {
            let err = cmd_at(
                Path::new("/tmp/ws"),
                &[],
                &[],
                r"C:\Windows\System32\cmd.exe",
                &["/C", body],
            )
            .expect_err(body);
            match err {
                KernelError::WindowsBackend(detail) => {
                    assert_eq!(detail, "cmd builtin is not run in docker", "{body}");
                }
                other => panic!("{body} {other}"),
            }
        }
        let chained = cmd_at(
            Path::new("/tmp/ws"),
            &[],
            &[],
            "cmd.exe",
            &["/C", "echo hi && git status"],
        )
        .expect("chain is not only a builtin");
        assert_eq!(
            &chained[chained.len() - 3..],
            ["bash", "-lc", "echo hi && git status"]
        );
        let bash = cmd_at(
            Path::new("/tmp/ws"),
            &[],
            &[],
            r"C:\Program Files\Git\bin\bash.exe",
            &["-c", "git status"],
        )
        .expect("bash");
        assert_eq!(&bash[bash.len() - 3..], ["bash", "-lc", "git status"]);
    }

    #[test]
    fn unconfirmed_daemon_does_not_spawn() {
        struct ResetHook;
        impl Drop for ResetHook {
            fn drop(&mut self) {
                set_docker_daemon_hook(DockerDaemonHook::NotChecked);
            }
        }
        let _reset = ResetHook;

        match docker_preflight_error() {
            Some(KernelError::WindowsBackend(detail)) => {
                assert_eq!(detail, "docker daemon was not confirmed");
            }
            other => panic!("default hook {other:?}"),
        }

        let dir = tempfile::tempdir().expect("temp");
        let policy =
            super::super::process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        let mut cmd = Command::new("bash");
        cmd.args(["-c", "true"]);
        match confirmed_docker_argv(&policy, &cmd) {
            Err(KernelError::WindowsBackend(detail)) => {
                assert_eq!(detail, "docker daemon was not confirmed");
            }
            other => panic!("unconfirmed spawn gate {other:?}"),
        }

        set_docker_daemon_hook(DockerDaemonHook::Down);
        match docker_preflight_error() {
            Some(KernelError::WindowsBackend(detail)) => {
                assert_eq!(detail, "docker daemon is down");
            }
            other => panic!("down hook {other:?}"),
        }
        match confirmed_docker_argv(&policy, &cmd) {
            Err(KernelError::WindowsBackend(detail)) => {
                assert_eq!(detail, "docker daemon is down");
            }
            other => panic!("down hook still built a spawn {other:?}"),
        }

        set_docker_daemon_hook(DockerDaemonHook::Up);
        assert!(docker_preflight_error().is_none());
        let argv = confirmed_docker_argv(&policy, &cmd).expect("hook up returns argv only");
        assert!(
            argv.windows(2)
                .any(|pair| pair[0] == "--network" && pair[1] == "none"),
            "{argv:?}"
        );
        assert!(
            !argv.iter().any(|arg| arg.contains("docker.sock")),
            "{argv:?}"
        );
        assert!(!argv.iter().any(|arg| arg == "--privileged"), "{argv:?}");
        assert_eq!(argv[0], "docker");
    }
}
