//! Docker CLI argv for [`crate::WindowsBackend::Docker`].
//!
//! `docker_run_args` and `docker_child_argv` do not start `docker`.
//! [`confirmed_docker_argv`] builds that argv and then applies the test
//! hook. It does not probe. Spawn probes only when the hook is
//! `NotChecked`, and only after argv policy succeeds.
//!
//! A read-write mount does not hide a secret file inside it. A later
//! read-only bind of an empty file or directory covers that name, or
//! the child is not started. `--pull never` does not download an image.
//! Docker is not the default backend.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::Duration;

use super::{KernelError, KernelPolicy};

const GUEST_DOTENV_AMD64: &[u8] = include_bytes!("../../guest_dotenv_amd64.so");
const GUEST_DOTENV_ARM64: &[u8] = include_bytes!("../../guest_dotenv_arm64.so");
const GUEST_GUARD_AMD64: &[u8] = include_bytes!("../../guest_guard_amd64");
const GUEST_GUARD_ARM64: &[u8] = include_bytes!("../../guest_guard_arm64");
const DEFAULT_DOCKER_IMAGE: &str = "ubuntu:24.04";
const DOCKER_ARGV_LIMIT: usize = 30_000;
const HOOK_NOT_CHECKED: u8 = 0;
const HOOK_DOWN: u8 = 1;
const HOOK_UP: u8 = 2;

static DOCKER_DAEMON_HOOK: AtomicU8 = AtomicU8::new(HOOK_NOT_CHECKED);
static DOCKER_SEQ: AtomicU64 = AtomicU64::new(1);

const HOST_OVERRIDE_NAMES: &[&str] = &[
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "DOCKER_CONFIG",
    "DOCKER_CERT_PATH",
];

/// What the library believes about the Docker daemon.
///
/// Library builds stay [`Self::NotChecked`]. That is not a probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DockerDaemonHook {
    /// No probe has run. Spawn probes. [`confirmed_docker_argv`] refuses.
    NotChecked,
    /// A test says the daemon is down. Spawn must not start `docker`.
    Down,
    /// A test says the daemon is up. Spawn may start `docker` without probing.
    Up,
}

/// Install [`DockerDaemonHook`]. Tests use this. Spawn does not store `Up`.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn set_docker_daemon_hook(hook: DockerDaemonHook) {
    let value = match hook {
        DockerDaemonHook::NotChecked => HOOK_NOT_CHECKED,
        DockerDaemonHook::Down => HOOK_DOWN,
        DockerDaemonHook::Up => HOOK_UP,
    };
    DOCKER_DAEMON_HOOK.store(value, Ordering::Relaxed);
}

fn daemon_hook() -> DockerDaemonHook {
    match DOCKER_DAEMON_HOOK.load(Ordering::Relaxed) {
        HOOK_DOWN => DockerDaemonHook::Down,
        HOOK_UP => DockerDaemonHook::Up,
        _ => DockerDaemonHook::NotChecked,
    }
}

/// `Some` when [`confirmed_docker_argv`] must not return argv.
///
/// Not checked and down are both `Some`. Up is `None`. No spawn.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn docker_preflight_error() -> Option<KernelError> {
    let detail = match daemon_hook() {
        DockerDaemonHook::Down => "docker daemon is down",
        DockerDaemonHook::Up => return None,
        DockerDaemonHook::NotChecked => "docker daemon was not confirmed",
    };
    Some(KernelError::WindowsBackend(detail.to_string()))
}

/// One file grant mounted outside the directory binds.
pub(super) struct DockerFileMount {
    pub host: PathBuf,
    pub readonly: bool,
}

/// A guest path covered by an empty read-only bind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DockerExclusion {
    pub guest: String,
    pub kind: DockerExclusionKind,
}

/// Empty file or empty directory under the hide directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DockerExclusionKind {
    File,
    Dir,
}

/// Inputs for [`docker_run_args`]. Paths are not opened.
pub(super) struct DockerRunArgs<'a> {
    pub workspace: &'a Path,
    pub workspace_readonly: bool,
    pub write_roots: &'a [PathBuf],
    pub read_roots: &'a [PathBuf],
    pub file_mounts: &'a [DockerFileMount],
    pub exclusions: &'a [DockerExclusion],
    pub network_blocked: bool,
    pub image: Option<&'a str>,
    pub user: Option<&'a str>,
    pub name: &'a str,
    pub workdir: &'a str,
    pub hide_dir: &'a Path,
    /// Explicit pairs only. Inherited process env is not read.
    pub env: &'a [(&'a str, &'a str)],
    pub program: &'a str,
    pub args: &'a [&'a str],
}

/// Open-network `docker run` argv. True when that argv selects `--network host`.
#[cfg(feature = "jail-corpus")]
pub(crate) fn open_docker_argv_uses_host_network() -> Result<bool, super::KernelError> {
    let env = [("PATH", "/usr/bin")];
    let args = docker_run_args(&DockerRunArgs {
        workspace: std::path::Path::new("/tmp/ws"),
        workspace_readonly: false,
        write_roots: &[],
        read_roots: &[],
        file_mounts: &[],
        exclusions: &[],
        network_blocked: false,
        image: None,
        user: None,
        name: "workpen-corpus",
        workdir: "/work",
        hide_dir: std::path::Path::new("/tmp/hide"),
        env: &env,
        program: "bash",
        args: &["-lc", "true"],
    })?;
    Ok(args
        .windows(2)
        .any(|pair| pair[0] == "--network" && pair[1] == "host"))
}

/// Directory and file binds `policy` would hand to `docker run`.
///
/// Does not create the hide directory and does not probe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DockerMountPlan {
    /// Image name after validation.
    pub image: String,
    /// True when argv will contain `--network none`.
    pub network_blocked: bool,
    /// Workspace, extra roots, and file grants. Not exclusions.
    pub mounts: Vec<DockerPlannedMount>,
    /// Read-only empty binds. Not a property of the read-write mount.
    pub exclusions: Vec<DockerExclusion>,
}

/// One bind that is not an exclusion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DockerPlannedMount {
    /// Guest path (`/work`, `/mnt/write/0`, ...).
    pub guest: String,
    /// Host path, not simplified.
    pub host: PathBuf,
    /// `readonly` on the mount.
    pub readonly: bool,
}

/// `docker run --rm` argv, including the `docker` program name.
///
/// No spawn and no parent-environment read. See the module docs for
/// the option order.
#[cfg_attr(all(not(windows), not(test)), allow(dead_code))]
pub(super) fn docker_run_args(spec: &DockerRunArgs<'_>) -> Result<Vec<String>, KernelError> {
    docker_run_args_limited(spec, DOCKER_ARGV_LIMIT)
}

/// [`docker_run_args`] with an explicit joined-argv cap.
#[cfg_attr(all(not(windows), not(test)), allow(dead_code))]
pub(super) fn docker_run_args_limited(
    spec: &DockerRunArgs<'_>,
    limit: usize,
) -> Result<Vec<String>, KernelError> {
    let image = docker_image(spec.image)?;
    let command = container_command(spec.program, spec.args)?;
    if !container_name_ok(spec.name) {
        return Err(backend("docker argv is missing the docker program"));
    }
    if let Some(user) = spec.user
        && !docker_user_ok(user)
    {
        return Err(backend(format!("docker user is not usable: {user}")));
    }
    let mut argv = vec![
        "docker".to_string(),
        "run".to_string(),
        "--rm".to_string(),
        "--name".to_string(),
        spec.name.to_string(),
        "--pull".to_string(),
        "never".to_string(),
        "--read-only".to_string(),
        "--cap-drop".to_string(),
        "ALL".to_string(),
        "--security-opt".to_string(),
        "no-new-privileges".to_string(),
        "--pids-limit".to_string(),
        "256".to_string(),
        "--label".to_string(),
        "workpen=1".to_string(),
        "--tmpfs".to_string(),
        "/tmp:rw,nosuid,nodev,size=67108864".to_string(),
        "--tmpfs".to_string(),
        "/run:rw,noexec,nosuid,nodev,size=16777216".to_string(),
    ];
    push_bind(&mut argv, spec.workspace, "/work", spec.workspace_readonly)?;
    for (index, root) in spec.write_roots.iter().enumerate() {
        push_bind(&mut argv, root, &format!("/mnt/write/{index}"), false)?;
    }
    for (index, root) in spec.read_roots.iter().enumerate() {
        push_bind(&mut argv, root, &format!("/mnt/read/{index}"), true)?;
    }
    for (index, file) in spec.file_mounts.iter().enumerate() {
        push_bind(
            &mut argv,
            &file.host,
            &format!("/mnt/file/{index}"),
            file.readonly,
        )?;
    }
    let mut files = 0usize;
    let mut dirs = 0usize;
    for exclusion in spec.exclusions {
        let node = match exclusion.kind {
            DockerExclusionKind::File => {
                let node = format!("f{files}");
                files += 1;
                node
            }
            DockerExclusionKind::Dir => {
                let node = format!("d{dirs}");
                dirs += 1;
                node
            }
        };
        push_bind(&mut argv, &spec.hide_dir.join(node), &exclusion.guest, true)?;
    }
    argv.push("--network".to_string());
    argv.push(if spec.network_blocked { "none" } else { "host" }.to_string());
    if let Some(user) = spec.user {
        argv.push("--user".to_string());
        argv.push(user.to_string());
    }
    argv.push("-e".to_string());
    argv.push("HOME=/tmp".to_string());
    argv.push("-e".to_string());
    argv.push("TMPDIR=/tmp".to_string());
    for (name, value) in spec.env {
        push_env(&mut argv, name, value)?;
    }
    argv.push("-w".to_string());
    argv.push(spec.workdir.to_string());
    let entry = command
        .first()
        .cloned()
        .ok_or_else(|| backend("docker child program is a windows path"))?;
    argv.push("--entrypoint".to_string());
    argv.push(entry);
    argv.push(image);
    argv.extend(command.into_iter().skip(1));
    let joined = argv.join(" ");
    if joined.len() > limit {
        return Err(backend("docker dest-deny path is not excluded"));
    }
    Ok(argv)
}

/// Policy argv, then the daemon hook. `Err` means the caller must not
/// construct a host `docker` command. This does not probe.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn confirmed_docker_argv(
    policy: &KernelPolicy,
    cmd: &Command,
) -> Result<Vec<String>, KernelError> {
    let argv = docker_child_argv(policy, cmd)?;
    if let Some(err) = docker_preflight_error() {
        return Err(err);
    }
    Ok(argv)
}

/// Mounts and exclusions for `policy`. No hide files and no probe.
pub fn docker_mount_plan(policy: &KernelPolicy) -> Result<DockerMountPlan, KernelError> {
    plan_mounts(policy).map(|planned| DockerMountPlan {
        image: policy.docker_image().to_string(),
        network_blocked: policy.network_blocked(),
        mounts: planned.mounts,
        exclusions: planned.exclusions,
    })
}

/// Plain `policy` lines for a Docker backend. No spawn.
pub fn docker_policy_lines(policy: &KernelPolicy) -> Result<Vec<String>, KernelError> {
    let plan = docker_mount_plan(policy)?;
    let mut lines = vec![format!("docker-image: {}", plan.image)];
    for mount in &plan.mounts {
        let mode = if mount.readonly { "ro" } else { "rw" };
        lines.push(format!(
            "docker-mount: {} {mode} {}",
            mount.guest,
            mount.host.display()
        ));
    }
    for exclusion in &plan.exclusions {
        lines.push(format!("docker-exclude: {}", exclusion.guest));
    }
    let network = if plan.network_blocked {
        "blocked"
    } else {
        "open"
    };
    lines.push(format!("docker-network: {network}"));
    Ok(lines)
}

#[cfg_attr(all(not(windows), not(test)), allow(dead_code))]
pub(super) fn docker_child_argv(
    policy: &KernelPolicy,
    cmd: &Command,
) -> Result<Vec<String>, KernelError> {
    if let Some(program) = cmd.get_program().to_str() {
        refuse_host_tool(program)?;
    }
    let planned = plan_mounts(policy)?;
    let (name, hide_dir) = next_identity();
    let workdir = guest_workdir(cmd.get_current_dir(), &planned.mounts)?;
    let env = some_env(cmd);
    let env_pairs: Vec<(&str, &str)> = env
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    let program = cmd
        .get_program()
        .to_str()
        .ok_or_else(|| backend("docker child program is not utf-8"))?;
    refuse_host_tool(program)?;
    let mut owned_args = Vec::new();
    for arg in cmd.get_args() {
        let Some(arg) = arg.to_str() else {
            return Err(backend("docker child argument is not utf-8"));
        };
        owned_args.push(arg.to_string());
    }
    let arg_refs: Vec<&str> = owned_args.iter().map(String::as_str).collect();
    let workspace = planned
        .mounts
        .iter()
        .find(|mount| mount.guest == "/work")
        .map(|mount| mount.host.clone())
        .ok_or_else(|| backend("docker backend needs a workspace"))?;
    let write_roots: Vec<PathBuf> = planned
        .mounts
        .iter()
        .filter(|mount| mount.guest.starts_with("/mnt/write/"))
        .map(|mount| mount.host.clone())
        .collect();
    let read_roots: Vec<PathBuf> = planned
        .mounts
        .iter()
        .filter(|mount| mount.guest.starts_with("/mnt/read/"))
        .map(|mount| mount.host.clone())
        .collect();
    let file_mounts: Vec<DockerFileMount> = planned
        .mounts
        .iter()
        .filter(|mount| mount.guest.starts_with("/mnt/file/"))
        .map(|mount| DockerFileMount {
            host: mount.host.clone(),
            readonly: mount.readonly,
        })
        .collect();
    let workspace_readonly = planned
        .mounts
        .iter()
        .find(|mount| mount.guest == "/work")
        .is_some_and(|mount| mount.readonly);
    docker_run_args(&DockerRunArgs {
        workspace: &workspace,
        workspace_readonly,
        write_roots: &write_roots,
        read_roots: &read_roots,
        file_mounts: &file_mounts,
        exclusions: &planned.exclusions,
        network_blocked: policy.network_blocked(),
        image: Some(policy.docker_image()),
        user: policy.docker_user(),
        name: &name,
        workdir: &workdir,
        hide_dir: &hide_dir,
        env: &env_pairs,
        program,
        args: &arg_refs,
    })
}

struct Planned {
    mounts: Vec<DockerPlannedMount>,
    exclusions: Vec<DockerExclusion>,
}

fn plan_mounts(policy: &KernelPolicy) -> Result<Planned, KernelError> {
    if policy.network_proxy_port().is_some() {
        return Err(backend("docker backend does not grant a proxy port"));
    }
    if !policy.write_denies().is_empty() {
        return Err(backend("docker backend does not grant a write deny"));
    }
    if !policy.create_files().is_empty() {
        return Err(backend("docker backend does not grant create-files"));
    }
    let mut seen: Vec<PathBuf> = Vec::new();
    let mut mounts = Vec::new();
    let mut write_index = 0usize;
    let mut read_index = 0usize;
    let mut file_index = 0usize;
    let mut workspace_taken = false;
    let mut dir_hosts: Vec<(String, PathBuf, String)> = Vec::new();
    for grant in policy.grants() {
        if super::is_null_grant(&grant.path) {
            continue;
        }
        if grant.access == super::KernelAccess::Read && is_docker_system_read(&grant.path) {
            continue;
        }
        refuse_mount_path(&grant.path)?;
        let norm = normalize_mount(&grant.path);
        if mount_already_seen(&seen, &grant.path) {
            continue;
        }
        let is_dir = grant_is_directory(&grant.path);
        if is_dir {
            let readonly = grant.access == super::KernelAccess::Read;
            let guest = if !workspace_taken {
                workspace_taken = true;
                "/work".to_string()
            } else if readonly {
                let guest = format!("/mnt/read/{read_index}");
                read_index += 1;
                guest
            } else {
                let guest = format!("/mnt/write/{write_index}");
                write_index += 1;
                guest
            };
            seen.push(grant.path.clone());
            dir_hosts.push((norm, grant.path.clone(), guest.clone()));
            mounts.push(DockerPlannedMount {
                guest,
                host: grant.path.clone(),
                readonly,
            });
        } else {
            if dir_hosts
                .iter()
                .any(|(parent, _, _)| strictly_inside(&norm, parent))
            {
                seen.push(grant.path.clone());
                continue;
            }
            let guest = format!("/mnt/file/{file_index}");
            file_index += 1;
            seen.push(grant.path.clone());
            mounts.push(DockerPlannedMount {
                guest,
                host: grant.path.clone(),
                readonly: grant.access == super::KernelAccess::Read,
            });
        }
    }
    if !workspace_taken {
        return Err(backend("docker backend needs a workspace"));
    }
    let _ = file_index;
    let mut exclusions = Vec::new();
    for deny in policy.dest_denies() {
        add_dest_exclusion(&dir_hosts, deny.path.as_path(), &mut exclusions)?;
    }
    for (norm, host, guest) in &dir_hosts {
        for (name, is_dir) in super::occupy_basenames(policy.deny_policy().globs()) {
            let host_path = host.join(&name);
            if policy.grants().iter().any(|grant| {
                !grant_is_directory(&grant.path)
                    && super::same_existing_path(&grant.path, &host_path)
            }) {
                continue;
            }
            let rel_norm = format!("{norm}\\{name}");
            if exclusions
                .iter()
                .any(|exclusion| exclusion.guest == guest_join(guest, &name))
            {
                continue;
            }
            let _ = rel_norm;
            if host_path.as_os_str().is_empty() {
                return Err(backend("docker dest-deny path is not excluded"));
            }
            let kind = occupy_kind(&host_path, is_dir)?;
            let Some(kind) = kind else {
                continue;
            };
            let guest_path = guest_join(guest, &name);
            if guest_escapes(guest, &name) {
                return Err(backend("docker dest-deny path is not excluded"));
            }
            exclusions.push(DockerExclusion {
                guest: guest_path,
                kind,
            });
        }
    }
    Ok(Planned { mounts, exclusions })
}

fn add_dest_exclusion(
    dirs: &[(String, PathBuf, String)],
    secret: &Path,
    out: &mut Vec<DockerExclusion>,
) -> Result<(), KernelError> {
    let secret_norm = normalize_mount(secret);
    let mut containers: Vec<&(String, PathBuf, String)> = dirs
        .iter()
        .filter(|(norm, _, _)| norm_eq(&secret_norm, norm) || strictly_inside(&secret_norm, norm))
        .collect();
    if containers.is_empty() {
        return Ok(());
    }
    containers.sort_by_key(|(norm, _, _)| std::cmp::Reverse(norm.len()));
    for (norm, _, guest) in containers {
        if norm_eq(&secret_norm, norm) {
            return Err(backend("docker dest-deny path is not excluded"));
        }
        let rel = secret_norm[norm.len()..].trim_start_matches('\\');
        if rel.is_empty() || rel.split('\\').any(|part| part.is_empty() || part == "..") {
            return Err(backend("docker dest-deny path is not excluded"));
        }
        let guest_path = format!("{}/{}", guest.trim_end_matches('/'), rel.replace('\\', "/"));
        if out.iter().any(|existing| existing.guest == guest_path) {
            continue;
        }
        let kind = match std::fs::symlink_metadata(secret) {
            Ok(meta) if meta.file_type().is_dir() => DockerExclusionKind::Dir,
            Ok(_) => DockerExclusionKind::File,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(backend("docker dest-deny path is not excluded")),
        };
        out.push(DockerExclusion {
            guest: guest_path,
            kind,
        });
    }
    Ok(())
}

fn occupy_kind(path: &Path, occupy_dir: bool) -> Result<Option<DockerExclusionKind>, KernelError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_dir() => Ok(Some(DockerExclusionKind::Dir)),
        Ok(_) => Ok(Some(DockerExclusionKind::File)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Some(if occupy_dir {
            DockerExclusionKind::Dir
        } else {
            DockerExclusionKind::File
        })),
        Err(_) => Err(backend("docker dest-deny path is not excluded")),
    }
}

fn guest_join(guest: &str, name: &str) -> String {
    format!(
        "{}/{}",
        guest.trim_end_matches('/'),
        name.replace('\\', "/")
    )
}

fn guest_escapes(guest: &str, name: &str) -> bool {
    let _ = guest;
    name.split(['/', '\\']).any(|part| part == "..")
}

/// `is_system_read_extra` compares the grant path to `system_read_dirs`.
/// Windows grants are `\\?\` paths, so the prefix does not match.
/// Normalize both sides here. Do not change the token jail's check.
fn path_is_system_read(path: &Path) -> bool {
    if super::is_system_read_extra(path) {
        return true;
    }
    let norm = normalize_mount(path);
    super::system_read_dirs().iter().any(|dir| {
        let other = normalize_mount(dir);
        norm_eq(&norm, &other) || strictly_inside(&norm, &other)
    })
}

fn is_docker_system_read(path: &Path) -> bool {
    if path_is_system_read(path) {
        return true;
    }
    // macOS grants both `/etc` and canonical `/private/etc`. The public
    // path is in the system list. The firmlink must not become a bind.
    #[cfg(unix)]
    if let Some(alias) = super::firmlink_alias(path) {
        return path_is_system_read(&alias);
    }
    false
}

fn grant_is_directory(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|meta| meta.file_type().is_dir())
        .unwrap_or(false)
}

fn mount_already_seen(seen: &[PathBuf], path: &Path) -> bool {
    let norm = normalize_mount(path);
    seen.iter().any(|existing| {
        norm_eq(&normalize_mount(existing), &norm) || super::same_existing_path(existing, path)
    })
}

fn strictly_inside(child: &str, parent: &str) -> bool {
    let parent = parent.trim_end_matches('\\');
    if parent.is_empty() || child.len() <= parent.len() {
        return false;
    }
    let Some(prefix) = child.get(..parent.len()) else {
        return false;
    };
    if !norm_eq(prefix, parent) {
        return false;
    }
    child.as_bytes().get(parent.len()) == Some(&b'\\')
}

fn strip_private_prefix(text: &str) -> String {
    let prefix = "\\private\\";
    if text.len() >= prefix.len() && text[..prefix.len()].eq_ignore_ascii_case(prefix) {
        return text[prefix.len() - 1..].to_string();
    }
    text.to_string()
}

fn norm_eq(left: &str, right: &str) -> bool {
    #[cfg(windows)]
    {
        left.eq_ignore_ascii_case(right)
    }
    #[cfg(not(windows))]
    {
        left == right
    }
}

fn guest_workdir(
    current: Option<&Path>,
    mounts: &[DockerPlannedMount],
) -> Result<String, KernelError> {
    let Some(current) = current else {
        return Ok("/work".to_string());
    };
    let current_norm = strip_private_prefix(&normalize_mount(current));
    let mut best: Option<(usize, &DockerPlannedMount)> = None;
    for mount in mounts {
        let source = strip_private_prefix(&normalize_mount(&mount.host));
        let inside = norm_eq(&current_norm, &source) || strictly_inside(&current_norm, &source);
        if !inside {
            continue;
        }
        if best.map(|(len, _)| source.len() > len).unwrap_or(true) {
            best = Some((source.len(), mount));
        }
    }
    let Some((_, mount)) = best else {
        return Err(backend("docker working directory is outside the mounts"));
    };
    let source = strip_private_prefix(&normalize_mount(&mount.host));
    if norm_eq(&current_norm, &source) {
        return Ok(mount.guest.clone());
    }
    let rel = current_norm[source.len()..]
        .trim_start_matches('\\')
        .replace('\\', "/");
    if rel.split('/').any(|part| part.is_empty() || part == "..") {
        return Err(backend("docker dest-deny path is not excluded"));
    }
    Ok(format!("{}/{}", mount.guest.trim_end_matches('/'), rel))
}

fn some_env(cmd: &Command) -> Vec<(String, String)> {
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

fn next_identity() -> (String, PathBuf) {
    let seq = DOCKER_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let name = format!("workpen-{pid}-{seq}");
    let hide = std::env::temp_dir().join(format!("workpen-docker-hide-{pid}-{seq}"));
    (name, hide)
}

fn container_name_ok(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphanumeric())
        && chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-'))
}

fn docker_user_ok(user: &str) -> bool {
    let mut parts = user.split(':');
    let Some(uid) = parts.next() else {
        return false;
    };
    let gid = parts.next();
    if parts.next().is_some() {
        return false;
    }
    numeric_id(uid) && gid.map(numeric_id).unwrap_or(true)
}

fn numeric_id(text: &str) -> bool {
    (1..=10).contains(&text.len()) && text.chars().all(|ch| ch.is_ascii_digit())
}

fn push_bind(
    argv: &mut Vec<String>,
    host: &Path,
    guest: &str,
    readonly: bool,
) -> Result<(), KernelError> {
    refuse_mount_path(host)?;
    if guest.is_empty() || guest.contains([',', '=', '\0', '\n']) {
        return Err(backend("docker mount path is not usable"));
    }
    let source = dunce::simplified(host).to_string_lossy().into_owned();
    if source.is_empty()
        || source.contains('\0')
        || source.contains('\n')
        || source.contains(',')
        || source.contains('=')
    {
        return Err(backend("docker mount path is not usable"));
    }
    let mut spec = format!("type=bind,source={source},target={guest}");
    if readonly {
        spec.push_str(",readonly");
    }
    argv.push("--mount".to_string());
    argv.push(spec);
    Ok(())
}

fn push_env(argv: &mut Vec<String>, name: &str, value: &str) -> Result<(), KernelError> {
    if name.contains('\0') || name.contains('\n') || value.contains('\0') || value.contains('\n') {
        return Err(backend("docker env value is not usable"));
    }
    if is_daemon_socket_text(value) {
        return Err(backend("docker socket is not passed in the environment"));
    }
    if !env_name_allowed(name) {
        return Err(backend(format!("docker env name is not passed: {name}")));
    }
    argv.push("-e".to_string());
    argv.push(format!("{name}={value}"));
    Ok(())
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

fn docker_image(image: Option<&str>) -> Result<String, KernelError> {
    let image = image.unwrap_or(DEFAULT_DOCKER_IMAGE);
    let bad = || backend(format!("docker image is not usable: {image}"));
    if image.is_empty() || image.len() > 255 {
        return Err(bad());
    }
    if image.chars().any(char::is_whitespace)
        || image.starts_with('-')
        || image.contains('\0')
        || is_daemon_socket_text(image)
    {
        return Err(bad());
    }
    if !image
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | ':' | '/' | '@'))
    {
        return Err(bad());
    }
    if image.matches('@').count() > 1 {
        return Err(bad());
    }
    if let Some((name, digest)) = image.split_once('@') {
        let hex = digest.strip_prefix("sha256:").unwrap_or("");
        if name.is_empty() || hex.len() != 64 || !hex.chars().all(|ch| ch.is_ascii_hexdigit()) {
            return Err(bad());
        }
    }
    if image
        .split(['/', '@'])
        .any(|segment| segment.split(':').any(|part| part == ".."))
    {
        return Err(bad());
    }
    Ok(image.to_string())
}

fn refuse_mount_path(path: &Path) -> Result<(), KernelError> {
    if path.as_os_str().is_empty() {
        return Err(backend("docker mount refuses drive root"));
    }
    let norm = normalize_mount(path);
    if is_rejected_root(&norm) {
        return Err(backend(format!(
            "docker mount refuses drive root {}",
            path.display()
        )));
    }
    if is_daemon_socket_text(&path.to_string_lossy()) || is_socket_parent(&norm) {
        return Err(backend("docker socket is not mounted"));
    }
    Ok(())
}

/// Lexical form used for the root and socket-parent checks.
///
/// Slashes are `\`. `\\?\` and `\\.\` are removed. `.` is dropped and
/// `..` pops a component. The returned text is not what `--mount` prints.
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

/// Program shape `run` refuses before it starts a container.
///
/// Policy uses this so a host path is not reported as allowed.
pub fn docker_child_program(program: &str, args: &[&str]) -> Result<(), KernelError> {
    container_command(program, args).map(|_| ())
}

fn refuse_host_tool(program: &str) -> Result<(), KernelError> {
    if host_tool_path(program) {
        Err(backend("docker child program is a host path"))
    } else {
        Ok(())
    }
}

fn container_command(program: &str, args: &[&str]) -> Result<Vec<String>, KernelError> {
    refuse_host_tool(program)?;
    if is_cmd_program(program) {
        let script = cmd_script(args)?;
        if script.trim().is_empty() {
            return Err(backend("cmd.exe /C script is empty"));
        }
        if only_cmd_builtin(&script) {
            return Err(backend("cmd builtin is not run in docker"));
        }
        return Ok(vec![guest_exec_path("bash"), "-lc".to_string(), script]);
    }
    if is_bash_program(program) {
        let mut out = Vec::with_capacity(1 + args.len());
        out.push(guest_exec_path(program));
        for arg in args {
            if *arg == "-c" {
                out.push("-lc".to_string());
            } else {
                out.push((*arg).to_string());
            }
        }
        return Ok(out);
    }
    if windows_program(program) {
        return Err(backend("docker child program is a windows path"));
    }
    let mut out = Vec::with_capacity(1 + args.len());
    out.push(guest_exec_path(program));
    out.extend(args.iter().map(|arg| (*arg).to_string()));
    Ok(out)
}

/// The guest supervisor `execve`s this path. `execve` does not search
/// `PATH`, so a bare `bash` or `sh` exits before the guest runs. A
/// Windows path whose file name is `bash.exe` is the same program.
fn guest_exec_path(program: &str) -> String {
    let base = base_name(program);
    if base.eq_ignore_ascii_case("bash") || base.eq_ignore_ascii_case("bash.exe") {
        return "/bin/bash".to_string();
    }
    if base.eq_ignore_ascii_case("sh") {
        return "/bin/sh".to_string();
    }
    program.to_string()
}

fn host_tool_path(program: &str) -> bool {
    // These prefixes exist on the Mac host and not in the Linux guest.
    // `/usr/local` and `/usr/bin/git` are normal programs inside the image.
    // `.`, `..`, and a repeated slash are the same path. Collapse them
    // before the prefix test so policy, run, and docker_child_argv agree.
    let unified = program.replace('\\', "/");
    let norm = lexical_normalize(&unified.replace('/', "\\"));
    let lower = norm.replace('\\', "/").to_ascii_lowercase();
    lower.starts_with("/opt/homebrew/") || lower.starts_with("/applications/")
}

fn windows_program(program: &str) -> bool {
    let base = base_name(program);
    if base.eq_ignore_ascii_case("pwsh")
        || base.eq_ignore_ascii_case("pwsh.exe")
        || base.eq_ignore_ascii_case("powershell")
        || base.eq_ignore_ascii_case("powershell.exe")
    {
        return true;
    }
    if program.contains('\\') {
        return true;
    }
    let bytes = program.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    let lower = base.to_ascii_lowercase();
    lower.ends_with(".exe")
        || lower.ends_with(".bat")
        || lower.ends_with(".cmd")
        || lower.ends_with(".ps1")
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
        return Err(backend("cmd.exe /C needs one script"));
    };
    if !flag.eq_ignore_ascii_case("/c") {
        return Err(backend("cmd.exe /C needs one script"));
    }
    let Some(script) = args.get(index + 1) else {
        return Err(backend("cmd.exe /C needs one script"));
    };
    if args.len() != index + 2 {
        return Err(backend("cmd.exe /C needs one script"));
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

fn backend(detail: impl Into<String>) -> KernelError {
    KernelError::WindowsBackend(detail.into())
}

/// Set names that must not point this process at another engine.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn docker_host_override_from_pairs<'a>(
    pairs: impl IntoIterator<Item = (&'a str, Option<&'a str>)>,
) -> Result<(), KernelError> {
    for (name, value) in pairs {
        if value.is_some()
            && HOST_OVERRIDE_NAMES
                .iter()
                .any(|denied| name.eq_ignore_ascii_case(denied))
        {
            return Err(backend("docker host override is not used"));
        }
    }
    Ok(())
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(super) fn docker_host_override_from_env() -> Result<(), KernelError> {
    for name in HOST_OVERRIDE_NAMES {
        if std::env::var_os(name).is_some() {
            return Err(backend("docker host override is not used"));
        }
    }
    Ok(())
}

/// Why a found `docker` did not yield a status.
///
/// `None` when the CLI is absent, when `--version` ran, and for every
/// later verdict. `Spawn` is create-process and the setup before the
/// wait. `Wait` is `try_wait` or a Windows wait/status read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DockerCliStart {
    Spawn(String),
    Wait(String),
}

impl DockerCliStart {
    /// Doctor stdout for this failure. No trailing newline.
    pub fn doctor_line(&self) -> String {
        let (phase, detail) = match self {
            Self::Spawn(detail) => ("spawn", detail.as_str()),
            Self::Wait(detail) => ("wait", detail.as_str()),
        };
        let detail = one_line(detail);
        if detail.is_empty() {
            format!("docker: {phase} failed")
        } else {
            format!("docker: {phase} failed: {detail}")
        }
    }
}

fn one_line(detail: &str) -> String {
    detail
        .split(['\n', '\r'])
        .map(str::trim)
        .filter(|piece| !piece.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn one_line_start(start: DockerCliStart) -> DockerCliStart {
    match start {
        DockerCliStart::Spawn(detail) => DockerCliStart::Spawn(one_line(&detail)),
        DockerCliStart::Wait(detail) => DockerCliStart::Wait(one_line(&detail)),
    }
}

/// Result of one allowlisted `docker` invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DockerCliOutput {
    /// A runner never located `docker`. Production probes do not set this.
    pub not_found: bool,
    /// Exit status was zero.
    pub status_ok: bool,
    /// The deadline fired. Callers map this to a down daemon.
    pub timed_out: bool,
    /// Captured stdout.
    pub stdout: String,
    /// Captured stderr.
    pub stderr: String,
    /// Set when create-process or the wait did not yield a status.
    pub start: Option<DockerCliStart>,
}

/// Probe and cleanup runner. `run` is not a legal first argument.
pub(super) trait DockerCli {
    /// Run one allowlisted argv. `args` does not include the program name.
    fn run(&self, args: &[&str], timeout: Duration) -> Result<DockerCliOutput, KernelError>;
}

/// `docker --version`, `info`, and `image inspect`. Never `run`.
pub(super) fn interpret_docker_probe(
    cli: &dyn DockerCli,
    image: &str,
    timeout: Duration,
    host_override: bool,
) -> Result<ProbeVerdict, KernelError> {
    let _ = docker_image(Some(image))?;
    if host_override {
        return Ok(ProbeVerdict::HostOverride);
    }
    let version = cli.run(&["--version"], timeout)?;
    if version.timed_out {
        return Ok(ProbeVerdict::DaemonDown);
    }
    if let Some(start) = version.start {
        return Ok(ProbeVerdict::StartFailed(start));
    }
    if version.not_found || !version.status_ok {
        return Ok(ProbeVerdict::CliMissing);
    }
    let info = cli.run(&["info", "--format", "{{.ServerVersion}}"], timeout)?;
    if info.timed_out {
        return Ok(ProbeVerdict::DaemonDown);
    }
    if let Some(start) = info.start {
        return Ok(ProbeVerdict::StartFailed(start));
    }
    if !info.status_ok || info.stdout.trim().is_empty() {
        return Ok(ProbeVerdict::DaemonDown);
    }
    let inspected = cli.run(&["image", "inspect", "--format", "{{.Id}}", image], timeout)?;
    if inspected.timed_out {
        return Ok(ProbeVerdict::ImageMissing);
    }
    if let Some(start) = inspected.start {
        return Ok(ProbeVerdict::StartFailed(start));
    }
    if !inspected.status_ok || inspected.stdout.trim().is_empty() {
        return Ok(ProbeVerdict::ImageMissing);
    }
    Ok(ProbeVerdict::Ready)
}

/// Why a probe stopped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ProbeVerdict {
    /// `--version` started and exited nonzero, or a runner set `not_found`.
    /// A production PATH miss does not use this variant. It returns first.
    /// `report_from_verdict` keeps `cli_present: false`. A spawn or wait
    /// error is `StartFailed`, not this.
    CliMissing,
    /// A found `docker` did not yield a status.
    StartFailed(DockerCliStart),
    /// `DOCKER_HOST` or another host override is set.
    HostOverride,
    /// `docker info` failed, timed out, or returned a blank version.
    DaemonDown,
    /// The local image id was missing.
    ImageMissing,
    /// CLI, daemon, and image are present.
    Ready,
}

impl ProbeVerdict {
    #[cfg_attr(not(windows), allow(dead_code))]
    fn spawn_error(self) -> Option<KernelError> {
        let detail = match self {
            Self::CliMissing => "docker cli is missing".to_string(),
            Self::StartFailed(err) => err.doctor_line(),
            Self::HostOverride => "docker host override is not used".to_string(),
            Self::DaemonDown => "docker daemon is down".to_string(),
            Self::ImageMissing => "docker image is missing".to_string(),
            Self::Ready => return None,
        };
        Some(backend(detail))
    }
}

/// Doctor report. Every probe verdict is `Ok` of this struct.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DockerDoctorReport {
    /// `docker` was found on `PATH`.
    pub cli_present: bool,
    /// A host override is set. Info was not queried.
    pub host_override: bool,
    /// `docker info` returned a version.
    pub daemon_up: bool,
    /// Requested image name.
    pub image: String,
    /// `docker image inspect` returned an id.
    pub image_present: bool,
    /// `Some` only after `docker` was found and a probe command did not
    /// return a status. Empty detail is allowed; the line function trims it.
    pub cli_start: Option<DockerCliStart>,
}

/// Doctor lines. A missing CLI wins over a start failure and a host override.
pub fn docker_doctor_lines(report: &DockerDoctorReport) -> Vec<String> {
    if !report.cli_present {
        return vec!["docker: cli missing".to_string()];
    }
    if let Some(start) = &report.cli_start {
        return vec![start.doctor_line()];
    }
    if report.host_override {
        return vec!["docker: host override is not used".to_string()];
    }
    if !report.daemon_up {
        return vec!["docker: daemon down".to_string()];
    }
    if !report.image_present {
        return vec![
            "docker: daemon up".to_string(),
            "docker image: missing".to_string(),
        ];
    }
    vec![
        "docker: daemon up".to_string(),
        format!("docker image: {}", report.image),
    ]
}

/// True for a missing CLI, a start failure, a host override, a down daemon, or a missing image.
pub fn docker_doctor_fails(report: &DockerDoctorReport) -> bool {
    !report.cli_present
        || report.cli_start.is_some()
        || report.host_override
        || !report.daemon_up
        || !report.image_present
}

/// Probe the local engine. Verdicts are `Ok`. An unusable image is `Err`.
pub fn collect_docker_doctor(image: &str) -> Result<DockerDoctorReport, KernelError> {
    let image = docker_image(Some(image))?;
    if std::env::var_os("DOCKER_HOST").is_some()
        || std::env::var_os("DOCKER_CONTEXT").is_some()
        || std::env::var_os("DOCKER_CONFIG").is_some()
        || std::env::var_os("DOCKER_CERT_PATH").is_some()
    {
        return Ok(DockerDoctorReport {
            cli_present: find_docker_cli().is_some(),
            host_override: true,
            daemon_up: false,
            image,
            image_present: false,
            cli_start: None,
        });
    }
    let Some(program) = find_docker_cli() else {
        return Ok(DockerDoctorReport {
            cli_present: false,
            host_override: false,
            daemon_up: false,
            image,
            image_present: false,
            cli_start: None,
        });
    };
    let runner = ProcessDockerCli {
        program,
        env: cli_env_from_parent(),
        cwd: std::env::temp_dir(),
    };
    let verdict = interpret_docker_probe(&runner, &image, Duration::from_secs(5), false)?;
    Ok(report_from_verdict(verdict, image))
}

fn report_from_verdict(verdict: ProbeVerdict, image: String) -> DockerDoctorReport {
    match verdict {
        ProbeVerdict::CliMissing => DockerDoctorReport {
            cli_present: false,
            host_override: false,
            daemon_up: false,
            image,
            image_present: false,
            cli_start: None,
        },
        ProbeVerdict::StartFailed(err) => DockerDoctorReport {
            cli_present: true,
            host_override: false,
            daemon_up: false,
            image,
            image_present: false,
            cli_start: Some(err),
        },
        ProbeVerdict::HostOverride => DockerDoctorReport {
            cli_present: true,
            host_override: true,
            daemon_up: false,
            image,
            image_present: false,
            cli_start: None,
        },
        ProbeVerdict::DaemonDown => DockerDoctorReport {
            cli_present: true,
            host_override: false,
            daemon_up: false,
            image,
            image_present: false,
            cli_start: None,
        },
        ProbeVerdict::ImageMissing => DockerDoctorReport {
            cli_present: true,
            host_override: false,
            daemon_up: true,
            image,
            image_present: false,
            cli_start: None,
        },
        ProbeVerdict::Ready => DockerDoctorReport {
            cli_present: true,
            host_override: false,
            daemon_up: true,
            image,
            image_present: true,
            cli_start: None,
        },
    }
}

/// Absolute `docker` or `docker.exe` on `PATH`. No spawn.
pub(super) fn find_docker_cli() -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        for name in ["docker.exe", "docker"] {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(dunce::simplified(&candidate).to_path_buf());
            }
        }
    }
    None
}

fn cli_env_from_parent() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for name in ["PATH", "SystemRoot", "WINDIR", "SystemDrive", "PATHEXT"] {
        if let Some(value) = std::env::var_os(name) {
            let Some(value) = value.to_str() else {
                continue;
            };
            out.push((name.to_string(), value.to_string()));
        }
    }
    out
}

struct ProcessDockerCli {
    program: PathBuf,
    env: Vec<(String, String)>,
    cwd: PathBuf,
}

impl DockerCli for ProcessDockerCli {
    fn run(&self, args: &[&str], timeout: Duration) -> Result<DockerCliOutput, KernelError> {
        if !probe_or_cleanup_arg(args.first().copied()) {
            return Err(backend("docker argv is missing the docker program"));
        }
        execute_docker(&self.program, args, &self.env, &self.cwd, timeout)
    }
}

fn probe_or_cleanup_arg(first: Option<&str>) -> bool {
    matches!(first, Some("--version" | "info" | "image" | "rm"))
}

/// Spawn inputs after argv policy, the host-override check, and the probe.
pub(super) struct DockerPrepared {
    /// `docker run` arguments without the program name.
    pub args: Vec<String>,
    /// `workpen-{pid}-{seq}`.
    pub name: String,
    /// Empty files and directories for exclusions.
    pub hide_dir: PathBuf,
    /// CLI current directory.
    pub workspace: PathBuf,
    /// Absolute `docker` path.
    pub cli: PathBuf,
    /// Cleared CLI environment.
    pub cli_env: Vec<(String, String)>,
}

pub(super) fn prepare_docker_run(
    policy: &KernelPolicy,
    cmd: &Command,
    timeout: Option<Duration>,
) -> Result<DockerPrepared, KernelError> {
    let mut argv = docker_child_argv(policy, cmd)?;
    docker_host_override_from_env()?;
    let image = policy.docker_image();
    match daemon_hook() {
        DockerDaemonHook::Down => return Err(backend("docker daemon is down")),
        DockerDaemonHook::NotChecked => {
            let program = find_docker_cli().ok_or_else(|| backend("docker cli is missing"))?;
            let runner = ProcessDockerCli {
                program,
                env: cli_env_from_parent(),
                cwd: workspace_of(policy)?,
            };
            let probe_timeout = timeout
                .unwrap_or(Duration::from_secs(5))
                .min(Duration::from_secs(5));
            let verdict = interpret_docker_probe(&runner, image, probe_timeout, false)?;
            if let Some(err) = verdict.spawn_error() {
                return Err(err);
            }
        }
        DockerDaemonHook::Up => {}
    }
    let cli = find_docker_cli().ok_or_else(|| backend("docker cli is missing"))?;
    if argv.first().map(String::as_str) != Some("docker") {
        return Err(backend("docker argv is missing the docker program"));
    }
    let name = argv
        .windows(2)
        .find(|pair| pair[0] == "--name")
        .map(|pair| pair[1].clone())
        .ok_or_else(|| backend("docker argv is missing the docker program"))?;
    let hide_dir = hide_dir_from_argv(&argv)?;
    materialize_hide(&hide_dir, &argv)?;
    let workspace = workspace_of(policy)?;
    let cli_env = cli_env_from_parent();
    let so_timeout = timeout
        .unwrap_or(Duration::from_secs(5))
        .min(Duration::from_secs(5));
    let (library, supervisor) = guest_artifacts(&cli, &cli_env, &workspace, so_timeout)?;
    insert_guest_dotenv(&mut argv, &library)?;
    insert_guest_supervisor(&mut argv, &supervisor)?;
    Ok(DockerPrepared {
        args: argv.into_iter().skip(1).collect(),
        name,
        hide_dir,
        workspace,
        cli,
        cli_env,
    })
}

/// Bind the guest `open` interposer. Caller `LD_PRELOAD` is still refused.
fn insert_guest_dotenv(argv: &mut Vec<String>, host: &Path) -> Result<(), KernelError> {
    refuse_mount_path(host)?;
    let source = dunce::simplified(host).to_string_lossy().into_owned();
    if source.is_empty()
        || source.contains('\0')
        || source.contains('\n')
        || source.contains(',')
        || source.contains('=')
    {
        return Err(backend("docker guest library path is not usable"));
    }
    let at = argv
        .iter()
        .position(|arg| arg == "-w")
        .unwrap_or(argv.len());
    let mount = format!("type=bind,source={source},target=/workpen-deny.so,readonly");
    argv.splice(
        at..at,
        [
            "--mount".to_string(),
            mount,
            "-e".to_string(),
            "LD_PRELOAD=/workpen-deny.so".to_string(),
        ],
    );
    Ok(())
}

fn insert_guest_supervisor(argv: &mut Vec<String>, host: &Path) -> Result<(), KernelError> {
    refuse_mount_path(host)?;
    let source = dunce::simplified(host).to_string_lossy().into_owned();
    if source.is_empty()
        || source.contains('\0')
        || source.contains('\n')
        || source.contains(',')
        || source.contains('=')
    {
        return Err(backend("docker guest library path is not usable"));
    }
    let at = argv
        .iter()
        .position(|arg| arg == "-w")
        .unwrap_or(argv.len());
    let mount = format!("type=bind,source={source},target=/workpen-deny-wrap,readonly");
    argv.splice(at..at, ["--mount".to_string(), mount]);
    let flag = argv
        .iter()
        .position(|arg| arg == "--entrypoint")
        .ok_or_else(|| backend("docker argv is missing the entrypoint"))?;
    let program_at = flag + 1;
    let image_at = program_at + 1;
    if image_at >= argv.len() {
        return Err(backend("docker argv is missing the entrypoint"));
    }
    let program = argv[program_at].clone();
    argv[program_at] = "/workpen-deny-wrap".to_string();
    argv.insert(image_at + 1, program);
    Ok(())
}

fn guest_dotenv_object(arch: &str) -> Result<(&'static [u8], &'static str), KernelError> {
    match arch.trim() {
        "x86_64" | "amd64" => Ok((GUEST_DOTENV_AMD64, "amd64")),
        "aarch64" | "arm64" => Ok((GUEST_DOTENV_ARM64, "arm64")),
        other => Err(backend(format!("docker guest arch is not usable: {other}"))),
    }
}

fn guest_guard_object(arch: &str) -> Result<&'static [u8], KernelError> {
    match arch.trim() {
        "x86_64" | "amd64" => Ok(GUEST_GUARD_AMD64),
        "aarch64" | "arm64" => Ok(GUEST_GUARD_ARM64),
        other => Err(backend(format!("docker guest arch is not usable: {other}"))),
    }
}

fn guest_artifacts(
    cli: &Path,
    env: &[(String, String)],
    cwd: &Path,
    timeout: Duration,
) -> Result<(PathBuf, PathBuf), KernelError> {
    static FILES: OnceLock<(PathBuf, PathBuf)> = OnceLock::new();
    if let Some(paths) = FILES.get() {
        return Ok(paths.clone());
    }
    let runner = ProcessDockerCli {
        program: cli.to_path_buf(),
        env: env.to_vec(),
        cwd: cwd.to_path_buf(),
    };
    let output = runner.run(&["info", "--format", "{{.Architecture}}"], timeout)?;
    refuse_start(&output)?;
    if !output.status_ok {
        return Err(backend("docker guest arch is not usable"));
    }
    let (bytes, name) = guest_dotenv_object(&output.stdout)?;
    let library = publish_guest_file(&format!("workpen-guest-dotenv-{name}.so"), bytes)?;
    let guard = guest_guard_object(&output.stdout)?;
    let supervisor = publish_guest_file(&format!("workpen-guest-guard-{name}"), guard)?;
    let paths = (library, supervisor);
    let _ = FILES.set(paths.clone());
    Ok(paths)
}

fn publish_guest_file(name: &str, bytes: &[u8]) -> Result<PathBuf, KernelError> {
    let path = std::env::temp_dir().join(name);
    if std::fs::read(&path).ok().as_deref() != Some(bytes) {
        std::fs::write(&path, bytes)
            .map_err(|err| backend(format!("docker guest library: {err}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755));
        }
    }
    Ok(path)
}

fn workspace_of(policy: &KernelPolicy) -> Result<PathBuf, KernelError> {
    policy
        .grants()
        .iter()
        .find(|grant| {
            grant_is_directory(&grant.path)
                && !super::is_null_grant(&grant.path)
                && (grant.access != super::KernelAccess::Read
                    || !is_docker_system_read(&grant.path))
        })
        .map(|grant| grant.path.clone())
        .ok_or_else(|| backend("docker backend needs a workspace"))
}

fn is_managed_hide_dir(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with("workpen-docker-hide-"))
}

fn hide_dir_from_argv(argv: &[String]) -> Result<PathBuf, KernelError> {
    for arg in argv {
        let Some(source) = arg.strip_prefix("type=bind,source=") else {
            continue;
        };
        let Some((source, _)) = source.split_once(",target=") else {
            continue;
        };
        let Some(parent) = Path::new(source).parent() else {
            continue;
        };
        // Exclusion binds live in this directory. A user directory named
        // `files` is also a bind and must not be selected.
        if is_managed_hide_dir(parent) {
            return Ok(parent.to_path_buf());
        }
    }
    // No exclusions. Still allocate a hide directory so cleanup is uniform.
    let seq = DOCKER_SEQ.load(Ordering::Relaxed);
    Ok(std::env::temp_dir().join(format!("workpen-docker-hide-{}-{seq}", std::process::id())))
}

fn materialize_hide(hide_dir: &Path, argv: &[String]) -> Result<(), KernelError> {
    if !is_managed_hide_dir(hide_dir) {
        return Err(backend("docker dest-deny path is not excluded"));
    }
    std::fs::create_dir_all(hide_dir)
        .map_err(|_| backend("docker dest-deny path is not excluded"))?;
    for arg in argv {
        let Some(source) = arg.strip_prefix("type=bind,source=") else {
            continue;
        };
        let Some((source, _)) = source.split_once(",target=") else {
            continue;
        };
        let path = Path::new(source);
        if path.parent() != Some(hide_dir) {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        let created = if name.starts_with('d') {
            std::fs::create_dir_all(path).is_ok()
        } else if name.starts_with('f') {
            std::fs::write(path, b"").is_ok()
        } else {
            true
        };
        if !created {
            let _ = std::fs::remove_dir_all(hide_dir);
            return Err(backend("docker dest-deny path is not excluded"));
        }
    }
    Ok(())
}

/// Keep a spawn error unless the CLI ran and cleanup failed.
///
/// `Ok` and [`KernelError::Timeout`] mean `docker` was started, so a
/// failed `rm` replaces that result. CreateProcess and other setup
/// errors stay, after `rm` was still attempted.
#[cfg_attr(not(windows), allow(dead_code))]
pub(super) fn finish_docker_attempt<T>(
    ran: Result<T, KernelError>,
    cleanup: Result<(), KernelError>,
) -> Result<T, KernelError> {
    if ran.is_ok() || matches!(ran, Err(KernelError::Timeout)) {
        cleanup?;
    }
    ran
}

/// `docker rm -f` and delete the hide directory.
///
/// `spawned` false skips `rm`. A missing container is success.
pub(super) fn cleanup_docker_run(
    prepared: &DockerPrepared,
    spawned: bool,
) -> Result<(), KernelError> {
    let rm = if spawned {
        remove_container(prepared)
    } else {
        Ok(())
    };
    if is_managed_hide_dir(&prepared.hide_dir) {
        let _ = std::fs::remove_dir_all(&prepared.hide_dir);
    }
    rm
}

fn remove_container(prepared: &DockerPrepared) -> Result<(), KernelError> {
    let runner = ProcessDockerCli {
        program: prepared.cli.clone(),
        env: prepared.cli_env.clone(),
        cwd: prepared.workspace.clone(),
    };
    let output = runner.run(
        &["rm", "-f", "--", prepared.name.as_str()],
        Duration::from_secs(5),
    )?;
    refuse_start(&output)?;
    if output.status_ok
        || output
            .stderr
            .to_ascii_lowercase()
            .contains("no such container")
    {
        return Ok(());
    }
    Err(backend("docker container was not removed"))
}

fn refuse_start(output: &DockerCliOutput) -> Result<(), KernelError> {
    match &output.start {
        Some(start) => Err(backend(start.doctor_line())),
        None => Ok(()),
    }
}

fn execute_docker(
    program: &Path,
    args: &[&str],
    env: &[(String, String)],
    cwd: &Path,
    timeout: Duration,
) -> Result<DockerCliOutput, KernelError> {
    #[cfg(windows)]
    {
        let mut cmd = Command::new(program);
        cmd.args(args);
        cmd.env_clear();
        for (key, value) in env {
            cmd.env(key, value);
        }
        if !cwd.as_os_str().is_empty() {
            cmd.current_dir(cwd);
        }
        match super::windows::run_userspace(
            &mut cmd,
            Some(timeout),
            super::windows::StdioCapture::Collect,
        ) {
            Ok(ran) => Ok(output_from_status(ran.timed_out, ran.output)),
            Err(err) => Ok(classify_userspace_error(&err)),
        }
    }
    #[cfg(not(windows))]
    {
        execute_docker_command(program, args, env, cwd, timeout)
    }
}

fn start_output(start: DockerCliStart) -> DockerCliOutput {
    DockerCliOutput {
        not_found: false,
        status_ok: false,
        timed_out: false,
        stdout: String::new(),
        stderr: String::new(),
        start: Some(one_line_start(start)),
    }
}

#[cfg_attr(windows, allow(dead_code))]
enum DockerCliStartPhase {
    Spawn,
    Wait,
}

#[cfg_attr(windows, allow(dead_code))]
fn classify_io_error(phase: DockerCliStartPhase, err: &std::io::Error) -> DockerCliOutput {
    // PATH absence is find_docker_cli. ErrorKind::NotFound is still a start failure.
    let start = match phase {
        DockerCliStartPhase::Spawn => DockerCliStart::Spawn(err.to_string()),
        DockerCliStartPhase::Wait => DockerCliStart::Wait(err.to_string()),
    };
    start_output(start)
}

#[cfg_attr(not(windows), allow(dead_code))]
fn classify_userspace_error(err: &KernelError) -> DockerCliOutput {
    if matches!(err, KernelError::Timeout) {
        return DockerCliOutput {
            not_found: false,
            status_ok: false,
            timed_out: true,
            stdout: String::new(),
            stderr: String::new(),
            start: None,
        };
    }
    let detail = match err {
        KernelError::Apply(msg) => msg.clone(),
        other => other.to_string(),
    };
    let start = if is_wait_detail(&detail) {
        DockerCliStart::Wait(detail)
    } else {
        DockerCliStart::Spawn(detail)
    };
    start_output(start)
}

#[cfg_attr(not(windows), allow(dead_code))]
fn is_wait_detail(detail: &str) -> bool {
    // Apply text, not Display. A path can contain these words later.
    detail.starts_with("WaitForSingleObject ") || detail.starts_with("GetExitCodeProcess ")
}

/// Probe runner for hosts that are not Windows. `run_child` does not call this.
#[cfg(not(windows))]
fn execute_docker_command(
    program: &Path,
    args: &[&str],
    env: &[(String, String)],
    cwd: &Path,
    timeout: Duration,
) -> Result<DockerCliOutput, KernelError> {
    use std::io::Read;
    use std::process::Stdio;
    use std::time::Instant;

    let mut cmd = Command::new(program);
    cmd.args(args);
    cmd.env_clear();
    for (key, value) in env {
        cmd.env(key, value);
    }
    if !cwd.as_os_str().is_empty() {
        cmd.current_dir(cwd);
    }
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => return Ok(classify_io_error(DockerCliStartPhase::Spawn, &err)),
    };
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut stdout = String::new();
                let mut stderr = String::new();
                if let Some(mut pipe) = child.stdout.take() {
                    let _ = pipe.read_to_string(&mut stdout);
                }
                if let Some(mut pipe) = child.stderr.take() {
                    let _ = pipe.read_to_string(&mut stderr);
                }
                return Ok(DockerCliOutput {
                    not_found: false,
                    status_ok: status.success(),
                    timed_out: false,
                    stdout,
                    stderr,
                    start: None,
                });
            }
            Ok(None) if started.elapsed() >= timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return Ok(DockerCliOutput {
                    not_found: false,
                    status_ok: false,
                    timed_out: true,
                    stdout: String::new(),
                    stderr: String::new(),
                    start: None,
                });
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Ok(classify_io_error(DockerCliStartPhase::Wait, &err));
            }
        }
    }
}

#[cfg(windows)]
fn output_from_status(timed_out: bool, output: Option<std::process::Output>) -> DockerCliOutput {
    let Some(output) = output else {
        return DockerCliOutput {
            not_found: false,
            status_ok: false,
            timed_out,
            stdout: String::new(),
            stderr: String::new(),
            start: None,
        };
    };
    DockerCliOutput {
        not_found: false,
        status_ok: output.status.success() && !timed_out,
        timed_out,
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        start: None,
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::Mutex;
    use std::time::Duration;

    use std::ffi::OsString;

    use super::{
        DockerCli, DockerCliOutput, DockerCliStart, DockerCliStartPhase, DockerDaemonHook,
        DockerDoctorReport, DockerExclusion, DockerExclusionKind, DockerPrepared, DockerRunArgs,
        ProbeVerdict, classify_io_error, classify_userspace_error, cli_env_from_parent,
        collect_docker_doctor, confirmed_docker_argv, docker_child_argv, docker_child_program,
        docker_doctor_fails, docker_doctor_lines, docker_host_override_from_pairs,
        docker_mount_plan, docker_preflight_error, docker_run_args, docker_run_args_limited,
        guest_artifacts, host_tool_path, interpret_docker_probe, prepare_docker_run, refuse_start,
        remove_container, report_from_verdict, set_docker_daemon_hook,
    };
    use crate::process_jail;
    use crate::wrap::KernelError;

    const ALLOWED_ENV: &[(&str, &str)] = &[
        ("PATH", "/usr/bin"),
        ("LANG", "C"),
        ("LC_ALL", "C"),
        ("WORKPEN_TEST", "1"),
    ];

    fn hook_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: Mutex<()> = Mutex::new(());
        LOCK.lock().unwrap_or_else(|err| err.into_inner())
    }

    struct ResetHook;
    impl Drop for ResetHook {
        fn drop(&mut self) {
            set_docker_daemon_hook(DockerDaemonHook::NotChecked);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_args(
        workspace: &Path,
        write_roots: &[PathBuf],
        read_roots: &[PathBuf],
        network_blocked: bool,
        image: Option<&str>,
        user: Option<&str>,
        env: &[(&str, &str)],
        program: &str,
        args: &[&str],
    ) -> Result<Vec<String>, KernelError> {
        docker_run_args(&DockerRunArgs {
            workspace,
            workspace_readonly: false,
            write_roots,
            read_roots,
            file_mounts: &[],
            exclusions: &[],
            network_blocked,
            image,
            user,
            name: "workpen-1-1",
            workdir: "/work",
            hide_dir: Path::new("/tmp/hide"),
            env,
            program,
            args,
        })
    }

    fn sample(network_blocked: bool, env: &[(&str, &str)]) -> Vec<String> {
        let write_roots = vec![PathBuf::from("/tmp/extra")];
        let read_roots = vec![PathBuf::from("/usr")];
        run_args(
            Path::new("/tmp/ws"),
            &write_roots,
            &read_roots,
            network_blocked,
            None,
            None,
            env,
            "cmd.exe",
            &["/C", "git status"],
        )
        .expect("argv")
    }

    fn mount_source(path: &str) -> String {
        dunce::simplified(Path::new(path))
            .to_string_lossy()
            .into_owned()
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
            open.windows(2)
                .any(|pair| pair[0] == "--network" && pair[1] == "host"),
            "{open:?}"
        );
        assert!(!open.iter().any(|arg| arg == "none"), "{open:?}");
    }

    #[test]
    fn with_network_false_uses_host_network() {
        let open = sample(false, ALLOWED_ENV);
        assert!(
            open.windows(2)
                .any(|pair| pair[0] == "--network" && pair[1] == "host"),
            "{open:?}"
        );
        assert!(!open.iter().any(|arg| arg == "none"), "{open:?}");
    }

    #[test]
    fn bare_shell_names_are_absolute_guest_paths() {
        let none: &[PathBuf] = &[];
        let bash = run_args(
            Path::new("/tmp/ws"),
            none,
            none,
            false,
            None,
            None,
            &[],
            "bash",
            &["-c", "true"],
        )
        .expect("bash");
        assert!(
            bash.windows(2)
                .any(|pair| pair[0] == "--entrypoint" && pair[1] == "/bin/bash"),
            "{bash:?}"
        );
        let sh = run_args(
            Path::new("/tmp/ws"),
            none,
            none,
            false,
            None,
            None,
            &[],
            "sh",
            &["-c", "true"],
        )
        .expect("sh");
        assert!(
            sh.windows(2)
                .any(|pair| pair[0] == "--entrypoint" && pair[1] == "/bin/sh"),
            "{sh:?}"
        );
        let windows_bash = run_args(
            Path::new("/tmp/ws"),
            none,
            none,
            false,
            None,
            None,
            &[],
            r"C:\Program Files\Git\bin\bash.exe",
            &["-c", "true"],
        )
        .expect("windows bash");
        assert!(
            windows_bash
                .windows(2)
                .any(|pair| pair[0] == "--entrypoint" && pair[1] == "/bin/bash"),
            "{windows_bash:?}"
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
            let err = run_args(
                path,
                &[],
                &[],
                true,
                None,
                None,
                &[],
                "cmd.exe",
                &["/C", "git status"],
            )
            .expect_err("workspace drive root");
            assert!(
                matches!(err, KernelError::WindowsBackend(_)),
                "{path:?} {err}"
            );
        }
    }

    #[test]
    fn args_do_not_contain_docker_sock_or_privileged() {
        let args = sample(true, ALLOWED_ENV);
        assert!(!args.iter().any(|arg| arg == "-v"), "{args:?}");
        assert!(!args.iter().any(|arg| arg == "--privileged"), "{args:?}");
        assert!(
            !args
                .windows(2)
                .any(|pair| pair[0] == "--network" && pair[1] == "host")
        );
        assert_eq!(args[0], "docker");
        assert_eq!(args[1], "run");
        assert_eq!(args[2], "--rm");
        let err = run_args(
            Path::new("/var/run/docker.sock"),
            &[],
            &[],
            true,
            None,
            None,
            &[],
            "cmd.exe",
            &["/C", "git status"],
        )
        .expect_err("socket mount");
        assert!(matches!(err, KernelError::WindowsBackend(_)), "{err}");
        let err = run_args(
            Path::new("/tmp/ws"),
            &[],
            &[],
            true,
            Some("org/docker.sock:latest"),
            None,
            &[],
            "cmd.exe",
            &["/C", "git status"],
        )
        .expect_err("socket image");
        assert!(matches!(err, KernelError::WindowsBackend(_)));
        let err = run_args(
            Path::new("/tmp/ws"),
            &[],
            &[],
            true,
            None,
            None,
            &[("PATH", r"\\.\pipe\docker_engine")],
            "cmd.exe",
            &["/C", "git status"],
        )
        .expect_err("socket env");
        match err {
            KernelError::WindowsBackend(detail) => {
                assert_eq!(detail, "docker socket is not passed in the environment");
            }
            other => panic!("{other}"),
        }
    }

    #[test]
    fn disallowed_env_is_refused_without_copying_the_value() {
        let err = run_args(
            Path::new("/tmp/ws"),
            &[],
            &[],
            true,
            None,
            None,
            &[("AWS_SECRET_ACCESS_KEY", "parent-secret-value")],
            "cmd.exe",
            &["/C", "git status"],
        )
        .expect_err("secret env");
        match err {
            KernelError::WindowsBackend(detail) => {
                assert_eq!(
                    detail,
                    "docker env name is not passed: AWS_SECRET_ACCESS_KEY"
                );
                assert!(!detail.contains("parent-secret-value"));
            }
            other => panic!("{other}"),
        }
    }

    #[test]
    fn mounts_modes_and_default_image() {
        let args = sample(true, ALLOWED_ENV);
        let ws = mount_source("/tmp/ws");
        let extra = mount_source("/tmp/extra");
        let usr = mount_source("/usr");
        assert_eq!(
            args,
            vec![
                "docker",
                "run",
                "--rm",
                "--name",
                "workpen-1-1",
                "--pull",
                "never",
                "--read-only",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "--pids-limit",
                "256",
                "--label",
                "workpen=1",
                "--tmpfs",
                "/tmp:rw,nosuid,nodev,size=67108864",
                "--tmpfs",
                "/run:rw,noexec,nosuid,nodev,size=16777216",
                "--mount",
                &format!("type=bind,source={ws},target=/work"),
                "--mount",
                &format!("type=bind,source={extra},target=/mnt/write/0"),
                "--mount",
                &format!("type=bind,source={usr},target=/mnt/read/0,readonly"),
                "--network",
                "none",
                "-e",
                "HOME=/tmp",
                "-e",
                "TMPDIR=/tmp",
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
                "--entrypoint",
                "/bin/bash",
                "ubuntu:24.04",
                "-lc",
                "git status",
            ]
            .into_iter()
            .map(str::to_string)
            .collect::<Vec<_>>()
        );
    }

    #[test]
    fn guest_dotenv_mount_is_before_the_workdir() {
        let mut argv = vec![
            "docker".to_string(),
            "run".to_string(),
            "-w".to_string(),
            "/work".to_string(),
            "--entrypoint".to_string(),
            "bash".to_string(),
        ];
        super::insert_guest_dotenv(&mut argv, Path::new("/tmp/guest.so")).expect("mount");
        let mount = argv.iter().position(|arg| arg == "--mount").expect("mount");
        let workdir = argv.iter().position(|arg| arg == "-w").expect("workdir");
        assert!(mount < workdir);
        assert_eq!(
            argv[mount + 1],
            "type=bind,source=/tmp/guest.so,target=/workpen-deny.so,readonly"
        );
        assert_eq!(argv[mount + 2], "-e");
        assert_eq!(argv[mount + 3], "LD_PRELOAD=/workpen-deny.so");
    }

    #[test]
    fn guest_supervisor_replaces_the_entrypoint() {
        let mut argv = vec![
            "docker".to_string(),
            "run".to_string(),
            "-w".to_string(),
            "/work".to_string(),
            "--entrypoint".to_string(),
            "bash".to_string(),
            "ubuntu:24.04".to_string(),
            "-lc".to_string(),
            "echo hi".to_string(),
        ];
        super::insert_guest_supervisor(&mut argv, Path::new("/tmp/guest-wrap")).expect("wrap");
        let entry = argv
            .iter()
            .position(|arg| arg == "--entrypoint")
            .expect("entry");
        assert_eq!(argv[entry + 1], "/workpen-deny-wrap");
        assert_eq!(argv[entry + 2], "ubuntu:24.04");
        assert_eq!(argv[entry + 3], "bash");
        assert_eq!(argv[entry + 4], "-lc");
        let mount = argv.iter().position(|arg| arg == "--mount").expect("mount");
        assert!(
            argv[mount + 1].contains("target=/workpen-deny-wrap,readonly"),
            "{}",
            argv[mount + 1]
        );
    }

    #[cfg(windows)]
    #[test]
    fn overlapping_world_denies_last_until_the_last_drop() {
        let dir = tempfile::tempdir().expect("temp");
        let path = dir.path().join(".env");
        std::fs::write(&path, b"secret").expect("write");
        let first = crate::wrap::windows::hold_world_dest_files(std::slice::from_ref(&path))
            .expect("first");
        let second = crate::wrap::windows::hold_world_dest_files(std::slice::from_ref(&path))
            .expect("second");
        drop(first);
        assert!(
            std::fs::read(&path).is_err(),
            "first drop removed the world deny"
        );
        drop(second);
        assert_eq!(std::fs::read(&path).expect("restored"), b"secret");
    }

    #[cfg(windows)]
    #[test]
    fn overlapping_hard_link_names_stay_denied_until_the_last_drop() {
        let dir = tempfile::tempdir().expect("temp");
        let path = dir.path().join(".env");
        let link = dir.path().join("alias.env");
        std::fs::write(&path, b"secret").expect("write");
        std::fs::hard_link(&path, &link).expect("link");
        let first = crate::wrap::windows::hold_world_dest_files(std::slice::from_ref(&path))
            .expect("first");
        let second = crate::wrap::windows::hold_world_dest_files(std::slice::from_ref(&link))
            .expect("second");
        drop(first);
        assert!(
            std::fs::read(&link).is_err(),
            "first hard-link drop removed the world deny"
        );
        drop(second);
        assert_eq!(std::fs::read(&path).expect("restored"), b"secret");
    }

    #[test]
    fn guest_dotenv_objects_match_their_elf_machine() {
        let machine = |bytes: &[u8]| u16::from_le_bytes([bytes[18], bytes[19]]);
        assert_eq!(machine(super::guest_dotenv_object("amd64").unwrap().0), 62);
        assert_eq!(machine(super::guest_dotenv_object("x86_64").unwrap().0), 62);
        assert_eq!(machine(super::guest_dotenv_object("arm64").unwrap().0), 183);
        assert_eq!(
            machine(super::guest_dotenv_object("aarch64").unwrap().0),
            183
        );
        assert!(super::guest_dotenv_object("ppc64le").is_err());
        assert_eq!(machine(super::guest_guard_object("amd64").unwrap()), 62);
        assert_eq!(machine(super::guest_guard_object("arm64").unwrap()), 183);
        assert!(super::guest_guard_object("ppc64le").is_err());
    }

    #[test]
    fn cmd_builtin_is_refused_and_bash_exe_c_becomes_bash_lc() {
        for body in ["echo", "echo hi", "dir", "type notes.md", "cd", "set"] {
            let err = run_args(
                Path::new("/tmp/ws"),
                &[],
                &[],
                true,
                None,
                None,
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
        let chained = run_args(
            Path::new("/tmp/ws"),
            &[],
            &[],
            true,
            None,
            None,
            &[],
            "cmd.exe",
            &["/C", "echo hi && git status"],
        )
        .expect("chain");
        assert_eq!(
            &chained[chained.len() - 3..],
            ["ubuntu:24.04", "-lc", "echo hi && git status"]
        );
        let bash = run_args(
            Path::new("/tmp/ws"),
            &[],
            &[],
            true,
            None,
            None,
            &[],
            r"C:\Program Files\Git\bin\bash.exe",
            &["-c", "git status"],
        )
        .expect("bash");
        assert_eq!(
            &bash[bash.len() - 3..],
            ["ubuntu:24.04", "-lc", "git status"]
        );
    }

    #[test]
    fn unconfirmed_daemon_does_not_spawn() {
        let _hook = hook_lock();
        let _reset = ResetHook;
        match docker_preflight_error() {
            Some(KernelError::WindowsBackend(detail)) => {
                assert_eq!(detail, "docker daemon was not confirmed");
            }
            other => panic!("default hook {other:?}"),
        }
        let dir = tempfile::tempdir().expect("temp");
        let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        let mut cmd = Command::new("bash");
        cmd.args(["-c", "true"]);
        match confirmed_docker_argv(&policy, &cmd) {
            Err(KernelError::WindowsBackend(detail)) => {
                assert_eq!(detail, "docker daemon was not confirmed");
            }
            other => panic!("unconfirmed {other:?}"),
        }
        set_docker_daemon_hook(DockerDaemonHook::Down);
        match confirmed_docker_argv(&policy, &cmd) {
            Err(KernelError::WindowsBackend(detail)) => {
                assert_eq!(detail, "docker daemon is down");
            }
            other => panic!("down {other:?}"),
        }
        set_docker_daemon_hook(DockerDaemonHook::Up);
        let argv = confirmed_docker_argv(&policy, &cmd).expect("hook up");
        assert!(
            argv.windows(2)
                .any(|pair| pair[0] == "--network" && pair[1] == "none")
        );
        assert_eq!(argv[0], "docker");
    }

    #[test]
    fn rw_mount_does_not_hide_a_secret_file() {
        let args = sample(true, ALLOWED_ENV);
        let work = args
            .iter()
            .find(|arg| arg.contains("target=/work") && !arg.contains("target=/work/"))
            .expect("work mount");
        assert!(!work.contains(",readonly"), "{work}");
        assert!(!work.contains(".env"), "{work}");
    }

    #[test]
    fn secret_file_gets_a_separate_readonly_exclusion_mount() {
        let dir = tempfile::tempdir().expect("temp");
        std::fs::write(dir.path().join(".env"), "SECRET").expect("env");
        let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        let mut cmd = Command::new("bash");
        cmd.args(["-lc", "true"]);
        let argv = docker_child_argv(&policy, &cmd).expect("argv");
        let exclusion = argv
            .iter()
            .find(|arg| arg.contains("target=/work/.env"))
            .expect("exclusion");
        assert!(exclusion.contains(",readonly"), "{exclusion}");
        assert!(exclusion.contains("source="), "{exclusion}");
    }

    #[test]
    fn secret_directory_gets_an_empty_dir_mount_after_the_bind() {
        let dir = tempfile::tempdir().expect("temp");
        let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        let mut cmd = Command::new("bash");
        cmd.args(["-lc", "true"]);
        let argv = docker_child_argv(&policy, &cmd).expect("argv");
        let work_at = argv
            .iter()
            .position(|arg| arg.contains("target=/work,") || arg.ends_with("target=/work"))
            .expect("work");
        let ssh_at = argv
            .iter()
            .position(|arg| arg.contains("target=/work/.ssh"))
            .expect("ssh exclusion");
        assert!(ssh_at > work_at);
        assert!(argv[ssh_at].contains(",readonly"));
    }

    #[test]
    fn exclusion_failure_does_not_read_the_daemon_hook() {
        let _hook = hook_lock();
        let _reset = ResetHook;
        set_docker_daemon_hook(DockerDaemonHook::Down);
        let dir = tempfile::tempdir().expect("temp");
        let policy = process_jail(dir.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_dest_deny_paths([dir.path()]);
        let mut cmd = Command::new("bash");
        cmd.args(["-lc", "true"]);
        match confirmed_docker_argv(&policy, &cmd) {
            Err(KernelError::WindowsBackend(detail)) => {
                assert_eq!(detail, "docker dest-deny path is not excluded");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn hardlink_sibling_in_dest_denies_is_excluded() {
        let dir = tempfile::tempdir().expect("temp");
        let left = dir.path().join("a.txt");
        let right = dir.path().join("b.txt");
        std::fs::write(&left, "a").expect("a");
        std::fs::write(&right, "b").expect("b");
        let policy = process_jail(dir.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_dest_deny_paths([&left, &right]);
        let mut cmd = Command::new("bash");
        cmd.args(["-lc", "true"]);
        let argv = docker_child_argv(&policy, &cmd).expect("argv");
        assert!(argv.iter().any(|arg| arg.contains("target=/work/a.txt")));
        assert!(argv.iter().any(|arg| arg.contains("target=/work/b.txt")));
    }

    #[test]
    fn one_file_grant_is_not_covered_by_an_exclusion() {
        let dir = tempfile::tempdir().expect("temp");
        let env = dir.path().join(".env");
        std::fs::write(&env, "x").expect("env");
        let policy = process_jail(dir.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_file(&env)
            .expect("grant");
        let mut cmd = Command::new("bash");
        cmd.args(["-lc", "true"]);
        let argv = docker_child_argv(&policy, &cmd).expect("argv");
        assert!(
            !argv.iter().any(|arg| arg.contains("target=/work/.env")),
            "{argv:?}"
        );
    }

    #[test]
    fn root_occupy_name_is_excluded_when_missing() {
        let dir = tempfile::tempdir().expect("temp");
        let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        assert!(!dir.path().join(".env").exists());
        let mut cmd = Command::new("bash");
        cmd.args(["-lc", "true"]);
        let argv = docker_child_argv(&policy, &cmd).expect("argv");
        assert!(argv.iter().any(|arg| arg.contains("target=/work/.env")));
    }

    #[test]
    fn nested_missing_secret_is_not_occupied() {
        let dir = tempfile::tempdir().expect("temp");
        let nested = dir.path().join("sub").join(".env");
        let policy = process_jail(dir.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_dest_deny_paths([&nested]);
        let mut cmd = Command::new("bash");
        cmd.args(["-lc", "true"]);
        let argv = docker_child_argv(&policy, &cmd).expect("argv");
        assert!(!argv.iter().any(|arg| arg.contains("sub/.env")), "{argv:?}");
    }

    #[test]
    fn host_homebrew_program_is_refused_before_a_probe() {
        let dir = tempfile::tempdir().expect("temp");
        let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        let mut cmd = Command::new("/opt/homebrew/bin/git");
        cmd.arg("status");
        for program in [
            "/opt/homebrew/bin/git",
            "/opt/./homebrew/bin/git",
            "/opt/foo/../homebrew/bin/git",
            "//opt/homebrew/bin/git",
        ] {
            let mut cmd = Command::new(program);
            cmd.arg("status");
            let err = docker_child_argv(&policy, &cmd).expect_err(program);
            assert!(
                err.to_string().contains("host path"),
                "{program} argv allowed: {err}"
            );
            let shared = docker_child_program(program, &["status"]).expect_err(program);
            assert!(
                shared.to_string().contains("host path"),
                "{program} program allowed: {shared}"
            );
        }
    }

    #[test]
    fn guest_usr_local_and_usr_bin_git_are_not_host_paths() {
        assert!(host_tool_path("/opt/homebrew/bin/git"));
        assert!(host_tool_path("/opt/./homebrew/bin/git"));
        assert!(host_tool_path("/opt/foo/../homebrew/bin/git"));
        assert!(host_tool_path("//opt/homebrew/bin/git"));
        assert!(host_tool_path(
            "/Applications/Docker.app/Contents/Resources/bin/docker"
        ));
        assert!(!host_tool_path("/usr/local/bin/node"));
        assert!(!host_tool_path("/usr/bin/git"));
        assert!(!host_tool_path("/opt/homebrew/../usr/bin/git"));
        assert!(!host_tool_path("git"));
        docker_child_program("git", &["status"]).expect("guest program");
    }

    #[cfg(not(windows))]
    #[test]
    fn proxy_port_does_not_build_docker_argv() {
        let dir = tempfile::tempdir().expect("temp");
        let policy = process_jail(dir.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_network_proxy(9)
            .expect("proxy");
        let cmd = Command::new("/bin/echo");
        let err = docker_child_argv(&policy, &cmd).expect_err("proxy");
        assert!(err.to_string().contains("proxy port"), "{err}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn write_deny_does_not_build_docker_argv() {
        let dir = tempfile::tempdir().expect("temp");
        let git = dir.path().join(".git");
        std::fs::create_dir(&git).expect("git");
        let policy = process_jail(dir.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_deny(&git)
            .expect("deny");
        let cmd = Command::new("/bin/echo");
        let err = docker_child_argv(&policy, &cmd).expect_err("write deny");
        assert!(err.to_string().contains("write deny"), "{err}");
    }

    #[test]
    fn open_network_argv_omits_the_daemon_socket() {
        let dir = tempfile::tempdir().expect("temp");
        let policy = process_jail(dir.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_network(false);
        let cmd = Command::new("/bin/echo");
        let argv = docker_child_argv(&policy, &cmd).expect("argv");
        let flat = argv.join("\n");
        assert!(flat.contains("--pull"), "{flat}");
        assert!(flat.contains("never"), "{flat}");
        assert!(!flat.contains("docker.sock"), "{flat}");
        assert!(flat.contains("--network\nhost"), "{flat}");
        assert!(!flat.contains("--network\nnone"), "{flat}");
    }

    #[test]
    fn blocked_network_argv_uses_network_none() {
        let dir = tempfile::tempdir().expect("temp");
        let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        let cmd = Command::new("/bin/echo");
        let argv = docker_child_argv(&policy, &cmd).expect("argv");
        let flat = argv.join("\n");
        assert!(flat.contains("--network\nnone"), "{flat}");
        assert!(!flat.contains("docker.sock"), "{flat}");
        assert!(!flat.contains("/private/etc"), "{flat}");
    }

    #[test]
    fn system_read_dirs_are_not_mounted() {
        let dir = tempfile::tempdir().expect("temp");
        let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        let mut cmd = Command::new("bash");
        cmd.args(["-lc", "true"]);
        let argv = docker_child_argv(&policy, &cmd).expect("argv");
        let flat = argv.join("\n").to_ascii_lowercase();
        assert!(!flat.contains("system32"), "{flat}");
        assert!(!flat.contains("program files"), "{flat}");
        assert!(!flat.contains("target=/usr"), "{flat}");
        assert!(!flat.contains("target=/bin"), "{flat}");
        assert!(!flat.contains("/private/etc"), "{flat}");
        assert!(!flat.contains("target=/etc"), "{flat}");
    }

    #[test]
    fn create_files_is_refused() {
        let dir = tempfile::tempdir().expect("temp");
        let attempt = process_jail(dir.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .try_create_files(dir.path(), None);
        let policy = match attempt {
            super::super::FileGrantAttempt::Granted(policy) => policy,
            // Linux Landlock cannot express this grant, so Docker never sees it.
            super::super::FileGrantAttempt::Skipped {
                reason: super::super::FileGrantReason::Unsupported,
                ..
            } => return,
            other => panic!("{other:?}"),
        };
        let err = docker_mount_plan(&policy).expect_err("create-files");
        match err {
            KernelError::WindowsBackend(detail) => {
                assert_eq!(detail, "docker backend does not grant create-files");
            }
            other => panic!("{other}"),
        }
    }

    #[test]
    fn windows_program_path_is_refused_before_daemon_check() {
        let _hook = hook_lock();
        let _reset = ResetHook;
        set_docker_daemon_hook(DockerDaemonHook::Down);
        let err = run_args(
            Path::new("/tmp/ws"),
            &[],
            &[],
            true,
            None,
            None,
            &[],
            r"C:\Windows\System32\notepad.exe",
            &[],
        )
        .expect_err("windows path");
        match err {
            KernelError::WindowsBackend(detail) => {
                assert_eq!(detail, "docker child program is a windows path");
            }
            other => panic!("{other}"),
        }
    }

    #[test]
    fn powershell_path_is_not_rewritten() {
        for program in [
            "powershell.exe",
            "pwsh",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        ] {
            let err = run_args(
                Path::new("/tmp/ws"),
                &[],
                &[],
                true,
                None,
                None,
                &[],
                program,
                &[],
            )
            .expect_err(program);
            match err {
                KernelError::WindowsBackend(detail) => {
                    assert_eq!(detail, "docker child program is a windows path");
                    assert!(!detail.to_ascii_lowercase().contains("program files"));
                }
                other => panic!("{program} {other}"),
            }
        }
    }

    #[test]
    fn docker_host_override_is_refused() {
        let err = docker_host_override_from_pairs([("DOCKER_HOST", Some("tcp://127.0.0.1:2375"))])
            .expect_err("override");
        match err {
            KernelError::WindowsBackend(detail) => {
                assert_eq!(detail, "docker host override is not used");
            }
            other => panic!("{other}"),
        }
    }

    #[test]
    fn working_directory_outside_mounts_is_refused() {
        let dir = tempfile::tempdir().expect("temp");
        let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        let mut cmd = Command::new("bash");
        cmd.args(["-lc", "true"]);
        cmd.current_dir(std::env::temp_dir());
        match docker_child_argv(&policy, &cmd) {
            Err(KernelError::WindowsBackend(detail)) => {
                assert_eq!(detail, "docker working directory is outside the mounts");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn working_directory_inside_workspace_maps_to_work() {
        let dir = tempfile::tempdir().expect("temp");
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).expect("sub");
        let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        let mut cmd = Command::new("bash");
        cmd.args(["-lc", "true"]);
        cmd.current_dir(&sub);
        let argv = docker_child_argv(&policy, &cmd).expect("argv");
        let workdir = argv.windows(2).find(|pair| pair[0] == "-w").expect("-w");
        assert_eq!(workdir[1], "/work/sub");
    }

    #[test]
    #[cfg(windows)]
    fn working_directory_drive_letter_case_maps_to_work() {
        let dir = tempfile::tempdir().expect("temp");
        let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        let raw = dir.path().to_string_lossy().into_owned();
        let mut chars = raw.chars();
        let first = chars.next().expect("drive");
        let flipped = if first.is_ascii_uppercase() {
            first.to_ascii_lowercase()
        } else {
            first.to_ascii_uppercase()
        };
        let cwd = format!("{flipped}{}", chars.as_str());
        let mut cmd = Command::new("bash");
        cmd.args(["-lc", "true"]);
        cmd.current_dir(&cwd);
        let argv = docker_child_argv(&policy, &cmd).expect("argv");
        let workdir = argv.windows(2).find(|pair| pair[0] == "-w").expect("-w");
        assert_eq!(workdir[1], "/work");
    }

    #[test]
    fn cmd_builtin_is_refused_while_hook_is_down() {
        let _hook = hook_lock();
        let _reset = ResetHook;
        set_docker_daemon_hook(DockerDaemonHook::Down);
        let dir = tempfile::tempdir().expect("temp");
        let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        let mut cmd = Command::new("cmd.exe");
        cmd.args(["/C", "echo"]);
        match confirmed_docker_argv(&policy, &cmd) {
            Err(KernelError::WindowsBackend(detail)) => {
                assert_eq!(detail, "cmd builtin is not run in docker");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn tty_returns_apply_without_probing() {
        let dir = tempfile::tempdir().expect("temp");
        let policy = process_jail(dir.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Docker);
        let mut cmd = Command::new("cmd");
        cmd.args(["/C", "git status"]);
        let argv = docker_child_argv(&policy, &cmd).expect("argv half");
        assert!(argv.iter().any(|arg| arg == "--pull"));
        #[cfg(windows)]
        {
            let _hook = hook_lock();
            let _reset = ResetHook;
            match policy.run_child_forward_pty(cmd) {
                Err(KernelError::Apply(detail)) => {
                    assert_eq!(
                        detail,
                        "tty is not available on Windows; child was not started"
                    );
                }
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn image_override_uses_pull_never() {
        let dir = tempfile::tempdir().expect("temp");
        let policy = process_jail(dir.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_docker_image("debian:12");
        let mut cmd = Command::new("bash");
        cmd.args(["-lc", "true"]);
        let argv = docker_child_argv(&policy, &cmd).expect("argv");
        assert!(argv.iter().any(|arg| arg == "debian:12"), "{argv:?}");
        assert!(
            argv.windows(2)
                .any(|pair| pair[0] == "--pull" && pair[1] == "never")
        );
    }

    #[test]
    fn named_user_is_refused() {
        let err = run_args(
            Path::new("/tmp/ws"),
            &[],
            &[],
            true,
            None,
            Some("root"),
            &[],
            "cmd.exe",
            &["/C", "git status"],
        )
        .expect_err("root");
        match err {
            KernelError::WindowsBackend(detail) => {
                assert_eq!(detail, "docker user is not usable: root");
            }
            other => panic!("{other}"),
        }
    }

    #[test]
    fn numeric_user_is_a_user_flag() {
        let args = run_args(
            Path::new("/tmp/ws"),
            &[],
            &[],
            true,
            None,
            Some("1000:1000"),
            &[],
            "cmd.exe",
            &["/C", "git status"],
        )
        .expect("user");
        assert!(
            args.windows(2)
                .any(|pair| pair[0] == "--user" && pair[1] == "1000:1000")
        );
    }

    #[test]
    fn container_name_matches_workpen_pid() {
        let dir = tempfile::tempdir().expect("temp");
        let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        let mut cmd = Command::new("bash");
        cmd.args(["-lc", "true"]);
        let argv = docker_child_argv(&policy, &cmd).expect("argv");
        let name = argv
            .windows(2)
            .find(|pair| pair[0] == "--name")
            .expect("name");
        let prefix = format!("workpen-{}-", std::process::id());
        assert!(name[1].starts_with(&prefix), "{}", name[1]);
    }

    #[test]
    fn mount_source_with_comma_is_refused() {
        let err = run_args(
            Path::new("/tmp/ws,secret"),
            &[],
            &[],
            true,
            None,
            None,
            &[],
            "cmd.exe",
            &["/C", "git status"],
        )
        .expect_err("comma");
        match err {
            KernelError::WindowsBackend(detail) => {
                assert_eq!(detail, "docker mount path is not usable");
            }
            other => panic!("{other}"),
        }
    }

    #[test]
    fn argv_over_the_byte_cap_is_refused() {
        let err = docker_run_args_limited(
            &DockerRunArgs {
                workspace: Path::new("/tmp/ws"),
                workspace_readonly: false,
                write_roots: &[],
                read_roots: &[],
                file_mounts: &[],
                exclusions: &[DockerExclusion {
                    guest: "/work/.env".to_string(),
                    kind: DockerExclusionKind::File,
                }],
                network_blocked: true,
                image: None,
                user: None,
                name: "workpen-1-1",
                workdir: "/work",
                hide_dir: Path::new("/tmp/hide"),
                env: &[],
                program: "cmd.exe",
                args: &["/C", "git status"],
            },
            20,
        )
        .expect_err("cap");
        match err {
            KernelError::WindowsBackend(detail) => {
                assert_eq!(detail, "docker dest-deny path is not excluded");
            }
            other => panic!("{other}"),
        }
    }

    struct FakeCli {
        calls: Mutex<Vec<Vec<String>>>,
        version_ok: bool,
        info_stdout: &'static str,
        image_ok: bool,
    }

    impl DockerCli for FakeCli {
        fn run(&self, args: &[&str], _timeout: Duration) -> Result<DockerCliOutput, KernelError> {
            self.calls
                .lock()
                .expect("calls")
                .push(args.iter().map(|arg| (*arg).to_string()).collect());
            let first = args.first().copied().unwrap_or("");
            let status_ok = match first {
                "--version" => self.version_ok,
                "info" => !self.info_stdout.is_empty(),
                "image" => self.image_ok,
                _ => false,
            };
            let stdout = if first == "info" {
                self.info_stdout.to_string()
            } else if status_ok {
                "ok".to_string()
            } else {
                String::new()
            };
            Ok(DockerCliOutput {
                not_found: false,
                status_ok,
                timed_out: false,
                stdout,
                stderr: String::new(),
                start: None,
            })
        }
    }

    #[test]
    fn probe_commands_are_not_docker_run() {
        let fake = FakeCli {
            calls: Mutex::new(Vec::new()),
            version_ok: true,
            info_stdout: "27.0.0",
            image_ok: true,
        };
        let verdict = interpret_docker_probe(&fake, "ubuntu:24.04", Duration::from_secs(5), false)
            .expect("probe");
        assert_eq!(verdict, ProbeVerdict::Ready);
        let calls = fake.calls.lock().expect("calls");
        assert!(
            calls
                .iter()
                .all(|argv| argv.first().map(String::as_str) != Some("run"))
        );
        assert_eq!(calls[0][0], "--version");
        assert_eq!(calls[1][0], "info");
        assert_eq!(calls[2][0], "image");
    }

    #[test]
    fn probe_maps_missing_cli_daemon_and_image() {
        let missing = FakeCli {
            calls: Mutex::new(Vec::new()),
            version_ok: false,
            info_stdout: "",
            image_ok: false,
        };
        assert_eq!(
            interpret_docker_probe(&missing, "ubuntu:24.04", Duration::from_secs(5), false)
                .expect("cli"),
            ProbeVerdict::CliMissing
        );
        let down = FakeCli {
            calls: Mutex::new(Vec::new()),
            version_ok: true,
            info_stdout: "",
            image_ok: false,
        };
        assert_eq!(
            interpret_docker_probe(&down, "ubuntu:24.04", Duration::from_secs(5), false)
                .expect("down"),
            ProbeVerdict::DaemonDown
        );
        let image = FakeCli {
            calls: Mutex::new(Vec::new()),
            version_ok: true,
            info_stdout: "27",
            image_ok: false,
        };
        assert_eq!(
            interpret_docker_probe(&image, "ubuntu:24.04", Duration::from_secs(5), false)
                .expect("image"),
            ProbeVerdict::ImageMissing
        );

        let denied = DockerCliStart::Spawn("Access is denied (os error 5)".to_string());
        assert_eq!(
            probe_scripted(
                scripted_output(false, false, false, "", Some(denied.clone())),
                scripted_output(false, false, false, "", None),
                scripted_output(false, false, false, "", None),
            ),
            ProbeVerdict::StartFailed(denied)
        );
        assert_eq!(
            probe_scripted(
                scripted_output(true, false, false, "", None),
                scripted_output(false, false, false, "", None),
                scripted_output(false, false, false, "", None),
            ),
            ProbeVerdict::CliMissing
        );
        // `status_ok` is true, so only the `not_found` operand can select CliMissing.
        assert_eq!(
            probe_scripted(
                scripted_output(true, true, false, "Docker version 27", None),
                scripted_output(false, true, false, "27.0.0", None),
                scripted_output(false, true, false, "sha256:ready", None),
            ),
            ProbeVerdict::CliMissing
        );
        let waited = DockerCliStart::Wait("try_wait failed".to_string());
        assert_eq!(
            probe_scripted(
                scripted_output(false, true, false, "ok", None),
                scripted_output(false, false, false, "", Some(waited.clone())),
                scripted_output(false, false, false, "", None),
            ),
            ProbeVerdict::StartFailed(waited)
        );
        let image_start = DockerCliStart::Spawn("inspect failed".to_string());
        assert_eq!(
            probe_scripted(
                scripted_output(false, true, false, "ok", None),
                scripted_output(false, true, false, "27", None),
                scripted_output(false, false, false, "", Some(image_start.clone())),
            ),
            ProbeVerdict::StartFailed(image_start)
        );
        assert_eq!(
            probe_scripted(
                scripted_output(false, false, true, "", None),
                scripted_output(false, false, false, "", None),
                scripted_output(false, false, false, "", None),
            ),
            ProbeVerdict::DaemonDown
        );
        // Timeout is checked before `start`. Both flags must not become StartFailed.
        assert_eq!(
            probe_scripted(
                scripted_output(
                    false,
                    false,
                    true,
                    "",
                    Some(DockerCliStart::Spawn(
                        "Access is denied (os error 5)".to_string(),
                    )),
                ),
                scripted_output(false, true, false, "27.0.0", None),
                scripted_output(false, true, false, "sha256:ready", None),
            ),
            ProbeVerdict::DaemonDown
        );
    }

    struct StartCli {
        calls: Mutex<Vec<Vec<String>>>,
        version: DockerCliOutput,
        info: DockerCliOutput,
        image: DockerCliOutput,
    }

    impl DockerCli for StartCli {
        fn run(&self, args: &[&str], _timeout: Duration) -> Result<DockerCliOutput, KernelError> {
            self.calls
                .lock()
                .expect("calls")
                .push(args.iter().map(|arg| (*arg).to_string()).collect());
            let first = args.first().copied().unwrap_or("");
            let output = match first {
                "--version" => self.version.clone(),
                "info" => self.info.clone(),
                "image" => self.image.clone(),
                _ => scripted_output(false, false, false, "", None),
            };
            Ok(output)
        }
    }

    fn scripted_output(
        not_found: bool,
        status_ok: bool,
        timed_out: bool,
        stdout: &str,
        start: Option<DockerCliStart>,
    ) -> DockerCliOutput {
        DockerCliOutput {
            not_found,
            status_ok,
            timed_out,
            stdout: stdout.to_string(),
            stderr: String::new(),
            start,
        }
    }

    fn probe_scripted(
        version: DockerCliOutput,
        info: DockerCliOutput,
        image: DockerCliOutput,
    ) -> ProbeVerdict {
        let fake = StartCli {
            calls: Mutex::new(Vec::new()),
            version,
            info,
            image,
        };
        let verdict = interpret_docker_probe(&fake, "ubuntu:24.04", Duration::from_secs(5), false)
            .expect("probe");
        let calls = fake.calls.lock().expect("calls");
        assert!(
            calls
                .iter()
                .all(|argv| argv.first().map(String::as_str) != Some("run"))
        );
        verdict
    }

    #[test]
    fn doctor_lines_name_cli_daemon_and_image() {
        let missing = DockerDoctorReport {
            cli_present: false,
            host_override: false,
            daemon_up: false,
            image: "ubuntu:24.04".to_string(),
            image_present: false,
            cli_start: None,
        };
        assert_eq!(docker_doctor_lines(&missing), vec!["docker: cli missing"]);
        assert!(docker_doctor_fails(&missing));
        let host = DockerDoctorReport {
            cli_present: true,
            host_override: true,
            daemon_up: false,
            image: "ubuntu:24.04".to_string(),
            image_present: false,
            cli_start: None,
        };
        assert_eq!(
            docker_doctor_lines(&host),
            vec!["docker: host override is not used"]
        );
        let down = DockerDoctorReport {
            cli_present: true,
            host_override: false,
            daemon_up: false,
            image: "ubuntu:24.04".to_string(),
            image_present: false,
            cli_start: None,
        };
        assert_eq!(docker_doctor_lines(&down), vec!["docker: daemon down"]);
        let no_image = DockerDoctorReport {
            cli_present: true,
            host_override: false,
            daemon_up: true,
            image: "ubuntu:24.04".to_string(),
            image_present: false,
            cli_start: None,
        };
        assert_eq!(
            docker_doctor_lines(&no_image),
            vec!["docker: daemon up", "docker image: missing"]
        );
        let ready = DockerDoctorReport {
            cli_present: true,
            host_override: false,
            daemon_up: true,
            image: "ubuntu:24.04".to_string(),
            image_present: true,
            cli_start: None,
        };
        assert_eq!(
            docker_doctor_lines(&ready),
            vec!["docker: daemon up", "docker image: ubuntu:24.04"]
        );
        assert!(!docker_doctor_fails(&ready));

        let spawn = DockerDoctorReport {
            cli_present: true,
            host_override: false,
            daemon_up: false,
            image: "ubuntu:24.04".to_string(),
            image_present: false,
            cli_start: Some(DockerCliStart::Spawn(
                "Access is denied (os error 5)".to_string(),
            )),
        };
        let spawn_lines = docker_doctor_lines(&spawn);
        assert_eq!(
            spawn_lines,
            vec!["docker: spawn failed: Access is denied (os error 5)"]
        );
        assert!(docker_doctor_fails(&spawn));
        assert!(spawn_lines.iter().all(|line| !line.contains("cli missing")));
        let wait = DockerDoctorReport {
            cli_present: true,
            host_override: false,
            daemon_up: false,
            image: "ubuntu:24.04".to_string(),
            image_present: false,
            cli_start: Some(DockerCliStart::Wait(
                "The handle is invalid (os error 6)".to_string(),
            )),
        };
        assert_eq!(
            docker_doctor_lines(&wait),
            vec!["docker: wait failed: The handle is invalid (os error 6)"]
        );
        let missing_wins = DockerDoctorReport {
            cli_present: false,
            host_override: false,
            daemon_up: false,
            image: "ubuntu:24.04".to_string(),
            image_present: false,
            cli_start: Some(DockerCliStart::Spawn("x".to_string())),
        };
        assert_eq!(
            docker_doctor_lines(&missing_wins),
            vec!["docker: cli missing"]
        );
        for detail in ["", "  \n"] {
            let blank = DockerDoctorReport {
                cli_present: true,
                host_override: false,
                daemon_up: false,
                image: "ubuntu:24.04".to_string(),
                image_present: false,
                cli_start: Some(DockerCliStart::Spawn(detail.to_string())),
            };
            let lines = docker_doctor_lines(&blank);
            assert_eq!(
                lines,
                vec!["docker: spawn failed".to_string()],
                "{detail:?}"
            );
            assert!(!lines[0].ends_with(':'), "{detail:?}");
        }
        for detail in ["", "  \n"] {
            let blank = DockerDoctorReport {
                cli_present: true,
                host_override: false,
                daemon_up: false,
                image: "ubuntu:24.04".to_string(),
                image_present: false,
                cli_start: Some(DockerCliStart::Wait(detail.to_string())),
            };
            let lines = docker_doctor_lines(&blank);
            assert_eq!(lines, vec!["docker: wait failed".to_string()], "{detail:?}");
            assert!(!lines[0].ends_with(':'), "{detail:?}");
        }
        let named_when_ready = DockerDoctorReport {
            cli_present: true,
            host_override: false,
            daemon_up: true,
            image: "ubuntu:24.04".to_string(),
            image_present: true,
            cli_start: Some(DockerCliStart::Spawn("busy".to_string())),
        };
        assert!(docker_doctor_fails(&named_when_ready));
        assert_eq!(
            docker_doctor_lines(&named_when_ready),
            vec!["docker: spawn failed: busy"]
        );
        let start_over_host = DockerDoctorReport {
            cli_present: true,
            host_override: true,
            daemon_up: false,
            image: "ubuntu:24.04".to_string(),
            image_present: false,
            cli_start: Some(DockerCliStart::Wait("try_wait".to_string())),
        };
        assert_eq!(
            docker_doctor_lines(&start_over_host),
            vec!["docker: wait failed: try_wait"]
        );
    }

    #[test]
    fn start_failure_is_not_a_missing_cli() {
        let gone = classify_io_error(
            DockerCliStartPhase::Spawn,
            &std::io::Error::new(std::io::ErrorKind::NotFound, "gone"),
        );
        assert_phase(&gone, DockerCliStart::Spawn("gone".to_string()));

        let denied = classify_io_error(
            DockerCliStartPhase::Spawn,
            &std::io::Error::new(std::io::ErrorKind::PermissionDenied, "Access is denied"),
        );
        assert_phase(
            &denied,
            DockerCliStart::Spawn("Access is denied".to_string()),
        );

        // `ErrorKind::Uncategorized` is unstable (`io_error_uncategorized`).
        // The phase argument decides Wait. The kind is not parsed.
        let waited = classify_io_error(
            DockerCliStartPhase::Wait,
            &std::io::Error::new(std::io::ErrorKind::InvalidData, "try_wait"),
        );
        assert_phase(&waited, DockerCliStart::Wait("try_wait".to_string()));

        let timed = classify_userspace_error(&KernelError::Timeout);
        assert!(timed.timed_out);
        assert!(!timed.not_found);
        assert!(timed.start.is_none());

        let created = classify_userspace_error(&KernelError::Apply(
            "CreateProcessW failed (win32 5)".into(),
        ));
        assert_phase(
            &created,
            DockerCliStart::Spawn("CreateProcessW failed (win32 5)".to_string()),
        );
        assert_eq!(
            created.start.as_ref().expect("start").doctor_line(),
            "docker: spawn failed: CreateProcessW failed (win32 5)"
        );

        for detail in [
            "WaitForSingleObject failed (win32 6)",
            "GetExitCodeProcess failed",
        ] {
            let output = classify_userspace_error(&KernelError::Apply(detail.into()));
            assert_phase(&output, DockerCliStart::Wait(detail.to_string()));
        }
        for detail in [
            "ResumeThread failed (win32 5)",
            "AssignProcessToJobObject failed (win32 5)",
            "CreatePipe failed (win32 5)",
        ] {
            let output = classify_userspace_error(&KernelError::Apply(detail.into()));
            assert_phase(&output, DockerCliStart::Spawn(detail.to_string()));
        }

        let disappeared = classify_userspace_error(&KernelError::Apply(
            r"C:\Program Files\Docker\docker.exe: not found".into(),
        ));
        assert_phase(
            &disappeared,
            DockerCliStart::Spawn(r"C:\Program Files\Docker\docker.exe: not found".to_string()),
        );
        assert_eq!(
            disappeared.start,
            Some(DockerCliStart::Spawn(
                r"C:\Program Files\Docker\docker.exe: not found".to_string()
            ))
        );
        let disappeared_line = disappeared.start.expect("start").doctor_line();
        assert_ne!(disappeared_line, "docker: cli missing");
        assert!(
            !disappeared_line.contains("cli missing"),
            "{disappeared_line}"
        );

        let wrapped = classify_userspace_error(&KernelError::Apply(
            "CreateProcessW failed\r\n(win32 5)".into(),
        ));
        assert_phase(
            &wrapped,
            DockerCliStart::Spawn("CreateProcessW failed (win32 5)".to_string()),
        );
        let waited_wrap = classify_userspace_error(&KernelError::Apply(
            "WaitForSingleObject failed\r\n(win32 6)".into(),
        ));
        assert_phase(
            &waited_wrap,
            DockerCliStart::Wait("WaitForSingleObject failed (win32 6)".to_string()),
        );
        assert_eq!(
            waited_wrap.start.as_ref().expect("start").doctor_line(),
            "docker: wait failed: WaitForSingleObject failed (win32 6)"
        );

        match ProbeVerdict::StartFailed(DockerCliStart::Spawn(
            "Access is denied (os error 5)".to_string(),
        ))
        .spawn_error()
        {
            Some(KernelError::WindowsBackend(detail)) => {
                assert_eq!(
                    detail,
                    "docker: spawn failed: Access is denied (os error 5)"
                );
            }
            other => panic!("{other:?}"),
        }
        match ProbeVerdict::CliMissing.spawn_error() {
            Some(KernelError::WindowsBackend(detail)) => {
                assert_eq!(detail, "docker cli is missing");
            }
            other => panic!("{other:?}"),
        }

        let started = scripted_output(
            false,
            false,
            false,
            "",
            Some(DockerCliStart::Spawn(
                "Access is denied (os error 5)".to_string(),
            )),
        );
        match refuse_start(&started) {
            Err(KernelError::WindowsBackend(detail)) => {
                assert_eq!(
                    detail,
                    "docker: spawn failed: Access is denied (os error 5)"
                );
            }
            other => panic!("{other:?}"),
        }
        assert!(refuse_start(&scripted_output(false, false, false, "", None)).is_ok());

        let named = report_from_verdict(
            ProbeVerdict::StartFailed(DockerCliStart::Spawn(
                "Access is denied (os error 5)".to_string(),
            )),
            "ubuntu:24.04".to_string(),
        );
        assert!(named.cli_present);
        assert_eq!(
            docker_doctor_lines(&named),
            vec!["docker: spawn failed: Access is denied (os error 5)"]
        );
        let missing = report_from_verdict(ProbeVerdict::CliMissing, "ubuntu:24.04".to_string());
        assert!(!missing.cli_present);
        assert!(missing.cli_start.is_none());
        assert_eq!(
            docker_doctor_lines(&missing),
            vec!["docker: cli missing".to_string()]
        );
    }

    fn assert_phase(output: &DockerCliOutput, expected: DockerCliStart) {
        assert!(!output.not_found, "{expected:?}");
        assert!(!output.status_ok, "{expected:?}");
        assert!(!output.timed_out, "{expected:?}");
        assert_eq!(output.start.as_ref(), Some(&expected));
    }

    fn backend_detail<T>(result: Result<T, KernelError>) -> String {
        match result {
            Err(KernelError::WindowsBackend(detail)) => detail,
            Err(other) => panic!("{other:?}"),
            Ok(_) => panic!("expected WindowsBackend"),
        }
    }

    fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: Mutex<()> = Mutex::new(());
        LOCK.lock().unwrap_or_else(|err| err.into_inner())
    }

    struct RestoreEnv {
        saved: Vec<(&'static str, Option<OsString>)>,
    }

    impl RestoreEnv {
        fn capture(names: &[&'static str]) -> Self {
            Self {
                saved: names
                    .iter()
                    .map(|name| (*name, std::env::var_os(name)))
                    .collect(),
            }
        }
    }

    impl RestoreEnv {
        fn restore_name(&self, name: &str) {
            let Some((_, value)) = self.saved.iter().find(|(saved, _)| *saved == name) else {
                return;
            };
            match value {
                Some(value) => unsafe { std::env::set_var(name, value) },
                None => unsafe { std::env::remove_var(name) },
            }
        }
    }

    impl Drop for RestoreEnv {
        fn drop(&mut self) {
            for (name, value) in self.saved.drain(..) {
                match value {
                    Some(value) => unsafe { std::env::set_var(name, value) },
                    None => unsafe { std::env::remove_var(name) },
                }
            }
        }
    }

    const DOCKER_ENV: &[&str] = &[
        "PATH",
        "DOCKER_HOST",
        "DOCKER_CONTEXT",
        "DOCKER_CONFIG",
        "DOCKER_CERT_PATH",
    ];

    fn clear_docker_host_env() {
        for name in [
            "DOCKER_HOST",
            "DOCKER_CONTEXT",
            "DOCKER_CONFIG",
            "DOCKER_CERT_PATH",
        ] {
            unsafe { std::env::remove_var(name) };
        }
    }

    fn prepared_for(cli: PathBuf, workspace: &Path) -> DockerPrepared {
        DockerPrepared {
            args: Vec::new(),
            name: "workpen-probe".to_string(),
            hide_dir: workspace.join("hide"),
            workspace: workspace.to_path_buf(),
            cli,
            cli_env: cli_env_from_parent(),
        }
    }

    /// `resolve_program` rejects a missing absolute path before `CreateProcessW`.
    fn missing_program_line(path: &Path) -> String {
        #[cfg(windows)]
        {
            format!("docker: spawn failed: {}: not found", path.display())
        }
        #[cfg(not(windows))]
        {
            let _ = path;
            "docker: spawn failed: No such file or directory (os error 2)".to_string()
        }
    }

    fn write_nonzero_cli(dir: &Path) -> PathBuf {
        #[cfg(windows)]
        {
            let path = dir.join("fail-docker.cmd");
            std::fs::write(&path, "@echo off\r\nexit /b 1\r\n").expect("cmd");
            path
        }
        #[cfg(not(windows))]
        {
            use std::os::unix::fs::PermissionsExt;
            let path = dir.join("fail-docker");
            std::fs::write(&path, "#!/bin/sh\nexit 1\n").expect("sh");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("mode");
            path
        }
    }

    fn write_unrunnable_docker(dir: &Path) {
        let body = b"not a docker executable\n";
        std::fs::write(dir.join("docker.exe"), body).expect("docker.exe");
        std::fs::write(dir.join("docker"), body).expect("docker");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::Permissions::from_mode(0o644);
            std::fs::set_permissions(dir.join("docker.exe"), mode.clone()).expect("mode");
            std::fs::set_permissions(dir.join("docker"), mode).expect("mode");
        }
    }

    fn assert_preflight_spawn(detail: &str) {
        #[cfg(windows)]
        {
            assert!(
                detail.starts_with("docker: spawn failed: CreateProcessW failed (win32 "),
                "{detail}"
            );
            assert_ne!(detail, "docker cli is missing");
        }
        #[cfg(not(windows))]
        {
            assert_eq!(
                detail,
                "docker: spawn failed: Permission denied (os error 13)"
            );
        }
    }

    fn hide_dir_names() -> Vec<String> {
        let mut names = Vec::new();
        let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else {
            return names;
        };
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if name.starts_with("workpen-docker-hide-") {
                names.push(name);
            }
        }
        names.sort();
        names
    }

    #[test]
    fn callers_keep_spawn_and_nonzero_status_apart() {
        let dir = tempfile::tempdir().expect("temp");
        let missing = dir.path().join("missing-docker.exe");
        let env = cli_env_from_parent();
        let timeout = Duration::from_secs(5);
        let missing_line = missing_program_line(&missing);

        // The publish cache is process-wide. A later success must not hide this failure.
        let detail = backend_detail(guest_artifacts(&missing, &env, dir.path(), timeout));
        assert_eq!(detail, missing_line);
        assert_ne!(detail, "docker guest arch is not usable");

        let detail = backend_detail(remove_container(&prepared_for(missing, dir.path())));
        assert_eq!(detail, missing_line);
        assert_ne!(detail, "docker container was not removed");

        let failing = write_nonzero_cli(dir.path());
        let detail = backend_detail(guest_artifacts(&failing, &env, dir.path(), timeout));
        assert_eq!(detail, "docker guest arch is not usable");
        let detail = backend_detail(remove_container(&prepared_for(failing, dir.path())));
        assert_eq!(detail, "docker container was not removed");
    }

    #[test]
    fn empty_path_is_cli_missing_and_found_cli_spawn_is_named() {
        let _hook = hook_lock();
        let _reset = ResetHook;
        set_docker_daemon_hook(DockerDaemonHook::NotChecked);
        let _env = env_lock();
        let restore = RestoreEnv::capture(DOCKER_ENV);
        clear_docker_host_env();

        let empty = tempfile::tempdir().expect("empty path");
        let ws = tempfile::tempdir().expect("workspace");
        let policy = process_jail(ws.path(), std::iter::empty::<&Path>()).expect("jail");
        let mut cmd = Command::new("bash");
        cmd.args(["-lc", "true"]);
        let bin = tempfile::tempdir().expect("fake docker");
        write_unrunnable_docker(bin.path());

        unsafe { std::env::set_var("PATH", empty.path()) };
        let report = collect_docker_doctor("ubuntu:24.04").expect("doctor");
        assert!(!report.cli_present);
        assert!(report.cli_start.is_none());
        assert_eq!(
            docker_doctor_lines(&report),
            vec!["docker: cli missing".to_string()]
        );
        let detail = backend_detail(prepare_docker_run(
            &policy,
            &cmd,
            Some(Duration::from_secs(5)),
        ));
        assert_eq!(detail, "docker cli is missing");
        restore.restore_name("PATH");

        let before = hide_dir_names();
        unsafe { std::env::set_var("PATH", bin.path()) };
        set_docker_daemon_hook(DockerDaemonHook::NotChecked);
        let detail = backend_detail(prepare_docker_run(
            &policy,
            &cmd,
            Some(Duration::from_secs(5)),
        ));
        restore.restore_name("PATH");
        assert_preflight_spawn(&detail);
        assert_eq!(
            hide_dir_names(),
            before,
            "spawn failure must return before the hide directory is created"
        );
    }

    #[test]
    fn scrubbed_removals_are_not_guest_env() {
        static LOCK: Mutex<()> = Mutex::new(());
        let _guard = LOCK.lock().unwrap_or_else(|err| err.into_inner());
        let old_temp = std::env::var_os("TEMP");
        let old_key = std::env::var_os("OPENAI_API_KEY");
        unsafe {
            std::env::set_var("TEMP", "C:\\Temp");
            std::env::set_var("OPENAI_API_KEY", "sk-parent-secret");
        }
        struct Restore(Option<OsString>, Option<OsString>);
        impl Drop for Restore {
            fn drop(&mut self) {
                restore("TEMP", self.0.take());
                restore("OPENAI_API_KEY", self.1.take());
            }
        }
        fn restore(name: &str, value: Option<OsString>) {
            match value {
                Some(value) => unsafe { std::env::set_var(name, value) },
                None => unsafe { std::env::remove_var(name) },
            }
        }
        let _restore = Restore(old_temp, old_key);
        let dir = tempfile::tempdir().expect("temp");
        let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        let mut cmd = Command::new("bash");
        cmd.args(["-lc", "true"]);
        crate::scrub_child_command(&mut cmd);
        let argv = docker_child_argv(&policy, &cmd).expect("scrubbed argv");
        let flat = argv.join("\n");
        assert!(!flat.contains("TEMP="), "{flat}");
        assert!(!flat.contains("OPENAI_API_KEY"), "{flat}");
        assert!(!flat.contains("sk-parent-secret"), "{flat}");
        let mut explicit = Command::new("bash");
        explicit.args(["-lc", "true"]);
        explicit.env("TEMP", "secret-temp");
        match docker_child_argv(&policy, &explicit) {
            Err(KernelError::WindowsBackend(detail)) => {
                assert_eq!(detail, "docker env name is not passed: TEMP");
                assert!(!detail.contains("secret-temp"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn cat_env_argv_is_dest_denied() {
        let dir = tempfile::tempdir().expect("temp");
        std::fs::write(dir.path().join(".env"), "SECRET").expect("env");
        let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        let mut cmd = Command::new("bash");
        cmd.args(["-lc", "cat .env"]);
        cmd.current_dir(dir.path());
        match policy.dest_deny_command(&cmd) {
            Err(KernelError::DestDeny(_)) => {}
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn shell_glob_without_env_basename_is_not_dest_denied() {
        let dir = tempfile::tempdir().expect("temp");
        std::fs::write(dir.path().join(".env"), "SECRET").expect("env");
        let policy = process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        let mut cmd = Command::new("bash");
        cmd.args(["-lc", "cat notes.txt; cat .e*"]);
        cmd.current_dir(dir.path());
        policy.dest_deny_command(&cmd).expect("glob is not a token");
    }

    #[test]
    fn read_only_workspace_is_readonly_mount() {
        let dir = tempfile::tempdir().expect("temp");
        let policy = process_jail(dir.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .read_only();
        let mut cmd = Command::new("bash");
        cmd.args(["-lc", "true"]);
        let argv = docker_child_argv(&policy, &cmd).expect("argv");
        let work = argv
            .iter()
            .find(|arg| arg.contains("target=/work,") || arg.ends_with("target=/work"))
            .expect("work");
        assert!(
            work.contains(",readonly") || work.contains("target=/work,readonly"),
            "{work}"
        );
    }

    #[test]
    fn duplicate_canonical_workspace_is_one_mount() {
        let dir = tempfile::tempdir().expect("temp");
        let policy = process_jail(dir.path(), [dir.path()]).expect("jail");
        let plan = docker_mount_plan(&policy).expect("plan");
        let work = plan
            .mounts
            .iter()
            .filter(|mount| mount.guest == "/work" || mount.guest.starts_with("/mnt/"))
            .count();
        assert_eq!(work, 1, "{:?}", plan.mounts);
    }

    #[test]
    fn policy_lines_name_mounts_without_spawning() {
        let dir = tempfile::tempdir().expect("temp");
        let policy = process_jail(dir.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Docker);
        let lines = super::docker_policy_lines(&policy).expect("lines");
        assert!(
            lines
                .iter()
                .any(|line| line == "docker-image: ubuntu:24.04")
        );
        assert!(
            lines
                .iter()
                .any(|line| line.starts_with("docker-mount: /work rw "))
        );
        assert!(
            lines
                .iter()
                .any(|line| line == "docker-exclude: /work/.env")
        );
        assert!(lines.iter().any(|line| line == "docker-network: blocked"));
        let open = super::docker_policy_lines(&policy.with_network(false)).expect("open lines");
        assert!(open.iter().any(|line| line == "docker-network: open"));
        assert!(!lines.iter().any(|line| line.contains("docker.sock")));
    }

    #[test]
    #[cfg(windows)]
    fn hide_dir_does_not_use_a_directory_named_files() {
        let argv = vec![
            "type=bind,source=C:\\data\\files,target=/mnt/write/0".to_string(),
            "type=bind,source=C:\\Temp\\workpen-docker-hide-9-1\\f0,target=/work/.env,readonly"
                .to_string(),
        ];
        let hide = super::hide_dir_from_argv(&argv).expect("hide");
        assert_eq!(
            hide,
            PathBuf::from(r"C:\Temp\workpen-docker-hide-9-1"),
            "{hide:?}"
        );
        let only_user = vec!["type=bind,source=C:\\data\\files,target=/mnt/write/0".to_string()];
        let fallback = super::hide_dir_from_argv(&only_user).expect("fallback");
        let name = fallback
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        assert!(name.starts_with("workpen-docker-hide-"), "{fallback:?}");
        assert_ne!(fallback, PathBuf::from(r"C:\data"));
    }

    #[test]
    fn timeout_cleanup_failure_replaces_the_spawn_result() {
        let cleanup = Err(KernelError::WindowsBackend(
            "docker container was not removed".into(),
        ));
        let timed_out: Result<(), KernelError> = Err(KernelError::Timeout);
        match super::finish_docker_attempt(timed_out, cleanup) {
            Err(KernelError::WindowsBackend(detail)) => {
                assert_eq!(detail, "docker container was not removed");
            }
            other => panic!("{other:?}"),
        }
        let started: Result<u8, KernelError> = Ok(0);
        let removed = Ok(());
        assert_eq!(
            super::finish_docker_attempt(started, removed).expect("ok"),
            0
        );
        let setup: Result<(), KernelError> = Err(KernelError::Apply("CreateProcessW".into()));
        let cleanup = Err(KernelError::WindowsBackend(
            "docker container was not removed".into(),
        ));
        match super::finish_docker_attempt(setup, cleanup) {
            Err(KernelError::Apply(detail)) => assert_eq!(detail, "CreateProcessW"),
            other => panic!("{other:?}"),
        }
    }
}
