//! WSLC mount plan. The process container keeps its own filesystem helper.
//!
//! A directory that contains a dest-deny name is not a volume. This module
//! builds a same-volume projection and omits those names.

#[cfg(test)]
use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::{KernelError, KernelPolicy, WslcEnvScope};

const WALK_LIMIT: u64 = 65_536;
const VOLUME_CAP: usize = 4096;
const REPARSE: u32 = 0x400;

pub(super) struct WslcVolume {
    pub host: PathBuf,
    pub container: String,
    pub read_write: bool,
    pub projection_for: Option<PathBuf>,
    pub omitted: Vec<PathBuf>,
}

pub(super) fn windows_argv(program: &OsStr) -> bool {
    let text = program.to_string_lossy();
    let lower = text.to_ascii_lowercase();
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
        .unwrap_or(program)
        .to_string_lossy()
        .to_ascii_lowercase();
    matches!(name.as_str(), "cmd" | "powershell" | "pwsh")
}

pub(super) fn posix_quote(arg: &str) -> String {
    format!("'{}'", arg.replace('\'', "'\\''"))
}

pub(super) fn guest_command(
    program: &OsStr,
    args: impl IntoIterator<Item = impl AsRef<OsStr>>,
    volumes: &[WslcVolume],
) -> String {
    let mut parts = vec![posix_quote(&program.to_string_lossy())];
    for arg in args {
        let raw = arg.as_ref().to_string_lossy();
        parts.push(posix_quote(&rewrite_guest_arg(&raw, volumes)));
    }
    parts.join(" ")
}

fn rewrite_guest_arg(arg: &str, volumes: &[WslcVolume]) -> String {
    if container_path(Path::new(arg)).is_err() {
        return arg.to_string();
    }
    let collapsed = lexical_path(Path::new(arg));
    for vol in volumes {
        let Some(real) = &vol.projection_for else {
            continue;
        };
        if !path_contains(real, &collapsed) {
            continue;
        }
        let tail = relative_tail(real, &collapsed);
        if tail.is_empty() {
            return vol.container.clone();
        }
        return format!("{}/{}", vol.container.trim_end_matches('/'), tail);
    }
    container_path(&collapsed).unwrap_or_else(|_| arg.to_string())
}

pub(super) fn container_path(path: &Path) -> Result<String, KernelError> {
    let text = path_key(path);
    let mut chars = text.chars();
    let drive = chars
        .next()
        .filter(|c| c.is_ascii_alphabetic())
        .ok_or_else(|| KernelError::WindowsBackend("wslc path is not a drive path".into()))?;
    if chars.next() != Some(':') {
        return Err(KernelError::WindowsBackend(
            "wslc path is not a drive path".into(),
        ));
    }
    let rest: String = chars.collect();
    let tail = rest.trim_matches(['\\', '/']).replace('\\', "/");
    if tail.is_empty() {
        return Err(KernelError::WindowsBackend(
            "wslc mount is a volume root".into(),
        ));
    }
    Ok(format!("/mnt/{drive}/{tail}"))
}

#[cfg_attr(not(feature = "wslc"), allow(dead_code))]
pub(super) fn map_sdk_error(message: &str) -> String {
    if message.starts_with("WSLC backend not compiled") {
        return "wslc backend is not compiled".into();
    }
    if message.contains("egress default is deny") {
        return "wslc image is not cached".into();
    }
    if (message.contains("WslcListSessionImages failed") && message.contains("0x80070020"))
        || message.contains("WSLc store unavailable")
        || message.contains("already held by another live session")
    {
        return "wslc session is busy".into();
    }
    if message.contains("denied path") && message.contains("nested") {
        return "wslc denied path is nested under a mount".into();
    }
    message.to_string()
}

pub(super) fn refuse_unsupported(policy: &KernelPolicy) -> Result<(), KernelError> {
    let _ = policy;
    Ok(())
}

#[cfg_attr(not(any(test, feature = "wslc")), allow(dead_code))]
pub(super) fn real_projection_dirs(volumes: &[WslcVolume], host: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for vol in volumes {
        let Some(real) = &vol.projection_for else {
            continue;
        };
        if !spell_contains(real, host) {
            continue;
        }
        let projected = join_tail(vol.host.as_path(), &relative_spell_tail(real, host));
        let Ok(meta) = fs::symlink_metadata(&projected) else {
            continue;
        };
        if meta.is_dir() && !is_reparse(&meta) {
            found.push(projected);
        }
    }
    found
}

pub(super) fn network_policy(blocked: bool) -> mxc_sdk::v1::NetworkPolicy {
    let action = if blocked {
        mxc_sdk::v1::NetworkAction::Deny
    } else {
        mxc_sdk::v1::NetworkAction::Allow
    };
    mxc_sdk::v1::NetworkPolicy {
        egress: Some(mxc_sdk::v1::NetworkEgressPolicy {
            default: Some(action),
            allow: None,
            deny: None,
        }),
        ingress: Some(mxc_sdk::v1::NetworkIngressPolicy {
            default: Some(action),
            host_loopback: Some(action),
        }),
        ..mxc_sdk::v1::NetworkPolicy::default()
    }
}

pub(super) fn apply_image(config: &mut mxc_sdk::v1::configs::WslcConfig, policy: &KernelPolicy) {
    config.image = policy.wslc_image().to_string();
    config.image_tar_path = policy
        .wslc_image_tar()
        .map(|path| path.display().to_string());
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        config.storage_path = Some(
            PathBuf::from(local)
                .join("workpen")
                .join("wslc-store")
                .display()
                .to_string(),
        );
    }
}

pub(super) fn apply_env(request: &mut mxc_sdk::v1::ContainerRequest, policy: &KernelPolicy) {
    match policy.wslc_env_scope() {
        WslcEnvScope::Image => {
            request.environment = None;
            request.inherit_default_environment = None;
        }
        WslcEnvScope::Merge => {
            request.environment = Some(policy.wslc_env_pairs().to_vec());
            request.inherit_default_environment = Some(true);
        }
        WslcEnvScope::Replace => {
            request.environment = Some(policy.wslc_env_pairs().to_vec());
            request.inherit_default_environment = Some(false);
        }
    }
}

/// Mount plan. Does not create a projection directory.
pub(super) fn plan_volumes(policy: &KernelPolicy) -> Result<Vec<WslcVolume>, KernelError> {
    let mut out = Vec::new();
    let mut n = 0u64;
    let mut seen = Vec::new();
    for grant in policy.grants() {
        let key = path_key(&grant.path);
        if seen.iter().any(|prior| prior == &key) {
            continue;
        }
        seen.push(key);
        if system_or_null(&grant.path) {
            continue;
        }
        if policy
            .dest_denies()
            .iter()
            .any(|deny| path_key(&deny.path) == path_key(&grant.path))
        {
            continue;
        }
        let _ = container_path(&grant.path)?;
        let _ = walk_cap();
        check_grant_root(&grant.path)?;
        let dirty = grant_dir_dirty(&grant.path, policy);
        if !dirty {
            let mut reparses = 0u64;
            walk_clean_reparses(&grant.path, &grant.path, &mut reparses)?;
            out.push(WslcVolume {
                container: container_path(&grant.path)?,
                host: grant.path.clone(),
                read_write: matches!(grant.access, super::KernelAccess::ReadWrite),
                projection_for: None,
                omitted: Vec::new(),
            });
        } else {
            let proj = projection_path(&grant.path, policy, n)?;
            n += 1;
            let omitted = omitted_names(&grant.path, policy)?;
            out.push(WslcVolume {
                container: container_path(&proj)?,
                host: proj,
                read_write: matches!(grant.access, super::KernelAccess::ReadWrite),
                projection_for: Some(grant.path.clone()),
                omitted,
            });
        }
        if out.len() > VOLUME_CAP {
            return Err(KernelError::WindowsBackend(
                "wslc mount set is too large".into(),
            ));
        }
    }
    Ok(out)
}

/// Volumes for a WSLC request. Dirty grants are materialized.
pub(super) fn volumes(policy: &KernelPolicy) -> Result<Vec<WslcVolume>, KernelError> {
    let planned = plan_volumes(policy)?;
    let mut made = Vec::new();
    for vol in &planned {
        let Some(real) = &vol.projection_for else {
            continue;
        };
        if let Err(err) = materialize(real, &vol.host, policy) {
            for host in &made {
                let _ = fs::remove_dir_all(host);
            }
            let _ = fs::remove_dir_all(&vol.host);
            return Err(err);
        }
        made.push(vol.host.clone());
    }
    Ok(planned)
}

pub fn wslc_policy_lines(policy: &KernelPolicy) -> Result<Vec<String>, KernelError> {
    refuse_unsupported(policy)?;
    let vols = plan_volumes(policy)?;
    let mut lines = Vec::new();
    lines.push(format!("wslc-image: {}", policy.wslc_image()));
    match policy.wslc_image_tar() {
        Some(path) => lines.push(format!(
            "wslc-image-tar: {} (ignored when {} is already cached)",
            path.display(),
            policy.wslc_image()
        )),
        None => lines.push("wslc-image-tar: none".into()),
    }
    let network = if policy.network_blocked() {
        "blocked"
    } else {
        "bridged"
    };
    lines.push(format!("wslc-network: {network}"));
    let env = match policy.wslc_env_scope() {
        WslcEnvScope::Image => "image",
        WslcEnvScope::Merge => "merge",
        WslcEnvScope::Replace => "replace",
    };
    lines.push(format!("wslc-env: {env}"));
    for vol in &vols {
        let access = if vol.read_write { "rw" } else { "ro" };
        lines.push(format!(
            "wslc-mount: {} {access} {}",
            vol.container,
            vol.host.display()
        ));
        if let Some(real) = &vol.projection_for {
            lines.push(format!(
                "wslc-projection: {} for {}",
                vol.host.display(),
                real.display()
            ));
        }
        for omit in &vol.omitted {
            lines.push(format!("wslc-omit: {}", omit.display()));
        }
    }
    Ok(lines)
}

pub fn wslc_doctor_lines(image: &str) -> (Vec<String>, bool) {
    #[cfg(not(feature = "wslc"))]
    {
        doctor_feature_off(image)
    }
    #[cfg(feature = "wslc")]
    {
        if !dll_present() {
            let lines = vec![
                "wslc-feature: on".into(),
                "wslc-dll: absent".into(),
                "wslc-components: unprobed".into(),
                format!("wslc-image: {image}"),
                "wslc-pull: never".into(),
                "wslc-error: wslc sdk dll is absent".into(),
            ];
            return (lines, true);
        }
        match component_probe() {
            Ok(()) => {
                let lines = vec![
                    "wslc-feature: on".into(),
                    "wslc-dll: present".into(),
                    "wslc-components: none".into(),
                    format!("wslc-image: {image}"),
                    "wslc-pull: never".into(),
                ];
                (lines, false)
            }
            Err(detail) if detail == "wslc sdk dll is absent" => {
                let lines = vec![
                    "wslc-feature: on".into(),
                    "wslc-dll: absent".into(),
                    "wslc-components: unprobed".into(),
                    format!("wslc-image: {image}"),
                    "wslc-pull: never".into(),
                    format!("wslc-error: {detail}"),
                ];
                (lines, true)
            }
            Err(detail) => {
                let lines = vec![
                    "wslc-feature: on".into(),
                    "wslc-dll: present".into(),
                    format!("wslc-components: {}", component_label(&detail)),
                    format!("wslc-image: {image}"),
                    "wslc-pull: never".into(),
                    format!("wslc-error: {detail}"),
                ];
                (lines, true)
            }
        }
    }
}

#[cfg(not(feature = "wslc"))]
fn doctor_feature_off(image: &str) -> (Vec<String>, bool) {
    let lines = vec![
        "wslc-feature: off".into(),
        "wslc-dll: unprobed".into(),
        "wslc-components: unprobed".into(),
        format!("wslc-image: {image}"),
        "wslc-pull: never".into(),
        "wslc-error: wslc backend is not compiled".into(),
    ];
    (lines, true)
}

#[cfg(feature = "wslc")]
fn component_label(detail: &str) -> String {
    detail
        .strip_prefix("wslc components are missing: ")
        .unwrap_or("unprobed")
        .to_string()
}

/// `WslcGetMissingComponents` does not open a session and does not pull.
#[cfg(feature = "wslc")]
fn component_probe() -> Result<(), String> {
    if dll_hook() == Some(true) {
        return Ok(());
    }
    use mxc_sdk::wslc_common::wslc_bindings::{S_OK, WslcSdk};
    use mxc_sdk::wslc_common::wslcsdk_sys::WslcComponentFlags;
    let sdk = WslcSdk::load().map_err(|err| {
        if err.contains("missing") && err.contains("export") {
            "wslc components are missing: SdkNeedsUpdate".to_string()
        } else {
            "wslc sdk dll is absent".to_string()
        }
    })?;
    let mut missing = WslcComponentFlags(0);
    // The loaded SDK keeps the export for the process lifetime.
    let hr = unsafe { sdk.WslcGetMissingComponents(&mut missing) };
    if hr != S_OK {
        return Err("wslc components are missing: SdkNeedsUpdate".to_string());
    }
    if missing.any_missing() {
        return Err(format!("wslc components are missing: {missing}"));
    }
    Ok(())
}

#[cfg_attr(not(feature = "wslc"), allow(dead_code))]
pub(super) fn dll_present() -> bool {
    if let Some(forced) = dll_hook() {
        return forced;
    }
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("wslcsdk.dll")))
        .is_some_and(|path| path.is_file())
}

#[cfg_attr(not(feature = "wslc"), allow(dead_code))]
fn dll_hook() -> Option<bool> {
    DLL_HOOK.with(|slot| *slot.borrow())
}

std::thread_local! {
    static DLL_HOOK: std::cell::RefCell<Option<bool>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(super) fn set_dll_hook(value: Option<bool>) {
    DLL_HOOK.with(|slot| *slot.borrow_mut() = value);
}

fn system_or_null(path: &Path) -> bool {
    if super::system_read_dirs()
        .iter()
        .any(|dir| path_key(dir) == path_key(path))
    {
        return true;
    }
    path_key(path).ends_with("\\nul") || path.file_name().is_some_and(|name| name == "NUL")
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn path_eq(left: &Path, right: &Path) -> bool {
    path_key(left) == path_key(right)
}

/// Working directory for a path inside a dirty grant, on the projection.
///
/// A dotted path that only looks inside a volume is refused.
pub(super) fn mapped_workdir(
    volumes: &[WslcVolume],
    dir: &Path,
) -> Result<Option<PathBuf>, KernelError> {
    let collapsed = lexical_path(dir);
    if let Some(mapped) = map_collapsed(volumes, &collapsed) {
        return Ok(Some(mapped));
    }
    let looked_inside = volumes.iter().any(|vol| {
        vol.projection_for
            .as_ref()
            .is_some_and(|real| path_contains(real, dir))
            || path_contains(&vol.host, dir)
    });
    if looked_inside && path_key(dir) != path_key(&collapsed) {
        return Err(leave_grant());
    }
    Ok(None)
}

fn map_collapsed(volumes: &[WslcVolume], dir: &Path) -> Option<PathBuf> {
    for vol in volumes {
        if let Some(real) = &vol.projection_for
            && path_contains(real, dir)
        {
            return Some(join_tail(&vol.host, &relative_tail(real, dir)));
        }
        if path_contains(&vol.host, dir) {
            return Some(if path_eq(&vol.host, dir) {
                vol.host.clone()
            } else {
                join_tail(&vol.host, &relative_tail(&vol.host, dir))
            });
        }
    }
    None
}

fn join_tail(host: &Path, tail: &str) -> PathBuf {
    let mut out = host.to_path_buf();
    for part in tail.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            continue;
        }
        out.push(part);
    }
    out
}

fn path_key(path: &Path) -> String {
    let text = path.display().to_string().replace('/', "\\");
    let text = if let Some(rest) = text
        .strip_prefix("\\\\?\\UNC\\")
        .or_else(|| text.strip_prefix("\\\\?\\unc\\"))
    {
        format!("\\\\{rest}")
    } else if let Some(rest) = text.strip_prefix("\\\\?\\") {
        rest.to_string()
    } else {
        text
    };
    text.trim_end_matches('\\').to_ascii_lowercase()
}

fn path_contains(root: &Path, child: &Path) -> bool {
    let root = path_key(root);
    let child = path_key(child);
    child == root || child.starts_with(&format!("{root}\\"))
}

fn spell_key(path: &Path) -> String {
    path_key(&long_path(path))
}

fn spell_contains(root: &Path, child: &Path) -> bool {
    let root = spell_key(root);
    let child = spell_key(child);
    child == root || child.starts_with(&format!("{root}\\"))
}

fn projection_label(n: u64) -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    format!("workpen-wslc-{}-{seq}-{}", std::process::id(), n + 1)
}

/// `GetLongPathNameW` expands an 8.3 name such as `RUNNER~1`. It does not
/// follow a junction. A missing final component keeps that component and
/// expands the parent, which is what a write-deny of a file that does not
/// exist needs.
fn long_path(path: &Path) -> PathBuf {
    if let Some(got) = get_long_path(path) {
        return got;
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name())
        && let Some(parent) = get_long_path(parent)
    {
        return parent.join(name);
    }
    path.to_path_buf()
}

fn get_long_path(path: &Path) -> Option<PathBuf> {
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    let mut buf = vec![0u16; 32768];
    let n = unsafe { GetLongPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if n == 0 || n as usize >= buf.len() {
        return None;
    }
    Some(PathBuf::from(String::from_utf16_lossy(&buf[..n as usize])))
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLongPathNameW(name: *const u16, buf: *mut u16, buflen: u32) -> u32;
}

fn projection_path(grant: &Path, policy: &KernelPolicy, n: u64) -> Result<PathBuf, KernelError> {
    let drive = path_key(grant);
    let letter = drive.chars().next().unwrap_or('c');
    let label = projection_label(n);
    let candidates = [
        grant.parent().map(|parent| parent.join(&label)),
        std::env::var("LOCALAPPDATA").ok().map(|local| {
            PathBuf::from(local)
                .join("workpen")
                .join("wslc-proj")
                .join(label)
        }),
    ];
    let mut saw_inside = false;
    for candidate in candidates.into_iter().flatten() {
        if !path_key(&candidate).starts_with(&format!("{letter}:")) {
            continue;
        }
        if inside_any_grant(&candidate, policy) {
            saw_inside = true;
            continue;
        }
        return Ok(candidate);
    }
    if saw_inside {
        return Err(KernelError::WindowsBackend(
            "wslc projection directory is inside the workspace; child was not started".into(),
        ));
    }
    Err(KernelError::WindowsBackend(
        "wslc projection is not on the grant volume".into(),
    ))
}

fn inside_any_grant(dir: &Path, policy: &KernelPolicy) -> bool {
    policy
        .grants()
        .iter()
        .any(|grant| path_contains(&grant.path, dir))
}

fn materialize(src: &Path, dest: &Path, policy: &KernelPolicy) -> Result<(), KernelError> {
    fs::create_dir_all(dest).map_err(junction_err)?;
    let ids = denied_file_ids(policy)?;
    let mut seen = 0u64;
    fill(src, dest, src, policy, &mut seen, &ids)
}

fn omitted_names(root: &Path, policy: &KernelPolicy) -> Result<Vec<PathBuf>, KernelError> {
    let mut omitted = Vec::new();
    let mut seen = 0u64;
    let ids = denied_file_ids(policy)?;
    collect_omitted(root, root, policy, &ids, &mut omitted, &mut seen)?;
    Ok(omitted)
}

fn collect_omitted(
    dir: &Path,
    grant: &Path,
    policy: &KernelPolicy,
    ids: &HashSet<FileId>,
    omitted: &mut Vec<PathBuf>,
    seen: &mut u64,
) -> Result<(), KernelError> {
    if !dir.is_dir() {
        return Ok(());
    }
    let dirty = grant_dir_dirty(dir, policy);
    let Some(entries) = read_children(dir)? else {
        return Ok(());
    };
    for entry in entries {
        let Some(entry) = next_child(entry)? else {
            continue;
        };
        if dirty {
            note_seen(seen)?;
        }
        let path = entry.path();
        let Some(meta) = child_metadata(&path)? else {
            continue;
        };
        if name_denied(&path, grant, policy) || (!meta.is_dir() && file_id_denied(&path, ids)) {
            omitted.push(path);
            continue;
        }
        if is_reparse(&meta) {
            if !meta.is_dir() && reparse_file_is_denied(&path, grant, policy, ids)? {
                omitted.push(path);
            } else if meta.is_dir() {
                let target = final_target(&path)?;
                if !target_inside(grant, &target) {
                    return Err(leave_grant());
                }
            }
            continue;
        }
        if meta.is_dir() && directory_needs_fill(&path, grant, policy, ids)? {
            collect_omitted(&path, grant, policy, ids, omitted, seen)?;
        }
    }
    Ok(())
}

fn check_grant_root(path: &Path) -> Result<(), KernelError> {
    let meta = match symlink_meta(path) {
        Ok(meta) => meta,
        Err(err) => return Err(unreadable(err)),
    };
    if !is_reparse(&meta) {
        return Ok(());
    }
    let resolved = resolved_reparse_text(path, path)?;
    // `target_inside` canonicalizes the grant. A junction root canonicalizes
    // to its target, so that check would call the target inside.
    if !path_contains(&lexical_path(path), &lexical_path(&resolved)) {
        return Err(leave_grant());
    }
    Ok(())
}

/// Reparse entries only. Ordinary files and directories are not charged.
/// A reparse past the walk cap still refuses the mount.
fn walk_clean_reparses(dir: &Path, grant: &Path, seen: &mut u64) -> Result<(), KernelError> {
    let Some(entries) = read_children(dir)? else {
        return Ok(());
    };
    for entry in entries {
        let Some(entry) = next_child(entry)? else {
            continue;
        };
        let path = entry.path();
        let Some(meta) = child_metadata(&path)? else {
            continue;
        };
        if is_reparse(&meta) {
            note_seen(seen)?;
            let resolved = resolved_reparse_text(&path, grant)?;
            if !target_inside(grant, &resolved) {
                return Err(leave_grant());
            }
            continue;
        }
        if meta.is_dir() {
            walk_clean_reparses(&path, grant, seen)?;
        }
    }
    Ok(())
}

fn final_target(path: &Path) -> Result<PathBuf, KernelError> {
    let mut current = lexical_path(path);
    for _ in 0..8 {
        let meta = fs::symlink_metadata(&current).map_err(|_| leave_grant())?;
        if !is_reparse(&meta) {
            return Ok(current);
        }
        let linked = fs::read_link(&current).map_err(|_| leave_grant())?;
        current = collapsed_link(&current, &linked);
    }
    Err(leave_grant())
}

fn collapsed_link(current: &Path, linked: &Path) -> PathBuf {
    lexical_path(&join_reparse_text(current, linked))
}

/// Link text joined to `current`, still containing `..`.
fn join_reparse_text(current: &Path, linked: &Path) -> PathBuf {
    let linked = strip_nt_prefix(linked);
    if linked.is_absolute() {
        linked
    } else {
        current
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("\\"))
            .join(linked)
    }
}

/// Walk link text and stat each in-grant component before `..` pops it.
/// An in-grant reparse component refuses the mount. The returned path
/// is what remains after those pops.
fn resolved_reparse_text(path: &Path, grant: &Path) -> Result<PathBuf, KernelError> {
    let linked = fs::read_link(path).map_err(|_| leave_grant())?;
    let joined = join_reparse_text(path, &linked);
    let mut current = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::Prefix(prefix) => {
                current.push(prefix.as_os_str());
            }
            Component::RootDir => current.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => match current.components().next_back() {
                Some(Component::Normal(_)) => {
                    current.pop();
                }
                Some(Component::ParentDir) | None => current.push(".."),
                _ => {}
            },
            Component::Normal(name) => {
                current.push(name);
                // An 8.3 grant spelling is not a raw prefix of the long
                // grant. Expand before deciding the component is outside,
                // and stat it before `..` pops the name.
                if !component_in_grant(grant, &current) {
                    continue;
                }
                // `sub\..\outside` must see that `sub` is a reparse
                // before `..` removes that component.
                match symlink_meta(&current) {
                    Ok(meta) if is_reparse(&meta) => return Err(leave_grant()),
                    Ok(_) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => return Err(unreadable(err)),
                }
            }
        }
    }
    Ok(current)
}

fn strictly_inside(grant: &Path, path: &Path) -> bool {
    let grant = path_key(grant);
    let path = path_key(path);
    path.starts_with(&format!("{grant}\\"))
}

/// Raw prefix, `GetLongPathNameW`, or the canonical key. Any one of
/// those means the component is inside the grant and must be stated.
fn component_in_grant(grant: &Path, path: &Path) -> bool {
    if strictly_inside(grant, path) {
        return true;
    }
    let long = long_path(path);
    if strictly_inside(grant, &long) {
        return true;
    }
    let Some(path_canon) = canonical_key(path) else {
        return false;
    };
    let grant_canon = canonical_key(grant).unwrap_or_else(|| path_key(grant));
    path_canon.starts_with(&format!("{grant_canon}\\"))
}

fn strip_nt_prefix(path: &Path) -> PathBuf {
    let text = path.display().to_string();
    let text = if let Some(rest) = text.strip_prefix(r"\\??\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = text.strip_prefix(r"\\??\") {
        rest.to_string()
    } else if let Some(rest) = text.strip_prefix(r"\??\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = text.strip_prefix(r"\??\") {
        rest.to_string()
    } else if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = text.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        text
    };
    PathBuf::from(text)
}

fn target_inside(grant: &Path, target: &Path) -> bool {
    let grant = lexical_path(grant);
    let target = lexical_path(target);
    if path_contains(&grant, &target) {
        return true;
    }
    let Some(grant_key) = canonical_key(&grant) else {
        return false;
    };
    let Some(target_key) = canonical_key(&target) else {
        return false;
    };
    target_key == grant_key || target_key.starts_with(&format!("{grant_key}\\"))
}

fn canonical_key(path: &Path) -> Option<String> {
    std::fs::canonicalize(path).ok().map(|path| path_key(&path))
}

pub(super) fn lexical_path(path: &Path) -> PathBuf {
    let path = strip_nt_prefix(path);
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn leave_grant() -> KernelError {
    KernelError::WindowsBackend("wslc mount target leaves the grant".into())
}

fn walk_limit() -> KernelError {
    KernelError::WindowsBackend("wslc mount walk exceeded; child was not started".into())
}

fn unreadable(err: std::io::Error) -> KernelError {
    KernelError::WindowsBackend(format!(
        "wslc mount entry is unreadable; child was not started ({err})"
    ))
}

fn walk_cap() -> u64 {
    #[cfg(test)]
    {
        let set = WALK_CAP.with(Cell::get);
        let cap = if set == 0 { WALK_LIMIT } else { set };
        OBSERVED_CAP.with(|slot| slot.set(cap));
        return cap;
    }
    #[cfg(not(test))]
    WALK_LIMIT
}

fn note_seen(seen: &mut u64) -> Result<(), KernelError> {
    *seen += 1;
    if *seen > walk_cap() {
        return Err(walk_limit());
    }
    Ok(())
}

fn symlink_meta(path: &Path) -> std::io::Result<fs::Metadata> {
    #[cfg(test)]
    if let Some(kind) = injected_meta_error(path) {
        return Err(std::io::Error::new(kind, "injected"));
    }
    fs::symlink_metadata(path)
}

#[cfg(test)]
fn injected_meta_error(path: &Path) -> Option<std::io::ErrorKind> {
    let kind = META_KIND.with(Cell::get)?;
    let name = META_NAME.with(|slot| slot.borrow().clone());
    if name.is_empty()
        || path
            .file_name()
            .and_then(|got| got.to_str())
            .is_some_and(|got| got == name)
    {
        return Some(kind);
    }
    None
}

fn child_metadata(path: &Path) -> Result<Option<fs::Metadata>, KernelError> {
    match symlink_meta(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(unreadable(err)),
    }
}

fn read_children(path: &Path) -> Result<Option<fs::ReadDir>, KernelError> {
    match fs::read_dir(path) {
        Ok(entries) => Ok(Some(entries)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(unreadable(err)),
    }
}

fn next_child(
    entry: Result<fs::DirEntry, std::io::Error>,
) -> Result<Option<fs::DirEntry>, KernelError> {
    match entry {
        Ok(entry) => Ok(Some(entry)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(unreadable(err)),
    }
}

fn relative_tail(root: &Path, child: &Path) -> String {
    let root = path_key(root);
    let child = path_key(child);
    child
        .strip_prefix(&root)
        .unwrap_or("")
        .trim_start_matches('\\')
        .replace('\\', "/")
}

fn relative_spell_tail(root: &Path, child: &Path) -> String {
    let root = spell_key(root);
    let child = spell_key(child);
    child
        .strip_prefix(&root)
        .unwrap_or("")
        .trim_start_matches('\\')
        .replace('\\', "/")
}

fn fill(
    src: &Path,
    dest: &Path,
    grant: &Path,
    policy: &KernelPolicy,
    seen: &mut u64,
    ids: &HashSet<FileId>,
) -> Result<(), KernelError> {
    let dirty = grant_dir_dirty(src, policy);
    let Some(entries) = read_children(src)? else {
        return Ok(());
    };
    for entry in entries {
        let Some(entry) = next_child(entry)? else {
            continue;
        };
        if dirty {
            note_seen(seen)?;
        }
        let path = entry.path();
        if name_denied(&path, grant, policy) {
            continue;
        }
        let Some(meta) = child_metadata(&path)? else {
            continue;
        };
        let link = dest.join(entry.file_name());
        if is_reparse(&meta) {
            project_reparse(&path, &link, grant, policy, seen, ids)?;
            continue;
        }
        if meta.is_dir() {
            if directory_needs_fill(&path, grant, policy, ids)? {
                fs::create_dir_all(&link).map_err(junction_err)?;
                fill(&path, &link, grant, policy, seen, ids)?;
            } else if junction(&link, &path).is_err() {
                return Err(junction_failed());
            }
        } else if file_id_denied(&path, ids) {
            continue;
        } else if fs::hard_link(&path, &link).is_err() {
            return Err(hardlink_failed());
        }
    }
    Ok(())
}

fn project_reparse(
    path: &Path,
    link: &Path,
    grant: &Path,
    policy: &KernelPolicy,
    seen: &mut u64,
    ids: &HashSet<FileId>,
) -> Result<(), KernelError> {
    let target = final_target(path)?;
    if !target_inside(grant, &target) {
        return Err(leave_grant());
    }
    let target_meta = fs::symlink_metadata(&target).map_err(|_| leave_grant())?;
    if target_meta.is_dir() {
        if directory_needs_fill(&target, grant, policy, ids)? {
            fs::create_dir_all(link).map_err(junction_err)?;
            fill(&target, link, grant, policy, seen, ids)?;
        } else if junction(link, &target).is_err() {
            return Err(junction_failed());
        }
        return Ok(());
    }
    if name_denied(&target, grant, policy)
        || file_id_denied(&target, ids)
        || file_id_denied(path, ids)
    {
        return Ok(());
    }
    if fs::hard_link(&target, link).is_err() {
        return Err(hardlink_failed());
    }
    Ok(())
}

fn reparse_file_is_denied(
    path: &Path,
    grant: &Path,
    policy: &KernelPolicy,
    ids: &HashSet<FileId>,
) -> Result<bool, KernelError> {
    let target = final_target(path)?;
    if !target_inside(grant, &target) {
        return Err(leave_grant());
    }
    Ok(name_denied(&target, grant, policy) || file_id_denied(&target, ids))
}

fn junction_failed() -> KernelError {
    KernelError::WindowsBackend("wslc projection junction failed; child was not started".into())
}

fn hardlink_failed() -> KernelError {
    KernelError::WindowsBackend("wslc projection hardlink failed; child was not started".into())
}

fn junction_err(err: std::io::Error) -> KernelError {
    KernelError::WindowsBackend(format!(
        "wslc projection junction failed; child was not started ({err})"
    ))
}

fn write_path_denied(path: &Path, policy: &KernelPolicy) -> bool {
    let path = spell_key(path);
    policy.write_denies().iter().any(|deny| {
        let deny = spell_key(deny);
        path == deny || path.starts_with(&format!("{deny}\\"))
    })
}

fn name_denied(path: &Path, grant: &Path, policy: &KernelPolicy) -> bool {
    if policy
        .dest_denies()
        .iter()
        .any(|deny| path_key(&deny.path) == path_key(path))
    {
        return true;
    }
    crate::deny::path_is_denied_under_root(
        policy.deny_policy().globs(),
        &path.display().to_string(),
        grant,
    )
}

fn directory_needs_fill(
    dir: &Path,
    grant: &Path,
    policy: &KernelPolicy,
    ids: &HashSet<FileId>,
) -> Result<bool, KernelError> {
    let mut visited = HashSet::new();
    directory_needs_fill_visit(dir, grant, policy, ids, &mut visited)
}

fn directory_needs_fill_visit(
    dir: &Path,
    grant: &Path,
    policy: &KernelPolicy,
    ids: &HashSet<FileId>,
    visited: &mut HashSet<String>,
) -> Result<bool, KernelError> {
    if grant_dir_dirty(dir, policy) {
        return Ok(true);
    }
    if !visited.insert(path_key(dir)) {
        return Ok(false);
    }
    let Some(entries) = read_children(dir)? else {
        return Ok(false);
    };
    for entry in entries {
        let Some(entry) = next_child(entry)? else {
            continue;
        };
        let path = entry.path();
        let Some(meta) = child_metadata(&path)? else {
            continue;
        };
        if name_denied(&path, grant, policy) || (!meta.is_dir() && file_id_denied(&path, ids)) {
            return Ok(true);
        }
        if is_reparse(&meta) {
            let target = final_target(&path)?;
            if !target_inside(grant, &target) {
                return Err(leave_grant());
            }
            let target_meta = fs::symlink_metadata(&target).map_err(|_| leave_grant())?;
            if target_meta.is_dir() {
                if directory_needs_fill_visit(&target, grant, policy, ids, visited)? {
                    return Ok(true);
                }
            } else if name_denied(&target, grant, policy)
                || file_id_denied(&target, ids)
                || file_id_denied(&path, ids)
            {
                return Ok(true);
            }
            continue;
        }
        if meta.is_dir() && directory_needs_fill_visit(&path, grant, policy, ids, visited)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn grant_dir_dirty(dir: &Path, policy: &KernelPolicy) -> bool {
    policy
        .dest_denies()
        .iter()
        .any(|deny| path_contains(dir, &deny.path))
        || policy
            .write_denies()
            .iter()
            .any(|deny| spell_contains(dir, deny) && spell_key(dir) != spell_key(deny))
}

fn is_reparse(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_attributes() & REPARSE != 0
}

fn junction(link: &Path, target: &Path) -> std::io::Result<()> {
    fs::create_dir(link)?;
    if let Err(err) = set_mount_point(link, target) {
        let _ = fs::remove_dir(link);
        return Err(err);
    }
    Ok(())
}

fn set_mount_point(link: &Path, target: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_SHARE_READ: u32 = 0x0001;
    const FILE_SHARE_WRITE: u32 = 0x0002;
    const FILE_SHARE_DELETE: u32 = 0x0004;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
    const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
    const INVALID_HANDLE_VALUE: isize = -1;

    let dos = directory_target(target);
    let print = wide_nul(&dos);
    let substitute = wide_nul(&format!(r"\??\{dos}"));
    let sub_bytes = utf16_bytes(&substitute)?;
    let print_bytes = utf16_bytes(&print)?;
    let print_off = sub_bytes + 2;
    let data_len = 8 + sub_bytes + 2 + print_bytes + 2;
    let data_len = u16::try_from(data_len).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "wslc reparse path is too long",
        )
    })?;
    let sub_len = u16::try_from(sub_bytes).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "wslc reparse path is too long",
        )
    })?;
    let print_len = u16::try_from(print_bytes).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "wslc reparse path is too long",
        )
    })?;
    let print_at = u16::try_from(print_off).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "wslc reparse path is too long",
        )
    })?;
    let mut buf = vec![0u8; 8 + usize::from(data_len)];
    buf[0..4].copy_from_slice(&IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
    buf[4..6].copy_from_slice(&data_len.to_le_bytes());
    buf[8..10].copy_from_slice(&0u16.to_le_bytes());
    buf[10..12].copy_from_slice(&sub_len.to_le_bytes());
    buf[12..14].copy_from_slice(&print_at.to_le_bytes());
    buf[14..16].copy_from_slice(&print_len.to_le_bytes());
    write_utf16(&substitute, &mut buf[16..16 + usize::from(sub_len) + 2]);
    let print_start = 16 + usize::from(print_at);
    write_utf16(
        &print,
        &mut buf[print_start..print_start + usize::from(print_len) + 2],
    );

    let wide = link
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    #[link(name = "kernel32")]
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
        fn DeviceIoControl(
            device: *mut core::ffi::c_void,
            code: u32,
            input: *const u8,
            input_len: u32,
            output: *mut u8,
            output_len: u32,
            returned: *mut u32,
            overlapped: *mut core::ffi::c_void,
        ) -> i32;
        fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
        fn GetLastError() -> u32;
    }
    // SAFETY: `wide` is a NUL-terminated directory path created just above.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            core::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            core::ptr::null_mut(),
        )
    };
    if handle as isize == INVALID_HANDLE_VALUE {
        let err = unsafe { GetLastError() };
        return Err(std::io::Error::from_raw_os_error(err as i32));
    }
    let mut returned = 0u32;
    // SAFETY: `handle` is the new directory. `buf` is a mount-point reparse buffer.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_SET_REPARSE_POINT,
            buf.as_ptr(),
            u32::try_from(buf.len()).unwrap_or(u32::MAX),
            core::ptr::null_mut(),
            0,
            &mut returned,
            core::ptr::null_mut(),
        )
    };
    let err = if ok == 0 {
        Some(unsafe { GetLastError() })
    } else {
        None
    };
    unsafe { CloseHandle(handle) };
    if let Some(err) = err {
        return Err(std::io::Error::from_raw_os_error(err as i32));
    }
    Ok(())
}

fn directory_target(path: &Path) -> String {
    let text = strip_nt_prefix(path).display().to_string();
    if text.ends_with('\\') || text.ends_with('/') {
        text
    } else {
        format!("{text}\\")
    }
}

fn wide_nul(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn utf16_bytes(wide: &[u16]) -> std::io::Result<usize> {
    let chars = wide.len().saturating_sub(1);
    let bytes = chars.saturating_mul(2);
    if u16::try_from(bytes).is_err() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "wslc reparse path is too long",
        ));
    }
    Ok(bytes)
}

fn write_utf16(wide: &[u16], dest: &mut [u8]) {
    for (index, unit) in wide.iter().enumerate() {
        let bytes = unit.to_le_bytes();
        dest[index * 2] = bytes[0];
        dest[index * 2 + 1] = bytes[1];
    }
}

#[cfg(test)]
thread_local! {
    static FILE_ID_FAIL: Cell<bool> = const { Cell::new(false) };
    static WALK_CAP: Cell<u64> = const { Cell::new(0) };
    static OBSERVED_CAP: Cell<u64> = const { Cell::new(0) };
    static META_KIND: Cell<Option<std::io::ErrorKind>> = const { Cell::new(None) };
    static META_NAME: RefCell<String> = const { RefCell::new(String::new()) };
}

#[cfg(test)]
struct FileIdFailGuard;

#[cfg(test)]
impl Drop for FileIdFailGuard {
    fn drop(&mut self) {
        FILE_ID_FAIL.with(|fail| fail.set(false));
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct FileId {
    volume: u32,
    index: u64,
}

fn denied_file_ids(policy: &KernelPolicy) -> Result<HashSet<FileId>, KernelError> {
    let mut ids = HashSet::new();
    for deny in policy.dest_denies() {
        if let Some(id) = file_id(&deny.path) {
            ids.insert(id);
            continue;
        }
        match fs::symlink_metadata(&deny.path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Ok(meta) if meta.is_dir() => continue,
            Ok(_) => {
                return Err(KernelError::WindowsBackend(
                    "wslc projection file id failed; child was not started".into(),
                ));
            }
            Err(err) => return Err(unreadable(err)),
        }
    }
    Ok(ids)
}

fn file_id_denied(path: &Path, ids: &HashSet<FileId>) -> bool {
    classify_file_id(file_id(path), ids)
}

fn classify_file_id(id: Option<FileId>, ids: &HashSet<FileId>) -> bool {
    if ids.is_empty() {
        return false;
    }
    match id {
        Some(id) => ids.contains(&id),
        None => true,
    }
}

fn file_id(path: &Path) -> Option<FileId> {
    #[cfg(test)]
    if FILE_ID_FAIL.with(|fail| fail.get()) {
        return None;
    }
    use std::os::windows::ffi::OsStrExt;

    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const FILE_SHARE_READ: u32 = 0x0001;
    const FILE_SHARE_WRITE: u32 = 0x0002;
    const FILE_SHARE_DELETE: u32 = 0x0004;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const INVALID_HANDLE_VALUE: isize = -1;

    #[link(name = "kernel32")]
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
        fn GetFileInformationByHandle(
            file: *mut core::ffi::c_void,
            info: *mut ByHandleFileInformation,
        ) -> i32;
        fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
    }
    #[repr(C)]
    struct ByHandleFileInformation {
        attributes: u32,
        creation_lo: u32,
        creation_hi: u32,
        access_lo: u32,
        access_hi: u32,
        write_lo: u32,
        write_hi: u32,
        volume: u32,
        size_high: u32,
        size_low: u32,
        links: u32,
        index_high: u32,
        index_low: u32,
    }

    let wide = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    // SAFETY: `wide` is a NUL-terminated path.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            core::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            core::ptr::null_mut(),
        )
    };
    if handle as isize == INVALID_HANDLE_VALUE {
        return None;
    }
    let mut info = ByHandleFileInformation {
        attributes: 0,
        creation_lo: 0,
        creation_hi: 0,
        access_lo: 0,
        access_hi: 0,
        write_lo: 0,
        write_hi: 0,
        volume: 0,
        size_high: 0,
        size_low: 0,
        links: 0,
        index_high: 0,
        index_low: 0,
    };
    // SAFETY: `handle` is an open file and `info` matches the Win32 layout.
    let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
    unsafe { CloseHandle(handle) };
    if ok == 0 {
        return None;
    }
    Some(FileId {
        volume: info.volume,
        index: (u64::from(info.index_high) << 32) | u64::from(info.index_low),
    })
}

#[cfg_attr(not(feature = "wslc"), allow(dead_code))]
pub(super) fn copy_back(vol: &WslcVolume, policy: &KernelPolicy) -> Result<(), KernelError> {
    let Some(real) = &vol.projection_for else {
        return Ok(());
    };
    if !vol.read_write {
        return Ok(());
    }
    copy_new(&vol.host, real, real, policy)
}

#[cfg_attr(not(feature = "wslc"), allow(dead_code))]
fn host_needs_copy(proj_file: &Path, host_file: &Path) -> bool {
    if !host_file.exists() {
        return true;
    }
    match (file_id(proj_file), file_id(host_file)) {
        (Some(left), Some(right)) => left != right,
        _ => true,
    }
}

#[cfg_attr(not(feature = "wslc"), allow(dead_code))]
fn copy_new(
    proj: &Path,
    real: &Path,
    grant: &Path,
    policy: &KernelPolicy,
) -> Result<(), KernelError> {
    let entries = match fs::read_dir(proj) {
        Ok(entries) => entries,
        Err(err) => {
            return Err(KernelError::WindowsBackend(format!(
                "wslc projection copy back failed {} ({err})",
                proj.display()
            )));
        }
    };
    for entry in entries {
        let entry = entry.map_err(|err| {
            KernelError::WindowsBackend(format!("wslc projection copy back failed ({err})"))
        })?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|err| {
            KernelError::WindowsBackend(format!("wslc projection copy back failed ({err})"))
        })?;
        if is_reparse(&meta) {
            continue;
        }
        let dest = real.join(entry.file_name());
        if write_path_denied(&dest, policy) || name_denied(&dest, grant, policy) {
            continue;
        }
        if meta.is_dir() {
            if !dest.exists() {
                fs::create_dir(&dest).map_err(|err| {
                    KernelError::WindowsBackend(format!(
                        "wslc projection copy back failed {} ({err})",
                        proj.display()
                    ))
                })?;
            }
            copy_new(&path, &dest, grant, policy)?;
        } else if host_needs_copy(&path, &dest) {
            fs::copy(&path, &dest).map_err(|err| {
                KernelError::WindowsBackend(format!(
                    "wslc projection copy back failed {} ({err})",
                    dest.display()
                ))
            })?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_argv_refuses_cmd_and_keeps_sh() {
        assert!(windows_argv(OsStr::new("cmd")));
        assert!(windows_argv(OsStr::new("pwsh.exe")));
        assert!(windows_argv(OsStr::new(r"C:\Windows\System32\cmd.exe")));
        assert!(!windows_argv(OsStr::new("sh")));
        assert!(!windows_argv(OsStr::new("git")));
    }

    #[test]
    fn dirty_grant_projects_without_env() {
        let dir = tempfile::tempdir().expect("temp");
        fs::write(dir.path().join(".env"), "SECRET").expect("env");
        fs::create_dir(dir.path().join("src")).expect("src");
        fs::write(dir.path().join("src").join("main.rs"), "fn main() {}").expect("rs");
        fs::create_dir(dir.path().join("a&b")).expect("odd name");
        fs::write(dir.path().join("a&b").join("f.txt"), "x").expect("odd file");
        fs::write(dir.path().join("keep.txt"), "keep").expect("keep");
        let policy =
            super::super::process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        let vols = volumes(&policy).expect("volumes");
        let workspace = vols
            .iter()
            .find(|vol| vol.projection_for.is_some())
            .expect("projection");
        assert!(workspace.read_write);
        assert!(
            !workspace.host.join(".env").exists(),
            "secret must be omitted"
        );
        assert!(workspace.omitted.iter().any(|path| path.ends_with(".env")));
        let src = workspace.host.join("src");
        let meta = fs::symlink_metadata(&src).expect("src meta");
        assert!(is_reparse(&meta), "src must be a junction");
        assert!(path_eq(
            &final_target(&src).expect("src target"),
            &dir.path().join("src")
        ));
        let odd = workspace.host.join("a&b");
        assert!(
            is_reparse(&fs::symlink_metadata(&odd).expect("odd meta")),
            "a directory named a&b must be a junction"
        );
        assert!(workspace.host.join("keep.txt").is_file());
        let _ = fs::remove_dir_all(&workspace.host);
    }

    #[test]
    fn dotted_reparse_target_is_not_inside_the_grant() {
        let grant = Path::new(r"C:\grant");
        let dotted = Path::new(r"C:\grant\..\secret");
        assert!(
            !path_contains(grant, &lexical_path(dotted)),
            "a dotted prefix must not count as inside the grant"
        );
        let joined = collapsed_link(Path::new(r"C:\grant\link"), Path::new(r"..\secret"));
        assert_eq!(path_key(&joined), r"c:\secret");
        assert!(!path_contains(grant, &joined));
        let prefixed = collapsed_link(
            Path::new(r"C:\grant\door"),
            Path::new(r"\\??\C:\grant\vault\"),
        );
        assert!(path_contains(grant, &prefixed), "{}", prefixed.display());
    }

    #[test]
    fn outward_reparse_does_not_project() {
        let root = tempfile::tempdir().expect("temp");
        let grant = root.path().join("grant");
        fs::create_dir(&grant).expect("grant");
        fs::write(grant.join(".env"), "SECRET").expect("env");
        let secret = root.path().join("secret");
        fs::create_dir(&secret).expect("secret");
        let link = grant.join("escape");
        let dotted = grant.join("..").join("secret");
        junction(&link, &dotted).expect("dotted junction");
        let stored = fs::read_link(&link).expect("read link");
        assert!(
            stored.display().to_string().contains(".."),
            "reparse lost the dots: {}",
            stored.display()
        );
        let policy = super::super::process_jail(&grant, std::iter::empty::<&Path>()).expect("jail");
        match volumes(&policy) {
            Err(err) => assert!(
                err.to_string()
                    .contains("wslc mount target leaves the grant"),
                "{err}"
            ),
            Ok(_) => panic!("outward target was projected"),
        }
        let sibling = root.path().join("workpen-wslc-1");
        assert!(!sibling.exists(), "projection {}", sibling.display());
    }

    #[test]
    fn clean_reparse_dotdot_through_a_symlink_leaves_the_grant() {
        let root = tempfile::tempdir().expect("temp");
        let grant = root.path().join("grant");
        let vault = grant.join("vault");
        fs::create_dir_all(&vault).expect("vault");
        fs::write(grant.join("sentinel"), "in").expect("sentinel");
        junction(&grant.join("sub"), &vault).expect("sub junction");
        let hole = grant.join("hole");
        let dotted = grant.join("sub").join("..").join("sentinel");
        junction(&hole, &dotted).expect("dotted junction");
        let stored = fs::read_link(&hole).expect("read link");
        assert!(
            stored.display().to_string().contains(".."),
            "reparse lost the dots: {}",
            stored.display()
        );
        let policy = super::super::process_jail(&grant, std::iter::empty::<&Path>()).expect("jail");
        match volumes(&policy) {
            Err(err) => assert!(
                err.to_string()
                    .contains("wslc mount target leaves the grant"),
                "{err}"
            ),
            Ok(_) => panic!("dot-dot through a symlink was mounted"),
        }
    }

    #[test]
    fn clean_inside_reparse_stays_allowed() {
        let root = tempfile::tempdir().expect("temp");
        let grant = root.path().join("grant");
        let vault = grant.join("vault");
        fs::create_dir_all(&vault).expect("vault");
        fs::write(vault.join("ok.txt"), "ok").expect("ok");
        junction(&grant.join("door"), &vault).expect("door");
        let policy = super::super::process_jail(&grant, std::iter::empty::<&Path>()).expect("jail");
        let vols = volumes(&policy).expect("inside link stays mounted");
        assert!(
            vols.iter()
                .any(|vol| vol.projection_for.is_none() && path_eq(&vol.host, &grant)),
            "clean mount should keep the grant"
        );
        assert!(is_reparse(
            &fs::symlink_metadata(grant.join("door")).expect("door meta")
        ));
    }

    #[test]
    fn clean_dotdot_through_a_real_directory_stays_inside() {
        let root = tempfile::tempdir().expect("temp");
        let grant = root.path().join("grant");
        let vault = grant.join("vault");
        let sentinel = grant.join("sentinel");
        fs::create_dir_all(&vault).expect("vault");
        fs::create_dir(&sentinel).expect("sentinel");
        let door = grant.join("door");
        let dotted = vault.join("..").join("sentinel");
        junction(&door, &dotted).expect("door");
        let stored = fs::read_link(&door).expect("read link");
        assert!(
            stored.display().to_string().contains(".."),
            "reparse lost the dots: {}",
            stored.display()
        );
        let policy = super::super::process_jail(&grant, std::iter::empty::<&Path>()).expect("jail");
        volumes(&policy).expect("vault/../sentinel stays inside the grant");
    }

    #[test]
    fn clean_dotdot_outside_leaves_the_grant() {
        let root = tempfile::tempdir().expect("temp");
        let grant = root.path().join("grant");
        fs::create_dir(&grant).expect("grant");
        let outside = root.path().join("outside");
        fs::create_dir(&outside).expect("outside");
        let escape = grant.join("escape");
        let dotted = grant.join("..").join("outside");
        junction(&escape, &dotted).expect("escape");
        let stored = fs::read_link(&escape).expect("read link");
        assert!(
            stored.display().to_string().contains(".."),
            "reparse lost the dots: {}",
            stored.display()
        );
        let policy = super::super::process_jail(&grant, std::iter::empty::<&Path>()).expect("jail");
        match volumes(&policy) {
            Err(err) => assert!(
                err.to_string()
                    .contains("wslc mount target leaves the grant"),
                "{err}"
            ),
            Ok(_) => panic!("..\\outside was mounted"),
        }
    }

    /// A link target whose raw key is not a prefix of `grant`, with `..`
    /// still in the text. An 8.3 grant spelling is that target. When this
    /// volume has no short name, a junction outside the grant is the same
    /// shape: its canonical key is inside and its raw key is not.
    fn non_prefix_dotdot_target(grant: &Path) -> PathBuf {
        if let Some(short) = short_grant_path(grant)
            && path_key(&short) != path_key(grant)
        {
            return short.join("sub").join("..").join("sentinel");
        }
        let alias = grant.parent().expect("grant parent").join("alias-outside");
        junction(&alias, grant)
            .unwrap_or_else(|err| panic!("host cannot build a non-prefix reparse spelling: {err}"));
        alias.join("sub").join("..").join("sentinel")
    }

    fn short_grant_path(grant: &Path) -> Option<PathBuf> {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetShortPathNameW(name: *const u16, buf: *mut u16, buflen: u32) -> u32;
        }
        let mut wide: Vec<u16> = grant.as_os_str().encode_wide().collect();
        wide.push(0);
        let mut buf = vec![0u16; 32768];
        let n = unsafe { GetShortPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if n == 0 || n as usize >= buf.len() {
            return None;
        }
        Some(PathBuf::from(String::from_utf16_lossy(&buf[..n as usize])))
    }

    #[test]
    fn clean_short_name_dotdot_through_a_junction_leaves_the_grant() {
        let root = tempfile::tempdir().expect("temp");
        let grant = root.path().join("grant");
        let vault = grant.join("vault");
        let sentinel = grant.join("sentinel");
        fs::create_dir_all(&vault).expect("vault");
        fs::create_dir(&sentinel).expect("sentinel");
        junction(&grant.join("sub"), &vault).expect("sub");
        let hole = grant.join("hole");
        let dotted = non_prefix_dotdot_target(&grant);
        junction(&hole, &dotted).expect("dotted junction");
        let stored = fs::read_link(&hole).expect("read link");
        let stored_text = stored.display().to_string();
        assert!(
            stored_text.contains(".."),
            "reparse lost the dots: {stored_text}"
        );
        assert!(
            !strictly_inside(&grant, &stored),
            "stored target is a raw grant prefix: {stored_text}"
        );
        let policy = super::super::process_jail(&grant, std::iter::empty::<&Path>()).expect("jail");
        match volumes(&policy) {
            Err(err) => assert!(
                err.to_string()
                    .contains("wslc mount target leaves the grant"),
                "{err}"
            ),
            Ok(_) => panic!("dot-dot through a junction was mounted: {stored_text}"),
        }
    }

    #[test]
    fn inward_reparse_with_a_secret_is_copied() {
        let dir = tempfile::tempdir().expect("temp");
        fs::write(dir.path().join(".env"), "SECRET").expect("env");
        let vault = dir.path().join("vault");
        fs::create_dir(&vault).expect("vault");
        fs::write(vault.join(".env"), "NESTED").expect("nested");
        fs::write(vault.join("ok.txt"), "ok").expect("ok");
        junction(&dir.path().join("door"), &vault).expect("door");
        let policy =
            super::super::process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        let vols = volumes(&policy).expect("volumes");
        let workspace = vols
            .iter()
            .find(|vol| vol.projection_for.is_some())
            .expect("projection");
        let door = workspace.host.join("door");
        let meta = fs::symlink_metadata(&door).expect("door meta");
        assert!(!is_reparse(&meta), "door must not open the real vault");
        assert!(!door.join(".env").exists(), "nested secret must be omitted");
        assert_eq!(fs::read_to_string(door.join("ok.txt")).expect("ok"), "ok");
        let _ = fs::remove_dir_all(&workspace.host);
    }

    #[test]
    fn hardlink_alias_of_env_is_omitted() {
        let dir = tempfile::tempdir().expect("temp");
        fs::write(dir.path().join(".env"), "SECRET").expect("env");
        fs::write(dir.path().join("keep.txt"), "keep").expect("keep");
        let policy =
            super::super::process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        fs::hard_link(dir.path().join(".env"), dir.path().join("notes.txt")).expect("alias");
        assert!(
            policy
                .dest_denies()
                .iter()
                .all(|deny| !deny.path.ends_with("notes.txt")),
            "the alias must not already be a dest-deny"
        );
        let vols = volumes(&policy).expect("volumes");
        let workspace = vols
            .iter()
            .find(|vol| vol.projection_for.is_some())
            .expect("projection");
        assert!(!workspace.host.join("notes.txt").exists());
        assert!(!workspace.host.join(".env").exists());
        assert!(workspace.host.join("keep.txt").is_file());
        let _ = fs::remove_dir_all(&workspace.host);
    }

    #[test]
    fn copy_back_overwrites_a_replaced_file() {
        let real = tempfile::tempdir().expect("real");
        let proj = tempfile::tempdir().expect("proj");
        fs::write(real.path().join("keep.txt"), "old").expect("old");
        fs::write(proj.path().join("keep.txt"), "new").expect("new");
        let policy =
            super::super::process_jail(real.path(), std::iter::empty::<&Path>()).expect("jail");
        let vol = WslcVolume {
            host: proj.path().to_path_buf(),
            container: "/mnt/c/proj".into(),
            read_write: true,
            projection_for: Some(real.path().to_path_buf()),
            omitted: Vec::new(),
        };
        copy_back(&vol, &policy).expect("copy");
        assert_eq!(
            fs::read_to_string(real.path().join("keep.txt")).expect("read"),
            "new"
        );
    }

    #[test]
    fn hardlink_under_a_clean_directory_is_omitted() {
        let dir = tempfile::tempdir().expect("temp");
        fs::write(dir.path().join(".env"), "SECRET").expect("env");
        let sub = dir.path().join("sub");
        fs::create_dir(&sub).expect("sub");
        fs::write(sub.join("ok.txt"), "ok").expect("ok");
        let policy =
            super::super::process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        fs::hard_link(dir.path().join(".env"), sub.join("notes.txt")).expect("alias");
        let vols = volumes(&policy).expect("volumes");
        let workspace = vols
            .iter()
            .find(|vol| vol.projection_for.is_some())
            .expect("projection");
        let projected = workspace.host.join("sub");
        let meta = fs::symlink_metadata(&projected).expect("sub meta");
        assert!(!is_reparse(&meta), "sub must not open the real directory");
        assert!(!projected.join("notes.txt").exists());
        assert_eq!(
            fs::read_to_string(projected.join("ok.txt")).expect("ok"),
            "ok"
        );
        let _ = fs::remove_dir_all(&workspace.host);
    }

    #[test]
    fn reparse_inside_a_clean_directory_is_copied() {
        let dir = tempfile::tempdir().expect("temp");
        fs::write(dir.path().join(".env"), "SECRET").expect("env");
        let vault = dir.path().join("vault");
        fs::create_dir(&vault).expect("vault");
        fs::write(vault.join(".env"), "NESTED").expect("nested");
        fs::write(vault.join("ok.txt"), "ok").expect("ok");
        let sub = dir.path().join("sub");
        fs::create_dir(&sub).expect("sub");
        junction(&sub.join("door"), &vault).expect("door");
        let policy =
            super::super::process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        let vols = volumes(&policy).expect("volumes");
        let workspace = vols
            .iter()
            .find(|vol| vol.projection_for.is_some())
            .expect("projection");
        let door = workspace.host.join("sub").join("door");
        assert!(
            !is_reparse(&fs::symlink_metadata(workspace.host.join("sub")).expect("sub")),
            "sub must be a real directory"
        );
        assert!(
            !is_reparse(&fs::symlink_metadata(&door).expect("door")),
            "door must not open the vault"
        );
        assert!(!door.join(".env").exists());
        assert_eq!(fs::read_to_string(door.join("ok.txt")).expect("ok"), "ok");
        let _ = fs::remove_dir_all(&workspace.host);
    }

    #[test]
    fn dotted_guest_arg_leaves_the_grant_mount() {
        let vol = WslcVolume {
            host: PathBuf::from(r"C:\workpen-wslc-1"),
            container: "/mnt/c/workpen-wslc-1".into(),
            read_write: true,
            projection_for: Some(PathBuf::from(r"C:\grant")),
            omitted: Vec::new(),
        };
        let rewritten = rewrite_guest_arg(r"C:\grant\..\secret", &[vol]);
        assert_eq!(rewritten, "/mnt/c/secret");
    }

    #[test]
    fn dotted_workdir_is_refused() {
        let vol = WslcVolume {
            host: PathBuf::from(r"C:\workpen-wslc-1"),
            container: "/mnt/c/workpen-wslc-1".into(),
            read_write: true,
            projection_for: Some(PathBuf::from(r"C:\grant")),
            omitted: Vec::new(),
        };
        let err = mapped_workdir(std::slice::from_ref(&vol), Path::new(r"C:\grant\..\secret"))
            .expect_err("dotted cwd");
        assert!(
            err.to_string()
                .contains("wslc mount target leaves the grant"),
            "{err}"
        );
        let nested = mapped_workdir(std::slice::from_ref(&vol), Path::new(r"C:\grant\src"))
            .expect("nested")
            .expect("mapped");
        assert!(nested.ends_with("src"), "{}", nested.display());
        assert!(
            !nested.display().to_string().contains(".."),
            "{}",
            nested.display()
        );
    }

    #[test]
    fn policy_lines_do_not_create_a_projection() {
        let dir = tempfile::tempdir().expect("temp");
        fs::write(dir.path().join(".env"), "SECRET").expect("env");
        let policy =
            super::super::process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        let lines = wslc_policy_lines(&policy).expect("policy");
        let text = lines.join("\n");
        assert!(text.contains("wslc-network: blocked"), "{text}");
        assert!(text.contains("wslc-env: image"), "{text}");
        assert!(text.contains("wslc-omit:"), "{text}");
        assert!(text.contains("wslc-projection:"), "{text}");
        let sibling = dir.path().parent().expect("parent").join("workpen-wslc-1");
        assert!(!sibling.exists(), "policy created {}", sibling.display());
    }

    #[test]
    fn clean_grant_uses_the_real_directory() {
        let dir = tempfile::tempdir().expect("temp");
        fs::create_dir(dir.path().join("src")).expect("src");
        let policy =
            super::super::process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        let vols = volumes(&policy).expect("volumes");
        assert!(
            vols.iter().any(|vol| {
                path_key(&vol.host) == path_key(dir.path()) && vol.projection_for.is_none()
            }),
            "clean workspace should be the real directory"
        );
    }

    #[test]
    fn blocked_and_open_network_triples() {
        let blocked = network_policy(true);
        let egress = blocked.egress.as_ref().expect("egress");
        assert_eq!(egress.default, Some(mxc_sdk::v1::NetworkAction::Deny));
        assert!(egress.allow.is_none());
        let ingress = blocked.ingress.expect("ingress");
        assert_eq!(ingress.default, Some(mxc_sdk::v1::NetworkAction::Deny));
        assert_eq!(
            ingress.host_loopback,
            Some(mxc_sdk::v1::NetworkAction::Deny)
        );
        let open = network_policy(false);
        assert_eq!(
            open.egress.as_ref().and_then(|egress| egress.default),
            Some(mxc_sdk::v1::NetworkAction::Allow)
        );
        let ingress = open.ingress.expect("ingress");
        assert_eq!(
            ingress.host_loopback,
            Some(mxc_sdk::v1::NetworkAction::Allow)
        );
    }

    #[test]
    fn cold_cache_and_busy_store_map() {
        assert_eq!(
            map_sdk_error("WSLC image 'alpine:latest' egress default is deny"),
            "wslc image is not cached"
        );
        assert_eq!(
            map_sdk_error("WslcListSessionImages failed: HRESULT 0x80070020"),
            "wslc session is busy"
        );
    }

    #[test]
    fn absent_dll_doctor_line() {
        set_dll_hook(Some(false));
        let (lines, failed) = wslc_doctor_lines("alpine:latest");
        set_dll_hook(None);
        let text = lines.join("\n");
        if cfg!(feature = "wslc") {
            assert!(failed);
            assert!(text.contains("wslc-dll: absent"), "{text}");
            assert!(text.contains("wslc sdk dll is absent"), "{text}");
        } else {
            assert!(text.contains("wslc-feature: off"), "{text}");
            assert!(text.contains("wslc backend is not compiled"), "{text}");
        }
    }

    #[test]
    fn container_path_rejects_a_volume_root_and_a_non_drive_path() {
        for path in [Path::new(r"C:\"), Path::new("C:")] {
            let err = container_path(path).expect_err("volume root");
            assert!(
                err.to_string().contains("wslc mount is a volume root"),
                "{path:?}: {err}"
            );
        }
        for path in [Path::new(r"relative\path"), Path::new(r"\\server\share")] {
            let err = container_path(path).expect_err("not a drive path");
            assert!(
                err.to_string().contains("wslc path is not a drive path"),
                "{path:?}: {err}"
            );
        }
    }

    #[test]
    fn refuse_unsupported_allows_a_write_deny() {
        let dir = tempfile::tempdir().expect("temp");
        let locked = dir.path().join("locked.txt");
        fs::write(&locked, "x").expect("locked");
        let denied = super::super::process_jail(dir.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_deny(&locked)
            .expect("write deny");
        refuse_unsupported(&denied).expect("write deny is not refused");
        let lines = wslc_policy_lines(&denied).expect("lines");
        let text = lines.join("\n");
        assert!(!text.contains(&locked.display().to_string()), "{text}");
        assert!(
            lines.iter().all(|line| !line.contains("wslc-omit:")
                || !line.contains(&locked.file_name().unwrap().to_string_lossy().to_string())),
            "{text}"
        );
    }

    fn open_for_write(path: &Path) -> bool {
        std::fs::OpenOptions::new().write(true).open(path).is_ok()
    }

    fn create_new_name(dir: &Path, name: &str) -> bool {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join(name))
            .is_ok()
    }

    #[test]
    fn wslc_write_deny_hardlink_then_ace() {
        let dir = tempfile::tempdir().expect("temp");
        fs::write(dir.path().join(".env"), "SECRET").expect("env");
        let locked = dir.path().join("locked.txt");
        fs::write(&locked, "keep").expect("locked");
        let nested = dir.path().join("nested");
        fs::create_dir(&nested).expect("nested");
        fs::write(nested.join(".env"), "NEST").expect("nested env");
        fs::write(nested.join("keep.txt"), "child").expect("child");
        let missing = dir.path().join("missing.txt");
        let policy = super::super::process_jail(dir.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_deny(&locked)
            .expect("file deny")
            .with_write_deny(&nested)
            .expect("dir deny")
            .with_write_deny(&missing)
            .expect("missing deny");
        assert!(!missing.exists(), "a missing write deny is not created");
        let vols = volumes(&policy).expect("volumes");
        assert!(!missing.exists());
        let workspace = vols
            .iter()
            .find(|vol| vol.projection_for.is_some())
            .expect("projection");
        let projected_file = workspace.host.join("locked.txt");
        let host_id = file_id(&locked).expect("host id");
        let proj_id = file_id(&projected_file).expect("projection id");
        assert!(host_id == proj_id, "projection entry must be a hardlink");
        let projected_dir = workspace.host.join("nested");
        assert!(
            !is_reparse(&fs::symlink_metadata(&projected_dir).expect("nested meta")),
            "a write-denied directory that contains .env is a real directory"
        );
        let session = super::super::windows::WslcWriteSession::arm(&policy, &vols).expect("ace");
        assert!(!open_for_write(&locked), "host write must fail");
        assert!(
            !create_new_name(&nested, "fresh.txt"),
            "host create must fail"
        );
        assert!(
            !create_new_name(&projected_dir, "fresh.txt"),
            "projection create must fail"
        );
        assert_eq!(
            fs::read_to_string(nested.join("keep.txt")).expect("read child"),
            "child"
        );
        drop(session);
        assert!(open_for_write(&locked), "write works after restore");
        assert!(
            !workspace.host.exists(),
            "projection {}",
            workspace.host.display()
        );
        assert!(!missing.exists());
    }

    #[test]
    fn missing_write_deny_is_not_created_on_the_host() {
        let dir = tempfile::tempdir().expect("temp");
        fs::write(dir.path().join(".env"), "SECRET").expect("env");
        let src = dir.path().join("src");
        fs::create_dir(&src).expect("src");
        fs::write(src.join("main.rs"), "fn main() {}").expect("rs");
        let missing = src.join("missing-hook");
        let policy = super::super::process_jail(dir.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_deny(&missing)
            .expect("deny");
        assert!(!missing.exists());
        let vols = volumes(&policy).expect("child can start");
        let workspace = vols
            .iter()
            .find(|vol| vol.projection_for.is_some())
            .expect("projection");
        let projected = workspace.host.join("src");
        assert!(
            !is_reparse(&fs::symlink_metadata(&projected).expect("src meta")),
            "a directory that contains a missing write deny is not a junction"
        );
        fs::write(projected.join("missing-hook"), "guest").expect("projection create");
        copy_back(workspace, &policy).expect("copy");
        assert!(!missing.exists(), "the host file must stay absent");
        assert_eq!(
            fs::read_to_string(src.join("main.rs")).expect("main"),
            "fn main() {}"
        );
        let _ = fs::remove_dir_all(&workspace.host);
    }

    #[test]
    fn write_deny_ace_covers_every_real_projection_directory() {
        let root = tempfile::tempdir().expect("temp");
        let ws = root.path().join("ws");
        let inner = ws.join("inner");
        let locked = inner.join("locked");
        fs::create_dir_all(&locked).expect("locked");
        fs::write(ws.join(".env"), "SECRET").expect("env");
        fs::write(inner.join(".env"), "INNER").expect("inner env");
        fs::write(locked.join(".env"), "LOCK").expect("lock env");
        fs::write(locked.join("keep.txt"), "keep").expect("keep");
        let mut policy =
            super::super::process_jail(&ws, std::iter::empty::<&Path>()).expect("jail");
        policy.grants.push(super::super::KernelGrant {
            path: inner.clone(),
            access: super::super::KernelAccess::ReadWrite,
        });
        let policy = policy.with_write_deny(&locked).expect("deny");
        let vols = volumes(&policy).expect("volumes");
        let projected = real_projection_dirs(&vols, &locked);
        assert!(
            projected.len() >= 2,
            "both projections should be real directories, got {}",
            projected.len()
        );
        let session = super::super::windows::WslcWriteSession::arm(&policy, &vols).expect("ace");
        for dir in &projected {
            assert!(
                !create_new_name(dir, "fresh.txt"),
                "create in {}",
                dir.display()
            );
        }
        drop(session);
        for vol in &vols {
            if vol.projection_for.is_some() {
                let _ = fs::remove_dir_all(&vol.host);
            }
        }
    }

    #[test]
    fn copy_new_skips_a_write_deny_directory_before_recurse() {
        let real = tempfile::tempdir().expect("real");
        let proj = tempfile::tempdir().expect("proj");
        let locked = real.path().join("locked");
        fs::create_dir(&locked).expect("locked");
        fs::write(locked.join("keep.txt"), "old").expect("keep");
        let projected = proj.path().join("locked");
        fs::create_dir(&projected).expect("projected");
        fs::write(projected.join("keep.txt"), "old").expect("keep");
        fs::write(projected.join("new.txt"), "new").expect("new");
        let policy = super::super::process_jail(real.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_deny(&locked)
            .expect("deny");
        copy_new(proj.path(), real.path(), real.path(), &policy).expect("copy");
        assert!(
            !locked.join("new.txt").exists(),
            "a write-denied directory must not be copied back"
        );
    }

    #[cfg(feature = "wslc")]
    #[test]
    fn wslc_guest_honors_write_deny_when_integration_is_set() {
        if std::env::var_os("WORKPEN_WSLC_INTEGRATION").is_none() {
            return;
        }
        let dir = tempfile::tempdir().expect("temp");
        fs::write(dir.path().join(".env"), "SECRET").expect("env");
        let locked = dir.path().join("locked.txt");
        fs::write(&locked, "keep").expect("locked");
        fs::write(dir.path().join("README"), "notes").expect("readme");
        let policy = super::super::process_jail(dir.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Wslc)
            .with_write_deny(&locked)
            .expect("deny");
        let vols = volumes(&policy).expect("volumes");
        let workspace = vols
            .iter()
            .find(|vol| vol.projection_for.is_some())
            .expect("projection");
        let host_id = file_id(&locked).expect("host id");
        let proj_id = file_id(&workspace.host.join("locked.txt")).expect("proj id");
        assert!(host_id == proj_id);
        let projection = workspace.host.clone();
        drop(vols);
        let _ = fs::remove_dir_all(&projection);
        let mut read_cmd = std::process::Command::new("sh");
        read_cmd
            .args(["-c", "cat locked.txt"])
            .current_dir(dir.path());
        let (_applied, output) = policy.run_child_output(read_cmd).expect("guest read");
        assert!(!projection.exists(), "projection remains after guest read");
        assert!(
            output.status.success(),
            "guest read {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("keep"),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        let before = fs::read(&locked).expect("before");
        let mut append = std::process::Command::new("sh");
        append
            .args(["-c", "printf x >> locked.txt"])
            .current_dir(dir.path());
        let (_applied, output) = policy.run_child_output(append).expect("guest append");
        assert!(
            !projection.exists(),
            "projection remains after guest append"
        );
        assert!(
            !output.status.success(),
            "guest append must fail {}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert_eq!(fs::read(&locked).expect("after"), before);
        let open = super::super::process_jail(dir.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Wslc);
        let mut allow = std::process::Command::new("sh");
        allow
            .args(["-c", "printf x >> locked.txt"])
            .current_dir(dir.path());
        let (_applied, output) = open.run_child_output(allow).expect("open append");
        let _ = output;
        assert!(
            !projection.exists(),
            "projection remains after the open append"
        );
        assert_ne!(fs::read(&locked).expect("changed"), before);
    }

    struct ClearDllHook;

    impl Drop for ClearDllHook {
        fn drop(&mut self) {
            set_dll_hook(None);
        }
    }

    #[test]
    fn unknown_file_id_is_denied_when_a_secret_has_an_id() {
        let empty = HashSet::new();
        assert!(!classify_file_id(None, &empty));
        let mut ids = HashSet::new();
        ids.insert(FileId {
            volume: 1,
            index: 2,
        });
        assert!(classify_file_id(None, &ids));
        assert!(!classify_file_id(
            Some(FileId {
                volume: 1,
                index: 9
            }),
            &ids
        ));
        assert!(classify_file_id(
            Some(FileId {
                volume: 1,
                index: 2
            }),
            &ids
        ));
    }

    #[test]
    fn file_id_failure_does_not_project_a_hardlink_alias() {
        let dir = tempfile::tempdir().expect("temp");
        fs::write(dir.path().join(".env"), "SECRET").expect("env");
        let policy =
            super::super::process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        fs::hard_link(dir.path().join(".env"), dir.path().join("notes.txt")).expect("alias");
        FILE_ID_FAIL.with(|fail| fail.set(true));
        let _guard = FileIdFailGuard;
        match volumes(&policy) {
            Err(err) => assert!(
                err.to_string()
                    .contains("wslc projection file id failed; child was not started"),
                "{err}"
            ),
            Ok(_) => panic!("file id failure projected a grant"),
        }
        let sibling = dir.path().parent().expect("parent").join("workpen-wslc-1");
        assert!(!sibling.exists(), "projection {}", sibling.display());
    }

    struct WalkCapGuard;

    impl Drop for WalkCapGuard {
        fn drop(&mut self) {
            WALK_CAP.with(|cap| cap.set(0));
            OBSERVED_CAP.with(|cap| cap.set(0));
            META_KIND.with(|kind| kind.set(None));
            META_NAME.with(|name| name.borrow_mut().clear());
        }
    }

    fn set_walk_cap(cap: u64) {
        WALK_CAP.with(|slot| slot.set(cap));
    }

    fn set_meta_inject(name: &str, kind: std::io::ErrorKind) {
        META_NAME.with(|slot| *slot.borrow_mut() = name.to_string());
        META_KIND.with(|slot| slot.set(Some(kind)));
    }

    fn clear_meta_inject() {
        META_KIND.with(|slot| slot.set(None));
        META_NAME.with(|slot| slot.borrow_mut().clear());
    }

    fn mount_point_tag(path: &Path) -> u32 {
        use std::os::windows::ffi::OsStrExt;

        #[link(name = "kernel32")]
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
            fn DeviceIoControl(
                device: *mut core::ffi::c_void,
                code: u32,
                input: *const u8,
                input_len: u32,
                output: *mut u8,
                output_len: u32,
                returned: *mut u32,
                overlapped: *mut core::ffi::c_void,
            ) -> i32;
            fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
        }
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                0x0080,
                0x7,
                std::ptr::null_mut(),
                3,
                0x0200_0000 | 0x0020_0000,
                std::ptr::null_mut(),
            )
        };
        assert!(!handle.is_null() && handle != (-1isize as *mut core::ffi::c_void));
        let mut buf = [0u8; 1024];
        let mut got = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                handle,
                0x0009_00A8,
                std::ptr::null(),
                0,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut got,
                std::ptr::null_mut(),
            )
        };
        unsafe { CloseHandle(handle) };
        assert_ne!(ok, 0, "reparse tag {}", path.display());
        u32::from_le_bytes(buf[0..4].try_into().unwrap())
    }

    #[test]
    fn walk_limit_constant_is_65536() {
        assert_eq!(WALK_LIMIT, 65_536);
    }

    #[test]
    fn short_name_matches_the_long_write_deny_path() {
        use std::os::windows::ffi::OsStrExt;
        let dir = tempfile::tempdir().expect("temp");
        let file = dir.path().join("locked.txt");
        fs::write(&file, "x").expect("file");
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetShortPathNameW(name: *const u16, buf: *mut u16, buflen: u32) -> u32;
        }
        let mut wide: Vec<u16> = file.as_os_str().encode_wide().collect();
        wide.push(0);
        let mut buf = vec![0u16; 32768];
        let n = unsafe { GetShortPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if n == 0 || n as usize >= buf.len() {
            return;
        }
        let short = PathBuf::from(String::from_utf16_lossy(&buf[..n as usize]));
        if path_key(&short) == path_key(&file) {
            return;
        }
        assert_eq!(spell_key(&short), spell_key(&file));
    }

    #[test]
    fn clean_grant_outward_junction_leaves_the_grant() {
        let root = tempfile::tempdir().expect("temp");
        let grant = root.path().join("grant");
        fs::create_dir(&grant).expect("grant");
        for name in ["a.txt", "b.txt", "c.txt"] {
            fs::write(grant.join(name), "x").expect(name);
        }
        let sub = grant.join("sub");
        fs::create_dir(&sub).expect("sub");
        fs::write(sub.join("d.txt"), "x").expect("d");
        let outside = root.path().join("outside");
        fs::create_dir(&outside).expect("outside");
        junction(&sub.join("link"), &outside).expect("link");
        let policy = super::super::process_jail(&grant, std::iter::empty::<&Path>()).expect("jail");
        let _guard = WalkCapGuard;
        set_walk_cap(1);
        match plan_volumes(&policy) {
            Err(err) => {
                let text = err.to_string();
                assert!(
                    text.contains("wslc mount target leaves the grant"),
                    "{text}"
                );
                assert!(!text.contains("walk exceeded"), "{text}");
            }
            Ok(_) => panic!("clean grant mounted an outward junction"),
        }
    }

    #[test]
    fn clean_grant_does_not_count_entries() {
        let dir = tempfile::tempdir().expect("temp");
        for name in ["a.txt", "b.txt", "c.txt"] {
            fs::write(dir.path().join(name), "x").expect(name);
        }
        let policy =
            super::super::process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        let _guard = WalkCapGuard;
        set_walk_cap(1);
        let vols = plan_volumes(&policy).expect("clean grant");
        assert_eq!(OBSERVED_CAP.with(Cell::get), 1);
        assert!(
            vols.iter()
                .any(|vol| { path_eq(&vol.host, dir.path()) && vol.projection_for.is_none() }),
            "clean grant must be the real directory"
        );
    }

    #[test]
    fn clean_child_of_a_dirty_grant_is_a_junction_without_counting_descendants() {
        let dir = tempfile::tempdir().expect("temp");
        fs::write(dir.path().join(".env"), "SECRET").expect("env");
        let target = dir.path().join("target");
        fs::create_dir(&target).expect("target");
        for index in 0..5 {
            fs::write(target.join(format!("f{index}.txt")), "x").expect("file");
        }
        let policy =
            super::super::process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        let _guard = WalkCapGuard;
        set_walk_cap(3);
        let vols = volumes(&policy).expect("volumes");
        let workspace = vols
            .iter()
            .find(|vol| vol.projection_for.is_some())
            .expect("projection");
        assert!(!workspace.host.join(".env").exists());
        let linked = workspace.host.join("target");
        assert_eq!(mount_point_tag(&linked), 0xA000_0003);
        let _ = fs::remove_dir_all(&workspace.host);
    }

    #[test]
    fn alias_under_target_is_omitted_without_tripping_the_cap() {
        let dir = tempfile::tempdir().expect("temp");
        fs::write(dir.path().join(".env"), "SECRET").expect("env");
        let target = dir.path().join("target");
        fs::create_dir(&target).expect("target");
        for index in 0..5 {
            fs::write(target.join(format!("f{index}.txt")), "x").expect("file");
        }
        fs::hard_link(dir.path().join(".env"), target.join("alias")).expect("alias");
        let host_id = file_id(&dir.path().join(".env")).expect("host id");
        let policy =
            super::super::process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
        let _guard = WalkCapGuard;
        set_walk_cap(2);
        let vols = volumes(&policy).expect("volumes");
        let workspace = vols
            .iter()
            .find(|vol| vol.projection_for.is_some())
            .expect("projection");
        let projected = workspace.host.join("target");
        assert!(!projected.join("alias").exists());
        for entry in fs::read_dir(&projected).expect("projected target") {
            let entry = entry.expect("entry");
            if let Some(id) = file_id(&entry.path()) {
                assert!(id != host_id, "{}", entry.path().display());
            }
        }
        let _ = fs::remove_dir_all(&workspace.host);
    }

    #[test]
    fn outward_junction_under_target_leaves_the_grant() {
        let root = tempfile::tempdir().expect("temp");
        let grant = root.path().join("grant");
        fs::create_dir(&grant).expect("grant");
        fs::write(grant.join(".env"), "SECRET").expect("env");
        let target = grant.join("target");
        fs::create_dir(&target).expect("target");
        let outside = root.path().join("outside");
        fs::create_dir(&outside).expect("outside");
        junction(&target.join("link"), &outside).expect("link");
        let policy = super::super::process_jail(&grant, std::iter::empty::<&Path>()).expect("jail");
        let _guard = WalkCapGuard;
        set_walk_cap(2);
        match volumes(&policy) {
            Err(err) => assert!(
                err.to_string()
                    .contains("wslc mount target leaves the grant"),
                "{err}"
            ),
            Ok(_) => panic!("outward junction under target was mounted"),
        }
        let sibling = root.path().join("workpen-wslc-1");
        assert!(!sibling.exists(), "projection {}", sibling.display());
    }

    #[test]
    fn plan_volumes_skips_a_missing_child_and_names_permission_denied() {
        let _guard = WalkCapGuard;
        let dir = tempfile::tempdir().expect("temp");
        fs::write(dir.path().join(".env"), "SECRET").expect("env");
        fs::write(dir.path().join("gone.txt"), "x").expect("gone");
        let policy =
            super::super::process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");

        set_meta_inject("gone.txt", std::io::ErrorKind::NotFound);
        plan_volumes(&policy).expect("missing child is skipped");
        clear_meta_inject();

        set_meta_inject("gone.txt", std::io::ErrorKind::PermissionDenied);
        let text = match plan_volumes(&policy) {
            Err(err) => err.to_string(),
            Ok(_) => panic!("permission denied was mounted"),
        };
        assert!(
            text.contains("wslc mount entry is unreadable; child was not started"),
            "{text}"
        );
        assert!(!text.contains("walk exceeded"), "{text}");
        clear_meta_inject();

        let root_name = dir
            .path()
            .file_name()
            .and_then(|name| name.to_str())
            .expect("root name")
            .to_string();
        set_meta_inject(&root_name, std::io::ErrorKind::NotFound);
        match plan_volumes(&policy) {
            Err(err) => assert!(
                err.to_string()
                    .contains("wslc mount entry is unreadable; child was not started"),
                "{err}"
            ),
            Ok(_) => panic!("missing grant root was mounted"),
        }
        clear_meta_inject();

        fs::write(dir.path().join("extra.txt"), "x").expect("extra");
        set_walk_cap(1);
        match plan_volumes(&policy) {
            Err(err) => assert_eq!(
                err.to_string(),
                "wslc mount walk exceeded; child was not started"
            ),
            Ok(_) => panic!("the walk cap was not applied"),
        }
    }

    #[test]
    fn grant_root_reparse_that_leaves_is_still_refused() {
        let root = tempfile::tempdir().expect("temp");
        let outside = root.path().join("outside");
        fs::create_dir(&outside).expect("outside");
        let grant = root.path().join("grant");
        junction(&grant, &outside).expect("grant junction");
        let policy = super::super::process_jail(&grant, std::iter::empty::<&Path>()).expect("jail");
        match plan_volumes(&policy) {
            Err(err) => assert!(
                err.to_string()
                    .contains("wslc mount target leaves the grant"),
                "{err}"
            ),
            Ok(_) => panic!("a junction grant root was mounted"),
        }
        assert!(!root.path().join("workpen-wslc-1").exists());
    }

    #[test]
    fn dll_present_follows_the_test_hook() {
        let _clear = ClearDllHook;
        set_dll_hook(Some(true));
        assert!(dll_present());
        set_dll_hook(Some(false));
        assert!(!dll_present());
    }
}
