//! Extra macOS Seatbelt rules. nono emits its allow list first.
//! Platform rules are appended and win under last-match.
//! Do not add a `.sb` file.

use std::path::PathBuf;

use super::KernelError;

const EXEC_LITERALS: &[&str] = &[
    "/usr/local/bin/docker",
    "/usr/local/bin/dockerd",
    "/usr/local/bin/docker-compose",
    "/usr/bin/docker",
    "/opt/homebrew/bin/docker",
    "/opt/homebrew/bin/dockerd",
    "/opt/homebrew/bin/docker-compose",
    "/opt/homebrew/bin/podman",
    "/usr/local/bin/podman",
    "/opt/homebrew/bin/colima",
    "/usr/local/bin/colima",
    "/opt/homebrew/bin/orb",
    "/Applications/Docker.app/Contents/Resources/bin/docker",
];

const WRITE_DENY_ACTIONS: &[&str] = &[
    "file-write*",
    "file-write-data",
    "file-write-create",
    "file-write-unlink",
    "file-write-mode",
    "file-write-owner",
];

pub(super) fn add_container_denies(caps: &mut nono::CapabilitySet) -> Result<(), KernelError> {
    for rule in container_deny_rules() {
        caps.add_platform_rule(&rule)
            .map_err(|err| KernelError::Apply(err.to_string()))?;
    }
    // Seatbelt checks the file execve opens. A Homebrew docker link
    // opens the Cellar binary, which is not one of the literals above.
    for path in canonical_exec_targets() {
        let escaped = super::escape_sbpl_literal(&path);
        let rule = format!("(deny process-exec (literal \"{escaped}\"))");
        caps.add_platform_rule(&rule)
            .map_err(|err| KernelError::Apply(err.to_string()))?;
    }
    Ok(())
}

fn home_socket_paths() -> Vec<String> {
    let mut out = Vec::new();
    let Some(home) = std::env::var_os("HOME") else {
        return out;
    };
    let home = PathBuf::from(home);
    for rel in [
        ".docker/run/docker.sock",
        ".docker/run/docker.sock.raw",
        ".colima/default/docker.sock",
        ".colima/docker.sock",
        ".orbstack/run/docker.sock",
        ".rd/docker.sock",
    ] {
        out.push(home.join(rel).to_string_lossy().to_string());
    }
    out
}

fn canonical_socket_targets() -> Vec<String> {
    const SOCKETS: &[&str] = &[
        "/var/run/docker.sock",
        "/var/run/docker.sock.raw",
        "/private/var/run/docker.sock",
        "/private/var/run/docker.sock.raw",
    ];
    let mut extra = Vec::new();
    for path in SOCKETS {
        let Ok(canon) = std::fs::canonicalize(path) else {
            continue;
        };
        let text = canon.to_string_lossy().to_string();
        if text == *path || SOCKETS.contains(&text.as_str()) || extra.contains(&text) {
            continue;
        }
        extra.push(text);
    }
    extra
}

fn canonical_exec_targets() -> Vec<String> {
    let mut extra = Vec::new();
    for path in EXEC_LITERALS {
        let Ok(canon) = std::fs::canonicalize(path) else {
            continue;
        };
        let text = canon.to_string_lossy().to_string();
        if text == *path || EXEC_LITERALS.contains(&text.as_str()) || extra.contains(&text) {
            continue;
        }
        extra.push(text);
    }
    extra
}

pub(super) fn add_write_denies(
    caps: &mut nono::CapabilitySet,
    paths: &[PathBuf],
) -> Result<(), KernelError> {
    for path in paths {
        for rule_path in super::dest_deny_rule_paths(path) {
            let Some(raw) = rule_path.to_str() else {
                return Err(KernelError::Apply(format!(
                    "write-deny path is not UTF-8: {}",
                    rule_path.display()
                )));
            };
            let escaped = super::escape_sbpl_literal(raw);
            let filter = if rule_path.is_dir() || !rule_path.exists() {
                format!("subpath \"{escaped}\"")
            } else {
                format!("literal \"{escaped}\"")
            };
            for action in WRITE_DENY_ACTIONS {
                let rule = format!("(deny {action} ({filter}))");
                caps.add_platform_rule(&rule)
                    .map_err(|err| KernelError::Apply(err.to_string()))?;
            }
        }
    }
    Ok(())
}

pub(super) fn add_search_allows(
    caps: &mut nono::CapabilitySet,
    dirs: &[PathBuf],
) -> Result<(), KernelError> {
    for dir in dirs {
        let Some(raw) = dir.to_str() else {
            return Err(KernelError::Apply(format!(
                "temp ancestor is not UTF-8: {}",
                dir.display()
            )));
        };
        let escaped = super::escape_sbpl_literal(raw);
        let rule = format!("(allow file-read-metadata (literal \"{escaped}\"))");
        caps.add_platform_rule(&rule)
            .map_err(|err| KernelError::Apply(err.to_string()))?;
    }
    Ok(())
}

pub(super) fn container_deny_rules() -> Vec<String> {
    let mut rules = Vec::new();
    let mut file_filters = vec![
        lit("/var/run/docker.sock"),
        lit("/var/run/docker.sock.raw"),
        lit("/private/var/run/docker.sock"),
        lit("/private/var/run/docker.sock.raw"),
        sub("/var/run/docker"),
        sub("/private/var/run/docker"),
        sub("/Users/Shared/.docker"),
    ];
    if let Some(home) = std::env::var_os("HOME") {
        let home = PathBuf::from(home);
        for suffix in [
            ".docker/run",
            ".docker/desktop",
            ".colima",
            ".orbstack/run",
            ".rd",
        ] {
            file_filters.push(sub_owned(home.join(suffix)));
        }
    }
    deny_each(&mut rules, &["file-read*", "file-write*"], &file_filters);
    let mut net_filters = vec![
        lit("/var/run/docker.sock"),
        lit("/var/run/docker.sock.raw"),
        lit("/private/var/run/docker.sock"),
        lit("/private/var/run/docker.sock.raw"),
    ];
    for path in home_socket_paths() {
        net_filters.push(lit(&path));
    }
    for path in canonical_socket_targets() {
        net_filters.push(lit(&path));
    }
    deny_each(&mut rules, &["network-outbound"], &net_filters);
    let mut exec_filters: Vec<String> = EXEC_LITERALS.iter().copied().map(lit).collect();
    exec_filters.push(sub("/Applications/Docker.app/Contents/MacOS/"));
    exec_filters.push(sub("/Applications/OrbStack.app/Contents/MacOS/"));
    exec_filters.push(sub("/Applications/Rancher Desktop.app/Contents/MacOS/"));
    deny_each(&mut rules, &["process-exec"], &exec_filters);
    rules.push("(deny mach-lookup (xpc-service-name-prefix \"com.docker.\"))".to_string());
    rules.push("(deny mach-lookup (global-name-prefix \"com.docker.\"))".to_string());
    rules.push("(deny mach-lookup (global-name-prefix \"dev.kdrag0n.OrbStack\"))".to_string());
    rules.push("(deny ipc-posix-shm* (ipc-posix-name-prefix \"docker\"))".to_string());
    rules.push("(deny ipc-posix-shm* (ipc-posix-name-prefix \"com.docker.\"))".to_string());
    rules
}

fn lit(path: &str) -> String {
    format!("literal \"{}\"", super::escape_sbpl_literal(path))
}

fn sub(path: &str) -> String {
    format!("subpath \"{}\"", super::escape_sbpl_literal(path))
}

fn sub_owned(path: PathBuf) -> String {
    sub(&path.to_string_lossy())
}

fn deny_each(out: &mut Vec<String>, actions: &[&str], filters: &[String]) {
    for action in actions {
        for filter in filters {
            out.push(format!("(deny {action} ({filter}))"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::container_deny_rules;

    #[test]
    fn container_rules_name_the_socket_cli_and_mach_denies() {
        let rules = container_deny_rules();
        for needle in [
            "(literal \"/var/run/docker.sock\")",
            "(literal \"/private/var/run/docker.sock\")",
            "(literal \"/opt/homebrew/bin/docker\")",
            "(literal \"/usr/local/bin/docker\")",
            "(literal \"/usr/bin/docker\")",
            "(subpath \"/Applications/Docker.app/Contents/MacOS/\")",
            "(deny mach-lookup (global-name-prefix \"com.docker.\"))",
            "(deny mach-lookup (xpc-service-name-prefix \"com.docker.\"))",
            "(deny ipc-posix-shm* (ipc-posix-name-prefix \"docker\"))",
            "(deny network-outbound (literal \"/var/run/docker.sock\"))",
        ] {
            assert!(
                rules.iter().any(|rule| rule.contains(needle)),
                "missing {needle}\n{rules:?}"
            );
        }
    }
}
