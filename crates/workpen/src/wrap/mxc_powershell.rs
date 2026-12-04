//! PowerShell image the MXC backend launches.
//!
//! A packaged executable cannot be created inside the process
//! container. The token jail is a different path and still refuses
//! PowerShell.

use std::path::{Path, PathBuf};

use crate::WindowsBackend;

pub(super) fn mxc_powershell_program(
    backend: WindowsBackend,
    program: &Path,
    resolved: &Path,
    msi_exists: bool,
    msi: &Path,
    inbox: &Path,
) -> PathBuf {
    if backend != WindowsBackend::Mxc {
        return program.to_path_buf();
    }
    if !is_powershell_image(program) && !is_powershell_image(resolved) {
        return program.to_path_buf();
    }
    if !path_has_windowsapps(program) && !path_has_windowsapps(resolved) {
        return program.to_path_buf();
    }
    if msi_exists {
        msi.to_path_buf()
    } else {
        inbox.to_path_buf()
    }
}

fn is_powershell_image(path: &Path) -> bool {
    matches!(
        windows_file_name(path).as_deref(),
        Some("pwsh") | Some("pwsh.exe") | Some("powershell") | Some("powershell.exe")
    )
}

fn path_has_windowsapps(path: &Path) -> bool {
    path.to_string_lossy()
        .split(['\\', '/'])
        .any(|part| part.eq_ignore_ascii_case("WindowsApps"))
}

fn windows_file_name(path: &Path) -> Option<String> {
    let text = path.to_string_lossy();
    let name = text.rsplit(['\\', '/']).next()?;
    if name.is_empty() {
        None
    } else {
        Some(name.to_ascii_lowercase())
    }
}

#[cfg(test)]
mod tests {
    use super::mxc_powershell_program;
    use crate::WindowsBackend;
    use std::path::Path;

    const STORE: &str =
        r"C:\Program Files\WindowsApps\Microsoft.PowerShell_7.6.1.0_x64__8wekyb3d8bbwe\pwsh.exe";
    const ALIAS: &str = r"C:\Users\a\AppData\Local\Microsoft\WindowsApps\pwsh.exe";
    const MSI: &str = r"C:\Program Files\PowerShell\7\pwsh.exe";
    const INBOX: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    const NEAR: &str = r"C:\notwindowsapps\pwsh.exe";

    fn choose(backend: WindowsBackend, program: &str, resolved: &str, msi_exists: bool) -> String {
        mxc_powershell_program(
            backend,
            Path::new(program),
            Path::new(resolved),
            msi_exists,
            Path::new(MSI),
            Path::new(INBOX),
        )
        .to_string_lossy()
        .into_owned()
    }

    #[test]
    fn mxc_replaces_a_windowsapps_powershell() {
        assert_eq!(choose(WindowsBackend::Mxc, STORE, STORE, true), MSI);
        assert_eq!(choose(WindowsBackend::Mxc, STORE, STORE, false), INBOX);
        assert_eq!(choose(WindowsBackend::Mxc, "pwsh", STORE, true), MSI);
        assert_eq!(choose(WindowsBackend::Mxc, ALIAS, ALIAS, false), INBOX);
        assert_eq!(
            choose(
                WindowsBackend::Mxc,
                r"D:\tools\pwsh.exe",
                r"D:\tools\pwsh.exe",
                true
            ),
            r"D:\tools\pwsh.exe"
        );
        assert_eq!(choose(WindowsBackend::Mxc, INBOX, INBOX, true), INBOX);
        assert_eq!(
            choose(
                WindowsBackend::Mxc,
                r"C:\Program Files\WindowsApps\node.exe",
                r"C:\Program Files\WindowsApps\node.exe",
                true
            ),
            r"C:\Program Files\WindowsApps\node.exe"
        );
        assert_eq!(choose(WindowsBackend::Mxc, NEAR, NEAR, true), NEAR);
        for backend in [
            WindowsBackend::None,
            WindowsBackend::Wslc,
            WindowsBackend::Docker,
            WindowsBackend::Token,
        ] {
            assert_eq!(choose(backend, STORE, STORE, true), STORE);
        }
    }

    #[test]
    fn windowsapps_match_is_a_directory_name() {
        assert!(super::path_has_windowsapps(Path::new(STORE)));
        assert!(super::path_has_windowsapps(Path::new(ALIAS)));
        assert!(!super::path_has_windowsapps(Path::new(NEAR)));
        assert!(!super::path_has_windowsapps(Path::new(MSI)));
        assert!(super::is_powershell_image(Path::new("pwsh")));
        assert!(super::is_powershell_image(Path::new("PowerShell.EXE")));
        assert!(!super::is_powershell_image(Path::new("node.exe")));
    }
}
