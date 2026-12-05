//! Unique-PE wrap helper for Windows network deny. Compiled by build.rs only.

use std::env;
use std::ffi::OsString;
use std::process::{Command, ExitCode};

mod nul_hook {
    include!("nul_hook_bytes.rs");
}

mod msys_hook {
    include!("msys_hook_bytes.rs");
}

fn main() -> ExitCode {
    let mut args = env::args_os();
    let _argv0 = args.next();
    let rest: Vec<OsString> = args.collect();
    #[cfg(windows)]
    if rest.first().is_some_and(|arg| arg == "--hold-map") {
        return hold_map(rest.get(1));
    }
    #[cfg(windows)]
    if rest.first().is_some_and(|arg| arg == "--sec-probe") {
        return sec_probe(rest.get(1));
    }
    #[cfg(windows)]
    if rest.first().is_some_and(|arg| arg == "--hold-sid") {
        return hold_sid(rest.get(1));
    }
    let Some(dash) = rest.iter().position(|a| a == "--") else {
        eprintln!("workpen-net-helper: missing --");
        return ExitCode::from(2);
    };
    let cmd = &rest[dash + 1..];
    if cmd.is_empty() {
        eprintln!("workpen-net-helper: empty command");
        return ExitCode::from(2);
    }
    #[cfg(windows)]
    if let Some(raw) = env::var_os("WORKPEN_NUL") {
        if let Some(handle) = parse_nul_handle(&raw) {
            let volume = env::var_os("WORKPEN_VOLUME")
                .as_ref()
                .and_then(parse_nul_handle)
                .unwrap_or(0);
            let ksec = env::var_os("WORKPEN_KSEC")
                .as_ref()
                .and_then(parse_nul_handle)
                .unwrap_or(0);
            return spawn_hooked(cmd, handle, volume, ksec);
        }
    }
    let mut child = Command::new(&cmd[0]);
    if cmd.len() > 1 {
        child.args(&cmd[1..]);
    }
    match child.status() {
        Ok(st) => std::process::exit(st.code().unwrap_or(1)),
        Err(e) => {
            eprintln!(
                "workpen-net-helper: spawn {}: {e}",
                cmd[0].to_string_lossy()
            );
            ExitCode::from(1)
        }
    }
}

#[cfg(windows)]
fn clear_inherited_resumed_event() {
    let Some(raw) = env::var_os("WORKPEN_MSYS_RESUMED") else {
        return;
    };
    let Some(handle) = parse_nul_handle(&raw) else {
        return;
    };
    unsafe { SetHandleInformation(handle as *mut core::ffi::c_void, 1, 0) };
}

#[cfg(windows)]
fn signal_msys_resumed() {
    if env::var_os("WORKPEN_TEST_MSYS_NO_RESUME_EVENT").is_some() {
        return;
    }
    let Some(raw) = env::var_os("WORKPEN_MSYS_RESUMED") else {
        return;
    };
    let Some(handle) = parse_nul_handle(&raw) else {
        return;
    };
    unsafe { SetEvent(handle as *mut core::ffi::c_void) };
}

#[cfg(windows)]
fn image_is_private(cmd0: &OsString) -> bool {
    let Some(jail) = env::var_os("WORKPEN_JAIL_TEMP") else {
        return false;
    };
    let Some(dir) = std::path::Path::new(cmd0).parent() else {
        return false;
    };
    path_under(dir, std::path::Path::new(&jail)) && dir.join("msys-2.0.dll").is_file()
}

#[cfg(windows)]
fn path_under(path: &std::path::Path, root: &std::path::Path) -> bool {
    let path = normalize_lower(path);
    let root = normalize_lower(root);
    path == root || path.starts_with(&format!("{root}\\"))
}

#[cfg(windows)]
fn normalize_lower(path: &std::path::Path) -> String {
    let text = path.to_string_lossy().replace('/', "\\");
    let text = text
        .strip_prefix("\\\\?\\")
        .unwrap_or(text.as_str())
        .to_string();
    text.trim_end_matches('\\').to_ascii_lowercase()
}

#[cfg(windows)]
fn mitigation_blocks(process: *mut core::ffi::c_void) -> bool {
    let mut flags = 0u32;
    let ok = unsafe { GetProcessMitigationPolicy(process, 1, &mut flags, 4) };
    ok == 0 || flags & 2 != 0
}

/// A private copy is resumed. The system DLL is not, including when the
/// mitigation bit is clear. A failed preferred-image map does not resume it.
#[cfg(windows)]
fn refuse_system_image(cmd0: &OsString, process: *mut core::ffi::c_void) -> bool {
    let belt = env::var_os("WORKPEN_TEST_MSYS_BELT").is_some();
    let private = image_is_private(cmd0);
    let blocks = mitigation_blocks(process);
    if private && !belt {
        return false;
    }
    if !private {
        if let Some(dll) = std::path::Path::new(cmd0)
            .parent()
            .map(|dir| dir.join("msys-2.0.dll"))
        {
            if let Ok(bytes) = std::fs::read(&dll) {
                let _ = msys_hook::map_preferred_image(process, &bytes);
            }
        }
        return true;
    }
    blocks || belt
}

#[cfg(windows)]
fn parse_nul_handle(raw: &OsString) -> Option<usize> {
    let text = raw.to_string_lossy();
    text.trim().parse::<usize>().ok()
}

#[cfg(windows)]
fn spawn_hooked(cmd: &[OsString], nul: usize, volume: usize, ksec: usize) -> ExitCode {
    // The handle from CreateProcess can be written by this token.
    // OpenProcess on the same child is access denied.
    clear_inherited_resumed_event();
    let mut cmdline = Vec::<u16>::new();
    for (index, arg) in cmd.iter().enumerate() {
        if index > 0 {
            cmdline.push(u16::from(b' '));
        }
        append_quoted(&mut cmdline, arg);
    }
    cmdline.push(0);
    let app = wide_os(cmd[0].as_os_str());
    let flags = 0x4u32;
    let mut startup = StartupInfo {
        cb: std::mem::size_of::<StartupInfo>() as u32,
        reserved: core::ptr::null_mut(),
        desktop: core::ptr::null_mut(),
        title: core::ptr::null_mut(),
        x: 0,
        y: 0,
        x_size: 0,
        y_size: 0,
        x_count: 0,
        y_count: 0,
        fill: 0,
        flags: 0,
        show: 0,
        reserved2: 0,
        lp_reserved2: core::ptr::null_mut(),
        stdin: core::ptr::null_mut(),
        stdout: core::ptr::null_mut(),
        stderr: core::ptr::null_mut(),
    };
    let mut info = ProcessInfo {
        process: core::ptr::null_mut(),
        thread: core::ptr::null_mut(),
        pid: 0,
        tid: 0,
    };
    let created = unsafe {
        CreateProcessW(
            app.as_ptr(),
            cmdline.as_mut_ptr(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            1,
            flags,
            core::ptr::null_mut(),
            core::ptr::null(),
            &mut startup,
            &mut info,
        )
    };
    if created == 0 || info.process.is_null() || info.thread.is_null() {
        eprintln!(
            "workpen-net-helper: spawn {}: {}",
            cmd[0].to_string_lossy(),
            unsafe { GetLastError() }
        );
        return ExitCode::from(1);
    }
    if let Err(err) = install_helper_nul_hook(
        info.process,
        nul as *mut core::ffi::c_void,
        volume as u64,
        ksec as u64,
    ) {
        eprintln!("workpen-net-helper: {err}");
        unsafe {
            TerminateProcess(info.process, 1);
            CloseHandle(info.thread);
            CloseHandle(info.process);
        }
        return ExitCode::from(1);
    }
    if env::var_os("WORKPEN_MSYS").is_some() {
        let bno = env::var_os("WORKPEN_BNO")
            .as_ref()
            .and_then(parse_nul_handle)
            .unwrap_or(0);
        if let Err(err) = install_helper_msys(
            info.process,
            bno as u64,
            nul as u64,
            volume as u64,
            ksec as u64,
        ) {
            eprintln!("workpen-net-helper: {err}");
            unsafe {
                TerminateProcess(info.process, 1);
                CloseHandle(info.thread);
                CloseHandle(info.process);
            }
            return ExitCode::from(1);
        }
    }
    if env::var_os("WORKPEN_MSYS").is_some() && refuse_system_image(&cmd[0], info.process) {
        unsafe {
            TerminateProcess(info.process, 1);
            CloseHandle(info.thread);
            CloseHandle(info.process);
        }
        return ExitCode::from(1);
    }
    let resumed = unsafe { ResumeThread(info.thread) };
    unsafe { CloseHandle(info.thread) };
    if resumed == u32::MAX {
        eprintln!("workpen-net-helper: resume {}", unsafe { GetLastError() });
        unsafe {
            TerminateProcess(info.process, 1);
            CloseHandle(info.process);
        }
        return ExitCode::from(1);
    }
    if env::var_os("WORKPEN_MSYS").is_some() {
        signal_msys_resumed();
    }
    let wait = unsafe { WaitForSingleObject(info.process, u32::MAX) };
    if wait != 0 {
        eprintln!("workpen-net-helper: wait {wait}");
        unsafe { CloseHandle(info.process) };
        return ExitCode::from(1);
    }
    let mut code = 1u32;
    unsafe {
        GetExitCodeProcess(info.process, &mut code);
        CloseHandle(info.process);
    }
    std::process::exit(code as i32)
}

#[cfg(windows)]
fn append_quoted(out: &mut Vec<u16>, arg: &OsString) {
    use std::os::windows::ffi::OsStrExt;
    let wide: Vec<u16> = arg.as_os_str().encode_wide().collect();
    let needs = wide
        .iter()
        .any(|unit| *unit == u16::from(b' ') || *unit == u16::from(b'"'));
    if !needs {
        out.extend_from_slice(&wide);
        return;
    }
    out.push(u16::from(b'"'));
    out.extend_from_slice(&wide);
    out.push(u16::from(b'"'));
}

#[cfg(windows)]
fn wide_os(text: &std::ffi::OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    text.encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
#[repr(C)]
struct StartupInfo {
    cb: u32,
    reserved: *mut u16,
    desktop: *mut u16,
    title: *mut u16,
    x: u32,
    y: u32,
    x_size: u32,
    y_size: u32,
    x_count: u32,
    y_count: u32,
    fill: u32,
    flags: u32,
    show: u16,
    reserved2: u16,
    lp_reserved2: *mut u8,
    stdin: *mut core::ffi::c_void,
    stdout: *mut core::ffi::c_void,
    stderr: *mut core::ffi::c_void,
}

#[cfg(windows)]
#[repr(C)]
struct ProcessInfo {
    process: *mut core::ffi::c_void,
    thread: *mut core::ffi::c_void,
    pid: u32,
    tid: u32,
}

#[cfg(windows)]
fn install_helper_nul_hook(
    process: *mut core::ffi::c_void,
    nul: *mut core::ffi::c_void,
    volume: u64,
    ksec: u64,
) -> Result<(), String> {
    let ntdll = wide("ntdll.dll");
    let kernel = wide("kernel32.dll");
    let ntdll = unsafe { GetModuleHandleW(ntdll.as_ptr()) };
    let kernel = unsafe { GetModuleHandleW(kernel.as_ptr()) };
    if ntdll.is_null() || kernel.is_null() {
        return Err("hook modules missing".into());
    }
    let duplicate = unsafe { GetProcAddress(kernel, c"DuplicateHandle".as_ptr().cast()) };
    if duplicate.is_null() {
        return Err("hook export missing".into());
    }
    let mut patterns = volume_patterns();
    let drive_count = patterns.len();
    if ksec != 0 {
        patterns.push(r"\Device\KsecDD".encode_utf16().collect());
    }
    let mut pairs: Vec<(u64, &[u16])> = if volume == 0 {
        Vec::new()
    } else {
        patterns[..drive_count]
            .iter()
            .map(|pat| (volume, pat.as_slice()))
            .collect()
    };
    if ksec != 0 {
        pairs.push((ksec, patterns[drive_count].as_slice()));
    }
    for export in [
        c"NtCreateFile".as_ptr().cast::<u8>(),
        c"NtOpenFile".as_ptr().cast::<u8>(),
    ] {
        install_helper_file_hook(process, ntdll, export, duplicate, nul, &pairs)?;
    }
    Ok(())
}

#[cfg(windows)]
fn duplicate_namespace(process: *mut core::ffi::c_void, namespace: u64) -> u64 {
    if namespace == 0 {
        return 0;
    }
    let mut remote = core::ptr::null_mut();
    let ok = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            namespace as *mut core::ffi::c_void,
            process,
            &mut remote,
            0,
            0,
            2,
        )
    };
    if ok == 0 {
        eprintln!(
            "workpen: msys namespace duplicate skipped: {}",
            unsafe { GetLastError() }
        );
        return 0;
    }
    remote as u64
}

#[cfg(windows)]
fn helper_pipe_prefix() -> String {
    unsafe extern "system" {
        fn GetAppContainerNamedObjectPath(
            token: *mut core::ffi::c_void,
            sid: *mut core::ffi::c_void,
            len: u32,
            path: *mut u16,
            returned: *mut u32,
        ) -> i32;
        fn ProcessIdToSessionId(pid: u32, session: *mut u32) -> i32;
    }
    let mut wide = [0u16; 400];
    let mut returned = 0u32;
    let ok = unsafe {
        GetAppContainerNamedObjectPath(
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            wide.len() as u32,
            wide.as_mut_ptr(),
            &mut returned,
        )
    };
    if ok == 0 {
        return r"LOCAL\".to_string();
    }
    let end = wide.iter().position(|unit| *unit == 0).unwrap_or(0);
    let path = String::from_utf16_lossy(&wide[..end]);
    let mut session = 0u32;
    unsafe {
        ProcessIdToSessionId(std::process::id(), &mut session);
    }
    msys_hook::appcontainer_pipe_prefix(&path, session)
}

#[cfg(windows)]
fn composed_open_hook(
    prefix: &str,
    syscall: u32,
    duplicate: u64,
    nul: u64,
    volume: u64,
    ksec: u64,
) -> Vec<u8> {
    let pipe = msys_hook::pipe_open_shellcode(prefix, syscall);
    let mut patterns = volume_patterns();
    let drive_count = patterns.len();
    if ksec != 0 {
        patterns.push(r"\Device\KsecDD".encode_utf16().collect());
    }
    let mut pairs: Vec<(u64, &[u16])> = if volume == 0 {
        Vec::new()
    } else {
        patterns[..drive_count]
            .iter()
            .map(|pat| (volume, pat.as_slice()))
            .collect()
    };
    if ksec != 0 {
        pairs.push((ksec, patterns[drive_count].as_slice()));
    }
    nul_hook::nul_hook_then(duplicate, nul, &pairs, &pipe)
}

#[cfg(windows)]
fn install_helper_msys(
    process: *mut core::ffi::c_void,
    namespace: u64,
    nul: u64,
    volume: u64,
    ksec: u64,
) -> Result<(), String> {
    let ntdll_name = wide("ntdll.dll");
    let ntdll = unsafe { GetModuleHandleW(ntdll_name.as_ptr()) };
    if ntdll.is_null() {
        return Err("msys hook modules missing".into());
    }
    let namespace = duplicate_namespace(process, namespace);
    let sd = helper_remote_sd(process, namespace != 0)?;
    let sd_addr = sd as u64;
    // The loader opens `\KnownDlls` before MSYS creates its leaf.
    // Leave that open, image sections, and the sync objects alone.
    let directory = c"NtCreateDirectoryObject".as_ptr().cast();
    let dir_syscall = helper_syscall(process, ntdll, directory)?;
    let dir_code = if namespace == 0 {
        msys_hook::sd_replace_shellcode(sd_addr, dir_syscall)
    } else {
        msys_hook::directory_retarget_shellcode(namespace, sd_addr, dir_syscall)
    };
    install_helper_code(process, ntdll, directory, &dir_code)?;
    let pipe = c"NtCreateNamedPipeFile".as_ptr().cast();
    let pipe_syscall = helper_syscall(process, ntdll, pipe)?;
    let pipe_code = if namespace == 0 {
        msys_hook::sd_replace_shellcode(sd_addr, pipe_syscall)
    } else {
        msys_hook::pipe_local_shellcode(&helper_pipe_prefix(), sd_addr, pipe_syscall)
    };
    install_helper_code(process, ntdll, pipe, &pipe_code)?;
    if namespace != 0 {
        let prefix = helper_pipe_prefix();
        let kernel_name = wide("kernel32.dll");
        let kernel = unsafe { GetModuleHandleW(kernel_name.as_ptr()) };
        let duplicate = unsafe { GetProcAddress(kernel, c"DuplicateHandle".as_ptr().cast()) };
        if kernel.is_null() || duplicate.is_null() {
            return Err("pipe open duplicate missing".into());
        }
        for (export, key) in [
            (c"NtCreateFile".as_ptr().cast::<u8>(), "WORKPEN_NTCREATE"),
            (c"NtOpenFile".as_ptr().cast::<u8>(), "WORKPEN_NTOPEN"),
        ] {
            let syscall = env::var(key)
                .ok()
                .and_then(|text| text.parse::<u32>().ok())
                .ok_or_else(|| format!("{key} missing"))?;
            let code = composed_open_hook(
                &prefix,
                syscall,
                duplicate as u64,
                nul,
                volume,
                ksec,
            );
            install_jump(process, export, &code)?;
        }
    }
    Ok(())
}

#[cfg(windows)]
fn install_jump(
    process: *mut core::ffi::c_void,
    export: *const u8,
    code: &[u8],
) -> Result<(), String> {
    unsafe extern "system" {
        fn GetModuleHandleW(name: *const u16) -> *mut u8;
        fn GetProcAddress(module: *mut u8, name: *const u8) -> *mut u8;
        fn WriteProcessMemory(
            process: *mut core::ffi::c_void,
            dest: *mut u8,
            src: *const u8,
            len: usize,
            written: *mut usize,
        ) -> i32;
        fn FlushInstructionCache(
            process: *mut core::ffi::c_void,
            addr: *const u8,
            len: usize,
        ) -> i32;
    }
    if code.len() > msys_hook::HOOK_CAVE_BYTES {
        return Err(format!("msys hook is {} bytes", code.len()));
    }
    let ntdll_name = wide("ntdll.dll");
    let ntdll = unsafe { GetModuleHandleW(ntdll_name.as_ptr()) };
    let stub = unsafe { GetProcAddress(ntdll, export) };
    if stub.is_null() {
        return Err("file export missing".into());
    }
    let cave = alloc_cave(process, stub as usize);
    if cave.is_null() {
        return Err("pipe open alloc failed".into());
    }
    if unsafe {
        WriteProcessMemory(
            process,
            cave.cast(),
            code.as_ptr().cast(),
            code.len(),
            core::ptr::null_mut(),
        )
    } == 0
    {
        return Err("pipe open write failed".into());
    }
    let rel = (cave as isize).wrapping_sub(stub as isize + 5);
    let rel = i32::try_from(rel).map_err(|_| "pipe open cave is out of range".to_string())?;
    let mut patch = vec![0xE9];
    patch.extend_from_slice(&rel.to_le_bytes());
    if unsafe {
        WriteProcessMemory(
            process,
            stub,
            patch.as_ptr().cast(),
            patch.len(),
            core::ptr::null_mut(),
        )
    } == 0
    {
        return Err("pipe open patch failed".into());
    }
    unsafe { FlushInstructionCache(process, stub, patch.len()) };
    Ok(())
}

#[cfg(windows)]
fn helper_syscall(
    process: *mut core::ffi::c_void,
    ntdll: *mut core::ffi::c_void,
    export: *const u8,
) -> Result<u32, String> {
    let stub = unsafe { GetProcAddress(ntdll, export) };
    if stub.is_null() {
        return Err("msys export missing".into());
    }
    let mut head = [0u8; 8];
    let read = unsafe {
        ReadProcessMemory(
            process,
            stub,
            head.as_mut_ptr().cast(),
            head.len(),
            core::ptr::null_mut(),
        )
    };
    if read == 0 || head[0..4] != [0x4C, 0x8B, 0xD1, 0xB8] {
        return Err(format!("msys stub {head:02x?}"));
    }
    Ok(u32::from_le_bytes(head[4..8].try_into().unwrap()))
}

#[cfg(windows)]
fn install_helper_code(
    process: *mut core::ffi::c_void,
    ntdll: *mut core::ffi::c_void,
    export: *const u8,
    code: &[u8],
) -> Result<(), String> {
    if code.len() > msys_hook::HOOK_CAVE_BYTES {
        return Err(format!("msys hook is {} bytes", code.len()));
    }
    let stub = unsafe { GetProcAddress(ntdll, export) };
    if stub.is_null() {
        return Err("msys export missing".into());
    }
    let cave = alloc_cave(process, stub as usize);
    if cave.is_null() {
        return Err("msys hook alloc failed".into());
    }
    if unsafe {
        WriteProcessMemory(
            process,
            cave,
            code.as_ptr().cast(),
            code.len(),
            core::ptr::null_mut(),
        )
    } == 0
    {
        return Err("msys hook write failed".into());
    }
    let rel = (cave as isize).wrapping_sub(stub as isize + 5);
    let rel = i32::try_from(rel).map_err(|_| "msys hook cave is out of range".to_string())?;
    let mut patch = vec![0xE9];
    patch.extend_from_slice(&rel.to_le_bytes());
    if unsafe {
        WriteProcessMemory(
            process,
            stub,
            patch.as_ptr().cast(),
            patch.len(),
            core::ptr::null_mut(),
        )
    } == 0
    {
        return Err("msys hook patch failed".into());
    }
    // The loader has already executed ntdll. Flush so the child does
    // not run the old directory stub.
    unsafe { FlushInstructionCache(process, stub, patch.len()) };
    Ok(())
}

#[cfg(windows)]
fn helper_remote_sd(
    process: *mut core::ffi::c_void,
    require_package: bool,
) -> Result<*mut core::ffi::c_void, String> {
    let user = helper_token_sid(1)?;
    let package = match helper_token_sid(31) {
        Ok(sid) => Some(sid),
        Err(err) if require_package => return Err(err),
        Err(_) => None,
    };
    let mut nt = SidAuthority {
        value: [0, 0, 0, 0, 0, 5],
    };
    let mut restricted = core::ptr::null_mut();
    let restricted_ok = unsafe {
        AllocateAndInitializeSid(&mut nt, 1, 12, 0, 0, 0, 0, 0, 0, 0, &mut restricted)
    };
    if restricted_ok == 0 {
        return Err(format!("restricted sid {}", unsafe { GetLastError() }));
    }
    let remote = unsafe { VirtualAllocEx(process, core::ptr::null_mut(), 512, 0x3000, 0x04) };
    if remote.is_null() {
        unsafe { FreeSid(restricted) };
        return Err("msys security descriptor alloc failed".into());
    }
    let mut buf = vec![0u8; 512];
    let sd = buf.as_mut_ptr();
    let acl = unsafe { sd.add(64) };
    let mut ready = unsafe {
        InitializeSecurityDescriptor(sd, 1) != 0
            && InitializeAcl(acl, 400, 2) != 0
            && AddAccessAllowedAce(
                acl,
                2,
                msys_hook::OBJECT_ACE_MASK,
                user.as_ptr().cast_mut().cast(),
            ) != 0
            && AddAccessAllowedAce(acl, 2, msys_hook::OBJECT_ACE_MASK, restricted) != 0
    };
    if ready && let Some(package) = package.as_ref() {
        ready = unsafe {
            AddAccessAllowedAce(
                acl,
                2,
                msys_hook::OBJECT_ACE_MASK,
                package.as_ptr().cast_mut().cast(),
            ) != 0
        };
    }
    ready = ready && unsafe { SetSecurityDescriptorDacl(sd, 1, acl, 0) != 0 };
    unsafe { FreeSid(restricted) };
    if !ready {
        return Err(format!("msys security descriptor {}", unsafe { GetLastError() }));
    }
    unsafe {
        sd.add(32)
            .cast::<*mut core::ffi::c_void>()
            .write(remote.add(64));
    }
    if unsafe {
        WriteProcessMemory(
            process,
            remote,
            buf.as_ptr().cast(),
            buf.len(),
            core::ptr::null_mut(),
        )
    } == 0
    {
        return Err("msys security descriptor write failed".into());
    }
    Ok(remote)
}

#[cfg(windows)]
fn helper_token_sid(class: u32) -> Result<Vec<u8>, String> {
    let mut token = core::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), 0x0008, &mut token) } == 0 {
        return Err(format!("OpenProcessToken {}", unsafe { GetLastError() }));
    }
    let mut bytes = 0u32;
    unsafe { GetTokenInformation(token, class, core::ptr::null_mut(), 0, &mut bytes) };
    if bytes < 8 || bytes > 1024 {
        unsafe { CloseHandle(token) };
        return Err(format!("token class {class} size {bytes}"));
    }
    let mut buf = vec![0u8; bytes as usize];
    let ok = unsafe {
        GetTokenInformation(
            token,
            class,
            buf.as_mut_ptr().cast(),
            bytes,
            &mut bytes,
        )
    };
    unsafe { CloseHandle(token) };
    if ok == 0 {
        return Err(format!("GetTokenInformation {class} {}", unsafe { GetLastError() }));
    }
    let sid = unsafe { buf.as_ptr().cast::<*mut core::ffi::c_void>().read() };
    if sid.is_null() {
        return Err(format!("token class {class} sid is null"));
    }
    let len = unsafe { GetLengthSid(sid) };
    if len == 0 || len > 256 {
        return Err(format!("token class {class} sid length {len}"));
    }
    let mut copy = vec![0u8; len as usize];
    if unsafe { CopySid(len, copy.as_mut_ptr(), sid) } == 0 {
        return Err(format!("CopySid {}", unsafe { GetLastError() }));
    }
    Ok(copy)
}

#[cfg(windows)]
fn volume_patterns() -> Vec<Vec<u16>> {
    let letter = std::env::var("SystemDrive")
        .ok()
        .and_then(|text| text.chars().next())
        .map(|ch| ch.to_ascii_uppercase())
        .unwrap_or('C');
    [format!(r"\??\{letter}:\"), format!(r"\??\{letter}:")]
        .into_iter()
        .map(|text| text.encode_utf16().collect())
        .collect()
}

#[cfg(windows)]
fn install_helper_file_hook(
    process: *mut core::ffi::c_void,
    ntdll: *mut core::ffi::c_void,
    export: *const u8,
    duplicate: *mut core::ffi::c_void,
    nul: *mut core::ffi::c_void,
    pairs: &[(u64, &[u16])],
) -> Result<(), String> {
    let stub = unsafe { GetProcAddress(ntdll, export) };
    if stub.is_null() {
        return Err("hook export missing".into());
    }
    let mut head = [0u8; 8];
    let read = unsafe {
        ReadProcessMemory(
            process,
            stub,
            head.as_mut_ptr().cast(),
            head.len(),
            core::ptr::null_mut(),
        )
    };
    if read == 0 {
        return Err(format!("file stub read {head:02x?}"));
    }
    // The parent debugger installs this hook before `CreateProcessW`
    // returns. The stub is already a jump. Installing again would
    // replace that jump.
    if head[0] == 0xE9 {
        return Ok(());
    }
    if head[0..4] != [0x4C, 0x8B, 0xD1, 0xB8] {
        return Err(format!("file stub {head:02x?}"));
    }
    let syscall = u32::from_le_bytes(head[4..8].try_into().unwrap());
    let code = nul_hook::nul_hook_bytes_for(duplicate as u64, nul as u64, pairs, syscall);
    let cave = alloc_cave(process, stub as usize);
    if cave.is_null() {
        return Err("hook alloc failed".into());
    }
    if unsafe {
        WriteProcessMemory(
            process,
            cave,
            code.as_ptr().cast(),
            code.len(),
            core::ptr::null_mut(),
        )
    } == 0
    {
        return Err("hook write failed".into());
    }
    let rel = (cave as isize).wrapping_sub(stub as isize + 5);
    let rel = i32::try_from(rel).map_err(|_| "hook cave is out of range".to_string())?;
    let mut patch = vec![0xE9];
    patch.extend_from_slice(&rel.to_le_bytes());
    if unsafe {
        WriteProcessMemory(
            process,
            stub,
            patch.as_ptr().cast(),
            patch.len(),
            core::ptr::null_mut(),
        )
    } == 0
    {
        return Err("hook patch failed".into());
    }
    Ok(())
}

#[cfg(windows)]
fn alloc_cave(process: *mut core::ffi::c_void, stub: usize) -> *mut core::ffi::c_void {
    let page = stub & !0xFFFF;
    for step in 1..512usize {
        let hint = page.wrapping_sub(step * 0x10000) as *mut core::ffi::c_void;
        let got = unsafe {
            VirtualAllocEx(process, hint, msys_hook::HOOK_CAVE_BYTES, 0x3000, 0x40)
        };
        if !got.is_null() {
            return got;
        }
    }
    core::ptr::null_mut()
}

#[cfg(windows)]
fn wide(text: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(text)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// `CreateFileMappingW` under this process token. `cat` passes
/// `sec_none`: a `SECURITY_ATTRIBUTES` whose descriptor pointer is null.
#[cfg(windows)]
fn sec_probe(sid_name: Option<&OsString>) -> ExitCode {
    let pid = std::process::id();
    map_shape("null-psa", &format!("wp-null-psa-{pid}"), 0, 4096);
    map_shape("sec-none", &format!("wp-sec-none-{pid}"), 1, 4096);
    map_shape("sec-all", &format!("wp-sec-all-{pid}"), 2, 4096);
    map_shape(
        "null-psa-64m",
        &format!("wp-null-64m-{pid}"),
        0,
        64 * 1024 * 1024,
    );
    let _ = sid_name;
    ExitCode::from(0)
}

/// Keep `NAME` mapped with `sec_none` until stdin closes. `cat` then
/// opens this section instead of creating a new one.
#[cfg(windows)]
fn hold_sid(name: Option<&OsString>) -> ExitCode {
    use std::io::{Read, Write};

    let Some(name) = name else {
        eprintln!("workpen-net-helper: missing sid name");
        return ExitCode::from(2);
    };
    let text = name.to_string_lossy();
    let mut held = Vec::new();
    for candidate in [
        text.to_string(),
        format!("Local\\{text}"),
        format!("Global\\{text}"),
        format!("Local\\Restricted\\{text}"),
    ] {
        let handle = map_open(&candidate, 1, 64 * 1024 * 1024);
        let err = unsafe { GetLastError() };
        let path = object_name(handle);
        eprintln!(
            "workpen-net-helper: sid-hold name={candidate} null={} err={err} path={path}",
            handle.is_null()
        );
        if !handle.is_null() {
            let dacl = grant_held_mapping(handle);
            eprintln!("workpen-net-helper: sid-dacl name={candidate} {dacl}");
            held.push(handle);
        }
    }
    if held.is_empty() {
        return ExitCode::from(1);
    }
    let mut out = std::io::stdout();
    let _ = writeln!(out, "READY");
    let _ = out.flush();
    let mut sink = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut sink);
    for handle in held {
        unsafe { CloseHandle(handle) };
    }
    ExitCode::from(0)
}

#[cfg(windows)]
fn map_shape(label: &str, name: &str, mode: u8, size: u32) {
    let handle = map_open(name, mode, size);
    let err = unsafe { GetLastError() };
    eprintln!(
        "workpen-net-helper: shape={label} size={size} null={} err={err}",
        handle.is_null()
    );
    if !handle.is_null() {
        unsafe { CloseHandle(handle) };
    }
}

#[cfg(windows)]
fn map_open(name: &str, mode: u8, size: u32) -> *mut core::ffi::c_void {
    use std::os::windows::ffi::OsStrExt;

    let mut wide: Vec<u16> = std::ffi::OsStr::new(name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut words = [0u64; 8];
    let sd = words.as_mut_ptr().cast::<u8>();
    if mode == 2 {
        let ready = unsafe {
            InitializeSecurityDescriptor(sd, 1) != 0
                && SetSecurityDescriptorDacl(sd, 1, std::ptr::null_mut(), 0) != 0
        };
        if !ready {
            return std::ptr::null_mut();
        }
    }
    let mut sa = SecurityAttributesHold {
        n_length: std::mem::size_of::<SecurityAttributesHold>() as u32,
        lp_security_descriptor: if mode == 2 {
            sd.cast()
        } else {
            std::ptr::null_mut()
        },
        b_inherit_handle: 1,
    };
    let attrs = if mode == 0 {
        std::ptr::null_mut()
    } else {
        &mut sa
    };
    unsafe {
        CreateFileMappingW(
            -1isize as *mut core::ffi::c_void,
            attrs,
            0x04,
            0,
            size,
            wide.as_mut_ptr(),
        )
    }
}

#[cfg(windows)]
fn grant_held_mapping(handle: *mut core::ffi::c_void) -> String {
    let mut nt = SidAuthority {
        value: [0, 0, 0, 0, 0, 5],
    };
    let mut world_auth = SidAuthority {
        value: [0, 0, 0, 0, 0, 1],
    };
    let mut restricted = std::ptr::null_mut();
    let mut world = std::ptr::null_mut();
    let restricted_ok =
        unsafe { AllocateAndInitializeSid(&mut nt, 1, 12, 0, 0, 0, 0, 0, 0, 0, &mut restricted) };
    let world_ok =
        unsafe { AllocateAndInitializeSid(&mut world_auth, 1, 0, 0, 0, 0, 0, 0, 0, 0, &mut world) };
    if restricted_ok == 0 || world_ok == 0 {
        return format!("sid={}", unsafe { GetLastError() });
    }
    let mut acl_words = vec![0u32; 64];
    let acl = acl_words.as_mut_ptr().cast::<u8>();
    let ready = unsafe {
        InitializeAcl(acl, (acl_words.len() * 4) as u32, 2) != 0
            && AddAccessAllowedAce(acl, 2, 0x101F_FFFF, world) != 0
            && AddAccessAllowedAce(acl, 2, 0x101F_FFFF, restricted) != 0
    };
    let result = if !ready {
        format!("acl={}", unsafe { GetLastError() })
    } else {
        let set = unsafe {
            SetSecurityInfo(
                handle,
                6,
                4,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                acl,
                std::ptr::null_mut(),
            )
        };
        if set == 0 {
            "ok".to_string()
        } else {
            format!("set={set}")
        }
    };
    unsafe {
        FreeSid(restricted);
        FreeSid(world);
    }
    result
}

#[cfg(windows)]
fn object_name(handle: *mut core::ffi::c_void) -> String {
    if handle.is_null() {
        return String::new();
    }
    let mut bytes = 0u32;
    unsafe { NtQueryObject(handle, 1, std::ptr::null_mut(), 0, &mut bytes) };
    if bytes < 16 || bytes > 4096 {
        return String::new();
    }
    let mut buf = vec![0u8; bytes as usize];
    let status = unsafe { NtQueryObject(handle, 1, buf.as_mut_ptr(), bytes, &mut bytes) };
    if status < 0 || buf.len() < 16 {
        return format!("status={status:#x}");
    }
    let len = u16::from_le_bytes([buf[0], buf[1]]) as usize / 2;
    let ptr_val = usize::from_le_bytes(buf[8..16].try_into().unwrap_or([0; 8]));
    let start = buf.as_ptr() as usize;
    if ptr_val < start || len == 0 || ptr_val + len * 2 > start + buf.len() {
        return String::new();
    }
    let chars = unsafe { std::slice::from_raw_parts(ptr_val as *const u16, len) };
    String::from_utf16_lossy(chars)
}

/// Create `NAME` with a null DACL in this process's Win32 namespace and
/// wait. The caller is the restricted token, so the mapping is where
/// `cat` will look. Closing stdin ends the wait.
#[cfg(windows)]
fn hold_map(name: Option<&OsString>) -> ExitCode {
    use std::io::{Read, Write};
    use std::os::windows::ffi::OsStrExt;

    let Some(name) = name else {
        eprintln!("workpen-net-helper: missing map name");
        return ExitCode::from(2);
    };
    let mut wide: Vec<u16> = name.encode_wide().chain(std::iter::once(0)).collect();
    let mut sd = [0u64; 8];
    let sd_ptr = sd.as_mut_ptr().cast::<u8>();
    let ready = unsafe {
        InitializeSecurityDescriptor(sd_ptr, 1) != 0
            && SetSecurityDescriptorDacl(sd_ptr, 1, std::ptr::null_mut(), 0) != 0
    };
    if !ready {
        eprintln!("workpen-net-helper: security descriptor failed");
        return ExitCode::from(1);
    }
    let mut sa = SecurityAttributesHold {
        n_length: std::mem::size_of::<SecurityAttributesHold>() as u32,
        lp_security_descriptor: sd_ptr.cast(),
        b_inherit_handle: 0,
    };
    let null_sd = unsafe {
        CreateFileMappingW(
            -1isize as *mut core::ffi::c_void,
            std::ptr::null_mut(),
            0x04,
            0,
            16 * 1024 * 1024,
            wide.as_mut_ptr(),
        )
    };
    let null_err = unsafe { GetLastError() };
    eprintln!(
        "workpen-net-helper: null-sd null={} err={null_err}",
        null_sd.is_null()
    );
    if !null_sd.is_null() {
        unsafe { CloseHandle(null_sd) };
    }
    let handle = unsafe {
        CreateFileMappingW(
            -1isize as *mut core::ffi::c_void,
            &mut sa,
            0x04,
            0,
            16 * 1024 * 1024,
            wide.as_mut_ptr(),
        )
    };
    if handle.is_null() {
        eprintln!("workpen-net-helper: CreateFileMapping {}", unsafe {
            GetLastError()
        });
        return ExitCode::from(1);
    }
    let mut out = std::io::stdout();
    let _ = writeln!(out, "ok");
    let _ = out.flush();
    let mut sink = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut sink);
    unsafe { CloseHandle(handle) };
    ExitCode::from(0)
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateFileMappingW(
        h_file: *mut core::ffi::c_void,
        attrs: *mut SecurityAttributesHold,
        protect: u32,
        size_high: u32,
        size_low: u32,
        name: *mut u16,
    ) -> *mut core::ffi::c_void;
    fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
    fn GetLastError() -> u32;
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateProcessW(
        app: *const u16,
        cmdline: *mut u16,
        process_attrs: *mut core::ffi::c_void,
        thread_attrs: *mut core::ffi::c_void,
        inherit: i32,
        flags: u32,
        env: *mut core::ffi::c_void,
        cwd: *const u16,
        startup: *mut StartupInfo,
        info: *mut ProcessInfo,
    ) -> i32;
    fn ResumeThread(thread: *mut core::ffi::c_void) -> u32;
    fn SetHandleInformation(handle: *mut core::ffi::c_void, mask: u32, flags: u32) -> i32;
    fn SetEvent(handle: *mut core::ffi::c_void) -> i32;
    fn GetProcessMitigationPolicy(
        process: *mut core::ffi::c_void,
        policy: u32,
        buffer: *mut u32,
        length: usize,
    ) -> i32;
    fn WaitForSingleObject(handle: *mut core::ffi::c_void, ms: u32) -> u32;
    fn GetExitCodeProcess(process: *mut core::ffi::c_void, code: *mut u32) -> i32;
    fn TerminateProcess(process: *mut core::ffi::c_void, code: u32) -> i32;
    fn GetCurrentProcess() -> *mut core::ffi::c_void;
    fn DuplicateHandle(
        source_process: *mut core::ffi::c_void,
        source: *mut core::ffi::c_void,
        target_process: *mut core::ffi::c_void,
        target: *mut *mut core::ffi::c_void,
        access: u32,
        inherit: i32,
        options: u32,
    ) -> i32;
    fn GetModuleHandleW(name: *const u16) -> *mut core::ffi::c_void;
    fn GetProcAddress(module: *mut core::ffi::c_void, name: *const u8) -> *mut core::ffi::c_void;
    fn ReadProcessMemory(
        process: *mut core::ffi::c_void,
        base: *const core::ffi::c_void,
        buffer: *mut core::ffi::c_void,
        size: usize,
        read: *mut usize,
    ) -> i32;
    fn FlushInstructionCache(
        process: *mut core::ffi::c_void,
        base: *const core::ffi::c_void,
        size: usize,
    ) -> i32;
    fn WriteProcessMemory(
        process: *mut core::ffi::c_void,
        base: *mut core::ffi::c_void,
        buffer: *const u8,
        size: usize,
        written: *mut usize,
    ) -> i32;
    fn VirtualAllocEx(
        process: *mut core::ffi::c_void,
        address: *mut core::ffi::c_void,
        size: usize,
        alloc: u32,
        protect: u32,
    ) -> *mut core::ffi::c_void;
}

#[cfg(windows)]
#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryObject(
        handle: *mut core::ffi::c_void,
        info_class: u32,
        buffer: *mut u8,
        length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[cfg(windows)]
#[link(name = "advapi32")]
unsafe extern "system" {
    fn InitializeSecurityDescriptor(sd: *mut u8, revision: u32) -> i32;
    fn SetSecurityDescriptorDacl(sd: *mut u8, present: i32, dacl: *mut u8, defaulted: i32) -> i32;
    fn AllocateAndInitializeSid(
        authority: *mut SidAuthority,
        sub_count: u8,
        sub0: u32,
        sub1: u32,
        sub2: u32,
        sub3: u32,
        sub4: u32,
        sub5: u32,
        sub6: u32,
        sub7: u32,
        sid: *mut *mut core::ffi::c_void,
    ) -> i32;
    fn FreeSid(sid: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
    fn InitializeAcl(acl: *mut u8, length: u32, revision: u32) -> i32;
    fn AddAccessAllowedAce(
        acl: *mut u8,
        revision: u32,
        mask: u32,
        sid: *mut core::ffi::c_void,
    ) -> i32;
    fn OpenProcessToken(
        process: *mut core::ffi::c_void,
        access: u32,
        token: *mut *mut core::ffi::c_void,
    ) -> i32;
    fn GetTokenInformation(
        token: *mut core::ffi::c_void,
        class: u32,
        buffer: *mut core::ffi::c_void,
        length: u32,
        returned: *mut u32,
    ) -> i32;
    fn GetLengthSid(sid: *mut core::ffi::c_void) -> u32;
    fn CopySid(len: u32, dest: *mut u8, src: *mut core::ffi::c_void) -> i32;
    fn SetSecurityInfo(
        handle: *mut core::ffi::c_void,
        object_type: u32,
        security_info: u32,
        owner: *mut core::ffi::c_void,
        group: *mut core::ffi::c_void,
        dacl: *mut u8,
        sacl: *mut core::ffi::c_void,
    ) -> u32;
}

#[cfg(windows)]
#[repr(C)]
struct SidAuthority {
    value: [u8; 6],
}

#[cfg(windows)]
#[repr(C)]
struct SecurityAttributesHold {
    n_length: u32,
    lp_security_descriptor: *mut core::ffi::c_void,
    b_inherit_handle: i32,
}
