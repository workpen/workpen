//! Start one MSYS image inside an AppContainer process container.
//!
//! `\BaseNamedObjects` returns access denied, and `msys-2.0.dll` then
//! exits `0xC0000142` before it can print. This process opens the
//! container's package directory and retargets that create. The signal
//! pipe needs the same namespace plus a descriptor the package SID can
//! open. Compiled by `build.rs` only. It does not link the MXC SDK.

#![cfg_attr(not(windows), allow(dead_code))]

use std::ffi::OsString;
use std::process::ExitCode;

// This file is also `include!`d by the library. Formatting it from
// this bin rewrites lines `cargo fmt` already accepted.
#[rustfmt::skip]
#[path = "msys_hook_bytes.rs"]
mod msys_hook;

fn main() -> ExitCode {
    #[cfg(windows)]
    {
        let mut args = std::env::args_os();
        let _argv0 = args.next();
        let cmd: Vec<OsString> = args.collect();
        if cmd.is_empty() {
            eprintln!("workpen: mxc msys command is empty");
            return ExitCode::from(2);
        }
        match launch(&cmd) {
            Ok(code) => std::process::exit(code as i32),
            Err(err) => {
                eprintln!("workpen: {err}");
                ExitCode::from(1)
            }
        }
    }
    #[cfg(not(windows))]
    {
        eprintln!("workpen: mxc msys launch is Windows-only");
        ExitCode::from(2)
    }
}

#[cfg(windows)]
fn launch(cmd: &[OsString]) -> Result<u32, String> {
    let namespace = open_package_namespace()?;
    let mut out_read = std::ptr::null_mut();
    let mut out_write = std::ptr::null_mut();
    let mut err_read = std::ptr::null_mut();
    let mut err_write = std::ptr::null_mut();
    let security = InheritSa {
        length: std::mem::size_of::<InheritSa>() as u32,
        descriptor: std::ptr::null_mut(),
        inherit: 1,
    };
    unsafe {
        if CreatePipe(&mut out_read, &mut out_write, &security, 0) == 0
            || CreatePipe(&mut err_read, &mut err_write, &security, 0) == 0
        {
            NtClose(namespace);
            return Err(format!("CreatePipe {}", std::io::Error::last_os_error()));
        }
        SetHandleInformation(out_read, 1, 0);
        SetHandleInformation(err_read, 1, 0);
    }
    let mut cmdline = Vec::<u16>::new();
    for (index, arg) in cmd.iter().enumerate() {
        if index > 0 {
            cmdline.push(u16::from(b' '));
        }
        append_quoted(&mut cmdline, arg);
    }
    cmdline.push(0);
    let mut startup: StartupInfo = unsafe { std::mem::zeroed() };
    startup.cb = std::mem::size_of::<StartupInfo>() as u32;
    startup.flags = 0x100;
    startup.stdout = out_write;
    startup.stderr = err_write;
    let mut info: ProcessInfo = unsafe { std::mem::zeroed() };
    let created = unsafe {
        CreateProcessW(
            std::ptr::null(),
            cmdline.as_mut_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            1,
            4,
            std::ptr::null_mut(),
            std::ptr::null(),
            &mut startup,
            &mut info,
        )
    };
    unsafe {
        CloseHandle(out_write);
        CloseHandle(err_write);
    }
    if created == 0 || info.process.is_null() || info.thread.is_null() {
        unsafe {
            NtClose(namespace);
            CloseHandle(out_read);
            CloseHandle(err_read);
        }
        return Err(format!(
            "mxc msys spawn {}: {}",
            cmd[0].to_string_lossy(),
            std::io::Error::last_os_error()
        ));
    }
    let installed = install_hooks(info.process, namespace);
    unsafe { NtClose(namespace) };
    if let Err(err) = installed {
        // The child is still suspended. Leaving it would sit until the
        // container deadline.
        unsafe {
            TerminateProcess(info.process, 1);
            CloseHandle(info.thread);
            CloseHandle(info.process);
            CloseHandle(out_read);
            CloseHandle(err_read);
        }
        return Err(err);
    }
    if let Some(dll) = std::path::Path::new(&cmd[0])
        .parent()
        .map(|dir| dir.join("msys-2.0.dll"))
    {
        if let Ok(bytes) = std::fs::read(&dll) {
            if let Err(err) = msys_hook::map_preferred_image(info.process, &bytes) {
                eprintln!("workpen: preferred image {err}");
            }
        }
    }
    let resumed = unsafe { ResumeThread(info.thread) };
    unsafe { CloseHandle(info.thread) };
    if resumed == u32::MAX {
        unsafe {
            TerminateProcess(info.process, 1);
            CloseHandle(info.process);
            CloseHandle(out_read);
            CloseHandle(err_read);
        }
        return Err(format!(
            "mxc msys resume {}",
            std::io::Error::last_os_error()
        ));
    }
    let out_bits = out_read as usize;
    let err_bits = err_read as usize;
    let stdout_copy = std::thread::spawn(move || forward(out_bits as *mut core::ffi::c_void, true));
    let stderr_copy =
        std::thread::spawn(move || forward(err_bits as *mut core::ffi::c_void, false));
    let wait = unsafe { WaitForSingleObject(info.process, u32::MAX) };
    if wait != 0 {
        unsafe {
            TerminateProcess(info.process, 1);
            CloseHandle(info.process);
        }
        let _ = stdout_copy.join();
        let _ = stderr_copy.join();
        return Err(format!("mxc msys wait {wait}"));
    }
    let mut code = 1u32;
    unsafe {
        GetExitCodeProcess(info.process, &mut code);
        CloseHandle(info.process);
    }
    let _ = stdout_copy.join();
    let _ = stderr_copy.join();
    unsafe {
        CloseHandle(out_read);
        CloseHandle(err_read);
    }
    Ok(code)
}

#[cfg(windows)]
fn forward(handle: *mut core::ffi::c_void, stdout: bool) {
    let mut buf = [0u8; 4096];
    loop {
        let mut read = 0u32;
        let ok = unsafe {
            ReadFile(
                handle,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut read,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || read == 0 {
            break;
        }
        if stdout {
            let _ = std::io::Write::write_all(&mut std::io::stdout(), &buf[..read as usize]);
        } else {
            let _ = std::io::Write::write_all(&mut std::io::stderr(), &buf[..read as usize]);
        }
    }
}

#[cfg(windows)]
fn open_package_namespace() -> Result<isize, String> {
    let sid = token_sid(31)?;
    let text = sid_text(&sid)?;
    let mut session = 0u32;
    let session_ok = unsafe { ProcessIdToSessionId(std::process::id(), &mut session) };
    if session_ok == 0 || session == 0 {
        return Err("mxc msys session is missing".into());
    }
    let path = format!(r"\Sessions\{session}\AppContainerNamedObjects\{text}");
    let mut units: Vec<u16> = path.encode_utf16().collect();
    let name = UnicodeName {
        length: (units.len() * 2) as u16,
        maximum: (units.len() * 2) as u16,
        buffer: units.as_mut_ptr(),
    };
    let attributes = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        _pad: 0,
        root: 0,
        object_name: &name,
        attributes: 0x40,
        security_descriptor: std::ptr::null_mut(),
        security_quality: std::ptr::null_mut(),
    };
    let mut handle = 0isize;
    let access = 0x000F;
    let status = unsafe { NtOpenDirectoryObject(&mut handle, access, &attributes) };
    if status < 0 || handle == 0 {
        return Err(format!("mxc msys namespace {path} status=0x{status:08X}"));
    }
    Ok(handle)
}

#[cfg(windows)]
fn install_hooks(process: *mut core::ffi::c_void, namespace: isize) -> Result<(), String> {
    let mut remote = std::ptr::null_mut();
    let duplicated = unsafe {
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
    if duplicated == 0 || remote.is_null() {
        return Err(format!(
            "mxc msys namespace duplicate {}",
            std::io::Error::last_os_error()
        ));
    }
    let root = remote as u64;
    let sd = write_sd(process)?;
    let ntdll = module("ntdll.dll")?;
    let directory = b"NtCreateDirectoryObject\0";
    let dir_syscall = syscall(process, ntdll, directory)?;
    let dir_code = msys_hook::directory_retarget_shellcode(root, 0, dir_syscall);
    install_code(process, ntdll, directory, &dir_code)?;
    let prefix = pipe_prefix()?;
    let pipe = b"NtCreateNamedPipeFile\0";
    let pipe_syscall = syscall(process, ntdll, pipe)?;
    let pipe_code = msys_hook::pipe_local_shellcode(&prefix, sd, pipe_syscall);
    install_code(process, ntdll, pipe, &pipe_code)?;
    for export in [b"NtCreateFile\0".as_slice(), b"NtOpenFile\0".as_slice()] {
        let number = syscall(process, ntdll, export)?;
        let code = msys_hook::pipe_open_shellcode(&prefix, number);
        install_code(process, ntdll, export, &code)?;
    }
    Ok(())
}

#[cfg(windows)]
fn pipe_prefix() -> Result<String, String> {
    let sid = token_sid(31)?;
    let text = sid_text(&sid)?;
    let mut session = 0u32;
    let session_ok = unsafe { ProcessIdToSessionId(std::process::id(), &mut session) };
    if session_ok == 0 || session == 0 {
        return Err("mxc msys session is missing".into());
    }
    Ok(msys_hook::appcontainer_pipe_prefix(
        &format!(r"AppContainerNamedObjects\{text}"),
        session,
    ))
}

#[cfg(windows)]
fn write_sd(process: *mut core::ffi::c_void) -> Result<u64, String> {
    let user = token_sid(1)?;
    let package = token_sid(31)?;
    let remote = unsafe { VirtualAllocEx(process, std::ptr::null_mut(), 512, 0x3000, 0x04) };
    if remote.is_null() {
        return Err("mxc msys security descriptor alloc failed".into());
    }
    let mut buf = vec![0u8; 512];
    let sd = buf.as_mut_ptr();
    let acl = unsafe { sd.add(64) };
    let ready = unsafe {
        InitializeSecurityDescriptor(sd.cast(), 1) != 0
            && InitializeAcl(acl.cast(), 400, 2) != 0
            && AddAccessAllowedAce(
                acl.cast(),
                2,
                msys_hook::OBJECT_ACE_MASK,
                user.as_ptr() as *mut core::ffi::c_void,
            ) != 0
            && AddAccessAllowedAce(
                acl.cast(),
                2,
                msys_hook::OBJECT_ACE_MASK,
                package.as_ptr() as *mut core::ffi::c_void,
            ) != 0
            && SetSecurityDescriptorDacl(sd.cast(), 1, acl.cast(), 0) != 0
    };
    if !ready {
        return Err(format!(
            "mxc msys security descriptor {}",
            std::io::Error::last_os_error()
        ));
    }
    unsafe {
        sd.add(32)
            .cast::<*mut core::ffi::c_void>()
            .write(remote.add(64));
    }
    write_remote(process, remote, &buf)?;
    Ok(remote as u64)
}

#[cfg(windows)]
fn token_sid(class: i32) -> Result<Vec<u8>, String> {
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), 0x0008, &mut token) == 0 {
            return Err(format!(
                "OpenProcessToken {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut bytes = 0u32;
        GetTokenInformation(token, class, std::ptr::null_mut(), 0, &mut bytes);
        if bytes < 8 || bytes > 1024 {
            CloseHandle(token);
            return Err(format!("token class {class} size {bytes}"));
        }
        let mut buf = vec![0u8; bytes as usize];
        let ok = GetTokenInformation(token, class, buf.as_mut_ptr().cast(), bytes, &mut bytes);
        CloseHandle(token);
        if ok == 0 {
            return Err(format!(
                "GetTokenInformation {class} {}",
                std::io::Error::last_os_error()
            ));
        }
        let sid = buf.as_ptr().cast::<*const u8>().read();
        if sid.is_null() {
            return Err(format!("token class {class} sid is null"));
        }
        let count = *sid.add(1) as usize;
        let len = 8 + 4 * count;
        Ok(std::slice::from_raw_parts(sid, len).to_vec())
    }
}

#[cfg(windows)]
fn sid_text(sid: &[u8]) -> Result<String, String> {
    let mut raw = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(sid.as_ptr(), &mut raw) } == 0 || raw.is_null() {
        return Err(format!("mxc msys sid {}", std::io::Error::last_os_error()));
    }
    let mut len = 0usize;
    unsafe {
        while *raw.add(len) != 0 {
            len += 1;
        }
    }
    let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(raw, len) });
    unsafe { LocalFree(raw.cast()) };
    Ok(text)
}

#[cfg(windows)]
fn module(name: &str) -> Result<*mut core::ffi::c_void, String> {
    let wide = wide(name);
    let module = unsafe { GetModuleHandleW(wide.as_ptr()) };
    if module.is_null() {
        Err(format!("{name} is missing"))
    } else {
        Ok(module)
    }
}

#[cfg(windows)]
fn syscall(
    process: *mut core::ffi::c_void,
    ntdll: *mut core::ffi::c_void,
    export: &[u8],
) -> Result<u32, String> {
    let stub = unsafe { GetProcAddress(ntdll, export.as_ptr()) };
    let Some(stub) = stub else {
        return Err("msys export missing".into());
    };
    let mut head = [0u8; 8];
    read_exact(process, stub as u64, &mut head)?;
    if head[0..4] != [0x4C, 0x8B, 0xD1, 0xB8] {
        return Err(format!("msys stub {head:02x?}"));
    }
    Ok(u32::from_le_bytes(head[4..8].try_into().unwrap()))
}

#[cfg(windows)]
fn install_code(
    process: *mut core::ffi::c_void,
    ntdll: *mut core::ffi::c_void,
    export: &[u8],
    code: &[u8],
) -> Result<(), String> {
    if code.len() > msys_hook::HOOK_CAVE_BYTES {
        return Err(format!("msys hook is {} bytes", code.len()));
    }
    let stub = unsafe { GetProcAddress(ntdll, export.as_ptr()) }.ok_or("msys export missing")?;
    let stub = stub as u64;
    let cave = alloc_cave(process, stub).ok_or("msys hook alloc failed")?;
    write_remote(process, cave, code)?;
    let rel = (cave as u64).wrapping_sub(stub + 5) as i64;
    let rel = i32::try_from(rel).map_err(|_| "msys hook cave is out of range".to_string())?;
    let mut patch = vec![0xE9];
    patch.extend_from_slice(&rel.to_le_bytes());
    write_remote(process, stub as *mut core::ffi::c_void, &patch)?;
    unsafe { FlushInstructionCache(process, stub as *const core::ffi::c_void, patch.len()) };
    Ok(())
}

#[cfg(windows)]
fn alloc_cave(process: *mut core::ffi::c_void, stub: u64) -> Option<*mut core::ffi::c_void> {
    let page = stub & !0xFFFF;
    for step in 1..512u64 {
        let hint = page.wrapping_sub(step * 0x10000) as *mut core::ffi::c_void;
        let got =
            unsafe { VirtualAllocEx(process, hint, msys_hook::HOOK_CAVE_BYTES, 0x3000, 0x40) };
        if !got.is_null() {
            return Some(got);
        }
    }
    None
}

#[cfg(windows)]
fn write_remote(
    process: *mut core::ffi::c_void,
    addr: *mut core::ffi::c_void,
    bytes: &[u8],
) -> Result<(), String> {
    let mut written = 0usize;
    let ok = unsafe {
        WriteProcessMemory(
            process,
            addr,
            bytes.as_ptr().cast(),
            bytes.len(),
            &mut written,
        )
    };
    if ok != 0 && written == bytes.len() {
        return Ok(());
    }
    let mut old = 0u32;
    if unsafe { VirtualProtectEx(process, addr, bytes.len(), 0x40, &mut old) } == 0 {
        return Err(format!(
            "msys hook write {}",
            std::io::Error::last_os_error()
        ));
    }
    let ok = unsafe {
        WriteProcessMemory(
            process,
            addr,
            bytes.as_ptr().cast(),
            bytes.len(),
            &mut written,
        )
    };
    unsafe { VirtualProtectEx(process, addr, bytes.len(), old, &mut old) };
    if ok == 0 || written != bytes.len() {
        Err(format!(
            "msys hook write {}",
            std::io::Error::last_os_error()
        ))
    } else {
        Ok(())
    }
}

#[cfg(windows)]
fn read_exact(process: *mut core::ffi::c_void, addr: u64, buf: &mut [u8]) -> Result<(), String> {
    let mut read = 0usize;
    let ok = unsafe {
        ReadProcessMemory(
            process,
            addr as *const core::ffi::c_void,
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut read,
        )
    };
    if ok == 0 || read != buf.len() {
        Err(format!(
            "msys stub read {}",
            std::io::Error::last_os_error()
        ))
    } else {
        Ok(())
    }
}

#[cfg(windows)]
fn append_quoted(out: &mut Vec<u16>, arg: &OsString) {
    use std::os::windows::ffi::OsStrExt;
    let wide: Vec<u16> = arg.as_os_str().encode_wide().collect();
    let needs = wide.is_empty()
        || wide.iter().any(|unit| {
            *unit == u16::from(b' ') || *unit == u16::from(b'\t') || *unit == u16::from(b'"')
        });
    if !needs {
        out.extend_from_slice(&wide);
        return;
    }
    out.push(u16::from(b'"'));
    for unit in wide {
        if unit == u16::from(b'"') {
            out.push(u16::from(b'\\'));
        }
        out.push(unit);
    }
    out.push(u16::from(b'"'));
}

#[cfg(windows)]
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
#[repr(C)]
struct UnicodeName {
    length: u16,
    maximum: u16,
    buffer: *mut u16,
}

#[cfg(windows)]
#[repr(C)]
struct ObjectAttributes {
    length: u32,
    _pad: u32,
    root: isize,
    object_name: *const UnicodeName,
    attributes: u32,
    security_descriptor: *mut core::ffi::c_void,
    security_quality: *mut core::ffi::c_void,
}

#[cfg(windows)]
#[repr(C)]
struct InheritSa {
    length: u32,
    descriptor: *mut core::ffi::c_void,
    inherit: i32,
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
#[link(name = "kernel32")]
unsafe extern "system" {
    fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
    fn CreatePipe(
        read: *mut *mut core::ffi::c_void,
        write: *mut *mut core::ffi::c_void,
        security: *const InheritSa,
        size: u32,
    ) -> i32;
    fn ReadFile(
        handle: *mut core::ffi::c_void,
        buffer: *mut u8,
        len: u32,
        read: *mut u32,
        overlapped: *mut core::ffi::c_void,
    ) -> i32;
    fn SetHandleInformation(handle: *mut core::ffi::c_void, mask: u32, flags: u32) -> i32;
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
    fn DuplicateHandle(
        source_process: *mut core::ffi::c_void,
        source: *mut core::ffi::c_void,
        target_process: *mut core::ffi::c_void,
        target: *mut *mut core::ffi::c_void,
        access: u32,
        inherit: i32,
        options: u32,
    ) -> i32;
    fn FlushInstructionCache(
        process: *mut core::ffi::c_void,
        base: *const core::ffi::c_void,
        size: usize,
    ) -> i32;
    fn GetCurrentProcess() -> *mut core::ffi::c_void;
    fn GetExitCodeProcess(process: *mut core::ffi::c_void, code: *mut u32) -> i32;
    fn GetModuleHandleW(name: *const u16) -> *mut core::ffi::c_void;
    fn GetProcAddress(
        module: *mut core::ffi::c_void,
        name: *const u8,
    ) -> Option<unsafe extern "system" fn()>;
    fn LocalFree(memory: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
    fn OpenProcessToken(
        process: *mut core::ffi::c_void,
        access: u32,
        token: *mut *mut core::ffi::c_void,
    ) -> i32;
    fn ProcessIdToSessionId(process: u32, session: *mut u32) -> i32;
    fn ReadProcessMemory(
        process: *mut core::ffi::c_void,
        base: *const core::ffi::c_void,
        buffer: *mut core::ffi::c_void,
        size: usize,
        read: *mut usize,
    ) -> i32;
    fn ResumeThread(thread: *mut core::ffi::c_void) -> u32;
    fn TerminateProcess(process: *mut core::ffi::c_void, code: u32) -> i32;
    fn VirtualAllocEx(
        process: *mut core::ffi::c_void,
        address: *mut core::ffi::c_void,
        size: usize,
        alloc: u32,
        protect: u32,
    ) -> *mut core::ffi::c_void;
    fn VirtualProtectEx(
        process: *mut core::ffi::c_void,
        address: *mut core::ffi::c_void,
        size: usize,
        protect: u32,
        old: *mut u32,
    ) -> i32;
    fn WaitForSingleObject(handle: *mut core::ffi::c_void, ms: u32) -> u32;
    fn WriteProcessMemory(
        process: *mut core::ffi::c_void,
        base: *mut core::ffi::c_void,
        buffer: *const u8,
        size: usize,
        written: *mut usize,
    ) -> i32;
}

#[cfg(windows)]
#[link(name = "advapi32")]
unsafe extern "system" {
    fn AddAccessAllowedAce(
        acl: *mut core::ffi::c_void,
        revision: u32,
        mask: u32,
        sid: *mut core::ffi::c_void,
    ) -> i32;
    fn ConvertSidToStringSidW(sid: *const u8, string: *mut *mut u16) -> i32;
    fn GetTokenInformation(
        token: *mut core::ffi::c_void,
        class: i32,
        info: *mut core::ffi::c_void,
        length: u32,
        returned: *mut u32,
    ) -> i32;
    fn InitializeAcl(acl: *mut core::ffi::c_void, length: u32, revision: u32) -> i32;
    fn InitializeSecurityDescriptor(sd: *mut core::ffi::c_void, revision: u32) -> i32;
    fn SetSecurityDescriptorDacl(
        sd: *mut core::ffi::c_void,
        present: i32,
        acl: *mut core::ffi::c_void,
        defaulted: i32,
    ) -> i32;
}

#[cfg(windows)]
#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtClose(handle: isize) -> i32;
    fn NtOpenDirectoryObject(
        handle: *mut isize,
        access: u32,
        attributes: *const ObjectAttributes,
    ) -> i32;
}
