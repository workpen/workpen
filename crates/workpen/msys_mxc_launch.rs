//! Start one MSYS image inside an AppContainer process container.
//!
//! `\BaseNamedObjects` returns access denied, and `msys-2.0.dll` then
//! exits `0xC0000142` before it can print. This process opens the
//! container's package directory and retargets that create. The signal
//! pipe needs the same namespace plus a descriptor the package SID can
//! open. Fork needs the same addresses in the parent and the child, so
//! an `\usr\bin\` create reserves `[8 GiB, 64 GiB)` and releases it
//! before the image runs. A native child such as `cargo.exe` skips
//! that reserve. It receives the pipe descriptor. Once `kernelbase.dll`
//! is mapped, `CreateSemaphoreA` and `CreateSemaphoreW` call the hooked
//! `NtCreateSemaphore`. A bare `CreateMutexA` name calls the hooked
//! `NtCreateMutant`. A name that already contains `\` keeps the original
//! mutex function. `NtMapViewOfSection` then asks for the DLL's
//! preferred base. A fork whose executable differs from the parent is
//! remapped onto the parent's base from inside the suspended child.
//! MSYS copies its own memory and performs its own `longjmp`.
//! Compiled by `build.rs` only. It does not link the MXC SDK.

#![allow(dead_code)]

use std::ffi::OsString;
use std::process::ExitCode;

// This file is also `include!`d by the library. Formatting it from
// this bin rewrites lines `cargo fmt` already accepted.
#[rustfmt::skip]
#[path = "msys_hook_bytes.rs"]
mod msys_hook;
#[rustfmt::skip]
#[path = "nul_hook_bytes.rs"]
mod nul_hook;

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
fn child_environment_block() -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    let mut block = Vec::new();
    for (key, value) in std::env::vars_os() {
        block.extend(key.encode_wide());
        block.push(u16::from(b'='));
        block.extend(value.encode_wide());
        block.push(0);
    }
    block.push(0);
    nul_hook::environment_without_device_handles(&block)
}

#[cfg(windows)]
fn duplicate_handle_addr() -> Option<u64> {
    let module_name: Vec<u16> = "kernel32.dll"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let module = unsafe { GetModuleHandleW(module_name.as_ptr()) };
    if module.is_null() {
        return None;
    }
    unsafe { GetProcAddress(module, c"DuplicateHandle".as_ptr().cast()) }
        .map(|proc| proc as usize as u64)
}

#[cfg(windows)]
fn inherited_handle(name: &str) -> Option<u64> {
    let text = std::env::var(name).ok()?;
    let value = text.trim().parse::<u64>().ok()?;
    (value != 0).then_some(value)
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
    // The mitigation word is chosen before CreateProcessW. An MSYS image
    // keeps ASLR and force-relocate off so fork can share one DLL base.
    // A native image, including rustup cargo.exe, keeps the process default.
    let image = cmd[0].to_string_lossy();
    let msys = image_keeps_msys_hooks(&image);
    let mut mitigation = if msys {
        HIGH_ENTROPY_ASLR_ALWAYS_OFF | FORCE_RELOCATE_IMAGES_ALWAYS_OFF
    } else {
        0
    };
    let mut attrs = match proc_attr_list(&mut mitigation) {
        Ok(attrs) => attrs,
        Err(err) => {
            unsafe {
                NtClose(namespace);
                CloseHandle(out_write);
                CloseHandle(err_write);
                CloseHandle(out_read);
                CloseHandle(err_read);
            }
            return Err(err);
        }
    };
    let mut startup: StartupInfoEx = unsafe { std::mem::zeroed() };
    startup.startup.cb = std::mem::size_of::<StartupInfoEx>() as u32;
    startup.startup.flags = 0x100;
    startup.startup.stdout = out_write;
    startup.startup.stderr = err_write;
    startup.attribute_list = attrs.0.as_mut_ptr().cast();
    let mut info: ProcessInfo = unsafe { std::mem::zeroed() };
    let self_page = match write_layout_page(unsafe { GetCurrentProcess() }) {
        Ok(page) => page,
        Err(err) => {
            unsafe {
                NtClose(namespace);
                CloseHandle(out_write);
                CloseHandle(err_write);
                CloseHandle(out_read);
                CloseHandle(err_read);
            }
            return Err(err);
        }
    };
    plant_dir_needle(unsafe { GetCurrentProcess() }, self_page, &image);
    // The create hook patches the x64 `ntdll` syscall stub. ARM64 stubs
    // are `svc` plus `ret`. A native image does not need that hook.
    let self_patch = if cfg!(target_arch = "aarch64") && !msys {
        None
    } else {
        match arm_create_hook(unsafe { GetCurrentProcess() }, self_page, 0, 0) {
            Ok(patch) => Some(patch),
            Err(err) => {
                free_layout_page(unsafe { GetCurrentProcess() }, self_page);
                unsafe {
                    NtClose(namespace);
                    CloseHandle(out_write);
                    CloseHandle(err_write);
                    CloseHandle(out_read);
                    CloseHandle(err_read);
                }
                return Err(err);
            }
        }
    };
    let mut child_env = child_environment_block();
    let created = unsafe {
        CreateProcessW(
            std::ptr::null(),
            cmdline.as_mut_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            1,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
            child_env.as_mut_ptr().cast(),
            std::ptr::null(),
            (&mut startup) as *mut StartupInfoEx as *mut StartupInfo,
            &mut info,
        )
    };
    if let Some(patch) = &self_patch {
        restore_patch(patch);
    }
    free_layout_page(unsafe { GetCurrentProcess() }, self_page);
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
    let root_page = match write_layout_page(info.process) {
        Ok(page) => page,
        Err(err) => {
            unsafe {
                NtClose(namespace);
                TerminateProcess(info.process, 1);
                CloseHandle(info.thread);
                CloseHandle(info.process);
                CloseHandle(out_read);
                CloseHandle(err_read);
            }
            return Err(err);
        }
    };
    plant_dir_needle(info.process, root_page, &image);
    if msys {
        if let Err(err) = release_heap_window(info.process) {
            eprintln!("workpen: mxc heap window {err}");
        }
        // The child is still suspended. Leaving it would sit until the
        // container deadline.
        if let Err(err) = install_hooks(info.process, namespace) {
            free_layout_page(info.process, root_page);
            unsafe {
                NtClose(namespace);
                TerminateProcess(info.process, 1);
                CloseHandle(info.thread);
                CloseHandle(info.process);
                CloseHandle(out_read);
                CloseHandle(err_read);
            }
            return Err(err);
        }
        if let Err(err) = arm_map_hook(info.process, root_page) {
            free_layout_page(info.process, root_page);
            unsafe {
                NtClose(namespace);
                TerminateProcess(info.process, 1);
                CloseHandle(info.thread);
                CloseHandle(info.process);
                CloseHandle(out_read);
                CloseHandle(err_read);
            }
            return Err(err);
        }
    } else if cfg!(target_arch = "aarch64") {
        // Those hooks patch x64 `ntdll` stubs. ARM64 stubs are `svc`
        // plus `ret`, so a native image runs without them.
    } else if let Err(err) = install_native_object_hooks(info.process, info.thread, namespace) {
        free_layout_page(info.process, root_page);
        unsafe {
            NtClose(namespace);
            TerminateProcess(info.process, 1);
            CloseHandle(info.thread);
            CloseHandle(info.process);
            CloseHandle(out_read);
            CloseHandle(err_read);
        }
        return Err(err);
    }
    let launcher_in_root = match duplicate_self(info.process) {
        Ok(handle) => handle,
        Err(err) => {
            unsafe {
                NtClose(namespace);
                TerminateProcess(info.process, 1);
                CloseHandle(info.thread);
                CloseHandle(info.process);
                CloseHandle(out_read);
                CloseHandle(err_read);
            }
            return Err(err);
        }
    };
    if !(cfg!(target_arch = "aarch64") && !msys) {
        if let Err(err) = arm_create_hook(
            info.process,
            root_page,
            root_page + DATA_BROKER,
            launcher_in_root,
        ) {
            unsafe {
                NtClose(namespace);
                TerminateProcess(info.process, 1);
                CloseHandle(info.thread);
                CloseHandle(info.process);
                CloseHandle(out_read);
                CloseHandle(err_read);
            }
            return Err(err);
        }
    }
    let watches = std::sync::Arc::new(std::sync::Mutex::new(vec![LayoutWatch {
        process: info.process as usize,
        broker: root_page + DATA_BROKER,
    }]));
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let worker_watches = std::sync::Arc::clone(&watches);
    let worker_stop = std::sync::Arc::clone(&stop);
    let worker_root = info.process as usize;
    let worker_namespace = namespace as usize;
    let worker = std::thread::spawn(move || {
        serve_layout(worker_root, worker_namespace, worker_watches, worker_stop);
    });
    if let Err(err) = finish_native_entry(info.process, info.thread) {
        let _ = worker.join();
        unsafe {
            NtClose(namespace);
            TerminateProcess(info.process, 1);
            CloseHandle(info.thread);
            CloseHandle(info.process);
            CloseHandle(out_read);
            CloseHandle(err_read);
        }
        return Err(err);
    }
    let resumed = unsafe { ResumeThread(info.thread) };
    if resumed == u32::MAX {
        unsafe {
            NtClose(namespace);
            TerminateProcess(info.process, 1);
            CloseHandle(info.thread);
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
    let waited = unsafe { WaitForSingleObject(info.process, u32::MAX) };
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = worker.join();
    unsafe { NtClose(namespace) };
    let mut code = 1u32;
    if waited != 0 || unsafe { GetExitCodeProcess(info.process, &mut code) } == 0 {
        unsafe {
            TerminateProcess(info.process, 1);
            CloseHandle(info.thread);
            CloseHandle(info.process);
            CloseHandle(out_read);
            CloseHandle(err_read);
        }
        let _ = stdout_copy.join();
        let _ = stderr_copy.join();
        return Err(format!("mxc msys wait {waited}"));
    }
    unsafe {
        CloseHandle(info.thread);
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
const DATA_RESERVE: u64 = 0;
#[cfg(windows)]
const DATA_NEEDLE: u64 = 0x20;
#[cfg(windows)]
const DATA_SCRATCH: u64 = 0x40;
#[cfg(windows)]
const DATA_LIST: u64 = 0x100;
#[cfg(windows)]
const DATA_BROKER: u64 = 0x400;
#[cfg(windows)]
const DATA_MAP: u64 = 0x480;
/// Wchar count at `DIR_NEEDLE - 4`, then the directory text. Zero
/// means this image's children are not matched by directory.
const DIR_NEEDLE: u64 = 0xC00;

#[cfg(windows)]
struct LayoutWatch {
    process: usize,
    broker: u64,
}

#[cfg(windows)]
struct StubPatch {
    process: usize,
    stub: u64,
    original: [u8; 16],
    cave: usize,
}

#[cfg(windows)]
fn write_layout_page(process: *mut core::ffi::c_void) -> Result<u64, String> {
    let remote = unsafe { VirtualAllocEx(process, std::ptr::null_mut(), 0x1000, 0x3000, 0x04) };
    if remote.is_null() {
        return Err(format!(
            "mxc layout page {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut page = vec![0u8; 0x1000];
    msys_hook::write_heap_window(&mut page[..16]);
    msys_hook::write_child_mitigation(&mut page[16..24]);
    let needle: Vec<u8> = "\\usr\\bin\\"
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    page[DATA_NEEDLE as usize..DATA_NEEDLE as usize + needle.len()].copy_from_slice(&needle);
    write_remote(process, remote, &page)?;
    Ok(remote as u64)
}

#[cfg(windows)]
fn free_layout_page(process: *mut core::ffi::c_void, page: u64) {
    unsafe { VirtualFreeEx(process, page as *mut core::ffi::c_void, 0, 0x8000) };
}

#[cfg(windows)]
fn msys_base(process: *mut core::ffi::c_void) -> Option<u64> {
    let peb = process_peb(process).ok()?;
    let mut ldr = [0u8; 8];
    read_exact(process, peb + 0x18, &mut ldr).ok()?;
    let ldr = u64::from_le_bytes(ldr);
    if ldr == 0 {
        return None;
    }
    let mut head = [0u8; 8];
    read_exact(process, ldr + 0x10, &mut head).ok()?;
    let head = u64::from_le_bytes(head);
    let mut entry = head;
    let mut found = None;
    for _ in 0..48 {
        if entry == 0 || entry == ldr + 0x10 {
            break;
        }
        let mut base = [0u8; 8];
        read_exact(process, entry + 0x30, &mut base).ok()?;
        let base = u64::from_le_bytes(base);
        let mut unicode = [0u8; 16];
        if read_exact(process, entry + 0x58, &mut unicode).is_ok() {
            let len = u16::from_le_bytes(unicode[0..2].try_into().ok()?) as usize;
            let buffer = u64::from_le_bytes(unicode[8..16].try_into().ok()?);
            if (2..=64).contains(&len) && buffer != 0 {
                let mut raw = vec![0u8; len];
                if read_exact(process, buffer, &mut raw).is_ok() {
                    let units: Vec<u16> = raw
                        .chunks_exact(2)
                        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                        .collect();
                    if String::from_utf16_lossy(&units).eq_ignore_ascii_case("msys-2.0.dll") {
                        found = Some(base);
                    }
                }
            }
        }
        let mut next = [0u8; 8];
        read_exact(process, entry, &mut next).ok()?;
        let next = u64::from_le_bytes(next);
        if next == head || next == entry {
            break;
        }
        entry = next;
    }
    found
}

#[cfg(windows)]
fn release_heap_window(process: *mut core::ffi::c_void) -> Result<(), String> {
    let ok = unsafe {
        VirtualFreeEx(
            process,
            msys_hook::HEAP_WINDOW_BASE as *mut core::ffi::c_void,
            0,
            0x8000,
        )
    };
    if ok == 0 {
        Err(std::io::Error::last_os_error().to_string())
    } else {
        Ok(())
    }
}

#[cfg(windows)]
fn duplicate_self(target: *mut core::ffi::c_void) -> Result<u64, String> {
    let mut remote = std::ptr::null_mut();
    let ok = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            GetCurrentProcess(),
            target,
            &mut remote,
            0x40,
            0,
            0,
        )
    };
    if ok == 0 || remote.is_null() {
        Err(format!(
            "mxc layout launcher {}",
            std::io::Error::last_os_error()
        ))
    } else {
        Ok(remote as u64)
    }
}

#[cfg(windows)]
fn patch_export(
    process: *mut core::ffi::c_void,
    ntdll: *mut core::ffi::c_void,
    export: &[u8],
    code: &[u8],
) -> Result<StubPatch, String> {
    if code.len() > msys_hook::HOOK_CAVE_BYTES {
        return Err(format!("msys hook is {} bytes", code.len()));
    }
    let stub = unsafe { GetProcAddress(ntdll, export.as_ptr()) }.ok_or("msys export missing")?;
    let stub = stub as u64;
    let mut original = [0u8; 16];
    read_exact(process, stub, &mut original)?;
    if original[0..4] != [0x4C, 0x8B, 0xD1, 0xB8] {
        return Err(format!("msys stub {:02x?}", &original[..8]));
    }
    let cave = alloc_cave(process, stub).ok_or("msys hook alloc failed")?;
    write_remote(process, cave, code)?;
    let rel = i32::try_from((cave as u64).wrapping_sub(stub + 5) as i64)
        .map_err(|_| "msys hook cave is out of range".to_string())?;
    let mut jump = [0xE9, 0, 0, 0, 0];
    jump[1..].copy_from_slice(&rel.to_le_bytes());
    write_remote(process, stub as *mut core::ffi::c_void, &jump)?;
    unsafe { FlushInstructionCache(process, stub as *const core::ffi::c_void, jump.len()) };
    Ok(StubPatch {
        process: process as usize,
        stub,
        original,
        cave: cave as usize,
    })
}

#[cfg(windows)]
fn restore_patch(patch: &StubPatch) {
    let process = patch.process as *mut core::ffi::c_void;
    let _ = write_remote(
        process,
        patch.stub as *mut core::ffi::c_void,
        &patch.original,
    );
    unsafe {
        FlushInstructionCache(
            process,
            patch.stub as *const core::ffi::c_void,
            patch.original.len(),
        );
        VirtualFreeEx(process, patch.cave as *mut core::ffi::c_void, 0, 0x8000);
    }
}

#[cfg(windows)]
fn arm_create_hook(
    process: *mut core::ffi::c_void,
    data: u64,
    broker: u64,
    launcher: u64,
) -> Result<StubPatch, String> {
    let ntdll = module("ntdll.dll")?;
    let code = msys_hook::layout_create_shellcode(&msys_hook::CreateHookAddrs {
        create_syscall: syscall(process, ntdll, b"NtCreateUserProcess\0")?,
        duplicate_syscall: syscall(process, ntdll, b"NtDuplicateObject\0")?,
        resume_syscall: syscall(process, ntdll, b"NtResumeThread\0")?,
        scratch: data + DATA_SCRATCH,
        reserve: data + DATA_RESERVE,
        list: data + DATA_LIST,
        needle: data + DATA_NEEDLE,
        broker,
        launcher,
        dir_needle: data + DIR_NEEDLE,
    });
    patch_export(process, ntdll, b"NtCreateUserProcess\0", &code)
}

#[cfg(windows)]
fn arm_map_hook(process: *mut core::ffi::c_void, data: u64) -> Result<(), String> {
    let ntdll = module("ntdll.dll")?;
    let query = syscall(process, ntdll, b"NtQuerySection\0")?;
    let scratch = data + DATA_MAP;
    let code = msys_hook::layout_map_shellcode(&msys_hook::MapHookAddrs {
        map_syscall: syscall(process, ntdll, b"NtMapViewOfSection\0")?,
        query_syscall: query,
        scratch,
    });
    patch_export(process, ntdll, b"NtMapViewOfSection\0", &code)?;
    // The loader maps `msys-2.0.dll` through this entry on current
    // Windows. The classic map leaves the forked child at another base.
    if let Ok(number) = syscall(process, ntdll, b"NtMapViewOfSectionEx\0") {
        let code = msys_hook::layout_map_shellcode(&msys_hook::MapHookAddrs {
            map_syscall: number,
            query_syscall: query,
            scratch,
        });
        if let Err(err) = patch_export(process, ntdll, b"NtMapViewOfSectionEx\0", &code) {
            eprintln!("workpen: mxc map ex {err}");
        }
    }
    Ok(())
}

#[cfg(windows)]
fn serve_layout(
    root: usize,
    namespace: usize,
    watches: std::sync::Arc<std::sync::Mutex<Vec<LayoutWatch>>>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
) {
    loop {
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        let posted = {
            let list = watches.lock().unwrap_or_else(|err| err.into_inner());
            list.iter()
                .find_map(|watch| broker_is_posted(watch).then_some(watch.clone_watch()))
        };
        if let Some(watch) = posted {
            let _ = write_remote(
                watch.process as *mut core::ffi::c_void,
                watch.broker as *mut core::ffi::c_void,
                &msys_hook::BROKER_BUSY.to_le_bytes(),
            );
            if let Some(child) = prepare_posted_child(watch.process, watch.broker, namespace) {
                let mut list = watches.lock().unwrap_or_else(|err| err.into_inner());
                list.push(child);
            }
            let _ = write_remote(
                watch.process as *mut core::ffi::c_void,
                watch.broker as *mut core::ffi::c_void,
                &msys_hook::BROKER_DONE.to_le_bytes(),
            );
            continue;
        }
        if unsafe { WaitForSingleObject(root as *mut core::ffi::c_void, 20) } == 0 {
            break;
        }
    }
}

#[cfg(windows)]
fn broker_is_posted(watch: &LayoutWatch) -> bool {
    let mut state = [0u8; 4];
    read_exact(
        watch.process as *mut core::ffi::c_void,
        watch.broker,
        &mut state,
    )
    .is_ok()
        && u32::from_le_bytes(state) == msys_hook::BROKER_POSTED
}

#[cfg(windows)]
impl LayoutWatch {
    fn clone_watch(&self) -> Self {
        Self {
            process: self.process,
            broker: self.broker,
        }
    }
}

#[cfg(windows)]
fn terminate_posted_child(child: *mut core::ffi::c_void) {
    if unsafe { TerminateProcess(child, 1) } == 0 {
        eprintln!(
            "workpen: mxc child was not terminated {}",
            std::io::Error::last_os_error()
        );
    }
}

#[cfg(windows)]
fn prepare_posted_child(parent: usize, broker: u64, namespace: usize) -> Option<LayoutWatch> {
    let parent = parent as *mut core::ffi::c_void;
    let mut handles = [0u8; 16];
    if read_exact(parent, broker + msys_hook::BROKER_PROCESS, &mut handles).is_err() {
        return None;
    }
    let child = u64::from_le_bytes(handles[0..8].try_into().ok()?) as *mut core::ffi::c_void;
    let thread = u64::from_le_bytes(handles[8..16].try_into().ok()?) as *mut core::ffi::c_void;
    if child.is_null() || thread.is_null() {
        return None;
    }
    let child_path = image_path_of(child).unwrap_or_default();
    let _ = release_heap_window(child);
    // Place the executable before this process allocates pages. A later
    // allocation can occupy the parent's image base, and the remap then
    // fails with STATUS_CONFLICTING_ADDRESSES.
    align_fork_image(parent, child, thread);
    let msys = image_keeps_msys_hooks(&child_path);
    let hooked = if msys {
        install_hooks(child, namespace as isize)
    } else {
        install_native_object_hooks(child, thread, namespace as isize)
    };
    if let Err(err) = hooked {
        eprintln!("workpen: mxc child hooks {err}");
        terminate_posted_child(child);
        close_handle(thread);
        return None;
    }
    let data = match write_layout_page(child) {
        Ok(data) => data,
        Err(err) => {
            eprintln!("workpen: mxc child page {err}");
            terminate_posted_child(child);
            close_handle(thread);
            return None;
        }
    };
    plant_dir_needle(child, data, &child_path);
    if msys && child_path.to_ascii_lowercase().ends_with("bash.exe") {
        if let Some(base) = msys_base(parent) {
            let bytes = base.to_le_bytes();
            let _ = write_remote(
                child,
                (data + DATA_MAP + 0xF0) as *mut core::ffi::c_void,
                &bytes,
            );
        }
    }
    if msys {
        if let Err(err) = arm_map_hook(child, data) {
            eprintln!("workpen: mxc child map {err}");
        }
    }
    match duplicate_self(child) {
        Ok(launcher) => {
            if let Err(err) = arm_create_hook(child, data, data + DATA_BROKER, launcher) {
                eprintln!("workpen: mxc child create {err}");
            }
        }
        Err(err) => eprintln!("workpen: mxc child launcher {err}"),
    }
    if let Err(err) = finish_native_entry(child, thread) {
        eprintln!("workpen: mxc child entry {err}");
        terminate_posted_child(child);
        close_handle(thread);
        return None;
    }
    close_handle(thread);
    Some(LayoutWatch {
        process: child as usize,
        broker: data + DATA_BROKER,
    })
}

#[cfg(windows)]
fn align_fork_image(
    parent: *mut core::ffi::c_void,
    child: *mut core::ffi::c_void,
    thread: *mut core::ffi::c_void,
) {
    let parent_path = match image_path_of(parent) {
        Ok(path) => path,
        Err(err) => {
            eprintln!("workpen: mxc exe path {err}");
            return;
        }
    };
    let child_path = match image_path_of(child) {
        Ok(path) => path,
        Err(err) => {
            eprintln!("workpen: mxc exe path {err}");
            return;
        }
    };
    if !same_image(&parent_path, &child_path) {
        return;
    }
    let parent_base = match image_base_of(parent) {
        Ok(base) => base,
        Err(err) => {
            eprintln!("workpen: mxc exe base {err}");
            return;
        }
    };
    let child_base = match image_base_of(child) {
        Ok(base) => base,
        Err(err) => {
            eprintln!("workpen: mxc exe base {err}");
            return;
        }
    };
    if parent_base == 0 || child_base == 0 || parent_base == child_base {
        return;
    }
    let Some((size, dynamic)) = image_span_of(child, child_base) else {
        return;
    };
    if dynamic {
        return;
    }
    // Free the image-sized placeholder at the parent base. A smaller
    // reserve there is not that placeholder, and releasing it can be
    // the stack.
    release_image_hole(child, parent_base, size);
    match map_image_at(&child_path, child, parent_base) {
        Ok(()) => {
            match image_peb_slot(child) {
                Ok(slot) => {
                    if let Err(err) = write_remote(
                        child,
                        slot as *mut core::ffi::c_void,
                        &parent_base.to_le_bytes(),
                    ) {
                        eprintln!("workpen: mxc exe peb {err}");
                    }
                }
                Err(err) => eprintln!("workpen: mxc exe peb {err}"),
            }
            rebase_entry(thread, child_base, size, parent_base);
        }
        Err(err) => eprintln!("workpen: mxc exe map {err}"),
    }
}

#[cfg(windows)]
struct MemRegion {
    base: u64,
    alloc: u64,
    size: u64,
    state: u32,
    kind: u32,
}

#[cfg(windows)]
fn mem_region(process: *mut core::ffi::c_void, addr: u64) -> Option<MemRegion> {
    let mut info = [0u8; 48];
    let queried = unsafe {
        VirtualQueryEx(
            process,
            addr as *const core::ffi::c_void,
            info.as_mut_ptr().cast(),
            info.len(),
        )
    };
    if queried < 44 {
        return None;
    }
    Some(MemRegion {
        base: u64::from_le_bytes(info[0..8].try_into().ok()?),
        alloc: u64::from_le_bytes(info[8..16].try_into().ok()?),
        size: u64::from_le_bytes(info[24..32].try_into().ok()?),
        state: u32::from_le_bytes(info[32..36].try_into().ok()?),
        kind: u32::from_le_bytes(info[40..44].try_into().ok()?),
    })
}

/// Bytes that share `alloc` as their allocation base, starting at `alloc`.
#[cfg(windows)]
fn allocation_bytes(process: *mut core::ffi::c_void, alloc: u64) -> Option<u64> {
    let mut addr = alloc;
    let mut total = 0u64;
    for _ in 0..64 {
        let region = mem_region(process, addr)?;
        if region.alloc != alloc || region.size == 0 {
            break;
        }
        total = total.saturating_add(region.size);
        let next = region.base.saturating_add(region.size);
        if next <= addr {
            break;
        }
        addr = next;
    }
    if total == 0 { None } else { Some(total) }
}

/// Release a private `MEM_RESERVE` that starts at `base` and is about
/// `size` bytes. That is the create-time image placeholder. A smaller
/// or larger reserve is left alone. The stack is one of those.
#[cfg(windows)]
fn release_image_hole(process: *mut core::ffi::c_void, base: u64, size: u64) {
    const MEM_RESERVE: u32 = 0x2000;
    const MEM_FREE: u32 = 0x10000;
    const MEM_PRIVATE: u32 = 0x20000;
    const MEM_RELEASE: u32 = 0x8000;
    let end = base.saturating_add(size);
    let mut addr = base;
    for _ in 0..64 {
        if addr >= end {
            break;
        }
        let Some(region) = mem_region(process, addr) else {
            break;
        };
        if region.size == 0 {
            break;
        }
        let next = region.base.saturating_add(region.size);
        if region.state == MEM_FREE {
            if next <= addr {
                break;
            }
            addr = next;
            continue;
        }
        if region.state == MEM_RESERVE && region.kind == MEM_PRIVATE && region.alloc == base {
            if let Some(alloc_size) = allocation_bytes(process, region.alloc) {
                let slack = 0x10000u64;
                let image_sized = alloc_size.saturating_add(slack) >= size
                    && alloc_size <= size.saturating_add(slack);
                if image_sized {
                    let freed = unsafe {
                        VirtualFreeEx(
                            process,
                            region.alloc as *mut core::ffi::c_void,
                            0,
                            MEM_RELEASE,
                        )
                    };
                    if freed != 0 {
                        continue;
                    }
                }
            }
        }
        if next <= addr {
            break;
        }
        addr = next;
    }
}

#[cfg(windows)]
fn same_image(left: &str, right: &str) -> bool {
    fn norm(path: &str) -> String {
        path.trim_start_matches(r"\??\")
            .replace('/', "\\")
            .to_ascii_lowercase()
    }
    norm(left) == norm(right)
}

#[cfg(windows)]
fn image_peb_slot(process: *mut core::ffi::c_void) -> Result<u64, String> {
    Ok(process_peb(process)? + 0x10)
}

#[cfg(windows)]
fn process_peb(process: *mut core::ffi::c_void) -> Result<u64, String> {
    let mut info = [0u8; 48];
    let mut len = 0u32;
    let status = unsafe {
        NtQueryInformationProcess(process, 0, info.as_mut_ptr(), info.len() as u32, &mut len)
    };
    if status < 0 {
        return Err(format!("peb status=0x{status:08X}"));
    }
    Ok(u64::from_le_bytes(info[8..16].try_into().unwrap()))
}

#[cfg(windows)]
fn image_base_of(process: *mut core::ffi::c_void) -> Result<u64, String> {
    let mut base = [0u8; 8];
    read_exact(process, image_peb_slot(process)?, &mut base)?;
    Ok(u64::from_le_bytes(base))
}

#[cfg(windows)]
fn image_path_of(process: *mut core::ffi::c_void) -> Result<String, String> {
    let peb = process_peb(process)?;
    let mut params = [0u8; 8];
    read_exact(process, peb + 0x20, &mut params)?;
    let params = u64::from_le_bytes(params);
    let mut name = [0u8; 16];
    read_exact(process, params + 0x60, &mut name)?;
    let len = u16::from_le_bytes(name[0..2].try_into().unwrap()) as usize;
    let buffer = u64::from_le_bytes(name[8..16].try_into().unwrap());
    if len == 0 || len > 1024 || buffer == 0 {
        return Err("image path is empty".into());
    }
    let mut raw = vec![0u8; len];
    read_exact(process, buffer, &mut raw)?;
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    Ok(String::from_utf16_lossy(&units))
}

#[cfg(windows)]
fn image_span_of(process: *mut core::ffi::c_void, base: u64) -> Option<(u64, bool)> {
    let mut dos = [0u8; 0x40];
    read_exact(process, base, &mut dos).ok()?;
    if dos[0..2] != *b"MZ" {
        return None;
    }
    let e_lfanew = u32::from_le_bytes(dos[0x3C..0x40].try_into().ok()?) as u64;
    let mut opt = [0u8; 0x80];
    read_exact(process, base + e_lfanew + 24, &mut opt).ok()?;
    if u16::from_le_bytes(opt[0..2].try_into().ok()?) != 0x20B {
        return None;
    }
    let size = u32::from_le_bytes(opt[56..60].try_into().ok()?) as u64;
    let characteristics = u16::from_le_bytes(opt[70..72].try_into().ok()?);
    Some((size, characteristics & 0x40 != 0))
}

#[cfg(windows)]
fn map_image_at(path: &str, child: *mut core::ffi::c_void, base: u64) -> Result<(), String> {
    let nt = if let Some(rest) = path.strip_prefix(r"\??\") {
        format!(r"\??\{rest}")
    } else if path.starts_with('\\') {
        path.to_string()
    } else {
        format!(r"\??\{path}")
    };
    let mut units: Vec<u16> = nt.encode_utf16().collect();
    let unicode = UnicodeName {
        length: (units.len() * 2) as u16,
        maximum: (units.len() * 2) as u16,
        buffer: units.as_mut_ptr(),
    };
    let attributes = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        _pad: 0,
        root: 0,
        object_name: &unicode,
        attributes: 0x40,
        security_descriptor: std::ptr::null_mut(),
        security_quality: std::ptr::null_mut(),
    };
    let mut io = [0u8; 16];
    let mut file = 0isize;
    let opened = unsafe {
        NtOpenFile(
            &mut file,
            0x0010_00A1,
            &attributes,
            io.as_mut_ptr(),
            5,
            0x60,
        )
    };
    if opened < 0 || file == 0 {
        return Err(format!("open {nt} status=0x{opened:08X}"));
    }
    let mut section = 0isize;
    let created = unsafe {
        NtCreateSection(
            &mut section,
            0xD,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0x02,
            0x0100_0000,
            file,
        )
    };
    unsafe { NtClose(file) };
    if created < 0 || section == 0 {
        return Err(format!("section status=0x{created:08X}"));
    }
    let mut landed = base as *mut core::ffi::c_void;
    let mut view = 0usize;
    let mapped = unsafe {
        NtMapViewOfSection(
            section,
            child,
            &mut landed,
            0,
            0,
            std::ptr::null_mut(),
            &mut view,
            1,
            0,
            0x02,
        )
    };
    unsafe { NtClose(section) };
    if landed as u64 != base {
        if !landed.is_null() {
            unsafe { NtUnmapViewOfSection(child, landed) };
        }
        return Err(format!("landed {:#x} status=0x{mapped:08X}", landed as u64));
    }
    if mapped < 0 {
        unsafe { NtUnmapViewOfSection(child, landed) };
        let mut info = [0u8; 48];
        let queried = unsafe {
            VirtualQueryEx(
                child,
                base as *const core::ffi::c_void,
                info.as_mut_ptr().cast(),
                info.len(),
            )
        };
        let (state, kind, region) = if queried >= 44 {
            (
                u32::from_le_bytes(info[32..36].try_into().unwrap()),
                u32::from_le_bytes(info[40..44].try_into().unwrap()),
                u64::from_le_bytes(info[24..32].try_into().unwrap()),
            )
        } else {
            (0, 0, 0)
        };
        return Err(format!(
            "map status=0x{mapped:08X} state={state:#x} type={kind:#x} region={region:#x}"
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn rebase_entry(thread: *mut core::ffi::c_void, old: u64, size: u64, new: u64) {
    #[repr(C, align(16))]
    struct ThreadCtx {
        raw: [u8; 0x500],
    }
    let mut ctx = ThreadCtx { raw: [0; 0x500] };
    ctx.raw[0x30..0x34].copy_from_slice(&0x0010_0003u32.to_le_bytes());
    if unsafe { GetThreadContext(thread, ctx.raw.as_mut_ptr().cast()) } == 0 {
        eprintln!(
            "workpen: mxc exe context {}",
            std::io::Error::last_os_error()
        );
        return;
    }
    for offset in [0x80usize, 0x88, 0xF8] {
        let value = u64::from_le_bytes(ctx.raw[offset..offset + 8].try_into().unwrap());
        if value >= old && value < old.saturating_add(size) {
            let shifted = new + (value - old);
            ctx.raw[offset..offset + 8].copy_from_slice(&shifted.to_le_bytes());
        }
    }
    if unsafe { SetThreadContext(thread, ctx.raw.as_ptr().cast()) } == 0 {
        eprintln!(
            "workpen: mxc exe context {}",
            std::io::Error::last_os_error()
        );
    }
}

#[cfg(windows)]
const CREATE_SUSPENDED: u32 = 4;
const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;
#[cfg(windows)]
const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
#[cfg(windows)]
const HIGH_ENTROPY_ASLR_ALWAYS_OFF: u64 = 2 << 20;
const FORCE_RELOCATE_IMAGES_ALWAYS_OFF: u64 = 2 << 8;

#[cfg(windows)]
fn close_handle(handle: *mut core::ffi::c_void) {
    if !handle.is_null() {
        unsafe { CloseHandle(handle) };
    }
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
fn path_is_msys_image(path: &str) -> bool {
    path.to_ascii_lowercase().contains(r"\usr\bin\")
}

#[cfg(windows)]
fn dll_beside(path: &std::path::Path) -> bool {
    path.parent()
        .is_some_and(|dir| dir.join("msys-2.0.dll").is_file())
}

#[cfg(windows)]
fn image_keeps_msys_hooks(path: &str) -> bool {
    path_is_msys_image(path) || dll_beside(std::path::Path::new(path))
}

/// Children of a dll-beside image that is not under `\usr\bin\` match
/// that directory. `\usr\bin\` already has its own needle.
#[cfg(windows)]
fn plant_dir_needle(process: *mut core::ffi::c_void, page: u64, image: &str) {
    if path_is_msys_image(image) || !dll_beside(std::path::Path::new(image)) {
        return;
    }
    let Some(dir) = std::path::Path::new(image).parent() else {
        return;
    };
    let mut text = dir.to_string_lossy().replace('/', "\\");
    if !text.ends_with('\\') {
        text.push('\\');
    }
    let units: Vec<u16> = text.encode_utf16().collect();
    if units.is_empty() || units.len() > 200 {
        return;
    }
    let mut bytes = Vec::with_capacity(4 + units.len() * 2);
    bytes.extend_from_slice(&(units.len() as u32).to_le_bytes());
    for unit in units {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let at = (page + DIR_NEEDLE - 4) as *mut core::ffi::c_void;
    let _ = write_remote(process, at, &bytes);
}

/// Object hooks for `cargo.exe` and `rustc.exe`.
///
/// `CreatePipe` reaches `ntdll`. `CreateSemaphoreA` and `CreateMutexA`
/// do not, so those Win32 exports are replaced after `kernelbase.dll`
/// is mapped. A mutex name that contains `\` stays on the original
/// function. `NtCreateFile` and `NtOpenFile` deny a new `.env` leaf
/// and then run the original syscall. The MSYS file, map, and cygheap
/// hooks stay on `\usr\bin\`.
#[cfg(windows)]
fn install_native_object_hooks(
    process: *mut core::ffi::c_void,
    thread: *mut core::ffi::c_void,
    namespace: isize,
) -> Result<(), String> {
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
            "mxc native namespace duplicate {}",
            std::io::Error::last_os_error()
        ));
    }
    let root = remote as u64;
    let sd = write_sd(process)?;
    let ntdll = module("ntdll.dll")?;
    let ksec_name: Vec<u16> = r"\Device\KsecDD".encode_utf16().collect();
    let mut devices: Vec<(u64, u64, &[u16])> = Vec::new();
    if let (Some(duplicate), Some(handle)) =
        (duplicate_handle_addr(), inherited_handle("WORKPEN_KSEC"))
    {
        devices.push((duplicate, handle, ksec_name.as_slice()));
    }
    for export in [b"NtCreateFile\0".as_slice(), b"NtOpenFile\0".as_slice()] {
        let number = syscall(process, ntdll, export)?;
        let code = nul_hook::dotenv_syscall_hook(number, &devices);
        install_code(process, ntdll, export, &code)?;
    }
    let pipe = b"NtCreateNamedPipeFile\0";
    let pipe_syscall = syscall(process, ntdll, pipe)?;
    // Name retarget is the MSYS signal pipe. `CreatePipe` only needs
    // this descriptor. The larger pipe rewrite is not required here.
    let pipe_code = msys_hook::sd_replace_shellcode(sd, pipe_syscall);
    install_code(process, ntdll, pipe, &pipe_code)?;
    for export in [
        b"NtCreateSemaphore\0".as_slice(),
        b"NtOpenSemaphore\0".as_slice(),
    ] {
        if let Ok(number) = syscall(process, ntdll, export) {
            let code = msys_hook::directory_retarget_shellcode(root, sd, number);
            install_code(process, ntdll, export, &code)?;
        }
    }
    if let Ok(number) = syscall(process, ntdll, b"NtCreateSemaphoreEx\0") {
        let _ = number;
        let code = [0xB8u8, 0x02, 0x00, 0x00, 0xC0, 0xC3];
        install_code(process, ntdll, b"NtCreateSemaphoreEx\0", &code)?;
    }
    match install_kernelbase_semaphore_stubs(process, thread, root, sd) {
        Err(err) if err == "entry spin deadline before user32" => return Err(err),
        Err(err) => eprintln!("workpen: mxc kernelbase semaphore {err}"),
        Ok(()) => {}
    }
    Ok(())
}

#[cfg(windows)]
fn export_rva(module_name: &str, export: &[u8]) -> Option<u64> {
    let local = module(module_name).ok()?;
    let proc = unsafe { GetProcAddress(local, export.as_ptr()) }?;
    Some((proc as *const () as usize as u64).wrapping_sub(local as u64))
}

#[cfg(windows)]
fn remote_module_base(process: *mut core::ffi::c_void, file_name: &str) -> Option<u64> {
    let peb = process_peb(process).ok()?;
    let mut ldr = [0u8; 8];
    read_exact(process, peb + 0x18, &mut ldr).ok()?;
    let ldr = u64::from_le_bytes(ldr);
    if ldr == 0 {
        return None;
    }
    let head = ldr + 0x10;
    let mut link = [0u8; 8];
    read_exact(process, head, &mut link).ok()?;
    let mut entry = u64::from_le_bytes(link);
    for _ in 0..96 {
        if entry == 0 || entry == head {
            break;
        }
        let mut base = [0u8; 8];
        if read_exact(process, entry + 0x30, &mut base).is_err() {
            break;
        }
        let mut name = [0u8; 16];
        if read_exact(process, entry + 0x58, &mut name).is_ok() {
            let len = u16::from_le_bytes([name[0], name[1]]) as usize;
            let buffer = u64::from_le_bytes(name[8..16].try_into().ok()?);
            if (2..520).contains(&len) && len % 2 == 0 && buffer != 0 {
                let mut raw = vec![0u8; len];
                if read_exact(process, buffer, &mut raw).is_ok() {
                    let units: Vec<u16> = raw
                        .chunks_exact(2)
                        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                        .collect();
                    if String::from_utf16_lossy(&units).eq_ignore_ascii_case(file_name) {
                        return Some(u64::from_le_bytes(base));
                    }
                }
            }
        }
        let mut next = [0u8; 8];
        read_exact(process, entry, &mut next).ok()?;
        let next = u64::from_le_bytes(next);
        if next == entry {
            break;
        }
        entry = next;
    }
    None
}

/// `jmp qword ptr [rip+disp32]`. kernel32's `CreateMutexA` is that thunk.
/// The full `kernelbase` body is not, and it may be on the stack while
/// the loader is still inside `DllMain`.
#[cfg(windows)]
fn indirect_jmp_target(process: *mut core::ffi::c_void, addr: u64) -> Option<u64> {
    let mut bytes = [0u8; 6];
    read_exact(process, addr, &mut bytes).ok()?;
    if bytes[0] != 0xFF || bytes[1] != 0x25 {
        return None;
    }
    let disp = i32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]) as i64;
    let slot = (addr as i64).wrapping_add(6).wrapping_add(disp) as u64;
    let mut target = [0u8; 8];
    read_exact(process, slot, &mut target).ok()?;
    let target = u64::from_le_bytes(target);
    (target != 0).then_some(target)
}

#[cfg(windows)]
fn patch_semaphore_exports(process: *mut core::ffi::c_void) -> Result<(), String> {
    let ntdll = module("ntdll.dll")?;
    let nt_sem = unsafe { GetProcAddress(ntdll, b"NtCreateSemaphore\0".as_ptr()) }
        .ok_or("NtCreateSemaphore missing")?;
    let nt_mut = unsafe { GetProcAddress(ntdll, b"NtCreateMutant\0".as_ptr()) }
        .ok_or("NtCreateMutant missing")?;
    let nt_open = unsafe { GetProcAddress(ntdll, b"NtOpenSemaphore\0".as_ptr()) }
        .ok_or("NtOpenSemaphore missing")?;
    let rtl = unsafe { GetProcAddress(ntdll, b"RtlNtStatusToDosError\0".as_ptr()) }
        .ok_or("RtlNtStatusToDosError missing")?;
    let nt_sem = nt_sem as *const () as usize as u64;
    let nt_mut = nt_mut as *const () as usize as u64;
    let nt_open = nt_open as *const () as usize as u64;
    let rtl = rtl as *const () as usize as u64;
    let mut patched_sem = false;
    let mut patched_mutex = false;
    let mut patched_open = false;
    for (module_name, export, wide, kind) in [
        (
            "kernelbase.dll",
            b"CreateSemaphoreA\0".as_slice(),
            false,
            "create",
        ),
        (
            "kernelbase.dll",
            b"CreateSemaphoreW\0".as_slice(),
            true,
            "create",
        ),
        (
            "kernel32.dll",
            b"CreateSemaphoreA\0".as_slice(),
            false,
            "create",
        ),
        (
            "kernel32.dll",
            b"CreateSemaphoreW\0".as_slice(),
            true,
            "create",
        ),
        ("kernel32.dll", b"CreateMutexA\0".as_slice(), false, "mutex"),
        ("kernel32.dll", b"CreateMutexW\0".as_slice(), true, "mutex"),
        (
            "kernelbase.dll",
            b"OpenSemaphoreA\0".as_slice(),
            false,
            "open",
        ),
        (
            "kernelbase.dll",
            b"OpenSemaphoreW\0".as_slice(),
            true,
            "open",
        ),
        (
            "kernel32.dll",
            b"OpenSemaphoreA\0".as_slice(),
            false,
            "open",
        ),
        ("kernel32.dll", b"OpenSemaphoreW\0".as_slice(), true, "open"),
    ] {
        let Some(base) = remote_module_base(process, module_name) else {
            continue;
        };
        let Some(rva) = export_rva(module_name, export) else {
            continue;
        };
        let at = base.wrapping_add(rva);
        let code = match kind {
            "mutex" => {
                let Some(target) = indirect_jmp_target(process, at) else {
                    continue;
                };
                msys_hook::create_mutex_win32_shellcode(nt_mut, rtl, wide, target)
            }
            "open" => msys_hook::open_semaphore_win32_shellcode(nt_open, rtl, wide),
            _ => msys_hook::create_semaphore_win32_shellcode(nt_sem, rtl, wide),
        };
        install_code_at(process, at, &code)?;
        if wide {
            continue;
        }
        match kind {
            "mutex" => patched_mutex = true,
            "open" => patched_open = true,
            _ => patched_sem = true,
        }
    }
    if patched_sem && patched_mutex && patched_open {
        Ok(())
    } else {
        Err(format!(
            "semaphore patched={patched_sem} open patched={patched_open} mutex patched={patched_mutex}"
        ))
    }
}

#[cfg(windows)]
fn exe_entry(process: *mut core::ffi::c_void) -> Result<u64, String> {
    let base = image_base_of(process)?;
    let mut dos = [0u8; 0x40];
    read_exact(process, base, &mut dos)?;
    if dos[0..2] != *b"MZ" {
        return Err("entry image is not MZ".into());
    }
    let pe = u32::from_le_bytes([dos[0x3C], dos[0x3D], dos[0x3E], dos[0x3F]]) as u64;
    let mut rva = [0u8; 4];
    read_exact(process, base + pe + 40, &mut rva)?;
    let rva = u32::from_le_bytes(rva) as u64;
    if rva == 0 {
        return Err("entry point is zero".into());
    }
    Ok(base + rva)
}

#[cfg(windows)]
fn thread_rip(thread: *mut core::ffi::c_void) -> Result<u64, String> {
    #[repr(C, align(16))]
    struct ThreadCtx {
        raw: [u8; 0x500],
    }
    let mut ctx = ThreadCtx { raw: [0; 0x500] };
    ctx.raw[0x30..0x34].copy_from_slice(&0x0010_0003u32.to_le_bytes());
    if unsafe { GetThreadContext(thread, ctx.raw.as_mut_ptr().cast()) } == 0 {
        return Err(format!(
            "kernelbase context {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(u64::from_le_bytes([
        ctx.raw[0xF8],
        ctx.raw[0xF9],
        ctx.raw[0xFA],
        ctx.raw[0xFB],
        ctx.raw[0xFC],
        ctx.raw[0xFD],
        ctx.raw[0xFE],
        ctx.raw[0xFF],
    ]))
}

#[cfg(windows)]
fn set_thread_rip(thread: *mut core::ffi::c_void, rip: u64) -> Result<(), String> {
    #[repr(C, align(16))]
    struct ThreadCtx {
        raw: [u8; 0x500],
    }
    let mut ctx = ThreadCtx { raw: [0; 0x500] };
    ctx.raw[0x30..0x34].copy_from_slice(&0x0010_0003u32.to_le_bytes());
    if unsafe { GetThreadContext(thread, ctx.raw.as_mut_ptr().cast()) } == 0 {
        return Err(format!(
            "kernelbase context {}",
            std::io::Error::last_os_error()
        ));
    }
    ctx.raw[0xF8..0x100].copy_from_slice(&rip.to_le_bytes());
    if unsafe { SetThreadContext(thread, ctx.raw.as_ptr().cast()) } == 0 {
        return Err(format!(
            "kernelbase context {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Move a bare mutex name into the package directory.
#[cfg(windows)]
fn install_mutant_retarget(
    process: *mut core::ffi::c_void,
    root: u64,
    sd: u64,
) -> Result<(), String> {
    let ntdll = module("ntdll.dll")?;
    let mut create_hooked = false;
    for export in [b"NtCreateMutant\0".as_slice(), b"NtOpenMutant\0".as_slice()] {
        if let Ok(number) = syscall(process, ntdll, export) {
            let code = msys_hook::directory_retarget_shellcode(root, sd, number);
            install_code(process, ntdll, export, &code)?;
            if export == b"NtCreateMutant\0".as_slice() {
                create_hooked = true;
            }
        }
    }
    if create_hooked {
        Ok(())
    } else {
        Err("NtCreateMutant was not retargeted".into())
    }
}

/// Initial `Rip` is `RtlUserThreadStart`. `kernelbase.dll` can be linked
/// while `Rip` is still in ntdll. `user32.dll` is patched only after the
/// entry spin, or skipped when that spin has no `user32`.
#[cfg(windows)]
fn install_kernelbase_semaphore_stubs(
    process: *mut core::ffi::c_void,
    thread: *mut core::ffi::c_void,
    root: u64,
    sd: u64,
) -> Result<(), String> {
    let base = image_base_of(process)?;
    let mut dos = [0u8; 0x40];
    read_exact(process, base, &mut dos)?;
    if dos[0..2] != *b"MZ" {
        return Err("entry image is not MZ".into());
    }
    let pe = u32::from_le_bytes(dos[0x3C..0x40].try_into().unwrap()) as u64;
    let mut magic = [0u8; 2];
    read_exact(process, base + pe + 24, &mut magic)?;
    if u16::from_le_bytes(magic) != 0x20B {
        return Ok(());
    }
    let entry = exe_entry(process)?;
    let mut original = [0u8; 2];
    read_exact(process, entry, &mut original)?;
    let initial = thread_rip(thread)?;
    let mut planted = false;
    if initial == entry || initial == entry + 1 {
        if unsafe { ResumeThread(thread) } == u32::MAX {
            eprintln!(
                "workpen: resume for kernelbase {}",
                std::io::Error::last_os_error()
            );
            return Ok(());
        }
    } else {
        write_remote(process, entry as *mut core::ffi::c_void, &[0xEB, 0xFE])?;
        planted = true;
        if unsafe { ResumeThread(thread) } == u32::MAX {
            let _ = write_remote(process, entry as *mut core::ffi::c_void, &original);
            unsafe {
                FlushInstructionCache(process, entry as *const core::ffi::c_void, original.len());
            }
            eprintln!(
                "workpen: resume for kernelbase {}",
                std::io::Error::last_os_error()
            );
            return Ok(());
        }
    }
    loop {
        if remote_module_base(process, "kernelbase.dll").is_some() {
            break;
        }
        if unsafe { WaitForSingleObject(process, 0) } == 0 {
            return Ok(());
        }
        std::thread::yield_now();
    }
    while unsafe { SuspendThread(thread) } == u32::MAX {
        if unsafe { WaitForSingleObject(process, 0) } == 0 {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let mut remembered = String::new();
    if let Err(err) = install_mutant_retarget(process, root, sd) {
        remembered = err;
    }
    if let Err(err) = patch_semaphore_exports(process) {
        if remembered.is_empty() {
            remembered = err;
        }
    }
    let rip = thread_rip(thread).unwrap_or(0);
    let at_entry = rip == entry || rip == entry + 1;
    if at_entry {
        if remote_module_base(process, "user32.dll").is_some() {
            patch_clipboard_export(process, "user32.dll", b"OpenClipboard\0");
        }
        if remote_module_base(process, "win32u.dll").is_some() {
            patch_clipboard_export(process, "win32u.dll", b"NtUserOpenClipboard\0");
        }
        if planted {
            let _ = set_thread_rip(thread, entry);
            write_remote(process, entry as *mut core::ffi::c_void, &original)?;
            unsafe {
                FlushInstructionCache(process, entry as *const core::ffi::c_void, original.len());
            }
        } else if rip == entry + 1 {
            let _ = set_thread_rip(thread, entry);
        }
    } else if planted {
        save_entry_bytes(process, original);
    }
    if !remembered.is_empty() {
        eprintln!("workpen: mxc kernelbase semaphore {remembered}");
    }
    Ok(())
}

#[cfg(windows)]
fn saved_entry_slots() -> &'static std::sync::Mutex<Vec<(usize, [u8; 2])>> {
    static SLOTS: std::sync::OnceLock<std::sync::Mutex<Vec<(usize, [u8; 2])>>> =
        std::sync::OnceLock::new();
    SLOTS.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

#[cfg(windows)]
fn save_entry_bytes(process: *mut core::ffi::c_void, bytes: [u8; 2]) {
    let mut slots = saved_entry_slots()
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    slots.retain(|(proc, _)| *proc != process as usize);
    slots.push((process as usize, bytes));
}

#[cfg(windows)]
fn take_entry_bytes(process: *mut core::ffi::c_void) -> Option<[u8; 2]> {
    let mut slots = saved_entry_slots()
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    let id = process as usize;
    let at = slots.iter().position(|(proc, _)| *proc == id)?;
    Some(slots.swap_remove(at).1)
}

/// The create hook is already installed. Reach the entry spin, patch
/// `OpenClipboard`, and leave the thread suspended.
#[cfg(windows)]
fn finish_native_entry(
    process: *mut core::ffi::c_void,
    thread: *mut core::ffi::c_void,
) -> Result<(), String> {
    let entry = exe_entry(process)?;
    let mut spinning = [0u8; 2];
    read_exact(process, entry, &mut spinning)?;
    if spinning != [0xEB, 0xFE] {
        return Ok(());
    }
    let Some(original) = take_entry_bytes(process) else {
        return Err("entry spin deadline before user32".into());
    };
    let owned = duplicate_self_handle(process)?;
    let owned_thread = match duplicate_self_handle(thread) {
        Ok(handle) => handle,
        Err(err) => {
            close_handle(owned);
            return Err(err);
        }
    };
    let owned = owned as usize;
    let owned_thread = owned_thread as usize;
    std::thread::spawn(move || {
        clipboard_entry_waiter(
            owned as *mut core::ffi::c_void,
            owned_thread as *mut core::ffi::c_void,
            entry,
            original,
        );
    });
    Ok(())
}

#[cfg(windows)]
fn duplicate_self_handle(source: *mut core::ffi::c_void) -> Result<*mut core::ffi::c_void, String> {
    let mut owned = std::ptr::null_mut();
    let ok = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            source,
            GetCurrentProcess(),
            &mut owned,
            0,
            0,
            2,
        )
    };
    if ok == 0 || owned.is_null() {
        Err(format!(
            "clipboard waiter {}",
            std::io::Error::last_os_error()
        ))
    } else {
        Ok(owned)
    }
}

#[cfg(windows)]
fn clipboard_entry_waiter(
    process: *mut core::ffi::c_void,
    thread: *mut core::ffi::c_void,
    entry: u64,
    original: [u8; 2],
) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let mut initial_rip = None;
    loop {
        if unsafe { WaitForSingleObject(process, 0) } == 0 {
            break;
        }
        if unsafe { SuspendThread(thread) } == u32::MAX {
            std::thread::sleep(std::time::Duration::from_millis(1));
            continue;
        }
        let rip = thread_rip(thread).unwrap_or(0);
        if initial_rip.is_none() {
            initial_rip = Some(rip);
        }
        let at_entry = rip == entry || rip == entry + 1;
        let moved = initial_rip != Some(rip);
        if at_entry || (std::time::Instant::now() >= deadline && moved) {
            let user32_linked = remote_module_base(process, "user32.dll").is_some();
            let win32u_linked = remote_module_base(process, "win32u.dll").is_some();
            if !at_entry && !user32_linked && image_imports_user32(process) {
                eprintln!("workpen: clipboard hook skipped: entry spin deadline before user32");
                unsafe { TerminateProcess(process, 1) };
                break;
            }
            if user32_linked {
                patch_clipboard_export(process, "user32.dll", b"OpenClipboard\0");
            }
            if win32u_linked {
                patch_clipboard_export(process, "win32u.dll", b"NtUserOpenClipboard\0");
            }
            if at_entry {
                let _ = set_thread_rip(thread, entry);
            }
            let _ = write_remote(process, entry as *mut core::ffi::c_void, &original);
            unsafe {
                FlushInstructionCache(process, entry as *const core::ffi::c_void, original.len());
            }
            unsafe { ResumeThread(thread) };
            break;
        }
        unsafe { ResumeThread(thread) };
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    close_handle(thread);
    close_handle(process);
}

#[cfg(windows)]
fn image_imports_user32(process: *mut core::ffi::c_void) -> bool {
    let Ok(base) = image_base_of(process) else {
        return false;
    };
    let mut dos = [0u8; 0x40];
    if read_exact(process, base, &mut dos).is_err() || dos[0..2] != *b"MZ" {
        return false;
    }
    let pe = u32::from_le_bytes(dos[0x3C..0x40].try_into().unwrap()) as u64;
    let mut dir = [0u8; 8];
    if read_exact(process, base + pe + 24 + 120, &mut dir).is_err() {
        return false;
    }
    let rva = u32::from_le_bytes(dir[0..4].try_into().unwrap()) as u64;
    if rva == 0 {
        return false;
    }
    let mut at = base + rva;
    for _ in 0..64 {
        let mut desc = [0u8; 20];
        if read_exact(process, at, &mut desc).is_err() {
            return false;
        }
        let name_rva = u32::from_le_bytes(desc[12..16].try_into().unwrap()) as u64;
        if name_rva == 0 {
            return false;
        }
        let mut name = [0u8; 32];
        if read_exact(process, base + name_rva, &mut name).is_ok() {
            let end = name
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(name.len());
            if name[..end].eq_ignore_ascii_case(b"user32.dll") {
                return true;
            }
        }
        at += 20;
    }
    false
}

#[cfg(windows)]
fn patch_clipboard_export(process: *mut core::ffi::c_void, module_name: &str, export: &[u8]) {
    let Some(base) = remote_module_base(process, module_name) else {
        return;
    };
    if module(module_name).is_err() {
        let wide_name = wide(module_name);
        if unsafe { LoadLibraryW(wide_name.as_ptr()) }.is_null() {
            eprintln!("workpen: clipboard export missing");
            return;
        }
    }
    let Some(rva) = export_rva(module_name, export) else {
        eprintln!("workpen: clipboard export missing");
        return;
    };
    let remote = base.wrapping_add(rva);
    let mut head = [0u8; 1];
    if read_exact(process, remote, &mut head).is_err() || head[0] == 0xE9 {
        return;
    }
    let Some(cave) = alloc_cave(process, remote) else {
        eprintln!("workpen: clipboard cave alloc failed");
        return;
    };
    let code = [
        0xB8, 0x05, 0x00, 0x00, 0x00, 0x65, 0x89, 0x04, 0x25, 0x68, 0x00, 0x00, 0x00, 0x31, 0xC0,
        0xC3,
    ];
    if write_remote(process, cave, &code).is_err() {
        eprintln!("workpen: clipboard stub write failed");
        return;
    }
    let rel = (cave as u64).wrapping_sub(remote.wrapping_add(5));
    let Ok(rel) = i32::try_from(rel as i64) else {
        eprintln!("workpen: clipboard cave is out of rel32 range");
        return;
    };
    let mut patch = vec![0xE9];
    patch.extend_from_slice(&rel.to_le_bytes());
    if write_remote(process, remote as *mut core::ffi::c_void, &patch).is_err() {
        eprintln!("workpen: clipboard export write failed");
        return;
    }
    unsafe {
        FlushInstructionCache(process, remote as *const core::ffi::c_void, patch.len());
    }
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
    // The caller's descriptor cannot create the signal pipe inside the
    // container (Win32 error 5). This descriptor grants the package.
    let pipe_code = msys_hook::pipe_local_shellcode(&prefix, sd, pipe_syscall);
    install_code(process, ntdll, pipe, &pipe_code)?;
    for export in [b"NtCreateFile\0".as_slice(), b"NtOpenFile\0".as_slice()] {
        let number = syscall(process, ntdll, export)?;
        let pipe = msys_hook::pipe_open_shellcode(&prefix, number);
        // The helper is not the image that opens the file.
        let code = nul_hook::deny_env_then(&pipe);
        install_code(process, ntdll, export, &code)?;
    }
    // A null DACL does not grant the package SID. The forked image
    // then fails `CreateFileMapping shared.5` with Win32 error 5.
    let section = b"NtCreateSection\0";
    let section_syscall = syscall(process, ntdll, section)?;
    let section_code = msys_hook::section_sd_shellcode(sd, section_syscall);
    install_code(process, ntdll, section, &section_code)?;
    if let Ok(number) = syscall(process, ntdll, b"NtCreateSectionEx\0") {
        let code = msys_hook::section_sd_shellcode(sd, number);
        install_code(process, ntdll, b"NtCreateSectionEx\0", &code)?;
    }
    let mutant = b"NtCreateMutant\0";
    let mutant_syscall = syscall(process, ntdll, mutant)?;
    let mutant_code = msys_hook::sd_replace_shellcode(sd, mutant_syscall);
    install_code(process, ntdll, mutant, &mutant_code)?;
    // `winpid.<id>` is a symlink with an Everyone descriptor. The package
    // cannot open that, `cygwin_pid` returns 0, and `fork` looks like the
    // child. The same descriptor the mutant uses lets the parent open it.
    let link = b"NtCreateSymbolicLinkObject\0";
    if let Ok(number) = syscall(process, ntdll, link) {
        let code = msys_hook::sd_replace_shellcode(sd, number);
        install_code(process, ntdll, link, &code)?;
    }
    // `echo hi | cat` creates an unnamed event while writing. A null
    // object attributes pointer is denied in the container.
    let event = b"NtCreateEvent\0";
    if let Ok(number) = syscall(process, ntdll, event) {
        let code = msys_hook::event_sd_shellcode(sd, sd + 512, number);
        install_code(process, ntdll, event, &code)?;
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
    // `LOCAL\` is the AppContainer pipe namespace. The package object
    // directory is a different namespace and the pipe write is denied.
    let _ = (text, session);
    Ok("LOCAL\\".to_string())
}

#[cfg(windows)]
fn write_sd(process: *mut core::ffi::c_void) -> Result<u64, String> {
    let user = token_sid(1)?;
    let package = token_sid(31)?;
    let remote = unsafe { VirtualAllocEx(process, std::ptr::null_mut(), 1024, 0x3000, 0x04) };
    if remote.is_null() {
        return Err("mxc msys security descriptor alloc failed".into());
    }
    let mut buf = vec![0u8; 1024];
    // Stand-in object attributes for CreateEvent(NULL). Length is 48.
    buf[512..516].copy_from_slice(&48u32.to_le_bytes());
    let sd = buf.as_mut_ptr();
    // DACL at 64 (320 bytes). SACL at 384 (128 bytes). The container
    // token is Low integrity, and a World ACE does not grant it. The
    // label lets that token write the pipe it just created.
    let acl = unsafe { sd.add(64) };
    let sacl = unsafe { sd.add(384) };
    let low = low_integrity_sid();
    let ready = unsafe {
        InitializeSecurityDescriptor(sd.cast(), 1) != 0
            && InitializeAcl(acl.cast(), 320, 2) != 0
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
            && AddAccessAllowedAce(
                acl.cast(),
                2,
                msys_hook::OBJECT_ACE_MASK,
                everyone_sid().as_ptr() as *mut core::ffi::c_void,
            ) != 0
            && AddAccessAllowedAce(
                acl.cast(),
                2,
                msys_hook::OBJECT_ACE_MASK,
                all_app_packages_sid().as_ptr() as *mut core::ffi::c_void,
            ) != 0
            && AddAccessAllowedAce(
                acl.cast(),
                2,
                msys_hook::OBJECT_ACE_MASK,
                all_restricted_packages_sid().as_ptr() as *mut core::ffi::c_void,
            ) != 0
            && SetSecurityDescriptorDacl(sd.cast(), 1, acl.cast(), 0) != 0
            && InitializeAcl(sacl.cast(), 128, 2) != 0
            && AddMandatoryAce(sacl.cast(), 2, 0, 1, low.as_ptr() as *mut core::ffi::c_void) != 0
            && SetSecurityDescriptorSacl(sd.cast(), 1, sacl.cast(), 0) != 0
    };
    if !ready {
        return Err(format!(
            "mxc msys security descriptor {}",
            std::io::Error::last_os_error()
        ));
    }
    unsafe {
        sd.add(24)
            .cast::<*mut core::ffi::c_void>()
            .write(remote.add(384));
        sd.add(32)
            .cast::<*mut core::ffi::c_void>()
            .write(remote.add(64));
    }
    write_remote(process, remote, &buf)?;
    Ok(remote as u64)
}

#[cfg(windows)]
fn everyone_sid() -> Vec<u8> {
    vec![1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]
}

fn all_app_packages_sid() -> Vec<u8> {
    vec![1, 2, 0, 0, 0, 0, 0, 15, 2, 0, 0, 0, 1, 0, 0, 0]
}

#[cfg(windows)]
fn all_restricted_packages_sid() -> Vec<u8> {
    vec![1, 2, 0, 0, 0, 0, 0, 15, 2, 0, 0, 0, 2, 0, 0, 0]
}

#[cfg(windows)]
fn low_integrity_sid() -> Vec<u8> {
    vec![1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x10, 0, 0]
}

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
fn install_code_at(process: *mut core::ffi::c_void, stub: u64, code: &[u8]) -> Result<(), String> {
    if code.len() > msys_hook::HOOK_CAVE_BYTES {
        return Err(format!("msys hook is {} bytes", code.len()));
    }
    let cave = alloc_cave(process, stub).ok_or("msys hook alloc failed")?;
    write_remote(process, cave, code)?;
    let rel = i32::try_from((cave as u64).wrapping_sub(stub.wrapping_add(5)) as i64)
        .map_err(|_| "msys hook cave is out of range".to_string())?;
    let mut patch = vec![0xE9];
    patch.extend_from_slice(&rel.to_le_bytes());
    write_remote(process, stub as *mut core::ffi::c_void, &patch)?;
    unsafe { FlushInstructionCache(process, stub as *const core::ffi::c_void, patch.len()) };
    Ok(())
}

#[cfg(windows)]
fn install_code(
    process: *mut core::ffi::c_void,
    ntdll: *mut core::ffi::c_void,
    export: &[u8],
    code: &[u8],
) -> Result<(), String> {
    let stub = unsafe { GetProcAddress(ntdll, export.as_ptr()) }.ok_or("msys export missing")?;
    install_code_at(process, stub as *const () as usize as u64, code)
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
struct AttrList(Vec<u8>);

#[cfg(windows)]
impl Drop for AttrList {
    fn drop(&mut self) {
        unsafe { DeleteProcThreadAttributeList(self.0.as_mut_ptr().cast()) };
    }
}

#[cfg(windows)]
fn proc_attr_list(policy: *mut u64) -> Result<AttrList, String> {
    let mut bytes = 0usize;
    unsafe {
        InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut bytes);
    }
    if bytes == 0 || bytes > 8192 {
        return Err(format!("mxc msys attribute list {bytes}"));
    }
    let mut buf = vec![0u8; bytes];
    if unsafe { InitializeProcThreadAttributeList(buf.as_mut_ptr().cast(), 1, 0, &mut bytes) } == 0
    {
        return Err(format!(
            "mxc msys attribute list {}",
            std::io::Error::last_os_error()
        ));
    }
    let ok = unsafe {
        UpdateProcThreadAttribute(
            buf.as_mut_ptr().cast(),
            0,
            0x0002_0007,
            policy.cast(),
            8,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        unsafe { DeleteProcThreadAttributeList(buf.as_mut_ptr().cast()) };
        return Err(format!(
            "mxc msys mitigation {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(AttrList(buf))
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
struct StartupInfoEx {
    startup: StartupInfo,
    attribute_list: *mut core::ffi::c_void,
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
    fn DeleteProcThreadAttributeList(list: *mut core::ffi::c_void);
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
    fn InitializeProcThreadAttributeList(
        list: *mut core::ffi::c_void,
        count: u32,
        flags: u32,
        bytes: *mut usize,
    ) -> i32;
    fn GetModuleHandleW(name: *const u16) -> *mut core::ffi::c_void;
    fn LoadLibraryW(name: *const u16) -> *mut core::ffi::c_void;
    fn GetProcAddress(
        module: *mut core::ffi::c_void,
        name: *const u8,
    ) -> Option<unsafe extern "system" fn()>;
    fn GetThreadContext(thread: *mut core::ffi::c_void, context: *mut core::ffi::c_void) -> i32;
    fn SetThreadContext(thread: *mut core::ffi::c_void, context: *const core::ffi::c_void) -> i32;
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
    fn GetExitCodeProcess(process: *mut core::ffi::c_void, code: *mut u32) -> i32;
    fn ResumeThread(thread: *mut core::ffi::c_void) -> u32;
    fn SuspendThread(thread: *mut core::ffi::c_void) -> u32;
    fn WaitForSingleObject(handle: *mut core::ffi::c_void, milliseconds: u32) -> u32;
    fn UpdateProcThreadAttribute(
        list: *mut core::ffi::c_void,
        flags: u32,
        attribute: usize,
        value: *mut core::ffi::c_void,
        size: usize,
        previous: *mut core::ffi::c_void,
        returned: *mut usize,
    ) -> i32;
    fn TerminateProcess(process: *mut core::ffi::c_void, code: u32) -> i32;
    fn VirtualFreeEx(
        process: *mut core::ffi::c_void,
        address: *mut core::ffi::c_void,
        size: usize,
        free_type: u32,
    ) -> i32;
    fn VirtualQueryEx(
        process: *mut core::ffi::c_void,
        address: *const core::ffi::c_void,
        buffer: *mut core::ffi::c_void,
        length: usize,
    ) -> usize;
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
    fn AddMandatoryAce(
        acl: *mut core::ffi::c_void,
        revision: u32,
        flags: u32,
        policy: u32,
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
    fn SetSecurityDescriptorSacl(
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
    fn NtCreateSection(
        section: *mut isize,
        access: u32,
        attributes: *mut core::ffi::c_void,
        size: *mut i64,
        protect: u32,
        allocation: u32,
        file: isize,
    ) -> i32;
    fn NtMapViewOfSection(
        section: isize,
        process: *mut core::ffi::c_void,
        base: *mut *mut core::ffi::c_void,
        zero_bits: usize,
        commit: usize,
        offset: *mut i64,
        view: *mut usize,
        inherit: u32,
        allocation: u32,
        protect: u32,
    ) -> i32;
    fn NtOpenFile(
        handle: *mut isize,
        access: u32,
        attributes: *const ObjectAttributes,
        io: *mut u8,
        share: u32,
        options: u32,
    ) -> i32;
    fn NtQueryInformationProcess(
        process: *mut core::ffi::c_void,
        class: u32,
        info: *mut u8,
        len: u32,
        returned: *mut u32,
    ) -> i32;
    fn NtUnmapViewOfSection(process: *mut core::ffi::c_void, base: *mut core::ffi::c_void) -> i32;
    fn NtOpenDirectoryObject(
        handle: *mut isize,
        access: u32,
        attributes: *const ObjectAttributes,
    ) -> i32;
}
