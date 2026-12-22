//! One process-security environment per distinct specification.
//!
//! ARM64 `install` returns before these x64 bodies run. The jail CI
//! build denies unused code, and x64 still calls them.
#![cfg_attr(target_arch = "aarch64", allow(dead_code))]
//!
//! `CreateProcessSecurityEnvironment` leaks one lowbox number until reboot.
//! Closing the environment does not free it. A later command whose
//! specification bytes match reuses the handle, so that command does not
//! take another number.

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use super::KernelError;

/// Prologues of `CreateProcessSecurityEnvironment` the pool can replace
/// with a 5-byte jump. Each slice ends on an instruction boundary.
const CREATE_PROLOGUES: &[&[u8]] = &[
    // push rbx; push rsi; push rdi; sub rsp, 0x320
    &[
        0x40, 0x53, 0x56, 0x57, 0x48, 0x81, 0xEC, 0x20, 0x03, 0x00, 0x00,
    ],
    // mov rax, rsp; mov [rax+20h], rbx
    // Windows 11 25H2 uses this before the rest of the frame.
    FRAME_RBX,
];
/// `mov rax, rsp; mov [rax+20h], rbx` on Windows 11 25H2.
const FRAME_RBX: &[u8] = &[0x48, 0x8B, 0xC4, 0x48, 0x89, 0x58, 0x20];
const CLOSE_PREFIX: &[u8] = &[0x48, 0x85, 0xC9, 0x74, 0x60];
const PROCESS_PREFIX: &[u8] = &[0x4C, 0x8B, 0xDC, 0x48, 0x83, 0xEC, 0x58];

type CreateFn = unsafe extern "system" fn(*const u8, u32, u32, *mut *mut core::ffi::c_void) -> i32;
type CloseFn = unsafe extern "system" fn(*mut core::ffi::c_void);
type CreateProcessFn = unsafe extern "system" fn(
    *const u16,
    *mut u16,
    *mut core::ffi::c_void,
    *mut core::ffi::c_void,
    i32,
    u32,
    *mut core::ffi::c_void,
    *const u16,
    *mut core::ffi::c_void,
    *mut ProcessInformation,
) -> i32;

#[repr(C)]
struct ProcessInformation {
    process: *mut core::ffi::c_void,
    thread: *mut core::ffi::c_void,
    pid: u32,
    tid: u32,
}

struct Pool {
    specs: Vec<(Vec<u8>, *mut core::ffi::c_void)>,
}

unsafe impl Send for Pool {}

struct Hooks {
    create: CreateFn,
    close: CloseFn,
    create_process: CreateProcessFn,
}

struct Prepared {
    target: *const u8,
    stolen: usize,
    trampoline: usize,
    rust_hook: usize,
}

static POOL: Mutex<Pool> = Mutex::new(Pool { specs: Vec::new() });
static HOOKS: OnceLock<Hooks> = OnceLock::new();

/// True only after the x64 prologues were patched.
/// ARM64 `install` returns Ok so the native container can start, and
/// this stays false because those patches were not applied.
pub(super) fn pool_hooks_patched() -> bool {
    HOOKS.get().is_some()
}
/// Cave address the `CreateProcessW` jump lands on after `install`.
static PROCESS_HOOK_TARGET: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static HITS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static FIRST_DIFF: Mutex<Option<String>> = Mutex::new(None);

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn pool_stats() -> (u64, u64) {
    (
        CALLS.load(std::sync::atomic::Ordering::Relaxed),
        HITS.load(std::sync::atomic::Ordering::Relaxed),
    )
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn first_spec_diff() -> Option<String> {
    FIRST_DIFF
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone()
}

struct DestFrame {
    paths: Vec<PathBuf>,
    ensured: bool,
    hold: Option<super::windows::DestDenyHold>,
}

thread_local! {
    static IN_CREATE: Cell<bool> = const { Cell::new(false) };
    static IN_CLOSE: Cell<bool> = const { Cell::new(false) };
    static MXC_DEPTH: Cell<u32> = const { Cell::new(0) };
    static MXC_KSEC: Cell<*mut core::ffi::c_void> = const { Cell::new(std::ptr::null_mut()) };
    static DEST_FRAMES: RefCell<Vec<DestFrame>> = const { RefCell::new(Vec::new()) };
}

/// `\Device\KsecDD` for the life of `run_mxc` on this thread.
pub(super) struct MxcKsecSlot;

impl MxcKsecSlot {
    pub(super) fn arm(handle: *mut core::ffi::c_void) -> Self {
        MXC_KSEC.with(|slot| slot.set(handle));
        Self
    }

    pub(super) fn get() -> *mut core::ffi::c_void {
        MXC_KSEC.with(Cell::get)
    }
}

impl Drop for MxcKsecSlot {
    fn drop(&mut self) {
        MXC_KSEC.with(|slot| slot.set(std::ptr::null_mut()));
    }
}

/// Handles opened after the security environment exists and before the
/// world deny. The corpus creates the late hard link on another thread.
static LINK_SOURCES: Mutex<Vec<(PathBuf, std::fs::File, usize)>> = Mutex::new(Vec::new());

pub(super) struct MxcArm;

impl MxcArm {
    /// `paths` are denied to the world after the security environment
    /// exists and before the suspended child is created. Doing it earlier
    /// makes `CreateProcessSecurityEnvironment` fail with access denied.
    pub(super) fn enter(paths: Vec<PathBuf>) -> Result<Self, KernelError> {
        install()?;
        if cfg!(target_arch = "aarch64") && pool_hooks_patched() {
            return Err(KernelError::Apply(
                "ARM64 reported x64 hooks that were not patched".into(),
            ));
        }
        finish_enter(Ok(()), paths)
    }
}

/// A container create is suspended until the name hook is in place.
pub(super) fn create_flags_for_container(depth: u32, flags: u32) -> u32 {
    if depth > 0 { flags | 0x4 } else { flags }
}

/// The clipboard hook runs while the thread is still suspended.
/// We resume only when the caller did not already ask to stay suspended.
pub(super) fn clipboard_hook_before_resume(
    caller_suspended: bool,
    hook_this: bool,
) -> (bool, bool) {
    (hook_this, !caller_suspended)
}

fn finish_enter(
    installed: Result<(), KernelError>,
    paths: Vec<PathBuf>,
) -> Result<MxcArm, KernelError> {
    installed?;
    DEST_FRAMES.with(|slot| {
        slot.borrow_mut().push(DestFrame {
            paths,
            ensured: false,
            hold: None,
        });
    });
    MXC_DEPTH.with(|depth| depth.set(depth.get().saturating_add(1)));
    Ok(MxcArm)
}

impl Drop for MxcArm {
    fn drop(&mut self) {
        let left = MXC_DEPTH.with(|depth| {
            let next = depth.get().saturating_sub(1);
            depth.set(next);
            next
        });
        let _ = left;
        let frame = DEST_FRAMES.with(|slot| slot.borrow_mut().pop());
        if let Some(frame) = frame {
            drop(frame.hold);
            if frame.ensured {
                release_link_sources(&frame.paths);
            }
        }
    }
}

/// Hand the pre-deny link handle to the corpus thread.
/// The handle stays open until the last overlapping container releases it.
/// The container still opens that handle when this feature is off.
#[cfg(feature = "jail-corpus")]
pub(crate) fn take_link_source(path: &Path) -> Option<std::fs::File> {
    let mut slot = LINK_SOURCES.lock().unwrap_or_else(|err| err.into_inner());
    let index = slot
        .iter()
        .position(|(got, _, _)| same_link_path(got, path))?;
    Some(slot.swap_remove(index).1)
}

fn same_link_path(left: &Path, right: &Path) -> bool {
    left.to_string_lossy()
        .eq_ignore_ascii_case(&right.to_string_lossy())
}

fn remember_link_sources(paths: &[PathBuf]) {
    let mut slot = LINK_SOURCES.lock().unwrap_or_else(|err| err.into_inner());
    for path in paths {
        if let Some((_, _, count)) = slot
            .iter_mut()
            .find(|(got, _, _)| same_link_path(got, path))
        {
            *count = count.saturating_add(1);
            continue;
        }
        if let Some(file) = open_link_source(path) {
            slot.push((path.clone(), file, 1));
        }
    }
}

fn release_link_sources(paths: &[PathBuf]) {
    let mut slot = LINK_SOURCES.lock().unwrap_or_else(|err| err.into_inner());
    for path in paths {
        let Some(index) = slot
            .iter()
            .position(|(got, _, _)| same_link_path(got, path))
        else {
            continue;
        };
        if slot[index].2 > 1 {
            slot[index].2 -= 1;
        } else {
            slot.swap_remove(index);
        }
    }
}

#[cfg(test)]
fn link_source_count(path: &Path) -> usize {
    LINK_SOURCES
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .iter()
        .find(|(got, _, _)| same_link_path(got, path))
        .map(|(_, _, count)| *count)
        .unwrap_or(0)
}

/// `DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE`.
/// Share read, write, and delete. `FileLinkInformation` needs `DELETE`.
fn open_link_source(path: &Path) -> Option<std::fs::File> {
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
    Some(unsafe { std::fs::File::from_raw_handle(handle) })
}

/// World-deny dest files once per container, before `CreateProcessW`.
fn ensure_dest_deny() -> bool {
    let paths = DEST_FRAMES.with(|slot| {
        let frames = slot.borrow();
        let frame = frames.last()?;
        if frame.ensured {
            return None;
        }
        Some(frame.paths.clone())
    });
    let Some(paths) = paths else {
        return DEST_FRAMES.with(|slot| slot.borrow().last().is_some_and(|frame| frame.ensured));
    };
    remember_link_sources(&paths);
    match super::windows::hold_world_dest_files(&paths) {
        Ok(hold) => {
            let stored = DEST_FRAMES.with(|slot| {
                let mut frames = slot.borrow_mut();
                let Some(frame) = frames.last_mut() else {
                    return false;
                };
                frame.ensured = true;
                frame.hold = Some(hold);
                true
            });
            if !stored {
                release_link_sources(&paths);
                return false;
            }
            true
        }
        Err(err) => {
            eprintln!("workpen: dest deny: {err}");
            finish_link_hold(&paths, false)
        }
    }
}

fn finish_link_hold(paths: &[PathBuf], held: bool) -> bool {
    if !held {
        release_link_sources(paths);
    }
    held
}

/// x64 patches do not match ARM64 exports. The native ARM jail still
/// starts the container, so this skip stays Ok.
#[cfg(target_arch = "aarch64")]
fn install() -> Result<(), KernelError> {
    Ok(())
}

#[cfg(not(target_arch = "aarch64"))]
fn install() -> Result<(), KernelError> {
    // Two containers in one process both reach this on the first command.
    // `write_code` makes the export writable, copies a jump, then restores
    // the old protection. A second writer in that window faults the
    // process (0xc0000005). The second caller waits, then sees the hooks.
    #[cfg(test)]
    tests::note_install_arrival();
    static INSTALL: Mutex<()> = Mutex::new(());
    let _guard = INSTALL.lock().unwrap_or_else(|err| err.into_inner());
    #[cfg(test)]
    tests::hold_install_overlap();
    if HOOKS.get().is_some() {
        return Ok(());
    }
    let create = proc_addr("processmodel.dll", c"CreateProcessSecurityEnvironment")?;
    let close = proc_addr("processmodel.dll", c"CloseProcessSecurityEnvironment")?;
    let create_process = proc_addr("kernel32.dll", c"CreateProcessW")?;
    let stolen = create_prologue_len(create)?;
    let close_hook = prepare_close_hook(close)?;
    let process_stolen = process_prologue_len(create_process)?;
    let create_prep = prepare_export(create, stolen, hooked_create as *const () as usize)?;
    let process_prep = prepare_export(
        create_process,
        process_stolen,
        hooked_create_process as *const () as usize,
    )?;
    let hooks = Hooks {
        create: unsafe { std::mem::transmute::<usize, CreateFn>(create_prep.trampoline) },
        close: unsafe { std::mem::transmute::<usize, CloseFn>(close_hook.trampoline) },
        create_process: unsafe {
            std::mem::transmute::<usize, CreateProcessFn>(process_prep.trampoline)
        },
    };
    // Patch first. A failed commit must not stick as a successful install.
    commit_export(&create_prep)?;
    commit_close_hook(close, &close_hook)?;
    commit_export(&process_prep)?;
    PROCESS_HOOK_TARGET.store(process_prep.rust_hook, std::sync::atomic::Ordering::Relaxed);
    let _ = HOOKS.set(hooks);
    Ok(())
}

/// The descendant hook compares this export with the original prologue.
/// The pool replaces those bytes with a jump into its own cave. The
/// child maps a fresh `kernel32`, so that jump is not a foreign patch.
pub(super) fn create_process_prologue_allows_descendant_hook(export: *const u8) -> bool {
    if export.is_null() {
        return false;
    }
    let bytes = unsafe { std::slice::from_raw_parts(export, PROCESS_PREFIX.len()) };
    let target = PROCESS_HOOK_TARGET.load(std::sync::atomic::Ordering::Relaxed);
    prologue_bytes_allow_descendant_hook(export as usize, bytes, target)
}

pub(super) fn prologue_bytes_allow_descendant_hook(
    export: usize,
    bytes: &[u8],
    pool_target: usize,
) -> bool {
    bytes == PROCESS_PREFIX
        || bytes == FRAME_RBX
        || (pool_target != 0 && pool_jump_lands(export, bytes, pool_target))
}

fn process_prologue_len_bytes(bytes: &[u8]) -> Option<usize> {
    if bytes.starts_with(PROCESS_PREFIX) {
        return Some(PROCESS_PREFIX.len());
    }
    if bytes.starts_with(FRAME_RBX) {
        return Some(FRAME_RBX.len());
    }
    None
}

fn process_prologue_len(addr: *const u8) -> Result<usize, KernelError> {
    let got = unsafe { std::slice::from_raw_parts(addr, 16) };
    process_prologue_len_bytes(got).ok_or_else(|| {
        KernelError::Apply(format!(
            "CreateProcessW prologue changed; lowbox pool was not installed; got {got:02x?}"
        ))
    })
}

fn pool_jump_lands(export: usize, bytes: &[u8], target: usize) -> bool {
    if bytes.len() < PROCESS_PREFIX.len()
        || bytes[0] != 0xE9
        || bytes[5] != 0x90
        || bytes[6] != 0x90
    {
        return false;
    }
    let rel = i32::from_le_bytes(bytes[1..5].try_into().unwrap());
    export.wrapping_add(5).wrapping_add(rel as isize as usize) == target
}

fn create_prologue_len_bytes(bytes: &[u8]) -> Option<usize> {
    CREATE_PROLOGUES
        .iter()
        .find(|prefix| bytes.starts_with(prefix))
        .map(|prefix| prefix.len())
}

fn create_prologue_len(addr: *const u8) -> Result<usize, KernelError> {
    let widest = CREATE_PROLOGUES
        .iter()
        .map(|prefix| prefix.len())
        .max()
        .unwrap_or(0);
    let got = unsafe { std::slice::from_raw_parts(addr, widest) };
    create_prologue_len_bytes(got).ok_or_else(|| {
        KernelError::Apply(format!(
            "CreateProcessSecurityEnvironment prologue changed; lowbox pool was not installed; got {got:02x?}"
        ))
    })
}

struct CloseHook {
    trampoline: usize,
    /// Set when the export uses the 25H2 frame prologue. The legacy
    /// null-check export keeps `prepare_close` instead.
    generic: Option<Prepared>,
}

fn close_hook_bytes(bytes: &[u8]) -> Option<usize> {
    if bytes.starts_with(CLOSE_PREFIX) {
        return Some(CLOSE_PREFIX.len());
    }
    if bytes.starts_with(FRAME_RBX) {
        return Some(FRAME_RBX.len());
    }
    None
}

fn prepare_close_hook(addr: *const u8) -> Result<CloseHook, KernelError> {
    let got = unsafe { std::slice::from_raw_parts(addr, 16) };
    match close_hook_bytes(got) {
        Some(len) if len == CLOSE_PREFIX.len() => Ok(CloseHook {
            trampoline: prepare_close(addr)?,
            generic: None,
        }),
        Some(len) => {
            let prepared = prepare_export(addr, len, hooked_close as *const () as usize)?;
            Ok(CloseHook {
                trampoline: prepared.trampoline,
                generic: Some(prepared),
            })
        }
        None => Err(KernelError::Apply(format!(
            "CloseProcessSecurityEnvironment prologue changed; lowbox pool was not installed; got {got:02x?}"
        ))),
    }
}

fn commit_close_hook(addr: *const u8, hook: &CloseHook) -> Result<(), KernelError> {
    if let Some(prepared) = &hook.generic {
        commit_export(prepared)
    } else {
        commit_close(addr, hook.trampoline)
    }
}

fn host_dll_error(dll: &str, detail: String) -> KernelError {
    // A hosted runner has no process-container DLL. That is the backend
    // missing, not a policy that failed to apply.
    if dll.eq_ignore_ascii_case("processmodel.dll") {
        KernelError::WindowsBackend(detail)
    } else {
        KernelError::Apply(detail)
    }
}

fn proc_addr(dll: &str, export: &std::ffi::CStr) -> Result<*const u8, KernelError> {
    unsafe extern "system" {
        fn LoadLibraryW(name: *const u16) -> *mut core::ffi::c_void;
        fn GetProcAddress(
            module: *mut core::ffi::c_void,
            name: *const u8,
        ) -> *mut core::ffi::c_void;
    }
    let wide: Vec<u16> = dll.encode_utf16().chain(std::iter::once(0)).collect();
    let module = unsafe { LoadLibraryW(wide.as_ptr()) };
    if module.is_null() {
        return Err(host_dll_error(dll, format!("{dll} did not load")));
    }
    let addr = unsafe { GetProcAddress(module, export.as_ptr().cast()) };
    if addr.is_null() {
        return Err(host_dll_error(
            dll,
            format!("{} is missing from {dll}", export.to_string_lossy()),
        ));
    }
    Ok(addr.cast())
}

fn prepare_export(
    target: *const u8,
    stolen: usize,
    rust_hook: usize,
) -> Result<Prepared, KernelError> {
    if !(5..=16).contains(&stolen) {
        return Err(KernelError::Apply(
            "lowbox pool steal length is not usable".into(),
        ));
    }
    let cave = cave_near(target as usize)?;
    unsafe {
        std::ptr::copy_nonoverlapping(target, cave, stolen);
    }
    write_abs_jmp(unsafe { cave.add(stolen) }, target as usize + stolen)?;
    write_abs_jmp(unsafe { cave.add(48) }, rust_hook)?;
    Ok(Prepared {
        target,
        stolen,
        trampoline: cave as usize,
        rust_hook: cave as usize + 48,
    })
}

fn commit_export(prepared: &Prepared) -> Result<(), KernelError> {
    let rel = rel32(prepared.target as usize + 5, prepared.rust_hook)?;
    let mut patch = vec![0x90u8; prepared.stolen];
    patch[0] = 0xE9;
    patch[1..5].copy_from_slice(&rel.to_le_bytes());
    write_code(prepared.target, &patch)
}

fn prepare_close(target: *const u8) -> Result<usize, KernelError> {
    let cave = cave_near(target as usize)?;
    let trampoline = cave as usize;
    let mut stub = Vec::new();
    stub.extend_from_slice(&[0x48, 0x85, 0xC9, 0x74, 0x05]);
    let back = rel32(
        trampoline + stub.len() + 5,
        target as usize + CLOSE_PREFIX.len(),
    )?;
    stub.push(0xE9);
    stub.extend_from_slice(&back.to_le_bytes());
    stub.push(0xC3);
    if stub.len() > 32 {
        return Err(KernelError::Apply(
            "lowbox close trampoline does not fit".into(),
        ));
    }
    unsafe {
        std::ptr::copy_nonoverlapping(stub.as_ptr(), cave, stub.len());
    }
    write_abs_jmp(unsafe { cave.add(32) }, hooked_close as *const () as usize)?;
    Ok(trampoline)
}

fn commit_close(target: *const u8, trampoline: usize) -> Result<(), KernelError> {
    let rel = rel32(target as usize + 5, trampoline + 32)?;
    let mut patch = [0x90u8; 5];
    patch[0] = 0xE9;
    patch[1..5].copy_from_slice(&rel.to_le_bytes());
    write_code(target, &patch)
}

fn write_abs_jmp(at: *mut u8, dest: usize) -> Result<(), KernelError> {
    let mut bytes = [0u8; 14];
    bytes[0] = 0xFF;
    bytes[1] = 0x25;
    bytes[6..14].copy_from_slice(&(dest as u64).to_le_bytes());
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), at, bytes.len());
    }
    Ok(())
}

fn write_code(target: *const u8, bytes: &[u8]) -> Result<(), KernelError> {
    unsafe extern "system" {
        fn VirtualProtect(
            addr: *mut core::ffi::c_void,
            size: usize,
            prot: u32,
            old: *mut u32,
        ) -> i32;
        fn FlushInstructionCache(
            process: *mut core::ffi::c_void,
            addr: *const core::ffi::c_void,
            size: usize,
        ) -> i32;
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
    }
    let mut old = 0u32;
    let ok = unsafe { VirtualProtect(target.cast_mut().cast(), bytes.len(), 0x40, &mut old) };
    if ok == 0 {
        return Err(KernelError::Apply(
            "lowbox pool could not write the system export".into(),
        ));
    }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), target.cast_mut(), bytes.len());
    }
    unsafe {
        VirtualProtect(target.cast_mut().cast(), bytes.len(), old, &mut old);
        FlushInstructionCache(GetCurrentProcess(), target.cast(), bytes.len());
    }
    Ok(())
}

fn cave_near(target: usize) -> Result<*mut u8, KernelError> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        #[link_name = "VirtualAlloc"]
        fn reserve(addr: *mut u8, size: usize, typ: u32, prot: u32) -> *mut u8;
    }
    let page = target & !0xFFFF;
    for step in 1..2048usize {
        for sign in [1isize, -1] {
            let hint = page.wrapping_add((step * 0x10000).wrapping_mul(sign as usize));
            if rel32(target + 5, hint).is_err() {
                continue;
            }
            let got = unsafe { reserve(hint as *mut _, 0x1000, 0x3000, 0x40) };
            if !got.is_null() {
                return Ok(got.cast());
            }
        }
    }
    Err(KernelError::Apply(
        "lowbox pool has no cave near the system export".into(),
    ))
}

fn rel32(at_next: usize, dest: usize) -> Result<i32, KernelError> {
    i32::try_from(dest as isize - at_next as isize)
        .map_err(|_| KernelError::Apply("lowbox pool jump does not fit in rel32".into()))
}

unsafe extern "system" fn hooked_create(
    spec: *const u8,
    len: u32,
    flags: u32,
    out: *mut *mut core::ffi::c_void,
) -> i32 {
    if spec.is_null() || out.is_null() || len == 0 || IN_CREATE.with(Cell::get) {
        return call_create(spec, len, flags, out);
    }
    CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let bytes = unsafe { std::slice::from_raw_parts(spec, len as usize) }.to_vec();
    if let Some(handle) = lookup(&bytes) {
        HITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        unsafe { *out = handle };
        return 0;
    }
    IN_CREATE.with(|flag| flag.set(true));
    let hr = call_create(spec, len, flags, out);
    IN_CREATE.with(|flag| flag.set(false));
    if hr >= 0 {
        let handle = unsafe { *out };
        if !handle.is_null() {
            remember(bytes, handle);
        }
    }
    hr
}

fn lookup(bytes: &[u8]) -> Option<*mut core::ffi::c_void> {
    let pool = POOL.lock().unwrap_or_else(|err| err.into_inner());
    pool.specs
        .iter()
        .find(|(spec, _)| spec == bytes)
        .map(|(_, handle)| *handle)
}

fn remember(bytes: Vec<u8>, handle: *mut core::ffi::c_void) {
    let mut pool = POOL.lock().unwrap_or_else(|err| err.into_inner());
    if let Some((previous, _)) = pool.specs.first()
        && previous != &bytes
    {
        let mut note = FIRST_DIFF.lock().unwrap_or_else(|err| err.into_inner());
        if note.is_none() {
            let at = previous
                .iter()
                .zip(bytes.iter())
                .position(|(left, right)| left != right)
                .unwrap_or(previous.len().min(bytes.len()));
            let window = |spec: &[u8]| {
                let start = at.saturating_sub(8);
                let end = (at + 24).min(spec.len());
                format!("{start:04x}: {:02x?}", &spec[start..end])
            };
            *note = Some(format!(
                "len {} vs {} at {at:#x}; {} || {}",
                previous.len(),
                bytes.len(),
                window(previous),
                window(&bytes)
            ));
        }
    }
    if pool.specs.iter().any(|(spec, _)| spec == &bytes) {
        return;
    }
    pool.specs.push((bytes, handle));
}

fn wide_leaf_is(path: *const u16, leaf: &str) -> bool {
    if path.is_null() {
        return false;
    }
    let mut units = [0u16; 260];
    let mut count = 0usize;
    while count < units.len() {
        let unit = unsafe { *path.add(count) };
        if unit == 0 {
            break;
        }
        units[count] = unit;
        count += 1;
    }
    let start = units[..count]
        .iter()
        .rposition(|unit| *unit == u16::from(b'\\') || *unit == u16::from(b'/'))
        .map(|index| index + 1)
        .unwrap_or(0);
    let got = String::from_utf16_lossy(&units[start..count]);
    got.eq_ignore_ascii_case(leaf)
}

fn pooled(handle: *mut core::ffi::c_void) -> bool {
    if handle.is_null() {
        return false;
    }
    let pool = POOL.lock().unwrap_or_else(|err| err.into_inner());
    pool.specs.iter().any(|(_, got)| *got == handle)
}

fn call_create(spec: *const u8, len: u32, flags: u32, out: *mut *mut core::ffi::c_void) -> i32 {
    let Some(create) = HOOKS.get().map(|hooks| hooks.create) else {
        return 0x8000_4005u32 as i32;
    };
    unsafe { create(spec, len, flags, out) }
}

unsafe extern "system" fn hooked_close(handle: *mut core::ffi::c_void) {
    if pooled(handle) || IN_CLOSE.with(Cell::get) {
        return;
    }
    let Some(close) = HOOKS.get().map(|hooks| hooks.close) else {
        return;
    };
    IN_CLOSE.with(|flag| flag.set(true));
    unsafe { close(handle) };
    IN_CLOSE.with(|flag| flag.set(false));
}

unsafe extern "system" fn hooked_create_process(
    app: *const u16,
    cmdline: *mut u16,
    process_attr: *mut core::ffi::c_void,
    thread_attr: *mut core::ffi::c_void,
    inherit: i32,
    flags: u32,
    env: *mut core::ffi::c_void,
    cwd: *const u16,
    startup: *mut core::ffi::c_void,
    info: *mut ProcessInformation,
) -> i32 {
    let Some(create_process) = HOOKS.get().map(|hooks| hooks.create_process) else {
        return 0;
    };
    let depth = MXC_DEPTH.with(Cell::get);
    if depth > 0 && !ensure_dest_deny() {
        return 0;
    }
    // The primary thread must not run until the name hook is installed.
    let caller_suspended = flags & 0x4 != 0;
    let flags = create_flags_for_container(depth, flags);
    let ok = unsafe {
        create_process(
            app,
            cmdline,
            process_attr,
            thread_attr,
            inherit,
            flags,
            env,
            cwd,
            startup,
            info,
        )
    };
    let depth = MXC_DEPTH.with(Cell::get);
    if ok != 0 && depth > 0 && !info.is_null() {
        let process = unsafe { (*info).process };
        let thread = unsafe { (*info).thread };
        let hook_this = !process.is_null() && !wide_leaf_is(app, "conhost.exe");
        if hook_this && let Err(err) = super::windows::install_dotenv_name_hook(process) {
            eprintln!("workpen: dotenv hook failed: {err}");
            super::windows::abandon_unhooked_child(process, thread);
            unsafe {
                (*info).process = core::ptr::null_mut();
                (*info).thread = core::ptr::null_mut();
            }
            return 0;
        }
        if hook_this {
            super::windows::inject_launcher_device(process, MxcKsecSlot::get(), "WORKPEN_KSEC");
        }
        // `user32.dll` is mapped after resume and before the entry
        // point. The clipboard hook plants `jmp $` first, then we
        // resume. A caller that already passed `CREATE_SUSPENDED`
        // resumes later. `conhost.exe` is not the jailed program.
        let (clipboard, resume) = clipboard_hook_before_resume(caller_suspended, hook_this);
        if clipboard
            && !thread.is_null()
            && let Err(err) = super::windows::install_clipboard_load_hook(process, thread)
        {
            eprintln!("workpen: clipboard hook skipped: {err}");
        }
        if resume && !thread.is_null() {
            super::windows::resume_thread(thread);
        }
    }
    ok
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::super::KernelError;
    use super::{DEST_FRAMES, MXC_DEPTH, finish_enter};
    use std::cell::Cell;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    thread_local! {
        static INSTALL_OVERLAP_THREAD: Cell<bool> = const { Cell::new(false) };
    }
    static INSTALL_OVERLAP_HOLD: AtomicBool = AtomicBool::new(false);
    static INSTALL_OVERLAP_ARRIVED: AtomicUsize = AtomicUsize::new(0);
    static INSTALL_OVERLAP_INSIDE: AtomicUsize = AtomicUsize::new(0);
    static INSTALL_OVERLAP_MAX: AtomicUsize = AtomicUsize::new(0);

    fn mark_install_overlap_thread() {
        INSTALL_OVERLAP_THREAD.with(|flag| flag.set(true));
    }

    pub(super) fn note_install_arrival() {
        if INSTALL_OVERLAP_THREAD.with(|flag| flag.get()) {
            INSTALL_OVERLAP_ARRIVED.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// The first marked caller waits inside the install lock.
    /// A second caller that enters before that wait ends sets the max above 1.
    pub(super) fn hold_install_overlap() {
        if !INSTALL_OVERLAP_THREAD.with(|flag| flag.get()) {
            return;
        }
        if !INSTALL_OVERLAP_HOLD.load(Ordering::SeqCst) {
            return;
        }
        let now = INSTALL_OVERLAP_INSIDE.fetch_add(1, Ordering::SeqCst) + 1;
        INSTALL_OVERLAP_MAX.fetch_max(now, Ordering::SeqCst);
        while INSTALL_OVERLAP_HOLD.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }
        INSTALL_OVERLAP_INSIDE.fetch_sub(1, Ordering::SeqCst);
    }

    struct ClearInstallOverlapHold;
    impl Drop for ClearInstallOverlapHold {
        fn drop(&mut self) {
            INSTALL_OVERLAP_HOLD.store(false, Ordering::SeqCst);
        }
    }

    #[test]
    fn close_security_environment_accepts_the_null_check_and_the_frame() {
        let legacy = [0x48, 0x85, 0xC9, 0x74, 0x60, 0x90];
        let frame = [0x48, 0x8B, 0xC4, 0x48, 0x89, 0x58, 0x20, 0xC3];
        assert_eq!(super::close_hook_bytes(&legacy), Some(5));
        assert_eq!(super::close_hook_bytes(&frame), Some(7));
        assert_eq!(
            super::close_hook_bytes(&[0x90, 0x90, 0x90, 0x90, 0x90]),
            None
        );
    }

    /// The first two containers must not patch `CreateProcessW` together.
    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn two_threads_install_the_pool_once() {
        let left = std::thread::spawn(super::install);
        let right = std::thread::spawn(super::install);
        let left = left.join().expect("left thread");
        let right = right.join().expect("right thread");
        // windows-latest has no processmodel.dll. Both callers must
        // still return, and they must agree. A fault is a join panic.
        assert_eq!(left.is_ok(), right.is_ok(), "{left:?} {right:?}");
        if left.is_ok() {
            assert!(super::HOOKS.get().is_some());
        }
    }

    /// Deleting the install mutex lets the second caller into the hold.
    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn two_threads_hold_the_install_lock() {
        INSTALL_OVERLAP_ARRIVED.store(0, Ordering::SeqCst);
        INSTALL_OVERLAP_INSIDE.store(0, Ordering::SeqCst);
        INSTALL_OVERLAP_MAX.store(0, Ordering::SeqCst);
        INSTALL_OVERLAP_HOLD.store(true, Ordering::SeqCst);
        let _clear = ClearInstallOverlapHold;
        let left = std::thread::spawn(|| {
            mark_install_overlap_thread();
            super::install()
        });
        let right = std::thread::spawn(|| {
            mark_install_overlap_thread();
            super::install()
        });
        let deadline = Instant::now() + Duration::from_secs(2);
        while INSTALL_OVERLAP_ARRIVED.load(Ordering::SeqCst) < 2 {
            if Instant::now() > deadline {
                INSTALL_OVERLAP_HOLD.store(false, Ordering::SeqCst);
                panic!("both install calls did not arrive");
            }
            std::thread::yield_now();
        }
        let overlap = Instant::now() + Duration::from_millis(200);
        while Instant::now() < overlap {
            if INSTALL_OVERLAP_MAX.load(Ordering::SeqCst) > 1 {
                break;
            }
            std::thread::yield_now();
        }
        assert_eq!(
            INSTALL_OVERLAP_MAX.load(Ordering::SeqCst),
            1,
            "two install calls were inside the lock"
        );
        INSTALL_OVERLAP_HOLD.store(false, Ordering::SeqCst);
        let left = left.join().expect("left thread");
        let right = right.join().expect("right thread");
        assert_eq!(left.is_ok(), right.is_ok(), "{left:?} {right:?}");
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn arm64_pool_hook_skips_the_x64_patch() {
        super::install().expect("arm64 pool skip");
        assert!(!super::pool_hooks_patched());
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn x64_pool_hook_still_checks_the_prologue() {
        // `install` returns Err from these two reads before it can
        // return Ok. An early Ok inside either function fails this test.
        let bad = [0x90u8; 16];
        let create = super::create_prologue_len(bad.as_ptr()).expect_err("create prologue");
        let create = create.to_string();
        assert!(
            create.contains("CreateProcessSecurityEnvironment prologue changed")
                && create.contains("lowbox pool was not installed"),
            "{create}"
        );
        let process = super::process_prologue_len(bad.as_ptr()).expect_err("process prologue");
        let process = process.to_string();
        assert!(
            process.contains("CreateProcessW prologue changed")
                && process.contains("lowbox pool was not installed"),
            "{process}"
        );
        assert_eq!(super::FRAME_RBX.len(), 7);
        assert_eq!(
            super::process_prologue_len_bytes(super::FRAME_RBX),
            Some(super::FRAME_RBX.len())
        );
    }

    #[test]
    fn create_security_environment_accepts_both_x64_prologues() {
        let old = [
            0x40, 0x53, 0x56, 0x57, 0x48, 0x81, 0xEC, 0x20, 0x03, 0x00, 0x00, 0x90,
        ];
        let win11_25h2 = [
            0x48, 0x8B, 0xC4, 0x48, 0x89, 0x58, 0x20, 0x55, 0x5D, 0xE9, 0xD2,
        ];
        assert_eq!(super::create_prologue_len_bytes(&old), Some(11));
        assert_eq!(super::create_prologue_len_bytes(&win11_25h2), Some(7));
        assert_eq!(
            super::create_prologue_len_bytes(&[0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90]),
            None
        );
    }

    #[test]
    fn pool_jump_is_not_a_foreign_create_process_prologue() {
        let export = 0x1800_0100usize;
        let target = 0x1800_2000usize;
        let rel = i32::try_from(target as isize - (export as isize + 5)).expect("rel32");
        let mut patched = vec![0xE9];
        patched.extend_from_slice(&rel.to_le_bytes());
        patched.extend_from_slice(&[0x90, 0x90]);
        assert!(super::prologue_bytes_allow_descendant_hook(
            export, &patched, target
        ));
        assert!(super::prologue_bytes_allow_descendant_hook(
            export,
            super::PROCESS_PREFIX,
            0
        ));
        assert!(super::prologue_bytes_allow_descendant_hook(
            export,
            super::FRAME_RBX,
            0
        ));
        assert_eq!(
            super::process_prologue_len_bytes(&[0x48, 0x8B, 0xC4, 0x48, 0x89, 0x58, 0x20, 0x55]),
            Some(7)
        );
        let mut foreign = patched.clone();
        foreign[1] ^= 0xFF;
        assert!(!super::prologue_bytes_allow_descendant_hook(
            export, &foreign, target
        ));
        assert!(!super::prologue_bytes_allow_descendant_hook(
            export, &[0xCC; 7], target
        ));
        let export = 0x1800_2000usize;
        let target = 0x1800_0100usize;
        let rel = i32::try_from(target as isize - (export as isize + 5)).expect("rel32");
        assert!(rel < 0);
        let mut backward = vec![0xE9];
        backward.extend_from_slice(&rel.to_le_bytes());
        backward.extend_from_slice(&[0x90, 0x90]);
        assert!(super::prologue_bytes_allow_descendant_hook(
            export, &backward, target
        ));
    }

    #[test]
    fn failed_hook_install_does_not_arm() {
        let before = MXC_DEPTH.with(Cell::get);
        let paths_before = DEST_FRAMES.with(|slot| slot.borrow().len());
        let err = finish_enter(
            Err(KernelError::Apply("prologue changed".into())),
            vec![PathBuf::from("x")],
        );
        assert!(err.is_err());
        assert_eq!(MXC_DEPTH.with(Cell::get), before);
        assert_eq!(DEST_FRAMES.with(|slot| slot.borrow().len()), paths_before);
    }

    #[test]
    fn nested_enter_keeps_the_outer_paths() {
        let outer = finish_enter(Ok(()), vec![PathBuf::from("outer")]).expect("outer");
        let inner = finish_enter(Ok(()), vec![PathBuf::from("inner")]).expect("inner");
        let top = DEST_FRAMES.with(|slot| slot.borrow().last().expect("inner frame").paths.clone());
        assert_eq!(top, vec![PathBuf::from("inner")]);
        drop(inner);
        let top = DEST_FRAMES.with(|slot| slot.borrow().last().expect("outer frame").paths.clone());
        assert_eq!(top, vec![PathBuf::from("outer")]);
        drop(outer);
        assert!(DEST_FRAMES.with(|slot| slot.borrow().is_empty()));
    }

    #[test]
    fn failed_hold_does_not_keep_the_link_count() {
        let dir = tempfile::tempdir().expect("temp");
        let path = dir.path().join(".env");
        std::fs::write(&path, b"secret").expect("write");
        super::remember_link_sources(std::slice::from_ref(&path));
        assert_eq!(super::link_source_count(&path), 1);
        assert!(!super::finish_link_hold(std::slice::from_ref(&path), false));
        assert_eq!(super::link_source_count(&path), 0);
    }

    #[test]
    fn container_create_is_suspended_until_the_hook_is_installed() {
        assert_eq!(super::create_flags_for_container(0, 0), 0);
        assert_eq!(super::create_flags_for_container(1, 0), 0x4);
        assert_eq!(super::create_flags_for_container(1, 0x4), 0x4);
        assert_eq!(super::create_flags_for_container(2, 0x10), 0x14);
    }

    #[test]
    fn clipboard_hook_runs_before_our_resume() {
        let (hook, resume) = super::clipboard_hook_before_resume(false, true);
        assert!(hook, "we added CREATE_SUSPENDED, so the hook runs first");
        assert!(resume, "we resume after the hook");
        let (hook, resume) = super::clipboard_hook_before_resume(true, true);
        assert!(hook);
        assert!(!resume, "the caller resumes a thread it already suspended");
        let (hook, resume) = super::clipboard_hook_before_resume(false, false);
        assert!(!hook, "conhost is not the jailed program");
        assert!(resume);
    }

    #[test]
    fn overlapping_link_sources_stay_until_the_last_release() {
        let dir = tempfile::tempdir().expect("temp");
        let first = dir.path().join(".env");
        let second = dir.path().join("other.env");
        std::fs::write(&first, b"secret").expect("write");
        std::fs::write(&second, b"other").expect("write");
        super::remember_link_sources(&[first.clone()]);
        super::remember_link_sources(&[first.clone(), second.clone()]);
        assert_eq!(super::link_source_count(&first), 2);
        assert_eq!(super::link_source_count(&second), 1);
        super::release_link_sources(&[first.clone()]);
        assert_eq!(super::link_source_count(&first), 1);
        assert_eq!(super::link_source_count(&second), 1);
        super::release_link_sources(std::slice::from_ref(&second));
        assert_eq!(super::link_source_count(&second), 0);
        assert_eq!(super::link_source_count(&first), 1);
        super::release_link_sources(std::slice::from_ref(&first));
        assert_eq!(super::link_source_count(&first), 0);
    }

    #[test]
    fn our_jmp_prologue_is_the_env_cave() {
        assert!(super::super::windows::dotenv_jmp_is_ours(&[
            0x53, 0x56, 0x57, 0x41, 0x54
        ]));
        assert!(!super::super::windows::dotenv_jmp_is_ours(&[
            0x90, 0x90, 0x90, 0x90
        ]));
    }
}
