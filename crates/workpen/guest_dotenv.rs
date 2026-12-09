//! Guest `open` and `openat` interposer. A final path component `.env`
//! returns `EACCES`.
//!
//! `guest_dotenv_amd64.so` and `guest_dotenv_arm64.so` are this file
//! compiled as a Linux cdylib (`panic=abort`, `opt-level=s`, no debug
//! info, `rust-lld -shared -nostdlib`). The dynamic loader resolves
//! `__errno_location` in the guest libc. Every other call is the
//! `openat` syscall.

#![no_std]

const EACCES: i32 = 13;
const AT_FDCWD: i32 = -100;

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_eh_personality() {}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn open(path: *const u8, flags: i32, mode: i32) -> i64 {
    if is_env_leaf(path) {
        deny();
        return -1;
    }
    raw_openat(AT_FDCWD, path, flags, mode)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn open64(path: *const u8, flags: i32, mode: i32) -> i64 {
    unsafe { open(path, flags, mode) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn openat(dirfd: i32, path: *const u8, flags: i32, mode: i32) -> i64 {
    if is_env_leaf(path) {
        deny();
        return -1;
    }
    raw_openat(dirfd, path, flags, mode)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn openat64(dirfd: i32, path: *const u8, flags: i32, mode: i32) -> i64 {
    unsafe { openat(dirfd, path, flags, mode) }
}

fn deny() {
    unsafe {
        let slot = __errno_location();
        if !slot.is_null() {
            *slot = EACCES;
        }
    }
}

unsafe extern "C" {
    fn __errno_location() -> *mut i32;
}

fn is_env_leaf(path: *const u8) -> bool {
    if path.is_null() {
        return false;
    }
    let mut index = 0usize;
    let mut leaf = 0usize;
    loop {
        let byte = unsafe { *path.add(index) };
        if byte == 0 {
            break;
        }
        if byte == b'/' {
            leaf = index + 1;
        }
        index += 1;
        if index > 4096 {
            return false;
        }
    }
    let len = index - leaf;
    len == 4
        && unsafe {
            *path.add(leaf) == b'.'
                && *path.add(leaf + 1) == b'e'
                && *path.add(leaf + 2) == b'n'
                && *path.add(leaf + 3) == b'v'
        }
}

fn raw_openat(dirfd: i32, path: *const u8, flags: i32, mode: i32) -> i64 {
    let result = openat_syscall(dirfd, path, flags, mode);
    if result < 0 {
        unsafe {
            let slot = __errno_location();
            if !slot.is_null() {
                *slot = (-result) as i32;
            }
        }
        return -1;
    }
    result
}

#[cfg(target_arch = "x86_64")]
fn openat_syscall(dirfd: i32, path: *const u8, flags: i32, mode: i32) -> i64 {
    let mut number: i64 = 257;
    unsafe {
        core::arch::asm!(
            "syscall",
            inout("rax") number,
            in("rdi") dirfd as i64,
            in("rsi") path,
            in("rdx") flags as i64,
            in("r10") mode as i64,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }
    number
}

#[cfg(target_arch = "aarch64")]
fn openat_syscall(dirfd: i32, path: *const u8, flags: i32, mode: i32) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "svc #0",
            in("x8") 56i64,
            inout("x0") dirfd as i64 => ret,
            in("x1") path,
            in("x2") flags as i64,
            in("x3") mode as i64,
            options(nostack),
        );
    }
    ret
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn openat_syscall(_dirfd: i32, _path: *const u8, _flags: i32, _mode: i32) -> i64 {
    -38
}
