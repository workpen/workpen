//! The `.env` leaf check inside the file-syscall hook.

#![cfg(windows)]

mod nul_hook {
    include!("../nul_hook_bytes.rs");
}

#[test]
fn dotenv_match_accepts_only_the_env_leaf() {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    let code = nul_hook::dotenv_match_code();
    let page = exec_page(&code);
    let call: extern "system" fn(*const u16, u32) -> u32 = unsafe { std::mem::transmute(page) };
    let check = |text: &str| {
        let units: Vec<u16> = OsStr::new(text).encode_wide().collect();
        let bytes = u32::try_from(units.len() * 2).unwrap();
        call(units.as_ptr(), bytes)
    };
    for name in [
        ".env",
        ".ENV",
        ".Env",
        r"sub\.env",
        "sub/.env",
        r"\??\C:\work\sub\.env",
    ] {
        assert_eq!(check(name), 1, "{name}");
    }
    for name in [
        "file.txt",
        ".env.example",
        ".environment",
        "notenv",
        r"sub\.env.bak",
        "",
        r"sub\.env.bak::$DATA",
        r"file.txt::$DATA",
    ] {
        assert_eq!(check(name), 0, "{name}");
    }
    for name in [
        r"sub\.env::$DATA",
        r"sub\.ENV:$DATA",
        r"\??\C:\work\.env::$DATA",
        r".env:",
    ] {
        assert_eq!(check(name), 1, "{name}");
    }
    unsafe { free_page(page) };
}

#[test]
fn deny_env_then_falls_through_unless_the_leaf_is_env() {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    #[repr(C)]
    struct Name {
        len: u16,
        max: u16,
        pad: u32,
        buf: *const u16,
    }
    #[repr(C)]
    struct Object {
        len: u32,
        pad: u32,
        root: usize,
        name: *const Name,
        attr: u32,
        pad2: u32,
        sec: usize,
        sqos: usize,
    }

    let next = [0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3];
    let code = nul_hook::deny_env_then(&next);
    let page = exec_page(&code);
    let call: extern "system" fn(usize, usize, *const Object, usize) -> u32 =
        unsafe { std::mem::transmute(page) };
    let check = |text: &str| {
        let units: Vec<u16> = OsStr::new(text).encode_wide().collect();
        let name = Name {
            len: u16::try_from(units.len() * 2).unwrap(),
            max: u16::try_from(units.len() * 2).unwrap(),
            pad: 0,
            buf: units.as_ptr(),
        };
        let object = Object {
            len: 48,
            pad: 0,
            root: 0,
            name: &name,
            attr: 0,
            pad2: 0,
            sec: 0,
            sqos: 0,
        };
        call(0, 0, &object, 0)
    };
    assert_eq!(check(r"\??\C:\work\sub\.env"), 0xC000_0022);
    assert_eq!(check(r"\??\C:\work\sub\.env::$DATA"), 0xC000_0022);
    assert_eq!(check(r"sub\.ENV:$DATA"), 0xC000_0022);
    assert_eq!(check(".env"), 0xC000_0022);
    assert_eq!(check(".ENV"), 0xC000_0022);
    assert_eq!(check(r"\??\C:\work\file.txt"), 1);
    assert_eq!(check(".env.example"), 1);
    assert_eq!(check("sub/.env.bak"), 1);
    let empty = Object {
        len: 48,
        pad: 0,
        root: 0,
        name: std::ptr::null(),
        attr: 0,
        pad2: 0,
        sec: 0,
        sqos: 0,
    };
    assert_eq!(call(0, 0, &empty, 0), 1);
    unsafe { free_page(page) };
}

#[test]
fn dotenv_syscall_hook_runs_the_syscall_stub_for_nul() {
    let code = nul_hook::dotenv_syscall_hook(0x55, &[]);
    let stub = [
        0x4C, 0x8B, 0xD1, 0xB8, 0x55, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xC3,
    ];
    assert!(
        code.windows(stub.len()).any(|window| window == stub),
        "syscall stub missing"
    );
    let null_call = [
        0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xD0,
    ];
    assert!(
        code.windows(null_call.len())
            .all(|window| window != null_call),
        "NUL path calls address 0"
    );
}

fn exec_page(code: &[u8]) -> *const () {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        #[link_name = "VirtualAlloc"]
        fn alloc(addr: *mut u8, size: usize, typ: u32, prot: u32) -> *mut u8;
    }
    let page = unsafe { alloc(std::ptr::null_mut(), code.len().max(1), 0x3000, 0x40) };
    assert!(!page.is_null(), "VirtualAlloc");
    unsafe { std::ptr::copy_nonoverlapping(code.as_ptr(), page, code.len()) };
    page.cast()
}

unsafe fn free_page(page: *const ()) {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        #[link_name = "VirtualFree"]
        fn release(addr: *mut u8, size: usize, typ: u32) -> i32;
    }
    unsafe {
        release(page.cast_mut().cast(), 0, 0x8000);
    }
}
