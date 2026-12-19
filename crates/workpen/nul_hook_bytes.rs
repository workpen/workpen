// Machine code for the child `NtCreateFile` hook.
//
// `\\.\NUL` already allows the restricting SID to read, not to write.
// A normal user cannot add that write (`WRITE_DAC` is denied). The parent
// opens the device, the child inherits the handle, and this hook returns
// a duplicate when the path names that device.

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn names_nul_device(units: &[u16]) -> bool {
    if suffix_is(units, &['\\', 'N', 'U', 'L']) {
        return true;
    }
    // `\Device\Null` and the same spelling with any case.
    suffix_is(units, &['\\', 'N', 'U', 'L', 'L'])
}

#[cfg_attr(not(test), allow(dead_code))]
fn suffix_is(units: &[u16], want: &[char]) -> bool {
    if units.len() < want.len() {
        return false;
    }
    let tail = &units[units.len() - want.len()..];
    tail.iter().zip(want.iter()).all(|(unit, letter)| {
        if *letter == '\\' {
            *unit == u16::from(b'\\')
        } else {
            let upper = if (u16::from(b'a')..=u16::from(b'z')).contains(unit) {
                unit - 0x20
            } else {
                *unit
            };
            upper == u16::from(*letter as u8)
        }
    })
}

/// `NtCreateFile` stub replacement. `duplicate` is `DuplicateHandle` in
/// the child. `nul` is the inherited device handle. `syscall` is the
/// immediate from the child's `NtCreateFile` stub.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn nul_hook_bytes(duplicate: u64, nul: u64, syscall: u32) -> Vec<u8> {
    nul_hook_bytes_for(duplicate, nul, &[], syscall)
}

/// `volume` entries are NT paths, such as `\??\C:\`, and the handle to
/// duplicate for them. Empty means only `NUL` is recognized.
pub(crate) fn nul_hook_bytes_for(
    duplicate: u64,
    nul: u64,
    volume: &[(u64, &[u16])],
    syscall: u32,
) -> Vec<u8> {
    nul_hook_assemble(duplicate, nul, volume, syscall, &[])
}

/// A path that is not `NUL`, a volume, or `\Device\KsecDD` restores the
/// entry registers and runs `next`. A match still returns the duplicate
/// and does not run `next`.
pub(crate) fn nul_hook_then(
    duplicate: u64,
    nul: u64,
    volume: &[(u64, &[u16])],
    next: &[u8],
) -> Vec<u8> {
    nul_hook_assemble(duplicate, nul, volume, 0, next)
}

fn nul_hook_assemble(
    duplicate: u64,
    nul: u64,
    volume: &[(u64, &[u16])],
    syscall: u32,
    next: &[u8],
) -> Vec<u8> {
    let mut code = Vec::with_capacity(256);
    let mut jumps: Vec<(usize, Jump)> = Vec::new();
    let jz = |code: &mut Vec<u8>, jumps: &mut Vec<(usize, Jump)>| {
        code.extend_from_slice(&[0x0F, 0x84]);
        let at = code.len();
        code.extend_from_slice(&[0, 0, 0, 0]);
        jumps.push((at, Jump::Original));
    };
    let jb = |code: &mut Vec<u8>, jumps: &mut Vec<(usize, Jump)>| {
        code.extend_from_slice(&[0x0F, 0x82]);
        let at = code.len();
        code.extend_from_slice(&[0, 0, 0, 0]);
        jumps.push((at, Jump::Original));
    };
    let jne = |code: &mut Vec<u8>, jumps: &mut Vec<(usize, Jump)>| {
        code.extend_from_slice(&[0x0F, 0x85]);
        let at = code.len();
        code.extend_from_slice(&[0, 0, 0, 0]);
        jumps.push((at, Jump::Original));
    };

    code.extend_from_slice(&[
        0x53, // push rbx
        0x56, // push rsi
        0x57, // push rdi
        0x41, 0x54, // push r12
        0x48, 0x89, 0xCB, // mov rbx, rcx
        0x48, 0x89, 0xD6, // mov rsi, rdx
        0x4C, 0x89, 0xC7, // mov rdi, r8
        0x4D, 0x89, 0xCC, // mov r12, r9
        0x48, 0x85, 0xFF, // test rdi, rdi
    ]);
    jz(&mut code, &mut jumps);
    code.extend_from_slice(&[
        0x4C, 0x8B, 0x57, 0x10, // mov r10, [rdi+10h]
        0x4D, 0x85, 0xD2, // test r10, r10
    ]);
    jz(&mut code, &mut jumps);
    code.extend_from_slice(&[
        0x45, 0x0F, 0xB7, 0x1A, // movzx r11d, word ptr [r10]
        0x41, 0x83, 0xFB, 0x08, // cmp r11d, 8
    ]);
    jb(&mut code, &mut jumps);
    code.extend_from_slice(&[
        0x4D, 0x8B, 0x52, 0x08, // mov r10, [r10+8]
        0x4D, 0x85, 0xD2, // test r10, r10
    ]);
    jz(&mut code, &mut jumps);
    // r10 is the path buffer and r11d is its byte length. A new `.env`
    // name is denied here, before NUL handling, on every file syscall.
    code.extend_from_slice(&[0x41, 0x52, 0x41, 0x53]);
    code.extend_from_slice(&[0x4C, 0x89, 0xD1, 0x44, 0x89, 0xDA]);
    code.push(0xE8);
    let dotenv_call = code.len();
    code.extend_from_slice(&[0, 0, 0, 0]);
    code.extend_from_slice(&[0x41, 0x5B, 0x41, 0x5A, 0x85, 0xC0, 0x0F, 0x85]);
    let deny_jump = code.len();
    code.extend_from_slice(&[0, 0, 0, 0]);
    jumps.push((deny_jump, Jump::Deny));
    let mut volume_jumps = Vec::new();
    for (handle, pattern) in volume {
        if *handle != 0 && !pattern.is_empty() {
            if let Some(site) = emit_volume_match(&mut code, *handle, pattern) {
                volume_jumps.push(site);
            }
        }
    }
    // Last four UTF-16 units, case-folded, compared with `\NUL`.
    code.extend_from_slice(&[
        0x4B, 0x8D, 0x04, 0x1A, // lea rax, [r10+r11]
        0x48, 0x83, 0xE8, 0x08, // sub rax, 8
        0x48, 0x8B, 0x00, // mov rax, [rax]
        0x48, 0xB9,
    ]);
    code.extend_from_slice(&NUL_FOLD_MASK.to_le_bytes());
    code.extend_from_slice(&[
        0x48, 0x21, 0xC8, // and rax, rcx
        0x48, 0xBA,
    ]);
    code.extend_from_slice(&NUL_SUFFIX.to_le_bytes());
    code.extend_from_slice(&[
        0x48, 0x39, 0xD0, // cmp rax, rdx
        0x0F, 0x84,
    ]);
    let je_nul = code.len();
    code.extend_from_slice(&[0, 0, 0, 0]);
    jumps.push((je_nul, Jump::Match));
    code.extend_from_slice(&[
        0x41, 0x83, 0xFB, 0x0A, // cmp r11d, 10
    ]);
    jb(&mut code, &mut jumps);
    // `\Null`: ten bytes ending at the name, first eight fold to `\NUL`,
    // and the last unit is `L`.
    code.extend_from_slice(&[
        0x4B, 0x8D, 0x04, 0x1A, // lea rax, [r10+r11]
        0x48, 0x83, 0xE8, 0x0A, // sub rax, 10
        0x48, 0x8B, 0x08, // mov rcx, [rax]
        0x48, 0xBA,
    ]);
    code.extend_from_slice(&NUL_FOLD_MASK.to_le_bytes());
    code.extend_from_slice(&[
        0x48, 0x21, 0xCA, // and rcx, rdx
        0x48, 0xB8,
    ]);
    code.extend_from_slice(&NUL_SUFFIX.to_le_bytes());
    code.extend_from_slice(&[
        0x48, 0x39, 0xC1, // cmp rcx, rax
    ]);
    jne(&mut code, &mut jumps);
    code.extend_from_slice(&[
        0x4B, 0x8D, 0x04, 0x1A, // lea rax, [r10+r11]
        0x48, 0x83, 0xE8, 0x02, // sub rax, 2
        0x0F, 0xB7, 0x00, // movzx eax, word ptr [rax]
        0x0C, 0x20, // or al, 0x20
        0x3C, b'l', // cmp al, 'l'
    ]);
    jne(&mut code, &mut jumps);

    let match_at_nul = code.len();
    code.extend_from_slice(&[0x48, 0xBA]);
    code.extend_from_slice(&nul.to_le_bytes());
    let dup_body = code.len();
    code.extend_from_slice(&[
        0x48, 0x83, 0xEC, 0x40, // sub rsp, 0x40
        0x48, 0xC7, 0xC1, 0xFF, 0xFF, 0xFF, 0xFF, // mov rcx, -1
    ]);
    code.extend_from_slice(&[
        0x49, 0xC7, 0xC0, 0xFF, 0xFF, 0xFF, 0xFF, // mov r8, -1
        0x49, 0x89, 0xD9, // mov r9, rbx
        0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00, // desired access 0
        0x48, 0xC7, 0x44, 0x24, 0x28, 0x00, 0x00, 0x00, 0x00, // inherit 0
        0x48, 0xC7, 0x44, 0x24, 0x30, 0x02, 0x00, 0x00, 0x00, // DUPLICATE_SAME_ACCESS
        0x48, 0xB8,
    ]);
    code.extend_from_slice(&duplicate.to_le_bytes());
    code.extend_from_slice(&[
        0xFF, 0xD0, // call rax
        0x85, 0xC0, // test eax, eax
        0x0F, 0x84,
    ]);
    let je_fail = code.len();
    code.extend_from_slice(&[0, 0, 0, 0]);
    jumps.push((je_fail, Jump::DupFail));
    code.extend_from_slice(&[
        0x4D, 0x85, 0xE4, // test r12, r12
        0x0F, 0x84,
    ]);
    let je_no_ios = code.len();
    code.extend_from_slice(&[0, 0, 0, 0]);
    jumps.push((je_no_ios, Jump::NoIos));
    code.extend_from_slice(&[
        0x49, 0xC7, 0x04, 0x24, 0x00, 0x00, 0x00, 0x00, // mov qword [r12], 0
        0x49, 0xC7, 0x44, 0x24, 0x08, 0x01, 0x00, 0x00, 0x00, // information = FILE_OPENED
    ]);
    let no_ios = code.len();
    code.extend_from_slice(&[
        0x31, 0xC0, // xor eax, eax
        0x48, 0x83, 0xC4, 0x40, // add rsp, 0x40
        0x41, 0x5C, // pop r12
        0x5F, // pop rdi
        0x5E, // pop rsi
        0x5B, // pop rbx
        0xC3, // ret
    ]);
    let dup_fail = code.len();
    code.extend_from_slice(&[
        0x48, 0x83, 0xC4, 0x40, // add rsp, 0x40
    ]);
    let original = code.len();
    code.extend_from_slice(&[
        0x48, 0x89, 0xD9, // mov rcx, rbx
        0x48, 0x89, 0xF2, // mov rdx, rsi
        0x49, 0x89, 0xF8, // mov r8, rdi
        0x4D, 0x89, 0xE1, // mov r9, r12
        0x41, 0x5C, // pop r12
        0x5F, // pop rdi
        0x5E, // pop rsi
        0x5B, // pop rbx
    ]);
    if next.is_empty() {
        code.extend_from_slice(&[
            0x4C, 0x8B, 0xD1, // mov r10, rcx
            0xB8,
        ]);
        code.extend_from_slice(&syscall.to_le_bytes());
        code.extend_from_slice(&[
            0x0F, 0x05, // syscall
            0xC3, // ret
        ]);
    } else {
        // A rel32 of zero lands on the instruction after this jump.
        // Pad so `next` starts 8-aligned. Its own data is aligned to
        // its start, and the cave is page-aligned.
        code.extend_from_slice(&[0xE9, 0, 0, 0, 0]);
        while !code.len().is_multiple_of(8) {
            code.push(0x90);
        }
        code.extend_from_slice(next);
    }

    let deny_at = code.len();
    code.extend_from_slice(&[
        0xB8, 0x22, 0x00, 0x00, 0xC0, // mov eax, STATUS_ACCESS_DENIED
        0x41, 0x5C, 0x5F, 0x5E, 0x5B, 0xC3,
    ]);
    let match_at = code.len();
    code.extend_from_slice(&dotenv_match_code());
    let call_next = dotenv_call + 4;
    let call_rel = i32::try_from(match_at as isize - call_next as isize).expect("dotenv call");
    code[dotenv_call..call_next].copy_from_slice(&call_rel.to_le_bytes());

    for (at, target) in jumps {
        let dest = match target {
            Jump::Original => original,
            Jump::Match => match_at_nul,
            Jump::DupFail => dup_fail,
            Jump::NoIos => no_ios,
            Jump::Deny => deny_at,
        };
        let rel = i32::try_from(dest as isize - (at as isize + 4)).expect("hook jump");
        code[at..at + 4].copy_from_slice(&rel.to_le_bytes());
    }
    for at in volume_jumps {
        let rel = i32::try_from(dup_body as isize - (at as isize + 4)).expect("volume jump");
        code[at..at + 4].copy_from_slice(&rel.to_le_bytes());
    }
    code
}

/// Compare `r11d` and `[r10]` with `pattern`. On a match, `rdx` is the
/// volume handle and the returned site is a `jmp rel32` to the duplicate body.
fn emit_volume_match(code: &mut Vec<u8>, handle: u64, pattern: &[u16]) -> Option<usize> {
    let raw: Vec<u8> = pattern.iter().copied().flat_map(u16::to_le_bytes).collect();
    if raw.is_empty() || raw.len() > 32 {
        return None;
    }
    let mut skips = Vec::new();
    code.extend_from_slice(&[0x41, 0x81, 0xFB]);
    code.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    code.extend_from_slice(&[0x0F, 0x85]);
    skips.push(code.len());
    code.extend_from_slice(&[0, 0, 0, 0]);
    let mut off = 0usize;
    while off + 8 <= raw.len() {
        if off == 0 {
            code.extend_from_slice(&[0x49, 0x8B, 0x02]);
        } else {
            code.extend_from_slice(&[0x49, 0x8B, 0x42, off as u8]);
        }
        code.extend_from_slice(&[0x48, 0xB9]);
        code.extend_from_slice(&raw[off..off + 8]);
        code.extend_from_slice(&[0x48, 0x39, 0xC8, 0x0F, 0x85]);
        skips.push(code.len());
        code.extend_from_slice(&[0, 0, 0, 0]);
        off += 8;
    }
    let rest = &raw[off..];
    if rest.len() >= 4 {
        code.extend_from_slice(&[0x41, 0x8B, 0x42, off as u8, 0x3D]);
        code.extend_from_slice(&rest[..4]);
        code.extend_from_slice(&[0x0F, 0x85]);
        skips.push(code.len());
        code.extend_from_slice(&[0, 0, 0, 0]);
        off += 4;
    }
    if raw.len() - off == 2 {
        code.extend_from_slice(&[0x41, 0x0F, 0xB7, 0x42, off as u8, 0x66, 0x3D]);
        code.extend_from_slice(&raw[off..off + 2]);
        code.extend_from_slice(&[0x0F, 0x85]);
        skips.push(code.len());
        code.extend_from_slice(&[0, 0, 0, 0]);
    }
    code.extend_from_slice(&[0x48, 0xBA]);
    code.extend_from_slice(&handle.to_le_bytes());
    code.extend_from_slice(&[0xE9]);
    let jmp_dup = code.len();
    code.extend_from_slice(&[0, 0, 0, 0]);
    let skip = code.len();
    for at in skips {
        let rel = i32::try_from(skip as isize - (at as isize + 4)).expect("volume skip");
        code[at..at + 4].copy_from_slice(&rel.to_le_bytes());
    }
    Some(jmp_dup)
}

const NUL_FOLD_MASK: u64 = 0xFFDF_FFDF_FFDF_FFFF;
const NUL_SUFFIX: u64 = 0x004C_0055_004E_005C;

enum Jump {
    Original,
    Match,
    DupFail,
    NoIos,
    Deny,
}

/// `rcx` is UTF-16 units. `edx` is the byte length. Returns `eax` 1 when
/// the leaf name is `.env` in any ASCII case.
///
/// The final component is cut at the first `:`, so `name::$DATA` is `name`.
pub(crate) fn dotenv_match_code() -> Vec<u8> {
    let mut code = Vec::new();
    let mut sites: Vec<(usize, &'static str)> = Vec::new();
    let mut labels: Vec<(&'static str, usize)> = Vec::new();
    let jcc =
        |code: &mut Vec<u8>, sites: &mut Vec<(usize, &'static str)>, op: u8, dest: &'static str| {
            code.extend_from_slice(&[0x0F, op]);
            let at = code.len();
            code.extend_from_slice(&[0, 0, 0, 0]);
            sites.push((at, dest));
        };
    let mark = |labels: &mut Vec<(&'static str, usize)>, name: &'static str, at: usize| {
        labels.push((name, at));
    };
    // Empty or odd lengths are not a UTF-16 leaf.
    code.extend_from_slice(&[0x31, 0xC0, 0x85, 0xD2]);
    jcc(&mut code, &mut sites, 0x84, "no");
    code.extend_from_slice(&[0xF6, 0xC2, 0x01]);
    jcc(&mut code, &mut sites, 0x85, "no");
    // r8 = end, r9 = leaf start, r10 = cursor.
    code.extend_from_slice(&[
        0x4C, 0x8B, 0xC1, 0x49, 0x01, 0xD0, 0x4C, 0x8B, 0xC9, 0x4C, 0x8B, 0xD1,
    ]);
    mark(&mut labels, "sep", code.len());
    code.extend_from_slice(&[0x4D, 0x3B, 0xD0]);
    jcc(&mut code, &mut sites, 0x83, "colon");
    code.extend_from_slice(&[0x41, 0x0F, 0xB7, 0x02, 0x66, 0x83, 0xF8, 0x5C]);
    jcc(&mut code, &mut sites, 0x84, "mark");
    code.extend_from_slice(&[0x66, 0x83, 0xF8, 0x2F]);
    jcc(&mut code, &mut sites, 0x85, "advance");
    mark(&mut labels, "mark", code.len());
    code.extend_from_slice(&[0x4D, 0x8D, 0x4A, 0x02]);
    mark(&mut labels, "advance", code.len());
    code.extend_from_slice(&[0x49, 0x83, 0xC2, 0x02, 0xE9]);
    let back = code.len();
    code.extend_from_slice(&[0, 0, 0, 0]);
    sites.push((back, "sep"));
    mark(&mut labels, "colon", code.len());
    code.extend_from_slice(&[0x4D, 0x89, 0xCA]);
    mark(&mut labels, "colon_loop", code.len());
    code.extend_from_slice(&[0x4D, 0x3B, 0xD0]);
    jcc(&mut code, &mut sites, 0x83, "check");
    code.extend_from_slice(&[0x41, 0x0F, 0xB7, 0x02, 0x66, 0x83, 0xF8, 0x3A]);
    jcc(&mut code, &mut sites, 0x85, "colon_next");
    code.extend_from_slice(&[0x4D, 0x89, 0xD0, 0xE9]);
    let cut = code.len();
    code.extend_from_slice(&[0, 0, 0, 0]);
    sites.push((cut, "check"));
    mark(&mut labels, "colon_next", code.len());
    code.extend_from_slice(&[0x49, 0x83, 0xC2, 0x02, 0xE9]);
    let colon_back = code.len();
    code.extend_from_slice(&[0, 0, 0, 0]);
    sites.push((colon_back, "colon_loop"));
    mark(&mut labels, "check", code.len());
    code.extend_from_slice(&[0x4C, 0x89, 0xC0, 0x4C, 0x29, 0xC8, 0x48, 0x83, 0xF8, 0x08]);
    jcc(&mut code, &mut sites, 0x85, "no");
    code.extend_from_slice(&[0x41, 0x0F, 0xB7, 0x01, 0x66, 0x83, 0xF8, 0x2E]);
    jcc(&mut code, &mut sites, 0x85, "no");
    for (disp, letter) in [(2u8, b'e'), (4, b'n'), (6, b'v')] {
        code.extend_from_slice(&[0x41, 0x0F, 0xB7, 0x41, disp]);
        code.extend_from_slice(&[0xF7, 0xC0, 0x00, 0xFF, 0x00, 0x00]);
        jcc(&mut code, &mut sites, 0x85, "no");
        code.extend_from_slice(&[0x0C, 0x20, 0x3C, letter]);
        jcc(&mut code, &mut sites, 0x85, "no");
    }
    code.extend_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]);
    mark(&mut labels, "no", code.len());
    code.extend_from_slice(&[0x31, 0xC0, 0xC3]);
    for (at, name) in sites {
        let dest = labels
            .iter()
            .find(|(label, _)| *label == name)
            .map(|(_, at)| *at)
            .expect(name);
        patch_near(&mut code, at, dest);
    }
    code
}

fn patch_near(code: &mut [u8], at: usize, dest: usize) {
    let rel = i32::try_from(dest as isize - (at as isize + 4)).expect("near");
    code[at..at + 4].copy_from_slice(&rel.to_le_bytes());
}

/// Deny a `.env` leaf, then run the original `NtCreateFile` syscall.
///
/// `devices` is `(DuplicateHandle, handle, exact UTF-16 name)`. An empty
/// list is the dotenv-only cave. A name is duplicated and returned
/// without the syscall. `DuplicateHandle` failure falls through.
/// The NUL rewrite is not included: a null duplicate handle would be
/// called for `NUL`.
#[allow(dead_code)]
pub(crate) fn dotenv_syscall_hook(syscall: u32, devices: &[(u64, u64, &[u16])]) -> Vec<u8> {
    let mut next = Vec::with_capacity(12);
    next.extend_from_slice(&[0x4C, 0x8B, 0xD1, 0xB8]);
    next.extend_from_slice(&syscall.to_le_bytes());
    next.extend_from_slice(&[0x0F, 0x05, 0xC3]);
    if !devices.iter().any(device_is_usable) {
        return deny_env_then(&next);
    }
    deny_env_with_devices(&next, devices)
}

fn device_is_usable(device: &(u64, u64, &[u16])) -> bool {
    device.0 != 0 && device.1 != 0 && !device.2.is_empty()
}

/// Same `.env` deny as [`deny_env_then`], then an exact device match.
#[allow(dead_code)]
fn deny_env_with_devices(next: &[u8], devices: &[(u64, u64, &[u16])]) -> Vec<u8> {
    let mut code = Vec::new();
    let mut jumps = Vec::new();
    let jcc = |code: &mut Vec<u8>, jumps: &mut Vec<(usize, bool)>, op: u8| {
        code.extend_from_slice(&[0x0F, op]);
        let at = code.len();
        code.extend_from_slice(&[0, 0, 0, 0]);
        jumps.push((at, false));
    };
    code.extend_from_slice(&[0x53, 0x56, 0x57, 0x41, 0x54]);
    code.extend_from_slice(&[
        0x48, 0x89, 0xCB, 0x48, 0x89, 0xD6, 0x4C, 0x89, 0xC7, 0x4D, 0x89, 0xCC,
    ]);
    code.extend_from_slice(&[0x48, 0x85, 0xFF]);
    jcc(&mut code, &mut jumps, 0x84);
    code.extend_from_slice(&[0x48, 0x8B, 0x47, 0x10, 0x48, 0x85, 0xC0]);
    jcc(&mut code, &mut jumps, 0x84);
    code.extend_from_slice(&[0x0F, 0xB7, 0x10, 0x83, 0xFA, 0x08]);
    jcc(&mut code, &mut jumps, 0x82);
    code.extend_from_slice(&[0x48, 0x8B, 0x48, 0x08, 0x48, 0x85, 0xC9]);
    jcc(&mut code, &mut jumps, 0x84);
    code.push(0xE8);
    let call_at = code.len();
    code.extend_from_slice(&[0, 0, 0, 0]);
    code.extend_from_slice(&[0x85, 0xC0, 0x0F, 0x85]);
    let deny_jump = code.len();
    code.extend_from_slice(&[0, 0, 0, 0]);
    jumps.push((deny_jump, true));
    // Object name is still in the saved attributes. Exact match uses r10/r11.
    code.extend_from_slice(&[0x4C, 0x8B, 0x57, 0x10, 0x45, 0x0F, 0xB7, 0x1A, 0x4D, 0x8B, 0x52, 0x08]);
    let mut volume_jumps = Vec::new();
    let mut duplicate = 0u64;
    let mut raw_names = Vec::new();
    for device in devices {
        if !device_is_usable(device) {
            continue;
        }
        let Some(site) = emit_volume_match(&mut code, device.1, device.2) else {
            continue;
        };
        if duplicate == 0 {
            duplicate = device.0;
        }
        volume_jumps.push(site);
        raw_names.extend(device.2.iter().copied().flat_map(u16::to_le_bytes));
    }
    code.push(0xE9);
    let skip_dup = code.len();
    code.extend_from_slice(&[0, 0, 0, 0]);
    let dup_body = code.len();
    code.extend_from_slice(&[
        0x48, 0x83, 0xEC, 0x40, // sub rsp, 0x40
        0x48, 0xC7, 0xC1, 0xFF, 0xFF, 0xFF, 0xFF, // mov rcx, -1
        0x49, 0xC7, 0xC0, 0xFF, 0xFF, 0xFF, 0xFF, // mov r8, -1
        0x49, 0x89, 0xD9, // mov r9, rbx
        0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xC7, 0x44, 0x24, 0x28, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xC7, 0x44, 0x24, 0x30, 0x02, 0x00, 0x00, 0x00,
        0x48, 0xB8,
    ]);
    code.extend_from_slice(&duplicate.to_le_bytes());
    code.extend_from_slice(&[0xFF, 0xD0, 0x85, 0xC0, 0x0F, 0x84]);
    let je_fail = code.len();
    code.extend_from_slice(&[0, 0, 0, 0]);
    code.extend_from_slice(&[0x4D, 0x85, 0xE4, 0x0F, 0x84]);
    let je_no_ios = code.len();
    code.extend_from_slice(&[0, 0, 0, 0]);
    code.extend_from_slice(&[
        0x49, 0xC7, 0x04, 0x24, 0x00, 0x00, 0x00, 0x00,
        0x49, 0xC7, 0x44, 0x24, 0x08, 0x01, 0x00, 0x00, 0x00,
    ]);
    let no_ios = code.len();
    code.extend_from_slice(&[
        0x31, 0xC0, 0x48, 0x83, 0xC4, 0x40, 0x41, 0x5C, 0x5F, 0x5E, 0x5B, 0xC3,
    ]);
    let dup_fail = code.len();
    code.extend_from_slice(&[0x48, 0x83, 0xC4, 0x40]);
    let restore = code.len();
    code.extend_from_slice(&[
        0x48, 0x89, 0xD9, 0x48, 0x89, 0xF2, 0x49, 0x89, 0xF8, 0x4D, 0x89, 0xE1,
    ]);
    code.extend_from_slice(&[0x41, 0x5C, 0x5F, 0x5E, 0x5B, 0xE9]);
    let next_jump = code.len();
    code.extend_from_slice(&[0, 0, 0, 0]);
    let deny = code.len();
    code.extend_from_slice(&[
        0xB8, 0x22, 0x00, 0x00, 0xC0, 0x41, 0x5C, 0x5F, 0x5E, 0x5B, 0xC3,
    ]);
    let match_at = code.len();
    code.extend_from_slice(&dotenv_match_code());
    let next_at = code.len();
    code.extend_from_slice(next);
    let call_rel = i32::try_from(match_at as isize - (call_at as isize + 4)).expect("env call");
    code[call_at..call_at + 4].copy_from_slice(&call_rel.to_le_bytes());
    let next_rel = i32::try_from(next_at as isize - (next_jump as isize + 4)).expect("env next");
    code[next_jump..next_jump + 4].copy_from_slice(&next_rel.to_le_bytes());
    let skip_rel = i32::try_from(restore as isize - (skip_dup as isize + 4)).expect("skip dup");
    code[skip_dup..skip_dup + 4].copy_from_slice(&skip_rel.to_le_bytes());
    for (at, is_deny) in jumps {
        let dest = if is_deny { deny } else { restore };
        let rel = i32::try_from(dest as isize - (at as isize + 4)).expect("env jump");
        code[at..at + 4].copy_from_slice(&rel.to_le_bytes());
    }
    let fail_rel = i32::try_from(dup_fail as isize - (je_fail as isize + 4)).expect("dup fail");
    code[je_fail..je_fail + 4].copy_from_slice(&fail_rel.to_le_bytes());
    let ios_rel = i32::try_from(no_ios as isize - (je_no_ios as isize + 4)).expect("no ios");
    code[je_no_ios..je_no_ios + 4].copy_from_slice(&ios_rel.to_le_bytes());
    for at in volume_jumps {
        let rel = i32::try_from(dup_body as isize - (at as isize + 4)).expect("device jump");
        code[at..at + 4].copy_from_slice(&rel.to_le_bytes());
    }
    code.extend_from_slice(&raw_names);
    code
}

/// Environment block with `WORKPEN_KSEC` and `WORKPEN_CNG` removed.
///
/// The launcher passes this block to the native image. The handle
/// number stays in the launcher only.
#[allow(dead_code)]
pub(crate) fn environment_without_device_handles(block: &[u16]) -> Vec<u16> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < block.len() {
        if block[i] == 0 {
            break;
        }
        let start = i;
        while i < block.len() && block[i] != 0 {
            i += 1;
        }
        let entry = &block[start..i];
        if i < block.len() {
            i += 1;
        }
        if !device_handle_env_entry(entry) {
            out.extend_from_slice(entry);
            out.push(0);
        }
    }
    if out.is_empty() {
        out.push(0);
    }
    out.push(0);
    out
}

fn device_handle_env_entry(entry: &[u16]) -> bool {
    let Some(eq) = entry.iter().position(|unit| *unit == u16::from(b'=')) else {
        return false;
    };
    let name = String::from_utf16_lossy(&entry[..eq]);
    name.eq_ignore_ascii_case("WORKPEN_KSEC") || name.eq_ignore_ascii_case("WORKPEN_CNG")
}

/// Deny a final `.env` name, then run `next` with the original arguments.
///
/// The MXC MSYS launcher replaces `NtCreateFile` with the pipe rewrite
/// only. That image is the one that opens the file.
#[allow(dead_code)]
pub(crate) fn deny_env_then(next: &[u8]) -> Vec<u8> {
    let mut code = Vec::new();
    let mut jumps = Vec::new();
    let jcc = |code: &mut Vec<u8>, jumps: &mut Vec<(usize, bool)>, op: u8| {
        code.extend_from_slice(&[0x0F, op]);
        let at = code.len();
        code.extend_from_slice(&[0, 0, 0, 0]);
        jumps.push((at, false));
    };
    code.extend_from_slice(&[0x53, 0x56, 0x57, 0x41, 0x54]);
    code.extend_from_slice(&[
        0x48, 0x89, 0xCB, 0x48, 0x89, 0xD6, 0x4C, 0x89, 0xC7, 0x4D, 0x89, 0xCC,
    ]);
    code.extend_from_slice(&[0x48, 0x85, 0xFF]);
    jcc(&mut code, &mut jumps, 0x84);
    code.extend_from_slice(&[0x48, 0x8B, 0x47, 0x10, 0x48, 0x85, 0xC0]);
    jcc(&mut code, &mut jumps, 0x84);
    code.extend_from_slice(&[0x0F, 0xB7, 0x10, 0x83, 0xFA, 0x08]);
    jcc(&mut code, &mut jumps, 0x82);
    code.extend_from_slice(&[0x48, 0x8B, 0x48, 0x08, 0x48, 0x85, 0xC9]);
    jcc(&mut code, &mut jumps, 0x84);
    code.push(0xE8);
    let call_at = code.len();
    code.extend_from_slice(&[0, 0, 0, 0]);
    code.extend_from_slice(&[0x85, 0xC0]);
    code.extend_from_slice(&[0x0F, 0x85]);
    let deny_jump = code.len();
    code.extend_from_slice(&[0, 0, 0, 0]);
    jumps.push((deny_jump, true));
    let restore = code.len();
    code.extend_from_slice(&[
        0x48, 0x89, 0xD9, 0x48, 0x89, 0xF2, 0x49, 0x89, 0xF8, 0x4D, 0x89, 0xE1,
    ]);
    code.extend_from_slice(&[0x41, 0x5C, 0x5F, 0x5E, 0x5B, 0xE9]);
    let next_jump = code.len();
    code.extend_from_slice(&[0, 0, 0, 0]);
    let deny = code.len();
    code.extend_from_slice(&[
        0xB8, 0x22, 0x00, 0x00, 0xC0, 0x41, 0x5C, 0x5F, 0x5E, 0x5B, 0xC3,
    ]);
    let match_at = code.len();
    code.extend_from_slice(&dotenv_match_code());
    let next_at = code.len();
    code.extend_from_slice(next);
    let call_rel = i32::try_from(match_at as isize - (call_at as isize + 4)).expect("env call");
    code[call_at..call_at + 4].copy_from_slice(&call_rel.to_le_bytes());
    let next_rel = i32::try_from(next_at as isize - (next_jump as isize + 4)).expect("env next");
    code[next_jump..next_jump + 4].copy_from_slice(&next_rel.to_le_bytes());
    for (at, is_deny) in jumps {
        let dest = if is_deny { deny } else { restore };
        let rel = i32::try_from(dest as isize - (at as isize + 4)).expect("env jump");
        code[at..at + 4].copy_from_slice(&rel.to_le_bytes());
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    #[test]
    fn nul_suffix_matches_win32_and_nt_names() {
        assert!(names_nul_device(&units(r"\??\NUL")));
        assert!(names_nul_device(&units(r"\??\nul")));
        assert!(names_nul_device(&units(r"\Device\Null")));
        assert!(names_nul_device(&units(r"\Device\null")));
        assert!(names_nul_device(&units(r"\??\C:\NUL")));
        assert!(!names_nul_device(&units(r"\??\C:\temp\file.txt")));
        assert!(!names_nul_device(&units(r"\??\NU")));
        assert!(!names_nul_device(&[]));
    }

    #[test]
    fn nul_hook_embeds_the_handle_and_syscall() {
        let handle = 0x1111_2222_3333_4444_u64;
        let duplicate = 0x5555_6666_7777_8888_u64;
        let syscall = 0x55u32;
        let code = nul_hook_bytes(duplicate, handle, syscall);
        assert!(code.len() > 64, "{}", code.len());
        assert!(
            code.windows(8).any(|window| window == handle.to_le_bytes()),
            "handle immediate missing"
        );
        assert!(
            code.windows(8)
                .any(|window| window == duplicate.to_le_bytes()),
            "DuplicateHandle immediate missing"
        );
        assert!(
            code.windows(4)
                .any(|window| window == syscall.to_le_bytes()),
            "syscall immediate missing"
        );
        assert!(
            code.windows(8)
                .any(|window| window == NUL_SUFFIX.to_le_bytes()),
            "NUL suffix immediate missing"
        );
    }

    #[test]
    fn nul_hook_then_runs_the_follower_for_other_paths() {
        let marker = b"PIPEBODY!";
        let code = nul_hook_then(0x1111, 0x2222, &[], marker);
        let at = code
            .windows(marker.len())
            .position(|window| window == marker)
            .expect("follower missing");
        assert_eq!(at % 8, 0, "follower is not 8-aligned: {at}");
        let mut cursor = at;
        while cursor > 0 && code[cursor - 1] == 0x90 {
            cursor -= 1;
        }
        assert_eq!(&code[cursor - 5..cursor], &[0xE9, 0, 0, 0, 0]);
        assert!(
            code.windows(8)
                .any(|window| window == NUL_SUFFIX.to_le_bytes()),
            "NUL suffix immediate missing"
        );
        assert!(
            code.windows(8)
                .any(|window| window == 0x2222u64.to_le_bytes()),
            "NUL handle missing"
        );
    }

    #[test]
    fn launcher_environment_drops_the_device_handle() {
        let mut block = Vec::new();
        for entry in ["WORKPEN_KSEC=123", "PATH=C:\\Windows", "WORKPEN_CNG=9"] {
            block.extend(entry.encode_utf16());
            block.push(0);
        }
        block.push(0);
        let got = environment_without_device_handles(&block);
        let text = String::from_utf16_lossy(&got);
        assert!(text.contains("PATH=C:\\Windows"), "{text}");
        assert!(!text.contains("WORKPEN_KSEC"), "{text}");
        assert!(!text.contains("WORKPEN_CNG"), "{text}");
        assert!(got.ends_with(&[0, 0]), "{got:?}");
    }

    #[cfg(windows)]
    #[test]
    fn dotenv_syscall_hook_duplicates_ksec_and_skips_other_names() {
        let raw: Vec<u8> = r"\Device\KsecDD"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(raw.len(), 28);
        let empty = dotenv_syscall_hook(0x1111_1111, &[]);
        assert!(
            !empty.windows(raw.len()).any(|window| window == raw.as_slice()),
            "empty cave must not embed KsecDD"
        );

        unsafe extern "system" {
            fn CreateEventW(
                attrs: *mut core::ffi::c_void,
                manual: i32,
                initial: i32,
                name: *const u16,
            ) -> *mut core::ffi::c_void;
            fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
            fn GetModuleHandleW(name: *const u16) -> *mut core::ffi::c_void;
            fn GetProcAddress(
                module: *mut core::ffi::c_void,
                name: *const u8,
            ) -> *mut core::ffi::c_void;
            fn VirtualAlloc(addr: *mut u8, size: usize, kind: u32, prot: u32) -> *mut u8;
            fn VirtualFree(addr: *mut u8, size: usize, kind: u32) -> i32;
        }
        let event = unsafe { CreateEventW(std::ptr::null_mut(), 1, 0, std::ptr::null()) };
        assert!(!event.is_null(), "CreateEventW");
        let module_name: Vec<u16> = "kernel32.dll"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let module = unsafe { GetModuleHandleW(module_name.as_ptr()) };
        let duplicate = unsafe { GetProcAddress(module, c"DuplicateHandle".as_ptr().cast()) };
        assert!(!duplicate.is_null(), "DuplicateHandle");
        let name: Vec<u16> = r"\Device\KsecDD".encode_utf16().collect();
        let devices = [(duplicate as u64, event as u64, name.as_slice())];
        let mut code = dotenv_syscall_hook(0x1111_1111, &devices);
        assert!(
            code.windows(raw.len()).any(|window| window == raw.as_slice()),
            "cave is missing the 28 UTF-16 bytes of KsecDD"
        );
        let syscall = code
            .windows(2)
            .position(|window| window == [0x0F, 0x05])
            .expect("syscall follower");
        code[syscall] = 0x90;
        code[syscall + 1] = 0x90;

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
        let page = unsafe { VirtualAlloc(std::ptr::null_mut(), code.len(), 0x3000, 0x40) };
        assert!(!page.is_null(), "VirtualAlloc");
        unsafe { std::ptr::copy_nonoverlapping(code.as_ptr(), page, code.len()) };
        let func: unsafe extern "system" fn(
            *mut *mut core::ffi::c_void,
            u32,
            *const Object,
            *mut u8,
        ) -> u32 = unsafe { std::mem::transmute(page) };
        let call = |text: &str| {
            let units: Vec<u16> = text.encode_utf16().collect();
            let bytes = u16::try_from(units.len() * 2).unwrap();
            let name = Name {
                len: bytes,
                max: bytes,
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
            let mut handle = std::ptr::null_mut();
            let status = unsafe { func(&mut handle, 0, &object, std::ptr::null_mut()) };
            (status, handle)
        };
        let (status, handle) = call(r"\Device\KsecDD");
        assert_eq!(status, 0, "KsecDD status {status:#x}");
        assert!(!handle.is_null(), "KsecDD did not duplicate");
        assert_ne!(handle, event);
        unsafe { CloseHandle(handle) };
        let (status, handle) = call(r"\Device\KsecDD\extra");
        assert_eq!(status, 0x1111_1111, "longer name reached the device path");
        assert!(handle.is_null(), "longer name duplicated");
        let (status, handle) = call(r"\??\C:\repo\file.rs");
        assert_eq!(status, 0x1111_1111, "file.rs status {status:#x}");
        assert!(handle.is_null(), "file.rs duplicated");
        let (status, handle) = call(r"\??\C:\repo\.env");
        assert_eq!(status, 0xC000_0022, ".env status {status:#x}");
        assert!(handle.is_null(), ".env duplicated");
        unsafe {
            VirtualFree(page, 0, 0x8000);
            CloseHandle(event);
        }
    }
}
