// Stock MSYS creates `\BaseNamedObjects\<shared id>-<install key>` and
// `\Sessions\BNOLINKS\<session>\<same leaf>`. An AppContainer cannot
// create in that global directory. A DACL that only names Everyone is
// deny-all for the package SID. The hook applies the Cygwin AppContainer
// behavior from outside the DLL: a relative leaf under the private
// named-object directory. Pipe names for an AppContainer go under that
// package's session directory. `LOCAL\` is the fallback when the
// package path is unavailable.

use std::collections::HashMap;

/// One ntdll hook cave. The pipe rewrite stores the AppContainer
/// session prefix and a scratch name, which does not fit in one page.
pub(crate) const HOOK_CAVE_BYTES: usize = 0x4000;

const SCRATCH_BYTES: usize = 1200;

/// Rights stored on objects the hook creates for MSYS: file, directory,
/// section, and event access. Generic bits alone are not enough for the
/// package check.
pub(crate) const OBJECT_ACE_MASK: u32 = 0x1000_0000 | 0x001F_01FF | 0x0002_000F | 0x000F_001F | 0x001F_0003;

const BASE: &str = "\\BaseNamedObjects\\";
const BNOLINKS: &str = "\\Sessions\\BNOLINKS\\";
const SESSIONS: &str = "\\Sessions\\";
const SESSION_MARK: &str = "Session-";
const LOCAL: &str = "LOCAL\\";
const DOS_PIPE: &str = "\\??\\PIPE\\";
const NT_PIPE: &str = "\\Device\\NamedPipe\\";

pub(crate) fn sd_replace_shellcode(sd: u64, syscall: u32) -> Vec<u8> {
    let mut code = sd_replace_prefix(sd);
    code.extend_from_slice(&syscall_tail(syscall));
    code
}

/// Named sections get `sd`. `SEC_IMAGE` is the sixth argument and stays
/// on the real descriptor so the loader can map `\KnownDlls`.
pub(crate) fn section_sd_shellcode(sd: u64, syscall: u32) -> Vec<u8> {
    let replace = sd_replace_prefix(sd);
    let skip = u8::try_from(replace.len()).expect("section hook fits in a rel8");
    let mut code = vec![
        0x8B, 0x44, 0x24, 0x30, // mov eax, [rsp+30h]
        0xA9, 0x00, 0x00, 0x00, 0x01, // test eax, SEC_IMAGE
        0x75, skip, // jnz syscall setup
    ];
    code.extend_from_slice(&replace);
    code.extend_from_slice(&syscall_tail(syscall));
    code
}

/// `NtCreateEvent` from `CreateEvent(NULL, ...)` passes a null object
/// attributes pointer. An AppContainer cannot create that event, and the
/// pipe write then fails with access denied. A null pointer uses
/// `attributes`, which must be writable and already have its length set.
#[allow(dead_code)]
pub(crate) fn event_sd_shellcode(sd: u64, attributes: u64, syscall: u32) -> Vec<u8> {
    let mut code = vec![
        0x4D, 0x85, 0xC0, // test r8, r8
        0x75, 0x0A, // jnz over the stand-in attributes
        0x49, 0xB8,
    ];
    code.extend_from_slice(&attributes.to_le_bytes());
    code.extend_from_slice(&[0x48, 0xB8]);
    code.extend_from_slice(&sd.to_le_bytes());
    code.extend_from_slice(&[
        0x49, 0x89, 0x40, 0x20, // mov [r8+20h], rax
    ]);
    code.extend_from_slice(&syscall_tail(syscall));
    code
}

fn sd_replace_prefix(sd: u64) -> Vec<u8> {
    let mut code = vec![
        0x4D, 0x85, 0xC0, // test r8, r8
        0x74, 0x0E, // jz to the syscall setup
        0x48, 0xB8, // mov rax, imm64
    ];
    code.extend_from_slice(&sd.to_le_bytes());
    code.extend_from_slice(&[
        0x49, 0x89, 0x40, 0x20, // mov [r8+20h], rax
    ]);
    code
}

fn syscall_tail(syscall: u32) -> Vec<u8> {
    let mut code = vec![
        0x4C, 0x8B, 0xD1, // mov r10, rcx
        0xB8, // mov eax, imm32
    ];
    code.extend_from_slice(&syscall.to_le_bytes());
    code.extend_from_slice(&[0x0F, 0x05, 0xC3]);
    code
}

pub(crate) fn directory_retarget_shellcode(root: u64, sd: u64, syscall: u32) -> Vec<u8> {
    let mut asm = Emit::default();
    asm.prologue();
    asm.test_r8();
    asm.jz("done");
    asm.mov_rax_imm(sd);
    asm.mov_r8_disp_rax(0x20);
    asm.mov_rax_imm(root);
    asm.test_rax();
    asm.jz("done");
    asm.cmp_r8_root_null();
    asm.jne("done");
    asm.load_name();
    asm.jb("done");

    let base_bytes = byte_len(BASE);
    asm.cmp_r12d_imm(base_bytes);
    asm.jbe("bnolinks");
    asm.cmp_prefix(BASE, true, "apply_strip", "bnolinks");

    asm.label("bnolinks");
    let bno_bytes = byte_len(BNOLINKS);
    asm.cmp_r12d_imm(bno_bytes);
    asm.jbe("session_bno");
    asm.cmp_prefix(BNOLINKS, true, "bno_scan", "session_bno");
    asm.label("bno_scan");
    asm.mov_eax_r12d();
    asm.sub_eax_imm(bno_bytes);
    asm.scan_digits("session_bno", "session_copy");

    asm.label("session_bno");
    let sessions_bytes = byte_len(SESSIONS);
    asm.cmp_r12d_imm(sessions_bytes);
    asm.jbe("done");
    asm.cmp_prefix(SESSIONS, true, "session_scan", "done");
    asm.label("session_scan");
    asm.mov_eax_r12d();
    asm.sub_eax_imm(sessions_bytes);
    asm.scan_digits("done", "check_base");
    asm.label("check_base");
    // The digit scan consumed the slash that begins `\BaseNamedObjects\`.
    asm.buf.extend_from_slice(&[0x49, 0x83, 0xEA, 0x02]); // sub r10, 2
    asm.buf.extend_from_slice(&[0x83, 0xC0, 0x02]); // add eax, 2
    let base_only = byte_len(BASE);
    asm.cmp_eax_imm(base_only);
    asm.jbe("done");
    asm.cmp_prefix(BASE, false, "apply_strip", "done");

    asm.jmp("done");
    asm.label("apply_strip");
    asm.apply_strip();
    asm.jmp("set_root");

    asm.label("session_copy");
    asm.session_copy();
    asm.jmp("set_root");

    asm.label("set_root");
    asm.mov_rax_imm(root);
    asm.mov_r8_disp_rax(0x08);
    asm.jmp("done");

    asm.label("done");
    asm.epilogue(syscall);
    asm.finish()
}

/// `GetAppContainerNamedObjectPath` omits the session. Pipe creates need it.
pub(crate) fn appcontainer_pipe_prefix(path: &str, session: u32) -> String {
    let path = path.trim_matches('\\');
    if path.starts_with("Sessions\\") {
        format!("{path}\\")
    } else {
        format!(r"Sessions\{session}\{path}\")
    }
}

pub(crate) fn pipe_local_shellcode(prefix: &str, sd: u64, syscall: u32) -> Vec<u8> {
    pipe_name_shellcode(prefix, sd, syscall, true)
}

/// Rewrite an `NtCreateFile` / `NtOpenFile` pipe path, then perform that
/// file syscall. The create hook only changes `NtCreateNamedPipeFile`.
/// MSYS opens the write end under the original name, which is not there.
pub(crate) fn pipe_open_shellcode(prefix: &str, syscall: u32) -> Vec<u8> {
    pipe_name_shellcode(prefix, 0, syscall, false)
}

fn pipe_name_shellcode(prefix: &str, sd: u64, syscall: u32, create: bool) -> Vec<u8> {
    let mut asm = Emit::default();
    asm.pipe_prefix = if prefix.is_empty() {
        LOCAL.to_string()
    } else {
        prefix.to_string()
    };
    asm.prologue();
    asm.set_use_nt(0);
    asm.test_r8();
    asm.jz("done");
    // The signal pipe's user SID cannot create a pipe here. The data
    // pipe's null DACL cannot either. Both creates get this descriptor.
    if create && sd != 0 {
        asm.mov_rax_imm(sd);
        asm.mov_r8_disp_rax(0x20);
    }
    asm.load_name();
    asm.jb("done");
    asm.movzx_eax_word_rbx();
    asm.cmp_eax_imm(u32::from(b'\\'));
    asm.jne("relative");

    let dos_bytes = byte_len(DOS_PIPE);
    asm.cmp_r12d_imm(dos_bytes);
    asm.jbe("done");
    asm.cmp_prefix(DOS_PIPE, true, "after_dos", "try_nt");
    asm.label("after_dos");
    asm.mov_edx_imm(dos_bytes);
    asm.overwrite_prefix(DOS_PIPE);
    // The child's `\??` device map does not contain this pipe prefix.
    // `\Device\NamedPipe` is the same object the helper can create.
    asm.set_use_nt(1);
    asm.mov_eax_r12d();
    asm.sub_eax_imm(dos_bytes);
    asm.insert_local_unless_present();

    asm.label("try_nt");
    let nt_bytes = byte_len(NT_PIPE);
    asm.cmp_r12d_imm(nt_bytes);
    asm.jbe("done");
    asm.cmp_prefix(NT_PIPE, true, "after_nt", "done");
    asm.label("after_nt");
    asm.mov_edx_imm(nt_bytes);
    asm.overwrite_prefix(NT_PIPE);
    asm.mov_eax_r12d();
    asm.sub_eax_imm(nt_bytes);
    asm.insert_local_unless_present();

    asm.label("relative");
    // The leaf is relative to the NPFS root. That root cannot create
    // the package directory, and MSYS retries access denied forever.
    // Use the absolute name the signal pipe already creates.
    asm.xor_edx();
    asm.set_use_nt(1);
    let prefix = asm.inserted_prefix().to_string();
    let prefix_bytes = byte_len(&prefix);
    asm.cmp_r12d_imm(prefix_bytes);
    asm.jb("rewrite");
    asm.cmp_prefix(&prefix, true, "done", "rewrite");

    asm.label("rewrite");
    // The rewritten name is the original plus the inserted prefix.
    // A longer source would write past the scratch buffer.
    let room = u32::try_from(SCRATCH_BYTES)
        .expect("scratch")
        .saturating_sub(
            prefix_bytes
                .saturating_add(2)
                .saturating_add(byte_len(NT_PIPE)),
        );
    asm.cmp_r12d_imm(room);
    asm.ja("done");
    asm.rewrite_with_local();
    asm.jmp("done");

    asm.label("done");
    // The server parameters have to stay as MSYS set them. Replacing
    // them makes the following CreateFile of the write end return
    // access denied.
    asm.epilogue(syscall);
    asm.label("copy_bytes");
    asm.copy_bytes();
    asm.finish()
}

fn wchar_count(text: &str) -> u32 {
    u32::try_from(text.encode_utf16().count()).expect("prefix")
}

fn byte_len(text: &str) -> u32 {
    wchar_count(text) * 2
}

fn utf16_bytes(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(|unit| unit.to_le_bytes()).collect()
}

#[derive(Default)]
struct Emit {
    buf: Vec<u8>,
    labels: Vec<(String, usize)>,
    jumps: Vec<(usize, String)>,
    leas: Vec<(usize, String, &'static [u8])>,
    data: Vec<(String, Vec<u8>)>,
    pipe_prefix: String,
}

impl Emit {
    fn prologue(&mut self) {
        // rdx and r9 are syscall arguments. The body uses them as
        // scratch. Restore them or NtCreateNamedPipeFile loses the
        // access mask and the I/O status block.
        self.buf.extend_from_slice(&[
            0x53, // push rbx
            0x56, // push rsi
            0x41, 0x54, // push r12
            0x51, // push rcx
            0x52, // push rdx
            0x41, 0x51, // push r9
        ]);
    }

    fn epilogue(&mut self, syscall: u32) {
        self.buf.extend_from_slice(&[
            0x41, 0x59, // pop r9
            0x5A, // pop rdx
            0x59, // pop rcx
            0x41, 0x5C, // pop r12
            0x5E, // pop rsi
            0x5B, // pop rbx
            0x4C, 0x8B, 0xD1, // mov r10, rcx
            0xB8, // mov eax, imm32
        ]);
        self.buf.extend_from_slice(&syscall.to_le_bytes());
        self.buf.extend_from_slice(&[0x0F, 0x05, 0xC3]); // syscall; ret
    }

    fn test_r8(&mut self) {
        self.buf.extend_from_slice(&[0x4D, 0x85, 0xC0]);
    }



    fn test_rax(&mut self) {
        self.buf.extend_from_slice(&[0x48, 0x85, 0xC0]);
    }

    fn cmp_r8_root_null(&mut self) {
        self.buf.extend_from_slice(&[0x49, 0x83, 0x78, 0x08, 0x00]);
    }

    fn load_name(&mut self) {
        // rsi = ObjectName. Skip when the name, its buffer, or its length is empty.
        self.buf.extend_from_slice(&[
            0x49, 0x8B, 0x70, 0x10, // mov rsi, [r8+10h]
            0x48, 0x85, 0xF6, // test rsi, rsi
            0x0F, 0x84,
        ]);
        self.jumps.push((self.buf.len(), "done".to_string()));
        self.buf.extend_from_slice(&[0, 0, 0, 0]);
        self.buf.extend_from_slice(&[
            0x48, 0x8B, 0x5E, 0x08, // mov rbx, [rsi+8]
            0x48, 0x85, 0xDB, // test rbx, rbx
            0x0F, 0x84,
        ]);
        self.jumps.push((self.buf.len(), "done".to_string()));
        self.buf.extend_from_slice(&[0, 0, 0, 0]);
        self.buf.extend_from_slice(&[
            0x44, 0x0F, 0xB7, 0x26, // movzx r12d, word [rsi]
            0x41, 0x83, 0xFC, 0x02, // cmp r12d, 2
        ]);
    }

    fn mov_rax_imm(&mut self, value: u64) {
        self.buf.push(0x48);
        self.buf.push(0xB8);
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    fn mov_r8_disp_rax(&mut self, disp: u8) {
        self.buf.extend_from_slice(&[0x49, 0x89, 0x40, disp]);
    }

    fn mov_eax_r12d(&mut self) {
        self.buf.extend_from_slice(&[0x44, 0x89, 0xE0]);
    }

    fn movzx_eax_word_rbx(&mut self) {
        self.buf.extend_from_slice(&[0x0F, 0xB7, 0x03]);
    }

    fn xor_edx(&mut self) {
        self.buf.extend_from_slice(&[0x31, 0xD2]);
    }

    fn mov_edx_imm(&mut self, value: u32) {
        self.buf.push(0xBA);
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    fn cmp_r12d_imm(&mut self, value: u32) {
        if value <= 127 {
            self.buf.extend_from_slice(&[0x41, 0x83, 0xFC, value as u8]);
        } else {
            self.buf.extend_from_slice(&[0x41, 0x81, 0xFC]);
            self.buf.extend_from_slice(&value.to_le_bytes());
        }
    }

    fn cmp_eax_imm(&mut self, value: u32) {
        if value <= 127 {
            self.buf.extend_from_slice(&[0x83, 0xF8, value as u8]);
        } else {
            self.buf.push(0x3D);
            self.buf.extend_from_slice(&value.to_le_bytes());
        }
    }

    fn add_eax_imm(&mut self, value: u32) {
        if value <= 127 {
            self.buf.extend_from_slice(&[0x83, 0xC0, value as u8]);
        } else {
            self.buf.push(0x05);
            self.buf.extend_from_slice(&value.to_le_bytes());
        }
    }

    fn sub_eax_imm(&mut self, value: u32) {
        if value <= 127 {
            self.buf.extend_from_slice(&[0x83, 0xE8, value as u8]);
        } else {
            self.buf.push(0x2D);
            self.buf.extend_from_slice(&value.to_le_bytes());
        }
    }

    fn label(&mut self, name: &str) {
        assert!(
            !self.labels.iter().any(|(have, _)| have == name),
            "duplicate label {name}"
        );
        self.labels.push((name.to_string(), self.buf.len()));
    }

    fn jmp(&mut self, target: &str) {
        self.buf.push(0xE9);
        self.jumps.push((self.buf.len(), target.to_string()));
        self.buf.extend_from_slice(&[0, 0, 0, 0]);
    }

    fn jcc(&mut self, opcode: u8, target: &str) {
        self.buf.push(0x0F);
        self.buf.push(opcode);
        self.jumps.push((self.buf.len(), target.to_string()));
        self.buf.extend_from_slice(&[0, 0, 0, 0]);
    }

    fn jz(&mut self, target: &str) {
        self.jcc(0x84, target);
    }

    fn jne(&mut self, target: &str) {
        self.jcc(0x85, target);
    }

    fn jbe(&mut self, target: &str) {
        self.jcc(0x86, target);
    }

    fn jb(&mut self, target: &str) {
        self.jcc(0x82, target);
    }

    fn ja(&mut self, target: &str) {
        self.jcc(0x87, target);
    }

    fn call(&mut self, target: &str) {
        self.buf.push(0xE8);
        self.jumps.push((self.buf.len(), target.to_string()));
        self.buf.extend_from_slice(&[0, 0, 0, 0]);
    }

    fn lea(&mut self, opcode: &'static [u8], data: &str) {
        self.buf.extend_from_slice(opcode);
        self.leas
            .push((self.buf.len(), data.to_string(), opcode));
        self.buf.extend_from_slice(&[0, 0, 0, 0]);
        self.ensure_data(data);
    }

    fn ensure_data(&mut self, name: &str) {
        if self.data.iter().any(|(have, _)| have == name) {
            return;
        }
        let bytes = match name {
            "base" => utf16_bytes(BASE),
            "bnolinks" => utf16_bytes(BNOLINKS),
            "sessions" => utf16_bytes(SESSIONS),
            "session_mark" => utf16_bytes(SESSION_MARK),
            "local" => utf16_bytes(if self.pipe_prefix.is_empty() {
                LOCAL
            } else {
                &self.pipe_prefix
            }),
            "dos_pipe" => utf16_bytes(DOS_PIPE),
            "nt_pipe" => utf16_bytes(NT_PIPE),
            "scratch_us" => vec![0u8; 16],
            "scratch_buf" => vec![0u8; SCRATCH_BYTES],
            "use_nt" => vec![0u8; 8],
            other => panic!("unknown data {other}"),
        };
        self.data.push((name.to_string(), bytes));
    }

    fn inserted_prefix(&self) -> &str {
        if self.pipe_prefix.is_empty() {
            LOCAL
        } else {
            &self.pipe_prefix
        }
    }

    fn data_name(&self, text: &str) -> &'static str {
        if text == self.inserted_prefix() {
            return "local";
        }
        match text {
            BASE => "base",
            BNOLINKS => "bnolinks",
            SESSIONS => "sessions",
            SESSION_MARK => "session_mark",
            DOS_PIPE => "dos_pipe",
            NT_PIPE => "nt_pipe",
            other => panic!("unknown prefix {other}"),
        }
    }

    fn fold_eax(&mut self) {
        let skip = format!("foldE{}", self.buf.len());
        self.buf.extend_from_slice(&[0x83, 0xF8, b'a']);
        self.jb(&skip);
        self.buf.extend_from_slice(&[0x83, 0xF8, b'z']);
        self.ja(&skip);
        self.buf.extend_from_slice(&[0x83, 0xE8, 0x20]);
        self.label(&skip);
    }

    fn fold_r11d(&mut self) {
        let skip = format!("foldR{}", self.buf.len());
        // cmp r11d, 'a' / 'z' ; sub r11d, 32
        self.buf.extend_from_slice(&[0x41, 0x83, 0xFB, b'a']);
        self.jb(&skip);
        self.buf.extend_from_slice(&[0x41, 0x83, 0xFB, b'z']);
        self.ja(&skip);
        self.buf.extend_from_slice(&[0x41, 0x83, 0xEB, 0x20]);
        self.label(&skip);
    }

    fn cmp_prefix(&mut self, text: &str, from_start: bool, on_match: &str, on_fail: &str) {
        let count = wchar_count(text);
        let data = self.data_name(text);
        let loop_name = format!("cmp{}{}", self.buf.len(), data);
        if from_start {
            self.buf.extend_from_slice(&[0x49, 0x89, 0xDA]); // mov r10, rbx
        }
        self.lea(&[0x4C, 0x8D, 0x0D], data); // lea r9, [rip+data]
        self.buf.push(0xB9);
        self.buf.extend_from_slice(&count.to_le_bytes());
        self.label(&loop_name);
        self.buf.extend_from_slice(&[0x83, 0xF9, 0x00]); // cmp ecx, 0
        self.jz(on_match);
        // r11, not rdx: callers keep a prefix length in edx.
        self.buf.extend_from_slice(&[
            0x41, 0x0F, 0xB7, 0x02, // movzx eax, word [r10]
            0x45, 0x0F, 0xB7, 0x19, // movzx r11d, word [r9]
        ]);
        // `\\.\pipe\` stays lowercase until the object manager. Prefix
        // bytes use the canonical spelling. Fold ASCII letters only.
        self.fold_eax();
        self.fold_r11d();
        self.buf.extend_from_slice(&[
            0x44, 0x39, 0xD8, // cmp eax, r11d
        ]);
        self.jne(on_fail);
        self.buf.extend_from_slice(&[
            0x49, 0x83, 0xC2, 0x02, // add r10, 2
            0x49, 0x83, 0xC1, 0x02, // add r9, 2
            0xFF, 0xC9, // dec ecx
        ]);
        self.jmp(&loop_name);
    }

    fn scan_digits(&mut self, on_fail: &str, on_ok: &str) {
        let scan = format!("scan{}", self.buf.len());
        let slash = format!("slash{}", self.buf.len());
        self.xor_edx();
        self.label(&scan);
        self.cmp_eax_imm(2);
        self.jb(on_fail);
        self.buf.extend_from_slice(&[0x41, 0x0F, 0xB7, 0x0A]); // movzx ecx, word [r10]
        self.buf.extend_from_slice(&[0x83, 0xF9, b'\\']);
        self.jz(&slash);
        self.buf.extend_from_slice(&[0x83, 0xF9, b'0']);
        self.jb(on_fail);
        self.buf.extend_from_slice(&[0x83, 0xF9, b'9']);
        self.ja(on_fail);
        self.buf.extend_from_slice(&[0xFF, 0xC2]); // inc edx
        self.buf.extend_from_slice(&[0x49, 0x83, 0xC2, 0x02]); // add r10, 2
        self.sub_eax_imm(2);
        self.jmp(&scan);
        self.label(&slash);
        self.buf.extend_from_slice(&[0x85, 0xD2]); // test edx, edx
        self.jz(on_fail);
        self.buf.extend_from_slice(&[0x49, 0x83, 0xC2, 0x02]);
        self.sub_eax_imm(2);
        self.buf.extend_from_slice(&[0x85, 0xC0]); // test eax, eax
        self.jz(on_fail);
        self.jmp(on_ok);
    }

    fn apply_strip(&mut self) {
        // r10 is the leaf. Keep the caller's buffer and shrink the counted prefix.
        self.buf.extend_from_slice(&[
            0x4C, 0x89, 0xD0, // mov rax, r10
            0x48, 0x29, 0xD8, // sub rax, rbx
            0x44, 0x89, 0xE2, // mov edx, r12d
            0x29, 0xC2, // sub edx, eax
            0x66, 0x89, 0x16, // mov [rsi], dx
            0x0F, 0xB7, 0x4E, 0x02, // movzx ecx, word [rsi+2]
            0x39, 0xC1, // cmp ecx, eax
            0x0F, 0x82,
        ]);
        self.jumps.push((self.buf.len(), "strip_max".to_string()));
        self.buf.extend_from_slice(&[0, 0, 0, 0]);
        self.buf.extend_from_slice(&[
            0x29, 0xC1, // sub ecx, eax
            0xE9,
        ]);
        self.jumps.push((self.buf.len(), "strip_store".to_string()));
        self.buf.extend_from_slice(&[0, 0, 0, 0]);
        self.label("strip_max");
        self.buf.extend_from_slice(&[0x89, 0xD1]); // mov ecx, edx
        self.label("strip_store");
        self.buf.extend_from_slice(&[
            0x66, 0x89, 0x4E, 0x02, // mov [rsi+2], cx
            0x48, 0x01, 0x46, 0x08, // add [rsi+8], rax
        ]);
    }

    fn session_copy(&mut self) {
        // eax is the leaf byte count. r10 points at the leaf.
        self.lea(&[0x4C, 0x8D, 0x1D], "scratch_buf"); // lea r11, [rip+scratch]
        self.lea(&[0x4C, 0x8D, 0x0D], "session_mark");
        self.buf.extend_from_slice(&[
            0x49, 0x8B, 0x09, // mov rcx, [r9]
            0x49, 0x89, 0x0B, // mov [r11], rcx
            0x49, 0x8B, 0x49, 0x08, // mov rcx, [r9+8]
            0x49, 0x89, 0x4B, 0x08, // mov [r11+8], rcx
            0x49, 0x83, 0xC3, 0x10, // add r11, 16
            0x89, 0xC1, // mov ecx, eax
        ]);
        let loop_name = format!("sesscopy{}", self.buf.len());
        let done_copy = format!("sesscopied{}", self.buf.len());
        self.label(&loop_name);
        self.buf.extend_from_slice(&[0x85, 0xC9]); // test ecx, ecx
        self.jz(&done_copy);
        self.buf.extend_from_slice(&[
            0x41, 0x8A, 0x12, // mov dl, [r10]
            0x41, 0x88, 0x13, // mov [r11], dl
            0x49, 0x83, 0xC2, 0x01, // add r10, 1
            0x49, 0x83, 0xC3, 0x01, // add r11, 1
            0xFF, 0xC9, // dec ecx
        ]);
        self.jmp(&loop_name);
        self.label(&done_copy);
        self.buf.extend_from_slice(&[0x66, 0x41, 0x89, 0x0B]); // mov [r11], cx
        self.buf.extend_from_slice(&[0x83, 0xC0, 0x10]); // add eax, 16
        self.lea(&[0x4C, 0x8D, 0x0D], "scratch_us");
        self.buf.extend_from_slice(&[
            0x66, 0x41, 0x89, 0x01, // mov [r9], ax
            0x83, 0xC0, 0x02, // add eax, 2
            0x66, 0x41, 0x89, 0x41, 0x02, // mov [r9+2], ax
        ]);
        self.lea(&[0x48, 0x8D, 0x15], "scratch_buf"); // lea rdx, [rip+scratch]
        self.buf.extend_from_slice(&[
            0x49, 0x89, 0x51, 0x08, // mov [r9+8], rdx
            0x4D, 0x89, 0x48, 0x10, // mov [r8+10h], r9
        ]);
    }

    fn overwrite_prefix(&mut self, text: &str) {
        // The compare folded case. The bytes we keep must be the
        // canonical device prefix or `\??\pipe` does not resolve.
        let data = self.data_name(text);
        self.lea(&[0x4C, 0x8D, 0x0D], data);
        self.buf.extend_from_slice(&[
            0x4D, 0x89, 0xCA, // mov r10, r9
            0x49, 0x89, 0xDB, // mov r11, rbx
            0x89, 0xD1, // mov ecx, edx
        ]);
        self.call("copy_bytes");
        // copy_bytes leaves r10 on the canonical bytes. The LOCAL check
        // reads the caller's name, just after the device prefix.
        self.buf.extend_from_slice(&[
            0x49, 0x89, 0xDA, // mov r10, rbx
            0x49, 0x01, 0xD2, // add r10, rdx
        ]);
    }

    fn insert_local_unless_present(&mut self) {
        // edx is the device prefix. eax is the remainder. r10 is past the prefix.
        let local_bytes = byte_len(self.inserted_prefix());
        let skip = format!("insert{}", self.buf.len());
        self.cmp_eax_imm(local_bytes);
        self.jb(&skip);
        let prefix = self.inserted_prefix().to_string();
        self.cmp_prefix(&prefix, false, "done", &skip);
        self.label(&skip);
        self.jmp("rewrite");
    }

    fn rewrite_with_local(&mut self) {
        self.lea(&[0x4C, 0x8D, 0x1D], "scratch_buf");
        self.lea(&[0x48, 0x8D, 0x05], "use_nt");
        let from_caller = format!("devsrc{}", self.buf.len());
        let copied = format!("devdst{}", self.buf.len());
        self.buf.extend_from_slice(&[0x80, 0x38, 0x00]); // cmp byte [rax], 0
        self.jz(&from_caller);
        self.lea(&[0x4C, 0x8D, 0x0D], "nt_pipe");
        self.buf.extend_from_slice(&[
            0x4D, 0x89, 0xCA, // mov r10, r9
            0xB9,
        ]);
        self.buf.extend_from_slice(&byte_len(NT_PIPE).to_le_bytes());
        self.call("copy_bytes");
        self.jmp(&copied);
        self.label(&from_caller);
        self.buf.extend_from_slice(&[
            0x49, 0x89, 0xDA, // mov r10, rbx
            0x89, 0xD1, // mov ecx, edx
        ]);
        self.call("copy_bytes");
        self.label(&copied);
        self.lea(&[0x4C, 0x8D, 0x0D], "local");
        self.buf.extend_from_slice(&[
            0x4D, 0x89, 0xCA, // mov r10, r9
            0xB9,
        ]);
        let local_bytes = byte_len(self.inserted_prefix());
        self.buf.extend_from_slice(&local_bytes.to_le_bytes());
        self.call("copy_bytes");
        self.buf.extend_from_slice(&[
            0x49, 0x89, 0xDA, // mov r10, rbx
            0x49, 0x01, 0xD2, // add r10, rdx
            0x44, 0x89, 0xE1, // mov ecx, r12d
            0x29, 0xD1, // sub ecx, edx
        ]);
        self.call("copy_bytes");
        self.buf.extend_from_slice(&[0x66, 0x41, 0x89, 0x0B]); // mov [r11], cx
        self.mov_eax_r12d();
        self.add_eax_imm(byte_len(self.inserted_prefix()));
        // `\Device\NamedPipe\` is 18 bytes longer than `\??\PIPE\`.
        // edx is still the caller's prefix length, so the remainder
        // skipped the DOS prefix. A relative leaf has no device
        // prefix, so the whole NT prefix is new.
        // lea rcx, not rax: eax is the new length.
        self.lea(&[0x48, 0x8D, 0x0D], "use_nt");
        let same_len = format!("samelen{}", self.buf.len());
        let dos_delta = format!("dosdelta{}", self.buf.len());
        self.buf.extend_from_slice(&[0x80, 0x39, 0x00]); // cmp byte [rcx], 0
        self.jz(&same_len);
        self.buf.extend_from_slice(&[0x85, 0xD2]); // test edx, edx
        self.jne(&dos_delta);
        self.add_eax_imm(byte_len(NT_PIPE));
        self.jmp(&same_len);
        self.label(&dos_delta);
        self.add_eax_imm(byte_len(NT_PIPE) - byte_len(DOS_PIPE));
        self.label(&same_len);
        self.lea(&[0x4C, 0x8D, 0x0D], "scratch_us");
        self.buf.extend_from_slice(&[
            0x66, 0x41, 0x89, 0x01, // mov [r9], ax
            0x83, 0xC0, 0x02, // add eax, 2
            0x66, 0x41, 0x89, 0x41, 0x02, // mov [r9+2], ax
        ]);
        self.lea(&[0x48, 0x8D, 0x15], "scratch_buf");
        self.buf.extend_from_slice(&[
            0x49, 0x89, 0x51, 0x08, // mov [r9+8], rdx
            0x4D, 0x89, 0x48, 0x10, // mov [r8+10h], r9
        ]);
        // An absolute pipe name plus the caller's RootDirectory looks up
        // a path that is not there. A relative leaf is published as an
        // absolute name, so that root has to go too.
        let clear = format!("clearroot{}", self.buf.len());
        let keep = format!("keeproot{}", self.buf.len());
        self.buf.extend_from_slice(&[0x85, 0xD2]); // test edx, edx
        self.jne(&clear);
        self.lea(&[0x48, 0x8D, 0x0D], "use_nt");
        self.buf.extend_from_slice(&[0x80, 0x39, 0x00]); // cmp byte [rcx], 0
        self.jz(&keep);
        self.label(&clear);
        self.buf.extend_from_slice(&[
            0x49, 0xC7, 0x40, 0x08, 0x00, 0x00, 0x00, 0x00, // mov qword [r8+8], 0
        ]);
        self.label(&keep);
    }

    fn set_use_nt(&mut self, value: u8) {
        self.set_flag("use_nt", value);
    }

    fn set_flag(&mut self, name: &str, value: u8) {
        self.lea(&[0x48, 0x8D, 0x05], name);
        self.buf.extend_from_slice(&[0xC6, 0x00, value]);
    }

    fn copy_bytes(&mut self) {
        let loop_name = format!("copy{}", self.buf.len());
        let done_copy = format!("copied{}", self.buf.len());
        self.label(&loop_name);
        self.buf.extend_from_slice(&[0x85, 0xC9]);
        self.jz(&done_copy);
        self.buf.extend_from_slice(&[
            0x41, 0x8A, 0x02, // mov al, [r10]
            0x41, 0x88, 0x03, // mov [r11], al
            0x49, 0x83, 0xC2, 0x01, // add r10, 1
            0x49, 0x83, 0xC3, 0x01, // add r11, 1
            0xFF, 0xC9, // dec ecx
        ]);
        self.jmp(&loop_name);
        self.label(&done_copy);
        self.buf.push(0xC3);
    }

    fn finish(mut self) -> Vec<u8> {
        let mut buf = std::mem::take(&mut self.buf);
        while buf.len() % 8 != 0 {
            buf.push(0x90);
        }
        let mut data_at = HashMap::<String, usize>::new();
        for (name, bytes) in &self.data {
            while buf.len() % 8 != 0 {
                buf.push(0);
            }
            assert!(
                data_at.insert(name.clone(), buf.len()).is_none(),
                "duplicate data {name}"
            );
            buf.extend_from_slice(bytes);
        }
        let labels: HashMap<String, usize> = self.labels.iter().cloned().collect();
        for (at, target) in &self.jumps {
            let Some(label_at) = labels.get(target) else {
                panic!("missing label {target}");
            };
            let next = at + 4;
            let disp = i32::try_from(*label_at).unwrap() - i32::try_from(next).unwrap();
            buf[*at..*at + 4].copy_from_slice(&disp.to_le_bytes());
        }
        for (at, target, _) in &self.leas {
            let Some(data_pos) = data_at.get(target) else {
                panic!("missing data {target}");
            };
            let next = at + 4;
            let disp = i32::try_from(*data_pos).unwrap() - i32::try_from(next).unwrap();
            buf[*at..*at + 4].copy_from_slice(&disp.to_le_bytes());
        }
        assert!(
            buf.len() <= HOOK_CAVE_BYTES,
            "hook is {} bytes",
            buf.len()
        );
        buf
    }
}

const MIRROR_ALIGN: usize = 0x1_0000;

struct PreferredChunk {
    offset: usize,
    bytes: Vec<u8>,
}

/// Bytes of `msys-2.0.dll` laid out at its preferred base.
///
/// AppContainer force-relocates the DLL. A shared section filled by a
/// process that loaded at the preferred base still holds those addresses.
/// The relocated copy reads them and faults. The `.cygwin` section is left
/// unmapped so the loader can place the real shared section there.
fn preferred_image_chunks(dll: &[u8]) -> Result<(u64, Vec<PreferredChunk>), String> {
    if dll.len() < 0x40 || &dll[0..2] != b"MZ" {
        return Err("not a PE".into());
    }
    let pe = u32::from_le_bytes(dll[0x3C..0x40].try_into().unwrap()) as usize;
    if dll.len() < pe.saturating_add(24) || &dll[pe..pe + 4] != b"PE\0\0" {
        return Err("bad PE".into());
    }
    let sections = u16::from_le_bytes(dll[pe + 6..pe + 8].try_into().unwrap()) as usize;
    let optional = u16::from_le_bytes(dll[pe + 20..pe + 22].try_into().unwrap()) as usize;
    let opt = pe + 24;
    if optional < 60 || dll.len() < opt.saturating_add(optional) {
        return Err("short optional header".into());
    }
    if u16::from_le_bytes(dll[opt..opt + 2].try_into().unwrap()) != 0x20B {
        return Err("not PE32+".into());
    }
    let image_base = u64::from_le_bytes(dll[opt + 24..opt + 32].try_into().unwrap());
    let size_of_image = u32::from_le_bytes(dll[opt + 56..opt + 60].try_into().unwrap()) as usize;
    if image_base == 0 || size_of_image == 0 || sections > 96 {
        return Err("bad image".into());
    }
    let table = opt + optional;
    if dll.len() < table.saturating_add(sections.saturating_mul(40)) {
        return Err("short section table".into());
    }
    struct Section {
        va: usize,
        virtual_size: usize,
        raw_off: usize,
        raw_size: usize,
        shared: bool,
    }
    let mut parsed = Vec::with_capacity(sections);
    let mut hole: Option<(usize, usize)> = None;
    for index in 0..sections {
        let at = table + index * 40;
        let shared = dll[at..at + 8].starts_with(b".cygwin");
        let virtual_size = u32::from_le_bytes(dll[at + 8..at + 12].try_into().unwrap()) as usize;
        let va = u32::from_le_bytes(dll[at + 12..at + 16].try_into().unwrap()) as usize;
        let raw_size = u32::from_le_bytes(dll[at + 16..at + 20].try_into().unwrap()) as usize;
        let raw_off = u32::from_le_bytes(dll[at + 20..at + 24].try_into().unwrap()) as usize;
        if shared {
            let start = va & !(MIRROR_ALIGN - 1);
            let end = va
                .saturating_add(virtual_size.max(1))
                .saturating_add(MIRROR_ALIGN - 1)
                & !(MIRROR_ALIGN - 1);
            hole = Some(match hole {
                Some((lo, hi)) => (lo.min(start), hi.max(end)),
                None => (start, end),
            });
        }
        parsed.push(Section {
            va,
            virtual_size,
            raw_off,
            raw_size,
            shared,
        });
    }
    let image_end = size_of_image.saturating_add(MIRROR_ALIGN - 1) & !(MIRROR_ALIGN - 1);
    let mut ranges = Vec::new();
    match hole {
        Some((start, end)) => {
            if start > 0 {
                ranges.push((0, start.min(image_end)));
            }
            if end < image_end {
                ranges.push((end, image_end));
            }
        }
        None => ranges.push((0, image_end)),
    }
    let mut chunks = Vec::new();
    for (start, end) in ranges {
        if end <= start {
            continue;
        }
        let mut bytes = vec![0u8; end - start];
        for section in &parsed {
            if section.shared || section.raw_size == 0 {
                continue;
            }
            let span = if section.virtual_size == 0 {
                section.raw_size
            } else {
                section.virtual_size
            };
            let copy = section.raw_size.min(span);
            let from = section.va.max(start);
            let to = section.va.saturating_add(copy).min(end);
            if to <= from {
                continue;
            }
            let file_at = section.raw_off + (from - section.va);
            let file_end = file_at + (to - from);
            if file_end > dll.len() {
                return Err("section past end of file".into());
            }
            let dest = from - start;
            bytes[dest..dest + (to - from)].copy_from_slice(&dll[file_at..file_end]);
        }
        chunks.push(PreferredChunk {
            offset: start,
            bytes,
        });
    }
    Ok((image_base, chunks))
}

/// Map a read-only copy of the preferred image into `process`.
/// A later write frees every chunk already allocated. A failed map must
/// not resume a system `msys-2.0.dll`.
pub(crate) fn map_preferred_image(
    process: *mut core::ffi::c_void,
    dll: &[u8],
) -> Result<(), String> {
    unsafe extern "system" {
        fn VirtualAllocEx(
            process: *mut core::ffi::c_void,
            address: *mut core::ffi::c_void,
            size: usize,
            alloc: u32,
            protect: u32,
        ) -> *mut core::ffi::c_void;
        fn VirtualFreeEx(
            process: *mut core::ffi::c_void,
            address: *mut core::ffi::c_void,
            size: usize,
            free_type: u32,
        ) -> i32;
        fn WriteProcessMemory(
            process: *mut core::ffi::c_void,
            address: *mut core::ffi::c_void,
            buffer: *const u8,
            size: usize,
            written: *mut usize,
        ) -> i32;
        fn VirtualProtectEx(
            process: *mut core::ffi::c_void,
            address: *mut core::ffi::c_void,
            size: usize,
            protect: u32,
            old: *mut u32,
        ) -> i32;
    }
    let (base, chunks) = preferred_image_chunks(dll)?;
    let mut mapped = Vec::new();
    let free_mapped = |mapped: &mut Vec<*mut core::ffi::c_void>| {
        for address in mapped.drain(..) {
            unsafe { VirtualFreeEx(process, address, 0, 0x8000) };
        }
    };
    for chunk in chunks {
        let Some(address) = base.checked_add(chunk.offset as u64) else {
            free_mapped(&mut mapped);
            return Err("preferred address overflow".into());
        };
        let wanted = address as *mut core::ffi::c_void;
        let mem = unsafe { VirtualAllocEx(process, wanted, chunk.bytes.len(), 0x3000, 0x04) };
        if mem.is_null() {
            free_mapped(&mut mapped);
            return Err(format!(
                "alloc {address:#x} {}",
                std::io::Error::last_os_error()
            ));
        }
        if mem != wanted {
            unsafe { VirtualFreeEx(process, mem, 0, 0x8000) };
            free_mapped(&mut mapped);
            return Err(format!("alloc moved to {mem:?}"));
        }
        mapped.push(mem);
        let wrote = unsafe {
            WriteProcessMemory(
                process,
                mem,
                chunk.bytes.as_ptr(),
                chunk.bytes.len(),
                std::ptr::null_mut(),
            )
        };
        if wrote == 0 {
            free_mapped(&mut mapped);
            return Err(format!("write {address:#x} {}", std::io::Error::last_os_error()));
        }
        let mut old = 0u32;
        if unsafe { VirtualProtectEx(process, mem, chunk.bytes.len(), 0x02, &mut old) } == 0 {
            free_mapped(&mut mapped);
            return Err(format!(
                "protect {address:#x} {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

/// Shift aligned pointers that name `[from_base, from_base + image_size)`
/// by `delta`. A value outside that image stays, including an executable
/// pointer and a packed pair of 32-bit relocations.
pub(crate) fn retarget_image_pointers(
    buf: &mut [u8],
    address: u64,
    from_base: u64,
    image_size: u64,
    delta: u64,
) -> usize {
    let Some(end) = from_base.checked_add(image_size) else {
        return 0;
    };
    retarget_image_ranges(buf, address, &[(from_base, end, delta)])
}

/// Shift each aligned pointer by the first range that contains it.
/// A pointer is shifted once, even when the result lands in another range.
pub(crate) fn retarget_image_ranges(
    buf: &mut [u8],
    address: u64,
    ranges: &[(u64, u64, u64)],
) -> usize {
    if ranges.is_empty() {
        return 0;
    }
    let misalign = (address & 7) as usize;
    let mut slot = if misalign == 0 { 0 } else { 8 - misalign };
    let mut shifted = 0usize;
    while slot + 8 <= buf.len() {
        let old = u64::from_le_bytes(buf[slot..slot + 8].try_into().unwrap());
        for &(start, end, delta) in ranges {
            if delta != 0 && old >= start && old < end {
                buf[slot..slot + 8].copy_from_slice(&old.wrapping_add(delta).to_le_bytes());
                shifted += 1;
                break;
            }
        }
        slot += 8;
    }
    shifted
}

/// RVA of a named PE export. `None` when the file has no match.
pub(crate) fn pe_export_rva(dll: &[u8], name: &[u8]) -> Option<u32> {
    if dll.len() < 0x40 || dll.get(..2)? != b"MZ" || name.is_empty() {
        return None;
    }
    let pe = u32::from_le_bytes(dll.get(0x3C..0x40)?.try_into().ok()?) as usize;
    if dll.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    let nsec = u16::from_le_bytes(dll.get(pe + 6..pe + 8)?.try_into().ok()?) as usize;
    let optional = u16::from_le_bytes(dll.get(pe + 20..pe + 22)?.try_into().ok()?) as usize;
    let opt = pe + 24;
    if nsec > 96 || optional < 120 || dll.len() < opt + optional {
        return None;
    }
    let exp_rva = u32::from_le_bytes(dll.get(opt + 112..opt + 116)?.try_into().ok()?);
    let exp_size = u32::from_le_bytes(dll.get(opt + 116..opt + 120)?.try_into().ok()?);
    if exp_rva == 0 || exp_size < 40 {
        return None;
    }
    let table = opt + optional;
    if dll.len() < table + nsec * 40 {
        return None;
    }
    let rva_off = |rva: u32| -> Option<usize> {
        for index in 0..nsec {
            let at = table + index * 40;
            let vsize = u32::from_le_bytes(dll.get(at + 8..at + 12)?.try_into().ok()?);
            let va = u32::from_le_bytes(dll.get(at + 12..at + 16)?.try_into().ok()?);
            let raw_size = u32::from_le_bytes(dll.get(at + 16..at + 20)?.try_into().ok()?);
            let raw = u32::from_le_bytes(dll.get(at + 20..at + 24)?.try_into().ok()?) as usize;
            let span = vsize.max(raw_size);
            if rva >= va && rva < va.saturating_add(span) {
                let off = raw + (rva - va) as usize;
                if off < dll.len() {
                    return Some(off);
                }
            }
        }
        None
    };
    let dir = rva_off(exp_rva)?;
    if dll.len() < dir + 40 {
        return None;
    }
    let nnames = u32::from_le_bytes(dll.get(dir + 24..dir + 28)?.try_into().ok()?) as usize;
    let funcs = u32::from_le_bytes(dll.get(dir + 28..dir + 32)?.try_into().ok()?);
    let names = u32::from_le_bytes(dll.get(dir + 32..dir + 36)?.try_into().ok()?);
    let ords = u32::from_le_bytes(dll.get(dir + 36..dir + 40)?.try_into().ok()?);
    if nnames > 100_000 {
        return None;
    }
    let names_at = rva_off(names)?;
    let ords_at = rva_off(ords)?;
    let funcs_at = rva_off(funcs)?;
    for index in 0..nnames {
        let name_pos = names_at + index * 4;
        let ord_pos = ords_at + index * 2;
        if name_pos + 4 > dll.len() || ord_pos + 2 > dll.len() {
            return None;
        }
        let name_rva = u32::from_le_bytes(dll[name_pos..name_pos + 4].try_into().ok()?);
        let ordinal = u16::from_le_bytes(dll[ord_pos..ord_pos + 2].try_into().ok()?) as usize;
        let start = rva_off(name_rva)?;
        let end = start + dll[start..].iter().position(|byte| *byte == 0)?;
        if &dll[start..end] != name {
            continue;
        }
        let func_pos = funcs_at + ordinal * 4;
        if func_pos + 4 > dll.len() {
            return None;
        }
        return Some(u32::from_le_bytes(dll[func_pos..func_pos + 4].try_into().ok()?));
    }
    None
}

/// `[8 GiB, 64 GiB)` stays free while Windows places the PEB and the
/// first stack. The parent releases it before the image runs, and MSYS
/// then allocates the cygheap inside that window.
pub(crate) const HEAP_WINDOW_BASE: u64 = 0x2_0000_0000;
pub(crate) const HEAP_WINDOW_SIZE: u64 = 0xE_0000_0000;
pub(crate) const MEMORY_RESERVE_ATTRIBUTE: u64 = 0x2_0007;
pub(crate) const IMAGE_NAME_ATTRIBUTE: u64 = 0x2_0005;
/// `PsAttributeMitigationOptions`. High-entropy ASLR on a forked child
/// maps `msys-2.0.dll` away from the parent, and `child_copy` then reads
/// an address the parent does not have.
pub(crate) const MITIGATION_OPTIONS_ATTRIBUTE: u64 = 0x2_0010;
pub(crate) const CREATE_LIST_BYTES: usize = 8 + 18 * 32;
pub(crate) const CREATE_SCRATCH_BYTES: usize = 0xA0;
pub(crate) const MAP_SCRATCH_BYTES: usize = 0x100;
pub(crate) const BROKER_BYTES: usize = 32;
pub(crate) const BROKER_PROCESS: u64 = 16;
pub(crate) const BROKER_THREAD: u64 = 24;
pub(crate) const BROKER_POSTED: u32 = 1;
pub(crate) const BROKER_DONE: u32 = 2;
pub(crate) const BROKER_BUSY: u32 = 3;

pub(crate) fn write_heap_window(buf: &mut [u8]) {
    buf[..8].copy_from_slice(&HEAP_WINDOW_BASE.to_le_bytes());
    buf[8..16].copy_from_slice(&HEAP_WINDOW_SIZE.to_le_bytes());
    let _ = (BROKER_BYTES, BROKER_BUSY);
}

/// First qword of `PS_MITIGATION_OPTIONS_MAP`. High entropy and forced
/// relocation stay off so a forked image can occupy the parent's base.
#[allow(dead_code)]
pub(crate) fn write_child_mitigation(buf: &mut [u8]) {
    let high_entropy_off = 2u64 << 20;
    let force_relocate_off = 2u64 << 8;
    buf[..8].copy_from_slice(&(high_entropy_off | force_relocate_off).to_le_bytes());
}

pub(crate) struct CreateHookAddrs {
    pub create_syscall: u32,
    pub duplicate_syscall: u32,
    pub resume_syscall: u32,
    pub scratch: u64,
    pub reserve: u64,
    pub list: u64,
    pub needle: u64,
    /// Zero skips the launcher handshake. The root create uses that.
    pub broker: u64,
    pub launcher: u64,
    /// Directory needle for an image that sits beside `msys-2.0.dll`
    /// and is not under `\usr\bin\`. Zero skips that search. The dword
    /// at `dir_needle - 4` is the wchar count.
    pub dir_needle: u64,
}

pub(crate) struct MapHookAddrs {
    pub map_syscall: u32,
    pub query_syscall: u32,
    pub scratch: u64,
}

struct HookAsm {
    buf: Vec<u8>,
    labels: Vec<(String, usize)>,
    rels: Vec<(usize, String)>,
}

impl HookAsm {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            labels: Vec::new(),
            rels: Vec::new(),
        }
    }

    fn bytes(&mut self, raw: &[u8]) {
        self.buf.extend_from_slice(raw);
    }

    fn label(&mut self, name: &str) {
        self.labels.push((name.to_string(), self.buf.len()));
    }

    fn jmp(&mut self, name: &str) {
        self.buf.push(0xE9);
        self.rels.push((self.buf.len(), name.to_string()));
        self.buf.extend_from_slice(&[0, 0, 0, 0]);
    }

    fn jcc(&mut self, opcode: u8, name: &str) {
        self.buf.push(0x0F);
        self.buf.push(opcode);
        self.rels.push((self.buf.len(), name.to_string()));
        self.buf.extend_from_slice(&[0, 0, 0, 0]);
    }

    fn rax(&mut self, value: u64) {
        self.buf.extend_from_slice(&[0x48, 0xB8]);
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    fn lea_rsi_rip(&mut self, name: &str) {
        self.buf.extend_from_slice(&[0x48, 0x8D, 0x35]);
        self.rels.push((self.buf.len(), name.to_string()));
        self.buf.extend_from_slice(&[0, 0, 0, 0]);
    }

    fn finish(mut self) -> Vec<u8> {
        for (at, name) in &self.rels {
            let target = self
                .labels
                .iter()
                .find(|(have, _)| have == name)
                .map(|(_, pos)| *pos)
                .unwrap_or_else(|| panic!("missing label {name}"));
            let next = at + 4;
            let disp = i32::try_from(target as i64 - next as i64).expect("hook jump");
            self.buf[*at..*at + 4].copy_from_slice(&disp.to_le_bytes());
        }
        self.buf
    }
}

fn store_gpr(asm: &mut HookAsm, addr: u64, store: &[u8]) {
    asm.rax(addr);
    asm.bytes(store);
}

/// `NtCreateUserProcess` for an `\usr\bin\` image reserves the MSYS
/// heap window and, when `broker` is set, waits until the launcher has
/// installed the same hooks in the suspended child.
///
/// Any other image skips the heap window. When `broker` is set it is
/// still created suspended, so the launcher can install the pipe,
/// event, and semaphore descriptors before the first instruction.
/// The root helper passes `broker == 0` and must not stay suspended.
pub(crate) fn layout_create_shellcode(addrs: &CreateHookAddrs) -> Vec<u8> {
    let scratch = addrs.scratch;
    let mut asm = HookAsm::new();
    // Save the arguments before any other register use. Stack slots are
    // the seven qword arguments after the shadow space.
    store_gpr(&mut asm, scratch, &[0x48, 0x89, 0x08]);
    store_gpr(&mut asm, scratch + 8, &[0x48, 0x89, 0x10]);
    store_gpr(&mut asm, scratch + 0x10, &[0x4C, 0x89, 0x00]);
    store_gpr(&mut asm, scratch + 0x18, &[0x4C, 0x89, 0x08]);
    for (index, disp) in (0..7u8).map(|index| (index, 0x28 + index * 8)) {
        asm.bytes(&[0x48, 0x8B, 0x44, 0x24, disp]);
        asm.bytes(&[0x49, 0x89, 0xC3]);
        asm.rax(scratch + 0x20 + u64::from(index) * 8);
        asm.bytes(&[0x4C, 0x89, 0x18]);
    }
    asm.rax(scratch + 0x64);
    asm.bytes(&[0xC7, 0x00, 0, 0, 0, 0]);
    asm.rax(scratch + 0x58);
    asm.bytes(&[0xC7, 0x00, 0, 0, 0, 0]);
    asm.rax(scratch + 0x5C);
    asm.bytes(&[0xC7, 0x00, 0, 0, 0, 0]);

    asm.rax(scratch + 0x50);
    asm.bytes(&[0x4C, 0x8B, 0x18]); // r11 = attribute list
    asm.bytes(&[0x4D, 0x85, 0xDB]);
    asm.jcc(0x84, "native");
    asm.bytes(&[0x49, 0x8B, 0x03]); // rax = total
    asm.bytes(&[0x48, 0x83, 0xF8, 0x08]);
    asm.jcc(0x82, "native");
    asm.bytes(&[0x48, 0x3D]);
    asm.bytes(&(8u32 + 16 * 32).to_le_bytes());
    asm.jcc(0x87, "native");
    asm.bytes(&[0x48, 0x83, 0xE8, 0x08]);
    asm.bytes(&[0xA8, 0x1F]);
    asm.jcc(0x85, "native");
    asm.bytes(&[0x4D, 0x8D, 0x53, 0x08]); // lea r10, [r11+8]
    asm.rax(scratch + 0x70);
    asm.bytes(&[0x4C, 0x89, 0x18]); // end = list
    asm.rax(scratch + 0x70);
    asm.bytes(&[0x48, 0x8B, 0x08]);
    asm.bytes(&[0x49, 0x03, 0x0B]); // end += total, rcx is scratch
    asm.rax(scratch + 0x70);
    asm.bytes(&[0x48, 0x89, 0x08]);

    asm.label("walk");
    asm.rax(scratch + 0x70);
    asm.bytes(&[0x48, 0x8B, 0x08]);
    asm.bytes(&[0x4C, 0x39, 0xD1]); // cmp rcx, r10
    asm.jcc(0x86, "native"); // jbe end <= cursor
    asm.rax(IMAGE_NAME_ATTRIBUTE);
    asm.bytes(&[0x49, 0x39, 0x02]); // cmp [r10], rax
    asm.jcc(0x84, "found");
    asm.bytes(&[0x49, 0x83, 0xC2, 0x20]);
    asm.jmp("walk");

    asm.label("found");
    asm.bytes(&[0x49, 0x8B, 0x52, 0x10]); // rdx = value
    asm.bytes(&[0x48, 0x85, 0xD2]);
    asm.jcc(0x84, "native");
    asm.bytes(&[0x48, 0x8B, 0x42, 0x08]);
    asm.bytes(&[0x48, 0xC1, 0xE8, 0x30]);
    asm.jcc(0x85, "as_pwstr");
    asm.bytes(&[0x48, 0x8B, 0x42, 0x08]);
    asm.bytes(&[0x48, 0x85, 0xC0]);
    asm.jcc(0x84, "as_pwstr");
    asm.bytes(&[0x0F, 0xB7, 0x0A]);
    asm.bytes(&[0xF6, 0xC1, 0x01]);
    asm.jcc(0x85, "as_pwstr");
    asm.bytes(&[0x83, 0xF9, 0x02]);
    asm.jcc(0x82, "as_pwstr");
    asm.bytes(&[0x81, 0xF9, 0x00, 0x08, 0x00, 0x00]);
    asm.jcc(0x87, "as_pwstr");
    asm.bytes(&[0x44, 0x0F, 0xB7, 0x10]);
    asm.bytes(&[0x41, 0x81, 0xFA, 0x5C, 0x00, 0x00, 0x00]);
    asm.jcc(0x84, "have_uni");
    asm.bytes(&[0x41, 0x83, 0xFA, 0x41]);
    asm.jcc(0x82, "as_pwstr");
    asm.bytes(&[0x41, 0x83, 0xFA, 0x7A]);
    asm.jcc(0x87, "as_pwstr");
    asm.label("have_uni");
    asm.bytes(&[0x48, 0x8B, 0x42, 0x08]);
    asm.bytes(&[0x48, 0x89, 0xC2]);
    asm.label("as_pwstr");
    asm.bytes(&[0x49, 0x89, 0xD3]); // r11 = text
    asm.rax(scratch + 0x88);
    asm.bytes(&[0x4C, 0x89, 0x18]);
    asm.rax(scratch + 0x78);
    asm.bytes(&[0xC7, 0x00, 0x90, 0x01, 0x00, 0x00]);

    asm.label("char");
    asm.bytes(&[0x41, 0x0F, 0xB7, 0x0B]);
    asm.bytes(&[0x85, 0xC9]);
    asm.jcc(0x84, "try_dir");
    asm.rax(scratch + 0x80);
    asm.bytes(&[0x4C, 0x89, 0x18]);
    asm.rax(addrs.needle);
    asm.bytes(&[0x49, 0x89, 0xC2]); // r10 = needle
    asm.bytes(&[0xB8, 0x09, 0x00, 0x00, 0x00]);
    asm.label("cmpw");
    asm.bytes(&[0x66, 0x41, 0x8B, 0x12]);
    asm.bytes(&[0x66, 0x41, 0x3B, 0x13]);
    asm.jcc(0x85, "next_char");
    asm.bytes(&[0x49, 0x83, 0xC2, 0x02]);
    asm.bytes(&[0x49, 0x83, 0xC3, 0x02]);
    asm.bytes(&[0xFF, 0xC8]);
    asm.jcc(0x85, "cmpw");
    asm.jmp("match");
    asm.label("next_char");
    asm.rax(scratch + 0x80);
    asm.bytes(&[0x4C, 0x8B, 0x18]);
    asm.bytes(&[0x49, 0x83, 0xC3, 0x02]);
    asm.rax(scratch + 0x78);
    asm.bytes(&[0xFF, 0x08]);
    asm.jcc(0x85, "char");
    asm.jmp("try_dir");

    asm.label("match");
    asm.rax(scratch + 0x5C);
    asm.bytes(&[0xC7, 0x00, 0x01, 0x00, 0x00, 0x00]);
    asm.rax(scratch + 0x38);
    asm.bytes(&[0xF7, 0x00, 0x01, 0x00, 0x00, 0x00]);
    asm.jcc(0x85, "flags_ready");
    asm.rax(scratch + 0x38);
    asm.bytes(&[0x83, 0x08, 0x01]);
    asm.rax(scratch + 0x58);
    asm.bytes(&[0xC7, 0x00, 0x01, 0x00, 0x00, 0x00]);
    asm.label("flags_ready");

    // Copy the caller's attributes and append the reserve.
    asm.rax(scratch + 0x50);
    asm.bytes(&[0x4C, 0x8B, 0x10]); // r10 = old list
    asm.rax(addrs.list);
    asm.bytes(&[0x49, 0x89, 0xC3]); // r11 = new list
    asm.bytes(&[0x49, 0x8B, 0x02]);
    asm.bytes(&[0x48, 0x83, 0xC0, 0x20]);
    asm.bytes(&[0x49, 0x89, 0x03]);
    asm.bytes(&[0x48, 0x83, 0xE8, 0x28]);
    asm.bytes(&[0x49, 0x83, 0xC2, 0x08]);
    asm.bytes(&[0x49, 0x83, 0xC3, 0x08]);
    asm.label("copy");
    asm.bytes(&[0x48, 0x85, 0xC0]);
    asm.jcc(0x84, "copied");
    asm.bytes(&[0x41, 0x8A, 0x0A]);
    asm.bytes(&[0x41, 0x88, 0x0B]);
    asm.bytes(&[0x49, 0xFF, 0xC2]);
    asm.bytes(&[0x49, 0xFF, 0xC3]);
    asm.bytes(&[0x48, 0xFF, 0xC8]);
    asm.jmp("copy");
    asm.label("copied");
    asm.rax(MEMORY_RESERVE_ATTRIBUTE);
    asm.bytes(&[0x49, 0x89, 0x03]);
    asm.rax(16);
    asm.bytes(&[0x49, 0x89, 0x43, 0x08]);
    asm.rax(addrs.reserve);
    asm.bytes(&[0x49, 0x89, 0x43, 0x10]);
    asm.bytes(&[0x49, 0xC7, 0x43, 0x18, 0x00, 0x00, 0x00, 0x00]);
    // The root create already carries this attribute from
    // UpdateProcThreadAttribute. A second copy makes the create fail.
    // Forked children do not, and they are the creates with a broker.
    if addrs.broker != 0 {
        // Fork creates this same image. Reserving its base keeps the
        // remap hole empty. An exec (cat) must keep the heap window;
        // reserving bash's image there makes CreateProcess fail.
        asm.rax(scratch + 0x70);
        asm.bytes(&[0x4C, 0x89, 0x18]);
        asm.rax(scratch + 0x88);
        asm.bytes(&[0x4C, 0x8B, 0x10]); // r10 = create path
        asm.bytes(&[0xB9, 0x00, 0x02, 0x00, 0x00]);
        asm.label("find_bash");
        asm.bytes(&[0xFF, 0xC9]);
        asm.jcc(0x84, "mitigation");
        asm.rax(0x0068_0073_0061_0062);
        asm.bytes(&[0x49, 0x3B, 0x02]);
        asm.jcc(0x85, "next_bash");
        asm.rax(0x0065_0078_0065_002E);
        asm.bytes(&[0x49, 0x3B, 0x42, 0x08]);
        asm.jcc(0x84, "same_image");
        asm.label("next_bash");
        asm.bytes(&[0x49, 0x83, 0xC2, 0x02]);
        asm.bytes(&[0x66, 0x41, 0x83, 0x3A, 0x00]);
        asm.jcc(0x85, "find_bash");
        asm.jmp("mitigation");
        asm.label("same_image");
        asm.bytes(&[0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00]);
        asm.bytes(&[0x48, 0x8B, 0x48, 0x10]);
        asm.bytes(&[0x44, 0x8B, 0x51, 0x3C]);
        asm.bytes(&[0x42, 0x8B, 0x44, 0x11, 0x50]);
        asm.bytes(&[0x3D, 0x00, 0x10, 0x00, 0x00]);
        asm.jcc(0x82, "mitigation");
        asm.bytes(&[0x3D, 0x00, 0x00, 0x00, 0x01]);
        asm.jcc(0x87, "mitigation");
        asm.bytes(&[0x49, 0xBA]);
        asm.bytes(&addrs.reserve.to_le_bytes());
        asm.bytes(&[0x49, 0x89, 0x0A]);
        asm.bytes(&[0x49, 0x89, 0x42, 0x08]);
        asm.label("mitigation");
        asm.rax(scratch + 0x70);
        asm.bytes(&[0x4C, 0x8B, 0x18]);
        asm.rax(addrs.list);
        asm.bytes(&[0x48, 0x83, 0x00, 0x20]);
        asm.bytes(&[0x49, 0x83, 0xC3, 0x20]);
        asm.rax(MITIGATION_OPTIONS_ATTRIBUTE);
        asm.bytes(&[0x49, 0x89, 0x03]);
        asm.rax(8);
        asm.bytes(&[0x49, 0x89, 0x43, 0x08]);
        asm.rax(addrs.reserve + 16);
        asm.bytes(&[0x49, 0x89, 0x43, 0x10]);
        asm.bytes(&[0x49, 0xC7, 0x43, 0x18, 0x00, 0x00, 0x00, 0x00]);
    }
    asm.rax(addrs.list);
    asm.bytes(&[0x49, 0x89, 0xC3]);
    asm.rax(scratch + 0x50);
    asm.bytes(&[0x4C, 0x89, 0x18]);

    asm.label("invoke");
    restore_create_args(&mut asm, scratch);
    asm.bytes(&[0x4C, 0x8B, 0xD1, 0xB8]);
    asm.bytes(&addrs.create_syscall.to_le_bytes());
    asm.bytes(&[0x0F, 0x05]);
    // `syscall` returns the NTSTATUS in eax. Loading the scratch
    // address into rax first would replace that status, and CreateProcess
    // would fail or succeed based on the page address.
    asm.bytes(&[0x41, 0x89, 0xC3]);
    // Reserving the parent's image fails when that address is taken.
    // Try the same reserve a few more times. Each create gets a new
    // layout. After that, put the heap window back and create once
    // more. The remap then runs without that hole held.
    asm.bytes(&[0x45, 0x85, 0xDB]);
    asm.jcc(0x89, "keep_status");
    asm.rax(addrs.reserve);
    asm.bytes(&[0x48, 0xB9]);
    asm.bytes(&HEAP_WINDOW_BASE.to_le_bytes());
    asm.bytes(&[0x48, 0x39, 0x08]);
    asm.jcc(0x84, "keep_status");
    asm.rax(scratch + 0x64);
    asm.bytes(&[0xFF, 0x00]);
    asm.bytes(&[0x83, 0x38, 0x08]);
    asm.jcc(0x82, "invoke");
    asm.rax(addrs.reserve);
    asm.bytes(&[0x48, 0x89, 0x08]);
    asm.bytes(&[0x48, 0xB9]);
    asm.bytes(&HEAP_WINDOW_SIZE.to_le_bytes());
    asm.bytes(&[0x48, 0x89, 0x48, 0x08]);
    restore_create_args(&mut asm, scratch);
    asm.bytes(&[0x4C, 0x8B, 0xD1, 0xB8]);
    asm.bytes(&addrs.create_syscall.to_le_bytes());
    asm.bytes(&[0x0F, 0x05]);
    asm.bytes(&[0x41, 0x89, 0xC3]);
    asm.label("keep_status");
    asm.rax(scratch + 0x60);
    asm.bytes(&[0x44, 0x89, 0x18]);
    asm.bytes(&[0x44, 0x89, 0xD8]);
    asm.bytes(&[0x85, 0xC0]);
    asm.jcc(0x88, "finish");
    asm.rax(scratch + 0x5C);
    asm.bytes(&[0x83, 0x38, 0x00]);
    asm.jcc(0x84, "finish");
    asm.rax(addrs.broker);
    asm.bytes(&[0x48, 0x85, 0xC0]);
    asm.jcc(0x84, "finish");

    // Duplicate the new process and thread into the launcher.
    duplicate_handle(&mut asm, scratch, 0, addrs, BROKER_PROCESS);
    asm.bytes(&[0x85, 0xC0]);
    asm.jcc(0x88, "resume_only");
    duplicate_handle(&mut asm, scratch, 8, addrs, BROKER_THREAD);
    asm.bytes(&[0x85, 0xC0]);
    asm.jcc(0x88, "resume_only");
    asm.rax(addrs.broker);
    asm.bytes(&[0xC7, 0x00]);
    asm.bytes(&BROKER_POSTED.to_le_bytes());
    asm.label("spin");
    asm.bytes(&[0xF3, 0x90]);
    asm.rax(addrs.broker);
    asm.bytes(&[0x81, 0x38]);
    asm.bytes(&BROKER_DONE.to_le_bytes());
    asm.jcc(0x85, "spin");
    asm.label("resume_only");
    asm.rax(scratch + 0x58);
    asm.bytes(&[0x83, 0x38, 0x00]);
    asm.jcc(0x84, "finish");
    asm.rax(scratch + 8);
    asm.bytes(&[0x48, 0x8B, 0x08]);
    asm.bytes(&[0x48, 0x8B, 0x09]);
    asm.bytes(&[0x31, 0xD2]);
    asm.bytes(&[0x4C, 0x8B, 0xD1, 0xB8]);
    asm.bytes(&addrs.resume_syscall.to_le_bytes());
    asm.bytes(&[0x0F, 0x05]);
    asm.jmp("finish");

    // A directory needle covers an image beside `msys-2.0.dll` whose
    // path does not contain `\usr\bin\`. A zero pointer or a zero
    // length is the native path.
    asm.label("try_dir");
    asm.rax(addrs.dir_needle);
    asm.bytes(&[0x48, 0x85, 0xC0]);
    asm.jcc(0x84, "native");
    asm.bytes(&[0x49, 0x89, 0xC2]);
    asm.rax(scratch + 0x90);
    asm.bytes(&[0x4C, 0x89, 0x10]);
    asm.bytes(&[0x41, 0x8B, 0x42, 0xFC]);
    asm.bytes(&[0x85, 0xC0]);
    asm.jcc(0x84, "native");
    asm.rax(scratch + 0x98);
    asm.bytes(&[0x89, 0x00]);
    asm.rax(scratch + 0x88);
    asm.bytes(&[0x4C, 0x8B, 0x18]);
    asm.bytes(&[0x4D, 0x85, 0xDB]);
    asm.jcc(0x84, "native");
    asm.rax(scratch + 0x78);
    asm.bytes(&[0xC7, 0x00, 0x90, 0x01, 0x00, 0x00]);
    asm.label("dchar");
    asm.bytes(&[0x41, 0x0F, 0xB7, 0x0B]);
    asm.bytes(&[0x85, 0xC9]);
    asm.jcc(0x84, "native");
    asm.rax(scratch + 0x80);
    asm.bytes(&[0x4C, 0x89, 0x18]);
    asm.rax(scratch + 0x90);
    asm.bytes(&[0x4C, 0x8B, 0x10]);
    asm.rax(scratch + 0x98);
    asm.bytes(&[0x8B, 0x00]);
    asm.label("dcmp");
    asm.bytes(&[0x66, 0x41, 0x8B, 0x12]);
    asm.bytes(&[0x66, 0x41, 0x3B, 0x13]);
    asm.jcc(0x85, "dnext");
    asm.bytes(&[0x49, 0x83, 0xC2, 0x02]);
    asm.bytes(&[0x49, 0x83, 0xC3, 0x02]);
    asm.bytes(&[0xFF, 0xC8]);
    asm.jcc(0x85, "dcmp");
    asm.jmp("match");
    asm.label("dnext");
    asm.rax(scratch + 0x80);
    asm.bytes(&[0x4C, 0x8B, 0x18]);
    asm.bytes(&[0x49, 0x83, 0xC3, 0x02]);
    asm.rax(scratch + 0x78);
    asm.bytes(&[0xFF, 0x08]);
    asm.jcc(0x85, "dchar");
    asm.jmp("native");

    // Not an `\usr\bin\` image. Suspend only when a broker will install
    // object hooks and resume the thread. A null broker falls through.
    asm.label("native");
    asm.rax(addrs.broker);
    asm.bytes(&[0x48, 0x85, 0xC0]);
    asm.jcc(0x84, "plain");
    asm.rax(scratch + 0x5C);
    asm.bytes(&[0xC7, 0x00, 0x01, 0x00, 0x00, 0x00]);
    asm.rax(scratch + 0x38);
    asm.bytes(&[0xF7, 0x00, 0x01, 0x00, 0x00, 0x00]);
    asm.jcc(0x85, "native_flags");
    asm.rax(scratch + 0x38);
    asm.bytes(&[0x83, 0x08, 0x01]);
    asm.rax(scratch + 0x58);
    asm.bytes(&[0xC7, 0x00, 0x01, 0x00, 0x00, 0x00]);
    asm.label("native_flags");
    asm.jmp("invoke");

    asm.label("plain");
    asm.jmp("invoke");
    asm.label("finish");
    asm.rax(scratch + 0x60);
    asm.bytes(&[0x8B, 0x00, 0xC3]);
    let code = asm.finish();
    assert!(code.len() <= HOOK_CAVE_BYTES, "create hook {}", code.len());
    code
}

fn restore_create_args(asm: &mut HookAsm, scratch: u64) {
    asm.rax(scratch);
    asm.bytes(&[0x48, 0x8B, 0x08]);
    asm.rax(scratch + 8);
    asm.bytes(&[0x48, 0x8B, 0x10]);
    asm.rax(scratch + 0x10);
    asm.bytes(&[0x4C, 0x8B, 0x00]);
    asm.rax(scratch + 0x18);
    asm.bytes(&[0x4C, 0x8B, 0x08]);
    for index in 0..7u8 {
        let disp = 0x28 + index * 8;
        asm.rax(scratch + 0x20 + u64::from(index) * 8);
        asm.bytes(&[0x48, 0x8B, 0x00]);
        asm.bytes(&[0x48, 0x89, 0x44, 0x24, disp]);
    }
}

fn duplicate_handle(
    asm: &mut HookAsm,
    scratch: u64,
    saved_ptr: u64,
    addrs: &CreateHookAddrs,
    broker_slot: u64,
) {
    asm.rax(scratch + saved_ptr);
    asm.bytes(&[0x48, 0x8B, 0x00]); // pointer
    asm.bytes(&[0x48, 0x8B, 0x00]); // handle
    asm.bytes(&[0x48, 0x89, 0xC2]); // rdx = handle
    asm.bytes(&[0x48, 0xC7, 0xC1, 0xFF, 0xFF, 0xFF, 0xFF]);
    asm.rax(addrs.launcher);
    asm.bytes(&[0x49, 0x89, 0xC0]); // r8 = launcher
    asm.rax(addrs.broker + broker_slot);
    asm.bytes(&[0x49, 0x89, 0xC1]); // r9 = out
    asm.bytes(&[0x48, 0xC7, 0x44, 0x24, 0x28, 0, 0, 0, 0]);
    asm.bytes(&[0x48, 0xC7, 0x44, 0x24, 0x30, 0, 0, 0, 0]);
    asm.bytes(&[0x48, 0xC7, 0x44, 0x24, 0x38, 0x02, 0, 0, 0]);
    asm.bytes(&[0x4C, 0x8B, 0xD1, 0xB8]);
    asm.bytes(&addrs.duplicate_syscall.to_le_bytes());
    asm.bytes(&[0x0F, 0x05]);
}

/// Preferred-base attempt for an AMD64 `SEC_IMAGE` DLL that has no
/// dynamic base. A failed attempt restores a null base and retries.
pub(crate) fn layout_map_shellcode(addrs: &MapHookAddrs) -> Vec<u8> {
    let scratch = addrs.scratch;
    let mut asm = HookAsm::new();
    store_gpr(&mut asm, scratch, &[0x48, 0x89, 0x08]);
    store_gpr(&mut asm, scratch + 8, &[0x48, 0x89, 0x10]);
    store_gpr(&mut asm, scratch + 0x10, &[0x4C, 0x89, 0x00]);
    store_gpr(&mut asm, scratch + 0x18, &[0x4C, 0x89, 0x08]);
    for index in 0..6u8 {
        let disp = 0x28 + index * 8;
        asm.bytes(&[0x48, 0x8B, 0x44, 0x24, disp]);
        asm.bytes(&[0x49, 0x89, 0xC3]);
        asm.rax(scratch + 0x20 + u64::from(index) * 8);
        asm.bytes(&[0x4C, 0x89, 0x18]);
    }
    asm.rax(scratch + 0x10);
    asm.bytes(&[0x48, 0x8B, 0x00]);
    asm.bytes(&[0x48, 0x85, 0xC0]);
    asm.jcc(0x84, "plain");
    // Keep the loader's requested base. A forked child asks for a
    // relocated address when high-entropy ASLR is still on. The
    // preferred-base attempt below restores this value if it fails.
    asm.bytes(&[0x48, 0x8B, 0x00]);
    asm.bytes(&[0x49, 0x89, 0xC3]);
    asm.rax(scratch + 0xE0);
    asm.bytes(&[0x4C, 0x89, 0x18]);

    query_section(&mut asm, scratch, addrs.query_syscall, 0, scratch + 0x80, 24);
    asm.bytes(&[0x85, 0xC0]);
    asm.jcc(0x85, "plain");
    asm.rax(scratch + 0x88);
    asm.bytes(&[0x8B, 0x00]);
    asm.bytes(&[0xA9, 0x00, 0x00, 0x00, 0x01]);
    asm.jcc(0x84, "plain");

    query_section(&mut asm, scratch, addrs.query_syscall, 3, scratch + 0x60, 8);
    asm.bytes(&[0x85, 0xC0]);
    asm.jcc(0x85, "plain");
    asm.rax(scratch + 0x60);
    asm.bytes(&[0x48, 0x8B, 0x00]);
    asm.bytes(&[0x48, 0x85, 0xC0]);
    asm.jcc(0x84, "plain");
    asm.bytes(&[0xA9, 0xFF, 0xFF, 0x00, 0x00]);
    asm.jcc(0x85, "plain");

    query_section(&mut asm, scratch, addrs.query_syscall, 1, scratch + 0xA0, 64);
    asm.bytes(&[0x85, 0xC0]);
    asm.jcc(0x85, "plain");
    asm.rax(scratch + 0xA0 + 44);
    asm.bytes(&[0x0F, 0xB7, 0x00]);
    asm.bytes(&[0xF7, 0xC0, 0x00, 0x20, 0x00, 0x00]);
    asm.jcc(0x84, "plain");
    asm.rax(scratch + 0xA0 + 46);
    asm.bytes(&[0x0F, 0xB7, 0x00]);
    asm.bytes(&[0xF7, 0xC0, 0x40, 0x00, 0x00, 0x00]);
    asm.jcc(0x85, "plain");
    asm.rax(scratch + 0xA0 + 48);
    asm.bytes(&[0x0F, 0xB7, 0x00]);
    asm.bytes(&[0x3D, 0x64, 0x86, 0x00, 0x00]);
    asm.jcc(0x85, "plain");

    // scratch+0xF0 is the parent's real DLL base. Force-relocate
    // rejects the preferred image base, so the child must use this one.
    asm.rax(scratch + 0xF0);
    asm.bytes(&[0x48, 0x8B, 0x00]);
    asm.bytes(&[0x48, 0x85, 0xC0]);
    asm.jcc(0x84, "use_pe");
    asm.bytes(&[0x49, 0x89, 0xC3]);
    asm.rax(scratch + 0x60);
    asm.bytes(&[0x4C, 0x89, 0x18]);
    asm.label("use_pe");
    asm.rax(scratch + 0x60);
    asm.bytes(&[0x48, 0x8B, 0x00]);
    asm.bytes(&[0x49, 0x89, 0xC3]);
    asm.rax(scratch + 0x70);
    asm.bytes(&[0x4C, 0x89, 0x18]);
    asm.rax(scratch + 0x60);
    asm.bytes(&[0x48, 0x8B, 0x10]);
    asm.rax(scratch + 0x10);
    asm.bytes(&[0x48, 0x8B, 0x00]);
    asm.bytes(&[0x48, 0x89, 0x10]);
    map_syscall(&mut asm, scratch, addrs.map_syscall);
    asm.bytes(&[0x41, 0x89, 0xC3]);
    asm.rax(scratch + 0x78);
    asm.bytes(&[0x44, 0x89, 0x18]);
    asm.bytes(&[0x85, 0xC0]);
    asm.jcc(0x89, "done");
    asm.rax(scratch + 0xE0);
    asm.bytes(&[0x48, 0x8B, 0x00]);
    asm.bytes(&[0x49, 0x89, 0xC3]);
    asm.rax(scratch + 0x10);
    asm.bytes(&[0x48, 0x8B, 0x00]);
    asm.bytes(&[0x4C, 0x89, 0x18]);

    asm.label("plain");
    map_syscall(&mut asm, scratch, addrs.map_syscall);
    asm.label("done");
    asm.bytes(&[0xC3]);
    let code = asm.finish();
    assert!(code.len() <= HOOK_CAVE_BYTES, "map hook {}", code.len());
    code
}

fn query_section(asm: &mut HookAsm, scratch: u64, syscall: u32, class: u32, out: u64, len: u32) {
    asm.rax(scratch);
    asm.bytes(&[0x48, 0x8B, 0x08]);
    asm.bytes(&[0xBA]);
    asm.bytes(&class.to_le_bytes());
    asm.rax(out);
    asm.bytes(&[0x49, 0x89, 0xC0]);
    asm.bytes(&[0x41, 0xB9]);
    asm.bytes(&len.to_le_bytes());
    asm.bytes(&[0x48, 0xC7, 0x44, 0x24, 0x28, 0x00, 0x00, 0x00, 0x00]);
    asm.bytes(&[0x4C, 0x8B, 0xD1, 0xB8]);
    asm.bytes(&syscall.to_le_bytes());
    asm.bytes(&[0x0F, 0x05]);
}

fn map_syscall(asm: &mut HookAsm, scratch: u64, syscall: u32) {
    asm.rax(scratch);
    asm.bytes(&[0x48, 0x8B, 0x08]);
    asm.rax(scratch + 8);
    asm.bytes(&[0x48, 0x8B, 0x10]);
    asm.rax(scratch + 0x10);
    asm.bytes(&[0x4C, 0x8B, 0x00]);
    asm.rax(scratch + 0x18);
    asm.bytes(&[0x4C, 0x8B, 0x08]);
    for index in 0..6u8 {
        let disp = 0x28 + index * 8;
        asm.rax(scratch + 0x20 + u64::from(index) * 8);
        asm.bytes(&[0x48, 0x8B, 0x00]);
        asm.bytes(&[0x48, 0x89, 0x44, 0x24, disp]);
    }
    asm.bytes(&[0x4C, 0x8B, 0xD1, 0xB8]);
    asm.bytes(&syscall.to_le_bytes());
    asm.bytes(&[0x0F, 0x05]);
}

/// `CreateSemaphoreA` / `CreateSemaphoreW` for a native image.
///
/// `kernelbase` performs the NT call itself, so a hook on
/// `ntdll!NtCreateSemaphore` never sees the Win32 name. This stub is
/// written over those two exports. A null name passes a null object
/// attributes pointer. Any other name is `\BaseNamedObjects\` plus the
/// original text, which `directory_retarget_shellcode` moves into the
/// package directory. Last error is 0 for a new semaphore and 183 when
/// the status is `STATUS_OBJECT_NAME_EXISTS`.
pub(crate) fn create_semaphore_win32_shellcode(
    nt_create: u64,
    rtl_status: u64,
    wide: bool,
) -> Vec<u8> {
    named_object_shellcode(nt_create, rtl_status, wide, false, false, 0)
}

/// `CreateMutexA` / `CreateMutexW` for a native image.
///
/// A null name and a name with no `\` use the semaphore prefix path and
/// call `ntdll!NtCreateMutant`. A name that already contains `\` is a
/// loader object (`Local\` or `Global\`). `passthrough` is the original
/// function, and that call keeps the caller's registers. Zero means
/// every name takes the prefix path.
pub(crate) fn create_mutex_win32_shellcode(
    nt_create: u64,
    rtl_status: u64,
    wide: bool,
    passthrough: u64,
) -> Vec<u8> {
    named_object_shellcode(nt_create, rtl_status, wide, true, false, passthrough)
}

/// `OpenSemaphoreA` / `OpenSemaphoreW`.
///
/// The name is prefixed the same way as `CreateSemaphoreA`, then passed to
/// the hooked `NtOpenSemaphore`. The caller's access mask is kept. A name
/// with `\` is not special here: jobserver names are bare.
pub(crate) fn open_semaphore_win32_shellcode(
    nt_open: u64,
    rtl_status: u64,
    wide: bool,
) -> Vec<u8> {
    named_object_shellcode(nt_open, rtl_status, wide, false, true, 0)
}

fn named_object_shellcode(
    nt_create: u64,
    rtl_status: u64,
    wide: bool,
    mutex: bool,
    open: bool,
    passthrough: u64,
) -> Vec<u8> {
    let mut asm = HookAsm::new();
    if passthrough != 0 {
        // Save the security attributes. The scan uses ecx.
        asm.bytes(&[0x49, 0x89, 0xCB]); // mov r11, rcx
        asm.bytes(&[0x4D, 0x85, 0xC0]); // test r8, r8
        asm.jcc(0x84, "bare");
        asm.bytes(&[0x49, 0x8B, 0xC0]); // mov rax, r8
        asm.bytes(&[0x45, 0x31, 0xD2]); // xor r10d, r10d
        asm.label("scan");
        asm.bytes(&[0x41, 0x81, 0xFA, 0xC8, 0x00, 0x00, 0x00]); // cmp r10d, 200
        asm.jcc(0x83, "bare");
        if wide {
            asm.bytes(&[0x0F, 0xB7, 0x08]); // movzx ecx, word [rax]
            asm.bytes(&[0x48, 0x83, 0xC0, 0x02]); // add rax, 2
        } else {
            asm.bytes(&[0x0F, 0xB6, 0x08]); // movzx ecx, byte [rax]
            asm.bytes(&[0x48, 0xFF, 0xC0]); // inc rax
        }
        asm.bytes(&[0x83, 0xF9, 0x5C]); // cmp ecx, '\'
        asm.jcc(0x84, "passthrough");
        asm.bytes(&[0x85, 0xC9]); // test ecx, ecx
        asm.jcc(0x84, "bare");
        asm.bytes(&[0x41, 0x83, 0xC2, 0x01]); // add r10d, 1
        asm.jmp("scan");
        asm.label("passthrough");
        asm.bytes(&[0x4C, 0x89, 0xD9]); // mov rcx, r11
        asm.rax(passthrough);
        asm.bytes(&[0xFF, 0xE0]); // jmp rax
        asm.label("bare");
    }
    if mutex || open {
        // CreateMutex and OpenSemaphore pass the name in r8.
        // The prefix path reads r9.
        asm.bytes(&[0x4D, 0x89, 0xC1]); // mov r9, r8
    }
    asm.bytes(&[0x55, 0x56, 0x57]); // push rbp, rsi, rdi
    asm.bytes(&[0x48, 0x89, 0xE5]); // mov rbp, rsp
    asm.bytes(&[0x48, 0x81, 0xEC, 0xC0, 0x02, 0x00, 0x00]); // sub rsp, 0x2C0
    asm.bytes(&[0xFC]); // cld
    asm.bytes(&[0x48, 0x89, 0x55, 0xF0]); // mov [rbp-10h], rdx
    asm.bytes(&[0x4C, 0x89, 0x45, 0xE8]); // mov [rbp-18h], r8
    asm.bytes(&[0x4C, 0x89, 0x4D, 0xE0]); // mov [rbp-20h], r9
    if open {
        // OpenSemaphore's access mask. The copy loop reuses ecx.
        asm.bytes(&[0x48, 0x89, 0x4D, 0xD8]); // mov [rbp-28h], rcx
    }
    asm.bytes(&[0x48, 0xC7, 0x45, 0xF8, 0x00, 0x00, 0x00, 0x00]); // mov qword [rbp-8], 0
    asm.bytes(&[0x4D, 0x85, 0xC9]); // test r9, r9
    asm.jcc(0x84, "call_null");

    asm.bytes(&[0x48, 0x8D, 0xBD, 0x98, 0xFD, 0xFF, 0xFF]); // lea rdi, [rbp-268h]
    asm.lea_rsi_rip("prefix");
    asm.bytes(&[0xB9, 0x12, 0x00, 0x00, 0x00]); // mov ecx, 18
    asm.bytes(&[0xF3, 0x66, 0xA5]); // rep movsw
    asm.bytes(&[0x48, 0x8B, 0x75, 0xE0]); // mov rsi, [rbp-20h]
    asm.bytes(&[0x31, 0xC9]); // xor ecx, ecx
    asm.label("copy");
    asm.bytes(&[0x81, 0xF9, 0xC8, 0x00, 0x00, 0x00]); // cmp ecx, 200
    asm.jcc(0x83, "too_long");
    if wide {
        asm.bytes(&[0x0F, 0xB7, 0x06]); // movzx eax, word [rsi]
        asm.bytes(&[0x48, 0x83, 0xC6, 0x02]); // add rsi, 2
    } else {
        asm.bytes(&[0x0F, 0xB6, 0x06]); // movzx eax, byte [rsi]
        asm.bytes(&[0x48, 0xFF, 0xC6]); // inc rsi
    }
    asm.bytes(&[0x66, 0x89, 0x07]); // mov [rdi], ax
    asm.bytes(&[0x48, 0x83, 0xC7, 0x02]); // add rdi, 2
    asm.bytes(&[0xFF, 0xC1]); // inc ecx
    asm.bytes(&[0x85, 0xC0]); // test eax, eax
    asm.jcc(0x85, "copy");

    asm.bytes(&[0x8D, 0x41, 0x11]); // lea eax, [rcx+17]
    asm.bytes(&[0xD1, 0xE0]); // shl eax, 1
    asm.bytes(&[0x66, 0x89, 0x45, 0x98]); // mov [rbp-68h], ax
    asm.bytes(&[0x83, 0xC0, 0x02]); // add eax, 2
    asm.bytes(&[0x66, 0x89, 0x45, 0x9A]); // mov [rbp-66h], ax
    asm.bytes(&[0x48, 0x8D, 0x85, 0x98, 0xFD, 0xFF, 0xFF]); // lea rax, [rbp-268h]
    asm.bytes(&[0x48, 0x89, 0x45, 0xA0]); // mov [rbp-60h], rax
    asm.bytes(&[0xC7, 0x45, 0xA8, 0x30, 0x00, 0x00, 0x00]); // length 0x30
    asm.bytes(&[0xC7, 0x45, 0xAC, 0x00, 0x00, 0x00, 0x00]);
    asm.bytes(&[0x48, 0xC7, 0x45, 0xB0, 0x00, 0x00, 0x00, 0x00]); // root
    asm.bytes(&[0x48, 0x8D, 0x45, 0x98]); // lea rax, [rbp-68h]
    asm.bytes(&[0x48, 0x89, 0x45, 0xB8]); // object name
    asm.bytes(&[0xC7, 0x45, 0xC0, 0x40, 0x00, 0x00, 0x00]); // OBJ_CASE_INSENSITIVE
    asm.bytes(&[0xC7, 0x45, 0xC4, 0x00, 0x00, 0x00, 0x00]);
    asm.bytes(&[0x48, 0xC7, 0x45, 0xC8, 0x00, 0x00, 0x00, 0x00]); // security
    asm.bytes(&[0x48, 0xC7, 0x45, 0xD0, 0x00, 0x00, 0x00, 0x00]);
    asm.bytes(&[0x4C, 0x8D, 0x45, 0xA8]); // lea r8, [rbp-58h]
    asm.jmp("call_nt");

    asm.label("call_null");
    asm.bytes(&[0x4D, 0x33, 0xC0]); // xor r8, r8
    asm.label("call_nt");
    asm.bytes(&[0x48, 0x8D, 0x4D, 0xF8]); // lea rcx, [rbp-8]
    if open {
        asm.bytes(&[0x8B, 0x55, 0xD8]); // mov edx, saved access
    } else if mutex {
        asm.bytes(&[0xBA, 0x01, 0x00, 0x1F, 0x00]); // MUTANT_ALL_ACCESS
        asm.bytes(&[0x44, 0x8B, 0x4D, 0xF0]); // mov r9d, owner
    } else {
        asm.bytes(&[0xBA, 0x03, 0x00, 0x1F, 0x00]); // SEMAPHORE_ALL_ACCESS
        asm.bytes(&[0x44, 0x8B, 0x4D, 0xF0]); // mov r9d, [rbp-10h]
        asm.bytes(&[0x8B, 0x45, 0xE8]); // mov eax, [rbp-18h]
        asm.bytes(&[0x89, 0x44, 0x24, 0x20]); // fifth argument, before call
    }
    asm.rax(nt_create);
    asm.bytes(&[0xFF, 0xD0]); // call rax
    asm.bytes(&[0x85, 0xC0]); // test eax, eax
    asm.jcc(0x88, "fail");
    asm.bytes(&[0x3D, 0x00, 0x00, 0x00, 0x40]); // cmp eax, STATUS_OBJECT_NAME_EXISTS
    asm.jcc(0x84, "exists");
    asm.bytes(&[
        0x65, 0xC7, 0x04, 0x25, 0x68, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]); // mov dword gs:[68h], 0
    asm.jmp("return_handle");
    asm.label("exists");
    asm.bytes(&[
        0x65, 0xC7, 0x04, 0x25, 0x68, 0x00, 0x00, 0x00, 0xB7, 0x00, 0x00, 0x00,
    ]); // mov dword gs:[68h], 183
    asm.label("return_handle");
    asm.bytes(&[0x48, 0x8B, 0x45, 0xF8]); // mov rax, [rbp-8]
    asm.jmp("epilogue");
    asm.label("too_long");
    asm.bytes(&[
        0x65, 0xC7, 0x04, 0x25, 0x68, 0x00, 0x00, 0x00, 0x57, 0x00, 0x00, 0x00,
    ]); // ERROR_INVALID_PARAMETER
    asm.jmp("return_null");
    asm.label("fail");
    asm.bytes(&[0x89, 0xC1]); // mov ecx, eax
    asm.rax(rtl_status);
    asm.bytes(&[0xFF, 0xD0]); // call RtlNtStatusToDosError
    asm.bytes(&[0x65, 0x89, 0x04, 0x25, 0x68, 0x00, 0x00, 0x00]); // mov gs:[68h], eax
    asm.label("return_null");
    asm.bytes(&[0x31, 0xC0]); // xor eax, eax
    asm.label("epilogue");
    asm.bytes(&[0x48, 0x89, 0xEC, 0x5F, 0x5E, 0x5D, 0xC3]);
    asm.label("prefix");
    for unit in "\\BaseNamedObjects\\".encode_utf16() {
        asm.bytes(&unit.to_le_bytes());
    }
    let code = asm.finish();
    assert!(
        code.len() <= HOOK_CAVE_BYTES,
        "named object stub {}",
        code.len()
    );
    code
}

/// Pass-through `NtMapViewOfSection` that stops once, after `kernelbase.dll`
/// is mapped, until the launcher has patched its semaphore exports.
///
/// `page` is zeroed. `+0` is 0 while waiting, 1 while this hook spins, 2
/// after the patch, and 3 if the launcher gave up. `+8` is the image base.
pub(crate) fn kernelbase_seen_shellcode(syscall: u32, page: u64) -> Vec<u8> {
    let mut asm = HookAsm::new();
    asm.rax(page);
    asm.bytes(&[0x83, 0x38, 0x00]); // cmp dword [rax], 0
    asm.jcc(0x85, "passthrough");
    // Shadow starts at [rsp+8]. [rsp] is the return address.
    asm.bytes(&[0x4C, 0x89, 0x44, 0x24, 0x08]); // mov [rsp+8], r8
    asm.bytes(&[0x4C, 0x8B, 0xD1, 0xB8]);
    asm.bytes(&syscall.to_le_bytes());
    asm.bytes(&[0x0F, 0x05]);
    asm.bytes(&[0x48, 0x89, 0x44, 0x24, 0x10]); // mov [rsp+10h], rax
    asm.bytes(&[0x85, 0xC0]);
    asm.jcc(0x88, "return_status");
    asm.bytes(&[0x4C, 0x8B, 0x44, 0x24, 0x08]); // mov r8, [rsp+8]
    asm.bytes(&[0x4D, 0x8B, 0x18]); // mov r11, [r8]
    asm.bytes(&[0x4D, 0x85, 0xDB]);
    asm.jcc(0x84, "return_status");
    asm.bytes(&[0x66, 0x41, 0x81, 0x3B, 0x4D, 0x5A]); // MZ
    asm.jcc(0x85, "return_status");
    asm.bytes(&[0x41, 0x8B, 0x43, 0x3C]); // e_lfanew
    asm.bytes(&[0x3D, 0x00, 0x04, 0x00, 0x00]);
    asm.jcc(0x87, "return_status");
    asm.bytes(&[0x41, 0x81, 0x3C, 0x03, 0x50, 0x45, 0x00, 0x00]);
    asm.jcc(0x85, "return_status");
    asm.bytes(&[0x66, 0x41, 0x81, 0x7C, 0x03, 0x18, 0x0B, 0x02]); // PE32+
    asm.jcc(0x85, "return_status");
    asm.bytes(&[0x41, 0x8B, 0x8C, 0x03, 0x88, 0x00, 0x00, 0x00]); // export RVA
    asm.bytes(&[0x85, 0xC9]);
    asm.jcc(0x84, "return_status");
    asm.bytes(&[0x81, 0xF9, 0x00, 0x00, 0x00, 0x80]);
    asm.jcc(0x83, "return_status");
    asm.bytes(&[0x41, 0x8B, 0x4C, 0x0B, 0x0C]); // name RVA
    asm.bytes(&[0x81, 0xF9, 0x00, 0x00, 0x00, 0x80]);
    asm.jcc(0x83, "return_status");
    asm.bytes(&[0x48, 0x89, 0x74, 0x24, 0x18]); // save rsi
    asm.bytes(&[0x4C, 0x89, 0x5C, 0x24, 0x20]); // save base
    asm.bytes(&[0x49, 0x8D, 0x14, 0x0B]); // lea rdx, [r11+rcx]
    asm.lea_rsi_rip("image_name");
    asm.bytes(&[0x31, 0xC9]);
    asm.label("next_char");
    asm.bytes(&[0x83, 0xF9, 0x0F]); // 15
    asm.jcc(0x84, "matched");
    asm.bytes(&[0x0F, 0xB6, 0x04, 0x0A]); // movzx eax, byte [rdx+rcx]
    asm.bytes(&[0x44, 0x0F, 0xB6, 0x1C, 0x0E]); // movzx r11d, byte [rsi+rcx]
    asm.bytes(&[0x83, 0xC8, 0x20]); // or eax, 0x20
    asm.bytes(&[0x41, 0x83, 0xCB, 0x20]); // or r11d, 0x20
    asm.bytes(&[0x44, 0x39, 0xD8]); // cmp eax, r11d
    asm.jcc(0x85, "restore");
    asm.bytes(&[0xFF, 0xC1]);
    asm.jmp("next_char");
    asm.label("matched");
    asm.rax(page);
    asm.bytes(&[0x48, 0x8B, 0x4C, 0x24, 0x20]); // mov rcx, saved base
    asm.bytes(&[0x48, 0x89, 0x48, 0x08]); // mov [rax+8], rcx
    asm.bytes(&[0x49, 0x89, 0xC3]); // mov r11, rax
    asm.bytes(&[0x31, 0xC0]); // xor eax, eax
    asm.bytes(&[0xBA, 0x01, 0x00, 0x00, 0x00]); // mov edx, 1
    asm.bytes(&[0xF0, 0x41, 0x0F, 0xB1, 0x13]); // lock cmpxchg [r11], edx
    asm.jcc(0x85, "restore");
    asm.label("spin");
    asm.bytes(&[0xF3, 0x90]); // pause
    asm.bytes(&[0x41, 0x83, 0x3B, 0x01]); // cmp dword [r11], 1
    asm.jcc(0x84, "spin");
    asm.label("restore");
    asm.bytes(&[0x48, 0x8B, 0x74, 0x24, 0x18]); // mov rsi, [rsp+18h]
    asm.label("return_status");
    asm.bytes(&[0x48, 0x8B, 0x44, 0x24, 0x10]);
    asm.bytes(&[0xC3]);
    asm.label("passthrough");
    asm.bytes(&[0x4C, 0x8B, 0xD1, 0xB8]);
    asm.bytes(&syscall.to_le_bytes());
    asm.bytes(&[0x0F, 0x05, 0xC3]);
    asm.label("image_name");
    asm.bytes(b"kernelbase.dll\0");
    let code = asm.finish();
    assert!(code.len() <= HOOK_CAVE_BYTES, "kernelbase watch {}", code.len());
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retarget_shifts_only_pointers_inside_the_source_image() {
        let from = 0x10e_0000u64;
        let size = 0x36_1000u64;
        let delta = 0x1_0000_0000 - from;
        let inside = from + 0x1200;
        let outside = 0x640_000u64;
        let mut buf = Vec::new();
        buf.extend_from_slice(&inside.to_le_bytes());
        buf.extend_from_slice(&outside.to_le_bytes());
        buf.extend_from_slice(&7u64.to_le_bytes());
        buf.extend_from_slice(&(from + size).to_le_bytes());
        let packed = u64::from(0x0010_u32) | (u64::from(0x0020_u32) << 32);
        buf.extend_from_slice(&packed.to_le_bytes());
        let count = retarget_image_pointers(&mut buf, from + 0x207000, from, size, delta);
        assert_eq!(count, 1);
        assert_eq!(
            u64::from_le_bytes(buf[0..8].try_into().unwrap()),
            inside + delta
        );
        assert_eq!(u64::from_le_bytes(buf[8..16].try_into().unwrap()), outside);
        assert_eq!(u64::from_le_bytes(buf[16..24].try_into().unwrap()), 7);
        assert_eq!(
            u64::from_le_bytes(buf[24..32].try_into().unwrap()),
            from + size
        );
        assert_eq!(u64::from_le_bytes(buf[32..40].try_into().unwrap()), packed);

        let mut odd = vec![0u8; 16];
        odd[2..10].copy_from_slice(&inside.to_le_bytes());
        let count = retarget_image_pointers(&mut odd, 0, from, size, delta);
        assert_eq!(count, 0);
        assert_eq!(
            u64::from_le_bytes(odd[2..10].try_into().unwrap()),
            inside
        );
        let mut aligned = vec![0xABu8; 7];
        aligned.extend_from_slice(&inside.to_le_bytes());
        let count = retarget_image_pointers(&mut aligned, 0x1001, from, size, delta);
        assert_eq!(count, 1);
        assert_eq!(aligned[0], 0xAB);
        assert_eq!(
            u64::from_le_bytes(aligned[7..15].try_into().unwrap()),
            inside + delta
        );
    }

    #[test]
    fn pe_export_rva_finds_the_named_symbol() {
        let mut dll = vec![0u8; 0x400];
        dll[0] = b'M';
        dll[1] = b'Z';
        dll[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        let pe = 0x80usize;
        dll[pe..pe + 4].copy_from_slice(b"PE\0\0");
        dll[pe + 6..pe + 8].copy_from_slice(&1u16.to_le_bytes());
        dll[pe + 20..pe + 22].copy_from_slice(&0xF0u16.to_le_bytes());
        let opt = pe + 24;
        dll[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
        dll[opt + 112..opt + 116].copy_from_slice(&0x1000u32.to_le_bytes());
        dll[opt + 116..opt + 120].copy_from_slice(&0x100u32.to_le_bytes());
        let table = opt + 0xF0;
        dll[table..table + 8].copy_from_slice(b".rdata\0\0");
        dll[table + 8..table + 12].copy_from_slice(&0x200u32.to_le_bytes());
        dll[table + 12..table + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        dll[table + 16..table + 20].copy_from_slice(&0x200u32.to_le_bytes());
        dll[table + 20..table + 24].copy_from_slice(&0x200u32.to_le_bytes());
        dll[0x218..0x21C].copy_from_slice(&1u32.to_le_bytes());
        dll[0x21C..0x220].copy_from_slice(&0x1040u32.to_le_bytes());
        dll[0x220..0x224].copy_from_slice(&0x1048u32.to_le_bytes());
        dll[0x224..0x228].copy_from_slice(&0x1050u32.to_le_bytes());
        dll[0x240..0x244].copy_from_slice(&0x2078_A0u32.to_le_bytes());
        dll[0x248..0x24C].copy_from_slice(&0x1060u32.to_le_bytes());
        let symbol = b"__cygwin_user_data";
        dll[0x260..0x260 + symbol.len()].copy_from_slice(symbol);
        assert_eq!(
            pe_export_rva(&dll, b"__cygwin_user_data"),
            Some(0x2078_A0)
        );
        assert_eq!(pe_export_rva(&dll, b"missing"), None);
    }

    #[test]
    fn retarget_applies_one_range_per_slot() {
        let exe = 0x260_000u64;
        let dll = 0xc90_000u64;
        let ptr = 0x48d_1d0u64;
        let exe_delta = 0x79_0000u64;
        let mut buf = ptr.to_le_bytes().to_vec();
        let count = retarget_image_ranges(
            &mut buf,
            0,
            &[
                (exe, exe + 0x258_000, exe_delta),
                (dll, dll + 0x36_1000, 0x1_0000_0000 - dll),
            ],
        );
        assert_eq!(count, 1);
        assert_eq!(
            u64::from_le_bytes(buf.try_into().unwrap()),
            ptr + exe_delta
        );
    }

    #[test]
    fn section_hook_leaves_image_maps_on_the_real_syscall() {
        let code = section_sd_shellcode(0x1122_3344_5566_7788, 0x41);
        assert_eq!(&code[..4], &[0x8B, 0x44, 0x24, 0x30]);
        let skip = code[10] as usize;
        let land = 11 + skip;
        assert_eq!(&code[land..land + 3], &[0x4C, 0x8B, 0xD1]);
        assert!(code.ends_with(&[0x0F, 0x05, 0xC3]));
    }

    #[repr(C)]
    struct TestUnicode {
        length: u16,
        maximum_length: u16,
        buffer: *mut u16,
    }

    #[repr(C)]
    struct TestAttrs {
        length: u32,
        root_directory: *mut core::ffi::c_void,
        object_name: *mut TestUnicode,
        attributes: u32,
        security_descriptor: *mut core::ffi::c_void,
        security_quality_of_service: *mut core::ffi::c_void,
    }

    const ROOT: u64 = 0x1111_2222_3333_4444;
    const SD: u64 = 0x5555_6666_7777_8888;

    unsafe extern "system" {
        fn VirtualAlloc(addr: *mut u8, size: usize, alloc: u32, protect: u32) -> *mut u8;
        fn VirtualFree(addr: *mut u8, size: usize, free_type: u32) -> i32;
    }

    fn nop_syscall(code: &mut [u8]) {
        let pos = code
            .windows(2)
            .position(|window| window == [0x0F, 0x05])
            .expect("syscall");
        code[pos] = 0x90;
        code[pos + 1] = 0x90;
    }

    struct Ran {
        root: u64,
        sd: u64,
        name: Option<String>,
    }

    fn run(code: &[u8], attrs: *mut TestAttrs) -> Ran {
        let mut code = code.to_vec();
        nop_syscall(&mut code);
        unsafe {
            let page = VirtualAlloc(std::ptr::null_mut(), code.len(), 0x3000, 0x40);
            assert!(!page.is_null(), "VirtualAlloc");
            std::ptr::copy_nonoverlapping(code.as_ptr(), page, code.len());
            // The rewrite path stores the duplex create parameters in the
            // caller's stack slots. Pass the full argument list so those
            // stores stay inside this frame.
            let func: unsafe extern "system" fn(
                *mut *mut core::ffi::c_void,
                u32,
                *mut TestAttrs,
                *mut core::ffi::c_void,
                u32,
                u32,
                u32,
                u32,
                u32,
                u32,
                u32,
                u32,
                u32,
                *mut i64,
            ) -> u32 = std::mem::transmute(page);
            let mut timeout = -500_000i64;
            let mut ignored = std::ptr::null_mut();
            func(
                &mut ignored,
                0,
                attrs,
                std::ptr::null_mut(),
                0,
                0,
                0,
                0,
                0,
                0,
                1,
                4096,
                4096,
                &mut timeout,
            );
            let ran = if attrs.is_null() {
                Ran {
                    root: 0,
                    sd: 0,
                    name: None,
                }
            } else {
                let attrs = &*attrs;
                let name = if attrs.object_name.is_null() {
                    None
                } else {
                    let unicode = &*attrs.object_name;
                    let count = usize::from(unicode.length) / 2;
                    let words = std::slice::from_raw_parts(unicode.buffer, count);
                    Some(String::from_utf16_lossy(words))
                };
                Ran {
                    root: attrs.root_directory as u64,
                    sd: attrs.security_descriptor as u64,
                    name,
                }
            };
            assert_ne!(VirtualFree(page, 0, 0x8000), 0);
            ran
        }
    }

    fn name_of(text: &str) -> (Vec<u16>, TestUnicode) {
        let mut units: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        let unicode = TestUnicode {
            length: u16::try_from((units.len() - 1) * 2).unwrap(),
            maximum_length: u16::try_from(units.len() * 2).unwrap(),
            buffer: units.as_mut_ptr(),
        };
        (units, unicode)
    }

    fn attrs_for(unicode: &mut TestUnicode, root: u64) -> TestAttrs {
        TestAttrs {
            length: std::mem::size_of::<TestAttrs>() as u32,
            root_directory: root as *mut core::ffi::c_void,
            object_name: unicode,
            attributes: 0,
            security_descriptor: std::ptr::null_mut(),
            security_quality_of_service: std::ptr::null_mut(),
        }
    }

    #[test]
    fn preferred_chunks_keep_rdata_and_leave_the_shared_section() {
        let mut dll = vec![0u8; 0x200];
        dll[0] = b'M';
        dll[1] = b'Z';
        dll[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        let pe = 0x80;
        dll[pe..pe + 4].copy_from_slice(b"PE\0\0");
        dll[pe + 6..pe + 8].copy_from_slice(&4u16.to_le_bytes());
        dll[pe + 20..pe + 22].copy_from_slice(&0xF0u16.to_le_bytes());
        let opt = pe + 24;
        dll.resize(0x320, 0);
        dll[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
        dll[opt + 24..opt + 32].copy_from_slice(&0x2100_4000_0u64.to_le_bytes());
        dll[opt + 56..opt + 60].copy_from_slice(&0x4_0000u32.to_le_bytes());
        let table = opt + 0xF0;
        dll[table..table + 8].copy_from_slice(b".rdata\0\0");
        dll[table + 8..table + 12].copy_from_slice(&4u32.to_le_bytes());
        dll[table + 12..table + 16].copy_from_slice(&0x1_0000u32.to_le_bytes());
        dll[table + 16..table + 20].copy_from_slice(&4u32.to_le_bytes());
        dll[table + 20..table + 24].copy_from_slice(&0x180u32.to_le_bytes());
        let shared = table + 40;
        dll[shared..shared + 8].copy_from_slice(b".cygwin_");
        dll[shared + 8..shared + 12].copy_from_slice(&0x10u32.to_le_bytes());
        dll[shared + 12..shared + 16].copy_from_slice(&0x3_0000u32.to_le_bytes());
        dll[shared + 16..shared + 20].copy_from_slice(&4u32.to_le_bytes());
        dll[shared + 20..shared + 24].copy_from_slice(&0x300u32.to_le_bytes());
        let reloc = table + 80;
        dll[reloc..reloc + 8].copy_from_slice(b".reloc\0\0");
        dll[reloc + 8..reloc + 12].copy_from_slice(&4u32.to_le_bytes());
        dll[reloc + 12..reloc + 16].copy_from_slice(&0x3_1000u32.to_le_bytes());
        dll[reloc + 16..reloc + 20].copy_from_slice(&4u32.to_le_bytes());
        dll[reloc + 20..reloc + 24].copy_from_slice(&0x304u32.to_le_bytes());
        let idata = table + 120;
        dll[idata..idata + 8].copy_from_slice(b".idata\0\0");
        dll[idata + 8..idata + 12].copy_from_slice(&4u32.to_le_bytes());
        dll[idata + 12..idata + 16].copy_from_slice(&0x3_2000u32.to_le_bytes());
        dll[idata + 16..idata + 20].copy_from_slice(&4u32.to_le_bytes());
        dll[idata + 20..idata + 24].copy_from_slice(&0x308u32.to_le_bytes());
        dll[0x180..0x184].copy_from_slice(&[9, 8, 7, 6]);
        dll[0x300..0x304].copy_from_slice(&[0xC1, 0xC2, 0xC3, 0xC4]);
        dll[0x304..0x308].copy_from_slice(&[0xA1, 0xA2, 0xA3, 0xA4]);
        dll[0x308..0x30C].copy_from_slice(&[0xB1, 0xB2, 0xB3, 0xB4]);
        let (base, chunks) = preferred_image_chunks(&dll).expect("chunks");
        assert_eq!(base, 0x2100_4000_0);
        assert!(
            chunks.iter().all(|chunk| chunk.offset < 0x3_0000),
            "shared section range was reserved"
        );
        let flat: Vec<u8> = chunks.iter().flat_map(|chunk| chunk.bytes.iter().copied()).collect();
        for marker in [
            [0xC1, 0xC2, 0xC3, 0xC4],
            [0xA1, 0xA2, 0xA3, 0xA4],
            [0xB1, 0xB2, 0xB3, 0xB4],
        ] {
            assert!(
                !flat.windows(4).any(|window| window == marker),
                "hole section {marker:?} was claimed as covered"
            );
        }
        let rdata = chunks
            .iter()
            .find(|chunk| chunk.offset <= 0x1_0000 && chunk.offset + chunk.bytes.len() > 0x1_0004)
            .expect("rdata chunk");
        let at = 0x1_0000 - rdata.offset;
        assert_eq!(&rdata.bytes[at..at + 4], &[9, 8, 7, 6]);
    }

    #[test]
    fn pipe_hook_syscall_creates_a_local_pipe() {
        unsafe extern "system" {
            fn GetProcAddress(
                module: *mut core::ffi::c_void,
                name: *const u8,
            ) -> *mut core::ffi::c_void;
            fn GetModuleHandleW(name: *const u16) -> *mut core::ffi::c_void;
        }
        #[repr(C)]
        struct IoStatus {
            status: usize,
            information: usize,
        }
        type Pipe = unsafe extern "system" fn(
            *mut *mut core::ffi::c_void,
            u32,
            *mut TestAttrs,
            *mut IoStatus,
            u32,
            u32,
            u32,
            u32,
            u32,
            u32,
            u32,
            u32,
            u32,
            *mut i64,
        ) -> i32;
        let ntdll: Vec<u16> = "ntdll.dll".encode_utf16().chain(std::iter::once(0)).collect();
        let module = unsafe { GetModuleHandleW(ntdll.as_ptr()) };
        let stub = unsafe { GetProcAddress(module, c"NtCreateNamedPipeFile".as_ptr().cast()) };
        let close_stub = unsafe { GetProcAddress(module, c"NtClose".as_ptr().cast()) };
        assert!(!stub.is_null() && !close_stub.is_null());
        let mut head = [0u8; 8];
        unsafe { std::ptr::copy_nonoverlapping(stub.cast::<u8>(), head.as_mut_ptr(), 8) };
        let syscall = u32::from_le_bytes(head[4..8].try_into().unwrap());
        let code = pipe_local_shellcode(LOCAL, 0, syscall);
        let (_units, mut unicode) = name_of(r"\??\pipe\msys-testleaf-20756-sigwait");
        let mut attrs = attrs_for(&mut unicode, 0x11);
        attrs.attributes = 0x40;
        let mut io = IoStatus {
            status: 0,
            information: 0,
        };
        let mut timeout = -500_000i64;
        let status = unsafe {
            let page = VirtualAlloc(std::ptr::null_mut(), code.len(), 0x3000, 0x40);
            assert!(!page.is_null());
            std::ptr::copy_nonoverlapping(code.as_ptr(), page, code.len());
            let func: Pipe = std::mem::transmute(page);
            let mut handle = std::ptr::null_mut();
            let status = func(
                &mut handle,
                0xC010_0000,
                &mut attrs,
                &mut io,
                3,
                2,
                0,
                0,
                0,
                0,
                1,
                4096,
                4096,
                &mut timeout,
            );
            let shown = if attrs.object_name.is_null() {
                String::new()
            } else {
                let unicode = &*attrs.object_name;
                let count = usize::from(unicode.length) / 2;
                let words = std::slice::from_raw_parts(unicode.buffer, count);
                String::from_utf16_lossy(words)
            };
            if !handle.is_null() {
                let close: unsafe extern "system" fn(*mut core::ffi::c_void) -> i32 =
                    std::mem::transmute(close_stub);
                close(handle);
            }
            assert_ne!(VirtualFree(page, 0, 0x8000), 0);
            assert!(
                shown.contains(r"LOCAL\msys-testleaf-20756-sigwait"),
                "{shown:?}"
            );
            status
        };
        assert_eq!(status, 0, "hook pipe {status:#x}");
    }

    #[test]
    fn prefix_widths_match_the_installed_dll() {
        assert_eq!(wchar_count(BASE), 18);
        assert_eq!(wchar_count(BNOLINKS), 19);
        assert_eq!(wchar_count(SESSIONS), 10);
        assert_eq!(wchar_count(SESSION_MARK), 8);
        assert_eq!(wchar_count(LOCAL), 6);
        assert_eq!(wchar_count(DOS_PIPE), 9);
        assert_eq!(wchar_count(NT_PIPE), 18);
        const _: () = assert!(std::mem::offset_of!(TestAttrs, root_directory) == 8);
        const _: () = assert!(std::mem::offset_of!(TestAttrs, object_name) == 0x10);
        const _: () = assert!(std::mem::offset_of!(TestAttrs, security_descriptor) == 0x20);
        const _: () = assert!(std::mem::offset_of!(TestUnicode, buffer) == 8);
    }

    #[test]
    fn directory_hook_syscall_creates_the_leaf() {
        // Names stay local. `windows.rs` already imports the real
        // `NtCreateDirectoryObject`, and `-D warnings` rejects a second
        // declaration.
        unsafe extern "system" {
            fn GetProcAddress(
                module: *mut core::ffi::c_void,
                name: *const u8,
            ) -> *mut core::ffi::c_void;
            fn GetModuleHandleW(name: *const u16) -> *mut core::ffi::c_void;
        }
        type CreateDir = unsafe extern "system" fn(
            *mut *mut core::ffi::c_void,
            u32,
            *mut core::ffi::c_void,
        ) -> i32;
        type Close = unsafe extern "system" fn(*mut core::ffi::c_void) -> i32;
        let ntdll: Vec<u16> = "ntdll.dll".encode_utf16().chain(std::iter::once(0)).collect();
        let module = unsafe { GetModuleHandleW(ntdll.as_ptr()) };
        assert!(!module.is_null());
        let stub = unsafe { GetProcAddress(module, c"NtCreateDirectoryObject".as_ptr().cast()) };
        let close_stub = unsafe { GetProcAddress(module, c"NtClose".as_ptr().cast()) };
        assert!(!stub.is_null() && !close_stub.is_null());
        let mut head = [0u8; 8];
        unsafe { std::ptr::copy_nonoverlapping(stub.cast::<u8>(), head.as_mut_ptr(), 8) };
        assert_eq!(head[0..4], [0x4C, 0x8B, 0xD1, 0xB8]);
        let syscall = u32::from_le_bytes(head[4..8].try_into().unwrap());
        let create: CreateDir = unsafe { std::mem::transmute(stub) };
        let close: Close = unsafe { std::mem::transmute(close_stub) };
        let mut root = std::ptr::null_mut();
        let created = unsafe { create(&mut root, 0x000F_000F, std::ptr::null_mut()) };
        assert_eq!(created, 0, "unnamed directory {created:#x}");
        let code = directory_retarget_shellcode(root as u64, 0, syscall);
        // Leave the syscall in place. `run` would nop it.
        let (_units, mut unicode) = name_of(r"\BaseNamedObjects\msys-2.0S5-abcdef");
        let mut attrs = attrs_for(&mut unicode, 0);
        let status = unsafe {
            let page = VirtualAlloc(std::ptr::null_mut(), code.len(), 0x3000, 0x40);
            assert!(!page.is_null());
            std::ptr::copy_nonoverlapping(code.as_ptr(), page, code.len());
            let func: unsafe extern "system" fn(
                *mut *mut core::ffi::c_void,
                u32,
                *mut TestAttrs,
            ) -> i32 = std::mem::transmute(page);
            let mut handle = std::ptr::null_mut();
            let status = func(&mut handle, 0x000F_000F, &mut attrs);
            if !handle.is_null() {
                close(handle);
            }
            assert_ne!(VirtualFree(page, 0, 0x8000), 0);
            status
        };
        unsafe { close(root) };
        let name = unsafe {
            let count = usize::from(unicode.length) / 2;
            let words = std::slice::from_raw_parts(unicode.buffer, count);
            String::from_utf16_lossy(words)
        };
        assert_eq!(name, "msys-2.0S5-abcdef");
        assert_eq!(status, 0, "retarget status {status:#x} name {name:?}");
    }

    #[test]
    fn directory_hook_moves_the_global_leaf() {
        let code = directory_retarget_shellcode(ROOT, SD, 0x55);
        let (_units, mut unicode) = name_of(r"\BaseNamedObjects\msys-2.0S5-abcdef");
        let mut attrs = attrs_for(&mut unicode, 0);
        let ran = run(&code, &mut attrs);
        assert_eq!(ran.name.as_deref(), Some("msys-2.0S5-abcdef"));
        assert_eq!(ran.root, ROOT);
        assert_eq!(ran.sd, SD);
    }

    #[test]
    fn directory_hook_prefixes_the_session_leaf() {
        let code = directory_retarget_shellcode(ROOT, SD, 0x55);
        let (_units, mut unicode) = name_of(r"\Sessions\BNOLINKS\1\msys-2.0S5-abcdef");
        let mut attrs = attrs_for(&mut unicode, 0);
        let ran = run(&code, &mut attrs);
        assert_eq!(ran.name.as_deref(), Some("Session-msys-2.0S5-abcdef"));
        assert_eq!(ran.root, ROOT);
    }

    #[test]
    fn directory_hook_strips_the_session_base_prefix() {
        let code = directory_retarget_shellcode(ROOT, SD, 0x55);
        let (_units, mut unicode) = name_of(r"\Sessions\12\BaseNamedObjects\msys-leaf");
        let mut attrs = attrs_for(&mut unicode, 0);
        let ran = run(&code, &mut attrs);
        assert_eq!(ran.name.as_deref(), Some("msys-leaf"));
        assert_eq!(ran.root, ROOT);
    }

    #[test]
    fn directory_hook_leaves_other_names() {
        let code = directory_retarget_shellcode(ROOT, SD, 0x55);
        let (_units, mut unicode) = name_of(r"\Device\KsecDD");
        let mut attrs = attrs_for(&mut unicode, 0);
        let ran = run(&code, &mut attrs);
        assert_eq!(ran.name.as_deref(), Some(r"\Device\KsecDD"));
        assert_eq!(ran.root, 0);
        assert_eq!(ran.sd, SD);

        let code = directory_retarget_shellcode(0, SD, 0x55);
        let (_units, mut unicode) = name_of(r"\BaseNamedObjects\msys-2.0S5-abcdef");
        let mut attrs = attrs_for(&mut unicode, 0);
        let ran = run(&code, &mut attrs);
        assert_eq!(ran.name.as_deref(), Some(r"\BaseNamedObjects\msys-2.0S5-abcdef"));
        assert_eq!(ran.root, 0);

        let code = directory_retarget_shellcode(ROOT, SD, 0x55);
        let (_units, mut unicode) = name_of(r"\BaseNamedObjects\msys-2.0S5-abcdef");
        let mut attrs = attrs_for(&mut unicode, 0x99);
        let ran = run(&code, &mut attrs);
        assert_eq!(ran.name.as_deref(), Some(r"\BaseNamedObjects\msys-2.0S5-abcdef"));
        assert_eq!(ran.root, 0x99);
    }

    #[test]
    fn directory_hook_accepts_a_null_name() {
        let code = directory_retarget_shellcode(ROOT, SD, 0x55);
        let mut attrs = TestAttrs {
            length: std::mem::size_of::<TestAttrs>() as u32,
            root_directory: std::ptr::null_mut(),
            object_name: std::ptr::null_mut(),
            attributes: 0,
            security_descriptor: std::ptr::null_mut(),
            security_quality_of_service: std::ptr::null_mut(),
        };
        let ran = run(&code, &mut attrs);
        assert_eq!(ran.name, None);
        assert_eq!(ran.sd, SD);
        run(&code, std::ptr::null_mut());
    }

    #[test]
    fn sd_replace_keeps_an_anonymous_pipe_name() {
        let code = sd_replace_shellcode(SD, 0x55);
        let (_units, mut unicode) = name_of(r"\??\PIPE\Win32Pipes.1.2");
        let mut attrs = attrs_for(&mut unicode, 0);
        let ran = run(&code, &mut attrs);
        assert_eq!(ran.name.as_deref(), Some(r"\??\PIPE\Win32Pipes.1.2"));
        assert_eq!(ran.sd, SD);
        let local = pipe_local_shellcode(LOCAL, SD, 0x55);
        let (_units, mut renamed) = name_of(r"\??\PIPE\Win32Pipes.1.2");
        let mut renamed_attrs = attrs_for(&mut renamed, 0);
        let ran = run(&local, &mut renamed_attrs);
        assert_ne!(ran.name.as_deref(), Some(r"\??\PIPE\Win32Pipes.1.2"));
        let ran = run(&code, std::ptr::null_mut());
        assert_eq!(ran.sd, 0, "a null attributes pointer is not a descriptor");
    }

    #[test]
    fn pipe_hook_inserts_the_local_namespace() {
        let code = pipe_local_shellcode(LOCAL, SD, 0x55);
        let (_units, mut unicode) = name_of(r"\??\PIPE\msys-key-1-");
        let mut attrs = attrs_for(&mut unicode, 0x99);
        let ran = run(&code, &mut attrs);
        assert_eq!(
            ran.name.as_deref(),
            Some(r"\Device\NamedPipe\LOCAL\msys-key-1-")
        );
        assert_eq!(ran.root, 0);
        assert_eq!(ran.sd, SD);

        let (_units, mut unicode) = name_of(r"\??\PIPE\msys-key-2-");
        let mut attrs = attrs_for(&mut unicode, 0);
        let mut granted = [0u8; 48];
        granted[0] = 1;
        granted[32..40].copy_from_slice(&0x1000u64.to_le_bytes());
        attrs.security_descriptor = granted.as_mut_ptr().cast();
        let ran = run(&code, &mut attrs);
        assert_eq!(ran.sd, SD);

        let (_units, mut unicode) = name_of(r"\??\PIPE\msys-key-3-");
        let mut attrs = attrs_for(&mut unicode, 0);
        let mut empty = [0u8; 48];
        empty[0] = 1;
        attrs.security_descriptor = empty.as_mut_ptr().cast();
        let ran = run(&code, &mut attrs);
        assert_eq!(ran.sd, SD);

        let (_units, mut unicode) = name_of("deadbeef-99-");
        let mut attrs = attrs_for(&mut unicode, 0x99);
        let ran = run(&code, &mut attrs);
        assert_eq!(
            ran.name.as_deref(),
            Some(r"\Device\NamedPipe\LOCAL\deadbeef-99-")
        );
        assert_eq!(ran.root, 0);

        let (_units, mut unicode) = name_of(r"\??\PIPE\LOCAL\msys-key");
        let mut attrs = attrs_for(&mut unicode, 0x99);
        let ran = run(&code, &mut attrs);
        assert_eq!(ran.name.as_deref(), Some(r"\??\PIPE\LOCAL\msys-key"));

        let (_units, mut unicode) = name_of(r"\Device\NamedPipe\msys-key");
        let mut attrs = attrs_for(&mut unicode, 0);
        let ran = run(&code, &mut attrs);
        assert_eq!(ran.name.as_deref(), Some(r"\Device\NamedPipe\LOCAL\msys-key"));
    }

    #[test]
    fn pipe_hook_inserts_the_appcontainer_prefix() {
        let prefix = r"Sessions\2\AppContainerNamedObjects\S-1-15-2-283421221-3183566570-1718213290-751554359-3541592344-2312209569-3374928651\";
        let code = pipe_local_shellcode(prefix, SD, 0x55);
        assert!(
            code.len() <= HOOK_CAVE_BYTES,
            "hook is {} bytes",
            code.len()
        );
        let (_units, mut unicode) = name_of(r"\??\pipe\msys-key-1-sigwait");
        let mut attrs = attrs_for(&mut unicode, 0x11);
        let ran = run(&code, &mut attrs);
        let expect = format!(r"\Device\NamedPipe\{prefix}msys-key-1-sigwait");
        assert_eq!(ran.name.as_deref(), Some(expect.as_str()));
        assert_eq!(ran.root, 0);
        assert_eq!(ran.sd, SD);
    }

    fn nop_every_syscall(code: &mut [u8]) {
        let mut start = 0;
        while let Some(pos) = code[start..]
            .windows(2)
            .position(|window| window == [0x0F, 0x05])
        {
            let at = start + pos;
            code[at] = 0x90;
            code[at + 1] = 0x90;
            start = at + 2;
        }
    }

    fn page(len: usize) -> *mut u8 {
        let got = unsafe { VirtualAlloc(std::ptr::null_mut(), len, 0x3000, 0x04) };
        assert!(!got.is_null());
        got
    }

    #[test]
    fn layout_create_reserves_an_msys_image() {
        let scratch = page(CREATE_SCRATCH_BYTES);
        let list = page(CREATE_LIST_BYTES);
        let reserve = page(16);
        let mut reserve_bytes = [0u8; 16];
        write_heap_window(&mut reserve_bytes);
        unsafe { std::ptr::copy_nonoverlapping(reserve_bytes.as_ptr(), reserve, 16) };
        let needle_text: Vec<u16> = "\\usr\\bin\\".encode_utf16().chain(std::iter::once(0)).collect();
        let needle = page(needle_text.len() * 2);
        unsafe {
            std::ptr::copy_nonoverlapping(
                needle_text.as_ptr().cast(),
                needle,
                needle_text.len() * 2,
            );
        }
        let image: Vec<u16> = r"\??\C:\Program Files\Git\usr\bin\bash.exe"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let image_buf = page(image.len() * 2);
        unsafe {
            std::ptr::copy_nonoverlapping(image.as_ptr().cast(), image_buf, image.len() * 2);
        }
        #[repr(C)]
        struct NameList {
            total: u64,
            attribute: u64,
            size: u64,
            value: u64,
            retlen: u64,
        }
        let mut input = NameList {
            total: 40,
            attribute: IMAGE_NAME_ATTRIBUTE,
            size: 8,
            value: image_buf as u64,
            retlen: 0,
        };
        let addrs = CreateHookAddrs {
            create_syscall: 0x11,
            duplicate_syscall: 0x22,
            resume_syscall: 0x33,
            scratch: scratch as u64,
            reserve: reserve as u64,
            list: list as u64,
            needle: needle as u64,
            broker: 0,
            launcher: 0,
            dir_needle: 0,
        };
        let mut code = layout_create_shellcode(&addrs);
        nop_every_syscall(&mut code);
        let exec = unsafe { VirtualAlloc(std::ptr::null_mut(), code.len(), 0x3000, 0x40) };
        assert!(!exec.is_null());
        unsafe { std::ptr::copy_nonoverlapping(code.as_ptr(), exec, code.len()) };
        let func: unsafe extern "system" fn(
            *mut usize,
            *mut usize,
            usize,
            usize,
            usize,
            usize,
            usize,
            usize,
            usize,
            usize,
            *mut NameList,
        ) = unsafe { std::mem::transmute(exec) };
        let mut process = 0usize;
        let mut thread = 0usize;
        unsafe {
            func(
                &mut process,
                &mut thread,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                &mut input,
            );
        }
        let total = unsafe { std::ptr::read_unaligned(list.cast::<u64>()) };
        assert_eq!(total, 72, "reserve attribute was not appended");
        let attr = unsafe { std::ptr::read_unaligned(list.add(40).cast::<u64>()) };
        let size = unsafe { std::ptr::read_unaligned(list.add(48).cast::<u64>()) };
        let value = unsafe { std::ptr::read_unaligned(list.add(56).cast::<u64>()) };
        assert_eq!(attr, MEMORY_RESERVE_ATTRIBUTE);
        assert_eq!(size, 16);
        assert_eq!(value, reserve as u64);
        let flags = unsafe { std::ptr::read_unaligned(scratch.add(0x38).cast::<u32>()) };
        assert_eq!(flags, 1, "child thread was not created suspended");
        unsafe {
            VirtualFree(scratch, 0, 0x8000);
            VirtualFree(list, 0, 0x8000);
            VirtualFree(reserve, 0, 0x8000);
            VirtualFree(needle, 0, 0x8000);
            VirtualFree(image_buf, 0, 0x8000);
            VirtualFree(exec, 0, 0x8000);
        }
    }

    #[test]
    fn layout_create_sets_mitigation_on_a_forked_child() {
        let reserve = 0x10_0000u64;
        let with_broker = layout_create_shellcode(&CreateHookAddrs {
            create_syscall: 0x11,
            duplicate_syscall: 0x22,
            resume_syscall: 0x33,
            scratch: 0x2000,
            reserve,
            list: 0x3000,
            needle: 0x4000,
            broker: 0x5000,
            launcher: 0,
            dir_needle: 0,
        });
        let root = layout_create_shellcode(&CreateHookAddrs {
            create_syscall: 0x11,
            duplicate_syscall: 0x22,
            resume_syscall: 0x33,
            scratch: 0x2000,
            reserve,
            list: 0x3000,
            needle: 0x4000,
            broker: 0,
            launcher: 0,
            dir_needle: 0,
        });
        let marker = MITIGATION_OPTIONS_ATTRIBUTE.to_le_bytes();
        let policy = (reserve + 16).to_le_bytes();
        assert!(
            with_broker.windows(8).any(|window| window == marker),
            "fork create does not append mitigation options"
        );
        assert!(
            with_broker.windows(8).any(|window| window == policy),
            "fork create does not point at the mitigation qword"
        );
        assert!(
            !root.windows(8).any(|window| window == marker),
            "root create must not append a second mitigation attribute"
        );
    }

    /// After the image-reserve retries, the heap-window stores must use
    /// the reserve pointer. The counter lives in scratch, and `rax` still
    /// points there when the compare falls through.
    #[test]
    fn layout_create_reloads_reserve_before_heap_window_fallback() {
        let reserve = 0x10_0000u64;
        let code = layout_create_shellcode(&CreateHookAddrs {
            create_syscall: 0x11,
            duplicate_syscall: 0x22,
            resume_syscall: 0x33,
            scratch: 0x2000,
            reserve,
            list: 0x3000,
            needle: 0x4000,
            broker: 0x5000,
            launcher: 0,
            dir_needle: 0,
        });
        let cap = code
            .windows(3)
            .position(|window| window == [0x83, 0x38, 0x08])
            .expect("retry cap");
        let reload = {
            let mut bytes = [0u8; 10];
            bytes[0] = 0x48;
            bytes[1] = 0xB8;
            bytes[2..].copy_from_slice(&reserve.to_le_bytes());
            bytes
        };
        assert!(
            code[cap..].windows(10).any(|window| window == reload),
            "heap-window fallback must reload the reserve pointer"
        );
    }

    #[test]
    fn layout_create_leaves_a_windows_image() {
        let scratch = page(CREATE_SCRATCH_BYTES);
        let list = page(CREATE_LIST_BYTES);
        let image: Vec<u16> = r"\??\C:\Windows\System32\cmd.exe"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let image_buf = page(image.len() * 2);
        unsafe {
            std::ptr::copy_nonoverlapping(image.as_ptr().cast(), image_buf, image.len() * 2);
        }
        let needle_text: Vec<u16> = "\\usr\\bin\\".encode_utf16().collect();
        let needle = page(32);
        unsafe {
            std::ptr::copy_nonoverlapping(
                needle_text.as_ptr().cast(),
                needle,
                needle_text.len() * 2,
            );
        }
        #[repr(C)]
        struct NameList {
            total: u64,
            attribute: u64,
            size: u64,
            value: u64,
            retlen: u64,
        }
        let mut input = NameList {
            total: 40,
            attribute: IMAGE_NAME_ATTRIBUTE,
            size: 8,
            value: image_buf as u64,
            retlen: 0,
        };
        let addrs = CreateHookAddrs {
            create_syscall: 0x11,
            duplicate_syscall: 0x22,
            resume_syscall: 0x33,
            scratch: scratch as u64,
            reserve: 0x1000,
            list: list as u64,
            needle: needle as u64,
            broker: 0,
            launcher: 0,
            dir_needle: 0,
        };
        let mut code = layout_create_shellcode(&addrs);
        nop_every_syscall(&mut code);
        let exec = unsafe { VirtualAlloc(std::ptr::null_mut(), code.len(), 0x3000, 0x40) };
        unsafe { std::ptr::copy_nonoverlapping(code.as_ptr(), exec, code.len()) };
        let func: unsafe extern "system" fn(
            *mut usize,
            *mut usize,
            usize,
            usize,
            usize,
            usize,
            usize,
            usize,
            usize,
            usize,
            *mut NameList,
        ) = unsafe { std::mem::transmute(exec) };
        let mut process = 0usize;
        let mut thread = 0usize;
        unsafe {
            func(
                &mut process,
                &mut thread,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                &mut input,
            );
        }
        let total = unsafe { std::ptr::read_unaligned(list.cast::<u64>()) };
        assert_eq!(total, 0, "a Windows image must not gain the heap reserve");
        let flags = unsafe { std::ptr::read_unaligned(scratch.add(0x38).cast::<u32>()) };
        assert_eq!(flags, 0, "a null broker must not suspend the create");
        unsafe {
            VirtualFree(scratch, 0, 0x8000);
            VirtualFree(list, 0, 0x8000);
            VirtualFree(needle, 0, 0x8000);
            VirtualFree(image_buf, 0, 0x8000);
            VirtualFree(exec, 0, 0x8000);
        }
    }

    /// Cargo and rustc are native images. The broker has to see them
    /// suspended, and they must not receive the MSYS heap reserve.
    #[test]
    fn layout_create_suspends_a_windows_image_when_a_broker_is_waiting() {
        let scratch = page(CREATE_SCRATCH_BYTES);
        let list = page(CREATE_LIST_BYTES);
        let broker = page(BROKER_BYTES);
        let image: Vec<u16> = r"\??\C:\Windows\System32\cmd.exe"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let image_buf = page(image.len() * 2);
        unsafe {
            std::ptr::copy_nonoverlapping(image.as_ptr().cast(), image_buf, image.len() * 2);
        }
        let needle_text: Vec<u16> = "\\usr\\bin\\".encode_utf16().collect();
        let needle = page(32);
        unsafe {
            std::ptr::copy_nonoverlapping(
                needle_text.as_ptr().cast(),
                needle,
                needle_text.len() * 2,
            );
        }
        #[repr(C)]
        struct NameList {
            total: u64,
            attribute: u64,
            size: u64,
            value: u64,
            retlen: u64,
        }
        let mut input = NameList {
            total: 40,
            attribute: IMAGE_NAME_ATTRIBUTE,
            size: 8,
            value: image_buf as u64,
            retlen: 0,
        };
        let addrs = CreateHookAddrs {
            create_syscall: 0x11,
            duplicate_syscall: 0x22,
            resume_syscall: 0x33,
            scratch: scratch as u64,
            reserve: 0x1000,
            list: list as u64,
            needle: needle as u64,
            broker: broker as u64,
            launcher: 0,
            dir_needle: 0,
        };
        let mut code = layout_create_shellcode(&addrs);
        nop_every_syscall(&mut code);
        let exec = unsafe { VirtualAlloc(std::ptr::null_mut(), code.len(), 0x3000, 0x40) };
        unsafe { std::ptr::copy_nonoverlapping(code.as_ptr(), exec, code.len()) };
        let posted = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let posted_flag = std::sync::Arc::clone(&posted);
        let stop_flag = std::sync::Arc::clone(&stop);
        let broker_addr = broker as usize;
        let helper = std::thread::spawn(move || {
            let state = broker_addr as *mut u32;
            while !stop_flag.load(std::sync::atomic::Ordering::Relaxed) {
                if unsafe { state.read_volatile() } == BROKER_POSTED {
                    posted_flag.store(true, std::sync::atomic::Ordering::Relaxed);
                    unsafe { state.write_volatile(BROKER_DONE) };
                }
                std::thread::yield_now();
            }
        });
        let func: unsafe extern "system" fn(
            *mut usize,
            *mut usize,
            usize,
            usize,
            usize,
            usize,
            usize,
            usize,
            usize,
            usize,
            *mut NameList,
        ) = unsafe { std::mem::transmute(exec) };
        let mut process = 0usize;
        let mut thread = 0usize;
        unsafe {
            func(
                &mut process,
                &mut thread,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                &mut input,
            );
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        helper.join().expect("broker helper");
        let total = unsafe { std::ptr::read_unaligned(list.cast::<u64>()) };
        let flags = unsafe { std::ptr::read_unaligned(scratch.add(0x38).cast::<u32>()) };
        let marked = unsafe { std::ptr::read_unaligned(scratch.add(0x5C).cast::<u32>()) };
        assert!(posted.load(std::sync::atomic::Ordering::Relaxed), "broker was not posted");
        assert_eq!(total, 0, "a Windows image must not gain the heap reserve");
        assert_eq!(flags, 1, "the brokered child was not created suspended");
        assert_eq!(marked, 1, "the brokered child was not marked");
        unsafe {
            VirtualFree(scratch, 0, 0x8000);
            VirtualFree(list, 0, 0x8000);
            VirtualFree(broker, 0, 0x8000);
            VirtualFree(needle, 0, 0x8000);
            VirtualFree(image_buf, 0, 0x8000);
            VirtualFree(exec, 0, 0x8000);
        }
    }

    #[test]
    fn layout_map_keeps_a_requested_base() {
        let scratch = page(MAP_SCRATCH_BYTES);
        let addrs = MapHookAddrs {
            map_syscall: 0x44,
            query_syscall: 0x55,
            scratch: scratch as u64,
        };
        let mut code = layout_map_shellcode(&addrs);
        nop_every_syscall(&mut code);
        let exec = unsafe { VirtualAlloc(std::ptr::null_mut(), code.len(), 0x3000, 0x40) };
        unsafe { std::ptr::copy_nonoverlapping(code.as_ptr(), exec, code.len()) };
        let func: unsafe extern "system" fn(
            usize,
            usize,
            *mut u64,
            usize,
            usize,
            usize,
            usize,
            usize,
            usize,
            usize,
        ) = unsafe { std::mem::transmute(exec) };
        let mut base = 0x1234u64;
        unsafe { func(0, 0, &mut base, 0, 0, 0, 0, 0, 0, 0) };
        assert_eq!(base, 0x1234);
        base = 0;
        unsafe { func(0, 0, &mut base, 0, 0, 0, 0, 0, 0, 0) };
        assert_eq!(base, 0, "a failed section query must not invent a base");
        unsafe {
            VirtualFree(scratch, 0, 0x8000);
            VirtualFree(exec, 0, 0x8000);
        }
    }

    struct SemRecord {
        status: i32,
        access: u32,
        initial: i32,
        maximum: i32,
        null_attrs: bool,
        name: String,
    }

    thread_local! {
        static SEM: std::cell::RefCell<SemRecord> = std::cell::RefCell::new(SemRecord {
            status: 0,
            access: 0,
            initial: 0,
            maximum: 0,
            null_attrs: false,
            name: String::new(),
        });
    }

    unsafe extern "system" fn fake_nt_create_semaphore(
        handle: *mut *mut core::ffi::c_void,
        access: u32,
        attrs: *mut TestAttrs,
        initial: i32,
        maximum: i32,
    ) -> i32 {
        SEM.with(|slot| {
            let state = slot.borrow();
            let status = state.status;
            let record_null = attrs.is_null();
            let record_name = if record_null {
                String::new()
            } else {
                let attrs = unsafe { &*attrs };
                if attrs.object_name.is_null() {
                    String::new()
                } else {
                    let unicode = unsafe { &*attrs.object_name };
                    let count = usize::from(unicode.length) / 2;
                    let words = unsafe { std::slice::from_raw_parts(unicode.buffer, count.min(300)) };
                    String::from_utf16_lossy(words)
                }
            };
            drop(state);
            let mut state = slot.borrow_mut();
            state.access = access;
            state.initial = initial;
            state.maximum = maximum;
            state.null_attrs = record_null;
            state.name = record_name;
            if status >= 0 {
                unsafe { *handle = 0x42 as *mut core::ffi::c_void };
            } else {
                unsafe { *handle = std::ptr::null_mut() };
            }
            status
        })
    }

    fn rtl_nt_status() -> u64 {
        unsafe extern "system" {
            fn GetModuleHandleW(name: *const u16) -> *mut core::ffi::c_void;
            fn GetProcAddress(
                module: *mut core::ffi::c_void,
                name: *const u8,
            ) -> *mut core::ffi::c_void;
        }
        let ntdll: Vec<u16> = "ntdll.dll".encode_utf16().chain(std::iter::once(0)).collect();
        let module = unsafe { GetModuleHandleW(ntdll.as_ptr()) };
        let rtl = unsafe { GetProcAddress(module, c"RtlNtStatusToDosError".as_ptr().cast()) };
        assert!(!rtl.is_null());
        rtl as u64
    }

    fn call_semaphore(
        wide: bool,
        name: *const core::ffi::c_void,
        initial: i32,
        maximum: i32,
    ) -> (usize, u32) {
        unsafe extern "system" {
            fn GetLastError() -> u32;
            fn SetLastError(error: u32);
        }
        let code = create_semaphore_win32_shellcode(
            fake_nt_create_semaphore as *const () as usize as u64,
            rtl_nt_status(),
            wide,
        );
        unsafe {
            let page = VirtualAlloc(std::ptr::null_mut(), code.len(), 0x3000, 0x40);
            assert!(!page.is_null());
            std::ptr::copy_nonoverlapping(code.as_ptr(), page, code.len());
            SetLastError(0x1111);
            let handle = if wide {
                let func: unsafe extern "system" fn(
                    *mut u8,
                    i32,
                    i32,
                    *const u16,
                ) -> *mut core::ffi::c_void = std::mem::transmute(page);
                func(std::ptr::null_mut(), initial, maximum, name.cast())
            } else {
                let func: unsafe extern "system" fn(
                    *mut u8,
                    i32,
                    i32,
                    *const u8,
                ) -> *mut core::ffi::c_void = std::mem::transmute(page);
                func(std::ptr::null_mut(), initial, maximum, name.cast())
            };
            let err = GetLastError();
            assert_ne!(VirtualFree(page, 0, 0x8000), 0);
            (handle as usize, err)
        }
    }

    #[test]
    fn create_semaphore_stub_prefixes_the_name_and_sets_last_error() {
        SEM.with(|slot| slot.borrow_mut().status = 0);
        let (handle, err) = call_semaphore(false, std::ptr::null(), 1, 4);
        let (null_attrs, access, initial, maximum) = SEM.with(|slot| {
            let state = slot.borrow();
            (state.null_attrs, state.access, state.initial, state.maximum)
        });
        assert!(null_attrs);
        assert_eq!(access, 0x001F_0003);
        assert_eq!(initial, 1);
        assert_eq!(maximum, 4);
        assert_eq!(handle, 0x42);
        assert_eq!(err, 0);

        let ansi = b"jobserver\0";
        let (handle, err) = call_semaphore(false, ansi.as_ptr().cast(), 2, 3);
        let name = SEM.with(|slot| slot.borrow().name.clone());
        assert_eq!(name, r"\BaseNamedObjects\jobserver");
        assert_eq!(handle, 0x42);
        assert_eq!(err, 0);

        let wide: Vec<u16> = "wide".encode_utf16().chain(std::iter::once(0)).collect();
        let (handle, err) = call_semaphore(true, wide.as_ptr().cast(), 0, 1);
        let name = SEM.with(|slot| slot.borrow().name.clone());
        assert_eq!(name, r"\BaseNamedObjects\wide");
        assert_eq!(handle, 0x42);
        assert_eq!(err, 0);

        SEM.with(|slot| slot.borrow_mut().status = 0x4000_0000);
        let (handle, err) = call_semaphore(false, ansi.as_ptr().cast(), 1, 1);
        assert_eq!(handle, 0x42);
        assert_eq!(err, 183);

        SEM.with(|slot| slot.borrow_mut().status = 0xC000_0022u32 as i32);
        let (handle, err) = call_semaphore(false, ansi.as_ptr().cast(), 1, 1);
        assert_eq!(handle, 0);
        assert_eq!(err, 5);
    }

    #[test]
    fn open_semaphore_stub_prefixes_the_name_and_keeps_access() {
        unsafe extern "system" fn fake_nt_open_semaphore(
            handle: *mut *mut core::ffi::c_void,
            access: u32,
            attrs: *mut TestAttrs,
        ) -> i32 {
            SEM.with(|slot| {
                let status = slot.borrow().status;
                let record_null = attrs.is_null();
                let record_name = if record_null {
                    String::new()
                } else {
                    let attrs = unsafe { &*attrs };
                    if attrs.object_name.is_null() {
                        String::new()
                    } else {
                        let unicode = unsafe { &*attrs.object_name };
                        let count = usize::from(unicode.length) / 2;
                        let words =
                            unsafe { std::slice::from_raw_parts(unicode.buffer, count.min(300)) };
                        String::from_utf16_lossy(words)
                    }
                };
                let mut state = slot.borrow_mut();
                state.access = access;
                state.null_attrs = record_null;
                state.name = record_name;
                if status >= 0 {
                    unsafe { *handle = 0x44 as *mut core::ffi::c_void };
                } else {
                    unsafe { *handle = std::ptr::null_mut() };
                }
                status
            })
        }
        let code = open_semaphore_win32_shellcode(
            fake_nt_open_semaphore as *const () as usize as u64,
            rtl_nt_status(),
            false,
        );
        let call = |name: *const u8, access: u32| -> (usize, u32) {
            unsafe {
                let page = VirtualAlloc(std::ptr::null_mut(), code.len(), 0x3000, 0x40);
                assert!(!page.is_null());
                std::ptr::copy_nonoverlapping(code.as_ptr(), page, code.len());
                let func: unsafe extern "system" fn(
                    u32,
                    i32,
                    *const u8,
                ) -> *mut core::ffi::c_void = std::mem::transmute(page);
                SetLastError(0x1111);
                let handle = func(access, 0, name);
                let err = GetLastError();
                assert_ne!(VirtualFree(page, 0, 0x8000), 0);
                (handle as usize, err)
            }
        };
        unsafe extern "system" {
            fn GetLastError() -> u32;
            fn SetLastError(error: u32);
        }
        SEM.with(|slot| slot.borrow_mut().status = 0);
        let (handle, err) = call(std::ptr::null(), 0x0010_0002);
        let null_attrs = SEM.with(|slot| slot.borrow().null_attrs);
        assert!(null_attrs);
        assert_eq!(handle, 0x44);
        assert_eq!(err, 0);
        let ansi = b"__rust_jobserver_semaphore_probe\0";
        let (handle, err) = call(ansi.as_ptr(), 0x0010_0002);
        let (name, access) = SEM.with(|slot| {
            let state = slot.borrow();
            (state.name.clone(), state.access)
        });
        assert_eq!(name, r"\BaseNamedObjects\__rust_jobserver_semaphore_probe");
        assert_eq!(access, 0x0010_0002);
        assert_eq!(handle, 0x44);
        assert_eq!(err, 0);
    }

    struct MutRecord {
        status: i32,
        access: u32,
        owner: i32,
        null_attrs: bool,
        name: String,
    }

    thread_local! {
        static MUT: std::cell::RefCell<MutRecord> = std::cell::RefCell::new(MutRecord {
            status: 0,
            access: 0,
            owner: 0,
            null_attrs: false,
            name: String::new(),
        });
    }

    unsafe extern "system" fn fake_nt_create_mutant(
        handle: *mut *mut core::ffi::c_void,
        access: u32,
        attrs: *mut TestAttrs,
        owner: i32,
    ) -> i32 {
        MUT.with(|slot| {
            let status = slot.borrow().status;
            let record_null = attrs.is_null();
            let record_name = if record_null {
                String::new()
            } else {
                let attrs = unsafe { &*attrs };
                if attrs.object_name.is_null() {
                    String::new()
                } else {
                    let unicode = unsafe { &*attrs.object_name };
                    let count = usize::from(unicode.length) / 2;
                    let words =
                        unsafe { std::slice::from_raw_parts(unicode.buffer, count.min(300)) };
                    String::from_utf16_lossy(words)
                }
            };
            let mut state = slot.borrow_mut();
            state.access = access;
            state.owner = owner;
            state.null_attrs = record_null;
            state.name = record_name;
            if status >= 0 {
                unsafe { *handle = 0x43 as *mut core::ffi::c_void };
            } else {
                unsafe { *handle = std::ptr::null_mut() };
            }
            status
        })
    }

    #[test]
    fn create_mutex_stub_prefixes_the_name_and_sets_last_error() {
        unsafe extern "system" {
            fn GetLastError() -> u32;
            fn SetLastError(error: u32);
        }
        let code = create_mutex_win32_shellcode(
            fake_nt_create_mutant as *const () as usize as u64,
            rtl_nt_status(),
            false,
            0,
        );
        let call = |name: *const u8, owner: i32| -> (usize, u32) {
            unsafe {
                let page = VirtualAlloc(std::ptr::null_mut(), code.len(), 0x3000, 0x40);
                assert!(!page.is_null());
                std::ptr::copy_nonoverlapping(code.as_ptr(), page, code.len());
                let func: unsafe extern "system" fn(*mut u8, i32, *const u8) -> *mut core::ffi::c_void =
                    std::mem::transmute(page);
                SetLastError(0x1111);
                let handle = func(std::ptr::null_mut(), owner, name);
                let err = GetLastError();
                assert_ne!(VirtualFree(page, 0, 0x8000), 0);
                (handle as usize, err)
            }
        };
        let (handle, err) = call(std::ptr::null(), 1);
        let (null_attrs, access, owner) = MUT.with(|slot| {
            let state = slot.borrow();
            (state.null_attrs, state.access, state.owner)
        });
        assert!(null_attrs);
        assert_eq!(access, 0x001F_0001);
        assert_eq!(owner, 1);
        assert_eq!(handle, 0x43);
        assert_eq!(err, 0);
        let ansi = b"rustc_errors\0";
        let (handle, err) = call(ansi.as_ptr(), 0);
        let name = MUT.with(|slot| slot.borrow().name.clone());
        assert_eq!(name, r"\BaseNamedObjects\rustc_errors");
        assert_eq!(handle, 0x43);
        assert_eq!(err, 0);
        MUT.with(|slot| slot.borrow_mut().status = 0x4000_0000);
        let (handle, err) = call(ansi.as_ptr(), 0);
        assert_eq!(handle, 0x43);
        assert_eq!(err, 183);
    }

    #[test]
    fn create_mutex_stub_forwards_a_qualified_name() {
        unsafe extern "system" fn original(
            _sa: *mut u8,
            _owner: i32,
            _name: *const u8,
        ) -> *mut core::ffi::c_void {
            0x77 as *mut core::ffi::c_void
        }
        let code = create_mutex_win32_shellcode(
            fake_nt_create_mutant as *const () as usize as u64,
            rtl_nt_status(),
            false,
            original as *const () as usize as u64,
        );
        let call = |name: *const u8| -> usize {
            unsafe {
                let page = VirtualAlloc(std::ptr::null_mut(), code.len(), 0x3000, 0x40);
                assert!(!page.is_null());
                std::ptr::copy_nonoverlapping(code.as_ptr(), page, code.len());
                let func: unsafe extern "system" fn(
                    *mut u8,
                    i32,
                    *const u8,
                ) -> *mut core::ffi::c_void = std::mem::transmute(page);
                let handle = func(std::ptr::null_mut(), 0, name);
                assert_ne!(VirtualFree(page, 0, 0x8000), 0);
                handle as usize
            }
        };
        MUT.with(|slot| {
            let mut state = slot.borrow_mut();
            state.name = "unset".to_string();
            state.access = 0;
            state.status = 0;
        });
        let qualified = b"Local\\rustc_errors\0";
        assert_eq!(call(qualified.as_ptr()), 0x77);
        let untouched = MUT.with(|slot| slot.borrow().name.clone());
        assert_eq!(untouched, "unset");

        let bare = b"rustc_errors\0";
        assert_eq!(call(bare.as_ptr()), 0x43);
        let name = MUT.with(|slot| slot.borrow().name.clone());
        assert_eq!(name, r"\BaseNamedObjects\rustc_errors");
    }

    fn image_with_export_name(name: &str) -> Vec<u8> {
        let mut image = vec![0u8; 0x400];
        image[0] = b'M';
        image[1] = b'Z';
        image[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        image[0x80..0x84].copy_from_slice(b"PE\0\0");
        image[0x98..0x9A].copy_from_slice(&0x20Bu16.to_le_bytes());
        image[0x108..0x10C].copy_from_slice(&0x200u32.to_le_bytes());
        image[0x20C..0x210].copy_from_slice(&0x300u32.to_le_bytes());
        let bytes = name.as_bytes();
        image[0x300..0x300 + bytes.len()].copy_from_slice(bytes);
        image
    }

    #[test]
    fn kernelbase_watch_stops_only_for_that_image() {
        let page = page(0x1000);
        let code = kernelbase_seen_shellcode(0x11, page as u64);
        let mut code = code;
        nop_every_syscall(&mut code);
        let exec = unsafe { VirtualAlloc(std::ptr::null_mut(), code.len(), 0x3000, 0x40) };
        assert!(!exec.is_null());
        unsafe { std::ptr::copy_nonoverlapping(code.as_ptr(), exec, code.len()) };
        let func: unsafe extern "system" fn(
            usize,
            usize,
            *mut u64,
            usize,
            usize,
            usize,
            usize,
            usize,
            usize,
            usize,
        ) -> u32 = unsafe { std::mem::transmute(exec) };

        let other = image_with_export_name("ntdll.dll");
        let mut base = other.as_ptr() as u64;
        let status = unsafe { func(0, 0, &mut base, 0, 0, 0, 0, 0, 0, 0) };
        assert_eq!(status, 0x11);
        assert_eq!(unsafe { std::ptr::read_volatile(page.cast::<u32>()) }, 0);

        unsafe { std::ptr::write_volatile(page.cast::<u32>(), 2) };
        let status = unsafe { func(0, 0, &mut base, 0, 0, 0, 0, 0, 0, 0) };
        assert_eq!(status, 0x11);
        unsafe { std::ptr::write_volatile(page.cast::<u32>(), 0) };

        let image = image_with_export_name("KERNELBASE.dll");
        let mut base = image.as_ptr() as u64;
        let page_addr = page as usize;
        let saw = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_flag = std::sync::Arc::clone(&saw);
        let helper = std::thread::spawn(move || {
            let state = page_addr as *mut u32;
            let started = std::time::Instant::now();
            while started.elapsed() < std::time::Duration::from_secs(2) {
                if unsafe { state.read_volatile() } == 1 {
                    saw_flag.store(true, std::sync::atomic::Ordering::Relaxed);
                    unsafe { state.write_volatile(2) };
                    return;
                }
                std::thread::yield_now();
            }
            unsafe { state.write_volatile(3) };
        });
        let status = unsafe { func(0, 0, &mut base, 0, 0, 0, 0, 0, 0, 0) };
        helper.join().expect("watch helper");
        let stored = unsafe { std::ptr::read_unaligned(page.add(8).cast::<u64>()) };
        assert!(saw.load(std::sync::atomic::Ordering::Relaxed), "watch did not stop");
        assert_eq!(stored, image.as_ptr() as u64);
        assert_eq!(status, 0x11);
        unsafe {
            VirtualFree(page, 0, 0x8000);
            VirtualFree(exec, 0, 0x8000);
        }
    }
}
