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
    if create {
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
    asm.xor_edx();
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
        .saturating_sub(prefix_bytes.saturating_add(2));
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
        // skipped the DOS prefix. Count the bytes we actually wrote.
        // lea rcx, not rax: eax is the new length.
        self.lea(&[0x48, 0x8D, 0x0D], "use_nt");
        let same_len = format!("samelen{}", self.buf.len());
        self.buf.extend_from_slice(&[0x80, 0x39, 0x00]); // cmp byte [rcx], 0
        self.jz(&same_len);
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
        // a path that is not there. Relative names keep that root.
        let keep = format!("keeproot{}", self.buf.len());
        self.buf.extend_from_slice(&[0x85, 0xD2]); // test edx, edx
        self.jz(&keep);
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

#[cfg(test)]
mod tests {
    use super::*;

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

        let (_units, mut unicode) = name_of("deadbeef-99-");
        let mut attrs = attrs_for(&mut unicode, 0x99);
        let ran = run(&code, &mut attrs);
        assert_eq!(ran.name.as_deref(), Some(r"LOCAL\deadbeef-99-"));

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
}
