// Stock MSYS creates `\BaseNamedObjects\<shared id>-<install key>` and
// `\Sessions\BNOLINKS\<session>\<same leaf>`. An AppContainer cannot
// create in that global directory. A DACL that only names Everyone is
// deny-all for the package SID. The hook applies the Cygwin AppContainer
// behavior from outside the DLL: a relative leaf under the private
// named-object directory, and pipe names under `LOCAL\`.

use std::collections::HashMap;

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
    let mut code = vec![
        0x4D, 0x85, 0xC0, // test r8, r8
        0x74, 0x0E, // jz to the syscall setup
        0x48, 0xB8, // mov rax, imm64
    ];
    code.extend_from_slice(&sd.to_le_bytes());
    code.extend_from_slice(&[
        0x49, 0x89, 0x40, 0x20, // mov [r8+20h], rax
        0x4C, 0x8B, 0xD1, // mov r10, rcx
        0xB8, // mov eax, imm32
    ]);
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

pub(crate) fn pipe_local_shellcode(sd: u64, syscall: u32) -> Vec<u8> {
    let mut asm = Emit::default();
    asm.prologue();
    asm.test_r8();
    asm.jz("done");
    asm.mov_rax_imm(sd);
    asm.mov_r8_disp_rax(0x20);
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
    asm.mov_eax_r12d();
    asm.sub_eax_imm(nt_bytes);
    asm.insert_local_unless_present();

    asm.label("relative");
    asm.xor_edx();
    let local_bytes = byte_len(LOCAL);
    asm.cmp_r12d_imm(local_bytes);
    asm.jb("rewrite");
    asm.cmp_prefix(LOCAL, true, "done", "rewrite");

    asm.label("rewrite");
    asm.cmp_r12d_imm(480);
    asm.ja("done");
    asm.rewrite_with_local();
    asm.jmp("done");

    asm.label("done");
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
}

impl Emit {
    fn prologue(&mut self) {
        self.buf.extend_from_slice(&[
            0x53, // push rbx
            0x56, // push rsi
            0x41, 0x54, // push r12
            0x51, // push rcx
        ]);
    }

    fn epilogue(&mut self, syscall: u32) {
        self.buf.extend_from_slice(&[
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
            "local" => utf16_bytes(LOCAL),
            "dos_pipe" => utf16_bytes(DOS_PIPE),
            "nt_pipe" => utf16_bytes(NT_PIPE),
            "scratch_us" => vec![0u8; 16],
            "scratch_buf" => vec![0u8; 600],
            other => panic!("unknown data {other}"),
        };
        self.data.push((name.to_string(), bytes));
    }

    fn data_name(text: &str) -> &'static str {
        match text {
            BASE => "base",
            BNOLINKS => "bnolinks",
            SESSIONS => "sessions",
            SESSION_MARK => "session_mark",
            LOCAL => "local",
            DOS_PIPE => "dos_pipe",
            NT_PIPE => "nt_pipe",
            other => panic!("unknown prefix {other}"),
        }
    }

    fn cmp_prefix(&mut self, text: &str, from_start: bool, on_match: &str, on_fail: &str) {
        let count = wchar_count(text);
        let data = Self::data_name(text);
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

    fn insert_local_unless_present(&mut self) {
        // edx is the device prefix. eax is the remainder. r10 is past the prefix.
        let local_bytes = byte_len(LOCAL);
        let skip = format!("insert{}", self.buf.len());
        self.cmp_eax_imm(local_bytes);
        self.jb(&skip);
        asm_cmp_local(self, "done", &skip);
        self.label(&skip);
        self.jmp("rewrite");
    }

    fn rewrite_with_local(&mut self) {
        self.lea(&[0x4C, 0x8D, 0x1D], "scratch_buf");
        self.buf.extend_from_slice(&[
            0x49, 0x89, 0xDA, // mov r10, rbx
            0x89, 0xD1, // mov ecx, edx
        ]);
        self.call("copy_bytes");
        self.lea(&[0x4C, 0x8D, 0x0D], "local");
        self.buf.extend_from_slice(&[
            0x4D, 0x89, 0xCA, // mov r10, r9
            0xB9,
        ]);
        let local_bytes = byte_len(LOCAL);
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
        self.buf.extend_from_slice(&[0x83, 0xC0, byte_len(LOCAL) as u8]);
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
        assert!(buf.len() <= 0x1000, "hook is {} bytes", buf.len());
        buf
    }
}

fn asm_cmp_local(asm: &mut Emit, on_match: &str, on_fail: &str) {
    asm.cmp_prefix(LOCAL, false, on_match, on_fail);
}

#[cfg(test)]
mod tests {
    use super::*;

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
            let func: unsafe extern "system" fn(*mut u8, u32, *mut TestAttrs) -> u32 =
                std::mem::transmute(page);
            func(std::ptr::null_mut(), 0, attrs);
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
        let code = pipe_local_shellcode(SD, 0x55);
        let (_units, mut unicode) = name_of(r"\??\PIPE\msys-key-1-");
        let mut attrs = attrs_for(&mut unicode, 0x99);
        let ran = run(&code, &mut attrs);
        assert_eq!(ran.name.as_deref(), Some(r"\??\PIPE\LOCAL\msys-key-1-"));
        assert_eq!(ran.root, 0x99);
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
}
