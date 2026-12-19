//! Descendant name hook for the process container.
//!
//! A new process is suspended with ntdll mapped and kernel32 unmapped.
//! The parent patches `LdrLoadDll`. After that call has mapped kernel32,
//! the hook patches `CreateProcessW`. That patch forces `CREATE_SUSPENDED`,
//! installs the `.env` stub and this image in the grandchild, and
//! terminates the grandchild when the install fails.

use super::nul_hook;

pub(crate) const CREATE_PROCESS_PREFIX: [u8; 7] = [0x4C, 0x8B, 0xDC, 0x48, 0x83, 0xEC, 0x58];
pub(crate) const LDR_LOAD_PREFIX: [u8; 7] = [0x4C, 0x8B, 0xDC, 0x49, 0x89, 0x5B, 0x10];
pub(crate) const HOOK_ALLOC: usize = 0x4000;
const SLOT_AT: usize = 0x3000;
const SLOT_BYTES: usize = 48;

pub(crate) struct DescendantApis {
    pub create_process: u64,
    pub nt_create: u64,
    pub nt_open: u64,
    pub ldr_load: u64,
    pub read_memory: u64,
    pub write_memory: u64,
    pub virtual_alloc: u64,
    pub virtual_free: u64,
    pub flush: u64,
    pub is_wow64: u64,
    pub terminate: u64,
    pub resume: u64,
    pub close_handle: u64,
    pub set_error: u64,
    pub query_memory: u64,
    pub protect_memory: u64,
    pub nt_terminate: u64,
}

pub(crate) struct HookImage {
    pub bytes: Vec<u8>,
    /// Byte offset of the create-process entry. Read by the image test.
    #[cfg_attr(not(test), allow(dead_code))]
    pub create_entry: usize,
    pub ldr_entry: usize,
}

pub(crate) fn descendant_hook_image(apis: &DescendantApis) -> HookImage {
    let template = nul_hook::dotenv_syscall_hook(0, &[]);
    let syscall_at = template
        .windows(4)
        .position(|bytes| bytes == [0x4C, 0x8B, 0xD1, 0xB8])
        .expect("syscall immediate")
        + 4;
    let mut asm = Asm::default();
    asm.label("create_entry");
    emit_create(&mut asm, apis);
    asm.label("ldr_entry");
    emit_ldr(&mut asm, apis);
    asm.label("install_nt");
    emit_install_nt(&mut asm, apis, syscall_at, template.len());
    asm.label("install_prop");
    emit_install_prop(&mut asm, apis);
    asm.label("alloc_near");
    emit_alloc_near(&mut asm, apis);
    asm.label("template");
    asm.bytes(&template);
    asm.label("image_end");
    let create_entry = asm.pos("create_entry");
    let ldr_entry = asm.pos("ldr_entry");
    let bytes = asm.finish();
    assert!(
        bytes.len() <= SLOT_AT - 16,
        "descendant hook overlaps its slot page ({})",
        bytes.len()
    );
    HookImage {
        bytes,
        create_entry,
        ldr_entry,
    }
}

fn emit_create(asm: &mut Asm, apis: &DescendantApis) {
    emit_claim(asm, "c_try", "c_got", "create_deny");
    asm.bytes(&[0x49, 0x89, 0x5B, 0x08]);
    asm.bytes(&[0x48, 0x8B, 0x04, 0x24]);
    asm.bytes(&[0x49, 0x89, 0x43, 0x10]);
    asm.bytes(&[0x48, 0x8B, 0x44, 0x24, 0x50]);
    asm.bytes(&[0x49, 0x89, 0x43, 0x18]);
    asm.bytes(&[0x8B, 0x44, 0x24, 0x30]);
    asm.bytes(&[0x41, 0x89, 0x43, 0x20]);
    asm.bytes(&[0x81, 0x4C, 0x24, 0x30, 0x04, 0x00, 0x00, 0x00]);
    asm.lea_rip(&[0x48, 0x8D, 0x05], "create_cont");
    asm.bytes(&[0x48, 0x89, 0x04, 0x24]);
    asm.bytes(&[0x4C, 0x89, 0xDB]);
    asm.jmp("create_tramp");
    asm.label("create_deny");
    asm.bytes(&[0x31, 0xC0, 0xC3]);
    asm.label("create_tramp");
    asm.bytes(&CREATE_PROCESS_PREFIX);
    asm.mov_rax(
        apis.create_process
            .wrapping_add(CREATE_PROCESS_PREFIX.len() as u64),
    );
    asm.bytes(&[0xFF, 0xE0]);
    asm.label("create_cont");
    asm.bytes(&[0x53, 0x56, 0x57, 0x41, 0x54]);
    asm.bytes(&[0x48, 0x83, 0xEC, 0x60]);
    asm.bytes(&[0x89, 0x44, 0x24, 0x20]);
    asm.bytes(&[0x85, 0xC0]);
    asm.jz("create_done");
    asm.bytes(&[0x4C, 0x8B, 0x63, 0x18]);
    asm.bytes(&[0x4D, 0x85, 0xE4]);
    asm.jz("create_done");
    asm.bytes(&[0x49, 0x8B, 0x0C, 0x24]);
    asm.bytes(&[0x48, 0x85, 0xC9]);
    asm.jz("create_done");
    asm.bytes(&[0x48, 0x8D, 0x54, 0x24, 0x28]);
    asm.bytes(&[0xC7, 0x44, 0x24, 0x28, 0x00, 0x00, 0x00, 0x00]);
    asm.bytes(&[0x48, 0x83, 0xEC, 0x20]);
    asm.call_rax(apis.is_wow64);
    asm.bytes(&[0x48, 0x83, 0xC4, 0x20]);
    asm.bytes(&[0x85, 0xC0]);
    asm.jz("create_kill");
    asm.bytes(&[0x83, 0x7C, 0x24, 0x28, 0x00]);
    asm.jnz("create_kill");
    asm.bytes(&[0x49, 0x8B, 0x0C, 0x24]);
    asm.mov_rdx(apis.nt_create);
    asm.call("install_nt");
    asm.bytes(&[0x85, 0xC0]);
    asm.jz("create_kill");
    asm.bytes(&[0x49, 0x8B, 0x0C, 0x24]);
    asm.mov_rdx(apis.nt_open);
    asm.call("install_nt");
    asm.bytes(&[0x85, 0xC0]);
    asm.jz("create_kill");
    asm.bytes(&[0x49, 0x8B, 0x0C, 0x24]);
    asm.call("install_prop");
    asm.bytes(&[0x85, 0xC0]);
    asm.jz("create_kill");
    asm.bytes(&[0x8B, 0x43, 0x20]);
    asm.bytes(&[0xA9, 0x04, 0x00, 0x00, 0x00]);
    asm.jnz("create_done");
    asm.bytes(&[0x49, 0x8B, 0x4C, 0x24, 0x08]);
    asm.bytes(&[0x48, 0x85, 0xC9]);
    asm.jz("create_done");
    asm.bytes(&[0x48, 0x83, 0xEC, 0x20]);
    asm.call_rax(apis.resume);
    asm.bytes(&[0x48, 0x83, 0xC4, 0x20]);
    asm.jmp("create_done");
    asm.label("create_kill");
    asm.bytes(&[0x49, 0x8B, 0x0C, 0x24]);
    asm.bytes(&[0xBA, 0x01, 0x00, 0x00, 0x00]);
    asm.bytes(&[0x48, 0x83, 0xEC, 0x20]);
    asm.call_rax(apis.terminate);
    asm.bytes(&[0x49, 0x8B, 0x0C, 0x24]);
    asm.call_rax(apis.close_handle);
    asm.bytes(&[0x49, 0x8B, 0x4C, 0x24, 0x08]);
    asm.call_rax(apis.close_handle);
    asm.bytes(&[0xB9, 0x05, 0x00, 0x00, 0x00]);
    asm.call_rax(apis.set_error);
    asm.bytes(&[0x48, 0x83, 0xC4, 0x20]);
    asm.bytes(&[0x49, 0xC7, 0x04, 0x24, 0x00, 0x00, 0x00, 0x00]);
    asm.bytes(&[0x49, 0xC7, 0x44, 0x24, 0x08, 0x00, 0x00, 0x00, 0x00]);
    asm.bytes(&[0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00]);
    asm.label("create_done");
    asm.bytes(&[0x48, 0x89, 0xD9]);
    asm.bytes(&[0x4C, 0x8B, 0x53, 0x10]);
    asm.bytes(&[0x48, 0x8B, 0x5B, 0x08]);
    asm.bytes(&[0x48, 0xC7, 0x01, 0x00, 0x00, 0x00, 0x00]);
    asm.bytes(&[0x8B, 0x44, 0x24, 0x20]);
    asm.bytes(&[0x48, 0x83, 0xC4, 0x60]);
    asm.bytes(&[0x41, 0x5C, 0x5F, 0x5E, 0x48, 0x83, 0xC4, 0x08]);
    asm.bytes(&[0x41, 0xFF, 0xE2]);
}

fn emit_ldr(asm: &mut Asm, apis: &DescendantApis) {
    asm.bytes(&[0x90]);
    emit_claim(asm, "l_try", "l_got", "ldr_tramp");
    asm.bytes(&[0x49, 0x89, 0x5B, 0x08]);
    asm.bytes(&[0x48, 0x8B, 0x04, 0x24]);
    asm.bytes(&[0x49, 0x89, 0x43, 0x10]);
    asm.lea_rip(&[0x48, 0x8D, 0x05], "ldr_cont");
    asm.bytes(&[0x48, 0x89, 0x04, 0x24]);
    asm.bytes(&[0x4C, 0x89, 0xDB]);
    asm.jmp("ldr_go");
    asm.label("ldr_tramp");
    asm.label("ldr_go");
    asm.bytes(&LDR_LOAD_PREFIX);
    asm.mov_rax(apis.ldr_load.wrapping_add(LDR_LOAD_PREFIX.len() as u64));
    asm.bytes(&[0xFF, 0xE0]);
    asm.label("ldr_cont");
    asm.bytes(&[0x55, 0x48, 0x89, 0xE5]);
    asm.bytes(&[0x53, 0x41, 0x54, 0x41, 0x55]);
    asm.bytes(&[0x48, 0x81, 0xEC, 0x80, 0x00, 0x00, 0x00]);
    asm.bytes(&[0x49, 0x89, 0xC4]);
    asm.mov_r13(apis.create_process);
    asm.bytes(&[0x48, 0xC7, 0xC1, 0xFF, 0xFF, 0xFF, 0xFF]);
    asm.bytes(&[0x4C, 0x89, 0xEA]);
    asm.bytes(&[0x4D, 0x31, 0xC0]);
    asm.bytes(&[0x4C, 0x8D, 0x8D, 0x80, 0xFF, 0xFF, 0xFF]);
    asm.bytes(&[0x48, 0xC7, 0x44, 0x24, 0x20, 0x30, 0x00, 0x00, 0x00]);
    asm.bytes(&[0x48, 0x8D, 0x85, 0x70, 0xFF, 0xFF, 0xFF]);
    asm.bytes(&[0x48, 0x89, 0x44, 0x24, 0x28]);
    asm.call_rax(apis.query_memory);
    asm.bytes(&[0x85, 0xC0]);
    asm.jnz("ldr_restore");
    asm.bytes(&[0x81, 0xBD, 0xA0, 0xFF, 0xFF, 0xFF, 0x00, 0x10, 0x00, 0x00]);
    asm.jnz("ldr_restore");
    asm.bytes(&[0x41, 0x80, 0x7D, 0x00, 0xE9]);
    asm.je("ldr_ours");
    asm.bytes(&[0x41, 0x81, 0x7D, 0x00, 0x4C, 0x8B, 0xDC, 0x48]);
    asm.jne("ldr_die");
    asm.bytes(&[0x66, 0x41, 0x81, 0x7D, 0x04, 0x83, 0xEC]);
    asm.jne("ldr_die");
    asm.bytes(&[0x41, 0x80, 0x7D, 0x06, 0x58]);
    asm.jne("ldr_die");
    asm.lea_rip(&[0x48, 0x8D, 0x0D], "create_entry");
    asm.bytes(&[0x4C, 0x29, 0xE9]);
    asm.bytes(&[0x48, 0x83, 0xE9, 0x05]);
    asm.bytes(&[0x89, 0x4D, 0xE0]);
    asm.bytes(&[0x4C, 0x89, 0x6D, 0xC0]);
    asm.bytes(&[0x48, 0xC7, 0x45, 0xB8, 0x08, 0x00, 0x00, 0x00]);
    asm.bytes(&[0x48, 0xC7, 0xC1, 0xFF, 0xFF, 0xFF, 0xFF]);
    asm.bytes(&[0x48, 0x8D, 0x55, 0xC0]);
    asm.bytes(&[0x4C, 0x8D, 0x45, 0xB8]);
    asm.bytes(&[0x41, 0xB9, 0x40, 0x00, 0x00, 0x00]);
    asm.bytes(&[0x48, 0x8D, 0x45, 0xD0]);
    asm.bytes(&[0x48, 0x89, 0x44, 0x24, 0x20]);
    asm.call_rax(apis.protect_memory);
    asm.bytes(&[0x85, 0xC0]);
    asm.jnz("ldr_die");
    asm.bytes(&[0x8B, 0x4D, 0xE0]);
    asm.bytes(&[0x41, 0xC6, 0x45, 0x00, 0xE9]);
    asm.bytes(&[0x41, 0x89, 0x4D, 0x01]);
    asm.bytes(&[0x66, 0x41, 0xC7, 0x45, 0x05, 0x90, 0x90]);
    asm.bytes(&[0x48, 0xC7, 0xC1, 0xFF, 0xFF, 0xFF, 0xFF]);
    asm.bytes(&[0x4C, 0x89, 0xEA]);
    asm.bytes(&[0x49, 0xC7, 0xC0, 0x08, 0x00, 0x00, 0x00]);
    asm.call_rax(apis.flush);
    asm.jmp("ldr_restore");
    asm.label("ldr_ours");
    asm.bytes(&[0x49, 0x63, 0x4D, 0x01]);
    asm.bytes(&[0x49, 0x8D, 0x4C, 0x0D, 0x05]);
    asm.bytes(&[0x81, 0x39, 0x65, 0x48, 0x8B, 0x04]);
    asm.jne("ldr_die");
    asm.jmp("ldr_restore");
    asm.label("ldr_die");
    asm.bytes(&[0x48, 0xC7, 0xC1, 0xFF, 0xFF, 0xFF, 0xFF]);
    asm.bytes(&[0xBA, 0x01, 0x00, 0x00, 0x00]);
    asm.call_rax(apis.nt_terminate);
    asm.label("ldr_restore");
    asm.bytes(&[0x4C, 0x89, 0xE0]);
    asm.bytes(&[0x48, 0x89, 0xD9]);
    asm.bytes(&[0x4C, 0x8B, 0x53, 0x10]);
    asm.bytes(&[0x48, 0x8B, 0x5B, 0x08]);
    asm.bytes(&[0x48, 0xC7, 0x01, 0x00, 0x00, 0x00, 0x00]);
    asm.bytes(&[0x48, 0x81, 0xC4, 0x80, 0x00, 0x00, 0x00]);
    asm.bytes(&[0x41, 0x5D, 0x41, 0x5C, 0x48, 0x83, 0xC4, 0x08, 0x5D]);
    asm.bytes(&[0x41, 0xFF, 0xE2]);
}

fn emit_install_nt(asm: &mut Asm, apis: &DescendantApis, syscall_at: usize, template_len: usize) {
    asm.bytes(&[0x55, 0x48, 0x89, 0xE5]);
    // Entry is 8 mod 16. `push rbp` makes it 0. The subtraction must
    // stay a multiple of 16 so the Win32 calls below are aligned.
    asm.bytes(&[0x48, 0x81, 0xEC, 0x90, 0x00, 0x00, 0x00]);
    asm.bytes(&[0x48, 0x89, 0x4D, 0xF8]);
    asm.bytes(&[0x48, 0x89, 0x55, 0xF0]);
    asm.bytes(&[0x48, 0x8B, 0x4D, 0xF8]);
    asm.bytes(&[0x48, 0x8B, 0x55, 0xF0]);
    asm.bytes(&[0x4C, 0x8D, 0x45, 0xD0]);
    asm.bytes(&[0x49, 0xC7, 0xC1, 0x08, 0x00, 0x00, 0x00]);
    asm.bytes(&[0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00]);
    asm.call_rax(apis.read_memory);
    asm.bytes(&[0x85, 0xC0]);
    asm.jz("nt_fail");
    asm.bytes(&[0x80, 0x7D, 0xD0, 0xE9]);
    asm.je("nt_already");
    asm.bytes(&[0x8B, 0x45, 0xD0]);
    asm.bytes(&[0x3D, 0x4C, 0x8B, 0xD1, 0xB8]);
    asm.jne("nt_fail");
    asm.bytes(&[0x8B, 0x45, 0xD4]);
    asm.bytes(&[0x89, 0x45, 0xC8]);
    asm.bytes(&[0x48, 0x8B, 0x4D, 0xF8]);
    asm.bytes(&[0x48, 0x8B, 0x55, 0xF0]);
    asm.call("alloc_near");
    asm.bytes(&[0x48, 0x85, 0xC0]);
    asm.jz("nt_fail");
    asm.bytes(&[0x48, 0x89, 0x45, 0xE0]);
    asm.bytes(&[0x48, 0x8B, 0x4D, 0xF8]);
    asm.bytes(&[0x48, 0x8B, 0x55, 0xE0]);
    asm.lea_rip(&[0x4C, 0x8D, 0x05], "template");
    asm.mov_r9d(template_len as u32);
    asm.bytes(&[0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00]);
    asm.call_rax(apis.write_memory);
    asm.bytes(&[0x85, 0xC0]);
    asm.jz("nt_fail");
    asm.bytes(&[0x8B, 0x45, 0xC8]);
    asm.bytes(&[0x89, 0x45, 0x98]);
    asm.bytes(&[0x48, 0x8B, 0x4D, 0xF8]);
    asm.bytes(&[0x48, 0x8B, 0x55, 0xE0]);
    asm.add_rdx(syscall_at as u32);
    asm.bytes(&[0x4C, 0x8D, 0x45, 0x98]);
    asm.bytes(&[0x49, 0xC7, 0xC1, 0x04, 0x00, 0x00, 0x00]);
    asm.bytes(&[0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00]);
    asm.call_rax(apis.write_memory);
    asm.bytes(&[0x85, 0xC0]);
    asm.jz("nt_fail");
    emit_rel_patch(asm, apis.write_memory, "nt_fail", 5);
    asm.bytes(&[0x48, 0x8B, 0x4D, 0xF8]);
    asm.bytes(&[0x48, 0x8B, 0x55, 0xF0]);
    asm.mov_r8(8);
    asm.call_rax(apis.flush);
    asm.bytes(&[0x48, 0x8B, 0x4D, 0xF8]);
    asm.bytes(&[0x48, 0x8B, 0x55, 0xE0]);
    asm.mov_r8(template_len as u64);
    asm.call_rax(apis.flush);
    asm.jmp("nt_ok");
    asm.label("nt_already");
    asm.bytes(&[0x48, 0x63, 0x45, 0xD1]);
    asm.bytes(&[0x48, 0x03, 0x45, 0xF0]);
    asm.bytes(&[0x48, 0x83, 0xC0, 0x05]);
    asm.bytes(&[0x48, 0x8B, 0x4D, 0xF8]);
    asm.bytes(&[0x48, 0x89, 0xC2]);
    asm.bytes(&[0x4C, 0x8D, 0x45, 0x98]);
    asm.bytes(&[0x49, 0xC7, 0xC1, 0x04, 0x00, 0x00, 0x00]);
    asm.bytes(&[0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00]);
    asm.call_rax(apis.read_memory);
    asm.bytes(&[0x85, 0xC0]);
    asm.jz("nt_fail");
    asm.bytes(&[0x81, 0x7D, 0x98, 0x53, 0x56, 0x57, 0x41]);
    asm.jne("nt_fail");
    asm.label("nt_ok");
    asm.bytes(&[0xB8, 0x01, 0x00, 0x00, 0x00]);
    asm.jmp("nt_leave");
    asm.label("nt_fail");
    asm.bytes(&[0x31, 0xC0]);
    asm.label("nt_leave");
    asm.bytes(&[0x48, 0x81, 0xC4, 0x90, 0x00, 0x00, 0x00, 0x5D, 0xC3]);
}

fn emit_install_prop(asm: &mut Asm, apis: &DescendantApis) {
    asm.bytes(&[0x55, 0x48, 0x89, 0xE5]);
    // Entry is 8 mod 16. `push rbp` makes it 0. The subtraction must
    // stay a multiple of 16 so the Win32 calls below are aligned.
    asm.bytes(&[0x48, 0x81, 0xEC, 0x90, 0x00, 0x00, 0x00]);
    asm.bytes(&[0x48, 0x89, 0x4D, 0xF8]);
    asm.mov_rdx(apis.ldr_load);
    asm.bytes(&[0x48, 0x89, 0x55, 0xF0]);
    asm.bytes(&[0x48, 0x8B, 0x4D, 0xF8]);
    asm.bytes(&[0x48, 0x8B, 0x55, 0xF0]);
    asm.bytes(&[0x4C, 0x8D, 0x45, 0xD0]);
    asm.bytes(&[0x49, 0xC7, 0xC1, 0x08, 0x00, 0x00, 0x00]);
    asm.bytes(&[0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00]);
    asm.call_rax(apis.read_memory);
    asm.bytes(&[0x85, 0xC0]);
    asm.jz("prop_fail");
    asm.bytes(&[0x80, 0x7D, 0xD0, 0xE9]);
    asm.je("prop_already");
    asm.bytes(&[0x8B, 0x45, 0xD0]);
    asm.bytes(&[0x3D, 0x4C, 0x8B, 0xDC, 0x49]);
    asm.jne("prop_fail");
    asm.bytes(&[0x66, 0x81, 0x7D, 0xD4, 0x89, 0x5B]);
    asm.jne("prop_fail");
    asm.bytes(&[0x80, 0x7D, 0xD6, 0x10]);
    asm.jne("prop_fail");
    asm.bytes(&[0x48, 0x8B, 0x4D, 0xF8]);
    asm.bytes(&[0x48, 0x8B, 0x55, 0xF0]);
    asm.call("alloc_near");
    asm.bytes(&[0x48, 0x85, 0xC0]);
    asm.jz("prop_fail");
    asm.bytes(&[0x48, 0x89, 0x45, 0xE0]);
    asm.bytes(&[0x48, 0x8B, 0x4D, 0xF8]);
    asm.bytes(&[0x48, 0x8B, 0x55, 0xE0]);
    asm.lea_rip(&[0x4C, 0x8D, 0x05], "create_entry");
    asm.mov_r9d_fix("image_end");
    asm.bytes(&[0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00]);
    asm.call_rax(apis.write_memory);
    asm.bytes(&[0x85, 0xC0]);
    asm.jz("prop_fail");
    asm.bytes(&[0x48, 0x8B, 0x4D, 0xF8]);
    asm.bytes(&[0x48, 0x8B, 0x55, 0xE0]);
    asm.mov_r8(HOOK_ALLOC as u64);
    asm.call_rax(apis.flush);
    asm.bytes(&[0x48, 0x8B, 0x45, 0xE0]);
    asm.add_rax_fix("ldr_entry");
    asm.bytes(&[0x48, 0x89, 0x45, 0xE0]);
    emit_rel_patch(asm, apis.write_memory, "prop_fail", 7);
    asm.bytes(&[0x48, 0x8B, 0x4D, 0xF8]);
    asm.bytes(&[0x48, 0x8B, 0x55, 0xF0]);
    asm.mov_r8(8);
    asm.call_rax(apis.flush);
    asm.jmp("prop_ok");
    asm.label("prop_already");
    asm.bytes(&[0x48, 0x63, 0x45, 0xD1]);
    asm.bytes(&[0x48, 0x03, 0x45, 0xF0]);
    asm.bytes(&[0x48, 0x83, 0xC0, 0x05]);
    asm.bytes(&[0x48, 0x8B, 0x4D, 0xF8]);
    asm.bytes(&[0x48, 0x89, 0xC2]);
    asm.bytes(&[0x4C, 0x8D, 0x45, 0x98]);
    asm.bytes(&[0x49, 0xC7, 0xC1, 0x04, 0x00, 0x00, 0x00]);
    asm.bytes(&[0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00]);
    asm.call_rax(apis.read_memory);
    asm.bytes(&[0x85, 0xC0]);
    asm.jz("prop_fail");
    asm.bytes(&[0x81, 0x7D, 0x98, 0x90, 0x65, 0x48, 0x8B]);
    asm.jne("prop_fail");
    asm.label("prop_ok");
    asm.bytes(&[0xB8, 0x01, 0x00, 0x00, 0x00]);
    asm.jmp("prop_leave");
    asm.label("prop_fail");
    asm.bytes(&[0x31, 0xC0]);
    asm.label("prop_leave");
    asm.bytes(&[0x48, 0x81, 0xC4, 0x90, 0x00, 0x00, 0x00, 0x5D, 0xC3]);
}

fn emit_rel_patch(asm: &mut Asm, write: u64, fail: &'static str, len: u8) {
    asm.bytes(&[0x48, 0x8B, 0x45, 0xE0]);
    asm.bytes(&[0x48, 0x2B, 0x45, 0xF0]);
    asm.bytes(&[0x48, 0x83, 0xE8, 0x05]);
    asm.bytes(&[0x89, 0xC1]);
    asm.bytes(&[0x48, 0x63, 0xC9]);
    asm.bytes(&[0x48, 0x39, 0xC8]);
    asm.jne(fail);
    asm.bytes(&[0xC6, 0x45, 0xA0, 0xE9]);
    asm.bytes(&[0x89, 0x45, 0xA1]);
    asm.bytes(&[0xC6, 0x45, 0xA5, 0x90]);
    asm.bytes(&[0xC6, 0x45, 0xA6, 0x90]);
    asm.bytes(&[0x48, 0x8B, 0x4D, 0xF8]);
    asm.bytes(&[0x48, 0x8B, 0x55, 0xF0]);
    asm.bytes(&[0x4C, 0x8D, 0x45, 0xA0]);
    asm.mov_r9(u64::from(len));
    asm.bytes(&[0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00]);
    asm.call_rax(write);
    asm.bytes(&[0x85, 0xC0]);
    asm.jz(fail);
}

fn emit_alloc_near(asm: &mut Asm, apis: &DescendantApis) {
    asm.bytes(&[0x55, 0x48, 0x89, 0xE5]);
    asm.bytes(&[0x48, 0x83, 0xEC, 0x50]);
    asm.bytes(&[0x48, 0x89, 0x4D, 0xF8]);
    asm.bytes(&[0x48, 0x89, 0x55, 0xF0]);
    asm.bytes(&[0x48, 0x8B, 0x45, 0xF0]);
    asm.bytes(&[0x48, 0x25, 0x00, 0x00, 0xFF, 0xFF]);
    asm.bytes(&[0x48, 0x89, 0x45, 0xE0]);
    asm.bytes(&[0xC7, 0x45, 0xD8, 0x01, 0x00, 0x00, 0x00]);
    asm.label("alloc_loop");
    asm.bytes(&[0x81, 0x7D, 0xD8, 0x00, 0x02, 0x00, 0x00]);
    asm.jae("alloc_none");
    asm.bytes(&[0x8B, 0x45, 0xD8]);
    asm.bytes(&[0x48, 0xC1, 0xE0, 0x10]);
    asm.bytes(&[0x48, 0x89, 0xC1]);
    asm.bytes(&[0x48, 0x8B, 0x45, 0xE0]);
    asm.bytes(&[0x48, 0x29, 0xC8]);
    asm.bytes(&[0x48, 0x8B, 0x4D, 0xF8]);
    asm.bytes(&[0x48, 0x89, 0xC2]);
    asm.mov_r8(HOOK_ALLOC as u64);
    asm.bytes(&[0x41, 0xB9, 0x00, 0x30, 0x00, 0x00]);
    asm.bytes(&[0xC7, 0x44, 0x24, 0x20, 0x40, 0x00, 0x00, 0x00]);
    asm.call_rax(apis.virtual_alloc);
    asm.bytes(&[0x48, 0x85, 0xC0]);
    asm.jnz("alloc_got");
    asm.bytes(&[0xFF, 0x45, 0xD8]);
    asm.jmp("alloc_loop");
    asm.label("alloc_got");
    asm.bytes(&[0x48, 0x89, 0xC2]);
    asm.bytes(&[0x48, 0x2B, 0x55, 0xF0]);
    asm.bytes(&[0x48, 0x83, 0xEA, 0x05]);
    asm.bytes(&[0x89, 0xD1]);
    asm.bytes(&[0x48, 0x63, 0xC9]);
    asm.bytes(&[0x48, 0x39, 0xD1]);
    asm.je("alloc_leave");
    asm.bytes(&[0x48, 0x89, 0xC2]);
    asm.bytes(&[0x48, 0x8B, 0x4D, 0xF8]);
    asm.bytes(&[0x4D, 0x31, 0xC0]);
    asm.bytes(&[0x41, 0xB9, 0x00, 0x80, 0x00, 0x00]);
    asm.call_rax(apis.virtual_free);
    asm.label("alloc_none");
    asm.bytes(&[0x31, 0xC0]);
    asm.label("alloc_leave");
    asm.bytes(&[0x48, 0x83, 0xC4, 0x50, 0x5D, 0xC3]);
}

fn emit_claim(asm: &mut Asm, try_label: &'static str, got: &'static str, fail: &'static str) {
    asm.bytes(&[0x65, 0x48, 0x8B, 0x04, 0x25, 0x30, 0x00, 0x00, 0x00]);
    asm.bytes(&[0x4C, 0x8B, 0x50, 0x48]);
    asm.lea_slot(&[0x4C, 0x8D, 0x1D]);
    asm.bytes(&[0xC7, 0x44, 0x24, 0x08, 0x08, 0x00, 0x00, 0x00]);
    asm.label(try_label);
    asm.bytes(&[0x31, 0xC0]);
    asm.bytes(&[0xF0, 0x4D, 0x0F, 0xB1, 0x13]);
    asm.je(got);
    asm.bytes(&[0x49, 0x83, 0xC3, SLOT_BYTES as u8]);
    asm.bytes(&[0xFF, 0x4C, 0x24, 0x08]);
    asm.jnz(try_label);
    asm.jmp(fail);
    asm.label(got);
}

#[derive(Default)]
struct Asm {
    code: Vec<u8>,
    labels: Vec<(&'static str, usize)>,
    rels: Vec<(usize, &'static str)>,
    offs: Vec<(usize, &'static str)>,
}

impl Asm {
    fn pos(&self, name: &'static str) -> usize {
        self.labels
            .iter()
            .find(|(label, _)| *label == name)
            .map(|(_, at)| *at)
            .unwrap_or_else(|| panic!("missing {name}"))
    }

    fn label(&mut self, name: &'static str) {
        self.labels.push((name, self.code.len()));
    }

    fn bytes(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    fn mov_rax(&mut self, value: u64) {
        self.bytes(&[0x48, 0xB8]);
        self.code.extend_from_slice(&value.to_le_bytes());
    }

    fn mov_rdx(&mut self, value: u64) {
        self.bytes(&[0x48, 0xBA]);
        self.code.extend_from_slice(&value.to_le_bytes());
    }

    fn mov_r8(&mut self, value: u64) {
        self.bytes(&[0x49, 0xB8]);
        self.code.extend_from_slice(&value.to_le_bytes());
    }

    fn mov_r9(&mut self, value: u64) {
        self.bytes(&[0x49, 0xB9]);
        self.code.extend_from_slice(&value.to_le_bytes());
    }

    fn mov_r9d(&mut self, value: u32) {
        self.bytes(&[0x41, 0xB9]);
        self.code.extend_from_slice(&value.to_le_bytes());
    }

    fn mov_r13(&mut self, value: u64) {
        self.bytes(&[0x49, 0xBD]);
        self.code.extend_from_slice(&value.to_le_bytes());
    }

    fn add_rdx(&mut self, value: u32) {
        self.bytes(&[0x48, 0x81, 0xC2]);
        self.code.extend_from_slice(&value.to_le_bytes());
    }

    fn mov_r9d_fix(&mut self, label: &'static str) {
        self.bytes(&[0x41, 0xB9]);
        let at = self.code.len();
        self.bytes(&[0, 0, 0, 0]);
        self.offs.push((at, label));
    }

    fn add_rax_fix(&mut self, label: &'static str) {
        self.bytes(&[0x48, 0x05]);
        let at = self.code.len();
        self.bytes(&[0, 0, 0, 0]);
        self.offs.push((at, label));
    }

    fn lea_rip(&mut self, opcode: &[u8], label: &'static str) {
        self.bytes(opcode);
        let at = self.code.len();
        self.bytes(&[0, 0, 0, 0]);
        self.rels.push((at, label));
    }

    fn lea_slot(&mut self, opcode: &[u8]) {
        self.bytes(opcode);
        let at = self.code.len();
        let disp = i32::try_from(SLOT_AT as isize - (at as isize + 4)).expect("slot");
        self.code.extend_from_slice(&disp.to_le_bytes());
    }

    fn call_rax(&mut self, addr: u64) {
        if addr == 0 {
            // Replaced by the caller when this was a placeholder.
        }
        self.mov_rax(addr);
        self.bytes(&[0xFF, 0xD0]);
    }

    fn call(&mut self, label: &'static str) {
        self.bytes(&[0xE8]);
        let at = self.code.len();
        self.bytes(&[0, 0, 0, 0]);
        self.rels.push((at, label));
    }

    fn jmp(&mut self, label: &'static str) {
        self.bytes(&[0xE9]);
        let at = self.code.len();
        self.bytes(&[0, 0, 0, 0]);
        self.rels.push((at, label));
    }

    fn jz(&mut self, label: &'static str) {
        self.bytes(&[0x0F, 0x84]);
        let at = self.code.len();
        self.bytes(&[0, 0, 0, 0]);
        self.rels.push((at, label));
    }

    fn jnz(&mut self, label: &'static str) {
        self.bytes(&[0x0F, 0x85]);
        let at = self.code.len();
        self.bytes(&[0, 0, 0, 0]);
        self.rels.push((at, label));
    }

    fn je(&mut self, label: &'static str) {
        self.jz(label);
    }

    fn jne(&mut self, label: &'static str) {
        self.jnz(label);
    }

    fn jae(&mut self, label: &'static str) {
        self.bytes(&[0x0F, 0x83]);
        let at = self.code.len();
        self.bytes(&[0, 0, 0, 0]);
        self.rels.push((at, label));
    }

    fn finish(mut self) -> Vec<u8> {
        for (at, name) in &self.rels {
            let dest = self.pos(name);
            let rel = i32::try_from(dest as isize - (*at as isize + 4)).expect(name);
            self.code[*at..*at + 4].copy_from_slice(&rel.to_le_bytes());
        }
        for (at, name) in &self.offs {
            let dest = u32::try_from(self.pos(name)).expect(name);
            self.code[*at..*at + 4].copy_from_slice(&dest.to_le_bytes());
        }
        self.code
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apis() -> DescendantApis {
        DescendantApis {
            create_process: 0x1000,
            nt_create: 0x2000,
            nt_open: 0x3000,
            ldr_load: 0x4000,
            read_memory: 0x5000,
            write_memory: 0x6000,
            virtual_alloc: 0x7000,
            virtual_free: 0x8000,
            flush: 0x9000,
            is_wow64: 0xA000,
            terminate: 0xB000,
            resume: 0xC000,
            close_handle: 0xD000,
            set_error: 0xE000,
            query_memory: 0xF000,
            protect_memory: 0x11000,
            nt_terminate: 0x12000,
        }
    }

    #[test]
    fn descendant_image_forces_suspend_and_embeds_the_env_hook() {
        let image = descendant_hook_image(&apis());
        let suspend = [0x81u8, 0x4C, 0x24, 0x30, 0x04, 0x00, 0x00, 0x00];
        assert!(
            image.bytes.windows(suspend.len()).any(|got| got == suspend),
            "missing CREATE_SUSPENDED or"
        );
        let cave = super::nul_hook::dotenv_syscall_hook(0, &[]);
        assert!(
            cave.starts_with(&[0x53, 0x56, 0x57, 0x41, 0x54]),
            "env cave prologue"
        );
        assert!(
            image.bytes.windows(cave.len()).any(|got| got == cave),
            "env cave missing"
        );
        assert!(
            image
                .bytes
                .windows(CREATE_PROCESS_PREFIX.len())
                .any(|got| got == CREATE_PROCESS_PREFIX)
        );
        assert!(
            image
                .bytes
                .windows(LDR_LOAD_PREFIX.len())
                .any(|got| got == LDR_LOAD_PREFIX)
        );
        assert_eq!(image.bytes[image.create_entry], 0x65);
        assert_eq!(image.bytes[image.ldr_entry], 0x90);
        assert!(image.bytes.len() < SLOT_AT);
    }
}
