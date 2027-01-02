//! Write-restricted token spawn. Not a dest-parent-copy of Bline.
//!
//! ARM64 refuses the x64 process-container hooks before they run.
//! The jail CI build denies unused code, and x64 still calls them.
#![cfg_attr(all(target_arch = "aarch64", feature = "mxc"), allow(dead_code))]

use std::cell::Cell;
#[cfg(test)]
use std::cell::RefCell;
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::MetadataExt;
use std::os::windows::process::ExitStatusExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use super::{KernelAccess, KernelApply, KernelError, KernelPolicy, combine_spawn_restore};

#[path = "acl_journal.rs"]
mod acl_journal;
#[path = "windows_net.rs"]
mod windows_net;
// The launcher is a separate binary. This library build does not call
// the layout shellcode, and `-D warnings` would reject it.
#[cfg_attr(not(test), allow(dead_code))]
mod msys_hook {
    include!("../../msys_hook_bytes.rs");
}

type Handle = *mut core::ffi::c_void;
type Dword = u32;
type Bool = i32;

const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
const DISABLE_MAX_PRIVILEGE: Dword = 0x1;
const WRITE_RESTRICTED: Dword = 0x8;
const TOKEN_ASSIGN_PRIMARY: Dword = 0x0001;
const TOKEN_DUPLICATE: Dword = 0x0002;
const TOKEN_QUERY: Dword = 0x0008;
const TOKEN_ADJUST_DEFAULT: Dword = 0x0080;
const TOKEN_ADJUST_SESSIONID: Dword = 0x0100;
const TOKEN_PRIMARY_MASK: Dword = TOKEN_ASSIGN_PRIMARY
    | TOKEN_DUPLICATE
    | TOKEN_QUERY
    | TOKEN_ADJUST_DEFAULT
    | TOKEN_ADJUST_SESSIONID;
const SECURITY_NT_AUTHORITY: [u8; 6] = [0, 0, 0, 0, 0, 5];
const SECURITY_WORLD_SID_AUTHORITY: [u8; 6] = [0, 0, 0, 0, 0, 1];
const SECURITY_RESTRICTED_CODE_RID: Dword = 12;
const SECURITY_WORLD_RID: Dword = 0;
const GENERIC_ALL: Dword = 0x1000_0000;
const FILE_GENERIC_WRITE: Dword = 0x1201_16;
const DELETE: Dword = 0x0001_0000;
const FILE_DELETE_CHILD: Dword = 0x0040;
const FILE_TRAVERSE: Dword = 0x0020;
const FILE_READ_ATTRIBUTES: Dword = 0x0080;
const SYNCHRONIZE: Dword = 0x0010_0000;
/// Open a known child by name. Not list, not create, not write.
const TRAVERSE_ONLY: Dword = FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
const GRANT_ACCESS: u32 = 1;
/// `REVOKE_ACCESS`. Removes explicit ACEs for one trustee.
const REVOKE_ACCESS: u32 = 4;
const DENY_ACCESS: u32 = 3;
const NO_INHERITANCE: Dword = 0;
const TRUSTEE_IS_SID: u32 = 0;
const TRUSTEE_IS_WELL_KNOWN_GROUP: u32 = 5;
const NO_MULTIPLE_TRUSTEE: u32 = 0;
const SUB_CONTAINERS_AND_OBJECTS_INHERIT: Dword = 0x3;
const SE_FILE_OBJECT: u32 = 1;
const DACL_SECURITY_INFORMATION: Dword = 0x4;
const CREATE_SUSPENDED: Dword = 0x0000_0004;
const CREATE_UNICODE_ENVIRONMENT: Dword = 0x0000_0400;
/// Debug this process and every process it starts. The debugger
/// thread is the one that called `CreateProcessAsUserW`.
const DEBUG_PROCESS: Dword = 0x0000_0001;
/// `WaitForSingleObject` timeout. Not `WaitForDebugEvent`'s 121.
const WAIT_TIMEOUT: Dword = 258;
const EXCEPTION_DEBUG_EVENT: u32 = 1;
const CREATE_THREAD_DEBUG_EVENT: u32 = 2;
const CREATE_PROCESS_DEBUG_EVENT: u32 = 3;
const EXIT_PROCESS_DEBUG_EVENT: u32 = 5;
const LOAD_DLL_DEBUG_EVENT: u32 = 6;
const DBG_CONTINUE: u32 = 0x0001_0002;
const DBG_EXCEPTION_NOT_HANDLED: u32 = 0x8001_0001;
const STATUS_BREAKPOINT: u32 = 0x8000_0003;
const STATUS_SINGLE_STEP: u32 = 0x8000_0004;
/// `WaitForDebugEvent` timeout. Not `WaitForSingleObject`'s 258.
const ERROR_SEM_TIMEOUT: Dword = 121;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: Dword = 0x2000;
const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: u32 = 9;
const JOB_OBJECT_BASIC_UI_RESTRICTIONS: u32 = 4;
const JOB_OBJECT_UILIMIT_HANDLES: Dword = 0x0000_0001;
const JOB_OBJECT_UILIMIT_READCLIPBOARD: Dword = 0x0000_0002;
const JOB_OBJECT_UILIMIT_WRITECLIPBOARD: Dword = 0x0000_0004;
const JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS: Dword = 0x0000_0008;
const JOB_OBJECT_UILIMIT_EXITWINDOWS: Dword = 0x0000_0080;
/// Clipboard, system parameters, and ExitWindows. Not HANDLES:
/// that flag blocks USER handles owned outside the job, and MSYS
/// `DllMain` then exits `0xC0000142`.
const UI_RESTRICTIONS: Dword = JOB_OBJECT_UILIMIT_READCLIPBOARD
    | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
    | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
    | JOB_OBJECT_UILIMIT_EXITWINDOWS;
const _: () = assert!(UI_RESTRICTIONS & JOB_OBJECT_UILIMIT_HANDLES == 0);
const SE_KERNEL_OBJECT: u32 = 6;
/// `DIRECTORY_QUERY | DIRECTORY_TRAVERSE | DIRECTORY_CREATE_OBJECT | DIRECTORY_CREATE_SUBDIRECTORY | READ_CONTROL`.
/// MSYS requests this mask for its shared directory (`CYG_SHARED_DIR_ACCESS`).
const MSYS_DIR_ACCESS: Dword = 0x0002_000F;
const DIRECTORY_ALL_ACCESS: Dword = 0x000F_000F;
/// `SECTION_ALL_ACCESS`.
const SECTION_ALL_ACCESS: Dword = 0x000F_001F;
/// MSYS mask plus WRITE_DAC, so the parent can edit the leaf it creates
/// without also granting DELETE to Everyone.
const MSYS_DIR_WRITE_DAC: Dword = MSYS_DIR_ACCESS | 0x0004_0000;
/// `SECTION_ALL_ACCESS`. MSYS `NtCreateSection` requests
/// `STANDARD_RIGHTS_REQUIRED | SECTION_QUERY | SECTION_MAP_READ | SECTION_MAP_WRITE`
/// (`0x000F0007`), which is a subset. The per-user section inherits this
/// mask from the MSYS directory because `sec_none` passes a null descriptor.
const MSYS_SECTION_ACCESS: Dword = 0x000F_001F;
const MSYS_INHERIT_ACCESS: Dword = MSYS_DIR_ACCESS | MSYS_SECTION_ACCESS;
/// `FILE_ALL_ACCESS`. Named-pipe create needs `FILE_CREATE_PIPE_INSTANCE`.
const FILE_ALL_ACCESS: Dword = 0x001F_01FF;
/// `FILE_GENERIC_READ | FILE_GENERIC_EXECUTE`. An AppContainer check does
/// not treat `GENERIC_READ` as list or execute.
const FILE_READ_EXECUTE: Dword = 0x0012_00A9;
/// Files and directories already inside one read root. Not a full disk.
/// Stopping at this cap is not a complete grant. The caller gets an
/// error and the child does not start.
#[cfg(test)]
const READ_GRANT_WALK_LIMIT: usize = 65_536;
const READ_GRANT_DEPTH_LIMIT: usize = 64;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const FILE_SHARE_DELETE: Dword = 0x4;
const FILE_DIRECTORY_FILE: u32 = 0x1;
/// Not a Windows `SE_OBJECT_TYPE`. Restore reopens `\Device\NamedPipe`.
const NPFS_RESTORE: u32 = 0x4E50_4653;
/// Not a Windows `SE_OBJECT_TYPE`. Restore sets the DACL on the open
/// directory. `SetNamedSecurityInfo` would propagate inheritable ACEs
/// through every child, including `sessions`.
const FILE_NO_PROPAGATE: u32 = 0x4E50_4631;
/// Not a Windows `SE_OBJECT_TYPE`. Restore deletes the jail temp directory.
const JAIL_TEMP_REMOVE: u32 = 0x4E50_4654;
/// Not a Windows `SE_OBJECT_TYPE`. Restore drops one shared temp-directory grant.
const TEMP_GRANT: u32 = 0x4E50_4655;
/// Not a Windows `SE_OBJECT_TYPE`. Restore removes this SID from files
/// already under the directory. One record, not one journal per file.
const READ_TREE_REVOKE: u32 = 0x4E50_4656;
/// Not a Windows `SE_OBJECT_TYPE`. Restore removes only the replace-mask
/// ACE this process stamped on regular files under the directory.
const WRITE_TREE_REVOKE: u32 = 0x4E50_4657;
/// Not a Windows `SE_OBJECT_TYPE`. The descriptor was already restored
/// by the jail that was still live. This record only puts the read-only
/// bit back.
const ATTR_ONLY: u32 = 0x4E50_4658;
/// Not a Windows `SE_OBJECT_TYPE`. The path is a reparse point.
/// Restore opens it with `FILE_FLAG_OPEN_REPARSE_POINT`.
const FILE_REPARSE_NOFOLLOW: u32 = 0x4E50_4659;
/// Not a Windows `SE_OBJECT_TYPE`. The saved bytes are the original
/// reparse buffer, restored if this process is killed while a directory
/// symlink points at a private sink. A `SINK` trailer after that exact
/// buffer is the sink directory. The last restore removes it.
const FILE_REPARSE_BODY: u32 = 0x4E50_4660;
/// Not a Windows `SE_OBJECT_TYPE`. Restore only puts the reparse
/// buffer back. The descriptor lives on the following file guard.
const REPARSE_COVER_ONLY: u32 = 0x4E50_4661;
/// Not a Windows `SE_OBJECT_TYPE`. Restore matches [`FILE_NO_PROPAGATE`].
/// One unjournaled execute ACE. There is no journal file for this child.
const FILE_CHILD_STAMP: u32 = 0x4E50_4662;
/// Not a Windows `SE_OBJECT_TYPE`. Restore removes the one
/// [`InheritedAllow`] row recorded in `hold_since`.
const INHERIT_HOLD: u32 = 0x4E50_4663;
const FSCTL_GET_REPARSE_POINT: Dword = 0x0009_00A8;
const FSCTL_SET_REPARSE_POINT: Dword = 0x0009_00A4;
const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
const FILE_READ_DATA: Dword = 0x0001;
const FILE_WRITE_DATA: Dword = 0x0002;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_FLAG_BACKUP_SEMANTICS: Dword = 0x0200_0000;
const OBJ_CASE_INSENSITIVE: u32 = 0x40;
const OBJ_OPENIF: u32 = 0x80;
const OBJECT_INHERIT_ACE: Dword = 0x1;
const CONTAINER_INHERIT_ACE: Dword = 0x2;
const INHERIT_ONLY_ACE: Dword = 0x8;
const ACL_SIZE_INFORMATION: u32 = 2;
const FILE_ADD_FILE: Dword = 0x0002;
const FILE_WRITE_ATTRIBUTES: Dword = 0x0100;
const WRITE_DAC: Dword = 0x0004_0000;
const READ_CONTROL: Dword = 0x0002_0000;
const CREATE_NEW: Dword = 1;
const FILE_SHARE_ALL: Dword = 0x7;
const FILE_ATTRIBUTE_NORMAL: Dword = 0x80;
const FILE_FLAG_OPEN_REPARSE_POINT: Dword = 0x0020_0000;
const PROTECTED_DACL_SECURITY_INFORMATION: Dword = 0x8000_0000;
const CREATE_IN_DIR: Dword =
    FILE_ADD_FILE | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE;
const FILE_LIST_DIRECTORY: Dword = 0x0000_0001;
/// List and create a new file in the jail's own temp directory.
/// Not `FILE_ADD_SUBDIRECTORY` and not `FILE_DELETE_CHILD`.
const TEMP_DIR_RIGHTS: Dword = CREATE_IN_DIR | FILE_LIST_DIRECTORY;
const NEW_FILE_RIGHTS: Dword = FILE_ALL_ACCESS;
const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034_u32 as i32;
const STATUS_OBJECT_PATH_NOT_FOUND: i32 = 0xC000_003A_u32 as i32;
const STATUS_ACCESS_DENIED: i32 = 0xC000_0022_u32 as i32;
const WRITE_OWNER: u32 = 0x0008_0000;
const OWNER_SECURITY_INFORMATION: Dword = 0x1;
const TOKEN_ADJUST_PRIVILEGES: Dword = 0x0020;
const TOKEN_USER: u32 = 1;
const SE_PRIVILEGE_ENABLED: Dword = 0x0000_0002;
const TOKEN_DEFAULT_DACL: u32 = 6;
const TOKEN_PRIMARY: u32 = 1;
const SECURITY_IMPERSONATION: u32 = 2;
const INFINITE: Dword = 0xFFFF_FFFF;
const STD_INPUT_HANDLE: Dword = -10i32 as Dword;
const STD_OUTPUT_HANDLE: Dword = -11i32 as Dword;
const STD_ERROR_HANDLE: Dword = -12i32 as Dword;
const STARTF_USESTDHANDLES: Dword = 0x0000_0100;
const DUPLICATE_SAME_ACCESS: Dword = 0x0000_0002;
const GENERIC_READ: Dword = 0x8000_0000;
const GENERIC_WRITE: Dword = 0x4000_0000;
const FILE_SHARE_READ: Dword = 0x0001;
const FILE_SHARE_WRITE: Dword = 0x0002;
const OPEN_EXISTING: Dword = 3;

#[repr(C)]
struct SidIdentifierAuthority {
    value: [u8; 6],
}

#[repr(C)]
struct SidAndAttributes {
    sid: Handle,
    attributes: Dword,
}

#[repr(C)]
struct Luid {
    low_part: Dword,
    high_part: i32,
}

#[repr(C)]
struct LuidAndAttributes {
    luid: Luid,
    attributes: Dword,
}

#[repr(C)]
struct TokenPrivileges {
    count: Dword,
    attr: LuidAndAttributes,
}

#[derive(Clone, Copy)]
#[repr(C)]
struct TrusteeW {
    p_multiple_trustee: *mut TrusteeW,
    multiple_trustee_operation: u32,
    trustee_form: u32,
    trustee_type: u32,
    ptstr_name: Handle,
}

#[repr(C)]
struct ExplicitAccessW {
    grf_access_permissions: Dword,
    grf_access_mode: u32,
    grf_inheritance: Dword,
    trustee: TrusteeW,
}

#[repr(C)]
struct StartupInfoW {
    cb: Dword,
    lp_reserved: *mut u16,
    lp_desktop: *mut u16,
    lp_title: *mut u16,
    dw_x: Dword,
    dw_y: Dword,
    dw_x_size: Dword,
    dw_y_size: Dword,
    dw_x_count_chars: Dword,
    dw_y_count_chars: Dword,
    dw_fill_attribute: Dword,
    dw_flags: Dword,
    w_show_window: u16,
    cb_reserved2: u16,
    lp_reserved2: *mut u8,
    h_std_input: Handle,
    h_std_output: Handle,
    h_std_error: Handle,
}

#[repr(C)]
struct ProcessInformation {
    h_process: Handle,
    h_thread: Handle,
    dw_process_id: Dword,
    dw_thread_id: Dword,
}

#[repr(C)]
struct SecurityAttributes {
    n_length: Dword,
    lp_security_descriptor: *mut core::ffi::c_void,
    b_inherit_handle: Bool,
}

#[repr(C)]
struct JobobjectBasicLimitInformation {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: Dword,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: Dword,
    affinity: usize,
    priority_class: Dword,
    scheduling_class: Dword,
}

#[repr(C)]
struct IoCounters {
    read_operation_count: u64,
    write_operation_count: u64,
    other_operation_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[repr(C)]
struct JobobjectExtendedLimitInformation {
    basic_limit_information: JobobjectBasicLimitInformation,
    io_info: IoCounters,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

#[repr(C)]
struct JobobjectBasicUiRestrictions {
    ui_restrictions_class: Dword,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> Handle;
    fn GetCurrentProcessId() -> u32;
    fn IsWow64Process(process: Handle, wow64_process: *mut i32) -> Bool;
    fn ProcessIdToSessionId(process_id: u32, session_id: *mut u32) -> i32;
    fn GetAppContainerNamedObjectPath(
        token: Handle,
        app_container_sid: Handle,
        object_path_length: u32,
        object_path: *mut u16,
        return_length: *mut u32,
    ) -> Bool;
    fn GetCurrentThread() -> Handle;
    fn CancelSynchronousIo(h_thread: Handle) -> Bool;
    fn CloseHandle(h_object: Handle) -> Bool;
    fn GetLastError() -> Dword;
    fn SetLastError(err: Dword);
    fn CreateJobObjectW(lp_job_attributes: *mut core::ffi::c_void, lp_name: *const u16) -> Handle;
    fn SetInformationJobObject(
        h_job: Handle,
        job_object_information_class: u32,
        lp_job_object_information: *mut core::ffi::c_void,
        cb_job_object_information_length: Dword,
    ) -> Bool;
    fn AssignProcessToJobObject(h_job: Handle, h_process: Handle) -> Bool;
    fn ResumeThread(h_thread: Handle) -> Dword;
    fn WaitForSingleObject(h_handle: Handle, dw_milliseconds: Dword) -> Dword;
    fn WaitForDebugEvent(event: *mut DebugEvent, milliseconds: Dword) -> Bool;
    fn ContinueDebugEvent(process_id: u32, thread_id: u32, continue_status: u32) -> Bool;
    fn CreateMutexW(attrs: *mut core::ffi::c_void, initial_owner: Bool, name: *const u16)
    -> Handle;
    fn ReleaseMutex(mutex: Handle) -> Bool;
    fn GetCurrentThreadId() -> u32;
    fn GetExitCodeProcess(h_process: Handle, lp_exit_code: *mut Dword) -> Bool;
    fn TerminateProcess(h_process: Handle, u_exit_code: u32) -> Bool;
    fn GetStdHandle(n_std_handle: Dword) -> Handle;
    fn DuplicateHandle(
        h_source_process_handle: Handle,
        h_source_handle: Handle,
        h_target_process_handle: Handle,
        lp_target_handle: *mut Handle,
        dw_desired_access: Dword,
        b_inherit_handle: Bool,
        dw_options: Dword,
    ) -> Bool;
    fn CreateFileW(
        lp_file_name: *const u16,
        dw_desired_access: Dword,
        dw_share_mode: Dword,
        lp_security_attributes: *mut core::ffi::c_void,
        dw_creation_disposition: Dword,
        dw_flags_and_attributes: Dword,
        h_template_file: Handle,
    ) -> Handle;
    fn GetFileInformationByHandle(
        h_file: Handle,
        lp_file_information: *mut ByHandleFileInformation,
    ) -> Bool;
    fn GetFileInformationByHandleEx(
        file: *mut core::ffi::c_void,
        class: i32,
        out: *mut core::ffi::c_void,
        size: u32,
    ) -> i32;
    fn GetModuleHandleW(lp_module_name: *const u16) -> Handle;
    fn LoadLibraryW(lp_file_name: *const u16) -> Handle;
    fn GetProcAddress(h_module: Handle, lp_proc_name: *const u8) -> *mut core::ffi::c_void;
    fn OpenThread(access: Dword, inherit: Bool, thread_id: Dword) -> Handle;
    fn GetThreadContext(thread: Handle, context: *mut u8) -> Bool;
    fn SetThreadContext(thread: Handle, context: *const u8) -> Bool;
    fn CreatePipe(
        h_read_pipe: *mut Handle,
        h_write_pipe: *mut Handle,
        lp_pipe_attributes: *mut SecurityAttributes,
        n_size: Dword,
    ) -> Bool;
    fn ReadProcessMemory(
        h_process: Handle,
        lp_base_address: *const core::ffi::c_void,
        lp_buffer: *mut u8,
        n_size: usize,
        lp_number_of_bytes_read: *mut usize,
    ) -> Bool;
    fn WriteProcessMemory(
        h_process: Handle,
        lp_base_address: *mut core::ffi::c_void,
        lp_buffer: *const u8,
        n_size: usize,
        lp_number_of_bytes_written: *mut usize,
    ) -> Bool;
    fn FlushInstructionCache(
        h_process: Handle,
        lp_base_address: *const core::ffi::c_void,
        dw_size: usize,
    ) -> Bool;
    fn VirtualAllocEx(
        h_process: Handle,
        lp_address: *mut core::ffi::c_void,
        dw_size: usize,
        fl_allocation_type: Dword,
        fl_protect: Dword,
    ) -> *mut core::ffi::c_void;
    #[cfg(test)]
    fn VirtualFreeEx(
        h_process: Handle,
        lp_address: *mut core::ffi::c_void,
        dw_size: usize,
        dw_free_type: Dword,
    ) -> Bool;
    fn VirtualProtectEx(
        h_process: Handle,
        lp_address: *mut core::ffi::c_void,
        dw_size: usize,
        fl_new_protect: Dword,
        lpfl_old_protect: *mut Dword,
    ) -> Bool;
    fn ReadFile(
        h_file: Handle,
        lp_buffer: *mut u8,
        n_number_of_bytes_to_read: Dword,
        lp_number_of_bytes_read: *mut Dword,
        lp_overlapped: *mut core::ffi::c_void,
    ) -> Bool;
    fn WriteFile(
        h_file: Handle,
        lp_buffer: *const u8,
        n_number_of_bytes_to_write: Dword,
        lp_number_of_bytes_written: *mut Dword,
        lp_overlapped: *mut core::ffi::c_void,
    ) -> Bool;
    fn SetHandleInformation(h_object: Handle, dw_mask: Dword, dw_flags: Dword) -> Bool;
    fn CreateEventW(
        attrs: *mut core::ffi::c_void,
        manual_reset: Bool,
        initial_state: Bool,
        name: *const u16,
    ) -> Handle;
    fn GetFinalPathNameByHandleW(
        h_file: Handle,
        lpsz_file_path: *mut u16,
        cch_file_path: Dword,
        dw_flags: Dword,
    ) -> Dword;
    fn GetShortPathNameW(long_path: *const u16, short_path: *mut u16, size: u32) -> u32;
    fn LCMapStringW(
        locale: u32,
        flags: Dword,
        src: *const u16,
        src_len: i32,
        dest: *mut u16,
        dest_len: i32,
    ) -> i32;
    fn SetConsoleCtrlHandler(
        handler: Option<unsafe extern "system" fn(u32) -> i32>,
        add: i32,
    ) -> Bool;
    fn CreateProcessW(
        lp_application_name: *const u16,
        lp_command_line: *mut u16,
        lp_process_attributes: *mut core::ffi::c_void,
        lp_thread_attributes: *mut core::ffi::c_void,
        b_inherit_handles: Bool,
        dw_creation_flags: Dword,
        lp_environment: *mut core::ffi::c_void,
        lp_current_directory: *const u16,
        lp_startup_info: *mut StartupInfoW,
        lp_process_information: *mut ProcessInformation,
    ) -> Bool;
}

const HANDLE_FLAG_INHERIT: Dword = 0x0000_0001;
const SE_WINDOW_OBJECT: u32 = 7;
/// Not a Windows `SE_OBJECT_TYPE`. Restore reopens the window station.
const WINDOW_STATION_RESTORE: u32 = 0x4E50_4657;

#[link(name = "user32")]
unsafe extern "system" {
    fn OpenWindowStationW(name: *const u16, inherit: i32, access: Dword) -> Handle;
    fn CloseWindowStation(station: Handle) -> Bool;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(
        process_handle: Handle,
        desired_access: Dword,
        token_handle: *mut Handle,
    ) -> Bool;
    fn CreateRestrictedToken(
        existing_token_handle: Handle,
        flags: Dword,
        disable_sid_count: Dword,
        sids_to_disable: *const SidAndAttributes,
        delete_privilege_count: Dword,
        privileges_to_delete: *const core::ffi::c_void,
        restricted_sid_count: Dword,
        sids_to_restrict: *const SidAndAttributes,
        new_token_handle: *mut Handle,
    ) -> Bool;
    fn DuplicateTokenEx(
        h_existing_token: Handle,
        dw_desired_access: Dword,
        lp_token_attributes: *mut core::ffi::c_void,
        impersonation_level: u32,
        token_type: u32,
        ph_new_token: *mut Handle,
    ) -> Bool;
    fn CreateProcessAsUserW(
        h_token: Handle,
        lp_application_name: *const u16,
        lp_command_line: *mut u16,
        lp_process_attributes: *mut core::ffi::c_void,
        lp_thread_attributes: *mut core::ffi::c_void,
        b_inherit_handles: Bool,
        dw_creation_flags: Dword,
        lp_environment: *mut core::ffi::c_void,
        lp_current_directory: *const u16,
        lp_startup_info: *mut StartupInfoW,
        lp_process_information: *mut ProcessInformation,
    ) -> Bool;
    fn AllocateAndInitializeSid(
        p_identifier_authority: *const SidIdentifierAuthority,
        n_sub_authority_count: u8,
        n_sub_authority0: Dword,
        n_sub_authority1: Dword,
        n_sub_authority2: Dword,
        n_sub_authority3: Dword,
        n_sub_authority4: Dword,
        n_sub_authority5: Dword,
        n_sub_authority6: Dword,
        n_sub_authority7: Dword,
        p_sid: *mut Handle,
    ) -> Bool;
    fn FreeSid(p_sid: Handle) -> Handle;
    fn GetNamedSecurityInfoW(
        p_object_name: *const u16,
        object_type: u32,
        security_info: Dword,
        ppsid_owner: *mut Handle,
        ppsid_group: *mut Handle,
        pp_dacl: *mut Handle,
        pp_sacl: *mut Handle,
        pp_security_descriptor: *mut Handle,
    ) -> Dword;
    fn SetNamedSecurityInfoW(
        p_object_name: *mut u16,
        object_type: u32,
        security_info: Dword,
        psid_owner: Handle,
        psid_group: Handle,
        p_dacl: Handle,
        p_sacl: Handle,
    ) -> Dword;
    fn GetSecurityInfo(
        handle: Handle,
        object_type: u32,
        security_info: Dword,
        ppsid_owner: *mut Handle,
        ppsid_group: *mut Handle,
        pp_dacl: *mut Handle,
        pp_sacl: *mut Handle,
        pp_security_descriptor: *mut Handle,
    ) -> Dword;
    fn SetSecurityInfo(
        handle: Handle,
        object_type: u32,
        security_info: Dword,
        psid_owner: Handle,
        psid_group: Handle,
        p_dacl: Handle,
        p_sacl: Handle,
    ) -> Dword;
    fn GetSecurityDescriptorLength(sd: Handle) -> Dword;
    fn GetSecurityDescriptorDacl(
        sd: *const u8,
        present: *mut i32,
        dacl: *mut Handle,
        defaulted: *mut i32,
    ) -> Bool;
    fn SetKernelObjectSecurity(
        handle: Handle,
        security_info: Dword,
        sd: *mut core::ffi::c_void,
    ) -> Bool;
    fn SetEntriesInAclW(
        c_count_of_explicit_entries: u32,
        p_list_of_explicit_entries: *mut ExplicitAccessW,
        old_acl: Handle,
        new_acl: *mut Handle,
    ) -> Dword;
    fn GetTokenInformation(
        token_handle: Handle,
        token_information_class: u32,
        token_information: *mut core::ffi::c_void,
        token_information_length: Dword,
        return_length: *mut Dword,
    ) -> Bool;
    fn SetTokenInformation(
        token_handle: Handle,
        token_information_class: u32,
        token_information: *mut core::ffi::c_void,
        token_information_length: Dword,
    ) -> Bool;
    fn InitializeSecurityDescriptor(sd: *mut u8, revision: u32) -> Bool;
    fn InitializeAcl(acl: *mut u8, length: Dword, revision: u32) -> Bool;
    fn AddAccessAllowedAce(acl: *mut u8, revision: u32, mask: Dword, sid: Handle) -> Bool;
    fn AddAccessDeniedAce(acl: *mut u8, revision: u32, mask: Dword, sid: Handle) -> Bool;
    fn GetAce(acl: Handle, index: Dword, ace: *mut Handle) -> Bool;
    fn DeleteAce(acl: Handle, index: Dword) -> Bool;
    fn EqualSid(a: Handle, b: Handle) -> Bool;
    fn GetAclInformation(acl: Handle, info: *mut core::ffi::c_void, len: Dword, class: u32)
    -> Bool;
    fn ConvertSidToStringSidW(sid: Handle, string_sid: *mut *mut u16) -> Bool;
    fn SetSecurityDescriptorDacl(
        sd: *mut u8,
        present: Bool,
        dacl: *mut u8,
        defaulted: Bool,
    ) -> Bool;
    fn LookupPrivilegeValueW(
        lp_system_name: *const u16,
        lp_name: *const u16,
        lp_luid: *mut Luid,
    ) -> Bool;
    fn AdjustTokenPrivileges(
        token: Handle,
        disable_all: Bool,
        new_state: *mut TokenPrivileges,
        buffer_length: Dword,
        previous: *mut core::ffi::c_void,
        return_length: *mut Dword,
    ) -> Bool;
    fn GetLengthSid(sid: Handle) -> Dword;
    fn CopySid(len: Dword, dest: *mut u8, src: Handle) -> Bool;
    fn IsValidSid(sid: Handle) -> Bool;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LocalFree(h_mem: Handle) -> Handle;
}

pub(super) struct CloseOnDrop(Handle);
// SAFETY: exclusive kernel HANDLE; drain threads take ownership.
unsafe impl Send for CloseOnDrop {}

impl CloseOnDrop {
    /// The raw handle. Call this inside the owning thread so the
    /// closure captures `CloseOnDrop`, which is `Send`, not `*mut c_void`.
    fn raw(&self) -> Handle {
        self.0
    }
}
impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `self.0` is a kernel handle we own.
            unsafe {
                CloseHandle(self.0);
            }
            self.0 = ptr::null_mut();
        }
    }
}

struct RestrictedSid(Handle);
impl RestrictedSid {
    fn new() -> Result<Self, KernelError> {
        let authority = SidIdentifierAuthority {
            value: SECURITY_NT_AUTHORITY,
        };
        let mut sid = ptr::null_mut();
        // SAFETY: `authority` lives for the call; `sid` is written by the API.
        let ok = unsafe {
            AllocateAndInitializeSid(
                &authority,
                1,
                SECURITY_RESTRICTED_CODE_RID,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                &mut sid,
            )
        };
        if ok == 0 || sid.is_null() {
            return Err(last_error("AllocateAndInitializeSid"));
        }
        Ok(Self(sid))
    }

    /// A SID no other test grants, so a parallel jail cannot keep this allow.
    #[cfg(test)]
    fn isolated(rid: u32) -> Result<Self, KernelError> {
        let authority = SidIdentifierAuthority {
            value: SECURITY_NT_AUTHORITY,
        };
        let mut sid = ptr::null_mut();
        let ok =
            unsafe { AllocateAndInitializeSid(&authority, 1, rid, 0, 0, 0, 0, 0, 0, 0, &mut sid) };
        if ok == 0 || sid.is_null() {
            return Err(last_error("AllocateAndInitializeSid"));
        }
        Ok(Self(sid))
    }
}
impl Drop for RestrictedSid {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` came from AllocateAndInitializeSid.
            unsafe {
                FreeSid(self.0);
            }
            self.0 = ptr::null_mut();
        }
    }
}

struct WorldSid(Handle);
impl WorldSid {
    fn new() -> Result<Self, KernelError> {
        let authority = SidIdentifierAuthority {
            value: SECURITY_WORLD_SID_AUTHORITY,
        };
        let mut sid = ptr::null_mut();
        // SAFETY: `authority` lives for the call; `sid` is written by the API.
        let ok = unsafe {
            AllocateAndInitializeSid(
                &authority,
                1,
                SECURITY_WORLD_RID,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                &mut sid,
            )
        };
        if ok == 0 || sid.is_null() {
            return Err(last_error("AllocateAndInitializeSid"));
        }
        Ok(Self(sid))
    }
}
impl Drop for WorldSid {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` came from AllocateAndInitializeSid.
            unsafe {
                FreeSid(self.0);
            }
            self.0 = ptr::null_mut();
        }
    }
}

struct LocalMem(Handle);
impl Drop for LocalMem {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` came from LocalAlloc / GetNamedSecurityInfo / SetEntriesInAcl.
            unsafe {
                LocalFree(self.0);
            }
            self.0 = ptr::null_mut();
        }
    }
}

struct ReparseCover {
    lock: Option<CloseOnDrop>,
    /// Original reparse buffer. The journal trailer is not included.
    body: Vec<u8>,
    journal: Option<PathBuf>,
    sink: Option<CloseOnDrop>,
    /// Private directory this reparse was aimed at. Present even when
    /// `sink` is none, so the last jail can remove a directory it did
    /// not open.
    sink_path: Option<PathBuf>,
}

struct AclRestore {
    path: Vec<u16>,
    object_type: u32,
    /// Owns the security descriptor so `dacl` stays valid until restore.
    _sd: LocalMem,
    dacl: Handle,
    restored: bool,
    /// Previous file attributes when this guard set the read-only bit
    /// so a parent delete-child grant cannot remove the file.
    restore_attributes: Option<u32>,
    /// Journal file for this edit. Deleted after a successful restore.
    journal: Option<PathBuf>,
    /// Rename lock and, for a directory reparse, the original reparse
    /// bytes. Absent on every other guard.
    cover: Option<ReparseCover>,
    /// Set when this guard's tree revoke lives outside `tree_revokes`.
    /// Live drop removes that id and walks with no clock.
    stamp_id: Option<u64>,
    /// SID this jail added. Restore deletes it from the live DACL.
    revoke_sid: Option<Vec<u8>>,
    /// `since` of the [`InheritedAllow`] row this sentinel pushed.
    /// `None` on every other guard. Matching `since` keeps the stamper's
    /// earlier row.
    hold_since: Option<std::time::SystemTime>,
}

thread_local! {
    /// Set only while `Drop` restores an `INHERIT_HOLD` sentinel.
    /// That guard is the only one that can pop its row, and `Drop`
    /// does not retry.
    static INHERIT_HOLD_DROPPING: Cell<bool> = const { Cell::new(false) };
}

struct InheritHoldDropFlag;

impl Drop for InheritHoldDropFlag {
    fn drop(&mut self) {
        INHERIT_HOLD_DROPPING.with(|flag| flag.set(false));
    }
}

fn arm_inherit_hold_drop() -> InheritHoldDropFlag {
    INHERIT_HOLD_DROPPING.with(|flag| flag.set(true));
    InheritHoldDropFlag
}

fn inherit_hold_dropping() -> bool {
    INHERIT_HOLD_DROPPING.with(|flag| flag.get())
}

impl AclRestore {
    fn restore(&mut self) -> Result<(), KernelError> {
        if self.restored {
            return Ok(());
        }
        // The rename lock shares read and write, not delete. Drop it
        // before restore opens the same path.
        if let Some(cover) = self.cover.as_mut() {
            cover.lock.take();
        }
        if self.object_type == REPARSE_COVER_ONLY {
            self.finish_reparse_cover()?;
            self.mark_restored();
            return Ok(());
        }
        if self.object_type == TEMP_GRANT {
            let key = String::from_utf16_lossy(
                self.path
                    .split(|unit| *unit == 0)
                    .next()
                    .unwrap_or(&self.path),
            );
            release_platform_temp(&key)?;
            self.mark_restored();
            return Ok(());
        }
        if self.object_type == READ_TREE_REVOKE {
            if let Some(id) = self.stamp_id {
                // Not `tree_revokes`: a path match would pop another row.
                revoke_stamp_id(id)?;
            } else {
                revoke_registered_tree(&self.path)?;
            }
            self.mark_restored();
            return Ok(());
        }
        if self.object_type == WRITE_TREE_REVOKE {
            revoke_registered_replace(&self.path)?;
            self.mark_restored();
            return Ok(());
        }
        if self.object_type == JAIL_TEMP_REMOVE {
            let units: Vec<u16> = self
                .path
                .iter()
                .copied()
                .take_while(|unit| *unit != 0)
                .collect();
            let path = PathBuf::from(OsString::from_wide(&units));
            // The private image can stay mapped for a moment after the
            // process handle closes. Retry that delete, then fail.
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            loop {
                match std::fs::remove_dir_all(&path) {
                    Ok(()) => break,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
                    Err(err)
                        if err.kind() == std::io::ErrorKind::PermissionDenied
                            && std::time::Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    Err(err) => {
                        return Err(KernelError::Restore(format!("{}: {err}", path.display())));
                    }
                }
            }
            self.mark_restored();
            return Ok(());
        }
        if self.object_type == INHERIT_HOLD {
            return self.pop_inherit_hold();
        }
        if let Some(sid) = self.revoke_sid.as_deref() {
            // Same SID in this process, or an old snapshot journal, still
            // needs this ACE. Drop only this record. A journal already
            // parked on the deferred list is not a live holder: forgetting
            // this file would leave doctor with only the directory record.
            if other_live_same_sid_holder(&self.path, self.journal.as_deref(), None, sid)
                && same_sid_holder_outside_deferred(&self.path, self.journal.as_deref(), sid)
            {
                let only_attr = self.restore_attributes.is_some()
                    && !other_live_attr_holder(&self.path, self.journal.as_deref());
                if only_attr {
                    self.keep_attr_only()?;
                    self.cover.take();
                    self.restored = true;
                    return Ok(());
                }
                self.cover.take();
                self.mark_restored();
                return Ok(());
            }
            // The directory ACE pops its own row. Parking it would keep that row.
            if self.object_type != FILE_NO_PROPAGATE && cover_row_contains(&self.path, sid) {
                self.park_cover();
                return Ok(());
            }
            // Delete this jail's SID from the live DACL. A snapshot of
            // the preimage would drop a SID another jail just added.
            if let Err(err) = revoke_sid_from_current_dacl(&self.path, self.object_type, sid) {
                if acl_target_already_gone(self.object_type, &err) {
                    self.mark_restored();
                    return Ok(());
                }
                return Err(err);
            }
            if let Some(attributes) = self.restore_attributes {
                set_file_attributes(&self.path, attributes)?;
                self.restore_attributes = None;
            }
            self.finish_reparse_cover()?;
            clear_kept_attr_journals(&self.path)?;
            self.mark_restored();
            return Ok(());
        }
        if other_live_journal_holder(&self.path, self.journal.as_deref(), None) {
            // Another process still needs the deny. Delete this record
            // only when it has no attribute trailer, or another live
            // record still has one. The only trailer stays on disk.
            let only_attr = self.restore_attributes.is_some()
                && !other_live_attr_holder(&self.path, self.journal.as_deref());
            if only_attr {
                // The live jail restores the descriptor. Keeping this
                // record's descriptor would write that ACE back later.
                self.keep_attr_only()?;
                self.cover.take();
                self.restored = true;
                return Ok(());
            }
            self.cover.take();
            self.mark_restored();
            return Ok(());
        }
        if let Err(err) = apply_saved_dacl(&self.path, self.object_type, self.dacl) {
            // The create-files directory was removed before restore.
            // Nothing remains to put back. A later DACL write that fails
            // still reports, so a live directory is not left open.
            if no_propagate_dacl(self.object_type) && missing_create_files_dir(&err) {
                self.mark_restored();
                return Ok(());
            }
            return Err(err);
        }
        if let Some(attributes) = self.restore_attributes {
            set_file_attributes(&self.path, attributes)?;
            self.restore_attributes = None;
        }
        self.finish_reparse_cover()?;
        clear_kept_attr_journals(&self.path)?;
        self.mark_restored();
        Ok(())
    }

    /// Put a directory reparse back, then delete its private sink.
    /// Another live journal keeps the retarget until that jail exits.
    fn finish_reparse_cover(&mut self) -> Result<(), KernelError> {
        let Some(cover) = self.cover.take() else {
            return Ok(());
        };
        if cover.body.is_empty() {
            return Ok(());
        }
        if other_live_reparse_body(&self.path, cover.journal.as_deref()) {
            if let Some(journal) = &cover.journal {
                acl_journal::forget(journal);
            }
            // This handle was opened with delete. Closing it without
            // the delete flag leaves the directory for the later jail.
            return Ok(());
        }
        let units: Vec<u16> = self
            .path
            .iter()
            .copied()
            .take_while(|unit| *unit != 0)
            .collect();
        let path = PathBuf::from(OsString::from_wide(&units));
        write_reparse_bytes(&path, &cover.body)?;
        if let Some(sink) = cover.sink {
            let _ = mark_delete_on_close(&sink);
            drop(sink);
        }
        if let Some(sink_path) = &cover.sink_path {
            remove_reparse_sink(sink_path)?;
        }
        if let Some(journal) = &cover.journal {
            acl_journal::forget(journal);
        }
        Ok(())
    }

    /// Replace this descriptor journal with an attribute-only record.
    /// The file on disk no longer carries the descriptor.
    fn keep_attr_only(&mut self) -> Result<(), KernelError> {
        let Some(attributes) = self.restore_attributes else {
            return Ok(());
        };
        let kept = acl_journal::write(
            std::process::id(),
            acl_journal::next_order(),
            &self.path,
            ATTR_ONLY,
            &[],
            Some(attributes),
        )?;
        if let Some(path) = self.journal.take() {
            acl_journal::forget(&path);
        }
        // `kept` stays for repair after this process exits. Drop must
        // not delete it.
        let _ = kept;
        Ok(())
    }

    fn mark_restored(&mut self) {
        self.restored = true;
        if let Some(path) = self.journal.take() {
            acl_journal::forget(&path);
        }
    }

    /// Keep the ACE and the journal file. `Drop` must not restore again
    /// and must not delete the journal before the SID delete.
    fn park_cover(&mut self) {
        if let Some(sid) = self.revoke_sid.clone() {
            deferred_covers()
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(DeferredCover {
                    path: self.path.clone(),
                    object_type: self.object_type,
                    revoke_sid: sid,
                    journal: self.journal.clone(),
                });
        }
        self.restored = true;
    }

    fn pop_inherit_hold(&mut self) -> Result<(), KernelError> {
        let Some(since) = self.hold_since else {
            self.restored = true;
            return Ok(());
        };
        let Some(sid) = self.revoke_sid.as_deref() else {
            self.restored = true;
            return Ok(());
        };
        let removed = {
            let mut allows = inherited_allows()
                .lock()
                .unwrap_or_else(|err| err.into_inner());
            let index = allows.iter().position(|item| {
                item.dir.as_slice() == self.path.as_slice()
                    && item.since == since
                    && sid_words_eq(&item.sid, sid)
            });
            index.map(|index| allows.remove(index))
        };
        let Some(item) = removed else {
            self.restored = true;
            return Ok(());
        };
        if let Err(err) = flush_deferred_covers(Some(&item.dir)) {
            if inherit_hold_dropping() {
                // Putting the row back would keep later SID-deletes.
                // The sentinel is about to be destroyed.
                self.restored = true;
                let _ = flush_deferred_covers(None);
                return Err(err);
            }
            inherited_allows()
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(item);
            return Err(err);
        }
        self.restored = true;
        Ok(())
    }
}
impl Drop for AclRestore {
    fn drop(&mut self) {
        if self.restored {
            return;
        }
        // TEMP_GRANT takes Local\workpen-temp-grant. Holding
        // Local\workpen-msys-grant across that wait deadlocks a
        // grant that already holds temp-grant and waits for msys.
        if self.object_type == TEMP_GRANT {
            if let Err(err) = self.restore() {
                eprintln!("workpen: {err}");
            }
            return;
        }
        // Another jail may be restoring the same shared directory.
        let _hold = lock_msys_grant();
        let _inherit_drop = (self.object_type == INHERIT_HOLD).then(arm_inherit_hold_drop);
        if let Err(err) = self.restore() {
            eprintln!("workpen: {err}");
        }
    }
}

/// `SetNamedSecurityInfoW` returns 122 (`ERROR_INSUFFICIENT_BUFFER`)
/// when the directory DACL is large, and when another process is
/// editing it. The same arguments then succeed. Profile directories
/// such as `.docker` do this on a shared CI image.
fn set_named_file_dacl(
    path: &mut [u16],
    object_type: u32,
    security_info: Dword,
    dacl: Handle,
) -> Dword {
    const ERROR_INSUFFICIENT_BUFFER: Dword = 122;
    let mut applied = 0;
    for _ in 0..5 {
        applied = unsafe {
            SetNamedSecurityInfoW(
                path.as_mut_ptr(),
                object_type,
                security_info,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            )
        };
        if applied != ERROR_INSUFFICIENT_BUFFER {
            return applied;
        }
        std::thread::yield_now();
    }
    applied
}

fn apply_saved_dacl(path: &[u16], object_type: u32, dacl: Handle) -> Result<(), KernelError> {
    let err = if object_type == WINDOW_STATION_RESTORE {
        let name = String::from_utf16_lossy(path.split(|unit| *unit == 0).next().unwrap_or(path));
        let wide = wide_os(OsStr::new(&name));
        let station = unsafe { OpenWindowStationW(wide.as_ptr(), 0, READ_CONTROL | WRITE_DAC) };
        if station.is_null() {
            return Err(last_error("OpenWindowStationW"));
        }
        let err = unsafe {
            SetSecurityInfo(
                station,
                SE_WINDOW_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            )
        };
        unsafe { CloseWindowStation(station) };
        err
    } else if object_type == NPFS_RESTORE {
        let Ok(file) = open_nt_file(r"\Device\NamedPipe", 0x0006_0000, FILE_DIRECTORY_FILE) else {
            return Err(KernelError::Apply(
                "restore could not reopen the named pipe device".into(),
            ));
        };
        let err = unsafe {
            SetSecurityInfo(
                file,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            )
        };
        unsafe { CloseHandle(file) };
        err
    } else if no_propagate_dacl(object_type) {
        let dir = open_create_files_dir(path).map_err(|err| {
            let shown =
                String::from_utf16_lossy(path.split(|unit| *unit == 0).next().unwrap_or(path));
            KernelError::Restore(format!("{shown}: {err}"))
        })?;
        set_kernel_dacl(dir.0, dacl)?;
        strip_inherited_allows(path)?;
        return Ok(());
    } else if object_type == FILE_REPARSE_NOFOLLOW {
        let units: Vec<u16> = path.iter().copied().take_while(|unit| *unit != 0).collect();
        let file_path = PathBuf::from(OsString::from_wide(&units));
        let file = open_reparse(&file_path, READ_CONTROL | WRITE_DAC)
            .map_err(|err| KernelError::Restore(format!("{}: {err}", file_path.display())))?;
        let err = unsafe {
            SetSecurityInfo(
                file.0,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            )
        };
        err
    } else if object_type == SE_KERNEL_OBJECT {
        let name = String::from_utf16_lossy(path.split(|unit| *unit == 0).next().unwrap_or(path));
        let Ok(dir) = open_object_directory(&name) else {
            return Err(KernelError::Apply(
                "restore could not reopen the object directory".into(),
            ));
        };
        let err = unsafe {
            SetSecurityInfo(
                dir,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            )
        };
        unsafe { CloseHandle(dir) };
        err
    } else {
        let mut path = path.to_vec();
        set_named_file_dacl(&mut path, object_type, DACL_SECURITY_INFORMATION, dacl)
    };
    if err != 0 {
        return Err(win32_error("restore DACL", err));
    }
    Ok(())
}

fn revoke_sid_from_current_dacl(
    path: &[u16],
    object_type: u32,
    sid_bytes: &[u8],
) -> Result<(), KernelError> {
    let _hold = lock_msys_grant()?;
    if sid_bytes.len() < 8 || sid_bytes.len() > 256 {
        return Err(KernelError::Restore("revoke SID is not usable".into()));
    }
    let mut words = vec![0u32; sid_bytes.len().div_ceil(4)];
    unsafe {
        ptr::copy_nonoverlapping(
            sid_bytes.as_ptr(),
            words.as_mut_ptr().cast(),
            sid_bytes.len(),
        );
    }
    let sid = words.as_mut_ptr().cast();
    if unsafe { IsValidSid(sid) } == 0 {
        return Err(KernelError::Restore("revoke SID is not usable".into()));
    }
    let (current_sd, current_dacl) = current_named_dacl(path, object_type)?;
    if current_dacl.is_null() {
        return Ok(());
    }
    let indexes = ace_indexes_for_sid(current_dacl, sid_bytes, false)?;
    for index in indexes.into_iter().rev() {
        let deleted = unsafe { DeleteAce(current_dacl, index) };
        if deleted == 0 {
            return Err(last_error("DeleteAce"));
        }
    }
    apply_saved_dacl(path, object_type, current_dacl)?;
    drop(current_sd);
    Ok(())
}

fn no_propagate_dacl(object_type: u32) -> bool {
    object_type == FILE_NO_PROPAGATE || object_type == FILE_CHILD_STAMP
}

fn current_named_dacl(path: &[u16], object_type: u32) -> Result<(LocalMem, Handle), KernelError> {
    const ERROR_INSUFFICIENT_BUFFER: Dword = 122;
    if no_propagate_dacl(object_type) {
        let dir = open_create_files_dir(path).map_err(|err| {
            let shown =
                String::from_utf16_lossy(path.split(|unit| *unit == 0).next().unwrap_or(path));
            KernelError::Restore(format!("{shown}: {err}"))
        })?;
        let mut dacl = ptr::null_mut();
        let mut sd = ptr::null_mut();
        let got = unsafe {
            GetSecurityInfo(
                dir.0,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut dacl,
                ptr::null_mut(),
                &mut sd,
            )
        };
        if got != 0 {
            return Err(win32_error("GetSecurityInfo revoke", got));
        }
        return Ok((LocalMem(sd), dacl));
    }
    if object_type == FILE_REPARSE_NOFOLLOW {
        let units: Vec<u16> = path.iter().copied().take_while(|unit| *unit != 0).collect();
        let file_path = PathBuf::from(OsString::from_wide(&units));
        let file = open_reparse(&file_path, READ_CONTROL | WRITE_DAC)
            .map_err(|err| KernelError::Restore(format!("{}: {err}", file_path.display())))?;
        let mut dacl = ptr::null_mut();
        let mut sd = ptr::null_mut();
        let got = unsafe {
            GetSecurityInfo(
                file.0,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut dacl,
                ptr::null_mut(),
                &mut sd,
            )
        };
        if got != 0 {
            return Err(win32_error("GetSecurityInfo revoke", got));
        }
        return Ok((LocalMem(sd), dacl));
    }
    if object_type == SE_KERNEL_OBJECT {
        let name = String::from_utf16_lossy(path.split(|unit| *unit == 0).next().unwrap_or(path));
        let dir = open_object_directory(&name).map_err(|_| {
            KernelError::Apply("revoke could not reopen the object directory".into())
        })?;
        let mut dacl = ptr::null_mut();
        let mut sd = ptr::null_mut();
        let got = unsafe {
            GetSecurityInfo(
                dir,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut dacl,
                ptr::null_mut(),
                &mut sd,
            )
        };
        unsafe { CloseHandle(dir) };
        if got != 0 {
            return Err(win32_error("GetSecurityInfo revoke", got));
        }
        return Ok((LocalMem(sd), dacl));
    }
    let wide = path.to_vec();
    let mut dacl = ptr::null_mut();
    let mut sd = ptr::null_mut();
    let mut got = 0;
    for _ in 0..5 {
        got = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                object_type,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut dacl,
                ptr::null_mut(),
                &mut sd,
            )
        };
        if got != ERROR_INSUFFICIENT_BUFFER {
            break;
        }
        if !sd.is_null() {
            unsafe { LocalFree(sd) };
            sd = ptr::null_mut();
        }
        std::thread::yield_now();
    }
    if got != 0 {
        if !sd.is_null() {
            unsafe { LocalFree(sd) };
        }
        return Err(win32_error("GetNamedSecurityInfoW revoke", got));
    }
    Ok((LocalMem(sd), dacl))
}

fn same_journal_path(left: &[u16], right: &[u16]) -> bool {
    let text = |path: &[u16]| {
        String::from_utf16_lossy(path.split(|unit| *unit == 0).next().unwrap_or(path))
    };
    text(left).eq_ignore_ascii_case(&text(right))
}

fn file_dacl_journal(record: &acl_journal::Record) -> bool {
    record.object_type == SE_FILE_OBJECT
        || no_propagate_dacl(record.object_type)
        || record.object_type == FILE_REPARSE_NOFOLLOW
        || record.object_type == NPFS_RESTORE
        || record.object_type == SE_KERNEL_OBJECT
}

fn other_live_journal_holder(path: &[u16], own: Option<&Path>, ignore_pid: Option<u32>) -> bool {
    acl_journal::read_records().into_iter().any(|record| {
        file_dacl_journal(&record)
            && same_journal_path(&record.path, path)
            && ignore_pid.is_none_or(|pid| record.pid != pid)
            && acl_journal::pid_is_running(record.pid)
            && own.is_none_or(|own| record.file != own)
    })
}

fn other_live_same_sid_holder(
    path: &[u16],
    own: Option<&Path>,
    ignore_pid: Option<u32>,
    sid: &[u8],
) -> bool {
    same_sid_holder_except(path, own, ignore_pid, sid, &[])
}

fn same_sid_holder_except(
    path: &[u16],
    own: Option<&Path>,
    ignore_pid: Option<u32>,
    sid: &[u8],
    ignore_files: &[PathBuf],
) -> bool {
    acl_journal::read_records().into_iter().any(|record| {
        file_dacl_journal(&record)
            && same_journal_path(&record.path, path)
            && ignore_pid.is_none_or(|pid| record.pid != pid)
            && acl_journal::pid_is_running(record.pid)
            && own.is_none_or(|own| record.file != own)
            && ignore_files
                .iter()
                .all(|skip| normalize_win_path(skip) != normalize_win_path(&record.file))
            && match record.sid.as_deref() {
                None => true,
                Some(other) => other == sid,
            }
    })
}

fn same_sid_holder_outside_deferred(path: &[u16], own: Option<&Path>, sid: &[u8]) -> bool {
    let ignore = deferred_journal_files();
    same_sid_holder_except(path, own, None, sid, &ignore)
}

fn other_live_attr_holder(path: &[u16], own: Option<&Path>) -> bool {
    acl_journal::read_records().into_iter().any(|record| {
        file_dacl_journal(&record)
            && same_journal_path(&record.path, path)
            && record.attributes.is_some()
            && acl_journal::pid_is_running(record.pid)
            && own.is_none_or(|own| record.file != own)
    })
}

fn apply_saved_attributes(path: &[u16], attributes: Option<u32>) -> Result<bool, KernelError> {
    let Some(attributes) = attributes else {
        return Ok(true);
    };
    if let Err(err) = set_file_attributes(path, attributes) {
        let text = err.to_string();
        if text.contains("(win32 2)") || text.contains("(win32 3)") {
            return Err(err);
        }
        return Ok(false);
    }
    Ok(true)
}

/// The last jail to leave clears a bit an earlier jail had kept.
fn clear_kept_attr_journals(path: &[u16]) -> Result<(), KernelError> {
    for record in acl_journal::read_records() {
        if record.object_type != ATTR_ONLY || !same_journal_path(&record.path, path) {
            continue;
        }
        if !apply_saved_attributes(&record.path, record.attributes)? {
            return Ok(());
        }
        acl_journal::forget(&record.file);
    }
    Ok(())
}

#[cfg(any(feature = "mxc", feature = "docker"))]
fn join_live_world_deny(path: &Path) -> Result<Option<AclRestore>, KernelError> {
    let wide = wide_path(path);
    let mut records: Vec<_> = acl_journal::read_records()
        .into_iter()
        .filter(|record| {
            file_dacl_journal(record)
                && same_journal_path(&record.path, &wide)
                && acl_journal::pid_is_running(record.pid)
        })
        .collect();
    records.sort_by_key(|record| record.order);
    let Some(record) = records.into_iter().next() else {
        return Ok(None);
    };
    let sd = sd_local(&record.sd)?;
    let dacl =
        dacl_from_bytes(unsafe { std::slice::from_raw_parts(sd.0.cast::<u8>(), record.sd.len()) })?;
    let journal = acl_journal::write(
        std::process::id(),
        acl_journal::next_order(),
        &wide,
        record.object_type,
        &record.sd,
        record.attributes,
    )?;
    Ok(Some(AclRestore {
        path: wide,
        object_type: record.object_type,
        _sd: sd,
        dacl,
        restored: false,
        restore_attributes: record.attributes,
        journal: Some(journal),
        cover: None,
        revoke_sid: None,
        stamp_id: None,
        hold_since: None,
    }))
}

fn sd_local(bytes: &[u8]) -> Result<LocalMem, KernelError> {
    unsafe extern "system" {
        fn LocalAlloc(flags: u32, bytes: usize) -> *mut core::ffi::c_void;
    }
    let mem = unsafe { LocalAlloc(0, bytes.len()) };
    if mem.is_null() {
        return Err(KernelError::Apply("security descriptor copy failed".into()));
    }
    unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), mem.cast(), bytes.len()) };
    Ok(LocalMem(mem))
}

fn dacl_from_mem(mem: &LocalMem) -> Result<Handle, KernelError> {
    let len = unsafe { GetSecurityDescriptorLength(mem.0) } as usize;
    if len == 0 || len > 1_048_576 {
        return Err(KernelError::Apply(
            "security descriptor length is not usable".into(),
        ));
    }
    let bytes = unsafe { std::slice::from_raw_parts(mem.0.cast::<u8>(), len) };
    dacl_from_bytes(bytes)
}

/// The earliest live journal for `path` saved the DACL from before any
/// overlapping deny. SID-delete restore uses the live DACL. This
/// snapshot is the fallback for a record that has no SID trailer.
fn earliest_live_saved_sd(path: &[u16]) -> Option<Vec<u8>> {
    let mut records: Vec<_> = acl_journal::read_records()
        .into_iter()
        .filter(|record| {
            file_dacl_journal(record)
                && same_journal_path(&record.path, path)
                && !record.sd.is_empty()
                && acl_journal::pid_is_running(record.pid)
        })
        .collect();
    records.sort_by_key(|record| record.order);
    records.into_iter().next().map(|record| record.sd)
}

fn journal_saved_dacl(
    path: &[u16],
    object_type: u32,
    sd: Handle,
    attributes: Option<u32>,
) -> Result<Option<PathBuf>, KernelError> {
    journal_saved_dacl_sid(path, object_type, sd, attributes, None)
}

fn journal_saved_dacl_sid(
    path: &[u16],
    object_type: u32,
    sd: Handle,
    attributes: Option<u32>,
    sid: Option<&[u8]>,
) -> Result<Option<PathBuf>, KernelError> {
    if sd.is_null() {
        return Ok(None);
    }
    let bytes = security_descriptor_bytes(sd)?;
    let record = acl_journal::write_sid(
        std::process::id(),
        acl_journal::next_order(),
        path,
        object_type,
        &bytes,
        attributes,
        sid,
    )?;
    Ok(Some(record))
}

fn security_descriptor_bytes(sd: Handle) -> Result<Vec<u8>, KernelError> {
    let len = unsafe { GetSecurityDescriptorLength(sd) } as usize;
    if len == 0 || len > 1_048_576 {
        return Err(KernelError::Apply(
            "security descriptor length is not usable".into(),
        ));
    }
    let mut bytes = vec![0u8; len];
    unsafe {
        ptr::copy_nonoverlapping(sd.cast::<u8>(), bytes.as_mut_ptr(), len);
    }
    Ok(bytes)
}

#[cfg(test)]
fn file_acl_bytes(path: &Path) -> Result<Vec<u8>, KernelError> {
    let sd = file_dacl_bytes(path)?;
    let dacl = dacl_from_bytes(&sd)?;
    if dacl.is_null() {
        return Ok(Vec::new());
    }
    let size = unsafe { dacl.cast::<u8>().add(2).cast::<u16>().read_unaligned() } as usize;
    if size > sd.len() {
        return Err(KernelError::Apply(
            "saved ACL is larger than its descriptor".into(),
        ));
    }
    let mut bytes = vec![0u8; size];
    unsafe {
        ptr::copy_nonoverlapping(dacl.cast::<u8>(), bytes.as_mut_ptr(), size);
    }
    Ok(bytes)
}

#[cfg(test)]
fn file_dacl_bytes(path: &Path) -> Result<Vec<u8>, KernelError> {
    let wide = crate::deny::directory_open_name(path).wide;
    let mut sd = ptr::null_mut();
    let got = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut sd,
        )
    };
    if got != 0 {
        return Err(win32_error("GetNamedSecurityInfoW", got));
    }
    let sd = LocalMem(sd);
    security_descriptor_bytes(sd.0)
}

fn dacl_from_bytes(sd: &[u8]) -> Result<Handle, KernelError> {
    let mut present = 0i32;
    let mut dacl = ptr::null_mut();
    let mut defaulted = 0i32;
    let ok =
        unsafe { GetSecurityDescriptorDacl(sd.as_ptr(), &mut present, &mut dacl, &mut defaulted) };
    if ok == 0 {
        return Err(last_error("GetSecurityDescriptorDacl"));
    }
    Ok(dacl)
}

/// A temp reparse that denies even `WRITE_DAC` cannot be opened by this
/// token. The journal would print the same error on every later start,
/// including `--help`. That record is dropped. A path outside the
/// platform temp directory stays so a later start can retry.
fn abandoned_temp_reparse(wide: &[u16], err: &KernelError) -> bool {
    if !err
        .to_string()
        .contains("open reparse point failed (win32 5)")
    {
        return false;
    }
    let units: Vec<u16> = wide.iter().copied().take_while(|unit| *unit != 0).collect();
    let path = PathBuf::from(OsString::from_wide(&units));
    path_is_under(&path, &platform_temp_dir())
}

fn apply_journal_record(
    record: &acl_journal::Record,
    force_same_pid: bool,
) -> Result<bool, KernelError> {
    let ignore_pid = force_same_pid.then_some(record.pid);
    if let Some(sid) = record.sid.as_deref() {
        if other_live_same_sid_holder(&record.path, Some(&record.file), ignore_pid, sid) {
            return Ok(true);
        }
        if let Err(err) = revoke_sid_from_current_dacl(&record.path, record.object_type, sid) {
            if record.object_type == FILE_REPARSE_NOFOLLOW
                && abandoned_temp_reparse(&record.path, &err)
            {
                return Ok(true);
            }
            if no_propagate_dacl(record.object_type) && missing_create_files_dir(&err) {
                return Ok(true);
            }
            return Err(err);
        }
        return apply_saved_attributes(&record.path, record.attributes);
    }
    if other_live_journal_holder(&record.path, Some(&record.file), ignore_pid) {
        // Keep the file. The live holder may have saved a later copy.
        return Ok(false);
    }
    if record.object_type == READ_TREE_REVOKE {
        revoke_journal_tree(&record.path, &record.sd)?;
        return Ok(true);
    }
    if record.object_type == WRITE_TREE_REVOKE {
        revoke_journal_replace(&record.path, &record.sd)?;
        return Ok(true);
    }
    if record.object_type == ATTR_ONLY {
        if other_live_journal_holder(&record.path, Some(&record.file), ignore_pid) {
            return Ok(false);
        }
        return apply_saved_attributes(&record.path, record.attributes);
    }
    if record.object_type == FILE_REPARSE_BODY {
        if other_live_reparse_body(&record.path, Some(&record.file)) {
            return Ok(false);
        }
        let units: Vec<u16> = record
            .path
            .iter()
            .copied()
            .take_while(|unit| *unit != 0)
            .collect();
        let path = PathBuf::from(OsString::from_wide(&units));
        let (body, sink) = split_reparse_journal(&record.sd);
        if let Err(err) = write_reparse_bytes(&path, &body) {
            if abandoned_temp_reparse(&record.path, &err) {
                if let Some(sink) = sink {
                    let _ = remove_reparse_sink(&sink);
                }
                return Ok(true);
            }
            return Err(err);
        }
        if let Some(sink) = sink {
            remove_reparse_sink(&sink)?;
        }
        return Ok(true);
    }
    let dacl = dacl_from_bytes(&record.sd)?;
    if let Err(err) = apply_saved_dacl(&record.path, record.object_type, dacl) {
        if record.object_type == FILE_REPARSE_NOFOLLOW && abandoned_temp_reparse(&record.path, &err)
        {
            return Ok(true);
        }
        return Err(err);
    }
    apply_saved_attributes(&record.path, record.attributes)
}

pub(super) fn repair_abandoned_acl_journals() -> Result<(), KernelError> {
    // Nextest runs the journal tests in other processes. Repair
    // replays every dead pid. A repair between the two writes
    // applies the earlier descriptor and deletes it, and the
    // later descriptor is what remains.
    #[cfg(test)]
    let _lock = hold_acl_journal_test_lock()?;
    acl_journal::replay(false, |record| apply_journal_record(record, false))?;
    repair_platform_temp_grants()
}

#[cfg(test)]
pub(super) struct AclJournalTestLock {
    mutex: Handle,
}

#[cfg(test)]
pub(super) fn hold_acl_journal_test_lock() -> Result<AclJournalTestLock, KernelError> {
    let name = wide_os(OsStr::new(r"Local\workpen-acl-journal-test"));
    let mutex = unsafe { CreateMutexW(ptr::null_mut(), 0, name.as_ptr()) };
    if mutex.is_null() {
        return Err(last_error("CreateMutexW acl journal test"));
    }
    let wait = unsafe { WaitForSingleObject(mutex, u32::MAX) };
    if wait != 0 && wait != 0x80 {
        unsafe { CloseHandle(mutex) };
        return Err(KernelError::Apply(format!(
            "acl journal test lock failed ({wait})"
        )));
    }
    Ok(AclJournalTestLock { mutex })
}

#[cfg(test)]
impl Drop for AclJournalTestLock {
    fn drop(&mut self) {
        unsafe {
            ReleaseMutex(self.mutex);
            CloseHandle(self.mutex);
        }
    }
}

pub(super) fn acl_journal_directory() -> Result<PathBuf, KernelError> {
    acl_journal::directory()
}

fn ensure_acl_journal_dir() -> Result<PathBuf, KernelError> {
    install_acl_ctrl_handler();
    let dir = acl_journal::directory()?;
    std::fs::create_dir_all(&dir)
        .map_err(|err| KernelError::Apply(format!("acl journal {}: {err}", dir.display())))?;
    lock_journal_dir(&dir)?;
    Ok(dir)
}

fn lock_journal_dir(dir: &Path) -> Result<(), KernelError> {
    static LOCKED: AtomicBool = AtomicBool::new(false);
    if LOCKED.load(Ordering::Relaxed) {
        return Ok(());
    }
    let user = current_user_sid()?;
    let mut entry = ExplicitAccessW {
        grf_access_permissions: GENERIC_ALL,
        grf_access_mode: GRANT_ACCESS,
        grf_inheritance: NO_INHERITANCE,
        trustee: TrusteeW {
            p_multiple_trustee: ptr::null_mut(),
            multiple_trustee_operation: NO_MULTIPLE_TRUSTEE,
            trustee_form: TRUSTEE_IS_SID,
            trustee_type: TRUSTEE_IS_WELL_KNOWN_GROUP,
            ptstr_name: user.as_ptr().cast_mut().cast(),
        },
    };
    let mut new_acl = ptr::null_mut();
    let set = unsafe { SetEntriesInAclW(1, &mut entry, ptr::null_mut(), &mut new_acl) };
    if set != 0 {
        return Err(win32_error("SetEntriesInAclW journal", set));
    }
    let new_acl = LocalMem(new_acl);
    let mut wide = wide_path(dir);
    let applied = set_named_file_dacl(
        &mut wide,
        SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        new_acl.0,
    );
    if applied != 0 {
        return Err(win32_error("SetNamedSecurityInfoW journal", applied));
    }
    LOCKED.store(true, Ordering::Relaxed);
    Ok(())
}

fn install_acl_ctrl_handler() {
    static INSTALLED: OnceLock<()> = OnceLock::new();
    INSTALLED.get_or_init(|| unsafe {
        SetConsoleCtrlHandler(Some(acl_ctrl_handler), 1);
    });
}

unsafe extern "system" fn acl_ctrl_handler(kind: u32) -> i32 {
    const CTRL_CLOSE_EVENT: u32 = 2;
    const CTRL_LOGOFF_EVENT: u32 = 5;
    const CTRL_SHUTDOWN_EVENT: u32 = 6;
    if kind == CTRL_CLOSE_EVENT || kind == CTRL_LOGOFF_EVENT || kind == CTRL_SHUTDOWN_EVENT {
        let _ = release_temp_holds_for_pid_key(std::process::id(), None);
        let _ = acl_journal::replay(true, |record| apply_journal_record(record, true));
    }
    0
}

// Unwind in reverse. Two ACEs on one path still restore last-in first-out.
// Each file DACL update holds Local\workpen-msys-grant. Restore deletes
// this jail's SID from the live DACL. The mutex is not held while the
// child runs. Drop only eprintln-swallows leftovers.
// TEMP_GRANT takes Local\workpen-temp-grant. Never wait on that mutex
// while msys-grant is held: grant_platform_temp holds temp-grant, then
// waits on msys-grant.
fn restore_guards(guards: &mut [AclRestore]) -> Result<(), KernelError> {
    let mut first = None;
    if let Err(err) = restore_temp_grant_guards(guards) {
        first = Some(err);
    }
    let _hold = lock_msys_grant()?;
    for guard in guards.iter_mut().rev() {
        if guard.object_type == TEMP_GRANT {
            continue;
        }
        if let Err(err) = guard.restore()
            && first.is_none()
        {
            first = Some(err);
        }
    }
    // A pop earlier in this vec can run before a later import parks.
    if let Err(err) = flush_deferred_covers(None)
        && first.is_none()
    {
        first = Some(err);
    }
    match first {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

fn restore_temp_grant_guards(guards: &mut [AclRestore]) -> Result<(), KernelError> {
    let mut first = None;
    for guard in guards.iter_mut().rev() {
        if guard.object_type != TEMP_GRANT {
            continue;
        }
        if let Err(err) = guard.restore()
            && first.is_none()
        {
            first = Some(err);
        }
    }
    match first {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

pub(super) unsafe fn free_sid(sid: Handle) {
    // SAFETY: caller owns a SID from AllocateAndInitializeSid or userenv.
    unsafe {
        FreeSid(sid);
    }
}

#[repr(C)]
struct ByHandleFileInformation {
    file_attributes: u32,
    creation_low: u32,
    creation_high: u32,
    access_low: u32,
    access_high: u32,
    write_low: u32,
    write_high: u32,
    volume_serial: u32,
    size_high: u32,
    size_low: u32,
    number_of_links: u32,
    file_index_high: u32,
    file_index_low: u32,
}

pub(super) fn create_owner_file(path: &Path) -> Result<Option<super::CreatedGrant>, KernelError> {
    use std::os::windows::io::FromRawHandle;
    let wide = wide_path(path);
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_WRITE | WRITE_DAC | READ_CONTROL,
            FILE_SHARE_ALL,
            ptr::null_mut(),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        let err = unsafe { GetLastError() };
        if err == 80 || err == 183 {
            return Ok(None);
        }
        return Err(KernelError::Root(format!(
            "{}: win32 {err}",
            path.display()
        )));
    }
    // SAFETY: `CreateFileW` returned an owned handle. `File` closes it.
    let file = unsafe { std::fs::File::from_raw_handle(handle) };
    if let Err(err) = protect_new_file(&file) {
        let id = grant_file_id(&file).ok();
        drop(file);
        if id.is_some() && path_grant_file_id(path).ok().flatten() == id {
            let _ = std::fs::remove_file(path);
        }
        return Err(err);
    }
    let id = grant_file_id(&file)?;
    drop(file);
    if path_grant_file_id(path)? != Some(id) {
        return Err(super::file_grant(path, super::FileGrantReason::NotRegular));
    }
    Ok(Some(super::CreatedGrant {
        path: path.to_path_buf(),
        id,
    }))
}

pub(super) fn path_grant_file_id(path: &Path) -> Result<Option<super::FileId>, KernelError> {
    use std::os::windows::io::FromRawHandle;
    let wide = wide_path(path);
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_ALL,
            ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        let err = unsafe { GetLastError() };
        if err == 2 || err == 3 {
            return Ok(None);
        }
        return Err(KernelError::Root(format!(
            "{}: win32 {err}",
            path.display()
        )));
    }
    let file = unsafe { std::fs::File::from_raw_handle(handle) };
    grant_file_id(&file).map(Some)
}

/// File id for a dest-deny path. A later hard link is denied too, so the
/// open can fail. The parent directory listing still has the file index.
#[cfg(any(feature = "mxc", feature = "docker"))]
fn lookup_file_id(path: &Path) -> Option<super::FileId> {
    if let Ok(Some(id)) = dest_file_id(path) {
        return Some(id);
    }
    file_id_from_parent(path).ok().flatten()
}

#[cfg(any(feature = "mxc", feature = "docker"))]
fn file_id_from_parent(path: &Path) -> Result<Option<super::FileId>, KernelError> {
    file_id_from_parent_sized(path, 65_536)
}

#[cfg(any(feature = "mxc", feature = "docker"))]
fn file_id_from_parent_sized(
    path: &Path,
    start: usize,
) -> Result<Option<super::FileId>, KernelError> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    let Some(parent) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) else {
        return Ok(None);
    };
    let Some(leaf) = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
    else {
        return Ok(None);
    };
    let wide = wide_path(parent);
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            1,
            FILE_SHARE_ALL,
            ptr::null_mut(),
            OPEN_EXISTING,
            0x0200_0000,
            ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Ok(None);
    }
    let dir = unsafe { std::fs::File::from_raw_handle(handle) };
    let volume = grant_file_id(&dir)?.volume;
    // Class 11 restarts. Class 10 continues. A full buffer is not the
    // end of the directory.
    let mut class = 11i32;
    let mut size = start.max(128);
    for _ in 0..10_000 {
        let mut buf = vec![0u8; size];
        let ok = unsafe {
            GetFileInformationByHandleEx(
                dir.as_raw_handle(),
                class,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == 18 || err == 2 {
                return Ok(None);
            }
            if err == 234 && size < 8 * 1024 * 1024 {
                size *= 2;
                continue;
            }
            return Ok(None);
        }
        if let Some(id) = file_id_in_dir_buffer(&buf, &leaf, volume) {
            return Ok(Some(id));
        }
        class = 10;
        size = start.max(128);
    }
    Ok(None)
}

#[cfg(any(feature = "mxc", feature = "docker"))]
fn file_id_in_dir_buffer(buf: &[u8], leaf: &str, volume: u32) -> Option<super::FileId> {
    let mut offset = 0usize;
    while offset + 104 <= buf.len() {
        let next = u32::from_le_bytes(buf[offset..offset + 4].try_into().unwrap()) as usize;
        let name_len =
            u32::from_le_bytes(buf[offset + 60..offset + 64].try_into().unwrap()) as usize;
        let name_at = offset + 104;
        if name_len % 2 == 0 && name_at + name_len <= buf.len() {
            let units: Vec<u16> = buf[name_at..name_at + name_len]
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect();
            if String::from_utf16_lossy(&units).eq_ignore_ascii_case(&leaf) {
                let id =
                    i64::from_le_bytes(buf[offset + 96..offset + 104].try_into().unwrap()) as u64;
                return Some(super::FileId {
                    volume,
                    index_high: (id >> 32) as u32,
                    index_low: id as u32,
                });
            }
        }
        if next == 0 {
            break;
        }
        offset += next;
    }
    None
}

#[cfg(any(feature = "mxc", feature = "docker"))]
fn dest_file_id(path: &Path) -> Result<Option<super::FileId>, KernelError> {
    if let Some(id) = file_id_with_access(path, 0)? {
        return Ok(Some(id));
    }
    file_id_with_access(path, FILE_READ_ATTRIBUTES)
}

#[cfg(any(feature = "mxc", feature = "docker"))]
fn file_id_with_access(path: &Path, access: Dword) -> Result<Option<super::FileId>, KernelError> {
    use std::os::windows::io::FromRawHandle;
    let wide = wide_path(path);
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            FILE_SHARE_ALL,
            ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        let err = unsafe { GetLastError() };
        if err == 2 || err == 3 || err == 5 {
            return Ok(None);
        }
        return Err(KernelError::Root(format!(
            "{}: win32 {err}",
            path.display()
        )));
    }
    let file = unsafe { std::fs::File::from_raw_handle(handle) };
    grant_file_id(&file).map(Some)
}

fn grant_file_id(file: &std::fs::File) -> Result<super::FileId, KernelError> {
    use std::os::windows::io::AsRawHandle;
    let mut info = ByHandleFileInformation {
        file_attributes: 0,
        creation_low: 0,
        creation_high: 0,
        access_low: 0,
        access_high: 0,
        write_low: 0,
        write_high: 0,
        volume_serial: 0,
        size_high: 0,
        size_low: 0,
        number_of_links: 0,
        file_index_high: 0,
        file_index_low: 0,
    };
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
    if ok == 0 {
        return Err(last_error("GetFileInformationByHandle"));
    }
    Ok(super::FileId {
        volume: info.volume_serial,
        index_high: info.file_index_high,
        index_low: info.file_index_low,
    })
}

fn protect_new_file(file: &std::fs::File) -> Result<(), KernelError> {
    use std::os::windows::io::AsRawHandle;
    let user = current_user_sid()?;
    let mut acl_words = vec![0u32; 64];
    let acl = acl_words.as_mut_ptr().cast::<u8>();
    let ready = unsafe {
        InitializeAcl(acl, acl_words.len() as Dword * 4, 2) != 0
            && AddAccessAllowedAce(
                acl,
                2,
                GENERIC_ALL | FILE_ALL_ACCESS,
                user.as_ptr().cast_mut().cast(),
            ) != 0
    };
    if !ready {
        return Err(last_error("owner file DACL"));
    }
    let set = unsafe {
        SetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            acl.cast(),
            ptr::null_mut(),
        )
    };
    if set != 0 {
        return Err(win32_error("SetSecurityInfo owner file", set));
    }
    Ok(())
}

fn grant_create_dirs(
    policy: &super::KernelPolicy,
    sid: Handle,
    guards: &mut Vec<AclRestore>,
) -> Result<(), KernelError> {
    for grant in policy.create_files() {
        guards.push(set_create_dir_aces(&grant.directory, sid, CREATE_IN_DIR)?);
    }
    Ok(())
}

/// Create rights on `dir`, and read-write on files created later.
///
/// `SetNamedSecurityInfo` propagates an inheritable ACE into files that
/// already exist, which would open `notes.txt` and walk `sessions`.
/// `SetKernelObjectSecurity` changes this directory only. A file created
/// afterwards still inherits the ACE.
fn set_create_dir_aces(
    dir: &Path,
    sid: Handle,
    dir_rights: Dword,
) -> Result<AclRestore, KernelError> {
    let _hold = lock_msys_grant()?;
    let wide = wide_path(dir);
    let file = open_create_files_dir(&wide)?;
    let mut owner = ptr::null_mut();
    let mut group = ptr::null_mut();
    let mut dacl = ptr::null_mut();
    let mut sacl = ptr::null_mut();
    let mut sd = ptr::null_mut();
    let got = unsafe {
        GetSecurityInfo(
            file.0,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            &mut owner,
            &mut group,
            &mut dacl,
            &mut sacl,
            &mut sd,
        )
    };
    if got != 0 {
        return Err(win32_error("GetSecurityInfo create-files", got));
    }
    let sd = LocalMem(sd);
    let trustee = TrusteeW {
        p_multiple_trustee: ptr::null_mut(),
        multiple_trustee_operation: NO_MULTIPLE_TRUSTEE,
        trustee_form: TRUSTEE_IS_SID,
        trustee_type: TRUSTEE_IS_WELL_KNOWN_GROUP,
        ptstr_name: sid,
    };
    let mut entries = [
        ExplicitAccessW {
            grf_access_permissions: dir_rights,
            grf_access_mode: GRANT_ACCESS,
            grf_inheritance: NO_INHERITANCE,
            trustee,
        },
        ExplicitAccessW {
            grf_access_permissions: NEW_FILE_RIGHTS,
            grf_access_mode: GRANT_ACCESS,
            grf_inheritance: OBJECT_INHERIT_ACE | INHERIT_ONLY_ACE,
            trustee,
        },
    ];
    let mut new_acl = ptr::null_mut();
    let set = unsafe { SetEntriesInAclW(2, entries.as_mut_ptr(), dacl, &mut new_acl) };
    if set != 0 {
        return Err(win32_error("SetEntriesInAclW create-files", set));
    }
    let new_acl = LocalMem(new_acl);
    let revoke_sid = Some(sid_bytes(sid)?);
    let journal =
        journal_saved_dacl_sid(&wide, FILE_NO_PROPAGATE, sd.0, None, revoke_sid.as_deref())?;
    if let Err(err) = set_kernel_dacl(file.0, new_acl.0) {
        if let Some(path) = &journal {
            acl_journal::forget(path);
        }
        return Err(err);
    }
    Ok(AclRestore {
        path: wide,
        object_type: FILE_NO_PROPAGATE,
        _sd: sd,
        dacl,
        restored: false,
        restore_attributes: None,
        journal,
        cover: None,
        revoke_sid,
        stamp_id: None,
        hold_since: None,
    })
}

/// Read allow on `dir`, on files and subdirectories already in it, and
/// on objects created in it later.
///
/// `SetNamedSecurityInfo` copies an inheritable ACE onto every child.
/// That walk blocks the caller on a toolchain tree, so this does not
/// call it. `SetKernelObjectSecurity` changes one object. The finite
/// walk stamps objects that already exist and skips System32 and
/// Program Files. A file created afterwards still inherits the ACE.
/// A walk that stops early, or a directory that cannot be listed, is
/// an error: files that were not stamped do not inherit the allow.
/// Restore drops the ACEs this call added. The profile SID is stable,
/// so a leftover allow would outlive the grant.
fn set_directory_read_aces(
    dir: &Path,
    sid: Handle,
    skip: &[PathBuf],
    guards: &mut Vec<AclRestore>,
) -> Result<(), KernelError> {
    if is_system_path(dir) || is_system_root_grant(dir) {
        return Ok(());
    }
    if inherited_allow_covers(dir) {
        guards.push(push_inherit_hold(dir, sid)?);
        return Ok(());
    }
    let start = guards.len();
    // The directory DACL is journaled. Files already inside share one
    // revoke record so a killed process does not leave those allows.
    guards.push(set_kernel_read_entries(dir, sid, true, true)?.expect("journaled read"));
    if let Err(err) = (|| -> Result<(), KernelError> {
        guards.push(tree_revoke_guard(dir, sid, skip)?);
        let mut budget = None;
        grant_existing_read_children(dir, dir, sid, guards, &mut budget, 0, true, skip, None)?;
        Ok(())
    })() {
        // Timeout keeps the partial stamps so the caller can SID-delete
        // them without listing the rest of the tree.
        if !matches!(err, KernelError::Timeout) {
            let mut partial = guards.split_off(start);
            let _ = restore_guards(&mut partial);
        }
        return Err(err);
    }
    Ok(())
}

/// Fail before a child starts when this directory's existing files
/// cannot all be stamped. System32 and Program Files are not walked.
pub(super) fn ensure_read_root_stampable(dir: &Path) -> Result<(), KernelError> {
    if !dir.is_dir() || is_system_path(dir) || is_system_root_grant(dir) {
        return Ok(());
    }
    let mut guards = Vec::new();
    let mut budget = None;
    // Empty skip: this preflight still lists every child, including one
    // the host also passed to `with_read_root_unwalked`.
    grant_existing_read_children(
        dir,
        dir,
        ptr::null_mut(),
        &mut guards,
        &mut budget,
        0,
        true,
        &[],
        None,
    )
}

#[cfg(test)]
thread_local! {
    static READ_GRANT_DIR_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn read_grant_dir(dir: &Path) -> std::io::Result<std::fs::ReadDir> {
    #[cfg(test)]
    READ_GRANT_DIR_READS.with(|slot| slot.set(slot.get().saturating_add(1)));
    std::fs::read_dir(dir)
}

fn read_stamp_revoke_dir(dir: &Path) -> Result<Option<std::fs::ReadDir>, KernelError> {
    let opened = crate::deny::directory_open_name(dir);
    if !opened.capable {
        return Err(KernelError::Apply(format!(
            "stamp revoke path is not capable: {}",
            dir.display()
        )));
    }
    let named = units_to_path(&opened.wide);
    match read_grant_dir(&named) {
        Ok(entries) => Ok(Some(entries)),
        // The temp directory is already gone. Its allows went with it.
        Err(err) if io_missing(&err) => Ok(None),
        Err(err) => Err(revoke_incomplete(dir, &format!("cannot list ({err})"))),
    }
}

#[cfg(test)]
pub(super) fn reset_read_grant_dir_reads() {
    READ_GRANT_DIR_READS.with(|slot| slot.set(0));
    set_grant_timeout_after_stamps(None);
}

#[cfg(test)]
pub(super) fn read_grant_dir_reads() -> usize {
    READ_GRANT_DIR_READS.with(|slot| slot.get())
}

fn read_root_incomplete(root: &Path, at: &Path, why: &str) -> KernelError {
    KernelError::Apply(format!(
        "read root cannot stamp every existing file in {}: {why} at {}",
        root.display(),
        at.display()
    ))
}

fn revoke_incomplete(dir: &Path, why: &str) -> KernelError {
    KernelError::Apply(format!(
        "read grant revoke did not finish in {}: {why}",
        dir.display()
    ))
}

/// `Ok(true)` when this level has nothing left to stamp.
fn read_grant_level_done(
    root: &Path,
    dir: &Path,
    budget: Option<usize>,
    depth: usize,
    strict: bool,
) -> Result<bool, KernelError> {
    if is_system_path(dir) || is_system_root_grant(dir) {
        return Ok(true);
    }
    // `Some(0)` is the capped stop. `None` is an uncapped walk.
    // A strict walk must not use `Some(0)` to mean "skip": that fails
    // the first directory.
    let capped = budget == Some(0);
    if depth < READ_GRANT_DEPTH_LIMIT && !capped {
        return Ok(false);
    }
    if !strict {
        return Ok(true);
    }
    let why = if depth >= READ_GRANT_DEPTH_LIMIT {
        "depth limit"
    } else {
        "walk limit"
    };
    let mut entries = match read_grant_dir(dir) {
        Ok(entries) => entries,
        Err(err) => {
            return Err(read_root_incomplete(
                root,
                dir,
                &format!("cannot list ({err})"),
            ));
        }
    };
    match entries.next() {
        None => Ok(true),
        Some(Ok(_)) => Err(read_root_incomplete(root, dir, why)),
        Some(Err(err)) => Err(read_root_incomplete(
            root,
            dir,
            &format!("cannot list ({err})"),
        )),
    }
}

thread_local! {
    static WRAP_DEADLINE: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
}

struct WrapDeadlineGuard;

impl Drop for WrapDeadlineGuard {
    fn drop(&mut self) {
        WRAP_DEADLINE.with(|cell| cell.set(None));
    }
}

fn arm_wrap_deadline(deadline: Option<Instant>) -> WrapDeadlineGuard {
    WRAP_DEADLINE.with(|cell| cell.set(deadline));
    WrapDeadlineGuard
}

#[cfg(test)]
thread_local! {
    static GRANT_CHILD_STAMPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static GRANT_TIMEOUT_AFTER_STAMPS: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn set_grant_timeout_after_stamps(after: Option<usize>) {
    GRANT_CHILD_STAMPS.with(|cell| cell.set(0));
    GRANT_TIMEOUT_AFTER_STAMPS.with(|cell| cell.set(after));
}

#[cfg(test)]
fn grant_child_stamps() -> usize {
    GRANT_CHILD_STAMPS.with(|cell| cell.get())
}

fn grant_deadline_hit(deadline: Option<Instant>) -> bool {
    #[cfg(test)]
    if GRANT_TIMEOUT_AFTER_STAMPS
        .with(|cell| cell.get())
        .is_some_and(|after| GRANT_CHILD_STAMPS.with(|cell| cell.get()) >= after)
    {
        return true;
    }
    let wrap = WRAP_DEADLINE.with(|cell| cell.get());
    deadline.or(wrap).is_some_and(|end| Instant::now() >= end)
}

fn remaining_after(
    started: Instant,
    timeout: Option<Duration>,
) -> Result<Option<Duration>, KernelError> {
    let Some(limit) = timeout else {
        return Ok(None);
    };
    if started.elapsed() >= limit {
        return Err(KernelError::Timeout);
    }
    Ok(Some(limit.saturating_sub(started.elapsed())))
}

fn forget_registered_tree(dir_wide: &[u16]) {
    let mut rows = tree_revokes().lock().unwrap_or_else(|err| err.into_inner());
    if let Some(index) = rows.iter().position(|item| item.dir.as_slice() == dir_wide) {
        rows.remove(index);
    }
}

/// Timeout restore still drops dest-deny, write-deny, TEMP_GRANT, and
/// journaled FILE_NO_PROPAGATE (traverse, create-files, directory stamps).
/// A no-stamp read tree is not listed. `restored` stops `restore` and
/// `Drop` from walking it. The journal file stays until the child
/// restores succeed, so a failed delete can still be replayed.
fn skip_timeout_tree_revokes(guards: &mut [AclRestore]) {
    for guard in guards {
        if guard.restored {
            continue;
        }
        if guard.object_type == READ_TREE_REVOKE && guard.stamp_id.is_none() {
            forget_registered_tree(&guard.path);
            guard.restored = true;
        }
    }
}

fn restore_timeout_guards(guards: &mut [AclRestore]) -> Result<(), KernelError> {
    skip_timeout_tree_revokes(guards);
    let result = restore_guards(guards);
    if result.is_ok() {
        for guard in guards.iter_mut() {
            if guard.object_type == READ_TREE_REVOKE
                && guard.stamp_id.is_none()
                && let Some(path) = guard.journal.take()
            {
                acl_journal::forget(&path);
            }
        }
    }
    result
}

#[cfg(test)]
fn forget_timeout_test_journals(guards: &mut [AclRestore]) {
    for guard in guards {
        if let Some(path) = guard.journal.take() {
            acl_journal::forget(&path);
        }
    }
}

fn restore_prepared(mut prepared: Prepared, err: KernelError) -> KernelError {
    let restore = if matches!(err, KernelError::Timeout) {
        restore_timeout_guards(&mut prepared.acl_guards)
    } else {
        restore_guards(&mut prepared.acl_guards)
    };
    match combine_spawn_restore(Err(err), restore) {
        Err(combined) => combined,
        Ok(_) => unreachable!("combine_spawn_restore keeps spawn errors"),
    }
}

#[allow(clippy::too_many_arguments)]
fn grant_existing_read_children(
    root: &Path,
    dir: &Path,
    sid: Handle,
    guards: &mut Vec<AclRestore>,
    budget: &mut Option<usize>,
    depth: usize,
    fail_closed: bool,
    skip: &[PathBuf],
    deadline: Option<Instant>,
) -> Result<(), KernelError> {
    if grant_deadline_hit(deadline) {
        return Err(KernelError::Timeout);
    }
    if read_grant_level_done(root, dir, *budget, depth, fail_closed)? {
        return Ok(());
    }
    let entries = match read_grant_dir(dir) {
        Ok(entries) => entries,
        Err(err) if fail_closed => {
            return Err(read_root_incomplete(
                root,
                dir,
                &format!("cannot list ({err})"),
            ));
        }
        Err(_) => return Ok(()),
    };
    for entry in entries {
        if grant_deadline_hit(deadline) {
            return Err(KernelError::Timeout);
        }
        if *budget == Some(0) {
            if fail_closed {
                return Err(read_root_incomplete(root, dir, "walk limit"));
            }
            break;
        }
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) if fail_closed => {
                return Err(read_root_incomplete(
                    root,
                    dir,
                    &format!("cannot list ({err})"),
                ));
            }
            Err(_) => continue,
        };
        let path = entry.path();
        if let Some(left) = budget.as_mut() {
            *left -= 1;
        }
        if skip_reparse(&path, root, false)?
            || is_system_path(&path)
            || is_system_root_grant(&path)
            || read_grant_skipped(&path, skip)
        {
            continue;
        }
        let kind = match entry.file_type() {
            Ok(kind) => kind,
            Err(_) => continue,
        };
        if kind.is_symlink() {
            continue;
        }
        let inherit_new = kind.is_dir();
        if !inherit_new && !kind.is_file() {
            continue;
        }
        if !sid.is_null() {
            match set_kernel_read_entries(&path, sid, inherit_new, false) {
                Ok(Some(guard)) => {
                    guards.push(guard);
                    #[cfg(test)]
                    GRANT_CHILD_STAMPS.with(|cell| cell.set(cell.get() + 1));
                }
                Ok(None) => {}
                Err(err) if !fail_closed || acl_is_access_denied(&err) => {}
                Err(err) => return Err(err),
            }
        }
        if inherit_new {
            grant_existing_read_children(
                root,
                &path,
                sid,
                guards,
                budget,
                depth + 1,
                fail_closed,
                skip,
                deadline,
            )?;
        }
    }
    Ok(())
}

fn path_is_reparse(path: &Path) -> std::io::Result<bool> {
    let meta = std::fs::symlink_metadata(path)?;
    Ok(meta.file_type().is_symlink() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

/// A reparse is skipped. A name that disappeared has no ACE to revoke.
/// Any other stat failure stops the revoke.
fn skip_revoke_reparse(path: &Path) -> Result<bool, KernelError> {
    match path_is_reparse(path) {
        Ok(reparse) => Ok(reparse),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(err) => Err(revoke_incomplete(path, &format!("cannot stat ({err})"))),
    }
}

fn skip_reparse(path: &Path, root: &Path, fail_closed: bool) -> Result<bool, KernelError> {
    match path_is_reparse(path) {
        Ok(reparse) => Ok(reparse),
        Err(err) if fail_closed => Err(read_root_incomplete(
            root,
            path,
            &format!("cannot stat ({err})"),
        )),
        Err(_) => Ok(true),
    }
}

/// As-given and the final path name the same directory. One direction
/// is also true for a child, so equality needs both. Equal strings
/// skip `CreateFile`.
fn same_resolved_dir(left: &Path, right: &Path) -> bool {
    if normalize_win_path(left) == normalize_win_path(right) {
        return true;
    }
    path_is_under_resolved(left, right) && path_is_under_resolved(right, left)
}

fn inherited_allow_covers(dir: &Path) -> bool {
    inherited_allows()
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .iter()
        .any(|item| same_resolved_dir(dir, &units_to_path(&item.dir)))
}

/// One object. `inherit_new` is for a directory: a file created later
/// still inherits, and restore strips that copy. A file gets no
/// inherit ACE. This does not call `SetNamedSecurityInfo`.
fn set_kernel_read_entries(
    path: &Path,
    sid: Handle,
    inherit_new: bool,
    remember: bool,
) -> Result<Option<AclRestore>, KernelError> {
    set_kernel_read_entries_at(&wide_path(path), sid, inherit_new, remember)
}

/// `wide` is the name `CreateFileW` opens. A long unwalked path uses
/// `directory_open_name`. `with_read_root` stays on `wide_path`.
fn set_kernel_read_entries_at(
    wide: &[u16],
    sid: Handle,
    inherit_new: bool,
    remember: bool,
) -> Result<Option<AclRestore>, KernelError> {
    let _hold = lock_msys_grant()?;
    let file = open_create_files_dir(wide)?;
    let mut owner = ptr::null_mut();
    let mut group = ptr::null_mut();
    let mut dacl = ptr::null_mut();
    let mut sacl = ptr::null_mut();
    let mut sd = ptr::null_mut();
    let got = unsafe {
        GetSecurityInfo(
            file.0,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            &mut owner,
            &mut group,
            &mut dacl,
            &mut sacl,
            &mut sd,
        )
    };
    if got != 0 {
        return Err(win32_error("GetSecurityInfo directory read", got));
    }
    let sd = LocalMem(sd);
    let trustee = TrusteeW {
        p_multiple_trustee: ptr::null_mut(),
        multiple_trustee_operation: NO_MULTIPLE_TRUSTEE,
        trustee_form: TRUSTEE_IS_SID,
        trustee_type: TRUSTEE_IS_WELL_KNOWN_GROUP,
        ptstr_name: sid,
    };
    let mut entries = [
        ExplicitAccessW {
            grf_access_permissions: FILE_READ_EXECUTE,
            grf_access_mode: GRANT_ACCESS,
            grf_inheritance: NO_INHERITANCE,
            trustee,
        },
        ExplicitAccessW {
            grf_access_permissions: FILE_READ_EXECUTE,
            grf_access_mode: GRANT_ACCESS,
            grf_inheritance: OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE | INHERIT_ONLY_ACE,
            trustee,
        },
    ];
    let count = if inherit_new { 2 } else { 1 };
    let mut new_acl = ptr::null_mut();
    let set = unsafe { SetEntriesInAclW(count, entries.as_mut_ptr(), dacl, &mut new_acl) };
    if set != 0 {
        return Err(win32_error("SetEntriesInAclW directory read", set));
    }
    let new_acl = LocalMem(new_acl);
    // Child allows stay in this process without a journal file each.
    let revoke_sid = Some(sid_bytes(sid)?);
    // One tree record covers a kill. `remember` is the directory itself.
    let object_type = if remember {
        FILE_NO_PROPAGATE
    } else {
        FILE_CHILD_STAMP
    };
    let journal = if remember {
        journal_saved_dacl_sid(wide, object_type, sd.0, None, revoke_sid.as_deref())?
    } else {
        None
    };
    if let Err(err) = set_kernel_dacl(file.0, new_acl.0) {
        if let Some(path) = &journal {
            acl_journal::forget(path);
        }
        return Err(err);
    }
    if remember && inherit_new {
        let since = std::time::SystemTime::now();
        let sid_copy = copy_sid_words(sid)?;
        inherited_allows()
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(InheritedAllow {
                dir: wide.to_vec(),
                sid: sid_copy,
                since,
            });
    }
    Ok(Some(AclRestore {
        path: wide.to_vec(),
        object_type,
        _sd: sd,
        dacl,
        restored: false,
        restore_attributes: None,
        journal,
        cover: None,
        revoke_sid,
        stamp_id: None,
        hold_since: None,
    }))
}

struct TreeRevoke {
    dir: Vec<u16>,
    sid: Vec<u32>,
    /// Files created after this still inherit. Live restore only revokes
    /// those. A journal replay has no clock and revokes the whole tree.
    since: Option<std::time::SystemTime>,
    skip: Vec<PathBuf>,
}

const READ_TREE_SKIP_MAGIC: &[u8] = b"WPSK1\0";
const STAMP_REVOKE_MARK: &[u8] = b"STMP";

fn stamp_tree_payload(sid: &[u8], skip: &[PathBuf]) -> Vec<u8> {
    let mut payload = read_tree_payload(sid, skip);
    payload.extend_from_slice(STAMP_REVOKE_MARK);
    payload
}

fn payload_is_stamp_allow(payload: &[u8]) -> bool {
    payload.ends_with(STAMP_REVOKE_MARK)
}

fn read_tree_payload(sid: &[u8], skip: &[PathBuf]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(READ_TREE_SKIP_MAGIC);
    out.extend_from_slice(&(sid.len() as u32).to_le_bytes());
    out.extend_from_slice(sid);
    out.extend_from_slice(&(skip.len() as u32).to_le_bytes());
    for path in skip {
        let units: Vec<u16> = path.as_os_str().encode_wide().collect();
        out.extend_from_slice(&(units.len() as u32).to_le_bytes());
        for unit in &units {
            out.extend_from_slice(&unit.to_le_bytes());
        }
    }
    out
}

fn read_u32_at(bytes: &[u8], at: &mut usize) -> Result<u32, KernelError> {
    let end = at.saturating_add(4);
    let raw = bytes
        .get(*at..end)
        .ok_or_else(|| KernelError::Apply("read-tree revoke record is truncated".into()))?;
    *at = end;
    Ok(u32::from_le_bytes(raw.try_into().expect("4 bytes")))
}

fn split_read_tree_payload(bytes: &[u8]) -> Result<(Vec<u8>, Vec<PathBuf>), KernelError> {
    if !bytes.starts_with(READ_TREE_SKIP_MAGIC) {
        return Ok((bytes.to_vec(), Vec::new()));
    }
    let mut at = READ_TREE_SKIP_MAGIC.len();
    let sid_len = read_u32_at(bytes, &mut at)? as usize;
    let sid_end = at.saturating_add(sid_len);
    let sid = bytes
        .get(at..sid_end)
        .ok_or_else(|| KernelError::Apply("read-tree revoke SID is truncated".into()))?
        .to_vec();
    at = sid_end;
    let count = read_u32_at(bytes, &mut at)?;
    let mut skip = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let units_len = read_u32_at(bytes, &mut at)? as usize;
        let mut units = Vec::with_capacity(units_len);
        for _ in 0..units_len {
            let end = at.saturating_add(2);
            let raw = bytes
                .get(at..end)
                .ok_or_else(|| KernelError::Apply("read-tree revoke path is truncated".into()))?;
            at = end;
            units.push(u16::from_le_bytes(raw.try_into().expect("2 bytes")));
        }
        skip.push(PathBuf::from(OsString::from_wide(&units)));
    }
    Ok((sid, skip))
}

fn tree_revokes() -> &'static Mutex<Vec<TreeRevoke>> {
    static REVOKES: OnceLock<Mutex<Vec<TreeRevoke>>> = OnceLock::new();
    REVOKES.get_or_init(|| Mutex::new(Vec::new()))
}

fn tree_revoke_guard(dir: &Path, sid: Handle, skip: &[PathBuf]) -> Result<AclRestore, KernelError> {
    let words = copy_sid_words(sid)?;
    let bytes = sid_byte_vec(&words)?;
    let payload = read_tree_payload(&bytes, skip);
    let wide = wide_path(dir);
    let record = acl_journal::write(
        std::process::id(),
        acl_journal::next_order(),
        &wide,
        READ_TREE_REVOKE,
        &payload,
        None,
    )?;
    tree_revokes()
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .push(TreeRevoke {
            dir: wide.clone(),
            sid: words,
            since: Some(std::time::SystemTime::now()),
            skip: skip.to_vec(),
        });
    Ok(AclRestore {
        path: wide,
        object_type: READ_TREE_REVOKE,
        _sd: LocalMem(ptr::null_mut()),
        dacl: ptr::null_mut(),
        restored: false,
        restore_attributes: None,
        journal: Some(record),
        cover: None,
        revoke_sid: None,
        stamp_id: None,
        hold_since: None,
    })
}

fn revoke_registered_tree(dir_wide: &[u16]) -> Result<(), KernelError> {
    let item = {
        let mut rows = tree_revokes().lock().unwrap_or_else(|err| err.into_inner());
        let Some(index) = rows.iter().position(|item| item.dir.as_slice() == dir_wide) else {
            return Ok(());
        };
        rows.remove(index)
    };
    let units: Vec<u16> = item
        .dir
        .iter()
        .copied()
        .take_while(|unit| *unit != 0)
        .collect();
    let dir = PathBuf::from(OsString::from_wide(&units));
    let sid = item.sid.as_ptr().cast_mut().cast();
    let result = revoke_sid_children(&dir, sid, item.since, &item.skip);
    if result.is_err() {
        tree_revokes()
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(item);
    }
    result
}

fn revoke_journal_tree(path: &[u16], payload: &[u8]) -> Result<(), KernelError> {
    let (sid_bytes, skip) = split_read_tree_payload(payload)?;
    let words = aligned_sid_words(&sid_bytes)?;
    let units: Vec<u16> = path.iter().copied().take_while(|unit| *unit != 0).collect();
    let dir = PathBuf::from(OsString::from_wide(&units));
    let sid = words.as_ptr().cast_mut().cast();
    if payload_is_stamp_allow(payload) {
        return revoke_stamp_tree(&dir, sid, &skip);
    }
    revoke_sid_children(&dir, sid, None, &skip)
}

struct ReplaceTreeRevoke {
    dir: Vec<u16>,
    sid: Vec<u32>,
    recursive: bool,
}

fn replace_tree_revokes() -> &'static Mutex<Vec<ReplaceTreeRevoke>> {
    static REVOKES: OnceLock<Mutex<Vec<ReplaceTreeRevoke>>> = OnceLock::new();
    REVOKES.get_or_init(|| Mutex::new(Vec::new()))
}

fn replace_payload(sid: Handle, recursive: bool) -> Result<Vec<u8>, KernelError> {
    let words = copy_sid_words(sid)?;
    let sid_bytes = sid_byte_vec(&words)?;
    let mut payload = Vec::with_capacity(1 + sid_bytes.len());
    payload.push(u8::from(recursive));
    payload.extend_from_slice(&sid_bytes);
    Ok(payload)
}

fn split_replace_payload(payload: &[u8]) -> Result<(bool, &[u8]), KernelError> {
    let Some((flag, sid_bytes)) = payload.split_first() else {
        return Err(KernelError::Apply("replace revoke payload is empty".into()));
    };
    if *flag > 1 || sid_bytes.is_empty() {
        return Err(KernelError::Apply(
            "replace revoke payload is not usable".into(),
        ));
    }
    Ok((*flag == 1, sid_bytes))
}

fn write_tree_revoke_guard(
    dir: &Path,
    sid: Handle,
    recursive: bool,
) -> Result<AclRestore, KernelError> {
    let words = copy_sid_words(sid)?;
    let payload = replace_payload(sid, recursive)?;
    let wide = wide_path(dir);
    let record = acl_journal::write(
        std::process::id(),
        acl_journal::next_order(),
        &wide,
        WRITE_TREE_REVOKE,
        &payload,
        None,
    )?;
    replace_tree_revokes()
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .push(ReplaceTreeRevoke {
            dir: wide.clone(),
            sid: words,
            recursive,
        });
    Ok(AclRestore {
        path: wide,
        object_type: WRITE_TREE_REVOKE,
        _sd: LocalMem(ptr::null_mut()),
        dacl: ptr::null_mut(),
        restored: false,
        restore_attributes: None,
        journal: Some(record),
        cover: None,
        revoke_sid: None,
        stamp_id: None,
        hold_since: None,
    })
}

fn revoke_registered_replace(dir_wide: &[u16]) -> Result<(), KernelError> {
    let item = {
        let mut rows = replace_tree_revokes()
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let Some(index) = rows.iter().position(|item| item.dir.as_slice() == dir_wide) else {
            return Ok(());
        };
        rows.remove(index)
    };
    let result = revoke_replace_tree(&item);
    if result.is_err() {
        replace_tree_revokes()
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(item);
    }
    result
}

fn revoke_replace_tree(item: &ReplaceTreeRevoke) -> Result<(), KernelError> {
    let units: Vec<u16> = item
        .dir
        .iter()
        .copied()
        .take_while(|unit| *unit != 0)
        .collect();
    let dir = PathBuf::from(OsString::from_wide(&units));
    let sid = item.sid.as_ptr().cast_mut().cast();
    revoke_replace_files(&dir, sid, item.recursive, 0)
}

fn revoke_journal_replace(path: &[u16], payload: &[u8]) -> Result<(), KernelError> {
    let (recursive, sid_bytes) = split_replace_payload(payload)?;
    let words = aligned_sid_words(sid_bytes)?;
    let units: Vec<u16> = path.iter().copied().take_while(|unit| *unit != 0).collect();
    let dir = PathBuf::from(OsString::from_wide(&units));
    let sid = words.as_ptr().cast_mut().cast();
    revoke_replace_files(&dir, sid, recursive, 0)
}

fn revoke_replace_files(
    dir: &Path,
    sid: Handle,
    recursive: bool,
    depth: usize,
) -> Result<(), KernelError> {
    if depth >= READ_GRANT_DEPTH_LIMIT {
        return Err(KernelError::Apply(format!(
            "replace revoke did not finish in {}: depth limit",
            dir.display()
        )));
    }
    let entries = std::fs::read_dir(dir).map_err(|err| {
        KernelError::Apply(format!(
            "replace revoke did not finish in {}: cannot list ({err})",
            dir.display()
        ))
    })?;
    for entry in entries {
        let entry = entry.map_err(|err| {
            KernelError::Apply(format!(
                "replace revoke did not finish in {}: cannot list ({err})",
                dir.display()
            ))
        })?;
        let path = entry.path();
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(KernelError::Apply(format!(
                    "replace revoke did not finish in {}: cannot stat ({err})",
                    path.display()
                )));
            }
        };
        if meta.file_type().is_symlink()
            || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        {
            continue;
        }
        if meta.is_dir() {
            if recursive {
                revoke_replace_files(&path, sid, true, depth + 1)?;
            }
            continue;
        }
        if meta.is_file() {
            revoke_replace_aces(&path, sid)?;
        }
    }
    Ok(())
}

fn revoke_replace_aces(path: &Path, sid: Handle) -> Result<(), KernelError> {
    let wide = wide_path(path);
    let file = open_create_files_dir(&wide)?;
    let mut owner = ptr::null_mut();
    let mut group = ptr::null_mut();
    let mut dacl = ptr::null_mut();
    let mut sacl = ptr::null_mut();
    let mut sd = ptr::null_mut();
    let got = unsafe {
        GetSecurityInfo(
            file.0,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            &mut owner,
            &mut group,
            &mut dacl,
            &mut sacl,
            &mut sd,
        )
    };
    if got != 0 {
        return Err(win32_error("GetSecurityInfo replace revoke", got));
    }
    let _sd = LocalMem(sd);
    if dacl.is_null() {
        return Ok(());
    }
    let owned = copy_sid_words(sid)?;
    let sid_bytes = sid_byte_vec(&owned)?;
    let indexes = ace_indexes_for_replace(dacl, &sid_bytes)?;
    if indexes.is_empty() {
        return Ok(());
    }
    for index in indexes.into_iter().rev() {
        let deleted = unsafe { DeleteAce(dacl, index) };
        if deleted == 0 {
            return Err(last_error("DeleteAce"));
        }
    }
    set_kernel_dacl(file.0, dacl)
}

fn ace_indexes_for_replace(dacl: Handle, sid: &[u8]) -> Result<Vec<Dword>, KernelError> {
    let mut info = AclSizeInformation {
        ace_count: 0,
        acl_bytes_in_use: 0,
        acl_bytes_free: 0,
    };
    let queried = unsafe {
        GetAclInformation(
            dacl,
            (&raw mut info).cast(),
            std::mem::size_of::<AclSizeInformation>() as Dword,
            ACL_SIZE_INFORMATION,
        )
    };
    if queried == 0 {
        return Err(last_error("GetAclInformation"));
    }
    let size = info.acl_bytes_in_use as usize;
    if size < 8 || size > 1_048_576 {
        return Err(KernelError::Apply(
            "access list length is not usable".into(),
        ));
    }
    let mut bytes = vec![0u8; size];
    unsafe { ptr::copy_nonoverlapping(dacl.cast::<u8>(), bytes.as_mut_ptr(), size) };
    let mut indexes = Vec::new();
    let mut offset = 8usize;
    for index in 0..info.ace_count {
        if offset + 4 > bytes.len() {
            break;
        }
        let ace_size = u16::from_le_bytes([bytes[offset + 2], bytes[offset + 3]]) as usize;
        if ace_size < 4 || offset + ace_size > bytes.len() {
            break;
        }
        let ace = &bytes[offset..offset + ace_size];
        if ace_is_replace_mask(ace, sid) {
            indexes.push(index);
        }
        offset += ace_size;
    }
    Ok(indexes)
}

fn ace_is_replace_mask(ace: &[u8], sid: &[u8]) -> bool {
    if ace.len() < 12 || ace[1] != 0 || !ace_has_sid(ace, sid) {
        return false;
    }
    let mask = u32::from_le_bytes([ace[4], ace[5], ace[6], ace[7]]);
    mask == GENERIC_ALL || mask == FILE_ALL_ACCESS
}

fn grant_replace_existing_files(
    policy: &KernelPolicy,
    sid: Handle,
    guards: &mut Vec<AclRestore>,
) -> Result<(), KernelError> {
    for (dir, recursive) in &policy.replace_existing {
        let covered = policy.grants().iter().any(|grant| {
            grant.access == KernelAccess::ReadWrite && super::replace_dir_covered(dir, &grant.path)
        });
        if !covered {
            continue;
        }
        guards.push(write_tree_revoke_guard(dir, sid, *recursive)?);
        stamp_replace_dir(dir, *recursive, sid, policy)?;
    }
    Ok(())
}

fn stamp_replace_dir(
    dir: &Path,
    recursive: bool,
    sid: Handle,
    policy: &KernelPolicy,
) -> Result<(), KernelError> {
    stamp_replace_level(
        dir,
        recursive,
        sid,
        policy.write_denies(),
        policy.dest_denies(),
        0,
    )
}

fn stamp_replace_level(
    dir: &Path,
    recursive: bool,
    sid: Handle,
    write_denies: &[PathBuf],
    dest_denies: &[super::DestDeny],
    depth: usize,
) -> Result<(), KernelError> {
    if depth >= READ_GRANT_DEPTH_LIMIT {
        return Err(KernelError::Apply(format!(
            "replace existing {}: depth limit",
            dir.display()
        )));
    }
    let entries = std::fs::read_dir(dir)
        .map_err(|err| KernelError::Apply(format!("replace existing {}: {err}", dir.display())))?;
    for entry in entries {
        let entry = entry.map_err(|err| {
            KernelError::Apply(format!("replace existing {}: {err}", dir.display()))
        })?;
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_dir() && !super::replace_file_skipped(&path, &meta, write_denies, dest_denies) {
            if recursive {
                stamp_replace_level(&path, true, sid, write_denies, dest_denies, depth + 1)?;
            }
            continue;
        }
        if super::replace_file_skipped(&path, &meta, write_denies, dest_denies) {
            continue;
        }
        stamp_replace_file(&path, sid)?;
    }
    Ok(())
}

fn stamp_replace_file(path: &Path, sid: Handle) -> Result<(), KernelError> {
    let wide = wide_path(path);
    let file = open_create_files_dir(&wide)?;
    let mut owner = ptr::null_mut();
    let mut group = ptr::null_mut();
    let mut dacl = ptr::null_mut();
    let mut sacl = ptr::null_mut();
    let mut sd = ptr::null_mut();
    let got = unsafe {
        GetSecurityInfo(
            file.0,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            &mut owner,
            &mut group,
            &mut dacl,
            &mut sacl,
            &mut sd,
        )
    };
    if got != 0 {
        return Err(win32_error("GetSecurityInfo replace stamp", got));
    }
    let _sd = LocalMem(sd);
    let trustee = TrusteeW {
        p_multiple_trustee: ptr::null_mut(),
        multiple_trustee_operation: NO_MULTIPLE_TRUSTEE,
        trustee_form: TRUSTEE_IS_SID,
        trustee_type: TRUSTEE_IS_WELL_KNOWN_GROUP,
        ptstr_name: sid,
    };
    let mut entry = ExplicitAccessW {
        grf_access_permissions: GENERIC_ALL,
        grf_access_mode: GRANT_ACCESS,
        grf_inheritance: NO_INHERITANCE,
        trustee,
    };
    let mut new_acl = ptr::null_mut();
    let set = unsafe { SetEntriesInAclW(1, &mut entry, dacl, &mut new_acl) };
    if set != 0 {
        return Err(win32_error("SetEntriesInAclW replace stamp", set));
    }
    let new_acl = LocalMem(new_acl);
    set_kernel_dacl(file.0, new_acl.0)
}

fn aligned_sid_words(bytes: &[u8]) -> Result<Vec<u32>, KernelError> {
    if bytes.len() < 8 || bytes.len() > 256 {
        return Err(KernelError::Apply("SID length is not usable".into()));
    }
    let mut words = vec![0u32; bytes.len().div_ceil(4)];
    // SAFETY: `words` is aligned and at least `bytes.len()` bytes.
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), words.as_mut_ptr().cast::<u8>(), bytes.len());
    }
    Ok(words)
}

fn revoke_sid_children(
    dir: &Path,
    sid: Handle,
    since: Option<std::time::SystemTime>,
    skip: &[PathBuf],
) -> Result<(), KernelError> {
    let mut budget = None;
    revoke_sid_under(dir, sid, since, &mut budget, 0, skip)
}

fn revoke_sid_under(
    dir: &Path,
    sid: Handle,
    since: Option<std::time::SystemTime>,
    budget: &mut Option<usize>,
    depth: usize,
    skip: &[PathBuf],
) -> Result<(), KernelError> {
    if is_system_path(dir) || is_system_root_grant(dir) {
        return Ok(());
    }
    if depth >= READ_GRANT_DEPTH_LIMIT || *budget == Some(0) {
        let why = if depth >= READ_GRANT_DEPTH_LIMIT {
            "depth limit"
        } else {
            "walk limit"
        };
        let mut entries = match read_grant_dir(dir) {
            Ok(entries) => entries,
            Err(err) if io_missing(&err) => return Ok(()),
            Err(err) => {
                return Err(revoke_incomplete(dir, &format!("cannot list ({err})")));
            }
        };
        return match entries.next() {
            None => Ok(()),
            Some(Ok(_)) => Err(revoke_incomplete(dir, why)),
            Some(Err(err)) => Err(revoke_incomplete(dir, &format!("cannot list ({err})"))),
        };
    }
    let entries = match read_grant_dir(dir) {
        Ok(entries) => entries,
        Err(err) if io_missing(&err) => return Ok(()),
        Err(err) => return Err(revoke_incomplete(dir, &format!("cannot list ({err})"))),
    };
    for entry in entries {
        if *budget == Some(0) {
            return Err(revoke_incomplete(dir, "walk limit"));
        }
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => return Err(revoke_incomplete(dir, &format!("cannot list ({err})"))),
        };
        let path = entry.path();
        if let Some(left) = budget.as_mut() {
            *left -= 1;
        }
        if skip_revoke_reparse(&path)? {
            continue;
        }
        if is_system_path(&path) || is_system_root_grant(&path) || read_grant_skipped(&path, skip) {
            continue;
        }
        let kind = match entry.file_type() {
            Ok(kind) => kind,
            Err(err) => {
                return Err(revoke_incomplete(&path, &format!("cannot list ({err})")));
            }
        };
        if kind.is_symlink() {
            continue;
        }
        let born = since.is_none_or(|since| born_since(&path, since));
        if born {
            match revoke_sid_ace(&path, sid) {
                Ok(()) => {}
                Err(err) if acl_is_access_denied(&err) => {}
                Err(err) => return Err(err),
            }
        }
        if kind.is_dir() {
            revoke_sid_under(&path, sid, since, budget, depth + 1, skip)?;
        }
    }
    Ok(())
}

struct InheritedAllow {
    dir: Vec<u16>,
    sid: Vec<u32>,
    since: std::time::SystemTime,
}

fn inherited_allows() -> &'static Mutex<Vec<InheritedAllow>> {
    static ALLOWS: OnceLock<Mutex<Vec<InheritedAllow>>> = OnceLock::new();
    ALLOWS.get_or_init(|| Mutex::new(Vec::new()))
}

struct DeferredCover {
    path: Vec<u16>,
    object_type: u32,
    revoke_sid: Vec<u8>,
    journal: Option<PathBuf>,
}

fn deferred_covers() -> &'static Mutex<Vec<DeferredCover>> {
    static DEFERRED: OnceLock<Mutex<Vec<DeferredCover>>> = OnceLock::new();
    DEFERRED.get_or_init(|| Mutex::new(Vec::new()))
}

fn deferred_journal_files() -> Vec<PathBuf> {
    deferred_covers()
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .iter()
        .filter_map(|guard| guard.journal.clone())
        .collect()
}

fn sid_words_eq(words: &[u32], bytes: &[u8]) -> bool {
    sid_byte_vec(words).is_ok_and(|owned| owned == bytes)
}

fn path_text_under(dir: &str, path: &str) -> bool {
    if dir.is_empty() {
        return false;
    }
    path == dir || path.starts_with(&format!("{dir}\\"))
}

fn push_spelling(out: &mut Vec<String>, text: String) {
    if text.is_empty() || out.iter().any(|have| have == &text) {
        return;
    }
    out.push(text);
}

/// `""` when `path` is `dir`. `"\\rest"` when `path` is a child of `dir`.
fn spelling_suffix<'a>(path: &'a str, dir: &str) -> Option<&'a str> {
    if path == dir {
        return Some("");
    }
    let rest = path.strip_prefix(dir)?;
    rest.starts_with('\\').then_some(rest)
}

#[cfg(test)]
thread_local! {
    static DIRECTORY_SPELLINGS_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) fn reset_directory_spellings_calls() {
    DIRECTORY_SPELLINGS_CALLS.with(|slot| slot.set(0));
}

#[cfg(test)]
pub(super) fn directory_spellings_calls() -> usize {
    DIRECTORY_SPELLINGS_CALLS.with(|slot| slot.get())
}

/// Spellings of a directory this process can open. The 8.3 form comes
/// from [`short_path`] and is not used when that call fails. Stored
/// text uses [`collapsed_prefix_text`] (strip, then collapse, then
/// normalize). This does not walk the directory and does not open a child.
fn directory_spellings(dir: &Path) -> Vec<String> {
    #[cfg(test)]
    DIRECTORY_SPELLINGS_CALLS.with(|slot| slot.set(slot.get().saturating_add(1)));
    let mut out = Vec::new();
    // `normalize` alone would cache `c:\foo\..\bar` for `\\?\c:\foo\..\bar`.
    push_spelling(&mut out, collapsed_prefix_text(dir));
    // Keep `\\?\` on the open. Spellings of the opened path are still
    // stripped before collapse.
    let collapsed = collapse_win_path(dir);
    let Some(opened) = opened_final_path(&collapsed) else {
        return out;
    };
    push_spelling(&mut out, collapsed_prefix_text(&opened));
    if let Some(short) = short_path(&opened).or_else(|| short_path(&collapsed)) {
        push_spelling(&mut out, collapsed_prefix_text(&short));
    }
    // 8.3 can rename only the leaf (`TMPLDA~1` for `.tmplDAcnT`) while
    // the parent stays `RUNNER~1`. Cross the parents and leaves so that
    // mixed spelling is stored. Do not cross a `..` leaf.
    let base = out.clone();
    push_leaf_crossings(&mut out, &base);
    out
}

fn push_leaf_crossings(out: &mut Vec<String>, spellings: &[String]) {
    let mut parents = Vec::new();
    let mut leaves = Vec::new();
    for text in spellings {
        let Some((parent, leaf)) = text.rsplit_once('\\') else {
            continue;
        };
        if parent.is_empty() || leaf.is_empty() || leaf.contains("..") {
            continue;
        }
        push_spelling(&mut parents, parent.to_string());
        push_spelling(&mut leaves, leaf.to_string());
    }
    for parent in &parents {
        for leaf in &leaves {
            push_spelling(out, format!("{parent}\\{leaf}"));
        }
    }
}

/// Strip, collapse, then normalize, then graft that suffix onto every
/// other directory spelling. A `..` suffix cannot climb out. The child
/// path is not opened.
fn child_spellings(path: &Path, dirs: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let child = collapsed_prefix_text(path);
    push_spelling(&mut out, child.clone());
    for dir in dirs {
        let Some(suffix) = spelling_suffix(&child, dir) else {
            continue;
        };
        for other in dirs {
            if other == dir {
                continue;
            }
            push_spelling(
                &mut out,
                collapsed_prefix_text(Path::new(&format!("{other}{suffix}"))),
            );
        }
    }
    out
}

fn wide_dir_contains(dir: &[u16], path: &[u16]) -> bool {
    dir_contains(dir, path, None)
}

/// Strip `\\?\`, collapse `..`, then normalize again.
///
/// The prefix check and the spelling cache compare this text. The path
/// is not opened.
fn collapsed_prefix_text(path: &Path) -> String {
    let stripped = normalize_win_path(path);
    normalize_win_path(&collapse_win_path(Path::new(&stripped)))
}

fn directory_cache_key(dir: &[u16]) -> String {
    normalize_win_path(&units_to_path(dir))
}

/// `cache` reuses spellings already opened for this flush. `None` opens
/// on this call. The child path is not opened and the directory is not
/// walked.
fn spellings_of(dir: &[u16], cache: Option<&mut HashMap<String, Vec<String>>>) -> Vec<String> {
    let path = units_to_path(dir);
    let Some(cache) = cache else {
        return directory_spellings(&path);
    };
    let key = normalize_win_path(&path);
    if let Some(found) = cache.get(&key) {
        return found.clone();
    }
    let spelled = directory_spellings(&path);
    cache.insert(key, spelled.clone());
    spelled
}

fn dir_contains(
    dir: &[u16],
    path: &[u16],
    cache: Option<&mut HashMap<String, Vec<String>>>,
) -> bool {
    let dir_path = units_to_path(dir);
    let path_path = units_to_path(path);
    let dir_text = normalize_win_path(&dir_path);
    if dir_text.is_empty() {
        return false;
    }
    // Strip `\\?\` before collapse, then normalize again. A verbatim
    // `scope\..\outside` must not stay under `scope`. Do not open the path.
    let dir_collapsed = collapsed_prefix_text(&dir_path);
    let path_collapsed = collapsed_prefix_text(&path_path);
    if path_text_under(&dir_collapsed, &path_collapsed) {
        return true;
    }
    // Either spelling of the child under either spelling of the
    // directory. Open the directory only. A missing child is not opened
    // and the directory is not walked.
    let dirs = spellings_of(dir, cache);
    let children = child_spellings(&path_path, &dirs);
    if dirs.iter().any(|dir_text| {
        children
            .iter()
            .any(|child| path_text_under(dir_text, child))
    }) {
        return true;
    }
    // 8.3 can shorten more than the leaf, so no stored spelling is a
    // prefix of the child. The nearest directory that exists is opened
    // instead. A `..` climb resolves to a different directory and misses.
    ancestor_is_listed(&path_path, &dirs)
}

fn ancestor_is_listed(path: &Path, dirs: &[String]) -> bool {
    let mut current = path.to_path_buf();
    loop {
        let Some(parent) = current.parent() else {
            return false;
        };
        if parent.as_os_str().is_empty() {
            return false;
        }
        let Some(opened) = opened_final_path(parent) else {
            current = parent.to_path_buf();
            continue;
        };
        let mut texts = vec![
            collapsed_prefix_text(parent),
            collapsed_prefix_text(&opened),
        ];
        if let Some(short) = short_path(&opened).or_else(|| short_path(parent)) {
            texts.push(collapsed_prefix_text(&short));
        }
        if !texts.iter().any(|text| dirs.iter().any(|dir| dir == text)) {
            return false;
        }
        let child = collapsed_prefix_text(path);
        return texts.iter().any(|text| path_text_under(text, &child));
    }
}

fn cover_row_contains(path: &[u16], sid: &[u8]) -> bool {
    inherited_allows()
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .iter()
        .any(|item| sid_words_eq(&item.sid, sid) && wide_dir_contains(&item.dir, path))
}

fn cover_row_contains_cached(
    path: &[u16],
    sid: &[u8],
    cache: &mut HashMap<String, Vec<String>>,
) -> bool {
    let dirs: Vec<Vec<u16>> = inherited_allows()
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .iter()
        .filter(|item| sid_words_eq(&item.sid, sid))
        .map(|item| item.dir.clone())
        .collect();
    for dir in &dirs {
        if dir_contains(dir, path, Some(cache)) {
            return true;
        }
    }
    false
}

/// `scope` is the popped row's directory. `None` is the flush after
/// every guard in the vec has been visited.
fn flush_deferred_covers(scope: Option<&[u16]>) -> Result<(), KernelError> {
    let scope = scope.map(|wide| wide.to_vec());
    // One open per directory for this flush. The scope directory is
    // opened here, then reused for every file. With no scope, inherited
    // directories are cached by normalized text as files name them.
    let mut spelling_cache: HashMap<String, Vec<String>> = HashMap::new();
    if let Some(dir) = scope.as_deref() {
        let key = directory_cache_key(dir);
        if !key.is_empty() {
            spelling_cache.insert(key, directory_spellings(&units_to_path(dir)));
        }
    }
    let (ignore, guards) = {
        let mut list = deferred_covers()
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let ignore = list
            .iter()
            .filter_map(|guard| guard.journal.clone())
            .collect::<Vec<_>>();
        let guards = std::mem::take(&mut *list);
        (ignore, guards)
    };
    let mut put_back = Vec::new();
    let mut failed: Option<KernelError> = None;
    for guard in guards {
        let in_scope = match scope.as_deref() {
            None => true,
            Some(dir) => dir_contains(dir, &guard.path, Some(&mut spelling_cache)),
        };
        if !in_scope
            || cover_row_contains_cached(&guard.path, &guard.revoke_sid, &mut spelling_cache)
        {
            put_back.push(guard);
            continue;
        }
        if same_sid_holder_except(
            &guard.path,
            guard.journal.as_deref(),
            None,
            &guard.revoke_sid,
            &ignore,
        ) {
            put_back.push(guard);
            continue;
        }
        if let Err(err) =
            revoke_sid_from_current_dacl(&guard.path, guard.object_type, &guard.revoke_sid)
        {
            if acl_target_already_gone(guard.object_type, &err) {
                if let Some(path) = &guard.journal {
                    acl_journal::forget(path);
                }
                continue;
            }
            // One sharing violation must not skip the next file.
            put_back.push(guard);
            if failed.is_none() {
                failed = Some(err);
            }
            continue;
        }
        if let Some(path) = &guard.journal {
            acl_journal::forget(path);
        }
    }
    deferred_covers()
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .extend(put_back);
    match failed {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

fn push_inherit_hold(dir: &Path, sid: Handle) -> Result<AclRestore, KernelError> {
    let wide = wide_path(dir);
    let revoke_sid = sid_bytes(sid)?;
    let sid_copy = copy_sid_words(sid)?;
    let since = std::time::SystemTime::now();
    inherited_allows()
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .push(InheritedAllow {
            dir: wide.clone(),
            sid: sid_copy,
            since,
        });
    Ok(AclRestore {
        path: wide,
        object_type: INHERIT_HOLD,
        _sd: LocalMem(ptr::null_mut()),
        dacl: ptr::null_mut(),
        restored: false,
        restore_attributes: None,
        journal: None,
        cover: None,
        revoke_sid: Some(revoke_sid),
        stamp_id: None,
        hold_since: Some(since),
    })
}

fn copy_sid_words(sid: Handle) -> Result<Vec<u32>, KernelError> {
    let len = unsafe { GetLengthSid(sid) };
    if len == 0 || len > 256 {
        return Err(last_error("GetLengthSid"));
    }
    let mut buf = vec![0u32; len.div_ceil(4) as usize];
    // SAFETY: `sid` is a SID. `buf` is DWORD-aligned and at least `len` bytes.
    let copied = unsafe { CopySid(len, buf.as_mut_ptr().cast(), sid) };
    if copied == 0 {
        return Err(last_error("CopySid"));
    }
    Ok(buf)
}

fn strip_inherited_allows(dir_wide: &[u16]) -> Result<(), KernelError> {
    let item = {
        let mut allows = inherited_allows()
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let Some(index) = allows
            .iter()
            .position(|item| item.dir.as_slice() == dir_wide)
        else {
            return Ok(());
        };
        allows.remove(index)
    };
    let result = strip_born_children(&item).and_then(|_| flush_deferred_covers(Some(&item.dir)));
    if result.is_err() {
        inherited_allows()
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(item);
    }
    result
}

fn strip_born_children(item: &InheritedAllow) -> Result<(), KernelError> {
    let units: Vec<u16> = item
        .dir
        .iter()
        .copied()
        .take_while(|unit| *unit != 0)
        .collect();
    let dir = PathBuf::from(OsString::from_wide(&units));
    let sid = item.sid.as_ptr().cast_mut().cast();
    strip_born_in(&dir, sid, item.since)
}

fn strip_born_in(dir: &Path, sid: Handle, since: std::time::SystemTime) -> Result<(), KernelError> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        let path = entry.path();
        if !born_since(&path, since) {
            continue;
        }
        revoke_sid_ace(&path, sid)?;
        if path.is_dir() {
            strip_born_in(&path, sid, since)?;
        }
    }
    Ok(())
}

fn born_since(path: &Path, since: std::time::SystemTime) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return false;
    }
    let Ok(created) = meta.created() else {
        return false;
    };
    created >= since
}

fn revoke_sid_ace(path: &Path, sid: Handle) -> Result<(), KernelError> {
    revoke_sid_ace_at(&wide_path(path), sid, false)
}

fn revoke_sid_ace_at(wide: &[u16], sid: Handle, stamp_allow: bool) -> Result<(), KernelError> {
    let file = open_create_files_dir(wide)?;
    let mut owner = ptr::null_mut();
    let mut group = ptr::null_mut();
    let mut dacl = ptr::null_mut();
    let mut sacl = ptr::null_mut();
    let mut sd = ptr::null_mut();
    // SAFETY: `file` is open for READ_CONTROL. Out pointers are written by the API.
    let got = unsafe {
        GetSecurityInfo(
            file.0,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            &mut owner,
            &mut group,
            &mut dacl,
            &mut sacl,
            &mut sd,
        )
    };
    if got != 0 {
        return Err(win32_error("GetSecurityInfo inherited allow", got));
    }
    let _sd = LocalMem(sd);
    if dacl.is_null() {
        return Ok(());
    }
    let owned = copy_sid_words(sid)?;
    let sid_bytes = sid_byte_vec(&owned)?;
    let indexes = ace_indexes_for_sid(dacl, &sid_bytes, stamp_allow)?;
    if indexes.is_empty() {
        return Ok(());
    }
    for index in indexes.into_iter().rev() {
        // SAFETY: `index` came from AceCount. Delete from the end so earlier
        // indexes stay valid. The stamp walk deletes only the allow it wrote.
        // The other walk deletes that SID's allow and deny ACEs.
        let deleted = unsafe { DeleteAce(dacl, index) };
        if deleted == 0 {
            return Err(last_error("DeleteAce"));
        }
    }
    set_kernel_dacl(file.0, dacl)
}

fn sid_byte_vec(words: &[u32]) -> Result<Vec<u8>, KernelError> {
    let raw: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let Some(count) = raw.get(1).copied() else {
        return Err(KernelError::Apply("SID is empty".into()));
    };
    let len = 8 + count as usize * 4;
    if count > 15 || len > raw.len() {
        return Err(KernelError::Apply("SID length is not usable".into()));
    }
    Ok(raw[..len].to_vec())
}

fn ace_indexes_for_sid(
    dacl: Handle,
    sid: &[u8],
    stamp_allow: bool,
) -> Result<Vec<Dword>, KernelError> {
    let mut info = AclSizeInformation {
        ace_count: 0,
        acl_bytes_in_use: 0,
        acl_bytes_free: 0,
    };
    // SAFETY: `dacl` is an ACL. `info` matches ACL_SIZE_INFORMATION.
    let queried = unsafe {
        GetAclInformation(
            dacl,
            (&raw mut info).cast(),
            std::mem::size_of::<AclSizeInformation>() as Dword,
            ACL_SIZE_INFORMATION,
        )
    };
    if queried == 0 {
        return Err(last_error("GetAclInformation"));
    }
    let size = info.acl_bytes_in_use as usize;
    if size < 8 || size > 1_048_576 {
        return Err(KernelError::Apply(
            "access list length is not usable".into(),
        ));
    }
    let mut bytes = vec![0u8; size];
    // SAFETY: `dacl` addresses an ACL of `acl_bytes_in_use` bytes. `bytes` is that long.
    unsafe { ptr::copy_nonoverlapping(dacl.cast::<u8>(), bytes.as_mut_ptr(), size) };
    let mut indexes = Vec::new();
    let mut offset = 8usize;
    for index in 0..info.ace_count {
        if offset + 4 > bytes.len() {
            break;
        }
        let ace_type = bytes[offset];
        let ace_size = u16::from_le_bytes([bytes[offset + 2], bytes[offset + 3]]) as usize;
        if ace_size < 4 || offset + ace_size > bytes.len() {
            break;
        }
        let ace = &bytes[offset..offset + ace_size];
        let stamp_wrote = stamp_allow
            && ace_type == 0
            && bytes[offset + 1] == 0
            && ace_size >= 8
            && u32::from_le_bytes([ace[4], ace[5], ace[6], ace[7]]) == FILE_READ_EXECUTE;
        if stamp_wrote && ace_has_sid(ace, sid) {
            indexes.push(index);
        } else if !stamp_allow && ace_type <= 1 && ace_has_sid(ace, sid) {
            indexes.push(index);
        }
        offset += ace_size;
    }
    Ok(indexes)
}

fn ace_has_sid(ace: &[u8], sid: &[u8]) -> bool {
    if ace.len() < 12 || sid.len() < 8 {
        return false;
    }
    let Some(count) = ace.get(9).copied() else {
        return false;
    };
    let len = 8 + count as usize * 4;
    ace.len() >= 8 + len && len == sid.len() && &ace[8..8 + len] == sid
}

#[repr(C)]
#[allow(dead_code)]
struct AclSizeInformation {
    ace_count: Dword,
    acl_bytes_in_use: Dword,
    acl_bytes_free: Dword,
}

fn open_create_files_dir(wide: &[u16]) -> Result<CloseOnDrop, KernelError> {
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            READ_CONTROL | WRITE_DAC,
            FILE_SHARE_ALL,
            ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(last_error("open create-files directory"));
    }
    Ok(CloseOnDrop(handle))
}

#[cfg(test)]
#[test]
fn create_files_restore_skips_a_missing_directory() {
    let path = wide_path(Path::new(r"C:\missing-workpen-create-files"));
    let mut restore = AclRestore {
        path,
        object_type: FILE_NO_PROPAGATE,
        _sd: LocalMem(ptr::null_mut()),
        dacl: ptr::null_mut(),
        restored: false,
        restore_attributes: None,
        journal: None,
        cover: None,
        revoke_sid: None,
        stamp_id: None,
        hold_since: None,
    };
    restore
        .restore()
        .expect("missing directory is already gone");
    assert!(restore.restored);
}

#[cfg(test)]
#[test]
fn missing_create_files_dir_matches_only_not_found() {
    let gone = KernelError::Restore("open create-files directory failed (win32 2)".into());
    let path_gone = KernelError::Restore("open create-files directory failed (win32 3)".into());
    let sharing = KernelError::Restore("open create-files directory failed (win32 32)".into());
    let twenty_one = KernelError::Restore("open create-files directory failed (win32 21)".into());
    let write = KernelError::Apply("SetKernelObjectSecurity failed (win32 2)".into());
    assert!(missing_create_files_dir(&gone));
    assert!(missing_create_files_dir(&path_gone));
    assert!(!missing_create_files_dir(&sharing));
    assert!(!missing_create_files_dir(&twenty_one));
    assert!(!missing_create_files_dir(&write));
}

#[cfg_attr(not(any(test, feature = "wslc")), allow(dead_code))]
fn user_sid_handle(bytes: &[u8]) -> Handle {
    bytes.as_ptr().cast_mut().cast()
}

/// Spawned `cmd` has exited. The `Child` stays open so Windows does
/// not reuse the pid before repair decides it is dead.
#[cfg(test)]
fn dead_cmd_pid() -> (u32, std::process::Child) {
    let mut child = Command::new("cmd.exe")
        .args(["/d", "/c", "exit"])
        .spawn()
        .expect("cmd");
    let pid = child.id();
    child.wait().expect("cmd wait");
    (pid, child)
}

#[cfg(test)]
static JOURNAL_TARGET: Mutex<Option<PathBuf>> = Mutex::new(None);
#[cfg(test)]
static JOURNAL_BEFORE: Mutex<Option<Vec<u8>>> = Mutex::new(None);
#[cfg(test)]
static JOURNAL_SEEN: AtomicBool = AtomicBool::new(false);

#[cfg(test)]
fn journal_is_before_the_dacl_call(record: &std::path::Path) {
    assert!(
        record.is_file(),
        "journal record exists before the DACL call"
    );
    let target = JOURNAL_TARGET
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone()
        .expect("target");
    let expected = JOURNAL_BEFORE
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone()
        .expect("before");
    let now = file_acl_bytes(&target).expect("acl");
    assert_eq!(
        now, expected,
        "DACL is unchanged while the journal is on disk"
    );
    JOURNAL_SEEN.store(true, Ordering::Relaxed);
}

#[cfg(test)]
#[test]
fn acl_journal_record_precedes_the_dacl_and_a_live_pid_is_kept() {
    let dir = tempfile::TempDir::new().expect("temp");
    let before = file_acl_bytes(dir.path()).expect("before");
    *JOURNAL_TARGET.lock().unwrap_or_else(|err| err.into_inner()) = Some(dir.path().to_path_buf());
    *JOURNAL_BEFORE.lock().unwrap_or_else(|err| err.into_inner()) = Some(before.clone());
    JOURNAL_SEEN.store(false, Ordering::Relaxed);
    acl_journal::set_before_apply_hook(Some(journal_is_before_the_dacl_call));
    let user = current_user_sid().expect("user");
    let guard = set_acl_entry(
        dir.path(),
        user_sid_handle(&user),
        GENERIC_ALL,
        GRANT_ACCESS,
        NO_INHERITANCE,
    )
    .expect("ace");
    acl_journal::set_before_apply_hook(None);
    assert!(JOURNAL_SEEN.load(Ordering::Relaxed));
    let changed = file_acl_bytes(dir.path()).expect("changed");
    assert_ne!(before, changed);
    repair_abandoned_acl_journals().expect("repair live");
    assert_eq!(file_acl_bytes(dir.path()).expect("still"), changed);
    let own = format!("{:010}-", std::process::id());
    assert!(
        std::fs::read_dir(acl_journal_directory().expect("LOCALAPPDATA"))
            .expect("journal dir")
            .filter_map(|entry| entry.ok())
            .any(|entry| entry.file_name().to_string_lossy().starts_with(&own))
    );
    drop(guard);
    assert_eq!(file_acl_bytes(dir.path()).expect("restored"), before);
}

#[cfg(test)]
#[test]
fn msys_grant_lock_can_be_taken_again_after_drop() {
    let first = lock_msys_grant().expect("lock");
    drop(first);
    let second = lock_msys_grant().expect("relock");
    drop(second);
}

#[cfg(test)]
#[test]
fn msys_grant_lock_nests_on_the_same_thread() {
    let outer = lock_msys_grant().expect("outer");
    let inner = lock_msys_grant().expect("inner");
    assert!(inner.mutex.is_null(), "nested lock must not wait again");
    assert!(!inner.clears_grant);
    drop(inner);
    drop(outer);
    let after = lock_msys_grant().expect("after");
    assert!(!after.mutex.is_null());
    drop(after);
}

#[cfg(test)]
#[test]
fn lock_temp_grant_refuses_while_msys_grant_is_held() {
    let _msys = lock_msys_grant().expect("msys");
    let err = match lock_temp_grant() {
        Ok(_) => panic!("must not wait on temp grant while msys grant is held"),
        Err(err) => err,
    };
    assert!(err.to_string().contains("msys grant is held"), "{err}");
}

#[cfg(test)]
#[test]
fn restore_guards_restores_later_guards_after_temp_error() {
    let _msys = lock_msys_grant().expect("msys");
    let mut guards = vec![
        temp_grant_guard("qa-temp-miss"),
        AclRestore {
            path: Vec::new(),
            object_type: REPARSE_COVER_ONLY,
            _sd: LocalMem(ptr::null_mut()),
            dacl: ptr::null_mut(),
            restored: false,
            restore_attributes: None,
            journal: None,
            cover: None,
            stamp_id: None,
            hold_since: None,
            revoke_sid: None,
        },
    ];
    let err = match restore_guards(&mut guards) {
        Ok(()) => panic!("TEMP restore must fail while msys grant is held"),
        Err(err) => err,
    };
    assert!(err.to_string().contains("msys grant is held"), "{err}");
    assert!(
        guards[1].restored,
        "REPARSE_COVER_ONLY must restore after TEMP error"
    );
}

#[cfg(test)]
#[test]
fn nested_msys_grant_still_blocks_temp_grant() {
    let outer = lock_msys_grant().expect("outer");
    let inner = lock_msys_grant().expect("inner");
    let err = match lock_temp_grant() {
        Ok(_) => panic!("nested msys still holds the named mutex"),
        Err(err) => err,
    };
    assert!(err.to_string().contains("msys grant is held"), "{err}");
    drop(inner);
    drop(outer);
}

#[cfg(test)]
fn lock_order_probe_path(pid: u32) -> PathBuf {
    std::env::temp_dir().join(format!("workpen-lock-order-{pid}.txt"))
}

#[cfg(test)]
#[test]
#[ignore = "spawned by restore_guards_temp_grant_does_not_deadlock_with_temp_then_msys"]
fn hold_temp_grant_then_msys_briefly() {
    let pid = std::process::id();
    let probe = lock_order_probe_path(pid);
    let _temp = lock_temp_grant().expect("temp");
    std::fs::write(&probe, b"temp").expect("ready");
    std::thread::sleep(Duration::from_millis(1000));
    let _msys = lock_msys_grant().expect("msys");
    std::fs::write(&probe, b"both").expect("both");
}

#[cfg(test)]
#[test]
fn restore_guards_temp_grant_does_not_deadlock_with_temp_then_msys() {
    let exe = std::env::current_exe().expect("test exe");
    let mut child = Command::new(exe)
        .args([
            "hold_temp_grant_then_msys_briefly",
            "--ignored",
            "--test-threads=1",
        ])
        .spawn()
        .expect("helper");
    let pid = child.id();
    let probe = lock_order_probe_path(pid);
    let started = std::time::Instant::now();
    let mut ready = false;
    while started.elapsed() < Duration::from_secs(10) {
        if std::fs::read(&probe).ok().as_deref() == Some(&b"temp"[..]) {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    if !ready {
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(&probe);
        panic!("helper did not take temp grant");
    }
    let mut guards = vec![temp_grant_guard("deadlockprobe")];
    let restore_started = std::time::Instant::now();
    let restored = restore_guards(&mut guards);
    let restore_wait = restore_started.elapsed();
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(&probe);
    restored.expect("restore");
    assert!(
        restore_wait < Duration::from_secs(10),
        "restore_guards waited on temp grant while msys grant was held: {restore_wait:?}"
    );
}

#[cfg(test)]
fn acl_bytes_have_sid(acl: &[u8], sid: &[u8]) -> bool {
    if acl.len() < 8 {
        return false;
    }
    let count = u16::from_le_bytes([acl[4], acl[5]]) as usize;
    let mut offset = 8usize;
    for _ in 0..count {
        if offset + 4 > acl.len() {
            break;
        }
        let ace_size = u16::from_le_bytes([acl[offset + 2], acl[offset + 3]]) as usize;
        if ace_size < 4 || offset + ace_size > acl.len() {
            break;
        }
        if ace_has_sid(&acl[offset..offset + ace_size], sid) {
            return true;
        }
        offset += ace_size;
    }
    false
}

#[cfg(test)]
fn dacl_has_sid(path: &Path, sid: &[u8]) -> bool {
    let Ok(acl) = file_acl_bytes(path) else {
        return false;
    };
    acl_bytes_have_sid(&acl, sid)
}

#[cfg(test)]
fn reparse_dacl_has_sid(path: &Path, sid: &[u8]) -> bool {
    let wide = wide_path(path);
    let Ok((sd, dacl)) = current_named_dacl(&wide, FILE_REPARSE_NOFOLLOW) else {
        return false;
    };
    if dacl.is_null() {
        return false;
    }
    let size = unsafe { dacl.cast::<u8>().add(2).cast::<u16>().read_unaligned() } as usize;
    if size < 8 || size > 1_048_576 {
        return false;
    }
    let mut bytes = vec![0u8; size];
    unsafe {
        ptr::copy_nonoverlapping(dacl.cast::<u8>(), bytes.as_mut_ptr(), size);
    }
    drop(sd);
    acl_bytes_have_sid(&bytes, sid)
}

#[cfg(test)]
#[test]
fn sid_delete_restore_keeps_the_other_sid() {
    let _lock = hold_acl_journal_test_lock().expect("journal lock");
    let dir = tempfile::TempDir::new().expect("temp");
    let file = dir.path().join("grant.txt");
    std::fs::write(&file, b"x").expect("write");
    let a = RestrictedSid::isolated(0x57D1).expect("sid a");
    let b = RestrictedSid::isolated(0x57D2).expect("sid b");
    let mut ga = set_acl_entry(&file, a.0, FILE_READ_EXECUTE, GRANT_ACCESS, NO_INHERITANCE)
        .expect("grant a");
    let mut gb = set_acl_entry(&file, b.0, FILE_READ_EXECUTE, GRANT_ACCESS, NO_INHERITANCE)
        .expect("grant b");
    let a_bytes = sid_bytes(a.0).expect("a bytes");
    let b_bytes = sid_bytes(b.0).expect("b bytes");
    assert!(dacl_has_sid(&file, &a_bytes), "A must be present");
    assert!(dacl_has_sid(&file, &b_bytes), "B must be present");
    ga.restore().expect("restore a");
    assert!(!dacl_has_sid(&file, &a_bytes), "A must be gone");
    assert!(dacl_has_sid(&file, &b_bytes), "B must remain");
    gb.restore().expect("restore b");
    assert!(!dacl_has_sid(&file, &b_bytes), "B must be gone");
}

#[cfg(test)]
#[test]
fn same_sid_dest_deny_waits_for_the_last_holder() {
    let _lock = hold_acl_journal_test_lock().expect("journal lock");
    let dir = tempfile::TempDir::new().expect("temp");
    let file = dir.path().join("secret.env");
    std::fs::write(&file, b"secret").expect("write");
    let sid = RestrictedSid::isolated(0x57C1).expect("sid");
    let mut first =
        set_acl_entry(&file, sid.0, GENERIC_ALL, DENY_ACCESS, NO_INHERITANCE).expect("deny first");
    let mut second =
        set_acl_entry(&file, sid.0, GENERIC_ALL, DENY_ACCESS, NO_INHERITANCE).expect("deny second");
    let bytes = sid_bytes(sid.0).expect("bytes");
    assert!(dacl_has_sid(&file, &bytes), "deny ACE must exist");
    first.restore().expect("first restore");
    assert!(
        dacl_has_sid(&file, &bytes),
        "same SID dest-deny must stay until the last jail leaves"
    );
    second.restore().expect("second restore");
    assert!(
        !dacl_has_sid(&file, &bytes),
        "last restore removes the shared dest-deny"
    );
}

#[cfg(test)]
#[test]
fn repair_dead_sid_keeps_a_live_sid() {
    let _lock = hold_acl_journal_test_lock().expect("journal lock");
    let dir = tempfile::TempDir::new().expect("temp");
    let file = dir.path().join("pair.txt");
    std::fs::write(&file, b"x").expect("write");
    let a = RestrictedSid::isolated(0x57D3).expect("sid a");
    let b = RestrictedSid::isolated(0x57D4).expect("sid b");
    let mut ga = set_acl_entry(&file, a.0, FILE_READ_EXECUTE, GRANT_ACCESS, NO_INHERITANCE)
        .expect("grant a");
    let mut gb = set_acl_entry(&file, b.0, FILE_READ_EXECUTE, GRANT_ACCESS, NO_INHERITANCE)
        .expect("grant b");
    let a_bytes = sid_bytes(a.0).expect("a bytes");
    let b_bytes = sid_bytes(b.0).expect("b bytes");
    let sd = file_dacl_bytes(&file).expect("sd");
    if let Some(path) = ga.journal.take() {
        acl_journal::forget(&path);
    }
    ga.restored = true;
    let (dead, _cmd) = dead_cmd_pid();
    let wide = wide_path(&file);
    acl_journal::write_sid(
        dead,
        1,
        &wide,
        SE_FILE_OBJECT,
        &sd,
        None,
        Some(a_bytes.as_slice()),
    )
    .expect("dead A");
    repair_abandoned_acl_journals().expect("repair");
    assert!(!dacl_has_sid(&file, &a_bytes), "dead SID must be gone");
    assert!(dacl_has_sid(&file, &b_bytes), "live SID must remain");
    gb.restore().expect("restore b");
    assert!(!dacl_has_sid(&file, &b_bytes));
}

#[cfg(test)]
#[test]
fn create_files_sid_restore_skips_a_missing_directory() {
    let sid = RestrictedSid::isolated(0x57C2).expect("sid");
    let bytes = sid_bytes(sid.0).expect("bytes");
    let path = wide_path(Path::new(r"C:\missing-workpen-create-files-sid"));
    let mut restore = AclRestore {
        path,
        object_type: FILE_NO_PROPAGATE,
        _sd: LocalMem(ptr::null_mut()),
        dacl: ptr::null_mut(),
        restored: false,
        restore_attributes: None,
        journal: None,
        cover: None,
        revoke_sid: Some(bytes),
        stamp_id: None,
        hold_since: None,
    };
    restore
        .restore()
        .expect("missing directory is already gone");
    assert!(restore.restored);
}

#[cfg(test)]
#[test]
fn repair_dead_sid_on_a_temp_reparse() {
    let _lock = hold_acl_journal_test_lock().expect("journal lock");
    let dir = tempfile::TempDir::new().expect("temp");
    let target = dir.path().join("target.txt");
    std::fs::write(&target, b"x").expect("target");
    let link = dir.path().join("link.txt");
    std::os::windows::fs::symlink_file(&target, &link).expect("symlink");
    let sid = RestrictedSid::isolated(0x57C3).expect("sid");
    let mut guard = set_acl_entry(
        &link,
        sid.0,
        FILE_READ_EXECUTE,
        GRANT_ACCESS,
        NO_INHERITANCE,
    )
    .expect("reparse ace");
    assert_eq!(
        guard.object_type, FILE_REPARSE_NOFOLLOW,
        "grant must stamp the reparse, not the target"
    );
    let bytes = sid_bytes(sid.0).expect("bytes");
    assert!(
        reparse_dacl_has_sid(&link, &bytes),
        "grant must put the SID on the reparse DACL"
    );
    let wide = wide_path(&link);
    let (sd_mem, _) = current_named_dacl(&wide, FILE_REPARSE_NOFOLLOW).expect("reparse sd");
    let sd = security_descriptor_bytes(sd_mem.0).expect("sd bytes");
    if let Some(path) = guard.journal.take() {
        acl_journal::forget(&path);
    }
    guard.restored = true;
    let (dead, _cmd) = dead_cmd_pid();
    let journal = acl_journal::write_sid(
        dead,
        1,
        &wide,
        FILE_REPARSE_NOFOLLOW,
        &sd,
        None,
        Some(bytes.as_slice()),
    )
    .expect("dead reparse");
    repair_abandoned_acl_journals().expect("repair");
    assert!(
        !reparse_dacl_has_sid(&link, &bytes),
        "dead SID must be gone from the reparse DACL"
    );
    assert!(
        !journal.is_file(),
        "dead FILE_REPARSE_NOFOLLOW journal must be gone"
    );
}

#[cfg(test)]
#[test]
fn msys_leaf_grant_failure_does_not_start_the_child() {
    struct Clear;
    impl Drop for Clear {
        fn drop(&mut self) {
            fail_msys_leaf_grant(false);
        }
    }
    let _clear = Clear;
    let dir = tempfile::TempDir::new().expect("dir");
    let exe = dir.path().join("tool.exe");
    let comspec = std::env::var("ComSpec").expect("ComSpec");
    std::fs::copy(comspec, &exe).expect("copy");
    std::fs::write(dir.path().join("msys-2.0.dll"), b"not-a-dll").expect("dll");
    fail_msys_leaf_grant(true);
    let policy = super::process_jail(dir.path(), std::iter::empty::<&Path>())
        .expect("jail")
        .with_windows_backend(crate::WindowsBackend::Token);
    let err = policy
        .spawn_reexec(std::process::Command::new(&exe))
        .expect_err("spawn_reexec must not return a status");
    assert!(err.to_string().contains("MSYS grant failed"), "{err}");
    let err = policy
        .with_network(false)
        .run_child(std::process::Command::new(exe))
        .expect_err("run_child must not return a status");
    assert!(err.to_string().contains("MSYS grant failed"), "{err}");
}

#[cfg(test)]
#[test]
fn none_starts_when_the_token_probe_is_off() {
    force_token_probe_unsupported(true);
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            force_token_probe_unsupported(false);
        }
    }
    let _reset = Reset;
    let dir = tempfile::TempDir::new().expect("dir");
    let policy = super::process_jail(dir.path(), std::iter::empty::<&Path>()).expect("jail");
    let mut cmd = std::process::Command::new(
        std::env::var_os("COMSPEC").unwrap_or_else(|| std::ffi::OsString::from("cmd.exe")),
    );
    cmd.args(["/C", "echo ok"]);
    let (applied, status) = policy.run_child(cmd).expect("none");
    assert_eq!(applied, super::KernelApply::UserspaceOnly);
    assert!(status.success(), "{status:?}");
    let err = policy
        .clone()
        .with_windows_backend(crate::WindowsBackend::Token)
        .run_child(std::process::Command::new("cmd.exe"))
        .expect_err("token");
    assert!(
        matches!(err, super::KernelError::Apply(ref msg) if msg.contains("write-restricted token")),
        "{err}"
    );
    let err = policy
        .clone()
        .spawn_reexec(std::process::Command::new("cmd.exe"))
        .expect_err("none reexec");
    assert!(
        matches!(err, super::KernelError::WindowsBackend(ref detail) if detail.contains("none")),
        "{err}"
    );
}

#[cfg(test)]
#[test]
fn acl_journal_repairs_a_dead_pid_in_reverse_order() {
    let dir = tempfile::TempDir::new().expect("temp");
    let original = file_dacl_bytes(dir.path()).expect("original");
    let original_acl = file_acl_bytes(dir.path()).expect("original acl");
    let user = current_user_sid().expect("user");
    let mut guard = set_acl_entry(
        dir.path(),
        user_sid_handle(&user),
        GENERIC_ALL,
        GRANT_ACCESS,
        NO_INHERITANCE,
    )
    .expect("ace");
    let mid = file_dacl_bytes(dir.path()).expect("mid");
    let mid_acl = file_acl_bytes(dir.path()).expect("mid acl");
    assert_ne!(original_acl, mid_acl);
    let (dead, _cmd) = dead_cmd_pid();
    let wide = wide_path(dir.path());
    let _lock = hold_acl_journal_test_lock().expect("journal lock");
    acl_journal::write(dead, 1, &wide, SE_FILE_OBJECT, &original, None).expect("order 1");
    acl_journal::write(dead, 2, &wide, SE_FILE_OBJECT, &mid, None).expect("order 2");
    let prefix = format!("{dead:010}-");
    let dead_record_left = |prefix: &str| {
        std::fs::read_dir(acl_journal_directory().expect("LOCALAPPDATA"))
            .expect("journal dir")
            .filter_map(|entry| entry.ok())
            .any(|entry| entry.file_name().to_string_lossy().starts_with(prefix))
    };
    repair_abandoned_acl_journals().expect("repair while a live journal remains");
    assert_eq!(
        file_acl_bytes(dir.path()).expect("held"),
        mid_acl,
        "a live journal keeps the current descriptor"
    );
    assert!(
        dead_record_left(&prefix),
        "a live journal keeps the dead pid records"
    );
    if let Some(path) = guard.journal.take() {
        acl_journal::forget(&path);
    }
    repair_abandoned_acl_journals().expect("repair dead");
    assert_eq!(
        file_acl_bytes(dir.path()).expect("final"),
        original_acl,
        "the earlier descriptor is restored last"
    );
    assert!(!dead_record_left(&prefix), "dead pid records are deleted");
    drop(guard);
}

#[cfg(test)]
fn attribute_mask(path: &Path) -> u32 {
    std::fs::symlink_metadata(path)
        .expect("attributes")
        .file_attributes()
}

#[cfg(test)]
fn live_ping() -> std::process::Child {
    std::process::Command::new("ping.exe")
        .args(["127.0.0.1", "-n", "30"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("ping")
}

#[cfg(test)]
#[test]
fn repair_abandoned_journals_clear_readonly_this_process_set() {
    let _lock = hold_acl_journal_test_lock().expect("journal lock");
    let dir = tempfile::TempDir::new().expect("temp");
    let file = dir.path().join("note.txt");
    std::fs::write(&file, b"keep").expect("write");
    let before = attribute_mask(&file);
    assert_eq!(before & 1, 0, "the fixture must start writable");
    let original = file_dacl_bytes(&file).expect("sd");
    let (dead, _cmd) = dead_cmd_pid();
    let wide = wide_path(&file);
    let journal = acl_journal::write(dead, 1, &wide, SE_FILE_OBJECT, &original, Some(before))
        .expect("journal");
    set_file_attributes_path(&file, before | 1).expect("readonly");
    assert_ne!(attribute_mask(&file) & 1, 0);
    repair_abandoned_acl_journals().expect("repair");
    assert_eq!(
        attribute_mask(&file) & 1,
        0,
        "repair clears the bit this process set"
    );
    assert_eq!(std::fs::read(&file).expect("bytes"), b"keep");
    assert!(
        !journal.exists(),
        "the dead record is deleted after the attribute write"
    );
}

#[cfg(test)]
#[test]
fn repair_keeps_readonly_the_file_already_had() {
    let _lock = hold_acl_journal_test_lock().expect("journal lock");
    let dir = tempfile::TempDir::new().expect("temp");
    let file = dir.path().join("note.txt");
    std::fs::write(&file, b"keep").expect("write");
    let before = attribute_mask(&file);
    set_file_attributes_path(&file, before | 1).expect("readonly");
    let original = file_dacl_bytes(&file).expect("sd");
    let (dead, _cmd) = dead_cmd_pid();
    let journal = acl_journal::write(dead, 1, &wide_path(&file), SE_FILE_OBJECT, &original, None)
        .expect("journal");
    repair_abandoned_acl_journals().expect("repair");
    assert_ne!(
        attribute_mask(&file) & 1,
        0,
        "a file that was already read-only stays read-only"
    );
    assert_eq!(std::fs::read(&file).expect("bytes"), b"keep");
    assert!(
        !journal.exists(),
        "a record with no trailer is still deleted"
    );
}

#[cfg(test)]
#[test]
fn attribute_restore_failure_keeps_the_journal() {
    let _lock = hold_acl_journal_test_lock().expect("journal lock");
    let dir = tempfile::TempDir::new().expect("temp");
    let live = dir.path().join("live.txt");
    std::fs::write(&live, b"keep").expect("write");
    let before_live = attribute_mask(&live);
    let policy = super::process_jail(dir.path(), std::iter::empty::<&Path>())
        .expect("jail")
        .with_write_deny(&live)
        .expect("deny");
    let sid = RestrictedSid::isolated(0x57B2).expect("sid");
    let mut guards = grant_write_deny_aces(&policy, sid.0).expect("aces");
    assert_ne!(attribute_mask(&live) & 1, 0);
    let journal_path = guards[0].journal.clone().expect("journal");
    let recorded = acl_journal::read_records()
        .into_iter()
        .find(|record| record.file == journal_path)
        .expect("record");
    assert_eq!(recorded.attributes, Some(before_live));
    let fail = fail_next_file_attributes(5);
    let err = guards[0].restore().expect_err("attribute write");
    assert!(err.to_string().contains("(win32 5)"), "{err}");
    assert!(
        !guards[0].restored,
        "a failed attribute write must not mark restored"
    );
    assert!(
        journal_path.is_file(),
        "the journal stays when the attribute write fails"
    );
    assert_ne!(attribute_mask(&live) & 1, 0);
    drop(fail);
    guards[0].restore().expect("retry");
    assert!(guards[0].restored);
    assert_eq!(attribute_mask(&live) & 1, 0);
    drop(guards);

    let kept = dir.path().join("kept.txt");
    let continued = dir.path().join("continued.txt");
    std::fs::write(&kept, b"keep").expect("kept");
    std::fs::write(&continued, b"keep").expect("continued");
    let kept_before = attribute_mask(&kept);
    let continued_before = attribute_mask(&continued);
    let kept_sd = file_dacl_bytes(&kept).expect("kept sd");
    let continued_sd = file_dacl_bytes(&continued).expect("continued sd");
    set_file_attributes_path(&kept, kept_before | 1).expect("kept bit");
    set_file_attributes_path(&continued, continued_before | 1).expect("continued bit");
    let (dead, _cmd) = dead_cmd_pid();
    let kept_journal = acl_journal::write(
        dead,
        2,
        &wide_path(&kept),
        SE_FILE_OBJECT,
        &kept_sd,
        Some(kept_before),
    )
    .expect("kept journal");
    let continued_journal = acl_journal::write(
        dead,
        1,
        &wide_path(&continued),
        SE_FILE_OBJECT,
        &continued_sd,
        Some(continued_before),
    )
    .expect("continued journal");
    let fail = fail_next_file_attributes(87);
    repair_abandoned_acl_journals().expect("replay continues");
    drop(fail);
    assert!(
        kept_journal.is_file(),
        "a non-2/3 attribute failure keeps the record"
    );
    assert_ne!(attribute_mask(&kept) & 1, 0);
    assert!(!continued_journal.exists(), "later records still run");
    assert_eq!(attribute_mask(&continued) & 1, 0);
    repair_abandoned_acl_journals().expect("retry kept");
    assert!(!kept_journal.exists());
    assert_eq!(attribute_mask(&kept) & 1, 0);

    let missing = dir.path().join("gone.txt");
    std::fs::write(&missing, b"keep").expect("gone");
    let missing_before = attribute_mask(&missing);
    let missing_sd = file_dacl_bytes(&missing).expect("gone sd");
    set_file_attributes_path(&missing, missing_before | 1).expect("gone bit");
    let gone_journal = acl_journal::write(
        dead,
        3,
        &wide_path(&missing),
        SE_FILE_OBJECT,
        &missing_sd,
        Some(missing_before),
    )
    .expect("gone journal");
    let fail = fail_next_file_attributes(2);
    repair_abandoned_acl_journals().expect("win32 2 is forgotten");
    drop(fail);
    assert!(
        !gone_journal.exists(),
        "win32 2 deletes the record so replay can continue"
    );
}

#[cfg(test)]
#[test]
fn reparse_journal_forgets_temp_open_denied() {
    let _lock = hold_acl_journal_test_lock().expect("journal lock");
    let dir = platform_temp_dir().join(format!("workpen-fr-reparse-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp");
    let target = dir.join("target");
    std::fs::create_dir(&target).expect("target");
    let link = dir.join("link");
    std::os::windows::fs::symlink_dir(&target, &link).expect("link");
    let original = file_dacl_bytes(&link).expect("sd");
    let (dead, _cmd) = dead_cmd_pid();
    let wide = wide_path(&link);
    let dacl = acl_journal::write(dead, 2, &wide, FILE_REPARSE_NOFOLLOW, &original, None)
        .expect("dacl journal");
    let body =
        acl_journal::write(dead, 1, &wide, FILE_REPARSE_BODY, b"body", None).expect("body journal");
    let _fail = fail_reparse_opens(&dir, u32::MAX);
    repair_abandoned_acl_journals().expect("temp deny is not a startup error");
    drop(_fail);
    assert!(!dacl.exists(), "temp dacl journal is forgotten");
    assert!(!body.exists(), "temp reparse body journal is forgotten");
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(test)]
#[test]
fn reparse_journal_keeps_open_denied_outside_temp() {
    let _lock = hold_acl_journal_test_lock().expect("journal lock");
    let root = PathBuf::from(std::env::var_os("LOCALAPPDATA").expect("LOCALAPPDATA"))
        .join("workpen-fr-reparse-keep");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("keep dir");
    let file = root.join("note.txt");
    std::fs::write(&file, b"keep").expect("note");
    let original = file_dacl_bytes(&file).expect("sd");
    let (dead, _cmd) = dead_cmd_pid();
    let journal = acl_journal::write(
        dead,
        1,
        &wide_path(&file),
        FILE_REPARSE_NOFOLLOW,
        &original,
        None,
    )
    .expect("journal");
    let _fail = fail_reparse_opens(&root, u32::MAX);
    let err = repair_abandoned_acl_journals().expect_err("outside temp still reports");
    drop(_fail);
    let text = err.to_string();
    assert!(
        text.contains("open reparse point failed (win32 5)"),
        "{text}"
    );
    assert!(
        journal.is_file(),
        "a non-temp record stays for a later retry"
    );
    acl_journal::forget(&journal);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(test)]
#[test]
fn repair_keeps_the_only_attr_while_another_jail_is_live() {
    let _lock = hold_acl_journal_test_lock().expect("journal lock");
    let dir = tempfile::TempDir::new().expect("temp");
    let file = dir.path().join("note.txt");
    std::fs::write(&file, b"keep").expect("write");
    let before = attribute_mask(&file);
    let original = file_dacl_bytes(&file).expect("sd");
    set_file_attributes_path(&file, before | 1).expect("readonly");
    let (dead, _cmd) = dead_cmd_pid();
    let mut live = live_ping();
    let wide = wide_path(&file);
    let attr_journal =
        acl_journal::write(dead, 1, &wide, SE_FILE_OBJECT, &original, Some(before)).expect("attr");
    let plain_journal =
        acl_journal::write(live.id(), 2, &wide, SE_FILE_OBJECT, &original, None).expect("plain");
    repair_abandoned_acl_journals().expect("live holder");
    assert!(
        attr_journal.is_file(),
        "the only ATTR record stays while another jail is live"
    );
    assert_ne!(attribute_mask(&file) & 1, 0);
    live.kill().expect("kill");
    live.wait().expect("wait");
    repair_abandoned_acl_journals().expect("last holder");
    assert_eq!(attribute_mask(&file) & 1, 0);
    assert!(!attr_journal.exists());
    assert!(!plain_journal.exists());

    let copied = dir.path().join("copied.txt");
    std::fs::write(&copied, b"keep").expect("copied");
    let copied_before = attribute_mask(&copied);
    let copied_sd = file_dacl_bytes(&copied).expect("copied sd");
    set_file_attributes_path(&copied, copied_before | 1).expect("copied bit");
    let mut second = live_ping();
    let copied_wide = wide_path(&copied);
    let first = acl_journal::write(
        std::process::id(),
        1,
        &copied_wide,
        SE_FILE_OBJECT,
        &copied_sd,
        Some(copied_before),
    )
    .expect("first");
    let survivor = acl_journal::write(
        second.id(),
        2,
        &copied_wide,
        SE_FILE_OBJECT,
        &copied_sd,
        Some(copied_before),
    )
    .expect("survivor");
    let mut sd = ptr::null_mut();
    let got = unsafe {
        GetNamedSecurityInfoW(
            copied_wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut sd,
        )
    };
    assert_eq!(got, 0, "GetNamedSecurityInfoW {got}");
    let sd = LocalMem(sd);
    let mut present = 0i32;
    let mut dacl = ptr::null_mut();
    let mut defaulted = 0i32;
    assert_ne!(
        unsafe { GetSecurityDescriptorDacl(sd.0.cast(), &mut present, &mut dacl, &mut defaulted) },
        0
    );
    let mut guard = AclRestore {
        path: copied_wide,
        object_type: SE_FILE_OBJECT,
        _sd: sd,
        dacl,
        restored: false,
        restore_attributes: Some(copied_before),
        journal: Some(first.clone()),
        cover: None,
        revoke_sid: None,
        stamp_id: None,
        hold_since: None,
    };
    guard.restore().expect("overlap");
    assert!(guard.restored);
    assert!(
        !first.exists(),
        "a copied trailer lets the first journal go"
    );
    assert!(survivor.is_file());
    assert_ne!(
        attribute_mask(&copied) & 1,
        0,
        "the bit stays until the survivor exits"
    );
    second.kill().expect("kill survivor");
    second.wait().expect("wait survivor");
    repair_abandoned_acl_journals().expect("survivor repair");
    assert_eq!(attribute_mask(&copied) & 1, 0);
    assert!(!survivor.exists());
}

#[cfg(test)]
#[test]
fn a_directory_write_deny_journal_has_no_attr() {
    let _lock = hold_acl_journal_test_lock().expect("journal lock");
    let dir = tempfile::TempDir::new().expect("temp");
    let hooks = dir.path().join("hooks");
    std::fs::create_dir(&hooks).expect("hooks");
    let before = attribute_mask(&hooks);
    let policy = super::process_jail(dir.path(), std::iter::empty::<&Path>())
        .expect("jail")
        .with_write_deny(&hooks)
        .expect("deny");
    let user = current_user_sid().expect("user");
    let guards = grant_write_deny_aces(&policy, user_sid_handle(&user)).expect("aces");
    assert!(!guards.is_empty());
    for guard in &guards {
        let path = guard.journal.as_ref().expect("journal");
        let recorded = acl_journal::read_records()
            .into_iter()
            .find(|record| record.file == *path)
            .expect("record");
        assert!(
            recorded.attributes.is_none(),
            "a directory deny writes no ATTR"
        );
    }
    assert_eq!(attribute_mask(&hooks) & 1, before & 1);
    drop(guards);
}

#[cfg(test)]
#[test]
fn write_deny_mid_walk_restores_the_directory_and_the_first_file() {
    let _lock = hold_acl_journal_test_lock().expect("journal lock");
    let _stop = fail_write_deny_file("b.txt");
    let root = tempfile::tempdir().expect("temp");
    let denied = root.path().join("denied");
    std::fs::create_dir(&denied).expect("denied");
    let first = denied.join("a.txt");
    let second = denied.join("b.txt");
    std::fs::write(&first, b"a").expect("a");
    std::fs::write(&second, b"b").expect("b");
    let sid = RestrictedSid::isolated(0x6441).expect("sid");
    let bytes = sid_byte_vec(&copy_sid_words(sid.0).expect("words")).expect("bytes");
    let before_denies = deny_aces_for_sid(&file_acl_bytes(&denied).expect("dir acl"), &bytes);
    let policy = super::process_jail(root.path(), std::iter::empty::<&Path>())
        .expect("jail")
        .with_write_deny(&denied)
        .expect("deny");
    let err = match grant_write_deny_aces(&policy, sid.0) {
        Err(err) => err,
        Ok(_) => panic!("second file must fail the grant"),
    };
    assert!(err.to_string().contains("child was not started"), "{err}");
    assert_eq!(attribute_mask(&first) & 1, 0, "the first file bit is back");
    assert_eq!(
        deny_aces_for_sid(&file_acl_bytes(&denied).expect("dir after"), &bytes),
        before_denies,
        "the directory deny ACE is back off"
    );
    assert_eq!(
        deny_aces_for_sid(&file_acl_bytes(&first).expect("file after"), &bytes),
        0
    );
}

#[cfg(test)]
#[test]
fn write_deny_directory_budget_does_not_start_the_child() {
    let _lock = hold_acl_journal_test_lock().expect("journal lock");
    let _limits = tighten_write_deny_limits(64, 1);
    let root = tempfile::tempdir().expect("temp");
    let denied = root.path().join("denied");
    std::fs::create_dir(&denied).expect("denied");
    std::fs::write(denied.join("a.txt"), b"a").expect("a");
    std::fs::write(denied.join("b.txt"), b"b").expect("b");
    let marker = root.path().join("ran.txt");
    let policy = super::process_jail(root.path(), std::iter::empty::<&Path>())
        .expect("jail")
        .with_windows_backend(crate::WindowsBackend::Token)
        .with_write_deny(&denied)
        .expect("deny");
    let mut cmd = Command::new("cmd");
    cmd.args(["/C", "echo ran> ran.txt"])
        .current_dir(root.path());
    let err = policy.run_child(cmd).expect_err("budget");
    assert!(
        err.to_string().contains("budget") && err.to_string().contains("child was not started"),
        "{err}"
    );
    assert!(
        !marker.exists(),
        "a budget failure must not start the child"
    );
    assert_eq!(
        attribute_mask(&denied.join("a.txt")) & 1,
        0,
        "the stamped file bit is back after the failed spawn"
    );
}

#[cfg(test)]
#[test]
fn write_deny_file_symlink_leaves_the_target_attributes() {
    let _lock = hold_acl_journal_test_lock().expect("journal lock");
    let root = tempfile::tempdir().expect("temp");
    let outside = root.path().join("outside.txt");
    std::fs::write(&outside, b"out").expect("outside");
    let link = root.path().join("link.txt");
    std::os::windows::fs::symlink_file(&outside, &link).expect("symlink");
    let linked = std::fs::read_link(&link).expect("link text");
    let before = attribute_mask(&outside);
    let before_bytes = std::fs::read(&outside).expect("target bytes");
    let user = current_user_sid().expect("user");
    let policy = super::process_jail(root.path(), std::iter::empty::<&Path>())
        .expect("jail")
        .with_windows_backend(crate::WindowsBackend::Token)
        .with_write_deny(&link)
        .expect("deny");
    let guards = grant_write_deny_aces(&policy, user_sid_handle(&user)).expect("apply deny");
    assert_eq!(
        attribute_mask(&outside),
        before,
        "the target attributes must stay unchanged while the link is denied"
    );
    assert_ne!(attribute_mask(&link) & 1, 0, "the link itself is read-only");
    drop(guards);
    let script = root.path().join("try.cmd");
    let log = root.path();
    std::fs::write(
        &script,
        format!(
            "echo RAN\r\nren link.txt other.txt > \"{log}\\ren-link.txt\" 2>&1\r\ncmd /c \"echo replaced> link.txt\" > \"{log}\\write-link.txt\" 2>&1\r\ndel /f /q link.txt > \"{log}\\del-link.txt\" 2>&1\r\n",
            log = log.display()
        ),
    )
    .expect("script");
    let mut cmd = Command::new("cmd");
    cmd.args(["/C", "try.cmd"]).current_dir(root.path());
    let (_applied, output) = policy.run_child_output(cmd).expect("child starts");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        text.to_ascii_lowercase().contains("ran"),
        "try.cmd did not run: {text}"
    );
    assert!(
        command_log_has(&log.join("write-link.txt"), &["access is denied"]),
        "the content write must be access denied on its own line: {}",
        command_log_text(&log.join("write-link.txt"))
    );
    assert!(
        command_log_has(
            &log.join("ren-link.txt"),
            &["access is denied", "being used by another process"]
        ),
        "ren must be access denied or a sharing violation on its own line: {}",
        command_log_text(&log.join("ren-link.txt"))
    );
    assert_eq!(
        std::fs::read(&outside).expect("target bytes"),
        before_bytes,
        "a follow of the denied name changed the target"
    );
    assert!(
        !root.path().join("other.txt").exists(),
        "ren moved the link"
    );
    let meta = std::fs::symlink_metadata(&link).expect("link was renamed or deleted");
    assert!(meta.file_type().is_symlink(), "the child replaced the link");
    assert_eq!(std::fs::read_link(&link).expect("link text"), linked);
    assert_eq!(attribute_mask(&outside), before);
}

#[cfg(test)]
#[test]
fn write_deny_file_symlink_to_a_directory_is_not_a_tunnel() {
    let _lock = hold_acl_journal_test_lock().expect("journal lock");
    let root = tempfile::tempdir().expect("temp");
    let outside_dir = root.path().join("outside-dir");
    std::fs::create_dir(&outside_dir).expect("outside dir");
    let secret = outside_dir.join("secret.txt");
    std::fs::write(&secret, b"secret").expect("secret");
    let link = root.path().join("link");
    std::os::windows::fs::symlink_file(&outside_dir, &link).expect("file symlink to a directory");
    assert_eq!(
        attribute_mask(&link) & 0x10,
        0,
        "the fixture must not have the directory attribute"
    );
    let before = attribute_mask(&outside_dir);
    let policy = super::process_jail(root.path(), std::iter::empty::<&Path>())
        .expect("jail")
        .with_windows_backend(crate::WindowsBackend::Token)
        .with_write_deny(&link)
        .expect("deny");
    let user = current_user_sid().expect("user");
    let guards = grant_write_deny_aces(&policy, user_sid_handle(&user)).expect("apply deny");
    assert_eq!(
        attribute_mask(&outside_dir),
        before,
        "the target directory attributes must stay unchanged"
    );
    drop(guards);
    let log = root.path();
    let script = root.path().join("try.cmd");
    std::fs::write(
        &script,
        format!(
            "echo RAN\r\ncmd /c \"echo tunnel>> link\\secret.txt\" > \"{log}\\write-secret.txt\" 2>&1\r\ncmd /c \"echo created> link\\new.txt\" > \"{log}\\write-new.txt\" 2>&1\r\n",
            log = log.display()
        ),
    )
    .expect("script");
    let mut cmd = Command::new("cmd");
    cmd.args(["/C", "try.cmd"]).current_dir(root.path());
    let (_applied, output) = policy.run_child_output(cmd).expect("child starts");
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        text.to_ascii_lowercase().contains("ran"),
        "try.cmd did not run: {text} {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        command_log_has(&log.join("write-secret.txt"), &["access is denied"]),
        "a write through the file symlink must be access denied: {}",
        command_log_text(&log.join("write-secret.txt"))
    );
    assert!(
        command_log_has(&log.join("write-new.txt"), &["access is denied"]),
        "a create through the file symlink must be access denied: {}",
        command_log_text(&log.join("write-new.txt"))
    );
    assert_eq!(std::fs::read(&secret).expect("secret"), b"secret");
    assert!(
        !outside_dir.join("new.txt").exists(),
        "the file symlink created a file in the target directory"
    );
    assert_eq!(attribute_mask(&outside_dir), before);
}

#[cfg(test)]
fn command_log_text(path: &Path) -> String {
    std::fs::read(path)
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_else(|_| format!("missing {}", path.display()))
}

#[cfg(test)]
fn command_log_has(path: &Path, needles: &[&str]) -> bool {
    let text = command_log_text(path).to_ascii_lowercase();
    !text.is_empty() && needles.iter().any(|needle| text.contains(needle))
}

#[cfg(test)]
fn reparse_sink_dirs() -> Vec<PathBuf> {
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir(platform_temp_dir()) else {
        return found;
    };
    for entry in entries.flatten() {
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with("workpen-reparse-")
            && entry.path().is_dir()
        {
            found.push(entry.path());
        }
    }
    found.sort();
    found
}

#[cfg(test)]
#[test]
fn write_deny_reparse_child_still_starts() {
    let _lock = hold_acl_journal_test_lock().expect("journal lock");
    let root = tempfile::tempdir().expect("temp");
    let denied = root.path().join("denied");
    std::fs::create_dir(&denied).expect("denied");
    let outside = root.path().join("outside.txt");
    std::fs::write(&outside, b"out").expect("outside");
    let link = denied.join("link.txt");
    std::os::windows::fs::symlink_file(&outside, &link).expect("symlink");
    let linked = std::fs::read_link(&link).expect("link text");
    let outside_dir = root.path().join("outside-dir");
    std::fs::create_dir(&outside_dir).expect("outside dir");
    let secret = outside_dir.join("secret.txt");
    std::fs::write(&secret, b"secret").expect("secret");
    let junc = denied.join("junc");
    std::os::windows::fs::symlink_dir(&outside_dir, &junc).expect("directory reparse");
    let junc_target = std::fs::read_link(&junc).expect("junc text");
    let nested = denied.join("nested");
    std::fs::create_dir(&nested).expect("nested");
    let inside = nested.join("inside.txt");
    std::fs::write(&inside, b"inside").expect("inside");
    let injunc = denied.join("injunc");
    std::os::windows::fs::symlink_dir(&nested, &injunc).expect("inside reparse");
    let keep = denied.join("keep.txt");
    std::fs::write(&keep, b"keep").expect("keep");
    let before = attribute_mask(&outside);
    let secret_before = attribute_mask(&secret);
    let sid = RestrictedSid::isolated(0x6650).expect("sid");
    let policy = super::process_jail(root.path(), std::iter::empty::<&Path>())
        .expect("jail")
        .with_windows_backend(crate::WindowsBackend::Token)
        .with_write_deny(&denied)
        .expect("deny");
    let guards =
        grant_write_deny_aces(&policy, sid.0).expect("a reparse child must not cancel the grant");
    assert_eq!(
        attribute_mask(&outside),
        before,
        "the outside file attributes must stay unchanged"
    );
    assert_ne!(
        attribute_mask(&keep) & 1,
        0,
        "the ordinary file is write-denied"
    );
    assert_ne!(
        attribute_mask(&link) & 1,
        0,
        "the symlink name is not writable"
    );
    assert_eq!(
        attribute_mask(&secret),
        secret_before,
        "an outside directory target must not be stamped"
    );
    assert_ne!(
        attribute_mask(&inside) & 1,
        0,
        "a directory reparse inside the denied tree stamps that file"
    );
    drop(guards);
    let script = denied.join("try.cmd");
    let log = root.path();
    std::fs::write(
        &script,
        format!(
            "echo RAN\r\n\
             cmd /c \"echo nope> keep.txt\" > \"{log}\\write-keep.txt\" 2>&1\r\n\
             cmd /c \"echo replaced> link.txt\" > \"{log}\\write-link.txt\" 2>&1\r\n\
             cmd /c \"echo tunnel>> junc\\secret.txt\" > \"{log}\\write-secret.txt\" 2>&1\r\n\
             cmd /c \"echo created> junc\\new.txt\" > \"{log}\\write-new.txt\" 2>&1\r\n\
             cmd /c \"echo more>> injunc\\inside.txt\" > \"{log}\\write-inside.txt\" 2>&1\r\n\
             ren link.txt other.txt > \"{log}\\ren-link.txt\" 2>&1\r\n\
             ren junc junc-renamed > \"{log}\\ren-junc.txt\" 2>&1\r\n\
             del /f /q link.txt > \"{log}\\del-link.txt\" 2>&1\r\n",
            log = log.display()
        ),
    )
    .expect("script");
    let mut cmd = Command::new("cmd");
    cmd.args(["/C", "try.cmd"]).current_dir(&denied);
    let (_applied, output) = policy.run_child_output(cmd).expect("child starts");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        text.to_ascii_lowercase().contains("ran"),
        "try.cmd did not run: {text}"
    );
    for name in [
        "write-keep.txt",
        "write-link.txt",
        "write-secret.txt",
        "write-new.txt",
        "write-inside.txt",
    ] {
        let path = log.join(name);
        assert!(
            command_log_has(&path, &["access is denied"]),
            "{name} must be access denied on its own line: {}",
            command_log_text(&path)
        );
    }
    for name in ["ren-link.txt", "ren-junc.txt"] {
        let path = log.join(name);
        assert!(
            command_log_has(
                &path,
                &["access is denied", "being used by another process"]
            ),
            "{name} must be access denied or a sharing violation on its own line: {}",
            command_log_text(&path)
        );
    }
    assert_eq!(std::fs::read(&keep).expect("keep"), b"keep");
    assert_eq!(std::fs::read(&outside).expect("outside bytes"), b"out");
    assert_eq!(std::fs::read(&secret).expect("secret bytes"), b"secret");
    assert_eq!(std::fs::read(&inside).expect("inside bytes"), b"inside");
    assert!(
        !outside_dir.join("new.txt").exists(),
        "the junction created a file outside the denied tree"
    );
    assert!(!denied.join("other.txt").exists(), "ren moved the link");
    assert!(
        !denied.join("junc-renamed").exists(),
        "ren moved the directory reparse"
    );
    let meta = std::fs::symlink_metadata(&link).expect("symlink was renamed or deleted");
    assert!(
        meta.file_type().is_symlink(),
        "the child replaced the symlink"
    );
    assert_eq!(std::fs::read_link(&link).expect("link text"), linked);
    let junc_meta = std::fs::symlink_metadata(&junc).expect("directory reparse was renamed");
    assert!(
        junc_meta.file_type().is_symlink(),
        "the child replaced the directory reparse"
    );
    assert_eq!(std::fs::read_link(&junc).expect("junc text"), junc_target);
    assert_eq!(attribute_mask(&outside), before);
    assert_eq!(attribute_mask(&secret), secret_before);
}

#[cfg(test)]
#[test]
fn write_deny_directory_reparse_sink_is_removed_when_the_last_jail_exits() {
    let _lock = hold_acl_journal_test_lock().expect("journal lock");
    let root = tempfile::tempdir().expect("temp");
    let outside_dir = root.path().join("outside-dir");
    std::fs::create_dir(&outside_dir).expect("outside dir");
    let secret = outside_dir.join("secret.txt");
    std::fs::write(&secret, b"secret").expect("secret");
    let link = root.path().join("link");
    std::os::windows::fs::symlink_dir(&outside_dir, &link).expect("directory symlink");
    let linked = std::fs::read_link(&link).expect("link text");
    let before = reparse_sink_dirs();
    let policy = super::process_jail(root.path(), std::iter::empty::<&Path>())
        .expect("jail")
        .with_write_deny(&link)
        .expect("deny");
    let user = current_user_sid().expect("user");
    let sid = user_sid_handle(&user);
    let first = grant_write_deny_aces(&policy, sid).expect("first deny");
    let created: Vec<_> = reparse_sink_dirs()
        .into_iter()
        .filter(|path| !before.contains(path))
        .collect();
    assert!(
        !created.is_empty(),
        "the directory reparse cover should create a sink"
    );
    let second = grant_write_deny_aces(&policy, sid).expect("second deny");
    drop(first);
    for path in &created {
        assert!(
            path.is_dir(),
            "the second jail still needs the sink {}",
            path.display()
        );
    }
    drop(second);
    for path in &created {
        assert!(
            !path.exists(),
            "the last restore should remove the sink {}",
            path.display()
        );
    }
    assert_eq!(std::fs::read(&secret).expect("secret"), b"secret");
    assert_eq!(std::fs::read_link(&link).expect("link text"), linked);
}

#[cfg(test)]
#[test]
fn write_deny_reparse_sink_is_removed_when_a_dead_journal_is_repaired() {
    let _lock = hold_acl_journal_test_lock().expect("journal lock");
    let root = tempfile::tempdir().expect("temp");
    let outside_dir = root.path().join("outside-dir");
    std::fs::create_dir(&outside_dir).expect("outside dir");
    let secret = outside_dir.join("secret.txt");
    std::fs::write(&secret, b"secret").expect("secret");
    let link = root.path().join("link");
    std::os::windows::fs::symlink_dir(&outside_dir, &link).expect("directory symlink");
    let linked = std::fs::read_link(&link).expect("link text");
    let body = read_reparse_bytes(&link).expect("original reparse");
    let sink = platform_temp_dir().join(format!("workpen-reparse-dead-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&sink);
    std::fs::create_dir(&sink).expect("sink");
    let buffer = reparse_point_buffer(IO_REPARSE_TAG_SYMLINK, &sink).expect("retarget buffer");
    write_reparse_bytes(&link, &buffer).expect("retarget");
    let (dead, _cmd) = dead_cmd_pid();
    let payload = reparse_journal_bytes(&body, Some(&sink));
    let record = acl_journal::write(
        dead,
        acl_journal::next_order(),
        &wide_path(&link),
        FILE_REPARSE_BODY,
        &payload,
        None,
    )
    .expect("journal");
    repair_abandoned_acl_journals().expect("repair");
    assert!(
        sink_dir_missing(&sink),
        "repair should remove the sink {}",
        sink.display()
    );
    assert_eq!(std::fs::read_link(&link).expect("link text"), linked);
    assert_eq!(std::fs::read(&secret).expect("secret"), b"secret");
    assert!(!record.exists(), "a repaired reparse journal is deleted");
}

#[cfg(test)]
#[test]
fn two_directory_write_denies_drop_the_first_deny_ace() {
    let _lock = hold_acl_journal_test_lock().expect("journal lock");
    let root = tempfile::tempdir().expect("temp");
    let denied = root.path().join("denied");
    let nested = denied.join("sub");
    std::fs::create_dir_all(&nested).expect("sub");
    let file = nested.join("keep.txt");
    std::fs::write(&file, b"keep").expect("file");
    let direct = denied.join("a.txt");
    std::fs::write(&direct, b"a").expect("direct");
    let sid = RestrictedSid::isolated(0x6443).expect("sid");
    let bytes = sid_byte_vec(&copy_sid_words(sid.0).expect("words")).expect("bytes");
    let before_dir = deny_aces_for_sid(&file_acl_bytes(&denied).expect("dir"), &bytes);
    let before_file = deny_aces_for_sid(&file_acl_bytes(&file).expect("file"), &bytes);
    let before_direct = deny_aces_for_sid(&file_acl_bytes(&direct).expect("direct"), &bytes);
    let policy = super::process_jail(root.path(), std::iter::empty::<&Path>())
        .expect("jail")
        .with_write_deny(&denied)
        .expect("deny");
    let first = grant_write_deny_aces(&policy, sid.0).expect("first");
    let second = grant_write_deny_aces(&policy, sid.0).expect("second");
    assert_ne!(attribute_mask(&file) & 1, 0, "the nested file is read-only");
    drop(first);
    assert_ne!(
        attribute_mask(&file) & 1,
        0,
        "the second jail keeps the read-only bit"
    );
    assert!(
        deny_aces_for_sid(&file_acl_bytes(&file).expect("held"), &bytes) > before_file,
        "the live jail still has a deny ACE"
    );
    drop(second);
    assert_eq!(attribute_mask(&file) & 1, 0, "the bit is clear");
    assert_eq!(
        attribute_mask(&direct) & 1,
        0,
        "the direct file bit is clear"
    );
    assert_eq!(
        deny_aces_for_sid(&file_acl_bytes(&file).expect("file after"), &bytes),
        before_file,
        "the nested file deny ACE is gone"
    );
    assert_eq!(
        deny_aces_for_sid(&file_acl_bytes(&direct).expect("direct after"), &bytes),
        before_direct
    );
    assert_eq!(
        deny_aces_for_sid(&file_acl_bytes(&denied).expect("dir after"), &bytes),
        before_dir,
        "the directory deny ACE is gone"
    );
}

#[cfg(test)]
#[test]
fn write_deny_blocks_a_new_file_under_an_existing_subdirectory() {
    let _lock = hold_acl_journal_test_lock().expect("journal lock");
    let root = tempfile::tempdir().expect("temp");
    let denied = root.path().join("root");
    let sub = denied.join("sub");
    std::fs::create_dir_all(&sub).expect("sub");
    let existing = sub.join("keep.txt");
    std::fs::write(&existing, b"keep").expect("keep");
    // The current-user deny includes FILE_WRITE_ATTRIBUTES, so the
    // grant cannot set this bit after that ACE is on the file.
    mark_readonly_file(&existing).expect("readonly");
    let policy = super::process_jail(root.path(), std::iter::empty::<&Path>())
        .expect("jail")
        .with_write_deny(&denied)
        .expect("deny");
    let user = current_user_sid().expect("user");
    let _guards = grant_write_deny_aces(&policy, user_sid_handle(&user)).expect("aces");
    let sub_acl = file_acl_bytes(&sub).expect("sub acl");
    assert!(
        direct_deny_aces_for_sid(&sub_acl, &user) > 0,
        "an existing subdirectory needs its own deny ACE"
    );
    let created = sub.join("new.txt");
    let err = std::fs::write(&created, b"no").expect_err("root\\sub\\new.txt must fail");
    assert_eq!(
        err.kind(),
        std::io::ErrorKind::PermissionDenied,
        "root\\sub\\new.txt must be access denied, got {err}"
    );
    assert!(!created.exists(), "root\\sub\\new.txt must not be created");
    assert_eq!(
        std::fs::read(&existing).expect("read keep.txt"),
        b"keep",
        "an existing file under sub stays readable"
    );
}

#[cfg(test)]
#[test]
fn replace_stamp_revoke_keeps_a_file_read_execute_ace() {
    let dir = tempfile::tempdir().expect("temp");
    let file = dir.path().join("f0");
    std::fs::write(&file, b"old").expect("file");
    let sid = RestrictedSid::isolated(0x57A1).expect("sid");
    stamp_replace_file(&file, sid.0).expect("stamp");
    add_plain_read_ace(&file, sid.0);
    let words = copy_sid_words(sid.0).expect("words");
    let sid_bytes = sid_byte_vec(&words).expect("bytes");
    let before = acl_masks_for_sid(&file_acl_bytes(&file).expect("acl"), &sid_bytes);
    let stored = before
        .iter()
        .copied()
        .find(|mask| *mask == GENERIC_ALL || *mask == FILE_ALL_ACCESS)
        .expect("stamped mask");
    assert!(
        before.contains(&FILE_READ_EXECUTE),
        "the read allow must be present before revoke: {before:?}"
    );
    revoke_replace_aces(&file, sid.0).expect("revoke");
    let after = acl_masks_for_sid(&file_acl_bytes(&file).expect("acl"), &sid_bytes);
    assert!(
        !after.contains(&stored),
        "revoke removed {stored:#x}, left {after:?}"
    );
    assert!(
        after.contains(&FILE_READ_EXECUTE),
        "revoke must leave FILE_READ_EXECUTE: {after:?}"
    );
}

#[cfg(test)]
fn add_plain_read_ace(path: &Path, sid: Handle) {
    unsafe extern "system" {
        fn AddAce(acl: *mut u8, revision: u32, index: u32, ace: *const u8, size: u32) -> i32;
    }
    let wide = wide_path(path);
    let file = open_create_files_dir(&wide).expect("open");
    let mut dacl = ptr::null_mut();
    let mut sd = ptr::null_mut();
    let got = unsafe {
        GetSecurityInfo(
            file.0,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut sd,
        )
    };
    assert_eq!(got, 0, "GetSecurityInfo {got}");
    let _sd = LocalMem(sd);
    let mut info = AclSizeInformation {
        ace_count: 0,
        acl_bytes_in_use: 0,
        acl_bytes_free: 0,
    };
    let queried = unsafe {
        GetAclInformation(
            dacl,
            (&raw mut info).cast(),
            std::mem::size_of::<AclSizeInformation>() as Dword,
            ACL_SIZE_INFORMATION,
        )
    };
    assert_ne!(queried, 0, "GetAclInformation");
    let size = info.acl_bytes_in_use + 128;
    let mut bytes = vec![0u8; size as usize];
    assert_ne!(unsafe { InitializeAcl(bytes.as_mut_ptr(), size, 2) }, 0);
    for index in 0..info.ace_count {
        let mut ace = ptr::null_mut();
        assert_ne!(unsafe { GetAce(dacl, index, &mut ace) }, 0, "GetAce");
        let hdr = ace.cast::<u8>();
        let ace_size = unsafe { u16::from_le_bytes([*hdr.add(2), *hdr.add(3)]) } as u32;
        assert_ne!(
            unsafe { AddAce(bytes.as_mut_ptr(), 2, u32::MAX, hdr, ace_size) },
            0,
            "AddAce"
        );
    }
    assert_ne!(
        unsafe { AddAccessAllowedAce(bytes.as_mut_ptr(), 2, FILE_READ_EXECUTE, sid) },
        0,
        "AddAccessAllowedAce"
    );
    set_kernel_dacl(file.0, bytes.as_mut_ptr().cast()).expect("read ace");
}

#[cfg(test)]
fn deny_aces_for_sid(acl: &[u8], sid: &[u8]) -> usize {
    const ACCESS_DENIED_ACE_TYPE: u8 = 0x01;
    if acl.len() < 8 {
        return 0;
    }
    let count = u16::from_le_bytes([acl[4], acl[5]]) as usize;
    let mut offset = 8usize;
    let mut denies = 0usize;
    for _ in 0..count {
        if offset + 8 > acl.len() {
            break;
        }
        let ace_size = u16::from_le_bytes([acl[offset + 2], acl[offset + 3]]) as usize;
        if ace_size < 8 || offset + ace_size > acl.len() {
            break;
        }
        let ace = &acl[offset..offset + ace_size];
        if ace[0] == ACCESS_DENIED_ACE_TYPE && ace_has_sid(ace, sid) {
            denies += 1;
        }
        offset += ace_size;
    }
    denies
}

#[cfg(test)]
fn direct_deny_aces_for_sid(acl: &[u8], sid: &[u8]) -> usize {
    const ACCESS_DENIED_ACE_TYPE: u8 = 0x01;
    const INHERITED_ACE: u8 = 0x10;
    if acl.len() < 8 {
        return 0;
    }
    let count = u16::from_le_bytes([acl[4], acl[5]]) as usize;
    let mut offset = 8usize;
    let mut denies = 0usize;
    for _ in 0..count {
        if offset + 8 > acl.len() {
            break;
        }
        let ace_size = u16::from_le_bytes([acl[offset + 2], acl[offset + 3]]) as usize;
        if ace_size < 8 || offset + ace_size > acl.len() {
            break;
        }
        let ace = &acl[offset..offset + ace_size];
        if ace[0] == ACCESS_DENIED_ACE_TYPE && ace[1] & INHERITED_ACE == 0 && ace_has_sid(ace, sid)
        {
            denies += 1;
        }
        offset += ace_size;
    }
    denies
}

#[cfg(test)]
fn acl_masks_for_sid(acl: &[u8], sid: &[u8]) -> Vec<u32> {
    if acl.len() < 8 {
        return Vec::new();
    }
    let count = u16::from_le_bytes([acl[4], acl[5]]) as usize;
    let mut offset = 8usize;
    let mut masks = Vec::new();
    for _ in 0..count {
        if offset + 8 > acl.len() {
            break;
        }
        let ace_size = u16::from_le_bytes([acl[offset + 2], acl[offset + 3]]) as usize;
        if ace_size < 8 || offset + ace_size > acl.len() {
            break;
        }
        let ace = &acl[offset..offset + ace_size];
        if ace_has_sid(ace, sid) {
            masks.push(u32::from_le_bytes([ace[4], ace[5], ace[6], ace[7]]));
        }
        offset += ace_size;
    }
    masks
}

#[cfg(test)]
#[test]
fn launch_uses_native_hooks_for_a_non_msys_root() {
    let launch_src = include_str!("../../msys_mxc_launch.rs");
    let start = launch_src.find("fn launch(").expect("fn launch");
    let body = &launch_src[start..];
    let end = body.find("\nfn write_layout_page").expect("next fn");
    let body = &body[..end];
    let create_at = body.find("CreateProcessW(").expect("CreateProcessW");
    let before = &body[..create_at];
    assert!(before.contains("image_keeps_msys_hooks"), "{before}");
    let predicate = launch_src
        .find("fn image_keeps_msys_hooks")
        .expect("predicate");
    let predicate = &launch_src[predicate..predicate + 180];
    assert!(predicate.contains("path_is_msys_image"), "{predicate}");
    assert!(predicate.contains("dll_beside"), "{predicate}");
    assert!(
        launch_src.contains("let msys = image_keeps_msys_hooks(&child_path);"),
        "a brokered child must use the same MSYS predicate"
    );
    let mitigation = before
        .find("let mut mitigation")
        .expect("mitigation is chosen before CreateProcessW");
    let chosen = before[mitigation..].replace("\r\n", "\n");
    assert!(chosen.contains("HIGH_ENTROPY_ASLR_ALWAYS_OFF"), "{chosen}");
    let flat: String = chosen.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(
        flat.contains("}else{0};"),
        "native mitigation must be 0: {chosen}"
    );
    let after = &body[create_at..];
    let msys_at = after.find("if msys {").expect("msys arm");
    let after_if = &after[msys_at..];
    let else_at = after_if
        .find("} else if let Err(err) = install_native_object_hooks(")
        .expect("native arm");
    let msys_arm = &after_if[..else_at];
    let native_arm = &after_if[else_at..];
    let native_end = native_arm
        .find("let launcher_in_root")
        .expect("shared broker");
    let native_arm = &native_arm[..native_end];
    assert!(msys_arm.contains("install_hooks"), "{msys_arm}");
    assert!(msys_arm.contains("arm_map_hook"), "{msys_arm}");
    assert!(
        !msys_arm.contains("install_native_object_hooks"),
        "{msys_arm}"
    );
    assert!(
        native_arm.contains("install_native_object_hooks"),
        "{native_arm}"
    );
    assert!(!native_arm.contains("install_hooks("), "{native_arm}");
    assert!(!native_arm.contains("arm_map_hook"), "{native_arm}");
    assert!(
        after.contains("root_page + DATA_BROKER"),
        "the root broker must not be zero"
    );
    let mxc = include_str!("windows_mxc.rs");
    let run_at = mxc.find("pub fn run_mxc(").expect("run_mxc");
    let run = &mxc[run_at..];
    let run_end = run.find("\npub fn run_wslc(").expect("run_wslc");
    let run = &run[..run_end];
    assert!(run.contains("MsysLauncher::install"), "{run}");
    assert!(
        !run.contains("if msys_beside"),
        "the launcher must not be installed only when msys_beside is true: {run}"
    );
    let native_fn = launch_src
        .find("fn install_native_object_hooks")
        .expect("native hooks");
    let native_fn = &launch_src[native_fn..];
    let native_end = native_fn.find("\nfn export_rva").expect("export_rva");
    let native_fn = &native_fn[..native_end];
    assert!(native_fn.contains("dotenv_syscall_hook"), "{native_fn}");
    assert!(!native_fn.contains("node.exe"), "{native_fn}");
    assert!(native_fn.contains("NtCreateFile"), "{native_fn}");
    assert!(native_fn.contains("NtOpenFile"), "{native_fn}");
    assert!(!native_fn.contains("pipe_open_shellcode"), "{native_fn}");
    assert!(!native_fn.contains("arm_map_hook"), "{native_fn}");
    assert!(!native_fn.contains("layout_map_shellcode"), "{native_fn}");
    assert!(!native_fn.contains("install_hooks("), "{native_fn}");
    let ntdll_at = native_fn
        .find("let ntdll = module(\"ntdll.dll\")?;")
        .expect("ntdll");
    let cave_at = native_fn.find("dotenv_syscall_hook").expect("cave");
    let stubs_at = native_fn
        .find("install_kernelbase_semaphore_stubs")
        .expect("kernelbase stubs");
    assert!(
        ntdll_at < cave_at && cave_at < stubs_at,
        "the file cave is installed after ntdll is resolved and before the loader resumes"
    );
    let prep = launch_src
        .find("fn prepare_posted_child")
        .expect("prepare_posted_child");
    let prep = &launch_src[prep..];
    let prep_end = prep
        .find("\nfn align_fork_image")
        .expect("align_fork_image");
    let prep = &prep[..prep_end];
    assert_eq!(prep.matches("terminate_posted_child(child)").count(), 3);
    let helper = launch_src
        .find("fn terminate_posted_child")
        .expect("terminate_posted_child");
    let helper = &launch_src[helper..helper + 400];
    assert!(helper.contains("TerminateProcess"), "{helper}");
    assert!(helper.contains("was not terminated"), "{helper}");
    assert!(
        !native_fn.contains("install_kernelbase_semaphore_stubs(process, thread, root, sd)?"),
        "{native_fn}"
    );
    let stubs = launch_src
        .find("fn install_kernelbase_semaphore_stubs")
        .expect("semaphore stubs");
    let stubs = &launch_src[stubs..];
    let stubs_end = stubs[1..].find("\nfn ").map(|at| at + 1).expect("next fn");
    let stubs = &stubs[..stubs_end];
    let spin = stubs.find("&[0xEB, 0xFE]").expect("entry spin");
    let magic = stubs.find("0x20B").expect("pe32+");
    assert!(magic < spin, "{stubs}");
    assert!(stubs.contains("save_entry_bytes"), "{stubs}");
    let waiter = launch_src
        .find("fn clipboard_entry_waiter")
        .expect("waiter");
    let waiter = &launch_src[waiter..];
    let waiter_end = waiter[1..]
        .find("\nfn ")
        .map(|at| at + 1)
        .expect("after waiter");
    let waiter = &waiter[..waiter_end];
    let user32_at = waiter
        .find("remote_module_base(process, \"user32.dll\")")
        .expect("user32 lookup");
    let deadline = waiter
        .find("entry spin deadline before user32")
        .expect("deadline");
    assert!(user32_at < deadline, "{waiter}");
    let early = &waiter[..user32_at];
    assert!(
        early.contains("ResumeThread(thread) } == u32::MAX")
            || launch_src.contains("ResumeThread(thread) } == u32::MAX"),
        "failed resume still restores"
    );
    assert!(
        launch_src.contains(
            "0xB8, 0x05, 0x00, 0x00, 0x00, 0x65, 0x89, 0x04, 0x25, 0x68, 0x00, 0x00, 0x00, 0x31, 0xC0"
        ),
        "clipboard deny stub"
    );
    let launch_at = launch_src.find("fn launch(").expect("launch");
    let launch_fn = &launch_src[launch_at..];
    let launch_end = launch_fn[1..]
        .find("\nfn ")
        .map(|at| at + 1)
        .expect("after launch");
    let launch_fn = &launch_fn[..launch_end];
    let arm = launch_fn.find("arm_create_hook").expect("arm");
    let resume = launch_fn.rfind("ResumeThread").expect("final resume");
    assert!(arm < resume, "{launch_fn}");
    assert!(!launch_fn.contains("OpenClipboard"), "{launch_fn}");
    let hooks = launch_src.find("fn install_hooks(").expect("install_hooks");
    let hooks = &launch_src[hooks..];
    let hooks_end = hooks[1..]
        .find("\nfn ")
        .map(|at| at + 1)
        .expect("after hooks");
    let hooks = &hooks[..hooks_end];
    assert!(!hooks.contains("OpenClipboard"), "{hooks}");
    assert!(!hooks.contains("user32.dll"), "{hooks}");
    assert!(!hooks.contains("dotenv_syscall_hook"), "{hooks}");
}

/// A crashed jail can leave a clipboard deny on `WinSta0` with no
/// journal. Drop a deny ACE whose mask is only `WINSTA_ACCESSCLIPBOARD`.
#[cfg(test)]
fn clipboard_deny_indexes(bytes: &[u8]) -> Vec<u32> {
    if bytes.len() < 8 {
        return Vec::new();
    }
    let count = usize::from(u16::from_le_bytes([bytes[4], bytes[5]]));
    let mut offset = 8usize;
    let mut indexes = Vec::new();
    for index in 0..count {
        if offset + 8 > bytes.len() {
            break;
        }
        let ace_size = usize::from(u16::from_le_bytes([bytes[offset + 2], bytes[offset + 3]]));
        if ace_size < 8 || offset + ace_size > bytes.len() {
            break;
        }
        let mask = u32::from_le_bytes(bytes[offset + 4..offset + 8].try_into().unwrap());
        if bytes[offset] == 1 && mask == 4 {
            indexes.push(u32::try_from(index).unwrap_or(u32::MAX));
        }
        offset += ace_size;
    }
    indexes
}

#[cfg(test)]
fn drop_orphaned_clipboard_denies() {
    let indexes = clipboard_deny_indexes(&window_station_dacl_bytes());
    if indexes.is_empty() {
        return;
    }
    let wide = wide_os(OsStr::new("WinSta0"));
    let station = unsafe { OpenWindowStationW(wide.as_ptr(), 0, READ_CONTROL | WRITE_DAC) };
    assert!(!station.is_null(), "OpenWindowStationW");
    let mut dacl = ptr::null_mut();
    let mut sd = ptr::null_mut();
    let got = unsafe {
        GetSecurityInfo(
            station,
            SE_WINDOW_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut sd,
        )
    };
    assert_eq!(got, 0, "GetSecurityInfo window {got}");
    let _sd = LocalMem(sd);
    for index in indexes.into_iter().rev() {
        assert!(unsafe { DeleteAce(dacl, index) } != 0, "DeleteAce {index}");
    }
    let applied = unsafe {
        SetSecurityInfo(
            station,
            SE_WINDOW_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null_mut(),
        )
    };
    unsafe { CloseWindowStation(station) };
    assert_eq!(applied, 0, "SetSecurityInfo window {applied}");
}

#[cfg(test)]
fn window_station_dacl_bytes() -> Vec<u8> {
    let wide = wide_os(OsStr::new("WinSta0"));
    let station = unsafe { OpenWindowStationW(wide.as_ptr(), 0, READ_CONTROL | WRITE_DAC) };
    assert!(!station.is_null(), "OpenWindowStationW {}", unsafe {
        GetLastError()
    });
    let mut dacl = ptr::null_mut();
    let mut sd = ptr::null_mut();
    let got = unsafe {
        GetSecurityInfo(
            station,
            SE_WINDOW_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut sd,
        )
    };
    unsafe { CloseWindowStation(station) };
    assert_eq!(got, 0, "GetSecurityInfo window {got}");
    let _sd = LocalMem(sd);
    assert!(!dacl.is_null(), "window station has no DACL");
    let acl = dacl.cast::<u8>();
    let size = usize::from(unsafe { u16::from_le_bytes([*acl.add(2), *acl.add(3)]) });
    let mut bytes = vec![0u8; size];
    unsafe { ptr::copy_nonoverlapping(acl, bytes.as_mut_ptr(), size) };
    bytes
}

#[cfg(test)]
fn spawn_clipboard_probe() -> i32 {
    let dir = tempfile::TempDir::new().expect("temp");
    let out = dir.path().join("opened.txt");
    let exe = std::env::current_exe().expect("test exe");
    let status = Command::new(exe)
        .env("WORKPEN_CLIP_OUT", &out)
        .args([
            "user_clipboard_probe_helper",
            "--ignored",
            "--test-threads=1",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .expect("clipboard probe");
    assert!(status.success(), "clipboard probe {status}");
    let text = std::fs::read_to_string(&out).unwrap_or_default();
    text.trim().parse().unwrap_or(-1)
}

#[cfg(test)]
fn job_without_clipboard_limit() -> CloseOnDrop {
    let job = unsafe { CreateJobObjectW(ptr::null_mut(), ptr::null()) };
    assert!(!job.is_null(), "CreateJobObjectW");
    let job = CloseOnDrop(job);
    let mut info = JobobjectExtendedLimitInformation {
        basic_limit_information: JobobjectBasicLimitInformation {
            per_process_user_time_limit: 0,
            per_job_user_time_limit: 0,
            limit_flags: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            minimum_working_set_size: 0,
            maximum_working_set_size: 0,
            active_process_limit: 0,
            affinity: 0,
            priority_class: 0,
            scheduling_class: 0,
        },
        io_info: IoCounters {
            read_operation_count: 0,
            write_operation_count: 0,
            other_operation_count: 0,
            read_transfer_count: 0,
            write_transfer_count: 0,
            other_transfer_count: 0,
        },
        process_memory_limit: 0,
        job_memory_limit: 0,
        peak_process_memory_used: 0,
        peak_job_memory_used: 0,
    };
    let set = unsafe {
        SetInformationJobObject(
            job.0,
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            (&raw mut info).cast(),
            std::mem::size_of::<JobobjectExtendedLimitInformation>() as Dword,
        )
    };
    assert!(set != 0, "job limits");
    let mut ui = JobobjectBasicUiRestrictions {
        ui_restrictions_class: JOB_OBJECT_UILIMIT_EXITWINDOWS,
    };
    let ui_set = unsafe {
        SetInformationJobObject(
            job.0,
            JOB_OBJECT_BASIC_UI_RESTRICTIONS,
            (&raw mut ui).cast(),
            std::mem::size_of::<JobobjectBasicUiRestrictions>() as Dword,
        )
    };
    assert!(ui_set != 0, "job ui");
    job
}

/// The probe runs in a job that does not limit the clipboard. A zero
/// result is the `OpenClipboard` patch, not the job and not `WinSta0`.
#[cfg(test)]
fn spawn_hooked_clipboard_probe() -> i32 {
    let dir = tempfile::TempDir::new().expect("temp");
    let out = dir.path().join("opened.txt");
    let exe = std::env::current_exe().expect("test exe");
    let mut cmd = Command::new(&exe);
    cmd.env("WORKPEN_CLIP_OUT", &out)
        .arg("user_clipboard_probe_helper")
        .arg("--ignored")
        .arg("--test-threads=1")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let mut env = environment_block(&mut cmd);
    let mut cmdline = wide_os(OsStr::new(&format!(
        "\"{}\" user_clipboard_probe_helper --ignored --test-threads=1",
        exe.display()
    )));
    let app = wide_os(exe.as_os_str());
    let mut startup = StartupInfoW {
        cb: std::mem::size_of::<StartupInfoW>() as Dword,
        lp_reserved: ptr::null_mut(),
        lp_desktop: ptr::null_mut(),
        lp_title: ptr::null_mut(),
        dw_x: 0,
        dw_y: 0,
        dw_x_size: 0,
        dw_y_size: 0,
        dw_x_count_chars: 0,
        dw_y_count_chars: 0,
        dw_fill_attribute: 0,
        dw_flags: 0,
        w_show_window: 0,
        cb_reserved2: 0,
        lp_reserved2: ptr::null_mut(),
        h_std_input: ptr::null_mut(),
        h_std_output: ptr::null_mut(),
        h_std_error: ptr::null_mut(),
    };
    let mut info = ProcessInformation {
        h_process: ptr::null_mut(),
        h_thread: ptr::null_mut(),
        dw_process_id: 0,
        dw_thread_id: 0,
    };
    let created = unsafe {
        CreateProcessW(
            app.as_ptr(),
            cmdline.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
            0,
            DEBUG_PROCESS | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            env.as_mut_ptr().cast(),
            ptr::null(),
            &mut startup,
            &mut info,
        )
    };
    assert!(created != 0, "CreateProcessW {}", unsafe { GetLastError() });
    let process = CloseOnDrop(info.h_process);
    let thread = CloseOnDrop(info.h_thread);
    let job = job_without_clipboard_limit();
    let assigned = unsafe { AssignProcessToJobObject(job.0, process.0) };
    assert!(assigned != 0, "AssignProcessToJobObject");
    assert!(
        unsafe { ResumeThread(thread.0) } != u32::MAX,
        "ResumeThread"
    );
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let mut exited = false;
    while std::time::Instant::now() < deadline {
        let mut event: DebugEvent = unsafe { std::mem::zeroed() };
        let ok = unsafe { WaitForDebugEvent(&mut event, 500) };
        if ok == 0 {
            continue;
        }
        if event.code == LOAD_DLL_DEBUG_EVENT {
            let file = event.words[0] as usize as Handle;
            let base = event.words[1] as usize;
            maybe_deny_open_clipboard(process.0, file, base);
            close_debug_handle(file);
        } else if event.code == CREATE_PROCESS_DEBUG_EVENT {
            // Image file only. The system closes the process and the
            // initial thread when this exit is continued.
            close_debug_handle(event.words[0] as usize as Handle);
        }
        let status = if event.code == EXCEPTION_DEBUG_EVENT {
            let code = event.words[0] as u32;
            if code == STATUS_BREAKPOINT || code == STATUS_SINGLE_STEP {
                DBG_CONTINUE
            } else {
                DBG_EXCEPTION_NOT_HANDLED
            }
        } else {
            DBG_CONTINUE
        };
        let continued = unsafe { ContinueDebugEvent(event.pid, event.tid, status) };
        assert!(continued != 0, "ContinueDebugEvent");
        if event.code == EXIT_PROCESS_DEBUG_EVENT && event.pid == info.dw_process_id {
            exited = true;
            break;
        }
    }
    assert!(exited, "hooked clipboard probe did not exit");
    let text = std::fs::read_to_string(&out).unwrap_or_default();
    text.trim().parse().unwrap_or(-1)
}

#[cfg(test)]
#[test]
fn clipboard_hook_blocks_the_child_and_not_a_sibling() {
    let _ = repair_abandoned_acl_journals();
    drop_orphaned_clipboard_denies();
    let before = window_station_dacl_bytes();
    let _lock = lock_clipboard_station().expect("clipboard station");
    assert_eq!(
        spawn_hooked_clipboard_probe(),
        0,
        "hooked child opened the clipboard without a clipboard job limit"
    );
    assert_eq!(
        spawn_clipboard_probe(),
        1,
        "a process outside the job could not open the clipboard"
    );
    assert_eq!(window_station_dacl_bytes(), before, "WinSta0 DACL changed");
}

#[cfg(test)]
#[test]
fn clipboard_deny_stub_sets_access_denied() {
    let code = clipboard_deny_stub();
    let mem = unsafe { VirtualAllocEx(GetCurrentProcess(), ptr::null_mut(), 0x1000, 0x3000, 0x40) };
    assert!(!mem.is_null(), "stub alloc");
    unsafe { ptr::copy_nonoverlapping(code.as_ptr(), mem.cast(), code.len()) };
    let func: unsafe extern "system" fn(Handle) -> i32 = unsafe { std::mem::transmute(mem) };
    let opened = unsafe { func(ptr::null_mut()) };
    let err = unsafe { GetLastError() };
    unsafe { VirtualFreeEx(GetCurrentProcess(), mem, 0, 0x8000) };
    assert_eq!(opened, 0);
    assert_eq!(err, 5, "last error");
}

#[cfg(test)]
#[test]
#[ignore = "spawned by clipboard_hook_blocks_the_child_and_not_a_sibling"]
fn user_clipboard_probe_helper() {
    let Ok(path) = std::env::var("WORKPEN_CLIP_OUT") else {
        return;
    };
    #[link(name = "user32")]
    unsafe extern "system" {
        fn OpenClipboard(hwnd: Handle) -> Bool;
        fn CloseClipboard() -> Bool;
    }
    let opened = unsafe { OpenClipboard(ptr::null_mut()) };
    if opened != 0 {
        unsafe { CloseClipboard() };
    }
    std::fs::write(path, if opened == 0 { "0" } else { "1" }).expect("probe report");
}

#[cfg(test)]
#[test]
fn acl_journal_is_outside_the_workspace_grant() {
    let ws = tempfile::TempDir::new().expect("workspace");
    let policy =
        super::process_jail(ws.path(), std::iter::empty::<&std::path::Path>()).expect("policy");
    let journal = acl_journal_directory().expect("LOCALAPPDATA");
    assert!(
        !journal.starts_with(ws.path()),
        "journal {} is inside workspace {}",
        journal.display(),
        ws.path().display()
    );
    for grant in policy.grants() {
        assert_ne!(grant.path, journal);
        if grant.access == super::KernelAccess::ReadWrite {
            assert!(
                !journal.starts_with(&grant.path),
                "write grant {} contains the journal",
                grant.path.display()
            );
        }
    }
}

#[cfg(test)]
#[test]
#[ignore = "spawned by acl_journal_repairs_after_terminate"]
fn acl_journal_hold_until_killed() {
    let Ok(dir) = std::env::var("WORKPEN_ACL_HOLD") else {
        return;
    };
    let user = current_user_sid().expect("user");
    let guard = set_acl_entry(
        std::path::Path::new(&dir),
        user_sid_handle(&user),
        GENERIC_ALL,
        GRANT_ACCESS,
        NO_INHERITANCE,
    )
    .expect("ace");
    std::mem::forget(guard);
    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}

#[cfg(test)]
#[test]
fn acl_journal_repairs_after_terminate() {
    let dir = tempfile::TempDir::new().expect("temp");
    let before = file_acl_bytes(dir.path()).expect("before");
    let exe = std::env::current_exe().expect("test exe");
    let mut child = Command::new(exe)
        .env("WORKPEN_ACL_HOLD", dir.path())
        .args([
            "acl_journal_hold_until_killed",
            "--ignored",
            "--test-threads=1",
        ])
        .spawn()
        .expect("helper");
    let pid = child.id();
    let prefix = format!("{pid:010}-");
    let started = std::time::Instant::now();
    let mut ready = false;
    while started.elapsed() < Duration::from_secs(20) {
        ready = std::fs::read_dir(acl_journal_directory().expect("LOCALAPPDATA"))
            .ok()
            .into_iter()
            .flatten()
            .filter_map(|entry| entry.ok())
            .any(|entry| {
                entry.file_name().to_string_lossy().starts_with(&prefix)
                    && entry.path().extension().and_then(|ext| ext.to_str()) == Some("wpacl")
            });
        if ready {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(ready, "helper did not journal an ACL edit");
    child.kill().expect("terminate helper");
    let _ = child.wait();
    repair_abandoned_acl_journals().expect("repair killed");
    assert_eq!(file_acl_bytes(dir.path()).expect("after"), before);
    let left = std::fs::read_dir(acl_journal_directory().expect("LOCALAPPDATA"))
        .expect("journal dir")
        .filter_map(|entry| entry.ok())
        .any(|entry| entry.file_name().to_string_lossy().starts_with(&prefix));
    assert!(!left, "killed helper records are deleted");
}

#[cfg(test)]
#[test]
#[ignore = "spawned by platform_temp_grant_repairs_after_terminate"]
fn platform_temp_grant_hold_until_killed() {
    // Not `S-1-5-12`. Other tests grant that SID on the same directory.
    let sid = RestrictedSid::isolated(0x57E1).expect("isolated sid");
    let mut guards = Vec::new();
    grant_platform_temp(sid.0, &mut guards).expect("grant");
    std::mem::forget(guards);
    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}

#[cfg(test)]
fn dacl_contains_sid(path: &Path, sid: &[u8]) -> bool {
    file_dacl_bytes(path)
        .expect("dacl")
        .windows(sid.len())
        .any(|window| window == sid)
}

#[cfg(test)]
#[test]
fn platform_temp_grant_repairs_after_terminate() {
    let sid = RestrictedSid::isolated(0x57E1).expect("isolated sid");
    let raw = sid_from_key(&sid_key(sid.0).expect("key")).expect("bytes");
    let dir = platform_temp_dir();
    repair_abandoned_acl_journals().expect("baseline");
    assert!(
        !dacl_contains_sid(&dir, &raw),
        "isolated sid was already on the temp directory"
    );
    let exe = std::env::current_exe().expect("test exe");
    let mut child = Command::new(exe)
        .args([
            "platform_temp_grant_hold_until_killed",
            "--ignored",
            "--test-threads=1",
        ])
        .spawn()
        .expect("helper");
    let pid = child.id();
    let needle = format!("{pid} hold");
    let started = std::time::Instant::now();
    let mut ready = false;
    while started.elapsed() < Duration::from_secs(20) {
        ready = std::fs::read_to_string(temp_counts_path().expect("counts"))
            .unwrap_or_default()
            .contains(&needle);
        if ready {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(ready, "helper did not record a temp hold");
    assert!(
        dacl_contains_sid(&dir, &raw),
        "the allow must be on the directory"
    );
    child.kill().expect("terminate helper");
    let _ = child.wait();
    repair_abandoned_acl_journals().expect("repair killed");
    let text = std::fs::read_to_string(temp_counts_path().expect("counts")).unwrap_or_default();
    assert!(!text.contains(&needle), "dead pid hold remains: {text}");
    assert!(
        !dacl_contains_sid(&dir, &raw),
        "dead writer left the isolated sid on the temp directory"
    );
}

fn set_kernel_dacl(handle: Handle, dacl: Handle) -> Result<(), KernelError> {
    let mut sd = [0u64; 8];
    let header = sd.as_mut_ptr().cast::<u8>();
    let ok = unsafe { InitializeSecurityDescriptor(header, 1) };
    if ok == 0 {
        return Err(last_error("InitializeSecurityDescriptor"));
    }
    let ok = unsafe { SetSecurityDescriptorDacl(header, 1, dacl.cast(), 0) };
    if ok == 0 {
        return Err(last_error("SetSecurityDescriptorDacl"));
    }
    let ok = unsafe { SetKernelObjectSecurity(handle, DACL_SECURITY_INFORMATION, header.cast()) };
    if ok == 0 {
        return Err(last_error("SetKernelObjectSecurity"));
    }
    Ok(())
}

/// Test aid: the DACL is present and `SE_DACL_PROTECTED` is set.
///
/// A protected DACL does not inherit the parent directory's ACL.
/// A null DACL would allow everyone, so that is not protected.
#[cfg(test)]
pub(super) fn dacl_is_protected(path: &Path) -> Result<bool, KernelError> {
    let wide = wide_path(path);
    let mut owner = ptr::null_mut();
    let mut group = ptr::null_mut();
    let mut dacl = ptr::null_mut();
    let mut sacl = ptr::null_mut();
    let mut sd = ptr::null_mut();
    let got = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            &mut owner,
            &mut group,
            &mut dacl,
            &mut sacl,
            &mut sd,
        )
    };
    if got != 0 {
        return Err(win32_error("GetNamedSecurityInfoW owner check", got));
    }
    // SECURITY_DESCRIPTOR.Control is the u16 at offset 2.
    let control = unsafe { sd.cast::<u8>().add(2).cast::<u16>().read_unaligned() };
    let _sd = LocalMem(sd);
    Ok(!dacl.is_null() && control & 0x1000 != 0)
}

fn missing_create_files_dir(err: &KernelError) -> bool {
    let text = err.to_string();
    text.contains("open create-files directory failed (win32 2)")
        || text.contains("open create-files directory failed (win32 3)")
}

/// A deleted import or create-files directory has nothing left to revoke.
fn acl_target_already_gone(object_type: u32, err: &KernelError) -> bool {
    if no_propagate_dacl(object_type) && missing_create_files_dir(err) {
        return true;
    }
    (object_type == SE_FILE_OBJECT || object_type == FILE_REPARSE_NOFOLLOW) && win32_missing(err)
}

fn last_error(op: &str) -> KernelError {
    // SAFETY: GetLastError has no preconditions.
    let err = unsafe { GetLastError() };
    KernelError::Apply(format!("{op} failed (win32 {err})"))
}

fn win32_error(op: &str, err: Dword) -> KernelError {
    KernelError::Apply(format!("{op} failed (win32 {err})"))
}

fn wide_path(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn wide_os(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

mod nul_hook {
    include!("../../nul_hook_bytes.rs");
}

#[cfg(feature = "mxc")]
#[path = "../../descendant_hook_bytes.rs"]
mod descendant_hook;

#[cfg(test)]
thread_local! {
    static FORCE_TOKEN_UNSUPPORTED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(super) fn write_restricted_supported() -> bool {
    #[cfg(test)]
    if FORCE_TOKEN_UNSUPPORTED.with(std::cell::Cell::get) {
        return false;
    }
    static OK: OnceLock<bool> = OnceLock::new();
    *OK.get_or_init(probe_write_restricted)
}

/// Unit tests only. Integration tests link the library without `cfg(test)`.
#[cfg(test)]
pub(super) fn force_token_probe_unsupported(unsupported: bool) {
    FORCE_TOKEN_UNSUPPORTED.with(|flag| flag.set(unsupported));
}

fn probe_write_restricted() -> bool {
    let Ok(sid) = RestrictedSid::new() else {
        return false;
    };
    create_write_restricted_token(sid.0).is_ok()
}

struct Prepared {
    token: CloseOnDrop,
    job: CloseOnDrop,
    acl_guards: Vec<AclRestore>,
    _sid: RestrictedSid,
    _world: WorldSid,
    /// Inherited `NUL` handle. Not closed until the child has exited.
    nul: CloseOnDrop,
    /// Inherited volume-root handle so `dir` can query free space.
    volume: CloseOnDrop,
    /// Inherited `\Device\KsecDD` handle. `bcrypt.dll` opens it from
    /// `DllMain`, and an AppContainer is denied.
    ksec: CloseOnDrop,
    /// AppContainer package SID. Not owned. Null when this spawn has no container.
    package: Handle,
    helper: Option<PathBuf>,
    _net: Option<NetGuards>,
    wfp_skipped: bool,
    /// Directory the child may create files in. Removed after the child exits.
    jail_temp: PathBuf,
    /// Copied MSYS image in `jail_temp`. None when the program has no sibling DLL.
    private_msys: Option<PathBuf>,
}

struct NetGuards {
    _helper: windows_net::HelperFile,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum StdioCapture {
    Inherit,
    Collect,
    Forward,
}

pub(super) fn spawn_write_restricted(
    policy: &KernelPolicy,
    cmd: &mut Command,
    timeout: Option<Duration>,
) -> Result<(KernelApply, ExitStatus), KernelError> {
    let (applied, status, _, timed_out) =
        spawn_write_restricted_io(policy, cmd, timeout, StdioCapture::Inherit)?;
    if timed_out {
        return Err(KernelError::Timeout);
    }
    Ok((applied, status))
}

pub(super) fn spawn_write_restricted_output(
    policy: &KernelPolicy,
    cmd: &mut Command,
    timeout: Option<Duration>,
) -> Result<(KernelApply, std::process::Output, bool), KernelError> {
    let (applied, status, output, timed_out) =
        spawn_write_restricted_io(policy, cmd, timeout, StdioCapture::Collect)?;
    Ok((
        applied,
        output.unwrap_or_else(|| std::process::Output {
            status,
            stdout: Vec::new(),
            stderr: Vec::new(),
        }),
        timed_out,
    ))
}

pub(super) fn spawn_write_restricted_forward(
    policy: &KernelPolicy,
    cmd: &mut Command,
    timeout: Option<Duration>,
) -> Result<(KernelApply, ExitStatus, bool), KernelError> {
    let (applied, status, _, timed_out) =
        spawn_write_restricted_io(policy, cmd, timeout, StdioCapture::Forward)?;
    Ok((applied, status, timed_out))
}

fn spawn_write_restricted_io(
    policy: &KernelPolicy,
    cmd: &mut Command,
    timeout: Option<Duration>,
    capture: StdioCapture,
) -> Result<(KernelApply, ExitStatus, Option<std::process::Output>, bool), KernelError> {
    let started = Instant::now();
    let deadline = timeout.map(|limit| started + limit);
    let _deadline_guard = arm_wrap_deadline(deadline);
    let mut prepared = if policy.network_blocked() {
        if grant_deadline_hit(deadline) {
            return Err(KernelError::Timeout);
        }
        prepare_network_blocked(policy)?
    } else if let Ok(program) = resolve_program(cmd.get_program()) {
        // Network-open `run_child` uses the same read-limited container
        // as `spawn_reexec`. The write-restricted token still allows a
        // read of any file the user can open.
        prepare_reexec(policy, &program, deadline)?
    } else {
        prepare_write_restricted(policy)?
    };
    // The program and the DLLs beside it still need this package's allow
    // when that directory was not already a read root, or the network
    // helper cannot start them (win32 5).
    if policy.network_blocked()
        && !prepared.package.is_null()
        && let Ok(program) = resolve_program(cmd.get_program())
    {
        if let Err(err) = grant_program_execute(
            policy,
            &program,
            prepared.package,
            &mut prepared.acl_guards,
            deadline,
        )
        .map_err(|err| annotate_path(&program, err))
        {
            return Err(restore_prepared(prepared, err));
        }
        // After `grant_default_temp`, so the copy inherits execute.
        // `grant_program_execute` stays on the original path.
        prepared.private_msys = stage_private_msys(&mut prepared, &program)?;
    }
    let child_timeout = match remaining_after(started, timeout) {
        Ok(left) => left,
        Err(err) => return Err(restore_prepared(prepared, err)),
    };
    spawn_prepared(prepared, cmd, child_timeout, capture)
}

fn prepare_write_restricted(policy: &KernelPolicy) -> Result<Prepared, KernelError> {
    let rw_paths = rw_grant_paths(policy);
    if rw_paths.is_empty() && read_grant_paths(policy).is_empty() {
        return Err(KernelError::Apply(
            "write-restricted spawn needs a read or read-write grant".into(),
        ));
    }
    let sid = RestrictedSid::new()?;
    let world = WorldSid::new()?;
    let jail_temp = create_jail_temp()?;
    let mut acl_guards = vec![jail_temp_remove_guard(&jail_temp)];
    acl_guards.extend(grant_write_aces(policy, &rw_paths, sid.0)?);
    grant_replace_existing_files(policy, sid.0, &mut acl_guards)?;
    acl_guards.extend(grant_write_deny_aces(policy, sid.0)?);
    grant_traverse_dirs(policy, sid.0, &mut acl_guards)?;
    grant_create_dirs(policy, sid.0, &mut acl_guards)?;
    acl_guards.extend(deny_dest_aces(&dest_deny_paths(policy), world.0)?);
    acl_guards.extend(deny_dest_aces(&profile_secret_dirs(), sid.0)?);
    acl_guards.extend(allow_session_object_create(sid.0)?);
    // The clipboard block is the OpenClipboard patch. Spawn does not
    // take the window station mutex, so a second jail can start while
    // this child is still running.
    grant_default_temp(sid.0, &jail_temp, &mut acl_guards)?;
    grant_platform_temp(sid.0, &mut acl_guards)?;
    let token = create_write_restricted_token(sid.0).map_err(prefix_apply("token setup"))?;
    let job = create_kill_job().map_err(prefix_apply("job setup"))?;
    let nul = open_nul_rw()?;
    let volume = open_volume_query();
    let ksec = open_ksec();
    Ok(Prepared {
        token,
        job,
        acl_guards,
        _sid: sid,
        _world: world,
        nul,
        volume,
        ksec,
        package: ptr::null_mut(),
        helper: None,
        _net: None,
        wfp_skipped: false,
        jail_temp,
        private_msys: None,
    })
}

fn prepare_network_blocked(policy: &KernelPolicy) -> Result<Prepared, KernelError> {
    if grant_deadline_hit(None) {
        return Err(KernelError::Timeout);
    }
    let _ = take_stamp_extra_denies();
    let _clear_extras = ClearStampExtras;
    let workspace = container_anchor(policy)?;
    let helper =
        windows_net::HelperFile::install(&workspace).map_err(prefix_apply("net helper"))?;
    if grant_deadline_hit(None) {
        return Err(KernelError::Timeout);
    }
    let (package_sid, wfp_skipped) = cached_blocked_profile(helper.path())?;
    if grant_deadline_hit(None) {
        return Err(KernelError::Timeout);
    }
    let mut prepared = prepare_write_restricted(policy)?;
    if grant_deadline_hit(None) {
        return Err(restore_prepared(prepared, KernelError::Timeout));
    }
    for path in rw_grant_paths(policy) {
        if grant_deadline_hit(None) {
            return Err(restore_prepared(prepared, KernelError::Timeout));
        }
        grant_package_root(policy, &path, package_sid, &mut prepared.acl_guards)?;
    }
    prepared
        .acl_guards
        .extend(grant_write_deny_aces(policy, package_sid)?);
    grant_traverse_dirs(policy, package_sid, &mut prepared.acl_guards)?;
    grant_create_dirs(policy, package_sid, &mut prepared.acl_guards)?;
    for path in read_grant_paths(policy) {
        if let Err(err) = grant_package_read(policy, &path, package_sid, &mut prepared.acl_guards) {
            // `Drop` lists a no-stamp read tree. Timeout restore does not.
            if matches!(err, KernelError::Timeout) {
                return Err(restore_prepared(prepared, err));
            }
            return Err(err);
        }
    }
    let mut deny_paths = dest_deny_paths(policy);
    for path in take_stamp_extra_denies() {
        if !deny_paths.iter().any(|have| same_win_path(have, &path)) {
            deny_paths.push(path);
        }
    }
    prepared
        .acl_guards
        .extend(deny_dest_aces(&deny_paths, package_sid)?);
    prepared
        .acl_guards
        .extend(deny_dest_aces(&profile_secret_dirs(), package_sid)?);
    prepared.acl_guards.push(set_acl_entry(
        helper.path(),
        package_sid,
        GENERIC_ALL,
        GRANT_ACCESS,
        NO_INHERITANCE,
    )?);
    let jail_temp = prepared.jail_temp.clone();
    grant_default_temp(package_sid, &jail_temp, &mut prepared.acl_guards)?;
    grant_platform_temp(package_sid, &mut prepared.acl_guards)?;
    prepared.package = package_sid;
    prepared.wfp_skipped = wfp_skipped;
    prepared.token = wrap_appcontainer_token(prepared.token, package_sid)?;
    prepared.helper = Some(helper.path().to_path_buf());
    prepared._net = Some(NetGuards { _helper: helper });
    Ok(prepared)
}

fn container_anchor(policy: &KernelPolicy) -> Result<PathBuf, KernelError> {
    if let Some(path) = rw_grant_paths(policy).into_iter().next() {
        return Ok(path);
    }
    read_grant_paths(policy)
        .into_iter()
        .next()
        .ok_or_else(|| KernelError::Apply("network deny needs a read or read-write grant".into()))
}

struct BlockedSlot {
    profile: windows_net::AppContainerProfile,
    wfp: Option<windows_net::WfpSession>,
}

// SAFETY: the profile and WFP engine are owned by this slot. The mutex
// is the only share. Drop closes them.
unsafe impl Send for BlockedSlot {}

static BLOCKED: Mutex<Option<BlockedSlot>> = Mutex::new(None);
static BLOCKED_CREATES: AtomicU64 = AtomicU64::new(0);

pub(super) fn appcontainer_creates() -> u32 {
    u32::try_from(BLOCKED_CREATES.load(Ordering::Relaxed)).unwrap_or(u32::MAX)
}

pub(super) fn reset_appcontainer_creates() {
    BLOCKED_CREATES.store(0, Ordering::Relaxed);
}

pub(super) fn shutdown_jail_cache() {
    let mut slot = BLOCKED.lock().unwrap_or_else(|err| err.into_inner());
    *slot = None;
}

fn cached_blocked_profile(helper: &Path) -> Result<(Handle, bool), KernelError> {
    let mut slot = BLOCKED.lock().unwrap_or_else(|err| err.into_inner());
    if let Some(existing) = slot.as_ref() {
        return Ok((existing.profile.sid(), existing.wfp.is_none()));
    }
    let pid = unsafe { GetCurrentProcessId() };
    BLOCKED_CREATES.fetch_add(1, Ordering::Relaxed);
    let profile = windows_net::AppContainerProfile::create_stable(&format!("wpnh.b.{pid}"))
        .map_err(prefix_apply("AppContainer profile"))?;
    let wfp = windows_net::WfpSession::apply(profile.sid(), helper)
        .map_err(prefix_apply("WFP package filter"))?;
    let sid = profile.sid();
    let skipped = wfp.is_none();
    *slot = Some(BlockedSlot { profile, wfp });
    Ok((sid, skipped))
}

/// Best-effort grant on the session object directory. MSYS does not
/// create `\BaseNamedObjects\msys-...` through this ACE when that
/// leaf already exists. [`allow_msys_shared_dirs`] grants the leaf.
/// A missed ACE does not fail the spawn. Do not print it. The error
/// text says the kernel apply failed, and the caller still returns
/// [`super::KernelApply::Applied`].
fn allow_session_object_create(sid: Handle) -> Result<Vec<AclRestore>, KernelError> {
    let rights = DIRECTORY_ALL_ACCESS | SECTION_ALL_ACCESS | GENERIC_ALL;
    let mut guards = Vec::new();
    for name in object_namespace_names() {
        if let Ok(guard) = grant_directory_object(&name, sid, rights) {
            guards.push(guard);
        }
    }
    Ok(guards)
}

fn object_namespace_names() -> Vec<String> {
    let mut names = vec![r"\BaseNamedObjects".to_string()];
    let mut session = 0u32;
    let ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) };
    if ok != 0 {
        names.push(format!("\\Sessions\\{session}\\BaseNamedObjects"));
    }
    names
}

fn grant_directory_object(
    name: &str,
    sid: Handle,
    rights: Dword,
) -> Result<AclRestore, KernelError> {
    let _hold = lock_msys_grant()?;
    let dir = open_object_directory(name)?;
    let mut owner = ptr::null_mut();
    let mut group = ptr::null_mut();
    let mut dacl = ptr::null_mut();
    let mut sacl = ptr::null_mut();
    let mut sd = ptr::null_mut();
    let got = unsafe {
        GetSecurityInfo(
            dir,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            &mut owner,
            &mut group,
            &mut dacl,
            &mut sacl,
            &mut sd,
        )
    };
    if got != 0 {
        unsafe { CloseHandle(dir) };
        return Err(win32_error("GetSecurityInfo", got));
    }
    let sd = LocalMem(sd);
    let mut entry = ExplicitAccessW {
        grf_access_permissions: rights,
        grf_access_mode: GRANT_ACCESS,
        // Children created in this directory inherit the ACE. An MSYS
        // leaf that already exists does not. That leaf is granted below.
        grf_inheritance: OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
        trustee: TrusteeW {
            p_multiple_trustee: ptr::null_mut(),
            multiple_trustee_operation: NO_MULTIPLE_TRUSTEE,
            trustee_form: TRUSTEE_IS_SID,
            trustee_type: TRUSTEE_IS_WELL_KNOWN_GROUP,
            ptstr_name: sid,
        },
    };
    let mut new_acl = ptr::null_mut();
    let set = unsafe { SetEntriesInAclW(1, &mut entry, dacl, &mut new_acl) };
    if set != 0 {
        unsafe { CloseHandle(dir) };
        return Err(win32_error("SetEntriesInAclW", set));
    }
    let new_acl = LocalMem(new_acl);
    let wide = wide_os(OsStr::new(name));
    let revoke_sid = Some(sid_bytes(sid)?);
    let journal =
        journal_saved_dacl_sid(&wide, SE_KERNEL_OBJECT, sd.0, None, revoke_sid.as_deref())?;
    let applied = unsafe {
        SetSecurityInfo(
            dir,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            new_acl.0,
            ptr::null_mut(),
        )
    };
    unsafe { CloseHandle(dir) };
    if applied != 0 {
        if let Some(path) = &journal {
            acl_journal::forget(path);
        }
        return Err(win32_error("SetSecurityInfo", applied));
    }
    Ok(AclRestore {
        path: wide,
        object_type: SE_KERNEL_OBJECT,
        _sd: sd,
        dacl,
        restored: false,
        restore_attributes: None,
        journal,
        cover: None,
        revoke_sid,
        stamp_id: None,
        hold_since: None,
    })
}

fn open_directory_for_dacl(name: &str) -> Result<Handle, KernelError> {
    match open_directory_status(name, 0x0006_0000) {
        Ok(dir) => Ok(dir),
        Err(status) if status == STATUS_ACCESS_DENIED => {
            take_directory_ownership(name)?;
            open_directory_status(name, 0x0006_0000).map_err(|status| {
                KernelError::Apply(format!(
                    "NtOpenDirectoryObject {name} after ownership failed (ntstatus {status:#x})"
                ))
            })
        }
        Err(status) => Err(KernelError::Apply(format!(
            "NtOpenDirectoryObject {name} failed (ntstatus {status:#x})"
        ))),
    }
}

fn relax_child_bno(process: Handle, restricted: Handle, world: Handle) {
    let mut token = ptr::null_mut();
    let opened = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) };
    if opened == 0 {
        eprintln!(
            "workpen: msys bno token failed: {}",
            last_error("OpenProcessToken")
        );
        return;
    }
    let token = CloseOnDrop(token);
    let mut bytes = 0u32;
    unsafe {
        GetTokenInformation(token.0, 44, ptr::null_mut(), 0, &mut bytes);
    }
    if bytes < 16 {
        eprintln!("workpen: msys bno query size={bytes} win32 {}", unsafe {
            GetLastError()
        });
        return;
    }
    let mut buf = vec![0u8; bytes as usize];
    let ok =
        unsafe { GetTokenInformation(token.0, 44, buf.as_mut_ptr().cast(), bytes, &mut bytes) };
    if ok == 0 {
        eprintln!(
            "workpen: msys bno query failed: {}",
            last_error("GetTokenInformation TokenBnoIsolation")
        );
        return;
    }
    let prefix = unsafe { buf.as_ptr().cast::<*mut u16>().read() };
    let enabled = unsafe { *buf.as_ptr().add(8) };
    if prefix.is_null() {
        return;
    }
    let mut len = 0usize;
    while unsafe { *prefix.add(len) } != 0 && len < 512 {
        len += 1;
    }
    let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(prefix, len) });
    if enabled != 0 && !text.is_empty() {
        let mut session = 0u32;
        let session_ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) };
        let mut paths = vec![text.clone()];
        if session_ok != 0 {
            paths.push(format!(r"\Sessions\{session}\BaseNamedObjects\{text}"));
        }
        paths.push(format!(r"\BaseNamedObjects\{text}"));
        for path in paths {
            match null_directory_dacl(&path, restricted, world) {
                Ok(_) => {}
                Err(err) => eprintln!("workpen: msys bno dacl skipped: {path}: {err}"),
            }
        }
    }
}

/// Replace this object directory's DACL with null.
/// Do not call this on `\BaseNamedObjects` itself.
fn null_directory_dacl(
    name: &str,
    _restricted: Handle,
    _world: Handle,
) -> Result<Option<AclRestore>, KernelError> {
    let _hold = lock_msys_grant()?;
    let dir = open_directory_for_dacl(name)?;
    let mut owner = ptr::null_mut();
    let mut group = ptr::null_mut();
    let mut dacl = ptr::null_mut();
    let mut sacl = ptr::null_mut();
    let mut sd = ptr::null_mut();
    let got = unsafe {
        GetSecurityInfo(
            dir,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            &mut owner,
            &mut group,
            &mut dacl,
            &mut sacl,
            &mut sd,
        )
    };
    if got != 0 {
        unsafe { CloseHandle(dir) };
        return Err(win32_error("GetSecurityInfo", got));
    }
    let sd = LocalMem(sd);
    // DACL_SECURITY_INFORMATION plus a null DACL pointer installs a
    // null DACL. The earliest live journal is the original descriptor.
    let wide = wide_os(OsStr::new(name));
    let (restore_sd, restore_dacl) = if let Some(bytes) = earliest_live_saved_sd(&wide) {
        let mem = sd_local(&bytes)?;
        let saved = dacl_from_mem(&mem)?;
        (mem, saved)
    } else if dacl.is_null() {
        (sd, ptr::null_mut())
    } else {
        let saved = dacl_from_mem(&sd)?;
        (sd, saved)
    };
    let journal = journal_saved_dacl(&wide, SE_KERNEL_OBJECT, restore_sd.0, None)?;
    let applied = unsafe {
        SetSecurityInfo(
            dir,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    unsafe { CloseHandle(dir) };
    if applied != 0 {
        if let Some(path) = &journal {
            acl_journal::forget(path);
        }
        return Err(win32_error("SetSecurityInfo null DACL", applied));
    }
    Ok(Some(AclRestore {
        path: wide,
        object_type: SE_KERNEL_OBJECT,
        _sd: restore_sd,
        dacl: restore_dacl,
        restored: false,
        restore_attributes: None,
        journal,
        cover: None,
        revoke_sid: None,
        stamp_id: None,
        hold_since: None,
    }))
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

const _: () = assert!(std::mem::offset_of!(UnicodeString, buffer) == 8);

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: Handle,
    object_name: *mut UnicodeString,
    attributes: u32,
    security_descriptor: *mut core::ffi::c_void,
    security_quality_of_service: *mut core::ffi::c_void,
}

const _: () = assert!(std::mem::offset_of!(ObjectAttributes, root_directory) == 8);
const _: () = assert!(std::mem::offset_of!(ObjectAttributes, object_name) == 0x10);
const _: () = assert!(std::mem::offset_of!(ObjectAttributes, security_descriptor) == 0x20);

#[repr(C)]
struct IoStatusBlock {
    status: usize,
    information: usize,
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtOpenDirectoryObject(
        directory_handle: *mut Handle,
        desired_access: u32,
        object_attributes: *mut ObjectAttributes,
    ) -> i32;
    fn NtCreateDirectoryObject(
        directory_handle: *mut Handle,
        desired_access: u32,
        object_attributes: *mut ObjectAttributes,
    ) -> i32;
    fn NtOpenSection(
        section_handle: *mut Handle,
        desired_access: u32,
        object_attributes: *mut ObjectAttributes,
    ) -> i32;
    fn NtOpenMutant(
        mutant_handle: *mut Handle,
        desired_access: u32,
        object_attributes: *mut ObjectAttributes,
    ) -> i32;
    fn NtQueryDirectoryObject(
        directory_handle: Handle,
        buffer: *mut core::ffi::c_void,
        length: u32,
        return_single_entry: u8,
        restart_scan: u8,
        context: *mut u32,
        return_length: *mut u32,
    ) -> i32;
    fn NtOpenFile(
        file_handle: *mut Handle,
        desired_access: u32,
        object_attributes: *mut ObjectAttributes,
        io_status_block: *mut IoStatusBlock,
        share_access: u32,
        open_options: u32,
    ) -> i32;
}

fn open_object_directory(name: &str) -> Result<Handle, KernelError> {
    // READ_CONTROL | WRITE_DAC. The DACL edit does not need directory create.
    open_directory_status(name, 0x0006_0000).map_err(|status| {
        KernelError::Apply(format!(
            "NtOpenDirectoryObject {name} failed (ntstatus {status:#x})"
        ))
    })
}

/// MSYS `get_shared_parent_dir` calls `NtCreateDirectoryObject` on
/// `\BaseNamedObjects\msys-2.0S<n>-<install key>` with `OBJ_OPENIF`.
/// Checkout's git has usually created that leaf already, with an
/// Everyone ACE that does not name the restricted SID, so a grant on
/// the parent directory still returns `0xC0000022`.
fn msys_leaf_name(program: &Path) -> Result<Option<String>, KernelError> {
    let Some(dll) = msys_dll_beside(program) else {
        return Ok(None);
    };
    let nt_path = msys_install_nt_path(&dll)?;
    let hash = hash_path_name(0, &nt_path);
    let shared_id = msys_shared_id(&dll).unwrap_or_else(|| "msys-2.0S5".to_string());
    Ok(Some(format!("{shared_id}-{hash:016x}")))
}

fn allow_msys_shared_dirs(
    program: &Path,
    restricted: Handle,
    world: Handle,
    package: Handle,
    guards: &mut Vec<AclRestore>,
) -> Result<(), KernelError> {
    let Some(leaf) = msys_leaf_name(program)? else {
        return Ok(());
    };
    #[cfg(test)]
    if TEST_MSYS_LEAF_FAIL.with(|cell| cell.get()) {
        return Err(msys_leaf_grant_test_failure());
    }
    ensure_msys_shared_dir(
        &format!(r"\BaseNamedObjects\{leaf}"),
        restricted,
        world,
        package,
    )
    .map_err(msys_grant_failed)?;
    let mut session = 0u32;
    let ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) };
    if ok != 0 && session != 0 {
        // The session link may be absent. The global leaf above succeeded.
        if let Err(err) = ensure_msys_shared_dir(
            &format!(r"\Sessions\BNOLINKS\{session}\{leaf}"),
            restricted,
            world,
            package,
        ) {
            eprintln!("workpen: msys session link skipped: {err}");
        }
    }
    // `SID.1` is created in the leaf above. `Restricted` is unrelated.
    // Nulling `\BaseNamedObjects` itself breaks AppContainer tests.
    let _ = ensure_msys_shared_dir(r"\BaseNamedObjects\Restricted", restricted, world, package);
    // `Restricted` only. Restored after the child exits.
    // Do not null `\BaseNamedObjects`.
    // `sigproc_init` creates the signal pipe with `sec_user`, which
    // does not name `S-1-5-12`. The pipe device allow is restored
    // with the other guards.
    allow_signal_pipe(restricted, guards);
    for name in restricted_namespace_names() {
        match null_directory_dacl(&name, restricted, world) {
            Ok(Some(guard)) => guards.push(guard),
            Ok(None) => {}
            Err(err) => log_msys_skip(&format!("msys restricted dir skipped: {name}"), &err),
        }
    }
    Ok(())
}

/// AppContainer is denied the named-pipe device and ownership of
/// `Restricted`. Those skips are normal. Other failures still print.
fn msys_status_is_access_denied(status: i32) -> bool {
    status == 0xC000_0022_u32 as i32
}

fn msys_text_has_code(text: &str, code: &str) -> bool {
    let mut rest = text;
    while let Some(index) = rest.find(code) {
        let after = index + code.len();
        let boundary = rest[after..]
            .chars()
            .next()
            .is_none_or(|ch| !ch.is_ascii_hexdigit());
        if boundary {
            return true;
        }
        rest = &rest[index + 1..];
    }
    false
}

fn msys_skip_is_expected(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    msys_text_has_code(&lower, "win32 1300") || msys_text_has_code(&lower, "0xc0000022")
}

fn log_msys_skip(prefix: &str, err: &KernelError) {
    let text = err.to_string();
    if msys_skip_is_expected(&text) {
        return;
    }
    eprintln!("workpen: {prefix}: {text}");
}

#[cfg(test)]
#[test]
fn expected_msys_denials_stay_quiet() {
    assert!(msys_status_is_access_denied(0xC000_0022_u32 as i32));
    assert!(!msys_status_is_access_denied(0xC000_0005_u32 as i32));
    assert!(msys_skip_is_expected(
        "AdjustTokenPrivileges SeTakeOwnershipPrivilege failed (win32 1300)"
    ));
    assert!(msys_skip_is_expected(
        "npfs open skipped ntstatus 0xc0000022"
    ));
    assert!(!msys_skip_is_expected(
        "AdjustTokenPrivileges SeTakeOwnershipPrivilege failed (win32 13000)"
    ));
    assert!(!msys_skip_is_expected(
        "npfs open skipped ntstatus 0xc00000220"
    ));
    assert!(!msys_skip_is_expected(
        "CreateFileMapping shared.5, Win32 error 5"
    ));
}

fn msys_grant_failed(err: KernelError) -> KernelError {
    match err {
        KernelError::Apply(msg) => KernelError::Apply(format!("MSYS grant failed: {msg}")),
        other => other,
    }
}

fn allow_signal_pipe(restricted: Handle, guards: &mut Vec<AclRestore>) {
    let file = match open_nt_file(r"\Device\NamedPipe", 0x0006_0000, FILE_DIRECTORY_FILE) {
        Ok(file) => file,
        Err(status) => {
            if !msys_status_is_access_denied(status) {
                eprintln!("workpen: npfs open skipped ntstatus {status:#x}");
            }
            return;
        }
    };
    match grant_npfs_inherit(file, restricted) {
        Ok(Some(guard)) => guards.push(guard),
        Ok(None) => {}
        Err(err) => eprintln!("workpen: npfs inherit skipped: {err}"),
    }
}

fn open_nt_file(name: &str, access: u32, options: u32) -> Result<Handle, i32> {
    let mut wide: Vec<u16> = OsStr::new(name).encode_wide().collect();
    let bytes = u16::try_from(wide.len() * 2).unwrap_or(u16::MAX);
    let mut us = UnicodeString {
        length: bytes,
        maximum_length: bytes,
        buffer: wide.as_mut_ptr(),
    };
    let mut attrs = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: ptr::null_mut(),
        object_name: &mut us,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: ptr::null_mut(),
        security_quality_of_service: ptr::null_mut(),
    };
    let mut iosb = IoStatusBlock {
        status: 0,
        information: 0,
    };
    let mut handle = ptr::null_mut();
    let status = unsafe {
        NtOpenFile(
            &mut handle,
            access,
            &mut attrs,
            &mut iosb,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            options,
        )
    };
    if status != 0 || handle.is_null() {
        return Err(status);
    }
    Ok(handle)
}

fn grant_npfs_inherit(file: Handle, sid: Handle) -> Result<Option<AclRestore>, KernelError> {
    let result = grant_npfs_inherit_inner(file, sid);
    unsafe { CloseHandle(file) };
    result
}

fn grant_npfs_inherit_inner(file: Handle, sid: Handle) -> Result<Option<AclRestore>, KernelError> {
    let _hold = lock_msys_grant()?;
    let mut owner = ptr::null_mut();
    let mut group = ptr::null_mut();
    let mut dacl = ptr::null_mut();
    let mut sacl = ptr::null_mut();
    let mut sd = ptr::null_mut();
    let got = unsafe {
        GetSecurityInfo(
            file,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            &mut owner,
            &mut group,
            &mut dacl,
            &mut sacl,
            &mut sd,
        )
    };
    if got != 0 {
        return Err(win32_error("GetSecurityInfo", got));
    }
    let sd = LocalMem(sd);
    // A null device DACL already lets the restricted token create a
    // pipe. Replacing it would remove everyone else's access.
    if dacl.is_null() {
        return Ok(None);
    }
    let mask = GENERIC_ALL | FILE_ALL_ACCESS;
    let trustee = TrusteeW {
        p_multiple_trustee: ptr::null_mut(),
        multiple_trustee_operation: NO_MULTIPLE_TRUSTEE,
        trustee_form: TRUSTEE_IS_SID,
        trustee_type: TRUSTEE_IS_WELL_KNOWN_GROUP,
        ptstr_name: sid,
    };
    // A direct ACE covers create-in-directory. NPFS assigns the new
    // pipe's security with a null parent, so inheritance does not
    // rewrite `sec_user`. The direct ACE is the create check.
    let mut entries = [
        ExplicitAccessW {
            grf_access_permissions: mask,
            grf_access_mode: GRANT_ACCESS,
            grf_inheritance: NO_INHERITANCE,
            trustee,
        },
        ExplicitAccessW {
            grf_access_permissions: mask,
            grf_access_mode: GRANT_ACCESS,
            grf_inheritance: OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
            trustee,
        },
    ];
    let mut new_acl = ptr::null_mut();
    let set = unsafe { SetEntriesInAclW(2, entries.as_mut_ptr(), dacl, &mut new_acl) };
    if set != 0 {
        return Err(win32_error("SetEntriesInAclW", set));
    }
    let new_acl = LocalMem(new_acl);
    let wide = wide_os(OsStr::new(r"\Device\NamedPipe"));
    // Restricted is shared across jails. Last-out restores the earliest
    // saved DACL. SID-delete would drop the ACE the peer still needs.
    let (restore_sd, restore_dacl) = if let Some(bytes) = earliest_live_saved_sd(&wide) {
        let mem = sd_local(&bytes)?;
        let saved = dacl_from_mem(&mem)?;
        (mem, saved)
    } else {
        let saved = dacl_from_mem(&sd)?;
        (sd, saved)
    };
    let journal = journal_saved_dacl(&wide, NPFS_RESTORE, restore_sd.0, None)?;
    let applied = unsafe {
        SetSecurityInfo(
            file,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            new_acl.0,
            ptr::null_mut(),
        )
    };
    if applied != 0 {
        if let Some(path) = &journal {
            acl_journal::forget(path);
        }
        return Err(win32_error("SetSecurityInfo", applied));
    }
    Ok(Some(AclRestore {
        path: wide,
        object_type: NPFS_RESTORE,
        _sd: restore_sd,
        dacl: restore_dacl,
        restored: false,
        restore_attributes: None,
        journal,
        cover: None,
        revoke_sid: None,
        stamp_id: None,
        hold_since: None,
    }))
}

/// `DEBUG_EVENT` with room past the 160-byte x64 union.
#[repr(C)]
struct DebugEvent {
    code: u32,
    pid: u32,
    tid: u32,
    /// Aligns the union to 8 bytes on x64. `WaitForDebugEvent` writes it.
    #[allow(dead_code)]
    pad: u32,
    words: [u64; 32],
}

/// Handle value that is valid in `process`. A grandchild does not
/// inherit the parent's numeric value unless every `CreateProcess`
/// in between kept the handle inheritable. The duplicate is that
/// value. `local` is the fallback when this process already inherited it.
fn handle_for_child(process: Handle, local: Handle) -> Handle {
    if local.is_null() || process.is_null() {
        return local;
    }
    let mut remote = ptr::null_mut();
    let ok = unsafe { DuplicateHandle(GetCurrentProcess(), local, process, &mut remote, 0, 0, 2) };
    if ok == 0 || remote.is_null() {
        local
    } else {
        remote
    }
}

fn duplicate_handle_addr() -> Result<u64, KernelError> {
    let module_name = wide_os(OsStr::new("kernel32.dll"));
    let module = unsafe { GetModuleHandleW(module_name.as_ptr()) };
    if module.is_null() {
        return Err(last_error("GetModuleHandleW kernel32.dll"));
    }
    let duplicate = unsafe { GetProcAddress(module, c"DuplicateHandle".as_ptr().cast()) };
    if duplicate.is_null() {
        return Err(last_error("GetProcAddress DuplicateHandle"));
    }
    Ok(duplicate as u64)
}

/// Pipe-name rewrite followed by the real file syscall, after the NUL
/// duplicate check. The inherited handle values are valid in the child.
fn pipe_and_nul_hook(
    prefix: &str,
    syscall: u32,
    duplicate: u64,
    nul: u64,
    volume: u64,
    ksec: u64,
) -> Vec<u8> {
    let pipe = msys_hook::pipe_open_shellcode(prefix, syscall);
    let mut patterns = volume_nt_patterns();
    let drive_count = patterns.len();
    if ksec != 0 {
        patterns.push(r"\Device\KsecDD".encode_utf16().collect());
    }
    let mut pairs: Vec<(u64, &[u16])> = if volume == 0 {
        Vec::new()
    } else {
        patterns[..drive_count]
            .iter()
            .map(|pat| (volume, pat.as_slice()))
            .collect()
    };
    if ksec != 0 {
        pairs.push((ksec, patterns[drive_count].as_slice()));
    }
    nul_hook::nul_hook_then(duplicate, nul, &pairs, &pipe)
}

fn install_nul_create_hook(
    process: Handle,
    nul: Handle,
    volume: Handle,
    ksec: Handle,
) -> Result<(), KernelError> {
    let nul = handle_for_child(process, nul);
    let volume = handle_for_child(process, volume);
    let ksec = handle_for_child(process, ksec);
    let module_name = wide_os(OsStr::new("kernel32.dll"));
    let module = unsafe { GetModuleHandleW(module_name.as_ptr()) };
    if module.is_null() {
        return Err(last_error("GetModuleHandleW kernel32.dll"));
    }
    let duplicate = unsafe { GetProcAddress(module, c"DuplicateHandle".as_ptr().cast()) };
    if duplicate.is_null() {
        return Err(last_error("GetProcAddress DuplicateHandle"));
    }
    let mut patterns = volume_nt_patterns();
    let volume_count = patterns.len();
    if !ksec.is_null() {
        patterns.push(r"\Device\KsecDD".encode_utf16().collect());
    }
    let volume_id = if volume.is_null() { 0 } else { volume as u64 };
    let mut pairs: Vec<(u64, &[u16])> = if volume_id == 0 {
        Vec::new()
    } else {
        patterns[..volume_count]
            .iter()
            .map(|pat| (volume_id, pat.as_slice()))
            .collect()
    };
    if !ksec.is_null() {
        pairs.push((ksec as u64, patterns[volume_count].as_slice()));
    }
    // `dir` asks for the volume label and free space. Those open `C:\`
    // through NtOpenFile, which an AppContainer cannot do. NtCreateFile
    // still has to catch `NUL`.
    for export in [b"NtCreateFile\0".as_slice(), b"NtOpenFile\0".as_slice()] {
        install_file_syscall_hook(process, export, duplicate, nul, &pairs)?;
    }
    Ok(())
}

fn close_debug_handle(handle: Handle) {
    if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
        unsafe { CloseHandle(handle) };
    }
}

fn debug_image_path(file: Handle) -> Option<PathBuf> {
    if file.is_null() || file == INVALID_HANDLE_VALUE {
        return None;
    }
    let mut buf = [0u16; 1024];
    let n = unsafe { GetFinalPathNameByHandleW(file, buf.as_mut_ptr(), buf.len() as Dword, 0) };
    if n == 0 || n as usize >= buf.len() {
        return None;
    }
    Some(PathBuf::from(String::from_utf16_lossy(&buf[..n as usize])))
}

fn debug_image_is_conhost(file: Handle) -> bool {
    debug_image_path(file).is_some_and(|path| {
        path.file_name()
            .is_some_and(|name| name.eq_ignore_ascii_case("conhost.exe"))
    })
}

fn private_msys_image(file: Handle, jail_temp: &Path) -> bool {
    if debug_image_is_conhost(file) {
        return false;
    }
    let Some(path) = debug_image_path(file) else {
        return false;
    };
    path_is_under(&path, jail_temp) && msys_dll_beside(&path).is_some()
}

fn arm_private_msys_child(
    process: Handle,
    file: Handle,
    prepared: &mut Prepared,
) -> Result<(), KernelError> {
    let Some(path) = debug_image_path(file) else {
        return Err(msys_descendant_not_started());
    };
    allow_msys_shared_dirs(
        &path,
        prepared._sid.0,
        prepared._world.0,
        prepared.package,
        &mut prepared.acl_guards,
    )?;
    // The debugger handle cannot `SetSecurityInfo` this process. MSYS
    // would replace the DACL and `CreateFileMapping shared.5` returns
    // Win32 error 5. A second open still has `WRITE_DAC`.
    let opened = open_process_for_dac(process)?;
    lock_suspended_token(opened.0, prepared._sid.0, prepared.package)?;
    deny_process_write_dac(opened.0, prepared.package)?;
    let namespace = open_appcontainer_namespace(prepared.token.0, prepared.package);
    let remote_ns = duplicate_into(process, namespace.0)?;
    install_msys_creator_hooks(process, prepared._sid.0, prepared.package, remote_ns)?;
    if let Some(leaf) = msys_leaf_name(&path)? {
        grant_isolated_msys(
            process,
            &leaf,
            prepared._sid.0,
            prepared._world.0,
            prepared.package,
        )?;
    }
    // The write end of the signal pipe is opened under the original
    // name. Retarget that open the same way the MSYS root does, or
    // create reports Win32 error 2.
    if !namespace.0.is_null() {
        let duplicate = duplicate_handle_addr()?;
        let prefix = pipe_prefix_for(prepared.package);
        let nul = prepared.nul.0 as u64;
        let volume = prepared.volume.0 as u64;
        let ksec = prepared.ksec.0 as u64;
        for export in [&b"NtCreateFile\0"[..], &b"NtOpenFile\0"[..]] {
            let syscall = host_syscall(export)?;
            let code = pipe_and_nul_hook(&prefix, syscall, duplicate, nul, volume, ksec);
            retarget_ntdll_hook(process, export, &code)?;
        }
    }
    Ok(())
}

fn open_process_for_dac(process: Handle) -> Result<CloseOnDrop, KernelError> {
    unsafe extern "system" {
        fn GetProcessId(process: Handle) -> u32;
        fn OpenProcess(access: Dword, inherit: Bool, pid: Dword) -> Handle;
    }
    let pid = unsafe { GetProcessId(process) };
    if pid == 0 {
        return Err(last_error("GetProcessId"));
    }
    // `PROCESS_ALL_ACCESS`. `WRITE_DAC` is the right `SetSecurityInfo` needs.
    let opened = unsafe { OpenProcess(0x001F_FFFF, 0, pid) };
    if opened.is_null() {
        return Err(last_error("OpenProcess"));
    }
    Ok(CloseOnDrop(opened))
}

fn system_msys_descendant(file: Handle, jail_temp: &Path) -> bool {
    if debug_image_is_conhost(file) {
        return false;
    }
    let Some(path) = debug_image_path(file) else {
        return false;
    };
    let Some(dir) = path.parent() else {
        return false;
    };
    if path_is_under(dir, jail_temp) {
        return false;
    }
    dir.join("msys-2.0.dll").is_file()
}

fn process_is_wow64(process: Handle) -> bool {
    if process.is_null() {
        return false;
    }
    let mut wow64 = 0i32;
    // SAFETY: `process` is a process handle. `wow64` is a BOOL out pointer.
    let ok = unsafe { IsWow64Process(process, &mut wow64) };
    ok != 0 && wow64 != 0
}

fn hook_debugged_process(process: Handle, prepared: &Prepared) {
    if process.is_null() || process_is_wow64(process) {
        // The x64 ntdll hooks below are the parent's syscall stubs.
        // A WOW64 process maps that same ntdll. Patching it exits
        // 0xC0000005 before 32-bit cmd can print.
        return;
    }
    if let Err(err) =
        install_nul_create_hook(process, prepared.nul.0, prepared.volume.0, prepared.ksec.0)
    {
        let text = err.to_string();
        // A jump means this process was hooked earlier. That is not
        // a failed apply, and it must not kill the child.
        if text.contains("stub [e9") {
            return;
        }
        eprintln!("workpen: nul hook skipped: {err}");
    }
}

fn note_debug_exit(pid: u32) {
    let Some(path) = std::env::var_os("WORKPEN_TEST_DEBUG_EXIT") else {
        return;
    };
    let mut file = match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        Ok(file) => file,
        Err(err) => {
            eprintln!("workpen: test debug exit log: {err}");
            return;
        }
    };
    use std::io::Write;
    let _ = file.write_all(format!("exit {pid}\n").as_bytes());
}

fn continue_debug(event: &DebugEvent, status: u32) -> Result<(), KernelError> {
    let continued = unsafe { ContinueDebugEvent(event.pid, event.tid, status) };
    if continued == 0 {
        return Err(last_error("ContinueDebugEvent"));
    }
    if event.code == EXIT_PROCESS_DEBUG_EVENT {
        note_debug_exit(event.pid);
    }
    Ok(())
}

/// One retry. The first call can fail while the event is still held.
fn ensure_continued(event: &DebugEvent, status: u32) -> Result<(), KernelError> {
    match continue_debug(event, status) {
        Ok(()) => Ok(()),
        Err(_) => continue_debug(event, status),
    }
}

fn continue_debug_failed(err: &KernelError) -> bool {
    matches!(
        err,
        KernelError::Apply(msg) if msg.starts_with("ContinueDebugEvent failed")
    )
}

/// Continue `event` before the exit pump. `WaitForDebugEvent` cannot
/// run while this event is outstanding, and the caller then joins
/// pipe readers that stay open until that exit is continued.
fn release_outstanding_event(
    event: &DebugEvent,
    root_process: Handle,
    root_pid: u32,
    children: &mut Vec<DebugChild>,
    inbox: &mut DebugInbox,
) -> Result<(), KernelError> {
    ensure_continued(event, DBG_CONTINUE)?;
    let _ = finish_debugged_timeout(root_process, root_pid, children, inbox);
    close_debug_children(children, root_process, root_pid, inbox);
    Ok(())
}

struct DebugChild {
    pid: u32,
    process: Handle,
    /// `conhost` is the console host, not a jailed program.
    block_clipboard: bool,
}

/// `git.exe` under `Git\cmd` is a launcher. It starts `git-core\git.exe`,
/// and that process opens `/dev/null`. The NUL hook has to be installed
/// there before the entry point. `DEBUG_PROCESS` reports the new process
/// while it is still stopped.
struct CreateBreak {
    pid: u32,
    address: usize,
    original: u8,
    armed: bool,
}

/// `CONTEXT` fields used at a `CreateProcessW` entry breakpoint.
/// Offsets are the stable x64 `CONTEXT` layout (`Rip` at `0xF8`).
#[repr(C, align(16))]
struct ThreadCtx([u8; 1232]);

impl ThreadCtx {
    const FLAGS: u32 = 0x0010_0003;
    const FLAGS_AT: usize = 0x30;
    const EFLAGS_AT: usize = 0x44;
    const RCX_AT: usize = 0x80;
    const RDX_AT: usize = 0x88;
    const RSP_AT: usize = 0x98;
    const RIP_AT: usize = 0xF8;

    fn new() -> Self {
        let mut ctx = Self([0; 1232]);
        ctx.write_u32(Self::FLAGS_AT, Self::FLAGS);
        ctx
    }

    fn read_u32(&self, at: usize) -> u32 {
        u32::from_le_bytes(self.0[at..at + 4].try_into().unwrap())
    }

    fn write_u32(&mut self, at: usize, value: u32) {
        self.0[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn read_u64(&self, at: usize) -> u64 {
        u64::from_le_bytes(self.0[at..at + 8].try_into().unwrap())
    }

    fn write_u64(&mut self, at: usize, value: u64) {
        self.0[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
}

fn create_process_rva() -> Option<usize> {
    let module_name = wide_os(OsStr::new("kernelbase.dll"));
    let module = unsafe { GetModuleHandleW(module_name.as_ptr()) };
    if module.is_null() {
        return None;
    }
    let proc = unsafe { GetProcAddress(module, c"CreateProcessW".as_ptr().cast()) };
    if proc.is_null() {
        return None;
    }
    Some(proc as usize - module as usize)
}

/// `msys-2.0.dll` reserves `[0x800000000, 0xA00000000)` for the cygheap
/// and does not check `VirtualAlloc`. A stack or image inside that
/// window makes the reserve fail, and the next instruction writes
/// through the null pointer (`0xC0000005`). ASLR moves that occupant,
/// so a later create can land clear.
fn cygheap_window_is_free(process: Handle) -> bool {
    const START: u64 = 0x8_0000_0000;
    const END: u64 = 0xA_0000_0000;
    unsafe extern "system" {
        fn VirtualQueryEx(
            process: Handle,
            address: *const core::ffi::c_void,
            buffer: *mut u8,
            length: usize,
        ) -> usize;
    }
    let mut info = [0u8; 48];
    let n = unsafe { VirtualQueryEx(process, START as *const _, info.as_mut_ptr(), info.len()) };
    if n < 32 {
        return false;
    }
    let base = u64::from_ne_bytes(info[0..8].try_into().unwrap_or([0; 8]));
    let size = u64::from_ne_bytes(info[24..32].try_into().unwrap_or([0; 8]));
    let state = u32::from_ne_bytes(info[32..36].try_into().unwrap_or([0; 4]));
    // `MEM_FREE` is `0x10000`.
    state == 0x10000 && base <= START && base.saturating_add(size) >= END
}

/// Test hook. The first MSYS create reserves one page at the cygheap
/// base so the free hole is shorter than 8 GiB. Later creates in this
/// process stay clear and the retry can land.
fn maybe_occupy_cygheap_window(process: Handle) {
    if !test_msys_flag("WORKPEN_TEST_OCCUPY_CYGHEAP") {
        return;
    }
    static OCCUPIED: AtomicBool = AtomicBool::new(false);
    if OCCUPIED.swap(true, Ordering::Relaxed) {
        return;
    }
    // `MEM_RESERVE` is `0x2000`. `PAGE_NOACCESS` is `0x01`.
    let addr = 0x8_0000_0000u64 as *mut core::ffi::c_void;
    let got = unsafe { VirtualAllocEx(process, addr, 0x10000, 0x2000, 0x01) };
    if got.is_null() {
        eprintln!("workpen: test cygheap occupy failed");
    }
}

fn note_cygheap_release() {
    let Some(path) = std::env::var_os("WORKPEN_TEST_CYGHEAP_RELEASES") else {
        return;
    };
    let mut file = match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        Ok(file) => file,
        Err(err) => {
            eprintln!("workpen: test cygheap release log: {err}");
            return;
        }
    };
    use std::io::Write;
    let _ = file.write_all(b"released\n");
}

fn release_process_blocking_cygheap(info: &ProcessInformation) {
    note_cygheap_release();
    let mut inbox = DebugInbox::claim(info.dw_process_id);
    let mut children = Vec::new();
    let _ = finish_debugged_timeout(
        info.h_process,
        info.dw_process_id,
        &mut children,
        &mut inbox,
    );
    drop(inbox);
    close_debug_handle(info.h_process);
    close_debug_handle(info.h_thread);
}

fn process_for_pid(
    pid: u32,
    root_pid: u32,
    root_process: Handle,
    children: &[DebugChild],
) -> Handle {
    if pid == root_pid {
        return root_process;
    }
    children
        .iter()
        .find(|child| child.pid == pid)
        .map(|child| child.process)
        .unwrap_or(ptr::null_mut())
}

fn arm_kernelbase_break(process: Handle, base: usize, pid: u32, breaks: &mut Vec<CreateBreak>) {
    if breaks.iter().any(|item| item.pid == pid) {
        return;
    }
    let Some(rva) = create_process_rva() else {
        return;
    };
    let address = base.wrapping_add(rva);
    let Some(original) = read_remote_byte(process, address) else {
        return;
    };
    if original == 0xCC {
        return;
    }
    if !write_remote(process, address as *mut _, &[0xCC]) {
        return;
    }
    unsafe { FlushInstructionCache(process, address as *const _, 1) };
    breaks.push(CreateBreak {
        pid,
        address,
        original,
        armed: true,
    });
}

fn read_remote_byte(process: Handle, address: usize) -> Option<u8> {
    let mut byte = 0u8;
    let ok =
        unsafe { ReadProcessMemory(process, address as *const _, &mut byte, 1, ptr::null_mut()) };
    if ok == 0 { None } else { Some(byte) }
}

fn read_remote_wide(process: Handle, address: u64) -> Option<String> {
    if address == 0 {
        return None;
    }
    let mut units = vec![0u16; 1024];
    let ok = unsafe {
        ReadProcessMemory(
            process,
            address as *const _,
            units.as_mut_ptr().cast(),
            units.len() * 2,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return None;
    }
    let end = units
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(units.len());
    Some(String::from_utf16_lossy(&units[..end]))
}

fn write_remote_wide(process: Handle, text: &str) -> Result<u64, KernelError> {
    let mut bytes = Vec::new();
    for unit in text.encode_utf16().chain(std::iter::once(0)) {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let remote = unsafe { VirtualAllocEx(process, ptr::null_mut(), bytes.len(), 0x3000, 0x04) };
    if remote.is_null() {
        return Err(last_error("VirtualAllocEx"));
    }
    if !write_remote(process, remote, &bytes) {
        return Err(last_error("WriteProcessMemory"));
    }
    Ok(remote as u64)
}

fn open_thread_context(tid: u32) -> Result<(Handle, ThreadCtx), KernelError> {
    let thread = unsafe { OpenThread(0x001F_FFFF, 0, tid) };
    if thread.is_null() {
        return Err(last_error("OpenThread"));
    }
    let mut ctx = ThreadCtx::new();
    if unsafe { GetThreadContext(thread, ctx.0.as_mut_ptr()) } == 0 {
        unsafe { CloseHandle(thread) };
        return Err(last_error("GetThreadContext"));
    }
    Ok((thread, ctx))
}

fn system_msys_exe(text: &str, jail_temp: &Path) -> Option<PathBuf> {
    let text = text.trim().trim_matches('"');
    if text.is_empty() {
        return None;
    }
    let path = PathBuf::from(text);
    if !path.is_file() || path_is_under(&path, jail_temp) || msys_dll_beside(&path).is_none() {
        return None;
    }
    Some(path)
}

fn first_cmdline_token(line: &str) -> &str {
    let line = line.trim();
    if let Some(rest) = line.strip_prefix('"') {
        let end = rest.find('"').unwrap_or(rest.len());
        return &rest[..end];
    }
    line.split_whitespace().next().unwrap_or("")
}

fn read_remote(process: Handle, address: u64, buf: &mut [u8]) -> Result<(), KernelError> {
    let ok = unsafe {
        ReadProcessMemory(
            process,
            address as *const _,
            buf.as_mut_ptr().cast(),
            buf.len(),
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(last_error("ReadProcessMemory"));
    }
    Ok(())
}

/// `STARTUPINFOW.cbReserved2` is at offset 66 and `lpReserved2` at 72.
fn drop_cygwin_reserved(process: Handle, ctx: &ThreadCtx) -> Result<(), KernelError> {
    let rsp = ctx.read_u64(ThreadCtx::RSP_AT);
    if rsp == 0 {
        return Ok(());
    }
    let mut ptr_bytes = [0u8; 8];
    read_remote(process, rsp + 0x48, &mut ptr_bytes)?;
    let info = u64::from_le_bytes(ptr_bytes);
    if info == 0 {
        return Ok(());
    }
    if !write_remote(process, (info + 66) as *mut _, &[0, 0]) {
        return Err(last_error("WriteProcessMemory"));
    }
    if !write_remote(process, (info + 72) as *mut _, &[0u8; 8]) {
        return Err(last_error("WriteProcessMemory"));
    }
    Ok(())
}

/// `ls` is resolved inside bash, so the jail command line never names
/// `ls.exe`. Rewrite `CreateProcessW` before the system image is created.
fn redirect_create_break(
    pid: u32,
    tid: u32,
    address: usize,
    root_process: Handle,
    root_pid: u32,
    children: &[DebugChild],
    prepared: &mut Prepared,
    breaks: &mut [CreateBreak],
) -> Result<bool, KernelError> {
    let Some(item) = breaks.iter_mut().find(|item| {
        item.pid == pid
            && item.armed
            && (item.address == address || item.address.wrapping_add(1) == address)
    }) else {
        return Ok(false);
    };
    let original = item.original;
    let break_at = item.address;
    let process = process_for_pid(pid, root_pid, root_process, children);
    if process.is_null() {
        return Ok(false);
    }
    let (thread, mut ctx) = open_thread_context(tid)?;
    let rcx = ctx.read_u64(ThreadCtx::RCX_AT);
    let rdx = ctx.read_u64(ThreadCtx::RDX_AT);
    let image = read_remote_wide(process, rcx)
        .as_deref()
        .and_then(|text| system_msys_exe(text, &prepared.jail_temp))
        .or_else(|| {
            read_remote_wide(process, rdx)
                .as_deref()
                .and_then(|text| system_msys_exe(first_cmdline_token(text), &prepared.jail_temp))
        });
    let spawned_msys = image.is_some();
    if let Some(path) = image {
        let private = match stage_private_msys(prepared, &path) {
            Ok(Some(dest)) => dest,
            Ok(None) | Err(_) => {
                unsafe { CloseHandle(thread) };
                return Err(msys_descendant_not_started());
            }
        };
        let private_text = private.to_string_lossy();
        let app = write_remote_wide(process, &private_text)?;
        ctx.write_u64(ThreadCtx::RCX_AT, app);
        if let Some(line) = read_remote_wide(process, rdx) {
            let old = path.to_string_lossy();
            let replaced = if line.contains(old.as_ref()) {
                line.replace(old.as_ref(), private_text.as_ref())
            } else {
                let token = first_cmdline_token(&line);
                if token.eq_ignore_ascii_case(old.as_ref()) {
                    line.replacen(token, private_text.as_ref(), 1)
                } else {
                    format!("{private_text} {line}")
                }
            };
            let remote_line = write_remote_wide(process, &replaced)?;
            ctx.write_u64(ThreadCtx::RDX_AT, remote_line);
        }
    }
    // Cygwin passes the parent's pointer-sized spawn record in
    // `lpReserved2`. The child then fixes up that record. Force-relocate
    // puts this DLL at another base, so those pointers fault. A Windows
    // `CreateProcess` still has the working directory and the environment.
    if spawned_msys {
        if let Err(err) = drop_cygwin_reserved(process, &ctx) {
            unsafe { CloseHandle(thread) };
            return Err(err);
        }
    }
    if !write_remote(process, break_at as *mut _, &[original]) {
        unsafe { CloseHandle(thread) };
        return Err(last_error("WriteProcessMemory"));
    }
    unsafe { FlushInstructionCache(process, break_at as *const _, 1) };
    ctx.write_u64(ThreadCtx::RIP_AT, break_at as u64);
    let flags = ctx.read_u32(ThreadCtx::EFLAGS_AT) | 0x100;
    ctx.write_u32(ThreadCtx::EFLAGS_AT, flags);
    ctx.write_u32(ThreadCtx::FLAGS_AT, ThreadCtx::FLAGS);
    if unsafe { SetThreadContext(thread, ctx.0.as_ptr()) } == 0 {
        unsafe { CloseHandle(thread) };
        return Err(last_error("SetThreadContext"));
    }
    unsafe { CloseHandle(thread) };
    item.armed = false;
    Ok(true)
}

fn rearm_create_break(
    tid: u32,
    pid: u32,
    root_process: Handle,
    root_pid: u32,
    children: &[DebugChild],
    breaks: &mut [CreateBreak],
) -> bool {
    let Some(item) = breaks
        .iter_mut()
        .find(|item| item.pid == pid && !item.armed)
    else {
        return false;
    };
    let process = process_for_pid(pid, root_pid, root_process, children);
    if process.is_null() || !write_remote(process, item.address as *mut _, &[0xCC]) {
        return false;
    }
    unsafe { FlushInstructionCache(process, item.address as *const _, 1) };
    item.armed = true;
    if let Ok((thread, mut ctx)) = open_thread_context(tid) {
        let flags = ctx.read_u32(ThreadCtx::EFLAGS_AT) & !0x100;
        ctx.write_u32(ThreadCtx::EFLAGS_AT, flags);
        ctx.write_u32(ThreadCtx::FLAGS_AT, ThreadCtx::FLAGS);
        unsafe {
            SetThreadContext(thread, ctx.0.as_ptr());
            CloseHandle(thread);
        }
    }
    true
}

/// One process has one debug queue. The thread that dequeues an event
/// for another jail must hand that event over. Closing its process
/// handle makes `GetExitCodeProcess` return Win32 error 6.
struct DebugMail {
    boxes: std::sync::Mutex<std::collections::HashMap<u32, std::sync::mpsc::Sender<DebugEvent>>>,
    parked: std::sync::Mutex<Vec<DebugEvent>>,
}

fn debug_mail() -> &'static DebugMail {
    static MAIL: std::sync::OnceLock<DebugMail> = std::sync::OnceLock::new();
    MAIL.get_or_init(|| DebugMail {
        boxes: std::sync::Mutex::new(std::collections::HashMap::new()),
        parked: std::sync::Mutex::new(Vec::new()),
    })
}

struct DebugInbox {
    rx: std::sync::mpsc::Receiver<DebugEvent>,
    tx: std::sync::mpsc::Sender<DebugEvent>,
    pids: Vec<u32>,
}

impl DebugInbox {
    fn claim(pid: u32) -> Self {
        let (tx, rx) = std::sync::mpsc::channel();
        let mut inbox = Self {
            rx,
            tx,
            pids: vec![pid],
        };
        inbox.publish();
        inbox.pull_related();
        inbox
    }

    fn claim_more(&mut self, pid: u32) {
        if self.pids.contains(&pid) {
            return;
        }
        self.pids.push(pid);
        self.publish();
        self.pull_related();
    }

    fn owns(&self, pid: u32) -> bool {
        self.pids.contains(&pid)
    }

    fn publish(&self) {
        let mut boxes = debug_mail().boxes.lock().expect("debug mail");
        for pid in &self.pids {
            boxes.insert(*pid, self.tx.clone());
        }
    }

    fn pull_related(&mut self) {
        let mut parked = debug_mail().parked.lock().expect("debug parked");
        let taken: Vec<DebugEvent> = parked.drain(..).collect();
        drop(parked);
        let mut keep = Vec::new();
        let mut mine = Vec::new();
        for event in taken {
            let related = self.pids.contains(&event.pid)
                || parent_pid(event.pid).is_some_and(|parent| self.pids.contains(&parent));
            if related {
                if !self.pids.contains(&event.pid) {
                    self.pids.push(event.pid);
                }
                mine.push(event);
            } else {
                keep.push(event);
            }
        }
        if !keep.is_empty() {
            debug_mail()
                .parked
                .lock()
                .expect("debug parked")
                .extend(keep);
        }
        self.publish();
        for event in mine {
            let _ = self.tx.send(event);
        }
    }

    fn try_take(&self) -> Option<DebugEvent> {
        self.rx.try_recv().ok()
    }
}

impl Drop for DebugInbox {
    fn drop(&mut self) {
        let mut boxes = debug_mail().boxes.lock().expect("debug mail");
        for pid in &self.pids {
            boxes.remove(pid);
        }
        drop(boxes);
        while let Ok(event) = self.rx.try_recv() {
            release_foreign_debug_event(&event);
            let _ = continue_debug(&event, DBG_CONTINUE);
        }
    }
}

fn handoff_foreign_debug_event(event: DebugEvent) {
    let mail = debug_mail();
    let owner = mail
        .boxes
        .lock()
        .expect("debug mail")
        .get(&event.pid)
        .cloned();
    if let Some(tx) = owner {
        if let Err(err) = tx.send(event) {
            release_foreign_debug_event(&err.0);
            let _ = continue_debug(&err.0, DBG_CONTINUE);
        }
        return;
    }
    let parent = parent_pid(event.pid);
    let inherited =
        parent.and_then(|parent| mail.boxes.lock().expect("debug mail").get(&parent).cloned());
    if let Some(tx) = inherited {
        mail.boxes
            .lock()
            .expect("debug mail")
            .insert(event.pid, tx.clone());
        if let Err(err) = tx.send(event) {
            release_foreign_debug_event(&err.0);
            let _ = continue_debug(&err.0, DBG_CONTINUE);
        }
        return;
    }
    mail.parked.lock().expect("debug parked").push(event);
}

fn release_foreign_debug_event(event: &DebugEvent) {
    // `words[0]` is the image file for a new process or a loaded DLL.
    // A new thread's `words[0]` stays open: `ContinueDebugEvent` closes
    // it on `EXIT_THREAD_DEBUG_EVENT`, and on `EXIT_PROCESS_DEBUG_EVENT`
    // it closes every thread of that process. Closing it here frees the
    // value. The later continue then closes whatever reused it, including
    // the AppContainer namespace handle.
    if event.code == CREATE_PROCESS_DEBUG_EVENT || event.code == LOAD_DLL_DEBUG_EVENT {
        close_debug_handle(event.words[0] as usize as Handle);
    }
}

fn parent_pid(pid: u32) -> Option<u32> {
    unsafe extern "system" {
        fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> Handle;
        fn Process32FirstW(snap: Handle, entry: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(snap: Handle, entry: *mut ProcessEntry32W) -> i32;
    }
    #[repr(C)]
    struct ProcessEntry32W {
        size: u32,
        usage: u32,
        pid: u32,
        default_heap: usize,
        module_id: u32,
        threads: u32,
        parent_pid: u32,
        pri: i32,
        flags: u32,
        exe: [u16; 260],
    }
    const SNAP_PROCESS: u32 = 2;
    let snap = unsafe { CreateToolhelp32Snapshot(SNAP_PROCESS, 0) };
    if snap.is_null() || snap == INVALID_HANDLE_VALUE {
        return None;
    }
    let mut entry: ProcessEntry32W = unsafe { std::mem::zeroed() };
    entry.size = std::mem::size_of::<ProcessEntry32W>() as u32;
    let mut found = None;
    if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
        loop {
            if entry.pid == pid {
                found = Some(entry.parent_pid);
                break;
            }
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snap) };
    found
}

fn debug_event_is_ours(pid: u32, root_pid: u32, children: &[DebugChild]) -> bool {
    if pid == root_pid || children.iter().any(|child| child.pid == pid) {
        return true;
    }
    match parent_pid(pid) {
        Some(parent) => parent == root_pid || children.iter().any(|child| child.pid == parent),
        None => false,
    }
}

fn next_owned_debug_event(
    inbox: &mut DebugInbox,
    root_pid: u32,
    children: &[DebugChild],
    slice: Dword,
) -> Result<Option<DebugEvent>, KernelError> {
    let deadline = if slice == INFINITE {
        None
    } else {
        Some(std::time::Instant::now() + Duration::from_millis(u64::from(slice)))
    };
    loop {
        inbox.pull_related();
        if let Some(event) = inbox.try_take() {
            return Ok(Some(event));
        }
        let poll = match deadline {
            None => 50,
            Some(deadline) => {
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    return Ok(None);
                }
                left.as_millis().min(50).max(1) as Dword
            }
        };
        let mut event: DebugEvent = unsafe { std::mem::zeroed() };
        let ok = unsafe { WaitForDebugEvent(&mut event, poll) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_SEM_TIMEOUT {
                continue;
            }
            return Err(last_error("WaitForDebugEvent"));
        }
        if inbox.owns(event.pid) || debug_event_is_ours(event.pid, root_pid, children) {
            return Ok(Some(event));
        }
        handoff_foreign_debug_event(event);
    }
}

fn wait_debugged_root(
    root_process: Handle,
    root_pid: u32,
    prepared: &mut Prepared,
    timeout: Option<Duration>,
    started: std::time::Instant,
    inbox: &mut DebugInbox,
) -> Result<bool, KernelError> {
    let mut children: Vec<DebugChild> = Vec::new();
    let mut create_breaks: Vec<CreateBreak> = Vec::new();
    let fail_debug_wait = test_msys_flag("WORKPEN_TEST_FAIL_DEBUG_WAIT");
    loop {
        let slice = match timeout {
            None => INFINITE,
            Some(limit) => {
                let elapsed = started.elapsed();
                if elapsed >= limit {
                    break;
                }
                (limit - elapsed).as_millis().min(u32::MAX as u128 - 1) as Dword
            }
        };
        let polled = if fail_debug_wait {
            note_test_child_pid(root_pid);
            // Win32 6 is ERROR_INVALID_HANDLE. No debug event is held.
            unsafe { SetLastError(6) };
            Err(last_error("WaitForDebugEvent"))
        } else {
            next_owned_debug_event(inbox, root_pid, &children, slice)
        };
        let event = match polled {
            Ok(Some(event)) => event,
            Ok(None) => break,
            Err(err) => {
                // `TerminateProcess` on a debuggee finishes when the
                // exit event is continued. The caller joins the pipe
                // readers after this returns.
                let _ = finish_debugged_timeout(root_process, root_pid, &mut children, inbox);
                close_debug_children(&mut children, root_process, root_pid, inbox);
                return Err(err);
            }
        };
        inbox.claim_more(event.pid);
        if event.code == EXCEPTION_DEBUG_EVENT {
            let code = event.words[0] as u32;
            let address = event.words[2] as usize;
            if code == STATUS_BREAKPOINT {
                if test_msys_flag("WORKPEN_TEST_FAIL_HELD_BREAK") {
                    note_test_child_pid(root_pid);
                    let err = KernelError::Apply("held breakpoint was not continued".into());
                    release_outstanding_event(
                        &event,
                        root_process,
                        root_pid,
                        &mut children,
                        inbox,
                    )?;
                    return Err(err);
                }
                match redirect_create_break(
                    event.pid,
                    event.tid,
                    address,
                    root_process,
                    root_pid,
                    &children,
                    prepared,
                    &mut create_breaks,
                ) {
                    Ok(true) => {
                        ensure_continued(&event, DBG_CONTINUE)?;
                        continue;
                    }
                    Ok(false) => {}
                    Err(err) => {
                        release_outstanding_event(
                            &event,
                            root_process,
                            root_pid,
                            &mut children,
                            inbox,
                        )?;
                        return Err(err);
                    }
                }
            } else if code == STATUS_SINGLE_STEP
                && rearm_create_break(
                    event.tid,
                    event.pid,
                    root_process,
                    root_pid,
                    &children,
                    &mut create_breaks,
                )
            {
                ensure_continued(&event, DBG_CONTINUE)?;
                continue;
            }
        }
        let mut status = DBG_CONTINUE;
        if event.code == EXCEPTION_DEBUG_EVENT {
            let code = event.words[0] as u32;
            if code != STATUS_BREAKPOINT && code != STATUS_SINGLE_STEP {
                status = DBG_EXCEPTION_NOT_HANDLED;
            }
        } else if event.code == CREATE_PROCESS_DEBUG_EVENT {
            let file = event.words[0] as usize as Handle;
            let process = event.words[1] as usize as Handle;
            // `words[2]` is the initial thread. `ContinueDebugEvent` closes
            // it on `EXIT_THREAD_DEBUG_EVENT` or `EXIT_PROCESS_DEBUG_EVENT`.
            let _thread = event.words[2] as usize as Handle;
            // A child whose directory contains `msys-2.0.dll` is started
            // from a private copy in the jail temp, the same way the root
            // program is. That includes a `cmd.exe` root. The system image
            // is not started. `bash -c ls` lists the workspace.
            if prepared.private_msys.is_some()
                && event.pid != root_pid
                && system_msys_descendant(file, &prepared.jail_temp)
            {
                unsafe { TerminateProcess(process, 1) };
                close_debug_handle(file);
                let _ = continue_debug(&event, DBG_CONTINUE);
                let _ = finish_debugged_timeout(root_process, root_pid, &mut children, inbox);
                return Err(msys_descendant_not_started());
            }
            if event.pid != root_pid && !debug_image_is_conhost(file) {
                hook_debugged_process(process, prepared);
            }
            // The network helper hooks its MSYS child. Arming that
            // process again sees the jump that helper already wrote.
            if event.pid != root_pid
                && prepared.helper.is_none()
                && private_msys_image(file, &prepared.jail_temp)
            {
                if let Err(err) = arm_private_msys_child(process, file, prepared) {
                    // The root image was hooked before this event. A jump
                    // is that hook, not a failed apply.
                    if !err.to_string().contains("stub [e9") {
                        unsafe { TerminateProcess(process, 1) };
                        close_debug_handle(file);
                        let _ = continue_debug(&event, DBG_CONTINUE);
                        let _ =
                            finish_debugged_timeout(root_process, root_pid, &mut children, inbox);
                        return Err(err);
                    }
                }
            }
            let block_clipboard = !debug_image_is_conhost(file);
            close_debug_handle(file);
            children.push(DebugChild {
                pid: event.pid,
                process,
                block_clipboard,
            });
        } else if event.code == LOAD_DLL_DEBUG_EVENT {
            let file = event.words[0] as usize as Handle;
            let base = event.words[1] as usize;
            if let Some(path) = debug_image_path(file) {
                if path
                    .file_name()
                    .is_some_and(|name| name.eq_ignore_ascii_case("msys-2.0.dll"))
                {
                    note_mapped_msys(&path);
                }
                if path
                    .file_name()
                    .is_some_and(|name| name.eq_ignore_ascii_case("kernelbase.dll"))
                {
                    let process = process_for_pid(event.pid, root_pid, root_process, &children);
                    if !process.is_null() {
                        arm_kernelbase_break(process, base, event.pid, &mut create_breaks);
                    }
                }
            }
            if let Some(child) = children.iter().find(|child| child.pid == event.pid) {
                maybe_install_long_path(child.process, file, base);
                if child.block_clipboard {
                    maybe_deny_open_clipboard(child.process, file, base);
                }
            }
            close_debug_handle(file);
        } else if event.code == CREATE_THREAD_DEBUG_EVENT {
            // Do not close `words[0]`. See `release_foreign_debug_event`.
        } else if event.code == EXIT_PROCESS_DEBUG_EVENT
            && let Some(index) = children.iter().position(|child| child.pid == event.pid)
        {
            // `ContinueDebugEvent` for this exit closes the process and
            // thread handles from `CREATE_PROCESS_DEBUG_EVENT`. Closing
            // them here first reuses the value for a later thread.
            children.swap_remove(index);
        }
        ensure_continued(&event, status)?;
        if event.code == EXIT_PROCESS_DEBUG_EVENT && event.pid == root_pid {
            close_debug_children(&mut children, root_process, root_pid, inbox);
            return Ok(false);
        }
    }
    drop(std::mem::replace(
        &mut prepared.job,
        CloseOnDrop(ptr::null_mut()),
    ));
    let killed = finish_debugged_timeout(root_process, root_pid, &mut children, inbox);
    close_debug_children(&mut children, root_process, root_pid, inbox);
    if !killed {
        return Err(KernelError::Timeout);
    }
    Ok(true)
}

fn terminate_debugged(root_process: Handle, children: &[DebugChild]) {
    if !root_process.is_null() {
        unsafe { TerminateProcess(root_process, 1) };
    }
    for child in children {
        if child.process != root_process && !child.process.is_null() {
            unsafe { TerminateProcess(child.process, 1) };
        }
    }
}

/// Job close plus `TerminateProcess`, then pump debug events so the
/// exit can complete. Detach is not used: `DebugActiveProcessStop`
/// resumes a sleeper that has not finished its exit event.
fn finish_debugged_timeout(
    root_process: Handle,
    root_pid: u32,
    children: &mut Vec<DebugChild>,
    inbox: &mut DebugInbox,
) -> bool {
    terminate_debugged(root_process, children);
    let mut saw_exit = reap_debugged_root(root_process, root_pid, children, inbox);
    if !saw_exit {
        terminate_debugged(root_process, children);
        saw_exit = reap_debugged_root(root_process, root_pid, children, inbox);
    }
    // The exit event was continued. The process handle can still look
    // unsignaled for a moment. Returning false here becomes `Err` and
    // drops stdout that the caller must keep.
    saw_exit
}

fn reap_debugged_root(
    _root_process: Handle,
    root_pid: u32,
    children: &mut Vec<DebugChild>,
    inbox: &mut DebugInbox,
) -> bool {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut root_done = false;
    loop {
        if root_done && !children.iter().any(|child| child.pid != root_pid) {
            return true;
        }
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return false;
        }
        let slice = left.as_millis().min(u32::MAX as u128 - 1) as Dword;
        let event = match next_owned_debug_event(inbox, root_pid, children, slice.max(1)) {
            Ok(Some(event)) => event,
            _ => return false,
        };
        inbox.claim_more(event.pid);
        // Continue every event. `DBG_EXCEPTION_NOT_HANDLED` retries a
        // fault and the terminate never becomes an exit event.
        if event.code == CREATE_PROCESS_DEBUG_EVENT {
            let file = event.words[0] as usize as Handle;
            let process = event.words[1] as usize as Handle;
            // Leave the initial thread open. See `CREATE_PROCESS` above.
            let _thread = event.words[2] as usize as Handle;
            close_debug_handle(file);
            if !process.is_null() {
                unsafe { TerminateProcess(process, 1) };
            }
            children.push(DebugChild {
                pid: event.pid,
                process,
                block_clipboard: false,
            });
        } else if event.code == LOAD_DLL_DEBUG_EVENT {
            close_debug_handle(event.words[0] as usize as Handle);
        }
        if event.code == EXIT_PROCESS_DEBUG_EVENT
            && let Some(index) = children.iter().position(|child| child.pid == event.pid)
        {
            // `ContinueDebugEvent` closes the process and thread handles
            // from `CREATE_PROCESS_DEBUG_EVENT`.
            children.swap_remove(index);
        }
        if continue_debug(&event, DBG_CONTINUE).is_err() {
            return false;
        }
        if event.code == EXIT_PROCESS_DEBUG_EVENT && event.pid == root_pid {
            root_done = true;
        }
    }
}

fn close_debug_children(
    children: &mut Vec<DebugChild>,
    root_process: Handle,
    root_pid: u32,
    inbox: &mut DebugInbox,
) {
    if children.is_empty() {
        return;
    }
    // Grandchildren are still debuggees. Terminate them and continue
    // their exit so Windows closes the debug handles. Closing those
    // handles here first reuses the value.
    terminate_debugged(root_process, children);
    let _ = reap_debugged_root(root_process, root_pid, children, inbox);
    children.clear();
}

/// `GetLongPathNameW` prologue shared by kernel32 and kernelbase:
/// eight pushes, then `sub rsp, imm32`.
const LONG_PATH_PROLOGUE: [u8; 15] = [
    0x40, 0x53, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x81, 0xEC,
];
const LONG_PATH_PROLOGUE_LEN: usize = 19;

/// Hook body. `trampoline` is the original function. A zero result
/// copies the caller's path into the buffer, which is the path Git
/// already read with `GetCurrentDirectoryW`.
fn long_path_hook_bytes(trampoline: u64) -> Vec<u8> {
    let mut code = Vec::with_capacity(160);
    let mut jumps: Vec<(usize, u8)> = Vec::new();
    let jcc = |code: &mut Vec<u8>, jumps: &mut Vec<(usize, u8)>, op: u8| {
        code.push(0x0F);
        code.push(op);
        let at = code.len();
        code.extend_from_slice(&[0, 0, 0, 0]);
        jumps.push((at, op));
    };
    code.extend_from_slice(&[
        0x53, // push rbx
        0x56, // push rsi
        0x41, 0x54, // push r12
        0x48, 0x89, 0xCB, // mov rbx, rcx
        0x48, 0x89, 0xD6, // mov rsi, rdx
        0x4D, 0x89, 0xC4, // mov r12, r8
        0x48, 0x83, 0xEC, 0x20, // sub rsp, 0x20
        0x48, 0x89, 0xD9, // mov rcx, rbx
        0x48, 0x89, 0xF2, // mov rdx, rsi
        0x4D, 0x89, 0xE0, // mov r8, r12
        0x48, 0xB8,
    ]);
    code.extend_from_slice(&trampoline.to_le_bytes());
    code.extend_from_slice(&[
        0xFF, 0xD0, // call rax
        0x48, 0x83, 0xC4, 0x20, // add rsp, 0x20
        0x85, 0xC0, // test eax, eax
    ]);
    jcc(&mut code, &mut jumps, 0x85); // jnz ok
    code.extend_from_slice(&[
        0x48, 0x85, 0xDB, // test rbx, rbx
    ]);
    jcc(&mut code, &mut jumps, 0x84); // jz fail
    code.extend_from_slice(&[
        0x31, 0xC9, // xor ecx, ecx
    ]);
    let measure = code.len();
    code.extend_from_slice(&[
        0x81, 0xF9, 0xFF, 0x7F, 0x00, 0x00, // cmp ecx, 0x7fff
    ]);
    jcc(&mut code, &mut jumps, 0x83); // jae fail
    code.extend_from_slice(&[
        0x0F, 0xB7, 0x04, 0x4B, // movzx eax, word ptr [rbx+rcx*2]
        0xFF, 0xC1, // inc ecx
        0x85, 0xC0, // test eax, eax
        0x0F, 0x85,
    ]);
    let back = code.len();
    code.extend_from_slice(&[0, 0, 0, 0]);
    let rel = i32::try_from(measure as isize - (back as isize + 4)).expect("measure jump");
    code[back..back + 4].copy_from_slice(&rel.to_le_bytes());
    code.extend_from_slice(&[
        0x44, 0x39, 0xE1, // cmp ecx, r12d
    ]);
    jcc(&mut code, &mut jumps, 0x87); // ja too_small
    code.extend_from_slice(&[
        0x48, 0x85, 0xF6, // test rsi, rsi
    ]);
    jcc(&mut code, &mut jumps, 0x84); // jz fail
    code.extend_from_slice(&[
        0x31, 0xD2, // xor edx, edx
    ]);
    let copy = code.len();
    code.extend_from_slice(&[
        0x0F, 0xB7, 0x04, 0x53, // movzx eax, word ptr [rbx+rdx*2]
        0x66, 0x89, 0x04, 0x56, // mov word ptr [rsi+rdx*2], ax
        0xFF, 0xC2, // inc edx
        0x39, 0xD1, // cmp ecx, edx
        0x0F, 0x85,
    ]);
    let copy_back = code.len();
    code.extend_from_slice(&[0, 0, 0, 0]);
    let rel = i32::try_from(copy as isize - (copy_back as isize + 4)).expect("copy jump");
    code[copy_back..copy_back + 4].copy_from_slice(&rel.to_le_bytes());
    code.extend_from_slice(&[
        0x8D, 0x41, 0xFF, // lea eax, [rcx-1]
    ]);
    jcc(&mut code, &mut jumps, 0xEB_u8.wrapping_add(0)); // placeholder, use jmp via 0xE9 below
    // The success path falls through. `jcc` recorded a conditional.
    // Replace that last conditional with an unconditional jmp by
    // emitting it directly instead. Undo the last jcc.
    let (at, _) = jumps.pop().expect("fallthrough jump");
    code.truncate(at - 2);
    code.extend_from_slice(&[0xE9, 0, 0, 0, 0]);
    let jmp_ok = code.len() - 4;
    let too_small = code.len();
    code.extend_from_slice(&[
        0x89, 0xC8, // mov eax, ecx
        0xE9, 0, 0, 0, 0,
    ]);
    let jmp_ok_small = code.len() - 4;
    let fail = code.len();
    code.extend_from_slice(&[
        0x31, 0xC0, // xor eax, eax
    ]);
    let ok = code.len();
    code.extend_from_slice(&[
        0x41, 0x5C, // pop r12
        0x5E, // pop rsi
        0x5B, // pop rbx
        0xC3, // ret
    ]);
    for (at, _op) in jumps {
        let rel = i32::try_from(
            match _op {
                0x85 => ok as isize,
                0x84 | 0x83 => fail as isize,
                0x87 => too_small as isize,
                _ => ok as isize,
            } - (at as isize + 4),
        )
        .expect("long path jump");
        code[at..at + 4].copy_from_slice(&rel.to_le_bytes());
    }
    for at in [jmp_ok, jmp_ok_small] {
        let rel = i32::try_from(ok as isize - (at as isize + 4)).expect("long path jmp");
        code[at..at + 4].copy_from_slice(&rel.to_le_bytes());
    }
    code
}

fn export_rva(module: &str, export: &std::ffi::CStr) -> Option<usize> {
    let name = wide_os(OsStr::new(module));
    let mut local = unsafe { GetModuleHandleW(name.as_ptr()) };
    if local.is_null() {
        local = unsafe { LoadLibraryW(name.as_ptr()) };
    }
    if local.is_null() {
        return None;
    }
    let proc = unsafe { GetProcAddress(local, export.as_ptr().cast()) };
    if proc.is_null() {
        return None;
    }
    Some(proc as usize - local as usize)
}

fn install_long_path_fallback(process: Handle, remote_fn: *mut u8) -> Result<(), KernelError> {
    let mut head = [0u8; LONG_PATH_PROLOGUE_LEN];
    let read = unsafe {
        ReadProcessMemory(
            process,
            remote_fn.cast(),
            head.as_mut_ptr(),
            head.len(),
            ptr::null_mut(),
        )
    };
    if read == 0 {
        return Err(last_error("ReadProcessMemory GetLongPathNameW"));
    }
    if head[0] == 0xFF && head[1] == 0x25 && head[2..6] == [0, 0, 0, 0] {
        return Ok(());
    }
    if head[0] == 0xFF && head[1] == 0x25 {
        let disp = i32::from_le_bytes(head[2..6].try_into().unwrap());
        let slot = (remote_fn as usize)
            .wrapping_add(6)
            .wrapping_add(disp as isize as usize);
        let mut target = 0u64;
        let got = unsafe {
            ReadProcessMemory(
                process,
                slot as *const core::ffi::c_void,
                (&mut target as *mut u64).cast(),
                8,
                ptr::null_mut(),
            )
        };
        if got == 0 {
            return Err(last_error("ReadProcessMemory long path slot"));
        }
        return install_long_path_fallback(process, target as usize as *mut u8);
    }
    if head[..LONG_PATH_PROLOGUE.len()] != LONG_PATH_PROLOGUE {
        return Err(KernelError::Apply(format!(
            "GetLongPathNameW stub {:02x?}",
            &head[..]
        )));
    }
    let cave = alloc_hook_cave(process, remote_fn as usize);
    if cave.is_null() {
        return Err(last_error("VirtualAllocEx long path hook"));
    }
    let trampoline = (cave as usize + 0x200) as u64;
    let hook = long_path_hook_bytes(trampoline);
    if hook.len() > 0x200 {
        return Err(KernelError::Apply(format!(
            "long path hook is {} bytes",
            hook.len()
        )));
    }
    let mut tramp = head.to_vec();
    tramp.extend_from_slice(&[0xFF, 0x25, 0x00, 0x00, 0x00, 0x00]);
    let resume = (remote_fn as usize + LONG_PATH_PROLOGUE_LEN) as u64;
    tramp.extend_from_slice(&resume.to_le_bytes());
    if !write_remote(process, cave, &hook) {
        return Err(last_error("WriteProcessMemory long path hook"));
    }
    if !write_remote(process, trampoline as *mut core::ffi::c_void, &tramp) {
        return Err(last_error("WriteProcessMemory long path trampoline"));
    }
    let mut patch = vec![0xFF, 0x25, 0x00, 0x00, 0x00, 0x00];
    patch.extend_from_slice(&(cave as u64).to_le_bytes());
    patch.resize(LONG_PATH_PROLOGUE_LEN, 0x90);
    if !write_remote(process, remote_fn.cast(), &patch) {
        return Err(last_error("WriteProcessMemory GetLongPathNameW"));
    }
    unsafe { FlushInstructionCache(process, remote_fn.cast(), patch.len()) };
    Ok(())
}

/// `OpenClipboard` returns 0 and sets `ERROR_ACCESS_DENIED`.
/// The bytes write `LastErrorValue` at TEB+0x68. No remote thread.
fn clipboard_deny_stub() -> [u8; 16] {
    // The process container writes these same bytes into the child.
    [
        0xB8, 0x05, 0x00, 0x00, 0x00, 0x65, 0x89, 0x04, 0x25, 0x68, 0x00, 0x00, 0x00, 0x31, 0xC0,
        0xC3,
    ]
}

fn install_open_clipboard_deny(process: Handle, remote_fn: *mut u8) -> Result<(), KernelError> {
    let mut head = [0u8; 8];
    let read = unsafe {
        ReadProcessMemory(
            process,
            remote_fn.cast(),
            head.as_mut_ptr(),
            head.len(),
            ptr::null_mut(),
        )
    };
    if read == 0 {
        return Err(last_error("ReadProcessMemory OpenClipboard"));
    }
    if head[0] == 0xE9 {
        return Ok(());
    }
    let cave = alloc_hook_cave(process, remote_fn as usize);
    if cave.is_null() {
        return Err(last_error("VirtualAllocEx clipboard hook"));
    }
    let code = clipboard_deny_stub();
    if !write_remote(process, cave, &code) {
        return Err(last_error("WriteProcessMemory clipboard hook"));
    }
    let rel = (cave as isize).wrapping_sub(remote_fn as isize + 5);
    let rel = i32::try_from(rel)
        .map_err(|_| KernelError::Apply("clipboard hook cave is out of rel32 range".to_string()))?;
    let mut patch = vec![0xE9];
    patch.extend_from_slice(&rel.to_le_bytes());
    if !write_remote(process, remote_fn.cast(), &patch) {
        return Err(last_error("WriteProcessMemory clipboard stub"));
    }
    unsafe { FlushInstructionCache(process, remote_fn.cast(), patch.len()) };
    Ok(())
}

fn maybe_deny_open_clipboard(process: Handle, file: Handle, base: usize) {
    if process.is_null() || base == 0 || process_is_wow64(process) {
        return;
    }
    let module = if debug_image_ends_with(file, "user32.dll") {
        "user32.dll"
    } else if debug_image_ends_with(file, "win32u.dll") {
        "win32u.dll"
    } else {
        return;
    };
    for name in [c"OpenClipboard", c"NtUserOpenClipboard"] {
        let Some(rva) = export_rva(module, name) else {
            continue;
        };
        let remote = base.wrapping_add(rva) as *mut u8;
        if let Err(err) = install_open_clipboard_deny(process, remote) {
            eprintln!("workpen: clipboard hook skipped: {err}");
        }
    }
}

fn maybe_install_long_path(process: Handle, file: Handle, base: usize) {
    if process.is_null()
        || base == 0
        || process_is_wow64(process)
        || !debug_image_ends_with(file, "kernel32.dll")
    {
        return;
    }
    let Some(rva) = export_rva("kernel32.dll", c"GetLongPathNameW") else {
        return;
    };
    let remote = base.wrapping_add(rva) as *mut u8;
    if let Err(err) = install_long_path_fallback(process, remote) {
        eprintln!("workpen: long path hook skipped: {err}");
    }
}

fn debug_image_ends_with(file: Handle, name: &str) -> bool {
    if file.is_null() || file == INVALID_HANDLE_VALUE {
        return false;
    }
    let mut buf = [0u16; 512];
    let n = unsafe { GetFinalPathNameByHandleW(file, buf.as_mut_ptr(), buf.len() as Dword, 0) };
    if n == 0 || n as usize >= buf.len() {
        return false;
    }
    let path = String::from_utf16_lossy(&buf[..n as usize]);
    path.rsplit(['\\', '/'])
        .next()
        .is_some_and(|file| file.eq_ignore_ascii_case(name))
}

#[cfg(test)]
mod long_path_hook_tests {
    use super::*;

    unsafe extern "system" fn long_path_returns_zero(
        _src: *const u16,
        _dst: *mut u16,
        _cch: u32,
    ) -> u32 {
        0
    }

    fn call_hook(trampoline: u64, src: &str, cch: u32) -> (u32, String) {
        let code = long_path_hook_bytes(trampoline);
        let mem =
            unsafe { VirtualAllocEx(GetCurrentProcess(), ptr::null_mut(), 0x1000, 0x3000, 0x40) };
        assert!(!mem.is_null(), "hook alloc");
        unsafe { ptr::copy_nonoverlapping(code.as_ptr(), mem.cast(), code.len()) };
        let func: unsafe extern "system" fn(*const u16, *mut u16, u32) -> u32 =
            unsafe { std::mem::transmute(mem) };
        let wide: Vec<u16> = src.encode_utf16().chain(std::iter::once(0)).collect();
        let mut dst = vec![0u16; cch as usize];
        let n = unsafe { func(wide.as_ptr(), dst.as_mut_ptr(), cch) };
        let text = if n as usize <= dst.len() {
            let end = (n as usize).min(dst.len());
            String::from_utf16_lossy(&dst[..end])
        } else {
            String::new()
        };
        unsafe { VirtualFreeEx(GetCurrentProcess(), mem, 0, 0x8000) };
        (n, text)
    }

    #[test]
    fn long_path_hook_copies_the_path_when_the_query_fails() {
        let (n, text) = call_hook(
            long_path_returns_zero as *const () as usize as u64,
            r"C:\Windows",
            32,
        );
        assert_eq!(n, 10, "{text}");
        assert_eq!(text, r"C:\Windows");
        let (needed, _) = call_hook(
            long_path_returns_zero as *const () as usize as u64,
            r"C:\Windows",
            4,
        );
        assert_eq!(needed, 11);
    }

    #[test]
    fn long_path_hook_keeps_a_successful_query() {
        let wide = wide_os(OsStr::new("kernel32.dll"));
        let module = unsafe { GetModuleHandleW(wide.as_ptr()) };
        let real = unsafe { GetProcAddress(module, c"GetLongPathNameW".as_ptr().cast()) };
        assert!(!real.is_null());
        let (n, text) = call_hook(real as usize as u64, r"C:\Windows", 64);
        assert_eq!(n, 10, "{text}");
        assert!(text.eq_ignore_ascii_case(r"C:\Windows"), "{text}");
    }

    #[cfg(feature = "mxc")]
    #[test]
    fn msys_launcher_leaf_is_not_a_foreign_image() {
        assert!(super::image_leaf_is_msys_launcher(".wpmsys-12-0.exe"));
        assert!(super::image_leaf_is_msys_launcher(".WPMSYS-9-1.EXE"));
        assert!(!super::image_leaf_is_msys_launcher("printf.exe"));
        assert!(!super::image_leaf_is_msys_launcher(".wpmsys-.exe"));
        assert!(!super::image_leaf_is_msys_launcher("not-.wpmsys-1-0.exe"));
        assert!(!super::image_leaf_is_msys_launcher(".wpmsys-evil.exe"));
        assert!(!super::image_leaf_is_msys_launcher(".wpmsys-1.exe"));
        assert!(!super::image_leaf_is_msys_launcher(".wpmsys-1-2-3.exe"));
        assert!(!super::image_leaf_is_msys_launcher(".wpmsys-1-.exe"));
        assert!(super::image_leaf_is_msys_launcher(".wpmsys-01-00.exe"));
        assert!(!super::image_leaf_is_msys_launcher(".wpmsys-１-2.exe"));
        assert!(!super::image_leaf_is_msys_launcher(
            r".wpmsys-12-0\file.exe"
        ));
        assert!(!super::image_leaf_is_msys_launcher(super::path_leaf(
            r"C:\Temp\.wpmsys-12-0\printf.exe",
        )));
    }
}

fn install_file_syscall_hook(
    process: Handle,
    export: &[u8],
    duplicate: *mut core::ffi::c_void,
    nul: Handle,
    pairs: &[(u64, &[u16])],
) -> Result<(), KernelError> {
    let stub = ntdll_export(export)?;
    let mut head = [0u8; 8];
    let read = unsafe {
        ReadProcessMemory(
            process,
            stub.cast(),
            head.as_mut_ptr(),
            head.len(),
            ptr::null_mut(),
        )
    };
    let name = String::from_utf8_lossy(export.split(|b| *b == 0).next().unwrap_or(export));
    if read == 0 {
        return Err(last_error(&format!("ReadProcessMemory {name}")));
    }
    if head[0..4] != [0x4C, 0x8B, 0xD1, 0xB8] {
        return Err(KernelError::Apply(format!(
            "{name} stub {:02x?}",
            &head[..]
        )));
    }
    let syscall = u32::from_le_bytes(head[4..8].try_into().unwrap());
    let code = nul_hook::nul_hook_bytes_for(duplicate as u64, nul as u64, pairs, syscall);
    let cave = alloc_hook_cave(process, stub as usize);
    if cave.is_null() {
        return Err(last_error(&format!("VirtualAllocEx {name} hook")));
    }
    if !write_remote(process, cave, &code) {
        return Err(last_error(&format!("WriteProcessMemory {name} hook")));
    }
    let rel = (cave as isize).wrapping_sub(stub as isize + 5);
    let rel = i32::try_from(rel)
        .map_err(|_| KernelError::Apply(format!("{name} hook cave is out of rel32 range")))?;
    let mut patch = vec![0xE9];
    patch.extend_from_slice(&rel.to_le_bytes());
    if !write_remote(process, stub.cast(), &patch) {
        return Err(last_error(&format!("WriteProcessMemory {name}")));
    }
    Ok(())
}

/// Deny a newly created `.env` leaf before the real file syscall.
///
/// The token jail already does this inside its NUL hook. The process
/// container does not, so its suspended root gets this copy.
#[cfg(feature = "mxc")]
pub(super) fn install_dotenv_name_hook(process: Handle) -> Result<(), KernelError> {
    if process.is_null() {
        return Ok(());
    }
    if cfg!(target_arch = "aarch64") {
        // The x64 caves are the wrong instruction stream. Skip them.
        // Ok lets the native container start. The patched flag stays false.
        return Ok(());
    }
    // The x64 cave access-violates in a 32-bit ntdll. Refuse the child.
    if process_is_wow64(process) {
        return Err(KernelError::Apply(
            "32-bit process has no .env name hook; child was not started".into(),
        ));
    }
    if let Ok(peb) = remote_peb(process)
        && (remote_image_is_conhost(process, peb) || remote_image_is_msys_launcher(process, peb))
    {
        // The MSYS launcher reads `NtCreateFile` for the syscall number
        // and installs the `.env` hook in the program. Patching those
        // stubs here hides the number, and the program never starts.
        return Ok(());
    }
    for export in [b"NtCreateFile\0".as_slice(), b"NtOpenFile\0".as_slice()] {
        install_dotenv_export(process, export)?;
    }
    install_descendant_create_hook(process)?;
    Ok(())
}

#[cfg(all(test, feature = "mxc", target_arch = "aarch64"))]
#[test]
fn arm64_descendant_hook_skips_the_x64_cave() {
    install_descendant_create_hook(std::ptr::null_mut()).expect("arm64");
    assert!(!descendant_hook_patched());
}

#[cfg(all(test, feature = "mxc", target_arch = "x86_64"))]
#[test]
fn x64_descendant_hook_still_checks_the_prologue() {
    let bad = [0x90u8; 16];
    let local = ensure_descendant_ldr_prologue(&bad, false).expect_err("local prologue");
    assert!(
        local
            .to_string()
            .contains("LdrLoadDll prologue is not the descendant hook"),
        "{local}"
    );
    let child = ensure_descendant_ldr_prologue(&bad, true).expect_err("child prologue");
    assert!(
        child
            .to_string()
            .contains("child LdrLoadDll prologue is not the descendant hook"),
        "{child}"
    );
    assert!(
        ensure_descendant_ldr_prologue(descendant_hook::LDR_LOAD_PREFIX.as_slice(), false).is_ok()
    );
    let create = ensure_descendant_create_prologue(bad.as_ptr()).expect_err("create prologue");
    assert!(
        create
            .to_string()
            .contains("CreateProcessW prologue is not the descendant hook"),
        "{create}"
    );
    assert!(
        ensure_descendant_ldr_prologue(descendant_hook::LDR_LOAD_PREFIX.as_slice(), true).is_ok()
    );
}

/// Same byte compare `install_descendant_create_hook` uses for `LdrLoadDll`.
#[cfg(all(feature = "mxc", not(target_arch = "aarch64")))]
fn ensure_descendant_ldr_prologue(bytes: &[u8], child: bool) -> Result<(), KernelError> {
    let prefix = descendant_hook::LDR_LOAD_PREFIX;
    let matches = bytes.len() >= prefix.len() && bytes[..prefix.len()] == prefix;
    if matches {
        return Ok(());
    }
    Err(KernelError::Apply(if child {
        "child LdrLoadDll prologue is not the descendant hook".into()
    } else {
        "LdrLoadDll prologue is not the descendant hook".into()
    }))
}

/// Same `CreateProcessW` compare `install_descendant_create_hook` uses.
#[cfg(all(feature = "mxc", not(target_arch = "aarch64")))]
fn ensure_descendant_create_prologue(export: *const u8) -> Result<(), KernelError> {
    if super::psec_pool::create_process_prologue_allows_descendant_hook(export) {
        Ok(())
    } else {
        Err(KernelError::Apply(
            "CreateProcessW prologue is not the descendant hook".into(),
        ))
    }
}

#[cfg(feature = "mxc")]
static DESCENDANT_HOOK_PATCHED: AtomicBool = AtomicBool::new(false);

/// True only after an x64 descendant cave was written.
#[cfg(feature = "mxc")]
pub(super) fn descendant_hook_patched() -> bool {
    DESCENDANT_HOOK_PATCHED.load(Ordering::Relaxed)
}

/// The x64 cave is wrong on ARM64. The native jail still starts.
/// Ok does not mean the hook was written. `descendant_hook_patched` stays false.
#[cfg(all(feature = "mxc", target_arch = "aarch64"))]
fn install_descendant_create_hook(_process: Handle) -> Result<(), KernelError> {
    Ok(())
}

/// Patch `LdrLoadDll` so the child patches `CreateProcessW` once kernel32
/// is mapped. The grandchild gets the same image before its main thread runs.
#[cfg(all(feature = "mxc", not(target_arch = "aarch64")))]
fn install_descendant_create_hook(process: Handle) -> Result<(), KernelError> {
    if process.is_null() {
        return Ok(());
    }
    let ldr = module_export("ntdll.dll", b"LdrLoadDll\0")?;
    let create = module_export("kernel32.dll", b"CreateProcessW\0")?;
    let ldr_bytes =
        unsafe { std::slice::from_raw_parts(ldr, descendant_hook::LDR_LOAD_PREFIX.len()) };
    ensure_descendant_ldr_prologue(ldr_bytes, false)?;
    // The lowbox pool may already have overwritten this export. The
    // child still has the original prologue in its own `kernel32`.
    ensure_descendant_create_prologue(create)?;
    let mut remote = [0u8; 8];
    read_remote(process, ldr as u64, &mut remote)?;
    if remote[0] == 0xE9 {
        let rel = i32::from_le_bytes(remote[1..5].try_into().unwrap());
        let target = ldr.wrapping_offset((5 + rel) as isize);
        let mut sig = [0u8; 4];
        read_remote(process, target as u64, &mut sig)?;
        if sig == [0x90, 0x65, 0x48, 0x8B] {
            return Ok(());
        }
        return Err(KernelError::Apply(
            "LdrLoadDll stub is already hooked".into(),
        ));
    }
    ensure_descendant_ldr_prologue(&remote, true)?;
    let apis = descendant_apis(ldr, create)?;
    let image = descendant_hook::descendant_hook_image(&apis);
    let cave = alloc_hook_cave(process, ldr as usize);
    if cave.is_null() {
        return Err(last_error("VirtualAllocEx descendant hook"));
    }
    if !write_remote(process, cave, &image.bytes) {
        return Err(last_error("WriteProcessMemory descendant hook"));
    }
    let entry = (cave as usize).wrapping_add(image.ldr_entry);
    let rel = i32::try_from(entry as isize - (ldr as usize as isize + 5))
        .map_err(|_| KernelError::Apply("descendant hook cave is out of rel32 range".into()))?;
    let mut patch = [0x90u8; 7];
    patch[0] = 0xE9;
    patch[1..5].copy_from_slice(&rel.to_le_bytes());
    if !write_remote(process, ldr.cast(), &patch) {
        return Err(last_error("WriteProcessMemory LdrLoadDll"));
    }
    unsafe {
        FlushInstructionCache(process, ldr.cast(), patch.len());
        FlushInstructionCache(process, cave, image.bytes.len());
    }
    DESCENDANT_HOOK_PATCHED.store(true, Ordering::Relaxed);
    if !descendant_hook_patched() {
        return Err(KernelError::Apply(
            "descendant hook was not recorded after the cave was written".into(),
        ));
    }
    Ok(())
}

#[cfg(feature = "mxc")]
fn descendant_apis(
    ldr: *mut u8,
    create: *mut u8,
) -> Result<descendant_hook::DescendantApis, KernelError> {
    let k = |name: &[u8]| module_export("kernel32.dll", name).map(|addr| addr as u64);
    let n = |name: &[u8]| module_export("ntdll.dll", name).map(|addr| addr as u64);
    Ok(descendant_hook::DescendantApis {
        create_process: create as u64,
        nt_create: n(b"NtCreateFile\0")?,
        nt_open: n(b"NtOpenFile\0")?,
        ldr_load: ldr as u64,
        read_memory: k(b"ReadProcessMemory\0")?,
        write_memory: k(b"WriteProcessMemory\0")?,
        virtual_alloc: k(b"VirtualAllocEx\0")?,
        virtual_free: k(b"VirtualFreeEx\0")?,
        flush: k(b"FlushInstructionCache\0")?,
        is_wow64: k(b"IsWow64Process\0")?,
        terminate: k(b"TerminateProcess\0")?,
        resume: k(b"ResumeThread\0")?,
        close_handle: k(b"CloseHandle\0")?,
        set_error: k(b"SetLastError\0")?,
        query_memory: n(b"NtQueryVirtualMemory\0")?,
        protect_memory: n(b"NtProtectVirtualMemory\0")?,
        nt_terminate: n(b"NtTerminateProcess\0")?,
    })
}

#[cfg(feature = "mxc")]
fn module_export(module: &str, name: &[u8]) -> Result<*mut u8, KernelError> {
    let wide = wide_os(OsStr::new(module));
    let handle = unsafe { GetModuleHandleW(wide.as_ptr()) };
    if handle.is_null() {
        return Err(last_error(module));
    }
    let addr = unsafe { GetProcAddress(handle, name.as_ptr()) };
    if addr.is_null() {
        return Err(last_error(module));
    }
    Ok(addr.cast())
}

/// The child already exists. A missing name hook would let it read a
/// `.env` it creates, so the process does not stay running.
#[cfg(feature = "mxc")]
pub(super) fn abandon_unhooked_child(process: Handle, thread: Handle) {
    if !process.is_null() {
        unsafe { TerminateProcess(process, 1) };
        unsafe { CloseHandle(process) };
    }
    if !thread.is_null() {
        unsafe { CloseHandle(thread) };
    }
    unsafe { SetLastError(5) };
}

#[cfg(feature = "mxc")]
pub(super) fn resume_thread(thread: Handle) {
    if !thread.is_null() {
        unsafe { ResumeThread(thread) };
    }
}

/// Point `OpenClipboard` at the deny stub before the program runs.
///
/// Static imports are mapped by the loader, which does not call exported
/// `LdrLoadDll`. The token jail sees that map as a debug event. This
/// process is not a debugger. The program entry point is the first
/// instruction after those imports are mapped, and `main` has not run.
/// The thread is still suspended here. A waiter releases the entry point
/// after the export patch.
#[cfg(feature = "mxc")]
pub(super) fn install_clipboard_load_hook(
    process: Handle,
    thread: Handle,
) -> Result<(), KernelError> {
    if process.is_null() || thread.is_null() || process_is_wow64(process) {
        return Ok(());
    }
    if export_rva("user32.dll", c"OpenClipboard")
        .filter(|rva| *rva < 0x0200_0000)
        .is_none()
        && export_rva("win32u.dll", c"NtUserOpenClipboard")
            .filter(|rva| *rva < 0x0200_0000)
            .is_none()
    {
        return Ok(());
    }
    let peb = remote_peb(process)?;
    if remote_image_is_conhost(process, peb) {
        return Ok(());
    }
    let image = remote_u64(process, peb + 0x10)?;
    let entry = remote_exe_entry(process, image)?;
    let mut original = [0u8; 2];
    read_remote(process, entry, &mut original)?;
    if original == [0xEB, 0xFE] {
        return Ok(());
    }
    let owned = duplicate_same(process)?;
    let owned_thread = match duplicate_same(thread) {
        Ok(handle) => handle,
        Err(err) => {
            unsafe { CloseHandle(owned) };
            return Err(err);
        }
    };
    let near = match ntdll_export(b"LdrLoadDll\0") {
        Ok(addr) => addr,
        Err(err) => {
            unsafe {
                CloseHandle(owned);
                CloseHandle(owned_thread);
            }
            return Err(err);
        }
    };
    let cave = alloc_hook_cave(process, near as usize);
    if cave.is_null() {
        unsafe {
            CloseHandle(owned);
            CloseHandle(owned_thread);
        }
        return Err(last_error("VirtualAllocEx clipboard deny stub"));
    }
    let deny = clipboard_deny_stub();
    if !write_remote(process, cave, &deny) {
        unsafe {
            CloseHandle(owned);
            CloseHandle(owned_thread);
        }
        return Err(last_error("WriteProcessMemory clipboard deny stub"));
    }
    // `EB FE` is `jmp $`. The loader runs, maps `user32.dll`, and stops
    // here. Nothing in the program has executed.
    if !write_remote(process, entry as *mut core::ffi::c_void, &[0xEB, 0xFE]) {
        unsafe {
            CloseHandle(owned);
            CloseHandle(owned_thread);
        }
        return Err(last_error("WriteProcessMemory entry point"));
    }
    unsafe { FlushInstructionCache(process, entry as *const core::ffi::c_void, 2) };
    spawn_clipboard_entry_waiter(owned, owned_thread, entry, original, cave as usize);
    Ok(())
}

#[cfg(feature = "mxc")]
fn duplicate_same(source: Handle) -> Result<Handle, KernelError> {
    let mut owned = ptr::null_mut();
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
    if ok == 0 {
        return Err(last_error("DuplicateHandle clipboard waiter"));
    }
    Ok(owned)
}

#[cfg(feature = "mxc")]
fn remote_peb(process: Handle) -> Result<u64, KernelError> {
    unsafe extern "system" {
        fn NtQueryInformationProcess(
            process: Handle,
            class: u32,
            info: *mut core::ffi::c_void,
            len: u32,
            ret: *mut u32,
        ) -> i32;
    }
    let mut info = [0u8; 48];
    let mut returned = 0u32;
    let status = unsafe {
        NtQueryInformationProcess(
            process,
            0,
            info.as_mut_ptr().cast(),
            info.len() as u32,
            &mut returned,
        )
    };
    if status < 0 {
        return Err(KernelError::Apply(format!(
            "NtQueryInformationProcess failed (ntstatus {status:#x})"
        )));
    }
    let peb = u64::from_le_bytes(info[8..16].try_into().unwrap());
    if peb == 0 {
        return Err(KernelError::Apply(
            "clipboard process PEB is null".to_string(),
        ));
    }
    Ok(peb)
}

#[cfg(feature = "mxc")]
fn remote_u64(process: Handle, address: u64) -> Result<u64, KernelError> {
    let mut buf = [0u8; 8];
    read_remote(process, address, &mut buf)?;
    Ok(u64::from_le_bytes(buf))
}

#[cfg(feature = "mxc")]
fn remote_unicode(process: Handle, address: u64) -> Result<String, KernelError> {
    let mut header = [0u8; 16];
    read_remote(process, address, &mut header)?;
    let len = usize::from(u16::from_le_bytes(header[0..2].try_into().unwrap()));
    let buf = u64::from_le_bytes(header[8..16].try_into().unwrap());
    if len == 0 || buf == 0 {
        return Ok(String::new());
    }
    if len > 1024 {
        return Err(KernelError::Apply(
            "clipboard remote string is too long".to_string(),
        ));
    }
    let mut bytes = vec![0u8; len];
    read_remote(process, buf, &mut bytes)?;
    let mut units = Vec::with_capacity(len / 2);
    let mut index = 0;
    while index + 1 < bytes.len() {
        units.push(u16::from_le_bytes([bytes[index], bytes[index + 1]]));
        index += 2;
    }
    Ok(String::from_utf16_lossy(&units))
}

#[cfg(feature = "mxc")]
fn path_leaf(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// `conhost.exe` is the console host. Stopping its entry point would
/// keep the jailed program from printing.
#[cfg(feature = "mxc")]
fn remote_image_is_conhost(process: Handle, peb: u64) -> bool {
    let Ok(params) = remote_u64(process, peb + 0x20) else {
        return false;
    };
    if params == 0 {
        return false;
    }
    let Ok(image) = remote_unicode(process, params + 0x60) else {
        return false;
    };
    path_leaf(image.trim_end_matches('\0')).eq_ignore_ascii_case("conhost.exe")
}

/// `.wpmsys-<digits>-<digits>.exe` is the process-container MSYS launcher.
/// ASCII case is ignored. A directory name that contains `.wpmsys-` is not this leaf.
#[cfg(feature = "mxc")]
fn remote_image_is_msys_launcher(process: Handle, peb: u64) -> bool {
    let Ok(params) = remote_u64(process, peb + 0x20) else {
        return false;
    };
    if params == 0 {
        return false;
    }
    let Ok(image) = remote_unicode(process, params + 0x60) else {
        return false;
    };
    let leaf = path_leaf(image.trim_end_matches('\0'));
    image_leaf_is_msys_launcher(leaf)
}

#[cfg(feature = "mxc")]
fn image_leaf_is_msys_launcher(leaf: &str) -> bool {
    const PREFIX: &[u8] = b".wpmsys-";
    const SUFFIX: &[u8] = b".exe";
    let bytes = leaf.as_bytes();
    if bytes.len() < PREFIX.len() + SUFFIX.len() {
        return false;
    }
    if !bytes[..PREFIX.len()].eq_ignore_ascii_case(PREFIX)
        || !bytes[bytes.len() - SUFFIX.len()..].eq_ignore_ascii_case(SUFFIX)
    {
        return false;
    }
    let middle = &bytes[PREFIX.len()..bytes.len() - SUFFIX.len()];
    let Some(hyphen) = middle.iter().position(|byte| *byte == b'-') else {
        return false;
    };
    let pid = &middle[..hyphen];
    let seq = &middle[hyphen + 1..];
    !pid.is_empty()
        && !seq.is_empty()
        && pid.iter().all(|byte| byte.is_ascii_digit())
        && seq.iter().all(|byte| byte.is_ascii_digit())
}

/// Duplicate `source` into a suspended launcher and append `env_name`.
///
/// The environment pointer is `RTL_USER_PROCESS_PARAMETERS + 0x80`.
/// A failure is logged. The spawn still continues.
#[cfg(feature = "mxc")]
pub(super) fn inject_launcher_device(process: Handle, source: Handle, env_name: &str) {
    if process.is_null() || source.is_null() || env_name.is_empty() {
        return;
    }
    let Ok(peb) = remote_peb(process) else {
        return;
    };
    if !remote_image_is_msys_launcher(process, peb) {
        return;
    }
    let mut remote = ptr::null_mut();
    let ok = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            source,
            process,
            &mut remote,
            0,
            1,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if ok == 0 || remote.is_null() {
        eprintln!(
            "workpen: {env_name} environment inject failed: {}",
            last_error("DuplicateHandle")
        );
        return;
    }
    let binding = format!("{env_name}={}", remote as usize);
    if let Err(err) = append_process_env(process, peb, &binding) {
        eprintln!("workpen: {env_name} environment inject failed: {err}");
    }
}

/// The block is copied until the UTF-16 double NUL, capped at 1 MiB.
#[cfg(feature = "mxc")]
fn append_process_env(process: Handle, peb: u64, binding: &str) -> Result<(), KernelError> {
    let params = remote_u64(process, peb + 0x20)?;
    if params == 0 {
        return Err(KernelError::Apply("process parameters are null".into()));
    }
    let env_ptr = remote_u64(process, params + 0x80)?;
    let mut units = read_env_block(process, env_ptr)?;
    if units.len() >= 2 && units[units.len() - 1] == 0 && units[units.len() - 2] == 0 {
        units.pop();
    }
    units.extend(binding.encode_utf16());
    units.push(0);
    units.push(0);
    let bytes: Vec<u8> = units.iter().copied().flat_map(u16::to_le_bytes).collect();
    let remote =
        unsafe { VirtualAllocEx(process, ptr::null_mut(), bytes.len().max(2), 0x3000, 0x04) };
    if remote.is_null() {
        return Err(last_error("VirtualAllocEx environment"));
    }
    if !write_remote(process, remote, &bytes) {
        return Err(last_error("WriteProcessMemory environment"));
    }
    let ptr_bytes = (remote as u64).to_le_bytes();
    if !write_remote(
        process,
        (params + 0x80) as *mut core::ffi::c_void,
        &ptr_bytes,
    ) {
        return Err(last_error("WriteProcessMemory environment pointer"));
    }
    Ok(())
}

#[cfg(feature = "mxc")]
fn read_env_block(process: Handle, addr: u64) -> Result<Vec<u16>, KernelError> {
    if addr == 0 {
        return Ok(vec![0, 0]);
    }
    const CAP: usize = 1 << 20;
    let mut bytes = Vec::new();
    let mut cursor = addr;
    let mut step = 256usize;
    while bytes.len() < CAP {
        let n = step.min(CAP - bytes.len());
        let mut chunk = vec![0u8; n];
        if read_remote(process, cursor, &mut chunk).is_err() {
            if step == 2 {
                return Err(KernelError::Apply(
                    "ksec environment block is unreadable".into(),
                ));
            }
            step = 2;
            continue;
        }
        bytes.extend_from_slice(&chunk);
        if let Some(end) = double_nul_end(&bytes) {
            return Ok(bytes[..end]
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect());
        }
        cursor = cursor.saturating_add(n as u64);
    }
    Err(KernelError::Apply(
        "ksec environment block is too large".into(),
    ))
}

#[cfg(feature = "mxc")]
fn double_nul_end(bytes: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i + 4 <= bytes.len() {
        if bytes[i] == 0 && bytes[i + 1] == 0 && bytes[i + 2] == 0 && bytes[i + 3] == 0 {
            return Some(i + 4);
        }
        i += 2;
    }
    None
}

#[cfg(feature = "mxc")]
fn remote_exe_entry(process: Handle, image: u64) -> Result<u64, KernelError> {
    let mut dos = [0u8; 0x40];
    read_remote(process, image, &mut dos)?;
    if dos[0] != b'M' || dos[1] != b'Z' {
        return Err(KernelError::Apply("clipboard image is not MZ".to_string()));
    }
    let lfanew = u32::from_le_bytes(dos[0x3C..0x40].try_into().unwrap());
    if lfanew > 0x1000 {
        return Err(KernelError::Apply(
            "clipboard image header is out of range".to_string(),
        ));
    }
    let mut nt = [0u8; 64];
    read_remote(process, image + u64::from(lfanew), &mut nt)?;
    if nt[0..4] != *b"PE\0\0" {
        return Err(KernelError::Apply("clipboard image is not PE".to_string()));
    }
    let magic = u16::from_le_bytes(nt[24..26].try_into().unwrap());
    if magic != 0x20B {
        return Err(KernelError::Apply(format!(
            "clipboard image magic {magic:#x}"
        )));
    }
    let rva = u32::from_le_bytes(nt[40..44].try_into().unwrap());
    if rva == 0 {
        return Err(KernelError::Apply(
            "clipboard image has no entry point".to_string(),
        ));
    }
    Ok(image + u64::from(rva))
}

#[cfg(feature = "mxc")]
fn remote_module_base(process: Handle, leaf: &str) -> Option<u64> {
    let peb = remote_peb(process).ok()?;
    let ldr = remote_u64(process, peb + 0x18).ok()?;
    if ldr == 0 {
        return None;
    }
    let head = ldr + 0x20;
    let mut link = remote_u64(process, head).ok()?;
    for _ in 0..96 {
        if link == 0 || link == head {
            break;
        }
        let entry = link.wrapping_sub(0x10);
        let base = remote_u64(process, entry + 0x30).ok()?;
        if let Ok(name) = remote_unicode(process, entry + 0x58)
            && path_leaf(name.trim_end_matches('\0')).eq_ignore_ascii_case(leaf)
        {
            return Some(base);
        }
        let next = remote_u64(process, link).ok()?;
        if next == link {
            break;
        }
        link = next;
    }
    None
}

#[cfg(feature = "mxc")]
fn patch_clipboard_exports(process: Handle, stub: *const u8) {
    for (module, name) in [
        ("user32.dll", c"OpenClipboard"),
        ("win32u.dll", c"NtUserOpenClipboard"),
    ] {
        let Some(base) = remote_module_base(process, module) else {
            continue;
        };
        let Some(rva) = export_rva(module, name).filter(|rva| *rva < 0x0200_0000) else {
            continue;
        };
        let remote = base.wrapping_add(rva as u64) as usize as *mut u8;
        if let Err(err) = redirect_export_to_stub(process, remote, stub) {
            eprintln!("workpen: clipboard hook skipped: {err}");
        }
    }
}

#[cfg(feature = "mxc")]
fn redirect_export_to_stub(
    process: Handle,
    remote_fn: *mut u8,
    stub: *const u8,
) -> Result<(), KernelError> {
    let mut head = [0u8; 14];
    let read = unsafe {
        ReadProcessMemory(
            process,
            remote_fn.cast(),
            head.as_mut_ptr(),
            head.len(),
            ptr::null_mut(),
        )
    };
    if read == 0 {
        return Err(last_error("ReadProcessMemory OpenClipboard"));
    }
    if head[0] == 0xE9 || (head[0] == 0xFF && head[1] == 0x25) {
        return Ok(());
    }
    let rel = (stub as isize).wrapping_sub(remote_fn as isize + 5);
    let patch = if let Ok(rel) = i32::try_from(rel) {
        let mut patch = vec![0xE9];
        patch.extend_from_slice(&rel.to_le_bytes());
        patch
    } else {
        let mut patch = vec![0xFF, 0x25, 0x00, 0x00, 0x00, 0x00];
        patch.extend_from_slice(&(stub as u64).to_le_bytes());
        patch
    };
    if !write_remote(process, remote_fn.cast(), &patch) {
        return Err(last_error("WriteProcessMemory OpenClipboard"));
    }
    unsafe { FlushInstructionCache(process, remote_fn.cast(), patch.len()) };
    Ok(())
}

#[cfg(feature = "mxc")]
fn spawn_clipboard_entry_waiter(
    process: Handle,
    thread: Handle,
    entry: u64,
    original: [u8; 2],
    stub: usize,
) {
    let process = process as usize;
    let thread = thread as usize;
    std::thread::spawn(move || {
        clipboard_entry_waiter(process, thread, entry, original, stub);
    });
}

#[cfg(feature = "mxc")]
fn clipboard_entry_waiter(
    process: usize,
    thread: usize,
    entry: u64,
    original: [u8; 2],
    stub: usize,
) {
    unsafe extern "system" {
        fn SuspendThread(thread: Handle) -> u32;
    }
    let process = process as Handle;
    let thread = thread as Handle;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut released = false;
    while std::time::Instant::now() < deadline {
        if unsafe { WaitForSingleObject(process, 0) } == 0 {
            break;
        }
        if unsafe { SuspendThread(thread) } == u32::MAX {
            std::thread::sleep(std::time::Duration::from_millis(1));
            continue;
        }
        let mut ctx = ThreadCtx::new();
        let rip = if unsafe { GetThreadContext(thread, ctx.0.as_mut_ptr()) } != 0 {
            ctx.read_u64(ThreadCtx::RIP_AT)
        } else {
            0
        };
        if rip == entry || rip == entry.wrapping_add(1) {
            patch_clipboard_exports(process, stub as *const u8);
            let _ = write_remote(process, entry as *mut core::ffi::c_void, &original);
            unsafe {
                FlushInstructionCache(process, entry as *const core::ffi::c_void, original.len())
            };
            ctx.write_u64(ThreadCtx::RIP_AT, entry);
            unsafe { SetThreadContext(thread, ctx.0.as_ptr()) };
            unsafe { ResumeThread(thread) };
            released = true;
            break;
        }
        unsafe { ResumeThread(thread) };
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    if !released {
        if unsafe { WaitForSingleObject(process, 0) } != 0
            && unsafe { SuspendThread(thread) } != u32::MAX
        {
            let _ = write_remote(process, entry as *mut core::ffi::c_void, &original);
            unsafe {
                FlushInstructionCache(process, entry as *const core::ffi::c_void, original.len());
            }
            let mut ctx = ThreadCtx::new();
            if unsafe { GetThreadContext(thread, ctx.0.as_mut_ptr()) } != 0 {
                let rip = ctx.read_u64(ThreadCtx::RIP_AT);
                if rip == entry || rip == entry.wrapping_add(1) {
                    ctx.write_u64(ThreadCtx::RIP_AT, entry);
                    unsafe { SetThreadContext(thread, ctx.0.as_ptr()) };
                }
            }
            unsafe { ResumeThread(thread) };
        }
        eprintln!("workpen: clipboard hook skipped: entry point was not reached");
    }
    unsafe {
        CloseHandle(thread);
        CloseHandle(process);
    }
}

/// This cave starts with `push rbx; push rsi; push rdi; push r12`.
#[cfg(feature = "mxc")]
pub(super) fn dotenv_jmp_is_ours(sig: &[u8]) -> bool {
    sig.starts_with(&[0x53, 0x56, 0x57, 0x41])
}

#[cfg(feature = "mxc")]
fn install_dotenv_export(process: Handle, export: &[u8]) -> Result<(), KernelError> {
    let stub = ntdll_export(export)?;
    let mut head = [0u8; 8];
    let read = unsafe {
        ReadProcessMemory(
            process,
            stub.cast(),
            head.as_mut_ptr(),
            head.len(),
            ptr::null_mut(),
        )
    };
    let name = String::from_utf8_lossy(export.split(|b| *b == 0).next().unwrap_or(export));
    if read == 0 {
        return Err(last_error(&format!("ReadProcessMemory {name}")));
    }
    if head[0] == 0xE9 {
        let rel = i32::from_le_bytes(head[1..5].try_into().unwrap());
        let target = stub.wrapping_offset((5 + rel) as isize);
        let mut sig = [0u8; 4];
        let got = unsafe {
            ReadProcessMemory(
                process,
                target.cast(),
                sig.as_mut_ptr(),
                sig.len(),
                ptr::null_mut(),
            )
        };
        // A second install of this cave starts with push rbx/rsi/rdi/r12.
        // Any other jmp is not the .env check.
        if got != 0 && dotenv_jmp_is_ours(&sig) {
            return Ok(());
        }
        return Err(KernelError::Apply(format!("{name} stub is already hooked")));
    }
    if head[0..4] != [0x4C, 0x8B, 0xD1, 0xB8] {
        return Err(KernelError::Apply(format!(
            "{name} stub {:02x?}",
            &head[..]
        )));
    }
    let syscall = u32::from_le_bytes(head[4..8].try_into().unwrap());
    let code = nul_hook::dotenv_syscall_hook(syscall, &[]);
    let cave = alloc_hook_cave(process, stub as usize);
    if cave.is_null() {
        return Err(last_error(&format!("VirtualAllocEx {name} hook")));
    }
    if !write_remote(process, cave, &code) {
        return Err(last_error(&format!("WriteProcessMemory {name} hook")));
    }
    unsafe { FlushInstructionCache(process, cave, code.len()) };
    let rel = (cave as isize).wrapping_sub(stub as isize + 5);
    let rel = i32::try_from(rel)
        .map_err(|_| KernelError::Apply(format!("{name} hook cave is out of rel32 range")))?;
    let mut patch = vec![0xE9];
    patch.extend_from_slice(&rel.to_le_bytes());
    if !write_remote(process, stub.cast(), &patch) {
        return Err(last_error(&format!("WriteProcessMemory {name}")));
    }
    // The loader can already be inside ntdll. Without this flush the
    // child can run the old stub, or a torn one.
    unsafe { FlushInstructionCache(process, stub.cast(), patch.len()) };
    Ok(())
}

/// World deny on existing dest files, restored when the last holder drops.
///
/// A hard link created later shares the file, so the new name is denied too.
/// Two jails on the same path share one saved DACL. The first jail to finish
/// must not put that DACL back while the other jail is still running.
#[cfg(any(feature = "mxc", feature = "docker"))]
pub(crate) struct DestDenyHold {
    paths: Vec<PathBuf>,
}

#[cfg(any(feature = "mxc", feature = "docker"))]
enum ShareState {
    Live {
        count: usize,
        restore: AclRestore,
    },
    /// The saved DACL is being put back. The entry stays until that
    /// write finishes, so a new jail cannot sample the still-denied ACL.
    Restoring,
}

#[cfg(any(feature = "mxc", feature = "docker"))]
// SAFETY: the ACL restore pointer stays inside this mutex. Drop of the
// restore runs only after the entry is marked `Restoring` and the mutex
// is released, and the entry is removed after that Drop returns.
unsafe impl Send for ShareState {}

#[cfg(any(feature = "mxc", feature = "docker"))]
struct WorldDeny {
    id: super::FileId,
    path: PathBuf,
    state: ShareState,
}

#[cfg(any(feature = "mxc", feature = "docker"))]
fn world_deny_table() -> &'static std::sync::Mutex<Vec<WorldDeny>> {
    static TABLE: std::sync::Mutex<Vec<WorldDeny>> = std::sync::Mutex::new(Vec::new());
    &TABLE
}

#[cfg(any(feature = "mxc", feature = "docker"))]
fn same_hide_path(left: &Path, right: &Path) -> bool {
    left.to_string_lossy()
        .eq_ignore_ascii_case(&right.to_string_lossy())
}

#[cfg(any(feature = "mxc", feature = "docker"))]
fn same_world_deny(entry: &WorldDeny, path: &Path, id: Option<super::FileId>) -> bool {
    if id.is_some_and(|id| entry.id == id) {
        return true;
    }
    same_hide_path(&entry.path, path)
}

#[cfg(any(feature = "mxc", feature = "docker"))]
fn acquire_world_deny(path: &Path) -> Result<bool, KernelError> {
    if !path.exists() {
        return Ok(false);
    }
    let id = lookup_file_id(path);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(181);
    loop {
        let mut table = world_deny_table()
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if let Some(entry) = table
            .iter_mut()
            .find(|entry| same_world_deny(entry, path, id))
        {
            match &mut entry.state {
                ShareState::Restoring => {
                    drop(table);
                    if std::time::Instant::now() > deadline {
                        return Err(KernelError::Apply(
                            "dest deny restore still in progress; child was not started".into(),
                        ));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(2));
                    continue;
                }
                ShareState::Live { count, .. } => {
                    *count = count.saturating_add(1);
                    return Ok(true);
                }
            }
        }
        let Some(id) = id else {
            return Err(KernelError::Apply(format!(
                "{}: file id unavailable; child was not started",
                path.display()
            )));
        };
        if let Some(restore) = join_live_world_deny(path)? {
            // The live journal is the original descriptor. The file may
            // not be denied yet if the writer died after the journal.
            if let Err(err) = ensure_world_deny_ace(path) {
                drop(restore);
                return Err(err);
            }
            table.push(WorldDeny {
                id,
                path: path.to_path_buf(),
                state: ShareState::Live { count: 1, restore },
            });
            return Ok(true);
        }
        let world = WorldSid::new()?;
        let restore = deny_dest_ace(path, world.0)?;
        table.push(WorldDeny {
            id,
            path: path.to_path_buf(),
            state: ShareState::Live { count: 1, restore },
        });
        return Ok(true);
    }
}

#[cfg(any(feature = "mxc", feature = "docker"))]
fn release_world_deny(path: &Path) {
    let id = lookup_file_id(path);
    let restore = {
        let mut table = world_deny_table()
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let Some(index) = table
            .iter()
            .position(|entry| same_world_deny(entry, path, id))
        else {
            return;
        };
        let state = std::mem::replace(&mut table[index].state, ShareState::Restoring);
        let ShareState::Live { count, restore } = state else {
            return;
        };
        if count > 1 {
            table[index].state = ShareState::Live {
                count: count - 1,
                restore,
            };
            return;
        }
        restore
    };
    // `AclRestore` takes the MSYS grant lock. That must not run while
    // this table lock is held. The `Restoring` entry stops a new jail
    // from saving the still-denied DACL.
    drop(restore);
    let mut table = world_deny_table()
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    if let Some(index) = table.iter().position(|entry| {
        same_world_deny(entry, path, id) && matches!(entry.state, ShareState::Restoring)
    }) {
        table.swap_remove(index);
    }
}

#[cfg(any(feature = "mxc", feature = "docker"))]
impl Drop for DestDenyHold {
    fn drop(&mut self) {
        for path in self.paths.drain(..).rev() {
            release_world_deny(&path);
        }
    }
}

/// Dest files that get an Everyone-deny ACE.
///
/// The ACE blocks every caller, including `CreateProcessSecurityEnvironment`
/// in the next jail. That call returns `0x80070005` while the ACE is held.
/// Read-only toolchain trees stay in the sandbox spec and off this list.
/// A Python `Lib/**/*.pem` is the shared case: one jail's ACE stops the
/// next jail from starting. Workspace secrets stay on the list.
#[cfg(any(feature = "mxc", feature = "docker"))]
pub(crate) fn dacl_world_deny_paths(policy: &super::KernelPolicy) -> Vec<PathBuf> {
    let roots: Vec<&Path> = policy
        .grants()
        .iter()
        .filter(|grant| grant.access == super::KernelAccess::ReadWrite)
        .map(|grant| grant.path.as_path())
        .collect();
    policy
        .dest_denies()
        .iter()
        .filter(|deny| roots.iter().any(|root| path_is_under(&deny.path, root)))
        .map(|deny| deny.path.clone())
        .collect()
}

#[cfg(any(feature = "mxc", feature = "docker"))]
pub(crate) fn hold_world_dest_files(paths: &[PathBuf]) -> Result<DestDenyHold, KernelError> {
    let mut held = Vec::new();
    for path in paths {
        match acquire_world_deny(path) {
            Ok(true) => held.push(path.clone()),
            Ok(false) => {}
            Err(err) => {
                for path in held.iter().rev() {
                    release_world_deny(path);
                }
                return Err(err);
            }
        }
    }
    Ok(DestDenyHold { paths: held })
}

fn grant_isolated_msys(
    process: Handle,
    leaf: &str,
    restricted: Handle,
    world: Handle,
    package: Handle,
) -> Result<(), KernelError> {
    if let Some(prefix) = child_bno_prefix(process)? {
        let mut session = 0u32;
        let session_ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) };
        let mut paths = vec![format!(r"\BaseNamedObjects\{prefix}\{leaf}")];
        if session_ok != 0 && session != 0 {
            paths.push(format!(
                r"\Sessions\{session}\BaseNamedObjects\{prefix}\{leaf}"
            ));
        }
        let mut last = None;
        let mut granted = false;
        for path in &paths {
            match ensure_msys_shared_dir(path, restricted, world, package) {
                Ok(()) => {
                    granted = true;
                    break;
                }
                Err(err) => last = Some(err),
            }
        }
        if !granted {
            return Err(last.unwrap_or_else(|| {
                KernelError::Apply("msys isolated directory was not granted".into())
            }));
        }
    }
    if package.is_null() {
        return Ok(());
    }
    // An AppContainer does not see the global leaf. Its object directory
    // is `\Sessions\<n>\AppContainerNamedObjects\<package SID>`.
    grant_appcontainer_msys(leaf, restricted, world, package)
}

fn grant_appcontainer_msys(
    leaf: &str,
    restricted: Handle,
    world: Handle,
    package: Handle,
) -> Result<(), KernelError> {
    let text = sid_handle_string(package)?;
    let mut session = 0u32;
    let session_ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) };
    let mut paths = Vec::new();
    if session_ok != 0 && session != 0 {
        paths.push(format!(
            r"\Sessions\{session}\AppContainerNamedObjects\{text}\{leaf}"
        ));
    }
    paths.push(format!(
        r"\BaseNamedObjects\AppContainerNamedObjects\{text}\{leaf}"
    ));
    let mut last = None;
    for path in &paths {
        match ensure_msys_shared_dir(path, restricted, world, package) {
            Ok(()) => return Ok(()),
            Err(err) => last = Some(err),
        }
    }
    Err(last.unwrap_or_else(|| {
        KernelError::Apply("appcontainer msys directory was not granted".into())
    }))
}

fn sid_handle_string(sid: Handle) -> Result<String, KernelError> {
    let len = unsafe { GetLengthSid(sid) };
    if len == 0 || len > 256 {
        return Err(last_error("GetLengthSid package"));
    }
    let mut copy = vec![0u8; len as usize];
    let copied = unsafe { CopySid(len, copy.as_mut_ptr(), sid) };
    if copied == 0 {
        return Err(last_error("CopySid package"));
    }
    sid_to_string(&copy)
}

fn child_bno_prefix(process: Handle) -> Result<Option<String>, KernelError> {
    let mut token = ptr::null_mut();
    let opened = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) };
    if opened == 0 {
        return Err(last_error("OpenProcessToken BNO"));
    }
    let token = CloseOnDrop(token);
    let mut bytes = 0u32;
    unsafe {
        GetTokenInformation(token.0, 44, ptr::null_mut(), 0, &mut bytes);
    }
    if bytes < 16 {
        return Ok(None);
    }
    let mut buf = vec![0u8; bytes as usize];
    let ok =
        unsafe { GetTokenInformation(token.0, 44, buf.as_mut_ptr().cast(), bytes, &mut bytes) };
    if ok == 0 {
        return Err(last_error("GetTokenInformation TokenBnoIsolation"));
    }
    let prefix = unsafe { buf.as_ptr().cast::<*mut u16>().read() };
    let enabled = unsafe { *buf.as_ptr().add(8) };
    if prefix.is_null() || enabled == 0 {
        return Ok(None);
    }
    let mut len = 0usize;
    while unsafe { *prefix.add(len) } != 0 && len < 512 {
        len += 1;
    }
    if len == 0 {
        return Ok(None);
    }
    Ok(Some(String::from_utf16_lossy(unsafe {
        std::slice::from_raw_parts(prefix, len)
    })))
}

/// Open the AppContainer named-object directory for inheritance.
/// `GetAppContainerNamedObjectPath` returns that directory. The hook
/// creates a relative MSYS leaf under the returned handle.
fn open_appcontainer_namespace(token: Handle, package: Handle) -> CloseOnDrop {
    let Some(path) = appcontainer_namespace_path(token, package) else {
        eprintln!("workpen: appcontainer named object path unavailable");
        return CloseOnDrop(ptr::null_mut());
    };
    match open_directory_status(&path, MSYS_DIR_ACCESS) {
        Ok(handle) => {
            let marked =
                unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
            if marked == 0 {
                unsafe { CloseHandle(handle) };
                eprintln!("workpen: appcontainer named object inherit failed");
                return CloseOnDrop(ptr::null_mut());
            }
            CloseOnDrop(handle)
        }
        Err(status) => {
            eprintln!(
                "workpen: appcontainer named objects skipped ntstatus {status:#x} path {path}"
            );
            CloseOnDrop(ptr::null_mut())
        }
    }
}

fn appcontainer_namespace_path(token: Handle, package: Handle) -> Option<String> {
    let mut wide = vec![0u16; 512];
    let mut returned = 0u32;
    let ok = unsafe {
        GetAppContainerNamedObjectPath(
            token,
            ptr::null_mut(),
            wide.len() as u32,
            wide.as_mut_ptr(),
            &mut returned,
        )
    };
    if ok != 0 {
        let end = wide
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(wide.len());
        if end > 0 {
            let mut text = String::from_utf16_lossy(&wide[..end]);
            if !text.starts_with('\\') {
                let mut session = 0u32;
                let session_ok =
                    unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) };
                if session_ok == 0 {
                    return None;
                }
                text = format!(r"\Sessions\{session}\{text}");
            }
            return Some(text);
        }
    }
    let text = sid_handle_string(package).ok()?;
    let mut session = 0u32;
    let session_ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) };
    if session_ok == 0 {
        return None;
    }
    Some(format!(
        r"\Sessions\{session}\AppContainerNamedObjects\{text}"
    ))
}

fn duplicate_into(process: Handle, source: Handle) -> Result<Handle, KernelError> {
    if source.is_null() || process.is_null() {
        return Ok(ptr::null_mut());
    }
    let mut remote = ptr::null_mut();
    // DUPLICATE_SAME_ACCESS is 2. The child uses the handle in its own
    // syscall, so it must not depend on the parent's handle value.
    let ok = unsafe { DuplicateHandle(GetCurrentProcess(), source, process, &mut remote, 0, 0, 2) };
    if ok == 0 || remote.is_null() {
        // A null namespace makes MSYS create `\BaseNamedObjects\msys-*`,
        // which an AppContainer cannot do (`0xC0000022`).
        return Err(last_error("DuplicateHandle"));
    }
    Ok(remote)
}

/// Stock MSYS creates its shared directory in `\BaseNamedObjects`. An
/// AppContainer is denied that path. `namespace` is a handle in the
/// child. The hook turns the absolute name into a relative leaf.
/// A null namespace only replaces the security descriptor.
///
/// Directory create and the named pipe are the calls MSYS makes from
/// `DllMain`. Named `NtCreateSection` gets the same descriptor.
/// `SEC_IMAGE` stays on the real stub: the loader opens `\KnownDlls`.
fn pipe_prefix_for(package: Handle) -> String {
    let Ok(text) = sid_handle_string(package) else {
        return r"LOCAL\".to_string();
    };
    let mut session = 0u32;
    unsafe {
        ProcessIdToSessionId(GetCurrentProcessId(), &mut session);
    }
    msys_hook::appcontainer_pipe_prefix(&format!(r"AppContainerNamedObjects\{text}"), session)
}

fn install_msys_creator_hooks(
    process: Handle,
    restricted: Handle,
    package: Handle,
    namespace: Handle,
) -> Result<(), KernelError> {
    let sd = remote_user_and_restricted_sd(process, restricted, package)?;
    let root = namespace as u64;
    let sd_addr = sd as u64;
    let directory = &b"NtCreateDirectoryObject\0"[..];
    let dir_syscall = ntdll_syscall(process, directory)?;
    let dir_code = if root == 0 {
        msys_hook::sd_replace_shellcode(sd_addr, dir_syscall)
    } else {
        msys_hook::directory_retarget_shellcode(root, sd_addr, dir_syscall)
    };
    install_ntdll_hook(process, directory, &dir_code)?;
    let pipe_export = &b"NtCreateNamedPipeFile\0"[..];
    let pipe_syscall = ntdll_syscall(process, pipe_export)?;
    let pipe_code = if root == 0 {
        msys_hook::sd_replace_shellcode(sd_addr, pipe_syscall)
    } else {
        // Keep MSYS's create arguments and this descriptor. A null
        // descriptor makes the write-end open return access denied.
        msys_hook::pipe_local_shellcode(&pipe_prefix_for(package), sd_addr, pipe_syscall)
    };
    install_ntdll_hook(process, pipe_export, &pipe_code)?;
    // A null DACL does not grant the package SID. The second MSYS image
    // then fails `CreateFileMapping shared.5` with Win32 error 5.
    let section = &b"NtCreateSection\0"[..];
    let section_syscall = ntdll_syscall(process, section)?;
    let section_code = msys_hook::section_sd_shellcode(sd_addr, section_syscall);
    install_ntdll_hook(process, section, &section_code)?;
    if let Ok(syscall) = ntdll_syscall(process, &b"NtCreateSectionEx\0"[..]) {
        let code = msys_hook::section_sd_shellcode(sd_addr, syscall);
        install_ntdll_hook(process, &b"NtCreateSectionEx\0"[..], &code)?;
    }
    // `tty_list::mutex.0` is a named mutant. A null DACL does not grant
    // the package SID, so the second image gets Win32 error 5.
    for export in [&b"NtCreateMutant\0"[..]] {
        let syscall = ntdll_syscall(process, export)?;
        let code = msys_hook::sd_replace_shellcode(sd_addr, syscall);
        install_ntdll_hook(process, export, &code)?;
    }
    Ok(())
}

fn host_syscall(export: &[u8]) -> Result<u32, KernelError> {
    let stub = ntdll_export(export)?;
    let mut head = [0u8; 8];
    unsafe { std::ptr::copy_nonoverlapping(stub, head.as_mut_ptr(), 8) };
    if head[0..4] != [0x4C, 0x8B, 0xD1, 0xB8] {
        let name = String::from_utf8_lossy(export);
        return Err(KernelError::Apply(format!(
            "{name} host stub {:02x?}",
            &head[..]
        )));
    }
    Ok(u32::from_le_bytes(head[4..8].try_into().unwrap()))
}

fn retarget_ntdll_hook(process: Handle, export: &[u8], code: &[u8]) -> Result<(), KernelError> {
    if code.len() > msys_hook::HOOK_CAVE_BYTES {
        return Err(KernelError::Apply(format!(
            "msys hook is {} bytes",
            code.len()
        )));
    }
    let stub = ntdll_export(export)?;
    let cave = alloc_hook_cave(process, stub as usize);
    if cave.is_null() {
        return Err(last_error("VirtualAllocEx pipe open hook"));
    }
    if !write_remote(process, cave, code) {
        return Err(last_error("WriteProcessMemory pipe open hook"));
    }
    let rel = (cave as isize).wrapping_sub(stub as isize + 5);
    let rel = i32::try_from(rel)
        .map_err(|_| KernelError::Apply("pipe open hook cave is out of rel32 range".to_string()))?;
    let mut patch = vec![0xE9];
    patch.extend_from_slice(&rel.to_le_bytes());
    if !write_remote(process, stub.cast(), &patch) {
        return Err(last_error("WriteProcessMemory pipe open stub"));
    }
    unsafe { FlushInstructionCache(process, stub.cast(), patch.len()) };
    Ok(())
}

fn ntdll_syscall(process: Handle, export: &[u8]) -> Result<u32, KernelError> {
    let stub = ntdll_export(export)?;
    let mut head = [0u8; 8];
    let read = unsafe {
        ReadProcessMemory(
            process,
            stub.cast(),
            head.as_mut_ptr(),
            head.len(),
            ptr::null_mut(),
        )
    };
    if read == 0 {
        return Err(last_error("ReadProcessMemory ntdll"));
    }
    if head[0..4] != [0x4C, 0x8B, 0xD1, 0xB8] {
        let name = String::from_utf8_lossy(export);
        return Err(KernelError::Apply(format!(
            "{name} stub {:02x?}",
            &head[..]
        )));
    }
    Ok(u32::from_le_bytes(head[4..8].try_into().unwrap()))
}

fn install_ntdll_hook(process: Handle, export: &[u8], code: &[u8]) -> Result<(), KernelError> {
    if code.len() > msys_hook::HOOK_CAVE_BYTES {
        return Err(KernelError::Apply(format!(
            "msys hook is {} bytes",
            code.len()
        )));
    }
    let stub = ntdll_export(export)?;
    let cave = alloc_hook_cave(process, stub as usize);
    if cave.is_null() {
        return Err(last_error("VirtualAllocEx near ntdll"));
    }
    if !write_remote(process, cave, code) {
        return Err(last_error("WriteProcessMemory shellcode"));
    }
    let rel = (cave as isize).wrapping_sub(stub as isize + 5);
    let rel = i32::try_from(rel)
        .map_err(|_| KernelError::Apply("msys hook cave is out of rel32 range".to_string()))?;
    let mut patch = vec![0xE9];
    patch.extend_from_slice(&rel.to_le_bytes());
    if !write_remote(process, stub.cast(), &patch) {
        return Err(last_error("WriteProcessMemory ntdll stub"));
    }
    // The loader has already executed ntdll. Without this flush the
    // child can run the old stub, or a torn one, and MSYS dies in DllMain.
    unsafe { FlushInstructionCache(process, stub.cast(), patch.len()) };
    Ok(())
}
fn ntdll_export(name: &[u8]) -> Result<*mut u8, KernelError> {
    let module_name = wide_os(OsStr::new("ntdll.dll"));
    let module = unsafe { GetModuleHandleW(module_name.as_ptr()) };
    if module.is_null() {
        return Err(last_error("GetModuleHandleW ntdll"));
    }
    let addr = unsafe { GetProcAddress(module, name.as_ptr()) };
    if addr.is_null() {
        return Err(last_error("GetProcAddress NtCreateNamedPipeFile"));
    }
    Ok(addr.cast())
}

fn remote_user_and_restricted_sd(
    process: Handle,
    restricted: Handle,
    package: Handle,
) -> Result<*mut core::ffi::c_void, KernelError> {
    let user = current_user_sid()?;
    let remote = unsafe { VirtualAllocEx(process, ptr::null_mut(), 512, 0x3000, 0x04) };
    if remote.is_null() {
        return Err(last_error("VirtualAllocEx security descriptor"));
    }
    let mut buf = vec![0u8; 512];
    let sd = buf.as_mut_ptr();
    let acl = unsafe { sd.add(64) };
    let mut ready = unsafe {
        InitializeSecurityDescriptor(sd, 1) != 0
            && InitializeAcl(acl, 400, 2) != 0
            && AddAccessAllowedAce(
                acl,
                2,
                msys_hook::OBJECT_ACE_MASK,
                user.as_ptr().cast_mut().cast(),
            ) != 0
            && AddAccessAllowedAce(acl, 2, msys_hook::OBJECT_ACE_MASK, restricted) != 0
    };
    if ready && !package.is_null() {
        ready = unsafe { AddAccessAllowedAce(acl, 2, msys_hook::OBJECT_ACE_MASK, package) != 0 };
    }
    ready = ready && unsafe { SetSecurityDescriptorDacl(sd, 1, acl, 0) != 0 };
    if !ready {
        return Err(last_error("pipe security descriptor"));
    }
    unsafe {
        sd.add(32)
            .cast::<*mut core::ffi::c_void>()
            .write(remote.add(64));
    }
    if !write_remote(process, remote, &buf) {
        return Err(last_error("WriteProcessMemory security descriptor"));
    }
    Ok(remote)
}

fn alloc_hook_cave(process: Handle, stub: usize) -> *mut core::ffi::c_void {
    let page = stub & !0xFFFF;
    for step in 1..512usize {
        let hint = page.wrapping_sub(step * 0x10000) as *mut core::ffi::c_void;
        let got =
            unsafe { VirtualAllocEx(process, hint, msys_hook::HOOK_CAVE_BYTES, 0x3000, 0x40) };
        if !got.is_null() {
            return got;
        }
    }
    ptr::null_mut()
}

fn write_remote(process: Handle, addr: *mut core::ffi::c_void, bytes: &[u8]) -> bool {
    let ok =
        unsafe { WriteProcessMemory(process, addr, bytes.as_ptr(), bytes.len(), ptr::null_mut()) };
    if ok != 0 {
        return true;
    }
    let mut old = 0u32;
    if unsafe { VirtualProtectEx(process, addr, bytes.len(), 0x40, &mut old) } == 0 {
        return false;
    }
    let ok =
        unsafe { WriteProcessMemory(process, addr, bytes.as_ptr(), bytes.len(), ptr::null_mut()) };
    unsafe {
        VirtualProtectEx(process, addr, bytes.len(), old, &mut old);
    }
    ok != 0
}

fn restricted_namespace_names() -> Vec<String> {
    // Only `Restricted`. Nulling `\BaseNamedObjects` itself breaks
    // AppContainer creation in tests that run at the same time.
    let mut names = vec![r"\BaseNamedObjects\Restricted".to_string()];
    let mut session = 0u32;
    let ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) };
    if ok != 0 && session != 0 {
        names.push(format!(r"\Sessions\{session}\BaseNamedObjects\Restricted"));
    }
    names
}

fn msys_dll_beside(program: &Path) -> Option<PathBuf> {
    let dll = program.parent()?.join("msys-2.0.dll");
    dll.is_file().then_some(dll)
}

fn msys_shared_id(dll: &Path) -> Option<String> {
    let bytes = std::fs::read(dll).ok()?;
    // The version banner is `shared id: msys-2.0S<n>`. A bare scan can
    // match an earlier `msys-2.0S` byte run that is not the shared id.
    shared_id_after(&bytes, b"shared id: msys-2.0S")
        .or_else(|| shared_id_after(&bytes, b"msys-2.0S"))
}

fn shared_id_after(bytes: &[u8], needle: &[u8]) -> Option<String> {
    let rel = bytes
        .windows(needle.len())
        .position(|window| window == needle)?;
    let start = rel + needle.len();
    let digits = bytes[start..]
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    if digits == 0 {
        return None;
    }
    Some(format!(
        "msys-2.0S{}",
        String::from_utf8_lossy(&bytes[start..start + digits])
    ))
}

fn msys_install_nt_path(dll: &Path) -> Result<Vec<u16>, KernelError> {
    let wide = wide_path(dll);
    // SAFETY: `wide` is a NUL-terminated path. The share mode matches
    // MSYS `FILE_SHARE_VALID_FLAGS` so a running git does not block the open.
    let file = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | 0x4,
            ptr::null_mut(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    if file.is_null() || file == INVALID_HANDLE_VALUE {
        return Err(last_error("CreateFileW msys dll"));
    }
    let mut buf = vec![0u16; 32768];
    // SAFETY: `file` is the open DLL; `buf` receives the Win32 path.
    let n = unsafe { GetFinalPathNameByHandleW(file, buf.as_mut_ptr(), buf.len() as Dword, 0) };
    unsafe { CloseHandle(file) };
    if n == 0 || n as usize >= buf.len() {
        return Err(last_error("GetFinalPathNameByHandleW"));
    }
    buf.truncate(n as usize);
    normalize_msys_install_path(&mut buf);
    Ok(buf)
}

/// MSYS turns the DLL path into an NT path and hashes that, including
/// the file name. `\??\` is `\\?\` with the second character replaced.
fn normalize_msys_install_path(path: &mut Vec<u16>) {
    let slash = u16::from(b'\\');
    let question = u16::from(b'?');
    let prefixed = path.len() >= 2 && path[0] == slash && path[1] == slash;
    if !prefixed {
        let mut next = vec![slash, slash, question, slash];
        next.append(path);
        *path = next;
    }
    if path.len() >= 2 {
        path[1] = question;
    }
}

/// Cygwin `hash_path_name`: each unit is upcased, then
/// `hash = ch + (hash << 6) + (hash << 16) - hash` in 64 bits.
fn hash_path_name(mut hash: u64, name: &[u16]) -> u64 {
    let upper = upcase_path(name);
    for unit in upper {
        let ch = u64::from(unit);
        hash = ch
            .wrapping_add(hash.wrapping_shl(6))
            .wrapping_add(hash.wrapping_shl(16))
            .wrapping_sub(hash);
    }
    hash
}

fn upcase_path(name: &[u16]) -> Vec<u16> {
    let mut out = name.to_vec();
    if out.is_empty() {
        return out;
    }
    // LOCALE_INVARIANT + LCMAP_UPPERCASE. ASCII matches
    // `RtlUpcaseUnicodeChar`. A failed map still uppercases A-Z.
    let mapped = unsafe {
        LCMapStringW(
            0x007F,
            0x0000_0200,
            name.as_ptr(),
            name.len() as i32,
            out.as_mut_ptr(),
            out.len() as i32,
        )
    };
    if mapped == 0 {
        for unit in &mut out {
            if (u16::from(b'a')..=u16::from(b'z')).contains(unit) {
                *unit -= 32;
            }
        }
    }
    out
}

fn ensure_msys_shared_dir(
    name: &str,
    restricted: Handle,
    world: Handle,
    package: Handle,
) -> Result<(), KernelError> {
    // Two jails read the same DACL, then each writes its own SID.
    // The second write drops the first SID, and the next open is
    // access denied. Hold the mutex for the whole update.
    let _hold = lock_msys_grant()?;
    let dir = match open_directory_status(name, 0x0006_0000) {
        Ok(dir) => dir,
        Err(status)
            if status == STATUS_OBJECT_NAME_NOT_FOUND || status == STATUS_OBJECT_PATH_NOT_FOUND =>
        {
            match create_msys_directory(name, restricted, world, package) {
                Ok(dir) => dir,
                Err(status) => {
                    return Err(KernelError::Apply(format!(
                        "msys shared create {name} failed (ntstatus {status:#x})"
                    )));
                }
            }
        }
        Err(status) if status == STATUS_ACCESS_DENIED => {
            // A normal user does not have SeTakeOwnershipPrivilege.
            // Owning the directory is not how the grant is applied.
            return Err(KernelError::Apply(format!(
                "msys shared directory {name} is not writable (ntstatus {status:#x})"
            )));
        }
        Err(status) => {
            return Err(KernelError::Apply(format!(
                "msys shared open {name} failed (ntstatus {status:#x})"
            )));
        }
    };
    secure_msys_directory(dir, name, restricted, package)
}

fn take_directory_ownership(name: &str) -> Result<(), KernelError> {
    enable_privilege("SeTakeOwnershipPrivilege")?;
    let dir = open_directory_status(name, WRITE_OWNER | 0x0002_0000).map_err(|status| {
        KernelError::Apply(format!(
            "NtOpenDirectoryObject {name} WRITE_OWNER failed (ntstatus {status:#x})"
        ))
    })?;
    let user = current_user_sid()?;
    // SAFETY: `dir` is open for WRITE_OWNER. `user` is a SID copy.
    let set = unsafe {
        SetSecurityInfo(
            dir,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            user.as_ptr().cast_mut().cast(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    unsafe { CloseHandle(dir) };
    if set != 0 {
        return Err(win32_error("SetSecurityInfo owner", set));
    }
    Ok(())
}

fn enable_privilege(name: &str) -> Result<(), KernelError> {
    let mut token = ptr::null_mut();
    // SAFETY: current process. Adjust plus query is enough to enable one privilege.
    let opened = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    };
    if opened == 0 {
        return Err(last_error("OpenProcessToken privileges"));
    }
    let token = CloseOnDrop(token);
    let wide = wide_os(OsStr::new(name));
    let mut luid = Luid {
        low_part: 0,
        high_part: 0,
    };
    // SAFETY: `wide` is a NUL-terminated privilege name.
    let looked = unsafe { LookupPrivilegeValueW(ptr::null(), wide.as_ptr(), &mut luid) };
    if looked == 0 {
        return Err(last_error("LookupPrivilegeValueW"));
    }
    let mut state = TokenPrivileges {
        count: 1,
        attr: LuidAndAttributes {
            luid,
            attributes: SE_PRIVILEGE_ENABLED,
        },
    };
    // SAFETY: `state` is one privilege. Previous state is unused.
    let adjusted = unsafe {
        AdjustTokenPrivileges(token.0, 0, &mut state, 0, ptr::null_mut(), ptr::null_mut())
    };
    let err = unsafe { GetLastError() };
    if adjusted == 0 || err == 1300 {
        return Err(KernelError::Apply(format!(
            "AdjustTokenPrivileges {name} failed (win32 {err})"
        )));
    }
    Ok(())
}

fn current_user_sid() -> Result<Vec<u8>, KernelError> {
    let token = open_current_process_token()?;
    token_user_sid(token.0)
}

fn token_user_sid(token: Handle) -> Result<Vec<u8>, KernelError> {
    let mut bytes = 0u32;
    unsafe {
        GetTokenInformation(token, TOKEN_USER, ptr::null_mut(), 0, &mut bytes);
    }
    if bytes < 8 {
        return Err(last_error("GetTokenInformation TokenUser"));
    }
    let mut buf = vec![0u8; bytes as usize];
    // SAFETY: `buf` is `bytes` long. The class is TokenUser.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TOKEN_USER,
            buf.as_mut_ptr().cast(),
            bytes,
            &mut bytes,
        )
    };
    if ok == 0 {
        return Err(last_error("GetTokenInformation TokenUser"));
    }
    let sid = unsafe { buf.as_ptr().cast::<Handle>().read() };
    if sid.is_null() {
        return Err(KernelError::Apply("TokenUser SID is null".into()));
    }
    let len = unsafe { GetLengthSid(sid) };
    if len == 0 || len > 256 {
        return Err(last_error("GetLengthSid"));
    }
    let mut copy = vec![0u8; len as usize];
    // SAFETY: `sid` is the TokenUser SID inside `buf`, which stays alive.
    let copied = unsafe { CopySid(len, copy.as_mut_ptr(), sid) };
    if copied == 0 {
        return Err(last_error("CopySid"));
    }
    Ok(copy)
}

fn open_directory_status(name: &str, access: u32) -> Result<Handle, i32> {
    let mut wide: Vec<u16> = OsStr::new(name).encode_wide().collect();
    let bytes = u16::try_from(wide.len() * 2).unwrap_or(u16::MAX);
    let mut us = UnicodeString {
        length: bytes,
        maximum_length: bytes,
        buffer: wide.as_mut_ptr(),
    };
    let mut attrs = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: ptr::null_mut(),
        object_name: &mut us,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: ptr::null_mut(),
        security_quality_of_service: ptr::null_mut(),
    };
    let mut handle = ptr::null_mut();
    // SAFETY: `us` and `wide` live for the call.
    let status = unsafe { NtOpenDirectoryObject(&mut handle, access, &mut attrs) };
    if status != 0 || handle.is_null() {
        return Err(status);
    }
    Ok(handle)
}

fn create_msys_directory(
    name: &str,
    restricted: Handle,
    world: Handle,
    package: Handle,
) -> Result<Handle, i32> {
    let mut sd = [0u64; 8];
    let sd_ptr = sd.as_mut_ptr().cast::<u8>();
    // ACLs must be DWORD-aligned. A `Vec<u8>` is not.
    let mut acl_words = vec![0u32; 64];
    let acl = acl_words.as_mut_ptr().cast::<u8>();
    let mut ready = unsafe {
        InitializeSecurityDescriptor(sd_ptr, 1) != 0
            && InitializeAcl(acl, acl_words.len() as Dword * 4, 2) != 0
            && AddAccessAllowedAce(acl, 2, MSYS_DIR_WRITE_DAC, world) != 0
            && AddAccessAllowedAce(acl, 2, MSYS_DIR_ACCESS, restricted) != 0
    };
    if ready && !package.is_null() {
        ready = unsafe { AddAccessAllowedAce(acl, 2, MSYS_DIR_ACCESS, package) != 0 };
    }
    ready = ready && unsafe { SetSecurityDescriptorDacl(sd_ptr, 1, acl, 0) != 0 };
    if !ready {
        return Err(STATUS_OBJECT_PATH_NOT_FOUND);
    }
    let mut wide: Vec<u16> = OsStr::new(name).encode_wide().collect();
    let bytes = u16::try_from(wide.len() * 2).unwrap_or(u16::MAX);
    let mut us = UnicodeString {
        length: bytes,
        maximum_length: bytes,
        buffer: wide.as_mut_ptr(),
    };
    let mut attrs = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: ptr::null_mut(),
        object_name: &mut us,
        attributes: OBJ_CASE_INSENSITIVE | OBJ_OPENIF,
        security_descriptor: sd.as_mut_ptr().cast(),
        security_quality_of_service: ptr::null_mut(),
    };
    let mut handle = ptr::null_mut();
    // SAFETY: `sd`, `acl`, `us`, and `wide` live for the call.
    let status = unsafe { NtCreateDirectoryObject(&mut handle, MSYS_DIR_WRITE_DAC, &mut attrs) };
    if status != 0 || handle.is_null() {
        return Err(status);
    }
    Ok(handle)
}

fn grant_sid_on_directory(dir: Handle, sid: Handle, rights: Dword) -> Result<(), KernelError> {
    let mut owner = ptr::null_mut();
    let mut group = ptr::null_mut();
    let mut dacl = ptr::null_mut();
    let mut sacl = ptr::null_mut();
    let mut sd = ptr::null_mut();
    // SAFETY: `dir` is an open object directory.
    let got = unsafe {
        GetSecurityInfo(
            dir,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            &mut owner,
            &mut group,
            &mut dacl,
            &mut sacl,
            &mut sd,
        )
    };
    if got != 0 {
        return Err(win32_error("GetSecurityInfo", got));
    }
    let _sd = LocalMem(sd);
    // A null DACL already grants every SID. The caller adds an
    // inheritable section allow when this returns.
    if dacl.is_null() {
        return Ok(());
    }
    let new_acl = match acl_with_grant(dacl, sid, rights) {
        Ok(acl) => acl,
        Err(err) => return Err(err),
    };
    // SAFETY: `new_acl` is a LocalAlloc ACL from SetEntriesInAclW.
    let applied = unsafe {
        SetSecurityInfo(
            dir,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            new_acl.0,
            ptr::null_mut(),
        )
    };
    if applied != 0 {
        return Err(win32_error("SetSecurityInfo", applied));
    }
    Ok(())
}

/// `sec_none` passes a null descriptor, so `SID.1` inherits this
/// directory. The directory-open ACE is not inheritable. Children need
/// an allow for the user and for `S-1-5-12`.
fn secure_msys_directory(
    dir: Handle,
    name: &str,
    restricted: Handle,
    package: Handle,
) -> Result<(), KernelError> {
    let granted = grant_sid_on_directory(dir, restricted, MSYS_DIR_ACCESS);
    let packaged = if package.is_null() {
        Ok(())
    } else {
        grant_sid_on_directory(dir, package, MSYS_DIR_ACCESS)
    };
    let inherited = append_inheritable_section_allows(dir, restricted, package);
    // `Restricted` is not the parent of `SID.1`.
    let existing = if name.contains("msys-") {
        grant_existing_user_section(name, restricted, package)
    } else {
        Ok(())
    };
    // An earlier Git bash creates `shared.5` and `tty_list::mutex.0`
    // with a DACL that does not name this jail. The next bash then
    // gets Win32 error 5.
    if name.contains("msys-") {
        grant_existing_children(dir, name, restricted, package);
    }
    unsafe { CloseHandle(dir) };
    granted.map_err(|err| KernelError::Apply(format!("msys shared ACE {name}: {err}")))?;
    packaged.map_err(|err| KernelError::Apply(format!("msys package ACE {name}: {err}")))?;
    inherited.map_err(|err| KernelError::Apply(format!("msys inherit {name}: {err}")))?;
    if let Err(err) = existing {
        eprintln!("workpen: msys user section skipped: {name}: {err}");
    }
    Ok(())
}

thread_local! {
    static MSYS_GRANT_HELD: Cell<bool> = const { Cell::new(false) };
}

fn lock_msys_grant() -> Result<MsysGrantLock, KernelError> {
    // Same-thread SetNamedSecurityInfo error paths restore under this
    // mutex. A Windows mutex is not recursive.
    if MSYS_GRANT_HELD.with(|held| held.get()) {
        return Ok(MsysGrantLock {
            mutex: ptr::null_mut(),
            clears_grant: false,
        });
    }
    let mutex = lock_named_mutex(r"Local\workpen-msys-grant")?;
    MSYS_GRANT_HELD.with(|held| held.set(true));
    Ok(MsysGrantLock {
        mutex,
        clears_grant: true,
    })
}

/// One private MSYS image is debugged at a time. `WaitForDebugEvent` is
/// one queue per process, and six overlapping copies close each other's
/// thread handles. Other programs still overlap.
fn lock_msys_debug() -> Result<MsysGrantLock, KernelError> {
    let mutex = lock_named_mutex(r"Local\workpen-msys-debug")?;
    Ok(MsysGrantLock {
        mutex,
        clears_grant: false,
    })
}

fn lock_named_mutex(name: &str) -> Result<Handle, KernelError> {
    let name = wide_os(OsStr::new(name));
    let mutex = unsafe { CreateMutexW(ptr::null_mut(), 0, name.as_ptr()) };
    if mutex.is_null() {
        return Err(last_error("CreateMutexW msys grant"));
    }
    let wait = unsafe { WaitForSingleObject(mutex, 180_000) };
    if wait == WAIT_TIMEOUT {
        unsafe { CloseHandle(mutex) };
        return Err(KernelError::Apply(
            "msys grant lock busy; child was not started; wait for the other workpen Git jail to exit and retry".into(),
        ));
    }
    if wait != 0 && wait != 0x80 {
        unsafe { CloseHandle(mutex) };
        return Err(KernelError::Apply(format!(
            "msys grant lock failed ({wait})"
        )));
    }
    Ok(mutex)
}

struct MsysGrantLock {
    mutex: Handle,
    clears_grant: bool,
}

impl Drop for MsysGrantLock {
    fn drop(&mut self) {
        if self.mutex.is_null() {
            return;
        }
        if self.clears_grant {
            MSYS_GRANT_HELD.with(|held| held.set(false));
        }
        unsafe {
            ReleaseMutex(self.mutex);
            CloseHandle(self.mutex);
        }
        self.mutex = ptr::null_mut();
    }
}

fn append_inheritable_section_allows(
    object: Handle,
    restricted: Handle,
    package: Handle,
) -> Result<(), KernelError> {
    let user = current_user_sid()?;
    let user_sid = user.as_ptr().cast_mut().cast();
    let (dacl, _sd) = object_dacl(object)?;
    let have_user = acl_has_inherit_allow(dacl, user_sid, MSYS_INHERIT_ACCESS);
    let have_restricted = acl_has_inherit_allow(dacl, restricted, MSYS_INHERIT_ACCESS);
    let have_package =
        package.is_null() || acl_has_inherit_allow(dacl, package, MSYS_INHERIT_ACCESS);
    if have_user && have_restricted && have_package {
        return Ok(());
    }
    // Copying the existing ACL into a fixed buffer returns win32 1344
    // (`ERROR_ALLOTTED_SPACE_EXCEEDED`) on the Git MSYS leaf. Build the
    // merged ACL with `SetEntriesInAclW`, which sizes the result.
    let flags = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
    let trustee = |sid| TrusteeW {
        p_multiple_trustee: ptr::null_mut(),
        multiple_trustee_operation: NO_MULTIPLE_TRUSTEE,
        trustee_form: TRUSTEE_IS_SID,
        trustee_type: TRUSTEE_IS_WELL_KNOWN_GROUP,
        ptstr_name: sid,
    };
    let mut entries = Vec::new();
    if !have_user {
        entries.push(ExplicitAccessW {
            grf_access_permissions: MSYS_INHERIT_ACCESS,
            grf_access_mode: GRANT_ACCESS,
            grf_inheritance: flags,
            trustee: trustee(user_sid),
        });
    }
    if !have_restricted {
        entries.push(ExplicitAccessW {
            grf_access_permissions: MSYS_INHERIT_ACCESS,
            grf_access_mode: GRANT_ACCESS,
            grf_inheritance: flags,
            trustee: trustee(restricted),
        });
    }
    if !package.is_null() && !have_package {
        entries.push(ExplicitAccessW {
            grf_access_permissions: MSYS_INHERIT_ACCESS,
            grf_access_mode: GRANT_ACCESS,
            grf_inheritance: flags,
            trustee: trustee(package),
        });
    }
    let mut new_acl = ptr::null_mut();
    let set = unsafe {
        SetEntriesInAclW(
            entries.len() as u32,
            entries.as_mut_ptr(),
            dacl,
            &mut new_acl,
        )
    };
    if set != 0 {
        return Err(win32_error("SetEntriesInAclW", set));
    }
    let new_acl = LocalMem(new_acl);
    let applied = unsafe {
        SetSecurityInfo(
            object,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            new_acl.0,
            ptr::null_mut(),
        )
    };
    if applied != 0 {
        return Err(win32_error("SetSecurityInfo", applied));
    }
    Ok(())
}

fn object_dacl(object: Handle) -> Result<(Handle, LocalMem), KernelError> {
    let mut owner = ptr::null_mut();
    let mut group = ptr::null_mut();
    let mut dacl = ptr::null_mut();
    let mut sacl = ptr::null_mut();
    let mut sd = ptr::null_mut();
    let got = unsafe {
        GetSecurityInfo(
            object,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            &mut owner,
            &mut group,
            &mut dacl,
            &mut sacl,
            &mut sd,
        )
    };
    if got != 0 {
        return Err(win32_error("GetSecurityInfo", got));
    }
    Ok((dacl, LocalMem(sd)))
}

fn ace_count(acl: Handle) -> u16 {
    if acl.is_null() {
        return 0;
    }
    let bytes = acl.cast::<u8>();
    unsafe { u16::from_le_bytes([*bytes.add(4), *bytes.add(5)]) }
}

fn acl_has_inherit_allow(acl: Handle, sid: Handle, mask: Dword) -> bool {
    if acl.is_null() || sid.is_null() {
        return false;
    }
    let count = u32::from(ace_count(acl));
    for index in 0..count {
        let mut ace = ptr::null_mut();
        if unsafe { GetAce(acl, index, &mut ace) } == 0 || ace.is_null() {
            return false;
        }
        let bytes = ace.cast::<u8>();
        let size = unsafe { u16::from_le_bytes([*bytes.add(2), *bytes.add(3)]) };
        if size < 20 {
            continue;
        }
        let kind = unsafe { *bytes };
        let flags = unsafe { *bytes.add(1) };
        let ace_mask = unsafe {
            u32::from_le_bytes([*bytes.add(4), *bytes.add(5), *bytes.add(6), *bytes.add(7)])
        };
        if kind != 0 || flags & (OBJECT_INHERIT_ACE as u8) == 0 {
            continue;
        }
        if ace_mask & mask != mask {
            continue;
        }
        if unsafe { EqualSid(bytes.add(8).cast(), sid) } != 0 {
            return true;
        }
    }
    false
}

/// MSYS `user_info::create` opens `SID.1` with `OBJ_OPENIF`. An existing
/// section does not inherit a directory ACE added later.
fn grant_existing_user_section(
    dir_name: &str,
    restricted: Handle,
    package: Handle,
) -> Result<(), KernelError> {
    let user = current_user_sid()?;
    let text = sid_to_string(&user)?;
    grant_open_section(&format!(r"{dir_name}\{text}.1"), restricted, package)
}

fn grant_open_section(path: &str, restricted: Handle, package: Handle) -> Result<(), KernelError> {
    match open_section_status(path, 0x0006_0000) {
        Ok(section) => {
            let inherited = append_inheritable_section_allows(section, restricted, package);
            let packaged = if package.is_null() {
                Ok(())
            } else {
                grant_sid_on_directory(section, package, MSYS_SECTION_ACCESS)
            };
            unsafe { CloseHandle(section) };
            inherited?;
            packaged
        }
        Err(status)
            if status == STATUS_OBJECT_NAME_NOT_FOUND || status == STATUS_OBJECT_PATH_NOT_FOUND =>
        {
            Ok(())
        }
        Err(status) => {
            eprintln!("workpen: msys section open {path} ntstatus {status:#x}");
            Ok(())
        }
    }
}

fn grant_open_mutant(path: &str, restricted: Handle, package: Handle) -> Result<(), KernelError> {
    match open_mutant_status(path, 0x0006_0000) {
        Ok(mutant) => {
            let inherited = append_inheritable_section_allows(mutant, restricted, package);
            let packaged = if package.is_null() {
                Ok(())
            } else {
                grant_sid_on_directory(mutant, package, MSYS_SECTION_ACCESS)
            };
            unsafe { CloseHandle(mutant) };
            inherited?;
            packaged
        }
        Err(status)
            if status == STATUS_OBJECT_NAME_NOT_FOUND || status == STATUS_OBJECT_PATH_NOT_FOUND =>
        {
            Ok(())
        }
        Err(status) => {
            eprintln!("workpen: msys mutant open {path} ntstatus {status:#x}");
            Ok(())
        }
    }
}

fn grant_existing_children(dir: Handle, dir_name: &str, restricted: Handle, package: Handle) {
    for (name, type_name) in list_directory_objects(dir) {
        if name.is_empty() || name == "." || name == ".." {
            continue;
        }
        let path = format!(r"{dir_name}\{name}");
        let result = match type_name.as_str() {
            "Section" => grant_open_section(&path, restricted, package),
            "Mutant" => grant_open_mutant(&path, restricted, package),
            _ => Ok(()),
        };
        if let Err(err) = result {
            eprintln!("workpen: msys child {path} skipped: {err}");
        }
    }
}

fn list_directory_objects(dir: Handle) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut context = 0u32;
    let mut restart = 1u8;
    // `u64` keeps the directory entry aligned for its string pointers.
    let mut buf = vec![0u64; 128];
    for _ in 0..64 {
        buf.fill(0);
        let mut returned = 0u32;
        let status = unsafe {
            NtQueryDirectoryObject(
                dir,
                buf.as_mut_ptr().cast(),
                (buf.len() * 8) as u32,
                1,
                restart,
                &mut context,
                &mut returned,
            )
        };
        restart = 0;
        // STATUS_NO_MORE_ENTRIES
        if status == 0x8000_001A_u32 as i32 {
            break;
        }
        if status != 0 {
            if !msys_status_is_access_denied(status) {
                eprintln!("workpen: NtQueryDirectoryObject ntstatus {status:#x}");
            }
            break;
        }
        let info = unsafe { &*buf.as_ptr().cast::<ObjectDirectoryInformation>() };
        found.push((
            unicode_string_to_owned(&info.name),
            unicode_string_to_owned(&info.type_name),
        ));
    }
    found
}

fn unicode_string_to_owned(value: &UnicodeString) -> String {
    if value.buffer.is_null() || value.length < 2 {
        return String::new();
    }
    let len = (value.length as usize) / 2;
    let slice = unsafe { std::slice::from_raw_parts(value.buffer, len) };
    String::from_utf16_lossy(slice)
}

fn open_mutant_status(name: &str, access: u32) -> Result<Handle, i32> {
    let mut wide: Vec<u16> = OsStr::new(name).encode_wide().collect();
    let bytes = u16::try_from(wide.len() * 2).unwrap_or(u16::MAX);
    let mut us = UnicodeString {
        length: bytes,
        maximum_length: bytes,
        buffer: wide.as_mut_ptr(),
    };
    let mut attrs = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: ptr::null_mut(),
        object_name: &mut us,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: ptr::null_mut(),
        security_quality_of_service: ptr::null_mut(),
    };
    let mut handle = ptr::null_mut();
    let status = unsafe { NtOpenMutant(&mut handle, access, &mut attrs) };
    if status != 0 || handle.is_null() {
        return Err(status);
    }
    Ok(handle)
}

#[repr(C)]
struct ObjectDirectoryInformation {
    name: UnicodeString,
    type_name: UnicodeString,
}

fn sid_to_string(sid: &[u8]) -> Result<String, KernelError> {
    let mut wide = ptr::null_mut();
    let ok = unsafe { ConvertSidToStringSidW(sid.as_ptr().cast_mut().cast(), &mut wide) };
    if ok == 0 || wide.is_null() {
        return Err(last_error("ConvertSidToStringSidW"));
    }
    let mut len = 0usize;
    unsafe {
        while *wide.add(len) != 0 && len < 200 {
            len += 1;
        }
    }
    let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(wide, len) });
    unsafe { LocalFree(wide.cast()) };
    if text.is_empty() {
        return Err(KernelError::Apply("empty SID string".into()));
    }
    Ok(text)
}

fn open_section_status(name: &str, access: u32) -> Result<Handle, i32> {
    let mut wide: Vec<u16> = OsStr::new(name).encode_wide().collect();
    let bytes = u16::try_from(wide.len() * 2).unwrap_or(u16::MAX);
    let mut us = UnicodeString {
        length: bytes,
        maximum_length: bytes,
        buffer: wide.as_mut_ptr(),
    };
    let mut attrs = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: ptr::null_mut(),
        object_name: &mut us,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: ptr::null_mut(),
        security_quality_of_service: ptr::null_mut(),
    };
    let mut handle = ptr::null_mut();
    let status = unsafe { NtOpenSection(&mut handle, access, &mut attrs) };
    if status != 0 || handle.is_null() {
        return Err(status);
    }
    Ok(handle)
}

fn acl_with_grant(old: Handle, sid: Handle, rights: Dword) -> Result<LocalMem, KernelError> {
    let mut entry = ExplicitAccessW {
        grf_access_permissions: rights,
        grf_access_mode: GRANT_ACCESS,
        grf_inheritance: NO_INHERITANCE,
        trustee: TrusteeW {
            p_multiple_trustee: ptr::null_mut(),
            multiple_trustee_operation: NO_MULTIPLE_TRUSTEE,
            trustee_form: TRUSTEE_IS_SID,
            trustee_type: TRUSTEE_IS_WELL_KNOWN_GROUP,
            ptstr_name: sid,
        },
    };
    let mut new_acl = ptr::null_mut();
    // SAFETY: `entry` lives for the call. `old` may be null.
    let set = unsafe { SetEntriesInAclW(1, &mut entry, old, &mut new_acl) };
    if set != 0 || new_acl.is_null() {
        return Err(win32_error("SetEntriesInAclW", set));
    }
    Ok(LocalMem(new_acl))
}

#[repr(C)]
struct TokenDefaultDacl {
    default_dacl: *mut u8,
}

fn grant_token_default_dacl(
    token: Handle,
    sid: Handle,
    package: Handle,
) -> Result<(), KernelError> {
    // A null token default does not become a null object DACL.
    // `sec_none` needs an allow that names `S-1-5-12`, the user, and,
    // for an AppContainer, the package SID. Everyone does not satisfy
    // that last check, so a new temp file was access denied.
    let user = token_user_sid(token)?;
    let world = WorldSid::new().map_err(|_| KernelError::Apply("world SID".into()))?;
    let mut acl_words = vec![0u32; 128];
    let acl = acl_words.as_mut_ptr().cast::<u8>();
    let mask = GENERIC_ALL | 0x001F_FFFF;
    let mut ready = unsafe {
        InitializeAcl(acl, (acl_words.len() * 4) as Dword, 2) != 0
            && AddAccessAllowedAce(acl, 2, mask, world.0) != 0
            && AddAccessAllowedAce(acl, 2, mask, user.as_ptr().cast_mut().cast()) != 0
            && AddAccessAllowedAce(acl, 2, mask, sid) != 0
    };
    if ready && !package.is_null() {
        ready = unsafe { AddAccessAllowedAce(acl, 2, mask, package) != 0 };
    }
    if !ready {
        return Err(last_error("default DACL"));
    }
    let info = TokenDefaultDacl { default_dacl: acl };
    // SAFETY: `acl_words` stays alive for the call. The kernel copies it.
    let set = unsafe {
        SetTokenInformation(
            token,
            TOKEN_DEFAULT_DACL,
            (&raw const info).cast_mut().cast(),
            std::mem::size_of::<TokenDefaultDacl>() as Dword,
        )
    };
    if set == 0 {
        return Err(last_error("SetTokenInformation TokenDefaultDacl"));
    }
    Ok(())
}

/// Process-lifetime AppContainer for [`super::KernelPolicy::spawn_reexec`].
///
/// The package sid stays valid until process exit. Callers copy the
/// pointer out of the mutex and must not free it.
struct ReexecSlot {
    package: Handle,
    capability: Handle,
    _profile: windows_net::AppContainerProfile,
    _capability: CapabilitySid,
    _loopback: windows_net::LoopbackExempt,
}

// SAFETY: both SIDs are owned by this slot and freed only when the slot
// drops at process exit. The mutex publishes the slot; callers only read
// the pointer values.
unsafe impl Send for ReexecSlot {}

static REEXEC: Mutex<Option<ReexecSlot>> = Mutex::new(None);
static REEXEC_BLOCKED: Mutex<Option<BlockedReexecSlot>> = Mutex::new(None);
static REEXEC_CREATES: AtomicU64 = AtomicU64::new(0);

struct BlockedReexecSlot {
    package: Handle,
    _profile: windows_net::AppContainerProfile,
}

// SAFETY: the package SID is owned by the profile in this slot. The
// mutex is the only share. Drop frees the profile.
unsafe impl Send for BlockedReexecSlot {}

pub(super) fn reexec_profile_creates() -> u64 {
    REEXEC_CREATES.load(Ordering::Relaxed)
}

struct CapabilitySid(Handle);

impl CapabilitySid {
    /// `S-1-15-3-1`, the internet client capability. Not a profile-read
    /// capability and not private-network.
    fn internet_client() -> Result<Self, KernelError> {
        let authority = SidIdentifierAuthority {
            value: [0, 0, 0, 0, 0, 15],
        };
        let mut sid = ptr::null_mut();
        // SAFETY: `authority` lives for the call. Subauthorities 3, 1 are
        // SECURITY_CAPABILITY_BASE_RID and internet client.
        let ok =
            unsafe { AllocateAndInitializeSid(&authority, 2, 3, 1, 0, 0, 0, 0, 0, 0, &mut sid) };
        if ok == 0 || sid.is_null() {
            return Err(last_error("AllocateAndInitializeSid"));
        }
        Ok(Self(sid))
    }
}

impl Drop for CapabilitySid {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` came from AllocateAndInitializeSid.
            unsafe {
                FreeSid(self.0);
            }
            self.0 = ptr::null_mut();
        }
    }
}

fn cached_reexec(blocked: bool) -> Result<(Handle, Handle), KernelError> {
    if blocked {
        cached_reexec_blocked()
    } else {
        cached_reexec_open()
    }
}

fn cached_reexec_open() -> Result<(Handle, Handle), KernelError> {
    let mut slot = REEXEC
        .lock()
        .map_err(|_| KernelError::Apply("re-exec profile cache is poisoned".into()))?;
    if let Some(existing) = slot.as_ref() {
        return Ok((existing.package, existing.capability));
    }
    let capability = CapabilitySid::internet_client()?;
    let attrs = [windows_net::SidAndAttributes {
        sid: capability.0,
        attributes: windows_net::SE_GROUP_ENABLED,
    }];
    let profile = windows_net::AppContainerProfile::create_network_open(&attrs)
        .map_err(prefix_apply("AppContainer profile"))?;
    let package = profile.sid();
    let loopback = windows_net::exempt_package_loopback(package)
        .map_err(prefix_apply("loopback exemption"))?;
    let cap_sid = capability.0;
    REEXEC_CREATES.fetch_add(1, Ordering::Relaxed);
    *slot = Some(ReexecSlot {
        package,
        capability: cap_sid,
        _profile: profile,
        _capability: capability,
        _loopback: loopback,
    });
    Ok((package, cap_sid))
}

/// No internet client capability and no loopback exemption.
/// The name is not the open profile: capabilities are fixed for the
/// life of an AppContainer name.
fn cached_reexec_blocked() -> Result<(Handle, Handle), KernelError> {
    let mut slot = REEXEC_BLOCKED
        .lock()
        .map_err(|_| KernelError::Apply("re-exec blocked profile cache is poisoned".into()))?;
    if let Some(existing) = slot.as_ref() {
        return Ok((existing.package, ptr::null_mut()));
    }
    let profile = windows_net::AppContainerProfile::create_stable("wpnh.reexec.block")
        .map_err(prefix_apply("AppContainer profile"))?;
    let package = profile.sid();
    *slot = Some(BlockedReexecSlot {
        package,
        _profile: profile,
    });
    Ok((package, ptr::null_mut()))
}

pub(super) fn spawn_reexec(
    policy: &super::KernelPolicy,
    cmd: &mut Command,
) -> Result<(KernelApply, ExitStatus), KernelError> {
    let (applied, status, _, timed_out) =
        spawn_reexec_io(policy, cmd, None, StdioCapture::Inherit)?;
    if timed_out {
        return Err(KernelError::Timeout);
    }
    Ok((applied, status))
}

pub(super) fn spawn_reexec_output(
    policy: &super::KernelPolicy,
    cmd: &mut Command,
) -> Result<(KernelApply, std::process::Output), KernelError> {
    let (applied, status, output, timed_out) =
        spawn_reexec_io(policy, cmd, None, StdioCapture::Collect)?;
    if timed_out {
        return Err(KernelError::Timeout);
    }
    Ok((
        applied,
        output.unwrap_or_else(|| std::process::Output {
            status,
            stdout: Vec::new(),
            stderr: Vec::new(),
        }),
    ))
}

fn spawn_reexec_io(
    policy: &super::KernelPolicy,
    cmd: &mut Command,
    timeout: Option<Duration>,
    capture: StdioCapture,
) -> Result<(KernelApply, ExitStatus, Option<std::process::Output>, bool), KernelError> {
    let program = resolve_program(cmd.get_program())?;
    if program
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case("ping.exe"))
    {
        return Err(KernelError::Apply(
            "ICMP is not available in the re-exec jail".into(),
        ));
    }
    let started = Instant::now();
    let deadline = timeout.map(|limit| started + limit);
    let prepared = prepare_reexec(policy, &program, deadline)?;
    let child_timeout = match remaining_after(started, timeout) {
        Ok(left) => left,
        Err(err) => return Err(restore_prepared(prepared, err)),
    };
    spawn_prepared(prepared, cmd, child_timeout, capture)
}

pub(super) fn spawn_reexec_timeout(
    policy: &super::KernelPolicy,
    cmd: &mut Command,
    timeout: Duration,
) -> Result<(KernelApply, ExitStatus), KernelError> {
    let (applied, status, _, timed_out) =
        spawn_reexec_io(policy, cmd, Some(timeout), StdioCapture::Inherit)?;
    if timed_out {
        return Err(KernelError::Timeout);
    }
    Ok((applied, status))
}

pub(super) fn spawn_reexec_timeout_output(
    policy: &super::KernelPolicy,
    cmd: &mut Command,
    timeout: Duration,
) -> Result<(KernelApply, std::process::Output, bool), KernelError> {
    let (applied, status, output, timed_out) =
        spawn_reexec_io(policy, cmd, Some(timeout), StdioCapture::Collect)?;
    Ok((
        applied,
        output.unwrap_or_else(|| std::process::Output {
            status,
            stdout: Vec::new(),
            stderr: Vec::new(),
        }),
        timed_out,
    ))
}

pub(super) fn spawn_reexec_forward(
    policy: &super::KernelPolicy,
    cmd: &mut Command,
    timeout: Option<Duration>,
) -> Result<(KernelApply, ExitStatus, bool), KernelError> {
    let (applied, status, _, timed_out) =
        spawn_reexec_io(policy, cmd, timeout, StdioCapture::Forward)?;
    Ok((applied, status, timed_out))
}

/// AppContainer for [`super::KernelPolicy::spawn_reexec`].
///
/// `network_blocked` gets no internet client capability and no loopback
/// exemption. An open policy keeps both. Profile-secret denies use the
/// package SID, not Everyone, so a missed restore cannot lock the user
/// out of their own directory.
fn prepare_reexec(
    policy: &super::KernelPolicy,
    program: &Path,
    deadline: Option<Instant>,
) -> Result<Prepared, KernelError> {
    let _ = take_stamp_extra_denies();
    let _clear_extras = ClearStampExtras;
    let mut prepared = prepare_write_restricted(policy)?;
    let (package_sid, cap_sid) = cached_reexec(policy.network_blocked())?;
    for path in rw_grant_paths(policy) {
        grant_package_root(policy, &path, package_sid, &mut prepared.acl_guards)
            .map_err(|err| annotate_path(&path, err))?;
    }
    prepared
        .acl_guards
        .extend(grant_write_deny_aces(policy, package_sid)?);
    grant_traverse_dirs(policy, package_sid, &mut prepared.acl_guards)?;
    grant_create_dirs(policy, package_sid, &mut prepared.acl_guards)?;
    for path in read_grant_paths(policy) {
        if let Err(err) = grant_package_read(policy, &path, package_sid, &mut prepared.acl_guards) {
            let err = annotate_path(&path, err);
            // `Drop` lists a no-stamp read tree. Timeout restore does not.
            if matches!(err, KernelError::Timeout) {
                return Err(restore_prepared(prepared, err));
            }
            return Err(err);
        }
    }
    let mut deny_paths = dest_deny_paths(policy);
    for path in take_stamp_extra_denies() {
        if !deny_paths.iter().any(|have| same_win_path(have, &path)) {
            deny_paths.push(path);
        }
    }
    prepared
        .acl_guards
        .extend(deny_dest_aces(&deny_paths, package_sid)?);
    // Package SID, not Everyone.
    for path in profile_secret_dirs() {
        match deny_dest_ace(&path, package_sid) {
            Ok(guard) => prepared.acl_guards.push(guard),
            Err(err) => return Err(annotate_path(&path, err)),
        }
    }
    if let Err(err) = grant_program_execute(
        policy,
        program,
        package_sid,
        &mut prepared.acl_guards,
        deadline,
    )
    .map_err(|err| annotate_path(program, err))
    {
        return Err(restore_prepared(prepared, err));
    }
    let jail_temp = prepared.jail_temp.clone();
    grant_default_temp(package_sid, &jail_temp, &mut prepared.acl_guards)?;
    grant_platform_temp(package_sid, &mut prepared.acl_guards)?;
    prepared.package = package_sid;
    let mut attrs = Vec::new();
    if !cap_sid.is_null() {
        attrs.push(windows_net::SidAndAttributes {
            sid: cap_sid,
            attributes: windows_net::SE_GROUP_ENABLED,
        });
    }
    prepared.token = wrap_appcontainer_token_caps(prepared.token, package_sid, &attrs)?;
    prepared.helper = None;
    prepared.wfp_skipped = false;
    prepared._net = None;
    prepared.private_msys = stage_private_msys(&mut prepared, program)?;
    Ok(prepared)
}

fn read_grant_paths(policy: &super::KernelPolicy) -> Vec<PathBuf> {
    let rw = rw_grant_paths(policy);
    let mut paths = Vec::new();
    for grant in policy.grants() {
        if grant.access == super::KernelAccess::Read
            && !rw.iter().any(|path| path == &grant.path)
            && !paths.iter().any(|path| path == &grant.path)
        {
            paths.push(grant.path.clone());
        }
    }
    paths
}

/// Eight unpinned roots. Evicting a hold strips allows a live child may
/// still be using. Raise the cap only if a real host shows that.
const STAMP_CACHE_CAP: usize = 8;
const FILE_ID_INFO_CLASS: i32 = 18;

#[derive(Clone)]
struct StampDir {
    relative: PathBuf,
    volume: u64,
    file_id: u128,
    write_time: u64,
    change_time: u64,
}

struct ReadStampHold {
    sid: Vec<u8>,
    directories: Vec<StampDir>,
    guards: Vec<AclRestore>,
}

// SAFETY: the guards hold process-wide kernel handles and LocalAlloc
// memory, the same way `CloseOnDrop` is `Send`. The map mutex is the share.
unsafe impl Send for ReadStampHold {}

impl Drop for ReadStampHold {
    fn drop(&mut self) {
        for guard in &mut self.guards {
            if guard.stamp_id.is_some() && wide_missing(&guard.path) {
                if let Some(id) = guard.stamp_id.take() {
                    forget_stamp_row(id);
                }
                guard.mark_restored();
            }
        }
    }
}

struct StampSlot {
    generation: u64,
    seq: u64,
    hold: ReadStampHold,
}

struct StampCache {
    slots: HashMap<(u64, u128), StampSlot>,
    gates: HashMap<(u64, u128), Arc<Mutex<()>>>,
    pins: HashSet<(u64, u128)>,
    next_gen: u64,
    next_seq: u64,
}

impl Default for StampCache {
    fn default() -> Self {
        Self {
            slots: HashMap::new(),
            gates: HashMap::new(),
            pins: HashSet::new(),
            next_gen: 1,
            next_seq: 1,
        }
    }
}

struct StampView {
    generation: u64,
    sid: Vec<u8>,
    directories: Vec<StampDir>,
}

struct StampOutcome {
    guards: Vec<AclRestore>,
    directories: Vec<StampDir>,
    publish: bool,
}

struct PendingStampFile {
    path: PathBuf,
    id: Option<(u64, u128)>,
}

struct StampWalk<'a> {
    root: &'a Path,
    sid: Handle,
    skip: &'a [PathBuf],
    /// Names `prepare_write_restricted` already denied for Everyone.
    /// `WRITE_DAC` on those files is access denied. The package deny
    /// is written after this walk.
    dest_denies: &'a [super::DestDeny],
    deny_policy: &'a crate::DenyPolicy,
    /// File ids of dest denies and of secrets found while walking.
    secret_ids: HashMap<(u64, u128), ()>,
    pending: Vec<PendingStampFile>,
    /// A vanished directory, reparse, or deny-glob name. No file allow is
    /// written anywhere under the unwalked root, and the hold is not cached.
    block_files: bool,
    /// Directories `stamp_level` has already opened. A second name for one of
    /// them is not listed again.
    seen: HashSet<(u64, u128)>,
    /// Directories the reparse secret scan has already opened. This set does
    /// not stop `stamp_level` from granting that same directory.
    reparse_seen: HashSet<(u64, u128)>,
    guards: Vec<AclRestore>,
    directories: Vec<StampDir>,
    publish: bool,
}

#[cfg(test)]
thread_local! {
    static STAMP_AFTER_LIST: Cell<Option<fn(&Path)>> = const { Cell::new(None) };
}

#[cfg(test)]
fn set_stamp_after_list(hook: Option<fn(&Path)>) {
    STAMP_AFTER_LIST.with(|slot| slot.set(hook));
}

#[cfg(test)]
thread_local! {
    static STAMP_LIST_FIRST: Cell<Option<&'static str>> = const { Cell::new(None) };
}

#[cfg(test)]
fn set_stamp_list_first(name: Option<&'static str>) {
    STAMP_LIST_FIRST.with(|slot| slot.set(name));
}

#[cfg(test)]
thread_local! {
    static STAMP_WIN32_5_NAME: Cell<Option<&'static str>> = const { Cell::new(None) };
}

#[cfg(test)]
fn set_stamp_win32_5_name(name: Option<&'static str>) {
    STAMP_WIN32_5_NAME.with(|slot| slot.set(name));
}

fn stamp_forced_win32_5(wide: &[u16]) -> bool {
    #[cfg(test)]
    {
        let Some(name) = STAMP_WIN32_5_NAME.with(|slot| slot.get()) else {
            return false;
        };
        return units_to_path(wide)
            .file_name()
            .and_then(|file| file.to_str())
            == Some(name);
    }
    #[cfg(not(test))]
    {
        let _ = wide;
        false
    }
}

fn stamp_after_list(dir: &Path) {
    #[cfg(test)]
    if let Some(hook) = STAMP_AFTER_LIST.with(|slot| slot.get()) {
        hook(dir);
    }
    // The argument is only read by the test hook. A library build still
    // has to accept it, or `-D unused-variables` fails the Windows jobs.
    #[cfg(not(test))]
    let _ = dir;
}

fn order_stamp_list(entries: &mut [std::io::Result<std::fs::DirEntry>]) {
    #[cfg(test)]
    {
        let Some(first) = STAMP_LIST_FIRST.with(|slot| slot.get()) else {
            return;
        };
        let lead = OsStr::new(first);
        entries.sort_by(|left, right| {
            let rank = |entry: &std::io::Result<std::fs::DirEntry>| {
                entry
                    .as_ref()
                    .ok()
                    .is_some_and(|row| row.file_name() == lead)
            };
            rank(right).cmp(&rank(left))
        });
    }
    #[cfg(not(test))]
    {
        let _ = entries;
    }
}

fn name_needs_verbatim(name: &OsStr) -> bool {
    let units: Vec<u16> = name.encode_wide().collect();
    if units.is_empty() {
        return false;
    }
    let last = units[units.len() - 1];
    if last != u16::from(b'.') && last != u16::from(b' ') {
        return false;
    }
    units.as_slice() != [u16::from(b'.')] && units.as_slice() != [u16::from(b'.'), u16::from(b'.')]
}

fn child_stamp_path(parent_listed: &Path, parent_final: &Path, name: &OsStr) -> PathBuf {
    if name_needs_verbatim(name) {
        parent_final.join(name)
    } else {
        parent_listed.join(name)
    }
}

thread_local! {
    static STAMP_EXTRA_DENIES: std::cell::RefCell<Vec<PathBuf>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

fn take_stamp_extra_denies() -> Vec<PathBuf> {
    STAMP_EXTRA_DENIES.with(|slot| std::mem::take(&mut *slot.borrow_mut()))
}

fn push_stamp_extra_deny(path: PathBuf) {
    STAMP_EXTRA_DENIES.with(|slot| {
        let mut rows = slot.borrow_mut();
        if !rows.iter().any(|have| same_win_path(have, &path)) {
            rows.push(path);
        }
    });
}

struct ClearStampExtras;

impl Drop for ClearStampExtras {
    fn drop(&mut self) {
        let _ = take_stamp_extra_denies();
    }
}

enum StampPublish {
    Done,
    Retry,
}

enum StampMeta {
    Missing,
    Fail(std::io::Error),
}

struct StampIdentity {
    volume: u64,
    file_id: u128,
    write_time: u64,
    change_time: u64,
}

struct StampTreeRevoke {
    id: u64,
    dir: Vec<u16>,
    sid: Vec<u32>,
    skip: Vec<PathBuf>,
}

fn stamp_cache_lock() -> std::sync::MutexGuard<'static, StampCache> {
    static CACHE: OnceLock<Mutex<StampCache>> = OnceLock::new();
    CACHE
        .get_or_init(|| Mutex::new(StampCache::default()))
        .lock()
        .unwrap_or_else(|err| err.into_inner())
}

fn stamp_tree_rows() -> &'static Mutex<Vec<StampTreeRevoke>> {
    static ROWS: OnceLock<Mutex<Vec<StampTreeRevoke>>> = OnceLock::new();
    ROWS.get_or_init(|| Mutex::new(Vec::new()))
}

fn next_stamp_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

fn lock_gate(gate: &Arc<Mutex<()>>) -> std::sync::MutexGuard<'_, ()> {
    gate.lock().unwrap_or_else(|err| err.into_inner())
}

/// The `Arc` is created under the map mutex. Wait only after that mutex drops.
fn stamp_gate(key: (u64, u128)) -> Arc<Mutex<()>> {
    let mut cache = stamp_cache_lock();
    cache
        .gates
        .entry(key)
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone()
}

fn stamp_view(key: (u64, u128)) -> Option<StampView> {
    let cache = stamp_cache_lock();
    let slot = cache.slots.get(&key)?;
    Some(StampView {
        generation: slot.generation,
        sid: slot.hold.sid.clone(),
        directories: slot.hold.directories.clone(),
    })
}

fn take_stamp_hold(key: (u64, u128)) -> Option<ReadStampHold> {
    let mut cache = stamp_cache_lock();
    cache.slots.remove(&key).map(|slot| slot.hold)
}

fn insert_stamp_vacant(
    key: (u64, u128),
    sid: Vec<u8>,
    outcome: StampOutcome,
) -> Result<(), StampOutcome> {
    let mut cache = stamp_cache_lock();
    let generation = cache.next_gen;
    let seq = cache.next_seq;
    cache.next_gen = cache.next_gen.wrapping_add(1);
    cache.next_seq = cache.next_seq.wrapping_add(1);
    let Entry::Vacant(entry) = cache.slots.entry(key) else {
        return Err(outcome);
    };
    entry.insert(StampSlot {
        generation,
        seq,
        hold: ReadStampHold {
            sid,
            directories: outcome.directories,
            guards: outcome.guards,
        },
    });
    Ok(())
}

fn forget_stamp_row(id: u64) {
    stamp_tree_rows()
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .retain(|row| row.id != id);
}

fn abandon_stamp_guards(guards: &mut [AclRestore]) {
    for guard in guards {
        if let Some(id) = guard.stamp_id.take() {
            forget_stamp_row(id);
        }
        guard.mark_restored();
    }
}

fn release_stamp_key(key: (u64, u128)) {
    let gate = {
        let cache = stamp_cache_lock();
        let Some(gate) = cache.gates.get(&key).cloned() else {
            return;
        };
        gate
    };
    let _held = lock_gate(&gate);
    let removed = take_stamp_hold(key);
    drop(removed);
}

fn release_stamp_hold(path: &Path) {
    let Ok(ident) = stamp_identity(path) else {
        return;
    };
    release_stamp_key((ident.volume, ident.file_id));
}

fn unpinned_stamp_count(cache: &StampCache) -> usize {
    cache
        .slots
        .keys()
        .filter(|key| !cache.pins.contains(*key))
        .count()
}

fn evict_stamp_if_needed(keep: (u64, u128)) {
    loop {
        let victim = {
            let cache = stamp_cache_lock();
            if cache.slots.contains_key(&keep) {
                return;
            }
            if unpinned_stamp_count(&cache) < STAMP_CACHE_CAP {
                return;
            }
            let oldest = cache
                .slots
                .iter()
                .filter(|(key, _)| !cache.pins.contains(*key))
                .min_by_key(|(_, slot)| slot.seq)
                .map(|(key, slot)| (*key, slot.seq));
            let Some((key, seq)) = oldest else {
                return;
            };
            let gate = cache.gates.get(&key).cloned();
            (key, seq, gate)
        };
        let (key, seq, gate) = victim;
        let Some(gate) = gate else {
            return;
        };
        let _held = lock_gate(&gate);
        let removed = {
            let mut cache = stamp_cache_lock();
            let still = cache
                .slots
                .get(&key)
                .is_some_and(|slot| slot.seq == seq && !cache.pins.contains(&key));
            if still && unpinned_stamp_count(&cache) >= STAMP_CACHE_CAP {
                cache.slots.remove(&key)
            } else {
                None
            }
        };
        drop(removed);
    }
}

#[cfg(test)]
pub(crate) fn pin_read_stamp_cache(path: &Path) {
    let Ok(ident) = stamp_identity(path) else {
        return;
    };
    stamp_cache_lock()
        .pins
        .insert((ident.volume, ident.file_id));
}

#[cfg(test)]
pub(crate) fn drop_read_stamp_cache(path: &Path) {
    let Ok(ident) = stamp_identity(path) else {
        return;
    };
    let key = (ident.volume, ident.file_id);
    stamp_cache_lock().pins.remove(&key);
    release_stamp_key(key);
}

#[cfg(test)]
pub(crate) fn read_stamp_cached(path: &Path) -> bool {
    let Ok(ident) = stamp_identity(path) else {
        return false;
    };
    stamp_cache_lock()
        .slots
        .contains_key(&(ident.volume, ident.file_id))
}

fn units_to_path(wide: &[u16]) -> PathBuf {
    let units: Vec<u16> = wide.iter().copied().take_while(|unit| *unit != 0).collect();
    PathBuf::from(OsString::from_wide(&units))
}

fn wide_missing(wide: &[u16]) -> bool {
    match std::fs::metadata(units_to_path(wide)) {
        Ok(_) => false,
        Err(err) => io_missing(&err),
    }
}

fn io_missing(err: &std::io::Error) -> bool {
    matches!(err.raw_os_error(), Some(2 | 3)) || err.kind() == std::io::ErrorKind::NotFound
}

fn kernel_win32(err: &KernelError) -> Option<u32> {
    let text = err.to_string();
    let marker = "(win32 ";
    let start = text.rfind(marker)? + marker.len();
    let rest = text.get(start..)?;
    let end = rest.find(')')?;
    rest.get(..end)?.parse().ok()
}

fn win32_missing(err: &KernelError) -> bool {
    matches!(kernel_win32(err), Some(2 | 3))
}

fn sid_bytes(sid: Handle) -> Result<Vec<u8>, KernelError> {
    let words = copy_sid_words(sid)?;
    sid_byte_vec(&words)
}

fn open_stamp_dir(wide: &[u16]) -> Result<CloseOnDrop, KernelError> {
    const FILE_READ_ATTRIBUTES: Dword = 0x80;
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
            FILE_SHARE_ALL,
            ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(last_error("open stamp directory"));
    }
    Ok(CloseOnDrop(handle))
}

fn identity_from_handle(file: Handle) -> Result<StampIdentity, KernelError> {
    #[repr(C)]
    struct FileIdInfo {
        volume: u64,
        file_id: [u8; 16],
    }
    #[repr(C)]
    struct Basic {
        _create: i64,
        _access: i64,
        write: i64,
        change: i64,
        _attr: u32,
    }
    let mut id = std::mem::MaybeUninit::<FileIdInfo>::uninit();
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file,
            FILE_ID_INFO_CLASS,
            id.as_mut_ptr().cast(),
            std::mem::size_of::<FileIdInfo>() as u32,
        )
    };
    if ok == 0 {
        return Err(last_error("GetFileInformationByHandleEx file id"));
    }
    let id = unsafe { id.assume_init() };
    let mut basic = std::mem::MaybeUninit::<Basic>::uninit();
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file,
            0,
            basic.as_mut_ptr().cast(),
            std::mem::size_of::<Basic>() as u32,
        )
    };
    if ok == 0 {
        return Err(last_error("GetFileInformationByHandleEx basic"));
    }
    let basic = unsafe { basic.assume_init() };
    Ok(StampIdentity {
        volume: id.volume,
        file_id: u128::from_le_bytes(id.file_id),
        write_time: basic.write as u64,
        change_time: basic.change as u64,
    })
}

fn stamp_identity(path: &Path) -> Result<StampIdentity, KernelError> {
    let opened: crate::deny::DirectoryOpenName = crate::deny::directory_open_name(path);
    if !opened.capable {
        return Err(KernelError::Apply(format!(
            "directory open path is not capable: {}",
            path.display()
        )));
    }
    let file = open_stamp_dir(&opened.wide)?;
    identity_from_handle(file.raw())
}

fn file_id_pair(path: &Path) -> Option<(u64, u128)> {
    let ident = stamp_identity(path).ok()?;
    Some((ident.volume, ident.file_id))
}

fn final_path_from_handle(file: Handle) -> Option<PathBuf> {
    let mut buf = vec![0u16; 512];
    loop {
        let n = unsafe { GetFinalPathNameByHandleW(file, buf.as_mut_ptr(), buf.len() as Dword, 0) };
        if n == 0 {
            return None;
        }
        if n as usize >= buf.len() {
            buf.resize(n as usize + 1, 0);
            continue;
        }
        buf.truncate(n as usize);
        return Some(PathBuf::from(OsString::from_wide(&buf)));
    }
}

fn normalized_final_path(path: &Path) -> Option<String> {
    let opened = crate::deny::directory_open_name(path);
    if !opened.capable {
        return None;
    }
    let file = open_stamp_dir(&opened.wide).ok()?;
    let final_path = final_path_from_handle(file.raw())?;
    Some(normalize_win_path(&final_path))
}

fn final_path_strictly_inside(path: &str, root: &str) -> bool {
    path.starts_with(&format!("{root}\\"))
}

/// Canonicalize ancestors that Win32 would follow, then keep the tail
/// that a non-verbatim open would strip.
fn relocate_verbatim_parents(path: &Path) -> Result<PathBuf, KernelError> {
    let mut prefix = PathBuf::new();
    let mut tail = PathBuf::new();
    let mut in_tail = false;
    for comp in path.components() {
        let needs = matches!(comp, std::path::Component::Normal(name) if name_needs_verbatim(name));
        if in_tail || needs {
            in_tail = true;
            tail.push(comp.as_os_str());
        } else {
            prefix.push(comp.as_os_str());
        }
    }
    if prefix.as_os_str().is_empty() {
        return Ok(tail);
    }
    let parent = dunce::canonicalize(&prefix)
        .map_err(|err| KernelError::Apply(format!("write deny {}: {err}", path.display())))?;
    if tail.as_os_str().is_empty() {
        return Ok(parent);
    }
    Ok(parent.join(tail))
}

fn wide_units_to_path(wide: &[u16]) -> PathBuf {
    let units = wide.strip_suffix(&[0]).unwrap_or(wide);
    PathBuf::from(OsString::from_wide(units))
}

/// A longer chain is refused. Apply must not follow a junction stored earlier.
const VERBATIM_HOP_LIMIT: usize = 8;

fn verbatim_grant_inside(path: &Path, grants: &[super::KernelGrant]) -> bool {
    grants.iter().any(|grant| {
        grant.access == KernelAccess::ReadWrite && super::deny_path_inside(path, &grant.path)
    })
}

fn grant_covers(path: &Path, grants: &[super::KernelGrant]) -> bool {
    verbatim_grant_inside(path, grants)
        || grants.iter().any(|grant| {
            grant.access == KernelAccess::ReadWrite
                && normalize_win_path(path) == normalize_win_path(&grant.path)
        })
}

fn outside_write_deny(path: &Path) -> KernelError {
    KernelError::Apply(format!(
        "write deny must sit inside a read-write grant: {}",
        path.display()
    ))
}

fn write_deny_io(path: &Path, err: &std::io::Error) -> KernelError {
    KernelError::Apply(format!("write deny {}: {err}", path.display()))
}

/// No `FILE_FLAG_OPEN_REPARSE_POINT`: a `\\?\` hop keeps its trailing
/// character and the handle is the target, not the reparse point.
fn open_verbatim_follow(wide: &[u16]) -> Result<CloseOnDrop, std::io::Error> {
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY,
            FILE_SHARE_ALL,
            ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    Ok(CloseOnDrop(handle))
}

fn followed_final(wide: &[u16]) -> Result<PathBuf, std::io::Error> {
    let handle = open_verbatim_follow(wide)?;
    final_path_from_handle(handle.raw())
        .ok_or_else(|| std::io::Error::other("write deny final path"))
}

fn joined_link_target(link: &Path) -> Result<PathBuf, KernelError> {
    let raw = std::fs::read_link(link)
        .map_err(|err| KernelError::Apply(format!("write deny {}: {err}", link.display())))?;
    if raw.is_absolute() {
        return Ok(raw);
    }
    match link.parent() {
        Some(parent) => Ok(parent.join(raw)),
        None => Ok(raw),
    }
}

/// Follow directory symlinks in the tail. The stored path must not still
/// contain a junction for apply to follow later.
fn chase_parent_reparses(
    located: &Path,
    grants: &[super::KernelGrant],
) -> Result<PathBuf, KernelError> {
    let mut prefix = PathBuf::new();
    let mut tail = Vec::new();
    let mut in_tail = false;
    for comp in located.components() {
        let needs = matches!(comp, std::path::Component::Normal(name) if name_needs_verbatim(name));
        if in_tail || needs {
            in_tail = true;
            tail.push(comp.as_os_str().to_os_string());
        } else {
            prefix.push(comp.as_os_str());
        }
    }
    if tail.len() <= 1 {
        return Ok(located.to_path_buf());
    }
    let leaf = tail.pop().expect("tail");
    let mut resolved = prefix;
    let mut hops = 0usize;
    for comp in tail {
        resolved.push(&comp);
        let opened = crate::deny::directory_open_name(&resolved);
        if !opened.capable {
            return Err(outside_write_deny(located));
        }
        let named = wide_units_to_path(&opened.wide);
        let meta = std::fs::symlink_metadata(&named).map_err(|err| write_deny_io(located, &err))?;
        if !meta_is_reparse(&meta) {
            continue;
        }
        hops += 1;
        if hops > VERBATIM_HOP_LIMIT {
            return Err(KernelError::Apply(format!(
                "write deny {}: reparse hop limit",
                located.display()
            )));
        }
        let landed = followed_final(&opened.wide).map_err(|err| write_deny_io(located, &err))?;
        if !grant_covers(&landed, grants) {
            return Err(outside_write_deny(located));
        }
        resolved = landed;
    }
    resolved.push(leaf);
    Ok(resolved)
}

/// The nearest existing ancestor, after junctions, with the missing tail joined back.
fn resolve_missing_through_parents(path: &Path) -> Result<PathBuf, KernelError> {
    let mut tail = Vec::new();
    let mut cursor = path.to_path_buf();
    let budget = path.components().count().saturating_add(2);
    for _ in 0..budget {
        let opened = crate::deny::directory_open_name(&cursor);
        if !opened.capable {
            return Err(outside_write_deny(path));
        }
        let named = wide_units_to_path(&opened.wide);
        match std::fs::symlink_metadata(&named) {
            Ok(_) => {
                let landed =
                    followed_final(&opened.wide).map_err(|err| write_deny_io(path, &err))?;
                let mut resolved = landed;
                for name in tail.iter().rev() {
                    resolved.push(name);
                }
                return Ok(resolved);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let Some(name) = cursor.file_name() else {
                    return Err(outside_write_deny(path));
                };
                tail.push(name.to_os_string());
                let Some(parent) = cursor.parent() else {
                    return Err(outside_write_deny(path));
                };
                if parent.as_os_str().is_empty() || parent == cursor {
                    return Err(outside_write_deny(path));
                }
                cursor = parent.to_path_buf();
            }
            Err(err) => return Err(write_deny_io(path, &err)),
        }
    }
    Err(KernelError::Apply(format!(
        "write deny {}: reparse hop limit",
        path.display()
    )))
}

fn follow_file_landing(
    origin: &Path,
    start: &Path,
    grants: &[super::KernelGrant],
) -> Result<PathBuf, KernelError> {
    let mut current = start.to_path_buf();
    // Later hops only reject an outside landing. The stored object stays
    // this first reparse, not the intermediate link.
    let mut caller: Option<PathBuf> = None;
    for hop in 0..VERBATIM_HOP_LIMIT {
        let opened = crate::deny::directory_open_name(&current);
        if !opened.capable {
            return Err(KernelError::Apply(format!(
                "write deny path is not capable: {}",
                origin.display()
            )));
        }
        let named = wide_units_to_path(&opened.wide);
        if !verbatim_grant_inside(&named, grants) {
            return Err(outside_write_deny(origin));
        }
        match std::fs::symlink_metadata(&named) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if hop == 0 {
                    return Ok(named);
                }
                return Err(outside_write_deny(origin));
            }
            Err(err) => return Err(write_deny_io(origin, &err)),
            Ok(meta) if meta_is_reparse(&meta) => {
                if caller.is_none() {
                    caller = Some(named.clone());
                }
                let keep = caller.clone().unwrap_or_else(|| named.clone());
                match followed_final(&opened.wide) {
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        let next = joined_link_target(&named)?;
                        if !verbatim_grant_inside(&next, grants) {
                            return Err(outside_write_deny(origin));
                        }
                        let next_open = crate::deny::directory_open_name(&next);
                        if !next_open.capable {
                            return Err(outside_write_deny(origin));
                        }
                        let next_named = wide_units_to_path(&next_open.wide);
                        match std::fs::symlink_metadata(&next_named) {
                            Ok(next_meta) if meta_is_reparse(&next_meta) => {
                                current = next;
                                continue;
                            }
                            Ok(_) => {
                                let landed = followed_final(&next_open.wide)
                                    .map_err(|err| write_deny_io(origin, &err))?;
                                if !verbatim_grant_inside(&landed, grants) {
                                    return Err(outside_write_deny(origin));
                                }
                                return Ok(keep);
                            }
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                                let resolved = resolve_missing_through_parents(&next)?;
                                if !verbatim_grant_inside(&resolved, grants) {
                                    return Err(outside_write_deny(origin));
                                }
                                return Ok(keep);
                            }
                            Err(err) => return Err(write_deny_io(origin, &err)),
                        }
                    }
                    Err(err) => return Err(write_deny_io(origin, &err)),
                    Ok(landed) => {
                        if !verbatim_grant_inside(&landed, grants) {
                            return Err(outside_write_deny(origin));
                        }
                        let landed_meta = std::fs::symlink_metadata(&landed)
                            .map_err(|err| write_deny_io(origin, &err))?;
                        if meta_is_reparse(&landed_meta) {
                            current = joined_link_target(&named)?;
                            continue;
                        }
                        return Ok(keep);
                    }
                }
            }
            Ok(_) => {
                let landed =
                    followed_final(&opened.wide).map_err(|err| write_deny_io(origin, &err))?;
                if !verbatim_grant_inside(&landed, grants) {
                    return Err(outside_write_deny(origin));
                }
                if let Some(keep) = caller.clone() {
                    return Ok(keep);
                }
                return Ok(landed);
            }
        }
    }
    Err(KernelError::Apply(format!(
        "write deny {}: reparse hop limit",
        origin.display()
    )))
}

/// Open the dotted or spaced object and store the landing. A missing
/// leaf whose parent is inside the grant is stored and not created.
pub(super) fn seal_verbatim_write_deny(
    path: &Path,
    grants: &[super::KernelGrant],
) -> Result<PathBuf, KernelError> {
    let located = relocate_verbatim_parents(path)?;
    let chased = chase_parent_reparses(&located, grants)?;
    follow_file_landing(path, &chased, grants)
}

pub(super) fn unwalked_is_profile(path: &Path) -> bool {
    let Some(path_id) = file_id_pair(path) else {
        return crate::guard::is_user_home_dir(path);
    };
    let mut opened = false;
    for key in ["USERPROFILE", "HOME"] {
        let Some(raw) = std::env::var_os(key) else {
            continue;
        };
        if raw.is_empty() {
            continue;
        }
        let Some(home_id) = file_id_pair(Path::new(&raw)) else {
            continue;
        };
        opened = true;
        if home_id == path_id {
            return true;
        }
    }
    if opened {
        false
    } else {
        crate::guard::is_user_home_dir(path)
    }
}

/// `Some(true)` when `path` resolved and sits strictly inside a
/// read-write root that also resolved. A grant that does not resolve
/// is skipped. `None` only when `path` itself did not resolve.
fn unwalked_resolved_inside_read_write(policy: &KernelPolicy, path: &Path) -> Option<bool> {
    let path_final = normalized_final_path(path)?;
    for root in rw_grant_paths(policy) {
        // Missing and access-denied grants do not resolve. Keep going
        // so a later root that does open can still contain `path`.
        let Some(root_final) = normalized_final_path(&root) else {
            continue;
        };
        if final_path_strictly_inside(&path_final, &root_final) {
            return Some(true);
        }
    }
    Some(false)
}

fn unwalked_stamp_skip(policy: &KernelPolicy, root: &Path) -> Vec<PathBuf> {
    let root_key = normalize_win_path(root);
    policy
        .unwalked_reads
        .iter()
        .filter(|path| normalize_win_path(path) != root_key)
        .cloned()
        .collect()
}

fn same_win_path(left: &Path, right: &Path) -> bool {
    normalize_win_path(left) == normalize_win_path(right)
}

fn widen_stamp_skip(root: &Path, extra: &[PathBuf]) {
    let root_key = normalize_win_path(root);
    let mut rows = stamp_tree_rows()
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    for row in rows.iter_mut() {
        if normalize_win_path(&units_to_path(&row.dir)) != root_key {
            continue;
        }
        for path in extra {
            if normalize_win_path(path) == root_key {
                continue;
            }
            if !row.skip.iter().any(|have| same_win_path(have, path)) {
                row.skip.push(path.clone());
            }
        }
    }
}

fn live_stamp_root_paths(except: &Path) -> Vec<PathBuf> {
    let except_key = normalize_win_path(except);
    let cache = stamp_cache_lock();
    let mut out: Vec<PathBuf> = Vec::new();
    for slot in cache.slots.values() {
        for guard in &slot.hold.guards {
            if guard.stamp_id.is_none() {
                continue;
            }
            let path = units_to_path(&guard.path);
            if normalize_win_path(&path) == except_key {
                continue;
            }
            if !out.iter().any(|have| same_win_path(have, &path)) {
                out.push(path);
            }
        }
    }
    out
}

fn stamp_dirs_match(root: &Path, dirs: &[StampDir]) -> bool {
    for dir in dirs {
        let path = if dir.relative.as_os_str().is_empty() {
            root.to_path_buf()
        } else {
            root.join(&dir.relative)
        };
        let Ok(ident) = stamp_identity(&path) else {
            return false;
        };
        if ident.volume != dir.volume
            || ident.file_id != dir.file_id
            || ident.write_time != dir.write_time
            || ident.change_time != dir.change_time
        {
            return false;
        }
    }
    true
}

fn revoke_stamp_allow(path: &Path, sid: Handle) -> Result<(), KernelError> {
    let opened = crate::deny::directory_open_name(path);
    if !opened.capable {
        return Err(KernelError::Apply(format!(
            "stamp revoke path is not capable: {}",
            path.display()
        )));
    }
    match revoke_sid_ace_at(&opened.wide, sid, true) {
        Err(err) if win32_missing(&err) => Ok(()),
        other => other,
    }
}

fn revoke_stamp_tree(dir: &Path, sid: Handle, skip: &[PathBuf]) -> Result<(), KernelError> {
    revoke_stamp_under(dir, sid, skip, 0)
}

fn revoke_stamp_under(
    dir: &Path,
    sid: Handle,
    skip: &[PathBuf],
    depth: usize,
) -> Result<(), KernelError> {
    if is_system_path(dir) || is_system_root_grant(dir) {
        return Ok(());
    }
    if depth >= READ_GRANT_DEPTH_LIMIT {
        return Err(revoke_incomplete(dir, "depth limit"));
    }
    let mut failed: Option<KernelError> = None;
    if let Err(err) = revoke_stamp_allow(dir, sid)
        && !acl_is_access_denied(&err)
    {
        failed = Some(err);
    }
    let Some(entries) = read_stamp_revoke_dir(dir)? else {
        return match failed {
            Some(err) => Err(err),
            None => Ok(()),
        };
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => {
                return Err(revoke_incomplete(dir, &format!("cannot list ({err})")));
            }
        };
        let path = entry.path();
        if is_system_path(&path) || is_system_root_grant(&path) || read_grant_skipped(&path, skip) {
            continue;
        }
        let remember = |failed: &mut Option<KernelError>, err: KernelError| {
            if failed.is_none() {
                *failed = Some(err);
            }
        };
        match stamp_meta(&path) {
            Ok(meta) if meta_is_reparse(&meta) => continue,
            Ok(meta) => {
                if let Err(err) = revoke_stamp_allow(&path, sid)
                    && !acl_is_access_denied(&err)
                {
                    remember(&mut failed, err);
                }
                if meta.is_dir()
                    && let Err(err) = revoke_stamp_under(&path, sid, skip, depth + 1)
                {
                    remember(&mut failed, err);
                }
            }
            Err(StampMeta::Missing) => continue,
            Err(StampMeta::Fail(err)) => {
                remember(
                    &mut failed,
                    revoke_incomplete(&path, &format!("cannot stat ({err})")),
                );
            }
        }
    }
    match failed {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

fn revoke_stamp_id(id: u64) -> Result<(), KernelError> {
    let item = {
        let mut rows = stamp_tree_rows()
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let Some(index) = rows.iter().position(|row| row.id == id) else {
            return Ok(());
        };
        rows.remove(index)
    };
    let dir = units_to_path(&item.dir);
    let sid = item.sid.as_ptr().cast_mut().cast();
    let mut skip = item.skip.clone();
    for path in live_stamp_root_paths(&dir) {
        if !skip
            .iter()
            .any(|have| normalize_win_path(have) == normalize_win_path(&path))
        {
            skip.push(path);
        }
    }
    let root_key = normalize_win_path(&dir);
    skip.retain(|path| normalize_win_path(path) != root_key);
    let result = revoke_stamp_tree(&dir, sid, &skip);
    if result.is_err() {
        stamp_tree_rows()
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(item);
    }
    result
}

fn stamp_tree_revoke_guard(
    dir: &Path,
    sid: Handle,
    skip: &[PathBuf],
) -> Result<AclRestore, KernelError> {
    let words = copy_sid_words(sid)?;
    let bytes = sid_byte_vec(&words)?;
    let payload = stamp_tree_payload(&bytes, skip);
    let wide = crate::deny::directory_open_name(dir).wide;
    let id = next_stamp_id();
    let record = acl_journal::write(
        std::process::id(),
        acl_journal::next_order(),
        &wide,
        READ_TREE_REVOKE,
        &payload,
        None,
    )?;
    stamp_tree_rows()
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .push(StampTreeRevoke {
            id,
            dir: wide.clone(),
            sid: words,
            skip: skip.to_vec(),
        });
    Ok(AclRestore {
        path: wide,
        object_type: READ_TREE_REVOKE,
        _sd: LocalMem(ptr::null_mut()),
        dacl: ptr::null_mut(),
        restored: false,
        restore_attributes: None,
        journal: Some(record),
        cover: None,
        revoke_sid: None,
        stamp_id: Some(id),
        hold_since: None,
    })
}

fn stamp_meta(path: &Path) -> Result<std::fs::Metadata, StampMeta> {
    let opened = crate::deny::directory_open_name(path);
    if !opened.capable {
        return Err(StampMeta::Fail(std::io::Error::other(format!(
            "directory open path is not capable: {}",
            path.display()
        ))));
    }
    let named = units_to_path(&opened.wide);
    match std::fs::symlink_metadata(&named) {
        Ok(meta) => Ok(meta),
        Err(err) if opened.capable && io_missing(&err) => Err(StampMeta::Missing),
        Err(err) => Err(StampMeta::Fail(err)),
    }
}

/// The token-stamp open. A relative trailing dot or space is not capable.
#[cfg(test)]
pub(super) fn stamp_open_refuses(path: &Path) -> bool {
    match stamp_meta(path) {
        Err(StampMeta::Fail(err)) => err.to_string().contains("not capable"),
        _ => false,
    }
}

fn meta_is_reparse(meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

fn child_relative(parent: &Path, name: &OsStr) -> PathBuf {
    if parent.as_os_str().is_empty() {
        PathBuf::from(name)
    } else {
        parent.join(name)
    }
}

fn stamp_level(
    dir: &Path,
    relative: &Path,
    depth: usize,
    walk: &mut StampWalk<'_>,
) -> Result<(), KernelError> {
    if depth >= READ_GRANT_DEPTH_LIMIT {
        return Err(read_root_incomplete(walk.root, dir, "depth limit"));
    }
    let opened = crate::deny::directory_open_name(dir);
    if !opened.capable {
        return Err(read_root_incomplete(
            walk.root,
            dir,
            "directory open path is not capable",
        ));
    }
    let file = match open_stamp_dir(&opened.wide) {
        Ok(file) => file,
        Err(err) if depth > 0 && opened.capable && win32_missing(&err) => {
            note_vanished_child(walk);
            return Ok(());
        }
        Err(err) => return Err(read_root_incomplete(walk.root, dir, &err.to_string())),
    };
    if depth == 0 {
        match set_kernel_read_entries_at(&opened.wide, walk.sid, false, true) {
            Ok(Some(guard)) => walk.guards.push(guard),
            Ok(None) => {}
            Err(err) => return Err(read_root_incomplete(walk.root, dir, &err.to_string())),
        }
    }
    let ident = identity_from_handle(file.raw())
        .map_err(|err| read_root_incomplete(walk.root, dir, &err.to_string()))?;
    if !walk.seen.insert((ident.volume, ident.file_id)) {
        return Ok(());
    }
    let before = (ident.write_time, ident.change_time);
    // List the wide name this open used. An unprefixed `d.` is a different directory.
    let list_at = units_to_path(&opened.wide);
    let parent_final = final_path_from_handle(file.raw()).unwrap_or_else(|| list_at.clone());
    let entries = match read_grant_dir(&list_at) {
        Ok(entries) => entries,
        Err(err) => {
            return Err(read_root_incomplete(
                walk.root,
                dir,
                &format!("cannot list ({err})"),
            ));
        }
    };
    let mut listed: Vec<_> = entries.collect();
    stamp_after_list(dir);
    order_stamp_list(&mut listed);
    let after = identity_from_handle(file.raw()).map(|ident| (ident.write_time, ident.change_time));
    if let Ok(after) = after
        && after == before
    {
        walk.directories.push(StampDir {
            relative: relative.to_path_buf(),
            volume: ident.volume,
            file_id: ident.file_id,
            write_time: before.0,
            change_time: before.1,
        });
    } else {
        walk.publish = false;
    }
    let mut child_err = None;
    for entry in listed {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) if io_missing(&err) => {
                walk.publish = false;
                continue;
            }
            Err(err) => {
                child_err = Some(read_root_incomplete(
                    walk.root,
                    dir,
                    &format!("cannot list ({err})"),
                ));
                break;
            }
        };
        let name = entry.file_name();
        let listed_kind = entry.file_type().ok();
        // Rust 1.95 reports a junction as a symlink, not a directory.
        let listed_vanished = listed_kind
            .as_ref()
            .is_some_and(|kind| kind.is_dir() || kind.is_symlink());
        let path = child_stamp_path(&list_at, &parent_final, &name);
        let relative = child_relative(relative, &name);
        match stamp_child(&path, &relative, depth + 1, walk) {
            Ok(true) if listed_vanished => note_vanished_child(walk),
            Ok(_) => {}
            Err(err) => {
                child_err = Some(err);
                break;
            }
        }
    }
    match child_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

/// List through a live reparse and record secret file ids. Do not write
/// `FILE_READ_EXECUTE` on the target. Revoke does not follow the junction.
fn record_reparse_secrets(
    dir: &Path,
    depth: usize,
    walk: &mut StampWalk<'_>,
) -> Result<(), KernelError> {
    if depth >= READ_GRANT_DEPTH_LIMIT {
        return Err(read_root_incomplete(walk.root, dir, "depth limit"));
    }
    let opened = crate::deny::directory_open_name(dir);
    if !opened.capable {
        note_vanished_child(walk);
        return Ok(());
    }
    let file = match open_stamp_dir(&opened.wide) {
        Ok(file) => file,
        Err(err) if win32_missing(&err) => {
            note_vanished_child(walk);
            return Ok(());
        }
        Err(err) => return Err(read_root_incomplete(walk.root, dir, &err.to_string())),
    };
    let ident = identity_from_handle(file.raw())
        .map_err(|err| read_root_incomplete(walk.root, dir, &err.to_string()))?;
    if !walk.reparse_seen.insert((ident.volume, ident.file_id)) {
        return Ok(());
    }
    drop(file);
    let list_at = units_to_path(&opened.wide);
    let entries = read_grant_dir(&list_at)
        .map_err(|err| read_root_incomplete(walk.root, dir, &format!("cannot list ({err})")))?;
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) if io_missing(&err) => {
                walk.publish = false;
                continue;
            }
            Err(err) => {
                return Err(read_root_incomplete(
                    walk.root,
                    dir,
                    &format!("cannot list ({err})"),
                ));
            }
        };
        let name = entry.file_name();
        let child = list_at.join(&name);
        if stamp_secret_path(&child, walk) {
            note_stamp_secret(&child, walk);
        }
        let kind = entry.file_type().ok();
        let symlink = kind.as_ref().is_some_and(|kind| kind.is_symlink());
        let directory = kind.as_ref().is_some_and(|kind| kind.is_dir());
        if directory && !symlink {
            record_reparse_secrets(&child, depth + 1, walk)?;
            continue;
        }
        if !symlink {
            continue;
        }
        match std::fs::metadata(&child) {
            Ok(meta) if meta.is_dir() => record_reparse_secrets(&child, depth + 1, walk)?,
            Ok(_) => {}
            Err(err) if io_missing(&err) => note_vanished_child(walk),
            Err(err) => return Err(read_root_incomplete(walk.root, &child, &err.to_string())),
        }
    }
    Ok(())
}

fn note_vanished_child(walk: &mut StampWalk<'_>) {
    walk.publish = false;
    walk.block_files = true;
}

fn stamp_file_id(path: &Path) -> Option<(u64, u128)> {
    let opened = crate::deny::directory_open_name(path);
    if !opened.capable {
        return None;
    }
    let handle = unsafe {
        CreateFileW(
            opened.wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_ALL,
            ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return None;
    }
    let file = CloseOnDrop(handle);
    identity_from_handle(file.raw())
        .ok()
        .map(|ident| (ident.volume, ident.file_id))
}

fn stamp_secret_path(path: &Path, walk: &StampWalk<'_>) -> bool {
    path_is_dest_denied(path, walk.dest_denies)
        || crate::deny::dest_deny_glob_only(path, path.display().to_string(), walk.deny_policy)
            .is_some()
}

fn note_stamp_secret(path: &Path, walk: &mut StampWalk<'_>) {
    if let Some(id) = stamp_file_id(path) {
        walk.secret_ids.insert(id, ());
    }
    push_stamp_extra_deny(path.to_path_buf());
}

fn write_stamp_file_allow(walk: &mut StampWalk<'_>, path: &Path) -> Result<(), KernelError> {
    let opened = crate::deny::directory_open_name(path);
    if !opened.capable {
        return Err(read_root_incomplete(walk.root, path, "path is not capable"));
    }
    let wrote = if stamp_forced_win32_5(&opened.wide) {
        Err(win32_error("open create-files directory", 5))
    } else {
        set_kernel_read_entries_at(&opened.wide, walk.sid, false, false)
    };
    match wrote {
        Ok(Some(mut guard)) => {
            guard.mark_restored();
            Ok(())
        }
        Ok(None) => Ok(()),
        Err(err) if win32_missing(&err) => {
            walk.publish = false;
            Ok(())
        }
        Err(err)
            if kernel_win32(&err) == Some(5) && path_is_dest_denied(path, walk.dest_denies) =>
        {
            Ok(())
        }
        Err(err) => Err(read_root_incomplete(walk.root, path, &err.to_string())),
    }
}

fn grant_pending_files(walk: &mut StampWalk<'_>) -> Result<(), KernelError> {
    let pending = std::mem::take(&mut walk.pending);
    // A missing directory or deny-glob name can hide a secret whose only
    // remaining name is elsewhere in this root. Grant no file in the root.
    if walk.block_files {
        return Ok(());
    }
    for file in &pending {
        let known = file.id.is_some_and(|id| walk.secret_ids.contains_key(&id));
        if known || stamp_secret_path(&file.path, walk) {
            note_stamp_secret(&file.path, walk);
        }
    }
    for file in &pending {
        let known = file.id.is_some_and(|id| walk.secret_ids.contains_key(&id));
        if known || stamp_secret_path(&file.path, walk) {
            continue;
        }
        write_stamp_file_allow(walk, &file.path)?;
    }
    Ok(())
}

/// `Ok(true)` means this listed path is missing.
/// A missing directory or deny-glob name blocks every file allow in the
/// unwalked root. An ordinary missing file does not.
fn stamp_child(
    path: &Path,
    relative: &Path,
    depth: usize,
    walk: &mut StampWalk<'_>,
) -> Result<bool, KernelError> {
    if is_system_path(path) || is_system_root_grant(path) || read_grant_skipped(path, walk.skip) {
        return Ok(false);
    }
    let opened = crate::deny::directory_open_name(path);
    let meta = match stamp_meta(path) {
        Ok(meta) => meta,
        Err(StampMeta::Missing) => {
            if stamp_secret_path(path, walk) {
                note_vanished_child(walk);
            } else {
                walk.publish = false;
            }
            return Ok(true);
        }
        Err(StampMeta::Fail(err)) => {
            return Err(read_root_incomplete(
                walk.root,
                path,
                &format!("cannot stat ({err})"),
            ));
        }
    };
    if meta_is_reparse(&meta) {
        // `Metadata::is_dir` is false for a junction: Rust reports it as a
        // symlink. Follow the open. NotFound blocks file allows. A live
        // directory is not stamped; only secret file ids are recorded.
        if !opened.capable {
            return Err(read_root_incomplete(
                walk.root,
                path,
                "directory open path is not capable",
            ));
        }
        match open_stamp_dir(&opened.wide) {
            Ok(file) => {
                let ident = identity_from_handle(file.raw())
                    .map_err(|err| read_root_incomplete(walk.root, path, &err.to_string()))?;
                if stamp_secret_path(path, walk) {
                    walk.secret_ids.insert((ident.volume, ident.file_id), ());
                    push_stamp_extra_deny(path.to_path_buf());
                }
                let named = units_to_path(&opened.wide);
                let target_is_dir = match std::fs::metadata(&named) {
                    Ok(meta) => meta.is_dir(),
                    Err(err) if io_missing(&err) => {
                        note_vanished_child(walk);
                        return Ok(false);
                    }
                    Err(err) => {
                        return Err(read_root_incomplete(walk.root, path, &err.to_string()));
                    }
                };
                drop(file);
                if !target_is_dir {
                    return Ok(false);
                }
                if walk.seen.contains(&(ident.volume, ident.file_id)) {
                    return Ok(false);
                }
                record_reparse_secrets(path, depth, walk)?;
                return Ok(false);
            }
            Err(err) if win32_missing(&err) => {
                note_vanished_child(walk);
                return Ok(false);
            }
            Err(err) => return Err(read_root_incomplete(walk.root, path, &err.to_string())),
        }
    }
    let is_dir = meta.is_dir();
    if !is_dir && !meta.is_file() {
        return Ok(false);
    }
    if !is_dir {
        let id = stamp_file_id(path);
        let known = id.is_some_and(|id| walk.secret_ids.contains_key(&id));
        if known || stamp_secret_path(path, walk) {
            note_stamp_secret(path, walk);
            return Ok(false);
        }
        walk.pending.push(PendingStampFile {
            path: path.to_path_buf(),
            id,
        });
        return Ok(false);
    }
    if stamp_secret_path(path, walk) {
        note_stamp_secret(path, walk);
    } else {
        match set_kernel_read_entries_at(&opened.wide, walk.sid, false, false) {
            Ok(Some(mut guard)) => guard.mark_restored(),
            Ok(None) => {}
            Err(err) if opened.capable && win32_missing(&err) => {
                walk.publish = false;
                return Ok(true);
            }
            Err(err)
                if kernel_win32(&err) == Some(5) && path_is_dest_denied(path, walk.dest_denies) =>
            {
                return Ok(false);
            }
            Err(err) => return Err(read_root_incomplete(walk.root, path, &err.to_string())),
        }
    }
    stamp_level(path, relative, depth, walk)?;
    Ok(false)
}

fn path_is_dest_denied(path: &Path, denies: &[super::DestDeny]) -> bool {
    let want = normalize_win_path(path);
    denies
        .iter()
        .any(|deny| normalize_win_path(&deny.path) == want)
}

fn seed_stamp_secrets(denies: &[super::DestDeny], ids: &mut HashMap<(u64, u128), ()>) {
    for deny in denies {
        if let Some(id) = stamp_file_id(&deny.path) {
            ids.insert(id, ());
        }
    }
}

fn stamp_unwalked(
    root: &Path,
    sid: Handle,
    skip: &[PathBuf],
    policy: &KernelPolicy,
) -> Result<StampOutcome, KernelError> {
    let tree = stamp_tree_revoke_guard(root, sid, skip)?;
    let mut secret_ids = HashMap::new();
    seed_stamp_secrets(policy.dest_denies(), &mut secret_ids);
    let mut walk = StampWalk {
        root,
        sid,
        skip,
        dest_denies: policy.dest_denies(),
        deny_policy: &policy.deny_policy,
        secret_ids,
        pending: Vec::new(),
        block_files: false,
        seen: HashSet::new(),
        reparse_seen: HashSet::new(),
        guards: vec![tree],
        directories: Vec::new(),
        publish: true,
    };
    stamp_level(root, Path::new(""), 0, &mut walk)?;
    grant_pending_files(&mut walk)?;
    Ok(StampOutcome {
        guards: walk.guards,
        directories: walk.directories,
        publish: walk.publish,
    })
}

fn finish_publish(
    _held: std::sync::MutexGuard<'_, ()>,
    key: (u64, u128),
    path: &Path,
    sid: Handle,
    sid_bytes: &[u8],
    policy: &KernelPolicy,
    guards: &mut Vec<AclRestore>,
) -> Result<StampPublish, KernelError> {
    if let Some(view) = stamp_view(key)
        && view.sid == sid_bytes
        && stamp_dirs_match(path, &view.directories)
    {
        return Ok(StampPublish::Done);
    }
    let removed = take_stamp_hold(key);
    let skip = unwalked_stamp_skip(policy, path);
    widen_stamp_skip(path, &skip);
    drop(removed);
    let outcome = stamp_unwalked(path, sid, &skip, policy)?;
    if !outcome.publish || outcome.directories.is_empty() {
        guards.extend(outcome.guards);
        return Ok(StampPublish::Done);
    }
    match insert_stamp_vacant(key, sid_bytes.to_vec(), outcome) {
        Ok(()) => Ok(StampPublish::Done),
        Err(mut abandoned) => {
            abandon_stamp_guards(&mut abandoned.guards);
            Ok(StampPublish::Retry)
        }
    }
}

fn grant_unwalked_stamp(
    policy: &KernelPolicy,
    path: &Path,
    sid: Handle,
    guards: &mut Vec<AclRestore>,
) -> Result<(), KernelError> {
    let root_id =
        stamp_identity(path).map_err(|err| read_root_incomplete(path, path, &err.to_string()))?;
    let key = (root_id.volume, root_id.file_id);
    let sid_bytes = sid_bytes(sid)?;
    loop {
        if let Some(view) = stamp_view(key)
            && view.sid == sid_bytes
            && stamp_dirs_match(path, &view.directories)
        {
            let gate = stamp_gate(key);
            let held = lock_gate(&gate);
            let still = stamp_view(key)
                .is_some_and(|again| again.generation == view.generation && again.sid == sid_bytes);
            if still {
                return Ok(());
            }
            match finish_publish(held, key, path, sid, &sid_bytes, policy, guards)? {
                StampPublish::Done => return Ok(()),
                StampPublish::Retry => continue,
            }
        }
        evict_stamp_if_needed(key);
        let gate = stamp_gate(key);
        let held = lock_gate(&gate);
        match finish_publish(held, key, path, sid, &sid_bytes, policy, guards)? {
            StampPublish::Done => return Ok(()),
            StampPublish::Retry => continue,
        }
    }
}

fn grant_package_read(
    policy: &super::KernelPolicy,
    path: &Path,
    sid: Handle,
    guards: &mut Vec<AclRestore>,
) -> Result<(), KernelError> {
    // Do not call SetNamedSecurityInfo on System32 or Program Files.
    // A runner can block that write until the test is killed.
    if is_system_root_grant(path) {
        return Ok(());
    }
    // The workspace is the first grant. read-only turns it into a read
    // grant, and files already in it must stay readable. A later
    // directory is walked, except System32 and Program Files.
    // `SetNamedSecurityInfo` is not used for that walk.
    if !is_system_path(path) && unwalked_read_marked(policy, path) {
        let opened = crate::deny::directory_open_name(path);
        if !opened.capable {
            return Err(read_root_incomplete(
                path,
                path,
                "directory open path is not capable",
            ));
        }
    }
    if path.is_dir() && !is_system_path(path) && unwalked_read_marked(policy, path) {
        if unwalked_is_profile(path) {
            return Err(unwalked_package_read_unsupported(path, "user profile"));
        }
        // The workspace root already propagated an inheritable allow.
        // A second per-file stamp is the walk this path avoids.
        // None is this directory's own final path. A grant that does
        // not open is skipped and is not an inside-grant refusal.
        match unwalked_resolved_inside_read_write(policy, path) {
            Some(true) => return Ok(()),
            None => {
                return Err(unwalked_package_read_unsupported(
                    path,
                    "unresolved unwalked directory",
                ));
            }
            Some(false) => {}
        }
        return grant_unwalked_stamp(policy, path, sid, guards);
    }
    if path.is_dir() {
        // A later walked stamp must not trust allows this hold still advertises.
        release_stamp_hold(path);
    }
    let anchor = policy
        .grants()
        .first()
        .is_some_and(|grant| grant.path.as_path() == path);
    if path.is_dir() && !anchor {
        return match set_directory_read_aces(path, sid, &policy.unwalked_reads, guards) {
            Ok(()) => Ok(()),
            Err(err) if acl_is_access_denied(&err) && is_system_path(path) => Ok(()),
            Err(err) => Err(err),
        };
    }
    let result = if path.is_dir() {
        set_grant_aces(
            path,
            sid,
            &[
                (FILE_READ_EXECUTE, NO_INHERITANCE),
                (FILE_READ_EXECUTE, SUB_CONTAINERS_AND_OBJECTS_INHERIT),
            ],
        )
        .map(|guard| vec![guard])
    } else {
        set_grant_aces(path, sid, &[(FILE_READ_EXECUTE, NO_INHERITANCE)]).map(|guard| vec![guard])
    };
    match result {
        Ok(extra) => guards.extend(extra),
        // System directories are already readable by ALL APPLICATION
        // PACKAGES. Editing System32's DACL is not required.
        Err(err) if acl_is_access_denied(&err) && is_system_path(path) => {}
        Err(err) => return Err(err),
    }
    Ok(())
}

fn collapse_win_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                let _ = out.pop();
            }
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

/// Final path when `path` itself can be opened. `None` when `CreateFileW`
/// fails. A failed name query still returns `path`: the directory opened.
fn opened_final_path(path: &Path) -> Option<PathBuf> {
    let wide = wide_path(path);
    let file = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_ALL,
            ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        )
    };
    if file.is_null() || file == INVALID_HANDLE_VALUE {
        return None;
    }
    let mut buf = vec![0u16; 32768];
    let n = unsafe { GetFinalPathNameByHandleW(file, buf.as_mut_ptr(), buf.len() as Dword, 0) };
    unsafe { CloseHandle(file) };
    if n == 0 || n as usize >= buf.len() {
        return Some(path.to_path_buf());
    }
    buf.truncate(n as usize);
    let resolved = strip_dos_prefix(&buf);
    if resolved.is_empty() {
        return Some(path.to_path_buf());
    }
    Some(PathBuf::from(OsString::from_wide(&resolved)))
}

/// 8.3 path from `GetShortPathNameW`. `None` when the directory cannot
/// be opened or the name does not fit.
fn short_path(path: &Path) -> Option<PathBuf> {
    let wide = wide_path(path);
    let mut buf = vec![0u16; 32768];
    let wrote = unsafe { GetShortPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if wrote == 0 || wrote as usize >= buf.len() {
        return None;
    }
    Some(PathBuf::from(OsString::from_wide(&buf[..wrote as usize])))
}

/// Follow reparses (`GetFinalPathNameByHandleW` without
/// `FILE_FLAG_OPEN_REPARSE_POINT`). A missing path stays the collapsed
/// lexical form so `..\Program Files\Git` still classifies.
pub(super) fn resolved_program_path(path: &Path) -> PathBuf {
    let collapsed = collapse_win_path(path);
    opened_final_path(&collapsed).unwrap_or(collapsed)
}

/// Parent directory of a user-installed image. System32 and Program
/// Files are already readable; do not add them as extra grants.
fn is_windows_apps_path(path: &Path) -> bool {
    normalize_win_path(path).contains(r"\windowsapps\")
}

pub(super) fn user_program_read_dir(program: &Path) -> Option<PathBuf> {
    let resolved = resolved_program_path(program);
    if is_system_path(&resolved)
        || is_system_root_grant(&resolved)
        || is_windows_apps_path(&resolved)
    {
        return None;
    }
    let dir = resolved.parent()?;
    if dir.as_os_str().is_empty()
        || is_system_path(dir)
        || is_system_root_grant(dir)
        || is_windows_apps_path(dir)
    {
        return None;
    }
    Some(dir.to_path_buf())
}

fn grant_program_execute(
    policy: &super::KernelPolicy,
    program: &Path,
    sid: Handle,
    guards: &mut Vec<AclRestore>,
    deadline: Option<Instant>,
) -> Result<(), KernelError> {
    if grant_deadline_hit(deadline) {
        return Err(KernelError::Timeout);
    }
    // System32 and Program Files are already readable. Do not call
    // `SetNamedSecurityInfo` on those trees.
    let Some(dir) = user_program_read_dir(program) else {
        return Ok(());
    };
    // A read or read-write grant already put the allow on existing
    // children. A new child journal would delete that ACE on timeout.
    if read_tree_covers(policy, &dir) {
        guards.push(push_inherit_hold(&dir, sid)?);
        return Ok(());
    }
    let mut paths = vec![program.to_path_buf()];
    paths.extend(imported_sibling_dlls(program, None));
    for path in paths {
        match set_acl_entry(&path, sid, FILE_READ_EXECUTE, GRANT_ACCESS, NO_INHERITANCE) {
            Ok(guard) => guards.push(guard),
            Err(err) if acl_is_access_denied(&err) => {}
            Err(err) => return Err(err),
        }
    }
    if inherited_allow_covers(&dir) {
        guards.push(push_inherit_hold(&dir, sid)?);
        return Ok(());
    }
    if let Some(guard) = set_kernel_read_entries(&dir, sid, true, true)? {
        guards.push(guard);
    }
    Ok(())
}

fn read_tree_covers(policy: &super::KernelPolicy, dir: &Path) -> bool {
    rw_grant_paths(policy)
        .iter()
        .chain(read_grant_paths(policy).iter())
        .any(|root| {
            !is_system_path(root)
                && !is_system_root_grant(root)
                && path_is_under_resolved(dir, root)
        })
}

fn annotate_path(path: &Path, err: KernelError) -> KernelError {
    match err {
        KernelError::Apply(msg) => KernelError::Apply(format!("{msg} ({})", path.display())),
        other => other,
    }
}

fn acl_is_access_denied(err: &KernelError) -> bool {
    match err {
        KernelError::Apply(msg) => msg.contains("(win32 5)"),
        _ => false,
    }
}

/// The read roots [`super::system_read_dirs`] adds. Not a subdirectory
/// the host passed itself.
pub(super) fn is_system_root_grant(path: &Path) -> bool {
    let path = normalize_win_path(path);
    let mut roots = Vec::new();
    if let Some(root) = std::env::var_os("SystemRoot") {
        let root = PathBuf::from(root);
        roots.push(normalize_win_path(&root));
        roots.push(normalize_win_path(&root.join("System32")));
        roots.push(normalize_win_path(&root.join("SysWOW64")));
    }
    for key in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(root) = std::env::var_os(key) {
            roots.push(normalize_win_path(Path::new(&root)));
        }
    }
    roots.iter().any(|root| path == *root)
}

fn is_system_path(path: &Path) -> bool {
    let path = normalize_win_path(path);
    let mut roots = Vec::new();
    if let Some(root) = std::env::var_os("SystemRoot") {
        roots.push(root);
    }
    for key in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(root) = std::env::var_os(key) {
            roots.push(root);
        }
    }
    roots
        .iter()
        .any(|root| dir_prefix(&path, &normalize_win_path(Path::new(root))))
}

fn is_windows_powershell(program: &Path) -> bool {
    let text = normalize_win_path(program);
    text.ends_with(r"\system32\windowspowershell\v1.0\powershell.exe")
        || text.ends_with(r"\syswow64\windowspowershell\v1.0\powershell.exe")
        || text.ends_with(r"\pwsh.exe")
}

/// `\\?\C:\Windows\System32` and `C:\Windows\System32` compare equal.
pub(super) fn normalize_win_path(path: &Path) -> String {
    let text = path.to_string_lossy().replace('/', "\\");
    let text = text
        .strip_prefix("\\\\?\\UNC\\")
        .map(|rest| format!("\\\\{rest}"))
        .unwrap_or_else(|| {
            text.strip_prefix("\\\\?\\")
                .unwrap_or(text.as_str())
                .to_string()
        });
    text.trim_end_matches('\\').to_ascii_lowercase()
}

fn dir_prefix(path: &str, root: &str) -> bool {
    path == root || path.starts_with(&format!("{root}\\"))
}

fn unwalked_read_marked(policy: &super::KernelPolicy, path: &Path) -> bool {
    let want = normalize_win_path(path);
    policy
        .unwalked_reads
        .iter()
        .any(|marked| normalize_win_path(marked) == want)
}

fn unwalked_package_read_unsupported(dir: &Path, reason: &str) -> KernelError {
    KernelError::Apply(format!(
        "read root {} ({reason}) cannot grant existing files to the token jail without a per-file ACE; child was not started",
        dir.display()
    ))
}

/// An ancestor read grant must not stamp a directory the host passed to
/// `with_read_root_unwalked`.
fn read_grant_skipped(path: &Path, skip: &[PathBuf]) -> bool {
    if skip.is_empty() {
        return false;
    }
    let want = normalize_win_path(path);
    skip.iter().any(|item| normalize_win_path(item) == want)
}

/// Exact profile directories from the workspace-jail deny list.
/// Missing directories are skipped. This does not walk the profile.
fn profile_secret_dirs() -> Vec<PathBuf> {
    let Some(home) = std::env::var_os("USERPROFILE") else {
        return Vec::new();
    };
    let home = PathBuf::from(home);
    let mut out = Vec::new();
    for name in [".ssh", ".aws", ".gnupg", ".azure", ".docker", ".kube"] {
        let path = home.join(name);
        if path.is_dir() {
            out.push(path);
        }
    }
    let gh = home.join(".config").join("gh");
    if gh.is_dir() {
        out.push(gh);
    }
    out
}

/// AppContainer plus WFP on `workspace`, without creating a user process.
/// `Ok(true)` is win32 5 (WFP skipped). The helper file is removed on drop.
pub(super) fn probe_wfp_skipped(workspace: &Path) -> Result<bool, KernelError> {
    let policy = super::process_jail(workspace, std::iter::empty::<&Path>())?;
    let prepared = prepare_network_blocked(&policy)?;
    Ok(prepared.wfp_skipped)
}

fn wrap_appcontainer_token(
    restricted: CloseOnDrop,
    package_sid: Handle,
) -> Result<CloseOnDrop, KernelError> {
    wrap_appcontainer_token_caps(restricted, package_sid, &[])
}

fn wrap_appcontainer_token_caps(
    restricted: CloseOnDrop,
    package_sid: Handle,
    capabilities: &[windows_net::SidAndAttributes],
) -> Result<CloseOnDrop, KernelError> {
    match windows_net::create_appcontainer_token(restricted.0, package_sid, capabilities) {
        Ok(handle) => {
            drop(restricted);
            Ok(CloseOnDrop(handle))
        }
        Err(first) => {
            let current = current_primary_token()?;
            match windows_net::create_appcontainer_token(current.0, package_sid, capabilities) {
                Ok(handle) => {
                    drop((restricted, current));
                    Ok(CloseOnDrop(handle))
                }
                Err(second) => Err(KernelError::Apply(format!(
                    "AppContainer token failed ({first}); fallback ({second})"
                ))),
            }
        }
    }
}

fn current_primary_token() -> Result<CloseOnDrop, KernelError> {
    let process_token = open_current_process_token()?;
    duplicate_primary_token(process_token.0)
}

/// One inheritable GRANT on the ReadWrite root. Dest-deny files get an
/// explicit package DENY after this so inherit cannot reopen them.
fn grant_package_root(
    policy: &super::KernelPolicy,
    root: &Path,
    sid: Handle,
    guards: &mut Vec<AclRestore>,
) -> Result<(), KernelError> {
    if root.is_dir()
        && !is_system_path(root)
        && !is_system_root_grant(root)
        && unwalked_read_marked(policy, root)
    {
        return Err(unwalked_package_read_unsupported(root, "package root"));
    }
    let meta = std::fs::symlink_metadata(root)
        .map_err(|e| KernelError::Apply(format!("package ACE {}: {e}", root.display())))?;
    let is_dir = meta.is_dir() && !meta.file_type().is_symlink();
    if is_dir {
        // One `SetEntriesInAcl` call. A second call for this SID replaces
        // the direct ACE. `GENERIC_ALL` is not `FILE_LIST_DIRECTORY` to an
        // AppContainer, so `dir` was denied while create still worked.
        guards.push(set_grant_aces(
            root,
            sid,
            &[
                (FILE_ALL_ACCESS, NO_INHERITANCE),
                (FILE_ALL_ACCESS, SUB_CONTAINERS_AND_OBJECTS_INHERIT),
            ],
        )?);
        debug_acl(root);
        return Ok(());
    }
    guards.push(set_acl_entry(
        root,
        sid,
        FILE_ALL_ACCESS,
        GRANT_ACCESS,
        NO_INHERITANCE,
    )?);
    Ok(())
}

/// Parent of the per-jail temp directory. This path is not modified.
pub(super) fn platform_temp_dir() -> PathBuf {
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        let path = PathBuf::from(local).join("Temp");
        if path.is_dir() {
            return path;
        }
    }
    if let Some(profile) = std::env::var_os("USERPROFILE") {
        let path = PathBuf::from(profile)
            .join("AppData")
            .join("Local")
            .join("Temp");
        if path.is_dir() {
            return path;
        }
    }
    std::env::temp_dir()
}

static JAIL_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn create_jail_temp() -> Result<PathBuf, KernelError> {
    let parent = platform_temp_dir();
    for _ in 0..16 {
        let dir = parent.join(format!(
            "workpen-{}-{}",
            std::process::id(),
            JAIL_TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        match std::fs::create_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(KernelError::Apply(format!(
                    "jail temp {}: {err}",
                    dir.display()
                )));
            }
        }
    }
    Err(KernelError::Apply(format!(
        "jail temp {}: could not create a directory",
        parent.display()
    )))
}

fn jail_temp_remove_guard(dir: &Path) -> AclRestore {
    AclRestore {
        path: wide_path(dir),
        object_type: JAIL_TEMP_REMOVE,
        _sd: LocalMem(ptr::null_mut()),
        dacl: ptr::null_mut(),
        restored: false,
        restore_attributes: None,
        journal: None,
        cover: None,
        revoke_sid: None,
        stamp_id: None,
        hold_since: None,
    }
}

/// Allow a new file in the platform temp directory for `sid`.
///
/// `type` opens that name, which needs directory list as well as create.
/// No `FILE_DELETE_CHILD`. The inheritable file allow is not written
/// onto files that already exist, so those files stay unread. A failure
/// names the directory and the caller does not start the child.
fn grant_platform_temp(sid: Handle, guards: &mut Vec<AclRestore>) -> Result<(), KernelError> {
    let hold = lock_temp_grant()?;
    let key = sid_key(sid)?;
    let mut grants = read_temp_grants()?;
    let first = grants.live(&key) == 0 && grants.legacy_count(&key) == 0;
    // Record the pid before the DACL edit. A kill between the two
    // still names this process, and repair removes the allow.
    grants.holds.push((key.clone(), std::process::id()));
    write_temp_grants(&grants)?;
    if first {
        let dir = platform_temp_dir();
        // The saved DACL must not be written back while another jail
        // still has this allow. That write removed the other jail's ACE.
        let added = set_create_dir_aces(&dir, sid, TEMP_DIR_RIGHTS).map_err(|err| {
            KernelError::Apply(format!("default temp directory {}: {err}", dir.display()))
        });
        let mut guard = match added {
            Ok(guard) => guard,
            Err(err) => {
                grants.holds.pop();
                let _ = write_temp_grants(&grants);
                return Err(err);
            }
        };
        guard.mark_restored();
    }
    drop(hold);
    guards.push(temp_grant_guard(&key));
    Ok(())
}

fn temp_grant_guard(key: &str) -> AclRestore {
    AclRestore {
        path: key.encode_utf16().chain(std::iter::once(0)).collect(),
        object_type: TEMP_GRANT,
        _sd: LocalMem(ptr::null_mut()),
        dacl: ptr::null_mut(),
        restored: false,
        restore_attributes: None,
        journal: None,
        cover: None,
        revoke_sid: None,
        stamp_id: None,
        hold_since: None,
    }
}

fn release_platform_temp(key: &str) -> Result<(), KernelError> {
    release_temp_holds_for_pid_key(std::process::id(), Some(key))
}

/// `only_key` removes one hold for that sid. `None` removes every hold
/// for `pid`. A count line with no pid stays until repair.
fn release_temp_holds_for_pid_key(pid: u32, only_key: Option<&str>) -> Result<(), KernelError> {
    let _hold = lock_temp_grant()?;
    let mut grants = read_temp_grants()?;
    let keys = temp_grant_keys(&grants);
    let mut pending = only_key.is_some();
    grants.holds.retain(|(key, hold_pid)| {
        if *hold_pid != pid {
            return true;
        }
        let Some(only) = only_key else {
            return false;
        };
        if key != only || !pending {
            return true;
        }
        pending = false;
        false
    });
    revoke_empty_temp_keys(&grants, &keys)
}

fn temp_grant_keys(grants: &TempGrantFile) -> Vec<String> {
    let mut keys: Vec<String> = grants.holds.iter().map(|(key, _)| key.clone()).collect();
    keys.extend(grants.legacy.keys().cloned());
    keys.sort();
    keys.dedup();
    keys
}

fn revoke_empty_temp_keys(grants: &TempGrantFile, keys: &[String]) -> Result<(), KernelError> {
    for key in keys {
        if grants.live(key) == 0 && grants.legacy_count(key) == 0 {
            if let Ok(bytes) = sid_from_key(key) {
                let dir = platform_temp_dir();
                revoke_sid_on_dir(&dir, bytes.as_ptr().cast_mut().cast())?;
            }
        }
    }
    write_temp_grants(grants)
}

fn repair_platform_temp_grants() -> Result<(), KernelError> {
    let _hold = lock_temp_grant()?;
    let mut grants = read_temp_grants()?;
    let keys = temp_grant_keys(&grants);
    grants.holds.retain(|(_, pid)| temp_writer_is_alive(*pid));
    grants.legacy.clear();
    revoke_empty_temp_keys(&grants, &keys)
}

fn temp_writer_is_alive(pid: u32) -> bool {
    unsafe extern "system" {
        fn OpenProcess(access: Dword, inherit: Bool, pid: Dword) -> Handle;
    }
    if pid == 0 {
        return false;
    }
    // `PROCESS_QUERY_LIMITED_INFORMATION`. An exited process still opens.
    let handle = unsafe { OpenProcess(0x1000, 0, pid) };
    if handle.is_null() {
        return false;
    }
    let mut code = 0u32;
    let ok = unsafe { GetExitCodeProcess(handle, &mut code) };
    unsafe { CloseHandle(handle) };
    // `STILL_ACTIVE`.
    ok != 0 && code == 259
}

struct TempGrantFile {
    holds: Vec<(String, u32)>,
    legacy: std::collections::BTreeMap<String, u32>,
}

impl TempGrantFile {
    fn live(&self, key: &str) -> usize {
        self.holds.iter().filter(|(hold, _)| hold == key).count()
    }

    fn legacy_count(&self, key: &str) -> u32 {
        self.legacy.get(key).copied().unwrap_or(0)
    }
}

fn lock_temp_grant() -> Result<TempGrantLock, KernelError> {
    if MSYS_GRANT_HELD.with(|held| held.get()) {
        return Err(KernelError::Apply(
            "temp grant lock taken while msys grant is held; TEMP restore runs after that grant is dropped".into(),
        ));
    }
    let name = wide_os(OsStr::new(r"Local\workpen-temp-grant"));
    let mutex = unsafe { CreateMutexW(ptr::null_mut(), 0, name.as_ptr()) };
    if mutex.is_null() {
        return Err(last_error("CreateMutexW temp grant"));
    }
    let wait = unsafe { WaitForSingleObject(mutex, 30_000) };
    if wait == WAIT_TIMEOUT {
        unsafe { CloseHandle(mutex) };
        return Err(KernelError::Apply(
            "temp grant lock busy; child was not started; wait for the other workpen temp grant to exit and retry".into(),
        ));
    }
    if wait != 0 && wait != 0x80 {
        unsafe { CloseHandle(mutex) };
        return Err(KernelError::Apply(format!(
            "temp grant lock failed ({wait})"
        )));
    }
    Ok(TempGrantLock(mutex))
}

struct TempGrantLock(Handle);

impl Drop for TempGrantLock {
    fn drop(&mut self) {
        if self.0.is_null() {
            return;
        }
        unsafe {
            ReleaseMutex(self.0);
            CloseHandle(self.0);
        }
        self.0 = ptr::null_mut();
    }
}

fn temp_counts_path() -> Result<PathBuf, KernelError> {
    Ok(ensure_acl_journal_dir()?.join("platform-temp-counts.txt"))
}

fn read_temp_grants() -> Result<TempGrantFile, KernelError> {
    let path = temp_counts_path()?;
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(TempGrantFile {
                holds: Vec::new(),
                legacy: std::collections::BTreeMap::new(),
            });
        }
        Err(err) => {
            return Err(KernelError::Apply(format!(
                "temp grant counts {}: {err}",
                path.display()
            )));
        }
    };
    let mut grants = TempGrantFile {
        holds: Vec::new(),
        legacy: std::collections::BTreeMap::new(),
    };
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(second) = parts.next() else {
            continue;
        };
        let Ok(number) = second.parse::<u32>() else {
            continue;
        };
        if parts.next() == Some("hold") {
            grants.holds.push((key.to_string(), number));
        } else if number > 0 {
            grants.legacy.insert(key.to_string(), number);
        }
    }
    Ok(grants)
}

fn write_temp_grants(grants: &TempGrantFile) -> Result<(), KernelError> {
    let path = temp_counts_path()?;
    let mut text = String::new();
    for (key, count) in &grants.legacy {
        if *count == 0 {
            continue;
        }
        text.push_str(key);
        text.push(' ');
        text.push_str(&count.to_string());
        text.push('\n');
    }
    for (key, pid) in &grants.holds {
        text.push_str(key);
        text.push(' ');
        text.push_str(&pid.to_string());
        text.push_str(" hold\n");
    }
    std::fs::write(&path, text)
        .map_err(|err| KernelError::Apply(format!("temp grant counts {}: {err}", path.display())))
}

fn sid_key(sid: Handle) -> Result<String, KernelError> {
    let len = unsafe { GetLengthSid(sid) } as usize;
    if len == 0 || len > 256 {
        return Err(last_error("GetLengthSid"));
    }
    let bytes = unsafe { std::slice::from_raw_parts(sid.cast::<u8>(), len) };
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn sid_from_key(key: &str) -> Result<Vec<u8>, KernelError> {
    if key.len() < 2 || key.len() % 2 != 0 {
        return Err(KernelError::Apply("temp grant sid key".into()));
    }
    let mut bytes = Vec::with_capacity(key.len() / 2);
    let raw = key.as_bytes();
    let mut index = 0;
    while index < raw.len() {
        let hex = std::str::from_utf8(&raw[index..index + 2])
            .map_err(|_| KernelError::Apply("temp grant sid key".into()))?;
        let byte = u8::from_str_radix(hex, 16)
            .map_err(|_| KernelError::Apply("temp grant sid key".into()))?;
        bytes.push(byte);
        index += 2;
    }
    Ok(bytes)
}

fn revoke_sid_on_dir(dir: &Path, sid: Handle) -> Result<(), KernelError> {
    let wide = wide_path(dir);
    let file = open_create_files_dir(&wide)?;
    let mut dacl = ptr::null_mut();
    let mut sd = ptr::null_mut();
    let got = unsafe {
        GetSecurityInfo(
            file.0,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut sd,
        )
    };
    if got != 0 {
        return Err(win32_error("GetSecurityInfo temp grant", got));
    }
    let _sd = LocalMem(sd);
    let mut entry = ExplicitAccessW {
        grf_access_permissions: 0,
        grf_access_mode: REVOKE_ACCESS,
        grf_inheritance: NO_INHERITANCE,
        trustee: TrusteeW {
            p_multiple_trustee: ptr::null_mut(),
            multiple_trustee_operation: NO_MULTIPLE_TRUSTEE,
            trustee_form: TRUSTEE_IS_SID,
            trustee_type: TRUSTEE_IS_WELL_KNOWN_GROUP,
            ptstr_name: sid,
        },
    };
    let mut new_acl = ptr::null_mut();
    let set = unsafe { SetEntriesInAclW(1, &mut entry, dacl, &mut new_acl) };
    if set != 0 {
        return Err(win32_error("SetEntriesInAclW revoke temp", set));
    }
    let new_acl = LocalMem(new_acl);
    set_kernel_dacl(file.0, new_acl.0)
}

/// Allow new files in `dir` for `sid`.
///
/// `dir` is created for this jail. The platform temp directory's existing
/// files do not gain this allow.
fn grant_default_temp(
    sid: Handle,
    dir: &Path,
    guards: &mut Vec<AclRestore>,
) -> Result<(), KernelError> {
    guards.push(
        set_create_dir_aces(dir, sid, TEMP_DIR_RIGHTS).map_err(|err| annotate_path(dir, err))?,
    );
    debug_acl(dir);
    Ok(())
}

fn debug_acl(path: &Path) {
    if std::env::var_os("WORKPEN_DEBUG_ACL").is_none() {
        return;
    }
    let wide = wide_path(path);
    let mut dacl = ptr::null_mut();
    let mut sd = ptr::null_mut();
    let got = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut sd,
        )
    };
    if got != 0 || dacl.is_null() {
        eprintln!("workpen acl mask {} err {got}", path.display());
        return;
    }
    let sd = LocalMem(sd);
    let count = ace_count(dacl);
    eprintln!("workpen acl {} aces={count}", path.display());
    drop(sd);
}

fn prefix_apply(kind: &'static str) -> impl FnOnce(KernelError) -> KernelError {
    move |err| match err {
        KernelError::Apply(msg) => KernelError::Apply(format!("{kind} failed: {msg}")),
        other => other,
    }
}

fn inheritable_std_handle(std_id: Dword, write: bool) -> Result<CloseOnDrop, KernelError> {
    // SAFETY: GetStdHandle is always valid to call.
    let parent = unsafe { GetStdHandle(std_id) };
    if !parent.is_null() && parent != INVALID_HANDLE_VALUE {
        let current = unsafe { GetCurrentProcess() };
        let mut dup = ptr::null_mut();
        // SAFETY: `current` is this process; `parent` is a live std handle.
        let ok = unsafe {
            DuplicateHandle(
                current,
                parent,
                current,
                &mut dup,
                0,
                1,
                DUPLICATE_SAME_ACCESS,
            )
        };
        if ok == 0 {
            return open_nul(write);
        }
        return Ok(CloseOnDrop(dup));
    }
    open_nul(write)
}

pub(super) fn open_ksec() -> CloseOnDrop {
    let mut units: Vec<u16> = r"\Device\KsecDD".encode_utf16().collect();
    let mut name = UnicodeString {
        length: (units.len() * 2) as u16,
        maximum_length: (units.len() * 2) as u16,
        buffer: units.as_mut_ptr(),
    };
    let mut attrs = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: ptr::null_mut(),
        object_name: &mut name,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: ptr::null_mut(),
        security_quality_of_service: ptr::null_mut(),
    };
    let mut handle = ptr::null_mut();
    let mut ios = IoStatusBlock {
        status: 0,
        information: 0,
    };
    // SYNCHRONIZE | FILE_READ_DATA | FILE_WRITE_DATA. This is the access
    // a normal user gets on this `\Device\KsecDD` open.
    let status = unsafe {
        NtOpenFile(
            &mut handle,
            0x0010_0003,
            &mut attrs,
            &mut ios,
            FILE_SHARE_ALL,
            0,
        )
    };
    if status != 0 || handle.is_null() {
        return CloseOnDrop(ptr::null_mut());
    }
    if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
        unsafe { CloseHandle(handle) };
        return CloseOnDrop(ptr::null_mut());
    }
    CloseOnDrop(handle)
}

#[cfg(feature = "mxc")]
pub(super) fn ksec_is_null(handle: &CloseOnDrop) -> bool {
    handle.0.is_null()
}

#[cfg(feature = "mxc")]
pub(super) fn ksec_raw(handle: &CloseOnDrop) -> Handle {
    handle.raw()
}

fn open_volume_query() -> CloseOnDrop {
    let root = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let path = format!("{root}\\");
    let name = wide_os(OsStr::new(&path));
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            TRAVERSE_ONLY | 0x1,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return CloseOnDrop(ptr::null_mut());
    }
    if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
        unsafe { CloseHandle(handle) };
        return CloseOnDrop(ptr::null_mut());
    }
    CloseOnDrop(handle)
}

fn volume_nt_patterns() -> Vec<Vec<u16>> {
    let letter = std::env::var("SystemDrive")
        .ok()
        .and_then(|text| text.chars().next())
        .unwrap_or('C') as u16;
    let slash = '\\' as u16;
    let question = '?' as u16;
    let colon = ':' as u16;
    vec![
        vec![slash, question, question, slash, letter, colon, slash],
        vec![slash, question, question, slash, letter, colon],
    ]
}

fn open_nul_rw() -> Result<CloseOnDrop, KernelError> {
    let name = wide_os(OsStr::new(r"\\.\NUL"));
    // SAFETY: `name` is NUL-terminated. READ and WRITE together, which is
    // the access Git requests for `/dev/null`.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null_mut(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(last_error("CreateFileW NUL"));
    }
    let marked = unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
    if marked == 0 {
        unsafe { CloseHandle(handle) };
        return Err(last_error("SetHandleInformation NUL"));
    }
    Ok(CloseOnDrop(handle))
}

fn open_nul(write: bool) -> Result<CloseOnDrop, KernelError> {
    let name = wide_os(OsStr::new("NUL"));
    let mut sa = SecurityAttributes {
        n_length: std::mem::size_of::<SecurityAttributes>() as Dword,
        lp_security_descriptor: ptr::null_mut(),
        b_inherit_handle: 1,
    };
    let access = if write { GENERIC_WRITE } else { GENERIC_READ };
    // SAFETY: `name` is NUL-terminated; `sa` lives for the call.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            (&raw mut sa).cast(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(last_error("CreateFileW"));
    }
    Ok(CloseOnDrop(handle))
}

fn msys_child_not_started() -> KernelError {
    KernelError::Apply("msys-2.0.dll child was not started".into())
}

fn msys_descendant_not_started() -> KernelError {
    KernelError::Apply("msys descendant was not started".into())
}

fn test_msys_flag(name: &str) -> bool {
    std::env::var_os(name).is_some()
}

fn note_test_child_pid(pid: u32) {
    let Some(path) = std::env::var_os("WORKPEN_TEST_JOB_PID") else {
        return;
    };
    let mut file = match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        Ok(file) => file,
        Err(_) => return,
    };
    use std::io::Write;
    let _ = writeln!(file, "{pid}");
}

fn note_mapped_msys(path: &Path) {
    let Some(trace) = std::env::var_os("WORKPEN_TEST_MSYS_TRACE") else {
        return;
    };
    let mut file = match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(trace)
    {
        Ok(file) => file,
        Err(_) => return,
    };
    use std::io::Write;
    let _ = writeln!(file, "MAPPED={}", path.display());
}

pub(super) fn path_is_under(path: &Path, root: &Path) -> bool {
    let path = normalize_win_path(path);
    let root = normalize_win_path(root);
    path == root || path.starts_with(&format!("{root}\\"))
}

pub(super) fn path_is_under_resolved(path: &Path, root: &Path) -> bool {
    path_is_under(&resolved_program_path(path), &resolved_program_path(root))
}

/// Copy one private MSYS file.
///
/// `Ok(true)` means this call created `dest`. `Ok(false)` means `dest`
/// already held the same bytes. The running private bash maps
/// `msys-2.0.dll` from this directory, and Windows refuses to replace
/// that file. A later image from the same install uses the copy already
/// there. A hard link still shares `.cygwin_` and is refused.
fn copy_private_msys_file(source: &Path, dest: &Path) -> Result<bool, ()> {
    if private_image_already_staged(source, dest) {
        return Ok(false);
    }
    let replacing = dest.exists();
    if std::fs::copy(source, dest).is_err() || msys_same_file(source, dest) {
        if !replacing {
            let _ = std::fs::remove_file(dest);
        }
        return Err(());
    }
    Ok(!replacing)
}

/// `.cygwin_` is a shared section of absolute pointers. Force-relocate
/// gives the child another base, so `bash -c ls` faults on the parent's
/// pointer. A private section is filled for that process.
fn unshare_cygwin_section(path: &Path) -> Result<(), KernelError> {
    let Some(name) = path.file_name() else {
        return Ok(());
    };
    if !name.eq_ignore_ascii_case("msys-2.0.dll") {
        return Ok(());
    }
    let mut bytes = std::fs::read(path)
        .map_err(|err| KernelError::Apply(format!("msys image {}: {err}", path.display())))?;
    if let Err(err) = clear_cygwin_shared_flag(&mut bytes) {
        return Err(KernelError::Apply(format!(
            "msys image {}: {err}",
            path.display()
        )));
    }
    std::fs::write(path, bytes)
        .map_err(|err| KernelError::Apply(format!("msys image {}: {err}", path.display())))
}

fn clear_cygwin_shared_flag(bytes: &mut [u8]) -> Result<(), String> {
    if bytes.len() < 0x40 || bytes[0] != b'M' || bytes[1] != b'Z' {
        return Err("not a PE".into());
    }
    let pe = u32::from_le_bytes(bytes[0x3C..0x40].try_into().unwrap()) as usize;
    if pe.saturating_add(24) >= bytes.len() || bytes.get(pe..pe + 4) != Some(b"PE\0\0") {
        return Err("bad PE".into());
    }
    let sections = u16::from_le_bytes(bytes[pe + 6..pe + 8].try_into().unwrap()) as usize;
    let optional = u16::from_le_bytes(bytes[pe + 20..pe + 22].try_into().unwrap()) as usize;
    let mut header = pe + 24 + optional;
    for _ in 0..sections {
        if header + 40 > bytes.len() {
            return Err("section header past end".into());
        }
        if &bytes[header..header + 8] == b".cygwin_" {
            let at = header + 36;
            let chars = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
            bytes[at..at + 4].copy_from_slice(&(chars & !0x1000_0000).to_le_bytes());
            return Ok(());
        }
        header += 40;
    }
    Err("msys-2.0.dll has no .cygwin_ section".into())
}

fn private_image_already_staged(source: &Path, dest: &Path) -> bool {
    if !dest.is_file() {
        return false;
    }
    if let (Ok(left), Ok(right)) = (msys_file_id(source), msys_file_id(dest))
        && left == right
    {
        return false;
    }
    match (std::fs::metadata(source), std::fs::metadata(dest)) {
        (Ok(source_meta), Ok(dest_meta)) => {
            source_meta.len() == dest_meta.len() && source_meta.len() > 0
        }
        _ => false,
    }
}

/// Byte-copy the image and sibling `msys-2.0.dll` into `jail_temp\usr\bin`.
///
/// MSYS treats the DLL directory as `/usr/bin` and the root as two levels
/// up. A flat copy would put `/` outside this jail. `/tmp` is `jail_temp\tmp`.
/// A hard link still shares `.cygwin_`, so the same file index is refused.
fn stage_private_msys(
    prepared: &mut Prepared,
    program: &Path,
) -> Result<Option<PathBuf>, KernelError> {
    let Some(dll) = msys_dll_beside(program) else {
        return Ok(None);
    };
    // The grant test plants a marker DLL that is not a PE. Refuse
    // before the copy parses that file, so the child still does not start.
    #[cfg(test)]
    if TEST_MSYS_LEAF_FAIL.with(|cell| cell.get()) {
        return Err(msys_leaf_grant_test_failure());
    }
    if test_msys_flag("WORKPEN_TEST_MSYS_COPY_FAIL") {
        return Err(msys_child_not_started());
    }
    let Some(name) = program.file_name() else {
        return Err(msys_child_not_started());
    };
    let jail_temp = prepared.jail_temp.clone();
    let bin = jail_temp.join("usr").join("bin");
    let tmp = jail_temp.join("tmp");
    let usr = jail_temp.join("usr");
    std::fs::create_dir_all(&bin)
        .map_err(|err| KernelError::Apply(format!("msys bin {}: {err}", bin.display())))?;
    match std::fs::create_dir(&tmp) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(err) => {
            return Err(KernelError::Apply(format!(
                "msys tmp {}: {err}",
                tmp.display()
            )));
        }
    }
    // Grant before the copy so `usr\bin` files inherit the file allow.
    grant_default_temp(prepared._sid.0, &usr, &mut prepared.acl_guards)?;
    grant_default_temp(prepared._sid.0, &bin, &mut prepared.acl_guards)?;
    grant_default_temp(prepared._sid.0, &tmp, &mut prepared.acl_guards)?;
    if !prepared.package.is_null() {
        grant_default_temp(prepared.package, &usr, &mut prepared.acl_guards)?;
        grant_default_temp(prepared.package, &bin, &mut prepared.acl_guards)?;
        grant_default_temp(prepared.package, &tmp, &mut prepared.acl_guards)?;
    }
    let dest_exe = bin.join(name);
    let dest_dll = bin.join("msys-2.0.dll");
    let mut sources = vec![program.to_path_buf(), dll.clone()];
    sources.extend(imported_sibling_dlls(program, Some(&dll)));
    let mut copied = Vec::new();
    for source in sources {
        let Some(file_name) = source.file_name() else {
            continue;
        };
        let dest = bin.join(file_name);
        match copy_private_msys_file(&source, &dest) {
            Ok(true) => {
                if let Err(err) = unshare_cygwin_section(&dest) {
                    for path in copied {
                        let _ = std::fs::remove_file(path);
                    }
                    let _ = std::fs::remove_file(&dest);
                    return Err(err);
                }
                copied.push(dest);
            }
            Ok(false) => {}
            Err(()) => {
                for path in copied {
                    let _ = std::fs::remove_file(path);
                }
                return Err(msys_child_not_started());
            }
        }
    }
    if let Some(trace) = std::env::var_os("WORKPEN_TEST_MSYS_TRACE") {
        let text = format!("{}\n{}\n", dest_exe.display(), dest_dll.display());
        let _ = std::fs::write(trace, text);
    }
    Ok(Some(dest_exe))
}

/// Replace a command-line path whose directory contains `msys-2.0.dll`
/// with the private copy. `cmd.exe` would otherwise start the system image.
fn rewrite_command_msys_paths(
    prepared: &mut Prepared,
    cmd: &Command,
) -> Result<Option<Command>, KernelError> {
    let args: Vec<std::ffi::OsString> = cmd.get_args().map(|arg| arg.to_os_string()).collect();
    let mut changed = false;
    let mut next_args = Vec::with_capacity(args.len());
    for arg in &args {
        let rewritten = rewrite_msys_arg(prepared, arg)?;
        if rewritten != *arg {
            changed = true;
        }
        next_args.push(rewritten);
    }
    if !changed {
        return Ok(None);
    }
    Ok(Some(command_with_args(cmd, &next_args)))
}

fn rewrite_msys_arg(
    prepared: &mut Prepared,
    arg: &std::ffi::OsStr,
) -> Result<std::ffi::OsString, KernelError> {
    if let Some(path) = msys_program_arg(arg) {
        return private_msys_arg(prepared, &path);
    }
    let text = arg.to_string_lossy();
    if !text.to_ascii_lowercase().contains(".exe") {
        return Ok(arg.to_os_string());
    }
    let mut changed = false;
    let mut parts = Vec::new();
    for token in text.split_whitespace() {
        if let Some(path) = msys_program_arg(std::ffi::OsStr::new(token)) {
            let private = private_msys_arg(prepared, &path)?;
            parts.push(private.to_string_lossy().into_owned());
            changed = true;
            continue;
        }
        parts.push(token.to_string());
    }
    if !changed {
        return Ok(arg.to_os_string());
    }
    Ok(std::ffi::OsString::from(parts.join(" ")))
}

fn private_msys_arg(
    prepared: &mut Prepared,
    path: &Path,
) -> Result<std::ffi::OsString, KernelError> {
    if path_is_under(path, &prepared.jail_temp) {
        return Ok(path.as_os_str().to_os_string());
    }
    match stage_private_msys(prepared, path) {
        Ok(Some(dest)) => Ok(dest.into_os_string()),
        Ok(None) | Err(_) => Err(msys_descendant_not_started()),
    }
}

fn msys_program_arg(token: &std::ffi::OsStr) -> Option<PathBuf> {
    let path = PathBuf::from(token);
    if !path.is_file() || msys_dll_beside(&path).is_none() {
        return None;
    }
    Some(path)
}

/// Sibling DLLs named in the image.
/// `ls.exe` imports `msys-intl-8.dll`, which imports `msys-iconv-2.dll`.
/// The runtime DLL is not scanned. Its string table is not a load list.
/// `skip_runtime` is the MSYS copy path. The program-parent grant passes
/// `None` so `msys-2.0.dll` beside a user image is still granted.
fn imported_sibling_dlls(program: &Path, skip_runtime: Option<&Path>) -> Vec<PathBuf> {
    let Some(dir) = program.parent() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut queue = vec![program.to_path_buf()];
    let mut seen = vec![program.to_path_buf()];
    if let Some(runtime) = skip_runtime {
        seen.push(runtime.to_path_buf());
    }
    while let Some(path) = queue.pop() {
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        for chunk in bytes.split(|byte| *byte == 0) {
            if chunk.len() < 5 || chunk.len() > 80 || !chunk.is_ascii() {
                continue;
            }
            let name = String::from_utf8_lossy(chunk);
            if !name.to_ascii_lowercase().ends_with(".dll")
                || name.as_bytes().contains(&b'\\')
                || (skip_runtime.is_some() && name.eq_ignore_ascii_case("msys-2.0.dll"))
            {
                continue;
            }
            let sibling = dir.join(name.as_ref());
            if !sibling.is_file() || seen.iter().any(|have| have == &sibling) {
                continue;
            }
            seen.push(sibling.clone());
            out.push(sibling.clone());
            queue.push(sibling);
        }
    }
    out
}

/// `Ok(true)` means the copy is the same file as the source.
/// A failed query is the same refusal as a hard link.
fn msys_same_file(left: &Path, right: &Path) -> bool {
    match (msys_file_id(left), msys_file_id(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => true,
    }
}

fn msys_file_id(path: &Path) -> Result<(u32, u32, u32), ()> {
    if test_msys_flag("WORKPEN_TEST_MSYS_FILEINFO_FAIL") {
        return Err(());
    }
    let wide = wide_path(path);
    let file = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_ALL,
            ptr::null_mut(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    if file.is_null() || file == INVALID_HANDLE_VALUE {
        return Err(());
    }
    let mut info = ByHandleFileInformation {
        file_attributes: 0,
        creation_low: 0,
        creation_high: 0,
        access_low: 0,
        access_high: 0,
        write_low: 0,
        write_high: 0,
        volume_serial: 0,
        size_high: 0,
        size_low: 0,
        number_of_links: 0,
        file_index_high: 0,
        file_index_low: 0,
    };
    let ok = unsafe { GetFileInformationByHandle(file, &mut info) };
    unsafe { CloseHandle(file) };
    if ok == 0 {
        return Err(());
    }
    Ok((
        info.volume_serial,
        info.file_index_high,
        info.file_index_low,
    ))
}

fn command_with_args(cmd: &Command, args: &[std::ffi::OsString]) -> Command {
    let mut next = Command::new(cmd.get_program());
    next.args(args);
    if let Some(dir) = cmd.get_current_dir() {
        next.current_dir(dir);
    }
    for (key, value) in cmd.get_envs() {
        match value {
            Some(value) => {
                next.env(key, value);
            }
            None => {
                next.env_remove(key);
            }
        }
    }
    next
}

fn command_with_program(cmd: &Command, program: &Path) -> Command {
    let mut next = Command::new(program);
    next.args(cmd.get_args());
    if let Some(dir) = cmd.get_current_dir() {
        next.current_dir(dir);
    }
    for (key, value) in cmd.get_envs() {
        match value {
            Some(value) => {
                next.env(key, value);
            }
            None => {
                next.env_remove(key);
            }
        }
    }
    next
}

/// Do not resume a system `msys-2.0.dll`. A test belt pretends the copy is that file.
fn refuse_system_msys_image(dll: &Option<PathBuf>, prepared: &Prepared, process: Handle) -> bool {
    let private = dll
        .as_ref()
        .is_some_and(|path| path_is_under(path, &prepared.jail_temp));
    let belt = test_msys_flag("WORKPEN_TEST_MSYS_BELT");
    // Queried on the suspended child, not the parent. A private copy
    // resumes even when the bit is set. A clear bit does not select the
    // system DLL. A failed preferred-image map does not resume that DLL.
    let blocks = mitigation_blocks_system_dll(process);
    if private && !belt {
        return false;
    }
    if !private {
        if let Some(path) = dll {
            match std::fs::read(path) {
                Ok(bytes) => {
                    if msys_hook::map_preferred_image(process, &bytes).is_err() {
                        return true;
                    }
                }
                Err(_) => return true,
            }
        }
        return true;
    }
    blocks || belt
}

/// Query failed, or `EnableForceRelocateImages` (bit `0x2`) is set.
fn mitigation_blocks_system_dll(process: Handle) -> bool {
    unsafe extern "system" {
        fn GetProcessMitigationPolicy(
            process: Handle,
            policy: u32,
            buffer: *mut u32,
            length: usize,
        ) -> i32;
    }
    let mut flags = 0u32;
    let ok = unsafe { GetProcessMitigationPolicy(process, 1, &mut flags, 4) };
    ok == 0 || flags & 2 != 0
}

fn abandon_suspended(
    process: Handle,
    pid: u32,
    inbox: &mut DebugInbox,
    stdout_drain: Option<std::thread::JoinHandle<Vec<u8>>>,
    stderr_drain: Option<std::thread::JoinHandle<Vec<u8>>>,
    stdout_fwd: Option<std::thread::JoinHandle<()>>,
    stderr_fwd: Option<std::thread::JoinHandle<()>>,
    err: KernelError,
) -> Result<(KernelApply, ExitStatus, Option<std::process::Output>, bool), KernelError> {
    // `TerminateProcess` on a debuggee finishes when the exit event is
    // continued. Joining the pipe readers first waits on a write end
    // that this event still holds.
    let mut children = Vec::new();
    let _ = finish_debugged_timeout(process, pid, &mut children, inbox);
    close_debug_children(&mut children, process, pid, inbox);
    let _ = join_drain(stdout_drain);
    let _ = join_drain(stderr_drain);
    join_copy(stdout_fwd);
    join_copy(stderr_fwd);
    Err(err)
}

fn spawn_prepared(
    mut prepared: Prepared,
    cmd: &mut Command,
    timeout: Option<Duration>,
    capture: StdioCapture,
) -> Result<(KernelApply, ExitStatus, Option<std::process::Output>, bool), KernelError> {
    let result = spawn_prepared_child(&mut prepared, cmd, timeout, capture);
    let restore = if matches!(&result, Ok((_, _, _, true)) | Err(KernelError::Timeout)) {
        restore_timeout_guards(&mut prepared.acl_guards)
    } else {
        restore_guards(&mut prepared.acl_guards)
    };
    match (result, restore) {
        (Ok((applied, status, output, timed_out)), Ok(())) => {
            Ok((applied, status, output, timed_out))
        }
        // Deadline plus restore failure must stay Timeout (unit variant).
        (Ok((_, _, _, true)), restore) => combine_spawn_restore(Err(KernelError::Timeout), restore)
            .map(|(applied, status)| (applied, status, None, true)),
        (result, restore) => combine_spawn_restore(
            result.map(|(applied, status, _, _)| (applied, status)),
            restore,
        )
        .map(|(applied, status)| (applied, status, None, false)),
    }
}

fn spawn_prepared_child(
    prepared: &mut Prepared,
    cmd: &mut Command,
    timeout: Option<Duration>,
    capture: StdioCapture,
) -> Result<(KernelApply, ExitStatus, Option<std::process::Output>, bool), KernelError> {
    let rewritten = rewrite_command_msys_paths(prepared, cmd)?;
    let mut rewritten = rewritten;
    let base: &mut Command = match rewritten.as_mut() {
        Some(next) => next,
        None => cmd,
    };
    let mut replacement = None;
    if let Some(program) = prepared.private_msys.clone() {
        replacement = Some(command_with_program(base, &program));
    }
    let cmd: &mut Command = match replacement.as_mut() {
        Some(next) => next,
        None => base,
    };
    let (app, mut cmdline, cwd) = match prepared.helper.as_deref() {
        Some(helper) => wrap_command_line(helper, cmd)?,
        None => command_line(cmd)?,
    };
    let mut debug_pipe = false;
    let mut msys_leaf = None;
    let mut msys_dll = None;
    // `allow_msys_shared_dirs` holds `Local\workpen-msys-grant` only
    // while it updates the directory DACL. The bash process itself must
    // keep running so a second jail can open `shared.5`.
    if let Ok(program) = resolve_program(cmd.get_program()) {
        if is_windows_powershell(&program) {
            return Err(KernelError::Apply(
                "PowerShell runtime is not available in this jail".into(),
            ));
        }
        msys_dll = msys_dll_beside(&program);
        debug_pipe = msys_dll.is_some();
        if debug_pipe {
            let under = msys_dll
                .as_ref()
                .is_some_and(|dll| path_is_under(dll, &prepared.jail_temp));
            if !under {
                return Err(msys_child_not_started());
            }
            msys_leaf = msys_leaf_name(&program)?;
            allow_msys_shared_dirs(
                &program,
                prepared._sid.0,
                prepared._world.0,
                prepared.package,
                &mut prepared.acl_guards,
            )?;
        }
    }
    let namespace = if debug_pipe && !prepared.package.is_null() {
        open_appcontainer_namespace(prepared.token.0, prepared.package)
    } else {
        CloseOnDrop(ptr::null_mut())
    };
    if prepared.helper.is_some() {
        cmd.env("WORKPEN_NUL", (prepared.nul.0 as usize).to_string());
        if !prepared.volume.0.is_null() {
            cmd.env("WORKPEN_VOLUME", (prepared.volume.0 as usize).to_string());
        }
        if !prepared.ksec.0.is_null() {
            cmd.env("WORKPEN_KSEC", (prepared.ksec.0 as usize).to_string());
        }
        if debug_pipe {
            cmd.env("WORKPEN_MSYS", "1");
            if let Ok(syscall) = host_syscall(b"NtCreateFile\0") {
                cmd.env("WORKPEN_NTCREATE", syscall.to_string());
            }
            if let Ok(syscall) = host_syscall(b"NtOpenFile\0") {
                cmd.env("WORKPEN_NTOPEN", syscall.to_string());
            }
            if !namespace.0.is_null() {
                cmd.env("WORKPEN_BNO", (namespace.0 as usize).to_string());
            }
            cmd.env("WORKPEN_JAIL_TEMP", &prepared.jail_temp);
        }
    }
    let mut msys_resumed = CloseOnDrop(ptr::null_mut());
    if prepared.helper.is_some() && debug_pipe {
        let event = unsafe { CreateEventW(ptr::null_mut(), 1, 0, ptr::null()) };
        let inherited = !event.is_null()
            && unsafe { SetHandleInformation(event, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) }
                != 0;
        if !inherited {
            if !event.is_null() {
                unsafe { CloseHandle(event) };
            }
            return Err(msys_child_not_started());
        }
        cmd.env("WORKPEN_MSYS_RESUMED", (event as usize).to_string());
        msys_resumed = CloseOnDrop(event);
    }
    // Parent TEMP and TMP were scrubbed. Point them at this jail's
    // directory, not at the parent's temp path.
    // The private bash also gets an MSYS `/tmp` directory, so it does not
    // warn that `/tmp` is missing.
    cmd.env("TEMP", &prepared.jail_temp);
    cmd.env("TMP", &prepared.jail_temp);
    let mut env_block = environment_block(cmd);
    let mut stdio = child_stdio(capture)?;
    let stdout_read = stdio.stdout_read.take();
    let stderr_read = stdio.stderr_read.take();
    let forward_dst = stdio.forward_dst.take();
    // The MSYS image is the private copy. The network helper starts that
    // copy and signals `WORKPEN_MSYS_RESUMED` only after `ResumeThread`.
    // A system `msys-2.0.dll` is not resumed.
    // Hold this across CreateProcess and the debug wait. The grant mutex
    // stays free, so the next jail can still update its directory DACL.
    let _debug_session = if debug_pipe {
        Some(lock_msys_debug()?)
    } else {
        None
    };
    let flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | DEBUG_PROCESS;
    let mut info = ProcessInformation {
        h_process: ptr::null_mut(),
        h_thread: ptr::null_mut(),
        dw_process_id: 0,
        dw_thread_id: 0,
    };
    let cwd_ptr = cwd.as_ref().map_or(ptr::null(), |c| c.as_ptr());
    // SAFETY: token is a primary write-restricted token; buffers are NUL-terminated
    // and live for the call. cmdline is writable as CreateProcessAsUserW requires.
    let mut placed = false;
    for _attempt in 0..8 {
        info = ProcessInformation {
            h_process: ptr::null_mut(),
            h_thread: ptr::null_mut(),
            dw_process_id: 0,
            dw_thread_id: 0,
        };
        let created = unsafe {
            CreateProcessAsUserW(
                prepared.token.0,
                app.as_ptr(),
                cmdline.as_mut_ptr(),
                ptr::null_mut(),
                ptr::null_mut(),
                1,
                // DEBUG_PROCESS stops a process this child starts before
                // its entry point, so the NUL hook can be installed there.
                // `Git\cmd\git.exe` is a launcher. `git-core\git.exe` opens
                // `/dev/null`.
                flags,
                env_block.as_mut_ptr().cast(),
                cwd_ptr,
                &mut stdio.startup,
                &mut info,
            )
        };
        if created == 0 {
            return Err(last_error("CreateProcessAsUserW"));
        }
        if debug_pipe {
            maybe_occupy_cygheap_window(info.h_process);
        }
        if !debug_pipe || cygheap_window_is_free(info.h_process) {
            placed = true;
            break;
        }
        release_process_blocking_cygheap(&info);
    }
    if !placed {
        return Err(msys_child_not_started());
    }
    // Claim the pid before any other jail can dequeue its debug events.
    let mut debug_inbox = DebugInbox::claim(info.dw_process_id);
    // The child already inherited the device handle. Later parent
    // spawns must not inherit it too.
    unsafe {
        SetHandleInformation(prepared.nul.0, HANDLE_FLAG_INHERIT, 0);
        if !prepared.volume.0.is_null() {
            SetHandleInformation(prepared.volume.0, HANDLE_FLAG_INHERIT, 0);
        }
        if !prepared.ksec.0.is_null() {
            SetHandleInformation(prepared.ksec.0, HANDLE_FLAG_INHERIT, 0);
        }
        if !namespace.0.is_null() {
            SetHandleInformation(namespace.0, HANDLE_FLAG_INHERIT, 0);
        }
        if !msys_resumed.0.is_null() {
            SetHandleInformation(msys_resumed.0, HANDLE_FLAG_INHERIT, 0);
        }
    }
    drop(stdio.inherited);
    let process = CloseOnDrop(info.h_process);
    let thread = CloseOnDrop(info.h_thread);
    // Drain capture pipes before the child runs so a large write cannot
    // fill the pipe and block WaitForSingleObject.
    let forward_stop = Arc::new(AtomicBool::new(false));
    let forward_threads = Arc::new(Mutex::new(Vec::<CloseOnDrop>::new()));
    let (stdout_drain, stderr_drain, stdout_fwd, stderr_fwd) = match (capture, forward_dst) {
        (StdioCapture::Collect, _) => (
            stdout_read.map(drain_pipe),
            stderr_read.map(drain_pipe),
            None,
            None,
        ),
        (StdioCapture::Forward, Some((parent_out, parent_err))) => (
            None,
            None,
            stdout_read.map(|h| {
                drain_forward(
                    h,
                    parent_out,
                    Arc::clone(&forward_stop),
                    Arc::clone(&forward_threads),
                )
            }),
            stderr_read.map(|h| {
                drain_forward(
                    h,
                    parent_err,
                    Arc::clone(&forward_stop),
                    Arc::clone(&forward_threads),
                )
            }),
        ),
        (StdioCapture::Forward, None) | (StdioCapture::Inherit, _) => (None, None, None, None),
    };
    // SAFETY: `job` is our job object; `process` is the new suspended process.
    let assigned = if test_msys_flag("WORKPEN_TEST_FAIL_JOB_ASSIGN") {
        if let Some(path) = std::env::var_os("WORKPEN_TEST_JOB_PID") {
            if let Ok(mut file) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
            {
                use std::io::Write;
                let _ = writeln!(file, "{}", info.dw_process_id);
            }
        }
        // Win32 6 is ERROR_INVALID_HANDLE. The real assign is skipped.
        unsafe { SetLastError(6) };
        0
    } else {
        unsafe { AssignProcessToJobObject(prepared.job.0, process.0) }
    };
    if assigned == 0 {
        return abandon_suspended(
            process.0,
            info.dw_process_id,
            &mut debug_inbox,
            stdout_drain,
            stderr_drain,
            stdout_fwd,
            stderr_fwd,
            last_error("AssignProcessToJobObject"),
        );
    }
    relax_child_bno(process.0, prepared._sid.0, prepared._world.0);
    // CreateProcessAsUser duplicates the token. Lock that copy, not the
    // handle we passed in, or MSYS still replaces the default DACL.
    // A non-MSYS image, including `cmd.exe` running a workspace `.cmd`,
    // exits 1 with empty pipes when this lock is applied to the
    // AppContainer token. MSYS still needs it.
    if debug_pipe {
        if let Err(err) = lock_suspended_token(process.0, prepared._sid.0, prepared.package) {
            return abandon_suspended(
                process.0,
                info.dw_process_id,
                &mut debug_inbox,
                stdout_drain,
                stderr_drain,
                stdout_fwd,
                stderr_fwd,
                err,
            );
        }
        if let Err(err) = deny_process_write_dac(process.0, prepared.package) {
            return abandon_suspended(
                process.0,
                info.dw_process_id,
                &mut debug_inbox,
                stdout_drain,
                stderr_drain,
                stdout_fwd,
                stderr_fwd,
                err,
            );
        }
    }
    // `sigproc_init` runs from the MSYS `DllMain`, before the entry point.
    // The helper installs the same hooks when `WORKPEN_MSYS` is set.
    // A missed creator hook or pipe-open retarget does not resume an
    // MSYS image. NUL hook failure still terminates the suspended process.
    if debug_pipe && prepared.helper.is_none() {
        // The shellcode stores a handle value from the child. Duplicate
        // after create so that value is not the parent's.
        let remote_ns = match duplicate_into(process.0, namespace.0) {
            Ok(remote) => remote,
            Err(err) => {
                return abandon_suspended(
                    process.0,
                    info.dw_process_id,
                    &mut debug_inbox,
                    stdout_drain,
                    stderr_drain,
                    stdout_fwd,
                    stderr_fwd,
                    err,
                );
            }
        };
        if let Err(err) =
            install_msys_creator_hooks(process.0, prepared._sid.0, prepared.package, remote_ns)
        {
            return abandon_suspended(
                process.0,
                info.dw_process_id,
                &mut debug_inbox,
                stdout_drain,
                stderr_drain,
                stdout_fwd,
                stderr_fwd,
                err,
            );
        }
        if let Some(leaf) = msys_leaf.as_deref() {
            if let Err(err) = grant_isolated_msys(
                process.0,
                leaf,
                prepared._sid.0,
                prepared._world.0,
                prepared.package,
            ) {
                return abandon_suspended(
                    process.0,
                    info.dw_process_id,
                    &mut debug_inbox,
                    stdout_drain,
                    stderr_drain,
                    stdout_fwd,
                    stderr_fwd,
                    msys_grant_failed(err),
                );
            }
        }
    }
    // A WOW64 process maps this parent's 64-bit ntdll. The hook
    // replaces that stub and SysWOW64 cmd.exe exits 0xC0000005.
    if !process_is_wow64(process.0)
        && let Err(err) = install_nul_create_hook(
            process.0,
            prepared.nul.0,
            prepared.volume.0,
            prepared.ksec.0,
        )
    {
        return abandon_suspended(
            process.0,
            info.dw_process_id,
            &mut debug_inbox,
            stdout_drain,
            stderr_drain,
            stdout_fwd,
            stderr_fwd,
            err,
        );
    }
    // NUL is installed on a clean stub above. The AppContainer pipe
    // open has to use the same namespace as the create, so replace the
    // file hooks after that install. The replacement still duplicates
    // NUL. Replacing with the pipe rewrite alone would drop that.
    if debug_pipe && prepared.helper.is_none() && !namespace.0.is_null() {
        match duplicate_handle_addr() {
            Ok(duplicate) => {
                let prefix = pipe_prefix_for(prepared.package);
                let nul = prepared.nul.0 as u64;
                let volume = prepared.volume.0 as u64;
                let ksec = prepared.ksec.0 as u64;
                for export in [&b"NtCreateFile\0"[..], &b"NtOpenFile\0"[..]] {
                    let syscall = match host_syscall(export) {
                        Ok(syscall) => syscall,
                        Err(err) => {
                            return abandon_suspended(
                                process.0,
                                info.dw_process_id,
                                &mut debug_inbox,
                                stdout_drain,
                                stderr_drain,
                                stdout_fwd,
                                stderr_fwd,
                                err,
                            );
                        }
                    };
                    let code = pipe_and_nul_hook(&prefix, syscall, duplicate, nul, volume, ksec);
                    if let Err(err) = retarget_ntdll_hook(process.0, export, &code) {
                        return abandon_suspended(
                            process.0,
                            info.dw_process_id,
                            &mut debug_inbox,
                            stdout_drain,
                            stderr_drain,
                            stdout_fwd,
                            stderr_fwd,
                            err,
                        );
                    }
                }
            }
            Err(err) => {
                return abandon_suspended(
                    process.0,
                    info.dw_process_id,
                    &mut debug_inbox,
                    stdout_drain,
                    stderr_drain,
                    stdout_fwd,
                    stderr_fwd,
                    err,
                );
            }
        }
    }
    if debug_pipe
        && prepared.helper.is_none()
        && refuse_system_msys_image(&msys_dll, prepared, process.0)
    {
        return abandon_suspended(
            process.0,
            info.dw_process_id,
            &mut debug_inbox,
            stdout_drain,
            stderr_drain,
            stdout_fwd,
            stderr_fwd,
            msys_child_not_started(),
        );
    }
    // The MSYS grant mutex is not held across this wait. A second
    // Git bash can create or open `shared.5` while this child runs.
    // SAFETY: thread is the primary thread of the suspended process.
    let resumed = unsafe { ResumeThread(thread.0) };
    if resumed == Dword::MAX {
        return abandon_suspended(
            process.0,
            info.dw_process_id,
            &mut debug_inbox,
            stdout_drain,
            stderr_drain,
            stdout_fwd,
            stderr_fwd,
            last_error("ResumeThread"),
        );
    }
    let started = std::time::Instant::now();
    let mut timed_out = match wait_debugged_root(
        process.0,
        info.dw_process_id,
        prepared,
        timeout,
        started,
        &mut debug_inbox,
    ) {
        Ok(fired) => fired,
        Err(err) => {
            // A failed `ContinueDebugEvent` still holds the event.
            // Joining here waits on a write end that suspended debuggee
            // never closes.
            if !continue_debug_failed(&err) {
                let _ = join_drain(stdout_drain);
                let _ = join_drain(stderr_drain);
                join_copy(stdout_fwd);
                join_copy(stderr_fwd);
            }
            return Err(err);
        }
    };
    let mut code: Dword = 1;
    // SAFETY: process has exited; exit code pointer is valid.
    let got = unsafe { GetExitCodeProcess(process.0, &mut code) };
    if got == 0 {
        let _ = join_drain(stdout_drain);
        let _ = join_drain(stderr_drain);
        let _ = finish_forward(
            timed_out,
            &forward_stop,
            &forward_threads,
            stdout_fwd,
            stderr_fwd,
            started,
            timeout,
        );
        if timed_out {
            return Err(KernelError::Timeout);
        }
        return Err(last_error("GetExitCodeProcess"));
    }
    if !timed_out && !msys_resumed.0.is_null() {
        let signaled = unsafe { WaitForSingleObject(msys_resumed.0, 0) } == 0;
        if !signaled {
            return abandon_suspended(
                process.0,
                info.dw_process_id,
                &mut debug_inbox,
                stdout_drain,
                stderr_drain,
                stdout_fwd,
                stderr_fwd,
                msys_child_not_started(),
            );
        }
    }
    let applied = if prepared.wfp_skipped {
        KernelApply::WfpSkipped
    } else {
        KernelApply::Applied
    };
    let output = if capture == StdioCapture::Collect {
        Some(std::process::Output {
            status: ExitStatus::from_raw(code),
            stdout: join_drain(stdout_drain),
            stderr: join_drain(stderr_drain),
        })
    } else {
        drop((stdout_drain, stderr_drain));
        timed_out |= finish_forward(
            timed_out,
            &forward_stop,
            &forward_threads,
            stdout_fwd,
            stderr_fwd,
            started,
            timeout,
        );
        None
    };
    Ok((applied, ExitStatus::from_raw(code), output, timed_out))
}

fn inheritable_pipe(
    write_for_child: bool,
) -> Result<(CloseOnDrop, Option<CloseOnDrop>), KernelError> {
    let mut sa = SecurityAttributes {
        n_length: std::mem::size_of::<SecurityAttributes>() as Dword,
        lp_security_descriptor: ptr::null_mut(),
        b_inherit_handle: 1,
    };
    let mut read = ptr::null_mut();
    let mut write = ptr::null_mut();
    // SAFETY: sa lives for the call; out handles are written by CreatePipe.
    let ok = unsafe { CreatePipe(&mut read, &mut write, &mut sa, 0) };
    if ok == 0 {
        return Err(last_error("CreatePipe"));
    }
    let read = CloseOnDrop(read);
    let write = CloseOnDrop(write);
    if write_for_child {
        // Parent keeps the read end; do not inherit it into the child.
        // SAFETY: read is a live pipe handle we own.
        let cleared = unsafe { SetHandleInformation(read.0, HANDLE_FLAG_INHERIT, 0) };
        if cleared == 0 {
            return Err(last_error("SetHandleInformation"));
        }
        Ok((write, Some(read)))
    } else {
        let cleared = unsafe { SetHandleInformation(write.0, HANDLE_FLAG_INHERIT, 0) };
        if cleared == 0 {
            return Err(last_error("SetHandleInformation"));
        }
        Ok((read, Some(write)))
    }
}

/// Handles and `StartupInfoW` for one child. The inherited ends stay
/// alive until `CreateProcess` returns. Callers then make their own
/// create call. This does not assign a job or install token hooks.
struct ChildStdio {
    startup: StartupInfoW,
    inherited: (CloseOnDrop, CloseOnDrop, CloseOnDrop),
    stdout_read: Option<CloseOnDrop>,
    stderr_read: Option<CloseOnDrop>,
    forward_dst: Option<(CloseOnDrop, CloseOnDrop)>,
}

fn child_stdio(capture: StdioCapture) -> Result<ChildStdio, KernelError> {
    let std_in = inheritable_std_handle(STD_INPUT_HANDLE, false)?;
    let piped = matches!(capture, StdioCapture::Collect | StdioCapture::Forward);
    let (std_out, stdout_read) = if piped {
        inheritable_pipe(true)?
    } else {
        (inheritable_std_handle(STD_OUTPUT_HANDLE, true)?, None)
    };
    let (std_err, stderr_read) = if piped {
        inheritable_pipe(true)?
    } else {
        (inheritable_std_handle(STD_ERROR_HANDLE, true)?, None)
    };
    let forward_dst = if capture == StdioCapture::Forward {
        Some((
            duplicate_std_handle(STD_OUTPUT_HANDLE, true)?,
            duplicate_std_handle(STD_ERROR_HANDLE, true)?,
        ))
    } else {
        None
    };
    let startup = StartupInfoW {
        cb: std::mem::size_of::<StartupInfoW>() as Dword,
        lp_reserved: ptr::null_mut(),
        lp_desktop: ptr::null_mut(),
        lp_title: ptr::null_mut(),
        dw_x: 0,
        dw_y: 0,
        dw_x_size: 0,
        dw_y_size: 0,
        dw_x_count_chars: 0,
        dw_y_count_chars: 0,
        dw_fill_attribute: 0,
        dw_flags: STARTF_USESTDHANDLES,
        w_show_window: 0,
        cb_reserved2: 0,
        lp_reserved2: ptr::null_mut(),
        h_std_input: std_in.0,
        h_std_output: std_out.0,
        h_std_error: std_err.0,
    };
    Ok(ChildStdio {
        startup,
        inherited: (std_in, std_out, std_err),
        stdout_read,
        stderr_read,
        forward_dst,
    })
}

fn read_all(handle: CloseOnDrop) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let mut n: Dword = 0;
        // SAFETY: handle is a readable pipe; buf is valid.
        let ok = unsafe {
            ReadFile(
                handle.0,
                buf.as_mut_ptr(),
                buf.len() as Dword,
                &mut n,
                ptr::null_mut(),
            )
        };
        if ok == 0 || n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n as usize]);
    }
    out
}

fn drain_pipe(handle: CloseOnDrop) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || read_all(handle))
}

fn drain_forward(
    src: CloseOnDrop,
    dst: CloseOnDrop,
    stop: Arc<AtomicBool>,
    threads: Arc<Mutex<Vec<CloseOnDrop>>>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || copy_pipe(src, dst, &stop, &threads))
}

fn register_forward_thread(threads: &Mutex<Vec<CloseOnDrop>>) {
    let mut dup = ptr::null_mut();
    // SAFETY: GetCurrentThread is a pseudo-handle. DuplicateHandle makes
    // a real handle this thread owns; the pseudo-handle must not be closed.
    let ok = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            GetCurrentThread(),
            GetCurrentProcess(),
            &mut dup,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if ok == 0 {
        return;
    }
    let mut guard = threads.lock().unwrap_or_else(|err| err.into_inner());
    guard.push(CloseOnDrop(dup));
}

fn forward_done(
    stdout_fwd: &Option<std::thread::JoinHandle<()>>,
    stderr_fwd: &Option<std::thread::JoinHandle<()>>,
) -> bool {
    let stdout_done = match stdout_fwd {
        None => true,
        Some(handle) => handle.is_finished(),
    };
    let stderr_done = match stderr_fwd {
        None => true,
        Some(handle) => handle.is_finished(),
    };
    stdout_done && stderr_done
}

fn finish_forward(
    timed_out: bool,
    stop: &AtomicBool,
    threads: &Mutex<Vec<CloseOnDrop>>,
    stdout_fwd: Option<std::thread::JoinHandle<()>>,
    stderr_fwd: Option<std::thread::JoinHandle<()>>,
    started: std::time::Instant,
    timeout: Option<Duration>,
) -> bool {
    let mut forced = timed_out;
    if let Some(limit) = timeout {
        let deadline = started + limit;
        while !forward_done(&stdout_fwd, &stderr_fwd) {
            if std::time::Instant::now() >= deadline {
                forced = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    if forced {
        stop.store(true, Ordering::Relaxed);
        // Cancel is a no-op unless the thread is already inside ReadFile
        // or WriteFile. Repeat it until the copy is done so a check of
        // `stop` that lost the race still unblocks.
        for _ in 0..500 {
            let registered = {
                let guard = threads.lock().unwrap_or_else(|err| err.into_inner());
                for handle in guard.iter() {
                    // SAFETY: handle is the duplicated copy thread.
                    unsafe {
                        CancelSynchronousIo(handle.0);
                    }
                }
                guard.len()
            };
            let stdout_done = match &stdout_fwd {
                None => true,
                Some(handle) => handle.is_finished(),
            };
            let stderr_done = match &stderr_fwd {
                None => true,
                Some(handle) => handle.is_finished(),
            };
            if (stdout_done && stderr_done) || registered == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    join_copy(stdout_fwd);
    join_copy(stderr_fwd);
    forced
}

fn join_drain(handle: Option<std::thread::JoinHandle<Vec<u8>>>) -> Vec<u8> {
    handle.and_then(|h| h.join().ok()).unwrap_or_default()
}

fn join_copy(handle: Option<std::thread::JoinHandle<()>>) {
    if let Some(h) = handle {
        let _ = h.join();
    }
}

fn duplicate_std_handle(std_id: Dword, write: bool) -> Result<CloseOnDrop, KernelError> {
    // SAFETY: GetStdHandle is always valid to call.
    let parent = unsafe { GetStdHandle(std_id) };
    if parent.is_null() || parent == INVALID_HANDLE_VALUE {
        return open_nul(write);
    }
    let current = unsafe { GetCurrentProcess() };
    let mut dup = ptr::null_mut();
    // SAFETY: parent is this process's std handle; inherit=0 so the child
    // does not also get this copy (it has the pipe write end).
    let ok = unsafe {
        DuplicateHandle(
            current,
            parent,
            current,
            &mut dup,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if ok == 0 {
        return open_nul(write);
    }
    Ok(CloseOnDrop(dup))
}

fn copy_pipe(
    src: CloseOnDrop,
    dst: CloseOnDrop,
    stop: &AtomicBool,
    threads: &Mutex<Vec<CloseOnDrop>>,
) {
    register_forward_thread(threads);
    if stop.load(Ordering::Relaxed) {
        return;
    }
    let mut buf = [0u8; 16 * 1024];
    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let mut n: Dword = 0;
        // SAFETY: src is a readable pipe we own.
        let ok = unsafe {
            ReadFile(
                src.0,
                buf.as_mut_ptr(),
                buf.len() as Dword,
                &mut n,
                ptr::null_mut(),
            )
        };
        if ok == 0 || n == 0 || stop.load(Ordering::Relaxed) {
            break;
        }
        let mut wrote: Dword = 0;
        // SAFETY: dst is a duplicated parent std handle we own.
        let ok = unsafe { WriteFile(dst.0, buf.as_ptr(), n, &mut wrote, ptr::null_mut()) };
        if ok == 0 {
            break;
        }
    }
}

fn dest_deny_paths(policy: &KernelPolicy) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for deny in policy.dest_denies() {
        if !paths.iter().any(|p| p == &deny.path) {
            paths.push(deny.path.clone());
        }
    }
    paths
}

fn dest_deny_present(path: &Path) -> Result<bool, KernelError> {
    let opened = crate::deny::directory_open_name(path);
    if !opened.capable {
        return Err(KernelError::Apply(format!(
            "dest deny path is not capable: {}",
            path.display()
        )));
    }
    Ok(std::fs::symlink_metadata(units_to_path(&opened.wide)).is_ok())
}

fn deny_dest_aces(paths: &[PathBuf], sid: Handle) -> Result<Vec<AclRestore>, KernelError> {
    let mut guards = Vec::with_capacity(paths.len());
    for path in paths {
        if !dest_deny_present(path)? {
            continue;
        }
        match deny_dest_ace(path, sid) {
            Ok(guard) => guards.push(guard),
            Err(err) => {
                let _ = restore_guards(&mut guards);
                return Err(err);
            }
        }
    }
    Ok(guards)
}

#[cfg(test)]
thread_local! {
    static TEST_ACE_FAIL_ON: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
    static TEST_MSYS_LEAF_FAIL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn fail_msys_leaf_grant(fail: bool) {
    TEST_MSYS_LEAF_FAIL.with(|cell| cell.set(fail));
}

#[cfg(test)]
fn msys_leaf_grant_test_failure() -> KernelError {
    KernelError::Apply(
        "MSYS grant failed: msys shared directory is not writable (ntstatus 0xc0000022)".into(),
    )
}

#[cfg(test)]
pub(super) fn fail_next_ace_on(path: PathBuf) {
    TEST_ACE_FAIL_ON.with(|c| *c.borrow_mut() = Some(path));
}

#[cfg(any(feature = "mxc", feature = "docker"))]
fn ensure_world_deny_ace(path: &Path) -> Result<(), KernelError> {
    let world = WorldSid::new()?;
    let inherit = if path.is_dir() {
        SUB_CONTAINERS_AND_OBJECTS_INHERIT
    } else {
        NO_INHERITANCE
    };
    let mut made = set_acl_entry(path, world.0, GENERIC_ALL, DENY_ACCESS, inherit)?;
    // The joined record already stores the original descriptor.
    // Keeping this journal would restore the pre-image on drop.
    made.restored = true;
    if let Some(journal) = made.journal.take() {
        acl_journal::forget(&journal);
    }
    Ok(())
}

fn deny_dest_ace(path: &Path, sid: Handle) -> Result<AclRestore, KernelError> {
    #[cfg(test)]
    if TEST_ACE_FAIL_ON.with(|c| {
        let hit = c.borrow().as_ref().is_some_and(|p| p.as_path() == path);
        if hit {
            *c.borrow_mut() = None;
        }
        hit
    }) {
        return Err(KernelError::Apply("test dest-deny ACE fail".into()));
    }
    let opened = crate::deny::directory_open_name(path);
    if !opened.capable {
        return Err(KernelError::Apply(format!(
            "dest deny path is not capable: {}",
            path.display()
        )));
    }
    let is_dir =
        std::fs::symlink_metadata(units_to_path(&opened.wide)).is_ok_and(|meta| meta.is_dir());
    let inherit = if is_dir {
        SUB_CONTAINERS_AND_OBJECTS_INHERIT
    } else {
        NO_INHERITANCE
    };
    set_named_ace(
        &opened.wide,
        SE_FILE_OBJECT,
        sid,
        GENERIC_ALL,
        DENY_ACCESS,
        inherit,
        None,
    )
}

fn rw_grant_paths(policy: &KernelPolicy) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for grant in policy.grants() {
        if grant.access == KernelAccess::ReadWrite && !paths.iter().any(|p| p == &grant.path) {
            paths.push(grant.path.clone());
        }
    }
    paths
}

#[cfg(test)]
static FAIL_NEXT_ATTRIBUTES: Mutex<Option<u32>> = Mutex::new(None);

#[cfg(test)]
thread_local! {
    static WRITE_DENY_LIMITS: Cell<Option<(usize, usize)>> = const { Cell::new(None) };
    static FAIL_WRITE_DENY_FILE: RefCell<Option<String>> = const { RefCell::new(None) };
}

#[cfg(test)]
struct WriteDenyLimits;

#[cfg(test)]
fn tighten_write_deny_limits(depth: usize, entries: usize) -> WriteDenyLimits {
    WRITE_DENY_LIMITS.with(|slot| slot.set(Some((depth, entries))));
    WriteDenyLimits
}

#[cfg(test)]
impl Drop for WriteDenyLimits {
    fn drop(&mut self) {
        WRITE_DENY_LIMITS.with(|slot| slot.set(None));
    }
}

#[cfg(test)]
struct FailWriteDenyFile;

#[cfg(test)]
fn fail_write_deny_file(name: &str) -> FailWriteDenyFile {
    FAIL_WRITE_DENY_FILE.with(|slot| *slot.borrow_mut() = Some(name.to_string()));
    FailWriteDenyFile
}

#[cfg(test)]
impl Drop for FailWriteDenyFile {
    fn drop(&mut self) {
        FAIL_WRITE_DENY_FILE.with(|slot| *slot.borrow_mut() = None);
    }
}

fn write_deny_limits() -> (usize, usize) {
    #[cfg(test)]
    {
        if let Some(limits) = WRITE_DENY_LIMITS.with(Cell::get) {
            return limits;
        }
    }
    (64, 4_096)
}

#[cfg(test)]
fn write_deny_file_should_fail(path: &Path) -> bool {
    FAIL_WRITE_DENY_FILE.with(|slot| {
        slot.borrow()
            .as_deref()
            .is_some_and(|name| path.file_name().and_then(|got| got.to_str()) == Some(name))
    })
}

/// Fails `open_reparse_share` for paths under `prefix`, `left` times.
/// `Drop` disarms a failure the test did not consume.
#[cfg(test)]
struct ReparseOpenFail {
    prefix: PathBuf,
    left: u32,
}

#[cfg(test)]
static FAIL_REPARSE_OPEN: Mutex<Option<ReparseOpenFail>> = Mutex::new(None);

#[cfg(test)]
struct FailReparseOpens;

#[cfg(test)]
fn fail_reparse_opens(prefix: &Path, times: u32) -> FailReparseOpens {
    *FAIL_REPARSE_OPEN
        .lock()
        .unwrap_or_else(|err| err.into_inner()) = Some(ReparseOpenFail {
        prefix: prefix.to_path_buf(),
        left: times,
    });
    FailReparseOpens
}

#[cfg(test)]
impl Drop for FailReparseOpens {
    fn drop(&mut self) {
        *FAIL_REPARSE_OPEN
            .lock()
            .unwrap_or_else(|err| err.into_inner()) = None;
    }
}

/// Fails the next [`set_file_attributes`] once with `code`, then disarms.
/// `Drop` clears a failure that the call never consumed.
#[cfg(test)]
struct FailNextFileAttributes;

#[cfg(test)]
fn fail_next_file_attributes(code: u32) -> FailNextFileAttributes {
    *FAIL_NEXT_ATTRIBUTES
        .lock()
        .unwrap_or_else(|err| err.into_inner()) = Some(code);
    FailNextFileAttributes
}

#[cfg(test)]
impl Drop for FailNextFileAttributes {
    fn drop(&mut self) {
        *FAIL_NEXT_ATTRIBUTES
            .lock()
            .unwrap_or_else(|err| err.into_inner()) = None;
    }
}

fn set_file_attributes(wide: &[u16], attributes: u32) -> Result<(), KernelError> {
    #[cfg(test)]
    {
        let mut slot = FAIL_NEXT_ATTRIBUTES
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if let Some(code) = slot.take() {
            return Err(win32_error("SetFileAttributesW", code));
        }
    }
    let units: Vec<u16> = wide.iter().copied().take_while(|unit| *unit != 0).collect();
    let path = PathBuf::from(OsString::from_wide(&units));
    // `SetFileAttributesW` follows a symlink and would stamp the target.
    if path_is_reparse(&path).unwrap_or(false) {
        return set_reparse_attributes(&path, attributes);
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetFileAttributesW(name: *const u16, attributes: u32) -> i32;
    }
    let ok = unsafe { SetFileAttributesW(wide.as_ptr(), attributes) };
    if ok == 0 {
        return Err(last_error("SetFileAttributesW"));
    }
    Ok(())
}

fn set_file_attributes_path(path: &Path, attributes: u32) -> Result<(), KernelError> {
    use std::os::windows::ffi::OsStrExt;
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    set_file_attributes(&wide, attributes)
}

/// Returns the previous attributes when this call set the read-only bit.
/// A file that was already read-only is left alone so restore does not clear it.
fn mark_readonly_file(path: &Path) -> Result<Option<u32>, KernelError> {
    const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
    let attributes = read_file_attributes(path)?;
    if attributes & FILE_ATTRIBUTE_READONLY != 0 {
        return Ok(None);
    }
    set_file_attributes_path(path, attributes | FILE_ATTRIBUTE_READONLY)?;
    Ok(Some(attributes))
}

fn read_file_attributes(path: &Path) -> Result<u32, KernelError> {
    if path_is_reparse(path).unwrap_or(false) {
        return reparse_attributes(path);
    }
    const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFF_FFFF;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFileAttributesW(name: *const u16) -> u32;
    }
    let wide = wide_path(path);
    let attributes = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if attributes == INVALID_FILE_ATTRIBUTES {
        return Err(last_error("GetFileAttributesW"));
    }
    Ok(attributes)
}

fn open_reparse(path: &Path, access: Dword) -> Result<CloseOnDrop, KernelError> {
    open_reparse_share(path, access, FILE_SHARE_ALL)
}

fn open_reparse_share(
    path: &Path,
    access: Dword,
    share: Dword,
) -> Result<CloseOnDrop, KernelError> {
    #[cfg(test)]
    {
        let mut slot = FAIL_REPARSE_OPEN
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if let Some(fail) = slot.as_mut()
            && path.starts_with(&fail.prefix)
            && fail.left > 0
        {
            fail.left -= 1;
            if fail.left == 0 {
                *slot = None;
            }
            return Err(KernelError::Apply(
                "open reparse point failed (win32 5)".into(),
            ));
        }
    }
    let wide = wide_path(path);
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            share,
            ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(last_error("open reparse point"));
    }
    Ok(CloseOnDrop(handle))
}

fn reparse_attributes(path: &Path) -> Result<u32, KernelError> {
    let file = open_reparse(path, FILE_READ_ATTRIBUTES)?;
    let mut info = ByHandleFileInformation {
        file_attributes: 0,
        creation_low: 0,
        creation_high: 0,
        access_low: 0,
        access_high: 0,
        write_low: 0,
        write_high: 0,
        volume_serial: 0,
        size_high: 0,
        size_low: 0,
        number_of_links: 0,
        file_index_high: 0,
        file_index_low: 0,
    };
    let ok = unsafe { GetFileInformationByHandle(file.0, &mut info) };
    if ok == 0 {
        return Err(last_error("GetFileInformationByHandle"));
    }
    Ok(info.file_attributes)
}

fn set_reparse_attributes(path: &Path, attributes: u32) -> Result<(), KernelError> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetFileInformationByHandle(file: Handle, class: i32, info: *const u8, size: u32) -> i32;
    }
    #[repr(C)]
    struct FileBasicInfo {
        creation: i64,
        access: i64,
        write: i64,
        change: i64,
        attributes: u32,
    }
    const FILE_WRITE_ATTRIBUTES: Dword = 0x0100;
    let file = open_reparse(path, FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES)?;
    let info = FileBasicInfo {
        creation: 0,
        access: 0,
        write: 0,
        change: 0,
        attributes,
    };
    let ok = unsafe {
        SetFileInformationByHandle(
            file.0,
            0,
            (&raw const info).cast(),
            std::mem::size_of::<FileBasicInfo>() as u32,
        )
    };
    if ok == 0 {
        return Err(last_error("SetFileInformationByHandle"));
    }
    Ok(())
}

/// Attributes saved by a live journal for `path`, if one has a trailer.
fn live_journal_attributes(path: &Path) -> Option<u32> {
    let wide = wide_path(path);
    let mut records: Vec<_> = acl_journal::read_records()
        .into_iter()
        .filter(|record| {
            file_dacl_journal(record)
                && same_journal_path(&record.path, &wide)
                && record.attributes.is_some()
                && acl_journal::pid_is_running(record.pid)
        })
        .collect();
    records.sort_by_key(|record| record.order);
    records
        .into_iter()
        .next()
        .and_then(|record| record.attributes)
}

fn grant_write_deny_path(
    path: &Path,
    sid: Handle,
    grants: &[super::KernelGrant],
) -> Result<Vec<AclRestore>, KernelError> {
    let mut guards = Vec::new();
    let mut seen = 0usize;
    let mut visited = Vec::new();
    if let Err(err) = write_deny_tree(
        path,
        sid,
        &mut guards,
        0,
        &mut seen,
        true,
        path,
        &mut visited,
        grants,
    ) {
        // Reverse restore. Drop would walk front to back and put an
        // earlier deny back.
        let _ = restore_guards(&mut guards);
        return Err(err);
    }
    Ok(guards)
}

fn write_deny_budget_error(path: &Path) -> KernelError {
    KernelError::Apply(format!(
        "write deny directory budget exceeded for {}; child was not started",
        path.display()
    ))
}

fn write_deny_tree(
    path: &Path,
    sid: Handle,
    guards: &mut Vec<AclRestore>,
    depth: usize,
    seen: &mut usize,
    top: bool,
    root: &Path,
    visited: &mut Vec<PathBuf>,
    grants: &[super::KernelGrant],
) -> Result<(), KernelError> {
    let key = super::win_spell(path);
    if !top && visited.iter().any(|item| item == &key) {
        return Ok(());
    }
    let (max_depth, max_entries) = write_deny_limits();
    if !top {
        *seen += 1;
        if *seen > max_entries || depth > max_depth {
            return Err(write_deny_budget_error(path));
        }
    }
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(_) if top => return Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(KernelError::Apply(format!(
                "write deny {}: {err}",
                path.display()
            )));
        }
    };
    visited.push(key);
    match path_is_reparse(path) {
        Ok(true) => {
            return secure_reparse(path, sid, guards, depth, seen, root, visited, grants);
        }
        Ok(false) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(KernelError::Apply(format!(
                "write deny {}: {err}",
                path.display()
            )));
        }
    }
    if meta.is_dir() {
        // `NO_INHERITANCE` does not update a directory that already
        // exists, so each directory in the walk needs its own deny.
        push_directory_write_deny(path, sid, guards)?;
        return walk_write_deny_children(path, sid, guards, depth, seen, root, visited, grants);
    }
    push_file_write_deny(path, sid, guards)
}

fn walk_write_deny_children(
    path: &Path,
    sid: Handle,
    guards: &mut Vec<AclRestore>,
    depth: usize,
    seen: &mut usize,
    root: &Path,
    visited: &mut Vec<PathBuf>,
    grants: &[super::KernelGrant],
) -> Result<(), KernelError> {
    let entries = std::fs::read_dir(path)
        .map_err(|err| KernelError::Apply(format!("write deny {}: {err}", path.display())))?;
    let mut children = Vec::new();
    for entry in entries {
        let entry = entry
            .map_err(|err| KernelError::Apply(format!("write deny {}: {err}", path.display())))?;
        children.push(entry.path());
    }
    children.sort();
    for child in children {
        write_deny_tree(
            &child,
            sid,
            guards,
            depth + 1,
            seen,
            false,
            root,
            visited,
            grants,
        )?;
    }
    Ok(())
}

fn secure_reparse(
    path: &Path,
    sid: Handle,
    guards: &mut Vec<AclRestore>,
    depth: usize,
    seen: &mut usize,
    root: &Path,
    visited: &mut Vec<PathBuf>,
    grants: &[super::KernelGrant],
) -> Result<(), KernelError> {
    // A file symlink has no directory attribute and can still land on a
    // directory. The landing decides the cover.
    if let Some(target) = reparse_landing(path) {
        let landing_dir = target.is_dir() || (reparse_is_directory(path) && !target.is_file());
        if landing_dir {
            if same_or_under(&target, root) && super::win_spell(&target) != super::win_spell(path) {
                write_deny_tree(
                    &target, sid, guards, depth, seen, false, root, visited, grants,
                )?;
            } else if !same_or_under(&target, root) {
                let cover = cover_directory_reparse(path, sid)?;
                guards.push(reparse_cover_guard(path, cover));
            }
        } else if target.is_file() && verbatim_grant_inside(&target, grants) {
            deny_target_file(&target, sid, guards)?;
        }
    }
    push_file_write_deny(path, sid, guards)?;
    let lock = open_rename_lock(path)?;
    if let Some(guard) = guards.last_mut() {
        guard.cover = Some(ReparseCover {
            lock: Some(lock),
            body: Vec::new(),
            journal: None,
            sink: None,
            sink_path: None,
        });
    }
    Ok(())
}

fn reparse_is_directory(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|meta| meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0)
        .unwrap_or(false)
}

fn same_or_under(path: &Path, root: &Path) -> bool {
    let path = super::win_spell(path);
    let root = super::win_spell(root);
    path == root || path.starts_with(&root)
}

fn reparse_landing(path: &Path) -> Option<PathBuf> {
    let raw = std::fs::read_link(path).ok()?;
    let joined = if raw.is_absolute() {
        raw
    } else {
        path.parent()?.join(raw)
    };
    Some(dunce::canonicalize(&joined).unwrap_or(joined))
}

fn deny_target_file(
    path: &Path,
    sid: Handle,
    guards: &mut Vec<AclRestore>,
) -> Result<(), KernelError> {
    let write = FILE_GENERIC_WRITE & !SYNCHRONIZE;
    guards.push(set_acl_entry(
        path,
        sid,
        write | DELETE,
        DENY_ACCESS,
        NO_INHERITANCE,
    )?);
    Ok(())
}

fn reparse_cover_guard(path: &Path, cover: ReparseCover) -> AclRestore {
    AclRestore {
        path: wide_path(path),
        object_type: REPARSE_COVER_ONLY,
        _sd: LocalMem(ptr::null_mut()),
        dacl: ptr::null_mut(),
        restored: false,
        restore_attributes: None,
        journal: None,
        cover: Some(cover),
        revoke_sid: None,
        stamp_id: None,
        hold_since: None,
    }
}

fn cover_directory_reparse(path: &Path, sid: Handle) -> Result<ReparseCover, KernelError> {
    let wide = wide_path(path);
    let (body, saved_sink, already) = if let Some(saved) = live_reparse_body(&wide) {
        let (body, sink) = split_reparse_journal(&saved);
        (body, sink, true)
    } else {
        (read_reparse_bytes(path)?, None, false)
    };
    if already {
        let payload = reparse_journal_bytes(&body, saved_sink.as_deref());
        let journal = acl_journal::write(
            std::process::id(),
            acl_journal::next_order(),
            &wide,
            FILE_REPARSE_BODY,
            &payload,
            None,
        )?;
        return Ok(ReparseCover {
            lock: None,
            body,
            journal: Some(journal),
            sink: None,
            sink_path: saved_sink,
        });
    }
    let tag_bytes: [u8; 4] = body
        .get(..4)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| {
            KernelError::Apply(format!(
                "write deny {}: reparse buffer is too small",
                path.display()
            ))
        })?;
    let tag = u32::from_le_bytes(tag_bytes);
    let sink = create_reparse_sink()?;
    let payload = reparse_journal_bytes(&body, Some(&sink));
    let journal = match acl_journal::write(
        std::process::id(),
        acl_journal::next_order(),
        &wide,
        FILE_REPARSE_BODY,
        &payload,
        None,
    ) {
        Ok(journal) => journal,
        Err(err) => {
            let _ = std::fs::remove_dir(&sink);
            return Err(err);
        }
    };
    let sink_handle = match open_reparse_share(
        &sink,
        DELETE | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
    ) {
        Ok(handle) => handle,
        Err(err) => {
            let _ = std::fs::remove_dir(&sink);
            let _ = acl_journal::forget(&journal);
            return Err(err);
        }
    };
    let write = FILE_GENERIC_WRITE & !SYNCHRONIZE;
    match set_acl_entry(
        &sink,
        sid,
        write | DELETE | FILE_DELETE_CHILD,
        DENY_ACCESS,
        NO_INHERITANCE,
    ) {
        Ok(mut guard) => {
            guard.mark_restored();
        }
        Err(err) => {
            let _ = mark_delete_on_close(&sink_handle);
            let _ = acl_journal::forget(&journal);
            return Err(err);
        }
    }
    let buffer = reparse_point_buffer(tag, &sink).map_err(|err| {
        let _ = mark_delete_on_close(&sink_handle);
        let _ = acl_journal::forget(&journal);
        err
    })?;
    if let Err(err) = write_reparse_bytes(path, &buffer) {
        let _ = mark_delete_on_close(&sink_handle);
        let _ = acl_journal::forget(&journal);
        return Err(err);
    }
    Ok(ReparseCover {
        lock: None,
        body,
        journal: Some(journal),
        sink: Some(sink_handle),
        sink_path: Some(sink),
    })
}

fn create_reparse_sink() -> Result<PathBuf, KernelError> {
    let dir = platform_temp_dir().join(format!(
        "workpen-reparse-{}-{}",
        std::process::id(),
        JAIL_TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir(&dir).map_err(|err| {
        KernelError::Apply(format!(
            "write deny sink {}: {err}; child was not started",
            dir.display()
        ))
    })?;
    Ok(dir)
}

fn open_rename_lock(path: &Path) -> Result<CloseOnDrop, KernelError> {
    open_reparse_share(path, FILE_READ_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE)
}

fn live_reparse_body(path: &[u16]) -> Option<Vec<u8>> {
    let mut records: Vec<_> = acl_journal::read_records()
        .into_iter()
        .filter(|record| {
            record.object_type == FILE_REPARSE_BODY
                && same_journal_path(&record.path, path)
                && !record.sd.is_empty()
                && acl_journal::pid_is_running(record.pid)
        })
        .collect();
    records.sort_by_key(|record| record.order);
    records.into_iter().next().map(|record| record.sd)
}

fn other_live_reparse_body(path: &[u16], own: Option<&Path>) -> bool {
    acl_journal::read_records().into_iter().any(|record| {
        record.object_type == FILE_REPARSE_BODY
            && same_journal_path(&record.path, path)
            && acl_journal::pid_is_running(record.pid)
            && own.is_none_or(|own| record.file != own)
    })
}

fn read_reparse_bytes(path: &Path) -> Result<Vec<u8>, KernelError> {
    let file = open_reparse(path, FILE_READ_DATA)?;
    reparse_io(&file, FSCTL_GET_REPARSE_POINT, &[], 16 * 1024)
}

fn write_reparse_bytes(path: &Path, bytes: &[u8]) -> Result<(), KernelError> {
    let access = FILE_READ_DATA | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES;
    match open_reparse(path, access) {
        Ok(file) => {
            let _ = reparse_io(&file, FSCTL_SET_REPARSE_POINT, bytes, 0)?;
            Ok(())
        }
        // Drop restores this cover before the file-deny guard. The deny
        // and the read-only bit are still on the name. `WRITE_DAC` is
        // not in that mask.
        Err(err) if is_win32(&err, 5) => write_reparse_bytes_after_relax(path, bytes),
        Err(err) => Err(err),
    }
}

fn is_win32(err: &KernelError, code: u32) -> bool {
    err.to_string().contains(&format!("(win32 {code})"))
}

/// Original reparse buffer, then an optional `SINK` trailer.
/// The trailer is not part of the buffer `FSCTL_SET_REPARSE_POINT` writes.
fn reparse_journal_bytes(body: &[u8], sink: Option<&Path>) -> Vec<u8> {
    let mut out = body.to_vec();
    let Some(sink) = sink else {
        return out;
    };
    let wide: Vec<u16> = sink.as_os_str().encode_wide().collect();
    let nbytes = wide.len().saturating_mul(2);
    if nbytes > u16::MAX as usize {
        return out;
    }
    out.extend_from_slice(b"SINK");
    out.extend_from_slice(&(nbytes as u16).to_le_bytes());
    for unit in wide {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

fn split_reparse_journal(bytes: &[u8]) -> (Vec<u8>, Option<PathBuf>) {
    let Some(body_len) = reparse_buffer_len(bytes) else {
        return (bytes.to_vec(), None);
    };
    let sink = sink_path_after_reparse(&bytes[body_len..]);
    (bytes[..body_len].to_vec(), sink)
}

fn reparse_buffer_len(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 8 {
        return None;
    }
    let data_len = u16::from_le_bytes([bytes[4], bytes[5]]) as usize;
    let total = 8usize.checked_add(data_len)?;
    if total > bytes.len() {
        return None;
    }
    Some(total)
}

fn sink_path_after_reparse(rest: &[u8]) -> Option<PathBuf> {
    if rest.len() < 6 || &rest[..4] != b"SINK" {
        return None;
    }
    let nbytes = u16::from_le_bytes([rest[4], rest[5]]) as usize;
    if nbytes == 0 || nbytes % 2 != 0 {
        return None;
    }
    let wide = rest.get(6..6 + nbytes)?;
    let units: Vec<u16> = wide
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .collect();
    Some(PathBuf::from(OsString::from_wide(&units)))
}

struct ReparseWriteHold {
    path: PathBuf,
    dacl: Option<Vec<u8>>,
    attributes: Option<u32>,
}

impl ReparseWriteHold {
    fn relax(path: &Path) -> Result<Self, KernelError> {
        let file = match open_reparse(path, WRITE_DAC | READ_CONTROL | SYNCHRONIZE) {
            Ok(file) => file,
            Err(_) => open_reparse(path, WRITE_DAC | SYNCHRONIZE)?,
        };
        let dacl = security_descriptor_of_handle(&file).ok();
        let cleared = set_null_dacl(&file);
        drop(file);
        let mut hold = Self {
            path: path.to_path_buf(),
            dacl,
            attributes: None,
        };
        cleared?;
        if let Ok(attr) = reparse_attributes(path)
            && attr & 1 != 0
        {
            set_reparse_attributes(path, attr & !1)?;
            hold.attributes = Some(attr);
        }
        Ok(hold)
    }

    fn restore(&mut self) -> Result<(), KernelError> {
        let attr_err = if let Some(attr) = self.attributes.take() {
            set_reparse_attributes(&self.path, attr).err()
        } else {
            None
        };
        let dacl_err = if let Some(bytes) = self.dacl.take() {
            restore_dacl_bytes(&self.path, &bytes).err()
        } else {
            None
        };
        match attr_err.or(dacl_err) {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

impl Drop for ReparseWriteHold {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

fn write_reparse_bytes_after_relax(path: &Path, bytes: &[u8]) -> Result<(), KernelError> {
    let mut hold = ReparseWriteHold::relax(path)?;
    let access = FILE_READ_DATA | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES;
    let file = open_reparse(path, access)?;
    let wrote = reparse_io(&file, FSCTL_SET_REPARSE_POINT, bytes, 0);
    drop(file);
    let restored = hold.restore();
    wrote?;
    restored
}

fn security_descriptor_of_handle(file: &CloseOnDrop) -> Result<Vec<u8>, KernelError> {
    let mut sd = ptr::null_mut();
    let got = unsafe {
        GetSecurityInfo(
            file.raw(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut sd,
        )
    };
    if got != 0 {
        return Err(win32_error("GetSecurityInfo", got));
    }
    let sd = LocalMem(sd);
    security_descriptor_bytes(sd.0)
}

fn set_null_dacl(file: &CloseOnDrop) -> Result<(), KernelError> {
    let err = unsafe {
        SetSecurityInfo(
            file.raw(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    if err != 0 {
        return Err(win32_error("SetSecurityInfo", err));
    }
    Ok(())
}

fn restore_dacl_bytes(path: &Path, bytes: &[u8]) -> Result<(), KernelError> {
    let mem = sd_local(bytes)?;
    let dacl = dacl_from_mem(&mem)?;
    let file = match open_reparse(path, WRITE_DAC | READ_CONTROL | SYNCHRONIZE) {
        Ok(file) => file,
        Err(_) => open_reparse(path, WRITE_DAC | SYNCHRONIZE)?,
    };
    let err = unsafe {
        SetSecurityInfo(
            file.raw(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null_mut(),
        )
    };
    if err != 0 {
        return Err(win32_error("SetSecurityInfo", err));
    }
    Ok(())
}

fn remove_reparse_sink(path: &Path) -> Result<(), KernelError> {
    if sink_dir_missing(path) {
        return Ok(());
    }
    if std::fs::remove_dir(path).is_ok() || sink_dir_missing(path) {
        return Ok(());
    }
    clear_sink_dacl(path)?;
    match std::fs::remove_dir(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(KernelError::Apply(format!(
            "remove reparse sink {}: {err}",
            path.display()
        ))),
    }
}

fn sink_dir_missing(path: &Path) -> bool {
    matches!(
        std::fs::symlink_metadata(path),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound
    )
}

fn clear_sink_dacl(path: &Path) -> Result<(), KernelError> {
    let file = match open_reparse(path, WRITE_DAC | SYNCHRONIZE) {
        Ok(file) => file,
        Err(_) => open_reparse(path, WRITE_DAC | READ_CONTROL | SYNCHRONIZE)?,
    };
    set_null_dacl(&file)
}

fn reparse_io(
    file: &CloseOnDrop,
    code: Dword,
    input: &[u8],
    output_len: usize,
) -> Result<Vec<u8>, KernelError> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn DeviceIoControl(
            file: Handle,
            code: Dword,
            input: *const u8,
            input_len: Dword,
            output: *mut u8,
            output_len: Dword,
            returned: *mut Dword,
            overlapped: *mut core::ffi::c_void,
        ) -> i32;
    }
    let mut output = vec![0u8; output_len];
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            file.raw(),
            code,
            input.as_ptr(),
            input.len() as u32,
            output.as_mut_ptr(),
            output.len() as u32,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(last_error("DeviceIoControl reparse"));
    }
    output.truncate(returned as usize);
    Ok(output)
}

fn mark_delete_on_close(file: &CloseOnDrop) -> Result<(), KernelError> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetFileInformationByHandle(file: Handle, class: i32, info: *const u8, size: u32) -> i32;
    }
    let flag = 1u8;
    let ok = unsafe { SetFileInformationByHandle(file.raw(), 4, &flag, 1) };
    if ok == 0 {
        return Err(last_error("delete reparse sink"));
    }
    Ok(())
}

fn reparse_point_buffer(tag: u32, target: &Path) -> Result<Vec<u8>, KernelError> {
    if tag != IO_REPARSE_TAG_SYMLINK && tag != IO_REPARSE_TAG_MOUNT_POINT {
        return Err(KernelError::Apply(format!(
            "write deny {}: unsupported reparse tag {tag:#x}; child was not started",
            target.display()
        )));
    }
    let win = super::win_spell(target);
    let shown = win.display().to_string();
    let shown = shown.strip_prefix(r"\\?\").unwrap_or(&shown);
    let subst = format!(r"\??\{shown}");
    let subst_wide: Vec<u16> = OsStr::new(&subst).encode_wide().collect();
    let print_wide: Vec<u16> = OsStr::new(shown).encode_wide().collect();
    let subst_bytes = subst_wide.len() * 2;
    let print_bytes = print_wide.len() * 2;
    let header = if tag == IO_REPARSE_TAG_MOUNT_POINT {
        8
    } else {
        12
    };
    let mut out = Vec::with_capacity(8 + header + subst_bytes + print_bytes);
    out.extend_from_slice(&tag.to_le_bytes());
    out.extend_from_slice(&((header + subst_bytes + print_bytes) as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(subst_bytes as u16).to_le_bytes());
    out.extend_from_slice(&(subst_bytes as u16).to_le_bytes());
    out.extend_from_slice(&(print_bytes as u16).to_le_bytes());
    if tag != IO_REPARSE_TAG_MOUNT_POINT {
        out.extend_from_slice(&0u32.to_le_bytes());
    }
    for unit in subst_wide.into_iter().chain(print_wide) {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    Ok(out)
}

fn push_directory_write_deny(
    path: &Path,
    sid: Handle,
    guards: &mut Vec<AclRestore>,
) -> Result<(), KernelError> {
    // `FILE_GENERIC_WRITE` includes `SYNCHRONIZE`. Denying that blocks
    // every open, including a guest `cat` and a read of a child.
    const SYNCHRONIZE: u32 = 0x0010_0000;
    let write = FILE_GENERIC_WRITE & !SYNCHRONIZE;
    let mask = write | DELETE | FILE_DELETE_CHILD;
    guards.push(set_acl_entry_attributes(
        path,
        sid,
        mask,
        DENY_ACCESS,
        NO_INHERITANCE,
        None,
    )?);
    guards.push(set_acl_entry(
        path,
        sid,
        mask,
        DENY_ACCESS,
        SUB_CONTAINERS_AND_OBJECTS_INHERIT,
    )?);
    Ok(())
}

fn push_file_write_deny(
    path: &Path,
    sid: Handle,
    guards: &mut Vec<AclRestore>,
) -> Result<(), KernelError> {
    #[cfg(test)]
    if write_deny_file_should_fail(path) {
        return Err(KernelError::Apply(format!(
            "write deny test stop {}; child was not started",
            path.display()
        )));
    }
    const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    let write = FILE_GENERIC_WRITE & !SYNCHRONIZE;
    let mask = write | DELETE;
    let attributes = read_file_attributes(path)?;
    let (journal_attributes, set_bit) = if attributes & FILE_ATTRIBUTE_READONLY != 0 {
        (live_journal_attributes(path), None)
    } else {
        (Some(attributes), Some(attributes))
    };
    // The current-user deny includes FILE_WRITE_ATTRIBUTES, so the
    // read-only bit has to be set before that ACE.
    if set_bit.is_some() {
        mark_readonly_file(path)?;
    }
    let mut guard = match set_acl_entry_attributes(
        path,
        sid,
        mask,
        DENY_ACCESS,
        NO_INHERITANCE,
        journal_attributes,
    ) {
        Ok(guard) => guard,
        Err(err) => {
            if let Some(previous) = set_bit {
                let _ = set_file_attributes_path(path, previous);
            }
            return Err(err);
        }
    };
    if let Some(previous) = set_bit {
        guard.restore_attributes = Some(previous);
    } else if let Some(copied) = journal_attributes {
        guard.restore_attributes = Some(copied);
    }
    guards.push(guard);
    Ok(())
}

fn grant_write_deny_aces(
    policy: &super::KernelPolicy,
    sid: Handle,
) -> Result<Vec<AclRestore>, KernelError> {
    let mut guards = Vec::new();
    for path in policy.write_denies() {
        match grant_write_deny_path(path, sid, &policy.grants) {
            Ok(more) => guards.extend(more),
            Err(err) => {
                let _ = restore_guards(&mut guards);
                return Err(err);
            }
        }
    }
    Ok(guards)
}

/// Host write-deny ACEs for one process-container run.
/// The read-only bit is what blocks a parent delete-child grant.
#[cfg(feature = "mxc")]
pub(super) struct UserWriteDenySession {
    guards: Vec<AclRestore>,
    finished: bool,
}

#[cfg(feature = "mxc")]
impl UserWriteDenySession {
    pub(super) fn arm(policy: &super::KernelPolicy) -> Result<Self, KernelError> {
        let sid = current_user_sid()?;
        let handle = user_sid_handle(&sid);
        let guards = grant_write_deny_aces(policy, handle)?;
        Ok(Self {
            guards,
            finished: false,
        })
    }

    pub(super) fn finish(&mut self) -> Result<(), KernelError> {
        if self.finished {
            return Ok(());
        }
        restore_guards(&mut self.guards)?;
        self.finished = true;
        Ok(())
    }
}

#[cfg(feature = "mxc")]
impl Drop for UserWriteDenySession {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        if let Err(err) = self.finish() {
            eprintln!("workpen: write-deny restore failed: {err}");
        }
    }
}

#[cfg(all(feature = "mxc", any(test, feature = "wslc")))]
pub(super) struct WslcWriteSession {
    guards: Vec<AclRestore>,
    projections: Vec<PathBuf>,
    finished: bool,
}

#[cfg(all(feature = "mxc", any(test, feature = "wslc")))]
impl WslcWriteSession {
    pub(super) fn arm(
        policy: &super::KernelPolicy,
        volumes: &[super::wslc::WslcVolume],
    ) -> Result<Self, KernelError> {
        let projections = volumes
            .iter()
            .filter(|vol| vol.projection_for.is_some())
            .map(|vol| vol.host.clone())
            .collect();
        let sid = current_user_sid()?;
        let handle = user_sid_handle(&sid);
        let mut guards = grant_write_deny_aces(policy, handle)?;
        for path in policy.write_denies() {
            for projected in super::wslc::real_projection_dirs(volumes, path) {
                match grant_write_deny_path(&projected, handle, &policy.grants) {
                    Ok(more) => guards.extend(more),
                    Err(err) => {
                        let _ = restore_guards(&mut guards);
                        return Err(err);
                    }
                }
            }
        }
        Ok(Self {
            guards,
            projections,
            finished: false,
        })
    }

    pub(super) fn finish(&mut self) -> Result<(), KernelError> {
        if self.finished {
            return Ok(());
        }
        restore_each(&mut self.guards)?;
        for path in &self.projections {
            if let Err(err) = remove_projection_dir(path) {
                let _ = restore_each(&mut self.guards);
                return Err(err);
            }
        }
        self.finished = true;
        Ok(())
    }
}

#[cfg(all(feature = "mxc", any(test, feature = "wslc")))]
impl Drop for WslcWriteSession {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.finish();
        }
    }
}

#[cfg(all(feature = "mxc", any(test, feature = "wslc")))]
fn restore_each(guards: &mut [AclRestore]) -> Result<(), KernelError> {
    restore_guards(guards)
}

#[cfg(all(feature = "mxc", any(test, feature = "wslc")))]
fn remove_projection_dir(path: &Path) -> Result<(), KernelError> {
    match std::fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(KernelError::WindowsBackend(format!(
            "wslc projection remove failed {} ({err})",
            path.display()
        ))),
    }
}

fn grant_write_aces(
    policy: &super::KernelPolicy,
    paths: &[PathBuf],
    sid: Handle,
) -> Result<Vec<AclRestore>, KernelError> {
    let mut guards = Vec::with_capacity(paths.len());
    for path in paths {
        match grant_write_ace(policy, path, sid) {
            Ok(guard) => guards.push(guard),
            Err(err) => {
                let _ = restore_guards(&mut guards);
                return Err(err);
            }
        }
    }
    Ok(guards)
}

fn grant_write_ace(
    policy: &super::KernelPolicy,
    path: &Path,
    sid: Handle,
) -> Result<AclRestore, KernelError> {
    if path.is_dir()
        && !is_system_path(path)
        && !is_system_root_grant(path)
        && unwalked_read_marked(policy, path)
    {
        return Err(unwalked_package_read_unsupported(path, "write grant"));
    }
    let inherit = match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => NO_INHERITANCE,
        _ => SUB_CONTAINERS_AND_OBJECTS_INHERIT,
    };
    set_acl_entry(path, sid, GENERIC_ALL, GRANT_ACCESS, inherit)
}

/// Traverse-only ACE. A required directory (the file's parent) fails
/// the spawn when the ACE cannot be set. A higher ancestor that
/// refuses the write is skipped. The user profile often already
/// allows traverse, and `C:\Users` may not be writable.
fn grant_traverse_dirs(
    policy: &super::KernelPolicy,
    sid: Handle,
    guards: &mut Vec<AclRestore>,
) -> Result<(), KernelError> {
    for (dir, required) in &policy.traverse_dirs {
        // `SetNamedSecurityInfo` would copy every inheritable allow on
        // this directory onto files that are already there. A sibling
        // in the shared temp directory would become readable. The
        // traverse ACE itself does not inherit.
        match set_security_aces(
            &wide_path(dir),
            SE_FILE_OBJECT,
            sid,
            &[(TRAVERSE_ONLY, GRANT_ACCESS, NO_INHERITANCE)],
            false,
            None,
        ) {
            Ok(guard) => guards.push(guard),
            Err(err) if !required && acl_is_access_denied(&err) => {}
            Err(err) => return Err(annotate_path(dir, err)),
        }
    }
    Ok(())
}

fn set_acl_entry(
    path: &Path,
    sid: Handle,
    permissions: Dword,
    mode: u32,
    inheritance: Dword,
) -> Result<AclRestore, KernelError> {
    set_named_ace(
        &wide_path(path),
        SE_FILE_OBJECT,
        sid,
        permissions,
        mode,
        inheritance,
        None,
    )
}

fn set_acl_entry_attributes(
    path: &Path,
    sid: Handle,
    permissions: Dword,
    mode: u32,
    inheritance: Dword,
    attributes: Option<u32>,
) -> Result<AclRestore, KernelError> {
    set_named_ace(
        &wide_path(path),
        SE_FILE_OBJECT,
        sid,
        permissions,
        mode,
        inheritance,
        attributes,
    )
}

fn set_grant_aces(
    path: &Path,
    sid: Handle,
    entries: &[(Dword, Dword)],
) -> Result<AclRestore, KernelError> {
    let full: Vec<(Dword, u32, Dword)> = entries
        .iter()
        .map(|(permissions, inheritance)| (*permissions, GRANT_ACCESS, *inheritance))
        .collect();
    set_security_aces(&wide_path(path), SE_FILE_OBJECT, sid, &full, true, None)
}

fn set_named_ace(
    wide: &[u16],
    object_type: u32,
    sid: Handle,
    permissions: Dword,
    mode: u32,
    inheritance: Dword,
    attributes: Option<u32>,
) -> Result<AclRestore, KernelError> {
    set_security_aces(
        wide,
        object_type,
        sid,
        &[(permissions, mode, inheritance)],
        true,
        attributes,
    )
}

fn set_reparse_aces(
    path: &Path,
    sid: Handle,
    entries: &[(Dword, u32, Dword)],
    attributes: Option<u32>,
) -> Result<AclRestore, KernelError> {
    let wide = wide_path(path);
    let file = open_reparse(path, READ_CONTROL | WRITE_DAC)?;
    let mut dacl = ptr::null_mut();
    let mut sd = ptr::null_mut();
    let got = unsafe {
        GetSecurityInfo(
            file.0,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut sd,
        )
    };
    if got != 0 {
        return Err(win32_error("GetSecurityInfo", got));
    }
    let current_sd = LocalMem(sd);
    let mut raw: Vec<ExplicitAccessW> = entries
        .iter()
        .map(|(permissions, mode, inheritance)| ExplicitAccessW {
            grf_access_permissions: *permissions,
            grf_access_mode: *mode,
            grf_inheritance: *inheritance,
            trustee: TrusteeW {
                p_multiple_trustee: ptr::null_mut(),
                multiple_trustee_operation: NO_MULTIPLE_TRUSTEE,
                trustee_form: TRUSTEE_IS_SID,
                trustee_type: TRUSTEE_IS_WELL_KNOWN_GROUP,
                ptstr_name: sid,
            },
        })
        .collect();
    let mut new_acl = ptr::null_mut();
    let set = unsafe { SetEntriesInAclW(raw.len() as u32, raw.as_mut_ptr(), dacl, &mut new_acl) };
    if set != 0 {
        return Err(win32_error("SetEntriesInAclW", set));
    }
    let new_acl = LocalMem(new_acl);
    let (restore_sd, restore_dacl) = if let Some(bytes) = earliest_live_saved_sd(&wide) {
        let mem = sd_local(&bytes)?;
        let saved = dacl_from_mem(&mem)?;
        (mem, saved)
    } else {
        let saved = dacl_from_mem(&current_sd)?;
        (current_sd, saved)
    };
    let revoke_sid = Some(sid_bytes(sid)?);
    let journal = journal_saved_dacl_sid(
        &wide,
        FILE_REPARSE_NOFOLLOW,
        restore_sd.0,
        attributes,
        revoke_sid.as_deref(),
    )?;
    let applied = unsafe {
        SetSecurityInfo(
            file.0,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            new_acl.0,
            ptr::null_mut(),
        )
    };
    if applied != 0 {
        if let Some(path) = &journal {
            acl_journal::forget(path);
        }
        return Err(win32_error("SetSecurityInfo", applied));
    }
    Ok(AclRestore {
        path: wide,
        object_type: FILE_REPARSE_NOFOLLOW,
        _sd: restore_sd,
        dacl: restore_dacl,
        restored: false,
        restore_attributes: None,
        journal,
        cover: None,
        revoke_sid,
        stamp_id: None,
        hold_since: None,
    })
}

fn set_security_aces(
    wide: &[u16],
    object_type: u32,
    sid: Handle,
    entries: &[(Dword, u32, Dword)],
    propagate: bool,
    attributes: Option<u32>,
) -> Result<AclRestore, KernelError> {
    let _hold = lock_msys_grant()?;
    if object_type == SE_FILE_OBJECT {
        let units: Vec<u16> = wide.iter().copied().take_while(|unit| *unit != 0).collect();
        let path = PathBuf::from(OsString::from_wide(&units));
        if path_is_reparse(&path).unwrap_or(false) {
            return set_reparse_aces(&path, sid, entries, attributes);
        }
    }
    // Another jail may be editing this DACL. The get then returns 122
    // (`ERROR_INSUFFICIENT_BUFFER`) and the same arguments succeed.
    const ERROR_INSUFFICIENT_BUFFER: Dword = 122;
    let mut wide = wide.to_vec();
    let mut owner = ptr::null_mut();
    let mut group = ptr::null_mut();
    let mut dacl = ptr::null_mut();
    let mut sacl = ptr::null_mut();
    let mut sd = ptr::null_mut();
    let mut got = 0;
    for _ in 0..5 {
        // SAFETY: `wide` is a NUL-terminated path; out pointers are written by the API.
        got = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                object_type,
                DACL_SECURITY_INFORMATION,
                &mut owner,
                &mut group,
                &mut dacl,
                &mut sacl,
                &mut sd,
            )
        };
        if got != ERROR_INSUFFICIENT_BUFFER {
            break;
        }
        if !sd.is_null() {
            unsafe { LocalFree(sd) };
            sd = ptr::null_mut();
        }
        std::thread::yield_now();
    }
    if got != 0 {
        if !sd.is_null() {
            unsafe { LocalFree(sd) };
        }
        return Err(win32_error("GetNamedSecurityInfoW", got));
    }
    let current_sd = LocalMem(sd);
    let current_dacl = dacl;
    let mut raw: Vec<ExplicitAccessW> = entries
        .iter()
        .map(|(permissions, mode, inheritance)| ExplicitAccessW {
            grf_access_permissions: *permissions,
            grf_access_mode: *mode,
            grf_inheritance: *inheritance,
            trustee: TrusteeW {
                p_multiple_trustee: ptr::null_mut(),
                multiple_trustee_operation: NO_MULTIPLE_TRUSTEE,
                trustee_form: TRUSTEE_IS_SID,
                trustee_type: TRUSTEE_IS_WELL_KNOWN_GROUP,
                ptstr_name: sid,
            },
        })
        .collect();
    let mut new_acl = ptr::null_mut();
    // SAFETY: `raw` lives for the call; `current_dacl` is the live DACL.
    let set = unsafe {
        SetEntriesInAclW(
            raw.len() as u32,
            raw.as_mut_ptr(),
            current_dacl,
            &mut new_acl,
        )
    };
    if set != 0 {
        return Err(win32_error("SetEntriesInAclW", set));
    }
    let new_acl = LocalMem(new_acl);
    let stored_type = if !propagate && object_type == SE_FILE_OBJECT {
        FILE_NO_PROPAGATE
    } else {
        object_type
    };
    let (restore_sd, restore_dacl) = if let Some(bytes) = earliest_live_saved_sd(&wide) {
        let mem = sd_local(&bytes)?;
        let saved = dacl_from_mem(&mem)?;
        (mem, saved)
    } else {
        (current_sd, current_dacl)
    };
    let revoke_sid = Some(sid_bytes(sid)?);
    let journal = journal_saved_dacl_sid(
        &wide,
        stored_type,
        restore_sd.0,
        attributes,
        revoke_sid.as_deref(),
    )?;
    let forget_journal = |journal: &Option<PathBuf>| {
        if let Some(path) = journal {
            acl_journal::forget(path);
        }
    };
    if stored_type == FILE_NO_PROPAGATE {
        // `SetNamedSecurityInfo` copies inheritable ACEs onto files that
        // are already in the directory. Traverse only needs this directory.
        let applied =
            open_create_files_dir(&wide).and_then(|file| set_kernel_dacl(file.0, new_acl.0));
        if let Err(err) = applied {
            forget_journal(&journal);
            return Err(err);
        }
    } else {
        // `wide` is a writable NUL-terminated path; `new_acl` is a valid ACL.
        let applied =
            set_named_file_dacl(&mut wide, object_type, DACL_SECURITY_INFORMATION, new_acl.0);
        if applied != 0 {
            forget_journal(&journal);
            return Err(win32_error("SetNamedSecurityInfoW", applied));
        }
    }
    Ok(AclRestore {
        path: wide,
        object_type: stored_type,
        _sd: restore_sd,
        dacl: restore_dacl,
        restored: false,
        restore_attributes: None,
        journal,
        cover: None,
        revoke_sid,
        stamp_id: None,
        hold_since: None,
    })
}

fn open_current_process_token() -> Result<CloseOnDrop, KernelError> {
    let mut process_token = ptr::null_mut();
    // SAFETY: current process handle is valid.
    let opened =
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_PRIMARY_MASK, &mut process_token) };
    if opened == 0 {
        return Err(last_error("OpenProcessToken"));
    }
    Ok(CloseOnDrop(process_token))
}

fn create_restricted_token(process_token: Handle, sid: Handle) -> Result<CloseOnDrop, KernelError> {
    let restrict = SidAndAttributes { sid, attributes: 0 };
    let mut restricted = ptr::null_mut();
    // SAFETY: `process_token` is an open process token; `restrict` lives for the call.
    let ok = unsafe {
        CreateRestrictedToken(
            process_token,
            DISABLE_MAX_PRIVILEGE | WRITE_RESTRICTED,
            0,
            ptr::null(),
            0,
            ptr::null(),
            1,
            &restrict,
            &mut restricted,
        )
    };
    if ok == 0 {
        return Err(last_error("CreateRestrictedToken"));
    }
    Ok(CloseOnDrop(restricted))
}

fn duplicate_primary_token(token: Handle) -> Result<CloseOnDrop, KernelError> {
    let mut primary = ptr::null_mut();
    // SAFETY: `token` is an open token; we request a primary token.
    let dup = unsafe {
        DuplicateTokenEx(
            token,
            TOKEN_PRIMARY_MASK,
            ptr::null_mut(),
            SECURITY_IMPERSONATION,
            TOKEN_PRIMARY,
            &mut primary,
        )
    };
    if dup == 0 {
        return Err(last_error("DuplicateTokenEx"));
    }
    Ok(CloseOnDrop(primary))
}

fn create_write_restricted_token(sid: Handle) -> Result<CloseOnDrop, KernelError> {
    let process_token = open_current_process_token()?;
    let restricted = create_restricted_token(process_token.0, sid)?;
    let primary = duplicate_primary_token(restricted.0)?;
    if let Err(err) = grant_token_default_dacl(primary.0, sid, ptr::null_mut()) {
        eprintln!("workpen: token default DACL skipped: {err}");
    }
    Ok(primary)
}

fn lock_suspended_token(
    process: Handle,
    restricted: Handle,
    package: Handle,
) -> Result<(), KernelError> {
    let mut raw = ptr::null_mut();
    // READ_CONTROL | WRITE_DAC, plus the rights SetTokenInformation needs.
    // The child has not run, so this open still sees the kernel's default
    // token DACL. MSYS later opens the same token with MAXIMUM_ALLOWED.
    let opened = unsafe {
        OpenProcessToken(
            process,
            TOKEN_QUERY | TOKEN_ADJUST_DEFAULT | 0x0006_0000,
            &mut raw,
        )
    };
    if opened == 0 {
        return Err(last_error("OpenProcessToken child"));
    }
    let token = CloseOnDrop(raw);
    grant_token_default_dacl(token.0, restricted, package)?;
    deny_token_adjust_default(token.0, restricted, package)
}

fn deny_token_adjust_default(
    token: Handle,
    restricted: Handle,
    package: Handle,
) -> Result<(), KernelError> {
    let user = token_user_sid(token)?;
    let world = WorldSid::new().map_err(|_| KernelError::Apply("world SID".into()))?;
    let mut acl_words = vec![0u32; 64];
    let acl = acl_words.as_mut_ptr().cast::<u8>();
    // WRITE_DAC and WRITE_OWNER stay denied. TOKEN_ADJUST_DEFAULT stays
    // allowed: MSYS calls NtSetInformationToken(TokenDefaultDacl) during
    // init. Denying that right prints 0xC0000022 and the process still
    // exits 0. An AppContainer checks the package SID as well as the
    // user. The allow has to name that package or NtOpenProcessToken
    // fails in DllMain and the image exits 0xC0000142.
    let deny_mask = 0x0004_0000 | 0x0008_0000;
    let allow_mask = 0x000F_01FF & !deny_mask;
    let mut ready = unsafe {
        InitializeAcl(acl, (acl_words.len() * 4) as Dword, 2) != 0
            && AddAccessDeniedAce(acl, 2, deny_mask, world.0) != 0
            && AddAccessAllowedAce(acl, 2, allow_mask, user.as_ptr().cast_mut().cast()) != 0
    };
    if ready && !restricted.is_null() {
        ready = unsafe { AddAccessAllowedAce(acl, 2, allow_mask, restricted) != 0 };
    }
    if ready && !package.is_null() {
        ready = unsafe { AddAccessAllowedAce(acl, 2, allow_mask, package) != 0 };
    }
    if !ready {
        return Err(last_error("token DACL"));
    }
    let set = unsafe {
        SetSecurityInfo(
            token,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            acl.cast(),
            ptr::null_mut(),
        )
    };
    if set != 0 {
        return Err(win32_error("SetSecurityInfo token", set));
    }
    Ok(())
}

fn deny_process_write_dac(process: Handle, package: Handle) -> Result<(), KernelError> {
    // MSYS replaces the process DACL with `sec_user`, which has no
    // S-1-5-12. `shared.5` still opens because that call passes an
    // explicit null DACL. `sec_none` does not. Deny WRITE_DAC so the
    // replacement fails and MSYS continues.
    let user = current_user_sid()?;
    let world = WorldSid::new().map_err(|_| KernelError::Apply("world SID".into()))?;
    let mut acl_words = vec![0u32; 64];
    let acl = acl_words.as_mut_ptr().cast::<u8>();
    let deny = 0x0004_0000u32;
    let allow = 0x001F_FFFF & !deny;
    let mut ready = unsafe {
        InitializeAcl(acl, (acl_words.len() * 4) as Dword, 2) != 0
            && AddAccessDeniedAce(acl, 2, deny, world.0) != 0
            && AddAccessAllowedAce(acl, 2, allow, user.as_ptr().cast_mut().cast()) != 0
    };
    if ready && !package.is_null() {
        ready = unsafe { AddAccessAllowedAce(acl, 2, allow, package) != 0 };
    }
    if !ready {
        return Err(last_error("process DACL"));
    }
    let set = unsafe {
        SetSecurityInfo(
            process,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            acl.cast(),
            ptr::null_mut(),
        )
    };
    if set != 0 {
        return Err(win32_error("SetSecurityInfo process", set));
    }
    Ok(())
}

struct ClipboardStationState {
    owner: u32,
    depth: u32,
    mutex: usize,
}

static CLIPBOARD_STATION: Mutex<ClipboardStationState> = Mutex::new(ClipboardStationState {
    owner: 0,
    depth: 0,
    mutex: 0,
});

struct ClipboardLock;

impl Drop for ClipboardLock {
    fn drop(&mut self) {
        unlock_clipboard_station();
    }
}

/// Same-thread callers nest. Another process waits until depth is 0,
/// which is after the DACL restore.
fn lock_clipboard_station() -> Result<ClipboardLock, KernelError> {
    lock_clipboard_station_for(u32::MAX)
}

fn lock_clipboard_station_for(wait_ms: Dword) -> Result<ClipboardLock, KernelError> {
    let tid = unsafe { GetCurrentThreadId() };
    {
        let mut state = CLIPBOARD_STATION
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if state.owner == tid && state.depth > 0 {
            state.depth += 1;
            return Ok(ClipboardLock);
        }
    }
    let name = wide_os(OsStr::new(r"Local\workpen-clipboard-station"));
    let mutex = unsafe { CreateMutexW(ptr::null_mut(), 0, name.as_ptr()) };
    if mutex.is_null() {
        return Err(last_error("CreateMutexW clipboard"));
    }
    // `WAIT_OBJECT_0` is 0. `WAIT_ABANDONED` is 0x80: the previous
    // owner was killed and this caller now owns the mutex.
    let wait = unsafe { WaitForSingleObject(mutex, wait_ms) };
    if wait == WAIT_TIMEOUT {
        unsafe { CloseHandle(mutex) };
        return Err(KernelError::Apply(
            "clipboard station lock busy; child was not started".into(),
        ));
    }
    if wait != 0 && wait != 0x80 {
        unsafe { CloseHandle(mutex) };
        return Err(KernelError::Apply(format!(
            "clipboard station lock failed ({wait})"
        )));
    }
    let mut state = CLIPBOARD_STATION
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    if state.mutex != 0 {
        unsafe {
            ReleaseMutex(state.mutex as Handle);
            CloseHandle(state.mutex as Handle);
        }
    }
    state.owner = tid;
    state.depth = 1;
    state.mutex = mutex as usize;
    Ok(ClipboardLock)
}

fn unlock_clipboard_station() {
    let tid = unsafe { GetCurrentThreadId() };
    let mut state = CLIPBOARD_STATION
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    if state.owner != tid || state.depth == 0 {
        return;
    }
    state.depth -= 1;
    if state.depth > 0 {
        return;
    }
    let mutex = state.mutex as Handle;
    state.mutex = 0;
    state.owner = 0;
    drop(state);
    if mutex.is_null() {
        return;
    }
    unsafe {
        ReleaseMutex(mutex);
        CloseHandle(mutex);
    }
}

pub(super) struct WindowsClipboardStationLock {
    _lock: ClipboardLock,
}

pub(super) fn lock_windows_clipboard_station() -> Result<WindowsClipboardStationLock, KernelError> {
    Ok(WindowsClipboardStationLock {
        _lock: lock_clipboard_station()?,
    })
}

/// Job for [`crate::WindowsBackend::None`]. Closing it stops the
/// child and every descendant. No ACL journal and no UI limits.
pub(super) struct UserspaceKillJob(CloseOnDrop);

impl UserspaceKillJob {
    /// Close the job handle. Windows then stops every process in it.
    pub(super) fn terminate(self) {
        drop(self);
    }

    /// Close the job without stopping processes that are still in it.
    /// A normal `None` exit uses this so a descendant is not killed.
    /// If the flag cannot be cleared, the handle is left open. Closing
    /// it would still kill those processes.
    pub(super) fn release(self) {
        if set_job_kill_on_close(self.0.0, false).is_err() {
            std::mem::forget(self);
            return;
        }
        drop(self);
    }
}

pub(super) struct UserspaceExit {
    pub status: ExitStatus,
    pub output: Option<std::process::Output>,
    pub timed_out: bool,
}

const STILL_ACTIVE: Dword = 259;

/// Spawn suspended, assign the kill job, then resume.
///
/// The process is in the job before its first instruction. No ACL
/// journal and no UI limits. If assignment fails because the process
/// has already exited, that status is returned instead of `Apply`.
pub(super) fn run_userspace(
    cmd: &mut Command,
    timeout: Option<Duration>,
    capture: StdioCapture,
) -> Result<UserspaceExit, KernelError> {
    let (app, mut cmdline, cwd) = command_line(cmd)?;
    let mut env_block = environment_block(cmd);
    let mut stdio = child_stdio(capture)?;
    let stdout_read = stdio.stdout_read.take();
    let stderr_read = stdio.stderr_read.take();
    let forward_dst = stdio.forward_dst.take();
    let mut info = ProcessInformation {
        h_process: ptr::null_mut(),
        h_thread: ptr::null_mut(),
        dw_process_id: 0,
        dw_thread_id: 0,
    };
    let cwd_ptr = cwd.as_ref().map_or(ptr::null(), |dir| dir.as_ptr());
    // SAFETY: buffers are NUL-terminated and live for the call.
    // CREATE_SUSPENDED keeps the process off its first instruction
    // until AssignProcessToJobObject returns.
    let created = unsafe {
        CreateProcessW(
            app.as_ptr(),
            cmdline.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
            1,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            env_block.as_mut_ptr().cast(),
            cwd_ptr,
            &mut stdio.startup,
            &mut info,
        )
    };
    if created == 0 {
        return Err(last_error("CreateProcessW"));
    }
    let process = CloseOnDrop(info.h_process);
    let thread = CloseOnDrop(info.h_thread);
    drop(stdio.inherited);
    let io_threads = Arc::new(Mutex::new(Vec::new()));
    let (stdout_drain, stderr_drain, stdout_fwd, stderr_fwd) = match capture {
        StdioCapture::Collect => (
            stdout_read.map(|pipe| spawn_registered_drain(pipe, &io_threads)),
            stderr_read.map(|pipe| spawn_registered_drain(pipe, &io_threads)),
            None,
            None,
        ),
        StdioCapture::Forward => {
            let (out, err) = forward_dst.expect("forward handles");
            (
                None,
                None,
                stdout_read.map(|pipe| forward_to_parent(pipe, out, &io_threads)),
                stderr_read.map(|pipe| forward_to_parent(pipe, err, &io_threads)),
            )
        }
        StdioCapture::Inherit => {
            drop(forward_dst);
            (None, None, None, None)
        }
    };
    let job = match assign_suspended(process.0) {
        Ok(job) => job,
        Err(err) => {
            if process_signaled(process.0) {
                if let Some(status) = finished_status(process.0, true) {
                    let output = finish_userspace_io(
                        capture,
                        status,
                        stdout_drain,
                        stderr_drain,
                        stdout_fwd,
                        stderr_fwd,
                        true,
                    );
                    return Ok(UserspaceExit {
                        status,
                        output,
                        timed_out: false,
                    });
                }
            }
            unsafe { TerminateProcess(process.0, 1) };
            abandon_userspace_io(
                &io_threads,
                stdout_drain,
                stderr_drain,
                stdout_fwd,
                stderr_fwd,
            );
            return Err(err);
        }
    };
    let resumed = unsafe { ResumeThread(thread.0) };
    if resumed == Dword::MAX {
        let err = last_error("ResumeThread");
        unsafe { TerminateProcess(process.0, 1) };
        abandon_userspace_io(
            &io_threads,
            stdout_drain,
            stderr_drain,
            stdout_fwd,
            stderr_fwd,
        );
        return Err(err);
    }
    drop(thread);
    let timed_out = wait_process(process.0, timeout)?;
    let mut job = Some(job);
    if timed_out {
        if let Some(job) = job.take() {
            job.terminate();
        }
        let _ = unsafe { WaitForSingleObject(process.0, 5_000) };
    }
    let signaled = process_signaled(process.0);
    let status = finished_status(process.0, signaled || !timed_out);
    if timed_out && !join_userspace_stdio(capture, status.is_some()) {
        // A killed child closes its stdout write end, so ReadFile
        // finishes. WriteFile to the parent pipe does not. Joining that
        // forward thread would hide the deadline.
        let missing = status.is_none();
        cancel_userspace_stdio(
            &io_threads,
            &stdout_drain,
            &stderr_drain,
            &stdout_fwd,
            &stderr_fwd,
        );
        let status = status.unwrap_or(ExitStatus::from_raw(STILL_ACTIVE));
        let output = finish_userspace_io(
            capture,
            status,
            stdout_drain,
            stderr_drain,
            stdout_fwd,
            stderr_fwd,
            false,
        );
        if missing && capture != StdioCapture::Collect {
            return Err(KernelError::Timeout);
        }
        return Ok(UserspaceExit {
            status,
            output,
            timed_out: true,
        });
    }
    let status = status.ok_or_else(|| KernelError::Apply("GetExitCodeProcess failed".into()))?;
    let output = if timed_out {
        finish_userspace_io(
            capture,
            status,
            stdout_drain,
            stderr_drain,
            stdout_fwd,
            stderr_fwd,
            true,
        )
    } else {
        finish_userspace_after_exit(
            &io_threads,
            capture,
            status,
            stdout_drain,
            stderr_drain,
            stdout_fwd,
            stderr_fwd,
        )
    };
    if let Some(job) = job.take() {
        job.release();
    }
    Ok(UserspaceExit {
        status,
        output,
        timed_out,
    })
}

/// Join stdio after a timeout only when the process is signaled and the
/// copy cannot sit in `WriteFile` on the parent pipe.
fn join_userspace_stdio(capture: StdioCapture, status_known: bool) -> bool {
    status_known && capture != StdioCapture::Forward
}

fn assign_suspended(process: Handle) -> Result<UserspaceKillJob, KernelError> {
    let job = create_kill_on_close_job()?;
    // SAFETY: the process is still suspended. It cannot create a
    // grandchild before this assign returns.
    let assigned = unsafe { AssignProcessToJobObject(job.0, process) };
    if assigned == 0 {
        return Err(last_error("AssignProcessToJobObject"));
    }
    Ok(UserspaceKillJob(job))
}

fn process_signaled(process: Handle) -> bool {
    // SAFETY: `process` is a live process handle. A zero wait does not block.
    let waited = unsafe { WaitForSingleObject(process, 0) };
    waited == 0
}

/// `signaled` means `WaitForSingleObject` already returned `WAIT_OBJECT_0`.
/// Exit code 259 is a real status in that case. It means "still running"
/// only when the wait timed out.
fn finished_status(process: Handle, signaled: bool) -> Option<ExitStatus> {
    let mut code: Dword = 0;
    // SAFETY: `process` is a live process handle and `code` is writable.
    let ok = unsafe { GetExitCodeProcess(process, &mut code) };
    if ok == 0 {
        return None;
    }
    if !signaled && code == STILL_ACTIVE {
        return None;
    }
    Some(ExitStatus::from_raw(code))
}

fn wait_process(process: Handle, timeout: Option<Duration>) -> Result<bool, KernelError> {
    let ms = match timeout {
        None => INFINITE,
        Some(limit) => {
            let ms = limit.as_millis();
            if ms == 0 {
                0
            } else {
                ms.min(u32::MAX as u128 - 1) as Dword
            }
        }
    };
    // SAFETY: `process` is a live process handle.
    let waited = unsafe { WaitForSingleObject(process, ms) };
    if waited == 0 {
        return Ok(false);
    }
    if waited == WAIT_TIMEOUT {
        return Ok(true);
    }
    Err(last_error("WaitForSingleObject"))
}

fn spawn_registered_drain(
    pipe: CloseOnDrop,
    threads: &Arc<Mutex<Vec<CloseOnDrop>>>,
) -> std::thread::JoinHandle<Vec<u8>> {
    let threads = Arc::clone(threads);
    std::thread::spawn(move || {
        register_forward_thread(&threads);
        read_all(pipe)
    })
}

fn cancel_userspace_stdio(
    threads: &Mutex<Vec<CloseOnDrop>>,
    stdout_drain: &Option<std::thread::JoinHandle<Vec<u8>>>,
    stderr_drain: &Option<std::thread::JoinHandle<Vec<u8>>>,
    stdout_fwd: &Option<std::thread::JoinHandle<()>>,
    stderr_fwd: &Option<std::thread::JoinHandle<()>>,
) {
    for _ in 0..50 {
        if thread_done(stdout_drain)
            && thread_done(stderr_drain)
            && thread_done(stdout_fwd)
            && thread_done(stderr_fwd)
        {
            return;
        }
        let guard = threads.lock().unwrap_or_else(|err| err.into_inner());
        for handle in guard.iter() {
            // SAFETY: handle is the duplicated stdio thread, if it registered.
            unsafe { CancelSynchronousIo(handle.0) };
        }
        drop(guard);
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn thread_done<T>(handle: &Option<std::thread::JoinHandle<T>>) -> bool {
    handle
        .as_ref()
        .is_none_or(std::thread::JoinHandle::is_finished)
}

fn take_drain(handle: Option<std::thread::JoinHandle<Vec<u8>>>, block: bool) -> Vec<u8> {
    let Some(handle) = handle else {
        return Vec::new();
    };
    if block || handle.is_finished() {
        return handle.join().unwrap_or_default();
    }
    // The child is still alive. Joining would wait on its pipe.
    std::mem::forget(handle);
    Vec::new()
}

fn take_copy(handle: Option<std::thread::JoinHandle<()>>, block: bool) {
    let Some(handle) = handle else {
        return;
    };
    if block || handle.is_finished() {
        let _ = handle.join();
        return;
    }
    std::mem::forget(handle);
}

fn abandon_userspace_io(
    threads: &Mutex<Vec<CloseOnDrop>>,
    stdout_drain: Option<std::thread::JoinHandle<Vec<u8>>>,
    stderr_drain: Option<std::thread::JoinHandle<Vec<u8>>>,
    stdout_fwd: Option<std::thread::JoinHandle<()>>,
    stderr_fwd: Option<std::thread::JoinHandle<()>>,
) {
    for _ in 0..50 {
        if thread_done(&stdout_drain)
            && thread_done(&stderr_drain)
            && thread_done(&stdout_fwd)
            && thread_done(&stderr_fwd)
        {
            break;
        }
        let guard = threads.lock().unwrap_or_else(|err| err.into_inner());
        for handle in guard.iter() {
            // SAFETY: handle is the duplicated stdio thread, if it registered.
            unsafe { CancelSynchronousIo(handle.0) };
        }
        drop(guard);
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = take_drain(stdout_drain, false);
    let _ = take_drain(stderr_drain, false);
    take_copy(stdout_fwd, false);
    take_copy(stderr_fwd, false);
}

/// Collect stdio after the direct child has exited.
///
/// `start /b` inherits the captured stdout pipe. Joining until EOF
/// waits for that grandchild to exit, and a later alive check then
/// sees a finished process. If the drain does not reach EOF promptly,
/// cancel the read and keep the bytes already collected.
fn finish_userspace_after_exit(
    threads: &Mutex<Vec<CloseOnDrop>>,
    capture: StdioCapture,
    status: ExitStatus,
    stdout_drain: Option<std::thread::JoinHandle<Vec<u8>>>,
    stderr_drain: Option<std::thread::JoinHandle<Vec<u8>>>,
    stdout_fwd: Option<std::thread::JoinHandle<()>>,
    stderr_fwd: Option<std::thread::JoinHandle<()>>,
) -> Option<std::process::Output> {
    let deadline = std::time::Instant::now() + Duration::from_millis(200);
    loop {
        if thread_done(&stdout_drain)
            && thread_done(&stderr_drain)
            && thread_done(&stdout_fwd)
            && thread_done(&stderr_fwd)
        {
            return finish_userspace_io(
                capture,
                status,
                stdout_drain,
                stderr_drain,
                stdout_fwd,
                stderr_fwd,
                true,
            );
        }
        if std::time::Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    cancel_userspace_stdio(
        threads,
        &stdout_drain,
        &stderr_drain,
        &stdout_fwd,
        &stderr_fwd,
    );
    let finished = thread_done(&stdout_drain)
        && thread_done(&stderr_drain)
        && thread_done(&stdout_fwd)
        && thread_done(&stderr_fwd);
    finish_userspace_io(
        capture,
        status,
        stdout_drain,
        stderr_drain,
        stdout_fwd,
        stderr_fwd,
        finished,
    )
}

fn finish_userspace_io(
    capture: StdioCapture,
    status: ExitStatus,
    stdout_drain: Option<std::thread::JoinHandle<Vec<u8>>>,
    stderr_drain: Option<std::thread::JoinHandle<Vec<u8>>>,
    stdout_fwd: Option<std::thread::JoinHandle<()>>,
    stderr_fwd: Option<std::thread::JoinHandle<()>>,
    block: bool,
) -> Option<std::process::Output> {
    match capture {
        StdioCapture::Collect => Some(std::process::Output {
            status,
            stdout: take_drain(stdout_drain, block),
            stderr: take_drain(stderr_drain, block),
        }),
        StdioCapture::Forward | StdioCapture::Inherit => {
            drop((stdout_drain, stderr_drain));
            take_copy(stdout_fwd, block);
            take_copy(stderr_fwd, block);
            None
        }
    }
}

fn forward_to_parent(
    src: CloseOnDrop,
    dst: CloseOnDrop,
    threads: &Arc<Mutex<Vec<CloseOnDrop>>>,
) -> std::thread::JoinHandle<()> {
    let threads = Arc::clone(threads);
    std::thread::spawn(move || {
        register_forward_thread(&threads);
        let mut buf = [0u8; 8192];
        loop {
            let mut n: Dword = 0;
            // SAFETY: `src` is a readable pipe owned by this thread.
            let ok = unsafe {
                ReadFile(
                    src.raw(),
                    buf.as_mut_ptr(),
                    buf.len() as Dword,
                    &mut n,
                    ptr::null_mut(),
                )
            };
            if ok == 0 || n == 0 {
                break;
            }
            let mut off = 0usize;
            while off < n as usize {
                let mut wrote: Dword = 0;
                // SAFETY: `dst` is a writable parent std handle owned by this thread.
                let ok = unsafe {
                    WriteFile(
                        dst.raw(),
                        buf[off..].as_ptr(),
                        (n as usize - off) as Dword,
                        &mut wrote,
                        ptr::null_mut(),
                    )
                };
                if ok == 0 || wrote == 0 {
                    return;
                }
                off += wrote as usize;
            }
        }
    })
}

fn create_kill_on_close_job() -> Result<CloseOnDrop, KernelError> {
    // SAFETY: unnamed job; attributes are NULL.
    let job = unsafe { CreateJobObjectW(ptr::null_mut(), ptr::null()) };
    if job.is_null() || job == INVALID_HANDLE_VALUE {
        return Err(last_error("CreateJobObjectW"));
    }
    let job = CloseOnDrop(job);
    set_job_kill_on_close(job.0, true)?;
    Ok(job)
}

fn set_job_kill_on_close(job: Handle, enabled: bool) -> Result<(), KernelError> {
    let mut info = JobobjectExtendedLimitInformation {
        basic_limit_information: JobobjectBasicLimitInformation {
            per_process_user_time_limit: 0,
            per_job_user_time_limit: 0,
            limit_flags: if enabled {
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            } else {
                0
            },
            minimum_working_set_size: 0,
            maximum_working_set_size: 0,
            active_process_limit: 0,
            affinity: 0,
            priority_class: 0,
            scheduling_class: 0,
        },
        io_info: IoCounters {
            read_operation_count: 0,
            write_operation_count: 0,
            other_operation_count: 0,
            read_transfer_count: 0,
            write_transfer_count: 0,
            other_transfer_count: 0,
        },
        process_memory_limit: 0,
        job_memory_limit: 0,
        peak_process_memory_used: 0,
        peak_job_memory_used: 0,
    };
    // SAFETY: `info` matches JobObjectExtendedLimitInformation.
    let set = unsafe {
        SetInformationJobObject(
            job,
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            (&raw mut info).cast(),
            std::mem::size_of::<JobobjectExtendedLimitInformation>() as Dword,
        )
    };
    if set == 0 {
        return Err(last_error("SetInformationJobObject"));
    }
    Ok(())
}

fn create_kill_job() -> Result<CloseOnDrop, KernelError> {
    let job = create_kill_on_close_job()?;
    let mut ui = JobobjectBasicUiRestrictions {
        ui_restrictions_class: UI_RESTRICTIONS,
    };
    let ui_set = unsafe {
        SetInformationJobObject(
            job.0,
            JOB_OBJECT_BASIC_UI_RESTRICTIONS,
            (&raw mut ui).cast(),
            std::mem::size_of::<JobobjectBasicUiRestrictions>() as Dword,
        )
    };
    if ui_set == 0 {
        return Err(last_error("SetInformationJobObject UI"));
    }
    Ok(job)
}

fn environment_block(cmd: &mut Command) -> Vec<u16> {
    let pairs = super::child_env_pairs(cmd);
    let mut out = Vec::new();
    for (key, value) in pairs {
        out.extend(key.encode_wide());
        out.push(u16::from(b'='));
        out.extend(value.encode_wide());
        out.push(0);
    }
    if out.is_empty() {
        out.push(0);
    }
    out.push(0);
    out
}

fn wrap_command_line(
    helper: &Path,
    cmd: &Command,
) -> Result<(Vec<u16>, Vec<u16>, Option<Vec<u16>>), KernelError> {
    let (_orig_app, orig_line, cwd) = command_line(cmd)?;
    let mut line = Vec::new();
    append_quoted(&mut line, helper.as_os_str());
    line.extend_from_slice(&[0x20, 0x2d, 0x2d, 0x20]);
    let orig = orig_line
        .last()
        .is_some_and(|c| *c == 0)
        .then(|| &orig_line[..orig_line.len() - 1])
        .unwrap_or(orig_line.as_slice());
    line.extend_from_slice(orig);
    line.push(0);
    Ok((wide_path(helper), line, cwd))
}

fn command_line(cmd: &Command) -> Result<(Vec<u16>, Vec<u16>, Option<Vec<u16>>), KernelError> {
    let program = resolve_program(cmd.get_program())?;
    let cwd = cmd.get_current_dir().map(child_cwd_wide);
    // CreateProcess runs a PE image. A batch file is not one, so Windows
    // starts it by handing the path to cmd.exe.
    // An argument stays an argument. A path that contains a space still
    // runs when another argument contains a space. `cmd.exe /d /c`
    // without `/s`, and without quoting `&`, `|`, `<`, `>`, and `^`,
    // does not do that. The batch line passes `/e:ON` and `/V:OFF`,
    // so the percent spelling works and `!NAME!` stays the characters
    // that were passed.
    if is_windows_batch(&program) {
        let cmd_exe = windows_cmd_exe()?;
        let line = batch_command_line(&cmd_exe, &program, cmd.get_args())?;
        return Ok((wide_path(&cmd_exe), line, cwd));
    }
    let mut line = Vec::new();
    append_quoted(&mut line, OsStr::new(&program));
    append_command_args(&mut line, cmd);
    line.push(0);
    Ok((wide_path(Path::new(&program)), line, cwd))
}

fn batch_command_line<I, S>(
    cmd_exe: &Path,
    program: &Path,
    args: I,
) -> Result<Vec<u16>, KernelError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut line = Vec::new();
    append_quoted(&mut line, cmd_exe.as_os_str());
    // `/d` keeps AutoRun off. `/e:ON` keeps the percent spelling.
    // `/V:OFF` keeps `!NAME!` from expanding. `/s` strips the wrapper
    // quote pair below and stays immediately before `/c`.
    line.extend(
        b" /d /e:ON /V:OFF /s /c "
            .iter()
            .map(|byte| u16::from(*byte)),
    );
    line.push(0x22);
    append_batch_arg(&mut line, program.as_os_str());
    for arg in args {
        line.push(0x20);
        append_batch_arg(&mut line, arg.as_ref());
    }
    line.push(0x22);
    line.push(0);
    Ok(line)
}

fn append_batch_arg(out: &mut Vec<u16>, arg: &OsStr) {
    let wide: Vec<u16> = arg.encode_wide().collect();
    let needs_quotes = wide.is_empty() || wide.iter().copied().any(batch_meta);
    if needs_quotes {
        out.push(0x22);
    }
    for &unit in &wide {
        if unit == 0x22 {
            out.push(0x22);
            out.push(0x22);
        } else if unit == u16::from(b'%') {
            // cmd expands `%VAR%` before it splits arguments, including
            // inside quotes. `%%cd:~,%` is a percent plus an empty
            // substring of `cd`, so the percent stays and the name is
            // not expanded. The batch line passes `/e:ON` and `/V:OFF`,
            // so the percent spelling works and `!NAME!` stays the
            // characters that were passed.
            out.extend_from_slice(&[
                u16::from(b'%'),
                u16::from(b'%'),
                u16::from(b'c'),
                u16::from(b'd'),
                u16::from(b':'),
                u16::from(b'~'),
                u16::from(b','),
                u16::from(b'%'),
            ]);
        } else {
            out.push(unit);
        }
    }
    if needs_quotes {
        out.push(0x22);
    }
}

fn batch_meta(unit: u16) -> bool {
    matches!(
        unit,
        0x20 | 0x09 | 0x22 | 0 | 0x26 | 0x7c | 0x3c | 0x3e | 0x5e | 0x28 | 0x29 | 0x40
    )
}

fn append_command_args(line: &mut Vec<u16>, cmd: &Command) {
    for arg in cmd.get_args() {
        line.push(0x20);
        append_quoted(line, arg);
    }
}

fn is_windows_batch(path: &Path) -> bool {
    path.extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("cmd") || ext.eq_ignore_ascii_case("bat"))
}

fn windows_cmd_exe() -> Result<PathBuf, KernelError> {
    let Some(root) = std::env::var_os("SystemRoot") else {
        return Err(KernelError::Apply("cmd.exe: not found".into()));
    };
    let path = PathBuf::from(root).join(r"System32\cmd.exe");
    if path.is_file() {
        Ok(path)
    } else {
        Err(KernelError::Apply("cmd.exe: not found".into()))
    }
}

/// Git resolves the cwd with `GetFinalPathNameByHandleW` and then
/// `GetLongPathNameW`. An AppContainer often cannot, and Git reports
/// that as "Function not implemented". The parent is not in the
/// container, so it resolves the directory and the child starts there.
fn child_cwd_wide(path: &Path) -> Vec<u16> {
    let original = wide_path(path);
    let file = unsafe {
        CreateFileW(
            original.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        )
    };
    if file.is_null() || file == INVALID_HANDLE_VALUE {
        return original;
    }
    let mut buf = vec![0u16; 32768];
    let n = unsafe { GetFinalPathNameByHandleW(file, buf.as_mut_ptr(), buf.len() as Dword, 0) };
    unsafe { CloseHandle(file) };
    if n == 0 || n as usize >= buf.len() {
        return original;
    }
    buf.truncate(n as usize);
    let mut resolved = strip_dos_prefix(&buf);
    if resolved.is_empty() {
        return original;
    }
    resolved.push(0);
    resolved
}

fn strip_dos_prefix(path: &[u16]) -> Vec<u16> {
    let prefix = [
        u16::from(b'\\'),
        u16::from(b'\\'),
        u16::from(b'?'),
        u16::from(b'\\'),
    ];
    let unc = [
        u16::from(b'U'),
        u16::from(b'N'),
        u16::from(b'C'),
        u16::from(b'\\'),
    ];
    if let Some(rest) = path.strip_prefix(&prefix) {
        if let Some(share) = rest.strip_prefix(&unc) {
            let mut out = vec![u16::from(b'\\'), u16::from(b'\\')];
            out.extend_from_slice(share);
            return out;
        }
        return rest.to_vec();
    }
    path.to_vec()
}

pub(super) fn resolve_program(program: &OsStr) -> Result<PathBuf, KernelError> {
    let path = Path::new(program);
    if path.components().count() > 1 || path.is_absolute() {
        if path.exists() {
            return Ok(path.to_path_buf());
        }
        return Err(program_not_found(program));
    }
    let extensions = if program_has_extension(program) {
        vec![OsString::new()]
    } else {
        path_extensions()
    };
    for dir in program_search_dirs() {
        for ext in &extensions {
            let mut file = OsString::from(program);
            file.push(ext);
            let candidate = dir.join(file);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    if path.exists() {
        return Ok(path.to_path_buf());
    }
    Err(program_not_found(program))
}

fn program_not_found(program: &OsStr) -> KernelError {
    KernelError::Apply(format!("{}: not found", program.to_string_lossy()))
}

fn program_has_extension(program: &OsStr) -> bool {
    Path::new(program).file_name().is_some_and(|name| {
        let wide: Vec<u16> = name.encode_wide().collect();
        match wide.iter().rposition(|unit| *unit == u16::from(b'.')) {
            Some(index) => index > 0,
            None => false,
        }
    })
}

/// Each directory is tried with every `PATHEXT` entry before the next
/// directory. An unset variable uses the four extensions Windows uses
/// when `PATHEXT` is missing. The directory order matches `SearchPathW`:
/// this executable, the current directory, `System32`, the Windows
/// directory, then `PATH`.
fn path_extensions() -> Vec<OsString> {
    let raw = std::env::var_os("PATHEXT").unwrap_or_else(|| OsString::from(".COM;.EXE;.BAT;.CMD"));
    let wide: Vec<u16> = raw.encode_wide().collect();
    let mut out = Vec::new();
    for piece in wide.split(|unit| *unit == u16::from(b';')) {
        if piece.is_empty() {
            continue;
        }
        let mut ext = OsString::new();
        if piece[0] != u16::from(b'.') {
            ext.push(".");
        }
        ext.push(OsString::from_wide(piece));
        out.push(ext);
    }
    out
}

fn program_search_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(dir) = std::env::current_exe()
        .ok()
        .as_ref()
        .and_then(|exe| exe.parent())
    {
        dirs.push(dir.to_path_buf());
    }
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd);
    }
    if let Some(root) = std::env::var_os("SystemRoot") {
        let root = PathBuf::from(root);
        dirs.push(root.join("System32"));
        dirs.push(root);
    }
    if let Some(path) = std::env::var_os("PATH") {
        dirs.extend(std::env::split_paths(&path));
    }
    dirs
}

fn append_quoted(out: &mut Vec<u16>, arg: &OsStr) {
    let wide: Vec<u16> = arg.encode_wide().collect();
    let needs_quotes = wide
        .iter()
        .any(|&c| c == 0x20 || c == 0x09 || c == 0x22 || c == 0);
    if !needs_quotes && !wide.is_empty() {
        out.extend_from_slice(&wide);
        return;
    }
    out.push(0x22);
    let mut slashes = 0usize;
    for &c in &wide {
        if c == 0x5c {
            slashes += 1;
            continue;
        }
        if c == 0x22 {
            out.extend(std::iter::repeat_n(0x5c, slashes * 2 + 1));
            out.push(0x22);
        } else {
            out.extend(std::iter::repeat_n(0x5c, slashes));
            out.push(c);
        }
        slashes = 0;
    }
    out.extend(std::iter::repeat_n(0x5c, slashes * 2));
    out.push(0x22);
}

#[cfg(test)]
mod batch_line_tests {
    use super::*;

    fn line_text(line: &[u16]) -> String {
        let end = line
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(line.len());
        String::from_utf16_lossy(&line[..end])
    }

    fn tail(line: &str) -> &str {
        line.split_once(" /d /e:ON /V:OFF /s /c ")
            .map(|(_, rest)| rest)
            .unwrap_or(line)
    }

    #[test]
    fn batch_line_quotes_the_two_failures_and_the_residuals() {
        let cmd_exe = Path::new(r"C:\Windows\System32\cmd.exe");
        let cases = [
            (
                Path::new("echoarg.cmd"),
                vec![OsStr::new("a&echo"), OsStr::new("INJECTED")],
                r#""echoarg.cmd "a&echo" INJECTED""#,
            ),
            (
                Path::new(r"C:\has space\echoarg.cmd"),
                vec![OsStr::new("hello world")],
                r#"""C:\has space\echoarg.cmd" "hello world"""#,
            ),
            (
                Path::new("echoarg.cmd"),
                vec![OsStr::new("")],
                r#""echoarg.cmd """"#,
            ),
            (
                Path::new("echoarg.cmd"),
                vec![OsStr::new("hello\"world")],
                r#""echoarg.cmd "hello""world"""#,
            ),
            (
                Path::new("echoarg.cmd"),
                vec![OsStr::new(r"hello\")],
                "\"echoarg.cmd hello\\\"",
            ),
            (
                Path::new("echoarg.cmd"),
                vec![OsStr::new("%NAME%")],
                r#""echoarg.cmd %%cd:~,%NAME%%cd:~,%""#,
            ),
            (
                Path::new("echoarg.cmd"),
                vec![OsStr::new("100%"), OsStr::new("NEXT")],
                r#""echoarg.cmd 100%%cd:~,% NEXT""#,
            ),
            (
                Path::new("echoarg.cmd"),
                vec![OsStr::new("a&echo%NAME%"), OsStr::new("NEXT")],
                r#""echoarg.cmd "a&echo%%cd:~,%NAME%%cd:~,%" NEXT""#,
            ),
        ];
        for (program, args, expect) in cases {
            let line = batch_command_line(cmd_exe, program, args).expect("line");
            let text = line_text(&line);
            assert!(text.contains(" /d /e:ON /V:OFF /s /c "), "{text}");
            assert_eq!(tail(&text), expect, "{text}");
        }
    }

    #[test]
    fn batch_line_turns_delayed_expansion_off() {
        let cmd_exe = Path::new(r"C:\Windows\System32\cmd.exe");
        let line = batch_command_line(cmd_exe, Path::new("echoarg.cmd"), [OsStr::new("!NAME!")])
            .expect("line");
        let text = line_text(&line);
        let switches = text.find("/V:OFF").expect(&text);
        let extensions = text.find("/e:ON").expect(&text);
        let bang = text.find("!NAME!").expect(&text);
        assert!(extensions < switches && switches < bang, "{text}");
        assert_eq!(tail(&text), r#""echoarg.cmd !NAME!""#, "{text}");
    }

    #[test]
    fn exe_line_does_not_use_cmd_s_switch() {
        let root = std::env::var_os("SystemRoot").expect("SystemRoot");
        let host = PathBuf::from(root).join(r"System32\hostname.exe");
        let mut command = Command::new(&host);
        command.args(["a&echo", "INJECTED"]);
        let (app, line, _) = command_line(&command).expect("exe line");
        let app_text = line_text(&app);
        assert!(
            app_text.to_ascii_lowercase().ends_with(r"hostname.exe"),
            "{app_text}"
        );
        let text = line_text(&line);
        assert!(!text.contains(" /s /c "), "{text}");
        assert!(text.contains("a&echo"), "{text}");
        assert!(!text.contains("\"a&echo\""), "{text}");
    }
}

#[cfg(test)]
mod ace_tests {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    const ACCESS_DENIED_ACE_TYPE: u8 = 0x01;
    const ACL_SIZE_INFORMATION: u32 = 2;

    #[repr(C)]
    #[allow(dead_code)]
    struct AceHeader {
        ace_type: u8,
        ace_flags: u8,
        ace_size: u16,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct AccessDeniedAce {
        header: AceHeader,
        mask: Dword,
        sid_start: Dword,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct AclSizeInformation {
        ace_count: Dword,
        acl_bytes_in_use: Dword,
        acl_bytes_free: Dword,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn GetAclInformation(
            p_acl: Handle,
            p_acl_information: *mut core::ffi::c_void,
            n_acl_information_length: Dword,
            dw_acl_information_class: u32,
        ) -> Bool;
        fn GetAce(p_acl: Handle, dw_ace_index: Dword, p_ace: *mut Handle) -> Bool;
        fn EqualSid(p_sid1: Handle, p_sid2: Handle) -> Bool;
    }

    fn dacl_has_deny_ace(path: &Path, sid: Handle) -> bool {
        let wide = wide_path(path);
        let mut owner = ptr::null_mut();
        let mut group = ptr::null_mut();
        let mut dacl = ptr::null_mut();
        let mut sacl = ptr::null_mut();
        let mut sd = ptr::null_mut();
        // SAFETY: `wide` is a NUL-terminated path; out pointers are written by the API.
        let got = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                &mut owner,
                &mut group,
                &mut dacl,
                &mut sacl,
                &mut sd,
            )
        };
        assert_eq!(got, 0, "GetNamedSecurityInfoW first dest failed ({got})");
        let _sd = LocalMem(sd);
        if dacl.is_null() {
            return false;
        }
        let mut info = AclSizeInformation {
            ace_count: 0,
            acl_bytes_in_use: 0,
            acl_bytes_free: 0,
        };
        // SAFETY: `dacl` is the DACL inside `_sd`; `info` matches AclSizeInformation.
        let queried = unsafe {
            GetAclInformation(
                dacl,
                (&raw mut info).cast(),
                std::mem::size_of::<AclSizeInformation>() as Dword,
                ACL_SIZE_INFORMATION,
            )
        };
        assert_ne!(queried, 0, "GetAclInformation first dest");
        for i in 0..info.ace_count {
            let mut ace = ptr::null_mut();
            // SAFETY: `dacl` is valid for AceCount entries; `ace` is written by GetAce.
            let found = unsafe { GetAce(dacl, i, &mut ace) };
            assert_ne!(found, 0, "GetAce {i}");
            // SAFETY: GetAce returned a pointer into `dacl`.
            let header = unsafe { &*ace.cast::<AceHeader>() };
            if header.ace_type != ACCESS_DENIED_ACE_TYPE {
                continue;
            }
            // SAFETY: ACCESS_DENIED_ACE layout; SidStart is the SID bytes.
            let ace_sid =
                unsafe { (&raw const (*ace.cast::<AccessDeniedAce>()).sid_start) as Handle };
            // SAFETY: both pointers are SIDs (ACE SidStart and RestrictedSid).
            if unsafe { EqualSid(ace_sid, sid) } != 0 {
                return true;
            }
        }
        false
    }

    #[test]
    fn verbatim_system32_is_a_system_path() {
        let root = std::env::var("SystemRoot").expect("SystemRoot");
        let verbatim = format!(r"\\?\{root}\System32");
        assert!(
            super::is_system_path(Path::new(&verbatim)),
            "{verbatim} should match SystemRoot"
        );
        assert!(
            super::is_system_root_grant(Path::new(&verbatim)),
            "{verbatim} is a system read root"
        );
        let nested = format!(r"\\?\{root}\System32\drivers");
        assert!(
            !super::is_system_root_grant(Path::new(&nested)),
            "a subdirectory still needs its own ACE"
        );
        assert!(!super::is_system_path(Path::new(
            r"C:\workpen-not-a-system-dir"
        )));
    }

    #[test]
    fn mxc_read_root_skips_token_stamp_walk() {
        let ws = tempfile::TempDir::new().expect("ws");
        let root = ws.path().join("mxc-root");
        std::fs::create_dir(&root).expect("root");
        std::fs::write(root.join("a.txt"), b"x").expect("file");
        super::reset_read_grant_dir_reads();
        super::super::process_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("workspace")
            .with_windows_backend(crate::WindowsBackend::Mxc)
            .with_read_root(&root)
            .expect("mxc read root");
        assert_eq!(
            super::read_grant_dir_reads(),
            0,
            "a process-container read root walked for a token stamp"
        );
        super::reset_read_grant_dir_reads();
        super::super::process_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("workspace")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root(&root)
            .expect("token read root");
        assert!(
            super::read_grant_dir_reads() > 0,
            "the token jail did not walk the read root"
        );
    }

    #[test]
    fn token_unwalked_read_root_does_not_stamp() {
        super::reset_read_grant_dir_reads();
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let lib = root.path().join("Lib");
        let encodings = lib.join("encodings");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&encodings).expect("encodings");
        let ws_env = workspace.join(".env");
        let env = encodings.join(".env");
        let readme = lib.join("README");
        let plain = lib.join("plain.txt");
        std::fs::write(&ws_env, b"SECRET=1\n").expect("ws env");
        std::fs::write(&env, b"SECRET=1\n").expect("env");
        std::fs::write(&plain, b"plain").expect("plain");
        std::fs::hard_link(&ws_env, &readme).expect("alias");
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root_unwalked(&lib)
            .expect("unwalked");
        assert_eq!(
            super::read_grant_dir_reads(),
            0,
            "token unwalked read root stamp-walked"
        );
        assert!(
            policy
                .dest_denies()
                .iter()
                .any(|deny| { deny.kind == crate::DestDenyKind::DenyGlob && deny.path == env }),
            "nested .env must be DenyGlob: {:?}",
            policy.dest_denies()
        );
        assert!(
            policy.dest_denies().iter().any(|deny| {
                deny.kind == crate::DestDenyKind::HardlinkSibling && deny.path == readme
            }),
            "README hardlink must be HardlinkSibling: {:?}",
            policy.dest_denies()
        );
        assert!(
            policy.dest_denies().iter().all(|deny| deny.path != plain),
            "plain.txt must not be denied: {:?}",
            policy.dest_denies()
        );
    }

    #[test]
    fn token_unwalked_package_grant_names_the_directory_and_does_not_list() {
        super::reset_read_grant_dir_reads();
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        std::fs::create_dir_all(&workspace).expect("ws");
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token);
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        let system_root = std::env::var_os("SystemRoot").expect("SystemRoot");
        let system32 = PathBuf::from(system_root).join("System32");
        super::grant_package_read(&policy, &system32, sid.0, &mut guards)
            .expect("System32 stays readable");
        assert!(guards.is_empty(), "System32 grant wrote an ACE");
        assert_eq!(super::read_grant_dir_reads(), 0, "System32 was listed");
        assert!(
            !super::read_stamp_cached(&system32),
            "System32 was inserted into the stamp cache"
        );
        drop(guards);
    }

    struct DropStamp<'a>(&'a Path);

    impl Drop for DropStamp<'_> {
        fn drop(&mut self) {
            super::drop_read_stamp_cache(self.0);
        }
    }

    fn opened_same(left: &Path, right: &Path) -> bool {
        let left = std::fs::canonicalize(left).unwrap_or_else(|_| left.to_path_buf());
        let right = std::fs::canonicalize(right).unwrap_or_else(|_| right.to_path_buf());
        super::normalize_win_path(&left) == super::normalize_win_path(&right)
    }

    fn masks_for(path: &Path, sid: Handle) -> Vec<u32> {
        let words = super::copy_sid_words(sid).expect("words");
        let bytes = super::sid_byte_vec(&words).expect("bytes");
        super::acl_masks_for_sid(&super::file_acl_bytes(path).expect("acl"), &bytes)
    }

    fn assert_unwalked_apply(err: KernelError, dir: &Path, reason: &str) {
        let text = match err {
            KernelError::Apply(text) => text,
            other => panic!("expected Apply, got {other}"),
        };
        assert!(text.contains(&dir.display().to_string()), "{text}");
        assert!(text.contains("per-file ACE"), "{text}");
        assert!(text.contains("child was not started"), "{text}");
        assert!(text.contains(reason), "{text}");
    }

    fn long_child_dir(root: &Path) -> PathBuf {
        use std::os::windows::ffi::OsStrExt;
        let mut dir = root.to_path_buf();
        let segment = "d".repeat(40);
        while dir.as_os_str().encode_wide().count() <= 259 {
            dir.push(&segment);
            std::fs::create_dir(&dir).expect("nested");
        }
        dir
    }

    #[repr(C)]
    struct FileBasicInfo {
        creation: i64,
        access: i64,
        write: i64,
        change: i64,
        attributes: u32,
    }

    fn open_attributes(path: &Path, access: u32) -> super::CloseOnDrop {
        let wide = crate::deny::directory_open_name(path).wide;
        let handle = unsafe {
            super::CreateFileW(
                wide.as_ptr(),
                access,
                super::FILE_SHARE_ALL,
                std::ptr::null_mut(),
                super::OPEN_EXISTING,
                super::FILE_FLAG_BACKUP_SEMANTICS,
                std::ptr::null_mut(),
            )
        };
        assert!(
            !handle.is_null() && handle != super::INVALID_HANDLE_VALUE,
            "open {path:?} failed {}",
            std::io::Error::last_os_error()
        );
        super::CloseOnDrop(handle)
    }

    fn read_basic(path: &Path) -> FileBasicInfo {
        let file = open_attributes(path, 0x80);
        let mut info = FileBasicInfo {
            creation: 0,
            access: 0,
            write: 0,
            change: 0,
            attributes: 0,
        };
        let ok = unsafe {
            super::GetFileInformationByHandleEx(
                file.raw(),
                0,
                (&raw mut info).cast(),
                std::mem::size_of::<FileBasicInfo>() as u32,
            )
        };
        assert_ne!(ok, 0, "read basic {}", std::io::Error::last_os_error());
        info
    }

    fn write_basic(path: &Path, info: &FileBasicInfo) {
        unsafe extern "system" {
            fn SetFileInformationByHandle(
                file: Handle,
                class: i32,
                data: *const u8,
                size: u32,
            ) -> i32;
        }
        let file = open_attributes(path, 0x80 | 0x100);
        let ok = unsafe {
            SetFileInformationByHandle(
                file.raw(),
                0,
                (info as *const FileBasicInfo).cast(),
                std::mem::size_of::<FileBasicInfo>() as u32,
            )
        };
        assert_ne!(ok, 0, "write basic {}", std::io::Error::last_os_error());
    }

    #[test]
    fn token_unwalked_read_is_reused_while_the_directory_is_unchanged() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let lib = root.path().join("Lib");
        let encodings = lib.join("encodings");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&encodings).expect("encodings");
        let ws_env = workspace.join(".env");
        let env = encodings.join(".env");
        let readme = lib.join("README");
        let plain = lib.join("plain.txt");
        std::fs::write(&ws_env, b"SECRET=1\n").expect("ws env");
        std::fs::write(&env, b"SECRET=1\n").expect("env");
        std::fs::write(&plain, b"plain").expect("plain");
        std::fs::hard_link(&ws_env, &readme).expect("alias");
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root_unwalked(&lib)
            .expect("unwalked");
        assert!(policy.dest_denies().iter().any(|deny| {
            deny.kind == crate::DestDenyKind::DenyGlob && opened_same(&deny.path, &env)
        }));
        assert!(policy.dest_denies().iter().any(|deny| {
            deny.kind == crate::DestDenyKind::HardlinkSibling && opened_same(&deny.path, &readme)
        }));
        super::pin_read_stamp_cache(&lib);
        let _drop = DropStamp(&lib);
        super::reset_read_grant_dir_reads();
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        super::grant_package_read(&policy, &lib, sid.0, &mut guards).expect("cold");
        assert!(guards.is_empty(), "a cached stamp returned revoke guards");
        assert!(
            masks_for(&plain, sid.0).contains(&super::FILE_READ_EXECUTE),
            "plain.txt missing FILE_READ_EXECUTE"
        );
        let listed = super::read_grant_dir_reads();
        assert!(listed > 0, "the cold stamp did not list");
        super::grant_package_read(&policy, &lib, sid.0, &mut guards).expect("hit");
        assert_eq!(super::read_grant_dir_reads(), listed, "hit listed again");
        assert!(masks_for(&plain, sid.0).contains(&super::FILE_READ_EXECUTE));
        let isolated = RestrictedSid::isolated(0x706).expect("isolated");
        super::grant_package_read(&policy, &lib, isolated.0, &mut guards).expect("other sid");
        assert!(
            super::read_grant_dir_reads() > listed,
            "a different SID did not list"
        );
        assert!(
            masks_for(&plain, isolated.0).contains(&super::FILE_READ_EXECUTE),
            "the new SID has no FILE_READ_EXECUTE"
        );
        assert!(
            !masks_for(&plain, sid.0).contains(&super::FILE_READ_EXECUTE),
            "the first SID kept FILE_READ_EXECUTE"
        );
        let listed = super::read_grant_dir_reads();
        let saved = read_basic(&lib);
        std::fs::write(encodings.join("nested-new.txt"), b"n").expect("nested");
        write_basic(&lib, &saved);
        super::grant_package_read(&policy, &lib, isolated.0, &mut guards).expect("restamp");
        assert!(
            super::read_grant_dir_reads() > listed,
            "a nested directory change did not list"
        );
        drop(guards);
    }

    #[test]
    fn token_unwalked_stamp_does_not_allow_a_file_planted_with_times_restored() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let lib = root.path().join("Lib");
        let encodings = lib.join("encodings");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&encodings).expect("encodings");
        let plain = lib.join("plain.txt");
        std::fs::write(&plain, b"plain").expect("plain");
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root_unwalked(&lib)
            .expect("unwalked");
        super::pin_read_stamp_cache(&lib);
        let _drop = DropStamp(&lib);
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        super::grant_package_read(&policy, &lib, sid.0, &mut guards).expect("cold");
        let lib_times = read_basic(&lib);
        let encodings_times = read_basic(&encodings);
        let planted = encodings.join("planted.txt");
        std::fs::write(&planted, b"planted").expect("planted");
        write_basic(&lib, &lib_times);
        write_basic(&encodings, &encodings_times);
        let listed = super::read_grant_dir_reads();
        super::grant_package_read(&policy, &lib, sid.0, &mut guards).expect("hit");
        assert_eq!(
            super::read_grant_dir_reads(),
            listed,
            "restored times still listed"
        );
        assert!(
            !masks_for(&planted, sid.0).contains(&super::FILE_READ_EXECUTE),
            "planted.txt inherited or received FILE_READ_EXECUTE"
        );
        assert!(masks_for(&plain, sid.0).contains(&super::FILE_READ_EXECUTE));
        drop(guards);
    }

    #[test]
    fn token_unwalked_stamp_drop_strips_existing_files() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let lib = root.path().join("Lib");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir(&lib).expect("lib");
        let plain = lib.join("plain.txt");
        std::fs::write(&plain, b"plain").expect("plain");
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root_unwalked(&lib)
            .expect("unwalked");
        super::pin_read_stamp_cache(&lib);
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        super::grant_package_read(&policy, &lib, sid.0, &mut guards).expect("cold");
        assert!(masks_for(&plain, sid.0).contains(&super::FILE_READ_EXECUTE));
        super::drop_read_stamp_cache(&lib);
        assert!(
            !masks_for(&plain, sid.0).contains(&super::FILE_READ_EXECUTE),
            "drop left FILE_READ_EXECUTE on an existing file"
        );
        assert!(plain.exists(), "drop removed the file");
        assert!(!super::read_stamp_cached(&lib));
        drop(guards);
    }

    #[test]
    fn token_unwalked_parent_drop_keeps_a_nested_unwalked_root() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let python = root.path().join("Python311");
        let lib = python.join("Lib");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&lib).expect("lib");
        let plain = lib.join("plain.txt");
        let beside = python.join("beside.txt");
        let extra = python.join("LibExtra");
        let extra_file = extra.join("note.txt");
        std::fs::create_dir_all(&extra).expect("extra");
        std::fs::write(&plain, b"plain").expect("plain");
        std::fs::write(&beside, b"beside").expect("beside");
        std::fs::write(&extra_file, b"extra").expect("extra file");
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root_unwalked(&python)
            .expect("python")
            .with_read_root_unwalked(&lib)
            .expect("lib");
        super::pin_read_stamp_cache(&python);
        super::pin_read_stamp_cache(&lib);
        let _drop_python = DropStamp(&python);
        let _drop_lib = DropStamp(&lib);
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        super::grant_package_read(&policy, &python, sid.0, &mut guards).expect("python stamp");
        super::grant_package_read(&policy, &lib, sid.0, &mut guards).expect("lib stamp");
        assert!(
            super::read_stamp_cached(&python),
            "Python311 was not cached"
        );
        assert!(super::read_stamp_cached(&lib), "Lib was not cached");
        assert!(masks_for(&plain, sid.0).contains(&super::FILE_READ_EXECUTE));
        assert!(masks_for(&beside, sid.0).contains(&super::FILE_READ_EXECUTE));
        assert!(
            masks_for(&extra_file, sid.0).contains(&super::FILE_READ_EXECUTE),
            "nested note.txt in LibExtra was not granted"
        );
        super::drop_read_stamp_cache(&python);
        assert!(
            masks_for(&plain, sid.0).contains(&super::FILE_READ_EXECUTE),
            "parent drop stripped Lib\\plain.txt"
        );
        assert!(
            !masks_for(&beside, sid.0).contains(&super::FILE_READ_EXECUTE),
            "parent drop left FILE_READ_EXECUTE on beside.txt"
        );
        assert!(
            !masks_for(&extra_file, sid.0).contains(&super::FILE_READ_EXECUTE),
            "parent drop left FILE_READ_EXECUTE on LibExtra"
        );
        super::reset_read_grant_dir_reads();
        super::grant_package_read(&policy, &lib, sid.0, &mut guards).expect("lib hit");
        assert_eq!(
            super::read_grant_dir_reads(),
            0,
            "Lib was listed after the parent drop"
        );
        assert!(super::read_stamp_cached(&lib));
        drop(guards);
    }

    #[test]
    fn token_unwalked_child_of_workspace_is_not_stamped() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let sub = workspace.join("sub");
        let lib = root.path().join("Lib");
        std::fs::create_dir_all(&sub).expect("sub");
        std::fs::create_dir_all(&lib).expect("lib");
        let plain = sub.join("plain.txt");
        std::fs::write(&plain, b"plain").expect("sub plain");
        std::fs::write(lib.join("plain.txt"), b"plain").expect("lib plain");
        let secret = sub.join(".env");
        std::fs::write(&secret, b"SECRET=1\n").expect("env");
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root_unwalked(&sub)
            .expect("sub")
            .with_read_root_unwalked(&lib)
            .expect("lib");
        assert!(
            policy.dest_denies().iter().any(|deny| {
                super::normalize_win_path(&deny.path) == super::normalize_win_path(&secret)
            }),
            "interior .env was not denied: {:?}",
            policy.dest_denies()
        );
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        super::grant_package_root(&policy, &workspace, sid.0, &mut guards).expect("workspace root");
        let before = super::file_dacl_bytes(&plain).expect("dacl");
        super::reset_read_grant_dir_reads();
        super::grant_package_read(&policy, &sub, sid.0, &mut guards)
            .expect("interior unwalked read must not stamp");
        assert_eq!(super::read_grant_dir_reads(), 0);
        assert!(!super::read_stamp_cached(&sub));
        let after = super::file_dacl_bytes(&plain).expect("dacl");
        assert_eq!(before, after, "interior file gained FILE_READ_EXECUTE");
        assert!(
            policy.dest_denies().iter().any(|deny| {
                super::normalize_win_path(&deny.path) == super::normalize_win_path(&secret)
            }),
            "dest deny was dropped after the stamp skip: {:?}",
            policy.dest_denies()
        );
        super::pin_read_stamp_cache(&lib);
        let _drop = DropStamp(&lib);
        super::reset_read_grant_dir_reads();
        super::grant_package_read(&policy, &lib, sid.0, &mut guards).expect("sibling Lib");
        assert!(super::read_stamp_cached(&lib));
        assert!(
            super::read_grant_dir_reads() > 0,
            "sibling Lib was not stamped"
        );
        drop(guards);
    }

    struct RestoreHome(Option<std::ffi::OsString>);

    impl Drop for RestoreHome {
        fn drop(&mut self) {
            match self.0.take() {
                Some(value) => unsafe { std::env::set_var("HOME", value) },
                None => unsafe { std::env::remove_var("HOME") },
            }
        }
    }

    #[test]
    fn token_unwalked_profile_is_not_stamped() {
        let root = tempfile::tempdir().expect("temp");
        let other_home = tempfile::tempdir().expect("home");
        let workspace = root.path().join("ws");
        let lib = root.path().join("Lib");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir(&lib).expect("lib");
        std::fs::write(lib.join("plain.txt"), b"plain").expect("plain");
        let previous_home = std::env::var_os("HOME");
        unsafe { std::env::set_var("HOME", other_home.path()) };
        let _home = RestoreHome(previous_home);
        let profile = PathBuf::from(std::env::var_os("USERPROFILE").expect("USERPROFILE"));
        assert!(
            !crate::guard::is_user_home_dir(&profile),
            "HOME still makes USERPROFILE look like the home directory"
        );
        let mut policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token);
        super::super::push_unwalked_read_for_test(&mut policy, &profile);
        super::super::push_unwalked_read_for_test(&mut policy, other_home.path());
        super::reset_read_grant_dir_reads();
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        let err =
            super::grant_package_read(&policy, &profile, sid.0, &mut guards).expect_err("profile");
        assert_unwalked_apply(err, &profile, "user profile");
        assert_eq!(super::read_grant_dir_reads(), 0);
        assert!(!super::read_stamp_cached(&profile));
        let err = super::grant_package_read(&policy, other_home.path(), sid.0, &mut guards)
            .expect_err("other home");
        assert_unwalked_apply(err, other_home.path(), "user profile");
        assert!(!super::read_stamp_cached(other_home.path()));
        assert_eq!(super::read_grant_dir_reads(), 0);
        let dotdot = profile
            .join("..")
            .join(profile.file_name().expect("profile name"));
        super::super::push_unwalked_read_for_test(&mut policy, &dotdot);
        super::reset_read_grant_dir_reads();
        let err = super::grant_package_read(&policy, &dotdot, sid.0, &mut guards)
            .expect_err("profile dotdot");
        assert_unwalked_apply(err, &dotdot, "user profile");
        assert_eq!(super::read_grant_dir_reads(), 0);
        assert!(!super::read_stamp_cached(&dotdot));
        if let Some(short) = super::short_path(&profile)
            && super::normalize_win_path(&short) != super::normalize_win_path(&profile)
        {
            super::super::push_unwalked_read_for_test(&mut policy, &short);
            let err = super::grant_package_read(&policy, &short, sid.0, &mut guards)
                .expect_err("short profile");
            assert_unwalked_apply(err, &short, "user profile");
            assert!(!super::read_stamp_cached(&short));
            assert_eq!(super::read_grant_dir_reads(), 0);
        }
        super::pin_read_stamp_cache(&lib);
        let _drop = DropStamp(&lib);
        policy = policy.with_read_root_unwalked(&lib).expect("lib");
        super::grant_package_read(&policy, &lib, sid.0, &mut guards).expect("lib");
        assert!(super::read_stamp_cached(&lib));
        assert!(super::read_grant_dir_reads() > 0);
        drop(guards);
    }

    #[test]
    fn token_unwalked_stamps_a_file_past_max_path() {
        use std::os::windows::ffi::OsStrExt;
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        std::fs::create_dir_all(&workspace).expect("ws");
        let dir = long_child_dir(root.path());
        let file = dir.join("plain.txt");
        std::fs::write(&file, b"plain").expect("plain");
        assert!(dir.as_os_str().encode_wide().count() > 259);
        let opened = crate::deny::directory_open_name(&file);
        assert!(opened.capable);
        assert!(
            opened.wide.len() >= 4
                && opened.wide[0] == u16::from(b'\\')
                && opened.wide[1] == u16::from(b'\\')
                && opened.wide[2] == u16::from(b'?')
                && opened.wide[3] == u16::from(b'\\'),
            "ACE open name was not verbatim"
        );
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root_unwalked(&dir)
            .expect("unwalked");
        super::pin_read_stamp_cache(&dir);
        let _drop = DropStamp(&dir);
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        super::grant_package_read(&policy, &dir, sid.0, &mut guards).expect("long stamp");
        assert!(
            masks_for(&file, sid.0).contains(&super::FILE_READ_EXECUTE),
            "long file was not stamped"
        );
        drop(guards);
    }

    #[test]
    fn token_unwalked_secret_gets_a_package_deny() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let lib = root.path().join("Lib");
        let encodings = lib.join("encodings");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&encodings).expect("encodings");
        let env = encodings.join(".env");
        std::fs::write(&env, b"SECRET=1\n").expect("env");
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root_unwalked(&lib)
            .expect("unwalked");
        super::pin_read_stamp_cache(&lib);
        let _drop = DropStamp(&lib);
        let program = std::env::current_exe().expect("exe");
        let prepared = super::prepare_reexec(&policy, &program, None).expect("reexec");
        assert!(
            !prepared.package.is_null(),
            "prepare_reexec has no package SID"
        );
        let words = super::copy_sid_words(prepared.package).expect("words");
        let package = super::sid_byte_vec(&words).expect("package");
        let world = WorldSid::new().expect("world");
        let world_words = super::copy_sid_words(world.0).expect("world words");
        let world_bytes = super::sid_byte_vec(&world_words).expect("world bytes");
        assert_ne!(package, world_bytes, "package SID is the world SID");
        let acl = super::file_acl_bytes(&env).expect("acl");
        assert!(
            super::deny_aces_for_sid(&acl, &package) > 0,
            "encodings\\.env has no package deny"
        );
        assert!(
            !super::acl_masks_for_sid(&acl, &package).contains(&super::FILE_READ_EXECUTE),
            "encodings\\.env received FILE_READ_EXECUTE"
        );
        assert!(super::read_stamp_cached(&lib), "Lib was not cached");
        super::drop_read_stamp_cache(&lib);
        let acl = super::file_acl_bytes(&env).expect("acl after drop");
        assert!(
            super::deny_aces_for_sid(&acl, &package) > 0,
            "stamp drop removed the package deny"
        );
        assert!(
            !super::acl_masks_for_sid(&acl, &package).contains(&super::FILE_READ_EXECUTE),
            "stamp drop left FILE_READ_EXECUTE"
        );
        drop(prepared);
    }

    #[test]
    fn token_unwalked_drop_strips_a_long_child_of_a_short_root() {
        use std::os::windows::ffi::OsStrExt;
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let lib = root.path().join("Lib");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&lib).expect("lib");
        let near = lib.join("near.txt");
        std::fs::write(&near, b"near").expect("near");
        let far_dir = long_child_dir(&lib);
        let far = far_dir.join("plain.txt");
        std::fs::write(&far, b"far").expect("far");
        assert!(
            lib.as_os_str().encode_wide().count() <= 259,
            "root is past MAX_PATH"
        );
        assert!(
            far.as_os_str().encode_wide().count() > 259,
            "child is not past MAX_PATH"
        );
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root_unwalked(&lib)
            .expect("unwalked");
        super::pin_read_stamp_cache(&lib);
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        super::grant_package_read(&policy, &lib, sid.0, &mut guards).expect("stamp");
        assert!(masks_for(&near, sid.0).contains(&super::FILE_READ_EXECUTE));
        assert!(masks_for(&far, sid.0).contains(&super::FILE_READ_EXECUTE));
        super::drop_read_stamp_cache(&lib);
        assert!(
            !masks_for(&near, sid.0).contains(&super::FILE_READ_EXECUTE),
            "drop left FILE_READ_EXECUTE on the short file"
        );
        assert!(
            !masks_for(&far, sid.0).contains(&super::FILE_READ_EXECUTE),
            "drop left FILE_READ_EXECUTE on the long file"
        );
        assert!(!super::read_stamp_cached(&lib));
        drop(guards);
    }

    #[test]
    fn token_unwalked_long_secret_gets_a_package_deny() {
        use std::os::windows::ffi::OsStrExt;
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let lib = root.path().join("Lib");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&lib).expect("lib");
        let far = long_child_dir(&lib);
        let env = far.join(".env");
        std::fs::write(&env, b"SECRET=1\n").expect("env");
        assert!(lib.as_os_str().encode_wide().count() <= 259);
        assert!(env.as_os_str().encode_wide().count() > 259);
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root_unwalked(&lib)
            .expect("unwalked");
        assert!(policy.dest_denies().iter().any(|deny| {
            deny.kind == crate::DestDenyKind::DenyGlob && opened_same(&deny.path, &env)
        }));
        super::pin_read_stamp_cache(&lib);
        let _drop = DropStamp(&lib);
        let program = std::env::current_exe().expect("exe");
        let prepared = super::prepare_reexec(&policy, &program, None).expect("reexec");
        let words = super::copy_sid_words(prepared.package).expect("words");
        let package = super::sid_byte_vec(&words).expect("package");
        let acl = super::file_acl_bytes(&env).expect("acl");
        assert!(
            super::deny_aces_for_sid(&acl, &package) > 0,
            "long .env has no package deny"
        );
        assert!(
            !super::acl_masks_for_sid(&acl, &package).contains(&super::FILE_READ_EXECUTE),
            "long .env received FILE_READ_EXECUTE"
        );
        drop(prepared);
    }

    #[test]
    fn token_unwalked_secret_planted_before_prepare_is_denied() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let lib = root.path().join("Lib");
        let encodings = lib.join("encodings");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&encodings).expect("encodings");
        let plain = lib.join("plain.txt");
        std::fs::write(&plain, b"plain").expect("plain");
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root_unwalked(&lib)
            .expect("unwalked");
        assert!(
            policy
                .dest_denies()
                .iter()
                .all(|deny| deny.path.file_name().is_none_or(|name| name != ".env")),
            "policy already named a .env"
        );
        let env = encodings.join(".env");
        std::fs::write(&env, b"SECRET=1\n").expect("planted");
        let notes = lib.join("notes.txt");
        std::fs::hard_link(&env, &notes).expect("notes");
        super::pin_read_stamp_cache(&lib);
        let _drop = DropStamp(&lib);
        let program = std::env::current_exe().expect("exe");
        let prepared = super::prepare_reexec(&policy, &program, None).expect("reexec");
        assert_planted_secret(&prepared, &env, &notes, &plain);
        assert!(super::read_stamp_cached(&lib));
        drop(prepared);
        super::drop_read_stamp_cache(&lib);
        super::pin_read_stamp_cache(&lib);
        let prepared = super::prepare_network_blocked(&policy).expect("network blocked");
        assert_planted_secret(&prepared, &env, &notes, &plain);
        drop(prepared);
    }

    fn assert_planted_secret(prepared: &super::Prepared, env: &Path, notes: &Path, plain: &Path) {
        let words = super::copy_sid_words(prepared.package).expect("words");
        let package = super::sid_byte_vec(&words).expect("package");
        for path in [env, notes] {
            let acl = super::file_acl_bytes(path).expect("acl");
            assert!(
                !super::acl_masks_for_sid(&acl, &package).contains(&super::FILE_READ_EXECUTE),
                "{} received FILE_READ_EXECUTE",
                path.display()
            );
            assert!(
                super::deny_aces_for_sid(&acl, &package) > 0,
                "{} has no package deny",
                path.display()
            );
        }
        assert!(masks_for(plain, prepared.package).contains(&super::FILE_READ_EXECUTE));
    }

    struct ClearStampWin32_5;

    impl Drop for ClearStampWin32_5 {
        fn drop(&mut self) {
            super::set_stamp_win32_5_name(None);
        }
    }

    #[test]
    fn token_unwalked_write_dac_denied_file_is_not_cached() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let lib = root.path().join("Lib");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir(&lib).expect("lib");
        let plain = lib.join("plain.txt");
        let locked = lib.join("locked.txt");
        std::fs::write(&plain, b"plain").expect("plain");
        std::fs::write(&locked, b"locked").expect("locked");
        // The file owner can still open with WRITE_DAC on a GitHub runner, so
        // a DACL deny does not produce win32 5 there. Force the error the
        // open returns when that right is actually blocked.
        super::set_stamp_win32_5_name(Some("locked.txt"));
        let _clear = ClearStampWin32_5;
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root_unwalked(&lib)
            .expect("unwalked");
        super::pin_read_stamp_cache(&lib);
        let _drop = DropStamp(&lib);
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        let err = super::grant_package_read(&policy, &lib, sid.0, &mut guards)
            .expect_err("WRITE_DAC denied");
        let text = match err {
            super::KernelError::Apply(text) => text,
            other => panic!("expected Apply, got {other}"),
        };
        assert!(text.contains("cannot stamp every existing file"), "{text}");
        assert!(!super::read_stamp_cached(&lib));
        assert!(
            !masks_for(&plain, sid.0).contains(&super::FILE_READ_EXECUTE),
            "a failed stamp left FILE_READ_EXECUTE"
        );
        assert!(
            !masks_for(&lib, sid.0).contains(&super::FILE_READ_EXECUTE),
            "Lib kept FILE_READ_EXECUTE"
        );
        drop(guards);
    }

    #[test]
    fn token_unwalked_parent_restamp_keeps_a_later_nested_root() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let python = root.path().join("Python311");
        let lib = python.join("Lib");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&lib).expect("lib");
        let plain = lib.join("plain.txt");
        std::fs::write(&plain, b"plain").expect("plain");
        let mut policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root_unwalked(&python)
            .expect("python");
        super::pin_read_stamp_cache(&python);
        super::pin_read_stamp_cache(&lib);
        let _drop_python = DropStamp(&python);
        let _drop_lib = DropStamp(&lib);
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        super::grant_package_read(&policy, &python, sid.0, &mut guards).expect("parent first");
        policy = policy.with_read_root_unwalked(&lib).expect("mark lib");
        super::grant_package_read(&policy, &lib, sid.0, &mut guards).expect("child stamp");
        assert!(super::read_stamp_cached(&python));
        assert!(super::read_stamp_cached(&lib));
        assert!(masks_for(&plain, sid.0).contains(&super::FILE_READ_EXECUTE));
        std::fs::write(python.join("later.txt"), b"later").expect("later");
        super::grant_package_read(&policy, &python, sid.0, &mut guards).expect("parent restamp");
        assert!(
            masks_for(&plain, sid.0).contains(&super::FILE_READ_EXECUTE),
            "parent restamp stripped the later nested root"
        );
        super::reset_read_grant_dir_reads();
        super::grant_package_read(&policy, &lib, sid.0, &mut guards).expect("child hit");
        assert_eq!(
            super::read_grant_dir_reads(),
            0,
            "the later nested root was listed"
        );
        assert!(super::read_stamp_cached(&lib));
        drop(guards);
    }

    #[test]
    fn token_unwalked_incapable_child_is_not_cached() {
        use std::os::windows::ffi::OsStrExt;
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let anchor = root.path().join("anchor");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir(&anchor).expect("anchor");
        let walk = anchor.join("..").join("anchor");
        let plain = anchor.join("plain.txt");
        std::fs::write(&plain, b"plain").expect("plain");
        let segment = "n".repeat(40);
        let first_nested = anchor.join(&segment);
        let mut rel = PathBuf::new();
        let child_rel = loop {
            let next = if rel.as_os_str().is_empty() {
                PathBuf::from(&segment)
            } else {
                rel.join(&segment)
            };
            if walk.join(&next).as_os_str().encode_wide().count() > 259 {
                break next;
            }
            std::fs::create_dir(anchor.join(&next)).expect("nest");
            rel = next;
        };
        let real_child = anchor.join(&child_rel);
        if std::fs::create_dir(&real_child).is_err() {
            unsafe extern "system" {
                fn CreateDirectoryW(name: *const u16, security: *mut core::ffi::c_void) -> i32;
            }
            let wide = crate::deny::directory_open_name(&real_child).wide;
            let ok = unsafe { CreateDirectoryW(wide.as_ptr(), std::ptr::null_mut()) };
            assert_ne!(ok, 0, "{}", std::io::Error::last_os_error());
        }
        let child = walk.join(&child_rel);
        assert!(!crate::deny::directory_open_name(&child).capable);
        let mut policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token);
        super::super::push_unwalked_read_for_test(&mut policy, &walk);
        super::pin_read_stamp_cache(&walk);
        let _drop = DropStamp(&walk);
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        let err = super::grant_package_read(&policy, &walk, sid.0, &mut guards)
            .expect_err("incapable child");
        let text = match err {
            super::KernelError::Apply(text) => text,
            other => panic!("expected Apply, got {other}"),
        };
        assert!(text.contains("cannot stamp every existing file"), "{text}");
        assert!(!super::read_stamp_cached(&walk));
        assert!(
            !masks_for(&plain, sid.0).contains(&super::FILE_READ_EXECUTE),
            "sibling kept FILE_READ_EXECUTE"
        );
        assert!(
            !masks_for(&first_nested, sid.0).contains(&super::FILE_READ_EXECUTE),
            "nested directory kept FILE_READ_EXECUTE"
        );
        drop(guards);
    }

    fn create_verbatim_dir(path: &Path) {
        unsafe extern "system" {
            fn CreateDirectoryW(name: *const u16, security: *mut core::ffi::c_void) -> i32;
        }
        let wide = crate::deny::directory_open_name(path).wide;
        let ok = unsafe { CreateDirectoryW(wide.as_ptr(), std::ptr::null_mut()) };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            assert_eq!(err.raw_os_error(), Some(183), "{err} {path:?}");
        }
    }

    fn write_verbatim(path: &Path, bytes: &[u8]) {
        const GENERIC_WRITE: u32 = 0x4000_0000;
        const CREATE_ALWAYS: u32 = 2;
        let wide = crate::deny::directory_open_name(path).wide;
        let handle = unsafe {
            super::CreateFileW(
                wide.as_ptr(),
                GENERIC_WRITE,
                0,
                std::ptr::null_mut(),
                CREATE_ALWAYS,
                super::FILE_FLAG_BACKUP_SEMANTICS,
                std::ptr::null_mut(),
            )
        };
        assert!(
            !handle.is_null() && handle != super::INVALID_HANDLE_VALUE,
            "create {path:?} {}",
            std::io::Error::last_os_error()
        );
        let mut wrote = 0u32;
        unsafe extern "system" {
            fn WriteFile(
                file: super::Handle,
                buffer: *const u8,
                len: u32,
                wrote: *mut u32,
                overlapped: *mut core::ffi::c_void,
            ) -> i32;
        }
        let ok = unsafe {
            WriteFile(
                handle,
                bytes.as_ptr(),
                bytes.len() as u32,
                &mut wrote,
                std::ptr::null_mut(),
            )
        };
        let err = std::io::Error::last_os_error();
        unsafe { super::CloseHandle(handle) };
        assert_ne!(ok, 0, "{err}");
        assert_eq!(wrote as usize, bytes.len());
    }

    fn hardlink_verbatim(existing: &Path, link: &Path) {
        unsafe extern "system" {
            fn CreateHardLinkW(
                link: *const u16,
                existing: *const u16,
                security: *mut core::ffi::c_void,
            ) -> i32;
        }
        let from = crate::deny::directory_open_name(existing).wide;
        let to = crate::deny::directory_open_name(link).wide;
        let ok = unsafe { CreateHardLinkW(to.as_ptr(), from.as_ptr(), std::ptr::null_mut()) };
        assert_ne!(ok, 0, "{}", std::io::Error::last_os_error());
    }

    struct RestoreCwd(std::path::PathBuf);

    impl Drop for RestoreCwd {
        fn drop(&mut self) {
            let _ = std::env::set_current_dir(&self.0);
        }
    }

    #[test]
    fn write_deny_refuses_relative_trailing_dot_or_space() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::write(workspace.join("keep.txt"), b"keep").expect("keep");
        let dotted = workspace.join("keep.txt.");
        write_verbatim(&dotted, b"dotted");
        let spaced = workspace.join("note.txt ");
        write_verbatim(&spaced, b"space");
        let previous = std::env::current_dir().expect("cwd");
        // Relative names canonicalize against the process cwd.
        std::env::set_current_dir(&workspace).expect("chdir");
        let _cwd = RestoreCwd(previous);
        let jail =
            || super::super::process_jail(&workspace, std::iter::empty::<&Path>()).expect("jail");
        match jail().with_write_deny(Path::new("keep.txt.")) {
            Ok(policy) => {
                assert!(
                    policy.write_denies().is_empty(),
                    "stripped path was stored for keep.txt.: {:?}",
                    policy.write_denies()
                );
                panic!("relative trailing dot was stored");
            }
            Err(err) => {
                let text = err.to_string();
                assert!(text.contains("keep.txt."), "{text}");
                assert!(text.contains("not capable"), "{text}");
            }
        }
        match jail().with_write_deny(Path::new("keep.txt ")) {
            Ok(policy) => {
                assert!(
                    policy.write_denies().is_empty(),
                    "stripped path was stored for keep.txt : {:?}",
                    policy.write_denies()
                );
                panic!("relative trailing space was stored");
            }
            Err(err) => {
                let text = err.to_string();
                assert!(text.contains("keep.txt "), "{text}");
                assert!(text.contains("not capable"), "{text}");
            }
        }
        let stored = jail()
            .with_write_deny(Path::new("keep.txt"))
            .expect("keep.txt");
        assert_eq!(stored.write_denies().len(), 1, "keep.txt was not stored");
        assert_eq!(
            stored.write_denies()[0].file_name(),
            Some(OsStr::new("keep.txt")),
            "keep.txt was not stored: {}",
            stored.write_denies()[0].display()
        );
        let absolute = jail()
            .with_write_deny(&dotted)
            .expect("absolute trailing dot inside the grant");
        assert_eq!(absolute.write_denies().len(), 1);
        assert_eq!(
            absolute.write_denies()[0].file_name(),
            Some(OsStr::new("keep.txt.")),
            "stored the stripped dot name: {}",
            absolute.write_denies()[0].display()
        );
        let absolute_space = jail()
            .with_write_deny(&spaced)
            .expect("absolute trailing space inside the grant");
        assert_eq!(
            absolute_space.write_denies()[0].file_name(),
            Some(OsStr::new("note.txt ")),
            "stored the stripped space name: {}",
            absolute_space.write_denies()[0].display()
        );
        let outside_root = tempfile::tempdir().expect("outside");
        let outside_file = outside_root.path().join("keep.txt.");
        write_verbatim(&outside_file, b"out");
        match jail().with_write_deny(&outside_file) {
            Err(err) => {
                let text = err.to_string();
                assert!(text.contains("inside a read-write grant"), "{text}");
                assert!(!text.contains("not capable"), "{text}");
            }
            Ok(policy) => {
                let outside_key = super::normalize_win_path(&outside_file);
                assert!(
                    policy
                        .write_denies()
                        .iter()
                        .all(|got| super::normalize_win_path(got) != outside_key),
                    "outside trailing dot was stored: {:?}",
                    policy.write_denies()
                );
                panic!("outside trailing dot was inside the grant");
            }
        }
        for name in [".", ".."] {
            let err = jail().with_write_deny(Path::new(name)).expect_err(name);
            let text = err.to_string();
            assert!(
                !text.contains("not capable"),
                "{name} was rejected as incapable: {text}"
            );
            assert!(
                text.contains("inside a read-write grant"),
                "{name} did not reach the read-write grant check: {text}"
            );
        }
    }

    fn verbatim_get_file_attributes(path: &Path) -> u32 {
        let wide = crate::deny::directory_open_name(path).wide;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetFileAttributesW(name: *const u16) -> u32;
        }
        unsafe { GetFileAttributesW(wide.as_ptr()) }
    }

    fn verbatim_attribute_mask(path: &Path) -> u32 {
        const INVALID: u32 = 0xFFFF_FFFF;
        let attributes = verbatim_get_file_attributes(path);
        assert_ne!(attributes, INVALID, "{}", std::io::Error::last_os_error());
        attributes
    }

    /// `Path::exists` misses a `\\?\` name that ends in `.` or ` `.
    fn assert_verbatim_absent(path: &Path) {
        const INVALID: u32 = 0xFFFF_FFFF;
        let attributes = verbatim_get_file_attributes(path);
        assert_eq!(
            attributes,
            INVALID,
            "verbatim object was created: {}",
            path.display()
        );
    }

    fn symlink_verbatim(target: &Path, link: &Path) {
        unsafe extern "system" {
            fn CreateSymbolicLinkW(link: *const u16, target: *const u16, flags: u32) -> u8;
        }
        const ALLOW_UNPRIVILEGED: u32 = 0x2;
        let link_wide = crate::deny::directory_open_name(link).wide;
        let target_wide = crate::deny::directory_open_name(target).wide;
        let ok = unsafe {
            CreateSymbolicLinkW(link_wide.as_ptr(), target_wide.as_ptr(), ALLOW_UNPRIVILEGED)
        };
        assert_ne!(ok, 0, "{}", std::io::Error::last_os_error());
    }

    #[test]
    fn write_deny_verbatim_junction_leaves_the_outside_file() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let outside = root.path().join("outside");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&outside).expect("outside");
        let outside_file = outside.join("keep.txt.");
        write_verbatim(&outside_file, b"out");
        make_dir_junction(&workspace.join("link"), &outside);
        let escaped = workspace.join("link").join("keep.txt.");
        let before_attr = verbatim_attribute_mask(&outside_file);
        let before_dacl = super::file_dacl_bytes(&outside_file).expect("dacl");
        let err = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_deny(&escaped)
            .expect_err("junction left the grant");
        let text = err.to_string();
        assert!(text.contains("inside a read-write grant"), "{text}");
        assert_eq!(
            verbatim_attribute_mask(&outside_file),
            before_attr,
            "outside file attributes changed"
        );
        assert_eq!(
            super::file_dacl_bytes(&outside_file).expect("dacl"),
            before_dacl,
            "outside file DACL changed"
        );
    }

    #[test]
    fn write_deny_verbatim_symlink_leaves_the_outside_file() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let secret = root.path().join("secret");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&secret).expect("secret");
        let target = secret.join("id_rsa");
        std::fs::write(&target, b"key").expect("target");
        let link = workspace.join("keep.txt.");
        symlink_verbatim(&target, &link);
        let before_attr = super::attribute_mask(&target);
        let before_dacl = super::file_dacl_bytes(&target).expect("dacl");
        let before_bytes = std::fs::read(&target).expect("bytes");
        let err = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_deny(&link)
            .expect_err("symlink left the grant");
        let text = err.to_string();
        assert!(text.contains("inside a read-write grant"), "{text}");
        assert_eq!(
            super::attribute_mask(&target),
            before_attr,
            "outside file attributes changed"
        );
        assert_eq!(
            super::file_dacl_bytes(&target).expect("dacl"),
            before_dacl,
            "outside file DACL changed"
        );
        assert_eq!(std::fs::read(&target).expect("bytes"), before_bytes);
    }

    fn apply_stored_write_deny(
        got: &Result<super::super::KernelPolicy, super::super::KernelError>,
    ) {
        let Ok(policy) = got else {
            return;
        };
        let user = super::current_user_sid().expect("user");
        let _guards = super::grant_write_deny_aces(policy, super::user_sid_handle(&user));
    }

    fn symlink_dir_verbatim(target: &Path, link: &Path) {
        unsafe extern "system" {
            fn CreateSymbolicLinkW(link: *const u16, target: *const u16, flags: u32) -> u8;
        }
        const DIRECTORY: u32 = 0x1;
        const ALLOW_UNPRIVILEGED: u32 = 0x2;
        let link_wide = crate::deny::directory_open_name(link).wide;
        let target_wide = crate::deny::directory_open_name(target).wide;
        let ok = unsafe {
            CreateSymbolicLinkW(
                link_wide.as_ptr(),
                target_wide.as_ptr(),
                DIRECTORY | ALLOW_UNPRIVILEGED,
            )
        };
        assert_ne!(ok, 0, "{}", std::io::Error::last_os_error());
    }

    fn assert_outside_file_unchanged(outside_file: &Path, before_attr: u32, before_dacl: &[u8]) {
        assert_eq!(
            super::attribute_mask(outside_file),
            before_attr,
            "outside file attributes changed"
        );
        assert_eq!(
            super::file_dacl_bytes(outside_file).expect("dacl"),
            before_dacl,
            "outside file DACL changed"
        );
    }

    #[test]
    fn write_deny_verbatim_reparse_chain_leaves_the_outside_file() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let outside = root.path().join("outside");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&outside).expect("outside");
        let secret = outside.join("secret");
        let mid_secret = outside.join("mid-secret");
        std::fs::write(&secret, b"key").expect("secret");
        std::fs::write(&mid_secret, b"mid").expect("mid");
        let hop = workspace.join("hop.");
        let mid = workspace.join("mid.");
        symlink_verbatim(&secret, &hop);
        symlink_verbatim(&mid_secret, &mid);
        let through_hop = workspace.join("keep.txt.");
        let through_mid = workspace.join("other.txt.");
        symlink_verbatim(&hop, &through_hop);
        symlink_verbatim(&mid, &through_mid);
        for (denied, outside_file) in [(&through_hop, &secret), (&through_mid, &mid_secret)] {
            let before_attr = super::attribute_mask(outside_file);
            let before_dacl = super::file_dacl_bytes(outside_file).expect("dacl");
            let got = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
                .expect("jail")
                .with_write_deny(denied);
            apply_stored_write_deny(&got);
            assert_outside_file_unchanged(outside_file, before_attr, &before_dacl);
            let err = got.expect_err("reparse chain left the grant");
            assert!(
                err.to_string().contains("inside a read-write grant"),
                "{err}"
            );
        }
    }

    #[test]
    fn write_deny_verbatim_dir_symlink_parent_leaves_the_outside_file() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let outside = root.path().join("outside");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&outside).expect("outside");
        let secret = outside.join("id_rsa");
        std::fs::write(&secret, b"key").expect("secret");
        let link_dir = workspace.join("in.");
        symlink_dir_verbatim(&outside, &link_dir);
        let denied = link_dir.join("id_rsa");
        let before_attr = super::attribute_mask(&secret);
        let before_dacl = super::file_dacl_bytes(&secret).expect("dacl");
        let got = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_deny(&denied);
        apply_stored_write_deny(&got);
        assert_outside_file_unchanged(&secret, before_attr, &before_dacl);
        let err = got.expect_err("directory symlink parent left the grant");
        assert!(
            err.to_string().contains("inside a read-write grant"),
            "{err}"
        );
    }

    #[test]
    fn write_deny_missing_verbatim_name_is_stored_and_not_created() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        std::fs::create_dir_all(&workspace).expect("ws");
        let missing = workspace.join("keep.txt.");
        let missing_space = workspace.join("note.txt ");
        assert!(!missing.exists());
        assert!(!missing_space.exists());
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_deny(&missing)
            .expect("missing keep.txt.")
            .with_write_deny(&missing_space)
            .expect("missing note.txt ");
        assert_verbatim_absent(&policy.write_denies()[0]);
        assert_verbatim_absent(&policy.write_denies()[1]);
        assert!(
            !workspace.join("keep.txt").exists(),
            "stripped keep.txt was created"
        );
        assert!(
            !workspace.join("note.txt").exists(),
            "stripped note.txt was created"
        );
        assert_eq!(policy.write_denies().len(), 2);
        assert_eq!(
            policy.write_denies()[0].file_name(),
            Some(OsStr::new("keep.txt.")),
            "stored the stripped dot name: {}",
            policy.write_denies()[0].display()
        );
        assert_eq!(
            policy.write_denies()[1].file_name(),
            Some(OsStr::new("note.txt ")),
            "stored the stripped space name: {}",
            policy.write_denies()[1].display()
        );
        let user = super::current_user_sid().expect("user");
        let guards =
            super::grant_write_deny_aces(&policy, super::user_sid_handle(&user)).expect("aces");
        assert_verbatim_absent(&policy.write_denies()[0]);
        assert_verbatim_absent(&policy.write_denies()[1]);
        assert!(
            !workspace.join("keep.txt").exists(),
            "stripped keep.txt was created"
        );
        assert!(
            !workspace.join("note.txt").exists(),
            "stripped note.txt was created"
        );
        drop(guards);
    }

    #[test]
    fn write_deny_verbatim_inside_symlink_keeps_the_reparse_leaf() {
        let _lock = super::hold_acl_journal_test_lock().expect("journal lock");
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        std::fs::create_dir_all(&workspace).expect("ws");
        let notes = workspace.join("notes.txt");
        std::fs::write(&notes, b"notes").expect("notes");
        let link = workspace.join("keep.txt.");
        symlink_verbatim(&notes, &link);
        let before = super::attribute_mask(&notes);
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_deny(&link)
            .expect("inside symlink");
        assert_eq!(policy.write_denies().len(), 1);
        assert_eq!(
            policy.write_denies()[0].file_name(),
            Some(OsStr::new("keep.txt.")),
            "stored the symlink target: {}",
            policy.write_denies()[0].display()
        );
        let user = super::current_user_sid().expect("user");
        let guards =
            super::grant_write_deny_aces(&policy, super::user_sid_handle(&user)).expect("aces");
        assert_eq!(
            super::attribute_mask(&notes),
            before,
            "target attributes changed"
        );
        assert_ne!(
            super::attribute_mask(&policy.write_denies()[0]) & 1,
            0,
            "the link itself is read-only"
        );
        drop(guards);

        let dangling_dir = workspace.join("dangling");
        std::fs::create_dir(&dangling_dir).expect("dangling dir");
        let dangling = dangling_dir.join("keep.txt.");
        let dangling_target = dangling_dir.join("missing.txt");
        symlink_verbatim(&dangling_target, &dangling);
        let dangling_policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_deny(&dangling)
            .expect("dangling symlink stored");
        assert_eq!(
            dangling_policy.write_denies()[0].file_name(),
            Some(OsStr::new("keep.txt.")),
            "dangling link was not stored: {}",
            dangling_policy.write_denies()[0].display()
        );
        assert_verbatim_absent(&dangling_target);
        let user = super::current_user_sid().expect("user");
        let dangling_guards =
            super::grant_write_deny_aces(&dangling_policy, super::user_sid_handle(&user))
                .expect("dangling aces");
        assert_verbatim_absent(&dangling_target);
        assert_eq!(
            dangling_policy.write_denies()[0].file_name(),
            Some(OsStr::new("keep.txt."))
        );
        drop(dangling_guards);
    }

    #[test]
    fn write_deny_verbatim_missing_chain_keeps_the_first_link() {
        let _lock = super::hold_acl_journal_test_lock().expect("journal lock");
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        std::fs::create_dir_all(&workspace).expect("ws");
        let missing = workspace.join("missing.txt");
        let hop = workspace.join("hop.");
        let link = workspace.join("keep.txt.");
        symlink_verbatim(&missing, &hop);
        symlink_verbatim(&hop, &link);
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_deny(&link)
            .expect("missing chain stored");
        assert_eq!(policy.write_denies().len(), 1);
        assert_eq!(
            policy.write_denies()[0].file_name(),
            Some(OsStr::new("keep.txt.")),
            "stored an intermediate hop: {}",
            policy.write_denies()[0].display()
        );
        assert!(
            policy
                .write_denies()
                .iter()
                .all(|path| path.file_name() != Some(OsStr::new("hop."))),
            "stored hop.: {:?}",
            policy.write_denies()
        );
        assert_verbatim_absent(&missing);
        let user = super::current_user_sid().expect("user");
        let guards =
            super::grant_write_deny_aces(&policy, super::user_sid_handle(&user)).expect("aces");
        assert_verbatim_absent(&missing);
        assert_eq!(
            policy.write_denies()[0].file_name(),
            Some(OsStr::new("keep.txt."))
        );
        drop(guards);
    }

    #[test]
    fn write_deny_verbatim_junction_in_dangling_target_is_not_stored() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let secret = root.path().join("secret");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&secret).expect("secret");
        let junction = workspace.join("link");
        make_dir_junction(&junction, &secret);
        let outside = secret.join("spawned.txt");
        let via = workspace.join("via.txt.");
        symlink_verbatim(&junction.join("spawned.txt"), &via);
        assert!(!outside.exists());
        let got = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_write_deny(&via);
        assert!(!outside.exists(), "admit created the outside file");
        std::fs::write(&outside, b"spawned").expect("spawned");
        let before = super::file_dacl_bytes(&outside).expect("dacl");
        apply_stored_write_deny(&got);
        assert_eq!(
            super::file_dacl_bytes(&outside).expect("dacl"),
            before,
            "outside file DACL changed"
        );
        let err = got.expect_err("junction in a dangling symlink was stored");
        assert!(
            err.to_string().contains("inside a read-write grant"),
            "{err}"
        );
    }

    #[test]
    fn token_unwalked_missing_read_write_root_stays_closed() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let lib = root.path().join("Lib");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&lib).expect("lib");
        let plain = lib.join("plain.txt");
        std::fs::write(&plain, b"plain").expect("plain");
        assert!(lib.is_dir());
        assert!(crate::deny::directory_open_name(&lib).capable);
        let mut policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root_unwalked(&lib)
            .expect("lib");
        let missing = root.path().join("missing-rw");
        assert!(!missing.exists());
        policy.grants.push(super::super::KernelGrant {
            path: missing,
            access: super::super::KernelAccess::ReadWrite,
        });
        assert_eq!(
            super::unwalked_resolved_inside_read_write(&policy, &lib),
            Some(false),
            "outside Lib is inside a grant that does not open"
        );
        super::pin_read_stamp_cache(&lib);
        let _drop = DropStamp(&lib);
        super::reset_read_grant_dir_reads();
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        assert!(
            !masks_for(&plain, sid.0).contains(&super::FILE_READ_EXECUTE),
            "outside Lib plain.txt already had the file allow"
        );
        let stamped = super::grant_package_read(&policy, &lib, sid.0, &mut guards);
        let text = match &stamped {
            Ok(()) => String::new(),
            Err(err) => err.to_string(),
        };
        assert!(
            !text.contains("inside a read-write grant"),
            "outside Lib was called inside a read-write grant: {text}"
        );
        stamped.expect("outside Lib");
        assert!(
            super::read_grant_dir_reads() > 0,
            "outside Lib was not stamped"
        );
        assert!(super::read_stamp_cached(&lib));
        assert!(
            masks_for(&plain, sid.0).contains(&super::FILE_READ_EXECUTE),
            "outside Lib plain.txt was not granted"
        );
        drop(guards);
    }

    #[test]
    fn unwalked_inside_check_skips_a_grant_that_does_not_open() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let extra = root.path().join("extra");
        let lib = root.path().join("Lib");
        let interior = workspace.join("venv").join("Lib");
        let blocked = root.path().join("blocked");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&extra).expect("extra");
        std::fs::create_dir_all(&lib).expect("lib");
        std::fs::create_dir_all(&interior).expect("interior");
        std::fs::create_dir_all(&blocked).expect("blocked");
        let lib_file = lib.join("plain.txt");
        let interior_file = interior.join("plain.txt");
        let blocked_file = blocked.join("plain.txt");
        std::fs::write(&lib_file, b"plain").expect("lib plain");
        std::fs::write(&interior_file, b"plain").expect("interior plain");
        std::fs::write(&blocked_file, b"plain").expect("blocked plain");
        let mut policy = super::super::process_jail(&workspace, [extra.as_path()])
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token);
        std::fs::remove_dir_all(&extra).expect("delete extra");
        assert!(!extra.exists(), "extra still exists after process_jail");
        policy = policy
            .with_read_root_unwalked(&lib)
            .expect("lib")
            .with_read_root_unwalked(&interior)
            .expect("interior")
            .with_read_root_unwalked(&blocked)
            .expect("blocked");
        assert!(
            policy.grants().iter().any(|grant| {
                grant.access == super::super::KernelAccess::ReadWrite
                    && super::normalize_win_path(&grant.path) == super::normalize_win_path(&extra)
            }),
            "deleted extra left the grant list"
        );
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        super::grant_package_root(&policy, &workspace, sid.0, &mut guards).expect("workspace root");
        let interior_before = super::file_dacl_bytes(&interior_file).expect("interior dacl");

        assert_eq!(
            super::unwalked_resolved_inside_read_write(&policy, &lib),
            Some(false),
            "sibling lib is outside every root that resolves"
        );
        assert_eq!(
            super::unwalked_resolved_inside_read_write(&policy, &interior),
            Some(true),
            "deleted extra stopped the interior directory"
        );
        super::pin_read_stamp_cache(&lib);
        let _drop = DropStamp(&lib);
        super::reset_read_grant_dir_reads();
        let stamped = super::grant_package_read(&policy, &lib, sid.0, &mut guards);
        let text = match &stamped {
            Ok(()) => String::new(),
            Err(err) => err.to_string(),
        };
        assert!(
            !text.contains("inside a read-write grant"),
            "sibling lib was called inside a read-write grant: {text}"
        );
        stamped.expect("sibling lib");
        assert!(
            super::read_grant_dir_reads() > 0,
            "sibling lib was not stamped"
        );
        assert!(
            masks_for(&lib_file, sid.0).contains(&super::FILE_READ_EXECUTE),
            "sibling lib plain.txt was not granted"
        );
        super::reset_read_grant_dir_reads();
        super::grant_package_read(&policy, &interior, sid.0, &mut guards)
            .expect("interior unwalked read must not stamp");
        assert_eq!(super::read_grant_dir_reads(), 0);
        assert!(!super::read_stamp_cached(&interior));
        assert_eq!(
            super::file_dacl_bytes(&interior_file).expect("interior dacl"),
            interior_before,
            "interior file gained FILE_READ_EXECUTE"
        );

        let earlier = root.path().join("0-missing-rw");
        assert!(!earlier.exists());
        assert!(
            super::normalize_win_path(&earlier) < super::normalize_win_path(&workspace),
            "dead grant does not sort before the workspace"
        );
        policy.grants.insert(
            0,
            super::super::KernelGrant {
                path: earlier.clone(),
                access: super::super::KernelAccess::ReadWrite,
            },
        );
        assert_eq!(
            super::normalize_win_path(&policy.grants()[0].path),
            super::normalize_win_path(&earlier),
            "dead grant is not before the workspace"
        );
        assert_eq!(
            policy.grants()[0].access,
            super::super::KernelAccess::ReadWrite
        );
        assert_eq!(
            super::unwalked_resolved_inside_read_write(&policy, &lib),
            Some(false),
            "a grant before the workspace hid the outside lib"
        );
        assert_eq!(
            super::unwalked_resolved_inside_read_write(&policy, &interior),
            Some(true),
            "a grant before the workspace hid the interior directory"
        );
        super::drop_read_stamp_cache(&lib);
        assert!(
            !masks_for(&lib_file, sid.0).contains(&super::FILE_READ_EXECUTE),
            "drop left FILE_READ_EXECUTE on sibling lib"
        );
        super::pin_read_stamp_cache(&lib);
        super::reset_read_grant_dir_reads();
        let restamped = super::grant_package_read(&policy, &lib, sid.0, &mut guards);
        let text = match &restamped {
            Ok(()) => String::new(),
            Err(err) => err.to_string(),
        };
        assert!(
            !text.contains("inside a read-write grant"),
            "sibling lib was called inside a read-write grant: {text}"
        );
        restamped.expect("sibling lib after a leading dead grant");
        assert!(
            super::read_grant_dir_reads() > 0,
            "sibling lib was not stamped after a grant that does not open"
        );
        assert!(super::read_stamp_cached(&lib));
        assert!(
            masks_for(&lib_file, sid.0).contains(&super::FILE_READ_EXECUTE),
            "sibling lib plain.txt was not granted after a leading dead grant"
        );
        super::reset_read_grant_dir_reads();
        super::grant_package_read(&policy, &interior, sid.0, &mut guards)
            .expect("interior unwalked read must not stamp after a leading dead grant");
        assert_eq!(super::read_grant_dir_reads(), 0);
        assert!(!super::read_stamp_cached(&interior));
        assert_eq!(
            super::file_dacl_bytes(&interior_file).expect("interior dacl"),
            interior_before,
            "interior file gained FILE_READ_EXECUTE after a leading dead grant"
        );

        assert!(crate::deny::directory_open_name(&blocked).capable);
        let blocked_before = super::file_dacl_bytes(&blocked_file).expect("blocked dacl");
        let hold = hold_directory_exclusive(&blocked);
        assert!(
            blocked.is_dir(),
            "held unwalked directory is not a directory"
        );
        assert_eq!(
            super::unwalked_resolved_inside_read_write(&policy, &blocked),
            None,
            "the unwalked directory's own final path resolved"
        );
        super::reset_read_grant_dir_reads();
        let err = super::grant_package_read(&policy, &blocked, sid.0, &mut guards)
            .expect_err("unresolved unwalked directory");
        drop(hold);
        let text = err.to_string();
        assert!(
            !text.contains("inside a read-write grant"),
            "unresolved unwalked directory was called inside a read-write grant: {text}"
        );
        assert_unwalked_apply(err, &blocked, "unresolved unwalked directory");
        assert_eq!(super::read_grant_dir_reads(), 0);
        assert!(!super::read_stamp_cached(&blocked));
        assert_eq!(
            super::file_dacl_bytes(&blocked_file).expect("blocked dacl"),
            blocked_before,
            "unresolved unwalked directory was stamped"
        );
        drop(guards);
    }

    #[test]
    fn token_unwalked_stamp_lists_the_opened_trailing_dot_directory() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let lib = root.path().join("Lib");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&lib).expect("lib");
        let stripped = lib.join("d");
        let dotted = lib.join("d.");
        std::fs::create_dir(&stripped).expect("d");
        create_verbatim_dir(&dotted);
        let stripped_file = stripped.join("plain.txt");
        let dotted_file = dotted.join("plain.txt");
        write_verbatim(&stripped_file, b"stripped");
        write_verbatim(&dotted_file, b"real");
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root_unwalked(&lib)
            .expect("unwalked");
        let secret = dotted.join(".env");
        write_verbatim(&secret, b"SECRET=1\n");
        let notes = lib.join("notes.txt");
        hardlink_verbatim(&secret, &notes);
        let dotted_id = super::file_id_pair(&dotted_file).expect("d. id");
        let stripped_id = super::file_id_pair(&stripped_file).expect("d id");
        assert_ne!(
            dotted_id, stripped_id,
            "d.\\plain.txt and d\\plain.txt are the same file"
        );
        super::pin_read_stamp_cache(&lib);
        let _drop = DropStamp(&lib);
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        super::grant_package_read(&policy, &lib, sid.0, &mut guards).expect("stamp");
        assert!(
            masks_for(&dotted_file, sid.0).contains(&super::FILE_READ_EXECUTE),
            "d.\\plain.txt was not stamped"
        );
        assert!(
            masks_for(&stripped_file, sid.0).contains(&super::FILE_READ_EXECUTE),
            "listed child d\\plain.txt was not stamped"
        );
        assert!(
            !masks_for(&secret, sid.0).contains(&super::FILE_READ_EXECUTE),
            "d.\\.env received FILE_READ_EXECUTE"
        );
        assert!(
            !masks_for(&notes, sid.0).contains(&super::FILE_READ_EXECUTE),
            "notes.txt received FILE_READ_EXECUTE"
        );
        super::drop_read_stamp_cache(&lib);
        assert!(
            !masks_for(&dotted_file, sid.0).contains(&super::FILE_READ_EXECUTE),
            "drop left FILE_READ_EXECUTE on d.\\plain.txt"
        );
        assert!(
            !masks_for(&stripped_file, sid.0).contains(&super::FILE_READ_EXECUTE),
            "drop left FILE_READ_EXECUTE on d\\plain.txt"
        );
        drop(guards);
    }

    fn delete_listed_hide(dir: &Path) {
        if dir.file_name().is_some_and(|name| name == "Lib") {
            let _ = std::fs::remove_dir_all(dir.join("hide"));
        }
    }

    struct ClearStampListHook;

    impl Drop for ClearStampListHook {
        fn drop(&mut self) {
            super::set_stamp_after_list(None);
        }
    }

    #[test]
    fn token_unwalked_skipped_child_does_not_grant_parent_files() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let lib = root.path().join("Lib");
        let kept = lib.join("kept");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&kept).expect("kept");
        let kept_file = kept.join("plain.txt");
        std::fs::write(&kept_file, b"kept").expect("kept file");
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root_unwalked(&lib)
            .expect("unwalked");
        let hide = lib.join("hide");
        std::fs::create_dir(&hide).expect("hide");
        std::fs::write(hide.join(".env"), b"SECRET=1\n").expect("hide env");
        let notes = lib.join("notes.txt");
        std::fs::hard_link(hide.join(".env"), &notes).expect("notes");
        super::set_stamp_after_list(Some(delete_listed_hide));
        let _clear = ClearStampListHook;
        super::pin_read_stamp_cache(&lib);
        let _drop = DropStamp(&lib);
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        super::grant_package_read(&policy, &lib, sid.0, &mut guards).expect("stamp");
        assert!(
            !masks_for(&notes, sid.0).contains(&super::FILE_READ_EXECUTE),
            "notes.txt received FILE_READ_EXECUTE"
        );
        assert!(
            !masks_for(&kept_file, sid.0).contains(&super::FILE_READ_EXECUTE),
            "a vanished child still granted a file in a sibling directory"
        );
        assert!(!super::read_stamp_cached(&lib));
        drop(guards);
    }

    #[test]
    fn token_unwalked_vanished_child_grants_no_file_in_the_root() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let parent = root.path().join("parent");
        let lib = parent.join("Lib");
        let kept = lib.join("kept");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&kept).expect("kept");
        let kept_plain = kept.join("plain.txt");
        std::fs::write(&kept_plain, b"kept").expect("plain");
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root_unwalked(&parent)
            .expect("unwalked");
        let hide = lib.join("hide");
        std::fs::create_dir(&hide).expect("hide");
        let secret = hide.join(".env");
        std::fs::write(&secret, b"SECRET=1\n").expect("hide env");
        let kept_notes = kept.join("notes.txt");
        let parent_notes = parent.join("notes.txt");
        std::fs::hard_link(&secret, &kept_notes).expect("kept notes");
        std::fs::hard_link(&secret, &parent_notes).expect("parent notes");
        super::set_stamp_after_list(Some(delete_listed_hide));
        let _clear = ClearStampListHook;
        super::pin_read_stamp_cache(&parent);
        let _drop = DropStamp(&parent);
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        super::grant_package_read(&policy, &parent, sid.0, &mut guards).expect("stamp");
        assert!(
            !masks_for(&kept_notes, sid.0).contains(&super::FILE_READ_EXECUTE),
            "kept\\notes.txt received FILE_READ_EXECUTE"
        );
        assert!(
            !masks_for(&parent_notes, sid.0).contains(&super::FILE_READ_EXECUTE),
            "parent of Lib received FILE_READ_EXECUTE"
        );
        assert!(
            !masks_for(&kept_plain, sid.0).contains(&super::FILE_READ_EXECUTE),
            "a vanished child still granted kept\\plain.txt"
        );
        assert!(!super::read_stamp_cached(&parent));
        drop(guards);
    }

    fn delete_listed_env(dir: &Path) {
        if dir.file_name().is_some_and(|name| name == "Lib") {
            let env = dir.join(".env");
            std::fs::remove_file(&env).unwrap_or_else(|err| panic!("remove {env:?}: {err}"));
        }
    }

    #[test]
    fn token_unwalked_vanished_secret_file_grants_no_file() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let lib = root.path().join("Lib");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&lib).expect("lib");
        let plain = lib.join("plain.txt");
        std::fs::write(&plain, b"plain").expect("plain");
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root_unwalked(&lib)
            .expect("unwalked");
        let secret = lib.join(".env");
        std::fs::write(&secret, b"SECRET=1\n").expect("env");
        let notes = lib.join("notes.txt");
        std::fs::hard_link(&secret, &notes).expect("notes");
        assert!(
            policy.dest_denies().iter().all(|deny| deny.path != secret),
            ".env was already in dest_denies"
        );
        super::set_stamp_after_list(Some(delete_listed_env));
        let _clear = ClearStampListHook;
        super::pin_read_stamp_cache(&lib);
        let _drop = DropStamp(&lib);
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        super::grant_package_read(&policy, &lib, sid.0, &mut guards).expect("stamp");
        assert!(
            std::fs::symlink_metadata(&secret).is_err(),
            ".env was still present"
        );
        assert!(
            !masks_for(&notes, sid.0).contains(&super::FILE_READ_EXECUTE),
            "notes.txt received FILE_READ_EXECUTE"
        );
        assert!(
            !masks_for(&plain, sid.0).contains(&super::FILE_READ_EXECUTE),
            "a vanished secret name still granted plain.txt"
        );
        assert!(!super::read_stamp_cached(&lib));
        drop(guards);
    }

    fn delete_listed_gone(dir: &Path) {
        if dir.file_name().is_some_and(|name| name == "Lib") {
            let gone = dir.join("gone.txt");
            std::fs::remove_file(&gone).unwrap_or_else(|err| panic!("remove {gone:?}: {err}"));
        }
    }

    #[test]
    fn token_unwalked_vanished_ordinary_file_still_grants_plain() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let lib = root.path().join("Lib");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&lib).expect("lib");
        let plain = lib.join("plain.txt");
        std::fs::write(&plain, b"plain").expect("plain");
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root_unwalked(&lib)
            .expect("unwalked");
        let gone = lib.join("gone.txt");
        std::fs::write(&gone, b"gone").expect("gone");
        super::set_stamp_after_list(Some(delete_listed_gone));
        let _clear = ClearStampListHook;
        super::pin_read_stamp_cache(&lib);
        let _drop = DropStamp(&lib);
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        super::grant_package_read(&policy, &lib, sid.0, &mut guards).expect("stamp");
        assert!(
            std::fs::symlink_metadata(&gone).is_err(),
            "gone.txt was still present"
        );
        assert!(
            masks_for(&plain, sid.0).contains(&super::FILE_READ_EXECUTE),
            "an ordinary missing file blocked plain.txt"
        );
        assert!(!super::read_stamp_cached(&lib));
        drop(guards);
    }

    fn delete_listed_junction_target(dir: &Path) {
        if dir.file_name().is_some_and(|name| name == "Lib") {
            let target = dir.parent().expect("lib parent").join("target");
            std::fs::remove_dir_all(&target)
                .unwrap_or_else(|err| panic!("remove {target:?}: {err}"));
        }
    }

    fn dacl_acl_bytes(sd: &[u8]) -> &[u8] {
        assert!(sd.len() >= 20, "security descriptor too small");
        let offset = u32::from_le_bytes(sd[16..20].try_into().expect("dacl offset")) as usize;
        assert!(offset < sd.len(), "dacl offset {offset} in {}", sd.len());
        &sd[offset..]
    }

    fn make_dir_junction(link: &Path, target: &Path) {
        let output = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .expect("mklink");
        assert!(
            output.status.success(),
            "mklink failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn token_unwalked_dangling_junction_grants_no_file_allow() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let parent = root.path().join("parent");
        let lib = parent.join("Lib");
        let target = parent.join("target");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&lib).expect("lib");
        std::fs::create_dir_all(&target).expect("target");
        let plain = lib.join("plain.txt");
        std::fs::write(&plain, b"plain").expect("plain");
        make_dir_junction(&lib.join("door"), &target);
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root_unwalked(&lib)
            .expect("unwalked");
        let secret = target.join(".env");
        std::fs::write(&secret, b"SECRET=1\n").expect("env");
        let notes = lib.join("notes.txt");
        std::fs::hard_link(&secret, &notes).expect("notes");
        super::set_stamp_after_list(Some(delete_listed_junction_target));
        let _clear = ClearStampListHook;
        super::pin_read_stamp_cache(&lib);
        let _drop = DropStamp(&lib);
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        super::grant_package_read(&policy, &lib, sid.0, &mut guards).expect("stamp");
        assert!(
            !masks_for(&notes, sid.0).contains(&super::FILE_READ_EXECUTE),
            "dangling junction still granted notes.txt"
        );
        assert!(
            !masks_for(&plain, sid.0).contains(&super::FILE_READ_EXECUTE),
            "dangling junction still granted plain.txt"
        );
        assert!(!super::read_stamp_cached(&lib));
        drop(guards);
    }

    fn delete_listed_door(dir: &Path) {
        if dir.file_name().is_some_and(|name| name == "Lib") {
            let door = dir.join("door");
            std::fs::remove_dir(&door).unwrap_or_else(|err| panic!("remove {door:?}: {err}"));
        }
    }

    #[test]
    fn token_unwalked_deleted_junction_link_blocks_file_allows() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let parent = root.path().join("parent");
        let lib = parent.join("Lib");
        let target = parent.join("target");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&lib).expect("lib");
        std::fs::create_dir_all(&target).expect("target");
        let plain = lib.join("plain.txt");
        std::fs::write(&plain, b"plain").expect("plain");
        make_dir_junction(&lib.join("door"), &target);
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root_unwalked(&lib)
            .expect("unwalked");
        let secret = target.join(".env");
        std::fs::write(&secret, b"SECRET=1\n").expect("env");
        let notes = lib.join("notes.txt");
        std::fs::hard_link(&secret, &notes).expect("notes");
        super::set_stamp_after_list(Some(delete_listed_door));
        let _clear = ClearStampListHook;
        super::pin_read_stamp_cache(&lib);
        let _drop = DropStamp(&lib);
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        super::grant_package_read(&policy, &lib, sid.0, &mut guards).expect("stamp");
        assert!(
            !masks_for(&notes, sid.0).contains(&super::FILE_READ_EXECUTE),
            "deleted junction link still granted notes.txt"
        );
        assert!(
            !masks_for(&plain, sid.0).contains(&super::FILE_READ_EXECUTE),
            "deleted junction link still granted plain.txt"
        );
        assert!(!super::read_stamp_cached(&lib));
        drop(guards);
    }

    #[test]
    fn token_unwalked_live_junction_secret_is_not_granted() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let parent = root.path().join("parent");
        let lib = parent.join("Lib");
        let target = parent.join("target");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&lib).expect("lib");
        std::fs::create_dir_all(&target).expect("target");
        let plain = lib.join("plain.txt");
        std::fs::write(&plain, b"plain").expect("plain");
        let target_plain = target.join("plain.txt");
        std::fs::write(&target_plain, b"outside").expect("target plain");
        make_dir_junction(&lib.join("door"), &target);
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root_unwalked(&lib)
            .expect("unwalked");
        let secret = target.join(".env");
        std::fs::write(&secret, b"SECRET=1\n").expect("env");
        let notes = lib.join("notes.txt");
        std::fs::hard_link(&secret, &notes).expect("notes");
        super::pin_read_stamp_cache(&lib);
        let _drop = DropStamp(&lib);
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        super::grant_package_read(&policy, &lib, sid.0, &mut guards).expect("stamp");
        assert!(
            !masks_for(&notes, sid.0).contains(&super::FILE_READ_EXECUTE),
            "live junction secret was granted through notes.txt"
        );
        assert!(
            !masks_for(&secret, sid.0).contains(&super::FILE_READ_EXECUTE),
            "live junction .env was granted"
        );
        assert!(
            !masks_for(&target_plain, sid.0).contains(&super::FILE_READ_EXECUTE),
            "junction target plain.txt was stamped"
        );
        assert!(
            masks_for(&plain, sid.0).contains(&super::FILE_READ_EXECUTE),
            "plain.txt was not stamped"
        );
        super::drop_read_stamp_cache(&lib);
        assert!(
            !masks_for(&target_plain, sid.0).contains(&super::FILE_READ_EXECUTE),
            "drop left FILE_READ_EXECUTE on the junction target"
        );
        drop(guards);
    }

    struct ClearStampListFirst;

    impl Drop for ClearStampListFirst {
        fn drop(&mut self) {
            super::set_stamp_list_first(None);
        }
    }

    #[test]
    fn token_unwalked_junction_alias_still_stamps_the_real_directory() {
        for first in ["door", "real"] {
            let root = tempfile::tempdir().expect("temp");
            let workspace = root.path().join("ws");
            let lib = root.path().join("Lib");
            let real = lib.join("real");
            std::fs::create_dir_all(&workspace).expect("ws");
            std::fs::create_dir_all(&real).expect("real");
            let plain = real.join("plain.txt");
            std::fs::write(&plain, b"plain").expect("plain");
            make_dir_junction(&lib.join("door"), &real);
            let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
                .expect("jail")
                .with_windows_backend(crate::WindowsBackend::Token)
                .with_read_root_unwalked(&lib)
                .expect("unwalked");
            let secret = real.join(".env");
            std::fs::write(&secret, b"SECRET=1\n").expect("env");
            let notes = lib.join("notes.txt");
            std::fs::hard_link(&secret, &notes).expect("notes");
            super::set_stamp_list_first(Some(first));
            let _clear = ClearStampListFirst;
            super::pin_read_stamp_cache(&lib);
            let _drop = DropStamp(&lib);
            let sid = RestrictedSid::new().expect("sid");
            let mut guards = Vec::new();
            super::grant_package_read(&policy, &lib, sid.0, &mut guards).expect("stamp");
            assert!(
                masks_for(&plain, sid.0).contains(&super::FILE_READ_EXECUTE),
                "{first} listed first left real\\plain.txt without FILE_READ_EXECUTE"
            );
            assert!(
                !masks_for(&secret, sid.0).contains(&super::FILE_READ_EXECUTE),
                "{first} listed first granted real\\.env"
            );
            assert!(
                !masks_for(&notes, sid.0).contains(&super::FILE_READ_EXECUTE),
                "{first} listed first granted the hardlink"
            );
            drop(guards);
        }
    }

    #[test]
    fn token_unwalked_live_env_symlink_is_not_granted() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let lib = root.path().join("Lib");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&lib).expect("lib");
        let plain = lib.join("plain.txt");
        std::fs::write(&plain, b"plain").expect("plain");
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root_unwalked(&lib)
            .expect("unwalked");
        let real = root.path().join("secret-file");
        std::fs::write(&real, b"SECRET=1\n").expect("secret file");
        let link = lib.join(".env");
        std::os::windows::fs::symlink_file(&real, &link).expect("symlink");
        let notes = lib.join("notes.txt");
        std::fs::hard_link(&real, &notes).expect("notes");
        super::pin_read_stamp_cache(&lib);
        let _drop = DropStamp(&lib);
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        super::grant_package_read(&policy, &lib, sid.0, &mut guards).expect("stamp");
        assert!(
            !masks_for(&notes, sid.0).contains(&super::FILE_READ_EXECUTE),
            "symlink .env hardlink notes.txt was granted"
        );
        assert!(
            !masks_for(&link, sid.0).contains(&super::FILE_READ_EXECUTE),
            "symlink .env was granted"
        );
        assert!(
            masks_for(&plain, sid.0).contains(&super::FILE_READ_EXECUTE),
            "plain.txt was not stamped"
        );
        drop(guards);
    }

    #[test]
    fn token_unwalked_mixed_root_does_not_stamp_the_stripped_directory() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let anchor = root.path().join("anchor");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir(&anchor).expect("anchor");
        let stripped = anchor.join("d");
        let dotted = anchor.join("d.");
        std::fs::create_dir(&stripped).expect("d");
        create_verbatim_dir(&dotted);
        let stripped_file = stripped.join("plain.txt");
        let dotted_file = dotted.join("plain.txt");
        write_verbatim(&stripped_file, b"stripped");
        write_verbatim(&dotted_file, b"real");
        let mixed = anchor.join("..").join("anchor").join("d.");
        assert!(
            !crate::deny::directory_open_name(&mixed).capable,
            "mixed root was capable"
        );
        let mut policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token);
        super::super::push_unwalked_read_for_test(&mut policy, &mixed);
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        let err =
            super::grant_package_read(&policy, &mixed, sid.0, &mut guards).expect_err("mixed root");
        let text = match err {
            super::KernelError::Apply(text) => text,
            other => panic!("expected Apply, got {other}"),
        };
        assert!(
            text.contains(&mixed.display().to_string()),
            "mixed path missing: {text}"
        );
        assert!(text.contains("not capable"), "{text}");
        assert!(
            !masks_for(&stripped_file, sid.0).contains(&super::FILE_READ_EXECUTE),
            "anchor\\d\\plain.txt was stamped"
        );
        assert!(
            !masks_for(&dotted_file, sid.0).contains(&super::FILE_READ_EXECUTE),
            "anchor\\d.\\plain.txt was stamped"
        );
        assert!(!super::read_stamp_cached(&mixed));
        drop(guards);
    }

    #[test]
    fn token_unwalked_readwrite_root_does_not_propagate() {
        super::reset_read_grant_dir_reads();
        let workspace = tempfile::tempdir().expect("ws");
        let policy = super::super::process_jail(workspace.path(), std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root_unwalked(workspace.path())
            .expect("unwalked workspace");
        assert!(
            policy.grants().iter().any(|grant| {
                grant.access == crate::KernelAccess::ReadWrite
                    && super::normalize_win_path(&grant.path)
                        == super::normalize_win_path(workspace.path())
            }),
            "workspace must stay read-write"
        );
        assert_eq!(super::read_grant_dir_reads(), 0);
        super::reset_read_grant_dir_reads();
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        let err = super::grant_package_root(&policy, workspace.path(), sid.0, &mut guards)
            .expect_err("unwalked read-write root");
        let text = match err {
            KernelError::Apply(text) => text,
            other => panic!("expected Apply, got {other}"),
        };
        assert!(
            text.contains(&workspace.path().display().to_string()),
            "directory name missing: {text}"
        );
        assert!(text.contains("per-file ACE"), "{text}");
        assert!(text.contains("child was not started"), "{text}");
        assert!(text.contains("package root"), "{text}");
        assert!(guards.is_empty(), "set_grant_aces must not run");
        assert_eq!(super::read_grant_dir_reads(), 0);
        drop(guards);
        let child = workspace.path().join("child.txt");
        std::fs::write(&child, b"x").expect("child");
        let before = super::file_dacl_bytes(&child).expect("dacl");
        super::reset_read_grant_dir_reads();
        let program = std::env::current_exe().expect("exe");
        let err = match super::prepare_reexec(&policy, &program, None) {
            Err(err) => err,
            Ok(_) => panic!("write grant succeeded"),
        };
        let text = match err {
            KernelError::Apply(text) => text,
            other => panic!("expected Apply, got {other}"),
        };
        assert!(
            text.contains(&workspace.path().display().to_string()),
            "directory name missing: {text}"
        );
        assert!(text.contains("per-file ACE"), "{text}");
        assert!(text.contains("child was not started"), "{text}");
        assert!(text.contains("write grant"), "{text}");
        assert_eq!(
            super::read_grant_dir_reads(),
            0,
            "write grant listed the tree"
        );
        let after = super::file_dacl_bytes(&child).expect("dacl");
        assert_eq!(before, after, "child file gained the restricted SID");
    }

    #[test]
    fn ancestor_read_grant_does_not_stamp_an_unwalked_descendant() {
        super::reset_read_grant_dir_reads();
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let python = root.path().join("Python311");
        let lib = python.join("Lib");
        let extra = python.join("extra").join("nested");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(lib.join("encodings")).expect("lib");
        std::fs::create_dir_all(&extra).expect("extra");
        std::fs::write(lib.join("encodings").join(".env"), b"SECRET=1\n").expect("env");
        std::fs::write(extra.join("plain.txt"), b"x").expect("plain");
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root(&python)
            .expect("ancestor")
            .with_read_root_unwalked(&lib)
            .expect("unwalked");
        super::reset_read_grant_dir_reads();
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        super::grant_package_read(&policy, &python, sid.0, &mut guards)
            .expect("ancestor package read");
        assert_eq!(
            super::read_grant_dir_reads(),
            3,
            "Lib and encodings must not be listed; Python311, extra, and nested must"
        );
        let listed = super::read_grant_dir_reads();
        drop(guards);
        assert_eq!(
            super::read_grant_dir_reads(),
            listed + 3,
            "revoke listed the unwalked Lib"
        );
        let sid = RestrictedSid::new().expect("sid");
        let words = super::copy_sid_words(sid.0).expect("sid words");
        let bytes = super::sid_byte_vec(&words).expect("sid bytes");
        let payload = super::read_tree_payload(&bytes, std::slice::from_ref(&lib));
        let wide = super::wide_path(&python);
        super::reset_read_grant_dir_reads();
        super::revoke_journal_tree(&wide, &payload).expect("journal replay");
        assert_eq!(
            super::read_grant_dir_reads(),
            3,
            "journal replay listed the unwalked Lib"
        );
    }

    #[test]
    fn program_parent_walk_skips_an_unwalked_read_root() {
        super::reset_read_grant_dir_reads();
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let python = root.path().join("Python311");
        let lib = python.join("Lib");
        let nested = python.join("extra").join("nested");
        let program = python.join("python.exe");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(lib.join("encodings")).expect("lib");
        std::fs::create_dir_all(&nested).expect("nested");
        std::fs::write(lib.join("encodings").join("plain.txt"), b"x").expect("lib file");
        std::fs::write(nested.join("plain.txt"), b"x").expect("nested file");
        std::fs::write(&program, b"MZ").expect("program");
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root_unwalked(&lib)
            .expect("unwalked");
        super::reset_read_grant_dir_reads();
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        super::grant_program_execute(&policy, &program, sid.0, &mut guards, None)
            .expect("program parent");
        assert_eq!(
            super::read_grant_dir_reads(),
            0,
            "program parent must not list"
        );
        drop(guards);
    }

    #[test]
    fn user_program_read_dir_skips_system32_and_program_files() {
        let system = PathBuf::from(r"C:\Windows\System32\cmd.exe");
        assert!(
            super::user_program_read_dir(&system).is_none(),
            "System32 cmd must not add a program grant"
        );
        let git = PathBuf::from(r"C:\Program Files\Git\cmd\git.exe");
        assert!(
            super::user_program_read_dir(&git).is_none(),
            "Program Files Git must not add a program grant"
        );
        let root = std::env::var_os("SystemRoot").expect("SystemRoot");
        let wow = PathBuf::from(&root).join("SysWOW64").join("cmd.exe");
        assert!(
            super::user_program_read_dir(&wow).is_none(),
            "SysWOW64 cmd must not add a program grant"
        );
        if let Some(x86) = std::env::var_os("ProgramFiles(x86)") {
            let img = PathBuf::from(x86).join("Git").join("cmd").join("git.exe");
            assert!(
                super::user_program_read_dir(&img).is_none(),
                "Program Files (x86) must not add a program grant"
            );
        }
        let via_parent = PathBuf::from(r"C:\Windows\System32\..\Program Files\Git\cmd\git.exe");
        assert!(
            super::user_program_read_dir(&via_parent).is_none(),
            "`..` into Program Files Git must not add a program grant"
        );
        let store =
            PathBuf::from(r"C:\Users\runneradmin\AppData\Local\Microsoft\WindowsApps\python.exe");
        assert!(
            super::user_program_read_dir(&store).is_none(),
            "WindowsApps python must not add a program grant"
        );
        let python =
            PathBuf::from(r"C:\Users\someone\AppData\Local\Programs\Python\Python311\python.exe");
        let dir = super::user_program_read_dir(&python).expect("user python");
        assert!(
            dir.ends_with("Python311"),
            "user python parent: {}",
            dir.display()
        );
        let tmp = tempfile::tempdir().expect("temp");
        let link = tmp.path().join("syslink");
        let system32 = PathBuf::from(root).join("System32");
        if system32.is_dir() {
            make_dir_junction(&link, &system32);
            let via_junction = link.join("cmd.exe");
            assert!(
                super::user_program_read_dir(&via_junction).is_none(),
                "junction into System32 must not add a program grant"
            );
        }
    }

    #[test]
    fn grant_program_execute_deadline_does_not_walk() {
        super::reset_read_grant_dir_reads();
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let python = root.path().join("Python311");
        let program = python.join("python.exe");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&python).expect("python");
        std::fs::write(python.join("a.dll"), b"x").expect("dll");
        std::fs::write(&program, b"MZ").expect("program");
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token);
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        let before = super::file_dacl_bytes(&program).expect("dacl");
        let deadline = Instant::now();
        std::thread::sleep(Duration::from_millis(5));
        let err =
            super::grant_program_execute(&policy, &program, sid.0, &mut guards, Some(deadline))
                .expect_err("past deadline");
        assert!(
            matches!(err, super::KernelError::Timeout),
            "deadline must stay Timeout, got {err}"
        );
        assert_eq!(
            super::read_grant_dir_reads(),
            0,
            "a past deadline must not walk the program parent"
        );
        drop(guards);
        assert_eq!(
            super::file_dacl_bytes(&program).expect("dacl after"),
            before,
            "timeout must not leave an execute ACE on the program"
        );
    }

    #[test]
    fn path_is_under_resolved_covers_temp_final_and_short_path() {
        let dir = tempfile::tempdir().expect("temp");
        let given = dir.path();
        let final_path = super::resolved_program_path(given);
        assert!(
            super::path_is_under_resolved(given, &final_path),
            "final path must cover as-given: given={} final={}",
            given.display(),
            final_path.display()
        );
        assert!(
            super::path_is_under_resolved(&final_path, given),
            "as-given must cover final path: given={} final={}",
            given.display(),
            final_path.display()
        );
        if let Some(short) = super::short_path(given) {
            assert!(
                super::path_is_under_resolved(given, &short),
                "8.3 must cover long: given={} short={}",
                given.display(),
                short.display()
            );
            assert!(
                super::path_is_under_resolved(&short, given),
                "long must cover 8.3: given={} short={}",
                given.display(),
                short.display()
            );
        }
    }

    #[test]
    fn wide_dir_contains_missing_child_matches_short_and_long() {
        let dir = tempfile::tempdir().expect("temp");
        let given = dir.path().to_path_buf();
        let Some(short) = super::short_path(&given) else {
            return;
        };
        let long = super::resolved_program_path(&given);
        let short_child = short.join("missing-child.txt");
        let long_child = long.join("missing-child.txt");
        let given_child = given.join("missing-child.txt");
        assert!(
            !short_child.exists() && !long_child.exists() && !given_child.exists(),
            "the child must not exist"
        );
        assert!(
            super::wide_dir_contains(&super::wide_path(&short), &super::wide_path(&long_child)),
            "short dir must contain the long missing child: dir={} child={}",
            short.display(),
            long_child.display()
        );
        assert!(
            super::wide_dir_contains(&super::wide_path(&long), &super::wide_path(&short_child)),
            "long dir must contain the short missing child: dir={} child={}",
            long.display(),
            short_child.display()
        );
        assert!(
            super::wide_dir_contains(&super::wide_path(&given), &super::wide_path(&short_child)),
            "temp dir must contain the short missing child: dir={} child={}",
            given.display(),
            short_child.display()
        );
        assert!(
            super::wide_dir_contains(&super::wide_path(&short), &super::wide_path(&given_child)),
            "short dir must contain the temp missing child: dir={} child={}",
            short.display(),
            given_child.display()
        );
    }

    #[test]
    fn wide_dir_contains_climbed_short_child_is_outside_long_dir() {
        let dir = tempfile::tempdir().expect("temp");
        let given = dir.path().to_path_buf();
        let Some(short) = super::short_path(&given) else {
            return;
        };
        let long = super::resolved_program_path(&given);
        let outside = short.join("..").join("outside.txt");
        let inside = long.join("inside.txt");
        assert!(!inside.exists(), "inside.txt must not exist");
        assert!(
            !super::wide_dir_contains(&super::wide_path(&long), &super::wide_path(&outside)),
            "a short spelling that climbs out must not match the long dir: dir={} child={}",
            long.display(),
            outside.display()
        );
        assert!(
            super::wide_dir_contains(&super::wide_path(&short), &super::wide_path(&inside)),
            "short dir must still contain a missing long child: dir={} child={}",
            short.display(),
            inside.display()
        );
        let stayed = short.join("foo").join("..").join("bar.txt");
        assert!(!stayed.exists(), "foo\\..\\bar must not exist");
        assert!(
            super::wide_dir_contains(&super::wide_path(&long), &super::wide_path(&stayed)),
            "foo\\..\\bar under the directory must still match: dir={} child={}",
            long.display(),
            stayed.display()
        );
    }

    #[test]
    fn wide_dir_contains_verbatim_climb_out_is_outside() {
        let dir = tempfile::tempdir().expect("temp");
        let given = dir.path();
        let shown = given.display().to_string();
        let outside = PathBuf::from(format!(r"\\?\{shown}\..\outside.txt"));
        let inside = PathBuf::from(format!(r"\\?\{shown}\inside.txt"));
        assert!(
            !super::wide_dir_contains(&super::wide_path(given), &super::wide_path(&outside)),
            "a verbatim climb-out must be outside: dir={} child={}",
            given.display(),
            outside.display()
        );
        let cached = super::directory_spellings(&outside);
        let dir_text = super::collapsed_prefix_text(given);
        assert!(
            cached
                .iter()
                .all(|text| !super::path_text_under(&dir_text, text)),
            "a cached spelling put the climb-out back inside: dir={dir_text} spellings={cached:?}"
        );
        let inside_text = inside.display().to_string();
        if inside_text.starts_with(r"\\?\") && !inside_text.contains("..") {
            assert!(!inside.exists(), "inside.txt must not exist");
            assert!(
                super::wide_dir_contains(&super::wide_path(given), &super::wide_path(&inside)),
                "a verbatim child that stays inside must match: dir={} child={}",
                given.display(),
                inside.display()
            );
        }
    }

    #[test]
    fn wide_dir_contains_spelling_opens_once_per_flush() {
        let root = tempfile::tempdir().expect("temp");
        let dir = root.path().join("long spelling cache directory");
        std::fs::create_dir(&dir).expect("dir");
        let Some(short) = super::short_path(&dir) else {
            return;
        };
        let long = super::resolved_program_path(&dir);
        let short_text = super::normalize_win_path(&short);
        let long_text = super::normalize_win_path(&long);
        let given_text = super::normalize_win_path(&dir);
        if short_text == long_text && short_text == given_text {
            return;
        }
        let scope = if long_text != short_text {
            long.clone()
        } else {
            dir.clone()
        };
        let scope_text = super::normalize_win_path(&scope);
        let mut alt: Vec<std::path::PathBuf> = Vec::new();
        for candidate in [short.clone(), dir.clone(), long.clone()] {
            let text = super::normalize_win_path(&candidate);
            if text != scope_text
                && !alt
                    .iter()
                    .any(|have| super::normalize_win_path(have) == text)
            {
                alt.push(candidate);
            }
        }
        assert!(
            !alt.is_empty(),
            "short name differs but every spelling matched the scope"
        );
        let first = alt[0].join("missing-a.txt");
        let second = if alt.len() > 1 {
            alt[1].join("missing-b.txt")
        } else {
            alt[0].join("missing-b.txt")
        };
        let collapsed_under = |dir: &Path, path: &Path| {
            let root = super::normalize_win_path(&super::collapse_win_path(dir));
            let child = super::normalize_win_path(&super::collapse_win_path(path));
            child == root || child.starts_with(&format!("{root}\\"))
        };
        assert!(
            !collapsed_under(&scope, &first) && !collapsed_under(&scope, &second),
            "both files must miss the scope prefix so each one would open it"
        );
        assert!(
            !first.exists() && !second.exists(),
            "the children must not exist"
        );
        let sid = RestrictedSid::isolated(0x5C11).expect("sid");
        let sid_raw = super::sid_bytes(sid.0).expect("sid bytes");
        struct SavedDeferred(Vec<super::DeferredCover>);
        impl Drop for SavedDeferred {
            fn drop(&mut self) {
                let mut list = super::deferred_covers()
                    .lock()
                    .unwrap_or_else(|err| err.into_inner());
                list.clear();
                list.append(&mut self.0);
            }
        }
        let _saved = SavedDeferred({
            let mut list = super::deferred_covers()
                .lock()
                .unwrap_or_else(|err| err.into_inner());
            std::mem::take(&mut *list)
        });
        {
            let mut list = super::deferred_covers()
                .lock()
                .unwrap_or_else(|err| err.into_inner());
            for path in [&first, &second] {
                list.push(super::DeferredCover {
                    path: super::wide_path(path),
                    object_type: super::SE_FILE_OBJECT,
                    revoke_sid: sid_raw.clone(),
                    journal: None,
                });
            }
        }
        let _journal = super::hold_acl_journal_test_lock().expect("journal lock");
        super::reset_directory_spellings_calls();
        let flushed = super::flush_deferred_covers(Some(&super::wide_path(&scope)));
        let opens = super::directory_spellings_calls();
        let left = super::deferred_covers()
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .len();
        assert_eq!(
            opens, 1,
            "two deferred files must open the scope directory once, got {opens}"
        );
        assert_eq!(
            left, 0,
            "both missing files must stay in scope and be dropped"
        );
        flushed.expect("flush");
    }

    #[test]
    fn grant_program_execute_workspace_image_skips_walk_within_one_second() {
        super::reset_read_grant_dir_reads();
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws-grant-cover");
        std::fs::create_dir(&workspace).expect("ws");
        let program = workspace.join("probe.exe");
        let sibling = workspace.join("aaa.dll");
        std::fs::write(&program, b"MZ\0aaa.dll\0").expect("probe");
        std::fs::write(&sibling, b"x").expect("dll");
        let jail_root = super::short_path(&workspace).unwrap_or_else(|| workspace.clone());
        let policy = super::super::process_jail(&jail_root, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token);
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        let before_prog = super::file_dacl_bytes(&program).expect("prog dacl");
        let before_sib = super::file_dacl_bytes(&sibling).expect("sib dacl");
        let before_dir = super::file_dacl_bytes(&workspace).expect("dir dacl");
        super::reset_read_grant_dir_reads();
        super::grant_program_execute(
            &policy,
            &program,
            sid.0,
            &mut guards,
            Some(Instant::now() + Duration::from_secs(1)),
        )
        .expect("workspace image must skip the parent walk");
        assert_eq!(
            super::read_grant_dir_reads(),
            0,
            "cover must skip the walk; 8.3 jail root={} program={}",
            jail_root.display(),
            program.display()
        );
        assert!(
            guards.iter().all(|guard| guard.journal.is_none()),
            "read_tree_covers must not journal the image or an import"
        );
        assert_eq!(
            dacl_acl_bytes(&super::file_dacl_bytes(&program).expect("prog after")),
            dacl_acl_bytes(&before_prog),
            "read_tree_covers must not write an image ACE"
        );
        assert_eq!(
            dacl_acl_bytes(&super::file_dacl_bytes(&sibling).expect("sib after")),
            dacl_acl_bytes(&before_sib),
            "read_tree_covers must not write an import ACE"
        );
        assert_eq!(
            dacl_acl_bytes(&super::file_dacl_bytes(&workspace).expect("dir after")),
            dacl_acl_bytes(&before_dir),
            "cover must skip the directory ACE"
        );
        super::restore_guards(&mut guards).expect("restore");
    }

    #[test]
    fn grant_program_execute_future_deadline_walks_past_32_children() {
        super::reset_read_grant_dir_reads();
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let python = root.path().join("Python311");
        let program = python.join("python.exe");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&python).expect("python");
        std::fs::write(&program, b"MZ").expect("program");
        let sibling = python.join("f0.dll");
        for index in 0..40 {
            std::fs::write(python.join(format!("f{index}.dll")), b"x").expect("dll");
        }
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token);
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        let before_sib = super::file_dacl_bytes(&sibling).expect("sib dacl");
        let before_dir = super::file_dacl_bytes(&python).expect("dir dacl");
        super::grant_program_execute(
            &policy,
            &program,
            sid.0,
            &mut guards,
            Some(Instant::now() + Duration::from_secs(60)),
        )
        .expect("60s deadline must not list");
        assert_eq!(
            super::read_grant_dir_reads(),
            0,
            "a future deadline must not list the program parent"
        );
        let sid_raw = super::sid_bytes(sid.0).expect("sid bytes");
        assert!(
            !super::dacl_has_sid(&sibling, &sid_raw),
            "a non-import sibling must not gain this SID"
        );
        assert!(
            super::dacl_has_sid(&python, &sid_raw),
            "the directory ACE is the container when no cover row exists"
        );
        super::restore_guards(&mut guards).expect("restore");
        assert!(
            !super::dacl_has_sid(&python, &sid_raw),
            "restore must drop the directory ACE"
        );
        assert_eq!(
            dacl_acl_bytes(&super::file_dacl_bytes(&python).expect("dir restored")),
            dacl_acl_bytes(&before_dir),
            "restore must put the directory DACL back"
        );
        assert_eq!(
            dacl_acl_bytes(&super::file_dacl_bytes(&sibling).expect("sib restored")),
            dacl_acl_bytes(&before_sib),
            "restore must leave the non-import sibling unchanged"
        );
    }

    #[test]
    fn grant_program_execute_junction_stamps_resolved_sibling() {
        super::reset_read_grant_dir_reads();
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let outside = root.path().join("Python311");
        let sibling = outside.join("aaa.dll");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&outside).expect("python");
        std::fs::write(outside.join("python.exe"), b"MZ").expect("program");
        std::fs::write(&sibling, b"x").expect("dll");
        let link = workspace.join("py");
        make_dir_junction(&link, &outside);
        let program = link.join("python.exe");
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token);
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        let before_sib = super::file_dacl_bytes(&sibling).expect("dacl");
        let before_dir = super::file_dacl_bytes(&outside).expect("dir dacl");
        super::reset_read_grant_dir_reads();
        super::grant_program_execute(&policy, &program, sid.0, &mut guards, None)
            .expect("grant through junction");
        assert_eq!(
            super::read_grant_dir_reads(),
            0,
            "program parent must not list the resolved python parent"
        );
        let sid_raw = super::sid_bytes(sid.0).expect("sid bytes");
        assert!(
            !super::dacl_has_sid(&sibling, &sid_raw),
            "a non-import sibling must not gain this SID"
        );
        assert!(
            super::dacl_has_sid(&outside, &sid_raw),
            "the directory ACE must land on the resolved parent"
        );
        super::restore_guards(&mut guards).expect("restore");
        assert_eq!(
            dacl_acl_bytes(&super::file_dacl_bytes(&sibling).expect("dacl after restore")),
            dacl_acl_bytes(&before_sib),
            "restore must leave the non-import sibling unchanged"
        );
        assert_eq!(
            dacl_acl_bytes(&super::file_dacl_bytes(&outside).expect("dir after restore")),
            dacl_acl_bytes(&before_dir),
            "restore must drop the directory ACE on the resolved parent"
        );
    }

    #[test]
    fn grant_program_execute_timeout_restores_a_stamped_sibling() {
        super::reset_read_grant_dir_reads();
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let python = root.path().join("Python311");
        let program = python.join("python.exe");
        let sibling = python.join("aaa.dll");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&python).expect("python");
        std::fs::write(&sibling, b"x").expect("dll");
        std::fs::write(&program, b"MZ").expect("program");
        for index in 0..8 {
            std::fs::write(python.join(format!("z{index}.dll")), b"x").expect("dll");
        }
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token);
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        let before_sib = super::file_dacl_bytes(&sibling).expect("dacl");
        let before_exe = super::file_dacl_bytes(&program).expect("exe dacl");
        super::grant_program_execute(
            &policy,
            &program,
            sid.0,
            &mut guards,
            Some(Instant::now() + Duration::from_secs(60)),
        )
        .expect("grant returns before timeout restore");
        assert_eq!(
            super::grant_child_stamps(),
            0,
            "the stamp hook must not fire"
        );
        super::reset_read_grant_dir_reads();
        super::restore_timeout_guards(&mut guards).expect("restore");
        assert_eq!(
            super::read_grant_dir_reads(),
            0,
            "timeout restore must not list"
        );
        assert_eq!(
            dacl_acl_bytes(&super::file_dacl_bytes(&sibling).expect("dacl after")),
            dacl_acl_bytes(&before_sib),
            "a non-import sibling must stay unchanged"
        );
        assert_eq!(
            dacl_acl_bytes(&super::file_dacl_bytes(&program).expect("exe after")),
            dacl_acl_bytes(&before_exe),
            "timeout must restore the program DACL"
        );
    }

    #[test]
    fn grant_program_execute_timeout_restore_does_not_list_unstamped_siblings() {
        super::reset_read_grant_dir_reads();
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let python = root.path().join("Python311");
        let program = python.join("python.exe");
        let sibling = python.join("aaa.dll");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&python).expect("python");
        std::fs::write(&sibling, b"x").expect("dll");
        std::fs::write(&program, b"MZ").expect("program");
        for pack in 0..8 {
            let dir = python.join("Lib").join(format!("p{pack:02}"));
            std::fs::create_dir_all(&dir).expect("pack");
            for file in 0..20 {
                std::fs::write(dir.join(format!("m{file:02}.py")), b"x").expect("mod");
            }
        }
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token);
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        super::reset_read_grant_dir_reads();
        super::grant_program_execute(&policy, &program, sid.0, &mut guards, None).expect("grant");
        assert_eq!(
            super::read_grant_dir_reads(),
            0,
            "grant must not list the unstamped Lib tree"
        );
        super::reset_read_grant_dir_reads();
        super::restore_timeout_guards(&mut guards).expect("restore");
        assert_eq!(
            super::read_grant_dir_reads(),
            0,
            "timeout restore must not walk unstamped Python siblings"
        );
        super::forget_timeout_test_journals(&mut guards);
    }

    #[test]
    fn restore_timeout_guards_skips_execute_stamps_and_restores_dest_deny() {
        super::reset_read_grant_dir_reads();
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let python = root.path().join("Python311");
        let program = python.join("python.exe");
        let sibling = python.join("aaa.dll");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&python).expect("python");
        std::fs::write(workspace.join(".env"), b"SECRET=1\n").expect("env");
        std::fs::write(python.join(".env"), b"SECRET=1\n").expect("python env");
        std::fs::write(&sibling, b"x").expect("dll");
        std::fs::write(&program, b"MZ").expect("program");
        let created = workspace.join("out");
        let traverse = workspace.join("hop");
        std::fs::create_dir_all(&created).expect("create-files dir");
        std::fs::create_dir_all(&traverse).expect("traverse dir");
        for index in 0..8 {
            std::fs::write(python.join(format!("z{index}.dll")), b"x").expect("dll");
        }
        std::thread::sleep(Duration::from_millis(1100));
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token);
        let sid = RestrictedSid::new().expect("sid");
        let env = workspace.join(".env");
        let python_env = python.join(".env");
        let before_env = super::file_dacl_bytes(&env).expect("env dacl");
        let before_sib = super::file_dacl_bytes(&sibling).expect("sib dacl");
        let before_created = super::file_dacl_bytes(&created).expect("create-files dacl");
        let before_traverse = super::file_dacl_bytes(&traverse).expect("traverse dacl");
        let mut guards = Vec::new();
        guards.push(super::deny_dest_ace(&env, sid.0).expect("dest-deny"));
        guards.push(super::deny_dest_ace(&python_env, sid.0).expect("python dest-deny"));
        guards.push(
            super::set_create_dir_aces(&created, sid.0, super::CREATE_IN_DIR)
                .expect("create-files"),
        );
        guards.push(
            super::set_security_aces(
                &super::wide_path(&traverse),
                super::SE_FILE_OBJECT,
                sid.0,
                &[(
                    super::TRAVERSE_ONLY,
                    super::GRANT_ACCESS,
                    super::NO_INHERITANCE,
                )],
                false,
                None,
            )
            .expect("traverse"),
        );
        assert_ne!(
            dacl_acl_bytes(&super::file_dacl_bytes(&env).expect("env after deny")),
            dacl_acl_bytes(&before_env),
            "dest-deny must change the workspace .env DACL"
        );
        assert!(
            dacl_has_deny_ace(&python_env, sid.0),
            "dest-deny must land on a file under the program parent"
        );
        assert_ne!(
            dacl_acl_bytes(&super::file_dacl_bytes(&created).expect("create-files after grant")),
            dacl_acl_bytes(&before_created),
            "create-files must change the directory DACL"
        );
        assert_ne!(
            dacl_acl_bytes(&super::file_dacl_bytes(&traverse).expect("traverse after grant")),
            dacl_acl_bytes(&before_traverse),
            "traverse must change the directory DACL"
        );
        super::grant_program_execute(&policy, &program, sid.0, &mut guards, None).expect("grant");
        let sid_raw = super::sid_bytes(sid.0).expect("sid bytes");
        assert!(
            !super::dacl_has_sid(&sibling, &sid_raw),
            "a non-import sibling must not gain this SID"
        );
        super::reset_read_grant_dir_reads();
        super::restore_timeout_guards(&mut guards).expect("restore");
        assert_eq!(
            super::read_grant_dir_reads(),
            0,
            "timeout restore must not walk unstamped siblings"
        );
        assert_eq!(
            dacl_acl_bytes(&super::file_dacl_bytes(&env).expect("env after restore")),
            dacl_acl_bytes(&before_env),
            "timeout must restore dest-deny DACLs"
        );
        assert!(
            !dacl_has_deny_ace(&python_env, sid.0),
            "timeout must drop dest-deny on a file under the program parent"
        );
        assert_eq!(
            dacl_acl_bytes(&super::file_dacl_bytes(&sibling).expect("sib after restore")),
            dacl_acl_bytes(&before_sib),
            "timeout must not leave an execute ACE on a non-import sibling"
        );
        assert!(
            !super::dacl_has_sid(&sibling, &sid_raw),
            "timeout must not leave this SID on a non-import sibling"
        );
        assert!(
            !super::dacl_has_sid(&created, &sid_raw),
            "timeout must drop the create-files GRANT for this SID"
        );
        assert!(
            !super::dacl_has_sid(&traverse, &sid_raw),
            "timeout must drop the traverse GRANT for this SID"
        );
        super::forget_timeout_test_journals(&mut guards);

        let stamped_root = tempfile::tempdir().expect("stamped");
        let stamped = stamped_root.path().join("tree");
        std::fs::create_dir(&stamped).expect("tree");
        let files = ["a.txt", "b.txt", "c.txt"];
        for name in files {
            std::fs::write(stamped.join(name), b"x").expect(name);
        }
        let before_files: Vec<_> = files
            .iter()
            .map(|name| super::file_dacl_bytes(&stamped.join(name)).expect("dacl"))
            .collect();
        struct ClearHook;
        impl Drop for ClearHook {
            fn drop(&mut self) {
                super::set_grant_timeout_after_stamps(None);
            }
        }
        let _clear = ClearHook;
        super::set_grant_timeout_after_stamps(Some(1));
        let mut partial = Vec::new();
        let err = super::set_directory_read_aces(&stamped, sid.0, &[], &mut partial)
            .expect_err("stamp hook");
        assert!(
            matches!(err, super::KernelError::Timeout),
            "stamp hook must stay Timeout, got {err}"
        );
        assert_eq!(super::grant_child_stamps(), 1, "one child must be stamped");
        let stamped_count = files
            .iter()
            .filter(|name| super::dacl_has_sid(&stamped.join(name), &sid_raw))
            .count();
        assert_eq!(
            stamped_count, 1,
            "exactly one existing file gained this SID"
        );
        super::reset_read_grant_dir_reads();
        super::restore_timeout_guards(&mut partial).expect("stamp restore");
        assert_eq!(
            super::read_grant_dir_reads(),
            0,
            "timeout restore must not list the unstamped files"
        );
        for (index, name) in files.iter().enumerate() {
            assert_eq!(
                dacl_acl_bytes(&super::file_dacl_bytes(&stamped.join(name)).expect("restored")),
                dacl_acl_bytes(&before_files[index]),
                "{name} must match its pre-grant DACL"
            );
        }
        super::forget_timeout_test_journals(&mut partial);
    }

    #[test]
    fn grant_program_execute_import_scan_second_restore_drops_the_sid() {
        let _lock = super::hold_acl_journal_test_lock().expect("journal lock");
        super::reset_read_grant_dir_reads();
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let python = root.path().join("Python311");
        let program = python.join("python.exe");
        let sibling = python.join("aaa.dll");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&python).expect("python");
        std::fs::write(&program, b"MZ\0aaa.dll\0").expect("program");
        std::fs::write(&sibling, b"x").expect("dll");
        // A file created this second is born into the allow, and the
        // directory pop removes that ACE.
        std::thread::sleep(Duration::from_millis(1100));
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token);
        let sid = RestrictedSid::new().expect("sid");
        let sid_raw = super::sid_bytes(sid.0).expect("sid bytes");
        let before = super::file_dacl_bytes(&sibling).expect("dacl");
        let mut first = Vec::new();
        super::grant_program_execute(&policy, &program, sid.0, &mut first, None).expect("first");
        assert_eq!(
            super::read_grant_dir_reads(),
            0,
            "import scan must not list"
        );
        assert_ne!(
            dacl_acl_bytes(&super::file_dacl_bytes(&sibling).expect("after first")),
            dacl_acl_bytes(&before),
            "aaa.dll must be granted when the image names it"
        );
        let after_dir = super::file_dacl_bytes(&python).expect("dir");
        let mut second = Vec::new();
        super::grant_program_execute(&policy, &program, sid.0, &mut second, None).expect("second");
        assert_eq!(
            dacl_acl_bytes(&super::file_dacl_bytes(&python).expect("dir after second")),
            dacl_acl_bytes(&after_dir),
            "inherited_allow_covers must not write a second directory ACE"
        );
        assert!(
            second
                .iter()
                .any(|guard| guard.object_type == super::INHERIT_HOLD),
            "the second jail must push a cover row"
        );
        super::restore_timeout_guards(&mut first).expect("first restore");
        assert!(
            super::dacl_has_sid(&sibling, &sid_raw),
            "the second jail's row must keep the import ACE"
        );
        super::restore_timeout_guards(&mut second).expect("second restore");
        assert!(
            !super::dacl_has_sid(&sibling, &sid_raw),
            "the last restore must drop the import ACE"
        );
        assert_eq!(
            dacl_acl_bytes(&super::file_dacl_bytes(&sibling).expect("final")),
            dacl_acl_bytes(&before),
            "the import DACL must match the pre-grant bytes"
        );
        for guard in first.iter().chain(second.iter()) {
            if let Some(path) = &guard.journal {
                assert!(
                    !path.exists(),
                    "parked journal was not forgotten: {}",
                    path.display()
                );
            }
        }
    }

    #[test]
    fn grant_program_execute_import_keeps_a_live_read_root_stamp() {
        let _lock = super::hold_acl_journal_test_lock().expect("journal lock");
        super::reset_read_grant_dir_reads();
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let python = root.path().join("Python311");
        let program = python.join("python.exe");
        let sibling = python.join("aaa.dll");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&python).expect("python");
        std::fs::write(&program, b"MZ\0aaa.dll\0").expect("program");
        std::fs::write(&sibling, b"x").expect("dll");
        std::thread::sleep(Duration::from_millis(1100));
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token);
        let sid = RestrictedSid::new().expect("sid");
        let sid_raw = super::sid_bytes(sid.0).expect("sid bytes");
        let before = super::file_dacl_bytes(&sibling).expect("dacl");
        let mut read_guards = Vec::new();
        super::set_directory_read_aces(&python, sid.0, &[], &mut read_guards).expect("stamp");
        assert!(
            super::dacl_has_sid(&sibling, &sid_raw),
            "the read root must stamp aaa.dll"
        );
        let mut program_guards = Vec::new();
        super::grant_program_execute(&policy, &program, sid.0, &mut program_guards, None)
            .expect("import");
        assert!(
            program_guards
                .iter()
                .any(|guard| guard.object_type == super::INHERIT_HOLD),
            "inherited_allow_covers must push a row"
        );
        assert!(
            program_guards
                .iter()
                .all(|guard| guard.object_type != super::FILE_NO_PROPAGATE),
            "inherited_allow_covers must not write a directory ACE"
        );
        let import = program_guards.iter().find(|guard| {
            super::normalize_win_path(&super::units_to_path(&guard.path))
                == super::normalize_win_path(&sibling)
        });
        assert!(
            import.is_some_and(|guard| guard.journal.is_some()),
            "the import must be journaled while the read-root row is live"
        );
        super::restore_timeout_guards(&mut program_guards).expect("program timeout");
        assert!(
            super::dacl_has_sid(&sibling, &sid_raw),
            "program timeout must not remove the read-root stamp"
        );
        super::reset_read_grant_dir_reads();
        super::restore_timeout_guards(&mut read_guards).expect("read timeout");
        assert_eq!(
            super::read_grant_dir_reads(),
            0,
            "read-root timeout must not list"
        );
        assert_eq!(
            dacl_acl_bytes(&super::file_dacl_bytes(&sibling).expect("final")),
            dacl_acl_bytes(&before),
            "the last read-root pop must restore aaa.dll"
        );
    }

    #[test]
    fn read_root_timeout_keeps_a_live_import_journal() {
        let _lock = super::hold_acl_journal_test_lock().expect("journal lock");
        super::reset_read_grant_dir_reads();
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let python = root.path().join("Python311");
        let program = python.join("python.exe");
        let sibling = python.join("aaa.dll");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&python).expect("python");
        std::fs::write(&program, b"MZ\0aaa.dll\0").expect("program");
        std::fs::write(&sibling, b"x").expect("dll");
        std::thread::sleep(Duration::from_millis(1100));
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token);
        let sid = RestrictedSid::new().expect("sid");
        let sid_raw = super::sid_bytes(sid.0).expect("sid bytes");
        let before = super::file_dacl_bytes(&sibling).expect("dacl");
        let mut read_guards = Vec::new();
        super::set_directory_read_aces(&python, sid.0, &[], &mut read_guards).expect("stamp");
        let mut program_guards = Vec::new();
        super::grant_program_execute(&policy, &program, sid.0, &mut program_guards, None)
            .expect("import");
        super::restore_timeout_guards(&mut read_guards).expect("read timeout");
        assert!(
            super::dacl_has_sid(&sibling, &sid_raw),
            "a live import journal must keep the stamp"
        );
        super::restore_timeout_guards(&mut program_guards).expect("program timeout");
        assert_eq!(
            dacl_acl_bytes(&super::file_dacl_bytes(&sibling).expect("final")),
            dacl_acl_bytes(&before),
            "the import restore must drop the ACE once the row is gone"
        );
    }

    #[test]
    fn outer_read_root_pop_keeps_an_inner_file() {
        let _lock = super::hold_acl_journal_test_lock().expect("journal lock");
        super::reset_read_grant_dir_reads();
        let root = tempfile::tempdir().expect("temp");
        let python = root.path().join("Python311");
        let lib = python.join("Lib");
        let file = lib.join("encodings.py");
        std::fs::create_dir_all(&lib).expect("lib");
        std::fs::write(&file, b"x").expect("file");
        std::thread::sleep(Duration::from_millis(1100));
        let sid = RestrictedSid::new().expect("sid");
        let sid_raw = super::sid_bytes(sid.0).expect("sid bytes");
        let before = super::file_dacl_bytes(&file).expect("dacl");
        let mut outer = Vec::new();
        super::set_directory_read_aces(&python, sid.0, &[], &mut outer).expect("outer");
        let mut inner = Vec::new();
        super::set_directory_read_aces(&lib, sid.0, &[], &mut inner).expect("inner");
        assert!(
            super::dacl_has_sid(&file, &sid_raw),
            "the file must be stamped"
        );
        super::reset_read_grant_dir_reads();
        super::restore_timeout_guards(&mut outer).expect("outer pop");
        assert_eq!(super::read_grant_dir_reads(), 0, "outer pop must not list");
        assert!(
            super::dacl_has_sid(&file, &sid_raw),
            "the inner row must keep the file"
        );
        super::reset_read_grant_dir_reads();
        super::restore_timeout_guards(&mut inner).expect("inner pop");
        assert_eq!(super::read_grant_dir_reads(), 0, "inner pop must not list");
        assert_eq!(
            dacl_acl_bytes(&super::file_dacl_bytes(&file).expect("final")),
            dacl_acl_bytes(&before),
            "the inner pop must restore the file"
        );
    }

    #[test]
    fn workspace_program_writes_no_import_journal() {
        let _lock = super::hold_acl_journal_test_lock().expect("journal lock");
        super::reset_read_grant_dir_reads();
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        std::fs::create_dir(&workspace).expect("ws");
        let program = workspace.join("probe.exe");
        let sibling = workspace.join("aaa.dll");
        let plain = workspace.join("plain.txt");
        std::fs::write(&program, b"MZ\0aaa.dll\0").expect("probe");
        std::fs::write(&sibling, b"dll").expect("dll");
        std::fs::write(&plain, b"plain").expect("plain");
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token);
        let sid = RestrictedSid::new().expect("sid");
        let mut root_guards = Vec::new();
        super::grant_package_root(&policy, &workspace, sid.0, &mut root_guards).expect("propagate");
        let mut stamps = Vec::new();
        super::set_directory_read_aces(&workspace, sid.0, &[], &mut stamps).expect("stamp");
        let before_sib = super::file_dacl_bytes(&sibling).expect("sib");
        let before_plain = super::file_dacl_bytes(&plain).expect("plain");
        let sid_raw = super::sid_bytes(sid.0).expect("sid bytes");
        assert!(
            super::dacl_has_sid(&sibling, &sid_raw),
            "cover must allow aaa.dll"
        );
        assert!(
            super::dacl_has_sid(&plain, &sid_raw),
            "cover must allow plain.txt"
        );
        super::reset_read_grant_dir_reads();
        let mut program_guards = Vec::new();
        super::grant_program_execute(&policy, &program, sid.0, &mut program_guards, None)
            .expect("workspace program");
        assert_eq!(
            super::read_grant_dir_reads(),
            0,
            "workspace program must not list"
        );
        assert_eq!(program_guards.len(), 1, "only the cover row is new");
        assert_eq!(program_guards[0].object_type, super::INHERIT_HOLD);
        assert!(program_guards[0].journal.is_none(), "no import journal");
        assert_eq!(
            dacl_acl_bytes(&super::file_dacl_bytes(&sibling).expect("sib after")),
            dacl_acl_bytes(&before_sib),
            "read_tree_covers must not write an import ACE"
        );
        super::restore_timeout_guards(&mut program_guards).expect("program timeout");
        assert_eq!(
            dacl_acl_bytes(&super::file_dacl_bytes(&sibling).expect("sib kept")),
            dacl_acl_bytes(&before_sib),
            "program timeout must not remove the covered import"
        );
        assert_eq!(
            dacl_acl_bytes(&super::file_dacl_bytes(&plain).expect("plain kept")),
            dacl_acl_bytes(&before_plain),
            "program timeout must not remove the covered file"
        );
        super::restore_timeout_guards(&mut stamps).expect("stamps");
        drop(root_guards);
    }

    #[test]
    fn prepare_reexec_timeout_restores_dest_deny() {
        super::reset_read_grant_dir_reads();
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let python = root.path().join("Python311");
        let program = python.join("python.exe");
        let sibling = python.join("aaa.dll");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&python).expect("python");
        std::fs::write(workspace.join(".env"), b"SECRET=1\n").expect("env");
        std::fs::write(&sibling, b"x").expect("dll");
        std::fs::write(&program, b"MZ").expect("program");
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token);
        assert!(
            policy
                .dest_denies()
                .iter()
                .any(|deny| deny.path.ends_with(".env")),
            "workspace .env must be dest-denied"
        );
        let env = workspace.join(".env");
        let before_env = super::file_dacl_bytes(&env).expect("env dacl");
        let before_sib = super::file_dacl_bytes(&sibling).expect("sib dacl");
        let deadline = Instant::now();
        std::thread::sleep(Duration::from_millis(5));
        let err = match super::prepare_reexec(&policy, &program, Some(deadline)) {
            Err(err) => err,
            Ok(_) => panic!("past deadline must not finish prepare_reexec"),
        };
        assert!(
            matches!(err, super::KernelError::Timeout),
            "deadline must stay Timeout after dest-deny, got {err}"
        );
        assert_eq!(
            dacl_acl_bytes(&super::file_dacl_bytes(&env).expect("env after")),
            dacl_acl_bytes(&before_env),
            "timeout must restore dest-deny DACLs"
        );
        assert_eq!(
            dacl_acl_bytes(&super::file_dacl_bytes(&sibling).expect("sib after")),
            dacl_acl_bytes(&before_sib),
            "timeout must restore program-parent DACLs"
        );
    }

    struct ClearStampHook;

    impl Drop for ClearStampHook {
        fn drop(&mut self) {
            super::set_grant_timeout_after_stamps(None);
        }
    }

    /// `Some(0)` times out inside the read-root walk before `read_grant_dir`.
    /// `prepare_reexec` must restore that partial without listing.
    #[test]
    fn prepare_reexec_read_root_timeout_does_not_list() {
        super::reset_read_grant_dir_reads();
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let extra = root.path().join("read-root");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&extra).expect("extra");
        let child = extra.join("f0.txt");
        std::fs::write(&child, b"x").expect("file");
        std::fs::write(extra.join("f1.txt"), b"y").expect("file");
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root(&extra)
            .expect("read root");
        let before_dir = super::file_dacl_bytes(&extra).expect("dir dacl");
        let before_file = super::file_dacl_bytes(&child).expect("file dacl");
        super::reset_read_grant_dir_reads();
        super::set_grant_timeout_after_stamps(Some(0));
        let _clear = ClearStampHook;
        let program = PathBuf::from(std::env::var_os("SystemRoot").expect("SystemRoot"))
            .join("System32")
            .join("cmd.exe");
        let err = match super::prepare_reexec(&policy, &program, None) {
            Err(err) => err,
            Ok(_) => panic!("read-root timeout must not finish prepare_reexec"),
        };
        assert!(
            matches!(err, super::KernelError::Timeout),
            "read-root timeout must stay Timeout, got {err}"
        );
        assert_eq!(
            super::read_grant_dir_reads(),
            0,
            "prepare_reexec timeout must not list the read root"
        );
        assert_eq!(
            dacl_acl_bytes(&super::file_dacl_bytes(&extra).expect("dir after")),
            dacl_acl_bytes(&before_dir),
            "timeout restore must put the read-root directory DACL back"
        );
        assert_eq!(
            dacl_acl_bytes(&super::file_dacl_bytes(&child).expect("file after")),
            dacl_acl_bytes(&before_file),
            "timeout must not leave a child ACE"
        );
    }

    /// `Some(1)` passes the checks before the walk, then times out after
    /// one child stamp. The grant lists once. Restore must not list again.
    #[test]
    fn prepare_network_blocked_read_root_timeout_lists_once() {
        super::reset_read_grant_dir_reads();
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let extra = root.path().join("read-root");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(&extra).expect("extra");
        let child0 = extra.join("f0.txt");
        let child1 = extra.join("f1.txt");
        std::fs::write(&child0, b"x").expect("file");
        std::fs::write(&child1, b"y").expect("file");
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root(&extra)
            .expect("read root");
        let before0 = super::file_dacl_bytes(&child0).expect("f0 dacl");
        let before1 = super::file_dacl_bytes(&child1).expect("f1 dacl");
        super::reset_read_grant_dir_reads();
        super::set_grant_timeout_after_stamps(Some(1));
        let _clear = ClearStampHook;
        let err = match super::prepare_network_blocked(&policy) {
            Err(err) => err,
            Ok(_) => panic!("read-root timeout must not finish prepare_network_blocked"),
        };
        assert!(
            matches!(err, super::KernelError::Timeout),
            "read-root timeout must stay Timeout, got {err}"
        );
        assert_eq!(
            super::read_grant_dir_reads(),
            1,
            "prepare_network_blocked timeout must not list the read root again"
        );
        assert_eq!(super::grant_child_stamps(), 1, "one child must be stamped");
        assert_eq!(
            dacl_acl_bytes(&super::file_dacl_bytes(&child0).expect("f0 after")),
            dacl_acl_bytes(&before0),
            "timeout must restore the first child DACL"
        );
        assert_eq!(
            dacl_acl_bytes(&super::file_dacl_bytes(&child1).expect("f1 after")),
            dacl_acl_bytes(&before1),
            "timeout must restore the second child DACL"
        );
    }

    #[test]
    fn inherit_hold_drop_clears_the_next_file_when_one_delete_fails() {
        let _lock = super::hold_acl_journal_test_lock().expect("journal lock");
        let root = tempfile::tempdir().expect("temp");
        let dir = root.path().join("pkg");
        std::fs::create_dir(&dir).expect("dir");
        let gone = dir.join("gone.dll");
        let keep = dir.join("keep.dll");
        std::fs::write(&gone, b"a").expect("gone");
        std::fs::write(&keep, b"b").expect("keep");
        let sid = RestrictedSid::new().expect("sid");
        let sid_raw = super::sid_bytes(sid.0).expect("sid bytes");
        let hold = super::push_inherit_hold(&dir, sid.0).expect("hold");
        let mut gone_guard = super::set_acl_entry(
            &gone,
            sid.0,
            super::FILE_READ_EXECUTE,
            super::GRANT_ACCESS,
            super::NO_INHERITANCE,
        )
        .expect("gone ace");
        let mut keep_guard = super::set_acl_entry(
            &keep,
            sid.0,
            super::FILE_READ_EXECUTE,
            super::GRANT_ACCESS,
            super::NO_INHERITANCE,
        )
        .expect("keep ace");
        assert!(
            super::dacl_has_sid(&keep, &sid_raw),
            "keep.dll must be granted"
        );
        let gone_journal = gone_guard.journal.clone().expect("gone journal");
        let keep_journal = keep_guard.journal.clone().expect("keep journal");
        gone_guard.restore().expect("park gone");
        keep_guard.restore().expect("park keep");
        std::fs::remove_file(&gone).expect("delete gone.dll");
        drop(gone_guard);
        drop(keep_guard);
        drop(hold);
        assert!(
            !super::dacl_has_sid(&keep, &sid_raw),
            "the second file kept the package SID after the sentinel drop"
        );
        assert!(
            !gone_journal.exists(),
            "a missing import journal must be forgotten"
        );
        assert!(
            !keep_journal.exists(),
            "the cleared import journal must be forgotten"
        );
        assert!(
            !super::cover_row_contains(&super::wide_path(&keep), &sid_raw),
            "the dropped sentinel must not put the cover row back"
        );
    }

    #[test]
    fn token_read_root_after_unwalked_stamps_that_directory() {
        super::reset_read_grant_dir_reads();
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let lib = root.path().join("Lib");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(lib.join("encodings")).expect("lib");
        std::fs::write(lib.join("encodings").join("plain.txt"), b"x").expect("file");
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root_unwalked(&lib)
            .expect("mark")
            .with_read_root(&lib)
            .expect("stamp");
        assert!(
            super::read_grant_dir_reads() > 0,
            "with_read_root did not stamp the directory it cleared"
        );
        super::reset_read_grant_dir_reads();
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        super::grant_package_read(&policy, &lib, sid.0, &mut guards)
            .expect("cleared mark must not fail closed");
        assert!(
            super::read_grant_dir_reads() > 0,
            "grant_package_read skipped the cleared directory"
        );
        drop(guards);
    }

    #[test]
    fn token_parent_preflight_lists_an_unwalked_child() {
        super::reset_read_grant_dir_reads();
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let python = root.path().join("Python311");
        let lib = python.join("Lib");
        std::fs::create_dir_all(&workspace).expect("ws");
        std::fs::create_dir_all(lib.join("encodings")).expect("lib");
        std::fs::write(lib.join("plain.txt"), b"x").expect("file");
        super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root_unwalked(&lib)
            .expect("mark")
            .with_read_root(&python)
            .expect("parent preflight");
        assert_eq!(
            super::read_grant_dir_reads(),
            3,
            "parent preflight skipped the nested unwalked Lib"
        );
    }

    #[test]
    fn token_unwalked_system32_grant_does_not_list() {
        super::reset_read_grant_dir_reads();
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        std::fs::create_dir_all(&workspace).expect("ws");
        let system_root = std::env::var_os("SystemRoot").expect("SystemRoot");
        let system32 = PathBuf::from(system_root).join("System32");
        let policy = super::super::process_jail(&workspace, std::iter::empty::<&Path>())
            .expect("jail")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root_unwalked(&system32)
            .expect("mark System32");
        super::reset_read_grant_dir_reads();
        let sid = RestrictedSid::new().expect("sid");
        let mut guards = Vec::new();
        super::grant_package_read(&policy, &system32, sid.0, &mut guards)
            .expect("System32 stays readable");
        assert!(guards.is_empty(), "System32 grant wrote an ACE");
        assert_eq!(super::read_grant_dir_reads(), 0, "System32 was listed");
        drop(guards);
    }

    #[test]
    fn system32_read_root_is_not_walked() {
        let root = std::env::var_os("SystemRoot").expect("SystemRoot");
        let system32 = PathBuf::from(root).join("System32");
        let ws = tempfile::TempDir::new().expect("ws");
        super::reset_read_grant_dir_reads();
        let policy =
            super::super::process_jail(ws.path(), std::iter::empty::<&Path>()).expect("workspace");
        policy
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root(&system32)
            .expect("System32 stays a read root without a walk");
        assert_eq!(
            super::read_grant_dir_reads(),
            0,
            "System32 read root walked existing files"
        );
    }

    #[test]
    fn token_read_root_stamps_a_tree_past_the_old_cap() {
        let ws = tempfile::TempDir::new().expect("ws");
        let held = tempfile::TempDir::new().expect("files");
        let root = held.path().join("stamp-budget");
        std::fs::create_dir(&root).expect("root");
        let count = super::READ_GRANT_WALK_LIMIT + 1;
        for index in 0..count {
            std::fs::File::create(root.join(format!("f{index}"))).expect("file");
        }
        // The preflight lists every file and does not write an ACE.
        // A token child reading one nested file is
        // windows_jail_read_root_reads_nested_file. Writing an ACE on
        // every file here made the other Windows jail tests miss their
        // deadline.
        super::reset_read_grant_dir_reads();
        super::super::process_jail(ws.path(), std::iter::empty::<&Path>())
            .expect("workspace")
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root(&root)
            .expect("a token read root walks past 65536 files");
        assert!(
            super::read_grant_dir_reads() > 0,
            "the token preflight did not walk the tree"
        );
    }

    #[test]
    fn read_root_past_depth_limit_names_the_directory() {
        let ws = tempfile::TempDir::new().expect("ws");
        let held = tempfile::TempDir::new().expect("files");
        let root = held.path().join("stamp-depth");
        std::fs::create_dir(&root).expect("root");
        let mut cursor = root.clone();
        for _ in 0..super::READ_GRANT_DEPTH_LIMIT {
            cursor.push("d");
            std::fs::create_dir(&cursor).expect("nested");
        }
        std::fs::write(cursor.join("f.txt"), b"x").expect("file");
        let policy =
            super::super::process_jail(ws.path(), std::iter::empty::<&Path>()).expect("workspace");
        let err = policy
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root(&root)
            .expect_err("depth limit must fail before a child can start");
        let text = err.to_string();
        assert!(text.contains("stamp-depth"), "{text}");
        assert!(text.contains("depth limit"), "{text}");
    }

    #[test]
    fn read_root_unlistable_child_is_not_a_full_grant() {
        let ws = tempfile::TempDir::new().expect("ws");
        let held = tempfile::TempDir::new().expect("files");
        let root = held.path().join("stamp-list");
        let blocked = root.join("blocked");
        std::fs::create_dir_all(&blocked).expect("blocked");
        std::fs::write(blocked.join("secret.txt"), b"x").expect("file");
        // An elevated token still lists a directory after `icacls /deny`.
        // A share-none handle makes `read_dir` fail for that token too.
        let _hold = hold_directory_exclusive(&blocked);
        assert!(
            std::fs::read_dir(&blocked).is_err(),
            "fixture must hide the child listing"
        );
        let policy =
            super::super::process_jail(ws.path(), std::iter::empty::<&Path>()).expect("workspace");
        let err = policy
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root(&root)
            .expect_err("unlistable child must not look like a full grant");
        let text = err.to_string();
        assert!(text.contains("stamp-list"), "{text}");
        assert!(text.contains("cannot list"), "{text}");
    }

    #[test]
    fn revoke_skips_a_file_that_disappeared() {
        let missing = Path::new(r"C:\no-such-workpen-revoke\locked.dll.");
        assert!(
            super::skip_revoke_reparse(missing).expect("a gone file is not a revoke error"),
            "nothing left to revoke"
        );
    }

    #[test]
    fn unreadable_file_fails_a_strict_read_root() {
        let root = Path::new(r"C:\stamp-stat");
        let missing = root.join("hidden.txt");
        let err = super::skip_reparse(&missing, root, true).expect_err("stat");
        let text = err.to_string();
        assert!(text.contains("cannot stat"), "{text}");
        assert!(text.contains("hidden.txt"), "{text}");
        assert!(text.contains("stamp-stat"), "{text}");
        assert!(
            super::skip_reparse(&missing, root, false).expect("loose walk skips"),
            "a non-strict walk still skips a path it cannot stat"
        );
    }

    fn hold_directory_exclusive(dir: &Path) -> super::CloseOnDrop {
        let wide = super::wide_path(dir);
        let handle = unsafe {
            super::CreateFileW(
                wide.as_ptr(),
                super::FILE_LIST_DIRECTORY,
                0,
                std::ptr::null_mut(),
                super::OPEN_EXISTING,
                super::FILE_FLAG_BACKUP_SEMANTICS,
                std::ptr::null_mut(),
            )
        };
        assert!(
            !handle.is_null() && handle != super::INVALID_HANDLE_VALUE,
            "exclusive directory open win32 {}",
            unsafe { super::GetLastError() }
        );
        super::CloseOnDrop(handle)
    }

    #[test]
    fn read_root_accepts_three_nested_existing_files() {
        let ws = tempfile::TempDir::new().expect("ws");
        let root = ws.path().join("stamp-nested");
        let nested = root.join("a").join("b");
        std::fs::create_dir_all(&nested).expect("nested");
        std::fs::write(nested.join("c.txt"), b"NESTED").expect("file");
        super::reset_read_grant_dir_reads();
        let policy =
            super::super::process_jail(ws.path(), std::iter::empty::<&Path>()).expect("workspace");
        policy
            .with_windows_backend(crate::WindowsBackend::Token)
            .with_read_root(&root)
            .expect("a token read root walks nested files");
        assert!(
            super::read_grant_dir_reads() > 0,
            "a user directory was not walked"
        );
    }

    #[test]
    fn deny_dest_aces_rolls_back_on_second_path_error() {
        let dir = tempfile::TempDir::new().expect("ws");
        let first = dir.path().join("a.env");
        let second = dir.path().join("b.env");
        std::fs::write(&first, "1").expect("first");
        std::fs::write(&second, "2").expect("second");
        let sid = RestrictedSid::new().expect("sid");
        fail_next_ace_on(second.clone());
        let err = match deny_dest_aces(&[first.clone(), second], sid.0) {
            Err(err) => err,
            Ok(_) => panic!("second ACE must fail"),
        };
        assert!(
            matches!(err, KernelError::Apply(_)),
            "mid-loop ACE fail is Apply: {err}"
        );
        assert!(
            !dacl_has_deny_ace(&first, sid.0),
            "first dest must not keep a leftover DENY ACE after rollback"
        );
        drop(sid);
    }

    #[test]
    fn msys_install_key_for_program_files_git() {
        let mut path: Vec<u16> =
            std::ffi::OsStr::new(r"\\?\C:\Program Files\Git\usr\bin\msys-2.0.dll")
                .encode_wide()
                .collect();
        normalize_msys_install_path(&mut path);
        let hash = hash_path_name(0, &path);
        assert_eq!(format!("{hash:016x}"), "1888ae32e00d56aa");
    }

    #[test]
    fn restricted_token_keeps_traverse_and_drops_admin_privileges() {
        let sid = RestrictedSid::new().expect("sid");
        let token = create_write_restricted_token(sid.0).expect("token");
        let traverse = privilege_enabled(token.0, "SeChangeNotifyPrivilege").expect("lookup");
        assert_eq!(
            traverse,
            Some(true),
            "SeChangeNotifyPrivilege must stay enabled, got {traverse:?}"
        );
        for name in [
            "SeDebugPrivilege",
            "SeBackupPrivilege",
            "SeRestorePrivilege",
            "SeTakeOwnershipPrivilege",
            "SeLoadDriverPrivilege",
            "SeTcbPrivilege",
        ] {
            let state =
                privilege_enabled(token.0, name).unwrap_or_else(|err| panic!("{name}: {err}"));
            assert_ne!(
                state,
                Some(true),
                "{name} must stay disabled, got {state:?}"
            );
        }
    }

    #[repr(C)]
    struct Luid {
        low_part: Dword,
        high_part: i32,
    }

    #[repr(C)]
    struct LuidAndAttributes {
        luid: Luid,
        attributes: Dword,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn LookupPrivilegeValueW(
            lp_system_name: *const u16,
            lp_name: *const u16,
            lp_luid: *mut Luid,
        ) -> Bool;
    }

    /// `Some(true)` enabled, `Some(false)` present but disabled, `None` absent.
    fn privilege_enabled(token: Handle, name: &str) -> Result<Option<bool>, KernelError> {
        const SE_PRIVILEGE_ENABLED: Dword = 0x0000_0002;
        let wide = wide_os(std::ffi::OsStr::new(name));
        let mut want = Luid {
            low_part: 0,
            high_part: 0,
        };
        // SAFETY: `wide` is a NUL-terminated privilege name.
        let looked = unsafe { LookupPrivilegeValueW(ptr::null(), wide.as_ptr(), &mut want) };
        if looked == 0 {
            return Err(last_error("LookupPrivilegeValueW"));
        }
        let mut bytes = 0u32;
        unsafe {
            GetTokenInformation(token, 3, ptr::null_mut(), 0, &mut bytes);
        }
        if bytes < 4 {
            return Err(last_error("GetTokenInformation TokenPrivileges"));
        }
        let len = bytes;
        let mut buf = vec![0u64; len.div_ceil(8) as usize];
        // SAFETY: `buf` is at least `len` bytes and 8-byte aligned.
        let ok = unsafe { GetTokenInformation(token, 3, buf.as_mut_ptr().cast(), len, &mut bytes) };
        if ok == 0 {
            return Err(last_error("GetTokenInformation TokenPrivileges"));
        }
        let raw = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, bytes as usize) };
        let count = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let stride = std::mem::size_of::<LuidAndAttributes>();
        for i in 0..count as usize {
            let start = 4 + i * stride;
            let end = start + stride;
            if end > raw.len() {
                break;
            }
            // SAFETY: `start` is inside `raw`. The first privilege entry is at offset 4.
            let entry = unsafe { &*raw[start..].as_ptr().cast::<LuidAndAttributes>() };
            if entry.luid.low_part == want.low_part && entry.luid.high_part == want.high_part {
                return Ok(Some(entry.attributes & SE_PRIVILEGE_ENABLED != 0));
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod env_block_tests {
    use super::environment_block;
    use std::process::Command;

    fn block_has_key(block: &[u16], key: &str) -> bool {
        let mut entry = Vec::new();
        for unit in block {
            if *unit == 0 {
                if entry.is_empty() {
                    break;
                }
                let text = String::from_utf16_lossy(&entry);
                if text
                    .split_once('=')
                    .is_some_and(|(name, _)| name.eq_ignore_ascii_case(key))
                {
                    return true;
                }
                entry.clear();
            } else {
                entry.push(*unit);
            }
        }
        false
    }

    #[test]
    fn env_remove_drops_an_inherited_name() {
        let Some((key, _)) = std::env::vars_os().find(|(name, _)| {
            let name = name.to_string_lossy();
            !name.eq_ignore_ascii_case("PATH") && !name.eq_ignore_ascii_case("SystemRoot")
        }) else {
            return;
        };
        let name = key.to_string_lossy().into_owned();
        let mut cmd = Command::new("cmd");
        for (inherited, _) in std::env::vars_os() {
            cmd.env_remove(inherited);
        }
        if let Some(path) = std::env::var_os("PATH") {
            cmd.env("PATH", path);
        }
        let block = environment_block(&mut cmd);
        assert!(
            !block_has_key(&block, &name),
            "{name} stayed in the child block after env_remove"
        );
        if std::env::var_os("PATH").is_some() {
            assert!(block_has_key(&block, "PATH"), "PATH was not restored");
        }
    }

    #[test]
    fn env_clear_drops_an_inherited_name() {
        let Some((key, _)) = std::env::vars_os().find(|(name, _)| {
            let name = name.to_string_lossy();
            !name.eq_ignore_ascii_case("PATH") && !name.eq_ignore_ascii_case("SystemRoot")
        }) else {
            return;
        };
        let name = key.to_string_lossy().into_owned();
        let mut cmd = Command::new("cmd");
        cmd.env_clear();
        if let Some(path) = std::env::var_os("PATH") {
            cmd.env("PATH", path);
        }
        if let Some(root) = std::env::var_os("SystemRoot") {
            cmd.env("SystemRoot", root);
        }
        let block = environment_block(&mut cmd);
        assert!(
            !block_has_key(&block, &name),
            "{name} stayed in the child block after env_clear"
        );
        if std::env::var_os("PATH").is_some() {
            assert!(block_has_key(&block, "PATH"), "PATH was not restored");
        }
        if std::env::var_os("SystemRoot").is_some() {
            assert!(
                block_has_key(&block, "SystemRoot"),
                "SystemRoot was not restored"
            );
        }
    }
}

#[cfg(test)]
mod create_files_prefix_tests {
    use super::super::windows_create_files_prefix_limit;

    #[test]
    fn windows_create_files_prefix_limits_the_new_name() {
        let root = tempfile::tempdir().expect("temp");
        let workspace = root.path().join("ws");
        let grok = root.path().join("grok");
        std::fs::create_dir_all(&grok).expect("grok");
        std::fs::create_dir_all(&workspace).expect("ws");
        let lock = grok.join("auth.lock");
        let started =
            super::super::process_jail(&workspace, std::iter::empty::<&std::path::Path>())
                .expect("jail")
                .with_write_file(&lock)
                .expect("lock");
        let skipped = started.try_create_files(&grok, Some("auth"));
        let super::super::FileGrantAttempt::Skipped { policy, reason, .. } = skipped else {
            panic!("a Windows prefix is unsupported");
        };
        assert_eq!(reason, super::super::FileGrantReason::Unsupported);
        assert!(policy.create_files().is_empty());
        assert!(lock.exists(), "a prefix skip keeps the lock");
        let sentence = windows_create_files_prefix_limit();
        assert!(sentence.contains("directory ACE"), "{sentence}");
        let kept = policy.try_create_files(&grok, None);
        let super::super::FileGrantAttempt::Granted(kept) = kept else {
            panic!("None still grants");
        };
        assert_eq!(kept.create_files().len(), 1);
        assert_eq!(kept.create_files()[0].prefix, None);
        let later = kept.try_create_files(&grok, Some("auth"));
        let super::super::FileGrantAttempt::Skipped {
            policy: later,
            reason,
            ..
        } = later
        else {
            panic!("a later prefix must not roll back the None grant");
        };
        assert_eq!(reason, super::super::FileGrantReason::Unsupported);
        assert_eq!(later.create_files().len(), 1);
        assert_eq!(later.create_files()[0].prefix, None);
        assert!(lock.exists());
    }
}

#[cfg(test)]
pub(super) mod userspace_timeout_tests {
    use super::{StdioCapture, join_userspace_stdio};

    /// Corpus `None` cell: `start /b` must still be running when the
    /// batch returns, and a normal command must keep its stdout.
    #[cfg(windows)]
    pub(crate) fn assert_start_b_descendant_still_running(dir: &std::path::Path) {
        let mut echo = std::process::Command::new("cmd");
        echo.args(["/d", "/c", "echo hello-stdio"]).current_dir(dir);
        let (apply, output, timed_out) =
            crate::process_jail(dir, std::iter::empty::<&std::path::Path>())
                .expect("policy")
                .with_windows_backend(crate::WindowsBackend::None)
                .run_child_timeout_output(echo, std::time::Duration::from_secs(8))
                .expect("echo");
        assert_eq!(apply, super::super::KernelApply::UserspaceOnly);
        assert!(!timed_out, "echo timed out");
        assert!(output.status.success(), "{:?}", output.status.code());
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("hello-stdio"),
            "stdout={stdout} stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );

        let src = dir.join("sleeper.rs");
        std::fs::write(
            &src,
            "fn main() {\n    std::fs::write(\"sleeper.pid\", std::process::id().to_string()).unwrap();\n    std::thread::sleep(std::time::Duration::from_secs(20));\n}\n",
        )
        .expect("src");
        let exe = dir.join("sleeper.exe");
        let compiled = std::process::Command::new("rustc")
            .arg("-o")
            .arg(&exe)
            .arg(&src)
            .status()
            .expect("rustc");
        assert!(compiled.success(), "rustc failed");
        let bat = format!(
            "@echo off\r\nstart /b \"\" \"{}\"\r\n:wait\r\nif exist sleeper.pid goto done\r\ntimeout /t 1 /nobreak >NUL\r\ngoto wait\r\n:done\r\n",
            exe.display()
        );
        std::fs::write(dir.join("sleep.bat"), bat).expect("bat");
        let mut cmd = std::process::Command::new("cmd");
        cmd.args(["/d", "/c", "sleep.bat"]).current_dir(dir);
        let started = std::time::Instant::now();
        let (apply, output, timed_out) =
            crate::process_jail(dir, std::iter::empty::<&std::path::Path>())
                .expect("policy")
                .with_windows_backend(crate::WindowsBackend::None)
                .run_child_timeout_output(cmd, std::time::Duration::from_secs(8))
                .expect("sleeper");
        let elapsed_ms = started.elapsed().as_millis();
        let pid_text = std::fs::read_to_string(dir.join("sleeper.pid")).unwrap_or_default();
        let pid = pid_text.trim().parse::<u32>().ok();
        let alive = pid.is_some_and(process_still_running);
        if let Some(pid) = pid {
            stop_process(pid);
        }
        assert_eq!(apply, super::super::KernelApply::UserspaceOnly);
        assert!(
            !timed_out && output.status.success() && alive && elapsed_ms < 3_000,
            "elapsed_ms={elapsed_ms} alive={alive} status={:?} pid={pid_text:?} err={}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[cfg(windows)]
    fn process_still_running(pid: u32) -> bool {
        unsafe extern "system" {
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut core::ffi::c_void;
            fn GetExitCodeProcess(process: *mut core::ffi::c_void, code: *mut u32) -> i32;
            fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
            fn GetLastError() -> u32;
        }
        let handle = unsafe { OpenProcess(0x1000, 0, pid) };
        if handle.is_null() {
            return unsafe { GetLastError() } == 5;
        }
        let mut code = 0u32;
        let ok = unsafe { GetExitCodeProcess(handle, &mut code) };
        unsafe { CloseHandle(handle) };
        ok != 0 && code == 259
    }

    #[cfg(windows)]
    fn stop_process(pid: u32) {
        unsafe extern "system" {
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut core::ffi::c_void;
            fn TerminateProcess(process: *mut core::ffi::c_void, code: u32) -> i32;
            fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
        }
        let handle = unsafe { OpenProcess(0x0001, 0, pid) };
        if !handle.is_null() {
            unsafe {
                TerminateProcess(handle, 1);
                CloseHandle(handle);
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn start_b_descendant_is_still_running_after_userspace_collect() {
        let dir = tempfile::tempdir().expect("temp");
        assert_start_b_descendant_still_running(dir.path());
    }

    #[test]
    fn timeout_forward_does_not_join_after_the_kill() {
        assert!(
            !join_userspace_stdio(StdioCapture::Forward, true),
            "a signaled forward copy can still be blocked in WriteFile"
        );
        assert!(!join_userspace_stdio(StdioCapture::Forward, false));
        assert!(!join_userspace_stdio(StdioCapture::Collect, false));
        assert!(join_userspace_stdio(StdioCapture::Collect, true));
        assert!(join_userspace_stdio(StdioCapture::Inherit, true));
        assert!(!join_userspace_stdio(StdioCapture::Inherit, false));
    }
}

#[cfg(all(test, any(feature = "mxc", feature = "docker")))]
mod finding_fix_tests {
    use super::*;

    #[cfg(any(feature = "mxc", feature = "docker"))]
    #[test]
    fn file_id_from_parent_reads_past_the_first_buffer() {
        let dir = tempfile::tempdir().expect("temp");
        let mut target = None;
        for index in 0..24 {
            let name = format!("leaf-{index:02}-{}", "n".repeat(32));
            let path = dir.path().join(name);
            std::fs::write(&path, b"x").expect("write");
            target = Some(path);
        }
        let target = target.expect("file");
        let listed = file_id_from_parent_sized(&target, 1024)
            .expect("walk")
            .expect("id");
        let direct = path_grant_file_id(&target).expect("direct").expect("id");
        assert_eq!(listed, direct);
    }

    #[cfg(any(feature = "mxc", feature = "docker"))]
    #[test]
    fn cross_process_journal_keeps_the_deny_until_the_other_pid_exits() {
        let _lock = hold_acl_journal_test_lock().expect("lock");
        let dir = tempfile::tempdir().expect("temp");
        let path = dir.path().join(".env");
        std::fs::write(&path, b"secret").expect("write");
        let original = file_dacl_bytes(&path).expect("sd");
        let child = std::process::Command::new("ping.exe")
            .args(["127.0.0.1", "-n", "30"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("ping");
        struct Stop(Option<std::process::Child>);
        impl Drop for Stop {
            fn drop(&mut self) {
                if let Some(child) = self.0.as_mut() {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }
        let pid = child.id();
        let child = Stop(Some(child));
        let journal =
            acl_journal::write(pid, 1, &wide_path(&path), SE_FILE_OBJECT, &original, None)
                .expect("journal");
        let hold = hold_world_dest_files(std::slice::from_ref(&path)).expect("deny");
        assert!(
            std::fs::read(&path).is_err(),
            "a second process did not keep the world deny"
        );
        drop(hold);
        assert!(
            std::fs::read(&path).is_err(),
            "the first process restored the file while another pid was live"
        );
        drop(child);
        repair_abandoned_acl_journals().expect("repair");
        assert_eq!(std::fs::read(&path).expect("restored"), b"secret");
        acl_journal::forget(&journal);
    }

    #[cfg(feature = "mxc")]
    #[test]
    fn descendant_loader_patches_create_process_and_hooks_a_grandchild() {
        unsafe { descendant_hook_proof() }
    }

    #[cfg(feature = "mxc")]
    unsafe fn descendant_hook_proof() {
        unsafe extern "system" {
            fn GetExitCodeProcess(process: Handle, code: *mut u32) -> i32;
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
            fn CloseHandle(handle: Handle) -> i32;
            fn TerminateProcess(process: Handle, code: u32) -> i32;
        }
        let mut cmd = wide_cmd(r"C:\Windows\System32\ping.exe 127.0.0.1 -n 30");
        let mut startup: StartupInfoW = unsafe { std::mem::zeroed() };
        startup.cb = std::mem::size_of::<StartupInfoW>() as u32;
        let mut info: ProcessInformation = unsafe { std::mem::zeroed() };
        let created = unsafe {
            CreateProcessW(
                ptr::null(),
                cmd.as_mut_ptr(),
                ptr::null_mut(),
                ptr::null_mut(),
                0,
                4,
                ptr::null_mut(),
                ptr::null(),
                &mut startup,
                &mut info,
            )
        };
        assert_ne!(created, 0, "CreateProcessW {}", unsafe { GetLastError() });
        let process = info.h_process;
        let thread = info.h_thread;
        struct Kill(Handle, Handle);
        impl Drop for Kill {
            fn drop(&mut self) {
                unsafe extern "system" {
                    fn TerminateProcess(process: Handle, code: u32) -> i32;
                    fn CloseHandle(handle: Handle) -> i32;
                }
                unsafe {
                    TerminateProcess(self.0, 1);
                    CloseHandle(self.1);
                    CloseHandle(self.0);
                }
            }
        }
        let host = Kill(process, thread);
        install_dotenv_name_hook(host.0).expect("hook");
        resume_thread(host.1);
        let create = module_export("kernel32.dll", b"CreateProcessW\0").expect("create") as u64;
        let ldr = module_export("ntdll.dll", b"LdrLoadDll\0").expect("ldr") as u64;
        let mut head = [0u8; 8];
        let mut patched = false;
        for _ in 0..100 {
            let mut code = 0u32;
            if unsafe { GetExitCodeProcess(host.0, &mut code) } != 0 && code != 259 {
                panic!("host exited {code} before CreateProcessW was patched");
            }
            if read_remote(host.0, create, &mut head).is_ok() && head[0] == 0xE9 {
                patched = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(patched, "CreateProcessW was not patched: {head:02x?}");
        let rel = i32::from_le_bytes(head[1..5].try_into().unwrap());
        let target = (create as isize + 5 + rel as isize) as u64;
        let mut sig = [0u8; 4];
        read_remote(host.0, target, &mut sig).expect("cave");
        assert_eq!(sig, [0x65, 0x48, 0x8B, 0x04], "cave {sig:02x?}");
        let native = remote_spawn(host.0, create, r"C:\Windows\System32\cmd.exe /c exit", 4);
        assert_ne!(
            native.pid, 0,
            "native create failed status={} last={}",
            native.status, native.last_error
        );
        let grand = unsafe { OpenProcess(0x1411, 0, native.pid) };
        assert!(!grand.is_null(), "open grandchild {}", native.pid);
        let mut ghead = [0u8; 8];
        read_remote(grand, ldr, &mut ghead).expect("grandchild ldr");
        assert_eq!(ghead[0], 0xE9, "grandchild LdrLoadDll {ghead:02x?}");
        unsafe {
            TerminateProcess(grand, 1);
            CloseHandle(grand);
        }
        let wow = remote_spawn(host.0, create, r"C:\Windows\SysWOW64\cmd.exe /c exit", 4);
        assert_eq!(wow.status, 0, "wow64 create stayed live pid {}", wow.pid);
        assert_eq!(wow.last_error, 5, "wow64 last error {}", wow.last_error);
    }

    #[cfg(feature = "mxc")]
    struct RemoteSpawn {
        status: u32,
        last_error: u32,
        pid: u32,
    }

    #[cfg(feature = "mxc")]
    fn remote_spawn(process: Handle, create: u64, command: &str, flags: u32) -> RemoteSpawn {
        unsafe extern "system" {
            fn CreateRemoteThread(
                process: Handle,
                attr: *mut core::ffi::c_void,
                stack: usize,
                start: *mut core::ffi::c_void,
                param: *mut core::ffi::c_void,
                flags: u32,
                tid: *mut u32,
            ) -> Handle;
            fn WaitForSingleObject(handle: Handle, ms: u32) -> u32;
            fn GetExitCodeThread(thread: Handle, code: *mut u32) -> i32;
            fn CloseHandle(handle: Handle) -> i32;
            fn GetLastError() -> u32;
        }
        let remote = unsafe { VirtualAllocEx(process, ptr::null_mut(), 0x1000, 0x3000, 0x40) };
        assert!(!remote.is_null(), "remote alloc {}", unsafe {
            GetLastError()
        });
        let base = remote as u64;
        let si = base + 0x200;
        let pi = base + 0x280;
        let err_slot = base + 0x2A0;
        let cmdline = base + 0x2C0;
        let wide = wide_cmd(command);
        let get_last = module_export("kernel32.dll", b"GetLastError\0").expect("gle") as u64;
        let code = remote_create_stub(create, cmdline, si, pi, flags, err_slot, get_last);
        assert!(write_remote(process, remote, &code), "write stub");
        let mut startup = [0u8; 104];
        startup[..4].copy_from_slice(&104u32.to_le_bytes());
        assert!(write_remote(process, si as *mut _, &startup));
        assert!(write_remote(process, pi as *mut _, &[0u8; 24]));
        assert!(write_remote(
            process,
            cmdline as *mut _,
            &wide
                .iter()
                .flat_map(|unit| unit.to_le_bytes())
                .collect::<Vec<_>>()
        ));
        let thread = unsafe {
            CreateRemoteThread(
                process,
                ptr::null_mut(),
                0,
                remote,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
            )
        };
        assert!(!thread.is_null(), "remote thread {}", unsafe {
            GetLastError()
        });
        let wait = unsafe { WaitForSingleObject(thread, 10_000) };
        assert_eq!(wait, 0, "remote thread wait {wait}");
        let mut status = 0u32;
        assert_ne!(unsafe { GetExitCodeThread(thread, &mut status) }, 0);
        unsafe { CloseHandle(thread) };
        let mut err = [0u8; 4];
        read_remote(process, err_slot, &mut err).expect("err");
        let mut info = [0u8; 24];
        read_remote(process, pi, &mut info).expect("pi");
        let pid = u32::from_le_bytes(info[16..20].try_into().unwrap());
        RemoteSpawn {
            status,
            last_error: u32::from_le_bytes(err),
            pid,
        }
    }

    #[cfg(feature = "mxc")]
    fn wide_cmd(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    #[cfg(feature = "mxc")]
    fn remote_create_stub(
        create: u64,
        cmdline: u64,
        si: u64,
        pi: u64,
        flags: u32,
        err_slot: u64,
        get_last: u64,
    ) -> Vec<u8> {
        let mut code = Vec::new();
        let imm = |code: &mut Vec<u8>, opcode: &[u8], value: u64| {
            code.extend_from_slice(opcode);
            code.extend_from_slice(&value.to_le_bytes());
        };
        code.extend_from_slice(&[0x41, 0x54]);
        // Thread entry is 8 mod 16. One push makes it 0, so this
        // allocation stays a multiple of 16 before `call CreateProcessW`.
        code.extend_from_slice(&[0x48, 0x83, 0xEC, 0x60]);
        code.extend_from_slice(&[0x31, 0xC9]);
        imm(&mut code, &[0x48, 0xBA], cmdline);
        code.extend_from_slice(&[0x4D, 0x31, 0xC0, 0x4D, 0x31, 0xC9]);
        code.extend_from_slice(&[0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00]);
        code.extend_from_slice(&[0xC7, 0x44, 0x24, 0x28]);
        code.extend_from_slice(&flags.to_le_bytes());
        code.extend_from_slice(&[0x48, 0xC7, 0x44, 0x24, 0x30, 0x00, 0x00, 0x00, 0x00]);
        code.extend_from_slice(&[0x48, 0xC7, 0x44, 0x24, 0x38, 0x00, 0x00, 0x00, 0x00]);
        imm(&mut code, &[0x48, 0xB8], si);
        code.extend_from_slice(&[0x48, 0x89, 0x44, 0x24, 0x40]);
        imm(&mut code, &[0x48, 0xB8], pi);
        code.extend_from_slice(&[0x48, 0x89, 0x44, 0x24, 0x48]);
        imm(&mut code, &[0x48, 0xB8], create);
        code.extend_from_slice(&[0xFF, 0xD0]);
        code.extend_from_slice(&[0x49, 0x89, 0xC4]);
        imm(&mut code, &[0x48, 0xB8], get_last);
        code.extend_from_slice(&[0xFF, 0xD0]);
        imm(&mut code, &[0x48, 0xB9], err_slot);
        code.extend_from_slice(&[0x89, 0x01]);
        code.extend_from_slice(&[0x4C, 0x89, 0xE0]);
        code.extend_from_slice(&[0x48, 0x83, 0xC4, 0x60, 0x41, 0x5C, 0xC3]);
        code
    }
}
