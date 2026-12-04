# Session trial for Git bash fork under the workpen jail

Measured through 2026-12-03. This file is the lab record for issue 421. The four notes beside it are published sources. The narrative that stops at the directory denial, and then continues here, is `reports/Cygwin fork under AppContainer.md`. None of these files are on main. Do not commit them as the product fix.

## Where the bytes are

The live trial is only `C:\Users\sebta\AppData\Local\Temp\workpen-421`, detached at `d2d8468`. The crate still prints 0.11.7. Dirty files:

- `crates/workpen/msys_hook_bytes.rs` (short-jump writer now stores `code[at + 1]`)
- `crates/workpen/src/wrap/windows.rs` (namespace, section, mutant, cygheap reserve, first-map hook)
- `crates/workpen/tests/windows_jail.rs`

`C:\Users\sebta\workpen` on `fix/windows-jail-421-402` at `67a909e` is a different dirty tree. Its edits only cover cmd starting Git bash. Do not format either tree. Do not check out main there. Do not delete the worktree.

`with_network(false)` means the network is open (`wpnh.reexec.net`). Do not invert that boolean.

## Bar

`echo START; cmd //c echo CHILD; echo AFTER` through `process_jail(...).with_network(false)`, `--features nono`, 20 second `spawn_reexec_timeout_output`. Pass is exit 0 and text that contains START, CHILD, and AFTER. That bar is not met.

Last jail command:

```text
cargo test --manifest-path C:\Users\sebta\AppData\Local\Temp\workpen-421\Cargo.toml -p workpen --features nono --test windows_jail -- windows_jail_bash_reexec_runs_a_program_that_is_not_last -- --test-threads=1 --nocapture
```

## Layers, in the order they showed up

1. Directory create. `NtCreateDirectoryObject(\BaseNamedObjects\msys-2.0S5-1888ae32e00d56aa)` returned `0xC0000022`. dofork reported `0xC0000142`. A second `SEC_IMAGE` view, a PEB image-base write, and an `RCX` edit did not redirect that absolute name. The trial then installed the root namespace, directory, and pipe hooks on the fork child and detached before MSYS `DllMain`. The directory line left the log. A child that stayed a debuggee died `0xC0000005` with no MSYS text.

2. Shared section. After the namespace hook, `CreateFileMapping shared.5` returned Win32 error 5. Named sections that are not `SEC_IMAGE` need the package SID on create. Image sections were left alone. That access-denied line then left the log.

3. TTY mutant. `can't create tty_list::mutex 'tty_list::mutex.0'`, Win32 error 5, child exit `0x100`. The package SID on `NtCreateMutant` removed that line. An earlier `0xC0000142` here was MSYS stopping itself after the mutant failure, not a CPU exception. START had already printed. CHILD had not. Bash exited 254.

4. Cygheap at address 0. `child_copy: cygheap read copy failed, 0x0..0x800020900`, Win32 error 299. The trial reserves `[0x800000000, 0xA00000000)` at process create and `VirtualFreeEx`s it when `msys-2.0.dll` loads, before `DllMain`. Holding the reserve across `DllMain` makes the copy use address 0. After the free, the zero-base line left the log. The reserve log is `workpen: cygheap reserved at 0x800000000`.

5. DLL data copy, with the first-map jumps still wrong. `child_copy: dll data read copy failed, 0x123B3897000..0x123B38B0CB0`, Win32 error 299, exit `0xC0000005`. That range sits on the child's relocated `msys-2.0.dll`, not on the parent DLL (example parent DLL `0x1cd382f0000`, parent exe `0x1cd37af0000`, child exe from create `0x123b2eb0000`). `RCX` at the load stop was `0xC0`, so the entry was not rewritten. A second `SEC_IMAGE` view after `LOAD_DLL` is too late. The loader has already recorded the relocated base.

6. Short jump, then one retest. `section_record_shellcode` used to write `code[at] = disp` with distance `do_syscall - (at + 1)`. `at` is the opcode (`0x75` or `0x74`). The unit test failed because the marker `[41, f7, c5, 00, 00, 01, 00, 75]` was gone. The old assertion `target = at + 1 + section[at]` encoded that bug. The live writer is `code[at + 1]` and `do_syscall - (at + 2)`. The read is `at + 2 + section[at + 1]`. `section_sd_jumps_land_on_the_syscall` already used `code[index + 1]` and passed without an edit.

   On 2026-12-03, `first_map_shellcode_stays_inside_itself` and `section_sd_jumps_land_on_the_syscall` both passed (`--features nono`, that worktree's manifest). The jail test then failed in 16.01 seconds at `windows_jail.rs:1801`.

## Retest log after the jump fix

```text
workpen: npfs open skipped ntstatus 0xc0000022
workpen: msys restricted dir skipped: \BaseNamedObjects\Restricted: kernel wrap apply failed: AdjustTokenPrivileges SeTakeOwnershipPrivilege failed (win32 1300)
workpen: msys restricted dir skipped: \Sessions\1\BaseNamedObjects\Restricted: kernel wrap apply failed: AdjustTokenPrivileges SeTakeOwnershipPrivilege failed (win32 1300)
workpen: cygheap reserved at 0x800000000
```

The cygheap line printed five times. Bash pid 1422 printed START, then five dofork lines, each `exit code 0xC0000005, errno 11`, for child pids 18132, 24780, 29808, 28212, and 24816. The last bash line was `fork: Resource temporarily unavailable`. The panic text was `bash reexec failed (Applied) status ExitStatus(ExitStatus(254))`. CHILD and AFTER did not print.

The npfs status and the two Restricted skips are expected. This process does not have `SeTakeOwnershipPrivilege`. The directory-denial line was not in this log. The `child_copy: dll data` line was not in this log either. That absence is not a pass. The fork children still died `0xC0000005`.

The same build warned, and the warnings were left alone: unused `mut` on `process` and `thread` near `windows.rs:3750`, and unused `fault_log_append`, `install_fault_recorder`, and `CreateRemoteThread`.

## Already tried, do not repeat as the next edit

- `SEC_IMAGE` while the child is still a debuggee.
- `DebugActiveProcessStop` before `ContinueDebugEvent`.
- A fault recorder via `CreateRemoteThread` at `LOAD_DLL`. The wait returned `0x102` and the test hit the 20 second deadline.
- A write-restricted token with no AppContainer. Bash dies in the global directory create (`0xC0000022`) and never forks.
- `FORCE_RELOCATE_IMAGES_ALWAYS_OFF`.
- `NtSetInformationProcess` class 52.
- Writing `RCX` from a load stop of `0xC0`.
- Holding the cygheap reservation across `DllMain`.
- Treating the green jump unit tests as a fork fix.

## After the jump fix, 2026-12-03 afternoon

The map and section shells pushed `rbx`/`rsi`/`rdi`/`r12` (and more) and then executed `syscall`. `NtCreateSection` and `NtMapViewOfSection` take arguments after the fourth one at `[rsp+28h]`. The directory hook pops before `syscall`. Saving those registers in the cave, with no push, is in the trial. `first_map_shellcode_stays_inside_itself` passed, including a check that each `syscall` is at stack depth 0 or, for the file-name query, `-0x280`.

The jail test then changed. The child reaches `LOAD_DLL` for `msys-2.0.dll`. Example: parent `0x1d814270000`, children at a different base every time. Log lines: `first map hooks installed`, `cygheap reserved at 0x800000000`, `cygheap release ok=1`, `fork pin skipped`. dofork exit code became `0xC0000142` (it had been `0xC0000005` before this stack fix). START still prints. CHILD and AFTER do not. Bash still exits 254 after five retries, about 16 seconds.

`pin_fork_images` does not run when the first-map hook installed. Do not put that second view back.

### Slot, read from the reopened process

The debug-event handle read after detach returned 0. Read the slot from the handle opened after `DebugActiveProcessStop`.

| Offset | Meaning | Last value seen |
| --- | --- | --- |
| +0 | section handle | `0` |
| +4 | create NTSTATUS | `0` (success) |
| +8 | stage | `7` entered. `1` would mean the name check started. Never seen. |
| +12 | stack arg5 | `0x10` |
| +16 | stack arg6 | `0x01000000` (`SEC_IMAGE`) |
| +24 | stack arg7 | file handle, `0xc4` / `0xbc` / `0xcc` |

The hook runs. The create succeeds. The name check does not start, so the map hook compares the section with a zero slot and maps wherever the loader asked.

### SEC_IMAGE immediate, retested

`test r13d, imm32` was encoded `00 00 01 00`, which is `0x00010000`. `SEC_IMAGE` is `0x01000000`, bytes `00 00 00 01`. The zero flag was set and the name check was skipped. Reloading `r13`/`r14` after the syscall did not matter. The entry snapshot already showed `SEC_IMAGE` in arg6.

Both `41 F7 C5` immediates in `section_record_shellcode`, the short-jump marker, and the unit-test marker now use `00 00 00 01`.

The jail test after that edit failed in 15.45 seconds. `first map hooks installed parent=0x22c18280000` and `cygheap reserved at 0x800000000` printed five times. There was no `child msys base` line, no `cygheap release`, no `fork pin skipped`, and no slot read. Bash pid 125 printed START, then five dofork lines with `exit code 0xC0000005, errno 11` (child pids 10280, 14848, 29036, 11484, 28796), then `fork: Resource temporarily unavailable`. Exit 254.

Before the immediate fix, the same test reached `LOAD_DLL` and died `0xC0000142` with the DLL at the wrong base. After the fix, the name check is no longer skipped, and the child dies `0xC0000005` before that load event. Do not add another hook on top of this log. The next reading is the name-check shell itself.

`section_sd_shellcode` still has `F7 C0 00 00 01 00`. Do not change it in the same edit. The parent process starts while that test fails to see `SEC_IMAGE`, so image sections there also get the package security descriptor. Correcting it is a separate test.

`NtCreateSection` and `NtCreateSectionEx` are both hooked with that shell. Both stubs resolved (no "skipped syscall" line).

The map shell, once the slot is non-zero, always requests `parent_dll`. It no longer requires the loader's base pointer to be 0. A view that misses that address is unmapped and the call returns `0xC0000018`. That path was not reached while the slot handle stayed 0.

## Not done

Issue 421 stays open. Do not `Closes` it. Do not open a product pull from this worktree.

The retest below is the current result. The name-check shell completes. The child still dies before `CHILD`. Do not go back to a PEB or `RCX` write.

Issues 405, 431, 432, 212, and 183 were not fixed by this record. Do not grant all of `%LOCALAPPDATA%`, edit `%SystemRoot%\Microsoft.NET`, drop `WRITE_RESTRICTED`, walk an existing read root, set `safe.directory=*`, fork nono, or post an announcement.

## Map shell, 2026-12-03 evening

The name-check shell was not the instruction that died. After the `SEC_IMAGE` immediate fix, the slot at process exit was:

```text
handle 0xbc
query status 0
arg5 0x10
arg6 0x01000000
file 0xb8
```

`NtQueryInformationFile` returned success, `repe cmpsq` matched `msys-2.0.dll`, and the section handle was stored. There was still no exception debug event. The process exit `0xC0000005` was the status our map shell returned to the loader.

`map_at_parent_shellcode` had `4C 89 F0` where the comment said `mov rax, rsi`. Those bytes are `mov rax, r14`. `49 89 C0` then put the caller's `r14` in `r8`, so `NtMapViewOfSection` probed a bad base pointer and returned `0xC0000005`. The following compare still saw the pre-written parent base and returned that failure. `48 89 F0` is `mov rax, rsi`. nasm confirmed both encodings.

With that byte changed, the same jail test got `LOAD_DLL` for `msys-2.0.dll` at the parent base (`0x1ab08630000` both sides is one example). `cygheap release ok=1`. Slot read: `handle=0xbc create=0x0 status=0x0 arg6=0x1000000`. Bash still printed `START`, then five dofork lines, exit code `0xC000000D`, errno 11, then `fork: Resource temporarily unavailable`. Exit 254. `CHILD` and `AFTER` did not print. No exception event was delivered, including when the debugger was left attached through `DllMain`.

The child executable was not at the parent base (`child=0x245c4dc0000`, `parent=0x1ab08020000` on one run). Unmapping it after detach, mapping it at the parent base (`status=0x40000003`), and writing the PEB image base and the loader `DllBase` all succeeded. The exit code stayed `0xC000000D`. Do not repeat that PEB write.

`CreateRemoteThread` for the fault recorder, after detach, still waited `0x102` and registered no handler. The suspended thread is inside the loader. Do not call it there.

`section_sd_shellcode` is still `F7 C0 00 00 01 00`. It was not changed. The trial tree is still `C:\Users\sebta\AppData\Local\Temp\workpen-421`, uncommitted. The map shell also clears the remembered section handle after the forced view, so a recycled handle is not mapped onto `msys-2.0.dll`. That clear did not change the `0xC000000D` exit.

### Map syscall status

The forced `NtMapViewOfSection` stores its `eax` at `slot+20h` and sets `slot+24h` to 1 before it compares the landed base. The parent reads that word after resume. All five children printed `map syscall eax=0x40000003`. That is `STATUS_IMAGE_NOT_AT_BASE`: the view exists at the requested parent base, and that base is not the DLL's preferred base. The real `ntdll` stub on this machine is `mov r10, rcx; mov eax, imm; test byte [7ffe0308], 1; syscall; ret`. It returns that status unchanged. `0xC000000D` is not this return value. It happens after the hook returns to the loader. Do not file that as a Windows or MSYS bug until a later reading shows their code failing on this success status.

### Last create status

The parent kept reading the section slot until `GetExitCodeProcess` was not `STILL_ACTIVE`. `slot+4` is the create status. `slot+8` is the stage. A new `NtCreateSection` writes 7 there before the syscall. All five children exited `0xC000000D` with one unchanged sample: `last_create=0x0`, `last_stage=0x0`, `arg6=0x01000000`, `map_eax=0x40000003`. Nothing called `NtCreateSection` again after the image map. The failure is between that return and the next section create.

### msys entry breakpoint

The debugger stayed attached. At the `msys-2.0.dll` load the parent wrote `0xCC` at the PE entry. One run: base `0x12ee22c0000`, entry `0x12ee22f3cb0`, saved byte `0x55` (`push rbp`). All five children printed `msys entry not hit` and exited `0xC000000D`. The loader does not call that entry. Do not file that as a Windows bug until a later reading shows the loader rejecting a map the unhooked stub would accept.

### Base pointer encoding

`map_at_parent_shellcode` saved the caller's `r8` with `49 89 C6`. Those bytes are `mov r14, rax`, not `mov rsi, r8`. `mov rsi, r8` is `4C 89 C6`. The shell then wrote the parent DLL base through the caller's `rsi` (the loader context) and passed that pointer as `BaseAddress`. The view still landed on the parent base, and the child exited `0xC000000D` before `DllMain`.

After `4C 89 C6`, the same bar gets to DLL initialization. Five children exit `0xC0000142` (`STATUS_DLL_INIT_FAILED`). `START` prints. `CHILD` and `AFTER` do not. Bash exits 254.

`msys-2.0.dll` on this machine has preferred base `0x210040000`, `DllCharacteristics` 0, and 17887 `DIR64` relocations. `NtMapViewOfSection` of that `SEC_IMAGE` does not apply them. It returns `0x40000003` when the view is not the preferred base. The parent now applies that delta while the child is stopped in the map syscall, sets `slot+30h` to 1, and the shell returns 0 so the loader does not add the delta again. That did not change the `0xC0000142` exit.

Mapping the child exe with `NtMapViewOfSection` while it is still a debuggee deadlocks: the kernel waits for the debugger, and the debugger is inside that call. Do not do that. A post-detach remap was removed after it stopped the jail test. PID 34192 (`windows_jail-428746c8e17a1750.exe`) was still holding `Local\workpen-clipboard-station` and `TerminateProcess` returned win32 5.

### 2026-12-04, after the base-pointer fix

The earlier "do not repeat the PEB write" line is about the `0xC000000D` stop, when `49 89 C6` was still corrupting the loader context. After `4C 89 C6` the same write is a different experiment.

`89 78 34` stores the status the shell returns at `slot+34h` before `mov eax, edi`. Seeding that dword with `0xEEEEEEEE` made the later read 0, while `map_eax` stayed `0x40000003`. The shell really returns 0. One relocated DLL qword stayed `0x1cf57114700` after resume, so the kernel did not wipe that write. The child still exited `0xC0000142`. `START` printed. Bash exited 254.

The fork exe is not at the parent exe base. After detach, mapping `bash.exe` at the parent base returns `0x40000003` at that address. Relocating it applies 4442 `DIR64` slots (preferred `0x100400000`). Writing `PEB+0x10`, the loader `DllBase` and entry, and copying the bound IAT (RVA `0x264830`, size `0x7e0`) changes the exit to `0xC0000005`. Skipping the unmap of the old exe view does not change that fault. Do not port this pin.

That `0xC0000005` is a CPU exception. `KiUserExceptionDispatcher` on this ntdll begins `FC 48 8B 05`. CONTEXT is at `rsp`. `EXCEPTION_RECORD` is at `rsp+0x4F0`. ExceptionAddress and `Context.Rip` were both `0x7ffbf00cc607` (ntdll RVA `0x3C607`, function `0x3C220` through `0x3D20E`). The instruction is `mov qword ptr [rcx], rsi`, and `rcx` was loaded from `[rsp+0xa0]`. `[rsp+0x10]` is not the exception address. The nearest export below that function is `RtlReleaseSRWLockExclusive`. The next reading is that function, not another hook.

PIDs 34192, 23828, and 30856 were already terminating (`NtTerminateProcess` status `0xC000010A`). This medium token has no `SeDebugPrivilege` (win32 1300). `NtRemoveProcessDebug` on the bash debuggees, opened with `PROCESS_SUSPEND_RESUME`, returned 0 and the three processes left the task list. While they were stuck, Git bash outside the jail exited `0xC0000142` with no output. After the detach, `echo START; cmd //c echo CHILD; echo AFTER` outside the jail printed all three lines and exited 0.

An empty jail failure in about 8 seconds, with the text "kernel wrap child was killed after the deadline", is `Local\workpen-clipboard-station`. `CLIPBOARD_LOCK_WAIT` is 8000. Do not rename that mutex in product code. The trial rename used during the stuck wait was put back.

The bar is still not met. The trial tree is still uncommitted. Do not commit these notes as the product fix.
