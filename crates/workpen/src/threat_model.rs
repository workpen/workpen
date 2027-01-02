//! Crate threat model. Not a launch README.
//!
//! Hosts match [`crate::KernelError`] / [`crate::DestDenyError`] /
//! [`crate::KernelApply`] variants, not English. See also
//! [`docs/threat-model.md`](https://github.com/workpen/workpen/blob/main/docs/threat-model.md)
//! in the source tree.
//!
//! # Trust boundary
//!
//! The unit of isolation is a **child process**. This is not a VM and
//! not a hypervisor. The parent process is trusted. The child is not.
//!
//! # Layers
//!
//! * **PathGuard** refuses filesystem root and `$HOME` as the workspace
//!   or extra-root. [`crate::KernelPolicy::with_write_file`] grants one
//!   regular file. A missing name whose parent directory already exists
//!   is created empty, mode 0600 on Unix, and then granted.
//!   [`crate::KernelPolicy::with_write_file_create`] with `create` false
//!   grants an existing file and does not create a missing one. The
//!   parent is not created. An existing regular file is not truncated
//!   and keeps its mode and ACL. A new Windows file gets an owner-only
//!   DACL before the call returns. A symlink or a directory is refused,
//!   as is a Windows reserved device name including `NUL.txt`. Hosts
//!   match [`crate::FileGrantReason`], not the sentence.
//!   [`crate::KernelPolicy::try_write_file`] keeps the policy when the
//!   host should skip that path. A hard failure removes files that
//!   builder created. A skip from the `Result` methods returns
//!   [`crate::KernelError::FileGrant`] and leaves those files.
//!   [`crate::KernelPolicy::discard_created_files`] removes only the
//!   new ones. A symlink or junction parent is followed, and only
//!   the canonical file is granted. It does not walk the parent and does
//!   not make that parent a read-write root.
//!   [`crate::KernelPolicy::with_read_file`] is the read-only form and
//!   does not create. [`crate::KernelPolicy::with_create_files`] lets
//!   the child create regular files in one directory without a dest-deny
//!   walk and without granting existing siblings or subdirectories.
//!   Linux returns [`crate::FileGrantReason::Unsupported`] because a
//!   Landlock path-beneath rule cannot grant one new name without also
//!   granting the files beneath that directory. On macOS a prefix
//!   limits the new name. On Windows a prefix returns
//!   [`crate::FileGrantReason::Unsupported`] and does not grant the
//!   directory. With no prefix, Windows still allows any new file name
//!   and does not open a file that already exists. Subdirectories are
//!   not granted. Windows adds
//!   traverse on the file parent and a write ACE on the file. Linux
//!   adds execute on each ancestor
//!   directory in the same Landlock ruleset. Landlock has no access
//!   right that walks a directory without that execute. A path-beneath
//!   rule with that right also allows executing other files beneath the
//!   directory. It does not grant listing or reading children. A deny
//!   glob that names that file is not applied to it. Siblings stay
//!   outside the one-file grant. A one-file pre-exec grant that
//!   installs the ancestor ruleset does not start the child when the
//!   kernel has no Landlock signal scope. `run_child` surfaces that
//!   from the pre-exec hook as [`crate::KernelError::Apply`]. The
//!   text is `signal scope needs Landlock ABI V6, which this kernel
//!   does not provide`. A directory grant, and a one-file grant whose
//!   ancestors are already covered, do not use this ruleset.
//! * **Userspace dest-deny** refuses secret dests in argv and
//!   [`crate::check_dest`] before spawn. The command-string scan, given
//!   a workspace root, agrees with [`crate::check_command_argv`] on cmd
//!   caret normalization, PowerShell `-EncodedCommand` (including an
//!   invalid payload), `pwsh -File -` and `-Command -`, a Windows 8.3
//!   short name, and a hardlink of a denied name. Bash `$'...'` and
//!   `$"..."` are peeled before that check, including a `\xNN` byte
//!   inside the quoted word. A base64 argument or a chr argument whose
//!   decoded bytes are a secret dest is denied. Node `String.fromCharCode`,
//!   `Buffer.from` with a base64 argument, Ruby `Integer#chr`, and Perl
//!   `chr` are denied the same way. A quoted secret path stays denied when
//!   that call has another argument. A visible `'...' + '...'` join stays
//!   allowed. Dest-deny globs accept brace
//!   alternation and backslash escapes, with the same meaning in the
//!   Seatbelt regex and the in-process matcher. `.` and `..` and empty
//!   segments stay rejected. `.env` stays denied. On Windows, `C:foo`
//!   and `C:.env` are not dests, so `type C:foo` and `type C:.env` can
//!   name the current directory of that drive when it is not the
//!   workspace. The same shape as a set value (`set D=C:.env`) is the
//!   same residual. Bare `X:` and any token that contains `\` or `/`
//!   still escape.
//! * **Kernel dest-deny** hides existing dests after spawn: Linux
//!   remount bind-over (then read-only, with the user-namespace
//!   capabilities cleared), macOS Seatbelt last-match (read, write,
//!   map, ioctl, exec, and `network-outbound`), Windows DENY ACE.
//!   [`crate::KernelPolicy::with_write_deny`] keeps the path readable
//!   and refuses writes on macOS, including `file-write-create`. On
//!   macOS, a directory is a subpath deny. Any other path, including
//!   one that does not exist yet, is a literal deny. On Linux,
//!   `with_write_deny` follows a symlink while each hop stays inside a
//!   read-write grant and the final target is a regular file or
//!   directory. A symlink whose target is another symlink inside the
//!   grant still starts the child, and the denied name stays
//!   unwritable. A symlink to a directory inside the grant pins that
//!   name as well as the directory. The name is an empty file mount,
//!   so a read through it does not see the directory. The directory
//!   inode stays a separate read-only bind. A file symlink name is
//!   pinned with a read-only mount of that file. A symlink with a
//!   later name or `..` is refused even outside the grant, so `..`
//!   is not collapsed across a symlink that was not followed. The
//!   final component is the next hop only when that symlink is inside
//!   a grant and the text has no `..`. A missing component in that
//!   text does not start the child.
//!   A loop, a symlink ancestor inside the grant, a missing target, or
//!   a target outside the grant does not start the child. A lexical
//!   inside check is not a containment proof. A missing write-deny
//!   path is skipped and is not
//!   created. No private mount namespace returns
//!   [`crate::FileGrantReason::RemountUnavailable`] and does not start the
//!   child. A dest-deny path, including the symlink path itself, stays
//!   the empty hide. Landlock does not subtract the write. On Windows,
//!   `with_write_deny` sets the read-only attribute on a file before the
//!   write deny, so a parent delete-child grant cannot remove that file.
//!   The journal restores the previous attributes when the last jail
//!   exits. A file that was already read-only stays read-only. A
//!   symlink file is denied as the reparse point. The target's
//!   attributes are not changed, and a follow of the name cannot
//!   change the target bytes. The denied name cannot be renamed or
//!   deleted. A directory reparse whose target is outside the denied
//!   tree is not a way to write or create there. A directory reparse
//!   whose target is inside that tree stamps the children the walk
//!   would have stamped. A reparse point under a denied directory
//!   does not cancel the child. A directory deny does not
//!   set the attribute. It denies a new name and delete-child. The
//!   process container also lists the path read-only. The token jail
//!   denies write on that path.
//!
//! # What `KernelApply::Applied` does not mean
//!
//! * Linux remount ran. Skip is `RemountSkipped` when unshare / maps /
//!   `MS_PRIVATE` is denied. Landlock still applies. Opens of dest-deny
//!   names are still refused. Other files in an allowed tree stay
//!   readable. Default `run_child` still starts the child.
//!   [`crate::KernelPolicy::with_require_dest_hide`] (the `workpen run`
//!   CLI) refuses to spawn.
//! * `workpen run --tty` works on Windows. Windows returns
//!   [`crate::KernelError::Apply`]. On Unix the child gets a PTY. The
//!   parent still copies the master; dest-deny and the kernel jail
//!   still apply.
//! * Extra-root dests stay hidden when remount is unavailable. They
//!   stay readable and still fail closed.
//! * A hide of every name created after launch. When remount applies,
//!   missing dest-deny **basenames** at the workspace root (and
//!   extra-roots that are not `/tmp`) are occupied, then unlinked after
//!   the child exits. `touch .env && cat .env` at the root is then hide,
//!   not a leak. Landlock hides dest-deny names that exist at launch,
//!   including a name created under a new directory and a hard link
//!   created after launch. The check includes a direct `openat` and any
//!   ASCII case. macOS name regexes deny that name. On the token jail,
//!   the process container, and Docker, a `.env` file the child creates
//!   under a new directory is not readable. The process container treats
//!   the Win32 stream spelling `name::$DATA` as that name. Its name hook
//!   is installed before the new thread runs, and again in each process
//!   that child starts. A 32-bit process container is refused. Docker
//!   checks that name in the guest entrypoint, including a direct
//!   `openat` and any ASCII case. Do not `create_dir_all` on a nested
//!   deny path. Do not vendor bwrap.
//! * `apply_pre_exec` skipped argv dest-deny. It dest-denies argv, then
//!   installs the hook. Hosts that cannot use `run_child` still call
//!   [`crate::KernelPolicy::dest_deny_command`]. That check resolves
//!   relative dests against `Command::current_dir` when set, else the
//!   jail workspace. [`crate::KernelPolicy::read_only`] still uses that
//!   directory and removes create-files entries. The null device stays
//!   writable and is not the root.
//!   A capture-dir jail still dest-denies the
//!   user cwd when the host sets `current_dir`.
//! * Extra-root `/tmp` remounts every hardlink. `/tmp` is one extra
//!   dest-deny name level. A hardlink under a deeper ordinary dir is
//!   not remounted. Path remount does not hide other hardlinks to the
//!   same inode. Userspace [`crate::check_dest`] still dest-denies
//!   hardlink siblings when the host calls it. A workspace `run` reads
//!   each hardlink directory once, not once per name.
//!   A hard link created after launch cannot be used to read a dest-deny
//!   file on Landlock, the process container, Seatbelt, or Docker.
//!   The walk drops a hardlink-sibling deny only when every located name
//!   is a git loose object (`objects` / two hex digits / 38 or 62 hex
//!   digits) under a root the host already passed, the name list is
//!   complete, and none matches a deny glob. A short list, a failed
//!   listing, `notes.txt`, and `.env` stay denied. `check_dest` does
//!   not use that drop.
//!   A child directory that disappears during the walk is skipped.
//!   A missing workspace or extra root still fails the jail. A deny
//!   basename that was already listed is still recorded when the stat
//!   then returns not found.
//!   [`KernelPolicy::with_read_root_unwalked`](crate::KernelPolicy::with_read_root_unwalked)
//!   is a read-only root that lists file ids and does not open each
//!   ordinary file. Class 37 is tried first. If that class is rejected,
//!   class 60 lists the 128-bit id, and a workspace secret is opened
//!   with `FileIdInfo` rather than truncated to 64 bits. A deny-glob
//!   basename stays denied. Another name from that listing with the same
//!   file id stays denied, including when a later call's outside deny
//!   list names a new file id. On Windows `with_read_root_unwalked` does
//!   not stamp. The first `grant_package_read` of a normal unwalked
//!   directory that is not inside a read-write grant stamps
//!   non-inheriting allows, and a later apply does not list while the
//!   file id, write time, and change time match. An interior unwalked
//!   directory does not get a second stamp, and the child still starts.
//!   The workspace root, the user profile, System32, and Program Files
//!   stay refused or unstamped as they are today. `grant_package_root`,
//!   `grant_write_ace`, and an unwalked read-write workspace root still
//!   fail closed and do not start the child. System32 and Program Files
//!   are not stamped. They stay readable and are not deny-scanned. An
//!   unwalked user profile does not start the child. The deny scan keeps
//!   the other rows in this process. A later call lists again when a
//!   visited directory's file id, write time, or change time differs, or
//!   when a junction target's file id differs.
//!   A missing directory or reparse whose capable open returns `NotFound`
//!   is skipped and is not cached. The Token stamp then writes no file
//!   allow anywhere in that root, and the child still starts. A missing
//!   ordinary file is skipped and is not cached, and the other files in
//!   that root are still granted. A missing deny-glob name blocks every
//!   file allow in that root, and the child still starts. A path past
//!   `MAX_PATH` is opened
//!   with the verbatim prefix.
//!   [`KernelPolicy::with_read_root`](crate::KernelPolicy::with_read_root)
//!   still opens files and is the read root the token jail stamps.
//!   Overlapping
//!   jails, including two OS processes, keep that deny until the last
//!   one exits.
//!   On Windows, [`KernelPolicy::with_replace_existing`](crate::KernelPolicy::with_replace_existing)
//!   lets the token jail replace regular files that were already in a
//!   directory read-write grant, without a 1,024 path list. The process
//!   container still uses that directory grant. A non-recursive call
//!   does not enter child directories. [`KernelPolicy::read_only`](crate::KernelPolicy::read_only)
//!   clears the request. [`KernelPolicy::with_write_deny`](crate::KernelPolicy::with_write_deny)
//!   still keeps one named file unchanged. Other platforms leave the
//!   policy unchanged.
//!   On Windows, [`KernelPolicy::with_write_deny`](crate::KernelPolicy::with_write_deny)
//!   sets the read-only attribute on a file before the write deny, so a
//!   parent delete-child grant cannot remove that file. The journal
//!   restores the previous attributes when the last jail exits. The
//!   journal stores the previous attributes when this process sets that
//!   bit, and a later jail on that path copies the trailer instead of
//!   dropping it. `repair_abandoned_acl_journals`, and a restore that
//!   could not write the attribute, put those attributes back. A file
//!   that was already read-only stays read-only. A symlink file is
//!   denied as the reparse point. The target's attributes are not
//!   changed, and a follow of the name cannot change the target bytes.
//!   The denied name cannot be renamed or deleted. A directory reparse
//!   whose target is outside the denied tree is not a way to write or
//!   create there. A directory reparse whose target is inside that tree
//!   stamps the children the walk would have stamped. A reparse point
//!   under a denied directory does not cancel the child. A directory deny does not set the attribute. It denies
//!   a new name and delete-child. The process container also lists the
//!   path read-only. The token jail denies write on that path. On
//!   Linux, `with_write_deny` follows a
//!   symlink while each hop stays inside a read-write grant and the
//!   final target is a regular file or directory. A symlink whose
//!   target is another symlink inside the grant still starts the child,
//!   and the denied name stays unwritable. A symlink to a directory
//!   inside the grant pins that name as well as the directory. The name
//!   is an empty file mount, so a read through it does not see the
//!   directory. The directory inode stays a separate read-only bind. A
//!   file symlink name is pinned with a read-only mount of that file. A
//!   symlink with a later name or `..` is refused even outside the
//!   grant, so `..` is not collapsed across a symlink that was not
//!   followed. The final component is the next hop only when that
//!   symlink is inside a grant and the text has no `..`. A missing
//!   component in that text does not start the child. A loop, a symlink ancestor inside
//!   the grant, a missing target, or a target outside the grant does
//!   not start the child. A lexical inside check is not a containment
//!   proof. A missing write-deny path is skipped
//!   and is not created. No private mount namespace returns
//!   [`crate::FileGrantReason::RemountUnavailable`] and does not start the
//!   child. A dest-deny path, including the symlink path itself, stays
//!   the empty hide. Landlock does not subtract the write.
//!   In-child open of a planted `/tmp/proj/sub/leaked` is the same
//!   class as post-create.
//! * Windows WFP ran. Win32 5 is `WfpSkipped`. AppContainer is still
//!   the net deny. Do not revert that skip. Network-blocked
//!   `run_child` calls in one process share one AppContainer and one
//!   dynamic WFP session. Blocked `spawn_reexec` uses a separate
//!   profile, `wpnh.reexec.block`, with no internet client capability
//!   and no WFP filter. `workspace` (`with_network(false)`) does not create
//!   that blocked profile or a WFP session. It reuses the
//!   network-open container, which limits reads to the granted roots
//!   and still allows a connect to a public address.
//!   [`shutdown_process_jail`](crate::shutdown_process_jail) deletes
//!   the blocked profile. The open profile lives until the process
//!   exits. Dynamic filters die with the session.
//! * `DISABLE_MAX_PRIVILEGE` removed `SeChangeNotifyPrivilege`.
//!   That flag keeps traverse checking and drops `SeDebugPrivilege`,
//!   `SeBackupPrivilege`, `SeRestorePrivilege`,
//!   `SeTakeOwnershipPrivilege`, `SeLoadDriverPrivilege`, and
//!   `SeTcbPrivilege`. A normal user does not have
//!   `SeTakeOwnershipPrivilege`. The jail creates or opens
//!   `\BaseNamedObjects\msys-2.0S<n>-<install key>` and grants the
//!   restricted SID. If that global grant fails, the child is not
//!   started. The error is [`crate::KernelError::Apply`] and it says
//!   the MSYS grant failed. A missing session `BNOLINKS` path is
//!   skipped only after that global grant succeeds.
//!   `\BaseNamedObjects\Restricted` and a failed open of the named-pipe
//!   device stay skips. The pipe hook is the grant that program uses,
//!   and taking ownership of `Restricted` needs
//!   `SeTakeOwnershipPrivilege` (win32 1300).
//!   The system image is not resumed, including when no other bash
//!   has loaded `msys-2.0.dll`. A jail root of `ls.exe` runs the
//!   private copy and lists the workspace. Its stderr does not
//!   report `NtSetInformationToken (TokenDefaultDacl)`. Bash that
//!   starts `Git\usr\bin\ls.exe` runs the private copy. `bash -c ls`
//!   lists the workspace.
//!   Fork, when the program is not last, stays unsupported.
//!   This does not say that pipes or command substitution work.
//!   `with_network(false)` keeps the network open. A caller
//!   that needs a Windows program runs `cmd.exe` or that program as the
//!   jail root. Git bash starts in this jail, including when `cmd.exe`
//!   starts it. A single bash builtin is not
//!   named here. A later ntdll, or a later Git for Windows, does not by
//!   itself make a forked bash command supported.
//!   MSYS opens that directory with `OBJ_OPENIF`.
//!   The jail grants the restricted SID on that directory. The key is
//!   the MSYS hash of `msys-2.0.dll`, not a fixed id. The same grant
//!   is applied under `\Sessions\BNOLINKS\<session>` when the process
//!   is not in session 0. MSYS creates the per-user section `SID.1`
//!   in that directory and passes a null security descriptor
//!   (`sec_none`). The section inherits the directory, so the jail
//!   adds an inheritable allow for the user and `S-1-5-12`. An
//!   existing `SID.1` gets the same allow. Concurrent jails take
//!   `Local\workpen-msys-grant` for that update, so one write cannot
//!   drop another jail's ACE. Every existing section and mutant in
//!   that directory, including `shared.5` and `tty_list::mutex.0`,
//!   gets the same allow. That mutex also covers each file DACL
//!   read-modify-write, NPFS, and object-directory DACL updates.
//!   `Local\workpen-temp-grant` is taken before `Local\workpen-msys-grant`
//!   when both are needed. Restore never waits on temp-grant while
//!   msys-grant is held, including same-thread msys re-entry.
//!   Restore deletes this jail's SID from the current file DACL when
//!   no live journal still names that SID. Named-pipe and
//!   `\BaseNamedObjects\Restricted` restores wait for the last live
//!   journal, then write the earliest saved DACL. A journal with no
//!   SID trailer still uses that last-out snapshot. The mutex is not
//!   held until the Git bash process exits, so a second jail can open
//!   `shared.5` while the first bash is still running.
//!   MSYS then creates its
//!   signal pipe during `msys-2.0.dll` startup with a user security
//!   descriptor that does not name `S-1-5-12`, then opens the write end.
//!   For that program the jail patches `NtCreateNamedPipeFile` so the
//!   pipe descriptor includes `S-1-5-12`. A write outside the ReadWrite grant still fails.
//! * The workspace jail scanned the user profile. It denies `.ssh`,
//!   `.aws`, `.gnupg`, `.azure`, `.config\gh`, `.docker`, and `.kube`
//!   with the restricted SID. Only a [`crate::WindowsBackend::Token`]
//!   spawn writes those jail ACEs or a `*.wpacl` record.
//!   [`crate::WindowsBackend::None`] does not. Feature `mxc` links
//!   `mxc-sdk` on Windows. Auto is [`crate::WindowsBackend::Mxc`] when
//!   that probe reports a process container, and
//!   [`crate::WindowsBackend::None`] otherwise. When `mxc` is asked to
//!   start `pwsh` or `powershell` and the program, or the file it
//!   resolves to, is under a `WindowsApps` directory, it starts
//!   `Program Files\PowerShell\7\pwsh.exe` when that file exists, and
//!   otherwise `System32\WindowsPowerShell\v1.0\powershell.exe`.
//!   When the program sits beside `msys-2.0.dll`, MXC starts a
//!   launcher in the container. The launcher file is not in the
//!   workspace, so `git status` and `ls -a` do not list it. That
//!   launcher retargets the MSYS
//!   directory and the signal pipe into the package namespace and
//!   maps the DLL at its preferred base. The process container
//!   leaves Win32k enabled and does not isolate USER handles.
//!   When the working directory is the same path as a grant, the
//!   request uses that grant's backslash spelling.
//!   Clipboard access stays blocked. `usr\bin\printf.exe` and
//!   `usr\bin\bash.exe` then exit 0. In the MXC container, `echo hi | cat`
//!   prints `hi` and exits 0. A native container root, including
//!   `cargo.exe` that does not sit beside `msys-2.0.dll`, is started
//!   by that launcher. `NtCreateNamedPipeFile` is replaced with the
//!   package descriptor and the pipe name is kept. `CreatePipe` in
//!   that process succeeds. File, map, and cygheap hooks stay on
//!   images under `\usr\bin\` and on images beside `msys-2.0.dll`.
//!   A null broker does not suspend. stderr does not contain a `dofork` line.
//!   Two overlapping `Mxc` process containers can run Git bash at the
//!   same time. Both exit 0, and neither stderr contains `dofork`.
//!   One pooled process container reuses its lowbox number, and a new
//!   number is not taken for every command. A write file inside a
//!   read-write root is not its own specification. A write file
//!   directly under the platform temp directory is not part of that
//!   specification either. The platform temp directory is readable
//!   for that command, so the child can still read the file. The
//!   directory read is not added when that directory, or a path that
//!   contains it, is denied. That read is the whole directory, so
//!   other files there are readable too. A listed deny in that
//!   directory stays denied. The file is
//!   not a write path in the specification. A read grant for one file
//!   directly under that directory is left out the same way. A write
//!   file outside that directory, and outside every read-write root,
//!   stays in the specification and does not share an environment.
//!   A path whose file id cannot be read does not cancel the container
//!   when one side already has an id and the path strings cannot be
//!   the same object. A non-reparse name inside a directory whose
//!   identity is known does not cancel the launch. Two unresolved
//!   paths cancel the launch, because they can be one hard link. An
//!   unresolved reparse inside a known directory cancels the launch.
//!   Two known paths that do not share an id kind do not cancel the
//!   launch when those keys are not one object. A nested reparse
//!   whose id kind does not match the directory still cancels the
//!   child. A hard link that shares an object id stays one object.
//!   A reparse whose identity is the containing directory stays one
//!   object. An empty
//!   or non-Unicode host
//!   `SystemDrive` or `LOCALAPPDATA` does not start the child.
//!   `ls | cat` lists the jail directory and
//!   exits 0. `echo hi > out.txt && cat out.txt` prints `hi` and
//!   exits 0. A Git `git.exe` that does not
//!   sit beside `msys-2.0.dll` uses that same container through the
//!   launcher and the native object hooks, not the MSYS file, map, or
//!   cygheap hooks. `git --version` exits 0.
//!   `none` and `wslc` keep the path the caller named. The
//!   token jail still refuses PowerShell before the process is created.
//!   `wslc` is explicit.
//!   Docker does not perform the MXC swap. A Windows path, including
//!   `pwsh` and `powershell.exe`, is refused before the daemon probe.
//!   Git `bash.exe` is not the Docker process root.
//!   `none` does not write a journal. `wslc` writes an ACL journal only
//!   for a write-deny ACE, the same record the token jail writes, and
//!   restores that host record before the projection is removed. The
//!   mount plan does not write a journal. Explicit `wslc` is not the
//!   automatic backend.
//!   This build does not download `wslcsdk.dll`. That run does not start a child.
//!   On Windows the error is `wslc backend is not compiled`. A non-Windows
//!   build with feature `mxc` reports `wslc sdk is not linked`.
//!   A build with feature `wslc` on Windows downloads `wslcsdk.dll`. A build
//!   without that feature still returns `wslc backend is not compiled`.
//!   A directory that contains a secret name is not mounted. Workpen builds
//!   a same-volume projection and omits those names. A closed network does
//!   not pull. `doctor` does not open a session. `sign-release.yml` does
//!   not ship a Windows binary.
//!   Docker does not hide a secret file
//!   inside a read-write mount, and it is not the default backend.
//!   An existing secret name inside a mount is covered by a separate
//!   read-only mount of an empty file or directory, or the child is
//!   not started. [`crate::KernelApply::Applied`] for this backend means
//!   the container was started, not that the read-write mount hid the file.
//!   The daemon is trusted. `bash -lc` of `cat .env` is argv dest-deny
//!   and does not start a container. The exclusion mount is what stops
//!   a later read whose argv does not name `.env`.
//!   Without `--net`, Docker gets `--network none`, and `docker-network: blocked` means that.
//!   With `--net`, an open Docker jail uses `docker run --network host`, so the guest
//!   can dial the host at `127.0.0.1` when the daemon's host network is the host.
//!   `docker-network: open` means that mode, not the bridge. On Docker Desktop,
//!   a Windows `127.0.0.1` listener is reachable when host networking is enabled.
//!   With that setting off, the host network is the utility VM. WSL mirrored
//!   networking installs a seccomp listener, and the guest supervisor cannot
//!   install a second one.
//!   [`crate::KernelPolicy::with_write_file`] may still set an
//!   owner-only DACL. `Drop` restores
//!   Token ACLs on a normal
//!   return. A killed process leaves a journal under
//!   `%LOCALAPPDATA%\workpen\acl-journal`. The next `workpen` process,
//!   and any host that calls `repair_abandoned_acl_journals`, puts
//!   those descriptors back when the writer pid is dead. The journal
//!   is not a scan. Missing names are skipped. It does not walk the
//!   profile. The platform temp allow is a pid hold, not one of those
//!   descriptors. Repair drops a hold whose pid is dead, and a count
//!   line that names no pid. It removes the allow when no hold remains.
//! * A jailed Windows child must not take over the parent console.
//!   The job blocks clipboard read and write, system parameters, and
//!   ExitWindows. The jailed child cannot open the clipboard, including
//!   when the session has no interactive desktop. That block is a patch
//!   on `OpenClipboard` in the child. A process of this user that is not
//!   in the job can open the clipboard and read the parent's text while
//!   the jail runs, and still can after the jail returns. Nothing of ours
//!   is left on `WinSta0`. A second jail starts while the first is still
//!   running. Two overlapping Git bash processes must both exit 0, and
//!   `CreateFileMapping shared.5` must not return Win32 error 5.
//!   Restore removes this jail's SID from the current file DACL when
//!   no live journal still names that SID. Named-pipe and Restricted
//!   object-directory restores wait for the last live journal.
//!   `Local\workpen-msys-grant` covers each of those DACL updates.
//!   It does not wait for that jail to leave the window station.
//!   A program that issues the win32k syscall itself
//!   skips a user32 stub. The job limit still covers that call when
//!   Windows enforces it. The child still
//!   inherits the parent console when the parent has one.
//!   `JOB_OBJECT_UILIMIT_HANDLES`
//!   is not set: it blocks USER handles owned outside the job, and
//!   MSYS init exits `0xC0000142`. `CREATE_NO_WINDOW` is not set:
//!   it hangs console programs such as `cmd`. Captured stdout and
//!   stderr are pipes and still work. A jailed
//!   `C:\Windows\SysWOW64\cmd.exe /c echo OK` exits 0, the same as
//!   `C:\Windows\System32\cmd.exe`.
//! * `strict` and `read-only` on Windows read the workspace
//!   (`read-only` cannot write it), `SystemRoot`, `System32`, and
//!   `ProgramFiles`. Other paths are not readable. That is an allow
//!   list, not a whole-disk read. The workspace jail uses that same
//!   allow list. Profile-secret denies are the extra restriction.
//!   A directory the host passes to `with_read_root` grants the files
//!   and subdirectories already in it. The token jail stamps those
//!   existing files, including a tree larger than 65536, and still fails
//!   when a directory cannot be listed or the depth passes 64.
//!   A file created in that directory during the call inherits the read
//!   allow. That copy is removed when the call returns.
//!   `with_read_root_unwalked` does not stamp. The first
//!   `grant_package_read` of a normal unwalked directory that is not
//!   inside a read-write grant stamps non-inheriting allows, and a
//!   later apply does not list while the file id, write time, and
//!   change time match. An interior unwalked directory does not get a
//!   second stamp, and the child still starts. The workspace root, the
//!   user profile, System32, and Program Files stay refused or
//!   unstamped as they are today. `grant_package_root`,
//!   `grant_write_ace`, and an unwalked read-write workspace root still
//!   fail closed and do not start the child. System32 and Program Files
//!   are not stamped. They stay readable and are not deny-scanned. An
//!   unwalked user profile does not start the child. The process
//!   container does not walk that
//!   tree to stamp ACEs. The workspace grant, including a read-only
//!   workspace, still includes files that are already in it.
//! * [`crate::KernelPolicy::spawn_reexec`] follows the policy. When
//!   the network is blocked, the AppContainer has no internet client
//!   capability and no loopback exemption, so a connect to a public
//!   address fails. `with_network(false)` keeps outbound network open
//!   and reuses one AppContainer.
//!   [`crate::KernelApply::Applied`] there means the container is up.
//!   That package is on the per-user loopback exemption list until the
//!   profile drops, so a TCP connect to `127.0.0.1` works. When the
//!   network is open, the process container allows that same connect
//!   to `127.0.0.1`. A connect to a public address is not that proof. `ping.exe` returns
//!   [`crate::KernelError::Apply`].
//!   [`crate::KernelPolicy::spawn_reexec_timeout`] returns
//!   [`crate::KernelError::Timeout`].
//!   [`crate::KernelPolicy::spawn_reexec_timeout_output`] keeps the
//!   stdout and stderr already written and reports the deadline with
//!   its flag. Network-open [`crate::KernelPolicy::run_child`] uses
//!   that same container. On macOS,
//!   [`crate::KernelPolicy::run_child_timeout`] starts that duration
//!   again when the pre-exec handshake arrives, before Seatbelt. A
//!   startup that never reaches apply still ends at that limit.
//!   Apply itself may run longer than the limit. After exec, the
//!   duration is a new wait for the command. Unix
//!   [`crate::KernelPolicy::spawn_reexec_timeout`] returns
//!   [`crate::KernelError::Apply`] and does not start the child.
//! * Renaming the dest-deny parent is in scope. The macOS rule is
//!   literal `file-write-unlink` on that parent, not `file-write-create`.
//!   Parent-rename of a dest-deny ancestor (`mv workspace out`) is out
//!   of scope. Leaf `mv .env leaked` is a Seatbelt last-match contract
//!   on macOS. `system-fcntl` commands 80 and 110 are denied for the
//!   child.
//! * Linux stdout forwarding writes one byte when a larger write
//!   returns `EAGAIN`. A pipe with a few free bytes does not spin.
//!   A reader that stops still fills the pipe, and `--timeout` ends
//!   that forward.
//! * Windows `Stdio::piped` on `run_child` does not capture stdout.
//!   The child inherits the parent handle or gets `NUL`. Hosts that
//!   need captured stdout call [`crate::KernelPolicy::run_child_output`].
//!   A setup failure in the Windows token jail or in `spawn_reexec`,
//!   and a debug-wait failure after that child is resumed, continues
//!   the process-exit debug event before waiting for captured or
//!   forwarded stdout and stderr. The call returns an error.
//!   `run_child` returns that error too, and the child is not left
//!   running.
//!
//! # Promises
//!
//! * Argv dest-deny peels attached `--flag=.env` and GNU glued shorts
//!   (`-a.env`, clustered `-la.env`). It does not parse unknown script
//!   languages.
//! * Wrapper skip is `timeout`, `nohup`, `nice`, `time`, and `stdbuf`.
//! * The child environment removes `TMPDIR`, `TEMP`, and `TMP`, so a
//!   host cannot point the child at an arbitrary directory by
//!   inheritance. An explicit value still reaches the child and is
//!   not granted a write root by that value. On macOS and Linux, when
//!   those names are unset, the jail creates one private directory
//!   outside the workspace, mode 0700, sets all three names to it, and
//!   removes it when the call returns. The platform temp directory is
//!   not granted. On Windows
//!   the jail creates a private directory under the platform default
//!   temp directory, sets `TEMP` and `TMP` to that directory, and also
//!   allows the child to create a new file in the platform default
//!   temp directory and read it back. The allow is removed when the
//!   call returns. That allow does not include
//!   `FILE_DELETE_CHILD`. It is not copied onto files that were already
//!   there. An AppContainer child cannot read or change those files.
//!   That allow is the token jail. The process container does not
//!   apply it.
//!   The token jail still fails before the child starts when a
//!   read-root walk cannot finish. The error names that directory.
//!   System32 and Program Files are not walked. The process container
//!   does not walk that tree to stamp ACEs.
//!   A desktop write-restricted token cannot change a file that does
//!   not already allow the restricting SID. If the allow
//!   cannot be set, the child is not started and the error names that
//!   directory.
//! * On Windows, [`crate::check_dest`] and [`crate::explain`] treat
//!   `CON`, `PRN`, `AUX`, `NUL`, `COM1` through `COM9`, `LPT1` through
//!   `LPT9`, `CONIN$`, and `CONOUT$` as devices. That includes the
//!   `\\.\` and `\\?\` device forms and a normal path whose final
//!   component is one of those names. A trailing colon, `::`, and
//!   `CON: :` still count. `NUL` stays allowed, the same
//!   null-device grant as `/dev/null`. A normal user cannot add an
//!   allow entry on that device. The parent opens it, and the child
//!   receives a duplicate handle when it opens `NUL` or `\Device\Null`.
//!   `explain` reports `allowed`.
//!   The other names are [`crate::CheckDestError::SpecialFile`] and
//!   [`crate::Why::SpecialFile`]. `NUL.txt` stays an ordinary path.
//!   An extended `\\?\` path with a drive or UNC prefix is a literal
//!   path, not that device.
//! * On Unix, descriptors above stdio that lack `FD_CLOEXEC` get that
//!   flag before `exec`. An inherited secret fd does not survive into
//!   the command (`cat <&3`, including descriptor 65536 when the soft
//!   limit allows it). Standard streams stay open. The walk covers
//!   every open descriptor above stdio. When that list is unavailable,
//!   a soft `RLIMIT_NOFILE` that fits in a descriptor number is scanned
//!   in full. The reaper closes the same descriptors, except its report
//!   pipe and its watch.
//! * When `run_child` returns successfully, a grandchild that called
//!   `setsid` is not still running. Linux adopts it with
//!   `PR_SET_CHILD_SUBREAPER`, set before the command can run, so a
//!   grandchild that exits in the same turn is still adopted. macOS
//!   records the command's descendants, including one created by a fork
//!   the reaper is notified about, and signals those pids. It does not
//!   report success while one of those pids still answers `kill(pid, 0)`.
//!   A recorded pid that is still running is [`crate::KernelError::Descendants`].
//!   A descendant past the recorded set is that same error. On macOS a
//!   fork whose parent has exited is that error when a live
//!   session leader with the command's name is still outside the
//!   recorded set. That process called `setsid`. That name is read
//!   after exec. When the command has already
//!   exited, the name is the program's file name and the start time
//!   is the one taken while the process was stopped. A child the
//!   parent already waited for is not. The CLI exits 4 and
//!   prints `descendants were not fully stopped`. Hosts that spawn
//!   after `apply_pre_exec` and wait on that same thread call
//!   `finish_pre_exec` and match that variant. A wait that resumes on
//!   another thread uses [`crate::PreExecReport`] from
//!   `apply_pre_exec_report` and calls [`crate::PreExecReport::finish`].
//!   `discard_pre_exec`, or `Drop` on that report, closes the pipe when
//!   spawn fails.
//!
//! # Process hardening
//!
//! Unix `run_child` sets `RLIMIT_CORE=0` in `pre_exec`. That rlimit
//! survives `execve`. Linux also sets `PR_SET_DUMPABLE=0` and macOS
//! `PT_DENY_ATTACH` in the same hook. Failure is
//! [`crate::KernelError::Apply`]. The parent is not hardened. Windows
//! has no equivalent in this crate.
//!
//! Linux `execve` of a readable program sets dumpable to
//! `SUID_DUMP_USER` (`1`). `PR_SET_DUMPABLE=0` therefore covers only
//! the window between `pre_exec` and exec. The surviving child
//! contract is `RLIMIT_CORE=0` plus Landlock / remount / seccomp.
//! Do not inject a constructor or `LD_PRELOAD` to reset dumpable
//! after exec.
//!
//! A blocked network is that Landlock or Seatbelt policy plus, on
//! Linux, a seccomp baseline. The filter denies UDP, raw sockets,
//! non-Unix families, and `io_uring_setup`. `AF_UNIX` stays allowed.
//! A 32-bit compat syscall returns `EPERM`. macOS omits the
//! `mDNSResponder` socket, so name lookup is blocked with the network.
//! `with_network(false)` installs no socket filter.
//! `with_network_proxy(port)` allows outbound TCP only to that
//! localhost port. A one-file grant uses the same mode: the file and
//! the port share one Landlock ruleset, ancestor execute stays
//! execute-only, and the TCP-only seccomp baseline is installed
//! instead of the blocked-network filter. Windows returns
//! [`crate::KernelError::Apply`].
//!
//! After a Linux dest-deny remount, the hide mounts are read-only and
//! the user namespace capabilities are cleared. A hidden file stays
//! unreadable when the namespace starts with `CAP_DAC_OVERRIDE`.
//! When that namespace was entered and `/run/WSL` is already a real
//! directory, the same mode `000` bind covers it. `RemountSkipped`
//! and an empty dest list do not. Open network still allows `AF_VSOCK`.
//!
//! # 1.0
//!
//! New [`crate::KernelError`] / [`crate::DestDenyError`] /
//! [`crate::KernelApply`] variants are breaking for exhaustive hosts
//! even in 0.x. Do not bump to 1.0 in the same change as a behavior
//! change. 0.19.10 is on crates.io; later publishes still wait on a release PR. <!-- x-release-please-version -->
