<p align="center">
  <img src="docs/brand/workpen.svg" alt="Workpen logo" width="160">
</p>

# Workpen

[![CI](https://github.com/workpen/workpen/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/workpen/workpen/actions/workflows/ci.yml)
[![Security](https://github.com/workpen/workpen/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/workpen/workpen/actions/workflows/security.yml)
[![crates.io](https://img.shields.io/crates/v/workpen?logo=rust)](https://crates.io/crates/workpen)
[![docs.rs](https://img.shields.io/docsrs/workpen?logo=docs.rs)](https://docs.rs/workpen)
[![Release](https://img.shields.io/github/v/release/workpen/workpen?logo=github)](https://github.com/workpen/workpen/releases/latest)

[![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue)](./LICENSE)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/14736/badge)](https://www.bestpractices.dev/projects/14736)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/workpen/workpen/badge)](https://securityscorecards.dev/viewer/?uri=github.com/workpen/workpen)
[![FOSSA Status](https://github.com/workpen/workpen/actions/workflows/fossa.yml/badge.svg?event=push)](https://github.com/workpen/workpen/actions/workflows/fossa.yml)

Workpen runs one untrusted command in a project directory. By default
the child cannot read secret files, cannot read your home directory,
cannot use the network, and cannot write outside that directory.
`--windows-backend token` selects the ACL journal. It is not the automatic jail. Auto on this
release uses Microsoft Execution Containers when that probe succeeds,
and otherwise `workpen run` does not start the child and exits 3. The parent is trusted. This
is not a VM.

## Install

Library:

```toml
workpen = { version = "0.19.10", features = ["gc", "nono"] } <!-- x-release-please-version -->
```

CLI:

```bash
cargo install workpen-cli --locked
cargo binstall workpen-cli
```

`cargo binstall` fetches the GitHub release archive. 0.19.10 ships Linux and macOS, on x86_64 and arm64. The file inside each archive is `workpen`. <!-- x-release-please-version -->

Git pin:

```toml
workpen = { git = "https://github.com/workpen/workpen", tag = "v0.19.10", features = ["gc", "nono"] } <!-- x-release-please-version -->
```

MSRV is 1.95.

To run one command and read its output, see [docs/host.md](docs/host.md).

## CLI

After `cargo install workpen-cli --locked`, paste this in a terminal:

```bash
rm -rf /tmp/wp && mkdir /tmp/wp && cd /tmp/wp
printf 'SECRET=1\n' > .env
printf 'hello notes\n' > notes.md
ln .env notes.txt

workpen why --root . .env
workpen why --root . notes.txt
workpen why --root . notes.md
workpen run --root . -- /bin/cat .env
workpen run --root . -- /bin/cat notes.md
```

`.env` is dest-deny. `notes.txt` is a hardlink of `.env`, so dest-deny
too. `workpen run` on `.env` refuses and does not print the secret.
`notes.md` is ordinary: `why` prints allowed, `run` prints
`hello notes`. `workpen why --json --root . .env` prints one object
(`result`, `exit`, `path`). From this repo, `bash examples/dest-deny.sh` is the
same commands.

`workpen run` checks dest-deny before it starts the child. By default
the network is off. `$HOME` is not a workspace and not an extra root.
`--extra-root` and `--write` are explicit extra directories with
read-write access, so a write outside the workspace needs
`--extra-root` or `--write`. PathGuard still refuses `/` and `$HOME`
as either root.

A coding client can point its MCP config at workpen so the edit server
may change one repo. The example server is `patchloom mcp-server`.
Workpen does not install patchloom.

```text
workpen run --root <repo> -- patchloom mcp-server
```

```json
{
  "mcpServers": {
    "patchloom": {
      "command": "workpen",
      "args": ["run", "--root", "<repo>", "--", "patchloom", "mcp-server"]
    }
  }
}
```

That launch is the example. On Windows it is not, by itself, the write
jail the fixture runs. With no `--windows-backend`, Windows uses `mxc`
when that probe succeeds, and otherwise `workpen run` exits 3 and does
not start the child. On Windows, `--windows-backend none` starts the
child with no OS jail. The proved Windows command passes
`--windows-backend token`.
The fixture does not prove this snippet on `mxc`, `wslc`, `docker`, or
`none`.

`mxc` keeps the server's output until the process exits, so a coding
client gets no replies while the server is still running. Token
forwards that output while the server runs. On Windows, paste:

```text
workpen run --windows-backend token --root <repo> -- patchloom mcp-server
```

Windows `mcp.json`:

```json
{
  "mcpServers": {
    "patchloom": {
      "command": "workpen",
      "args": ["run", "--windows-backend", "token", "--root", "<repo>", "--", "patchloom", "mcp-server"]
    }
  }
}
```

`run_root_write_inside_keeps_child_bytes` checks a write inside
`<repo>`. `run_root_write_outside_is_refused` writes into an existing
directory outside the repo. The fixture child exits non-zero and does
not create that file. The tests use a fixture child, not patchloom.
They do not prove every outside path. The token jail can still create
a new file in the private directory it sets as `TEMP` and `TMP`, and a
new file directly in the platform temp directory. Linux and macOS run
the default jail. The Windows test passes `--windows-backend token`
only.

`agent.lock` in the workspace adds dest-deny globs on top of the
built-in list. One glob per line. A line that starts with `#` is a
comment. Blank lines are skipped. A missing file means the built-in
denies only. A file that is only comments does not turn those denies
off.

```text
# extra dest-deny globs, one per line
# secrets/**
```

Unix `--tty` gives the child a PTY. Windows `--tty` refuses. A
spawn-only run is [examples/run-echo.sh](examples/run-echo.sh). On
Linux, if the kernel cannot hide secret names, `workpen run` does not
start the child.

On Windows, `why` and `run` treat `CON`, `PRN`, `AUX`, `COM1` through
`COM9`, `LPT1` through `LPT9`, `CONIN$`, and `CONOUT$` as devices,
including `\\.\` and `\\?\` forms and a path whose last name is one of
those. A trailing colon still counts (`CON:`, `CON::`). `NUL` stays
allowed, the same way `/dev/null` does on Unix.
`why` reports allowed for that null device. `NUL.txt` stays an
ordinary file.

`--timeout 1s` is how long the command may run after Seatbelt apply
returns. A startup that never reaches apply still ends at that limit.
The process exits 124. Units are `s`, `m`, `h`, and `d`.

Commands: `why`, `run`, `policy`, `gc`, `init`, `doctor`, `probe`. `workpen --help` prints usage. `why --json` prints one object. `workpen doctor` reports whether this machine can jail a child and does not start one. It prints `enforcement: full` or `enforcement: partial`. `partial` is no OS jail, the Windows ACL token, a Landlock ABI below V6, or a named `wslc` or `docker` backend whose doctor probe fails. A quoted secret path stays denied when the call has another argument, such as `open('.env','r')`. Node `String.fromCharCode`, `Buffer.from` with a base64 argument, Ruby `Integer#chr`, and Perl `chr` are denied the same way as Python `chr` and `base64`. A visible plus-join such as `open('.' + 'env')` stays allowed. `workpen probe` calls `probe_policy`. The child is the program after `--`. When `--` is omitted, the child reads one file outside the workspace. The policy is the caller's `KernelPolicy` (grants, write-denies, network, and Windows backend). When the child does not run, workpen prints the start error on stderr.

`workpen gc --max-age 7d` looks under `.workpen-worktrees`. A registered worktree from `git worktree add` that lives outside that directory is left alone. `--dry-run` prints what it would remove and does not delete. It does not clean `target/`.

Library hosts that still want those registered worktrees set `GcConfig.age_gc_registered`. The same run skips the primary checkout, a locked worktree, and a directory any process is using as its working directory. On Windows that list is the processes this user can read. If the list cannot be read, the tree stays. It reads status again before delete. Dry-run uses that same probe. Untracked directories outside `leftover_dir` are not candidates. `workpen gc` does not turn the flag on.

## Windows backends

| Backend | What `run` does |
| --- | --- |
| `none` | No OS jail. Argv dest-deny and child-env scrub. Omitted flag: exit 3, stderr line `windows-backend: none`, child not started. Explicit `--windows-backend none`: the child still starts, and stderr prints that same line. |
| `mxc` | Feature `mxc`. A process container when the host probe succeeds. Otherwise the child does not start. |
| `wslc` | Opt-in feature `wslc`. A WSL container through the same SDK. Not the automatic choice. The default build does not download `wslcsdk.dll`. A build with feature `wslc` on Windows does. The child does not start when that feature is off. |
| `docker` | Feature `docker`. Not the default. On macOS and Linux this is the only `--windows-backend` name that changes the jail: the child is the guest, not a host binary. The child starts only after the local CLI and daemon are confirmed. The default image is `ubuntu:24.04` unless `--docker-image` names another image that is already present (`--pull never`). |
| `token` | Write-restricted token, AppContainer, and WFP. |

`token` mutates DACLs and restores them from a journal. Auto is `mxc` when the process-container probe succeeds, and `none` otherwise. When that automatic backend is `none`, `workpen run` without `--windows-backend` exits 3 and does not start the child. `token` is used only when `--windows-backend token` is passed. Explicit `wslc` is not the automatic backend. This build does not download `wslcsdk.dll`. That run does not start a child. On Windows the error is `wslc backend is not compiled`. A non-Windows build with feature `mxc` reports `wslc sdk is not linked`. A build with feature `wslc` on Windows downloads `wslcsdk.dll`. A build without that feature still returns `wslc backend is not compiled`.

A closed network does not pull an image. The error is `wslc image is not cached`. `--net` is bridged. `policy` prints `wslc-network: blocked` or `wslc-network: bridged`, plus `wslc-mount`, `wslc-omit`, and `wslc-projection` when a grant contains a secret name. On Windows, `doctor --windows-backend wslc` prints `wslc-feature`, `wslc-dll`, and `wslc-components`. On other platforms it prints `wslc-error: wslc sdk is not linked` and exits 1. It does not open a session and does not pull. `sign-release.yml` does not ship a Windows archive, so a Windows build that wants this backend passes `--features wslc` and keeps `wslcsdk.dll` beside `workpen.exe`.

```text
workpen run --windows-backend wslc --root <workspace> --wslc-image <image> -- <argv>
workpen run --windows-backend mxc --root <workspace> -- <argv>
```

The first line is for a Linux program such as `sh`. `cmd`, `powershell`, `pwsh`, and a Windows program path stay on `mxc`. Do not start an unsandboxed child when the WSLC command exits 2.

When `mxc` is asked to start `pwsh` or `powershell` and the program, or the file it resolves to, is under a `WindowsApps` directory, it starts `Program Files\PowerShell\7\pwsh.exe` when that file exists, and otherwise `System32\WindowsPowerShell\v1.0\powershell.exe`. `none` and `wslc` keep the path the caller named. The token jail still refuses PowerShell before the process is created. Docker does not perform that swap. A Windows program path, including `pwsh` and `powershell.exe`, is refused before the daemon probe.

Docker does not hide a secret file inside a read-write mount, and it is not the default backend. An existing secret name inside a mount is covered by a separate read-only mount of an empty file or directory. The child is not started when that cover cannot be expressed. Names that are not mounted are not in the guest. A secret created under a new subdirectory after start is not covered. `cmd /C` becomes `bash -lc` in the image, except a cmd builtin, which is refused. The guest is that image's Linux userland. `ubuntu:24.04` does not contain `git`, so `git status` is a guest exit after the jail has applied. Without `--net`, Docker gets `--network none`, and `docker-network: blocked` means that. With `--net`, an open Docker jail uses `docker run --network host`, so the guest can dial the host at `127.0.0.1` when the daemon's host network is the host. `docker-network: open` means that mode, not the bridge. On Docker Desktop, a Windows `127.0.0.1` listener is reachable when host networking is enabled. With that setting off, the host network is the utility VM. WSL mirrored networking installs a seccomp listener, and the guest supervisor cannot install a second one. That is not the token profile.

## Library

```rust
use std::path::Path;
use workpen::{DenyPolicy, is_path_denied};

let policy = DenyPolicy::default();
assert!(is_path_denied(Path::new(".env"), &policy));
```

Kernel jail (feature `nono`): `process_jail` then `run_child`. PathGuard
refuses `/` and `$HOME` as the workspace or extra-root. Leftover
worktree GC is feature `gc`.

Crate rustdoc is canonical: `workpen::threat_model`. The same contract
in one page is [docs/threat-model.md](docs/threat-model.md).

## Limits

- A directory over the dest-deny walk cap still starts the child. A hardlink of a secret name in that directory is still denied.
- On Linux, if the kernel cannot hide secret names, `workpen run`
  does not start the child. Library `run_child` still starts the child
  (`RemountSkipped`) unless you opt into `with_require_dest_hide`.
- Landlock hides dest-deny names that exist at launch, including a
  name created under a new directory (`mkdir x && touch x/.env`) and a
  hard link created after launch. Workspace-root missing dest-deny
  names are occupied when remount applies.
- Windows WFP without admin is skipped (`WfpSkipped`). AppContainer
  with no network capabilities is the unelevated net deny.
  `read-only` and `strict` reuse one AppContainer per process.
  Network-open `run_child` and `spawn_reexec` share one container.
  That container limits reads to the granted roots and keeps the
  network open. The workspace jail denies
  `.ssh`, `.aws`, `.gnupg`, `.azure`, `.config\gh`, `.docker`, and
  `.kube` with the restricted SID and restores them when the jail
  drops. `strict` and `read-only` can read the workspace
  (`read_only` cannot write it), `SystemRoot`, `System32`, and
  `ProgramFiles`. Other paths are not readable. `spawn_reexec`
  follows the policy. A blocked policy has no internet client
  capability. Blocked `spawn_reexec` uses profile `wpnh.reexec.block`
  and does not join the blocked `run_child` WFP session.
  `with_network(false)` keeps network open, and that
  package can connect to `127.0.0.1`. `ping.exe` is refused. A normal user
  cannot change the `NUL` device DACL, so the child receives a
  duplicate of a handle the parent opened. The jail creates a
  private directory under the platform temp directory, sets
  `TEMP` and `TMP` to it, and can create a new file in the
  platform temp directory and read that file back. That allow
  is not copied onto files that were already there. An
  AppContainer child cannot read those files. The
  desktop write-restricted token cannot change a file that does
  not already allow the restricting SID. `TEMP` from the
  parent is still removed.
  Git `usr\bin` tools need the MSYS shared directory. If that
  global grant fails, the child is not started. The system image
  is not resumed. A jail root of `ls.exe` runs the private copy
  and lists the workspace. Its stderr does not report
  `NtSetInformationToken (TokenDefaultDacl)`. Bash that starts
  `Git\usr\bin\ls.exe` runs the private copy. `bash -c ls` lists
  the workspace.
  Fork, when the program is not last, stays unsupported in
  this jail. `with_network(false)` keeps the network open. A caller
  that needs a Windows program runs `cmd.exe` or that program as the
  jail root. Git bash starts in this jail, including when `cmd.exe`
  starts it. A single bash builtin is not
  named here. A later ntdll, or a later Git for Windows, does not by
  itself make a forked bash command supported.
  The job blocks clipboard use. The jailed child cannot open the
  clipboard, including when the session has no interactive desktop.
  Another process of this user can open it while the jail runs, and
  still can after the jail returns. Nothing of ours is left on the
  window station.
  The child still inherits the parent
  console when the parent has one.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). DCO sign-off required.
Security: [SECURITY.md](SECURITY.md).

## License

MIT OR Apache-2.0.
