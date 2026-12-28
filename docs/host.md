# Run one command

A host runs one untrusted script and reads that script's console
output by spawning the `workpen` binary. One invocation, one child.
The parent is trusted. The child is not. This is not a VM.

## Shallow command

```text
workpen run --timeout 30s -- python3 plugin.py
```

The working directory of the `workpen` process is the script directory
or a scratch directory the host created. When `--root` is omitted,
that directory is the workspace. It is writable. Do not point it at
the live ledger, at home, or at `/`.

Network stays off unless the host passes `--net`. `30s` is an example
duration, not a new default. Units are `s`, `m`, `h`, and `d`. Omit
`--timeout` and the child runs until it exits. A host that embeds the
command should pass a timeout so a hung plugin cannot hold the process.

`--` is required. A plugin flag before `--` is a usage error, or
workpen takes it as its own flag.

The same depth with an explicit root:

```text
workpen run --root C:\path\scratch --timeout 30s -- python plugin.py
```

The scratch directory stays read-write, so the plugin can write a file
next to itself. System directories that exist are read grants. On Unix
those include `/usr`, `/bin`, `/lib`, `/etc`, and `/dev`. On Windows
they are `%SystemRoot%\System32`, `%SystemRoot%`, and `%ProgramFiles%`
when those variables are set. The filesystem root is not a grant. Home
is not a grant.

Unix copies the child's stdout and stderr while the child runs.
Explicit Windows `--windows-backend none` does the same. WSLC forward
also copies while the child runs. The automatic Windows jail is `mxc`.
`mxc` buffers stdout and stderr until `v1::run` returns, then writes
them once. Do not expect a line at a time from `mxc`. The default
`workpen-cli` build leaves feature `wslc` off, so the shallow command
does not take the WSLC path.

If `workpen doctor` prints `windows-backend: none`, `workpen run`
without `--windows-backend` exits 3 and does not start the child.
Stderr has a line equal to `windows-backend: none`. Explicit
`--windows-backend none` still starts the child and prints that same
line. Exit 0 with that line means the host opted out of an OS jail.

On Unix, `--windows-backend none` does not select "no jail." Stderr
says `windows backend is not used on this platform.` Landlock or
Seatbelt still runs. Unix does not print `windows-backend: none`.

### Exit status

| Code | When | Child started? |
| --- | --- | --- |
| 0 | The child exited 0. Also `policy` when the command is allowed or absent, `why` when the path is allowed, and a doctor probe that succeeded. | On `run`, yes, unless this was `policy`. |
| 1 | A `why` denial, or a doctor probe that failed. A child can also exit 1. That number is the child's. | `why` and `doctor` do not start the plugin. |
| 2, before start | Usage, an unknown command, or a setup or spawn error. Includes `failed to spawn`. Includes a WSLC Windows program on `run` (`wslc child program is a windows path`). Includes a dest-deny walk whose matches exhaust the cap. Includes an implicit canonicalize to `/` or the host temp root (`escaped after canonicalize`). | No. Discard stdout. |
| 2, after the child finished | ACL restore failed. Stderr contains `child finished but`. The workspace ACL may still grant the write-restricted SID. | Yes. The child finished. Do not treat this as not started, and do not apply stdout as a clean result. |
| 3 | Policy refusal before start: dest-deny, explicit home, explicit filesystem root, `--read` inside a writable directory, a write-deny that cannot be applied, a Docker host path, a WSLC Windows program from `policy` or `run --policy`, and Windows automatic `none`. | No. |
| 4 | Descendants were not fully stopped. | Yes. |
| 124 | The deadline fired. Branch on 124, not on the sentence `child killed after the deadline`. | Yes, then killed. Discard stdout. On `mxc` the bytes are one dump at the end. |
| 127 | The program was not found. Stderr starts with `command not found:`. This is checked before automatic `none`, so the backend line is absent. | No. |
| other | The child status, including 2, 3, and 127. On Unix a signal is `128` plus the signal number. | Yes. |

Not every 2 means the child did not start. The restore row is the
exception. A child that exits 2, 3, or 127 uses the same numbers as a
pre-start refusal. Read stderr. Automatic `none` is the exact line
`windows-backend: none`, and only on Windows. Dest-deny uses the
existing refusal text and does not also print that line. With
`--json`, automatic `none` also prints one object on stdout:
`{"result":"denied","exit":3,"path":null,"matched":null,"kind":"windows_backend_none"}`.

## Accounting plugin

The books are not the workspace. Scratch stays writable. The books are
`--read`.

```text
workpen run --root <scratch> --read <books> --write-deny <scratch>/plugin.py --timeout 30s --env-clear -- python3 plugin.py
```

Copy the plugin into scratch before `workpen` starts. `--read` grants
the books as read-only and dest-denies that tree. `--read` inside
scratch exits 3, because that path would still be writable. Keep the
books outside scratch. `--write-deny` has to sit inside scratch, or
inside another read-write root. It is not a legal target inside the
books. If that path cannot be enforced, the child does not start.

`--env-clear` drops inherited names, keeps `PATH`, and on Windows also
keeps `SystemRoot`. A later `--env NAME=VALUE` puts one non-secret
setting back. The ledger path is `--read`, not an environment
variable. Every run already strips loader names and secret-shaped
names, including `TEMP`, `TMP`, and `TMPDIR`. Middle drops the rest.

Network stays off.

Stdout is the plugin result when the exit code is the child's success
code. Stderr is workpen diagnostics mixed with the child's stderr.
Print the result on stdout only.

On Unix the interpreter is `python3` when that program is under a
system read directory. On Windows use an absolute `python.exe` under
`%ProgramFiles%`, not the string `python3`. Pasting `python3` on
Windows is exit 127, including when the automatic backend is `none`,
because the missing program is reported before that refusal. If the
interpreter is outside the system read directories and outside
scratch, pass `--read` and that directory. Do not pass `--extra-root`
for it. A permission error for a program outside the readable roots
names `--read`, and says that `--extra-root` and `--write` are
read-write. A missing file does not get that hint.

`examples/run-plugin.sh` is this shape on Unix, using `/bin/echo`.
`examples/run-echo.sh` stays the echo spawn.

### Java

Use `ProcessBuilder` with a fixed argument list. Do not pass the line
through `cmd /c` or `sh -c`. `directory` is the scratch directory,
which shallow uses as the workspace. It does not change the working
directory of other threads in the JVM.

```java
Path workpenExe = Path.of(configuredWorkpenExe);
Path scratch = Files.createTempDirectory("wp-plugin");
String interpreter = windows
    ? "C:\\Program Files\\Python312\\python.exe"
    : "python3";
ProcessBuilder pb = new ProcessBuilder(
    workpenExe.toString(),
    "run",
    "--timeout", "30s",
    "--",
    interpreter,
    "plugin.py"
);
pb.directory(scratch.toFile());
Process process = pb.start();
process.getOutputStream().close();
```

`Files.createTempDirectory` makes a subdirectory, not the temp root
and not the ledger. Close stdin unless the plugin reads it. An open
unread stdin, plus a plugin that reads stdin, waits until the timeout.
Read both stdout and stderr on their own threads, and start those
threads before `waitFor`. If the host reads only stdout, the stderr
pipe fills and the copy blocks. On the automatic Windows jail those
threads usually see one write when `v1::run` returns. Explicit Windows
`none` streams.

Middle uses the same start and the same drain. The argument list is:

```java
ProcessBuilder pb = new ProcessBuilder(
    workpenExe.toString(),
    "run",
    "--root", scratch.toString(),
    "--read", books.toString(),
    "--write-deny", scratch.resolve("plugin.py").toString(),
    "--timeout", "30s",
    "--env-clear",
    "--",
    interpreter,
    "plugin.py"
);
```

Paths are absolute. The books are not inside scratch.

| What you see | What to do |
| --- | --- |
| Exit 0 on Unix | The child was jailed, even if the argv contained `--windows-backend none`. Read stdout. |
| Exit 0 on Windows, and stderr has no line `windows-backend: none` | Read stdout. On `mxc` the bytes arrived in one write at the end. |
| Exit 0 on Windows, and stderr has `windows-backend: none` | The host passed `--windows-backend none`. This was not a jail. Do not apply the result. |
| Exit 3 on Windows and the stderr line `windows-backend: none` | Not started. This machine has no OS jail for an omitted backend. Do not apply stdout. |
| Exit 3 otherwise | Not started. Policy refusal. Do not apply stdout. |
| Exit 2 and stderr contains `child finished but` | The child finished. ACL restore failed. Do not treat this as not started, and do not apply stdout as a clean result. |
| Exit 2 otherwise, or exit 127 | Not started. Usage, spawn, a WSLC Windows program on `run`, or a missing program (`command not found:`). |
| Exit 124 | Started, then killed at the deadline. Discard stdout. |
| Exit 4 | Started, and descendants were left. Treat it as failure. |
| Anything else | The child's status. Stdout is the child's. |

### Rust

The library path is `process_jail` plus `run_child` when the host wants
the console inherited. The CLI uses `run_child_forward` instead.
`run_child` on Windows `None` still starts the child and returns
`UserspaceOnly`. Copy the CLI order in the host. Find the program
first. A missing program is exit 127 and does not print
`windows-backend: none`. Refuse only an omitted backend that is
`None`, and map that result to exit 3. Do not return
`KernelError::Apply` for it: the CLI maps `Apply` to exit 2. With
`--json`, that refusal prints kind `windows_backend_none`.
`windows_backend()` is `None` both when the flag was omitted and after
an explicit `with_windows_backend(None)`. On Unix that stored value is
also `None`, and the refusal is Windows-only. An explicit opt-in still
calls `run_child`.

```rust
use std::path::Path;
use std::process::{Command, ExitCode};
use workpen::process_jail;

let scratch = Path::new("/tmp/wp-plugin-example");
// True only when this invocation passed `--windows-backend none`.
let explicit_none = false;
let mut jail = process_jail(scratch, std::iter::empty::<&Path>())?.with_require_dest_hide();
// Host lookup (absolute path, or PATH in the parent). Not a workpen function.
let Some(program) = resolve_on_path("python3", scratch) else {
    eprintln!("command not found: python3");
    return Ok(ExitCode::from(127));
};
#[cfg(windows)]
if !explicit_none && jail.windows_backend() == workpen::WindowsBackend::None {
    eprintln!("windows-backend: none");
    return Ok(ExitCode::from(3));
}
let mut child = Command::new(&program);
child.arg("plugin.py").current_dir(scratch);
// Explicit none falls through to here and still starts the child.
let (_applied, status) = jail.run_child(child)?;
```

Middle adds the books and still does not downgrade the scratch to
read-only:

```rust
let mut jail = process_jail(&scratch, std::iter::empty::<&Path>())?.with_require_dest_hide();
jail = jail.with_read_root(&books)?;
jail = jail.with_write_deny(&scratch.join("plugin.py"))?;
```

`--env-clear` is an edit of the `Command` environment in the CLI, not
a `KernelPolicy` field, except WSLC. For Landlock, Seatbelt, and
`mxc`, clear the environment on `child`. A timeout is
`run_child_timeout` or `run_child_timeout_forward`. Map
`KernelError::Timeout` to exit 124 at the process edge. The library
function does not exit 124 by itself.

## Edit one repo

A coding client can point its MCP config at workpen so the edit server
may change one repo. The command is the same `workpen run` as any other
child. The program after `--` is the server. This example is
`patchloom mcp-server`. Workpen does not ship patchloom, and the tests
do not run that binary.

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

`<repo>` is the workspace. The server can write a file there. The
launch above is the example. On Windows it is not, by itself, the
write jail the fixture runs. With no `--windows-backend`, Windows uses
`mxc` when that probe succeeds, and otherwise `workpen run` exits 3
and does not start the child. On Windows, `--windows-backend none`
starts the child with no OS jail. The proved Windows command passes
`--windows-backend token`.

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

`run_root_write_inside_keeps_child_bytes` and
`run_root_write_outside_is_refused` in
`crates/workpen-cli/tests/run_child_jail.rs` start a fixture child,
not patchloom. The outside test writes into an existing directory
outside the repo. That fixture child exits non-zero and does not
create the outside file. The tests do not start `patchloom mcp-server`,
so they do not show that server process exiting. They do not prove
every outside path. The token jail can still create a new file in the
private directory it sets as `TEMP` and `TMP`, and a new file directly
in the platform temp directory. Linux and macOS run the default jail
for `workpen run --root`. The Windows test passes
`--windows-backend token`. It does not run `mxc`, `wslc`, or `docker`,
and it does not cover an omitted backend of `none`.

## What to read next

- `workpen run --help` for the rest of the flags, including network, Windows backends, and tty.
- [The jail contract](threat-model.md).
- `workpen doctor` before the first real plugin, to read `enforcement:` and, on Windows, `windows-backend:`.
