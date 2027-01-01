# lokr

A local secrets catalog for AI agents. It answers "is there an OpenRouter key on
this machine, and where?" without ever returning the key.

    lokr scan            # one scan, prints the catalog as JSON
    lokr list [query]    # names and sources
    lokr mcp             # stdio MCP server; starts the background scanner
    lokr daemon          # background scanner (normally started by `lokr mcp`)

MCP tools: `list_secrets(query?)`, `secret_status(name)`, and `request_secret(title, message, sink, hint?, pattern?)`.

**No tool returns a value.** The scanner reads values only to skip empty ones.
The catalog (`~/.lokr/catalog.json`, mode 0600) holds names and locations.

Sources: this process's environment, other same-user processes (Linux), `.env`
files in well-known directories, common credential files, and known OS keyring
entries (legacy keyring CLI probing is opt-in via `LOKR_SCAN_KEYRING=1`;
it can trigger an OS unlock dialog and is always disabled in tests).

An agent with shell access and the same user account can still read these
locations itself. lokr narrows what is exposed by accident; it is not a sandbox.


## Request a credential safely

`lokr request` opens a native masked window. The large title, explanation,
expected-format hint and requesting process identify what the human is entering.
The window permanently displays **This is NOT your computer or login password.**
On Linux without a display it uses the controlling terminal with echo disabled;
it never reads the agent's stdin. Empty terminal input cancels; for multiline
input an empty line finishes the entry. No display and no terminal fails closed.
The window asks to stay above ordinary windows, so a blocked caller is never
waiting on a dialog hidden behind others.

`--elevation` marks a privilege-elevation (sudo) request, where the account
password *is* expected: the window is titled "administrator (sudo) password",
the fixed line reads **This is your account password. It goes only to sudo.**
instead of the warning above, the button reads
"OK", and the window is a compact fixed-size prompt (Enter submits,
Escape cancels). If a Wayland window cannot open, lokr retries over X11 before
falling back to the terminal.

```text
lokr request --title TITLE --message MESSAGE [--hint HINT] [--pattern REGEX] [--multiline] [--elevation]
             (--to-file PATH | --to-keyring SERVICE USER | --to-command CMD [ARG...])
```

Title and message are mandatory, specific context. Empty, whitespace-only and
generic prompts such as "password", "secret", "credential", and "enter the
requested credential" are refused before opening a UI. Name the actual service
and credential in the title; explain why it is needed and where to find it in
the message. For example:

```sh
lokr request --title 'GitHub OAuth Client ID' \
  --message 'Needed to configure GitHub sign-in. Find the Client ID in GitHub Settings > Developer settings > OAuth Apps > your application.' \
  --hint 'The Client ID, not the client secret or your login password' \
  --to-file ./github-client-id
```

A regex must match the entire value. At most three submissions are allowed;
each mismatch shows a format error. Invalid regexes fail before opening a UI.
All input is masked, including multiline text. The GUI has no reveal, copy or
undo operation; only bullets enter its widget state. Secret buffers are zeroized
after delivery or cancellation. Do not put credential values in arguments,
messages, hints or regexes.

Exactly one sink is required. File delivery atomically replaces the target from
a temporary file in the same directory, mode 0600 on Unix and an owner-only ACL
on Windows set before writing. Parent directories must exist. Keyring delivery
uses the native OS store (Secret Service on Linux, Keychain on macOS, Credential
Manager on Windows). Command delivery invokes the program directly, without a
shell, sends the exact value to stdin without adding a newline, and discards
both stdout and stderr. Put `--to-command` last; every following argument belongs
to the command. The selected command is trusted to handle the credential safely.

Only `stored`, `cancelled` or `failed` is printed on stdout.

| Exit code | Printed | Meaning |
|---|---|---|
| 0 | `stored` | The value was delivered and registered. |
| 3 | `cancelled` | The user cancelled. |
| 1 | `failed` | Invalid arguments, three format mismatches, or a failed delivery or registration. |
| 5 | `failed` | No window and no controlling terminal could be shown. Nothing was entered or delivered. |

Any other exit status means the prompt process itself crashed. When a window
cannot open, stderr says why in the window backend's own words, never with
anything typed.
Successful delivery registers only the title and sink location in
`~/.lokr/requests/`; catalog scans and MCP listings include that metadata. No API
returns the credential. A failed catalog update reports `failed` even if delivery
already succeeded; inspect the destination before retrying.

### Session mode: verify in place over a private descriptor

```sh
lokr request --session [--fd N | --fd READ,WRITE]
```

A caller that checks the secret itself, such as `clud sudo` handing it to
`sudo -S`, starts one session per authentication. It passes a socketpair end
as fd 3, or two pipe handles on Windows. lokr sends `submit` followed by the
secret as raw bytes in its own frame. The caller answers `rejected`,
`accepted`, `downgraded` or `failed`. A wrong password is retried in the same
window. The secret never reaches a file, argv, the environment or stdout.
Status events (`mapped`, `first_frame_ms`, `focused`, `field_focused`,
`banner`) report whether the OS gave the window keyboard focus. When it did
not, the window shows `Click this window to type your password` and draws no
caret. Exit codes: 0 accepted, 3 cancelled, 4 deadline, 1 failed, 5 no prompt
possible.

The wire format, every message, the fd setup per platform and the focus
behaviour per platform are specified in [docs/protocol.md](docs/protocol.md).

### MCP

```text
request_secret(title: string, message: string, sink: Sink,
               hint?: string, pattern?: string) -> "stored" | "cancelled" | "failed"
Sink = {type: "file", path: string}
     | {type: "keyring", service: string, user: string}
     | {type: "command", argv: [program, ...args]}
```

The `lokr mcp` server enables this tool automatically. It starts a separate
`lokr request` process, discards its output, and returns only the exit-code
status. Embedders may configure `ServerOptions.ask_command` as the command prefix;
validated request flags are appended. An empty prefix disables the tool. The old
name-only request API is rejected.

### UI and tests

`lokr --version` prints the compiled version. `lokr --dry-run` prints
`{"status":"ok","version":"0.1.0","interactive":false}` and exits without
scanning, starting MCP, writing state, opening a window, or prompting.

The native window uses `kernal_api::gfx` with its `gfx-egui` backend (wgpu).
The facade owns the window and secure masked input; lokr has no direct GUI
backend dependency.
Release builds use size optimization, thin LTO and stripped symbols. The facade
masked editor avoids plaintext undo snapshots. The public
`Prompt` trait lets tests provide fake input without starting an event loop.

Tests must never open dialogs, read a terminal or unlock a keyring. Real UI and
keyring delivery are refused in unit tests, integration-test executables, or
whenever `LOKR_TEST_MODE` is set. MCP prompt subprocesses are also disabled then.
Run tests headlessly:

```sh
env -u DISPLAY -u WAYLAND_DISPLAY LOKR_TEST_MODE=1 soldr cargo test --all-targets
```

Never manually invoke a real credential request as a test. The test suite uses
fake input, temporary files and harmless command sinks, and covers context
validation, full regex matching, retry limits, cancellation, permissions,
command stdin delivery, and metadata-only registration.

### Native release artifacts

Functional releases are published at
`https://github.com/forge-ci/lokr/releases/download/v0.1.0/`.
Each executable is a raw `lokr-<Rust target>` asset (`.exe` on Windows), with
`SHA256SUMS` and `lokr-artifacts.json` recording its SHA256 and exact byte size.
The manifest also records the source commit. Targets are Linux x64/ARM64 with
both musl and GNU libc, macOS x64/ARM64, and Windows x64/ARM64.

Use the static musl executable for loader-independent Linux/NixOS startup.
GNU builds require the host's GNU loader and native graphics libraries.
Requests retain the controlling-terminal fallback when graphics are unavailable.
Verification uses `--version` and `--dry-run`, with no windows or prompts.

From a clean checkout using registry dependencies, build the release matrix with:

```sh
uv run --no-project --python 3.12 python tools/release.py
```

Assets are written to `dist/v0.1.0/`. Windows builds use the static C runtime.
