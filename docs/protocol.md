# lokr dialog protocol (`lokr request --session`), version 1

This is the conversation between a caller that verifies a secret (clud's
`clud sudo`, `clud secret`) and the lokr window that collects it. It replaces
running `lokr request --to-file` once per attempt: the window stays open while
the caller checks the secret, so a wrong password is retried in the same window
(talos-hq/clud#3121 section 5.3, findings F7 and F8). The secret travels only
over a private descriptor. It is never written to a file, argv, the
environment or stdout.

The older `lokr request --title ... --to-file|--to-keyring|--to-command` mode is
unchanged.

## Starting a session

```
lokr request --session [--fd N | --fd READ,WRITE | --fd stdio]
```

| Platform | What the caller sets up |
|---|---|
| Linux, macOS | `socketpair(AF_UNIX, SOCK_STREAM)`. Install one end in the child as fd 3 without `FD_CLOEXEC` (for example `dup2(end, 3)` in `pre_exec`). `--fd 3` is the default. Close your copy of the child's end after spawning. |
| Windows | Two anonymous pipes (`CreatePipe`), with the child's ends made inheritable and passed with `STARTUPINFOEX` / `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`. Pass `--fd R,W`: `R` is the HANDLE value lokr reads from, `W` the one it writes to, in decimal. Two handles are required on Windows: synchronous I/O on a single pipe handle serializes reads and writes. |

`--fd stdio` (lokr 0.1.4+) reads the protocol from lokr's stdin and writes it
to lokr's stdout, which nothing else in session mode writes to. It is for
callers whose process spawner inherits only the three standard handles, such
as clud on Windows, where `running-process` passes an explicit
`PROC_THREAD_ATTRIBUTE_HANDLE_LIST` of stdio only. Pass the two pipe ends as
the child's stdin and stdout.

`--fd R,W` also works on Unix with two pipes. lokr only adopts a Unix
descriptor that is open and greater than 2. stdin, stdout and stderr carry
nothing of the protocol; stdout is empty in session mode.

## Framing

Every frame is a 5-byte header, then the payload:

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | kind: `0x4A` (`J`) for JSON, `0x53` (`S`) for a secret |
| 1 | 4 | payload length in bytes, unsigned big-endian |
| 5 | n | payload |

- A `J` payload is one UTF-8 JSON object with a string `type` field. It is
  at most 65,536 bytes long.
- An `S` payload is the raw secret bytes (UTF-8 as typed, with no terminator
  and no trailing newline), at most 65,536 bytes long. lokr sends an `S`
  frame only, and always, directly after `submit`. The caller never sends
  one. Both sides zeroize the buffer after use.
- Anything else (an unknown kind, an oversized frame, or malformed JSON) is a
  protocol error. The receiver treats the channel as closed.
- Receivers ignore unknown JSON fields. An unknown `type` from the caller is
  ignored by lokr. A caller should ignore unknown `status` events.

## Messages

### lokr to caller

| `type` | Fields | Meaning |
|---|---|---|
| `hello` | `protocol` (int, `1`), `version` (lokr version string) | First frame, sent before anything is read. |
| `status` | `event`, plus per event below | Window and focus reports (spec 5.2). They carry no key events and no length information. |
| `submit` | `duration_id` (string or `null`) | The user pressed Enter or the primary button. **Exactly one `S` frame follows** (empty for `consent`). `duration_id` is the selected enabled duration's `id`, or `null` if `open` offered none. |
| `cancelled` | none | Escape, Cancel or the window's close button. lokr exits 3. |
| `timeout` | none | `deadline_secs` passed with no answer. lokr exits 4. |
| `closed` | none | The window closed after a terminal verdict: `accepted`; `downgraded` acknowledged or timed out after 6 s; `failed` or exhausted acknowledged with Close. |
| `unavailable` | `reason` (string) | No window and no controlling terminal could be shown. lokr exits 5. The caller moves to the next fallback (spec 5.4). |

`status` events:

| `event` | Extra fields | When |
|---|---|---|
| `mapped` | none | The first frame was drawn. |
| `first_frame_ms` | `ms` (int) | Time from window start to the first frame. Sent right after `mapped`. |
| `focused` | `focused` (bool) | The OS activated (`true`) or deactivated (`false`) the window. If no activation has arrived 1 s after `mapped`, lokr sends `focused: false`. Sent again on every change. |
| `banner` | `shown` (bool) | The "Click this window to type your password" banner appeared or went away. It is shown exactly while the window is known not to be focused after the 1 s grace period. When it first appears, lokr also asks the OS for attention (taskbar flash, Dock bounce, urgency hint or Wayland attention request). |
| `field_focused` | none | The password field holds keyboard focus in an active window, so a caret is drawn and typing reaches it. For `consent` (no field): the window is active, so Enter reaches `OK`. Sent on each transition to focused. |

A caller should raise its desktop notification and terminal bell on
`focused: false` (spec R5). It should not treat that as an error, because one
click on the window gives it focus.

### Caller to lokr

| `type` | Fields | Effect |
|---|---|---|
| `open` | see below | Must be the first frame the caller sends. A later `open` refreshes what the window shows (for example `durations`) and keeps the state. |
| `verifying` | none | Optional. lokr already enters Verifying on `submit`. In this state the field and buttons are disabled, "Checking..." is shown, and Escape still cancels. |
| `rejected` | `attempt` (int: the attempt now starting, 2 for the first retry), `attempts_left` (int, including this one), `message` (optional string, replaces the default text) | The field is cleared and focused again with the caret blinking, and the window shows `Incorrect password. Attempt 2 of 3.` If `attempts_left` is 1, it adds `One attempt left. More wrong passwords can lock this account.` If `attempts_left` is 0, the window enters Exhausted (`sudo rejected the password 3 times. Nothing was run.`) and shows only Close. Close sends `closed` and lokr exits 1. |
| `accepted` | none | lokr sends `closed`, closes the window at once and exits 0. |
| `downgraded` | `reason` (string) | Accepted, but the duration was not honoured. The window shows `reason` with an OK button. OK, or 6 s, sends `closed` and lokr exits 0. |
| `failed` | `reason` (string) | For example `sudo stopped answering. Nothing was run.` The window shows `reason` and a Close button. Close sends `closed` and lokr exits 1. |

`open` fields (all optional except `type` and `kind`):

| Field | Type | Default | Shown as |
|---|---|---|---|
| `kind` | `"elevation"`, `"consent"` or `"secret"` | required | Elevation shows the password field, the duration picker and `OK`. Consent (protocol 1, lokr 0.1.4+) shows the same headline, command, reason and picker with **no field** and `OK`: Enter continues, Escape cancels, and the `S` frame after `submit` is empty. The OS then asks for the credential itself (Windows UAC, talos-hq/clud#3121 section 6.2); while the caller waits for it the window shows `Waiting for the system to confirm...`. Secret shows `OK`. |
| `title` | string | `Authentication Required` for elevation/consent | The headline. The caller writes it; the agent never does. |
| `command` | string | none | Monospace command box, with a `Show full command` toggle when longer than 140 characters. |
| `host` | string | `this computer` | Named in the prompt subtitle below the headline. |
| `reason` | string | none | `Reason given by the agent: "..."`, shown as a quotation. |
| `account` | string | none | Field label `Password for <account>` (the `%p` from sudo's prompt) and named in the prompt subtitle. |
| `field_label` | string | `Password` (elevation) or `Value` (secret) | Overrides the field label. |
| `hint` | string | none | `Expected format: ...` |
| `footer` | string | `Your password goes only to sudo and is never stored.` | Footer line. |
| `requester` | string | none | `Requested by ...` |
| `multiline` | bool | `false` | Enter inserts a line and Ctrl/Cmd+Enter submits. |
| `attempt`, `max_attempts` | int | `1`, `3` | Attempt counter text. |
| `durations` | array of `{id, label, enabled, why_disabled?, detail?}` | none | The picker. The first enabled option is preselected, and Alt+1..4 (Cmd on macOS) select. `detail` is the helper line shown while that option is selected. A disabled option shows `why_disabled`. |
| `deadline_secs` | int | none | Seconds from start. `Closing in N s` appears 30 s before. At the deadline lokr sends `timeout` and exits 4. Set it below sudo's `passwd_timeout`. |

lokr replaces control characters in every string with U+FFFD. Agent-supplied
text therefore cannot add lines that read like clud's own wording.

## Exit status

| Code | Meaning | Last message |
|---|---|---|
| 0 | accepted (or downgraded) | `closed` |
| 3 | cancelled | `cancelled` |
| 4 | nobody answered by the deadline | `timeout` |
| 1 | exhausted, failed, protocol error, or the caller closed its end | `closed` or none |
| 5 | no prompt possible, or no usable descriptor | `unavailable` or none |
| 2 | bad arguments | none |

If the caller closes its end, lokr ends the session with exit 1 and never
retries a send.

## Example (elevation, one wrong password)

```
lokr  -> J {"type":"hello","protocol":1,"version":"0.1.3"}
clud  -> J {"type":"open","kind":"elevation","command":"id","host":"nixos","account":"alice",
            "durations":[{"id":"once","label":"Just this once","enabled":true}],"deadline_secs":240}
lokr  -> J {"type":"status","event":"mapped"}
lokr  -> J {"type":"status","event":"first_frame_ms","ms":142}
lokr  -> J {"type":"status","event":"focused","focused":true}
lokr  -> J {"type":"status","event":"field_focused"}
lokr  -> J {"type":"submit","duration_id":"once"}
lokr  -> S <password bytes>
clud  -> J {"type":"rejected","attempt":2,"attempts_left":2}
lokr  -> J {"type":"submit","duration_id":"once"}
lokr  -> S <password bytes>
clud  -> J {"type":"accepted"}
lokr  -> J {"type":"closed"}                       (exit 0)
```

## Focus per platform

The OS decides whether a window gets focus. lokr reports what happened
through the `focused` and `banner` events, and every platform has the same
fallback (R5): `focused:false`, the "Click this window to type your password"
banner, and a field that hides its caret while the window is inactive. One
click activates the window, and the field then has focus with a blinking caret.

| Platform | lokr 0.1.3–0.1.4 (`kernal-api 0.1.48`) | lokr 0.1.5+ (`kernal-api 0.1.49`, forge-ci/kernal-api#752) |
|---|---|---|
| Wayland | Activation token (`XDG_ACTIVATION_TOKEN` / `DESKTOP_STARTUP_ID`) when present; always-on-top | Adds explicit focus request on frame 1 + 0.3 s retry and an urgency/attention request when focus is refused |
| X11 | `DESKTOP_STARTUP_ID` when present; always-on-top | Adds `_NET_ACTIVE_WINDOW` activation request on frame 1 + 0.3 s retry and the urgency hint when focus is refused |
| Windows | Always-on-top only (caller also calls `AllowSetForegroundWindow(child_pid)`) | Adds `BringWindowToTop` / `SetForegroundWindow` on frame 1 + 0.3 s retry and `FlashWindowEx` when focus is refused |
| macOS | Always-on-top (floating) only | Adds `activateIgnoringOtherApps` and `makeKeyAndOrderFront` on frame 1 + 0.3 s retry, with a critical Dock bounce when refused |

The wire protocol does not change in lokr 0.1.5; `field_focused` now tracks
`SecretInput::focused` directly from the widget.

## Paste

lokr 0.1.6+ accepts a pasted password or secret: Ctrl+V (Cmd+V on macOS),
Shift+Insert, or right-click → **Paste** reads the system clipboard into the
masked field (forge-ci/kernal-api#772, forge-ci/kernal-api#773,
forge-ci/lokr#21). The context menu offers Paste only (never Copy or Cut). The
clipboard is read only in response to that shortcut or menu action; the
X11/Wayland PRIMARY selection is never used, and a clipboard over 1 MiB is
ignored. The pasted text is held and erased like typed input. The wire protocol
does not change.

## Accessibility

lokr 0.1.5+ builds on `kernal-api 0.1.49` (forge-ci/kernal-api#752) and draws
the secret field via `Frame::secret_input_labelled`. The field is exposed to
AccessKit as a `PasswordInput` named by its label (e.g. `Password for alice`),
with no value. Masked dots are painted rather than drawn as text labels, so no
accessibility node carries the secret or its length. The headline, subtitle,
command box, radio options, error lines and banner are ordinary accessible
controls.
