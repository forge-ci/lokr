//! `lokr request --session`: one dialog driven by its caller over a private
//! descriptor (spec 5.3). See `docs/protocol.md`.
use crate::dialog::{Dialog, Outcome, Send, Severity};
use crate::protocol::{self, Frame, Incoming, Outgoing};
use std::fs::File;
use std::io::Write;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

/// Exit status when no prompt of any kind can be shown.
pub const UNAVAILABLE: i32 = 5;

/// The caller's end, as two files: one to read, one to write.
pub struct Channel {
    pub reader: File,
    pub writer: Arc<Mutex<File>>,
}

/// Parse `--fd N` (one duplex descriptor, e.g. a socketpair end; Unix) or
/// `--fd R,W` (separate read and write descriptors or, on Windows, inherited
/// pipe HANDLE values). Default: `--fd 3`.
/// `--session` arguments were not understood.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArgsError;

/// Parse the session arguments into (read, write) descriptors.
pub fn parse_args(args: &[String]) -> Result<(u64, Option<u64>), ArgsError> {
    let mut spec = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--session" => {}
            "--fd" if spec.is_none() => spec = Some(iter.next().ok_or(ArgsError)?.clone()),
            _ => return Err(ArgsError),
        }
    }
    let spec = spec.unwrap_or_else(|| "3".into());
    let mut parts = spec.splitn(2, ',');
    let read = parts
        .next()
        .ok_or(ArgsError)?
        .trim()
        .parse()
        .map_err(|_| ArgsError)?;
    let write = parts
        .next()
        .map(|w| w.trim().parse().map_err(|_| ArgsError))
        .transpose()?;
    Ok((read, write))
}

#[cfg(unix)]
fn adopt(raw: u64) -> Option<File> {
    use std::os::unix::io::FromRawFd;
    let fd = i32::try_from(raw).ok().filter(|fd| *fd > 2)?;
    // Only adopt a descriptor that is actually open.
    std::fs::metadata(format!("/dev/fd/{fd}")).ok()?;
    // SAFETY: the caller handed this descriptor to us for exclusive use, it
    // is not stdin/stdout/stderr, and it was just checked to be open.
    Some(unsafe { File::from_raw_fd(fd) })
}

#[cfg(windows)]
fn adopt(raw: u64) -> Option<File> {
    use std::os::windows::io::{FromRawHandle, RawHandle};
    if raw == 0 || raw == u64::MAX {
        return None;
    }
    // SAFETY: the caller passed this inherited HANDLE value for our exclusive use.
    Some(unsafe { File::from_raw_handle(raw as usize as RawHandle) })
}

/// `--session --fd stdio`: the caller passed the channel as lokr's own stdin
/// (read) and stdout (write). This is how a Windows caller whose process
/// spawner inherits only the three standard handles reaches lokr; nothing
/// else in session mode writes to stdout.
pub fn wants_stdio(args: &[String]) -> bool {
    args.windows(2)
        .any(|pair| pair[0] == "--fd" && pair[1].trim() == "stdio")
}

impl Channel {
    /// Adopt stdin as the read end and stdout as the write end.
    pub fn adopt_stdio() -> Option<Self> {
        #[cfg(unix)]
        let (reader, writer) = {
            use std::os::fd::AsFd;
            (
                std::io::stdin().as_fd().try_clone_to_owned().ok()?,
                std::io::stdout().as_fd().try_clone_to_owned().ok()?,
            )
        };
        #[cfg(windows)]
        let (reader, writer) = {
            use std::os::windows::io::AsHandle;
            (
                std::io::stdin().as_handle().try_clone_to_owned().ok()?,
                std::io::stdout().as_handle().try_clone_to_owned().ok()?,
            )
        };
        Some(Self {
            reader: File::from(reader),
            writer: Arc::new(Mutex::new(File::from(writer))),
        })
    }

    pub fn adopt(read: u64, write: Option<u64>) -> Option<Self> {
        let reader = adopt(read)?;
        let writer = match write {
            Some(w) if w != read => adopt(w)?,
            _ => reader.try_clone().ok()?,
        };
        Some(Self {
            reader,
            writer: Arc::new(Mutex::new(writer)),
        })
    }
}

/// Writes protocol output. A write failure means the caller is gone.
#[derive(Clone)]
pub struct Writer(pub Arc<Mutex<File>>);

impl Writer {
    pub fn send(&self, message: &Outgoing) -> bool {
        let Ok(mut file) = self.0.lock() else {
            return false;
        };
        protocol::write_json(&mut *file, &message.to_json()).is_ok()
    }

    /// Send everything the dialog produced. `false` once the caller is gone.
    pub fn flush(&self, dialog: &mut Dialog) -> bool {
        let mut ok = true;
        for item in dialog.drain() {
            let Ok(mut file) = self.0.lock() else {
                return false;
            };
            ok &= match item {
                Send::Message(message) => {
                    protocol::write_json(&mut *file, &message.to_json()).is_ok()
                }
                Send::Secret(secret) => protocol::write_secret(&mut *file, &secret).is_ok(),
            };
        }
        let _ = self.0.lock().map(|mut f| f.flush());
        ok
    }
}

/// What the reader thread forwards.
pub enum Inbound {
    Message(Incoming),
    /// The caller closed its end or sent something invalid.
    Gone,
}

/// Read caller messages until end of stream, forwarding them to `tx`.
pub fn spawn_reader(mut reader: File, tx: mpsc::Sender<Inbound>) {
    std::thread::spawn(move || loop {
        let next = match protocol::read_frame(&mut reader) {
            Ok(Some(Frame::Json(value))) => match Incoming::from_json(value) {
                Ok(message) => Some(Inbound::Message(message)),
                // An unknown or malformed message is ignored, not fatal.
                Err(_) => continue,
            },
            // The caller never sends a secret.
            Ok(Some(Frame::Secret(_))) | Ok(None) | Err(_) => None,
        };
        let gone = next.is_none();
        if tx.send(next.unwrap_or(Inbound::Gone)).is_err() || gone {
            return;
        }
    });
}

/// Run one session on an adopted channel and return the exit status.
pub fn run(channel: Channel) -> i32 {
    let Channel { mut reader, writer } = channel;
    let writer = Writer(writer);
    if !writer.send(&Outgoing::Hello) {
        return Outcome::Failed.code();
    }
    // The first message must be `open`.
    let open = match protocol::read_frame(&mut reader) {
        Ok(Some(Frame::Json(value))) => match Incoming::from_json(value) {
            Ok(Incoming::Open(open)) => *open,
            _ => return Outcome::Failed.code(),
        },
        _ => return Outcome::Failed.code(),
    };
    let (tx, rx) = mpsc::channel();
    spawn_reader(reader, tx);
    let dialog = Dialog::new(open);
    if crate::request::interaction_disabled() {
        writer.send(&Outgoing::Unavailable {
            reason: "interaction is disabled (test mode)".into(),
        });
        return UNAVAILABLE;
    }
    #[cfg(feature = "gui")]
    if crate::session_ui::has_display() {
        match crate::session_ui::run_window(dialog, rx, writer.clone()) {
            Ok(outcome) => return outcome.code(),
            Err(fallback) => {
                let (dialog, rx) = *fallback;
                return run_tty(dialog, rx, &writer);
            }
        }
    }
    run_tty(dialog, rx, &writer)
}

/// The controlling-terminal fallback (spec 5.4 item 3), same protocol.
pub fn run_tty(mut dialog: Dialog, rx: mpsc::Receiver<Inbound>, writer: &Writer) -> i32 {
    match tty_loop(&mut dialog, &rx, writer) {
        Some(outcome) => outcome.code(),
        None => {
            writer.send(&Outgoing::Unavailable {
                reason: "no window and no controlling terminal".into(),
            });
            UNAVAILABLE
        }
    }
}

fn tty_loop(dialog: &mut Dialog, rx: &mpsc::Receiver<Inbound>, writer: &Writer) -> Option<Outcome> {
    #[cfg(unix)]
    let tty_name = "/dev/tty";
    #[cfg(windows)]
    let tty_name = "CONOUT$";
    let mut tty = std::fs::OpenOptions::new()
        .write(true)
        .open(tty_name)
        .ok()?;
    let open = dialog.open.clone();
    let _ = writeln!(tty, "\n{}", open.title);
    if let Some(command) = &open.command {
        match &open.host {
            Some(host) => {
                let _ = writeln!(tty, "Run as root on {host}: {command}");
            }
            None => {
                let _ = writeln!(tty, "Command: {command}");
            }
        }
    }
    if let Some(reason) = &open.reason {
        let _ = writeln!(tty, "Reason given by the agent: \"{reason}\"");
    }
    if dialog.has_field() {
        let _ = writeln!(tty, "Submit an empty input to cancel.");
    }
    if !open.durations.is_empty() {
        let _ = writeln!(
            tty,
            "Only \"{}\" can be chosen here.",
            open.durations[0].label
        );
    }
    let start = std::time::Instant::now();
    loop {
        if let Some(outcome) = dialog.outcome() {
            writer.flush(dialog);
            return Some(outcome);
        }
        if dialog.accepts_input() {
            for (line, _) in &dialog.error {
                let _ = writeln!(tty, "{line}");
            }
            let consent = !dialog.has_field();
            let prompt = if consent {
                "Press Enter to continue, or type n and Enter to cancel: ".to_owned()
            } else {
                format!("{}: ", dialog.field_label())
            };
            let line = Zeroizing::new(rpassword::prompt_password(prompt).ok()?);
            if line.is_empty() != consent {
                dialog.cancel();
            } else {
                // The TTY cannot show a picker; the first option is the safe one.
                dialog.duration = dialog
                    .open
                    .durations
                    .iter()
                    .position(|d| d.enabled)
                    .filter(|&i| i == 0);
                dialog.submit(Zeroizing::new(line.as_bytes().to_vec()));
                let _ = writeln!(tty, "Checking...");
            }
        } else if let crate::dialog::Phase::Downgraded { reason, .. }
        | crate::dialog::Phase::Failed { reason } = dialog.phase.clone()
        {
            let _ = writeln!(tty, "{reason}");
            dialog.acknowledge();
        } else if dialog.phase == crate::dialog::Phase::Exhausted {
            for (line, severity) in &dialog.error {
                if *severity == Severity::Error {
                    let _ = writeln!(tty, "{line}");
                }
            }
            dialog.acknowledge();
        }
        if !writer.flush(dialog) {
            return Some(Outcome::Failed);
        }
        if dialog.outcome().is_some() {
            continue;
        }
        if dialog.phase == crate::dialog::Phase::Verifying {
            match rx.recv_timeout(std::time::Duration::from_millis(250)) {
                Ok(Inbound::Message(message)) => dialog.message(message),
                Ok(Inbound::Gone) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Some(Outcome::Failed)
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
        dialog.tick(start.elapsed().as_secs_f64());
    }
}
