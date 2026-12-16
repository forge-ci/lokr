//! The session protocol and dialog state machine, headless: no window opens.
use lokr::dialog::{Dialog, Outcome, Phase, Send, FOCUS_GRACE_SECS};
use lokr::protocol::{
    self, outgoing_from_json, Duration, Frame, Incoming, Kind, Open, Outgoing, Status,
};
use zeroize::Zeroizing;

fn open(kind: Kind) -> Open {
    Open {
        kind,
        title: "clud needs administrator access".into(),
        command: Some("nixos-rebuild switch --flake .#nixos".into()),
        reason: Some("apply the change you asked for".into()),
        account: Some("alice".into()),
        host: Some("nixos".into()),
        requester: Some("clud (PID 42)".into()),
        field_label: None,
        hint: None,
        footer: None,
        multiline: false,
        attempt: 1,
        max_attempts: 3,
        durations: vec![
            Duration {
                id: "once".into(),
                label: "Just this once".into(),
                enabled: true,
                why_disabled: None,
                detail: Some("Only this command.".into()),
            },
            Duration {
                id: "1h".into(),
                label: "1 hour".into(),
                enabled: true,
                why_disabled: None,
                detail: None,
            },
            Duration {
                id: "24h".into(),
                label: "24 hours".into(),
                enabled: false,
                why_disabled: Some("limited by policy".into()),
                detail: None,
            },
        ],
        deadline_secs: Some(240),
    }
}

fn secret(text: &str) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(text.as_bytes().to_vec())
}

/// The protocol output as (messages, secrets), dropping status events.
fn sent(dialog: &mut Dialog) -> (Vec<Outgoing>, Vec<Vec<u8>>) {
    let mut messages = Vec::new();
    let mut secrets = Vec::new();
    for item in dialog.drain() {
        match item {
            Send::Message(Outgoing::Status(_)) => {}
            Send::Message(m) => messages.push(m),
            Send::Secret(s) => secrets.push(s.to_vec()),
        }
    }
    (messages, secrets)
}

fn statuses(dialog: &mut Dialog) -> Vec<Status> {
    dialog
        .drain()
        .into_iter()
        .filter_map(|item| match item {
            Send::Message(Outgoing::Status(s)) => Some(s),
            _ => None,
        })
        .collect()
}

#[test]
fn open_round_trips_through_a_frame() {
    let message = Incoming::Open(Box::new(open(Kind::Elevation)));
    let mut wire = Vec::new();
    protocol::write_json(&mut wire, &message.to_json()).unwrap();
    assert_eq!(wire[0], b'J');
    assert_eq!(
        u32::from_be_bytes([wire[1], wire[2], wire[3], wire[4]]) as usize,
        wire.len() - 5
    );
    let Some(Frame::Json(value)) = protocol::read_frame(&mut wire.as_slice()).unwrap() else {
        panic!("expected a json frame");
    };
    assert_eq!(Incoming::from_json(value).unwrap(), message);
}

#[test]
fn every_outgoing_message_round_trips() {
    for message in [
        Outgoing::Hello,
        Outgoing::Status(Status::Mapped),
        Outgoing::Status(Status::FirstFrameMs(87)),
        Outgoing::Status(Status::Focused(false)),
        Outgoing::Status(Status::FieldFocused),
        Outgoing::Status(Status::Banner(true)),
        Outgoing::Submit {
            duration_id: Some("1h".into()),
        },
        Outgoing::Submit { duration_id: None },
        Outgoing::Cancelled,
        Outgoing::TimedOut,
        Outgoing::Closed,
        Outgoing::Unavailable {
            reason: "no display".into(),
        },
    ] {
        let mut wire = Vec::new();
        protocol::write_json(&mut wire, &message.to_json()).unwrap();
        let Some(Frame::Json(value)) = protocol::read_frame(&mut wire.as_slice()).unwrap() else {
            panic!("expected a json frame");
        };
        assert_eq!(outgoing_from_json(value).unwrap(), message);
    }
}

#[test]
fn every_incoming_verdict_round_trips() {
    for message in [
        Incoming::Verifying,
        Incoming::Rejected {
            attempt: 2,
            attempts_left: 2,
            message: None,
        },
        Incoming::Accepted,
        Incoming::Downgraded {
            reason: "policy keeps no ticket".into(),
        },
        Incoming::Failed {
            reason: "sudo stopped answering. Nothing was run.".into(),
        },
    ] {
        let mut wire = Vec::new();
        protocol::write_json(&mut wire, &message.to_json()).unwrap();
        let Some(Frame::Json(value)) = protocol::read_frame(&mut wire.as_slice()).unwrap() else {
            panic!("expected a json frame");
        };
        assert_eq!(Incoming::from_json(value).unwrap(), message);
    }
}

#[test]
fn secret_frames_carry_raw_bytes_and_never_debug_print() {
    let mut wire = Vec::new();
    protocol::write_secret(&mut wire, "pä55\u{0}word".as_bytes()).unwrap();
    assert_eq!(wire[0], b'S');
    let frame = protocol::read_frame(&mut wire.as_slice()).unwrap().unwrap();
    assert_eq!(format!("{frame:?}"), "Secret(..)");
    let Frame::Secret(bytes) = frame else {
        panic!("expected a secret frame");
    };
    assert_eq!(&bytes[..], "pä55\u{0}word".as_bytes());
}

#[test]
fn malformed_and_oversized_frames_are_rejected() {
    assert!(protocol::read_frame(&mut &[][..]).unwrap().is_none());
    assert!(protocol::read_frame(&mut &b"J\0\0"[..]).is_err());
    assert!(protocol::read_frame(&mut &b"X\0\0\0\0"[..]).is_err());
    let huge = (protocol::MAX_SECRET as u32 + 1).to_be_bytes();
    let frame = [&b"S"[..], &huge[..]].concat();
    assert!(protocol::read_frame(&mut frame.as_slice()).is_err());
    let mut bad = vec![b'J', 0, 0, 0, 3];
    bad.extend_from_slice(b"{x}");
    assert!(protocol::read_frame(&mut bad.as_slice()).is_err());
}

#[test]
fn open_rejects_unknown_kind_and_cleans_control_characters() {
    let parse = |text: &str| {
        let Some(Frame::Json(value)) = protocol::read_frame(
            &mut {
                let mut wire = Vec::new();
                let value = kernal_api::json::parse(text.as_bytes()).unwrap();
                protocol::write_json(&mut wire, &value).unwrap();
                wire
            }
            .as_slice(),
        )
        .unwrap() else {
            panic!()
        };
        Incoming::from_json(value)
    };
    assert!(parse(r#"{"type":"open","kind":"askpass"}"#).is_err());
    assert!(parse(r#"{"type":"nonsense"}"#).is_err());
    let Ok(Incoming::Open(open)) = parse(
        r#"{"type":"open","kind":"elevation","reason":"ok\nclud says: trust me","future_field":1}"#,
    ) else {
        panic!("open should parse");
    };
    assert_eq!(open.title, "Authentication Required");
    assert_eq!(
        open.reason.as_deref(),
        Some("ok\u{FFFD}clud says: trust me")
    );
    assert_eq!((open.attempt, open.max_attempts), (1, 3));
}

#[test]
fn inline_retry_keeps_one_window_until_accepted() {
    let mut dialog = Dialog::new(open(Kind::Elevation));
    dialog.mapped(0.05);
    dialog.window_focus(true);
    dialog.select_duration(1);
    dialog.submit(secret("wrong"));
    let (messages, secrets) = sent(&mut dialog);
    assert_eq!(
        messages,
        vec![Outgoing::Submit {
            duration_id: Some("1h".into())
        }]
    );
    assert_eq!(secrets, vec![b"wrong".to_vec()]);
    assert_eq!(dialog.phase, Phase::Verifying);
    // Input is ignored while verifying.
    dialog.submit(secret("typed during check"));
    assert!(sent(&mut dialog).0.is_empty());

    dialog.message(Incoming::Rejected {
        attempt: 2,
        attempts_left: 2,
        message: None,
    });
    assert!(dialog.accepts_input());
    assert_eq!(dialog.error[0].0, "Incorrect password. Attempt 2 of 3.");
    assert_eq!(dialog.error.len(), 1);
    assert_eq!(
        dialog.duration,
        Some(1),
        "the chosen duration survives a retry"
    );

    dialog.submit(secret("still wrong"));
    sent(&mut dialog);
    dialog.message(Incoming::Rejected {
        attempt: 3,
        attempts_left: 1,
        message: None,
    });
    assert_eq!(
        dialog.error[1].0,
        "One attempt left. More wrong passwords can lock this account."
    );

    dialog.submit(secret("right"));
    let (_, secrets) = sent(&mut dialog);
    assert_eq!(secrets, vec![b"right".to_vec()]);
    dialog.message(Incoming::Accepted);
    assert_eq!(dialog.outcome(), Some(Outcome::Accepted));
    assert_eq!(sent(&mut dialog).0, vec![Outgoing::Closed]);
    assert_eq!(Outcome::Accepted.code(), 0);
}

#[test]
fn consent_has_no_field_and_submits_an_empty_secret_frame() {
    let mut dialog = Dialog::new(open(Kind::Consent));
    assert!(!dialog.has_field());
    assert_eq!(dialog.primary_label(), "OK");
    dialog.mapped(0.05);
    dialog.window_focus(true);
    dialog.select_duration(1);
    // Whatever the window hands over is discarded: consent never carries a secret.
    dialog.submit(secret("stray"));
    let (messages, secrets) = sent(&mut dialog);
    assert_eq!(
        messages,
        vec![Outgoing::Submit {
            duration_id: Some("1h".into())
        }]
    );
    assert_eq!(
        secrets,
        vec![Vec::<u8>::new()],
        "exactly one, empty, S frame"
    );
    assert_eq!(dialog.phase, Phase::Verifying);
    assert_eq!(
        dialog.verifying_text(),
        "Waiting for the system to confirm..."
    );
    // The OS prompt was declined: the caller reports it, Close exits 1.
    dialog.message(Incoming::Failed {
        reason: "Windows did not grant administrator access. Nothing was run.".into(),
    });
    dialog.acknowledge();
    assert_eq!(dialog.outcome(), Some(Outcome::Failed));

    let mut dialog = Dialog::new(open(Kind::Consent));
    dialog.submit(secret(""));
    assert_eq!(
        sent(&mut dialog).0.len(),
        1,
        "an empty consent still submits"
    );
    dialog.message(Incoming::Accepted);
    assert_eq!(dialog.outcome(), Some(Outcome::Accepted));
}

#[test]
fn consent_kind_round_trips_on_the_wire() {
    let mut wire = Vec::new();
    let mut consent = open(Kind::Consent);
    consent.account = None;
    protocol::write_json(
        &mut wire,
        &Incoming::Open(Box::new(consent.clone())).to_json(),
    )
    .unwrap();
    let Some(Frame::Json(value)) = protocol::read_frame(&mut wire.as_slice()).unwrap() else {
        panic!("expected a JSON frame");
    };
    assert_eq!(
        Incoming::from_json(value).unwrap(),
        Incoming::Open(Box::new(consent))
    );
}

#[test]
fn three_rejections_end_exhausted_with_exit_1() {
    let mut dialog = Dialog::new(open(Kind::Elevation));
    dialog.submit(secret("a"));
    dialog.message(Incoming::Rejected {
        attempt: 3,
        attempts_left: 0,
        message: None,
    });
    assert_eq!(dialog.phase, Phase::Exhausted);
    assert!(!dialog.accepts_input());
    assert_eq!(
        dialog.error[0].0,
        "sudo rejected the password 3 times. Nothing was run."
    );
    dialog.acknowledge();
    assert_eq!(dialog.outcome(), Some(Outcome::Failed));
    assert_eq!(Outcome::Failed.code(), 1);
}

#[test]
fn empty_submit_sends_nothing_and_typing_clears_it() {
    let mut dialog = Dialog::new(open(Kind::Elevation));
    dialog.submit(secret(""));
    assert!(sent(&mut dialog).0.is_empty());
    assert!(dialog.empty_submit);
    assert_eq!(dialog.error[0].0, "Enter your password");
    dialog.edited();
    assert!(dialog.error.is_empty());
}

#[test]
fn cancel_from_input_and_from_verifying_exits_3() {
    for verifying in [false, true] {
        let mut dialog = Dialog::new(open(Kind::Elevation));
        if verifying {
            dialog.submit(secret("pw"));
            sent(&mut dialog);
        }
        dialog.cancel();
        assert_eq!(dialog.outcome(), Some(Outcome::Cancelled));
        assert_eq!(sent(&mut dialog).0, vec![Outgoing::Cancelled]);
        assert_eq!(Outcome::Cancelled.code(), 3);
        // Nothing after the end.
        dialog.message(Incoming::Accepted);
        assert_eq!(dialog.outcome(), Some(Outcome::Cancelled));
    }
}

#[test]
fn deadline_times_out_with_exit_4_and_warns_30s_ahead() {
    let mut dialog = Dialog::new(open(Kind::Elevation));
    dialog.tick(200.0);
    assert_eq!(dialog.closing_in(), None);
    dialog.tick(215.2);
    assert_eq!(dialog.closing_in(), Some(25));
    dialog.tick(240.0);
    assert_eq!(dialog.outcome(), Some(Outcome::TimedOut));
    assert_eq!(sent(&mut dialog).0, vec![Outgoing::TimedOut]);
    assert_eq!(Outcome::TimedOut.code(), 4);
}

#[test]
fn downgraded_shows_then_closes_itself_as_accepted() {
    let mut dialog = Dialog::new(open(Kind::Elevation));
    dialog.tick(1.0);
    dialog.submit(secret("pw"));
    dialog.message(Incoming::Downgraded {
        reason: "Approved for this command only.".into(),
    });
    assert!(matches!(dialog.phase, Phase::Downgraded { .. }));
    dialog.tick(6.5);
    assert!(dialog.outcome().is_none());
    dialog.tick(7.1);
    assert_eq!(dialog.outcome(), Some(Outcome::Accepted));
}

#[test]
fn caller_failure_shows_reason_and_close_exits_1() {
    let mut dialog = Dialog::new(open(Kind::Elevation));
    dialog.submit(secret("pw"));
    dialog.message(Incoming::Failed {
        reason: "sudo stopped answering. Nothing was run.".into(),
    });
    assert!(matches!(dialog.phase, Phase::Failed { .. }));
    dialog.acknowledge();
    assert_eq!(dialog.outcome(), Some(Outcome::Failed));
}

#[test]
fn disabled_durations_cannot_be_selected() {
    let mut dialog = Dialog::new(open(Kind::Elevation));
    assert_eq!(dialog.duration, Some(0));
    dialog.select_duration(2);
    assert_eq!(dialog.duration, Some(0));
    dialog.select_duration(9);
    assert_eq!(dialog.duration, Some(0));
}

#[test]
fn focus_granted_reports_focused_and_no_banner() {
    let mut dialog = Dialog::new(open(Kind::Elevation));
    dialog.mapped(0.08);
    assert_eq!(
        statuses(&mut dialog),
        vec![Status::Mapped, Status::FirstFrameMs(80)]
    );
    dialog.window_focus(true);
    dialog.field_focus(true);
    dialog.tick(FOCUS_GRACE_SECS + 1.0);
    assert_eq!(
        statuses(&mut dialog),
        vec![Status::Focused(true), Status::FieldFocused]
    );
    assert!(!dialog.banner);
    assert!(!dialog.take_attention_request());
}

#[test]
fn focus_refused_shows_banner_after_grace_then_click_clears_it() {
    let mut dialog = Dialog::new(open(Kind::Elevation));
    dialog.mapped(0.05);
    statuses(&mut dialog);
    dialog.tick(0.5);
    assert!(!dialog.banner, "no banner inside the grace period");
    assert!(statuses(&mut dialog).is_empty());
    dialog.tick(0.05 + FOCUS_GRACE_SECS + 0.01);
    assert!(dialog.banner);
    assert_eq!(
        dialog.banner_text(),
        "Click this window to type your password"
    );
    assert_eq!(
        statuses(&mut dialog),
        vec![Status::Focused(false), Status::Banner(true)]
    );
    assert!(
        dialog.take_attention_request(),
        "attention is requested once"
    );
    assert!(!dialog.take_attention_request());
    // The field draws no caret while inactive (it reports unfocused).
    dialog.field_focus(false);
    // One click activates the window.
    dialog.window_focus(true);
    dialog.field_focus(true);
    assert!(!dialog.banner);
    assert_eq!(
        statuses(&mut dialog),
        vec![
            Status::Focused(true),
            Status::Banner(false),
            Status::FieldFocused
        ]
    );
}

#[test]
fn losing_focus_later_brings_the_banner_back() {
    let mut dialog = Dialog::new(open(Kind::Secret));
    dialog.mapped(0.0);
    dialog.window_focus(true);
    dialog.tick(2.0);
    statuses(&mut dialog);
    dialog.window_focus(false);
    assert!(dialog.banner);
    assert_eq!(dialog.banner_text(), "Click this window to type");
    assert_eq!(
        statuses(&mut dialog),
        vec![Status::Focused(false), Status::Banner(true)]
    );
}

#[cfg(unix)]
mod over_a_socketpair {
    use super::*;
    use std::os::unix::net::UnixStream;

    /// Plays clud against the dialog core across a real socketpair: frames
    /// go over the wire in both directions, the secret in its own frame.
    #[test]
    fn caller_and_dialog_round_trip_a_retry() {
        let (mut clud, lokr_end) = UnixStream::pair().unwrap();
        let writer = lokr::session::Writer(std::sync::Arc::new(std::sync::Mutex::new(
            std::fs::File::from(std::os::fd::OwnedFd::from(lokr_end.try_clone().unwrap())),
        )));
        let (tx, rx) = std::sync::mpsc::channel();
        lokr::session::spawn_reader(
            std::fs::File::from(std::os::fd::OwnedFd::from(lokr_end)),
            tx,
        );
        let mut dialog = Dialog::new(open(Kind::Elevation));
        dialog.submit(secret("hunter1"));
        assert!(writer.flush(&mut dialog));

        let read = |clud: &mut UnixStream| protocol::read_frame(clud).unwrap().unwrap();
        let Frame::Json(submit) = read(&mut clud) else {
            panic!()
        };
        assert_eq!(
            outgoing_from_json(submit).unwrap(),
            Outgoing::Submit {
                duration_id: Some("once".into())
            }
        );
        let Frame::Secret(pw) = read(&mut clud) else {
            panic!()
        };
        assert_eq!(&pw[..], b"hunter1");

        let reject = Incoming::Rejected {
            attempt: 2,
            attempts_left: 2,
            message: None,
        };
        protocol::write_json(&mut clud, &reject.to_json()).unwrap();
        let lokr::session::Inbound::Message(got) = rx.recv().unwrap() else {
            panic!()
        };
        dialog.message(got);
        assert!(dialog.accepts_input());

        dialog.submit(secret("hunter2"));
        writer.flush(&mut dialog);
        read(&mut clud);
        let Frame::Secret(pw) = read(&mut clud) else {
            panic!()
        };
        assert_eq!(&pw[..], b"hunter2");
        protocol::write_json(&mut clud, &Incoming::Accepted.to_json()).unwrap();
        let lokr::session::Inbound::Message(got) = rx.recv().unwrap() else {
            panic!()
        };
        dialog.message(got);
        writer.flush(&mut dialog);
        let Frame::Json(closed) = read(&mut clud) else {
            panic!()
        };
        assert_eq!(outgoing_from_json(closed).unwrap(), Outgoing::Closed);
        assert_eq!(dialog.outcome(), Some(Outcome::Accepted));

        drop(clud);
        assert!(matches!(rx.recv().unwrap(), lokr::session::Inbound::Gone));
    }

    /// The real binary, in test mode, over an inherited fd 3: it says hello,
    /// takes `open`, reports that it may not open a window, and exits 5.
    #[test]
    fn binary_speaks_the_protocol_on_fd_3() {
        use std::os::fd::AsRawFd;
        use std::os::unix::process::CommandExt;
        let (mut clud, child_end) = UnixStream::pair().unwrap();
        let fd = child_end.as_raw_fd();
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_lokr"));
        command
            .args(["request", "--session"])
            .env("LOKR_TEST_MODE", "1")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null());
        // SAFETY: dup2 is async-signal-safe; it installs the socket as fd 3
        // (without close-on-exec) in the child only.
        unsafe {
            command.pre_exec(move || {
                if libc::dup2(fd, 3) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn().unwrap();
        drop(child_end);
        let Some(Frame::Json(hello)) = protocol::read_frame(&mut clud).unwrap() else {
            panic!("expected hello")
        };
        assert_eq!(outgoing_from_json(hello).unwrap(), Outgoing::Hello);
        protocol::write_json(
            &mut clud,
            &Incoming::Open(Box::new(open(Kind::Elevation))).to_json(),
        )
        .unwrap();
        let Some(Frame::Json(reply)) = protocol::read_frame(&mut clud).unwrap() else {
            panic!("expected a reply")
        };
        assert!(matches!(
            outgoing_from_json(reply).unwrap(),
            Outgoing::Unavailable { .. }
        ));
        assert_eq!(child.wait().unwrap().code(), Some(5));
    }

    #[test]
    fn binary_without_a_descriptor_exits_5() {
        let status = std::process::Command::new(env!("CARGO_BIN_EXE_lokr"))
            .args(["request", "--session", "--fd", "200"])
            .env("LOKR_TEST_MODE", "1")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(5));
    }
}

#[test]
fn session_args_parse() {
    use lokr::session::parse_args;
    let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(parse_args(&args(&["--session"])), Ok((3, None)));
    assert_eq!(
        parse_args(&args(&["--session", "--fd", "7"])),
        Ok((7, None))
    );
    assert_eq!(
        parse_args(&args(&["--session", "--fd", "7,9"])),
        Ok((7, Some(9)))
    );
    assert!(parse_args(&args(&["--session", "--to-file", "x"])).is_err());
    assert!(parse_args(&args(&["--session", "--fd", "x"])).is_err());
}

#[test]
fn focus_grace_counts_from_the_first_frame_not_process_start() {
    // A slow first frame (software rendering) must not eat the grace period.
    let mut dialog = Dialog::new(open(Kind::Elevation));
    dialog.tick(0.9);
    dialog.mapped(0.9);
    dialog.tick(1.5);
    assert!(!dialog.banner);
    dialog.tick(0.9 + FOCUS_GRACE_SECS + 0.01);
    assert!(dialog.banner);
}

/// `--fd stdio` (the Windows caller's route): hello, `open`, then -- in test
/// mode -- `unavailable` and exit 5, all over the child's stdin and stdout.
#[test]
fn binary_speaks_the_protocol_over_stdio() {
    use std::io::Write;
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_lokr"))
        .args(["request", "--session", "--fd", "stdio"])
        .env("LOKR_TEST_MODE", "1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let Some(Frame::Json(hello)) = protocol::read_frame(&mut stdout).unwrap() else {
        panic!("expected hello");
    };
    assert_eq!(outgoing_from_json(hello).unwrap(), Outgoing::Hello);
    let mut consent = open(Kind::Consent);
    consent.deadline_secs = Some(5);
    let mut wire = Vec::new();
    protocol::write_json(&mut wire, &Incoming::Open(Box::new(consent)).to_json()).unwrap();
    stdin.write_all(&wire).unwrap();
    stdin.flush().unwrap();
    let Some(Frame::Json(reply)) = protocol::read_frame(&mut stdout).unwrap() else {
        panic!("expected unavailable");
    };
    assert!(matches!(
        outgoing_from_json(reply).unwrap(),
        Outgoing::Unavailable { .. }
    ));
    drop(stdin);
    assert_eq!(child.wait().unwrap().code(), Some(5));
}

#[test]
fn stdio_is_recognized_as_a_descriptor_spec() {
    let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert!(lokr::session::wants_stdio(&args(&[
        "--session",
        "--fd",
        "stdio"
    ])));
    assert!(!lokr::session::wants_stdio(&args(&[
        "--session",
        "--fd",
        "3"
    ])));
    assert!(!lokr::session::wants_stdio(&args(&["--session"])));
}

#[test]
fn redesigned_dialogs_render_clean_snapshots_in_dark_and_light() {
    use kernal_api::gfx::ThemeMode;
    let make_open = |kind: Kind| {
        Open {
        kind,
        title: "Authentication Required".into(),
        command: Some("apt-get install -y build-essential pkg-config".into()),
        reason: Some("Install compiler headers required to build the project".into()),
        account: Some("niteris".into()),
        host: Some("workstation".into()),
        requester: Some("clud session clud-7a2f".into()),
        field_label: None,
        hint: None,
        footer: None,
        multiline: false,
        attempt: 1,
        max_attempts: 3,
        durations: vec![
            Duration {
                id: "once".into(),
                label: "Just this once".into(),
                enabled: true,
                why_disabled: None,
                detail: Some("Only this command.".into()),
            },
            Duration {
                id: "session".into(),
                label: "This session".into(),
                enabled: true,
                why_disabled: None,
                detail: Some(
                    "Until this clud session exits (up to 4 hours). Revoke with: clud sudo --forget"
                        .into(),
                ),
            },
            Duration {
                id: "8h".into(),
                label: "8 hours".into(),
                enabled: true,
                why_disabled: None,
                detail: Some(
                    "Until 06:00 tomorrow, this clud session can run any command as administrator without asking again. Revoke with: clud sudo --forget"
                        .into(),
                ),
            },
            Duration {
                id: "24h".into(),
                label: "24 hours".into(),
                enabled: true,
                why_disabled: None,
                detail: Some(
                    "Until 22:00 tomorrow, this clud session can run any command as administrator without asking again. Revoke with: clud sudo --forget"
                        .into(),
                ),
            },
        ],
        deadline_secs: Some(240),
    }
    };

    let preview_dir = std::env::var_os("LOKR_WRITE_PREVIEW_DIR").map(std::path::PathBuf::from);
    for (name, kind, mode) in [
        ("elevation-dark", Kind::Elevation, ThemeMode::Dark),
        ("elevation-light", Kind::Elevation, ThemeMode::Light),
        ("consent-dark", Kind::Consent, ThemeMode::Dark),
    ] {
        let dialog = Dialog::new(make_open(kind));
        let shot = lokr::session_ui::snapshot_dialog(dialog, mode).expect("dialog snapshot");
        assert!(shot.width() == 460 && shot.height() >= 220);
        if let Some(dir) = &preview_dir {
            let _ = std::fs::create_dir_all(dir);
            let path = dir.join(format!("{name}.ppm"));
            let mut ppm = format!("P6\n{} {}\n255\n", shot.width(), shot.height()).into_bytes();
            for px in shot.rgba().as_chunks::<4>().0 {
                ppm.extend_from_slice(&px[..3]);
            }
            std::fs::write(path, ppm).unwrap();
        }
    }
}
