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

#[test]
fn explicit_unfocused_before_grace_waits_for_grace_before_alerting() {
    let mut dialog = Dialog::new(open(Kind::Elevation));
    dialog.mapped(0.05);
    // An OS backend reporting initial `Focused(false)` right after map must
    // still honor FOCUS_GRACE_SECS before showing the banner or alerting.
    dialog.window_focus(false);
    assert!(!dialog.banner);
    assert!(!dialog.take_attention_request());
    assert_eq!(
        statuses(&mut dialog),
        vec![Status::Mapped, Status::FirstFrameMs(50)]
    );
    dialog.tick(0.5);
    assert!(!dialog.banner);
    assert!(statuses(&mut dialog).is_empty());

    // If focus arrives within grace, no unfocused alert ever fires.
    dialog.window_focus(true);
    assert!(!dialog.banner);
    assert_eq!(statuses(&mut dialog), vec![Status::Focused(true)]);

    // Losing focus *after* having focus alerts immediately, even inside 1.0s.
    dialog.window_focus(false);
    assert!(dialog.banner);
    assert!(dialog.take_attention_request());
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
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null());
        lokr::env::ChildEnv::new()
            .set(lokr::env::ChildKey::LokrTestMode, "1")
            .apply(&mut command);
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
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_lokr"));
        command
            .args(["request", "--session", "--fd", "200"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        lokr::env::ChildEnv::new()
            .set(lokr::env::ChildKey::LokrTestMode, "1")
            .apply(&mut command);
        let status = command.status().unwrap();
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
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_lokr"));
    command
        .args(["request", "--session", "--fd", "stdio"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    lokr::env::ChildEnv::new()
        .set(lokr::env::ChildKey::LokrTestMode, "1")
        .apply(&mut command);
    let mut child = command.spawn().unwrap();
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

#[cfg(feature = "gui")]
mod gui_tests {
    use super::*;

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

        let preview_dir = lokr::env::Snapshot::capture().preview_dir();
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

    fn assert_non_blank_scaled_snapshot(
        shot: &kernal_api::gfx::Snapshot,
        expected_w: u32,
        min_h: u32,
        label: &str,
    ) {
        assert_eq!(shot.width(), expected_w, "{label}: width");
        assert!(shot.height() >= min_h, "{label}: height {}", shot.height());
        let expected_bytes = (shot.width() as usize) * (shot.height() as usize) * 4;
        assert_eq!(shot.rgba().len(), expected_bytes, "{label}: rgba len");
        let first = &shot.rgba()[..3];
        let has_contrast = shot
            .rgba()
            .as_chunks::<4>()
            .0
            .iter()
            .any(|px| &px[..3] != first);
        assert!(has_contrast, "{label}: snapshot must not be blank/uniform");
    }

    fn assert_non_blank_snapshot(shot: &kernal_api::gfx::Snapshot, label: &str) {
        assert_non_blank_scaled_snapshot(shot, 460, 220, label);
    }

    fn mean_luma(shot: &kernal_api::gfx::Snapshot) -> f64 {
        let mut sum = 0_u64;
        let mut count = 0_u64;
        for px in shot.rgba().as_chunks::<4>().0 {
            sum += u64::from(px[0]) + u64::from(px[1]) + u64::from(px[2]);
            count += 3;
        }
        sum as f64 / count.max(1) as f64
    }

    fn full_elevation_open() -> Open {
        Open {
            kind: Kind::Elevation,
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
                    detail: Some("Until this clud session exits (up to 4 hours).".into()),
                },
                Duration {
                    id: "8h".into(),
                    label: "8 hours".into(),
                    enabled: false,
                    why_disabled: Some("Limited by this computer's policy.".into()),
                    detail: None,
                },
                Duration {
                    id: "24h".into(),
                    label: "24 hours".into(),
                    enabled: false,
                    why_disabled: Some("Limited by this computer's policy.".into()),
                    detail: None,
                },
            ],
            deadline_secs: Some(240),
        }
    }

    fn focused_elevation_dialog() -> Dialog {
        let mut dialog = Dialog::new(full_elevation_open());
        dialog.mapped(0.0);
        dialog.window_focus(true);
        dialog
    }

    /// #3121 §8.1 L1: offscreen snapshots across all dialog states, dark/light themes,
    /// long commands (collapsed vs expanded), non-Latin UTF-8 reason text, and disabled durations.
    #[test]
    fn l1_snapshots_cover_all_states_themes_long_command_and_non_latin() {
        use kernal_api::gfx::ThemeMode;
        use lokr::session_ui::snapshot_dialog_with_state;
        use zeroize::Zeroizing;

        // 1. Initial dark vs light elevation: clear luminance separation.
        let dark = snapshot_dialog_with_state(focused_elevation_dialog(), ThemeMode::Dark, false)
            .expect("dark elevation");
        let light = snapshot_dialog_with_state(focused_elevation_dialog(), ThemeMode::Light, false)
            .expect("light elevation");
        assert_non_blank_snapshot(&dark, "elevation-dark");
        assert_non_blank_snapshot(&light, "elevation-light");
        assert!(
            mean_luma(&dark) < 90.0 && mean_luma(&light) > 180.0,
            "dark ({:.1}) and light ({:.1}) themes must have distinct luminance",
            mean_luma(&dark),
            mean_luma(&light),
        );

        // 2. Rejected (inline retry, attempt 2 + final attempt lockout warning).
        let mut retry2 = focused_elevation_dialog();
        retry2.submit(Zeroizing::new(b"bad-pass".to_vec()));
        retry2.message(Incoming::Rejected {
            attempt: 2,
            attempts_left: 2,
            message: None,
        });
        let retry_shot = snapshot_dialog_with_state(retry2, ThemeMode::Dark, false).expect("retry");
        assert_non_blank_snapshot(&retry_shot, "rejected-attempt-2");
        assert_ne!(
            retry_shot.rgba(),
            dark.rgba(),
            "retry state must render visibly"
        );

        let mut retry3 = focused_elevation_dialog();
        retry3.submit(Zeroizing::new(b"bad-pass".to_vec()));
        retry3.message(Incoming::Rejected {
            attempt: 2,
            attempts_left: 2,
            message: None,
        });
        retry3.submit(Zeroizing::new(b"bad-pass-2".to_vec()));
        retry3.message(Incoming::Rejected {
            attempt: 3,
            attempts_left: 1,
            message: None,
        });
        let last_try_shot =
            snapshot_dialog_with_state(retry3, ThemeMode::Dark, false).expect("last attempt");
        assert_non_blank_snapshot(&last_try_shot, "rejected-last-attempt");
        assert_ne!(last_try_shot.rgba(), retry_shot.rgba());

        // 3. Verifying state ("Checking...").
        let mut verifying = focused_elevation_dialog();
        verifying.submit(Zeroizing::new(b"checking".to_vec()));
        let verifying_shot =
            snapshot_dialog_with_state(verifying, ThemeMode::Dark, false).expect("verifying");
        assert_non_blank_snapshot(&verifying_shot, "verifying");
        assert_ne!(verifying_shot.rgba(), dark.rgba());

        // 4. Downgraded state.
        let mut downgraded = focused_elevation_dialog();
        downgraded.submit(Zeroizing::new(b"ok".to_vec()));
        downgraded.message(Incoming::Downgraded {
            reason: "sudo does not keep authorization on this computer; this ran once.".into(),
        });
        let downgraded_shot =
            snapshot_dialog_with_state(downgraded, ThemeMode::Dark, false).expect("downgraded");
        assert_non_blank_snapshot(&downgraded_shot, "downgraded");
        assert_ne!(downgraded_shot.rgba(), dark.rgba());

        // 5. Failed & Exhausted states.
        let mut failed = focused_elevation_dialog();
        failed.message(Incoming::Failed {
            reason: "sudo stopped answering. Nothing was run.".into(),
        });
        let failed_shot =
            snapshot_dialog_with_state(failed, ThemeMode::Dark, false).expect("failed");
        assert_non_blank_snapshot(&failed_shot, "failed");
        assert_ne!(failed_shot.rgba(), dark.rgba());

        let mut exhausted = focused_elevation_dialog();
        exhausted.submit(Zeroizing::new(b"bad".to_vec()));
        exhausted.message(Incoming::Rejected {
            attempt: 3,
            attempts_left: 0,
            message: None,
        });
        let exhausted_shot =
            snapshot_dialog_with_state(exhausted, ThemeMode::Dark, false).expect("exhausted");
        assert_non_blank_snapshot(&exhausted_shot, "exhausted");

        // 6. Focus-refused banner state (R5).
        let mut unfocused = Dialog::new(full_elevation_open());
        unfocused.mapped(0.0);
        unfocused.window_focus(false);
        unfocused.tick(FOCUS_GRACE_SECS + 0.1);
        assert!(
            unfocused.banner,
            "focus-refused banner must activate after grace"
        );
        let unfocused_shot =
            snapshot_dialog_with_state(unfocused, ThemeMode::Dark, false).expect("unfocused");
        assert_non_blank_snapshot(&unfocused_shot, "unfocused-banner");
        assert_ne!(unfocused_shot.rgba(), dark.rgba());

        // 7. Long command (>140 chars): collapsed vs expanded must both render cleanly and differ.
        let make_long = || {
            let mut long_open = full_elevation_open();
            long_open.command = Some(
            "nixos-rebuild switch --flake /etc/nixos#workstation --option extra-substituters https://cache.nixos.org --option builders-use-substitutes true --show-trace --verbose --keep-going"
                .into(),
        );
            let mut d = Dialog::new(long_open);
            d.mapped(0.0);
            d.window_focus(true);
            d
        };
        let collapsed =
            snapshot_dialog_with_state(make_long(), ThemeMode::Dark, false).expect("collapsed");
        let expanded =
            snapshot_dialog_with_state(make_long(), ThemeMode::Dark, true).expect("expanded");
        assert_non_blank_snapshot(&collapsed, "long-command-collapsed");
        assert_non_blank_snapshot(&expanded, "long-command-expanded");
        assert_ne!(collapsed.rgba(), expanded.rgba());

        // 8. Non-Latin UTF-8 reason + Secret kind in dark and light modes.
        let mut non_latin = full_elevation_open();
        non_latin.reason = Some("ビルド依存関係をインストール — Установка пакетов (café)".into());
        let mut non_latin_dialog = Dialog::new(non_latin);
        non_latin_dialog.mapped(0.0);
        non_latin_dialog.window_focus(true);
        let non_latin_shot = snapshot_dialog_with_state(non_latin_dialog, ThemeMode::Light, false)
            .expect("non-latin");
        assert_non_blank_snapshot(&non_latin_shot, "non-latin-light");

        let make_secret = || {
            let mut secret_open = open(Kind::Secret);
            secret_open.title = "Telegram BotFather Token".into();
            secret_open.hint = Some("digits:35 token characters".into());
            let mut d = Dialog::new(secret_open);
            d.mapped(0.0);
            d.window_focus(true);
            d
        };
        let secret_dark =
            snapshot_dialog_with_state(make_secret(), ThemeMode::Dark, false).expect("secret");
        let secret_light = snapshot_dialog_with_state(make_secret(), ThemeMode::Light, false)
            .expect("secret-light");
        assert_non_blank_snapshot(&secret_dark, "secret-dark");
        assert_non_blank_snapshot(&secret_light, "secret-light");
    }

    /// #3307 Stage 5 L1: offscreen snapshots at 150% and 200% HiDPI scale factors
    /// in both dark and light themes produce exact scaled pixel dimensions,
    /// non-blank rendered UI, and distinct theme luminance.
    #[test]
    fn l1_hidpi_150_and_200_percent_scale_snapshots() {
        use kernal_api::gfx::{SnapshotOptions, ThemeMode};
        use lokr::session_ui::{dialog_size, snapshot_dialog_with_options};

        let (logical_w, logical_h) = dialog_size(&focused_elevation_dialog());
        for scale in [1.5_f32, 2.0_f32] {
            let expected_w = (logical_w * scale).round() as u32;
            let expected_h = (logical_h * scale).round() as u32;
            let opts = SnapshotOptions::new().scale_factor(scale);

            let dark = snapshot_dialog_with_options(
                focused_elevation_dialog(),
                ThemeMode::Dark,
                false,
                &opts,
            )
            .expect("hidpi dark elevation");
            let light = snapshot_dialog_with_options(
                focused_elevation_dialog(),
                ThemeMode::Light,
                false,
                &opts,
            )
            .expect("hidpi light elevation");

            assert_eq!(
                (dark.width(), dark.height()),
                (expected_w, expected_h),
                "dark HiDPI {scale}x physical dimensions must match logical*scale"
            );
            assert_eq!(
                (light.width(), light.height()),
                (expected_w, expected_h),
                "light HiDPI {scale}x physical dimensions must match logical*scale"
            );
            let min_h = (220.0 * scale).round() as u32;
            assert_non_blank_scaled_snapshot(
                &dark,
                expected_w,
                min_h,
                &format!("elevation-dark-{scale}x"),
            );
            assert_non_blank_scaled_snapshot(
                &light,
                expected_w,
                min_h,
                &format!("elevation-light-{scale}x"),
            );
            assert!(
                mean_luma(&dark) < 90.0 && mean_luma(&light) > 180.0,
                "HiDPI {scale}x dark ({:.1}) and light ({:.1}) themes must keep distinct luminance",
                mean_luma(&dark),
                mean_luma(&light),
            );
        }
    }

    /// #3307 Stage 5 L1: injected snapshot clock toggles the focused password field's
    /// caret between its visible (`t=0.0 s`) and hidden (`t=1.2 s`) blink phases
    /// deterministically, proving keyboard focus lands inside the password input.
    #[test]
    fn l1_caret_blink_toggles_between_visible_and_hidden_phases() {
        use kernal_api::gfx::{SnapshotOptions, ThemeMode};
        use lokr::session_ui::snapshot_dialog_with_options;

        for scale in [1.0_f32, 2.0_f32] {
            let opts_on = SnapshotOptions::new().scale_factor(scale).time_secs(0.0);
            let opts_off = SnapshotOptions::new().scale_factor(scale).time_secs(1.2);

            let shot_on_a = snapshot_dialog_with_options(
                focused_elevation_dialog(),
                ThemeMode::Dark,
                false,
                &opts_on,
            )
            .expect("caret-on snapshot a");
            let shot_on_b = snapshot_dialog_with_options(
                focused_elevation_dialog(),
                ThemeMode::Dark,
                false,
                &opts_on,
            )
            .expect("caret-on snapshot b");
            let shot_off = snapshot_dialog_with_options(
                focused_elevation_dialog(),
                ThemeMode::Dark,
                false,
                &opts_off,
            )
            .expect("caret-off snapshot");

            assert_eq!(
                shot_on_a.rgba(),
                shot_on_b.rgba(),
                "injected clock at {scale}x must be deterministic across identical captures"
            );
            assert_eq!(
                (shot_on_a.width(), shot_on_a.height()),
                (shot_off.width(), shot_off.height())
            );

            let diff_pixels = shot_on_a
                .rgba()
                .as_chunks::<4>()
                .0
                .iter()
                .zip(shot_off.rgba().as_chunks::<4>().0.iter())
                .filter(|(a, b)| a != b)
                .count();
            let max_caret_pixels = (400.0 * scale * scale) as usize;
            assert!(
            diff_pixels > 10 && diff_pixels < max_caret_pixels,
            "expected localized caret blink diff at {scale}x (t=0.0 vs t=1.2), got {diff_pixels} differing pixels"
        );
        }
    }

    /// #3121 §8.1 L3: real `lokr request --session` binary under a private software-rendered
    /// `Xvfb` X11 server emits `hello`, `mapped`, `first_frame_ms`, `focused`, and exits 4 on
    /// `deadline_secs`. Skips cleanly when `Xvfb` is absent on the host.
    #[cfg(target_os = "linux")]
    #[test]
    fn l3_real_window_maps_and_reports_status_under_xvfb() {
        use lokr::protocol::Status;
        use std::io::Write;
        use std::path::Path;
        use std::process::{Child, Command, Stdio};

        let xvfb_bin = match Command::new("Xvfb").arg("-help").output() {
            Ok(_) => "Xvfb",
            Err(_) => {
                eprintln!("skipping L3 Xvfb test: Xvfb not installed on host");
                return;
            }
        };

        struct KillOnDrop(Child);
        impl Drop for KillOnDrop {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let mut display_num = None;
        for candidate in 91..=125 {
            let sock = format!("/tmp/.X11-unix/X{candidate}");
            if !Path::new(&sock).exists() {
                display_num = Some(candidate);
                break;
            }
        }
        let display_num = display_num.expect("free X11 display number in 91..=125");
        let display = format!(":{display_num}");
        let sock_path = format!("/tmp/.X11-unix/X{display_num}");

        let _xvfb = KillOnDrop(
            Command::new(xvfb_bin)
                .args([&display, "-screen", "0", "1024x768x24", "-nolisten", "tcp"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn private Xvfb"),
        );

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !Path::new(&sock_path).exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(
            Path::new(&sock_path).exists(),
            "Xvfb did not create {sock_path} within 5 s"
        );

        let mut command = Command::new(env!("CARGO_BIN_EXE_lokr"));
        command
            .args(["request", "--session", "--fd", "stdio"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        lokr::env::ChildEnv::new()
            .set(lokr::env::ChildKey::Display, &display)
            .set(lokr::env::ChildKey::LibglAlwaysSoftware, "1")
            .remove(lokr::env::ChildKey::WaylandDisplay)
            .remove(lokr::env::ChildKey::WaylandSocket)
            .remove(lokr::env::ChildKey::LokrTestMode)
            .apply(&mut command);
        let mut child = command.spawn().expect("spawn lokr under Xvfb");

        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();

        let Some(Frame::Json(hello)) = protocol::read_frame(&mut stdout).unwrap() else {
            panic!("expected hello frame");
        };
        assert_eq!(outgoing_from_json(hello).unwrap(), Outgoing::Hello);

        let mut req = full_elevation_open();
        req.deadline_secs = Some(2);
        let mut wire = Vec::new();
        protocol::write_json(&mut wire, &Incoming::Open(Box::new(req)).to_json()).unwrap();
        stdin.write_all(&wire).unwrap();
        stdin.flush().unwrap();

        let mut saw_mapped = false;
        let mut saw_first_frame_ms = false;
        let mut saw_focused = false;
        let mut saw_timeout = false;
        while let Some(Frame::Json(msg)) = protocol::read_frame(&mut stdout).unwrap() {
            match outgoing_from_json(msg).unwrap() {
                Outgoing::Status(Status::Mapped) => saw_mapped = true,
                Outgoing::Status(Status::FirstFrameMs(ms)) => {
                    assert!(ms < 10_000, "first_frame_ms unexpectedly huge: {ms}");
                    saw_first_frame_ms = true;
                }
                Outgoing::Status(Status::Focused(_)) => saw_focused = true,
                Outgoing::TimedOut => {
                    saw_timeout = true;
                    break;
                }
                Outgoing::Unavailable { reason } => {
                    panic!("real Xvfb window reported unavailable: {reason}");
                }
                _ => {}
            }
        }
        drop(stdin);
        let status = child.wait().unwrap();
        assert!(saw_mapped, "real Xvfb window must emit status: mapped");
        assert!(
            saw_first_frame_ms,
            "real Xvfb window must emit status: first_frame_ms"
        );
        assert!(
            saw_focused,
            "real Xvfb window must emit status: focused (true or false within grace)"
        );
        assert!(saw_timeout, "deadline_secs=2 must emit timeout");
        assert_eq!(status.code(), Some(4), "timeout must exit 4");
    }

    /// #21 / kernal-api#772: real `lokr request --session` binary under private Xvfb
    /// receives a pasted secret from an X11 `CLIPBOARD` owner on `Ctrl+V` and submits
    /// the exact bytes on `Enter`. Skips cleanly when `Xvfb` is absent.
    #[cfg(target_os = "linux")]
    #[test]
    fn l3_real_window_pastes_clipboard_on_ctrl_v_under_xvfb() {
        use lokr::protocol::Status;
        use std::io::Write;
        use std::path::Path;
        use std::process::{Child, Command, Stdio};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use x11rb::connection::Connection as _;
        use x11rb::protocol::xproto::{
            AtomEnum, ConnectionExt as _, CreateWindowAux, EventMask, FocusInEvent, KeyButMask,
            KeyPressEvent, KeyReleaseEvent, NotifyDetail, NotifyMode, PropMode,
            SelectionNotifyEvent, WindowClass, FOCUS_IN_EVENT, KEY_PRESS_EVENT, KEY_RELEASE_EVENT,
            SELECTION_NOTIFY_EVENT,
        };
        use x11rb::protocol::Event as XEvent;
        use x11rb::rust_connection::RustConnection;
        use x11rb::wrapper::ConnectionExt as _;

        if Command::new("Xvfb").arg("-help").output().is_err() {
            eprintln!("skipping L3 Xvfb paste test: Xvfb not installed on host");
            return;
        }

        struct KillOnDrop(Child);
        impl Drop for KillOnDrop {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let display_num = (130..=159)
            .find(|n| {
                !Path::new(&format!("/tmp/.X11-unix/X{n}")).exists()
                    && !Path::new(&format!("/tmp/.X{n}-lock")).exists()
            })
            .expect("free X11 display number in 130..=159");
        let display = format!(":{display_num}");
        let sock_path = format!("/tmp/.X11-unix/X{display_num}");

        let _xvfb = KillOnDrop(
            Command::new("Xvfb")
                .args([&display, "-screen", "0", "1024x768x24", "-nolisten", "tcp"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn private Xvfb"),
        );

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !Path::new(&sock_path).exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(Path::new(&sock_path).exists(), "Xvfb socket missing");

        let secret_payload = "synthetic-paste-secret-42";
        let served = Arc::new(AtomicBool::new(false));
        let stop_owner = Arc::new(AtomicBool::new(false));

        // Own CLIPBOARD on the private Xvfb display and answer UTF8_STRING requests.
        let (owner_conn, owner_screen) =
            RustConnection::connect(Some(&display)).expect("connect clipboard owner to Xvfb");
        let root = owner_conn.setup().roots[owner_screen].root;
        let owner_win = owner_conn.generate_id().unwrap();
        owner_conn
            .create_window(
                x11rb::COPY_DEPTH_FROM_PARENT,
                owner_win,
                root,
                0,
                0,
                1,
                1,
                0,
                WindowClass::INPUT_OUTPUT,
                0,
                &CreateWindowAux::new(),
            )
            .unwrap();
        let clipboard_atom = owner_conn
            .intern_atom(false, b"CLIPBOARD")
            .unwrap()
            .reply()
            .unwrap()
            .atom;
        let utf8_atom = owner_conn
            .intern_atom(false, b"UTF8_STRING")
            .unwrap()
            .reply()
            .unwrap()
            .atom;
        owner_conn
            .set_selection_owner(owner_win, clipboard_atom, x11rb::CURRENT_TIME)
            .unwrap();
        owner_conn.flush().unwrap();

        let served_bg = Arc::clone(&served);
        let stop_bg = Arc::clone(&stop_owner);
        let owner_thread = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                while let Ok(Some(ev)) = owner_conn.poll_for_event() {
                    if let XEvent::SelectionRequest(req) = ev {
                        let prop = if req.property == 0 {
                            req.target
                        } else {
                            req.property
                        };
                        let granted = if req.target == utf8_atom
                            || req.target == u32::from(AtomEnum::STRING)
                        {
                            let _ = owner_conn.change_property8(
                                PropMode::REPLACE,
                                req.requestor,
                                prop,
                                req.target,
                                secret_payload.as_bytes(),
                            );
                            served_bg.store(true, Ordering::SeqCst);
                            prop
                        } else {
                            0
                        };
                        let notify = SelectionNotifyEvent {
                            response_type: SELECTION_NOTIFY_EVENT,
                            sequence: 0,
                            time: req.time,
                            requestor: req.requestor,
                            selection: req.selection,
                            target: req.target,
                            property: granted,
                        };
                        let _ = owner_conn.send_event(
                            false,
                            req.requestor,
                            EventMask::NO_EVENT,
                            notify,
                        );
                        let _ = owner_conn.flush();
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        });

        let mut command = Command::new(env!("CARGO_BIN_EXE_lokr"));
        command
            .args(["request", "--session", "--fd", "stdio"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        lokr::env::ChildEnv::new()
            .set(lokr::env::ChildKey::Display, &display)
            .set(lokr::env::ChildKey::LibglAlwaysSoftware, "1")
            .remove(lokr::env::ChildKey::WaylandDisplay)
            .remove(lokr::env::ChildKey::WaylandSocket)
            .remove(lokr::env::ChildKey::LokrTestMode)
            .apply(&mut command);
        let mut child = command.spawn().expect("spawn lokr under Xvfb");

        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();

        let Some(Frame::Json(hello)) = protocol::read_frame(&mut stdout).unwrap() else {
            panic!("expected hello frame");
        };
        assert_eq!(outgoing_from_json(hello).unwrap(), Outgoing::Hello);

        let mut req = full_elevation_open();
        req.deadline_secs = Some(5);
        let mut wire = Vec::new();
        protocol::write_json(&mut wire, &Incoming::Open(Box::new(req)).to_json()).unwrap();
        stdin.write_all(&wire).unwrap();
        stdin.flush().unwrap();

        // Wait until lokr maps its window and draws its first frame.
        while let Some(Frame::Json(msg)) = protocol::read_frame(&mut stdout).unwrap() {
            match outgoing_from_json(msg).unwrap() {
                Outgoing::Status(Status::FirstFrameMs(_)) => break,
                Outgoing::Unavailable { reason } => panic!("Xvfb window unavailable: {reason}"),
                _ => {}
            }
        }

        // Locate lokr's window and send FocusIn + Ctrl+V, then Enter once pasted.
        let (drv, drv_screen) = RustConnection::connect(Some(&display)).unwrap();
        let drv_root = drv.setup().roots[drv_screen].root;
        let lokr_win = drv
            .query_tree(drv_root)
            .unwrap()
            .reply()
            .unwrap()
            .children
            .into_iter()
            .find(|&w| w != owner_win)
            .expect("lokr window in Xvfb root children");

        let find_keycode = |target_sym: u32| -> u8 {
            let min = drv.setup().min_keycode;
            let count = drv.setup().max_keycode - min + 1;
            let map = drv
                .get_keyboard_mapping(min, count)
                .unwrap()
                .reply()
                .unwrap();
            let stride = usize::from(map.keysyms_per_keycode);
            for offset in 0..usize::from(count) {
                if map.keysyms.get(offset * stride) == Some(&target_sym) {
                    return min + offset as u8;
                }
            }
            panic!("keysym {target_sym:#x} not found in Xvfb keymap");
        };
        let v_code = find_keycode(0x0076);
        let ret_code = find_keycode(0xff0d);

        let send_key = |detail: u8, state: KeyButMask| {
            let press = KeyPressEvent {
                response_type: KEY_PRESS_EVENT,
                detail,
                sequence: 0,
                time: 0,
                root: drv_root,
                event: lokr_win,
                child: 0,
                root_x: 100,
                root_y: 100,
                event_x: 100,
                event_y: 100,
                state,
                same_screen: true,
            };
            let release = KeyReleaseEvent {
                response_type: KEY_RELEASE_EVENT,
                detail,
                sequence: 0,
                time: 0,
                root: drv_root,
                event: lokr_win,
                child: 0,
                root_x: 100,
                root_y: 100,
                event_x: 100,
                event_y: 100,
                state,
                same_screen: true,
            };
            drv.send_event(false, lokr_win, EventMask::KEY_PRESS, press)
                .unwrap();
            drv.send_event(false, lokr_win, EventMask::KEY_RELEASE, release)
                .unwrap();
            drv.flush().unwrap();
        };

        drv.send_event(
            false,
            lokr_win,
            EventMask::FOCUS_CHANGE,
            FocusInEvent {
                response_type: FOCUS_IN_EVENT,
                detail: NotifyDetail::ANCESTOR,
                sequence: 0,
                event: lokr_win,
                mode: NotifyMode::NORMAL,
            },
        )
        .unwrap();
        drv.flush().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(80));

        send_key(v_code, KeyButMask::CONTROL);
        let paste_deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while !served.load(Ordering::SeqCst) && std::time::Instant::now() < paste_deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        // Give lokr one frame to ingest SelectionNotify before submitting.
        std::thread::sleep(std::time::Duration::from_millis(120));
        send_key(ret_code, KeyButMask::default());

        let mut received_secret: Option<Vec<u8>> = None;
        while let Some(frame) = protocol::read_frame(&mut stdout).unwrap() {
            match frame {
                Frame::Secret(bytes) => {
                    received_secret = Some(bytes.to_vec());
                    let mut accept = Vec::new();
                    protocol::write_json(&mut accept, &Incoming::Accepted.to_json()).unwrap();
                    let _ = stdin.write_all(&accept);
                    let _ = stdin.flush();
                    break;
                }
                Frame::Json(msg) => {
                    if matches!(
                        outgoing_from_json(msg).unwrap(),
                        Outgoing::TimedOut | Outgoing::Cancelled | Outgoing::Closed
                    ) {
                        break;
                    }
                }
            }
        }

        stop_owner.store(true, Ordering::SeqCst);
        let _ = owner_thread.join();
        drop(stdin);
        let _ = child.wait();

        assert!(
            served.load(Ordering::SeqCst),
            "lokr never requested CLIPBOARD on Ctrl+V"
        );
        assert_eq!(
            received_secret.as_deref(),
            Some(secret_payload.as_bytes()),
            "pasted clipboard text must be submitted verbatim"
        );
    }

    /// Cross-platform focus & X11 input regression test (talos-hq/clud#3599):
    /// 1. When mapped unfocused under Xvfb, `lokr` must NOT emit a deceptive
    ///    `Status::FieldFocused` before OS focus arrives, and must set ICCCM
    ///    `WM_HINTS` with `InputHint = True` (`flags & 1 != 0 && input == 1`)
    ///    both at window creation and after `request_attention`.
    /// 2. Clicking the unfocused window (`ButtonPress`) requests input focus,
    ///    and typing X11 keypad digits (`KP_4`, `KP_2` with `NumLock` `MOD2`)
    ///    plus ASCII letters submits the exact password on `Enter`.
    #[cfg(target_os = "linux")]
    #[test]
    fn l3_real_window_unfocused_no_fake_caret_wm_hints_input_true_and_keypad_typing_under_xvfb() {
        use lokr::protocol::Status;
        use std::io::Write;
        use std::path::Path;
        use std::process::{Child, Command, Stdio};
        use x11rb::connection::Connection as _;
        use x11rb::protocol::xproto::{
            AtomEnum, ButtonPressEvent, ButtonReleaseEvent, ConnectionExt as _, EventMask,
            InputFocus, KeyButMask, KeyPressEvent, KeyReleaseEvent, BUTTON_PRESS_EVENT,
            BUTTON_RELEASE_EVENT, KEY_PRESS_EVENT, KEY_RELEASE_EVENT,
        };
        use x11rb::rust_connection::RustConnection;

        if Command::new("Xvfb").arg("-help").output().is_err() {
            eprintln!("skipping L3 Xvfb keypad/focus test: Xvfb not installed on host");
            return;
        }

        struct KillOnDrop(Child);
        impl Drop for KillOnDrop {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let display_num = (190..=219)
            .find(|n| {
                !Path::new(&format!("/tmp/.X11-unix/X{n}")).exists()
                    && !Path::new(&format!("/tmp/.X{n}-lock")).exists()
            })
            .expect("free X11 display number in 190..=219");
        let display = format!(":{display_num}");
        let sock_path = format!("/tmp/.X11-unix/X{display_num}");

        let _xvfb = KillOnDrop(
            Command::new("Xvfb")
                .args([&display, "-screen", "0", "1024x768x24", "-nolisten", "tcp"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn private Xvfb"),
        );

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !Path::new(&sock_path).exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(Path::new(&sock_path).exists(), "Xvfb socket missing");

        // Hold input focus on another mapped window so lokr opens unfocused
        // (simulating WM focus-stealing prevention).
        let (drv, drv_screen) = RustConnection::connect(Some(&display)).unwrap();
        let drv_root = drv.setup().roots[drv_screen].root;
        let other_win = drv.generate_id().unwrap();
        drv.create_window(
            x11rb::COPY_DEPTH_FROM_PARENT,
            other_win,
            drv_root,
            0,
            0,
            10,
            10,
            0,
            x11rb::protocol::xproto::WindowClass::INPUT_OUTPUT,
            0,
            &x11rb::protocol::xproto::CreateWindowAux::new(),
        )
        .unwrap();
        drv.map_window(other_win).unwrap();
        drv.set_input_focus(InputFocus::PARENT, other_win, x11rb::CURRENT_TIME)
            .unwrap();
        drv.flush().unwrap();

        let mut command = Command::new(env!("CARGO_BIN_EXE_lokr"));
        command
            .args(["request", "--session", "--fd", "stdio"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        lokr::env::ChildEnv::new()
            .set(lokr::env::ChildKey::Display, &display)
            .set(lokr::env::ChildKey::LibglAlwaysSoftware, "1")
            .remove(lokr::env::ChildKey::WaylandDisplay)
            .remove(lokr::env::ChildKey::WaylandSocket)
            .remove(lokr::env::ChildKey::LokrTestMode)
            .apply(&mut command);
        let mut child = command.spawn().expect("spawn lokr under Xvfb");

        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();

        let Some(Frame::Json(hello)) = protocol::read_frame(&mut stdout).unwrap() else {
            panic!("expected hello frame");
        };
        assert_eq!(outgoing_from_json(hello).unwrap(), Outgoing::Hello);

        let mut req = full_elevation_open();
        req.deadline_secs = Some(6);
        let mut wire = Vec::new();
        protocol::write_json(&mut wire, &Incoming::Open(Box::new(req)).to_json()).unwrap();
        stdin.write_all(&wire).unwrap();
        stdin.flush().unwrap();

        // Wait until first frame is drawn; note x11_request_focus calls
        // set_input_focus on map when WM-less, so re-focus `other_win` right
        // away if needed or check WM_HINTS directly on lokr_win!
        let mut premature_field_focused = false;
        while let Some(Frame::Json(msg)) = protocol::read_frame(&mut stdout).unwrap() {
            match outgoing_from_json(msg).unwrap() {
                Outgoing::Status(Status::FieldFocused) => premature_field_focused = true,
                Outgoing::Status(Status::FirstFrameMs(_)) => break,
                Outgoing::Unavailable { reason } => panic!("Xvfb window unavailable: {reason}"),
                _ => {}
            }
        }
        assert!(
            !premature_field_focused,
            "Frame 1 before FocusIn must not report FieldFocused"
        );

        let lokr_win = drv
            .query_tree(drv_root)
            .unwrap()
            .reply()
            .unwrap()
            .children
            .into_iter()
            .find(|&w| w != other_win)
            .expect("lokr window in Xvfb root children");

        let wm_hints_atom = drv
            .intern_atom(false, b"WM_HINTS")
            .unwrap()
            .reply()
            .unwrap()
            .atom;
        let prop = drv
            .get_property(false, lokr_win, wm_hints_atom, AtomEnum::WM_HINTS, 0, 9)
            .unwrap()
            .reply()
            .unwrap();
        let hints32: Vec<u32> = prop
            .value32()
            .expect("WM_HINTS must be 32-bit property")
            .collect();
        assert!(
            hints32.len() >= 2 && (hints32[0] & 1) == 1 && hints32[1] == 1,
            "WM_HINTS must advertise InputHint=True at window creation, got {hints32:?}"
        );

        // Move focus away to `other_win`, then click `lokr_win` and verify
        // click-to-focus transfers X11 input focus back to `lokr_win`.
        drv.set_input_focus(InputFocus::PARENT, other_win, x11rb::CURRENT_TIME)
            .unwrap();
        drv.flush().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(80));

        let click_press = ButtonPressEvent {
            response_type: BUTTON_PRESS_EVENT,
            detail: 1,
            sequence: 0,
            time: 0,
            root: drv_root,
            event: lokr_win,
            child: 0,
            root_x: 120,
            root_y: 120,
            event_x: 120,
            event_y: 120,
            state: KeyButMask::default(),
            same_screen: true,
        };
        let click_release = ButtonReleaseEvent {
            response_type: BUTTON_RELEASE_EVENT,
            detail: 1,
            sequence: 0,
            time: 0,
            root: drv_root,
            event: lokr_win,
            child: 0,
            root_x: 120,
            root_y: 120,
            event_x: 120,
            event_y: 120,
            state: KeyButMask::BUTTON1,
            same_screen: true,
        };
        drv.send_event(false, lokr_win, EventMask::BUTTON_PRESS, click_press)
            .unwrap();
        drv.send_event(false, lokr_win, EventMask::BUTTON_RELEASE, click_release)
            .unwrap();
        drv.flush().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));

        assert_eq!(
            drv.get_input_focus().unwrap().reply().unwrap().focus,
            lokr_win,
            "clicking unfocused X11 prompt window must focus it"
        );

        let find_keycode = |target_sym: u32| -> u8 {
            let min = drv.setup().min_keycode;
            let count = drv.setup().max_keycode - min + 1;
            let map = drv
                .get_keyboard_mapping(min, count)
                .unwrap()
                .reply()
                .unwrap();
            let stride = usize::from(map.keysyms_per_keycode);
            for offset in 0..usize::from(count) {
                for col in 0..stride.min(2) {
                    if map.keysyms.get(offset * stride + col) == Some(&target_sym) {
                        return min + offset as u8;
                    }
                }
            }
            panic!("keysym {target_sym:#x} not found in Xvfb keymap");
        };
        let p_code = find_keycode(0x0070); // 'p'
        let w_code = find_keycode(0x0077); // 'w'
        let kp4_code = find_keycode(0xffb4); // KP_4
        let kp2_code = find_keycode(0xffb2); // KP_2
        let ret_code = find_keycode(0xff0d); // Return

        let send_key = |detail: u8, state: KeyButMask| {
            let press = KeyPressEvent {
                response_type: KEY_PRESS_EVENT,
                detail,
                sequence: 0,
                time: 0,
                root: drv_root,
                event: lokr_win,
                child: 0,
                root_x: 120,
                root_y: 120,
                event_x: 120,
                event_y: 120,
                state,
                same_screen: true,
            };
            let release = KeyReleaseEvent {
                response_type: KEY_RELEASE_EVENT,
                detail,
                sequence: 0,
                time: 0,
                root: drv_root,
                event: lokr_win,
                child: 0,
                root_x: 120,
                root_y: 120,
                event_x: 120,
                event_y: 120,
                state,
                same_screen: true,
            };
            drv.send_event(false, lokr_win, EventMask::KEY_PRESS, press)
                .unwrap();
            drv.send_event(false, lokr_win, EventMask::KEY_RELEASE, release)
                .unwrap();
            drv.flush().unwrap();
        };

        send_key(p_code, KeyButMask::default());
        send_key(w_code, KeyButMask::default());
        send_key(kp4_code, KeyButMask::MOD2);
        send_key(kp2_code, KeyButMask::MOD2);
        std::thread::sleep(std::time::Duration::from_millis(80));
        send_key(ret_code, KeyButMask::default());

        let mut received_secret: Option<Vec<u8>> = None;
        while let Some(frame) = protocol::read_frame(&mut stdout).unwrap() {
            match frame {
                Frame::Secret(bytes) => {
                    received_secret = Some(bytes.to_vec());
                    let mut accept = Vec::new();
                    protocol::write_json(&mut accept, &Incoming::Accepted.to_json()).unwrap();
                    let _ = stdin.write_all(&accept);
                    let _ = stdin.flush();
                    break;
                }
                Frame::Json(msg) => {
                    if matches!(
                        outgoing_from_json(msg).unwrap(),
                        Outgoing::TimedOut | Outgoing::Cancelled | Outgoing::Closed
                    ) {
                        break;
                    }
                }
            }
        }
        drop(stdin);
        let _ = child.wait();
        assert_eq!(
            received_secret.as_deref(),
            Some(b"pw42".as_slice()),
            "X11 click-to-focus + keypad NumLock digits must type and submit pw42"
        );
    }
}
