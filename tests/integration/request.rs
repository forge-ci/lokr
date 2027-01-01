use lokr::request::{PromptError, Request, Sink, Validation};

#[test]
fn context_and_exactly_one_sink_are_required() {
    for args in [
        vec![],
        vec![
            "--title",
            "password",
            "--message",
            "secret",
            "--to-file",
            "x",
        ],
        vec![
            "--title",
            "GitHub OAuth Client ID",
            "--message",
            "enter the requested credential",
            "--to-file",
            "x",
        ],
        vec![
            "--title",
            "GitHub OAuth Client ID",
            "--message",
            "Needed for OAuth; find it in GitHub developer settings",
        ],
    ] {
        assert!(Request::parse(args.into_iter().map(String::from).collect()).is_err());
    }
}

#[test]
fn full_match_and_three_attempt_limit() {
    let mut v = Validation::new(Some("[0-9]{4}")).unwrap();
    assert!(!v.accept("x1234"));
    assert!(!v.accept("1234x"));
    assert!(!v.exhausted());
    assert!(!v.accept("bad"));
    assert!(v.exhausted());
    assert!(!v.accept("1234"));
    let mut v = Validation::new(Some("[0-9]{4}")).unwrap();
    assert!(v.accept("1234"));
}

#[test]
fn file_sink_is_private_and_replaces_atomically() {
    let dir = tempfile::tempdir().unwrap();
    let path = lokr::NormalizedPath::new(dir.path()).join("credential");
    std::fs::write(&path, "old").unwrap();
    Sink::File(path.clone()).deliver("test-only-value").unwrap();
    assert!(std::fs::read(&path).unwrap() == b"test-only-value");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[cfg(unix)]
#[test]
fn command_gets_stdin_and_failure_is_reported() {
    Sink::Command(vec![
        "sh".into(),
        "-c".into(),
        "test \"$(cat)\" = test-only-value".into(),
    ])
    .deliver("test-only-value")
    .unwrap();
    assert!(
        Sink::Command(vec!["sh".into(), "-c".into(), "exit 1".into()])
            .deliver("test-only-value")
            .is_err()
    );
}

#[test]
fn polite_generic_requests_are_rejected() {
    for generic in [
        "Please enter your password now",
        "Enter the requested credential below",
        "Please provide a secret value",
        "Please enter your password again",
        "Enter the requested credential securely",
        "Please enter your password again again",
    ] {
        assert!(Request::parse(vec![
            "--title".into(),
            generic.into(),
            "--message".into(),
            "Needed for GitHub OAuth setup in developer settings".into(),
            "--to-file".into(),
            "unused".into()
        ])
        .is_err());
    }
}

#[test]
fn real_interaction_is_disabled_in_integration_tests() {
    use lokr::request::Prompt;
    assert!(lokr::request::interaction_disabled());
    let request = Request::parse(vec![
        "--title".into(),
        "GitHub OAuth Client ID".into(),
        "--message".into(),
        "Needed for GitHub OAuth; find it in developer settings".into(),
        "--to-file".into(),
        "unused".into(),
    ])
    .unwrap();
    let mut validation = Validation::new(None).unwrap();
    assert!(lokr::request_ui::SystemPrompt
        .collect(&request, &mut validation)
        .is_err());
    assert!(lokr::request_ui::TtyPrompt
        .collect(&request, &mut validation)
        .is_err());
    assert!(Sink::Keyring("test".into(), "test".into())
        .deliver("test-only-value")
        .is_err());
}

struct FakePrompt {
    inputs: Vec<Option<&'static str>>,
    attempts: usize,
}
impl lokr::request::Prompt for FakePrompt {
    fn collect(
        &mut self,
        _: &Request,
        validation: &mut Validation,
    ) -> Result<Option<zeroize::Zeroizing<String>>, PromptError> {
        for input in &self.inputs {
            self.attempts += 1;
            let Some(input) = input else {
                return Ok(None);
            };
            if validation.accept(input) {
                return Ok(Some(zeroize::Zeroizing::new((*input).into())));
            }
            if validation.exhausted() {
                return Err(PromptError::Exhausted);
            }
        }
        Err(PromptError::Exhausted)
    }
}

#[test]
fn fake_ui_cancellation_and_exhaustion_never_touch_sink() {
    use lokr::request::{execute, Status};
    let dir = tempfile::tempdir().unwrap();
    let path = lokr::NormalizedPath::new(dir.path()).join("never-written");
    let request = Request::parse(vec![
        "--title".into(),
        "GitHub OAuth Client ID".into(),
        "--message".into(),
        "Needed for GitHub OAuth; find it in developer settings".into(),
        "--pattern".into(),
        "[0-9]{4}".into(),
        "--to-file".into(),
        path.to_str().unwrap().into(),
    ])
    .unwrap();
    let mut fake = FakePrompt {
        inputs: vec![None],
        attempts: 0,
    };
    assert_eq!(execute(&request, &mut fake), Status::Cancelled);
    assert!(!path.exists());
    let mut fake = FakePrompt {
        inputs: vec![Some("bad"), Some("bad"), Some("bad"), Some("1234")],
        attempts: 0,
    };
    assert_eq!(execute(&request, &mut fake), Status::Failed);
    assert_eq!(fake.attempts, 3);
    assert!(!path.exists());
}

#[test]
fn parser_rejects_multiple_sinks_invalid_regex_and_missing_context() {
    let base = [
        "--title",
        "GitHub OAuth Client ID",
        "--message",
        "Needed for GitHub OAuth; find it in developer settings",
    ];
    for extra in [
        vec!["--to-file", "x", "--to-keyring", "s", "u"],
        vec!["--to-file", "x", "--pattern", "["],
        vec!["--to-command"],
        vec!["--to-file", ""],
    ] {
        assert!(Request::parse(
            base.iter()
                .chain(extra.iter())
                .map(|s| (*s).into())
                .collect()
        )
        .is_err());
    }
    for title in ["", " ", "secret", "credential", "password"] {
        assert!(Request::parse(vec![
            "--title".into(),
            title.into(),
            "--message".into(),
            base[3].into(),
            "--to-file".into(),
            "x".into()
        ])
        .is_err());
    }
}

#[test]
fn statuses_have_the_documented_exit_codes() {
    use lokr::request::Status;
    for (status, text, code) in [
        (Status::Stored, "stored", 0),
        (Status::Cancelled, "cancelled", 3),
        (Status::Failed, "failed", 1),
        // Its own code: the caller must not blame the sink for a missing prompt.
        (Status::Unavailable, "failed", 5),
    ] {
        assert_eq!(status.as_str(), text);
        assert_eq!(status.code(), code);
    }
}

#[test]
fn missing_message_or_generic_message_is_rejected_before_ui() {
    for message in [
        None,
        Some(""),
        Some("   "),
        Some("password"),
        Some("enter the requested credential"),
        Some("Please enter your password now"),
    ] {
        let mut args = vec![
            "--title".into(),
            "GitHub OAuth Client ID".into(),
            "--to-file".into(),
            "unused".into(),
        ];
        if let Some(message) = message {
            args.extend(["--message".into(), message.into()]);
        }
        assert!(Request::parse(args).is_err());
    }
}

#[cfg(unix)]
#[test]
fn file_sink_replaces_a_symlink_without_writing_its_target() {
    let dir = tempfile::tempdir().unwrap();
    let root = lokr::NormalizedPath::new(dir.path());
    let target = root.join("target");
    let link = root.join("link");
    std::fs::write(&target, b"original").unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();
    Sink::File(link.clone()).deliver("test-only-value").unwrap();
    assert!(!std::fs::symlink_metadata(link)
        .unwrap()
        .file_type()
        .is_symlink());
    assert!(std::fs::read(target).unwrap() == b"original");
}

#[test]
fn lowercase_service_title_is_specific_with_an_explanatory_message() {
    assert!(Request::parse(vec![
        "--title".into(),
        "github api key".into(),
        "--message".into(),
        "Needed for GitHub OAuth; find it in developer settings".into(),
        "--to-file".into(),
        "unused".into()
    ])
    .is_ok());
}

#[test]
fn gui_backend_dependency_is_owned_by_kernal_api() {
    let manifest = include_str!("../../Cargo.toml");
    assert!(!manifest.lines().any(|line| line.starts_with("eframe =")));
    assert!(manifest.contains("kernal-api/gfx-egui"));
}

#[test]
fn verification_commands_never_start_interaction_or_write_state() {
    let directory = tempfile::tempdir().unwrap();
    for (argument, expected) in [
        ("--version", format!("lokr {}\n", env!("CARGO_PKG_VERSION"))),
        (
            "--dry-run",
            format!(
                "{{\"status\":\"ok\",\"version\":\"{}\",\"interactive\":false}}\n",
                env!("CARGO_PKG_VERSION")
            ),
        ),
    ] {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_lokr"));
        command.arg(argument);
        lokr::env::ChildEnv::new()
            .remove(lokr::env::ChildKey::Display)
            .remove(lokr::env::ChildKey::WaylandDisplay)
            .set(lokr::env::ChildKey::LokrTestMode, "1")
            .set(lokr::env::ChildKey::LokrHome, directory.path().as_os_str())
            .apply(&mut command);
        let output = command.output().unwrap();
        assert!(output.status.success());
        assert_eq!(String::from_utf8(output.stdout).unwrap(), expected);
        assert!(output.stderr.is_empty());
        assert!(directory.path().read_dir().unwrap().next().is_none());
    }
}

#[test]
fn elevation_flag_selects_the_sudo_dialog_text() {
    let parse = |extra: &[&str]| {
        let mut args = vec![
            "--title",
            "Administrator (sudo) password for alice on host",
            "--message",
            "Run as root: apt-get install foo",
        ];
        args.extend_from_slice(extra);
        args.extend(["--to-file", "x"]);
        Request::parse(args.into_iter().map(String::from).collect()).unwrap()
    };
    let sudo = parse(&["--elevation"]);
    assert!(sudo.elevation);
    assert_eq!(sudo.warning(), lokr::request::ELEVATION_WARNING);
    assert_eq!(lokr::request_ui::submit_label(&sudo), "OK");
    assert!(lokr::request_ui::window_title(&sudo).contains("sudo"));
    let plain = parse(&[]);
    assert!(!plain.elevation);
    assert_eq!(plain.warning(), lokr::request::WARNING);
    assert_eq!(lokr::request_ui::submit_label(&plain), "OK");
    // The flag may appear once.
    assert!(Request::parse(
        [
            "--title",
            "Administrator (sudo) password for alice on host",
            "--message",
            "Run as root: apt-get install foo",
            "--elevation",
            "--elevation",
            "--to-file",
            "x",
        ]
        .into_iter()
        .map(String::from)
        .collect()
    )
    .is_err());
}

#[test]
fn x11_retry_needs_both_displays() {
    use std::ffi::OsStr;
    let some = |s: &'static str| Some(OsStr::new(s));
    assert!(lokr::request_ui::x11_retry_possible(
        some("wayland-0"),
        some(":0")
    ));
    assert!(!lokr::request_ui::x11_retry_possible(None, some(":0")));
    assert!(!lokr::request_ui::x11_retry_possible(
        some("wayland-0"),
        None
    ));
    assert!(!lokr::request_ui::x11_retry_possible(some(""), some(":0")));
}

#[test]
fn long_text_is_elided_to_fit_the_fixed_window() {
    let long = "x".repeat(1000);
    let out = lokr::request_ui::elide(&long, 240);
    assert_eq!(out.chars().count(), 240);
    assert!(out.contains('…'));
    assert_eq!(lokr::request_ui::elide("short", 240), "short");
}

/// #21 / kernal-api#772: real `lokr request` (`clud secret` / `request_ui`) under
/// private Xvfb accepts a pasted secret from X11 `CLIPBOARD` on `Ctrl+V` and writes
/// the exact bytes to `--to-file` on `Enter`. Skips cleanly when `Xvfb` is absent.
#[cfg(all(target_os = "linux", feature = "gui"))]
#[test]
fn l3_request_ui_pastes_clipboard_on_ctrl_v_under_xvfb() {
    use std::path::Path;
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use x11rb::connection::Connection as _;
    use x11rb::protocol::xproto::{
        AtomEnum, ConnectionExt as _, CreateWindowAux, EventMask, FocusInEvent, KeyButMask,
        KeyPressEvent, KeyReleaseEvent, NotifyDetail, NotifyMode, PropMode, SelectionNotifyEvent,
        WindowClass, FOCUS_IN_EVENT, KEY_PRESS_EVENT, KEY_RELEASE_EVENT, SELECTION_NOTIFY_EVENT,
    };
    use x11rb::protocol::Event as XEvent;
    use x11rb::rust_connection::RustConnection;
    use x11rb::wrapper::ConnectionExt as _;

    if Command::new("Xvfb").arg("-help").output().is_err() {
        eprintln!("skipping L3 Xvfb request_ui paste test: Xvfb not installed on host");
        return;
    }

    struct KillOnDrop(Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let display_num = (160..=189)
        .find(|n| {
            !Path::new(&format!("/tmp/.X11-unix/X{n}")).exists()
                && !Path::new(&format!("/tmp/.X{n}-lock")).exists()
        })
        .expect("free X11 display number in 160..=189");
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

    let secret_payload = "synthetic-secret-file-paste-99";
    let served = Arc::new(AtomicBool::new(false));
    let stop_owner = Arc::new(AtomicBool::new(false));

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
                    let granted =
                        if req.target == utf8_atom || req.target == u32::from(AtomEnum::STRING) {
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
                    let _ =
                        owner_conn.send_event(false, req.requestor, EventMask::NO_EVENT, notify);
                    let _ = owner_conn.flush();
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let dest = lokr::NormalizedPath::new(dir.path()).join("pasted-secret");

    let mut command = Command::new(env!("CARGO_BIN_EXE_lokr"));
    command
        .args([
            "request",
            "--title",
            "API token for example.com",
            "--message",
            "Verify Ctrl+V clipboard paste into clud secret",
            "--to-file",
            dest.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    lokr::env::ChildEnv::new()
        .set(lokr::env::ChildKey::Display, &display)
        .set(lokr::env::ChildKey::LibglAlwaysSoftware, "1")
        .remove(lokr::env::ChildKey::WaylandDisplay)
        .remove(lokr::env::ChildKey::WaylandSocket)
        .remove(lokr::env::ChildKey::LokrTestMode)
        .apply(&mut command);
    let mut child = command.spawn().expect("spawn lokr request under Xvfb");

    let (drv, drv_screen) = RustConnection::connect(Some(&display)).unwrap();
    let drv_root = drv.setup().roots[drv_screen].root;
    let map_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let lokr_win = loop {
        if let Some(win) = drv
            .query_tree(drv_root)
            .unwrap()
            .reply()
            .unwrap()
            .children
            .into_iter()
            .find(|&w| w != owner_win)
        {
            break win;
        }
        assert!(
            std::time::Instant::now() < map_deadline,
            "lokr request window never appeared in Xvfb"
        );
        std::thread::sleep(std::time::Duration::from_millis(25));
    };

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
    let esc_code = find_keycode(0xff1b);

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

    // Wait briefly for the first frame so the secret field has focus.
    std::thread::sleep(std::time::Duration::from_millis(250));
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
    std::thread::sleep(std::time::Duration::from_millis(120));
    send_key(ret_code, KeyButMask::default());

    let wait_deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let exited = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if std::time::Instant::now() >= wait_deadline {
            send_key(esc_code, KeyButMask::default());
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    };

    stop_owner.store(true, Ordering::SeqCst);
    let _ = owner_thread.join();

    assert!(
        served.load(Ordering::SeqCst),
        "lokr request never requested CLIPBOARD on Ctrl+V"
    );
    let status = exited.expect("lokr request did not exit after paste + Enter");
    assert!(status.success(), "lokr request exited with {status}");
    assert_eq!(
        std::fs::read_to_string(&dest).unwrap(),
        secret_payload,
        "pasted clipboard text must be written to --to-file verbatim"
    );
}

#[test]
fn a_prompt_that_cannot_open_is_told_apart_from_a_failed_sink() {
    use lokr::request::{execute, Status};
    struct NoPrompt;
    impl lokr::request::Prompt for NoPrompt {
        fn collect(
            &mut self,
            _: &Request,
            _: &mut Validation,
        ) -> Result<Option<zeroize::Zeroizing<String>>, PromptError> {
            Err(PromptError::Unavailable)
        }
    }
    struct Answers;
    impl lokr::request::Prompt for Answers {
        fn collect(
            &mut self,
            _: &Request,
            _: &mut Validation,
        ) -> Result<Option<zeroize::Zeroizing<String>>, PromptError> {
            Ok(Some(zeroize::Zeroizing::new("test-only-value".into())))
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let request = |sink: &std::path::Path| {
        Request::parse(vec![
            "--title".into(),
            "GitHub OAuth Client ID".into(),
            "--message".into(),
            "Needed for GitHub OAuth; find it in developer settings".into(),
            "--to-file".into(),
            sink.to_str().unwrap().into(),
        ])
        .unwrap()
    };
    let target = dir.path().join("credential");
    assert_eq!(
        execute(&request(&target), &mut NoPrompt),
        Status::Unavailable
    );
    assert!(!target.exists());
    let missing_parent = dir.path().join("missing").join("credential");
    assert_eq!(
        execute(&request(&missing_parent), &mut Answers),
        Status::Failed
    );

    // The executable reports the same through its exit code.
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_lokr"));
    command.args(["request", "--title", "GitHub OAuth Client ID"]);
    command.args(["--message", "Needed for GitHub OAuth developer settings"]);
    command.args(["--to-file", target.to_str().unwrap()]);
    lokr::env::ChildEnv::new()
        .set(lokr::env::ChildKey::LokrTestMode, "1")
        .apply(&mut command);
    let output = command.output().unwrap();
    assert_eq!(output.status.code(), Some(5));
    assert_eq!(output.stdout.trim_ascii(), b"failed");
    assert!(!target.exists());
}
