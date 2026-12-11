//! The session window: draws [`Dialog`]'s view model and forwards events.
use crate::dialog::{Dialog, Outcome, Phase, Severity};
use crate::protocol::Kind;
use crate::request_ui::{elide, x11_retry_possible};
use crate::session::{Inbound, Writer};
use kernal_api::gfx::{self, App, Event, Frame, Key, TextRole, TextStyle, WindowOptions};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

/// How often the window wakes to read caller messages and the clock.
const POLL: Duration = Duration::from_millis(100);

/// A window can be attempted (Linux needs a display; others always can).
pub fn has_display() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some()
    }
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
}

type Shared = Arc<Mutex<Option<(Dialog, mpsc::Receiver<Inbound>)>>>;

struct SessionWindow {
    shared: Shared,
    writer: Writer,
    value: Zeroizing<String>,
    start: Instant,
    frames: u64,
}

/// Show the dialog until it finishes. On failure to open any window, hands
/// the dialog back so the caller can fall back to the terminal.
pub fn run_window(
    dialog: Dialog,
    rx: mpsc::Receiver<Inbound>,
    writer: Writer,
) -> Result<Outcome, Box<(Dialog, mpsc::Receiver<Inbound>)>> {
    let shared: Shared = Arc::new(Mutex::new(Some((dialog, rx))));
    let (width, height) = window_size(&shared);
    let start = Instant::now();
    let open = |shared: &Shared| {
        let options = WindowOptions::new(window_title(shared))
            .size(width, height)
            .resizable(false)
            .always_on_top(true);
        gfx::run(
            options,
            SessionWindow {
                shared: shared.clone(),
                writer: writer.clone(),
                value: Zeroizing::new(String::with_capacity(65536)),
                start,
                frames: 0,
            },
        )
    };
    let mut opened = open(&shared);
    if opened.is_err()
        && x11_retry_possible(
            std::env::var_os("WAYLAND_DISPLAY").as_deref(),
            std::env::var_os("DISPLAY").as_deref(),
        )
    {
        std::env::remove_var("WAYLAND_DISPLAY");
        opened = open(&shared);
    }
    if let Err(error) = &opened {
        // Backend diagnostics only; nothing typed reaches this text.
        eprintln!("lokr: the window did not open: {error}");
    }
    let taken = shared.lock().ok().and_then(|mut s| s.take());
    let Some((mut dialog, rx)) = taken else {
        return Ok(Outcome::Failed);
    };
    if opened.is_err() && dialog.outcome().is_none() && dialog.drain().is_empty() {
        return Err(Box::new((dialog, rx)));
    }
    // A window closed by the OS without a result is a cancel.
    if dialog.outcome().is_none() {
        dialog.cancel();
    }
    writer.flush(&mut dialog);
    Ok(dialog.outcome().unwrap_or(Outcome::Failed))
}

fn window_title(shared: &Shared) -> &'static str {
    let kind = shared
        .lock()
        .ok()
        .and_then(|s| s.as_ref().map(|(d, _)| d.open.kind));
    match kind {
        Some(Kind::Elevation) => "lokr — administrator (sudo) password",
        Some(Kind::Consent) => "lokr — administrator access",
        _ => "lokr — credential request",
    }
}

/// Fixed size: 440 logical px wide, tall enough for the content.
fn window_size(shared: &Shared) -> (f32, f32) {
    let guard = shared.lock().ok();
    let Some((dialog, _)) = guard.as_ref().and_then(|g| g.as_ref()) else {
        return (440.0, 300.0);
    };
    let open = &dialog.open;
    let mut height: f32 = 250.0;
    if open.command.is_some() {
        height += 44.0;
    }
    if open.reason.is_some() {
        height += 22.0;
    }
    if open.hint.is_some() {
        height += 22.0;
    }
    if !open.durations.is_empty() {
        height += 70.0;
    }
    if open.multiline {
        height += 60.0;
    }
    if !dialog.has_field() {
        // No field label and no field.
        height -= 50.0;
    }
    (440.0, height)
}

impl App for SessionWindow {
    fn frame(&mut self, frame: &mut Frame<'_>) {
        let now = self.start.elapsed().as_secs_f64();
        let Ok(mut guard) = self.shared.lock() else {
            frame.close();
            return;
        };
        let Some((dialog, rx)) = guard.as_mut() else {
            frame.close();
            return;
        };
        self.frames += 1;
        if self.frames == 1 {
            // Activation itself is requested at window creation: eframe hands
            // XDG_ACTIVATION_TOKEN / DESKTOP_STARTUP_ID to the compositor.
            // An explicit request (X11 _NET_ACTIVE_WINDOW, Win32
            // SetForegroundWindow, macOS activate) needs kernal-api 0.1.49
            // (forge-ci/kernal-api#752).
            dialog.mapped(now);
        }
        loop {
            match rx.try_recv() {
                Ok(Inbound::Message(message)) => dialog.message(message),
                Ok(Inbound::Gone) | Err(mpsc::TryRecvError::Disconnected) => {
                    // The caller is gone: nothing can verify a submission.
                    if dialog.outcome().is_none() {
                        dialog.phase = Phase::Done(Outcome::Failed);
                    }
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => break,
            }
        }
        let mut escape = false;
        for event in frame.events() {
            match event {
                Event::Focused(focused) => dialog.window_focus(*focused),
                Event::Key {
                    key: Key::Escape,
                    pressed: true,
                    ..
                } => escape = true,
                _ => {}
            }
        }
        dialog.tick(now);
        if escape {
            self.value.zeroize();
            dialog.cancel();
        }
        // The attention request (flash / bounce / urgency) lands with
        // kernal-api 0.1.49; until then the banner and clud's own
        // notification carry R5.
        let _ = dialog.take_attention_request();
        if dialog.outcome().is_none() {
            draw(frame, dialog, &mut self.value);
        }
        if !self.writer.flush(dialog) && dialog.outcome().is_none() {
            dialog.phase = Phase::Done(Outcome::Failed);
        }
        if dialog.outcome().is_some() {
            self.value.zeroize();
            frame.close();
            return;
        }
        frame.request_repaint_after(POLL);
    }

    fn close_requested(&mut self) -> bool {
        // The window's close button cancels like Escape.
        if let Ok(mut guard) = self.shared.lock() {
            if let Some((dialog, _)) = guard.as_mut() {
                self.value.zeroize();
                dialog.cancel();
                let _ = self.writer.flush(dialog);
            }
        }
        true
    }
}

fn small(role: TextRole) -> TextStyle {
    TextStyle {
        role,
        small: true,
        ..TextStyle::default()
    }
}

fn draw(frame: &mut Frame<'_>, dialog: &mut Dialog, value: &mut Zeroizing<String>) {
    let open = dialog.open.clone();
    frame.heading(&elide(&open.title, 60));
    if let Some(command) = &open.command {
        let host = open.host.as_deref().unwrap_or("this computer");
        frame.label(&format!("Run as root on {}:", elide(host, 40)));
        frame.styled_label(&elide(command, 60), small(TextRole::Accent));
    }
    if let Some(reason) = &open.reason {
        frame.styled_label(
            &format!(
                "Reason given by the agent: \u{201c}{}\u{201d}",
                elide(reason, 120)
            ),
            small(TextRole::Secondary),
        );
    }
    if let Some(hint) = &open.hint {
        frame.styled_label(
            &format!("Expected format: {}", elide(hint, 80)),
            small(TextRole::Secondary),
        );
    }
    if dialog.banner {
        frame.status(dialog.banner_text(), TextRole::Warning);
    }
    let accepts = dialog.accepts_input();
    let shortcut = duration_shortcut(frame.events());
    // A window the OS has not activated cannot take keys; its field is drawn
    // disabled so it shows no caret (R5) until one click activates it.
    let active = dialog.window_active() != Some(false);
    let input = if dialog.has_field() {
        let label = dialog.field_label();
        frame.label(&label);
        frame.enabled(accepts && active, |frame| {
            frame.secret_input(value, open.multiline)
        })
    } else {
        // Consent: no text target, so Enter anywhere in the active window
        // is the primary action (R3). Tab onto Cancel then Enter clicks
        // Cancel, which wins below.
        let mut input = gfx::SecretInput::default();
        input.submitted = accepts && active && plain_enter(frame.events());
        input
    };
    // Alt+N also arrives as the text "N": the shortcut must not type a digit.
    if let Some(index) = shortcut {
        let digit = char::from(b'1' + index as u8);
        if input.changed && value.ends_with(digit) {
            value.pop();
        }
        if !open.durations.is_empty() {
            dialog.select_duration(index);
        }
    }
    dialog.field_focus(accepts && dialog.window_active() == Some(true));
    if input.changed {
        dialog.edited();
    }
    for (line, severity) in dialog.error.clone() {
        let role = match severity {
            Severity::Error => TextRole::Danger,
            Severity::Warning => TextRole::Warning,
        };
        frame.status(&line, role);
    }
    if dialog.phase == Phase::Verifying {
        frame.status(dialog.verifying_text(), TextRole::Accent);
    }
    if let Some(left) = dialog.closing_in() {
        frame.status(&format!("Closing in {left} s"), TextRole::Warning);
    }
    if !open.durations.is_empty() {
        draw_durations(frame, dialog, accepts);
    }
    let mut submit = input.submitted;
    let mut cancel = false;
    let mut acknowledge = false;
    match &dialog.phase {
        Phase::Exhausted | Phase::Failed { .. } => {
            if let Phase::Failed { reason } = &dialog.phase {
                frame.status(&elide(reason, 160), TextRole::Danger);
            }
            acknowledge = frame.button("Close");
        }
        Phase::Downgraded { reason, .. } => {
            frame.status(&elide(reason, 200), TextRole::Warning);
            acknowledge = frame.button("OK");
        }
        _ => {
            frame.horizontal(|frame| {
                cancel = frame.button("Cancel");
                submit |= frame.enabled(accepts, |frame| frame.button(dialog.primary_label()));
            });
        }
    }
    let footer = open.footer.clone().unwrap_or_else(|| match open.kind {
        Kind::Elevation => "The password goes only to sudo. clud never stores it.".into(),
        Kind::Secret => "The value goes only to the requesting program.".into(),
        Kind::Consent => "The system asks you to confirm next. clud never sees a password.".into(),
    });
    frame.styled_label(&footer, small(TextRole::Secondary));
    if let Some(requester) = &open.requester {
        frame.styled_label(
            &format!("Requested by {}", elide(requester, 80)),
            small(TextRole::Secondary),
        );
    }
    if acknowledge {
        dialog.acknowledge();
    } else if cancel {
        value.zeroize();
        dialog.cancel();
    } else if submit && accepts {
        dialog.submit(crate::protocol::take_secret(value));
    }
}

/// Enter (main or keypad) with no modifier pressed this frame.
fn plain_enter(events: &[Event]) -> bool {
    events.iter().any(|event| {
        matches!(
            event,
            Event::Key {
                key: Key::Enter,
                pressed: true,
                modifiers,
                ..
            } if !(modifiers.alt || modifiers.ctrl || modifiers.command || modifiers.shift)
        )
    })
}

/// Alt+1..4 (Cmd+1..4 on macOS) pressed this frame selects a duration from
/// anywhere in the window.
fn duration_shortcut(events: &[Event]) -> Option<usize> {
    events.iter().find_map(|event| match event {
        Event::Key {
            key: Key::Char(c @ '1'..='4'),
            pressed: true,
            modifiers,
            ..
        } if (modifiers.alt || modifiers.command) && !modifiers.ctrl => {
            Some(*c as usize - '1' as usize)
        }
        _ => None,
    })
}

fn draw_durations(frame: &mut Frame<'_>, dialog: &mut Dialog, accepts: bool) {
    frame.label("Allow administrator access for:");
    let mut picked = None;
    let options = dialog.open.durations.clone();
    frame.horizontal(|frame| {
        for (i, option) in options.iter().enumerate() {
            let selected = dialog.duration == Some(i);
            let mark = if selected { "(\u{2022})" } else { "( )" };
            let text = format!("{mark} {}", option.label);
            if frame.enabled(accepts && option.enabled, |frame| frame.button(&text)) {
                picked = Some(i);
            }
        }
    });
    if let Some(i) = picked {
        dialog.select_duration(i);
    }
    let current = dialog.duration.and_then(|i| options.get(i));
    if let Some(detail) = current.and_then(|d| d.detail.as_deref()) {
        frame.styled_label(&elide(detail, 200), small(TextRole::Secondary));
    }
    for option in options.iter().filter(|o| !o.enabled) {
        if let Some(why) = &option.why_disabled {
            frame.styled_label(
                &format!("{}: {}", option.label, elide(why, 120)),
                small(TextRole::Secondary),
            );
        }
    }
}
