//! The session window: draws [`Dialog`]'s view model and forwards events.
use crate::dialog::{Dialog, Outcome, Phase, Severity};
use crate::protocol::Kind;
use crate::request_ui::{elide, x11_retry_possible};
use crate::session::{Inbound, Writer};
use kernal_api::gfx::{
    self, App, Event, Frame, Icon, Key, Placement, TextRole, TextStyle, Theme, ThemeMode,
    WindowOptions,
};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

/// How often the window wakes to read caller messages and the clock.
const POLL: Duration = Duration::from_millis(100);
/// Characters above which a command collapses behind a "Show full command" toggle.
const COMMAND_PREVIEW_LIMIT: usize = 140;

/// A window can be attempted (Linux needs a display; others always can).
pub fn has_display() -> bool {
    #[cfg(target_os = "linux")]
    {
        crate::env::Snapshot::capture().has_linux_display()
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
    show_full_command: bool,
    focus_retried: bool,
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
            .placement(Placement::Centered)
            .resizable(false)
            .always_on_top(true)
            .theme(Theme::with_mode(ThemeMode::FollowSystem));
        gfx::run(
            options,
            SessionWindow {
                shared: shared.clone(),
                writer: writer.clone(),
                value: Zeroizing::new(String::with_capacity(65536)),
                show_full_command: false,
                focus_retried: false,
                start,
                frames: 0,
            },
        )
    };
    let mut opened = open(&shared);
    let snap = crate::env::Snapshot::capture();
    if opened.is_err() && x11_retry_possible(snap.wayland_display(), snap.display()) {
        crate::env::clear_wayland_for_x11_retry();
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

/// Render one offscreen snapshot of `dialog` in `mode` (for layout tests and visual QA).
/// Marks `dialog` mapped and focused before rendering.
pub fn snapshot_dialog(
    mut dialog: Dialog,
    mode: ThemeMode,
) -> Result<gfx::Snapshot, gfx::GfxError> {
    dialog.mapped(0.0);
    dialog.window_focus(true);
    snapshot_dialog_with_state(dialog, mode, false)
}

/// Render one offscreen snapshot of `dialog` preserving its exact phase, focus,
/// banner, error, and command-expansion state.
pub fn snapshot_dialog_with_state(
    dialog: Dialog,
    mode: ThemeMode,
    show_full_command: bool,
) -> Result<gfx::Snapshot, gfx::GfxError> {
    snapshot_dialog_with_options(
        dialog,
        mode,
        show_full_command,
        &gfx::SnapshotOptions::default(),
    )
}

/// Render one offscreen snapshot of `dialog` with explicit [`gfx::SnapshotOptions`]
/// (e.g., 150%/200% HiDPI `scale_factor` or an injected `time_secs` clock for
/// deterministic caret-blink golden tests).
pub fn snapshot_dialog_with_options(
    dialog: Dialog,
    mode: ThemeMode,
    show_full_command: bool,
    snapshot_options: &gfx::SnapshotOptions,
) -> Result<gfx::Snapshot, gfx::GfxError> {
    let (width, height) = dialog_size(&dialog);
    struct StaticPreview {
        dialog: Dialog,
        value: Zeroizing<String>,
        show_full_command: bool,
    }
    impl App for StaticPreview {
        fn frame(&mut self, frame: &mut Frame<'_>) {
            draw(
                frame,
                &mut self.dialog,
                &mut self.value,
                &mut self.show_full_command,
            );
        }
    }
    let options = WindowOptions::new("lokr preview")
        .size(width, height)
        .resizable(false)
        .theme(Theme::with_mode(mode));
    let mut app = StaticPreview {
        dialog,
        value: Zeroizing::new(String::with_capacity(64)),
        show_full_command,
    };
    gfx::snapshot_with(&options, snapshot_options, &mut app)
}

fn window_title(shared: &Shared) -> &'static str {
    let kind = shared
        .lock()
        .ok()
        .and_then(|s| s.as_ref().map(|(d, _)| d.open.kind));
    match kind {
        Some(Kind::Elevation) => "Authentication Required — clud",
        Some(Kind::Consent) => "Administrator Access — clud",
        _ => "Credential Request — lokr",
    }
}

/// Fixed size: 460 logical px wide, tall enough for the content with clean margins.
pub fn dialog_size(dialog: &Dialog) -> (f32, f32) {
    let open = &dialog.open;
    let mut height: f32 = 228.0;
    if open.command.is_some() {
        height += 54.0;
    }
    if open.reason.is_some() {
        height += 22.0;
    }
    if open.hint.is_some() {
        height += 22.0;
    }
    if !open.durations.is_empty() {
        // Card header + vertical radio rows + helper text + card padding.
        height += 48.0 + (open.durations.len() as f32 * 24.0) + 34.0;
    }
    if open.multiline {
        height += 56.0;
    }
    if !dialog.has_field() {
        height -= 62.0;
    }
    if open.requester.is_some() {
        height += 18.0;
    }
    (460.0, height.clamp(220.0, 620.0))
}

fn window_size(shared: &Shared) -> (f32, f32) {
    let guard = shared.lock().ok();
    let Some((dialog, _)) = guard.as_ref().and_then(|g| g.as_ref()) else {
        return (460.0, 340.0);
    };
    dialog_size(dialog)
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
            frame.request_focus();
            dialog.mapped(now);
        } else if !self.focus_retried && now >= 0.3 && dialog.window_active() != Some(true) {
            self.focus_retried = true;
            frame.request_focus();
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
        if dialog.take_attention_request() {
            frame.request_attention();
        }
        if dialog.outcome().is_none() {
            draw(frame, dialog, &mut self.value, &mut self.show_full_command);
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

fn strong(role: TextRole) -> TextStyle {
    TextStyle {
        role,
        strong: true,
        ..TextStyle::default()
    }
}

fn prompt_subtitle(dialog: &Dialog) -> String {
    let open = &dialog.open;
    let host = open.host.as_deref().unwrap_or("this computer");
    match open.kind {
        Kind::Elevation => match open.account.as_deref() {
            Some(account) if !account.is_empty() => format!(
                "The following command on {} needs superuser access. Please enter the password for {}.",
                elide(host, 36),
                elide(account, 28)
            ),
            _ => format!(
                "The following command on {} needs superuser access. Please enter your login password.",
                elide(host, 36)
            ),
        },
        Kind::Consent => format!(
            "The following command on {} needs administrator access. Click OK to continue to Windows UAC.",
            elide(host, 36)
        ),
        Kind::Secret => open
            .hint
            .as_deref()
            .map(|h| format!("Expected format: {}", elide(h, 90)))
            .unwrap_or_else(|| "Enter the requested credential below.".into()),
    }
}

fn draw(
    frame: &mut Frame<'_>,
    dialog: &mut Dialog,
    value: &mut Zeroizing<String>,
    show_full_command: &mut bool,
) {
    let open = dialog.open.clone();
    let header_icon = match open.kind {
        Kind::Elevation => Icon::Lock,
        Kind::Consent => Icon::Shield,
        Kind::Secret => Icon::Key,
    };

    // Header: KDE Polkit / ksshaskpass-style icon + title + clear prompt sentence.
    frame.horizontal(|frame| {
        frame.icon(header_icon, 40.0, TextRole::Accent);
        frame.space(6.0);
        frame.vertical(|frame| {
            frame.heading(&elide(&open.title, 48));
            frame.styled_label(&prompt_subtitle(dialog), small(TextRole::Secondary));
        });
    });

    if let Some(command) = &open.command {
        frame.space(4.0);
        let long = command.chars().count() > COMMAND_PREVIEW_LIMIT;
        let shown = if long && !*show_full_command {
            elide(command, COMMAND_PREVIEW_LIMIT)
        } else {
            elide(command, 600)
        };
        frame.code_box(&shown);
        if long {
            let toggle_text = if *show_full_command {
                "Hide full command"
            } else {
                "Show full command"
            };
            if frame.button(toggle_text) {
                *show_full_command = !*show_full_command;
            }
        }
    }

    if let Some(reason) = &open.reason {
        frame.styled_label(
            &format!(
                "Reason given by the agent: \u{201c}{}\u{201d}",
                elide(reason, 140)
            ),
            small(TextRole::Secondary),
        );
    }

    if open.kind != Kind::Secret {
        if let Some(hint) = &open.hint {
            frame.styled_label(
                &format!("Expected format: {}", elide(hint, 90)),
                small(TextRole::Secondary),
            );
        }
    }

    if dialog.banner {
        frame.space(2.0);
        frame.status(dialog.banner_text(), TextRole::Warning);
    }

    let accepts = dialog.accepts_input();
    let shortcut = duration_shortcut(frame.events());
    let active = dialog.window_active() != Some(false);

    let input = if dialog.has_field() {
        frame.space(4.0);
        let label = dialog.field_label();
        frame.styled_label(&format!("{label}:"), strong(TextRole::Primary));
        frame.enabled(accepts, |frame| {
            frame.secret_input_labelled(&label, value, open.multiline)
        })
    } else {
        let mut input = gfx::SecretInput::default();
        input.submitted = accepts && active && plain_enter(frame.events());
        input.focused = accepts && dialog.window_active() == Some(true);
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
    dialog.field_focus(input.focused);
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
        frame.space(4.0);
        draw_durations(frame, dialog, accepts);
    }

    frame.space(4.0);
    frame.separator();
    frame.space(4.0);

    let mut submit = input.submitted;
    let mut cancel = false;
    let mut acknowledge = false;
    match &dialog.phase {
        Phase::Exhausted | Phase::Failed { .. } => {
            if let Phase::Failed { reason } = &dialog.phase {
                frame.status(&elide(reason, 160), TextRole::Danger);
            }
            frame.right_aligned(|frame| {
                acknowledge = frame.primary_button("Close");
            });
        }
        Phase::Downgraded { reason, .. } => {
            frame.status(&elide(reason, 200), TextRole::Warning);
            frame.right_aligned(|frame| {
                acknowledge = frame.primary_button("OK");
            });
        }
        _ => {
            frame.right_aligned(|frame| {
                submit |= frame.enabled(accepts, |frame| {
                    frame.primary_button(dialog.primary_label())
                });
                cancel = frame.secondary_button("Cancel");
            });
        }
    }

    frame.space(2.0);
    let footer = open.footer.clone().unwrap_or_else(|| match open.kind {
        Kind::Elevation => "Your password goes only to sudo and is never stored.".into(),
        Kind::Secret => "The value goes only to the requesting program.".into(),
        Kind::Consent => "Windows asks you to confirm next. clud never sees a password.".into(),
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
    let options = dialog.open.durations.clone();
    let mut picked = None;
    frame.card(|frame| {
        frame.styled_label("Remember administrator access:", strong(TextRole::Primary));
        frame.space(2.0);
        for (i, option) in options.iter().enumerate() {
            let selected = dialog.duration == Some(i);
            let clicked = frame.enabled(accepts && option.enabled, |frame| {
                frame.radio(selected, &option.label)
            });
            if clicked {
                picked = Some(i);
            }
        }
        let current = dialog.duration.and_then(|i| options.get(i));
        if let Some(detail) = current.and_then(|d| d.detail.as_deref()) {
            frame.space(2.0);
            frame.styled_label(&elide(detail, 200), small(TextRole::Secondary));
        }
        // Show each unique disabled reason once so the card stays clean.
        let mut shown_reasons: Vec<&str> = Vec::new();
        for option in options.iter().filter(|o| !o.enabled) {
            if let Some(why) = option.why_disabled.as_deref() {
                if !shown_reasons.contains(&why) {
                    shown_reasons.push(why);
                    frame.styled_label(&elide(why, 140), small(TextRole::Secondary));
                }
            }
        }
    });
    if let Some(i) = picked {
        dialog.select_duration(i);
    }
}
