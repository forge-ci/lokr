//! Native masked window and controlling-terminal fallback.
use crate::request::{Prompt, PromptError, Request, Validation, FORMAT_ERROR};
#[cfg(feature = "gui")]
use kernal_api::gfx::{
    self, App, Event, Frame, Icon, Key, Placement, TextRole, TextStyle, Theme, ThemeMode,
    WindowOptions,
};
use std::io::Write;
#[cfg(feature = "gui")]
use std::sync::{Arc, Mutex};
#[cfg(feature = "gui")]
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

type Answer = Result<Option<Zeroizing<String>>, PromptError>;
pub struct SystemPrompt;
impl Prompt for SystemPrompt {
    fn collect(&mut self, request: &Request, validation: &mut Validation) -> Answer {
        if crate::request::interaction_disabled() {
            return Err(PromptError::Unavailable);
        }
        #[cfg(not(feature = "gui"))]
        {
            TtyPrompt.collect(request, validation)
        }
        #[cfg(feature = "gui")]
        {
            #[cfg(target_os = "linux")]
            if !crate::env::Snapshot::capture().has_linux_display() {
                return TtyPrompt.collect(request, validation);
            }
            let output = Arc::new(Mutex::new(Ok(None)));
            // A request blocks its caller; a window hidden behind others looks
            // like a hang, so every request asks to stay above ordinary windows.
            // Compact and fixed-size: a password prompt, not a form.
            let (width, height) = window_size(request);
            let validator = || {
                Validation::new(request.pattern.as_deref()).map_err(|_| PromptError::Unavailable)
            };
            let open = |validation: Validation| {
                let options = WindowOptions::new(window_title(request))
                    .size(width, height)
                    .placement(Placement::Centered)
                    .resizable(false)
                    .always_on_top(true)
                    .theme(Theme::with_mode(ThemeMode::FollowSystem));
                gfx::run(
                    options,
                    Window {
                        request: request.clone(),
                        validation,
                        value: Zeroizing::new(String::with_capacity(65536)),
                        error: false,
                        start: Instant::now(),
                        frames: 0,
                        focus_retried: false,
                        window_focused: None,
                        banner: false,
                        output: output.clone(),
                    },
                )
            };
            let mut opened = open(validator()?);
            // F5: a Wayland window can fail to open (libwayland-client missing
            // under nix-ld). The same binary opens through XWayland, so retry
            // there before giving up to the terminal.
            if opened.is_err() && should_retry_over_x11() {
                crate::env::clear_wayland_for_x11_retry();
                opened = open(validator()?);
            }
            if let Err(error) = &opened {
                report_window_error(error);
                return TtyPrompt.collect(request, validation);
            }
            let answer = output.lock().map_err(|_| PromptError::Unavailable)?.take();
            answer
        }
    }
}

/// Say on stderr why the window did not open. The text is the window backend's
/// own and is produced without access to anything typed.
#[cfg(feature = "gui")]
pub(crate) fn report_window_error(error: &gfx::GfxError) {
    eprintln!("lokr: the window did not open: {error}");
}

/// A failed Wayland open is worth retrying over X11 only when both are set.
#[cfg(feature = "gui")]
fn should_retry_over_x11() -> bool {
    let snap = crate::env::Snapshot::capture();
    x11_retry_possible(snap.wayland_display(), snap.display())
}

/// `true` when both `WAYLAND_DISPLAY` and `DISPLAY` are set and non-empty.
pub fn x11_retry_possible(
    wayland: Option<&std::ffi::OsStr>,
    display: Option<&std::ffi::OsStr>,
) -> bool {
    let set = |value: Option<&std::ffi::OsStr>| value.is_some_and(|v| !v.is_empty());
    set(wayland) && set(display)
}

/// Fixed window size in logical px: 460 wide, tall enough for the content.
pub fn window_size(request: &Request) -> (f32, f32) {
    let mut height = 294.0;
    if request.hint.is_some() {
        height += 24.0;
    }
    if request.pattern.is_some() {
        height += 24.0;
    }
    if request.multiline {
        height += 60.0;
    }
    (460.0, height)
}

/// Middle-elide to at most `max` characters so a long command or reason
/// cannot push the field and buttons off the fixed-size window.
pub fn elide(text: &str, max: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= max {
        return text.to_string();
    }
    let keep = max.saturating_sub(1);
    let head = keep - keep / 2;
    let tail = keep / 2;
    let mut out: String = chars[..head].iter().collect();
    out.push('…');
    out.extend(&chars[chars.len() - tail..]);
    out
}

/// The OS window title, which is what a taskbar or window switcher shows.
pub fn window_title(request: &Request) -> &'static str {
    if request.elevation {
        "lokr — administrator (sudo) password"
    } else {
        "lokr — credential request"
    }
}

/// The submit button's label.
pub fn submit_label(_request: &Request) -> &'static str {
    "OK"
}

// Take the answer without ever cloning a credential.
#[cfg(feature = "gui")]
trait TakeAnswer {
    fn take(&mut self) -> Answer;
}
#[cfg(feature = "gui")]
impl TakeAnswer for Answer {
    fn take(&mut self) -> Answer {
        std::mem::replace(self, Ok(None))
    }
}
#[cfg(feature = "gui")]
struct Window {
    request: Request,
    validation: Validation,
    value: Zeroizing<String>,
    error: bool,
    start: Instant,
    frames: u64,
    focus_retried: bool,
    window_focused: Option<bool>,
    banner: bool,
    output: Arc<Mutex<Answer>>,
}
#[cfg(feature = "gui")]
impl App for Window {
    fn frame(&mut self, frame: &mut Frame<'_>) {
        let now = self.start.elapsed().as_secs_f64();
        self.frames += 1;
        if self.frames == 1 {
            frame.request_focus();
        } else if !self.focus_retried && now >= 0.3 && self.window_focused != Some(true) {
            self.focus_retried = true;
            frame.request_focus();
        }
        // Escape cancels from anywhere; read it and focus changes before the field draws.
        let mut escape = false;
        for event in frame.events() {
            match event {
                Event::Focused(focused) => self.window_focused = Some(*focused),
                Event::Key {
                    key: Key::Escape,
                    pressed: true,
                    ..
                } => escape = true,
                _ => {}
            }
        }
        let show_banner =
            self.window_focused != Some(true) && now >= crate::dialog::FOCUS_GRACE_SECS;
        if show_banner && !self.banner {
            frame.request_attention();
        }
        self.banner = show_banner;
        if escape {
            self.value.zeroize();
            frame.close();
            return;
        }
        let icon = if self.request.elevation {
            Icon::Lock
        } else {
            Icon::Key
        };
        let secondary = TextStyle {
            role: TextRole::Secondary,
            small: true,
            ..TextStyle::default()
        };
        frame.horizontal(|frame| {
            frame.icon(icon, 38.0, TextRole::Accent);
            frame.space(6.0);
            frame.vertical(|frame| {
                frame.heading(&elide(&self.request.title, 56));
                frame.styled_label(&elide(&self.request.message, 220), secondary);
            });
        });
        if let Some(hint) = &self.request.hint {
            frame.styled_label(&format!("Expected format: {}", elide(hint, 80)), secondary);
        }
        if let Some(pattern) = &self.request.pattern {
            frame.styled_label(
                &format!("Must fully match: {}", elide(pattern, 80)),
                secondary,
            );
        }
        if self.banner {
            frame.space(2.0);
            let banner_text = if self.request.elevation {
                "Click this window to type your password"
            } else {
                "Click this window to type"
            };
            frame.status(banner_text, TextRole::Warning);
        }
        frame.space(4.0);
        let field_label = if self.request.elevation {
            "Password"
        } else {
            "Value"
        };
        let input =
            frame.secret_input_labelled(field_label, &mut self.value, self.request.multiline);
        if self.error {
            frame.status(FORMAT_ERROR, TextRole::Danger);
        }
        frame.space(4.0);
        frame.separator();
        frame.space(4.0);
        let mut submit = input.submitted;
        let mut cancel = false;
        frame.right_aligned(|frame| {
            submit |= frame.primary_button(submit_label(&self.request));
            cancel = frame.secondary_button("Cancel");
        });
        if cancel {
            self.value.zeroize();
            frame.close();
            return;
        }
        if submit {
            if self.submit() {
                frame.close();
            } else {
                frame.clear_keyboard_focus();
                frame.request_repaint();
            }
        }
        frame.space(2.0);
        frame.styled_label(self.request.warning(), secondary);
        if self.window_focused != Some(true) && !self.banner {
            frame.request_repaint_after(Duration::from_millis(100));
        }
    }
}

#[cfg(feature = "gui")]
impl Window {
    // Return true only when the request has a final result.
    fn submit(&mut self) -> bool {
        if self.validation.accept(&self.value) {
            if let Ok(mut output) = self.output.lock() {
                *output = Ok(Some(std::mem::replace(
                    &mut self.value,
                    Zeroizing::new(String::with_capacity(65536)),
                )));
            }
            true
        } else {
            self.value.zeroize();
            self.error = true;
            if self.validation.exhausted() {
                if let Ok(mut output) = self.output.lock() {
                    *output = Err(PromptError::Exhausted);
                }
                true
            } else {
                false
            }
        }
    }
}

pub struct TtyPrompt;
impl Prompt for TtyPrompt {
    fn collect(&mut self, request: &Request, validation: &mut Validation) -> Answer {
        if crate::request::interaction_disabled() {
            return Err(PromptError::Unavailable);
        }
        // Never read MCP stdin or write prompts to the agent's stdout/stderr.
        #[cfg(unix)]
        let tty_name = "/dev/tty";
        #[cfg(windows)]
        let tty_name = "CONOUT$";
        let mut tty = std::fs::OpenOptions::new()
            .write(true)
            .open(tty_name)
            .map_err(|_| PromptError::Unavailable)?;
        writeln!(
            tty,
            "\n{}\n{}\nRequesting process: {}\n{}",
            request.title,
            request.message,
            request.requester,
            request.warning()
        )
        .map_err(|_| PromptError::Unavailable)?;
        if let Some(hint) = &request.hint {
            writeln!(tty, "Expected format: {hint}").map_err(|_| PromptError::Unavailable)?;
        }
        if let Some(pattern) = &request.pattern {
            writeln!(tty, "Must fully match: {pattern}").map_err(|_| PromptError::Unavailable)?;
        }
        writeln!(tty, "Submit an empty input to cancel.").map_err(|_| PromptError::Unavailable)?;
        while !validation.exhausted() {
            let mut value = Zeroizing::new(String::with_capacity(65536));
            if request.multiline {
                writeln!(tty, "Enter masked lines; an empty line finishes.")
                    .map_err(|_| PromptError::Unavailable)?;
            }
            loop {
                let mut line = Zeroizing::new(
                    rpassword::prompt_password(if request.elevation {
                        "Password: "
                    } else {
                        "Credential: "
                    })
                    .map_err(|_| PromptError::Unavailable)?,
                );
                if line.is_empty() {
                    break;
                }
                if !value.is_empty() {
                    value.push('\n');
                }
                value.push_str(&line);
                line.zeroize();
                if !request.multiline {
                    break;
                }
            }
            if value.is_empty() {
                return Ok(None);
            }
            if validation.accept(&value) {
                return Ok(Some(value));
            }
            value.zeroize();
            writeln!(tty, "{FORMAT_ERROR}").map_err(|_| PromptError::Unavailable)?;
        }
        Err(PromptError::Exhausted)
    }
}
