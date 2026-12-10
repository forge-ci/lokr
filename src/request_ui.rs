//! Native masked window and controlling-terminal fallback.
use crate::request::{Prompt, Request, RequestError, Validation, FORMAT_ERROR};
use kernal_api::gfx::{self, App, Event, Frame, Key, WindowOptions};
use std::io::Write;
use std::sync::{Arc, Mutex};
use zeroize::{Zeroize, Zeroizing};

type Answer = Result<Option<Zeroizing<String>>, RequestError>;
pub struct SystemPrompt;
impl Prompt for SystemPrompt {
    fn collect(&mut self, request: &Request, validation: &mut Validation) -> Answer {
        if crate::request::interaction_disabled() {
            return Err(RequestError);
        }
        #[cfg(target_os = "linux")]
        if std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none() {
            return TtyPrompt.collect(request, validation);
        }
        let output = Arc::new(Mutex::new(Ok(None)));
        // A request blocks its caller; a window hidden behind others looks
        // like a hang, so every request asks to stay above ordinary windows.
        // Compact and fixed-size: a password prompt, not a form.
        let (width, height) = window_size(request);
        let open = |request: &Request| -> Result<(), ()> {
            let validation = Validation::new(request.pattern.as_deref()).map_err(|_| ())?;
            let options = WindowOptions::new(window_title(request))
                .size(width, height)
                .resizable(false)
                .always_on_top(true);
            gfx::run(
                options,
                Window {
                    request: request.clone(),
                    validation,
                    value: Zeroizing::new(String::with_capacity(65536)),
                    error: false,
                    output: output.clone(),
                },
            )
            .map_err(|_| ())
        };
        let mut opened = open(request);
        // F5: a Wayland window can fail to open (libwayland-client missing
        // under nix-ld). The same binary opens through XWayland, so retry
        // there before giving up to the terminal.
        if opened.is_err() && should_retry_over_x11() {
            std::env::remove_var("WAYLAND_DISPLAY");
            opened = open(request);
        }
        if opened.is_err() {
            return TtyPrompt.collect(request, validation);
        }
        let answer = output.lock().map_err(|_| RequestError)?.take();
        answer
    }
}

/// A failed Wayland open is worth retrying over X11 only when both are set.
fn should_retry_over_x11() -> bool {
    x11_retry_possible(
        std::env::var_os("WAYLAND_DISPLAY").as_deref(),
        std::env::var_os("DISPLAY").as_deref(),
    )
}

/// `true` when both `WAYLAND_DISPLAY` and `DISPLAY` are set and non-empty.
pub fn x11_retry_possible(
    wayland: Option<&std::ffi::OsStr>,
    display: Option<&std::ffi::OsStr>,
) -> bool {
    let set = |value: Option<&std::ffi::OsStr>| value.is_some_and(|v| !v.is_empty());
    set(wayland) && set(display)
}

/// Fixed window size in logical px: 440 wide, tall enough for the content.
pub fn window_size(request: &Request) -> (f32, f32) {
    let mut height = 250.0;
    if request.hint.is_some() {
        height += 22.0;
    }
    if request.pattern.is_some() {
        height += 22.0;
    }
    if request.multiline {
        height += 60.0;
    }
    (440.0, height)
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
pub fn submit_label(request: &Request) -> &'static str {
    if request.elevation {
        "Authorize"
    } else {
        "Store"
    }
}

// Take the answer without ever cloning a credential.
trait TakeAnswer {
    fn take(&mut self) -> Answer;
}
impl TakeAnswer for Answer {
    fn take(&mut self) -> Answer {
        std::mem::replace(self, Ok(None))
    }
}
struct Window {
    request: Request,
    validation: Validation,
    value: Zeroizing<String>,
    error: bool,
    output: Arc<Mutex<Answer>>,
}
impl App for Window {
    fn frame(&mut self, frame: &mut Frame<'_>) {
        // Escape cancels from anywhere; read it before the field draws.
        let escape = frame.events().iter().any(|event| {
            matches!(
                event,
                Event::Key {
                    key: Key::Escape,
                    pressed: true,
                    ..
                }
            )
        });
        if escape {
            self.value.zeroize();
            frame.close();
            return;
        }
        frame.heading(&elide(&self.request.title, 80));
        // The message carries the reason and the command; bounded so the
        // field and buttons always stay on screen.
        frame.label(&elide(&self.request.message, 240));
        if let Some(hint) = &self.request.hint {
            frame.label(&format!("Expected format: {}", elide(hint, 80)));
        }
        if let Some(pattern) = &self.request.pattern {
            frame.label(&format!("Must fully match: {}", elide(pattern, 80)));
        }
        let input = frame.secret_input(&mut self.value, self.request.multiline);
        if self.error {
            frame.label(FORMAT_ERROR);
        }
        let mut submit = input.submitted;
        let mut cancel = false;
        frame.horizontal(|frame| {
            cancel = frame.button("Cancel");
            submit |= frame.button(submit_label(&self.request));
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
        // One short line of required security text.
        frame.label(self.request.warning());
    }
}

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
                    *output = Err(RequestError);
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
            return Err(RequestError);
        }
        // Never read MCP stdin or write prompts to the agent's stdout/stderr.
        #[cfg(unix)]
        let tty_name = "/dev/tty";
        #[cfg(windows)]
        let tty_name = "CONOUT$";
        let mut tty = std::fs::OpenOptions::new()
            .write(true)
            .open(tty_name)
            .map_err(|_| RequestError)?;
        writeln!(
            tty,
            "\n{}\n{}\nRequesting process: {}\n{}",
            request.title,
            request.message,
            request.requester,
            request.warning()
        )
        .map_err(|_| RequestError)?;
        if let Some(hint) = &request.hint {
            writeln!(tty, "Expected format: {hint}").map_err(|_| RequestError)?;
        }
        if let Some(pattern) = &request.pattern {
            writeln!(tty, "Must fully match: {pattern}").map_err(|_| RequestError)?;
        }
        writeln!(tty, "Submit an empty input to cancel.").map_err(|_| RequestError)?;
        while !validation.exhausted() {
            let mut value = Zeroizing::new(String::with_capacity(65536));
            if request.multiline {
                writeln!(tty, "Enter masked lines; an empty line finishes.")
                    .map_err(|_| RequestError)?;
            }
            loop {
                let mut line = Zeroizing::new(
                    rpassword::prompt_password(if request.elevation {
                        "Password: "
                    } else {
                        "Credential: "
                    })
                    .map_err(|_| RequestError)?,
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
            writeln!(tty, "{FORMAT_ERROR}").map_err(|_| RequestError)?;
        }
        Err(RequestError)
    }
}
