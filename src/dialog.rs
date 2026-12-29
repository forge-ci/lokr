//! The session dialog as a state machine (spec 4.3), with no window in it.
//!
//! [`Dialog`] turns three kinds of input -- caller messages, user actions and
//! the clock -- into protocol output and a view model. The window in
//! `session_ui` only draws the view model and forwards events, so every
//! transition here is testable headless.
use crate::protocol::{Incoming, Kind, Open, Outgoing, Status};
use zeroize::{Zeroize, Zeroizing};

/// Seconds the window waits for the OS to activate it before it reports
/// `focused: false` and shows the click-to-type banner (spec 5.2, R5).
pub const FOCUS_GRACE_SECS: f64 = 1.0;
/// `Closing in N s` appears this long before the deadline.
pub const CLOSING_SOON_SECS: f64 = 30.0;
/// A Downgraded notice closes itself after this long.
pub const DOWNGRADED_SECS: f64 = 6.0;

/// The final result, mapped to lokr's exit status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Accepted,
    Cancelled,
    TimedOut,
    Failed,
}

impl Outcome {
    /// Exit status: 0 accepted, 3 cancelled, 4 nobody answered, 1 otherwise.
    pub fn code(self) -> i32 {
        match self {
            Self::Accepted => 0,
            Self::Cancelled => 3,
            Self::TimedOut => 4,
            Self::Failed => 1,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timeout",
            Self::Failed => "failed",
        }
    }
}

/// Where the dialog is (spec 4.3).
#[derive(Clone, Debug, PartialEq)]
pub enum Phase {
    /// Accepting input: Ready, Empty submit and Rejected all live here and
    /// differ only in [`Dialog::error`].
    Input,
    /// Waiting for the caller's verdict; Escape still cancels.
    Verifying,
    /// Attempts used up; only Close remains.
    Exhausted,
    /// Accepted, but the chosen duration could not be honoured.
    Downgraded { reason: String, since: f64 },
    /// The caller reported a failure (for example sudo stalled).
    Failed { reason: String },
    /// Finished; the window closes.
    Done(Outcome),
}

/// How an error line is drawn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

pub struct Dialog {
    pub open: Open,
    pub phase: Phase,
    pub attempt: u32,
    /// Error lines under the field, in order.
    pub error: Vec<(String, Severity)>,
    /// Index into `open.durations` of the selected option.
    pub duration: Option<usize>,
    /// The click-to-type banner is showing.
    pub banner: bool,
    /// `true` once the field has been red-outlined for an empty submit.
    pub empty_submit: bool,
    window_focused: Option<bool>,
    reported_focus: Option<bool>,
    field_focused: bool,
    mapped: bool,
    /// Clock time of the first frame; the focus grace period starts here.
    mapped_at: f64,
    attention_wanted: bool,
    now: f64,
    out: Vec<Outgoing>,
    secrets: Vec<Zeroizing<Vec<u8>>>,
}

/// One unit of protocol output, in send order.
pub enum Send {
    Message(Outgoing),
    Secret(Zeroizing<Vec<u8>>),
}

impl Dialog {
    pub fn new(open: Open) -> Self {
        let duration = open.durations.iter().position(|d| d.enabled);
        Self {
            attempt: open.attempt,
            open,
            phase: Phase::Input,
            error: Vec::new(),
            duration,
            banner: false,
            empty_submit: false,
            window_focused: None,
            reported_focus: None,
            field_focused: false,
            mapped: false,
            mapped_at: 0.0,
            attention_wanted: false,
            now: 0.0,
            out: Vec::new(),
            secrets: Vec::new(),
        }
    }

    /// Protocol output produced since the last call, in order. A
    /// [`Send::Secret`] always directly follows its `submit`.
    pub fn drain(&mut self) -> Vec<Send> {
        let mut secrets = std::mem::take(&mut self.secrets).into_iter();
        std::mem::take(&mut self.out)
            .into_iter()
            .flat_map(|message| {
                let secret = matches!(message, Outgoing::Submit { .. })
                    .then(|| secrets.next())
                    .flatten();
                std::iter::once(Send::Message(message)).chain(secret.map(Send::Secret))
            })
            .collect()
    }

    pub fn outcome(&self) -> Option<Outcome> {
        match self.phase {
            Phase::Done(outcome) => Some(outcome),
            _ => None,
        }
    }

    /// The field accepts typing and Enter.
    pub fn accepts_input(&self) -> bool {
        self.phase == Phase::Input
    }

    /// The window should ask the OS for attention once (banner just appeared).
    pub fn take_attention_request(&mut self) -> bool {
        std::mem::take(&mut self.attention_wanted)
    }

    /// The first frame was drawn `now` seconds after start.
    pub fn mapped(&mut self, now: f64) {
        if self.mapped {
            return;
        }
        self.mapped = true;
        self.mapped_at = now;
        self.now = self.now.max(now);
        self.out.push(Outgoing::Status(Status::Mapped));
        let ms = (now.max(0.0) * 1000.0).round() as u64;
        self.out.push(Outgoing::Status(Status::FirstFrameMs(ms)));
    }

    /// What the OS last said about window activation (`None` before any report).
    pub fn window_active(&self) -> Option<bool> {
        self.window_focused
    }

    /// The OS activated (`true`) or deactivated the window.
    pub fn window_focus(&mut self, focused: bool) {
        self.window_focused = Some(focused);
        self.update_focus();
    }

    /// The field reported whether it holds focus in an active window.
    pub fn field_focus(&mut self, focused: bool) {
        if focused && !self.field_focused {
            self.out.push(Outgoing::Status(Status::FieldFocused));
        }
        self.field_focused = focused;
    }

    /// Advance the clock to `now` seconds after start.
    pub fn tick(&mut self, now: f64) {
        self.now = now;
        self.update_focus();
        if matches!(self.phase, Phase::Done(_)) {
            return;
        }
        if let Phase::Downgraded { since, .. } = self.phase {
            if now - since >= DOWNGRADED_SECS {
                self.finish(Outcome::Accepted);
            }
            return;
        }
        if matches!(self.phase, Phase::Exhausted | Phase::Failed { .. }) {
            return;
        }
        if let Some(deadline) = self.open.deadline_secs {
            if now >= deadline as f64 {
                self.out.push(Outgoing::TimedOut);
                self.phase = Phase::Done(Outcome::TimedOut);
            }
        }
    }

    /// Seconds until the deadline, once inside the closing-soon window.
    pub fn closing_in(&self) -> Option<u64> {
        let deadline = self.open.deadline_secs? as f64;
        let left = deadline - self.now;
        (left <= CLOSING_SOON_SECS && left > 0.0 && !matches!(self.phase, Phase::Done(_)))
            .then(|| left.ceil() as u64)
    }

    fn since_mapped(&self) -> f64 {
        self.now - self.mapped_at
    }

    fn update_focus(&mut self) {
        let had_focus = self.reported_focus == Some(true);
        let focused = match self.window_focused {
            Some(true) => true,
            Some(false) if had_focus => false,
            // Wait out the grace period before declaring an initially unfocused
            // window inactive: the OS may still activate us shortly after map.
            Some(false) | None if !self.mapped || self.since_mapped() < FOCUS_GRACE_SECS => return,
            Some(false) | None => false,
        };
        if self.reported_focus != Some(focused) {
            self.reported_focus = Some(focused);
            self.out.push(Outgoing::Status(Status::Focused(focused)));
        }
        let banner =
            !focused && self.mapped && (had_focus || self.since_mapped() >= FOCUS_GRACE_SECS);
        if banner != self.banner {
            self.banner = banner;
            self.out.push(Outgoing::Status(Status::Banner(banner)));
            if banner {
                self.attention_wanted = true;
            }
        }
    }

    /// The user pressed Enter or the primary button with `secret` typed.
    /// The secret's buffer is taken over (and later zeroized) whether or not
    /// it is sent. A consent dialog has no field: it always submits, and the
    /// secret frame that follows `submit` is empty.
    pub fn submit(&mut self, mut secret: Zeroizing<Vec<u8>>) {
        if !self.accepts_input() {
            return;
        }
        if self.has_field() {
            if secret.is_empty() {
                self.empty_submit = true;
                self.error = vec![(self.empty_text().into(), Severity::Error)];
                return;
            }
        } else {
            secret.zeroize();
            secret.clear();
        }
        self.empty_submit = false;
        self.error.clear();
        let duration_id = self
            .duration
            .and_then(|i| self.open.durations.get(i))
            .filter(|d| d.enabled)
            .map(|d| d.id.clone());
        self.out.push(Outgoing::Submit { duration_id });
        self.secrets.push(secret);
        self.phase = Phase::Verifying;
    }

    fn empty_text(&self) -> &'static str {
        match self.open.kind {
            Kind::Elevation | Kind::Consent => "Enter your password",
            Kind::Secret => "Enter a value",
        }
    }

    /// Whether the window shows a text field. A consent dialog does not:
    /// the OS collects any credential after `Continue`.
    pub fn has_field(&self) -> bool {
        self.open.kind != Kind::Consent
    }

    /// The field changed: an empty-submit warning clears on typing.
    pub fn edited(&mut self) {
        if self.empty_submit {
            self.empty_submit = false;
            self.error.clear();
        }
    }

    /// Escape, Cancel or the window's close button.
    pub fn cancel(&mut self) {
        match self.phase {
            Phase::Input | Phase::Verifying => {
                self.out.push(Outgoing::Cancelled);
                self.phase = Phase::Done(Outcome::Cancelled);
            }
            // Nothing is pending: closing acknowledges the terminal state.
            Phase::Exhausted | Phase::Failed { .. } => self.finish(Outcome::Failed),
            Phase::Downgraded { .. } => self.finish(Outcome::Accepted),
            Phase::Done(_) => {}
        }
    }

    /// Close or OK on a terminal screen.
    pub fn acknowledge(&mut self) {
        self.cancel();
    }

    fn finish(&mut self, outcome: Outcome) {
        self.out.push(Outgoing::Closed);
        self.phase = Phase::Done(outcome);
    }

    /// Select duration `index` (ignored when disabled or out of range).
    pub fn select_duration(&mut self, index: usize) {
        if self.accepts_input() && self.open.durations.get(index).is_some_and(|d| d.enabled) {
            self.duration = Some(index);
        }
    }

    /// A message from the caller.
    pub fn message(&mut self, message: Incoming) {
        if matches!(self.phase, Phase::Done(_)) {
            return;
        }
        match message {
            // A second `open` only refreshes what is shown.
            Incoming::Open(open) => {
                let keep = self.duration;
                self.attempt = open.attempt;
                self.open = *open;
                self.duration = keep
                    .filter(|&i| self.open.durations.get(i).is_some_and(|d| d.enabled))
                    .or_else(|| self.open.durations.iter().position(|d| d.enabled));
            }
            Incoming::Verifying => self.phase = Phase::Verifying,
            Incoming::Rejected {
                attempt,
                attempts_left,
                message,
            } => self.rejected(attempt, attempts_left, message),
            Incoming::Accepted => self.finish(Outcome::Accepted),
            Incoming::Downgraded { reason } => {
                self.phase = Phase::Downgraded {
                    reason,
                    since: self.now,
                }
            }
            Incoming::Failed { reason } => {
                self.error.clear();
                self.phase = Phase::Failed { reason };
            }
        }
    }

    fn rejected(&mut self, attempt: u32, attempts_left: u32, message: Option<String>) {
        let max = self.open.max_attempts;
        if attempts_left == 0 {
            self.attempt = max;
            self.phase = Phase::Exhausted;
            self.error = vec![(self.exhausted_text(), Severity::Error)];
            return;
        }
        // `attempt` is the attempt now starting.
        self.attempt = attempt.clamp(1, max);
        let first = message.unwrap_or_else(|| match self.open.kind {
            Kind::Elevation => {
                format!("Incorrect password. Attempt {} of {max}.", self.attempt)
            }
            Kind::Secret | Kind::Consent => {
                format!("Not accepted. Attempt {} of {max}.", self.attempt)
            }
        });
        self.error = vec![(first, Severity::Error)];
        if attempts_left == 1 && self.open.kind == Kind::Elevation {
            self.error.push((
                "One attempt left. More wrong passwords can lock this account.".into(),
                Severity::Warning,
            ));
        }
        self.phase = Phase::Input;
    }

    fn exhausted_text(&self) -> String {
        let max = self.open.max_attempts;
        match self.open.kind {
            Kind::Elevation => format!("sudo rejected the password {max} times. Nothing was run."),
            Kind::Secret => format!("The value was rejected {max} times."),
            Kind::Consent => "Administrator access was not granted. Nothing was run.".into(),
        }
    }

    /// The banner's text (R5).
    pub fn banner_text(&self) -> &'static str {
        match self.open.kind {
            Kind::Elevation => "Click this window to type your password",
            Kind::Secret => "Click this window to type",
            Kind::Consent => "Click this window, then press Enter to continue",
        }
    }

    /// What the window shows while it waits for the caller's verdict.
    pub fn verifying_text(&self) -> &'static str {
        match self.open.kind {
            Kind::Consent => "Waiting for the system to confirm...",
            Kind::Elevation | Kind::Secret => "Checking...",
        }
    }

    /// The field's label.
    pub fn field_label(&self) -> String {
        if let Some(label) = &self.open.field_label {
            return label.clone();
        }
        match (self.open.kind, &self.open.account) {
            (Kind::Elevation, Some(account)) => format!("Password for {account}"),
            (Kind::Elevation, None) => "Password".into(),
            (Kind::Secret, _) => "Value".into(),
            (Kind::Consent, _) => String::new(),
        }
    }

    pub fn primary_label(&self) -> &'static str {
        match self.open.kind {
            Kind::Elevation | Kind::Secret | Kind::Consent => "OK",
        }
    }
}
