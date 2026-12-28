//! The dialog protocol spoken over a private descriptor (`lokr request --session`).
//!
//! See `docs/protocol.md` for the wire format. Every frame is a five-byte
//! header -- one kind byte and a big-endian `u32` payload length -- then the
//! payload. Kind `J` carries one JSON object; kind `S` carries the raw secret
//! bytes and only ever directly follows a `submit` message.
use kernal_api::json::{self, Value};
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use zeroize::{Zeroize, Zeroizing};

/// Protocol version announced in `hello`.
pub const VERSION: u32 = 1;
/// Largest JSON frame either side accepts.
pub const MAX_JSON: usize = 64 * 1024;
/// Largest secret frame (the field's own limit).
pub const MAX_SECRET: usize = 64 * 1024;

const KIND_JSON: u8 = b'J';
const KIND_SECRET: u8 = b'S';

/// One frame off the wire.
pub enum Frame {
    Json(Value),
    Secret(Zeroizing<Vec<u8>>),
}

impl std::fmt::Debug for Frame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Json(value) => f.debug_tuple("Json").field(value).finish(),
            // Never format a secret, not even its length.
            Self::Secret(_) => f.write_str("Secret(..)"),
        }
    }
}

fn invalid(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

/// Read one frame. `Ok(None)` is a clean end of stream before a header.
pub fn read_frame(reader: &mut impl Read) -> io::Result<Option<Frame>> {
    let mut header = [0u8; 5];
    let mut filled = 0;
    while filled < header.len() {
        match reader.read(&mut header[filled..]) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    match header[0] {
        KIND_JSON => {
            if len > MAX_JSON {
                return Err(invalid("json frame too large"));
            }
            let mut body = vec![0u8; len];
            reader.read_exact(&mut body)?;
            let value = json::parse(&body).map_err(|_| invalid("malformed json frame"))?;
            Ok(Some(Frame::Json(value)))
        }
        KIND_SECRET => {
            if len > MAX_SECRET {
                return Err(invalid("secret frame too large"));
            }
            let mut body = Zeroizing::new(vec![0u8; len]);
            reader.read_exact(&mut body)?;
            Ok(Some(Frame::Secret(body)))
        }
        _ => Err(invalid("unknown frame kind")),
    }
}

/// Write one JSON frame.
pub fn write_json(writer: &mut impl Write, value: &Value) -> io::Result<()> {
    let body = json::encode(value, json::Layout::Compact).map_err(|_| invalid("unencodable"))?;
    write_json_bytes(writer, &body)
}

fn write_json_bytes(writer: &mut impl Write, body: &[u8]) -> io::Result<()> {
    if body.len() > MAX_JSON {
        return Err(invalid("json frame too large"));
    }
    let mut frame = Vec::with_capacity(5 + body.len());
    frame.push(KIND_JSON);
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(body);
    writer.write_all(&frame)?;
    writer.flush()
}

/// Write one secret frame. The staging buffer is zeroized.
pub fn write_secret(writer: &mut impl Write, secret: &[u8]) -> io::Result<()> {
    if secret.len() > MAX_SECRET {
        return Err(invalid("secret frame too large"));
    }
    let mut frame = Zeroizing::new(Vec::with_capacity(5 + secret.len()));
    frame.push(KIND_SECRET);
    frame.extend_from_slice(&(secret.len() as u32).to_be_bytes());
    frame.extend_from_slice(secret);
    writer.write_all(&frame)?;
    writer.flush()
}

/// What kind of prompt `open` asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Elevation,
    Secret,
    /// Elevation without a password field (Windows: UAC collects the
    /// credential on the secure desktop after the caller's `Continue`).
    /// `submit` is still followed by one `S` frame, which is empty.
    Consent,
}

/// One option of the duration picker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Duration {
    pub id: String,
    pub label: String,
    pub enabled: bool,
    pub why_disabled: Option<String>,
    /// The helper line shown while this option is selected.
    pub detail: Option<String>,
}

/// The `open` message: everything the window shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Open {
    pub kind: Kind,
    pub title: String,
    pub command: Option<String>,
    pub reason: Option<String>,
    pub account: Option<String>,
    pub host: Option<String>,
    pub requester: Option<String>,
    pub field_label: Option<String>,
    pub hint: Option<String>,
    pub footer: Option<String>,
    pub multiline: bool,
    pub attempt: u32,
    pub max_attempts: u32,
    pub durations: Vec<Duration>,
    pub deadline_secs: Option<u64>,
}

/// A message from the caller (clud) to lokr.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Incoming {
    Open(Box<Open>),
    Verifying,
    Rejected {
        attempt: u32,
        attempts_left: u32,
        message: Option<String>,
    },
    Accepted,
    Downgraded {
        reason: String,
    },
    Failed {
        reason: String,
    },
}

/// A status event (spec 5.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Mapped,
    FirstFrameMs(u64),
    Focused(bool),
    FieldFocused,
    Banner(bool),
}

/// A message from lokr to the caller. The secret itself is a separate frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outgoing {
    Hello,
    Status(Status),
    /// Followed immediately by one secret frame.
    Submit {
        duration_id: Option<String>,
    },
    Cancelled,
    TimedOut,
    /// The window closed after a terminal state (`accepted`, `downgraded`
    /// acknowledged, `failed`, or exhausted attempts).
    Closed,
    /// No window could be opened; lokr exits 5.
    Unavailable {
        reason: String,
    },
}

/// Typed serde wire representation for `Status` events (`docs/protocol.md`).
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "event")]
enum StatusWire {
    #[serde(rename = "mapped")]
    Mapped,
    #[serde(rename = "first_frame_ms")]
    FirstFrameMs {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ms: Option<u64>,
    },
    #[serde(rename = "focused")]
    Focused {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        focused: Option<bool>,
    },
    #[serde(rename = "field_focused")]
    FieldFocused,
    #[serde(rename = "banner")]
    Banner {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        shown: Option<bool>,
    },
}

/// Typed serde wire representation for `Outgoing` frames (`docs/protocol.md`).
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type")]
enum OutgoingWire {
    #[serde(rename = "hello")]
    Hello {
        #[serde(default)]
        protocol: u32,
        #[serde(default)]
        version: String,
    },
    #[serde(rename = "status")]
    Status(StatusWire),
    #[serde(rename = "submit")]
    Submit {
        #[serde(default)]
        duration_id: Option<String>,
    },
    #[serde(rename = "cancelled")]
    Cancelled,
    #[serde(rename = "timeout")]
    TimedOut,
    #[serde(rename = "closed")]
    Closed,
    #[serde(rename = "unavailable")]
    Unavailable {
        #[serde(default)]
        reason: Option<String>,
    },
}

/// Typed serde wire representation for a duration picker entry.
#[derive(Debug, Serialize, Deserialize)]
struct DurationWire {
    id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    why_disabled: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
}

/// Typed serde wire representation for the `open` message payload.
#[derive(Debug, Serialize, Deserialize)]
struct OpenWire {
    kind: Kind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    account: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    requester: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    field_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    footer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    multiline: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    attempt: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_attempts: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    durations: Vec<DurationWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    deadline_secs: Option<u64>,
}

/// Typed serde wire representation for `Incoming` frames (`docs/protocol.md`).
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type")]
enum IncomingWire {
    #[serde(rename = "open")]
    Open(Box<OpenWire>),
    #[serde(rename = "verifying")]
    Verifying,
    #[serde(rename = "rejected")]
    Rejected {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attempt: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attempts_left: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
    },
    #[serde(rename = "accepted")]
    Accepted,
    #[serde(rename = "downgraded")]
    Downgraded {
        #[serde(default)]
        reason: Option<String>,
    },
    #[serde(rename = "failed")]
    Failed {
        #[serde(default)]
        reason: Option<String>,
    },
}

fn wire_to_value<T: Serialize>(wire: &T) -> Value {
    let bytes = serde_json::to_vec(wire).expect("protocol wire type is always JSON-serializable");
    json::parse(&bytes).expect("serialized protocol wire JSON always parses")
}

fn value_to_wire<T: for<'de> Deserialize<'de>>(value: &Value) -> Result<T, &'static str> {
    if !matches!(value, Value::Object(_) | Value::ObjectMembers(_)) {
        return Err("message is not an object");
    }
    let bytes = json::encode(value, json::Layout::Compact).map_err(|_| "invalid json value")?;
    serde_json::from_slice(&bytes).map_err(|_| "invalid protocol message")
}

fn clean_opt(value: Option<String>) -> Option<String> {
    value.map(|s| clean(&s))
}

fn small(n: Option<u64>, default: u32) -> u32 {
    n.map_or(default, |n| u32::try_from(n).unwrap_or(u32::MAX))
}

impl From<&Status> for StatusWire {
    fn from(status: &Status) -> Self {
        match status {
            Status::Mapped => Self::Mapped,
            Status::FirstFrameMs(ms) => Self::FirstFrameMs { ms: Some(*ms) },
            Status::Focused(focused) => Self::Focused {
                focused: Some(*focused),
            },
            Status::FieldFocused => Self::FieldFocused,
            Status::Banner(shown) => Self::Banner {
                shown: Some(*shown),
            },
        }
    }
}

impl From<StatusWire> for Status {
    fn from(wire: StatusWire) -> Self {
        match wire {
            StatusWire::Mapped => Self::Mapped,
            StatusWire::FirstFrameMs { ms } => Self::FirstFrameMs(ms.unwrap_or(0)),
            StatusWire::Focused { focused } => Self::Focused(focused.unwrap_or(false)),
            StatusWire::FieldFocused => Self::FieldFocused,
            StatusWire::Banner { shown } => Self::Banner(shown.unwrap_or(false)),
        }
    }
}

impl From<&Outgoing> for OutgoingWire {
    fn from(message: &Outgoing) -> Self {
        match message {
            Outgoing::Hello => Self::Hello {
                protocol: VERSION,
                version: env!("CARGO_PKG_VERSION").to_string(),
            },
            Outgoing::Status(status) => Self::Status(StatusWire::from(status)),
            Outgoing::Submit { duration_id } => Self::Submit {
                duration_id: duration_id.clone(),
            },
            Outgoing::Cancelled => Self::Cancelled,
            Outgoing::TimedOut => Self::TimedOut,
            Outgoing::Closed => Self::Closed,
            Outgoing::Unavailable { reason } => Self::Unavailable {
                reason: Some(reason.clone()),
            },
        }
    }
}

impl From<OutgoingWire> for Outgoing {
    fn from(wire: OutgoingWire) -> Self {
        match wire {
            OutgoingWire::Hello { .. } => Self::Hello,
            OutgoingWire::Status(status) => Self::Status(Status::from(status)),
            OutgoingWire::Submit { duration_id } => Self::Submit {
                duration_id: clean_opt(duration_id),
            },
            OutgoingWire::Cancelled => Self::Cancelled,
            OutgoingWire::TimedOut => Self::TimedOut,
            OutgoingWire::Closed => Self::Closed,
            OutgoingWire::Unavailable { reason } => Self::Unavailable {
                reason: clean_opt(reason).unwrap_or_default(),
            },
        }
    }
}

impl From<&Duration> for DurationWire {
    fn from(duration: &Duration) -> Self {
        Self {
            id: duration.id.clone(),
            label: Some(duration.label.clone()),
            enabled: Some(duration.enabled),
            why_disabled: duration.why_disabled.clone(),
            detail: duration.detail.clone(),
        }
    }
}

impl From<DurationWire> for Duration {
    fn from(wire: DurationWire) -> Self {
        let id = clean(&wire.id);
        let label = clean_opt(wire.label).unwrap_or_else(|| id.clone());
        Self {
            id,
            label,
            enabled: wire.enabled.unwrap_or(true),
            why_disabled: clean_opt(wire.why_disabled),
            detail: clean_opt(wire.detail),
        }
    }
}

impl From<&Open> for OpenWire {
    fn from(open: &Open) -> Self {
        Self {
            kind: open.kind,
            title: Some(open.title.clone()),
            command: open.command.clone(),
            reason: open.reason.clone(),
            account: open.account.clone(),
            host: open.host.clone(),
            requester: open.requester.clone(),
            field_label: open.field_label.clone(),
            hint: open.hint.clone(),
            footer: open.footer.clone(),
            multiline: Some(open.multiline),
            attempt: Some(open.attempt.into()),
            max_attempts: Some(open.max_attempts.into()),
            durations: open.durations.iter().map(DurationWire::from).collect(),
            deadline_secs: open.deadline_secs,
        }
    }
}

impl From<OpenWire> for Open {
    fn from(wire: OpenWire) -> Self {
        let title = clean_opt(wire.title).unwrap_or_else(|| match wire.kind {
            Kind::Elevation | Kind::Consent => "Authentication Required".into(),
            Kind::Secret => "A value is requested".into(),
        });
        let max_attempts = small(wire.max_attempts, 3).max(1);
        Self {
            kind: wire.kind,
            title,
            command: clean_opt(wire.command),
            reason: clean_opt(wire.reason),
            account: clean_opt(wire.account),
            host: clean_opt(wire.host),
            requester: clean_opt(wire.requester),
            field_label: clean_opt(wire.field_label),
            hint: clean_opt(wire.hint),
            footer: clean_opt(wire.footer),
            multiline: wire.multiline.unwrap_or(false),
            attempt: small(wire.attempt, 1).clamp(1, max_attempts),
            max_attempts,
            durations: wire.durations.into_iter().map(Duration::from).collect(),
            deadline_secs: wire.deadline_secs,
        }
    }
}

impl From<&Incoming> for IncomingWire {
    fn from(message: &Incoming) -> Self {
        match message {
            Incoming::Open(open) => Self::Open(Box::new(OpenWire::from(open.as_ref()))),
            Incoming::Verifying => Self::Verifying,
            Incoming::Rejected {
                attempt,
                attempts_left,
                message,
            } => Self::Rejected {
                attempt: Some((*attempt).into()),
                attempts_left: Some((*attempts_left).into()),
                message: message.clone(),
            },
            Incoming::Accepted => Self::Accepted,
            Incoming::Downgraded { reason } => Self::Downgraded {
                reason: Some(reason.clone()),
            },
            Incoming::Failed { reason } => Self::Failed {
                reason: Some(reason.clone()),
            },
        }
    }
}

impl From<IncomingWire> for Incoming {
    fn from(wire: IncomingWire) -> Self {
        match wire {
            IncomingWire::Open(open) => Self::Open(Box::new(Open::from(*open))),
            IncomingWire::Verifying => Self::Verifying,
            IncomingWire::Rejected {
                attempt,
                attempts_left,
                message,
            } => Self::Rejected {
                attempt: small(attempt, 1),
                attempts_left: small(attempts_left, 0),
                message: clean_opt(message),
            },
            IncomingWire::Accepted => Self::Accepted,
            IncomingWire::Downgraded { reason } => Self::Downgraded {
                reason: clean_opt(reason).unwrap_or_default(),
            },
            IncomingWire::Failed { reason } => Self::Failed {
                reason: clean_opt(reason).unwrap_or_default(),
            },
        }
    }
}

impl Outgoing {
    pub fn to_json(&self) -> Value {
        wire_to_value(&OutgoingWire::from(self))
    }
}

/// Agent-supplied and caller-supplied text is displayed, never interpreted:
/// control characters (other than none) become U+FFFD so nothing can fake a
/// line of clud's own wording.
pub fn clean(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_control() { '\u{FFFD}' } else { c })
        .collect()
}

impl Incoming {
    /// Decode a JSON message from the caller. Unknown fields are ignored so
    /// either side can add optional fields without a protocol bump.
    pub fn from_json(value: Value) -> Result<Self, &'static str> {
        let wire: IncomingWire = value_to_wire(&value)?;
        Ok(Self::from(wire))
    }

    /// Encode, for the caller side (tests and reference clients).
    pub fn to_json(&self) -> Value {
        wire_to_value(&IncomingWire::from(self))
    }
}

/// Decode a JSON frame sent by lokr (caller side; used by tests and by any
/// reference client).
pub fn outgoing_from_json(value: Value) -> Result<Outgoing, &'static str> {
    let wire: OutgoingWire = value_to_wire(&value)?;
    Ok(Outgoing::from(wire))
}

/// Erase a secret held in a `String` buffer and move its bytes into a
/// zeroizing vector for one secret frame.
pub fn take_secret(value: &mut String) -> Zeroizing<Vec<u8>> {
    let bytes = Zeroizing::new(value.as_bytes().to_vec());
    value.zeroize();
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_compact(value: &Value) -> String {
        let bytes = json::encode(value, json::Layout::Compact).expect("encode compact");
        String::from_utf8(bytes).expect("utf-8 json")
    }

    #[test]
    fn outgoing_wire_json_matches_documented_schema() {
        let hello = encode_compact(&Outgoing::Hello.to_json());
        assert_eq!(
            hello,
            format!(
                r#"{{"protocol":{},"type":"hello","version":"{}"}}"#,
                VERSION,
                env!("CARGO_PKG_VERSION")
            )
        );
        assert_eq!(
            encode_compact(&Outgoing::Status(Status::Mapped).to_json()),
            r#"{"event":"mapped","type":"status"}"#
        );
        assert_eq!(
            encode_compact(&Outgoing::Status(Status::FirstFrameMs(142)).to_json()),
            r#"{"event":"first_frame_ms","ms":142,"type":"status"}"#
        );
        assert_eq!(
            encode_compact(&Outgoing::Status(Status::Focused(true)).to_json()),
            r#"{"event":"focused","focused":true,"type":"status"}"#
        );
        assert_eq!(
            encode_compact(&Outgoing::Status(Status::FieldFocused).to_json()),
            r#"{"event":"field_focused","type":"status"}"#
        );
        assert_eq!(
            encode_compact(&Outgoing::Status(Status::Banner(false)).to_json()),
            r#"{"event":"banner","shown":false,"type":"status"}"#
        );
        assert_eq!(
            encode_compact(&Outgoing::Submit { duration_id: None }.to_json()),
            r#"{"duration_id":null,"type":"submit"}"#
        );
        assert_eq!(
            encode_compact(
                &Outgoing::Submit {
                    duration_id: Some("once".into())
                }
                .to_json()
            ),
            r#"{"duration_id":"once","type":"submit"}"#
        );
        assert_eq!(
            encode_compact(&Outgoing::Cancelled.to_json()),
            r#"{"type":"cancelled"}"#
        );
        assert_eq!(
            encode_compact(&Outgoing::TimedOut.to_json()),
            r#"{"type":"timeout"}"#
        );
        assert_eq!(
            encode_compact(&Outgoing::Closed.to_json()),
            r#"{"type":"closed"}"#
        );
        assert_eq!(
            encode_compact(
                &Outgoing::Unavailable {
                    reason: "headless".into()
                }
                .to_json()
            ),
            r#"{"reason":"headless","type":"unavailable"}"#
        );
    }

    #[test]
    fn incoming_wire_json_skips_absent_optionals_and_roundtrips() {
        let minimal_open = Incoming::Open(Box::new(Open {
            kind: Kind::Secret,
            title: "API token".into(),
            command: None,
            reason: None,
            account: None,
            host: None,
            requester: None,
            field_label: None,
            hint: None,
            footer: None,
            multiline: false,
            attempt: 1,
            max_attempts: 3,
            durations: Vec::new(),
            deadline_secs: None,
        }));
        let encoded = encode_compact(&minimal_open.to_json());
        assert_eq!(
            encoded,
            r#"{"attempt":1,"kind":"secret","max_attempts":3,"multiline":false,"title":"API token","type":"open"}"#
        );
        assert_eq!(
            Incoming::from_json(json::parse(encoded.as_bytes()).unwrap()).unwrap(),
            minimal_open
        );

        let rejected = Incoming::Rejected {
            attempt: 2,
            attempts_left: 1,
            message: None,
        };
        assert_eq!(
            encode_compact(&rejected.to_json()),
            r#"{"attempt":2,"attempts_left":1,"type":"rejected"}"#
        );
        assert_eq!(Incoming::from_json(rejected.to_json()).unwrap(), rejected);
    }

    #[test]
    fn incoming_defaults_cleaning_and_unknown_fields() {
        let raw = r#"{
            "type": "open",
            "kind": "elevation",
            "reason": "bad\nline",
            "durations": [{"id": "once"}],
            "unknown_future": {"nested": true}
        }"#;
        let value = json::parse(raw.as_bytes()).unwrap();
        let Incoming::Open(open) = Incoming::from_json(value).unwrap() else {
            panic!("expected open");
        };
        assert_eq!(open.title, "Authentication Required");
        assert_eq!(open.reason.as_deref(), Some("bad\u{FFFD}line"));
        assert_eq!(open.attempt, 1);
        assert_eq!(open.max_attempts, 3);
        assert!(!open.multiline);
        assert_eq!(open.durations.len(), 1);
        assert_eq!(open.durations[0].id, "once");
        assert_eq!(open.durations[0].label, "once");
        assert!(open.durations[0].enabled);

        assert!(Incoming::from_json(Value::Null).is_err());
        assert!(outgoing_from_json(Value::Bool(true)).is_err());
    }
}
