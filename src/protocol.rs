//! The dialog protocol spoken over a private descriptor (`lokr request --session`).
//!
//! See `docs/protocol.md` for the wire format. Every frame is a five-byte
//! header -- one kind byte and a big-endian `u32` payload length -- then the
//! payload. Kind `J` carries one JSON object; kind `S` carries the raw secret
//! bytes and only ever directly follows a `submit` message.
use kernal_api::json::{self, Value};
use std::collections::BTreeMap;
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
    if body.len() > MAX_JSON {
        return Err(invalid("json frame too large"));
    }
    let mut frame = Vec::with_capacity(5 + body.len());
    frame.push(KIND_JSON);
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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

fn text(value: impl Into<String>) -> Value {
    Value::String(value.into())
}

fn obj(pairs: Vec<(&str, Value)>) -> Value {
    Value::Object(
        pairs
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect::<BTreeMap<_, _>>(),
    )
}

impl Outgoing {
    pub fn to_json(&self) -> Value {
        match self {
            Self::Hello => obj(vec![
                ("type", text("hello")),
                ("protocol", Value::Unsigned(VERSION.into())),
                ("version", text(env!("CARGO_PKG_VERSION"))),
            ]),
            Self::Status(status) => {
                let mut pairs = vec![("type", text("status"))];
                match status {
                    Status::Mapped => pairs.push(("event", text("mapped"))),
                    Status::FirstFrameMs(ms) => {
                        pairs.push(("event", text("first_frame_ms")));
                        pairs.push(("ms", Value::Unsigned(*ms)));
                    }
                    Status::Focused(focused) => {
                        pairs.push(("event", text("focused")));
                        pairs.push(("focused", Value::Bool(*focused)));
                    }
                    Status::FieldFocused => pairs.push(("event", text("field_focused"))),
                    Status::Banner(shown) => {
                        pairs.push(("event", text("banner")));
                        pairs.push(("shown", Value::Bool(*shown)));
                    }
                }
                obj(pairs)
            }
            Self::Submit { duration_id } => obj(vec![
                ("type", text("submit")),
                (
                    "duration_id",
                    duration_id
                        .clone()
                        .map(Value::String)
                        .unwrap_or(Value::Null),
                ),
            ]),
            Self::Cancelled => obj(vec![("type", text("cancelled"))]),
            Self::TimedOut => obj(vec![("type", text("timeout"))]),
            Self::Closed => obj(vec![("type", text("closed"))]),
            Self::Unavailable { reason } => obj(vec![
                ("type", text("unavailable")),
                ("reason", text(reason.clone())),
            ]),
        }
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

fn members(value: Value) -> Option<BTreeMap<String, Value>> {
    match value {
        Value::Object(map) => Some(map),
        Value::ObjectMembers(list) => Some(list.into_iter().collect()),
        _ => None,
    }
}

fn string(map: &BTreeMap<String, Value>, key: &str) -> Result<Option<String>, &'static str> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(clean(s))),
        Some(_) => Err("expected a string"),
    }
}

fn number(map: &BTreeMap<String, Value>, key: &str) -> Result<Option<u64>, &'static str> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Unsigned(n)) => Ok(Some(*n)),
        Some(Value::Signed(n)) if *n >= 0 => Ok(Some(*n as u64)),
        Some(_) => Err("expected a non-negative integer"),
    }
}

fn boolean(map: &BTreeMap<String, Value>, key: &str) -> Result<Option<bool>, &'static str> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err("expected a boolean"),
    }
}

fn small(n: Option<u64>, default: u32) -> u32 {
    n.map_or(default, |n| u32::try_from(n).unwrap_or(u32::MAX))
}

impl Incoming {
    /// Decode a JSON message from the caller. Unknown fields are ignored so
    /// either side can add optional fields without a protocol bump.
    pub fn from_json(value: Value) -> Result<Self, &'static str> {
        let map = members(value).ok_or("message is not an object")?;
        let kind = string(&map, "type")?.ok_or("missing type")?;
        Ok(match kind.as_str() {
            "open" => Self::Open(Box::new(parse_open(&map)?)),
            "verifying" => Self::Verifying,
            "rejected" => Self::Rejected {
                attempt: small(number(&map, "attempt")?, 1),
                attempts_left: small(number(&map, "attempts_left")?, 0),
                message: string(&map, "message")?,
            },
            "accepted" => Self::Accepted,
            "downgraded" => Self::Downgraded {
                reason: string(&map, "reason")?.unwrap_or_default(),
            },
            "failed" => Self::Failed {
                reason: string(&map, "reason")?.unwrap_or_default(),
            },
            _ => return Err("unknown message type"),
        })
    }

    /// Encode, for the caller side (tests and reference clients).
    pub fn to_json(&self) -> Value {
        match self {
            Self::Open(open) => open_json(open),
            Self::Verifying => obj(vec![("type", text("verifying"))]),
            Self::Rejected {
                attempt,
                attempts_left,
                message,
            } => {
                let mut pairs = vec![
                    ("type", text("rejected")),
                    ("attempt", Value::Unsigned((*attempt).into())),
                    ("attempts_left", Value::Unsigned((*attempts_left).into())),
                ];
                if let Some(message) = message {
                    pairs.push(("message", text(message.clone())));
                }
                obj(pairs)
            }
            Self::Accepted => obj(vec![("type", text("accepted"))]),
            Self::Downgraded { reason } => obj(vec![
                ("type", text("downgraded")),
                ("reason", text(reason.clone())),
            ]),
            Self::Failed { reason } => obj(vec![
                ("type", text("failed")),
                ("reason", text(reason.clone())),
            ]),
        }
    }
}

fn parse_open(map: &BTreeMap<String, Value>) -> Result<Open, &'static str> {
    let kind = match string(map, "kind")?.as_deref() {
        Some("elevation") => Kind::Elevation,
        Some("secret") => Kind::Secret,
        Some("consent") => Kind::Consent,
        _ => return Err("kind must be elevation, consent or secret"),
    };
    let title = string(map, "title")?.unwrap_or_else(|| match kind {
        Kind::Elevation | Kind::Consent => "clud needs administrator access".into(),
        Kind::Secret => "A value is requested".into(),
    });
    let mut durations = Vec::new();
    if let Some(list) = map.get("durations") {
        let Value::Array(list) = list else {
            return Err("durations must be an array");
        };
        for item in list {
            let d = members(item.clone()).ok_or("duration is not an object")?;
            let id = string(&d, "id")?.ok_or("duration without id")?;
            durations.push(Duration {
                label: string(&d, "label")?.unwrap_or_else(|| id.clone()),
                id,
                enabled: boolean(&d, "enabled")?.unwrap_or(true),
                why_disabled: string(&d, "why_disabled")?,
                detail: string(&d, "detail")?,
            });
        }
    }
    let max_attempts = small(number(map, "max_attempts")?, 3).max(1);
    Ok(Open {
        kind,
        title,
        command: string(map, "command")?,
        reason: string(map, "reason")?,
        account: string(map, "account")?,
        host: string(map, "host")?,
        requester: string(map, "requester")?,
        field_label: string(map, "field_label")?,
        hint: string(map, "hint")?,
        footer: string(map, "footer")?,
        multiline: boolean(map, "multiline")?.unwrap_or(false),
        attempt: small(number(map, "attempt")?, 1).clamp(1, max_attempts),
        max_attempts,
        durations,
        deadline_secs: number(map, "deadline_secs")?,
    })
}

fn open_json(open: &Open) -> Value {
    let mut pairs = vec![
        ("type", text("open")),
        (
            "kind",
            text(match open.kind {
                Kind::Elevation => "elevation",
                Kind::Secret => "secret",
                Kind::Consent => "consent",
            }),
        ),
        ("title", text(open.title.clone())),
        ("multiline", Value::Bool(open.multiline)),
        ("attempt", Value::Unsigned(open.attempt.into())),
        ("max_attempts", Value::Unsigned(open.max_attempts.into())),
    ];
    for (key, value) in [
        ("command", &open.command),
        ("reason", &open.reason),
        ("account", &open.account),
        ("host", &open.host),
        ("requester", &open.requester),
        ("field_label", &open.field_label),
        ("hint", &open.hint),
        ("footer", &open.footer),
    ] {
        if let Some(value) = value {
            pairs.push((key, text(value.clone())));
        }
    }
    if let Some(deadline) = open.deadline_secs {
        pairs.push(("deadline_secs", Value::Unsigned(deadline)));
    }
    if !open.durations.is_empty() {
        pairs.push((
            "durations",
            Value::Array(
                open.durations
                    .iter()
                    .map(|d| {
                        let mut p = vec![
                            ("id", text(d.id.clone())),
                            ("label", text(d.label.clone())),
                            ("enabled", Value::Bool(d.enabled)),
                        ];
                        if let Some(why) = &d.why_disabled {
                            p.push(("why_disabled", text(why.clone())));
                        }
                        if let Some(detail) = &d.detail {
                            p.push(("detail", text(detail.clone())));
                        }
                        obj(p)
                    })
                    .collect(),
            ),
        ));
    }
    obj(pairs)
}

/// Decode a JSON frame sent by lokr (caller side; used by tests and by any
/// reference client).
pub fn outgoing_from_json(value: Value) -> Result<Outgoing, &'static str> {
    let map = members(value).ok_or("message is not an object")?;
    let kind = string(&map, "type")?.ok_or("missing type")?;
    Ok(match kind.as_str() {
        "hello" => Outgoing::Hello,
        "status" => Outgoing::Status(match string(&map, "event")?.as_deref() {
            Some("mapped") => Status::Mapped,
            Some("first_frame_ms") => Status::FirstFrameMs(number(&map, "ms")?.unwrap_or(0)),
            Some("focused") => Status::Focused(boolean(&map, "focused")?.unwrap_or(false)),
            Some("field_focused") => Status::FieldFocused,
            Some("banner") => Status::Banner(boolean(&map, "shown")?.unwrap_or(false)),
            _ => return Err("unknown status event"),
        }),
        "submit" => Outgoing::Submit {
            duration_id: string(&map, "duration_id")?,
        },
        "cancelled" => Outgoing::Cancelled,
        "timeout" => Outgoing::TimedOut,
        "closed" => Outgoing::Closed,
        "unavailable" => Outgoing::Unavailable {
            reason: string(&map, "reason")?.unwrap_or_default(),
        },
        _ => return Err("unknown message type"),
    })
}

/// Erase a secret held in a `String` buffer and move its bytes into a
/// zeroizing vector for one secret frame.
pub fn take_secret(value: &mut String) -> Zeroizing<Vec<u8>> {
    let bytes = Zeroizing::new(value.as_bytes().to_vec());
    value.zeroize();
    bytes
}
