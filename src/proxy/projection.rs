//! Incremental JSON projection. Only scalars at these exact paths survive a chunk.
use super::{Audit, Metadata};
use serde_json::Value;
const LIMIT: usize = 16 * 1024 * 1024;
const TOKEN_LIMIT: usize = 1024;
const PATHS: &[&[&str]] = &[
    &["model"],
    &["stream"],
    &["reasoning_effort"],
    &["reasoning", "effort"],
    &["thinking", "type"],
    &["output_config", "effort"],
    &["generationConfig", "thinkingConfig", "thinkingLevel"],
    &["generationConfig", "thinkingConfig", "thinkingBudget"],
    &["generationConfig", "thinkingConfig", "includeThoughts"],
];
#[derive(Default, Clone, Copy, PartialEq)]
enum State {
    #[default]
    Start,
    FirstKey,
    Key,
    Colon,
    FirstItem,
    Value,
    After,
    End,
}
#[derive(Default, Clone, Copy)]
enum Lexeme {
    #[default]
    Structure,
    String,
    Scalar,
}
// An object on the way to a selected scalar. Everything else is only counted.
struct Frame {
    path: &'static [&'static str],
    seen: u16,
}
#[derive(Default)]
pub(super) struct Projection {
    stack: Vec<Frame>,
    ignore_depth: usize,
    // One bit per ignored container, innermost lowest. Set for objects.
    ignored_objects: u64,
    state: State,
    // Selected prefix that the current key completes, empty when it is ignored.
    path: &'static [&'static str],
    lexeme: Lexeme,
    keep: bool,
    token: Vec<u8>,
    escape: bool,
    unicode: u8,
    overflow: bool,
    bytes: usize,
    field_limit: bool,
    error: Option<&'static str>,
    result: Value,
}
type Parsed<T = ()> = Result<T, &'static str>;
fn known(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Object(fields) => fields.values().any(known),
        _ => true,
    }
}
impl Projection {
    pub fn push(&mut self, bytes: &[u8]) {
        self.bytes += bytes.len();
        if self.error.is_some() {
            return;
        }
        if self.bytes > LIMIT {
            self.error = Some("scan_limit");
            return;
        }
        let mut rest = bytes;
        while !rest.is_empty() {
            let step = match self.lexeme {
                Lexeme::Structure => self.structure(rest[0]),
                Lexeme::String => self.string(rest),
                Lexeme::Scalar => self.scalar(rest),
            };
            match step {
                Ok(used) => rest = &rest[used..],
                Err(reason) => {
                    self.error = Some(reason);
                    return;
                }
            }
        }
    }
    fn append(&mut self, bytes: &[u8]) {
        if !self.keep || self.overflow {
            return;
        }
        if self.token.len() + bytes.len() > TOKEN_LIMIT {
            self.overflow = true;
        } else {
            self.token.extend_from_slice(bytes);
        }
    }
    fn string(&mut self, rest: &[u8]) -> Parsed<usize> {
        let b = rest[0];
        if self.unicode > 0 {
            if !b.is_ascii_hexdigit() {
                return Err("invalid");
            }
            self.unicode -= 1;
            self.append(&rest[..1]);
            return Ok(1);
        }
        if self.escape {
            match b {
                b'u' => self.unicode = 4,
                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => (),
                _ => return Err("invalid"),
            }
            self.escape = false;
            self.append(&rest[..1]);
            return Ok(1);
        }
        let Some(end) = rest
            .iter()
            .position(|&b| b == b'"' || b == b'\\' || b < b' ')
        else {
            self.append(rest);
            return Ok(rest.len());
        };
        self.append(&rest[..=end]);
        match rest[end] {
            b'\\' => self.escape = true,
            b'"' => {
                self.lexeme = Lexeme::Structure;
                if matches!(self.state, State::Key | State::FirstKey) {
                    self.key()?;
                } else {
                    self.value()?;
                }
            }
            _ => return Err("invalid"),
        }
        Ok(end + 1)
    }
    fn scalar(&mut self, rest: &[u8]) -> Parsed<usize> {
        let end = rest
            .iter()
            .position(|b| matches!(b, b' ' | b'\r' | b'\n' | b'\t' | b',' | b']' | b'}'));
        let used = end.unwrap_or(rest.len());
        self.append(&rest[..used]);
        if end.is_some() {
            self.lexeme = Lexeme::Structure;
            self.value()?;
        }
        Ok(used)
    }
    fn structure(&mut self, b: u8) -> Parsed<usize> {
        use State::*;
        match (self.state, b) {
            (_, b' ' | b'\r' | b'\n' | b'\t') => (),
            (FirstKey | Key, b'"') => {
                self.keep = self.ignore_depth == 0;
                self.lexeme = Lexeme::String;
                self.append(&[b]);
            }
            (FirstItem | Value, b'"') => {
                self.keep = self.selected();
                self.lexeme = Lexeme::String;
                self.append(&[b]);
            }
            (FirstItem | Value, b'-' | b'0'..=b'9' | b'n' | b't' | b'f') => {
                self.keep = self.selected();
                self.lexeme = Lexeme::Scalar;
                return Ok(0);
            }
            (Colon, b':') => self.state = Value,
            (Start, b'{') | (FirstItem | Value, b'{' | b'[') => self.open(b == b'{')?,
            (FirstKey | After, b'}') | (FirstItem | After, b']') => self.close(b == b'}')?,
            (After, b',') => self.state = if self.in_object() { Key } else { Value },
            _ => return Err("invalid"),
        }
        Ok(1)
    }
    fn selected(&self) -> bool {
        self.ignore_depth == 0 && PATHS.contains(&self.path)
    }
    fn in_object(&self) -> bool {
        self.ignore_depth == 0 || self.ignored_objects & 1 == 1
    }
    fn open(&mut self, object: bool) -> Parsed {
        if self.stack.len() + self.ignore_depth >= 64 {
            return Err("depth_limit");
        }
        let path = self.path;
        let leads_to_field = self.stack.is_empty()
            || (!path.is_empty()
                && PATHS
                    .iter()
                    .any(|p| p.len() > path.len() && p.starts_with(path)));
        if object && self.ignore_depth == 0 && leads_to_field {
            self.stack.push(Frame { path, seen: 0 });
        } else {
            self.ignore_depth += 1;
            self.ignored_objects = (self.ignored_objects << 1) | u64::from(object);
        }
        self.state = if object {
            State::FirstKey
        } else {
            State::FirstItem
        };
        Ok(())
    }
    fn close(&mut self, object: bool) -> Parsed {
        if self.in_object() != object {
            return Err("invalid");
        }
        if self.ignore_depth > 0 {
            self.ignore_depth -= 1;
            self.ignored_objects >>= 1;
        } else {
            self.stack.pop();
        }
        self.state = if self.stack.is_empty() {
            State::End
        } else {
            State::After
        };
        Ok(())
    }
    fn slot(&mut self) -> &mut Value {
        let mut slot = &mut self.result;
        for key in self.path {
            slot = &mut slot[*key];
        }
        slot
    }
    fn key(&mut self) -> Parsed {
        self.state = State::Colon;
        if !self.keep {
            return Ok(());
        }
        self.path = &[];
        if !self.overflow {
            let key: String = serde_json::from_slice(&self.token).map_err(|_| "invalid")?;
            let frame = self.stack.last_mut().unwrap();
            let depth = frame.path.len();
            if let Some(i) = PATHS
                .iter()
                .position(|p| p.len() > depth && p.starts_with(frame.path) && p[depth] == key)
            {
                self.path = &PATHS[i][..=depth];
                if frame.seen & (1 << i) != 0 {
                    // Which duplicate the upstream honors is unknown.
                    *self.slot() = Value::Null;
                    return Err("duplicate");
                }
                frame.seen |= 1 << i;
            }
        }
        self.token.clear();
        self.overflow = false;
        Ok(())
    }
    fn value(&mut self) -> Parsed {
        self.state = State::After;
        if !self.keep {
            return Ok(());
        }
        if self.overflow {
            self.field_limit = true;
        } else {
            let value: Value = serde_json::from_slice(&self.token).map_err(|_| "invalid")?;
            let limit = if self.path == ["model"] { 512 } else { 128 };
            if value.as_str().is_some_and(|s| s.len() > limit) {
                self.field_limit = true;
            } else {
                *self.slot() = value;
            }
        }
        self.token.clear();
        self.overflow = false;
        Ok(())
    }
    pub fn apply(&mut self, r: &mut Audit) {
        let status = self.error.unwrap_or(match self.state {
            State::End if self.field_limit => "field_limit",
            State::End => "complete",
            _ if self.bytes == 0 => "empty",
            _ => "incomplete",
        });
        let fields = if status == "scan_limit" {
            Value::Null
        } else {
            self.result.take()
        };
        r.request_bytes = self.bytes;
        r.request_metadata = if status != "complete" && known(&fields) {
            "partial"
        } else {
            status
        }
        .into();
        r.request_capped = self.field_limit || matches!(status, "scan_limit" | "depth_limit");
        r.parse_capped = r.request_capped;
        serde_json::from_value::<Metadata>(fields)
            .unwrap_or_default()
            .apply(r);
    }
}
#[test]
fn bounded_projection() {
    for n in [262143, 262144, 262145, 1048577] {
        let mut data = br#"{"input":[{"model":"fake","text":""#.to_vec();
        let end = br#""}],"mo\u0064el":"gpt\"1","stream":true,"reasoning":{"effort":"high"}}"#;
        data.resize(n - end.len(), b'x');
        data.extend(end);
        let mut p = Projection::default();
        for chunk in data.chunks(1) {
            p.push(chunk)
        }
        let mut r = Audit::default();
        p.apply(&mut r);
        assert_eq!(r.requested_model.as_deref(), Some("gpt\"1"));
        assert!(r.stream && !r.parse_capped);
        assert_eq!(r.requested_effort.as_deref(), Some("high"));
        assert_eq!(r.request_bytes, n);
        assert!(!serde_json::to_string(&r).unwrap().contains("xxxx"));
    }
    for data in [
        r#"{"model":"x","model":"y"}"#.into(),
        format!("{{\"x\":{}", "[".repeat(65)),
        format!("{{\"model\":\"{}\"}}", "x".repeat(513)),
    ] {
        let mut p = Projection::default();
        p.push(data.as_bytes());
        let mut r = Audit::default();
        p.apply(&mut r);
        assert!(r.requested_model.is_none());
    }
}

#[test]
fn scan_budget_keeps_counting_without_publishing_partial_metadata() {
    let mut p = Projection::default();
    p.push(br#"{"model":"partial","input":""#);
    for _ in 0..LIMIT / 8192 {
        p.push(&[b'x'; 8192]);
    }
    let mut r = Audit::default();
    p.apply(&mut r);
    assert_eq!(r.request_metadata, "scan_limit");
    assert!(
        r.request_bytes > LIMIT
            && r.request_capped
            && !r.response_capped
            && r.requested_model.is_none()
    );
}

#[test]
fn damaged_bodies_keep_the_fields_already_parsed() {
    let deep = format!(r#"{{"model":"a","x":{}"#, "[".repeat(65));
    let long = format!(
        r#"{{"reasoning_effort":"{}","model":"a"}}"#,
        "x".repeat(2000)
    );
    let twice = r#"{"reasoning_effort":"low","model":"a","model":"b"}"#;
    let mixed = r#"{"stream":"yes","thinking":[{"type":"enabled"}],"model":"a","reasoning":{"effort":"high"}}"#;
    let (a, low, high) = (Some("a"), Some("low"), Some("high"));
    for (data, status, model, effort, capped) in [
        (r#"{"model":"a","input":"tru"#, "partial", a, None, false),
        (r#"{"model":"a","input":[}"#, "partial", a, None, false),
        (r#"{"model":"a"} x"#, "partial", a, None, false),
        (&deep, "partial", a, None, true),
        (&long, "partial", a, None, true),
        (twice, "partial", None, low, false),
        (mixed, "complete", a, high, false),
        (
            r#"{"model":7,"reasoning_effort":"low"}"#,
            "complete",
            None,
            low,
            false,
        ),
        (r#"{"input":"#, "incomplete", None, None, false),
        (
            r#"{"model":"a","model":"b"}"#,
            "duplicate",
            None,
            None,
            false,
        ),
    ] {
        for size in [1, 7, data.len()] {
            let mut p = Projection::default();
            for chunk in data.as_bytes().chunks(size) {
                p.push(chunk);
            }
            let mut r = Audit::default();
            p.apply(&mut r);
            assert_eq!(r.request_metadata, status, "{data}");
            assert_eq!(r.requested_model.as_deref(), model, "{data}");
            assert_eq!(r.requested_effort.as_deref(), effort, "{data}");
            assert_eq!(r.request_capped, capped, "{data}");
        }
    }
}

#[test]
fn ignored_subtrees_are_validated_without_buffering() {
    let mut p = Projection::default();
    p.push(br#"{"input":[{"model":"fake","\u0061":["#);
    p.push(b"\"");
    p.push(&[b'x'; 8192]);
    assert_eq!((p.stack.len(), p.ignore_depth), (1, 3));
    assert!(p.token.is_empty() && !p.overflow);
    p.push(br#"\"]}",{},[1,null]]}],"model":"real"}"#);
    let mut r = Audit::default();
    p.apply(&mut r);
    assert_eq!(r.request_metadata, "complete");
    assert_eq!(r.requested_model.as_deref(), Some("real"));
    for data in ["{\"x\":[\"\n\"]}", r#"{"x":["\q"]}"#, r#"{"x":[{]}}"#] {
        let mut p = Projection::default();
        p.push(data.as_bytes());
        assert_eq!(p.error, Some("invalid"), "{data}");
    }
}
