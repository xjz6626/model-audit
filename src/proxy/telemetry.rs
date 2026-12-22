use crate::types::{Audit, Protocol, fixed};
use serde::Deserialize;
use serde_json::Value;
use std::time::Duration;

pub fn protocol(path: &str) -> Protocol {
    let path = path.to_ascii_lowercase();
    if path.contains("/messages") && !path.contains("count_tokens") {
        Protocol::Anthropic
    } else if path.contains("/responses") {
        Protocol::Responses
    } else if path.contains("/chat/completions") {
        Protocol::Chat
    } else if path.starts_with("/v1beta/") {
        Protocol::Gemini
    } else {
        Protocol::Other
    }
}

// Deserialize only request metadata. Prompts, attachments and tool definitions are skipped.
#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Metadata {
    model: Value,
    stream: Value,
    thinking: Value,
    output_config: Value,
    reasoning: Value,
    reasoning_effort: Value,
    #[serde(rename = "generationConfig")]
    generation: Value,
}

impl Metadata {
    pub fn apply(self, r: &mut Audit) {
        r.requested_model = string(&self.model);
        r.stream = self.stream == true;
        r.requested_thinking = match self.thinking["type"].as_str() {
            Some("enabled" | "adaptive") => Some(true),
            Some("disabled") => Some(false),
            _ => None,
        };
        if let Some(e) = self.output_config["effort"].as_str() {
            r.requested_effort = Some(e.chars().take(32).collect());
            r.requested_thinking.get_or_insert(e != "none");
        }
        if let Some(e) = self
            .reasoning_effort
            .as_str()
            .or_else(|| self.reasoning["effort"].as_str())
        {
            r.requested_effort = Some(e.chars().take(32).collect());
            r.requested_thinking = Some(e != "none");
        }
        if r.protocol == Protocol::Gemini {
            if let Some((_, tail)) = r.path.split_once("/models/") {
                r.requested_model = Some(tail.split(':').next().unwrap().to_owned());
            }
            r.stream |= r.path.contains(":streamGenerateContent");
            let cfg = &self.generation["thinkingConfig"];
            if let Some(level) = cfg["thinkingLevel"].as_str() {
                r.requested_effort = Some(level.chars().take(32).collect());
                r.requested_thinking = Some(!level.eq_ignore_ascii_case("none"));
            } else if let Some(budget) = cfg["thinkingBudget"].as_i64() {
                r.requested_thinking = Some(budget != 0);
            } else if cfg["includeThoughts"] == true {
                r.requested_thinking = Some(true);
            }
        }
    }
}

fn string(v: &Value) -> Option<String> {
    v.as_str()
        .filter(|s| s.len() <= 512)
        .map(|s| crate::config::redact(s, ""))
}
fn nonempty(v: &Value) -> Option<&str> {
    v.as_str().filter(|s| !s.is_empty())
}
fn update(target: &mut Option<String>, v: &Value) {
    if let Some(s) = string(v) {
        *target = Some(s);
    }
}
fn chars(text: &str) -> usize {
    text.encode_utf16().count()
}

fn usage(r: &mut Audit, u: &Value) {
    r.input_tokens = u["input_tokens"]
        .as_u64()
        .or_else(|| u["prompt_tokens"].as_u64())
        .or(r.input_tokens);
    r.output_tokens = u["output_tokens"]
        .as_u64()
        .or_else(|| u["completion_tokens"].as_u64())
        .or(r.output_tokens);
    r.cached_input_tokens = u["cache_read_input_tokens"]
        .as_u64()
        .or_else(|| u["input_tokens_details"]["cached_tokens"].as_u64())
        .or_else(|| u["prompt_tokens_details"]["cached_tokens"].as_u64())
        .or(r.cached_input_tokens);
    r.cache_creation_tokens = u["cache_creation_input_tokens"]
        .as_u64()
        .or(r.cache_creation_tokens);
    let reasoning = u["output_tokens_details"]["reasoning_tokens"]
        .as_u64()
        .or_else(|| u["output_tokens_details"]["thinking_tokens"].as_u64())
        .or_else(|| u["completion_tokens_details"]["reasoning_tokens"].as_u64());
    if let Some(n) = reasoning
        && (n > 0 || r.reasoning_tokens.is_none())
    {
        r.reasoning_tokens = Some(n);
    }
}

fn visible(r: &mut Audit, text: &str, ms: Option<f64>) {
    if text.is_empty() {
        return;
    }
    r.visible_text_bytes += text.len();
    r.visible_text_chars += text.chars().count();
    if let Some(ms) = ms {
        r.ttft_visible_ms.get_or_insert(ms.round() as u64);
    }
}
fn signature(r: &mut Audit, kind: &str, v: &Value) {
    let Some(text) = nonempty(v) else { return };
    r.signature_kind = Some(kind.into());
    r.signature_length += text.len();
    r.signature_fragment_count += 1;
    let raw = text.trim_end_matches('=');
    let valid = text.len() - raw.len() <= 2
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'+' | b'-' | b'_'));
    r.signature_format_valid = Some(r.signature_format_valid.unwrap_or(true) && valid);
    // v2 presence flag. Only signatureKind determines which format was observed.
    r.has_thinking_signature = true;
}

fn error(r: &mut Audit, d: &Value) {
    let err = &d["error"];
    if err.is_null() && r.status < 300 && d["type"] != "error" && d["type"] != "response.failed" {
        return;
    }
    let shape = if err.is_object() {
        "error.object"
    } else if err.is_string() {
        "error.string"
    } else if d.is_object() {
        "object"
    } else {
        "other"
    };
    let obj = if err.is_object() { err } else { d };
    let fields = [
        "type", "message", "code", "status", "param", "details", "detail",
    ]
    .into_iter()
    .filter(|k| obj.get(*k).is_some())
    .collect::<Vec<_>>();
    r.error_schema = Some(format!("{shape}:{}", fields.join(",")));
    r.error_message = Some("upstream_error".into());
}

fn block(r: &mut Audit, b: &Value) {
    if matches!(b["type"].as_str(), Some("thinking" | "redacted_thinking")) {
        r.thinking_blocks += 1;
        r.thinking_chars += b["thinking"].as_str().map_or(0, chars);
        signature(r, "claude", &b["signature"]);
    } else if b["type"] == "text" {
        visible(r, b["text"].as_str().unwrap_or_default(), None);
    } else if b["type"] == "tool_use"
        && !b["input"].is_null()
        && b["input"] != serde_json::json!({})
    {
        r.tool_argument_bytes += b["input"].to_string().len();
    }
}

#[derive(Default)]
pub struct Timing {
    first: Option<f64>,
    last: f64,
    count: usize,
    total_chars: usize,
}

impl Timing {
    fn delta(&mut self, ms: f64, text: &str) {
        if text.is_empty() {
            return;
        }
        self.first.get_or_insert(ms);
        self.last = ms;
        self.count += 1;
        self.total_chars += chars(text);
    }

    pub fn finish(&self, r: &mut Audit, duration: Duration) {
        let total = duration.as_secs_f64() * 1000.0;
        let stream = self.first.map(|first| (total - first).max(0.0));
        r.total_ms = total.round() as u64;
        r.ttft_ms = self.first.map(|t| t.round() as u64);
        r.ttft_any_ms = r.ttft_ms.or(r.ttft_any_ms);
        r.stream_duration_ms = stream.map(|t| t.round() as u64);
        r.sse_chunk_count = self.count;
        if self.count > 0 {
            r.avg_chunk_chars = Some(fixed(self.total_chars as f64 / self.count as f64, 1));
        }
        if self.count > 1 {
            r.avg_chunk_interval_ms = Some(fixed(
                (self.last - self.first.unwrap()) / (self.count - 1) as f64,
                1,
            ));
        }
        let out = r.output_tokens.unwrap_or_default();
        if out == 0 {
            return;
        }
        // Responses counts hidden reasoning in output, but generates it before the first delta.
        let hidden = if r.protocol == Protocol::Responses && r.thinking_chars == 0 {
            r.reasoning_tokens.unwrap_or_default()
        } else {
            0
        };
        let visible = out.saturating_sub(hidden);
        let long_stream = stream.filter(|&ms| ms >= 300.0);
        if let Some(ms) = long_stream
            && visible >= 20
        {
            r.tps = Some(fixed(visible as f64 / (ms / 1000.0), 2));
        } else if hidden == 0 && total >= 300.0 {
            r.tps = Some(fixed(
                out as f64 / (long_stream.unwrap_or(total) / 1000.0),
                2,
            ));
        }
    }
}

fn gemini(r: &mut Audit, d: &Value, mut timing: Option<(&mut Timing, f64)>) {
    update(&mut r.returned_model, &d["modelVersion"]);
    update(&mut r.response_id, &d["responseId"]);
    error(r, d);
    let u = &d["usageMetadata"];
    r.input_tokens = u["promptTokenCount"].as_u64().or(r.input_tokens);
    r.cached_input_tokens = u["cachedContentTokenCount"]
        .as_u64()
        .or(r.cached_input_tokens);
    r.output_tokens = u["candidatesTokenCount"].as_u64().or(r.output_tokens);
    r.reasoning_tokens = u["thoughtsTokenCount"].as_u64().or(r.reasoning_tokens);
    let c = &d["candidates"][0];
    update(&mut r.stop_reason, &c["finishReason"]);
    for part in c["content"]["parts"].as_array().into_iter().flatten() {
        signature(r, "gemini", &part["thoughtSignature"]);
        if let Some(args) = part["functionCall"].get("args") {
            r.tool_argument_bytes += args.to_string().len();
        }
        let text = part["text"].as_str().unwrap_or_default();
        if part["thought"] == true {
            r.thinking_blocks += 1;
            r.thinking_chars += chars(text);
        } else {
            visible(r, text, timing.as_ref().map(|(_, ms)| *ms));
        }
        if let Some((t, ms)) = &mut timing
            && !text.is_empty()
        {
            t.delta(*ms, text);
        }
    }
}

pub fn json_body(r: &mut Audit, d: &Value) {
    update(&mut r.returned_model, &d["model"]);
    update(&mut r.response_id, &d["id"]);
    error(r, d);
    usage(r, &d["usage"]);
    match r.protocol {
        Protocol::Anthropic => {
            update(&mut r.stop_reason, &d["stop_reason"]);
            for b in d["content"].as_array().into_iter().flatten() {
                block(r, b);
            }
        }
        Protocol::Responses => {
            update(&mut r.stop_reason, &d["status"]);
            for b in d["output"].as_array().into_iter().flatten() {
                if b["type"] == "reasoning" {
                    r.thinking_blocks += 1;
                    signature(r, "openai_encrypted", &b["encrypted_content"]);
                } else if b["type"] == "function_call" {
                    r.tool_argument_bytes += b["arguments"].as_str().map_or(0, str::len);
                } else {
                    for c in b["content"].as_array().into_iter().flatten() {
                        visible(r, c["text"].as_str().unwrap_or_default(), None);
                    }
                }
            }
        }
        Protocol::Chat => {
            let first = &d["choices"][0];
            update(&mut r.stop_reason, &first["finish_reason"]);
            visible(
                r,
                first["message"]["content"].as_str().unwrap_or_default(),
                None,
            );
            tools(r, &first["message"]);
            if let Some(text) = nonempty(&first["message"]["reasoning_content"]) {
                r.thinking_blocks += 1;
                r.thinking_chars += chars(text);
            }
        }
        Protocol::Gemini => match d.as_array() {
            Some(parts) => {
                for part in parts {
                    gemini(r, part, None);
                }
            }
            None => gemini(r, d, None),
        },
        Protocol::Other => {}
    }
}

fn tools(r: &mut Audit, obj: &Value) {
    for call in obj["tool_calls"].as_array().into_iter().flatten() {
        r.tool_argument_bytes += call["function"]["arguments"].as_str().map_or(0, str::len);
    }
}

fn event(r: &mut Audit, t: &mut Timing, d: &Value, ms: f64) {
    update(&mut r.returned_model, &d["model"]);
    if r.response_id.as_deref().is_none_or(str::is_empty) {
        update(&mut r.response_id, &d["id"]);
    }
    error(r, d);
    let kind = d["type"].as_str().unwrap_or_default();
    let delta = &d["delta"];
    match r.protocol {
        Protocol::Anthropic => match kind {
            "message_start" => {
                let msg = &d["message"];
                update(&mut r.returned_model, &msg["model"]);
                update(&mut r.response_id, &msg["id"]);
                usage(r, &msg["usage"]);
            }
            "content_block_start" => {
                let b = &d["content_block"];
                block(r, b);
                if let Some(s) = nonempty(&b["text"]) {
                    r.ttft_visible_ms.get_or_insert(ms.round() as u64);
                    t.delta(ms, s);
                }
            }
            "content_block_delta" => match delta["type"].as_str() {
                Some("thinking_delta") => {
                    if let Some(s) = delta["thinking"].as_str() {
                        r.thinking_chars += chars(s);
                        t.delta(ms, s);
                    }
                }
                Some("signature_delta") => signature(r, "claude", &delta["signature"]),
                Some("text_delta") => {
                    if let Some(s) = delta["text"].as_str() {
                        visible(r, s, Some(ms));
                        t.delta(ms, s);
                    }
                }
                Some("input_json_delta") => {
                    if let Some(s) = delta["partial_json"].as_str() {
                        r.tool_argument_bytes += s.len();
                        t.delta(ms, s);
                    }
                }
                _ => {}
            },
            "message_delta" => {
                update(&mut r.stop_reason, &delta["stop_reason"]);
                usage(r, &d["usage"]);
            }
            _ => {}
        },
        Protocol::Responses => {
            let resp = &d["response"];
            update(&mut r.returned_model, &resp["model"]);
            update(&mut r.response_id, &resp["id"]);
            update(&mut r.stop_reason, &resp["status"]);
            usage(r, &resp["usage"]);
            let text = delta.as_str().unwrap_or_default();
            match kind {
                "response.output_item.added" | "response.output_item.done"
                    if d["item"]["type"] == "reasoning" =>
                {
                    if kind == "response.output_item.added" {
                        r.thinking_blocks += 1;
                    }
                    if kind == "response.output_item.done"
                        && nonempty(&d["item"]["encrypted_content"]).is_some()
                    {
                        signature(r, "openai_encrypted", &d["item"]["encrypted_content"]);
                        r.thinking_blocks = r.thinking_blocks.max(1);
                    }
                }
                k if k.starts_with("response.reasoning") => {
                    r.thinking_blocks = r.thinking_blocks.max(1);
                    r.thinking_chars += chars(text);
                    t.delta(ms, text);
                }
                "response.output_text.delta" => {
                    visible(r, text, Some(ms));
                    t.delta(ms, text);
                }
                "response.function_call_arguments.delta"
                | "response.custom_tool_call_input.delta" => {
                    r.tool_argument_bytes += text.len();
                    t.delta(ms, text);
                }
                "response.failed" => {
                    if !resp["error"].is_null() {
                        error(r, resp);
                    }
                }
                "response.completed" if r.signature_kind.is_none() => {
                    for item in resp["output"].as_array().into_iter().flatten() {
                        signature(r, "openai_encrypted", &item["encrypted_content"]);
                    }
                }
                _ => {}
            }
        }
        Protocol::Chat => {
            usage(r, &d["usage"]);
            let first = &d["choices"][0];
            let delta = &first["delta"];
            if let Some(s) = nonempty(&delta["reasoning_content"]) {
                r.thinking_blocks = r.thinking_blocks.max(1);
                r.thinking_chars += chars(s);
                t.delta(ms, s);
            }
            let prior = r.tool_argument_bytes;
            tools(r, delta);
            if r.tool_argument_bytes > prior {
                t.first.get_or_insert(ms);
            }
            if let Some(s) = nonempty(&delta["content"]) {
                visible(r, s, Some(ms));
                t.delta(ms, s);
            }
            update(&mut r.stop_reason, &first["finish_reason"]);
        }
        Protocol::Gemini => gemini(r, d, Some((t, ms))),
        Protocol::Other => {}
    }
}

#[derive(Default)]
pub struct Sse {
    line: Vec<u8>,
    data: Vec<u8>,
    event_len: usize,
    pub timing: Timing,
    last: Option<f64>,
    intervals: Vec<f64>,
    sizes: Vec<f64>,
    events: usize,
    burst: usize,
    empty: usize,
    deltas: usize,
    pub terminal: bool,
}

fn percentile(v: &[f64], pct: usize) -> Option<f64> {
    (!v.is_empty()).then(|| v[(v.len() * pct).div_ceil(100) - 1])
}

impl Sse {
    fn dispatch(&mut self, r: &mut Audit, ms: f64) {
        if self.data == b"[DONE]\n" {
            self.terminal = true;
            return;
        }
        let Ok(d) = serde_json::from_slice::<Value>(&self.data) else {
            return;
        };
        // Fixed circular samples bound memory even on indefinitely long streams.
        let i = self.events % 1024;
        if let Some(last) = self.last {
            let dt = ms - last;
            self.burst += usize::from(dt < 5.);
            if self.intervals.len() < 1024 {
                self.intervals.push(dt);
            } else {
                self.intervals[i] = dt;
            }
        }
        self.last = Some(ms);
        let size = self.event_len as f64;
        if self.sizes.len() < 1024 {
            self.sizes.push(size);
        } else {
            self.sizes[i] = size;
        }
        self.events += 1;
        let before = (self.timing.count, r.tool_argument_bytes, r.signature_length);
        event(r, &mut self.timing, &d, ms);
        if d.get("delta").is_some()
            || d["choices"][0].get("delta").is_some()
            || d.get("candidates").is_some()
        {
            self.deltas += 1;
            self.empty += usize::from(
                before == (self.timing.count, r.tool_argument_bytes, r.signature_length),
            );
        }
        self.terminal |= matches!(
            d["type"].as_str(),
            Some("message_stop" | "response.completed")
        ) || matches!(r.protocol, Protocol::Gemini | Protocol::Chat)
            && r.stop_reason.is_some();
    }
    pub fn feed(&mut self, r: &mut Audit, chunk: &[u8], ms: f64) {
        if r.parse_capped {
            return;
        }
        for part in chunk.split_inclusive(|b| *b == b'\n') {
            self.event_len += part.len();
            if self.line.len() + part.len() > 65536 || self.event_len > 131072 {
                r.parse_capped = true;
                return;
            }
            self.line.extend_from_slice(part);
            if !self.line.ends_with(b"\n") {
                continue;
            }
            self.line.pop();
            if self.line.ends_with(b"\r") {
                self.line.pop();
            }
            if self.line.is_empty() {
                if !self.data.is_empty() {
                    self.dispatch(r, ms);
                }
                self.event_len = 0;
                self.data.clear();
            } else if let Some(data) = self.line.strip_prefix(b"data:") {
                self.data
                    .extend_from_slice(data.strip_prefix(b" ").unwrap_or(data));
                self.data.push(b'\n');
            }
            self.line.clear();
        }
    }
    pub fn finish(&mut self, r: &mut Audit, duration: Duration) {
        self.feed(r, b"\n\n", duration.as_secs_f64() * 1000.);
        self.timing.finish(r, duration);
        self.intervals.sort_unstable_by(f64::total_cmp);
        self.sizes.sort_unstable_by(f64::total_cmp);
        r.inter_event_ms_p50 = percentile(&self.intervals, 50);
        r.inter_event_ms_p95 = percentile(&self.intervals, 95);
        r.chunk_bytes_p50 = percentile(&self.sizes, 50);
        r.chunk_bytes_p95 = percentile(&self.sizes, 95);
        if self.events > 1 {
            r.burst_ratio = Some(self.burst as f64 / (self.events - 1) as f64);
        }
        if self.deltas > 0 {
            r.empty_delta_ratio = Some(self.empty as f64 / self.deltas as f64);
        }
    }
}
