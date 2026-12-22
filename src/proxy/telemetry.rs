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
            r.requested_effort = Some(e.to_owned());
            r.requested_thinking.get_or_insert(e != "none");
        }
        if let Some(e) = self
            .reasoning_effort
            .as_str()
            .or_else(|| self.reasoning["effort"].as_str())
        {
            r.requested_effort = Some(e.to_owned());
            r.requested_thinking = Some(e != "none");
        }
        if r.protocol == Protocol::Gemini {
            if let Some((_, tail)) = r.path.split_once("/models/") {
                r.requested_model = Some(tail.split(':').next().unwrap().to_owned());
            }
            r.stream |= r.path.contains(":streamGenerateContent");
            let cfg = &self.generation["thinkingConfig"];
            if let Some(level) = cfg["thinkingLevel"].as_str() {
                r.requested_effort = Some(level.to_owned());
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
    v.as_str().map(str::to_owned)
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

fn block(r: &mut Audit, b: &Value) {
    if matches!(b["type"].as_str(), Some("thinking" | "redacted_thinking")) {
        r.thinking_blocks += 1;
        r.thinking_chars += b["thinking"].as_str().map_or(0, chars);
        r.has_thinking_signature |= nonempty(&b["signature"]).is_some();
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
    update(&mut r.error_message, &d["error"]["message"]);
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
        r.has_thinking_signature |= nonempty(&part["thoughtSignature"]).is_some();
        let text = part["text"].as_str().unwrap_or_default();
        if part["thought"] == true {
            r.thinking_blocks += 1;
            r.thinking_chars += chars(text);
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
    update(&mut r.error_message, &d["error"]["message"]);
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
                    r.has_thinking_signature |= nonempty(&b["encrypted_content"]).is_some();
                }
            }
        }
        Protocol::Chat => {
            let first = &d["choices"][0];
            update(&mut r.stop_reason, &first["finish_reason"]);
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

fn event(r: &mut Audit, t: &mut Timing, d: &Value, ms: f64) {
    update(&mut r.returned_model, &d["model"]);
    if r.response_id.as_deref().is_none_or(str::is_empty) {
        update(&mut r.response_id, &d["id"]);
    }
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
            "content_block_start" => block(r, &d["content_block"]),
            "content_block_delta" => match delta["type"].as_str() {
                Some("thinking_delta") => {
                    if let Some(s) = delta["thinking"].as_str() {
                        r.thinking_chars += chars(s);
                        t.delta(ms, s);
                    }
                }
                Some("signature_delta") => {
                    r.has_thinking_signature |= nonempty(&delta["signature"]).is_some()
                }
                Some("text_delta") => {
                    if let Some(s) = delta["text"].as_str() {
                        t.delta(ms, s);
                    }
                }
                Some("input_json_delta") => {
                    if let Some(s) = delta["partial_json"].as_str() {
                        t.delta(ms, s);
                    }
                }
                _ => {}
            },
            "message_delta" => {
                update(&mut r.stop_reason, &delta["stop_reason"]);
                usage(r, &d["usage"]);
            }
            "error" => {
                r.error_message = Some(
                    d["error"]["message"]
                        .as_str()
                        .unwrap_or("anthropic_stream_error")
                        .to_owned(),
                )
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
                    if nonempty(&d["item"]["encrypted_content"]).is_some() {
                        r.has_thinking_signature = true;
                        r.thinking_blocks = r.thinking_blocks.max(1);
                    }
                }
                k if k.starts_with("response.reasoning") => {
                    r.thinking_blocks = r.thinking_blocks.max(1);
                    r.thinking_chars += chars(text);
                    t.delta(ms, text);
                }
                "response.output_text.delta"
                | "response.function_call_arguments.delta"
                | "response.custom_tool_call_input.delta" => t.delta(ms, text),
                "error" | "response.failed" => {
                    let err = if d["error"].is_object() {
                        &d["error"]
                    } else {
                        &resp["error"]
                    };
                    r.error_message = Some(err["message"].as_str().unwrap_or(kind).to_owned());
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
            if let Some(s) = nonempty(&delta["content"]) {
                t.delta(ms, s);
            }
            update(&mut r.stop_reason, &first["finish_reason"]);
        }
        Protocol::Gemini => gemini(r, d, Some((t, ms))),
        Protocol::Other => {}
    }
}

// Keep bytes through the next blank line, including partial UTF-8 and split CRLFs.
#[derive(Default)]
pub struct Sse {
    line: Vec<u8>,
    data: Vec<u8>,
    pub timing: Timing,
}

impl Sse {
    pub fn feed(&mut self, r: &mut Audit, chunk: &[u8], ms: f64) {
        for part in chunk.split_inclusive(|b| *b == b'\n') {
            self.line.extend_from_slice(part);
            if !self.line.ends_with(b"\n") {
                continue;
            }
            self.line.pop();
            if self.line.ends_with(b"\r") {
                self.line.pop();
            }
            if self.line.is_empty() && !self.data.is_empty() {
                if let Ok(d) = serde_json::from_slice::<Value>(&self.data) {
                    event(r, &mut self.timing, &d, ms);
                }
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
        self.feed(r, b"\n\n", duration.as_secs_f64() * 1000.0);
        self.timing.finish(r, duration);
    }
}
