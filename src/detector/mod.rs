use crate::{
    identity::{self, normalize},
    types::{
        Alert, AlertType, AlertType::*, Aliases, Anomaly, Audit, AuditSource, Protocol, Provider,
        Severity::*,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, VecDeque};

pub fn classify(model: Option<&str>, protocol: Protocol) -> Provider {
    let m = normalize(model.unwrap_or_default());
    if m.starts_with("aws-quick/") || m.starts_with("claude") {
        Provider::CcAws
    } else if m.starts_with("gpt-")
        || m.starts_with("codex")
        || matches!(m.split('-').next(), Some("o1" | "o3" | "o4"))
    {
        Provider::CodexRelay
    } else if m.starts_with("grok-") {
        Provider::GrokRelay
    } else {
        match protocol {
            Protocol::Anthropic => Provider::CcAws,
            Protocol::Responses => Provider::CodexRelay,
            _ => Provider::Other,
        }
    }
}

fn id_prefix(id: &str) -> String {
    let id = id.trim();
    for prefix in [
        "chatcmpl-quick-",
        "msg_quick-",
        "msg_01",
        "msg_",
        "resp_",
        "chatcmpl-",
    ] {
        if id.starts_with(prefix) {
            return prefix.to_owned();
        }
    }
    let n = id.bytes().take_while(u8::is_ascii_alphabetic).count();
    if n > 0 && matches!(id.as_bytes().get(n), Some(b'_' | b'-')) {
        return id[..=n].to_owned();
    }
    id.chars().take(8).collect()
}

pub fn median(values: &[f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable_by(f64::total_cmp);
    Some((sorted[(sorted.len() - 1) / 2] + sorted[sorted.len() / 2]) / 2.0)
}

// Clients choose the effort and model, so both are bounded before they name a bucket.
pub fn key(r: &Audit) -> String {
    let effort = r
        .requested_effort
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let effort = match effort.as_str() {
        "" => match r.requested_thinking {
            Some(true) => "enabled",
            Some(false) => "none",
            None => "default",
        },
        known @ ("none" | "low" | "medium" | "high" | "xhigh" | "max") => known,
        _ => "other",
    };
    let model = identity::canonical(r.requested_model.as_deref().unwrap_or_default());
    let model: String = model.chars().take(128).collect();
    let input = match r.input_tokens {
        None => "unknown",
        Some(0..=1023) => "small",
        Some(1024..=8191) => "medium",
        Some(8192..=32767) => "large",
        _ => "xl",
    };
    serde_json::json!([
        r.channel_slug,
        model,
        r.protocol,
        effort,
        r.stream,
        input,
        r.source
    ])
    .to_string()
}

#[derive(Serialize, Deserialize, Default, Debug, Clone)]
pub struct Sample {
    metrics: BTreeMap<String, f64>,
    header: String,
    prefix: Option<String>,
    signature: Option<String>,
    // Such turns cannot carry a signature. Older stored samples lack the field and count as reasoning.
    #[serde(default)]
    no_reasoning: bool,
}
fn reasoned(r: &Audit) -> bool {
    r.reasoning_tokens.unwrap_or_default() > 0 || r.thinking_chars > 0 || r.thinking_blocks > 0
}
pub fn tool_only(r: &Audit) -> bool {
    r.tool_argument_bytes > 0 && r.visible_text_bytes == 0
}
pub fn tool_dominated(r: &Audit) -> bool {
    r.tool_argument_bytes > 0 && r.tool_argument_bytes >= r.visible_text_bytes
}
impl Sample {
    pub fn extract(r: &Audit, c: &Anomaly) -> Self {
        let mut sample = Self {
            header: r.headers_fingerprint.clone(),
            prefix: r.response_id.as_deref().map(id_prefix),
            signature: r.signature_kind.clone(),
            no_reasoning: r.signature_kind.is_none() && !reasoned(r),
            ..Default::default()
        };
        let output = r.output_tokens.unwrap_or_default();
        let reasoning = r.reasoning_tokens.unwrap_or_default();
        let visible = if r.protocol == Protocol::Gemini {
            output
        } else {
            output.saturating_sub(reasoning)
        };
        let total = if r.protocol == Protocol::Gemini {
            output.saturating_add(reasoning)
        } else {
            output
        };
        let mut metric = |k: &str, v: Option<f64>| {
            if let Some(n) = v {
                sample.metrics.insert(k.into(), n);
            }
        };
        metric(
            "tps",
            r.tps.filter(|&v| {
                output >= c.min_output_tokens_for_tps
                    && v > 0.
                    && v < 2000.
                    && (!r.stream || r.sse_chunk_count >= 2)
            }),
        );
        metric("ttft", r.ttft_any_ms.or(r.ttft_ms).map(|n| n as f64));
        if !tool_dominated(r) && total >= c.min_output_tokens_for_reasoning_check && total > 0 {
            metric("r/o", r.reasoning_tokens.map(|n| n as f64 / total as f64));
            metric(
                "r/v",
                r.reasoning_tokens.map(|n| n as f64 / visible.max(1) as f64),
            );
            metric("reasoningTokens", r.reasoning_tokens.map(|v| v as f64));
            metric("thinking", Some(r.thinking_chars as f64));
        }
        if visible > 0 && r.tool_argument_bytes == 0 {
            metric(
                "billing",
                Some(r.visible_text_bytes as f64 / visible as f64),
            );
        }
        if let (Some(hit), Some(input)) = (r.cached_input_tokens, r.input_tokens) {
            let denom = if r.protocol == Protocol::Anthropic {
                input
                    .saturating_add(hit)
                    .saturating_add(r.cache_creation_tokens.unwrap_or_default())
            } else {
                input
            };
            if denom > 0 {
                metric("cache", Some(hit as f64 / denom as f64));
            }
        }
        for (name, value) in [
            ("gap50", r.inter_event_ms_p50),
            ("gap95", r.inter_event_ms_p95),
            ("size50", r.chunk_bytes_p50),
            ("size95", r.chunk_bytes_p95),
            ("burst", r.burst_ratio),
            ("empty", r.empty_delta_ratio),
        ] {
            metric(name, value);
        }
        sample
    }
}

#[derive(Default, Serialize, Deserialize, Debug, Clone)]
struct Drift {
    ewma: f64,
    high: f64,
    low: f64,
}
impl Drift {
    fn update(&mut self, z: f64) -> bool {
        self.ewma = 0.8 * self.ewma + 0.2 * z;
        self.high = (self.high + z - 0.5).clamp(0., 12.);
        self.low = (self.low - z - 0.5).clamp(0., 12.);
        z.abs() > 3.5 || (self.ewma.abs() > 0.8 && self.high.max(self.low) > 5. && z.abs() > 0.5)
    }
}

#[derive(Default, Serialize, Deserialize, Debug, Clone)]
pub struct Live {
    pub short: VecDeque<Sample>,
    drift: BTreeMap<String, Drift>,
    #[serde(default)]
    streaks: BTreeMap<AlertType, u8>,
    pub count: u64,
    pub golden_id: Option<i64>,
}
impl Live {
    pub fn reset_drift(&mut self, id: Option<i64>) {
        self.golden_id = id;
        self.drift.clear();
        self.streaks.clear();
    }
    pub fn progress(&self, goal: usize) -> Value {
        let goal = goal.max(1);
        let mut result = json!({});
        for metric in [
            "tps",
            "ttft",
            "r/o",
            "r/v",
            "thinking",
            "reasoningTokens",
            "billing",
            "cache",
            "gap50",
            "gap95",
            "size50",
            "size95",
            "burst",
            "empty",
        ] {
            let count = self
                .short
                .iter()
                .filter(|s| s.metrics.contains_key(metric))
                .count();
            result[metric] =
                json!({"valid":count,"required":goal,"percent":(100*count/goal).min(100)});
        }
        result
    }
    pub fn summary(&self) -> BTreeMap<String, f64> {
        let mut series: BTreeMap<String, Vec<f64>> = BTreeMap::new();
        for sample in &self.short {
            for (k, v) in &sample.metrics {
                series.entry(k.clone()).or_default().push(*v);
            }
        }
        series
            .into_iter()
            .map(|(k, v)| (k, median(&v).unwrap()))
            .collect()
    }
}

// Absent rules lacked a qualifying measurement. A sub-threshold hit is still
// anomalous for recovery, even though it does not yet open an incident.
pub type Performance = BTreeMap<AlertType, bool>;

pub fn evaluate(
    r: &Audit,
    sample: &Sample,
    live: &mut Live,
    golden: Option<&Live>,
    cfg: &Anomaly,
    aliases: &Aliases,
) -> (Vec<Alert>, Performance) {
    let mut alerts = vec![];
    let mut performance = Performance::new();
    if !(200..300).contains(&r.status)
        || r.protocol == Protocol::Other
        || r.requested_model.as_deref().is_none_or(str::is_empty)
        || matches!(r.source, AuditSource::Probe | AuditSource::Legacy)
    {
        return (alerts, performance);
    }
    let requested = r.requested_model.as_deref().unwrap();
    if let Some(ret) = &r.returned_model {
        let verdict = identity::resolve(requested, ret, aliases);
        if verdict.mismatch() {
            alerts.push(Alert::new(
                ModelMismatch,
                Critical,
                format!("模型身份不匹配 ({verdict:?}): {requested} → {ret}"),
            ));
        }
    }
    // The proxy labels truncated streams with an error schema and clears the
    // returned model on real upstream errors, so identity is checked first.
    if !r.completed || r.error_schema.is_some() || r.parse_capped {
        return (alerts, performance);
    }
    let mut flag = |kind, severity, msg: &str| alerts.push(Alert::new(kind, severity, msg.into()));
    let effort = r
        .requested_effort
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();

    if (matches!(effort.as_str(), "medium" | "high" | "xhigh" | "max")
        || (effort.is_empty() && r.requested_thinking == Some(true)))
        && requested != "aws-quick/fast"
        && !tool_only(r)
        && r.output_tokens.unwrap_or_default() >= cfg.min_output_tokens_for_reasoning_check
        && match r.reasoning_tokens {
            Some(n) => n == 0,
            None => matches!(r.protocol, Protocol::Anthropic | Protocol::Gemini),
        }
        && r.thinking_chars == 0
        && r.thinking_blocks == 0
    {
        flag(ReasoningDropped, Medium, "请求开启推理但未返回推理内容");
    }
    if r.signature_format_valid == Some(false)
        || (r.signature_kind.is_some() && !r.signature_complete)
    {
        flag(SignatureFormat, High, "思考签名格式异常或不完整");
    }
    let window = cfg.max_window_samples.clamp(10, 200);
    if live.short.len() > window {
        live.short.drain(..live.short.len() - window);
    }
    let base = golden.unwrap_or(live);
    let warm = if golden.is_some() {
        1
    } else {
        cfg.warmup_samples.clamp(1, window)
    };
    let changed = |observed: Option<&str>, total: usize, values: Vec<&str>| {
        let mut counts = BTreeMap::new();
        for value in values {
            *counts.entry(value).or_insert(0usize) += 1;
        }
        total >= warm
            && counts
                .into_iter()
                .any(|(value, n)| n * 5 >= total * 4 && Some(value) != observed)
    };
    if ((sample.signature.is_some() || reasoned(r))
        && changed(
            sample.signature.as_deref(),
            base.short.iter().filter(|s| !s.no_reasoning).count(),
            base.short
                .iter()
                .filter_map(|s| s.signature.as_deref())
                .collect(),
        ))
        || (r.protocol == Protocol::Anthropic && r.thinking_chars > 0 && r.signature_kind.is_none())
    {
        flag(SignatureMissing, High, "预期的思考签名缺失");
    }
    if changed(
        Some(&sample.header),
        base.short.len(),
        base.short
            .iter()
            .map(|s| s.header.as_str())
            .filter(|h| !h.is_empty())
            .collect(),
    ) {
        flag(HeaderShift, Medium, "响应头指纹发生变化");
    }
    if sample.prefix.is_some()
        && changed(
            sample.prefix.as_deref(),
            base.short.len(),
            base.short
                .iter()
                .filter_map(|s| s.prefix.as_deref())
                .collect(),
        )
    {
        flag(IdPrefixShift, Medium, "响应 ID 前缀发生变化");
    }
    let mut drift = live.drift.clone();
    let mut cadence = None;
    let mut depth = false;
    for (key, &x) in &sample.metrics {
        let history = base
            .short
            .iter()
            .filter_map(|s| s.metrics.get(key).copied())
            .collect::<Vec<_>>();
        if history.len() < warm {
            continue;
        }
        let mid = median(&history).unwrap();
        let ratio = x / mid.max(0.001);
        match key.as_str() {
            "r/o" | "r/v" if mid > 0. && ratio < 0.5 => depth = true,
            "thinking" if mid > 0. && ratio < 0.5 => {
                flag(ThinkingShrinking, Low, "思考长度低于参考基线的一半")
            }
            "billing" if mid > 0. && ratio < 0.65 => {
                flag(BillingDrop, Medium, "可见字节与计费 token 比例下降")
            }
            "cache" if mid >= 0.2 && ratio < 0.4 => flag(CacheCollapse, Medium, "缓存命中率骤降"),
            "gap50" | "gap95" | "size50" | "size95" => {
                *cadence.get_or_insert(false) |=
                    (x - mid).abs() > 5. && !(0.33..=3.).contains(&ratio);
            }
            "burst" | "empty" => *cadence.get_or_insert(false) |= (x - mid).abs() > 0.4,
            "tps" | "ttft" => {
                let logs = history.iter().map(|v| v.ln_1p()).collect::<Vec<_>>();
                let center = median(&logs).unwrap();
                let mad =
                    median(&logs.iter().map(|v| (v - center).abs()).collect::<Vec<_>>()).unwrap();
                let z = (x.ln_1p() - center) / (1.4826 * mad).max(0.12);
                let shifted = drift.entry(key.clone()).or_default().update(z);
                if key == "ttft" {
                    performance.insert(TtftDrift, shifted);
                    if shifted {
                        flag(TtftDrift, Medium, "首字延迟 (TTFT) 发生漂移");
                    }
                } else {
                    let fast = ratio >= cfg.tps_high_ratio || (shifted && z > 0.);
                    let slow = !fast && (ratio <= cfg.tps_low_ratio || shifted);
                    performance.insert(TpsAnomalyFast, fast);
                    performance.insert(TpsAnomalySlow, slow);
                    if fast {
                        flag(
                            TpsAnomalyFast,
                            if ratio >= cfg.tps_extreme_ratio {
                                High
                            } else {
                                Medium
                            },
                            "生成速度异常偏快",
                        );
                    } else if slow {
                        flag(TpsAnomalySlow, Low, "生成速度异常偏慢");
                    }
                }
            }
            _ => {}
        }
    }
    if let Some(shifted) = cadence {
        performance.insert(SseCadenceShift, shifted);
        if shifted {
            flag(SseCadenceShift, Low, "流式 SSE 推送节奏发生变化");
        }
    }
    if depth {
        flag(ReasoningShrinking, Medium, "推理占比低于参考基线的一半");
    }
    for (&rule, &hit) in &performance {
        let streak = live.streaks.entry(rule).or_default();
        *streak = if hit { (*streak + 1).min(3) } else { 0 };
    }
    // Quarantine raw candidates even when the alert has not reached its third hit.
    if !alerts
        .iter()
        .chain(&r.alerts)
        .any(Alert::quarantines_baseline)
    {
        live.drift = drift;
        if live.short.len() == window {
            live.short.pop_front();
        }
        live.short.push_back(sample.clone());
        live.count += 1;
    }
    alerts.retain(|a| live.streaks.get(&a.kind).is_none_or(|&n| n >= 3));
    (alerts, performance)
}
#[cfg(test)]
mod tests;
