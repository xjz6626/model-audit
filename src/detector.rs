use crate::{
    config,
    types::{
        Alert, AlertType::*, Anomaly, Audit, Baseline, Baselines, Protocol, Provider, Severity::*,
        fixed,
    },
};
use std::collections::BTreeMap;

pub fn normalize(model: &str) -> String {
    let mut model = model.trim().to_lowercase();
    if let Some(before) = model.strip_suffix(']') {
        let start = before.rfind(']').map_or(0, |i| i + 1);
        if let Some(i) = before[start..].find('[')
            && start + i + 1 < before.len()
        {
            model.truncate(start + i);
        }
    }
    model
}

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

fn version_match(a: &str, b: &str) -> bool {
    a == b || a.starts_with(&format!("{b}-")) || b.starts_with(&format!("{a}-"))
}

fn model_match(provider: Provider, requested: &str, returned: &str) -> Option<Alert> {
    let req = normalize(requested);
    let ret = normalize(returned);
    if req.is_empty() || ret.is_empty() || ret == "<synthetic>" || req == ret {
        return None;
    }
    let mut label = "中转模型不匹配";
    let mut opus = false;
    if provider == Provider::CcAws {
        label = "模型不匹配";
        let expected: &[&str] = match req.as_str() {
            "aws-quick/smart" => {
                opus = true;
                &["claude-opus-"]
            }
            "aws-quick/balanced" => &["claude-sonnet-"],
            "aws-quick/fast" => &["claude-haiku-"],
            "aws-quick/advanced" => &["claude-fable-", "claude-opus-"],
            _ => &[],
        };
        if !expected.is_empty() {
            if expected.iter().any(|p| ret.starts_with(p)) {
                return None;
            }
        } else if let Some(family) = ["opus", "sonnet", "haiku", "fable"]
            .into_iter()
            .find(|f| req.contains(f))
        {
            let alias = matches!(
                (family, ret.as_str()),
                ("opus" | "fable", "aws-quick/smart")
                    | ("sonnet", "aws-quick/balanced")
                    | ("haiku", "aws-quick/fast")
                    | ("fable", "aws-quick/advanced")
            );
            if alias || ret.contains(family) {
                return None;
            }
            label = "模型家族漂移";
            opus = family == "opus";
        } else if ret.starts_with(&format!("{req}-")) {
            return None;
        }
    } else {
        if provider == Provider::CodexRelay
            && version_match(
                req.strip_prefix("codex/").unwrap_or(&req),
                ret.strip_prefix("codex/").unwrap_or(&ret),
            )
        {
            return None;
        }
        if version_match(&req, &ret) {
            return None;
        }
    }
    let hint = if opus
        && ["sonnet", "haiku", "balanced", "fast"]
            .iter()
            .any(|s| ret.contains(s))
    {
        "（疑似 Opus 退化降级）"
    } else {
        ""
    };
    Some(Alert::new(
        ModelMismatch,
        High,
        format!("{label}{hint}: 请求 {requested}，上游返回 {returned}"),
    ))
}

pub fn median(values: &[f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable_by(f64::total_cmp);
    Some((sorted[(sorted.len() - 1) / 2] + sorted[sorted.len() / 2]) / 2.0)
}

pub fn median_ttft(base: &Baseline) -> Option<f64> {
    median(
        &base
            .ttft_samples
            .iter()
            .map(|&n| n as f64)
            .collect::<Vec<_>>(),
    )
}

fn dominant(counts: &BTreeMap<String, u64>, warmup: usize) -> Option<&str> {
    let total: u64 = counts.values().sum();
    let (name, &count) = counts.iter().max_by_key(|(_, count)| *count)?;
    (total >= warmup as u64 && count as f64 / total as f64 >= 0.8).then_some(name)
}

fn reasoning(r: &Audit, base: &mut Baseline, cfg: &Anomaly, thinking: bool) -> Option<Alert> {
    let codex = r.provider == Provider::CodexRelay;
    let effort = r.requested_effort.as_deref().unwrap_or_default();
    let high_effort = if codex {
        matches!(
            effort.to_lowercase().as_str(),
            "medium" | "high" | "xhigh" | "max"
        )
    } else {
        r.requested_thinking == Some(true) && base.requested_model != "aws-quick/fast"
    };
    let out = r.output_tokens.unwrap_or_default();
    if !high_effort || out < cfg.min_output_tokens_for_reasoning_check {
        return None;
    }
    if thinking {
        base.consecutive_no_thinking = 0;
        return None;
    }
    base.consecutive_no_thinking += 1;
    let n = base.consecutive_no_thinking;
    let regular = base.total_tracked_turns >= cfg.warmup_samples as u64
        && base.thinking_turns as f64 / base.total_tracked_turns as f64 >= 0.7;
    if codex {
        Some(Alert::new(
            ReasoningDropped,
            if n >= 2 { High } else { Medium },
            format!(
                "推理缺失: 请求 effort={effort}，输出 {out} tok 但 reasoning_tokens=0（连续 {n} 次）"
            ),
        ))
    } else if out >= 150 && (regular || n >= 3) {
        let model = r.requested_model.as_deref().unwrap();
        Some(Alert::new(
            ReasoningDropped,
            if n >= 3 { High } else { Medium },
            format!(
                "思考链缺失: 请求 {model} 且输出 {out} tok，但未返回 thinking 块（连续 {n} 次）"
            ),
        ))
    } else {
        None
    }
}

fn speed(tps: f64, r: &Audit, b: &mut Baseline, cfg: &Anomaly) -> Option<Alert> {
    if b.tps_samples.len() < cfg.warmup_samples {
        return None;
    }
    let med = median(&b.tps_samples).filter(|m| *m > 0.0)?;
    let ratio = tps / med;
    let speed_note = |n| {
        format!(
            "当前 {:.1} tok/s vs 基线 {:.1} tok/s ({:.2}x，连续 {n} 次)",
            fixed(tps, 1),
            fixed(med, 1),
            fixed(ratio, 2)
        )
    };
    if ratio >= cfg.tps_high_ratio {
        b.consecutive_fast += 1;
        b.consecutive_slow = 0;
        if ratio >= cfg.tps_extreme_ratio || b.consecutive_fast >= 2 {
            let mut note = speed_note(b.consecutive_fast);
            if b.ttft_samples.len() >= cfg.warmup_samples
                && let (Some(old), Some(ms)) = (median_ttft(b), r.ttft_ms)
                && (ms as f64) < old * 0.7
            {
                note.push_str(&format!("，且首字延迟从基线 {}ms 降至 {ms}ms", old.round()));
            }
            let high = b.requested_model.contains("smart")
                || b.requested_model.contains("opus")
                || r.provider == Provider::CodexRelay;
            return Some(Alert::new(
                TpsAnomalyFast,
                if high { High } else { Medium },
                format!("速度异常飙升（疑似偷换轻量/降级模型）: {note}"),
            ));
        }
    } else if ratio <= cfg.tps_low_ratio {
        b.consecutive_slow += 1;
        b.consecutive_fast = 0;
        if b.consecutive_slow >= 2 {
            return Some(Alert::new(
                TpsAnomalySlow,
                Low,
                format!("输出速度明显变慢: {}", speed_note(b.consecutive_slow)),
            ));
        }
    } else {
        b.consecutive_fast = 0;
        b.consecutive_slow = 0;
    }
    None
}

fn push<T>(values: &mut Vec<T>, value: T, max: usize) {
    values.push(value);
    if values.len() > max {
        values.remove(0);
    }
}

pub fn eligible(r: &Audit) -> bool {
    (200..300).contains(&r.status)
        && r.protocol != Protocol::Other
        && r.requested_model.as_ref().is_some_and(|m| !m.is_empty())
}

pub fn evaluate(r: &Audit, store: &mut Baselines, cfg: &Anomaly) -> Vec<Alert> {
    let mut alerts = Vec::new();
    if !eligible(r) {
        return alerts;
    }
    let requested = r.requested_model.as_deref().unwrap();
    let model = normalize(requested);
    let b = store
        .models
        .entry(format!("{}::{model}", r.provider))
        .or_insert_with(|| Baseline {
            provider: r.provider,
            requested_model: model,
            ..Default::default()
        });
    if let Some(ret) = &r.returned_model {
        alerts.extend(model_match(r.provider, requested, ret));
    }
    let out = r.output_tokens.unwrap_or_default();
    let thinking =
        r.thinking_blocks > 0 || r.thinking_chars > 0 || r.reasoning_tokens.unwrap_or_default() > 0;
    alerts.extend(reasoning(r, b, cfg, thinking));
    let tps = r.tps.filter(|&v| {
        out >= cfg.min_output_tokens_for_tps
            && v > 0.0
            && v < 2000.0
            && (!r.stream || r.sse_chunk_count >= 2)
    });
    if let Some(v) = tps {
        alerts.extend(speed(v, r, b, cfg));
    }
    let header = &r.headers_fingerprint;
    if let Some(old) = dominant(&b.header_counts, cfg.warmup_samples)
        && !header.is_empty()
        && old != header
    {
        alerts.push(Alert::new(
            HeaderShift,
            Medium,
            format!("上游响应头指纹突变: {header}（基线: {old}）"),
        ));
    }
    let prefix = r
        .response_id
        .as_deref()
        .map(id_prefix)
        .filter(|p| !p.is_empty());
    if let Some(old) = dominant(&b.id_prefix_counts, cfg.warmup_samples)
        && let Some(id) = &prefix
        && old != id
    {
        alerts.push(Alert::new(
            IdPrefixShift,
            Medium,
            format!("上游响应 ID 前缀突变: {id}（基线: {old}）"),
        ));
    }
    if !alerts.iter().any(Alert::hard) {
        b.sample_count += 1;
        let max = cfg.max_window_samples;
        if let Some(v) = tps {
            push(&mut b.tps_samples, fixed(v, 2), max);
        }
        if let Some(ms) = r.ttft_ms.filter(|&n| n > 0) {
            push(&mut b.ttft_samples, ms, max);
        }
        if let Some(avg) = r.avg_chunk_chars.filter(|&n| n > 0.0) {
            push(&mut b.chunk_char_samples, fixed(avg, 1), max);
        }
        if out >= cfg.min_output_tokens_for_reasoning_check {
            b.total_tracked_turns += 1;
            b.thinking_turns += u64::from(thinking);
        }
        if !header.is_empty() {
            *b.header_counts.entry(header.clone()).or_default() += 1;
        }
        if let Some(id) = prefix {
            *b.id_prefix_counts.entry(id).or_default() += 1;
        }
        if let Some(ret) = &r.returned_model
            && !ret.is_empty()
        {
            *b.returned_model_counts.entry(ret.clone()).or_default() += 1;
        }
    }
    b.updated_at = config::now();
    alerts
}

#[cfg(test)]
mod tests;
