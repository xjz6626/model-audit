use super::*;
use Provider::*;

fn cfg() -> Anomaly {
    config::parse_config("{}").unwrap().anomaly
}

fn sample() -> Audit {
    Audit {
        protocol: Protocol::Responses,
        provider: CodexRelay,
        status: 200,
        requested_model: Some("codex/gpt-6".into()),
        returned_model: Some("gpt-6".into()),
        response_id: Some("resp_123".into()),
        headers_fingerprint: "minimal".into(),
        output_tokens: Some(180),
        stream: true,
        sse_chunk_count: 2,
        tps: Some(100.0),
        ttft_ms: Some(1000),
        avg_chunk_chars: Some(2.5),
        ..Default::default()
    }
}

fn warm(r: &Audit, cfg: &Anomaly) -> Baselines {
    let mut store = Baselines::default();
    for _ in 0..cfg.warmup_samples {
        assert!(evaluate(r, &mut store, cfg).is_empty());
    }
    store
}

#[test]
fn normalization_routing_and_id_prefixes() {
    assert_eq!(normalize("  Claude-Opus[1M] "), "claude-opus");
    assert_eq!(normalize("a[X][Y]"), "a[x]");
    for (name, provider) in [
        ("aws-quick/advanced", CcAws),
        ("Claude", CcAws),
        ("gpt-x", CodexRelay),
        ("codex/o3", CodexRelay),
        ("o1", CodexRelay),
        ("o3-mini", CodexRelay),
        ("o4", CodexRelay),
        ("o2", Other),
        ("o13", Other),
        ("grok-4", GrokRelay),
    ] {
        assert_eq!(classify(Some(name), Protocol::Chat), provider);
    }
    assert_eq!(classify(None, Protocol::Responses), CodexRelay);
    assert_eq!(classify(None, Protocol::Anthropic), CcAws);
    for prefix in [
        "chatcmpl-quick-",
        "chatcmpl-",
        "msg_quick-",
        "msg_01",
        "msg_",
        "resp_",
        "abc_",
        "xyz-",
        "12345678",
    ] {
        assert_eq!(id_prefix(&format!(" {prefix}xyz ")), prefix);
    }
}

#[test]
fn codex_and_general_model_match() {
    for (a, b) in [
        ("codex/gpt-6", "gpt-6"),
        ("gpt-5", "codex/gpt-5-mini"),
        ("codex/gpt-5-x", "gpt-5"),
        ("o3", "<synthetic>"),
        ("o1", ""),
    ] {
        assert!(model_match(CodexRelay, a, b).is_none());
    }
    assert!(model_match(CodexRelay, "codex/gpt-6", "gpt-5").is_some());
    assert!(model_match(GrokRelay, "grok-4-fast", "grok-4").is_none());
    assert!(model_match(GrokRelay, "grok-4", "codex/grok-4").is_some());
}

#[test]
fn aws_non_symmetric_aliases_and_drift() {
    for (a, b) in [
        ("smart", "opus"),
        ("balanced", "sonnet"),
        ("fast", "haiku"),
        ("advanced", "fable"),
    ] {
        let req = format!("aws-quick/{a}");
        let ret = format!("claude-{b}-4");
        assert!(model_match(CcAws, &req, &ret).is_none());
        assert!(model_match(CcAws, &ret, &req).is_none());
        assert!(model_match(CcAws, &ret, &format!("other-{b}")).is_none());
        assert!(model_match(CcAws, &req, "claude-unknown").is_some());
    }
    assert!(model_match(CcAws, "aws-quick/advanced", "claude-opus-4").is_none());
    assert!(model_match(CcAws, "claude-fable-5", "aws-quick/smart").is_none());
    assert!(model_match(CcAws, "aws-quick/smart", "claude-fable-5").is_some());
    assert!(model_match(CcAws, "custom", "custom-1").is_none());
    assert!(model_match(CcAws, "custom-1", "custom").is_some());
    for (req, label) in [
        ("aws-quick/smart", "模型不匹配"),
        ("Claude-Opus[1M]", "模型家族漂移"),
    ] {
        let a = model_match(CcAws, req, "claude-sonnet-4").unwrap();
        assert_eq!((a.kind, a.severity), (ModelMismatch, High));
        assert_eq!(
            a.message,
            format!("{label}（疑似 Opus 退化降级）: 请求 {req}，上游返回 claude-sonnet-4")
        );
    }
}

#[test]
fn eligibility_and_tps_filters() {
    let mut store = Baselines::default();
    for r in [
        Audit {
            status: 300,
            ..sample()
        },
        Audit {
            status: 199,
            ..sample()
        },
        Audit {
            protocol: Protocol::Other,
            ..sample()
        },
        Audit {
            requested_model: None,
            ..sample()
        },
    ] {
        assert!(evaluate(&r, &mut store, &cfg()).is_empty());
    }
    assert!(store.models.is_empty());
    for r in [
        Audit {
            tps: Some(2000.0),
            ..sample()
        },
        Audit {
            tps: Some(0.0),
            ..sample()
        },
        Audit {
            sse_chunk_count: 1,
            ..sample()
        },
        Audit {
            output_tokens: Some(39),
            ..sample()
        },
    ] {
        evaluate(&r, &mut store, &cfg());
    }
    let b = &store.models["codex-relay::codex/gpt-6"];
    assert_eq!(b.sample_count, 4);
    assert!(b.tps_samples.is_empty());
    assert_eq!(b.total_tracked_turns, 3);
}

#[test]
fn sliding_median_speed_and_quarantine() {
    assert_eq!(median(&[]), None);
    assert_eq!(median(&[2.0, 8.0, 5.0, 1.0]), Some(3.5));
    let mut cfg = cfg();
    cfg.max_window_samples = 5;
    let mut r = sample();
    let mut store = warm(&r, &cfg);
    r.ttft_ms = Some(100);
    r.tps = Some(185.0);
    assert!(evaluate(&r, &mut store, &cfg).is_empty());
    let fast = evaluate(&r, &mut store, &cfg);
    assert_eq!(fast[0].kind, TpsAnomalyFast);
    assert_eq!(fast[0].severity, High);
    assert!(fast[0].message.contains("1000ms 降至 100ms"));
    let b = &store.models["codex-relay::codex/gpt-6"];
    assert_eq!(b.tps_samples, [100., 100., 100., 100., 185.]);
    assert_eq!(b.ttft_samples, [1000, 1000, 1000, 1000, 100]);
    assert_eq!(b.chunk_char_samples.len(), 5);
    assert_eq!(b.sample_count, 6);
    r.tps = Some(40.);
    assert!(evaluate(&r, &mut store, &cfg).is_empty());
    let slow = evaluate(&r, &mut store, &cfg);
    assert_eq!(slow[0].kind, TpsAnomalySlow);
    assert_eq!(slow[0].severity, Low);
    r.tps = Some(100.);
    evaluate(&r, &mut store, &cfg);
    r.tps = Some(240.);
    assert_eq!(evaluate(&r, &mut store, &cfg)[0].kind, TpsAnomalyFast);
    assert_eq!(store.models["codex-relay::codex/gpt-6"].sample_count, 9);
}

#[test]
fn fingerprint_and_id_dominance() {
    let mut r = sample();
    let mut store = warm(&r, &cfg());
    r.response_id = Some("msg_01shift".into());
    r.headers_fingerprint = "srv=new".into();
    for _ in 0..2 {
        let alerts = evaluate(&r, &mut store, &cfg());
        assert_eq!(
            alerts.iter().map(|a| a.kind).collect::<Vec<_>>(),
            [HeaderShift, IdPrefixShift]
        );
        assert!(alerts.iter().all(|a| a.severity == Medium));
    }
    assert!(evaluate(&r, &mut store, &cfg()).is_empty());
}

#[test]
fn reasoning_effort_threshold_streak_and_reset() {
    let mut store = Baselines::default();
    let mut r = sample();
    for effort in ["low", "none", "minimal"] {
        r.requested_effort = Some(effort.into());
        assert!(evaluate(&r, &mut store, &cfg()).is_empty());
    }
    r.output_tokens = Some(79);
    r.requested_effort = Some("HIGH".into());
    assert!(evaluate(&r, &mut store, &cfg()).is_empty());
    r.output_tokens = Some(80);
    for effort in ["medium", "HIGH", "xhigh", "max"] {
        r.requested_effort = Some(effort.into());
        let alerts = evaluate(&r, &mut store, &cfg());
        assert_eq!(alerts[0].kind, ReasoningDropped);
        assert_eq!(
            alerts[0].severity,
            if effort == "medium" { Medium } else { High }
        );
    }
    r.reasoning_tokens = Some(1);
    assert!(evaluate(&r, &mut store, &cfg()).is_empty());
    r.reasoning_tokens = Some(0);
    assert_eq!(evaluate(&r, &mut store, &cfg())[0].severity, Medium);
}

#[test]
fn thinking_history_or_three_missing_and_fast_exemption() {
    let mut r = Audit {
        provider: CcAws,
        protocol: Protocol::Anthropic,
        requested_model: Some("aws-quick/smart".into()),
        returned_model: None,
        requested_thinking: Some(true),
        thinking_blocks: 1,
        ..sample()
    };
    let mut store = warm(&r, &cfg());
    r.thinking_blocks = 0;
    assert_eq!(evaluate(&r, &mut store, &cfg())[0].severity, Medium);
    let mut store = Baselines::default();
    r.output_tokens = Some(149);
    for _ in 0..2 {
        assert!(evaluate(&r, &mut store, &cfg()).is_empty());
    }
    r.output_tokens = Some(150);
    assert_eq!(evaluate(&r, &mut store, &cfg())[0].severity, High);
    r.requested_model = Some("aws-quick/fast".into());
    for _ in 0..5 {
        assert!(evaluate(&r, &mut store, &cfg()).is_empty());
    }
}
