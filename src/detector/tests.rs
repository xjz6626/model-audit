use super::*;
use crate::config;
use Provider::*;

fn cfg() -> Anomaly {
    config::parse_config("{}").unwrap().anomaly
}

fn sample() -> Audit {
    Audit {
        protocol: Protocol::Responses,
        provider: CodexRelay,
        status: 200,
        completed: true,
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

fn check(r: &Audit, b: &mut Live, g: Option<&Live>) -> Vec<Alert> {
    evaluate(
        r,
        &Sample::extract(r, &cfg()),
        b,
        g,
        &cfg(),
        &Aliases::default(),
    )
    .0
}
#[test]
fn frozen_reference_resists_gradual_poisoning() {
    let mut r = sample();
    r.reasoning_tokens = Some(120);
    r.thinking_chars = 600;
    let mut b = Live::default();
    for _ in 0..30 {
        assert!(check(&r, &mut b, None).is_empty());
    }
    let g = b.clone();
    assert_eq!(g.short.len(), 30);
    let mut flags = vec![];
    for i in 1..=100 {
        r.reasoning_tokens = Some(120 - i);
        r.thinking_chars = 600 - i as usize * 5;
        r.tps = Some(100. - 0.7 * i as f64);
        r.ttft_ms = Some(1000 + 20 * i);
        flags = check(&r, &mut b, Some(&g));
    }
    assert_eq!(g.summary()["tps"], 100.);
    for kind in [
        ReasoningShrinking,
        ThinkingShrinking,
        TpsAnomalySlow,
        TtftDrift,
    ] {
        assert!(flags.iter().any(|a| a.kind == kind), "{kind:?}");
    }
}
#[test]
fn quarantine_and_passive_rules() {
    let mut b = Live::default();
    for r in [
        Audit {
            completed: false,
            ..sample()
        },
        Audit {
            status: 500,
            ..sample()
        },
        Audit {
            source: AuditSource::Probe,
            ..sample()
        },
        Audit {
            returned_model: Some("gpt-5".into()),
            ..sample()
        },
        Audit {
            parse_capped: true,
            ..sample()
        },
    ] {
        check(&r, &mut b, None);
    }
    assert_eq!(b.count, 0);
    let mut r = sample();
    r.input_tokens = Some(120);
    r.cached_input_tokens = Some(80);
    r.visible_text_bytes = 480;
    r.inter_event_ms_p95 = Some(15.);
    r.signature_kind = Some("openai_encrypted".into());
    r.signature_complete = true;
    r.requested_effort = Some("high".into());
    r.reasoning_tokens = Some(60);
    for _ in 0..5 {
        assert!(check(&r, &mut b, None).is_empty());
    }
    let original = key(&r);
    r.channel_slug = Some("x".into());
    assert_ne!(original, key(&r));
    r.channel_slug = None;
    r.cached_input_tokens = Some(0);
    r.visible_text_bytes = 100;
    r.inter_event_ms_p95 = Some(90.);
    r.signature_kind = None;
    r.reasoning_tokens = Some(0);
    r.response_id = Some("msg_new".into());
    r.headers_fingerprint = "changed".into();
    let flags = check(&r, &mut b, None);
    for kind in [
        ReasoningDropped,
        HeaderShift,
        IdPrefixShift,
        BillingDrop,
        CacheCollapse,
    ] {
        assert!(flags.iter().any(|a| a.kind == kind), "{kind:?}");
    }
    assert_eq!(b.count, 5);
    r.signature_kind = Some("openai_encrypted".into());
    r.signature_format_valid = Some(false);
    assert!(
        check(&r, &mut b, None)
            .iter()
            .any(|a| a.kind == SignatureFormat)
    );
}
#[test]
fn speed_filter_and_minor_drift() {
    for r in [
        Audit {
            tps: Some(0.),
            ..sample()
        },
        Audit {
            tps: Some(2000.),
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
        assert!(!Sample::extract(&r, &cfg()).metrics.contains_key("tps"));
    }
    let mut b = Live::default();
    for _ in 0..6 {
        check(&sample(), &mut b, None);
    }
    let g = b.clone();
    let mut r = sample();
    r.tps = Some(120.);
    assert!(check(&r, &mut b, Some(&g)).is_empty());
    for _ in 0..10 {
        check(&r, &mut b, Some(&g));
    }
    assert_eq!(check(&r, &mut b, Some(&g))[0].kind, TpsAnomalyFast);
}

#[test]
fn diverse_header_and_id_history_has_no_dominant_reference() {
    let mut b = Live::default();
    for i in 0..20 {
        let r = Audit {
            headers_fingerprint: format!("node-{i}"),
            response_id: Some(format!("{i:08}")),
            ..sample()
        };
        assert!(check(&r, &mut b, None).is_empty());
    }
}

#[test]
fn tool_call_turns_do_not_false_positive_on_reasoning() {
    let mut b = Live::default();
    let mut base = sample();
    base.requested_effort = Some("medium".into());
    base.reasoning_tokens = Some(60);
    base.thinking_chars = 200;
    base.visible_text_bytes = 300;
    for _ in 0..6 {
        assert!(check(&base, &mut b, None).is_empty());
    }
    // Pure tool-call turn with 0 reasoning tokens must not fire REASONING_DROPPED.
    let mut tool_only = sample();
    tool_only.requested_effort = Some("medium".into());
    tool_only.output_tokens = Some(150);
    tool_only.reasoning_tokens = Some(0);
    tool_only.visible_text_bytes = 0;
    tool_only.tool_argument_bytes = 400;
    let flags = check(&tool_only, &mut b, None);
    assert!(
        !flags.iter().any(|a| matches!(
            a.kind,
            ReasoningDropped | ReasoningShrinking | ThinkingShrinking
        )),
        "unexpected flags: {flags:?}"
    );
    // Large tool-dominated turn with low r/o ratio must not fire REASONING_SHRINKING.
    let mut large_tool = sample();
    large_tool.requested_effort = Some("medium".into());
    large_tool.output_tokens = Some(1900);
    large_tool.reasoning_tokens = Some(20);
    large_tool.thinking_chars = 30;
    large_tool.visible_text_bytes = 40;
    large_tool.tool_argument_bytes = 6000;
    let flags = check(&large_tool, &mut b, None);
    assert!(
        !flags
            .iter()
            .any(|a| matches!(a.kind, ReasoningShrinking | ThinkingShrinking)),
        "unexpected flags: {flags:?}"
    );
}

#[test]
fn historical_signature_requires_reasoning_or_an_unexpected_kind() {
    let mut live = Live::default();
    let mut r = sample();
    r.signature_kind = Some("openai_encrypted".into());
    r.signature_complete = true;
    r.requested_effort = Some("high".into());
    r.reasoning_tokens = Some(50);
    for _ in 0..5 {
        assert!(check(&r, &mut live, None).is_empty());
    }
    r.signature_kind = None;
    r.signature_complete = false;
    r.reasoning_tokens = Some(0);
    let flags = check(&r, &mut live, None);
    assert!(flags.iter().any(|a| a.kind == ReasoningDropped));
    assert!(!flags.iter().any(|a| a.kind == SignatureMissing));
    for (tokens, chars, blocks, kind) in [
        (1, 0, 0, None),
        (0, 1, 0, None),
        (0, 0, 1, None),
        (0, 0, 0, Some("claude")),
    ] {
        r.reasoning_tokens = Some(tokens);
        r.thinking_chars = chars;
        r.thinking_blocks = blocks;
        r.signature_kind = kind.map(str::to_owned);
        r.signature_complete = kind.is_some();
        assert!(
            check(&r, &mut live, None)
                .iter()
                .any(|a| a.kind == SignatureMissing && a.severity == High)
        );
    }
    assert_eq!(live.count, 5);
    let mut r = sample();
    r.protocol = Protocol::Anthropic;
    r.thinking_chars = 1;
    assert_eq!(
        check(&r, &mut Live::default(), None)[0].kind,
        SignatureMissing
    );
}

#[test]
fn truncated_audit_with_substituted_model_is_a_mismatch() {
    for (completed, parse_capped, error) in [
        (false, false, None),
        (false, false, Some("incomplete")),
        (true, true, None),
    ] {
        let mut live = Live::default();
        let r = Audit {
            completed,
            parse_capped,
            error_schema: error.map(str::to_owned),
            returned_model: Some("gpt-5".into()),
            ..sample()
        };
        let flags = check(&r, &mut live, None);
        assert_eq!(flags.len(), 1);
        assert_eq!(flags[0].kind, ModelMismatch);
        assert_eq!(live.count, 0);
    }
}

#[test]
fn omitted_reasoning_usage_is_a_drop_only_where_thinking_is_streamed() {
    for (protocol, dropped) in [
        (Protocol::Responses, false),
        (Protocol::Chat, false),
        (Protocol::Anthropic, true),
        (Protocol::Gemini, true),
    ] {
        let r = Audit {
            protocol,
            requested_effort: Some("high".into()),
            ..sample()
        };
        let flags = check(&r, &mut Live::default(), None);
        assert_eq!(
            flags.iter().any(|a| a.kind == ReasoningDropped),
            dropped,
            "{protocol:?}"
        );
    }
}

#[test]
fn turns_without_reasoning_do_not_dilute_signature_consensus() {
    let mut live = Live::default();
    let mut r = sample();
    r.reasoning_tokens = Some(50);
    r.signature_kind = Some("openai_encrypted".into());
    r.signature_complete = true;
    for _ in 0..5 {
        assert!(check(&r, &mut live, None).is_empty());
        assert!(check(&sample(), &mut live, None).is_empty());
    }
    assert_eq!(live.count, 10);
    r.signature_kind = None;
    r.signature_complete = false;
    assert!(
        check(&r, &mut live, None)
            .iter()
            .any(|a| a.kind == SignatureMissing)
    );
}

#[test]
fn performance_requires_three_hits_and_soft_alerts_keep_learning() {
    let mut base = Live::default();
    let mut clean = sample();
    clean.inter_event_ms_p50 = Some(20.);
    for _ in 0..6 {
        check(&clean, &mut base, None);
    }
    let mut live = base.clone();
    let mut jitter = sample();
    jitter.tps = Some(200.);
    jitter.ttft_ms = Some(4000);
    jitter.inter_event_ms_p50 = Some(100.);
    for r in [&jitter, &jitter, &clean, &jitter, &jitter] {
        assert!(check(r, &mut live, Some(&base)).is_empty());
    }
    let flags = check(&jitter, &mut live, Some(&base));
    for kind in [TpsAnomalyFast, TtftDrift, SseCadenceShift] {
        assert!(flags.iter().any(|a| a.kind == kind));
    }
    assert_eq!(live.count, 12);
    jitter.tps = Some(300.);
    assert!(
        check(&jitter, &mut live, Some(&base))
            .iter()
            .any(|a| a.kind == TpsAnomalyFast && a.severity == High)
    );
    assert_eq!(live.count, 12);
    jitter.tps = Some(20.);
    for n in 1..=3 {
        let flags = check(&jitter, &mut live, Some(&base));
        assert_eq!(flags.iter().any(|a| a.kind == TpsAnomalySlow), n == 3);
        assert!(flags.iter().any(|a| a.kind == SseCadenceShift));
    }
    assert_eq!(live.count, 15);
}

#[test]
fn configurable_rolling_window_clamps_and_shrinks_in_place() {
    let mut live = Live::default();
    let mut c = cfg();
    let r = sample();
    let sample = Sample::extract(&r, &c);
    for (configured, expected) in [(37, 37), (500, 200), (0, 10)] {
        c.max_window_samples = configured;
        for _ in 0..=expected {
            evaluate(&r, &sample, &mut live, None, &c, &Aliases::default());
        }
        assert_eq!(live.short.len(), expected);
    }
}

#[test]
fn extreme_tps_is_quarantined_before_confirmation() {
    let mut live = Live::default();
    for _ in 0..5 {
        check(&sample(), &mut live, None);
    }
    let mut spike = sample();
    spike.tps = Some(300.);
    for hit in 1..=3 {
        let flags = check(&spike, &mut live, None);
        assert_eq!(
            flags
                .iter()
                .any(|a| a.kind == TpsAnomalyFast && a.severity == High),
            hit == 3
        );
        assert_eq!(live.count, 5);
        assert_eq!(live.short.len(), 5);
    }
}

#[test]
fn fingerprint_changes_cannot_replace_the_reference() {
    for rule in [HeaderShift, IdPrefixShift] {
        let mut live = Live::default();
        for _ in 0..5 {
            check(&sample(), &mut live, None);
        }
        let mut changed = sample();
        if rule == HeaderShift {
            changed.headers_fingerprint = "other".into();
        } else {
            changed.response_id = Some("msg_abc".into());
        }
        for _ in 0..12 {
            assert!(
                check(&changed, &mut live, None)
                    .iter()
                    .any(|a| a.kind == rule)
            );
        }
        assert_eq!(live.count, 5);
        assert!(check(&sample(), &mut live, None).is_empty());
    }
}

#[test]
fn confirmed_medium_fast_tps_triggers_verification_without_quarantine() {
    let mut live = Live::default();
    for _ in 0..5 {
        check(&sample(), &mut live, None);
    }
    let mut fast = sample();
    fast.tps = Some(200.);
    for _ in 0..2 {
        assert!(check(&fast, &mut live, None).is_empty());
    }
    let alerts = check(&fast, &mut live, None);
    let alert = alerts.iter().find(|a| a.kind == TpsAnomalyFast).unwrap();
    assert_eq!(alert.severity, Medium);
    assert!(alert.hard());
    assert!(!alert.quarantines_baseline());
    assert_eq!(live.count, 8);
}

#[test]
fn bucket_keys_are_bounded() {
    let bucket = |model: &str, effort: Option<&str>| -> Value {
        let r = Audit {
            requested_model: Some(model.into()),
            requested_effort: effort.map(str::to_owned),
            requested_thinking: Some(true),
            ..sample()
        };
        serde_json::from_str(&key(&r)).unwrap()
    };
    for (effort, expected) in [
        (Some("low"), "low"),
        (Some("HIGH"), "high"),
        (Some("xhigh"), "xhigh"),
        (Some("none"), "none"),
        (Some("random-1"), "other"),
        (Some("random-2"), "other"),
        (Some(""), "enabled"),
        (None, "enabled"),
    ] {
        assert_eq!(bucket("gpt-6", effort)[3], expected);
    }
    assert_eq!(bucket("codex/GPT-6", None)[1], "gpt-6");
    assert_eq!(bucket(&"\u{1f4a1}".repeat(200), None)[1], "\u{1f4a1}".repeat(128));
}
