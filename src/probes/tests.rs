use super::*;
fn request(probe: Kind) -> Request {
    serde_json::from_value(json!({"probe":probe,"seed":42})).unwrap()
}
fn response() -> Reply {
    Reply {
        status: 200,
        has_input: true,
        has_output: true,
        ..Default::default()
    }
}
#[test]
fn generators_are_repeatable_across_channels() {
    let cfg = crate::config::parse_config(
        r#"{"channels":[{"slug":"other","upstream":"http://localhost"}]}"#,
    )
    .unwrap();
    for kind in [
        Kind::Fpd,
        Kind::Billing,
        Kind::Ladder,
        Kind::Cache,
        Kind::Niah,
        Kind::Fidelity,
        Kind::Pelican,
    ] {
        let mut req = request(kind);
        let first = kind.build(&req, &req.target(&cfg).unwrap());
        req.channel = "other".into();
        let second = kind.build(&req, &req.target(&cfg).unwrap());
        assert!(first == second, "{kind:?}");
        req.seed += 1;
        assert!(
            first != kind.build(&req, &req.target(&cfg).unwrap()),
            "{kind:?}"
        );
    }
    let mut req = request(Kind::Pelican);
    req.seed = 0;
    assert_eq!(
        req.probe.build(&req, &req.target(&cfg).unwrap())[0].prompt,
        "Generate an SVG of a pelican riding a bicycle. Return only the SVG."
    );
}
#[test]
fn effort_ladder_depth_accuracy_and_golden() {
    for (tier, n) in [(Tier::Quick, 3), (Tier::Standard, 9), (Tier::Deep, 18)] {
        let calls = ladder::build(&mut ChaCha8Rng::seed_from_u64(73), tier);
        assert_eq!(calls.len(), n);
        for three in calls.as_chunks::<3>().0 {
            assert!(three.iter().all(|c| c.prompt == three[0].prompt))
        }
        let mut answers = calls
            .iter()
            .map(|c| {
                let depth = [100, 200, 400][c.effort.unwrap()];
                Reply {
                    text: c.meta["answer"].as_str().unwrap().into(),
                    reasoning: Some(depth),
                    ms: depth as f64,
                    ..response()
                }
            })
            .collect::<Vec<_>>();
        assert_eq!(ladder::score(&calls, &answers, None).score, 100);
        assert_eq!(ladder::score(&calls, &answers, Some(800.)).status, "FAIL");
        for (c, r) in calls.iter().zip(&mut answers) {
            if c.effort == Some(2) {
                r.text.clear()
            }
        }
        assert_eq!(ladder::score(&calls, &answers, None).status, "DEGRADED");
        for r in &mut answers {
            r.reasoning = Some(100)
        }
        let g = ladder::score(&calls, &answers, None);
        assert_eq!(g.details["flat"], true);
        assert_ne!(g.status, "PASS");
    }
}
#[test]
fn needle_depths_and_truncation() {
    let mut q = request(Kind::Niah);
    q.context = Some(1000);
    let calls = checks::niah(&mut ChaCha8Rng::seed_from_u64(42), &q);
    let keys = &calls[0].meta["keys"];
    for (k, depth, diag) in [
        ("KEY_A", 100, "head-crop"),
        ("KEY_B", 500, "middle-drop"),
        ("KEY_C", 900, "tail-crop"),
    ] {
        let prefix = calls[0].prompt.split(k).next().unwrap();
        assert!(prefix.split_whitespace().count().abs_diff(depth) < 4);
        let mut missing = keys.clone();
        missing.as_object_mut().unwrap().remove(k);
        let g = checks::recall(
            &calls,
            &[Reply {
                text: missing.to_string(),
                usage: Usage {
                    input: 200,
                    output: 42,
                },
                ..response()
            }],
        );
        assert_eq!(g.score, 67);
        assert_eq!(
            g.details["cases"][0]["diagnostics"],
            json!([diag, "reported-truncation"])
        );
    }
    let g = checks::recall(
        &calls,
        &[Reply {
            status: 413,
            ..response()
        }],
    );
    assert_eq!(g.details["cases"][0]["diagnostics"][0], "capacity-error");
    q.tier = Tier::Deep;
    assert_eq!(
        checks::niah(&mut ChaCha8Rng::seed_from_u64(1), &q)
            .iter()
            .map(|c| c.meta["tokens"].clone())
            .collect::<Vec<_>>(),
        [16384, 65536, 131072]
    );
}
#[test]
fn cache_prefix_and_invalidation() {
    let calls = checks::cache(&mut ChaCha8Rng::seed_from_u64(11), 4096);
    for i in [1, 3] {
        assert_eq!(calls[0].prompt, calls[i].prompt)
    }
    assert_ne!(calls[0].prompt, calls[2].prompt);
    assert!(calls[0].prompt.split_whitespace().count() > 4096);
    let mut answers = [0, 4096, 0, 4096].map(|cached| Reply {
        cached,
        first_ms: if cached > 0 { 5. } else { 80. },
        usage: Usage {
            input: 4400,
            output: 1,
        },
        ..response()
    });
    assert_eq!(checks::cache_score(&calls, &answers).score, 100);
    answers[2].cached = 4096;
    assert_eq!(checks::cache_score(&calls, &answers).score, 80);
}
#[test]
fn strict_schema_signature_and_exclusions() {
    let c = checks::fidelity(&mut ChaCha8Rng::seed_from_u64(12), Protocol::Anthropic);
    let mut answers = c
        .iter()
        .map(|call| Reply {
            text: call.meta["answer"].as_str().unwrap_or_default().into(),
            usage: Usage {
                input: 20 + call.meta["prefix"].as_u64().unwrap_or(0),
                output: 5,
            },
            ..response()
        })
        .collect::<Vec<_>>();
    let meta = &c[2].meta;
    let tool = json!({"name":meta["name"],"id":"123","idMatches":true,"input":{"code":meta["code"],"item":{"n":meta["min"]}}});
    answers[2].tool = Some(tool.clone());
    assert_eq!(checks::fidelity_score(&c, &answers).score, 100);
    for (ptr, value) in [
        ("/id", json!("")),
        ("/idMatches", json!(false)),
        ("/input/code", json!("invalid")),
        ("/input/item/n", json!(999)),
        ("/input/item", json!({"n":4,"other":2})),
    ] {
        let mut invalid = tool.clone();
        *invalid.pointer_mut(ptr).unwrap() = value;
        answers[2].tool = Some(invalid);
        assert_eq!(checks::fidelity_score(&c, &answers).score, 70);
    }
    answers[2].unsupported = true;
    answers[3].status = 400;
    assert_eq!(checks::fidelity_score(&c, &answers).details["coverage"], 40);
    answers[3].invalid_signature = true;
    assert_eq!(
        checks::fidelity_score(&c, &answers).details["signature"],
        "INVALID"
    );
}
#[test]
fn differential_thresholds_and_bayes() {
    let cfg = crate::config::parse_config("{}").unwrap();
    let q = request(Kind::Fpd);
    let t = q.target(&cfg).unwrap();
    let calls = q.probe.build(&q, &t);
    for (scale, expected) in [(100, "PASS"), (115, "DEGRADED"), (130, "FAIL")] {
        let answers = calls
            .iter()
            .enumerate()
            .map(|(i, c)| Reply {
                usage: Usage {
                    input: 50 + i as u64 % 2 * c.meta["o"].as_u64().unwrap() * scale / 100,
                    output: 32,
                },
                text: "red ".repeat(32),
                ..response()
            })
            .collect::<Vec<_>>();
        let grade = checks::differential(&calls, &answers, &t, false);
        assert_eq!(grade.status, expected);
        if scale == 100 {
            assert!(grade.details["posterior"]["o200k"].as_f64().unwrap() > 0.99)
        }
    }
}
#[test]
fn svg_geometry_and_allowlist() {
    let raw = r##"<svg viewBox="0 0 500 360" onload="alert(1)">
<script>alert(1)</script><foreignObject><circle r="90"/></foreignObject>
<image href="https://external"/><g transform="translate(0,10)">
<circle cx="130" cy="250" r="60" onclick="evil" fill="url(https://external)" />
<path d="M 430 250 A 60 60 0 1 0 310 250 A 60 60 0 1 0 430 250 Z"/>
<path d="M130 250 L210 165 L370 250 Z" stroke="#112233"/>
<ellipse cx="230" cy="120" rx="78" ry="45"/>
<circle cx="292" cy="57" r="29"/>
<polygon points="312,48 409,58 315,72" fill="#ffcc33"/>
<ellipse cx="354" cy="76" rx="42" ry="15"/>
</g></svg>"##;
    let c = Call::new(String::new(), 10, Value::Null);
    let g = pelican::score(
        &[c],
        &[Reply {
            text: raw.into(),
            ..response()
        }],
    );
    let bars = &g.details["breakdown"];
    assert_eq!(bars["wheels"], 15, "{bars}");
    assert_eq!(bars["anatomy"], 20);
    assert_eq!(bars["frame"], 10);
    let safe = g.safe.unwrap();
    for bad in [
        "script",
        "onload",
        "onclick",
        "href",
        "foreignObject",
        "external",
        "alert",
        "evil",
    ] {
        assert!(!safe.contains(bad))
    }
    for invalid in [
        "<!DOCTYPE svg [<!ENTITY a 'x'>]><svg/>".into(),
        "<svg><path d='M1 2 L'/></svg>".into(),
        "<svg><g>".into(),
        format!("<svg>{}</svg>", "<g/>".repeat(2000)),
        format!("<svg><path d='M0 0 {}'/></svg>", "L2 2 ".repeat(20000)),
        "x".repeat(262145),
    ] {
        let g = pelican::score(
            &[Call::new(String::new(), 1, Value::Null)],
            &[Reply {
                text: invalid,
                ..response()
            }],
        );
        assert_eq!(g.score, 0);
    }
}
