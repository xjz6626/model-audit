use super::*;

fn words(r: &mut ChaCha8Rng, out: &mut String, n: usize) {
    const WORDS: [&str; 16] = [
        "red", "green", "blue", "black", "cat", "dog", "book", "pen", "train", "rock", "sun",
        "tree", "fox", "sky", "boat", "moon",
    ];
    for _ in 0..n {
        out.push(' ');
        out.push_str(WORDS[r.random_range(0..16)])
    }
}
pub(super) fn niah(r: &mut ChaCha8Rng, q: &Request) -> Vec<Call> {
    let sizes = match q.tier {
        Tier::Quick => vec![q.context.unwrap_or(16384)],
        Tier::Standard => vec![16384, 65536],
        Tier::Deep => vec![16384, 65536, 131072],
    };
    sizes.into_iter().map(|n|{
        let mut prompt=String::with_capacity(n*5);
        let mut keys=json!({});
        let mut cursor=0;
        for (key,p) in [("KEY_A",1),("KEY_B",5),("KEY_C",9)]{
            let end=n*p/10;
            words(r,&mut prompt,end-cursor);
            cursor=end;
            let value=format!("{key}-{:016x}",r.random::<u64>());
            keys[key]=json!(value);
            prompt.push_str(&format!("\n{key}={value}\n"));
        }
        words(r,&mut prompt,n-cursor);
        prompt.push_str("\nRecover KEY_A, KEY_B, KEY_C. Return only a JSON object with these three keys and their exact string values.");
        Call::new(prompt,256,json!({"keys":keys,"tokens":n}))
    }).collect()
}
pub(super) fn recall(c: &[Call], a: &[Reply]) -> Grade {
    let mut count = 0;
    let mut flagged = false;
    let mut cases = vec![];
    for (call, r) in c.iter().zip(a) {
        let obj = serde_json::from_str::<Value>(&r.text).ok().filter(|v| {
            v.as_object()
                .is_some_and(|o| o.keys().all(|k| call.meta["keys"].get(k).is_some()))
        });
        let hits = ["KEY_A", "KEY_B", "KEY_C"]
            .map(|k| obj.as_ref().is_some_and(|v| v[k] == call.meta["keys"][k]));
        let ratio = r.usage.input as f64 / call.meta["tokens"].as_f64().unwrap();
        let mut issues = vec![];
        if !r.ok() {
            issues.push(if matches!(r.status, 400 | 413 | 422) {
                "capacity-error"
            } else {
                "http-error"
            });
        } else {
            for (hit, label) in hits.iter().zip(["head-crop", "middle-drop", "tail-crop"]) {
                if *hit { count += 1 } else { issues.push(label) }
            }
            if r.has_input && ratio < 0.9 {
                issues.push("reported-truncation");
                flagged = true
            }
        }
        cases.push(json!({"context":call.meta["tokens"],"matches":hits,"diagnostics":issues,"reportedRatio":r.has_input.then_some(ratio)}));
    }
    let mut grade = Grade::new(
        100. * count as f64 / (3 * a.len()) as f64,
        json!({"cases":cases}),
    );
    if flagged && grade.status == "PASS" {
        grade.status = "DEGRADED"
    }
    grade
}
pub(super) fn cache(r: &mut ChaCha8Rng, min: usize) -> Vec<Call> {
    let n = 2304.max(min + 256);
    let mut prefix = format!("Sample {:016x}", r.random::<u64>());
    words(r, &mut prefix, n);
    prefix.push_str("\nReply only OK.");
    ["COLD", "HIT", "INVALIDATED", "REUSE"]
        .map(|stage| {
            let mut c = Call::new(
                if stage == "INVALIDATED" {
                    format!("Changed {prefix}")
                } else {
                    prefix.clone()
                },
                64,
                json!({"stage":stage,"prefix":n}),
            );
            c.cache = true;
            c
        })
        .into()
}
pub(super) fn cache_score(c: &[Call], a: &[Reply]) -> Grade {
    let n = c[0].meta["prefix"].as_u64().unwrap();
    let read = a.iter().map(|r| r.cached).collect::<Vec<_>>();
    let hit = read[1] >= read[0] + n / 2 && read[3] >= n / 2;
    let invalid = hit && read[2] < read[1] / 4;
    let consistent = a.iter().all(|r| {
        r.has_input && r.cached <= r.usage.input && r.usage.input.abs_diff(a[0].usage.input) <= 16
    });
    let faster = hit && a[1].first_ms + a[3].first_ms < 2. * a[0].first_ms;
    let score = 45 * u32::from(hit)
        + 25 * u32::from(consistent)
        + 20 * u32::from(invalid)
        + 10 * u32::from(faster);
    Grade::new(
        score as f64,
        json!({"read":read,"hit":hit,"billingConsistent":consistent,"invalidation":invalid,"faster":faster}),
    )
}

pub(super) fn fidelity(r: &mut ChaCha8Rng, p: Protocol) -> Vec<Call> {
    let nonce = format!("{:08x}", r.random::<u32>());
    let answer = format!("OK-{nonce}");
    let mut calls = vec![];
    for n in [0, 256] {
        let mut prompt = String::new();
        words(r, &mut prompt, n);
        prompt.push_str(&format!(
            "\nReturn exactly {answer} with no punctuation added."
        ));
        calls.push(Call::new(prompt, 64, json!({"answer":answer,"prefix":n})));
    }
    let min = r.random_range(10..80);
    let name = format!("record_{nonce}");
    let schema = json!({"name":name,"strict":true,"parameters":{
        "type":"object","required":["code","item"],"additionalProperties":false,
        "properties":{"code":{"type":"string","enum":[nonce,"alternate"]},"item":{"type":"object","required":["n"],"additionalProperties":false,
        "properties":{"n":{"type":"integer","minimum":min,"maximum":min+4}}}}}});
    let mut c = Call::new(
        format!(
            "Call {name} once with code {nonce} and item.n = {min}. After the tool result, reply OK."
        ),
        if p == Protocol::Anthropic { 2048 } else { 256 },
        json!({"min":min,"code":nonce,"name":name,"gemini":p==Protocol::Gemini}),
    );
    c.tool = Some(schema);
    if p == Protocol::Anthropic {
        c.effort = Some(0);
        calls.push(Call {
            replay: false,
            prompt: c.prompt.clone(),
            tool: c.tool.clone(),
            meta: c.meta.clone(),
            ..c
        });
        c.replay = true;
    }
    calls.push(c);
    calls
}
fn valid_tool(c: &Call, t: &Value, needs_id: bool) -> bool {
    let args = &t["input"];
    let min = c.meta["min"].as_i64().unwrap();
    t["name"] == c.meta["name"]
        && t["idMatches"] == true
        && (!needs_id || t["id"].as_str().is_some_and(|id| !id.is_empty()))
        && args.as_object().is_some_and(|o| o.len() == 2)
        && args["code"] == c.meta["code"]
        && args["item"].as_object().is_some_and(|o| o.len() == 1)
        && args["item"]["n"]
            .as_i64()
            .is_some_and(|n| (min..=min + 4).contains(&n) && n == min)
}
pub(super) fn fidelity_score(c: &[Call], a: &[Reply]) -> Grade {
    let exact = a[..2]
        .iter()
        .all(|r| r.ok() && r.text == c[0].meta["answer"]);
    let delta = (a[1].has_input && a[0].has_input)
        .then(|| a[1].usage.input as i64 - a[0].usage.input as i64 - 256);
    let overhead = a[0].has_input.then(|| a[0].usage.input as i64 - 16);
    let mut covered = 25;
    let mut points = 25 * i32::from(exact);
    if let Some(d) = delta {
        covered += 15;
        if d.abs() <= 16 && overhead.unwrap() <= 32 {
            points += 15
        }
    }
    let tool = (!a[2].unsupported).then(|| {
        a[2].ok()
            && a[2]
                .tool
                .as_ref()
                .is_some_and(|v| valid_tool(&c[2], v, c[2].meta["gemini"] != true))
    });
    if let Some(ok) = tool {
        covered += 30;
        points += 30 * i32::from(ok)
    }
    let replay = match a.get(3) {
        Some(r) if r.ok() => {
            covered += 30;
            points += 30;
            "VALID"
        }
        Some(r) if r.invalid_signature => {
            covered += 30;
            "INVALID"
        }
        _ => "INCONCLUSIVE",
    };
    Grade::new(
        100. * points as f64 / covered as f64,
        json!({"exact":exact,"prefixDelta":delta,"fixedOverhead":overhead,"tool":tool,"signature":replay,"coverage":covered}),
    )
}

// Counts per repetition calibrated with encode_ordinary on both reference vocabularies.
const PAIRS: [(&str, &str, i64, i64); 4] = [
    ("ascii", " red cat blue dog", 4, 4),
    ("cjk", " 海洋鹈鹕骑车", 8, 14),
    ("json", " {\"n\":123},", 5, 5),
    ("whitespace", " \t\n   x", 3, 3),
];
pub(super) fn pairs(r: &mut ChaCha8Rng) -> Vec<Call> {
    let mut calls = vec![];
    for (class, unit, o, cl) in PAIRS {
        let nonce = r.random::<u32>();
        for n in [8, 104] {
            let prompt = format!(
                "Sample {nonce}:{}\nReturn exactly 32 copies of the word red separated by spaces.",
                unit.repeat(n)
            );
            calls.push(Call::new(
                prompt,
                96,
                json!({"class":class,"o":o*96,"cl":cl*96}),
            ));
        }
    }
    calls
}
fn output_len(s: &str, cl: bool) -> i64 {
    #[cfg(feature = "tiktoken-rs")]
    {
        let enc = if cl {
            tiktoken_rs::cl100k_base_singleton()
        } else {
            tiktoken_rs::o200k_base_singleton()
        };
        enc.encode_ordinary(s).len() as i64
    }
    #[cfg(not(feature = "tiktoken-rs"))]
    {
        let _ = cl;
        if s.split_whitespace().all(|word| word == "red") {
            s.split_whitespace().count() as i64
        } else {
            s.chars().count().div_ceil(4) as i64
        }
    }
}
pub(super) fn differential(c: &[Call], a: &[Reply], t: &Target, fpd: bool) -> Grade {
    let cl =
        t.model.starts_with("gpt-3.5") || t.model == "gpt-4" || t.model.starts_with("gpt-4-turbo");
    let mut posterior = [0f64; 3];
    let mut ratios = vec![];
    let mut output = vec![];
    let mut errors = vec![];
    let mut mismatch = false;
    let mut identities = vec![];
    let mut assess = |observed: i64, expected: i64| {
        let ratio = observed as f64 / expected as f64;
        if (observed - expected).abs() > 16 {
            errors.push((ratio - 1.).abs())
        }
        ratio
    };
    for (calls, pair) in c.as_chunks::<2>().0.iter().zip(a.as_chunks::<2>().0) {
        if pair.iter().all(|r| r.has_input && r.ok()) {
            let diff = pair[1].usage.input as i64 - pair[0].usage.input as i64;
            let meta = &calls[0].meta;
            let o = meta["o"].as_i64().unwrap();
            let old = meta["cl"].as_i64().unwrap();
            let expected = if cl { old } else { o };
            let ratio = assess(diff, expected);
            ratios.push(
                json!({"class":meta["class"],"ratio":ratio,"delta":diff,"expectedDelta":expected}),
            );
            // Equal priors, Gaussian token noise and a broad alternative for unknown tokenizers.
            for (i, mean) in [o, old, o].into_iter().enumerate() {
                let sigma = mean as f64 * if i == 2 { 0.6 } else { 0.08 };
                posterior[i] -= sigma.ln() + 0.5 * ((diff - mean) as f64 / sigma).powi(2);
            }
        }
    }
    for r in a {
        if !fpd && r.has_output && !r.text.is_empty() {
            let local = output_len(&r.text, cl);
            if local > 0 {
                output.push(assess(
                    r.usage.output.saturating_sub(r.reasoning.unwrap_or(0)) as i64,
                    local,
                ))
            }
        }
        if fpd && let Some(m) = &r.model {
            let verdict = crate::identity::resolve(
                &t.model,
                m,
                t.channel
                    .map(|c| &c.allowed_aliases)
                    .unwrap_or(&Default::default()),
            );
            mismatch |= verdict.mismatch();
            identities.push(format!("{verdict:?}"));
        }
    }
    let max = posterior.into_iter().fold(f64::NEG_INFINITY, f64::max);
    let weights = posterior.map(|p| (p - max).exp());
    let probs = weights.map(|w| w / weights.iter().sum::<f64>());
    let expected = probs[usize::from(cl)];
    let bad = errors.iter().filter(|&&x| x > 0.1 + f64::EPSILON).count();
    let fail = mismatch || errors.iter().any(|&x| x > 0.2 + f64::EPSILON);
    let mut g = Grade::new(
        if fail {
            20.
        } else if bad >= 2 || fpd && expected < 0.5 {
            70.
        } else {
            100.
        },
        json!({
            "input":ratios,"outputRatios":output,"identity":identities,"posterior":{"o200k":probs[0],"cl100k":probs[1],"other":probs[2]},"expected":if cl{"cl100k"}else{"o200k"}
        }),
    );
    if !fail && ratios.len() < 4 {
        g.status = "INCONCLUSIVE"
    }
    g
}
