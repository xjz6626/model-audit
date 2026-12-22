use crate::types::{
    AlertType::{self, *},
    Audit,
    Severity::{self, *},
};
use serde_json::{Value, json};
use std::collections::BTreeMap;

const DIMENSIONS: [(&str, u32); 6] = [
    ("identity", 30),
    ("reasoning", 20),
    ("fidelity", 15),
    ("billing", 15),
    ("cache", 10),
    ("performance", 10),
];

fn group(rule: AlertType) -> (usize, &'static str) {
    match rule {
        ProbeFpd => (0, "identity"),
        ProbeLadder => (1, "depth"),
        ProbePelican | ProbeNiah | ProbeFidelity => (2, "probe"),
        ProbeBilling => (3, "billing"),
        ProbeCache => (4, "cache"),
        ModelMismatch | FpdDegradation => (0, "identity"),
        ReasoningDropped | ReasoningShrinking | ThinkingShrinking => (1, "depth"),
        SignatureMissing | SignatureFormat => (2, "signature"),
        HeaderShift | IdPrefixShift | ErrorSchemaShift => (2, "origin"),
        BillingDrop => (3, "billing"),
        CacheCollapse => (4, "cache"),
        Availability | ProbeAvailability => (5, "availability"),
        TtftDrift | TpsAnomalyFast | TpsAnomalySlow | SseCadenceShift => (5, "speed"),
        Quota5hHigh | Quota7dHigh => (5, "quota"),
    }
}

pub fn score(
    r: &Audit,
    active: impl IntoIterator<Item = (AlertType, Severity, i64)>,
    probes: impl IntoIterator<Item = (AlertType, f64, i64)>,
) -> Value {
    let mut covered = [
        r.returned_model.is_some() && r.requested_model.is_some(),
        r.reasoning_tokens.is_some() || r.thinking_blocks > 0 || r.requested_thinking == Some(true),
        r.signature_kind.is_some() || r.response_id.is_some() || !r.headers_fingerprint.is_empty(),
        r.output_tokens.is_some() && r.visible_text_bytes > 0,
        r.cached_input_tokens.is_some(),
        r.ttft_any_ms.is_some() || r.total_ms > 0 || r.error_schema.is_some(),
    ];
    let mut penalties = BTreeMap::new();
    let mut confirmed = false;
    for (kind, level, age_seconds) in active {
        if matches!(kind, Quota5hHigh | Quota7dHigh) {
            continue;
        }
        let freshness = 2f64.powf(-age_seconds.max(0) as f64 / 3600.);
        let (dim, corr) = group(kind);
        covered[dim] = true;
        let severity = match level {
            Low => 0.2,
            Medium => 0.5,
            High => 0.8,
            Critical => 1.,
            Recovery => 0.,
        };
        let confidence = match kind {
            ModelMismatch | SignatureFormat | Availability => 1.,
            _ => 0.8,
        };
        confirmed |= kind == ModelMismatch && level == Critical;
        let p = penalties.entry((dim, corr)).or_insert(0f64);
        *p = p.max(severity * confidence * freshness);
    }
    for (kind, points, age) in probes {
        if matches!(kind, Quota5hHigh | Quota7dHigh) {
            continue;
        }
        let (dim, corr) = group(kind);
        covered[dim] = true;
        let p = penalties.entry((dim, corr)).or_insert(0.);
        *p = p.max((1. - points / 100.) * 2f64.powf(-age.max(0) as f64 / 3600.));
    }
    let mut dims = json!({});
    let mut coverage = 0;
    let mut total = 0.;
    for (i, (name, weight)) in DIMENSIONS.iter().enumerate() {
        if covered[i] {
            let penalty: f64 = penalties
                .iter()
                .filter(|((d, _), _)| *d == i)
                .map(|(_, p)| p)
                .sum();
            let points = (1. - penalty).max(0.) * 100.;
            dims[name] = json!(points.round());
            coverage += weight;
            total += points * (*weight as f64);
        } else {
            dims[name] = Value::Null;
        }
    }
    let score = (total / coverage.max(1) as f64)
        .round()
        .min(if confirmed { 29. } else { 100. });
    json!({"score":score as u32,"dimensions":dims,"coverage":coverage,"status":if coverage<60{"INSUFFICIENT_DATA"}else if score<60.{"CRITICAL"}else if score<90.{"DEGRADED"}else{"HEALTHY"}})
}

#[test]
fn coverage_cap_and_correlation() {
    use crate::types::Alert;
    let score = |r: &Audit, age| score(r, r.alerts.iter().map(|a| (a.kind, a.severity, age)), []);
    let mut r = Audit::default();
    assert_eq!(score(&r, 0)["status"], "INSUFFICIENT_DATA");
    r.requested_model = Some("gpt".into());
    r.returned_model = Some("gpt".into());
    r.reasoning_tokens = Some(50);
    r.response_id = Some("id".into());
    r.output_tokens = Some(80);
    r.visible_text_bytes = 60;
    r.cached_input_tokens = Some(10);
    r.total_ms = 300;
    let healthy = score(&r, 0);
    assert_eq!(healthy["dimensions"].as_object().unwrap().len(), 6);
    assert_eq!(healthy["coverage"], 100);
    assert_eq!(healthy["score"], 100);
    r.alerts
        .push(Alert::new(ReasoningShrinking, High, String::new()));
    let once = score(&r, 0);
    r.alerts
        .push(Alert::new(ThinkingShrinking, High, String::new()));
    assert_eq!(score(&r, 0), once);
    assert!(score(&r, 3600)["score"].as_u64() > once["score"].as_u64());
    r.alerts
        .push(Alert::new(ModelMismatch, Critical, String::new()));
    assert_eq!(score(&r, 0)["score"], 29);
}

#[test]
fn quotas_leave_score_and_coverage_unchanged() {
    let r = Audit::default();
    assert_eq!(
        score(&r, [], []),
        score(
            &r,
            [(Quota5hHigh, High, 0), (Quota7dHigh, Critical, 0)],
            [(Quota7dHigh, 0., 0)]
        )
    );
}
