use super::*;
use crate::detector::median;

fn problem(r: &mut ChaCha8Rng, n: usize) -> (String, String) {
    match n % 3 {
        0 => {
            let mut state = r.random_range(1u32..997);
            let mut prompt =
                format!("Start at {state}. For each (a,b) in order set x=(x*a+b) mod 997. Pairs:");
            for _ in 0..12 {
                let (a, b) = (r.random_range(2..37), r.random_range(0..200));
                state = (state * a + b) % 997;
                prompt.push_str(&format!(" ({a},{b})"));
            }
            (prompt, state.to_string())
        }
        1 => {
            let mut order = *b"ABCDEFGH";
            order.shuffle(r);
            let mut edges = order.windows(2).map(|p| (p[0], p[1])).collect::<Vec<_>>();
            edges.shuffle(r);
            let constraints = edges
                .iter()
                .map(|&(a, b)| format!("{} before {}", a as char, b as char))
                .collect::<Vec<_>>()
                .join(", ");
            let mut answer = String::new();
            while answer.len() < order.len() {
                let next = (b'A'..=b'H')
                    .find(|v| !answer.as_bytes().contains(v) && edges.iter().all(|e| e.1 != *v))
                    .unwrap();
                edges.retain(|e| e.0 != next);
                answer.push(next as char);
            }
            (
                format!("Order A through H without spaces: {constraints}."),
                answer,
            )
        }
        _ => {
            let mut edges = vec![];
            let mut prompt = "Minimum cost from 0 to 7. Directed edges (from,to,cost):".to_string();
            for i in 0..7 {
                for j in i + 1..=7 {
                    if j == i + 1 || r.random_bool(0.55) {
                        let w = r.random_range(1u32..80);
                        edges.push((i, j, w));
                        prompt.push_str(&format!(" ({i},{j},{w})"));
                    }
                }
            }
            let mut d = [u32::MAX; 8];
            d[0] = 0;
            for (i, j, w) in edges {
                d[j] = d[j].min(d[i] + w)
            }
            (prompt, d[7].to_string())
        }
    }
}
pub(super) fn build(r: &mut ChaCha8Rng, tier: Tier) -> Vec<Call> {
    let mut calls = vec![];
    for i in 0..match tier {
        Tier::Quick => 1,
        Tier::Standard => 3,
        Tier::Deep => 6,
    } {
        let (q, answer) = problem(r, i);
        let mut order = [0, 1, 2];
        order.shuffle(r);
        for level in order {
            let mut c = Call::new(
                format!("{q} Return only the final answer."),
                [1536, 4096, 9216][level],
                json!({"answer":answer,"problem":i}),
            );
            c.effort = Some(level);
            calls.push(c);
        }
    }
    calls
}
pub(super) fn score(c: &[Call], a: &[Reply], golden: Option<f64>) -> Grade {
    let mut depth: [Vec<f64>; 3] = Default::default();
    let mut latency: [Vec<f64>; 3] = Default::default();
    let mut correct = [0; 3];
    for (call, r) in c.iter().zip(a) {
        let i = call.effort.unwrap();
        depth[i].push(r.reasoning.unwrap_or(0) as f64);
        latency[i].push(r.ms);
        correct[i] += usize::from(r.ok() && call.meta["answer"] == r.text.trim());
    }
    let ratio = |x: f64, y: f64| x / y.max(1.);
    let med = depth.each_ref().map(|v| median(v).unwrap());
    let speed = latency.map(|v| median(&v).unwrap());
    let growth = ratio(med[2], med[0]);
    let pairs =
        |a: [f64; 3]| ((a[0] < a[1]) as u8 + (a[1] < a[2]) as u8 + (a[0] < a[2]) as u8) as f64 / 3.;
    let accuracy = correct.iter().sum::<usize>() as f64 / a.len() as f64;
    let dropped = golden.is_some_and(|n| n > 0. && med[2] <= 0.5 * n);
    let regression = correct[2] < correct[0].max(correct[1]);
    let points = 40. * ((growth - 1.) / 0.5).clamp(0., 1.)
        + 25. * pairs(med)
        + 25. * accuracy
        + 10. * pairs(speed);
    let mut g = Grade::new(
        points,
        json!({"medianReasoning":med,"medianLatencyMs":speed,"ratio":growth,"accuracy":accuracy,"correct":correct,"flat":growth<1.15,"highAccuracyDrop":regression,"goldenHigh":golden,"goldenDrop":dropped}),
    );
    if dropped || growth < 0.8 || a.iter().any(|r| !r.ok()) {
        g.status = "FAIL"
    } else if (growth < 1.15 || regression || pairs(med) < 1.) && g.status == "PASS" {
        g.status = "DEGRADED"
    }
    g
}
