use super::*;
use crate::{config, storage, types::AlertType, verify_fpd};
use rusqlite::{Connection, params};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

const SUITE: [Kind; 7] = [
    Kind::Fpd,
    Kind::Ladder,
    Kind::Pelican,
    Kind::Niah,
    Kind::Cache,
    Kind::Fidelity,
    Kind::Billing,
];
impl Kind {
    fn rule(self) -> AlertType {
        match self {
            Self::Fpd => AlertType::ProbeFpd,
            Self::Ladder => AlertType::ProbeLadder,
            Self::Pelican => AlertType::ProbePelican,
            Self::Niah => AlertType::ProbeNiah,
            Self::Cache => AlertType::ProbeCache,
            Self::Fidelity => AlertType::ProbeFidelity,
            Self::Billing => AlertType::ProbeBilling,
            Self::Suite => unreachable!(),
        }
    }
}
pub struct ProbeRunner<'a> {
    cfg: &'a ServerConfig,
    req: &'a Request,
    target: Target<'a>,
    plan: Vec<(Kind, Vec<Call>)>,
    external: bool,
    pub bound: Usage,
    pub spent: Usage,
}
impl<'a> ProbeRunner<'a> {
    pub fn new(cfg: &'a ServerConfig, req: &'a Request) -> Result<Self> {
        let target = req.target(cfg)?;
        let kinds = if req.probe == Kind::Suite {
            &SUITE[..]
        } else {
            std::slice::from_ref(&req.probe)
        };
        let mut plan = vec![];
        let mut bound = Usage::default();
        for k in kinds {
            let calls = k.build(req, &target);
            bound.add(k.estimate(&calls));
            plan.push((k.kind(), calls));
        }
        let external = kinds.contains(&Kind::Fpd)
            && target.protocol != Protocol::Gemini
            && verify_fpd::available(cfg);
        if external {
            bound.add(verify_fpd::PROBE_LIMIT)
        }
        Ok(Self {
            cfg,
            req,
            target,
            plan,
            external,
            bound,
            spent: Usage::default(),
        })
    }
    pub fn cost(&self, u: Usage) -> f64 {
        self.target.cost(u)
    }
    pub fn estimate(&self) -> Value {
        json!({"calls":self.plan.iter().map(|(_,v)|v.len()).sum::<usize>(),"externalFpd":self.external,"usage":self.bound,"tokens":self.bound.total(),"cost":self.cost(self.bound),"model":self.target.model,"protocol":self.target.protocol,"generatorVersion":VERSION})
    }
    fn golden(&self, db: &Connection) -> Result<Option<f64>> {
        let model = crate::identity::canonical(&self.target.model);
        let bases = storage::values(
            db,
            "SELECT payload FROM golden_baselines WHERE active=1 AND json_valid(bucket) AND json_extract(bucket,'$[0]') IS ? AND json_extract(bucket,'$[1]')=? AND json_extract(bucket,'$[2]')=? AND json_extract(bucket,'$[3]') IN ('high','enabled') ORDER BY id DESC",
            params![
                self.target.channel.map(|c| &c.slug),
                model,
                json!(self.target.protocol).as_str()
            ],
        )?;
        for v in bases {
            let b: crate::detector::Live = serde_json::from_value(v)?;
            let metrics = b.summary();
            if let Some(&n) = metrics.get("reasoningTokens") {
                return Ok(Some(n));
            }
            if self.target.protocol == Protocol::Anthropic
                && let Some(&chars) = metrics.get("thinking")
                && chars > 0.
            {
                return Ok(Some(chars / 4.));
            }
        }
        Ok(None)
    }
    fn budget_exceeded(&self, day: &str) -> Result<bool> {
        let db = storage::open()?;
        let (reserved_tokens, reserved_cost): (i64, f64) = db.query_row(
            "SELECT tokens, cost FROM probe_budget WHERE day=?",
            [day],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let projected_tokens =
            reserved_tokens - self.bound.total() as i64 + self.spent.total() as i64;
        let projected_cost =
            (reserved_cost - self.cost(self.bound) + self.cost(self.spent)).max(0.0);
        Ok(projected_tokens > self.cfg.probes.daily_tokens as i64
            || projected_cost > self.cfg.probes.daily_cost)
    }
    pub async fn execute(
        &mut self,
        id: i64,
        day: &str,
        cancel: CancellationToken,
    ) -> Result<Vec<Value>> {
        let timeout = Duration::from_secs(self.cfg.probes.timeout_seconds);
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let key = self.target.key()?;
        let mut results = vec![];
        let mut attempts = 0;
        let mut failures = 0;
        for (kind, calls) in &self.plan {
            let mut replies = vec![];
            for (i, call) in calls.iter().enumerate() {
                if call.replay && !transport::replayable(replies.last().unwrap()) {
                    replies.push(Reply::default());
                    continue;
                }
                if attempts > 0 && self.budget_exceeded(day)? {
                    anyhow::bail!("daily probe budget exceeded");
                }
                let before = self.spent;
                self.spent.add(call.bound());
                let response = tokio::select! {
                    biased;
                    _=cancel.cancelled()=>anyhow::bail!("cancelled"),
                    response=transport::send(&client,&self.target,&key,call,replies.last())=>response
                };
                attempts += 1;
                let response = match response {
                    Ok(r) => r,
                    Err(e) => {
                        self.availability(id, attempts, failures + 1)?;
                        return Err(e);
                    }
                };
                failures += u32::from(response.status >= 500 || response.status == 429);
                let mut used = response.usage;
                if !response.has_input {
                    used.input = call.bound().input
                }
                if !response.has_output {
                    used.output = call.max
                }
                self.spent = before;
                self.spent.add(used);
                let over_estimate = used.input > call.bound().input || used.output > call.max;
                let sample = json!({"probe":kind,"index":i,"http":response.status,"promptHash":blake3::hash(call.prompt.as_bytes()).to_hex().as_str(),
                    "usage":response.usage,"reservedOrUsed":used,"overEstimate":over_estimate,"cached":response.cached,"reasoning":response.reasoning,
                    "latencyMs":response.ms,"ttftMs":response.first_ms,"effort":call.effort,"stage":call.meta["stage"]});
                storage::open()?.execute(
                    "INSERT INTO probe_samples(run_id,payload) VALUES(?,?)",
                    params![id, sample.to_string()],
                )?;
                replies.push(response);
            }
            let golden = if *kind == Kind::Ladder {
                self.golden(&storage::open()?)?
            } else {
                None
            };
            let mut grade = kind.score(calls, &replies, &self.target, golden);
            if *kind == Kind::Fpd {
                grade.details["behavioral"] = json!("UNAVAILABLE");
                if self.external {
                    let before = self.spent;
                    self.spent.add(verify_fpd::PROBE_LIMIT);
                    let provider = match self.target.protocol {
                        Protocol::Anthropic => Provider::CcAws,
                        Protocol::Chat => Provider::GrokRelay,
                        _ => Provider::CodexRelay,
                    };
                    let result = tokio::select! {
                        _=cancel.cancelled()=>anyhow::bail!("cancelled"),
                        r=tokio::time::timeout(timeout,verify_fpd::bounded(self.cfg,provider,&self.target.model,self.req.tokenizer,self.target.channel,&client,&key))=>r
                    };
                    match result {
                        Ok(Ok((record, usage))) => {
                            self.spent = before;
                            self.spent.add(usage);
                            grade.details["behavioral"] = json!(record.verdict);
                            grade.details["externalUsage"] = json!(usage);
                            if record.suspected_swap {
                                grade.score = 0;
                                grade.status = "FAIL"
                            }
                        }
                        Ok(Err(e)) => eprintln!("behavioral FPD: {e:#}"),
                        Err(_) => grade.details["behavioral"] = json!("TIMEOUT"),
                    }
                }
            }
            if *kind != Kind::Fidelity && replies.iter().any(|r| !r.ok()) {
                grade.status = "FAIL"
            }
            let mut db = storage::open()?;
            let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let mut value = json!({"probe":kind,"score":grade.score,"status":grade.status,"details":grade.details});
            if *kind == Kind::Pelican {
                value["artifactId"] = json!(pelican::archive(
                    &tx,
                    id,
                    &replies[0].text,
                    &grade,
                    &config::now()
                )?);
            }
            storage::probe_result(
                &tx,
                self.cfg,
                id,
                &self.req.channel,
                &self.target.model,
                kind.rule(),
                &grade,
            )?;
            results.push(value);
            tx.execute(
                "UPDATE probe_runs SET payload=json_set(payload,'$.results',json(?)) WHERE id=?",
                params![json!(results).to_string(), id],
            )?;
            tx.commit()?;
        }
        self.availability(id, attempts, failures)?;
        Ok(results)
    }
    fn availability(&self, id: i64, attempts: u32, failures: u32) -> Result<()> {
        let mut db = storage::open()?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut g = Grade::new(
            100. * f64::from(attempts - failures) / f64::from(attempts),
            json!({"attempts":attempts,"failures":failures}),
        );
        if failures > 0 && g.status == "PASS" {
            g.status = "DEGRADED"
        }
        storage::probe_result(
            &tx,
            self.cfg,
            id,
            &self.req.channel,
            &self.target.model,
            AlertType::ProbeAvailability,
            &g,
        )?;
        tx.commit()?;
        Ok(())
    }
}
