use super::*;
use crate::{config, scheduler::blocking, storage, types::AlertType, verify_fpd};
use rusqlite::{Connection, ErrorCode, params};
use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};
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
// Callers enforce the configured deadline. The client limit only backs up detached requests.
fn http_client() -> Result<reqwest::Client> {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    if let Some(client) = CLIENT.get() {
        return Ok(client.clone());
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3600))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    Ok(CLIENT.get_or_init(|| client).clone())
}
fn golden(
    db: &Connection,
    channel: Option<&str>,
    model: &str,
    protocol: Protocol,
) -> Result<Option<f64>> {
    let mut stmt = db.prepare(
        "SELECT id,payload FROM golden_baselines WHERE active=1 AND json_valid(bucket) AND json_extract(bucket,'$[0]') IS ? AND json_extract(bucket,'$[1]')=? AND json_extract(bucket,'$[2]')=? AND json_extract(bucket,'$[3]') IN ('high','enabled') ORDER BY id DESC LIMIT 20",
    )?;
    let rows = stmt.query_map(params![channel, model, json!(protocol).as_str()], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
    })?;
    for row in rows {
        let (id, payload) = row?;
        let baseline: crate::detector::Live = match serde_json::from_str(&payload) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("golden baseline {id} skipped: {e}");
                continue;
            }
        };
        let metrics = baseline.summary();
        if let Some(&n) = metrics.get("reasoningTokens") {
            return Ok(Some(n));
        }
        if protocol == Protocol::Anthropic
            && let Some(&chars) = metrics.get("thinking")
            && chars > 0.
        {
            return Ok(Some(chars / 4.));
        }
    }
    Ok(None)
}
fn locked(e: &anyhow::Error) -> bool {
    matches!(
        e.downcast_ref::<rusqlite::Error>()
            .and_then(rusqlite::Error::sqlite_error_code),
        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
    )
}
// Runs on a blocking thread. The call is already paid for, so outlast a brief lock.
fn save_sample(id: i64, sample: &str) -> Result<()> {
    let insert = || -> Result<()> {
        storage::open()?.execute(
            "INSERT INTO probe_samples(run_id,payload) VALUES(?,?)",
            params![id, sample],
        )?;
        Ok(())
    };
    for ms in [100, 200, 400] {
        match insert() {
            Err(e) if locked(&e) => std::thread::sleep(Duration::from_millis(ms)),
            done => return done,
        }
    }
    insert()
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
    async fn load_golden(&self) -> Result<Option<f64>> {
        if !self.plan.iter().any(|(kind, _)| *kind == Kind::Ladder) {
            return Ok(None);
        }
        let channel = self.target.channel.map(|c| c.slug.clone());
        let model = self.target.model.clone();
        let protocol = self.target.protocol;
        blocking(move || {
            let model = crate::identity::canonical(&model);
            golden(&storage::open()?, channel.as_deref(), &model, protocol)
        })
        .await
    }
    async fn budget_exceeded(&self, day: &str, next: Usage) -> Result<bool> {
        let day = day.to_owned();
        let (reserved_tokens, reserved_cost): (i64, f64) = blocking(move || {
            Ok(storage::open()?.query_row(
                "SELECT tokens, cost FROM probe_budget WHERE day=?",
                [day],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?)
        })
        .await?;
        let mut projected = self.spent;
        projected.add(next);
        let projected_tokens =
            reserved_tokens - self.bound.total() as i64 + projected.total() as i64;
        // Subtract the costs first so a run within its reservation cannot exceed it by rounding.
        let projected_cost = reserved_cost + (self.cost(projected) - self.cost(self.bound));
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
        let client = http_client()?;
        let key = self.target.key()?;
        let shared = Arc::new(self.cfg.clone());
        let golden = self.load_golden().await?;
        let mut results = vec![];
        let mut attempts = 0;
        let mut failures = 0;
        for (kind, calls) in &self.plan {
            let kind = *kind;
            let mut replies = vec![];
            for (i, call) in calls.iter().enumerate() {
                if call.replay && !replies.last().is_some_and(transport::replayable) {
                    replies.push(Reply::default());
                    continue;
                }
                if self.budget_exceeded(day, call.bound()).await? {
                    anyhow::bail!("daily probe budget exceeded");
                }
                let before = self.spent;
                self.spent.add(call.bound());
                let response = tokio::select! {
                    biased;
                    _=cancel.cancelled()=>anyhow::bail!("cancelled"),
                    response=tokio::time::timeout(timeout,transport::send(&client,&self.target,&key,call,replies.last()))=>response
                };
                attempts += 1;
                let response = match response.unwrap_or_else(|e| Err(e.into())) {
                    Ok(r) => r,
                    Err(e) => {
                        self.availability(&shared, id, attempts, failures + 1)
                            .await?;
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
                blocking(move || save_sample(id, &sample.to_string())).await?;
                replies.push(response);
            }
            let mut grade = kind.score(calls, &replies, &self.target, golden);
            if kind == Kind::Fpd {
                grade.details["behavioral"] = json!("UNAVAILABLE");
                if self.external
                    && (replies.iter().any(|r| !r.ok())
                        || self.budget_exceeded(day, verify_fpd::PROBE_LIMIT).await?)
                {
                    grade.details["behavioral"] = json!("SKIPPED");
                } else if self.external {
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
                        Ok(Err(e)) => {
                            grade.details["behavioral"] = json!("ERROR");
                            eprintln!(
                                "behavioral FPD: {}",
                                config::redact(&format!("{e:#}"), &key)
                            )
                        }
                        Err(_) => grade.details["behavioral"] = json!("TIMEOUT"),
                    }
                }
                if grade.status == "PASS"
                    && matches!(
                        grade.details["behavioral"].as_str(),
                        Some("SKIPPED" | "ERROR" | "TIMEOUT")
                    )
                {
                    grade.status = "INCONCLUSIVE"
                }
            }
            if kind != Kind::Fidelity && replies.iter().any(|r| !r.ok()) {
                grade.status = "FAIL"
            }
            let cfg = shared.clone();
            let channel = self.req.channel.clone();
            let model = self.target.model.clone();
            results = blocking(move || {
                let mut db = storage::open()?;
                let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let mut value = json!({"probe":kind,"score":grade.score,"status":grade.status,"details":grade.details});
                if kind == Kind::Pelican {
                    value["artifactId"] = json!(pelican::archive(
                        &tx,
                        id,
                        replies.first().map_or("", |r| &r.text),
                        &grade,
                        &config::now()
                    )?);
                }
                storage::probe_result(&tx, &cfg, id, &channel, &model, kind.rule(), &grade)?;
                results.push(value);
                tx.execute(
                    "UPDATE probe_runs SET payload=json_set(payload,'$.results',json(?)) WHERE id=?",
                    params![json!(results).to_string(), id],
                )?;
                tx.commit()?;
                Ok(results)
            })
            .await?;
        }
        self.availability(&shared, id, attempts, failures).await?;
        Ok(results)
    }
    async fn availability(
        &self,
        cfg: &Arc<ServerConfig>,
        id: i64,
        attempts: u32,
        failures: u32,
    ) -> Result<()> {
        if attempts == 0 {
            return Ok(());
        }
        let mut g = Grade::new(
            100. * f64::from(attempts - failures) / f64::from(attempts),
            json!({"attempts":attempts,"failures":failures}),
        );
        if failures > 0 && g.status == "PASS" {
            g.status = "DEGRADED"
        }
        let cfg = cfg.clone();
        let channel = self.req.channel.clone();
        let model = self.target.model.clone();
        blocking(move || {
            let mut db = storage::open()?;
            let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let rule = AlertType::ProbeAvailability;
            storage::probe_result(&tx, &cfg, id, &channel, &model, rule, &g)?;
            tx.commit()?;
            Ok(())
        })
        .await
    }
}
