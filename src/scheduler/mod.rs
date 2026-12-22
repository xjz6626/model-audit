use crate::{
    config,
    probes::{ProbeRunner, Request, Tier},
    storage,
    types::ServerConfig,
};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{fs::OpenOptions, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Settings {
    pub(crate) daily_tokens: u64,
    pub(crate) daily_cost: f64,
    pub input_per_million: f64,
    pub output_per_million: f64,
    pub timeout_seconds: u64,
    auto_paid: bool,
    auto_deep: bool,
    schedules: Vec<Schedule>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Schedule {
    every_seconds: u32,
    request: Request,
}
pub fn validate(cfg: &ServerConfig) -> Result<()> {
    let s = &cfg.probes;
    ensure!(
        s.daily_cost >= 0.
            && s.input_per_million >= 0.
            && s.output_per_million >= 0.
            && (1..=3600).contains(&s.timeout_seconds),
        "invalid probe budget or timeout"
    );
    for c in &cfg.channels {
        ensure!(
            c.min_cache_tokens.unwrap_or(0) <= 131072
                && c.input_per_million.unwrap_or(0.) >= 0.
                && c.output_per_million.unwrap_or(0.) >= 0.,
            "invalid cache size or price for {}",
            c.slug
        )
    }
    for schedule in &s.schedules {
        ensure!(schedule.every_seconds > 0, "invalid schedule interval");
        schedule.request.target(cfg)?;
    }
    Ok(())
}
pub(crate) fn eligible(cfg: &ServerConfig, q: &Request) -> Result<bool> {
    Ok((cfg.probes.auto_deep || q.tier != Tier::Deep)
        && (cfg.probes.auto_paid || q.target(cfg)?.channel.is_some_and(|c| c.free)))
}
pub(crate) fn enqueue(db: &Connection, cfg: &ServerConfig, q: &Request, kind: &str) -> Result<i64> {
    let target = q.target(cfg)?;
    let ts = config::now();
    let mut data = json!(q);
    data["model"] = json!(target.model);
    data["ts"] = json!(ts);
    data["status"] = json!("QUEUED");
    data["seedText"] = json!(q.seed.to_string());
    data["trigger"] = json!(kind);
    db.execute(
        "INSERT INTO probe_runs(ts,source,channel_slug,payload) VALUES(?,'active',?,?)",
        params![ts, q.channel, data.to_string()],
    )?;
    let id = db.last_insert_rowid();
    db.execute(
        "UPDATE probe_runs SET payload=json_set(payload,'$.runId',id) WHERE id=?",
        [id],
    )?;
    db.execute(
        "INSERT INTO scheduled_jobs(id,kind,next_run,payload) VALUES(?,?,unixepoch(),?)",
        params![id, kind, json!(q).to_string()],
    )?;
    Ok(id)
}
pub fn submit(db: &mut Connection, cfg: &ServerConfig, q: &Request, kind: &str) -> Result<i64> {
    let tx = db.transaction()?;
    let id = enqueue(&tx, cfg, q, kind)?;
    tx.commit()?;
    Ok(id)
}
pub fn detail(db: &Connection, id: i64) -> Result<Option<Value>> {
    let mut run = storage::values(
        db,
        "SELECT payload FROM probe_runs WHERE source='active' AND id=?",
        [id],
    )?
    .pop();
    if let Some(v) = &mut run {
        v["samples"] = json!(storage::values(
            db,
            "SELECT payload FROM probe_samples WHERE run_id=? ORDER BY id",
            [id]
        )?);
    }
    Ok(run)
}
pub fn cancel(db: &mut Connection, id: i64) -> Result<Option<Value>> {
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    tx.execute("UPDATE probe_runs SET payload=json_set(payload,'$.status',CASE json_extract(payload,'$.status') WHEN 'QUEUED' THEN 'CANCELLED' ELSE 'CANCELLING' END) WHERE id=? AND source='active' AND json_extract(payload,'$.status') IN ('QUEUED','RUNNING')",[id])?;
    tx.execute("DELETE FROM scheduled_jobs WHERE id=? AND id IN (SELECT id FROM probe_runs WHERE json_extract(payload,'$.status')='CANCELLED')",[id])?;
    tx.commit()?;
    detail(db, id)
}

fn update(db: &Connection, id: i64, status: &str, mut value: Value) -> Result<()> {
    value["status"] = json!(status);
    value["finishedAt"] = json!(config::now());
    db.execute(
        "UPDATE probe_runs SET payload=json_patch(payload,?) WHERE id=?",
        params![value.to_string(), id],
    )?;
    db.execute("DELETE FROM scheduled_jobs WHERE id=?", [id])?;
    Ok(())
}
fn reserve(cfg: &ServerConfig, id: i64, runner: &ProbeRunner) -> Result<Option<String>> {
    let mut db = storage::open()?;
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let day = config::now()[..10].to_owned();
    let tokens = runner.bound.total();
    let cost = runner.cost(runner.bound);
    if tx.execute("UPDATE probe_runs SET payload=json_set(payload,'$.status','RUNNING','$.estimate',json(?)) WHERE id=? AND json_extract(payload,'$.status')='QUEUED'",params![runner.estimate().to_string(),id])?==0{return Ok(None)}
    tx.execute("INSERT OR IGNORE INTO probe_budget VALUES(?,0,0)", [&day])?;
    if tx.execute("UPDATE probe_budget SET tokens=tokens+?1,cost=cost+?2 WHERE day=?3 AND tokens+?1<=?4 AND cost+?2<=?5",params![tokens,cost,day,cfg.probes.daily_tokens,cfg.probes.daily_cost])?==0{
        update(&tx,id,"SKIPPED_BUDGET",json!({}))?;
        tx.commit()?;
        return Ok(None)
    }
    tx.commit()?;
    Ok(Some(day))
}
fn cancelled(id: i64) -> Result<bool> {
    Ok(storage::open()?.query_row(
        "SELECT json_extract(payload,'$.status')='CANCELLING' FROM probe_runs WHERE id=?",
        [id],
        |row| row.get(0),
    )?)
}
async fn process(cfg: &ServerConfig, q: &Request, id: i64, recovery: bool) -> Result<()> {
    let mut runner = ProbeRunner::new(cfg, q)?;
    let Some(day) = reserve(cfg, id, &runner)? else {
        return Ok(());
    };
    let token = CancellationToken::new();
    let result = {
        let future = runner.execute(id, &day, token.clone());
        tokio::pin!(future);
        loop {
            tokio::select! {
                res=&mut future=>break res,
                _=tokio::time::sleep(Duration::from_millis(100))=>{
                    if cancelled(id)?{token.cancel()}
                }
            }
        }
    };
    let mut db = storage::open()?;
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let cost = runner.cost(runner.spent);
    tx.execute(
        "UPDATE probe_budget SET tokens=tokens-?+?,cost=max(0,cost-?+?) WHERE day=?",
        params![
            runner.bound.total(),
            runner.spent.total(),
            runner.cost(runner.bound),
            cost,
            day
        ],
    )?;
    let mut info = json!({"usage":runner.spent,"cost":cost});
    let status = if cancelled(id)? {
        "CANCELLED"
    } else {
        match result {
            Ok(grades) => {
                info["score"] = json!(
                    grades
                        .iter()
                        .map(|v| v["score"].as_u64().unwrap())
                        .sum::<u64>()
                        / grades.len() as u64
                );
                ["FAIL", "DEGRADED", "INCONCLUSIVE"]
                    .into_iter()
                    .find(|s| grades.iter().any(|g| g["status"] == *s))
                    .unwrap_or("PASS")
            }
            Err(e) => {
                eprintln!("probe {id}: {e:#}");
                info["error"] = json!(if e
                    .downcast_ref::<reqwest::Error>()
                    .is_some_and(|e| e.is_timeout())
                {
                    "upstream timeout"
                } else {
                    "probe execution failed"
                });
                "ERROR"
            }
        }
    };
    if !recovery {
        crate::control::breaker::probe_finished(&tx, cfg, q, status)?;
    }
    update(&tx, id, status, info)?;
    tx.commit()?;
    Ok(())
}
fn schedule(db: &mut Connection, cfg: &ServerConfig) -> Result<()> {
    for s in &cfg.probes.schedules {
        if !eligible(cfg, &s.request)? {
            continue;
        }
        let name = json!(s).to_string();
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if tx.execute("INSERT INTO probe_schedule VALUES(?,unixepoch()+?) ON CONFLICT(name) DO UPDATE SET next_run=excluded.next_run WHERE next_run<=unixepoch()",params![name,s.every_seconds])?>0{
            enqueue(&tx,cfg,&s.request,"auto")?;
        }
        tx.commit()?;
    }
    Ok(())
}
// Held across network awaits. Separate CLI processes and the server share this
// lock, so one active job globally also enforces the per-channel limit.
async fn tick(cfg: &ServerConfig, cli: Option<i64>) -> Result<bool> {
    let guard = OpenOptions::new()
        .create(true)
        .append(true)
        .open("data/.probe.lock")?;
    match guard.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => return Ok(false),
        Err(e) => return Err(e.into()),
    }
    let mut db = storage::open()?;
    if cli.is_none() {
        schedule(&mut db, cfg)?
    }
    let job=db.query_row("SELECT j.id,j.kind,j.payload,json_extract(r.payload,'$.status') FROM scheduled_jobs j JOIN probe_runs r ON r.id=j.id WHERE (?1 IS NULL AND j.kind!='cli' OR j.id=?1 OR json_extract(r.payload,'$.status') IN ('RUNNING','CANCELLING')) AND j.next_run<=unixepoch() ORDER BY j.id LIMIT 1",[cli],|row|Ok((row.get::<_,i64>(0)?,row.get::<_,String>(1)?,row.get::<_,String>(2)?,row.get::<_,String>(3)?))).optional()?;
    let Some((id, kind, payload, status)) = job else {
        return Ok(cli.is_some());
    };
    let outcome = async {
        ensure!(status == "QUEUED", "interrupted run, reservation retained");
        let q: Request = serde_json::from_str(&payload)?;
        let recovery = kind == "recovery";
        if recovery || kind == "auto" {
            ensure!(eligible(cfg, &q)?, "automatic execution disabled");
        }
        if recovery {
            let mapped =
                crate::control::breaker::mapping(cfg, &q.channel).context("control disabled")?;
            let active: bool = storage::open()?.query_row(
                "SELECT EXISTS(SELECT 1 FROM channel_breakers WHERE channel_slug=? AND run_id=?
                    AND paused=0 AND new_api_channel_id=? AND base_url=?)",
                params![q.channel, id, mapped, cfg.new_api.base_url],
                |r| r.get(0),
            )?;
            ensure!(active, "inactive recovery job");
        }
        process(cfg, &q, id, recovery).await
    }
    .await;
    if let Err(e) = outcome {
        eprintln!("scheduler {id}: {e:#}");
        let tx = db.transaction()?;
        update(
            &tx,
            id,
            "ERROR",
            json!({"error":"job interrupted or unavailable"}),
        )?;
        tx.commit()?;
    }
    Ok(cli == Some(id))
}
pub async fn run(cfg: &ServerConfig, req: &Request) -> Result<Value> {
    let id = submit(&mut storage::open()?, cfg, req, "cli")?;
    while !tick(cfg, Some(id)).await? {
        tokio::time::sleep(Duration::from_millis(100)).await
    }
    detail(&storage::open()?, id)?.context("missing run")
}
pub fn start(cfg: Arc<ServerConfig>) -> Result<()> {
    crate::control::start(cfg.clone())?;
    crate::quota::start(cfg.clone())?;
    tokio::spawn(async move {
        loop {
            if let Err(e) = tick(&cfg, None).await {
                eprintln!("probe scheduler: {e:#}")
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    });
    Ok(())
}
