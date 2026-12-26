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
    cancel_in_tx(&tx, id)?;
    tx.commit()?;
    detail(db, id)
}
pub(crate) fn cancel_in_tx(tx: &Connection, id: i64) -> Result<()> {
    tx.execute("UPDATE probe_runs SET payload=json_set(payload,'$.status',CASE json_extract(payload,'$.status') WHEN 'QUEUED' THEN 'CANCELLED' ELSE 'CANCELLING' END) WHERE id=? AND source='active' AND json_extract(payload,'$.status') IN ('QUEUED','RUNNING')",[id])?;
    tx.execute("DELETE FROM scheduled_jobs WHERE id=? AND id IN (SELECT id FROM probe_runs WHERE json_extract(payload,'$.status')='CANCELLED')",[id])?;
    Ok(())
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
pub fn scope(channel: &str, model: &str, kind: crate::probes::Kind) -> String {
    json!([channel, crate::identity::canonical(model), kind]).to_string()
}
pub fn charge(
    db: &Connection,
    cfg: &ServerConfig,
    scope: &str,
    tokens: u64,
    cost: f64,
    automatic: bool,
) -> Result<Option<&'static str>> {
    Ok(charge_day(db, cfg, scope, tokens, cost, automatic)?.err())
}
// Returns the charged budget day, or the reason the charge was refused.
fn charge_day(
    db: &Connection,
    cfg: &ServerConfig,
    scope: &str,
    tokens: u64,
    cost: f64,
    automatic: bool,
) -> Result<std::result::Result<String, &'static str>> {
    let now = chrono::Utc::now().timestamp_millis();
    if automatic
        && db.query_row(
            "SELECT EXISTS(SELECT 1 FROM probe_meter WHERE scope=? AND last_run>?)",
            params![
                scope,
                now - (cfg.anomaly.auto_verify_cooldown_minutes * 60000.) as i64
            ],
            |r| r.get::<_, bool>(0),
        )?
    {
        return Ok(Err("SKIPPED_COOLDOWN"));
    }
    let day: String = db.query_row("SELECT date('now')", [], |r| r.get(0))?;
    db.execute("INSERT OR IGNORE INTO probe_budget VALUES(?,0,0)", [&day])?;
    if db.execute("UPDATE probe_budget SET tokens=tokens+?1,cost=cost+?2 WHERE day=?5 AND tokens+?1<=?3 AND cost+?2<=?4",params![tokens,cost,cfg.probes.daily_tokens,cfg.probes.daily_cost,day])?==0{return Ok(Err("SKIPPED_BUDGET"))}
    db.execute("INSERT INTO probe_meter VALUES(?,?,?,?) ON CONFLICT(scope) DO UPDATE SET tokens=tokens+excluded.tokens,cost=cost+excluded.cost,last_run=excluded.last_run",params![scope,now,tokens,cost])?;
    Ok(Ok(day))
}
// SQLite may wait out its busy timeout, so keep it off the async workers.
pub(crate) async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(f).await?
}
fn reserve(
    cfg: &ServerConfig,
    id: i64,
    scope: &str,
    (tokens, cost): (u64, f64),
    estimate: &str,
    automatic: bool,
) -> Result<Option<String>> {
    let mut db = storage::open()?;
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if tx.execute("UPDATE probe_runs SET payload=json_set(payload,'$.status','RUNNING','$.estimate',json(?)) WHERE id=? AND json_extract(payload,'$.status')='QUEUED'",params![estimate,id])?==0{return Ok(None)}
    let charged = charge_day(&tx, cfg, scope, tokens, cost, automatic)?;
    if let Err(status) = charged {
        update(&tx, id, status, json!({}))?;
    }
    tx.commit()?;
    Ok(charged.ok())
}
// A failed poll must not abort the probe or its settlement.
fn cancel_requested(db: &Connection, id: i64) -> bool {
    db.query_row(
        "SELECT json_extract(payload,'$.status')='CANCELLING' FROM probe_runs WHERE id=?",
        [id],
        |row| row.get(0),
    )
    .unwrap_or_else(|e| {
        eprintln!("probe {id} cancel poll: {e:#}");
        false
    })
}
// Returns once cancellation is requested, reusing one connection between polls.
async fn watch_cancel(id: i64) {
    let mut idle: Option<Connection> = None;
    loop {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let db = idle.take();
        let polled = blocking(move || {
            let db = db.map_or_else(storage::open, Ok)?;
            let requested = cancel_requested(&db, id);
            Ok((db, requested))
        })
        .await;
        match polled {
            Ok((_, true)) => return,
            Ok((db, false)) => idle = Some(db),
            Err(e) => eprintln!("probe {id} cancel poll: {e:#}"),
        }
    }
}
async fn process(cfg: &Arc<ServerConfig>, q: &Request, id: i64, kind: &str) -> Result<()> {
    let mut runner = ProbeRunner::new(cfg, q)?;
    let recovery = kind == "recovery";
    let automatic = kind == "auto";
    let scope = scope(&q.channel, &q.target(cfg)?.model, q.probe);
    let bound = (runner.bound.total(), runner.cost(runner.bound));
    let reserved = {
        let (cfg, scope) = (cfg.clone(), scope.clone());
        let estimate = runner.estimate().to_string();
        blocking(move || reserve(&cfg, id, &scope, bound, &estimate, automatic)).await?
    };
    let Some(day) = reserved else {
        return Ok(());
    };
    let token = CancellationToken::new();
    let result = {
        let future = runner.execute(id, &day, token.clone());
        tokio::pin!(future);
        tokio::select! {
            res = &mut future => res,
            () = watch_cancel(id) => {
                token.cancel();
                future.await
            }
        }
    };
    let spent = runner.spent;
    let cost = runner.cost(spent);
    let (cfg, q) = (cfg.clone(), q.clone());
    blocking(move || {
        let mut db = storage::open()?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE probe_budget SET tokens=tokens-?+?,cost=max(0,cost-?+?) WHERE day=?",
            params![bound.0, spent.total(), bound.1, cost, day],
        )?;
        tx.execute(
            "UPDATE probe_meter SET tokens=tokens-?+?,cost=max(0,cost-?+?) WHERE scope=?",
            params![bound.0, spent.total(), bound.1, cost, scope],
        )?;
        let mut info = json!({"usage":spent,"cost":cost});
        let status = if token.is_cancelled() || cancel_requested(&tx, id) {
            "CANCELLED"
        } else {
            match result {
                Ok(grades) => {
                    let scores = grades
                        .iter()
                        .filter_map(|v| v["score"].as_u64())
                        .collect::<Vec<_>>();
                    let average = scores.iter().sum::<u64>().checked_div(scores.len() as u64);
                    if let Some(score) = average {
                        info["score"] = json!(score);
                    }
                    ["FAIL", "DEGRADED", "INCONCLUSIVE"]
                        .into_iter()
                        .find(|s| grades.iter().any(|g| g["status"] == *s))
                        .unwrap_or(if average.is_some() {
                            "PASS"
                        } else {
                            "INCONCLUSIVE"
                        })
                }
                Err(e) => {
                    eprintln!("probe {id}: {e:#}");
                    let timeout = e.is::<tokio::time::error::Elapsed>()
                        || e.downcast_ref::<reqwest::Error>()
                            .is_some_and(|e| e.is_timeout());
                    info["error"] = json!(if timeout {
                        "upstream timeout"
                    } else {
                        "probe execution failed"
                    });
                    "ERROR"
                }
            }
        };
        if !recovery {
            crate::control::breaker::probe_finished(&tx, &cfg, &q, status)?;
        }
        update(&tx, id, status, info)?;
        tx.commit()?;
        Ok(())
    })
    .await
}
fn due(db: &Connection, name: &str) -> Result<bool> {
    Ok(db.query_row(
        "SELECT NOT EXISTS(SELECT 1 FROM probe_schedule WHERE name=? AND next_run>unixepoch())",
        [name],
        |r| r.get(0),
    )?)
}
fn auto_pending(db: &Connection, q: &Request) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM scheduled_jobs j JOIN probe_runs r ON r.id=j.id
            WHERE j.kind='auto' AND r.channel_slug=?
            AND json_extract(r.payload,'$.probe')=? AND json_extract(r.payload,'$.tier')=?
            AND json_extract(r.payload,'$.status') IN ('QUEUED','RUNNING'))",
        params![q.channel, json!(q.probe).as_str(), json!(q.tier).as_str()],
        |r| r.get(0),
    )?)
}
// The caller holds the probe lock, so these reads cannot race another scheduler.
fn schedule(db: &mut Connection, cfg: &ServerConfig) -> Result<()> {
    for s in &cfg.probes.schedules {
        if !eligible(cfg, &s.request)? {
            continue;
        }
        let name = json!(s).to_string();
        // A blocked schedule stays due, so one that differs only by model still gets its turn.
        if !due(db, &name)? || auto_pending(db, &s.request)? {
            continue;
        }
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if tx.execute("INSERT INTO probe_schedule VALUES(?,unixepoch()+?) ON CONFLICT(name) DO UPDATE SET next_run=excluded.next_run WHERE next_run<=unixepoch()",params![name,s.every_seconds])?>0{
            enqueue(&tx,cfg,&s.request,"auto")?;
        }
        tx.commit()?;
    }
    Ok(())
}
pub fn probe_lock() -> Result<Option<std::fs::File>> {
    let guard = OpenOptions::new()
        .create(true)
        .append(true)
        .open("data/.probe.lock")?;
    match guard.try_lock() {
        Ok(()) => Ok(Some(guard)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(e) => Err(e.into()),
    }
}
// Recovery probes run first, then jobs a person requested, then scheduled ones.
fn next_job(db: &Connection, cli: Option<i64>) -> Result<Option<(i64, String, String, String)>> {
    Ok(db
        .query_row(
            "SELECT j.id,j.kind,j.payload,json_extract(r.payload,'$.status')
            FROM scheduled_jobs j JOIN probe_runs r ON r.id=j.id
            WHERE (?1 IS NULL AND j.kind!='cli' OR j.id=?1 OR json_extract(r.payload,'$.status') IN ('RUNNING','CANCELLING'))
            AND j.next_run<=unixepoch()
            ORDER BY CASE j.kind WHEN 'recovery' THEN 0 WHEN 'auto' THEN 2 ELSE 1 END,j.id LIMIT 1",
            [cli],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?)
}
// Rechecks policy just before execution. False means the job was cancelled.
fn admit(cfg: &ServerConfig, q: &Request, id: i64, kind: &str) -> Result<bool> {
    let mut db = storage::open()?;
    let recovery = kind == "recovery";
    if kind == "telegram" && !crate::telegram::approved(&db, cfg, id, q)? {
        let tx = db.transaction()?;
        update(&tx, id, "CANCELLED", json!({"reason":"policy"}))?;
        tx.commit()?;
        return Ok(false);
    }
    if recovery || kind == "auto" {
        ensure!(eligible(cfg, q)?, "automatic execution disabled");
    }
    if recovery {
        let mapped =
            crate::control::breaker::mapping(cfg, &q.channel).context("control disabled")?;
        let active: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM channel_breakers WHERE channel_slug=? AND run_id=?
                AND paused=0 AND new_api_channel_id=? AND base_url=?)",
            params![q.channel, id, mapped, cfg.new_api.base_url],
            |r| r.get(0),
        )?;
        ensure!(active, "inactive recovery job");
    }
    Ok(true)
}
// The lock is held across network awaits. Separate CLI processes and the server share
// it, so one active job globally also enforces the per-channel limit.
async fn tick(cfg: &Arc<ServerConfig>, cli: Option<i64>) -> Result<bool> {
    let shared = cfg.clone();
    let picked = blocking(move || {
        let Some(guard) = probe_lock()? else {
            return Ok(None);
        };
        let mut db = storage::open()?;
        if cli.is_none() {
            schedule(&mut db, &shared)?
        }
        Ok(Some((guard, next_job(&db, cli)?)))
    })
    .await?;
    let Some((_guard, job)) = picked else {
        return Ok(false);
    };
    let Some((id, kind, payload, status)) = job else {
        return Ok(cli.is_some());
    };
    let outcome = async {
        ensure!(status == "QUEUED", "interrupted run, reservation retained");
        let q: Request = serde_json::from_str(&payload)?;
        let (shared, request, source) = (cfg.clone(), q.clone(), kind.clone());
        if !blocking(move || admit(&shared, &request, id, &source)).await? {
            return Ok(());
        }
        process(cfg, &q, id, &kind).await
    }
    .await;
    if let Err(e) = outcome {
        eprintln!("scheduler {id}: {e:#}");
        blocking(move || {
            let mut db = storage::open()?;
            let tx = db.transaction()?;
            update(
                &tx,
                id,
                "ERROR",
                json!({"error":"job interrupted or unavailable"}),
            )?;
            tx.commit()?;
            Ok(())
        })
        .await?;
    }
    Ok(cli == Some(id))
}
pub async fn run(cfg: &ServerConfig, req: &Request) -> Result<Value> {
    let cfg = Arc::new(cfg.clone());
    let (shared, request) = (cfg.clone(), req.clone());
    let id = blocking(move || submit(&mut storage::open()?, &shared, &request, "cli")).await?;
    while !tick(&cfg, Some(id)).await? {
        tokio::time::sleep(Duration::from_millis(100)).await
    }
    blocking(move || detail(&storage::open()?, id)?.context("missing run")).await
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

#[test]
fn cooldown_is_per_scope_and_budget_is_shared() -> Result<()> {
    let mut cfg = config::parse_config("{}")?;
    cfg.probes.daily_tokens = 100;
    cfg.anomaly.auto_verify_cooldown_minutes = 10.;
    let mut db = Connection::open_in_memory()?;
    storage::init(&mut db, &cfg)?;
    assert_eq!(charge(&db, &cfg, "a", 40, 0., true)?, None);
    assert_eq!(
        charge(&db, &cfg, "a", 40, 0., true)?,
        Some("SKIPPED_COOLDOWN")
    );
    assert_eq!(charge(&db, &cfg, "b", 40, 0., true)?, None);
    assert_eq!(
        charge(&db, &cfg, "a", 21, 0., false)?,
        Some("SKIPPED_BUDGET")
    );
    assert_eq!(charge(&db, &cfg, "a", 20, 0., false)?, None);
    Ok(())
}

#[test]
fn pending_auto_runs_are_unique_and_yield_to_recovery() -> Result<()> {
    let cfg = config::parse_config(
        r#"{"channels":[{"slug":"a","upstream":"http://localhost","free":true}],
        "probes":{"schedules":[{"everySeconds":3600,"request":{"channel":"a","probe":"fpd"}}]}}"#,
    )?;
    let mut db = Connection::open_in_memory()?;
    storage::init(&mut db, &cfg)?;
    let autos = |db: &Connection| {
        db.query_row(
            "SELECT count(*) FROM probe_runs WHERE json_extract(payload,'$.trigger')='auto'",
            [],
            |r| r.get::<_, i64>(0),
        )
    };
    for _ in 0..2 {
        schedule(&mut db, &cfg)?;
        assert_eq!(autos(&db)?, 1);
        db.execute("UPDATE probe_schedule SET next_run=0", [])?;
    }
    let q = cfg.probes.schedules[0].request.clone();
    for kind in ["web", "recovery"] {
        submit(&mut db, &cfg, &q, kind)?;
    }
    for expected in ["recovery", "web", "auto"] {
        let (id, kind, ..) = next_job(&db, None)?.unwrap();
        assert_eq!(kind, expected);
        update(&db, id, "PASS", json!({}))?;
    }
    schedule(&mut db, &cfg)?;
    assert_eq!(autos(&db)?, 2);
    // Any write transaction fails here, so an idle pass must not open one.
    db.execute_batch("PRAGMA query_only=ON")?;
    schedule(&mut db, &cfg)
}
