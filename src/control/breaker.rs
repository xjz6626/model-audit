use super::{
    newapi::{Channel, NewApiClient, Settings},
    safeguards::{self, SafeguardDecision},
};
use crate::{
    config::{self, Action},
    notify,
    probes::{Kind, Request, Tier},
    scheduler, storage,
    types::{ChannelConfig, ServerConfig, Severity},
};
use anyhow::{Context, Result, ensure};
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    fs::{File, OpenOptions},
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
enum State {
    #[default]
    Closed,
    Open,
    HalfOpen,
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct Breaker {
    state: State,
    original: Option<Settings>,
    applied: Option<Settings>,
    failures: u32,
    successes: u32,
    next_half_open_at: Option<i64>,
    last_reason: String,
    paused: bool,
    #[serde(skip)]
    request: Option<Request>,
    run_id: Option<i64>,
}

pub fn mapping(cfg: &ServerConfig, slug: &str) -> Option<i64> {
    if !cfg.new_api.enabled || !cfg.breaker.enabled {
        return None;
    }
    cfg.channels
        .iter()
        .find(|c| c.slug == slug)?
        .new_api_channel_id
}

// Commit corroboration with the audit. Network I/O runs separately from the writer.
pub fn observe(
    db: &Connection,
    slug: &str,
    id: i64,
    model: &str,
    mismatch: Option<&str>,
    low: bool,
    passive: bool,
) -> Result<()> {
    db.execute("INSERT INTO breaker_signals(channel_slug,new_api_channel_id,model,mismatch,confirmations,low_since,low_count)
        VALUES(?1,?2,?3,?4,?4 IS NOT NULL,CASE WHEN ?5 THEN unixepoch() END,?5)
        ON CONFLICT DO UPDATE SET updated_at=unixepoch(),
          mismatch=CASE WHEN ?6 THEN excluded.mismatch ELSE mismatch END,
          confirmations=CASE WHEN NOT ?6 THEN confirmations WHEN mismatch=excluded.mismatch THEN confirmations+1 ELSE excluded.confirmations END,
          low_since=CASE WHEN ?5 THEN coalesce(low_since,unixepoch()) END,
          low_count=CASE WHEN ?5 THEN low_count+1 ELSE 0 END",params![slug,id,model,mismatch,low,passive])?;
    Ok(())
}

pub fn probe_finished(
    db: &Connection,
    cfg: &ServerConfig,
    q: &Request,
    status: &str,
) -> Result<()> {
    let Some(id) = mapping(cfg, &q.channel) else {
        return Ok(());
    };
    if !matches!(status, "PASS" | "FAIL" | "DEGRADED") {
        return Ok(());
    }
    let model = q.target(cfg)?.model;
    let canonical = crate::identity::canonical(&model);
    // Count the final snapshot once, even when a suite emitted several grades.
    let score = db
        .query_row(
            "SELECT json_extract(payload,'$.score') FROM health_snapshots
        WHERE channel_slug=? AND model=? ORDER BY id DESC LIMIT 1",
            params![q.channel, canonical],
            |r| r.get::<_, Option<f64>>(0),
        )
        .optional()?
        .flatten();
    observe(
        db,
        &q.channel,
        id,
        &canonical,
        None,
        score.is_some_and(|s| s < f64::from(cfg.breaker.health_trip_threshold)),
        false,
    )?;
    if status == "DEGRADED" {
        return Ok(());
    }
    let mut probe = q.clone();
    probe.model = Some(model);
    let failed = (status == "FAIL").then(|| json!(probe).to_string());
    db.execute("UPDATE breaker_signals SET failed_probe=?1 WHERE channel_slug=?2 AND new_api_channel_id=?3 AND model=?4
        AND (?1 IS NOT NULL OR json_extract(failed_probe,'$.probe')=?5)",
        params![failed,q.channel,id,canonical,json!(q.probe).as_str()])?;
    Ok(())
}

fn trigger(
    db: &Connection,
    cfg: &ServerConfig,
    c: &ChannelConfig,
) -> Result<Option<(String, Request)>> {
    let row = db.query_row(
        "SELECT model,failed_probe,CASE WHEN confirmations>=2 THEN mismatch END
         FROM breaker_signals WHERE channel_slug=? AND new_api_channel_id=? AND
         (confirmations>=2 OR failed_probe IS NOT NULL OR (low_count>=2 AND low_since<=unixepoch()-?))
         ORDER BY confirmations>=2 DESC,failed_probe IS NOT NULL DESC LIMIT 1",
        params![c.slug,c.new_api_channel_id,i64::from(cfg.breaker.sustained_incident_minutes)*60],
        |r|Ok((r.get::<_,String>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,Option<String>>(2)?))).optional()?;
    let Some((model, failed, mismatch)) = row else {
        return Ok(None);
    };
    if mismatch.is_none()
        && let Some(request) = failed
    {
        return Ok(Some((
            format!("Probe FAIL ({model})"),
            serde_json::from_str(&request)?,
        )));
    }
    let reason = mismatch.as_deref().unwrap_or("Sustained low health");
    let q = Request {
        channel: c.slug.clone(),
        probe: Kind::Fpd,
        model: (!model.is_empty()).then_some(model.clone()),
        tier: Tier::Quick,
        seed: 0,
        context: None,
        tokenizer: true,
        canonical: false,
    };
    Ok(Some((format!("{reason} ({model})"), q)))
}

fn read(db: &Connection, cfg: &ServerConfig, c: &ChannelConfig) -> Result<Breaker> {
    let mut stmt=db.prepare("SELECT new_api_channel_id,base_url,state,original_priority,original_status,
        applied_priority,applied_status,failure_count,successes,next_half_open_at,last_reason,paused,request,run_id
        FROM channel_breakers WHERE channel_slug=?")?;
    let mut rows = stmt.query([&c.slug])?;
    let Some(row) = rows.next()? else {
        return Ok(Breaker::default());
    };
    let state = serde_json::from_value(json!(row.get::<_, String>(2)?))?;
    if state != State::Closed && cfg.new_api.enabled {
        ensure!(
            row.get::<_, i64>(0)? == c.new_api_channel_id.context("removed channel mapping")?
                && row.get::<_, String>(1)? == cfg.new_api.base_url,
            "active breaker mapping changed for {}",
            c.slug
        );
    }
    let settings = |i: usize| -> rusqlite::Result<Option<Settings>> {
        row.get::<_, Option<i64>>(i)?
            .map(|priority| {
                Ok(Settings {
                    priority,
                    status: row.get(i + 1)?,
                })
            })
            .transpose()
    };
    Ok(Breaker {
        state,
        original: settings(3)?,
        applied: settings(5)?,
        failures: row.get(7)?,
        successes: row.get(8)?,
        next_half_open_at: row.get(9)?,
        last_reason: row.get(10)?,
        paused: row.get(11)?,
        request: row
            .get::<_, Option<String>>(12)?
            .map(|q| serde_json::from_str(&q))
            .transpose()?,
        run_id: row.get(13)?,
    })
}

pub fn status(db: &Connection, cfg: &ServerConfig, slug: Option<&str>) -> Result<Value> {
    let mut rows = vec![];
    for c in &cfg.channels {
        if slug.is_some_and(|s| s != c.slug) {
            continue;
        }
        let mut row = json!(read(db, cfg, c)?);
        row["slug"] = json!(c.slug);
        row["newApiChannelId"] = json!(c.new_api_channel_id);
        row["dryRun"] = json!(cfg.breaker.dry_run);
        rows.push(row)
    }
    ensure!(slug.is_none() || !rows.is_empty(), "unknown channel");
    Ok(
        json!({"newApiEnabled":cfg.new_api.enabled,"breakerEnabled":cfg.breaker.enabled,"dryRun":cfg.breaker.dry_run,"channels":rows}),
    )
}

fn save(db: &Connection, cfg: &ServerConfig, c: &ChannelConfig, b: &Breaker) -> Result<()> {
    db.execute("INSERT OR REPLACE INTO channel_breakers(channel_slug,new_api_channel_id,base_url,state,
        original_priority,original_status,applied_priority,applied_status,failure_count,successes,next_half_open_at,
        last_reason,paused,request,run_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        params![c.slug,c.new_api_channel_id,cfg.new_api.base_url,json!(b.state).as_str(),
        b.original.map(|s|s.priority),b.original.map(|s|s.status),b.applied.map(|s|s.priority),b.applied.map(|s|s.status),
        b.failures,b.successes,b.next_half_open_at,b.last_reason,b.paused,b.request.as_ref().map(|q|json!(q).to_string()),b.run_id])?;
    Ok(())
}

fn record(
    db: &mut Connection,
    cfg: &ServerConfig,
    c: &ChannelConfig,
    b: &Breaker,
    action: &str,
    details: &Value,
) -> Result<()> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    save(&tx, cfg, c, b)?;
    if b.state == State::Closed || action == "OPEN" {
        tx.execute(
            "DELETE FROM breaker_signals WHERE channel_slug=?",
            [&c.slug],
        )?;
    }
    let data = json!({"state":b.state,"reason":b.last_reason,"details":details,"original":b.original,"applied":b.applied,"newApiChannelId":c.new_api_channel_id});
    tx.execute(
        "INSERT INTO control_actions(ts,channel_slug,action,payload) VALUES(?,?,?,?)",
        params![config::now(), c.slug, action, data.to_string()],
    )?;
    let alert = json!({"type":action,"channelSlug":c.slug,"severity":"high","model":"breaker","message":b.last_reason});
    notify::enqueue(
        &tx,
        &cfg.notifications,
        None,
        Severity::High,
        &alert.to_string(),
        Utc::now().timestamp(),
    )?;
    tx.commit()?;
    Ok(())
}

// Serialize check-and-write across the daemon and CLI without holding SQLite locks over HTTP.
fn lock() -> Result<File> {
    let guard = OpenOptions::new()
        .create(true)
        .append(true)
        .open("data/.control.lock")?;
    guard
        .try_lock()
        .context("another control operation is running")?;
    Ok(guard)
}

fn channel<'a>(cfg: &'a ServerConfig, slug: &str) -> Result<&'a ChannelConfig> {
    cfg.channels
        .iter()
        .find(|c| c.slug == slug)
        .context("unknown channel")
}

fn intended(cfg: &ServerConfig, old: Settings) -> Settings {
    match cfg.breaker.action {
        Action::Demote => Settings {
            priority: old.priority.min(cfg.breaker.demote_priority),
            ..old
        },
        Action::Disable => Settings { status: 2, ..old },
    }
}

// A half-open channel is still demoted or disabled, so it is no alternative.
fn unavailable(db: &Connection, cfg: &ServerConfig) -> Result<HashSet<i64>> {
    let ids = db
        .prepare(
            "SELECT new_api_channel_id FROM channel_breakers WHERE state<>'Closed' AND base_url=?",
        )?
        .query_map([&cfg.new_api.base_url], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(ids)
}

async fn evaluate(
    db: &mut Connection,
    client: &NewApiClient,
    cfg: &ServerConfig,
    c: &ChannelConfig,
    reason: &str,
) -> Result<(Channel, Value)> {
    let channels = client.list_channels().await?;
    let before = client.get_channel(c.new_api_channel_id.unwrap()).await?;
    ensure!(
        before.group.split(',').any(|g| !g.trim().is_empty())
            && before.models.split(',').any(|m| !m.trim().is_empty()),
        "missing target routing metadata"
    );
    let open = unavailable(db, cfg)?;
    let mut report = json!({"slug":c.slug,"reason":reason,"action":cfg.breaker.action,"original":before.settings,
        "intended":intended(cfg,before.settings),"dryRun":cfg.breaker.dry_run,"decision":"ALLOWED"});
    if let SafeguardDecision::BlockedLastChannel { uncovered } =
        safeguards::check(&before, &channels, &open, cfg.breaker.min_alternatives)
    {
        report["decision"] = json!("BLOCKED_LAST_CHANNEL");
        report["uncovered"] = json!(uncovered);
    } else if before.settings.status != 1 {
        report["decision"] = json!("ALREADY_DISABLED");
    }
    Ok((before, report))
}

pub async fn simulate(
    db: &mut Connection,
    cfg: &ServerConfig,
    slug: &str,
    reason: &str,
) -> Result<Value> {
    let c = channel(cfg, slug)?;
    if !cfg.new_api.enabled || c.new_api_channel_id.is_none() {
        return Ok(json!({"slug":slug,"decision":"DISABLED"}));
    }
    let client = NewApiClient::new(&cfg.new_api)?;
    let (before, mut report) = evaluate(db, &client, cfg, c, reason).await?;
    let b = read(db, cfg, c)?;
    if b.paused || b.applied.is_some_and(|a| a != before.settings) {
        report["decision"] = json!("MANUAL_OVERRIDE")
    }
    Ok(report)
}

impl Breaker {
    fn reopen(&mut self, cfg: &ServerConfig, now: i64) {
        let schedule = &cfg.breaker.backoff_schedule_minutes;
        let delay = schedule
            .get((self.failures as usize).min(schedule.len().saturating_sub(1)))
            .map_or(300, |&minutes| i64::from(minutes) * 60);
        self.next_half_open_at = Some(now + delay);
        self.state = State::Open;
        self.successes = 0;
        self.run_id = None;
    }
    fn grade(&mut self, cfg: &ServerConfig, now: i64, grade: &str) {
        self.run_id = None;
        self.last_reason = format!("Recovery probe {grade}");
        if grade == "PASS" {
            self.successes += 1;
            self.next_half_open_at =
                Some(now + i64::from(cfg.breaker.half_open_probe_spacing_minutes) * 60);
        } else {
            self.failures += 1;
            self.reopen(cfg, now);
        }
    }
}

struct Controller<'a> {
    cfg: &'a ServerConfig,
    db: &'a mut Connection,
    client: &'a NewApiClient,
    c: &'a ChannelConfig,
    b: Breaker,
}
impl Controller<'_> {
    fn record(&mut self, action: &str, details: &Value) -> Result<()> {
        record(self.db, self.cfg, self.c, &self.b, action, details)
    }

    // Journal the rollback values before the PUT. A crash or ambiguous response
    // leaves automation paused until an operator inspects and restores the channel.
    async fn write(
        &mut self,
        before: &Channel,
        priority: Option<i64>,
        status: Option<i64>,
    ) -> Result<()> {
        self.b.paused = true;
        save(self.db, self.cfg, self.c, &self.b)?;
        if let Err(e) = self.client.update_channel(before, priority, status).await {
            self.b.last_reason = "New API write or verification failed".into();
            self.record(
                "WRITE_FAILED",
                &json!({"before":before.settings,"priority":priority,"status":status}),
            )?;
            return Err(e);
        }
        self.b.paused = false;
        Ok(())
    }

    async fn trip(&mut self, reason: String, q: Request) -> Result<()> {
        let (before, report) = evaluate(self.db, self.client, self.cfg, self.c, &reason).await?;
        self.b.last_reason = reason;
        let decision = report["decision"].as_str().unwrap();
        if decision != "ALLOWED" {
            return self.record(decision, &report);
        }
        if self.cfg.breaker.dry_run {
            return self.record("DRY_RUN", &report);
        }
        let desired = intended(self.cfg, before.settings);
        self.b.original = Some(before.settings);
        self.b.request = Some(q);
        self.b.state = State::Open;
        let (priority, status) = match self.cfg.breaker.action {
            Action::Disable => (None, Some(desired.status)),
            Action::Demote => (Some(desired.priority), None),
        };
        self.write(&before, priority, status).await?;
        self.b.applied = Some(desired);
        self.b.reopen(self.cfg, Utc::now().timestamp());
        self.record("OPEN", &report)
    }

    async fn current(&mut self, manual_apply: bool) -> Result<Option<Channel>> {
        let remote = self
            .client
            .get_channel(self.c.new_api_channel_id.unwrap())
            .await?;
        if self.b.paused && manual_apply {
            return Ok(Some(remote));
        }
        if self.b.paused || self.b.applied != Some(remote.settings) {
            self.b.paused = true;
            self.b.last_reason =
                "Remote priority or status changed. Automatic control paused.".into();
            self.record("MANUAL_OVERRIDE", &json!({"current":remote.settings}))?;
            return Ok(None);
        }
        Ok(Some(remote))
    }

    async fn restore(&mut self, manual: bool, apply: bool) -> Result<Value> {
        if !apply {
            let remote = self
                .client
                .get_channel(self.c.new_api_channel_id.unwrap())
                .await?;
            let overridden = self.b.paused || self.b.applied != Some(remote.settings);
            let decision = if overridden {
                "MANUAL_OVERRIDE"
            } else {
                "PREVIEW"
            };
            return Ok(
                json!({"slug":self.c.slug,"current":remote.settings,"intended":self.b.original,"decision":decision,"paused":self.b.paused}),
            );
        }
        let write = !self.cfg.breaker.dry_run;
        let Some(remote) = self.current(manual && write).await? else {
            return Ok(json!({"decision":"MANUAL_OVERRIDE","paused":true}));
        };
        let original = self.b.original.unwrap();
        let mut report = json!({"slug":self.c.slug,"current":remote.settings,"intended":original,"decision":"DRY_RUN"});
        if !write {
            if !manual {
                self.b.next_half_open_at = None;
            }
            self.b.last_reason = "Restore preview".into();
            self.record("DRY_RUN", &report)?;
            return Ok(report);
        }
        self.write(&remote, Some(original.priority), Some(original.status))
            .await?;
        let action = if manual { "MANUAL_RESTORE" } else { "CLOSED" };
        report["decision"] = json!(action);
        self.b = Breaker {
            last_reason: action.into(),
            ..Breaker::default()
        };
        self.record(action, &report)?;
        Ok(report)
    }

    async fn tick(&mut self) -> Result<()> {
        if self.b.paused {
            return Ok(());
        }
        if self.b.state == State::Closed {
            if let Some((reason, q)) = trigger(self.db, self.cfg, self.c)? {
                self.trip(reason, q).await?;
            }
            return Ok(());
        }
        let now = Utc::now().timestamp();
        if let Some(run) = self.b.run_id {
            let status = self
                .db
                .query_row(
                    "SELECT json_extract(payload,'$.status') FROM probe_runs WHERE id=?",
                    [run],
                    |r| r.get::<_, Option<String>>(0),
                )
                .optional()?
                .flatten();
            let Some(status) = status else {
                self.b.run_id = None;
                self.b.next_half_open_at =
                    Some(now + i64::from(self.cfg.breaker.half_open_probe_spacing_minutes) * 60);
                self.b.last_reason = "Recovery probe result missing".into();
                return save(self.db, self.cfg, self.c, &self.b);
            };
            if matches!(status.as_str(), "QUEUED" | "RUNNING" | "CANCELLING") {
                return Ok(());
            }
            self.b.grade(self.cfg, now, &status);
            if self.b.state == State::Open {
                return self.record(
                    "REOPEN",
                    &json!({"runId":run,"status":status,"failures":self.b.failures}),
                );
            }
            save(self.db, self.cfg, self.c, &self.b)?;
        }
        if self.b.successes >= self.cfg.breaker.half_open_required_successes {
            if self.cfg.breaker.dry_run && self.b.next_half_open_at.is_none() {
                return Ok(());
            }
            self.restore(false, true).await?;
            return Ok(());
        }
        if self.b.next_half_open_at.is_some_and(|due| due > now) {
            return Ok(());
        }
        if self.current(false).await?.is_none() {
            return Ok(());
        }
        if self.b.state == State::Open {
            self.b.state = State::HalfOpen;
            self.b.last_reason = "Cooldown elapsed".into();
            self.record("HALF_OPEN", &json!({}))?;
        }
        let q = self.b.request.as_ref().unwrap();
        if !scheduler::eligible(self.cfg, q)? {
            self.b.last_reason = "Automatic probe blocked by autoPaid or autoDeep".into();
            self.b.next_half_open_at = Some(now + 300);
            return self.record("PROBE_BLOCKED", &json!({}));
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        self.b.run_id = Some(scheduler::enqueue(&tx, self.cfg, q, "recovery")?);
        self.b.next_half_open_at = None;
        save(&tx, self.cfg, self.c, &self.b)?;
        tx.commit()?;
        Ok(())
    }
}

pub async fn restore(
    db: &mut Connection,
    cfg: &ServerConfig,
    slug: &str,
    apply: bool,
) -> Result<Value> {
    let c = channel(cfg, slug)?;
    if !cfg.new_api.enabled || c.new_api_channel_id.is_none() {
        return Ok(json!({"slug":slug,"decision":"DISABLED"}));
    }
    let _guard = lock()?;
    let b = read(db, cfg, c)?;
    if b.state == State::Closed {
        return Ok(json!({"slug":slug,"decision":"ALREADY_CLOSED"}));
    }
    let client = NewApiClient::new(&cfg.new_api)?;
    Controller {
        cfg,
        db,
        client: &client,
        c,
        b,
    }
    .restore(true, apply)
    .await
}

pub(super) async fn tick(cfg: &ServerConfig, client: &NewApiClient) -> Result<()> {
    let _guard = lock()?;
    let mut db = storage::open()?;
    for c in &cfg.channels {
        if c.new_api_channel_id.is_none() {
            continue;
        }
        let b = read(&db, cfg, c)?;
        if let Err(e) = (Controller {
            cfg,
            db: &mut db,
            client,
            c,
            b,
        })
        .tick()
        .await
        {
            eprintln!("breaker {}: {e:#}", c.slug)
        }
    }
    Ok(())
}

#[test]
fn recovery_backoff_caps_and_spacing() {
    let cfg = config::parse_config("{}").unwrap();
    let mut b = Breaker::default();
    b.reopen(&cfg, 0);
    assert_eq!(b.next_half_open_at, Some(1800));
    for minutes in [60, 120, 360, 360] {
        b.state = State::HalfOpen;
        b.grade(&cfg, 100, "PASS");
        assert_eq!(b.next_half_open_at, Some(400));
        b.grade(&cfg, 400, "FAIL");
        assert_eq!(b.state, State::Open);
        assert_eq!(b.successes, 0);
        assert_eq!(b.next_half_open_at, Some(400 + minutes * 60));
    }
}

#[test]
fn demote_never_raises_priority() {
    let mut cfg = config::parse_config("{}").unwrap();
    cfg.breaker.action = Action::Demote;
    cfg.breaker.demote_priority = -100;
    for (priority, want) in [(17, -100), (-200, -200)] {
        let old = Settings {
            priority,
            status: 1,
        };
        assert_eq!(
            intended(&cfg, old),
            Settings {
                priority: want,
                ..old
            }
        );
    }
}

#[test]
fn half_open_channel_is_not_an_alternative() -> Result<()> {
    let cfg = config::parse_config(
        r#"{"channels":[{"slug":"b","upstream":"http://localhost","newApiChannelId":8}]}"#,
    )?;
    let mut db = Connection::open_in_memory()?;
    storage::init(&mut db, &cfg)?;
    let channels = [7, 8].map(|id| Channel {
        id,
        group: "a".into(),
        models: "x".into(),
        settings: Settings {
            priority: 0,
            status: 1,
        },
    });
    for (state, blocked) in [
        (State::Closed, false),
        (State::Open, true),
        (State::HalfOpen, true),
    ] {
        let b = Breaker {
            state,
            ..Breaker::default()
        };
        save(&db, &cfg, &cfg.channels[0], &b)?;
        let decision = safeguards::check(&channels[0], &channels, &unavailable(&db, &cfg)?, 1);
        assert_eq!(decision != SafeguardDecision::Allowed, blocked, "{state:?}");
    }
    Ok(())
}

#[tokio::test]
async fn restore_preview_does_not_touch_the_database() -> Result<()> {
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    // Any non-empty variable serves as the token. Cargo always sets this one.
    let mut cfg = config::parse_config(
        r#"{
        "newApi":{"enabled":true,"tokenEnv":"CARGO_PKG_NAME"},"breaker":{"enabled":true},
        "channels":[{"slug":"a","upstream":"http://localhost","newApiChannelId":7}]
    }"#,
    )?;
    cfg.new_api.base_url = format!("http://{}", socket.local_addr()?);
    cfg.notifications.webhook.enabled = true;
    let app = axum::Router::new().fallback(|| async {
        axum::Json(json!({"data":{"id":7,"group":"a","models":"x","priority":-100,"status":1}}))
    });
    tokio::spawn(async move { axum::serve(socket, app).await.unwrap() });
    let mut db = Connection::open_in_memory()?;
    storage::init(&mut db, &cfg)?;
    let client = NewApiClient::new(&cfg.new_api)?;
    let changes = |db: &Connection| {
        db.query_row("SELECT total_changes()", [], |r| r.get::<_, i64>(0))
    };
    for (priority, decision) in [(-100, "PREVIEW"), (50, "MANUAL_OVERRIDE")] {
        let settings = |priority| {
            Some(Settings {
                priority,
                status: 1,
            })
        };
        let b = Breaker {
            state: State::Open,
            original: settings(17),
            applied: settings(priority),
            ..Breaker::default()
        };
        save(&db, &cfg, &cfg.channels[0], &b)?;
        let before = changes(&db)?;
        let report = Controller {
            cfg: &cfg,
            db: &mut db,
            client: &client,
            c: &cfg.channels[0],
            b,
        }
        .restore(true, false)
        .await?;
        assert_eq!(report["decision"], decision);
        assert_eq!(changes(&db)?, before);
    }
    Ok(())
}

#[test]
fn sustained_health_needs_two_observations_and_resets_on_recovery() -> Result<()> {
    let cfg = config::parse_config(
        r#"{
        "newApi":{"enabled":true},"breaker":{"enabled":true},
        "channels":[{"slug":"a","upstream":"http://localhost","newApiChannelId":7}]
    }"#,
    )?;
    let mut db = Connection::open_in_memory()?;
    storage::init(&mut db, &cfg)?;
    let signal = || trigger(&db, &cfg, &cfg.channels[0]);
    let sample = |mismatch, low| observe(&db, "a", 7, "gpt-5", mismatch, low, true);
    let age = || db.execute("UPDATE breaker_signals SET low_since=unixepoch()-900", []);
    sample(None, true)?;
    age()?;
    assert!(signal()?.is_none());
    sample(None, false)?;
    sample(None, true)?;
    sample(None, true)?;
    assert!(signal()?.is_none());
    age()?;
    assert_eq!(signal()?.unwrap().0, "Sustained low health (gpt-5)");
    sample(None, false)?;
    assert!(signal()?.is_none());
    sample(Some("TierMismatch"), true)?;
    sample(Some("FamilyMismatch"), true)?;
    assert!(signal()?.is_none());
    sample(Some("FamilyMismatch"), true)?;
    assert_eq!(signal()?.unwrap().0, "FamilyMismatch (gpt-5)");
    Ok(())
}

#[test]
fn control_requires_both_switches_and_mapping() -> Result<()> {
    let mut cfg = config::parse_config(
        r#"{"channels":[{"slug":"a","upstream":"http://localhost","newApiChannelId":7}]}"#,
    )?;
    assert!(!cfg.new_api.enabled && !cfg.breaker.enabled && cfg.breaker.dry_run);
    for api in [false, true] {
        cfg.new_api.enabled = api;
        for breaker in [false, true] {
            cfg.breaker.enabled = breaker;
            assert_eq!(mapping(&cfg, "a"), (api && breaker).then_some(7));
            assert_eq!(mapping(&cfg, "front"), None);
        }
    }
    cfg.channels[0].new_api_channel_id = None;
    assert_eq!(mapping(&cfg, "a"), None);
    Ok(())
}
