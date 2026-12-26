mod writer;
use crate::{
    config,
    detector::{self, Live, Performance, Sample},
    health, identity, notify,
    types::*,
};
use anyhow::{Context, Result, ensure};
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{BufRead, BufReader, Write},
    path::{Component, Path},
    time::{Duration, Instant},
};
pub use writer::{Writer, WriterStats};

pub const DB: &str = "data/model-audit.sqlite3";
pub fn open() -> Result<Connection> {
    connect(Path::new(DB))
}
fn connect(path: &Path) -> Result<Connection> {
    let db = Connection::open(path)?;
    db.execute_batch("PRAGMA busy_timeout=3000; PRAGMA synchronous=NORMAL; PRAGMA cache_size=-2048; PRAGMA mmap_size=0; PRAGMA wal_autocheckpoint=512; PRAGMA journal_size_limit=67108864; PRAGMA foreign_keys=ON;")?;
    Ok(db)
}
pub fn init(db: &mut Connection, cfg: &ServerConfig) -> Result<()> {
    db.execute_batch(
        "PRAGMA foreign_keys=ON; PRAGMA auto_vacuum=INCREMENTAL; PRAGMA journal_mode=WAL;",
    )?;
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let has_receipts = tx.table_exists(None, "incident_deliveries")?;
    let upgrade_receipts =
        has_receipts && !tx.column_exists(None, "incident_deliveries", "recipient")?;
    if upgrade_receipts {
        tx.execute(
            "ALTER TABLE incident_deliveries RENAME TO legacy_deliveries",
            [],
        )?;
    }
    // The schema indexes response_id, so an existing table needs the column first.
    if tx.table_exists(None, "audits")? && !tx.column_exists(None, "audits", "response_id")? {
        tx.execute("ALTER TABLE audits ADD COLUMN response_id TEXT", [])?;
        tx.execute(
            "UPDATE audits SET response_id=json_extract(payload,'$.responseId') WHERE response_id IS NULL",
            [],
        )?;
    }
    tx.execute_batch(include_str!("schema.sql"))?;
    let has_clean_streak = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('incidents') WHERE name='clean_streak')",
        [],
        |r| r.get::<_, bool>(0),
    )?;
    if !has_clean_streak {
        tx.execute(
            "ALTER TABLE incidents ADD COLUMN clean_streak INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    if !tx.column_exists(None, "telegram_replies", "markup")? {
        tx.execute("ALTER TABLE telegram_replies ADD COLUMN markup TEXT", [])?;
    }
    let upgrade_outbox = !tx.column_exists(None, "notification_outbox", "recipient")?;
    if upgrade_outbox {
        tx.execute(
            "ALTER TABLE notification_outbox ADD COLUMN recipient TEXT NOT NULL DEFAULT ''",
            [],
        )?;
    }
    if upgrade_receipts || upgrade_outbox {
        // Transport-only history has no recipient data. Bind it once at upgrade.
        for dest in ["telegram", "webhook"] {
            let recipient = notify::recipient(&cfg.notifications, dest)?;
            if upgrade_outbox {
                tx.execute(
                    "UPDATE notification_outbox SET recipient=? WHERE destination=?",
                    params![recipient, dest],
                )?;
            }
            if upgrade_receipts {
                tx.execute(
                    "INSERT INTO incident_deliveries(incident_id,destination,recipient,delivered_at)
                     SELECT incident_id,destination,?1,delivered_at FROM legacy_deliveries WHERE destination=?2",
                    params![recipient,dest],
                )?;
            }
        }
    }
    if upgrade_receipts {
        tx.execute("DROP TABLE legacy_deliveries", [])?;
    }
    if !has_receipts {
        if tx.column_exists(None, "notification_outbox", "incident_id")? {
            tx.execute("UPDATE notification_outbox SET payload=json_set(payload,'$.incidentId',incident_id)
                WHERE incident_id IS NOT NULL AND json_extract(payload,'$.incidentId') IS NULL", [])?;
        }
        migrate_alerts(&tx)?;
    }
    let mut upgraded = false;
    for (column, ty) in [
        ("incident_id", "INTEGER"),
        ("merge_until", "INTEGER"),
        ("phase", "TEXT NOT NULL DEFAULT 'alert'"),
        ("delivery_state", "TEXT NOT NULL DEFAULT 'ready'"),
    ] {
        if !tx.column_exists(None, "notification_outbox", column)? {
            tx.execute_batch(&format!(
                "ALTER TABLE notification_outbox ADD COLUMN {column} {ty}"
            ))?;
            upgraded = true;
        }
    }
    if upgraded {
        tx.execute_batch("UPDATE notification_outbox SET
          phase=CASE WHEN json_extract(payload,'$.severity')='recovery' THEN 'recovery' ELSE 'alert' END,
          merge_until=CASE WHEN json_extract(payload,'$.severity')='medium' THEN created_at+900 END,
          delivery_state=CASE WHEN sent_at IS NOT NULL THEN 'sent'
            WHEN attempts>=8 OR next_attempt>=253402300799 THEN 'failed' WHEN attempts>0 THEN 'retry'
            WHEN json_extract(payload,'$.severity')='medium' THEN 'merging' ELSE 'ready' END,
          incident_id=coalesce(json_extract(payload,'$.incidentId'),(SELECT id FROM incidents i WHERE i.channel_slug IS json_extract(notification_outbox.payload,'$.channelSlug')
            AND i.model=json_extract(notification_outbox.payload,'$.model') AND i.rule_id=json_extract(notification_outbox.payload,'$.type')
            AND unixepoch(i.ts)<=created_at AND (i.state='open' OR unixepoch(i.updated_at)>=created_at) ORDER BY id DESC LIMIT 1));")?;
    }
    tx.execute_batch("CREATE INDEX IF NOT EXISTS delivery_incident ON notification_outbox(incident_id,destination,phase,delivery_state);
        CREATE TRIGGER IF NOT EXISTS detach_incident AFTER DELETE ON incidents BEGIN
            UPDATE notification_outbox SET incident_id=NULL WHERE incident_id=OLD.id;
        END;
        CREATE INDEX IF NOT EXISTS delivery_active ON notification_outbox(next_attempt,id) WHERE sent_at IS NULL AND delivery_state NOT IN ('cancelled','failed','sent');")?;
    tx.execute("DELETE FROM channels", [])?;
    for c in &cfg.channels {
        tx.execute(
            "INSERT INTO channels VALUES (?,?)",
            params![c.slug, json!(c).to_string()],
        )?;
    }
    tx.commit()?;
    Ok(())
}
// Only backfill once. Replaying the outbox on restart could attach old
// deliveries to a new incident using the same SQLite rowid.
fn migrate_alerts(tx: &Connection) -> Result<()> {
    // Quota labels and channel names can change. The original key used
    // serde_json's quoted severity and timestamp, including the opening time.
    tx.execute_batch(
        "DROP INDEX IF EXISTS delivery_incident;
         UPDATE notification_outbox AS o SET payload=json_set(o.payload,'$.incidentId',i.id)
         FROM incidents AS i WHERE i.state='open' AND i.rule_id GLOB 'QUOTA_*'
           AND json_extract(o.payload,'$.type')=i.rule_id
           AND o.dedup_key=o.destination||':quota:'||i.id||':'||json_quote('high')||':'||json_quote(i.ts)||':1800';
         UPDATE notification_outbox AS o SET payload=json_set(o.payload,'$.incidentId',i.id)
         FROM incidents AS i WHERE i.state='open' AND i.rule_id NOT GLOB 'QUOTA_*'
           AND json_extract(o.payload,'$.incidentId') IS NULL
           AND json_extract(o.payload,'$.severity') IN ('medium','high','critical')
           AND json_extract(o.payload,'$.channelSlug') IS i.channel_slug
           AND json_extract(o.payload,'$.model')=i.model
           AND json_extract(o.payload,'$.type')=i.rule_id
           AND json_extract(o.payload,'$.ts')>=i.ts;
         UPDATE notification_outbox SET payload=json_remove(payload,'$.incidentId')
         WHERE json_extract(payload,'$.model')='breaker' AND json_extract(payload,'$.ts') IS NULL;
         DELETE FROM notification_outbox WHERE sent_at IS NULL
           AND json_extract(payload,'$.severity') IN ('medium','high','critical')
           AND json_extract(payload,'$.ts') IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM incidents i WHERE i.state='open'
             AND i.id=json_extract(notification_outbox.payload,'$.incidentId')
             AND i.rule_id=json_extract(notification_outbox.payload,'$.type')
             AND i.ts<=json_extract(notification_outbox.payload,'$.ts'));
         INSERT INTO incident_deliveries(incident_id,destination,recipient,delivered_at)
         SELECT i.id,o.destination,o.recipient,max(o.sent_at) FROM notification_outbox o
         JOIN incidents i ON i.id=json_extract(o.payload,'$.incidentId')
         WHERE i.state='open' AND o.sent_at IS NOT NULL
           AND json_extract(o.payload,'$.severity') IN ('medium','high','critical')
           AND json_extract(o.payload,'$.type')=i.rule_id
           AND json_extract(o.payload,'$.ts')>=i.ts
         GROUP BY i.id,o.destination,o.recipient;"
    )?;
    Ok(())
}

fn live(db: &Connection, key: &str) -> Result<Live> {
    let data: Option<String> = db
        .query_row(
            "SELECT payload FROM live_baselines WHERE bucket=?",
            [key],
            |r| r.get(0),
        )
        .optional()?;
    Ok(data
        .map(|s| serde_json::from_str(&s))
        .transpose()?
        .unwrap_or_default())
}
pub fn baselines(db: &Connection, warm: usize) -> Result<Value> {
    let mut stmt =
        db.prepare("SELECT bucket,ts,payload FROM live_baselines ORDER BY ts DESC LIMIT 500")?;
    let mut rows = stmt.query([])?;
    let mut short = vec![];
    while let Some(row) = rows.next()? {
        let b: Live = serde_json::from_str(&row.get::<_, String>(2)?)?;
        short.push(json!({"bucket":row.get::<_,String>(0)?,"ts":row.get::<_,String>(1)?,"count":b.count,"samples":b.short.len(),"metrics":b.summary(),"progress":b.progress(warm.clamp(1,20))}));
    }
    let golden = values(
        db,
        "SELECT json_object('id',id,'bucket',bucket,'version',version,'active',active,'ts',ts) FROM golden_baselines ORDER BY id DESC LIMIT 500",
        [],
    )?;
    Ok(json!({"live":short,"golden":golden}))
}
pub fn freeze(db: &mut Connection, bucket: &str) -> Result<Value> {
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let b = live(&tx, bucket)?;
    ensure!(!b.short.is_empty(), "no clean samples for bucket");
    let version: i64 = tx.query_row(
        "SELECT coalesce(max(version),0)+1 FROM golden_baselines WHERE bucket=?",
        [bucket],
        |r| r.get(0),
    )?;
    tx.execute(
        "INSERT INTO golden_baselines(bucket,version,active,ts,payload) VALUES(?,?,?,?,?)",
        params![
            bucket,
            version,
            version == 1,
            config::now(),
            serde_json::to_string(&b)?
        ],
    )?;
    let id = tx.last_insert_rowid();
    tx.commit()?;
    Ok(json!({"id":id,"version":version,"active":version==1}))
}
pub fn activate(db: &mut Connection, id: i64) -> Result<Value> {
    let tx = db.transaction()?;
    tx.execute("UPDATE golden_baselines SET active=0 WHERE bucket=(SELECT bucket FROM golden_baselines WHERE id=?)",[id])?;
    ensure!(
        tx.execute("UPDATE golden_baselines SET active=1 WHERE id=?", [id])? == 1,
        "unknown baseline"
    );
    tx.commit()?;
    Ok(json!({"id":id,"active":true}))
}
pub fn diff(db: &Connection, id: i64, other: Option<i64>) -> Result<Value> {
    let load = |id| -> Result<(String, Live)> {
        let (key, data): (String, String) = db.query_row(
            "SELECT bucket,payload FROM golden_baselines WHERE id=?",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok((key, serde_json::from_str(&data)?))
    };
    let (key, b) = load(id)?;
    let now = if let Some(id) = other {
        load(id)?.1
    } else {
        live(db, &key)?
    };
    let a = b.summary();
    let b = now.summary();
    let mut delta = json!({});
    for (k, v) in &b {
        if let Some(old) = a.get(k) {
            delta[k] = json!(v - old);
        }
    }
    Ok(json!({"reference":a,"comparison":b,"delta":delta}))
}
pub fn values(db: &Connection, query: &str, p: impl rusqlite::Params) -> Result<Vec<Value>> {
    let mut stmt = db.prepare(query)?;
    let mut rows = stmt.query(p)?;
    let mut out = vec![];
    while let Some(row) = rows.next()? {
        out.push(serde_json::from_str(&row.get::<_, String>(0)?)?);
    }
    Ok(out)
}

fn reliability(db: &Connection, r: &mut Audit, model: &str) -> Result<()> {
    let category = |status: u16, err: bool| match status {
        429 => "rate_limit",
        400..=499 => "input",
        500..=599 => "upstream",
        _ if err => "upstream",
        _ => "ok",
    };
    r.failure_class = category(r.status, r.error_schema.is_some()).into();
    if model.is_empty() || r.failure_class == "input" || (!r.completed && r.failure_class == "ok") {
        return Ok(());
    }
    let mut stmt=db.prepare_cached("SELECT status,error_schema FROM audits WHERE channel_slug IS ? AND model=? AND source IN ('front','channel') AND (status NOT BETWEEN 400 AND 499 OR status=429) AND (completed=1 OR error_schema IS NOT NULL OR status>=500 OR status=429) ORDER BY id DESC LIMIT 19")?;
    let recent = stmt
        .query_map(params![r.channel_slug, model], |row| {
            Ok((row.get::<_, u16>(0)?, row.get::<_, Option<String>>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let errors: Vec<_> = recent.iter().filter_map(|(_, e)| e.as_ref()).collect();
    if let Some(schema) = &r.error_schema
        && errors.len() >= 3
        && errors.iter().take(3).all(|x| *x != schema)
    {
        r.alerts.push(Alert::new(
            AlertType::ErrorSchemaShift,
            Severity::Medium,
            "上游错误响应结构发生变化".into(),
        ));
    }
    let limited = recent.iter().filter(|(s, _)| *s == 429).count() + usize::from(r.status == 429);
    let failed = recent
        .iter()
        .filter(|(s, e)| category(*s, e.is_some()) == "upstream")
        .count()
        + usize::from(r.failure_class == "upstream");
    let n = limited + failed;
    let total = recent.len() + 1;
    if n >= 3 && n * 4 > total {
        r.alerts.push(Alert::new(AlertType::Availability,Severity::High,format!("最近 {total} 次有效请求失败 {n} 次（{:.1}%，限流 {limited} 次，上游或连接异常 {failed} 次）",100.*n as f64/total as f64)));
    }
    Ok(())
}

fn persist(db: &Connection, cfg: &ServerConfig, r: &mut Audit) -> Result<()> {
    let key = detector::key(r);
    let model = identity::canonical(r.requested_model.as_deref().unwrap_or_default());
    let features = Sample::extract(r, &cfg.anomaly);
    let mut base = live(db, &key)?;
    let golden: Option<(i64, String)> = db
        .query_row(
            "SELECT id,payload FROM golden_baselines WHERE bucket=? AND active=1",
            [&key],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let id = golden.as_ref().map(|g| g.0);
    if base.golden_id != id {
        base.reset_drift(id);
    }
    let reference = golden.map(|(_, s)| serde_json::from_str(&s)).transpose()?;
    let no_aliases = Aliases::default();
    let aliases = cfg
        .channels
        .iter()
        .find(|c| Some(&c.slug) == r.channel_slug.as_ref())
        .map_or(&no_aliases, |c| &c.allowed_aliases);
    r.alerts.clear();
    let passive = !matches!(r.source, AuditSource::Legacy | AuditSource::Probe);
    if passive {
        reliability(db, r, &model)?;
    }
    let (alerts, performance) = detector::evaluate(
        r,
        &features,
        &mut base,
        reference.as_ref(),
        &cfg.anomaly,
        aliases,
    );
    r.alerts.extend(alerts);
    if passive
        && r.completed
        && r.error_schema.is_none()
        && !r.parse_capped
        && (200..300).contains(&r.status)
        && !model.is_empty()
        && (!base.short.is_empty() || !performance.is_empty())
    {
        db.execute(
            "INSERT OR REPLACE INTO live_baselines VALUES(?,?,?)",
            params![key, r.ts, serde_json::to_string(&base)?],
        )?;
    }
    let payload = config::redact(&serde_json::to_string(&r)?, "");
    db.execute("INSERT INTO audits(ts,source,channel_slug,model,bucket,status,completed,error_schema,payload,response_id) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,json_extract(?9,'$.responseId'))",
        params![r.ts,json!(r.source).as_str(),r.channel_slug,model,key,r.status,r.completed,r.error_schema,payload])?;
    let id = db.last_insert_rowid();
    db.execute(
        "INSERT INTO audit_features VALUES(?,?)",
        params![id, serde_json::to_string(&features)?],
    )?;
    incidents(db, cfg, r, &model, Observation::Passive(&performance), Some(id))?;
    if model.is_empty()
        || (!r.completed && !matches!(r.failure_class.as_str(), "upstream" | "rate_limit"))
        || r.response_capped
    {
        return Ok(());
    }
    let score = snapshot(db, r, &model, Some(id))?;
    if !model.is_empty()
        && let Some(slug) = &r.channel_slug
        && let Some(remote) = crate::control::breaker::mapping(cfg, slug)
    {
        let mismatch = if r
            .alerts
            .iter()
            .any(|a| a.kind == AlertType::ModelMismatch && a.severity == Severity::Critical)
        {
            use identity::IdentityVerdict::*;
            match identity::resolve(&model, r.returned_model.as_ref().unwrap(), aliases) {
                FamilyMismatch => Some("FamilyMismatch"),
                TierMismatch => Some("TierMismatch"),
                _ => None,
            }
        } else {
            None
        };
        crate::control::breaker::observe(
            db,
            slug,
            remote,
            &model,
            mismatch,
            score < cfg.breaker.health_trip_threshold,
            true,
        )?;
    }
    Ok(())
}
pub fn control_log(db: &Connection) -> Result<Value> {
    Ok(Value::Array(values(db,"SELECT json_set(payload,'$.id',id,'$.ts',ts,'$.channelSlug',channel_slug,'$.action',action)
        FROM control_actions ORDER BY id DESC LIMIT 200",[])?))
}

fn snapshot(db: &Connection, r: &Audit, model: &str, id: Option<i64>) -> Result<u8> {
    let mut active = vec![];
    let mut stmt = db.prepare_cached(
        "SELECT rule_id,severity,unixepoch()-unixepoch(updated_at) FROM incidents
        WHERE channel_slug IS ? AND model=? AND state='open'",
    )?;
    let mut rows = stmt.query(params![r.channel_slug, model])?;
    while let Some(row) = rows.next()? {
        let Ok(kind) = serde_json::from_value(json!(row.get::<_, String>(0)?)) else {
            continue;
        };
        let severity =serde_json::from_value(json!(row.get::<_, String>(1)?))?;
        active.push((kind, severity, row.get::<_, i64>(2)?));
    }
    let mut observed = vec![];
    let mut stmt = db.prepare(
        "SELECT rule_id,json_extract(payload,'$.score'),unixepoch()-unixepoch(ts)
        FROM evidence WHERE id IN (
          SELECT max(id) FROM evidence WHERE source='probe' AND channel_slug IS ? AND model=?
            AND unixepoch(ts)>unixepoch()-21600 AND json_extract(payload,'$.score') IS NOT NULL
          GROUP BY rule_id
        )",
    )?;
    let mut rows = stmt.query(params![r.channel_slug, model])?;
    while let Some(row) = rows.next()? {
        let Ok(kind) = serde_json::from_value(json!(row.get::<_, String>(0)?)) else {
            continue;
        };
        observed.push((kind, row.get::<_, f64>(1)?, row.get::<_, i64>(2)?));
    }
    let mut score = health::score(r, active, observed);
    score["ts"] = json!(r.ts);
    score["model"] = json!(model);
    score["channelSlug"] = json!(r.channel_slug);
    db.execute(
        "INSERT INTO health_snapshots(audit_id,ts,channel_slug,model,payload) VALUES(?,?,?,?,?)",
        params![id, r.ts, r.channel_slug, model, score.to_string()],
    )?;
    Ok(score["score"].as_u64().unwrap() as u8)
}

enum Observation<'a> {
    Passive(&'a Performance),
    Probe(&'a str),
}

impl Observation<'_> {
    // A missing measurement neither advances nor resets a recovery streak.
    fn clean(&self, rule: &str, r: &Audit) -> Result<Option<bool>> {
        use AlertType::*;
        let hits = match self {
            Self::Probe(current) => return Ok((*current == rule).then_some(true)),
            Self::Passive(hits) => hits,
        };
        if rule.starts_with("PROBE_") || rule.starts_with("QUOTA_") || rule == "FPD_DEGRADATION" {
            return Ok(None);
        }
        let Ok(kind) = serde_json::from_value::<AlertType>(json!(rule)) else {
            return Ok(None);
        };
        let observed = match kind {
            TpsAnomalyFast | TpsAnomalySlow | TtftDrift | SseCadenceShift => {
                return Ok(hits.get(&kind).map(|hit| !hit));
            }
            ModelMismatch => r
                .returned_model
                .as_deref()
                .is_some_and(|m| !m.is_empty() && m != "<synthetic>"),
            ReasoningDropped if detector::tool_only(r) => false,
            ReasoningShrinking | ThinkingShrinking if detector::tool_dominated(r) => false,
            ReasoningDropped | ReasoningShrinking => {
                r.reasoning_tokens.is_some_and(|v| v > 0)
                    || r.thinking_blocks > 0
                    || r.thinking_chars > 0
            }
            ThinkingShrinking => r.thinking_chars > 0,
            SignatureMissing | SignatureFormat => {
                r.signature_complete && r.signature_format_valid == Some(true)
            }
            CacheCollapse => r.cached_input_tokens.is_some(),
            BillingDrop => r.visible_text_bytes > 0 && r.output_tokens.is_some(),
            IdPrefixShift => r.response_id.is_some(),
            _ => true,
        };
        Ok(observed.then_some(true))
    }
}

// With no open incident there is nothing to hold open, so callers may clear their state.
pub fn recovery_ready(
    db: &Connection,
    channel: Option<&str>,
    model: &str,
    rule: &str,
    clean: bool,
) -> Result<bool> {
    Ok(db
        .query_row(
            "UPDATE incidents SET clean_streak=CASE WHEN ?1 THEN clean_streak+1 ELSE 0 END
             WHERE channel_slug IS ?2 AND model=?3 AND rule_id=?4 AND state='open'
             RETURNING clean_streak>=3",
            params![clean, channel, model, rule],
            |row| row.get(0),
        )
        .optional()?
        .unwrap_or(true))
}

fn incidents(
    db: &Connection,
    cfg: &ServerConfig,
    r: &Audit,
    model: &str,
    observation: Observation<'_>,
    audit_id: Option<i64>,
) -> Result<()> {
    let now = Utc::now().timestamp();
    let suppress_front = !r.alerts.is_empty()
        && cfg.downstream.enabled
        && r.source == AuditSource::Front
        && r.response_id.as_deref().is_none_or(|v| v.trim().is_empty())
        && matches!(observation, Observation::Passive(_))
        && db.query_row(
            "SELECT EXISTS(SELECT 1 FROM audits WHERE source='channel' AND model=?1 AND unixepoch(ts)>=unixepoch(?2)-5)",
            params![model, r.ts],
            |row| row.get::<_, bool>(0),
        )?;
    for a in &r.alerts {
        let rule = json!(a.kind);
        let severity = json!(a.severity);
        let mut payload = json!(a);
        payload["channelSlug"] = json!(r.channel_slug);
        payload["model"] = json!(model);
        payload["ts"] = json!(r.ts);
        let data = config::redact(&payload.to_string(), "");
        db.execute("INSERT INTO evidence(ts,source,channel_slug,model,rule_id,payload) VALUES(?,?,?,?,?,?)",params![r.ts,json!(r.source).as_str(),r.channel_slug,model,rule.as_str(),data])?;
        let (id,acked):(i64,bool)=db.query_row(
            "INSERT INTO incidents(channel_slug,model,rule_id,state,severity,ts,updated_at,occurrences,message)
             VALUES(?,?,?,'open',?,?,?,1,?) ON CONFLICT DO UPDATE SET
               updated_at=excluded.updated_at, occurrences=occurrences+1, clean_streak=0,
               severity=CASE WHEN instr('low medium high critical',excluded.severity)>instr('low medium high critical',severity)
                 THEN excluded.severity ELSE severity END,message=excluded.message
             RETURNING id,acked",
            params![r.channel_slug,model,rule.as_str(),severity.as_str(),r.ts,r.ts,config::redact(&a.message,"")],
            |row|Ok((row.get(0)?,row.get(1)?)))?;
        let mut paired = false;
        if !acked
            && a.severity != Severity::Low
            && cfg.downstream.enabled
            && !model.is_empty()
            && let Some(response) = r.response_id.as_deref().filter(|v| !v.trim().is_empty())
            && let Some(audit) = audit_id
            && matches!(r.source, AuditSource::Channel | AuditSource::Front)
            && (cfg.notifications.telegram.enabled || cfg.notifications.webhook.enabled)
        {
            let (source, opposite) = if r.source == AuditSource::Front {
                ("front", "channel")
            } else {
                ("channel", "front")
            };
            let ms = chrono::DateTime::parse_from_rfc3339(&r.ts)?.timestamp_millis();
            let telegram = cfg.notifications.telegram.enabled
                .then(|| notify::recipient(&cfg.notifications, "telegram")).transpose()?;
            let webhook = cfg.notifications.webhook.enabled
                .then(|| notify::recipient(&cfg.notifications, "webhook")).transpose()?;
            let peer:Option<i64>=db.query_row("SELECT audit_id FROM audit_links l WHERE response_id=?1 AND model=?2 AND rule=?3 AND source=?4 AND at_ms BETWEEN ?5-5000 AND ?5+5000 AND peer IS NULL
                AND (?6 IS NULL OR EXISTS(SELECT 1 FROM notification_outbox n WHERE n.incident_id=l.incident_id AND destination='telegram' AND recipient=?6 AND phase='alert' AND delivery_state NOT IN ('cancelled','failed')))
                AND (?7 IS NULL OR EXISTS(SELECT 1 FROM notification_outbox n WHERE n.incident_id=l.incident_id AND destination='webhook' AND recipient=?7 AND phase='alert' AND delivery_state NOT IN ('cancelled','failed')))
                ORDER BY abs(at_ms-?5),audit_id LIMIT 1",params![response,model,rule.as_str(),opposite,ms,telegram,webhook],|r|r.get(0)).optional()?;
            if let Some(other) = peer {
                db.execute(
                    "UPDATE audit_links SET peer=? WHERE audit_id=? AND rule=?",
                    params![audit, other, rule.as_str()],
                )?;
            }
            // A repeated rule on one audit keeps the pairing its first alert made.
            paired = db.query_row(
                "INSERT INTO audit_links VALUES(?,?,?,?,?,?,?,?)
                 ON CONFLICT(audit_id,rule) DO UPDATE SET incident_id=excluded.incident_id,peer=coalesce(peer,excluded.peer)
                 RETURNING peer IS NOT NULL",
                params![audit, rule.as_str(), response, model, source, ms, id, peer],
                |row| row.get(0),
            )?;
        }
        if !acked && !paired && !suppress_front {
            notify::enqueue(db, &cfg.notifications, Some(id), a.severity, &data, now)?;
        }
    }
    if r.completed && r.error_schema.is_none() && !r.parse_capped {
        let mut stmt = db.prepare(
            "SELECT id,rule_id FROM incidents WHERE channel_slug IS ? AND model=? AND state='open'",
        )?;
        let open = stmt
            .query_map(params![r.channel_slug, model], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (id, rule) in open {
            if r.alerts.iter().any(|a| json!(a.kind) == rule) {
                continue;
            }
            let Some(clean) = observation.clean(&rule, r)? else {
                continue;
            };
            if !recovery_ready(db, r.channel_slug.as_deref(), model, &rule, clean)? {
                continue;
            }
            db.execute(
                "UPDATE incidents SET state='recovered',updated_at=? WHERE id=?",
                params![r.ts, id],
            )?;
            notify::cancel_pending(db, id, Some(now))?;
            let data = json!({"ts":r.ts,"severity":"recovery","type":rule,"model":model,"channelSlug":r.channel_slug,"message":"异常已恢复"});
            notify::enqueue(
                db,
                &cfg.notifications,
                Some(id),
                Severity::Recovery,
                &data.to_string(),
                now,
            )?;
        }
    }
    Ok(())
}

pub fn probe_result(
    db: &Connection,
    cfg: &ServerConfig,
    id: i64,
    channel: &str,
    model: &str,
    kind: AlertType,
    g: &crate::probes::Grade,
) -> Result<()> {
    let model = identity::canonical(model);
    let rule = json!(kind);
    let mut r = Audit {
        source: AuditSource::Probe,
        channel_slug: (channel != "front").then(|| channel.into()),
        ts: config::now(),
        completed: g.status == "PASS",
        ..Default::default()
    };
    db.execute("INSERT INTO evidence(ts,source,channel_slug,model,rule_id,payload) VALUES(?,'probe',?,?,?,?)",params![r.ts,r.channel_slug,model,rule.as_str(),json!({"runId":id,"status":g.status,"score":(g.status!="INCONCLUSIVE").then_some(g.score),"details":g.details}).to_string()])?;
    if matches!(g.status, "FAIL" | "DEGRADED") {
        let status_zh = if g.status == "FAIL" {
            "失败"
        } else {
            "降级"
        };
        r.alerts.push(Alert::new(
            kind,
            if g.status == "FAIL" {
                Severity::High
            } else {
                Severity::Medium
            },
            format!(
                "{} 判定{}（{}/100 分），任务 #{id}",
                notify::rule_label(rule.as_str().unwrap()),
                status_zh,
                g.score
            ),
        ));
    }
    incidents(
        db,
        cfg,
        &r,
        &model,
        Observation::Probe(rule.as_str().unwrap()),
        None,
    )?;
    // Preserve the latest measured passive coverage when an active grade arrives.
    if let Some(data)=values(db,"SELECT payload FROM audits WHERE channel_slug IS ? AND model=? AND source IN ('front','channel') AND completed=1 AND unixepoch(ts)>unixepoch()-21600 ORDER BY id DESC LIMIT 1",params![r.channel_slug,model])?.pop(){
        let mut latest:Audit=serde_json::from_value(data)?;
        latest.ts=r.ts;
        return snapshot(db,&latest,&model,None).map(|_|())
    }
    snapshot(db, &r, &model, None).map(|_| ())
}

pub fn verification(cfg: &ServerConfig, v: &VerifyRecord) -> Result<()> {
    let mut db = open()?;
    let tx = db.transaction()?;
    tx.execute(
        "INSERT INTO probe_runs(ts,source,channel_slug,payload) VALUES(?,'probe',?,?)",
        params![v.ts, v.channel_slug, json!(v).to_string()],
    )?;
    let mut r = Audit {
        source: AuditSource::Probe,
        channel_slug: v.channel_slug.clone(),
        ts: v.ts.clone(),
        completed: v.verdict == "Consistent",
        ..Default::default()
    };
    if v.suspected_swap {
        r.alerts.push(Alert::new(
            AlertType::FpdDegradation,
            Severity::High,
            v.verdict_note.clone(),
        ));
    }
    incidents(
        &tx,
        cfg,
        &r,
        &identity::canonical(&v.requested_model),
        Observation::Probe("FPD_DEGRADATION"),
        None,
    )?;
    tx.commit()?;
    Ok(())
}

pub fn migrate(db: &mut Connection, path: &Path) -> Result<usize> {
    ensure!(path.is_dir(), "missing v2 directory");
    let tx = db.transaction()?;
    let mut imported = 0;
    for (name, table) in [
        ("audit", "audits"),
        ("alerts", "evidence"),
        ("verify", "probe_runs"),
    ] {
        let file = path.join(format!("{name}.jsonl"));
        if !file.try_exists()? {
            continue;
        }
        let fields = match name {
            "audit" => ",model,status,completed,error_schema,response_id",
            "alerts" => ",model,rule_id",
            _ => "",
        };
        let extra = match name {
            "audit" => {
                ",json_extract(?3,'$.requestedModel'),json_extract(?3,'$.status'),json_extract(?3,'$.completed'),json_extract(?3,'$.errorSchema'),json_extract(?3,'$.responseId')"
            }
            "alerts" => ",json_extract(?3,'$.requestedModel'),json_extract(?3,'$.type')",
            _ => "",
        };
        let mut stmt = tx.prepare(&format!(
            "INSERT INTO {table}(ts,source,channel_slug,payload,import_key{fields})
             VALUES(?1,'legacy',?2,?3,?4{extra}) ON CONFLICT(import_key) DO NOTHING"
        ))?;
        for (i, line) in BufReader::new(File::open(&file)?).lines().enumerate() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let mut v: Value = serde_json::from_str(&line)
                .with_context(|| format!("{}:{}", file.display(), i + 1))?;
            ensure!(
                v.is_object(),
                "{}:{} expected object",
                file.display(),
                i + 1
            );
            v["source"] = json!("legacy");
            if v.get("channelSlug").is_none() {
                v["channelSlug"] = Value::Null;
            }
            if name == "audit" && !v["errorMessage"].is_null() {
                v["errorMessage"] = json!("legacy_error");
                v["errorSchema"] = json!("legacy_error");
            }
            let hash = blake3::hash(format!("{name}:{i}:{line}").as_bytes()).to_hex();
            imported += stmt.execute(params![
                v["ts"].as_str().unwrap_or(""),
                v["channelSlug"].as_str(),
                config::redact(&v.to_string(), ""),
                hash.as_str()
            ])?;
        }
    }
    tx.commit()?;
    Ok(imported)
}
pub fn export(db: &Connection, mut out: impl Write) -> Result<()> {
    for (kind, table) in [
        ("audit", "audits"),
        ("alert", "evidence"),
        ("verify", "probe_runs"),
    ] {
        let max_id: i64 = db.query_row(
            &format!("SELECT coalesce(max(rowid),0) FROM {table}"),
            [],
            |r| r.get(0),
        )?;
        let mut last = 0;
        loop {
            // Finish each read before writing so a slow consumer never pins the WAL.
            let page = export_page(db, table, last, max_id)?;
            let Some(row) = page.last() else { break };
            last = row.0;
            for (_, payload, source, channel) in page {
                let mut v: Value = serde_json::from_str(&payload)?;
                v["recordType"] = json!(kind);
                v["source"] = json!(source);
                v["channelSlug"] = json!(channel);
                writeln!(out, "{v}")?;
            }
        }
    }
    Ok(())
}
type ExportRow = (i64, String, String, Option<String>);
fn export_page(db: &Connection, table: &str, last: i64, max_id: i64) -> Result<Vec<ExportRow>> {
    let mut stmt = db.prepare(&format!(
        "SELECT rowid,payload,source,channel_slug FROM {table} WHERE rowid>? AND rowid<=? ORDER BY rowid LIMIT 500"
    ))?;
    let rows = stmt.query_map([last, max_id], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}
fn used_bytes(db: &Connection) -> Result<u64> {
    Ok(db.query_row("SELECT (page_count-freelist_count)*page_size FROM pragma_page_count,pragma_freelist_count,pragma_page_size",[],|r|r.get(0))?)
}
fn enforce_budget(db: &mut Connection, cfg: &ServerConfig) -> Result<()> {
    if used_bytes(db)? > cfg.max_disk_bytes {
        let deadline = Instant::now() + Duration::from_millis(50);
        prune_until(db, cfg.retention_days, cfg.max_disk_bytes, Some(deadline))?;
    }
    Ok(())
}

fn unlink_artifact(path: &str) {
    let path = Path::new(path);
    if path.starts_with("data/artifacts")
        && path.components().all(|c| matches!(c, Component::Normal(_)))
        && let Err(err) = std::fs::remove_file(path)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        eprintln!("artifact cleanup {}: {err}", path.display());
    }
}
fn prune_artifacts(db: &Connection, cutoff: i64, expired: impl Fn() -> bool) -> Result<usize> {
    let mut stmt = db.prepare("DELETE FROM artifacts WHERE rowid IN (SELECT rowid FROM artifacts WHERE unixepoch(ts)<? LIMIT 128) RETURNING path")?;
    let mut n = 0;
    loop {
        let paths = stmt
            .query_map([cutoff], |r| r.get::<_, Option<String>>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        n += paths.len();
        for path in paths.iter().flatten() {
            unlink_artifact(path);
        }
        if paths.len() < 128 || expired() {
            return Ok(n);
        }
    }
}

pub fn prune(db: &mut Connection, days: u32, budget: u64) -> Result<usize> {
    prune_until(db, days, budget, None)
}
// Every table still gets one batch after the deadline, so short passes always progress.
fn prune_until(
    db: &mut Connection,
    days: u32,
    budget: u64,
    deadline: Option<Instant>,
) -> Result<usize> {
    let expired = || deadline.is_some_and(|at| Instant::now() >= at);
    let cutoff = Utc::now().timestamp() - i64::from(days.max(1)) * 86400;
    let mut n = 0;
    db.execute(
        "DELETE FROM probe_budget WHERE day < date('now','-2 days')",
        [],
    )?;
    db.execute("DELETE FROM breaker_signals WHERE updated_at<?", [cutoff])?;
    db.execute_batch("DELETE FROM telegram_replies WHERE id IN (SELECT id FROM telegram_replies WHERE state IN ('sent','failed') AND created_at<unixepoch()-604800 LIMIT 128);
    DELETE FROM telegram_commands WHERE rowid IN (SELECT rowid FROM telegram_commands WHERE state NOT IN ('active','refresh') AND created_at<unixepoch()-2592000 LIMIT 128);")?;
    let protected = "NOT EXISTS(SELECT 1 FROM notification_outbox WHERE incident_id=incidents.id AND delivery_state NOT IN ('failed','cancelled','sent'))";
    let recovered = format!("state='recovered' AND unixepoch(updated_at)<unixepoch()-60 AND {protected}");
    let delivered = "delivery_state IN ('failed','cancelled','sent') AND NOT EXISTS(SELECT 1 FROM notification_outbox n WHERE n.incident_id=notification_outbox.incident_id AND n.delivery_state NOT IN ('failed','cancelled','sent'))";
    // Disk pressure must not erase the rows that back the 30 minute alert cooldown.
    let cooled = format!("{delivered} AND coalesce(sent_at,created_at)<unixepoch()-1800");
    n += prune_artifacts(db, cutoff, expired)?;
    for (table, condition, age) in [
        (
            "probe_runs",
            "id NOT IN (SELECT id FROM scheduled_jobs) AND id NOT IN (SELECT run_id FROM telegram_commands WHERE state='active' AND run_id IS NOT NULL) AND id NOT IN (SELECT run_id FROM channel_breakers WHERE run_id IS NOT NULL)",
            "unixepoch(ts)",
        ),
        ("health_snapshots", "audit_id IS NULL", "unixepoch(ts)"),
        ("audits", "1", "unixepoch(ts)"),
        ("evidence", "1", "unixepoch(ts)"),
        ("live_baselines", "1", "unixepoch(ts)"),
        ("control_actions", "1", "unixepoch(ts)"),
        (
            "notification_outbox",
            delivered,
            "coalesce(sent_at,created_at)",
        ),
        ("incidents", recovered.as_str(), "unixepoch(updated_at)"),
    ] {
        let sql = format!(
            "DELETE FROM {table} WHERE rowid IN (SELECT rowid FROM {table} WHERE {condition} AND {age}<? LIMIT 128)"
        );
        loop {
            let count = db.execute(&sql, [cutoff])?;
            n += count;
            if count < 128 || expired() {
                break;
            }
        }
    }
    let mut used = used_bytes(db)?;
    // Free an extra tenth so steady writes do not trigger retention on every batch.
    let target = if used > budget {
        budget - budget / 10
    } else {
        budget
    };
    while used > target {
        let mut removed = 0;
        for (table, filter, order) in [
            ("quota_samples", "1", "ts"),
            ("control_actions", "1", "ts"),
            ("audits", "1", "ts"),
            ("evidence", "1", "ts"),
            (
                "probe_runs",
                "id NOT IN (SELECT id FROM scheduled_jobs) AND id NOT IN (SELECT run_id FROM telegram_commands WHERE state='active' AND run_id IS NOT NULL) AND id NOT IN (SELECT run_id FROM channel_breakers WHERE run_id IS NOT NULL)",
                "ts",
            ),
            ("notification_outbox", cooled.as_str(), "created_at"),
            ("incidents", recovered.as_str(), "updated_at"),
        ] {
            removed=db.execute(&format!("DELETE FROM {table} WHERE rowid IN (SELECT rowid FROM {table} WHERE {filter} ORDER BY {order} LIMIT ?)"),[((used-target)/4096+1).min(128)])?;
            if removed > 0 {
                break;
            }
        }
        if removed == 0 {
            eprintln!("retention: protected records and schema exceed maxDiskBytes");
            break;
        }
        n += removed;
        if expired() {
            break;
        }
        used = used_bytes(db)?;
    }
    db.execute_batch("PRAGMA incremental_vacuum(128); PRAGMA wal_checkpoint(PASSIVE);")?;
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn record() -> Audit {
        Audit {
            ts: config::now(),
            protocol: Protocol::Responses,
            requested_model: Some("gpt-6.3-astra".into()),
            returned_model: Some("gpt-6.3-astra".into()),
            completed: true,
            status: 200,
            output_tokens: Some(150),
            tps: Some(90.),
            ..Default::default()
        }
    }
    #[test]
    fn wal_pragmas_freeze_versions_retention_and_recovery() {
        let temp = tempfile::tempdir().unwrap();
        let mut db = connect(&temp.path().join("wal.db")).unwrap();
        let mut cfg = config::parse_config("{}").unwrap();
        cfg.notifications.telegram.enabled = true;
        init(&mut db, &cfg).unwrap();
        assert_eq!(
            db.query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))
                .unwrap(),
            "wal"
        );
        for (name, value) in [
            ("synchronous", 1),
            ("cache_size", -2048),
            ("mmap_size", 0),
            ("busy_timeout", 3000),
            ("wal_autocheckpoint", 512),
            ("journal_size_limit", 67108864),
            ("foreign_keys", 1),
        ] {
            assert_eq!(
                db.query_row(&format!("PRAGMA {name}"), [], |r| r.get::<_, i64>(0))
                    .unwrap(),
                value
            );
        }
        let key = detector::key(&record());
        for _ in 0..5 {
            persist(&db, &cfg, &mut record()).unwrap();
        }
        assert_eq!(freeze(&mut db, &key).unwrap()["active"], true);
        assert_eq!(freeze(&mut db, &key).unwrap()["version"], 2);
        activate(&mut db, 2).unwrap();
        assert_eq!(diff(&db, 1, Some(2)).unwrap()["delta"]["tps"], 0.);
        for _ in 0..3 {
            let mut r = record();
            r.returned_model = Some("gpt-6-luna".into());
            persist(&db, &cfg, &mut r).unwrap();
        }
        assert_eq!(live(&db, &key).unwrap().count, 5);
        let count = |db: &Connection, table: &str| {
            db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| {
                r.get::<_, usize>(0)
            })
            .unwrap()
        };
        assert_eq!(count(&db, "incidents"), 1);
        assert_eq!(count(&db, "notification_outbox"), 1);
        assert_eq!(
            notify::accept_pending(&db, Utc::now().timestamp()).unwrap(),
            1
        );
        for _ in 0..3 {
            persist(&db, &cfg, &mut record()).unwrap();
        }
        assert_eq!(count(&db, "notification_outbox"), 2);
        for i in 0..4 {
            let mut r = record();
            r.completed = false;
            r.status = 500;
            r.error_schema = Some(if i < 3 { "old" } else { "new" }.into());
            persist(&db, &cfg, &mut r).unwrap();
            if i == 3 {
                for kind in [AlertType::Availability, AlertType::ErrorSchemaShift] {
                    assert!(r.alerts.iter().any(|a| a.kind == kind));
                }
            }
        }
        db.execute("UPDATE audits SET ts='2000-01-01' WHERE id=1", [])
            .unwrap();
        assert_eq!(prune(&mut db, 1, u64::MAX).unwrap(), 1);
        prune(&mut db, 7, 1).unwrap();
        for table in ["audits", "health_snapshots", "audit_features"] {
            assert_eq!(count(&db, table), 0);
        }
        assert_eq!(count(&db, "golden_baselines"), 2);
        assert!(count(&db, "notification_outbox") >= 2);
    }

    #[test]
    fn prune_unlinks_only_expired_artifacts_inside_the_archive() -> Result<()> {
        let mut db = Connection::open_in_memory()?;
        init(&mut db, &config::parse_config("{}")?)?;
        std::fs::create_dir_all("data/artifacts")?;
        let dir = tempfile::tempdir_in("data/artifacts")?;
        let name = dir.path().file_name().unwrap().to_str().unwrap();
        for (ts, file, path) in [
            ("2000-01-01", "old", format!("{name}/old")),
            ("2000-01-01", "escape", format!("{name}/../{name}/escape")),
            (config::now().as_str(), "new", format!("{name}/new")),
        ] {
            std::fs::write(dir.path().join(file), "x")?;
            db.execute(
                "INSERT INTO artifacts(ts,path) VALUES(?,?)",
                params![ts, format!("data/artifacts/{path}")],
            )?;
        }
        assert_eq!(prune(&mut db, 7, u64::MAX)?, 2);
        for (file, kept) in [("old", false), ("escape", true), ("new", true)] {
            assert_eq!(dir.path().join(file).exists(), kept, "{file}");
        }
        Ok(())
    }

    #[test]
    fn response_id_is_stored_and_backfilled() -> Result<()> {
        let mut db = Connection::open_in_memory()?;
        let cfg = config::parse_config("{}")?;
        init(&mut db, &cfg)?;
        let mut r = record();
        r.response_id = Some("resp_live".into());
        persist(&db, &cfg, &mut r)?;
        let legacy = tempfile::tempdir()?;
        std::fs::write(
            legacy.path().join("audit.jsonl"),
            r#"{"ts":"2026-01-01","responseId":"resp_legacy"}"#,
        )?;
        assert_eq!(migrate(&mut db, legacy.path())?, 1);
        let ids = |db: &Connection| {
            values(
                db,
                "SELECT json_quote(response_id) FROM audits ORDER BY id",
                [],
            )
        };
        assert_eq!(ids(&db)?, [json!("resp_live"), json!("resp_legacy")]);
        db.execute_batch(
            "DROP TRIGGER audits_fill_response_id; DROP INDEX audit_response_pair; ALTER TABLE audits DROP COLUMN response_id;",
        )?;
        for _ in 0..2 {
            init(&mut db, &cfg)?;
            assert_eq!(ids(&db)?, [json!("resp_live"), json!("resp_legacy")]);
        }
        Ok(())
    }

    #[test]
    fn low_and_transient_medium_and_duplicate_front_do_not_spam_outbox() {
        let mut db = Connection::open_in_memory().unwrap();
        let mut cfg = config::parse_config(
            r#"{"downstream":{"enabled":true},"channels":[{"slug":"magpie-codex","upstream":"http://127.0.0.1:3425","model":"codex/gpt-6.3-astra"}]}"#,
        )
        .unwrap();
        cfg.notifications.telegram.enabled = true;
        init(&mut db, &cfg).unwrap();

        let outbox_count = |db: &Connection| -> usize {
            db.query_row(
                "SELECT count(*) FROM notification_outbox WHERE delivery_state!='cancelled'",
                [],
                |r| r.get(0),
            )
            .unwrap()
        };

        let clean = Performance::from([(AlertType::TpsAnomalySlow, false)]);
        let observe = |r: &Audit| {
            incidents(
                &db, &cfg, r, "gpt-6.3-astra", Observation::Passive(&clean), None,
            ).unwrap()
        };
        // 1. Low incident + recovery -> 0 outbox rows
        let mut low = record();
        low.alerts.push(Alert::new(
            AlertType::TpsAnomalySlow,
            Severity::Low,
            "慢".into(),
        ));
        observe(&low);
        assert_eq!(outbox_count(&db), 0);
        for _ in 0..3 {
            observe(&record());
        }
        assert_eq!(outbox_count(&db), 0);

        // 2. Medium incident recovering before 15m delay -> cancels pending & sends 0 recovery
        let mut med = record();
        med.requested_effort = Some("medium".into());
        med.alerts.push(Alert::new(
            AlertType::ReasoningDropped,
            Severity::Medium,
            "缺失".into(),
        ));
        observe(&med);
        assert_eq!(outbox_count(&db), 1);
        let mut ok = record();
        ok.reasoning_tokens = Some(20);
        for _ in 0..3 {
            observe(&ok);
        }
        assert_eq!(outbox_count(&db), 0);

        // 3. Downstream channel audit suppresses duplicate front notification within 5s
        let mut ch = record();
        ch.response_id = Some("same".into());
        ch.source = AuditSource::Channel;
        ch.channel_slug = Some("magpie-codex".into());
        ch.returned_model = Some("gpt-6-luna".into());
        persist(&db, &cfg, &mut ch).unwrap();
        assert_eq!(outbox_count(&db), 1);
        let mut front = record();
        front.response_id = Some("same".into());
        front.source = AuditSource::Front;
        front.returned_model = Some("gpt-6-luna".into());
        persist(&db, &cfg, &mut front).unwrap();
        assert_eq!(outbox_count(&db), 1);
    }

    fn legacy_schema(db: &Connection) -> Result<()> {
        db.execute_batch(
            "CREATE TABLE incidents(id INTEGER PRIMARY KEY, channel_slug TEXT, model TEXT, rule_id TEXT,
                state TEXT, severity TEXT, ts TEXT, updated_at TEXT, occurrences INTEGER, acked INTEGER DEFAULT 0, message TEXT);
             CREATE TABLE notification_outbox(id INTEGER PRIMARY KEY, destination TEXT, dedup_key TEXT,
                created_at INTEGER, next_attempt INTEGER, attempts INTEGER DEFAULT 0, sent_at INTEGER,payload TEXT);",
        )?;
        Ok(())
    }

    #[test]
    fn upgrade_links_renamed_quota_by_id_and_opening_time() -> Result<()> {
        let mut db = Connection::open_in_memory()?;
        legacy_schema(&db)?;
        let cfg = config::parse_config(
            r#"{"notify":{"telegram":{"chatId":42},"webhook":{"url":"https://example.org/new"}}}"#,
        )?;
        let opened = "2026-12-22T15:00:00Z";
        db.execute(
            "INSERT INTO incidents(id,channel_slug,model,rule_id,state,severity,ts)
             VALUES(42,'moved','renamed (alice)','QUOTA_5H_HIGH','open','high',?)",
            [opened],
        )?;
        for (dest, id, ts, sent) in [
            ("telegram", 42, opened, Some(101)),
            ("webhook", 42, opened, None),
            ("webhook", 41, opened, None),
            ("webhook", 42, "2026-12-21T15:00:00Z", None),
        ] {
            let key = format!(r#"{dest}:quota:{id}:"high":"{ts}":1800"#);
            let event = json!({"ts":ts,"type":"QUOTA_5H_HIGH","severity":"high",
                              "channelSlug":"old","model":"original (alice)"});
            db.execute(
                "INSERT INTO notification_outbox(destination,dedup_key,created_at,next_attempt,sent_at,payload)
                 VALUES(?,?,100,100,?,?)",
                params![dest,key,sent,event.to_string()],
            )?;
        }
        for _ in 0..2 {
            init(&mut db, &cfg)?;
            assert_eq!(values(&db,
                "SELECT json_array(destination,json_extract(payload,'$.incidentId'),sent_at,recipient)
                 FROM notification_outbox ORDER BY id",[])?,
                vec![json!(["telegram",42,101,notify::recipient(&cfg.notifications,"telegram")?]),
                     json!(["webhook",42,null,notify::recipient(&cfg.notifications,"webhook")?])]);
            assert_eq!(
                values(
                    &db,
                    "SELECT json_array(incident_id,destination,recipient,delivered_at) FROM incident_deliveries",
                    []
                )?,
                vec![json!([
                    42,
                    "telegram",
                    notify::recipient(&cfg.notifications, "telegram")?,
                    101
                ])]
            );
        }
        assert_eq!(notify::accept_pending(&db, 102)?, 1);
        Ok(())
    }

    #[test]
    fn upgrade_binds_transport_only_receipts_once() -> Result<()> {
        let mut db = Connection::open_in_memory()?;
        legacy_schema(&db)?;
        db.execute_batch(
            "INSERT INTO incidents(id,state,ts) VALUES(1,'open','start');
             CREATE TABLE incident_deliveries(incident_id INTEGER NOT NULL, destination TEXT NOT NULL,
                delivered_at INTEGER NOT NULL, PRIMARY KEY(incident_id,destination),
                FOREIGN KEY(incident_id) REFERENCES incidents(id) ON DELETE CASCADE);
             INSERT INTO incident_deliveries VALUES(1,'telegram',100);",
        )?;
        let mut cfg =
            config::parse_config(r#"{"notify":{"telegram":{"enabled":true,"chatId":42}}}"#)?;
        init(&mut db, &cfg)?;
        let original = notify::recipient(&cfg.notifications, "telegram")?;
        cfg.notifications.telegram.chat_id = json!(43);
        init(&mut db, &cfg)?;
        assert_eq!(
            values(
                &db,
                "SELECT json_array(incident_id,destination,recipient,delivered_at) FROM incident_deliveries",
                []
            )?,
            vec![json!([1, "telegram", original, 100])]
        );
        notify::enqueue(
            &db,
            &cfg.notifications,
            Some(1),
            Severity::Recovery,
            r#"{"type":"MODEL_MISMATCH"}"#,
            200,
        )?;
        assert!(values(&db, "SELECT payload FROM notification_outbox", [])?.is_empty());
        db.execute("DELETE FROM incidents", [])?;
        assert!(values(&db, "SELECT json(incident_id) FROM incident_deliveries", [])?.is_empty());
        Ok(())
    }

    #[test]
    fn upgrade_existing_incidents_idempotently() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("legacy.db");
        let cfg = config::parse_config("{}")?;
        let db = connect(&path)?;
        legacy_schema(&db)?;
        db.execute("INSERT INTO incidents(model,rule_id,state,occurrences,ts) VALUES('m','MODEL_MISMATCH','open',7,'2026-01-02')",[])?;
        for ts in ["2026-01-01", "2026-01-02"] {
            let event = json!({"ts":ts,"model":"m","type":"MODEL_MISMATCH","severity":"critical"});
            db.execute("INSERT INTO notification_outbox(destination,sent_at,payload) VALUES('telegram',1,?)", [event.to_string()])?;
        }
        drop(db);
        for expected in [0, 1] {
            let mut db = connect(&path)?;
            init(&mut db, &cfg)?;
            let row = db.query_row("SELECT clean_streak,occurrences FROM incidents", [], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
            })?;
            assert_eq!(row, (expected, 7));
            let linked = values(
                &db,
                "SELECT payload FROM notification_outbox ORDER BY id",
                [],
            )?;
            assert!(linked[0]["incidentId"].is_null());
            assert_eq!(linked[1]["incidentId"], 1);
            assert_eq!(db.query_row("SELECT delivered_at FROM incident_deliveries WHERE incident_id=1 AND destination='telegram'",[],|row|row.get::<_,i64>(0))?,1);
            db.execute("UPDATE incidents SET clean_streak=1", [])?;
        }
        Ok(())
    }

    #[test]
    fn consecutive_recovery_resets_and_suppressed_reopen_has_no_recovery() -> Result<()> {
        let mut db = Connection::open_in_memory()?;
        let mut cfg = config::parse_config("{}")?;
        cfg.notifications.telegram.enabled = true;
        init(&mut db, &cfg)?;
        let observe = |model: Option<&str>| {
            let mut r = record();
            r.returned_model = model.map(str::to_owned);
            persist(&db, &cfg, &mut r)
        };
        let state = || {
            db.query_row(
                "SELECT state,clean_streak FROM incidents ORDER BY id DESC LIMIT 1",
                [],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
            )
        };
        let clean = Some("gpt-6.3-astra");
        let mismatch = Some("gpt-6-luna");
        observe(mismatch)?;
        assert_eq!(state()?, ("open".into(), 0));
        assert_eq!(notify::accept_pending(&db, Utc::now().timestamp())?, 1);
        observe(clean)?;
        observe(None)?;
        assert_eq!(state()?, ("open".into(), 1));
        observe(clean)?;
        assert_eq!(state()?, ("open".into(), 2));
        for _ in 0..2 {
            observe(mismatch)?;
            assert_eq!(state()?, ("open".into(), 0));
            for n in 1..=2 {
                observe(clean)?;
                assert_eq!(state()?, ("open".into(), n));
            }
            observe(clean)?;
            assert_eq!(state()?, ("recovered".into(), 3));
        }
        assert_eq!(
            db.query_row("SELECT count(*) FROM notification_outbox", [], |r| r
                .get::<_, usize>(0))?,
            2
        );
        Ok(())
    }

    #[test]
    fn persisted_streaks_are_per_bucket_and_jitter_interrupts_recovery() -> Result<()> {
        let mut db = Connection::open_in_memory()?;
        let cfg = config::parse_config("{}")?;
        init(&mut db, &cfg)?;
        let observe = |tps, effort: &str| -> Result<bool> {
            let mut r = record();
            r.requested_effort = Some(effort.into());
            r.tps = tps;
            persist(&db, &cfg, &mut r)?;
            Ok(r.alerts.iter().any(|a| a.kind == AlertType::TpsAnomalyFast))
        };
        for effort in ["low", "none"] {
            for _ in 0..6 {
                observe(Some(90.), effort)?;
            }
            for _ in 0..2 {
                assert!(!observe(Some(300.), effort)?);
            }
        }
        assert!(observe(Some(300.), "low")?);
        let streak = || {
            db.query_row(
                "SELECT clean_streak FROM incidents WHERE state='open'",
                [],
                |r| r.get::<_, usize>(0),
            )
        };
        for _ in 0..2 {
            observe(Some(90.), "low")?;
        }
        observe(None, "low")?;
        assert_eq!(streak()?, 2);
        assert!(!observe(Some(300.), "low")?);
        assert_eq!(streak()?, 0);
        Ok(())
    }

    #[test]
    fn availability_quarantines_samples_but_persists_streak_resets() -> Result<()> {
        let mut db = Connection::open_in_memory()?;
        let cfg = config::parse_config("{}")?;
        init(&mut db, &cfg)?;
        let key = detector::key(&record());
        let observe = |tps| -> Result<Vec<AlertType>> {
            let mut r = record();
            r.tps = Some(tps);
            persist(&db, &cfg, &mut r)?;
            Ok(r.alerts.into_iter().map(|a| a.kind).collect())
        };
        for _ in 0..5 {
            observe(90.)?;
        }
        for _ in 0..2 {
            assert!(observe(300.)?.is_empty());
        }
        for _ in 0..3 {
            let mut r = record();
            r.completed = false;
            r.status = 503;
            r.error_schema = Some("unavailable".into());
            persist(&db, &cfg, &mut r)?;
        }
        assert_eq!(observe(90.)?, [AlertType::Availability]);
        assert_eq!(live(&db, &key)?.count, 5);
        for hit in 1..=3 {
            let alerts = observe(300.)?;
            assert_eq!(alerts.contains(&AlertType::TpsAnomalyFast), hit == 3);
        }
        assert_eq!(live(&db, &key)?.count, 5);
        Ok(())
    }

    #[test]
    fn recovery_cancels_pending_high_and_critical_without_receipts() -> Result<()> {
        let mut db = Connection::open_in_memory()?;
        let mut cfg = config::parse_config("{}")?;
        cfg.notifications.telegram.enabled = true;
        cfg.notifications.webhook.enabled = true;
        init(&mut db, &cfg)?;
        let mut anomaly = record();
        anomaly.returned_model = Some("gpt-6-luna".into());
        anomaly.signature_kind = Some("openai_encrypted".into());
        anomaly.signature_format_valid = Some(false);
        persist(&db, &cfg, &mut anomaly)?;
        assert_eq!(
            db.execute(
                "UPDATE notification_outbox SET attempts=1,next_attempt=unixepoch()+30",
                []
            )?,
            4
        );
        for _ in 0..3 {
            let mut clean = record();
            clean.signature_kind = Some("openai_encrypted".into());
            clean.signature_complete = true;
            clean.signature_format_valid = Some(true);
            persist(&db, &cfg, &mut clean)?;
        }
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM incidents WHERE state='recovered'",
                [],
                |row| row.get::<_, usize>(0)
            )?,
            2
        );
        assert_eq!(
            db.query_row("SELECT count(*) FROM notification_outbox", [], |row| row
                .get::<_, usize>(
                0
            ))?,
            0
        );
        Ok(())
    }

    #[test]
    fn upgrade_and_link_index() -> Result<()> {
        let mut db = Connection::open_in_memory()?;
        db.execute_batch("CREATE TABLE notification_outbox(id INTEGER PRIMARY KEY,destination TEXT,dedup_key TEXT,created_at INTEGER,next_attempt INTEGER,attempts INTEGER DEFAULT 0,sent_at INTEGER,payload TEXT);
        INSERT INTO notification_outbox(destination,created_at,next_attempt,sent_at,payload) VALUES('telegram',100,100,101,'{}'),('webhook',200,1100,NULL,'{\"severity\":\"medium\"}');")?;
        let cfg = config::parse_config("{}")?;
        init(&mut db, &cfg)?;
        init(&mut db, &cfg)?;
        assert_eq!(db.query_row("SELECT group_concat(delivery_state,',') FROM (SELECT delivery_state FROM notification_outbox ORDER BY id)",[],|r|r.get::<_,String>(0))?,"sent,merging");
        let plan=db.query_row("EXPLAIN QUERY PLAN SELECT audit_id FROM audit_links WHERE response_id='r' AND model='m' AND rule='t' AND source='channel' AND at_ms BETWEEN 1 AND 5000 AND peer IS NULL",[],|r|r.get::<_,String>(3))?;
        assert!(plan.contains("link_match"));
        Ok(())
    }
    #[test]
    fn availability_counts_current_and_ignores_input() -> Result<()> {
        let mut db = Connection::open_in_memory()?;
        let cfg = config::parse_config("{}")?;
        init(&mut db, &cfg)?;
        for status in [
            200, 200, 200, 200, 200, 200, 200, 200, 200, 500, 429, 400, 400,
        ] {
            db.execute("INSERT INTO audits(ts,source,model,status,completed,error_schema,payload) VALUES('now','front','m',?,1,CASE WHEN ?>=400 THEN 'bad' END,'{}')",[status,status])?;
        }
        let mut r = record();
        r.status = 500;
        r.error_schema = Some("bad".into());
        reliability(&db, &mut r, "m")?;
        assert!(r.alerts.is_empty());
        db.execute("DELETE FROM audits WHERE id=1", [])?;
        reliability(&db, &mut r, "m")?;
        assert!(r.alerts[0].message.contains("11 次有效请求失败 3 次"));
        assert!(r.alerts[0].message.contains("限流 1 次"));
        Ok(())
    }
}
