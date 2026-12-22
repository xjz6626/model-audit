mod writer;
use crate::{
    config,
    detector::{self, Live, Sample},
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
    path::Path,
};
pub use writer::Writer;

pub const DB: &str = "data/model-audit.sqlite3";
pub fn open() -> Result<Connection> {
    connect(Path::new(DB))
}
fn connect(path: &Path) -> Result<Connection> {
    let db = Connection::open(path)?;
    db.execute_batch("PRAGMA busy_timeout=3000; PRAGMA synchronous=NORMAL; PRAGMA cache_size=-2048; PRAGMA mmap_size=0; PRAGMA wal_autocheckpoint=512; PRAGMA foreign_keys=ON;")?;
    Ok(db)
}
pub fn init(db: &mut Connection, cfg: &ServerConfig) -> Result<()> {
    db.execute_batch("PRAGMA auto_vacuum=INCREMENTAL; PRAGMA journal_mode=WAL;")?;
    let tx = db.transaction()?;
    tx.execute_batch(include_str!("schema.sql"))?;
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
pub fn baselines(db: &Connection) -> Result<Value> {
    let mut stmt =
        db.prepare("SELECT bucket,ts,payload FROM live_baselines ORDER BY ts DESC LIMIT 500")?;
    let mut rows = stmt.query([])?;
    let mut short = vec![];
    while let Some(row) = rows.next()? {
        let b: Live = serde_json::from_str(&row.get::<_, String>(2)?)?;
        short.push(json!({"bucket":row.get::<_,String>(0)?,"ts":row.get::<_,String>(1)?,"count":b.count,"samples":b.short.len(),"metrics":b.summary()}));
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
    let mut stmt=db.prepare_cached("SELECT error_schema FROM audits WHERE channel_slug IS ? AND model=? AND source IN ('front','channel') ORDER BY id DESC LIMIT 19")?;
    let recent = stmt
        .query_map(params![r.channel_slug, model], |row| {
            row.get::<_, Option<String>>(0)
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let errors: Vec<_> = recent.iter().flatten().collect();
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
    let n = errors.len() + usize::from(r.error_schema.is_some());
    if n >= 3 && n * 4 > recent.len() {
        r.alerts.push(Alert::new(
            AlertType::Availability,
            Severity::High,
            format!("上游连续失败 {n}/{} 次", recent.len() + 1),
        ));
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
    let aliases = cfg
        .channels
        .iter()
        .find(|c| Some(&c.slug) == r.channel_slug.as_ref())
        .map(|c| &c.allowed_aliases);
    r.alerts = detector::evaluate(
        r,
        &features,
        &mut base,
        reference.as_ref(),
        &cfg.anomaly,
        aliases.unwrap_or(&Aliases::default()),
    );
    if !matches!(r.source, AuditSource::Legacy | AuditSource::Probe) {
        reliability(db, r, &model)?;
        if r.completed
            && r.error_schema.is_none()
            && !r.parse_capped
            && (200..300).contains(&r.status)
            && !model.is_empty()
            && !r
                .alerts
                .iter()
                .any(|a| a.hard() || a.kind == AlertType::Availability)
            && !base.short.is_empty()
        {
            db.execute(
                "INSERT OR REPLACE INTO live_baselines VALUES(?,?,?)",
                params![key, r.ts, serde_json::to_string(&base)?],
            )?;
        }
    }
    let payload = config::redact(&serde_json::to_string(&r)?, "");
    db.execute("INSERT INTO audits(ts,source,channel_slug,model,bucket,status,completed,error_schema,payload) VALUES(?,?,?,?,?,?,?,?,?)",
        params![r.ts,json!(r.source).as_str(),r.channel_slug,model,key,r.status,r.completed,r.error_schema,payload])?;
    let id = db.last_insert_rowid();
    db.execute(
        "INSERT INTO audit_features VALUES(?,?)",
        params![id, serde_json::to_string(&features)?],
    )?;
    incidents(db, cfg, r, &model, None)?;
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
            match identity::resolve(&model, r.returned_model.as_ref().unwrap(), aliases.unwrap()) {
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
        let kind = serde_json::from_value(json!(row.get::<_, String>(0)?))?;
        let severity = serde_json::from_value(json!(row.get::<_, String>(1)?))?;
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
        let kind = serde_json::from_value(json!(row.get::<_, String>(0)?))?;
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

// Missing evidence cannot resolve an incident from a previous request.
fn observed(rule: &str, r: &Audit) -> bool {
    match rule {
        "MODEL_MISMATCH" => r
            .returned_model
            .as_deref()
            .is_some_and(|m| !m.is_empty() && m != "<synthetic>"),
        "REASONING_DROPPED" | "REASONING_SHRINKING" => {
            r.reasoning_tokens.is_some_and(|v| v > 0) || r.thinking_blocks > 0
        }
        "THINKING_SHRINKING" => r.thinking_chars > 0,
        "SIGNATURE_MISSING" | "SIGNATURE_FORMAT" => {
            r.signature_complete && r.signature_format_valid == Some(true)
        }
        "CACHE_COLLAPSE" => r.cached_input_tokens.is_some(),
        "BILLING_DROP" => r.visible_text_bytes > 0 && r.output_tokens.is_some(),
        "TPS_ANOMALY_FAST" | "TPS_ANOMALY_SLOW" => r.tps.is_some(),
        "TTFT_DRIFT" => r.ttft_any_ms.is_some(),
        "SSE_CADENCE_SHIFT" => r.inter_event_ms_p50.is_some(),
        "ID_PREFIX_SHIFT" => r.response_id.is_some(),
        _ => true,
    }
}
fn incidents(
    db: &Connection,
    cfg: &ServerConfig,
    r: &Audit,
    model: &str,
    probe_rule: Option<&str>,
) -> Result<()> {
    let now = Utc::now().timestamp();
    let suppress_front = cfg.downstream.enabled
        && r.source == AuditSource::Front
        && probe_rule.is_none()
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
               updated_at=excluded.updated_at, occurrences=occurrences+1,
               severity=excluded.severity,message=excluded.message
             RETURNING id,acked",
            params![r.channel_slug,model,rule.as_str(),severity.as_str(),r.ts,r.ts,config::redact(&a.message,"")],
            |row|Ok((row.get(0)?,row.get(1)?)))?;
        if !acked && !suppress_front {
            notify::enqueue(db, &cfg.notifications, id, a.severity, &data, now)?;
        }
    }
    if r.completed && r.error_schema.is_none() && !r.parse_capped {
        let mut stmt = db.prepare(
            "SELECT id,rule_id,severity FROM incidents WHERE channel_slug IS ? AND model=? AND state='open'",
        )?;
        let open = stmt
            .query_map(params![r.channel_slug, model], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (id, rule, sev) in open {
            let same_source = match probe_rule {
                Some(current) => rule == current,
                None => {
                    !rule.starts_with("PROBE_")
                        && !rule.starts_with("QUOTA_")
                        && rule != "FPD_DEGRADATION"
                }
            };
            if !same_source || !observed(&rule, r) || r.alerts.iter().any(|a| json!(a.kind) == rule)
            {
                continue;
            }
            db.execute(
                "UPDATE incidents SET state='recovered',updated_at=? WHERE id=?",
                params![r.ts, id],
            )?;
            let cancelled = notify::cancel_pending(
                db,
                r.channel_slug.as_deref(),
                model,
                &rule,
                now,
            )?;
            if sev == "low" || cancelled || suppress_front {
                continue;
            }
            let data = json!({"ts":r.ts,"severity":"recovery","type":rule,"model":model,"channelSlug":r.channel_slug,"message":"异常已恢复"});
            notify::enqueue(
                db,
                &cfg.notifications,
                id,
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
        let status_zh = if g.status == "FAIL" { "失败" } else { "降级" };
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
    incidents(db, cfg, &r, &model, rule.as_str())?;
    // Preserve the latest measured passive coverage when an active grade arrives.
    if let Some(data)=values(db,"SELECT payload FROM audits WHERE channel_slug IS ? AND model=? AND source IN ('front','channel') AND unixepoch(ts)>unixepoch()-21600 ORDER BY id DESC LIMIT 1",params![r.channel_slug,model])?.pop(){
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
        Some("FPD_DEGRADATION"),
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
            "audit" => ",model,status,completed,error_schema",
            "alerts" => ",model,rule_id",
            _ => "",
        };
        let extra = match name {
            "audit" => {
                ",json_extract(?3,'$.requestedModel'),json_extract(?3,'$.status'),json_extract(?3,'$.completed'),json_extract(?3,'$.errorSchema')"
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
        let mut stmt = db.prepare(&format!(
            "SELECT payload,source,channel_slug FROM {table} ORDER BY id"
        ))?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let mut v: Value = serde_json::from_str(&row.get::<_, String>(0)?)?;
            v["recordType"] = json!(kind);
            v["source"] = json!(row.get::<_, String>(1)?);
            v["channelSlug"] = json!(row.get::<_, Option<String>>(2)?);
            writeln!(out, "{v}")?;
        }
    }
    Ok(())
}
fn used_bytes(db: &Connection) -> Result<u64> {
    Ok(db.query_row("SELECT (page_count-freelist_count)*page_size FROM pragma_page_count,pragma_freelist_count,pragma_page_size",[],|r|r.get(0))?)
}
fn enforce_budget(db: &mut Connection, cfg: &ServerConfig) -> Result<()> {
    if used_bytes(db)? > cfg.max_disk_bytes {
        prune(db, cfg.retention_days, cfg.max_disk_bytes)?;
    }
    Ok(())
}

pub fn prune(db: &mut Connection, days: u32, budget: u64) -> Result<usize> {
    let cutoff = Utc::now().timestamp() - i64::from(days.max(1)) * 86400;
    let tx = db.transaction()?;
    let mut n = 0;
    n+=tx.execute("DELETE FROM probe_runs WHERE unixepoch(ts)<? AND id NOT IN (SELECT id FROM scheduled_jobs) AND id NOT IN (SELECT run_id FROM channel_breakers WHERE run_id IS NOT NULL)",[cutoff])?;
    n += tx.execute(
        "DELETE FROM health_snapshots WHERE audit_id IS NULL AND unixepoch(ts)<?",
        [cutoff],
    )?;
    tx.execute("DELETE FROM breaker_signals WHERE updated_at<?", [cutoff])?;
    tx.execute(
        "DELETE FROM probe_budget WHERE day < date('now','-2 days')",
        [],
    )?;
    for table in [
        "audits",
        "evidence",
        "live_baselines",
        "control_actions",
        "artifacts",
    ] {
        n += tx.execute(
            &format!("DELETE FROM {table} WHERE unixepoch(ts)<?"),
            [cutoff],
        )?;
    }
    n += tx.execute(
        "DELETE FROM incidents WHERE state='recovered' AND unixepoch(updated_at)<?",
        [cutoff],
    )?;
    n += tx.execute("DELETE FROM notification_outbox WHERE sent_at<?", [cutoff])?;
    loop {
        let used = used_bytes(&tx)?;
        if used <= budget {
            break;
        }
        let mut removed = 0;
        for (table, filter, order) in [
            ("audits", "1", "ts"),
            ("evidence", "1", "ts"),
            (
                "probe_runs",
                "id NOT IN (SELECT id FROM scheduled_jobs) AND id NOT IN (SELECT run_id FROM channel_breakers WHERE run_id IS NOT NULL)",
                "ts",
            ),
            ("notification_outbox", "sent_at IS NOT NULL", "created_at"),
            ("incidents", "state='recovered'", "updated_at"),
            ("live_baselines", "1", "ts"),
        ] {
            removed=tx.execute(&format!("DELETE FROM {table} WHERE rowid IN (SELECT rowid FROM {table} WHERE {filter} ORDER BY {order} LIMIT ?)"),[((used-budget)/4096+1).min(512)])?;
            if removed > 0 {
                break;
            }
        }
        if removed == 0 {
            eprintln!("retention: protected records and schema exceed maxDiskBytes");
            break;
        }
        n += removed;
    }
    tx.commit()?;
    db.execute_batch("PRAGMA incremental_vacuum; PRAGMA wal_checkpoint(TRUNCATE);")?;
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
        for _ in 0..2 {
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
    fn low_and_transient_medium_and_duplicate_front_do_not_spam_outbox() {
        let mut db = Connection::open_in_memory().unwrap();
        let mut cfg = config::parse_config(
            r#"{"downstream":{"enabled":true},"channels":[{"slug":"magpie-codex","upstream":"http://127.0.0.1:3425","model":"codex/gpt-6.3-astra"}]}"#,
        )
        .unwrap();
        cfg.notifications.telegram.enabled = true;
        init(&mut db, &cfg).unwrap();

        let outbox_count = |db: &Connection| -> usize {
            db.query_row("SELECT count(*) FROM notification_outbox", [], |r| r.get(0))
                .unwrap()
        };

        // 1. Low incident + recovery -> 0 outbox rows
        let mut low = record();
        low.alerts.push(Alert::new(
            AlertType::TpsAnomalySlow,
            Severity::Low,
            "慢".into(),
        ));
        incidents(&db, &cfg, &low, "gpt-6.3-astra", None).unwrap();
        assert_eq!(outbox_count(&db), 0);
        incidents(&db, &cfg, &record(), "gpt-6.3-astra", None).unwrap();
        assert_eq!(outbox_count(&db), 0);

        // 2. Medium incident recovering before 15m delay -> cancels pending & sends 0 recovery
        let mut med = record();
        med.requested_effort = Some("medium".into());
        med.alerts.push(Alert::new(
            AlertType::ReasoningDropped,
            Severity::Medium,
            "缺失".into(),
        ));
        incidents(&db, &cfg, &med, "gpt-6.3-astra", None).unwrap();
        assert_eq!(outbox_count(&db), 1);
        let mut ok = record();
        ok.reasoning_tokens = Some(20);
        incidents(&db, &cfg, &ok, "gpt-6.3-astra", None).unwrap();
        assert_eq!(outbox_count(&db), 0);

        // 3. Downstream channel audit suppresses duplicate front notification within 5s
        let mut ch = record();
        ch.source = AuditSource::Channel;
        ch.channel_slug = Some("magpie-codex".into());
        ch.returned_model = Some("gpt-6-luna".into());
        persist(&db, &cfg, &mut ch).unwrap();
        assert_eq!(outbox_count(&db), 1);
        let mut front = record();
        front.source = AuditSource::Front;
        front.returned_model = Some("gpt-6-luna".into());
        persist(&db, &cfg, &mut front).unwrap();
        assert_eq!(outbox_count(&db), 1);
    }
}
