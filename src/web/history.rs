use super::*;
use rusqlite::{OptionalExtension, params_from_iter, types::Value as Sql};
const EVENT: &str = "json_object('id',id,'channelSlug',channel_slug,'model',model,'type',rule_id,'state',state,'severity',severity,'ts',updated_at,'occurrences',occurrences,'acked',acked,'message',message,'cleanStreak',clean_streak)";
fn mask(row: &mut Value, cfg: &ServerConfig) {
    if cfg.admin.mask_accounts == Some(true)
        && row["type"]
            .as_str()
            .is_some_and(|s| s.starts_with("QUOTA_"))
    {
        row["model"] = json!("配额账号（已隐藏）");
    }
}
// Holds only the supplied filters so SQLite can match them to its indexes.
#[derive(Clone)]
struct Where {
    sql: String,
    args: Vec<Sql>,
}
impl Where {
    fn new() -> Self {
        Self { sql: "true".into(), args: vec![] }
    }
    // Every `?` in the term refers to the same argument.
    fn number(&mut self, term: &str, arg: Option<i64>) {
        self.push(term, arg.map(Sql::from));
    }
    fn text(&mut self, term: &str, arg: Option<&str>) {
        self.push(term, arg.map(|s| Sql::from(s.to_owned())));
    }
    fn push(&mut self, term: &str, arg: Option<Sql>) {
        if let Some(arg) = arg {
            self.args.push(arg);
            let slot = format!("?{}", self.args.len());
            self.sql.push_str(" AND ");
            self.sql.push_str(&term.replace('?', &slot));
        }
    }
    fn channel(&mut self, slug: Option<&str>) {
        let term = if slug == Some("front") {
            "coalesce(channel_slug,?)=?"
        } else {
            "channel_slug=?"
        };
        self.text(term, slug);
    }
}
pub(super) fn page(db: &Connection, cfg: &ServerConfig, q: &Filters, events: bool) -> Result<Value> {
    let limit = q.get("limit").map(str::parse::<i64>).transpose()?
        .unwrap_or(if events { 200 } else { 100 });
    ensure!(limit > 0, "limit must be positive");
    let cursor = q.get("before").map(str::parse::<i64>).transpose()?;
    let time = |key: &str| -> Result<Option<i64>> {
        Ok(q.get(key).map(|s| chrono::DateTime::parse_from_rfc3339(s).map(|t| t.timestamp_millis())).transpose()?)
    };
    let (from, to) = (time("from")?, time("to")?);
    if !events {
        return audits(db, q, cursor, from, to, limit.min(200));
    }
    let state = match q.get("state").or_else(|| q.get("status")).unwrap_or("all") {
        "open" => Some("open"),
        "recovered" if q.get("state").is_none() => Some("recovered"),
        "resolved" => Some("recovered"),
        "all" => None,
        _ => anyhow::bail!("invalid incident state"),
    };
    let severity = q.get("severity");
    ensure!(
        matches!(
            severity,
            None | Some("critical" | "high" | "medium" | "low")
        ),
        "invalid severity"
    );
    let priority = match q.get("sort").unwrap_or("priority") {
        "priority" => {
            "state='open' DESC,CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3
                WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC,"
        }
        "recent" => "",
        _ => anyhow::bail!("invalid incident sort"),
    };
    let model = if cfg.admin.mask_accounts == Some(true) {
        "CASE WHEN rule_id GLOB 'QUOTA_*' THEN NULL ELSE model END"
    } else {
        "model"
    };
    let mut filter = Where::new();
    filter.number("id<?", cursor);
    filter.channel(q.get("channel"));
    filter.text(&format!("instr(lower({model}),lower(?))>0"), q.get("model"));
    filter.text(
        "?=CASE WHEN rule_id GLOB 'QUOTA_*' THEN 'quota'
            WHEN rule_id GLOB 'PROBE_*' OR rule_id='FPD_DEGRADATION' THEN 'probe'
            WHEN channel_slug IS NULL THEN 'front' ELSE 'channel' END",
        q.get("source"),
    );
    filter.text("rule_id=?", q.get("rule"));
    filter.text("state=?", state);
    filter.number("unixepoch(updated_at,'subsec')*1000>=?", from);
    filter.number("unixepoch(updated_at,'subsec')*1000<=?", to);
    filter.text("severity=?", severity);
    filter.text(
        &format!("instr(lower(coalesce({model},'')),lower(?))=0"),
        q.get("exclude_model"),
    );
    let sql = format!(
        "SELECT {EVENT} FROM incidents WHERE {} ORDER BY {priority}updated_at DESC,id DESC LIMIT {}",
        filter.sql,
        limit.min(500)
    );
    let mut rows = storage::values(db, &sql, params_from_iter(filter.args))?;
    for row in &mut rows {
        mask(row, cfg)
    }
    Ok(Value::Array(rows))
}

fn audits(db: &Connection, q: &Filters, cursor: Option<i64>, from: Option<i64>, to: Option<i64>, limit: i64) -> Result<Value> {
    let layer = match q.get("layer").unwrap_or("all") {
        "all" => None,
        "front" | "channel" => q.get("layer"),
        _ => anyhow::bail!("invalid audit layer"),
    };
    let channel = q.get("channel");
    let source = q.get("source");
    let dedup = q.get("dedup").unwrap_or("false").parse::<bool>()?;
    let merge = dedup && layer.is_none() && channel.is_none() && source.is_none();
    let mut filter = Where::new();
    if channel.is_some() {
        filter.channel(channel);
        filter.sql.push_str(" AND source!='legacy'");
    }
    filter.text(
        "(instr(lower(model),lower(?))>0
          OR instr(lower(json_extract(payload,'$.requestedModel')),lower(?))>0)",
        q.get("model"),
    );
    // The unary plus keeps the newest-first scan. The source index would sort every match.
    filter.text("+source=?", layer);
    filter.text("+source=?", source);
    filter.text(
        "EXISTS(SELECT 1 FROM json_each(payload,'$.alerts') WHERE json_extract(value,'$.type')=?)",
        q.get("rule"),
    );
    filter.number("status=?", q.get("status").map(str::parse).transpose()?);
    filter.text("json_extract(payload,'$.terminationReason')=?", q.get("reason"));
    filter.number("unixepoch(ts,'subsec')*1000>=?", from);
    filter.number("unixepoch(ts,'subsec')*1000<=?", to);
    let mut newest = filter.clone();
    newest.number("id<?", cursor);
    let mut recent = db.prepare(&format!(
        "SELECT id,source,json_set(payload,'$.id',id) FROM audits WHERE {} ORDER BY id DESC LIMIT {}",
        newest.sql,
        if merge { limit * 2 } else { limit }
    ))?;
    let mut rows = recent.query(params_from_iter(newest.args))?;
    // The empty check lets SQLite use the partial audit_response_pair index.
    let mut other = db.prepare(&format!(
        "SELECT id,json_set(payload,'$.id',id) FROM audits WHERE {}
         AND response_id=? AND response_id!='' AND source=? AND id<? ORDER BY id DESC",
        filter.sql
    ))?;
    let mut paired = HashSet::new();
    let mut result = Vec::new();
    while let Some(row) = rows.next()? {
        let id: i64 = row.get(0)?;
        if paired.contains(&id) {
            continue;
        }
        let source: String = row.get(1)?;
        let mut audit: Value = serde_json::from_str(&row.get::<_, String>(2)?)?;
        if dedup {
            audit["layers"] = json!([source]);
        }
        if merge
            && matches!(source.as_str(), "front" | "channel")
            && let Some(response_id) = audit["responseId"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
        {
            let opposite = if source == "front" {
                "channel"
            } else {
                "front"
            };
            let mut args = filter.args.clone();
            args.extend([
                Sql::from(response_id.to_owned()),
                Sql::from(opposite.to_owned()),
                Sql::from(id),
            ]);
            let mut matches = other.query(params_from_iter(args))?;
            while let Some(pair) = matches.next()? {
                if !paired.insert(pair.get::<_, i64>(0)?) {
                    continue;
                }
                if source == "front" {
                    audit = serde_json::from_str(&pair.get::<_, String>(1)?)?;
                }
                audit["pairedLayer"] = json!("front");
                audit["layers"] = json!(["channel", "front"]);
                break;
            }
        }
        result.push(audit);
        if result.len() == limit as usize {
            break;
        }
    }
    Ok(Value::Array(result))
}

pub(super) fn detail(
    db: &Connection,
    cfg: &ServerConfig,
    id: i64,
    events: bool,
) -> Result<Option<Value>> {
    let mut row = if events {
        storage::values(
            db,
            &format!("SELECT {EVENT} FROM incidents WHERE id=?"),
            [id],
        )?
    } else {
        storage::values(
            db,
            "SELECT json_set(payload,'$.id',id) FROM audits WHERE id=?",
            [id],
        )?
    };
    let Some(mut data) = row.pop() else {
        return Ok(None);
    };
    if events {
        mask(&mut data, cfg);
        data["deliveries"] = json!(storage::values(
            db,
            "SELECT json_object('target',destination,'phase',phase,'state',delivery_state,'mergeUntil',merge_until,'createdAt',created_at,'sentAt',sent_at,'attempts',attempts) FROM notification_outbox WHERE incident_id=? ORDER BY id DESC LIMIT 50",
            [id]
        )?);
    } else {
        let live:Option<String>=db.query_row("SELECT l.payload FROM audits a JOIN live_baselines l ON l.bucket=a.bucket WHERE a.id=?",[id],|r|r.get(0)).optional()?;
        if let Some(s) = live {
            data["progress"] = serde_json::from_str::<crate::detector::Live>(&s)?
                .progress(cfg.anomaly.warmup_samples.clamp(1, 20));
        }
        data["links"] = json!(storage::values(
            db,
            "SELECT json_object('rule',rule,'peer',peer,'incidentId',incident_id) FROM audit_links WHERE audit_id=?",
            [id]
        )?);
    }
    Ok(Some(data))
}
