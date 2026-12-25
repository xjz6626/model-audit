use crate::{
    control::breaker,
    probes::{ProbeRunner, Request},
    scheduler, storage,
    types::ServerConfig,
};
use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri, header},
    response::{Html, IntoResponse, Response},
};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

struct Admin {
    cfg: Arc<ServerConfig>,
    token: Option<String>,
    dropped: Arc<AtomicU64>,
}
pub fn router(cfg: Arc<ServerConfig>, dropped: Arc<AtomicU64>) -> Result<Router> {
    let token = match &cfg.admin.bearer_token_env {
        Some(name) => Some(std::env::var(name).context("missing admin bearer token")?),
        None => cfg.admin.bearer_token.clone(),
    };
    ensure!(
        token.as_ref().is_none_or(|t| !t.trim().is_empty()),
        "empty admin token"
    );
    Ok(Router::new().fallback(handle).with_state(Arc::new(Admin {
        cfg,
        token,
        dropped,
    })))
}

async fn handle(
    State(admin): State<Arc<Admin>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(origin) = headers.get(header::ORIGIN) {
        let host = headers
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .unwrap_or_default();
        if !["http", "https"]
            .iter()
            .any(|s| origin.as_bytes() == format!("{s}://{host}").as_bytes())
        {
            return StatusCode::FORBIDDEN.into_response();
        }
    }
    if method == Method::GET {
        match uri.path() {
            "/" => return Html(include_str!("index.html")).into_response(),
            "/app.js" => {
                return (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("app.js"),
                )
                    .into_response();
            }
            "/style.css" => {
                return (
                    [(header::CONTENT_TYPE, "text/css")],
                    include_str!("style.css"),
                )
                    .into_response();
            }
            _ => {}
        }
    }
    if let Some(token) = &admin.token
        && !headers
            .get(header::AUTHORIZATION)
            .is_some_and(|v| v.as_bytes() == format!("Bearer {token}").as_bytes())
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if method == Method::GET
        && let Some(id) = uri
            .path()
            .strip_prefix("/api/v3/artifacts/")
            .and_then(|p| p.strip_suffix("/preview"))
            .and_then(|s| s.parse::<i64>().ok())
    {
        return match tokio::task::spawn_blocking(move || preview(id))
            .await
            .unwrap()
        {
            Ok(Some(bytes)) => (
                [
                    (header::CONTENT_TYPE, "image/svg+xml"),
                    (
                        header::CONTENT_SECURITY_POLICY,
                        "default-src 'none'; sandbox",
                    ),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                    (header::CACHE_CONTROL, "no-store"),
                ],
                bytes,
            )
                .into_response(),
            Ok(None) => StatusCode::NOT_FOUND.into_response(),
            Err(e) => {
                eprintln!("preview: {e:#}");
                StatusCode::INTERNAL_SERVER_ERROR.into_response()
            }
        };
    }
    let result = tokio::task::spawn_blocking(move || api(&admin, &method, &uri, &body))
        .await
        .unwrap();
    match result {
        Ok(Some(value)) => ([(header::CACHE_CONTROL, "no-store")], Json(value)).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            eprintln!("admin API: {e:#}");
            (
                StatusCode::BAD_REQUEST,
                Json(json!({"error":"管理接口请求失败"})),
            )
                .into_response()
        }
    }
}

fn channel(db: &Connection, cfg: &ServerConfig, slug: &str) -> Result<Option<Value>> {
    let mut c = if slug == "front" {
        json!({"slug":"front","upstream":crate::config::public_upstream(cfg)})
    } else if let Some(c) = cfg.channels.iter().find(|c| c.slug == slug) {
        json!(c)
    } else {
        return Ok(None);
    };
    let key = (slug != "front").then_some(slug);
    c["latest"] = storage::values(
        db,
        "SELECT payload FROM health_snapshots WHERE channel_slug IS ? ORDER BY id DESC LIMIT 1",
        [key],
    )?
    .pop()
    .unwrap_or(Value::Null);
    c["requests"] = json!(db.query_row(
        "SELECT count(*) FROM audits WHERE channel_slug IS ? AND source!='legacy'",
        [key],
        |r| r.get::<_, u64>(0)
    )?);
    Ok(Some(c))
}
pub fn channels(db: &Connection, cfg: &ServerConfig) -> Result<Value> {
    let mut list = vec![];
    for slug in std::iter::once("front").chain(cfg.channels.iter().map(|c| c.slug.as_str())) {
        list.push(channel(db, cfg, slug)?.unwrap());
    }
    Ok(Value::Array(list))
}
pub fn metrics(db: &Connection, dropped: Option<u64>) -> Result<Value> {
    let sql = "SELECT json_object(
         'audits',(SELECT count(*) FROM audits),
         'openIncidents',(SELECT count(*) FROM incidents WHERE state='open'),
         'openCriticalHigh',(SELECT count(*) FROM incidents WHERE state='open' AND severity IN ('critical','high')),
         'pending',(SELECT count(*) FROM notification_outbox WHERE sent_at IS NULL),
         'failures',(SELECT count(*) FROM audits WHERE error_schema IS NOT NULL))";
    let mut data = storage::values(db, sql, [])?.pop().unwrap();
    data["audit_dropped_total"] = json!(dropped);
    Ok(data)
}
#[derive(Default)]
struct Filters(HashMap<String, String>);

impl Filters {
    fn parse(uri: &Uri) -> Result<Self> {
        let url = reqwest::Url::parse(&format!("http://localhost{uri}"))?;
        Ok(Self(
            url.query_pairs()
                .into_owned()
                .filter(|(_, v)| !v.is_empty())
                .collect(),
        ))
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }
}

pub fn incidents(db: &Connection) -> Result<Value> {
    filtered_incidents(db, &Filters::default())
}

fn filtered_incidents(db: &Connection, q: &Filters) -> Result<Value> {
    let state = match q.get("state").unwrap_or("all") {
        "open" => Some("open"),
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
        "priority" => true,
        "recent" => false,
        _ => anyhow::bail!("invalid incident sort"),
    };
    let limit = q.get("limit").unwrap_or("200").parse::<usize>()?.min(500);
    ensure!(limit > 0, "limit must be positive");
    Ok(Value::Array(storage::values(
        db,
        "SELECT json_object('id',id,'channelSlug',channel_slug,'model',model,'type',rule_id,
           'state',state,'severity',severity,'ts',updated_at,'occurrences',occurrences,
           'acked',acked,'message',message,'cleanStreak',clean_streak)
         FROM incidents
         WHERE (?1 IS NULL OR state=?1) AND (?2 IS NULL OR severity=?2)
           AND (?3 IS NULL OR coalesce(channel_slug,'front')=?3)
           AND (?4 IS NULL OR instr(lower(model),lower(?4))>0)
           AND (?5 IS NULL OR instr(lower(model),lower(?5))=0)
           AND (?6 IS NULL OR rule_id=?6)
         ORDER BY CASE WHEN ?7 THEN state='open' END DESC,
           CASE WHEN ?7 THEN CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3
               WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END END DESC,
           updated_at DESC,id DESC LIMIT ?8",
        params![
            state,
            severity,
            q.get("channel"),
            q.get("model"),
            q.get("exclude_model"),
            q.get("rule"),
            priority,
            limit
        ],
    )?))
}

fn audits(db: &Connection, q: &Filters) -> Result<Value> {
    let layer = match q.get("layer").unwrap_or("all") {
        "all" => None,
        "front" | "channel" => q.get("layer"),
        _ => anyhow::bail!("invalid audit layer"),
    };
    let channel = q.get("channel");
    let model = q.get("model");
    let dedup = q.get("dedup").unwrap_or("false").parse::<bool>()?;
    let mut recent = db.prepare(
        "SELECT id,source,payload FROM audits
         WHERE (?1 IS NULL OR (coalesce(channel_slug,'front')=?1 AND source!='legacy'))
           AND (?2 IS NULL OR instr(lower(model),lower(?2))>0
              OR instr(lower(json_extract(payload,'$.requestedModel')),lower(?2))>0)
           AND (?3 IS NULL OR source=?3)
         ORDER BY id DESC LIMIT ?4",
    )?;
    let merge = dedup && layer.is_none() && channel.is_none();
    // Each logical request consumes at most two rows. Look up the older half
    // by index even when it falls outside the recent list.
    let mut rows = recent.query(params![
        channel,
        model,
        layer,
        if merge { 200 } else { 100 }
    ])?;
    let mut other = db.prepare(
        "SELECT id,payload FROM audits WHERE json_extract(payload,'$.responseId')=?1
         AND source=?2 AND id<?3 AND (?4 IS NULL OR instr(lower(model),lower(?4))>0
              OR instr(lower(json_extract(payload,'$.requestedModel')),lower(?4))>0)
         ORDER BY id DESC",
    )?;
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
            let mut matches = other.query(params![response_id, opposite, id, model])?;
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
        if result.len() == 100 {
            break;
        }
    }
    Ok(Value::Array(result))
}

fn api(admin: &Admin, method: &Method, uri: &Uri, body: &[u8]) -> Result<Option<Value>> {
    let Some(route) = uri.path().strip_prefix("/api/v3/") else {
        return Ok(None);
    };
    let mut db = storage::open()?;
    let parts = route.split('/').collect::<Vec<_>>();
    let filters = Filters::parse(uri)?;
    let slug = filters.get("channel");
    let v = match (method.as_str(), parts.as_slice()) {
        ("GET", ["breakers"]) => breaker::status(&db, &admin.cfg, slug)?,
        ("GET", ["control-log"]) => storage::control_log(&db)?,
        ("GET", ["quotas"]) => crate::quota::list(&db, &admin.cfg)?,
        ("POST", ["quotas", "check"]) => {
            let handle = tokio::runtime::Handle::current();
            handle.block_on(crate::quota::check_now(&admin.cfg))?
        }
        ("POST", ["breakers", slug, op @ ("simulate" | "restore")]) => {
            if !admin.cfg.channels.iter().any(|c| c.slug == *slug) {
                return Ok(None);
            }
            #[derive(serde::Deserialize, Default)]
            #[serde(default, deny_unknown_fields)]
            struct Options {
                reason: Option<String>,
                apply: bool,
            }
            let opts: Options = if body.is_empty() {
                Options::default()
            } else {
                serde_json::from_slice(body)?
            };
            let handle = tokio::runtime::Handle::current();
            if *op == "simulate" {
                handle.block_on(breaker::simulate(
                    &mut db,
                    &admin.cfg,
                    slug,
                    opts.reason.as_deref().unwrap_or("Manual simulation"),
                ))?
            } else {
                handle.block_on(breaker::restore(&mut db, &admin.cfg, slug, opts.apply))?
            }
        }
        ("POST", ["probes", op @ ("estimate" | "run")]) => {
            let request: Request = serde_json::from_slice(body)?;
            if *op == "estimate" {
                ProbeRunner::new(&admin.cfg, &request)?.estimate()
            } else {
                json!({"runId":scheduler::submit(&mut db,&admin.cfg,&request,"web")?})
            }
        }
        ("GET", ["probes"]) => json!(storage::values(
            &db,
            "SELECT payload FROM probe_runs WHERE source='active' ORDER BY json_extract(payload,'$.status') IN ('QUEUED','RUNNING','CANCELLING') DESC,id DESC LIMIT 100",
            []
        )?),
        ("GET", ["probes", id]) => return scheduler::detail(&db, id.parse()?),
        ("POST", ["probes", id, "cancel"]) => return scheduler::cancel(&mut db, id.parse()?),
        ("GET", ["gallery"]) => gallery(&db, &filters)?,
        ("GET", ["health"]) => {
            json!({"ok":true,"version":env!("CARGO_PKG_VERSION"),"channels":channels(&db,&admin.cfg)?})
        }
        ("GET", ["channels"]) => channels(&db, &admin.cfg)?,
        ("GET", ["channels", slug]) => return channel(&db, &admin.cfg, slug),
        ("GET", ["channels", slug, "scores"]) => {
            if channel(&db, &admin.cfg, slug)?.is_none() {
                return Ok(None);
            }
            json!(storage::values(
                &db,
                "SELECT payload FROM health_snapshots WHERE channel_slug IS ? ORDER BY id DESC LIMIT 200",
                [(*slug != "front").then_some(*slug)]
            )?)
        }
        ("GET", ["metrics"]) => metrics(&db, Some(admin.dropped.load(Ordering::Relaxed)))?,
        ("GET", ["audits"]) => audits(&db, &filters)?,
        ("GET", ["baselines"]) => storage::baselines(&db)?,
        ("POST", ["baselines", "freeze"]) => {
            let v: Value = serde_json::from_slice(body)?;
            storage::freeze(&mut db, v["bucket"].as_str().context("bucket required")?)?
        }
        ("POST", ["baselines", id, "activate"]) => storage::activate(&mut db, id.parse()?)?,
        ("GET", ["incidents"]) => filtered_incidents(&db, &filters)?,
        ("POST", ["incidents", id, "ack"]) => {
            let id = id.parse::<i64>()?;
            if db.execute("UPDATE incidents SET acked=1 WHERE id=?", params![id])? == 0 {
                return Ok(None);
            }
            json!({"acked":true,"id":id})
        }
        _ => return Ok(None),
    };
    Ok(Some(v))
}

fn gallery(db: &Connection, filters: &Filters) -> Result<Value> {
    let rows=storage::values(db,"SELECT json_object('runId',r.id,'channel',r.channel_slug,'ts',r.ts,
    'model',json_extract(r.payload,'$.model'),'seed',json_extract(r.payload,'$.seedText'),
    'artifactId',a.id,'score',json_extract(g.value,'$.score'),'breakdown',json_extract(g.value,'$.details.breakdown'),
    'variant',json_extract(g.value,'$.details.variant'))
    FROM probe_runs r JOIN json_each(r.payload,'$.results') g JOIN artifacts a ON a.id=json_extract(g.value,'$.artifactId')
    WHERE r.source='active' AND json_extract(g.value,'$.probe')='pelican'
      AND (?1 IS NULL OR r.channel_slug=?1) AND (?2 IS NULL OR json_extract(r.payload,'$.model')=?2)
      AND (?3 IS NULL OR json_extract(r.payload,'$.seedText')=?3) AND (?4 IS NULL OR substr(r.ts,1,10)=?4)
    ORDER BY r.id DESC LIMIT 100",params![filters.get("channel"),filters.get("model"),filters.get("seed"),filters.get("date")])?;
    Ok(json!(rows))
}
fn preview(id: i64) -> Result<Option<Vec<u8>>> {
    use rusqlite::OptionalExtension;
    let db = storage::open()?;
    let row=db.query_row("SELECT path,hash FROM artifacts WHERE id=? AND path GLOB 'data/artifacts/pelican/*/*.safe.svg'",[id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?))).optional()?;
    let Some((path, hash)) = row else {
        return Ok(None);
    };
    let data = std::fs::read(path)?;
    ensure!(
        data.len() <= 256 * 1024 && blake3::hash(&data).to_hex().as_str() == hash,
        "preview integrity check failed"
    );
    Ok(Some(data))
}
