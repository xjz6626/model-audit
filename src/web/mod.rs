mod history;
use crate::{
    control::{breaker, newapi},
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
use std::sync::Arc;

struct Admin {
    cfg: Arc<ServerConfig>,
    token: Option<String>,
    reader: Option<String>,
    writes: std::sync::Mutex<std::collections::VecDeque<std::time::Instant>>,
    dropped: Arc<storage::WriterStats>,
}
pub fn router(cfg: Arc<ServerConfig>, dropped: Arc<storage::WriterStats>) -> Result<Router> {
    let token = match &cfg.admin.bearer_token_env {
        Some(name) => Some(std::env::var(name).context("missing admin bearer token")?),
        None => cfg.admin.bearer_token.clone(),
    };
    ensure!(
        token.as_ref().is_none_or(|t| !t.trim().is_empty()),
        "empty admin token"
    );
    let reader = match &cfg.admin.read_only_bearer_token_env {
        Some(name) => Some(std::env::var(name).context("未设置只读令牌环境变量")?),
        None => cfg.admin.read_only_bearer_token.clone(),
    };
    ensure!(
        reader
            .as_ref()
            .is_none_or(|v| !v.trim().is_empty() && token.is_some() && Some(v) != token.as_ref()),
        "只读令牌需要独立的管理员令牌"
    );
    Ok(Router::new()
        .fallback(handle)
        .layer(axum::middleware::map_response(secure))
        .with_state(Arc::new(Admin {
            reader,
            writes: Default::default(),
            cfg,
            token,
            dropped,
        })))
}

async fn secure(mut response: Response) -> Response {
    let h = response.headers_mut();
    h.entry(header::CONTENT_SECURITY_POLICY).or_insert(header::HeaderValue::from_static("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"));
    for (key, value) in [
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::CACHE_CONTROL, "no-store"),
    ] {
        h.insert(key, header::HeaderValue::from_static(value));
    }
    response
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
    let matches = |token: &String| {
        headers
            .get(header::AUTHORIZATION)
            .is_some_and(|v| v.as_bytes() == format!("Bearer {token}").as_bytes())
    };
    let read_only = admin.reader.as_ref().is_some_and(matches);
    if !read_only && admin.token.as_ref().is_some_and(|v| !matches(v)) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if method != Method::GET {
        if read_only {
            return StatusCode::FORBIDDEN.into_response();
        }
        if uri.path() != "/api/v3/probes/estimate" {
            let mut writes = admin.writes.lock().unwrap();
            while writes.front().is_some_and(|t| t.elapsed().as_secs() >= 60) {
                writes.pop_front();
            }
            if writes.len() >= 30 {
                return StatusCode::TOO_MANY_REQUESTS.into_response();
            }
            writes.push_back(std::time::Instant::now());
        }
    }
    if method == Method::GET && uri.path() == "/api/v3/access" {
        return Json(json!({"readOnly":read_only})).into_response();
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
            .unwrap_or_else(|e| Err(e.into()))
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
    let result = if method == Method::GET && uri.path() == "/api/v3/newapi" {
        newapi_overview(&admin.cfg, &uri).await.map(Some)
    } else {
        tokio::task::spawn_blocking(move || api(&admin, &method, &uri, &body))
            .await
            .unwrap_or_else(|e| Err(e.into()))
    };
    match result {
        Ok(Some(value)) => ([(header::CACHE_CONTROL, "no-store")], Json(value)).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            eprintln!("admin API: {e:#}");
            (
                failure_status(&e),
                Json(json!({"error":"管理接口请求失败"})),
            )
                .into_response()
        }
    }
}

async fn newapi_overview(cfg: &ServerConfig, uri: &Uri) -> Result<Value> {
    let filters = Filters::parse(uri)?;
    let range = newapi::parse_range(filters.get("range"))?;
    let refresh = filters.get("refresh") == Some("true");
    Ok(newapi::overview(cfg, range, refresh).await)
}

// Validation and lookup errors stay 400. Only recognizable internal faults are 5xx.
fn failure_status(e: &anyhow::Error) -> StatusCode {
    use rusqlite::{Error, ErrorCode};
    if e.is::<tokio::task::JoinError>() {
        return StatusCode::INTERNAL_SERVER_ERROR;
    }
    match e.downcast_ref::<Error>() {
        None | Some(Error::QueryReturnedNoRows) => StatusCode::BAD_REQUEST,
        Some(e) => match e.sqlite_error_code() {
            Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => {
                StatusCode::SERVICE_UNAVAILABLE
            }
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        },
    }
}

fn channel(db: &Connection, cfg: &ServerConfig, slug: &str) -> Result<Option<Value>> {
    let mut c = if slug == "front" {
        json!({"slug":"front","upstream":crate::config::public_upstream(&cfg.upstream)})
    } else if let Some(c) = cfg.channels.iter().find(|c| c.slug == slug) {
        json!({
            "slug":c.slug,
            "upstream":crate::config::public_upstream(&c.upstream),
            "provider":c.provider,
            "protocol":c.protocol,
            "model":c.model,
            "minCacheTokens":c.min_cache_tokens,
            "inputPerMillion":c.input_per_million,
            "outputPerMillion":c.output_per_million,
            "newApiChannelId":c.new_api_channel_id,
            "free":c.free,
            "allowedAliases":c.allowed_aliases
        })
    } else {
        return Ok(None);
    };
    if let Some(id) = c["newApiChannelId"].as_i64()
        && let Some(overview) = newapi::cached_overview(cfg, "24h")
        && let Some(remote) = overview["byChannel"]
            .as_array()
            .and_then(|rows| rows.iter().find(|r| r["id"] == id))
    {
        c["newApi"] = json!({
            "name":remote["name"],
            "status":remote["status"],
            "priority":remote["priority"],
            "weight":remote["weight"],
            "periodRequests":remote["periodRequests"],
            "periodTokens":remote["periodTokens"],
            "rpm":remote["rpm"],
            "tpm":remote["tpm"]
        });
    }
    let key = (slug != "front").then_some(slug);
    c["latest"] = storage::values(
        db,
        "SELECT payload FROM health_snapshots WHERE channel_slug IS ? AND model<>'' ORDER BY id DESC LIMIT 1",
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
pub fn metrics(db: &Connection, dropped: Option<&storage::WriterStats>) -> Result<Value> {
    let sql = "SELECT json_object(
         'audits',(SELECT count(*) FROM audits),
         'openIncidents',(SELECT count(*) FROM incidents WHERE state='open'),
         'openCriticalHigh',(SELECT count(*) FROM incidents WHERE state='open' AND severity IN ('critical','high')),
         'pending',(SELECT count(*) FROM notification_outbox WHERE sent_at IS NULL AND delivery_state NOT IN ('failed','cancelled')),
         'failures',(SELECT count(*) FROM audits WHERE error_schema IS NOT NULL))";
    let mut data = storage::values(db, sql, [])?.pop().unwrap();
    data["audit_dropped_total"] = json!(dropped.map(storage::WriterStats::total));
    data["telegramCommands"] = crate::telegram::health();
    data["writer"] = json!(dropped.map(storage::WriterStats::report));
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

pub fn incidents(db: &Connection, cfg: &ServerConfig) -> Result<Value> {
    history::page(db, cfg, &Filters::default(), true)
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
        ("POST", ["quotas", id, "silence"]) => {
            #[derive(serde::Deserialize)]
            struct Silence {
                minutes: u32,
            }
            crate::quota::silence(
                &db,
                id.parse()?,
                serde_json::from_slice::<Silence>(body)?.minutes,
            )?
        }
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
            "SELECT json_remove(payload,'$.results') FROM probe_runs WHERE source='active' ORDER BY json_extract(payload,'$.status') IN ('QUEUED','RUNNING','CANCELLING') DESC,id DESC LIMIT 100",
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
                "SELECT payload FROM health_snapshots WHERE channel_slug IS ? AND model<>'' ORDER BY id DESC LIMIT 200",
                [(*slug != "front").then_some(*slug)]
            )?)
        }
        ("GET", ["metrics"]) => metrics(&db, Some(&admin.dropped))?,
        ("GET", [kind @ ("audits" | "incidents")]) => {
            history::page(&db, &admin.cfg, &filters, *kind == "incidents")?
        }
        ("GET", [kind @ ("audits" | "incidents"), id]) => {
            return history::detail(&db, &admin.cfg, id.parse()?, *kind == "incidents");
        }
        ("GET", ["baselines"]) => storage::baselines(&db, admin.cfg.anomaly.warmup_samples)?,
        ("POST", ["baselines", "freeze"]) => {
            let v: Value = serde_json::from_slice(body)?;
            storage::freeze(&mut db, v["bucket"].as_str().context("bucket required")?)?
        }
        ("POST", ["baselines", id, "activate"]) => storage::activate(&mut db, id.parse()?)?,

        ("POST", ["incidents", id, "ack"]) => {
            let id = id.parse::<i64>()?;
            let tx = db.transaction()?;
            if tx.execute("UPDATE incidents SET acked=1 WHERE id=?", params![id])? == 0 {
                return Ok(None);
            }
            let cancelled = crate::notify::cancel_pending(&tx, id, None)?;
            tx.commit()?;
            json!({"acked":true,"id":id,"cancelled":cancelled})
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
