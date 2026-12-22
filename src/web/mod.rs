use crate::{storage, types::ServerConfig};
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
                Json(json!({"error":"Request failed"})),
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
         'pending',(SELECT count(*) FROM notification_outbox WHERE sent_at IS NULL),
         'failures',(SELECT count(*) FROM audits WHERE error_schema IS NOT NULL))";
    let mut data = storage::values(db, sql, [])?.pop().unwrap();
    data["audit_dropped_total"] = json!(dropped);
    Ok(data)
}
pub fn incidents(db: &Connection) -> Result<Value> {
    Ok(json!(storage::values(
        db,
        "SELECT json_object('id',id,'channelSlug',channel_slug,'model',model,'type',rule_id,'state',state,'severity',severity,'ts',updated_at,'occurrences',occurrences,'acked',acked,'message',message) FROM incidents ORDER BY updated_at DESC LIMIT 200",
        []
    )?))
}
fn api(admin: &Admin, method: &Method, uri: &Uri, body: &[u8]) -> Result<Option<Value>> {
    let Some(route) = uri.path().strip_prefix("/api/v3/") else {
        return Ok(None);
    };
    let mut db = storage::open()?;
    let parts = route.split('/').collect::<Vec<_>>();
    let slug = uri
        .query()
        .and_then(|s| s.split('&').find_map(|p| p.strip_prefix("channel=")));
    let v = match (method.as_str(), parts.as_slice()) {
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
        ("GET", ["audits"]) => json!(storage::values(
            &db,
            "SELECT payload FROM audits WHERE (?1 IS NULL OR (coalesce(channel_slug,'front')=?1 AND source!='legacy')) ORDER BY id DESC LIMIT 100",
            [slug]
        )?),
        ("GET", ["baselines"]) => storage::baselines(&db)?,
        ("POST", ["baselines", "freeze"]) => {
            let v: Value = serde_json::from_slice(body)?;
            storage::freeze(&mut db, v["bucket"].as_str().context("bucket required")?)?
        }
        ("POST", ["baselines", id, "activate"]) => storage::activate(&mut db, id.parse()?)?,
        ("GET", ["incidents"]) => incidents(&db)?,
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
