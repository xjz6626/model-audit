mod telemetry;
use crate::{
    config, detector, notify,
    storage::{self, Writer},
    types::{Audit, AuditSource, Protocol, Provider, ServerConfig},
    web,
};
use anyhow::Result;
use axum::{
    Json, Router,
    body::Body,
    extract::{Request, State},
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use futures_util::StreamExt;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, atomic::Ordering},
    time::{Duration, Instant},
};
use telemetry::{Metadata, Sse};
use tokio::{net::TcpListener, task::spawn_blocking};

struct Proxy {
    started: Instant,
    cfg: Arc<ServerConfig>,
    client: reqwest::Client,
    writer: Writer,
}
impl Proxy {
    fn info(&self) -> Value {
        json!({"ok":true,"pid":std::process::id(),"uptimeSec":self.started.elapsed().as_secs(),"counters":*self.writer.counts.lock().unwrap(),"audit_dropped_total":self.writer.dropped.load(Ordering::Relaxed)})
    }
    async fn stats(&self) -> Result<Value> {
        self.writer.flush().await?;
        let mut info = self.info();
        spawn_blocking(move || {
            let db = storage::open()?;
            info["recentAlerts"] = json!(storage::values(&db,
                "SELECT payload FROM evidence WHERE source='front' ORDER BY id DESC LIMIT 10", [])?);
            let mut models = json!({});
            let sql = "SELECT json_object(
                'key',json_extract(payload,'$.provider')||'::'||lower(json_extract(payload,'$.requestedModel')),
                'sampleCount',sum(completed AND json_array_length(payload,'$.alerts')=0))
                FROM audits WHERE source='front' AND model!=''
                GROUP BY json_extract(payload,'$.provider'),json_extract(payload,'$.requestedModel') LIMIT 500";
            for row in storage::values(&db, sql, [])? {
                models[row["key"].as_str().unwrap()] = row.clone();
            }
            info["baselines"]=json!({"models":models});
            Ok(info)
        }).await?
    }
}
fn safe_headers(headers: &HeaderMap) -> (BTreeMap<String, String>, String) {
    let mut safe = BTreeMap::new();
    for name in [
        "server",
        "via",
        "cf-ray",
        "x-amzn-requestid",
        "x-request-id",
        "x-oneapi-request-id",
        "request-id",
        "x-upstream",
        "x-provider",
        "x-powered-by",
        "openai-version",
        "openai-model",
        "openai-processing-ms",
        "anthropic-organization-id",
        "content-type",
    ] {
        if headers.contains_key(name) {
            let values = headers
                .get_all(name)
                .iter()
                .map(|v| String::from_utf8_lossy(v.as_bytes()))
                .collect::<Vec<_>>();
            safe.insert(
                name.to_owned(),
                config::redact(&values.join(", ").chars().take(256).collect::<String>(), ""),
            );
        }
    }
    let mut parts = vec![];
    for (header, tag) in [
        ("server", "srv"),
        ("via", "via"),
        ("cf-ray", "cf"),
        ("x-amzn-requestid", "amzn"),
        ("x-oneapi-request-id", "newapi"),
        ("x-upstream", "up"),
        ("x-provider", "prov"),
        ("openai-version", "oai"),
    ] {
        if let Some(v) = safe.get(header).filter(|s| !s.is_empty()) {
            let value = if matches!(tag, "cf" | "amzn" | "newapi") {
                "1"
            } else {
                v
            };
            parts.push(format!("{tag}={value}"));
        }
    }
    (
        safe,
        if parts.is_empty() {
            "minimal".to_owned()
        } else {
            parts.join("|")
        },
    )
}

fn strip_hop(headers: &mut HeaderMap) {
    let names = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_owned())
        .collect::<Vec<_>>();
    for name in names {
        headers.remove(name);
    }
    for name in [
        "host",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

const JSON_CAP: usize = 256 * 1024;
#[derive(Default)]
struct Buffer {
    body: Vec<u8>,
    capped: bool,
}
impl Buffer {
    fn push(&mut self, bytes: &[u8]) {
        if self.capped {
            return;
        }
        if self.body.len() + bytes.len() > JSON_CAP {
            self.capped = true;
            self.body.clear();
        } else {
            self.body.extend_from_slice(bytes);
        }
    }
}

struct Inspection {
    proxy: Arc<Proxy>,
    record: Audit,
    started: Instant,
    sse: Sse,
    is_sse: bool,
}
struct Pending(Option<Inspection>);
impl Pending {
    fn finish(&mut self, reason: &str) {
        let mut a = self.0.take().unwrap();
        let r = &mut a.record;
        a.sse.finish(r, a.started.elapsed());
        let reason = if reason != "eof" {
            reason
        } else if !(200..300).contains(&r.status) {
            "http_error"
        } else if r.error_schema.is_some() {
            "upstream_error"
        } else if r.parse_capped {
            "parse_cap"
        } else if a.is_sse && !a.sse.terminal
            || matches!(
                r.stop_reason.as_deref(),
                Some("failed" | "incomplete" | "cancelled")
            )
        {
            "incomplete"
        } else {
            "completed"
        };
        r.completed = reason == "completed";
        r.termination_reason = reason.into();
        if matches!(
            reason,
            "http_error" | "stream_error" | "upstream_error" | "incomplete"
        ) && r.error_schema.is_none()
        {
            r.error_schema = Some(reason.into());
        }
        r.signature_complete = r.completed && r.signature_kind.is_some();
        if let Some(valid) = &mut r.signature_format_valid {
            *valid &= r.signature_length >= 4 && r.signature_length % 4 != 1;
        }
        if r.error_schema.is_some() {
            // Do not retain arbitrary error body fields masquerading as model metadata.
            r.returned_model = None;
            r.response_id = None;
            r.stop_reason = None;
        }
        r.ts = config::now();
        a.proxy.writer.submit(a.record);
    }
}
impl Drop for Pending {
    fn drop(&mut self) {
        if self.0.is_some() {
            self.finish("client_disconnect");
        }
    }
}

fn audited_body(upstream: reqwest::Response, audit: Inspection) -> Body {
    let mut pending = Pending(Some(audit));
    Body::from_stream(async_stream::stream! {
        let mut chunks = upstream.bytes_stream();
        let mut json = Buffer::default();
        while let Some(chunk) = chunks.next().await {
            let bytes = match chunk {
                Ok(b) => b,
                Err(e) => {
                    pending.finish("stream_error");
                    yield Err(e);
                    return;
                }
            };
            let a = pending.0.as_mut().unwrap();
            let ms = a.started.elapsed().as_secs_f64() * 1000.;
            if a.is_sse {
                a.sse.feed(&mut a.record, &bytes, ms);
            } else {
                if !bytes.is_empty() {
                    a.record.ttft_any_ms.get_or_insert(ms.round() as u64);
                }
                json.push(&bytes);
            }
            yield Ok(bytes);
        }
        let a = pending.0.as_mut().unwrap();
        if !a.is_sse {
            a.record.parse_capped |= json.capped;
            if let Ok(body) = serde_json::from_slice::<Value>(&json.body) {
                telemetry::json_body(&mut a.record, &body);
                if a.record.visible_text_bytes > 0 {
                    a.record.ttft_visible_ms = Some(a.started.elapsed().as_millis() as u64);
                }
            } else if !json.capped && (200..300).contains(&a.record.status) {
                pending.finish("invalid_json");
                return;
            }
        }
        pending.finish("eof");
    })
}

async fn handle(State((proxy, downstream)): State<(Arc<Proxy>, bool)>, req: Request) -> Response {
    let (mut parts, body) = req.into_parts();
    let path = parts.uri.path();
    if !downstream && path == "/_audit/health" {
        let mut info = proxy.info();
        info["upstream"] = json!(config::public_upstream(&proxy.cfg));
        return Json(info).into_response();
    }
    if !downstream && path == "/_audit/stats" {
        if proxy.cfg.admin.bearer_token.is_some() || proxy.cfg.admin.bearer_token_env.is_some() {
            return StatusCode::NOT_FOUND.into_response();
        }
        return match proxy.stats().await {
            Ok(v) => Json(v).into_response(),
            Err(e) => {
                eprintln!("stats: {e}");
                StatusCode::SERVICE_UNAVAILABLE.into_response()
            }
        };
    }
    let (channel, path) = if let Some(tail) = path.strip_prefix("/u/") {
        if proxy.cfg.downstream.enabled != downstream {
            return StatusCode::NOT_FOUND.into_response();
        }
        let slug = tail.split('/').next().unwrap();
        let Some(c) = proxy.cfg.channels.iter().find(|c| c.slug == slug) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        (Some(c), &tail[slug.len()..])
    } else if downstream || path == "/u" {
        return StatusCode::NOT_FOUND.into_response();
    } else {
        (None, path)
    };
    if parts
        .headers
        .get(header::UPGRADE)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"))
    {
        let message = "WebSocket disabled by model-audit proxy; use HTTP SSE.";
        return (
            StatusCode::UPGRADE_REQUIRED,
            Json(json!({"error":{"message":message}})),
        )
            .into_response();
    }
    let started = Instant::now();
    let protocol = telemetry::protocol(path);
    let mut record = Audit {
        method: parts.method.to_string(),
        path: config::redact(path, ""),
        protocol,
        channel_slug: channel.map(|c| c.slug.clone()),
        source: if channel.is_some() {
            AuditSource::Channel
        } else {
            AuditSource::Front
        },
        ..Default::default()
    };
    let base = channel.map_or(&proxy.cfg.upstream, |c| &c.upstream);
    let mut target = reqwest::Url::parse(base).unwrap();
    // set_path leaves the authority from the registry intact, including for a path starting with //.
    target.set_path(&format!(
        "{}{}",
        target.path().trim_end_matches('/'),
        if path.is_empty() { "/" } else { path }
    ));
    if let Some(q) = parts.uri.query() {
        let query = target
            .query()
            .map_or_else(|| q.to_owned(), |old| format!("{old}&{q}"));
        target.set_query(Some(&query));
    }
    strip_hop(&mut parts.headers);
    let mut builder = proxy.client.request(parts.method.clone(), target);
    let metadata = Arc::new(Mutex::new(Buffer::default()));
    if !matches!(parts.method, Method::GET | Method::HEAD) {
        let capture = metadata.clone();
        builder = builder.body(reqwest::Body::wrap_stream(body.into_data_stream().inspect(
            move |item| {
                if protocol != Protocol::Other
                    && let Ok(bytes) = item
                {
                    capture.lock().unwrap().push(bytes);
                }
            },
        )));
    } else {
        parts.headers.remove(header::CONTENT_LENGTH);
    }
    let result = builder.headers(parts.headers).send().await;
    record.headers_ms = started.elapsed().as_millis() as u64;
    {
        let buf = metadata.lock().unwrap();
        record.parse_capped = buf.capped;
        serde_json::from_slice::<Metadata>(&buf.body)
            .unwrap_or_default()
            .apply(&mut record);
    }
    record.provider = match channel.and_then(|c| c.provider.as_deref()) {
        Some("cc-aws" | "anthropic" | "claude") => Provider::CcAws,
        Some("codex-relay" | "openai" | "codex") => Provider::CodexRelay,
        Some("grok-relay" | "grok") => Provider::GrokRelay,
        _ => detector::classify(record.requested_model.as_deref(), protocol),
    };
    proxy
        .writer
        .counts
        .lock()
        .unwrap()
        .get_mut(&record.provider)
        .unwrap()
        .requests += 1;
    let upstream = match result {
        Ok(resp) => resp,
        Err(_) => {
            record.status = 502;
            record.ts = config::now();
            record.total_ms = record.headers_ms;
            record.termination_reason = "connection_failure".into();
            record.error_schema = Some("connection_failure".into());
            proxy.writer.submit(record);
            let error =
                json!({"error":{"type":"proxy_upstream_error","message":"upstream unreachable"}});
            return (StatusCode::BAD_GATEWAY, Json(error)).into_response();
        }
    };
    let status = upstream.status();
    let mut headers = upstream.headers().clone();
    strip_hop(&mut headers);
    headers.remove(header::CONTENT_LENGTH);
    record.status = status.as_u16();
    (record.response_headers, record.headers_fingerprint) = safe_headers(&headers);
    let body = if parts.method == Method::HEAD
        || matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED)
    {
        record.ts = config::now();
        record.completed = status.is_success();
        record.total_ms = record.headers_ms;
        record.termination_reason = if record.completed {
            "no_content"
        } else {
            "http_error"
        }
        .into();
        if !record.completed {
            record.error_schema = Some("http_error".into());
        }
        proxy.writer.submit(record);
        Body::empty()
    } else if protocol == Protocol::Other && status.is_success() {
        Body::from_stream(upstream.bytes_stream())
    } else {
        let is_sse = record
            .response_headers
            .get("content-type")
            .is_some_and(|s| s.to_ascii_lowercase().contains("text/event-stream"));
        record.stream |= is_sse;
        audited_body(
            upstream,
            Inspection {
                proxy,
                record,
                started,
                sse: Sse::default(),
                is_sse,
            },
        )
    };
    (status, headers, body).into_response()
}
async fn shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).unwrap();
        tokio::select! { _=term.recv()=>{}, _=tokio::signal::ctrl_c()=>{} }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await.unwrap();
}

fn prune(days: u32, budget: u64) -> Result<()> {
    storage::prune(&mut storage::open()?, days, budget)?;
    config::prune(days)?;
    Ok(())
}
pub async fn serve(cfg: ServerConfig) -> Result<()> {
    let days = cfg.retention_days;
    let budget = cfg.max_disk_bytes;
    prune(days, budget)?;
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
            if let Err(e) = spawn_blocking(move || prune(days, budget)).await.unwrap() {
                eprintln!("prune: {e:#}");
            }
        }
    });
    let cfg = Arc::new(cfg);
    let (writer, worker) = Writer::start(cfg.clone())?;
    let proxy = Arc::new(Proxy {
        started: Instant::now(),
        cfg: cfg.clone(),
        writer: writer.clone(),
        client: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(4)
            .build()?,
    });
    let main = TcpListener::bind((cfg.listen_host.as_str(), cfg.listen_port)).await?;
    let addr = main.local_addr()?;
    let mut listeners = vec![(
        main,
        Router::new()
            .fallback(handle)
            .with_state((proxy.clone(), false)),
    )];
    for (listener, admin) in [(&cfg.downstream, false), (&cfg.admin, true)] {
        if listener.enabled {
            let socket =
                TcpListener::bind((listener.listen_host.as_str(), listener.listen_port)).await?;
            let app = if admin {
                web::router(cfg.clone(), writer.dropped.clone())?
            } else {
                Router::new()
                    .fallback(handle)
                    .with_state((proxy.clone(), true))
            };
            eprintln!(
                "{} http://{}",
                if admin { "admin" } else { "downstream" },
                socket.local_addr()?
            );
            listeners.push((socket, app));
        }
    }
    notify::start(cfg.notifications.clone());
    crate::scheduler::start(cfg.clone())?;
    let (stop, signal) = tokio::sync::watch::channel(false);
    let mut tasks = tokio::task::JoinSet::new();
    for (listener, app) in listeners {
        let mut signal = signal.clone();
        tasks.spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    signal.changed().await.unwrap();
                })
                .await
        });
    }
    println!(
        "[model-audit] listening http://{addr} (pid={})",
        std::process::id()
    );
    tokio::select! {_=shutdown()=>{},res=tasks.join_next()=>{res.unwrap()??;}}
    stop.send(true)?;
    while let Some(task) = tasks.join_next().await {
        task??;
    }
    writer.stop()?;
    worker.join().expect("audit writer panicked")
}
#[cfg(test)]
mod tests;
