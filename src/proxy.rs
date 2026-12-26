mod projection;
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
    body::{Body, HttpBody},
    extract::{Request, State},
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use futures_util::StreamExt;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use telemetry::{Metadata, Sse};
use tokio::{
    net::TcpListener,
    sync::{OwnedSemaphorePermit, Semaphore},
    task::spawn_blocking,
    time::timeout,
};

// Slow reasoning models answer non-streaming requests only once they finish.
const HEADER_TIMEOUT: Duration = Duration::from_secs(300);
const BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_IN_FLIGHT: usize = 512;

struct Proxy {
    started: Instant,
    cfg: Arc<ServerConfig>,
    client: reqwest::Client,
    writer: Writer,
    in_flight: Arc<Semaphore>,
}
impl Proxy {
    fn info(&self) -> Value {
        json!({"telegramCommands":crate::telegram::health(),"ok":true,"pid":std::process::id(),"uptimeSec":self.started.elapsed().as_secs(),"counters":*self.writer.counts.lock().unwrap(),"audit_dropped_total":self.writer.dropped.total(),"writer":self.writer.dropped.report()})
    }
    async fn stats(&self) -> Result<Value> {
        self.writer.flush().await?;
        let mut info = self.info();
        spawn_blocking(move || {
            let db = storage::open()?;
            info["recentAlerts"] = json!(storage::values(&db,
                "SELECT payload FROM evidence WHERE source='front' ORDER BY id DESC LIMIT 10", [])?);
            info["baselines"] = json!({"models":sample_counts(&db)?});
            Ok(info)
        }).await?
    }
}
// The model column is canonical, so keys come from the name the client sent.
fn sample_counts(db: &rusqlite::Connection) -> Result<Value> {
    let sql = "SELECT json_object('key',name,'sampleCount',sum(clean)) FROM (
        SELECT json_extract(payload,'$.provider')||'::'||lower(json_extract(payload,'$.requestedModel')) AS name,
            completed AND json_array_length(payload,'$.alerts')=0 AS clean
        FROM audits WHERE source='front' AND model IS NOT NULL AND model!='')
        WHERE name IS NOT NULL GROUP BY name LIMIT 500";
    let mut models = json!({});
    for row in storage::values(db, sql, [])? {
        models[row["key"].as_str().unwrap()] = row.clone();
    }
    Ok(models)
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

// Decode the separators and dots that an upstream or Url::set_path would normalize.
fn unsafe_path(path: &str) -> bool {
    let path = path
        .to_ascii_lowercase()
        .replace("%2e", ".")
        .replace("%2f", "/");
    path.contains('\\')
        || path.contains("%5c")
        || path.split('/').any(|s| matches!(s, "." | ".."))
}

fn forward_headers(headers: &mut HeaderMap, protocol: Protocol) {
    strip_hop(headers);
    if protocol != Protocol::Other {
        headers.insert(
            header::ACCEPT_ENCODING,
            header::HeaderValue::from_static("identity"),
        );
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
            self.body = Vec::new();
        } else {
            self.body.extend_from_slice(bytes);
        }
    }
}

struct Inspection {
    proxy: Arc<Proxy>,
    record: Audit,
    // Taken once the request metadata has been applied to the record.
    metadata: Option<Arc<Mutex<projection::Projection>>>,
    provider: Option<Provider>,
    started: Instant,
    sse: Sse,
    is_sse: bool,
    encoded: bool,
}
impl Inspection {
    fn identify(&mut self) {
        let Some(metadata) = self.metadata.take() else {
            return;
        };
        let r = &mut self.record;
        metadata.lock().unwrap().apply(r);
        r.provider = self
            .provider
            .unwrap_or_else(|| detector::classify(r.requested_model.as_deref(), r.protocol));
        self.proxy
            .writer
            .counts
            .lock()
            .unwrap()
            .get_mut(&r.provider)
            .unwrap()
            .requests += 1;
    }
}
fn finish_status(r: &mut Audit, reason: &str, is_sse: bool, terminal: bool) {
    r.transport_end = reason.into();
    r.protocol_terminal = if is_sse {
        terminal
    } else {
        reason == "eof" && !r.response_capped
    };
    let reason =
        if reason != "eof" && !(reason == "client_disconnect" && is_sse && r.protocol_terminal) {
            reason
        } else if !(200..300).contains(&r.status) {
            "http_error"
        } else if r.error_schema.is_some() {
            "upstream_error"
        } else if r.response_capped {
            "parse_cap"
        } else if is_sse && !terminal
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
        "http_error" | "stream_error" | "upstream_error" | "upstream_timeout" | "incomplete"
    ) && r.error_schema.is_none()
    {
        r.error_schema = Some(reason.into());
    }
}
fn settle(r: &mut Audit, sse: &mut Sse, elapsed: Duration, reason: &str, is_sse: bool) {
    sse.finish(r, elapsed);
    // finish_status also labels truncated streams with an error schema.
    let upstream_error = r.error_schema.is_some() || !(200..300).contains(&r.status);
    finish_status(r, reason, is_sse, sse.terminal);
    r.signature_complete = r.completed && r.signature_kind.is_some();
    if let Some(valid) = &mut r.signature_format_valid {
        *valid &= r.signature_length >= 4 && r.signature_length % 4 != 1;
    }
    if upstream_error {
        // Do not retain arbitrary error body fields masquerading as model metadata.
        r.returned_model = None;
        r.response_id = None;
        r.stop_reason = None;
    }
}
struct Pending(Option<Inspection>);
impl Pending {
    fn finish(&mut self, reason: &str) {
        let mut a = self.0.take().unwrap();
        a.identify();
        settle(
            &mut a.record,
            &mut a.sse,
            a.started.elapsed(),
            reason,
            a.is_sse,
        );
        a.record.ts = config::now();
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

fn attach_body(
    request: reqwest::RequestBuilder,
    headers: &mut HeaderMap,
    body: Body,
    protocol: Protocol,
    metadata: Arc<Mutex<projection::Projection>>,
    aborted: Arc<AtomicBool>,
) -> reqwest::RequestBuilder {
    if body.is_end_stream() {
        return request;
    }
    if !headers.contains_key(header::CONTENT_LENGTH) {
        // hyper drops a GET body of unknown length unless the framing is explicit.
        headers.insert(
            header::TRANSFER_ENCODING,
            header::HeaderValue::from_static("chunked"),
        );
    }
    request.body(reqwest::Body::wrap_stream(body.into_data_stream().inspect(
        move |item| match item {
            Ok(bytes) if protocol != Protocol::Other => metadata.lock().unwrap().push(bytes),
            Ok(_) => {}
            Err(_) => aborted.store(true, Ordering::Relaxed),
        },
    )))
}

async fn send(
    request: reqwest::RequestBuilder,
    limit: Duration,
    aborted: &AtomicBool,
) -> Result<reqwest::Response, (StatusCode, &'static str)> {
    let error = match timeout(limit, request.send()).await {
        Ok(Ok(response)) => return Ok(response),
        Ok(Err(e)) => Some(e),
        Err(_) => None,
    };
    let failure = if aborted.load(Ordering::Relaxed) {
        (StatusCode::BAD_REQUEST, "client_disconnect")
    } else if error.as_ref().is_none_or(reqwest::Error::is_timeout) {
        (StatusCode::GATEWAY_TIMEOUT, "upstream_timeout")
    } else {
        (StatusCode::BAD_GATEWAY, "connection_failure")
    };
    if let Some(e) = error {
        eprintln!("{}: {:#}", failure.1, anyhow::Error::from(e.without_url()));
    }
    Err(failure)
}

fn plain_body(upstream: reqwest::Response, idle: Duration, permit: OwnedSemaphorePermit) -> Body {
    Body::from_stream(async_stream::stream! {
        let _permit = permit;
        let mut chunks = upstream.bytes_stream();
        while let Ok(Some(chunk)) = timeout(idle, chunks.next()).await {
            yield chunk;
        }
    })
}

fn audited_body(
    upstream: reqwest::Response,
    idle: Duration,
    permit: OwnedSemaphorePermit,
    mut pending: Pending,
) -> Body {
    Body::from_stream(async_stream::stream! {
        let _permit = permit;
        let mut chunks = upstream.bytes_stream();
        let mut json = Buffer::default();
        loop {
            let bytes = match timeout(idle, chunks.next()).await {
                Ok(Some(Ok(b))) => b,
                Ok(Some(Err(e))) => {
                    pending.finish("stream_error");
                    yield Err(e);
                    return;
                }
                Ok(None) => break,
                Err(_) => {
                    pending.finish("upstream_timeout");
                    return;
                }
            };
            let a = pending.0.as_mut().unwrap();
            let ms = a.started.elapsed().as_secs_f64() * 1000.;
            if a.is_sse && !a.encoded {
                a.sse.feed(&mut a.record, &bytes, ms);
            } else {
                if !bytes.is_empty() {
                    a.record.ttft_any_ms.get_or_insert(ms.round() as u64);
                }
                if !a.encoded {
                    json.push(&bytes);
                }
            }
            yield Ok(bytes);
        }
        let a = pending.0.as_mut().unwrap();
        if a.encoded {
            pending.finish("encoded_unparsed");
            return;
        }
        if !a.is_sse {
            a.record.response_capped=json.capped;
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
    if unsafe_path(path) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if !downstream && path == "/_audit/health" {
        let mut info = proxy.info();
        info["upstream"] = json!(config::public_upstream(&proxy.cfg.upstream));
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
    let Ok(permit) = proxy.in_flight.clone().try_acquire_owned() else {
        let error = json!({"error":{"type":"proxy_overloaded","message":"too many requests in flight"}});
        return (StatusCode::SERVICE_UNAVAILABLE, Json(error)).into_response();
    };
    let started = Instant::now();
    let protocol = telemetry::protocol(path);
    let record = Audit {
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
    let provider = match channel.and_then(|c| c.provider.as_deref()) {
        Some("cc-aws" | "anthropic" | "claude") => Some(Provider::CcAws),
        Some("codex-relay" | "openai" | "codex") => Some(Provider::CodexRelay),
        Some("grok-relay" | "grok") => Some(Provider::GrokRelay),
        _ => None,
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
    forward_headers(&mut parts.headers, protocol);
    let metadata = Arc::new(Mutex::new(projection::Projection::default()));
    let aborted = Arc::new(AtomicBool::new(false));
    let request = attach_body(
        proxy.client.request(parts.method.clone(), target),
        &mut parts.headers,
        body,
        protocol,
        metadata.clone(),
        aborted.clone(),
    );
    let mut pending = Pending(Some(Inspection {
        proxy,
        record,
        metadata: Some(metadata),
        provider,
        started,
        sse: Sse::default(),
        is_sse: false,
        encoded: false,
    }));
    let result = send(request.headers(parts.headers), HEADER_TIMEOUT, &aborted).await;
    let a = pending.0.as_mut().unwrap();
    a.record.headers_ms = started.elapsed().as_millis() as u64;
    a.identify();
    let upstream = match result {
        Ok(resp) => resp,
        Err((status, reason)) => {
            let message = match reason {
                "client_disconnect" => "request body aborted",
                "upstream_timeout" => "upstream timed out",
                _ => "upstream unreachable",
            };
            if reason != "client_disconnect" {
                a.record.status = status.as_u16();
                a.record.error_schema = Some(reason.into());
            }
            pending.finish(reason);
            let error = json!({"error":{"type":"proxy_upstream_error","message":message}});
            return (status, Json(error)).into_response();
        }
    };
    let status = upstream.status();
    let mut headers = upstream.headers().clone();
    strip_hop(&mut headers);
    if parts.method != Method::HEAD && status != StatusCode::NOT_MODIFIED {
        headers.remove(header::CONTENT_LENGTH);
    }
    a.record.status = status.as_u16();
    (a.record.response_headers, a.record.headers_fingerprint) = safe_headers(&headers);
    let body = if parts.method == Method::HEAD
        || matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED)
    {
        let Inspection {
            proxy, mut record, ..
        } = pending.0.take().unwrap();
        record.ts = config::now();
        record.completed = status.is_success();
        record.transport_end = "eof".into();
        record.protocol_terminal = true;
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
        // axum and hyper replace or drop Content-Length when the body length is known to be zero.
        plain_body(upstream, BODY_IDLE_TIMEOUT, permit)
    } else if protocol == Protocol::Other && status.is_success() {
        pending.0 = None;
        plain_body(upstream, BODY_IDLE_TIMEOUT, permit)
    } else {
        a.is_sse = a
            .record
            .response_headers
            .get("content-type")
            .is_some_and(|s| s.to_ascii_lowercase().contains("text/event-stream"));
        a.record.stream |= a.is_sse;
        a.encoded = protocol != Protocol::Other
            && headers
                .get(header::CONTENT_ENCODING)
                .is_some_and(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"));
        if a.encoded && !status.is_success() {
            a.record.error_schema = Some("http_error".into());
        }
        audited_body(upstream, BODY_IDLE_TIMEOUT, permit, pending)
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
            match spawn_blocking(move || prune(days, budget)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => eprintln!("prune: {e:#}"),
                Err(e) => eprintln!("prune task: {e}"),
            }
        }
    });
    let cfg = Arc::new(cfg);
    let (writer, worker) = Writer::start(cfg.clone())?;
    let proxy = Arc::new(Proxy {
        started: Instant::now(),
        cfg: cfg.clone(),
        writer: writer.clone(),
        in_flight: Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
        client: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .connect_timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(32)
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
    let bot = crate::telegram::start(cfg.clone(), writer.dropped.clone(), signal.clone());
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
    let flatten =
        |task: Result<std::io::Result<()>, tokio::task::JoinError>| -> Result<()> { Ok(task??) };
    let mut outcome = tokio::select! {
        _ = shutdown() => Ok(()),
        Some(task) = tasks.join_next() => flatten(task),
    };
    stop.send_replace(true);
    let drain = async {
        while let Some(task) = tasks.join_next().await {
            let result = flatten(task);
            if outcome.is_ok() {
                outcome = result;
            }
        }
    };
    if timeout(Duration::from_secs(10), drain)
        .await
        .is_err()
    {
        eprintln!("shutdown: connections still open after 10s, aborting");
        tasks.shutdown().await;
    }
    if let Some(mut handle) = bot
        && timeout(std::time::Duration::from_secs(3), &mut handle)
            .await
            .is_err()
    {
        handle.abort();
    }
    let stopped = writer.stop();
    let written = worker.join().expect("audit writer panicked");
    outcome.and(written).and(stopped)
}
#[cfg(test)]
mod tests;
