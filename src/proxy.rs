mod telemetry;

use crate::{
    config::{self, ALERTS, AUDIT, BASELINES},
    detector,
    types::{Alert, Audit, Baselines, Protocol, Provider, ServerConfig},
    verify_fpd,
};
use anyhow::Result;
use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{Request, State},
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use futures_util::StreamExt;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{self, BufReader, Read},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use telemetry::{Metadata, Sse};
use tokio::{
    net::TcpListener,
    sync::mpsc,
    task::{JoinHandle, spawn_blocking},
};

#[derive(Default, Serialize)]
struct Counters {
    requests: u64,
    audited: u64,
    alerts: usize,
}

struct Proxy {
    started: Instant,
    upstream: String,
    client: reqwest::Client,
    counters: Mutex<BTreeMap<Provider, Counters>>,
}

impl Proxy {
    fn info(&self) -> Value {
        json!({"ok":true,"pid":std::process::id(),"uptimeSec":self.started.elapsed().as_secs(),
            "counters":*self.counters.lock().unwrap()})
    }

    fn persist(&self, mut r: Audit) -> Result<()> {
        let _lock = config::lock()?;
        let cfg = config::load()?;
        let key = config::api_key()?;
        r.ts = config::now();
        r.provider = detector::classify(
            r.requested_model.as_deref().or(r.returned_model.as_deref()),
            r.protocol,
        );
        if detector::eligible(&r) {
            let mut store: Baselines = config::read(BASELINES)?;
            r.alerts = detector::evaluate(&r, &mut store, &cfg.anomaly);
            config::write(BASELINES, &store)?;
        }
        config::append(AUDIT, &r, &key)?;
        for alert in &r.alerts {
            config::append(
                ALERTS,
                &json!({
                    "ts":r.ts,"source":"proxy","provider":r.provider,"type":alert.kind,"severity":alert.severity,
                    "requestedModel":r.requested_model,"returnedModel":r.returned_model,"message":alert.message,
                    "details":{"path":r.path,"ttftMs":r.ttft_ms,"tps":r.tps,"outputTokens":r.output_tokens,
                    "reasoningTokens":r.reasoning_tokens,"thinkingBlocks":r.thinking_blocks,
                    "headersFingerprint":r.headers_fingerprint,"responseId":r.response_id}
                }),
                &key,
            )?;
        }
        {
            let mut counts = self.counters.lock().unwrap();
            let counter = counts.get_mut(&r.provider).unwrap();
            counter.audited += 1;
            counter.alerts += r.alerts.len();
        }
        if r.alerts.iter().any(Alert::hard) {
            verify_fpd::background(cfg, r.provider, r.requested_model)?;
        }
        Ok(())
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
            safe.insert(name.to_owned(), values.join(", "));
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

// A bounded side channel lets serde skip large input fields without collecting the HTTP body.
struct ChunkReader {
    chunks: mpsc::Receiver<Bytes>,
    current: Bytes,
}

impl Read for ChunkReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.current.is_empty() {
            let Some(chunk) = self.chunks.blocking_recv() else {
                return Ok(0);
            };
            self.current = chunk;
        }
        let n = buf.len().min(self.current.len());
        buf[..n].copy_from_slice(&self.current.split_to(n));
        Ok(n)
    }
}

fn json_reader<T: DeserializeOwned + Send + 'static>()
-> (mpsc::Sender<Bytes>, JoinHandle<Option<T>>) {
    let (tx, chunks) = mpsc::channel(4);
    let job = spawn_blocking(move || {
        let reader = ChunkReader {
            chunks,
            current: Bytes::new(),
        };
        // Arbitrary or truncated bodies are valid proxy traffic; only JSON participates in extraction.
        serde_json::from_reader(BufReader::new(reader)).ok()
    });
    (tx, job)
}

struct Inspection {
    proxy: Arc<Proxy>,
    record: Audit,
    started: Instant,
    sse: Sse,
}

// A client disconnect drops the response stream before EOF. Commit partial telemetry once.
struct Pending(Option<Inspection>);
impl Pending {
    fn finish(&mut self) -> JoinHandle<()> {
        let mut audit = self.0.take().unwrap();
        let elapsed = audit.started.elapsed();
        spawn_blocking(move || {
            audit.sse.finish(&mut audit.record, elapsed);
            if let Err(e) = audit.proxy.persist(audit.record) {
                eprintln!("audit: {e:#}");
            }
        })
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        if self.0.is_some() {
            drop(self.finish());
        }
    }
}

fn audited_body(upstream: reqwest::Response, audit: Inspection, is_sse: bool) -> Body {
    let mut pending = Pending(Some(audit));
    Body::from_stream(async_stream::stream! {
        let mut chunks = upstream.bytes_stream();
        let json = (!is_sse).then(json_reader::<Value>);
        while let Some(chunk) = chunks.next().await {
            let bytes = match chunk {
                Ok(b) => b,
                Err(e) => {
                    yield Err(e);
                    break;
                }
            };
            if let Some((tx, _)) = &json {
                // The parser closes its receiver early for non-JSON traffic.
                let _ = tx.send(bytes.clone()).await;
            } else {
                let audit = pending.0.as_mut().unwrap();
                let ms = audit.started.elapsed().as_secs_f64() * 1000.0;
                audit.sse.feed(&mut audit.record, &bytes, ms);
            }
            yield Ok(bytes);
        }
        if let Some((tx, job)) = json {
            drop(tx);
            if let Some(data) = job.await.expect("JSON reader failed") {
                telemetry::json_body(&mut pending.0.as_mut().unwrap().record, &data);
            }
        }
        pending.finish().await.expect("audit worker failed");
    })
}

async fn handle(State(proxy): State<Arc<Proxy>>, req: Request) -> Response {
    let (mut parts, body) = req.into_parts();
    let path = parts.uri.path();
    if path == "/_audit/health" {
        let mut info = proxy.info();
        info["upstream"] = json!(proxy.upstream);
        return Json(info).into_response();
    }
    if path == "/_audit/stats" {
        return match spawn_blocking(move || -> Result<_> {
            let _lock = config::lock()?;
            let mut info = proxy.info();
            info["baselines"] = json!(config::read::<Baselines>(BASELINES)?);
            info["recentAlerts"] = json!(config::tail::<Value>(ALERTS, 10)?);
            Ok(info)
        })
        .await
        .unwrap()
        {
            Ok(info) => Json(info).into_response(),
            Err(e) => {
                eprintln!("stats: {e:#}");
                StatusCode::INTERNAL_SERVER_ERROR.into_response()
            }
        };
    }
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
        path: path.to_owned(),
        protocol,
        source: "proxy".to_owned(),
        ..Default::default()
    };
    let route = parts.uri.path_and_query().map_or("/", |v| v.as_str());
    let target = format!("{}{route}", proxy.upstream);
    strip_hop(&mut parts.headers);
    let mut builder = proxy.client.request(parts.method.clone(), target);
    let mut metadata = None;
    if !matches!(parts.method, Method::GET | Method::HEAD) {
        let body = if protocol == Protocol::Other {
            reqwest::Body::wrap_stream(body.into_data_stream())
        } else {
            let (tx, job) = json_reader::<Metadata>();
            metadata = Some(job);
            reqwest::Body::wrap_stream(body.into_data_stream().then(move |item| {
                let tx = tx.clone();
                async move {
                    if let Ok(bytes) = &item {
                        // Invalid JSON ends metadata extraction, never forwarding.
                        let _ = tx.send(bytes.clone()).await;
                    }
                    item
                }
            }))
        };
        builder = builder.body(body);
    } else {
        parts.headers.remove(header::CONTENT_LENGTH);
    }
    let result = builder.headers(parts.headers).send().await;
    record.headers_ms = (started.elapsed().as_secs_f64() * 1000.0).round() as u64;
    let meta = match metadata {
        Some(job) => job.await.unwrap().unwrap_or_default(),
        None => Metadata::default(),
    };
    meta.apply(&mut record);
    let provider = detector::classify(record.requested_model.as_deref(), protocol);
    proxy
        .counters
        .lock()
        .unwrap()
        .get_mut(&provider)
        .unwrap()
        .requests += 1;
    let upstream = match result {
        Ok(resp) => resp,
        Err(e) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({"error":{"type":"proxy_upstream_error",
            "message":format!("model-audit upstream unreachable: {}",e.without_url())}})),
            )
                .into_response();
        }
    };
    let status = upstream.status();
    let mut headers = upstream.headers().clone();
    strip_hop(&mut headers);
    headers.remove(header::CONTENT_LENGTH);
    let body = if protocol == Protocol::Other
        || parts.method == Method::HEAD
        || matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED)
    {
        Body::from_stream(upstream.bytes_stream())
    } else {
        record.status = status.as_u16();
        (record.response_headers, record.headers_fingerprint) = safe_headers(&headers);
        let is_sse = record
            .response_headers
            .get("content-type")
            .is_some_and(|s| s.to_ascii_lowercase().contains("text/event-stream"));
        audited_body(
            upstream,
            Inspection {
                proxy,
                record,
                started,
                sse: Sse::default(),
            },
            is_sse,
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

pub async fn serve(cfg: ServerConfig) -> Result<()> {
    let days = cfg.retention_days;
    config::prune(days)?;
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
            if let Err(e) = spawn_blocking(move || config::prune(days)).await.unwrap() {
                eprintln!("prune: {e:#}");
            }
        }
    });
    let listener = TcpListener::bind((cfg.listen_host.as_str(), cfg.listen_port)).await?;
    let proxy = Arc::new(Proxy {
        started: Instant::now(),
        upstream: cfg.upstream.trim_end_matches('/').to_owned(),
        client: reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(4)
            .build()?,
        counters: Mutex::new(
            [
                Provider::CcAws,
                Provider::CodexRelay,
                Provider::GrokRelay,
                Provider::Other,
            ]
            .into_iter()
            .map(|p| (p, Counters::default()))
            .collect(),
        ),
    });
    println!(
        "[model-audit-vps] listening http://{} -> {} (pid={})",
        listener.local_addr()?,
        proxy.upstream,
        std::process::id()
    );
    let app = Router::new().fallback(handle).with_state(proxy);
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown())
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests;
