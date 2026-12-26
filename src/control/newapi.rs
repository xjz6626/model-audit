use crate::{
    config::{self, NewApi},
    types::{ServerConfig, fixed},
};
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, SecondsFormat, Utc};
use futures_util::{StreamExt, stream};
use reqwest::{Client, RequestBuilder, header};
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, HashMap, HashSet},
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

const CACHE_TTL: Duration = Duration::from_secs(15);
// Synchronous readers accept the last poll, and tolerate one missed 60s refresh.
const SNAPSHOT_TTL: Duration = Duration::from_secs(150);
const UTC8: i64 = 8 * 3600;
const DAY: i64 = 86400;
const LOG_PAGES: usize = 20;
// Range name, length and timeline bucket size in seconds.
const RANGES: [(&str, i64, i64); 3] = [
    ("24h", DAY, 3600),
    ("7d", 7 * DAY, DAY),
    ("30d", 30 * DAY, DAY),
];

// Only deserialize routing metadata. No API response object is ever serialized into a PUT.
#[derive(Debug, Clone, Deserialize)]
pub(super) struct Channel {
    pub id: i64,
    pub group: String,
    pub models: String,
    #[serde(flatten)]
    pub settings: Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Settings {
    pub priority: i64,
    pub status: i64,
}

#[derive(Deserialize)]
struct Envelope<T> {
    success: Option<bool>,
    data: Option<T>,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum Page<T> {
    Array(Vec<T>),
    Object { items: Vec<T>, total: Option<usize> },
}
impl<T> Page<T> {
    fn into_parts(self) -> (Vec<T>, Option<usize>) {
        match self {
            Self::Array(items) => (items, None),
            Self::Object { items, total } => (items, total),
        }
    }
}

// Telemetry structs mirror the upstream schema and must never gain a secret field.
#[derive(Default, Deserialize)]
#[serde(default)]
struct StatusInfo {
    version: String,
}

#[derive(Deserialize)]
struct UserSelf {
    username: String,
    #[serde(default)]
    request_count: i64,
}

#[allow(dead_code)]
#[derive(Deserialize)]
struct ChannelDetail {
    id: i64,
    #[serde(default)]
    name: String,
    #[serde(rename = "type", default)]
    channel_type: i64,
    status: i64,
    #[serde(default)]
    group: String,
    #[serde(default, deserialize_with = "nullable")]
    priority: i64,
    #[serde(default, deserialize_with = "nullable")]
    weight: i64,
    response_time: Option<i64>,
    test_time: Option<i64>,
    #[serde(default)]
    models: String,
    tag: Option<String>,
}

// New API stores priority and weight as nullable columns.
fn nullable<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
    Ok(Option::deserialize(d)?.unwrap_or_default())
}

#[allow(dead_code)]
#[derive(Default, Deserialize)]
#[serde(default)]
struct QuotaPoint {
    model_name: String,
    created_at: i64,
    channel_id: i64,
    count: i64,
    token_used: i64,
    cache_read_tokens: i64,
    cache_creation_tokens: i64,
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(default)]
struct LogStat {
    rpm: i64,
    tpm: i64,
}

// Upstream serializes the channel ID of a log row as "channel".
#[derive(Deserialize)]
struct LogRow {
    #[serde(alias = "channel")]
    channel_id: i64,
    prompt_tokens: i64,
    completion_tokens: i64,
}

#[derive(Clone, Copy, Default)]
struct Volume {
    requests: i64,
    prompt: i64,
    completion: i64,
}
impl Volume {
    fn tokens(&self) -> i64 {
        self.prompt + self.completion
    }
}

pub(super) struct NewApiClient {
    http: Client,
    base: String,
    url: String,
}
impl NewApiClient {
    pub fn new(cfg: &NewApi) -> Result<Self> {
        ensure!(cfg.enabled, "New API disabled");
        let token =
            std::env::var(&cfg.token_env).with_context(|| format!("missing {}", cfg.token_env))?;
        ensure!(!token.trim().is_empty(), "empty New API token");
        let mut headers = header::HeaderMap::new();
        let mut auth = header::HeaderValue::from_str(&format!("Bearer {}", token.trim()))?;
        auth.set_sensitive(true);
        headers.insert(header::AUTHORIZATION, auth);
        headers.insert("New-Api-User", cfg.user_id.into());
        let http = Client::builder()
            .default_headers(headers)
            .timeout(Duration::from_millis(cfg.timeout_ms))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let base = cfg.base_url.trim_end_matches('/').to_owned();
        Ok(Self {
            http,
            url: format!("{base}/api/channel/"),
            base,
        })
    }
    async fn request<T: DeserializeOwned>(req: RequestBuilder) -> Result<Option<T>> {
        let response = req.send().await?.error_for_status()?;
        ensure!(
            response.status().is_success(),
            "unexpected New API redirect"
        );
        let body: Envelope<T> = response.json().await?;
        ensure!(body.success != Some(false), "New API rejected request");
        Ok(body.data)
    }
    pub async fn list_channels(&self) -> Result<Vec<Channel>> {
        let mut channels = Vec::new();
        let mut seen = HashSet::new();
        for p in 0.. {
            let req = self.http.get(format!("{}?p={p}&page_size=100", self.url));
            let (items, total) = match Self::request::<Page<Channel>>(req).await? {
                Some(Page::Array(items)) => (items, None),
                Some(Page::Object { items, total }) => (items, total),
                None => break,
            };
            let count = items.len();
            ensure!(
                items.iter().all(|c| seen.insert(c.id)),
                "duplicate New API channel across pages"
            );
            channels.extend(items);
            if count == 0 || total.map_or(count < 100, |n| channels.len() >= n) {
                break;
            }
        }
        Ok(channels)
    }
    pub async fn get_channel(&self, id: i64) -> Result<Channel> {
        let c = Self::request::<Channel>(self.http.get(format!("{}{id}", self.url)))
            .await?
            .context("missing New API channel")?;
        ensure!(c.id == id, "wrong New API channel");
        Ok(c)
    }

    // Require the freshly read channel, including the field left unchanged by a partial update.
    pub async fn update_channel(
        &self,
        before: &Channel,
        priority: Option<i64>,
        status: Option<i64>,
    ) -> Result<()> {
        let mut patch = json!({"id":before.id});
        if let Some(p) = priority {
            patch["priority"] = json!(p);
        }
        if let Some(s) = status {
            patch["status"] = json!(s);
        }
        Self::request::<serde::de::IgnoredAny>(self.http.put(&self.url).json(&patch)).await?;
        let after = self.get_channel(before.id).await?;
        ensure!(
            after.settings.priority == priority.unwrap_or(before.settings.priority)
                && after.settings.status == status.unwrap_or(before.settings.status),
            "New API post-write verification failed"
        );
        Ok(())
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<Option<T>> {
        Self::request(self.http.get(format!("{}{path}", self.base))).await
    }
    async fn list_channel_details(&self) -> Result<Vec<ChannelDetail>> {
        let mut channels = Vec::new();
        let mut seen = HashSet::new();
        for p in 0.. {
            let path = format!("/api/channel/?p={p}&page_size=100");
            let Some(page) = self.get::<Page<ChannelDetail>>(&path).await? else {
                break;
            };
            let (items, total) = page.into_parts();
            let (count, before) = (items.len(), channels.len());
            channels.extend(items.into_iter().filter(|c| seen.insert(c.id)));
            // 1-indexed servers answer p=0 and p=1 with the same page, so only p=1 may repeat.
            if (p != 1 && channels.len() == before)
                || total.map_or(count < 100, |n| channels.len() >= n)
            {
                break;
            }
        }
        Ok(channels)
    }
    async fn quota_points(&self, start: i64, end: i64) -> Result<Vec<QuotaPoint>> {
        let path = format!("/api/data/?start_timestamp={start}&end_timestamp={end}");
        let page = self.get::<Page<QuotaPoint>>(&path).await?;
        Ok(page.map(|p| p.into_parts().0).unwrap_or_default())
    }
    async fn log_stat(&self, start: i64, end: i64, channel: Option<i64>) -> Result<LogStat> {
        let mut path = format!("/api/log/stat?type=2&start_timestamp={start}&end_timestamp={end}");
        if let Some(id) = channel {
            path += &format!("&channel={id}");
        }
        Ok(self.get(&path).await?.unwrap_or_default())
    }
    // The flag reports that the page limit was hit before all logs were read.
    async fn channel_volumes(&self, start: i64, end: i64) -> Result<(HashMap<i64, Volume>, bool)> {
        let mut volumes: HashMap<i64, Volume> = HashMap::new();
        let mut seen = 0;
        for p in 1..=LOG_PAGES {
            let path = format!(
                "/api/log/?p={p}&page_size=100&type=2&start_timestamp={start}&end_timestamp={end}"
            );
            let Some(page) = self.get::<Page<LogRow>>(&path).await? else {
                return Ok((volumes, false));
            };
            let (items, total) = page.into_parts();
            let count = items.len();
            seen += count;
            for row in items {
                let volume = volumes.entry(row.channel_id).or_default();
                volume.requests += 1;
                volume.prompt += row.prompt_tokens;
                volume.completion += row.completion_tokens;
            }
            if count == 0 || total.map_or(count < 100, |n| seen >= n) {
                return Ok((volumes, false));
            }
        }
        Ok((volumes, true))
    }
}

#[derive(Default)]
struct Usage {
    requests: i64,
    tokens: i64,
    cache_read: i64,
    cache_creation: i64,
}
impl Usage {
    fn add(&mut self, p: &QuotaPoint) {
        self.requests += p.count;
        self.tokens += p.token_used;
        self.cache_read += p.cache_read_tokens;
        self.cache_creation += p.cache_creation_tokens;
    }
    fn total(&self) -> i64 {
        self.tokens + self.cache_read + self.cache_creation
    }
}

// Start of the UTC+8 aligned bucket containing ts.
fn bucket(ts: i64, size: i64) -> i64 {
    (ts + UTC8).div_euclid(size) * size - UTC8
}

pub(crate) fn parse_range(r: Option<&str>) -> Result<&'static str> {
    let name = r.unwrap_or("24h");
    RANGES
        .iter()
        .find(|(range, ..)| *range == name)
        .map(|(range, ..)| *range)
        .context("range must be 24h, 7d or 30d")
}

type Cache = Mutex<HashMap<String, (Instant, Value)>>;
fn cache() -> &'static Cache {
    static CACHE: OnceLock<Cache> = OnceLock::new();
    CACHE.get_or_init(Default::default)
}
fn cache_key(cfg: &ServerConfig, range: &str) -> String {
    format!("{}:{range}", cfg.new_api.base_url)
}
fn cached(cfg: &ServerConfig, range: &str, ttl: Duration) -> Option<Value> {
    let cache = cache().lock().unwrap();
    let (at, value) = cache.get(&cache_key(cfg, range))?;
    (at.elapsed() < ttl).then(|| value.clone())
}

pub(crate) fn cached_overview(cfg: &ServerConfig, range: &str) -> Option<Value> {
    cached(cfg, range, SNAPSHOT_TTL)
}

pub(crate) async fn overview(cfg: &ServerConfig, range: &str, force_refresh: bool) -> Value {
    if !cfg.new_api.enabled {
        return json!({"enabled": false});
    }
    if !force_refresh && let Some(value) = cached(cfg, range, CACHE_TTL) {
        return value;
    }
    match fetch(cfg, range).await {
        Ok(value) => {
            let entry = (Instant::now(), value.clone());
            cache().lock().unwrap().insert(cache_key(cfg, range), entry);
            value
        }
        Err(e) => {
            json!({"enabled": true, "range": range, "error": config::redact(&format!("{e:#}"), "")})
        }
    }
}

async fn fetch(cfg: &ServerConfig, range: &str) -> Result<Value> {
    let (_, seconds, size) = RANGES
        .into_iter()
        .find(|(name, ..)| *name == range)
        .context("unknown range")?;
    let client = NewApiClient::new(&cfg.new_api)?;
    let now = Utc::now().timestamp();
    let start = now - seconds;
    let (status, user, mut channels, points, today_points, logs, live) = tokio::try_join!(
        client.get::<StatusInfo>("/api/status"),
        client.get::<UserSelf>("/api/user/self"),
        client.list_channel_details(),
        client.quota_points(start, now),
        client.quota_points(bucket(now, DAY), now),
        client.channel_volumes(start, now),
        client.log_stat(start, now, None),
    )?;
    let status = status.unwrap_or_default();
    let user = user.context("missing New API user")?;
    let (volumes, logs_capped) = logs;
    let volume = |id: i64| volumes.get(&id).copied().unwrap_or_default();

    let mapped: HashMap<i64, &str> = cfg
        .channels
        .iter()
        .filter_map(|c| Some((c.new_api_channel_id?, c.slug.as_str())))
        .collect();
    channels.sort_by_key(|c| {
        let v = volume(c.id);
        (Reverse(v.tokens()), Reverse(v.requests), c.id)
    });
    let mut ids: Vec<i64> = channels.iter().map(|c| c.id).collect();
    ids.sort_by_key(|id| !mapped.contains_key(id));
    ids.truncate(24);
    let client = &client;
    let stats: HashMap<i64, LogStat> = stream::iter(ids)
        .map(|id| async move {
            let stat = client.log_stat(start, now, Some(id)).await;
            (id, stat.unwrap_or_default())
        })
        .buffer_unordered(6)
        .collect()
        .await;
    let stat = |id: i64| stats.get(&id).copied().unwrap_or_default();

    let mut total = Usage::default();
    let mut today = Usage::default();
    for p in &today_points {
        today.add(p);
    }
    let mut models: BTreeMap<&str, Usage> = BTreeMap::new();
    // Idle periods stay on the timeline as empty buckets.
    let mut timeline: BTreeMap<i64, Usage> = (bucket(start, size)..=now)
        .step_by(size as usize)
        .map(|ts| (ts, Usage::default()))
        .collect();
    for p in &points {
        total.add(p);
        models.entry(&p.model_name).or_default().add(p);
        timeline
            .entry(bucket(p.created_at, size))
            .or_default()
            .add(p);
    }
    let mut models: Vec<_> = models.into_iter().collect();
    models.sort_by_key(|(_, u)| (Reverse(u.total()), Reverse(u.requests)));

    let by_model: Vec<Value> = models
        .iter()
        .map(|(model, u)| {
            json!({
                "model": model,
                "tokens": u.tokens,
                "cacheReadTokens": u.cache_read,
                "cacheCreationTokens": u.cache_creation,
                "totalTokens": u.total(),
                "sharePercent": fixed(u.total() as f64 * 100.0 / total.total().max(1) as f64, 2),
                "requests": u.requests,
            })
        })
        .collect();
    let by_channel: Vec<Value> = channels
        .iter()
        .map(|c| {
            let (s, v) = (stat(c.id), volume(c.id));
            let names: Vec<&str> = c
                .models
                .split(',')
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .collect();
            let mut preview = names[..names.len().min(3)].join(", ");
            if names.len() > 3 {
                preview += ", ...";
            }
            json!({
                "id": c.id,
                "name": c.name,
                "mappedSlug": mapped.get(&c.id),
                "status": c.status,
                "group": c.group,
                "priority": c.priority,
                "weight": c.weight,
                "responseTimeMs": c.response_time,
                "periodRequests": v.requests,
                "promptTokens": v.prompt,
                "completionTokens": v.completion,
                "periodTokens": v.tokens(),
                "rpm": s.rpm,
                "tpm": s.tpm,
                "modelsCount": names.len(),
                "modelsPreview": preview,
                "tag": c.tag,
            })
        })
        .collect();
    let label = if size == DAY { "%m-%d" } else { "%m-%d %H:%M" };
    let timeline: Vec<Value> = timeline
        .iter()
        .map(|(&ts, u)| {
            let at = |ts| DateTime::from_timestamp(ts, 0).unwrap_or_default();
            json!({
                "ts": at(ts).to_rfc3339_opts(SecondsFormat::Secs, true),
                "label": at(ts + UTC8).format(label).to_string(),
                "tokens": u.tokens,
                "cacheReadTokens": u.cache_read,
                "cacheCreationTokens": u.cache_creation,
                "totalTokens": u.total(),
                "requests": u.requests,
            })
        })
        .collect();

    Ok(json!({
        "enabled": true,
        "range": range,
        "fetchedAt": config::now(),
        "version": status.version,
        "account": {
            "username": user.username,
            "requestCount": user.request_count,
        },
        "summary": {
            "requests": total.requests,
            "tokens": total.tokens,
            "cacheReadTokens": total.cache_read,
            "cacheCreationTokens": total.cache_creation,
            "totalTokens": total.total(),
            "rpm": live.rpm,
            "tpm": live.tpm,
            "todayRequests": today.requests,
            "todayTokens": today.tokens,
            "todayCacheReadTokens": today.cache_read,
            "todayCacheCreationTokens": today.cache_creation,
            "todayTotalTokens": today.total(),
            "todayRpm": live.rpm,
            "todayTpm": live.tpm,
            "enabledChannels": channels.iter().filter(|c| c.status == 1).count(),
            "totalChannels": channels.len(),
            "logsCapped": logs_capped,
        },
        "byModel": by_model,
        "byChannel": by_channel,
        "timeline": timeline,
    }))
}

#[test]
fn ranges_and_utc8_buckets() {
    assert_eq!(parse_range(None).unwrap(), "24h");
    for range in ["24h", "7d", "30d"] {
        assert_eq!(parse_range(Some(range)).unwrap(), range);
    }
    assert!(parse_range(Some("bad")).is_err());
    let at = |s| DateTime::parse_from_rfc3339(s).unwrap().timestamp();
    for (size, ts, want) in [
        (3600, "2026-12-26T03:59:59Z", "2026-12-26T03:00:00Z"),
        (DAY, "2026-12-26T15:59:59Z", "2026-12-25T16:00:00Z"),
        (DAY, "2026-12-26T16:00:00Z", "2026-12-26T16:00:00Z"),
    ] {
        assert_eq!(bucket(at(ts), size), at(want));
    }
}

#[test]
fn telemetry_defaults_and_nulls() {
    let status: StatusInfo = serde_json::from_str("{}").unwrap();
    assert_eq!(status.version, "");
    let c: ChannelDetail =
        serde_json::from_str(r#"{"id":1,"status":1,"priority":null,"weight":null}"#).unwrap();
    assert_eq!((c.priority, c.weight), (0, 0));
}

#[tokio::test]
async fn overview_paginates_and_caches_only_success() -> Result<()> {
    use axum::{Json, http::StatusCode, http::Uri};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    // Any non-empty variable serves as the token. Cargo always sets this one.
    let mut cfg = config::parse_config(r#"{"newApi":{"tokenEnv":"CARGO_PKG_NAME"}}"#)?;
    cfg.new_api.base_url = format!("http://{}", socket.local_addr()?);
    assert_eq!(overview(&cfg, "7d", true).await, json!({"enabled": false}));
    cfg.new_api.enabled = true;

    let healthy = Arc::new(AtomicBool::new(false));
    let flag = healthy.clone();
    let app = axum::Router::new().fallback(move |uri: Uri| {
        let healthy = flag.load(Ordering::SeqCst);
        async move {
            let data = match uri.path() {
                "/api/user/self" if !healthy => return Err(StatusCode::INTERNAL_SERVER_ERROR),
                "/api/status" => json!({"version": "v1", "quota_per_unit": 500000}),
                "/api/user/self" => json!({"id": 1, "username": "root"}),
                "/api/channel/" => {
                    // 1-indexed: p=0 is an alias of p=1.
                    let ids = if uri.query().unwrap().starts_with("p=2&") {
                        101..151
                    } else {
                        1..101
                    };
                    let items: Vec<Value> = ids
                        .map(|id| json!({"id": id, "status": 1, "key": "channel-secret"}))
                        .collect();
                    json!({"items": items, "total": 150, "page": 1})
                }
                "/api/data/" => json!([{
                    "model_name": "m", "created_at": Utc::now().timestamp(), "count": 2,
                    "quota": 250000, "token_used": 10, "cache_read_tokens": 5,
                    "cache_creation_tokens": 1
                }]),
                "/api/log/" => {
                    let mut query = uri.query().unwrap().split('&');
                    let p = query.find_map(|q| q.strip_prefix("p=")).unwrap();
                    let p: usize = p.parse().unwrap();
                    assert!((1..=LOG_PAGES).contains(&p));
                    let row = json!({
                        "channel": if p % 2 == 1 { 150 } else { 2 }, "prompt_tokens": 2,
                        "completion_tokens": p % 2, "content": "log-secret"
                    });
                    json!({"items": vec![row; 100], "total": 5000})
                }
                _ => json!({"quota": 250000, "rpm": 7, "tpm": 70}),
            };
            Ok(Json(json!({"success": true, "data": data})))
        }
    });
    tokio::spawn(async move { axum::serve(socket, app).await.unwrap() });

    let failed = overview(&cfg, "7d", false).await;
    assert_eq!(failed["enabled"], true);
    assert!(failed["error"].as_str().unwrap().contains("500"));
    assert!(cached_overview(&cfg, "7d").is_none());

    healthy.store(true, Ordering::SeqCst);
    let live = overview(&cfg, "7d", false).await;
    assert_eq!(live["summary"]["totalChannels"], 150);
    assert_eq!(live["summary"]["totalTokens"], 16);
    assert_eq!(live["summary"]["todayTotalTokens"], 16);
    assert_eq!(live["summary"]["todayRequests"], 2);
    assert_eq!(live["summary"]["logsCapped"], true);
    assert_eq!(live["byModel"][0]["totalTokens"], 16);
    assert_eq!(live["byModel"][0]["sharePercent"], 100.0);
    assert_eq!(live["timeline"].as_array().unwrap().len(), 8);
    let channels = live["byChannel"].as_array().unwrap();
    let top: Vec<_> = channels[..3]
        .iter()
        .map(|c| json!([c["id"], c["periodRequests"], c["periodTokens"], c["rpm"]]))
        .collect();
    assert_eq!(
        json!(top),
        json!([[150, 1000, 3000, 7], [2, 1000, 2000, 7], [1, 0, 0, 7]])
    );
    assert_eq!(channels[0]["promptTokens"], 2000);
    assert_eq!(channels[0]["completionTokens"], 1000);
    assert_eq!(channels.iter().filter(|c| c["tpm"] == 70).count(), 24);
    let text = live.to_string().to_lowercase();
    for word in ["secret", "usd", "cost", "quota", "balance", "currency"] {
        assert!(!text.contains(word), "{word}: {text}");
    }

    healthy.store(false, Ordering::SeqCst);
    assert_eq!(overview(&cfg, "7d", false).await, live);
    assert!(overview(&cfg, "7d", true).await["error"].is_string());
    assert_eq!(cached_overview(&cfg, "7d"), Some(live));
    Ok(())
}
