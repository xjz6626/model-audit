use crate::types::ServerConfig;
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, SecondsFormat, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, BufWriter, ErrorKind, Write},
    path::Path,
    sync::LazyLock,
};
use tempfile::NamedTempFile;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NewApi {
    pub enabled: bool,
    pub base_url: String,
    pub token_env: String,
    pub user_id: i64,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Demote,
    Disable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Breaker {
    pub enabled: bool,
    pub dry_run: bool,
    pub action: Action,
    pub demote_priority: i64,
    pub min_alternatives: usize,
    pub cooldown_minutes: u32,
    pub backoff_schedule_minutes: Vec<u32>,
    pub half_open_required_successes: u32,
    pub half_open_probe_spacing_minutes: u32,
    pub health_trip_threshold: u8,
    pub sustained_incident_minutes: u32,
}

pub const CONFIG: &str = "data/config.json";
pub const AUDIT: &str = "data/audit.jsonl";
pub const ALERTS: &str = "data/alerts.jsonl";
pub const VERIFY: &str = "data/verify.jsonl";
pub const COOLDOWN: &str = "data/verify-cooldown.json";
pub const RUNS: &str = "data/fpd-runs";
const EXAMPLE: &str = include_str!("../config.example.json");

pub fn now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

pub fn bjt(ts: &str) -> String {
    DateTime::parse_from_rfc3339(ts).map_or_else(
        |_| ts.to_owned(),
        |dt| {
            (dt.to_utc() + chrono::TimeDelta::hours(8))
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
        },
    )
}

fn merge(default: &mut Value, input: Value) {
    if let (Some(base), Value::Object(fields)) = (default.as_object_mut(), &input) {
        for (k, v) in fields {
            if let Some(old) = base.get_mut(k) {
                merge(old, v.clone());
            } else {
                base.insert(k.clone(), v.clone());
            }
        }
    } else {
        *default = input;
    }
}

pub fn parse_config(raw: &str) -> Result<ServerConfig> {
    let mut config: Value = serde_json::from_str(EXAMPLE)?;
    let mut input: Value = serde_json::from_str(raw)?;
    ensure!(input.is_object(), "configuration must be an object");
    if let Some(old) = input.as_object_mut().unwrap().remove("notifications") {
        ensure!(
            input.get("notify").is_none(),
            "use only one of notify and notifications"
        );
        input["notify"] = old;
    }
    if let Some(minutes) = input.pointer("/breaker/cooldownMinutes")
        && input.pointer("/breaker/backoffScheduleMinutes").is_none()
    {
        config["breaker"]["backoffScheduleMinutes"][0] = minutes.clone();
    }
    for name in ["admin", "downstream"] {
        if let Some(obj) = input.get_mut(name).and_then(Value::as_object_mut) {
            for (src, dst) in [
                ("host", "listenHost"),
                ("port", "listenPort"),
                ("token", "bearerToken"),
                ("tokenEnv", "bearerTokenEnv"),
            ] {
                if let Some(v) = obj.remove(src) {
                    obj.insert(dst.into(), v);
                }
            }
        }
    }
    if input.get("upstream").is_some()
        && input.get("channels").is_none()
        && input.get("admin").is_none()
    {
        config["legacyJsonl"] = json!(true);
        config["admin"]["enabled"] = json!(false);
    }
    merge(&mut config, input);
    let config: ServerConfig = serde_json::from_value(config)?;
    let mut names = std::collections::HashSet::new();
    for c in &config.channels {
        ensure!(
            !c.slug.is_empty()
                && c.slug.len() <= 80
                && c.slug != "front"
                && c.slug
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                && names.insert(&c.slug),
            "invalid or duplicate channel slug {}",
            c.slug
        );
    }
    let front = reqwest::Url::parse(&config.upstream)?;
    ensure!(
        matches!(front.scheme(), "http" | "https") && front.host().is_some(),
        "expected an HTTP(S) upstream"
    );
    for c in &config.channels {
        let url = reqwest::Url::parse(&c.upstream)?;
        ensure!(
            matches!(url.scheme(), "http" | "https")
                && url.host().is_some()
                && url.query().is_none()
                && url.fragment().is_none()
                && url.username().is_empty()
                && url.password().is_none(),
            "expected an HTTP(S) base URL for {}",
            c.slug
        );
    }
    let api = &config.new_api;
    if api.enabled {
        let url = reqwest::Url::parse(&api.base_url)?;
        ensure!(
            matches!(url.scheme(), "http" | "https")
                && url.host().is_some()
                && url.password().is_none()
                && url.username().is_empty()
                && url.fragment().is_none()
                && url.query().is_none()
                && api.user_id > 0
                && api.timeout_ms > 0
                && !api.token_env.is_empty(),
            "invalid newApi settings"
        );
        let mut ids = std::collections::HashSet::new();
        for id in config.channels.iter().filter_map(|c| c.new_api_channel_id) {
            ensure!(
                id > 0 && ids.insert(id),
                "invalid or duplicate newApiChannelId {id}"
            );
        }
        let b = &config.breaker;
        ensure!(
            b.half_open_required_successes > 0
                && b.min_alternatives > 0
                && b.health_trip_threshold <= 100
                && !b.backoff_schedule_minutes.is_empty(),
            "invalid breaker settings"
        );
    }
    if config.admin.enabled {
        let a = &config.admin;
        let local = a.listen_host == "localhost"
            || a.listen_host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        let token = match &a.bearer_token_env {
            Some(name) => env::var(name).ok(),
            None => a.bearer_token.clone(),
        };
        ensure!(
            local || token.is_some_and(|t| !t.trim().is_empty()),
            "非回环管理地址必须配置非空管理员令牌"
        );
    }
    crate::telegram::validate(&config)?;
    crate::scheduler::validate(&config)?;
    crate::quota::validate(&config)?;
    Ok(config)
}

// A v2 upstream URL can carry userinfo or a query. Never publish these in health or reports.
pub fn public_upstream(upstream: &str) -> String {
    let url = reqwest::Url::parse(upstream).unwrap();
    format!(
        "{}{}",
        url.origin().ascii_serialization(),
        url.path().trim_end_matches('/')
    )
}

pub fn load() -> Result<ServerConfig> {
    fs::create_dir_all("data")?;
    let raw = match fs::read_to_string(CONFIG) {
        Ok(s) => s,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            fs::write(CONFIG, EXAMPLE)?;
            return parse_config(EXAMPLE);
        }
        Err(e) => return Err(e.into()),
    };
    parse_config(&raw).context(CONFIG)
}

pub fn api_key() -> Result<String> {
    if let Ok(key) = env::var("MODEL_AUDIT_API_KEY")
        && !key.trim().is_empty()
    {
        return Ok(key.trim().to_owned());
    }
    let raw = match fs::read_to_string(".env") {
        Ok(s) => s,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(String::new()),
        Err(e) => return Err(e.into()),
    };
    for line in raw.lines() {
        if let Some(v) = line.trim().strip_prefix("MODEL_AUDIT_API_KEY=")
            && !v.is_empty()
        {
            let v = v.trim();
            for quote in ['"', '\''] {
                if let Some(inner) = v.strip_prefix(quote).and_then(|s| s.strip_suffix(quote)) {
                    return Ok(inner.to_owned());
                }
            }
            return Ok(v.to_owned());
        }
    }
    Ok(String::new())
}

pub fn redact(input: &str, key: &str) -> String {
    static SECRET: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?-u:\bsk-[A-Za-z0-9_-]{16,}\b)").unwrap());
    // Bot API URLs put the token directly after "bot", where the digits have no word boundary.
    static TELEGRAM: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?-u:\b(bot)?\d{6,}:[A-Za-z0-9_-]{30,})").unwrap());
    let mut text = input.to_owned();
    if key.len() >= 8 {
        let escaped = serde_json::to_string(key).unwrap();
        text = text
            .replace(&escaped[1..escaped.len() - 1], "[REDACTED]")
            .replace(key, "[REDACTED]");
    }
    let text = TELEGRAM.replace_all(&text, "${1}[REDACTED]");
    SECRET.replace_all(&text, "sk-[REDACTED]").into_owned()
}

// Serialize baseline/cooldown read-modify-write and log rotation across CLI and server processes.
pub fn lock() -> Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open("data/.lock")?;
    file.lock()?;
    Ok(file)
}

fn open(path: &str) -> Result<Option<File>> {
    match File::open(path) {
        Ok(f) => Ok(Some(f)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).context(path.to_owned()),
    }
}

pub fn read<T: DeserializeOwned + Default>(path: &str) -> Result<T> {
    match open(path)? {
        Some(f) => serde_json::from_reader(BufReader::new(f)).context(path.to_owned()),
        None => Ok(T::default()),
    }
}

pub fn write(path: impl AsRef<Path>, data: &impl Serialize) -> Result<()> {
    let path = path.as_ref();
    let mut tmp = NamedTempFile::new_in(path.parent().unwrap())?;
    let mut out = BufWriter::new(tmp.as_file_mut());
    serde_json::to_writer_pretty(&mut out, data)?;
    writeln!(out)?;
    out.flush()?;
    drop(out);
    tmp.persist(path)?;
    Ok(())
}

pub fn append(path: &str, record: &impl Serialize, key: &str) -> Result<()> {
    let mut line = redact(&serde_json::to_string(record)?, key);
    line.push('\n');
    OpenOptions::new()
        .append(true)
        .create(true)
        .open(path)?
        .write_all(line.as_bytes())?;
    Ok(())
}

#[cfg(test)]
pub fn tail<T: DeserializeOwned>(path: &str, limit: usize) -> Result<Vec<T>> {
    use std::io::{Read, Seek, SeekFrom};
    let Some(mut f) = open(path)? else {
        return Ok(vec![]);
    };
    // Seek back from EOF so /stats does not read a week of logs on every request.
    if limit > 0 {
        let mut pos = f.metadata()?.len();
        let mut buf = [0; 8192];
        let mut lines = 0;
        while pos > 0 && lines <= limit {
            let n = pos.min(buf.len() as u64) as usize;
            pos -= n as u64;
            f.seek(SeekFrom::Start(pos))?;
            f.read_exact(&mut buf[..n])?;
            lines += buf[..n].iter().filter(|&&b| b == b'\n').count();
        }
        // A block may begin inside a multi-byte character. Discard the partial line as bytes.
        if pos > 0 {
            pos += (buf.iter().position(|&b| b == b'\n').unwrap() + 1) as u64;
        }
        f.seek(SeekFrom::Start(pos))?;
    }
    let mut raw = String::new();
    f.read_to_string(&mut raw)?;
    let mut records = Vec::new();
    let count = if limit == 0 { usize::MAX } else { limit };
    for line in raw.trim().lines().rev().take(count) {
        match serde_json::from_str(line) {
            Ok(v) => records.push(v),
            Err(e) => eprintln!("{path}: skipping invalid record: {e}"),
        }
    }
    records.reverse();
    Ok(records)
}

fn prune_log(path: &str, cutoff: i64) -> Result<usize> {
    let Some(f) = open(path)? else { return Ok(0) };
    let mut tmp = NamedTempFile::new_in("data")?;
    let mut out = BufWriter::new(tmp.as_file_mut());
    let mut removed = 0;
    for line in BufReader::new(f).lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        // Preserve malformed and undated records.
        let ts = serde_json::from_str::<Value>(&line)
            .ok()
            .and_then(|v| DateTime::parse_from_rfc3339(v["ts"].as_str()?).ok());
        if ts.is_some_and(|t| t.timestamp_millis() < cutoff) {
            removed += 1;
        } else {
            writeln!(out, "{line}")?;
        }
    }
    out.flush()?;
    drop(out);
    if removed > 0 {
        tmp.persist(path)?;
    }
    Ok(removed)
}

pub fn prune(days: u32) -> Result<Value> {
    let _lock = lock()?;
    let days = days.max(1);
    let cutoff = Utc::now().timestamp_millis() - i64::from(days) * 86_400_000;
    let mut files = 0;
    if Path::new(RUNS).try_exists()? {
        for entry in fs::read_dir(RUNS)? {
            let entry = entry?;
            let meta = entry.metadata()?;
            if meta.is_file() && DateTime::<Utc>::from(meta.modified()?).timestamp_millis() < cutoff
            {
                fs::remove_file(entry.path())?;
                files += 1;
            }
        }
    }
    Ok(
        json!({"retentionDays":days, "auditRemoved":prune_log(AUDIT,cutoff)?,
        "alertsRemoved":prune_log(ALERTS,cutoff)?, "verifyRemoved":prune_log(VERIFY,cutoff)?,
        "fpdFilesRemoved":files}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Alert, AlertType, Audit, Baselines, Provider, Severity};

    #[test]
    fn config_example_and_partial_overrides() {
        let cfg = parse_config("{}").unwrap();
        let mut expected: Value = serde_json::from_str(EXAMPLE).unwrap();
        // Cooldowns can be fractional minutes. Normalize JSON's integer / float representation.
        expected["anomaly"]["autoVerifyCooldownMinutes"] = json!(
            expected["anomaly"]["autoVerifyCooldownMinutes"]
                .as_f64()
                .unwrap()
        );
        assert_eq!(serde_json::to_value(&cfg).unwrap(), expected);
        let cfg = parse_config(
            r#"{"anomaly":{"warmupSamples":3},"defaults":{"ccModel":"test"},"listenPort":8888}"#,
        )
        .unwrap();
        assert_eq!(cfg.listen_port, 8888);
        assert_eq!(cfg.defaults.cc_model, "test");
        assert_eq!(cfg.defaults.grok_model, "grok-4.6");
        assert_eq!(cfg.anomaly.warmup_samples, 3);
        assert_eq!(cfg.anomaly.max_window_samples, 50);
        assert!(!cfg.anomaly.auto_verify_paid_on_anomaly);
        assert_eq!(cfg.free_providers, [Provider::CcAws]);
        assert!(parse_config(r#"{"listenPort":70000}"#).is_err());
    }

    #[test]
    fn legacy_baselines_round_trip() {
        let fixture = json!({"version":1,"models":{"cc-aws::claude":{"provider":"cc-aws","requestedModel":"claude",
            "sampleCount":4,"tpsSamples":[23.1],"ttftSamples":[255],"chunkCharSamples":[1.2],"thinkingTurns":2,
            "totalTrackedTurns":4,"headerCounts":{"minimal":4},"idPrefixCounts":{"msg_01":4},
            "returnedModelCounts":{"claude":4},"consecutiveFast":1,"consecutiveSlow":0,
            "consecutiveNoThinking":0,"updatedAt":"2025-01-01T00:00:00.000Z"}}});
        let b: Baselines = serde_json::from_value(fixture.clone()).unwrap();
        assert_eq!(serde_json::to_value(b).unwrap(), fixture);
        assert_eq!(bjt("2025-01-01T16:00:00.123Z"), "2025-01-02 00:00:00");
    }

    #[test]
    fn audit_jsonl_names_nulls_and_redaction() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        let file = path.to_str().unwrap();
        let key = format!("test-{}", std::process::id().to_string().repeat(8));
        let audit = Audit {
            error_message: Some(key.clone()),
            provider: Provider::CcAws,
            alerts: vec![Alert::new(
                AlertType::TpsAnomalyFast,
                Severity::High,
                "check".into(),
            )],
            ..Default::default()
        };
        append(file, &audit, &key).unwrap();
        let raw = fs::read_to_string(file).unwrap();
        assert!(!raw.contains(&key));
        let v: Value = serde_json::from_str(&raw).unwrap();
        for name in [
            "cachedInputTokens",
            "cacheCreationTokens",
            "ttftMs",
            "avgChunkIntervalMs",
            "reasoningTokens",
            "responseId",
        ] {
            assert_eq!(v.get(name), Some(&Value::Null));
        }
        assert_eq!(
            v["alerts"][0],
            json!({"type":"TPS_ANOMALY_FAST","severity":"high","message":"check"})
        );
        assert_eq!(v["provider"], "cc-aws");
        assert_eq!(v["errorMessage"], "[REDACTED]");
        assert_eq!(tail::<Audit>(file, 1).unwrap().len(), 1);
        append(file, &json!({"large":"测".repeat(3000)}), "").unwrap();
        append(file, &json!({"ok":true}), "").unwrap();
        assert_eq!(tail::<Value>(file, 1).unwrap(), [json!({"ok":true})]);
        assert_eq!(tail::<Value>(file, 0).unwrap().len(), 3);
        assert_eq!(
            redact(&format!("sk-{}", "X".repeat(18)), ""),
            "sk-[REDACTED]"
        );
        let token = format!("123456789:{}", "aB_-9".repeat(7));
        assert_eq!(
            redact(&format!("token {token}, /bot{token}/getMe"), ""),
            "token [REDACTED], /bot[REDACTED]/getMe"
        );
        assert_eq!(redact("123456789:short", ""), "123456789:short");
    }
}

#[test]
fn non_loopback_admin_requires_resolved_token() {
    let parse = |admin: Value| parse_config(&json!({"admin":admin}).to_string());
    for admin in [
        json!({"listenHost":"0.0.0.0"}),
        json!({"listenHost":"0.0.0.0","bearerToken":" "}),
        json!({"listenHost":"0.0.0.0","bearerTokenEnv":"MODEL_AUDIT_TEST_UNSET"}),
    ] {
        assert!(parse(admin).is_err());
    }
    assert!(parse(json!({"listenHost":"0.0.0.0","bearerToken":"secret"})).is_ok());
    assert!(parse(json!({"listenHost":"0.0.0.0","bearerTokenEnv":"PATH"})).is_ok());
}

#[test]
fn v2_and_static_registry() {
    let v2 = parse_config(
        r#"{"listenHost":"localhost","listenPort":3333,"upstream":"https://example.com/v1"}"#,
    )
    .unwrap();
    assert_eq!(v2.listen_host, "localhost");
    assert_eq!(v2.listen_port, 3333);
    assert!(v2.legacy_jsonl);
    assert!(v2.channels.is_empty() && !v2.admin.enabled);
    let cfg = parse_config("{}").unwrap();
    assert_eq!(cfg.listen_port, 3426);
    assert_eq!(cfg.admin.listen_port, 3428);
    assert_eq!(cfg.downstream.listen_port, 3427);
    let channel = json!({"slug":"local-codex","upstream":"http://localhost:3100"});
    assert!(parse_config(&json!({"channels":[channel,channel]}).to_string()).is_err());
    for (slug, url) in [
        ("x/y", "https://example.com"),
        ("front", "http://localhost"),
        ("x", "file:///tmp/"),
    ] {
        assert!(
            parse_config(&json!({"channels":[{"slug":slug,"upstream":url}]}).to_string()).is_err()
        );
    }
}

#[test]
fn v2_private_upstream_fields_are_not_published() {
    let cfg =
        parse_config(r#"{"upstream":"https://user:private@example.org/base/?api_key=private"}"#)
            .unwrap();
    assert_eq!(public_upstream(&cfg.upstream), "https://example.org/base");
}

#[test]
fn control_settings_and_validation() {
    let cfg =
        parse_config(r#"{"newApi":{"enabled":true},"breaker":{"cooldownMinutes":12}}"#).unwrap();
    assert_eq!(cfg.new_api.user_id, 1);
    assert_eq!(cfg.new_api.timeout_ms, 10000);
    assert_eq!(cfg.breaker.backoff_schedule_minutes, [12, 60, 120, 360]);
    for invalid in [
        json!({"backoffScheduleMinutes":[]}),
        json!({"action":"delete"}),
        json!({"halfOpenRequiredSuccesses":0}),
        json!({"minAlternatives":0}),
        json!({"healthTripThreshold":101}),
    ] {
        assert!(
            parse_config(&json!({"newApi":{"enabled":true},"breaker":invalid}).to_string())
                .is_err()
        );
    }
    assert!(parse_config(r#"{"newApi":{"enabled":false,"baseUrl":""}}"#).is_ok());
}
