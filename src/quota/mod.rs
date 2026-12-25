use crate::{
    config, notify, storage,
    types::{AlertType, ServerConfig, Severity},
};
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    pub enabled: bool,
    pub source_url: String,
    pub poll_seconds: u64,
    pub threshold_percent: f64,
    pub recover_percent: f64,
    pub providers: Vec<String>,
}

pub fn validate(cfg: &ServerConfig) -> Result<()> {
    let q = &cfg.quota;
    if !q.enabled {
        return Ok(());
    }
    let url = reqwest::Url::parse(&q.source_url)?;
    ensure!(
        matches!(url.scheme(), "http" | "https")
            && url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none(),
        "配额来源 sourceUrl 无效"
    );
    ensure!(
        (5..=3600).contains(&q.poll_seconds),
        "配额轮询间隔 pollSeconds 须为 5 至 3600 秒"
    );
    ensure!(
        q.threshold_percent > 0.0
            && q.threshold_percent <= 100.0
            && q.recover_percent >= 0.0
            && q.recover_percent < q.threshold_percent,
        "配额阈值须满足 0 ≤ recoverPercent < thresholdPercent ≤ 100"
    );
    ensure!(
        q.providers.iter().all(|p| !p.trim().is_empty()),
        "配额 providers 不可包含空名称"
    );
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowKind {
    FiveHour,
    SevenDay,
}

impl WindowKind {
    pub fn code(self) -> &'static str {
        match self {
            Self::FiveHour => "5h",
            Self::SevenDay => "7d",
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::FiveHour => "5小时",
            Self::SevenDay => "7天",
        }
    }

    pub fn rule(self) -> AlertType {
        match self {
            Self::FiveHour => AlertType::Quota5hHigh,
            Self::SevenDay => AlertType::Quota7dHigh,
        }
    }
}

fn contains_token(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(needle) {
        let idx = start + pos;
        let prev_ok = idx == 0 || !bytes[idx - 1].is_ascii_digit();
        if prev_ok {
            return true;
        }
        start = idx + needle.len();
    }
    false
}

pub fn classify_window(name: &str) -> Option<WindowKind> {
    let lower = name.trim().to_ascii_lowercase();
    if contains_token(&lower, "5h") || contains_token(&lower, "5 hour") {
        Some(WindowKind::FiveHour)
    } else if contains_token(&lower, "7d")
        || contains_token(&lower, "7 day")
        || lower.contains("weekly")
    {
        Some(WindowKind::SevenDay)
    } else {
        None
    }
}

#[derive(Debug, Deserialize)]
struct Envelope {
    data: Vec<Value>,
    error: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum QuotaResponse {
    Envelope(Envelope),
    List(Vec<Value>),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderQuota {
    pub provider: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub pin: Option<String>,
    #[serde(default)]
    pub windows: Vec<WindowQuota>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowQuota {
    pub name: String,
    pub used: f64,
    #[serde(default)]
    pub remaining: Option<f64>,
    #[serde(default)]
    pub resets_at: Option<String>,
}

fn resolve_channel(cfg: &ServerConfig, provider: &str) -> String {
    let prefix = format!("{provider}/");
    if let Some(c) = cfg.channels.iter().find(|c| {
        c.model.as_deref().is_some_and(|m| {
            m.to_ascii_lowercase()
                .starts_with(&prefix.to_ascii_lowercase())
        })
    }) {
        return c.slug.clone();
    }
    provider.to_owned()
}

fn format_reset(resets_at: Option<&str>) -> String {
    match resets_at.filter(|s| !s.trim().is_empty()) {
        Some(ts) => format!("{} (UTC+8)", config::bjt(ts)),
        None => "未知".to_owned(),
    }
}

fn resets_advanced(prev: Option<&str>, current: Option<&str>) -> bool {
    let (Some(a), Some(b)) = (prev, current) else {
        return false;
    };
    let Ok(ta) = DateTime::parse_from_rfc3339(a) else {
        return false;
    };
    let Ok(tb) = DateTime::parse_from_rfc3339(b) else {
        return false;
    };
    tb > ta
}

fn monitored(cfg: &ServerConfig, provider: &str) -> bool {
    cfg.quota.providers.is_empty()
        || cfg
            .quota
            .providers
            .iter()
            .any(|p| p.trim().eq_ignore_ascii_case(provider))
}
fn label(name: &str, account: &str) -> String {
    if account == name {
        name.to_owned()
    } else {
        format!("{name} ({account})")
    }
}
pub fn evaluate_entries(
    db: &mut Connection,
    cfg: &ServerConfig,
    entries: &[ProviderQuota],
    now_ts: &str,
    now_epoch: i64,
) -> Result<usize> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut transitions = 0;
    let threshold = cfg.quota.threshold_percent;
    let recover = cfg.quota.recover_percent;
    tx.execute("DELETE FROM quota_current", [])?;
    let mut samples = std::collections::BTreeMap::new();
    for entry in entries {
        if entry.error.as_deref().is_some_and(|e| !e.trim().is_empty()) {
            continue;
        }
        let provider = entry.provider.trim();
        if provider.is_empty() {
            continue;
        }
        if !monitored(cfg, provider) {
            continue;
        }
        let provider_name = entry
            .name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(provider);
        let account = entry
            .user
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(entry.pin.as_deref().map(str::trim))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(provider_name);
        for win in &entry.windows {
            let Some(kind) = classify_window(&win.name) else {
                continue;
            };
            if !(0.0..=100.0).contains(&win.used) {
                continue;
            }
            let key = format!("{provider}::{account}::{}", kind.code());
            // 同一快照内同账号同类窗口只判定一次，以使用率最高者为准。
            let sample =
                samples
                    .entry(key)
                    .or_insert((provider, provider_name, account, kind, win));
            if win.used > sample.4.used {
                *sample = (provider, provider_name, account, kind, win);
            }
        }
    }
    for (key, (provider, provider_name, account, kind, win)) in samples {
        tx.execute("INSERT INTO quota_current(key) VALUES(?)", [&key])?;
        let channel_slug = resolve_channel(cfg, provider);
        let model_label = label(provider_name, account);
        let used = win.used;
        let remaining = win
            .remaining
            .filter(|v| v.is_finite())
            .unwrap_or(100.0 - used)
            .clamp(0.0, 100.0);
        let prev = tx.query_row(
            "SELECT alerted, alerted_resets_at, channel_slug, provider_name FROM quota_states WHERE key=?",
            [&key],
            |r| {
                Ok((
                    r.get::<_, bool>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            },
        ).optional()?;
        let rule = json!(kind.rule());
        let rule_str = rule.as_str().unwrap();

        let (was_alerted, prev_resets) = if let Some((active, reset, old_channel, old_name)) = prev
        {
            if active && (old_channel != channel_slug || old_name != provider_name) {
                tx.execute("UPDATE incidents SET channel_slug=?,model=? WHERE channel_slug=? AND model=? AND rule_id=? AND state='open'",params![channel_slug,model_label,old_channel,label(&old_name,account),rule_str])?;
            }
            (active, reset)
        } else {
            (false, None)
        };
        let over_limit = used >= threshold;
        let alerted = if was_alerted {
            let clean = !over_limit
                && (used <= recover
                    || resets_advanced(prev_resets.as_deref(), win.resets_at.as_deref()));
            !storage::recovery_ready(&tx, Some(&channel_slug), &model_label, rule_str, clean)?
        } else {
            over_limit
        };
        let alerted_resets = if over_limit {
            win.resets_at.as_ref()
        } else if alerted {
            prev_resets.as_ref().or(win.resets_at.as_ref())
        } else {
            None
        };
        let reset = format_reset(win.resets_at.as_deref());
        let msg = if alerted {
            format!(
                "{}配额已使用 {used:.1}%（剩余 {remaining:.1}%，告警阈值 {threshold}%），预计重置：{reset}",
                kind.label_zh()
            )
        } else if was_alerted {
            format!(
                "{}配额已恢复，当前已使用 {used:.1}%（剩余 {remaining:.1}%），下次重置：{reset}",
                kind.label_zh()
            )
        } else {
            String::new()
        };
        if alerted != was_alerted {
            transitions += 1;
            let (id, severity) = if alerted {
                tx.execute(
                    "INSERT INTO incidents(channel_slug,model,rule_id,state,severity,ts,updated_at,occurrences,message)
                     VALUES(?,?,?,'open','high',?,?,1,?)",
                    params![channel_slug,model_label,rule_str,now_ts,now_ts,msg],
                )?;
                (tx.last_insert_rowid(), Severity::High)
            } else {
                let id = tx.query_row(
                    "UPDATE incidents SET state='recovered',updated_at=?,message=?
                     WHERE channel_slug=? AND model=? AND rule_id=? AND state='open' RETURNING id",
                    params![now_ts, msg, channel_slug, model_label, rule_str],
                    |r| r.get(0),
                )?;
                (id, Severity::Recovery)
            };
            let payload = json!({
                "ts": now_ts,
                "type": rule_str,
                "severity": severity,
                "channelSlug": channel_slug,
                "model": model_label,
                "message": msg,
                "quota": {
                    "provider": provider,
                    "providerName": provider_name,
                    "account": account,
                    "window": kind.code(),
                    "usedPercent": used,
                    "remainingPercent": remaining,
                    "resetsAt": win.resets_at
                }
            })
            .to_string();
            tx.execute(
                    "INSERT INTO evidence(ts,source,channel_slug,model,rule_id,payload) VALUES(?,'quota',?,?,?,?)",
                    params![now_ts, channel_slug, model_label, rule_str, payload],
                )?;
            notify::enqueue(
                &tx,
                &cfg.notifications,
                Some(id),
                severity,
                &payload,
                now_epoch,
            )?;
        } else if alerted {
            tx.execute("UPDATE incidents SET updated_at=?,message=? WHERE channel_slug=? AND model=? AND rule_id=? AND state='open'",
                    params![now_ts,msg,channel_slug,model_label,rule_str])?;
        }

        tx.execute(
                "INSERT INTO quota_states(key,provider,provider_name,channel_slug,account,window_kind,window_name,alerted,used_pct,remaining_pct,resets_at,alerted_resets_at,updated_at)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)
                 ON CONFLICT(key) DO UPDATE SET
                   provider_name=excluded.provider_name,
                   channel_slug=excluded.channel_slug,
                   window_name=excluded.window_name,
                   alerted=excluded.alerted,
                   used_pct=excluded.used_pct,
                   remaining_pct=excluded.remaining_pct,
                   resets_at=excluded.resets_at,
                   alerted_resets_at=excluded.alerted_resets_at,
                   updated_at=excluded.updated_at",
                params![
                    key,
                    provider,
                    provider_name,
                    channel_slug,
                    account,
                    kind.code(),
                    win.name,
                    i64::from(alerted),
                    used,
                    remaining,
                    win.resets_at,
                    alerted_resets,
                    now_ts,
                ],
            )?;
    }

    tx.commit()?;
    Ok(transitions)
}

fn parse_entries(data: &[u8]) -> Result<Vec<ProviderQuota>> {
    let rows = match serde_json::from_slice(data).context("配额响应格式无效")? {
        QuotaResponse::Envelope(e) => {
            ensure!(e.error.is_none(), "配额来源返回错误");
            e.data
        }
        QuotaResponse::List(rows) => rows,
    };
    let count = rows.len();
    let entries: Vec<_> = rows
        .into_iter()
        .filter_map(|row| serde_json::from_value(row).ok())
        .collect();
    ensure!(count == 0 || !entries.is_empty(), "配额账号格式无效");
    Ok(entries)
}

fn http_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()?)
}

pub async fn poll_once(cfg: &ServerConfig, client: &reqwest::Client) -> Result<usize> {
    static POLL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _guard = POLL.lock().await;
    let mut resp = client
        .get(&cfg.quota.source_url)
        .send()
        .await
        .map_err(reqwest::Error::without_url)
        .context("获取配额失败")?;
    ensure!(
        resp.status().is_success(),
        "配额来源返回 HTTP {}",
        resp.status()
    );
    let mut data = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(reqwest::Error::without_url)? {
        ensure!(
            data.len() + chunk.len() <= 1024 * 1024,
            "配额响应超过 1 MiB"
        );
        data.extend_from_slice(&chunk);
    }
    let entries = parse_entries(&data)?;
    let mut db = storage::open()?;
    evaluate_entries(
        &mut db,
        cfg,
        &entries,
        &config::now(),
        Utc::now().timestamp(),
    )
}

pub async fn check_now(cfg: &ServerConfig) -> Result<Value> {
    if cfg.quota.enabled {
        let client = http_client()?;
        poll_once(cfg, &client).await?;
    }
    let db = storage::open()?;
    list(&db, cfg)
}

pub fn list(db: &Connection, cfg: &ServerConfig) -> Result<Value> {
    let source = reqwest::Url::parse(&cfg.quota.source_url)
        .ok()
        .map(|url| format!("{}{}", url.origin().ascii_serialization(), url.path()));
    let mut items = storage::values(
        db,
        "SELECT json_object(
            'key', key,
            'provider', provider,
            'providerName', provider_name,
            'channelSlug', channel_slug,
            'account', account,
            'windowKind', window_kind,
            'windowName', window_name,
            'alerted', CASE WHEN alerted != 0 THEN json('true') ELSE json('false') END,
            'usedPercent', used_pct,
            'remainingPercent', remaining_pct,
            'resetsAt', resets_at,
            'stale', CASE WHEN key NOT IN (SELECT key FROM quota_current) OR unixepoch()-unixepoch(updated_at)>? THEN json('true') ELSE json('false') END,
            'updatedAt', updated_at
        ) FROM quota_states ORDER BY provider, account, window_kind",
        [cfg.quota.poll_seconds*2+15],
    )?;
    items.retain(|item| cfg.quota.enabled && monitored(cfg, item["provider"].as_str().unwrap()));
    Ok(json!({
        "enabled": cfg.quota.enabled,
        "sourceUrl":source,
        "pollSeconds": cfg.quota.poll_seconds,
        "thresholdPercent": cfg.quota.threshold_percent,
        "recoverPercent": cfg.quota.recover_percent,
        "items": items
    }))
}

pub fn start(cfg: Arc<ServerConfig>) -> Result<()> {
    if !cfg.quota.enabled {
        return Ok(());
    }
    let client = http_client()?;
    let interval = Duration::from_secs(cfg.quota.poll_seconds.max(5));
    tokio::spawn(async move {
        let mut failures = 0u64;
        loop {
            match poll_once(&cfg, &client).await {
                Err(e) => {
                    failures += 1;
                    if failures.is_power_of_two() {
                        eprintln!("配额监控连续失败 {failures} 次：{e:#}");
                    }
                }
                Ok(_) => {
                    if failures != 0 {
                        eprintln!("配额监控已恢复");
                        failures = 0;
                    }
                }
            }
            tokio::time::sleep(interval).await;
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entry(used_5h: f64, reset_5h: &str, used_7d: f64, reset_7d: &str) -> ProviderQuota {
        ProviderQuota {
            provider: "codex".into(),
            name: Some("ChatGPT".into()),
            user: Some("alice@example.com".into()),
            pin: None,
            error: None,
            windows: vec![
                WindowQuota {
                    name: "5 hours".into(),
                    used: used_5h,
                    remaining: Some(100.0 - used_5h),
                    resets_at: Some(reset_5h.into()),
                },
                WindowQuota {
                    name: "7 days".into(),
                    used: used_7d,
                    remaining: Some(100.0 - used_7d),
                    resets_at: Some(reset_7d.into()),
                },
                WindowQuota {
                    name: "Agent hours".into(),
                    used: 99.0,
                    remaining: Some(1.0),
                    resets_at: None,
                },
            ],
        }
    }

    #[test]
    fn classify_window_matches_5h_and_7d_only() {
        assert_eq!(classify_window("5 hours"), Some(WindowKind::FiveHour));
        assert_eq!(
            classify_window("Session (5h window)"),
            Some(WindowKind::FiveHour)
        );
        assert_eq!(classify_window("5h"), Some(WindowKind::FiveHour));
        assert_eq!(classify_window("7 days"), Some(WindowKind::SevenDay));
        assert_eq!(classify_window("7d"), Some(WindowKind::SevenDay));
        assert_eq!(classify_window("Weekly"), Some(WindowKind::SevenDay));
        assert_eq!(classify_window("15 hours"), None);
        assert_eq!(classify_window("27 days"), None);
        assert_eq!(classify_window("Agent hours"), None);
    }

    #[test]
    fn alert_once_at_90_and_report_once_on_recovery() -> Result<()> {
        let mut cfg = config::parse_config(
            r#"{
                "quota":{"enabled":true,"thresholdPercent":90,"recoverPercent":85},
                "channels":[{"slug":"magpie-codex","upstream":"http://127.0.0.1:3425","model":"codex/gpt-6.3-astra"}],
                "notify":{"telegram":{"enabled":true,"chatId":"1"}}
            }"#,
        )?;
        cfg.notifications.telegram.enabled = true;
        let mut db = Connection::open_in_memory()?;
        storage::init(&mut db, &cfg)?;

        let outbox = |db: &Connection| -> Vec<(String, String)> {
            let mut stmt = db
                .prepare("SELECT json_extract(payload,'$.type'), json_extract(payload,'$.severity') FROM notification_outbox ORDER BY id")
                .unwrap();
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };

        // Below 90%: no alerts
        let t = evaluate_entries(
            &mut db,
            &cfg,
            &[sample_entry(
                45.0,
                "2026-12-22T12:00:00Z",
                50.0,
                "2026-12-28T00:00:00Z",
            )],
            "2026-12-22T09:00:00Z",
            1000,
        )?;
        assert_eq!(t, 0);
        assert!(outbox(&db).is_empty());

        // 5h hits 90%: alerts once
        let t = evaluate_entries(
            &mut db,
            &cfg,
            &[sample_entry(
                90.0,
                "2026-12-22T12:00:00Z",
                89.0,
                "2026-12-28T00:00:00Z",
            )],
            "2026-12-22T09:05:00Z",
            1300,
        )?;
        assert_eq!(t, 1);
        assert_eq!(outbox(&db), vec![("QUOTA_5H_HIGH".into(), "high".into())]);

        // 5h stays >= 90% (95%, 100%) and 7d hits 92%: only 7d alerts once, 5h does NOT repeat
        let t = evaluate_entries(
            &mut db,
            &cfg,
            &[sample_entry(
                95.0,
                "2026-12-22T12:00:00Z",
                92.0,
                "2026-12-28T00:00:00Z",
            )],
            "2026-12-22T09:10:00Z",
            1600,
        )?;
        assert_eq!(t, 1);
        assert_eq!(
            outbox(&db),
            vec![
                ("QUOTA_5H_HIGH".into(), "high".into()),
                ("QUOTA_7D_HIGH".into(), "high".into()),
            ]
        );

        // Small dip 95 -> 89 with same resetsAt does not falsely recover
        let t = evaluate_entries(
            &mut db,
            &cfg,
            &[sample_entry(
                89.0,
                "2026-12-22T12:00:00Z",
                93.0,
                "2026-12-28T00:00:00Z",
            )],
            "2026-12-22T09:15:00Z",
            1900,
        )?;
        assert_eq!(t, 0);
        assert_eq!(outbox(&db).len(), 2);

        // 5h recovers to 0% (7d still at 93%): 5h sends recovery once
        assert_eq!(notify::accept_pending(&db, 1900)?, 2);
        for expected in [0, 0, 1] {
            let t = evaluate_entries(
                &mut db,
                &cfg,
                &[sample_entry(
                    0.0,
                    "2026-12-22T17:00:00Z",
                    93.0,
                    "2026-12-28T00:00:00Z",
                )],
                "2026-12-22T12:05:00Z",
                12000,
            )?;
            assert_eq!(t, expected);
        }
        assert_eq!(
            outbox(&db),
            vec![
                ("QUOTA_5H_HIGH".into(), "high".into()),
                ("QUOTA_7D_HIGH".into(), "high".into()),
                ("QUOTA_5H_HIGH".into(), "recovery".into()),
            ]
        );

        // Stays recovered: no duplicate recovery
        for expected in [0, 0, 1] {
            let t = evaluate_entries(
                &mut db,
                &cfg,
                &[sample_entry(
                    10.0,
                    "2026-12-22T17:00:00Z",
                    0.0,
                    "2027-01-04T00:00:00Z",
                )],
                "2026-12-28T00:05:00Z",
                20000,
            )?;
            assert_eq!(t, expected);
        }
        assert_eq!(
            outbox(&db),
            vec![
                ("QUOTA_5H_HIGH".into(), "high".into()),
                ("QUOTA_7D_HIGH".into(), "high".into()),
                ("QUOTA_5H_HIGH".into(), "recovery".into()),
                ("QUOTA_7D_HIGH".into(), "recovery".into()),
            ]
        );

        // New 5h cycle reaches 91% even shortly after recovery: alerts once again
        let t = evaluate_entries(
            &mut db,
            &cfg,
            &[sample_entry(
                91.0,
                "2026-12-28T05:00:00Z",
                12.0,
                "2027-01-04T00:00:00Z",
            )],
            "2026-12-28T00:10:00Z",
            20300,
        )?;
        assert_eq!(t, 1);
        assert_eq!(outbox(&db).len(), 5);
        assert_eq!(outbox(&db)[4], ("QUOTA_5H_HIGH".into(), "high".into()));

        Ok(())
    }

    #[test]
    fn invalid_settings() -> Result<()> {
        let mut cfg = config::parse_config(r#"{"quota":{"enabled":true}}"#)?;
        for (threshold, recover) in [(90., 90.), (101., 85.), (90., -1.), (80., 85.)] {
            cfg.quota.threshold_percent = threshold;
            cfg.quota.recover_percent = recover;
            assert!(validate(&cfg).is_err());
        }
        cfg.quota.threshold_percent = 90.;
        for n in [4, 3601] {
            cfg.quota.poll_seconds = n;
            assert!(validate(&cfg).is_err());
        }
        cfg.quota.poll_seconds = 5;
        validate(&cfg)?;
        for url in ["file:///tmp/data", "http://user:pass@localhost"] {
            cfg.quota.source_url = url.into();
            assert!(validate(&cfg).is_err());
        }
        Ok(())
    }
    #[test]
    fn duplicate_windows_staleness_restart_and_reset() -> Result<()> {
        let mut cfg = config::parse_config(r#"{"quota":{"enabled":true}}"#)?;
        cfg.notifications.telegram.enabled = true;
        let mut db = Connection::open_in_memory()?;
        storage::init(&mut db, &cfg)?;
        let poll = |db: &mut Connection, cfg: &ServerConfig, rows: &[ProviderQuota]| {
            evaluate_entries(db, cfg, rows, &config::now(), 1000)
        };
        let mut row = sample_entry(90., "2026-12-22T10:00:00Z", 90., "2026-12-28T00:00:00Z");
        row.windows.push(WindowQuota {
            used: 0.,
            ..row.windows[0].clone()
        });
        assert_eq!(poll(&mut db, &cfg, &[row.clone()])?, 2);
        assert_eq!(notify::accept_pending(&db, 1000)?, 2);
        storage::prune(&mut db, 7, u64::MAX)?;
        assert_eq!(
            db.query_row("SELECT count(*) FROM notification_outbox", [], |r| r
                .get::<_, usize>(0))?,
            0
        );
        storage::init(&mut db, &cfg)?;
        assert_eq!(poll(&mut db, &cfg, &[row.clone()])?, 0);
        assert_eq!(poll(&mut db, &cfg, &[])?, 0);
        assert_eq!(list(&db, &cfg)?["items"][0]["stale"], true);
        cfg.quota.providers = vec!["other".into()];
        assert_eq!(list(&db, &cfg)?["items"], json!([]));
        cfg.quota.providers = vec!["CODEX".into()];
        row.error = Some("offline".into());
        row.windows[0].used = 85.;
        assert_eq!(poll(&mut db, &cfg, &[row.clone()])?, 0);
        row.error = None;
        row.name = Some("renamed".into());
        cfg.channels = config::parse_config(r#"{"channels":[{"slug":"moved","upstream":"http://127.0.0.1:3425","model":"codex/gpt-6"}]}"#)?.channels;
        row.windows[1].used = 89.;
        row.windows[1].resets_at = Some("2026-12-28T00:01:00Z".into());
        for _ in 0..2 {
            assert_eq!(poll(&mut db, &cfg, &[row.clone()])?, 0);
        }
        assert_eq!(poll(&mut db, &cfg, &[row.clone()])?, 2);
        assert_eq!(list(&db, &cfg)?["items"][0]["stale"], false);
        let recoveries = storage::values(
            &db,
            "SELECT payload FROM notification_outbox ORDER BY id",
            [],
        )?;
        assert_eq!(recoveries.len(), 2);
        for item in recoveries {
            assert_eq!(item["severity"], "recovery");
            assert!(item["model"].as_str().unwrap().contains("renamed"));
            assert_eq!(item["channelSlug"], "moved");
        }
        row.windows[0].used = 90.;
        assert_eq!(poll(&mut db, &cfg, &[row])?, 1);
        for (table, n) in [
            ("incidents", 3),
            ("incidents WHERE state='open'", 1),
            ("evidence", 5),
            ("notification_outbox", 3),
        ] {
            assert_eq!(
                db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r
                    .get::<_, i64>(0))?,
                n
            );
        }
        Ok(())
    }

    #[test]
    fn response_errors_and_partial_accounts() -> Result<()> {
        assert!(parse_entries(br#"{"error":"offline","data":[]}"#).is_err());
        assert!(parse_entries(br#"[{"bad":true}]"#).is_err());
        assert_eq!(
            parse_entries(
                br#"[{"provider":"broken","windows":null},{"provider":"ok","windows":[]}]"#
            )?
            .len(),
            1
        );
        Ok(())
    }

    #[test]
    fn renewed_breach_uses_the_new_reset_for_recovery() -> Result<()> {
        let cfg = config::parse_config(r#"{"quota":{"enabled":true}}"#)?;
        let mut db = Connection::open_in_memory()?;
        storage::init(&mut db, &cfg)?;
        let first = "2026-12-22T12:00:00Z";
        let next = "2026-12-22T17:00:00Z";
        let poll = |db: &mut Connection, used, reset: &str| {
            evaluate_entries(
                db,
                &cfg,
                &[sample_entry(used, reset, 0., "2026-12-28T00:00:00Z")],
                &config::now(),
                100,
            )
        };
        assert_eq!(poll(&mut db, 91., first)?, 1);
        for _ in 0..2 {
            assert_eq!(poll(&mut db, 87., next)?, 0);
        }
        assert_eq!(poll(&mut db, 90., next)?, 0);
        assert_eq!(
            db.query_row(
                "SELECT alerted_resets_at FROM quota_states WHERE alerted=1",
                [],
                |r| r.get::<_, String>(0)
            )?,
            next
        );
        for _ in 0..3 {
            assert_eq!(poll(&mut db, 87., next)?, 0);
        }
        assert_eq!(
            db.query_row(
                "SELECT clean_streak FROM incidents WHERE state='open'",
                [],
                |r| r.get::<_, i64>(0)
            )?,
            0
        );
        for expected in [0, 0, 1] {
            assert_eq!(poll(&mut db, 85., next)?, expected);
        }
        Ok(())
    }
}
