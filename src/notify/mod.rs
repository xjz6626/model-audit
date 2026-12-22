use crate::{
    storage,
    types::{Notifications, Severity, Telegram, Webhook},
};
use anyhow::{Context, Result, ensure};
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::time::Duration;

trait Notifier {
    async fn send(&self, body: &Value) -> Result<()>;
}
fn client(proxy: Option<&str>) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy();
    if let Some(url) = proxy {
        builder = builder.proxy(reqwest::Proxy::all(url)?);
    }
    Ok(builder.build()?)
}
pub fn severity_label(s: &str) -> &'static str {
    match s {
        "low" => "低危",
        "medium" => "中危",
        "high" => "高危",
        "critical" => "严重",
        "recovery" => "已恢复",
        "test" => "测试",
        _ => "通知",
    }
}

pub fn rule_label(rule: &str) -> &'static str {
    match rule {
        "MODEL_MISMATCH" => "模型不匹配",
        "REASONING_DROPPED" => "推理内容缺失",
        "TPS_ANOMALY_FAST" => "生成速度异常偏快",
        "TPS_ANOMALY_SLOW" => "生成速度异常偏慢",
        "HEADER_SHIFT" => "响应头指纹变化",
        "ID_PREFIX_SHIFT" => "响应 ID 前缀变化",
        "FPD_DEGRADATION" => "行为指纹疑似换模",
        "REASONING_SHRINKING" => "推理占比大幅下降",
        "THINKING_SHRINKING" => "思考长度大幅下降",
        "SIGNATURE_MISSING" => "思考签名缺失",
        "SIGNATURE_FORMAT" => "思考签名格式异常",
        "BILLING_DROP" => "可见字节计费比下降",
        "CACHE_COLLAPSE" => "缓存命中率骤降",
        "TTFT_DRIFT" => "首字延迟漂移",
        "SSE_CADENCE_SHIFT" => "流式输出节奏变化",
        "ERROR_SCHEMA_SHIFT" => "上游错误结构变化",
        "AVAILABILITY" => "上游可用性异常",
        "PROBE_AVAILABILITY" => "主动探针可用性异常",
        "PROBE_FPD" => "主动探针：指纹核验异常",
        "PROBE_LADDER" => "主动探针：推理阶梯异常",
        "PROBE_PELICAN" => "主动探针：鹈鹕绘图异常",
        "PROBE_NIAH" => "主动探针：长上下文召回异常",
        "PROBE_CACHE" => "主动探针：缓存命中异常",
        "PROBE_FIDELITY" => "主动探针：工具保真度异常",
        "PROBE_BILLING" => "主动探针：计费用量异常",
        "QUOTA_5H_HIGH" => "5小时配额告警",
        "QUOTA_7D_HIGH" => "7天配额告警",
        "OPEN" => "熔断器开启",
        "REOPEN" => "熔断器重新开启",
        "HALF_OPEN" => "熔断器半开探测",
        "CLOSED" => "熔断器恢复关闭",
        "DRY_RUN" => "熔断演练记录",
        "BLOCKED_LAST_CHANNEL" => "保护拦截：最后可用渠道",
        "MANUAL_OVERRIDE" => "人工修改，已暂停自动熔断",
        "MANUAL_RESTORE" => "已手动恢复渠道",
        "WRITE_FAILED" => "New API 写入校验失败",
        "PROBE_BLOCKED" => "自动恢复探针受策略限制",
        "ALREADY_DISABLED" => "渠道已处于禁用状态",
        "MODEL_AUDIT" => "模型审计系统",
        _ => "告警事件",
    }
}

fn localize_message(msg: &str) -> String {
    match msg {
        "Recovered" => "异常已恢复".to_owned(),
        "Cooldown elapsed" => "冷却时间结束，开始半开探测".to_owned(),
        "Manual simulation" => "手动触发熔断演练".to_owned(),
        "Restore preview" => "渠道恢复预览".to_owned(),
        "New API write or verification failed" => "New API 写入或回读校验失败".to_owned(),
        "Remote priority or status changed. Automatic control paused." => {
            "检测到远端优先级或状态被人工修改，自动控制已暂停".to_owned()
        }
        "Automatic probe blocked by autoPaid or autoDeep" => {
            "自动恢复探针受 autoPaid 或 autoDeep 策略限制".to_owned()
        }
        "MANUAL_RESTORE" => "已手动恢复渠道原始配置".to_owned(),
        "CLOSED" => "恢复探测连续通过，已自动恢复渠道".to_owned(),
        _ if msg.starts_with("FamilyMismatch ") => {
            msg.replacen("FamilyMismatch ", "模型系列不匹配 ", 1)
        }
        _ if msg.starts_with("TierMismatch ") => {
            msg.replacen("TierMismatch ", "模型档位不匹配 ", 1)
        }
        "Recovery probe PASS" => "恢复探测通过".into(),
        "Recovery probe FAIL" => "恢复探测失败".into(),
        "Recovery probe DEGRADED" => "恢复探测降级".into(),
        _ if msg.starts_with("Probe FAIL ") => msg.replacen("Probe FAIL ", "主动探针失败 ", 1),
        _ if msg.starts_with("Sustained low health ") => {
            msg.replacen("Sustained low health ", "健康分持续偏低 ", 1)
        }
        _ if msg.starts_with("Recovery probe ") => {
            msg.replacen("Recovery probe ", "恢复探测结果：", 1)
        }
        _ => msg.to_owned(),
    }
}

impl Telegram {
    fn payload(&self, body: &Value) -> Value {
        let severity = body["severity"].as_str().unwrap_or("info");
        let channel = body["channelSlug"].as_str().unwrap_or("front");
        let channel_display = if channel == "front" {
            "主入口 (front)"
        } else {
            channel
        };
        let model = body["model"].as_str().unwrap_or("-");
        let model_display = if model == "breaker" {
            "熔断器 (breaker)"
        } else {
            model
        };
        let rule = body["type"].as_str().unwrap_or("EVENT");
        let msg = localize_message(body["message"].as_str().unwrap_or("-"));
        let mut text = format!(
            "【{}】{} / {}\n规则：{} ({})\n详情：{}",
            severity_label(severity),
            channel_display,
            model_display,
            rule_label(rule),
            rule,
            msg
        );
        if let Some(n) = body["occurrences"].as_u64().filter(|n| *n > 1) {
            text.push_str(&format!("（累计 {n} 次）"));
        }
        if let Some(ts) = body["ts"].as_str().filter(|s| !s.is_empty()) {
            text.push_str(&format!("\n时间：{} (UTC+8)", crate::config::bjt(ts)));
        }
        let mut payload = json!({"chat_id":self.chat_id});
        if let Some(mode) = &self.parse_mode {
            payload["parse_mode"] = json!(mode);
            if mode.eq_ignore_ascii_case("html") {
                text = text
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;");
            } else {
                let mut escaped = String::new();
                for c in text.chars() {
                    if "_*[]()~`>#+-=|{}.!\\".contains(c) {
                        escaped.push('\\');
                    }
                    escaped.push(c);
                }
                text = escaped;
            }
        }
        payload["text"] = json!(text);
        payload
    }
}

impl Notifier for Telegram {
    async fn send(&self, body: &Value) -> Result<()> {
        let token = std::env::var(&self.bot_token_env)
            .with_context(|| format!("missing {}", self.bot_token_env))?;
        ensure!(
            !token.is_empty()
                && (self.chat_id.is_i64() || self.chat_id.as_str().is_some_and(|s| !s.is_empty())),
            "Telegram 需要机器人令牌和 chatId"
        );
        let payload = self.payload(body);
        let url = format!(
            "{}/bot{token}/sendMessage",
            self.api_base.trim_end_matches('/')
        );
        let response = client(self.proxy.as_deref())?
            .post(url)
            .json(&payload)
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        ensure!(
            response.status().is_success(),
            "Telegram HTTP {}",
            response.status()
        );
        ensure!(
            response
                .json::<Value>()
                .await
                .map_err(reqwest::Error::without_url)?["ok"]
                == true,
            "Telegram 拒绝投递"
        );
        Ok(())
    }
}
impl Notifier for Webhook {
    async fn send(&self, body: &Value) -> Result<()> {
        let res = client(None)?
            .post(&self.url)
            .json(body)
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        ensure!(res.status().is_success(), "webhook HTTP {}", res.status());
        Ok(())
    }
}
pub async fn test(cfg: &Notifications) -> Result<()> {
    cfg.telegram.send(&json!({"severity":"test","type":"MODEL_AUDIT","model":"v3","ts":crate::config::now(),"message":"Telegram 中文告警通道测试成功 (delivery test)"})).await
}

pub fn enqueue(
    db: &Connection,
    cfg: &Notifications,
    id: i64,
    severity: Severity,
    payload: &str,
    now: i64,
) -> Result<()> {
    let (delay, window) = match severity {
        Severity::Low => return Ok(()),
        Severity::Medium => (900, 900),
        Severity::High | Severity::Critical => (0, 1800),
        Severity::Recovery => (0, i64::MAX),
    };
    let event: Value = serde_json::from_str(payload)?;
    let event_type = event["type"].as_str().unwrap_or_default();
    let identity = if event_type.starts_with("QUOTA_") {
        // SQLite 可在已恢复事件清理后复用行号，旧通知可能仍在重试。
        format!("quota:{id}:{}:{}", event["severity"], event["ts"])
    } else if severity == Severity::Recovery {
        format!("recovered:{id}")
    } else {
        json!([event["channelSlug"], event["model"], event["type"]]).to_string()
    };
    for (dest, enabled) in [
        ("telegram", cfg.telegram.enabled),
        ("webhook", cfg.webhook.enabled),
    ] {
        if !enabled {
            continue;
        }
        let key = format!("{dest}:{identity}:{window}");
        let since = now.saturating_sub(window);
        if severity == Severity::Medium {
            let merged = db.execute(
                "UPDATE notification_outbox SET payload=json_set(?1,'$.occurrences',
                   coalesce(json_extract(payload,'$.occurrences'),1)+1)
                 WHERE dedup_key=?2 AND sent_at IS NULL AND created_at>?3",
                params![payload, key, since],
            )?;
            if merged > 0 {
                continue;
            }
        }
        db.execute(
            "INSERT INTO notification_outbox(destination,dedup_key,created_at,next_attempt,payload)
             SELECT ?1,?2,?3,?4,?5 WHERE NOT EXISTS
               (SELECT 1 FROM notification_outbox WHERE dedup_key=?2 AND created_at>?6)",
            params![dest, key, now, now + delay, payload, since],
        )?;
    }
    Ok(())
}

pub fn cancel_pending(
    db: &Connection,
    channel_slug: Option<&str>,
    model: &str,
    rule: &str,
    now: i64,
) -> Result<bool> {
    let identity = json!([channel_slug, model, rule]).to_string();
    let mut cancelled = 0;
    for dest in ["telegram", "webhook"] {
        let key = format!("{dest}:{identity}:900");
        cancelled += db.execute(
            "DELETE FROM notification_outbox WHERE dedup_key=?1 AND sent_at IS NULL AND next_attempt>?2",
            params![key, now],
        )?;
    }
    Ok(cancelled > 0)
}

struct Delivery {
    id: i64,
    dest: String,
    payload: String,
    attempts: usize,
}
fn claim(db: &Connection, now: i64) -> Result<Option<Delivery>> {
    let sql = "UPDATE notification_outbox SET next_attempt=?1+60 WHERE id=(
        SELECT id FROM notification_outbox WHERE sent_at IS NULL AND next_attempt<=?1
        ORDER BY next_attempt,id LIMIT 1) RETURNING id,destination,payload,attempts";
    Ok(db
        .query_row(sql, [now], |row| {
            Ok(Delivery {
                id: row.get(0)?,
                dest: row.get(1)?,
                payload: row.get(2)?,
                attempts: row.get(3)?,
            })
        })
        .optional()?)
}
async fn deliver(db: &Connection, cfg: &Notifications, now: i64) -> Result<bool> {
    let Some(d) = claim(db, now)? else {
        return Ok(false);
    };
    let body = serde_json::from_str(&d.payload)?;
    let result = match d.dest.as_str() {
        "telegram" if cfg.telegram.enabled => cfg.telegram.send(&body).await,
        "webhook" if cfg.webhook.enabled => cfg.webhook.send(&body).await,
        _ => Err(anyhow::anyhow!("destination disabled")),
    };
    if let Err(e) = result {
        eprintln!("{} delivery: {e}", d.dest);
        let delay = [30, 120, 600, 3600][d.attempts.min(3)];
        db.execute(
            "UPDATE notification_outbox SET attempts=attempts+1,next_attempt=? WHERE id=?",
            params![now + delay, d.id],
        )?;
    } else {
        db.execute(
            "UPDATE notification_outbox SET attempts=attempts+1,sent_at=? WHERE id=?",
            params![now, d.id],
        )?;
    }
    Ok(true)
}

pub fn start(cfg: Notifications) {
    if !cfg.telegram.enabled && !cfg.webhook.enabled {
        return;
    }
    let handle = tokio::runtime::Handle::current();
    std::thread::spawn(move || {
        let db = match storage::open() {
            Ok(db) => db,
            Err(e) => {
                eprintln!("outbox: {e}");
                return;
            }
        };
        loop {
            match handle.block_on(deliver(&db, &cfg, Utc::now().timestamp())) {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => eprintln!("outbox: {e:#}"),
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    });
}

#[tokio::test]
async fn severity_windows_and_backoff() {
    use Severity::*;
    let mut db = Connection::open_in_memory().unwrap();
    let mut cfg = crate::config::parse_config("{}").unwrap();
    storage::init(&mut db, &cfg).unwrap();
    cfg.notifications.webhook.enabled = true;
    let send = |id, level, now| {
        enqueue(
            &db,
            &cfg.notifications,
            id,
            level,
            r#"{"model":"x","type":"test"}"#,
            now,
        )
        .unwrap()
    };
    let count = || {
        db.query_row("SELECT count(*) FROM notification_outbox", [], |r| {
            r.get::<_, i32>(0)
        })
        .unwrap()
    };
    send(1, Low, 0);
    assert_eq!(count(), 0);
    send(2, Medium, 1);
    send(2, Medium, 400);
    assert_eq!(count(), 1);
    assert!(claim(&db, 900).unwrap().is_none());
    let item = claim(&db, 901).unwrap().unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&item.payload).unwrap()["occurrences"],
        2
    );
    db.execute("UPDATE notification_outbox SET sent_at=901", [])
        .unwrap();
    send(3, High, 1000);
    send(3, Critical, 2700);
    assert_eq!(count(), 2);
    let mut now = 1000;
    for delay in [30, 120, 600, 3600, 3600] {
        assert!(deliver(&db, &cfg.notifications, now).await.unwrap());
        now += delay;
        assert!(claim(&db, now - 1).unwrap().is_none());
    }
    send(3, High, now);
    send(3, Recovery, now);
    send(3, Recovery, now + 1);
    assert_eq!(count(), 4);
    // Transient Medium alert recovered before its 15m merge delay is cancelled cleanly.
    enqueue(
        &db,
        &cfg.notifications,
        9,
        Medium,
        r#"{"channelSlug":"magpie-codex","model":"gpt-6.3-astra","type":"REASONING_DROPPED"}"#,
        now,
    )
    .unwrap();
    assert_eq!(count(), 5);
    assert!(cancel_pending(&db, Some("magpie-codex"), "gpt-6.3-astra", "REASONING_DROPPED", now + 60).unwrap());
    assert_eq!(count(), 4);
}

#[test]
fn telegram_modes_preserve_chinese_and_escape_dynamic_fields() -> Result<()> {
    let mut tg = crate::config::parse_config("{}")?.notifications.telegram;
    let body = json!({"type":"QUOTA_5H_HIGH","severity":"high","channelSlug":"a_b","message":"恢复 <&> [x]!\\."});
    let plain = tg.payload(&body);
    assert!(plain.get("parse_mode").is_none());
    assert!(plain["text"].as_str().unwrap().contains("恢复 <&> [x]!\\."));
    tg.parse_mode = Some("HTML".into());
    assert!(
        tg.payload(&body)["text"]
            .as_str()
            .unwrap()
            .contains("恢复 &lt;&amp;&gt; [x]!\\.")
    );
    tg.parse_mode = Some("MarkdownV2".into());
    let md = tg.payload(&body);
    let text = md["text"].as_str().unwrap();
    assert!(text.contains(r"恢复 <&\> \[x\]\!\\\."));
    assert!(text.contains(r"a\_b") && text.contains(r"QUOTA\_5H\_HIGH"));
    Ok(())
}
