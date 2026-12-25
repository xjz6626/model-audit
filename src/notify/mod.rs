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

// Keep endpoint credentials out of SQLite. Numeric chat IDs also arrive as strings.
pub(crate) fn recipient(cfg: &Notifications, dest: &str) -> Result<String> {
    let address = match dest {
        "telegram" => match &cfg.telegram.chat_id {
            Value::String(id) => id.trim().to_ascii_lowercase(),
            id => id.to_string(),
        },
        "webhook" => cfg.webhook.url.trim().to_owned(),
        _ => anyhow::bail!("unknown notification transport"),
    };
    Ok(blake3::hash(address.as_bytes()).to_hex().to_string())
}

pub fn enqueue(
    db: &Connection,
    cfg: &Notifications,
    incident_id: Option<i64>,
    severity: Severity,
    payload: &str,
    now: i64,
) -> Result<()> {
    if severity == Severity::Low {
        return Ok(());
    }
    let mut event: Value = serde_json::from_str(payload)?;
    if let Some(id) = incident_id {
        event["incidentId"] = json!(id);
    }
    event["severity"] = json!(severity);
    if severity == Severity::Recovery {
        // The transition and cancellation run in the same writer transaction.
        db.execute(
            "DELETE FROM notification_outbox WHERE sent_at IS NULL
             AND json_extract(payload,'$.incidentId')=? AND json_extract(payload,'$.severity')!='recovery'",
            [incident_id],
        )?;
    }
    for (dest, enabled) in [
        ("telegram", cfg.telegram.enabled),
        ("webhook", cfg.webhook.enabled),
    ] {
        if !enabled {
            continue;
        }
        let recipient = recipient(cfg, dest)?;
        if severity == Severity::Recovery && !db.query_row(
            "SELECT EXISTS(SELECT 1 FROM incident_deliveries WHERE incident_id=? AND destination=? AND recipient=?)",
            params![incident_id, dest, recipient], |row| row.get::<_, bool>(0),
        )? {
            continue;
        }
        enqueue_destination(db, dest, &recipient, severity, &event, now)?;
    }
    Ok(())
}

fn enqueue_destination(
    db: &Connection,
    dest: &str,
    recipient: &str,
    severity: Severity,
    event: &Value,
    now: i64,
) -> Result<()> {
    let (delay, window) = if severity == Severity::Medium {
        (900, 900)
    } else {
        (0, 1800)
    };
    let identity = if severity == Severity::Recovery {
        json!([
            event["channelSlug"],
            event["model"],
            event["type"],
            "recovered"
        ])
        .to_string()
    } else if event["type"]
        .as_str()
        .unwrap_or_default()
        .starts_with("QUOTA_")
    {
        format!(
            "quota:{}:{}:{}",
            event["incidentId"], event["severity"], event["ts"]
        )
    } else {
        json!([event["channelSlug"], event["model"], event["type"]]).to_string()
    };
    let key = format!("{dest}:{identity}:{window}");
    let since = now.saturating_sub(window);
    let payload = event.to_string();
    if severity == Severity::Medium {
        let merged = db.execute(
            "UPDATE notification_outbox SET payload=json_set(?1,'$.occurrences',
               coalesce(json_extract(payload,'$.occurrences'),1)+1)
             WHERE dedup_key=?2 AND sent_at IS NULL AND created_at>?3 AND recipient=?4",
            params![payload, key, since, recipient],
        )?;
        if merged > 0 {
            return Ok(());
        }
    }
    db.execute(
        "INSERT INTO notification_outbox(destination,dedup_key,created_at,next_attempt,payload,recipient)
         SELECT ?1,?2,?3,?4,?5,?6 WHERE NOT EXISTS
           (SELECT 1 FROM notification_outbox WHERE dedup_key=?2 AND recipient=?6 AND created_at>?7)",
        params![dest, key, now, now + delay, payload, recipient, since],
    )?;
    Ok(())
}

struct Delivery {
    id: i64,
    dest: String,
    recipient: String,
    dedup_key: String,
    created_at: i64,
    payload: String,
    attempts: usize,
}
fn claim(db: &Connection, now: i64) -> Result<Option<Delivery>> {
    let sql = "UPDATE notification_outbox SET next_attempt=?1+60 WHERE id=(
        SELECT id FROM notification_outbox WHERE sent_at IS NULL AND next_attempt<=?1
        ORDER BY next_attempt,id LIMIT 1) RETURNING id,destination,payload,attempts,recipient,dedup_key,created_at";
    Ok(db
        .query_row(sql, [now], |row| {
            Ok(Delivery {
                id: row.get(0)?,
                dest: row.get(1)?,
                payload: row.get(2)?,
                attempts: row.get(3)?,
                recipient: row.get(4)?,
                dedup_key: row.get(5)?,
                created_at: row.get(6)?,
            })
        })
        .optional()?)
}
// Capture the immutable opening time before I/O. Quota display names and
// channel slugs can change while the notification is in flight.
struct Incident {
    id: i64,
    opened: String,
}

fn delivered(db: &Connection, d: &Delivery, incident: Option<&Incident>, now: i64) -> Result<()> {
    let tx = db.unchecked_transaction()?;
    // Recovery can delete the claimed row and SQLite can reuse its rowid.
    let updated = tx.execute(
        "UPDATE notification_outbox SET attempts=attempts+1,sent_at=? WHERE id=? AND destination=? AND recipient=? AND payload=?",
        params![now,d.id,d.dest,d.recipient,d.payload],
    )?;
    if let Some(incident) = incident {
        if updated == 0 {
            // Recovery removed a claimed alert. Restore the original cooldown
            // without overwriting a notification that reused its rowid.
            tx.execute(
                "INSERT INTO notification_outbox(destination,recipient,dedup_key,created_at,next_attempt,attempts,sent_at,payload)
                 VALUES(?1,?2,?3,?4,?5,?6,?5,?7)",
                params![d.dest,d.recipient,d.dedup_key,d.created_at,now,d.attempts+1,d.payload],
            )?;
        }
        tx.execute(
            "INSERT INTO incident_deliveries(incident_id,destination,recipient,delivered_at)
             SELECT id,?1,?2,?3 FROM incidents WHERE id=?4 AND ts=?5
             ON CONFLICT(incident_id,destination,recipient) DO UPDATE SET delivered_at=excluded.delivered_at",
            params![d.dest,d.recipient,now,incident.id,incident.opened],
        )?;
        // If recovery won the race, this destination missed the normal enqueue.
        if let Some(event) = recovered_event(&tx, incident, &d.payload)? {
            enqueue_destination(&tx, &d.dest, &d.recipient, Severity::Recovery, &event, now)?;
        }
    }
    tx.commit()?;
    Ok(())
}

fn recovered_event(db: &Connection, incident: &Incident, alert: &str) -> Result<Option<Value>> {
    // Recovery evidence contains the latest quota reading. Keep the alert
    // reading as a fallback when retention has already removed the evidence.
    let recovery = db.query_row(
        "SELECT updated_at,rule_id,model,channel_slug,
                CASE WHEN rule_id GLOB 'QUOTA_*' THEN message ELSE '异常已恢复' END,
                CASE WHEN rule_id GLOB 'QUOTA_*' THEN coalesce((
                    SELECT json_extract(e.payload,'$.quota') FROM evidence e
                    WHERE e.source='quota' AND e.channel_slug=i.channel_slug AND e.model=i.model
                      AND e.rule_id=i.rule_id AND e.ts=i.updated_at
                      AND json_extract(e.payload,'$.severity')='recovery'
                    ORDER BY e.id DESC LIMIT 1
                ), json_extract(?3,'$.quota')) END
         FROM incidents i WHERE id=?1 AND ts=?2 AND state='recovered'",
        params![incident.id,incident.opened,alert],
        |row| {
            let event = json!({
                "incidentId":incident.id,"ts":row.get::<_,String>(0)?,"severity":"recovery",
                "type":row.get::<_,String>(1)?,"model":row.get::<_,String>(2)?,
                "channelSlug":row.get::<_,Option<String>>(3)?,"message":row.get::<_,Option<String>>(4)?
            });
            Ok((event,row.get::<_,Option<String>>(5)?))
        },
    ).optional()?;
    let Some((mut event, quota)) = recovery else {
        return Ok(None);
    };
    if let Some(data) = quota {
        event["quota"] = serde_json::from_str(&data)?;
    }
    Ok(Some(event))
}

fn discard(db: &Connection, d: &Delivery) -> Result<()> {
    db.execute(
        "DELETE FROM notification_outbox WHERE id=? AND destination=? AND payload=? AND recipient=? AND sent_at IS NULL",
        params![d.id, d.dest, d.payload, d.recipient],
    )?;
    Ok(())
}

async fn deliver(db: &Connection, cfg: &Notifications, now: i64) -> Result<bool> {
    let Some(d) = claim(db, now)? else {
        return Ok(false);
    };
    if recipient(cfg, &d.dest)? != d.recipient {
        // Never redirect a queued notification to a replacement recipient.
        discard(db, &d)?;
        return Ok(true);
    }
    let body: Value = serde_json::from_str(&d.payload)?;
    let incident = if let Some(id) = body["incidentId"].as_i64()
        && body["severity"] != "recovery"
    {
        let opened = db
            .query_row(
                "SELECT ts FROM incidents WHERE id=?1 AND state='open'
                 AND EXISTS (SELECT 1 FROM notification_outbox WHERE id=?2 AND destination=?3 AND payload=?4 AND recipient=?5 AND sent_at IS NULL)",
                params![id,d.id,d.dest,d.payload,d.recipient],
                |row| row.get(0),
            )
            .optional()?;
        let Some(opened) = opened else {
            discard(db, &d)?;
            return Ok(true);
        };
        Some(Incident { id, opened })
    } else {
        None
    };
    let result = match d.dest.as_str() {
        "telegram" if cfg.telegram.enabled => cfg.telegram.send(&body).await,
        "webhook" if cfg.webhook.enabled => cfg.webhook.send(&body).await,
        _ => Err(anyhow::anyhow!("destination disabled")),
    };
    if let Err(e) = result {
        eprintln!("{} delivery: {e}", d.dest);
        let delay = [30, 120, 600, 3600][d.attempts.min(3)];
        db.execute(
            "UPDATE notification_outbox SET attempts=attempts+1,next_attempt=? WHERE id=? AND destination=? AND payload=? AND recipient=?",
            params![now + delay, d.id,d.dest,d.payload,d.recipient],
        )?;
    } else {
        delivered(db, &d, incident.as_ref(), Utc::now().timestamp())?;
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

#[cfg(test)]
pub(crate) fn accept_pending(db: &Connection, now: i64) -> Result<usize> {
    let mut n = 0;
    while let Some(d) = claim(db, now)? {
        let body: Value = serde_json::from_str(&d.payload)?;
        let id = body["incidentId"].as_i64().unwrap();
        let opened = db.query_row("SELECT ts FROM incidents WHERE id=?", [id], |row| {
            row.get(0)
        })?;
        delivered(db, &d, Some(&Incident { id, opened }), now)?;
        n += 1;
    }
    Ok(n)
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
            Some(id),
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
    db.execute(
        "INSERT INTO incidents(id,state,ts) VALUES(3,'open','t')",
        [],
    )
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
    assert_eq!(accept_pending(&db, now).unwrap(), 1);
    send(3, High, now);
    assert_eq!(count(), 3);
    send(3, Recovery, now);
    send(3, Recovery, now + 1);
    // The previously delivered alert and its recovery remain. The retry is canceled.
    assert_eq!(count(), 3);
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

#[test]
fn recovery_requires_delivery_per_destination_and_cools_down_across_incidents() -> Result<()> {
    use Severity::*;
    let mut db = Connection::open_in_memory()?;
    let mut cfg = crate::config::parse_config("{}")?;
    cfg.notifications.telegram.enabled = true;
    cfg.notifications.webhook.enabled = true;
    storage::init(&mut db, &cfg)?;
    let send = |id, level, now| {
        enqueue(
            &db,
            &cfg.notifications,
            Some(id),
            level,
            r#"{"channelSlug":"a","model":"m","type":"MODEL_MISMATCH"}"#,
            now,
        )
    };
    let recoveries = || {
        db.query_row("SELECT count(*) FROM notification_outbox WHERE json_extract(payload,'$.severity')='recovery'",[],|r| r.get::<_,i64>(0))
    };
    db.execute_batch("INSERT INTO incidents(id,state,ts) VALUES(1,'open','t1'),(2,'open','t2')")?;
    for (id, now) in [(1, 0), (2, 1800)] {
        send(id, Critical, now)?;
        let d = claim(&db, now)?.unwrap();
        assert_eq!(d.dest, "telegram");
        delivered(
            &db,
            &d,
            Some(&Incident {
                id,
                opened: format!("t{id}"),
            }),
            now + 2,
        )?;
        db.execute("UPDATE incidents SET state='recovered' WHERE id=?", [id])?;
        send(id, Recovery, if id == 1 { 300 } else { 2099 })?;
        assert_eq!(recoveries()?, 1);
        if id == 1 {
            let recovery = claim(&db, 300)?.unwrap();
            assert_eq!(recovery.dest, "telegram");
            delivered(&db, &recovery, None, 300)?;
        }
    }
    send(2, Recovery, 2100)?;
    assert_eq!(recoveries()?, 2);
    send(3, Recovery, 5000)?;
    assert_eq!(recoveries()?, 2);
    Ok(())
}

#[test]
fn receipts_are_deleted_with_incidents_and_never_rebuilt_for_reused_ids() -> Result<()> {
    let mut db = Connection::open_in_memory()?;
    let mut cfg = crate::config::parse_config("{}")?;
    cfg.notifications.telegram.enabled = true;
    storage::init(&mut db, &cfg)?;
    let insert = "INSERT INTO incidents(model,rule_id,state,ts) VALUES('m','MODEL_MISMATCH','open','2026-01-01')";
    let payload = r#"{"model":"m","type":"MODEL_MISMATCH","ts":"2026-01-01"}"#;
    db.execute(insert, [])?;
    let id = db.last_insert_rowid();
    let now = Utc::now().timestamp();
    enqueue(
        &db,
        &cfg.notifications,
        Some(id),
        Severity::Critical,
        payload,
        now,
    )?;
    assert_eq!(accept_pending(&db, now)?, 1);
    let receipts = |db: &Connection| {
        db.query_row("SELECT count(*) FROM incident_deliveries", [], |r| {
            r.get::<_, usize>(0)
        })
    };
    assert_eq!(receipts(&db)?, 1);
    db.execute(
        "UPDATE incidents SET state='recovered',updated_at='2000-01-01'",
        [],
    )?;
    storage::prune(&mut db, 7, u64::MAX)?;
    assert_eq!(receipts(&db)?, 0);
    db.execute(insert, [])?;
    assert_eq!(db.last_insert_rowid(), id);
    storage::init(&mut db, &cfg)?;
    assert_eq!(receipts(&db)?, 0);
    db.execute("UPDATE incidents SET state='recovered'", [])?;
    enqueue(
        &db,
        &cfg.notifications,
        Some(id),
        Severity::Recovery,
        payload,
        now + 2000,
    )?;
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM notification_outbox WHERE sent_at IS NULL",
            [],
            |r| r.get::<_, usize>(0)
        )?,
        0
    );
    Ok(())
}

#[tokio::test]
async fn stale_retry_is_discarded_before_network_io() -> Result<()> {
    let mut db = Connection::open_in_memory()?;
    let mut cfg = crate::config::parse_config("{}")?;
    cfg.notifications.webhook.enabled = true;
    storage::init(&mut db, &cfg)?;
    db.execute(
        "INSERT INTO incidents(id,state,ts) VALUES(1,'recovered','start')",
        [],
    )?;
    enqueue(
        &db,
        &cfg.notifications,
        Some(1),
        Severity::High,
        r#"{"type":"SIGNATURE_FORMAT"}"#,
        100,
    )?;
    db.execute("UPDATE notification_outbox SET attempts=2", [])?;
    assert!(deliver(&db, &cfg.notifications, 100).await?);
    assert_eq!(
        db.query_row("SELECT count(*) FROM notification_outbox", [], |r| r
            .get::<_, usize>(0))?,
        0
    );
    Ok(())
}

#[tokio::test]
async fn successful_in_flight_delivery_reconciles_only_its_destination() -> Result<()> {
    use std::sync::Arc;
    use tokio::sync::Notify;
    let received = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let mut db = Connection::open_in_memory()?;
    let mut cfg = crate::config::parse_config("{}")?;
    cfg.notifications.webhook.enabled = true;
    cfg.notifications.webhook.url = format!("http://{}", listener.local_addr()?);
    storage::init(&mut db, &cfg)?;
    let app = axum::Router::new().fallback({
        let received = received.clone();
        let release = release.clone();
        move || async move {
            received.notify_one();
            release.notified().await;
            axum::http::StatusCode::OK
        }
    });
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let alert = r#"{"channelSlug":"a","model":"m","type":"MODEL_MISMATCH"}"#;
    db.execute("INSERT INTO incidents(id,state,ts,channel_slug,model,rule_id) VALUES(1,'open','start','a','m','MODEL_MISMATCH')",[])?;
    enqueue(
        &db,
        &cfg.notifications,
        Some(1),
        Severity::Critical,
        alert,
        100,
    )?;
    cfg.notifications.telegram.enabled = true;
    let recover = async {
        received.notified().await;
        let tx = db.unchecked_transaction()?;
        tx.execute(
            "UPDATE incidents SET state='recovered',updated_at='end',channel_slug='renamed'",
            [],
        )?;
        enqueue(
            &tx,
            &cfg.notifications,
            Some(1),
            Severity::Recovery,
            alert,
            101,
        )?;
        assert_eq!(
            tx.query_row("SELECT count(*) FROM notification_outbox", [], |r| r
                .get::<_, usize>(0))?,
            0
        );
        // A new unrelated notification takes the canceled row's SQLite id.
        enqueue(
            &tx,
            &cfg.notifications,
            None,
            Severity::High,
            r#"{"type":"OPEN","model":"breaker"}"#,
            102,
        )?;
        tx.commit()?;
        release.notify_one();
        Ok::<_, anyhow::Error>(())
    };
    let (sent, closed) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(deliver(&db, &cfg.notifications, 100), recover)
    })
    .await?;
    server.abort();
    closed?;
    assert!(sent?);
    let rows = storage::values(
        &db,
        "SELECT payload FROM notification_outbox WHERE sent_at IS NULL ORDER BY id",
        [],
    )?;
    assert_eq!(rows.len(), 3);
    assert!(rows[0].get("incidentId").is_none());
    assert_eq!(rows[2]["severity"], "recovery");
    assert_eq!(rows[2]["channelSlug"], "renamed");
    assert_eq!(db.query_row("SELECT destination FROM notification_outbox WHERE json_extract(payload,'$.severity')='recovery'",[],|r|r.get::<_,String>(0))?,"webhook");
    assert_eq!(
        db.query_row(
            "SELECT destination FROM incident_deliveries WHERE incident_id=1",
            [],
            |r| r.get::<_, String>(0)
        )?,
        "webhook"
    );
    // The successful canceled claim still consumes its original alert window.
    cfg.notifications.telegram.enabled = false;
    for (now, expected) in [(1899, 0), (1900, 1)] {
        enqueue(
            &db,
            &cfg.notifications,
            Some(2),
            Severity::Critical,
            alert,
            now,
        )?;
        assert_eq!(db.query_row(
            "SELECT count(*) FROM notification_outbox WHERE sent_at IS NULL AND json_extract(payload,'$.severity')='critical'",
            [], |row| row.get::<_,usize>(0))?, expected);
    }
    Ok(())
}

#[tokio::test]
async fn receipts_and_queued_recoveries_are_bound_to_the_recipient() -> Result<()> {
    let mut db = Connection::open_in_memory()?;
    let mut cfg = crate::config::parse_config(
        r#"{"notify":{
        "telegram":{"enabled":true,"chatId":42},
        "webhook":{"enabled":true,"url":"https://example.org/secret-one"}
    }}"#,
    )?;
    storage::init(&mut db, &cfg)?;
    let alert = r#"{"type":"MODEL_MISMATCH","model":"m"}"#;
    db.execute(
        "INSERT INTO incidents(id,state,ts) VALUES (1,'open','t')",
        [],
    )?;
    enqueue(
        &db,
        &cfg.notifications,
        Some(1),
        Severity::Critical,
        alert,
        100,
    )?;
    assert_eq!(accept_pending(&db, 100)?, 2);
    let original = cfg.notifications.clone();
    cfg.notifications.telegram.chat_id = json!("43");
    cfg.notifications.webhook.url = "https://example.org/secret-two".into();
    storage::init(&mut db, &cfg)?;
    db.execute("UPDATE incidents SET state='recovered'", [])?;
    enqueue(
        &db,
        &cfg.notifications,
        Some(1),
        Severity::Recovery,
        alert,
        101,
    )?;
    let pending = || {
        db.query_row(
            "SELECT count(*) FROM notification_outbox WHERE sent_at IS NULL",
            [],
            |r| r.get::<_, usize>(0),
        )
    };
    assert_eq!(pending()?, 0);
    let mut equivalent = original;
    equivalent.telegram.chat_id = json!("42");
    enqueue(&db, &equivalent, Some(1), Severity::Recovery, alert, 102)?;
    assert_eq!(pending()?, 2);
    // A configuration change after enqueue must not redirect the recovery.
    for _ in 0..2 {
        assert!(deliver(&db, &cfg.notifications, 103).await?);
    }
    assert_eq!(pending()?, 0);
    enqueue(
        &db,
        &cfg.notifications,
        Some(2),
        Severity::Critical,
        alert,
        104,
    )?;
    assert_eq!(pending()?, 2);
    Ok(())
}

#[test]
fn in_flight_quota_recovery_retains_the_complete_reading() -> Result<()> {
    use crate::quota::{ProviderQuota, evaluate_entries};
    let cfg = crate::config::parse_config(
        r#"{"quota":{"enabled":true},"notify":{"webhook":{"enabled":true}}}"#,
    )?;
    for prune_evidence in [false, true] {
        let mut db = Connection::open_in_memory()?;
        storage::init(&mut db, &cfg)?;
        let mut entry: ProviderQuota = serde_json::from_value(json!({
            "provider":"codex","name":"one","user":"alice","windows":[
                {"name":"5 hours","used":95.0,"resetsAt":"2026-12-22T17:00:00Z"}
            ]
        }))?;
        let opened = "2026-12-22T15:00:00Z";
        evaluate_entries(&mut db, &cfg, std::slice::from_ref(&entry), opened, 100)?;
        let d = claim(&db, 100)?.unwrap();
        let body: Value = serde_json::from_str(&d.payload)?;
        let incident = Incident {
            id: body["incidentId"].as_i64().unwrap(),
            opened: opened.into(),
        };
        entry.windows[0].used = 30.;
        entry.name = Some("two".into());
        for expected in [0, 0, 1] {
            assert_eq!(
                evaluate_entries(
                    &mut db,
                    &cfg,
                    std::slice::from_ref(&entry),
                    "2026-12-22T16:00:00Z",
                    105
                )?,
                expected
            );
        }
        let mut expected = body["quota"].clone();
        if prune_evidence {
            db.execute("DELETE FROM evidence", [])?;
        } else {
            expected["providerName"] = json!("two");
            expected["usedPercent"] = json!(30.);
            expected["remainingPercent"] = json!(70.);
        }
        delivered(&db, &d, Some(&incident), 106)?;
        let recovery: Value = serde_json::from_str(&claim(&db, 106)?.unwrap().payload)?;
        assert_eq!(recovery["severity"], "recovery");
        assert_eq!(recovery["quota"], expected);
    }
    Ok(())
}
