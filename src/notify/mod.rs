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
impl Notifier for Telegram {
    async fn send(&self, body: &Value) -> Result<()> {
        let token = std::env::var(&self.bot_token_env)
            .with_context(|| format!("missing {}", self.bot_token_env))?;
        ensure!(
            !token.is_empty()
                && (self.chat_id.is_i64() || self.chat_id.as_str().is_some_and(|s| !s.is_empty())),
            "Telegram needs bot token and chatId"
        );
        let mut text = format!(
            "[{}] {} / {}\n{} · {}",
            body["severity"].as_str().unwrap(),
            body["channelSlug"].as_str().unwrap_or("front"),
            body["model"].as_str().unwrap(),
            body["type"].as_str().unwrap(),
            body["message"].as_str().unwrap()
        );
        if let Some(n) = body["occurrences"].as_u64().filter(|n| *n > 1) {
            text.push_str(&format!(" (×{n})"));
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
            "Telegram rejected delivery"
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
    cfg.telegram.send(&json!({"severity":"test","type":"MODEL_AUDIT","model":"v3","message":"Telegram delivery test"})).await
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
    let identity = if severity == Severity::Recovery {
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
}
