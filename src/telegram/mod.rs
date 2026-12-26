mod commands;
mod store;
#[cfg(test)]
mod tests;
use crate::{
    notify,
    probes::{Kind, Tier},
    scheduler::blocking,
    storage,
    types::{ServerConfig, Telegram},
};
use anyhow::{Result, ensure};
pub(crate) use commands::{alert_markup, approved};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::time::sleep;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    pub enabled: bool,
    pub register_menu: bool,
    pub allowed_chat_ids: Vec<i64>,
    pub allowed_user_ids: Vec<i64>,
    pub allow_probes: bool,
    pub allow_paid: bool,
    pub allowed_channels: Vec<String>,
    pub allowed_probes: Vec<Kind>,
    pub allowed_tiers: Vec<Tier>,
    pub aliases: BTreeMap<String, String>,
    pub cooldown_seconds: i64,
    #[serde(default)]
    pub allow_control: bool,
    #[serde(default)]
    pub daily_digest_hour: Option<u8>,
}
fn alert_chat(t: &Telegram) -> Option<i64> {
    t.chat_id
        .as_i64()
        .or_else(|| t.chat_id.as_str()?.parse().ok())
}
fn chats(t: &Telegram) -> Vec<i64> {
    if !t.commands.allowed_chat_ids.is_empty() {
        return t.commands.allowed_chat_ids.clone();
    }
    alert_chat(t).into_iter().collect()
}
fn authorized(t: &Telegram, chat: i64, user: i64) -> bool {
    let c = &t.commands;
    t.enabled
        && c.enabled
        && chat > 0
        && chat == user
        && chats(t).contains(&chat)
        && (c.allowed_user_ids.is_empty() || c.allowed_user_ids.contains(&user))
}
pub fn validate(cfg: &ServerConfig) -> Result<()> {
    let t = &cfg.notifications.telegram;
    let c = &t.commands;
    if !c.enabled {
        return Ok(());
    }
    let ids = chats(t);
    ensure!(
        t.enabled
            && !t.bot_token_env.is_empty()
            && !ids.is_empty()
            && ids.iter().all(|i| *i > 0)
            && c.allowed_user_ids.iter().all(|i| *i > 0)
            && ids.iter().any(|i| authorized(t, *i, *i)),
        "Telegram 指令需要有效私聊授权"
    );
    let api = reqwest::Url::parse(&t.api_base)?;
    ensure!(
        (api.scheme() == "https"
            || api.scheme() == "http"
                && matches!(api.host_str(), Some("127.0.0.1" | "localhost" | "[::1]")))
            && api.username().is_empty()
            && api.password().is_none()
            && api.query().is_none()
            && api.fragment().is_none(),
        "Telegram apiBase 必须是 HTTPS 或本机 HTTP 地址，且不含凭据、查询或片段"
    );
    ensure!(
        t.parse_mode
            .as_deref()
            .is_none_or(|m| m.eq_ignore_ascii_case("HTML") || m.eq_ignore_ascii_case("MarkdownV2")),
        "Telegram 指令格式无效"
    );
    ensure!(
        (30..=3600).contains(&c.cooldown_seconds)
            && !c.allowed_probes.contains(&Kind::Suite)
            && !c.allowed_tiers.contains(&Tier::Deep),
        "Telegram 冷却或档位无效"
    );
    ensure!(
        c.daily_digest_hour.is_none_or(|h| h < 24),
        "Telegram 每日摘要时刻须为 0–23"
    );
    ensure!(
        !c.allow_probes
            || (!c.allowed_channels.is_empty()
                && !c.allowed_probes.is_empty()
                && !c.allowed_tiers.is_empty()),
        "Telegram 探针必须设置白名单"
    );
    ensure!(
        c.allowed_channels
            .iter()
            .all(|s| s != "front" && cfg.channels.iter().any(|v| &v.slug == s))
            && c.aliases.iter().all(|(k, v)| !k.is_empty()
                && k.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                && !cfg.channels.iter().any(|x| x.slug == *k)
                && c.allowed_channels.contains(v)),
        "Telegram 渠道或别名无效"
    );
    Ok(())
}
#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct Health {
    enabled: bool,
    initialized: bool,
    menu_registered: bool,
    last_poll_at: i64,
    consecutive_errors: u32,
    last_error: u16,
    conflicts: u32,
    pending: i64,
    failed: i64,
    oversized: u64,
    last_log_at: i64,
}
static WRITER: std::sync::OnceLock<Arc<storage::WriterStats>> = std::sync::OnceLock::new();
static HEALTH: Mutex<Option<Health>> = Mutex::new(None);
fn mark(f: impl FnOnce(&mut Health)) {
    f(HEALTH.lock().unwrap().get_or_insert_default())
}
pub fn health() -> Value {
    HEALTH
        .lock()
        .unwrap()
        .as_ref()
        .map_or_else(|| json!({"enabled":false}), |h| json!(h))
}
fn now() -> i64 {
    chrono::Utc::now().timestamp()
}
#[derive(Clone)]
struct Bot {
    id: i64,
    name: String,
    base: String,
    http: reqwest::Client,
    cfg: Arc<ServerConfig>,
}
#[derive(Debug, Clone, Copy)]
struct Failure(u16, u64);
impl Failure {
    fn wait(self, errors: u32) -> Duration {
        let secs = match self.0 {
            429 => self.1.max(1),
            401 | 403 | 409 => 300,
            _ => (1u64 << errors.min(6)).min(60),
        };
        Duration::from_secs(secs.min(86400)) + Duration::from_millis(rand::random_range(0..300))
    }
}
#[derive(Deserialize)]
struct Envelope<T> {
    ok: bool,
    result: Option<T>,
    error_code: Option<u16>,
    parameters: Option<Parameters>,
}
#[derive(Deserialize)]
struct Parameters {
    retry_after: Option<u64>,
}
#[derive(Deserialize)]
struct Update {
    update_id: i64,
    message: Option<Message>,
    callback_query: Option<CallbackQuery>,
}
#[derive(Deserialize)]
struct CallbackQuery {
    id: String,
    from: Sender,
    message: Option<CallbackMessage>,
    data: Option<String>,
}
#[derive(Deserialize)]
struct CallbackMessage {
    date: i64,
    chat: Chat,
}
#[derive(Deserialize)]
struct Message {
    date: i64,
    chat: Chat,
    from: Option<Sender>,
    text: Option<String>,
    entities: Option<Vec<Entity>>,
    forward_origin: Option<serde::de::IgnoredAny>,
    sender_chat: Option<serde::de::IgnoredAny>,
    via_bot: Option<serde::de::IgnoredAny>,
}
#[derive(Deserialize)]
struct Sender {
    id: i64,
    is_bot: bool,
}
#[derive(Deserialize)]
struct Chat {
    id: i64,
    r#type: String,
}
#[derive(Deserialize)]
struct Entity {
    offset: usize,
    length: usize,
    r#type: String,
}
fn oversize_id(buf: &[u8]) -> Option<i64> {
    let prefix = String::from_utf8_lossy(&buf[..buf.len().min(512)]);
    let mut rest = prefix.as_ref();
    for field in [
        "{",
        r#""ok""#,
        ":",
        "true",
        ",",
        r#""result""#,
        ":",
        "[",
        "{",
        r#""update_id""#,
        ":",
    ] {
        rest = rest.trim_start().strip_prefix(field)?;
    }
    let id = rest.split_once(',')?.0.trim().parse::<u32>().ok()?;
    Some(id.into())
}
// An undecodable update keeps its ID, so the cursor still moves past it.
fn decode_updates(rows: Vec<Value>) -> Vec<Update> {
    rows.into_iter()
        .filter_map(|row| {
            let id = row["update_id"].as_i64();
            serde_json::from_value(row).ok().or_else(|| {
                eprintln!("Telegram 更新 {id:?} 无法解析，已跳过");
                Some(Update {
                    update_id: id?,
                    message: None,
                    callback_query: None,
                })
            })
        })
        .collect()
}
impl Bot {
    fn tg(&self) -> &Telegram {
        &self.cfg.notifications.telegram
    }
    async fn api<T: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        data: Value,
    ) -> std::result::Result<T, Failure> {
        let mut r = self
            .http
            .post(format!("{}/{method}", self.base))
            .json(&data)
            .timeout(Duration::from_secs(if method == "getUpdates" {
                40
            } else {
                15
            }))
            .send()
            .await
            .map_err(|_| Failure(0, 0))?;
        let status = r.status().as_u16();
        let mut buf = Vec::new();
        while let Some(part) = r.chunk().await.map_err(|_| Failure(0, 0))? {
            if buf.len() + part.len() > 524288 {
                // Only acknowledge an oversized single update when the top-level ID is unambiguous.
                if status == 200 && method == "getUpdates" && data["limit"] == 1 {
                    let n = part.len().min(512);
                    buf.extend_from_slice(&part[..n]);
                    if let Some(id) = oversize_id(&buf) {
                        mark(|h| h.oversized += 1);
                        return serde_json::from_value(json!([{"update_id":id}]))
                            .map_err(|_| Failure(413, 0));
                    }
                }
                return Err(Failure(413, 0));
            }
            buf.extend_from_slice(&part)
        }
        let result: Envelope<T> = serde_json::from_slice(&buf).map_err(|_| Failure(status, 0))?;
        if status == 200 && result.ok {
            return result.result.ok_or(Failure(502, 0));
        }
        Err(Failure(
            result.error_code.unwrap_or(status),
            result.parameters.and_then(|p| p.retry_after).unwrap_or(5),
        ))
    }
    async fn webhook(&self) -> std::result::Result<(), Failure> {
        let info: Value = self.api("getWebhookInfo", json!({})).await?;
        if info["url"] != "" {
            return Err(Failure(409, 0));
        }
        Ok(())
    }
    async fn register(&self, id: i64, commands: &Value) -> std::result::Result<(), Failure> {
        let scope = json!({"type":"chat","chat_id":id});
        let old: Value = self.api("getMyCommands", json!({"scope":scope})).await?;
        if old != *commands {
            let ok: bool = self
                .api("setMyCommands", json!({"scope":scope,"commands":commands}))
                .await?;
            if !ok {
                return Err(Failure(502, 0));
            }
        }
        Ok(())
    }
    // Leaves only the chats worth retrying in `pending`.
    async fn menu(&self, pending: &mut Vec<i64>) -> std::result::Result<(), Failure> {
        let commands = commands::menu(&self.cfg);
        let mut failed = None;
        for id in std::mem::take(pending) {
            match self.register(id, &commands).await {
                Ok(()) => mark(|h| h.menu_registered = true),
                Err(e) if matches!(e.0, 400 | 403) => {
                    eprintln!("Telegram 会话 {id} 拒绝菜单注册，已跳过，状态码 {}", e.0)
                }
                Err(e) => {
                    pending.push(id);
                    failed = Some(e)
                }
            }
        }
        failed.map_or(Ok(()), Err)
    }
    async fn answer_callback(&self, id: &str) {
        // Only stops the button spinner. The real response is a queued reply.
        let _ = self
            .api::<Value>("answerCallbackQuery", json!({"callback_query_id":id}))
            .await;
    }
    async fn batch(
        &self,
        offset: Option<i64>,
        limit: u8,
    ) -> std::result::Result<Vec<Update>, Failure> {
        let mut data = json!({"allowed_updates":["message","callback_query"],"limit":limit,"timeout":if offset==Some(-1){0}else{25}});
        if let Some(n) = offset {
            data["offset"] = json!(n)
        }
        self.api("getUpdates", data).await.map(decode_updates)
    }
    async fn poll(&self) -> std::result::Result<(), Failure> {
        let id = self.id;
        let state = blocking(move || store::cursor(id))
            .await
            .map_err(|_| Failure(503, 0))?;
        let offset = match state {
            None => Some(-1),
            Some((_, last)) if now() - last >= 604800 => None,
            Some((n, _)) => Some(n),
        };
        let batch = match self
            .batch(offset, if state.is_none() { 1 } else { 10 })
            .await
        {
            Err(Failure(413, _)) => {
                mark(|h| h.oversized += 1);
                self.batch(offset, 1).await?
            }
            r => r?,
        };
        let callbacks: Vec<_> = batch
            .iter()
            .filter_map(|u| Some(u.callback_query.as_ref()?.id.clone()))
            .collect();
        let bot = self.clone();
        blocking(move || store::consume(&bot, batch, state.is_none()))
            .await
            .map_err(|_| Failure(503, 0))?;
        for id in callbacks {
            self.answer_callback(&id).await
        }
        mark(|h| {
            if h.consecutive_errors > 0 {
                eprintln!("Telegram 指令轮询已恢复")
            }
            h.initialized = true;
            h.consecutive_errors = 0;
            h.last_error = 0;
            h.last_poll_at = now()
        });
        Ok(())
    }
    async fn receive(&self) {
        let mut conflicts = 0;
        let mut errors = 0;
        loop {
            let start = std::time::Instant::now();
            let result = async {
                if conflicts > 0 {
                    self.webhook().await?;
                }
                self.poll().await
            }
            .await;
            match result {
                Ok(()) => {
                    conflicts = 0;
                    errors = 0;
                    if start.elapsed() < Duration::from_millis(250) {
                        sleep(Duration::from_millis(250)).await
                    }
                }
                Err(e) => {
                    fault(e);
                    if e.0 == 409 {
                        conflicts += 1;
                    }
                    sleep(e.wait(errors)).await;
                    errors += 1;
                }
            }
        }
    }
}
fn fault(e: Failure) {
    mark(|h| {
        h.last_error = e.0;
        h.consecutive_errors += 1;
        if e.0 == 409 {
            h.conflicts += 1
        }
        if h.consecutive_errors == 1 || now() - h.last_log_at >= 900 {
            h.last_log_at = now();
            eprintln!("Telegram 指令暂停，状态码 {}", e.0)
        }
    })
}
async fn run(cfg: Arc<ServerConfig>) -> Result<()> {
    let t = &cfg.notifications.telegram;
    let token = std::env::var(&t.bot_token_env)?;
    ensure!(!token.is_empty());
    let mut bot = Bot {
        id: 0,
        name: String::new(),
        base: format!("{}/bot{token}", t.api_base.trim_end_matches('/')),
        http: notify::client(t.proxy.as_deref())?,
        cfg: cfg.clone(),
    };
    let mut errors = 0;
    loop {
        let preflight = async {
            let me: Value = bot.api("getMe", json!({})).await?;
            bot.id = me["id"].as_i64().ok_or(Failure(502, 0))?;
            bot.name = me["username"].as_str().ok_or(Failure(502, 0))?.into();
            bot.webhook().await
        }
        .await;
        match preflight {
            Ok(()) => break,
            Err(e) => {
                fault(e);
                sleep(e.wait(errors)).await;
                errors += 1
            }
        }
    }
    let lock = std::fs::File::options()
        .create(true)
        .append(true)
        .open(format!("data/.telegram-{}.lock", bot.id))?;
    lock.try_lock()?;
    let register = async {
        if t.commands.register_menu {
            let mut retries = 0;
            let mut pending = chats(t);
            pending.retain(|i| authorized(t, *i, *i));
            while let Err(e) = bot.menu(&mut pending).await {
                if retries == 0 {
                    eprintln!("Telegram 菜单注册失败 {}", e.0)
                }
                sleep(e.wait(retries)).await;
                retries += 1;
            }
        }
        std::future::pending::<()>().await
    };
    tokio::select! {_=bot.receive()=>{},_=store::deliver(&bot)=>{},_=store::refresh(&bot)=>{},_=register=>{}}
    Ok(())
}
pub fn start(
    cfg: Arc<ServerConfig>,
    writer: Arc<storage::WriterStats>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Option<tokio::task::JoinHandle<()>> {
    if !cfg.notifications.telegram.commands.enabled {
        return None;
    }
    let _ = WRITER.set(writer);
    mark(|h| h.enabled = true);
    Some(tokio::spawn(async move {
        tokio::select! {_=stop.changed()=>{},res=run(cfg)=>{if res.is_err(){fault(Failure(503,0))}}}
    }))
}
