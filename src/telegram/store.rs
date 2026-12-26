use super::*;
use crate::control::breaker;
use chrono::{DateTime, TimeDelta, Timelike, Utc};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::time::Instant;

pub(super) struct Reply {
    pub text: String,
    pub markup: Option<Value>,
}
impl Reply {
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            markup: None,
        }
    }
    pub fn buttons(text: impl Into<String>, rows: Value) -> Self {
        Self {
            text: text.into(),
            markup: Some(json!({"inline_keyboard":rows})),
        }
    }
}
pub(super) fn cursor(id: i64) -> Result<Option<(i64, i64)>> {
    Ok(storage::open()?
        .query_row(
            "SELECT next_offset,last_update_at FROM telegram_bot_state WHERE bot_id=?",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?)
}
fn recent(date: i64, limit: i64) -> bool {
    (-15..=limit).contains(&now().saturating_sub(date))
}
fn parsed(bot: &Bot, m: &Message) -> Option<(i64, Vec<String>)> {
    let from = m.from.as_ref()?;
    if m.chat.r#type != "private"
        || from.is_bot
        || m.forward_origin.is_some()
        || m.sender_chat.is_some()
        || m.via_bot.is_some()
        || !authorized(bot.tg(), m.chat.id, from.id)
    {
        return None;
    }
    let text = m.text.as_deref()?;
    let e = m.entities.as_ref()?.first()?;
    if e.r#type != "bot_command"
        || e.offset != 0
        || !text.starts_with('/')
        || text.contains(['\r', '\n'])
        || text.chars().count() > 160
    {
        return None;
    }
    let mut words: Vec<_> = text.split_whitespace().collect();
    let head = words.first()?;
    if head.encode_utf16().count() != e.length {
        return None;
    }
    let (cmd, suffix) = head[1..].split_once('@').unwrap_or((&head[1..], &bot.name));
    if !suffix.eq_ignore_ascii_case(&bot.name) {
        return None;
    }
    let cmd = cmd.to_ascii_lowercase();
    words[0] = commands::expand(&cmd);
    let limit = if matches!(words[0], "help" | "start" | "status" | "runs" | "alerts")
        || matches!(words[0], "quota" | "usage") && !words.contains(&"refresh")
    {
        300
    } else {
        120
    };
    recent(m.date, limit).then(|| (from.id, words.into_iter().map(String::from).collect()))
}
fn tapped(bot: &Bot, q: &CallbackQuery) -> Option<(i64, Vec<String>)> {
    let m = q.message.as_ref()?;
    if m.chat.r#type != "private" || q.from.is_bot || !authorized(bot.tg(), m.chat.id, q.from.id) {
        return None;
    }
    let words = commands::decode(&bot.tg().commands, q.data.as_deref()?)?;
    // Telegram dates the message, not the tap. Panels stay usable for a day,
    // while buttons that can start a probe expire quickly.
    let limit = if matches!(words[0].as_str(), "verify" | "probe" | "rerun") && words.len() > 1 {
        300
    } else {
        86400
    };
    recent(m.date, limit).then_some((q.from.id, words))
}
pub(super) fn bounded(s: &str) -> String {
    if s.encode_utf16().count() <= 3500 {
        return s.to_owned();
    }
    let mut n = 0;
    let mut out: String = s
        .chars()
        .take_while(|c| {
            n += c.len_utf16();
            n <= 3450
        })
        .collect();
    if let Some(i) = out.rfind('\n') {
        out.truncate(i)
    }
    out.push_str("\n…内容过长，请按渠道或窗口筛选");
    out
}
fn reply(db: &Connection, id: i64, user: i64, key: String, r: &Reply) -> Result<()> {
    db.execute("INSERT OR IGNORE INTO telegram_replies(bot_id,chat_id,user_id,dedup_key,body,markup,next_attempt,created_at)
            VALUES(?1,?2,?2,?3,?4,?5,unixepoch(),unixepoch())",params![id,user,key,bounded(&r.text),r.markup.as_ref().map(Value::to_string)])?;
    Ok(())
}
fn pending(db: &Connection, id: i64) -> Result<i64> {
    Ok(db.query_row(
        "SELECT count(*)
            FROM telegram_replies
            WHERE bot_id=?
            AND state IN ('ready','claimed','retry')",
        [id],
        |r| r.get(0),
    )?)
}
pub(super) fn dispatch(db: &Connection, bot: &Bot, u: &Update) -> Result<()> {
    let input = match (&u.message, &u.callback_query) {
        (Some(m), _) => parsed(bot, m),
        (_, Some(q)) => tapped(bot, q),
        _ => None,
    };
    let Some((user, words)) = input else {
        return Ok(());
    };
    let words: Vec<_> = words.iter().map(String::as_str).collect();
    let uid = u.update_id;
    let id = bot.id;
    let count: i64 = db.query_row(
        "SELECT count(*)
            FROM telegram_commands
            WHERE bot_id=?
            AND chat_id=?
            AND user_id=?
            AND created_at>unixepoch()-60",
        params![id, user, user],
        |r| r.get(0),
    )?;
    if count >= 10 || pending(db, id)? >= 96 {
        return Ok(());
    }
    let action = if commands::known(words[0]) {
        words[0]
    } else {
        "unknown"
    };
    if db.execute("INSERT OR IGNORE INTO telegram_commands(bot_id,update_id,chat_id,user_id,action,created_at)
            VALUES(?1,?2,?3,?3,?4,unixepoch())",params![id,uid,user,action])?==0{return Ok(())}
    let ctx = commands::Context { bot, db, user, uid };
    let result = ctx.execute(&words)?;
    reply(db, id, user, format!("cmd:{uid}"), &result)
}
pub(super) fn consume(bot: &Bot, batch: Vec<Update>, first: bool) -> Result<()> {
    let mut db = storage::open()?;
    if first {
        let next = batch.last().map_or(0, |u| u.update_id + 1);
        db.execute(
            "INSERT OR IGNORE INTO telegram_bot_state VALUES(?,?,unixepoch())",
            params![bot.id, next],
        )?;
        return Ok(());
    }
    commit_updates(&mut db, bot, batch)
}
pub(super) fn commit_updates(db: &mut Connection, bot: &Bot, batch: Vec<Update>) -> Result<()> {
    for u in batch {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let accepted = tx.execute(
            "UPDATE telegram_bot_state
            SET next_offset=?2+1,last_update_at=unixepoch()
            WHERE bot_id=?1
            AND (next_offset<=?2 OR last_update_at<=unixepoch()-604800)",
            params![bot.id, u.update_id],
        )?;
        if accepted == 1 {
            tx.execute_batch("SAVEPOINT tg_cmd")?;
            if let Err(e) = dispatch(&tx, bot, &u) {
                eprintln!("Telegram 更新 {} 处理失败，已跳过：{e:#}", u.update_id);
                tx.execute_batch("ROLLBACK TO tg_cmd")?;
            }
            tx.execute_batch("RELEASE tg_cmd")?;
        }
        tx.commit()?;
    }
    Ok(())
}
pub(super) fn reconcile(db: &Connection, bot: &Bot) -> Result<()> {
    let rows = storage::values(
        db,
        "SELECT json_array(c.update_id,c.user_id,r.id)
            FROM telegram_commands c
            LEFT JOIN probe_runs r ON r.id=c.run_id
            WHERE c.bot_id=?
            AND c.state='active'
            AND (r.id IS NULL OR json_extract(r.payload,'$.status') NOT IN ('QUEUED','RUNNING','CANCELLING'))
            LIMIT 10",
        [bot.id],
    )?;
    for row in rows {
        if pending(db, bot.id)? >= 100 {
            break;
        }
        let (uid, user, run): (i64, i64, Option<i64>) = serde_json::from_value(row)?;
        let result = Reply::text(match run {
            Some(_) => commands::summary(db, bot.id, user, run)?,
            None => "任务记录已过期".into(),
        });
        reply(db, bot.id, user, format!("run:{uid}"), &result)?;
        db.execute(
            "UPDATE telegram_commands SET state='finished' WHERE bot_id=? AND update_id=?",
            params![bot.id, uid],
        )?;
    }
    Ok(())
}
struct Delivery {
    id: i64,
    user: i64,
    body: String,
    markup: Option<String>,
    attempt: u32,
}
// Updates the health counts and returns how many replies are still undelivered.
fn backlog(db: &Connection, id: i64) -> Result<i64> {
    let n = pending(db, id)?;
    let failed = db.query_row(
        "SELECT count(*) FROM telegram_replies WHERE bot_id=? AND state='failed'",
        [id],
        |r| r.get(0),
    )?;
    mark(|h| {
        h.pending = n;
        h.failed = failed
    });
    Ok(n)
}
fn has_work(db: &Connection, id: i64) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM telegram_commands WHERE bot_id=?1 AND state='active')
            OR EXISTS(SELECT 1 FROM telegram_replies t
            WHERE bot_id=?1 AND state IN ('ready','claimed','retry')
            AND (next_attempt<=unixepoch() OR EXISTS(SELECT 1 FROM telegram_commands c
            WHERE c.bot_id=t.bot_id AND c.update_id=CAST(substr(t.dedup_key,5) AS INTEGER)
            AND t.dedup_key='cmd:'||c.update_id AND c.code_hash IS NOT NULL
            AND (c.expires_at<=unixepoch() OR c.state='expired'))))",
        [id],
        |r| r.get(0),
    )?)
}
fn claim(db: &mut Connection, bot: &Bot) -> Result<Option<Delivery>> {
    if !has_work(db, bot.id)? {
        backlog(db, bot.id)?;
        return Ok(None);
    }
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    reconcile(&tx, bot)?;
    if backlog(&tx, bot.id)? == 0 {
        tx.commit()?;
        return Ok(None);
    }
    tx.execute("UPDATE telegram_replies AS t SET state='failed',body='',markup=NULL
        WHERE bot_id=? AND state IN ('ready','retry','claimed') AND EXISTS(
        SELECT 1 FROM telegram_commands c WHERE c.bot_id=t.bot_id AND c.update_id=CAST(substr(t.dedup_key,5) AS INTEGER)
        AND t.dedup_key='cmd:'||c.update_id AND c.code_hash IS NOT NULL AND (c.expires_at<=unixepoch() OR c.state='expired'))",[bot.id])?;
    let item = tx
        .query_row(
            "UPDATE telegram_replies
            SET state='claimed',next_attempt=unixepoch()+60,attempts=attempts+1
            WHERE id=(SELECT id
            FROM telegram_replies t
            WHERE bot_id=?
            AND state IN ('ready','claimed','retry')
            AND next_attempt<=unixepoch()
            AND NOT EXISTS(SELECT 1
            FROM telegram_replies p
            WHERE p.bot_id=t.bot_id
            AND p.chat_id=t.chat_id
            AND p.id<t.id
            AND p.state IN ('ready','claimed','retry'))
            ORDER BY id
            LIMIT 1)
            RETURNING id,user_id,body,markup,attempts",
            [bot.id],
            |r| {
                Ok(Delivery {
                    id: r.get(0)?,
                    user: r.get(1)?,
                    body: r.get(2)?,
                    markup: r.get(3)?,
                    attempt: r.get(4)?,
                })
            },
        )
        .optional()?;
    tx.commit()?;
    Ok(item)
}
async fn send(bot: &Bot, d: Delivery) -> Result<()> {
    let result = if authorized(bot.tg(), d.user, d.user) {
        let mut body = bot.tg().message(&json!(d.user), d.body);
        body["link_preview_options"] = json!({"is_disabled":true});
        if let Some(markup) = &d.markup {
            body["reply_markup"] = serde_json::from_str(markup)?;
        }
        bot.api::<Value>("sendMessage", body).await
    } else {
        Err(Failure(403, 0))
    };
    let (state, delay, msg) = match result {
        Ok(v) => ("sent", 0, v["message_id"].as_i64()),
        Err(e) if d.attempt >= 8 || matches!(e.0, 400 | 401 | 403 | 404) => ("failed", 0, None),
        Err(e) => ("retry", e.wait(d.attempt - 1).as_secs() + 1, None),
    };
    blocking(move||{storage::open()?.execute("UPDATE telegram_replies
            SET state=?1,next_attempt=unixepoch()+?2,message_id=?3,body=CASE WHEN ?1='retry' THEN body ELSE '' END,
            markup=CASE WHEN ?1='retry' THEN markup END
            WHERE id=?4",params![state,delay,msg,d.id])?;Ok(())}).await
}
pub(super) async fn deliver(bot: &Bot) {
    loop {
        let b = bot.clone();
        match blocking(move || claim(&mut storage::open()?, &b)).await {
            Ok(Some(d)) => {
                if send(bot, d).await.is_err() {
                    fault(Failure(503, 0))
                }
            }
            Ok(None) => {}
            Err(_) => fault(Failure(503, 0)),
        }
        sleep(Duration::from_secs(1)).await
    }
}
fn permitted(bot: &Bot, rows: &[Value]) -> bool {
    rows.iter()
        .any(|v| v[1].as_i64().is_some_and(|u| authorized(bot.tg(), u, u)))
}
async fn refresh_quota(bot: &Bot) -> Reply {
    let check = crate::quota::check_now(&bot.cfg);
    match tokio::time::timeout(Duration::from_secs(30), check).await {
        Ok(Ok(v)) => commands::quota_reply(&v, None, None),
        _ => Reply::text("刷新失败，请稍后使用 /quota 查询最近有效值"),
    }
}
async fn refresh_usage(bot: &Bot, range: &str) -> Reply {
    let fetch = crate::control::newapi::overview(&bot.cfg, range, true);
    let v = tokio::time::timeout(Duration::from_secs(15), fetch)
        .await
        .unwrap_or_else(|_| json!({"range":range,"error":"请求超时"}));
    commands::render_usage(&v)
}
fn preview_hash(v: &Value) -> String {
    blake3::hash(v.to_string().as_bytes()).to_hex().to_string()
}
async fn restore_preview(bot: &Bot, slug: &str) -> Result<Value, String> {
    if !commands::controllable(&bot.cfg) {
        return Err(commands::RESTORE_DENIED.into());
    }
    let preview = async {
        let mut db = storage::open()?;
        breaker::restore(&mut db, &bot.cfg, slug, false).await
    };
    match tokio::time::timeout(Duration::from_secs(15), preview).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(restore_failed(slug, "预览", &e)),
        Err(_) => Err(format!("{slug} 熔断恢复预览超时，请稍后重试")),
    }
}
fn restore_failed(slug: &str, stage: &str, e: &anyhow::Error) -> String {
    let reason = commands::redacted(&json!(format!("{e:#}")), 200);
    format!("{slug} 熔断恢复{stage}失败：{reason}")
}
// Moves the job to a waiting confirmation bound to the previewed state.
pub(super) fn offer_restore(
    db: &Connection,
    bot: &Bot,
    uid: i64,
    user: i64,
    v: &Value,
) -> Result<()> {
    let request = json!({"breakerRestore":v["slug"],"previewHash":preview_hash(v)});
    let ctx = commands::Context { bot, db, user, uid };
    let result = ctx.preview(request, Value::Null, commands::restore_label(&bot.cfg, v))?;
    reply(db, bot.id, user, format!("refresh:{uid}"), &result)
}
// Returns nothing once a confirmation has been offered.
async fn preview_restore(bot: &Bot, row: &Value, slug: &str) -> Option<Reply> {
    let v = match restore_preview(bot, slug).await {
        Ok(v) => v,
        Err(e) => return Some(Reply::text(e)),
    };
    match v["decision"].as_str() {
        Some("ALREADY_CLOSED") => {
            return Some(Reply::text(format!("{slug} 未处于熔断状态，无需恢复")));
        }
        Some("DISABLED") => return Some(Reply::text(commands::RESTORE_DENIED)),
        _ => {}
    }
    let b = bot.clone();
    let row = row.clone();
    let saved = blocking(move || {
        let (uid, user, ..): Job = serde_json::from_value(row)?;
        let mut db = storage::open()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        offer_restore(&tx, &b, uid, user, &v)?;
        tx.commit()?;
        Ok(())
    })
    .await;
    if saved.is_err() {
        fault(Failure(503, 0))
    }
    None
}
async fn apply_restore(bot: &Bot, slug: &str, request: &str) -> String {
    let current = match restore_preview(bot, slug).await {
        Ok(v) => v,
        Err(e) => return e,
    };
    let request: Value = serde_json::from_str(request).unwrap_or_default();
    if request["previewHash"] != preview_hash(&current) {
        return "渠道状态已变化，恢复已取消，请重新预览".into();
    }
    // No timeout here. Dropping the write midway would leave the channel paused.
    let applied = async {
        let mut db = storage::open()?;
        breaker::restore(&mut db, &bot.cfg, slug, true).await
    }
    .await;
    match applied {
        Ok(v) if v["decision"] == "MANUAL_RESTORE" => format!("已恢复 {slug}"),
        Ok(_) if bot.cfg.breaker.dry_run => format!("{slug} 未恢复：熔断器处于演练模式"),
        Ok(v) if v["decision"] == "MANUAL_OVERRIDE" => {
            format!("{slug} 未恢复：远端配置已被改动，自动控制已暂停，请重新预览并确认")
        }
        Ok(_) => format!("{slug} 未恢复：渠道状态已变化，请重新预览"),
        Err(e) => restore_failed(slug, "执行", &e),
    }
}
pub(super) fn daily_digest(db: &Connection, bot: &Bot, bjt: DateTime<Utc>) -> Result<()> {
    let hour = bot.tg().commands.daily_digest_hour.map(u32::from);
    if hour != Some(bjt.hour()) {
        return Ok(());
    }
    let digest = commands::render_digest(db, &bot.cfg)?;
    for u in chats(bot.tg()) {
        if authorized(bot.tg(), u, u) {
            let key = format!("digest:{u}:{}", bjt.format("%Y-%m-%d"));
            reply(db, bot.id, u, key, &digest)?;
        }
    }
    Ok(())
}
// Update ID, user ID, action, scope and request.
type Job = (i64, i64, String, Option<String>, Option<String>);
pub(super) fn settle(db: &Connection, id: i64, row: Value, result: &Reply) -> Result<()> {
    let (uid, user, action, ..): Job = serde_json::from_value(row)?;
    // The restore preview already used this command's refresh key.
    let stage = if action == "breaker_apply" {
        "apply"
    } else {
        "refresh"
    };
    reply(db, id, user, format!("{stage}:{uid}"), result)?;
    db.execute(
        "UPDATE telegram_commands SET state='finished' WHERE bot_id=? AND update_id=?",
        params![id, uid],
    )?;
    Ok(())
}
async fn finish(id: i64, rows: Vec<Value>, result: Reply) {
    let saved = blocking(move || {
        let mut db = storage::open()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for row in rows {
            settle(&tx, id, row, &result)?;
        }
        tx.commit()?;
        Ok(())
    })
    .await;
    if saved.is_err() {
        fault(Failure(503, 0))
    }
}
pub(super) async fn refresh(bot: &Bot) {
    let mut digest_due = Instant::now();
    loop {
        let id = bot.id;
        if bot.tg().commands.daily_digest_hour.is_some() && Instant::now() >= digest_due {
            digest_due = Instant::now() + Duration::from_secs(60);
            let b = bot.clone();
            let bjt = Utc::now() + TimeDelta::hours(8);
            let queued = blocking(move || daily_digest(&storage::open()?, &b, bjt)).await;
            if queued.is_err() {
                fault(Failure(503, 0))
            }
        }
        let jobs = blocking(move || {
            storage::values(
                &storage::open()?,
                "SELECT json_array(update_id,user_id,action,scope,request_json)
            FROM telegram_commands
            WHERE bot_id=?
            AND state='refresh'
            ORDER BY update_id
            LIMIT 10",
                [id],
            )
        })
        .await;
        let (quota, others): (Vec<_>, Vec<_>) = jobs
            .unwrap_or_default()
            .into_iter()
            .partition(|v| v[2] == "refresh");
        if !quota.is_empty() {
            let result = if permitted(bot, &quota) {
                refresh_quota(bot).await
            } else {
                Reply::text("权限已撤销")
            };
            finish(id, quota, result).await;
        }
        for row in others {
            let rows = vec![row];
            let row = &rows[0];
            let scope = row[3].as_str().unwrap_or_default();
            let result = if !permitted(bot, &rows) {
                Some(Reply::text("权限已撤销"))
            } else if row[2] == "breaker_preview" {
                preview_restore(bot, row, scope).await
            } else if row[2] == "breaker_apply" {
                let request = row[4].as_str().unwrap_or_default();
                Some(Reply::text(apply_restore(bot, scope, request).await))
            } else {
                Some(refresh_usage(bot, scope).await)
            };
            if let Some(result) = result {
                finish(id, rows, result).await;
            }
        }
        sleep(Duration::from_secs(2)).await
    }
}

#[test]
fn idle_claim_takes_no_write_transaction() -> Result<()> {
    let cfg = crate::config::parse_config("{}")?;
    let mut db = Connection::open_in_memory()?;
    storage::init(&mut db, &cfg)?;
    let bot = Bot {
        id: 11,
        name: "TestBot".into(),
        base: String::new(),
        http: notify::client(None)?,
        cfg: Arc::new(cfg),
    };
    reply(&db, bot.id, 42, "cmd:1".into(), &Reply::text("later"))?;
    db.execute(
        "UPDATE telegram_replies SET state='retry',next_attempt=unixepoch()+60",
        [],
    )?;
    // Any write transaction fails while query_only is set.
    db.execute_batch("PRAGMA query_only=ON")?;
    assert!(claim(&mut db, &bot)?.is_none());
    db.execute_batch(
        "PRAGMA query_only=OFF;UPDATE telegram_replies SET next_attempt=0;PRAGMA query_only=ON",
    )?;
    assert!(claim(&mut db, &bot).is_err());
    db.execute_batch("PRAGMA query_only=OFF")?;
    assert_eq!(claim(&mut db, &bot)?.unwrap().body, "later");
    Ok(())
}
#[test]
fn malformed_updates_keep_their_cursor_position() {
    let batch = decode_updates(vec![
        json!({"update_id":1,"message":{"date":"bad"}}),
        json!({"message":{}}),
        json!({"update_id":2,"message":{"date":5,"chat":{"id":42,"type":"private"},"text":"/help"}}),
    ]);
    let ids: Vec<_> = batch.iter().map(|u| u.update_id).collect();
    assert_eq!(ids, [1, 2]);
    assert!(batch[0].message.is_none() && batch[1].message.is_some());
}
