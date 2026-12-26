use super::{store::Reply, *};
use crate::{
    config,
    control::newapi,
    probes::{ProbeRunner, Request},
    quota, scheduler,
};
use rusqlite::{Connection, OptionalExtension, params};
use std::{fmt::Write, sync::OnceLock};
const MENU: [(&str, &str); 7] = [
    ("quota", "查看或刷新 5h / 7d 配额"),
    ("usage", "New API 用量花费与渠道"),
    ("status", "系统状态与剩余预算"),
    ("verify", "一键快速 FPD 核验"),
    ("probe", "引导选择渠道与探针"),
    ("runs", "查看或取消最近任务"),
    ("help", "快捷操作面板与帮助"),
];
pub(super) fn expand(s: &str) -> &str {
    match s {
        "q" => "quota",
        "u" => "usage",
        "s" => "status",
        "v" => "verify",
        "p" => "probe",
        "r" => "runs",
        _ => s,
    }
}
pub(super) fn known(s: &str) -> bool {
    let s = expand(s);
    MENU.iter().any(|v| v.0 == s) || matches!(s, "start" | "silence" | "confirm" | "cancel")
}
// Callback data maps onto the text commands, so both share the same checks.
pub(super) fn decode(c: &Settings, data: &str) -> Option<Vec<String>> {
    let parts: Vec<_> = data.split(':').collect();
    let channel = |i: &str| {
        c.allowed_channels
            .get(i.parse::<usize>().ok()?)
            .map(String::as_str)
    };
    let words = match parts[..] {
        [k @ ("q" | "u" | "s" | "v" | "p" | "r")] => vec![expand(k)],
        ["q", "r"] => vec!["quota", "refresh"],
        ["q", k @ ("5h" | "7d")] => vec!["quota", k],
        ["u", range @ ("24h" | "7d" | "30d")] => vec!["usage", range],
        ["ur", range @ ("24h" | "7d" | "30d")] => vec!["usage", "refresh", range],
        ["m", window, minutes] => vec!["silence", window, minutes],
        ["v", i] => vec!["verify", channel(i)?],
        ["p", i] => vec!["probe", channel(i)?],
        ["p", i, kind, tier] => vec!["probe", channel(i)?, kind, tier],
        ["ok", code] => vec!["confirm", code],
        ["no"] => vec!["confirm", "no"],
        ["cx", run] => vec!["cancel", run],
        _ => return None,
    };
    Some(words.into_iter().map(String::from).collect())
}
fn button(text: impl Into<String>, data: impl Into<String>) -> Value {
    json!({"text":text.into(),"callback_data":data.into()})
}
fn cancel_button(run: i64) -> Value {
    json!([[button(format!("⏹ 取消 #{run}"), format!("cx:{run}"))]])
}
fn quick_fpd(c: &Settings) -> bool {
    c.allow_probes
        && c.allowed_probes.contains(&Kind::Fpd)
        && c.allowed_tiers.contains(&Tier::Quick)
}
pub(super) fn menu(cfg: &ServerConfig) -> Value {
    let c = &cfg.notifications.telegram.commands;
    Value::Array(
        MENU.iter()
            .filter(|(k, _)| match *k {
                "usage" => cfg.new_api.enabled,
                "probe" | "runs" => c.allow_probes,
                "verify" => quick_fpd(c),
                _ => true,
            })
            .map(|(k, v)| json!({"command":k,"description":v}))
            .collect(),
    )
}
pub(super) struct Context<'a> {
    pub bot: &'a Bot,
    pub db: &'a Connection,
    pub user: i64,
    pub uid: i64,
}
fn budget(db: &Connection, cfg: &ServerConfig) -> Result<(u64, f64)> {
    let (t, c): (u64, f64) = db
        .query_row(
            "SELECT tokens,cost FROM probe_budget WHERE day=date('now')",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
        .unwrap_or_default();
    Ok((
        cfg.probes.daily_tokens.saturating_sub(t),
        (cfg.probes.daily_cost - c).max(0.),
    ))
}
fn policy(cfg: &ServerConfig, q: &Request) -> Option<bool> {
    let c = &cfg.notifications.telegram.commands;
    let channel = q.target(cfg).ok()?.channel?;
    (c.enabled
        && c.allow_probes
        && c.allowed_channels.contains(&q.channel)
        && c.allowed_probes.contains(&q.probe)
        && c.allowed_tiers.contains(&q.tier)
        && q.tier != Tier::Deep
        && q.probe != Kind::Suite
        && q.model.is_none()
        && q.context.is_none()
        && q.seed == 0
        && q.tokenizer
        && !q.canonical
        && (channel.free || c.allow_paid))
        .then_some(!channel.free || q.tier == Tier::Standard)
}
fn estimate(cfg: &ServerConfig, q: &Request) -> Result<Value> {
    let mut v = ProbeRunner::new(cfg, q)?.estimate();
    let t = q.target(cfg)?;
    v["route"] = json!(blake3::hash(t.url.as_bytes()).to_hex().as_str());
    v["paid"] = json!(!t.channel.unwrap().free);
    Ok(v)
}
pub(crate) fn approved(db: &Connection, cfg: &ServerConfig, id: i64, q: &Request) -> Result<bool> {
    let t = &cfg.notifications.telegram;
    let Some(needs) = policy(cfg, q) else {
        return Ok(false);
    };
    let row: Option<(i64, i64, String, String, bool)> = db
        .query_row(
            "SELECT bot_id,user_id,request_json,estimate_json,code_hash IS NOT NULL
            FROM telegram_commands
            WHERE run_id=?
            AND state='active'
            AND chat_id=user_id
            AND created_at>=unixepoch()-300",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?;
    let Some((bot, user, request, est, confirmed)) = row else {
        return Ok(false);
    };
    let current = std::env::var(&t.bot_token_env)
        .ok()
        .and_then(|s| s.split_once(':')?.0.parse::<i64>().ok());
    Ok(current == Some(bot)
        && authorized(t, user, user)
        && (!needs || confirmed)
        && request == serde_json::to_string(&json!(q))?
        && est == serde_json::to_string(&estimate(cfg, q)?)?)
}
fn short_time(v: &Value) -> String {
    v.as_str()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|t| {
            (t.to_utc() + chrono::TimeDelta::hours(8))
                .format("%m-%d %H:%M")
                .to_string()
        })
        .unwrap_or_else(|| "未知".into())
}
fn selected(w: &Value, kind: Option<&str>, channel: Option<&str>) -> bool {
    kind.is_none_or(|k| w["windowKind"] == k) && channel.is_none_or(|c| w["channelSlug"] == c)
}
pub(super) fn quota_reply(q: &Value, kind: Option<&str>, channel: Option<&str>) -> Reply {
    let text = render_quota(q, kind, channel);
    if q["enabled"] != true {
        return Reply::text(text);
    }
    let mut rows = vec![json!([
        button("🔄 刷新", "q:r"),
        button("5h", "q:5h"),
        button("7d", "q:7d"),
        button("全部", "q")
    ])];
    let windows: Vec<_> = q["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|w| w["stale"] != true && selected(w, kind, channel))
        .filter_map(|w| Some((w["id"].as_i64()?, w["silentUntil"].is_i64())))
        .take(3)
        .map(|(id, silent)| {
            if silent {
                button(format!("🔔 解除#{id}"), format!("m:{id}:0"))
            } else {
                button(format!("🔇 静默#{id} 1h"), format!("m:{id}:60"))
            }
        })
        .collect();
    if !windows.is_empty() {
        rows.push(json!(windows));
    }
    Reply::buttons(text, json!(rows))
}
pub(super) fn render_quota(q: &Value, kind: Option<&str>, channel: Option<&str>) -> String {
    if q["enabled"] != true {
        return "配额监控未开启".into();
    }
    let mut text = format!(
        "配额 · 北京时间 {} 更新 · 连续失败 {} 次",
        short_time(&q["poll"]["lastSuccess"]),
        q["poll"]["failures"].as_u64().unwrap_or(0)
    );
    let mut n = 0;
    for w in q["items"].as_array().into_iter().flatten() {
        if !selected(w, kind, channel) {
            continue;
        }
        n += 1;
        let flag = if w["stale"] == true {
            "⚪ 过期"
        } else if w["alerted"] == true {
            "🔴 告警"
        } else {
            "🟢 正常"
        };
        let slug = w["channelSlug"]
            .as_str()
            .filter(|s| {
                s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            })
            .unwrap_or("未映射");
        let _ = write!(
            text,
            "\n{flag} · 窗口 #{} · {slug} {}\n已用 {:.1}% · 剩余 {:.1}% · {} 秒前\n重置 {}",
            w["id"],
            w["windowKind"].as_str().unwrap_or("-"),
            w["usedPercent"].as_f64().unwrap_or_default(),
            w["remainingPercent"].as_f64().unwrap_or_default(),
            w["ageSeconds"],
            short_time(&w["resetsAt"])
        );
        if let Some(ts) = w["silentUntil"]
            .as_i64()
            .and_then(|s| chrono::DateTime::from_timestamp(s, 0))
        {
            let _ = write!(text, " · 静默至 {}", config::bjt(&ts.to_rfc3339()));
        }
        if text.len() > 14000 {
            break;
        }
    }
    if n == 0 {
        text.push_str("\n暂无匹配窗口")
    }
    let _ = write!(
        text,
        "\n告警 {:.1}% · 恢复 {:.1}%",
        q["thresholdPercent"].as_f64().unwrap_or(90.),
        q["recoverPercent"].as_f64().unwrap_or(85.)
    );
    text
}
fn compact(v: &Value) -> String {
    let n = v.as_f64().unwrap_or_default();
    for (size, unit) in [(1e9, "B"), (1e6, "M"), (1e3, "K")] {
        if n >= size {
            return format!("{:.2}{unit}", n / size);
        }
    }
    n.to_string()
}
pub(super) fn render_usage(v: &Value) -> Reply {
    let range = v["range"].as_str().unwrap_or("24h");
    if let Some(e) = v["error"].as_str() {
        return Reply::buttons(
            format!("New API 查询失败：{e}"),
            json!([[button("🔄 重试", format!("ur:{range}"))]]),
        );
    }
    let usd = |v: &Value| format!("${:.2}", v.as_f64().unwrap_or_default());
    let (account, total) = (&v["account"], &v["summary"]);
    let mut text = format!(
        "New API 用量（{range}）· 北京时间 {}\n余额 {} · 累计 {}\n今日 {} · 周期 {} · {} 次 · {} tok（缓存 {}）· {} RPM",
        short_time(&v["fetchedAt"]),
        usd(&account["balanceUsd"]),
        usd(&account["usedUsd"]),
        usd(&total["todayCostUsd"]),
        usd(&total["costUsd"]),
        total["requests"],
        compact(&total["tokens"]),
        compact(&total["cacheReadTokens"]),
        total["rpm"]
    );
    let rows = |key: &str| v[key].as_array().map(Vec::as_slice).unwrap_or_default();
    let (models, channels) = (rows("byModel"), rows("byChannel"));
    if !models.is_empty() {
        text.push_str("\n\n模型花费");
    }
    for m in models.iter().take(5) {
        let _ = write!(
            text,
            "\n• {} · {} · {}次",
            m["model"].as_str().unwrap_or("-"),
            usd(&m["costUsd"]),
            m["requests"]
        );
    }
    if !channels.is_empty() {
        text.push_str("\n\n渠道花费");
    }
    for c in channels.iter().take(8) {
        let flag = match c["status"].as_i64() {
            Some(1) => "🟢",
            Some(2) => "🟡",
            _ => "🔴",
        };
        let _ = write!(
            text,
            "\n{flag} {} · 周期 {} · 累计 {}",
            c["name"].as_str().unwrap_or("-"),
            usd(&c["periodCostUsd"]),
            usd(&c["totalUsedUsd"])
        );
    }
    Reply::buttons(
        text,
        json!([[
            button("24h", "u:24h"),
            button("7d", "u:7d"),
            button("30d", "u:30d"),
            button("🔄 刷新", format!("ur:{range}"))
        ]]),
    )
}
fn fingerprint(db: &Connection, cfg: &ServerConfig, id: i64) -> Result<Option<String>> {
    if !cfg.quota.enabled {
        return Ok(None);
    }
    let row: Option<(String, String, String, String)> = db
        .query_row(
            "SELECT key,provider,channel_slug,window_kind
            FROM quota_states
            WHERE rowid=?
            AND key IN (SELECT key
            FROM quota_current)
            AND unixepoch(updated_at)>=unixepoch()-?",
            params![id, cfg.quota.poll_seconds * 2 + 15],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    Ok(row
        .filter(|r| {
            cfg.quota.providers.is_empty()
                || cfg
                    .quota
                    .providers
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(&r.1))
        })
        .map(|r| {
            blake3::hash(json!(r).to_string().as_bytes())
                .to_hex()
                .to_string()
        }))
}
fn price(v: &Value) -> String {
    format!(
        "预计上限 {} tokens / 费用 {:.6} · {}",
        v["tokens"],
        v["cost"].as_f64().unwrap_or_default(),
        if v["externalFpd"] == true {
            "含外部行为核验预算"
        } else {
            "不含外部行为核验"
        }
    )
}
fn digest(bot: i64, user: i64, code: &str) -> String {
    static KEY: OnceLock<[u8; 32]> = OnceLock::new();
    blake3::keyed_hash(
        KEY.get_or_init(rand::random),
        format!("{bot}:{user}:{code}").as_bytes(),
    )
    .to_hex()
    .to_string()
}
impl Context<'_> {
    fn help(&self) -> Reply {
        let c = &self.bot.tg().commands;
        let mut text = String::from(
            "模型审计 · 点按钮即可操作，时间均为北京时间\n/quota [5h|7d] [渠道] · /quota refresh 刷新\n/status 状态与预算\n/silence 窗口编号 [分钟]（默认 60，0 解除，最长 1440）\n/confirm 六位码（60 秒内）",
        );
        let mut rows = vec![json!([
            button("📊 配额", "q"),
            button("🔄 刷新配额", "q:r"),
            button("📈 状态", "s")
        ])];
        if self.bot.cfg.new_api.enabled {
            text.push_str("\n/usage [24h|7d|30d] New API 用量（快捷 /u）· /usage refresh 刷新");
            rows.push(json!([button("💰 用量花费", "u:24h")]));
        }
        if c.allow_probes {
            text.push_str(
                "\n/verify [渠道] 快速核验\n/probe [渠道] [探针] [档位]\n/runs [编号] · /cancel [编号]\n付费或 standard 须确认；免费 quick 直接执行\n快捷 /q /s /v /p /r",
            );
            let mut row = vec![button("🧪 选择探针", "p"), button("📋 最近任务", "r")];
            if quick_fpd(c) {
                row.insert(0, button("🔍 快速核验", "v"));
            }
            rows.push(json!(row));
        } else {
            text.push_str("\n快捷 /q /s");
        }
        Reply::buttons(text, json!(rows))
    }
    fn options(&self, channel: &str) -> Vec<(Kind, Tier)> {
        let c = &self.bot.tg().commands;
        c.allowed_probes
            .iter()
            .flat_map(|k| [(*k, Tier::Quick), (*k, Tier::Standard)])
            .filter(|(k, t)| {
                serde_json::from_value(json!({"channel":channel,"probe":k,"tier":t}))
                    .is_ok_and(|q| policy(&self.bot.cfg, &q).is_some())
            })
            .collect()
    }
    fn label(&self, channel: &str) -> String {
        let aliases = &self.bot.tg().commands.aliases;
        let alias = aliases
            .iter()
            .find(|(_, v)| *v == channel)
            .map_or(String::new(), |(k, _)| format!("{k} / "));
        let free = self
            .bot
            .cfg
            .channels
            .iter()
            .any(|v| v.slug == channel && v.free);
        format!("{alias}{channel} · {}", if free { "免费" } else { "付费" })
    }
    fn pick_channel(&self, verify: bool) -> Reply {
        let (cmd, title) = if verify {
            ("v", "选择要快速核验的渠道，付费渠道须确认")
        } else {
            ("p", "选择要测试的渠道")
        };
        let rows: Vec<_> = self
            .bot
            .tg()
            .commands
            .allowed_channels
            .iter()
            .enumerate()
            .filter(|(_, ch)| {
                let options = self.options(ch);
                if verify {
                    options.contains(&(Kind::Fpd, Tier::Quick))
                } else {
                    !options.is_empty()
                }
            })
            .take(50)
            .map(|(i, ch)| json!([button(self.label(ch), format!("{cmd}:{i}"))]))
            .collect();
        if rows.is_empty() {
            return Reply::text("暂无已授权的渠道");
        }
        Reply::buttons(title, json!(rows))
    }
    fn pick_probe(&self, ch: &str) -> Reply {
        let ch = self.channel(ch);
        let options = self.options(ch);
        let index = self
            .bot
            .tg()
            .commands
            .allowed_channels
            .iter()
            .position(|v| v == ch);
        let Some(i) = index.filter(|_| !options.is_empty()) else {
            return Reply::text("该渠道、探针或档位未获授权");
        };
        let rows: Vec<_> = options
            .chunk_by(|a, b| a.0 == b.0)
            .map(|row| {
                row.iter()
                    .map(|(k, t)| {
                        let (k, t) = (json!(k), json!(t));
                        let (k, t) = (k.as_str().unwrap(), t.as_str().unwrap());
                        button(format!("{k} · {t}"), format!("p:{i}:{k}:{t}"))
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        Reply::buttons(format!("{}\n选择探针与档位", self.label(ch)), json!(rows))
    }
    fn active(&self) -> Result<Option<i64>> {
        Ok(self
            .db
            .query_row(
                "SELECT r.id
            FROM telegram_commands c
            JOIN probe_runs r ON r.id=c.run_id
            WHERE c.bot_id=?
            AND c.user_id=?
            AND c.state='active'
            AND json_extract(r.payload,'$.status') IN ('QUEUED','RUNNING')
            ORDER BY r.id DESC
            LIMIT 1",
                params![self.bot.id, self.user],
                |r| r.get(0),
            )
            .optional()?)
    }
    fn runs(&self, run: Option<i64>) -> Result<Reply> {
        let text = summary(self.db, self.bot.id, self.user, run)?;
        Ok(match self.active()? {
            Some(n) if run.is_none_or(|r| r == n) => Reply::buttons(text, cancel_button(n)),
            _ => Reply::text(text),
        })
    }
    fn channel<'a>(&'a self, s: &'a str) -> &'a str {
        self.bot.tg().commands.aliases.get(s).map_or(s, |v| v)
    }
    pub(super) fn execute(&self, words: &[&str]) -> Result<Reply> {
        let cfg = &self.bot.cfg;
        let id = self.bot.id;
        let db = self.db;
        match words {
            ["status"] => {
                let (tokens, cost) = budget(db, cfg)?;
                let q = quota::list(db, cfg)?;
                let items = q["items"].as_array().map(Vec::as_slice).unwrap_or_default();
                let stale = items.iter().filter(|v| v["stale"] == true).count();
                let m = crate::web::metrics(db, None)?;
                let active:i64=db.query_row("SELECT count(*) FROM telegram_commands WHERE bot_id=? AND user_id=? AND state='active'",params![id,self.user],|r|r.get(0))?;
                Ok(Reply::text(format!(
                    "配额有效 {} / 过期 {stale} · 最近成功 {}\n写入丢弃 {} · 待发告警 {} · 本人任务 {active}\n今日剩余 {tokens} tokens / 费用 {cost:.4}（北京时间 08:00 重置）",
                    items.len() - stale,
                    short_time(&q["poll"]["lastSuccess"]),
                    super::WRITER.get().map_or(0, |w| w.total()),
                    m["pending"]
                )))
            }
            ["quota", "refresh"] => {
                if !cfg.quota.enabled {
                    return Ok(Reply::text("配额监控未开启"));
                }
                if db.query_row(
                    "SELECT EXISTS(SELECT 1
            FROM telegram_commands
            WHERE bot_id=?
            AND action='refresh'
            AND (state='refresh' OR created_at>unixepoch()-60))",
                    [id],
                    |r| r.get::<_, bool>(0),
                )? {
                    return Ok(Reply::text(
                        "刷新已合并或处于 60 秒冷却，请用 /quota 查看结果",
                    ));
                }
                db.execute(
                    "UPDATE telegram_commands
            SET action='refresh',state='refresh'
            WHERE bot_id=?
            AND update_id=?",
                    params![id, self.uid],
                )?;
                Ok(Reply::text("已安排刷新，将按正常规则触发或恢复配额告警。"))
            }
            ["quota", args @ ..] => {
                let (kind, ch) = match args {
                    [] => (None, None),
                    [k @ ("5h" | "7d")] => (Some(*k), None),
                    [s] => (None, Some(self.channel(s))),
                    [k @ ("5h" | "7d"), s] => (Some(*k), Some(self.channel(s))),
                    _ => return Ok(Reply::text("用法 /quota [5h|7d] [渠道]")),
                };
                Ok(quota_reply(&quota::list(db, cfg)?, kind, ch))
            }
            ["usage", args @ ..] => match args {
                [] => self.usage("24h", false),
                ["refresh"] => self.usage("24h", true),
                ["refresh", range] => self.usage(range, true),
                [range] => self.usage(range, false),
                _ => self.usage("", false),
            },
            ["silence", window] => self.silence(window, "60"),
            ["silence", window, minutes] => self.silence(window, minutes),
            ["probe"] => Ok(self.pick_channel(false)),
            ["probe", ch] => Ok(self.pick_probe(ch)),
            ["probe", ch, k] => self.probe(ch, k, "quick"),
            ["probe", ch, k, t] => self.probe(ch, k, t),
            ["verify"] => Ok(self.pick_channel(true)),
            ["verify", ch] => self.probe(ch, "fpd", "quick"),
            ["confirm", "no"] => Ok(Reply::text(if self.expire()? > 0 {
                "已取消操作"
            } else {
                "没有待确认的操作"
            })),
            ["confirm", code] => self.confirm(code),
            ["runs"] => self.runs(None),
            ["cancel"] => {
                let Some(run) = self.active()? else {
                    return Ok(Reply::text("暂无运行中的任务"));
                };
                scheduler::cancel_in_tx(db, run)?;
                self.runs(Some(run))
            }
            [cmd @ ("runs" | "cancel"), raw] => {
                let Ok(run) = raw.trim_start_matches('#').parse::<i64>() else {
                    return Ok(Reply::text("请输入有效任务编号"));
                };
                if *cmd == "cancel"
                    && db.query_row(
                        "SELECT EXISTS(SELECT 1
            FROM telegram_commands
            WHERE bot_id=?
            AND user_id=?
            AND run_id=?
            AND state='active')",
                        params![id, self.user, run],
                        |r| r.get::<_, bool>(0),
                    )?
                {
                    scheduler::cancel_in_tx(db, run)?;
                }
                self.runs(Some(run))
            }
            _ => Ok(self.help()),
        }
    }
    fn usage(&self, range: &str, refresh: bool) -> Result<Reply> {
        let cfg = &self.bot.cfg;
        let id = self.bot.id;
        if !cfg.new_api.enabled {
            return Ok(Reply::text("New API 集成未开启"));
        }
        let Ok(range) = newapi::parse_range(Some(range)) else {
            return Ok(Reply::text("用法 /usage [24h|7d|30d] 或 /usage refresh"));
        };
        if !refresh && let Some(v) = newapi::cached_overview(cfg, range) {
            return Ok(render_usage(&v));
        }
        if self.db.query_row(
            "SELECT EXISTS(SELECT 1
            FROM telegram_commands
            WHERE bot_id=?
            AND action='usage_refresh'
            AND (state='refresh' OR created_at>unixepoch()-15))",
            [id],
            |r| r.get::<_, bool>(0),
        )? {
            return Ok(Reply::text(
                "New API 刷新进行中或处于 15 秒冷却，请稍后再试",
            ));
        }
        self.db.execute(
            "UPDATE telegram_commands
            SET action='usage_refresh',state='refresh',scope=?
            WHERE bot_id=?
            AND update_id=?",
            params![range, id, self.uid],
        )?;
        Ok(Reply::text("正在拉取 New API 最新用量，请稍候…"))
    }
    fn silence(&self, window: &str, minutes: &str) -> Result<Reply> {
        if let (Ok(w), Ok(m)) = (
            window.trim_start_matches('#').parse::<i64>(),
            minutes.parse::<u32>(),
        ) && m <= 1440
            && let Some(fp) = fingerprint(self.db, &self.bot.cfg, w)?
        {
            let label = if m == 0 {
                "解除静默".into()
            } else {
                format!("静默 {m} 分钟")
            };
            return self.preview(
                json!({"window":w,"minutes":m,"mapping":fp}),
                Value::Null,
                format!("窗口 #{w} · {label}"),
            );
        }
        Ok(Reply::text("请用 /quota 核对有效窗口编号，分钟范围 0–1440"))
    }
    fn expire(&self) -> Result<usize> {
        Ok(self.db.execute(
            "UPDATE telegram_commands
            SET state='expired'
            WHERE bot_id=?
            AND user_id=?
            AND state='waiting'",
            params![self.bot.id, self.user],
        )?)
    }
    fn preview(&self, request: Value, est: Value, label: String) -> Result<Reply> {
        let id = self.bot.id;
        let code = format!("{:06}", rand::random_range(0..1_000_000));
        let hash = digest(id, self.user, &code);
        self.expire()?;
        self.db.execute(
            "UPDATE telegram_commands
            SET state='waiting',request_json=?,estimate_json=?,code_hash=?,expires_at=unixepoch()+60
            WHERE bot_id=?
            AND update_id=?",
            params![request.to_string(), est.to_string(), hash, id, self.uid],
        )?;
        Ok(Reply::buttons(
            format!("{label}\n60 秒内发送 /confirm {code}，之前的确认码已失效。"),
            json!([[
                button("✅ 一键确认", format!("ok:{code}")),
                button("❌ 取消", "no")
            ]]),
        ))
    }
    fn confirm(&self, code: &str) -> Result<Reply> {
        let id = self.bot.id;
        let db = self.db;
        let hash = digest(id, self.user, code);
        let err = Reply::text("确认码无效或已过期，请重新发起");
        if let Some(run) = db
            .query_row(
                "SELECT run_id
            FROM telegram_commands
            WHERE bot_id=?
            AND user_id=?
            AND code_hash=?
            AND run_id IS NOT NULL
            AND expires_at>unixepoch()",
                params![id, self.user, hash],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
        {
            return Ok(Reply::text(format!("任务已提交 #{run}")));
        }
        let row = db
            .query_row(
                "SELECT update_id,request_json,estimate_json,code_hash
            FROM telegram_commands
            WHERE bot_id=?
            AND user_id=?
            AND state='waiting'
            AND expires_at>unixepoch()",
                params![id, self.user],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                },
            )
            .optional()?;
        let Some((uid, raw, estimate, saved)) = row else {
            return Ok(err);
        };
        if hash != saved {
            db.execute(
                "UPDATE telegram_commands
            SET attempts=attempts+1,state=CASE WHEN attempts>=2 THEN 'expired' ELSE state END
            WHERE bot_id=?
            AND update_id=?",
                params![id, uid],
            )?;
            return Ok(err);
        }
        db.execute(
            "UPDATE telegram_commands SET state='done' WHERE bot_id=? AND update_id=?",
            params![id, uid],
        )?;
        let v: Value = serde_json::from_str(&raw)?;
        if let Some(w) = v["window"].as_i64() {
            if fingerprint(db, &self.bot.cfg, w)?.is_none_or(|s| s != v["mapping"]) {
                return Ok(Reply::text("账号或窗口已变化，请重新查询"));
            }
            let m = serde_json::from_value(v["minutes"].clone())?;
            quota::silence(db, w, m)?;
            return Ok(Reply::text(if m == 0 {
                format!("窗口 #{w} 已解除静默")
            } else {
                format!("窗口 #{w} 已静默 {m} 分钟")
            }));
        }
        self.submit(serde_json::from_value(v)?, Some((uid, estimate)))
    }
    fn probe(&self, ch: &str, k: &str, t: &str) -> Result<Reply> {
        let Ok(q) = serde_json::from_value(json!({"channel":self.channel(ch),"probe":k,"tier":t}))
        else {
            return Ok(Reply::text("探针类型或档位无效，请用 /probe 选择"));
        };
        self.submit(q, None)
    }
    fn submit(&self, q: Request, confirmation: Option<(i64, String)>) -> Result<Reply> {
        let db = self.db;
        let id = self.bot.id;
        let cfg = &self.bot.cfg;
        let c = &self.bot.tg().commands;
        let Some(needs) = policy(cfg, &q) else {
            return Ok(Reply::text("该渠道、探针或档位未获授权"));
        };
        let scope = scheduler::scope(&q.channel, &q.target(cfg)?.model, q.probe);
        if let Some(run) = db
            .query_row(
                "SELECT run_id
            FROM telegram_commands
            WHERE bot_id=?
            AND user_id=?
            AND run_id IS NOT NULL
            AND (state='active' OR (scope=?
            AND created_at>unixepoch()-?))
            ORDER BY created_at DESC
            LIMIT 1",
                params![id, self.user, scope, c.cooldown_seconds],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
        {
            return Ok(Reply::text(format!(
                "任务 #{run} 仍在执行或冷却中，请用 /runs {run}"
            )));
        }
        if db.query_row(
            "SELECT count(*) FROM telegram_commands WHERE bot_id=? AND state='active'",
            [id],
            |r| r.get::<_, i64>(0),
        )? >= 2
        {
            return Ok(Reply::text("测试队列已满"));
        }
        let est = estimate(cfg, &q)?;
        let (tokens, cost) = budget(db, cfg)?;
        if est["tokens"].as_u64().is_none_or(|n| n > tokens)
            || est["cost"]
                .as_f64()
                .is_none_or(|n| n > cost || n <= 0. && est["paid"] == true)
        {
            return Ok(Reply::text("预算不足或缺少定价，未提交"));
        }
        let label = format!(
            "{} · {} · {} · {}\n{}",
            q.channel,
            json!(q.probe).as_str().unwrap(),
            json!(q.tier).as_str().unwrap(),
            if est["paid"] == true {
                "付费"
            } else {
                "免费"
            },
            price(&est)
        );
        let uid = match confirmation {
            Some((uid, old)) if old == serde_json::to_string(&est)? => uid,
            Some(_) => return Ok(Reply::text("渠道或估算已改变，请重新确认")),
            None if needs => return self.preview(json!(q), est, label),
            None => self.uid,
        };
        let run = scheduler::enqueue(db, cfg, &q, "telegram")?;
        db.execute("UPDATE telegram_commands
            SET state='active',request_json=?,estimate_json=?,scope=?,run_id=?,created_at=unixepoch()
            WHERE bot_id=?
            AND update_id=?",params![json!(q).to_string(),est.to_string(),scope,run,id,uid])?;
        Ok(Reply::buttons(
            format!(
                "已排队 #{run} · {label}\n执行前复核预算。查看 /runs {run}　取消 /cancel {run}"
            ),
            cancel_button(run),
        ))
    }
}
pub(super) fn summary(db: &Connection, bot: i64, user: i64, run: Option<i64>) -> Result<String> {
    let rows = storage::values(
        db,
        "SELECT json_object('id',r.id,'duration',unixepoch(json_extract(payload,'$.finishedAt'))-unixepoch(r.ts),'channel',r.channel_slug,
            'probe',json_extract(payload,'$.probe'),
            'tier',json_extract(payload,'$.tier'),
            'status',json_extract(payload,'$.status'),
            'score',json_extract(payload,'$.score'),
            'input',json_extract(payload,'$.usage.input'),
            'output',json_extract(payload,'$.usage.output'),
            'cost',json_extract(payload,'$.cost'),
            'behavior',json_extract(payload,'$.results[0].details.behavioral'))
            FROM telegram_commands c
            JOIN probe_runs r ON c.run_id=r.id
            WHERE c.bot_id=?1
            AND c.user_id=?2
            AND c.chat_id=?2
            AND (?3 IS NULL OR r.id=?3)
            ORDER BY r.id DESC
            LIMIT 5",
        params![bot, user, run],
    )?;
    let mut out = String::new();
    for v in rows {
        let status = match v["status"].as_str().unwrap_or("") {
            "QUEUED" => "排队中",
            "RUNNING" => "运行中",
            "CANCELLING" => "正在取消，已产生用量仍会结算",
            "CANCELLED" => "已取消",
            "PASS" => "已通过",
            "DEGRADED" => "降级",
            "FAIL" => "未通过",
            "INCONCLUSIVE" => "结论不足",
            "SKIPPED_BUDGET" => "预算不足",
            "SKIPPED_COOLDOWN" => "冷却中",
            _ => "执行失败或中断",
        };
        let _ = writeln!(
            out,
            "#{} · {} {} {} · {status}",
            v["id"],
            v["channel"].as_str().unwrap_or("-"),
            v["probe"].as_str().unwrap_or("-"),
            v["tier"].as_str().unwrap_or("-")
        );
        if v["probe"] == "fpd"
            && !matches!(
                v["status"].as_str(),
                Some("QUEUED" | "RUNNING" | "CANCELLING")
            )
        {
            let _ = writeln!(
                out,
                "行为核验{}",
                match v["behavior"].as_str() {
                    Some("SuspectedSwap") => "疑似替换",
                    Some("Consistent") => "一致",
                    Some("Inconclusive") => "已执行，结论不足",
                    Some("TIMEOUT") => "超时",
                    Some("ERROR") => "调用失败",
                    _ => "未执行",
                }
            );
        }
        if let Some(seconds) = v["duration"].as_i64() {
            let _ = write!(out, "耗时 {} 秒 · ", seconds.max(0));
        }
        if let Some(n) = v["score"].as_u64() {
            let _ = write!(out, "评分 {n}/100 · ");
        }
        if let Some(cost) = v["cost"].as_f64() {
            let _ = writeln!(
                out,
                "计账 {} tokens / 费用 {cost:.6}",
                v["input"].as_u64().unwrap_or(0) + v["output"].as_u64().unwrap_or(0)
            );
        } else {
            out.push_str("暂无结算数据\n")
        }
    }
    if out.is_empty() {
        out = "暂无本人任务".into()
    }
    Ok(out)
}
