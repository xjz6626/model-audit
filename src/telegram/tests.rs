use super::*;
use crate::config;
use rusqlite::{Connection, params};
fn settings() -> Value {
    json!({"channels":[{"slug":"paid","model":"gpt-6","upstream":"http://localhost:99"},{"slug":"free","model":"gpt-6","free":true,"upstream":"http://localhost:99"}],"quota":{"enabled":true},"notify":{"telegram":{"enabled":true,"chatId":"6000000011","commands":{"enabled":true,"allowProbes":true,"allowPaid":true,"allowedChannels":["paid","free"],"aliases":{"mc":"paid","ma":"free"},"allowedTiers":["quick","standard"],"allowedProbes":["fpd","ladder","pelican","cache","billing","fidelity","niah"]}}}})
}
const USER: i64 = 6000000011;
fn fixture() -> (Bot, Connection) {
    let cfg = config::parse_config(&settings().to_string()).unwrap();
    let mut db = Connection::open_in_memory().unwrap();
    storage::init(&mut db, &cfg).unwrap();
    (
        Bot {
            id: 11,
            name: "TestBot".into(),
            base: "".into(),
            http: notify::client(None).unwrap(),
            cfg: Arc::new(cfg),
        },
        db,
    )
}
fn update(id: i64, text: &str) -> Value {
    json!({"update_id":id,"message":{"date":now(),"from":{"id":USER,"is_bot":false},"chat":{"type":"private","id":USER},"text":text,"entities":[{"offset":0,"length":text.split_whitespace().next().unwrap().encode_utf16().count(),"type":"bot_command"}]}})
}
fn tap(id: i64, data: &str) -> Value {
    json!({"update_id":id,"callback_query":{"id":format!("cb{id}"),"from":{"id":USER,"is_bot":false},"message":{"date":now(),"chat":{"type":"private","id":USER}},"data":data}})
}
fn respond(bot: &Bot, db: &Connection, v: Value) -> String {
    let key = format!("cmd:{}", v["update_id"]);
    store::dispatch(db, bot, &serde_json::from_value(v).unwrap()).unwrap();
    db.query_row(
        "SELECT body FROM telegram_replies WHERE dedup_key=?",
        [key],
        |r| r.get(0),
    )
    .unwrap()
}
fn call(bot: &Bot, db: &Connection, id: i64, text: &str) -> String {
    respond(bot, db, update(id, text))
}
fn press(bot: &Bot, db: &Connection, id: i64, data: &str) -> String {
    respond(bot, db, tap(id, data))
}
fn buttons(db: &Connection, id: i64) -> Vec<String> {
    let raw: Option<String> = db
        .query_row(
            "SELECT markup FROM telegram_replies WHERE dedup_key=?",
            [format!("cmd:{id}")],
            |r| r.get(0),
        )
        .unwrap();
    let markup: Value = raw.map_or(Value::Null, |s| serde_json::from_str(&s).unwrap());
    markup["inline_keyboard"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|row| row.as_array().unwrap())
        .map(|b| b["callback_data"].as_str().unwrap().to_owned())
        .collect()
}
fn quota_window(db: &Connection) {
    db.execute_batch("INSERT INTO quota_states VALUES('k','codex','private','paid','hidden@example.com','5h','hidden',0,50,50,NULL,NULL,datetime('now'));INSERT INTO quota_current VALUES('k');").unwrap();
}
fn code(s: &str) -> String {
    format!("/confirm {}", &s.split_once("/confirm ").unwrap().1[..6])
}
fn count(db: &Connection) -> i64 {
    db.query_row("SELECT count(*) FROM probe_runs", [], |r| r.get(0))
        .unwrap()
}
#[test]
fn strict_permissions_and_ignored_updates() {
    let (bot, db) = fixture();
    assert!(authorized(bot.tg(), USER, USER));
    assert!(!authorized(bot.tg(), USER, 1));
    for (ptr, value) in [
        ("/from/id", json!(42)),
        ("/chat/type", json!("group")),
        ("/from/is_bot", json!(true)),
        ("/entities/0/offset", json!(1)),
        ("/date", json!(now() - 301)),
        ("/entities/0/length", json!(1)),
    ] {
        let mut v = update(1, "/help");
        *v["message"].pointer_mut(ptr).unwrap() = value;
        store::dispatch(&db, &bot, &serde_json::from_value(v).unwrap()).unwrap();
    }
    for k in ["via_bot", "sender_chat", "forward_origin"] {
        let mut v = update(1, "/help");
        v["message"][k] = json!({});
        store::dispatch(&db, &bot, &serde_json::from_value(v).unwrap()).unwrap()
    }
    store::dispatch(
        &db,
        &bot,
        &serde_json::from_value(update(1, "/help@other")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM telegram_replies", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert!(call(&bot, &db, 2, "/HELP@TestBot").contains("/quota"));
    for (key, val) in [
        ("allowedChatIds", json!([-1])),
        ("allowedTiers", json!(["deep"])),
        ("allowedProbes", json!(["suite"])),
        ("allowedChannels", json!(["fake"])),
        ("aliases", json!({"paid":"free"})),
        ("cooldownSeconds", json!(0)),
    ] {
        let mut s = settings();
        s["notify"]["telegram"]["commands"][key] = val;
        assert!(config::parse_config(&s.to_string()).is_err());
    }
}
#[test]
fn all_probes_paid_or_standard_confirmed_only() {
    for kind in [
        "fpd", "ladder", "cache", "pelican", "billing", "niah", "fidelity",
    ] {
        for (channel, tier) in [
            ("mc", "quick"),
            ("ma", "standard"),
            ("mc", "standard"),
            ("ma", "quick"),
        ] {
            let (bot, db) = fixture();
            let result = call(&bot, &db, 1, &format!("/probe {channel} {kind} {tier}"));
            if channel == "ma" && tier == "quick" {
                assert!(result.contains("已排队"));
            } else {
                assert_eq!(count(&db), 0);
                assert!(
                    result.contains("tokens") && result.contains("外部行为核验"),
                    "{result}"
                );
                let c = code(&result);
                assert!(call(&bot, &db, 2, &c).contains("已排队"));
                assert!(call(&bot, &db, 3, &c).contains("已提交"));
            }
            assert_eq!(count(&db), 1);
            assert!(call(&bot, &db, 4, "/runs").contains("排队中"));
            assert!(call(&bot, &db, 5, "/cancel 1").contains("已取消"));
            store::reconcile(&db, &bot).unwrap();
            store::reconcile(&db, &bot).unwrap();
            assert_eq!(
                db.query_row(
                    "SELECT count(*) FROM telegram_replies WHERE dedup_key LIKE 'run:%'",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
                1
            );
            assert!(call(&bot, &db, 6, &format!("/probe {channel} {kind}")).contains("冷却"));
        }
    }
}
#[test]
fn confirmation_expiry_wrong_codes_and_price_change() {
    let (mut bot, db) = fixture();
    let c = code(&call(&bot, &db, 1, "/verify mc"));
    for id in 2..=4 {
        call(&bot, &db, id, "/confirm bad");
    }
    assert!(call(&bot, &db, 5, &c).contains("无效"));
    let c = code(&call(&bot, &db, 6, "/probe ma cache standard"));
    db.execute("UPDATE telegram_commands SET expires_at=unixepoch()-1", [])
        .unwrap();
    assert!(call(&bot, &db, 7, &c).contains("过期"));
    let c = code(&call(&bot, &db, 8, "/verify mc"));
    Arc::make_mut(&mut bot.cfg).probes.input_per_million += 1.;
    assert!(call(&bot, &db, 9, &c).contains("改变"));
    assert_eq!(count(&db), 0);
}
#[test]
fn constrained_inputs_and_budget() {
    let (mut bot, db) = fixture();
    for (i, s) in [
        "/probe ma suite",
        "/probe ma fpd deep",
        "/probe ma fpd quick x",
        "/probe front fpd",
        "/probe http://foo fpd",
    ]
    .iter()
    .enumerate()
    {
        call(&bot, &db, i as i64, s);
    }
    Arc::make_mut(&mut bot.cfg)
        .notifications
        .telegram
        .commands
        .allow_paid = false;
    assert!(call(&bot, &db, 6, "/verify mc").contains("未获授权"));
    Arc::make_mut(&mut bot.cfg).probes.daily_tokens = 1;
    assert!(call(&bot, &db, 7, "/verify ma").contains("预算不足"));
    assert_eq!(count(&db), 0);
}
#[test]
fn silence_checks_current_mapping_and_releases() {
    let (bot, db) = fixture();
    quota_window(&db);
    let view = call(&bot, &db, 1, "/quota 5h mc");
    assert!(view.contains("#1") && !view.contains("hidden"));
    let c = code(&call(&bot, &db, 2, "/silence 1 60"));
    db.execute("UPDATE quota_states SET channel_slug='free'", [])
        .unwrap();
    assert!(call(&bot, &db, 3, &c).contains("变化"));
    for (id, m) in [(4, 1440), (6, 0)] {
        let c = code(&call(&bot, &db, id, &format!("/silence 1 {m}")));
        assert!(call(&bot, &db, id + 1, &c).contains("静默"));
        assert_eq!(
            db.query_row(
                "SELECT until_epoch>unixepoch() FROM quota_silence",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap(),
            m != 0
        );
    }
    assert!(!call(&bot, &db, 8, "/silence 1 1441").contains("/confirm"));
}
#[test]
fn legacy_schema_reinit_and_foreign_task_protection() {
    let (bot, mut db) = fixture();
    db.execute_batch("DROP TABLE telegram_commands;DROP TABLE telegram_replies;DROP TABLE telegram_bot_state;INSERT INTO probe_runs(id,source,payload) VALUES(55,'active','{\"status\":\"QUEUED\"}');").unwrap();
    for _ in 0..2 {
        storage::init(&mut db, &bot.cfg).unwrap()
    }
    assert!(call(&bot, &db, 1, "/cancel 55").contains("暂无"));
    assert_eq!(count(&db), 1);
    db.execute("INSERT INTO telegram_commands(bot_id,update_id,chat_id,user_id,action,created_at,state,run_id) VALUES(11,9,3,3,'probe',0,'active',55)",params![]).unwrap();
    assert!(call(&bot, &db, 2, "/runs 55").contains("暂无"));
    storage::prune(&mut db, 1, 1).unwrap();
    assert_eq!(count(&db), 1);
}
#[test]
fn backoff_limits_oversize_and_modes() {
    for (code, wait) in [(401, 300), (409, 300), (429, 17), (500, 8), (0, 8)] {
        assert_eq!(Failure(code, 17).wait(3).as_secs(), wait)
    }
    assert_eq!(
        oversize_id(br#"{"ok":true,"result":[{"update_id":123,"message":{}"#),
        Some(123)
    );
    assert_eq!(oversize_id(br#"{"nested":{"update_id":123,"a":1}}"#), None);
    let text = store::bounded(&"中文🦀".repeat(2000));
    assert!(text.encode_utf16().count() <= 3500 && text.ends_with("筛选"));
    let (bot, _) = fixture();
    let mut t = bot.tg().clone();
    for (mode, expected) in [
        (None, "中文<&_"),
        (Some("HTML"), "中文&lt;&amp;_"),
        (Some("MarkdownV2"), "中文<&\\_"),
    ] {
        t.parse_mode = mode.map(String::from);
        assert_eq!(t.message(&json!(USER), "中文<&_".into())["text"], expected);
    }
}
#[test]
fn atomic_cursor_rollback_replay_and_week_reset() -> Result<()> {
    let (bot, mut db) = fixture();
    db.execute_batch("INSERT INTO telegram_bot_state VALUES(11,100,unixepoch());CREATE TRIGGER simulate_failure BEFORE INSERT ON telegram_replies WHEN NEW.dedup_key='cmd:100' BEGIN SELECT RAISE(ABORT,'failure'); END;")?;
    let record = |id, text| serde_json::from_value(update(id, text)).unwrap();
    let failing = || vec![record(100, "/probe ma fpd"), record(101, "/status")];
    store::commit_updates(&mut db, &bot, failing())?;
    // The failed update leaves nothing behind, while the next one is processed.
    assert_eq!(count(&db), 0);
    for (sql, expected) in [
        ("SELECT next_offset FROM telegram_bot_state", 102),
        ("SELECT count(*) FROM scheduled_jobs", 0),
        ("SELECT sum(update_id) FROM telegram_commands", 101),
        ("SELECT count(*) FROM telegram_replies", 1),
    ] {
        assert_eq!(
            db.query_row(sql, [], |r| r.get::<_, i64>(0))?,
            expected,
            "{sql}"
        );
    }
    db.execute_batch("DROP TRIGGER simulate_failure;")?;
    store::commit_updates(&mut db, &bot, failing())?;
    assert_eq!(count(&db), 0);
    for _ in 0..2 {
        store::commit_updates(&mut db, &bot, vec![record(102, "/probe ma fpd")])?;
    }
    assert_eq!(count(&db), 1);
    db.execute_batch("UPDATE telegram_bot_state SET last_update_at=unixepoch()-604801")?;
    store::commit_updates(
        &mut db,
        &bot,
        vec![serde_json::from_value(update(5, "/status"))?],
    )?;
    assert_eq!(
        db.query_row("SELECT next_offset FROM telegram_bot_state", [], |r| r
            .get::<_, i64>(0))?,
        6
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM telegram_replies", [], |r| r
            .get::<_, i64>(0))?,
        3
    );
    Ok(())
}
#[test]
fn button_confirm_and_cancel() {
    let (bot, db) = fixture();
    assert!(press(&bot, &db, 1, "no").contains("没有待确认"));
    let text = call(&bot, &db, 2, "/verify mc");
    let ok = code(&text).replace("/confirm ", "ok:");
    assert_eq!(buttons(&db, 2), [ok.as_str(), "no"]);
    assert!(press(&bot, &db, 3, "no").contains("已取消操作"));
    assert!(press(&bot, &db, 4, &ok).contains("无效"));
    assert_eq!(count(&db), 0);
    call(&bot, &db, 5, "/verify mc");
    let ok = buttons(&db, 5).remove(0);
    assert!(press(&bot, &db, 6, &ok).contains("已排队"));
    assert_eq!(buttons(&db, 6), ["cx:1"]);
    assert!(press(&bot, &db, 7, &ok).contains("已提交"));
    assert_eq!(count(&db), 1);
    assert!(press(&bot, &db, 8, "cx:1").contains("已取消"));
}
#[test]
fn guided_pickers() {
    let (bot, db) = fixture();
    call(&bot, &db, 1, "/verify");
    press(&bot, &db, 2, "v");
    call(&bot, &db, 3, "/probe");
    press(&bot, &db, 4, "p");
    for (id, cmd) in [(1, "v"), (2, "v"), (3, "p"), (4, "p")] {
        assert_eq!(buttons(&db, id), [format!("{cmd}:0"), format!("{cmd}:1")]);
    }
    assert!(press(&bot, &db, 5, "p:1").contains("ma / free"));
    let options = buttons(&db, 5);
    assert_eq!(options.len(), 14);
    assert!(options.contains(&"p:1:cache:quick".into()));
    call(&bot, &db, 6, "/probe ma");
    assert_eq!(buttons(&db, 6), options);
    assert!(press(&bot, &db, 7, "p:0:cache:quick").contains("/confirm"));
    assert_eq!(count(&db), 0);
    assert!(press(&bot, &db, 8, "p:1:cache:quick").contains("已排队"));
    call(&bot, &db, 9, "/cancel");
    store::reconcile(&db, &bot).unwrap();
    assert!(press(&bot, &db, 10, "v:1").contains("free · fpd · quick"));
    assert_eq!(count(&db), 2);
}
#[test]
fn ignored_button_taps() {
    let (bot, db) = fixture();
    for (ptr, value) in [
        ("/from/id", json!(42)),
        ("/from/is_bot", json!(true)),
        ("/message/chat/type", json!("group")),
        ("/message/date", json!(now() - 301)),
        ("/message", Value::Null),
        ("/data", json!("v:9")),
        ("/data", json!("verify")),
    ] {
        let mut v = tap(1, "v:1");
        *v["callback_query"].pointer_mut(ptr).unwrap() = value;
        store::dispatch(&db, &bot, &serde_json::from_value(v).unwrap()).unwrap();
    }
    assert_eq!(
        db.query_row("SELECT count(*) FROM telegram_commands", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    // Panels that only open a picker outlive the probe buttons.
    let mut v = tap(1, "v");
    v["callback_query"]["message"]["date"] = json!(now() - 301);
    assert!(respond(&bot, &db, v).contains("快速核验"));
}
#[test]
fn short_aliases_and_default_silence() {
    let (bot, db) = fixture();
    for (id, alias, expected) in [
        (1, "/q", "暂无匹配窗口"),
        (2, "/s", "今日剩余"),
        (3, "/v", "快速核验的渠道"),
        (4, "/p", "测试的渠道"),
        (5, "/r", "暂无本人任务"),
    ] {
        assert!(call(&bot, &db, id, alias).contains(expected), "{alias}");
    }
    quota_window(&db);
    assert!(call(&bot, &db, 6, "/silence 1").contains("静默 60 分钟"));
    let ok = buttons(&db, 6).remove(0);
    assert!(press(&bot, &db, 7, &ok).contains("已静默 60 分钟"));
    let left: i64 = db
        .query_row(
            "SELECT until_epoch-unixepoch() FROM quota_silence",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!((3590..=3600).contains(&left));
    call(&bot, &db, 8, "/quota 5h");
    assert!(buttons(&db, 8).contains(&"m:1:0".into()));
    assert!(press(&bot, &db, 9, "m:1:0").contains("解除静默"));
}
#[test]
fn cancel_defaults_to_latest_own_run() {
    let (bot, db) = fixture();
    for (run, user) in [(55, USER), (56, USER), (57, 3)] {
        db.execute(
            "INSERT INTO probe_runs(id,source,payload) VALUES(?,'active','{\"status\":\"QUEUED\"}')",
            [run],
        )
        .unwrap();
        db.execute("INSERT INTO telegram_commands(bot_id,update_id,chat_id,user_id,action,created_at,state,run_id) VALUES(11,?1,?2,?2,'probe',0,'active',?1)",params![run,user]).unwrap();
    }
    for (id, run) in [(1, 56), (2, 55)] {
        let text = call(&bot, &db, id, "/cancel");
        assert!(text.contains(&format!("#{run} ")) && text.contains("已取消"));
    }
    assert!(call(&bot, &db, 3, "/cancel").contains("暂无运行中的任务"));
    assert_eq!(
        db.query_row(
            "SELECT json_extract(payload,'$.status') FROM probe_runs WHERE id=57",
            [],
            |r| r.get::<_, String>(0)
        )
        .unwrap(),
        "QUEUED"
    );
}
#[test]
fn reconcile_orphaned_command() {
    let (bot, db) = fixture();
    call(&bot, &db, 1, "/probe ma fpd");
    db.execute_batch("DELETE FROM scheduled_jobs;DELETE FROM probe_runs;")
        .unwrap();
    for _ in 0..2 {
        store::reconcile(&db, &bot).unwrap();
    }
    let (state, body): (String, String) = db
        .query_row(
            "SELECT c.state,r.body FROM telegram_commands c JOIN telegram_replies r ON r.dedup_key='run:'||c.update_id",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        (state.as_str(), body.as_str()),
        ("finished", "任务记录已过期")
    );
}
#[test]
fn api_base_validation() {
    for (base, valid) in [
        ("https://api.telegram.org", true),
        ("http://127.0.0.1:8081", true),
        ("http://localhost:8081", true),
        ("http://[::1]:8081", true),
        ("http://api.telegram.org", false),
        ("http://192.168.1.2:8081", false),
        ("https://api.telegram.org?x=1", false),
        ("https://user@api.telegram.org", false),
        ("https://user:pass@api.telegram.org", false),
    ] {
        let mut s = settings();
        s["notify"]["telegram"]["apiBase"] = json!(base);
        assert_eq!(
            config::parse_config(&s.to_string()).is_ok(),
            valid,
            "{base}"
        );
    }
}
#[test]
fn rate_limit_and_unavailable_quota() {
    let (bot, db) = fixture();
    assert!(call(&bot, &db, 1, "/quota").contains("暂无匹配"));
    for i in 2..=10 {
        call(&bot, &db, i, "/status");
    }
    store::dispatch(
        &db,
        &bot,
        &serde_json::from_value(update(11, "/probe ma cache")).unwrap(),
    )
    .unwrap();
    assert_eq!(count(&db), 0);
    let q = json!({"enabled":true,"items":[{"stale":true,"channelSlug":"example","windowKind":"7d","usedPercent":99,"account":"hidden"}]});
    let text = commands::render_quota(&q, None, None);
    assert!(text.contains("过期") && text.contains("重置 未知") && !text.contains("hidden"));
}
fn refresh_job(db: &Connection, id: i64) -> (String, String, Option<String>) {
    db.query_row(
        "SELECT action,state,scope FROM telegram_commands WHERE update_id=?",
        [id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .unwrap()
}
#[test]
fn usage_visibility_follows_new_api() {
    let (mut bot, db) = fixture();
    let names = |bot: &Bot| -> Vec<String> {
        let menu = commands::menu(&bot.cfg);
        let rows = menu.as_array().unwrap().iter();
        rows.map(|v| v["command"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(
        names(&bot),
        ["quota", "status", "verify", "probe", "runs", "help"]
    );
    for (id, text) in [(1, "/usage"), (2, "/u refresh")] {
        assert_eq!(call(&bot, &db, id, text), "New API 集成未开启");
    }
    assert_eq!(press(&bot, &db, 3, "ur:24h"), "New API 集成未开启");
    call(&bot, &db, 4, "/help");
    assert!(!buttons(&db, 4).contains(&"u:24h".into()));

    Arc::make_mut(&mut bot.cfg).new_api.enabled = true;
    assert_eq!(names(&bot).len(), 7);
    assert!(names(&bot).contains(&"usage".into()));
    assert!(call(&bot, &db, 5, "/start").contains("/usage"));
    assert!(buttons(&db, 5).contains(&"u:24h".into()));
}
#[test]
fn usage_schedules_refresh_with_own_cooldown() {
    let (mut bot, db) = fixture();
    Arc::make_mut(&mut bot.cfg).new_api.enabled = true;
    let job = |range: &str| {
        (
            "usage_refresh".to_owned(),
            "refresh".to_owned(),
            Some(range.to_owned()),
        )
    };
    assert!(call(&bot, &db, 1, "/usage 90d").contains("用法"));
    assert!(call(&bot, &db, 2, "/quota refresh").contains("已安排刷新"));
    assert!(press(&bot, &db, 3, "u:7d").contains("正在拉取"));
    assert_eq!(refresh_job(&db, 3), job("7d"));
    assert!(press(&bot, &db, 4, "ur:24h").contains("冷却"));
    db.execute(
        "UPDATE telegram_commands SET state='finished' WHERE update_id=3",
        [],
    )
    .unwrap();
    assert!(call(&bot, &db, 5, "/u refresh").contains("冷却"));
    db.execute(
        "UPDATE telegram_commands SET created_at=created_at-16 WHERE update_id=3",
        [],
    )
    .unwrap();
    assert!(press(&bot, &db, 6, "ur:24h").contains("正在拉取"));
    assert_eq!(refresh_job(&db, 6), job("24h"));

    // Usage panels stay tappable for a day. Unknown ranges are ignored.
    for (id, data, age) in [(7, "u:7d", 86401), (8, "u:90d", 0), (9, "ur", 0)] {
        let mut v = tap(id, data);
        v["callback_query"]["message"]["date"] = json!(now() - age);
        store::dispatch(&db, &bot, &serde_json::from_value(v).unwrap()).unwrap();
    }
    let last: i64 = db
        .query_row("SELECT max(update_id) FROM telegram_commands", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(last, 6);
    let mut v = tap(10, "u");
    v["callback_query"]["message"]["date"] = json!(now() - 3600);
    assert!(respond(&bot, &db, v).contains("冷却"));
}
#[test]
fn usage_rendering() {
    let models: Vec<_> = (1..=6)
        .map(|i| json!({"model":format!("model-{i}"),"totalTokens":45600,"requests":i}))
        .collect();
    let channels: Vec<_> = (1..=9)
        .map(|i| json!({"name":format!("ch-{i}"),"status":i,"periodTokens":789,"periodRequests":12}))
        .collect();
    let v = json!({
        "enabled":true,"range":"7d","fetchedAt":"2026-12-26T04:00:00Z",
        "summary":{"todayTotalTokens":45600,"todayRequests":7,"totalTokens":1239167,"requests":321,
            "tokens":1234567,"cacheReadTokens":4500,"cacheCreationTokens":100,"rpm":3,"tpm":2500},
        "byModel":models,"byChannel":channels
    });
    let r = commands::render_usage(&v);
    for part in [
        "New API Token 用量（7d）· 北京时间 12-26 12:00\n",
        "\n今日 45.6K tok（7 次）· 周期 1.2M tok（321 次）\n",
        "\n常规 1.2M · 缓存读 4.5K · 缓存写 100 · 3 RPM / 2.5K TPM",
        "\n• model-5 · 45.6K tok · 5次",
        "\n🟢 ch-1 · 789 tok · 12次",
        "\n🟡 ch-2 ",
        "\n🔴 ch-3 ",
        "\n🔴 ch-8 ",
    ] {
        assert!(r.text.contains(part), "{part}: {}", r.text);
    }
    for part in ["model-6", "ch-9", "$", "余额", "花费"] {
        assert!(!r.text.contains(part), "{part}: {}", r.text);
    }
    let row = &r.markup.unwrap()["inline_keyboard"][0];
    for (i, data) in ["u:24h", "u:7d", "u:30d", "ur:7d"].iter().enumerate() {
        assert_eq!(row[i]["callback_data"], *data);
    }

    let r = commands::render_usage(&json!({"enabled":true,"range":"30d","error":"HTTP 500"}));
    assert_eq!(r.text, "New API 查询失败：HTTP 500");
    assert_eq!(
        r.markup.unwrap()["inline_keyboard"],
        json!([[{"text":"🔄 重试","callback_data":"ur:30d"}]])
    );
}
