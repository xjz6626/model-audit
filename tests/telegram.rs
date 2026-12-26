use axum::{
    Json, Router,
    extract::Request,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use rusqlite::Connection;
use serde_json::{Value, json};
use std::{
    fs,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{net::TcpListener, time::sleep};

#[derive(Default)]
struct Fake {
    menu: Value,
    sets: usize,
    offsets: Vec<i64>,
    updates: Vec<Value>,
    messages: Vec<String>,
    markups: Vec<Value>,
    answered: Vec<String>,
    poll_error: u16,
    refresh: usize,
    probes: usize,
    webhook: bool,
    fail_send: bool,
    slow: bool,
}
type Shared = Arc<Mutex<Fake>>;
fn msg(id: i64, text: &str) -> Value {
    json!({"update_id":id,"message":{"date":chrono::Utc::now().timestamp(),"chat":{"id":42,"type":"private"},"from":{"id":42,"is_bot":false},"text":text,"entities":[{"type":"bot_command","offset":0,"length":text.split_whitespace().next().unwrap().len()}]}})
}
fn tap(id: i64, data: &str) -> Value {
    json!({"update_id":id,"callback_query":{"id":format!("cb{id}"),"from":{"id":42,"is_bot":false},"message":{"date":chrono::Utc::now().timestamp(),"chat":{"id":42,"type":"private"}},"data":data}})
}
async fn handler(req: Request, m: Shared) -> Response {
    let path = req.uri().path().to_owned();
    let method = path.split('/').next_back().unwrap();
    if method == "quotas" {
        m.lock().unwrap().refresh += 1;
        return Json(json!({"data":[{"provider":"codex","user":"private@example.org","windows":[{"name":"5 hours","used":45.0},{"name":"7 days","used":20.0}]}]})).into_response();
    }
    if method == "responses" {
        let slow = {
            let mut s = m.lock().unwrap();
            s.probes += 1;
            s.slow
        };
        if slow {
            sleep(Duration::from_secs(4)).await
        }
        return Json(json!({"model":"gpt-6","output_text":"red","usage":{"input_tokens":30,"output_tokens":1}})).into_response();
    }
    let v: Value =
        serde_json::from_slice(&axum::body::to_bytes(req.into_body(), 32768).await.unwrap())
            .unwrap();
    let mut f = m.lock().unwrap();
    let result = match method {
        "getMe" => json!({"id":101,"username":"AuditBot"}),
        "getWebhookInfo" => json!({"url":if f.webhook{"https://example.invalid"}else{""}}),
        "getMyCommands" => f.menu.clone(),
        "setMyCommands" => {
            assert_eq!(v["scope"], json!({"type":"chat","chat_id":42}));
            f.sets += 1;
            f.menu = v["commands"].clone();
            json!(true)
        }
        "getUpdates" => {
            let offset = v["offset"].as_i64().unwrap_or(0);
            f.offsets.push(offset);
            assert_eq!(v["allowed_updates"], json!(["message", "callback_query"]));
            if f.poll_error != 0 {
                let code = f.poll_error;
                return (
                    StatusCode::from_u16(code).unwrap(),
                    Json(json!({"ok":false,"error_code":code,"parameters":{"retry_after":2}})),
                )
                    .into_response();
            }
            if offset == -1 {
                assert_eq!(v["limit"], 1);
                json!([msg(9, "/probe free fpd")])
            } else {
                assert_eq!(v["timeout"], 25);
                json!(
                    f.updates
                        .iter()
                        .filter(|u| u["update_id"].as_i64().unwrap() >= offset)
                        .take(10)
                        .collect::<Vec<_>>()
                )
            }
        }
        "sendMessage" => {
            if f.fail_send {
                return StatusCode::BAD_GATEWAY.into_response();
            }
            let s = v["text"].as_str().unwrap().to_owned();
            assert!(!s.contains("private@example.org"));
            f.messages.push(s);
            f.markups.push(v["reply_markup"].clone());
            json!({"message_id":f.messages.len()})
        }
        "answerCallbackQuery" => {
            f.answered
                .push(v["callback_query_id"].as_str().unwrap().to_owned());
            json!(true)
        }
        _ => panic!("unexpected API"),
    };
    Json(json!({"ok":true,"result":result})).into_response()
}
struct App {
    root: tempfile::TempDir,
    child: Option<Child>,
    mock: Shared,
}
impl Drop for App {
    fn drop(&mut self) {
        self.stop()
    }
}
impl App {
    fn stop(&mut self) {
        if let Some(mut c) = self.child.take() {
            c.kill().unwrap();
            c.wait().unwrap();
        }
    }
    fn boot(&mut self) {
        self.child = Some(
            Command::new(env!("CARGO_BIN_EXE_model-audit"))
                .arg("serve")
                .env("TELEGRAM_BOT_TOKEN", "101:mock-token")
                .env("MODEL_AUDIT_API_KEY", "fixture")
                .env("NO_PROXY", "127.0.0.1")
                .current_dir(self.root.path())
                .stdout(Stdio::null())
                .spawn()
                .unwrap(),
        );
    }
    fn db(&self) -> Connection {
        Connection::open(self.root.path().join("data/model-audit.sqlite3")).unwrap()
    }
    async fn wait(&self, f: impl Fn(&Fake) -> bool) {
        for _ in 0..300 {
            if f(&self.mock.lock().unwrap()) {
                return;
            }
            sleep(Duration::from_millis(50)).await
        }
        let s = self.mock.lock().unwrap();
        panic!("timeout {:?} {:?}", s.offsets, s.messages)
    }
    async fn new(error: u16, webhook: bool) -> Self {
        let mock = Arc::new(Mutex::new(Fake {
            menu: json!([]),
            poll_error: error,
            webhook,
            ..Default::default()
        }));
        let m = mock.clone();
        let app = Router::new().fallback(move |req: Request| handler(req, m.clone()));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        fs::create_dir(&data).unwrap();
        let cfg = json!({"listenPort":0,"admin":{"enabled":false},"downstream":{"enabled":false},"upstream":url,"quota":{"enabled":true,"pollSeconds":3600,"sourceUrl":format!("{url}/quotas")},"channels":[{"slug":"free","model":"gpt-6","free":true,"upstream":url},{"slug":"paid","model":"gpt-6","upstream":url}],"notify":{"telegram":{"enabled":true,"apiBase":url,"chatId":"42","commands":{"enabled":true,"registerMenu":true,"allowProbes":true,"allowPaid":true,"allowedChannels":["free","paid"],"allowedTiers":["quick","standard"],"allowedProbes":["fpd","ladder","cache","niah","billing","pelican","fidelity"],"aliases":{"mc":"paid"}}}}});
        fs::write(data.join("config.json"), cfg.to_string()).unwrap();
        let mut a = Self {
            root,
            child: None,
            mock,
        };
        a.boot();
        a
    }
    fn push(&self, id: i64, text: &str) {
        self.mock.lock().unwrap().updates.push(msg(id, text))
    }
    async fn confirmation(&self, n: usize) -> String {
        self.wait(|f| {
            f.messages
                .iter()
                .filter(|s| s.contains("60 秒内发送 /confirm"))
                .count()
                >= n
        })
        .await;
        let f = self.mock.lock().unwrap();
        let s = f
            .messages
            .iter()
            .rev()
            .find(|s| s.contains("60 秒内发送 /confirm"))
            .unwrap();
        format!("/confirm {}", &s.split_once("/confirm ").unwrap().1[..6])
    }
}
#[tokio::test]
async fn scoped_menu_first_start_refresh_silence_and_restart() {
    let mut a = App::new(0, false).await;
    a.wait(|f| f.refresh == 1 && f.offsets.contains(&10)).await;
    {
        let mut f = a.mock.lock().unwrap();
        assert_eq!(f.menu.as_array().unwrap().len(), 7);
        assert_eq!(f.probes, 0);
        let mut other = msg(10, "/verify free");
        other["message"]["from"]["id"] = json!(9);
        f.updates.push(other);
    }
    a.push(11, "/quota@AuditBot");
    a.push(12, "/quota refresh");
    a.push(13, "/quota refresh");
    a.wait(|f| f.messages.len() >= 4).await;
    {
        let f = a.mock.lock().unwrap();
        assert_eq!(f.refresh, 2);
        assert!(f.messages[0].contains("5h") && f.messages[0].contains("7d"));
        assert!(f.messages.iter().any(|s| s.contains("冷却")));
    }
    a.push(14, "/silence 1 30");
    let c = a.confirmation(1).await;
    a.push(15, &c);
    a.wait(|f| f.messages.iter().any(|s| s.contains("已静默")))
        .await;
    a.push(16, "/silence 1 0");
    let c = a.confirmation(2).await;
    a.push(17, &c);
    a.wait(|f| {
        f.messages
            .iter()
            .any(|s| s.contains("解除静默") && s.contains("已解除"))
            && f.offsets.contains(&18)
    })
    .await;
    a.stop();
    a.mock.lock().unwrap().offsets.clear();
    a.boot();
    a.wait(|f| !f.offsets.is_empty()).await;
    let f = a.mock.lock().unwrap();
    assert_eq!(f.offsets[0], 18);
    assert_eq!(f.sets, 1);
    assert_eq!(f.probes, 0);
}
#[tokio::test]
async fn paid_confirmation_replay_budget_and_final_receipt() {
    let a = App::new(0, false).await;
    a.push(10, "/verify mc");
    let code = a.confirmation(1).await;
    assert_eq!(a.mock.lock().unwrap().probes, 0);
    a.push(11, &code);
    a.push(12, &code);
    a.push(13, "/runs 1");
    a.wait(|f| f.probes > 0 && f.messages.iter().any(|s| s.contains("计账")))
        .await;
    let db = a.db();
    assert_eq!(
        db.query_row("SELECT count(*) FROM probe_runs", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert!(
        db.query_row("SELECT tokens FROM probe_budget", [], |r| r
            .get::<_, i64>(0))
            .unwrap()
            > 0
    );
    let f = a.mock.lock().unwrap();
    let queued = f
        .messages
        .iter()
        .position(|s| s.contains("已排队"))
        .unwrap();
    let summary = f.messages.iter().position(|s| s.contains("计账")).unwrap();
    assert!(queued < summary, "{:?}", f.messages);
    assert!(f.messages.iter().any(|s| s.contains("行为核验未执行")));
}
#[tokio::test]
async fn button_confirmation_runs_probe_and_answers_callback() {
    let a = App::new(0, false).await;
    a.push(10, "/verify mc");
    let ok = a.confirmation(1).await.replace("/confirm ", "ok:");
    {
        let mut f = a.mock.lock().unwrap();
        assert_eq!(f.probes, 0);
        let row = &f.markups[0]["inline_keyboard"][0];
        assert_eq!(row[0]["callback_data"], ok);
        assert_eq!(row[1]["callback_data"], "no");
        f.updates.push(tap(11, &ok));
    }
    a.wait(|f| !f.answered.is_empty() && f.messages.iter().any(|s| s.contains("计账")))
        .await;
    let f = a.mock.lock().unwrap();
    assert!(f.probes > 0);
    assert_eq!(f.answered, ["cb11"]);
    let queued = f
        .messages
        .iter()
        .position(|s| s.contains("已排队"))
        .unwrap();
    assert_eq!(
        f.markups[queued]["inline_keyboard"][0][0]["callback_data"],
        "cx:1"
    );
}
#[tokio::test]
async fn cancel_without_id_stops_active_run() {
    let a = App::new(0, false).await;
    a.mock.lock().unwrap().slow = true;
    a.push(10, "/probe free ladder");
    a.wait(|f| f.probes > 0).await;
    a.push(11, "/cancel");
    a.wait(|f| f.messages.iter().any(|s| s.contains("已取消")))
        .await;
    assert_eq!(a.mock.lock().unwrap().probes, 1);
    assert_eq!(
        a.db()
            .query_row(
                "SELECT json_extract(payload,'$.status') FROM probe_runs WHERE id=1",
                [],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        "CANCELLED"
    );
}
#[tokio::test]
async fn running_cancel_and_retry_after_restart() {
    let mut a = App::new(0, false).await;
    {
        let mut f = a.mock.lock().unwrap();
        f.slow = true;
        f.fail_send = true;
    }
    a.push(10, "/probe free ladder");
    a.wait(|f| f.probes > 0).await;
    a.push(11, "/cancel 1");
    a.wait(|f| f.offsets.contains(&12)).await;
    sleep(Duration::from_millis(1150)).await;
    a.stop();
    a.mock.lock().unwrap().fail_send = false;
    a.boot();
    a.wait(|f| f.messages.iter().any(|s| s.contains("已取消")))
        .await;
    assert_eq!(a.mock.lock().unwrap().probes, 1);
}
#[tokio::test]
async fn webhook_blocks_polling_and_http_backoff() {
    let a = App::new(0, true).await;
    a.wait(|f| f.refresh > 0).await;
    sleep(Duration::from_millis(400)).await;
    assert!(a.mock.lock().unwrap().offsets.is_empty());
    assert_eq!(a.mock.lock().unwrap().sets, 0);
    for status in [401, 409, 429, 500] {
        let b = App::new(status, false).await;
        b.wait(|f| !f.offsets.is_empty()).await;
        sleep(Duration::from_millis(500)).await;
        assert_eq!(b.mock.lock().unwrap().offsets.len(), 1);
        if status == 500 || status == 429 {
            b.mock.lock().unwrap().poll_error = 0;
            b.wait(|f| f.offsets.contains(&10)).await;
        }
    }
}
#[tokio::test]
async fn standard_needs_confirmation_and_revoked_queue_never_runs() {
    let mut a = App::new(0, false).await;
    let guard = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(a.root.path().join("data/.probe.lock"))
        .unwrap();
    guard.lock().unwrap();
    a.push(10, "/probe free niah standard");
    let c = a.confirmation(1).await;
    assert_eq!(
        a.db()
            .query_row("SELECT count(*) FROM probe_runs", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    a.push(11, &c);
    a.wait(|f| f.messages.iter().any(|s| s.contains("已排队")))
        .await;
    a.stop();
    let path = a.root.path().join("data/config.json");
    let mut cfg: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    cfg["notify"]["telegram"]["commands"]["allowedTiers"] = json!(["quick"]);
    fs::write(path, cfg.to_string()).unwrap();
    drop(guard);
    a.boot();
    a.wait(|f| f.messages.iter().any(|s| s.contains("已取消")))
        .await;
    assert_eq!(a.mock.lock().unwrap().probes, 0);
}
