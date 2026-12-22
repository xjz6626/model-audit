use axum::{
    Json, Router,
    extract::Request,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use reqwest::Client;
use rusqlite::Connection;
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::net::TcpListener;

struct Server {
    child: Child,
    root: tempfile::TempDir,
    url: String,
    admin: String,
    downstream: String,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }
}

async fn start(up: &str, separate: bool, notify: bool) -> Server {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    fs::create_dir(&data).unwrap();
    let cfg = json!({
        "listenPort":0,"upstream":format!("{up}/front"),
        "admin":{"enabled":true,"listenPort":0,"bearerToken":"local-test"},
        "downstream":{"enabled":separate,"listenPort":0},
        "channels":[
            {"slug":"a","upstream":format!("{up}/a"),"free":true,"allowedAliases":["gpt-6-luna"]},
            {"slug":"b","upstream":format!("{up}/b"),"newApiChannelId":5},
            {"slug":"offline","upstream":"http://127.0.0.1:0"}
        ],
        "notifications":{"telegram":{"enabled":notify,"chatId":"42","apiBase":up,"parseMode":"HTML"},
                         "webhook":{"enabled":notify,"url":format!("{up}/hook")}}
    });
    fs::write(data.join("config.json"), cfg.to_string()).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_model-audit"))
        .arg("serve")
        .current_dir(root.path())
        .env("TELEGRAM_BOT_TOKEN", "fixture")
        .env("NO_PROXY", "127.0.0.1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert!(line.contains("listening"));
    let url = line.split_whitespace().nth(2).unwrap().to_string();
    let mut reader = BufReader::new(child.stderr.take().unwrap());
    let mut address = || {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        line.split_whitespace().nth(1).unwrap().to_string()
    };
    let downstream = if separate { address() } else { url.clone() };
    let admin = address();
    // Drain diagnostics while the child is running.
    std::thread::spawn(move || std::io::copy(&mut reader, &mut std::io::stderr()).unwrap());
    Server {
        child,
        root,
        url,
        admin,
        downstream,
    }
}
fn client() -> Client {
    Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(4))
        .build()
        .unwrap()
}
type Received = Arc<Mutex<Vec<(String, Value)>>>;
async fn mock(req: Request, received: Received) -> Response {
    let path = req.uri().path().to_string();
    if path == "/botfixture/sendMessage" || path == "/hook" {
        let body =
            serde_json::from_slice(&axum::body::to_bytes(req.into_body(), 8192).await.unwrap())
                .unwrap();
        let mut list = received.lock().unwrap();
        let first = path.starts_with("/bot") && !list.iter().any(|(p, _)| *p == path);
        list.push((path, body));
        if first {
            return StatusCode::TOO_MANY_REQUESTS.into_response();
        }
        return Json(json!({"ok":true})).into_response();
    }
    if path.ends_with("/error") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":{"type":"private_type","message":"private upstream body"}})),
        )
            .into_response();
    }
    if path.ends_with("/huge") {
        return "x".repeat(300000).into_response();
    }
    if path.ends_with("/sse") {
        return (
            [("Content-Type", "text/event-stream")],
            format!("data: {}\n\n", "x".repeat(68000)),
        )
            .into_response();
    }
    if path.ends_with("/redirect") {
        return (StatusCode::FOUND, [("location", "/front/v1/responses")]).into_response();
    }
    let model = if path.starts_with("/front/") {
        "gpt-6.3-astra"
    } else {
        "gpt-6-luna"
    };
    Json(json!({"model":model,"id":path,"status":"completed","output":[{"type":"message","content":[{"text":"ok"}]}],"usage":{"output_tokens":2}})).into_response()
}
async fn upstream() -> (String, Received) {
    let list = Received::default();
    let clone = list.clone();
    let app = Router::new().fallback(move |req| mock(req, clone.clone()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, list)
}
async fn ask(url: &str, route: &str) -> reqwest::Response {
    client()
        .post(format!("{url}{route}/v1/responses"))
        .json(&json!({"model":"gpt-6.3-astra"}))
        .send()
        .await
        .unwrap()
}
impl Server {
    async fn api(&self, path: &str, body: Option<Value>) -> Value {
        let url = format!("{}/api/v3/{path}", self.admin);
        let request = if let Some(b) = body {
            client().post(url).json(&b)
        } else {
            client().get(url)
        };
        request
            .bearer_auth("local-test")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap()
    }
    async fn wait(&self, count: u64) {
        tokio::time::timeout(Duration::from_secs(4), async {
            while self.api("metrics", None).await["audits"] != count {
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn listener_isolation_limits_and_admin_api() {
    let (up, _) = upstream().await;
    for separate in [false, true] {
        let s = start(&up, separate, false).await;
        for (host, route, base) in [
            (&s.url, "", "front"),
            (&s.downstream, "/u/a", "a"),
            (&s.downstream, "/u/b", "b"),
        ] {
            let v = ask(host, route).await.json::<Value>().await.unwrap();
            assert_eq!(v["id"], format!("/{base}/v1/responses"));
        }
        assert_eq!(ask(&s.downstream, "/u/nope").await.status(), 404);
        if separate {
            assert_eq!(ask(&s.url, "/u/a").await.status(), 404);
            assert_eq!(ask(&s.downstream, "").await.status(), 404);
        }
        assert_eq!(ask(&s.downstream, "/u/offline").await.status(), 502);
        for (path, status, len) in [
            ("huge", 200, 300000),
            ("sse", 200, 68008),
            ("error", 400, 0),
            ("redirect", 302, 0),
        ] {
            let resp = Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap()
                .get(format!("{}/v1/responses/{path}", s.url))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), status);
            let raw = resp.bytes().await.unwrap();
            if len > 0 {
                assert_eq!(raw.len(), len);
            }
        }
        s.wait(8).await;
        for path in ["/", "/app.js", "/style.css"] {
            assert!(
                !client()
                    .get(format!("{}{path}", s.admin))
                    .send()
                    .await
                    .unwrap()
                    .text()
                    .await
                    .unwrap()
                    .is_empty()
            );
        }
        let health = format!("{}/api/v3/health", s.admin);
        assert_eq!(client().get(&health).send().await.unwrap().status(), 401);
        assert_eq!(
            client()
                .get(&health)
                .bearer_auth("local-test")
                .header("Origin", "http://foreign.example")
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        assert_eq!(s.api("health", None).await["ok"], true);
        assert_eq!(s.api("channels", None).await.as_array().unwrap().len(), 4);
        assert_eq!(s.api("channels/a", None).await["requests"], 1);
        assert_eq!(s.api("channels/b/scores", None).await[0]["score"], 29);
        let audits = s.api("audits", None).await;
        let rows = audits.as_array().unwrap();
        assert!(!audits.to_string().contains("private"));
        assert_eq!(rows.iter().filter(|v| v["parseCapped"] == true).count(), 2);
        assert!(
            rows.iter()
                .any(|v| v["source"] == "front" && v["completed"] == true)
        );
        assert!(
            rows.iter()
                .any(|v| v["channelSlug"] == "a" && v["alerts"] == json!([]))
        );
        assert!(
            rows.iter()
                .any(|v| v["channelSlug"] == "offline" && v["errorSchema"] == "connection_failure")
        );
        let b = s.api("baselines", None).await;
        assert_eq!(b["live"].as_array().unwrap().len(), 2);
        let id = s
            .api(
                "baselines/freeze",
                Some(json!({"bucket":b["live"][0]["bucket"]})),
            )
            .await["id"]
            .clone();
        assert_eq!(
            s.api(&format!("baselines/{id}/activate"), Some(json!({})))
                .await["active"],
            true
        );
        let incidents = s.api("incidents", None).await;
        assert_eq!(incidents[0]["channelSlug"], "b");
        assert_eq!(
            s.api(
                &format!("incidents/{}/ack", incidents[0]["id"]),
                Some(json!({}))
            )
            .await["acked"],
            true
        );
    }
}

#[tokio::test]
async fn telegram_webhook_dedup_and_retry() {
    let (up, list) = upstream().await;
    let s = start(&up, false, true).await;
    for _ in 0..3 {
        ask(&s.url, "/u/b").await.bytes().await.unwrap();
    }
    s.wait(3).await;
    let db = Connection::open(s.root.path().join("data/model-audit.sqlite3")).unwrap();
    let wait = async |count| {
        tokio::time::timeout(Duration::from_secs(6), async {
            while list.lock().unwrap().len() < count {
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .unwrap();
    };
    wait(2).await;
    assert_eq!(
        db.query_row("SELECT count(*) FROM notification_outbox", [], |r| r
            .get::<_, usize>(0))
            .unwrap(),
        2
    );
    let (attempts,delay):(i64,i64)=db.query_row("SELECT attempts,next_attempt-created_at FROM notification_outbox WHERE destination='telegram'",[],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
    assert_eq!(attempts, 1);
    assert!((30..=33).contains(&delay));
    db.execute(
        "UPDATE notification_outbox SET next_attempt=0 WHERE destination='telegram'",
        [],
    )
    .unwrap();
    wait(3).await;
    let result = tokio::process::Command::new(env!("CARGO_BIN_EXE_model-audit"))
        .current_dir(s.root.path())
        .args(["notify", "test"])
        .env("TELEGRAM_BOT_TOKEN", "fixture")
        .output()
        .await
        .unwrap();
    assert!(result.status.success(), "{:?}", result.stderr);
    let messages = list.lock().unwrap();
    assert_eq!(messages.len(), 4);
    assert_eq!(messages[0].0, "/botfixture/sendMessage");
    let body = &messages[0].1;
    assert_eq!(body["chat_id"], "42");
    assert_eq!(body["parse_mode"], "HTML");
    assert!(body["text"].as_str().unwrap().contains("MODEL_MISMATCH"));
    assert_eq!(messages[1].0, "/hook");
    assert_eq!(messages[1].1["channelSlug"], "b");
    assert_eq!(messages[2].1, *body);
    assert!(
        messages[3].1["text"]
            .as_str()
            .unwrap()
            .contains("delivery test")
    );
}

#[tokio::test]
async fn sqlite_write_lock_does_not_stall_forwarding() {
    let (up, _) = upstream().await;
    let server = start(&up, false, false).await;
    let db = Connection::open(server.root.path().join("data/model-audit.sqlite3")).unwrap();
    db.execute_batch("BEGIN IMMEDIATE").unwrap();
    ask(&server.url, "").await.bytes().await.unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    let resp = tokio::time::timeout(Duration::from_secs(1), async {
        ask(&server.url, "/u/a").await.bytes().await.unwrap()
    })
    .await
    .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&resp).unwrap()["model"],
        "gpt-6-luna"
    );
    db.execute_batch("COMMIT").unwrap();
    server.wait(2).await;
}

#[tokio::test]
async fn quota_5h_7d_alert_and_recovery_end_to_end() {
    let state = Arc::new(Mutex::new((50.0_f64, 20.0_f64)));
    let delivered = Received::default();
    let st = state.clone();
    let del = delivered.clone();
    let app = Router::new().fallback(move |req: Request| {
        let st = st.clone();
        let del = del.clone();
        async move {
            let path = req.uri().path().to_string();
            if path == "/v1/magpie/quotas" {
                let (u5, u7) = *st.lock().unwrap();
                return Json(json!({
                    "object": "list",
                    "data": [{
                        "provider": "codex",
                        "name": "ChatGPT",
                        "user": "tester@example.com",
                        "windows": [
                            {"name": "5 hours", "used": u5, "remaining": 100.0 - u5, "resetsAt": "2026-12-22T18:00:00Z"},
                            {"name": "7 days", "used": u7, "remaining": 100.0 - u7, "resetsAt": "2026-12-28T18:00:00Z"}
                        ]
                    }]
                }))
                .into_response();
            }
            if path == "/botfixture/sendMessage" {
                let body = serde_json::from_slice(
                    &axum::body::to_bytes(req.into_body(), 8192).await.unwrap(),
                )
                .unwrap();
                del.lock().unwrap().push((path, body));
                return Json(json!({"ok": true})).into_response();
            }
            StatusCode::NOT_FOUND.into_response()
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    fs::create_dir(&data).unwrap();
    let cfg = json!({
        "listenPort": 0,
        "upstream": format!("{mock_url}/front"),
        "admin": {"enabled": true, "listenPort": 0, "bearerToken": "local-test"},
        "channels": [{"slug": "magpie-codex", "upstream": mock_url, "model": "codex/gpt-6.3-astra"}],
        "quota": {
            "enabled": true,
            "sourceUrl": format!("{mock_url}/v1/magpie/quotas"),
            "pollSeconds": 3600,
            "thresholdPercent": 90.0,
            "recoverPercent": 85.0,
            "providers": []
        },
        "notify": {
            "telegram": {"enabled": true, "chatId": "42", "apiBase": mock_url}
        }
    });
    fs::write(data.join("config.json"), cfg.to_string()).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_model-audit"))
        .arg("serve")
        .current_dir(root.path())
        .env("TELEGRAM_BOT_TOKEN", "fixture")
        .env("NO_PROXY", "127.0.0.1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let url = line.split_whitespace().nth(2).unwrap().to_string();
    let mut reader = BufReader::new(child.stderr.take().unwrap());
    line.clear();
    reader.read_line(&mut line).unwrap();
    let admin = line.split_whitespace().nth(1).unwrap().to_string();
    std::thread::spawn(move || std::io::copy(&mut reader, &mut std::io::stderr()).unwrap());
    let s = Server {
        child,
        root,
        url: url.clone(),
        admin,
        downstream: url,
    };

    let wait_msg = async |n: usize| {
        tokio::time::timeout(Duration::from_secs(6), async {
            while delivered.lock().unwrap().len() < n {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
    };

    // Initial check at 50% / 20% -> 2 items tracked, 0 notifications
    let q = s.api("quotas/check", Some(json!({}))).await;
    assert_eq!(q["enabled"], true);
    assert_eq!(q["items"].as_array().unwrap().len(), 2);
    assert_eq!(delivered.lock().unwrap().len(), 0);

    // 5h hits 92% -> 1 Chinese Telegram alert
    *state.lock().unwrap() = (92.0, 25.0);
    s.api("quotas/check", Some(json!({}))).await;
    wait_msg(1).await;
    {
        let msgs = delivered.lock().unwrap();
        let text = msgs[0].1["text"].as_str().unwrap();
        assert!(text.contains("QUOTA_5H_HIGH"), "{text}");
        assert!(text.contains("5小时配额已使用 92.0%"), "{text}");
    }

    // 5h rises to 98% -> no duplicate alert
    *state.lock().unwrap() = (98.0, 25.0);
    s.api("quotas/check", Some(json!({}))).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(delivered.lock().unwrap().len(), 1);

    // 5h recovers to 0% -> 1 Chinese recovery notification
    *state.lock().unwrap() = (0.0, 25.0);
    s.api("quotas/check", Some(json!({}))).await;
    wait_msg(2).await;
    {
        let msgs = delivered.lock().unwrap();
        let text = msgs[1].1["text"].as_str().unwrap();
        assert!(text.contains("已恢复"), "{text}");
        assert!(text.contains("5小时配额已恢复"), "{text}");
    }
}
