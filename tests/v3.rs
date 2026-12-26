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
    start_with(up, separate, notify, json!({"enabled":false})).await
}
async fn start_with(up: &str, separate: bool, notify: bool, new_api: Value) -> Server {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    fs::create_dir(&data).unwrap();
    let cfg = json!({
        "listenPort":0,"upstream":format!("{up}/front"),
        "admin":{"enabled":true,"listenPort":0,"bearerToken":"local-test","readOnlyBearerToken":"reader"},
        "downstream":{"enabled":separate,"listenPort":0},
        "newApi":new_api,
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
        .env("NEW_API_ADMIN_TOKEN", "newapi-token")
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
    let model = if path.starts_with("/front/") || path.starts_with("/b/match/") {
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
    // Each destination has its own worker, so only the order within a path is fixed.
    let sent = |path: &str| {
        list.lock()
            .unwrap()
            .iter()
            .filter(|(p, _)| p == path)
            .map(|(_, body)| body.clone())
            .collect::<Vec<_>>()
    };
    wait(2).await;
    tokio::time::timeout(Duration::from_secs(4), async {
        while !db
            .query_row(
                "SELECT delivery_state='retry' FROM notification_outbox WHERE destination='telegram'",
                [],
                |r| r.get::<_, bool>(0),
            )
            .unwrap()
        {
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .unwrap();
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
    let telegram = sent("/botfixture/sendMessage");
    assert_eq!(telegram.len(), 3);
    let body = &telegram[0];
    assert_eq!(body["chat_id"], "42");
    assert_eq!(body["parse_mode"], "HTML");
    assert!(body["text"].as_str().unwrap().contains("MODEL_MISMATCH"));
    assert_eq!(telegram[1], *body);
    assert!(
        telegram[2]["text"]
            .as_str()
            .unwrap()
            .contains("delivery test")
    );
    let hook = sent("/hook");
    assert_eq!(hook.len(), 1);
    assert_eq!(hook[0]["channelSlug"], "b");
    for clean in 1..=3 {
        ask(&s.url, "/u/b/match").await.bytes().await.unwrap();
        s.wait(3 + clean).await;
        let incidents = s.api("incidents", None).await;
        assert_eq!(incidents[0]["cleanStreak"], clean);
        assert_eq!(
            incidents[0]["state"],
            if clean == 3 { "recovered" } else { "open" }
        );
    }
    wait(6).await;
    let telegram = sent("/botfixture/sendMessage");
    assert_eq!(telegram.len(), 4);
    assert!(telegram[3]["text"].as_str().unwrap().contains("已恢复"));
    let hook = sent("/hook");
    assert_eq!(hook.len(), 2);
    assert_eq!(hook[1]["severity"], "recovery");
    assert_eq!(hook[1]["incidentId"], hook[0]["incidentId"]);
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

    let items = q["items"].as_array().unwrap();
    let id = &items.iter().find(|w| w["windowKind"] == "5h").unwrap()["id"];
    let path = format!("quotas/{id}/silence");
    s.api(&path, Some(json!({"minutes":60}))).await;
    let muted = s.api("quotas", None).await;
    for window in muted["items"].as_array().unwrap() {
        assert_eq!(window["silentUntil"].is_number(), window["id"] == *id);
    }
    s.api(&path, Some(json!({"minutes":0}))).await;
    let active = s.api("quotas", None).await;
    assert!(
        active["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|w| w["silentUntil"].is_null())
    );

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
    for _ in 0..2 {
        s.api("quotas/check", Some(json!({}))).await;
        assert_eq!(s.api("metrics", None).await["openIncidents"], 1);
    }
    s.api("quotas/check", Some(json!({}))).await;
    wait_msg(2).await;
    {
        let msgs = delivered.lock().unwrap();
        let text = msgs[1].1["text"].as_str().unwrap();
        assert!(text.contains("已恢复"), "{text}");
        assert!(text.contains("5小时配额已恢复"), "{text}");
    }
}

#[tokio::test]
async fn incident_priority_filters_and_audit_layers() {
    let (up, _) = upstream().await;
    let s = start(&up, true, false).await;
    let db = Connection::open(s.root.path().join("data/model-audit.sqlite3")).unwrap();
    db.execute_batch(
        "INSERT INTO incidents(channel_slug,model,rule_id,state,severity,updated_at) VALUES
         ('a','gpt-X_1','MODEL_MISMATCH','open','critical','2026-01-01'),
         ('b','gpt-X_1-mini','SIGNATURE_MISSING','open','high','2026-01-02'),
         (NULL,'gpt-X_1','TTFT_DRIFT','open','medium','2026-01-03'),
         ('b','other','MODEL_MISMATCH','recovered','critical','2026-01-05');
         WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<501)
         INSERT INTO incidents(channel_slug,model,rule_id,state,severity,updated_at)
         SELECT 'a','other-'||x,'TPS_ANOMALY_SLOW','open','low','2026-01-04' FROM n;",
    )
    .unwrap();
    let rows = s.api("incidents", None).await;
    assert_eq!(rows.as_array().unwrap().len(), 200);
    for (i, level) in ["critical", "high", "medium", "low"].iter().enumerate() {
        assert_eq!(rows[i]["severity"], *level);
        assert_eq!(rows[i]["state"], "open");
    }
    assert_eq!(s.api("metrics", None).await["openCriticalHigh"], 2);
    let rows = s.api("incidents?sort=recent&limit=1&state=all", None).await;
    assert_eq!(rows.as_array().unwrap().len(), 1);
    assert_eq!(rows[0]["state"], "recovered");
    let rows = s
        .api(
            "incidents?state=resolved&severity=critical&channel=b&rule=MODEL_MISMATCH",
            None,
        )
        .await;
    assert_eq!(rows.as_array().unwrap().len(), 1);
    assert_eq!(rows[0]["model"], "other");
    let rows = s
        .api(
            "incidents?state=open&model=%58_1&exclude_model=MINI&sort=priority",
            None,
        )
        .await;
    assert_eq!(rows.as_array().unwrap().len(), 2);
    assert_eq!(rows[0]["type"], "MODEL_MISMATCH");
    assert_eq!(
        s.api("incidents?channel=front", None).await[0]["type"],
        "TTFT_DRIFT"
    );
    assert_eq!(
        s.api("incidents?limit=999", None)
            .await
            .as_array()
            .unwrap()
            .len(),
        500
    );
    for query in [
        "incidents?state=bad",
        "incidents?severity=bad",
        "incidents?sort=bad",
        "incidents?limit=0",
        "audits?dedup=1",
        "audits?layer=x",
    ] {
        assert_eq!(
            client()
                .get(format!("{}/api/v3/{query}", s.admin))
                .bearer_auth("local-test")
                .send()
                .await
                .unwrap()
                .status(),
            400
        );
    }

    let add = |layer: &str, model: &str, id: Option<&str>| {
        let slug = (layer == "channel").then_some("a");
        let payload =
            json!({"source":layer,"channelSlug":slug,"requestedModel":model,"responseId":id});
        db.execute(
            "INSERT INTO audits(ts,source,channel_slug,model,payload) VALUES('2026-01-01',?,?,?,?)",
            rusqlite::params![layer, slug, model, payload.to_string()],
        )
        .unwrap();
    };
    for layer in ["channel", "front"] {
        add(layer, "gpt-6", Some("resp_one"));
        add(layer, "gpt-6", Some(""));
        add(layer, "gpt-6", None);
    }
    add("front", "gpt-6", Some("resp_two"));
    add("channel", "gpt-6", Some("resp_two"));
    add("front", "other", Some("resp_single"));
    add("front", "other", Some("resp_single"));
    let raw = s.api("audits", None).await;
    assert_eq!(raw.as_array().unwrap().len(), 10);
    assert_eq!(raw, s.api("audits?dedup=false&layer=all", None).await);
    assert_eq!(
        s.api("audits?dedup=true", None)
            .await
            .as_array()
            .unwrap()
            .len(),
        8
    );
    let rows = s.api("audits?model=GPT&dedup=true", None).await;
    let rows = rows.as_array().unwrap();
    assert_eq!(rows.len(), 6);
    assert_eq!(rows[0]["responseId"], "resp_two");
    for id in ["resp_one", "resp_two"] {
        let pair = rows.iter().find(|v| v["responseId"] == id).unwrap();
        assert_eq!(pair["source"], "channel");
        assert_eq!(pair["channelSlug"], "a");
        assert_eq!(pair["pairedLayer"], "front");
        assert_eq!(pair["layers"], json!(["channel", "front"]));
    }
    for (query, n) in [
        ("layer=channel", 4),
        ("layer=front", 6),
        ("channel=a", 4),
        ("channel=front", 6),
    ] {
        let rows = s.api(&format!("audits?dedup=true&{query}"), None).await;
        assert_eq!(rows.as_array().unwrap().len(), n);
        assert!(
            rows.as_array()
                .unwrap()
                .iter()
                .all(|r| r["layers"].as_array().unwrap().len() == 1)
        );
    }
    add("channel", "old", Some("resp_boundary"));
    for _ in 0..201 {
        add("front", "other", None);
    }
    add("front", "old", Some("resp_boundary"));
    let rows = s.api("audits?dedup=true", None).await;
    assert_eq!(rows[0]["source"], "channel");
    assert_eq!(rows[0]["responseId"], "resp_boundary");
    assert_eq!(rows.as_array().unwrap().len(), 100);
}

#[tokio::test]
async fn large_sse_history_read_only_and_online_backup() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let input = format!(
        r#"{{"input":"{}","model":"gpt-6.3-astra","reasoning":{{"effort":"high"}}}}"#,
        "secret-text".repeat(100000)
    );
    let expected = input.clone();
    let app=Router::new().fallback(move |req:Request|{let expected=expected.clone();async move{
        let bytes=axum::body::to_bytes(req.into_body(),2_000_000).await.unwrap();assert_eq!(&bytes[..],expected.as_bytes());
        ([("Content-Type","text/event-stream")],"data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp1\",\"status\":\"completed\",\"model\":\"gpt-6.3-astra\",\"usage\":{\"output_tokens\":42}}}\n\n")
    }});
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let s = start(&url, true, false).await;
    let raw = client()
        .post(format!("{}/v1/responses", s.url))
        .body(input)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(raw.contains("response.completed"));
    s.wait(1).await;
    let rows = s
        .api(
            "audits?channel=front&source=front&status=200&model=astra&reason=completed&limit=1",
            None,
        )
        .await;
    let row = &rows[0];
    assert_eq!(row["outputTokens"], 42);
    assert_eq!(row["requestedEffort"], "high");
    assert_eq!(row["protocolTerminal"], true);
    assert_eq!(row["parseCapped"], false);
    assert!(!rows.to_string().contains("secret-text"));
    assert_eq!(s.api("audits?before=1", None).await, json!([]));
    assert_eq!(s.api("metrics", None).await["writer"]["largeRequests"], 1);
    let root = client().get(&s.admin).send().await.unwrap();
    assert_eq!(root.headers()["x-frame-options"], "DENY");
    assert!(root.headers().contains_key("content-security-policy"));
    let reader = client()
        .get(format!("{}/api/v3/audits/1", s.admin))
        .bearer_auth("reader")
        .send()
        .await
        .unwrap();
    assert_eq!(reader.status(), 200);
    assert_eq!(
        client()
            .post(format!("{}/api/v3/quotas/check", s.admin))
            .bearer_auth("reader")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let backup = || {
        Command::new(env!("CARGO_BIN_EXE_model-audit"))
            .args(["backup", "online.db"])
            .current_dir(s.root.path())
            .output()
            .unwrap()
    };
    assert!(backup().status.success());
    assert!(!backup().status.success());
    let db = Connection::open(s.root.path().join("online.db")).unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM audits", [], |r| r.get::<_, usize>(0))
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn newapi_overview_disabled_and_enabled() {
    fn start_timestamp(query: &str) -> i64 {
        let mut pairs = query.split('&');
        let value = pairs.find_map(|p| p.strip_prefix("start_timestamp="));
        value.unwrap().parse().unwrap()
    }

    let (up, _) = upstream().await;
    let s = start(&up, false, false).await;
    assert_eq!(s.api("newapi", None).await, json!({"enabled":false}));
    assert!(s.api("channels/b", None).await.get("newApi").is_none());

    let app = Router::new().fallback(|req: Request| async move {
        assert_eq!(req.headers()["authorization"], "Bearer newapi-token");
        assert_eq!(req.headers()["new-api-user"], "42");
        let query = req.uri().query().unwrap_or_default();
        let now = chrono::Utc::now().timestamp();
        let data = match req.uri().path() {
            "/api/status" => json!({"version":"v1.2.3","quota_per_unit":500000.0}),
            "/api/user/self" => json!({"id":42,"username":"root","quota":5000000,
                "used_quota":2500000,"request_count":12,"access_token":"user-secret"}),
            "/api/channel/" => json!({"total":2,"page":1,"items":[
                {"id":6,"name":"spare","key":"channel-secret","type":1,"status":2,"group":"default",
                 "used_quota":9000000,"models":"m1"},
                {"id":5,"name":"main","key":"channel-secret","type":1,"status":1,"group":"vip",
                 "priority":10,"weight":3,"balance":1.5,"used_quota":1000000,"response_time":120,
                 "models":"m1,m2,m3,m4","tag":"t"}
            ]}),
            // Today's range starts at midnight UTC+8.
            "/api/data/" if (start_timestamp(query) + 28800) % 86400 == 0 => json!([
                {"model_name":"big","created_at":now,"count":2,"quota":500000,"token_used":100,
                 "cache_read_tokens":30,"cache_creation_tokens":7}
            ]),
            "/api/data/" => json!([
                {"model_name":"small","created_at":now-7200,"count":5,"quota":250000,"token_used":50},
                {"model_name":"big","created_at":now-3600,"count":2,"quota":500000,"token_used":100,
                 "cache_read_tokens":30,"cache_creation_tokens":7},
                {"model_name":"big","created_at":now-7200,"count":1,"quota":250000,"token_used":10}
            ]),
            "/api/log/" => {
                let row = |channel, prompt, completion| {
                    json!({"channel":channel,"prompt_tokens":prompt,"completion_tokens":completion,
                        "quota":1000,"content":"log-secret","token_name":"token-secret"})
                };
                let items = if query.starts_with("p=1&page_size=100&type=2&start_timestamp=") {
                    vec![row(5, 100, 20), row(6, 5, 1)]
                } else {
                    assert!(query.starts_with("p=2&"), "{query}");
                    vec![row(5, 30, 10)]
                };
                json!({"total":3,"items":items})
            }
            "/api/log/stat" => {
                assert!(query.starts_with("type=2&start_timestamp="), "{query}");
                if query.ends_with("&channel=6") {
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
                if query.ends_with("&channel=5") {
                    json!({"quota":750000,"rpm":2,"tpm":20})
                } else {
                    json!({"quota":1000000,"rpm":3,"tpm":30})
                }
            }
            path => panic!("unexpected {path}"),
        };
        Json(json!({"success":true,"data":data})).into_response()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let new_api = json!({"enabled":true,"baseUrl":base,"userId":42});
    let s = start_with(&up, false, false, new_api).await;

    let get = |query: &str| {
        client()
            .get(format!("{}/api/v3/newapi{query}", s.admin))
            .bearer_auth("reader")
            .send()
    };
    assert_eq!(get("?range=bad").await.unwrap().status(), 400);
    let response = get("?range=24h&refresh=true").await.unwrap();
    assert_eq!(response.status(), 200);
    let v: Value = response.json().await.unwrap();
    for word in ["secret", "Usd", "cost", "balance", "quota"] {
        assert!(!v.to_string().contains(word), "{word}: {v}");
    }
    assert_eq!(v["enabled"], true);
    assert_eq!(v["range"], "24h");
    assert_eq!(v["version"], "v1.2.3");
    assert_eq!(v["account"], json!({"username":"root","requestCount":12}));
    assert_eq!(
        v["summary"],
        json!({"requests":8,"tokens":160,"cacheReadTokens":30,"cacheCreationTokens":7,
            "totalTokens":197,"rpm":3,"tpm":30,"todayRequests":2,"todayTokens":100,
            "todayCacheReadTokens":30,"todayCacheCreationTokens":7,"todayTotalTokens":137,
            "todayRpm":3,"todayTpm":30,"enabledChannels":1,"totalChannels":2,"logsCapped":false})
    );
    assert_eq!(
        v["byModel"],
        json!([
            {"model":"big","totalTokens":147,"sharePercent":74.62,"requests":3,"tokens":110,
             "cacheReadTokens":30,"cacheCreationTokens":7},
            {"model":"small","totalTokens":50,"sharePercent":25.38,"requests":5,"tokens":50,
             "cacheReadTokens":0,"cacheCreationTokens":0}
        ])
    );
    assert_eq!(
        v["byChannel"],
        json!([
            {"id":5,"name":"main","mappedSlug":"b","status":1,"group":"vip","priority":10,
             "weight":3,"responseTimeMs":120,"periodRequests":2,"promptTokens":130,
             "completionTokens":30,"periodTokens":160,
             "rpm":2,"tpm":20,"modelsCount":4,"modelsPreview":"m1, m2, m3, ...","tag":"t"},
            {"id":6,"name":"spare","mappedSlug":null,"status":2,"group":"default","priority":0,
             "weight":0,"responseTimeMs":null,"periodRequests":1,"promptTokens":5,
             "completionTokens":1,"periodTokens":6,"rpm":0,"tpm":0,"modelsCount":1,"modelsPreview":"m1","tag":null}
        ])
    );
    let timeline = v["timeline"].as_array().unwrap();
    assert_eq!(timeline.len(), 25);
    assert!(timeline.is_sorted_by_key(|t| t["ts"].as_str().unwrap()));
    let busy: Vec<_> = timeline
        .iter()
        .filter(|t| t["requests"] != 0)
        .map(|t| (&t["totalTokens"], &t["requests"], &t["tokens"]))
        .collect();
    assert_eq!(
        busy,
        [
            (&json!(60), &json!(6), &json!(60)),
            (&json!(137), &json!(2), &json!(100))
        ]
    );
    assert_eq!(
        s.api("channels/b", None).await["newApi"],
        json!({"name":"main","status":1,"priority":10,"weight":3,"periodRequests":2,
            "periodTokens":160,"rpm":2,"tpm":20})
    );
}
