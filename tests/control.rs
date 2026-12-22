use axum::{
    Json, Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, Uri},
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
use tokio::{
    net::TcpListener,
    time::{sleep, timeout},
};

struct Remote {
    channel: Value,
    calls: Vec<String>,
    writes: Vec<Value>,
    blocked: bool,
    ignore_put: bool,
    fail_probe: bool,
}
type Mock = Arc<Mutex<Remote>>;
async fn mock(
    State(remote): State<Mock>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    bytes: Bytes,
) -> Json<Value> {
    let mut r = remote.lock().unwrap();
    if uri.path() == "/hook" {
        return Json(json!({"ok":true}));
    }
    if uri.path() == "/v1/responses" {
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        let mut input = 18;
        let mut name = "gpt-5-mini";
        if let Some(prompt) = body["input"].as_str() {
            if !r.fail_probe {
                name = "gpt-5"
            }
            for (word, tokens) in [(" red cat", 4), (" 海洋", 8), ("{\"n\":123}", 5), ("\t", 3)] {
                input += tokens * prompt.matches(word).count();
            }
        }
        return Json(json!({"status":"completed","id":"resp_mock","model":name,
            "output":[{"type":"message","content":[{"text":"ok"}]}],
            "usage":{"input_tokens":input,"output_tokens":2}}));
    }
    r.calls.push(format!("{method} {uri}"));
    assert_eq!(headers["authorization"], "Bearer fixture-token");
    assert_eq!(headers["new-api-user"], "42");
    let data = match (method.as_str(), uri.to_string().as_str()) {
        ("GET", "/api/channel/7") => r.channel.clone(),
        ("GET", "/api/channel/?p=0&page_size=100") => {
            let mut page = vec![r.channel.clone()];
            for id in 10..109 {
                page.push(json!({"id":id,"group":"a,b","models":"x,y","priority":15,"status":2}))
            }
            json!({"items":page,"total":101})
        }
        ("GET", "/api/channel/?p=1&page_size=100") => {
            json!([{"id":8,"group":"a,b","models":if r.blocked{"x"}else{"x,y"},"priority":1,"status":1}])
        }
        ("PUT", "/api/channel/") => {
            let patch: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(patch["id"], 7);
            for (key, value) in patch.as_object().unwrap() {
                assert!(matches!(key.as_str(), "id" | "priority" | "status"));
                if !r.ignore_put {
                    r.channel[key] = value.clone()
                }
            }
            r.writes.push(patch);
            Value::Null
        }
        _ => panic!("unexpected {uri}"),
    };
    Json(json!({"success":true,"data":data}))
}

struct Server {
    child: Child,
    root: tempfile::TempDir,
    remote: Mock,
    client: Client,
    admin: String,
    proxy: String,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }
}
impl Server {
    async fn new(enabled: bool, options: Value) -> Self {
        let remote = Arc::new(Mutex::new(Remote {
            channel: json!({"id":7,"key":"REDACTED_KEY","group":"a, b","models":"x,y","priority":17,"status":1}),
            calls: vec![],
            writes: vec![],
            blocked: false,
            ignore_put: false,
            fail_probe: false,
        }));
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", socket.local_addr().unwrap());
        let app = Router::new().fallback(mock).with_state(remote.clone());
        tokio::spawn(async move { axum::serve(socket, app).await.unwrap() });
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("data")).unwrap();
        let mut cfg = json!({"listenPort":0,"upstream":url,"lmDetectorDir":"missing",
            "admin":{"listenPort":0,"bearerToken":"local"},
            "channels":[{"slug":"main","model":"gpt-5","upstream":url,"free":true,"newApiChannelId":7},{"slug":"unmapped","upstream":url}],
            "newApi":{"enabled":enabled,"baseUrl":url,"userId":42},
            "breaker":options,"notify":{"webhook":{"enabled":true,"url":format!("{url}/hook")}}});
        cfg["breaker"]["enabled"] = json!(true);
        fs::write(root.path().join("data/config.json"), cfg.to_string()).unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_model-audit"));
        cmd.env_remove("NEW_API_ADMIN_TOKEN");
        if enabled {
            cmd.env("NEW_API_ADMIN_TOKEN", "fixture-token");
        }
        let mut child = cmd
            .current_dir(root.path())
            .env("NO_PROXY", "127.0.0.1")
            .arg("serve")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let proxy = line.split_whitespace().nth(2).unwrap().to_owned();
        let mut stderr = BufReader::new(child.stderr.take().unwrap());
        line.clear();
        stderr.read_line(&mut line).unwrap();
        let admin = line.split_whitespace().nth(1).unwrap().to_owned();
        std::thread::spawn(move || std::io::copy(&mut stderr, &mut std::io::stderr()).unwrap());
        Self {
            child,
            root,
            remote,
            client: Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(4))
                .build()
                .unwrap(),
            admin,
            proxy,
        }
    }
    fn db(&self) -> Connection {
        Connection::open(self.root.path().join("data/model-audit.sqlite3")).unwrap()
    }
    async fn api(&self, path: &str, data: Option<Value>) -> Value {
        let url = format!("{}/api/v3/{path}", self.admin);
        let req = match data {
            Some(v) => self.client.post(url).json(&v),
            None => self.client.get(url),
        };
        req.bearer_auth("local")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap()
    }
    async fn cli(&self, args: &[&str]) -> Value {
        let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_model-audit"))
            .arg("breaker")
            .args(args)
            .current_dir(self.root.path())
            .env("NO_PROXY", "127.0.0.1")
            .env("NEW_API_ADMIN_TOKEN", "fixture-token")
            .output()
            .await
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }
    async fn passive(&self, n: usize) {
        for _ in 0..n {
            self.client
                .post(format!("{}/u/main/v1/responses", self.proxy))
                .json(&json!({"model":"gpt-5"}))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .bytes()
                .await
                .unwrap();
        }
    }
    async fn wait(&self, action: &str) -> Value {
        timeout(Duration::from_secs(10), async {
            loop {
                let log = self.api("control-log", None).await;
                if let Some(entry) = log
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|e| e["action"] == action)
                {
                    return entry.clone();
                }
                sleep(Duration::from_millis(60)).await
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "missing {action}, requests {:?}",
                self.remote.lock().unwrap().calls
            )
        })
    }
    fn expire(&self) {
        assert_eq!(self.db().execute("UPDATE channel_breakers SET next_half_open_at=unixepoch()-1 WHERE channel_slug='main'",[]).unwrap(),1);
    }
}

#[tokio::test]
async fn standalone_no_token_no_control_requests() {
    let s = Server::new(false, json!({"dryRun":false})).await;
    assert_eq!(s.api("breakers", None).await["newApiEnabled"], false);
    for op in ["simulate", "restore"] {
        assert_eq!(
            s.api(&format!("breakers/main/{op}"), Some(json!({}))).await["decision"],
            "DISABLED"
        );
    }
    s.passive(2).await;
    sleep(Duration::from_millis(1300)).await;
    assert_eq!(s.api("metrics", None).await["audits"], 2);
    assert!(s.remote.lock().unwrap().calls.is_empty());
    assert_eq!(s.api("control-log", None).await, json!([]));
}

#[tokio::test]
async fn simulate_dry_run_and_outbox_dedup() {
    let s = Server::new(true, json!({})).await;
    let report = s
        .cli(&["simulate", "--channel", "main", "--reason", "drill"])
        .await;
    assert_eq!(report["reason"], "drill");
    assert_eq!(report["decision"], "ALLOWED");
    assert_eq!(report["intended"]["priority"], -100);
    assert!(!report.to_string().contains("REDACTED_KEY"));
    assert_eq!(
        s.api("breakers/main/simulate", Some(json!({"reason":"drill"})))
            .await,
        report
    );
    s.passive(1).await;
    sleep(Duration::from_millis(1300)).await;
    assert_eq!(s.api("control-log", None).await, json!([]));
    s.passive(1).await;
    assert_eq!(s.wait("DRY_RUN").await["state"], "Closed");
    s.passive(2).await;
    sleep(Duration::from_millis(1600)).await;
    assert_eq!(
        s.api("control-log", None).await.as_array().unwrap().len(),
        2
    );
    assert_eq!(s.db().query_row("SELECT count(*) FROM notification_outbox WHERE json_extract(payload,'$.type')='DRY_RUN'",[],|r|r.get::<_,i64>(0)).unwrap(),1);
    assert!(s.remote.lock().unwrap().writes.is_empty());
}

#[tokio::test]
async fn last_channel_across_all_groups() {
    let s = Server::new(true, json!({"dryRun":false})).await;
    s.remote.lock().unwrap().blocked = true;
    s.passive(2).await;
    let row = s.wait("BLOCKED_LAST_CHANNEL").await;
    assert_eq!(row["details"]["uncovered"], json!([["a", "y"], ["b", "y"]]));
    assert!(s.remote.lock().unwrap().writes.is_empty());
    assert_eq!(s.db().query_row("SELECT json_extract(payload,'$.severity') FROM notification_outbox WHERE json_extract(payload,'$.type')='BLOCKED_LAST_CHANNEL'",[],|r|r.get::<_,String>(0)).unwrap(),"high");
}

#[tokio::test]
async fn manual_override_and_explicit_restore() {
    let s = Server::new(true, json!({"action":"disable","dryRun":false})).await;
    s.passive(2).await;
    s.wait("OPEN").await;
    let status = s.cli(&["status", "--channel", "main"]).await;
    assert_eq!(status["channels"].as_array().unwrap().len(), 1);
    assert_eq!(status["channels"][0]["applied"]["status"], 2);
    assert_eq!(
        s.cli(&["restore", "--channel", "main"]).await["decision"],
        "PREVIEW"
    );
    s.remote.lock().unwrap().channel["priority"] = json!(50);
    assert_eq!(
        s.api("breakers/main/restore", Some(json!({"apply":true})))
            .await["decision"],
        "MANUAL_OVERRIDE"
    );
    s.wait("MANUAL_OVERRIDE").await;
    s.expire();
    sleep(Duration::from_millis(1200)).await;
    assert_eq!(s.api("breakers", None).await["channels"][0]["paused"], true);
    assert_eq!(
        s.remote.lock().unwrap().writes,
        vec![json!({"id":7,"status":2})]
    );
    assert_eq!(
        s.cli(&["restore", "--channel", "main", "--apply"]).await["decision"],
        "MANUAL_RESTORE"
    );
    assert_eq!(s.wait("MANUAL_RESTORE").await["state"], "Closed");
    assert_eq!(
        s.remote.lock().unwrap().writes[1],
        json!({"id":7,"priority":17,"status":1})
    );
}

#[tokio::test]
async fn failed_post_write_verification_pauses() {
    let s = Server::new(true, json!({"dryRun":false})).await;
    s.remote.lock().unwrap().ignore_put = true;
    s.passive(2).await;
    s.wait("WRITE_FAILED").await;
    let b = &s.api("breakers", None).await["channels"][0];
    assert_eq!(b["paused"], true);
    assert_eq!(b["original"]["priority"], 17);
    assert!(b["applied"].is_null());
    assert!(s.remote.lock().unwrap().calls.ends_with(&[
        "GET /api/channel/7".into(),
        "PUT /api/channel/".into(),
        "GET /api/channel/7".into()
    ]));
}

#[tokio::test]
async fn verified_demote_then_three_real_recovery_runs() {
    let s = Server::new(
        true,
        json!({"dryRun":false,"halfOpenProbeSpacingMinutes":0}),
    )
    .await;
    s.passive(2).await;
    let entry = s.wait("OPEN").await;
    assert_eq!(entry["applied"]["priority"], -100);
    s.expire();
    s.wait("HALF_OPEN").await;
    assert_eq!(s.wait("CLOSED").await["state"], "Closed");
    let runs = s.api("probes", None).await;
    assert_eq!(runs.as_array().unwrap().len(), 3);
    assert!(
        runs.as_array()
            .unwrap()
            .iter()
            .all(|r| r["trigger"] == "recovery" && r["status"] == "PASS")
    );
    let remote = s.remote.lock().unwrap();
    assert_eq!(
        remote.writes,
        vec![
            json!({"id":7,"priority":-100}),
            json!({"id":7,"priority":17,"status":1})
        ]
    );
    assert_eq!(
        remote
            .calls
            .windows(3)
            .filter(|seq| seq
                == &[
                    "GET /api/channel/7",
                    "PUT /api/channel/",
                    "GET /api/channel/7"
                ])
            .count(),
        2
    );
}

#[tokio::test]
async fn failed_active_probe_trips_and_recovery_failure_escalates() {
    let s = Server::new(true, json!({"dryRun":false})).await;
    s.remote.lock().unwrap().fail_probe = true;
    s.api("probes/run", Some(json!({"channel":"main","probe":"fpd"})))
        .await;
    assert_eq!(s.wait("OPEN").await["reason"], "Probe FAIL (gpt-5)");
    s.expire();
    s.wait("REOPEN").await;
    let b = &s.api("breakers", None).await["channels"][0];
    assert_eq!(b["state"], "Open");
    assert_eq!(b["failures"], 1);
    assert!(
        (3595..=3600)
            .contains(&(b["nextHalfOpenAt"].as_i64().unwrap() - chrono::Utc::now().timestamp()))
    );
    assert_eq!(s.remote.lock().unwrap().writes.len(), 1);
}
