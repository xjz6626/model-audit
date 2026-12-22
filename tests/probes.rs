use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, Uri},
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

type Traffic = Arc<Mutex<Vec<(String, Value)>>>;
const SVG: &str = r#"<svg viewBox="0 0 400 300" onload="evil()"><script>evil()</script><foreignObject/><circle cx="100" cy="200" r="50"/><ellipse cx="300" cy="200" rx="50" ry="49"/></svg>"#;
const SECRET: &str = "sensitive-fixture-signature";
async fn upstream(
    State(log): State<Traffic>,
    uri: Uri,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let path = uri.path();
    log.lock().unwrap().push((path.into(), body.clone()));
    if path == "/hook" {
        return Json(json!({"ok":true})).into_response();
    }
    if path.contains("slow") {
        tokio::time::sleep(Duration::from_secs(8)).await
    }
    if path.ends_with("/messages") {
        assert_eq!(headers["x-api-key"], "channel-key");
        let messages = body["messages"].as_array().unwrap();
        let prompt = messages[0]["content"].as_str().unwrap();
        let mut input = 20;
        let content = if messages.len() == 3 {
            let history = log.lock().unwrap();
            let prior = &history[history.len() - 2].1;
            assert_eq!(prior["messages"][0], messages[0]);
            assert_eq!(messages[1]["content"], blocks(prior));
            assert_eq!(messages[2]["content"][0]["tool_use_id"], "call42");
            assert_eq!(messages[2]["content"][0]["type"], "tool_result");
            json!([{"type":"text","text":"OK"}])
        } else if body["tools"].is_array() {
            assert_eq!(body["thinking"]["budget_tokens"], 1024);
            assert_eq!(
                body["tools"][0]["input_schema"]["additionalProperties"],
                false
            );
            blocks(&body)
        } else {
            if prompt.len() > 500 {
                input += 256
            }
            let token = prompt
                .split("Return exactly ")
                .nth(1)
                .unwrap()
                .split_whitespace()
                .next()
                .unwrap();
            json!([{"type":"text","text":token}])
        };
        return Json(json!({"content":content,"usage":{"input_tokens":input,"output_tokens":24}}))
            .into_response();
    }
    if path.contains("generateContent") {
        assert_eq!(headers["x-goog-api-key"], "fallback");
        assert!(body["contents"][0]["parts"][0]["text"].is_string());
        return Json(json!({"candidates":[{"content":{"parts":[{"text":SVG}]}}],"usageMetadata":{"promptTokenCount":18,"candidatesTokenCount":90}})).into_response();
    }
    assert_eq!(headers["authorization"], "Bearer fallback");
    if path.ends_with("chat/completions") {
        assert!(body["messages"][0]["content"].is_string());
        return Json(json!({"choices":[{"message":{"content":SVG}}],"usage":{"prompt_tokens":18,"completion_tokens":90}})).into_response();
    }
    assert!(path.ends_with("/v1/responses"));
    let prompt = body["input"].as_str().unwrap();
    let mut input = 18;
    let mut reasoning = 0;
    let text = if prompt.contains("SVG") {
        if path.contains("sysprompt") {
            input = 4200;
        }
        SVG.into()
    } else if prompt.contains("KEY_A") {
        let keys = prompt
            .lines()
            .filter_map(|s| s.split_once('='))
            .filter(|(k, _)| k.starts_with("KEY_"))
            .collect::<std::collections::BTreeMap<_, _>>();
        input = prompt.split_whitespace().count();
        json!(keys).to_string()
    } else if prompt.starts_with("Start at ") {
        let mut x = prompt
            .split_whitespace()
            .nth(2)
            .unwrap()
            .trim_end_matches('.')
            .parse::<usize>()
            .unwrap();
        for pair in prompt
            .split("Pairs:")
            .nth(1)
            .unwrap()
            .split(" Return")
            .next()
            .unwrap()
            .split_whitespace()
        {
            let (a, b) = pair.trim_matches(['(', ')']).split_once(',').unwrap();
            x = (x * a.parse::<usize>().unwrap() + b.parse::<usize>().unwrap()) % 997
        }
        reasoning = if path.contains("flat") {
            10
        } else {
            match body["reasoning"]["effort"].as_str().unwrap() {
                "low" => 10,
                "medium" => 20,
                "high" => 40,
                _ => unreachable!(),
            }
        };
        tokio::time::sleep(Duration::from_millis(reasoning)).await;
        x.to_string()
    } else if body["stream"] == true {
        let n = log
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, v)| v["stream"] == true)
            .count();
        let cached = if n % 2 == 0 { 2304 } else { 0 };
        if cached == 0 {
            tokio::time::sleep(Duration::from_millis(15)).await
        }
        let event = json!({"type":"response.completed","response":{"usage":{"input_tokens":2330,"output_tokens":1,"input_tokens_details":{"cached_tokens":cached}}}});
        return ([("content-type","text/event-stream")],format!("data: {{\"type\":\"response.output_text.delta\",\"delta\":\"OK\"}}\n\ndata: {event}\n\n")).into_response();
    } else if prompt.starts_with("Sample ") {
        for (word, tokens) in [(" red cat", 4), (" 海洋", 8), ("{\"n\":123}", 5), ("\t", 3)] {
            input += tokens * prompt.matches(word).count();
        }
        if path.contains("inflated") {
            input = input * 13 / 10
        }
        "red ".repeat(32)
    } else if body["tools"].is_array() {
        let tool = &body["tools"][0];
        let props = &tool["parameters"]["properties"];
        let args = json!({"code":props["code"]["enum"][0],"item":{"n":props["item"]["properties"]["n"]["minimum"]}});
        return Json(json!({"output":[{"type":"function_call","call_id":"c1","name":tool["name"],"arguments":args.to_string()}],"usage":{"input_tokens":80,"output_tokens":30}})).into_response();
    } else {
        if prompt.len() > 500 {
            input += 256
        }
        prompt
            .split("Return exactly ")
            .nth(1)
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .to_string()
    };
    Json(json!({"model":body["model"],"output":[{"type":"message","content":[{"text":text}]}],"usage":{"input_tokens":input,"output_tokens":32+reasoning,"output_tokens_details":{"reasoning_tokens":reasoning}}})).into_response()
}
fn blocks(body: &Value) -> Value {
    let tool = &body["tools"][0];
    let props = &tool["input_schema"]["properties"];
    json!([{"type":"thinking","thinking":"private-thought-42","signature":SECRET},{"type":"tool_use","id":"call42","name":tool["name"],"input":{"code":props["code"]["enum"][0],"item":{"n":props["item"]["properties"]["n"]["minimum"]}}}])
}

struct Setup {
    root: tempfile::TempDir,
    log: Traffic,
}
impl Setup {
    async fn new(settings: Value) -> Self {
        let root = tempfile::tempdir().unwrap();
        let log = Traffic::default();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new().fallback(upstream).with_state(log.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let data = root.path().join("data");
        fs::create_dir(&data).unwrap();
        let channels=["main","flat","inflated","slow","sysprompt","chat","gemini","anthropic"].map(|name|json!({
            "slug":name,"upstream":format!("{url}/{name}"),"apiKeyEnv":if name=="anthropic"{"FIXTURE_KEY"}else{"UNSET_FIXTURE_KEY"},
            "protocol":match name{"chat"|"gemini"|"anthropic"=>name,_=>"responses"},"free":name=="flat"
        }));
        fs::write(data.join("config.json"),json!({"channels":channels,"probes":settings,"listenPort":0,"upstream":url,"lmDetectorDir":"missing","admin":{"listenPort":0,"bearerToken":"test"},"notifications":{"webhook":{"enabled":true,"url":format!("{url}/hook")}}}).to_string()).unwrap();
        Self { root, log }
    }
    fn db(&self) -> Connection {
        Connection::open(self.root.path().join("data/model-audit.sqlite3")).unwrap()
    }
    fn command(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_model-audit"));
        c.current_dir(self.root.path())
            .env("FIXTURE_KEY", "channel-key")
            .env("MODEL_AUDIT_API_KEY", "fallback")
            .env("NO_PROXY", "127.0.0.1");
        c
    }
    async fn cli(&self, args: &[&str]) -> Vec<Value> {
        let out = tokio::process::Command::from(self.command())
            .arg("probe")
            .args(args)
            .output()
            .await
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let rows = String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(|s| serde_json::from_str::<Value>(s).unwrap())
            .collect::<Vec<_>>();
        assert!(
            rows.iter().all(|v| v["status"] != "ERROR"),
            "{rows:?} {}",
            String::from_utf8_lossy(&out.stderr)
        );
        rows
    }
}
#[tokio::test]
async fn cli_suite_isolated_metered_and_cross_channel() {
    let s = Setup::new(json!({})).await;
    let data = &s
        .cli(&[
            "suite",
            "--channel",
            "main",
            "--seed",
            "17",
            "--context",
            "1024",
            "--tokenizer",
        ])
        .await[0];
    let grades = data["results"].as_array().unwrap();
    assert_eq!(grades.len(), 7);
    for g in grades {
        if g["probe"] != "pelican" {
            assert_eq!(g["status"], "PASS", "{g}")
        }
    }
    assert_eq!(grades[4]["details"]["read"], json!([0, 2304, 0, 2304]));
    assert_eq!(grades[0]["details"]["behavioral"], "UNAVAILABLE");
    let db = s.db();
    let tokens = db
        .query_row("SELECT tokens FROM probe_budget", [], |r| {
            r.get::<_, u64>(0)
        })
        .unwrap();
    assert_eq!(
        tokens,
        data["usage"]["input"].as_u64().unwrap() + data["usage"]["output"].as_u64().unwrap()
    );
    assert!(tokens < data["estimate"]["tokens"].as_u64().unwrap());
    let runs = s
        .cli(&["ladder", "--channels", "main,flat", "--seed", "35"])
        .await;
    assert_eq!(runs[0]["status"], "PASS");
    assert_eq!(runs[1]["status"], "FAIL");
    assert_eq!(
        runs[0]["samples"][0]["promptHash"],
        runs[1]["samples"][0]["promptHash"]
    );
    assert_eq!(
        s.cli(&["billing", "--channel", "inflated"]).await[0]["status"],
        "FAIL"
    );
    for table in [
        "audits",
        "live_baselines",
        "golden_baselines",
        "scheduled_jobs",
        "health_snapshots",
        "probe_samples",
        "artifacts",
        "evidence",
        "notification_outbox",
    ] {
        let count = db
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| {
                r.get::<_, usize>(0)
            })
            .unwrap();
        assert_eq!(
            count == 0,
            matches!(
                table,
                "audits" | "live_baselines" | "golden_baselines" | "scheduled_jobs"
            ),
            "{table}"
        );
    }
}
#[tokio::test]
async fn anthropic_replay_and_alternate_protocols() {
    let s = Setup::new(json!({})).await;
    let data = &s.cli(&["fidelity", "--channel", "anthropic"]).await[0];
    assert_eq!(
        data["results"][0]["details"]["signature"], "VALID",
        "{data}"
    );
    assert_eq!(data["score"], 100);
    assert_eq!(s.log.lock().unwrap().len(), 4);
    for entry in fs::read_dir(s.root.path().join("data")).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            let bytes = fs::read(path).unwrap();
            let text = String::from_utf8_lossy(&bytes);
            assert!(!text.contains(SECRET) && !text.contains("private-thought-42"));
        }
    }
    let runs = s
        .cli(&["pelican", "--channels", "gemini,chat", "--seed", "55"])
        .await;
    assert_eq!(runs.len(), 2);
    assert_eq!(
        runs[0]["samples"][0]["promptHash"],
        runs[1]["samples"][0]["promptHash"]
    );
    for run in runs {
        assert_eq!(run["results"][0]["details"]["breakdown"]["wheels"], 15)
    }
}
#[tokio::test]
async fn budget_blocks_before_io() {
    for settings in [json!({"dailyTokens":1}), json!({"dailyCost":0})] {
        let s = Setup::new(settings).await;
        assert_eq!(
            s.cli(&["suite", "--channel", "main"]).await[0]["status"],
            "SKIPPED_BUDGET"
        );
        assert!(s.log.lock().unwrap().is_empty());
    }
}
struct Admin {
    process: Child,
    client: Client,
    url: String,
}
impl Drop for Admin {
    fn drop(&mut self) {
        self.process.kill().unwrap();
        self.process.wait().unwrap();
    }
}
impl Admin {
    fn start(s: &Setup) -> Self {
        let mut process = s
            .command()
            .arg("serve")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut reader = BufReader::new(process.stderr.take().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let url = format!("{}/api/v3", line.trim().strip_prefix("admin ").unwrap());
        std::thread::spawn(move || std::io::copy(&mut reader, &mut std::io::stderr()).unwrap());
        Self {
            process,
            client: Client::builder().no_proxy().build().unwrap(),
            url,
        }
    }
    fn get(&self, path: &str) -> reqwest::RequestBuilder {
        self.client
            .get(format!("{}/{path}", self.url))
            .bearer_auth("test")
    }
    async fn read(&self, path: &str) -> Value {
        self.get(path)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap()
    }
    async fn post(&self, path: &str, data: Value) -> Value {
        self.client
            .post(format!("{}/{path}", self.url))
            .bearer_auth("test")
            .json(&data)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap()
    }
    async fn wait(&self, id: &Value, want: &str) -> Value {
        for _ in 0..100 {
            let v = self.read(&format!("probes/{id}")).await;
            if v["status"] == want
                || !matches!(
                    v["status"].as_str(),
                    Some("RUNNING" | "CANCELLING" | "QUEUED")
                )
            {
                return v;
            }
            tokio::time::sleep(Duration::from_millis(35)).await;
        }
        panic!("run {id} never reached {want}")
    }
}
#[tokio::test]
async fn web_queue_cancel_gallery_and_headers() {
    let s = Setup::new(json!({})).await;
    let admin = Admin::start(&s);
    let body = json!({"probe":"pelican","model":"gpt-test","channel":"main","seed":879});
    let estimate = admin.post("probes/estimate", body.clone()).await;
    assert!(estimate["cost"].as_f64().unwrap() > 0.);
    let slow = admin
        .post("probes/run", json!({"probe":"pelican","channel":"slow"}))
        .await["runId"]
        .clone();
    assert_eq!(admin.wait(&slow, "RUNNING").await["status"], "RUNNING");
    let id = admin.post("probes/run", body.clone()).await["runId"].clone();
    let queued = admin.post("probes/run", body).await["runId"].clone();
    assert_eq!(
        admin.read(&format!("probes/{id}")).await["status"],
        "QUEUED"
    );
    assert_eq!(
        admin
            .post(&format!("probes/{queued}/cancel"), json!({}))
            .await["status"],
        "CANCELLED"
    );
    admin
        .post(&format!("probes/{slow}/cancel"), json!({}))
        .await;
    assert_eq!(admin.wait(&slow, "CANCELLED").await["status"], "CANCELLED");
    let run = admin.wait(&id, "done").await;
    assert_eq!(run["estimate"], estimate);
    assert_eq!(admin.read("probes").await.as_array().unwrap().len(), 3);
    let rows = admin
        .read(&format!(
            "gallery?channel=main&model=gpt-test&seed=879&date={}",
            &run["ts"].as_str().unwrap()[..10]
        ))
        .await;
    assert_eq!(rows[0]["breakdown"]["wheels"], 15, "{run}");
    assert_eq!(admin.read("gallery?seed=1").await, json!([]));
    let aid = rows[0]["artifactId"].as_i64().unwrap();
    let res = admin
        .get(&format!("artifacts/{aid}/preview"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.headers()["content-type"], "image/svg+xml");
    assert_eq!(
        res.headers()["content-security-policy"],
        "default-src 'none'; sandbox"
    );
    assert_eq!(res.headers()["x-content-type-options"], "nosniff");
    let text = res.text().await.unwrap();
    assert!(text.contains("<circle") && !text.contains("evil") && !text.contains("foreignObject"));
    assert_eq!(
        admin
            .get(&format!("artifacts/{}/preview", aid - 1))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
}

#[tokio::test]
async fn schedules_require_paid_and_deep_opt_in() {
    let settings = json!({"schedules":[
        {"everySeconds":3600,"request":{"channel":"main","probe":"pelican"}},
        {"everySeconds":3600,"request":{"channel":"flat","probe":"ladder","tier":"deep"}},
        {"everySeconds":3600,"request":{"channel":"flat","probe":"pelican","seed":33}}
    ]});
    let s = Setup::new(settings).await;
    let admin = Admin::start(&s);
    for _ in 0..50 {
        if !admin.read("probes").await.as_array().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let runs = admin.read("probes").await;
    assert_eq!(runs.as_array().unwrap().len(), 1);
    assert_eq!(runs[0]["channel"], "flat");
    assert_eq!(runs[0]["trigger"], "auto");
    assert_eq!(runs[0]["tier"], "quick");
    let result = admin.wait(&runs[0]["runId"], "done").await;
    assert_eq!(result["cost"], 0.);
    let health = admin.read("channels/flat/scores").await;
    assert!(health[0]["dimensions"]["fidelity"].is_number());
    assert_eq!(health[0]["dimensions"]["performance"], 100.);
}
#[tokio::test]
async fn timeout_is_metered_and_alerted() {
    let s = Setup::new(json!({"timeoutSeconds":1})).await;
    let admin = Admin::start(&s);
    let id = admin
        .post("probes/run", json!({"channel":"slow","probe":"pelican"}))
        .await["runId"]
        .clone();
    let run = admin.wait(&id, "ERROR").await;
    assert_eq!(run["error"], "upstream timeout");
    assert_eq!(run["usage"], run["estimate"]["usage"]);
    assert_eq!(
        admin.read("incidents").await[0]["type"],
        "PROBE_AVAILABILITY"
    );
}
#[cfg(unix)]
#[tokio::test]
async fn optional_behavioral_fpd_defaults_to_tokenizer() {
    use std::os::unix::fs::PermissionsExt;
    let s = Setup::new(json!({})).await;
    let dir = s.root.path().join("fpd");
    fs::create_dir_all(dir.join("bin")).unwrap();
    fs::write(dir.join("bin/fpd.js"), "").unwrap();
    let bun = dir.join("fixture");
    fs::write(&bun,r#"#!/bin/sh
set -eu
case "$*" in *--tokenizer*) ;; *) exit 1 ;; esac
case "$BASE_URL" in http://127.0.0.1:*/*/v1/responses) ;; *) exit 2 ;; esac
echo '{"analysis":{"prediction":"gpt-4.1-mini","probability":0.97},"tokenizer":{"verdict":{"matchesModel":true}}}'
"#).unwrap();
    fs::set_permissions(&bun, fs::Permissions::from_mode(0o700)).unwrap();
    let file = s.root.path().join("data/config.json");
    let mut cfg: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    cfg["bunPath"] = json!(bun);
    cfg["lmDetectorDir"] = json!(dir);
    fs::write(file, cfg.to_string()).unwrap();
    let run = &s
        .cli(&["fpd", "--channel", "main", "--model", "gpt-4.1"])
        .await[0];
    assert_eq!(run["status"], "FAIL", "{run}");
    assert_eq!(run["results"][0]["details"]["behavioral"], "SuspectedSwap");
    assert_eq!(run["results"][0]["details"]["identity"][0], "Exact");
    assert_eq!(run["results"][0]["details"]["externalUsage"]["input"], 0);
}

#[tokio::test]
async fn hidden_system_prompt_over_estimate_still_scores_and_reconciles() {
    let s = Setup::new(json!({})).await;
    let run = &s
        .cli(&[
            "pelican",
            "--channel",
            "sysprompt",
            "--tier",
            "quick",
            "--seed",
            "0",
        ])
        .await[0];
    assert_ne!(run["status"], "ERROR", "{run}");
    assert_eq!(run["usage"]["input"], 4200);
    assert_eq!(run["samples"][0]["overEstimate"], true);
    assert!(run["results"][0]["artifactId"].is_i64());
    let budgeted: i64 = s
        .db()
        .query_row("SELECT tokens FROM probe_budget LIMIT 1", [], |r| r.get(0))
        .unwrap();
    assert_eq!(budgeted, 4232);
}
