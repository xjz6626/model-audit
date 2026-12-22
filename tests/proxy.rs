use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::Request,
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};
use std::{
    convert::Infallible,
    fs,
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::Duration,
};
use tokio::{net::TcpListener, sync::Notify};

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        self.0.kill().unwrap();
        self.0.wait().unwrap();
    }
}

const FIRST: &str = "data: {\"type\":\"response.output_text.delta\",\"delta\":\"abc\"}\r\n\r\n";
const LAST: &str = concat!(
    "data: {\"type\":\"response.output_text.delta\",\"delta\":\"d\"}\n\n",
    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_2\",\"model\":\"gpt-6\",\"status\":\"completed\",\"usage\":{\"output_tokens\":50}}}\n\n",
    "data: [DONE]\n\n"
);

async fn mock(req: Request, release: Arc<Notify>) -> Response {
    let (parts, body) = req.into_parts();
    let data = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    match parts.uri.path() {
        "/base/v1/messages"=>{
            assert_eq!(parts.uri.query(),Some("beta=true"));
            assert_eq!(parts.headers["authorization"],"test-client");
            assert_eq!(serde_json::from_slice::<Value>(&data).unwrap()["model"],"aws-quick/smart");
            ([("x-provider","fixture"),("cf-ray","ray"),("x-private","private")],
                Json(json!({"model":"claude-haiku-4","id":"msg_01abc","usage":{"input_tokens":23,"output_tokens":15},
                    "content":[{"type":"text","text":"reply"}],"stop_reason":"end_turn"}))).into_response()
        }
        "/base/v1/responses"=>{
            let stream=async_stream::stream! {
                yield Ok::<_,Infallible>(Bytes::from_static(FIRST.as_bytes()));
                // Only the client receiving the first chunk can unblock the rest.
                release.notified().await;
                yield Ok(Bytes::from_static(LAST.as_bytes()));
            };
            ([("content-type","text/event-stream; charset=utf-8")],Body::from_stream(stream)).into_response()
        }
        "/base/v1beta/models/gemini-2:generateContent"=>Json(json!({"modelVersion":"gemini-2","responseId":"sample","usageMetadata":{"candidatesTokenCount":7}})).into_response(),
        "/base/echo"=>data.into_response(),
        _=>panic!("unexpected URI {}",parts.uri),
    }
}

#[tokio::test]
async fn real_proxy_streaming_and_persistence() {
    let release = Arc::new(Notify::new());
    let signal = release.clone();
    let app = Router::new().fallback(move |req: Request| mock(req, signal.clone()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = format!("http://{}/base", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    fs::create_dir(&data).unwrap();
    fs::write(
        data.join("config.json"),
        json!({"upstream":format!("{upstream}/"),"listenPort":0,
        "anomaly":{"autoVerifyFreeOnAnomaly":false}})
        .to_string(),
    )
    .unwrap();
    let mut child = Server(
        Command::new(env!("CARGO_BIN_EXE_model-audit"))
            .current_dir(dir.path())
            .env_remove("MODEL_AUDIT_API_KEY")
            .env("NO_PROXY", "127.0.0.1")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    BufReader::new(child.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let url = line.split_whitespace().nth(2).unwrap();
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let health = client
        .get(format!("{url}/_audit/health"))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(health["pid"], child.0.id());
    assert_eq!(health["upstream"], upstream);
    assert_eq!(health["counters"]["other"]["requests"], 0);
    let res=client.post(format!("{url}/v1/messages?beta=true")).header("authorization","test-client")
        .json(&json!({"model":"aws-quick/smart","thinking":{"type":"adaptive"},"messages":[{"content":"not logged"}]}))
        .send().await.unwrap();
    assert_eq!(res.headers()["x-private"], "private");
    let json = res.json::<Value>().await.unwrap();
    assert_eq!(json["content"][0]["text"], "reply");

    let mut sse = client
        .post(format!("{url}/v1/responses"))
        .json(&json!({"model":"codex/gpt-6","stream":true}))
        .send()
        .await
        .unwrap();
    let mut first = vec![];
    while first.len() < FIRST.len() {
        first.extend_from_slice(&sse.chunk().await.unwrap().unwrap());
    }
    assert_eq!(first, FIRST.as_bytes());
    release.notify_one();
    assert_eq!(sse.text().await.unwrap(), LAST);

    let gemini = client
        .post(format!(
            "{url}/v1beta/models/gemini-2:generateContent?key=private"
        ))
        .body("{}")
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(gemini["responseId"], "sample");
    let echo = client
        .put(format!("{url}/echo"))
        .body(vec![0, 1, 255])
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(&echo[..], &[0, 1, 255]);
    let ws = client
        .get(format!("{url}/echo"))
        .header("upgrade", "websocket")
        .send()
        .await
        .unwrap();
    assert_eq!(ws.status(), 426);
    let stats = client
        .get(format!("{url}/_audit/stats"))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(
        stats["counters"]["cc-aws"],
        json!({"requests":1,"audited":1,"alerts":1})
    );
    assert_eq!(stats["counters"]["codex-relay"]["alerts"], 0);
    assert_eq!(
        stats["counters"]["other"],
        json!({"requests":2,"audited":1,"alerts":0})
    );
    assert_eq!(
        stats["baselines"]["models"]["cc-aws::aws-quick/smart"]["sampleCount"],
        0
    );
    assert_eq!(
        stats["baselines"]["models"]["codex-relay::codex/gpt-6"]["sampleCount"],
        1
    );
    assert_eq!(stats["recentAlerts"][0]["type"], "MODEL_MISMATCH");
    let raw = fs::read_to_string(data.join("audit.jsonl")).unwrap();
    for private in ["private", "test-client", "not logged", "reply"] {
        assert!(!raw.contains(private));
    }
    let rows: Vec<Value> = raw
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["headersFingerprint"], "cf=1|prov=fixture");
    assert_eq!(rows[0]["alerts"][0]["type"], "MODEL_MISMATCH");
    assert_eq!(rows[0]["requestedThinking"], true);
    assert_eq!(rows[1]["sseChunkCount"], 2);
    assert_eq!(rows[1]["avgChunkChars"], 2.0);
    assert!(rows[1]["ttftMs"].is_number());
    assert_eq!(rows[1]["outputTokens"], 50);
    assert_eq!(rows[2]["requestedModel"], "gemini-2");
    assert!(!data.join("verify-cooldown.json").exists());
}

#[cfg(unix)]
#[tokio::test]
async fn concurrent_mismatches_reserve_only_one_free_verification() {
    use std::os::unix::fs::PermissionsExt;
    let app = Router::new().fallback(|| async { Json(json!({"model":"unexpected"})) });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let data = root.join("data");
    fs::create_dir(&data).unwrap();
    fs::create_dir_all(root.join("fpd/bin")).unwrap();
    fs::write(root.join("fpd/bin/fpd.js"), "").unwrap();
    let fixture = root.join("bun");
    fs::write(
        &fixture,
        r#"#!/bin/sh
echo '{"analysis":{"prediction":"claude-opus-4"}}'
"#,
    )
    .unwrap();
    fs::set_permissions(&fixture, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(
        data.join("config.json"),
        json!({"upstream":upstream,"listenPort":0,
        "bunPath":fixture,"lmDetectorDir":"fpd","anomaly":{"autoVerifyPaidOnAnomaly":true}})
        .to_string(),
    )
    .unwrap();
    let mut child = Server(
        Command::new(env!("CARGO_BIN_EXE_model-audit"))
            .arg("serve")
            .current_dir(root)
            .env("MODEL_AUDIT_API_KEY", root.as_os_str())
            .env("NO_PROXY", "127.0.0.1")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    BufReader::new(child.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let url = line.split_whitespace().nth(2).unwrap();
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let mut tasks = tokio::task::JoinSet::new();
    for (path, model) in [
        ("messages", "aws-quick/smart"),
        ("messages", "aws-quick/smart"),
        ("responses", "gpt-6"),
    ] {
        let request = client
            .post(format!("{url}/v1/{path}"))
            .json(&json!({"model":model}));
        tasks.spawn(async move { request.send().await.unwrap().bytes().await.unwrap() });
    }
    tasks.join_all().await;
    client
        .get(format!("{url}/_audit/stats"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let cooldown: Value =
        serde_json::from_slice(&fs::read(data.join("verify-cooldown.json")).unwrap()).unwrap();
    assert!(cooldown["cc-aws"].is_i64());
    assert!(cooldown.get("codex-relay").is_none());
    let path = data.join("verify.jsonl");
    tokio::time::timeout(Duration::from_secs(4), async {
        while !path.exists() || fs::metadata(&path).unwrap().len() == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let record: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert_eq!(record["trigger"], "auto-anomaly");
    assert_eq!(record["provider"], "cc-aws");
    assert_eq!(record["count"], 3);
    assert_eq!(record["suspectedSwap"], false);
    assert_eq!(
        fs::read_to_string(data.join("alerts.jsonl"))
            .unwrap()
            .lines()
            .count(),
        3
    );
}
