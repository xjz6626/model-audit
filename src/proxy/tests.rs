use super::*;
use Protocol::*;
use telemetry::{Timing, json_body, protocol};

fn audit(protocol: Protocol) -> Audit {
    Audit {
        protocol,
        ..Default::default()
    }
}

#[test]
fn routing_and_request_precedence() {
    for (path, p) in [
        ("/v1/messages/count_tokens", Other),
        ("/messages", Anthropic),
        ("/v1/Responses", Responses),
        ("/v1/chat/completions", Chat),
        ("/v1beta/models/gemini-2:generateContent", Gemini),
        ("/v1/models", Other),
    ] {
        assert_eq!(protocol(path), p);
    }
    let mut r = audit(Anthropic);
    let meta = |v| serde_json::from_value::<Metadata>(v).unwrap();
    meta(json!({"model":"claude-opus","stream":true,"thinking":{"type":"disabled"},"output_config":{"effort":"high"}})).apply(&mut r);
    assert_eq!(r.requested_thinking, Some(false));
    assert!(r.stream);
    meta(json!({"reasoning":{"effort":"none"},"reasoning_effort":"max"})).apply(&mut r);
    assert_eq!(r.requested_effort.as_deref(), Some("max"));
    assert_eq!(r.requested_thinking, Some(true));
    let mut r = audit(Gemini);
    r.path = "/v1beta/models/gemini-2:streamGenerateContent".into();
    meta(json!({"generationConfig":{"thinkingConfig":{"thinkingBudget":-1}}})).apply(&mut r);
    assert_eq!(r.requested_model.as_deref(), Some("gemini-2"));
    assert!(r.stream);
    assert_eq!(r.requested_thinking, Some(true));
}

#[test]
fn fingerprint_is_stable_and_excludes_credentials() {
    let mut headers = HeaderMap::new();
    assert_eq!(safe_headers(&headers).1, "minimal");
    for (k, v) in [
        ("authorization", "private"),
        ("set-cookie", "private"),
        ("openai-version", "v"),
        ("server", "s"),
        ("via", "proxy"),
        ("x-amzn-requestid", "id"),
        ("cf-ray", "id"),
        ("x-oneapi-request-id", "id"),
        ("x-upstream", "u"),
        ("x-provider", "p"),
    ] {
        headers.insert(k, v.parse().unwrap());
    }
    let (safe, fp) = safe_headers(&headers);
    assert_eq!(fp, "srv=s|via=proxy|cf=1|amzn=1|newapi=1|up=u|prov=p|oai=v");
    assert_eq!(safe.len(), 8);
}

#[test]
fn json_extractors() {
    let mut r = audit(Anthropic);
    json_body(
        &mut r,
        &json!({"model":"claude","id":"msg_01","stop_reason":"end_turn",
        "content":[{"type":"thinking","thinking":"💡a","signature":"ok"},{"type":"redacted_thinking"}],
        "usage":{"input_tokens":20,"cache_read_input_tokens":10,"cache_creation_input_tokens":3,"output_tokens":42}}),
    );
    assert_eq!(
        (
            r.thinking_blocks,
            r.thinking_chars,
            r.has_thinking_signature
        ),
        (2, 3, true)
    );
    assert_eq!(
        (
            r.input_tokens,
            r.cached_input_tokens,
            r.cache_creation_tokens,
            r.output_tokens
        ),
        (Some(20), Some(10), Some(3), Some(42))
    );
    assert_eq!(r.stop_reason.as_deref(), Some("end_turn"));
    let mut r = audit(Responses);
    json_body(
        &mut r,
        &json!({"status":"completed","output":[{"type":"reasoning","encrypted_content":"yes"}],
        "usage":{"input_tokens_details":{"cached_tokens":3},"output_tokens_details":{"thinking_tokens":23}}}),
    );
    assert_eq!(
        (r.thinking_blocks, r.reasoning_tokens, r.cached_input_tokens),
        (1, Some(23), Some(3))
    );
    assert!(r.has_thinking_signature);
    let mut r = audit(Chat);
    json_body(
        &mut r,
        &json!({"choices":[{"message":{"reasoning_content":"abc"},"finish_reason":"stop"}],
        "usage":{"prompt_tokens":31,"completion_tokens":9,"prompt_tokens_details":{"cached_tokens":1},"completion_tokens_details":{"reasoning_tokens":5}}}),
    );
    assert_eq!(
        (
            r.input_tokens,
            r.cached_input_tokens,
            r.output_tokens,
            r.reasoning_tokens
        ),
        (Some(31), Some(1), Some(9), Some(5))
    );
    assert_eq!(r.thinking_chars, 3);
    json_body(&mut r, &json!({"error":{"message":"test error"}}));
    assert_eq!(r.error_message.as_deref(), Some("upstream_error"));
    let mut r = audit(Gemini);
    json_body(
        &mut r,
        &json!([{"modelVersion":"gemini","candidates":[{"content":{"parts":[{"thought":true,"text":"abc"}]}}]},
        {"responseId":"id","usageMetadata":{"thoughtsTokenCount":8,"cachedContentTokenCount":3}}]),
    );
    assert_eq!(
        (r.thinking_chars, r.reasoning_tokens, r.cached_input_tokens),
        (3, Some(8), Some(3))
    );
    assert_eq!(r.response_id.as_deref(), Some("id"));
}

fn sse(protocol: Protocol, frames: &[Value]) -> Audit {
    let mut r = audit(protocol);
    let mut s = Sse::default();
    s.feed(&mut r, b": ping\n\ndata: broken\n\ndata: [DONE]\n\n", 0.0);
    for (i, frame) in frames.iter().enumerate() {
        let data = format!("event: fixture\r\ndata: {frame}\r\n\r\n");
        for byte in data.as_bytes().chunks(1) {
            s.feed(&mut r, byte, 100.0 * i as f64);
        }
    }
    s.finish(&mut r, Duration::from_millis(100 * frames.len() as u64));
    r
}

#[test]
fn anthropic_fragmented_stream_including_tools_and_final_frame() {
    let r = sse(
        Anthropic,
        &[
            json!({"type":"message_start","message":{"id":"msg_01","model":"claude","usage":{"input_tokens":14}}}),
            json!({"type":"content_block_start","content_block":{"type":"thinking","thinking":"初"}}),
            json!({"type":"content_block_delta","delta":{"type":"thinking_delta","thinking":"💡"}}),
            json!({"type":"content_block_delta","delta":{"type":"signature_delta","signature":"yes"}}),
            json!({"type":"content_block_delta","delta":{"type":"text_delta","text":"ok"}}),
            json!({"type":"content_block_delta","delta":{"type":"input_json_delta","partial_json":"{}"}}),
            json!({"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":96}}),
        ],
    );
    assert_eq!(
        (
            r.thinking_blocks,
            r.thinking_chars,
            r.has_thinking_signature
        ),
        (1, 3, true)
    );
    assert_eq!(
        (
            r.input_tokens,
            r.output_tokens,
            r.ttft_ms,
            r.stream_duration_ms
        ),
        (Some(14), Some(96), Some(200), Some(500))
    );
    assert_eq!(
        (
            r.sse_chunk_count,
            r.avg_chunk_chars,
            r.avg_chunk_interval_ms,
            r.tps
        ),
        (3, Some(2.0), Some(150.0), Some(192.0))
    );
    assert_eq!(r.stop_reason.as_deref(), Some("tool_use"));
    assert_eq!(r.returned_model.as_deref(), Some("claude"));
}

#[test]
fn responses_reasoning_items_and_stream_error() {
    let r = sse(
        Responses,
        &[
            json!({"type":"response.created","response":{"id":"resp_1","model":"gpt-6","usage":{"output_tokens_details":{"reasoning_tokens":5}}}}),
            json!({"type":"response.output_item.added","item":{"type":"reasoning"}}),
            json!({"type":"response.reasoning_summary_text.delta","delta":"thought"}),
            json!({"type":"response.output_item.done","item":{"type":"reasoning","encrypted_content":"yes"}}),
            json!({"type":"response.function_call_arguments.delta","delta":"{}"}),
            json!({"type":"response.custom_tool_call_input.delta","delta":"call"}),
            json!({"type":"response.failed","response":{"status":"failed","error":{"message":"oops"},"usage":{"output_tokens_details":{"reasoning_tokens":0}}}}),
        ],
    );
    assert_eq!(r.response_id.as_deref(), Some("resp_1"));
    assert_eq!(
        (
            r.thinking_blocks,
            r.thinking_chars,
            r.reasoning_tokens,
            r.sse_chunk_count
        ),
        (1, 7, Some(5), 3)
    );
    assert!(r.has_thinking_signature);
    assert_eq!(r.error_message.as_deref(), Some("upstream_error"));
    assert_eq!(r.stop_reason.as_deref(), Some("failed"));
}

#[test]
fn hidden_reasoning_visible_tail_tps_and_short_burst() {
    let mut r = audit(Responses);
    r.output_tokens = Some(100);
    r.reasoning_tokens = Some(80);
    let mut s = Sse::default();
    s.feed(
        &mut r,
        b"data: {\"type\":\"response.output_text.delta\",\ndata: \"delta\":\"x\"}\n\n",
        500.,
    );
    s.finish(&mut r, Duration::from_secs(1));
    assert_eq!(r.tps, Some(40.));
    for (out, total, expected) in [(99, 1000, None), (100, 700, None)] {
        r.tps = None;
        r.output_tokens = Some(out);
        s.timing.finish(&mut r, Duration::from_millis(total));
        assert_eq!(r.tps, expected);
    }
    let mut r = audit(Chat);
    r.output_tokens = Some(10);
    Timing::default().finish(&mut r, Duration::from_millis(299));
    assert_eq!(r.tps, None);
    Timing::default().finish(&mut r, Duration::from_millis(300));
    assert_eq!(r.tps, Some(33.33));
}

#[test]
fn chat_and_gemini_streams() {
    let r = sse(
        Chat,
        &[
            json!({"id":"chatcmpl-1","model":"grok-4","choices":[{"delta":{"reasoning_content":"abc","content":"ab"}}]}),
            json!({"id":"ignored","choices":[{"finish_reason":"stop"}],"usage":{"completion_tokens":2}}),
        ],
    );
    assert_eq!(r.response_id.as_deref(), Some("chatcmpl-1"));
    assert_eq!(
        (r.thinking_chars, r.sse_chunk_count, r.output_tokens),
        (3, 2, Some(2))
    );
    let r = sse(
        Gemini,
        &[
            json!({"modelVersion":"gemini-2","responseId":"abc","candidates":[{"content":{"parts":[{"thought":true,"text":"why"}]}}]}),
            json!({"candidates":[{"content":{"parts":[{"text":"answer","thoughtSignature":"yes"}]},"finishReason":"STOP"}],
            "usageMetadata":{"promptTokenCount":30,"candidatesTokenCount":10,"thoughtsTokenCount":5}}),
        ],
    );
    assert_eq!(
        (
            r.thinking_chars,
            r.sse_chunk_count,
            r.output_tokens,
            r.reasoning_tokens
        ),
        (3, 2, Some(10), Some(5))
    );
    assert!(r.has_thinking_signature);
    assert_eq!(r.stop_reason.as_deref(), Some("STOP"));
}

#[test]
fn bounded_parsers_and_cadence() {
    let mut buf = Buffer::default();
    buf.push(&vec![1; JSON_CAP]);
    assert!(!buf.capped);
    buf.push(&[1]);
    assert!(buf.capped && buf.body.capacity() == 0);
    for chunk in [
        vec![b'a'; 65537],
        format!(
            "data: {}\ndata: {}\ndata: {}",
            "x".repeat(64000),
            "x".repeat(64000),
            "x".repeat(4000)
        )
        .into_bytes(),
    ] {
        let mut r = audit(Chat);
        let mut s = Sse::default();
        for slice in chunk.chunks(1024) {
            s.feed(&mut r, slice, 1.);
        }
        assert!(r.parse_capped);
    }
    let mut r = audit(Chat);
    let mut s = Sse::default();
    for (ms, text) in [(10., ""), (11., "💡"), (50., "z")] {
        s.feed(
            &mut r,
            format!(
                "data: {}\n\n",
                json!({"choices":[{"delta":{"content":text}}]})
            )
            .as_bytes(),
            ms,
        );
    }
    s.finish(&mut r, Duration::from_millis(100));
    assert_eq!((r.visible_text_bytes, r.visible_text_chars), (5, 2));
    assert_eq!(r.ttft_visible_ms, Some(11));
    assert_eq!(r.inter_event_ms_p95, Some(39.));
    assert_eq!(r.burst_ratio, Some(0.5));
    assert_eq!(r.empty_delta_ratio, Some(1. / 3.));
}

#[test]
fn distinct_signature_formats_and_fragments() {
    let r = sse(
        Anthropic,
        &[
            json!({"type":"content_block_delta","delta":{"type":"signature_delta","signature":"YW"}}),
            json!({"type":"content_block_delta","delta":{"type":"signature_delta","signature":"Jj"}}),
            json!({"type":"content_block_delta","delta":{"type":"input_json_delta","partial_json":"{}"}}),
        ],
    );
    assert_eq!(r.signature_kind.as_deref(), Some("claude"));
    assert_eq!(
        (
            r.signature_length,
            r.signature_fragment_count,
            r.tool_argument_bytes
        ),
        (4, 2, 2)
    );
    let mut g = audit(Gemini);
    json_body(
        &mut g,
        &json!({"candidates":[{"content":{"parts":[{"thoughtSignature":"bad!"}]}}]}),
    );
    assert_eq!(g.signature_kind.as_deref(), Some("gemini"));
    assert_eq!(g.signature_format_valid, Some(false));
    let mut o = audit(Responses);
    json_body(
        &mut o,
        &json!({"output":[{"type":"reasoning","encrypted_content":"YWJj"}]}),
    );
    assert_eq!(o.signature_kind.as_deref(), Some("openai_encrypted"));
}

#[test]
fn request_cap_does_not_block_sse_or_synthesize_terminal() {
    for (suffix, end) in [("\n", false), ("\n\n", true)] {
        let mut r = audit(Responses);
        r.request_capped = true;
        r.parse_capped = true;
        let mut s = Sse::default();
        s.feed(&mut r, format!("data: [DONE]{suffix}").as_bytes(), 1.);
        s.finish(&mut r, Duration::from_secs(1));
        assert_eq!(s.terminal, end);
    }
}

#[test]
fn disconnect_after_terminal_preserves_both_facts() {
    for (terminal, error, complete) in [
        (true, false, true),
        (true, true, false),
        (false, false, false),
    ] {
        let mut r = Audit {
            status: 200,
            error_schema: error.then(|| "error".into()),
            ..Default::default()
        };
        finish_status(&mut r, "client_disconnect", true, terminal);
        assert_eq!(r.transport_end, "client_disconnect");
        assert_eq!(r.protocol_terminal, terminal);
        assert_eq!(r.completed, complete);
    }
}

#[test]
fn unsafe_paths_are_rejected() {
    for path in [
        "/v1/./messages",
        "/u/a/../b",
        "/v1/messages/%2e%2E/models",
        "/v1/.%2e",
        "/v1/%2E/models",
        "/v1/..%2Fmodels",
        "/v1\\models",
        "/v1/%5Cmodels",
    ] {
        assert!(unsafe_path(path), "{path}");
    }
    for path in ["/", "/v1/messages", "/v1/models/gpt-6.1", "/v1/a..b/.well"] {
        assert!(!unsafe_path(path), "{path}");
    }
}

#[test]
fn truncated_sse_retains_model_unless_upstream_failed() {
    let start = json!({"type":"message_start","message":{"id":"msg_01","model":"swapped"}});
    let failure = json!({"type":"error","error":{"type":"overloaded_error"}});
    for (reason, status, error, termination, retained) in [
        ("eof", 200, false, "incomplete", true),
        ("stream_error", 200, false, "stream_error", true),
        ("client_disconnect", 200, false, "client_disconnect", true),
        ("eof", 200, true, "upstream_error", false),
        ("eof", 500, false, "http_error", false),
    ] {
        let mut r = audit(Anthropic);
        r.status = status;
        let mut s = Sse::default();
        s.feed(&mut r, format!("data: {start}\n\n").as_bytes(), 1.);
        if error {
            s.feed(&mut r, format!("data: {failure}\n\n").as_bytes(), 2.);
        }
        settle(&mut r, &mut s, Duration::from_secs(1), reason, true);
        assert_eq!(r.termination_reason, termination);
        assert_eq!(r.returned_model.as_deref(), retained.then_some("swapped"));
        assert_eq!(r.response_id.as_deref(), retained.then_some("msg_01"));
    }
}

#[test]
fn audited_protocols_request_identity_encoding() {
    for (protocol, expected) in [(Anthropic, "identity"), (Other, "gzip, br")] {
        let mut headers = HeaderMap::new();
        headers.insert(header::ACCEPT_ENCODING, "gzip, br".parse().unwrap());
        forward_headers(&mut headers, protocol);
        assert_eq!(headers[header::ACCEPT_ENCODING], expected);
    }
}

#[test]
fn sample_counts_merge_case_variants_and_skip_nulls() {
    let mut db = rusqlite::Connection::open_in_memory().unwrap();
    storage::init(&mut db, &config::parse_config("{}").unwrap()).unwrap();
    for (model, payload) in [
        (
            Some("gpt-6"),
            json!({"provider":"other","requestedModel":"GPT-6","alerts":[]}),
        ),
        (
            Some("gpt-6"),
            json!({"provider":"other","requestedModel":"gpt-6","alerts":[]}),
        ),
        (
            Some("gpt-6"),
            json!({"provider":"other","requestedModel":"gpt-6","alerts":[{}]}),
        ),
        (Some("gpt-6"), json!({"provider":"other","alerts":[]})),
        (
            None,
            json!({"provider":"other","requestedModel":"x","alerts":[]}),
        ),
        (Some(""), json!({"provider":"other","requestedModel":""})),
    ] {
        db.execute(
            "INSERT INTO audits(ts,source,model,completed,payload) VALUES('','front',?,1,?)",
            rusqlite::params![model, payload.to_string()],
        )
        .unwrap();
    }
    assert_eq!(
        sample_counts(&db).unwrap(),
        json!({"other::gpt-6":{"key":"other::gpt-6","sampleCount":2}})
    );
}

fn request(method: Method, url: &str, body: Body, aborted: &Arc<AtomicBool>) -> reqwest::RequestBuilder {
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let mut headers = HeaderMap::new();
    let request = attach_body(
        client.request(method, url),
        &mut headers,
        body,
        Chat,
        Arc::default(),
        aborted.clone(),
    );
    request.headers(headers)
}

#[test]
fn only_real_request_bodies_are_forwarded() {
    for method in [Method::GET, Method::POST, Method::DELETE, Method::OPTIONS] {
        for (body, present) in [(Body::empty(), false), (Body::from("{}"), true)] {
            let sent = request(method.clone(), "http://localhost/", body, &Arc::default())
                .build()
                .unwrap();
            assert_eq!(sent.body().is_some(), present, "{method}");
            assert_eq!(
                sent.headers().contains_key(header::TRANSFER_ENCODING),
                present,
                "{method}"
            );
        }
    }
}

#[tokio::test]
async fn send_failures_are_attributed() {
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent = (format!("http://{}/", silent.local_addr().unwrap()), silent);
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let refused = format!("http://{}/", closed.local_addr().unwrap());
    drop(closed);
    let broken = Body::from_stream(futures_util::stream::iter([
        Ok("{"),
        Err(std::io::Error::other("client went away")),
    ]));
    for (url, body, limit, status, reason) in [
        (&silent.0, Body::empty(), 50, 504, "upstream_timeout"),
        (&refused, Body::empty(), 5000, 502, "connection_failure"),
        (&silent.0, broken, 5000, 400, "client_disconnect"),
    ] {
        let aborted = Arc::default();
        let request = request(Method::POST, url, body, &aborted);
        let failure = send(request, Duration::from_millis(limit), &aborted)
            .await
            .unwrap_err();
        assert_eq!((failure.0.as_u16(), failure.1), (status, reason));
    }
}

#[tokio::test]
async fn idle_body_ends_cleanly_and_releases_its_permit() {
    let permits = Arc::new(Semaphore::new(1));
    let stalled = futures_util::stream::iter([Ok::<_, std::io::Error>("abc")])
        .chain(futures_util::stream::pending());
    let upstream = axum::http::Response::new(reqwest::Body::wrap_stream(stalled));
    let body = plain_body(
        upstream.into(),
        Duration::from_millis(50),
        permits.clone().try_acquire_owned().unwrap(),
    );
    assert_eq!(permits.available_permits(), 0);
    let data = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    assert_eq!(&data[..], b"abc");
    assert_eq!(permits.available_permits(), 1);
}
