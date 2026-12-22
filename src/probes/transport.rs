use super::*;
use reqwest::{Client, RequestBuilder};
use std::time::Instant;

pub(super) fn replayable(r: &Reply) -> bool {
    r.blocks
        .as_ref()
        .and_then(Value::as_array)
        .is_some_and(|blocks| {
            blocks.iter().any(|b| {
                b["type"] == "thinking"
                    && ["thinking", "signature"]
                        .iter()
                        .all(|k| b[k].as_str().is_some_and(|s| !s.is_empty()))
            }) && blocks.iter().filter(|b| b["type"] == "tool_use").count() == 1
        })
        && r.tool
            .as_ref()
            .is_some_and(|t| t["id"].as_str().is_some_and(|id| !id.is_empty()))
}
fn request(
    client: &Client,
    t: &Target<'_>,
    key: &str,
    c: &Call,
    last: Option<&Reply>,
) -> RequestBuilder {
    let base = t.url.trim_end_matches('/');
    let base = base.strip_suffix("/v1").unwrap_or(base);
    let model = &t.model;
    let prompt = &c.prompt;
    let effort = c.effort.map(|i| ["low", "medium", "high"][i]);
    let budget = c.effort.map(|i| [1024, 3072, 8192][i]);
    let mut body = json!({"model":model});
    let req = match t.protocol {
        Protocol::Chat => {
            body["messages"] = json!([{"role":"user","content":prompt}]);
            body["max_completion_tokens"] = json!(c.max);
            if let Some(e) = effort {
                body["reasoning_effort"] = json!(e)
            }
            if let Some(tool) = &c.tool {
                body["tools"] = json!([{"type":"function","function":tool}]);
                body["tool_choice"] = json!("required");
            }
            if c.cache {
                body["stream_options"] = json!({"include_usage":true})
            }
            client
                .post(format!("{base}/v1/chat/completions"))
                .bearer_auth(key)
        }
        Protocol::Responses => {
            body["input"] = json!(prompt);
            body["max_output_tokens"] = json!(c.max);
            if let Some(e) = effort {
                body["reasoning"] = json!({"effort":e})
            }
            if let Some(tool) = &c.tool {
                let mut tool = tool.clone();
                tool["type"] = json!("function");
                body["tools"] = json!([tool]);
                body["tool_choice"] = json!("required");
            }
            client.post(format!("{base}/v1/responses")).bearer_auth(key)
        }
        Protocol::Anthropic => {
            body["max_tokens"] = json!(c.max);
            body["messages"] = json!([{"role":"user","content":prompt}]);
            if c.cache {
                body["messages"][0]["content"] =
                    json!([{"type":"text","text":prompt,"cache_control":{"type":"ephemeral"}}])
            }
            if let Some(n) = budget {
                body["thinking"] = json!({"type":"enabled","budget_tokens":n})
            }
            if let Some(tool) = &c.tool {
                body["tools"] =
                    json!([{"name":tool["name"],"input_schema":tool["parameters"],"strict":true}]);
                if budget.is_none() {
                    body["tool_choice"] = json!({"type":"any"})
                }
            }
            if c.replay {
                let prior = last.unwrap();
                body["messages"] = json!([{"role":"user","content":prompt},{"role":"assistant","content":prior.blocks},
                    {"role":"user","content":[{"type":"tool_result","tool_use_id":prior.tool.as_ref().unwrap()["id"],"content":"ok"}]}]);
            }
            client
                .post(format!("{base}/v1/messages"))
                .header("x-api-key", key)
                .header("anthropic-version", "2023-06-01")
        }
        Protocol::Gemini => {
            let base = base.strip_suffix("/v1beta").unwrap_or(base);
            body = json!({"contents":[{"role":"user","parts":[{"text":prompt}]}],"generationConfig":{"maxOutputTokens":c.max}});
            if let Some(n) = budget {
                body["generationConfig"]["thinkingConfig"] = json!({"thinkingBudget":n})
            }
            if let Some(tool) = &c.tool {
                body["tools"] = json!([{"functionDeclarations":[{"name":tool["name"],"parametersJsonSchema":tool["parameters"]}]}]);
                body["toolConfig"] = json!({"functionCallingConfig":{"mode":"ANY"}});
            }
            let method = if c.cache {
                "streamGenerateContent?alt=sse"
            } else {
                "generateContent"
            };
            client
                .post(format!("{base}/v1beta/models/{model}:{method}"))
                .header("x-goog-api-key", key)
        }
        Protocol::Other => unreachable!(),
    };
    if c.cache && t.protocol != Protocol::Gemini {
        body["stream"] = json!(true)
    }
    req.json(&body)
}

fn usage(r: &mut Reply, u: &Value, protocol: Protocol) -> Result<()> {
    let number = |v: &Value| -> Result<Option<u64>> {
        if v.is_null() {
            return Ok(None);
        }
        Ok(Some(
            v.as_u64()
                .filter(|n| *n <= 1_000_000_000)
                .context("invalid usage")?,
        ))
    };
    let first = |keys: &[&str]| number(keys.iter().find_map(|k| u.get(k)).unwrap_or(&Value::Null));
    r.cached = first(&["cache_read_input_tokens", "cachedContentTokenCount"])?
        .or(number(&u["input_tokens_details"]["cached_tokens"])?)
        .or(number(&u["prompt_tokens_details"]["cached_tokens"])?)
        .unwrap_or(r.cached);
    r.reasoning = first(&["reasoning_tokens", "thoughtsTokenCount"])?
        .or(number(&u["output_tokens_details"]["reasoning_tokens"])?)
        .or(number(&u["completion_tokens_details"]["reasoning_tokens"])?)
        .or(r.reasoning);
    if let Some(n) = first(&["input_tokens", "prompt_tokens", "promptTokenCount"])? {
        r.has_input = true;
        r.usage.input = n + if protocol == Protocol::Anthropic {
            r.cached + first(&["cache_creation_input_tokens"])?.unwrap_or(0)
        } else {
            0
        };
    }
    if let Some(n) = first(&["output_tokens", "completion_tokens", "candidatesTokenCount"])? {
        r.has_output = true;
        r.usage.output = n + if protocol == Protocol::Gemini {
            r.reasoning.unwrap_or(0)
        } else {
            0
        }
    }
    Ok(())
}
fn parse(r: &mut Reply, v: &Value, p: Protocol) -> Result<()> {
    let msg = if v["response"].is_object() {
        &v["response"]
    } else if v["message"].is_object() {
        &v["message"]
    } else {
        v
    };
    if let Some(model) = msg["model"].as_str().or(msg["modelVersion"].as_str()) {
        r.model = Some(model.to_owned())
    }
    usage(r, &msg["usage"], p)?;
    usage(r, &msg["usageMetadata"], p)?;
    let mut tools = vec![];
    let mut text = |v: &Value| {
        if let Some(s) = v.as_str() {
            r.text.push_str(s)
        }
    };
    match p {
        Protocol::Chat => {
            let first = &v["choices"][0];
            let m = &first["message"];
            text(&m["content"]);
            text(&first["delta"]["content"]);
            for b in m["tool_calls"].as_array().into_iter().flatten() {
                let mut call = tool(&b["id"], &b["function"], &b["function"]["arguments"]);
                if b.get("tool_call_id").is_some_and(|id| id != &b["id"])
                    || m.get("tool_call_id").is_some_and(|id| id != &b["id"])
                {
                    call["idMatches"] = json!(false);
                }
                tools.push(call)
            }
        }
        Protocol::Responses => {
            if v["type"] == "response.output_text.delta" {
                text(&v["delta"])
            }
            if msg["output"].is_null() {
                text(&msg["output_text"])
            }
            for b in msg["output"].as_array().into_iter().flatten() {
                if b["type"] == "function_call" {
                    tools.push(tool(&b["call_id"], b, &b["arguments"]))
                }
                if v["type"] != "response.completed" {
                    for part in b["content"].as_array().into_iter().flatten() {
                        text(&part["text"])
                    }
                }
            }
        }
        Protocol::Anthropic => {
            text(&v["delta"]["text"]);
            if let Some(blocks) = v["content"].as_array() {
                let mut chars = 0;
                for b in blocks {
                    match b["type"].as_str() {
                        Some("text") => text(&b["text"]),
                        Some("thinking") => {
                            chars +=
                                b["thinking"].as_str().unwrap_or_default().chars().count() as u64
                        }
                        Some("tool_use") => tools.push(tool(&b["id"], b, &b["input"])),
                        _ => {}
                    }
                }
                if chars > 0 {
                    r.reasoning.get_or_insert(chars.div_ceil(4));
                }
                if !tools.is_empty() {
                    r.blocks = Some(v["content"].clone())
                }
            }
        }
        Protocol::Gemini => {
            for part in v["candidates"][0]["content"]["parts"]
                .as_array()
                .into_iter()
                .flatten()
            {
                if part["thought"] != true {
                    text(&part["text"])
                }
                let b = &part["functionCall"];
                if b.is_object() {
                    tools.push(tool(&b["id"], b, &b["args"]))
                }
            }
        }
        Protocol::Other => unreachable!(),
    }
    if tools.len() == 1 {
        r.tool = tools.pop()
    }
    Ok(())
}
fn tool(id: &Value, t: &Value, args: &Value) -> Value {
    let input = match args.as_str() {
        Some(s) => serde_json::from_str(s).unwrap_or(Value::Null),
        None => args.clone(),
    };
    json!({"id":id,"name":t["name"],"input":input,"idMatches":t.get("tool_call_id").is_none_or(|v|v==id)})
}
pub(super) async fn send(
    client: &Client,
    t: &Target<'_>,
    key: &str,
    c: &Call,
    last: Option<&Reply>,
) -> Result<Reply> {
    let start = Instant::now();
    let elapsed = || start.elapsed().as_secs_f64() * 1000.;
    if c.replay {
        let blocks = last.unwrap().blocks.as_ref().unwrap();
        ensure!(
            blocks.to_string().len() <= 32768,
            "assistant replay exceeds reservation"
        );
    }
    let mut response = request(client, t, key, c, last)
        .send()
        .await
        .map_err(reqwest::Error::without_url)?;
    let mut r = Reply {
        status: response.status().as_u16(),
        ..Default::default()
    };
    let sse = response
        .headers()
        .get("content-type")
        .is_some_and(|v| v.as_bytes().starts_with(b"text/event-stream"));
    let mut bytes = vec![];
    let mut pos = 0;
    let mut first = None;
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)?
    {
        ensure!(
            bytes.len() + chunk.len() <= 2 * 1024 * 1024,
            "upstream response too large"
        );
        bytes.extend_from_slice(&chunk);
        if sse && r.ok() {
            while let Some(n) = bytes[pos..].iter().position(|b| *b == b'\n') {
                let line = std::str::from_utf8(&bytes[pos..pos + n])?;
                pos += n + 1;
                if let Some(data) = line.strip_prefix("data:").map(str::trim)
                    && data != "[DONE]"
                    && !data.is_empty()
                {
                    parse(&mut r, &serde_json::from_str(data)?, t.protocol)?;
                    if !r.text.is_empty() {
                        first.get_or_insert_with(elapsed);
                    }
                }
            }
        } else {
            first.get_or_insert_with(elapsed);
        }
    }
    r.ms = elapsed();
    r.first_ms = first.unwrap_or(r.ms);
    if !r.ok() {
        let error = String::from_utf8_lossy(&bytes).to_ascii_lowercase();
        r.invalid_signature = matches!(r.status, 400 | 422) && error.contains("signature");
        r.unsupported = matches!(r.status, 400 | 404 | 422)
            && (error.contains("unsupported") || error.contains("not support"));
    } else if !sse {
        parse(&mut r, &serde_json::from_slice(&bytes)?, t.protocol)?;
    }
    Ok(r)
}
