use crate::{
    config::{self, ALERTS, COOLDOWN, RUNS, VERIFY},
    identity::{self, normalize},
    types::{Candidate, Provider, ServerConfig, VerifyRecord, fixed},
};
use anyhow::{Context, Result, bail, ensure};
use chrono::Utc;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::Stdio,
};
use tokio::process::Command;

const ENTRIES: [&str; 3] = ["bin/fpd.js", "node_modules/lmfpd/bin/fpd.js", "cli/fpd.ts"];

fn entry(dir: &Path) -> Option<PathBuf> {
    ENTRIES.iter().map(|p| dir.join(p)).find(|p| p.is_file())
}

fn bun(cfg: &ServerConfig) -> Result<Command> {
    let path = Path::new(&cfg.bun_path);
    Ok(if path.is_file() {
        Command::new(path.canonicalize()?)
    } else {
        Command::new("bun")
    })
}

fn tokenizer(raw: &Value) -> Option<Value> {
    let obj = raw.as_object()?;
    let mut out = json!({"matchesModel":null});
    for (dest, names) in [
        ("tokenizerClass", &["tokenizerClass", "class", "label"][..]),
        ("lab", &["lab"][..]),
        ("matchesModel", &["matchesModel", "match"][..]),
        ("summary", &["summary", "status"][..]),
    ] {
        if let Some(v) = names
            .iter()
            .find_map(|k| obj.get(*k).filter(|v| !v.is_null()))
        {
            out[dest] = v.clone();
        }
    }
    Some(out)
}

fn summarize(aliases: &crate::types::Aliases, r: &mut VerifyRecord, parsed: &Value, stderr: &str) {
    let round = &parsed["rounds"][0];
    let analysis = if parsed["analysis"].is_null() {
        &round["analysis"]
    } else {
        &parsed["analysis"]
    };
    for sample in round["samples"].as_array().into_iter().flatten() {
        if let Some(m) = sample["responseModel"].as_str()
            && !m.is_empty()
            && !r.response_models.iter().any(|s| s == m)
        {
            r.response_models.push(m.to_owned());
        }
    }
    r.top_candidates = analysis["results"]
        .as_array()
        .into_iter()
        .flatten()
        .take(5)
        .enumerate()
        .map(|(idx, v)| Candidate {
            model: v["model"].as_str().unwrap_or_default().to_owned(),
            score: fixed(
                v["probability"]
                    .as_f64()
                    .or_else(|| v["score"].as_f64())
                    .unwrap_or_default(),
                4,
            ),
            rank: idx + 1,
        })
        .collect();
    r.winner = analysis["prediction"]
        .as_str()
        .map(str::to_owned)
        .or_else(|| r.top_candidates.first().map(|c| c.model.clone()));
    r.confidence = analysis["probability"].as_f64().map(|v| fixed(v, 4));
    r.tokenizer_verdict = tokenizer(&parsed["tokenizer"]["verdict"]);
    if analysis.is_null() && r.exit_code != 0 {
        r.error = Some(if stderr.trim().is_empty() {
            format!("exit {}", r.exit_code)
        } else {
            stderr.trim().chars().take(400).collect()
        });
    }
    let Some(winner) = r.winner.as_deref().filter(|s| !s.is_empty()) else {
        let error = if let Some(error) = round["error"].as_str().filter(|s| !s.is_empty()) {
            error.to_owned()
        } else if !stderr.trim().is_empty() {
            let mut lines = stderr.trim().lines().rev();
            let last = lines.next().unwrap();
            match lines.next() {
                Some(prev) => format!("{prev} | {last}"),
                None => last.to_owned(),
            }
        } else {
            format!("exitCode={}", r.exit_code)
        };
        r.verdict_note = format!("指纹检测未产出评分: {error}");
        return;
    };
    let model = &r.requested_model;
    let identity = identity::resolve(model, winner, aliases);
    let mismatch = r
        .tokenizer_verdict
        .as_ref()
        .is_some_and(|v| v["matchesModel"] == false);
    if r.exit_code == 0
        && r.confidence.is_some_and(|c| (0.6..=1.0).contains(&c))
        && identity != identity::IdentityVerdict::Unknown
    {
        r.suspected_swap = identity.mismatch() || mismatch;
        r.verdict = if r.suspected_swap {
            "SuspectedSwap"
        } else {
            "Consistent"
        }
        .into();
    }
    r.verdict_note = format!(
        "{} req={model} winner={winner} identity={identity:?} tokenizerMismatch={mismatch}",
        r.verdict
    );
}

pub async fn verify(
    cfg: &ServerConfig,
    provider: Provider,
    model: Option<&str>,
    count: u8,
    tokenizer: bool,
    trigger: &str,
    channel: Option<&crate::types::ChannelConfig>,
) -> Result<VerifyRecord> {
    let dir = &cfg.lm_detector_dir;
    let script = entry(dir)
        .with_context(|| format!("未找到 lm-detector / lmfpd 入口: {}", dir.display()))?
        .canonicalize()?;
    let key = match channel {
        Some(c) => std::env::var(
            c.api_key_env
                .as_ref()
                .context("channel requires apiKeyEnv for direct verification")?,
        )?,
        None => config::api_key()?,
    };
    ensure!(!key.is_empty(), "未设置 MODEL_AUDIT_API_KEY（请检查 .env）");
    let model = model.filter(|m| !m.is_empty());
    let relay_model = |configured: &str, fallback: &str| {
        let selected = model.unwrap_or(configured);
        if selected.is_empty() {
            fallback.to_owned()
        } else {
            selected.trim().to_owned()
        }
    };
    let (api, suffix, requested_model) = match provider {
        Provider::CcAws => {
            let mut name = normalize(model.unwrap_or(&cfg.defaults.cc_model));
            if name.is_empty() {
                name = "claude-opus-5-5".to_owned();
            }
            ("message", "", name)
        }
        Provider::GrokRelay => (
            "chatcompletion",
            "/v1",
            relay_model(&cfg.defaults.grok_model, "grok-4.6"),
        ),
        _ => (
            "responses",
            "/v1/responses",
            relay_model(&cfg.defaults.codex_model, "gpt-6.3-astra"),
        ),
    };
    let mut cmd = bun(cfg)?;
    cmd.current_dir(dir)
        .arg("run")
        .arg(script)
        .args([
            "--json",
            "--no-update-check",
            "-a",
            api,
            "--count",
            &count.to_string(),
            "-p",
            "1",
            "-n",
            "1",
            "--timeout",
            "120",
        ])
        .env("API_KEY", &key)
        .env(
            "BASE_URL",
            format!(
                "{}{suffix}",
                channel
                    .map_or(&cfg.upstream, |c| &c.upstream)
                    .trim_end_matches('/')
            ),
        )
        .env("MODEL", &requested_model)
        .env("FPD_NO_UPDATE_CHECK", "1")
        .stdin(Stdio::null())
        .kill_on_drop(true);
    if tokenizer {
        cmd.arg("--tokenizer");
    }
    let output = cmd.output().await.context("start lmfpd with Bun")?;
    let exit_code = output.status.code().unwrap_or(-1);
    let stdout = config::redact(&String::from_utf8_lossy(&output.stdout), &key);
    let stderr = config::redact(&String::from_utf8_lossy(&output.stderr), &key);
    let raw = serde_json::from_str::<Value>(&stdout).unwrap_or_else(|_| {
        json!({
            "exitCode":exit_code,"stdout":stdout.chars().take(4000).collect::<String>(),
            "stderr":stderr.chars().take(4000).collect::<String>()
        })
    });
    let ts = config::now();
    let stamp = ts.replace([':', '.'], "-");
    let path = std::env::current_dir()?
        .join(RUNS)
        .join(format!("{stamp}-{provider}.json"));
    let mut record = VerifyRecord {
        ts,
        trigger: trigger.to_owned(),
        provider,
        requested_model,
        api: api.to_owned(),
        count,
        tokenizer_used: tokenizer,
        exit_code,
        response_models: vec![],
        winner: None,
        confidence: None,
        top_candidates: vec![],
        tokenizer_verdict: None,
        suspected_swap: false,
        verdict: "Inconclusive".into(),
        channel_slug: channel.map(|c| c.slug.clone()),
        verdict_note: String::new(),
        raw_output_file: Some(path.clone()),
        error: None,
    };
    summarize(
        channel
            .map(|c| &c.allowed_aliases)
            .unwrap_or(&Default::default()),
        &mut record,
        &raw,
        &stderr,
    );
    crate::storage::verification(cfg, &record)?;
    let _lock = config::lock()?;
    fs::create_dir_all(RUNS)?;
    config::write(&path, &raw)?;
    config::append(VERIFY, &record, &key)?;
    if record.suspected_swap {
        config::append(
            ALERTS,
            &json!({
                "ts":record.ts,"source":"verify-fpd","provider":provider,"type":"FPD_DEGRADATION","severity":"high",
                "requestedModel":record.requested_model,"returnedModel":record.response_models.first().or(record.winner.as_ref()),
                "message":record.verdict_note,"details":{"winner":record.winner,"confidence":record.confidence,
                    "topCandidates":record.top_candidates.iter().take(3).collect::<Vec<_>>(),"rawOutputFile":path}
            }),
            &key,
        )?;
    }
    Ok(record)
}

// Caller holds the data lock until the cooldown reservation has been written.
pub fn background(cfg: ServerConfig, provider: Provider, model: Option<String>) -> Result<()> {
    if !cfg.free_providers.contains(&provider) || !cfg.anomaly.auto_verify_free_on_anomaly {
        return Ok(());
    }
    let mut cooldowns: BTreeMap<Provider, i64> = config::read(COOLDOWN)?;
    let now = Utc::now().timestamp_millis();
    if let Some(last) = cooldowns.get(&provider)
        && ((now - *last) as f64) < cfg.anomaly.auto_verify_cooldown_minutes * 60000.0
    {
        return Ok(());
    }
    cooldowns.insert(provider, now);
    config::write(COOLDOWN, &cooldowns)?;
    tokio::spawn(async move {
        if let Err(e) = verify(
            &cfg,
            provider,
            model.as_deref(),
            3,
            true,
            "auto-anomaly",
            None,
        )
        .await
        {
            eprintln!("auto-verify {provider}: {e:#}");
        }
    });
    Ok(())
}

async fn install(cfg: &ServerConfig, dir: &Path, args: &[&str]) -> Result<()> {
    let status = bun(cfg)?.current_dir(dir).args(args).status().await?;
    ensure!(
        status.success(),
        "bun {} exited with {status}",
        args.join(" ")
    );
    Ok(())
}

pub async fn update(cfg: &ServerConfig) -> Result<()> {
    let dest = std::path::absolute(&cfg.lm_detector_dir)?;
    let parent = dest
        .parent()
        .context("lmDetectorDir must be a dedicated directory")?;
    fs::create_dir_all(parent)?;
    let exists = dest.try_exists()?;
    if exists
        && (dest.is_symlink() || (entry(&dest).is_none() && fs::read_dir(&dest)?.next().is_some()))
    {
        bail!("refusing to replace unrelated directory {}", dest.display());
    }
    // Build beside the destination so the current installation survives any install failure.
    let tmp = tempfile::tempdir_in(parent)?;
    let project = tmp.path().join("project");
    fs::create_dir(&project)?;
    fs::write(project.join("package.json"), "{}\n")?;
    install(cfg, &project, &["add", "--no-cache", "lmfpd@latest"]).await?;
    let new = tmp.path().join("new");
    fs::rename(project.join("node_modules/lmfpd"), &new)?;
    install(cfg, &new, &["install", "--production", "--no-cache"]).await?;
    ensure!(entry(&new).is_some(), "missing lmfpd entry after install");
    let old = tmp.path().join("old");
    if exists {
        fs::rename(&dest, &old)?;
    }
    if let Err(e) = fs::rename(&new, &dest) {
        if exists && let Err(restore) = fs::rename(&old, &dest) {
            let _backup_dir = tmp.keep();
            bail!(
                "install failed: {e}, restore failed: {restore}, backup: {}",
                old.display()
            );
        }
        return Err(e.into());
    }
    println!(
        "us-vps {} 已更新到最新 lmfpd@latest（精简模式）。",
        dest.display()
    );
    Ok(())
}
