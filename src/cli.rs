use crate::{
    config::{self, ALERTS, AUDIT, BASELINES, VERIFY},
    detector::{median, median_ttft},
    proxy,
    types::{Audit, Baselines, Provider, ServerConfig, VerifyRecord, fixed},
    verify_fpd,
};
use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::Value;
use std::{fmt::Display, time::Duration};

#[derive(Parser)]
#[command(version, about = "Streaming model audit proxy. Defaults to serve.")]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Start the HTTP proxy
    Serve,
    /// Print health, baselines, recent audits, alerts and verifications
    #[command(visible_alias = "status")]
    Report {
        #[arg(default_value_t = 15)]
        limit: usize,
    },
    /// Run lmfpd directly against upstream (all selects cc and codex)
    Verify {
        #[arg(value_enum, default_value = "cc", ignore_case = true)]
        target: Target,
        #[arg(long, short)]
        model: Option<String>,
        #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u8).range(1..=3))]
        count: u8,
        #[arg(long)]
        tokenizer: bool,
        #[arg(long, default_value = "manual", value_parser = ["manual", "auto-anomaly"])]
        trigger: String,
    },
    /// Install lmfpd@latest into the configured dedicated directory
    UpdateFpd,
    /// Remove expired logs and raw verification reports
    Prune { days: Option<u32> },
}

#[derive(Clone, ValueEnum)]
enum Target {
    #[value(alias = "cc-aws")]
    Cc,
    #[value(alias = "codex-relay")]
    Codex,
    #[value(alias = "grok-relay")]
    Grok,
    All,
}

fn show(v: Option<impl Display>) -> String {
    v.map_or_else(|| "-".to_owned(), |v| v.to_string())
}

async fn health(url: &str) -> Result<Value> {
    Ok(reqwest::Client::new()
        .get(format!("{url}/_audit/health"))
        .timeout(Duration::from_millis(1500))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?)
}

async fn report(cfg: &ServerConfig, limit: usize) -> Result<()> {
    let host = if cfg.listen_host.contains(':') {
        format!("[{}]", cfg.listen_host)
    } else {
        cfg.listen_host.clone()
    };
    let url = format!("http://{host}:{}", cfg.listen_port);
    let status = match health(&url).await {
        Ok(v) if v["ok"] == true => format!("ONLINE pid={} up={}s", v["pid"], v["uptimeSec"]),
        _ => "OFFLINE".to_owned(),
    };
    println!("=== Model-Audit (us-vps) 状态总览 ===");
    println!("Proxy: {url} -> {} [{status}]", cfg.upstream);
    let baselines: Baselines = config::read(BASELINES)?;
    println!("\n=== 侧信道基线 ({}) ===", baselines.models.len());
    if baselines.models.is_empty() {
        println!("  暂无基线样本（正常对话 5 轮以上自动成形）");
    }
    for b in baselines.models.values() {
        let rate = (b.total_tracked_turns > 0).then(|| {
            format!(
                "{}%",
                (b.thinking_turns as f64 / b.total_tracked_turns as f64 * 100.0).round()
            )
        });
        let ret = b
            .returned_model_counts
            .iter()
            .map(|(m, c)| format!("{m}({c})"))
            .collect::<Vec<_>>()
            .join(", ");
        let tps = median(&b.tps_samples).map(|v| format!("{:.1}", fixed(v, 1)));
        let ttft = median_ttft(b)
            .filter(|&v| v != 0.0)
            .map(|v| format!("{}ms", v.round()));
        println!(
            "  {} | {} | n={} | medTPS={} | medTTFT={} | think={} | returned=[{}]",
            b.provider,
            b.requested_model,
            b.sample_count,
            show(tps),
            show(ttft),
            show(rate),
            if ret.is_empty() { "-" } else { &ret }
        );
    }
    let audits = config::tail::<Audit>(AUDIT, limit)?;
    println!("\n=== 最近代理审计记录 ({}，北京时间) ===", audits.len());
    for r in audits {
        let tag = if r.alerts.is_empty() {
            String::new()
        } else {
            let kinds = r
                .alerts
                .iter()
                .map(|a| {
                    serde_json::to_value(a.kind)
                        .unwrap()
                        .as_str()
                        .unwrap()
                        .to_owned()
                })
                .collect::<Vec<_>>();
            format!(" [ALERT: {}]", kinds.join(","))
        };
        println!(
            "  {} | {} | req={} -> ret={} | HTTP {} | TTFT={}ms | TPS={} | out={} | reas={}/thk={}c{tag}",
            config::bjt(&r.ts).chars().skip(5).collect::<String>(),
            r.provider,
            show(r.requested_model),
            show(r.returned_model),
            r.status,
            show(r.ttft_ms),
            show(r.tps),
            show(r.output_tokens),
            show(r.reasoning_tokens),
            r.thinking_chars
        );
    }
    let alerts = config::tail::<Value>(ALERTS, 10)?;
    println!("\n=== 最近告警 ({}，北京时间) ===", alerts.len());
    if alerts.is_empty() {
        println!("  无异常告警");
    }
    for a in alerts {
        let field = |name: &str| a[name].as_str().unwrap_or("-");
        println!(
            "  {} | [{}] {} {} | {}",
            config::bjt(field("ts")),
            field("severity").to_uppercase(),
            field("provider"),
            field("type"),
            field("message")
        );
    }
    let verifies = config::tail::<VerifyRecord>(VERIFY, 5)?;
    println!(
        "\n=== 最近 lm-detector 指纹核验 ({}，北京时间) ===",
        verifies.len()
    );
    if verifies.is_empty() {
        println!("  暂无核验记录（可运行 verify cc / verify codex / verify grok）");
    }
    for v in verifies {
        let top = v
            .top_candidates
            .iter()
            .take(3)
            .map(|c| format!("{}:{}", c.model, c.score))
            .collect::<Vec<_>>()
            .join(", ");
        println!(
            "  {} | {} ({}) | req={} | {} | Top=[{top}] | {}",
            config::bjt(&v.ts),
            v.provider,
            v.trigger,
            v.requested_model,
            if v.suspected_swap {
                "SUSPECT_SWAP"
            } else {
                "OK"
            },
            v.verdict_note
        );
    }
    Ok(())
}

fn print_verify(r: VerifyRecord) {
    println!("\n[{}] 核验完成:", r.provider);
    println!("  请求模型: {}", r.requested_model);
    println!(
        "  返回模型: {}",
        if r.response_models.is_empty() {
            "未返回".to_owned()
        } else {
            r.response_models.join(", ")
        }
    );
    let top = r
        .top_candidates
        .iter()
        .take(3)
        .map(|c| format!("{} ({})", c.model, c.score))
        .collect::<Vec<_>>()
        .join(" | ");
    println!(
        "  行为指纹 Top3: {}",
        if top.is_empty() { "无" } else { &top }
    );
    if let Some(c) = r.confidence {
        println!("  置信度:   {:.1}%", fixed(c * 100.0, 1));
    }
    if let Some(t) = r.tokenizer_verdict {
        println!(
            "  Tokenizer: {} ({}) match={}",
            show(t["tokenizerClass"].as_str()),
            show(t["lab"].as_str()),
            t["matchesModel"]
        );
    }
    println!("  结论:     {}", r.verdict_note);
    if let Some(path) = r.raw_output_file {
        println!("  完整报告: {}", path.display());
    }
}

pub async fn run() -> Result<()> {
    let cmd = Cli::parse().command.unwrap_or(Command::Serve);
    let cfg = config::load()?;
    match cmd {
        Command::Serve => proxy::serve(cfg).await?,
        Command::Report { limit } => report(&cfg, limit).await?,
        Command::Verify {
            target,
            model,
            count,
            tokenizer,
            trigger,
        } => {
            let providers: &[_] = match target {
                Target::All => &[Provider::CcAws, Provider::CodexRelay],
                Target::Cc => &[Provider::CcAws],
                Target::Codex => &[Provider::CodexRelay],
                Target::Grok => &[Provider::GrokRelay],
            };
            for &provider in providers {
                println!(
                    "正在 us-vps 上调用 lm-detector 核验 {provider} (count={count}, tokenizer={tokenizer})..."
                );
                print_verify(
                    verify_fpd::verify(
                        &cfg,
                        provider,
                        model.as_deref(),
                        count,
                        tokenizer,
                        &trigger,
                    )
                    .await?,
                );
            }
        }
        Command::UpdateFpd => verify_fpd::update(&cfg).await?,
        Command::Prune { days } => {
            let stats = config::prune(days.unwrap_or(cfg.retention_days))?;
            println!(
                "日志清理完成（保留 {} 天）: {stats}",
                stats["retentionDays"]
            );
        }
    }
    Ok(())
}
