use crate::{
    config,
    control::breaker,
    notify, proxy, storage,
    types::{Provider, VerifyRecord, fixed},
    verify_fpd, web,
};
use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::json;
use std::{fmt::Display, path::PathBuf};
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
    Doctor,
    /// Create a consistent SQLite online backup without overwriting an existing file.
    Backup {
        path: PathBuf,
    },
    /// Inspect or restore New API channels.
    Breaker {
        #[command(subcommand)]
        command: Breaker,
    },
    Channels {
        #[command(subcommand)]
        command: Channels,
    },
    Baseline {
        #[command(subcommand)]
        command: Baseline,
    },
    Notify {
        #[command(subcommand)]
        command: Notify,
    },
    Migrate {
        #[arg(long)]
        from_v2: PathBuf,
    },
    Export {
        #[arg(long,default_value="jsonl",value_parser=["jsonl"])]
        format: String,
    },
    /// Print health, baselines, recent audits, alerts and verifications
    #[command(visible_alias = "status")]
    Report {
        #[arg(default_value_t = 15)]
        limit: usize,
    },
    /// Run a deterministic active probe directly against configured upstreams.
    Probe {
        #[arg(value_enum)]
        probe: crate::probes::Kind,
        #[arg(long, conflicts_with = "channels")]
        channel: Option<String>,
        #[arg(long, value_delimiter = ',')]
        channels: Vec<String>,
        #[arg(long)]
        model: Option<String>,
        #[arg(long, value_enum, default_value = "quick")]
        tier: crate::probes::Tier,
        #[arg(long, default_value_t = 0)]
        seed: u64,
        #[arg(long)]
        context: Option<usize>,
        #[arg(long, default_value_t=true, num_args=0..=1,default_missing_value="true",require_equals=true,action=clap::ArgAction::Set)]
        tokenizer: bool,
        #[arg(long)]
        canonical: bool,
    },
    /// Run lmfpd directly against upstream (all selects cc and codex)
    Verify {
        #[arg(value_enum, default_value = "cc", ignore_case = true)]
        target: Target,
        #[arg(long, short)]
        model: Option<String>,
        #[arg(long)]
        channel: Option<String>,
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
    Prune {
        days: Option<u32>,
    },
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

fn write_stdout(text: &str) -> Result<()> {
    use std::io::Write;
    match writeln!(std::io::stdout().lock(), "{text}") {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        Err(e) => Err(e.into()),
    }
}

#[derive(Subcommand)]
enum Breaker {
    Status {
        #[arg(long)]
        channel: Option<String>,
    },
    Simulate {
        #[arg(long)]
        channel: String,
        #[arg(long, default_value = "Manual simulation")]
        reason: String,
    },
    /// Preview the original settings. Use --apply to restore them when dryRun is false.
    Restore {
        #[arg(long)]
        channel: String,
        #[arg(long)]
        apply: bool,
    },
}
#[derive(Subcommand)]
enum Channels {
    List,
}
#[derive(Subcommand)]
enum Notify {
    Test,
}
#[derive(Subcommand)]
enum Baseline {
    Freeze {
        #[arg(long)]
        bucket: String,
    },
    List,
    Diff {
        id: i64,
        other: Option<i64>,
    },
    Activate {
        id: i64,
    },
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

fn backup(path: &std::path::Path) -> Result<()> {
    let src = rusqlite::Connection::open_with_flags(
        storage::DB,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let temp = tempfile::NamedTempFile::new_in(path.parent().unwrap_or(std::path::Path::new(".")))?;
    {
        let mut target = rusqlite::Connection::open(temp.path())?;
        rusqlite::backup::Backup::new(&src, &mut target)?.run_to_completion(
            128,
            std::time::Duration::from_millis(10),
            None,
        )?;
        let check: String = target.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
        anyhow::ensure!(check == "ok", "备份校验失败：{check}");
    }
    temp.as_file().sync_all()?;
    temp.persist_noclobber(path)?;
    write_stdout(&format!(
        "SQLite backup ok | {} bytes",
        std::fs::metadata(path)?.len()
    ))
}

pub async fn run() -> Result<()> {
    let cmd = Cli::parse().command.unwrap_or(Command::Serve);
    if let Command::Backup { path } = &cmd {
        return backup(path);
    }
    let cfg = config::load()?;
    let mut db = storage::open()?;
    if !matches!(cmd, Command::Doctor) || !db.table_exists(None, "audits")? {
        storage::init(&mut db, &cfg)?;
    }
    match cmd {
        Command::Backup { .. } => unreachable!(),
        Command::Serve => {
            drop(db);
            proxy::serve(cfg).await?;
        }
        Command::Report { limit } => {
            let mut reports = storage::values(
                &db,
                "SELECT payload FROM probe_runs ORDER BY id DESC LIMIT 5",
                [],
            )?;
            for v in &mut reports {
                if v["suspectedSwap"] == true {
                    v["status"] = json!("SUSPECT_SWAP");
                }
            }
            let report = json!({
                "channels":web::channels(&db,&cfg)?,
                "metrics":web::metrics(&db,None)?,
                "baselines":storage::baselines(&db,cfg.anomaly.warmup_samples)?,
                "incidents":web::incidents(&db,&cfg)?,
                "quotas":crate::quota::list(&db,&cfg)?,
                "audits":storage::values(&db,"SELECT payload FROM audits ORDER BY id DESC LIMIT ?",[limit.min(1000)])?,
                "verify":reports
            });
            write_stdout(&serde_json::to_string_pretty(&report)?)?;
        }
        Command::Breaker { command } => {
            let report = match command {
                Breaker::Status { channel } => breaker::status(&db, &cfg, channel.as_deref())?,
                Breaker::Simulate { channel, reason } => {
                    breaker::simulate(&mut db, &cfg, &channel, &reason).await?
                }
                Breaker::Restore { channel, apply } => {
                    breaker::restore(&mut db, &cfg, &channel, apply).await?
                }
            };
            write_stdout(&serde_json::to_string_pretty(&report)?)?;
        }
        Command::Doctor => {
            let check: String = db.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
            anyhow::ensure!(check == "ok", "SQLite: {check}");
            for table in [
                "audits",
                "quota_states",
                "quota_poll",
                "quota_samples",
                "quota_deferred",
                "audit_links",
                "probe_meter",
                "telegram_commands",
                "telegram_replies",
                "telegram_bot_state",
            ] {
                anyhow::ensure!(db.table_exists(None, table)?, "缺少表 {table}");
            }
            for index in [
                "link_match",
                "delivery_incident",
                "delivery_active",
                "quota_sample_time",
                "tg_owner",
                "tg_due",
                "tg_active",
            ] {
                anyhow::ensure!(
                    db.query_row(
                        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='index' AND name=?)",
                        [index],
                        |r| r.get::<_, bool>(0)
                    )?,
                    "缺少索引 {index}"
                );
            }
            for col in ["incident_id", "delivery_state", "merge_until", "phase"] {
                anyhow::ensure!(
                    db.column_exists(None, "notification_outbox", col)?,
                    "缺少通知字段 {col}"
                );
            }
            let bytes = std::fs::metadata(storage::DB)?.len();
            let wal = std::fs::metadata(format!("{}-wal", storage::DB)).map_or(0, |m| m.len());
            let windows: i64 =
                db.query_row("SELECT count(*) FROM quota_current", [], |r| r.get(0))?;
            let failures: i64 = db.query_row(
                "SELECT coalesce(max(failures),0) FROM quota_poll",
                [],
                |r| r.get(0),
            )?;
            write_stdout(&format!(
                "SQLite {check} | schema/index ok | db={bytes} WAL={wal} budget={} bytes | windows={windows} failures={failures} | {} channels | admin={} | Telegram={} | quota={}",
                cfg.max_disk_bytes,
                cfg.channels.len(),
                cfg.admin.enabled,
                cfg.notifications.telegram.enabled,
                cfg.quota.enabled
            ))?;
        }
        Command::Channels { .. } => {
            write_stdout(&serde_json::to_string_pretty(&web::channels(&db, &cfg)?)?)?;
        }
        Command::Notify { .. } => {
            notify::test(&cfg.notifications).await?;
            write_stdout("Telegram delivered")?;
        }
        Command::Baseline { command } => {
            let value = match command {
                Baseline::Freeze { bucket } => storage::freeze(&mut db, &bucket)?,
                Baseline::List => storage::baselines(&db, cfg.anomaly.warmup_samples)?,
                Baseline::Diff { id, other } => storage::diff(&db, id, other)?,
                Baseline::Activate { id } => storage::activate(&mut db, id)?,
            };
            write_stdout(&serde_json::to_string_pretty(&value)?)?;
        }
        Command::Migrate { from_v2 } => {
            write_stdout(&format!(
                "Imported {}",
                storage::migrate(&mut db, &from_v2)?
            ))?;
        }
        Command::Export { .. } => match storage::export(&db, std::io::stdout().lock()) {
            Ok(()) => {}
            Err(e)
                if e.downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::BrokenPipe) => {}
            Err(e) => return Err(e),
        },
        Command::Probe {
            probe,
            channel,
            mut channels,
            model,
            tier,
            seed,
            context,
            tokenizer,
            canonical,
        } => {
            if channels.is_empty() {
                channels.push(channel.unwrap_or_else(|| "front".into()))
            }
            let jobs = channels
                .into_iter()
                .map(|channel| crate::probes::Request {
                    probe,
                    channel,
                    model: model.clone(),
                    tier,
                    seed,
                    context,
                    tokenizer,
                    canonical,
                })
                .collect::<Vec<_>>();
            for req in &jobs {
                req.target(&cfg)?;
            }
            for req in &jobs {
                write_stdout(&crate::scheduler::run(&cfg, req).await?.to_string())?;
            }
        }
        Command::Verify {
            target,
            channel,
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
                    "正在调用 lm-detector 核验 {provider} (count={count}, tokenizer={tokenizer})..."
                );
                print_verify(
                    verify_fpd::verify(
                        &cfg,
                        provider,
                        model.as_deref(),
                        count,
                        tokenizer,
                        &trigger,
                        channel
                            .as_ref()
                            .map(|s| {
                                cfg.channels
                                    .iter()
                                    .find(|c| c.slug == *s)
                                    .context("unknown channel")
                            })
                            .transpose()?,
                    )
                    .await?,
                );
            }
        }
        Command::UpdateFpd => verify_fpd::update(&cfg).await?,
        Command::Prune { days } => {
            let days = days.unwrap_or(cfg.retention_days);
            let mut stats = config::prune(days)?;
            stats["sqliteRemoved"] = json!(storage::prune(&mut db, days, cfg.max_disk_bytes)?);
            println!(
                "日志清理完成（保留 {} 天）: {stats}",
                stats["retentionDays"]
            );
        }
    }
    Ok(())
}
