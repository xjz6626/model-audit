use super::*;
use crate::verify_fpd;
use serde::Serialize;
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
        mpsc::{Receiver, SyncSender, sync_channel},
    },
    thread,
    time::{Duration, Instant},
};
use tokio::sync::oneshot;

const MAX_QUEUED_BYTES: usize = 32 * 1024 * 1024;

enum Job {
    Record(Box<Audit>, usize),
    Flush(oneshot::Sender<()>),
    Stop,
}
struct ByteCount(usize);
impl Write for ByteCount {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0 += data.len();
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
fn record_bytes(r: &Audit) -> usize {
    let mut count = ByteCount(size_of::<Audit>());
    serde_json::to_writer(&mut count, r).expect("audit fields serialize");
    count.0
}
#[derive(Default, Serialize)]
pub struct Counters {
    pub requests: u64,
    audited: u64,
    alerts: usize,
}
pub type Counts = Arc<Mutex<BTreeMap<Provider, Counters>>>;

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WriterStats {
    queue_depth: AtomicU64,
    queue_peak: AtomicU64,
    queued_bytes: AtomicUsize,
    queue_full: AtomicU64,
    disconnected: AtomicU64,
    invalid_record: AtomicU64,
    database_error: AtomicU64,
    lock_retries: AtomicU64,
    batches: AtomicU64,
    last_batch_us: AtomicU64,
    max_batch_us: AtomicU64,
    request_capped: AtomicU64,
    response_capped: AtomicU64,
    large_requests: AtomicU64,
    client_disconnects: AtomicU64,
    invalid_metadata: AtomicU64,
}
impl WriterStats {
    pub fn total(&self) -> u64 {
        [
            &self.queue_full,
            &self.disconnected,
            &self.invalid_record,
            &self.database_error,
        ]
        .iter()
        .map(|v| v.load(Ordering::Relaxed))
        .sum()
    }
    pub fn report(&self) -> Value {
        let mut v = json!(self);
        v["walBytes"] = json!(std::fs::metadata(format!("{DB}-wal")).map_or(0, |m| m.len()));
        v
    }
}
#[derive(Clone)]
pub struct Writer {
    tx: SyncSender<Job>,
    pub dropped: Arc<WriterStats>,
    pub counts: Counts,
}
impl Writer {
    pub fn start(cfg: Arc<ServerConfig>) -> Result<(Self, thread::JoinHandle<Result<()>>)> {
        let db = open()?;
        let (tx, rx) = sync_channel(512);
        let counts: Counts = Arc::new(Mutex::new(
            [
                Provider::Other,
                Provider::CcAws,
                Provider::CodexRelay,
                Provider::GrokRelay,
            ]
            .into_iter()
            .map(|p| (p, Counters::default()))
            .collect(),
        ));
        let dropped = Arc::new(WriterStats::default());
        let w = Self {
            tx,
            dropped: dropped.clone(),
            counts: counts.clone(),
        };
        let runtime = tokio::runtime::Handle::current();
        let thread = thread::Builder::new()
            .name("audit-writer".into())
            .spawn(move || {
                let _guard = runtime.enter();
                run(db, &cfg, rx, counts, dropped)
            })?;
        Ok((w, thread))
    }
    pub fn submit(&self, r: Audit) {
        let stats = &self.dropped;
        for (yes, counter) in [
            (r.request_capped, &stats.request_capped),
            (r.response_capped, &stats.response_capped),
            (r.request_bytes > 256 * 1024, &stats.large_requests),
            (
                r.transport_end == "client_disconnect",
                &stats.client_disconnects,
            ),
            (
                !matches!(r.request_metadata.as_str(), "complete" | "empty" | ""),
                &stats.invalid_metadata,
            ),
        ] {
            if yes {
                counter.fetch_add(1, Ordering::Relaxed);
            }
        }
        let bytes = record_bytes(&r);
        let queued = stats.queued_bytes.fetch_add(bytes, Ordering::Relaxed) + bytes;
        if queued > MAX_QUEUED_BYTES {
            stats.queued_bytes.fetch_sub(bytes, Ordering::Relaxed);
            stats.queue_full.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let depth = stats.queue_depth.fetch_add(1, Ordering::Relaxed) + 1;
        if let Err(err) = self.tx.try_send(Job::Record(Box::new(r), bytes)) {
            stats.queue_depth.fetch_sub(1, Ordering::Relaxed);
            stats.queued_bytes.fetch_sub(bytes, Ordering::Relaxed);
            let counter = match err {
                std::sync::mpsc::TrySendError::Full(_) => &stats.queue_full,
                _ => &stats.disconnected,
            };
            counter.fetch_add(1, Ordering::Relaxed);
        } else {
            stats
                .queue_peak
                .fetch_max(depth.min(512), Ordering::Relaxed);
        }
    }
    pub async fn flush(&self) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .try_send(Job::Flush(tx))
            .map_err(|_| anyhow::anyhow!("writer unavailable"))?;
        rx.await?;
        Ok(())
    }
    pub fn stop(&self) -> Result<()> {
        self.tx
            .send(Job::Stop)
            .map_err(|_| anyhow::anyhow!("writer stopped"))
    }
}

fn run(
    mut db: Connection,
    cfg: &ServerConfig,
    rx: Receiver<Job>,
    counts: Counts,
    dropped: Arc<WriterStats>,
) -> Result<()> {
    let mut stop = false;
    while !stop {
        let Ok(first) = rx.recv() else { break };
        let mut batch = Vec::with_capacity(64);
        let mut flush = None;
        let start = Instant::now();
        let mut next = Some(first);
        while let Some(job) = next {
            match job {
                Job::Record(r, bytes) => {
                    dropped.queue_depth.fetch_sub(1, Ordering::Relaxed);
                    dropped.queued_bytes.fetch_sub(bytes, Ordering::Relaxed);
                    batch.push(r)
                }
                Job::Flush(tx) => {
                    flush = Some(tx);
                    break;
                }
                Job::Stop => {
                    stop = true;
                    break;
                }
            }
            if batch.len() == 64 {
                break;
            }
            next = rx
                .recv_timeout(Duration::from_millis(200).saturating_sub(start.elapsed()))
                .ok();
        }
        if !batch.is_empty() {
            let began = Instant::now();
            save_batch(&mut db, cfg, &mut batch, &counts, &dropped);
            let us = began.elapsed().as_micros() as u64;
            dropped.batches.fetch_add(1, Ordering::Relaxed);
            dropped.last_batch_us.store(us, Ordering::Relaxed);
            dropped.max_batch_us.fetch_max(us, Ordering::Relaxed);
            if let Err(err) = enforce_budget(&mut db, cfg) {
                eprintln!("数据库维护失败：{err:#}");
            }
        }
        if let Some(tx) = flush
            && tx.send(()).is_err()
        {
            eprintln!("stats client disconnected");
        }
    }
    Ok(())
}

fn save_batch(
    db: &mut Connection,
    cfg: &ServerConfig,
    batch: &mut [Box<Audit>],
    counts: &Counts,
    stats: &WriterStats,
) {
    let mut save = || -> Result<()> {
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        for r in batch.iter_mut() {
            persist(&tx, cfg, r)?;
        }
        tx.commit()?;
        Ok(())
    };
    for attempt in 0..=5 {
        match save() {
            Ok(()) => break,
            Err(err) => {
                use rusqlite::ErrorCode::*;
                let code = err
                    .downcast_ref::<rusqlite::Error>()
                    .and_then(|e| e.sqlite_error_code());
                if attempt < 5 && matches!(code, Some(DatabaseBusy | DatabaseLocked)) {
                    stats.lock_retries.fetch_add(1, Ordering::Relaxed);
                    thread::sleep(Duration::from_millis(100 << attempt));
                    continue;
                }
                let data_error = matches!(
                    code,
                    None | Some(ConstraintViolation | TypeMismatch | TooBig)
                );
                if data_error && batch.len() > 1 {
                    let (left, right) = batch.split_at_mut(batch.len() / 2);
                    save_batch(db, cfg, left, counts, stats);
                    save_batch(db, cfg, right, counts, stats);
                    return;
                }
                let counter = if data_error {
                    &stats.invalid_record
                } else {
                    &stats.database_error
                };
                counter.fetch_add(batch.len() as u64, Ordering::Relaxed);
                eprintln!("审计写入失败，丢弃 {} 条，SQLite {code:?}", batch.len());
                return;
            }
        }
    }
    for r in batch {
        {
            let mut c = counts.lock().unwrap();
            let count = c.get_mut(&r.provider).unwrap();
            count.audited += 1;
            count.alerts += r.alerts.len();
        }
        if let Err(err) = legacy(cfg, r) {
            eprintln!("audit compatibility: {err:#}");
        }
    }
}

fn legacy(cfg: &ServerConfig, r: &Audit) -> Result<()> {
    if r.source != AuditSource::Front {
        return Ok(());
    }
    let hard = r.alerts.iter().any(Alert::hard);
    if !cfg.legacy_jsonl && !hard {
        return Ok(());
    }
    let _guard = config::lock()?;
    if cfg.legacy_jsonl {
        let key = config::api_key()?;
        config::append(config::AUDIT, r, &key)?;
        for a in &r.alerts {
            config::append(
                config::ALERTS,
                &json!({"ts":r.ts,"source":r.source,"provider":r.provider,"type":a.kind,"severity":a.severity,"requestedModel":r.requested_model,"returnedModel":r.returned_model,"message":a.message}),
                &key,
            )?;
        }
    }
    if hard {
        verify_fpd::background(cfg.clone(), r.provider, r.requested_model.clone())?;
    }
    Ok(())
}

#[test]
fn queue_full_drops_instead_of_blocking() {
    let (tx, rx) = sync_channel(512);
    let writer = Writer {
        tx,
        dropped: Arc::default(),
        counts: Arc::default(),
    };
    for _ in 0..513 {
        writer.submit(Audit::default());
    }
    assert_eq!(writer.dropped.total(), 1);
    assert_eq!(rx.try_iter().count(), 512);
}
#[test]
fn byte_budget_rejects_records_and_drains() -> Result<()> {
    let mut db = Connection::open_in_memory()?;
    let cfg = config::parse_config("{}")?;
    init(&mut db, &cfg)?;
    let (tx, rx) = sync_channel(512);
    let writer = Writer {
        tx,
        dropped: Arc::default(),
        counts: Arc::new(Mutex::new(BTreeMap::from([(
            Provider::default(),
            Counters::default(),
        )]))),
    };
    let stats = writer.dropped.clone();
    let submit = || {
        writer.submit(Audit {
            source: AuditSource::Channel,
            ..Default::default()
        })
    };
    stats
        .queued_bytes
        .store(MAX_QUEUED_BYTES - 1, Ordering::Relaxed);
    submit();
    assert_eq!(stats.total(), 1);
    assert_eq!(stats.report()["queuedBytes"], MAX_QUEUED_BYTES - 1);
    stats.queued_bytes.store(0, Ordering::Relaxed);
    submit();
    assert!(stats.report()["queuedBytes"].as_u64().unwrap() > 0);
    writer.stop()?;
    run(db, &cfg, rx, writer.counts.clone(), stats.clone())?;
    assert_eq!(stats.report()["queuedBytes"], 0);
    assert_eq!(stats.total(), 1);
    Ok(())
}
#[test]
fn isolate_bad_record() -> Result<()> {
    let mut db = Connection::open_in_memory()?;
    let cfg = config::parse_config("{}")?;
    init(&mut db, &cfg)?;
    db.execute_batch("CREATE TRIGGER bad BEFORE INSERT ON audits WHEN NEW.ts='bad' BEGIN SELECT RAISE(ABORT,'fixture'); END;")?;
    let mut batch = ["a", "bad", "b"].map(|s| {
        Box::new(Audit {
            ts: s.into(),
            source: AuditSource::Channel,
            ..Default::default()
        })
    });
    let counts = Arc::new(Mutex::new(BTreeMap::from([(
        batch[0].provider,
        Counters::default(),
    )])));
    let stats = WriterStats::default();
    save_batch(&mut db, &cfg, &mut batch, &counts, &stats);
    assert_eq!(stats.total(), 1);
    assert_eq!(
        db.query_row("SELECT count(*) FROM audits", [], |r| r.get::<_, u64>(0))?,
        2
    );
    Ok(())
}
