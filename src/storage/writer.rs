use super::*;
use crate::verify_fpd;
use serde::Serialize;
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc::{Receiver, SyncSender, sync_channel},
    },
    thread,
    time::{Duration, Instant},
};
use tokio::sync::oneshot;

enum Job {
    Record(Box<Audit>),
    Flush(oneshot::Sender<()>),
    Stop,
}
#[derive(Default, Serialize)]
pub struct Counters {
    pub requests: u64,
    audited: u64,
    alerts: usize,
}
pub type Counts = Arc<Mutex<BTreeMap<Provider, Counters>>>;

#[derive(Clone)]
pub struct Writer {
    tx: SyncSender<Job>,
    pub dropped: Arc<AtomicU64>,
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
        let dropped = Arc::new(AtomicU64::default());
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
        if self.tx.try_send(Job::Record(Box::new(r))).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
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
    dropped: Arc<AtomicU64>,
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
                Job::Record(r) => batch.push(r),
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
            let mut save = || -> Result<()> {
                let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                for r in &mut batch {
                    persist(&tx, cfg, r)?;
                }
                tx.commit()?;
                Ok(())
            };
            if let Err(err) = save() {
                eprintln!("audit batch: {err:#}");
                dropped.fetch_add(batch.len() as u64, Ordering::Relaxed);
            } else {
                if let Err(err) = enforce_budget(&mut db, cfg) {
                    eprintln!("database budget: {err:#}");
                }
                for r in batch {
                    {
                        let mut c = counts.lock().unwrap();
                        let count = c.get_mut(&r.provider).unwrap();
                        count.audited += 1;
                        count.alerts += r.alerts.len();
                    }
                    if let Err(err) = legacy(cfg, &r) {
                        eprintln!("audit compatibility: {err:#}");
                    }
                }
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
    assert_eq!(writer.dropped.load(Ordering::Relaxed), 1);
    assert_eq!(rx.try_iter().count(), 512);
}
