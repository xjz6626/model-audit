mod cli;
mod config;
mod control;
mod detector;
mod health;
mod identity;
mod notify;
mod probes;
mod proxy;
mod quota;
mod scheduler;
mod storage;
mod telegram;
mod types;
mod verify_fpd;
mod web;

#[tokio::main(worker_threads = 2)]
async fn main() -> anyhow::Result<()> {
    cli::run().await
}
