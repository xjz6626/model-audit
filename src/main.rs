mod cli;
mod config;
mod detector;
mod proxy;
mod types;
mod verify_fpd;

#[tokio::main(worker_threads = 2)]
async fn main() -> anyhow::Result<()> {
    cli::run().await
}
