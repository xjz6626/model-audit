pub mod breaker;
mod newapi;
mod safeguards;

use crate::types::ServerConfig;
use std::{sync::Arc, time::Duration};

pub fn start(cfg: Arc<ServerConfig>) -> anyhow::Result<()> {
    if !cfg.new_api.enabled
        || !cfg.breaker.enabled
        || !cfg.channels.iter().any(|c| c.new_api_channel_id.is_some())
    {
        return Ok(());
    }
    let client = newapi::NewApiClient::new(&cfg.new_api)?;
    tokio::spawn(async move {
        loop {
            if let Err(e) = breaker::tick(&cfg, &client).await {
                eprintln!("control scheduler: {e:#}");
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
    Ok(())
}
