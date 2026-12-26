pub mod breaker;
pub(crate) mod newapi;
mod safeguards;

use crate::types::ServerConfig;
use std::{sync::Arc, time::Duration};

pub fn start(cfg: Arc<ServerConfig>) -> anyhow::Result<()> {
    if !cfg.new_api.enabled {
        return Ok(());
    }
    let controlled =
        cfg.breaker.enabled && cfg.channels.iter().any(|c| c.new_api_channel_id.is_some());
    if controlled {
        let client = newapi::NewApiClient::new(&cfg.new_api)?;
        let cfg = cfg.clone();
        tokio::spawn(async move {
            loop {
                if let Err(e) = breaker::tick(&cfg, &client).await {
                    eprintln!("control scheduler: {e:#}");
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
    }
    // With an active breaker, its startup control requests go first and telemetry joins later.
    let delay = if controlled { 60 } else { 2 };
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(delay)).await;
        loop {
            let snapshot = newapi::overview(&cfg, "24h", true).await;
            if let Some(e) = snapshot["error"].as_str() {
                eprintln!("New API telemetry: {e}");
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    });
    Ok(())
}
