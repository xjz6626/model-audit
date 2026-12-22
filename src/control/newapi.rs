use crate::config::NewApi;
use anyhow::{Context, Result, ensure};
use reqwest::{Client, RequestBuilder, header};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::json;
use std::{collections::HashSet, time::Duration};

// Only deserialize routing metadata. No API response object is ever serialized into a PUT.
#[derive(Debug, Clone, Deserialize)]
pub(super) struct Channel {
    pub id: i64,
    pub group: String,
    pub models: String,
    #[serde(flatten)]
    pub settings: Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Settings {
    pub priority: i64,
    pub status: i64,
}

#[derive(Deserialize)]
struct Envelope<T> {
    success: Option<bool>,
    data: Option<T>,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum Page {
    Array(Vec<Channel>),
    Object {
        items: Vec<Channel>,
        total: Option<usize>,
    },
}

pub(super) struct NewApiClient {
    http: Client,
    url: String,
}
impl NewApiClient {
    pub fn new(cfg: &NewApi) -> Result<Self> {
        ensure!(cfg.enabled, "New API disabled");
        let token =
            std::env::var(&cfg.token_env).with_context(|| format!("missing {}", cfg.token_env))?;
        ensure!(!token.trim().is_empty(), "empty New API token");
        let mut headers = header::HeaderMap::new();
        let mut auth = header::HeaderValue::from_str(&format!("Bearer {}", token.trim()))?;
        auth.set_sensitive(true);
        headers.insert(header::AUTHORIZATION, auth);
        headers.insert("New-Api-User", cfg.user_id.into());
        let http = Client::builder()
            .default_headers(headers)
            .timeout(Duration::from_millis(cfg.timeout_ms))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            http,
            url: format!("{}/api/channel/", cfg.base_url.trim_end_matches('/')),
        })
    }
    async fn request<T: DeserializeOwned>(req: RequestBuilder) -> Result<Option<T>> {
        let response = req.send().await?.error_for_status()?;
        ensure!(
            response.status().is_success(),
            "unexpected New API redirect"
        );
        let body: Envelope<T> = response.json().await?;
        ensure!(body.success != Some(false), "New API rejected request");
        Ok(body.data)
    }
    pub async fn list_channels(&self) -> Result<Vec<Channel>> {
        let mut channels = Vec::new();
        let mut seen = HashSet::new();
        for p in 0.. {
            let req = self.http.get(format!("{}?p={p}&page_size=100", self.url));
            let (items, total) = match Self::request(req).await? {
                Some(Page::Array(items)) => (items, None),
                Some(Page::Object { items, total }) => (items, total),
                None => break,
            };
            let count = items.len();
            ensure!(
                items.iter().all(|c| seen.insert(c.id)),
                "duplicate New API channel across pages"
            );
            channels.extend(items);
            if count == 0 || total.map_or(count < 100, |n| channels.len() >= n) {
                break;
            }
        }
        Ok(channels)
    }
    pub async fn get_channel(&self, id: i64) -> Result<Channel> {
        let c = Self::request::<Channel>(self.http.get(format!("{}{id}", self.url)))
            .await?
            .context("missing New API channel")?;
        ensure!(c.id == id, "wrong New API channel");
        Ok(c)
    }

    // Require the freshly read channel, including the field left unchanged by a partial update.
    pub async fn update_channel(
        &self,
        before: &Channel,
        priority: Option<i64>,
        status: Option<i64>,
    ) -> Result<()> {
        let mut patch = json!({"id":before.id});
        if let Some(p) = priority {
            patch["priority"] = json!(p);
        }
        if let Some(s) = status {
            patch["status"] = json!(s);
        }
        Self::request::<serde::de::IgnoredAny>(self.http.put(&self.url).json(&patch)).await?;
        let after = self.get_channel(before.id).await?;
        ensure!(
            after.settings.priority == priority.unwrap_or(before.settings.priority)
                && after.settings.status == status.unwrap_or(before.settings.status),
            "New API post-write verification failed"
        );
        Ok(())
    }
}
