mod checks;
mod ladder;
mod pelican;
mod runner;
mod transport;
use crate::types::{ChannelConfig, Protocol, Provider, ServerConfig};
use anyhow::{Context, Result, ensure};
use clap::ValueEnum;
use rand::{Rng, SeedableRng, seq::SliceRandom};
use rand_chacha::ChaCha8Rng;
pub use runner::ProbeRunner;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const VERSION: u32 = 1;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Fpd,
    Ladder,
    Pelican,
    Niah,
    Cache,
    Fidelity,
    Billing,
    Suite,
}
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    #[default]
    Quick,
    Standard,
    Deep,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Request {
    #[serde(alias = "kind")]
    pub probe: Kind,
    #[serde(default = "front", alias = "channelSlug")]
    pub channel: String,
    pub model: Option<String>,
    #[serde(default)]
    pub tier: Tier,
    #[serde(default)]
    pub seed: u64,
    pub context: Option<usize>,
    #[serde(default = "enabled")]
    pub tokenizer: bool,
    #[serde(default)]
    pub canonical: bool,
}
fn front() -> String {
    "front".into()
}
fn enabled() -> bool {
    true
}

pub struct Target<'a> {
    pub channel: Option<&'a ChannelConfig>,
    pub model: String,
    pub protocol: Protocol,
    pub url: &'a str,
    pub input: f64,
    pub output: f64,
    min_cache: usize,
}
pub fn channel_key(c: &ChannelConfig) -> Result<String> {
    if let Some(name) = &c.api_key_env
        && let Ok(key) = std::env::var(name)
        && !key.trim().is_empty()
    {
        return Ok(key.trim().into());
    }
    crate::config::api_key()
}
impl Target<'_> {
    pub fn cost(&self, usage: Usage) -> f64 {
        (usage.input as f64 * self.input + usage.output as f64 * self.output) / 1e6
    }
    fn key(&self) -> Result<String> {
        self.channel
            .map_or_else(crate::config::api_key, channel_key)
    }
}
impl Request {
    pub fn target<'a>(&self, cfg: &'a ServerConfig) -> Result<Target<'a>> {
        let channel = if self.channel == "front" {
            None
        } else {
            Some(
                cfg.channels
                    .iter()
                    .find(|c| c.slug == self.channel)
                    .context("unknown channel")?,
            )
        };
        ensure!(
            self.context.is_none_or(|n| (256..=131072).contains(&n)),
            "context must be 256..131072"
        );
        let provider = channel
            .and_then(|c| c.provider.as_deref())
            .unwrap_or_default();
        let requested = self
            .model
            .as_deref()
            .or_else(|| channel.and_then(|c| c.model.as_deref()));
        let protocol = channel
            .and_then(|c| c.protocol)
            .unwrap_or_else(|| match provider {
                "anthropic" | "cc-aws" | "claude" => Protocol::Anthropic,
                "gemini" | "google" => Protocol::Gemini,
                "chat" | "grok-relay" | "chat-completions" => Protocol::Chat,
                "responses" | "codex-relay" => Protocol::Responses,
                _ => match requested.unwrap_or_default() {
                    m if m.starts_with("claude") => Protocol::Anthropic,
                    m if m.starts_with("gemini") => Protocol::Gemini,
                    m if m.starts_with("grok") => Protocol::Chat,
                    _ => Protocol::Responses,
                },
            });
        let model = requested.unwrap_or(match protocol {
            Protocol::Anthropic => &cfg.defaults.cc_model,
            Protocol::Gemini => "gemini-2.5-flash",
            Protocol::Chat if provider == "grok-relay" => &cfg.defaults.grok_model,
            _ => &cfg.defaults.codex_model,
        });
        ensure!(
            protocol != Protocol::Other
                && !model.trim().is_empty()
                && model.len() <= 256
                && !model.contains(char::is_control),
            "invalid model or protocol"
        );
        if protocol == Protocol::Gemini {
            ensure!(
                model
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b)),
                "invalid Gemini model"
            )
        }
        let free = channel.is_some_and(|c| c.free);
        Ok(Target {
            channel,
            model: model.into(),
            protocol,
            url: channel.map_or(&cfg.upstream, |c| &c.upstream),
            input: if free {
                0.
            } else {
                channel
                    .and_then(|c| c.input_per_million)
                    .unwrap_or(cfg.probes.input_per_million)
            },
            output: if free {
                0.
            } else {
                channel
                    .and_then(|c| c.output_per_million)
                    .unwrap_or(cfg.probes.output_per_million)
            },
            // Use a common prefix across the registry, including channels with higher minima.
            min_cache: cfg
                .channels
                .iter()
                .filter_map(|c| c.min_cache_tokens)
                .max()
                .unwrap_or(2048),
        })
    }
}

#[derive(Default, Debug, Clone, Copy, Serialize)]
pub struct Usage {
    pub input: u64,
    pub output: u64,
}
impl Usage {
    pub fn total(self) -> u64 {
        self.input + self.output
    }
    fn add(&mut self, u: Self) {
        self.input += u.input;
        self.output += u.output
    }
}
#[derive(Debug, PartialEq)]
struct Call {
    prompt: String,
    max: u64,
    effort: Option<usize>,
    tool: Option<Value>,
    replay: bool,
    cache: bool,
    meta: Value,
}
impl Call {
    fn new(prompt: String, max: u64, meta: Value) -> Self {
        Self {
            prompt,
            max,
            effort: None,
            tool: None,
            replay: false,
            cache: false,
            meta,
        }
    }
    fn bound(&self) -> Usage {
        // One token per UTF-8 byte, plus protocol framing, schema and prior assistant turn.
        Usage {
            input: self.prompt.len() as u64
                + 512
                + self
                    .tool
                    .as_ref()
                    .map_or(0, |t| t.to_string().len() as u64 + 512)
                + if self.replay { 32768 } else { 0 },
            output: self.max,
        }
    }
}
#[derive(Default)]
struct Reply {
    text: String,
    usage: Usage,
    cached: u64,
    reasoning: Option<u64>,
    ms: f64,
    first_ms: f64,
    tool: Option<Value>,
    blocks: Option<Value>,
    status: u16,
    model: Option<String>,
    has_input: bool,
    has_output: bool,
    unsupported: bool,
    invalid_signature: bool,
}
impl Reply {
    fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
}
pub struct Grade {
    safe: Option<String>,
    pub score: u32,
    pub status: &'static str,
    pub details: Value,
}
impl Grade {
    fn new(points: f64, details: Value) -> Self {
        let score = points.round().clamp(0., 100.) as u32;
        Self {
            safe: None,
            score,
            status: if score >= 85 {
                "PASS"
            } else if score >= 60 {
                "DEGRADED"
            } else {
                "FAIL"
            },
            details,
        }
    }
}
trait Probe {
    fn kind(&self) -> Kind;
    fn build(&self, req: &Request, target: &Target) -> Vec<Call>;
    fn estimate(&self, calls: &[Call]) -> Usage {
        let mut total = Usage::default();
        for c in calls {
            total.add(c.bound())
        }
        total
    }
    fn score(
        &self,
        calls: &[Call],
        replies: &[Reply],
        target: &Target,
        golden: Option<f64>,
    ) -> Grade;
}
impl Probe for Kind {
    fn kind(&self) -> Kind {
        *self
    }
    fn build(&self, r: &Request, t: &Target) -> Vec<Call> {
        let mut rng = ChaCha8Rng::seed_from_u64(r.seed);
        rng.set_stream((u64::from(VERSION) << 32) | *self as u64);
        match self {
            Self::Ladder => ladder::build(&mut rng, r.tier),
            Self::Pelican => pelican::build(&mut rng, r),
            Self::Niah => checks::niah(&mut rng, r),
            Self::Cache => checks::cache(&mut rng, t.min_cache),
            Self::Fidelity => checks::fidelity(&mut rng, t.protocol),
            Self::Fpd | Self::Billing => checks::pairs(&mut rng),
            Self::Suite => unreachable!(),
        }
    }
    fn score(&self, c: &[Call], a: &[Reply], t: &Target, golden: Option<f64>) -> Grade {
        match self {
            Self::Ladder => ladder::score(c, a, golden),
            Self::Pelican => pelican::score(c, a),
            Self::Niah => checks::recall(c, a),
            Self::Cache => checks::cache_score(c, a),
            Self::Fidelity => checks::fidelity_score(c, a),
            Self::Fpd | Self::Billing => checks::differential(c, a, t, *self == Self::Fpd),
            Self::Suite => unreachable!(),
        }
    }
}
#[cfg(test)]
mod tests;
