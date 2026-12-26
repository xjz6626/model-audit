use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Provider {
    CcAws,
    CodexRelay,
    GrokRelay,
    #[default]
    Other,
}

impl fmt::Display for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::CcAws => "cc-aws",
            Self::CodexRelay => "codex-relay",
            Self::GrokRelay => "grok-relay",
            Self::Other => "other",
        })
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Anthropic,
    Responses,
    Chat,
    Gemini,
    #[default]
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AlertType {
    ModelMismatch,
    ReasoningDropped,
    TpsAnomalyFast,
    TpsAnomalySlow,
    HeaderShift,
    IdPrefixShift,
    FpdDegradation,
    ReasoningShrinking,
    ThinkingShrinking,
    SignatureMissing,
    SignatureFormat,
    BillingDrop,
    CacheCollapse,
    TtftDrift,
    SseCadenceShift,
    ErrorSchemaShift,
    Availability,
    ProbeAvailability,
    ProbeFpd,
    ProbeLadder,
    ProbePelican,
    ProbeNiah,
    ProbeCache,
    ProbeFidelity,
    ProbeBilling,
    #[serde(rename = "QUOTA_5H_HIGH")]
    Quota5hHigh,
    #[serde(rename = "QUOTA_7D_HIGH")]
    Quota7dHigh,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
    Recovery,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    #[serde(rename = "type")]
    pub kind: AlertType,
    pub severity: Severity,
    pub message: String,
}

impl Alert {
    pub fn new(kind: AlertType, severity: Severity, message: String) -> Self {
        Self {
            kind,
            severity,
            message,
        }
    }

    pub fn hard(&self) -> bool {
        matches!(
            self.kind,
            AlertType::ModelMismatch | AlertType::TpsAnomalyFast
        )
    }

    pub fn quarantines_baseline(&self) -> bool {
        use AlertType::*;
        matches!(
            self.kind,
            ModelMismatch
                | SignatureFormat
                | SignatureMissing
                | ReasoningDropped
                | HeaderShift
                | IdPrefixShift
                | Availability
        ) || (self.kind == TpsAnomalyFast && self.severity == Severity::High)
    }
}

#[derive(Default, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Audit {
    pub ts: String,
    pub source: AuditSource,
    pub channel_slug: Option<String>,
    pub completed: bool,
    pub termination_reason: String,
    #[serde(default)]
    pub failure_class: String,
    pub parse_capped: bool,
    #[serde(default)]
    pub request_capped: bool,
    #[serde(default)]
    pub response_capped: bool,
    #[serde(default)]
    pub request_bytes: usize,
    #[serde(default)]
    pub request_metadata: String,
    #[serde(default)]
    pub protocol_terminal: bool,
    #[serde(default)]
    pub transport_end: String,
    pub ttft_any_ms: Option<u64>,
    pub ttft_visible_ms: Option<u64>,
    pub visible_text_bytes: usize,
    pub visible_text_chars: usize,
    pub tool_argument_bytes: usize,
    pub signature_kind: Option<String>,
    pub signature_length: usize,
    pub signature_fragment_count: usize,
    pub signature_format_valid: Option<bool>,
    pub signature_complete: bool,
    pub inter_event_ms_p50: Option<f64>,
    pub inter_event_ms_p95: Option<f64>,
    pub chunk_bytes_p50: Option<f64>,
    pub chunk_bytes_p95: Option<f64>,
    pub burst_ratio: Option<f64>,
    pub empty_delta_ratio: Option<f64>,
    pub error_schema: Option<String>,
    pub provider: Provider,
    pub protocol: Protocol,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub stream: bool,
    pub requested_model: Option<String>,
    pub returned_model: Option<String>,
    pub response_id: Option<String>,
    pub requested_thinking: Option<bool>,
    pub requested_effort: Option<String>,
    pub headers_ms: u64,
    pub ttft_ms: Option<u64>,
    pub total_ms: u64,
    pub stream_duration_ms: Option<u64>,
    pub input_tokens: Option<u64>,
    pub cached_input_tokens: Option<u64>,
    pub cache_creation_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub reasoning_tokens: Option<u64>,
    pub thinking_blocks: usize,
    pub thinking_chars: usize,
    pub has_thinking_signature: bool,
    pub tps: Option<f64>,
    pub sse_chunk_count: usize,
    pub avg_chunk_interval_ms: Option<f64>,
    pub avg_chunk_chars: Option<f64>,
    pub headers_fingerprint: String,
    pub response_headers: BTreeMap<String, String>,
    pub stop_reason: Option<String>,
    pub error_message: Option<String>,
    pub alerts: Vec<Alert>,
}

#[cfg(test)]
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Baseline {
    pub provider: Provider,
    pub requested_model: String,
    pub sample_count: u64,
    pub tps_samples: Vec<f64>,
    pub ttft_samples: Vec<u64>,
    pub chunk_char_samples: Vec<f64>,
    pub thinking_turns: u64,
    pub total_tracked_turns: u64,
    pub header_counts: BTreeMap<String, u64>,
    pub id_prefix_counts: BTreeMap<String, u64>,
    pub returned_model_counts: BTreeMap<String, u64>,
    pub consecutive_fast: u64,
    pub consecutive_slow: u64,
    pub consecutive_no_thinking: u64,
    pub updated_at: String,
}

#[cfg(test)]
#[derive(Serialize, Deserialize)]
pub struct Baselines {
    pub version: u8,
    pub models: BTreeMap<String, Baseline>,
}

#[cfg(test)]
impl Default for Baselines {
    fn default() -> Self {
        Self {
            version: 1,
            models: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Candidate {
    pub model: String,
    pub score: f64,
    pub rank: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyRecord {
    pub ts: String,
    pub trigger: String,
    pub provider: Provider,
    pub requested_model: String,
    pub api: String,
    pub count: u8,
    pub tokenizer_used: bool,
    pub exit_code: i32,
    pub response_models: Vec<String>,
    pub winner: Option<String>,
    pub confidence: Option<f64>,
    pub top_candidates: Vec<Candidate>,
    pub tokenizer_verdict: Option<serde_json::Value>,
    pub suspected_swap: bool,
    #[serde(default)]
    pub verdict: String,
    #[serde(default)]
    pub channel_slug: Option<String>,
    pub verdict_note: String,
    pub raw_output_file: Option<std::path::PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerConfig {
    pub probes: crate::scheduler::Settings,
    pub channels: Vec<ChannelConfig>,
    pub downstream: Listener,
    pub admin: Listener,
    pub new_api: crate::config::NewApi,
    pub breaker: crate::config::Breaker,
    pub quota: crate::quota::Settings,
    #[serde(rename = "notify")]
    pub notifications: Notifications,
    pub max_disk_bytes: u64,
    pub legacy_jsonl: bool,
    pub listen_host: String,
    pub listen_port: u16,
    pub upstream: String,
    pub bun_path: String,
    pub lm_detector_dir: std::path::PathBuf,
    pub retention_days: u32,
    pub free_providers: Vec<Provider>,
    pub defaults: Models,
    pub anomaly: Anomaly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Models {
    pub cc_model: String,
    pub codex_model: String,
    pub grok_model: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Anomaly {
    pub warmup_samples: usize,
    pub max_window_samples: usize,
    pub tps_high_ratio: f64,
    pub tps_extreme_ratio: f64,
    pub tps_low_ratio: f64,
    pub min_output_tokens_for_tps: u64,
    pub min_output_tokens_for_reasoning_check: u64,
    pub auto_verify_free_on_anomaly: bool,
    pub auto_verify_paid_on_anomaly: bool,
    pub auto_verify_cooldown_minutes: f64,
}

// Match JS toFixed even when scaling a value just below a tie rounds it up to 0.5.
pub fn fixed(value: f64, places: i32) -> f64 {
    let factor = 10_f64.powi(places);
    let scaled = value * factor;
    let below_tie = scaled.fract().abs() == 0.5 && value.abs().mul_add(factor, -scaled.abs()) < 0.0;
    let nearest = if below_tie {
        scaled.trunc()
    } else {
        scaled.round()
    };
    nearest / factor
}

#[test]
fn js_fixed_precision() {
    assert_eq!(fixed(2.55, 1), 2.5);
    assert_eq!(fixed(1.25, 1), 1.3);
    assert_eq!(fixed(2.675, 2), 2.67);
    assert_eq!(fixed(1.125, 2), 1.13);
}

#[derive(Default, Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditSource {
    #[default]
    Front,
    Channel,
    Probe,
    Legacy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Listener {
    pub enabled: bool,
    pub listen_host: String,
    pub listen_port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bearer_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bearer_token_env: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_only_bearer_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_only_bearer_token_env: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mask_accounts: Option<bool>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelConfig {
    pub protocol: Option<Protocol>,
    pub model: Option<String>,
    pub min_cache_tokens: Option<usize>,
    pub input_per_million: Option<f64>,
    pub output_per_million: Option<f64>,
    pub slug: String,
    pub upstream: String,
    pub provider: Option<String>,
    pub api_key_env: Option<String>,
    pub new_api_channel_id: Option<i64>,
    #[serde(default)]
    pub free: bool,
    #[serde(default)]
    pub allowed_aliases: Aliases,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Aliases {
    Names(Vec<String>),
    Pairs(BTreeMap<String, Vec<String>>),
}
impl Default for Aliases {
    fn default() -> Self {
        Self::Names(vec![])
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Notifications {
    pub telegram: Telegram,
    pub webhook: Webhook,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Telegram {
    pub commands: crate::telegram::Settings,
    pub enabled: bool,
    pub bot_token_env: String,
    pub chat_id: serde_json::Value,
    pub api_base: String,
    pub proxy: Option<String>,
    pub parse_mode: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Webhook {
    pub enabled: bool,
    pub url: String,
}
