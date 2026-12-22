use crate::types::Aliases;
use regex::Regex;
use std::sync::LazyLock;

#[derive(Default, Debug, PartialEq, Eq)]
pub struct ModelIdentity {
    vendor: String,
    family: String,
    version: String,
    tier: String,
    snapshot: String,
    context: String,
}
#[derive(Debug, PartialEq, Eq)]
pub enum IdentityVerdict {
    Exact,
    AllowedAlias,
    VersionDrift,
    TierMismatch,
    FamilyMismatch,
    Unknown,
}
impl IdentityVerdict {
    pub fn mismatch(&self) -> bool {
        matches!(
            self,
            Self::VersionDrift | Self::TierMismatch | Self::FamilyMismatch
        )
    }
}

pub fn normalize(model: &str) -> String {
    let mut s = model.trim().to_ascii_lowercase();
    if s.ends_with(']')
        && let Some(i) = s.rfind('[')
    {
        s.truncate(i);
    }
    s
}

pub fn canonical(model: &str) -> String {
    let s = model.trim().to_ascii_lowercase();
    match s.strip_prefix("codex/") {
        Some(name) if name.starts_with("gpt-") || name.starts_with('o') => name.into(),
        _ => s,
    }
}

fn parse(model: &str) -> ModelIdentity {
    static DATE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"-(20[0-9]{2}-?[0-9]{2}-?[0-9]{2})$").unwrap());
    let full = canonical(model);
    let mut name = normalize(&full);
    let mut id = ModelIdentity {
        context: full[name.len()..].into(),
        ..Default::default()
    };
    if let Some(c) = DATE.captures(&name) {
        id.snapshot = c[1].replace('-', "");
        name.truncate(c.get(0).unwrap().start());
    }
    if let Some(family) = match name.as_str() {
        "aws-quick/smart" => Some("opus"),
        "aws-quick/balanced" => Some("sonnet"),
        "aws-quick/advanced" => Some("fable"),
        "aws-quick/fast" => Some("haiku"),
        _ => None,
    } {
        id.vendor = "anthropic".into();
        id.family = family.into();
        return id;
    }
    let mut parts = name.split('-');
    let head = parts.next().unwrap();
    id.vendor = match head {
        "gpt" | "o1" | "o3" | "o4" => "openai",
        "claude" => "anthropic",
        "gemini" => "google",
        "grok" => "xai",
        _ => "",
    }
    .into();
    id.family = head.into();
    let mut tier = Vec::new();
    for p in parts {
        if head == "claude" && matches!(p, "sonnet" | "opus" | "haiku" | "fable") {
            id.family = p.into();
        } else if !p.is_empty() && p.bytes().all(|x| x.is_ascii_digit() || x == b'.') {
            if !id.version.is_empty() {
                id.version.push('.');
            }
            id.version.push_str(p);
        } else {
            tier.push(p);
        }
    }
    id.tier = tier.join("-");
    id
}

pub fn resolve(request: &str, returned: &str, aliases: &Aliases) -> IdentityVerdict {
    use IdentityVerdict::*;
    let a = canonical(request);
    let b = canonical(returned);
    if a.is_empty() || b.is_empty() || b == "<synthetic>" {
        return Unknown;
    }
    if a == b {
        return Exact;
    }
    let names = match aliases {
        Aliases::Names(v) => Some(v),
        Aliases::Pairs(m) => m.get(&a),
    };
    if names.is_some_and(|names| names.iter().any(|n| canonical(n) == b)) {
        return AllowedAlias;
    }
    let x = parse(&a);
    let y = parse(&b);
    if a == "aws-quick/advanced" && y.vendor == "anthropic" && y.family == "opus" {
        return AllowedAlias;
    }
    if x.vendor != y.vendor || x.family != y.family {
        return FamilyMismatch;
    }
    if x.tier != y.tier {
        return TierMismatch;
    }
    if a.starts_with("aws-quick/") || b.starts_with("aws-quick/") {
        return AllowedAlias;
    }
    if x.version != y.version
        || x.snapshot != y.snapshot
        || (!x.context.is_empty() && !y.context.is_empty() && x.context != y.context)
    {
        return VersionDrift;
    }
    Exact
}

#[test]
fn exact_matrix() {
    use IdentityVerdict::*;
    for (a, b, v) in [
        ("gpt-6.3-astra", "gpt-6-luna", TierMismatch),
        ("gpt-6.3-astra", "gpt-6.2-astra", VersionDrift),
        ("gpt-6.3-astra", "codex/gpt-6.3-astra", Exact),
        ("aws-quick/smart", "claude-sonnet-5", FamilyMismatch),
        ("aws-quick/smart", "claude-opus-5", AllowedAlias),
        ("gpt-5", "gpt-5-mini", TierMismatch),
        ("claude-opus-4-5", "claude-opus-4.5", Exact),
        (
            "claude-opus-4-20251010",
            "claude-opus-4-20251011",
            VersionDrift,
        ),
        ("gpt-6", "", Unknown),
    ] {
        assert_eq!(resolve(a, b, &Aliases::default()), v);
    }
    assert_eq!(
        resolve("x", "y", &Aliases::Names(vec!["y".into()])),
        AllowedAlias
    );
}
