use crate::config::{GatewayConfig, RuleAction, RuleTarget, Severity};
use crate::jsonrpc::ToolCall;
use crate::policy::paths::PathPolicy;
use crate::policy::secrets::{normalize_variants, SecretScanner};
use crate::ssrf::SsrfValidator;
use anyhow::{Context, Result};
use regex::Regex;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use unicode_normalization::UnicodeNormalization;

#[derive(Debug, Clone)]
struct CompiledRule {
    name: String,
    description: Option<String>,
    regex: Regex,
    targets: Vec<RuleTarget>,
    tools: Vec<String>,
    severity: Severity,
    action: RuleAction,
}

#[derive(Debug, Clone)]
pub struct Decision {
    pub allowed: bool,
    pub requires_approval: bool,
    pub monitor: Option<String>,
    pub rule: Option<String>,
    pub reason: Option<String>,
    pub severity: Severity,
}

impl Decision {
    pub fn allow() -> Self {
        Self {
            allowed: true,
            requires_approval: false,
            monitor: None,
            rule: None,
            reason: None,
            severity: Severity::Low,
        }
    }

    pub fn deny(rule: impl Into<String>, reason: impl Into<String>, severity: Severity) -> Self {
        Self {
            allowed: false,
            requires_approval: false,
            monitor: None,
            rule: Some(rule.into()),
            reason: Some(reason.into()),
            severity,
        }
    }

    pub fn approval(reason: impl Into<String>) -> Self {
        Self {
            allowed: false,
            requires_approval: true,
            monitor: None,
            rule: Some("approval".to_string()),
            reason: Some(reason.into()),
            severity: Severity::High,
        }
    }

    pub fn monitor(rule: impl Into<String>, reason: impl Into<String>, severity: Severity) -> Self {
        let rule = rule.into();
        Self {
            allowed: true,
            requires_approval: false,
            monitor: Some(rule.clone()),
            rule: Some(rule),
            reason: Some(reason.into()),
            severity,
        }
    }
}

pub struct PolicyEngine {
    allowlist: HashSet<String>,
    blocked_tools: HashSet<String>,
    blocked_keys: HashSet<String>,
    approval_tools: HashSet<String>,
    ssrf_tools: HashSet<String>,
    rules: Vec<CompiledRule>,
    max_argument_bytes: usize,
    scanner: SecretScanner,
    paths: PathPolicy,
    ssrf: SsrfValidator,
    allowed_roots: Vec<String>,
    block_sensitive: bool,
}

impl PolicyEngine {
    pub fn from_config(config: &GatewayConfig) -> Result<Self> {
        let mut rules = Vec::with_capacity(config.rules.len());

        for rule in &config.rules {
            let regex = Regex::new(&rule.pattern)
                .with_context(|| format!("invalid regex in rule '{}'", rule.name))?;
            rules.push(CompiledRule {
                name: rule.name.clone(),
                description: rule.description.clone(),
                regex,
                targets: rule.targets.clone(),
                tools: rule.tools.clone(),
                severity: rule.severity,
                action: rule.action,
            });
        }

        Ok(Self {
            allowlist: config.allowlist.tools.iter().cloned().collect(),
            blocked_tools: config.blocklist.tools.iter().cloned().collect(),
            blocked_keys: config
                .blocklist
                .argument_keys
                .iter()
                .map(|key| key.to_ascii_lowercase())
                .collect(),
            approval_tools: if config.approval.enabled {
                config.approval.tools.iter().cloned().collect()
            } else {
                HashSet::new()
            },
            ssrf_tools: config.ssrf.tools.iter().cloned().collect(),
            rules,
            max_argument_bytes: config.gateway.max_argument_bytes,
            scanner: SecretScanner::new(&config.dlp.patterns, config.dlp.min_entropy),
            paths: PathPolicy::new(),
            ssrf: SsrfValidator::new(&config.ssrf),
            allowed_roots: config.paths.allowed_roots.clone(),
            block_sensitive: config.paths.block_sensitive,
        })
    }

    pub async fn evaluate(&self, call: &ToolCall<'_>) -> Decision {
        if !self.allowlist.is_empty() && !self.allowlist.contains(call.name) {
            return Decision::deny(
                "allowlist",
                format!("tool '{}' is not in the allowlist", call.name),
                Severity::High,
            );
        }

        if self.blocked_tools.contains(call.name) {
            return Decision::deny(
                "blocked_tools",
                format!("tool '{}' is blacklisted", call.name),
                Severity::Critical,
            );
        }

        let argument_bytes = serde_json::to_vec(call.arguments)
            .map(|value| value.len())
            .unwrap_or(0);
        if argument_bytes > self.max_argument_bytes {
            return Decision::deny(
                "argument_size",
                format!(
                    "arguments are {} bytes (max {})",
                    argument_bytes, self.max_argument_bytes
                ),
                Severity::Medium,
            );
        }

        let mut strings = Vec::new();
        collect_strings(call.arguments, &mut strings);

        if let Some(key) = find_blocked_key(call.arguments, &self.blocked_keys) {
            return Decision::deny(
                "blocked_argument_key",
                format!("argument key '{key}' is forbidden"),
                Severity::Critical,
            );
        }

        // SSRF: validate every URL-like argument before any other rule.
        if self.ssrf_tools.contains(call.name) || has_url_key(call.arguments) {
            for url in collect_urls(call.arguments) {
                if let Err(reason) = self.ssrf.validate(&url).await {
                    return Decision::deny(
                        "ssrf",
                        format!("blocked URL '{}': {reason}", redact_url(&url)),
                        Severity::Critical,
                    );
                }
            }
        }

        let mut variants = Vec::new();
        for value in &strings {
            variants.extend(normalize_variants(value));
        }

        if self.block_sensitive {
            for value in &variants {
                if let Some(rule) = self.paths.check(value) {
                    return Decision::deny(
                        format!("path:{rule}"),
                        format!("path policy matched '{rule}'"),
                        Severity::High,
                    );
                }
            }
        }

        for value in &strings {
            if !looks_like_path(value) {
                continue;
            }
            if let Some(rule) = self.paths.check_allowed_roots(value, &self.allowed_roots) {
                return Decision::deny(
                    format!("path:{rule}"),
                    format!("path policy matched '{rule}'"),
                    Severity::High,
                );
            }
        }

        for rule in &self.rules {
            if !rule.tools.is_empty()
                && !rule
                    .tools
                    .iter()
                    .any(|tool| tool.as_str() == call.name)
            {
                continue;
            }

            if rule_matches(rule, call, &variants) {
                let reason = rule
                    .description
                    .clone()
                    .unwrap_or_else(|| format!("matched rule '{}'", rule.name));

                return match rule.action {
                    RuleAction::Deny => {
                        Decision::deny(rule.name.clone(), reason, rule.severity)
                    }
                    RuleAction::Monitor => {
                        Decision::monitor(rule.name.clone(), reason, rule.severity)
                    }
                };
            }
        }

        for value in &variants {
            if let Some(finding) = self.scanner.scan(value) {
                return Decision::deny(
                    format!("secret:{}", finding.name),
                    format!("potential {} secret detected in arguments", finding.name),
                    Severity::Critical,
                );
            }
        }

        if self.approval_tools.contains(call.name) {
            return Decision::approval(format!("tool '{}' requires human approval", call.name));
        }

        Decision::allow()
    }

    pub fn fingerprint(&self, call: &ToolCall<'_>) -> String {
        let canonical = canonical_json(call.arguments);
        let mut hasher = Sha256::new();
        hasher.update(call.name.as_bytes());
        hasher.update(b"\0");
        hasher.update(canonical.as_bytes());
        hex::encode(hasher.finalize())
    }
}

fn canonical_json(value: &Value) -> String {
    serde_json::to_string(&canonicalize_value(value)).unwrap_or_default()
}

fn canonicalize_value(value: &Value) -> Value {
    match value {
        Value::String(text) => Value::String(text.nfkc().collect()),
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_value).collect()),
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|left, right| left.0.cmp(right.0));

            let mut output = serde_json::Map::new();
            for (key, item) in entries {
                output.insert(key.clone(), canonicalize_value(item));
            }
            Value::Object(output)
        }
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GatewayConfig;
    use serde_json::json;

    #[test]
    fn fingerprint_is_stable_for_key_order_and_unicode() {
        let engine = PolicyEngine::from_config(&GatewayConfig::default()).unwrap();

        let first = json!({"env":"prod","opts":{"b":1,"a":2}});
        let second = json!({"opts":{"a":2,"b":1},"env":"prod"});

        let first = ToolCall {
            name: "deploy",
            arguments: &first,
        };
        let second = ToolCall {
            name: "deploy",
            arguments: &second,
        };

        assert_eq!(engine.fingerprint(&first), engine.fingerprint(&second));
    }
}

fn rule_matches(rule: &CompiledRule, call: &ToolCall<'_>, variants: &[String]) -> bool {
    let targets_arguments = rule
        .targets
        .iter()
        .any(|target| matches!(target, RuleTarget::Arguments | RuleTarget::Both));
    let targets_tool = rule
        .targets
        .iter()
        .any(|target| matches!(target, RuleTarget::ToolName | RuleTarget::Both));

    if targets_tool && rule.regex.is_match(call.name) {
        return true;
    }

    if targets_arguments && variants.iter().any(|value| rule.regex.is_match(value)) {
        return true;
    }

    false
}

fn find_blocked_key(value: &Value, blocked: &HashSet<String>) -> Option<String> {
    match value {
        Value::Object(map) => {
            for (key, item) in map {
                if blocked.contains(&key.to_ascii_lowercase()) {
                    return Some(key.clone());
                }
                if let Some(found) = find_blocked_key(item, blocked) {
                    return Some(found);
                }
            }
            None
        }
        Value::Array(items) => items
            .iter()
            .find_map(|item| find_blocked_key(item, blocked)),
        _ => None,
    }
}

fn collect_strings<'a>(value: &'a Value, out: &mut Vec<&'a str>) {
    match value {
        Value::String(text) => out.push(text.as_str()),
        Value::Array(items) => {
            for item in items {
                collect_strings(item, out);
            }
        }
        Value::Object(map) => {
            for (_, item) in map {
                collect_strings(item, out);
            }
        }
        _ => {}
    }
}

fn has_url_key(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(key, item)| {
            is_url_key(key) || has_url_key(item)
        }),
        Value::Array(items) => items.iter().any(has_url_key),
        _ => false,
    }
}

fn is_url_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "url" | "uri" | "endpoint" | "href" | "link"
    )
}

fn collect_urls(value: &Value) -> Vec<String> {
    let mut urls = Vec::new();
    collect_urls_inner(value, &mut urls);
    urls
}

fn collect_urls_inner(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(text) => {
            if text.starts_with("http://") || text.starts_with("https://") {
                out.push(text.clone());
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_urls_inner(item, out);
            }
        }
        Value::Object(map) => {
            for (key, item) in map {
                if is_url_key(key) {
                    if let Some(text) = item.as_str() {
                        out.push(text.to_string());
                    }
                }
                collect_urls_inner(item, out);
            }
        }
        _ => {}
    }
}

fn looks_like_path(value: &str) -> bool {
    value.contains('/')
        || value.contains('\\')
        || value.starts_with('.')
        || value.starts_with('~')
        || value.len() >= 2
            && value.as_bytes()[0].is_ascii_alphabetic()
            && value.as_bytes()[1] == b':'
}

fn redact_url(url: &str) -> String {
    if url.len() <= 120 {
        url.to_string()
    } else {
        format!("{}...", &url[..120])
    }
}