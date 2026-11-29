use base64::{engine::general_purpose::STANDARD, Engine};
use regex::Regex;
use unicode_normalization::UnicodeNormalization;

#[derive(Debug, Clone)]
pub struct SecretFinding {
    pub name: String,
    pub start: usize,
    pub end: usize,
}

pub struct SecretScanner {
    patterns: Vec<(&'static str, Regex)>,
    #[allow(dead_code)]
    min_entropy: f32,
}

impl SecretScanner {
    pub fn new(enabled: &[String], min_entropy: f32) -> Self {
        let patterns = all_patterns()
            .into_iter()
            .filter(|(name, _)| enabled.iter().any(|candidate| candidate == name))
            .collect();
        Self {
            patterns,
            min_entropy,
        }
    }

    pub fn scan(&self, text: &str) -> Option<SecretFinding> {
        for (name, regex) in &self.patterns {
            if let Some(found) = regex.find(text) {
                return Some(SecretFinding {
                    name: (*name).to_string(),
                    start: found.start(),
                    end: found.end(),
                });
            }
        }

        // Entropy fallback for opaque bearer-like strings.
        if text.len() >= 24
            && !text.contains('/')
            && !text.contains('\\')
            && !text.contains(' ')
            && shannon_entropy(text) >= self.min_entropy
        {
            return Some(SecretFinding {
                name: "high_entropy".to_string(),
                start: 0,
                end: text.len(),
            });
        }

        None
    }

    pub fn redact(&self, text: &str) -> (String, Vec<SecretFinding>) {
        let mut findings = Vec::new();

        for (name, regex) in &self.patterns {
            for found in regex.find_iter(text) {
                findings.push(SecretFinding {
                    name: (*name).to_string(),
                    start: found.start(),
                    end: found.end(),
                });
            }
        }

        if findings.is_empty() {
            return (text.to_string(), findings);
        }

        findings.sort_by_key(|finding| finding.start);
        let mut merged: Vec<SecretFinding> = Vec::new();
        for finding in findings {
            if let Some(last) = merged.last_mut() {
                if finding.start <= last.end {
                    last.end = last.end.max(finding.end);
                    continue;
                }
            }
            merged.push(finding);
        }

        let mut output = String::with_capacity(text.len());
        let mut cursor = 0;
        for finding in &merged {
            output.push_str(&text[cursor..finding.start]);
            output.push_str("[REDACTED]");
            cursor = finding.end;
        }
        output.push_str(&text[cursor..]);

        (output, merged)
    }
}

pub fn redact_value(value: &serde_json::Value, scanner: &SecretScanner) -> (serde_json::Value, usize) {
    match value {
        serde_json::Value::String(text) => {
            let (redacted, findings) = scanner.redact(text);
            (serde_json::Value::String(redacted), findings.len())
        }
        serde_json::Value::Array(items) => {
            let mut count = 0;
            let mut output = Vec::with_capacity(items.len());
            for item in items {
                let (item, found) = redact_value(item, scanner);
                count += found;
                output.push(item);
            }
            (serde_json::Value::Array(output), count)
        }
        serde_json::Value::Object(map) => {
            let mut count = 0;
            let mut output = serde_json::Map::new();
            for (key, item) in map {
                let (item, found) = redact_value(item, scanner);
                count += found;
                output.insert(key.clone(), item);
            }
            (serde_json::Value::Object(output), count)
        }
        other => (other.clone(), 0),
    }
}

pub fn is_sensitive_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();

    if matches!(
        key.as_str(),
        "password"
            | "passwd"
            | "pwd"
            | "secret"
            | "token"
            | "api_key"
            | "apikey"
            | "authorization"
            | "credential"
            | "private_key"
            | "access_key"
            | "client_secret"
    ) {
        return true;
    }

    key.contains("password")
        || key.contains("passwd")
        || key.contains("secret")
        || key.contains("token")
        || key.contains("api_key")
        || key.contains("apikey")
}

pub fn mask_sensitive(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut masked = serde_json::Map::new();
            for (key, value) in map {
                if is_sensitive_key(key) {
                    masked.insert(key.clone(), serde_json::Value::String("***REDACTED***".into()));
                } else {
                    masked.insert(key.clone(), mask_sensitive(value));
                }
            }
            serde_json::Value::Object(masked)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(mask_sensitive).collect())
        }
        serde_json::Value::String(text) => serde_json::Value::String(truncate(text)),
        other => other.clone(),
    }
}

fn truncate(text: &str) -> String {
    const MAX_STRING_LEN: usize = 1024;
    if text.len() <= MAX_STRING_LEN {
        return text.to_string();
    }

    let mut end = MAX_STRING_LEN;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...[truncated]", &text[..end])
}

fn shannon_entropy(text: &str) -> f32 {
    let mut counts = [0usize; 256];
    for byte in text.bytes() {
        counts[byte as usize] += 1;
    }

    let len = text.len() as f32;
    let mut entropy = 0.0;
    for count in counts {
        if count > 0 {
            let p = count as f32 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn all_patterns() -> Vec<(&'static str, Regex)> {
    vec![
        (
            "openai_project",
            Regex::new(r"\bsk-proj-[A-Za-z0-9_-]{16,}\b").unwrap(),
        ),
        (
            "anthropic",
            Regex::new(r"\bsk-ant-[A-Za-z0-9_-]{16,}\b").unwrap(),
        ),
        ("openai", Regex::new(r"\bsk-[A-Za-z0-9_-]{16,}\b").unwrap()),
        (
            "aws",
            Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").unwrap(),
        ),
        (
            "github",
            Regex::new(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b").unwrap(),
        ),
        (
            "gitlab",
            Regex::new(r"\bglpat-[A-Za-z0-9_-]{20,}\b").unwrap(),
        ),
        (
            "slack",
            Regex::new(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b").unwrap(),
        ),
        (
            "google",
            Regex::new(r"\bAIza[0-9A-Za-z_-]{35}\b").unwrap(),
        ),
        (
            "stripe",
            Regex::new(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b").unwrap(),
        ),
        (
            "private_key",
            Regex::new(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----").unwrap(),
        ),
        (
            "jwt",
            Regex::new(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b").unwrap(),
        ),
        (
            "bearer",
            Regex::new(r"(?i)\bbearer\s+[A-Za-z0-9._-]{16,}\b").unwrap(),
        ),
        (
            "generic",
            Regex::new(
                r#"(?i)(?:api[_-]?key|secret|token|password)\s*[:=]\s*["']?([A-Za-z0-9_-]{16,})"#
            )
            .unwrap(),
        ),
        ("hf", Regex::new(r"\bhf_[A-Za-z0-9]{20,}\b").unwrap()),
        ("npm", Regex::new(r"\bnpm_[A-Za-z0-9]{20,}\b").unwrap()),
    ]
}

/// Decode common encodings and normalize text so rules cannot be evaded with
/// `..%2f`, `%2e%2e%2f`, Base64, hex, SQL comments or Unicode confusables.
pub fn normalize_variants(text: &str) -> Vec<String> {
    let mut variants = Vec::new();
    let mut push = |value: String| {
        if !value.is_empty() && !variants.iter().any(|existing| existing == &value) {
            variants.push(value);
        }
    };

    push(text.to_string());

    let percent = percent_decode(text);
    push(percent.clone());
    push(remove_sql_comments(&percent));

    if let Some(decoded) = base64_decode(text) {
        push(decoded.clone());
        push(remove_sql_comments(&decoded));
    }

    if let Some(decoded) = hex_decode(text) {
        push(decoded.clone());
        push(remove_sql_comments(&decoded));
    }

    let nfkc: String = text.nfkc().collect();
    push(nfkc.clone());
    push(remove_sql_comments(&nfkc));

    let lower = text.to_ascii_lowercase();
    push(lower);

    variants
}

pub fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;

    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let high = hex_value(bytes[index + 1]);
            let low = hex_value(bytes[index + 2]);
            if let (Some(high), Some(low)) = (high, low) {
                output.push(high * 16 + low);
                index += 3;
                continue;
            }
        }
        output.push(bytes[index]);
        index += 1;
    }

    String::from_utf8_lossy(&output).to_string()
}

fn base64_decode(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.len() < 16
        || !trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
    {
        return None;
    }

    let decoded = STANDARD.decode(trimmed).ok()?;
    String::from_utf8(decoded).ok()
}

fn hex_decode(text: &str) -> Option<String> {
    let trimmed = text.trim();
    let trimmed = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    if trimmed.len() < 32
        || trimmed.len() % 2 != 0
        || !trimmed.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return None;
    }

    let mut output = Vec::with_capacity(trimmed.len() / 2);
    for pair in trimmed.as_bytes().chunks(2) {
        let high = hex_value(pair[0])?;
        let low = hex_value(pair[1])?;
        output.push(high * 16 + low);
    }
    String::from_utf8(output).ok()
}

fn remove_sql_comments(text: &str) -> String {
    let without_block = Regex::new(r"(?s)/\*.*?\*/")
        .expect("valid SQL block comment regex")
        .replace_all(text, " ");
    let without_line = Regex::new(r"--[^\n]*")
        .expect("valid SQL line comment regex")
        .replace_all(&without_block, " ");
    without_line.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}