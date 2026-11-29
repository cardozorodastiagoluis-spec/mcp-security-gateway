use crate::config::{DlpConfig, DlpMode};
use crate::policy::secrets::{is_sensitive_key, redact_value, SecretScanner};
use serde_json::Value;

pub enum DlpOutcome {
    Clean,
    Redacted(Value, usize),
    Blocked(String),
}

pub struct ResponseDlp {
    enabled: bool,
    mode: DlpMode,
    block_on_secret: bool,
    redact_keys: bool,
    scanner: SecretScanner,
}

impl ResponseDlp {
    pub fn new(config: &DlpConfig) -> Self {
        Self {
            enabled: config.enabled,
            mode: config.mode,
            block_on_secret: config.block_on_secret,
            redact_keys: config.redact_keys,
            scanner: SecretScanner::new(&config.patterns, config.min_entropy),
        }
    }

    pub fn inspect(&self, value: &Value) -> DlpOutcome {
        if !self.enabled {
            return DlpOutcome::Clean;
        }

        let (redacted, mut count) = redact_value(value, &self.scanner);

        if self.redact_keys {
            let (redacted, key_count) = redact_sensitive_keys(&redacted);
            count += key_count;
            if count == 0 {
                return DlpOutcome::Clean;
            }
            if self.block_on_secret || self.mode == DlpMode::Block {
                return DlpOutcome::Blocked(
                    "response contains sensitive keys or credentials".to_string(),
                );
            }
            return DlpOutcome::Redacted(redacted, count);
        }

        if count == 0 {
            return DlpOutcome::Clean;
        }

        if self.block_on_secret || self.mode == DlpMode::Block {
            return DlpOutcome::Blocked("response contains credentials".to_string());
        }

        DlpOutcome::Redacted(redacted, count)
    }
}

fn redact_sensitive_keys(value: &Value) -> (Value, usize) {
    match value {
        Value::Object(map) => {
            let mut count = 0;
            let mut output = serde_json::Map::new();
            for (key, item) in map {
                if is_sensitive_key(key) {
                    output.insert(key.clone(), Value::String("[REDACTED]".to_string()));
                    count += 1;
                } else {
                    let (item, found) = redact_sensitive_keys(item);
                    count += found;
                    output.insert(key.clone(), item);
                }
            }
            (Value::Object(output), count)
        }
        Value::Array(items) => {
            let mut count = 0;
            let mut output = Vec::with_capacity(items.len());
            for item in items {
                let (item, found) = redact_sensitive_keys(item);
                count += found;
                output.push(item);
            }
            (Value::Array(output), count)
        }
        other => (other.clone(), 0),
    }
}