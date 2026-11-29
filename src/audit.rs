use crate::policy::secrets::mask_sensitive;
use anyhow::{bail, Context, Result};
use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use tokio::fs::{File, OpenOptions};
use tokio::io::{AsyncWriteExt, BufWriter};
use tokio::sync::Mutex;

const ZERO_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuditDecision {
    Allow,
    Deny,
    ApprovalRequired,
    Redacted,
    Blocked,
    RateLimited,
    Monitor,
    SoftAllow,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    pub seq: u64,
    pub timestamp: String,
    pub event: String,
    pub request_id: Value,
    pub tool: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arguments: Option<Value>,
    pub decision: AuditDecision,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response: Option<Value>,
    pub prev_hash: String,
    pub hash: String,
}

impl AuditRecord {
    fn payload(&self) -> Value {
        let mut map = Map::new();
        map.insert("seq".to_string(), json!(self.seq));
        map.insert("timestamp".to_string(), json!(self.timestamp));
        map.insert("event".to_string(), json!(self.event));
        map.insert("request_id".to_string(), self.request_id.clone());
        map.insert("tool".to_string(), json!(self.tool));
        if let Some(arguments) = &self.arguments {
            map.insert("arguments".to_string(), arguments.clone());
        }
        map.insert("decision".to_string(), json!(self.decision));
        if let Some(rule) = &self.rule {
            map.insert("rule".to_string(), json!(rule));
        }
        if let Some(reason) = &self.reason {
            map.insert("reason".to_string(), json!(reason));
        }
        if let Some(severity) = &self.severity {
            map.insert("severity".to_string(), json!(severity));
        }
        if let Some(response) = &self.response {
            map.insert("response".to_string(), response.clone());
        }
        Value::Object(map)
    }
}

pub struct AuditEntry {
    pub event: String,
    pub request_id: Value,
    pub tool: String,
    pub arguments: Option<Value>,
    pub decision: AuditDecision,
    pub rule: Option<String>,
    pub reason: Option<String>,
    pub severity: Option<String>,
    pub response: Option<Value>,
}

struct State {
    writer: Option<BufWriter<File>>,
    seq: u64,
    prev_hash: String,
    current_len: u64,
}

pub struct AuditLog {
    state: Mutex<State>,
    path: PathBuf,
    max_bytes: u64,
    max_files: usize,
}

impl AuditLog {
    pub async fn open(path: &Path, max_bytes: u64, max_files: usize) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                tokio::fs::create_dir_all(parent).await.with_context(|| {
                    format!("failed to create audit directory {}", parent.display())
                })?;
            }
        }

        let (seq, prev_hash, current_len) = if path.exists() {
            read_last_record(path).await?
        } else {
            (0, ZERO_HASH.to_string(), 0)
        };

        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .await
            .with_context(|| format!("failed to open audit log {}", path.display()))?;

        Ok(Self {
            state: Mutex::new(State {
                writer: Some(BufWriter::new(file)),
                seq,
                prev_hash,
                current_len,
            }),
            path: path.to_path_buf(),
            max_bytes,
            max_files,
        })
    }

    pub async fn record(&self, entry: AuditEntry) -> Result<()> {
        let mut state = self.state.lock().await;
        let seq = state.seq + 1;
        let prev_hash = state.prev_hash.clone();

        let mut record = AuditRecord {
            seq,
            timestamp: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            event: entry.event,
            request_id: entry.request_id,
            tool: entry.tool,
            arguments: entry.arguments.map(|value| mask_sensitive(&value)),
            decision: entry.decision,
            rule: entry.rule,
            reason: entry.reason,
            severity: entry.severity,
            response: entry.response.map(|value| mask_sensitive(&value)),
            prev_hash: prev_hash.clone(),
            hash: String::new(),
        };

        let payload = record.payload();
        record.hash = compute_hash(&prev_hash, &payload);
        let mut line = serde_json::to_string(&record)
            .with_context(|| "failed to serialize audit record")?;
        line.push('\n');

        if state.current_len > 0 && state.current_len + line.len() as u64 > self.max_bytes {
            self.rotate(&mut state).await?;
        }

        let writer = state
            .writer
            .as_mut()
            .context("audit writer is missing")?;
        writer.write_all(line.as_bytes()).await?;
        writer.flush().await?;

        state.seq = seq;
        state.prev_hash = record.hash;
        state.current_len += line.len() as u64;
        Ok(())
    }

    pub async fn verify(path: &Path, max_files: usize) -> Result<VerifyReport> {
        let mut files = Vec::new();

        if max_files > 1 {
            for index in (1..max_files).rev() {
                let candidate = rotated_path(path, index);
                if candidate.exists() {
                    files.push(candidate);
                }
            }
        }
        if path.exists() {
            files.push(path.to_path_buf());
        }

        let mut expected_seq: Option<u64> = None;
        let mut prev_hash: Option<String> = None;
        let mut records = 0u64;

        for file in files {
            let content = tokio::fs::read(&file)
                .await
                .with_context(|| format!("failed to read audit file {}", file.display()))?;
            let text = String::from_utf8_lossy(&content);

            for (index, line) in text.lines().enumerate() {
                if line.trim().is_empty() {
                    continue;
                }

                let record: AuditRecord = serde_json::from_str(line).with_context(|| {
                    format!(
                        "invalid audit JSON in {} at line {}",
                        file.display(),
                        index + 1
                    )
                })?;

                if let (Some(expected), Some(previous)) = (expected_seq, prev_hash.as_ref()) {
                    if record.seq != expected {
                        bail!(
                            "sequence mismatch in {} at line {}: expected {}, got {}",
                            file.display(),
                            index + 1,
                            expected,
                            record.seq
                        );
                    }
                    if &record.prev_hash != previous {
                        bail!(
                            "hash chain mismatch in {} at line {}",
                            file.display(),
                            index + 1
                        );
                    }
                }

                let expected_hash = compute_hash(&record.prev_hash, &record.payload());
                if record.hash != expected_hash {
                    bail!(
                        "record hash mismatch in {} at line {}",
                        file.display(),
                        index + 1
                    );
                }

                prev_hash = Some(record.hash);
                expected_seq = Some(record.seq + 1);
                records += 1;
            }
        }

        Ok(VerifyReport { records })
    }

    async fn rotate(&self, state: &mut State) -> Result<()> {
        if let Some(mut writer) = state.writer.take() {
            writer.flush().await?;
        }

        if self.max_files > 1 {
            let oldest = rotated_path(&self.path, self.max_files - 1);
            let _ = tokio::fs::remove_file(&oldest).await;

            for index in (1..self.max_files).rev() {
                let source = rotated_path(&self.path, index - 1);
                let destination = rotated_path(&self.path, index);
                if source.exists() {
                    let _ = tokio::fs::remove_file(&destination).await;
                    tokio::fs::rename(&source, &destination).await.with_context(|| {
                        format!(
                            "failed to rotate audit log {} -> {}",
                            source.display(),
                            destination.display()
                        )
                    })?;
                }
            }
        } else {
            let _ = tokio::fs::remove_file(&self.path).await;
        }

        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .await
            .with_context(|| format!("failed to reopen audit log {}", self.path.display()))?;

        state.writer = Some(BufWriter::new(file));
        state.current_len = 0;
        Ok(())
    }
}

pub struct VerifyReport {
    pub records: u64,
}

fn compute_hash(prev_hash: &str, payload: &Value) -> String {
    let canonical = serde_json::to_string(payload).expect("audit payload is serializable");
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(canonical.as_bytes());
    hex::encode(hasher.finalize())
}

async fn read_last_record(path: &Path) -> Result<(u64, String, u64)> {
    let content = tokio::fs::read(path)
        .await
        .with_context(|| format!("failed to read audit log {}", path.display()))?;
    let text = String::from_utf8_lossy(&content);
    let last = text.lines().rev().find(|line| !line.trim().is_empty());

    match last {
        Some(line) => {
            let record: AuditRecord = serde_json::from_str(line).with_context(|| {
                format!("invalid last audit record in {}", path.display())
            })?;
            Ok((record.seq, record.hash, content.len() as u64))
        }
        None => Ok((0, ZERO_HASH.to_string(), content.len() as u64)),
    }
}

fn rotated_path(path: &Path, index: usize) -> PathBuf {
    if index == 0 {
        path.to_path_buf()
    } else {
        PathBuf::from(format!("{}.{}", path.display(), index))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn rotates_and_verifies_chain() {
        let dir = std::env::temp_dir().join(format!("egm-audit-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");

        let log = AuditLog::open(&path, 300, 10).await.unwrap();
        for index in 0..6 {
            log.record(AuditEntry {
                event: "test".to_string(),
                request_id: json!(index),
                tool: "read_file".to_string(),
                arguments: Some(json!({"path": "README.md"})),
                decision: AuditDecision::Allow,
                rule: None,
                reason: None,
                severity: None,
                response: None,
            })
            .await
            .unwrap();
        }

        let report = AuditLog::verify(&path, 10).await.unwrap();
        assert_eq!(report.records, 6);
        assert!(dir.join("audit.jsonl.1").exists());

        let _ = std::fs::remove_dir_all(dir);
    }
}