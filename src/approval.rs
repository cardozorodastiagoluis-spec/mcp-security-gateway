use anyhow::{Context, Result};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub id: String,
    pub fingerprint: String,
    pub tool: String,
    pub created_at: String,
    pub expires_at: String,
    pub approved: bool,
    #[serde(default)]
    pub used: bool,
}

pub struct ApprovalStore {
    dir: PathBuf,
    timeout_secs: u64,
}

impl ApprovalStore {
    pub fn new(dir: impl Into<PathBuf>, timeout_secs: u64) -> Self {
        Self {
            dir: dir.into(),
            timeout_secs,
        }
    }

    pub fn create_pending(&self, fingerprint: &str, tool: &str) -> Result<ApprovalRequest> {
        fs::create_dir_all(&self.dir).with_context(|| {
            format!("failed to create approval directory {}", self.dir.display())
        })?;

        if let Some(existing) = self.find_active(fingerprint)? {
            return Ok(existing);
        }

        let now = Utc::now();
        let request = ApprovalRequest {
            id: Uuid::new_v4().to_string(),
            fingerprint: fingerprint.to_string(),
            tool: tool.to_string(),
            created_at: now.to_rfc3339_opts(SecondsFormat::Millis, true),
            expires_at: (now + chrono::Duration::seconds(self.timeout_secs as i64))
                .to_rfc3339_opts(SecondsFormat::Millis, true),
            approved: false,
            used: false,
        };

        self.write(&request)?;
        Ok(request)
    }

    pub fn is_approved(&self, fingerprint: &str) -> Result<bool> {
        Ok(self
            .find_active(fingerprint)?
            .map(|request| request.approved && !request.used)
            .unwrap_or(false))
    }

    /// Consume an approval exactly once. Atomic via an O_EXCL-style marker.
    pub fn consume(&self, fingerprint: &str) -> Result<bool> {
        let Some(mut request) = self.find_active(fingerprint)? else {
            return Ok(false);
        };

        if !request.approved || request.used {
            return Ok(false);
        }

        let marker = self.consumed_path(&request.id);
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&marker)
        {
            Ok(_) => {
                request.used = true;
                let _ = self.write(&request);
                Ok(true)
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    pub fn approve(&self, id: &str) -> Result<ApprovalRequest> {
        let path = self.dir.join(format!("{id}.json"));
        let text = fs::read_to_string(&path)
            .with_context(|| format!("failed to read approval {}", path.display()))?;
        let mut request: ApprovalRequest = serde_json::from_str(&text)
            .with_context(|| format!("failed to parse approval {}", path.display()))?;
        request.approved = true;
        request.used = false;
        let _ = fs::remove_file(self.consumed_path(&request.id));
        self.write(&request)?;
        Ok(request)
    }

    pub fn list(&self) -> Result<Vec<ApprovalRequest>> {
        let mut requests = Vec::new();
        if !self.dir.exists() {
            return Ok(requests);
        }

        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
                continue;
            }
            let text = fs::read_to_string(&path)?;
            if let Ok(request) = serde_json::from_str::<ApprovalRequest>(&text) {
                requests.push(request);
            }
        }
        requests.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        Ok(requests)
    }

    fn find_active(&self, fingerprint: &str) -> Result<Option<ApprovalRequest>> {
        let now = Utc::now();
        for request in self.list()? {
            if request.used || self.consumed_path(&request.id).exists() {
                continue;
            }
            if request.fingerprint == fingerprint {
                let expires: DateTime<Utc> = DateTime::parse_from_rfc3339(&request.expires_at)
                    .map_err(|error| anyhow::anyhow!("invalid approval expiry: {error}"))?
                    .with_timezone(&Utc);
                if expires > now {
                    return Ok(Some(request));
                }
            }
        }
        Ok(None)
    }

    fn write(&self, request: &ApprovalRequest) -> Result<()> {
        let path = self.dir.join(format!("{}.json", request.id));
        let text = serde_json::to_string_pretty(request)?;
        fs::write(&path, text)
            .with_context(|| format!("failed to write approval {}", path.display()))?;
        Ok(())
    }

    fn consumed_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.consumed"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn approval_is_single_use_under_concurrency() {
        let dir = std::env::temp_dir().join(format!("egm-approval-{}", Uuid::new_v4()));
        let store = Arc::new(ApprovalStore::new(dir.clone(), 300));

        let request = store.create_pending("fingerprint", "deploy").unwrap();
        store.approve(&request.id).unwrap();

        let mut handles = Vec::new();
        for _ in 0..2 {
            let store = store.clone();
            handles.push(thread::spawn(move || store.consume("fingerprint").unwrap()));
        }

        let results: Vec<bool> = handles.into_iter().map(|handle| handle.join().unwrap()).collect();
        assert_eq!(results.iter().filter(|value| **value).count(), 1);

        let _ = fs::remove_dir_all(dir);
    }
}

