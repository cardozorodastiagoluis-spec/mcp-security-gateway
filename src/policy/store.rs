use crate::config::GatewayConfig;
use crate::policy::engine::PolicyEngine;
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;
use tokio::sync::RwLock;

#[derive(Clone)]
pub struct PolicySnapshot {
    pub engine: Arc<PolicyEngine>,
}

#[derive(Clone)]
pub struct PolicyStore {
    inner: Arc<RwLock<Arc<PolicySnapshot>>>,
    path: PathBuf,
    last_modified: Arc<Mutex<Option<SystemTime>>>,
    expected_hash: Option<String>,
}

impl PolicyStore {
    pub async fn load(path: &Path, expected_hash: Option<&str>) -> Result<Self> {
        let (snapshot, modified) = Self::read(path, expected_hash)?;
        Ok(Self {
            inner: Arc::new(RwLock::new(Arc::new(snapshot))),
            path: path.to_path_buf(),
            last_modified: Arc::new(Mutex::new(modified)),
            expected_hash: expected_hash.map(str::to_string),
        })
    }

    pub async fn current(&self) -> Arc<PolicySnapshot> {
        self.inner.read().await.clone()
    }

    pub async fn reload(&self) -> Result<Arc<PolicySnapshot>> {
        let (snapshot, modified) = Self::read(&self.path, self.expected_hash.as_deref())?;
        let snapshot = Arc::new(snapshot);
        *self.inner.write().await = snapshot.clone();
        *self.last_modified.lock().expect("policy store poisoned") = modified;
        Ok(snapshot)
    }

    pub async fn maybe_reload(&self) -> Result<Option<Arc<PolicySnapshot>>> {
        let modified = modified_time(&self.path);
        let changed = {
            let last = self.last_modified.lock().expect("policy store poisoned");
            *last != modified
        };

        if changed {
            Ok(Some(self.reload().await?))
        } else {
            Ok(None)
        }
    }

    fn read(
        path: &Path,
        expected_hash: Option<&str>,
    ) -> Result<(PolicySnapshot, Option<SystemTime>)> {
        let config = GatewayConfig::load(path)?;

        if let Some(expected) = expected_hash {
            let bytes = std::fs::read(path)
                .with_context(|| format!("failed to read policy {}", path.display()))?;
            let actual = hex::encode(Sha256::digest(&bytes));
            if actual != expected.to_ascii_lowercase() {
                bail!(
                    "policy SHA-256 mismatch: expected {}, got {}",
                    expected,
                    actual
                );
            }
        }

        let engine = Arc::new(PolicyEngine::from_config(&config)?);
        let modified = modified_time(path);
        Ok((
            PolicySnapshot { engine },
            modified,
        ))
    }
}

fn modified_time(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rejects_wrong_policy_hash() {
        let dir = std::env::temp_dir().join(format!("egm-policy-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("policies.toml");
        std::fs::write(&path, "[gateway]\n").unwrap();

        assert!(PolicyStore::load(&path, Some("deadbeef")).await.is_err());

        let bytes = std::fs::read(&path).unwrap();
        let hash = hex::encode(Sha256::digest(&bytes));
        assert!(PolicyStore::load(&path, Some(&hash)).await.is_ok());

        let _ = std::fs::remove_dir_all(dir);
    }
}