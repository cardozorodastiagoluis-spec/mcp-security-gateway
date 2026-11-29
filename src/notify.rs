use crate::config::{NotifyConfig, NotifyProvider, Severity};
use anyhow::{bail, Context, Result};
use serde_json::json;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::warn;

#[derive(Debug, Clone)]
pub struct Notification {
    pub severity: Severity,
    pub title: String,
    pub message: String,
    pub approval_id: Option<String>,
}

pub struct Notifier {
    sender: Option<mpsc::Sender<Notification>>,
    min_severity: Severity,
}

impl Notifier {
    pub fn new(config: NotifyConfig) -> Self {
        if !config.enabled {
            return Self {
                sender: None,
                min_severity: config.min_severity,
            };
        }

        let (sender, receiver) = mpsc::channel::<Notification>(64);
        spawn_worker(config.clone(), receiver);

        Self {
            sender: Some(sender),
            min_severity: config.min_severity,
        }
    }

    /// Queue an alert without ever blocking the MCP data path.
    pub fn notify(
        &self,
        severity: Severity,
        title: impl Into<String>,
        message: impl Into<String>,
        approval_id: Option<String>,
    ) {
        if severity < self.min_severity {
            return;
        }

        let Some(sender) = &self.sender else {
            return;
        };

        let notification = Notification {
            severity,
            title: title.into(),
            message: message.into(),
            approval_id,
        };

        if sender.try_send(notification).is_err() {
            warn!("notification queue is full; dropping alert");
        }
    }
}

fn spawn_worker(config: NotifyConfig, mut receiver: mpsc::Receiver<Notification>) {
    tokio::spawn(async move {
        while let Some(notification) = receiver.recv().await {
            let config = config.clone();
            let result =
                tokio::task::spawn_blocking(move || send_notification(&config, &notification))
                    .await;

            match result {
                Ok(Ok(())) => {}
                Ok(Err(error)) => warn!(%error, "notification delivery failed"),
                Err(error) => warn!(%error, "notification worker task failed"),
            }
        }
    });
}

fn send_notification(config: &NotifyConfig, notification: &Notification) -> Result<()> {
    let url = std::env::var(&config.webhook_url_env)
        .with_context(|| format!("environment variable {} is not set", config.webhook_url_env))?;

    let mut text = format!(
        "[{}] {}: {}",
        notification.severity.as_str().to_uppercase(),
        notification.title,
        notification.message
    );
    if let Some(approval_id) = &notification.approval_id {
        text.push_str(&format!(" (approval_id={approval_id})"));
    }

    match config.provider {
        NotifyProvider::Discord => {
            post_json(&url, json!({ "content": text }), config.timeout_ms)?;
        }
        NotifyProvider::Slack => {
            post_json(&url, json!({ "text": text }), config.timeout_ms)?;
        }
        NotifyProvider::Telegram => {
            let endpoint = if url.starts_with("http://") || url.starts_with("https://") {
                url
            } else {
                format!("https://api.telegram.org/bot{url}/sendMessage")
            };

            let chat_id = std::env::var("MCP_GATEWAY_NOTIFY_CHAT_ID").with_context(|| {
                "MCP_GATEWAY_NOTIFY_CHAT_ID is required for Telegram notifications"
            })?;

            post_json(&endpoint, json!({ "chat_id": chat_id, "text": text }), config.timeout_ms)?;
        }
    }

    Ok(())
}

fn post_json(url: &str, body: serde_json::Value, timeout_ms: u64) -> Result<()> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_millis(timeout_ms.max(1))))
        .build()
        .into();

    let response = agent
        .post(url)
        .send_json(&body)
        .with_context(|| format!("HTTP POST failed for {url}"))?;

    if response.status().as_u16() >= 400 {
        bail!("webhook returned HTTP {}", response.status().as_u16());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{NotifyConfig, NotifyProvider};
    use std::time::Instant;

    #[tokio::test]
    async fn notification_failure_does_not_block_the_caller() {
        let env_name = "MCP_GATEWAY_TEST_NOTIFY_URL";
        std::env::set_var(env_name, "http://127.0.0.1:1/unreachable");

        let notifier = Notifier::new(NotifyConfig {
            enabled: true,
            provider: NotifyProvider::Discord,
            webhook_url_env: env_name.to_string(),
            min_severity: Severity::Low,
            notify_on_approval: true,
            timeout_ms: 100,
        });

        let start = Instant::now();
        notifier.notify(Severity::Critical, "test", "test", None);
        assert!(start.elapsed() < Duration::from_millis(50));

        // Give the background worker time to fail without affecting the caller.
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}