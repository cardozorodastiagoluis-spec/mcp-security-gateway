use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
pub struct GatewayConfig {
    #[serde(default)]
    pub gateway: GatewaySettings,
    #[serde(default)]
    pub allowlist: AllowlistConfig,
    #[serde(default)]
    pub blocklist: BlocklistConfig,
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
    #[serde(default)]
    pub limits: LimitsConfig,
    #[serde(default)]
    pub dlp: DlpConfig,
    #[serde(default)]
    pub approval: ApprovalConfig,
    #[serde(default)]
    pub audit: AuditConfig,
    #[serde(default)]
    pub ssrf: SsrfConfig,
    #[serde(default)]
    pub paths: PathsConfig,
    #[serde(default)]
    pub notify: NotifyConfig,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            gateway: GatewaySettings::default(),
            allowlist: AllowlistConfig::default(),
            blocklist: BlocklistConfig::default(),
            rules: Vec::new(),
            limits: LimitsConfig::default(),
            dlp: DlpConfig::default(),
            approval: ApprovalConfig::default(),
            audit: AuditConfig::default(),
            ssrf: SsrfConfig::default(),
            paths: PathsConfig::default(),
            notify: NotifyConfig::default(),
        }
    }
}

impl GatewayConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("failed to parse config {}", path.display()))
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct GatewaySettings {
    #[serde(default = "default_true")]
    #[allow(dead_code)]
    pub fail_closed: bool,
    #[serde(default = "default_max_argument_bytes")]
    pub max_argument_bytes: usize,
    #[serde(default = "default_max_response_bytes")]
    pub max_response_bytes: usize,
    #[serde(default = "default_hot_reload_secs")]
    pub hot_reload_secs: u64,
    #[serde(default)]
    pub log_format: LogFormat,
    #[serde(default)]
    pub allow_batch: bool,
    #[serde(default)]
    pub enforcement_mode: EnforcementMode,
    #[serde(default = "default_grace_failures")]
    pub grace_failures_per_session: u32,
    #[serde(default = "default_hard_block_severities")]
    pub hard_block_severities: Vec<Severity>,
}

impl Default for GatewaySettings {
    fn default() -> Self {
        Self {
            fail_closed: true,
            max_argument_bytes: default_max_argument_bytes(),
            max_response_bytes: default_max_response_bytes(),
            hot_reload_secs: default_hot_reload_secs(),
            log_format: LogFormat::Text,
            allow_batch: false,
            enforcement_mode: EnforcementMode::Strict,
            grace_failures_per_session: default_grace_failures(),
            hard_block_severities: default_hard_block_severities(),
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

#[derive(Debug, Clone, Copy, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementMode {
    #[default]
    Strict,
    JuniorTest,
    MonitorAll,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct AllowlistConfig {
    /// If non-empty, only these tools may be called.
    #[serde(default)]
    pub tools: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct BlocklistConfig {
    #[serde(default)]
    pub tools: Vec<String>,
    /// Argument keys (case-insensitive) that must never appear.
    #[serde(default)]
    pub argument_keys: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RuleConfig {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub pattern: String,
    #[serde(default = "default_targets")]
    pub targets: Vec<RuleTarget>,
    #[serde(default)]
    pub tools: Vec<String>,
    #[serde(default)]
    pub severity: Severity,
    #[serde(default)]
    pub action: RuleAction,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RuleTarget {
    Arguments,
    ToolName,
    Both,
}

#[derive(Debug, Clone, Copy, Deserialize, Default, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    #[default]
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    #[default]
    Deny,
    Monitor,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LimitsConfig {
    #[serde(default = "default_per_minute")]
    pub default_per_minute: u32,
    #[serde(default = "default_max_per_session")]
    pub max_per_session: u32,
    #[serde(default)]
    pub tools: HashMap<String, u32>,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            default_per_minute: default_per_minute(),
            max_per_session: default_max_per_session(),
            tools: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct DlpConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub mode: DlpMode,
    #[serde(default)]
    pub block_on_secret: bool,
    #[serde(default = "default_true")]
    pub redact_keys: bool,
    #[serde(default = "default_dlp_patterns")]
    pub patterns: Vec<String>,
    #[serde(default = "default_min_entropy")]
    pub min_entropy: f32,
}

impl Default for DlpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: DlpMode::Redact,
            block_on_secret: false,
            redact_keys: true,
            patterns: default_dlp_patterns(),
            min_entropy: default_min_entropy(),
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DlpMode {
    #[default]
    Redact,
    Block,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ApprovalConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub tools: Vec<String>,
    #[serde(default = "default_approval_timeout")]
    pub timeout_secs: u64,
    #[serde(default = "default_approval_dir")]
    pub dir: String,
}

impl Default for ApprovalConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            tools: Vec::new(),
            timeout_secs: default_approval_timeout(),
            dir: default_approval_dir(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuditConfig {
    #[serde(default = "default_audit_max_bytes")]
    pub max_bytes: u64,
    #[serde(default = "default_audit_max_files")]
    pub max_files: usize,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            max_bytes: default_audit_max_bytes(),
            max_files: default_audit_max_files(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct SsrfConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub require_https: bool,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    #[serde(default = "default_blocked_ports")]
    pub blocked_ports: Vec<u16>,
    #[serde(default)]
    pub allow_private: bool,
    #[serde(default = "default_ssrf_tools")]
    pub tools: Vec<String>,
}

impl Default for SsrfConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            require_https: true,
            allowed_domains: Vec::new(),
            blocked_ports: default_blocked_ports(),
            allow_private: false,
            tools: default_ssrf_tools(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct NotifyConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub provider: NotifyProvider,
    #[serde(default = "default_notify_url_env")]
    pub webhook_url_env: String,
    #[serde(default)]
    pub min_severity: Severity,
    #[serde(default = "default_true")]
    pub notify_on_approval: bool,
    #[serde(default = "default_notify_timeout_ms")]
    pub timeout_ms: u64,
}

impl Default for NotifyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: NotifyProvider::Discord,
            webhook_url_env: default_notify_url_env(),
            min_severity: Severity::Medium,
            notify_on_approval: true,
            timeout_ms: default_notify_timeout_ms(),
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum NotifyProvider {
    #[default]
    Discord,
    Slack,
    Telegram,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PathsConfig {
    /// If non-empty, absolute paths must stay inside one of these roots.
    #[serde(default)]
    pub allowed_roots: Vec<String>,
    #[serde(default = "default_true")]
    pub block_sensitive: bool,
}

impl Default for PathsConfig {
    fn default() -> Self {
        Self {
            allowed_roots: Vec::new(),
            block_sensitive: true,
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_max_argument_bytes() -> usize {
    64 * 1024
}

fn default_max_response_bytes() -> usize {
    1024 * 1024
}

fn default_hot_reload_secs() -> u64 {
    2
}

fn default_targets() -> Vec<RuleTarget> {
    vec![RuleTarget::Arguments]
}

fn default_per_minute() -> u32 {
    60
}

fn default_max_per_session() -> u32 {
    1_000
}

fn default_dlp_patterns() -> Vec<String> {
    [
        "openai",
        "openai_project",
        "aws",
        "github",
        "gitlab",
        "slack",
        "google",
        "stripe",
        "private_key",
        "jwt",
        "bearer",
        "generic",
        "hf",
        "anthropic",
        "npm",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

fn default_min_entropy() -> f32 {
    4.5
}

fn default_approval_timeout() -> u64 {
    300
}

fn default_approval_dir() -> String {
    "approvals".to_string()
}

fn default_audit_max_bytes() -> u64 {
    10 * 1024 * 1024
}

fn default_audit_max_files() -> usize {
    5
}

fn default_blocked_ports() -> Vec<u16> {
    vec![22, 23, 25, 445, 1433, 3306, 5432, 6379, 27017]
}

fn default_ssrf_tools() -> Vec<String> {
    ["http_get", "http_request", "fetch", "web_fetch", "curl"]
        .into_iter()
        .map(str::to_string)
        .collect()
}

fn default_grace_failures() -> u32 {
    5
}

fn default_hard_block_severities() -> Vec<Severity> {
    vec![Severity::Critical]
}

fn default_notify_url_env() -> String {
    "MCP_GATEWAY_NOTIFY_URL".to_string()
}

fn default_notify_timeout_ms() -> u64 {
    1500
}