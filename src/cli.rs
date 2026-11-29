use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "mcp-gateway",
    version,
    about = "Ultra-low-latency MCP Security & Audit Gateway"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run the stdio proxy.
    Run(RunArgs),
    /// Validate a policy file without starting the proxy.
    Validate(ValidateArgs),
    /// Audit log operations.
    Audit(AuditArgs),
    /// Approve a pending tool call.
    Approve(ApproveArgs),
    /// Policy utilities.
    Policy(PolicyArgs),
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// Path to the policy file (TOML).
    #[arg(long, default_value = "policies.toml")]
    pub policies: PathBuf,

    /// Path to the JSONL audit log.
    #[arg(long, default_value = "audit.jsonl")]
    pub audit: PathBuf,

    /// Log level: trace, debug, info, warn, error.
    #[arg(long)]
    pub log_level: Option<String>,

    /// Log format: text or json.
    #[arg(long)]
    pub log_format: Option<String>,

    /// Optional SHA-256 pin for the policy file. Prefer the
    /// MCP_GATEWAY_POLICY_SHA256 environment variable.
    #[arg(long)]
    pub policy_sha256: Option<String>,

    /// MCP server command and arguments. Everything after the first positional
    /// argument is passed to the child process untouched.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Args)]
pub struct ValidateArgs {
    #[arg(long, default_value = "policies.toml")]
    pub policies: PathBuf,
    #[arg(long)]
    pub policy_sha256: Option<String>,
}

#[derive(Debug, Args)]
pub struct AuditArgs {
    #[command(subcommand)]
    pub command: AuditCommand,
}

#[derive(Debug, Subcommand)]
pub enum AuditCommand {
    /// Verify the SHA-256 hash chain of the audit log.
    Verify(VerifyArgs),
}

#[derive(Debug, Args)]
pub struct VerifyArgs {
    #[arg(long, default_value = "audit.jsonl")]
    pub audit: PathBuf,
    #[arg(long, default_value = "5")]
    pub max_files: usize,
}

#[derive(Debug, Args)]
pub struct ApproveArgs {
    #[arg(long, default_value = "approvals")]
    pub dir: PathBuf,
    pub id: String,
}

#[derive(Debug, Args)]
pub struct PolicyArgs {
    #[command(subcommand)]
    pub command: PolicyCommand,
}

#[derive(Debug, Subcommand)]
pub enum PolicyCommand {
    /// Write a starter policy file.
    Init(PolicyInitArgs),
    /// Show a summary of the loaded policy.
    Show(ValidateArgs),
}

#[derive(Debug, Args)]
pub struct PolicyInitArgs {
    #[arg(long, default_value = "strict")]
    pub profile: String,
    #[arg(long, default_value = "policies.toml")]
    pub output: PathBuf,
}