mod approval;
mod audit;
mod cli;
mod config;
mod dlp;
mod enforcement;
mod jsonrpc;
mod notify;
mod policy;
mod proxy;
mod ratelimit;
mod ssrf;
mod transport;

use anyhow::{bail, Context, Result};
use approval::ApprovalStore;
use audit::AuditLog;
use clap::Parser;
use cli::{AuditCommand, Cli, Commands, PolicyCommand, RunArgs};
use config::{GatewayConfig, LogFormat};
use dlp::ResponseDlp;
use notify::Notifier;
use policy::{PolicyEngine, PolicyStore};
use ratelimit::RateLimiter;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{stdin, stdout};
use tokio::process::Command;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;
use transport::stdio::{StdioReader, StdioWriter};

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Run(args) => run(args).await,
        Commands::Validate(args) => validate(args).await,
        Commands::Audit(args) => audit(args).await,
        Commands::Approve(args) => approve(args).await,
        Commands::Policy(args) => policy(args).await,
    }
}

async fn run(args: RunArgs) -> Result<()> {
    let config = GatewayConfig::load(&args.policies)
        .with_context(|| format!("loading config {}", args.policies.display()))?;

    let log_level = args.log_level.as_deref().unwrap_or("info");
    let log_format = match args.log_format.as_deref() {
        Some("json") => LogFormat::Json,
        Some("text") => LogFormat::Text,
        Some(other) => bail!("invalid log format '{other}' (expected text or json)"),
        None => config.gateway.log_format,
    };
    init_tracing(log_level, log_format);

    let expected_hash = args
        .policy_sha256
        .clone()
        .or_else(|| std::env::var("MCP_GATEWAY_POLICY_SHA256").ok());
    let policy = PolicyStore::load(&args.policies, expected_hash.as_deref()).await?;
    let audit = Arc::new(
        AuditLog::open(
            &args.audit,
            config.audit.max_bytes,
            config.audit.max_files,
        )
        .await
        .with_context(|| format!("opening audit log {}", args.audit.display()))?,
    );

    let limiter = Arc::new(RateLimiter::new(
        config.limits.default_per_minute,
        config.limits.max_per_session,
        config.limits.tools.clone(),
    ));
    let approvals = Arc::new(ApprovalStore::new(
        &config.approval.dir,
        config.approval.timeout_secs,
    ));
    let dlp = Arc::new(ResponseDlp::new(&config.dlp));
    let notifier = Arc::new(Notifier::new(config.notify.clone()));
    let config = Arc::new(config);

    let (program, command_args) = args
        .command
        .split_first()
        .context("MCP server command must not be empty")?;

    info!(program = program.as_str(), ?command_args, "starting MCP server");

    let mut child = Command::new(program)
        .args(command_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("failed to spawn MCP server `{program}`"))?;

    let child_stdin = child.stdin.take().context("missing child stdin")?;
    let child_stdout = child.stdout.take().context("missing child stdout")?;
    let child_stderr = child.stderr.take().context("missing child stderr")?;

    // Child stderr is diagnostics, never protocol.
    tokio::spawn(async move {
        use tokio::io::{AsyncBufReadExt, BufReader};
        let mut lines = BufReader::new(child_stderr).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            warn!(target: "mcp_child", "{line}");
        }
    });

    // Hot reload: watch the policy file and swap the compiled snapshot.
    let reload_store = policy.clone();
    let hot_reload_secs = config.gateway.hot_reload_secs.max(1);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(hot_reload_secs));
        loop {
            ticker.tick().await;
            match reload_store.maybe_reload().await {
                Ok(Some(_)) => info!("policies reloaded"),
                Ok(None) => {}
                Err(error) => warn!(%error, "policy reload failed; keeping previous policy"),
            }
        }
    });

    let client_reader = StdioReader::new(stdin());
    let client_writer = StdioWriter::new(stdout());
    let server_reader = StdioReader::new(child_stdout);
    let server_writer = StdioWriter::new(child_stdin);

    let result = proxy::run(
        client_reader,
        client_writer,
        server_reader,
        server_writer,
        policy,
        audit,
        limiter,
        approvals,
        dlp,
        notifier,
        config,
    )
    .await;

    // The client may disappear while the child is still running.
    let _ = child.start_kill();
    match child.wait().await {
        Ok(status) => info!(%status, "MCP server exited"),
        Err(error) => warn!(%error, "failed to wait for MCP server"),
    }

    result
}

async fn validate(args: cli::ValidateArgs) -> Result<()> {
    init_tracing("info", LogFormat::Text);
    let config = GatewayConfig::load(&args.policies)
        .with_context(|| format!("loading config {}", args.policies.display()))?;
    let expected_hash = args
        .policy_sha256
        .clone()
        .or_else(|| std::env::var("MCP_GATEWAY_POLICY_SHA256").ok());
    let _ = PolicyStore::load(&args.policies, expected_hash.as_deref()).await?;
    let _engine = PolicyEngine::from_config(&config)?;
    println!(
        "OK: policy valid ({} allowlisted, {} blocked, {} rules)",
        config.allowlist.tools.len(),
        config.blocklist.tools.len(),
        config.rules.len()
    );
    Ok(())
}

async fn audit(args: cli::AuditArgs) -> Result<()> {
    init_tracing("info", LogFormat::Text);
    match args.command {
        AuditCommand::Verify(verify) => {
            let report = AuditLog::verify(&verify.audit, verify.max_files).await?;
            println!("OK: {} audit records verified", report.records);
        }
    }
    Ok(())
}

async fn approve(args: cli::ApproveArgs) -> Result<()> {
    init_tracing("info", LogFormat::Text);
    let store = ApprovalStore::new(&args.dir, 300);
    let request = store.approve(&args.id)?;
    println!(
        "approved {} for tool {} (expires {})",
        request.id, request.tool, request.expires_at
    );
    Ok(())
}

async fn policy(args: cli::PolicyArgs) -> Result<()> {
    init_tracing("info", LogFormat::Text);
    match args.command {
        PolicyCommand::Init(init) => {
            let text = policy_template(&init.profile)?;
            if let Some(parent) = init.output.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            std::fs::write(&init.output, text)?;
            println!("wrote {}", init.output.display());
        }
        PolicyCommand::Show(show) => {
            let config = GatewayConfig::load(&show.policies)?;
            println!("allowlist: {:?}", config.allowlist.tools);
            println!("blocklist: {:?}", config.blocklist.tools);
            println!("blocked argument keys: {:?}", config.blocklist.argument_keys);
            println!("rules: {}", config.rules.len());
            println!("approval tools: {:?}", config.approval.tools);
            println!("dlp enabled: {}", config.dlp.enabled);
            println!("ssrf enabled: {}", config.ssrf.enabled);
            println!("ssrf allowed domains: {:?}", config.ssrf.allowed_domains);
            println!("path allowed roots: {:?}", config.paths.allowed_roots);
            println!("enforcement mode: {:?}", config.gateway.enforcement_mode);
            println!(
                "grace failures: {}",
                config.gateway.grace_failures_per_session
            );
            println!("notify enabled: {}", config.notify.enabled);
        }
    }
    Ok(())
}

fn init_tracing(level: &str, format: LogFormat) {
    let filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new(level))
        .unwrap_or_else(|_| EnvFilter::new("info"));

    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(false);

    match format {
        LogFormat::Text => builder.init(),
        LogFormat::Json => builder.json().init(),
    }
}

fn policy_template(profile: &str) -> Result<String> {
    match profile {
        "strict" => Ok(include_str!("../policies.toml").to_string()),
        "standard" => Ok(
            r#"[gateway]
fail_closed = true
max_argument_bytes = 65536
max_response_bytes = 1048576
hot_reload_secs = 2
log_format = "text"

[allowlist]
tools = []

[blocklist]
tools = ["run_shell", "delete_all", "drop_database"]
argument_keys = ["password", "token", "secret", "api_key"]

[[rules]]
name = "sql_injection"
description = "Basic SQL injection patterns"
pattern = '(?i)(\b(drop|alter|truncate)\s+table\b|\bdelete\s+from\b|\bunion\s+select\b)'
targets = ["arguments"]
severity = "critical"
action = "deny"

[[rules]]
name = "sensitive_path"
description = "Forbidden filesystem paths"
pattern = '(?i)(/etc/(passwd|shadow)|\.ssh/id_|c:\\windows\\system32)'
targets = ["arguments"]
severity = "high"
action = "deny"

[limits]
default_per_minute = 60
max_per_session = 1000

[dlp]
enabled = true
mode = "redact"
block_on_secret = false
redact_keys = true
patterns = ["openai", "aws", "github", "private_key", "jwt"]
min_entropy = 3.5

[approval]
enabled = false
tools = []
timeout_secs = 300
dir = "approvals"

[audit]
max_bytes = 10485760
max_files = 5
"#
            .to_string(),
        ),
        "permissive" => Ok(
            r#"[gateway]
fail_closed = true
max_argument_bytes = 65536
max_response_bytes = 1048576
hot_reload_secs = 2
log_format = "text"

[allowlist]
tools = []

[blocklist]
tools = ["run_shell", "delete_all"]
argument_keys = ["password", "token", "secret", "api_key"]

[[rules]]
name = "sensitive_path"
description = "Forbidden filesystem paths"
pattern = '(?i)(/etc/(passwd|shadow)|\.ssh/id_)'
targets = ["arguments"]
severity = "high"
action = "deny"

[limits]
default_per_minute = 120
max_per_session = 2000

[dlp]
enabled = true
mode = "redact"
block_on_secret = false
redact_keys = true
patterns = ["openai", "aws", "github", "private_key"]
min_entropy = 3.5

[approval]
enabled = false
tools = []
timeout_secs = 300
dir = "approvals"

[audit]
max_bytes = 10485760
max_files = 5
"#
            .to_string(),
        ),
        other => bail!("unknown profile '{other}' (expected strict, standard, permissive)"),
    }
}