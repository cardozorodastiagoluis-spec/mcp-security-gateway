use crate::approval::ApprovalStore;
use crate::audit::{AuditDecision, AuditEntry, AuditLog};
use crate::config::{GatewayConfig, Severity};
use crate::dlp::{DlpOutcome, ResponseDlp};
use crate::enforcement::{evaluate as evaluate_enforcement, Enforcement};
use crate::jsonrpc;
use crate::notify::Notifier;
use crate::policy::{Decision, PolicyStore};
use crate::ratelimit::RateLimiter;
use crate::transport::{TransportReader, TransportWriter};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::{mpsc, Notify};
use tracing::{debug, warn};

#[derive(Clone)]
struct PendingCall {
    tool: String,
}

struct Context {
    policy: PolicyStore,
    audit: Arc<AuditLog>,
    limiter: Arc<RateLimiter>,
    approvals: Arc<ApprovalStore>,
    dlp: Arc<ResponseDlp>,
    pending: Arc<Mutex<HashMap<String, PendingCall>>>,
    config: Arc<GatewayConfig>,
    notifier: Arc<Notifier>,
    grace_failures: AtomicU32,
}

/// Run the gateway until the client or the MCP server closes its side.
pub async fn run(
    client_reader: impl TransportReader + Send + 'static,
    client_writer: impl TransportWriter + Send + 'static,
    server_reader: impl TransportReader + Send + 'static,
    server_writer: impl TransportWriter + Send + 'static,
    policy: PolicyStore,
    audit: Arc<AuditLog>,
    limiter: Arc<RateLimiter>,
    approvals: Arc<ApprovalStore>,
    dlp: Arc<ResponseDlp>,
    notifier: Arc<Notifier>,
    config: Arc<GatewayConfig>,
) -> anyhow::Result<()> {
    let (client_tx, mut client_rx) = mpsc::channel::<String>(64);
    let (server_tx, mut server_rx) = mpsc::channel::<String>(64);
    let (to_client_tx, mut to_client_rx) = mpsc::channel::<String>(64);
    let (to_server_tx, mut to_server_rx) = mpsc::channel::<String>(64);
    let shutdown = Arc::new(Notify::new());
    let pending = Arc::new(Mutex::new(HashMap::<String, PendingCall>::new()));
    let ctx = Arc::new(Context {
        policy,
        audit,
        limiter,
        approvals,
        dlp,
        pending,
        config,
        notifier,
        grace_failures: AtomicU32::new(0),
    });

    let client_reader = tokio::spawn(async move {
        let mut reader = client_reader;
        loop {
            match reader.read_line().await {
                Ok(Some(line)) => {
                    if client_tx.send(line).await.is_err() {
                        break;
                    }
                }
                Ok(None) => {
                    debug!("client closed its input");
                    break;
                }
                Err(error) => {
                    warn!(%error, "client read failed");
                    break;
                }
            }
        }
    });

    let server_to_processor = server_tx;
    let server_reader = tokio::spawn(async move {
        let mut reader = server_reader;
        loop {
            match reader.read_line().await {
                Ok(Some(line)) => {
                    if server_to_processor.send(line).await.is_err() {
                        break;
                    }
                }
                Ok(None) => {
                    debug!("MCP server closed its output");
                    break;
                }
                Err(error) => {
                    warn!(%error, "MCP server read failed");
                    break;
                }
            }
        }
    });

    let server_to_client = to_client_tx.clone();
    let server_ctx = ctx.clone();
    let server_shutdown = shutdown.clone();
    let server_processor = tokio::spawn(async move {
        while let Some(line) = server_rx.recv().await {
            process_server_line(&server_ctx, &line, &server_to_client).await;
        }
        server_shutdown.notify_one();
    });

    let client_writer = tokio::spawn(async move {
        let mut writer = client_writer;
        while let Some(line) = to_client_rx.recv().await {
            if let Err(error) = writer.write_line(&line).await {
                warn!(%error, "client write failed");
                break;
            }
        }
        let _ = writer.shutdown().await;
    });

    let server_writer = tokio::spawn(async move {
        let mut writer = server_writer;
        while let Some(line) = to_server_rx.recv().await {
            if let Err(error) = writer.write_line(&line).await {
                warn!(%error, "MCP server write failed");
                break;
            }
        }
        let _ = writer.shutdown().await;
    });

    let mut client_done = false;
    let mut to_server_tx = Some(to_server_tx);

    loop {
        if client_done {
            // Client half-closed: keep pumping server -> client until the
            // MCP server closes its output.
            shutdown.notified().await;
            break;
        }

        tokio::select! {
            maybe_line = client_rx.recv() => {
                match maybe_line {
                    Some(line) => {
                        process_client_line(
                            &ctx,
                            &line,
                            &to_client_tx,
                            to_server_tx.as_ref().expect("server sender"),
                        )
                        .await;
                    }
                    None => {
                        debug!("client closed its input; draining MCP server output");
                        client_done = true;
                        to_server_tx = None;
                    }
                }
            }
            _ = shutdown.notified() => {
                debug!("MCP server stopped; shutting down gateway");
                break;
            }
        }
    }

    drop(to_client_tx);
    drop(to_server_tx);
    client_reader.abort();

    let _ = tokio::join!(
        client_reader,
        server_reader,
        server_processor,
        client_writer,
        server_writer
    );
    Ok(())
}

async fn process_client_line(
    ctx: &Context,
    line: &str,
    to_client: &mpsc::Sender<String>,
    to_server: &mpsc::Sender<String>,
) {
    let value: Value = match serde_json::from_str(line) {
        Ok(value) => value,
        Err(error) => {
            warn!(%error, "invalid JSON-RPC message from client");
            send_error(
                to_client,
                Value::Null,
                jsonrpc::PARSE_ERROR,
                "Parse error",
                Some(json!({ "error": error.to_string() })),
            )
            .await;
            return;
        }
    };

    match &value {
        Value::Array(items) => {
            if !ctx.config.gateway.allow_batch {
                write_audit(
                    ctx,
                    AuditEntry {
                        event: "batch_rejected".to_string(),
                        request_id: Value::Null,
                        tool: String::new(),
                        arguments: None,
                        decision: AuditDecision::Deny,
                        rule: Some("batch".to_string()),
                        reason: Some(
                            "batch requests are disabled; set gateway.allow_batch=true to accept"
                                .to_string(),
                        ),
                        severity: Some("medium".to_string()),
                        response: None,
                    },
                )
                .await;

                send_error(
                    to_client,
                    Value::Null,
                    jsonrpc::INVALID_REQUEST,
                    "Batch requests are not supported",
                    Some(json!({
                        "reason": "set gateway.allow_batch=true to accept batches",
                    })),
                )
                .await;
                return;
            }

            process_batch(ctx, items, to_client, to_server).await;
        }
        Value::Object(_) => {
            process_single(ctx, &value, line, to_client, to_server).await;
        }
        _ => {
            send_error(
                to_client,
                Value::Null,
                jsonrpc::INVALID_REQUEST,
                "Invalid Request",
                None,
            )
            .await;
        }
    }
}

async fn process_single(
    ctx: &Context,
    value: &Value,
    raw_line: &str,
    to_client: &mpsc::Sender<String>,
    to_server: &mpsc::Sender<String>,
) {
    let id = value.get("id").cloned();
    let is_notification = id.is_none();
    let snapshot = ctx.policy.current().await;

    if jsonrpc::is_tool_call(value) {
        let Some(call) = jsonrpc::parse_tool_call(value) else {
            if !is_notification {
                send_error(
                    to_client,
                    id.unwrap_or(Value::Null),
                    jsonrpc::INVALID_PARAMS,
                    "Invalid tools/call params: missing string `name`",
                    None,
                )
                .await;
            }
            return;
        };

        let mut decision = snapshot.engine.evaluate(&call).await;

        if let Some(rule) = decision.monitor.clone() {
            write_audit(
                ctx,
                AuditEntry {
                    event: "rule_monitor".to_string(),
                    request_id: id.clone().unwrap_or(Value::Null),
                    tool: call.name.to_string(),
                    arguments: Some(call.arguments.clone()),
                    decision: AuditDecision::Monitor,
                    rule: Some(rule),
                    reason: decision.reason.clone(),
                    severity: Some(decision.severity.as_str().to_string()),
                    response: None,
                },
            )
            .await;

            if let Some(id) = &id {
                ctx.pending
                    .lock()
                    .expect("pending request map poisoned")
                    .insert(id.to_string(), PendingCall { tool: call.name.to_string() });
            }
            let _ = to_server.send(raw_line.to_string()).await;
            return;
        }

        if decision.requires_approval {
            let fingerprint = snapshot.engine.fingerprint(&call);
            let approved = ctx.approvals.is_approved(&fingerprint).unwrap_or(false)
                && ctx.approvals.consume(&fingerprint).unwrap_or(false);
            if !approved {
            match ctx.approvals.create_pending(&fingerprint, call.name) {
                Ok(request) => {
                    if ctx.config.notify.notify_on_approval {
                        ctx.notifier.notify(
                            Severity::High,
                            "approval_required",
                            format!("tool '{}' requires human approval", call.name),
                            Some(request.id.clone()),
                        );
                    }

                    write_audit(
                        ctx,
                        AuditEntry {
                            event: "approval_required".to_string(),
                            request_id: id.clone().unwrap_or(Value::Null),
                            tool: call.name.to_string(),
                            arguments: Some(call.arguments.clone()),
                            decision: AuditDecision::ApprovalRequired,
                            rule: decision.rule.clone(),
                            reason: decision.reason.clone(),
                            severity: Some(decision.severity.as_str().to_string()),
                            response: None,
                        },
                    )
                    .await;

                    if !is_notification {
                        send_error(
                            to_client,
                            id.unwrap_or(Value::Null),
                            jsonrpc::APPROVAL_REQUIRED,
                            "Approval required",
                            Some(json!({
                                "approval_id": request.id,
                                "expires_at": request.expires_at,
                                "tool": call.name,
                            })),
                        )
                        .await;
                    }
                }
                Err(error) => {
                    warn!(%error, "failed to create approval request");
                    write_audit(
                        ctx,
                        AuditEntry {
                            event: "approval_error".to_string(),
                            request_id: id.clone().unwrap_or(Value::Null),
                            tool: call.name.to_string(),
                            arguments: Some(call.arguments.clone()),
                            decision: AuditDecision::Deny,
                            rule: Some("approval_store".to_string()),
                            reason: Some(error.to_string()),
                            severity: Some("high".to_string()),
                            response: None,
                        },
                    )
                    .await;
                    if !is_notification {
                        send_error(
                            to_client,
                            id.unwrap_or(Value::Null),
                            jsonrpc::INTERNAL_ERROR,
                            "Approval store error",
                            Some(json!({ "error": error.to_string() })),
                        )
                        .await;
                    }
                }
            }
            return;
            }
            decision.allowed = true;
            decision.requires_approval = false;
        }

        let enforcement = evaluate_enforcement(
            ctx.config.gateway.enforcement_mode,
            &decision,
            ctx.grace_failures.load(Ordering::Relaxed),
            ctx.config.gateway.grace_failures_per_session,
            &ctx.config.gateway.hard_block_severities,
        );

        if enforcement == Enforcement::SoftAllow {
            ctx.grace_failures.fetch_add(1, Ordering::Relaxed);
            write_audit(
                ctx,
                AuditEntry {
                    event: "soft_allow".to_string(),
                    request_id: id.clone().unwrap_or(Value::Null),
                    tool: call.name.to_string(),
                    arguments: Some(call.arguments.clone()),
                    decision: AuditDecision::SoftAllow,
                    rule: decision.rule.clone(),
                    reason: decision.reason.clone(),
                    severity: Some(decision.severity.as_str().to_string()),
                    response: None,
                },
            )
            .await;

            ctx.notifier.notify(
                decision.severity,
                "soft_allow",
                format!("tool '{}' tolerated a non-critical failure", call.name),
                None,
            );

            if let Some(id) = &id {
                ctx.pending
                    .lock()
                    .expect("pending request map poisoned")
                    .insert(id.to_string(), PendingCall { tool: call.name.to_string() });
            }
            let _ = to_server.send(raw_line.to_string()).await;
            return;
        }

        if !decision.allowed {
            ctx.notifier.notify(
                decision.severity,
                "policy_denied",
                format!(
                    "tool '{}' blocked by {}",
                    call.name,
                    decision.rule.as_deref().unwrap_or("policy")
                ),
                None,
            );

            write_audit(
                ctx,
                AuditEntry {
                    event: "tool_call".to_string(),
                    request_id: id.clone().unwrap_or(Value::Null),
                    tool: call.name.to_string(),
                    arguments: Some(call.arguments.clone()),
                    decision: AuditDecision::Deny,
                    rule: decision.rule.clone(),
                    reason: decision.reason.clone(),
                    severity: Some(decision.severity.as_str().to_string()),
                    response: None,
                },
            )
            .await;

            if !is_notification {
                send_error(
                    to_client,
                    id.unwrap_or(Value::Null),
                    jsonrpc::POLICY_DENIED,
                    "Blocked by MCP Security Gateway",
                    Some(json!({
                        "rule": decision.rule,
                        "tool": call.name,
                        "reason": decision.reason,
                        "severity": decision.severity.as_str(),
                    })),
                )
                .await;
            }
            return;
        }

        if let Err(limit) = ctx.limiter.check(call.name) {
            let rate_decision = Decision::deny(
                "rate_limit",
                "tool call limit exceeded",
                Severity::Medium,
            );
            let enforcement = evaluate_enforcement(
                ctx.config.gateway.enforcement_mode,
                &rate_decision,
                ctx.grace_failures.load(Ordering::Relaxed),
                ctx.config.gateway.grace_failures_per_session,
                &ctx.config.gateway.hard_block_severities,
            );

            if enforcement == Enforcement::SoftAllow {
                ctx.grace_failures.fetch_add(1, Ordering::Relaxed);
                write_audit(
                    ctx,
                    AuditEntry {
                        event: "soft_allow".to_string(),
                        request_id: id.clone().unwrap_or(Value::Null),
                        tool: call.name.to_string(),
                        arguments: Some(call.arguments.clone()),
                        decision: AuditDecision::SoftAllow,
                        rule: Some("rate_limit".to_string()),
                        reason: Some("rate limit excess tolerated".to_string()),
                        severity: Some("medium".to_string()),
                        response: None,
                    },
                )
                .await;

                ctx.notifier.notify(
                    Severity::Medium,
                    "soft_allow",
                    format!("rate limit tolerated for tool '{}'", call.name),
                    None,
                );

                if let Some(id) = &id {
                    ctx.pending
                        .lock()
                        .expect("pending request map poisoned")
                        .insert(id.to_string(), PendingCall { tool: call.name.to_string() });
                }
                let _ = to_server.send(raw_line.to_string()).await;
                return;
            }

            ctx.notifier.notify(
                Severity::Medium,
                "rate_limited",
                format!("tool '{}' exceeded its rate limit", call.name),
                None,
            );

            write_audit(
                ctx,
                AuditEntry {
                    event: "rate_limited".to_string(),
                    request_id: id.clone().unwrap_or(Value::Null),
                    tool: call.name.to_string(),
                    arguments: Some(call.arguments.clone()),
                    decision: AuditDecision::RateLimited,
                    rule: Some("rate_limit".to_string()),
                    reason: Some("tool call limit exceeded".to_string()),
                    severity: Some("medium".to_string()),
                    response: None,
                },
            )
            .await;

            if !is_notification {
                send_error(
                    to_client,
                    id.unwrap_or(Value::Null),
                    jsonrpc::RATE_LIMITED,
                    "Rate limit exceeded",
                    Some(json!({
                        "tool": call.name,
                        "retry_after_secs": limit.retry_after_secs,
                    })),
                )
                .await;
            }
            return;
        }

        write_audit(
            ctx,
            AuditEntry {
                event: "tool_call".to_string(),
                request_id: id.clone().unwrap_or(Value::Null),
                tool: call.name.to_string(),
                arguments: Some(call.arguments.clone()),
                decision: AuditDecision::Allow,
                rule: None,
                reason: None,
                severity: None,
                response: None,
            },
        )
        .await;

        if let Some(id) = &id {
            ctx.pending
                .lock()
                .expect("pending request map poisoned")
                .insert(id.to_string(), PendingCall { tool: call.name.to_string() });
        }

        let _ = to_server.send(raw_line.to_string()).await;
        return;
    }

    // initialize, notifications, tools/list, responses, etc. pass through.
    let _ = to_server.send(raw_line.to_string()).await;
}

async fn process_batch(
    ctx: &Context,
    items: &[Value],
    to_client: &mpsc::Sender<String>,
    to_server: &mpsc::Sender<String>,
) {
    let snapshot = ctx.policy.current().await;
    let mut allowed = Vec::with_capacity(items.len());

    for item in items {
        if jsonrpc::is_tool_call(item) {
            let id = item.get("id").cloned();
            let is_notification = id.is_none();

            let Some(call) = jsonrpc::parse_tool_call(item) else {
                if !is_notification {
                    send_error(
                        to_client,
                        id.unwrap_or(Value::Null),
                        jsonrpc::INVALID_PARAMS,
                        "Invalid tools/call params: missing string `name`",
                        None,
                    )
                    .await;
                }
                continue;
            };

            let mut decision = snapshot.engine.evaluate(&call).await;

            if let Some(rule) = decision.monitor.clone() {
                write_audit(
                    ctx,
                    AuditEntry {
                        event: "rule_monitor".to_string(),
                        request_id: id.clone().unwrap_or(Value::Null),
                        tool: call.name.to_string(),
                        arguments: Some(call.arguments.clone()),
                        decision: AuditDecision::Monitor,
                        rule: Some(rule),
                        reason: decision.reason.clone(),
                        severity: Some(decision.severity.as_str().to_string()),
                        response: None,
                    },
                )
                .await;

                if let Some(id) = &id {
                    ctx.pending
                        .lock()
                        .expect("pending request map poisoned")
                        .insert(id.to_string(), PendingCall { tool: call.name.to_string() });
                }
                allowed.push(item.clone());
                continue;
            }

            if decision.requires_approval {
                let fingerprint = snapshot.engine.fingerprint(&call);
                let approved = ctx.approvals.is_approved(&fingerprint).unwrap_or(false)
                && ctx.approvals.consume(&fingerprint).unwrap_or(false);
                if !approved {
                match ctx.approvals.create_pending(&fingerprint, call.name) {
                    Ok(request) => {
                        write_audit(
                            ctx,
                            AuditEntry {
                                event: "approval_required".to_string(),
                                request_id: id.clone().unwrap_or(Value::Null),
                                tool: call.name.to_string(),
                                arguments: Some(call.arguments.clone()),
                                decision: AuditDecision::ApprovalRequired,
                                rule: decision.rule.clone(),
                                reason: decision.reason.clone(),
                                severity: Some(decision.severity.as_str().to_string()),
                                response: None,
                            },
                        )
                        .await;

                        if !is_notification {
                            send_error(
                                to_client,
                                id.unwrap_or(Value::Null),
                                jsonrpc::APPROVAL_REQUIRED,
                                "Approval required",
                                Some(json!({
                                    "approval_id": request.id,
                                    "expires_at": request.expires_at,
                                    "tool": call.name,
                                })),
                            )
                            .await;
                        }
                    }
                    Err(error) => {
                        warn!(%error, "failed to create approval request");
                        if !is_notification {
                            send_error(
                                to_client,
                                id.unwrap_or(Value::Null),
                                jsonrpc::INTERNAL_ERROR,
                                "Approval store error",
                                Some(json!({ "error": error.to_string() })),
                            )
                            .await;
                        }
                    }
                }
                continue;
                }
                decision.allowed = true;
                decision.requires_approval = false;
            }

            if !decision.allowed {
                write_audit(
                    ctx,
                    AuditEntry {
                        event: "tool_call".to_string(),
                        request_id: id.clone().unwrap_or(Value::Null),
                        tool: call.name.to_string(),
                        arguments: Some(call.arguments.clone()),
                        decision: AuditDecision::Deny,
                        rule: decision.rule.clone(),
                        reason: decision.reason.clone(),
                        severity: Some(decision.severity.as_str().to_string()),
                        response: None,
                    },
                )
                .await;

                if !is_notification {
                    send_error(
                        to_client,
                        id.unwrap_or(Value::Null),
                        jsonrpc::POLICY_DENIED,
                        "Blocked by MCP Security Gateway",
                        Some(json!({
                            "rule": decision.rule,
                            "tool": call.name,
                            "reason": decision.reason,
                            "severity": decision.severity.as_str(),
                        })),
                    )
                    .await;
                }
                continue;
            }

            if let Err(limit) = ctx.limiter.check(call.name) {
                write_audit(
                    ctx,
                    AuditEntry {
                        event: "rate_limited".to_string(),
                        request_id: id.clone().unwrap_or(Value::Null),
                        tool: call.name.to_string(),
                        arguments: Some(call.arguments.clone()),
                        decision: AuditDecision::RateLimited,
                        rule: Some("rate_limit".to_string()),
                        reason: Some("tool call limit exceeded".to_string()),
                        severity: Some("medium".to_string()),
                        response: None,
                    },
                )
                .await;

                if !is_notification {
                    send_error(
                        to_client,
                        id.unwrap_or(Value::Null),
                        jsonrpc::RATE_LIMITED,
                        "Rate limit exceeded",
                        Some(json!({
                            "tool": call.name,
                            "retry_after_secs": limit.retry_after_secs,
                        })),
                    )
                    .await;
                }
                continue;
            }

            write_audit(
                ctx,
                AuditEntry {
                    event: "tool_call".to_string(),
                    request_id: id.clone().unwrap_or(Value::Null),
                    tool: call.name.to_string(),
                    arguments: Some(call.arguments.clone()),
                    decision: AuditDecision::Allow,
                    rule: None,
                    reason: None,
                    severity: None,
                    response: None,
                },
            )
            .await;

            if let Some(id) = &id {
                ctx.pending
                    .lock()
                    .expect("pending request map poisoned")
                    .insert(id.to_string(), PendingCall { tool: call.name.to_string() });
            }

            allowed.push(item.clone());
            continue;
        }

        allowed.push(item.clone());
    }

    if !allowed.is_empty() {
        let batch = Value::Array(allowed).to_string();
        let _ = to_server.send(batch).await;
    }
}

async fn process_server_line(ctx: &Context, line: &str, to_client: &mpsc::Sender<String>) {
    let value: Value = match serde_json::from_str(line) {
        Ok(value) => value,
        Err(_) => {
            let _ = to_client.send(line.to_string()).await;
            return;
        }
    };

    let Some(id) = value.get("id").cloned() else {
        let _ = to_client.send(line.to_string()).await;
        return;
    };

    let key = id.to_string();
    let pending = ctx
        .pending
        .lock()
        .expect("pending request map poisoned")
        .remove(&key);

    let Some(pending) = pending else {
        let _ = to_client.send(line.to_string()).await;
        return;
    };

    if line.len() > ctx.config.gateway.max_response_bytes {
        write_audit(
            ctx,
            AuditEntry {
                event: "response_blocked".to_string(),
                request_id: id.clone(),
                tool: pending.tool.clone(),
                arguments: None,
                decision: AuditDecision::Blocked,
                rule: Some("response_size".to_string()),
                reason: Some(format!(
                    "response is {} bytes (max {})",
                    line.len(),
                    ctx.config.gateway.max_response_bytes
                )),
                severity: Some("medium".to_string()),
                response: None,
            },
        )
        .await;

        send_error(
            to_client,
            id,
            jsonrpc::RESPONSE_TOO_LARGE,
            "Response blocked by MCP Security Gateway",
            Some(json!({
                "tool": pending.tool,
                "max_bytes": ctx.config.gateway.max_response_bytes,
            })),
        )
        .await;
        return;
    }

    let Some(result) = value.get("result") else {
        let _ = to_client.send(line.to_string()).await;
        return;
    };

    match ctx.dlp.inspect(result) {
        DlpOutcome::Clean => {
            let _ = to_client.send(line.to_string()).await;
        }
        DlpOutcome::Redacted(new_result, count) => {
            let mut modified = value.clone();
            modified["result"] = new_result;

            write_audit(
                ctx,
                AuditEntry {
                    event: "response_redacted".to_string(),
                    request_id: id,
                    tool: pending.tool,
                    arguments: None,
                    decision: AuditDecision::Redacted,
                    rule: Some("dlp".to_string()),
                    reason: Some(format!("redacted {count} sensitive value(s)")),
                    severity: Some("high".to_string()),
                    response: modified.get("result").cloned(),
                },
            )
            .await;

            let _ = to_client.send(modified.to_string()).await;
        }
        DlpOutcome::Blocked(reason) => {
            write_audit(
                ctx,
                AuditEntry {
                    event: "response_blocked".to_string(),
                    request_id: id.clone(),
                    tool: pending.tool.clone(),
                    arguments: None,
                    decision: AuditDecision::Blocked,
                    rule: Some("dlp".to_string()),
                    reason: Some(reason.clone()),
                    severity: Some("critical".to_string()),
                    response: None,
                },
            )
            .await;

            send_error(
                to_client,
                id,
                jsonrpc::RESPONSE_BLOCKED,
                "Response blocked by MCP Security Gateway",
                Some(json!({
                    "tool": pending.tool,
                    "reason": reason,
                })),
            )
            .await;
        }
    }
}

async fn send_error(
    to_client: &mpsc::Sender<String>,
    id: Value,
    code: i64,
    message: &str,
    data: Option<Value>,
) {
    let response = jsonrpc::error_response(id, code, message, data);
    let _ = to_client.send(response.to_string()).await;
}

async fn write_audit(ctx: &Context, entry: AuditEntry) {
    if let Err(error) = ctx.audit.record(entry).await {
        warn!(%error, "failed to write audit record");
    }
}