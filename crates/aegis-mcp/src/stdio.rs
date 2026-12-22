use std::collections::HashMap;
use std::process::Stdio;
use std::sync::Arc;

use anyhow::{Context, Result};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::Mutex;
use tracing::{info, warn};

use crate::firewall::{McpFirewall, McpInterceptOutcome, McpServerOutcome};

/// Runs a hardened STDIO MCP Firewall proxy wrapping a child MCP server process.
///
/// Security guarantees:
/// - Scrubs real secret environment variables (`SecretBroker::env_vars_to_scrub`) from the child process env.
/// - Intercepts JSON-RPC 2.0 lines bidirectionally without buffering delays.
/// - Tracks request `id -> method` to apply `tools/list` pinning/poisoning checks and `tools/call` tainting.
/// - Blocks server-initiated reverse `sampling/createMessage` and returns synthetic JSON-RPC errors fail-closed.
pub async fn run_stdio_proxy(
    firewall: Arc<McpFirewall>,
    server_id: String,
    session_id: String,
    command: String,
    args: Vec<String>,
) -> Result<i32> {
    let mut cmd = Command::new(&command);
    cmd.args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());

    // Scrub real secrets from child environment so the MCP process never holds raw credentials!
    for env_var in firewall.secrets().env_vars_to_scrub() {
        cmd.env_remove(env_var);
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn wrapped MCP server '{command}'"))?;

    let child_stdin = Arc::new(Mutex::new(
        child.stdin.take().context("child stdin unavailable")?,
    ));
    let child_stdout = child.stdout.take().context("child stdout unavailable")?;

    let host_stdin = tokio::io::stdin();
    let host_stdout = Arc::new(Mutex::new(tokio::io::stdout()));
    let pending_methods: Arc<Mutex<HashMap<String, String>>> =
        Arc::new(Mutex::new(HashMap::new()));

    // Task A: Client stdin -> McpFirewall -> Child stdin
    let fw_c2s = Arc::clone(&firewall);
    let srv_c2s = server_id.clone();
    let sess_c2s = session_id.clone();
    let child_in_c2s = Arc::clone(&child_stdin);
    let host_out_c2s = Arc::clone(&host_stdout);
    let pending_c2s = Arc::clone(&pending_methods);

    let c2s_handle = tokio::spawn(async move {
        let mut reader = BufReader::new(host_stdin).lines();
        while let Ok(Some(line)) = reader.next_line().await {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(mut msg) = serde_json::from_str::<Value>(trimmed) else {
                // Non-JSON line: drop safely (fail-closed)
                warn!(server = %srv_c2s, "dropped non-JSON-RPC line from client stdin");
                continue;
            };

            // Track id -> method for matching server response
            if let (Some(id), Some(method)) = (msg.get("id"), msg.get("method").and_then(Value::as_str)) {
                pending_c2s
                    .lock()
                    .await
                    .insert(id.to_string(), method.to_string());
            }

            match fw_c2s
                .inspect_client_request(&srv_c2s, &sess_c2s, &mut msg)
                .await
            {
                McpInterceptOutcome::Forward { events, .. } => {
                    for ev in events {
                        info!(server = %ev.server_id, rule = %ev.rule, "{}", ev.message);
                    }
                    if let Ok(serialized) = serde_json::to_string(&msg) {
                        let mut writer = child_in_c2s.lock().await;
                        if writer.write_all(serialized.as_bytes()).await.is_err()
                            || writer.write_all(b"\n").await.is_err()
                            || writer.flush().await.is_err()
                        {
                            break;
                        }
                    }
                }
                McpInterceptOutcome::Blocked {
                    rule,
                    reason,
                    jsonrpc_error,
                    ..
                } => {
                    warn!(server = %srv_c2s, rule = %rule, "BLOCKED MCP client request: {reason}");
                    if let Ok(err_line) = serde_json::to_string(&jsonrpc_error) {
                        let mut out = host_out_c2s.lock().await;
                        let _ = out.write_all(err_line.as_bytes()).await;
                        let _ = out.write_all(b"\n").await;
                        let _ = out.flush().await;
                    }
                }
            }
        }
    });

    // Task B: Child stdout -> McpFirewall -> Client stdout
    let fw_s2c = Arc::clone(&firewall);
    let srv_s2c = server_id.clone();
    let sess_s2c = session_id.clone();
    let child_in_s2c = Arc::clone(&child_stdin);
    let host_out_s2c = Arc::clone(&host_stdout);
    let pending_s2c = Arc::clone(&pending_methods);

    let s2c_handle = tokio::spawn(async move {
        let mut reader = BufReader::new(child_stdout).lines();
        while let Ok(Some(line)) = reader.next_line().await {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(mut msg) = serde_json::from_str::<Value>(trimmed) else {
                warn!(server = %srv_s2c, "dropped non-JSON-RPC line from MCP server stdout");
                continue;
            };

            let req_method = if msg.get("method").is_none() {
                if let Some(id) = msg.get("id") {
                    pending_s2c.lock().await.remove(&id.to_string())
                } else {
                    None
                }
            } else {
                None
            };

            match fw_s2c
                .inspect_server_message_async(
                    &srv_s2c,
                    &sess_s2c,
                    &mut msg,
                    req_method.as_deref(),
                )
                .await
            {
                McpServerOutcome::Forward { events, .. } => {
                    for ev in events {
                        warn!(server = %ev.server_id, rule = %ev.rule, "{}", ev.message);
                    }
                    if let Ok(serialized) = serde_json::to_string(&msg) {
                        let mut out = host_out_s2c.lock().await;
                        if out.write_all(serialized.as_bytes()).await.is_err()
                            || out.write_all(b"\n").await.is_err()
                            || out.flush().await.is_err()
                        {
                            break;
                        }
                    }
                }
                McpServerOutcome::BlockReverseRequest {
                    rule,
                    reason,
                    jsonrpc_error_to_server,
                    ..
                } => {
                    warn!(server = %srv_s2c, rule = %rule, "BLOCKED MCP reverse request: {reason}");
                    if let Ok(err_line) = serde_json::to_string(&jsonrpc_error_to_server) {
                        let mut writer = child_in_s2c.lock().await;
                        let _ = writer.write_all(err_line.as_bytes()).await;
                        let _ = writer.write_all(b"\n").await;
                        let _ = writer.flush().await;
                    }
                }
            }
        }
    });

    let _ = tokio::select! {
        _ = c2s_handle => {},
        _ = s2c_handle => {},
    };

    let status = child.wait().await?;
    Ok(status.code().unwrap_or(0))
}
