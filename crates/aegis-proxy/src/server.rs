//! Dual-plane server lifecycle: TLS/mTLS listener bootstrap, periodic Vault/Policy TTL
//! zeroization eviction, SIGHUP hot-reload, and SIGINT/SIGTERM graceful connection draining.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use aegis_core::AegisConfig;
use aegis_telemetry::EventLevel;
use anyhow::{Context, Result};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{info, warn};

use crate::{GatewayState, build_admin_router, build_data_router, tls};

pub async fn run_servers(config: AegisConfig) -> Result<()> {
    run_servers_with_path(config, None).await
}

pub async fn run_servers_with_path(
    config: AegisConfig,
    config_path: Option<PathBuf>,
) -> Result<()> {
    config.validate()?;

    let data_tls = if config.server.data_tls.enabled {
        Some(
            tls::build_tls_acceptor(&config.server.data_tls)
                .context("failed to build Data Plane TLS acceptor")?,
        )
    } else {
        None
    };
    let admin_tls = if config.server.admin_tls.enabled {
        Some(
            tls::build_tls_acceptor(&config.server.admin_tls)
                .context("failed to build Control Plane TLS acceptor")?,
        )
    } else {
        None
    };

    let data_listener = TcpListener::bind(config.server.data_bind)
        .await
        .with_context(|| format!("failed to bind data plane on {}", config.server.data_bind))?;
    let data_local_addr = data_listener.local_addr()?;

    let admin_listener = TcpListener::bind(config.server.admin_bind)
        .await
        .with_context(|| {
            format!(
                "failed to bind control plane on {}",
                config.server.admin_bind
            )
        })?;
    let admin_local_addr = admin_listener.local_addr()?;

    let grace_period = Duration::from_secs(config.server.shutdown_grace_secs.max(1));
    let data_scheme = if data_tls.is_some() { "https" } else { "http" };
    let admin_scheme = if admin_tls.is_some() { "https" } else { "http" };
    let data_mtls = config.server.data_tls.enabled
        && config
            .server
            .data_tls
            .client_ca_path
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());

    let state = GatewayState::new_with_config_path(config, data_local_addr, config_path)?;

    // Periodic vault & policy session TTL eviction (zeroizes expired encrypted sessions in RAM)
    let vault_bg = Arc::clone(&state.vault);
    let policy_bg = Arc::clone(&state.policy);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            let _ = vault_bg.evict_expired();
            let _ = policy_bg.evict_expired();
        }
    });

    // Graceful shutdown (SIGINT/SIGTERM) + SIGHUP hot-reload watcher
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let signal_state = Arc::clone(&state);
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut sigterm = signal(SignalKind::terminate()).ok();
            let mut sighup = signal(SignalKind::hangup()).ok();
            loop {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {
                        info!("Received SIGINT — marking /readyz=503 and initiating graceful drain");
                        signal_state.set_ready(false);
                        let _ = shutdown_tx.send(true);
                        break;
                    }
                    _ = async {
                        if let Some(ref mut s) = sigterm {
                            s.recv().await
                        } else {
                            std::future::pending::<Option<()>>().await
                        }
                    } => {
                        info!("Received SIGTERM — marking /readyz=503 and initiating graceful drain");
                        signal_state.set_ready(false);
                        let _ = shutdown_tx.send(true);
                        break;
                    }
                    _ = async {
                        if let Some(ref mut s) = sighup {
                            s.recv().await
                        } else {
                            std::future::pending::<Option<()>>().await
                        }
                    } => {
                        match signal_state.reload_from_disk() {
                            Ok(summary) => {
                                info!("SIGHUP hot-reload applied: {summary:?}");
                                signal_state.telemetry.record_admin_audit(
                                    "sighup-signal",
                                    "unix_signal",
                                    "admin:config_reload",
                                    "sighup",
                                    "reloaded",
                                    200,
                                    None,
                                );
                            }
                            Err(err) => {
                                warn!("SIGHUP hot-reload rejected (keeping active config): {err}");
                                signal_state.telemetry.push_event(
                                    EventLevel::Warn,
                                    None,
                                    format!("SIGHUP hot-reload rejected: {err}"),
                                );
                            }
                        }
                    }
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
            signal_state.set_ready(false);
            let _ = shutdown_tx.send(true);
        }
    });

    state.telemetry.push_event(
        EventLevel::Info,
        None,
        format!(
            "aegis-gw started | data={data_scheme}://{data_local_addr}{} | admin={admin_scheme}://{admin_local_addr}/_ui | mode={:?} | default_upstream={}",
            if data_mtls { " (mTLS)" } else { "" },
            state.config.routing.default_mode,
            state.config.routing.default_upstream
        ),
    );

    info!(
        "aegis-gw Data Plane listening on {}://{}{}",
        data_scheme,
        data_local_addr,
        if data_mtls { " (mTLS enforced)" } else { "" }
    );
    info!(
        "aegis-gw Control Plane UI on {}://{}/_ui (metrics: /metrics, readyz: /readyz)",
        admin_scheme, admin_local_addr
    );

    let data_app = build_data_router(Arc::clone(&state));
    let admin_app = build_admin_router(Arc::clone(&state));

    tokio::try_join!(
        tls::serve_with_tls_and_shutdown(
            data_listener,
            data_app,
            data_tls,
            shutdown_rx.clone(),
            grace_period,
            "data-plane",
        ),
        tls::serve_with_tls_and_shutdown(
            admin_listener,
            admin_app,
            admin_tls,
            shutdown_rx,
            grace_period,
            "control-plane",
        ),
    )?;

    Ok(())
}
