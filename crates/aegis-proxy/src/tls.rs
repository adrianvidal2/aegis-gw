use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use aegis_core::{MtlsPeerIdentity, TlsConfig};
use anyhow::{Context, Result, bail};
use axum::Router;
use axum::extract::ConnectInfo;
use axum::extract::Request;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use rustls::RootCertStore;
use rustls::ServerConfig as RustlsServerConfig;
use rustls::server::WebPkiClientVerifier;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;
use tokio::sync::{Notify, watch};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use tracing::{debug, info, warn};
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

/// Builds a pure-Rust `rustls` `TlsAcceptor` supporting TLS 1.3/1.2 and optional mutual TLS (mTLS).
pub fn build_tls_acceptor(cfg: &TlsConfig) -> Result<TlsAcceptor> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let _ = rustls::crypto::CryptoProvider::install_default((*provider).clone());

    let cert_path = cfg
        .cert_path
        .as_deref()
        .context("tls.cert_path is required when tls.enabled = true")?;
    let key_path = cfg
        .key_path
        .as_deref()
        .context("tls.key_path is required when tls.enabled = true")?;

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .with_context(|| format!("failed to open TLS certificate PEM: {cert_path}"))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("failed to parse TLS certificate PEM: {cert_path}"))?;
    if certs.is_empty() {
        bail!("TLS certificate file contains zero certificates: {cert_path}");
    }

    let key = PrivateKeyDer::from_pem_file(key_path)
        .with_context(|| format!("failed to load TLS private key PEM: {key_path}"))?;

    let builder = RustlsServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .context("failed to select safe TLS protocol versions")?;
    let mut server_config = if let Some(ca_path) = cfg
        .client_ca_path
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        let mut root_store = RootCertStore::empty();
        let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(ca_path)
            .with_context(|| format!("failed to open mTLS client CA PEM: {ca_path}"))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .with_context(|| format!("failed to parse mTLS client CA PEM: {ca_path}"))?;
        if ca_certs.is_empty() {
            bail!("mTLS client CA bundle contains zero certificates: {ca_path}");
        }
        for cert in ca_certs {
            root_store
                .add(cert)
                .context("failed to add client CA certificate to root store")?;
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(root_store), provider)
            .build()
            .context("failed to construct mTLS client certificate verifier")?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .context("failed to configure mTLS server credentials")?
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .context("failed to configure TLS server credentials")?
    };

    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(server_config)))
}

/// Extracts verified X.509 client identity (`CN` or first DNS/URI SAN + BLAKE3 fingerprint).
pub fn extract_mtls_identity(certs: Option<&[CertificateDer<'_>]>) -> Option<MtlsPeerIdentity> {
    let leaf = certs?.first()?;
    let fingerprint_blake3 = blake3::hash(leaf.as_ref()).to_hex().to_string();

    let mut subject_cn = None;
    if let Ok((_, parsed)) = X509Certificate::from_der(leaf.as_ref()) {
        if let Some(cn_attr) = parsed.subject().iter_common_name().next()
            && let Ok(cn) = cn_attr.as_str()
            && !cn.trim().is_empty()
        {
            subject_cn = Some(cn.trim().to_string());
        }
        if subject_cn.is_none()
            && let Ok(Some(san)) = parsed.subject_alternative_name()
        {
            for name in &san.value.general_names {
                match name {
                    GeneralName::DNSName(d) if !d.trim().is_empty() => {
                        subject_cn = Some(d.trim().to_string());
                        break;
                    }
                    GeneralName::URI(u) if !u.trim().is_empty() => {
                        subject_cn = Some(u.trim().to_string());
                        break;
                    }
                    GeneralName::RFC822Name(e) if !e.trim().is_empty() => {
                        subject_cn = Some(e.trim().to_string());
                        break;
                    }
                    _ => {}
                }
            }
        }
    }

    let subject_cn = subject_cn.unwrap_or_else(|| format!("cert:{}", &fingerprint_blake3[..12]));
    Some(MtlsPeerIdentity {
        subject_cn,
        fingerprint_blake3,
    })
}

/// Serves an Axum `Router` over either plain TCP or pure-Rust `rustls` TLS/mTLS with
/// ConnectInfo + optional `MtlsPeerIdentity` injection and graceful connection draining.
pub async fn serve_with_tls_and_shutdown(
    listener: TcpListener,
    router: Router,
    tls: Option<TlsAcceptor>,
    mut shutdown_rx: watch::Receiver<bool>,
    grace_period: Duration,
    label: &'static str,
) -> Result<()> {
    let active_conns = Arc::new(AtomicUsize::new(0));
    let drained = Arc::new(Notify::new());

    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    info!("{label}: shutdown signal received; draining active connections...");
                    break;
                }
            }
            accepted = listener.accept() => {
                let (tcp_stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        warn!("{label}: TCP accept error: {err}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let _ = tcp_stream.set_nodelay(true);

                let router_clone = router.clone();
                let tls_clone = tls.clone();
                let mut conn_shutdown_rx = shutdown_rx.clone();
                let active_clone = Arc::clone(&active_conns);
                let drained_clone = Arc::clone(&drained);

                active_clone.fetch_add(1, Ordering::AcqRel);
                tokio::spawn(async move {
                    struct ConnGuard(Arc<AtomicUsize>, Arc<Notify>);
                    impl Drop for ConnGuard {
                        fn drop(&mut self) {
                            if self.0.fetch_sub(1, Ordering::AcqRel) == 1 {
                                self.1.notify_waiters();
                            }
                        }
                    }
                    let _guard = ConnGuard(active_clone, drained_clone);

                    if let Some(acceptor) = tls_clone {
                        let tls_stream = match acceptor.accept(tcp_stream).await {
                            Ok(s) => s,
                            Err(err) => {
                                debug!("{label}: TLS handshake failed from {peer_addr}: {err}");
                                return;
                            }
                        };
                        let mtls_identity =
                            extract_mtls_identity(tls_stream.get_ref().1.peer_certificates());
                        serve_single_conn(
                            TokioIo::new(tls_stream),
                            router_clone,
                            peer_addr,
                            mtls_identity,
                            &mut conn_shutdown_rx,
                        )
                        .await;
                    } else {
                        serve_single_conn(
                            TokioIo::new(tcp_stream),
                            router_clone,
                            peer_addr,
                            None,
                            &mut conn_shutdown_rx,
                        )
                        .await;
                    }
                });
            }
        }
    }

    if active_conns.load(Ordering::Acquire) > 0 {
        let wait = async {
            while active_conns.load(Ordering::Acquire) > 0 {
                drained.notified().await;
            }
        };
        if tokio::time::timeout(grace_period, wait).await.is_err() {
            warn!(
                "{label}: graceful drain grace period ({:?}) elapsed with {} connection(s) still open",
                grace_period,
                active_conns.load(Ordering::Acquire)
            );
        } else {
            info!("{label}: all active connections drained cleanly");
        }
    }

    Ok(())
}

async fn serve_single_conn<I>(
    io: TokioIo<I>,
    router: Router,
    peer_addr: SocketAddr,
    mtls_identity: Option<MtlsPeerIdentity>,
    shutdown_rx: &mut watch::Receiver<bool>,
) where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let svc = service_fn(move |req: hyper::Request<Incoming>| {
        let router = router.clone();
        let mtls = mtls_identity.clone();
        async move {
            let mut axum_req = req.map(axum::body::Body::new);
            axum_req.extensions_mut().insert(ConnectInfo(peer_addr));
            if let Some(id) = mtls {
                axum_req.extensions_mut().insert(id);
            }
            let req: Request = axum_req;
            router.oneshot(req).await
        }
    });

    let builder = AutoConnBuilder::new(TokioExecutor::new());
    let conn = builder.serve_connection_with_upgrades(io, svc);
    let mut conn = pin!(conn);

    tokio::select! {
        res = conn.as_mut() => {
            if let Err(err) = res {
                debug!("connection closed ({peer_addr}): {err}");
            }
        }
        _ = shutdown_rx.changed() => {
            conn.as_mut().graceful_shutdown();
            let _ = conn.await;
        }
    }
}
