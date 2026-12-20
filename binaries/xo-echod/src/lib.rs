//! Library exports for `xo-echod` (reused by integration tests and `xo-cli echo-diag`).

pub mod auth;
pub mod config;
pub mod h2_sniff;
pub mod http_server;
pub mod metrics;
pub mod prefixed_stream;
pub mod proxy_proto;
pub mod stun;

use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use arc_swap::ArcSwap;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use xo_core::XoError;
use xo_tls::ensure_crypto_provider;

use crate::auth::XoAuthGuard;
use crate::config::XoEchodConfig;
use crate::http_server::{
    XoConnMeta, XoDownPayload, XoHttpState, handle_h1_connection, handle_h2_connection,
};
use crate::metrics::XoEchodMetrics;
use crate::prefixed_stream::{CLIENT_HELLO_TIMEOUT, capture_client_hello};
use crate::proxy_proto::read_proxy_header;
use crate::stun::{XoStunHandles, start_stun_service};

/// Load PEM certificate chain and private key into a `rustls::ServerConfig` bound to `aws-lc-rs`.
pub fn load_tls_acceptor(cert_path: &Path, key_path: &Path) -> Result<TlsAcceptor, XoError> {
    ensure_crypto_provider()?;
    let cert_file = File::open(cert_path)?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_reader_iter(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| XoError::DnsTls(format!("parse cert pem: {e}")))?;

    let key_file = File::open(key_path)?;
    let mut key_reader = BufReader::new(key_file);
    let key = PrivateKeyDer::from_pem_reader(&mut key_reader)
        .map_err(|e| XoError::DnsTls(format!("parse key pem: {e}")))?;

    build_tls_acceptor_from_der(certs, key)
}

/// Build a `TlsAcceptor` from DER cert/key with ALPN `h2` and `http/1.1` (reused in tests).
pub fn build_tls_acceptor_from_der(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<TlsAcceptor, XoError> {
    ensure_crypto_provider()?;
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| XoError::DnsTls(format!("protocol versions: {e}")))?
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .map_err(|e| XoError::DnsTls(format!("build server tls config: {e}")))?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

/// Running `xo-echod` server handle (for tests and graceful shutdown).
pub struct XoEchodServer {
    pub listen_addr: SocketAddr,
    pub stun: Option<XoStunHandles>,
    pub acceptor: Arc<ArcSwap<TlsAcceptor>>,
    pub auth: Arc<XoAuthGuard>,
    pub metrics: Arc<XoEchodMetrics>,
    pub shutdown: CancellationToken,
}

/// Bind and launch `xo-echod` HTTPS + STUN listeners (zero access logs, zero DB, zero IP logging).
pub async fn start_echod_server(
    config: XoEchodConfig,
    initial_acceptor: TlsAcceptor,
    shutdown: CancellationToken,
) -> Result<XoEchodServer, XoError> {
    if config.allow_insecure_no_auth {
        warn!(target: "xo::echod", "INSECURE MODE: --allow-insecure-no-auth enabled (local testing only!)");
    }
    let listener = TcpListener::bind(config.listen).await?;
    let listen_addr = listener.local_addr()?;

    let auth = Arc::new(XoAuthGuard::new(
        config.secret.clone(),
        config.allow_insecure_no_auth,
        config.max_concurrent_speed,
        config.global_rate_limit_rps,
    ));
    let metrics = Arc::new(XoEchodMetrics::default());
    let acceptor = Arc::new(ArcSwap::from_pointee(initial_acceptor));
    let http_state = Arc::new(XoHttpState {
        config: config.clone(),
        auth: Arc::clone(&auth),
        metrics: Arc::clone(&metrics),
        down_payload: XoDownPayload::generate(),
    });

    let stun = start_stun_service(&config, Arc::clone(&auth), Arc::clone(&metrics), shutdown.clone()).await?;

    let acc_loop = Arc::clone(&acceptor);
    let state_loop = Arc::clone(&http_state);
    let shut_loop = shutdown.clone();
    let proxy_mode = config.proxy_protocol;

    info!(target: "xo::echod", listen = %listen_addr, proxy_protocol = ?proxy_mode, "xo-echod listening");

    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = shut_loop.cancelled() => break,
                res = listener.accept() => {
                    let Ok((tcp, peer_addr)) = res else { break; };
                    state_loop.metrics.total_conns.fetch_add(1, Ordering::Relaxed);
                    state_loop.metrics.active_conns.fetch_add(1, Ordering::Relaxed);
                    let acc = acc_loop.load_full();
                    let st = Arc::clone(&state_loop);
                    tokio::spawn(async move {
                        let res = handle_conn_owned(tcp, peer_addr, proxy_mode, &acc, st.clone()).await;
                        if let Err(e) = res {
                            debug!(target: "xo::echod", code = e.code(), "connection ended with error");
                        }
                        st.metrics.active_conns.fetch_sub(1, Ordering::Relaxed);
                    });
                }
            }
        }
    });

    Ok(XoEchodServer {
        listen_addr,
        stun,
        acceptor,
        auth,
        metrics,
        shutdown,
    })
}

/// Owned connection entrypoint supporting zero-copy HTTP/1.1 WebSocket echo upgrade.
pub async fn handle_conn_owned(
    mut tcp: tokio::net::TcpStream,
    peer_addr: SocketAddr,
    proxy_mode: crate::config::XoProxyProtocolMode,
    acceptor: &TlsAcceptor,
    state: Arc<XoHttpState>,
) -> Result<(), XoError> {
    let proxy_hdr = match read_proxy_header(&mut tcp, proxy_mode).await {
        Ok(h) => h,
        Err(e) => {
            state.metrics.malformed_inputs.fetch_add(1, Ordering::Relaxed);
            return Err(e);
        }
    };
    let effective_client = proxy_hdr.client_addr.or(Some(peer_addr));

    let (prefixed, ja4) = match capture_client_hello(tcp, CLIENT_HELLO_TIMEOUT).await {
        Ok(v) => v,
        Err(e) => {
            state.metrics.malformed_inputs.fetch_add(1, Ordering::Relaxed);
            return Err(e);
        }
    };

    let tls_stream = acceptor
        .accept(prefixed)
        .await
        .map_err(|e| XoError::DnsTls(format!("tls accept failed: {e}")))?;

    let (_, server_conn) = tls_stream.get_ref();
    let alpn = server_conn
        .alpn_protocol()
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .unwrap_or_else(|| "http/1.1".to_owned());
    let tls_version = server_conn
        .protocol_version()
        .map(|v| format!("{v:?}"))
        .unwrap_or_else(|| "unknown".to_owned());
    let cipher_suite = server_conn
        .negotiated_cipher_suite()
        .map(|c| format!("{:?}", c.suite()))
        .unwrap_or_else(|| "unknown".to_owned());

    let meta = XoConnMeta {
        ja4,
        tls_version,
        alpn: alpn.clone(),
        cipher_suite,
        proxy_protocol_used: proxy_hdr.used_proxy_protocol,
        client_addr: effective_client,
    };

    if alpn == "h2" {
        handle_h2_connection(tls_stream, meta, state).await
    } else {
        handle_h1_connection(tls_stream, meta, state).await
    }
}
