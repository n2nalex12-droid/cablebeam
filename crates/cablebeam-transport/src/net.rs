//! Ephemeral TLS 1.3 transport, parallel multi-stream TCP pool (`socket2`-tuned),
//! unified `ReceiveServer` / `send_over_tcp`, and USB Host-to-Host bulk wrappers.

use std::{
    collections::HashMap,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use cablebeam_core::{
    scan_sources_with_chunk_size, CoreError, PeerInfo, ReceiverSession, ResumeStore,
    SenderSession, TransferConfig, TransferProgress,
};
use cablebeam_usb::bridge::{BridgeError, UsbBulkConfig, UsbBulkStream};
use rand::RngCore;

use crate::multipath::{
    connection_order, dedupe_links, plan_streams, stream_addrs, PeerLink,
};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
    DigitallySignedStruct, SignatureScheme,
};
use serde::{Deserialize, Serialize};
use socket2::SockRef;
use thiserror::Error;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{broadcast, mpsc, watch},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::{debug, info, warn};

/// Magic prefix for the 22-byte CableBeam transport stream preamble.
pub const STREAM_PREAMBLE_MAGIC: [u8; 4] = *b"CBST";

/// Fixed length in bytes of [`TransportStreamHeader`].
pub const STREAM_PREAMBLE_LEN: usize = 22;

/// Default TCP send/receive buffer target (4 MiB, safely clamped by OS limits).
pub const DEFAULT_SOCKET_BUFFER_SIZE: usize = 4 * 1024 * 1024;

/// Errors returned by the CableBeam transport layer.
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("core protocol error: {0}")]
    Core(#[from] CoreError),

    #[error("USB bridge error: {0}")]
    Usb(#[from] BridgeError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("TLS configuration or handshake error: {0}")]
    Tls(String),

    #[error("invalid transport stream preamble: {0}")]
    InvalidPreamble(String),

    #[error("unknown or expired session token for data stream")]
    UnknownSession,

    #[error("operation timed out: {0}")]
    Timeout(String),

    #[error("task join error: {0}")]
    TaskJoin(String),
}

pub type Result<T> = std::result::Result<T, TransportError>;

/// 22-byte connection preamble written immediately after TLS handshake on every stream.
///
/// Layout: `magic[4] ("CBST") || session_token[16] || stream_id[2 big-endian]`
/// (`stream_id == 0` is the control stream; `stream_id >= 1` are parallel data streams).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportStreamHeader {
    pub magic: [u8; 4],
    pub session_token: [u8; 16],
    pub stream_id: u16,
}

impl TransportStreamHeader {
    pub fn new(session_token: [u8; 16], stream_id: u16) -> Self {
        Self {
            magic: STREAM_PREAMBLE_MAGIC,
            session_token,
            stream_id,
        }
    }

    pub fn encode(&self) -> [u8; STREAM_PREAMBLE_LEN] {
        let mut out = [0u8; STREAM_PREAMBLE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4..20].copy_from_slice(&self.session_token);
        out[20..22].copy_from_slice(&self.stream_id.to_be_bytes());
        out
    }

    pub fn decode(buf: &[u8; STREAM_PREAMBLE_LEN]) -> Result<Self> {
        if buf[0..4] != STREAM_PREAMBLE_MAGIC {
            return Err(TransportError::InvalidPreamble(format!(
                "expected magic {:?}, got {:?}",
                STREAM_PREAMBLE_MAGIC,
                &buf[0..4]
            )));
        }
        let mut session_token = [0u8; 16];
        session_token.copy_from_slice(&buf[4..20]);
        let stream_id = u16::from_be_bytes([buf[20], buf[21]]);
        Ok(Self {
            magic: STREAM_PREAMBLE_MAGIC,
            session_token,
            stream_id,
        })
    }

    pub async fn write_to<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> Result<()> {
        let bytes = self.encode();
        writer.write_all(&bytes).await?;
        writer.flush().await?;
        Ok(())
    }

    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let mut buf = [0u8; STREAM_PREAMBLE_LEN];
        reader.read_exact(&mut buf).await?;
        Self::decode(&buf)
    }
}

/// Apply low-latency / high-throughput socket options (`TCP_NODELAY` + 4 MiB buffers)
/// safely via `socket2` (errors are logged/ignored if OS clamps buffer ceilings).
pub fn tune_tcp_stream(stream: &TcpStream, buffer_size: usize) {
    let sock = SockRef::from(stream);
    if let Err(err) = sock.set_nodelay(true) {
        debug!(%err, "failed to set TCP_NODELAY");
    }
    if let Err(err) = sock.set_send_buffer_size(buffer_size) {
        debug!(%err, buffer_size, "OS clamped/rejected send buffer size");
    }
    if let Err(err) = sock.set_recv_buffer_size(buffer_size) {
        debug!(%err, buffer_size, "OS clamped/rejected recv buffer size");
    }
}

#[derive(Debug)]
struct EphemeralServerCertVerifier {
    supported_algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for EphemeralServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if end_entity.is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        // Identity is proven mutually inside the encrypted TLS 1.3 tunnel via
        // SenderSession/ReceiverSession PIN challenge-response with nonces.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.supported_algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

/// Generate a fresh ephemeral self-signed X.509 certificate and TLS 1.3 [`rustls::ServerConfig`].
#[allow(deprecated)]
pub fn build_ephemeral_server_config() -> Result<Arc<rustls::ServerConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let certified = rcgen::generate_simple_self_signed(vec![
        "cablebeam.local".to_string(),
        "localhost".to_string(),
    ])
    .map_err(|e| TransportError::Tls(format!("rcgen certificate generation failed: {e}")))?;

    let cert_der = certified.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.key_pair.serialize_der(),
    ));

    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TransportError::Tls(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| TransportError::Tls(e.to_string()))?;

    Ok(Arc::new(cfg))
}

/// Build a TLS 1.3 [`rustls::ClientConfig`] that encrypts traffic with the peer's
/// ephemeral self-signed cert while delegating peer authentication to the PIN handshake.
#[allow(deprecated)]
pub fn build_ephemeral_client_config() -> Result<Arc<rustls::ClientConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = EphemeralServerCertVerifier {
        supported_algs: provider.signature_verification_algorithms,
    };

    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TransportError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();

    Ok(Arc::new(cfg))
}

async fn connect_tls_stream(
    addr: SocketAddr,
    client_cfg: Arc<rustls::ClientConfig>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(addr).await?;
    tune_tcp_stream(&tcp, DEFAULT_SOCKET_BUFFER_SIZE);

    let connector = TlsConnector::from(client_cfg);
    let server_name = ServerName::try_from("cablebeam.local")
        .map_err(|e| TransportError::Tls(e.to_string()))?
        .to_owned();

    connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| TransportError::Tls(format!("TLS handshake failed: {e}")))
}

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Connect to one link with a timeout so a dead link cannot stall the transfer.
async fn connect_tls_with_timeout(
    addr: SocketAddr,
    client_cfg: Arc<rustls::ClientConfig>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    tokio::time::timeout(CONNECT_TIMEOUT, connect_tls_stream(addr, client_cfg))
        .await
        .map_err(|_| TransportError::Timeout(format!("connect to {addr} timed out")))?
}

/// Try links from fastest to slowest until one accepts the connection.
async fn connect_any_link(
    order: &[PeerLink],
    client_cfg: &Arc<rustls::ClientConfig>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let mut last_err: Option<TransportError> = None;
    for link in order {
        match connect_tls_with_timeout(link.addr, Arc::clone(client_cfg)).await {
            Ok(stream) => {
                info!(addr = %link.addr, label = %link.label, "connected control stream");
                return Ok(stream);
            }
            Err(err) => {
                warn!(addr = %link.addr, label = %link.label, %err, "link unavailable for control stream, trying next link");
                last_err = Some(err);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        TransportError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no target links to send to",
        ))
    }))
}

/// Connect a data stream to its planned link, then fail over to the other links
/// (fastest first) if that link is down.
async fn connect_with_failover(
    order: &[PeerLink],
    preferred: SocketAddr,
    client_cfg: Arc<rustls::ClientConfig>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let start = order
        .iter()
        .position(|link| link.addr == preferred)
        .unwrap_or(0);
    let mut last_err: Option<TransportError> = None;
    for step in 0..order.len() {
        let link = &order[(start + step) % order.len()];
        match connect_tls_with_timeout(link.addr, Arc::clone(&client_cfg)).await {
            Ok(stream) => {
                if step > 0 {
                    info!(addr = %link.addr, label = %link.label, "data stream failed over to backup link");
                }
                return Ok(stream);
            }
            Err(err) => {
                warn!(addr = %link.addr, label = %link.label, %err, "data stream link failed, trying backup link");
                last_err = Some(err);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        TransportError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no reachable target links",
        ))
    }))
}

fn spawn_progress_forwarder(
    mut rx: watch::Receiver<TransferProgress>,
    tx_opt: Option<watch::Sender<Option<TransferProgress>>>,
) -> Option<tokio::task::JoinHandle<()>> {
    let tx = tx_opt?;
    let _ = tx.send(Some(rx.borrow().clone()));
    Some(tokio::spawn(async move {
        while rx.changed().await.is_ok() {
            let snap = rx.borrow().clone();
            if tx.send(Some(snap)).is_err() {
                break;
            }
        }
    }))
}

/// Send files/folders to `addr` over TLS 1.3 + parallel multi-stream TCP.
pub async fn send_over_tcp(
    addr: SocketAddr,
    paths: &[PathBuf],
    pin: &str,
    device_name: &str,
    config: TransferConfig,
    progress_tx: Option<watch::Sender<Option<TransferProgress>>>,
) -> Result<TransferProgress> {
    send_over_tcp_with_cancel(addr, paths, pin, device_name, config, progress_tx, None).await
}

/// Send files/folders to `addr` over TLS 1.3 + parallel multi-stream TCP with optional cancellation signal.
pub async fn send_over_tcp_with_cancel(
    addr: SocketAddr,
    paths: &[PathBuf],
    pin: &str,
    device_name: &str,
    config: TransferConfig,
    progress_tx: Option<watch::Sender<Option<TransferProgress>>>,
    cancel_rx: Option<watch::Receiver<bool>>,
) -> Result<TransferProgress> {
    let links = [PeerLink::from_addr(addr)];
    send_over_links_with_cancel(
        &links,
        paths,
        pin,
        device_name,
        config,
        progress_tx,
        cancel_rx,
    )
    .await
}

/// Send files/folders to a peer over TLS 1.3 using every link in `links` at the
/// same time (multipath scheduler).
pub async fn send_over_links(
    links: &[PeerLink],
    paths: &[PathBuf],
    pin: &str,
    device_name: &str,
    config: TransferConfig,
    progress_tx: Option<watch::Sender<Option<TransferProgress>>>,
) -> Result<TransferProgress> {
    send_over_links_with_cancel(links, paths, pin, device_name, config, progress_tx, None).await
}

/// Multipath send with optional cancellation signal.
///
/// The control stream goes to the fastest reachable link. Data streams are
/// shared across all links using [`plan_streams`]; each stream pulls chunks from
/// the same queue, so all links carry data in parallel. If a link cannot
/// connect, its streams fail over to the other links.
pub async fn send_over_links_with_cancel(
    links: &[PeerLink],
    paths: &[PathBuf],
    pin: &str,
    device_name: &str,
    config: TransferConfig,
    progress_tx: Option<watch::Sender<Option<TransferProgress>>>,
    cancel_rx: Option<watch::Receiver<bool>>,
) -> Result<TransferProgress> {
    config.validate()?;

    let unique_links = dedupe_links(links);
    if unique_links.is_empty() {
        return Err(TransportError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "no target links to send to",
        )));
    }
    let link_order = connection_order(&unique_links);

    let paths_owned = paths.to_vec();
    let chunk_size = config.chunk_size;
    let manifest = tokio::task::spawn_blocking(move || {
        scan_sources_with_chunk_size(&paths_owned, chunk_size)
    })
    .await
    .map_err(|e| TransportError::TaskJoin(e.to_string()))??;

    let session = Arc::new(SenderSession::new(
        manifest,
        pin,
        device_name,
        config.clone(),
    )?);

    let forwarder = spawn_progress_forwarder(session.subscribe_progress(), progress_tx.clone());
    let cancel_watcher = cancel_rx.map(|mut rx| {
        let sess = Arc::clone(&session);
        tokio::spawn(async move {
            if *rx.borrow() {
                sess.cancel();
                return;
            }
            while rx.changed().await.is_ok() {
                if *rx.borrow() {
                    sess.cancel();
                    break;
                }
            }
        })
    });

    let client_cfg = build_ephemeral_client_config()?;

    let mut session_token = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut session_token);

    // 1. Control stream (stream_id = 0) on the fastest reachable link
    let mut control_stream = connect_any_link(&link_order, &client_cfg).await?;
    TransportStreamHeader::new(session_token, 0)
        .write_to(&mut control_stream)
        .await?;

    let peer_info = session.handshake(&mut control_stream).await?;
    debug!(peer = %peer_info.device_name, os = %peer_info.os, "authenticated with receiver");
    session.negotiate_offer(&mut control_stream).await?;

    // 2. Multipath plan: give every link a share of the parallel data streams
    let num_streams = config.max_streams.max(1).min(u16::MAX as usize);
    let plan = plan_streams(&unique_links, num_streams);
    let stream_addrs = stream_addrs(&plan);
    info!(
        links = plan.len(),
        streams = stream_addrs.len(),
        "multipath scheduler plan"
    );
    for assignment in &plan {
        info!(
            addr = %assignment.link.addr,
            label = %assignment.link.label,
            speed_mbps = assignment.link.speed_mbps,
            streams = assignment.streams,
            "data link"
        );
    }

    // JoinSet so drop aborts children; each stream pulls chunks from the shared queue.
    let mut data_set = tokio::task::JoinSet::new();
    for (idx, addr) in stream_addrs.iter().enumerate() {
        let stream_id = (idx as u16) + 1;
        let sess = Arc::clone(&session);
        let cfg = Arc::clone(&client_cfg);
        let order = link_order.clone();
        let preferred = *addr;
        data_set.spawn(async move {
            let mut stream = connect_with_failover(&order, preferred, cfg).await?;
            TransportStreamHeader::new(session_token, stream_id)
                .write_to(&mut stream)
                .await?;
            let res = sess.run_data_stream(&mut stream, stream_id).await;
            let _ = stream.shutdown().await;
            res.map_err(TransportError::Core)
        });
    }

    let mut first_err: Option<TransportError> = None;
    while let Some(res) = data_set.join_next().await {
        match res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                if first_err.is_none() {
                    session.cancel();
                    first_err = Some(err);
                    data_set.abort_all();
                }
            }
            Err(join_err) => {
                if first_err.is_none() && !join_err.is_cancelled() {
                    session.cancel();
                    first_err = Some(TransportError::TaskJoin(join_err.to_string()));
                    data_set.abort_all();
                }
            }
        }
    }

    if let Some(err) = first_err {
        let _ = control_stream.shutdown().await;
        if let Some(fwd) = forwarder {
            fwd.abort();
        }
        if let Some(cw) = cancel_watcher {
            cw.abort();
        }
        return Err(err);
    }

    // 3. Finalize files & transfer over control stream
    let final_progress = session.finalize_transfer(&mut control_stream).await?;
    let _ = control_stream.shutdown().await;

    if let Some(tx) = progress_tx {
        let _ = tx.send(Some(final_progress.clone()));
    }
    if let Some(fwd) = forwarder {
        fwd.abort();
    }
    if let Some(cw) = cancel_watcher {
        cw.abort();
    }

    Ok(final_progress)
}

/// Lifecycle events emitted by [`ReceiveServer`] for CLI / Web UI consumption.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ReceiveEvent {
    Listening {
        addr: SocketAddr,
    },
    PeerAuthenticating {
        remote_addr: SocketAddr,
    },
    TransferStarted {
        transfer_id: String,
        peer: PeerInfo,
        root_name: String,
        total_bytes: u64,
        total_files: u64,
    },
    Progress(TransferProgress),
    TransferCompleted {
        transfer_id: String,
        progress: TransferProgress,
    },
    TransferFailed {
        transfer_id: Option<String>,
        error: String,
    },
}

struct RegisteredSession {
    session: Arc<ReceiverSession>,
    store_rx: watch::Receiver<Option<Arc<ResumeStore>>>,
}

type SessionMap = Arc<Mutex<HashMap<[u8; 16], RegisteredSession>>>;

/// TLS 1.3 multi-stream TCP receiver server.
pub struct ReceiveServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    acceptor: TlsAcceptor,
    dest_dir: PathBuf,
    pin: String,
    device_name: String,
    config: TransferConfig,
    sessions: SessionMap,
    events_tx: broadcast::Sender<ReceiveEvent>,
}

impl ReceiveServer {
    /// Bind a TLS 1.3 receiver listener on `listen_addr`.
    pub async fn bind(
        listen_addr: SocketAddr,
        dest_dir: PathBuf,
        pin: String,
        device_name: String,
        config: TransferConfig,
    ) -> Result<Self> {
        config.validate()?;
        let server_cfg = build_ephemeral_server_config()?;
        let acceptor = TlsAcceptor::from(server_cfg);

        let listener = TcpListener::bind(listen_addr).await?;
        let local_addr = listener.local_addr()?;
        let (events_tx, _) = broadcast::channel(128);

        let _ = events_tx.send(ReceiveEvent::Listening { addr: local_addr });
        info!(%local_addr, "CableBeam TLS 1.3 receive server listening");

        Ok(Self {
            listener,
            local_addr,
            acceptor,
            dest_dir,
            pin,
            device_name,
            config,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            events_tx,
        })
    }

    /// Actual bound TCP address (useful when binding to port `0`).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Subscribe to [`ReceiveEvent`] updates.
    pub fn subscribe_events(&self) -> broadcast::Receiver<ReceiveEvent> {
        self.events_tx.subscribe()
    }

    /// Accept and complete a single incoming multi-stream transfer (used for `--once` & tests).
    pub async fn accept_one<F>(&self, accept_cb: F) -> Result<TransferProgress>
    where
        F: Fn(&str, &str, u64, u64) -> std::result::Result<(), String> + Send + Sync + Clone + 'static,
    {
        let (done_tx, mut done_rx) = mpsc::channel::<Result<TransferProgress>>(4);

        loop {
            tokio::select! {
                res = done_rx.recv() => {
                    match res {
                        Some(outcome) => return outcome,
                        None => return Err(TransportError::Io(std::io::Error::new(
                            std::io::ErrorKind::BrokenPipe,
                            "control channel closed",
                        ))),
                    }
                }
                accepted = self.listener.accept() => {
                    let (tcp, remote_addr) = accepted?;
                    self.spawn_connection(tcp, remote_addr, accept_cb.clone(), Some(done_tx.clone()));
                }
            }
        }
    }

    /// Run the receiver accept loop continuously until `shutdown` becomes `true`.
    pub async fn run<F>(&self, accept_cb: F, mut shutdown: watch::Receiver<bool>) -> Result<()>
    where
        F: Fn(&str, &str, u64, u64) -> std::result::Result<(), String> + Send + Sync + Clone + 'static,
    {
        loop {
            tokio::select! {
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                accepted = self.listener.accept() => {
                    let (tcp, remote_addr) = accepted?;
                    self.spawn_connection(tcp, remote_addr, accept_cb.clone(), None);
                }
            }
        }
        Ok(())
    }

    fn spawn_connection<F>(
        &self,
        tcp: TcpStream,
        remote_addr: SocketAddr,
        accept_cb: F,
        control_done_tx: Option<mpsc::Sender<Result<TransferProgress>>>,
    ) where
        F: Fn(&str, &str, u64, u64) -> std::result::Result<(), String> + Send + Sync + 'static,
    {
        tune_tcp_stream(&tcp, DEFAULT_SOCKET_BUFFER_SIZE);

        let acceptor = self.acceptor.clone();
        let dest_dir = self.dest_dir.clone();
        let pin = self.pin.clone();
        let device_name = self.device_name.clone();
        let config = self.config.clone();
        let sessions = Arc::clone(&self.sessions);
        let events_tx = self.events_tx.clone();

        tokio::spawn(async move {
            let mut tls_stream = match acceptor.accept(tcp).await {
                Ok(s) => s,
                Err(err) => {
                    warn!(%remote_addr, %err, "TLS accept failed");
                    return;
                }
            };

            let header = match TransportStreamHeader::read_from(&mut tls_stream).await {
                Ok(h) => h,
                Err(err) => {
                    warn!(%remote_addr, %err, "failed to read stream preamble");
                    return;
                }
            };

            if header.stream_id == 0 {
                let res = handle_control_stream(
                    &mut tls_stream,
                    remote_addr,
                    header.session_token,
                    dest_dir,
                    pin,
                    device_name,
                    config,
                    sessions,
                    events_tx,
                    accept_cb,
                )
                .await;
                let _ = tls_stream.shutdown().await;
                if let Some(tx) = control_done_tx {
                    let _ = tx.send(res).await;
                }
            } else {
                let res = handle_data_stream(
                    &mut tls_stream,
                    header.session_token,
                    header.stream_id,
                    sessions,
                )
                .await;
                if let Err(err) = res {
                    debug!(%remote_addr, stream_id = header.stream_id, %err, "data stream ended with error");
                }
                let _ = tls_stream.shutdown().await;
            }
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_control_stream<S, F>(
    stream: &mut S,
    remote_addr: SocketAddr,
    session_token: [u8; 16],
    dest_dir: PathBuf,
    pin: String,
    device_name: String,
    config: TransferConfig,
    sessions: SessionMap,
    events_tx: broadcast::Sender<ReceiveEvent>,
    accept_cb: F,
) -> Result<TransferProgress>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn(&str, &str, u64, u64) -> std::result::Result<(), String> + Send + Sync,
{
    let _ = events_tx.send(ReceiveEvent::PeerAuthenticating { remote_addr });

    let session = Arc::new(ReceiverSession::new(dest_dir, pin, device_name, config)?);

    let mut progress_rx = session.subscribe_progress();
    let progress_events_tx = events_tx.clone();
    let progress_task = tokio::spawn(async move {
        while progress_rx.changed().await.is_ok() {
            let snap = progress_rx.borrow().clone();
            let _ = progress_events_tx.send(ReceiveEvent::Progress(snap));
        }
    });

    let peer = match session.handshake(stream).await {
        Ok(p) => p,
        Err(err) => {
            progress_task.abort();
            let _ = events_tx.send(ReceiveEvent::TransferFailed {
                transfer_id: None,
                error: err.to_string(),
            });
            return Err(TransportError::Core(err));
        }
    };

    let (store_tx, store_rx) = watch::channel::<Option<Arc<ResumeStore>>>(None);
    {
        if let Ok(mut guard) = sessions.lock() {
            guard.insert(
                session_token,
                RegisteredSession {
                    session: Arc::clone(&session),
                    store_rx,
                },
            );
        }
    }

    let events_for_cb = events_tx.clone();
    let peer_for_cb = peer.clone();
    let store = match session
        .negotiate_offer(stream, |tid, root, total_bytes, total_files| {
            accept_cb(tid, root, total_bytes, total_files)?;
            let _ = events_for_cb.send(ReceiveEvent::TransferStarted {
                transfer_id: tid.to_string(),
                peer: peer_for_cb,
                root_name: root.to_string(),
                total_bytes,
                total_files,
            });
            Ok(())
        })
        .await
    {
        Ok(s) => s,
        Err(err) => {
            if let Ok(mut guard) = sessions.lock() {
                guard.remove(&session_token);
            }
            progress_task.abort();
            let _ = events_tx.send(ReceiveEvent::TransferFailed {
                transfer_id: None,
                error: err.to_string(),
            });
            return Err(TransportError::Core(err));
        }
    };

    // Publish ResumeStore to any parallel data streams waiting on this session token
    let _ = store_tx.send(Some(Arc::clone(&store)));

    let outcome = session.run_control_loop(stream, &store).await;

    if let Ok(mut guard) = sessions.lock() {
        guard.remove(&session_token);
    }
    progress_task.abort();

    match outcome {
        Ok(progress) => {
            let _ = events_tx.send(ReceiveEvent::TransferCompleted {
                transfer_id: progress.transfer_id.clone(),
                progress: progress.clone(),
            });
            Ok(progress)
        }
        Err(err) => {
            let _ = events_tx.send(ReceiveEvent::TransferFailed {
                transfer_id: Some(session.progress().transfer_id),
                error: err.to_string(),
            });
            Err(TransportError::Core(err))
        }
    }
}

async fn handle_data_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    session_token: [u8; 16],
    _stream_id: u16,
    sessions: SessionMap,
) -> Result<()> {
    let (session, mut store_rx) = {
        let guard = sessions
            .lock()
            .map_err(|_| TransportError::TaskJoin("sessions map poisoned".to_string()))?;
        let reg = guard
            .get(&session_token)
            .ok_or(TransportError::UnknownSession)?;
        (Arc::clone(&reg.session), reg.store_rx.clone())
    };

    let store = tokio::time::timeout(Duration::from_secs(10), async move {
        loop {
            if let Some(s) = store_rx.borrow().clone() {
                return Ok(s);
            }
            if store_rx.changed().await.is_err() {
                return Err(TransportError::UnknownSession);
            }
        }
    })
    .await
    .map_err(|_| TransportError::Timeout("timed out waiting for session store".to_string()))??;

    session.run_data_stream(stream, &store).await?;
    Ok(())
}

fn open_usb_bridge(vid: Option<u16>, pid: Option<u16>) -> Result<UsbBulkStream> {
    let stream = match (vid, pid) {
        (Some(v), Some(p)) => UsbBulkStream::open_by_vid_pid(v, p, UsbBulkConfig::default())?,
        _ => {
            let (info, s) = UsbBulkStream::open_first_bridge(UsbBulkConfig::default())?;
            info!(name = %info.name, chipset = %info.chipset, "opened USB bridge for raw bulk transfer");
            s
        }
    };
    Ok(stream)
}

/// Send files/folders over a raw USB Host-to-Host bridge bulk stream (PL27A1/PL25A1/gadget).
pub async fn send_over_usb_bridge(
    vid: Option<u16>,
    pid: Option<u16>,
    paths: &[PathBuf],
    pin: &str,
    device_name: &str,
    config: TransferConfig,
    progress_tx: Option<watch::Sender<Option<TransferProgress>>>,
) -> Result<TransferProgress> {
    config.validate()?;
    let mut usb_stream = open_usb_bridge(vid, pid)?;

    let paths_owned = paths.to_vec();
    let chunk_size = config.chunk_size;
    let manifest = tokio::task::spawn_blocking(move || {
        scan_sources_with_chunk_size(&paths_owned, chunk_size)
    })
    .await
    .map_err(|e| TransportError::TaskJoin(e.to_string()))??;

    let session = SenderSession::new(manifest, pin, device_name, config)?;
    let forwarder = spawn_progress_forwarder(session.subscribe_progress(), progress_tx.clone());

    let progress = session.run_transfer(&mut usb_stream).await?;
    let _ = usb_stream.shutdown().await;

    if let Some(tx) = progress_tx {
        let _ = tx.send(Some(progress.clone()));
    }
    if let Some(fwd) = forwarder {
        fwd.abort();
    }
    Ok(progress)
}

/// Receive files/folders over a raw USB Host-to-Host bridge bulk stream (PL27A1/PL25A1/gadget).
pub async fn receive_over_usb_bridge(
    vid: Option<u16>,
    pid: Option<u16>,
    dest_dir: PathBuf,
    pin: String,
    device_name: String,
    config: TransferConfig,
    progress_tx: Option<watch::Sender<Option<TransferProgress>>>,
) -> Result<TransferProgress> {
    config.validate()?;
    let mut usb_stream = open_usb_bridge(vid, pid)?;

    let session = ReceiverSession::new(dest_dir, pin, device_name, config)?;
    let forwarder = spawn_progress_forwarder(session.subscribe_progress(), progress_tx.clone());

    let progress = session.run_transfer(&mut usb_stream).await?;
    let _ = usb_stream.shutdown().await;

    if let Some(tx) = progress_tx {
        let _ = tx.send(Some(progress.clone()));
    }
    if let Some(fwd) = forwarder {
        fwd.abort();
    }
    Ok(progress)
}
