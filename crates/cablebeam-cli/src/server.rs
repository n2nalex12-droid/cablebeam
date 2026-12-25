use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Path as AxumPath, Query, State,
    },
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use cablebeam_core::{CompressionMode, TransferConfig, TransferProgress, TransferState, DEFAULT_CHUNK_SIZE};
use cablebeam_transport::{
    discovery::{DiscoveryConfig, DiscoveryService, DEFAULT_DISCOVERY_PORT, DEFAULT_TRANSFER_PORT},
    net::{
        send_over_links_with_cancel, send_over_usb_bridge, ReceiveEvent, ReceiveServer,
    },
    estimate_link_for_peer, PeerLink,
};
use cablebeam_usb::{
    doctor::{run_doctor, LinkKind, ReadinessStatus},
    gadget_linux::{generate_gadget_script, generate_udev_rules},
};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::{
    sync::{broadcast, watch},
    task::{AbortHandle, JoinHandle},
};
use tower_http::cors::CorsLayer;
use tracing::{info, warn};

use crate::{
    cli::{default_device_name, default_receive_dir, generate_random_pin, parse_targets, validate_pin, ParsedTarget, UiArgs},
    fs_browser,
};

const INDEX_HTML: &str = include_str!("../../../ui/index.html");
const STYLES_CSS: &str = include_str!("../../../ui/styles.css");
const APP_JS: &str = include_str!("../../../ui/app.js");

#[derive(Debug, Clone, Serialize)]
pub struct ReceiverStatus {
    pub listening: bool,
    pub port: u16,
    pub dest_dir: String,
    pub pin: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UiTransfer {
    pub id: String,
    pub direction: &'static str,
    pub state: &'static str,
    pub peer_name: Option<String>,
    pub target: String,
    pub link_kind: LinkKind,
    pub total_bytes: u64,
    pub transferred_bytes: u64,
    pub resumed_bytes: u64,
    pub compressed_bytes_saved: u64,
    pub speed_bps: u64,
    pub eta_secs: Option<u64>,
    pub current_file: Option<String>,
    pub files_completed: u64,
    pub total_files: u64,
    pub verified_chunks: u64,
    pub total_chunks: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UiPeer {
    pub id: String,
    pub device_name: String,
    pub os: String,
    pub target: String,
    pub link_kind: LinkKind,
    pub speed_mbps: Option<u64>,
    pub latency_ms: Option<f64>,
    pub source: &'static str,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsEvent {
    TransfersSnapshot {
        transfers: Vec<UiTransfer>,
    },
    TransferUpdate {
        transfer: UiTransfer,
    },
    PeersUpdate {
        peers: Vec<UiPeer>,
    },
    ReceiverStatus {
        listening: bool,
        port: u16,
        dest_dir: String,
        pin: String,
    },
}

struct CancelHandle {
    cancel_tx: watch::Sender<bool>,
    abort_handle: Option<AbortHandle>,
}

struct ReceiverRuntime {
    listening: bool,
    port: u16,
    dest_dir: PathBuf,
    pin: String,
    shutdown_tx: Option<watch::Sender<bool>>,
    server_task: Option<JoinHandle<()>>,
    events_task: Option<JoinHandle<()>>,
}

#[derive(Clone)]
pub struct AppState {
    device_name: String,
    default_receive_dir: PathBuf,
    discovery: Option<Arc<DiscoveryService>>,
    transfers: Arc<RwLock<Vec<UiTransfer>>>,
    cancel_handles: Arc<Mutex<HashMap<String, CancelHandle>>>,
    receiver: Arc<Mutex<ReceiverRuntime>>,
    ws_tx: broadcast::Sender<WsEvent>,
    job_counter: Arc<std::sync::atomic::AtomicU64>,
}

impl AppState {
    pub fn new(
        device_name: String,
        default_receive_dir: PathBuf,
        initial_pin: String,
        discovery: Option<Arc<DiscoveryService>>,
    ) -> Self {
        let (ws_tx, _) = broadcast::channel(256);
        let receiver = ReceiverRuntime {
            listening: false,
            port: DEFAULT_TRANSFER_PORT,
            dest_dir: default_receive_dir.clone(),
            pin: initial_pin,
            shutdown_tx: None,
            server_task: None,
            events_task: None,
        };
        Self {
            device_name,
            default_receive_dir,
            discovery,
            transfers: Arc::new(RwLock::new(Vec::new())),
            cancel_handles: Arc::new(Mutex::new(HashMap::new())),
            receiver: Arc::new(Mutex::new(receiver)),
            ws_tx,
            job_counter: Arc::new(std::sync::atomic::AtomicU64::new(1)),
        }
    }

    fn next_job_id(&self, prefix: &str) -> String {
        let n = self
            .job_counter
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let rand_part: u16 = rand::random();
        format!("{prefix}-{n:03}-{rand_part:04x}")
    }

    fn upsert_transfer(&self, item: UiTransfer) {
        if let Ok(mut guard) = self.transfers.write() {
            if let Some(existing) = guard.iter_mut().find(|t| t.id == item.id) {
                *existing = item.clone();
            } else {
                guard.insert(0, item.clone());
                if guard.len() > 50 {
                    guard.truncate(50);
                }
            }
        }
        let _ = self.ws_tx.send(WsEvent::TransferUpdate { transfer: item });
    }

    fn list_transfers(&self) -> Vec<UiTransfer> {
        self.transfers
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn receiver_status(&self) -> ReceiverStatus {
        let guard = self.receiver.lock().expect("receiver mutex");
        ReceiverStatus {
            listening: guard.listening,
            port: guard.port,
            dest_dir: guard.dest_dir.to_string_lossy().into_owned(),
            pin: guard.pin.clone(),
        }
    }

    fn collect_peers(&self) -> Vec<UiPeer> {
        let mut out = Vec::new();
        if let Some(disc) = &self.discovery {
            for p in disc.list_peers() {
                let target = match p.ip {
                    IpAddr::V4(v4) => format!("{v4}:{}", p.port),
                    IpAddr::V6(v6) => format!("[{v6}]:{}", p.port),
                };
                out.push(UiPeer {
                    id: target.clone(),
                    device_name: p.device_name,
                    os: p.os,
                    target,
                    link_kind: p.link_kind,
                    speed_mbps: Some(p.theoretical_mbps),
                    latency_ms: None,
                    source: "udp_beacon",
                });
            }
        }
        for b in cablebeam_usb::bridge::find_bridge_devices() {
            let target = format!("usb://{:04x}:{:04x}", b.vendor_id, b.product_id);
            out.push(UiPeer {
                id: target.clone(),
                device_name: b.name,
                os: "usb-bridge".to_string(),
                target,
                link_kind: LinkKind::UsbBridge,
                speed_mbps: b.speed_mbps.map(u64::from),
                latency_ms: None,
                source: "usb_direct",
            });
        }
        out
    }
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/", get(serve_index))
        .route("/styles.css", get(serve_css))
        .route("/app.js", get(serve_js))
        .route("/api/info", get(api_info))
        .route("/api/doctor", get(api_doctor))
        .route("/api/peers", get(api_peers))
        .route("/api/fs/list", get(api_fs_list))
        .route("/api/send", post(api_send))
        .route("/api/receive/start", post(api_receive_start))
        .route("/api/receive/stop", post(api_receive_stop))
        .route("/api/transfers", get(api_transfers))
        .route("/api/transfers/:id/cancel", post(api_cancel_transfer))
        .route("/api/setup/snippets", get(api_setup_snippets))
        .route("/ws", get(ws_handler))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

pub async fn run_ui_server(args: UiArgs) -> anyhow::Result<()> {
    let device_name = default_device_name();
    let receive_dir = args.receive_dir.unwrap_or_else(default_receive_dir);
    let initial_pin = match args.pin {
        Some(p) => validate_pin(&p)?,
        None => generate_random_pin(),
    };

    let disc_cfg = DiscoveryConfig {
        device_name: device_name.clone(),
        tcp_port: DEFAULT_TRANSFER_PORT,
        discovery_port: DEFAULT_DISCOVERY_PORT,
        ..DiscoveryConfig::default()
    };
    let discovery = match DiscoveryService::start(disc_cfg) {
        Ok(d) => Some(Arc::new(d)),
        Err(err) => {
            warn!(%err, "failed to start UDP peer discovery service");
            None
        }
    };

    let state = AppState::new(device_name, receive_dir, initial_pin, discovery);

    // Periodically push peer updates over WebSocket
    let peer_state = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(4));
        loop {
            interval.tick().await;
            if peer_state.ws_tx.receiver_count() > 0 {
                let s = peer_state.clone();
                if let Ok(peers) = tokio::task::spawn_blocking(move || s.collect_peers()).await {
                    let _ = peer_state.ws_tx.send(WsEvent::PeersUpdate { peers });
                }
            }
        }
    });

    let app = build_router(state);
    let bind_addr = SocketAddr::new(args.bind, args.port);
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let url = format!("http://{local_addr}");

    println!("CableBeam Web UI running at {url}");
    info!(%url, "CableBeam Web UI listening");

    if !args.no_open {
        let open_url = url.clone();
        tokio::task::spawn_blocking(move || {
            if let Err(err) = open::that(&open_url) {
                warn!(%err, "could not auto-open browser");
            }
        });
    }

    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;

    Ok(())
}

// ==================== Static Asset Handlers ====================

async fn serve_index() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        INDEX_HTML,
    )
}

async fn serve_css() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        STYLES_CSS,
    )
}

async fn serve_js() -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        APP_JS,
    )
}

// ==================== Error Helper ====================

#[derive(Serialize)]
struct ApiError {
    error: String,
}

fn api_err(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ApiError { error: msg.into() })).into_response()
}

// ==================== REST Handlers ====================

#[derive(Serialize)]
struct InfoResponse {
    device_name: String,
    os: &'static str,
    arch: &'static str,
    version: &'static str,
    default_port: u16,
    local_ips: Vec<String>,
    default_receive_dir: String,
    readiness: ReadinessStatus,
    theoretical_max_mbps: Option<u32>,
    receiver: ReceiverStatus,
}

async fn api_info(State(state): State<AppState>) -> Response {
    let report = match tokio::task::spawn_blocking(run_doctor).await {
        Ok(r) => r,
        Err(err) => return api_err(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    };

    let local_ips = report
        .network_links
        .iter()
        .filter(|l| !l.is_loopback)
        .map(|l| l.ip.to_string())
        .collect();

    Json(InfoResponse {
        device_name: state.device_name.clone(),
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        version: env!("CARGO_PKG_VERSION"),
        default_port: DEFAULT_TRANSFER_PORT,
        local_ips,
        default_receive_dir: state.default_receive_dir.to_string_lossy().into_owned(),
        readiness: report.overall_readiness,
        theoretical_max_mbps: report.theoretical_max_mbps,
        receiver: state.receiver_status(),
    })
    .into_response()
}

async fn api_doctor() -> Response {
    match tokio::task::spawn_blocking(run_doctor).await {
        Ok(report) => Json(report).into_response(),
        Err(err) => api_err(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

#[derive(Serialize)]
struct PeersResponse {
    peers: Vec<UiPeer>,
}

async fn api_peers(State(state): State<AppState>) -> Response {
    let s = state.clone();
    match tokio::task::spawn_blocking(move || s.collect_peers()).await {
        Ok(peers) => Json(PeersResponse { peers }).into_response(),
        Err(err) => api_err(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

#[derive(Deserialize)]
struct FsListQuery {
    path: Option<String>,
}

async fn api_fs_list(Query(q): Query<FsListQuery>) -> Response {
    match tokio::task::spawn_blocking(move || fs_browser::list_directory(q.path.as_deref())).await {
        Ok(Ok(resp)) => Json(resp).into_response(),
        Ok(Err(err)) => api_err(StatusCode::BAD_REQUEST, err.to_string()),
        Err(err) => api_err(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

#[derive(Deserialize)]
struct SendRequest {
    paths: Vec<String>,
    target: String,
    pin: String,
    streams: Option<usize>,
    compression: Option<String>,
}

#[derive(Serialize)]
struct SendResponse {
    transfer_id: String,
    status: &'static str,
}

async fn api_send(State(state): State<AppState>, Json(req): Json<SendRequest>) -> Response {
    if req.paths.is_empty() {
        return api_err(StatusCode::BAD_REQUEST, "paths cannot be empty");
    }

    let pin = match validate_pin(&req.pin) {
        Ok(p) => p,
        Err(err) => return api_err(StatusCode::BAD_REQUEST, err.to_string()),
    };

    let parsed_targets = match parse_targets(&req.target) {
        Ok(t) => t,
        Err(err) => return api_err(StatusCode::BAD_REQUEST, err.to_string()),
    };
    let usb_target = parsed_targets.iter().find_map(|t| match t {
        ParsedTarget::Usb { vid, pid } => Some((*vid, *pid)),
        _ => None,
    });
    let network_targets: Vec<ParsedTarget> = parsed_targets
        .iter()
        .filter(|t| !matches!(t, ParsedTarget::Usb { .. }))
        .cloned()
        .collect();

    let mut path_bufs = Vec::with_capacity(req.paths.len());
    for p in &req.paths {
        let pb = PathBuf::from(p.trim());
        if !pb.exists() {
            return api_err(
                StatusCode::BAD_REQUEST,
                format!("path does not exist: {}", pb.display()),
            );
        }
        path_bufs.push(pb);
    }

    let compression = match req
        .compression
        .as_deref()
        .unwrap_or("auto")
        .to_ascii_lowercase()
        .as_str()
    {
        "off" => CompressionMode::Off,
        "force" => CompressionMode::Force,
        _ => CompressionMode::Auto,
    };

    let streams = req.streams.unwrap_or(4).clamp(1, 16);
    let config = TransferConfig {
        chunk_size: DEFAULT_CHUNK_SIZE,
        max_streams: streams,
        compression,
        ..TransferConfig::default()
    };

    let link_kind = if usb_target.is_some() {
        LinkKind::UsbBridge
    } else if let Some(first) = network_targets.first() {
        match first {
            ParsedTarget::Tcp(addr) => infer_link_kind_for_target(&state, addr.ip()),
            _ => LinkKind::LanWifi,
        }
    } else {
        LinkKind::UsbBridge
    };

    let peer_name = infer_peer_name(&state, &req.target);
    let job_id = state.next_job_id("tr");
    let target_str = req.target.trim().to_string();

    let initial = UiTransfer {
        id: job_id.clone(),
        direction: "send",
        state: "connecting",
        peer_name: peer_name.clone(),
        target: target_str.clone(),
        link_kind,
        total_bytes: 0,
        transferred_bytes: 0,
        resumed_bytes: 0,
        compressed_bytes_saved: 0,
        speed_bps: 0,
        eta_secs: None,
        current_file: Some("Scanning source files...".to_string()),
        files_completed: 0,
        total_files: 0,
        verified_chunks: 0,
        total_chunks: 0,
        error: None,
    };
    state.upsert_transfer(initial);

    let (cancel_tx, cancel_rx) = watch::channel(false);
    let (prog_tx, mut prog_rx) = watch::channel::<Option<TransferProgress>>(None);

    // Forward TransferProgress snapshots into AppState + WebSocket
    let fwd_state = state.clone();
    let fwd_id = job_id.clone();
    let fwd_peer = peer_name.clone();
    let fwd_target = target_str.clone();
    let fwd_task = tokio::spawn(async move {
        while prog_rx.changed().await.is_ok() {
            if let Some(p) = prog_rx.borrow().clone() {
                fwd_state.upsert_transfer(progress_to_ui(
                    fwd_id.clone(),
                    "send",
                    fwd_peer.clone(),
                    fwd_target.clone(),
                    link_kind,
                    &p,
                    DEFAULT_CHUNK_SIZE,
                    None,
                ));
            }
        }
    });

    let run_state = state.clone();
    let run_id = job_id.clone();
    let run_peer = peer_name;
    let run_target = target_str;
    let device_name = state.device_name.clone();

    let handle = tokio::spawn(async move {
        let outcome = if let Some((vid, pid)) = usb_target {
            send_over_usb_bridge(
                vid,
                pid,
                &path_bufs,
                &pin,
                &device_name,
                config,
                Some(prog_tx),
            )
            .await
        } else {
            match resolve_send_links(&run_state, &network_targets).await {
                Ok(links) => {
                    send_over_links_with_cancel(
                        &links,
                        &path_bufs,
                        &pin,
                        &device_name,
                        config,
                        Some(prog_tx),
                        Some(cancel_rx),
                    )
                    .await
                }
                Err(msg) => Err(cablebeam_transport::TransportError::Io(
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, msg),
                )),
            }
        };

        fwd_task.abort();
        if let Ok(mut ch) = run_state.cancel_handles.lock() {
            ch.remove(&run_id);
        }

        match outcome {
            Ok(final_prog) => {
                run_state.upsert_transfer(progress_to_ui(
                    run_id,
                    "send",
                    run_peer,
                    run_target,
                    link_kind,
                    &final_prog,
                    DEFAULT_CHUNK_SIZE,
                    None,
                ));
            }
            Err(err) => {
                let is_cancelled = err.to_string().to_lowercase().contains("cancel");
                let prev = run_state
                    .list_transfers()
                    .into_iter()
                    .find(|t| t.id == run_id);
                let mut failed = prev.unwrap_or(UiTransfer {
                    id: run_id.clone(),
                    direction: "send",
                    state: "failed",
                    peer_name: run_peer,
                    target: run_target,
                    link_kind,
                    total_bytes: 0,
                    transferred_bytes: 0,
                    resumed_bytes: 0,
                    compressed_bytes_saved: 0,
                    speed_bps: 0,
                    eta_secs: None,
                    current_file: None,
                    files_completed: 0,
                    total_files: 0,
                    verified_chunks: 0,
                    total_chunks: 0,
                    error: None,
                });
                failed.state = if is_cancelled { "cancelled" } else { "failed" };
                failed.speed_bps = 0;
                failed.error = Some(err.to_string());
                run_state.upsert_transfer(failed);
            }
        }
    });

    if let Ok(mut ch) = state.cancel_handles.lock() {
        ch.insert(
            job_id.clone(),
            CancelHandle {
                cancel_tx,
                abort_handle: Some(handle.abort_handle()),
            },
        );
    }

    (
        StatusCode::ACCEPTED,
        Json(SendResponse {
            transfer_id: job_id,
            status: "connecting",
        }),
    )
        .into_response()
}

#[derive(Deserialize)]
struct ReceiveStartRequest {
    dest_dir: String,
    port: Option<u16>,
    pin: String,
}

async fn api_receive_start(
    State(state): State<AppState>,
    Json(req): Json<ReceiveStartRequest>,
) -> Response {
    let dest_dir = PathBuf::from(req.dest_dir.trim());
    if req.dest_dir.trim().is_empty() {
        return api_err(StatusCode::BAD_REQUEST, "dest_dir cannot be empty");
    }
    let pin = match validate_pin(&req.pin) {
        Ok(p) => p,
        Err(err) => return api_err(StatusCode::BAD_REQUEST, err.to_string()),
    };
    let port = req.port.unwrap_or(DEFAULT_TRANSFER_PORT);

    if let Err(err) = tokio::fs::create_dir_all(&dest_dir).await {
        return api_err(
            StatusCode::BAD_REQUEST,
            format!("cannot create dest_dir {}: {err}", dest_dir.display()),
        );
    }

    stop_receiver_internal(&state);

    let listen_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
    let server = match ReceiveServer::bind(
        listen_addr,
        dest_dir.clone(),
        pin.clone(),
        state.device_name.clone(),
        TransferConfig::default(),
    )
    .await
    {
        Ok(s) => Arc::new(s),
        Err(err) => return api_err(StatusCode::BAD_REQUEST, format!("bind failed: {err}")),
    };

    let bound_port = server.local_addr().port();
    let mut events_rx = server.subscribe_events();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let srv_clone = Arc::clone(&server);
    let server_task = tokio::spawn(async move {
        if let Err(err) = srv_clone.run(|_, _, _, _| Ok(()), shutdown_rx).await {
            warn!(%err, "ReceiveServer exited with error");
        }
    });

    let ev_state = state.clone();
    let events_task = tokio::spawn(async move {
        let mut meta_by_tid: HashMap<String, (Option<String>, String, LinkKind)> = HashMap::new();
        let mut last_remote = String::new();

        while let Ok(ev) = events_rx.recv().await {
            match ev {
                ReceiveEvent::Listening { .. } => {}
                ReceiveEvent::PeerAuthenticating { remote_addr } => {
                    last_remote = remote_addr.to_string();
                }
                ReceiveEvent::TransferStarted {
                    transfer_id,
                    peer,
                    root_name,
                    total_bytes,
                    total_files,
                } => {
                    let link_kind = last_remote
                        .parse::<SocketAddr>()
                        .map(|sa| infer_link_kind_for_target(&ev_state, sa.ip()))
                        .unwrap_or(LinkKind::LanWifi);
                    let peer_name = Some(peer.device_name.clone());
                    let target = if last_remote.is_empty() {
                        peer.os.clone()
                    } else {
                        last_remote.clone()
                    };
                    meta_by_tid.insert(
                        transfer_id.clone(),
                        (peer_name.clone(), target.clone(), link_kind),
                    );
                    ev_state.upsert_transfer(UiTransfer {
                        id: transfer_id,
                        direction: "receive",
                        state: "transferring",
                        peer_name,
                        target,
                        link_kind,
                        total_bytes,
                        transferred_bytes: 0,
                        resumed_bytes: 0,
                        compressed_bytes_saved: 0,
                        speed_bps: 0,
                        eta_secs: None,
                        current_file: Some(root_name),
                        files_completed: 0,
                        total_files,
                        verified_chunks: 0,
                        total_chunks: total_bytes.div_ceil(DEFAULT_CHUNK_SIZE as u64),
                        error: None,
                    });
                }
                ReceiveEvent::Progress(p) => {
                    if p.transfer_id.is_empty() {
                        continue;
                    }
                    let (peer_name, target, link_kind) = meta_by_tid
                        .get(&p.transfer_id)
                        .cloned()
                        .unwrap_or((None, last_remote.clone(), LinkKind::LanWifi));
                    ev_state.upsert_transfer(progress_to_ui(
                        p.transfer_id.clone(),
                        "receive",
                        peer_name,
                        target,
                        link_kind,
                        &p,
                        DEFAULT_CHUNK_SIZE,
                        None,
                    ));
                }
                ReceiveEvent::TransferCompleted {
                    transfer_id,
                    progress,
                } => {
                    let (peer_name, target, link_kind) = meta_by_tid
                        .remove(&transfer_id)
                        .unwrap_or((None, last_remote.clone(), LinkKind::LanWifi));
                    ev_state.upsert_transfer(progress_to_ui(
                        transfer_id,
                        "receive",
                        peer_name,
                        target,
                        link_kind,
                        &progress,
                        DEFAULT_CHUNK_SIZE,
                        None,
                    ));
                }
                ReceiveEvent::TransferFailed { transfer_id, error } => {
                    if let Some(tid) = transfer_id.filter(|s| !s.is_empty()) {
                        let (peer_name, target, link_kind) = meta_by_tid
                            .remove(&tid)
                            .unwrap_or((None, last_remote.clone(), LinkKind::LanWifi));
                        let prev = ev_state
                            .list_transfers()
                            .into_iter()
                            .find(|t| t.id == tid);
                        let mut item = prev.unwrap_or(UiTransfer {
                            id: tid,
                            direction: "receive",
                            state: "failed",
                            peer_name,
                            target,
                            link_kind,
                            total_bytes: 0,
                            transferred_bytes: 0,
                            resumed_bytes: 0,
                            compressed_bytes_saved: 0,
                            speed_bps: 0,
                            eta_secs: None,
                            current_file: None,
                            files_completed: 0,
                            total_files: 0,
                            verified_chunks: 0,
                            total_chunks: 0,
                            error: None,
                        });
                        item.state = "failed";
                        item.speed_bps = 0;
                        item.error = Some(error);
                        ev_state.upsert_transfer(item);
                    }
                }
            }
        }
    });

    {
        let mut guard = state.receiver.lock().expect("receiver mutex");
        guard.listening = true;
        guard.port = bound_port;
        guard.dest_dir = dest_dir.clone();
        guard.pin = pin.clone();
        guard.shutdown_tx = Some(shutdown_tx);
        guard.server_task = Some(server_task);
        guard.events_task = Some(events_task);
    }

    let status = state.receiver_status();
    let _ = state.ws_tx.send(WsEvent::ReceiverStatus {
        listening: status.listening,
        port: status.port,
        dest_dir: status.dest_dir.clone(),
        pin: status.pin.clone(),
    });

    Json(status).into_response()
}

fn stop_receiver_internal(state: &AppState) {
    let mut guard = state.receiver.lock().expect("receiver mutex");
    if let Some(tx) = guard.shutdown_tx.take() {
        let _ = tx.send(true);
    }
    if let Some(h) = guard.server_task.take() {
        h.abort();
    }
    if let Some(h) = guard.events_task.take() {
        h.abort();
    }
    guard.listening = false;
}

async fn api_receive_stop(State(state): State<AppState>) -> Response {
    stop_receiver_internal(&state);
    let status = state.receiver_status();
    let _ = state.ws_tx.send(WsEvent::ReceiverStatus {
        listening: status.listening,
        port: status.port,
        dest_dir: status.dest_dir.clone(),
        pin: status.pin.clone(),
    });
    Json(status).into_response()
}

#[derive(Serialize)]
struct TransfersResponse {
    transfers: Vec<UiTransfer>,
}

async fn api_transfers(State(state): State<AppState>) -> Response {
    Json(TransfersResponse {
        transfers: state.list_transfers(),
    })
    .into_response()
}

#[derive(Serialize)]
struct CancelResponse {
    id: String,
    cancelled: bool,
}

async fn api_cancel_transfer(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let handle = state
        .cancel_handles
        .lock()
        .ok()
        .and_then(|mut g| g.remove(&id));

    if let Some(h) = handle {
        let _ = h.cancel_tx.send(true);
        // For transports without a watch receiver (like USB raw bulk), abort if needed:
        if let Some(mut item) = state.list_transfers().into_iter().find(|t| t.id == id) {
            if matches!(item.link_kind, LinkKind::UsbBridge) {
                if let Some(ah) = h.abort_handle {
                    ah.abort();
                }
            }
            item.state = "cancelled";
            item.speed_bps = 0;
            item.error = Some("cancelled by user".to_string());
            state.upsert_transfer(item);
        }
        return Json(CancelResponse {
            id,
            cancelled: true,
        })
        .into_response();
    }

    api_err(
        StatusCode::NOT_FOUND,
        format!("no active cancellable transfer with id '{id}'"),
    )
}

#[derive(Serialize)]
struct SnippetsResponse {
    udev_rules: &'static str,
    udev_install_cmd: String,
    gadget_script: &'static str,
    windows_firewall_cmd: String,
}

async fn api_setup_snippets() -> Response {
    let udev_rules = generate_udev_rules();
    let udev_install_cmd = format!(
        "sudo tee /etc/udev/rules.d/99-cablebeam.rules >/dev/null <<'EOF'\n{}\nEOF\nsudo udevadm control --reload-rules && sudo udevadm trigger",
        udev_rules.trim_end()
    );
    let gadget_script = generate_gadget_script();
    let windows_firewall_cmd = format!(
        "netsh advfirewall firewall add rule name=\"CableBeam\" dir=in action=allow protocol=TCP localport={DEFAULT_TRANSFER_PORT}"
    );

    Json(SnippetsResponse {
        udev_rules,
        udev_install_cmd,
        gadget_script,
        windows_firewall_cmd,
    })
    .into_response()
}

// ==================== WebSocket Telemetry ====================

async fn ws_handler(ws: WebSocketUpgrade, State(state): State<AppState>) -> Response {
    ws.on_upgrade(move |socket| handle_ws(socket, state))
}

async fn handle_ws(socket: WebSocket, state: AppState) {
    let (mut sender, mut receiver) = socket.split();
    let mut rx = state.ws_tx.subscribe();

    // Send initial snapshots immediately on connect
    let init_events = vec![
        WsEvent::TransfersSnapshot {
            transfers: state.list_transfers(),
        },
        {
            let st = state.receiver_status();
            WsEvent::ReceiverStatus {
                listening: st.listening,
                port: st.port,
                dest_dir: st.dest_dir,
                pin: st.pin,
            }
        },
        WsEvent::PeersUpdate {
            peers: state.collect_peers(),
        },
    ];

    for ev in init_events {
        if let Ok(json) = serde_json::to_string(&ev) {
            if sender.send(Message::Text(json)).await.is_err() {
                return;
            }
        }
    }

    let mut send_task = tokio::spawn(async move {
        while let Ok(ev) = rx.recv().await {
            if let Ok(json) = serde_json::to_string(&ev) {
                if sender.send(Message::Text(json)).await.is_err() {
                    break;
                }
            }
        }
    });

    let mut recv_task = tokio::spawn(async move {
        while let Some(Ok(msg)) = receiver.next().await {
            if matches!(msg, Message::Close(_)) {
                break;
            }
        }
    });

    tokio::select! {
        _ = &mut send_task => recv_task.abort(),
        _ = &mut recv_task => send_task.abort(),
    }
}

// ==================== Mapping Helpers ====================

fn map_transfer_state(s: TransferState) -> &'static str {
    match s {
        TransferState::Connecting => "connecting",
        TransferState::Authenticating | TransferState::Negotiating => "authenticating",
        TransferState::Transferring => "transferring",
        TransferState::Verifying => "verifying",
        TransferState::Completed => "completed",
        TransferState::Cancelled => "cancelled",
        TransferState::Failed => "failed",
    }
}

#[allow(clippy::too_many_arguments)]
fn progress_to_ui(
    id: String,
    direction: &'static str,
    peer_name: Option<String>,
    target: String,
    link_kind: LinkKind,
    p: &TransferProgress,
    chunk_size: u32,
    error: Option<String>,
) -> UiTransfer {
    let cs = u64::from(chunk_size.max(1));
    let total_chunks = p.total_bytes.div_ceil(cs);
    let effective_done = p
        .bytes_transferred
        .saturating_add(p.bytes_skipped_resumed)
        .min(p.total_bytes);
    let verified_chunks = effective_done.div_ceil(cs).min(total_chunks);
    let eta_secs = if p.speed_bps > 0 && effective_done < p.total_bytes {
        Some((p.total_bytes - effective_done) / p.speed_bps)
    } else if p.state == TransferState::Completed {
        Some(0)
    } else {
        None
    };

    UiTransfer {
        id,
        direction,
        state: map_transfer_state(p.state),
        peer_name,
        target,
        link_kind,
        total_bytes: p.total_bytes,
        transferred_bytes: effective_done,
        resumed_bytes: p.bytes_skipped_resumed,
        compressed_bytes_saved: p.compressed_saved_bytes,
        speed_bps: p.speed_bps,
        eta_secs,
        current_file: p.current_file.clone(),
        files_completed: p.files_done,
        total_files: p.total_files,
        verified_chunks,
        total_chunks,
        error,
    }
}

fn infer_link_kind_for_target(state: &AppState, ip: IpAddr) -> LinkKind {
    if let Some(disc) = &state.discovery {
        if let Some(peer) = disc.list_peers().into_iter().find(|p| p.ip == ip) {
            return peer.link_kind;
        }
    }
    if ip.is_loopback() {
        LinkKind::Loopback
    } else if matches!(ip, IpAddr::V4(v4) if v4.is_link_local()) {
        LinkKind::DirectEthernet
    } else {
        LinkKind::LanWifi
    }
}

fn infer_peer_name(state: &AppState, target: &str) -> Option<String> {
    let targets = parse_targets(target).ok()?;
    if let Some(disc) = &state.discovery {
        let peers = disc.list_peers();
        for t in targets {
            if let ParsedTarget::Tcp(addr) = t {
                if let Some(peer) = peers.iter().find(|p| p.ip == addr.ip()) {
                    return Some(peer.device_name.clone());
                }
            }
        }
    }
    None
}

/// Turn send targets into the list of links to use.
///
/// If a target IP belongs to a discovered peer, every discovered link for that
/// same peer (USB4/Thunderbolt, USB gadget, USB-to-Ethernet, LAN/Wi-Fi) is
/// added, so one send uses all cables at the same time.
async fn resolve_send_links(
    state: &AppState,
    targets: &[ParsedTarget],
) -> std::result::Result<Vec<PeerLink>, String> {
    let discovered = state
        .discovery
        .as_ref()
        .map(|d| d.list_peers())
        .unwrap_or_default();
    let local_links = tokio::task::spawn_blocking(run_doctor)
        .await
        .map(|r| r.network_links)
        .unwrap_or_default();

    let mut links = Vec::new();
    for target in targets {
        match target {
            ParsedTarget::Tcp(addr) => {
                if let Some(peer) = discovered.iter().find(|p| p.ip == addr.ip()) {
                    for p in discovered.iter().filter(|p| p.peer_id == peer.peer_id) {
                        links.push(PeerLink::new(
                            SocketAddr::new(p.ip, addr.port()),
                            p.theoretical_mbps.min(u64::from(u32::MAX)) as u32,
                            format!("{} ({})", p.interface_name, p.link_kind),
                        ));
                    }
                    continue;
                }
                let est = estimate_link_for_peer(addr.ip(), &local_links);
                links.push(PeerLink::new(*addr, est.speed_mbps, est.label));
            }
            ParsedTarget::HostPort(host, port) => {
                let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), *port))
                    .await
                    .map_err(|e| format!("failed to resolve {host}:{port}: {e}"))?
                    .collect();
                if addrs.is_empty() {
                    return Err(format!("no IP addresses resolved for {host}:{port}"));
                }
                for addr in addrs {
                    let est = estimate_link_for_peer(addr.ip(), &local_links);
                    links.push(PeerLink::new(addr, est.speed_mbps, est.label));
                }
            }
            ParsedTarget::Usb { .. } => {
                return Err("usb:// target cannot be mixed with network targets".to_string());
            }
        }
    }
    Ok(links)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn http_request(
        addr: SocketAddr,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> (u16, String) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let payload = body.unwrap_or("");
        let req = if body.is_some() {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
                payload.len()
            )
        } else {
            format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
        };
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (head, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status_line = head.lines().next().unwrap_or("");
        let code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        (code, body_part.to_string())
    }

    #[tokio::test]
    async fn embedded_ui_and_api_endpoints_and_end_to_end_transfer() {
        let tmp = std::env::temp_dir().join(format!(
            "cablebeam-cli-srv-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let src_dir = tmp.join("src");
        let dst_dir = tmp.join("dst");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&dst_dir).unwrap();
        let sample_file = src_dir.join("hello.txt");
        std::fs::write(&sample_file, b"CableBeam E2E Web UI Transfer Payload").unwrap();

        let state = AppState::new(
            "test-host".to_string(),
            dst_dir.clone(),
            "112233".to_string(),
            None,
        );
        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let (code, html) = http_request(addr, "GET", "/", None).await;
        assert_eq!(code, 200);
        assert!(html.contains("CableBeam"));

        let (code, css) = http_request(addr, "GET", "/styles.css", None).await;
        assert_eq!(code, 200);
        assert!(css.contains("--bg: #0b0f17"));

        let (code, js) = http_request(addr, "GET", "/app.js", None).await;
        assert_eq!(code, 200);
        assert!(js.contains("/api/transfers"));

        let (code, info_body) = http_request(addr, "GET", "/api/info", None).await;
        assert_eq!(code, 200);
        let info_json: serde_json::Value = serde_json::from_str(&info_body).unwrap();
        assert_eq!(info_json["device_name"], "test-host");

        let (code, doc_body) = http_request(addr, "GET", "/api/doctor", None).await;
        assert_eq!(code, 200);
        let doc_json: serde_json::Value = serde_json::from_str(&doc_body).unwrap();
        assert!(doc_json.get("overall_readiness").is_some());

        let (code, snip_body) = http_request(addr, "GET", "/api/setup/snippets", None).await;
        assert_eq!(code, 200);
        let snip_json: serde_json::Value = serde_json::from_str(&snip_body).unwrap();
        assert!(snip_json["windows_firewall_cmd"].as_str().unwrap().contains("47820"));

        let (code, fs_body) = http_request(
            addr,
            "GET",
            &format!("/api/fs/list?path={}", src_dir.to_string_lossy()),
            None,
        )
        .await;
        assert_eq!(code, 200);
        assert!(fs_body.contains("hello.txt"));

        // Start receiver on ephemeral port 0
        let recv_req = serde_json::json!({
            "dest_dir": dst_dir.to_string_lossy(),
            "port": 0,
            "pin": "654321"
        });
        let (code, recv_body) =
            http_request(addr, "POST", "/api/receive/start", Some(&recv_req.to_string())).await;
        assert_eq!(code, 200);
        let recv_json: serde_json::Value = serde_json::from_str(&recv_body).unwrap();
        assert_eq!(recv_json["listening"], true);
        let recv_port = recv_json["port"].as_u64().unwrap();

        // Trigger send via POST /api/send
        let send_req = serde_json::json!({
            "paths": [sample_file.to_string_lossy()],
            "target": format!("127.0.0.1:{recv_port}"),
            "pin": "654321",
            "streams": 2,
            "compression": "auto"
        });
        let (code, send_body) =
            http_request(addr, "POST", "/api/send", Some(&send_req.to_string())).await;
        assert_eq!(code, 202);
        let send_json: serde_json::Value = serde_json::from_str(&send_body).unwrap();
        let tid = send_json["transfer_id"].as_str().unwrap().to_string();

        // Poll /api/transfers until completed
        let mut completed = false;
        for _ in 0..250 {
            let (c, tbody) = http_request(addr, "GET", "/api/transfers", None).await;
            assert_eq!(c, 200);
            let tj: serde_json::Value = serde_json::from_str(&tbody).unwrap();
            if let Some(found) = tj["transfers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|t| t["id"] == tid)
            {
                if found["state"] == "completed" {
                    completed = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        assert!(completed, "transfer should reach completed state");
        assert_eq!(
            std::fs::read(dst_dir.join("hello.txt")).unwrap(),
            b"CableBeam E2E Web UI Transfer Payload"
        );

        let (code, stop_body) = http_request(addr, "POST", "/api/receive/stop", Some("{}")).await;
        assert_eq!(code, 200);
        let stop_json: serde_json::Value = serde_json::from_str(&stop_body).unwrap();
        assert_eq!(stop_json["listening"], false);

        srv.abort();
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
