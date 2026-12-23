//! Zero-config UDP peer discovery across local and `169.254.0.0/16` link-local networks,
//! combined with USB Host-to-Host bridge detection from `cablebeam-usb`.

use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{Arc, RwLock},
    time::Duration,
};

use cablebeam_usb::{
    bridge::{find_bridge_devices, UsbBridgeInfo},
    doctor::{classify_interface_name, run_doctor, LinkKind, NetworkLinkInfo},
};
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::{net::UdpSocket, sync::watch};
use tracing::{debug, trace, warn};

/// Default TCP+TLS 1.3 data & control listener port.
pub const DEFAULT_TRANSFER_PORT: u16 = 47820;

/// Default UDP beacon discovery port.
pub const DEFAULT_DISCOVERY_PORT: u16 = 47821;

/// Magic tag embedded in CableBeam discovery UDP datagrams.
pub const BEACON_MAGIC: &str = "CABLEBEAM_BEACON_V1";

/// Default interval between periodic UDP discovery broadcasts.
pub const DEFAULT_BROADCAST_INTERVAL: Duration = Duration::from_millis(1500);

/// Default age after which a silent peer is pruned from the peer table.
pub const DEFAULT_PEER_TTL: Duration = Duration::from_secs(10);

/// Per-interface metadata advertised inside a [`DiscoveryBeacon`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconInterfaceInfo {
    pub interface_name: String,
    pub ip: IpAddr,
    pub link_kind: LinkKind,
    pub theoretical_mbps: u64,
}

/// JSON-serialized UDP datagram periodically broadcast by [`DiscoveryService`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryBeacon {
    pub magic: String,
    pub peer_id: String,
    pub device_name: String,
    pub os: String,
    pub tcp_port: u16,
    pub interfaces: Vec<BeaconInterfaceInfo>,
    pub capabilities: Vec<String>,
}

/// A discovered CableBeam peer reachable over a specific local/direct IP link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredPeer {
    pub peer_id: String,
    pub device_name: String,
    pub os: String,
    pub ip: IpAddr,
    pub port: u16,
    pub interface_name: String,
    pub link_kind: LinkKind,
    pub theoretical_mbps: u64,
    pub last_seen: DateTime<Utc>,
}

/// Configuration for [`DiscoveryService`].
#[derive(Debug, Clone)]
pub struct DiscoveryConfig {
    pub peer_id: String,
    pub device_name: String,
    pub tcp_port: u16,
    pub discovery_port: u16,
    pub broadcast_interval: Duration,
    pub peer_ttl: Duration,
    pub capabilities: Vec<String>,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            peer_id: random_peer_id(),
            device_name: default_device_name(),
            tcp_port: DEFAULT_TRANSFER_PORT,
            discovery_port: DEFAULT_DISCOVERY_PORT,
            broadcast_interval: DEFAULT_BROADCAST_INTERVAL,
            peer_ttl: DEFAULT_PEER_TTL,
            capabilities: vec![
                "tls13".to_string(),
                "zstd".to_string(),
                "blake3".to_string(),
                "multistream".to_string(),
                "usb-bulk".to_string(),
            ],
        }
    }
}

/// Background UDP discovery broadcaster and listener.
pub struct DiscoveryService {
    config: DiscoveryConfig,
    local_addr: SocketAddr,
    peers: Arc<RwLock<HashMap<(String, IpAddr), DiscoveredPeer>>>,
    shutdown_tx: watch::Sender<bool>,
}

impl DiscoveryService {
    /// Start the discovery service bound to `0.0.0.0:<discovery_port>`.
    pub fn start(config: DiscoveryConfig) -> io::Result<Self> {
        let bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, config.discovery_port));
        let socket = create_broadcast_udp_socket(bind_addr)?;
        let udp = Arc::new(UdpSocket::from_std(socket)?);
        let local_addr = udp.local_addr()?;

        let peers = Arc::new(RwLock::new(HashMap::new()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        spawn_discovery_tasks(
            config.clone(),
            Arc::clone(&udp),
            Arc::clone(&peers),
            shutdown_rx,
        );

        Ok(Self {
            config,
            local_addr,
            peers,
            shutdown_tx,
        })
    }

    /// Actual bound UDP socket address (useful when `discovery_port == 0` in tests).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Local ephemeral `peer_id` used to filter out self-broadcasts.
    pub fn peer_id(&self) -> &str {
        &self.config.peer_id
    }

    /// Build a [`DiscoveryBeacon`] reflecting current local interfaces and capabilities.
    pub fn local_beacon(&self) -> DiscoveryBeacon {
        build_local_beacon(&self.config)
    }

    /// Prune stale peers (> `peer_ttl`) and return active peers sorted by fastest link first.
    pub fn list_peers(&self) -> Vec<DiscoveredPeer> {
        let now = Utc::now();
        let ttl_chrono = chrono::Duration::from_std(self.config.peer_ttl)
            .unwrap_or_else(|_| chrono::Duration::seconds(10));

        let mut list = {
            let Ok(mut guard) = self.peers.write() else {
                return Vec::new();
            };
            guard.retain(|_, peer| now.signed_duration_since(peer.last_seen) <= ttl_chrono);
            guard.values().cloned().collect::<Vec<_>>()
        };

        sort_peers(&mut list);
        list
    }

    /// Enumerate directly connected USB Host-to-Host bridge devices (e.g. PL27A1, PL25A1).
    pub fn list_usb_bridges(&self) -> Vec<UsbBridgeInfo> {
        find_bridge_devices()
    }

    /// Signal the background broadcast and listener tasks to stop.
    pub fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for DiscoveryService {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Sort [`DiscoveredPeer`] entries by fastest link category first, then highest
/// theoretical bandwidth (Mbps), then device name and IP.
pub fn sort_peers(peers: &mut [DiscoveredPeer]) {
    peers.sort_by(|a, b| {
        b.link_kind
            .priority_rank()
            .cmp(&a.link_kind.priority_rank())
            .then_with(|| b.theoretical_mbps.cmp(&a.theoretical_mbps))
            .then_with(|| a.device_name.cmp(&b.device_name))
            .then_with(|| a.ip.to_string().cmp(&b.ip.to_string()))
    });
}

/// Build a [`DiscoveryBeacon`] from the host's current non-loopback interfaces.
pub fn build_local_beacon(config: &DiscoveryConfig) -> DiscoveryBeacon {
    let report = run_doctor();
    let interfaces = report
        .network_links
        .into_iter()
        .filter(|l| !l.is_loopback && l.kind != LinkKind::Loopback)
        .filter(|l| !matches!(l.oper_state.as_deref(), Some("down")))
        .map(|l| {
            let mbps = l
                .speed_mbps
                .or_else(|| l.kind.default_theoretical_mbps())
                .unwrap_or(100) as u64;
            BeaconInterfaceInfo {
                interface_name: l.name,
                ip: l.ip,
                link_kind: l.kind,
                theoretical_mbps: mbps,
            }
        })
        .collect();

    DiscoveryBeacon {
        magic: BEACON_MAGIC.to_string(),
        peer_id: config.peer_id.clone(),
        device_name: config.device_name.clone(),
        os: std::env::consts::OS.to_string(),
        tcp_port: config.tcp_port,
        interfaces,
        capabilities: config.capabilities.clone(),
    }
}

/// Classify an incoming [`DiscoveryBeacon`] against `src_ip` and local interface metadata.
pub fn classify_peer_from_beacon(
    beacon: &DiscoveryBeacon,
    src_ip: IpAddr,
    local_links: &[NetworkLinkInfo],
    now: DateTime<Utc>,
) -> DiscoveredPeer {
    let remote_iface = beacon.interfaces.iter().find(|i| i.ip == src_ip);

    // Match local receiving interface by longest matching subnet prefix (tie-breaking on remote link_kind)
    let local_match =
        find_matching_local_interface(src_ip, remote_iface.map(|r| r.link_kind), local_links);

    let local_kind = local_match.map(|l| l.kind);
    let remote_kind = remote_iface.map(|r| r.link_kind);

    let link_kind = match (local_kind, remote_kind) {
        (Some(lk), Some(rk)) => {
            if lk.priority_rank() >= rk.priority_rank() {
                lk
            } else {
                rk
            }
        }
        (Some(lk), None) => lk,
        (None, Some(rk)) => rk,
        (None, None) => classify_interface_name("unknown", src_ip, None, None, false),
    };

    let interface_name = local_match
        .map(|l| l.name.clone())
        .or_else(|| remote_iface.map(|r| r.interface_name.clone()))
        .unwrap_or_else(|| "network".to_string());

    let local_mbps = local_match
        .and_then(|l| l.speed_mbps.or_else(|| l.kind.default_theoretical_mbps()))
        .map(u64::from);
    let remote_mbps = remote_iface.map(|r| r.theoretical_mbps);

    let theoretical_mbps = match (local_mbps, remote_mbps) {
        (Some(l), Some(r)) => l.min(r),
        (Some(l), None) => l,
        (None, Some(r)) => r,
        (None, None) => u64::from(link_kind.default_theoretical_mbps().unwrap_or(100)),
    };

    DiscoveredPeer {
        peer_id: beacon.peer_id.clone(),
        device_name: beacon.device_name.clone(),
        os: beacon.os.clone(),
        ip: src_ip,
        port: beacon.tcp_port,
        interface_name,
        link_kind,
        theoretical_mbps,
        last_seen: now,
    }
}

fn find_matching_local_interface(
    src_ip: IpAddr,
    remote_kind: Option<LinkKind>,
    local_links: &[NetworkLinkInfo],
) -> Option<&NetworkLinkInfo> {
    match src_ip {
        IpAddr::V4(src_v4) => {
            let mut candidates: Vec<&NetworkLinkInfo> = local_links
                .iter()
                .filter(|l| {
                    if let IpAddr::V4(local_v4) = l.ip {
                        if l.is_loopback {
                            return false;
                        }
                        let mask = prefix_to_mask_v4(l.prefix_len);
                        (u32::from(local_v4) & mask) == (u32::from(src_v4) & mask)
                    } else {
                        false
                    }
                })
                .collect();

            candidates.sort_by(|a, b| {
                b.prefix_len
                    .cmp(&a.prefix_len)
                    .then_with(|| {
                        let a_match = remote_kind == Some(a.kind);
                        let b_match = remote_kind == Some(b.kind);
                        b_match.cmp(&a_match)
                    })
                    .then_with(|| b.kind.priority_rank().cmp(&a.kind.priority_rank()))
            });

            if let Some(best) = candidates.into_iter().next() {
                return Some(best);
            }
            if src_v4.is_link_local() {
                return local_links.iter().find(|l| l.is_ipv4_link_local);
            }
            None
        }
        IpAddr::V6(src_v6) => local_links.iter().find(|l| {
            if let IpAddr::V6(local_v6) = l.ip {
                !l.is_loopback
                    && (local_v6 == src_v6
                        || (l.is_link_local && src_v6.is_unicast_link_local()))
            } else {
                false
            }
        }),
    }
}

const fn prefix_to_mask_v4(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

/// Collect all non-loopback IPv4 broadcast targets (including `169.254.255.255` and `255.255.255.255`).
pub fn collect_broadcast_targets(discovery_port: u16) -> Vec<SocketAddr> {
    let mut addrs = HashSet::new();
    let mut has_link_local = false;

    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            if iface.is_loopback() {
                continue;
            }
            if let if_addrs::IfAddr::V4(v4) = iface.addr {
                if v4.ip.is_link_local() {
                    has_link_local = true;
                }
                if let Some(bcast) = v4.broadcast {
                    addrs.insert(bcast);
                } else {
                    let mask = u32::from(v4.netmask);
                    let ip_u32 = u32::from(v4.ip);
                    let bcast = Ipv4Addr::from((ip_u32 & mask) | !mask);
                    addrs.insert(bcast);
                }
            }
        }
    }

    if has_link_local {
        addrs.insert(Ipv4Addr::new(169, 254, 255, 255));
    }
    addrs.insert(Ipv4Addr::BROADCAST);

    addrs
        .into_iter()
        .map(|ip| SocketAddr::V4(SocketAddrV4::new(ip, discovery_port)))
        .collect()
}

fn create_broadcast_udp_socket(bind_addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let domain = match bind_addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    sock.set_broadcast(true)?;
    sock.set_nonblocking(true)?;
    sock.bind(&bind_addr.into())?;
    Ok(sock.into())
}

fn spawn_discovery_tasks(
    config: DiscoveryConfig,
    udp: Arc<UdpSocket>,
    peers: Arc<RwLock<HashMap<(String, IpAddr), DiscoveredPeer>>>,
    shutdown_rx: watch::Receiver<bool>,
) {
    // Broadcaster loop
    let bcast_udp = Arc::clone(&udp);
    let bcast_cfg = config.clone();
    let mut bcast_shutdown = shutdown_rx.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(bcast_cfg.broadcast_interval);
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    let beacon = build_local_beacon(&bcast_cfg);
                    let Ok(payload) = serde_json::to_vec(&beacon) else {
                        continue;
                    };
                    let targets = collect_broadcast_targets(bcast_cfg.discovery_port);
                    for target in targets {
                        if let Err(err) = bcast_udp.send_to(&payload, target).await {
                            trace!(%target, %err, "discovery beacon send_to failed");
                        }
                    }
                }
                res = bcast_shutdown.changed() => {
                    if res.is_err() || *bcast_shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    });

    // Listener + prune loop
    let listen_udp = udp;
    let self_peer_id = config.peer_id;
    let peer_ttl = config.peer_ttl;
    let mut listen_shutdown = shutdown_rx;
    tokio::spawn(async move {
        let mut buf = vec![0u8; 8192];
        let mut prune_tick = tokio::time::interval(Duration::from_secs(2));
        loop {
            tokio::select! {
                recv_res = listen_udp.recv_from(&mut buf) => {
                    let Ok((len, src_addr)) = recv_res else {
                        break;
                    };
                    let Ok(beacon) = serde_json::from_slice::<DiscoveryBeacon>(&buf[..len]) else {
                        continue;
                    };
                    if beacon.magic != BEACON_MAGIC || beacon.peer_id == self_peer_id {
                        continue;
                    }

                    // Classify against current local interfaces (offload syscalls if heavy, though fast)
                    let report = run_doctor();
                    let peer = classify_peer_from_beacon(
                        &beacon,
                        src_addr.ip(),
                        &report.network_links,
                        Utc::now(),
                    );
                    debug!(
                        peer_id = %peer.peer_id,
                        device_name = %peer.device_name,
                        ip = %peer.ip,
                        link_kind = ?peer.link_kind,
                        "discovered CableBeam peer"
                    );
                    if let Ok(mut guard) = peers.write() {
                        guard.insert((peer.peer_id.clone(), peer.ip), peer);
                    }
                }
                _ = prune_tick.tick() => {
                    let now = Utc::now();
                    let ttl_chrono = chrono::Duration::from_std(peer_ttl)
                        .unwrap_or_else(|_| chrono::Duration::seconds(10));
                    if let Ok(mut guard) = peers.write() {
                        guard.retain(|_, peer| now.signed_duration_since(peer.last_seen) <= ttl_chrono);
                    }
                }
                res = listen_shutdown.changed() => {
                    if res.is_err() || *listen_shutdown.borrow() {
                        break;
                    }
                }
            }
        }
        warn!("discovery listener task exiting");
    });
}

fn random_peer_id() -> String {
    let mut bytes = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn default_device_name() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "cablebeam-host".to_string())
}
