use std::{
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use anyhow::{bail, Context, Result};
use cablebeam_core::{
    CompressionMode, TransferConfig, TransferProgress, TransferState, DEFAULT_CHUNK_SIZE,
};
use cablebeam_transport::{
    discovery::{DiscoveryConfig, DiscoveryService, DEFAULT_DISCOVERY_PORT, DEFAULT_TRANSFER_PORT},
    estimate_link_for_peer,
    net::{
        receive_over_usb_bridge, send_over_links_with_cancel, send_over_usb_bridge,
        ReceiveEvent, ReceiveServer,
    },
    PeerLink,
};
use cablebeam_usb::{
    device_mode::{
        device_mode_status, start_device_mode, stop_device_mode, GadgetStatus,
    },
    doctor::{run_doctor, DoctorReport, LinkKind, ReadinessStatus},
    gadget_linux::{
        generate_gadget_script_for_udc, generate_udev_rules, list_udc_controllers, GadgetMode,
    },
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use rand::Rng;
use tokio::sync::watch;

use crate::fs_browser::user_home_dir;

#[derive(Debug, Parser)]
#[command(
    name = "cablebeam",
    version,
    about = "CableBeam — High-Speed Direct USB4 / USB Bridge / LAN File Transfer"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Launch the offline Web UI dashboard and peer discovery service (default)
    Ui(UiArgs),
    /// Send files, folders, or .zip archives to a peer over TCP/TLS 1.3 or USB Bridge
    Send(SendArgs),
    /// Receive files/folders over TCP/TLS 1.3 or USB Bridge
    Receive(ReceiveArgs),
    /// Inspect USB4/Thunderbolt, USB Bridges, UDC controllers, and network interfaces
    Doctor(DoctorArgs),
    /// Print Linux udev rules for non-root USB Host-to-Host bridge access
    SetupUdev,
    /// Print Linux configfs USB-C CDC-NCM / RNDIS gadget setup script
    SetupGadget(SetupGadgetArgs),
    /// Make this PC act as a USB device (like a phone) on a plain USB-C cable
    DeviceMode(DeviceModeArgs),
}

#[derive(Debug, Clone, Args)]
pub struct UiArgs {
    /// Local HTTP bind IP address
    #[arg(long, default_value = "127.0.0.1")]
    pub bind: IpAddr,
    /// Local HTTP/WebSocket port for the Web UI
    #[arg(long, default_value_t = 47822)]
    pub port: u16,
    /// Do not automatically open the Web UI in your browser
    #[arg(long)]
    pub no_open: bool,
    /// Default destination directory for received files
    #[arg(long)]
    pub receive_dir: Option<PathBuf>,
    /// Initial 6-digit pairing PIN for the Web UI receiver
    #[arg(long)]
    pub pin: Option<String>,
}

impl Default for UiArgs {
    fn default() -> Self {
        Self {
            bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 47822,
            no_open: false,
            receive_dir: None,
            pin: None,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliCompression {
    Auto,
    Off,
    Force,
}

impl From<CliCompression> for CompressionMode {
    fn from(value: CliCompression) -> Self {
        match value {
            CliCompression::Auto => CompressionMode::Auto,
            CliCompression::Off => CompressionMode::Off,
            CliCompression::Force => CompressionMode::Force,
        }
    }
}

#[derive(Debug, Clone, Args)]
pub struct SendArgs {
    /// One or more files, folders, or .zip paths to transfer
    #[arg(required = true)]
    pub paths: Vec<PathBuf>,
    /// Target peer: IP, IP:PORT, host:PORT, usb://auto, usb://VID:PID (hex).
    /// Use commas for several links to the same peer, e.g.
    /// "169.254.10.2,169.254.20.2,192.168.1.5:47820"
    #[arg(long = "to", value_name = "TARGET")]
    pub to: String,
    /// 6-digit pairing PIN (prompts interactively if omitted)
    #[arg(long)]
    pub pin: Option<String>,
    /// Number of parallel TLS data streams for TCP transport
    #[arg(long, default_value_t = 4)]
    pub streams: usize,
    /// Zstd compression mode
    #[arg(long, value_enum, default_value_t = CliCompression::Auto)]
    pub compression: CliCompression,
    /// Chunk size in MiB (1..=16)
    #[arg(long, default_value_t = 4)]
    pub chunk_mb: u32,
}

#[derive(Debug, Clone, Args)]
pub struct ReceiveArgs {
    /// Output directory for received files (defaults to ~/Downloads/CableBeam)
    #[arg(long = "out")]
    pub out: Option<PathBuf>,
    /// IP address to bind the TCP receiver listener on
    #[arg(long, default_value = "0.0.0.0")]
    pub bind: IpAddr,
    /// TCP port to listen on
    #[arg(long, default_value_t = DEFAULT_TRANSFER_PORT)]
    pub port: u16,
    /// 6-digit pairing PIN (auto-generates a random PIN if omitted)
    #[arg(long)]
    pub pin: Option<String>,
    /// Exit after completing one incoming transfer
    #[arg(long)]
    pub once: bool,
    /// Receive directly over a raw USB Host-to-Host bridge (e.g. PL27A1)
    #[arg(long)]
    pub usb: bool,
    /// Optional usb://VID:PID or VID:PID filter when using --usb
    #[arg(long)]
    pub usb_target: Option<String>,
    /// Start USB device mode first (Linux PC with a USB device port): this PC
    /// shows itself to the other PC as a USB network adapter, like a phone
    #[arg(long)]
    pub device_mode: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliDeviceAction {
    Start,
    Stop,
    Status,
}

#[derive(Debug, Clone, Args)]
pub struct DeviceModeArgs {
    /// What to do: start, stop, or show status
    #[arg(long, value_enum, default_value_t = CliDeviceAction::Status)]
    pub action: CliDeviceAction,
    /// USB Ethernet mode: ncm (Windows 10/11, Linux, macOS) or rndis (older Windows)
    #[arg(long, value_enum, default_value_t = CliGadgetMode::Ncm)]
    pub mode: CliGadgetMode,
    /// USB device controller name (defaults to the first one found)
    #[arg(long)]
    pub udc: Option<String>,
    /// Fixed IPv4 address for the gadget interface (defaults to 169.254.x.y)
    #[arg(long)]
    pub ip: Option<Ipv4Addr>,
}

#[derive(Debug, Clone, Args)]
pub struct DoctorArgs {
    /// Output raw JSON report
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliGadgetMode {
    Ncm,
    Rndis,
}

#[derive(Debug, Clone, Args)]
pub struct SetupGadgetArgs {
    /// Optional Linux UDC controller name (e.g. dwc3.0.auto)
    #[arg(long)]
    pub udc: Option<String>,
    /// USB Gadget Ethernet function profile
    #[arg(long, value_enum, default_value_t = CliGadgetMode::Ncm)]
    pub mode: CliGadgetMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedTarget {
    Tcp(SocketAddr),
    HostPort(String, u16),
    Usb { vid: Option<u16>, pid: Option<u16> },
}

pub fn parse_target(raw: &str) -> Result<ParsedTarget> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("target cannot be empty");
    }

    if let Some(rest) = trimmed.strip_prefix("usb://") {
        if rest.is_empty() || rest.eq_ignore_ascii_case("auto") {
            return Ok(ParsedTarget::Usb {
                vid: None,
                pid: None,
            });
        }
        let (vid, pid) = parse_vid_pid(rest)?;
        return Ok(ParsedTarget::Usb {
            vid: Some(vid),
            pid: Some(pid),
        });
    }

    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return Ok(ParsedTarget::Tcp(sock));
    }

    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(ParsedTarget::Tcp(SocketAddr::new(ip, DEFAULT_TRANSFER_PORT)));
    }

    // host:port or bare hostname
    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if !host.is_empty() && !host.contains(':') {
            let port: u16 = port_str
                .parse()
                .with_context(|| format!("invalid port in target '{trimmed}'"))?;
            return Ok(ParsedTarget::HostPort(host.to_string(), port));
        }
    }

    Ok(ParsedTarget::HostPort(
        trimmed.to_string(),
        DEFAULT_TRANSFER_PORT,
    ))
}

/// Parse one or more comma-separated targets. A raw `usb://` target cannot be
/// mixed with network targets in the same send.
pub fn parse_targets(raw: &str) -> Result<Vec<ParsedTarget>> {
    let parts: Vec<&str> = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        bail!("target cannot be empty");
    }
    let mut targets = Vec::with_capacity(parts.len());
    for part in parts {
        targets.push(parse_target(part)?);
    }
    let has_usb = targets.iter().any(|t| matches!(t, ParsedTarget::Usb { .. }));
    if has_usb && targets.len() > 1 {
        bail!("usb:// target cannot be combined with network targets; send over USB bridge alone");
    }
    Ok(targets)
}

pub fn parse_vid_pid(raw: &str) -> Result<(u16, u16)> {
    let clean = raw.trim().strip_prefix("usb://").unwrap_or(raw.trim());
    let (v_str, p_str) = clean
        .split_once(':')
        .with_context(|| format!("expected VID:PID hex pair, got '{raw}'"))?;
    let v_hex = v_str
        .trim()
        .strip_prefix("0x")
        .or_else(|| v_str.trim().strip_prefix("0X"))
        .unwrap_or(v_str.trim());
    let p_hex = p_str
        .trim()
        .strip_prefix("0x")
        .or_else(|| p_str.trim().strip_prefix("0X"))
        .unwrap_or(p_str.trim());

    let vid = u16::from_str_radix(v_hex, 16)
        .with_context(|| format!("invalid hex VID in '{raw}'"))?;
    let pid = u16::from_str_radix(p_hex, 16)
        .with_context(|| format!("invalid hex PID in '{raw}'"))?;
    Ok((vid, pid))
}

pub fn default_device_name() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "cablebeam-host".to_string())
}

pub fn default_receive_dir() -> PathBuf {
    if let Some(home) = user_home_dir() {
        let downloads = home.join("Downloads");
        if downloads.is_dir() {
            return downloads.join("CableBeam");
        }
        return home.join("CableBeam-Received");
    }
    PathBuf::from("CableBeam-Received")
}

pub fn generate_random_pin() -> String {
    let n: u32 = rand::thread_rng().gen_range(0..1_000_000);
    format!("{n:06}")
}

pub fn validate_pin(pin: &str) -> Result<String> {
    let p = pin.trim();
    if p.len() != 6 || !p.bytes().all(|b| b.is_ascii_digit()) {
        bail!("pairing PIN must be exactly 6 numeric digits (e.g. 482910)");
    }
    Ok(p.to_string())
}

fn prompt_pin_stdin() -> Result<String> {
    print!("Enter 6-digit pairing PIN: ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    validate_pin(&line)
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes == 0 {
        return "0 B".to_string();
    }
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut val = bytes as f64;
    let mut idx = 0;
    while val >= 1024.0 && idx < UNITS.len() - 1 {
        val /= 1024.0;
        idx += 1;
    }
    if val >= 100.0 || idx == 0 {
        format!("{val:.0} {}", UNITS[idx])
    } else if val >= 10.0 {
        format!("{val:.1} {}", UNITS[idx])
    } else {
        format!("{val:.2} {}", UNITS[idx])
    }
}

fn format_eta(total: u64, done: u64, speed_bps: u64) -> String {
    if speed_bps == 0 || done >= total {
        return "--".to_string();
    }
    let rem = total.saturating_sub(done) / speed_bps;
    if rem < 60 {
        format!("{rem}s")
    } else if rem < 3600 {
        format!("{}m {:02}s", rem / 60, rem % 60)
    } else {
        format!("{}h {:02}m", rem / 3600, (rem % 3600) / 60)
    }
}

fn render_terminal_progress(p: &TransferProgress) {
    let pct = if p.total_bytes > 0 {
        ((p.bytes_transferred.saturating_add(p.bytes_skipped_resumed)) as f64
            / p.total_bytes as f64)
            * 100.0
    } else {
        0.0
    }
    .clamp(0.0, 100.0);

    let mb_s = p.speed_bps as f64 / (1024.0 * 1024.0);
    let gbps = (p.speed_bps as f64 * 8.0) / 1_000_000_000.0;
    let done = p.bytes_transferred.saturating_add(p.bytes_skipped_resumed);
    let eta = format_eta(p.total_bytes, done, p.speed_bps);
    let cur = p
        .current_file
        .as_deref()
        .unwrap_or("")
        .chars()
        .rev()
        .take(32)
        .collect::<String>()
        .chars()
        .rev()
        .collect::<String>();

    print!(
        "\r\x1b[2K[{:?}] {:5.1}% | {} / {} | {:.1} MB/s ({:.2} Gbps) | ETA {} | {}",
        p.state,
        pct,
        format_bytes(done),
        format_bytes(p.total_bytes),
        mb_s,
        gbps,
        eta,
        cur
    );
    let _ = io::stdout().flush();
}

pub async fn run_send(args: SendArgs) -> Result<()> {
    for p in &args.paths {
        if !p.exists() {
            bail!("source path does not exist: {}", p.display());
        }
    }

    let pin = match args.pin {
        Some(p) => validate_pin(&p)?,
        None => prompt_pin_stdin()?,
    };

    let chunk_size = args
        .chunk_mb
        .clamp(1, 16)
        .saturating_mul(1024 * 1024);
    let config = TransferConfig {
        chunk_size: if args.chunk_mb == 4 {
            DEFAULT_CHUNK_SIZE
        } else {
            chunk_size
        },
        max_streams: args.streams.max(1),
        compression: args.compression.into(),
        ..TransferConfig::default()
    };

    let device_name = default_device_name();
    let targets = parse_targets(&args.to)?;

    let (prog_tx, mut prog_rx) = watch::channel::<Option<TransferProgress>>(None);
    let printer = tokio::spawn(async move {
        while prog_rx.changed().await.is_ok() {
            if let Some(p) = prog_rx.borrow().clone() {
                render_terminal_progress(&p);
            }
        }
    });

    let (cancel_tx, cancel_rx) = watch::channel(false);
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let _ = cancel_tx.send(true);
        }
    });

    let result = if let Some(ParsedTarget::Usb { vid, pid }) = targets.first() {
        println!("Connecting to USB Host-to-Host bridge...");
        send_over_usb_bridge(
            *vid,
            *pid,
            &args.paths,
            &pin,
            &device_name,
            config,
            Some(prog_tx),
        )
        .await
    } else {
        let local_links = tokio::task::spawn_blocking(run_doctor)
            .await
            .map(|r| r.network_links)
            .unwrap_or_default();
        let mut links = Vec::new();
        for target in &targets {
            match target {
                ParsedTarget::Tcp(addr) => {
                    let est = estimate_link_for_peer(addr.ip(), &local_links);
                    links.push(PeerLink::new(*addr, est.speed_mbps, est.label));
                }
                ParsedTarget::HostPort(host, port) => {
                    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), *port))
                        .await
                        .with_context(|| format!("failed to resolve '{host}:{port}'"))?
                        .collect();
                    if addrs.is_empty() {
                        bail!("no IP addresses resolved for '{host}:{port}'");
                    }
                    for addr in addrs {
                        let est = estimate_link_for_peer(addr.ip(), &local_links);
                        links.push(PeerLink::new(addr, est.speed_mbps, est.label));
                    }
                }
                ParsedTarget::Usb { .. } => unreachable!("usb target handled above"),
            }
        }
        println!(
            "Sending over {} link(s) at once (TLS 1.3, {} streams total):",
            links.len(),
            config.max_streams
        );
        for link in &links {
            println!(
                "  - {}  [{} Mbps{}]",
                link.addr,
                link.speed_mbps,
                if link.speed_mbps == 0 { ", unknown speed" } else { "" }
            );
        }
        send_over_links_with_cancel(
            &links,
            &args.paths,
            &pin,
            &device_name,
            config,
            Some(prog_tx),
            Some(cancel_rx),
        )
        .await
    };

    printer.abort();
    println!();

    let final_prog = result?;
    let avg_mb_s = final_prog.speed_bps as f64 / (1024.0 * 1024.0);
    println!(
        "Transfer {:?}: {} transferred ({} resumed, {} saved by Zstd) at {:.1} MB/s",
        final_prog.state,
        format_bytes(final_prog.bytes_transferred),
        format_bytes(final_prog.bytes_skipped_resumed),
        format_bytes(final_prog.compressed_saved_bytes),
        avg_mb_s
    );
    if final_prog.state != TransferState::Completed {
        bail!("transfer finished in state {:?}", final_prog.state);
    }
    Ok(())
}

pub async fn run_receive(args: ReceiveArgs) -> Result<()> {
    let dest_dir = args.out.unwrap_or_else(default_receive_dir);
    tokio::fs::create_dir_all(&dest_dir)
        .await
        .with_context(|| format!("failed to create destination directory {}", dest_dir.display()))?;

    let pin = match args.pin {
        Some(p) => validate_pin(&p)?,
        None => generate_random_pin(),
    };

    let device_name = default_device_name();
    let config = TransferConfig::default();

    let mut device_mode_started = false;
    if args.device_mode {
        let report = start_device_mode(None, GadgetMode::CdcNcm, None)
            .map_err(|err| anyhow::anyhow!("USB device mode failed: {err}"))?;
        device_mode_started = true;
        println!(
            "USB device mode: ON (UDC {}, mode {})",
            report.udc,
            gadget_mode_label(report.mode)
        );
        match (&report.interface, report.ip) {
            (Some(iface), Some(ip)) => {
                println!("  This PC looks like a USB network adapter: {iface} = {ip}/16");
                println!("  Connect the USB-C cable to the other PC now.");
            }
            _ => println!(
                "  Gadget is bound; connect the USB-C cable so the interface comes up."
            ),
        }
    }

    println!("============================================================");
    println!("  CableBeam Receiver Ready");
    println!("  Device:      {device_name}");
    println!("  Destination: {}", dest_dir.display());
    println!("  Pairing PIN: {pin}");
    println!("============================================================");

    if args.usb {
        let (vid, pid) = match args.usb_target.as_deref() {
            Some(raw) if !raw.eq_ignore_ascii_case("auto") => {
                let (v, p) = parse_vid_pid(raw)?;
                (Some(v), Some(p))
            }
            _ => (None, None),
        };
        println!("Waiting on USB Host-to-Host bridge...");
        let (prog_tx, mut prog_rx) = watch::channel::<Option<TransferProgress>>(None);
        let printer = tokio::spawn(async move {
            while prog_rx.changed().await.is_ok() {
                if let Some(p) = prog_rx.borrow().clone() {
                    render_terminal_progress(&p);
                }
            }
        });

        let prog = receive_over_usb_bridge(
            vid,
            pid,
            dest_dir,
            pin,
            device_name,
            config,
            Some(prog_tx),
        )
        .await?;
        printer.abort();
        println!("\nUSB receive complete: {} verified.", format_bytes(prog.bytes_transferred));
        return Ok(());
    }

    let listen_addr = SocketAddr::new(args.bind, args.port);
    let server = Arc::new(
        ReceiveServer::bind(listen_addr, dest_dir, pin, device_name.clone(), config).await?,
    );
    let bound_port = server.local_addr().port();

    let discovery_cfg = DiscoveryConfig {
        device_name,
        tcp_port: bound_port,
        discovery_port: DEFAULT_DISCOVERY_PORT,
        ..DiscoveryConfig::default()
    };
    let _discovery = match DiscoveryService::start(discovery_cfg) {
        Ok(d) => Some(d),
        Err(err) => {
            eprintln!("Note: UDP peer discovery unavailable ({err}); direct IP:Port connections still work.");
            None
        }
    };

    let report = tokio::task::spawn_blocking(run_doctor).await.ok();
    if let Some(rep) = report {
        for link in rep.network_links.iter().filter(|l| !l.is_loopback) {
            println!("  Endpoint [{}]: {}:{}", link.kind, link.ip, bound_port);
        }
    }
    println!("Listening on {} (Ctrl+C to stop)...", server.local_addr());

    let mut events = server.subscribe_events();
    let event_logger = tokio::spawn(async move {
        while let Ok(ev) = events.recv().await {
            match ev {
                ReceiveEvent::PeerAuthenticating { remote_addr } => {
                    println!("\nIncoming connection from {remote_addr}...");
                }
                ReceiveEvent::TransferStarted {
                    peer,
                    root_name,
                    total_bytes,
                    total_files,
                    ..
                } => {
                    println!(
                        "Receiving '{}' ({} files, {}) from {} ({})",
                        root_name,
                        total_files,
                        format_bytes(total_bytes),
                        peer.device_name,
                        peer.os
                    );
                }
                ReceiveEvent::Progress(p) => {
                    render_terminal_progress(&p);
                }
                ReceiveEvent::TransferCompleted { progress, .. } => {
                    println!(
                        "\nCompleted: {} received ({} resumed).",
                        format_bytes(progress.bytes_transferred),
                        format_bytes(progress.bytes_skipped_resumed)
                    );
                }
                ReceiveEvent::TransferFailed { error, .. } => {
                    eprintln!("\nTransfer failed: {error}");
                }
                ReceiveEvent::Listening { .. } => {}
            }
        }
    });

    if args.once {
        let prog = server.accept_one(|_, _, _, _| Ok(())).await?;
        tokio::time::sleep(Duration::from_millis(80)).await;
        event_logger.abort();
        if device_mode_started {
            let _ = stop_device_mode();
        }
        if prog.state != TransferState::Completed {
            bail!("receive finished in state {:?}", prog.state);
        }
        return Ok(());
    }

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let _ = shutdown_tx.send(true);
        }
    });

    server.run(|_, _, _, _| Ok(()), shutdown_rx).await?;
    event_logger.abort();
    if device_mode_started {
        let _ = stop_device_mode();
    }
    Ok(())
}

pub async fn run_doctor_cmd(args: DoctorArgs) -> Result<()> {
    let report = tokio::task::spawn_blocking(run_doctor).await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    print_doctor_report(&report);
    Ok(())
}

fn print_doctor_report(r: &DoctorReport) {
    let readiness_str = match r.overall_readiness {
        ReadinessStatus::ReadyHighSpeedUsb => "READY: High-Speed USB4 / USB Gadget",
        ReadinessStatus::ReadyUsbBridge => "READY: USB Host-to-Host Bridge / Direct Ethernet",
        ReadinessStatus::ReadyNetworkFallback => "READY: LAN / Wi-Fi Fallback",
        ReadinessStatus::HostOnlyUsbWarning => "WARNING: Host-Only USB Ports Detected",
    };

    println!("CableBeam Cable & Port Doctor ({} / {})", r.os, r.arch);
    println!("Status: {readiness_str}");
    if let Some(mbps) = r.theoretical_max_mbps {
        println!("Theoretical Max Link Speed: {mbps} Mbps");
    }

    println!("\nRecommendations:");
    for rec in &r.recommendations {
        println!("  - {rec}");
    }

    println!("\nUSB4 / Thunderbolt Domains ({}):", r.thunderbolt_domains.len());
    for d in &r.thunderbolt_domains {
        println!(
            "  * {} | {} | p2p={} | rx={:?} tx={:?}",
            d.sysfs_name,
            d.device_name.as_deref().unwrap_or("--"),
            d.is_p2p_link,
            d.rx_speed,
            d.tx_speed
        );
    }

    println!("\nUSB Host-to-Host Bridges ({}):", r.usb_bridges.len());
    for b in &r.usb_bridges {
        println!(
            "  * {:04x}:{:04x} {} ({}) | speed={:?} Mbps",
            b.vendor_id, b.product_id, b.name, b.chipset, b.speed_mbps
        );
    }

    if !r.udc_controllers.is_empty() {
        println!("\nLinux USB Device Controllers ({}):", r.udc_controllers.len());
        for u in &r.udc_controllers {
            println!(
                "  * {} | state={:?} | max={:?}",
                u.name, u.state, u.max_speed
            );
        }
    }

    println!("\nNetwork Interfaces ({}):", r.network_links.len());
    for n in &r.network_links {
        if n.kind == LinkKind::Loopback {
            continue;
        }
        println!(
            "  * {:<22} {}/{} [{}] speed={:?} Mbps state={:?}",
            n.name, n.ip, n.prefix_len, n.kind, n.speed_mbps, n.oper_state
        );
    }
}

pub fn run_setup_udev() {
    print!("{}", generate_udev_rules());
}

pub fn run_setup_gadget(args: SetupGadgetArgs) {
    let mode = match args.mode {
        CliGadgetMode::Ncm => GadgetMode::CdcNcm,
        CliGadgetMode::Rndis => GadgetMode::Rndis,
    };
    print!(
        "{}",
        generate_gadget_script_for_udc(args.udc.as_deref(), mode)
    );
}

fn gadget_mode_label(mode: GadgetMode) -> &'static str {
    match mode {
        GadgetMode::CdcNcm => "ncm",
        GadgetMode::Rndis => "rndis",
    }
}

fn print_device_mode_status(status: &GadgetStatus) {
    let udcs = list_udc_controllers();
    if status.configured {
        println!("CableBeam USB device mode: configured");
        println!(
            "  Bound UDC:   {}",
            status.bound_udc.as_deref().unwrap_or("(not bound)")
        );
        println!(
            "  Mode:       {}",
            status
                .mode
                .map(gadget_mode_label)
                .unwrap_or("(none)")
        );
        println!(
            "  Interface:  {}",
            status.interface.as_deref().unwrap_or("(not up yet)")
        );
    } else {
        println!("CableBeam USB device mode: off");
    }
    if udcs.is_empty() {
        println!("USB device controllers (UDC): none found");
        println!("  This PC can only act as a USB host. A plain USB-C cable between two");
        println!("  host-only PCs cannot carry data. Use USB4/Thunderbolt, a bridge cable,");
        println!("  USB-to-Ethernet adapters, or Wi-Fi/LAN.");
    } else {
        println!("USB device controllers (UDC):");
        for u in &udcs {
            println!(
                "  * {} (state={}, max={})",
                u.name,
                u.state.as_deref().unwrap_or("--"),
                u.max_speed.as_deref().unwrap_or("--")
            );
        }
    }
}

pub fn run_device_mode_cmd(args: DeviceModeArgs) -> Result<()> {
    let mode = match args.mode {
        CliGadgetMode::Ncm => GadgetMode::CdcNcm,
        CliGadgetMode::Rndis => GadgetMode::Rndis,
    };
    match args.action {
        CliDeviceAction::Status => {
            print_device_mode_status(&device_mode_status());
            Ok(())
        }
        CliDeviceAction::Stop => {
            stop_device_mode().map_err(|err| anyhow::anyhow!("{err}"))?;
            println!("CableBeam USB device mode stopped.");
            Ok(())
        }
        CliDeviceAction::Start => {
            let report = start_device_mode(args.udc.as_deref(), mode, args.ip)
                .map_err(|err| anyhow::anyhow!("{err}"))?;
            println!("CableBeam USB device mode: ON");
            println!("  Bound UDC:   {}", report.udc);
            println!("  Mode:        {}", gadget_mode_label(report.mode));
            match (&report.interface, report.ip) {
                (Some(iface), Some(ip)) => {
                    println!("  Interface:   {iface} = {ip}/16");
                    println!("Connect the USB-C cable to the other PC now.");
                    println!("That PC will see a new USB network adapter; CableBeam finds it.");
                }
                _ => println!(
                    "  Gadget is bound. Connect the USB-C cable so the interface comes up."
                ),
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn parses_targets_correctly() {
        assert_eq!(
            parse_target("169.254.10.2:47820").unwrap(),
            ParsedTarget::Tcp("169.254.10.2:47820".parse().unwrap())
        );
        assert_eq!(
            parse_target("192.168.1.44").unwrap(),
            ParsedTarget::Tcp(SocketAddr::new(
                "192.168.1.44".parse().unwrap(),
                DEFAULT_TRANSFER_PORT
            ))
        );
        assert_eq!(
            parse_target("usb://auto").unwrap(),
            ParsedTarget::Usb {
                vid: None,
                pid: None
            }
        );
        assert_eq!(
            parse_target("usb://067b:27a1").unwrap(),
            ParsedTarget::Usb {
                vid: Some(0x067b),
                pid: Some(0x27a1)
            }
        );
        assert_eq!(
            parse_target("steamdeck.local:50000").unwrap(),
            ParsedTarget::HostPort("steamdeck.local".to_string(), 50000)
        );
    }

    #[test]
    fn parses_multiple_links_and_rejects_usb_mix() {
        let targets = parse_targets("169.254.10.2, 169.254.20.2,192.168.1.5:47820").unwrap();
        assert_eq!(targets.len(), 3);
        assert_eq!(
            targets[0],
            ParsedTarget::Tcp(SocketAddr::new(
                "169.254.10.2".parse().unwrap(),
                DEFAULT_TRANSFER_PORT
            ))
        );
        assert_eq!(
            targets[2],
            ParsedTarget::Tcp("192.168.1.5:47820".parse().unwrap())
        );
        assert_eq!(parse_targets("usb://auto").unwrap().len(), 1);
        assert!(parse_targets("usb://auto,192.168.1.5").is_err());
        assert!(parse_targets("  ").is_err());
    }

    #[test]
    fn generates_valid_six_digit_pins() {
        for _ in 0..25 {
            let p = generate_random_pin();
            assert_eq!(p.len(), 6);
            assert!(p.bytes().all(|b| b.is_ascii_digit()));
            assert!(validate_pin(&p).is_ok());
        }
        assert!(validate_pin("12345").is_err());
        assert!(validate_pin("12ab56").is_err());
    }

    #[test]
    fn clap_parses_all_subcommands() {
        let cli_default = Cli::try_parse_from(["cablebeam"]).unwrap();
        assert!(cli_default.command.is_none());

        let cli_send = Cli::try_parse_from([
            "cablebeam",
            "send",
            "/tmp/game",
            "--to",
            "169.254.1.2:47820",
            "--pin",
            "123456",
            "--streams",
            "8",
            "--compression",
            "off",
        ])
        .unwrap();
        assert!(matches!(cli_send.command, Some(Commands::Send(_))));

        let cli_recv = Cli::try_parse_from([
            "cablebeam",
            "receive",
            "--out",
            "/tmp/out",
            "--port",
            "47820",
            "--once",
        ])
        .unwrap();
        assert!(matches!(cli_recv.command, Some(Commands::Receive(_))));

        let cli_doc = Cli::try_parse_from(["cablebeam", "doctor", "--json"]).unwrap();
        assert!(matches!(cli_doc.command, Some(Commands::Doctor(_))));
    }
}
