//! Cross-platform hardware, USB, Thunderbolt/USB4, and network link diagnostics.
//!
//! [`run_doctor`] inspects network interfaces, USB controllers/devices, USB
//! Host-to-Host bridges, Linux USB Device Controllers (UDC), and Thunderbolt/USB4
//! domains to produce an honest, actionable [`DoctorReport`].

use std::{fmt, net::IpAddr};

use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::{
    bridge::{find_bridge_devices, lookup_known_bridge, nusb_speed_to_mbps, UsbBridgeInfo},
    gadget_linux::{list_udc_controllers, UdcDeviceInfo},
};

/// Classification of a detected transport / network link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkKind {
    /// USB4 / Thunderbolt 3/4 P2P IP networking (`thunderbolt_net` / Thunderbolt Networking).
    Usb4Thunderbolt,
    /// USB Device / Gadget networking (CDC-NCM, RNDIS, CDC-ECM over UDC).
    UsbGadget,
    /// Dedicated USB Host-to-Host bridge chip (PL27A1, PL25A1, GL620A, etc.).
    UsbBridge,
    /// Direct / link-local (`169.254.x.x`) Ethernet or USB-to-Ethernet adapter.
    DirectEthernet,
    /// Standard LAN Ethernet or Wi-Fi network.
    LanWifi,
    /// Host loopback (`127.0.0.1` / `::1`).
    Loopback,
}

impl LinkKind {
    /// Priority rank for choosing the fastest physical link (higher is better).
    pub const fn priority_rank(self) -> u8 {
        match self {
            LinkKind::Usb4Thunderbolt => 5,
            LinkKind::UsbGadget => 4,
            LinkKind::UsbBridge => 3,
            LinkKind::DirectEthernet => 2,
            LinkKind::LanWifi => 1,
            LinkKind::Loopback => 0,
        }
    }

    /// Default theoretical link bandwidth in Mbps when the OS does not expose link speed.
    pub const fn default_theoretical_mbps(self) -> Option<u32> {
        match self {
            LinkKind::Usb4Thunderbolt => Some(20_000),
            LinkKind::UsbGadget => Some(5_000),
            LinkKind::UsbBridge => Some(5_000),
            LinkKind::DirectEthernet => Some(1_000),
            LinkKind::LanWifi => Some(1_000),
            LinkKind::Loopback => None,
        }
    }
}

impl fmt::Display for LinkKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LinkKind::Usb4Thunderbolt => write!(f, "USB4 / Thunderbolt P2P"),
            LinkKind::UsbGadget => write!(f, "USB Gadget (CDC-NCM / RNDIS)"),
            LinkKind::UsbBridge => write!(f, "USB Host-to-Host Bridge"),
            LinkKind::DirectEthernet => write!(f, "Direct Ethernet / USB-NIC"),
            LinkKind::LanWifi => write!(f, "LAN / Wi-Fi"),
            LinkKind::Loopback => write!(f, "Loopback"),
        }
    }
}

/// Information about a local network interface and its classified link kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkLinkInfo {
    /// OS interface name (friendly adapter name on Windows, kernel ifname on Linux).
    pub name: String,
    /// Assigned IP address.
    pub ip: IpAddr,
    /// Subnet prefix length (CIDR).
    pub prefix_len: u8,
    /// True if IPv4 address.
    pub is_ipv4: bool,
    /// True if link-local (`169.254.0.0/16` or `fe80::/10`).
    pub is_link_local: bool,
    /// True if IPv4 APIPA link-local (`169.254.x.x`), preferred for zero-config direct links.
    pub is_ipv4_link_local: bool,
    /// True if loopback address.
    pub is_loopback: bool,
    /// Classified physical/logical link category.
    pub kind: LinkKind,
    /// Link speed reported by the OS in Mbps (Linux `/sys/class/net/<iface>/speed`).
    pub speed_mbps: Option<u32>,
    /// Operational state (`up`, `down`, `unknown`) if reported by OS.
    pub oper_state: Option<String>,
    /// Kernel network driver name (Linux `/sys/class/net/<iface>/device/driver`).
    pub driver: Option<String>,
    /// Device modalias (Linux `/sys/class/net/<iface>/device/modalias`).
    pub modalias: Option<String>,
    /// Windows adapter GUID (Windows only).
    pub adapter_guid: Option<String>,
}

/// Functional category of an enumerated USB device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsbDeviceCategory {
    /// Supported USB Host-to-Host bridge cable.
    HostToHostBridge,
    /// Linux / CableBeam USB Gadget device.
    UsbGadget,
    /// USB-to-Ethernet adapter (ASIX, Realtek, TP-Link, CDC-ECM/NCM/RNDIS).
    UsbEthernetAdapter,
    /// USB Hub.
    Hub,
    /// Standard host-attached USB peripheral (storage, HID, audio, etc.).
    StandardPeripheral,
}

/// Summary information for an enumerated USB device from `nusb::list_devices()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbDeviceInfo {
    /// USB bus number.
    pub bus_number: u8,
    /// USB device address.
    pub device_address: u8,
    /// USB Vendor ID (`idVendor`).
    pub vendor_id: u16,
    /// USB Product ID (`idProduct`).
    pub product_id: u16,
    /// USB Device Class (`bDeviceClass`).
    pub class: u8,
    /// USB Device SubClass (`bDeviceSubClass`).
    pub subclass: u8,
    /// USB Device Protocol (`bDeviceProtocol`).
    pub protocol: u8,
    /// Negotiated USB speed in Mbps.
    pub speed_mbps: Option<u32>,
    /// Manufacturer string descriptor (when available without device I/O).
    pub manufacturer: Option<String>,
    /// Product string descriptor (when available without device I/O).
    pub product: Option<String>,
    /// Serial number string descriptor (when available without device I/O).
    pub serial_number: Option<String>,
    /// OS driver bound to this device (Windows only).
    pub driver: Option<String>,
    /// True if recognized as a CableBeam-supported Host-to-Host bridge or gadget.
    pub is_bridge: bool,
    /// Matched bridge chipset name, if `is_bridge` is true.
    pub bridge_chipset: Option<String>,
    /// True if identified as a USB-to-Ethernet adapter.
    pub is_usb_ethernet: bool,
    /// Matched USB-to-Ethernet vendor name, if applicable.
    pub usb_ethernet_vendor: Option<String>,
    /// High-level USB device category.
    pub category: UsbDeviceCategory,
}

/// Information about a Thunderbolt / USB4 domain or connected router/XDomain link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThunderboltDomainInfo {
    /// Sysfs device/domain identifier (e.g., `domain0`, `0-1`) or Windows adapter label.
    pub sysfs_name: String,
    /// Device name reported by Thunderbolt subsystem.
    pub device_name: Option<String>,
    /// Vendor name reported by Thunderbolt subsystem.
    pub vendor_name: Option<String>,
    /// Domain security level (`none`, `user`, `secure`, `dponly`, `nopcie`).
    pub security: Option<String>,
    /// Whether the device/link is authorized by the OS.
    pub authorized: Option<bool>,
    /// Generation (e.g., 3 for Thunderbolt 3, 4 for USB4 / Thunderbolt 4).
    pub generation: Option<u32>,
    /// Receive lane speed string (e.g., `20.0 Gb/s`).
    pub rx_speed: Option<String>,
    /// Transmit lane speed string (e.g., `20.0 Gb/s`).
    pub tx_speed: Option<String>,
    /// True if this entry represents an active P2P/XDomain host-to-host link.
    pub is_p2p_link: bool,
}

/// Overall link readiness diagnosis for CableBeam transfers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadinessStatus {
    /// Active USB4/Thunderbolt P2P link or active USB Gadget (CDC-NCM/RNDIS) link detected.
    ReadyHighSpeedUsb,
    /// Known USB Host-to-Host bridge chip (PL27A1/PL25A1/etc.) or direct USB-Ethernet link detected.
    ReadyUsbBridge,
    /// No direct USB link active, but LAN / Gigabit Ethernet / Wi-Fi is available for fallback.
    ReadyNetworkFallback,
    /// Only standard host-only USB ports / loopback detected; direct passive USB-A/C host-to-host cable cannot link two hosts directly.
    HostOnlyUsbWarning,
}

/// Complete cross-platform diagnostic report produced by [`run_doctor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    /// Operating system identifier (`linux`, `windows`, etc.).
    pub os: String,
    /// CPU architecture (`x86_64`, `aarch64`, etc.).
    pub arch: String,
    /// Overall CableBeam transport readiness assessment.
    pub overall_readiness: ReadinessStatus,
    /// Best estimated theoretical physical link bandwidth in Mbps across active links/bridges.
    pub theoretical_max_mbps: Option<u32>,
    /// Enumerated IP network interfaces and link classifications.
    pub network_links: Vec<NetworkLinkInfo>,
    /// Enumerated USB devices via `nusb`.
    pub usb_devices: Vec<UsbDeviceInfo>,
    /// Recognized USB Host-to-Host bridge devices ready for raw bulk or bridge transport.
    pub usb_bridges: Vec<UsbBridgeInfo>,
    /// Detected Thunderbolt / USB4 domains and P2P links.
    pub thunderbolt_domains: Vec<ThunderboltDomainInfo>,
    /// Available Linux USB Device Controllers (`/sys/class/udc/*`).
    pub udc_controllers: Vec<UdcDeviceInfo>,
    /// Actionable, honest hardware & setup recommendations.
    pub recommendations: Vec<String>,
}

/// Look up a well-known USB-to-Ethernet adapter vendor name by `idVendor`.
pub fn lookup_usb_ethernet_vendor(vendor_id: u16) -> Option<&'static str> {
    match vendor_id {
        0x0b95 => Some("ASIX Electronics (AX88179/AX88772)"),
        0x0bda => Some("Realtek Semiconductor (RTL8153/RTL8156)"),
        0x2357 => Some("TP-Link (USB Ethernet)"),
        0x05ac => Some("Apple (USB Ethernet)"),
        0x17ef => Some("Lenovo (USB Ethernet)"),
        0x04e8 => Some("Samsung (USB Ethernet/RNDIS)"),
        0x07a6 => Some("ADMtek (USB Ethernet)"),
        0x0fe6 => Some("Kontron / Davicom (DM9601)"),
        0x0a46 => Some("Davicom Semiconductor"),
        0x2001 => Some("D-Link (USB Ethernet)"),
        0x0b05 => Some("ASUSTek (USB Ethernet)"),
        _ => None,
    }
}

/// Classify a network interface into a [`LinkKind`] using its name, IP address,
/// and optional OS-specific driver/modalias metadata.
pub fn classify_interface_name(
    name: &str,
    ip: IpAddr,
    driver: Option<&str>,
    modalias: Option<&str>,
    is_wireless: bool,
) -> LinkKind {
    let lower_name = name.to_ascii_lowercase();
    let lower_drv = driver.unwrap_or_default().to_ascii_lowercase();
    let lower_mod = modalias.unwrap_or_default().to_ascii_lowercase();

    if ip.is_loopback() || lower_name == "lo" || lower_name.contains("loopback") {
        return LinkKind::Loopback;
    }

    // USB4 / Thunderbolt P2P IP interfaces
    if lower_name.contains("thunderbolt")
        || lower_name.contains("usb4")
        || lower_drv.contains("thunderbolt")
        || lower_mod.starts_with("thunderbolt:")
    {
        return LinkKind::Usb4Thunderbolt;
    }

    // Dedicated USB Host-to-Host network bridge drivers (Linux usbnet family)
    if matches!(
        lower_drv.as_str(),
        "plusb" | "gl620a" | "net1080" | "zaurus"
    ) {
        return LinkKind::UsbBridge;
    }

    // USB Gadget / CDC-NCM / RNDIS interfaces
    if lower_name.starts_with("usb")
        || lower_name.contains("rndis")
        || lower_name.contains("remote ndis")
        || lower_name.contains("ncm")
        || lower_name.contains("usb gadget")
        || matches!(
            lower_drv.as_str(),
            "cdc_ncm" | "rndis_host" | "g_ether" | "cdc_eem"
        )
    {
        return LinkKind::UsbGadget;
    }

    // Wi-Fi interfaces
    if is_wireless
        || lower_name.starts_with("wl")
        || lower_name.contains("wi-fi")
        || lower_name.contains("wifi")
        || lower_name.contains("wlan")
        || lower_name.contains("wireless")
    {
        return LinkKind::LanWifi;
    }

    let is_ipv4_ll = matches!(ip, IpAddr::V4(v4) if v4.is_link_local());
    let is_usb_nic_driver = matches!(
        lower_drv.as_str(),
        "r8152" | "ax88179_178a" | "asix" | "cdc_ether" | "smsc95xx" | "dm9601" | "aqc111"
    ) || lower_mod.starts_with("usb:");

    // Direct / link-local Ethernet or USB-to-Ethernet adapter
    if is_ipv4_ll || is_usb_nic_driver || lower_name.contains("usb ethernet") {
        return LinkKind::DirectEthernet;
    }

    // All other wired/virtual non-loopback interfaces fall into LAN/Wi-Fi fallback
    LinkKind::LanWifi
}

/// Run full cross-platform hardware, USB, Thunderbolt, and network link diagnostics.
pub fn run_doctor() -> DoctorReport {
    let network_links = collect_network_links();
    let usb_devices = collect_usb_devices();
    let usb_bridges = find_bridge_devices();
    let thunderbolt_domains = collect_thunderbolt_domains(&network_links);
    let udc_controllers = list_udc_controllers();

    let (overall_readiness, theoretical_max_mbps, recommendations) = evaluate_readiness(
        &network_links,
        &usb_devices,
        &usb_bridges,
        &thunderbolt_domains,
        &udc_controllers,
    );

    DoctorReport {
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        overall_readiness,
        theoretical_max_mbps,
        network_links,
        usb_devices,
        usb_bridges,
        thunderbolt_domains,
        udc_controllers,
        recommendations,
    }
}

fn collect_network_links() -> Vec<NetworkLinkInfo> {
    let Ok(ifaces) = if_addrs::get_if_addrs() else {
        warn!("if_addrs::get_if_addrs() failed during doctor scan");
        return Vec::new();
    };

    let mut links = Vec::new();
    for iface in ifaces {
        let ip = iface.ip();
        let (prefix_len, is_ipv4) = match &iface.addr {
            if_addrs::IfAddr::V4(v4) => (v4.prefixlen, true),
            if_addrs::IfAddr::V6(v6) => (v6.prefixlen, false),
        };
        let is_ipv4_link_local = matches!(ip, IpAddr::V4(v4) if v4.is_link_local());
        let is_link_local = iface.is_link_local();
        let is_loopback = iface.is_loopback();

        #[cfg(target_os = "linux")]
        let (speed_mbps, oper_state, driver, modalias, is_wireless) =
            inspect_linux_net_sysfs(&iface.name);
        #[cfg(not(target_os = "linux"))]
        let (speed_mbps, oper_state, driver, modalias, is_wireless) =
            (None, None, None, None, false);

        #[cfg(target_os = "windows")]
        let adapter_guid = Some(iface.adapter_name.clone());
        #[cfg(not(target_os = "windows"))]
        let adapter_guid = None;

        let kind = classify_interface_name(
            &iface.name,
            ip,
            driver.as_deref(),
            modalias.as_deref(),
            is_wireless,
        );

        links.push(NetworkLinkInfo {
            name: iface.name,
            ip,
            prefix_len,
            is_ipv4,
            is_link_local,
            is_ipv4_link_local,
            is_loopback,
            kind,
            speed_mbps,
            oper_state,
            driver,
            modalias,
            adapter_guid,
        });
    }

    // Sort best physical links first, IPv4 before IPv6
    links.sort_by(|a, b| {
        b.kind
            .priority_rank()
            .cmp(&a.kind.priority_rank())
            .then_with(|| b.is_ipv4_link_local.cmp(&a.is_ipv4_link_local))
            .then_with(|| b.is_ipv4.cmp(&a.is_ipv4))
            .then_with(|| a.name.cmp(&b.name))
    });
    links
}

#[cfg(target_os = "linux")]
fn inspect_linux_net_sysfs(
    iface_name: &str,
) -> (
    Option<u32>,
    Option<String>,
    Option<String>,
    Option<String>,
    bool,
) {
    let base = std::path::Path::new("/sys/class/net").join(iface_name);

    let speed_mbps = std::fs::read_to_string(base.join("speed"))
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
        .filter(|&v| v > 0)
        .map(|v| v as u32);

    let oper_state = std::fs::read_to_string(base.join("operstate"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let driver = std::fs::read_link(base.join("device/driver"))
        .ok()
        .and_then(|p| p.file_name().map(|f| f.to_string_lossy().into_owned()));

    let modalias = std::fs::read_to_string(base.join("device/modalias"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let is_wireless = base.join("wireless").is_dir() || base.join("phy80211").exists();

    (speed_mbps, oper_state, driver, modalias, is_wireless)
}

fn collect_usb_devices() -> Vec<UsbDeviceInfo> {
    let Ok(devices) = nusb::list_devices() else {
        warn!("nusb::list_devices() failed during doctor scan");
        return Vec::new();
    };

    let mut out = Vec::new();
    for dev in devices {
        let vid = dev.vendor_id();
        let pid = dev.product_id();
        let known_bridge = lookup_known_bridge(vid, pid);
        let eth_vendor = lookup_usb_ethernet_vendor(vid);

        let has_cdc_net_iface = dev.interfaces().any(|iface| {
            // CDC ECM (0x02/0x06), CDC NCM (0x02/0x0d), CDC EEM (0x02/0x0c), RNDIS (0xe0/0x01/0x03)
            (iface.class() == 0x02 && matches!(iface.subclass(), 0x06 | 0x0c | 0x0d))
                || (iface.class() == 0xe0 && iface.subclass() == 0x01 && iface.protocol() == 0x03)
        });

        let is_bridge = known_bridge.is_some();
        let is_usb_ethernet = eth_vendor.is_some() || has_cdc_net_iface;

        let category = if let Some(b) = known_bridge {
            match b.protocol {
                crate::bridge::BridgeProtocol::GadgetComposite => UsbDeviceCategory::UsbGadget,
                _ => UsbDeviceCategory::HostToHostBridge,
            }
        } else if is_usb_ethernet {
            UsbDeviceCategory::UsbEthernetAdapter
        } else if dev.class() == 0x09 {
            UsbDeviceCategory::Hub
        } else {
            UsbDeviceCategory::StandardPeripheral
        };

        #[cfg(target_os = "windows")]
        let driver = dev.driver().map(str::to_string);
        #[cfg(not(target_os = "windows"))]
        let driver = None;

        out.push(UsbDeviceInfo {
            bus_number: dev.bus_number(),
            device_address: dev.device_address(),
            vendor_id: vid,
            product_id: pid,
            class: dev.class(),
            subclass: dev.subclass(),
            protocol: dev.protocol(),
            speed_mbps: dev.speed().map(nusb_speed_to_mbps),
            manufacturer: dev.manufacturer_string().map(str::to_string),
            product: dev.product_string().map(str::to_string),
            serial_number: dev.serial_number().map(str::to_string),
            driver,
            is_bridge,
            bridge_chipset: known_bridge.map(|b| b.chipset.to_string()),
            is_usb_ethernet,
            usb_ethernet_vendor: eth_vendor.map(str::to_string),
            category,
        });
    }
    out
}

fn collect_thunderbolt_domains(network_links: &[NetworkLinkInfo]) -> Vec<ThunderboltDomainInfo> {
    #[cfg(target_os = "linux")]
    {
        let _ = network_links;
        collect_thunderbolt_domains_linux()
    }
    #[cfg(target_os = "windows")]
    {
        collect_thunderbolt_domains_windows(network_links)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = network_links;
        Vec::new()
    }
}

#[cfg(target_os = "linux")]
fn collect_thunderbolt_domains_linux() -> Vec<ThunderboltDomainInfo> {
    let tb_dir = std::path::Path::new("/sys/bus/thunderbolt/devices");
    let Ok(entries) = std::fs::read_dir(tb_dir) else {
        return Vec::new();
    };

    let mut domains = Vec::new();
    for entry in entries.flatten() {
        let sysfs_name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();

        let read_opt = |file: &str| -> Option<String> {
            std::fs::read_to_string(path.join(file))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };

        let device_name = read_opt("device_name");
        let vendor_name = read_opt("vendor_name");
        let security = read_opt("security");
        let authorized = read_opt("authorized").and_then(|v| match v.as_str() {
            "1" => Some(true),
            "0" => Some(false),
            _ => None,
        });
        let generation = read_opt("generation").and_then(|v| v.parse::<u32>().ok());
        let rx_speed = read_opt("rx_speed");
        let tx_speed = read_opt("tx_speed");
        let uevent = read_opt("uevent").unwrap_or_default();

        let is_xdomain_driver = std::fs::read_link(path.join("driver"))
            .ok()
            .and_then(|p| p.file_name().map(|f| f.to_string_lossy().into_owned()))
            .map(|d| d.contains("xdomain") || d.contains("thunderbolt_net"))
            .unwrap_or(false);

        let is_p2p_link = !sysfs_name.starts_with("domain")
            && (is_xdomain_driver
                || uevent.contains("xdomain")
                || uevent.contains("THUNDERBOLT_XDOMAIN")
                || path.join("xdomain").exists());

        domains.push(ThunderboltDomainInfo {
            sysfs_name,
            device_name,
            vendor_name,
            security,
            authorized,
            generation,
            rx_speed,
            tx_speed,
            is_p2p_link,
        });
    }

    domains.sort_by(|a, b| a.sysfs_name.cmp(&b.sysfs_name));
    domains
}

#[cfg(target_os = "windows")]
fn collect_thunderbolt_domains_windows(
    network_links: &[NetworkLinkInfo],
) -> Vec<ThunderboltDomainInfo> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for link in network_links {
        if link.kind == LinkKind::Usb4Thunderbolt && seen.insert(link.name.clone()) {
            out.push(ThunderboltDomainInfo {
                sysfs_name: link.name.clone(),
                device_name: Some(link.name.clone()),
                vendor_name: Some("Windows Thunderbolt / USB4 Networking".to_string()),
                security: None,
                authorized: Some(true),
                generation: Some(4),
                rx_speed: link.speed_mbps.map(|s| format!("{s} Mb/s")),
                tx_speed: link.speed_mbps.map(|s| format!("{s} Mb/s")),
                is_p2p_link: true,
            });
        }
    }
    out
}

/// Pure readiness & recommendation evaluator (exposed for unit testing).
pub fn evaluate_readiness(
    network_links: &[NetworkLinkInfo],
    usb_devices: &[UsbDeviceInfo],
    usb_bridges: &[UsbBridgeInfo],
    thunderbolt_domains: &[ThunderboltDomainInfo],
    udc_controllers: &[UdcDeviceInfo],
) -> (ReadinessStatus, Option<u32>, Vec<String>) {
    let mut recs = Vec::new();

    let is_active_iface = |l: &NetworkLinkInfo| -> bool {
        l.kind != LinkKind::Loopback
            && !matches!(l.oper_state.as_deref(), Some("down"))
    };

    let has_tb_net = network_links
        .iter()
        .any(|l| l.kind == LinkKind::Usb4Thunderbolt && is_active_iface(l));
    let has_tb_p2p = thunderbolt_domains.iter().any(|d| d.is_p2p_link);
    let has_tb_domain = !thunderbolt_domains.is_empty();

    let has_usb_gadget_net = network_links
        .iter()
        .any(|l| l.kind == LinkKind::UsbGadget && is_active_iface(l));
    let has_usb_bridge_net = network_links
        .iter()
        .any(|l| l.kind == LinkKind::UsbBridge && is_active_iface(l));
    let has_direct_eth = network_links
        .iter()
        .any(|l| l.kind == LinkKind::DirectEthernet && is_active_iface(l));
    let has_lan_wifi = network_links
        .iter()
        .any(|l| l.kind == LinkKind::LanWifi && is_active_iface(l));

    let has_usb_eth_dongle = usb_devices.iter().any(|d| d.is_usb_ethernet);

    let max_net_mbps = network_links
        .iter()
        .filter(|l| is_active_iface(l))
        .filter_map(|l| l.speed_mbps.or_else(|| l.kind.default_theoretical_mbps()))
        .max();

    let max_bridge_mbps = usb_bridges
        .iter()
        .filter_map(|b| {
            b.speed_mbps
                .or_else(|| lookup_known_bridge(b.vendor_id, b.product_id).map(|k| k.max_speed_mbps))
        })
        .max();

    let theoretical_max_mbps = match (max_net_mbps, max_bridge_mbps) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    let status = if has_tb_net || has_tb_p2p || has_usb_gadget_net {
        ReadinessStatus::ReadyHighSpeedUsb
    } else if !usb_bridges.is_empty() || has_usb_bridge_net || has_direct_eth {
        ReadinessStatus::ReadyUsbBridge
    } else if has_lan_wifi {
        ReadinessStatus::ReadyNetworkFallback
    } else {
        ReadinessStatus::HostOnlyUsbWarning
    };

    if has_tb_net || has_tb_p2p {
        recs.push(
            "USB4 / Thunderbolt P2P link is active — CableBeam can stream at full multi-gigabit speed (10–20 Gbps) with zero configuration."
                .to_string(),
        );
    } else if has_tb_domain {
        recs.push(
            "Thunderbolt/USB4 host controller detected, but no P2P link is active yet. Connect both PCs with a passive USB4/Thunderbolt 3/4 cable to enable 20 Gbps P2P networking."
                .to_string(),
        );
    }

    if has_usb_gadget_net {
        recs.push(
            "Active USB Gadget (CDC-NCM / RNDIS) network interface detected — direct USB-C link ready."
                .to_string(),
        );
    } else if !udc_controllers.is_empty() {
        let names: Vec<&str> = udc_controllers.iter().map(|u| u.name.as_str()).collect();
        recs.push(format!(
            "Linux USB Device Controller (UDC: {}) detected. Run `cablebeam-gadget.sh` (from `cablebeam usb gadget-script`) to turn this USB-C port into a high-speed CDC-NCM link over a passive USB-C cable.",
            names.join(", ")
        ));
    }

    if !usb_bridges.is_empty() {
        for b in usb_bridges {
            recs.push(format!(
                "Detected USB Host-to-Host Bridge: {} ({:04x}:{:04x}, chipset {}). CableBeam can stream directly over USB bulk endpoints.",
                b.name, b.vendor_id, b.product_id, b.chipset
            ));
        }
    }

    if has_direct_eth {
        recs.push(
            "Direct Ethernet / USB-to-Ethernet link detected (169.254.x.x or USB-NIC) — ready for high-speed wire-rate transfer."
                .to_string(),
        );
    } else if has_usb_eth_dongle {
        recs.push(
            "USB-to-Ethernet adapter hardware detected, but its IP link is not yet up. Connect an Ethernet patch cable between both adapters to auto-negotiate a 169.254.x.x link-local connection."
                .to_string(),
        );
    }

    if matches!(
        status,
        ReadinessStatus::ReadyNetworkFallback | ReadinessStatus::HostOnlyUsbWarning
    ) {
        if !has_tb_domain && udc_controllers.is_empty() && usb_bridges.is_empty() {
            recs.push(
                "Honest hardware check: This system appears to expose standard host-only USB ports (no active USB4/Thunderbolt P2P link, no UDC gadget controller, and no USB Host-to-Host bridge cable). A passive USB-A/USB-C cable between two USB host ports cannot electrically link two USB hosts."
                    .to_string(),
            );
            recs.push(
                "Recommended direct-cable options: (1) Use a USB4/Thunderbolt 3/4 cable if both PCs support USB4/TB; (2) Use a Prolific PL27A1 USB 3.0 Host-to-Host Bridge cable (up to 5 Gbps); or (3) Connect two USB-to-Ethernet / Gigabit Ethernet ports directly with a Cat5e/Cat6 patch cable."
                    .to_string(),
            );
        }
        if status == ReadinessStatus::ReadyNetworkFallback {
            recs.push(
                "LAN / Wi-Fi interface is active — CableBeam will automatically use your fastest local network link until a direct cable link is attached."
                    .to_string(),
            );
        }
    }

    (status, theoretical_max_mbps, recs)
}
