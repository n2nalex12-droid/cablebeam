//! Linux USB Gadget (`configfs`) & `udev` helpers.
//!
//! Enables Linux laptops, handhelds (e.g., Steam Deck / ROG Ally / Linux tablets),
//! and SBCs equipped with a USB Device Controller (UDC / Dual-Role-Data port) to
//! present themselves as a high-speed CDC-NCM or RNDIS USB network adapter over a
//! passive USB-C cable, and generates `udev` rules for non-root access to USB
//! Host-to-Host bridge hardware.

use serde::{Deserialize, Serialize};

/// Supported USB Gadget function profiles for `configfs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum GadgetMode {
    /// USB CDC-NCM (Network Control Model) — highest throughput, native on Linux,
    /// macOS, and Windows 10/11 (`UsbNcm`).
    #[default]
    CdcNcm,
    /// USB RNDIS — legacy fallback for older Windows hosts.
    Rndis,
}

/// Information about a Linux USB Device Controller (`/sys/class/udc/<name>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdcDeviceInfo {
    /// Kernel UDC device name (e.g., `dwc3.0.auto`, `musb-hdrc.0`, `dummy_udc.0`).
    pub name: String,
    /// Current UDC state from `/sys/class/udc/<name>/state` (e.g., `configured`, `not attached`).
    pub state: Option<String>,
    /// Current negotiated USB speed (e.g., `super-speed`, `high-speed`, `UNKNOWN`).
    pub current_speed: Option<String>,
    /// Maximum supported USB speed of the UDC.
    pub max_speed: Option<String>,
    /// Whether the controller currently reports peripheral mode (`is_a_peripheral == 1`).
    pub is_a_peripheral: Option<bool>,
}

/// Generate `udev` rules granting non-root access to CableBeam-supported USB
/// Host-to-Host bridge chips and USB gadget devices.
///
/// Save output to `/etc/udev/rules.d/99-cablebeam.rules`, then run:
/// `sudo udevadm control --reload-rules && sudo udevadm trigger`
pub fn generate_udev_rules() -> &'static str {
    r#"# CableBeam USB Host-to-Host Bridge & Gadget udev rules
# Install to: /etc/udev/rules.d/99-cablebeam.rules
# Reload:     sudo udevadm control --reload-rules && sudo udevadm trigger

# Prolific PL27A1 (USB 3.0 SuperSpeed Host-to-Host Bridge)
SUBSYSTEM=="usb", ATTR{idVendor}=="067b", ATTR{idProduct}=="27a1", MODE="0666", GROUP="plugdev", TAG+="uaccess"
# Prolific PL25A1 (USB 2.0 High-Speed Host-to-Host Bridge)
SUBSYSTEM=="usb", ATTR{idVendor}=="067b", ATTR{idProduct}=="25a1", MODE="0666", GROUP="plugdev", TAG+="uaccess"
# Prolific PL2501 / PL2301 / PL2302 (Legacy USB Host-to-Host Bridges)
SUBSYSTEM=="usb", ATTR{idVendor}=="067b", ATTR{idProduct}=="2501", MODE="0666", GROUP="plugdev", TAG+="uaccess"
SUBSYSTEM=="usb", ATTR{idVendor}=="067b", ATTR{idProduct}=="0000", MODE="0666", GROUP="plugdev", TAG+="uaccess"
SUBSYSTEM=="usb", ATTR{idVendor}=="067b", ATTR{idProduct}=="0001", MODE="0666", GROUP="plugdev", TAG+="uaccess"

# Genesys Logic GL620A / GL352x Host-to-Host Bridges
SUBSYSTEM=="usb", ATTR{idVendor}=="05e3", ATTR{idProduct}=="0502", MODE="0666", GROUP="plugdev", TAG+="uaccess"
SUBSYSTEM=="usb", ATTR{idVendor}=="05e3", ATTR{idProduct}=="0506", MODE="0666", GROUP="plugdev", TAG+="uaccess"

# Belkin F5U258 / NetChip / Anchor EZ-Link USB Host-to-Host Bridges
SUBSYSTEM=="usb", ATTR{idVendor}=="050d", ATTR{idProduct}=="258a", MODE="0666", GROUP="plugdev", TAG+="uaccess"
SUBSYSTEM=="usb", ATTR{idVendor}=="0547", ATTR{idProduct}=="2720", MODE="0666", GROUP="plugdev", TAG+="uaccess"

# Linux USB Gadget / CableBeam Composite & Ethernet Gadgets
SUBSYSTEM=="usb", ATTR{idVendor}=="1d6b", ATTR{idProduct}=="0104", MODE="0666", GROUP="plugdev", TAG+="uaccess"
SUBSYSTEM=="usb", ATTR{idVendor}=="1d6b", ATTR{idProduct}=="0103", MODE="0666", GROUP="plugdev", TAG+="uaccess"
SUBSYSTEM=="usb", ATTR{idVendor}=="1d6b", ATTR{idProduct}=="0102", MODE="0666", GROUP="plugdev", TAG+="uaccess"
SUBSYSTEM=="usb", ATTR{idVendor}=="1209", ATTR{idProduct}=="cb01", MODE="0666", GROUP="plugdev", TAG+="uaccess"
"#
}

/// Generate a standalone `configfs` CDC-NCM / RNDIS USB gadget setup script
/// (`cablebeam-gadget.sh`) for Linux systems with a UDC (Dual-Role USB-C) port.
pub fn generate_gadget_script() -> &'static str {
    r#"#!/usr/bin/env bash
# cablebeam-gadget.sh - Configure a Linux USB Device Controller (UDC) as a
# high-speed CDC-NCM (or RNDIS) USB network interface for CableBeam.
#
# Usage:
#   sudo ./cablebeam-gadget.sh start [ncm|rndis]
#   sudo ./cablebeam-gadget.sh stop
#   ./cablebeam-gadget.sh status
#
# Environment overrides:
#   CABLEBEAM_UDC=<udc_name>         Override auto-detected /sys/class/udc entry
#   CABLEBEAM_IP=169.254.x.y/16      Optional static link-local IP for usb0

set -euo pipefail

ACTION="${1:-start}"
MODE="${2:-ncm}"
GADGET_ROOT="/sys/kernel/config/usb_gadget/cablebeam"

detect_udc() {
    if [[ -n "${CABLEBEAM_UDC:-}" ]]; then
        echo "${CABLEBEAM_UDC}"
        return 0
    fi
    local first_udc
    first_udc="$(ls -1 /sys/class/udc 2>/dev/null | head -n 1 || true)"
    if [[ -z "${first_udc}" ]]; then
        echo "Error: No USB Device Controller (UDC) found in /sys/class/udc." >&2
        echo "This hardware may only have host-only USB ports, or DRD/peripheral" >&2
        echo "mode is not enabled in BIOS/UEFI or kernel device-tree." >&2
        return 1
    fi
    echo "${first_udc}"
}

derive_link_local_ip() {
    if [[ -n "${CABLEBEAM_IP:-}" ]]; then
        echo "${CABLEBEAM_IP}"
        return 0
    fi
    local seed
    seed="$(cat /etc/machine-id 2>/dev/null || hostname)"
    local hash
    hash="$(printf '%s' "${seed}" | cksum | awk '{print $1}')"
    local oct3=$(( (hash % 250) + 2 ))
    local oct4=$(( ((hash / 251) % 250) + 2 ))
    echo "169.254.${oct3}.${oct4}/16"
}

stop_gadget() {
    if [[ ! -d "${GADGET_ROOT}" ]]; then
        echo "CableBeam gadget is not configured."
        return 0
    fi
    if [[ -f "${GADGET_ROOT}/UDC" ]]; then
        echo "" > "${GADGET_ROOT}/UDC" || true
    fi
    rm -f "${GADGET_ROOT}/configs/c.1/ncm.usb0" "${GADGET_ROOT}/configs/c.1/rndis.usb0" || true
    rm -f "${GADGET_ROOT}/os_desc/c.1" || true
    rmdir "${GADGET_ROOT}/configs/c.1/strings/0x409" 2>/dev/null || true
    rmdir "${GADGET_ROOT}/configs/c.1" 2>/dev/null || true
    rmdir "${GADGET_ROOT}/functions/ncm.usb0" 2>/dev/null || true
    rmdir "${GADGET_ROOT}/functions/rndis.usb0" 2>/dev/null || true
    rmdir "${GADGET_ROOT}/strings/0x409" 2>/dev/null || true
    rmdir "${GADGET_ROOT}" 2>/dev/null || true
    echo "CableBeam USB gadget stopped."
}

start_gadget() {
    if [[ "${EUID}" -ne 0 ]]; then
        echo "Error: start requires root privileges (run with sudo)." >&2
        exit 1
    fi

    modprobe libcomposite

    if [[ ! -d /sys/kernel/config/usb_gadget ]]; then
        mount -t configfs none /sys/kernel/config 2>/dev/null || true
    fi
    if [[ ! -d /sys/kernel/config/usb_gadget ]]; then
        echo "Error: configfs usb_gadget is not available in this kernel." >&2
        exit 1
    fi

    local udc
    udc="$(detect_udc)"

    if [[ -d "${GADGET_ROOT}" ]]; then
        stop_gadget
    fi

    mkdir -p "${GADGET_ROOT}"
    cd "${GADGET_ROOT}"

    echo 0x1d6b > idVendor   # Linux Foundation
    echo 0x0104 > idProduct  # Multifunction Composite Gadget
    echo 0x0100 > bcdDevice
    echo 0x0300 > bcdUSB     # USB 3.0 capable (falls back to 2.0 on HS UDC)

    mkdir -p strings/0x409
    local serial
    serial="$(cut -c1-12 /etc/machine-id 2>/dev/null || echo '000000000001')"
    echo "${serial}" > strings/0x409/serialnumber
    echo "CableBeam" > strings/0x409/manufacturer
    echo "CableBeam High-Speed USB Link" > strings/0x409/product

    mkdir -p configs/c.1/strings/0x409
    echo "CableBeam Network Configuration" > configs/c.1/strings/0x409/configuration
    echo 250 > configs/c.1/MaxPower

    case "${MODE}" in
        ncm)
            mkdir -p functions/ncm.usb0
            echo "02:cb:00:00:00:01" > functions/ncm.usb0/dev_addr
            echo "02:cb:00:00:00:02" > functions/ncm.usb0/host_addr
            ln -s functions/ncm.usb0 configs/c.1/
            ;;
        rndis)
            echo 1 > os_desc/use
            echo 0xcd > os_desc/b_vendor_code
            echo "MSFT100" > os_desc/qw_sign
            mkdir -p functions/rndis.usb0
            echo "02:cb:00:00:00:01" > functions/rndis.usb0/dev_addr
            echo "02:cb:00:00:00:02" > functions/rndis.usb0/host_addr
            echo "RNDIS" > functions/rndis.usb0/os_desc/interface.rndis/compatible_id
            echo "5162001" > functions/rndis.usb0/os_desc/interface.rndis/sub_compatible_id
            ln -s functions/rndis.usb0 configs/c.1/
            ln -s configs/c.1 os_desc/
            ;;
        *)
            echo "Error: unknown mode '${MODE}'. Use 'ncm' or 'rndis'." >&2
            exit 1
            ;;
    esac

    echo "${udc}" > UDC
    echo "CableBeam USB ${MODE^^} gadget bound to UDC '${udc}'."

    sleep 0.5
    local netif
    netif="$(cat "${GADGET_ROOT}/functions/${MODE}.usb0/ifname" 2>/dev/null || echo 'usb0')"
    if ip link show "${netif}" >/dev/null 2>&1; then
        local ip_cidr
        ip_cidr="$(derive_link_local_ip)"
        ip link set "${netif}" up || true
        ip addr replace "${ip_cidr}" dev "${netif}" || true
        echo "Interface '${netif}' up with ${ip_cidr}."
    else
        echo "Gadget bound; waiting for host enumeration to bring up '${netif}'."
    fi
}

status_gadget() {
    echo "Available UDCs:"
    ls -1 /sys/class/udc 2>/dev/null || echo "  (none)"
    if [[ -d "${GADGET_ROOT}" ]]; then
        echo "CableBeam gadget UDC: $(cat "${GADGET_ROOT}/UDC" 2>/dev/null || echo '(unbound)')"
    else
        echo "CableBeam gadget: not configured"
    fi
}

case "${ACTION}" in
    start)  start_gadget ;;
    stop)   stop_gadget ;;
    status) status_gadget ;;
    *)
        echo "Usage: $0 {start [ncm|rndis]|stop|status}" >&2
        exit 1
        ;;
esac
"#
}

/// Render a gadget setup script tailored to an optional specific UDC name and mode.
pub fn generate_gadget_script_for_udc(udc_name: Option<&str>, mode: GadgetMode) -> String {
    let base = generate_gadget_script();
    let mode_str = match mode {
        GadgetMode::CdcNcm => "ncm",
        GadgetMode::Rndis => "rndis",
    };
    let mut out = String::with_capacity(base.len() + 128);
    out.push_str(base);
    if let Some(udc) = udc_name {
        out.push_str(&format!(
            "\n# Pre-configured UDC hint:\n# export CABLEBEAM_UDC=\"{udc}\"\n# Default mode hint: {mode_str}\n"
        ));
    }
    out
}

/// Inspect available USB Device Controllers in `/sys/class/udc` (Linux only).
///
/// Returns an empty list on non-Linux platforms or on hosts without DRD/peripheral
/// USB controllers.
pub fn list_udc_controllers() -> Vec<UdcDeviceInfo> {
    #[cfg(target_os = "linux")]
    {
        list_udc_controllers_linux()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

/// Returns `true` if at least one USB Device Controller (UDC) is present on this host.
pub fn has_udc_support() -> bool {
    !list_udc_controllers().is_empty()
}

/// Returns `true` if Linux `configfs` USB gadget support is mounted.
pub fn is_configfs_gadget_mounted() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::path::Path::new("/sys/kernel/config/usb_gadget").is_dir()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[cfg(target_os = "linux")]
fn list_udc_controllers_linux() -> Vec<UdcDeviceInfo> {
    let udc_dir = std::path::Path::new("/sys/class/udc");
    let Ok(entries) = std::fs::read_dir(udc_dir) else {
        return Vec::new();
    };

    let mut controllers = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        let state = read_sysfs_trimmed(&path.join("state"));
        let current_speed = read_sysfs_trimmed(&path.join("current_speed"));
        let max_speed = read_sysfs_trimmed(&path.join("maximum_speed"));
        let is_a_peripheral = read_sysfs_trimmed(&path.join("is_a_peripheral"))
            .and_then(|v| match v.as_str() {
                "1" => Some(true),
                "0" => Some(false),
                _ => None,
            });

        controllers.push(UdcDeviceInfo {
            name,
            state,
            current_speed,
            max_speed,
            is_a_peripheral,
        });
    }
    controllers.sort_by(|a, b| a.name.cmp(&b.name));
    controllers
}

#[cfg(target_os = "linux")]
fn read_sysfs_trimmed(path: &std::path::Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}
