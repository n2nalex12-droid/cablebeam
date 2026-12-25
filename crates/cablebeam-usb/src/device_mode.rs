//! Runtime Linux USB Device Mode (configfs gadget).
//!
//! Lets a Linux PC act like a phone on a plain USB-C cable: it presents itself
//! to the other PC as a USB network adapter (CDC-NCM or RNDIS). The other PC
//! then sees a new network interface and CableBeam can send data over it.
//!
//! This needs a USB Device Controller (UDC) on the device PC. A host-only USB
//! port has no UDC, so it cannot do this.

use std::{
    fs,
    net::Ipv4Addr,
    path::{Path, PathBuf},
};

use thiserror::Error;

use crate::gadget_linux::{list_udc_controllers, GadgetMode};

/// Kernel configfs mount point for USB gadgets.
pub const CONFIGFS_GADGETS: &str = "/sys/kernel/config/usb_gadget";

/// Name of the CableBeam gadget directory under configfs.
pub const GADGET_NAME: &str = "cablebeam";

/// USB vendor ID written to the gadget (Linux Foundation).
pub const GADGET_VENDOR_ID: &str = "0x1d6b";

/// USB product ID written to the gadget (Multifunction Composite Gadget).
pub const GADGET_PRODUCT_ID: &str = "0x0104";

/// Device MAC address used by the gadget Ethernet function.
pub const GADGET_DEV_ADDR: &str = "02:cb:00:00:00:01";

/// Host MAC address used by the gadget Ethernet function.
pub const GADGET_HOST_ADDR: &str = "02:cb:00:00:00:02";

/// Prefix length used for the gadget link-local address.
pub const GADGET_PREFIX_LEN: u8 = 16;

/// Errors returned by the USB device mode helpers.
#[derive(Debug, Error)]
pub enum DeviceModeError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("no USB device controller (UDC) found: this USB port can only act as a host")]
    NoUdc,

    #[error("{0}")]
    Message(String),
}

/// Current state of the CableBeam USB gadget directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GadgetStatus {
    /// True when the gadget directory exists.
    pub configured: bool,
    /// UDC the gadget is bound to, if any.
    pub bound_udc: Option<String>,
    /// Ethernet function mode found in the gadget, if any.
    pub mode: Option<GadgetMode>,
    /// Kernel interface name for the gadget (for example `usb0`).
    pub interface: Option<String>,
}

/// Result of starting USB device mode on this PC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceModeReport {
    /// UDC the gadget is bound to.
    pub udc: String,
    /// Ethernet function mode.
    pub mode: GadgetMode,
    /// Kernel interface name, if the interface appeared.
    pub interface: Option<String>,
    /// Link-local IP set on the interface, if it was set.
    pub ip: Option<Ipv4Addr>,
    /// True when the gadget is bound to the UDC.
    pub configured: bool,
}

/// Path of the CableBeam gadget directory.
/// `CABLEBEAM_GADGET_ROOT` overrides it (used for tests).
pub fn gadget_root() -> PathBuf {
    std::env::var_os("CABLEBEAM_GADGET_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(CONFIGFS_GADGETS).join(GADGET_NAME))
}

/// Stable link-local IP for this PC (`169.254.x.y`) built from the machine ID.
pub fn derive_link_local_ip() -> Ipv4Addr {
    let seed = fs::read_to_string("/etc/machine-id")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "cablebeam".to_string());

    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in seed.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let oct3 = ((hash % 250) + 2) as u8;
    let oct4 = (((hash / 251) % 250) + 2) as u8;
    Ipv4Addr::new(169, 254, oct3, oct4)
}

fn write_attr(path: &Path, value: &str) -> std::io::Result<()> {
    fs::write(path, value)
}

#[cfg(unix)]
fn symlink_dir(target: &Path, link: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

#[cfg(not(unix))]
fn symlink_dir(_target: &Path, _link: &Path) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "USB device mode needs Linux",
    ))
}

fn machine_serial() -> String {
    fs::read_to_string("/etc/machine-id")
        .ok()
        .map(|s| s.trim().chars().take(12).collect::<String>())
        .filter(|s: &String| !s.is_empty())
        .unwrap_or_else(|| "000000000001".to_string())
}

/// Create the gadget directory tree under `root` and bind it to `udc`.
///
/// `root` is the gadget directory (normally `/sys/kernel/config/usb_gadget/cablebeam`).
pub fn start_gadget_at(root: &Path, udc: &str, mode: GadgetMode) -> Result<(), DeviceModeError> {
    if root.exists() {
        stop_gadget_at(root)?;
    }
    fs::create_dir_all(root)?;

    write_attr(&root.join("idVendor"), GADGET_VENDOR_ID)?;
    write_attr(&root.join("idProduct"), GADGET_PRODUCT_ID)?;
    write_attr(&root.join("bcdDevice"), "0x0100")?;
    write_attr(&root.join("bcdUSB"), "0x0300")?;

    let strings = root.join("strings/0x409");
    fs::create_dir_all(&strings)?;
    write_attr(&strings.join("serialnumber"), &machine_serial())?;
    write_attr(&strings.join("manufacturer"), "CableBeam")?;
    write_attr(&strings.join("product"), "CableBeam High-Speed USB Link")?;

    let config_dir = root.join("configs/c.1");
    let config_strings = config_dir.join("strings/0x409");
    fs::create_dir_all(&config_strings)?;
    write_attr(
        &config_strings.join("configuration"),
        "CableBeam Network Configuration",
    )?;
    write_attr(&config_dir.join("MaxPower"), "250")?;

    let (func_dir, func_name) = match mode {
        GadgetMode::CdcNcm => (root.join("functions/ncm.usb0"), "ncm.usb0"),
        GadgetMode::Rndis => (root.join("functions/rndis.usb0"), "rndis.usb0"),
    };
    fs::create_dir_all(&func_dir)?;
    write_attr(&func_dir.join("dev_addr"), GADGET_DEV_ADDR)?;
    write_attr(&func_dir.join("host_addr"), GADGET_HOST_ADDR)?;

    if mode == GadgetMode::Rndis {
        let os_desc = root.join("os_desc");
        fs::create_dir_all(&os_desc)?;
        write_attr(&os_desc.join("use"), "1")?;
        write_attr(&os_desc.join("b_vendor_code"), "0xcd")?;
        write_attr(&os_desc.join("qw_sign"), "MSFT100")?;
        let rndis_os = func_dir.join("os_desc/interface.rndis");
        fs::create_dir_all(&rndis_os)?;
        write_attr(&rndis_os.join("compatible_id"), "RNDIS")?;
        write_attr(&rndis_os.join("sub_compatible_id"), "5162001")?;
    }

    symlink_dir(&func_dir, &config_dir.join(func_name))?;
    if mode == GadgetMode::Rndis {
        symlink_dir(&config_dir, &root.join("os_desc/c.1"))?;
    }

    write_attr(&root.join("UDC"), udc)?;
    Ok(())
}

fn remove_if_present(path: &Path) {
    let _ = fs::remove_file(path);
}

fn rmdir_if_present(path: &Path) {
    let _ = fs::remove_dir(path);
}

/// Unbind the gadget from its UDC and remove the gadget directory tree.
pub fn stop_gadget_at(root: &Path) -> Result<(), DeviceModeError> {
    if !root.exists() {
        return Ok(());
    }
    let udc = root.join("UDC");
    if udc.exists() {
        let _ = fs::write(&udc, "");
    }

    for name in ["ncm.usb0", "rndis.usb0"] {
        let link = root.join("configs/c.1").join(name);
        if link.symlink_metadata().is_ok() {
            let _ = fs::remove_file(&link);
        }
    }
    let os_link = root.join("os_desc/c.1");
    if os_link.symlink_metadata().is_ok() {
        let _ = fs::remove_file(&os_link);
    }

    remove_if_present(&root.join("configs/c.1/strings/0x409/configuration"));
    remove_if_present(&root.join("configs/c.1/MaxPower"));
    rmdir_if_present(&root.join("configs/c.1/strings/0x409"));
    rmdir_if_present(&root.join("configs/c.1/strings"));
    rmdir_if_present(&root.join("configs/c.1"));

    for (func, os_files) in [
        (
            "ncm.usb0",
            &["dev_addr", "host_addr", "ifname"][..],
        ),
        (
            "rndis.usb0",
            &[
                "dev_addr",
                "host_addr",
                "ifname",
                "os_desc/interface.rndis/compatible_id",
                "os_desc/interface.rndis/sub_compatible_id",
            ][..],
        ),
    ] {
        let dir = root.join("functions").join(func);
        for attr in os_files {
            remove_if_present(&dir.join(attr));
        }
        rmdir_if_present(&dir.join("os_desc/interface.rndis"));
        rmdir_if_present(&dir.join("os_desc"));
        rmdir_if_present(&dir);
    }

    for attr in [
        "serialnumber",
        "manufacturer",
        "product",
    ] {
        remove_if_present(&root.join("strings/0x409").join(attr));
    }
    for attr in ["idVendor", "idProduct", "bcdDevice", "bcdUSB", "UDC"] {
        remove_if_present(&root.join(attr));
    }
    for attr in ["use", "b_vendor_code", "qw_sign"] {
        remove_if_present(&root.join("os_desc").join(attr));
    }
    rmdir_if_present(&root.join("strings/0x409"));
    rmdir_if_present(&root.join("strings"));
    rmdir_if_present(&root.join("os_desc"));
    rmdir_if_present(&root.join("functions"));
    rmdir_if_present(&root.join("configs"));
    rmdir_if_present(root);
    Ok(())
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Read the state of the gadget directory at `root`.
pub fn gadget_status_at(root: &Path) -> GadgetStatus {
    if !root.is_dir() {
        return GadgetStatus {
            configured: false,
            bound_udc: None,
            mode: None,
            interface: None,
        };
    }

    let ncm = root.join("functions/ncm.usb0");
    let rndis = root.join("functions/rndis.usb0");
    let (mode, func_dir) = if ncm.is_dir() {
        (Some(GadgetMode::CdcNcm), Some(ncm))
    } else if rndis.is_dir() {
        (Some(GadgetMode::Rndis), Some(rndis))
    } else {
        (None, None)
    };

    let bound_udc = read_trimmed(&root.join("UDC"));
    let interface = func_dir
        .as_deref()
        .and_then(|d| read_trimmed(&d.join("ifname")))
        .or_else(|| bound_udc.as_ref().map(|_| "usb0".to_string()));

    GadgetStatus {
        configured: true,
        bound_udc,
        mode,
        interface,
    }
}

#[cfg(target_os = "linux")]
fn run_ip(args: &[&str]) -> Result<(), DeviceModeError> {
    let output = std::process::Command::new("ip").args(args).output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(DeviceModeError::Message(format!(
            "ip {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

#[cfg(not(target_os = "linux"))]
fn run_ip(_args: &[&str]) -> Result<(), DeviceModeError> {
    Err(DeviceModeError::Message(
        "USB device mode is only supported on Linux".to_string(),
    ))
}

/// Bring the gadget network interface up and give it the link-local IP.
pub fn configure_interface(interface: &str, ip: Ipv4Addr) -> Result<(), DeviceModeError> {
    let cidr = format!("{ip}/{GADGET_PREFIX_LEN}");
    run_ip(&["link", "set", interface, "up"])?;
    run_ip(&["addr", "replace", &cidr, "dev", interface])?;
    Ok(())
}

fn interface_present(interface: &str) -> bool {
    Path::new("/sys/class/net").join(interface).exists()
}

#[cfg(target_os = "linux")]
fn wait_for_interface(interface: &str) -> bool {
    for _ in 0..20 {
        if interface_present(interface) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    false
}

#[cfg(not(target_os = "linux"))]
fn wait_for_interface(_interface: &str) -> bool {
    false
}

/// Start USB device mode on this PC.
///
/// Finds a UDC (or uses `udc`), builds the gadget, binds it, then brings the
/// network interface up with the PC's link-local IP. After this, the other PC
/// sees a USB network adapter, and CableBeam discovery finds it.
pub fn start_device_mode(
    udc: Option<&str>,
    mode: GadgetMode,
    ip_override: Option<Ipv4Addr>,
) -> Result<DeviceModeReport, DeviceModeError> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (udc, mode, ip_override);
        return Err(DeviceModeError::Message(
            "USB device mode is only supported on Linux".to_string(),
        ));
    }

    #[cfg(target_os = "linux")]
    {
        let udc_name = match udc {
            Some(name) if !name.trim().is_empty() => name.trim().to_string(),
            _ => list_udc_controllers()
                .into_iter()
                .next()
                .map(|u| u.name)
                .ok_or(DeviceModeError::NoUdc)?,
        };

        let root = gadget_root();
        start_gadget_at(&root, &udc_name, mode)?;

        let status = gadget_status_at(&root);
        let interface = status.interface.unwrap_or_else(|| "usb0".to_string());
        let mut report = DeviceModeReport {
            udc: udc_name,
            mode,
            interface: None,
            ip: None,
            configured: status.bound_udc.is_some(),
        };

        if wait_for_interface(&interface) {
            let ip = ip_override.unwrap_or_else(derive_link_local_ip);
            let _ = configure_interface(&interface, ip);
            report.interface = Some(interface);
            report.ip = Some(ip);
        }

        Ok(report)
    }
}

/// Stop USB device mode and remove the gadget.
pub fn stop_device_mode() -> Result<(), DeviceModeError> {
    stop_gadget_at(&gadget_root())
}

/// Read the current state of the CableBeam gadget on this PC.
pub fn device_mode_status() -> GadgetStatus {
    gadget_status_at(&gadget_root())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_local_ip_is_stable_and_in_range() {
        let ip = derive_link_local_ip();
        assert!(ip.is_link_local());
        assert_eq!(ip, derive_link_local_ip());
    }

    #[test]
    fn start_and_stop_ncm_gadget_on_fake_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("cablebeam");

        start_gadget_at(&root, "dummy_udc.0", GadgetMode::CdcNcm).unwrap();
        assert_eq!(
            fs::read_to_string(root.join("UDC")).unwrap().trim(),
            "dummy_udc.0"
        );
        assert_eq!(
            fs::read_to_string(root.join("idVendor")).unwrap().trim(),
            GADGET_VENDOR_ID
        );
        assert!(root.join("functions/ncm.usb0/dev_addr").is_file());
        assert!(!root.join("functions/rndis.usb0").exists());

        // Symlink from config to function must exist.
        let link = root.join("configs/c.1/ncm.usb0");
        assert!(link.symlink_metadata().is_ok());

        // Kernel would create ifname after binding; fake it to check status.
        fs::write(root.join("functions/ncm.usb0/ifname"), "usb0\n").unwrap();
        let status = gadget_status_at(&root);
        assert!(status.configured);
        assert_eq!(status.bound_udc.as_deref(), Some("dummy_udc.0"));
        assert_eq!(status.mode, Some(GadgetMode::CdcNcm));
        assert_eq!(status.interface.as_deref(), Some("usb0"));

        stop_gadget_at(&root).unwrap();
        assert!(!root.exists());
        assert!(!gadget_status_at(&root).configured);
    }

    #[test]
    fn start_and_stop_rndis_gadget_on_fake_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("cablebeam");

        start_gadget_at(&root, "musb-hdrc.0", GadgetMode::Rndis).unwrap();
        let rndis = root.join("functions/rndis.usb0");
        assert_eq!(
            fs::read_to_string(rndis.join("os_desc/interface.rndis/compatible_id"))
                .unwrap()
                .trim(),
            "RNDIS"
        );
        assert_eq!(
            fs::read_to_string(root.join("os_desc/use")).unwrap().trim(),
            "1"
        );
        assert!(root.join("os_desc/c.1").symlink_metadata().is_ok());
        assert!(root.join("configs/c.1/rndis.usb0").symlink_metadata().is_ok());

        let status = gadget_status_at(&root);
        assert_eq!(status.mode, Some(GadgetMode::Rndis));
        assert_eq!(status.interface.as_deref(), Some("usb0"));

        stop_gadget_at(&root).unwrap();
        assert!(!root.exists());
    }

    #[test]
    fn restart_replaces_previous_gadget() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("cablebeam");

        start_gadget_at(&root, "udc-a", GadgetMode::CdcNcm).unwrap();
        start_gadget_at(&root, "udc-b", GadgetMode::Rndis).unwrap();
        let status = gadget_status_at(&root);
        assert_eq!(status.bound_udc.as_deref(), Some("udc-b"));
        assert_eq!(status.mode, Some(GadgetMode::Rndis));
        assert!(!root.join("functions/ncm.usb0").exists());
        stop_gadget_at(&root).unwrap();
        assert!(!root.exists());
    }
}
