//! USB Host-to-Host Bridge registry, enumeration, and raw `AsyncRead`/`AsyncWrite` bulk stream.
//!
//! Supports direct host-to-host USB bridge cables (e.g., Prolific PL27A1, PL25A1,
//! Genesys Logic GL620A/GL352x) as well as Linux/CableBeam USB gadget bulk interfaces
//! via `nusb` without requiring root privileges (with udev rules on Linux or WinUSB
//! via Zadig on Windows).

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Bytes;
use nusb::{
    transfer::{Direction, EndpointType, Queue, RequestBuffer},
    DeviceInfo, Interface,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tracing::{debug, warn};

/// Protocol / transport model used by a USB Host-to-Host bridge chip.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BridgeProtocol {
    /// Raw bulk IN/OUT host-to-host bridge (e.g., Prolific PL27A1 SuperSpeed).
    RawBulk,
    /// Host-to-host USB network bridge (also controllable via bulk or `plusb`/`usbnet`).
    HostToHostNetwork,
    /// USB Device/Gadget composite interface exposing bulk or CDC-NCM/RNDIS endpoints.
    GadgetComposite,
}

/// Static descriptor entry for a known USB Host-to-Host bridge or CableBeam gadget chip.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct KnownBridgeDevice {
    /// USB Vendor ID (`idVendor`).
    pub vendor_id: u16,
    /// USB Product ID (`idProduct`).
    pub product_id: u16,
    /// Human-readable device / cable name.
    pub name: &'static str,
    /// Underlying USB bridge chipset.
    pub chipset: &'static str,
    /// Bridge protocol classification.
    pub protocol: BridgeProtocol,
    /// Theoretical maximum USB bus bandwidth in Mbps.
    pub max_speed_mbps: u32,
    /// Driver / platform notes.
    pub notes: &'static str,
}

/// Registry of known USB Host-to-Host bridge and CableBeam gadget VID:PIDs.
pub const KNOWN_BRIDGE_DEVICES: &[KnownBridgeDevice] = &[
    KnownBridgeDevice {
        vendor_id: 0x067b,
        product_id: 0x27a1,
        name: "Prolific PL27A1 USB 3.0 Host-to-Host Bridge",
        chipset: "PL27A1",
        protocol: BridgeProtocol::RawBulk,
        max_speed_mbps: 5000,
        notes: "SuperSpeed USB 3.0 host-to-host bridge cable; uses WinUSB on Windows or usbfs/udev on Linux.",
    },
    KnownBridgeDevice {
        vendor_id: 0x067b,
        product_id: 0x25a1,
        name: "Prolific PL25A1 USB 2.0 Host-to-Host Bridge",
        chipset: "PL25A1",
        protocol: BridgeProtocol::HostToHostNetwork,
        max_speed_mbps: 480,
        notes: "High-Speed USB 2.0 host-to-host bridge (plusb on Linux, WinUSB or Prolific driver on Windows).",
    },
    KnownBridgeDevice {
        vendor_id: 0x067b,
        product_id: 0x2501,
        name: "Prolific PL2501 USB 2.0 Host-to-Host Bridge",
        chipset: "PL2501",
        protocol: BridgeProtocol::HostToHostNetwork,
        max_speed_mbps: 480,
        notes: "High-Speed USB 2.0 host-to-host bridge cable.",
    },
    KnownBridgeDevice {
        vendor_id: 0x067b,
        product_id: 0x0000,
        name: "Prolific PL2301 USB Host-to-Host Bridge",
        chipset: "PL2301",
        protocol: BridgeProtocol::HostToHostNetwork,
        max_speed_mbps: 12,
        notes: "Legacy Full-Speed USB 1.1 host-to-host bridge.",
    },
    KnownBridgeDevice {
        vendor_id: 0x067b,
        product_id: 0x0001,
        name: "Prolific PL2302 USB Host-to-Host Bridge",
        chipset: "PL2302",
        protocol: BridgeProtocol::HostToHostNetwork,
        max_speed_mbps: 12,
        notes: "Legacy Full-Speed USB 1.1 host-to-host bridge.",
    },
    KnownBridgeDevice {
        vendor_id: 0x05e3,
        product_id: 0x0502,
        name: "Genesys Logic GL620A USB Host-to-Host Bridge",
        chipset: "GL620A",
        protocol: BridgeProtocol::HostToHostNetwork,
        max_speed_mbps: 480,
        notes: "Genesys Logic USB host-to-host bridge (gl620a on Linux).",
    },
    KnownBridgeDevice {
        vendor_id: 0x05e3,
        product_id: 0x0506,
        name: "Genesys Logic USB 3.0 Host-to-Host Bridge",
        chipset: "GL352x-Bridge",
        protocol: BridgeProtocol::RawBulk,
        max_speed_mbps: 5000,
        notes: "Genesys Logic SuperSpeed USB host-to-host bridge.",
    },
    KnownBridgeDevice {
        vendor_id: 0x050d,
        product_id: 0x258a,
        name: "Belkin F5U258 USB Host-to-Host Bridge",
        chipset: "NetChip/Belkin",
        protocol: BridgeProtocol::HostToHostNetwork,
        max_speed_mbps: 480,
        notes: "Belkin Easy Transfer Cable (net1080 on Linux).",
    },
    KnownBridgeDevice {
        vendor_id: 0x0547,
        product_id: 0x2720,
        name: "Anchor Chips EZ-Link USB Bridge",
        chipset: "AN2720",
        protocol: BridgeProtocol::HostToHostNetwork,
        max_speed_mbps: 12,
        notes: "Anchor Chips / Cypress EZ-Link host-to-host bridge.",
    },
    KnownBridgeDevice {
        vendor_id: 0x1d6b,
        product_id: 0x0104,
        name: "Linux/CableBeam Multifunction Composite Gadget",
        chipset: "Linux-UDC-Composite",
        protocol: BridgeProtocol::GadgetComposite,
        max_speed_mbps: 5000,
        notes: "Linux configfs composite USB gadget (CDC-NCM / RNDIS / bulk).",
    },
    KnownBridgeDevice {
        vendor_id: 0x1d6b,
        product_id: 0x0103,
        name: "Linux USB Ethernet/RNDIS Gadget",
        chipset: "Linux-UDC-RNDIS",
        protocol: BridgeProtocol::GadgetComposite,
        max_speed_mbps: 5000,
        notes: "Linux USB RNDIS/Ethernet gadget.",
    },
    KnownBridgeDevice {
        vendor_id: 0x1d6b,
        product_id: 0x0102,
        name: "Linux USB Ethernet Gadget",
        chipset: "Linux-UDC-ECM",
        protocol: BridgeProtocol::GadgetComposite,
        max_speed_mbps: 480,
        notes: "Linux USB CDC-ECM/EEM gadget.",
    },
    KnownBridgeDevice {
        vendor_id: 0x1209,
        product_id: 0xcb01,
        name: "CableBeam Custom USB Bulk/Gadget Device",
        chipset: "CableBeam-USB",
        protocol: BridgeProtocol::RawBulk,
        max_speed_mbps: 10000,
        notes: "CableBeam dedicated raw bulk/gadget interface.",
    },
];

/// Look up a USB VID:PID in [`KNOWN_BRIDGE_DEVICES`].
pub fn lookup_known_bridge(vendor_id: u16, product_id: u16) -> Option<&'static KnownBridgeDevice> {
    KNOWN_BRIDGE_DEVICES
        .iter()
        .find(|d| d.vendor_id == vendor_id && d.product_id == product_id)
}

/// Discovered USB Host-to-Host bridge or gadget device attached to this machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbBridgeInfo {
    /// USB Vendor ID.
    pub vendor_id: u16,
    /// USB Product ID.
    pub product_id: u16,
    /// Friendly name from the CableBeam bridge registry.
    pub name: String,
    /// Chipset identifier.
    pub chipset: String,
    /// Protocol classification.
    pub protocol: BridgeProtocol,
    /// USB bus number.
    pub bus_number: u8,
    /// USB device address on the bus.
    pub device_address: u8,
    /// Negotiated USB connection speed in Mbps, if known by the OS.
    pub speed_mbps: Option<u32>,
    /// Manufacturer string descriptor (if cached by OS).
    pub manufacturer: Option<String>,
    /// Product string descriptor (if cached by OS).
    pub product: Option<String>,
    /// Serial number string descriptor (if cached by OS).
    pub serial_number: Option<String>,
    /// OS driver bound to the device (available on Windows).
    pub driver: Option<String>,
    /// Candidate USB interface number, if exposed before opening.
    pub interface_number: Option<u8>,
}

/// Errors produced when opening or streaming over a USB bridge device.
#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("USB bridge device not found: {0}")]
    DeviceNotFound(String),

    #[error("permission denied opening USB device: {message}\nHint: {hint}")]
    PermissionDenied { message: String, hint: String },

    #[error("failed to claim USB bulk interface: {message}\nHint: {hint}")]
    DriverClaimFailed { message: String, hint: String },

    #[error("USB device {vendor_id:04x}:{product_id:04x} has no interface with both Bulk IN and Bulk OUT endpoints")]
    NoBulkEndpoints { vendor_id: u16, product_id: u16 },

    #[error("USB transfer failed: {0}")]
    Transfer(#[from] nusb::transfer::TransferError),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Convert `nusb::Speed` to approximate bus rate in Mbps.
pub(crate) fn nusb_speed_to_mbps(speed: nusb::Speed) -> u32 {
    match speed {
        nusb::Speed::Low => 1,
        nusb::Speed::Full => 12,
        nusb::Speed::High => 480,
        nusb::Speed::Super => 5000,
        nusb::Speed::SuperPlus => 10000,
        _ => 480,
    }
}

/// Enumerate attached USB devices and return all recognized USB Host-to-Host
/// bridge or CableBeam gadget devices.
pub fn find_bridge_devices() -> Vec<UsbBridgeInfo> {
    let Ok(devices) = nusb::list_devices() else {
        warn!("nusb::list_devices() failed while scanning for USB bridge devices");
        return Vec::new();
    };

    let mut found = Vec::new();
    for dev in devices {
        if let Some(known) = lookup_known_bridge(dev.vendor_id(), dev.product_id()) {
            let interface_number = dev
                .interfaces()
                .find(|i| i.class() == 0xff || i.class() == 0x0a)
                .or_else(|| dev.interfaces().next())
                .map(|i| i.interface_number());

            found.push(UsbBridgeInfo {
                vendor_id: dev.vendor_id(),
                product_id: dev.product_id(),
                name: known.name.to_string(),
                chipset: known.chipset.to_string(),
                protocol: known.protocol,
                bus_number: dev.bus_number(),
                device_address: dev.device_address(),
                speed_mbps: dev.speed().map(nusb_speed_to_mbps),
                manufacturer: dev.manufacturer_string().map(str::to_string),
                product: dev.product_string().map(str::to_string),
                serial_number: dev.serial_number().map(str::to_string),
                driver: device_driver_string(&dev),
                interface_number,
            });
        }
    }
    found
}

fn device_driver_string(dev: &DeviceInfo) -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        dev.driver().map(str::to_string)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = dev;
        None
    }
}

fn platform_access_hint(vendor_id: u16, product_id: u16, driver: Option<&str>) -> String {
    #[cfg(target_os = "linux")]
    {
        let _ = driver;
        format!(
            "On Linux, install CableBeam udev rules to /etc/udev/rules.d/99-cablebeam.rules \
             for {vendor_id:04x}:{product_id:04x} and run `sudo udevadm control --reload-rules && sudo udevadm trigger` \
             (or run with elevated permissions)."
        )
    }
    #[cfg(target_os = "windows")]
    {
        let drv_note = driver
            .map(|d| format!(" (currently bound to '{d}')"))
            .unwrap_or_default();
        format!(
            "On Windows, raw USB bulk access requires the WinUSB driver{drv_note}. \
             Use Zadig (https://zadig.akeo.ie/) to bind WinUSB to device {vendor_id:04x}:{product_id:04x}, \
             or use a USB-NCM/Thunderbolt network link instead."
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = driver;
        format!(
            "Ensure the OS allows user-space USB access and no kernel driver exclusively locks {vendor_id:04x}:{product_id:04x}."
        )
    }
}

/// Configuration for [`UsbBulkStream`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbBulkConfig {
    /// Target size in bytes for each USB bulk IN/OUT request (automatically rounded
    /// up to a multiple of endpoint `wMaxPacketSize`). Default: 64 KiB.
    pub transfer_size: usize,
    /// Number of pipelined IN transfers kept in flight. Default: 4.
    pub in_flight_in: usize,
    /// Maximum number of pipelined OUT transfers allowed in flight. Default: 8.
    pub in_flight_out: usize,
    /// Optional explicit USB interface number (`bInterfaceNumber`).
    pub interface_number: Option<u8>,
    /// Optional alternate setting (`bAlternateSetting`) to activate after claiming.
    pub alt_setting: Option<u8>,
}

impl Default for UsbBulkConfig {
    fn default() -> Self {
        Self {
            transfer_size: 64 * 1024,
            in_flight_in: 4,
            in_flight_out: 8,
            interface_number: None,
            alt_setting: None,
        }
    }
}

/// Read half of a [`UsbBulkStream`], implementing [`tokio::io::AsyncRead`].
pub struct UsbBulkReader {
    in_queue: Queue<RequestBuffer>,
    transfer_size: usize,
    in_flight_limit: usize,
    read_stash: Bytes,
}

impl UsbBulkReader {
    /// Create a bulk IN reader from an already-claimed [`nusb::Interface`].
    pub fn new(
        interface: &Interface,
        ep_in: u8,
        max_packet_size: usize,
        transfer_size: usize,
        in_flight_limit: usize,
    ) -> Self {
        let packet = max_packet_size.max(1);
        let aligned = transfer_size.max(packet).div_ceil(packet) * packet;
        Self {
            in_queue: interface.bulk_in_queue(ep_in),
            transfer_size: aligned,
            in_flight_limit: in_flight_limit.max(1),
            read_stash: Bytes::new(),
        }
    }

    fn refill_in_queue(&mut self) {
        while self.in_queue.pending() < self.in_flight_limit {
            self.in_queue.submit(RequestBuffer::new(self.transfer_size));
        }
    }
}

impl AsyncRead for UsbBulkReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if !self.read_stash.is_empty() {
            let n = self.read_stash.len().min(buf.remaining());
            let chunk = self.read_stash.split_to(n);
            buf.put_slice(&chunk);
            return Poll::Ready(Ok(()));
        }

        loop {
            self.refill_in_queue();

            match self.in_queue.poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(completion) => {
                    if let Err(err) = completion.status {
                        return Poll::Ready(Err(io::Error::from(err)));
                    }

                    let data = completion.data;
                    let transfer_size = self.transfer_size;
                    if data.is_empty() {
                        // Zero-length packet (ZLP): reuse buffer and continue waiting.
                        self.in_queue
                            .submit(RequestBuffer::reuse(data, transfer_size));
                        continue;
                    }

                    let to_copy = data.len().min(buf.remaining());
                    buf.put_slice(&data[..to_copy]);
                    if to_copy < data.len() {
                        self.read_stash = Bytes::copy_from_slice(&data[to_copy..]);
                    }
                    self.in_queue
                        .submit(RequestBuffer::reuse(data, transfer_size));
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

/// Write half of a [`UsbBulkStream`], implementing [`tokio::io::AsyncWrite`].
pub struct UsbBulkWriter {
    out_queue: Queue<Vec<u8>>,
    max_chunk_size: usize,
    max_in_flight: usize,
    reusable_bufs: Vec<Vec<u8>>,
}

impl UsbBulkWriter {
    /// Create a bulk OUT writer from an already-claimed [`nusb::Interface`].
    pub fn new(
        interface: &Interface,
        ep_out: u8,
        max_chunk_size: usize,
        max_in_flight: usize,
    ) -> Self {
        Self {
            out_queue: interface.bulk_out_queue(ep_out),
            max_chunk_size: max_chunk_size.max(512),
            max_in_flight: max_in_flight.max(1),
            reusable_bufs: Vec::new(),
        }
    }

    fn drain_completed(&mut self, cx: &mut Context<'_>, wait_for_all: bool) -> Poll<io::Result<()>> {
        while self.out_queue.pending() > 0 {
            match self.out_queue.poll_next(cx) {
                Poll::Ready(completion) => {
                    let buf = completion.data.reuse();
                    if self.reusable_bufs.len() < self.max_in_flight {
                        self.reusable_bufs.push(buf);
                    }
                    if let Err(err) = completion.status {
                        return Poll::Ready(Err(io::Error::from(err)));
                    }
                }
                Poll::Pending => {
                    if wait_for_all {
                        return Poll::Pending;
                    }
                    break;
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for UsbBulkWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if let Poll::Ready(Err(err)) = self.drain_completed(cx, false) {
            return Poll::Ready(Err(err));
        }

        if self.out_queue.pending() >= self.max_in_flight {
            return Poll::Pending;
        }

        let n = buf.len().min(self.max_chunk_size);
        let mut out_buf = self
            .reusable_bufs
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(n));
        out_buf.clear();
        out_buf.extend_from_slice(&buf[..n]);

        self.out_queue.submit(out_buf);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.drain_completed(cx, true)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.drain_completed(cx, true)
    }
}

/// Bidirectional async stream over a USB device's Bulk IN and Bulk OUT endpoints.
///
/// Implements [`tokio::io::AsyncRead`] + [`tokio::io::AsyncWrite`] so `cablebeam-transport`
/// can run framed / multiplexed transfers directly over a USB Host-to-Host bridge cable.
pub struct UsbBulkStream {
    reader: UsbBulkReader,
    writer: UsbBulkWriter,
    ep_in: u8,
    ep_out: u8,
    max_packet_size: usize,
    interface_number: u8,
}

impl UsbBulkStream {
    /// Wrap an already-claimed [`nusb::Interface`] and known endpoint addresses.
    pub fn from_interface(
        interface: Interface,
        interface_number: u8,
        ep_in: u8,
        ep_out: u8,
        max_packet_size: usize,
        config: UsbBulkConfig,
    ) -> Self {
        let reader = UsbBulkReader::new(
            &interface,
            ep_in,
            max_packet_size,
            config.transfer_size,
            config.in_flight_in,
        );
        let writer = UsbBulkWriter::new(
            &interface,
            ep_out,
            config.transfer_size,
            config.in_flight_out,
        );
        Self {
            reader,
            writer,
            ep_in,
            ep_out,
            max_packet_size,
            interface_number,
        }
    }

    /// Open a [`UsbBulkStream`] from an enumerated [`nusb::DeviceInfo`].
    pub fn open_device_info(info: &DeviceInfo, config: UsbBulkConfig) -> Result<Self, BridgeError> {
        let vid = info.vendor_id();
        let pid = info.product_id();
        let driver = device_driver_string(info);
        let hint = platform_access_hint(vid, pid, driver.as_deref());

        let device = info.open().map_err(|err| {
            if err.kind() == io::ErrorKind::PermissionDenied {
                BridgeError::PermissionDenied {
                    message: err.to_string(),
                    hint: hint.clone(),
                }
            } else {
                BridgeError::DriverClaimFailed {
                    message: err.to_string(),
                    hint: hint.clone(),
                }
            }
        })?;

        let (iface_num, alt_setting, ep_in, ep_out, max_packet_size) =
            find_bulk_endpoints(&device, config.interface_number, config.alt_setting).ok_or(
                BridgeError::NoBulkEndpoints {
                    vendor_id: vid,
                    product_id: pid,
                },
            )?;

        debug!(
            vid = format_args!("{vid:04x}"),
            pid = format_args!("{pid:04x}"),
            iface_num,
            alt_setting,
            ep_in = format_args!("0x{ep_in:02x}"),
            ep_out = format_args!("0x{ep_out:02x}"),
            max_packet_size,
            "claiming USB bulk interface"
        );

        let interface = device
            .detach_and_claim_interface(iface_num)
            .map_err(|err| {
                if err.kind() == io::ErrorKind::PermissionDenied {
                    BridgeError::PermissionDenied {
                        message: err.to_string(),
                        hint: hint.clone(),
                    }
                } else {
                    BridgeError::DriverClaimFailed {
                        message: err.to_string(),
                        hint: hint.clone(),
                    }
                }
            })?;

        if alt_setting != 0 {
            interface
                .set_alt_setting(alt_setting)
                .map_err(|err| BridgeError::DriverClaimFailed {
                    message: format!("failed to set alt setting {alt_setting}: {err}"),
                    hint,
                })?;
        }

        Ok(Self::from_interface(
            interface,
            iface_num,
            ep_in,
            ep_out,
            max_packet_size,
            config,
        ))
    }

    /// Open the first matching USB device with the given VID and PID.
    pub fn open_by_vid_pid(
        vendor_id: u16,
        product_id: u16,
        config: UsbBulkConfig,
    ) -> Result<Self, BridgeError> {
        let mut devices = nusb::list_devices().map_err(BridgeError::Io)?;
        let info = devices
            .find(|d| d.vendor_id() == vendor_id && d.product_id() == product_id)
            .ok_or_else(|| {
                BridgeError::DeviceNotFound(format!("{vendor_id:04x}:{product_id:04x}"))
            })?;
        Self::open_device_info(&info, config)
    }

    /// Discover and open the first connected known USB Host-to-Host bridge device.
    pub fn open_first_bridge(config: UsbBulkConfig) -> Result<(UsbBridgeInfo, Self), BridgeError> {
        let bridges = find_bridge_devices();
        let first = bridges.into_iter().next().ok_or_else(|| {
            BridgeError::DeviceNotFound("no supported USB Host-to-Host bridge connected".to_string())
        })?;

        let mut devices = nusb::list_devices().map_err(BridgeError::Io)?;
        let info = devices
            .find(|d| {
                d.vendor_id() == first.vendor_id
                    && d.product_id() == first.product_id
                    && d.bus_number() == first.bus_number
                    && d.device_address() == first.device_address
            })
            .ok_or_else(|| {
                BridgeError::DeviceNotFound(format!(
                    "{:04x}:{:04x}",
                    first.vendor_id, first.product_id
                ))
            })?;

        let stream = Self::open_device_info(&info, config)?;
        Ok((first, stream))
    }

    /// Split into independent read and write halves for lock-free full-duplex I/O.
    pub fn into_split(self) -> (UsbBulkReader, UsbBulkWriter) {
        (self.reader, self.writer)
    }

    /// Returns `(interface_number, ep_in, ep_out, max_packet_size)`.
    pub fn endpoint_info(&self) -> (u8, u8, u8, usize) {
        (
            self.interface_number,
            self.ep_in,
            self.ep_out,
            self.max_packet_size,
        )
    }
}

impl AsyncRead for UsbBulkStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for UsbBulkStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.writer).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

fn find_bulk_endpoints(
    device: &nusb::Device,
    target_iface: Option<u8>,
    target_alt: Option<u8>,
) -> Option<(u8, u8, u8, u8, usize)> {
    let config = device
        .active_configuration()
        .ok()
        .or_else(|| device.configurations().next())?;

    for iface in config.interfaces() {
        if let Some(wanted) = target_iface {
            if iface.interface_number() != wanted {
                continue;
            }
        }
        for alt in iface.alt_settings() {
            if let Some(wanted_alt) = target_alt {
                if alt.alternate_setting() != wanted_alt {
                    continue;
                }
            }

            let mut ep_in = None;
            let mut ep_out = None;
            let mut max_pkt = 512usize;

            for ep in alt.endpoints() {
                if ep.transfer_type() == EndpointType::Bulk {
                    match ep.direction() {
                        Direction::In if ep_in.is_none() => {
                            ep_in = Some(ep.address());
                            max_pkt = max_pkt.max(ep.max_packet_size());
                        }
                        Direction::Out if ep_out.is_none() => {
                            ep_out = Some(ep.address());
                            max_pkt = max_pkt.max(ep.max_packet_size());
                        }
                        _ => {}
                    }
                }
            }

            if let (Some(in_addr), Some(out_addr)) = (ep_in, ep_out) {
                return Some((
                    iface.interface_number(),
                    alt.alternate_setting(),
                    in_addr,
                    out_addr,
                    max_pkt,
                ));
            }
        }
    }
    None
}
