//! Cross-platform USB, USB4/Thunderbolt, and network link diagnostics, USB
//! Host-to-Host bridge bulk streaming (`nusb`), and Linux USB Gadget helpers.

pub mod bridge;
pub mod device_mode;
pub mod doctor;
pub mod gadget_linux;

pub use bridge::{
    find_bridge_devices, lookup_known_bridge, BridgeError, BridgeProtocol, KnownBridgeDevice,
    UsbBridgeInfo, UsbBulkConfig, UsbBulkReader, UsbBulkStream, UsbBulkWriter,
    KNOWN_BRIDGE_DEVICES,
};
pub use doctor::{
    classify_interface_name, evaluate_readiness, lookup_usb_ethernet_vendor, run_doctor,
    DoctorReport, LinkKind, NetworkLinkInfo, ReadinessStatus, ThunderboltDomainInfo,
    UsbDeviceCategory, UsbDeviceInfo,
};
pub use gadget_linux::{
    generate_gadget_script, generate_gadget_script_for_udc, generate_udev_rules, has_udc_support,
    is_configfs_gadget_mounted, list_udc_controllers, GadgetMode, UdcDeviceInfo,
};
pub use device_mode::{
    configure_interface, derive_link_local_ip, device_mode_status, gadget_root, gadget_status_at,
    start_device_mode, start_gadget_at, stop_device_mode, stop_gadget_at, DeviceModeError,
    DeviceModeReport, GadgetStatus, GADGET_HOST_ADDR, GADGET_PREFIX_LEN,
};

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn bridge_vid_pid_lookup() {
        let pl27a1 = lookup_known_bridge(0x067b, 0x27a1).expect("PL27A1 should be registered");
        assert_eq!(pl27a1.chipset, "PL27A1");
        assert_eq!(pl27a1.max_speed_mbps, 5000);
        assert_eq!(pl27a1.protocol, BridgeProtocol::RawBulk);

        let pl25a1 = lookup_known_bridge(0x067b, 0x25a1).expect("PL25A1 should be registered");
        assert_eq!(pl25a1.chipset, "PL25A1");
        assert_eq!(pl25a1.max_speed_mbps, 480);

        let gadget = lookup_known_bridge(0x1d6b, 0x0104).expect("Gadget should be registered");
        assert_eq!(gadget.protocol, BridgeProtocol::GadgetComposite);

        assert!(lookup_known_bridge(0xffff, 0xffff).is_none());
    }

    #[test]
    fn usb_ethernet_vendor_lookup() {
        assert!(lookup_usb_ethernet_vendor(0x0b95).is_some()); // ASIX
        assert!(lookup_usb_ethernet_vendor(0x0bda).is_some()); // Realtek
        assert!(lookup_usb_ethernet_vendor(0x2357).is_some()); // TP-Link
        assert!(lookup_usb_ethernet_vendor(0x1234).is_none());
    }

    #[test]
    fn link_classification_linux_and_windows() {
        let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));
        let ll_ip = IpAddr::V4(Ipv4Addr::new(169, 254, 42, 10));
        let lo_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

        assert_eq!(
            classify_interface_name("lo", lo_ip, None, None, false),
            LinkKind::Loopback
        );
        assert_eq!(
            classify_interface_name("Loopback Pseudo-Interface 1", IpAddr::V6(Ipv6Addr::LOCALHOST), None, None, false),
            LinkKind::Loopback
        );
        assert_eq!(
            classify_interface_name("thunderbolt0", ll_ip, Some("thunderbolt_net"), None, false),
            LinkKind::Usb4Thunderbolt
        );
        assert_eq!(
            classify_interface_name("Thunderbolt(TM) Networking", ll_ip, None, None, false),
            LinkKind::Usb4Thunderbolt
        );
        assert_eq!(
            classify_interface_name("usb0", ll_ip, Some("cdc_ncm"), None, false),
            LinkKind::UsbGadget
        );
        assert_eq!(
            classify_interface_name("Remote NDIS Compatible Device", ll_ip, None, None, false),
            LinkKind::UsbGadget
        );
        assert_eq!(
            classify_interface_name("enp0s20f0u1", ll_ip, Some("plusb"), None, false),
            LinkKind::UsbBridge
        );
        assert_eq!(
            classify_interface_name("enp0s20f0u2", lan_ip, Some("r8152"), Some("usb:v0BDAp8153"), false),
            LinkKind::DirectEthernet
        );
        assert_eq!(
            classify_interface_name("Ethernet", ll_ip, None, None, false),
            LinkKind::DirectEthernet
        );
        assert_eq!(
            classify_interface_name("wlan0", lan_ip, Some("iwlwifi"), None, true),
            LinkKind::LanWifi
        );
        assert_eq!(
            classify_interface_name("Wi-Fi", lan_ip, None, None, false),
            LinkKind::LanWifi
        );
    }

    #[test]
    fn readiness_evaluation_scenarios() {
        // 1. Only loopback -> HostOnlyUsbWarning
        let lo_only = vec![NetworkLinkInfo {
            name: "lo".into(),
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            prefix_len: 8,
            is_ipv4: true,
            is_link_local: false,
            is_ipv4_link_local: false,
            is_loopback: true,
            kind: LinkKind::Loopback,
            speed_mbps: None,
            oper_state: Some("unknown".into()),
            driver: None,
            modalias: None,
            adapter_guid: None,
        }];
        let (status, max_mbps, recs) = evaluate_readiness(&lo_only, &[], &[], &[], &[]);
        assert_eq!(status, ReadinessStatus::HostOnlyUsbWarning);
        assert_eq!(max_mbps, None);
        assert!(!recs.is_empty());

        // 2. LAN fallback
        let mut with_lan = lo_only.clone();
        with_lan.push(NetworkLinkInfo {
            name: "wlan0".into(),
            ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
            prefix_len: 24,
            is_ipv4: true,
            is_link_local: false,
            is_ipv4_link_local: false,
            is_loopback: false,
            kind: LinkKind::LanWifi,
            speed_mbps: Some(866),
            oper_state: Some("up".into()),
            driver: Some("iwlwifi".into()),
            modalias: None,
            adapter_guid: None,
        });
        let (status, max_mbps, _) = evaluate_readiness(&with_lan, &[], &[], &[], &[]);
        assert_eq!(status, ReadinessStatus::ReadyNetworkFallback);
        assert_eq!(max_mbps, Some(1000).max(Some(866)).min(Some(866))); // speed_mbps=866

        // 3. PL27A1 bridge present -> ReadyUsbBridge with 5000 Mbps
        let bridges = vec![UsbBridgeInfo {
            vendor_id: 0x067b,
            product_id: 0x27a1,
            name: "Prolific PL27A1 USB 3.0 Host-to-Host Bridge".into(),
            chipset: "PL27A1".into(),
            protocol: BridgeProtocol::RawBulk,
            bus_number: 2,
            device_address: 3,
            speed_mbps: Some(5000),
            manufacturer: None,
            product: None,
            serial_number: None,
            driver: None,
            interface_number: Some(0),
        }];
        let (status, max_mbps, _) = evaluate_readiness(&with_lan, &[], &bridges, &[], &[]);
        assert_eq!(status, ReadinessStatus::ReadyUsbBridge);
        assert_eq!(max_mbps, Some(5000));

        // 4. Thunderbolt P2P active -> ReadyHighSpeedUsb with 20000 Mbps
        let mut with_tb = with_lan.clone();
        with_tb.push(NetworkLinkInfo {
            name: "thunderbolt0".into(),
            ip: IpAddr::V4(Ipv4Addr::new(169, 254, 10, 1)),
            prefix_len: 16,
            is_ipv4: true,
            is_link_local: true,
            is_ipv4_link_local: true,
            is_loopback: false,
            kind: LinkKind::Usb4Thunderbolt,
            speed_mbps: Some(20_000),
            oper_state: Some("up".into()),
            driver: Some("thunderbolt_net".into()),
            modalias: None,
            adapter_guid: None,
        });
        let (status, max_mbps, _) = evaluate_readiness(&with_tb, &[], &bridges, &[], &[]);
        assert_eq!(status, ReadinessStatus::ReadyHighSpeedUsb);
        assert_eq!(max_mbps, Some(20_000));
    }

    #[test]
    fn udev_and_gadget_script_generation() {
        let rules = generate_udev_rules();
        assert!(rules.contains("067b"));
        assert!(rules.contains("27a1"));
        assert!(rules.contains("25a1"));
        assert!(rules.contains("1d6b"));
        assert!(rules.contains("0104"));
        assert!(rules.contains("MODE=\"0666\""));

        let script = generate_gadget_script();
        assert!(script.contains("modprobe libcomposite"));
        assert!(script.contains("/sys/kernel/config/usb_gadget/cablebeam"));
        assert!(script.contains("functions/ncm.usb0"));
        assert!(script.contains("functions/rndis.usb0"));
        assert!(script.contains("/sys/class/udc"));

        let tailored = generate_gadget_script_for_udc(Some("dwc3.0.auto"), GadgetMode::CdcNcm);
        assert!(tailored.contains("dwc3.0.auto"));
        assert!(tailored.contains("ncm"));
    }

    #[test]
    fn run_doctor_smoke_and_json_roundtrip() {
        let report = run_doctor();
        assert!(!report.os.is_empty());
        assert!(!report.arch.is_empty());
        assert!(!report.recommendations.is_empty());

        let json = serde_json::to_string_pretty(&report).expect("DoctorReport must serialize");
        let parsed: DoctorReport =
            serde_json::from_str(&json).expect("DoctorReport must deserialize");
        assert_eq!(parsed, report);
    }
}
