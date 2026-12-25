//! Zero-config UDP peer discovery, TLS 1.3 multi-stream parallel TCP transport,
//! and USB Host-to-Host bulk transfer adapters for CableBeam.

pub mod discovery;
pub mod multipath;
pub mod net;

pub use discovery::{
    build_local_beacon, classify_peer_from_beacon, collect_broadcast_targets, sort_peers,
    BeaconInterfaceInfo, DiscoveredPeer, DiscoveryBeacon, DiscoveryConfig, DiscoveryService,
    BEACON_MAGIC, DEFAULT_BROADCAST_INTERVAL, DEFAULT_DISCOVERY_PORT, DEFAULT_PEER_TTL,
    DEFAULT_TRANSFER_PORT,
};
pub use net::{
    build_ephemeral_client_config, build_ephemeral_server_config, receive_over_usb_bridge,
    send_over_links, send_over_links_with_cancel, send_over_tcp, send_over_tcp_with_cancel,
    send_over_usb_bridge, tune_tcp_stream, ReceiveEvent, ReceiveServer, Result, TransportError,
    TransportStreamHeader, DEFAULT_SOCKET_BUFFER_SIZE, STREAM_PREAMBLE_LEN, STREAM_PREAMBLE_MAGIC,
};
pub use multipath::{
    connection_order, dedupe_links, estimate_link_for_peer, plan_streams, stream_addrs,
    LinkEstimate, PeerLink, StreamAssignment,
};

#[cfg(test)]
mod tests {
    use std::{
        fs,
        net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
        sync::Arc,
    };

    use cablebeam_core::{
        hash_chunk, scan_sources_with_chunk_size, CompressionMode, CoreError, ResumeStore,
        TransferConfig, TransferProgress, TransferState,
    };
    use cablebeam_usb::doctor::{LinkKind, NetworkLinkInfo};
    use chrono::Utc;
    use tempfile::TempDir;
    use tokio::sync::watch;

    use super::*;

    #[test]
    fn discovery_beacon_serialization_and_peer_sorting() {
        let beacon = DiscoveryBeacon {
            magic: BEACON_MAGIC.to_string(),
            peer_id: "peer-aaa".to_string(),
            device_name: "GamingPC".to_string(),
            os: "windows".to_string(),
            tcp_port: DEFAULT_TRANSFER_PORT,
            interfaces: vec![
                BeaconInterfaceInfo {
                    interface_name: "Wi-Fi".to_string(),
                    ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 55)),
                    link_kind: LinkKind::LanWifi,
                    theoretical_mbps: 866,
                },
                BeaconInterfaceInfo {
                    interface_name: "Thunderbolt(TM) Networking".to_string(),
                    ip: IpAddr::V4(Ipv4Addr::new(169, 254, 10, 2)),
                    link_kind: LinkKind::Usb4Thunderbolt,
                    theoretical_mbps: 20_000,
                },
                BeaconInterfaceInfo {
                    interface_name: "usb0".to_string(),
                    ip: IpAddr::V4(Ipv4Addr::new(169, 254, 20, 2)),
                    link_kind: LinkKind::UsbGadget,
                    theoretical_mbps: 5_000,
                },
            ],
            capabilities: vec!["tls13".to_string(), "multistream".to_string()],
        };

        let json = serde_json::to_string(&beacon).expect("beacon serialize");
        let parsed: DiscoveryBeacon = serde_json::from_str(&json).expect("beacon deserialize");
        assert_eq!(parsed, beacon);

        let local_links = vec![
            NetworkLinkInfo {
                name: "thunderbolt0".to_string(),
                ip: IpAddr::V4(Ipv4Addr::new(169, 254, 10, 1)),
                prefix_len: 16,
                is_ipv4: true,
                is_link_local: true,
                is_ipv4_link_local: true,
                is_loopback: false,
                kind: LinkKind::Usb4Thunderbolt,
                speed_mbps: Some(20_000),
                oper_state: Some("up".to_string()),
                driver: Some("thunderbolt_net".to_string()),
                modalias: None,
                adapter_guid: None,
            },
            NetworkLinkInfo {
                name: "usb0".to_string(),
                ip: IpAddr::V4(Ipv4Addr::new(169, 254, 20, 1)),
                prefix_len: 16,
                is_ipv4: true,
                is_link_local: true,
                is_ipv4_link_local: true,
                is_loopback: false,
                kind: LinkKind::UsbGadget,
                speed_mbps: Some(5_000),
                oper_state: Some("up".to_string()),
                driver: Some("cdc_ncm".to_string()),
                modalias: None,
                adapter_guid: None,
            },
            NetworkLinkInfo {
                name: "wlan0".to_string(),
                ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                prefix_len: 24,
                is_ipv4: true,
                is_link_local: false,
                is_ipv4_link_local: false,
                is_loopback: false,
                kind: LinkKind::LanWifi,
                speed_mbps: Some(1200),
                oper_state: Some("up".to_string()),
                driver: Some("iwlwifi".to_string()),
                modalias: None,
                adapter_guid: None,
            },
        ];

        let now = Utc::now();
        let wifi_peer = classify_peer_from_beacon(
            &parsed,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 55)),
            &local_links,
            now,
        );
        let gadget_peer = classify_peer_from_beacon(
            &parsed,
            IpAddr::V4(Ipv4Addr::new(169, 254, 20, 2)),
            &local_links,
            now,
        );
        let tb_peer = classify_peer_from_beacon(
            &parsed,
            IpAddr::V4(Ipv4Addr::new(169, 254, 10, 2)),
            &local_links,
            now,
        );

        let mut peers = vec![wifi_peer, gadget_peer, tb_peer];
        sort_peers(&mut peers);

        assert_eq!(peers[0].link_kind, LinkKind::Usb4Thunderbolt);
        assert_eq!(peers[0].theoretical_mbps, 20_000);
        assert_eq!(peers[1].link_kind, LinkKind::UsbGadget);
        assert_eq!(peers[1].theoretical_mbps, 5_000);
        assert_eq!(peers[2].link_kind, LinkKind::LanWifi);
        assert_eq!(peers[2].theoretical_mbps, 866);

        let targets = collect_broadcast_targets(DEFAULT_DISCOVERY_PORT);
        assert!(targets.contains(&SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::BROADCAST,
            DEFAULT_DISCOVERY_PORT
        ))));
    }

    #[test]
    fn transport_stream_header_encode_decode() {
        let token = [0xABu8; 16];
        let hdr = TransportStreamHeader::new(token, 42);
        let encoded = hdr.encode();
        assert_eq!(&encoded[..4], b"CBST");
        assert_eq!(encoded.len(), STREAM_PREAMBLE_LEN);

        let decoded = TransportStreamHeader::decode(&encoded).expect("valid preamble");
        assert_eq!(decoded, hdr);

        let mut bad = encoded;
        bad[0] = b'X';
        assert!(matches!(
            TransportStreamHeader::decode(&bad),
            Err(TransportError::InvalidPreamble(_))
        ));
    }

    #[tokio::test]
    async fn multistream_tcp_tls_transfer_nested_and_compression() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();

        let bundle = src_dir.path().join("ModPack");
        fs::create_dir_all(bundle.join("empty_sub")).unwrap();
        fs::create_dir_all(bundle.join("data").join("nested")).unwrap();

        let compressible = b"CableBeam TLS 1.3 multi-stream benchmark payload\n".repeat(600);
        let incompressible: Vec<u8> = (0..120_000).map(|i| ((i * 73 + 19) % 251) as u8).collect();
        fs::write(bundle.join("readme.log"), &compressible).unwrap();
        fs::write(bundle.join("data").join("nested").join("archive.bin"), &incompressible).unwrap();
        fs::write(bundle.join("zero.dat"), b"").unwrap();

        let cfg = TransferConfig {
            chunk_size: 8192,
            max_streams: 4,
            compression: CompressionMode::Auto,
            zstd_level: 3,
            verify_full_file_hash: true,
        };

        let server = Arc::new(
            ReceiveServer::bind(
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
                dst_dir.path().to_path_buf(),
                "482910".to_string(),
                "receiver-node".to_string(),
                cfg.clone(),
            )
            .await
            .unwrap(),
        );
        let addr = server.local_addr();
        let mut events_rx = server.subscribe_events();

        let srv_clone = Arc::clone(&server);
        let recv_task = tokio::spawn(async move { srv_clone.accept_one(|_, _, _, _| Ok(())).await });

        let (prog_tx, prog_rx) = watch::channel::<Option<TransferProgress>>(None);
        let send_prog = send_over_tcp(
            addr,
            &[bundle],
            "482910",
            "sender-node",
            cfg,
            Some(prog_tx),
        )
        .await
        .expect("send_over_tcp should succeed");

        let recv_prog = recv_task
            .await
            .expect("recv task join")
            .expect("accept_one should succeed");

        assert_eq!(send_prog.state, TransferState::Completed);
        assert_eq!(recv_prog.state, TransferState::Completed);
        assert_eq!(send_prog.total_bytes, (compressible.len() + incompressible.len()) as u64);
        assert_eq!(recv_prog.bytes_transferred, send_prog.total_bytes);
        assert!(send_prog.compressed_saved_bytes > 0);
        assert_eq!(
            prog_rx.borrow().as_ref().map(|p| p.state),
            Some(TransferState::Completed)
        );

        assert!(dst_dir.path().join("ModPack").join("empty_sub").is_dir());
        assert_eq!(
            fs::read(dst_dir.path().join("ModPack").join("readme.log")).unwrap(),
            compressible
        );
        assert_eq!(
            fs::read(dst_dir.path().join("ModPack").join("data").join("nested").join("archive.bin"))
                .unwrap(),
            incompressible
        );
        assert_eq!(
            fs::read(dst_dir.path().join("ModPack").join("zero.dat")).unwrap(),
            b""
        );
        assert!(!dst_dir.path().join(".cablebeam").exists());

        let mut saw_started = false;
        let mut saw_completed = false;
        while let Ok(ev) = events_rx.try_recv() {
            match ev {
                ReceiveEvent::TransferStarted { .. } => saw_started = true,
                ReceiveEvent::TransferCompleted { .. } => saw_completed = true,
                _ => {}
            }
        }
        assert!(saw_started && saw_completed);
    }

    #[tokio::test]
    async fn tcp_tls_rejects_wrong_pin() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();
        let file = src_dir.path().join("secret.txt");
        fs::write(&file, b"classified").unwrap();

        let cfg = TransferConfig::default();
        let server = Arc::new(
            ReceiveServer::bind(
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
                dst_dir.path().to_path_buf(),
                "123456".to_string(),
                "receiver".to_string(),
                cfg.clone(),
            )
            .await
            .unwrap(),
        );
        let addr = server.local_addr();
        let srv_clone = Arc::clone(&server);
        let recv_task = tokio::spawn(async move { srv_clone.accept_one(|_, _, _, _| Ok(())).await });

        let send_res = send_over_tcp(addr, &[file], "999999", "sender", cfg, None).await;
        let recv_res = recv_task.await.unwrap();

        assert!(matches!(
            send_res,
            Err(TransportError::Core(CoreError::AuthenticationFailed(_)))
        ));
        assert!(matches!(
            recv_res,
            Err(TransportError::Core(CoreError::AuthenticationFailed(_)))
        ));
        assert!(!dst_dir.path().join("secret.txt").exists());
    }

    #[tokio::test]
    async fn tcp_tls_resumes_after_partial_transfer() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();

        let file = src_dir.path().join("large_archive.pak");
        let payload: Vec<u8> = (0..65_536).map(|i| ((i * 29 + 7) % 256) as u8).collect();
        fs::write(&file, &payload).unwrap();

        let cfg = TransferConfig {
            chunk_size: 4096, // 16 chunks
            max_streams: 4,
            compression: CompressionMode::Auto,
            zstd_level: 3,
            verify_full_file_hash: true,
        };

        let manifest =
            scan_sources_with_chunk_size(std::slice::from_ref(&file), cfg.chunk_size).unwrap();
        let pre_chunks = 6u64;
        {
            let store = ResumeStore::open_or_create(
                dst_dir.path(),
                &manifest.transfer_id,
                cfg.chunk_size,
                &manifest.to_file_entries(),
            )
            .unwrap();
            for idx in 0..pre_chunks {
                let start = (idx as usize) * 4096;
                let end = start + 4096;
                let slice = &payload[start..end];
                let digest = hash_chunk(slice);
                store.write_verified_chunk(0, idx, slice, &digest).unwrap();
            }
        }

        let server = Arc::new(
            ReceiveServer::bind(
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
                dst_dir.path().to_path_buf(),
                "554433".to_string(),
                "receiver".to_string(),
                cfg.clone(),
            )
            .await
            .unwrap(),
        );
        let addr = server.local_addr();
        let srv_clone = Arc::clone(&server);
        let recv_task = tokio::spawn(async move { srv_clone.accept_one(|_, _, _, _| Ok(())).await });

        let send_prog = send_over_tcp(addr, &[file], "554433", "sender", cfg, None)
            .await
            .expect("resumed send should succeed");
        let recv_prog = recv_task.await.unwrap().expect("resumed recv should succeed");

        let expected_skipped = pre_chunks * 4096;
        let expected_transferred = payload.len() as u64 - expected_skipped;
        assert_eq!(send_prog.bytes_skipped_resumed, expected_skipped);
        assert_eq!(recv_prog.bytes_skipped_resumed, expected_skipped);
        assert_eq!(send_prog.bytes_transferred, expected_transferred);
        assert_eq!(recv_prog.bytes_transferred, expected_transferred);
        assert_eq!(
            fs::read(dst_dir.path().join("large_archive.pak")).unwrap(),
            payload
        );
        assert!(!dst_dir.path().join(".cablebeam").exists());
    }

    #[tokio::test]
    async fn multipath_send_uses_several_links_at_once() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();
        let file = src_dir.path().join("multi_link.bin");
        let payload: Vec<u8> = (0..131_072)
            .map(|i| ((i * 47 + 11) % 251) as u8)
            .collect();
        fs::write(&file, &payload).unwrap();

        let cfg = TransferConfig {
            chunk_size: 4096,
            max_streams: 6,
            compression: CompressionMode::Auto,
            zstd_level: 3,
            verify_full_file_hash: true,
        };

        // One receiver on all interfaces: 127.0.0.1 and 127.0.0.2 both reach it.
        let server = Arc::new(
            ReceiveServer::bind(
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
                dst_dir.path().to_path_buf(),
                "771122".to_string(),
                "receiver".to_string(),
                cfg.clone(),
            )
            .await
            .unwrap(),
        );
        let port = server.local_addr().port();
        let srv_clone = Arc::clone(&server);
        let recv_task = tokio::spawn(async move { srv_clone.accept_one(|_, _, _, _| Ok(())).await });

        let links = vec![
            PeerLink::new(
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), port)),
                1_000,
                "link-a",
            ),
            PeerLink::new(
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), port)),
                1_000,
                "link-b",
            ),
        ];

        let send_prog = send_over_links(&links, &[file], "771122", "sender", cfg, None)
            .await
            .expect("multipath send should succeed");
        let recv_prog = recv_task
            .await
            .expect("recv task join")
            .expect("multipath recv should succeed");

        assert_eq!(send_prog.state, TransferState::Completed);
        assert_eq!(recv_prog.state, TransferState::Completed);
        assert_eq!(recv_prog.bytes_transferred, payload.len() as u64);
        assert_eq!(fs::read(dst_dir.path().join("multi_link.bin")).unwrap(), payload);
    }
}
