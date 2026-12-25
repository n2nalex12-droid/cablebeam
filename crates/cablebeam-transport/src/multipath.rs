//! Multipath link scheduler.
//!
//! CableBeam often sees the same peer over several links at once: a USB4 /
//! Thunderbolt link, USB gadget (CDC-NCM) links, USB-to-Ethernet adapters and
//! LAN / Wi-Fi. The scheduler uses **all** of them for one transfer at the same time:
//!
//! 1. Every link gets at least one TLS data stream.
//! 2. The remaining streams are shared in proportion to each link's speed
//!    (largest-remainder rounding).
//! 3. Data streams pull 4 MiB chunks from one shared queue, so a slow link
//!    naturally wins fewer chunks without blocking the others.
//! 4. If a link cannot connect, its streams fail over to the other links.

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr},
};

use cablebeam_usb::doctor::{LinkKind, NetworkLinkInfo};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

/// One usable network link to a peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerLink {
    /// Peer socket address reachable over this link.
    pub addr: SocketAddr,
    /// Link speed in Mbps (negotiated or estimated). `0` means unknown.
    pub speed_mbps: u32,
    /// Human-readable link label (interface, cable or link kind).
    pub label: String,
}

impl PeerLink {
    /// Build a link with an explicit speed and label.
    pub fn new(addr: SocketAddr, speed_mbps: u32, label: impl Into<String>) -> Self {
        Self {
            addr,
            speed_mbps,
            label: label.into(),
        }
    }

    /// Build a link from an address alone (unknown speed).
    pub fn from_addr(addr: SocketAddr) -> Self {
        Self::new(addr, 0, addr.to_string())
    }

    /// Weight used by the Multipath scheduler. Unknown speeds count as `1`.
    pub fn weight(&self) -> u64 {
        if self.speed_mbps == 0 {
            1
        } else {
            u64::from(self.speed_mbps)
        }
    }
}

/// How many parallel TLS data streams one link gets in a Multipath plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamAssignment {
    pub link: PeerLink,
    pub streams: usize,
}

/// Speed estimate for a peer address, taken from the local network interfaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkEstimate {
    pub speed_mbps: u32,
    pub label: String,
    pub kind: LinkKind,
}

/// Remove duplicate link addresses, keeping the first entry for each address.
pub fn dedupe_links(links: &[PeerLink]) -> Vec<PeerLink> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for link in links {
        if seen.insert(link.addr) {
            out.push(link.clone());
        }
    }
    out
}

/// Order links from fastest to slowest (ties keep their input order).
/// Used to pick the control link and to fail over between links.
pub fn connection_order(links: &[PeerLink]) -> Vec<PeerLink> {
    let mut out = dedupe_links(links);
    out.sort_by_key(|l| std::cmp::Reverse(l.weight()));
    out
}

/// Multipath stream plan: gives every link at least one stream and shares the rest
/// by link speed using largest-remainder rounding.
///
/// If `total_streams` is smaller than the number of links, only the fastest
/// `total_streams` links are used, one stream each.
pub fn plan_streams(links: &[PeerLink], total_streams: usize) -> Vec<StreamAssignment> {
    let unique = dedupe_links(links);
    let total = total_streams.max(1);
    if unique.is_empty() {
        return Vec::new();
    }

    if total <= unique.len() {
        // Keep only the fastest links, then return them in input order.
        let mut fastest = unique.clone();
        fastest.sort_by_key(|l| std::cmp::Reverse(l.weight()));
        let keep: HashSet<SocketAddr> = fastest.iter().take(total).map(|l| l.addr).collect();
        return unique
            .into_iter()
            .filter(|l| keep.contains(&l.addr))
            .map(|link| StreamAssignment { link, streams: 1 })
            .collect();
    }

    let remaining = total - unique.len();
    let sum_w: u64 = unique.iter().map(PeerLink::weight).sum();
    let mut extra = vec![0usize; unique.len()];
    let mut remainders: Vec<(u64, usize)> = Vec::with_capacity(unique.len());
    let mut used = 0usize;

    for (i, link) in unique.iter().enumerate() {
        let num = remaining as u64 * link.weight();
        let share = (num / sum_w) as usize;
        extra[i] = share;
        used += share;
        remainders.push((num % sum_w, i));
    }

    // Largest-remainder pass: hand out the streams that integer division left.
    remainders.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let mut leftover = remaining - used;
    let mut k = 0usize;
    while leftover > 0 && !remainders.is_empty() {
        extra[remainders[k % remainders.len()].1] += 1;
        leftover -= 1;
        k += 1;
    }

    unique
        .into_iter()
        .enumerate()
        .map(|(i, link)| StreamAssignment {
            link,
            streams: 1 + extra[i],
        })
        .collect()
}

/// Flatten a Multipath plan into one address per data stream, interleaved so the
/// first streams already cover every link (round-robin across links).
pub fn stream_addrs(plan: &[StreamAssignment]) -> Vec<SocketAddr> {
    let rounds = plan.iter().map(|a| a.streams).max().unwrap_or(0);
    let mut out = Vec::new();
    for round in 0..rounds {
        for assignment in plan {
            if assignment.streams > round {
                out.push(assignment.link.addr);
            }
        }
    }
    out
}

const fn default_speed_for_kind(kind: LinkKind) -> u32 {
    match kind {
        LinkKind::Usb4Thunderbolt => 20_000,
        LinkKind::UsbGadget => 5_000,
        LinkKind::UsbBridge => 5_000,
        LinkKind::DirectEthernet => 1_000,
        LinkKind::LanWifi => 866,
        LinkKind::Loopback => 10_000,
    }
}

fn subnet_matches(local: Ipv4Addr, prefix_len: u8, peer: Ipv4Addr) -> bool {
    let mask: u32 = if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix_len)
    };
    (u32::from(local) & mask) == (u32::from(peer) & mask)
}

/// Estimate the speed and label of the local link that reaches `peer`, using
/// the network interfaces reported by the CableBeam doctor.
pub fn estimate_link_for_peer(peer: IpAddr, local_links: &[NetworkLinkInfo]) -> LinkEstimate {
    if peer.is_loopback() {
        return LinkEstimate {
            speed_mbps: default_speed_for_kind(LinkKind::Loopback),
            label: "loopback".to_string(),
            kind: LinkKind::Loopback,
        };
    }

    let mut candidates: Vec<&NetworkLinkInfo> = local_links
        .iter()
        .filter(|link| !link.is_loopback)
        .filter(|link| match (peer, link.ip) {
            (IpAddr::V4(peer_v4), IpAddr::V4(local_v4)) => {
                subnet_matches(local_v4, link.prefix_len, peer_v4)
            }
            (IpAddr::V6(peer_v6), IpAddr::V6(local_v6)) => {
                peer_v6 == local_v6
                    || (link.is_link_local
                        && peer_v6.is_unicast_link_local()
                        && local_v6.is_unicast_link_local())
            }
            _ => false,
        })
        .collect();

    candidates.sort_by(|a, b| {
        b.prefix_len
            .cmp(&a.prefix_len)
            .then_with(|| b.kind.priority_rank().cmp(&a.kind.priority_rank()))
            .then_with(|| {
                b.speed_mbps
                    .unwrap_or(0)
                    .cmp(&a.speed_mbps.unwrap_or(0))
            })
    });

    if let Some(best) = candidates.first() {
        return LinkEstimate {
            speed_mbps: best
                .speed_mbps
                .unwrap_or_else(|| default_speed_for_kind(best.kind)),
            label: format!("{} ({})", best.name, best.kind),
            kind: best.kind,
        };
    }

    if let IpAddr::V4(v4) = peer {
        if v4.is_link_local() {
            if let Some(best) = local_links.iter().find(|l| l.is_ipv4_link_local) {
                return LinkEstimate {
                    speed_mbps: best
                        .speed_mbps
                        .unwrap_or(5_000),
                    label: format!("{} (link-local)", best.name),
                    kind: best.kind,
                };
            }
        }
    }

    LinkEstimate {
        speed_mbps: 0,
        label: peer.to_string(),
        kind: LinkKind::LanWifi,
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddrV4;

    use super::*;

    fn link(port: u16, speed: u32) -> PeerLink {
        PeerLink::new(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(169, 254, 10, 2), port)),
            speed,
            format!("link-{port}"),
        )
    }

    #[test]
    fn plan_splits_evenly_for_equal_links() {
        let links = vec![link(1, 5_000), link(2, 5_000), link(3, 5_000), link(4, 5_000)];
        let plan = plan_streams(&links, 8);
        assert_eq!(plan.len(), 4);
        assert!(plan.iter().all(|a| a.streams == 2));
        assert_eq!(stream_addrs(&plan).len(), 8);
    }

    #[test]
    fn plan_weights_faster_links_more() {
        let links = vec![link(1, 480), link(2, 20_000), link(3, 5_000), link(4, 1_000)];
        let plan = plan_streams(&links, 16);
        // 4 base streams + 12 shared by speed:
        // 480 Mbps -> 1, 20000 -> 10, 5000 -> 3, 1000 -> 2 (sum 16)
        let total: usize = plan.iter().map(|a| a.streams).sum();
        assert_eq!(total, 16);
        let streams_for = |speed: u32| {
            plan.iter()
                .find(|a| a.link.speed_mbps == speed)
                .map(|a| a.streams)
                .unwrap()
        };
        assert_eq!(streams_for(480), 1);
        assert_eq!(streams_for(20_000), 10);
        assert_eq!(streams_for(5_000), 3);
        assert_eq!(streams_for(1_000), 2);
        assert!(plan.iter().all(|a| a.streams >= 1));
    }

    #[test]
    fn plan_uses_only_fastest_links_when_streams_are_few() {
        let links = vec![link(1, 480), link(2, 20_000), link(3, 1_000), link(4, 5_000)];
        let plan = plan_streams(&links, 2);
        assert_eq!(plan.len(), 2);
        let speeds: Vec<u32> = plan.iter().map(|a| a.link.speed_mbps).collect();
        assert_eq!(speeds, vec![20_000, 5_000]);
        assert!(plan.iter().all(|a| a.streams == 1));
    }

    #[test]
    fn plan_treats_unknown_speeds_as_equal() {
        let links = vec![link(1, 0), link(2, 0)];
        let plan = plan_streams(&links, 4);
        assert_eq!(plan.iter().map(|a| a.streams).collect::<Vec<_>>(), vec![2, 2]);
    }

    #[test]
    fn plan_dedupes_addresses_and_handles_empty() {
        let links = vec![link(1, 5_000), link(1, 20_000), link(2, 5_000)];
        let plan = plan_streams(&links, 6);
        assert_eq!(plan.len(), 2);
        let deduped = dedupe_links(&links);
        assert_eq!(deduped.len(), 2);
        assert_eq!(deduped[0].speed_mbps, 5_000);
        assert!(plan_streams(&[], 4).is_empty());
        assert_eq!(plan_streams(&links, 1).len(), 1);
    }

    #[test]
    fn stream_addrs_interleave_links() {
        let plan = vec![
            StreamAssignment { link: link(1, 5_000), streams: 3 },
            StreamAssignment { link: link(2, 1_000), streams: 1 },
        ];
        let addrs = stream_addrs(&plan);
        assert_eq!(addrs.len(), 4);
        assert_eq!(addrs[0].port(), 1);
        assert_eq!(addrs[1].port(), 2);
        assert_eq!(addrs[2].port(), 1);
        assert_eq!(addrs[3].port(), 1);
    }

    #[test]
    fn connection_order_prefers_fast_links() {
        let order = connection_order(&[link(1, 480), link(2, 20_000), link(3, 5_000)]);
        let speeds: Vec<u32> = order.iter().map(|l| l.speed_mbps).collect();
        assert_eq!(speeds, vec![20_000, 5_000, 480]);
    }

    #[test]
    fn estimates_link_speed_from_local_interfaces() {
        let local = vec![NetworkLinkInfo {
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
        }];
        let est = estimate_link_for_peer(IpAddr::V4(Ipv4Addr::new(169, 254, 10, 2)), &local);
        assert_eq!(est.speed_mbps, 20_000);
        assert_eq!(est.kind, LinkKind::Usb4Thunderbolt);
        assert!(est.label.contains("thunderbolt0"));

        let unknown = estimate_link_for_peer(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), &local);
        assert_eq!(unknown.speed_mbps, 0);
    }
}
