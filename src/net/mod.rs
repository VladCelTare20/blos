//! Networking: the e1000 driver plus just enough of a stack to speak Ethernet, ARP, IPv4, and
//! ICMP — enough to resolve a neighbour's MAC and ping it. Protocol framing is pure and
//! unit-tested; the driver and the poll loops touch hardware.
//!
//! Addressing matches QEMU's default user-mode network (SLIRP): the guest is 10.0.2.15 with a
//! gateway at 10.0.2.2 that answers ARP and ICMP.

pub mod e1000;

use crate::pci;
use alloc::vec::Vec;
use e1000::E1000;
use spin::Mutex;
use x86_64::structures::paging::{FrameAllocator, OffsetPageTable, Size4KiB};

pub type MacAddr = [u8; 6];
pub type Ipv4Addr = [u8; 4];

pub const BROADCAST: MacAddr = [0xFF; 6];
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

pub mod dhcp;
pub mod dns;
pub mod socket;
pub mod tcp;

/// This guest's address on QEMU's user network, and its gateway.
pub const OUR_IP: Ipv4Addr = [10, 0, 2, 15];
pub const GATEWAY_IP: Ipv4Addr = [10, 0, 2, 2];

static NIC: Mutex<Option<E1000>> = Mutex::new(None);

/// Bring up the NIC if an e1000 is present. Returns whether one was found.
pub fn init(
    mapper: &mut OffsetPageTable,
    fa: &mut impl FrameAllocator<Size4KiB>,
    phys_offset: u64,
) -> bool {
    match pci::find(0x8086, 0x100e) {
        Some(dev) => {
            let nic = E1000::init(&dev, mapper, fa, phys_offset);
            *NIC.lock() = Some(nic);
            true
        }
        None => false,
    }
}

/// This host's MAC, or `None` if no NIC is up.
pub fn mac() -> Option<MacAddr> {
    NIC.lock().as_ref().map(|n| n.mac())
}

/// Whether the link is up.
pub fn link_up() -> bool {
    NIC.lock().as_ref().is_some_and(|n| n.link_up())
}

/// Transmit a raw Ethernet frame.
pub fn transmit(frame: &[u8]) {
    if let Some(n) = NIC.lock().as_mut() {
        n.transmit(frame);
    }
}

/// Poll for one received Ethernet frame.
pub fn receive() -> Option<Vec<u8>> {
    NIC.lock().as_mut().and_then(|n| n.receive())
}

// --- framing (pure) ---

/// The one's-complement Internet checksum over `data`.
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Wrap `payload` in an Ethernet II frame.
pub fn ethernet(dst: MacAddr, src: MacAddr, ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(14 + payload.len());
    f.extend_from_slice(&dst);
    f.extend_from_slice(&src);
    f.extend_from_slice(&ethertype.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// Build a broadcast ARP request asking who has `target_ip`.
pub fn arp_request(src_mac: MacAddr, src_ip: Ipv4Addr, target_ip: Ipv4Addr) -> Vec<u8> {
    let mut a = Vec::with_capacity(28);
    a.extend_from_slice(&[0x00, 0x01]); // htype = Ethernet
    a.extend_from_slice(&[0x08, 0x00]); // ptype = IPv4
    a.push(6); // hlen
    a.push(4); // plen
    a.extend_from_slice(&[0x00, 0x01]); // oper = request
    a.extend_from_slice(&src_mac);
    a.extend_from_slice(&src_ip);
    a.extend_from_slice(&[0; 6]); // target hardware addr unknown
    a.extend_from_slice(&target_ip);
    ethernet(BROADCAST, src_mac, ETHERTYPE_ARP, &a)
}

/// If `frame` is an ARP reply from `want_ip`, return the sender's MAC.
pub fn parse_arp_reply(frame: &[u8], want_ip: Ipv4Addr) -> Option<MacAddr> {
    if frame.len() < 14 + 28 || u16::from_be_bytes([frame[12], frame[13]]) != ETHERTYPE_ARP {
        return None;
    }
    let a = &frame[14..];
    if u16::from_be_bytes([a[6], a[7]]) != 2 {
        return None; // not a reply
    }
    let sha: MacAddr = a[8..14].try_into().ok()?;
    let spa: Ipv4Addr = a[14..18].try_into().ok()?;
    (spa == want_ip).then_some(sha)
}

/// Wrap `payload` in an IPv4 header from `src` to `dst`.
pub fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload: &[u8]) -> Vec<u8> {
    let total = 20 + payload.len();
    let mut h = Vec::with_capacity(total);
    h.extend_from_slice(&[0x45, 0x00]); // IPv4, IHL 5, DSCP 0
    h.extend_from_slice(&(total as u16).to_be_bytes());
    h.extend_from_slice(&[0x00, 0x00]); // identification
    h.extend_from_slice(&[0x40, 0x00]); // don't-fragment
    h.push(64); // TTL
    h.push(proto);
    h.extend_from_slice(&[0x00, 0x00]); // checksum placeholder
    h.extend_from_slice(&src);
    h.extend_from_slice(&dst);
    let ck = checksum(&h);
    h[10..12].copy_from_slice(&ck.to_be_bytes());
    h.extend_from_slice(payload);
    h
}

/// The transport checksum over the IPv4 pseudo-header + `segment` (TCP or UDP).
pub fn transport_checksum(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, segment: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + segment.len());
    pseudo.extend_from_slice(&src);
    pseudo.extend_from_slice(&dst);
    pseudo.push(0);
    pseudo.push(proto);
    pseudo.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(segment);
    checksum(&pseudo)
}

/// Build a UDP datagram (with pseudo-header checksum) from `src_port` to `dst_port`.
pub fn udp(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let len = 8 + payload.len();
    let mut u = Vec::with_capacity(len);
    u.extend_from_slice(&src_port.to_be_bytes());
    u.extend_from_slice(&dst_port.to_be_bytes());
    u.extend_from_slice(&(len as u16).to_be_bytes());
    u.extend_from_slice(&[0, 0]); // checksum placeholder
    u.extend_from_slice(payload);
    let ck = transport_checksum(src_ip, dst_ip, PROTO_UDP, &u);
    let ck = if ck == 0 { 0xFFFF } else { ck }; // 0 means "no checksum"; send all-ones instead
    u[6..8].copy_from_slice(&ck.to_be_bytes());
    u
}

/// If `frame` is an IPv4/UDP datagram destined for `dst_port`, return `(src_ip, src_port, payload)`.
pub fn parse_udp(frame: &[u8], dst_port: u16) -> Option<(Ipv4Addr, u16, Vec<u8>)> {
    if frame.len() < 14 + 20 || u16::from_be_bytes([frame[12], frame[13]]) != ETHERTYPE_IPV4 {
        return None;
    }
    let ip = &frame[14..];
    let ihl = (ip[0] & 0x0F) as usize * 4;
    if ip[9] != PROTO_UDP || ip.len() < ihl + 8 {
        return None;
    }
    let src_ip: Ipv4Addr = ip[12..16].try_into().ok()?;
    let udp = &ip[ihl..];
    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
    if u16::from_be_bytes([udp[2], udp[3]]) != dst_port {
        return None;
    }
    let ulen = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    let end = ulen.min(udp.len());
    if end < 8 {
        return None;
    }
    Some((src_ip, src_port, udp[8..end].to_vec()))
}

/// Build an ICMP echo request (ping) with the given identifier/sequence.
pub fn icmp_echo(id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(8 + payload.len());
    m.extend_from_slice(&[8, 0, 0, 0]); // type 8 (echo request), code 0, checksum placeholder
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&seq.to_be_bytes());
    m.extend_from_slice(payload);
    let ck = checksum(&m);
    m[2..4].copy_from_slice(&ck.to_be_bytes());
    m
}

/// Whether `frame` is an ICMP echo reply from `from_ip`.
pub fn is_icmp_echo_reply(frame: &[u8], from_ip: Ipv4Addr) -> bool {
    if frame.len() < 14 + 20 + 8 || u16::from_be_bytes([frame[12], frame[13]]) != ETHERTYPE_IPV4 {
        return false;
    }
    let ip = &frame[14..];
    let ihl = (ip[0] & 0x0F) as usize * 4;
    if ip[9] != PROTO_ICMP || frame.len() < 14 + ihl + 1 {
        return false;
    }
    let src: Ipv4Addr = match ip[12..16].try_into() {
        Ok(s) => s,
        Err(_) => return false,
    };
    ip[ihl] == 0 && src == from_ip // ICMP type 0 = echo reply
}

// --- high-level operations (poll the NIC) ---

pub(crate) fn rdtsc() -> u64 {
    // SAFETY: RDTSC only reads the cycle counter.
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// Poll `receive()` for up to `timeout_ms`, re-sending `probe` every ~200 ms, applying `f` to
/// each received frame and returning the first `Some` result. Shared by the higher protocols.
pub(crate) fn poll_reply<T>(
    probe: &[u8],
    timeout_ms: u64,
    mut f: impl FnMut(&[u8]) -> Option<T>,
) -> Option<T> {
    let hz = crate::apic::tsc_hz().max(1);
    let deadline = rdtsc() + hz / 1000 * timeout_ms;
    let mut next_probe = rdtsc();
    while rdtsc() < deadline {
        if !probe.is_empty() && rdtsc() >= next_probe {
            transmit(probe);
            next_probe = rdtsc() + hz / 5;
        }
        if let Some(frame) = receive() {
            if let Some(v) = f(&frame) {
                return Some(v);
            }
        }
        core::hint::spin_loop();
    }
    None
}

/// Resolve `target_ip`'s MAC via ARP (bounded wait).
pub fn arp_resolve(target_ip: Ipv4Addr) -> Option<MacAddr> {
    let src = mac()?;
    let probe = arp_request(src, OUR_IP, target_ip);
    poll_reply(&probe, 2000, |frame| parse_arp_reply(frame, target_ip))
}

/// Ping `target_ip` (resolving its MAC first). Returns whether an echo reply came back.
pub fn ping(target_ip: Ipv4Addr) -> bool {
    let Some(src) = mac() else { return false };
    let Some(dst) = arp_resolve(target_ip) else {
        return false;
    };
    let icmp = icmp_echo(1, 1, b"blos-ping");
    let ip = ipv4(OUR_IP, target_ip, PROTO_ICMP, &icmp);
    let probe = ethernet(dst, src, ETHERTYPE_IPV4, &ip);
    poll_reply(&probe, 2000, |frame| {
        is_icmp_echo_reply(frame, target_ip).then_some(())
    })
    .is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test_case]
    fn internet_checksum_matches_reference() {
        // Classic worked example (RFC 1071): sum is 0x0000ffff-complement.
        let data = [0x00u8, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(checksum(&data), 0x220d);
        // A header whose checksum field is set is self-verifying (recomputes to 0x0000's ~).
        let mut ip = ipv4([10, 0, 2, 15], [10, 0, 2, 2], PROTO_ICMP, &[]);
        // Zero the stored checksum and recompute the header → matches the stored value.
        let stored = u16::from_be_bytes([ip[10], ip[11]]);
        ip[10] = 0;
        ip[11] = 0;
        assert_eq!(checksum(&ip[..20]), stored);
    }

    #[test_case]
    fn arp_request_roundtrips_as_reply() {
        let me = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
        let frame = arp_request(me, OUR_IP, GATEWAY_IP);
        assert_eq!(frame.len(), 14 + 28);
        assert_eq!(&frame[0..6], &BROADCAST); // dst broadcast
        assert_eq!(&frame[6..12], &me); // src us
        assert_eq!(u16::from_be_bytes([frame[12], frame[13]]), ETHERTYPE_ARP);
        // Craft the matching reply the gateway would send and parse it back.
        let gw_mac = [0x52, 0x55, 0x0a, 0x00, 0x02, 0x02];
        let mut a = vec![0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x02];
        a.extend_from_slice(&gw_mac);
        a.extend_from_slice(&GATEWAY_IP);
        a.extend_from_slice(&me);
        a.extend_from_slice(&OUR_IP);
        let reply = ethernet(me, gw_mac, ETHERTYPE_ARP, &a);
        assert_eq!(parse_arp_reply(&reply, GATEWAY_IP), Some(gw_mac));
        assert_eq!(parse_arp_reply(&reply, [1, 2, 3, 4]), None); // wrong ip
    }

    #[test_case]
    fn icmp_and_ipv4_framing() {
        let icmp = icmp_echo(0xABCD, 7, b"hi");
        assert_eq!(icmp[0], 8); // echo request
        assert_eq!(checksum(&icmp), 0); // a correct checksum makes the message sum to zero
        let ip = ipv4(OUR_IP, GATEWAY_IP, PROTO_ICMP, &icmp);
        assert_eq!(ip[0] >> 4, 4); // version 4
        assert_eq!(ip[9], PROTO_ICMP);
        // A frame we build as an echo *request* is not an echo *reply*.
        let frame = ethernet(BROADCAST, [0; 6], ETHERTYPE_IPV4, &ip);
        assert!(!is_icmp_echo_reply(&frame, GATEWAY_IP));
    }
}
