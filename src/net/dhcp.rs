//! DHCP client: obtain an IPv4 lease via the DISCOVER → OFFER → REQUEST → ACK exchange.
//! QEMU's user network runs a DHCP server (at the gateway), so this works with no external
//! network — the guest broadcasts a DISCOVER and the server hands back a lease.

use super::{
    ethernet, ipv4, mac, parse_udp, poll_reply, udp, Ipv4Addr, MacAddr, BROADCAST, ETHERTYPE_IPV4,
    PROTO_UDP,
};
use alloc::vec::Vec;

const OP_REQUEST: u8 = 1;
const MAGIC: [u8; 4] = [0x63, 0x82, 0x53, 0x63];
const DISCOVER: u8 = 1;
const OFFER: u8 = 2;
const REQUEST: u8 = 3;
const ACK: u8 = 5;
const CLIENT_PORT: u16 = 68;
const SERVER_PORT: u16 = 67;

/// A DHCP lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lease {
    pub ip: Ipv4Addr,
    pub server: Ipv4Addr,
    pub gateway: Ipv4Addr,
    pub dns: Ipv4Addr,
    pub subnet: Ipv4Addr,
}

/// Build a BOOTP/DHCP message body (before UDP/IP wrapping).
fn build(
    mac: MacAddr,
    xid: u32,
    msg_type: u8,
    req_ip: Option<Ipv4Addr>,
    server: Option<Ipv4Addr>,
) -> Vec<u8> {
    let mut p = Vec::with_capacity(300);
    p.extend_from_slice(&[OP_REQUEST, 1, 6, 0]); // op, htype=Ethernet, hlen=6, hops
    p.extend_from_slice(&xid.to_be_bytes());
    p.extend_from_slice(&[0, 0]); // secs
    p.extend_from_slice(&0x8000u16.to_be_bytes()); // flags: broadcast reply
    p.extend_from_slice(&[0; 16]); // ciaddr/yiaddr/siaddr/giaddr
    p.extend_from_slice(&mac);
    p.extend_from_slice(&[0; 10]); // rest of the 16-byte chaddr
    p.extend_from_slice(&[0; 192]); // sname(64) + file(128)
    p.extend_from_slice(&MAGIC);
    p.extend_from_slice(&[53, 1, msg_type]); // option 53: message type
    if let Some(ip) = req_ip {
        p.push(50);
        p.push(4);
        p.extend_from_slice(&ip); // option 50: requested IP
    }
    if let Some(s) = server {
        p.push(54);
        p.push(4);
        p.extend_from_slice(&s); // option 54: server identifier
    }
    p.extend_from_slice(&[55, 4, 1, 3, 6, 15]); // option 55: params (subnet, router, dns, domain)
    p.push(255); // end
    p
}

/// Wrap a DHCP body in UDP/IPv4/Ethernet, broadcast from 0.0.0.0.
fn frame(mac: MacAddr, body: &[u8]) -> Vec<u8> {
    let src = [0, 0, 0, 0];
    let dst = [255, 255, 255, 255];
    let u = udp(src, dst, CLIENT_PORT, SERVER_PORT, body);
    let ip = ipv4(src, dst, PROTO_UDP, &u);
    ethernet(BROADCAST, mac, ETHERTYPE_IPV4, &ip)
}

/// Parse a DHCP reply of `want_type` with matching `xid`, returning the offered lease.
pub fn parse(payload: &[u8], want_type: u8, xid: u32) -> Option<Lease> {
    if payload.len() < 240 || payload[4..8] != xid.to_be_bytes() || payload[236..240] != MAGIC {
        return None;
    }
    let ip: Ipv4Addr = payload[16..20].try_into().ok()?; // yiaddr
    let (mut msg_type, mut server, mut gateway, mut dns, mut subnet) =
        (0u8, [0; 4], [0; 4], [0; 4], [0; 4]);
    let mut i = 240;
    while i + 1 < payload.len() {
        let opt = payload[i];
        if opt == 255 {
            break;
        }
        if opt == 0 {
            i += 1;
            continue;
        }
        let len = payload[i + 1] as usize;
        let val = payload.get(i + 2..i + 2 + len)?;
        match opt {
            53 if len >= 1 => msg_type = val[0],
            54 if len >= 4 => server = val[0..4].try_into().ok()?,
            3 if len >= 4 => gateway = val[0..4].try_into().ok()?,
            6 if len >= 4 => dns = val[0..4].try_into().ok()?,
            1 if len >= 4 => subnet = val[0..4].try_into().ok()?,
            _ => {}
        }
        i += 2 + len;
    }
    (msg_type == want_type).then_some(Lease {
        ip,
        server,
        gateway,
        dns,
        subnet,
    })
}

/// Run the DHCP handshake and return the acquired lease, or `None` on timeout.
pub fn acquire() -> Option<Lease> {
    let mac = mac()?;
    // A per-boot transaction id (TSC-derived so retries within a boot differ).
    let xid = 0x424C_0000 | (super::rdtsc() as u32 & 0xFFFF);

    let discover = frame(mac, &build(mac, xid, DISCOVER, None, None));
    let offer = poll_reply(&discover, 3000, |f| {
        let (_, _, payload) = parse_udp(f, CLIENT_PORT)?;
        parse(&payload, OFFER, xid)
    })?;

    let request = frame(
        mac,
        &build(mac, xid, REQUEST, Some(offer.ip), Some(offer.server)),
    );
    poll_reply(&request, 3000, |f| {
        let (_, _, payload) = parse_udp(f, CLIENT_PORT)?;
        parse(&payload, ACK, xid)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test_case]
    fn build_and_parse_roundtrip() {
        let mac = [0x52, 0x54, 0, 0x12, 0x34, 0x56];
        let xid = 0x1234_5678;
        // A DISCOVER we build has the right op/xid/magic and message type.
        let body = build(mac, xid, DISCOVER, None, None);
        assert_eq!(body[0], OP_REQUEST);
        assert_eq!(body[4..8], xid.to_be_bytes());
        assert_eq!(body[236..240], MAGIC);

        // Craft the ACK a server would send and parse the lease out of it.
        let mut ack = build(mac, xid, ACK, None, None);
        ack[16..20].copy_from_slice(&[10, 0, 2, 15]); // yiaddr
                                                      // Append server-id / router / dns / subnet options before the 255 terminator.
        let end = ack.iter().rposition(|&b| b == 255).unwrap();
        let mut opts = alloc::vec![
            54, 4, 10, 0, 2, 2, 3, 4, 10, 0, 2, 2, 6, 4, 10, 0, 2, 3, 1, 4, 255, 255, 255, 0
        ];
        opts.push(255);
        ack.splice(end.., opts);
        let lease = parse(&ack, ACK, xid).expect("ACK should parse");
        assert_eq!(lease.ip, [10, 0, 2, 15]);
        assert_eq!(lease.server, [10, 0, 2, 2]);
        assert_eq!(lease.gateway, [10, 0, 2, 2]);
        assert_eq!(lease.dns, [10, 0, 2, 3]);
        assert_eq!(lease.subnet, [255, 255, 255, 0]);
        // Wrong xid or type ⇒ no match.
        assert!(parse(&ack, OFFER, xid).is_none());
        assert!(parse(&ack, ACK, 0).is_none());
    }
}
