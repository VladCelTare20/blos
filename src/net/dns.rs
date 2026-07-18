//! Minimal DNS-over-UDP resolver: send an A-record query, parse the first answer. QEMU's user
//! network runs a DNS server at 10.0.2.3 that forwards to the host resolver.

use super::{
    arp_resolve, ethernet, ipv4, mac, parse_udp, poll_reply, udp, Ipv4Addr, ETHERTYPE_IPV4, OUR_IP,
    PROTO_UDP,
};
use alloc::vec::Vec;

/// QEMU user-net DNS server.
pub const DNS_SERVER: Ipv4Addr = [10, 0, 2, 3];
const SRC_PORT: u16 = 49152;
const DNS_PORT: u16 = 53;

/// Build a standard recursive A-record query for `hostname`.
pub fn build_query(id: u16, hostname: &str) -> Vec<u8> {
    let mut q = Vec::with_capacity(hostname.len() + 18);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes()); // flags: recursion desired
    q.extend_from_slice(&1u16.to_be_bytes()); // qdcount = 1
    q.extend_from_slice(&[0; 6]); // ancount/nscount/arcount
    for label in hostname.split('.').filter(|l| !l.is_empty()) {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0); // root label
    q.extend_from_slice(&1u16.to_be_bytes()); // qtype = A
    q.extend_from_slice(&1u16.to_be_bytes()); // qclass = IN
    q
}

/// Advance past a (possibly compressed) DNS name starting at `i`, returning the offset after it.
fn skip_name(buf: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let len = *buf.get(i)?;
        if len == 0 {
            return Some(i + 1);
        }
        if len & 0xC0 == 0xC0 {
            return Some(i + 2); // 16-bit compression pointer
        }
        i += 1 + len as usize;
    }
}

/// Parse the first A record from a DNS response with matching `id`.
pub fn parse_a(resp: &[u8], id: u16) -> Option<Ipv4Addr> {
    if resp.len() < 12 || resp[0..2] != id.to_be_bytes() {
        return None;
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]);
    let an = u16::from_be_bytes([resp[6], resp[7]]);
    let mut i = 12;
    for _ in 0..qd {
        i = skip_name(resp, i)?;
        i += 4; // qtype + qclass
    }
    for _ in 0..an {
        i = skip_name(resp, i)?;
        let atype = u16::from_be_bytes([*resp.get(i)?, *resp.get(i + 1)?]);
        let rdlen = u16::from_be_bytes([*resp.get(i + 8)?, *resp.get(i + 9)?]) as usize;
        let rdata = i + 10;
        if atype == 1 && rdlen == 4 {
            let a = resp.get(rdata..rdata + 4)?;
            return Some([a[0], a[1], a[2], a[3]]);
        }
        i = rdata + rdlen;
    }
    None
}

/// Resolve `hostname` to an IPv4 address via the DNS server (bounded wait).
pub fn resolve(hostname: &str) -> Option<Ipv4Addr> {
    let src = mac()?;
    let dst = arp_resolve(DNS_SERVER)?;
    let id = super::rdtsc() as u16;
    let query = build_query(id, hostname);
    let u = udp(OUR_IP, DNS_SERVER, SRC_PORT, DNS_PORT, &query);
    let ip = ipv4(OUR_IP, DNS_SERVER, PROTO_UDP, &u);
    let probe = ethernet(dst, src, ETHERTYPE_IPV4, &ip);
    poll_reply(&probe, 3000, |f| {
        let (_, _, payload) = parse_udp(f, SRC_PORT)?;
        parse_a(&payload, id)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test_case]
    fn query_and_answer_parsing() {
        let q = build_query(0xBEEF, "example.com");
        assert_eq!(q[0..2], 0xBEEFu16.to_be_bytes());
        assert_eq!(u16::from_be_bytes([q[4], q[5]]), 1); // one question
                                                         // labels: 7"example" 3"com" 0
        assert_eq!(q[12], 7);
        assert_eq!(&q[13..20], b"example");
        assert_eq!(q[20], 3);

        // A crafted response: header(id, flags, qd=1, an=1) + question + one A answer for 1.2.3.4.
        let mut r = alloc::vec![0xBE, 0xEF, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        r.extend_from_slice(&q[12..]); // the same question (name + qtype/qclass)
        r.extend_from_slice(&[0xC0, 0x0C]); // name pointer to the question
        r.extend_from_slice(&[0, 1, 0, 1]); // type A, class IN
        r.extend_from_slice(&[0, 0, 0, 60]); // ttl
        r.extend_from_slice(&[0, 4]); // rdlength
        r.extend_from_slice(&[1, 2, 3, 4]); // rdata
        assert_eq!(parse_a(&r, 0xBEEF), Some([1, 2, 3, 4]));
        assert_eq!(parse_a(&r, 0x0000), None); // wrong id
    }
}
