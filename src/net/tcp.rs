//! Minimal TCP client: the three-way handshake, send, receive, and an orderly close. Enough to
//! open a connection to a server, exchange a request/response, and hang up. One segment is
//! outstanding at a time and every received segment is acknowledged — small, but correct for a
//! request/response client. Segment framing is pure and unit-tested; the connection drives the
//! NIC.

use super::{
    arp_resolve, ethernet, ipv4, mac, poll_reply, transport_checksum, Ipv4Addr, MacAddr,
    ETHERTYPE_IPV4, GATEWAY_IP, OUR_IP, PROTO_TCP,
};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU16, Ordering};

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const PSH: u8 = 0x08;
pub const ACK: u8 = 0x10;

/// Next ephemeral (client) source port to hand out, cycling through the dynamic/private range
/// 49152..=65535 so a program can hold several client connections at once, each on its own port.
static NEXT_PORT: AtomicU16 = AtomicU16::new(0);

fn ephemeral_port() -> u16 {
    49152u16.wrapping_add(NEXT_PORT.fetch_add(1, Ordering::Relaxed) % 16384)
}

/// A parsed TCP segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub payload: Vec<u8>,
}

/// Build a TCP segment (20-byte header, no options) with the pseudo-header checksum.
#[allow(clippy::too_many_arguments)]
pub fn build_segment(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut s = Vec::with_capacity(20 + payload.len());
    s.extend_from_slice(&src_port.to_be_bytes());
    s.extend_from_slice(&dst_port.to_be_bytes());
    s.extend_from_slice(&seq.to_be_bytes());
    s.extend_from_slice(&ack.to_be_bytes());
    s.push(5 << 4); // data offset = 5 dwords (20 bytes), reserved 0
    s.push(flags);
    s.extend_from_slice(&window.to_be_bytes());
    s.extend_from_slice(&[0, 0]); // checksum placeholder
    s.extend_from_slice(&[0, 0]); // urgent pointer
    s.extend_from_slice(payload);
    let ck = transport_checksum(src_ip, dst_ip, PROTO_TCP, &s);
    s[16..18].copy_from_slice(&ck.to_be_bytes());
    s
}

/// Parse an IPv4/TCP segment addressed to `dst_port` from `from_ip`.
pub fn parse_segment(frame: &[u8], dst_port: u16, from_ip: Ipv4Addr) -> Option<Segment> {
    if frame.len() < 14 + 20 || u16::from_be_bytes([frame[12], frame[13]]) != ETHERTYPE_IPV4 {
        return None;
    }
    let ip = &frame[14..];
    let ihl = (ip[0] & 0x0F) as usize * 4;
    if ip[9] != PROTO_TCP || ip.len() < ihl + 20 {
        return None;
    }
    let src: Ipv4Addr = ip[12..16].try_into().ok()?;
    if src != from_ip {
        return None;
    }
    let total = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    let tcp = &ip[ihl..total.min(ip.len())];
    if tcp.len() < 20 {
        return None;
    }
    let dp = u16::from_be_bytes([tcp[2], tcp[3]]);
    if dp != dst_port {
        return None;
    }
    let data_off = (tcp[12] >> 4) as usize * 4;
    Some(Segment {
        src_port: u16::from_be_bytes([tcp[0], tcp[1]]),
        dst_port: dp,
        seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        ack: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
        flags: tcp[13],
        payload: tcp.get(data_off..).unwrap_or(&[]).to_vec(),
    })
}

/// Parse an IPv4/TCP segment addressed to `dst_port` from *any* source, returning the source IP
/// alongside the segment — used by a listening server to accept a connection from an unknown
/// client.
pub fn parse_segment_from(frame: &[u8], dst_port: u16) -> Option<(Ipv4Addr, Segment)> {
    if frame.len() < 14 + 20 || u16::from_be_bytes([frame[12], frame[13]]) != ETHERTYPE_IPV4 {
        return None;
    }
    let src: Ipv4Addr = frame[14 + 12..14 + 16].try_into().ok()?;
    let seg = parse_segment(frame, dst_port, src)?;
    Some((src, seg))
}

/// An established TCP connection (client or server side). Identified by its local + remote ports;
/// one segment is outstanding at a time and every received segment is acknowledged.
pub struct TcpConnection {
    remote_ip: Ipv4Addr,
    remote_mac: MacAddr,
    remote_port: u16,
    local_mac: MacAddr,
    local_port: u16,
    snd_nxt: u32,
    rcv_nxt: u32,
}

impl TcpConnection {
    /// The MAC to send to for `dst`: the host itself if on our /24, else the gateway.
    fn next_hop(dst: Ipv4Addr) -> Option<MacAddr> {
        let on_link = dst[0] == OUR_IP[0] && dst[1] == OUR_IP[1] && dst[2] == OUR_IP[2];
        arp_resolve(if on_link { dst } else { GATEWAY_IP })
    }

    /// Build an Ethernet frame carrying a TCP segment from this connection's endpoints.
    fn frame(&self, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let seg = build_segment(
            OUR_IP,
            self.remote_ip,
            self.local_port,
            self.remote_port,
            seq,
            ack,
            flags,
            0xFFFF,
            payload,
        );
        let ip = ipv4(OUR_IP, self.remote_ip, PROTO_TCP, &seg);
        ethernet(self.remote_mac, self.local_mac, ETHERTYPE_IPV4, &ip)
    }

    fn xmit(&self, seq: u32, ack: u32, flags: u8, payload: &[u8]) {
        super::transmit(&self.frame(seq, ack, flags, payload));
    }

    /// Open a connection to `remote_ip:remote_port` (active open, three-way handshake).
    pub fn connect(remote_ip: Ipv4Addr, remote_port: u16) -> Option<TcpConnection> {
        let local_mac = mac()?;
        let remote_mac = Self::next_hop(remote_ip)?;
        let iss = super::rdtsc() as u32;
        let mut conn = TcpConnection {
            remote_ip,
            remote_mac,
            remote_port,
            local_mac,
            local_port: ephemeral_port(),
            snd_nxt: iss,
            rcv_nxt: 0,
        };

        // SYN, then wait for SYN-ACK acknowledging our ISS+1 (retransmitting the SYN).
        let syn_frame = conn.frame(iss, 0, SYN, &[]);
        let lp = conn.local_port;
        let synack = poll_reply(&syn_frame, 3000, |f| {
            let s = parse_segment(f, lp, remote_ip)?;
            (s.flags & (SYN | ACK) == (SYN | ACK) && s.ack == iss.wrapping_add(1)).then_some(s)
        })?;

        conn.snd_nxt = iss.wrapping_add(1);
        conn.rcv_nxt = synack.seq.wrapping_add(1);
        conn.xmit(conn.snd_nxt, conn.rcv_nxt, ACK, &[]);
        Some(conn)
    }

    /// Accept a connection on `local_port` (passive open): wait for a SYN, answer with SYN-ACK,
    /// and wait for the client's ACK. Returns the established connection, or `None` on timeout.
    pub fn accept(local_port: u16, timeout_ms: u64) -> Option<TcpConnection> {
        let local_mac = mac()?;
        // Wait for a SYN (not SYN-ACK) addressed to our listening port, from any client.
        let (client_ip, syn) = poll_reply(&[], timeout_ms, |f| {
            let (src, s) = parse_segment_from(f, local_port)?;
            (s.flags & SYN != 0 && s.flags & ACK == 0).then_some((src, s))
        })?;
        let remote_mac = Self::next_hop(client_ip)?;
        let iss = super::rdtsc() as u32;
        let mut conn = TcpConnection {
            remote_ip: client_ip,
            remote_mac,
            remote_port: syn.src_port,
            local_mac,
            local_port,
            snd_nxt: iss,
            rcv_nxt: syn.seq.wrapping_add(1),
        };

        // SYN-ACK, retransmitted until the client's ACK (of our ISS+1) arrives.
        let synack_frame = conn.frame(iss, conn.rcv_nxt, SYN | ACK, &[]);
        let iss1 = iss.wrapping_add(1);
        let (lp, cip) = (local_port, client_ip);
        poll_reply(&synack_frame, timeout_ms, |f| {
            let s = parse_segment(f, lp, cip)?;
            (s.flags & ACK != 0 && s.flags & SYN == 0 && s.ack == iss1).then_some(())
        })?;
        conn.snd_nxt = iss1;
        Some(conn)
    }

    /// Send `data` (a single PSH,ACK segment).
    pub fn send(&mut self, data: &[u8]) {
        self.xmit(self.snd_nxt, self.rcv_nxt, PSH | ACK, data);
        self.snd_nxt = self.snd_nxt.wrapping_add(data.len() as u32);
    }

    /// Receive one segment's payload (bounded wait), acknowledging it. Pure ACKs and
    /// out-of-order segments are skipped until in-order data (or a FIN) arrives; on a FIN the
    /// connection advances past it and returns `None`.
    pub fn recv(&mut self, timeout_ms: u64) -> Option<Vec<u8>> {
        let (port, ip, want_seq) = (self.local_port, self.remote_ip, self.rcv_nxt);
        let seg = poll_reply(&[], timeout_ms, |f| {
            let s = parse_segment(f, port, ip)?;
            // Keep polling past pure ACKs / stale segments; stop on in-order data or a FIN.
            ((!s.payload.is_empty() && s.seq == want_seq) || s.flags & FIN != 0).then_some(s)
        })?;
        if !seg.payload.is_empty() && seg.seq == self.rcv_nxt {
            self.rcv_nxt = self.rcv_nxt.wrapping_add(seg.payload.len() as u32);
            self.xmit(self.snd_nxt, self.rcv_nxt, ACK, &[]);
            return Some(seg.payload);
        }
        if seg.flags & FIN != 0 {
            self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
            self.xmit(self.snd_nxt, self.rcv_nxt, ACK, &[]);
        }
        None
    }

    /// Abort the connection immediately (send RST, no wait) — used to tear down a dead process's
    /// sockets without blocking its exit on a graceful handshake.
    pub fn abort(&mut self) {
        self.xmit(self.snd_nxt, self.rcv_nxt, RST | ACK, &[]);
    }

    /// Close the connection (send FIN, acknowledge the peer's FIN).
    pub fn close(&mut self) {
        self.xmit(self.snd_nxt, self.rcv_nxt, FIN | ACK, &[]);
        self.snd_nxt = self.snd_nxt.wrapping_add(1);
        let (port, ip) = (self.local_port, self.remote_ip);
        if let Some(seg) = poll_reply(&[], 2000, |f| {
            let s = parse_segment(f, port, ip)?;
            (s.flags & FIN != 0).then_some(s)
        }) {
            self.rcv_nxt = seg.seq.wrapping_add(1);
            self.xmit(self.snd_nxt, self.rcv_nxt, ACK, &[]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An example local port for the framing round-trip test.
    const LOCAL_PORT: u16 = 49500;

    #[test_case]
    fn segment_build_parse_roundtrip() {
        let payload = b"HTTP/1.0 200 OK\r\n\r\n";
        let peer = [1, 1, 1, 1];
        // A segment as the peer would send it to us (peer:80 → us:LOCAL_PORT).
        let seg = build_segment(
            peer,
            OUR_IP,
            80,
            LOCAL_PORT,
            0x1000,
            0x2000,
            PSH | ACK,
            0xFFFF,
            payload,
        );
        // The TCP checksum over the pseudo-header + segment verifies to zero.
        assert_eq!(transport_checksum(peer, OUR_IP, PROTO_TCP, &seg), 0);

        let ip = ipv4(peer, OUR_IP, PROTO_TCP, &seg);
        let frame = ethernet([0; 6], [0; 6], ETHERTYPE_IPV4, &ip);
        let parsed = parse_segment(&frame, LOCAL_PORT, peer).expect("parse");
        assert_eq!(parsed.src_port, 80);
        assert_eq!(parsed.dst_port, LOCAL_PORT);
        assert_eq!(parsed.seq, 0x1000);
        assert_eq!(parsed.ack, 0x2000);
        assert_eq!(parsed.flags, PSH | ACK);
        assert_eq!(parsed.payload, payload);
        // Wrong destination port or source address ⇒ rejected.
        assert!(parse_segment(&frame, 1234, peer).is_none());
        assert!(parse_segment(&frame, LOCAL_PORT, [9, 9, 9, 9]).is_none());
    }
}
