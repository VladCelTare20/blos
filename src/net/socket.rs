//! Userspace-facing TCP sockets: a small table of kernel [`TcpConnection`]s keyed by an integer
//! handle, so a ring-3 program can open, use, and close TCP connections through syscalls. The
//! table is global (handles are process-agnostic); a program is expected to close what it opens.

use super::tcp::TcpConnection;
use super::Ipv4Addr;
use alloc::vec::Vec;
use spin::Mutex;

/// Maximum simultaneous userspace sockets.
const MAX_SOCKETS: usize = 16;

static SOCKETS: Mutex<[Option<TcpConnection>; MAX_SOCKETS]> =
    Mutex::new([const { None }; MAX_SOCKETS]);

/// Open a TCP connection to `ip:port` (three-way handshake), returning a socket handle, or `None`
/// on handshake failure or if the table is full.
pub fn connect(ip: Ipv4Addr, port: u16) -> Option<usize> {
    // The handshake polls the NIC; run it before taking the table lock so we don't hold it during
    // network I/O.
    let conn = TcpConnection::connect(ip, port)?;
    let mut table = SOCKETS.lock();
    let slot = table.iter().position(Option::is_none)?;
    table[slot] = Some(conn);
    Some(slot)
}

/// Accept a connection on `port` (passive open), returning a socket handle for the established
/// connection, or `None` on timeout / if the table is full.
pub fn accept(port: u16, timeout_ms: u64) -> Option<usize> {
    let conn = TcpConnection::accept(port, timeout_ms)?;
    let mut table = SOCKETS.lock();
    let slot = table.iter().position(Option::is_none)?;
    table[slot] = Some(conn);
    Some(slot)
}

/// Send `data` on socket `handle`; returns bytes accepted, or `None` for an unknown handle.
pub fn send(handle: usize, data: &[u8]) -> Option<usize> {
    // Take the connection out for the duration of the I/O so the table lock isn't held across it.
    let mut conn = SOCKETS.lock().get_mut(handle)?.take()?;
    conn.send(data);
    SOCKETS.lock()[handle] = Some(conn);
    Some(data.len())
}

/// Receive from socket `handle`, waiting up to `timeout_ms`. `Some(bytes)` (empty on timeout /
/// no data); `None` for an unknown handle.
pub fn recv(handle: usize, timeout_ms: u64) -> Option<Vec<u8>> {
    let mut conn = SOCKETS.lock().get_mut(handle)?.take()?;
    let data = conn.recv(timeout_ms).unwrap_or_default();
    SOCKETS.lock()[handle] = Some(conn);
    Some(data)
}

/// Close and free socket `handle` (a no-op for an unknown handle).
pub fn close(handle: usize) {
    if let Some(mut conn) = SOCKETS.lock().get_mut(handle).and_then(Option::take) {
        conn.close();
    }
}
