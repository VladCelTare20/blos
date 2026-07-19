//! Userspace-facing TCP sockets: a table of kernel [`TcpConnection`]s keyed by an integer handle,
//! so a ring-3 program can open, use, and close TCP connections through syscalls. Each socket
//! records the process (pid) that owns it, so a program's sockets can be torn down when it exits —
//! a program can't leak connections by exiting without closing them.
//!
//! **Handles are globally unique and monotonically allocated**, never reused. This matters because
//! `send`/`recv` take a socket *out* of the table for the duration of their (possibly long, and
//! preemptible) network I/O, so the table doesn't stay locked across it. With slot-index handles a
//! taken-out socket would leave a hole that another process's `connect`/`accept` on another core
//! could grab — handing two unrelated connections the *same* handle and letting their I/O starve
//! each other. A fresh handle per socket makes that collision impossible.

use super::tcp::TcpConnection;
use super::Ipv4Addr;
use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicU64, Ordering};
use spin::Mutex;

/// Maximum simultaneous userspace sockets across the whole system.
const MAX_SOCKETS: usize = 64;

/// One open socket: the connection and the pid that owns it.
struct Socket {
    owner: u64,
    conn: TcpConnection,
}

static SOCKETS: Mutex<BTreeMap<u64, Socket>> = Mutex::new(BTreeMap::new());
/// Source of never-reused socket handles (see the module note).
static NEXT_HANDLE: AtomicU64 = AtomicU64::new(0);

/// Insert `conn` owned by the current process, returning a fresh handle (or `None` if the table is
/// at capacity).
fn insert(conn: TcpConnection) -> Option<usize> {
    let owner = crate::sched::thread::current_user_pid();
    let mut table = SOCKETS.lock();
    if table.len() >= MAX_SOCKETS {
        return None;
    }
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    table.insert(handle, Socket { owner, conn });
    Some(handle as usize)
}

/// Open a TCP connection to `ip:port` (three-way handshake), returning a socket handle, or `None`
/// on handshake failure or if the table is full.
pub fn connect(ip: Ipv4Addr, port: u16) -> Option<usize> {
    // The handshake polls the NIC; run it before taking the table lock so we don't hold it during
    // network I/O.
    let conn = TcpConnection::connect(ip, port)?;
    insert(conn)
}

/// Accept a connection on `port` (passive open), returning a socket handle for the established
/// connection, or `None` on timeout / if the table is full.
pub fn accept(port: u16, timeout_ms: u64) -> Option<usize> {
    let conn = TcpConnection::accept(port, timeout_ms)?;
    insert(conn)
}

/// Send `data` on socket `handle`; returns bytes accepted, or `None` for an unknown handle.
pub fn send(handle: usize, data: &[u8]) -> Option<usize> {
    // Take the connection out for the duration of the I/O so the table lock isn't held across it.
    let mut sock = SOCKETS.lock().remove(&(handle as u64))?;
    sock.conn.send(data);
    SOCKETS.lock().insert(handle as u64, sock);
    Some(data.len())
}

/// Receive from socket `handle`, waiting up to `timeout_ms`. `Some(bytes)` (empty on timeout /
/// no data); `None` for an unknown handle.
pub fn recv(handle: usize, timeout_ms: u64) -> Option<alloc::vec::Vec<u8>> {
    let mut sock = SOCKETS.lock().remove(&(handle as u64))?;
    let data = sock.conn.recv(timeout_ms).unwrap_or_default();
    SOCKETS.lock().insert(handle as u64, sock);
    Some(data)
}

/// Close and free socket `handle` (a no-op for an unknown handle).
pub fn close(handle: usize) {
    let sock = SOCKETS.lock().remove(&(handle as u64));
    if let Some(mut sock) = sock {
        sock.conn.close();
    }
}

/// Tear down every socket owned by process `pid` — called when it exits so it can't leak
/// connections. Sockets are aborted (RST, no handshake wait) so cleanup doesn't block the exit.
pub fn close_owned_by(pid: u64) {
    let mut owned: alloc::vec::Vec<Socket> = alloc::vec::Vec::new();
    {
        let mut table = SOCKETS.lock();
        let handles: alloc::vec::Vec<u64> = table
            .iter()
            .filter(|(_, s)| s.owner == pid)
            .map(|(&h, _)| h)
            .collect();
        for h in handles {
            if let Some(s) = table.remove(&h) {
                owned.push(s);
            }
        }
    }
    for mut sock in owned {
        sock.conn.abort();
    }
}

/// The number of currently open sockets (for tests).
pub fn open_count() -> usize {
    SOCKETS.lock().len()
}
