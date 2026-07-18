//! Userspace-facing TCP sockets: a small table of kernel [`TcpConnection`]s keyed by an integer
//! handle, so a ring-3 program can open, use, and close TCP connections through syscalls. Each
//! socket records the process (pid) that owns it, so a program's sockets can be torn down when it
//! exits — a program can't leak connections by exiting without closing them.

use super::tcp::TcpConnection;
use super::Ipv4Addr;
use alloc::vec::Vec;
use spin::Mutex;

/// Maximum simultaneous userspace sockets.
const MAX_SOCKETS: usize = 32;

/// One open socket: the connection and the pid that owns it.
struct Socket {
    owner: u64,
    conn: TcpConnection,
}

static SOCKETS: Mutex<[Option<Socket>; MAX_SOCKETS]> = Mutex::new([const { None }; MAX_SOCKETS]);

/// Insert `conn` owned by the current process into the table, returning its handle (or `None` if
/// the table is full).
fn insert(conn: TcpConnection) -> Option<usize> {
    let owner = crate::sched::thread::current_user_pid();
    let mut table = SOCKETS.lock();
    let slot = table.iter().position(Option::is_none)?;
    table[slot] = Some(Socket { owner, conn });
    Some(slot)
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
    let mut sock = SOCKETS.lock().get_mut(handle)?.take()?;
    sock.conn.send(data);
    SOCKETS.lock()[handle] = Some(sock);
    Some(data.len())
}

/// Receive from socket `handle`, waiting up to `timeout_ms`. `Some(bytes)` (empty on timeout /
/// no data); `None` for an unknown handle.
pub fn recv(handle: usize, timeout_ms: u64) -> Option<Vec<u8>> {
    let mut sock = SOCKETS.lock().get_mut(handle)?.take()?;
    let data = sock.conn.recv(timeout_ms).unwrap_or_default();
    SOCKETS.lock()[handle] = Some(sock);
    Some(data)
}

/// Close and free socket `handle` (a no-op for an unknown handle).
pub fn close(handle: usize) {
    let sock = SOCKETS.lock().get_mut(handle).and_then(Option::take);
    if let Some(mut sock) = sock {
        sock.conn.close();
    }
}

/// Tear down every socket owned by process `pid` — called when it exits so it can't leak
/// connections. Sockets are aborted (RST, no handshake wait) so cleanup doesn't block the exit.
pub fn close_owned_by(pid: u64) {
    let mut owned: Vec<Socket> = Vec::new();
    {
        let mut table = SOCKETS.lock();
        for slot in table.iter_mut() {
            if slot.as_ref().is_some_and(|s| s.owner == pid) {
                owned.push(slot.take().unwrap());
            }
        }
    }
    for mut sock in owned {
        sock.conn.abort();
    }
}

/// The number of currently open sockets (for tests).
pub fn open_count() -> usize {
    SOCKETS.lock().iter().filter(|s| s.is_some()).count()
}
