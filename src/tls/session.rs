//! Per-pid TLS session table + the `TcpConnection` → `Transport` adapter — the userspace-facing
//! layer over the TLS 1.3 client in `crate::tls`, mirroring `net::socket`'s handle-table
//! discipline (see that module's doc comment): a global map keyed by a monotonic, **never
//! reused** `AtomicU64` handle, each entry recording the pid that owns it. `send`/`recv` take
//! the session *out* of the table for the duration of their (possibly long) network I/O and put
//! it back after, so the table lock is never held across a wait — and a stale slot-index can
//! never be handed to two unrelated callers, exactly the M4 socket bug this handle scheme fixed.
//!
//! [`TcpTransport`] is the only new piece the TLS engine (Part B) didn't already have: it
//! bridges `net::tcp::TcpConnection`'s one-segment-per-call API to whole TLS records, fragmenting
//! outgoing records to MTU-safe TCP segments and reassembling incoming segments into exactly one
//! record per [`Transport::recv`] call.

use crate::net::dns;
use crate::net::tcp::TcpConnection;
use crate::tls::x509_spki::PinVerifier;
use crate::tls::{EcdsaP256CertVerify, TlsClient, TlsError, Transport};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use spin::Mutex;

/// Maximum TCP segment payload a record is split into on send — the same MTU-safe size the
/// userland net-install path (`repod`/`serve`) chunks its transfers to, so every segment
/// `TcpConnection::send` emits fits in one Ethernet frame.
const TCP_CHUNK: usize = 1400;

/// Maximum simultaneous TLS sessions across the whole system — mirrors `net::socket`'s
/// `MAX_SOCKETS` cap. Without this, a userspace process looping `SYS_TLS_CONNECT` could pin
/// unbounded `TcpConnection`s and reassembly buffers in the shared kernel heap (kernel-wide
/// out-of-memory); this bounds that to a fixed, small footprint.
pub const MAX_SESSIONS: usize = 64;

/// The real-socket [`Transport`]: bridges the minimal one-segment-per-call [`TcpConnection`] to
/// whole TLS records.
struct TcpTransport {
    conn: TcpConnection,
    rx: Vec<u8>,
}

impl Transport for TcpTransport {
    /// Split `data` into `TCP_CHUNK`-sized (or smaller) pieces and send each as its own segment,
    /// so no TCP segment carrying a TLS record exceeds the MTU. `TcpConnection::send` has no
    /// failure signal of its own, so this only ever returns `Ok`.
    fn send(&mut self, data: &[u8]) -> Result<(), TlsError> {
        for chunk in data.chunks(TCP_CHUNK) {
            self.conn.send(chunk);
        }
        Ok(())
    }

    /// Return exactly one complete TLS record, reassembling across as many segments as it
    /// takes. Buffers a coalesced second record (or the start of one) in `rx` for the next call.
    fn recv(&mut self, timeout_ms: u64) -> Result<Vec<u8>, TlsError> {
        loop {
            if let Some(record) = reassemble(&mut self.rx) {
                return Ok(record);
            }
            match self.conn.recv(timeout_ms) {
                Some(segment) => self.rx.extend_from_slice(&segment),
                // Timed out (or the peer is gone) with no complete record buffered: `Timeout` if
                // we're mid-record (partial data waiting), `Closed` if nothing was ever pending.
                None => {
                    return if self.rx.is_empty() {
                        Err(TlsError::Closed)
                    } else {
                        Err(TlsError::Timeout)
                    };
                }
            }
        }
    }
}

/// If `buf` holds a complete TLS record (5-byte header + declared-length body), split it off the
/// front and return it, leaving any remainder buffered for the next call. `None` if the header
/// hasn't fully arrived yet, or the header has but the declared body hasn't — bounds-checked
/// against `buf`'s actual length throughout, so a short/truncated buffer never panics, only
/// returns `None`. The core of [`TcpTransport::recv`]'s reassembly, factored out (rather than
/// inlined) so it's directly testable without a live segment source — see `tests/tls_syscall.rs`.
pub fn reassemble(buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    if buf.len() < 5 {
        return None;
    }
    let body_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let total = 5 + body_len;
    if buf.len() < total {
        return None;
    }
    let remainder = buf.split_off(total);
    Some(core::mem::replace(buf, remainder))
}

/// The I/O surface a table [`Session`] drives: implemented by [`TlsClient`] over any
/// [`Transport`] (erasing the transport type parameter so the table can hold one concrete
/// `Session` type — production always instantiates it over [`TcpTransport`]) and, in tests, by a
/// stub that exercises the handle table without a live connection.
trait SessionIo: Send {
    fn send(&mut self, data: &[u8]) -> Result<usize, TlsError>;
    fn recv(&mut self, timeout_ms: u64) -> Result<Vec<u8>, TlsError>;
    fn close(&mut self);
}

impl<T: Transport + Send> SessionIo for TlsClient<T> {
    fn send(&mut self, data: &[u8]) -> Result<usize, TlsError> {
        TlsClient::send(self, data)
    }
    fn recv(&mut self, timeout_ms: u64) -> Result<Vec<u8>, TlsError> {
        TlsClient::recv(self, timeout_ms)
    }
    fn close(&mut self) {
        TlsClient::close(self)
    }
}

/// A stub [`SessionIo`] used only by [`Session::for_test`]: accepts any `send`, returns empty on
/// `recv`, no-ops on `close`. Exercises handle allocation / ownership / `close_owned_by` without
/// a live TCP/TLS connection.
struct StubClient;

impl SessionIo for StubClient {
    fn send(&mut self, data: &[u8]) -> Result<usize, TlsError> {
        Ok(data.len())
    }
    fn recv(&mut self, _timeout_ms: u64) -> Result<Vec<u8>, TlsError> {
        Ok(Vec::new())
    }
    fn close(&mut self) {}
}

/// One open TLS session: the connected client and the pid that owns it.
pub struct Session {
    pid: u64,
    client: Box<dyn SessionIo>,
}

impl Session {
    /// Test-only constructor: a session for `pid` backed by [`StubClient`]. `pub` (not just
    /// `#[cfg(test)]`) so the integration test in `tests/tls_syscall.rs` — a separate crate
    /// linking `blos` normally — can reach it to drive the handle table deterministically.
    pub fn for_test(pid: u64) -> Session {
        Session {
            pid,
            client: Box::new(StubClient),
        }
    }
}

static SESSIONS: Mutex<BTreeMap<u64, Session>> = Mutex::new(BTreeMap::new());
/// Source of never-reused session handles (see the module doc comment).
static NEXT_HANDLE: AtomicU64 = AtomicU64::new(0);

/// Insert `session`, returning its fresh, never-reused handle — or `None` if the table already
/// holds [`MAX_SESSIONS`] entries (the kernel-DoS cap; see the module doc comment). `pub` for the
/// same reason as [`Session::for_test`] — the table-semantics tests build sessions and insert
/// them directly.
pub fn insert(session: Session) -> Option<u64> {
    let mut table = SESSIONS.lock();
    if table.len() >= MAX_SESSIONS {
        return None;
    }
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    table.insert(handle, session);
    Some(handle)
}

/// Resolve `host`, open a TCP connection to `host:port`, and run the TLS 1.3 handshake with the
/// production trust strategy: chain trust via [`PinVerifier`], leaf signature via
/// [`EcdsaP256CertVerify`]. On success, insert the session owned by `pid` and return its handle.
/// `None` (without touching DNS/TCP/the handshake at all) if the table is already at
/// [`MAX_SESSIONS`] — a full table is rejected before paying for any network I/O, not after. This
/// is a fast-path short-circuit only: [`insert`] re-checks the same cap atomically under the
/// table lock, which is what actually closes the race against a concurrent `connect`.
pub fn connect(pid: u64, host: &str, port: u16) -> Option<u64> {
    if SESSIONS.lock().len() >= MAX_SESSIONS {
        return None;
    }
    let ip = dns::resolve(host)?;
    let conn = TcpConnection::connect(ip, port)?;
    let transport = TcpTransport {
        conn,
        rx: Vec::new(),
    };
    let client = TlsClient::connect(
        transport,
        host,
        &PinVerifier,
        &mut kernel_rng,
        &EcdsaP256CertVerify,
    )
    .ok()?;
    insert(Session {
        pid,
        client: Box::new(client),
    })
}

/// Take the session at `handle` out of the table, but only if it's owned by `pid` — an unknown
/// handle or an ownership mismatch both leave the table untouched and return `None`. The caller
/// puts the session back (see `send`/`recv`/`close`), so the table lock is never held across the
/// I/O in between.
fn take_owned(handle: u64, pid: u64) -> Option<Session> {
    let mut table = SESSIONS.lock();
    match table.get(&handle) {
        Some(session) if session.pid == pid => table.remove(&handle),
        _ => None,
    }
}

/// Send `data` as application data on `handle` (owned by `pid`). `None` for an unknown handle or
/// a `pid` mismatch; otherwise the result of the underlying [`TlsClient::send`] (an `Err` — e.g.
/// a timed-out peer — still returns the session to the table for a later retry).
pub fn send(handle: u64, pid: u64, data: &[u8]) -> Option<usize> {
    let mut session = take_owned(handle, pid)?;
    let result = session.client.send(data).ok();
    SESSIONS.lock().insert(handle, session);
    result
}

/// Receive the next application-data payload from `handle` (owned by `pid`), waiting up to
/// `timeout_ms`. `None` only for an unknown handle, a `pid` mismatch, or a fatal protocol error
/// (e.g. a decrypt failure) that leaves the session unusable. A valid handle that simply has no
/// data yet (`TlsError::Timeout`) or hit a clean end of stream (`Ok` empty from a `close_notify`,
/// or `TlsError::Closed`) yields `Some(Vec::new())` — zero bytes, *not* the "no such session"
/// signal — mirroring `net::socket::recv`'s timeout convention (`unwrap_or_default`) so
/// `sys_tls_recv` and `sys_tcp_recv` agree on what `0` vs. `u64::MAX` mean. Either way the session
/// is returned to the table afterward for a later retry (or an explicit `close`).
pub fn recv(handle: u64, pid: u64, timeout_ms: u64) -> Option<Vec<u8>> {
    let mut session = take_owned(handle, pid)?;
    let result = match session.client.recv(timeout_ms) {
        Ok(data) => Some(data),
        Err(TlsError::Timeout) | Err(TlsError::Closed) => Some(Vec::new()),
        Err(_) => None,
    };
    SESSIONS.lock().insert(handle, session);
    result
}

/// Close and free session `handle` if it's owned by `pid` (a no-op for an unknown handle or a
/// `pid` mismatch — the session, if any, stays open and in the table).
pub fn close(handle: u64, pid: u64) {
    if let Some(mut session) = take_owned(handle, pid) {
        session.client.close();
    }
}

/// Tear down every session owned by process `pid` — called when it exits so it can't leak TLS
/// sessions (and their underlying TCP connections). Never holds the table lock while closing.
pub fn close_owned_by(pid: u64) {
    let mut owned: Vec<Session> = Vec::new();
    {
        let mut table = SESSIONS.lock();
        let handles: Vec<u64> = table
            .iter()
            .filter(|(_, s)| s.pid == pid)
            .map(|(&h, _)| h)
            .collect();
        for h in handles {
            if let Some(s) = table.remove(&h) {
                owned.push(s);
            }
        }
    }
    for mut session in owned {
        session.client.close();
    }
}

/// The number of currently open sessions (for tests).
pub fn session_count() -> usize {
    SESSIONS.lock().len()
}

/// Kernel RNG for the TLS handshake's ClientHello random and ephemeral X25519 private key:
/// hardware `RDRAND` when the CPU advertises it, else an `RDTSC`-seeded mix (see [`rdtsc_mix`]).
/// Matches the `&mut dyn FnMut(&mut [u8])` shape [`TlsClient::connect`] takes.
fn kernel_rng(out: &mut [u8]) {
    let use_rdrand = has_rdrand();
    for chunk in out.chunks_mut(8) {
        let word = if use_rdrand { rdrand64() } else { None }.unwrap_or_else(rdtsc_mix);
        chunk.copy_from_slice(&word.to_le_bytes()[..chunk.len()]);
    }
}

/// `CPUID.1:ECX.RDRAND[bit 30]` — whether this CPU implements the `RDRAND` instruction. The
/// `qemu64` CPU model BlOS's CI boots under does **not** set this bit (real deployment hardware
/// does), which is exactly why [`kernel_rng`] needs the RDTSC fallback below.
fn has_rdrand() -> bool {
    // CPUID leaf 1 is always available on x86-64 (same pattern as the feature checks in `power`
    // / `apic::local`); `__cpuid` is a safe wrapper around it.
    core::arch::x86_64::__cpuid(1).ecx & (1 << 30) != 0
}

/// Read one 64-bit value via `RDRAND`, retrying a bounded number of times per Intel's guidance
/// (an underfilled RNG making a single attempt report "not ready" is expected occasionally;
/// failure across 10 attempts effectively never happens on real hardware). `None` if every
/// attempt reports the carry flag clear. Only called after [`has_rdrand`] confirms the CPU
/// supports the instruction — raw `asm!` rather than the `core::arch` intrinsic because this
/// kernel's target disables every optional x86 feature by default (see `x86_64-blos.json`), and
/// the intrinsic requires the `rdrand` target feature enabled at the call site.
fn rdrand64() -> Option<u64> {
    for _ in 0..10 {
        let val: u64;
        let ok: u8;
        // SAFETY: only reached after `has_rdrand()`; RDRAND's only effects are writing the
        // destination register and setting CF (read back here via SETC), no memory access.
        unsafe {
            core::arch::asm!(
                "rdrand {val}",
                "setc {ok}",
                val = out(reg) val,
                ok = out(reg_byte) ok,
                options(nostack, nomem),
            );
        }
        if ok != 0 {
            return Some(val);
        }
    }
    None
}

/// `RDTSC`-seeded xorshift64* fallback for [`kernel_rng`], reached only on CPUs without `RDRAND`
/// (e.g. the `qemu64` CI CPU model — mirrors the entropy mix `aslr_base` in `user.rs` uses for
/// the same reason). **Weak**: the timestamp counter is coarse and, on real hardware, remotely
/// observable timing — not suitable key material. This path is exercised only because the CI CPU
/// lacks RDRAND; every real deployment target has it, and [`kernel_rng`] prefers it exclusively.
fn rdtsc_mix() -> u64 {
    static SALT: AtomicU64 = AtomicU64::new(0x9E37_79B9_7F4A_7C15);
    // SAFETY: RDTSC is always available on x86-64 and has no side effects.
    let tsc = unsafe { core::arch::x86_64::_rdtsc() };
    let mut x = tsc ^ SALT.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    x.wrapping_mul(0x2545_F491_4F6C_DD1D)
}
