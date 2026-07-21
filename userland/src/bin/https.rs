//! `/bin/https <url> [-d <body>] [-H "K: V"]...` — a curl-lite: fetch (or POST to) an HTTPS URL
//! over BlOS's own kernel TLS stack and print the response body. `<url>` is `[https://]host[:port][/path]`
//! — the scheme is optional (always TLS), port defaults to 443, path defaults to `/`. `-d <body>`
//! sends a `POST` with that body instead of a `GET`; `-H "K: V"` adds a request header (repeatable).
//!
//! Best-effort: this needs real outbound network access, so there's no deterministic assertion
//! over it here — that's what `tests/tlsutil.rs` covers instead (the pure HTTP/JSON helpers this
//! program is built from). A live end-to-end run is C4's opt-in smoke test.
#![no_std]
#![no_main]

use rt::{args, entry, http, println, scratch, write, TlsStream};

const DEFAULT_PORT: u16 = 443;
const MAX_HEADERS: usize = 8;

/// The outgoing HTTP request (headers + body). Generous per the C2 review fold-in:
/// `http::request` now refuses (rather than silently truncating) a request that doesn't fit, so
/// this only needs to be big enough, not exact.
const REQ_CAP: usize = 16 * 1024;
/// Holds a chunked response body once decoded (a non-chunked body prints straight out of
/// `scratch()`). Bounded by `scratch()`'s own 128 KiB, since decoding only removes framing bytes.
const DECODED_CAP: usize = 100 * 1024;

static mut REQ_BUF: [u8; REQ_CAP] = [0; REQ_CAP];
static mut DECODED_BUF: [u8; DECODED_CAP] = [0; DECODED_CAP];

fn req_buf() -> &'static mut [u8] {
    // SAFETY: single-threaded, non-reentrant userspace program; no aliasing of this static.
    unsafe { &mut *core::ptr::addr_of_mut!(REQ_BUF) }
}
fn decoded_buf() -> &'static mut [u8] {
    // SAFETY: single-threaded, non-reentrant userspace program; no aliasing of this static.
    unsafe { &mut *core::ptr::addr_of_mut!(DECODED_BUF) }
}

fn main() -> u64 {
    let mut it = args();
    it.next(); // argv[0]
    let Some(url) = it.next() else {
        println!("usage: https <url> [-d <body>] [-H \"K: V\"]...");
        return 1;
    };

    let mut body = "";
    let mut headers: [(&str, &str); MAX_HEADERS] = [("", ""); MAX_HEADERS];
    let mut nheaders = 0usize;
    while let Some(a) = it.next() {
        match a {
            "-d" => {
                if let Some(v) = it.next() {
                    body = v;
                }
            }
            "-H" => {
                if let Some(v) = it.next() {
                    if let Some((k, val)) = v.split_once(':') {
                        if nheaders < MAX_HEADERS {
                            headers[nheaders] = (k.trim(), val.trim());
                            nheaders += 1;
                        }
                    } else {
                        println!("https: ignoring malformed -H {v:?} (want \"K: V\")");
                    }
                }
            }
            _ => println!("https: ignoring unknown argument {a:?}"),
        }
    }

    let Some((host, port, path)) = parse_url(url) else {
        println!("https: could not parse url: {url}");
        return 1;
    };

    let Some(stream) = TlsStream::connect(host, port) else {
        println!("https: connect to {host}:{port} failed");
        return 1;
    };

    let method = if body.is_empty() { "GET" } else { "POST" };
    let Some(req) = http::request(
        req_buf(),
        method,
        host,
        path,
        &headers[..nheaders],
        body.as_bytes(),
    ) else {
        println!("https: request too large to build");
        return 1;
    };
    stream.send(req);

    let resp_buf = scratch();
    let resp_len = http::read_response(&stream, resp_buf, 15_000);
    if resp_len == 0 {
        println!("https: no response from {host}:{port}");
        return 1;
    }
    let resp = &resp_buf[..resp_len];

    if let Some(status) = http::parse_status(resp) {
        println!("HTTP {status}");
    }

    let Some(raw) = http::body_of(resp) else {
        println!("https: malformed response (no header/body separator)");
        return 1;
    };
    if http::is_chunked(resp) {
        match http::decode_chunked(raw, decoded_buf()) {
            Some(n) => {
                write(1, &decoded_buf()[..n]);
                println!();
            }
            None => {
                println!("https: malformed or oversized chunked body");
                return 1;
            }
        }
    } else {
        write(1, raw);
        println!();
    }
    0
}

/// Split `[https://]host[:port][/path]` into `(host, port, path)`. The scheme is optional (always
/// TLS regardless); `port` defaults to 443, `path` defaults to `/`.
fn parse_url(url: &str) -> Option<(&str, u16, &str)> {
    let rest = url.strip_prefix("https://").unwrap_or(url);
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return None;
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().ok()?),
        None => (authority, DEFAULT_PORT),
    };
    if host.is_empty() {
        return None;
    }
    Some((host, port, path))
}

entry!(main);
