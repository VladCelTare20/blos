//! `tlsutiltest` — exercises the pure, no-alloc HTTP/JSON helpers in `rt` (`json::escape`,
//! `json::find_string`, `http::parse_status`, `http::decode_chunked`, `http::request`) against
//! known input/output pairs, including the paths `/bin/claude` and `/bin/https` depend on but the
//! original C2 suite didn't cover: an escaped quote inside a JSON string value, a `\uXXXX` BMP
//! escape, a malformed chunk-size line, and `http::request` refusing (rather than silently
//! truncating) a request that doesn't fit its buffer. These functions touch no syscall, so a
//! native run (no QEMU networking needed) is enough to prove them. Exits 0 only if every assertion
//! holds; a distinct nonzero code identifies the first failure (see the comments below for what
//! each code means).
#![no_std]
#![no_main]

use rt::{entry, http, json, println};

fn main() -> u64 {
    // json::escape: `"` and `\n` get their short escapes; plain ASCII passes through unchanged.
    let mut buf = [0u8; 64];
    let Some(escaped) = json::escape("a\"b\nc", &mut buf) else {
        return 1;
    };
    if escaped != "a\\\"b\\nc" {
        return 2;
    }

    // json::escape: `None` when the escaped text can't fit.
    let mut tiny = [0u8; 1];
    if json::escape("\"", &mut tiny).is_some() {
        return 3;
    }

    // json::find_string: the target key nests inside an array/object, a same-valued decoy
    // (`"type":"text"`) precedes it, and the value itself needs a `\n` unescaped.
    let hay = br#"{"content":[{"type":"text","text":"hi\nthere A"}]}"#;
    let mut out = [0u8; 32];
    let Some(n) = json::find_string(hay, "text", &mut out) else {
        return 4;
    };
    if &out[..n] != b"hi\nthere A" {
        return 5;
    }

    // json::find_string: an absent key reports `None`.
    if json::find_string(hay, "missing", &mut out).is_some() {
        return 6;
    }

    // http::parse_status: a 200 with a body-less terminator, and a 401 with no trailing blank line.
    if http::parse_status(b"HTTP/1.1 200 OK\r\n\r\n") != Some(200) {
        return 7;
    }
    if http::parse_status(b"HTTP/1.1 401 Unauthorized\r\n") != Some(401) {
        return 8;
    }

    // http::body_of: split at the blank line.
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    if http::body_of(resp) != Some(&b"hello"[..]) {
        return 9;
    }

    // http::decode_chunked: one data chunk then the terminating zero-chunk.
    let mut dec = [0u8; 16];
    let Some(m) = http::decode_chunked(b"5\r\nhello\r\n0\r\n\r\n", &mut dec) else {
        return 10;
    };
    if &dec[..m] != b"hello" {
        return 11;
    }

    // http::decode_chunked: two data chunks concatenate in order.
    let Some(m2) = http::decode_chunked(b"3\r\nfoo\r\n3\r\nbar\r\n0\r\n\r\n", &mut dec) else {
        return 12;
    };
    if &dec[..m2] != b"foobar" {
        return 13;
    }

    // http::is_chunked: true only when the header says so.
    if !http::is_chunked(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
    ) {
        return 14;
    }
    if http::is_chunked(resp) {
        return 15;
    }

    // http::request: request line, Host, a correct Content-Length, a caller header, and the body
    // itself all land in the output.
    let mut req = [0u8; 256];
    let headers = [("X-Test", "1")];
    let body = b"hi";
    let Some(r) = http::request(&mut req, "POST", "example.com", "/x", &headers, body) else {
        return 16;
    };
    if !contains(r, b"POST /x HTTP/1.1\r\n") {
        return 17;
    }
    if !contains(r, b"Host: example.com\r\n") {
        return 18;
    }
    if !contains(r, b"Content-Length: 2\r\n") {
        return 19;
    }
    if !contains(r, b"X-Test: 1\r\n") {
        return 20;
    }
    if !contains(r, b"Connection: close\r\n\r\n") {
        return 21;
    }
    if !r.ends_with(b"hi") {
        return 22;
    }

    // http::request: `None` — not a truncated-but-well-formed-looking request — when `buf` can't
    // hold the whole thing. Folded in from the C2 review: this is exactly the silent-truncation
    // bug the `Option` return was added to close.
    let mut tiny_req = [0u8; 8];
    if http::request(&mut tiny_req, "POST", "example.com", "/x", &headers, body).is_some() {
        return 23;
    }

    // json::find_string: an escaped quote inside the value round-trips to a literal `"`, not a
    // premature string terminator.
    let hay2 = br#"{"text":"say \"hi\""}"#;
    let mut out2 = [0u8; 32];
    let Some(n2) = json::find_string(hay2, "text", &mut out2) else {
        return 24;
    };
    if &out2[..n2] != b"say \"hi\"" {
        return 25;
    }

    // json::find_string: a `\uXXXX` escape decodes the BMP code point to its UTF-8 encoding
    // (U+2603 SNOWMAN, a 3-byte sequence — exercises more than the Latin-1 subrange).
    let hay3 = b"{\"text\":\"snow\\u2603man\"}";
    let mut out3 = [0u8; 32];
    let Some(n3) = json::find_string(hay3, "text", &mut out3) else {
        return 26;
    };
    if &out3[..n3] != "snow\u{2603}man".as_bytes() {
        return 27;
    }

    // http::decode_chunked: a malformed (non-hex) chunk-size line reports `None` — no panic, no
    // garbage output.
    let mut dec3 = [0u8; 16];
    if http::decode_chunked(b"zz\r\nhello\r\n0\r\n\r\n", &mut dec3).is_some() {
        return 28;
    }

    println!(
        "tlsutiltest: json::escape/find_string + http::parse_status/body_of/decode_chunked/is_chunked/request all ok"
    );
    0
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

entry!(main);
