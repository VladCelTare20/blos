//! `/bin/claude [--model <id>] [--max-tokens <n>] [prompt...]` — a native Claude Messages API
//! client, talking to `api.anthropic.com` over BlOS's own kernel TLS stack (no libc, no heap; the
//! payoff of Part C's native-TLS work).
//!
//! **The Claude API** (from the `claude-api` skill — used EXACTLY):
//! - Endpoint: `POST /v1/messages` on host `api.anthropic.com`, port 443.
//! - Headers: `content-type: application/json`, `x-api-key: <ANTHROPIC_API_KEY>`,
//!   `anthropic-version: 2023-06-01` (plus `host` / `content-length` / `connection: close`, which
//!   [`rt::http::request`] adds for us).
//! - Body: `{"model":"<id>","max_tokens":<n>,"messages":[{"role":"user","content":"<escaped>"}]}`.
//!   No `thinking` field — omitted means no thinking on `claude-opus-4-8`, which is what we want:
//!   a simpler request, no thinking blocks to skip past in the reply.
//! - Default model `claude-opus-4-8` (the skill is emphatic: always this unless the user names
//!   another), overridable via `--model <id>` / `ANTHROPIC_MODEL`.
//! - A 200 response's assistant text is the `"type":"text"` block's own `"text":"..."` field —
//!   [`rt::json::find_string`] matches the `"text":` key, not the `"type":"text"` decoy next to
//!   it (verified by the C2 reviewer, and by `tlsutiltest`'s decoy-key case).
//! - A non-200 response carries `{"type":"error","error":{"type":...,"message":"..."}}`.
//!
//! Every buffer here is a fixed-size `static` (never the small user stack, never the heap — there
//! isn't one): a prompt or reply that doesn't fit is a clean, printed error and a non-zero exit,
//! never a panic. With **no `ANTHROPIC_API_KEY` set**, this prints a clear error and exits
//! non-zero before ever touching the network — that's `tests/claude_no_key.rs`, the deterministic
//! gate for this program (a live call is C4's opt-in smoke test).
#![no_std]
#![no_main]

use rt::{args, entry, getenv, http, json, println, read_all, scratch, TlsStream};

const DEFAULT_MODEL: &str = "claude-opus-4-8";
const DEFAULT_MAX_TOKENS: u32 = 4096;

/// Largest prompt accepted from argv or stdin.
const PROMPT_CAP: usize = 8 * 1024;
/// Room for the JSON-escaped prompt. Escaping can 6x a control-character-heavy string in the
/// worst case; 4x the raw cap comfortably covers ordinary prose while still catching anything
/// that genuinely doesn't fit (a clean error, not a truncated request).
const ESCAPED_CAP: usize = PROMPT_CAP * 4;
/// The escaped prompt plus the fixed JSON scaffolding around it.
const BODY_CAP: usize = ESCAPED_CAP + 256;
/// The full HTTP request: method/path/headers on top of the body. Sized generously per the C2
/// review fold-in — `http::request` now refuses (rather than silently truncating) anything that
/// doesn't fit, so this only needs to be big enough, not exact.
const REQ_CAP: usize = BODY_CAP + 1024;
/// Holds a chunked response body once decoded (a non-chunked body is read straight out of
/// `scratch()`, no copy needed). Matches `scratch()`'s own 128 KiB, since decoding only removes
/// chunk framing bytes — so a 100–128 KiB chunked reply still decodes rather than erroring.
const DECODED_CAP: usize = 128 * 1024;
/// The extracted reply text (success) or error message (failure), unescaped.
const OUT_CAP: usize = 64 * 1024;

static mut PROMPT_BUF: [u8; PROMPT_CAP] = [0; PROMPT_CAP];
static mut ESCAPED_BUF: [u8; ESCAPED_CAP] = [0; ESCAPED_CAP];
static mut BODY_BUF: [u8; BODY_CAP] = [0; BODY_CAP];
static mut REQ_BUF: [u8; REQ_CAP] = [0; REQ_CAP];
static mut DECODED_BUF: [u8; DECODED_CAP] = [0; DECODED_CAP];
static mut OUT_BUF: [u8; OUT_CAP] = [0; OUT_CAP];

/// Each accessor hands back the one live borrow of its static; this program is single-threaded and
/// non-reentrant (the same discipline `rt::scratch()` documents), so there is never a second
/// outstanding borrow to alias against.
fn prompt_buf() -> &'static mut [u8] {
    // SAFETY: single-threaded, non-reentrant userspace program; no aliasing of this static.
    unsafe { &mut *core::ptr::addr_of_mut!(PROMPT_BUF) }
}
fn escaped_buf() -> &'static mut [u8] {
    // SAFETY: single-threaded, non-reentrant userspace program; no aliasing of this static.
    unsafe { &mut *core::ptr::addr_of_mut!(ESCAPED_BUF) }
}
fn body_buf() -> &'static mut [u8] {
    // SAFETY: single-threaded, non-reentrant userspace program; no aliasing of this static.
    unsafe { &mut *core::ptr::addr_of_mut!(BODY_BUF) }
}
fn req_buf() -> &'static mut [u8] {
    // SAFETY: single-threaded, non-reentrant userspace program; no aliasing of this static.
    unsafe { &mut *core::ptr::addr_of_mut!(REQ_BUF) }
}
fn decoded_buf() -> &'static mut [u8] {
    // SAFETY: single-threaded, non-reentrant userspace program; no aliasing of this static.
    unsafe { &mut *core::ptr::addr_of_mut!(DECODED_BUF) }
}
fn out_buf() -> &'static mut [u8] {
    // SAFETY: single-threaded, non-reentrant userspace program; no aliasing of this static.
    unsafe { &mut *core::ptr::addr_of_mut!(OUT_BUF) }
}

fn main() -> u64 {
    // ---- 1. Model / max-tokens: ANTHROPIC_MODEL env, then --model/--max-tokens flags override it.
    let mut model: &str = DEFAULT_MODEL;
    let mut max_tokens: u32 = DEFAULT_MAX_TOKENS;
    let mut model_env = [0u8; 256];
    if let Some(n) = getenv("ANTHROPIC_MODEL", &mut model_env) {
        if let Ok(s) = core::str::from_utf8(&model_env[..n]) {
            model = s;
        }
    }

    // ---- 2. Prompt: non-flag args joined with spaces, else stdin. ----
    let pbuf = prompt_buf();
    let mut plen = 0usize;
    let mut have_arg_prompt = false;
    let mut too_long = false;

    let mut it = args();
    it.next(); // argv[0]
    while let Some(a) = it.next() {
        match a {
            "--model" => {
                if let Some(v) = it.next() {
                    model = v;
                }
            }
            "--max-tokens" => {
                if let Some(v) = it.next() {
                    if let Ok(n) = v.parse::<u32>() {
                        max_tokens = n;
                    }
                }
            }
            _ => match append(pbuf, plen, have_arg_prompt, a.as_bytes()) {
                Some(n) => {
                    plen = n;
                    have_arg_prompt = true;
                }
                None => too_long = true,
            },
        }
    }
    if too_long {
        println!("claude: prompt too long (max {PROMPT_CAP} bytes)");
        return 1;
    }

    let prompt: &str = if have_arg_prompt {
        core::str::from_utf8(&pbuf[..plen]).unwrap_or("")
    } else {
        // No prompt on the command line: read it from stdin.
        let n = read_all(0, pbuf);
        core::str::from_utf8(&pbuf[..n]).unwrap_or("")
    };
    if prompt.is_empty() {
        println!("claude: no prompt given (pass it as arguments, or pipe it on stdin)");
        return 1;
    }

    // ---- 3. API key. This is the deterministic-test gate: no key, clear error, non-zero exit,
    // ---- before any network touch. ----
    let mut key_buf = [0u8; 512];
    let Some(key_len) = getenv("ANTHROPIC_API_KEY", &mut key_buf) else {
        println!("claude: ANTHROPIC_API_KEY not set");
        return 1;
    };
    let Ok(key) = core::str::from_utf8(&key_buf[..key_len]) else {
        println!("claude: ANTHROPIC_API_KEY is not valid UTF-8");
        return 1;
    };

    // ---- 4. Build the request body into a dedicated buffer (never `scratch()` — that's reserved
    // ---- for the response). ----
    let Some(escaped) = json::escape(prompt, escaped_buf()) else {
        println!("claude: prompt too long to JSON-escape");
        return 1;
    };
    // JSON-escape the model too: it comes from --model / ANTHROPIC_MODEL, so it must be escaped
    // before interpolation just like the prompt (a stray `"` would otherwise break the body).
    let mut model_esc_buf = [0u8; 512];
    let Some(model_escaped) = json::escape(model, &mut model_esc_buf) else {
        println!("claude: model name too long to JSON-escape");
        return 1;
    };
    let Some(body_len) = build_body(model_escaped, max_tokens, escaped) else {
        println!("claude: request body too large");
        return 1;
    };
    let body = &body_buf()[..body_len];

    // ---- 5. Connect, send. ----
    let Some(stream) = TlsStream::connect("api.anthropic.com", 443) else {
        println!("claude: could not connect to api.anthropic.com:443");
        return 1;
    };
    let headers = [
        ("content-type", "application/json"),
        ("x-api-key", key),
        ("anthropic-version", "2023-06-01"),
    ];
    let Some(req) = http::request(
        req_buf(),
        "POST",
        "api.anthropic.com",
        "/v1/messages",
        &headers,
        body,
    ) else {
        println!("claude: request too large to build");
        return 1;
    };
    stream.send(req);

    // ---- 6. Read + parse the response. A non-streaming completion (we don't set "stream") sends
    // ---- nothing until it's fully generated, so the first recv must wait out generation, not just
    // ---- an inter-record gap: 120 s.
    let resp_buf = scratch();
    let resp_len = http::read_response(&stream, resp_buf, 120_000);
    if resp_len == 0 {
        println!("claude: no response from api.anthropic.com");
        return 1;
    }
    let resp = &resp_buf[..resp_len];

    let Some(status) = http::parse_status(resp) else {
        println!("claude: could not parse an HTTP status from the response");
        return 1;
    };
    let Some(body) = response_body(resp) else {
        println!("claude: HTTP {status} (no readable body)");
        return 1;
    };

    if status == 200 {
        match json::find_string(body, "text", out_buf()) {
            Some(n) => {
                let text = core::str::from_utf8(&out_buf()[..n])
                    .unwrap_or("<claude: reply was not valid UTF-8>");
                println!("{text}");
                0
            }
            None => {
                println!("claude: 200 response had no readable text reply");
                1
            }
        }
    } else {
        match json::find_string(body, "message", out_buf()) {
            Some(n) => {
                let msg = core::str::from_utf8(&out_buf()[..n]).unwrap_or("<invalid utf8>");
                println!("claude: HTTP {status}: {msg}");
            }
            None => println!("claude: HTTP {status}"),
        }
        1
    }
}

/// Append `word` to `buf[..pos]`, preceded by a space if this isn't the first word (`have_prev`).
/// `None` — not a silent truncation — if it doesn't fit.
fn append(buf: &mut [u8], pos: usize, have_prev: bool, word: &[u8]) -> Option<usize> {
    let mut pos = pos;
    if have_prev {
        pos = write_at(buf, pos, b" ")?;
    }
    write_at(buf, pos, word)
}

fn write_at(buf: &mut [u8], pos: usize, data: &[u8]) -> Option<usize> {
    let end = pos.checked_add(data.len())?;
    if end > buf.len() {
        return None;
    }
    buf[pos..end].copy_from_slice(data);
    Some(end)
}

/// Build the request JSON into `body_buf()`:
/// `{"model":"<model>","max_tokens":<max_tokens>,"messages":[{"role":"user","content":"<escaped>"}]}`.
/// Both `model` and `escaped` must already be JSON-string-escaped (see [`json::escape`]). Returns
/// the body length, or `None` — a clean error, not a truncated body with a wrong `Content-Length` —
/// if it doesn't fit `body_buf()`.
fn build_body(model: &str, max_tokens: u32, escaped: &str) -> Option<usize> {
    let mut w = Writer::new(body_buf());
    w.write(b"{\"model\":\"");
    w.write(model.as_bytes());
    w.write(b"\",\"max_tokens\":");
    w.write_u32(max_tokens);
    w.write(b",\"messages\":[{\"role\":\"user\",\"content\":\"");
    w.write(escaped.as_bytes());
    w.write(b"\"}]}");
    w.finish()
}

/// The response body as a flat byte slice: dechunk into `decoded_buf()` if
/// `Transfer-Encoding: chunked`, else return `body_of`'s borrow directly (no copy). `None` if
/// there's no body separator, or a chunked body is malformed or doesn't fit `decoded_buf()`.
fn response_body(resp: &[u8]) -> Option<&[u8]> {
    let raw = http::body_of(resp)?;
    if http::is_chunked(resp) {
        let dbuf = decoded_buf();
        let n = http::decode_chunked(raw, dbuf)?;
        Some(&dbuf[..n])
    } else {
        Some(raw)
    }
}

/// A truncating cursor writer into a fixed buffer, tracking overflow so [`build_body`] can refuse
/// a too-small buffer cleanly instead of emitting a silently truncated JSON body (mirrors
/// `rt::http`'s internal writer, which is private to its module).
struct Writer<'a> {
    buf: &'a mut [u8],
    off: usize,
    overflowed: bool,
}

impl<'a> Writer<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Writer {
            buf,
            off: 0,
            overflowed: false,
        }
    }

    fn write(&mut self, data: &[u8]) {
        let n = core::cmp::min(data.len(), self.buf.len() - self.off);
        self.buf[self.off..self.off + n].copy_from_slice(&data[..n]);
        self.off += n;
        if n < data.len() {
            self.overflowed = true;
        }
    }

    fn write_u32(&mut self, mut v: u32) {
        let mut tmp = [0u8; 10]; // u32::MAX is 10 decimal digits
        let mut i = tmp.len();
        if v == 0 {
            i -= 1;
            tmp[i] = b'0';
        } else {
            while v > 0 {
                i -= 1;
                tmp[i] = b'0' + (v % 10) as u8;
                v /= 10;
            }
        }
        self.write(&tmp[i..]);
    }

    fn finish(self) -> Option<usize> {
        if self.overflowed {
            None
        } else {
            Some(self.off)
        }
    }
}

entry!(main);
