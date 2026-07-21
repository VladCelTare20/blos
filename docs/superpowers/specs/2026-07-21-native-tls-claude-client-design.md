# BlOS Phase 1 — Native TLS 1.3 + HTTPS + a native Claude client

**Status:** design (approved direction; awaiting spec review)
**Date:** 2026-07-21
**Branch (to create):** `feature/native-tls-claude` off `feature/linux-userland`
**North star:** a CLI server OS for coding with Claude. This phase makes BlOS talk to the
Claude API *natively* — no Node, no external tooling — over a real, verified TLS 1.3 channel.

---

## 1. Goal / success criterion

At the BlOS shell:

```
export ANTHROPIC_API_KEY=sk-ant-...
claude "write me a quicksort in Rust"
```

performs DNS resolution of `api.anthropic.com`, a **real TLS 1.3 handshake** (RFC 8446) over
BlOS's own TCP stack, a `POST /v1/messages`, and prints Claude's reply to the console. The
handshake authenticates the server cryptographically (CertificateVerify) and pins Anthropic's
issuing-CA public key. A second tool, `/bin/https` (a `curl`-lite), falls out of the same TLS
syscall surface for free.

**Done means:** all new crypto + TLS unit tests (known-answer vectors + an RFC 8448 handshake
replay) pass in QEMU; `clippy -D warnings` + `rustfmt` clean; the full existing suite stays
green; and a manually-run live smoke test against the real API returns a completion.

This phase is fully self-contained: it depends on nothing from the later phases (higher-half
kernel, Node.js), and none of them depend on it except that Phase 3 reuses this TLS engine.

---

## 2. Architecture

TLS is a **kernel service exposed through syscalls**, consumed by a **thin no-alloc native
client** — identical to how BlOS already exposes SHA-256 (`SYS_SHA256`), DNS (`SYS_DNS`), and
TCP (`SYS_TCP_*`). Rationale:

- The native userland (`userland/src/bin/*` on `rt.rs`) is `#![no_std]` with **no heap** (fixed
  buffers + a 128 KiB static `scratch()`). A TLS 1.3 client needs to buffer a variable-length
  handshake transcript, parse certificates, and run bignum-ish signature math — all far easier
  in the kernel, which has `linked_list_allocator` (`Box`/`Vec`/`String`).
- The kernel already owns TCP (`net::tcp::TcpConnection`), DNS (`net::dns::resolve`), and the
  crypto module. Keeping TLS beside them means zero new privilege boundaries and reuse of the
  existing per-process handle/ownership machinery (`net::socket`).
- The kernel TLS layer knows **nothing** about HTTP or JSON — it is a byte-stream. HTTP framing,
  JSON building/escaping, and response parsing live in userland, keeping the kernel general and
  the app logic in the app.

```
  userland (ring 3, no_std, no heap)
    /bin/claude   /bin/https        <- programs
        |  rt::TlsStream, rt::http, rt::json (no-alloc helpers)
        v  syscall (SYS_TLS_CONNECT/SEND/RECV/CLOSE)
  ------|-----------------------------------------------  syscall boundary
        v
  kernel (ring 0, heap)
    src/tls/        TLS 1.3 client state machine (RFC 8446)
    src/crypto/     sha256(have) sha384 hmac hkdf x25519 chacha20poly1305 aes_gcm p256
    net::tcp        existing TcpConnection (transport)
    net::dns        existing resolver
```

---

## 3. Crypto suite (`src/crypto/`)

Refactor the single `src/crypto.rs` into a `src/crypto/` module (moving the existing SHA-256 in
as `crypto::sha256`, unchanged, with its KATs). Every primitive is a small focused file with
**known-answer tests** against the canonical vectors — the SHA-256 module is the template.

| Module | Purpose | KAT source |
|---|---|---|
| `sha256` (exists) | hash; TLS transcript + HKDF (both suites are SHA-256) | NIST / RFC 6234 (already) |
| `hmac` | HMAC-SHA256 | RFC 4231 |
| `hkdf` | HKDF-Extract/Expand + TLS 1.3 `HKDF-Expand-Label` / `Derive-Secret` | RFC 5869 + RFC 8446 §7.1 |
| `x25519` | Curve25519 ECDH (ephemeral key exchange) | RFC 7748 §5.2 |
| `chacha20poly1305` | AEAD — preferred suite; pure-software, constant-time | RFC 8439 §2.8.2 |
| `aes_gcm` | AES-128-GCM AEAD; **software AES + GHASH baseline, AES-NI + PCLMULQDQ fast path when present** | NIST GCM test vectors |
| `p256` | ECDSA-P256 signature **verify** (for CertificateVerify) | Wycheproof / FIPS 186 |

**Both cipher suites are always supported and always offered.** No SHA-384 is needed: both
`TLS_CHACHA20_POLY1305_SHA256` and `TLS_AES_128_GCM_SHA256` key-schedule on SHA-256. Each AEAD
carries a **portable software implementation as its correctness baseline** and, independently,
selects an **AES-NI + PCLMULQDQ hardware fast path** via CPUID when the CPU exposes it — the
choice is internal to `aes_gcm` and never changes which suites are offered, so AES-128-GCM is
correct on any CPU (this matters for the deterministic RFC 8448 replay test, whose canonical
trace is AES-128-GCM; see §9). ChaCha20-Poly1305 is listed first in the ClientHello (the
software default path); the server selects the suite and we support whichever it picks.

**Signatures:** api.anthropic.com (Cloudflare edge) presents an ECDSA P-256 leaf and signs the
TLS 1.3 CertificateVerify with `ecdsa_secp256r1_sha256`. We advertise only signature algorithms
we implement (`ecdsa_secp256r1_sha256`, and optionally `rsa_pss_rsae_sha256` if we choose to add
RSA-PSS verify) and reject a handshake that uses an unsupported one with a clear error. **P-256
ECDSA verify is the minimum required primitive** and is in scope; RSA-PSS is optional for
Phase 1 and otherwise part of the Phase 4 full-PKI work.

All primitives are **verify/decrypt-only where possible** and written to be constant-time in the
secret-dependent paths (no secret-dependent branches or table indices in ChaCha20, Poly1305,
X25519, or the AEAD tag comparison).

---

## 4. TLS 1.3 client (`src/tls/`)

A client-only TLS 1.3 state machine per RFC 8446, driven over an owned `TcpConnection`.

**Cipher suites (offered):** `TLS_CHACHA20_POLY1305_SHA256` (listed first),
`TLS_AES_128_GCM_SHA256`. Both use a SHA-256 key schedule, so the transcript hash and HKDF stay
on SHA-256 (no SHA-384). AES-256-GCM-SHA384 is out of scope for Phase 1. **Key exchange:** X25519
only. **Signature (verify):** `ecdsa_secp256r1_sha256`.

**Handshake flow:**
1. Build **ClientHello**: random(32), one X25519 keyshare, supported_versions=TLS1.3,
   the two cipher suites, signature_algorithms, and **SNI = the hostname**.
2. Read **ServerHello**, pick the negotiated suite, complete X25519 → shared secret.
3. **Key schedule** (RFC 8446 §7.1): early → handshake → master secrets; derive
   client/server handshake traffic keys; install the record-protection keys.
4. Decrypt the server's encrypted handshake flight: **EncryptedExtensions**, **Certificate**,
   **CertificateVerify**, **Finished**.
5. **Authenticate** (see §5): verify CertificateVerify over the transcript with the leaf's
   P-256 key, then pin-check the chain.
6. Verify the server **Finished** (HMAC over the transcript with the server handshake secret).
7. Send the client **Finished**; derive application traffic secrets.
8. **Application data**: `send`/`recv` encrypt/decrypt `application_data` records; handle
   `close_notify` and post-handshake `NewSessionTicket`/`KeyUpdate` (tickets ignored; a
   KeyUpdate re-derives the peer's key).

**Record layer:** parse/emit TLSCiphertext, enforce the 2^14 plaintext limit, maintain per-key
sequence numbers for the AEAD nonce (XOR the 64-bit record sequence number into the right-hand
bytes of the write IV, per RFC 8446 §5.3), and reject records that fail authentication (never
expose unauthenticated bytes).

**Testability seam:** the engine is constructed with an **injectable ephemeral private key and
"random"** (a small trait/closure) rather than reading the RNG directly. Production passes the
kernel RNG (RDRAND/RDSEED + RDTSC entropy, as ASLR already uses); tests pass the fixed values
from RFC 8448 to replay a byte-exact handshake. Segment framing and the key schedule are pure
functions, unit-tested independently of any socket.

**Transport note:** the existing `TcpConnection::send` emits one segment per call and `recv`
returns one segment; the TLS layer must fragment its writes to respect the path MTU and
reassemble records that span multiple TCP segments (the socket layer already buffers). This is a
known limitation of the minimal TCP and is handled entirely inside `src/tls/`.

---

## 5. Server authentication — pin now, full PKI in Phase 4

**Decision (confirmed):** Phase 1 pins; the full X.509 verifier is a scheduled Phase 4
deliverable.

Phase 1 always performs the **full cryptographic handshake**, including verifying
**CertificateVerify** with the leaf certificate's P-256 public key — this proves the peer holds
the private key for the presented leaf and is non-negotiable. The endpoint is then authenticated
by **pinning the SHA-256 of api.anthropic.com's issuing-CA Subject Public Key Info (SPKI)**:

- Extract each presented certificate's SPKI (a bounded DER field walk — *not* a full X.509
  validator: locate the `subjectPublicKeyInfo` and hash its DER bytes).
- Require that the chain contains a cert whose SPKI SHA-256 matches a **pinned digest** compiled
  into the kernel (`src/tls/pins.rs`), and that the leaf's SPKI is the key that signed
  CertificateVerify.
- A mismatch aborts the handshake with a distinct `TlsError::PinMismatch`.

Pinning the **issuing CA** (not the leaf) survives routine leaf rotation while still defeating a
MITM, since an attacker cannot obtain a leaf chaining to that CA without Anthropic's/the CA's
cooperation. The pinned digest(s) and a short refresh note live in `src/tls/pins.rs` with a
comment on how to update them.

**Phase 4 commitment:** a real WebPKI verifier — DER/ASN.1 parser, RSA-PSS-2048 + ECDSA-P256
chain signature verification, a bundled root-CA store, and SAN/validity/name-constraint checks —
so BlOS can speak HTTPS to *any* host (e.g. a package/download path). Phase 1's `src/tls/` is
structured with a `Verifier` trait so pinning is one implementation and WebPKI slots in as
another without touching the state machine.

---

## 6. Syscall ABI (new native syscalls)

Add four native syscalls, symmetric with `SYS_TCP_*`. Numbers continue the native sequence
(current max is `SYS_SECCOMP = 45`); all stay ≤ 63 so the seccomp bitmask (`1 << n` in a `u64`)
still covers them.

| # | Name | Signature (regs `rdi,rsi,rdx,r10`) | Returns |
|---|---|---|---|
| 46 | `SYS_TLS_CONNECT` | `(host_ptr, host_len, port)` | handle, or `u64::MAX` |
| 47 | `SYS_TLS_SEND` | `(handle, buf_ptr, buf_len)` | bytes sent, or `u64::MAX` |
| 48 | `SYS_TLS_RECV` | `(handle, buf_ptr, buf_cap, timeout_ms)` | bytes (0 = none/timeout), or `u64::MAX` |
| 49 | `SYS_TLS_CLOSE` | `(handle)` | 0 |

- `SYS_TLS_CONNECT` resolves the host (DNS), opens TCP, runs the handshake with SNI + pin
  verification, stores the session in a per-process TLS table (mirroring `net::socket`), and
  returns a globally-unique handle.
- Sessions are **owned by pid** and torn down on process exit: add `tls::close_owned_by(pid)`
  and call it from `user::terminate` alongside `net::socket::close_owned_by`.
- Handles are globally unique and never reused (the same discipline `net::socket` adopted after
  the M4 handle-aliasing bug).

Constants added in both `src/user.rs` and `userland/src/rt.rs` (kept in sync, as the file
comment requires).

---

## 7. Userland (`rt.rs` + `/bin/claude`, `/bin/https`)

**`rt.rs` additions (all no-alloc, fixed-buffer):**
- `struct TlsStream { handle }` with `connect(host, port) -> Option<TlsStream>`,
  `send(&[u8]) -> u64`, `recv(&mut [u8], timeout_ms) -> u64`, `Drop → SYS_TLS_CLOSE`. Mirrors
  the existing `TcpStream`.
- `rt::http` helpers: build a request into a caller buffer (`request(method, host, path,
  headers, body, buf) -> &[u8]`); read a full response from a `TlsStream` into `scratch()`;
  parse status line + headers; decode `Content-Length` and `Transfer-Encoding: chunked` bodies.
- `rt::json` helpers: `escape(s, buf)` (JSON-string-escape a prompt into a request buffer) and
  `find_string(haystack, key)` + `unescape` (pull `content[0].text` out of the response and
  decode `\n \" \\ \uXXXX`). Small, pure, unit-tested on the host where possible.

**`/bin/claude` (`userland/src/bin/claude.rs`):**
- Reads the prompt from `argv` (joined) or stdin; reads `ANTHROPIC_API_KEY` from env (error with
  a clear message if unset); optional `--model` / `ANTHROPIC_MODEL` and `--max-tokens`.
- Builds the JSON body `{"model":…,"max_tokens":…,"messages":[{"role":"user","content":…}],
  "stream":false}` (prompt JSON-escaped), opens a `TlsStream` to `api.anthropic.com:443`, sends
  `POST /v1/messages` with headers `x-api-key`, `anthropic-version`, `content-type:
  application/json`, `host`, `content-length`, `connection: close`.
- Reads + decodes the response, extracts `content[].text`, prints it. On a non-200 status,
  prints the status + the error body's `message` field.
- **Exact model id, `anthropic-version`, and endpoint path are confirmed against the `claude-api`
  skill at implementation time** (default model: a current Claude model suitable for coding;
  overridable). Non-streaming, single-JSON response to stay no-alloc; `max_tokens` defaulted so
  the reply fits comfortably in `scratch()` (enlarge `scratch()` or add a dedicated static TLS
  buffer if needed).

**`/bin/https` (`userland/src/bin/https.rs`):** `https <url> [-d body] [-H header]...` — a
`curl`-lite that prints the response body; exercises the TLS path against arbitrary hosts and is
a useful tool in its own right.

Both are added to the userland build + embedded + installed to `/bin` at boot (same mechanism as
the existing native programs).

---

## 8. Error handling

A `TlsError` enum covers every failure mode: `Dns`, `Connect`, `Handshake(reason)`,
`UnsupportedSuite`, `UnsupportedSigAlg`, `BadCertificate`, `PinMismatch`, `BadFinished`,
`Decrypt`, `Closed`, `Timeout`. `SYS_TLS_CONNECT` maps any of these to `u64::MAX`; the client
renders a specific message. **A handshake or record failure never panics the kernel** — same
discipline as the existing user-pointer hardening and the syscall fuzzer. All user pointers pass
through the existing `user_bytes`/`user_bytes_mut` validation.

---

## 9. Testing strategy

**Deterministic, in-QEMU (the CI gate):**
- Per-primitive **KATs**: SHA-256 (have), HMAC (RFC 4231), HKDF (RFC 5869), X25519 (RFC 7748),
  ChaCha20-Poly1305 (RFC 8439), AES-GCM (NIST), P-256 ECDSA verify (Wycheproof — valid + invalid
  signatures must both be judged correctly).
- **TLS key schedule** KAT against RFC 8446 §7.1 worked values.
- **RFC 8448 handshake replay** (`tests/tls.rs`): feed the spec's byte-exact server flight and
  fixed client ephemeral key through the state machine; assert derived handshake/application
  traffic secrets match, the server Finished verifies, and the sample application-data record
  decrypts to the expected plaintext. A true end-to-end handshake test with **no network and no
  server**. The RFC 8448 §3 trace is `TLS_AES_128_GCM_SHA256` over X25519, exercised through the
  **software AES-GCM path** so it is deterministic on any CPU regardless of AES-NI.
- **Pin logic** unit test: a chain containing the pinned SPKI passes; a tampered/wrong SPKI
  yields `PinMismatch`.
- **HTTP/JSON helper** unit tests: request building, chunked decode, prompt escaping, and
  `content[].text` extraction/unescaping.

**Honest live smoke (not in the deterministic gate):** a `claude`-flagged test (or a documented
manual `just claude-smoke`) that, given `ANTHROPIC_API_KEY` and internet, connects to the real
API and asserts a 200 + non-empty completion. Needs a key + network + a few tokens of spend, so
it is opt-in and reported transparently — never claimed to pass unless it demonstrably does.

Every cornerstone is TDD'd red→green, matching the project's standing rule.

---

## 10. File-by-file plan

**New:**
- `src/crypto/mod.rs` (re-exports), `src/crypto/sha256.rs` (moved), `hmac.rs`,
  `hkdf.rs`, `x25519.rs`, `chacha20poly1305.rs`, `aes_gcm.rs` (software + AES-NI/PCLMULQDQ),
  `p256.rs`
- `src/tls/mod.rs` (client state machine + `TlsError` + `Verifier` trait), `src/tls/record.rs`
  (record layer + nonce/seq), `src/tls/handshake.rs` (message parse/emit), `src/tls/keyschedule.rs`,
  `src/tls/x509_spki.rs` (bounded SPKI extraction), `src/tls/pins.rs` (pinned CA digests),
  `src/tls/session.rs` (per-pid handle table + `close_owned_by`)
- `userland/src/bin/claude.rs`, `userland/src/bin/https.rs`
- `tests/tls.rs` (RFC 8448 replay + pin logic), `tests/crypto.rs` (KATs), plus host-side unit
  tests inside each module

**Modified:**
- `src/lib.rs` / `src/main.rs`: register `mod tls;` and the expanded `mod crypto;`
- `src/user.rs`: `SYS_TLS_*` constants + handlers + dispatch arms; call `tls::close_owned_by` in
  `terminate`
- `userland/src/rt.rs`: `SYS_TLS_*` constants + `TlsStream` + `http`/`json` helpers
- userland build script + boot install list: add `claude`, `https`
- `README.md` / `ROADMAP2.md`: record the delivered phase (README's "out of scope" list is
  already stale and is refreshed here)

---

## 11. Out of scope for Phase 1 (clean seams left)

- **Full X.509 chain verification / arbitrary-host trust** → Phase 4 (`Verifier` trait seam).
- **TLS server / mutual TLS** — client only.
- **Session resumption / 0-RTT / PSK** — NewSessionTickets are parsed-and-ignored.
- **HTTP/2, streaming SSE responses** — non-streaming HTTP/1.1, `connection: close`.
- **RSA-PSS verify** — optional; only if the endpoint requires it, else Phase 4.
- **Higher-half kernel / running Node** — Phases 2–3.
```
