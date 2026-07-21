# Native TLS 1.3 + HTTPS + Claude Client — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give BlOS a native, verified TLS 1.3 HTTPS stack and a `/bin/claude` that talks to the Claude Messages API over BlOS's own TCP — no Node, no external tooling.

**Architecture:** TLS is a kernel service (crypto + RFC 8446 state machine, using the existing `net::tcp`/`net::dns`) exposed through `SYS_TLS_*` syscalls. A thin no-alloc native client (`rt::TlsStream` + HTTP/JSON helpers, `/bin/claude`, `/bin/https`) consumes it. Server auth = full CertificateVerify + CA-SPKI pinning, behind a `Verifier` trait so a full X.509 PKI slots in later (Phase 4).

**Tech Stack:** Rust nightly `#![no_std]` (kernel has a heap; userland is heap-free), `x86_64-blos` bare-metal target, in-QEMU test harness, `just` quality gate.

**Reference spec:** `docs/superpowers/specs/2026-07-21-native-tls-claude-client-design.md` (read it first).

## Global Constraints

- **Toolchain:** Rust nightly pinned in `rust-toolchain.toml`; build via `just build`, test via `just test`, full gate via `just check`.
- **Quality gate (tiered, to avoid hours of redundant emulation):** on **every commit**, `cargo fmt --check` clean + `cargo clippy -D warnings` clean + the **lib unit tests** green (`cargo test --lib` — runs the in-QEMU `#[test_case]` suite incl. all crypto/TLS KATs). For a task that adds or touches an **integration test** (`tests/*.rs`) or shared kernel dispatch, also run that specific integration test. The **full `just check`** (fmt + clippy + the entire integration suite) runs at each **Part boundary** (after Part A, Part B, Part C) and before the final review. Never commit red at any tier.
- **TDD:** every cornerstone is red→green — write the failing test, watch it fail, implement minimally, watch it pass, commit.
- **Kernel robustness:** no code path may panic the kernel on attacker-controlled input (untrusted server bytes, bad user pointers). All user pointers go through `user_bytes`/`user_bytes_mut`. Handshake/record failures return a typed error, never `panic!`/`unwrap` on network data.
- **Userland is `#![no_std]` and heap-free:** fixed buffers + `rt::scratch()` (static BSS). No `alloc` in `userland/`.
- **Crypto constant-time discipline:** no secret-dependent branches or memory indices in X25519, ChaCha20, Poly1305, AES (software path is table-light/bitsliced where feasible), or AEAD tag comparison (use a constant-time compare).
- **Syscall numbers stay ≤ 63** so the seccomp allow-mask (`1u64 << n`) still covers them. New: `SYS_TLS_CONNECT=46 … SYS_TLS_CLOSE=49`.
- **Syscall constants kept in sync** between `src/user.rs` and `userland/src/rt.rs` (the rt.rs comment mandates this).
- **Crypto KATs are anchored to published vectors.** Each test step names the authoritative source (RFC/NIST/Wycheproof section) and the exact expected output. Copy vector bytes **from the cited source**, never from memory; a wrong constant is a silent security bug.
- **Commit style:** descriptive subject + body; end every commit message with `Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>`.

---

# Part A — Crypto suite (`src/crypto/`)

Each primitive is an independently KAT-tested module. Order matters: later primitives and the TLS engine consume earlier ones.

## Task A0: Refactor `crypto.rs` → `crypto/` module (no behavior change)

**Files:**
- Create: `src/crypto/mod.rs`, `src/crypto/sha256.rs`
- Delete: `src/crypto.rs` (content moves into `sha256.rs`)
- Modify: `src/lib.rs` (the `mod crypto;` line stays; module is now a directory)

**Interfaces:**
- Produces (unchanged public API): `crypto::sha256(&[u8]) -> [u8; 32]`, `crypto::to_hex(&[u8;32]) -> String`.

- [ ] **Step 1:** Move `src/crypto.rs` to `src/crypto/sha256.rs` verbatim. In `sha256.rs`, keep `pub fn sha256`, `pub fn to_hex`, and the `#[cfg(test)] mod tests` exactly as-is.
- [ ] **Step 2:** Create `src/crypto/mod.rs`:
  ```rust
  //! Cryptographic primitives for BlOS: hashes, MAC/KDF, ECDH, AEADs, and signature
  //! verification. Each submodule is pinned by known-answer tests against its canonical
  //! (RFC/NIST/Wycheproof) vectors — correctness is observed, never assumed.
  pub mod sha256;
  pub use sha256::{sha256, to_hex};
  // Later tasks add: pub mod hmac; hkdf; x25519; chacha20poly1305; aes_gcm; p256;
  ```
- [ ] **Step 3:** Run `just build` then `just test` (or at least `cargo test --lib` targets that exercise crypto). Expected: existing SHA-256 KATs still pass; no other change.
- [ ] **Step 4:** `cargo fmt` + `cargo clippy`. Expected: clean.
- [ ] **Step 5:** Commit: `refactor(crypto): split crypto.rs into a crypto/ module (SHA-256 unchanged)`.

## Task A1: HMAC-SHA256 (`crypto/hmac.rs`)

**Files:**
- Create: `src/crypto/hmac.rs`; Modify: `src/crypto/mod.rs` (`pub mod hmac;`)

**Interfaces:**
- Consumes: `sha256::sha256`.
- Produces: `hmac::hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32]`.

- [ ] **Step 1: Write failing test** — vectors from **RFC 4231 §4.2 (Test Case 1) and §4.3 (Test Case 2)**. Test Case 2 is compact and unmistakable:
  ```rust
  #[test_case]
  fn rfc4231_case2() {
      // key = "Jefe", data = "what do ya want for nothing?"
      let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
      // RFC 4231 §4.3 expected HMAC-SHA-256:
      assert_eq!(crate::crypto::to_hex(&mac),
          "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
  }
  ```
  Add Test Case 1 (key = 20×0x0b, data = "Hi There") copying its expected digest from RFC 4231 §4.2.
- [ ] **Step 2:** Run the test → FAIL (`hmac_sha256` undefined).
- [ ] **Step 3: Implement** standard HMAC (FIPS 198-1) over SHA-256: block size 64. If `key.len() > 64`, key = `sha256(key)`; zero-pad to 64. `ipad`=0x36, `opad`=0x5c. `H((k⊕opad) || H((k⊕ipad) || msg))`. Reuse `sha256::sha256`.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** `just test` (full suite green) + fmt + clippy. Commit: `feat(crypto): HMAC-SHA256 (RFC 4231 KAT)`.

## Task A2: HKDF-SHA256 + TLS 1.3 label helpers (`crypto/hkdf.rs`)

**Files:**
- Create: `src/crypto/hkdf.rs`; Modify: `src/crypto/mod.rs` (`pub mod hkdf;`)

**Interfaces:**
- Consumes: `hmac::hmac_sha256`.
- Produces:
  - `hkdf::extract(salt: &[u8], ikm: &[u8]) -> [u8; 32]`
  - `hkdf::expand(prk: &[u8; 32], info: &[u8], out: &mut [u8])` (out.len() ≤ 255*32)
  - `hkdf::expand_label(secret: &[u8;32], label: &str, context: &[u8], out: &mut [u8])` — TLS 1.3 `HKDF-Expand-Label` (RFC 8446 §7.1): builds `HkdfLabel{ length: u16, label: "tls13 "+label (len-prefixed u8), context (len-prefixed u8) }`.
  - `hkdf::derive_secret(secret: &[u8;32], label: &str, transcript_hash: &[u8]) -> [u8; 32]` — `Expand-Label(secret, label, transcript_hash, 32)`.

- [ ] **Step 1: Write failing test** — HKDF core vectors from **RFC 5869 §A.1 (Test Case 1, SHA-256)**: IKM=22×0x0b, salt=`000102…0c` (13 bytes), info=`f0f1…f9` (10 bytes), L=42; assert PRK and the 42-byte OKM equal the values printed in RFC 5869 §A.1 (copy exact hex). Then a TLS label test from **RFC 8448 §3**: assert `derive_secret` of the early-secret with label `"derived"` over the empty-string transcript hash equals RFC 8448's printed "derived" secret.
  ```rust
  #[test_case]
  fn rfc5869_case1_extract_expand() {
      let ikm = [0x0bu8; 22];
      let salt: [u8;13] = [0,1,2,3,4,5,6,7,8,9,10,11,12];
      let info: [u8;10] = [0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9];
      let prk = extract(&salt, &ikm);
      // RFC 5869 §A.1 PRK (copy exact 32-byte hex):
      assert_eq!(crate::crypto::to_hex(&prk), "<PRK from RFC 5869 A.1>");
      let mut okm = [0u8; 42];
      expand(&prk, &info, &mut okm);
      // RFC 5869 §A.1 OKM (copy exact 42-byte hex):
      assert_eq!(hex42(&okm), "<OKM from RFC 5869 A.1>");
  }
  ```
  (Replace the `<…>` with the exact hex from RFC 5869 §A.1. `hex42` is a tiny local helper or extend `to_hex` to a slice form.)
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3: Implement** HKDF (RFC 5869): `extract(salt,ikm)=HMAC(salt,ikm)`; `expand`: T(0)=empty, T(i)=HMAC(prk, T(i-1)||info||i), concatenate, truncate. `expand_label`/`derive_secret` per RFC 8446 §7.1 struct layout (note the `"tls13 "` prefix, 6 bytes + label).
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** full gate + commit: `feat(crypto): HKDF-SHA256 + TLS 1.3 Expand-Label/Derive-Secret (RFC 5869/8446 KAT)`.

## Task A3: X25519 (`crypto/x25519.rs`)

**Files:**
- Create: `src/crypto/x25519.rs`; Modify: `src/crypto/mod.rs`.

**Interfaces:**
- Produces:
  - `x25519::scalarmult(scalar: &[u8;32], point: &[u8;32]) -> [u8;32]` (X25519 function)
  - `x25519::base(scalar: &[u8;32]) -> [u8;32]` = `scalarmult(scalar, 9-basepoint)`

- [ ] **Step 1: Write failing test** — **RFC 7748 §5.2** single-scalarmult vector:
  ```rust
  #[test_case]
  fn rfc7748_scalarmult() {
      let k = hex32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
      let u = hex32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
      let out = scalarmult(&k, &u);
      assert_eq!(crate::crypto::to_hex(&out),
          "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
  }
  ```
  (`hex32` = tiny local hex→[u8;32] helper.) Optionally add the RFC 7748 §6.1 Alice/Bob shared-secret agreement as a second test.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3: Implement** X25519 per RFC 7748: clamp the scalar; Montgomery ladder over GF(2^255-19) with constant-time conditional swaps; 5×51-bit or 4×64-bit limb field arithmetic; `decodeUCoordinate`/`encodeUCoordinate` little-endian, mask the top bit. No secret-dependent branches.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** full gate + commit: `feat(crypto): X25519 (RFC 7748 KAT)`.

## Task A4: ChaCha20-Poly1305 AEAD (`crypto/chacha20poly1305.rs`)

**Files:**
- Create: `src/crypto/chacha20poly1305.rs`; Modify: `src/crypto/mod.rs`.

**Interfaces:**
- Produces:
  - `seal(key:&[u8;32], nonce:&[u8;12], aad:&[u8], plaintext:&[u8]) -> Vec<u8>` (ciphertext||16-byte tag)
  - `open(key:&[u8;32], nonce:&[u8;12], aad:&[u8], ct_and_tag:&[u8]) -> Option<Vec<u8>>` (None on auth failure — constant-time tag compare)

- [ ] **Step 1: Write failing test** — **RFC 8439 §2.8.2** AEAD worked example (plaintext "Ladies and Gentlemen…", the given key/nonce/AAD) → the published ciphertext + tag. Copy the exact bytes from RFC 8439 §2.8.2. Assert `seal` reproduces ciphertext‖tag, and `open` returns the plaintext; also assert `open` returns `None` when one tag byte is flipped.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3: Implement**: ChaCha20 block function (RFC 8439 §2.3, 20 rounds, counter starts at 1 for encryption; counter 0 gives the Poly1305 one-time key via `poly1305_key_gen`). Poly1305 (RFC 8439 §2.5) MAC over `aad ‖ pad16 ‖ ct ‖ pad16 ‖ len(aad)_u64le ‖ len(ct)_u64le`. Constant-time tag comparison.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** full gate + commit: `feat(crypto): ChaCha20-Poly1305 AEAD (RFC 8439 KAT)`.

## Task A5: AES-128-GCM AEAD — software (portable) implementation (`crypto/aes_gcm.rs`)

> **Scope note (revised during execution):** the AES-NI + PCLMULQDQ hardware fast path is
> **deferred to Phase 4**. The test QEMU on this box runs the `qemu64` CPU model, which exposes
> **no AES-NI**, so a hardware path cannot be exercised by the CI KATs — shipping an untestable
> crypto fast path violates the quality bar. Phase 1 delivers the **portable software** AES-128-GCM
> (fully NIST-KAT tested), which is what the TLS engine and the RFC 8448 replay actually use; the
> AES-NI optimization is validated on the real host CPU in Phase 4. `seal`/`open` keep a clean
> internal seam so the hardware path can be slotted in later without changing their signatures.

**Files:**
- Create: `src/crypto/aes_gcm.rs`; Modify: `src/crypto/mod.rs`.

**Interfaces:**
- Produces:
  - `seal(key:&[u8;16], nonce:&[u8;12], aad:&[u8], plaintext:&[u8]) -> Vec<u8>` (ct||16-byte tag)
  - `open(key:&[u8;16], nonce:&[u8;12], aad:&[u8], ct_and_tag:&[u8]) -> Option<Vec<u8>>`

- [ ] **Step 1: Write failing test** — a **NIST GCM** test vector (e.g. from the NIST `gcmEncryptExtIV128` set) with a 96-bit IV; assert `seal` gives the published C + tag and `open` inverts it and rejects a tampered tag. Copy exact bytes from the cited NIST vector. Include an empty-plaintext + AAD-only vector (auth-only) since TLS uses AAD.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3: Implement the portable software path** (must work on the `qemu64` test CPU with no AES-NI): AES-128 key schedule + encrypt (FIPS-197; a compact table-based or bitsliced SubBytes — prefer bitsliced/`gf` to limit cache-timing leakage, but correctness is the Phase-1 bar). GHASH over GF(2^128) (NIST SP 800-38D): `J0 = nonce‖0x00000001`, `GCTR`, `GHASH(H, aad, ct)`, tag = `GCTR(J0, GHASH)`. Constant-time tag compare. Keep AES-block encryption and GHASH as separate private functions so a hardware backend can replace them later behind the same `seal`/`open`.
- [ ] **Step 4:** Run → PASS on the software path.
- [ ] **Step 5:** full gate + commit: `feat(crypto): AES-128-GCM — portable software AEAD (NIST KAT); AES-NI deferred to Phase 4`.

## Task A6: P-256 ECDSA verify (`crypto/p256.rs`)

**Files:**
- Create: `src/crypto/p256.rs`; Modify: `src/crypto/mod.rs`.

**Interfaces:**
- Produces:
  - `verify(pubkey_uncompressed: &[u8;65], msg: &[u8], sig_r: &[u8;32], sig_s: &[u8;32]) -> bool` — ECDSA-P256 over SHA-256 of `msg`. `pubkey` is `0x04‖X‖Y`.
  - helper `verify_asn1(pubkey:&[u8;65], msg:&[u8], der_sig:&[u8]) -> bool` — parse the DER `SEQUENCE{INTEGER r, INTEGER s}` (TLS CertificateVerify carries DER-encoded ECDSA), then `verify`.

- [ ] **Step 1: Write failing test** — a **Wycheproof `ecdsa_secp256r1_sha256`** valid vector (public key, message, signature → accept) plus at least two invalid vectors (tampered `s`, `s=0`) → reject. Copy the key/msg/sig bytes from the cited Wycheproof test group. Assert accept on valid, reject on each invalid.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3: Implement** ECDSA verify over the NIST P-256 curve: field arithmetic mod p = 2^256−2^224+2^192+2^96−1; group order n; point add/double in Jacobian coords; scalar mult `u1*G + u2*Q`; check `r,s ∈ [1,n-1]`, `e = SHA256(msg)` truncated to 256 bits, `w=s^-1 mod n`, `R = (h*w)G + (r*w)Q`, accept iff `R.x mod n == r`. Verification uses only public values, so constant-time is not required (but reject malformed inputs cleanly). Add the DER `SEQUENCE{INTEGER,INTEGER}` parser (handle the leading-zero sign byte and length).
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** full gate + commit: `feat(crypto): P-256 ECDSA signature verify + DER sig parse (Wycheproof KAT)`.

---

# Part B — TLS 1.3 client engine (`src/tls/`)

Consumes Part A. Built bottom-up (key schedule → record → handshake messages → verifier → state machine), culminating in the RFC 8448 replay.

## Task B1: Key schedule (`src/tls/keyschedule.rs`)

**Files:**
- Create: `src/tls/mod.rs` (stub: `pub mod keyschedule;` + `TlsError` enum), `src/tls/keyschedule.rs`; Modify: `src/lib.rs` (`pub mod tls;`).

**Interfaces:**
- Consumes: `crypto::{hkdf, sha256}`.
- Produces: a `KeySchedule` that, given the ECDHE shared secret and running transcript hashes, yields: `client_handshake_traffic_secret`, `server_handshake_traffic_secret`, `client_application_traffic_secret_0`, `server_application_traffic_secret_0`, and per-secret `{key, iv}` via `expand_label(secret,"key",…)` / `"iv"`. Also `finished_key(secret)` and `verify_data(secret, transcript_hash)` for Finished.
- `TlsError` enum (spec §8): `Dns, Connect, Handshake, UnsupportedSuite, UnsupportedSigAlg, BadCertificate, PinMismatch, BadFinished, Decrypt, Closed, Timeout`.

- [ ] **Step 1: Write failing test** (`tests/tls.rs` new, or a `#[cfg(test)] mod` in keyschedule.rs) — **RFC 8448 §3 "Simple 1-RTT Handshake"**: feed the RFC's ECDHE shared secret and the printed transcript hashes; assert the derived `{client,server}_handshake_traffic_secret`, their `key`/`iv`, and the `server_application_traffic_secret_0` equal the exact values RFC 8448 §3 prints. Copy those hex blocks from RFC 8448 §3.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3: Implement** the RFC 8446 §7.1 schedule: `early_secret = extract(0, PSK|0)`; `derived = derive_secret(early,"derived", H(""))`; `handshake_secret = extract(derived, ECDHE)`; `c/s hs traffic = derive_secret(handshake, "c hs traffic"/"s hs traffic", H(CH..SH))`; `master = extract(derive_secret(handshake,"derived",H("")), 0)`; `c/s ap traffic = derive_secret(master, "c ap traffic"/"s ap traffic", H(CH..SF))`. `key=expand_label(s,"key",b"",keylen)`, `iv=expand_label(s,"iv",b"",12)`. `finished_key=expand_label(s,"finished",b"",32)`; `verify_data=HMAC(finished_key, transcript_hash)`.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** full gate + commit: `feat(tls): TLS 1.3 key schedule (RFC 8446/8448 KAT)`.

## Task B2: Record layer (`src/tls/record.rs`)

**Files:**
- Create: `src/tls/record.rs`; Modify: `src/tls/mod.rs`.

**Interfaces:**
- Produces:
  - `struct RecordKeys { key: Vec<u8>, iv: [u8;12], seq: u64, suite: Suite }`
  - `RecordKeys::protect(&mut self, content_type: u8, plaintext: &[u8]) -> Vec<u8>` → a full `TLSCiphertext` record (5-byte header `application_data(23)‖0x0303‖len` + AEAD(inner=plaintext‖content_type, aad=header)). Nonce = `iv XOR seq_be` in the low 8 bytes; `seq += 1`.
  - `RecordKeys::unprotect(&mut self, record: &[u8]) -> Result<(u8, Vec<u8>), TlsError>` → `(inner_content_type, plaintext)`, stripping padding zeros; `seq += 1`. AEAD failure → `TlsError::Decrypt`.
  - `enum Suite { ChaCha20Poly1305, Aes128Gcm }` with `aead_seal/aead_open` dispatch to Part A.

- [ ] **Step 1: Write failing test** — from **RFC 8448 §3**: using the server handshake `key`/`iv` (seq 0), `unprotect` the RFC's first encrypted server record and assert the recovered inner content type = handshake(22) and the plaintext = the EncryptedExtensions bytes RFC 8448 prints. Copy the wrapped record + expected inner from RFC 8448 §3. Add a round-trip test: `protect` then `unprotect` with the same keys/seq recovers the input.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3: Implement** per RFC 8446 §5. Enforce plaintext ≤ 2^14. Reject records whose inner (after stripping trailing zeros) is empty or has an invalid content type.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** full gate + commit: `feat(tls): record layer — AEAD-protected TLSCiphertext w/ per-record nonce (RFC 8448 KAT)`.

## Task B3: Handshake messages (`src/tls/handshake.rs`)

**Files:**
- Create: `src/tls/handshake.rs`; Modify: `src/tls/mod.rs`.

**Interfaces:**
- Produces (builders return `Vec<u8>`; parsers take `&[u8]` and return `Result<_, TlsError>`):
  - `build_client_hello(random:&[u8;32], x25519_pub:&[u8;32], server_name:&str) -> Vec<u8>` — a `ClientHello` handshake message (type 1) with extensions: supported_versions(0x2b)=TLS1.3, supported_groups(0x0a)=x25519, key_share(0x33)=x25519 pub, signature_algorithms(0x0d)=`ecdsa_secp256r1_sha256`(0x0403)[+ optional rsa_pss_rsae_sha256 0x0804], server_name(0x00)=SNI, and cipher suites `{0x1303 chacha20, 0x1301 aes128gcm}`.
  - `parse_server_hello(msg:&[u8]) -> Result<ServerHello, TlsError>` → `{ chosen_suite:u16, server_x25519_pub:[u8;32] }` (reads the key_share + cipher_suite; rejects HelloRetryRequest with `Handshake` for now).
  - `parse_handshake_messages(buf:&[u8]) -> impl Iterator<Item=(u8,&[u8])>` — split a decrypted flight into `(type, body)` (handles messages spanning records once reassembled by the caller).
  - `parse_certificate(body:&[u8]) -> Result<Vec<Vec<u8>>, TlsError>` → the chain's DER certs (TLS 1.3 Certificate: 1-byte cert_request_context len(0), then CertificateEntry list of `cert_data(24-bit) + extensions(16-bit)`).
  - `parse_certificate_verify(body:&[u8]) -> Result<(u16 /*sigalg*/, Vec<u8> /*sig*/), TlsError>`.
  - `parse_finished(body:&[u8]) -> &[u8]` (the verify_data).
  - `build_finished(verify_data:&[u8]) -> Vec<u8>`.

- [ ] **Step 1: Write failing test** — parse the **RFC 8448 §3** ServerHello (assert chosen_suite=0x1301 and the server key_share equals the printed value), and round-trip `build_client_hello` → `parse_*` on the fields we set. Also parse the RFC's EncryptedExtensions/Certificate/CertificateVerify/Finished bytes and assert structural fields (cert count, sigalg=0x0403). Copy the message bytes from RFC 8448 §3.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3: Implement** the byte layouts per RFC 8446 §4. Be strict: bounds-check every length prefix; a malformed field → `TlsError::Handshake`, never a panic/slice-OOB.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** full gate + commit: `feat(tls): handshake message build/parse (ClientHello…Finished, RFC 8446/8448)`.

## Task B4: SPKI extraction + pinning verifier (`src/tls/x509_spki.rs`, `src/tls/pins.rs`)

**Files:**
- Create: `src/tls/x509_spki.rs`, `src/tls/pins.rs`; Modify: `src/tls/mod.rs`.

**Interfaces:**
- Produces:
  - `x509_spki::extract_spki(cert_der:&[u8]) -> Result<Vec<u8>, TlsError>` — a bounded DER walk to the `subjectPublicKeyInfo` SEQUENCE, returning its raw DER bytes. **Not** a validator: only locate + slice the SPKI field (Certificate→tbsCertificate→…→subjectPublicKeyInfo per the fixed X.509 field order).
  - `x509_spki::leaf_ec_pubkey(cert_der:&[u8]) -> Result<[u8;65], TlsError>` — pull the `0x04‖X‖Y` EC point from the leaf's SPKI BIT STRING (for CertificateVerify).
  - `pins::PINNED_CA_SPKI_SHA256: &[[u8;32]]` — pinned issuing-CA SPKI digests (with a doc comment on how to refresh: `openssl s_client -connect api.anthropic.com:443 -showcerts`, then `… | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | sha256sum` for the intermediate).
  - `trait Verifier { fn verify_chain(&self, chain:&[Vec<u8>]) -> Result<(), TlsError>; }` — **authenticates** the chain (does NOT return a key). `struct PinVerifier` implements it: for each cert compute `sha256(extract_spki(cert))`; require at least one ∈ `PINNED_CA_SPKI_SHA256`, else `PinMismatch`; also reject an empty chain (`BadCertificate`). Decoupling the key out of the trait keeps it usable with the RFC 8448 replay (whose leaf is an RSA cert with no EC point): B5 calls `leaf_ec_pubkey(&chain[0])` **separately**, only when it needs the key to verify an ECDSA CertificateVerify.

- [ ] **Step 1: Write failing test** — a self-contained DER fixture test: embed a small real EC (P-256) cert's DER (generate one at plan-exec time with `openssl`/Python and paste its DER bytes) and assert `extract_spki` returns bytes whose `sha256` matches `openssl … | sha256sum`, and `leaf_ec_pubkey` returns its `0x04‖X‖Y` point. Add a `PinVerifier` test: a chain containing a cert whose SPKI digest is in a test-injected pin list → `Ok(())`; a chain with none → `Err(PinMismatch)`; an empty chain → `Err(BadCertificate)`. `extract_spki` must also work on an RSA cert (the RFC 8448 leaf) — assert its SPKI hash matches an independently-computed value.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3: Implement** the DER walk (tag/length TLV reader with bounds checks; skip to the 7th top-level element of tbsCertificate). Fill `pins.rs` with the **current** api.anthropic.com issuing-CA SPKI SHA-256 (capture it during execution with the openssl recipe above; if capture isn't possible in the sandbox, leave a single clearly-marked `PLACEHOLDER_UPDATE_BEFORE_SMOKE` constant and make the live smoke test assert it was replaced).
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** full gate + commit: `feat(tls): SPKI extraction + CA-pinning Verifier (seam for Phase 4 X.509 PKI)`.

## Task B5: Client state machine + RFC 8448 end-to-end replay (`src/tls/mod.rs`)

**Files:**
- Modify: `src/tls/mod.rs`; Create/extend: `tests/tls.rs`.

**Interfaces:**
- Consumes: everything in Part A/B + `net::tcp::TcpConnection`.
- Produces:
  - A `Transport` trait — `fn send(&mut self, &[u8]) -> Result<(), TlsError>` and `fn recv(&mut self, timeout_ms:u64) -> Result<Vec<u8>, TlsError>` (one TLS record's worth, reassembling as needed). `net::tcp::TcpConnection` implements it (real socket); the replay test supplies a scripted transport, so the handshake runs with no socket.
  - `struct TlsClient<T: Transport>` with:
    - `TlsClient::connect(transport:T, host:&str, verifier:&dyn Verifier, rng:&mut dyn FnMut(&mut [u8])) -> Result<TlsClient<T>, TlsError>` — full handshake. `rng` fills the ClientHello random + the X25519 private key (injectable so the replay pins the RFC's client key; production passes the kernel RNG).
    - `send(&mut self, data:&[u8]) -> Result<usize, TlsError>` — fragment into ≤2^14 application_data records (this is also where the B2 `protect` >2^14 truncation risk is prevented — never hand `protect` more than one record's worth).
    - `recv(&mut self, timeout_ms:u64) -> Result<Vec<u8>, TlsError>` — read/reassemble records, decrypt, skip post-handshake NewSessionTicket, apply KeyUpdate, return app data (empty on close_notify).
    - `close(&mut self)` — send close_notify + TCP close.
- **CertificateVerify seam (given ECDSA-only + RSA-leaf RFC 8448 trace):** the handshake verifies CertificateVerify via an injectable strategy so the replay (whose CertVerify is RSA, which we don't verify) can validate everything else. Production strategy: for `sigalg == 0x0403` build the RFC 8446 §4.4.3 signed content (`64×0x20 ‖ "TLS 1.3, server CertificateVerify" ‖ 0x00 ‖ transcript_hash(CH..Certificate)`), extract `x509_spki::leaf_ec_pubkey(&chain[0])`, `p256::verify_asn1(pubkey, signed_content, sig)` → `BadCertificate` on failure; any other `sigalg` → `UnsupportedSigAlg`. The pin/chain trust is `verifier.verify_chain(&chain)` (B4). Implement the strategy as a closure/small trait passed into `connect` (default = the production ECDSA one), so the replay injects an "accept" strategy while still exercising the real record/parse/Finished/app-data path.

- [ ] **Step 1: Write the failing tests** (`tests/tls.rs` + lib unit tests):
  - **(A) RFC 8448 §3 pipeline replay (flagship, deterministic, no network/server):** a scripted `Transport` returns the RFC's server records; `rng` returns the RFC's fixed client random + X25519 private key; a test `Verifier` accepts the pin; the injected CertVerify strategy is "accept" (RFC 8448's CertVerify is RSA `0x0804`, out of scope for our ECDSA-only verifier — the cryptographic integrity of the replay rests on the server **Finished HMAC** + app-data decrypt, both verified below). Assert: (a) the ClientHello bytes we emit are a structurally valid CH carrying the RFC's random/keyshare/SNI; (b) derived `{client,server}` handshake+application traffic secrets match RFC 8448; (c) each server record decrypts to the RFC's handshake plaintexts and the four messages parse (types 8,11,15,20); (d) the **server Finished verifies** (transcript HMAC, no `BadFinished`); (e) the sample server `application_data` record decrypts to the RFC's plaintext; (f) the client Finished we emit matches the RFC's client Finished bytes.
  - **(B) ECDSA CertVerify verification (validates the REAL production path):** with Python, generate a P-256 key + a leaf cert with it (pinned via a test Verifier) and a valid ECDSA signature over the §4.4.3 signed content for a chosen transcript hash; assert the production CertVerify strategy ACCEPTS it, and REJECTS a tampered signature, a tampered transcript, and an unsupported `sigalg` (→ `UnsupportedSigAlg`).
  - **(C) Robustness:** `connect` over a scripted transport returning truncated/garbage server flights → `Err(TlsError)`, never a panic.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3: Implement** the state machine: emit ClientHello (feed the transcript hash), read+parse ServerHello, X25519 → shared secret, key schedule (staged: derive **handshake** secrets first, install handshake record keys, decrypt the server flight; then after Finished derive the **application** secrets — see the B1 note about staged derivation), parse EncryptedExtensions/Certificate/CertificateVerify/Finished, run `verifier.verify_chain` + the CertVerify strategy, verify the server Finished, send the client Finished, switch to application keys, done. Every network-derived length/branch is bounds-checked; all errors are `TlsError`, never a panic/unwrap on wire data. Enforce the RFC 8446 §4.1.3/§4.2 MUST-aborts B3 deferred (non-zero legacy_compression_method, etc.) here at the state-machine layer.
- [ ] **Step 4:** Run → PASS (RFC 8448 pipeline byte-exact; ECDSA CertVerify accept/reject correct; robustness clean).
- [ ] **Step 5:** full gate + commit: `feat(tls): TLS 1.3 client state machine + RFC 8448 pipeline replay + ECDSA CertVerify (no network, no server)`.

---

# Part C — Syscall ABI + native client

## Task C1: Per-pid TLS session table + SYS_TLS_* syscalls (`src/tls/session.rs`, `src/user.rs`)

**Files:**
- Create: `src/tls/session.rs`; Modify: `src/tls/mod.rs`, `src/user.rs`.

**Interfaces:**
- Consumes: `TlsClient` (B5, generic over `Transport`), `EcdsaP256CertVerify` (B5, the PRODUCTION CertVerify strategy — **never `AcceptCertVerify`, which is test-only**), `PinVerifier` (B4), kernel RNG (mirror ASLR: RDRAND/RDSEED, fallback RDTSC-seeded), `net::dns`, `net::tcp::TcpConnection`.
- Produces (session.rs):
  - **`struct TcpTransport { conn: TcpConnection, rx: Vec<u8> }` implementing B5's `Transport`** — the real-socket adapter that bridges the minimal one-segment-per-call TCP to TLS records:
    - `Transport::send`: split the record bytes into ≤~1400-byte chunks (the MTU-safe size the M3 net-install path uses) and call `conn.send` per chunk, so no TCP segment exceeds the MTU.
    - `Transport::recv`: return exactly **one complete TLS record**. Buffer bytes from `conn.recv` in `rx`; parse the 5-byte record header to get the declared length; keep reading segments until `rx` holds a full record (`5 + length`); split it off and keep the remainder buffered for the next call. Bounded by `timeout_ms`; a closed/empty read → `TlsError::Closed`/`Timeout`.
  - a global `Mutex<BTreeMap<u64, Session>>` keyed by a globally-unique, never-reused handle (`AtomicU64`, like `net::socket`), each `Session{ pid, client: TlsClient<TcpTransport> }`:
  - `session::connect(pid:u64, host:&str, port:u16) -> Option<u64>` — `net::dns::resolve(host)` → `TcpConnection::connect(ip, port)` → wrap in `TcpTransport` → `TlsClient::connect(transport, host, &PinVerifier, &mut kernel_rng, EcdsaP256CertVerify)`; on success insert a `Session` and return its handle.
  - `session::send(handle, pid, data) -> Option<usize>`, `session::recv(handle, pid, timeout_ms) -> Option<Vec<u8>>`, `session::close(handle, pid)`, `session::close_owned_by(pid)` (drops + closes every session owned by `pid`; never holds the table lock across a network wait — take the client out, act, put back, like `net::socket`).
- Produces (user.rs): `SYS_TLS_CONNECT=46, SYS_TLS_SEND=47, SYS_TLS_RECV=48, SYS_TLS_CLOSE=49`, handlers `sys_tls_connect/send/recv/close` mirroring the `sys_tcp_*` shape (user pointers via `user_bytes`/`user_bytes_mut`; host string via `user_path`), dispatch arms, and a `crate::tls::session::close_owned_by(pid)` call in `terminate` next to `net::socket::close_owned_by`.

- [ ] **Step 1: Write failing tests** (`tests/tls_syscall.rs`, harness=false):
  - **Table semantics** (deterministic): two sessions (via a test constructor `Session::for_test` holding a stub client, or a `TlsClient` over a scripted in-memory `Transport`) get distinct never-reused handles; `send/recv/close` with a wrong `pid` → `None`; `close_owned_by(pid)` drops exactly that pid's sessions and leaves others.
  - **`TcpTransport::recv` reassembly** (deterministic, no real network): drive a `TcpTransport`-like reassembler from a mock segment source that splits one TLS record across several segments and coalesces two records in one segment; assert it returns each complete record exactly once and buffers the remainder. Truncated header/never-complete → bounded `Err`, no panic.
  - (The real end-to-end network path is exercised by the live smoke test in C4.)
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3: Implement** `TcpTransport` + session.rs + the four handlers + constants + dispatch + the `terminate` hook. Handles globally unique via an `AtomicU64` (never reuse — the M4 socket bug lesson). Reuse the kernel RNG helper ASLR uses for the `rng` closure.
- [ ] **Step 4:** Run the two new tests + `cargo test --lib` → PASS. (Full `just check` is the Part C boundary gate.)
- [ ] **Step 5:** full gate + commit: `feat(tls): SYS_TLS_* syscalls + per-pid session table + TcpConnection Transport (owned-on-exit teardown)`.

## Task C2: `rt.rs` TlsStream + HTTP/JSON helpers (`userland/src/rt.rs`)

**Files:**
- Modify: `userland/src/rt.rs`.

**Interfaces:**
- Produces:
  - `SYS_TLS_CONNECT..CLOSE` constants (mirror src/user.rs).
  - `struct TlsStream { handle:u64 }` : `connect(host:&str, port:u16)->Option<TlsStream>`, `send(&[u8])->u64`, `recv(&mut [u8], timeout_ms:u64)->u64`, `Drop→SYS_TLS_CLOSE`.
  - `mod http`: `request(buf:&mut [u8], method:&str, host:&str, path:&str, headers:&[(&str,&str)], body:&[u8]) -> &[u8]` (writes an HTTP/1.1 request into buf, adds `Host`, `Content-Length`, `Connection: close`); `read_response(s:&TlsStream, buf:&mut [u8]) -> usize` (loops recv into buf until close/timeout); `parse_status(resp:&[u8])->Option<u16>`; `body_of(resp:&[u8])->Option<&[u8]>` (split at `\r\n\r\n`, decode `Content-Length` or `Transfer-Encoding: chunked`).
  - `mod json`: `escape(s:&str, buf:&mut [u8]) -> &str` (JSON-string-escape into buf); `find_string(haystack:&[u8], key:&str, out:&mut [u8]) -> Option<usize>` (locate `"key":"…"` and unescape `\n \t \" \\ \/ \uXXXX` into out).

- [ ] **Step 1: Write failing test** — these are pure functions; test them with a host-runnable `#[cfg(test)]` module OR a dedicated native test program. Simplest: a native test binary `userland/src/bin/tlsutiltest.rs` asserting: `json::escape("a\"b\n")` == `a\\\"b\\n`; `json::find_string(br#"{"content":[{"type":"text","text":"hi\nthere"}]}"#, "text", out)` yields `hi\nthere`; `http::parse_status(b"HTTP/1.1 200 OK\r\n\r\n")==Some(200)`; chunked decode of `"5\r\nhello\r\n0\r\n\r\n"`==`hello`. Wire it as `tests/tlsutil.rs` (boot the program, assert exit 0).
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3: Implement** the helpers (all fixed-buffer, no alloc). Careful with `find_string` unescape bounds.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** full gate + commit: `feat(userland): rt TlsStream + no-alloc HTTP/JSON helpers`.

## Task C3: `/bin/claude` and `/bin/https` (`userland/src/bin/`)

**Files:**
- Create: `userland/src/bin/claude.rs`, `userland/src/bin/https.rs`; Modify: the userland build + boot-install list (whatever embeds native `/bin/*` — locate via the existing `ls`/`cat` program registration) and `README`/help.

**Interfaces:**
- Consumes: `rt::{TlsStream, http, json, getenv, args, scratch, print}`.

- [ ] **Step 1:** Confirm exact Claude API details via the **`claude-api` skill** (endpoint `POST /v1/messages`, header `anthropic-version: 2023-06-01`, a current default model id, request/response JSON shape). Record them in a comment at the top of `claude.rs`.
- [ ] **Step 2: Write `/bin/https`** first (simpler, exercises the whole TLS path): parse `https <url> [-d body] [-H h]…`, split host/path, `TlsStream::connect(host,443)`, send `GET`/`POST`, print the response body. Manual/opt-in verification (needs network); no deterministic assertion here.
- [ ] **Step 3: Write `/bin/claude`**: read prompt from args (joined) or stdin; `getenv("ANTHROPIC_API_KEY")` (clear error if unset); optional `--model`/`ANTHROPIC_MODEL`, `--max-tokens` (default sized to fit `scratch()`); build `{"model":…,"max_tokens":…,"messages":[{"role":"user","content":<escaped>}],"stream":false}`; `TlsStream::connect("api.anthropic.com",443)`; POST `/v1/messages` with the headers from Step 1; read response; if status 200 extract+print `content[].text` (concatenate text blocks), else print status + error `message`.
- [ ] **Step 4:** Add both to the userland build script + the boot `/bin` install list; `just build` + boot in QEMU; run `help`/`ls /bin` to confirm both appear. Deterministic test: a `tests/`-level check that `/bin/claude` with no `ANTHROPIC_API_KEY` exits non-zero with the clear error message (no network needed).
- [ ] **Step 5:** full gate + commit: `feat(userland): /bin/claude (native Claude Messages client) + /bin/https (curl-lite)`.

## Task C4: Live smoke test + docs refresh

**Files:**
- Create: `tests/claude_smoke.rs` (feature/env-gated) or a `just claude-smoke` recipe; Modify: `README.md`, `ROADMAP2.md`, `justfile`.

- [ ] **Step 1:** Add an **opt-in** live smoke path: gated behind a cargo feature `live-smoke` **and** presence of `ANTHROPIC_API_KEY`; when absent it is skipped/no-ops (never fails the default gate). It connects to the real API and asserts HTTP 200 + non-empty `content[].text`. Document that it needs internet + a key + spends a few tokens.
- [ ] **Step 2:** If `pins.rs` still holds `PLACEHOLDER_UPDATE_BEFORE_SMOKE`, capture the real api.anthropic.com issuing-CA SPKI digest (openssl recipe from B4) and replace it; the smoke test must connect successfully (proves the pin + full handshake against the real endpoint).
- [ ] **Step 3:** Update `README.md`: remove the stale "Out of scope … networking, SMP, UEFI, userspace" line; add a "Networking & TLS" section (native HTTPS, `/bin/claude`, `/bin/https`). Update `ROADMAP2.md` with a "Phase 1 (native TLS/Claude) — delivered" status block (honest about what's tested deterministically vs. live).
- [ ] **Step 4:** Run the full `just check` one final time → all green. Run the live smoke manually (if a key is available) and record the actual outcome honestly in the ROADMAP status.
- [ ] **Step 5:** Commit: `feat(tls): live Claude smoke test (opt-in) + docs; Phase 1 delivered`.

---

## Self-Review (completed)

**Spec coverage:** every spec section maps to a task — §3 crypto → A1–A6; §4 TLS engine → B1–B3, B5; §5 auth/pinning → B4 (+ B5 CertificateVerify); §6 ABI → C1; §7 userland → C2–C3; §8 error handling → `TlsError` in B1, threaded through B/C; §9 testing → the KAT/replay tests in every task + C4 smoke; §10 file plan → the Files blocks; §11 out-of-scope → respected (no server, no resumption, no full X.509).

**Placeholder scan:** crypto test vectors intentionally cite their authoritative source with an instruction to copy exact bytes (correct handling of security constants — not a placeholder). The single deliberate marker is `pins.rs::PLACEHOLDER_UPDATE_BEFORE_SMOKE`, which C4 Step 2 replaces and the smoke test enforces.

**Type consistency:** handle type `u64` and the `Verifier`/`Transport`/`Suite`/`TlsError` names are used consistently across B4/B5/C1; `seal/open` AEAD signatures match between A4/A5 and B2; `expand_label`/`derive_secret` signatures match between A2 and B1.

## Execution Handoff

Options are presented to the user after saving.
