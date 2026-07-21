//! TLS 1.3 (RFC 8446) client for BlOS, built on the KAT-verified primitives in
//! `crate::crypto` and the handshake/record/key-schedule/pinning building blocks in this
//! module's submodules.
//!
//! [`TlsClient::connect`] runs the full 1-RTT client handshake over any [`Transport`]
//! (DNS/TCP is the caller's job — `connect` is pure TLS over the given transport), then
//! [`TlsClient::send`]/[`TlsClient::recv`]/[`TlsClient::close`] carry application data.
//!
//! **Every byte read off the transport is attacker-controlled.** All wire parsing routes
//! through the bounds-checked readers in [`handshake`]/[`x509_spki`]/[`record`]; this state
//! machine adds the length/branch checks those leave to the caller (the server flight is
//! reassembled with explicit bounds, and every failure path returns a [`TlsError`] — never
//! a panic or an `unwrap` on wire data). Correctness of the whole pipeline is pinned by the
//! RFC 8448 §3 "Simple 1-RTT Handshake" replay in `tests/tls.rs`.

pub mod handshake;
pub mod keyschedule;
pub mod pins;
pub mod record;
pub mod session;
pub mod x509_spki;

use crate::crypto::hkdf::expand_label;
use crate::crypto::sha256::sha256;
use crate::crypto::{p256, x25519};
use crate::tls::handshake::{
    build_client_hello, build_finished, parse_certificate, parse_certificate_verify,
    parse_finished, parse_handshake_messages, parse_server_hello,
};
use crate::tls::keyschedule::KeySchedule;
use crate::tls::record::{RecordKeys, Suite};
use crate::tls::x509_spki::{leaf_ec_pubkey, Verifier};
use alloc::vec::Vec;

/// Errors surfaced across the TLS client, from DNS resolution through the application-data
/// record layer (spec §8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsError {
    /// DNS resolution for the target host failed.
    Dns,
    /// TCP connection setup to the resolved address failed.
    Connect,
    /// A handshake protocol violation: unexpected message, malformed record, or a step run
    /// out of order.
    Handshake,
    /// No cipher suite offered by the client is supported.
    UnsupportedSuite,
    /// No signature algorithm offered by the peer is supported.
    UnsupportedSigAlg,
    /// The peer's certificate failed to parse or its chain failed validation.
    BadCertificate,
    /// The peer certificate's public key did not match the pinned key.
    PinMismatch,
    /// A Finished message's `verify_data` did not match the expected value.
    BadFinished,
    /// AEAD record decryption or authentication failed.
    Decrypt,
    /// The connection was closed, by either side, before the operation completed.
    Closed,
    /// An operation exceeded its deadline.
    Timeout,
}

// ---- TLS record `ContentType` values (RFC 8446 §5.1). ----
const CONTENT_CHANGE_CIPHER_SPEC: u8 = 20;
const CONTENT_ALERT: u8 = 21;
const CONTENT_HANDSHAKE: u8 = 22;
const CONTENT_APPLICATION_DATA: u8 = 23;

// ---- HandshakeType values this state machine dispatches on (RFC 8446 §4). ----
const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
const HS_CERTIFICATE: u8 = 11;
const HS_CERTIFICATE_VERIFY: u8 = 15;
const HS_FINISHED: u8 = 20;
const HS_NEW_SESSION_TICKET: u8 = 4;
const HS_KEY_UPDATE: u8 = 24;

/// The one `SignatureScheme` the production [`CertVerify`] strategy can check:
/// `ecdsa_secp256r1_sha256` (RFC 8446 §4.2.3). Matches what `build_client_hello` advertises.
const SIGALG_ECDSA_SECP256R1_SHA256: u16 = 0x0403;

/// Negotiated-suite wire values (RFC 8446 Appendix B.4) this client understands.
const CIPHER_AES_128_GCM_SHA256: u16 = 0x1301;
const CIPHER_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

/// Application-data records are fragmented to at most `2^14` octets of plaintext (RFC 8446
/// §5.1) — the ceiling `record::protect` may be handed at once, closing the u16-length
/// truncation risk in the record layer.
const MAX_FRAGMENT: usize = 1 << 14;

/// Deadline (ms) for each blocking record read during the handshake. A scripted
/// [`Transport`] ignores it; a real socket uses it to bound the flight.
const HANDSHAKE_TIMEOUT_MS: u64 = 10_000;

/// A byte-stream carrier for the TLS record layer. The handshake and application data run
/// over anything implementing this: a real `net::tcp::TcpConnection` in production, a
/// scripted responder in the RFC 8448 replay test.
pub trait Transport {
    /// Write `data` (one or more whole TLS records) to the peer.
    fn send(&mut self, data: &[u8]) -> Result<(), TlsError>;
    /// Read the next whole TLS record (5-byte header + body), reassembling across TCP
    /// segments as needed, within `timeout_ms`.
    fn recv(&mut self, timeout_ms: u64) -> Result<Vec<u8>, TlsError>;
}

/// The injectable `CertificateVerify` strategy (RFC 8446 §4.4.3). Production uses
/// [`EcdsaP256CertVerify`]; the RFC 8448 replay (whose CertificateVerify is RSA, out of
/// scope for our ECDSA-only client) injects [`AcceptCertVerify`] so the rest of the pipeline
/// — record decrypt, transcript, server Finished HMAC, application data — is still exercised
/// end to end. Chain *trust* is a separate step ([`Verifier::verify_chain`]); this trait only
/// checks the leaf's signature over the handshake transcript.
pub trait CertVerify {
    /// Verify the server's `CertificateVerify`: `sigalg`/`signature` are the parsed message
    /// fields, `chain` the parsed certificate chain (leaf first), and `transcript_hash` is
    /// `Hash(ClientHello..Certificate)` — the content the signature covers.
    fn verify(
        &self,
        sigalg: u16,
        chain: &[Vec<u8>],
        transcript_hash: &[u8],
        signature: &[u8],
    ) -> Result<(), TlsError>;
}

/// Production `CertificateVerify` strategy: `ecdsa_secp256r1_sha256` over the RFC 8446
/// §4.4.3 signed content, verified against the leaf certificate's EC public key. Any other
/// `sigalg` is [`TlsError::UnsupportedSigAlg`]; a bad signature is [`TlsError::BadCertificate`].
pub struct EcdsaP256CertVerify;

impl CertVerify for EcdsaP256CertVerify {
    fn verify(
        &self,
        sigalg: u16,
        chain: &[Vec<u8>],
        transcript_hash: &[u8],
        signature: &[u8],
    ) -> Result<(), TlsError> {
        if sigalg != SIGALG_ECDSA_SECP256R1_SHA256 {
            return Err(TlsError::UnsupportedSigAlg);
        }
        let leaf = chain.first().ok_or(TlsError::BadCertificate)?;
        let pubkey = leaf_ec_pubkey(leaf)?;
        let content = server_certificate_verify_content(transcript_hash);
        if p256::verify_asn1(&pubkey, &content, signature) {
            Ok(())
        } else {
            Err(TlsError::BadCertificate)
        }
    }
}

/// A `CertificateVerify` strategy that accepts unconditionally. Used only by the RFC 8448
/// replay test (whose RSA CertificateVerify our ECDSA client cannot check); never wired into
/// a production `connect`.
pub struct AcceptCertVerify;

impl CertVerify for AcceptCertVerify {
    fn verify(&self, _: u16, _: &[Vec<u8>], _: &[u8], _: &[u8]) -> Result<(), TlsError> {
        Ok(())
    }
}

/// Build the RFC 8446 §4.4.3 signed content a *server* `CertificateVerify` covers:
/// `0x20 × 64  ‖  "TLS 1.3, server CertificateVerify"  ‖  0x00  ‖  transcript_hash`.
pub fn server_certificate_verify_content(transcript_hash: &[u8]) -> Vec<u8> {
    const CONTEXT: &[u8] = b"TLS 1.3, server CertificateVerify";
    let mut content = Vec::with_capacity(64 + CONTEXT.len() + 1 + transcript_hash.len());
    content.extend_from_slice(&[0x20u8; 64]);
    content.extend_from_slice(CONTEXT);
    content.push(0x00);
    content.extend_from_slice(transcript_hash);
    content
}

/// Map a negotiated cipher-suite wire value to its record-layer [`Suite`] and AEAD key
/// length, or [`TlsError::UnsupportedSuite`].
fn suite_from_wire(chosen: u16) -> Result<(Suite, usize), TlsError> {
    match chosen {
        CIPHER_AES_128_GCM_SHA256 => Ok((Suite::Aes128Gcm, 16)),
        CIPHER_CHACHA20_POLY1305_SHA256 => Ok((Suite::ChaCha20Poly1305, 32)),
        _ => Err(TlsError::UnsupportedSuite),
    }
}

/// Build a fresh [`RecordKeys`] epoch (seq 0) from a traffic secret.
fn record_keys(suite: Suite, secret: &[u8; 32], key_len: usize) -> RecordKeys {
    let tk = KeySchedule::traffic_keys(secret, key_len);
    RecordKeys::new(suite, tk.key, tk.iv)
}

/// The next-generation traffic secret for a KeyUpdate (RFC 8446 §7.2):
/// `application_traffic_secret_{N+1} = HKDF-Expand-Label(secret_N, "traffic upd", "", 32)`.
fn next_traffic_secret(secret: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    expand_label(secret, "traffic upd", b"", &mut out);
    out
}

/// Wrap a 5-byte TLS plaintext record header around `payload` (used for the initial cleartext
/// ClientHello record; `legacy_record_version` low byte is caller-chosen — `0x01` for the
/// first ClientHello per RFC 8446 §5.1, `0x03` otherwise).
fn plaintext_record(content_type: u8, version_lo: u8, payload: &[u8]) -> Vec<u8> {
    let mut record = Vec::with_capacity(5 + payload.len());
    record.push(content_type);
    record.push(0x03);
    record.push(version_lo);
    record.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    record.extend_from_slice(payload);
    record
}

/// Constant-time equality for two byte slices (verify_data comparison must not leak the
/// mismatch position via early return).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Enforce the RFC 8446 §4.1.3 `ServerHello` MUST-aborts B3's parser deferred to the state
/// machine: `legacy_version == 0x0303` and `legacy_compression_method == 0`. `body` is the
/// ServerHello handshake-message body (no `type ‖ length` wrapper). Every offset is bounds
/// -checked against the (attacker-controlled) buffer.
fn check_server_hello_musts(body: &[u8]) -> Result<(), TlsError> {
    // legacy_version(2) ‖ random(32) ‖ session_id<0..32> ‖ cipher_suite(2) ‖ compression(1)
    if body.len() < 35 || body[0] != 0x03 || body[1] != 0x03 {
        return Err(TlsError::Handshake);
    }
    let session_id_len = body[34] as usize;
    let compression_off = 35usize
        .checked_add(session_id_len)
        .and_then(|o| o.checked_add(2))
        .ok_or(TlsError::Handshake)?;
    if *body.get(compression_off).ok_or(TlsError::Handshake)? != 0 {
        return Err(TlsError::Handshake);
    }
    Ok(())
}

/// Reassembles the server's encrypted handshake flight into whole handshake messages,
/// decrypting records with the handshake read keys and buffering across record boundaries.
/// Skips interleaved `change_cipher_spec` records (RFC 8446 §5, middlebox-compat).
struct FlightReader<'t, T: Transport> {
    transport: &'t mut T,
    keys: RecordKeys,
    buf: Vec<u8>,
    pos: usize,
}

impl<'t, T: Transport> FlightReader<'t, T> {
    fn new(transport: &'t mut T, keys: RecordKeys) -> Self {
        Self {
            transport,
            keys,
            buf: Vec::new(),
            pos: 0,
        }
    }

    /// Return the next complete handshake message (full `type ‖ length ‖ body` bytes),
    /// reading and decrypting more records until one is available. Bounds-checked: a length
    /// field never slices past the buffer.
    fn next_message(&mut self) -> Result<Vec<u8>, TlsError> {
        loop {
            let avail = &self.buf[self.pos..];
            if avail.len() >= 4 {
                let len =
                    ((avail[1] as usize) << 16) | ((avail[2] as usize) << 8) | avail[3] as usize;
                let total = len.checked_add(4).ok_or(TlsError::Handshake)?;
                if avail.len() >= total {
                    let msg = avail[..total].to_vec();
                    self.pos += total;
                    return Ok(msg);
                }
            }
            let record = self.transport.recv(HANDSHAKE_TIMEOUT_MS)?;
            if record.first() == Some(&CONTENT_CHANGE_CIPHER_SPEC) {
                continue;
            }
            let (content_type, plaintext) = self.keys.unprotect(&record)?;
            if content_type != CONTENT_HANDSHAKE {
                return Err(TlsError::Handshake);
            }
            // Drop the consumed prefix before growing, so the buffer stays bounded by the
            // largest single in-flight message rather than the whole flight.
            if self.pos > 0 {
                self.buf.drain(..self.pos);
                self.pos = 0;
            }
            self.buf.extend_from_slice(&plaintext);
        }
    }
}

/// A connected TLS 1.3 client: owns the [`Transport`] and the installed application-data
/// record keys for both directions.
pub struct TlsClient<T: Transport> {
    transport: T,
    suite: Suite,
    key_len: usize,
    client_app_keys: RecordKeys,
    server_app_keys: RecordKeys,
    client_app_secret: [u8; 32],
    server_app_secret: [u8; 32],
    closed: bool,
}

impl<T: Transport> TlsClient<T> {
    /// Run the full RFC 8446 1-RTT handshake over `transport` and return a connected client.
    /// `rng` fills (in order) the 32-byte ClientHello random and the 32-byte X25519 private
    /// key — injectable so the replay can pin the RFC's client key; production passes the
    /// kernel RNG. `host` is the SNI. `verifier` authenticates the chain (B4 pinning);
    /// `cert_verify` checks the leaf's CertificateVerify signature (default production:
    /// [`EcdsaP256CertVerify`]).
    pub fn connect(
        transport: T,
        host: &str,
        verifier: &dyn Verifier,
        rng: &mut dyn FnMut(&mut [u8]),
        cert_verify: &dyn CertVerify,
    ) -> Result<TlsClient<T>, TlsError> {
        let mut client_random = [0u8; 32];
        rng(&mut client_random);
        let mut client_private_key = [0u8; 32];
        rng(&mut client_private_key);
        let client_public_key = x25519::base(&client_private_key);
        let client_hello = build_client_hello(&client_random, &client_public_key, host);
        Self::handshake(
            transport,
            client_hello,
            client_private_key,
            host,
            verifier,
            cert_verify,
        )
    }

    /// The handshake state machine, driven from an already-built ClientHello and its X25519
    /// private key. Split out from [`Self::connect`] so the RFC 8448 replay can inject the
    /// trace's exact ClientHello (necessary for a byte-exact transcript, since BlOS's
    /// `build_client_hello` deliberately offers a different, ECDSA-only suite/extension set)
    /// while still exercising the real record/parse/Finished/application-data path.
    ///
    /// `host` is the SNI host the connection targets; it is passed to [`Verifier::verify_chain`]
    /// so the leaf certificate's `subjectAltName` is validated against it (without this, a
    /// certificate the pinned CA issued for *any* domain would authenticate as this host).
    pub fn handshake(
        mut transport: T,
        client_hello: Vec<u8>,
        client_private_key: [u8; 32],
        host: &str,
        verifier: &dyn Verifier,
        cert_verify: &dyn CertVerify,
    ) -> Result<TlsClient<T>, TlsError> {
        // --- Flight 1: send ClientHello (cleartext), seed the transcript. ---
        let ch_record = plaintext_record(CONTENT_HANDSHAKE, 0x01, &client_hello);
        transport.send(&ch_record)?;
        let mut transcript = client_hello;

        // --- ServerHello (cleartext handshake record). ---
        let sh_msg = read_cleartext_handshake(&mut transport)?;
        check_server_hello_musts(&sh_msg[4..])?;
        let server_hello = parse_server_hello(&sh_msg[4..])?;
        transcript.extend_from_slice(&sh_msg);

        let (suite, key_len) = suite_from_wire(server_hello.chosen_suite)?;

        // --- ECDHE + staged key schedule: handshake secrets from Hash(CH..SH). ---
        let shared = x25519::scalarmult(&client_private_key, &server_hello.server_x25519_pub);
        let hash_ch_sh = sha256(&transcript);
        let hs = KeySchedule::derive_handshake(&shared, &hash_ch_sh);

        // Install the server handshake read keys and decrypt the server flight.
        let server_hs_keys = record_keys(suite, &hs.server_handshake_traffic_secret, key_len);

        let (hash_ch_cv, server_verify_data) = {
            let mut reader = FlightReader::new(&mut transport, server_hs_keys);

            // EncryptedExtensions.
            let ee = reader.next_message()?;
            if ee.first() != Some(&HS_ENCRYPTED_EXTENSIONS) {
                return Err(TlsError::Handshake);
            }
            transcript.extend_from_slice(&ee);

            // Certificate -> chain; Hash(CH..Certificate) signs the CertificateVerify.
            let cert_msg = reader.next_message()?;
            if cert_msg.first() != Some(&HS_CERTIFICATE) {
                return Err(TlsError::Handshake);
            }
            let chain = parse_certificate(&cert_msg[4..])?;
            if chain.is_empty() {
                return Err(TlsError::BadCertificate);
            }
            transcript.extend_from_slice(&cert_msg);
            let hash_ch_cert = sha256(&transcript);

            // CertificateVerify: authenticate chain trust, then the leaf's signature.
            let cv_msg = reader.next_message()?;
            if cv_msg.first() != Some(&HS_CERTIFICATE_VERIFY) {
                return Err(TlsError::Handshake);
            }
            let (sigalg, signature) = parse_certificate_verify(&cv_msg[4..])?;
            verifier.verify_chain(&chain, host)?;
            cert_verify.verify(sigalg, &chain, &hash_ch_cert, &signature)?;
            transcript.extend_from_slice(&cv_msg);
            let hash_ch_cv = sha256(&transcript);

            // server Finished.
            let sf_msg = reader.next_message()?;
            if sf_msg.first() != Some(&HS_FINISHED) {
                return Err(TlsError::Handshake);
            }
            let server_verify_data = parse_finished(&sf_msg[4..])?.to_vec();
            transcript.extend_from_slice(&sf_msg);

            (hash_ch_cv, server_verify_data)
        };

        // Verify the server Finished (transcript HMAC over Hash(CH..CertificateVerify)).
        let expected = KeySchedule::verify_data(&hs.server_handshake_traffic_secret, &hash_ch_cv);
        if !ct_eq(&server_verify_data, &expected) {
            return Err(TlsError::BadFinished);
        }

        // --- Application-stage secrets from Hash(CH..server Finished). ---
        let hash_ch_sf = sha256(&transcript);
        let app = KeySchedule::derive_application(&hs.handshake_secret, &hash_ch_sf);

        // --- Flight 2: client Finished, encrypted under the *handshake* write keys. ---
        let client_verify_data =
            KeySchedule::verify_data(&hs.client_handshake_traffic_secret, &hash_ch_sf);
        let client_finished = build_finished(&client_verify_data);
        let mut client_hs_keys = record_keys(suite, &hs.client_handshake_traffic_secret, key_len);
        let cf_record = client_hs_keys.protect(CONTENT_HANDSHAKE, &client_finished);
        transport.send(&cf_record)?;

        // Switch to application traffic keys (fresh seq for both directions).
        let client_app_keys = record_keys(suite, &app.client_application_traffic_secret_0, key_len);
        let server_app_keys = record_keys(suite, &app.server_application_traffic_secret_0, key_len);

        Ok(TlsClient {
            transport,
            suite,
            key_len,
            client_app_keys,
            server_app_keys,
            client_app_secret: app.client_application_traffic_secret_0,
            server_app_secret: app.server_application_traffic_secret_0,
            closed: false,
        })
    }

    /// Send `data` as one or more application_data records, each fragmented to at most
    /// [`MAX_FRAGMENT`] (`2^14`) plaintext octets (RFC 8446 §5.1). Returns the number of
    /// application bytes sent (all of `data` on success).
    pub fn send(&mut self, data: &[u8]) -> Result<usize, TlsError> {
        if self.closed {
            return Err(TlsError::Closed);
        }
        for chunk in data.chunks(MAX_FRAGMENT) {
            let record = self
                .client_app_keys
                .protect(CONTENT_APPLICATION_DATA, chunk);
            self.transport.send(&record)?;
        }
        Ok(data.len())
    }

    /// Read the next application-data payload. Skips `change_cipher_spec` records and
    /// post-handshake NewSessionTicket messages, applies a server KeyUpdate (re-keying the
    /// read epoch, and answering + re-keying the write epoch if the peer requested it), and
    /// returns an empty vector on a `close_notify` alert (RFC 8446 §6.1).
    pub fn recv(&mut self, timeout_ms: u64) -> Result<Vec<u8>, TlsError> {
        if self.closed {
            return Ok(Vec::new());
        }
        loop {
            let record = self.transport.recv(timeout_ms)?;
            if record.first() == Some(&CONTENT_CHANGE_CIPHER_SPEC) {
                continue;
            }
            let (content_type, plaintext) = self.server_app_keys.unprotect(&record)?;
            match content_type {
                CONTENT_APPLICATION_DATA => return Ok(plaintext),
                CONTENT_HANDSHAKE => {
                    for (msg_type, body) in parse_handshake_messages(&plaintext)? {
                        match msg_type {
                            HS_NEW_SESSION_TICKET => {} // resumption not yet used; ignore.
                            HS_KEY_UPDATE => self.apply_key_update(body)?,
                            _ => return Err(TlsError::Handshake),
                        }
                    }
                }
                CONTENT_ALERT => {
                    // close_notify (or any alert): treat as end of stream.
                    self.closed = true;
                    return Ok(Vec::new());
                }
                _ => return Err(TlsError::Handshake),
            }
        }
    }

    /// Apply a post-handshake KeyUpdate (RFC 8446 §4.6.3 / §7.2): advance the server read
    /// secret; if `request_update == 1`, reply with our own `update_not_requested` KeyUpdate
    /// and advance the client write secret. `body` is the 1-byte `request_update`.
    fn apply_key_update(&mut self, body: &[u8]) -> Result<(), TlsError> {
        let request = match body {
            [r] => *r,
            _ => return Err(TlsError::Handshake),
        };
        self.server_app_secret = next_traffic_secret(&self.server_app_secret);
        self.server_app_keys = record_keys(self.suite, &self.server_app_secret, self.key_len);
        match request {
            0 => Ok(()),
            1 => {
                // KeyUpdate(update_not_requested): type 24, uint24 len 1, body 0x00.
                let key_update = [HS_KEY_UPDATE, 0x00, 0x00, 0x01, 0x00];
                let record = self.client_app_keys.protect(CONTENT_HANDSHAKE, &key_update);
                self.transport.send(&record)?;
                self.client_app_secret = next_traffic_secret(&self.client_app_secret);
                self.client_app_keys =
                    record_keys(self.suite, &self.client_app_secret, self.key_len);
                Ok(())
            }
            _ => Err(TlsError::Handshake),
        }
    }

    /// Send a `close_notify` alert (RFC 8446 §6.1). The underlying transport's TCP teardown
    /// is the caller's responsibility.
    pub fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        let close_notify = [0x01u8, 0x00u8]; // level warning(1), description close_notify(0)
        let record = self.client_app_keys.protect(CONTENT_ALERT, &close_notify);
        let _ = self.transport.send(&record);
    }
}

/// Read one cleartext handshake record (the ServerHello) from `transport`, skipping any
/// leading `change_cipher_spec` records, and return the single handshake message it carries
/// (full `type ‖ length ‖ body`). Rejects a record that is not exactly one handshake message
/// or whose outer type isn't `handshake`, with every length bounds-checked.
fn read_cleartext_handshake<T: Transport>(transport: &mut T) -> Result<Vec<u8>, TlsError> {
    loop {
        let record = transport.recv(HANDSHAKE_TIMEOUT_MS)?;
        if record.len() < 5 {
            return Err(TlsError::Handshake);
        }
        match record[0] {
            CONTENT_CHANGE_CIPHER_SPEC => continue,
            CONTENT_HANDSHAKE => {
                let declared = u16::from_be_bytes([record[3], record[4]]) as usize;
                let body = &record[5..];
                if body.len() != declared || body.len() < 4 {
                    return Err(TlsError::Handshake);
                }
                let msg_len =
                    ((body[1] as usize) << 16) | ((body[2] as usize) << 8) | body[3] as usize;
                if body.len() != 4 + msg_len {
                    return Err(TlsError::Handshake);
                }
                return Ok(body.to_vec());
            }
            _ => return Err(TlsError::Handshake),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    /// Parse a hex string (no whitespace) into a `Vec<u8>` (test-only; fixtures pasted as hex
    /// for readability, computed independently — see the task report).
    fn h(hex_str: &str) -> Vec<u8> {
        (0..hex_str.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex_str[i..i + 2], 16).unwrap())
            .collect()
    }

    // ---- ECDSA CertificateVerify fixtures (Test B): a P-256 leaf certificate, a chosen
    // transcript hash Hash(CH..Certificate), and a valid ECDSA-P256-SHA256 signature over the
    // RFC 8446 §4.4.3 server signed content, all generated with Python `cryptography` (see the
    // report). These exercise the REAL production CertVerify path.
    const EC_LEAF_DER: &str = "3082011d3081c3a003020102020300b105300a06082a8648ce3d04030230173115301306035504030c0c626c6f732d62352d74657374301e170d3236303732313030303030305a170d3236303732333030303030305a30173115301306035504030c0c626c6f732d62352d746573743059301306072a8648ce3d020106082a8648ce3d030107034200043f167fcaf5065d083f86a8628ac72f89dab4b60e2f40000beca1a25df0ec45f90b66b870c88711dc64b56159bd0f3fa636a9122901392aec3db226699d9e11f3300a06082a8648ce3d0403020349003046022100a7120e4c6c27172969c5330fc9211bc516dbdb977cae543010136fd297401090022100c01a20e2adc90c372b1061d9ac2194c9e81f309c4dd8305673fa8378543adc24";
    const CV_TRANSCRIPT_HASH: &str =
        "ffe2b97d042d99ed8692d374282995d5d711682734d4e591294f80af5402d658";
    const CV_SIG_DER: &str = "3045022100c892f6f6f1e923363fbaa74252b88604aeede883d8c12caac602e02be7aece6002206d2bfa6b4ee98db40255ddda137e2996ae0a371a399cd24feda8e991321968fa";

    #[test_case]
    fn ecdsa_cert_verify_accepts_valid() {
        let chain = vec![h(EC_LEAF_DER)];
        assert_eq!(
            EcdsaP256CertVerify.verify(
                SIGALG_ECDSA_SECP256R1_SHA256,
                &chain,
                &h(CV_TRANSCRIPT_HASH),
                &h(CV_SIG_DER)
            ),
            Ok(())
        );
    }

    #[test_case]
    fn ecdsa_cert_verify_rejects_tampered_signature() {
        let chain = vec![h(EC_LEAF_DER)];
        let mut sig = h(CV_SIG_DER);
        let last = sig.len() - 1;
        sig[last] ^= 0x01;
        assert_eq!(
            EcdsaP256CertVerify.verify(
                SIGALG_ECDSA_SECP256R1_SHA256,
                &chain,
                &h(CV_TRANSCRIPT_HASH),
                &sig
            ),
            Err(TlsError::BadCertificate)
        );
    }

    #[test_case]
    fn ecdsa_cert_verify_rejects_tampered_transcript() {
        let chain = vec![h(EC_LEAF_DER)];
        let mut transcript = h(CV_TRANSCRIPT_HASH);
        transcript[0] ^= 0x01;
        assert_eq!(
            EcdsaP256CertVerify.verify(
                SIGALG_ECDSA_SECP256R1_SHA256,
                &chain,
                &transcript,
                &h(CV_SIG_DER)
            ),
            Err(TlsError::BadCertificate)
        );
    }

    #[test_case]
    fn ecdsa_cert_verify_rejects_unsupported_sigalg() {
        let chain = vec![h(EC_LEAF_DER)];
        // rsa_pss_rsae_sha256 (0x0804) — parseable but unverifiable by this ECDSA client.
        assert_eq!(
            EcdsaP256CertVerify.verify(0x0804, &chain, &h(CV_TRANSCRIPT_HASH), &h(CV_SIG_DER)),
            Err(TlsError::UnsupportedSigAlg)
        );
    }

    #[test_case]
    fn ecdsa_cert_verify_rejects_empty_chain() {
        let empty: Vec<Vec<u8>> = Vec::new();
        assert_eq!(
            EcdsaP256CertVerify.verify(
                SIGALG_ECDSA_SECP256R1_SHA256,
                &empty,
                &h(CV_TRANSCRIPT_HASH),
                &h(CV_SIG_DER)
            ),
            Err(TlsError::BadCertificate)
        );
    }

    #[test_case]
    fn cert_verify_signed_content_has_rfc_8446_layout() {
        let transcript = [0xABu8; 32];
        let content = server_certificate_verify_content(&transcript);
        assert_eq!(content.len(), 64 + 33 + 1 + 32);
        assert!(content[..64].iter().all(|&b| b == 0x20));
        assert_eq!(&content[64..64 + 33], b"TLS 1.3, server CertificateVerify");
        assert_eq!(content[97], 0x00);
        assert_eq!(&content[98..], &transcript);
    }

    #[test_case]
    fn ct_eq_matches_and_mismatches() {
        assert!(ct_eq(b"abcd", b"abcd"));
        assert!(!ct_eq(b"abcd", b"abce"));
        assert!(!ct_eq(b"abc", b"abcd"));
    }

    #[test_case]
    fn check_server_hello_musts_rejects_bad_compression_and_version() {
        // Minimal well-formed prefix: version(0303) + random(32) + sid_len(0) + suite(2) + comp.
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0u8; 32]);
        body.push(0x00); // empty session id
        body.extend_from_slice(&[0x13, 0x01]); // cipher suite
        body.push(0x00); // compression = 0 (valid)
        assert_eq!(check_server_hello_musts(&body), Ok(()));

        let mut bad_comp = body.clone();
        *bad_comp.last_mut().unwrap() = 0x01;
        assert_eq!(
            check_server_hello_musts(&bad_comp),
            Err(TlsError::Handshake)
        );

        let mut bad_ver = body.clone();
        bad_ver[1] = 0x04;
        assert_eq!(check_server_hello_musts(&bad_ver), Err(TlsError::Handshake));

        assert_eq!(
            check_server_hello_musts(&[0x03, 0x03]),
            Err(TlsError::Handshake)
        );
    }
}
