//! TLS 1.3 handshake messages (RFC 8446 §4): building the client's `ClientHello` and
//! `Finished`, and parsing the server's `ServerHello`, `Certificate`, `CertificateVerify`,
//! and `Finished` out of a decrypted handshake flight. Correctness is pinned by the RFC
//! 8448 §3 "Simple 1-RTT Handshake" known-answer vectors below (same source document as
//! `keyschedule` and `record`).
//!
//! **Every length here comes off the wire and is attacker-controlled.** All parsing goes
//! through [`Reader`], a small bounds-checked cursor: every multi-byte read validates the
//! remaining buffer length *before* slicing, so a truncated or lying length field returns
//! `TlsError::Handshake` instead of panicking or slicing out of bounds.

use crate::tls::TlsError;
use alloc::vec::Vec;

/// `HandshakeType` values this module builds (RFC 8446 §4). `parse_handshake_messages`
/// hands back every message's raw `msg_type` byte rather than matching it against named
/// constants here -- the caller (the handshake state machine, a later task) is the one
/// that knows which types it expects next.
mod handshake_type {
    pub const CLIENT_HELLO: u8 = 1;
    pub const FINISHED: u8 = 20;
}

/// Extension types this module emits or reads (RFC 8446 §4.2).
mod extension_type {
    pub const SERVER_NAME: u16 = 0x0000;
    pub const SUPPORTED_GROUPS: u16 = 0x000a;
    pub const SIGNATURE_ALGORITHMS: u16 = 0x000d;
    pub const SUPPORTED_VERSIONS: u16 = 0x002b;
    pub const KEY_SHARE: u16 = 0x0033;
}

/// `NamedGroup::x25519` (RFC 8446 §4.2.7) — the only key-exchange group BlOS offers.
const GROUP_X25519: u16 = 0x001d;

/// `SignatureScheme` value BlOS advertises in `signature_algorithms` (RFC 8446 §4.2.3).
/// This is the only scheme BlOS's `CertificateVerify` checking (see
/// `parse_certificate_verify` and its caller) can actually verify -- RSA-PSS and full X.509
/// chain validation are Phase 4. RFC 8446 §4.2.3 requires a client to advertise only schemes
/// it can verify, so `rsa_pss_rsae_sha256` (0x0804) is deliberately absent here even though
/// `parse_certificate_verify` can still *parse* it if a server sends it anyway.
const SIGALG_ECDSA_SECP256R1_SHA256: u16 = 0x0403;

/// `CipherSuite` values BlOS offers, in preference order (RFC 8446 Appendix B.4).
const CIPHER_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
const CIPHER_AES_128_GCM_SHA256: u16 = 0x1301;

/// `legacy_version` wire value every TLS 1.3 ClientHello/ServerHello carries for
/// middlebox compatibility (RFC 8446 §4.1.2/§4.1.3); the real version is negotiated via
/// the `supported_versions` extension.
const LEGACY_VERSION: [u8; 2] = [0x03, 0x03];

/// The `supported_versions` value BlOS speaks: TLS 1.3 (RFC 8446 §4.2.1).
const TLS13_VERSION: u16 = 0x0304;

/// The special `ServerHello.random` value (RFC 8446 §4.1.3) that marks a
/// HelloRetryRequest: `SHA-256("HelloRetryRequest")`. BlOS doesn't implement retries yet,
/// so a ServerHello carrying it is rejected as a handshake error.
const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// A bounds-checked cursor over a wire-format byte slice. Every read validates the
/// remaining length before slicing; running past the end of `buf` (a malformed/attacker
/// -controlled length field) yields `TlsError::Handshake` rather than a panic.
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Bytes not yet consumed.
    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Take the next `n` bytes, or `TlsError::Handshake` if fewer than `n` remain.
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], TlsError> {
        let end = self.pos.checked_add(n).ok_or(TlsError::Handshake)?;
        if end > self.buf.len() {
            return Err(TlsError::Handshake);
        }
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, TlsError> {
        Ok(self.bytes(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, TlsError> {
        let b = self.bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    /// A 3-byte big-endian (`uint24`) length, as used for handshake message lengths and
    /// `Certificate`'s `certificate_list`/`cert_data` (RFC 8446 §4).
    fn u24(&mut self) -> Result<usize, TlsError> {
        let b = self.bytes(3)?;
        Ok(((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize)
    }

    /// A `u8`-length-prefixed opaque vector (e.g. `legacy_session_id`,
    /// `certificate_request_context`).
    fn u8_vec(&mut self) -> Result<&'a [u8], TlsError> {
        let len = self.u8()? as usize;
        self.bytes(len)
    }

    /// A `u16`-length-prefixed opaque vector (e.g. extension data, a signature).
    fn u16_vec(&mut self) -> Result<&'a [u8], TlsError> {
        let len = self.u16()? as usize;
        self.bytes(len)
    }

    /// A `u24`-length-prefixed opaque vector (e.g. a DER certificate).
    fn u24_vec(&mut self) -> Result<&'a [u8], TlsError> {
        let len = self.u24()?;
        self.bytes(len)
    }
}

/// Wrap a handshake message body in its `msg_type(1) ‖ length(3, uint24) ‖ body` header
/// (RFC 8446 §4).
fn wrap_handshake(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(msg_type);
    let len = body.len() as u32;
    out.extend_from_slice(&len.to_be_bytes()[1..]); // low 3 bytes, big-endian
    out.extend_from_slice(body);
    out
}

/// Append one `Extension { extension_type(2), extension_data<0..2^16-1>(2 + data) }` (RFC
/// 8446 §4.2) to `out`.
fn push_extension(out: &mut Vec<u8>, extension_type: u16, data: &[u8]) {
    out.extend_from_slice(&extension_type.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

/// Build a `ClientHello` handshake message (RFC 8446 §4.1.2), wrapped and ready to hand to
/// the record layer. Offers `{TLS_CHACHA20_POLY1305_SHA256, TLS_AES_128_GCM_SHA256}` and a
/// single x25519 key share, plus `server_name`, `supported_groups`,
/// `signature_algorithms`, and `supported_versions=TLS1.3`.
pub fn build_client_hello(random: &[u8; 32], x25519_pub: &[u8; 32], server_name: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&LEGACY_VERSION);
    body.extend_from_slice(random);

    // legacy_session_id: empty (RFC 8446 §4.1.2 permits this for a fresh handshake). A
    // later task (B5) may switch to a random 32-byte session ID for middlebox-compat mode
    // ("compatibility mode", §D.4) if plain TLS 1.3 records prove to trip middleboxes.
    body.push(0);

    let cipher_suites = [CIPHER_CHACHA20_POLY1305_SHA256, CIPHER_AES_128_GCM_SHA256];
    body.extend_from_slice(&((cipher_suites.len() * 2) as u16).to_be_bytes());
    for suite in cipher_suites {
        body.extend_from_slice(&suite.to_be_bytes());
    }

    // legacy_compression_methods: the single "null" method.
    body.push(1);
    body.push(0);

    let mut ext = Vec::new();

    // server_name (§4.2.11 / RFC 6066): ServerNameList of one HostName entry.
    {
        let mut name_entry = Vec::with_capacity(3 + server_name.len());
        name_entry.push(0); // NameType::host_name
        name_entry.extend_from_slice(&(server_name.len() as u16).to_be_bytes());
        name_entry.extend_from_slice(server_name.as_bytes());
        let mut server_name_list = Vec::with_capacity(2 + name_entry.len());
        server_name_list.extend_from_slice(&(name_entry.len() as u16).to_be_bytes());
        server_name_list.extend_from_slice(&name_entry);
        push_extension(&mut ext, extension_type::SERVER_NAME, &server_name_list);
    }

    // supported_groups (§4.2.7): x25519 only.
    {
        let mut groups = Vec::new();
        groups.extend_from_slice(&2u16.to_be_bytes());
        groups.extend_from_slice(&GROUP_X25519.to_be_bytes());
        push_extension(&mut ext, extension_type::SUPPORTED_GROUPS, &groups);
    }

    // signature_algorithms (§4.2.3): ecdsa_secp256r1_sha256 only. BlOS's CertificateVerify
    // checking only verifies ECDSA-P256; advertising rsa_pss_rsae_sha256 here would invite
    // a server to send an RSA CertificateVerify we can't verify and must then reject,
    // failing the handshake. RFC 8446 §4.2.3 requires advertising only verifiable schemes.
    {
        let mut sigalgs = Vec::new();
        sigalgs.extend_from_slice(&2u16.to_be_bytes());
        sigalgs.extend_from_slice(&SIGALG_ECDSA_SECP256R1_SHA256.to_be_bytes());
        push_extension(&mut ext, extension_type::SIGNATURE_ALGORITHMS, &sigalgs);
    }

    // supported_versions (§4.2.1): TLS 1.3 only.
    {
        let versions = [2u8, 0x03, 0x04];
        push_extension(&mut ext, extension_type::SUPPORTED_VERSIONS, &versions);
    }

    // key_share (§4.2.8): one x25519 KeyShareEntry.
    {
        let mut entry = Vec::with_capacity(4 + 32);
        entry.extend_from_slice(&GROUP_X25519.to_be_bytes());
        entry.extend_from_slice(&32u16.to_be_bytes());
        entry.extend_from_slice(x25519_pub);
        let mut client_shares = Vec::with_capacity(2 + entry.len());
        client_shares.extend_from_slice(&(entry.len() as u16).to_be_bytes());
        client_shares.extend_from_slice(&entry);
        push_extension(&mut ext, extension_type::KEY_SHARE, &client_shares);
    }

    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);

    wrap_handshake(handshake_type::CLIENT_HELLO, &body)
}

/// The fields BlOS needs out of a `ServerHello` (RFC 8446 §4.1.3): the negotiated cipher
/// suite and the server's x25519 key share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHello {
    pub chosen_suite: u16,
    pub server_x25519_pub: [u8; 32],
}

/// Parse a `ServerHello` handshake message body (RFC 8446 §4.1.3; `body` excludes the
/// `msg_type ‖ length` wrapper). Requires `supported_versions = TLS 1.3` and a `key_share`
/// extension carrying an x25519 public key; rejects a HelloRetryRequest (`random ==`
/// [`HELLO_RETRY_REQUEST_RANDOM`]) since BlOS doesn't implement the retry flow. Any
/// malformed or missing field yields `TlsError::Handshake`.
pub fn parse_server_hello(body: &[u8]) -> Result<ServerHello, TlsError> {
    let mut r = Reader::new(body);
    let _legacy_version = r.u16()?;
    let random = r.bytes(32)?;
    if random == HELLO_RETRY_REQUEST_RANDOM {
        return Err(TlsError::Handshake);
    }
    let _legacy_session_id = r.u8_vec()?;
    let chosen_suite = r.u16()?;
    let _legacy_compression_method = r.u8()?;
    let extensions = r.u16_vec()?;

    let mut server_x25519_pub: Option<[u8; 32]> = None;
    let mut saw_tls13 = false;

    let mut er = Reader::new(extensions);
    while er.remaining() > 0 {
        let ext_type = er.u16()?;
        let ext_data = er.u16_vec()?;
        match ext_type {
            extension_type::KEY_SHARE => {
                let mut kr = Reader::new(ext_data);
                let group = kr.u16()?;
                let key_exchange = kr.u16_vec()?;
                if group != GROUP_X25519 || key_exchange.len() != 32 {
                    return Err(TlsError::Handshake);
                }
                let mut pk = [0u8; 32];
                pk.copy_from_slice(key_exchange);
                server_x25519_pub = Some(pk);
            }
            extension_type::SUPPORTED_VERSIONS => {
                let mut vr = Reader::new(ext_data);
                if vr.u16()? != TLS13_VERSION {
                    return Err(TlsError::Handshake);
                }
                saw_tls13 = true;
            }
            _ => {}
        }
    }

    if !saw_tls13 {
        return Err(TlsError::Handshake);
    }
    let server_x25519_pub = server_x25519_pub.ok_or(TlsError::Handshake)?;

    Ok(ServerHello {
        chosen_suite,
        server_x25519_pub,
    })
}

/// Split a decrypted handshake flight (one or more concatenated `msg_type ‖ length ‖ body`
/// messages, RFC 8446 §4) into `(msg_type, body)` pairs. The 3-byte `length` is
/// bounds-checked against the remaining buffer on every message; a truncated flight or a
/// length that overruns the buffer yields `TlsError::Handshake` instead of panicking.
pub fn parse_handshake_messages(buf: &[u8]) -> Result<Vec<(u8, &[u8])>, TlsError> {
    let mut out = Vec::new();
    let mut r = Reader::new(buf);
    while r.remaining() > 0 {
        let msg_type = r.u8()?;
        let len = r.u24()?;
        let body = r.bytes(len)?;
        out.push((msg_type, body));
    }
    Ok(out)
}

/// Parse a `Certificate` handshake message body (RFC 8446 §4.4.2; `body` excludes the
/// `msg_type ‖ length` wrapper). Returns the chain's DER certificates in the order sent
/// (leaf first); per-certificate extensions are validated for length but discarded.
pub fn parse_certificate(body: &[u8]) -> Result<Vec<Vec<u8>>, TlsError> {
    let mut r = Reader::new(body);
    let _certificate_request_context = r.u8_vec()?;
    let cert_list = r.u24_vec()?;

    let mut lr = Reader::new(cert_list);
    let mut certs = Vec::new();
    while lr.remaining() > 0 {
        let cert_data = lr.u24_vec()?;
        let _extensions = lr.u16_vec()?;
        certs.push(cert_data.to_vec());
    }
    Ok(certs)
}

/// Parse a `CertificateVerify` handshake message body (RFC 8446 §4.4.3; `body` excludes
/// the `msg_type ‖ length` wrapper) into `(signature_scheme, signature)`.
pub fn parse_certificate_verify(body: &[u8]) -> Result<(u16, Vec<u8>), TlsError> {
    let mut r = Reader::new(body);
    let signature_scheme = r.u16()?;
    let signature = r.u16_vec()?;
    Ok((signature_scheme, signature.to_vec()))
}

/// Parse a `Finished` handshake message body (RFC 8446 §4.4.4; `body` excludes the
/// `msg_type ‖ length` wrapper): the whole body *is* `verify_data`. BlOS only negotiates
/// SHA-256-based suites (§B.4), so `verify_data` must be exactly 32 bytes; anything else
/// is a handshake error rather than a differently-shaped valid value.
pub fn parse_finished(body: &[u8]) -> Result<&[u8], TlsError> {
    if body.len() != 32 {
        return Err(TlsError::Handshake);
    }
    Ok(body)
}

/// Build a `Finished` handshake message (RFC 8446 §4.4.4) wrapping the given
/// `verify_data`, ready to hand to the record layer.
pub fn build_finished(verify_data: &[u8]) -> Vec<u8> {
    wrap_handshake(handshake_type::FINISHED, verify_data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// Parse a hex string (no whitespace) into a `Vec<u8>` (test-only; RFC vectors are
    /// pasted as hex for readability, not transcribed from memory -- see the module doc).
    fn h(hex_str: &str) -> Vec<u8> {
        (0..hex_str.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex_str[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Parse a 64-hex-char string into a `[u8; 32]`.
    fn h32(hex_str: &str) -> [u8; 32] {
        let v = h(hex_str);
        let mut out = [0u8; 32];
        out.copy_from_slice(&v);
        out
    }

    // ---- RFC 8448 §3 "Simple 1-RTT Handshake" raw wire bytes (fetched verbatim from
    // `curl https://www.rfc-editor.org/rfc/rfc8448.txt`, §3's "{server} construct a ...
    // handshake message" / "{server} send handshake record" steps). Each constant is the
    // *complete* wrapped handshake message (`msg_type ‖ length ‖ body`) unless noted.

    /// `{server} construct a ServerHello handshake message` (90 octets).
    const SERVER_HELLO: &str = "020000560303a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155772ed3e2692800130100002e00330024001d0020c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f002b00020304";

    /// `{server} construct an EncryptedExtensions handshake message` (40 octets).
    const ENCRYPTED_EXTENSIONS: &str =
        "080000240022000a00140012001d00170018001901000101010201030104001c0002400100000000";

    /// `{server} construct a Certificate handshake message` (445 octets): one self-signed
    /// RSA leaf, no intermediates (this trace's note: "the server's certificate_list
    /// contains only one CertificateEntry").
    const CERTIFICATE: &str = "0b0001b9000001b50001b0308201ac30820115a003020102020102300d06092a864886f70d01010b0500300e310c300a06035504031303727361301e170d3136303733303031323335395a170d3236303733303031323335395a300e310c300a0603550403130372736130819f300d06092a864886f70d010101050003818d0030818902818100b4bb498f8279303d980836399b36c6988c0c68de55e1bdb826d3901a2461eafd2de49a91d015abbc9a95137ace6c1af19eaa6af98c7ced43120998e187a80ee0ccb0524b1b018c3e0b63264d449a6d38e22a5fda430846748030530ef0461c8ca9d9efbfae8ea6d1d03e2bd193eff0ab9a8002c47428a6d35a8d88d79f7f1e3f0203010001a31a301830090603551d1304023000300b0603551d0f0404030205a0300d06092a864886f70d01010b05000381810085aad2a0e5b9276b908c65f73a7267170618a54c5f8a7b337d2df7a594365417f2eae8f8a58c8f8172f9319cf36b7fd6c55b80f21a03015156726096fd335e5e67f2dbf102702e608ccae6bec1fc63a42a99be5c3eb7107c3c54e9b9eb2bd5203b1c3b84e0a8b2f759409ba3eac9d91d402dcc0cc8f8961229ac9187b42b4de10000";

    /// The leaf DER extracted from [`CERTIFICATE`] (432 octets), for asserting exact
    /// `parse_certificate` output.
    const LEAF_DER: &str = "308201ac30820115a003020102020102300d06092a864886f70d01010b0500300e310c300a06035504031303727361301e170d3136303733303031323335395a170d3236303733303031323335395a300e310c300a0603550403130372736130819f300d06092a864886f70d010101050003818d0030818902818100b4bb498f8279303d980836399b36c6988c0c68de55e1bdb826d3901a2461eafd2de49a91d015abbc9a95137ace6c1af19eaa6af98c7ced43120998e187a80ee0ccb0524b1b018c3e0b63264d449a6d38e22a5fda430846748030530ef0461c8ca9d9efbfae8ea6d1d03e2bd193eff0ab9a8002c47428a6d35a8d88d79f7f1e3f0203010001a31a301830090603551d1304023000300b0603551d0f0404030205a0300d06092a864886f70d01010b05000381810085aad2a0e5b9276b908c65f73a7267170618a54c5f8a7b337d2df7a594365417f2eae8f8a58c8f8172f9319cf36b7fd6c55b80f21a03015156726096fd335e5e67f2dbf102702e608ccae6bec1fc63a42a99be5c3eb7107c3c54e9b9eb2bd5203b1c3b84e0a8b2f759409ba3eac9d91d402dcc0cc8f8961229ac9187b42b4de1";

    /// `{server} construct a CertificateVerify handshake message` (136 octets):
    /// sigalg = `rsa_pss_rsae_sha256` (0x0804).
    const CERTIFICATE_VERIFY: &str = "0f000084080400805a747c5d88fa9bd2e55ab085a61015b7211f824cd484145ab3ff52f1fda8477b0b7abc90db78e2d33a5c141a078653fa6bef780c5ea248eeaaa785c4f394cab6d30bbe8d4859ee511f602957b15411ac027671459e46445c9ea58c181e818e95b8c3fb0bf3278409d3be152a3da5043e063dda65cdf5aea20d53dfacd42f74f3";

    /// `{server} construct a Finished handshake message` (36 octets); `verify_data` here
    /// matches `keyschedule`'s `rfc8448_simple_1rtt_key_schedule` server-Finished KAT.
    const SERVER_FINISHED: &str =
        "140000209b9b141d906337fbd2cbdce71df4deda4ab42c309572cb7fffee5454b78f0718";

    /// §3.4 "HelloRetryRequest" trace: `{server} construct a ServerHello handshake
    /// message` (176 octets) whose `random` is the HelloRetryRequest sentinel.
    const HELLO_RETRY_REQUEST: &str = "020000ac0303cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c001301000084003300020017002c0074007271dcd04bb88bc3189119398a00000000eefafc76c146b823b096f8aacad365dd0030953f4edf625636e5f21bb2e23fcc654b1b5b40318d10d137abcbb87574e36e8a1f025f7dfa5d6e50781b5eda4aa15b0c8be778257d16aa3030e9e7841dd9e4c0342267e8ca0caf571fb2b7cff0f934b0002b00020304";

    #[test_case]
    fn rfc8448_parse_server_hello() {
        let msg = h(SERVER_HELLO);
        // strip the 4-byte msg_type/length wrapper -> body, as parse_server_hello expects.
        let sh = parse_server_hello(&msg[4..]).unwrap();
        assert_eq!(sh.chosen_suite, 0x1301);
        assert_eq!(
            sh.server_x25519_pub,
            h32("c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f")
        );
    }

    #[test_case]
    fn rfc8448_parse_server_hello_rejects_hello_retry_request() {
        let msg = h(HELLO_RETRY_REQUEST);
        assert_eq!(
            parse_server_hello(&msg[4..]),
            Err(TlsError::Handshake),
            "a ServerHello.random == SHA-256(\"HelloRetryRequest\") must be rejected"
        );
    }

    #[test_case]
    fn rfc8448_parse_handshake_messages_server_flight() {
        let mut flight = Vec::new();
        flight.extend(h(ENCRYPTED_EXTENSIONS));
        flight.extend(h(CERTIFICATE));
        flight.extend(h(CERTIFICATE_VERIFY));
        flight.extend(h(SERVER_FINISHED));

        let messages = parse_handshake_messages(&flight).unwrap();
        let types: Vec<u8> = messages.iter().map(|(t, _)| *t).collect();
        assert_eq!(types, vec![8, 11, 15, 20]);

        // Bodies exclude the 4-byte msg_type/length wrapper of each source constant.
        assert_eq!(messages[0].1, &h(ENCRYPTED_EXTENSIONS)[4..]);
        assert_eq!(messages[1].1, &h(CERTIFICATE)[4..]);
        assert_eq!(messages[2].1, &h(CERTIFICATE_VERIFY)[4..]);
        assert_eq!(messages[3].1, &h(SERVER_FINISHED)[4..]);
    }

    #[test_case]
    fn rfc8448_parse_certificate() {
        let msg = h(CERTIFICATE);
        let certs = parse_certificate(&msg[4..]).unwrap();
        assert_eq!(
            certs.len(),
            1,
            "this trace's chain is a single self-signed leaf"
        );
        assert_eq!(certs[0], h(LEAF_DER));
    }

    #[test_case]
    fn rfc8448_parse_certificate_verify() {
        let msg = h(CERTIFICATE_VERIFY);
        let (sigalg, sig) = parse_certificate_verify(&msg[4..]).unwrap();
        assert_eq!(sigalg, 0x0804, "rsa_pss_rsae_sha256, per this trace");
        assert_eq!(sig.len(), 128);
        // Byte offset 8 = 4-byte msg header + 2-byte sigalg + 2-byte siglen.
        assert_eq!(sig, h(CERTIFICATE_VERIFY)[8..]);
    }

    #[test_case]
    fn rfc8448_parse_finished() {
        let msg = h(SERVER_FINISHED);
        let verify_data = parse_finished(&msg[4..]).unwrap();
        assert_eq!(verify_data.len(), 32);
        assert_eq!(
            verify_data,
            &h32("9b9b141d906337fbd2cbdce71df4deda4ab42c309572cb7fffee5454b78f0718")[..]
        );
    }

    #[test_case]
    fn build_finished_wraps_verify_data() {
        let verify_data = h32("9b9b141d906337fbd2cbdce71df4deda4ab42c309572cb7fffee5454b78f0718");
        let msg = build_finished(&verify_data);
        assert_eq!(msg, h(SERVER_FINISHED));
    }

    #[test_case]
    fn round_trip_build_client_hello() {
        let random = [0x11u8; 32];
        let x25519_pub = [0x22u8; 32];
        let server_name = "example.ulfheim.net";

        let msg = build_client_hello(&random, &x25519_pub, server_name);
        assert_eq!(msg[0], handshake_type::CLIENT_HELLO);
        let declared_len = ((msg[1] as usize) << 16) | ((msg[2] as usize) << 8) | msg[3] as usize;
        assert_eq!(declared_len, msg.len() - 4);

        let body = &msg[4..];
        let mut r = Reader::new(body);
        assert_eq!(r.bytes(2).unwrap(), LEGACY_VERSION);
        assert_eq!(r.bytes(32).unwrap(), random);
        assert_eq!(r.u8_vec().unwrap(), &[] as &[u8]); // legacy_session_id, empty

        let cipher_suites = r.u16_vec().unwrap();
        assert_eq!(
            cipher_suites,
            [0x13, 0x03, 0x13, 0x01],
            "chacha20 then aes128gcm, per the brief's ordering"
        );

        assert_eq!(r.u8_vec().unwrap(), &[0x00]); // legacy_compression_methods

        let extensions = r.u16_vec().unwrap();
        let mut er = Reader::new(extensions);
        let mut saw_server_name = false;
        let mut saw_key_share = false;
        let mut saw_supported_versions = false;
        let mut saw_signature_algorithms = false;
        while er.remaining() > 0 {
            let ext_type = er.u16().unwrap();
            let ext_data = er.u16_vec().unwrap();
            match ext_type {
                extension_type::SIGNATURE_ALGORITHMS => {
                    saw_signature_algorithms = true;
                    let mut sr = Reader::new(ext_data);
                    let sigalgs = sr.u16_vec().unwrap();
                    assert_eq!(
                        sigalgs,
                        [0x04, 0x03],
                        "only ecdsa_secp256r1_sha256 -- BlOS can't verify RSA-PSS yet"
                    );
                    assert_ne!(
                        sigalgs,
                        [0x08, 0x04],
                        "rsa_pss_rsae_sha256 must not be advertised (RFC 8446 §4.2.3)"
                    );
                }
                extension_type::SERVER_NAME => {
                    saw_server_name = true;
                    let mut sr = Reader::new(ext_data);
                    let list = sr.u16_vec().unwrap();
                    let mut nr = Reader::new(list);
                    assert_eq!(nr.u8().unwrap(), 0); // host_name
                    let hostname = nr.u16_vec().unwrap();
                    assert_eq!(hostname, server_name.as_bytes());
                }
                extension_type::KEY_SHARE => {
                    saw_key_share = true;
                    let mut kr = Reader::new(ext_data);
                    let client_shares = kr.u16_vec().unwrap(); // KeyShareClientHello wrapper
                    let mut er2 = Reader::new(client_shares);
                    assert_eq!(er2.u16().unwrap(), GROUP_X25519);
                    assert_eq!(er2.u16_vec().unwrap(), x25519_pub);
                }
                extension_type::SUPPORTED_VERSIONS => {
                    saw_supported_versions = true;
                    let mut vr = Reader::new(ext_data);
                    assert_eq!(vr.u8().unwrap(), 2);
                    assert_eq!(vr.u16().unwrap(), TLS13_VERSION);
                }
                _ => {}
            }
        }
        assert!(
            saw_server_name && saw_key_share && saw_supported_versions && saw_signature_algorithms
        );
    }

    // ---- Malformed input: every case below must return Err(TlsError::Handshake), never
    // panic or slice out of bounds.

    #[test_case]
    fn malformed_truncated_server_hello() {
        let msg = h(SERVER_HELLO);
        // Cut off partway through the random -- far short of a full body.
        let truncated = &msg[4..20];
        assert_eq!(parse_server_hello(truncated), Err(TlsError::Handshake));
    }

    #[test_case]
    fn malformed_server_hello_session_id_len_exceeds_buffer() {
        let mut body = h(SERVER_HELLO)[4..].to_vec();
        // legacy_session_id length byte sits right after legacy_version(2) + random(32).
        let session_id_len_offset = 2 + 32;
        body[session_id_len_offset] = 0xff; // claims 255 bytes; buffer has far fewer
        assert_eq!(parse_server_hello(&body), Err(TlsError::Handshake));
    }

    #[test_case]
    fn malformed_server_hello_extension_length_overruns_buffer() {
        let mut body = h(SERVER_HELLO)[4..].to_vec();
        // extensions length is the last two bytes before the extension list; corrupt it
        // to claim far more than actually remains.
        let ext_len_offset = body.len() - (2 + 46); // where extensions len is written
        body[ext_len_offset] = 0xff;
        body[ext_len_offset + 1] = 0xff;
        assert_eq!(parse_server_hello(&body), Err(TlsError::Handshake));
    }

    #[test_case]
    fn malformed_handshake_message_length_exceeds_buffer() {
        // A single message header claiming a 3-byte length far larger than the (empty)
        // body that follows.
        let buf = h("140000200000");
        assert_eq!(parse_handshake_messages(&buf), Err(TlsError::Handshake));
    }

    #[test_case]
    fn malformed_certificate_cert_list_length_overruns_buffer() {
        let mut body = h(CERTIFICATE)[4..].to_vec();
        // certificate_list's u24 length sits right after the 1-byte (empty) context.
        body[1] = 0xff;
        body[2] = 0xff;
        body[3] = 0xff;
        assert_eq!(parse_certificate(&body), Err(TlsError::Handshake));
    }

    #[test_case]
    fn malformed_certificate_verify_signature_length_overruns_buffer() {
        let mut body = h(CERTIFICATE_VERIFY)[4..].to_vec();
        // signature's u16 length sits right after the 2-byte sigalg.
        body[2] = 0xff;
        body[3] = 0xff;
        assert_eq!(parse_certificate_verify(&body), Err(TlsError::Handshake));
    }

    #[test_case]
    fn malformed_finished_wrong_length() {
        assert_eq!(parse_finished(&[0u8; 31]), Err(TlsError::Handshake));
        assert_eq!(parse_finished(&[0u8; 33]), Err(TlsError::Handshake));
        assert_eq!(parse_finished(&[]), Err(TlsError::Handshake));
    }
}
