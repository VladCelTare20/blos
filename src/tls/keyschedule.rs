//! TLS 1.3 key schedule (RFC 8446 §7.1), built on `crate::crypto::hkdf`'s KAT-verified
//! `extract`/`expand_label`/`derive_secret`. Correctness is pinned by the RFC 8448 §3
//! "Simple 1-RTT Handshake" known-answer vector below.

use crate::crypto::hkdf::{derive_secret, expand_label, extract};
use crate::crypto::hmac::hmac_sha256;
use crate::crypto::sha256::sha256;

/// A traffic secret's derived AEAD `{key, iv}` pair (RFC 8446 §7.3): `key =
/// Expand-Label(secret, "key", "", key_len)`, `iv = Expand-Label(secret, "iv", "", 12)`.
/// `key_len` depends on the negotiated cipher suite (16 for `TLS_AES_128_GCM_SHA256`, 32
/// for `TLS_AES_256_GCM_SHA384` / `TLS_CHACHA20_POLY1305_SHA256`), so `key` is a `Vec`
/// rather than a fixed-size array.
pub struct TrafficKeys {
    pub key: alloc::vec::Vec<u8>,
    pub iv: [u8; 12],
}

/// The RFC 8446 §7.1 key schedule (no PSK / early data — every BlOS connection is a fresh
/// full handshake), computed once the ECDHE shared secret and the two running transcript
/// hashes it depends on are known.
///
/// ```text
/// 0 -> HKDF-Extract = early_secret
///      |
///      +-----> Derive-Secret(early_secret, "derived", "") = derived_early
///                |
/// ECDHE -------> HKDF-Extract = handshake_secret
///      |
///      +-----> Derive-Secret(., "c hs traffic", Hash(CH..SH)) = client_handshake_traffic_secret
///      +-----> Derive-Secret(., "s hs traffic", Hash(CH..SH)) = server_handshake_traffic_secret
///      +-----> Derive-Secret(., "derived", "") = derived_handshake
///                |
/// 0 -----------> HKDF-Extract = master_secret
///      |
///      +-----> Derive-Secret(., "c ap traffic", Hash(CH..SF)) = client_application_traffic_secret_0
///      +-----> Derive-Secret(., "s ap traffic", Hash(CH..SF)) = server_application_traffic_secret_0
/// ```
pub struct KeySchedule {
    pub early_secret: [u8; 32],
    pub handshake_secret: [u8; 32],
    pub master_secret: [u8; 32],
    pub client_handshake_traffic_secret: [u8; 32],
    pub server_handshake_traffic_secret: [u8; 32],
    pub client_application_traffic_secret_0: [u8; 32],
    pub server_application_traffic_secret_0: [u8; 32],
}

/// The handshake-stage secrets (RFC 8446 §7.1), derived from the ECDHE shared secret and
/// `Hash(ClientHello..ServerHello)` alone — everything the client needs to install the
/// handshake record keys and decrypt the server's first (encrypted) flight *before* the
/// application-stage transcript (which depends on messages inside that flight) is known.
pub struct HandshakeSecrets {
    /// The `handshake_secret`, retained so the application stage can derive the master
    /// secret from it without recomputing the ECDHE extract.
    pub handshake_secret: [u8; 32],
    pub client_handshake_traffic_secret: [u8; 32],
    pub server_handshake_traffic_secret: [u8; 32],
}

/// The application-stage secrets (RFC 8446 §7.1), derived once `Hash(ClientHello..server
/// Finished)` is known (i.e. after the server flight has been decrypted and verified).
pub struct ApplicationSecrets {
    pub master_secret: [u8; 32],
    pub client_application_traffic_secret_0: [u8; 32],
    pub server_application_traffic_secret_0: [u8; 32],
}

impl KeySchedule {
    /// Run the full key schedule given the ECDHE shared secret and the two running
    /// transcript hashes: `transcript_hash_ch_sh` = `Hash(ClientHello..ServerHello)` (feeds
    /// the handshake traffic secrets), `transcript_hash_ch_sf` =
    /// `Hash(ClientHello..server Finished)` (feeds the application traffic secrets).
    ///
    /// This eager form needs both transcript hashes up front; the [`TlsClient`] state
    /// machine instead uses the staged [`Self::derive_handshake`] / [`Self::derive_application`]
    /// pair (both exercised here so the eager path stays a thin wrapper over them).
    ///
    /// [`TlsClient`]: crate::tls::TlsClient
    pub fn new(
        ecdhe_shared_secret: &[u8],
        transcript_hash_ch_sh: &[u8],
        transcript_hash_ch_sf: &[u8],
    ) -> Self {
        let zeros = [0u8; 32];
        let early_secret = extract(&zeros, &zeros);

        let hs = Self::derive_handshake(ecdhe_shared_secret, transcript_hash_ch_sh);
        let app = Self::derive_application(&hs.handshake_secret, transcript_hash_ch_sf);

        Self {
            early_secret,
            handshake_secret: hs.handshake_secret,
            master_secret: app.master_secret,
            client_handshake_traffic_secret: hs.client_handshake_traffic_secret,
            server_handshake_traffic_secret: hs.server_handshake_traffic_secret,
            client_application_traffic_secret_0: app.client_application_traffic_secret_0,
            server_application_traffic_secret_0: app.server_application_traffic_secret_0,
        }
    }

    /// Derive the handshake-stage secrets (RFC 8446 §7.1): `0 -> Extract = early`, `Derive-
    /// Secret(early, "derived", "") -> derived_early`, `Extract(derived_early, ECDHE) ->
    /// handshake_secret`, then the `{c,s} hs traffic` secrets keyed by
    /// `Hash(ClientHello..ServerHello)`.
    pub fn derive_handshake(
        ecdhe_shared_secret: &[u8],
        transcript_hash_ch_sh: &[u8],
    ) -> HandshakeSecrets {
        let zeros = [0u8; 32];
        let empty_hash = sha256(b"");

        let early_secret = extract(&zeros, &zeros);
        let derived_early = derive_secret(&early_secret, "derived", &empty_hash);

        let handshake_secret = extract(&derived_early, ecdhe_shared_secret);
        let client_handshake_traffic_secret =
            derive_secret(&handshake_secret, "c hs traffic", transcript_hash_ch_sh);
        let server_handshake_traffic_secret =
            derive_secret(&handshake_secret, "s hs traffic", transcript_hash_ch_sh);

        HandshakeSecrets {
            handshake_secret,
            client_handshake_traffic_secret,
            server_handshake_traffic_secret,
        }
    }

    /// Derive the application-stage secrets (RFC 8446 §7.1) from the `handshake_secret`
    /// (returned by [`Self::derive_handshake`]) and `Hash(ClientHello..server Finished)`:
    /// `Derive-Secret(handshake_secret, "derived", "") -> derived_handshake`,
    /// `Extract(derived_handshake, 0) -> master_secret`, then the `{c,s} ap traffic` secrets.
    pub fn derive_application(
        handshake_secret: &[u8; 32],
        transcript_hash_ch_sf: &[u8],
    ) -> ApplicationSecrets {
        let zeros = [0u8; 32];
        let empty_hash = sha256(b"");

        let derived_handshake = derive_secret(handshake_secret, "derived", &empty_hash);
        let master_secret = extract(&derived_handshake, &zeros);

        let client_application_traffic_secret_0 =
            derive_secret(&master_secret, "c ap traffic", transcript_hash_ch_sf);
        let server_application_traffic_secret_0 =
            derive_secret(&master_secret, "s ap traffic", transcript_hash_ch_sf);

        ApplicationSecrets {
            master_secret,
            client_application_traffic_secret_0,
            server_application_traffic_secret_0,
        }
    }

    /// Derive the AEAD `{key, iv}` pair for a traffic secret (RFC 8446 §7.3).
    pub fn traffic_keys(secret: &[u8; 32], key_len: usize) -> TrafficKeys {
        let mut key = alloc::vec![0u8; key_len];
        expand_label(secret, "key", b"", &mut key);
        let mut iv = [0u8; 12];
        expand_label(secret, "iv", b"", &mut iv);
        TrafficKeys { key, iv }
    }

    /// `finished_key = Expand-Label(secret, "finished", "", 32)` (RFC 8446 §4.4.4).
    pub fn finished_key(secret: &[u8; 32]) -> [u8; 32] {
        let mut out = [0u8; 32];
        expand_label(secret, "finished", b"", &mut out);
        out
    }

    /// `verify_data = HMAC(finished_key, transcript_hash)` (RFC 8446 §4.4.4). `secret` is
    /// the relevant handshake traffic secret; `transcript_hash` is the running transcript
    /// hash up to (but not including) the Finished message being verified/produced.
    pub fn verify_data(secret: &[u8; 32], transcript_hash: &[u8]) -> [u8; 32] {
        let finished_key = Self::finished_key(secret);
        hmac_sha256(&finished_key, transcript_hash)
    }
}

#[cfg(test)]
mod tests {
    use crate::crypto::to_hex;
    use crate::tls::keyschedule::KeySchedule;

    /// Render an arbitrary-length byte slice as lowercase hex (test-only; `to_hex` in
    /// `crypto::sha256` is fixed at 32 bytes, but AEAD keys here are 16 bytes).
    fn hex(bytes: &[u8]) -> alloc::string::String {
        use core::fmt::Write;
        let mut s = alloc::string::String::with_capacity(bytes.len() * 2);
        for b in bytes {
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    /// RFC 8448 §3 "Simple 1-RTT Handshake": the full RFC 8446 §7.1 key schedule for
    /// TLS_AES_128_GCM_SHA256, from the x25519 ECDHE shared secret through the handshake
    /// and application traffic secrets and their derived `{key, iv}` pairs, plus (bonus)
    /// the server and client Finished `verify_data`.
    ///
    /// Inputs and expected outputs were extracted from the RFC's own printed byte dumps
    /// (fetched via `curl https://www.rfc-editor.org/rfc/rfc8448.txt`, not transcribed from
    /// memory) and independently cross-checked with a from-scratch Python
    /// (`hmac`/`hashlib`) HKDF + HkdfLabel implementation before being hardcoded here — see
    /// the task report for the script and its output.
    #[test_case]
    fn rfc8448_simple_1rtt_key_schedule() {
        // {server} extract secret "handshake": IKM = the x25519 shared secret.
        let ecdhe_shared_secret =
            h32("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");

        // Transcript-Hash(ClientHello..ServerHello) -- feeds the {c,s} hs traffic secrets.
        let transcript_hash_ch_sh =
            h32("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8");
        // Transcript-Hash(ClientHello..server Finished) -- feeds the {c,s} ap traffic
        // secrets and the client Finished verify_data.
        let transcript_hash_ch_sf =
            h32("9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13");
        // Transcript-Hash(ClientHello..CertificateVerify) -- feeds the server Finished
        // verify_data (everything the server sent before its own Finished).
        let transcript_hash_ch_cv =
            h32("edb7725fa7a3473b031ec8ef65a2485493900138a2b91291407d7951a06110ed");

        let ks = KeySchedule::new(
            &ecdhe_shared_secret,
            &transcript_hash_ch_sh,
            &transcript_hash_ch_sf,
        );

        assert_eq!(
            to_hex(&ks.client_handshake_traffic_secret),
            "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21"
        );
        assert_eq!(
            to_hex(&ks.server_handshake_traffic_secret),
            "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38"
        );
        assert_eq!(
            to_hex(&ks.client_application_traffic_secret_0),
            "9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5"
        );
        assert_eq!(
            to_hex(&ks.server_application_traffic_secret_0),
            "a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643"
        );

        // TLS_AES_128_GCM_SHA256 -> 16-byte key, 12-byte IV (RFC 8446 §7.3 / §5.3).
        let client_hs_keys = KeySchedule::traffic_keys(&ks.client_handshake_traffic_secret, 16);
        assert_eq!(hex(&client_hs_keys.key), "dbfaa693d1762c5b666af5d950258d01");
        assert_eq!(hex(&client_hs_keys.iv), "5bd3c71b836e0b76bb73265f");

        let server_hs_keys = KeySchedule::traffic_keys(&ks.server_handshake_traffic_secret, 16);
        assert_eq!(hex(&server_hs_keys.key), "3fce516009c21727d0f2e4e86ee403bc");
        assert_eq!(hex(&server_hs_keys.iv), "5d313eb2671276ee13000b30");

        let client_ap_keys = KeySchedule::traffic_keys(&ks.client_application_traffic_secret_0, 16);
        assert_eq!(hex(&client_ap_keys.key), "17422dda596ed5d9acd890e3c63f5051");
        assert_eq!(hex(&client_ap_keys.iv), "5b78923dee08579033e523d9");

        let server_ap_keys = KeySchedule::traffic_keys(&ks.server_application_traffic_secret_0, 16);
        assert_eq!(hex(&server_ap_keys.key), "9f02283b6c9c07efc26bb9f2ac92e356");
        assert_eq!(hex(&server_ap_keys.iv), "cf782b88dd83549aadf1e984");

        // Bonus: Finished / verify_data for both directions.
        let server_finished_key = KeySchedule::finished_key(&ks.server_handshake_traffic_secret);
        assert_eq!(
            to_hex(&server_finished_key),
            "008d3b66f816ea559f96b537e885c31fc068bf492c652f01f288a1d8cdc19fc8"
        );
        let server_verify_data =
            KeySchedule::verify_data(&ks.server_handshake_traffic_secret, &transcript_hash_ch_cv);
        assert_eq!(
            to_hex(&server_verify_data),
            "9b9b141d906337fbd2cbdce71df4deda4ab42c309572cb7fffee5454b78f0718"
        );

        let client_finished_key = KeySchedule::finished_key(&ks.client_handshake_traffic_secret);
        assert_eq!(
            to_hex(&client_finished_key),
            "b80ad01015fb2f0bd65ff7d4da5d6bf83f84821d1f87fdc7d3c75b5a7b42d9c4"
        );
        let client_verify_data =
            KeySchedule::verify_data(&ks.client_handshake_traffic_secret, &transcript_hash_ch_sf);
        assert_eq!(
            to_hex(&client_verify_data),
            "a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2edd5ce61"
        );
    }

    /// Parse a 64-hex-char string into a `[u8; 32]` (test-only helper; the RFC 8448 vectors
    /// are pasted as hex strings for readability).
    fn h32(hex_str: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&hex_str[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }
}
