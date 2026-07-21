//! X.509 SPKI extraction (RFC 5280 §4.1) and a pin-based [`Verifier`].
//!
//! This is deliberately **not** a certificate validator: it locates and returns the
//! `subjectPublicKeyInfo` field's raw DER bytes (and, for a leaf, its EC point) without
//! checking signatures, validity dates, extensions, or name constraints. Full X.509 path
//! validation is Phase 4; until then, [`PinVerifier`] authenticates a chain by requiring one
//! of its certificates to carry a pinned CA's public key (`pins::PINNED_CA_SPKI_SHA256`).
//!
//! **Every byte the DER walk touches is attacker-controlled** (it comes straight off a
//! `Certificate` handshake message). All parsing goes through [`Der`], a small
//! bounds-checked cursor: every length read is validated against the remaining buffer
//! *before* slicing, so a truncated certificate or a lying length field returns
//! `TlsError::BadCertificate` instead of panicking or slicing out of bounds.

use crate::crypto::sha256::sha256;
use crate::tls::pins;
use crate::tls::TlsError;
use alloc::vec::Vec;

/// DER universal tag numbers this module matches against (ITU-T X.690 §8).
mod tag {
    pub const INTEGER: u8 = 0x02;
    pub const BIT_STRING: u8 = 0x03;
    pub const SEQUENCE: u8 = 0x30;
    /// `[0]`, constructed, context-specific — `tbsCertificate.version`'s wrapper (RFC 5280
    /// §4.1). The only context tag this walk needs to recognize, since `version` is the only
    /// optional field before `subjectPublicKeyInfo`.
    pub const CONTEXT_0: u8 = 0xa0;
}

/// A bounds-checked cursor over a DER-encoded byte slice. Every read validates the
/// remaining buffer length *before* slicing; a truncated buffer or a length field that
/// overruns it yields `TlsError::BadCertificate` rather than a panic or an out-of-bounds
/// slice.
struct Der<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Der<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// The tag byte at the cursor, without consuming it (used to decide whether an optional
    /// field, e.g. `[0] version`, is present).
    fn peek_tag(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }

    fn byte(&mut self) -> Result<u8, TlsError> {
        let b = *self.buf.get(self.pos).ok_or(TlsError::BadCertificate)?;
        self.pos += 1;
        Ok(b)
    }

    /// Take the next `n` bytes, or `TlsError::BadCertificate` if fewer than `n` remain.
    fn take(&mut self, n: usize) -> Result<&'a [u8], TlsError> {
        let end = self.pos.checked_add(n).ok_or(TlsError::BadCertificate)?;
        if end > self.buf.len() {
            return Err(TlsError::BadCertificate);
        }
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    /// A DER length (X.690 §8.1.3): short form (`< 0x80`, the value itself) or long form
    /// (`0x80 | n`, followed by `n` big-endian length bytes). Certificates never need more
    /// than 3 length-of-length bytes (16 MiB), and the indefinite-length form (`n == 0`) is
    /// BER-only and invalid DER, so both are rejected.
    fn length(&mut self) -> Result<usize, TlsError> {
        let first = self.byte()?;
        if first & 0x80 == 0 {
            return Ok(first as usize);
        }
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 3 {
            return Err(TlsError::BadCertificate);
        }
        let bytes = self.take(n)?;
        let mut len: usize = 0;
        for &b in bytes {
            len = (len << 8) | b as usize;
        }
        Ok(len)
    }

    /// Read one TLV, returning `(tag, content)`; the cursor advances past the whole element
    /// (tag ‖ length ‖ content).
    fn element(&mut self) -> Result<(u8, &'a [u8]), TlsError> {
        let tag = self.byte()?;
        let len = self.length()?;
        let content = self.take(len)?;
        Ok((tag, content))
    }

    /// Read one TLV, returning the whole element's raw bytes (tag ‖ length ‖ content) rather
    /// than just its content.
    fn element_raw(&mut self) -> Result<&'a [u8], TlsError> {
        let start = self.pos;
        self.element()?;
        Ok(&self.buf[start..self.pos])
    }

    /// A `SEQUENCE` element, with the tag checked; returns its content.
    fn sequence(&mut self) -> Result<&'a [u8], TlsError> {
        let (t, content) = self.element()?;
        if t != tag::SEQUENCE {
            return Err(TlsError::BadCertificate);
        }
        Ok(content)
    }
}

/// Locate and return the raw DER bytes (tag ‖ length ‖ content) of a certificate's
/// `subjectPublicKeyInfo` field.
///
/// Walks `Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }`
/// into `tbsCertificate`, then steps over its fixed-order fields up to `subjectPublicKeyInfo`
/// (RFC 5280 §4.1.1 / §4.1.2): optional `[0] version` (skipped if present), `serialNumber`
/// (INTEGER), `signature` (SEQUENCE), `issuer` (SEQUENCE), `validity` (SEQUENCE), `subject`
/// (SEQUENCE), then `subjectPublicKeyInfo` (SEQUENCE) — the element returned.
///
/// This is a locator, not a validator: it does not check the signature, validity period, or
/// any extension. Malformed or truncated input yields `TlsError::BadCertificate`, never a
/// panic.
pub fn extract_spki(cert_der: &[u8]) -> Result<Vec<u8>, TlsError> {
    let cert_content = Der::new(cert_der).sequence()?;
    let tbs_content = Der::new(cert_content).sequence()?;

    let mut tbs = Der::new(tbs_content);

    // optional [0] version -- skip the whole element if present.
    if tbs.peek_tag() == Some(tag::CONTEXT_0) {
        tbs.element()?;
    }

    // serialNumber (INTEGER).
    let (t, _) = tbs.element()?;
    if t != tag::INTEGER {
        return Err(TlsError::BadCertificate);
    }
    // signature (SEQUENCE, the AlgorithmIdentifier repeated from the outer Certificate).
    tbs.sequence()?;
    // issuer (SEQUENCE, an RDNSequence).
    tbs.sequence()?;
    // validity (SEQUENCE).
    tbs.sequence()?;
    // subject (SEQUENCE, an RDNSequence).
    tbs.sequence()?;

    // subjectPublicKeyInfo (SEQUENCE) -- the field we want, kept as raw DER.
    let spki = tbs.element_raw()?;
    if spki.first() != Some(&tag::SEQUENCE) {
        return Err(TlsError::BadCertificate);
    }
    Ok(spki.to_vec())
}

/// Pull the uncompressed EC point (`0x04 ‖ X(32) ‖ Y(32)`, 65 bytes) out of a leaf
/// certificate's `subjectPublicKeyInfo` (for verifying an ECDSA `CertificateVerify`).
///
/// `SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT
/// STRING }` (RFC 5280 §4.1.2.7): the `algorithm` field is skipped and `subjectPublicKey`'s
/// content is read as `unused-bits(1) ‖ point`; DER key encodings always have 0 unused bits,
/// and the point must be the 65-byte uncompressed form (`0x04` prefix).
pub fn leaf_ec_pubkey(cert_der: &[u8]) -> Result<[u8; 65], TlsError> {
    let spki_der = extract_spki(cert_der)?;
    let spki_content = Der::new(&spki_der).sequence()?;

    let mut spki = Der::new(spki_content);
    spki.sequence()?; // algorithm -- unchecked here; the caller only reaches for this when it
                      // already expects an EC key (e.g. after negotiating an EC signature scheme).
    let (t, bit_string) = spki.element()?;
    if t != tag::BIT_STRING {
        return Err(TlsError::BadCertificate);
    }

    let (&unused_bits, point) = bit_string.split_first().ok_or(TlsError::BadCertificate)?;
    if unused_bits != 0 || point.len() != 65 || point[0] != 0x04 {
        return Err(TlsError::BadCertificate);
    }

    let mut out = [0u8; 65];
    out.copy_from_slice(point);
    Ok(out)
}

/// Authenticates a certificate chain. Unlike a key-returning API, `verify_chain` only
/// answers "is this chain trustworthy" -- extracting a key for signature verification (e.g.
/// [`leaf_ec_pubkey`]) is a separate step, so this trait stays usable even for chains whose
/// leaf carries a key type it can't itself parse (an RSA leaf, say).
pub trait Verifier {
    fn verify_chain(&self, chain: &[Vec<u8>]) -> Result<(), TlsError>;
}

/// Authenticates a chain by SPKI pinning: at least one certificate in `chain` must carry a
/// pinned CA's public key (`pins::PINNED_CA_SPKI_SHA256`). A stand-in for full X.509 path
/// validation until Phase 4's trust store lands.
pub struct PinVerifier;

impl Verifier for PinVerifier {
    fn verify_chain(&self, chain: &[Vec<u8>]) -> Result<(), TlsError> {
        verify_chain_against(chain, pins::PINNED_CA_SPKI_SHA256)
    }
}

/// The pin-matching logic behind [`PinVerifier`], factored out so tests can exercise it
/// against a test-local pin list without touching the real `pins::PINNED_CA_SPKI_SHA256`
/// table.
fn verify_chain_against(chain: &[Vec<u8>], pinned: &[[u8; 32]]) -> Result<(), TlsError> {
    if chain.is_empty() {
        return Err(TlsError::BadCertificate);
    }
    for cert in chain {
        let digest = sha256(&extract_spki(cert)?);
        if pinned.contains(&digest) {
            return Ok(());
        }
    }
    Err(TlsError::PinMismatch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// Parse a hex string (no whitespace) into a `Vec<u8>` (test-only; fixtures are pasted
    /// as hex for readability, not transcribed from memory -- see the module doc).
    fn h(hex_str: &str) -> Vec<u8> {
        (0..hex_str.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex_str[i..i + 2], 16).unwrap())
            .collect()
    }

    fn h32(hex_str: &str) -> [u8; 32] {
        let v = h(hex_str);
        let mut out = [0u8; 32];
        out.copy_from_slice(&v);
        out
    }

    // ---- P-256 self-signed test certificate, generated at plan-exec time:
    //   openssl ecparam -name prime256v1 -genkey -out k.pem
    //   openssl req -x509 -new -key k.pem -subj /CN=test -days 2 -out c.pem
    //   openssl x509 -in c.pem -outform der -out c.der
    // Expected values independently computed with:
    //   openssl x509 -in c.pem -pubkey -noout | openssl pkey -pubin -outform der | sha256sum
    //   openssl x509 -in c.pem -pubkey -noout | openssl pkey -pubin -text -noout

    const EC_LEAF_DER: &str = "3082017330820119a00302010202144d3e131615baa13503048680b6a785526586d823300a06082a8648ce3d040302300f310d300b06035504030c0474657374301e170d3236303732313133313733385a170d3236303732333133313733385a300f310d300b06035504030c04746573743059301306072a8648ce3d020106082a8648ce3d03010703420004e45852e1c0cb25f6c8f530d215f2c164a5acae2ced3aa17c9fa8c94cde3841486b849d12343c134a8b3bd6187be5c9e3cadb62b12c6de402399815bd7f9f2c34a3533051301d0603551d0e041604148eed4b8677737439c413038e438fa5e145448a32301f0603551d230418301680148eed4b8677737439c413038e438fa5e145448a32300f0603551d130101ff040530030101ff300a06082a8648ce3d04030203480030450221009fb1d7fc4573baa957be7c970cc08de973c36b9771eff3cdeab6c6ae6b80e697022058a768e6fbf3aa9f3dd7eb1f3e0ceabd250f54bad7107a4e09e1fd2967621764";

    /// `openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | sha256sum` for
    /// [`EC_LEAF_DER`].
    const EC_SPKI_SHA256: &str = "71c61feda4de758dc9c34beea6865fcde2c0024b4f7b5b3532ee788a09046189";

    /// `0x04‖X‖Y`, read off `openssl x509 -pubkey -noout | openssl pkey -pubin -text -noout`
    /// for [`EC_LEAF_DER`].
    const EC_POINT: [u8; 65] = [
        0x04, 0xe4, 0x58, 0x52, 0xe1, 0xc0, 0xcb, 0x25, 0xf6, 0xc8, 0xf5, 0x30, 0xd2, 0x15, 0xf2,
        0xc1, 0x64, 0xa5, 0xac, 0xae, 0x2c, 0xed, 0x3a, 0xa1, 0x7c, 0x9f, 0xa8, 0xc9, 0x4c, 0xde,
        0x38, 0x41, 0x48, 0x6b, 0x84, 0x9d, 0x12, 0x34, 0x3c, 0x13, 0x4a, 0x8b, 0x3b, 0xd6, 0x18,
        0x7b, 0xe5, 0xc9, 0xe3, 0xca, 0xdb, 0x62, 0xb1, 0x2c, 0x6d, 0xe4, 0x02, 0x39, 0x98, 0x15,
        0xbd, 0x7f, 0x9f, 0x2c, 0x34,
    ];

    // ---- RFC 8448 §3 leaf (RSA): same 432-octet DER as `handshake::tests::LEAF_DER`,
    // pasted independently here so this module's tests don't reach across modules.
    const RSA_LEAF_DER: &str = "308201ac30820115a003020102020102300d06092a864886f70d01010b0500300e310c300a06035504031303727361301e170d3136303733303031323335395a170d3236303733303031323335395a300e310c300a0603550403130372736130819f300d06092a864886f70d010101050003818d0030818902818100b4bb498f8279303d980836399b36c6988c0c68de55e1bdb826d3901a2461eafd2de49a91d015abbc9a95137ace6c1af19eaa6af98c7ced43120998e187a80ee0ccb0524b1b018c3e0b63264d449a6d38e22a5fda430846748030530ef0461c8ca9d9efbfae8ea6d1d03e2bd193eff0ab9a8002c47428a6d35a8d88d79f7f1e3f0203010001a31a301830090603551d1304023000300b0603551d0f0404030205a0300d06092a864886f70d01010b05000381810085aad2a0e5b9276b908c65f73a7267170618a54c5f8a7b337d2df7a594365417f2eae8f8a58c8f8172f9319cf36b7fd6c55b80f21a03015156726096fd335e5e67f2dbf102702e608ccae6bec1fc63a42a99be5c3eb7107c3c54e9b9eb2bd5203b1c3b84e0a8b2f759409ba3eac9d91d402dcc0cc8f8961229ac9187b42b4de1";

    /// Computed independently via
    /// `openssl x509 -in leaf.der -inform der -pubkey -noout | openssl pkey -pubin -outform der | sha256sum`.
    const RSA_SPKI_SHA256: &str =
        "673a6bdad73de596ce0e2511cbf98a8e1f1df28292ff548452ecad027b3f1457";

    #[test_case]
    fn extract_spki_matches_openssl_on_ec_cert() {
        let der = h(EC_LEAF_DER);
        let spki = extract_spki(&der).unwrap();
        assert_eq!(sha256(&spki), h32(EC_SPKI_SHA256));
    }

    #[test_case]
    fn leaf_ec_pubkey_returns_the_uncompressed_point() {
        let der = h(EC_LEAF_DER);
        assert_eq!(leaf_ec_pubkey(&der).unwrap(), EC_POINT);
    }

    #[test_case]
    fn extract_spki_matches_openssl_on_rsa_cert() {
        let der = h(RSA_LEAF_DER);
        let spki = extract_spki(&der).unwrap();
        assert_eq!(sha256(&spki), h32(RSA_SPKI_SHA256));
    }

    #[test_case]
    fn leaf_ec_pubkey_rejects_an_rsa_cert() {
        let der = h(RSA_LEAF_DER);
        assert_eq!(leaf_ec_pubkey(&der), Err(TlsError::BadCertificate));
    }

    #[test_case]
    fn extract_spki_rejects_truncated_der() {
        let der = h(EC_LEAF_DER);
        for cut in [0, 1, 4, 10, 50, der.len() - 1] {
            assert!(
                extract_spki(&der[..cut]).is_err(),
                "truncation at {cut} must not panic and must error"
            );
        }
    }

    #[test_case]
    fn extract_spki_rejects_length_overrun() {
        let mut der = h(EC_LEAF_DER);
        // Corrupt the outer Certificate SEQUENCE's length (bytes[1..4], long-form 0x82 xx
        // xx) to claim far more content than actually follows.
        der[1] = 0x82;
        der[2] = 0x7f;
        der[3] = 0xff;
        assert_eq!(extract_spki(&der), Err(TlsError::BadCertificate));
    }

    #[test_case]
    fn extract_spki_rejects_empty_input() {
        assert_eq!(extract_spki(&[]), Err(TlsError::BadCertificate));
    }

    #[test_case]
    fn pin_verifier_logic_accepts_a_chain_with_a_pinned_spki() {
        let der = h(EC_LEAF_DER);
        let pinned = [sha256(&extract_spki(&der).unwrap())];
        let chain = vec![der];
        assert_eq!(verify_chain_against(&chain, &pinned), Ok(()));
    }

    #[test_case]
    fn pin_verifier_logic_rejects_a_chain_with_no_pinned_spki() {
        let der = h(EC_LEAF_DER);
        let unrelated_pin = [0u8; 32];
        let chain = vec![der];
        assert_eq!(
            verify_chain_against(&chain, &[unrelated_pin]),
            Err(TlsError::PinMismatch)
        );
    }

    #[test_case]
    fn pin_verifier_logic_rejects_an_empty_chain() {
        assert_eq!(
            verify_chain_against(&[], &[[0u8; 32]]),
            Err(TlsError::BadCertificate)
        );
    }

    #[test_case]
    fn pin_verifier_checks_every_cert_in_the_chain() {
        // The pinned cert is 2nd in the chain (e.g. an intermediate CA behind the leaf);
        // verify_chain_against must not stop at the first (unpinned) certificate.
        let ec_der = h(EC_LEAF_DER);
        let rsa_der = h(RSA_LEAF_DER);
        let pinned = [sha256(&extract_spki(&rsa_der).unwrap())];
        let chain = vec![ec_der, rsa_der];
        assert_eq!(verify_chain_against(&chain, &pinned), Ok(()));
    }

    #[test_case]
    fn pin_verifier_uses_the_real_pinned_table() {
        // PinVerifier (unlike verify_chain_against in the tests above) must consult the
        // shipped pins::PINNED_CA_SPKI_SHA256 table, not a test-local list -- neither the EC
        // nor the RSA test leaf is pinned there, so this must fail closed.
        let chain = vec![h(EC_LEAF_DER)];
        assert_eq!(PinVerifier.verify_chain(&chain), Err(TlsError::PinMismatch));
        assert_eq!(PinVerifier.verify_chain(&[]), Err(TlsError::BadCertificate));
    }
}
