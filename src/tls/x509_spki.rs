//! X.509 SPKI extraction (RFC 5280 §4.1) and a pin-based [`Verifier`].
//!
//! This is deliberately **not** a full certificate validator: it locates `subjectPublicKeyInfo`
//! DER bytes (and, for a leaf, its EC point) and checks exactly one signature — that a pinned CA
//! issued the leaf (see [`verify_issued_by`]) — without checking validity dates, extensions, name
//! constraints, or any signature above the pinned CA. Full X.509 path validation is Phase 4; until
//! then, [`PinVerifier`] authenticates a chain by *binding* its leaf to a pinned CA: a pinned
//! certificate (`pins::PINNED_CA_SPKI_SHA256`) must either be the leaf itself or have
//! cryptographically issued it, not merely appear somewhere in the chain.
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
    pub const OBJECT_IDENTIFIER: u8 = 0x06;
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

/// DER content bytes of the `ecdsa-with-SHA256` OID (`1.2.840.10045.4.3.2`, RFC 5758 §3.2) — the
/// value that follows the `06 08` OBJECT IDENTIFIER tag/length in an ECDSA-P256-SHA256
/// `signatureAlgorithm`. The only issuer signature algorithm Phase 1 verifies: api.anthropic.com's
/// issuer (Google Trust Services `WE1`) is ECDSA-P256; RSA issuers are Phase 4's full X.509 verifier.
const ECDSA_WITH_SHA256_OID: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];

/// Verify that `issuer_cert_der` (a pinned CA) actually **issued** `subject_cert_der` (the leaf):
/// the issuer's EC public key must validate the ECDSA-P256-SHA256 signature the leaf carries over
/// its own `tbsCertificate`. This is the check that binds a pinned CA to the leaf key that
/// terminates the TLS handshake — without it, an on-path attacker could staple the real pinned
/// intermediate behind a self-signed leaf for the target host and defeat the pin entirely.
///
/// Walks the leaf `Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }`
/// (RFC 5280 §4.1) with the same bounded [`Der`] cursor as [`extract_spki`], pulling three fields:
/// - `tbsCertificate` — the FIRST element, kept as raw DER (`tag ‖ len ‖ content`): this is the
///   exact byte string the issuer signed (the message handed to `verify_asn1`).
/// - `signatureAlgorithm` — the SECOND element (a SEQUENCE); its leading OID must be
///   `ecdsa-with-SHA256`, else [`TlsError::UnsupportedSigAlg`] (e.g. an RSA-issued leaf).
/// - `signatureValue` — the THIRD element (a BIT STRING); its content is `unused-bits(1) ‖ sig`,
///   and with 0 unused bits (always, for a DER signature) the remainder is the DER ECDSA signature.
///
/// `p256::verify_asn1` hashes the message with SHA-256 (matching `ecdsa-with-SHA256`) before the
/// curve check. Every field is bounds-checked; malformed input is [`TlsError::BadCertificate`] and
/// a bad signature is [`TlsError::BadCertificate`] — never a panic.
pub fn verify_issued_by(issuer_cert_der: &[u8], subject_cert_der: &[u8]) -> Result<(), TlsError> {
    let cert_content = Der::new(subject_cert_der).sequence()?;
    let mut cert = Der::new(cert_content);

    // tbsCertificate: first element, kept as raw DER (tag ‖ len ‖ content) -- the signed message.
    let tbs = cert.element_raw()?;

    // signatureAlgorithm: second element (SEQUENCE); its first component is the algorithm OID.
    let sig_alg = cert.sequence()?;
    let (oid_tag, oid) = Der::new(sig_alg).element()?;
    if oid_tag != tag::OBJECT_IDENTIFIER || oid != ECDSA_WITH_SHA256_OID {
        return Err(TlsError::UnsupportedSigAlg);
    }

    // signatureValue: third element (BIT STRING); content is unused-bits(1) ‖ DER ECDSA signature.
    let (bit_tag, sig_bits) = cert.element()?;
    if bit_tag != tag::BIT_STRING {
        return Err(TlsError::BadCertificate);
    }
    let (&unused_bits, der_sig) = sig_bits.split_first().ok_or(TlsError::BadCertificate)?;
    if unused_bits != 0 {
        return Err(TlsError::BadCertificate);
    }

    // The issuer (pinned CA) EC public key must verify the leaf's signature over its tbsCertificate.
    let issuer_pubkey = leaf_ec_pubkey(issuer_cert_der)?;
    if crate::crypto::p256::verify_asn1(&issuer_pubkey, tbs, der_sig) {
        Ok(())
    } else {
        Err(TlsError::BadCertificate)
    }
}

/// Authenticates a certificate chain. Unlike a key-returning API, `verify_chain` only
/// answers "is this chain trustworthy" -- extracting a key for signature verification (e.g.
/// [`leaf_ec_pubkey`]) is a separate step, so this trait stays usable even for chains whose
/// leaf carries a key type it can't itself parse (an RSA leaf, say).
pub trait Verifier {
    fn verify_chain(&self, chain: &[Vec<u8>]) -> Result<(), TlsError>;
}

/// Authenticates a chain by *binding* its leaf to a pinned CA (`pins::PINNED_CA_SPKI_SHA256`): a
/// pinned certificate must either be the leaf itself or have cryptographically issued it — merely
/// appearing in the chain is not enough. A stand-in for full X.509 path validation until Phase 4's
/// trust store lands.
pub struct PinVerifier;

impl Verifier for PinVerifier {
    fn verify_chain(&self, chain: &[Vec<u8>]) -> Result<(), TlsError> {
        verify_chain_against(chain, pins::PINNED_CA_SPKI_SHA256)
    }
}

/// The pin-matching logic behind [`PinVerifier`], factored out so tests can exercise it against a
/// test-local pin list without touching the real `pins::PINNED_CA_SPKI_SHA256` table.
///
/// Returns `Ok` **only** when the *leaf* (`chain[0]`) is authenticated by the pin, one of two ways:
/// (a) the leaf's own SPKI is pinned (a direct leaf pin), or (b) some certificate in `chain[1..]`
/// is a pinned CA that **actually issued the leaf** — its key verifies the leaf's signature, via
/// [`verify_issued_by`]. Carrying a pinned SPKI *somewhere* in the chain is deliberately **not**
/// enough: that was the MITM hole, where an attacker stapled the real pinned intermediate behind a
/// self-signed leaf for the target host. Anything else is [`TlsError::PinMismatch`]; an empty chain
/// is [`TlsError::BadCertificate`].
fn verify_chain_against(chain: &[Vec<u8>], pinned: &[[u8; 32]]) -> Result<(), TlsError> {
    let leaf = chain.first().ok_or(TlsError::BadCertificate)?;

    // (a) Direct leaf pin: the leaf's own SPKI is pinned.
    if pinned.contains(&sha256(&extract_spki(leaf)?)) {
        return Ok(());
    }

    // (b) A pinned CA in chain[1..] that cryptographically issued the leaf. A malformed candidate
    // is skipped (not fatal), so a valid pinned issuer later in the chain still authenticates.
    for ca in &chain[1..] {
        let Ok(spki) = extract_spki(ca) else { continue };
        if pinned.contains(&sha256(&spki)) && verify_issued_by(ca, leaf).is_ok() {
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

    // ---- P-256 issuance test chain, generated at plan-exec time to prove the pin binds the leaf
    //   to the pinned CA (defeating the stapled-intermediate MITM). Three ECDSA prime256v1 certs:
    //     openssl ecparam -name prime256v1 -genkey -noout -out ca.key
    //     openssl req -x509 -new -key ca.key -sha256 -days 2 -subj /CN=blos-test-ca -out ca.pem
    //     openssl ecparam -name prime256v1 -genkey -noout -out leaf.key
    //     openssl req -new -key leaf.key -subj /CN=api.anthropic.com -out leaf.csr
    //     openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -sha256 \
    //         -days 2 -out leaf.pem            # leaf ISSUED BY (signed by) the CA
    //     openssl ecparam -name prime256v1 -genkey -noout -out attacker.key
    //     openssl req -x509 -new -key attacker.key -sha256 -days 2 \
    //         -subj /CN=api.anthropic.com -out attacker.pem   # self-signed, NOT signed by the CA
    //   `openssl verify -CAfile ca.pem leaf.pem` => OK; each `openssl x509 … -outform der`.

    /// Self-signed ECDSA-P256 CA (the pinned issuer in these tests).
    const CHAIN_CA_DER: &str = "3082018430820129a00302010202147db0ecf4bbceaac5398214accba65afa96a9abf6300a06082a8648ce3d04030230173115301306035504030c0c626c6f732d746573742d6361301e170d3236303732313136353032355a170d3236303732333136353032355a30173115301306035504030c0c626c6f732d746573742d63613059301306072a8648ce3d020106082a8648ce3d0301070342000473186ef0d10b4e0d7f6e4a011f5d7c1b1b8a72cea7f51a4f13ef81ec458ce4bffc8fc1c26914e0a357e0370b01ce6ed606d6402bbac0cbc4e6b6983c3d2facc7a3533051301d0603551d0e04160414c50578a66c24480905243e66047bc772b360fca7301f0603551d23041830168014c50578a66c24480905243e66047bc772b360fca7300f0603551d130101ff040530030101ff300a06082a8648ce3d040302034900304602210094a8d45715b92a00c1e9cab564f012fb8a829b27bc5cdbf5f698b322ca3d7d67022100bc5aa8ed5ed745ef72b93123eb2a6a502800d564f0f6bfc406fc2be2e0a6170d";
    /// ECDSA-P256 leaf ISSUED BY (signed by) [`CHAIN_CA_DER`], for `CN=api.anthropic.com`.
    const CHAIN_LEAF_DER: &str = "308201763082011da00302010202142e8ca3b3a066f05a2f98d05d26095002dcd5a3f0300a06082a8648ce3d04030230173115301306035504030c0c626c6f732d746573742d6361301e170d3236303732313136353032355a170d3236303732333136353032355a301c311a301806035504030c116170692e616e7468726f7069632e636f6d3059301306072a8648ce3d020106082a8648ce3d030107034200048f33257b173d568a4b238d83e6e33b51bc1e9b43e8e85fe9794b34b490527bf068b0c1c3a53d9becd1172ff8f20fc1f6c2b32f32258bd6ad1188729ab77bfef9a3423040301d0603551d0e041604140296c13232d5c057f2d7da2fe53864196e57e24c301f0603551d23041830168014c50578a66c24480905243e66047bc772b360fca7300a06082a8648ce3d040302034700304402201a72bd0da0ebdc697529391a83ad0fcb2bd9bc1631f27b84bcf81d7f3e7b93970220375a79a9356a37167450ebfa97c86975dd5d86ac17a2bf3b38470d50025c7585";
    /// Self-signed ECDSA-P256 cert for `CN=api.anthropic.com`, **not** signed by [`CHAIN_CA_DER`]
    /// — the on-path attacker's leaf in the stapled-intermediate MITM.
    const CHAIN_ATTACKER_DER: &str = "3082018e30820133a003020102021410081dd5e03ba310657b229dad29ef67140b58a2300a06082a8648ce3d040302301c311a301806035504030c116170692e616e7468726f7069632e636f6d301e170d3236303732313136353032355a170d3236303732333136353032355a301c311a301806035504030c116170692e616e7468726f7069632e636f6d3059301306072a8648ce3d020106082a8648ce3d030107034200049094a5901ec97f39269d8b3432caf7dc860d5ef9c6d00eb619fa3c7d1cf030e452e4b47c5b02546ccc70c140bc26492beae50f221b0fecdee1975da770c304a1a3533051301d0603551d0e041604148609f8a6187dc53ba6c476b49579df75aa0e41f5301f0603551d230418301680148609f8a6187dc53ba6c476b49579df75aa0e41f5300f0603551d130101ff040530030101ff300a06082a8648ce3d040302034900304602210089d6d34b245364598c7053e1b25cb67f56ba9225d1b2f49f2ed27937cdfce934022100cf75e5a861a313d9dff4371aea3b90ad073238c36a09bbbea08f202ef1d65c9d";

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
    fn verify_issued_by_accepts_real_issuance() {
        // The CA really did sign the leaf (openssl verify => OK): verify_issued_by must confirm it.
        let ca = h(CHAIN_CA_DER);
        let leaf = h(CHAIN_LEAF_DER);
        assert_eq!(verify_issued_by(&ca, &leaf), Ok(()));
    }

    #[test_case]
    fn verify_issued_by_rejects_a_non_issuer() {
        // The attacker's self-signed leaf was NOT signed by the CA: the CA's key must fail to
        // verify its tbsCertificate signature.
        let ca = h(CHAIN_CA_DER);
        let attacker = h(CHAIN_ATTACKER_DER);
        assert_eq!(
            verify_issued_by(&ca, &attacker),
            Err(TlsError::BadCertificate)
        );
    }

    #[test_case]
    fn pin_binds_leaf_to_ca_accepts_real_chain() {
        // Pin the CA; chain = [leaf, ca] where the CA really issued the leaf (branch b). This is
        // the production shape: leaf's own SPKI is not pinned, but the pinned CA in chain[1..]
        // signed it.
        let ca = h(CHAIN_CA_DER);
        let leaf = h(CHAIN_LEAF_DER);
        let pinned = [sha256(&extract_spki(&ca).unwrap())];
        let chain = vec![leaf, ca];
        assert_eq!(verify_chain_against(&chain, &pinned), Ok(()));
    }

    #[test_case]
    fn pin_binds_leaf_to_ca_blocks_stapled_intermediate_mitm() {
        // THE EXPLOIT: an on-path attacker staples the real pinned CA behind a self-signed leaf
        // for the target host. chain = [attacker_leaf, ca], CA pinned. Old "any pinned cert
        // present => Ok" semantics accepted this; the binding check must reject it, because the CA
        // did not issue the attacker's leaf.
        let ca = h(CHAIN_CA_DER);
        let attacker = h(CHAIN_ATTACKER_DER);
        let pinned = [sha256(&extract_spki(&ca).unwrap())];
        let chain = vec![attacker, ca];
        assert_eq!(
            verify_chain_against(&chain, &pinned),
            Err(TlsError::PinMismatch)
        );
    }

    #[test_case]
    fn pin_binds_leaf_to_ca_rejects_a_wrong_pin() {
        // A real, correctly-issued chain still fails closed when the pin doesn't match the CA.
        let ca = h(CHAIN_CA_DER);
        let leaf = h(CHAIN_LEAF_DER);
        let wrong_pin = [0u8; 32];
        let chain = vec![leaf, ca];
        assert_eq!(
            verify_chain_against(&chain, &[wrong_pin]),
            Err(TlsError::PinMismatch)
        );
    }

    #[test_case]
    fn pin_accepts_a_direct_leaf_pin_even_with_an_issuer_present() {
        // Branch (a): pinning the leaf's own SPKI authenticates it directly, regardless of what
        // else is in the chain (supports a future leaf-pin).
        let ca = h(CHAIN_CA_DER);
        let leaf = h(CHAIN_LEAF_DER);
        let pinned = [sha256(&extract_spki(&leaf).unwrap())];
        let chain = vec![leaf.clone(), ca];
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
