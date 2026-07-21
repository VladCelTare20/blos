//! X.509 SPKI extraction (RFC 5280 §4.1) and a pin-based [`Verifier`].
//!
//! This is deliberately **not** a full certificate validator: it locates `subjectPublicKeyInfo`
//! DER bytes (and, for a leaf, its EC point), checks exactly one signature — that a pinned CA
//! issued the leaf (see [`verify_issued_by`]) — and matches the leaf's `subjectAltName` against the
//! host being dialed (see [`cert_matches_host`]), without checking validity dates, other
//! extensions, name constraints, or any signature above the pinned CA. Full X.509 path validation
//! is Phase 4; until then, [`PinVerifier`] authenticates a chain by *binding* its leaf to a pinned
//! CA — a pinned certificate (`pins::PINNED_CA_SPKI_SHA256`) must either be the leaf itself or have
//! cryptographically issued it, not merely appear somewhere in the chain — **and** requiring the
//! leaf to actually identify that host. The pin proves *which key* terminates the handshake; the
//! host match proves that key's certificate was issued *for the host we dialed* — without it, any
//! certificate the (public, shared) pinned CA ever issued would authenticate as any host.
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
    pub const BOOLEAN: u8 = 0x01;
    pub const INTEGER: u8 = 0x02;
    pub const BIT_STRING: u8 = 0x03;
    pub const OCTET_STRING: u8 = 0x04;
    pub const OBJECT_IDENTIFIER: u8 = 0x06;
    pub const SEQUENCE: u8 = 0x30;
    /// `[0]`, constructed, context-specific — `tbsCertificate.version`'s wrapper (RFC 5280
    /// §4.1); the only optional field before `subjectPublicKeyInfo`, skipped by [`extract_spki`].
    pub const CONTEXT_0: u8 = 0xa0;
    /// `[3] EXPLICIT`, constructed, context-specific — `tbsCertificate.extensions`'s wrapper (RFC
    /// 5280 §4.1), wrapping the `SEQUENCE OF Extension` that [`cert_matches_host`] walks for the
    /// `subjectAltName`.
    pub const CONTEXT_3: u8 = 0xa3;
    /// `[2]`, primitive, context-specific — a `GeneralName` `dNSName` (RFC 5280 §4.2.1.6),
    /// carrying an IA5String (ASCII) hostname.
    pub const DNS_NAME: u8 = 0x82;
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

/// DER content bytes of the `subjectAltName` extension OID (`2.5.29.17`, RFC 5280 §4.2.1.6) — the
/// value following the `06 03` OBJECT IDENTIFIER tag/length inside an `Extension`.
const SUBJECT_ALT_NAME_OID: &[u8] = &[0x55, 0x1d, 0x11];

/// Walk a certificate to its `subjectAltName` extension and return the content of that extension's
/// `GeneralNames` SEQUENCE (borrowed from `cert_der`), or `None` if the certificate carries no
/// `subjectAltName`.
///
/// Steps `Certificate -> tbsCertificate` (RFC 5280 §4.1) over the fixed-order prefix — optional
/// `[0] version`, `serialNumber`, `signature`, `issuer`, `validity`, `subject`,
/// `subjectPublicKeyInfo` — then over the trailing optionals to the `[3] EXPLICIT extensions`
/// wrapper (`tag::CONTEXT_3`): the two remaining optionals before it, `[1] issuerUniqueID` and
/// `[2] subjectUniqueID`, are skipped, and the wrapper's absence means "no extensions" → `None`.
/// Each `Extension ::= SEQUENCE { extnID OID, critical BOOLEAN OPTIONAL, extnValue OCTET STRING }`
/// is scanned until `extnID` is the `subjectAltName` OID; `extnValue`'s OCTET STRING wraps the DER
/// of `GeneralNames ::= SEQUENCE OF GeneralName`, whose content is returned. Every field is
/// bounds-checked through [`Der`]; malformed input is [`TlsError::BadCertificate`], never a panic.
fn subject_alt_name(cert_der: &[u8]) -> Result<Option<&[u8]>, TlsError> {
    let cert_content = Der::new(cert_der).sequence()?;
    let tbs_content = Der::new(cert_content).sequence()?;
    let mut tbs = Der::new(tbs_content);

    // Fixed-order prefix up to subjectPublicKeyInfo (see [`extract_spki`]).
    if tbs.peek_tag() == Some(tag::CONTEXT_0) {
        tbs.element()?; // optional [0] version
    }
    tbs.element()?; // serialNumber INTEGER
    tbs.sequence()?; // signature
    tbs.sequence()?; // issuer
    tbs.sequence()?; // validity
    tbs.sequence()?; // subject
    tbs.sequence()?; // subjectPublicKeyInfo

    // Trailing optionals: [1] issuerUniqueID / [2] subjectUniqueID are skipped; [3] (0xA3) is the
    // extensions wrapper. No [3] at all → the cert has no extensions, hence no subjectAltName.
    let extensions = loop {
        match tbs.peek_tag() {
            Some(tag::CONTEXT_3) => {
                let (_, wrapper) = tbs.element()?;
                break Der::new(wrapper).sequence()?; // Extensions ::= SEQUENCE OF Extension
            }
            Some(_) => {
                tbs.element()?; // skip [1]/[2] unique IDs (or any stray element before [3])
            }
            None => return Ok(None),
        }
    };

    // Scan Extension entries for subjectAltName.
    let mut exts = Der::new(extensions);
    while exts.peek_tag().is_some() {
        let mut ext = Der::new(exts.sequence()?);
        let (oid_tag, oid) = ext.element()?; // extnID
        if oid_tag != tag::OBJECT_IDENTIFIER {
            return Err(TlsError::BadCertificate);
        }
        if oid != SUBJECT_ALT_NAME_OID {
            continue;
        }
        if ext.peek_tag() == Some(tag::BOOLEAN) {
            ext.element()?; // optional critical BOOLEAN
        }
        let (val_tag, extn_value) = ext.element()?; // extnValue OCTET STRING
        if val_tag != tag::OCTET_STRING {
            return Err(TlsError::BadCertificate);
        }
        return Ok(Some(Der::new(extn_value).sequence()?)); // GeneralNames content
    }

    Ok(None)
}

/// Whether a single `subjectAltName` `dNSName` value (`san`, ASCII bytes) authenticates `host`
/// (also ASCII bytes), per RFC 6125 §6.4:
/// - **exact**, case-insensitive (DNS is case-insensitive); or
/// - a **left-most wildcard** `*.<suffix>`, matching `host` iff `host == <label>.<suffix>` for
///   exactly one non-empty leftmost label — the `*` spans exactly one DNS label, never a dot,
///   never multiple labels, never the bare `<suffix>`.
///
/// Only a leading `*.` is a wildcard; a `*` anywhere else makes the name match nothing.
fn dns_name_matches(san: &[u8], host: &[u8]) -> bool {
    match san.strip_prefix(b"*.") {
        Some(suffix) => {
            // A bare `*.`, or a second `*`, is not a usable wildcard.
            if suffix.is_empty() || suffix.contains(&b'*') {
                return false;
            }
            // host must be `<label>.<suffix>`: the first dot ends a non-empty leftmost label
            // (dot > 0), and everything after it must equal <suffix> case-insensitively. Splitting
            // on the *first* dot is what keeps `*` from spanning a label boundary.
            match host.iter().position(|&c| c == b'.') {
                Some(dot) if dot > 0 => host[dot + 1..].eq_ignore_ascii_case(suffix),
                _ => false,
            }
        }
        // No leading wildcard: an exact, case-insensitive match, and no stray `*` is allowed.
        None => !san.contains(&b'*') && san.eq_ignore_ascii_case(host),
    }
}

/// Whether `cert_der`'s leaf `subjectAltName` authenticates `host`: `true` iff some `dNSName` in
/// the SAN matches `host` (exact case-insensitive, or a left-most-wildcard match — see
/// [`dns_name_matches`]).
///
/// A certificate with **no** `subjectAltName` extension matches nothing (`Ok(false)`): modern DV
/// certificates always carry a SAN, and legacy CN-based hostname matching is deprecated and unsafe,
/// so it is deliberately not attempted. Malformed DER is [`TlsError::BadCertificate`], never a
/// panic. This is the check that stops a certificate the (public, shared) pinned CA legitimately
/// issued for *some other* domain from authenticating as `host`.
pub fn cert_matches_host(cert_der: &[u8], host: &str) -> Result<bool, TlsError> {
    let host = host.as_bytes();
    let Some(general_names) = subject_alt_name(cert_der)? else {
        return Ok(false);
    };
    let mut names = Der::new(general_names);
    while names.peek_tag().is_some() {
        let (name_tag, value) = names.element()?;
        if name_tag == tag::DNS_NAME && dns_name_matches(value, host) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Authenticates a certificate chain for a given `host`. Unlike a key-returning API, `verify_chain`
/// only answers "is this chain trustworthy for `host`" -- extracting a key for signature
/// verification (e.g. [`leaf_ec_pubkey`]) is a separate step, so this trait stays usable even for
/// chains whose leaf carries a key type it can't itself parse (an RSA leaf, say). `host` is the SNI
/// host the connection was opened to; the leaf's `subjectAltName` must identify it.
pub trait Verifier {
    fn verify_chain(&self, chain: &[Vec<u8>], host: &str) -> Result<(), TlsError>;
}

/// Authenticates a chain by *binding* its leaf to a pinned CA (`pins::PINNED_CA_SPKI_SHA256`): a
/// pinned certificate must either be the leaf itself or have cryptographically issued it — merely
/// appearing in the chain is not enough. A stand-in for full X.509 path validation until Phase 4's
/// trust store lands.
pub struct PinVerifier;

impl Verifier for PinVerifier {
    fn verify_chain(&self, chain: &[Vec<u8>], host: &str) -> Result<(), TlsError> {
        verify_chain_against(chain, pins::PINNED_CA_SPKI_SHA256, host)
    }
}

/// The trust logic behind [`PinVerifier`], factored out so tests can exercise it against a
/// test-local pin list without touching the real `pins::PINNED_CA_SPKI_SHA256` table.
///
/// Returns `Ok` **only** when the *leaf* (`chain[0]`) passes **both** checks:
///
/// 1. **Pin binding** — the leaf is authenticated by the pin, one of two ways: (a) the leaf's own
///    SPKI is pinned (a direct leaf pin), or (b) some certificate in `chain[1..]` is a pinned CA
///    that **actually issued the leaf** — its key verifies the leaf's signature, via
///    [`verify_issued_by`]. Carrying a pinned SPKI *somewhere* in the chain is deliberately **not**
///    enough: that was one MITM hole, where an attacker stapled the real pinned intermediate behind
///    a self-signed leaf. A binding failure is [`TlsError::PinMismatch`].
/// 2. **Host identity** — the leaf's `subjectAltName` must match `host` ([`cert_matches_host`]).
///    Without this, any certificate the pinned CA legitimately issued for *some other* domain would
///    authenticate as `host`: the pinned CA (Google Trust Services `WE1`) is a public, shared DV CA
///    that issues free certificates to anyone for a domain they control, so binding alone is not
///    authentication. A host mismatch is [`TlsError::BadCertificate`].
///
/// An empty chain is [`TlsError::BadCertificate`]. Binding is checked first, so the residual-MITM
/// case that motivates check 2 (a validly-issued leaf for the wrong host) is reached only after the
/// leaf is provably bound to the pinned CA.
fn verify_chain_against(
    chain: &[Vec<u8>],
    pinned: &[[u8; 32]],
    host: &str,
) -> Result<(), TlsError> {
    let leaf = chain.first().ok_or(TlsError::BadCertificate)?;

    // (1) Pin binding: (a) the leaf's own SPKI is pinned, or (b) a pinned CA in chain[1..]
    // cryptographically issued the leaf. A malformed CA candidate is skipped (not fatal), so a
    // valid pinned issuer later in the chain still authenticates.
    let bound = pinned.contains(&sha256(&extract_spki(leaf)?))
        || chain[1..].iter().any(|ca| {
            extract_spki(ca).is_ok_and(|spki| {
                pinned.contains(&sha256(&spki)) && verify_issued_by(ca, leaf).is_ok()
            })
        });
    if !bound {
        return Err(TlsError::PinMismatch);
    }

    // (2) Host identity: the (now pin-bound) leaf must actually be a certificate for `host`.
    if cert_matches_host(leaf, host)? {
        Ok(())
    } else {
        Err(TlsError::BadCertificate)
    }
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
    //   to the pinned CA AND the leaf's subjectAltName is validated against the host. ECDSA
    //   prime256v1 certs (SANs added so host validation can be exercised):
    //     openssl ecparam -name prime256v1 -genkey -noout -out ca.key
    //     openssl req -x509 -new -key ca.key -sha256 -days 3650 -subj /CN=blos-test-ca -out ca.pem
    //     # api leaf: SAN=api.anthropic.com, ISSUED BY the CA
    //     openssl ecparam -name prime256v1 -genkey -noout -out api.key
    //     openssl req -new -key api.key -subj /CN=api.anthropic.com -out api.csr
    //     printf 'subjectAltName=DNS:api.anthropic.com\n' > api.ext
    //     openssl x509 -req -in api.csr -CA ca.pem -CAkey ca.key -CAcreateserial -sha256 \
    //         -days 3650 -extfile api.ext -out api.pem
    //     # evil leaf: SAN=evil.example, ISSUED BY THE SAME CA (the public-CA MITM cert)
    //     openssl ecparam -name prime256v1 -genkey -noout -out evil.key
    //     openssl req -new -key evil.key -subj /CN=evil.example -out evil.csr
    //     printf 'subjectAltName=DNS:evil.example\n' > evil.ext
    //     openssl x509 -req -in evil.csr -CA ca.pem -CAkey ca.key -CAcreateserial -sha256 \
    //         -days 3650 -extfile evil.ext -out evil.pem
    //     # wildcard cert: SAN=*.anthropic.com, self-signed (used only by cert_matches_host)
    //     openssl req -x509 -new -key wild.key -sha256 -days 3650 -subj /CN=wildcard \
    //         -addext 'subjectAltName=DNS:*.anthropic.com' -out wild.pem
    //     # attacker leaf: self-signed CN/SAN=api.anthropic.com, NOT signed by the CA
    //     openssl req -x509 -new -key attacker.key -sha256 -days 3650 -subj /CN=api.anthropic.com \
    //         -addext 'subjectAltName=DNS:api.anthropic.com' -out attacker.pem
    //   `openssl verify -CAfile ca.pem api.pem` => OK; `… evil.pem` => OK; each `x509 … -outform der`.

    /// Self-signed ECDSA-P256 CA (the pinned issuer in these tests).
    const CHAIN_CA_DER: &str = "3082018430820129a0030201020214318ab0aecb60426f9e02a4fab54fd1e3ffd7f600300a06082a8648ce3d04030230173115301306035504030c0c626c6f732d746573742d6361301e170d3236303732313137313530355a170d3336303731383137313530355a30173115301306035504030c0c626c6f732d746573742d63613059301306072a8648ce3d020106082a8648ce3d030107034200049e2c08ef988a8e8d4288e39638eb9778776543cefa238ec0fb94e926ea61654e7a118b42bf7ef4a0a7ae9b7e347a2f7a16d486909aed0d99aeead5d5a740a7bda3533051301d0603551d0e04160414dac9ff55d62c10d1df1608999ff841a430a580b3301f0603551d23041830168014dac9ff55d62c10d1df1608999ff841a430a580b3300f0603551d130101ff040530030101ff300a06082a8648ce3d0403020349003046022100ba4e870cf8312f2f24be0e9c6daabe8e098437262db6e5563c6fc4962f19b6df022100f96f499afcdacb952e5af4af4ce497790ca5811e6282c04e0e87fcdd9057a126";
    /// ECDSA-P256 leaf ISSUED BY (signed by) [`CHAIN_CA_DER`], `CN` and **SAN = `api.anthropic.com`**
    /// — the genuine leaf.
    const CHAIN_LEAF_DER: &str = "308201963082013ba0030201020214103c96f11f302a9d0ecdda76cf9897b71f21c33b300a06082a8648ce3d04030230173115301306035504030c0c626c6f732d746573742d6361301e170d3236303732313137313530355a170d3336303731383137313530355a301c311a301806035504030c116170692e616e7468726f7069632e636f6d3059301306072a8648ce3d020106082a8648ce3d030107034200047a2b3f849f7f4b393d9af104364785c4d14207be913fede82d68c3d3d480ff22a35f7673e61d88ebe713c7ec5d756d9ec3b01a7b247a1a41be71007d3b4ef443a360305e301c0603551d110415301382116170692e616e7468726f7069632e636f6d301d0603551d0e04160414a1743448a76f3d362b319956caafcc1a26fcc74d301f0603551d23041830168014dac9ff55d62c10d1df1608999ff841a430a580b3300a06082a8648ce3d0403020349003046022100c4865300fe93a5faadc88a7e2d8795a4f503ad2b00bdc998a6e81d6c49d73dd002210098e134f069ea18916581cf342f385158eb11276f75467c259e5363466d6eb128";
    /// ECDSA-P256 leaf ISSUED BY (signed by) [`CHAIN_CA_DER`] — a legitimately-issued cert, but with
    /// **SAN = `evil.example`**. Simulates the public-CA MITM: the attacker holds a real WE1-issued
    /// cert for a domain they control and staples the pinned CA behind it to impersonate the host.
    const CHAIN_EVIL_LEAF_DER: &str = "3082018b30820131a0030201020214103c96f11f302a9d0ecdda76cf9897b71f21c33c300a06082a8648ce3d04030230173115301306035504030c0c626c6f732d746573742d6361301e170d3236303732313137313530355a170d3336303731383137313530355a30173115301306035504030c0c6576696c2e6578616d706c653059301306072a8648ce3d020106082a8648ce3d03010703420004d5c7793c4b6ea360edf56ccf7c991202e79b24e093ba0d40f42659a05ccda2c3afc7222915ac6d725aff4f11c559d54beaa83a2f2bc716a7b4b9f47fc25d3072a35b305930170603551d110410300e820c6576696c2e6578616d706c65301d0603551d0e04160414b60bc8ba999dc1d3e660e035e28daf047fe8bfa9301f0603551d23041830168014dac9ff55d62c10d1df1608999ff841a430a580b3300a06082a8648ce3d04030203480030450220153de09e4ed8b54e977e8b5a1c8bc0ef967c246527177253cfb7c5cd9c6ac42e022100ea81aa162cbed580d455ad034a7ea5b813261e2e58e6063cb7c0a60516da3191";
    /// Self-signed ECDSA-P256 cert with **SAN = `*.anthropic.com`** (a left-most wildcard), for the
    /// wildcard-matching tests of [`cert_matches_host`].
    const CHAIN_WILDCARD_DER: &str = "308201963082013da00302010202147306551fdb39b29cf6862afe5668f89d89e312af300a06082a8648ce3d04030230133111300f06035504030c0877696c6463617264301e170d3236303732313137313530355a170d3336303731383137313530355a30133111300f06035504030c0877696c64636172643059301306072a8648ce3d020106082a8648ce3d0301070342000463579f421e1e985b009dc1dd33c05a89eaf65f7d8662e84a17d427a681507897f3d24e497a8c066db6b529b7338e7fff56c42c95f17fecb3f6c2ab31869f1e1ba36f306d301d0603551d0e04160414070a6295a7f054a0a07fac4c11181b8a252e1f24301f0603551d23041830168014070a6295a7f054a0a07fac4c11181b8a252e1f24300f0603551d130101ff040530030101ff301a0603551d1104133011820f2a2e616e7468726f7069632e636f6d300a06082a8648ce3d040302034700304402200969b4ffb779cacc401c808951d0eeaff875f03eda329cb62f975a67fd0e3a65022047a06d6385231dddc7eb1b2cb491ee9969be4dddacc75205a51046880dae7882";
    /// Self-signed ECDSA-P256 cert for `CN`/SAN `api.anthropic.com`, **not** signed by
    /// [`CHAIN_CA_DER`] — the on-path attacker's leaf in the stapled-intermediate MITM.
    const CHAIN_ATTACKER_DER: &str = "308201ab30820151a00302010202143cd08b9efd9aae50d4bef73564752118e383d773300a06082a8648ce3d040302301c311a301806035504030c116170692e616e7468726f7069632e636f6d301e170d3236303732313137313530355a170d3336303731383137313530355a301c311a301806035504030c116170692e616e7468726f7069632e636f6d3059301306072a8648ce3d020106082a8648ce3d03010703420004699e703f0cade7049e76c7ea2ae680bfc4a4fcc4c405d23c46bded90ce38a0e743e27f206f233ae4aaee9e6d0dacafa5cfc40925b72d62463d4b73c00d63936da371306f301d0603551d0e041604148ebca2e8b993ccd0c078efde0febe958b163a9e8301f0603551d230418301680148ebca2e8b993ccd0c078efde0febe958b163a9e8300f0603551d130101ff040530030101ff301c0603551d110415301382116170692e616e7468726f7069632e636f6d300a06082a8648ce3d040302034800304502210081fba615cc1fee4cf5252ec351760774376e877c853f2bccf102a05a727b9bd1022023df13a978ace6fd42a11a8a001ea0202a8980f732a78633e8df942998b4dd68";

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
        // Direct leaf pin + a matching host: the leaf's own SPKI is pinned and its SAN identifies
        // the host, so the chain authenticates.
        let der = h(CHAIN_LEAF_DER);
        let pinned = [sha256(&extract_spki(&der).unwrap())];
        let chain = vec![der];
        assert_eq!(
            verify_chain_against(&chain, &pinned, "api.anthropic.com"),
            Ok(())
        );
    }

    #[test_case]
    fn pin_verifier_logic_rejects_a_chain_with_no_pinned_spki() {
        // Fails at the pin-binding stage (before the host check), so the host value is irrelevant.
        let der = h(EC_LEAF_DER);
        let unrelated_pin = [0u8; 32];
        let chain = vec![der];
        assert_eq!(
            verify_chain_against(&chain, &[unrelated_pin], "api.anthropic.com"),
            Err(TlsError::PinMismatch)
        );
    }

    #[test_case]
    fn pin_verifier_logic_rejects_an_empty_chain() {
        assert_eq!(
            verify_chain_against(&[], &[[0u8; 32]], "api.anthropic.com"),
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
        // The genuine path. Pin the CA; chain = [leaf, ca] where the CA really issued the leaf
        // (branch b) and the leaf's SAN = api.anthropic.com matches the host. This is the
        // production shape: leaf's own SPKI is not pinned, but the pinned CA in chain[1..] signed
        // it, and it is a certificate for the host we dialed.
        let ca = h(CHAIN_CA_DER);
        let leaf = h(CHAIN_LEAF_DER);
        let pinned = [sha256(&extract_spki(&ca).unwrap())];
        let chain = vec![leaf, ca];
        assert_eq!(
            verify_chain_against(&chain, &pinned, "api.anthropic.com"),
            Ok(())
        );
    }

    #[test_case]
    fn pin_binds_leaf_to_ca_blocks_stapled_intermediate_mitm() {
        // MITM #1: an on-path attacker staples the real pinned CA behind a self-signed leaf for the
        // target host. chain = [attacker_leaf, ca], CA pinned. Old "any pinned cert present => Ok"
        // semantics accepted this; the binding check rejects it, because the CA did not issue the
        // attacker's leaf.
        let ca = h(CHAIN_CA_DER);
        let attacker = h(CHAIN_ATTACKER_DER);
        let pinned = [sha256(&extract_spki(&ca).unwrap())];
        let chain = vec![attacker, ca];
        assert_eq!(
            verify_chain_against(&chain, &pinned, "api.anthropic.com"),
            Err(TlsError::PinMismatch)
        );
    }

    #[test_case]
    fn verify_chain_blocks_valid_cert_for_wrong_host_public_ca_mitm() {
        // MITM #2 — THE EXPLOIT THIS FIX CLOSES. The attacker holds a certificate the pinned
        // (public, shared) CA *legitimately issued* — but for a domain they control
        // (SAN=evil.example) — and staples the pinned CA behind it. chain = [evil_leaf, ca], CA
        // pinned, host = api.anthropic.com. The pin binding *passes* (the CA really did issue the
        // evil leaf, asserted below), yet the connection must be rejected because the leaf's SAN
        // does not identify the host. Without the SAN check this is an undetected MITM.
        let ca = h(CHAIN_CA_DER);
        let evil = h(CHAIN_EVIL_LEAF_DER);
        assert_eq!(
            verify_issued_by(&ca, &evil),
            Ok(()),
            "the evil leaf really is validly issued by the pinned CA"
        );
        let pinned = [sha256(&extract_spki(&ca).unwrap())];
        let chain = vec![evil, ca];
        assert_eq!(
            verify_chain_against(&chain, &pinned, "api.anthropic.com"),
            Err(TlsError::BadCertificate)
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
            verify_chain_against(&chain, &[wrong_pin], "api.anthropic.com"),
            Err(TlsError::PinMismatch)
        );
    }

    #[test_case]
    fn pin_accepts_a_direct_leaf_pin_even_with_an_issuer_present() {
        // Branch (a): pinning the leaf's own SPKI authenticates it directly, regardless of what
        // else is in the chain (supports a future leaf-pin) — the SAN still has to match the host.
        let ca = h(CHAIN_CA_DER);
        let leaf = h(CHAIN_LEAF_DER);
        let pinned = [sha256(&extract_spki(&leaf).unwrap())];
        let chain = vec![leaf.clone(), ca];
        assert_eq!(
            verify_chain_against(&chain, &pinned, "api.anthropic.com"),
            Ok(())
        );
    }

    #[test_case]
    fn cert_matches_host_exact_and_case_insensitive() {
        let leaf = h(CHAIN_LEAF_DER); // SAN = api.anthropic.com
        assert_eq!(cert_matches_host(&leaf, "api.anthropic.com"), Ok(true));
        assert_eq!(cert_matches_host(&leaf, "evil.example"), Ok(false));
        // DNS is case-insensitive.
        assert_eq!(cert_matches_host(&leaf, "API.Anthropic.CoM"), Ok(true));
        // A different host of the same length must not match.
        assert_eq!(cert_matches_host(&leaf, "api.anthropic.cox"), Ok(false));
    }

    #[test_case]
    fn cert_matches_host_evil_leaf_only_matches_its_own_san() {
        let evil = h(CHAIN_EVIL_LEAF_DER); // SAN = evil.example
        assert_eq!(cert_matches_host(&evil, "evil.example"), Ok(true));
        assert_eq!(cert_matches_host(&evil, "api.anthropic.com"), Ok(false));
    }

    #[test_case]
    fn cert_matches_host_wildcard_matches_exactly_one_label() {
        let wild = h(CHAIN_WILDCARD_DER); // SAN = *.anthropic.com
                                          // Exactly one non-empty leftmost label: matches.
        assert_eq!(cert_matches_host(&wild, "api.anthropic.com"), Ok(true));
        // The bare suffix has no leftmost label: no match.
        assert_eq!(cert_matches_host(&wild, "anthropic.com"), Ok(false));
        // Two labels: `*` must not span a dot: no match.
        assert_eq!(cert_matches_host(&wild, "a.b.anthropic.com"), Ok(false));
        // A different suffix: no match.
        assert_eq!(cert_matches_host(&wild, "api.example.com"), Ok(false));
    }

    #[test_case]
    fn cert_matches_host_no_san_matches_nothing() {
        // EC_LEAF_DER (CN=test) carries no subjectAltName. CN-based matching is deliberately NOT
        // done, so it identifies no host.
        let no_san = h(EC_LEAF_DER);
        assert_eq!(cert_matches_host(&no_san, "test"), Ok(false));
        assert_eq!(cert_matches_host(&no_san, "api.anthropic.com"), Ok(false));
    }

    #[test_case]
    fn cert_matches_host_rejects_malformed_der() {
        // A truncated certificate must error (never panic, never match).
        let leaf = h(CHAIN_LEAF_DER);
        for cut in [0, 1, 4, 10, 50, leaf.len() - 1] {
            assert!(
                cert_matches_host(&leaf[..cut], "api.anthropic.com").is_err(),
                "truncation at {cut} must error, not panic or match"
            );
        }
    }

    #[test_case]
    fn pin_verifier_uses_the_real_pinned_table() {
        // PinVerifier (unlike verify_chain_against in the tests above) must consult the
        // shipped pins::PINNED_CA_SPKI_SHA256 table, not a test-local list -- neither the EC
        // nor the RSA test leaf is pinned there, so this must fail closed.
        let chain = vec![h(EC_LEAF_DER)];
        assert_eq!(
            PinVerifier.verify_chain(&chain, "api.anthropic.com"),
            Err(TlsError::PinMismatch)
        );
        assert_eq!(
            PinVerifier.verify_chain(&[], "api.anthropic.com"),
            Err(TlsError::BadCertificate)
        );
    }
}
