//! HKDF-SHA256 (RFC 5869) and the TLS 1.3 `HKDF-Expand-Label`/`Derive-Secret` helpers
//! (RFC 8446 §7.1), built on the kernel's `hmac::hmac_sha256`. Correctness is pinned by
//! the RFC 5869 §A known-answer vectors (HKDF core) and an RFC 8448 §3 key-schedule
//! vector (TLS label wire format).

use crate::crypto::hmac::hmac_sha256;

/// HKDF-Extract (RFC 5869 §2.2): `PRK = HMAC-Hash(salt, IKM)`.
pub fn extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    hmac_sha256(salt, ikm)
}

/// HKDF-Expand (RFC 5869 §2.3): `T(0) = ""`, `T(i) = HMAC(PRK, T(i-1) || info || i)` for
/// `i = 1, 2, …`; output is `T(1) || T(2) || …` truncated to `out.len()`.
///
/// `out.len()` must be at most `255 * 32` (the HKDF hash-length-multiple output bound);
/// this holds for every TLS 1.3 caller, which only ever asks for 32-byte secrets or
/// fixed-size AEAD key/IV material.
pub fn expand(prk: &[u8; 32], info: &[u8], out: &mut [u8]) {
    assert!(
        out.len() <= 255 * 32,
        "HKDF-Expand: requested output exceeds 255 * HashLen"
    );

    let mut t: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    let mut written = 0usize;
    let mut counter: u8 = 1;
    while written < out.len() {
        let mut input = alloc::vec::Vec::with_capacity(t.len() + info.len() + 1);
        input.extend_from_slice(&t);
        input.extend_from_slice(info);
        input.push(counter);
        let block = hmac_sha256(prk, &input);

        let take = core::cmp::min(block.len(), out.len() - written);
        out[written..written + take].copy_from_slice(&block[..take]);
        written += take;

        t = block.to_vec();
        counter += 1;
    }
}

/// TLS 1.3 `HKDF-Expand-Label` (RFC 8446 §7.1): serializes the `HkdfLabel` struct
/// (`length: u16`, `label: "tls13 " + label` as a `u8`-length-prefixed opaque, `context`
/// as a `u8`-length-prefixed opaque) and feeds it to [`expand`] as the `info` field.
pub fn expand_label(secret: &[u8; 32], label: &str, context: &[u8], out: &mut [u8]) {
    let full_label = alloc::format!("tls13 {label}");
    assert!(full_label.len() <= 255, "HkdfLabel: label too long");
    assert!(context.len() <= 255, "HkdfLabel: context too long");
    assert!(out.len() <= u16::MAX as usize, "HkdfLabel: length too long");

    let mut hkdf_label =
        alloc::vec::Vec::with_capacity(2 + 1 + full_label.len() + 1 + context.len());
    hkdf_label.extend_from_slice(&(out.len() as u16).to_be_bytes());
    hkdf_label.push(full_label.len() as u8);
    hkdf_label.extend_from_slice(full_label.as_bytes());
    hkdf_label.push(context.len() as u8);
    hkdf_label.extend_from_slice(context);

    expand(secret, &hkdf_label, out);
}

/// TLS 1.3 `Derive-Secret` (RFC 8446 §7.1): `Expand-Label(secret, label, transcript_hash,
/// 32)`. The caller supplies the already-computed transcript hash.
pub fn derive_secret(secret: &[u8; 32], label: &str, transcript_hash: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    expand_label(secret, label, transcript_hash, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use crate::crypto::sha256::sha256;
    use crate::crypto::to_hex;

    /// Render an arbitrary-length digest as lowercase hex (test-only; `to_hex` in
    /// `sha256` is fixed at 32 bytes).
    fn hex(bytes: &[u8]) -> alloc::string::String {
        use core::fmt::Write;
        let mut s = alloc::string::String::with_capacity(bytes.len() * 2);
        for b in bytes {
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    /// RFC 5869 §A.1 Test Case 1 (SHA-256, basic): 22-byte IKM, 13-byte salt, 10-byte
    /// info, L=42.
    #[test_case]
    fn rfc5869_case1_extract_expand() {
        let ikm = [0x0bu8; 22];
        let salt: [u8; 13] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let info: [u8; 10] = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
        let prk = super::extract(&salt, &ikm);
        assert_eq!(
            to_hex(&prk),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        let mut okm = [0u8; 42];
        super::expand(&prk, &info, &mut okm);
        assert_eq!(
            hex(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    /// RFC 5869 §A.2 Test Case 2 (SHA-256, longer inputs/output): 80-byte IKM/salt/info,
    /// L=82.
    #[test_case]
    fn rfc5869_case2_long_inputs() {
        let ikm: alloc::vec::Vec<u8> = (0x00u8..=0x4f).collect();
        let salt: alloc::vec::Vec<u8> = (0x60u8..=0xaf).collect();
        let info: alloc::vec::Vec<u8> = (0xb0u8..=0xff).collect();
        let prk = super::extract(&salt, &ikm);
        assert_eq!(
            to_hex(&prk),
            "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244"
        );
        let mut okm = [0u8; 82];
        super::expand(&prk, &info, &mut okm);
        assert_eq!(
            hex(&okm),
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"
        );
    }

    /// RFC 5869 §A.3 Test Case 3 (SHA-256, zero-length salt/info): 22-byte IKM, L=42.
    #[test_case]
    fn rfc5869_case3_zero_length_salt_info() {
        let ikm = [0x0bu8; 22];
        let prk = super::extract(&[], &ikm);
        assert_eq!(
            to_hex(&prk),
            "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"
        );
        let mut okm = [0u8; 42];
        super::expand(&prk, &[], &mut okm);
        assert_eq!(
            hex(&okm),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
        );
    }

    /// RFC 8448 §3 "Simple 1-RTT Handshake": `early_secret = extract([0;32], [0;32])`,
    /// then `Derive-Secret(early_secret, "derived", Transcript-Hash(""))` must equal the
    /// RFC's printed "derived" secret. This is the vector that pins the exact
    /// `HkdfLabel` wire layout (length prefix, "tls13 " prefix, context prefix) — a bug
    /// in `expand_label`'s serialization would not be caught by the RFC 5869 tests
    /// above, since those exercise `expand` directly with a raw `info` slice.
    ///
    /// Independently cross-checked with a Python stdlib (`hmac`/`hashlib`) HKDF +
    /// HkdfLabel implementation against RFC 8446 §7.1 — see task report for the script.
    #[test_case]
    fn rfc8448_derive_secret_early_derived() {
        let zeros = [0u8; 32];
        let early_secret = super::extract(&zeros, &zeros);
        assert_eq!(
            to_hex(&early_secret),
            "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"
        );
        let empty_hash = sha256(b"");
        let derived = super::derive_secret(&early_secret, "derived", &empty_hash);
        assert_eq!(
            to_hex(&derived),
            "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba"
        );
    }
}
