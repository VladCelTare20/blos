//! Pinned CA `subjectPublicKeyInfo` SHA-256 digests, used by
//! [`crate::tls::x509_spki::PinVerifier`] as a stand-in for full X.509 chain validation
//! (Phase 4 replaces this with a real trust store).
//!
//! Pinning the *issuing* (intermediate) CA rather than the leaf survives ordinary leaf
//! rotation (renewal, key change) without a kernel rebuild, at the cost of trusting that CA
//! (and transitively its root) for as long as it stays in this table.
//!
//! # Refreshing a pin
//!
//! Capture the live chain and take the SPKI SHA-256 of the second certificate (the issuer of
//! the leaf, i.e. the first intermediate):
//!
//! ```text
//! openssl s_client -connect api.anthropic.com:443 -servername api.anthropic.com -showcerts \
//!     </dev/null 2>/dev/null > chain.txt
//! # split chain.txt's PEM blocks apart (leaf = 1st block, issuing CA = 2nd block) into
//! # separate files, then, for the 2nd block (intermediate.pem):
//! openssl x509 -in intermediate.pem -pubkey -noout \
//!   | openssl pkey -pubin -outform der \
//!   | sha256sum
//! ```

/// SHA-256 digests of pinned CA `subjectPublicKeyInfo` DER blobs, checked by
/// [`crate::tls::x509_spki::PinVerifier`] against every certificate in a presented chain.
///
/// Captured 2026-07-21 via the recipe above: the issuing intermediate for
/// `api.anthropic.com` at capture time was Google Trust Services' `WE1`
/// (`CN=WE1, O=Google Trust Services`, issued by `CN=GTS Root R4`).
pub static PINNED_CA_SPKI_SHA256: &[[u8; 32]] = &[
    // Google Trust Services "WE1" intermediate.
    [
        0x90, 0x87, 0x69, 0xe8, 0xd3, 0x44, 0x77, 0xcc, 0x2c, 0xba, 0x06, 0x32, 0xc8, 0x86, 0x05,
        0xb2, 0x2d, 0x72, 0x94, 0xc0, 0x84, 0x0f, 0x78, 0x59, 0x6d, 0x24, 0x7c, 0x64, 0x5b, 0x1a,
        0xfc, 0x0e,
    ],
];
