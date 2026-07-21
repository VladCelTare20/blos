//! Cryptographic primitives for BlOS: hashes, MAC/KDF, ECDH, AEADs, and signature
//! verification. Each submodule is pinned by known-answer tests against its canonical
//! (RFC/NIST/Wycheproof) vectors — correctness is observed, never assumed.
pub mod aes_gcm;
pub mod chacha20poly1305;
pub mod hkdf;
pub mod hmac;
pub mod sha256;
pub mod x25519;
pub use sha256::{sha256, to_hex};
// Later tasks add: p256;
