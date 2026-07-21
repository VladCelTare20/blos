//! Cryptographic primitives for BlOS: hashes, MAC/KDF, ECDH, AEADs, and signature
//! verification. Each submodule is pinned by known-answer tests against its canonical
//! (RFC/NIST/Wycheproof) vectors — correctness is observed, never assumed.
pub mod hkdf;
pub mod hmac;
pub mod sha256;
pub use sha256::{sha256, to_hex};
// Later tasks add: x25519; chacha20poly1305; aes_gcm; p256;
