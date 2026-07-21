//! TLS 1.3 (RFC 8446) client for BlOS, built on the KAT-verified primitives in
//! `crate::crypto`. This module starts with the key schedule ([`keyschedule`]); the
//! handshake state machine, record layer, and transport plumbing land in later tasks.

pub mod handshake;
pub mod keyschedule;
pub mod pins;
pub mod record;
pub mod x509_spki;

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
