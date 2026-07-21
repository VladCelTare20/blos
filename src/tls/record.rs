//! TLS 1.3 record layer (RFC 8446 §5): encodes/decodes `TLSCiphertext` records, the
//! AEAD-protected wire format wrapping every message after the initial ClientHello/
//! ServerHello exchange (handshake and application data alike). Correctness is pinned by
//! the RFC 8448 §3 "Simple 1-RTT Handshake" known-answer vector below: the server handshake
//! traffic `{key, iv}` and the first encrypted server record it produces (the wrapped
//! EncryptedExtensions..Finished flight).

use crate::crypto::{aes_gcm, chacha20poly1305};
use crate::tls::TlsError;
use alloc::vec::Vec;

/// `TLSInnerPlaintext`'s `content ‖ ContentType ‖ zeros` MUST NOT exceed `2^14 + 1` octets
/// (RFC 8446 §5.4): 1 byte of `ContentType` plus at most `2^14` bytes of `content`/padding.
const MAX_INNER_PLAINTEXT: usize = (1 << 14) + 1;

/// `TLSCiphertext.opaque_type` (RFC 8446 §5.1): every protected record is wire-tagged
/// `application_data`, regardless of the real (encrypted) content type.
const OPAQUE_TYPE_APPLICATION_DATA: u8 = 23;

/// `TLSCiphertext.legacy_record_version` (RFC 8446 §5.1): fixed at TLS 1.2's wire value
/// (`{3, 3}`) for every TLS 1.3 record, for middlebox compatibility.
const LEGACY_RECORD_VERSION: [u8; 2] = [0x03, 0x03];

/// AEAD tag length (RFC 8446 §5.2 / NIST SP 800-38D / RFC 8439): 16 bytes for both suites
/// BlOS supports.
const TAG_LEN: usize = 16;

/// Known `ContentType` values (RFC 8446 §5.1) a decrypted record's inner type may take;
/// `0` ("invalid") and anything else is a protocol violation, never a real message.
fn is_known_content_type(content_type: u8) -> bool {
    matches!(content_type, 20..=23)
}

/// The negotiated AEAD (RFC 8446 §5.3 / §B.4), dispatching to the Part-A primitive with the
/// suite's key length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suite {
    /// `TLS_CHACHA20_POLY1305_SHA256` — 32-byte key (RFC 8439).
    ChaCha20Poly1305,
    /// `TLS_AES_128_GCM_SHA256` — 16-byte key (NIST SP 800-38D).
    Aes128Gcm,
}

impl Suite {
    /// `AEAD-Encrypt(write_key, nonce, additional_data, plaintext)` (RFC 8446 §5.2), routed
    /// to the matching Part-A implementation by key length. Panics if `key`'s length doesn't
    /// match the suite (a `RecordKeys` invariant every constructor here upholds).
    fn aead_seal(self, key: &[u8], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
        match self {
            Suite::ChaCha20Poly1305 => {
                let key: &[u8; 32] = key.try_into().expect("chacha20poly1305 key is 32 bytes");
                chacha20poly1305::seal(key, nonce, aad, plaintext)
            }
            Suite::Aes128Gcm => {
                let key: &[u8; 16] = key.try_into().expect("aes-128-gcm key is 16 bytes");
                aes_gcm::seal(key, nonce, aad, plaintext)
            }
        }
    }

    /// `AEAD-Decrypt(write_key, nonce, additional_data, ciphertext‖tag)` (RFC 8446 §5.2),
    /// or `None` on authentication failure. Panics if `key`'s length doesn't match the suite
    /// (a `RecordKeys` invariant every constructor here upholds).
    fn aead_open(
        self,
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
        ct_and_tag: &[u8],
    ) -> Option<Vec<u8>> {
        match self {
            Suite::ChaCha20Poly1305 => {
                let key: &[u8; 32] = key.try_into().expect("chacha20poly1305 key is 32 bytes");
                chacha20poly1305::open(key, nonce, aad, ct_and_tag)
            }
            Suite::Aes128Gcm => {
                let key: &[u8; 16] = key.try_into().expect("aes-128-gcm key is 16 bytes");
                aes_gcm::open(key, nonce, aad, ct_and_tag)
            }
        }
    }
}

/// One direction's record-protection state for a single key epoch (RFC 8446 §5.3 / §7.3):
/// the AEAD `{key, iv}` derived from a traffic secret (see [`crate::tls::keyschedule`]),
/// plus the running per-record sequence number. Build a fresh `RecordKeys` (seq reset to 0)
/// each time the key schedule advances -- handshake traffic keys to application traffic
/// keys, and any post-handshake KeyUpdate.
pub struct RecordKeys {
    key: Vec<u8>,
    iv: [u8; 12],
    seq: u64,
    suite: Suite,
}

impl RecordKeys {
    /// Build a fresh key-epoch state from a traffic secret's derived `{key, iv}`
    /// (`crate::tls::keyschedule::KeySchedule::traffic_keys`). `seq` starts at 0, per RFC
    /// 8446 §5.3.
    pub fn new(suite: Suite, key: Vec<u8>, iv: [u8; 12]) -> Self {
        Self {
            key,
            iv,
            seq: 0,
            suite,
        }
    }

    /// The per-record nonce (RFC 8446 §5.3): the write `iv` with the current `seq`
    /// (big-endian u64) XORed into its right-most 8 bytes; the left-most 4 bytes of `iv` are
    /// untouched.
    fn nonce(&self) -> [u8; 12] {
        let mut nonce = self.iv;
        let seq_be = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_be[i];
        }
        nonce
    }

    /// Encode+encrypt `plaintext` (of the given `content_type`) into a full `TLSCiphertext`
    /// record (RFC 8446 §5.2): `TLSInnerPlaintext = content ‖ ContentType` (BlOS never sends
    /// padding), AEAD-sealed under the per-record nonce with the 5-byte record header as
    /// `aad`. Advances `seq` by 1.
    pub fn protect(&mut self, content_type: u8, plaintext: &[u8]) -> Vec<u8> {
        // Defense-in-depth against the u16 record-length truncation: the send layer already
        // fragments to <= 2^14 (RFC 8446 §5.1), so a larger `plaintext` here is a caller bug.
        debug_assert!(
            plaintext.len() <= 1 << 14,
            "record::protect plaintext exceeds 2^14; the send layer must fragment first"
        );
        let mut inner = Vec::with_capacity(plaintext.len() + 1);
        inner.extend_from_slice(plaintext);
        inner.push(content_type);

        let body_len = inner.len() + TAG_LEN;
        let mut record = Vec::with_capacity(5 + body_len);
        record.push(OPAQUE_TYPE_APPLICATION_DATA);
        record.extend_from_slice(&LEGACY_RECORD_VERSION);
        record.extend_from_slice(&(body_len as u16).to_be_bytes());
        let header_len = record.len();

        let nonce = self.nonce();
        let body = self
            .suite
            .aead_seal(&self.key, &nonce, &record[..header_len], &inner);
        self.seq += 1;

        record.extend_from_slice(&body);
        record
    }

    /// Decrypt+decode a `TLSCiphertext` record (RFC 8446 §5.2) back into
    /// `(inner_content_type, plaintext)`. Validates the 5-byte header (`opaque_type`,
    /// `legacy_record_version`, and that `length` matches the actual body size), AEAD-opens
    /// the body with the header as `aad` (authentication failure -> `TlsError::Decrypt`),
    /// then strips `TLSInnerPlaintext`'s trailing zero-padding to recover the real
    /// `ContentType` (an all-zero inner, or an unrecognized `ContentType` ->
    /// `TlsError::Handshake`). Advances `seq` by 1 on a successful AEAD open.
    pub fn unprotect(&mut self, record: &[u8]) -> Result<(u8, Vec<u8>), TlsError> {
        if record.len() < 5 {
            return Err(TlsError::Decrypt);
        }
        let (header, body) = record.split_at(5);
        if header[0] != OPAQUE_TYPE_APPLICATION_DATA
            || header[1] != LEGACY_RECORD_VERSION[0]
            || header[2] != LEGACY_RECORD_VERSION[1]
        {
            return Err(TlsError::Decrypt);
        }
        let declared_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if declared_len != body.len() {
            return Err(TlsError::Decrypt);
        }

        let nonce = self.nonce();
        let mut inner = self
            .suite
            .aead_open(&self.key, &nonce, header, body)
            .ok_or(TlsError::Decrypt)?;
        self.seq += 1;

        if inner.len() > MAX_INNER_PLAINTEXT {
            return Err(TlsError::Decrypt);
        }

        // Strip TLSInnerPlaintext zero padding (RFC 8446 §5.2): scan back from the end; the
        // last remaining byte is the real ContentType.
        while inner.last() == Some(&0) {
            inner.pop();
        }
        let content_type = inner.pop().ok_or(TlsError::Handshake)?;
        if !is_known_content_type(content_type) {
            return Err(TlsError::Handshake);
        }

        Ok((content_type, inner))
    }
}

#[cfg(test)]
mod tests {
    use crate::tls::record::{RecordKeys, Suite};

    /// Parse a hex string (any even length) into a `Vec<u8>` (test-only; RFC vectors are
    /// pasted as hex for readability, not transcribed from memory -- see the module doc).
    fn h(hex_str: &str) -> alloc::vec::Vec<u8> {
        (0..hex_str.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex_str[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Parse a 24-hex-char string into a `[u8; 12]` (record nonces/IVs are always 12 bytes).
    fn h12(hex_str: &str) -> [u8; 12] {
        let v = h(hex_str);
        let mut out = [0u8; 12];
        out.copy_from_slice(&v);
        out
    }

    /// RFC 8448 §3: the server's handshake write key/iv (`TLS_AES_128_GCM_SHA256`, derived
    /// from `server_handshake_traffic_secret` -- see `keyschedule`'s KAT for the secret ->
    /// key/iv derivation itself) and the very first encrypted server record it sends: the
    /// single `TLSCiphertext` wrapping the concatenated EncryptedExtensions, Certificate,
    /// CertificateVerify, and Finished handshake messages, at `seq = 0`.
    ///
    /// All hex below was pulled verbatim from `curl https://www.rfc-editor.org/rfc/rfc8448.txt`
    /// (§3, the "{server} derive write traffic keys for handshake data" and "{server} send
    /// handshake record" steps) and independently re-verified with Python's
    /// `cryptography.hazmat.primitives.ciphers.aead.AESGCM` before being hardcoded here (see
    /// the task report for the verification script/output).
    #[test_case]
    fn rfc8448_server_first_encrypted_record() {
        let key = h("3fce516009c21727d0f2e4e86ee403bc");
        let iv = h12("5d313eb2671276ee13000b30");
        let mut server_hs_keys = RecordKeys::new(Suite::Aes128Gcm, key, iv);

        // complete record (679 octets), §3 "{server} send handshake record".
        let record = h("17030302a2d1ff334a56f5bff6594a07cc87b580233f500f45e489e7f33af35edf7869fcf40aa40aa2b8ea73f848a7ca07612ef9f945cb960b4068905123ea78b111b429ba9191cd05d2a389280f526134aadc7fc78c4b729df828b5ecf7b13bd9aefb0e57f271585b8ea9bb355c7c79020716cfb9b1183ef3ab20e37d57a6b9d7477609aee6e122a4cf51427325250c7d0e509289444c9b3a648f1d71035d2ed65b0e3cdd0cbae8bf2d0b227812cbb360987255cc744110c453baa4fcd610928d809810e4b7ed1a8fd991f06aa6248204797e36a6a73b70a2559c09ead686945ba246ab66e5edd8044b4c6de3fcf2a89441ac66272fd8fb330ef8190579b3684596c960bd596eea520a56a8d650f563aad27409960dca63d3e688611ea5e22f4415cf9538d51a200c27034272968a264ed6540c84838d89f72c24461aad6d26f59ecaba9acbbb317b66d902f4f292a36ac1b639c637ce343117b659622245317b49eeda0c6258f100d7d961ffb138647e92ea330faeea6dfa31c7a84dc3bd7e1b7a6c7178af36879018e3f252107f243d243dc7339d5684c8b0378bf30244da8c87c843f5e56eb4c5e8280a2b48052cf93b16499a66db7cca71e4599426f7d461e66f99882bd89fc50800becca62d6c74116dbd2972fda1fa80f85df881edbe5a37668936b335583b599186dc5c6918a396fa48a181d6b6fa4f9d62d513afbb992f2b992f67f8afe67f76913fa388cb5630c8ca01e0c65d11c66a1e2ac4c85977b7c7a6999bbf10dc35ae69f5515614636c0b9b68c19ed2e31c0b3b66763038ebba42f3b38edc0399f3a9f23faa63978c317fc9fa66a73f60f0504de93b5b845e275592c12335ee340bbc4fddd502784016e4b3be7ef04dda49f4b440a30cb5d2af939828fd4ae3794e44f94df5a631ede42c1719bfdabf0253fe5175be898e750edc53370d2b");

        // payload (657 octets), §3: EncryptedExtensions ‖ Certificate ‖ CertificateVerify ‖
        // Finished, concatenated -- the expected decrypted content (inner content type 22 =
        // handshake, stripped off separately).
        let expected_plaintext = h("080000240022000a00140012001d00170018001901000101010201030104001c00024001000000000b0001b9000001b50001b0308201ac30820115a003020102020102300d06092a864886f70d01010b0500300e310c300a06035504031303727361301e170d3136303733303031323335395a170d3236303733303031323335395a300e310c300a0603550403130372736130819f300d06092a864886f70d010101050003818d0030818902818100b4bb498f8279303d980836399b36c6988c0c68de55e1bdb826d3901a2461eafd2de49a91d015abbc9a95137ace6c1af19eaa6af98c7ced43120998e187a80ee0ccb0524b1b018c3e0b63264d449a6d38e22a5fda430846748030530ef0461c8ca9d9efbfae8ea6d1d03e2bd193eff0ab9a8002c47428a6d35a8d88d79f7f1e3f0203010001a31a301830090603551d1304023000300b0603551d0f0404030205a0300d06092a864886f70d01010b05000381810085aad2a0e5b9276b908c65f73a7267170618a54c5f8a7b337d2df7a594365417f2eae8f8a58c8f8172f9319cf36b7fd6c55b80f21a03015156726096fd335e5e67f2dbf102702e608ccae6bec1fc63a42a99be5c3eb7107c3c54e9b9eb2bd5203b1c3b84e0a8b2f759409ba3eac9d91d402dcc0cc8f8961229ac9187b42b4de100000f000084080400805a747c5d88fa9bd2e55ab085a61015b7211f824cd484145ab3ff52f1fda8477b0b7abc90db78e2d33a5c141a078653fa6bef780c5ea248eeaaa785c4f394cab6d30bbe8d4859ee511f602957b15411ac027671459e46445c9ea58c181e818e95b8c3fb0bf3278409d3be152a3da5043e063dda65cdf5aea20d53dfacd42f74f3140000209b9b141d906337fbd2cbdce71df4deda4ab42c309572cb7fffee5454b78f0718");

        let (content_type, plaintext) = server_hs_keys.unprotect(&record).unwrap();
        assert_eq!(content_type, 22, "inner content type must be handshake(22)");
        assert_eq!(plaintext, expected_plaintext);
    }

    /// `protect` then `unprotect` (with a fresh `RecordKeys` sharing key/iv/seq=0) recovers
    /// the original `(content_type, plaintext)` -- exercises the other suite
    /// (`ChaCha20Poly1305`, 32-byte key) so both `aead_seal`/`aead_open` dispatch arms are
    /// covered.
    #[test_case]
    fn round_trip_protect_unprotect() {
        let key = h("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let iv = h12("202122232425262728292a2b");

        let mut sender = RecordKeys::new(Suite::ChaCha20Poly1305, key.clone(), iv);
        let content_type = 23u8; // application_data
        let data = b"BlOS TLS 1.3 record layer round-trip";
        let record = sender.protect(content_type, data);

        let mut receiver = RecordKeys::new(Suite::ChaCha20Poly1305, key, iv);
        let (recovered_type, recovered_data) = receiver.unprotect(&record).unwrap();
        assert_eq!(recovered_type, content_type);
        assert_eq!(recovered_data, data);
    }
}
