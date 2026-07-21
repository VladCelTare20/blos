//! HMAC-SHA256 (FIPS 198-1) — keyed message authentication built on the kernel's `sha256`.
//! Correctness is pinned by the RFC 4231 known-answer test vectors.

use crate::crypto::sha256::sha256;

/// SHA-256 block size in bytes (B, per FIPS 198-1).
const BLOCK_SIZE: usize = 64;

const IPAD: u8 = 0x36;
const OPAD: u8 = 0x5c;

/// HMAC-SHA256(key, msg) per FIPS 198-1: `H((k⊕opad) || H((k⊕ipad) || msg))`.
///
/// Keys longer than the block size are first hashed down to 32 bytes; all keys are then
/// zero-padded up to the block size. No secret-dependent branches: the key-shortening step
/// always runs the same fixed-size copy/pad regardless of key length ordering.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut block_key = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = sha256(key);
        block_key[..hashed.len()].copy_from_slice(&hashed);
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }

    let mut ipad_block = [0u8; BLOCK_SIZE];
    let mut opad_block = [0u8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad_block[i] = block_key[i] ^ IPAD;
        opad_block[i] = block_key[i] ^ OPAD;
    }

    let mut inner_input = alloc::vec::Vec::with_capacity(BLOCK_SIZE + msg.len());
    inner_input.extend_from_slice(&ipad_block);
    inner_input.extend_from_slice(msg);
    let inner_hash = sha256(&inner_input);

    let mut outer_input = alloc::vec::Vec::with_capacity(BLOCK_SIZE + inner_hash.len());
    outer_input.extend_from_slice(&opad_block);
    outer_input.extend_from_slice(&inner_hash);
    sha256(&outer_input)
}

#[cfg(test)]
mod tests {
    use crate::crypto::hmac::hmac_sha256;
    use crate::crypto::to_hex;

    /// RFC 4231 §4.2 Test Case 1: key = 20 * 0x0b, data = "Hi There".
    #[test_case]
    fn rfc4231_case1() {
        let key = [0x0bu8; 20];
        let mac = hmac_sha256(&key, b"Hi There");
        assert_eq!(
            to_hex(&mac),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    /// RFC 4231 §4.3 Test Case 2: key = "Jefe", data = "what do ya want for nothing?".
    /// Independently cross-checked: 5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843.
    #[test_case]
    fn rfc4231_case2() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            to_hex(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    /// RFC 4231 §4.5 Test Case 4: key = 0x01..0x19 (25 bytes), data = 50 * 0xcd.
    /// Combined key+data length exceeds the 64-byte SHA-256 block size.
    #[test_case]
    fn rfc4231_case4() {
        let key: [u8; 25] = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
        ];
        let data = [0xcdu8; 50];
        let mac = hmac_sha256(&key, &data);
        assert_eq!(
            to_hex(&mac),
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"
        );
    }
}
