//! ChaCha20-Poly1305 AEAD (RFC 8439) — the authenticated cipher used for BlOS's TLS 1.3 record
//! layer. ChaCha20 (§2.3/§2.4) is a 20-round ARX stream cipher; Poly1305 (§2.5) is a one-time
//! polynomial MAC keyed per-message by `poly1305_key_gen` (§2.6). The AEAD construction (§2.8)
//! MACs `aad ‖ pad16(aad) ‖ ciphertext ‖ pad16(ciphertext) ‖ len(aad) ‖ len(ciphertext)` (all
//! lengths little-endian u64). Correctness is pinned by the RFC 8439 known-answer vectors,
//! including the standalone block/cipher/MAC vectors alongside the end-to-end AEAD example.
//!
//! Poly1305's accumulator is 130-bit modular arithmetic (mod 2^130 − 5), carried out with five
//! 26-bit limbs (radix 2^26, mirroring the limb-carry style of [`crate::crypto::x25519`]);
//! `2^130 ≡ 5 (mod p)` folds overflow from the top limb back into the bottom one. Tag
//! verification in [`open`] uses a constant-time comparison (accumulate the XOR of every byte,
//! no early return) so a forged tag cannot be distinguished by timing.

use alloc::vec::Vec;

/// ChaCha state constants: ASCII "expand 32-byte k" split into four little-endian words.
const CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// One ChaCha quarter round (RFC 8439 §2.1) on state indices `(a, b, c, d)`.
#[inline]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

/// The ChaCha20 block function (RFC 8439 §2.3): 20 rounds (10× column round + diagonal round)
/// over `constants ‖ key ‖ counter ‖ nonce`, then add the original state and serialize
/// little-endian.
fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0..4].copy_from_slice(&CONSTANTS);
    for (i, word) in key.as_chunks::<4>().0.iter().enumerate() {
        state[4 + i] = u32::from_le_bytes(*word);
    }
    state[12] = counter;
    for (i, word) in nonce.as_chunks::<4>().0.iter().enumerate() {
        state[13 + i] = u32::from_le_bytes(*word);
    }
    let initial = state;

    for _ in 0..10 {
        // Column round.
        quarter_round(&mut state, 0, 4, 8, 12);
        quarter_round(&mut state, 1, 5, 9, 13);
        quarter_round(&mut state, 2, 6, 10, 14);
        quarter_round(&mut state, 3, 7, 11, 15);
        // Diagonal round.
        quarter_round(&mut state, 0, 5, 10, 15);
        quarter_round(&mut state, 1, 6, 11, 12);
        quarter_round(&mut state, 2, 7, 8, 13);
        quarter_round(&mut state, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for (chunk, (s, ini)) in out
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(state.iter().zip(initial.iter()))
    {
        *chunk = s.wrapping_add(*ini).to_le_bytes();
    }
    out
}

/// ChaCha20 encryption/decryption (RFC 8439 §2.4): XOR `data` with the keystream generated from
/// `key`/`nonce`, one 64-byte block at a time starting at block counter `counter_start`. XOR is
/// its own inverse, so this same function both encrypts and decrypts.
fn chacha20_xor(key: &[u8; 32], counter_start: u32, nonce: &[u8; 12], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for (i, chunk) in data.chunks(64).enumerate() {
        let keystream = chacha20_block(key, counter_start.wrapping_add(i as u32), nonce);
        out.extend(chunk.iter().zip(keystream.iter()).map(|(b, k)| b ^ k));
    }
    out
}

/// Derive the one-time Poly1305 key (RFC 8439 §2.6): the first 32 bytes of the ChaCha20 block
/// with counter 0, same key and nonce as the encryption.
fn poly1305_key_gen(key: &[u8; 32], nonce: &[u8; 12]) -> [u8; 32] {
    let block = chacha20_block(key, 0, nonce);
    let mut out = [0u8; 32];
    out.copy_from_slice(&block[..32]);
    out
}

/// Low 26 bits — one Poly1305 limb.
const MASK26: u64 = (1 << 26) - 1;

/// The Poly1305 one-time MAC (RFC 8439 §2.5): clamp `r`, then accumulate `msg` in 16-byte
/// blocks (each with an appended high bit) modulo 2^130 − 5, add `s`, and serialize the low 128
/// bits little-endian.
///
/// The accumulator and `r` are carried as five 26-bit limbs (radix 2^26, 5*26 = 130 bits).
/// Products that overflow past the top limb are folded back in via `2^130 ≡ 5 (mod p)` (`r`'s
/// clamp already guarantees `r < 2^124`, so `h*r` never needs more than this five-limb sweep).
/// Final reduction below compares the loosely-carried accumulator against `p` by computing
/// `h + 5` and inspecting the carry out of the top limb — a constant-time, branch-free way to
/// decide `h mod p`.
fn poly1305_mac(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    // Clamp r per RFC 8439 §2.5.1: clear the top 4 bits of bytes 3/7/11/15 and the bottom 2
    // bits of bytes 4/8/12.
    let mut r_bytes = [0u8; 16];
    r_bytes.copy_from_slice(&key[..16]);
    r_bytes[3] &= 0x0f;
    r_bytes[7] &= 0x0f;
    r_bytes[11] &= 0x0f;
    r_bytes[15] &= 0x0f;
    r_bytes[4] &= 0xfc;
    r_bytes[8] &= 0xfc;
    r_bytes[12] &= 0xfc;
    let r_num = u128::from_le_bytes(r_bytes);

    let r0 = (r_num & MASK26 as u128) as u64;
    let r1 = ((r_num >> 26) & MASK26 as u128) as u64;
    let r2 = ((r_num >> 52) & MASK26 as u128) as u64;
    let r3 = ((r_num >> 78) & MASK26 as u128) as u64;
    let r4 = ((r_num >> 104) & MASK26 as u128) as u64;
    // Precompute r*5 for the top-limb folds (2^130 ≡ 5 mod p).
    let (s1, s2, s3, s4) = (r1 * 5, r2 * 5, r3 * 5, r4 * 5);

    let (mut h0, mut h1, mut h2, mut h3, mut h4) = (0u64, 0u64, 0u64, 0u64, 0u64);

    for chunk in msg.chunks(16) {
        let mut buf = [0u8; 16];
        buf[..chunk.len()].copy_from_slice(chunk);
        let m = u128::from_le_bytes(buf);

        let mut b0 = (m & MASK26 as u128) as u64;
        let mut b1 = ((m >> 26) & MASK26 as u128) as u64;
        let mut b2 = ((m >> 52) & MASK26 as u128) as u64;
        let mut b3 = ((m >> 78) & MASK26 as u128) as u64;
        let mut b4 = ((m >> 104) & MASK26 as u128) as u64;

        // Append the "one bit beyond the number of octets" (RFC 8439 §2.5): a 1-bit at bit
        // position 8 * chunk.len(), which lands in limb `pos / 26` at offset `pos % 26`.
        let pos = 8 * chunk.len();
        match pos / 26 {
            0 => b0 += 1u64 << (pos % 26),
            1 => b1 += 1u64 << (pos % 26),
            2 => b2 += 1u64 << (pos % 26),
            3 => b3 += 1u64 << (pos % 26),
            4 => b4 += 1u64 << (pos % 26),
            _ => unreachable!("pos <= 128, so pos / 26 <= 4"),
        }

        h0 += b0;
        h1 += b1;
        h2 += b2;
        h3 += b3;
        h4 += b4;

        // Acc = (Acc * r) % p, via schoolbook multiplication with the top-limb folds.
        let d0 = h0 as u128 * r0 as u128
            + h1 as u128 * s4 as u128
            + h2 as u128 * s3 as u128
            + h3 as u128 * s2 as u128
            + h4 as u128 * s1 as u128;
        let d1 = h0 as u128 * r1 as u128
            + h1 as u128 * r0 as u128
            + h2 as u128 * s4 as u128
            + h3 as u128 * s3 as u128
            + h4 as u128 * s2 as u128;
        let d2 = h0 as u128 * r2 as u128
            + h1 as u128 * r1 as u128
            + h2 as u128 * r0 as u128
            + h3 as u128 * s4 as u128
            + h4 as u128 * s3 as u128;
        let d3 = h0 as u128 * r3 as u128
            + h1 as u128 * r2 as u128
            + h2 as u128 * r1 as u128
            + h3 as u128 * r0 as u128
            + h4 as u128 * s4 as u128;
        let d4 = h0 as u128 * r4 as u128
            + h1 as u128 * r3 as u128
            + h2 as u128 * r2 as u128
            + h3 as u128 * r1 as u128
            + h4 as u128 * r0 as u128;

        // Carry the 130-bit product back down to five loosely-reduced 26-bit limbs, folding the
        // final carry-out through the `2^130 ≡ 5 (mod p)` identity.
        let c = (d0 >> 26) as u64;
        h0 = (d0 & MASK26 as u128) as u64;
        let d1 = d1 + c as u128;
        let c = (d1 >> 26) as u64;
        h1 = (d1 & MASK26 as u128) as u64;
        let d2 = d2 + c as u128;
        let c = (d2 >> 26) as u64;
        h2 = (d2 & MASK26 as u128) as u64;
        let d3 = d3 + c as u128;
        let c = (d3 >> 26) as u64;
        h3 = (d3 & MASK26 as u128) as u64;
        let d4 = d4 + c as u128;
        let c = (d4 >> 26) as u64;
        h4 = (d4 & MASK26 as u128) as u64;
        h0 += c * 5;
        let c = h0 >> 26;
        h0 &= MASK26;
        h1 += c;
    }

    // Full carry chain so every limb is canonical (< 2^26).
    let c = h1 >> 26;
    h1 &= MASK26;
    h2 += c;
    let c = h2 >> 26;
    h2 &= MASK26;
    h3 += c;
    let c = h3 >> 26;
    h3 &= MASK26;
    h4 += c;
    let c = h4 >> 26;
    h4 &= MASK26;
    h0 += c * 5;
    let c = h0 >> 26;
    h0 &= MASK26;
    h1 += c;

    // Reduce mod p = 2^130 - 5: compute g = h + 5 and see whether it carries out of the top
    // limb (i.e. g >= 2^130, i.e. h >= p); select g - 2^130 or h accordingly, branch-free.
    let mut g0 = h0 + 5;
    let c = g0 >> 26;
    g0 &= MASK26;
    let mut g1 = h1 + c;
    let c = g1 >> 26;
    g1 &= MASK26;
    let mut g2 = h2 + c;
    let c = g2 >> 26;
    g2 &= MASK26;
    let mut g3 = h3 + c;
    let c = g3 >> 26;
    g3 &= MASK26;
    let mut g4 = h4 + c;
    let carry_out = g4 >> 26;
    g4 &= MASK26;

    let mask = 0u64.wrapping_sub(carry_out); // all-ones iff h >= p
    h0 = (h0 & !mask) | (g0 & mask);
    h1 = (h1 & !mask) | (g1 & mask);
    h2 = (h2 & !mask) | (g2 & mask);
    h3 = (h3 & !mask) | (g3 & mask);
    h4 = (h4 & !mask) | (g4 & mask);

    // Recombine into the low 128 bits (h4's top two bits, positions 128/129, are discarded —
    // exactly the RFC's "128 least significant bits"), then add s mod 2^128 and serialize.
    let h_128 = (h0 as u128)
        | (h1 as u128) << 26
        | (h2 as u128) << 52
        | (h3 as u128) << 78
        | (h4 as u128) << 104;
    let s = u128::from_le_bytes(key[16..32].try_into().unwrap());
    (h_128.wrapping_add(s)).to_le_bytes()
}

/// Append zero bytes to `v` so its length (assumed to have just grown by `len`) becomes a
/// multiple of 16 — RFC 8439 §2.8's `pad16`.
fn pad16_push(v: &mut Vec<u8>, len: usize) {
    let rem = len % 16;
    if rem != 0 {
        v.resize(v.len() + (16 - rem), 0);
    }
}

/// Build the Poly1305 MAC input for the AEAD construction (RFC 8439 §2.8):
/// `aad ‖ pad16(aad) ‖ ct ‖ pad16(ct) ‖ len(aad)_u64le ‖ len(ct)_u64le`.
fn build_mac_data(aad: &[u8], ct: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(aad.len() + ct.len() + 32);
    v.extend_from_slice(aad);
    pad16_push(&mut v, aad.len());
    v.extend_from_slice(ct);
    pad16_push(&mut v, ct.len());
    v.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    v.extend_from_slice(&(ct.len() as u64).to_le_bytes());
    v
}

/// Constant-time byte-slice comparison: accumulates the XOR of every byte pair (no early
/// return), so a mismatch cannot be timed to find where two buffers first differ.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// AEAD_CHACHA20_POLY1305 seal (RFC 8439 §2.8): encrypt `plaintext` with ChaCha20 (block
/// counter starting at 1) and append the 16-byte Poly1305 tag computed over the AAD and
/// ciphertext. Returns `ciphertext ‖ tag`.
pub fn seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let otk = poly1305_key_gen(key, nonce);
    let ct = chacha20_xor(key, 1, nonce, plaintext);
    let mac_data = build_mac_data(aad, &ct);
    let tag = poly1305_mac(&otk, &mac_data);

    let mut out = ct;
    out.extend_from_slice(&tag);
    out
}

/// AEAD_CHACHA20_POLY1305 open (RFC 8439 §2.8): recompute the Poly1305 tag over the received
/// ciphertext and AAD and compare it (constant-time) against the trailing 16 bytes of
/// `ct_and_tag` before decrypting. Returns `None` if the input is shorter than a tag or the tag
/// does not match.
pub fn open(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct_and_tag: &[u8]) -> Option<Vec<u8>> {
    if ct_and_tag.len() < 16 {
        return None;
    }
    let (ct, recv_tag) = ct_and_tag.split_at(ct_and_tag.len() - 16);

    let otk = poly1305_key_gen(key, nonce);
    let mac_data = build_mac_data(aad, ct);
    let expected_tag = poly1305_mac(&otk, &mac_data);

    if !ct_eq(&expected_tag, recv_tag) {
        return None;
    }
    Some(chacha20_xor(key, 1, nonce, ct))
}

#[cfg(test)]
mod tests {
    use super::{chacha20_block, chacha20_xor, open, poly1305_mac, seal};

    /// Format a 16-byte tag as a 32-character lowercase hex string (test-local; `to_hex` in
    /// `sha256` is sized for 32-byte digests).
    fn hex16(bytes: &[u8; 16]) -> alloc::string::String {
        use core::fmt::Write;
        let mut s = alloc::string::String::with_capacity(32);
        for b in bytes {
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    /// RFC 8439 §2.3.2 — ChaCha20 block function test vector: sequential key bytes 00..1f,
    /// nonce 00:00:00:09:00:00:00:4a:00:00:00:00, block counter 1.
    #[test_case]
    fn rfc8439_chacha20_block_vector() {
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = i as u8;
        }
        let nonce: [u8; 12] = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];
        let block = chacha20_block(&key, 1, &nonce);
        let expected: [u8; 64] = [
            0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15, 0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20,
            0x71, 0xc4, 0xc7, 0xd1, 0xf4, 0xc7, 0x33, 0xc0, 0x68, 0x03, 0x04, 0x22, 0xaa, 0x9a,
            0xc3, 0xd4, 0x6c, 0x4e, 0xd2, 0x82, 0x64, 0x46, 0x07, 0x9f, 0xaa, 0x09, 0x14, 0xc2,
            0xd7, 0x05, 0xd9, 0x8b, 0x02, 0xa2, 0xb5, 0x12, 0x9c, 0xd1, 0xde, 0x16, 0x4e, 0xb9,
            0xcb, 0xd0, 0x83, 0xe8, 0xa2, 0x50, 0x3c, 0x4e,
        ];
        assert_eq!(block, expected);
    }

    /// RFC 8439 §2.4.2 — ChaCha20 encryption test vector: the "Ladies and Gentlemen..."
    /// ("sunscreen") plaintext, spanning two blocks, encrypted with initial counter 1.
    #[test_case]
    fn rfc8439_chacha20_cipher_vector() {
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = i as u8;
        }
        let nonce: [u8; 12] = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only \
one tip for the future, sunscreen would be it.";
        let ct = chacha20_xor(&key, 1, &nonce, plaintext);
        let expected: [u8; 114] = [
            0x6e, 0x2e, 0x35, 0x9a, 0x25, 0x68, 0xf9, 0x80, 0x41, 0xba, 0x07, 0x28, 0xdd, 0x0d,
            0x69, 0x81, 0xe9, 0x7e, 0x7a, 0xec, 0x1d, 0x43, 0x60, 0xc2, 0x0a, 0x27, 0xaf, 0xcc,
            0xfd, 0x9f, 0xae, 0x0b, 0xf9, 0x1b, 0x65, 0xc5, 0x52, 0x47, 0x33, 0xab, 0x8f, 0x59,
            0x3d, 0xab, 0xcd, 0x62, 0xb3, 0x57, 0x16, 0x39, 0xd6, 0x24, 0xe6, 0x51, 0x52, 0xab,
            0x8f, 0x53, 0x0c, 0x35, 0x9f, 0x08, 0x61, 0xd8, 0x07, 0xca, 0x0d, 0xbf, 0x50, 0x0d,
            0x6a, 0x61, 0x56, 0xa3, 0x8e, 0x08, 0x8a, 0x22, 0xb6, 0x5e, 0x52, 0xbc, 0x51, 0x4d,
            0x16, 0xcc, 0xf8, 0x06, 0x81, 0x8c, 0xe9, 0x1a, 0xb7, 0x79, 0x37, 0x36, 0x5a, 0xf9,
            0x0b, 0xbf, 0x74, 0xa3, 0x5b, 0xe6, 0xb4, 0x0b, 0x8e, 0xed, 0xf2, 0x78, 0x5e, 0x42,
            0x87, 0x4d,
        ];
        assert_eq!(plaintext.len(), 114);
        assert_eq!(ct, expected.to_vec());
    }

    /// RFC 8439 §2.5.2 — Poly1305 example and test vector: the 32-byte one-time key material
    /// and the "Cryptographic Forum Research Group" message (34 bytes: two full blocks plus a
    /// 2-byte partial last block).
    #[test_case]
    fn rfc8439_poly1305_vector() {
        let key: [u8; 32] = [
            0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5,
            0x06, 0xa8, 0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf,
            0x41, 0x49, 0xf5, 0x1b,
        ];
        let msg = b"Cryptographic Forum Research Group";
        assert_eq!(msg.len(), 34);
        let tag = poly1305_mac(&key, msg);
        assert_eq!(hex16(&tag), "a8061dc1305136c6c22b8baf0c0127a9");
    }

    /// RFC 8439 §2.8.2 — the AEAD_CHACHA20_POLY1305 worked example: given key, nonce
    /// (`070000004041424344454647`), AAD (`50515253c0c1c2c3c4c5c6c7`), and the "sunscreen"
    /// plaintext. `seal` must reproduce the exact published ciphertext and tag; `open` must
    /// recover the plaintext.
    #[test_case]
    fn rfc8439_aead_vector() {
        let key: [u8; 32] = [
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
            0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
            0x9c, 0x9d, 0x9e, 0x9f,
        ];
        let nonce: [u8; 12] = [
            0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        ];
        let aad: [u8; 12] = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only \
one tip for the future, sunscreen would be it.";
        assert_eq!(plaintext.len(), 114);

        let expected_ct: [u8; 114] = [
            0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef,
            0x7e, 0xc2, 0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7,
            0x36, 0xee, 0x62, 0xd6, 0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa,
            0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b, 0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29,
            0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36, 0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77,
            0x8b, 0x8c, 0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58, 0xfa, 0xb3, 0x24, 0xe4,
            0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc, 0x3f, 0xf4,
            0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b,
            0x61, 0x16,
        ];
        let expected_tag: [u8; 16] = [
            0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60,
            0x06, 0x91,
        ];

        let sealed = seal(&key, &nonce, &aad, plaintext);
        assert_eq!(sealed.len(), expected_ct.len() + 16);
        assert_eq!(&sealed[..expected_ct.len()], &expected_ct[..]);
        assert_eq!(&sealed[expected_ct.len()..], &expected_tag[..]);

        let opened = open(&key, &nonce, &aad, &sealed).expect("valid tag must open");
        assert_eq!(opened, plaintext.to_vec());

        // Tamper with the tag: flip one byte -> authentication must fail.
        let mut tampered_tag = sealed.clone();
        let last = tampered_tag.len() - 1;
        tampered_tag[last] ^= 0x01;
        assert!(open(&key, &nonce, &aad, &tampered_tag).is_none());

        // Tamper with the ciphertext: flip one byte -> authentication must fail.
        let mut tampered_ct = sealed.clone();
        tampered_ct[0] ^= 0x01;
        assert!(open(&key, &nonce, &aad, &tampered_ct).is_none());
    }
}
