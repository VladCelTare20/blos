//! AES-128-GCM AEAD (FIPS-197 + NIST SP 800-38D) — portable **software** implementation, used by
//! BlOS's TLS 1.3 record layer for the `TLS_AES_128_GCM_SHA256` cipher suite. GCM combines
//! counter-mode AES encryption (GCTR) with a GHASH universal hash over GF(2^128) to produce a
//! single authenticated cipher. Correctness is pinned by the FIPS-197 block vector and the
//! McGrew–Viega / NIST GCM known-answer vectors, every one cross-checked against an independent
//! reference (pyca/cryptography `AESGCM`).
//!
//! **Scope:** this is the portable path that runs on any x86_64 (the CI QEMU is `qemu64`, with no
//! AES-NI). The AES-NI + PCLMULQDQ hardware fast path is deferred to Phase 4; [`seal`]/[`open`]
//! expose a clean seam ([`aes128_encrypt_block`] and [`ghash`] are the two hot primitives) so a
//! hardware backend can be slotted in behind the same signatures without touching the GCM glue.
//!
//! **Cache-timing caveat:** [`SBOX`] is a 256-byte table and GHASH uses data-independent shifts,
//! but table lookups indexed by secret bytes leak through the data cache. A constant-time /
//! bitsliced AES S-box (and a Karatsuba/`clmul` GHASH) is a Phase-4 hardening item; Phase 1's bar
//! is byte-exact correctness against the NIST vectors.

use alloc::vec::Vec;

/// The AES S-box (FIPS-197 §5.1.1): the fixed 256-byte substitution table (multiplicative inverse
/// in GF(2^8) followed by the affine transform). Used by SubBytes and the key schedule.
#[rustfmt::skip]
const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

/// Round constants (FIPS-197 §5.2): `Rcon[i]` high byte for key-schedule words `i = 1..=10`
/// (`x^(i-1)` in GF(2^8)). Index 0 is a placeholder; only `RCON[1..=10]` are used for AES-128.
const RCON: [u8; 11] = [
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36,
];

/// `xtime`: multiply by `x` (the polynomial `0x02`) in GF(2^8) with the AES reduction polynomial
/// `0x11b` — a left shift, conditionally reduced by `0x1b` when the high bit was set.
#[inline]
fn xtime(b: u8) -> u8 {
    let shifted = b << 1;
    if b & 0x80 != 0 {
        shifted ^ 0x1b
    } else {
        shifted
    }
}

/// AES-128 key expansion (FIPS-197 §5.2): expand the 16-byte cipher key into 11 round keys. Each
/// round key is stored column-major (`byte index = row + 4*col`), matching the state layout so
/// AddRoundKey is a plain XOR.
fn key_expansion(key: &[u8; 16]) -> [[u8; 16]; 11] {
    // 44 32-bit words; each word is 4 bytes serialized big-endian (a column of a round key).
    let mut w = [0u32; 44];
    for (i, chunk) in key.as_chunks::<4>().0.iter().enumerate() {
        w[i] = u32::from_be_bytes(*chunk);
    }
    for i in 4..44 {
        let mut temp = w[i - 1];
        if i % 4 == 0 {
            // RotWord (rotate the 4 bytes left by one = rotate_left(8) on the big-endian word),
            // SubWord (S-box each byte), then XOR the round constant into the high byte.
            temp = sub_word(temp.rotate_left(8)) ^ ((RCON[i / 4] as u32) << 24);
        }
        w[i] = w[i - 4] ^ temp;
    }

    let mut round_keys = [[0u8; 16]; 11];
    for (r, rk) in round_keys.iter_mut().enumerate() {
        for c in 0..4 {
            rk[4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c].to_be_bytes());
        }
    }
    round_keys
}

/// Apply the S-box to each of the four bytes of a key-schedule word (FIPS-197 SubWord).
#[inline]
fn sub_word(word: u32) -> u32 {
    let b = word.to_be_bytes();
    u32::from_be_bytes([
        SBOX[b[0] as usize],
        SBOX[b[1] as usize],
        SBOX[b[2] as usize],
        SBOX[b[3] as usize],
    ])
}

/// SubBytes (FIPS-197 §5.1.1): substitute every state byte through the S-box.
#[inline]
fn sub_bytes(state: &mut [u8; 16]) {
    for b in state.iter_mut() {
        *b = SBOX[*b as usize];
    }
}

/// ShiftRows (FIPS-197 §5.1.2): cyclically shift row `r` of the column-major state left by `r`.
#[inline]
fn shift_rows(state: &mut [u8; 16]) {
    let s = *state;
    for r in 1..4 {
        for c in 0..4 {
            state[r + 4 * c] = s[r + 4 * ((c + r) % 4)];
        }
    }
}

/// MixColumns (FIPS-197 §5.1.3): mix each column by the fixed GF(2^8) matrix `[2 3 1 1]`.
#[inline]
fn mix_columns(state: &mut [u8; 16]) {
    for c in 0..4 {
        let i = 4 * c;
        let (s0, s1, s2, s3) = (state[i], state[i + 1], state[i + 2], state[i + 3]);
        state[i] = xtime(s0) ^ (xtime(s1) ^ s1) ^ s2 ^ s3;
        state[i + 1] = s0 ^ xtime(s1) ^ (xtime(s2) ^ s2) ^ s3;
        state[i + 2] = s0 ^ s1 ^ xtime(s2) ^ (xtime(s3) ^ s3);
        state[i + 3] = (xtime(s0) ^ s0) ^ s1 ^ s2 ^ xtime(s3);
    }
}

/// AddRoundKey (FIPS-197 §5.1.4): XOR the round key into the state.
#[inline]
fn add_round_key(state: &mut [u8; 16], rk: &[u8; 16]) {
    for (s, k) in state.iter_mut().zip(rk.iter()) {
        *s ^= k;
    }
}

/// Encrypt one 16-byte block under the expanded round keys (FIPS-197 §5.1): initial AddRoundKey,
/// nine full rounds (SubBytes → ShiftRows → MixColumns → AddRoundKey), then a final round without
/// MixColumns. This and [`ghash`] are the seam a Phase-4 AES-NI backend would replace.
fn aes128_encrypt_block(round_keys: &[[u8; 16]; 11], block: &[u8; 16]) -> [u8; 16] {
    let mut state = *block;
    add_round_key(&mut state, &round_keys[0]);
    for rk in &round_keys[1..10] {
        sub_bytes(&mut state);
        shift_rows(&mut state);
        mix_columns(&mut state);
        add_round_key(&mut state, rk);
    }
    sub_bytes(&mut state);
    shift_rows(&mut state);
    add_round_key(&mut state, &round_keys[10]);
    state
}

/// Multiply two elements of GF(2^128) in GHASH's bit-reflected convention (NIST SP 800-38D §6.3):
/// bit 0 of each byte is the most-significant polynomial coefficient, so the product shifts `V`
/// *right* one bit per step and reduces by `R = 0xe1‖0^120` (the reversed reduction polynomial
/// `x^128 + x^7 + x^2 + x + 1`) whenever the shifted-out low bit was set.
fn gf_mul(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
    let mut z = [0u8; 16];
    let mut v = *y;
    for i in 0..128 {
        // Bits of X are consumed most-significant-first: byte i/8, mask 0x80 >> (i mod 8).
        if x[i >> 3] & (0x80u8 >> (i & 7)) != 0 {
            for (zi, vi) in z.iter_mut().zip(v.iter()) {
                *zi ^= vi;
            }
        }
        // Shift V right by one bit (V[0] is the most-significant byte), then fold in R if the bit
        // that fell off the bottom was set.
        let lsb = v[15] & 1;
        let mut carry = 0u8;
        for byte in v.iter_mut() {
            let next = *byte & 1;
            *byte = (*byte >> 1) | (carry << 7);
            carry = next;
        }
        if lsb == 1 {
            v[0] ^= 0xe1;
        }
    }
    z
}

/// GHASH (NIST SP 800-38D §6.4): fold each 16-byte block of `data` into the accumulator as
/// `Y ← (Y XOR X_i) · H`. `data` must already be a multiple of 16 bytes (the caller pads).
fn ghash(h: &[u8; 16], data: &[u8]) -> [u8; 16] {
    let mut y = [0u8; 16];
    for block in data.as_chunks::<16>().0 {
        for (yi, bi) in y.iter_mut().zip(block.iter()) {
            *yi ^= bi;
        }
        y = gf_mul(&y, h);
    }
    y
}

/// `inc32` (NIST SP 800-38D §6.2): increment the low 32 bits of the counter block modulo 2^32,
/// leaving the high 96 bits (the fixed nonce field) untouched.
#[inline]
fn inc32(counter: &mut [u8; 16]) {
    let n = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]]);
    counter[12..16].copy_from_slice(&n.wrapping_add(1).to_be_bytes());
}

/// GCTR (NIST SP 800-38D §6.5): counter-mode keystream starting from initial counter block `icb`,
/// XORed into `data`. `inc32` advances the counter per block; the trailing partial block uses a
/// truncated keystream. XOR is its own inverse, so this both encrypts and decrypts.
fn gctr(round_keys: &[[u8; 16]; 11], icb: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut counter = *icb;
    for block in data.chunks(16) {
        let keystream = aes128_encrypt_block(round_keys, &counter);
        out.extend(block.iter().zip(keystream.iter()).map(|(b, k)| b ^ k));
        inc32(&mut counter);
    }
    out
}

/// Append zero bytes so `v`'s length becomes a multiple of 16 — SP 800-38D's `0^v` / `0^u`
/// padding of the AAD and ciphertext regions of the GHASH input.
fn pad0(v: &mut Vec<u8>) {
    let rem = v.len() % 16;
    if rem != 0 {
        v.resize(v.len() + (16 - rem), 0);
    }
}

/// Build the GHASH input block sequence (NIST SP 800-38D §7.1 step 5):
/// `aad ‖ 0^v ‖ ct ‖ 0^u ‖ [len(aad)_bits]_64 ‖ [len(ct)_bits]_64` (lengths big-endian u64).
fn ghash_input(aad: &[u8], ct: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(aad.len() + ct.len() + 48);
    v.extend_from_slice(aad);
    pad0(&mut v);
    v.extend_from_slice(ct);
    pad0(&mut v);
    v.extend_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    v.extend_from_slice(&((ct.len() as u64) * 8).to_be_bytes());
    v
}

/// Derive the shared GCM quantities for a key/nonce: the expanded round keys, the hash subkey
/// `H = AES_K(0^128)`, and the pre-counter block `J0 = nonce ‖ 0x00000001` (96-bit-IV case only).
fn setup(key: &[u8; 16], nonce: &[u8; 12]) -> ([[u8; 16]; 11], [u8; 16], [u8; 16]) {
    let round_keys = key_expansion(key);
    let h = aes128_encrypt_block(&round_keys, &[0u8; 16]);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    (round_keys, h, j0)
}

/// Constant-time byte-slice comparison: accumulate the XOR of every byte pair with no early
/// return, so a forged tag cannot be distinguished by how far it matched.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// AES-128-GCM authenticated encryption (NIST SP 800-38D §7.1), 96-bit-IV case. Encrypts
/// `plaintext` under `key`/`nonce`, authenticating `aad` and the ciphertext, and returns
/// `ciphertext ‖ 16-byte tag`. The tag is `GCTR(J0, GHASH(...)) = AES_K(J0) XOR S`.
pub fn seal(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let (round_keys, h, j0) = setup(key, nonce);

    let mut icb = j0;
    inc32(&mut icb); // ciphertext counter starts at J0 + 1
    let ct = gctr(&round_keys, &icb, plaintext);

    let s = ghash(&h, &ghash_input(aad, &ct));
    let tag = gctr(&round_keys, &j0, &s);

    let mut out = ct;
    out.extend_from_slice(&tag);
    out
}

/// AES-128-GCM authenticated decryption (NIST SP 800-38D §7.2), 96-bit-IV case. Recomputes the
/// tag over `aad` and the received ciphertext and compares it (constant-time) against the trailing
/// 16 bytes before decrypting. Returns `None` on a short input (fewer than 16 bytes) or a tag
/// mismatch — no plaintext is revealed unless authentication succeeds.
pub fn open(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], ct_and_tag: &[u8]) -> Option<Vec<u8>> {
    if ct_and_tag.len() < 16 {
        return None;
    }
    let (ct, recv_tag) = ct_and_tag.split_at(ct_and_tag.len() - 16);

    let (round_keys, h, j0) = setup(key, nonce);
    let s = ghash(&h, &ghash_input(aad, ct));
    let expected_tag = gctr(&round_keys, &j0, &s);

    if !ct_eq(&expected_tag, recv_tag) {
        return None;
    }

    let mut icb = j0;
    inc32(&mut icb);
    Some(gctr(&round_keys, &icb, ct))
}

#[cfg(test)]
mod tests {
    use super::{aes128_encrypt_block, key_expansion, open, seal};

    /// Format a 16-byte value as a 32-character lowercase hex string (test-local; the shared
    /// `to_hex` in `sha256` is sized for 32-byte digests).
    fn hex16(bytes: &[u8; 16]) -> alloc::string::String {
        use core::fmt::Write;
        let mut s = alloc::string::String::with_capacity(32);
        for b in bytes {
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    /// FIPS-197 Appendix B / C.1 — the canonical AES-128 single-block known-answer vector.
    #[test_case]
    fn fips197_aes128_block_vector() {
        let key: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let pt: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let rk = key_expansion(&key);
        let ct = aes128_encrypt_block(&rk, &pt);
        assert_eq!(hex16(&ct), "69c4e0d86a7b0430d8cdb78070b4c55a");
    }

    /// GCM spec (McGrew–Viega) Appendix B Test Case 1: all-zero key/IV, empty AAD, empty
    /// plaintext — the tag-only sanity anchor. Confirmed against pyca/cryptography AESGCM.
    #[test_case]
    fn gcm_tc1_all_zero_empty() {
        let sealed = seal(&[0u8; 16], &[0u8; 12], &[], &[]);
        assert_eq!(sealed.len(), 16);
        let tag: [u8; 16] = sealed.as_slice().try_into().unwrap();
        assert_eq!(hex16(&tag), "58e2fccefa7e3061367f1d57a4e7455a");
        assert_eq!(
            open(&[0u8; 16], &[0u8; 12], &[], &sealed),
            Some(alloc::vec![])
        );
    }

    /// GCM spec Appendix B Test Case 2: all-zero key/IV, empty AAD, a single 16-byte all-zero
    /// plaintext block. Confirmed against pyca/cryptography AESGCM.
    #[test_case]
    fn gcm_tc2_single_block() {
        let pt = [0u8; 16];
        let sealed = seal(&[0u8; 16], &[0u8; 12], &[], &pt);
        assert_eq!(&sealed[..16], &hex("0388dace60b6a392f328c2b971b2fe78")[..]);
        assert_eq!(&sealed[16..], &hex("ab6e47d42cec13bdf53a67b21257bddf")[..]);
        let opened = open(&[0u8; 16], &[0u8; 12], &[], &sealed).expect("valid tag");
        assert_eq!(opened, pt.to_vec());
    }

    /// GCM spec Appendix B Test Case 4: 60-byte plaintext with 20-byte AAD — the non-empty
    /// AAD + non-empty plaintext workhorse. Ciphertext + tag confirmed against pyca AESGCM.
    #[test_case]
    fn gcm_tc4_aad_and_plaintext() {
        let key = hex_arr16("feffe9928665731c6d6a8f9467308308");
        let iv = hex_arr12("cafebabefacedbaddecaf888");
        let pt = hex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c959568095\
             32fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let aad = hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        assert_eq!(pt.len(), 60);
        assert_eq!(aad.len(), 20);
        let expected_ct = hex(
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b254669\
             31c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
        );
        let expected_tag = hex("5bc94fbc3221a5db94fae95ae7121a47");

        let sealed = seal(&key, &iv, &aad, &pt);
        assert_eq!(&sealed[..pt.len()], &expected_ct[..]);
        assert_eq!(&sealed[pt.len()..], &expected_tag[..]);

        let opened = open(&key, &iv, &aad, &sealed).expect("valid tag must open");
        assert_eq!(opened, pt);

        // Tamper the tag byte -> reject.
        let mut bad_tag = sealed.clone();
        let last = bad_tag.len() - 1;
        bad_tag[last] ^= 0x01;
        assert!(open(&key, &iv, &aad, &bad_tag).is_none());

        // Tamper a ciphertext byte -> reject.
        let mut bad_ct = sealed.clone();
        bad_ct[0] ^= 0x01;
        assert!(open(&key, &iv, &aad, &bad_ct).is_none());

        // Wrong AAD -> reject.
        let mut bad_aad = aad.clone();
        bad_aad[0] ^= 0x01;
        assert!(open(&key, &iv, &bad_aad, &sealed).is_none());
    }

    /// AAD-only shape (non-empty AAD, empty plaintext) — TLS 1.3 authenticates its record header
    /// this way. Tag confirmed against pyca/cryptography AESGCM.
    #[test_case]
    fn gcm_aad_only_empty_plaintext() {
        let key = hex_arr16("00112233445566778899aabbccddeeff");
        let iv = hex_arr12("101112131415161718191a1b");
        let aad = hex("1703030000");
        let sealed = seal(&key, &iv, &aad, &[]);
        assert_eq!(sealed.len(), 16); // ciphertext empty, only the tag
        assert_eq!(&sealed[..], &hex("d5cc1209bd706846de993a760e503779")[..]);
        assert_eq!(open(&key, &iv, &aad, &sealed), Some(alloc::vec![]));
    }

    /// Short input (fewer than the 16 tag bytes) must return None, never panic.
    #[test_case]
    fn gcm_short_input_rejected() {
        assert!(open(&[0u8; 16], &[0u8; 12], &[], &[]).is_none());
        assert!(open(&[0u8; 16], &[0u8; 12], &[], &[0u8; 15]).is_none());
    }

    // --- test-local hex decoding helpers ---

    fn hex(s: &str) -> alloc::vec::Vec<u8> {
        let cleaned: alloc::vec::Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        cleaned
            .chunks(2)
            .map(|pair| {
                let hi = (pair[0] as char).to_digit(16).unwrap() as u8;
                let lo = (pair[1] as char).to_digit(16).unwrap() as u8;
                (hi << 4) | lo
            })
            .collect()
    }

    fn hex_arr16(s: &str) -> [u8; 16] {
        hex(s).as_slice().try_into().unwrap()
    }

    fn hex_arr12(s: &str) -> [u8; 12] {
        hex(s).as_slice().try_into().unwrap()
    }
}
