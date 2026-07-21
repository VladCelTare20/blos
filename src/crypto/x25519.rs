//! X25519 (RFC 7748) — Elliptic-Curve Diffie-Hellman over Curve25519, the key-agreement
//! primitive for BlOS's TLS handshake.
//!
//! The field is GF(2^255 − 19), represented with five 51-bit limbs packed in `u64`s (radix
//! 2^51); products accumulate in `u128`. Scalar multiplication is the RFC 7748 §5 Montgomery
//! ladder. Every operation is *constant-time* — the ladder's conditional swaps use an
//! arithmetic mask (`cswap`), inversion is a fixed Fermat addition chain, and no branch or
//! memory index anywhere depends on secret data. Correctness is pinned by the RFC 7748 §5.2
//! and §6.1 known-answer vectors (see the tests).

/// A field element in GF(2^255 − 19): five little-endian limbs of 51 bits each (radix 2^51).
/// Limbs are kept loosely reduced (each `< 2^52` after [`carry`]) between operations.
type Fe = [u64; 5];

/// Low 51 bits — one full limb.
const MASK: u64 = (1u64 << 51) - 1;

/// Propagate carries so every limb fits in 51 bits, folding the overflow above 2^255 back in
/// via the curve's `2^255 ≡ 19` reduction. Accepts wide `u128` accumulators (as produced by
/// [`fmul`]/[`fsq`]) and returns loosely-reduced limbs.
fn carry(mut h: [u128; 5]) -> Fe {
    let m = MASK as u128;
    let c = h[0] >> 51;
    h[1] += c;
    h[0] &= m;
    let c = h[1] >> 51;
    h[2] += c;
    h[1] &= m;
    let c = h[2] >> 51;
    h[3] += c;
    h[2] &= m;
    let c = h[3] >> 51;
    h[4] += c;
    h[3] &= m;
    let c = h[4] >> 51;
    h[0] += 19 * c;
    h[4] &= m;
    let c = h[0] >> 51;
    h[1] += c;
    h[0] &= m;
    [
        h[0] as u64,
        h[1] as u64,
        h[2] as u64,
        h[3] as u64,
        h[4] as u64,
    ]
}

/// Field addition (limb-wise; result stays loosely reduced for the next multiply/square).
fn fadd(f: &Fe, g: &Fe) -> Fe {
    [
        f[0] + g[0],
        f[1] + g[1],
        f[2] + g[2],
        f[3] + g[3],
        f[4] + g[4],
    ]
}

/// Field subtraction `f − g`. A multiple of `2p` (`2^52 − 38` in the low limb, `2^52 − 2` in
/// the rest) is added first so each limb stays non-negative without a data-dependent branch;
/// the value is unchanged mod p and the next multiply re-reduces it.
fn fsub(f: &Fe, g: &Fe) -> Fe {
    [
        (f[0] + ((1u64 << 52) - 38)) - g[0],
        (f[1] + ((1u64 << 52) - 2)) - g[1],
        (f[2] + ((1u64 << 52) - 2)) - g[2],
        (f[3] + ((1u64 << 52) - 2)) - g[3],
        (f[4] + ((1u64 << 52) - 2)) - g[4],
    ]
}

/// Field multiplication mod 2^255 − 19 (schoolbook; terms wrapping past limb 4 are folded in
/// with the `2^255 ≡ 19` factor).
fn fmul(f: &Fe, g: &Fe) -> Fe {
    let (f0, f1, f2, f3, f4) = (
        f[0] as u128,
        f[1] as u128,
        f[2] as u128,
        f[3] as u128,
        f[4] as u128,
    );
    let (g0, g1, g2, g3, g4) = (
        g[0] as u128,
        g[1] as u128,
        g[2] as u128,
        g[3] as u128,
        g[4] as u128,
    );
    let h0 = f0 * g0 + 19 * (f1 * g4 + f2 * g3 + f3 * g2 + f4 * g1);
    let h1 = f0 * g1 + f1 * g0 + 19 * (f2 * g4 + f3 * g3 + f4 * g2);
    let h2 = f0 * g2 + f1 * g1 + f2 * g0 + 19 * (f3 * g4 + f4 * g3);
    let h3 = f0 * g3 + f1 * g2 + f2 * g1 + f3 * g0 + 19 * (f4 * g4);
    let h4 = f0 * g4 + f1 * g3 + f2 * g2 + f3 * g1 + f4 * g0;
    carry([h0, h1, h2, h3, h4])
}

/// Field squaring mod 2^255 − 19 (doubled cross-terms, folded like [`fmul`]).
fn fsq(f: &Fe) -> Fe {
    let (f0, f1, f2, f3, f4) = (
        f[0] as u128,
        f[1] as u128,
        f[2] as u128,
        f[3] as u128,
        f[4] as u128,
    );
    let h0 = f0 * f0 + 38 * (f1 * f4 + f2 * f3);
    let h1 = 2 * f0 * f1 + 19 * (2 * f2 * f4 + f3 * f3);
    let h2 = 2 * f0 * f2 + f1 * f1 + 38 * f3 * f4;
    let h3 = 2 * f0 * f3 + 2 * f1 * f2 + 19 * f4 * f4;
    let h4 = 2 * f0 * f4 + 2 * f1 * f3 + f2 * f2;
    carry([h0, h1, h2, h3, h4])
}

/// Multiply by the Montgomery-ladder constant `a24 = 121665` (RFC 7748 §5).
fn fmul121665(f: &Fe) -> Fe {
    carry(f.map(|x| x as u128 * 121665))
}

/// Constant-time conditional swap: exchange `a` and `b` iff `swap == 1` (must be 0 or 1),
/// using an all-ones/all-zeros mask so control flow never depends on the (secret) bit.
fn cswap(swap: u64, a: &mut Fe, b: &mut Fe) {
    let mask = 0u64.wrapping_sub(swap);
    for (ai, bi) in a.iter_mut().zip(b.iter_mut()) {
        let t = mask & (*ai ^ *bi);
        *ai ^= t;
        *bi ^= t;
    }
}

/// Field inversion `z^(p−2) = z^(2^255 − 21)` via the standard fixed Fermat addition chain
/// (data-independent: 254 squarings + 11 multiplications, no branches).
fn invert(z: &Fe) -> Fe {
    let z1 = *z;
    let z2 = fsq(&z1);
    let z8 = fsq(&fsq(&z2));
    let z9 = fmul(&z8, &z1);
    let z11 = fmul(&z9, &z2);
    let z22 = fsq(&z11);
    let z_5_0 = fmul(&z22, &z9); // 2^5 − 1

    let mut t = fsq(&z_5_0);
    for _ in 0..4 {
        t = fsq(&t);
    }
    let z_10_0 = fmul(&t, &z_5_0); // 2^10 − 1

    let mut t = fsq(&z_10_0);
    for _ in 0..9 {
        t = fsq(&t);
    }
    let z_20_0 = fmul(&t, &z_10_0); // 2^20 − 1

    let mut t = fsq(&z_20_0);
    for _ in 0..19 {
        t = fsq(&t);
    }
    let z_40_0 = fmul(&t, &z_20_0); // 2^40 − 1

    let mut t = fsq(&z_40_0);
    for _ in 0..9 {
        t = fsq(&t);
    }
    let z_50_0 = fmul(&t, &z_10_0); // 2^50 − 1

    let mut t = fsq(&z_50_0);
    for _ in 0..49 {
        t = fsq(&t);
    }
    let z_100_0 = fmul(&t, &z_50_0); // 2^100 − 1

    let mut t = fsq(&z_100_0);
    for _ in 0..99 {
        t = fsq(&t);
    }
    let z_200_0 = fmul(&t, &z_100_0); // 2^200 − 1

    let mut t = fsq(&z_200_0);
    for _ in 0..49 {
        t = fsq(&t);
    }
    let z_250_0 = fmul(&t, &z_50_0); // 2^250 − 1

    let mut t = fsq(&z_250_0);
    for _ in 0..4 {
        t = fsq(&t);
    }
    fmul(&t, &z11) // 2^255 − 21
}

/// Read a 32-byte little-endian u-coordinate into field limbs (RFC 7748 `decodeUCoordinate`).
/// Masking the top limb to 51 bits also clears bit 255, exactly the required high-bit mask.
fn frombytes(u: &[u8; 32]) -> Fe {
    let load = |i: usize| -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&u[i..i + 8]);
        u64::from_le_bytes(b)
    };
    [
        load(0) & MASK,
        (load(6) >> 3) & MASK,
        (load(12) >> 6) & MASK,
        (load(19) >> 1) & MASK,
        (load(24) >> 12) & MASK,
    ]
}

/// Fully reduce mod p and serialize to 32 little-endian bytes (RFC 7748 `encodeUCoordinate`).
/// The reduction subtracts p exactly once when needed, in constant time.
fn tobytes(h: &Fe) -> [u8; 32] {
    // Carry into a canonical five-limb form (each limb < 2^51).
    let mut t = *h;
    let c = t[0] >> 51;
    t[1] += c;
    t[0] &= MASK;
    let c = t[1] >> 51;
    t[2] += c;
    t[1] &= MASK;
    let c = t[2] >> 51;
    t[3] += c;
    t[2] &= MASK;
    let c = t[3] >> 51;
    t[4] += c;
    t[3] &= MASK;
    let c = t[4] >> 51;
    t[0] += 19 * c;
    t[4] &= MASK;
    let c = t[0] >> 51;
    t[1] += c;
    t[0] &= MASK;

    // q = 1 iff t >= p: probe whether adding 19 overflows past 2^255.
    let mut q = (t[0] + 19) >> 51;
    q = (t[1] + q) >> 51;
    q = (t[2] + q) >> 51;
    q = (t[3] + q) >> 51;
    q = (t[4] + q) >> 51;
    t[0] += 19 * q;

    let c = t[0] >> 51;
    t[1] += c;
    t[0] &= MASK;
    let c = t[1] >> 51;
    t[2] += c;
    t[1] &= MASK;
    let c = t[2] >> 51;
    t[3] += c;
    t[2] &= MASK;
    let c = t[3] >> 51;
    t[4] += c;
    t[3] &= MASK;
    t[4] &= MASK; // drop the 2^255 term

    // Regroup the five 51-bit limbs (LSB first) into 32 little-endian bytes. The iteration
    // schedule is fixed by the limb/byte widths, so it is independent of the value.
    let mut out = [0u8; 32];
    let mut acc: u128 = 0;
    let mut bits = 0u32;
    let mut idx = 0usize;
    for &limb in &t {
        acc |= (limb as u128) << bits;
        bits += 51;
        while bits >= 8 && idx < 32 {
            out[idx] = (acc & 0xff) as u8;
            acc >>= 8;
            bits -= 8;
            idx += 1;
        }
    }
    if idx < 32 {
        out[idx] = (acc & 0xff) as u8;
    }
    out
}

/// Clamp a scalar per RFC 7748 `decodeScalar25519`: clear the three low bits, clear bit 255,
/// set bit 254.
fn clamp(scalar: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    k
}

/// The X25519 function (RFC 7748 §5): multiply the Montgomery `point` (a u-coordinate) by
/// `scalar`, returning the resulting u-coordinate as 32 little-endian bytes.
pub fn scalarmult(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32] {
    let k = clamp(scalar);
    let x1 = frombytes(point);

    let mut x2: Fe = [1, 0, 0, 0, 0];
    let mut z2: Fe = [0, 0, 0, 0, 0];
    let mut x3: Fe = x1;
    let mut z3: Fe = [1, 0, 0, 0, 0];
    let mut swap = 0u64;

    // 255 ladder steps, from bit 254 down to bit 0.
    for t in (0..=254).rev() {
        let kt = ((k[t >> 3] >> (t & 7)) & 1) as u64;
        swap ^= kt;
        cswap(swap, &mut x2, &mut x3);
        cswap(swap, &mut z2, &mut z3);
        swap = kt;

        let a = fadd(&x2, &z2);
        let aa = fsq(&a);
        let b = fsub(&x2, &z2);
        let bb = fsq(&b);
        let e = fsub(&aa, &bb);
        let c = fadd(&x3, &z3);
        let d = fsub(&x3, &z3);
        let da = fmul(&d, &a);
        let cb = fmul(&c, &b);
        x3 = fsq(&fadd(&da, &cb));
        z3 = fmul(&x1, &fsq(&fsub(&da, &cb)));
        x2 = fmul(&aa, &bb);
        z2 = fmul(&e, &fadd(&aa, &fmul121665(&e)));
    }
    cswap(swap, &mut x2, &mut x3);
    cswap(swap, &mut z2, &mut z3);

    tobytes(&fmul(&x2, &invert(&z2)))
}

/// `scalarmult(scalar, 9)` — multiply the Curve25519 basepoint (u = 9) by `scalar`, i.e.
/// derive a public key from a private scalar.
pub fn base(scalar: &[u8; 32]) -> [u8; 32] {
    const U9: [u8; 32] = {
        let mut u = [0u8; 32];
        u[0] = 9;
        u
    };
    scalarmult(scalar, &U9)
}

#[cfg(test)]
mod tests {
    use super::{base, scalarmult};
    use crate::crypto::to_hex;

    /// Parse a 64-char hex string into a `[u8; 32]` (test-only helper).
    fn hex32(s: &str) -> [u8; 32] {
        fn nib(c: u8) -> u8 {
            match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => panic!("bad hex"),
            }
        }
        let b = s.as_bytes();
        assert_eq!(b.len(), 64, "hex32 needs 64 chars");
        let mut out = [0u8; 32];
        for (i, o) in out.iter_mut().enumerate() {
            *o = (nib(b[2 * i]) << 4) | nib(b[2 * i + 1]);
        }
        out
    }

    /// RFC 7748 §5.2 — first single-scalarmult test vector.
    #[test_case]
    fn rfc7748_scalarmult_vector1() {
        let k = hex32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u = hex32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        let out = scalarmult(&k, &u);
        assert_eq!(
            to_hex(&out),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
        );
    }

    /// RFC 7748 §5.2 — second single-scalarmult test vector.
    #[test_case]
    fn rfc7748_scalarmult_vector2() {
        let k = hex32("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
        let u = hex32("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
        let out = scalarmult(&k, &u);
        assert_eq!(
            to_hex(&out),
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"
        );
    }

    /// RFC 7748 §5.2 — iterated test. Start k = u = base(9); after 1 and 1000 iterations of
    /// `(k, u) <- (scalarmult(k, u), k)` the u-coordinate matches the RFC's published values.
    /// (The 1,000,000-iteration case is omitted: correct but far too slow for a boot-time KAT.)
    #[test_case]
    fn rfc7748_iterated() {
        let mut k = [0u8; 32];
        k[0] = 9;
        let mut u = k;
        for i in 1..=1000 {
            let r = scalarmult(&k, &u);
            u = k;
            k = r;
            if i == 1 {
                assert_eq!(
                    to_hex(&k),
                    "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079",
                    "after 1 iteration"
                );
            }
        }
        assert_eq!(
            to_hex(&k),
            "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51",
            "after 1000 iterations"
        );
    }

    /// RFC 7748 §6.1 — Diffie-Hellman: derive Alice's and Bob's public keys from their private
    /// keys via `base`, then confirm both sides compute the same shared secret.
    #[test_case]
    fn rfc7748_diffie_hellman() {
        let a_priv = hex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let b_priv = hex32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");

        let a_pub = base(&a_priv);
        let b_pub = base(&b_priv);
        assert_eq!(
            to_hex(&a_pub),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
        assert_eq!(
            to_hex(&b_pub),
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        );

        let shared_a = scalarmult(&a_priv, &b_pub);
        let shared_b = scalarmult(&b_priv, &a_pub);
        assert_eq!(shared_a, shared_b, "both parties derive the same secret");
        assert_eq!(
            to_hex(&shared_a),
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        );
    }
}
