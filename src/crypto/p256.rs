//! ECDSA signature *verification* on NIST P-256 (secp256r1) over SHA-256 — the
//! signature primitive TLS 1.3 CertificateVerify uses for ECDSA certificates.
//!
//! Verify-only: no signing, no key generation. Because verification touches only
//! *public* values, none of this needs to be constant-time — correctness (not leakage
//! resistance) is what matters, and every malformed input is rejected without panicking.
//!
//! Field arithmetic mod `p = 2^256 − 2^224 + 2^192 + 2^96 − 1` and scalar arithmetic mod the
//! group order `n` share one generic 256-bit Montgomery-multiplication core ([`mont_mul`],
//! CIOS); point arithmetic uses Jacobian coordinates with the `a = −3` doubling. Correctness
//! is pinned by Wycheproof `ecdsa_secp256r1_sha256` known-answer vectors plus a deterministic
//! cross-check against Python `cryptography` (see the tests).

use crate::crypto::sha256::sha256;

/// A 256-bit unsigned integer as four little-endian 64-bit limbs (`limb[0]` least significant).
type U256 = [u64; 4];

const ZERO: U256 = [0, 0, 0, 0];
const ONE: U256 = [1, 0, 0, 0];

/// A modulus together with the two Montgomery constants derived from it:
/// `n0inv = −m^{-1} mod 2^64` and `r2 = 2^512 mod m`.
struct Modulus {
    m: U256,
    n0inv: u64,
    r2: U256,
}

/// Field prime `p = 2^256 − 2^224 + 2^192 + 2^96 − 1`.
const MOD_P: Modulus = Modulus {
    m: [
        0xffffffffffffffff,
        0x00000000ffffffff,
        0x0000000000000000,
        0xffffffff00000001,
    ],
    n0inv: 0x0000000000000001,
    r2: [
        0x0000000000000003,
        0xfffffffbffffffff,
        0xfffffffffffffffe,
        0x00000004fffffffd,
    ],
};

/// Group order `n`.
const MOD_N: Modulus = Modulus {
    m: [
        0xf3b9cac2fc632551,
        0xbce6faada7179e84,
        0xffffffffffffffff,
        0xffffffff00000000,
    ],
    n0inv: 0xccd1c8aaee00bc4f,
    r2: [
        0x83244c95be79eea2,
        0x4699799c49bd6fa6,
        0x2845b2392b6bec59,
        0x66e12d94f3d95620,
    ],
};

/// Curve coefficient `b`.
const CURVE_B: U256 = [
    0x3bce3c3e27d2604b,
    0x651d06b0cc53b0f6,
    0xb3ebbd55769886bc,
    0x5ac635d8aa3a93e7,
];

/// Base point `G` (affine).
const GX: U256 = [
    0xf4a13945d898c296,
    0x77037d812deb33a0,
    0xf8bce6e563a440f2,
    0x6b17d1f2e12c4247,
];
const GY: U256 = [
    0xcbb6406837bf51f5,
    0x2bce33576b315ece,
    0x8ee7eb4a7c0f9e16,
    0x4fe342e2fe1a7f9b,
];

// --- plain 256-bit integer helpers ------------------------------------------------

/// `a + b`, returning the sum mod 2^256 and the carry-out (0 or 1).
fn add256(a: &U256, b: &U256) -> (U256, u64) {
    let mut r = ZERO;
    let mut carry: u128 = 0;
    for j in 0..4 {
        let s = a[j] as u128 + b[j] as u128 + carry;
        r[j] = s as u64;
        carry = s >> 64;
    }
    (r, carry as u64)
}

/// `a − b`, returning the difference mod 2^256 and the borrow-out (1 if `a < b`).
fn sub256(a: &U256, b: &U256) -> (U256, u64) {
    let mut r = ZERO;
    let mut borrow: u128 = 0;
    for j in 0..4 {
        let d = (a[j] as u128)
            .wrapping_sub(b[j] as u128)
            .wrapping_sub(borrow);
        r[j] = d as u64;
        borrow = (d >> 64) & 1;
    }
    (r, borrow as u64)
}

/// `a ≥ b` (unsigned).
fn ge(a: &U256, b: &U256) -> bool {
    for j in (0..4).rev() {
        if a[j] != b[j] {
            return a[j] > b[j];
        }
    }
    true
}

/// `a == 0`.
fn is_zero(a: &U256) -> bool {
    a == &ZERO
}

/// Big-endian 32 bytes → `U256`.
fn be_to_u256(b: &[u8; 32]) -> U256 {
    let rd = |i: usize| u64::from_be_bytes(b[i..i + 8].try_into().unwrap());
    [rd(24), rd(16), rd(8), rd(0)]
}

/// Fully reduce `a < 2^256` modulo `m` by repeated subtraction (a handful of iterations for
/// the near-`2^256` moduli here).
fn reduce(mut a: U256, m: &U256) -> U256 {
    while ge(&a, m) {
        a = sub256(&a, m).0;
    }
    a
}

// --- modular arithmetic (generic over `Modulus`) ----------------------------------

/// `(a + b) mod m`, inputs already `< m`.
fn add_mod(a: &U256, b: &U256, md: &Modulus) -> U256 {
    let (s, carry) = add256(a, b);
    let (r, borrow) = sub256(&s, &md.m);
    if carry == 1 || borrow == 0 {
        r
    } else {
        s
    }
}

/// `(a − b) mod m`, inputs already `< m`.
fn sub_mod(a: &U256, b: &U256, md: &Modulus) -> U256 {
    let (d, borrow) = sub256(a, b);
    if borrow == 1 {
        add256(&d, &md.m).0
    } else {
        d
    }
}

/// `2a mod m`.
fn dbl_mod(a: &U256, md: &Modulus) -> U256 {
    add_mod(a, a, md)
}

/// Montgomery product: `a · b · R^{-1} mod m` with `R = 2^256` (CIOS, four 64-bit words).
/// Inputs `< m`; output fully reduced `< m`.
fn mont_mul(a: &U256, b: &U256, md: &Modulus) -> U256 {
    let m = &md.m;
    let np = md.n0inv;
    let mut t = [0u64; 6];
    for &b_word in b.iter() {
        // t += a * b_word
        let bi = b_word as u128;
        let mut carry: u128 = 0;
        for j in 0..4 {
            let s = t[j] as u128 + (a[j] as u128) * bi + carry;
            t[j] = s as u64;
            carry = s >> 64;
        }
        let s = t[4] as u128 + carry;
        t[4] = s as u64;
        t[5] = (s >> 64) as u64;

        // t += m * (t[0] * n0inv), then shift down one word
        let mm = t[0].wrapping_mul(np) as u128;
        let mut carry = (t[0] as u128 + (m[0] as u128) * mm) >> 64;
        for j in 1..4 {
            let s = t[j] as u128 + (m[j] as u128) * mm + carry;
            t[j - 1] = s as u64;
            carry = s >> 64;
        }
        let s = t[4] as u128 + carry;
        t[3] = s as u64;
        t[4] = t[5] + (s >> 64) as u64;
    }
    // Result is in t[0..4] with a possible high word t[4]; final conditional subtract of m.
    let lo = [t[0], t[1], t[2], t[3]];
    let (r, borrow) = sub256(&lo, m);
    if t[4] != 0 || borrow == 0 {
        r
    } else {
        lo
    }
}

/// Convert to Montgomery form: `a · R mod m`.
fn to_mont(a: &U256, md: &Modulus) -> U256 {
    mont_mul(a, &md.r2, md)
}

/// Convert out of Montgomery form: `a · R^{-1} mod m`.
fn from_mont(a: &U256, md: &Modulus) -> U256 {
    mont_mul(a, &ONE, md)
}

/// Ordinary modular product `(a · b) mod m` (both inputs and output in normal form).
fn mul_mod(a: &U256, b: &U256, md: &Modulus) -> U256 {
    mont_mul(&to_mont(a, md), b, md)
}

/// `a^2 mod m`.
fn sqr_mod(a: &U256, md: &Modulus) -> U256 {
    mul_mod(a, a, md)
}

/// Modular inverse `a^{m-2} mod m` via Fermat (left-to-right square-and-multiply in the
/// Montgomery domain). `a` must be non-zero mod `m`.
fn inv_mod(a: &U256, md: &Modulus) -> U256 {
    let (exp, _) = sub256(&md.m, &[2, 0, 0, 0]); // m − 2
    let base = to_mont(a, md);
    let mut acc = to_mont(&ONE, md); // Montgomery form of 1
    for i in (0..256).rev() {
        acc = mont_mul(&acc, &acc, md);
        if (exp[i / 64] >> (i % 64)) & 1 == 1 {
            acc = mont_mul(&acc, &base, md);
        }
    }
    from_mont(&acc, md)
}

// --- curve points (Jacobian, normal form mod p) -----------------------------------

/// A point in Jacobian coordinates `(X, Y, Z)` (affine `x = X/Z^2`, `y = Y/Z^3`).
/// `Z = 0` denotes the point at infinity.
#[derive(Clone, Copy)]
struct Point {
    x: U256,
    y: U256,
    z: U256,
}

const INFINITY: Point = Point {
    x: ONE,
    y: ONE,
    z: ZERO,
};

fn is_infinity(p: &Point) -> bool {
    is_zero(&p.z)
}

/// Point doubling using the `a = −3` formula (EFD `dbl-2001-b`).
fn point_double(p: &Point) -> Point {
    if is_infinity(p) {
        return INFINITY;
    }
    let md = &MOD_P;
    let delta = sqr_mod(&p.z, md); // Z^2
    let gamma = sqr_mod(&p.y, md); // Y^2
    let beta = mul_mod(&p.x, &gamma, md); // X·Y^2
                                          // alpha = 3·(X − delta)·(X + delta)
    let t = mul_mod(&sub_mod(&p.x, &delta, md), &add_mod(&p.x, &delta, md), md);
    let alpha = add_mod(&dbl_mod(&t, md), &t, md);
    // X3 = alpha^2 − 8·beta
    let eight_beta = dbl_mod(&dbl_mod(&dbl_mod(&beta, md), md), md);
    let x3 = sub_mod(&sqr_mod(&alpha, md), &eight_beta, md);
    // Z3 = (Y + Z)^2 − gamma − delta
    let z3 = sub_mod(
        &sub_mod(&sqr_mod(&add_mod(&p.y, &p.z, md), md), &gamma, md),
        &delta,
        md,
    );
    // Y3 = alpha·(4·beta − X3) − 8·gamma^2
    let four_beta = dbl_mod(&dbl_mod(&beta, md), md);
    let eight_gamma2 = dbl_mod(&dbl_mod(&dbl_mod(&sqr_mod(&gamma, md), md), md), md);
    let y3 = sub_mod(
        &mul_mod(&alpha, &sub_mod(&four_beta, &x3, md), md),
        &eight_gamma2,
        md,
    );
    Point {
        x: x3,
        y: y3,
        z: z3,
    }
}

/// Point addition in Jacobian coordinates (EFD `add-2007-bl`), with the exceptional cases
/// (either operand infinite, `P = Q`, `P = −Q`) handled explicitly.
fn point_add(p: &Point, q: &Point) -> Point {
    if is_infinity(p) {
        return *q;
    }
    if is_infinity(q) {
        return *p;
    }
    let md = &MOD_P;
    let z1z1 = sqr_mod(&p.z, md);
    let z2z2 = sqr_mod(&q.z, md);
    let u1 = mul_mod(&p.x, &z2z2, md);
    let u2 = mul_mod(&q.x, &z1z1, md);
    let s1 = mul_mod(&mul_mod(&p.y, &q.z, md), &z2z2, md);
    let s2 = mul_mod(&mul_mod(&q.y, &p.z, md), &z1z1, md);
    if u1 == u2 {
        if s1 != s2 {
            return INFINITY; // P = −Q
        }
        return point_double(p); // P = Q
    }
    let h = sub_mod(&u2, &u1, md);
    let i = sqr_mod(&dbl_mod(&h, md), md); // (2H)^2
    let j = mul_mod(&h, &i, md);
    let r = dbl_mod(&sub_mod(&s2, &s1, md), md); // 2·(S2 − S1)
    let v = mul_mod(&u1, &i, md);
    // X3 = r^2 − J − 2V
    let x3 = sub_mod(&sub_mod(&sqr_mod(&r, md), &j, md), &dbl_mod(&v, md), md);
    // Y3 = r·(V − X3) − 2·S1·J
    let y3 = sub_mod(
        &mul_mod(&r, &sub_mod(&v, &x3, md), md),
        &dbl_mod(&mul_mod(&s1, &j, md), md),
        md,
    );
    // Z3 = ((Z1 + Z2)^2 − Z1Z1 − Z2Z2)·H
    let z3 = mul_mod(
        &sub_mod(
            &sub_mod(&sqr_mod(&add_mod(&p.z, &q.z, md), md), &z1z1, md),
            &z2z2,
            md,
        ),
        &h,
        md,
    );
    Point {
        x: x3,
        y: y3,
        z: z3,
    }
}

/// `k · P` by left-to-right double-and-add over the 256 bits of `k` (MSB first). Not
/// constant-time — acceptable, as `k` (a verification scalar) is public.
fn scalar_mul(k: &U256, p: &Point) -> Point {
    let mut acc = INFINITY;
    for i in (0..256).rev() {
        acc = point_double(&acc);
        if (k[i / 64] >> (i % 64)) & 1 == 1 {
            acc = point_add(&acc, p);
        }
    }
    acc
}

/// Affine x-coordinate of a Jacobian point (`x = X · Z^{-2} mod p`), or `None` at infinity.
fn affine_x(p: &Point) -> Option<U256> {
    if is_infinity(p) {
        return None;
    }
    let md = &MOD_P;
    let zinv = inv_mod(&p.z, md);
    let zinv2 = sqr_mod(&zinv, md);
    Some(mul_mod(&p.x, &zinv2, md))
}

/// Check the affine point `(x, y)` satisfies `y^2 ≡ x^3 − 3x + b (mod p)`.
fn on_curve(x: &U256, y: &U256) -> bool {
    let md = &MOD_P;
    let y2 = sqr_mod(y, md);
    let x3 = mul_mod(&sqr_mod(x, md), x, md);
    let three_x = add_mod(&dbl_mod(x, md), x, md);
    let rhs = add_mod(&sub_mod(&x3, &three_x, md), &CURVE_B, md);
    y2 == rhs
}

// --- DER signature parsing --------------------------------------------------------

/// Read a DER short-form length at `*i`, advancing the cursor. Long-form / indefinite lengths
/// are rejected (real P-256 ECDSA signatures are always short-form).
fn read_len(der: &[u8], i: &mut usize) -> Option<usize> {
    let b = *der.get(*i)?;
    *i += 1;
    if b < 0x80 {
        Some(b as usize)
    } else {
        None
    }
}

/// Read a DER `INTEGER` at `*i` and return it as a 32-byte big-endian scalar (left-padded).
/// Enforces minimal encoding, rejects negatives and values wider than 32 bytes.
fn read_int(der: &[u8], i: &mut usize) -> Option<[u8; 32]> {
    if *der.get(*i)? != 0x02 {
        return None;
    }
    *i += 1;
    let len = read_len(der, i)?;
    if len == 0 {
        return None;
    }
    let start = *i;
    let end = start.checked_add(len)?;
    if end > der.len() {
        return None;
    }
    let bytes = &der[start..end];
    *i = end;
    // No negative integers (top bit of the leading byte must be clear).
    if bytes[0] & 0x80 != 0 {
        return None;
    }
    // Minimal encoding: a leading 0x00 is allowed only to keep the next byte positive.
    if bytes.len() > 1 && bytes[0] == 0x00 && bytes[1] & 0x80 == 0 {
        return None;
    }
    let val = if bytes[0] == 0x00 { &bytes[1..] } else { bytes };
    if val.len() > 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out[32 - val.len()..].copy_from_slice(val);
    Some(out)
}

/// Parse a DER `SEQUENCE { INTEGER r, INTEGER s }`, returning `(r, s)` as 32-byte big-endian
/// scalars. Returns `None` on any malformed encoding.
fn parse_der_sig(der: &[u8]) -> Option<([u8; 32], [u8; 32])> {
    let mut i = 0usize;
    if *der.get(i)? != 0x30 {
        return None;
    }
    i += 1;
    let seq_len = read_len(der, &mut i)?;
    if i.checked_add(seq_len)? != der.len() {
        return None; // outer length must cover exactly the remaining bytes
    }
    let r = read_int(der, &mut i)?;
    let s = read_int(der, &mut i)?;
    if i != der.len() {
        return None; // trailing garbage inside the SEQUENCE
    }
    Some((r, s))
}

// --- public API -------------------------------------------------------------------

/// Verify an ECDSA-P256 signature `(sig_r, sig_s)` over `SHA256(msg)`.
///
/// `pubkey_uncompressed` is `0x04 ‖ X(32) ‖ Y(32)`; `sig_r`/`sig_s` are the 32-byte
/// big-endian signature scalars. Returns `true` iff the signature is valid. Every malformed
/// input (wrong prefix, off-curve or out-of-range point, `r`/`s` outside `[1, n−1]`) yields
/// `false` without panicking.
pub fn verify(
    pubkey_uncompressed: &[u8; 65],
    msg: &[u8],
    sig_r: &[u8; 32],
    sig_s: &[u8; 32],
) -> bool {
    if pubkey_uncompressed[0] != 0x04 {
        return false;
    }
    let qx = be_to_u256(&pubkey_uncompressed[1..33].try_into().unwrap());
    let qy = be_to_u256(&pubkey_uncompressed[33..65].try_into().unwrap());
    // Coordinates must be reduced (< p) and lie on the curve.
    if ge(&qx, &MOD_P.m) || ge(&qy, &MOD_P.m) || !on_curve(&qx, &qy) {
        return false;
    }

    // r, s ∈ [1, n−1].
    let r = be_to_u256(sig_r);
    let s = be_to_u256(sig_s);
    if is_zero(&r) || ge(&r, &MOD_N.m) || is_zero(&s) || ge(&s, &MOD_N.m) {
        return false;
    }

    // e = leftmost 256 bits of SHA256(msg), reduced mod n.
    let e = reduce(be_to_u256(&sha256(msg)), &MOD_N.m);

    // w = s^{-1} mod n; u1 = e·w; u2 = r·w.
    let w = inv_mod(&s, &MOD_N);
    let u1 = mul_mod(&e, &w, &MOD_N);
    let u2 = mul_mod(&r, &w, &MOD_N);

    // R = u1·G + u2·Q.
    let g = Point {
        x: GX,
        y: GY,
        z: ONE,
    };
    let q = Point {
        x: qx,
        y: qy,
        z: ONE,
    };
    let rr = point_add(&scalar_mul(&u1, &g), &scalar_mul(&u2, &q));

    match affine_x(&rr) {
        None => false, // R = infinity
        Some(xr) => reduce(xr, &MOD_N.m) == r,
    }
}

/// Verify a DER `SEQUENCE { INTEGER r, INTEGER s }` signature (as carried in TLS
/// CertificateVerify) against `pubkey` and `msg`. Malformed DER is rejected without panicking.
pub fn verify_asn1(pubkey: &[u8; 65], msg: &[u8], der_sig: &[u8]) -> bool {
    match parse_der_sig(der_sig) {
        Some((r, s)) => verify(pubkey, msg, &r, &s),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{verify, verify_asn1};
    use alloc::vec::Vec;

    // --- test-local hex decoding helpers ---
    fn hex(s: &str) -> Vec<u8> {
        let c: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        c.chunks(2)
            .map(|p| {
                let hi = (p[0] as char).to_digit(16).unwrap() as u8;
                let lo = (p[1] as char).to_digit(16).unwrap() as u8;
                (hi << 4) | lo
            })
            .collect()
    }
    fn hex65(s: &str) -> [u8; 65] {
        hex(s).as_slice().try_into().unwrap()
    }
    fn hex32(s: &str) -> [u8; 32] {
        hex(s).as_slice().try_into().unwrap()
    }

    // Public keys (uncompressed 0x04‖X‖Y).
    const WP_G0_PK: &str = "0404aaec73635726f213fb8a9e64da3b8632e41495a944d0045b522eba7240fad587d9315798aaa3a5ba01775787ced05eaaf7b4e09fc81d6d1aa546e8365d525d";
    const WP_G1_PK: &str = "042927b10512bae3eddcfe467828128bad2903269919f7086069c8c4df6c732838c7787964eaac00e5921fb1498a60f4606766b3d9685001558d1a974e7341513e";
    const XC_PK: &str = "041ccbe91c075fc7f4f033bfa248db8fccd3565de94bbfb12f3c59ff46c271bf83ce4014c68811f9a21a1fdb2c0e6113e06db7ca93b7404e78dc7ccd5ca89a4ca9";

    // ------------------------------------------------------------------
    // Wycheproof `ecdsa_secp256r1_sha256_test.json` (google/wycheproof,
    // testvectors_v1). VALID vectors MUST verify.
    // ------------------------------------------------------------------

    /// Wycheproof group 0, tcId 1 — "pseudorandom signature", empty message.
    #[test_case]
    fn wycheproof_valid_g0_tc1() {
        let pk = hex65(WP_G0_PK);
        let msg: [u8; 0] = [];
        let sig = hex("3045022100b292a619339f6e567a305c951c0dcbcc42d16e47f219f9e98e76e09d8770b34a02200177e60492c5a8242f76f07bfe3661bde59ec2a17ce5bd2dab2abebdf89a62e2");
        assert!(verify_asn1(&pk, &msg, &sig), "WP g0 tc1 must verify");
    }

    /// Wycheproof group 0, tcId 4 — "pseudorandom signature", 20-byte message.
    #[test_case]
    fn wycheproof_valid_g0_tc4() {
        let pk = hex65(WP_G0_PK);
        let msg = hex("0000000000000000000000000000000000000000");
        let sig = hex("3045022100986e65933ef2ed4ee5aada139f52b70539aaf63f00a91f29c69178490d57fb7102203dafedfb8da6189d372308cbf1489bbbdabf0c0217d1c0ff0f701aaa7a694b9c");
        assert!(verify_asn1(&pk, &msg, &sig), "WP g0 tc4 must verify");
    }

    /// Wycheproof group 1, tcId 7 — "valid", message "123400" (second key).
    #[test_case]
    fn wycheproof_valid_g1_tc7() {
        let pk = hex65(WP_G1_PK);
        let msg = hex("313233343030");
        let sig = hex("304502202ba3a8be6b94d5ec80a6d9d1190a436effe50d85a1eee859b8cc6af9bd5c2e18022100b329f479a2bbd0a5c384ee1493b1f5186a87139cac5df4087c134b49156847db");
        assert!(verify_asn1(&pk, &msg, &sig), "WP g1 tc7 must verify");
    }

    /// Wycheproof group 1 INVALID special-case values (tcId 168/176/171/200) MUST be
    /// rejected: r=0∧s=0, r=1∧s=0, r=0∧s=n (s≥n), r=n−1∧s=0. Same key & message.
    #[test_case]
    fn wycheproof_invalid_special_cases() {
        let pk = hex65(WP_G1_PK);
        let msg = hex("313233343030");
        // tcId 168: r=0, s=0
        assert!(
            !verify_asn1(&pk, &msg, &hex("3006020100020100")),
            "tc168 r=0,s=0"
        );
        // tcId 176: r=1, s=0
        assert!(
            !verify_asn1(&pk, &msg, &hex("3006020101020100")),
            "tc176 r=1,s=0"
        );
        // tcId 171: r=0, s=n  (s ≥ n)
        assert!(
            !verify_asn1(
                &pk,
                &msg,
                &hex("3026020100022100ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551")
            ),
            "tc171 r=0,s=n"
        );
        // tcId 200: r=n−1, s=0
        assert!(
            !verify_asn1(
                &pk,
                &msg,
                &hex("3026022100ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550020100")
            ),
            "tc200 r=n-1,s=0"
        );
    }

    // ------------------------------------------------------------------
    // Cross-check against Python `cryptography` (ec.SECP256R1, deterministic key
    // priv=0x519b…b464). Valid triple accepts; every tamper/edge rejects cleanly.
    // ------------------------------------------------------------------

    const XC_MSG: &str = "426c4f5320502d3235362045434453412063726f73732d636865636b206d657373616765";
    const XC_R: &str = "615dfa33fc55588ccff92179ba698733a0b1b0999c68db72a9b813b52cda5018";
    const XC_S: &str = "ce5bddfdd0d7061f1b56d9d387445d3425767f0b1995d3312855259e5e86969d";
    const XC_SIG_VALID: &str = "30450220615dfa33fc55588ccff92179ba698733a0b1b0999c68db72a9b813b52cda5018022100ce5bddfdd0d7061f1b56d9d387445d3425767f0b1995d3312855259e5e86969d";

    /// Cross-check: valid DER signature accepts (`verify_asn1`).
    #[test_case]
    fn crosscheck_valid_der() {
        let pk = hex65(XC_PK);
        let msg = hex(XC_MSG);
        assert!(verify_asn1(&pk, &msg, &hex(XC_SIG_VALID)));
    }

    /// Cross-check: same signature via the raw-scalar `verify` entry point accepts.
    #[test_case]
    fn crosscheck_valid_raw() {
        let pk = hex65(XC_PK);
        let msg = hex(XC_MSG);
        assert!(verify(&pk, &msg, &hex32(XC_R), &hex32(XC_S)));
    }

    /// Cross-check: flipping one message byte must reject.
    #[test_case]
    fn crosscheck_tampered_msg() {
        let pk = hex65(XC_PK);
        let mut msg = hex(XC_MSG);
        msg[0] ^= 0x01;
        assert!(!verify_asn1(&pk, &msg, &hex(XC_SIG_VALID)));
    }

    /// Cross-check: flipping one signature byte must reject.
    #[test_case]
    fn crosscheck_tampered_sig() {
        let pk = hex65(XC_PK);
        let msg = hex(XC_MSG);
        let tam = hex("30450220615dfa33fc55588ccff92179ba698733a0b1b0999c68db72a9b813b52cda5018022100ce5bddfdd0d7061f1b56d9d387445d3425767f0b1995d3312855259e5e86969c");
        assert!(!verify_asn1(&pk, &msg, &tam));
    }

    /// Cross-check range checks: r=0, s=0, s=n, r=n (valid counterpart) all reject.
    #[test_case]
    fn crosscheck_out_of_range_scalars() {
        let pk = hex65(XC_PK);
        let msg = hex(XC_MSG);
        // r=0, valid s
        assert!(!verify_asn1(&pk, &msg, &hex("3026020100022100ce5bddfdd0d7061f1b56d9d387445d3425767f0b1995d3312855259e5e86969d")), "r=0");
        // valid r, s=0
        assert!(!verify_asn1(&pk, &msg, &hex("30250220615dfa33fc55588ccff92179ba698733a0b1b0999c68db72a9b813b52cda5018020100")), "s=0");
        // valid r, s=n  (s ≥ n)
        assert!(!verify_asn1(&pk, &msg, &hex("30450220615dfa33fc55588ccff92179ba698733a0b1b0999c68db72a9b813b52cda5018022100ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551")), "s=n");
        // r=n, valid s
        assert!(!verify_asn1(&pk, &msg, &hex("3046022100ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551022100ce5bddfdd0d7061f1b56d9d387445d3425767f0b1995d3312855259e5e86969d")), "r=n");
        // Same via raw verify: r=0 and s=0.
        assert!(!verify(&pk, &msg, &[0u8; 32], &hex32(XC_S)), "raw r=0");
        assert!(!verify(&pk, &msg, &hex32(XC_R), &[0u8; 32]), "raw s=0");
    }

    /// Off-curve public key (valid key with one Y byte flipped) must reject, not panic.
    #[test_case]
    fn crosscheck_off_curve_pubkey() {
        let pk = hex65("041ccbe91c075fc7f4f033bfa248db8fccd3565de94bbfb12f3c59ff46c271bf83ce4014c68811f9a21a1fdb2c0e6113e06db7ca93b7404e78dc7ccd5ca89a4ca8");
        let msg = hex(XC_MSG);
        assert!(!verify_asn1(&pk, &msg, &hex(XC_SIG_VALID)));
    }

    /// Wrong 0x04 prefix on an otherwise-valid key must reject.
    #[test_case]
    fn bad_pubkey_prefix() {
        let mut pk = hex65(XC_PK);
        pk[0] = 0x02;
        let msg = hex(XC_MSG);
        assert!(!verify_asn1(&pk, &msg, &hex(XC_SIG_VALID)));
    }

    /// Malformed DER (truncated body, wrong outer tag, empty, single byte, oversized length)
    /// rejects cleanly without panicking.
    #[test_case]
    fn malformed_der_no_panic() {
        let pk = hex65(XC_PK);
        let msg = hex(XC_MSG);
        // truncated
        assert!(!verify_asn1(&pk, &msg, &hex("30450220615dfa33fc55")));
        // wrong outer tag (0x31 SET instead of 0x30 SEQUENCE)
        assert!(!verify_asn1(&pk, &msg, &hex("31450220615dfa33fc55588ccff92179ba698733a0b1b0999c68db72a9b813b52cda5018022100ce5bddfdd0d7061f1b56d9d387445d3425767f0b1995d3312855259e5e86969d")));
        // empty and single-byte
        assert!(!verify_asn1(&pk, &msg, &[]));
        assert!(!verify_asn1(&pk, &msg, &[0x30]));
        // length claims more than available
        assert!(!verify_asn1(&pk, &msg, &hex("30ff0201010201")));
    }
}
