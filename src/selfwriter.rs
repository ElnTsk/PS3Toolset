// Native SELF/NPDRM writer — direct port of scetool's sce.cpp / self.cpp / np.cpp /
// ec.cpp / bn.cpp so the Eboot Resigner emits a real encrypted HEN EBOOT, not a
// debug fSELF. All big-number code operates on fixed 21-byte big-endian buffers,
// exactly like Segher's bn/ec reference implementation.

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use sha1::{Digest, Sha1};
use std::fs;
use std::io;
use std::path::Path;

const INV256: [u8; 0x80] = [
    0x01, 0xab, 0xcd, 0xb7, 0x39, 0xa3, 0xc5, 0xef, 0xf1, 0x1b, 0x3d, 0xa7, 0x29, 0x13, 0x35, 0xdf,
    0xe1, 0x8b, 0xad, 0x97, 0x19, 0x83, 0xa5, 0xcf, 0xd1, 0xfb, 0x1d, 0x87, 0x09, 0xf3, 0x15, 0xbf,
    0xc1, 0x6b, 0x8d, 0x77, 0xf9, 0x63, 0x85, 0xaf, 0xb1, 0xdb, 0xfd, 0x67, 0xe9, 0xd3, 0xf5, 0x9f,
    0xa1, 0x4b, 0x6d, 0x57, 0xd9, 0x43, 0x65, 0x8f, 0x91, 0xbb, 0xdd, 0x47, 0xc9, 0xb3, 0xd5, 0x7f,
    0x81, 0x2b, 0x4d, 0x37, 0xb9, 0x23, 0x45, 0x6f, 0x71, 0x9b, 0xbd, 0x27, 0xa9, 0x93, 0xb5, 0x5f,
    0x61, 0x0b, 0x2d, 0x17, 0x99, 0x03, 0x25, 0x4f, 0x51, 0x7b, 0x9d, 0x07, 0x89, 0x73, 0x95, 0x3f,
    0x41, 0xeb, 0x0d, 0xf7, 0x79, 0xe3, 0x05, 0x2f, 0x31, 0x5b, 0x7d, 0xe7, 0x69, 0x53, 0x75, 0x1f,
    0x21, 0xcb, 0xed, 0xd7, 0x59, 0xc3, 0xe5, 0x0f, 0x11, 0x3b, 0x5d, 0xc7, 0x49, 0x33, 0x55, 0xff,
];

fn bn_compare(a: &[u8], b: &[u8], n: usize) -> i32 {
    for i in 0..n {
        if a[i] < b[i] { return -1; }
        if a[i] > b[i] { return 1; }
    }
    0
}

fn bn_add_1(d: &mut [u8], a: &[u8], b: &[u8], n: usize) -> u8 {
    let mut t = [0u8; 24];
    let mut c = 0u16;
    for i in (0..n).rev() {
        let dig = a[i] as u16 + b[i] as u16 + c;
        c = dig >> 8;
        t[i] = dig as u8;
    }
    d[..n].copy_from_slice(&t[..n]);
    c as u8
}

fn bn_sub_1(d: &mut [u8], a: &[u8], b: &[u8], n: usize) -> u8 {
    let mut t = [0u8; 24];
    let mut c = 1u16;
    for i in (0..n).rev() {
        let dig = a[i] as u16 + 255 - b[i] as u16 + c;
        c = dig >> 8;
        t[i] = dig as u8;
    }
    d[..n].copy_from_slice(&t[..n]);
    (1 - c) as u8
}

fn bn_reduce(d: &mut [u8], nn: &[u8], n: usize) {
    if bn_compare(d, nn, n) >= 0 {
        let mut t = [0u8; 24];
        bn_sub_1(&mut t, d, nn, n);
        d[..n].copy_from_slice(&t[..n]);
    }
}

fn bn_add(d: &mut [u8], a: &[u8], b: &[u8], nn: &[u8], n: usize) {
    let mut t = [0u8; 24];
    if bn_add_1(&mut t, a, b, n) != 0 {
        let mut u = [0u8; 24];
        bn_sub_1(&mut u, &t, nn, n);
        t = u;
    }
    bn_reduce(&mut t, nn, n);
    d[..n].copy_from_slice(&t[..n]);
}

fn bn_sub(d: &mut [u8], a: &[u8], b: &[u8], nn: &[u8], n: usize) {
    let mut t = [0u8; 24];
    if bn_sub_1(&mut t, a, b, n) != 0 {
        let mut u = [0u8; 24];
        bn_add_1(&mut u, &t, nn, n);
        t = u;
    }
    d[..n].copy_from_slice(&t[..n]);
}

fn bn_mon_muladd_dig(d: &mut [u8], a: &[u8], b: u8, nn: &[u8], n: usize) {
    let mut t = [0u8; 24];
    let z = (0u8)
        .wrapping_sub(d[n - 1].wrapping_add(a[n - 1].wrapping_mul(b)))
        .wrapping_mul(INV256[(nn[n - 1] / 2) as usize]);

    let mut dig = d[n - 1] as u32 + (a[n - 1] as u32) * (b as u32) + (nn[n - 1] as u32) * (z as u32);
    dig >>= 8;

    for i in (0..n - 1).rev() {
        dig += d[i] as u32 + (a[i] as u32) * (b as u32) + (nn[i] as u32) * (z as u32);
        t[i + 1] = dig as u8;
        dig >>= 8;
    }

    t[0] = dig as u8;
    dig >>= 8;

    if dig != 0 {
        let mut u = [0u8; 24];
        bn_sub_1(&mut u, &t, nn, n);
        t = u;
    }
    bn_reduce(&mut t, nn, n);
    d[..n].copy_from_slice(&t[..n]);
}

fn bn_mon_mul(d: &mut [u8], a: &[u8], b: &[u8], nn: &[u8], n: usize) {
    let mut t = [0u8; 24];
    for i in (0..n).rev() {
        bn_mon_muladd_dig(&mut t, a, b[i], nn, n);
    }
    d[..n].copy_from_slice(&t[..n]);
}

fn bn_to_mon(d: &mut [u8], nn: &[u8], n: usize) {
    let mut t = [0u8; 24];
    t[..n].copy_from_slice(&d[..n]);
    for _ in 0..8 * n {
        let s = t;
        bn_add(&mut t, &s, &s, nn, n);
    }
    d[..n].copy_from_slice(&t[..n]);
}

fn bn_from_mon(d: &mut [u8], nn: &[u8], n: usize) {
    let mut one = [0u8; 24];
    one[n - 1] = 1;
    let mut a = [0u8; 24];
    a[..n].copy_from_slice(&d[..n]);
    let mut r = [0u8; 24];
    bn_mon_mul(&mut r, &a, &one, nn, n);
    d[..n].copy_from_slice(&r[..n]);
}

fn bn_mon_exp(d: &mut [u8], a: &[u8], nn: &[u8], n: usize, e: &[u8], en: usize) {
    let mut base = [0u8; 24];
    base[n - 1] = 1;
    bn_to_mon(&mut base, nn, n);
    for i in 0..en {
        let mut mask = 0x80u8;
        while mask != 0 {
            let mut t = [0u8; 24];
            let b = base;
            bn_mon_mul(&mut t, &b, &b, nn, n);
            if e[i] & mask != 0 {
                bn_mon_mul(&mut base, &t, a, nn, n);
            } else {
                base = t;
            }
            mask >>= 1;
        }
    }
    d[..n].copy_from_slice(&base[..n]);
}

fn bn_mon_inv(d: &mut [u8], a: &[u8], nn: &[u8], n: usize) {
    let mut s = [0u8; 24];
    s[n - 1] = 2;
    let mut t = [0u8; 24];
    bn_sub_1(&mut t, nn, &s, n);
    bn_mon_exp(d, a, nn, n, &t, n);
}

// ---------------------------------------------------------------- elliptic curve
// Direct port of Segher's ec.c as used by scetool. Field elements are 20-byte
// big-endian; the group order N is 21 bytes.

#[derive(Clone, Copy)]
struct Point {
    x: [u8; 20],
    y: [u8; 20],
}

#[derive(Clone)]
struct Curve {
    p: [u8; 20],
    a: [u8; 20],
    b: [u8; 20],
    n: [u8; 21],
    g: Point,
}

fn elt_is_zero(a: &[u8; 20]) -> bool { a.iter().all(|&b| b == 0) }

fn elt_add(d: &mut [u8; 20], a: &[u8; 20], b: &[u8; 20], p: &[u8; 20]) {
    let mut t = [0u8; 20];
    bn_add(&mut t, a, b, p, 20);
    *d = t;
}

fn elt_sub(d: &mut [u8; 20], a: &[u8; 20], b: &[u8; 20], p: &[u8; 20]) {
    let mut t = [0u8; 20];
    bn_sub(&mut t, a, b, p, 20);
    *d = t;
}

fn elt_mul(d: &mut [u8; 20], a: &[u8; 20], b: &[u8; 20], p: &[u8; 20]) {
    let mut t = [0u8; 20];
    bn_mon_mul(&mut t, a, b, p, 20);
    *d = t;
}

fn elt_square(d: &mut [u8; 20], a: &[u8; 20], p: &[u8; 20]) {
    let s = *a;
    elt_mul(d, &s, &s, p);
}

fn elt_inv(d: &mut [u8; 20], a: &[u8; 20], p: &[u8; 20]) {
    let mut t = [0u8; 20];
    bn_mon_inv(&mut t, a, p, 20);
    *d = t;
}

fn point_zero() -> Point { Point { x: [0u8; 20], y: [0u8; 20] } }

#[cfg(test)]
fn point_is_zero(p: &Point) -> bool { elt_is_zero(&p.x) && elt_is_zero(&p.y) }

#[cfg(test)]
fn point_double(c: &Curve, r: &mut Point, p: &Point) {
    if elt_is_zero(&p.y) { *r = point_zero(); return; }

    let (mut s, mut t) = ([0u8; 20], [0u8; 20]);
    elt_square(&mut t, &p.x, &c.p);
    let tt = t;
    elt_add(&mut s, &tt, &tt, &c.p);
    let ss = s;
    elt_add(&mut s, &ss, &tt, &c.p);
    let ss = s;
    elt_add(&mut s, &ss, &c.a, &c.p);
    let num = s;
    elt_add(&mut t, &p.y, &p.y, &c.p);
    let tt = t;
    elt_inv(&mut t, &tt, &c.p);
    let tt = t;
    // Multiply the full numerator (3*x^2 + a). This used to multiply `ss`,
    // which held 3*x^2 before the a was added, so every doubling was off.
    elt_mul(&mut s, &num, &tt, &c.p);

    let mut rx = [0u8; 20];
    elt_square(&mut rx, &s, &c.p);
    elt_add(&mut t, &p.x, &p.x, &c.p);
    let tt = t;
    let rxc = rx;
    elt_sub(&mut rx, &rxc, &tt, &c.p);

    let mut ry = [0u8; 20];
    elt_sub(&mut t, &p.x, &rx, &c.p);
    let tt = t;
    elt_mul(&mut ry, &s, &tt, &c.p);
    let ryc = ry;
    elt_sub(&mut ry, &ryc, &p.y, &c.p);

    *r = Point { x: rx, y: ry };
}

#[cfg(test)]
fn point_add(c: &Curve, r: &mut Point, p: &Point, q: &Point) {
    if point_is_zero(p) { *r = *q; return; }
    if point_is_zero(q) { *r = *p; return; }

    let (mut s, mut t, mut u) = ([0u8; 20], [0u8; 20], [0u8; 20]);
    elt_sub(&mut u, &q.x, &p.x, &c.p);
    if elt_is_zero(&u) {
        elt_sub(&mut u, &q.y, &p.y, &c.p);
        if elt_is_zero(&u) {
            let pp = *p;
            point_double(c, r, &pp);
        } else {
            *r = point_zero();
        }
        return;
    }

    let uu = u;
    elt_inv(&mut t, &uu, &c.p);
    elt_sub(&mut u, &q.y, &p.y, &c.p);
    let uu = u;
    elt_mul(&mut s, &t, &uu, &c.p);
    let s = s;

    let mut rx = [0u8; 20];
    elt_square(&mut rx, &s, &c.p);
    elt_add(&mut t, &p.x, &q.x, &c.p);
    let tt = t;
    let rxc = rx;
    elt_sub(&mut rx, &rxc, &tt, &c.p);

    let mut ry = [0u8; 20];
    elt_sub(&mut t, &p.x, &rx, &c.p);
    let tt = t;
    elt_mul(&mut ry, &s, &tt, &c.p);
    let ryc = ry;
    elt_sub(&mut ry, &ryc, &p.y, &c.p);

    *r = Point { x: rx, y: ry };
}

/// Scalar multiply, Jacobian coordinates.
///
/// The affine routines above pay one modular inversion per point operation,
/// and an inversion here is a 160-bit modexp - ~40 ms for one scalar multiply,
/// which was nearly all of a small resign's wall time. Jacobian coordinates
/// defer the single division to the end: the same multiply is a few thousand
/// field multiplies, about a millisecond, and the affine result is identical.
fn point_mul(c: &Curve, d: &mut Point, a: &[u8; 21], b: &Point) {
    let mut acc = jac_zero();
    for i in 0..21 {
        let mut mask = 0x80u8;
        while mask != 0 {
            acc = jac_double(c, &acc);
            if a[i] & mask != 0 {
                acc = jac_add_mixed(c, &acc, &b.x, &b.y);
            }
            mask >>= 1;
        }
    }
    if jac_is_zero(&acc) {
        *d = point_zero();
        return;
    }
    // x = X / Z^2, y = Y / Z^3 (all still in the Montgomery domain the caller
    // set up, so bn_from_mon converts the result back as before).
    let mut zinv = [0u8; 20];
    elt_inv(&mut zinv, &acc.z, &c.p);
    let mut zinv2 = [0u8; 20];
    elt_square(&mut zinv2, &zinv, &c.p);
    let mut zinv3 = [0u8; 20];
    elt_mul(&mut zinv3, &zinv2, &zinv, &c.p);
    let mut x = [0u8; 20];
    elt_mul(&mut x, &acc.x, &zinv2, &c.p);
    let mut y = [0u8; 20];
    elt_mul(&mut y, &acc.y, &zinv3, &c.p);
    *d = Point { x, y };
}

#[derive(Clone, Copy)]
struct Jac {
    x: [u8; 20],
    y: [u8; 20],
    z: [u8; 20],
}

fn jac_zero() -> Jac {
    Jac { x: [0u8; 20], y: [0u8; 20], z: [0u8; 20] }
}

fn jac_is_zero(p: &Jac) -> bool {
    elt_is_zero(&p.z)
}

/// Point doubling (dbl-2007-bl), general `a` so any LDR curve works.
fn jac_double(c: &Curve, p: &Jac) -> Jac {
    if jac_is_zero(p) || elt_is_zero(&p.y) {
        return jac_zero();
    }
    let mut xx = [0u8; 20];
    elt_square(&mut xx, &p.x, &c.p);
    let mut yy = [0u8; 20];
    elt_square(&mut yy, &p.y, &c.p);
    let mut yyyy = [0u8; 20];
    elt_square(&mut yyyy, &yy, &c.p);
    let mut zz = [0u8; 20];
    elt_square(&mut zz, &p.z, &c.p);
    let mut zzzz = [0u8; 20];
    elt_square(&mut zzzz, &zz, &c.p);
    // S = 2*((X + YY)^2 - XX - YYYY)
    let mut t = [0u8; 20];
    elt_add(&mut t, &p.x, &yy, &c.p);
    let mut s = [0u8; 20];
    elt_square(&mut s, &t, &c.p);
    let t0 = s;
    elt_sub(&mut s, &t0, &xx, &c.p);
    let t0 = s;
    elt_sub(&mut s, &t0, &yyyy, &c.p);
    let t0 = s;
    elt_add(&mut s, &t0, &t0, &c.p);
    // M = 3*XX + a*ZZZZ
    let mut m = [0u8; 20];
    elt_add(&mut m, &xx, &xx, &c.p);
    let t0 = m;
    elt_add(&mut m, &t0, &xx, &c.p);
    let mut az = [0u8; 20];
    elt_mul(&mut az, &c.a, &zzzz, &c.p);
    let t0 = m;
    elt_add(&mut m, &t0, &az, &c.p);
    // X3 = M^2 - 2*S
    let mut x3 = [0u8; 20];
    elt_square(&mut x3, &m, &c.p);
    let mut s2 = [0u8; 20];
    elt_add(&mut s2, &s, &s, &c.p);
    let t0 = x3;
    elt_sub(&mut x3, &t0, &s2, &c.p);
    // Y3 = M*(S - X3) - 8*YYYY
    let mut t1 = [0u8; 20];
    elt_sub(&mut t1, &s, &x3, &c.p);
    let mut y3 = [0u8; 20];
    elt_mul(&mut y3, &m, &t1, &c.p);
    let mut y8 = [0u8; 20];
    elt_add(&mut y8, &yyyy, &yyyy, &c.p);
    let t0 = y8;
    elt_add(&mut y8, &t0, &t0, &c.p);
    let t0 = y8;
    elt_add(&mut y8, &t0, &t0, &c.p);
    let t0 = y3;
    elt_sub(&mut y3, &t0, &y8, &c.p);
    // Z3 = (Y + Z)^2 - YY - ZZ
    let mut t2 = [0u8; 20];
    elt_add(&mut t2, &p.y, &p.z, &c.p);
    let mut z3 = [0u8; 20];
    elt_square(&mut z3, &t2, &c.p);
    let t0 = z3;
    elt_sub(&mut z3, &t0, &yy, &c.p);
    let t0 = z3;
    elt_sub(&mut z3, &t0, &zz, &c.p);
    Jac { x: x3, y: y3, z: z3 }
}

/// Mixed addition (madd-2007-bl): Jacobian `p` plus affine `q`.
fn jac_add_mixed(c: &Curve, p: &Jac, qx: &[u8; 20], qy: &[u8; 20]) -> Jac {
    if jac_is_zero(p) {
        // The identity of the field is R mod p in the Montgomery domain.
        let mut one = [0u8; 20];
        one[19] = 1;
        bn_to_mon(&mut one, &c.p, 20);
        return Jac { x: *qx, y: *qy, z: one };
    }
    let mut z1z1 = [0u8; 20];
    elt_square(&mut z1z1, &p.z, &c.p);
    let mut u2 = [0u8; 20];
    elt_mul(&mut u2, qx, &z1z1, &c.p);
    let mut z1z1z1 = [0u8; 20];
    elt_mul(&mut z1z1z1, &p.z, &z1z1, &c.p);
    let mut s2 = [0u8; 20];
    elt_mul(&mut s2, qy, &z1z1z1, &c.p);
    let mut h = [0u8; 20];
    elt_sub(&mut h, &u2, &p.x, &c.p);
    if elt_is_zero(&h) {
        // Same x: either the same point (double) or its negation (infinity).
        let mut dy = [0u8; 20];
        elt_sub(&mut dy, &s2, &p.y, &c.p);
        if elt_is_zero(&dy) {
            return jac_double(c, p);
        }
        return jac_zero();
    }
    let mut hh = [0u8; 20];
    elt_square(&mut hh, &h, &c.p);
    let mut i = [0u8; 20];
    elt_add(&mut i, &hh, &hh, &c.p);
    let t0 = i;
    elt_add(&mut i, &t0, &t0, &c.p);
    let mut j = [0u8; 20];
    elt_mul(&mut j, &h, &i, &c.p);
    let mut r = [0u8; 20];
    elt_sub(&mut r, &s2, &p.y, &c.p);
    let t0 = r;
    elt_add(&mut r, &t0, &t0, &c.p);
    let mut v = [0u8; 20];
    elt_mul(&mut v, &p.x, &i, &c.p);
    // X3 = r^2 - J - 2*V
    let mut x3 = [0u8; 20];
    elt_square(&mut x3, &r, &c.p);
    let t0 = x3;
    elt_sub(&mut x3, &t0, &j, &c.p);
    let mut v2 = [0u8; 20];
    elt_add(&mut v2, &v, &v, &c.p);
    let t0 = x3;
    elt_sub(&mut x3, &t0, &v2, &c.p);
    // Y3 = r*(V - X3) - 2*Y1*J
    let mut t1 = [0u8; 20];
    elt_sub(&mut t1, &v, &x3, &c.p);
    let mut y3 = [0u8; 20];
    elt_mul(&mut y3, &r, &t1, &c.p);
    let mut yj = [0u8; 20];
    elt_mul(&mut yj, &p.y, &j, &c.p);
    let t0 = yj;
    elt_add(&mut yj, &t0, &t0, &c.p);
    let t0 = y3;
    elt_sub(&mut y3, &t0, &yj, &c.p);
    // Z3 = (Z1 + H)^2 - Z1Z1 - HH
    let mut t2 = [0u8; 20];
    elt_add(&mut t2, &p.z, &h, &c.p);
    let mut z3 = [0u8; 20];
    elt_square(&mut z3, &t2, &c.p);
    let t0 = z3;
    elt_sub(&mut z3, &t0, &z1z1, &c.p);
    let t0 = z3;
    elt_sub(&mut z3, &t0, &hh, &c.p);
    Jac { x: x3, y: y3, z: z3 }
}

fn rand_bytes(n: usize) -> Vec<u8> {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(1);
    let mut s = nanos ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = Vec::with_capacity(n + 8);
    while out.len() < n {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        out.extend_from_slice(&s.to_le_bytes());
    }
    out.truncate(n);
    out
}

/// Returns (R, S) as 21-byte big-endian integers with a zero leading byte,
/// exactly as scetool's generate_ecdsa produces them.
fn ecdsa_sign(curve: &Curve, priv_k: &[u8; 21], hash: &[u8; 20]) -> io::Result<([u8; 21], [u8; 21])> {
    let mut cc = curve.clone();
    bn_to_mon(&mut cc.a, &cc.p, 20);
    bn_to_mon(&mut cc.b, &cc.p, 20);
    let mut g = cc.g;
    bn_to_mon(&mut g.x, &cc.p, 20);
    bn_to_mon(&mut g.y, &cc.p, 20);
    cc.g = g;

    let mut e = [0u8; 21];
    e[1..].copy_from_slice(hash);
    bn_reduce(&mut e, &cc.n, 21);

    let mut m = [0u8; 21];
    loop {
        let r = rand_bytes(21);
        m.copy_from_slice(&r);
        m[0] = 0;
        if bn_compare(&m, &cc.n, 21) < 0 { break; }
    }

    let mut mg = point_zero();
    point_mul(&cc, &mut mg, &m, &cc.g);
    bn_from_mon(&mut mg.x, &cc.p, 20);
    bn_from_mon(&mut mg.y, &cc.p, 20);

    let mut rr = [0u8; 21];
    rr[1..].copy_from_slice(&mg.x);

    let mut kk = [0u8; 21];
    kk.copy_from_slice(priv_k);
    bn_reduce(&mut kk, &cc.n, 21);
    bn_to_mon(&mut m, &cc.n, 21);
    bn_to_mon(&mut e, &cc.n, 21);
    bn_to_mon(&mut rr, &cc.n, 21);
    bn_to_mon(&mut kk, &cc.n, 21);

    let mut s = [0u8; 21];
    bn_mon_mul(&mut s, &rr, &kk, &cc.n, 21);
    let ss = s;
    let mut t = [0u8; 21];
    bn_add(&mut t, &ss, &e, &cc.n, 21);
    let mut minv = [0u8; 21];
    bn_mon_inv(&mut minv, &m, &cc.n, 21);
    bn_mon_mul(&mut s, &minv, &t, &cc.n, 21);

    bn_from_mon(&mut rr, &cc.n, 21);
    bn_from_mon(&mut s, &cc.n, 21);

    Ok((rr, s))
}

// ---------------------------------------------------------------------- ciphers

fn aes_ctr(key: &[u8], iv: &[u8; 16], data: &mut [u8]) {
    let mut ctr = *iv;
    let mut ks = [0u8; 16];
    let mut used = 16usize;
    if key.len() == 32 {
        let c = aes::Aes256::new_from_slice(key).expect("aes256 key");
        for b in data.iter_mut() {
            if used == 16 {
                let mut blk = aes::cipher::generic_array::GenericArray::clone_from_slice(&ctr);
                c.encrypt_block(&mut blk);
                ks.copy_from_slice(&blk);
                for i in (0..16).rev() {
                    ctr[i] = ctr[i].wrapping_add(1);
                    if ctr[i] != 0 { break; }
                }
                used = 0;
            }
            *b ^= ks[used];
            used += 1;
        }
    } else {
        let c = aes::Aes128::new_from_slice(key).expect("aes128 key");
        for b in data.iter_mut() {
            if used == 16 {
                let mut blk = aes::cipher::generic_array::GenericArray::clone_from_slice(&ctr);
                c.encrypt_block(&mut blk);
                ks.copy_from_slice(&blk);
                for i in (0..16).rev() {
                    ctr[i] = ctr[i].wrapping_add(1);
                    if ctr[i] != 0 { break; }
                }
                used = 0;
            }
            *b ^= ks[used];
            used += 1;
        }
    }
}

fn aes_cbc_encrypt(key: &[u8], iv: &[u8; 16], data: &mut [u8]) {
    let mut prev = *iv;
    if key.len() == 32 {
        let c = aes::Aes256::new_from_slice(key).expect("aes256 key");
        for chunk in data.chunks_mut(16) {
            if chunk.len() < 16 { break; }
            for i in 0..16 { chunk[i] ^= prev[i]; }
            let mut blk = aes::cipher::generic_array::GenericArray::clone_from_slice(chunk);
            c.encrypt_block(&mut blk);
            chunk.copy_from_slice(&blk);
            prev.copy_from_slice(chunk);
        }
    } else {
        let c = aes::Aes128::new_from_slice(key).expect("aes128 key");
        for chunk in data.chunks_mut(16) {
            if chunk.len() < 16 { break; }
            for i in 0..16 { chunk[i] ^= prev[i]; }
            let mut blk = aes::cipher::generic_array::GenericArray::clone_from_slice(chunk);
            c.encrypt_block(&mut blk);
            chunk.copy_from_slice(&blk);
            prev.copy_from_slice(chunk);
        }
    }
}

fn aes_ecb_decrypt_block(key: &[u8], blk: &mut [u8; 16]) {
    if key.len() == 32 {
        let c = aes::Aes256::new_from_slice(key).expect("aes256 key");
        let mut b = aes::cipher::generic_array::GenericArray::clone_from_slice(blk);
        c.decrypt_block(&mut b);
        blk.copy_from_slice(&b);
    } else {
        let c = aes::Aes128::new_from_slice(key).expect("aes128 key");
        let mut b = aes::cipher::generic_array::GenericArray::clone_from_slice(blk);
        c.decrypt_block(&mut b);
        blk.copy_from_slice(&b);
    }
}

pub(crate) fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let mut h = Sha1::new();
        h.update(key);
        let d = h.finalize();
        k[..20].copy_from_slice(&d);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha1::new();
    inner.update(ipad);
    inner.update(data);
    let ih = inner.finalize();
    let mut outer = Sha1::new();
    outer.update(opad);
    outer.update(ih);
    let oh = outer.finalize();
    let mut out = [0u8; 20];
    out.copy_from_slice(&oh);
    out
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h = Sha1::new();
    h.update(data);
    let d = h.finalize();
    let mut out = [0u8; 20];
    out.copy_from_slice(&d);
    out
}

fn omac1(data: &[u8], key: &[u8]) -> [u8; 16] {
    // AES-OMAC1 (CMAC) with a 16-byte key.
    let c = aes::Aes128::new_from_slice(key).expect("omac key");
    let mut l = [0u8; 16];
    let mut blk = aes::cipher::generic_array::GenericArray::clone_from_slice(&l);
    c.encrypt_block(&mut blk);
    l.copy_from_slice(&blk);

    let n = (data.len() + 15) / 16;
    let mut x = [0u8; 16];
    for i in 0..n.saturating_sub(1) {
        for j in 0..16 { x[j] ^= data[i * 16 + j]; }
        let mut b = aes::cipher::generic_array::GenericArray::clone_from_slice(&x);
        c.encrypt_block(&mut b);
        x.copy_from_slice(&b);
    }
    let mut last = [0u8; 16];
    let rem = data.len() - (n.saturating_sub(1)) * 16;
    if n == 0 {
        last[0] = 0x80;
    } else if rem == 16 {
        last.copy_from_slice(&data[(n - 1) * 16..n * 16]);
        // k1
        let mut k1 = l;
        let msb = k1[0] & 0x80;
        for i in 0..15 { k1[i] = (k1[i] << 1) | (k1[i + 1] >> 7); }
        k1[15] = (k1[15] << 1) & 0xff;
        if msb != 0 { k1[15] ^= 0x87; }
        for j in 0..16 { last[j] ^= k1[j]; }
    } else {
        last[..rem].copy_from_slice(&data[(n - 1) * 16..]);
        last[rem] = 0x80;
        // k2
        let mut k1 = l;
        let msb1 = k1[0] & 0x80;
        for i in 0..15 { k1[i] = (k1[i] << 1) | (k1[i + 1] >> 7); }
        k1[15] = (k1[15] << 1) & 0xff;
        if msb1 != 0 { k1[15] ^= 0x87; }
        let mut k2 = k1;
        let msb2 = k2[0] & 0x80;
        for i in 0..15 { k2[i] = (k2[i] << 1) | (k2[i + 1] >> 7); }
        k2[15] = (k2[15] << 1) & 0xff;
        if msb2 != 0 { k2[15] ^= 0x87; }
        for j in 0..16 { last[j] ^= k2[j]; }
    }
    for j in 0..16 { x[j] ^= last[j]; }
    let mut b = aes::cipher::generic_array::GenericArray::clone_from_slice(&x);
    c.encrypt_block(&mut b);
    let mut out = [0u8; 16];
    out.copy_from_slice(&b);
    out
}

// ------------------------------------------------------------------ keys / curves

#[derive(Clone)]
struct Keyset {
    name: String,
    ktype: String,
    self_type: u32,
    revision: u16,
    version: u64,
    erk: Vec<u8>,
    riv: Vec<u8>,
    pub_: Vec<u8>,
    priv_: Vec<u8>,
    ctype: u8,
}

fn hexv(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.is_empty() || s.len() % 2 != 0 { return None; }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

fn self_type_num(s: &str) -> u32 {
    match s {
        "LV0" => 1, "LV1" => 2, "LV2" => 3, "APP" => 4, "ISO" => 5,
        "LDR" => 6, "UNK_7" | "UNK7" => 7, "NPDRM" => 8, _ => 0,
    }
}

/// The scetool key table, carried inside the binary. Somebody deploying a
/// single .exe has no `tools/scetool/data/keys` next to it, and a missing key
/// table used to degrade the encryptor into the debug fSELF writer without
/// saying why. A file on disk still wins when it is there.
const KEYS_BUILTIN: &str = include_str!("keys_builtin.txt");

/// The bundled key table, for callers that take a path but must keep working
/// when the deployment has no `tools/scetool/data/keys`.
pub fn builtin_keys() -> &'static str { KEYS_BUILTIN }

fn parse_keys(path: &Path) -> io::Result<Vec<Keyset>> {
    match fs::read_to_string(path) {
        Ok(text) => parse_keys_text(&text),
        Err(e) if e.kind() == io::ErrorKind::NotFound => parse_keys_text(KEYS_BUILTIN),
        Err(e) => Err(e),
    }
}

fn parse_keys_text(text: &str) -> io::Result<Vec<Keyset>> {
    let mut out: Vec<Keyset> = Vec::new();
    let mut cur: Option<Keyset> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') && line.ends_with(']') {
            if let Some(k) = cur.take() { if !k.name.is_empty() { out.push(k); } }
            cur = Some(Keyset {
                name: line[1..line.len() - 1].to_string(),
                ktype: String::new(),
                self_type: 0,
                revision: 0,
                version: 0,
                erk: Vec::new(),
                riv: Vec::new(),
                pub_: Vec::new(),
                priv_: Vec::new(),
                ctype: 0,
            });
        } else if let (Some((k, v)), Some(ks)) = (line.split_once('='), cur.as_mut()) {
            let (k, v) = (k.trim(), v.trim());
            match k {
                "type" => ks.ktype = v.to_string(),
                "self_type" => ks.self_type = self_type_num(v),
                "revision" => ks.revision = u16::from_str_radix(v, 16).unwrap_or(0),
                "version" => ks.version = u64::from_str_radix(v, 16).unwrap_or(0),
                "erk" | "key" => ks.erk = hexv(v).unwrap_or_default(),
                "riv" => ks.riv = hexv(v).unwrap_or_default(),
                "pub" => ks.pub_ = hexv(v).unwrap_or_default(),
                "priv" => ks.priv_ = hexv(v).unwrap_or_default(),
                "ctype" => ks.ctype = u8::from_str_radix(v, 16).unwrap_or(0),
                _ => {}
            }
        }
    }
    if let Some(k) = cur.take() { if !k.name.is_empty() { out.push(k); } }
    Ok(out)
}

fn key_by_name<'a>(sets: &'a [Keyset], name: &str) -> Option<&'a Keyset> {
    sets.iter().find(|k| k.name == name)
}

fn key_for_self<'a>(sets: &'a [Keyset], self_type: u32, revision: u16, version: u64) -> Option<&'a Keyset> {
    let cands: Vec<&Keyset> = sets.iter()
        .filter(|k| k.ktype == "SELF" && k.self_type == self_type)
        .collect();
    match self_type {
        4 | 8 => cands.iter().copied().find(|k| k.revision == revision),
        1 | 6 => cands.first().copied(),
        2 | 3 => cands.iter().copied().filter(|k| k.version <= version).max_by_key(|k| k.version),
        5 => cands.iter().copied().find(|k| k.revision == revision && k.version <= version),
        _ => None,
    }
}

/// The 64 LDR secp256r1 curves scetool ships. Carried inside the binary so a
/// deployment that copies only the .exe can still sign: the only thing that
/// has to come from the file system is the keyset table, and a missing curves
/// blob used to degrade silently into the debug fSELF writer.
const LDR_CURVES_BUILTIN: &[u8] = include_bytes!("ldr_curves.bin");

fn load_curve(curves_file: &Path, ctype: u8) -> io::Result<Curve> {
    const CURVES_LENGTH: usize = 0x1E40;
    // A user-supplied curves file wins so the blobs stay swappable, but its
    // absence is not an error - the built-in copy is the same data.
    let owned;
    let d: &[u8] = match fs::read(curves_file) {
        Ok(v) if v.len() == CURVES_LENGTH => { owned = v; &owned }
        _ => LDR_CURVES_BUILTIN,
    };
    const ENTRY: usize = 121;
    if d.len() != CURVES_LENGTH {
        return Err(io::Error::new(io::ErrorKind::InvalidData,
            format!("ldr_curves is {} bytes, expected {}", d.len(), CURVES_LENGTH)));
    }
    let idx = ctype as usize;
    if idx > 63 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "curve type out of range"));
    }
    let base = idx * ENTRY;
    let rd = |off: usize, n: usize| -> Vec<u8> {
        let mut v = d[base + off..base + off + n].to_vec();
        // scetool reads every curve field through _memcpy_inv, which is a
        // bitwise complement (`dst[i] = ~src[i]`), not a byte reversal. The
        // table stores each field complemented; reversing it instead gave an
        // even "p" and a curve the generator point is not on, so every
        // signature signed over it was invalid.
        for b in v.iter_mut() {
            *b = !*b;
        }
        v
    };
    let mut p = [0u8; 20];
    p.copy_from_slice(&rd(0, 20));
    let mut a = [0u8; 20];
    a.copy_from_slice(&rd(20, 20));
    let mut b = [0u8; 20];
    b.copy_from_slice(&rd(40, 20));
    let mut nn = [0u8; 21];
    nn.copy_from_slice(&rd(60, 21));
    let gx = rd(81, 20);
    let gy = rd(101, 20);
    let mut g = Point { x: [0u8; 20], y: [0u8; 20] };
    g.x.copy_from_slice(&gx);
    g.y.copy_from_slice(&gy);
    Ok(Curve { p, a, b, n: nn, g })
}

// --------------------------------------------------------------------- ELF parse

struct ElfInfo {
    raw_ehdr: Vec<u8>,
    raw_phdrs: Vec<u8>,
    raw_shdrs: Option<Vec<u8>>,
    phdrs: Vec<Phdr>,
    is32: bool,
    phnum: usize,
}

struct Phdr {
    p_type: u32,
    p_offset: u64,
    p_filesz: u64,
}

fn be16(d: &[u8], o: usize) -> u16 {
    if o + 2 > d.len() { return 0; }
    u16::from_be_bytes([d[o], d[o + 1]])
}
fn be32(d: &[u8], o: usize) -> u32 {
    if o + 4 > d.len() { return 0; }
    u32::from_be_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]])
}
fn be64(d: &[u8], o: usize) -> u64 {
    if o + 8 > d.len() { return 0; }
    u64::from_be_bytes([d[o], d[o + 1], d[o + 2], d[o + 3], d[o + 4], d[o + 5], d[o + 6], d[o + 7]])
}

fn parse_elf(elf: &[u8]) -> io::Result<ElfInfo> {
    let err = |m: &str| io::Error::new(io::ErrorKind::InvalidData, m.to_string());
    if elf.len() < 0x40 { return Err(err("ELF too small")); }
    if &elf[0..4] != b"\x7fELF" { return Err(err("Not an ELF file")); }
    let is32 = match elf[4] { 1 => true, 2 => false, _ => return Err(err("Bad ELF class")) };

    let (e_phoff, e_shoff, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum) = if is32 {
        (be32(elf, 28) as u64, be32(elf, 32) as u64, be16(elf, 40) as usize,
         be16(elf, 42) as usize, be16(elf, 44) as usize, be16(elf, 46) as usize, be16(elf, 48) as usize)
    } else {
        (be64(elf, 32), be64(elf, 40), be16(elf, 52) as usize,
         be16(elf, 54) as usize, be16(elf, 56) as usize, be16(elf, 58) as usize, be16(elf, 60) as usize)
    };
    if e_phnum == 0 || e_phnum > 64 { return Err(err("Bad program header count")); }
    let phdr_bytes = e_phnum * e_phentsize;
    let ph_off = e_phoff as usize;
    if ph_off + phdr_bytes > elf.len() { return Err(err("Program headers out of range")); }

    let raw_ehdr = elf[..e_ehsize.max(if is32 { 52 } else { 64 })].to_vec();
    let raw_phdrs = elf[ph_off..ph_off + phdr_bytes].to_vec();

    let mut phdrs = Vec::with_capacity(e_phnum);
    for i in 0..e_phnum {
        let o = ph_off + i * e_phentsize;
        let (p_type, p_offset, p_filesz) = if is32 {
            (be32(elf, o), be32(elf, o + 4) as u64, be32(elf, o + 16) as u64)
        } else {
            (be32(elf, o), be64(elf, o + 8), be64(elf, o + 32))
        };
        if p_offset as usize + p_filesz as usize > elf.len() {
            return Err(err("Program header segment out of range"));
        }
        phdrs.push(Phdr { p_type, p_offset, p_filesz });
    }

    let raw_shdrs = if e_shnum != 0 {
        let sh_off = e_shoff as usize;
        let sh_bytes = e_shnum * e_shentsize;
        if sh_off + sh_bytes > elf.len() { return Err(err("Section headers out of range")); }
        Some(elf[sh_off..sh_off + sh_bytes].to_vec())
    } else { None };

    Ok(ElfInfo { raw_ehdr, raw_phdrs, raw_shdrs, phdrs, is32, phnum: e_phnum })
}

// ----------------------------------------------------------------- SELF builder

const SCE_ALIGN: usize = 0x10;
const HEADER_ALIGN: usize = 0x80;
const PT_LOAD: u32 = 1;
const PT_PS3_PRX_RELOC: u32 = 0x700000A4;
const PT_EXTRA: u32 = 0x700000A8;

const METADATA_SECTION_TYPE_SHDR: u32 = 1;
const METADATA_SECTION_TYPE_PHDR: u32 = 2;
const METADATA_SECTION_HASHED: u32 = 2;
const METADATA_SECTION_NOT_ENCRYPTED: u32 = 1;
const METADATA_SECTION_ENCRYPTED: u32 = 3;
const METADATA_SECTION_NOT_COMPRESSED: u32 = 1;
const METADATA_SECTION_COMPRESSED: u32 = 2;

const SECTION_INFO_COMPRESSED: u32 = 2;
const SECTION_INFO_NOT_COMPRESSED: u32 = 1;

const CONTROL_INFO_TYPE_FLAGS: u32 = 1;
const CONTROL_INFO_TYPE_DIGEST: u32 = 2;
const CONTROL_INFO_TYPE_NPDRM: u32 = 3;
const OPT_HEADER_TYPE_CAP_FLAGS: u32 = 1;

const STATIC_CONTROL_DIGEST: [u8; 20] = [
    0x62, 0x7C, 0xB1, 0x80, 0x8A, 0xB9, 0x38, 0xE3, 0x2C, 0x8C,
    0x09, 0x17, 0x08, 0x72, 0x6A, 0x57, 0x9E, 0x25, 0x86, 0xE4,
];

pub struct BuildCfg {
    pub cid: String,
    pub key_revision: u16,
    pub auth_id: u64,
    pub vendor_id: u32,
    pub self_type: u32,
    pub app_version: u64,
    pub fw_version: u64,
    pub ctrl_flags: [u8; 32],
    pub license_type: u32,
    pub app_type: u32,
    pub real_fname: String,
    pub compress: bool,
    pub add_shdrs: bool,
}

impl Default for BuildCfg {
    fn default() -> Self {
        BuildCfg {
            cid: "UP0001-BLES80616_00-0000000000000000".to_string(),
            key_revision: 0x0004,
            auth_id: 0x1010000001000003,
            vendor_id: 0x01000002,
            self_type: 8,
            app_version: 0x0001000000000000,
            fw_version: 0x0003004000000000,
            // --self-ctrl-flags=4000000000000000000000000000000000000000000000000000000000000002
            ctrl_flags: {
                let mut f = [0u8; 32];
                f[0] = 0x40;
                f[31] = 0x02;
                f
            },
            license_type: 3,
            app_type: 1,
            real_fname: "EBOOT.BIN".to_string(),
            compress: true,
            add_shdrs: true,
        }
    }
}

struct Section {
    data: Vec<u8>,
    may_compr: bool,
    offset: usize,
}

#[derive(Clone, Copy, Default)]
struct Metash {
    data_offset: u64,
    data_size: u64,
    mtype: u32,
    index: u32,
    hashed: u32,
    sha1_index: u32,
    encrypted: u32,
    key_index: u32,
    iv_index: u32,
    compressed: u32,
}

fn hexver_to_decver(v: u64) -> u64 {
    let hi = (v >> 32) as u32;
    let a = (hi & 0xFFFF_0000) >> 16;
    let b = hi & 0x0000_FFFF;
    let s = format!("{:02X}{:02X}", a, b);
    let n: u64 = s.parse().unwrap_or(0);
    n * 100
}

/// A firmware target: which keyset an NPDRM SELF should be stamped with.
#[derive(Clone)]
pub struct FwTarget {
    pub label: String,
    pub revision: u16,
    pub version: u64,
}

/// Every NPDRM keyset the bundled table carries, ascending by version. The
/// table stops at revision 0x001C (4.81); there is no 0x001D appldr entry, so
/// anything newer has no key material to sign with.
pub fn fw_targets(keys_path: &Path) -> io::Result<Vec<FwTarget>> {
    let sets = parse_keys(keys_path)?;
    let mut out: Vec<FwTarget> = sets
        .iter()
        .filter(|k| k.ktype == "SELF" && k.self_type == 8)
        .map(|k| {
            let d = hexver_to_decver(k.version);
            FwTarget {
                label: format!("{}.{:02}", d / 10000, (d % 10000) / 100),
                revision: k.revision,
                version: k.version,
            }
        })
        .collect();
    out.sort_by_key(|t| t.version);
    out.dedup_by_key(|t| t.version);
    Ok(out)
}

/// Resolve a requested firmware string ("4.81", "3.55") to the newest keyset
/// at or below it. Above the top of the table is an error, not a silent
/// downgrade: signing 4.85 with a 4.81 key produces an EBOOT the firmware
/// will reject, and pretending otherwise is worse than saying no.
pub fn fw_target(keys_path: &Path, want: &str) -> io::Result<FwTarget> {
    let want = want.trim();
    let all = fw_targets(keys_path)?;
    if all.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound,
            "No NPDRM keysets in the key table"));
    }
    let top = all.last().unwrap();
    let req = parse_fw(want).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput,
        format!("'{}' is not a firmware version (want e.g. 4.81)", want)))?;
    let pick = all.iter().filter(|t| {
        hexver_to_decver(t.version) <= req
    }).last().cloned().ok_or_else(|| io::Error::new(io::ErrorKind::NotFound,
        format!("No keyset at or below firmware {}", want)))?;
    if req > hexver_to_decver(top.version) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput,
            format!("Firmware {} is newer than the top keyset in the table ({}). \
                     No appldr NPDRM key exists above 4.81.", want, top.label)));
    }
    Ok(pick)
}

/// "4.81" -> 48100. Accepts "4", "4.8", "4.81", "0481".
pub(crate) fn parse_fw(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.is_empty() { return None; }
    let (maj, min) = match s.split_once('.') {
        Some((a, b)) => (a, b),
        None => {
            if s.len() >= 3 && s.chars().all(|c| c.is_ascii_digit()) {
                // "481" reads as 4.81, "355" as 3.55
                let n = s.len();
                return Some(s[..n - 2].parse::<u64>().ok()? * 10000
                    + s[n - 2..].parse::<u64>().ok()? * 100);
            }
            (s, "0")
        }
    };
    let maj: u64 = maj.parse().ok()?;
    let mut min = min.to_string();
    if min.len() == 1 { min.push('0'); }
    let min: u64 = if min.is_empty() { 0 } else { min.parse().ok()? };
    Some(maj * 10000 + min * 100)
}

fn align(v: usize, a: usize) -> usize { (v + a - 1) & !(a - 1) }

pub fn build_hen_self(elf: &[u8], cfg: &BuildCfg, keys_path: &Path,
                      progress: Option<&dyn Fn(u32, &str)>) -> io::Result<Vec<u8>> {
    let err = |m: String| io::Error::new(io::ErrorKind::InvalidData, m);
    if let Some(p) = progress { p(5, "parsing ELF"); }
    let info = parse_elf(elf)?;

    let keys_dir = keys_path.parent().unwrap_or(Path::new("."));
    let sets = parse_keys(keys_path)?;

    let ks = key_for_self(&sets, cfg.self_type, cfg.key_revision, cfg.app_version)
        .ok_or_else(|| err(format!("No keyset for self_type {} revision {:04X}",
                                   cfg.self_type, cfg.key_revision)))?;
    if ks.priv_.len() < 21 || ks.pub_.len() < 40 {
        return Err(err(format!("Keyset '{}' has no private/public key", ks.name)));
    }

    let curve = load_curve(&keys_dir.join("ldr_curves"), ks.ctype)?;

    let mut priv_bn = [0u8; 21];
    priv_bn.copy_from_slice(&ks.priv_[..21]);

    // ---- sections
    if let Some(p) = progress { p(20, "collecting segments"); }
    let mut secs: Vec<Section> = Vec::new();
    let mut si: Vec<[u64; 4]> = Vec::new(); // offset, size, compressed, encrypted
    let mut metash: Vec<Metash> = Vec::new();
    let mut si_sec_cnt = 0usize;

    // 32-bit builds never compress (SPU/LDR selfs); 64-bit may.
    let may_compr_phdr = !info.is32;
    let mut skip = 0usize;

    for (i, ph) in info.phdrs.iter().enumerate() {
        let encrypted = if ph.p_type == PT_LOAD || ph.p_type == PT_PS3_PRX_RELOC || ph.p_type == PT_EXTRA { 1u64 } else { 0 };
        si.push([0, ph.p_filesz, SECTION_INFO_NOT_COMPRESSED as u64, encrypted]);

        let keep = ph.p_offset != u64::MAX
            && (ph.p_type == PT_LOAD || ph.p_type == PT_PS3_PRX_RELOC || ph.p_type == PT_EXTRA || true);
        let _ = keep;

        let start = ph.p_offset as usize;
        let end = start + ph.p_filesz as usize;
        secs.push(Section { data: elf[start..end].to_vec(), may_compr: may_compr_phdr, offset: 0 });

        let mut m = Metash::default();
        m.mtype = METADATA_SECTION_TYPE_PHDR;
        m.index = i as u32;
        m.hashed = METADATA_SECTION_HASHED;
        m.encrypted = METADATA_SECTION_ENCRYPTED; // scetool marks every PHDR section encrypted
        m.compressed = METADATA_SECTION_NOT_COMPRESSED;
        metash.push(m);
        si_sec_cnt = i + 1;
    }
    let _ = skip;

    let mut section_count = info.phnum;
    if cfg.add_shdrs {
        if let Some(sh) = &info.raw_shdrs {
            let sz = sh.len();
            secs.push(Section { data: sh.clone(), may_compr: false, offset: 0 });
            let mut m = Metash::default();
            m.mtype = METADATA_SECTION_TYPE_SHDR;
            m.index = section_count as u32;
            m.hashed = METADATA_SECTION_HASHED;
            m.encrypted = METADATA_SECTION_NOT_ENCRYPTED;
            m.compressed = METADATA_SECTION_NOT_COMPRESSED;
            metash.push(m);
            let _ = sz;
            section_count += 1;
        }
    }

    // ---- compress
    if cfg.compress {
        if let Some(p) = progress { p(35, "compressing segments"); }
        // Segments compress independently, so a file with more than one big
        // segment runs them side by side. Same zlib call, same bytes: only the
        // wall time changes. One big segment stays on this thread - spawning a
        // worker for it would only add the spawn.
        let big: Vec<usize> = (0..secs.len())
            .filter(|&i| secs[i].may_compr && secs[i].data.len() >= 64 * 1024)
            .collect();
        let compressed: Vec<Option<Vec<u8>>> = if big.len() >= 2 {
            std::thread::scope(|scope| {
                let mut out: Vec<Option<Vec<u8>>> = (0..secs.len()).map(|_| None).collect();
                let mut handles = Vec::with_capacity(big.len());
                for &i in &big {
                    let data = &secs[i].data;
                    handles.push((i, scope.spawn(move || {
                        let comp = zlib_compress(data);
                        if comp.len() < data.len() { Some(comp) } else { None }
                    })));
                }
                for i in 0..secs.len() {
                    if big.contains(&i) || !secs[i].may_compr || secs[i].data.is_empty() { continue; }
                    let comp = zlib_compress(&secs[i].data);
                    if comp.len() < secs[i].data.len() { out[i] = Some(comp); }
                }
                for (i, h) in handles {
                    out[i] = h.join().unwrap_or(None);
                }
                out
            })
        } else {
            (0..secs.len()).map(|i| {
                if !secs[i].may_compr || secs[i].data.is_empty() { return None; }
                let comp = zlib_compress(&secs[i].data);
                if comp.len() < secs[i].data.len() { Some(comp) } else { None }
            }).collect()
        };
        for (i, comp) in compressed.into_iter().enumerate() {
            if let Some(comp) = comp {
                let newlen = comp.len();
                secs[i].data = comp;
                if i < si_sec_cnt {
                    si[i][1] = newlen as u64;
                    si[i][2] = SECTION_INFO_COMPRESSED as u64;
                }
                metash[i].compressed = METADATA_SECTION_COMPRESSED;
            }
        }
    }

    // ---- control infos
    let mut cis: Vec<Vec<u8>> = Vec::new();

    let mut ci_flags = vec![0u8; 16 + 0x20];
    ci_flags[0..4].copy_from_slice(&CONTROL_INFO_TYPE_FLAGS.to_be_bytes());
    ci_flags[4..8].copy_from_slice(&(0x30u32).to_be_bytes());
    ci_flags[8..16].copy_from_slice(&1u64.to_be_bytes());
    ci_flags[16..48].copy_from_slice(&cfg.ctrl_flags);
    cis.push(ci_flags);

    let elf_hash = sha1(elf);
    let mut ci_digest = vec![0u8; 16 + 0x30];
    ci_digest[0..4].copy_from_slice(&CONTROL_INFO_TYPE_DIGEST.to_be_bytes());
    ci_digest[4..8].copy_from_slice(&(0x40u32).to_be_bytes());
    ci_digest[8..16].copy_from_slice(&1u64.to_be_bytes());
    ci_digest[16..36].copy_from_slice(&STATIC_CONTROL_DIGEST);
    ci_digest[36..56].copy_from_slice(&elf_hash);
    let fw_dec = if cfg.self_type == 8 { hexver_to_decver(cfg.fw_version) } else { 0 };
    ci_digest[56..64].copy_from_slice(&fw_dec.to_be_bytes());
    cis.push(ci_digest);

    // NPDRM control info
    let np_klic_key = key_by_name(&sets, "NP_klic_key")
        .ok_or_else(|| err("keys file missing [NP_klic_key]".into()))?;
    let np_klic_free = key_by_name(&sets, "NP_klic_free")
        .ok_or_else(|| err("keys file missing [NP_klic_free]".into()))?;
    let np_tid = key_by_name(&sets, "NP_tid")
        .ok_or_else(|| err("keys file missing [NP_tid]".into()))?;
    let np_ci = key_by_name(&sets, "NP_ci")
        .ok_or_else(|| err("keys file missing [NP_ci]".into()))?;

    if np_klic_key.erk.len() < 16 || np_klic_free.erk.len() < 16
        || np_tid.erk.len() < 16 || np_ci.erk.len() < 16 {
        return Err(err("NP_* keysets need at least 16 bytes of erk".into()));
    }

    let mut npdrm_key = [0u8; 16];
    npdrm_key.copy_from_slice(&np_klic_free.erk[..16]);

    let mut ci_np = vec![0u8; 16 + 0x80];
    ci_np[0..4].copy_from_slice(&CONTROL_INFO_TYPE_NPDRM.to_be_bytes());
    ci_np[4..8].copy_from_slice(&(0x90u32).to_be_bytes());
    ci_np[8..16].copy_from_slice(&0u64.to_be_bytes());
    // np body at 16
    ci_np[16..20].copy_from_slice(&0x4E50_4400u32.to_be_bytes()); // NP_CI_MAGIC
    ci_np[20..24].copy_from_slice(&1u32.to_be_bytes());
    ci_np[24..28].copy_from_slice(&cfg.license_type.to_be_bytes());
    ci_np[28..32].copy_from_slice(&cfg.app_type.to_be_bytes());
    let mut cidbuf = [0u8; 0x30];
    let cb = cfg.cid.as_bytes();
    let cl = cb.len().min(0x30);
    cidbuf[..cl].copy_from_slice(&cb[..cl]);
    ci_np[32..80].copy_from_slice(&cidbuf);
    ci_np[80..96].copy_from_slice(b"watermarktrololo");
    // hash_cid_fname at 96, hash_ci at 112, unknown_1/2 zero

    let mut ci_key = [0u8; 16];
    for i in 0..16 { ci_key[i] = np_ci.erk[i] ^ npdrm_key[i]; }

    let mut fname_buf = Vec::with_capacity(0x30 + cfg.real_fname.len());
    fname_buf.extend_from_slice(&cidbuf);
    fname_buf.extend_from_slice(cfg.real_fname.as_bytes());
    let h_cid_fname = omac1(&fname_buf, &np_tid.erk[..16]);
    ci_np[96..112].copy_from_slice(&h_cid_fname);
    let h_ci = omac1(&ci_np[16..16 + 0x60], &ci_key);
    ci_np[112..128].copy_from_slice(&h_ci);
    cis.push(ci_np);

    let ci_len: usize = cis.iter().map(|c| c.len()).sum();

    // ---- optional headers
    let mut ohs: Vec<Vec<u8>> = Vec::new();
    let mut oh_cap = vec![0u8; 16 + 0x20];
    oh_cap[0..4].copy_from_slice(&OPT_HEADER_TYPE_CAP_FLAGS.to_be_bytes());
    oh_cap[4..8].copy_from_slice(&0x30u32.to_be_bytes());
    oh_cap[8..16].copy_from_slice(&0u64.to_be_bytes());
    let (capflags, unk6, unk7): (u64, u32, u32) = match cfg.self_type {
        8 => (0x3B, 1, 0x2000),
        4 => (0x7B, 1, 0x20000),
        1 | 2 | 3 => (0x7B, 1, 0),
        _ => (0x78, 0, 0),
    };
    oh_cap[16..24].copy_from_slice(&0u64.to_be_bytes()); // unk3
    oh_cap[24..32].copy_from_slice(&0u64.to_be_bytes()); // unk4
    oh_cap[32..40].copy_from_slice(&capflags.to_be_bytes());
    oh_cap[40..44].copy_from_slice(&unk6.to_be_bytes());
    oh_cap[44..48].copy_from_slice(&unk7.to_be_bytes());
    ohs.push(oh_cap);
    let oh_len: usize = ohs.iter().map(|o| o.len()).sum();

    // ---- layout
    if let Some(p) = progress { p(50, "laying out header"); }
    let ehsize = info.raw_ehdr.len();
    let phsize = info.raw_phdrs.len();

    let mut coff = 0usize;
    let off_sceh = coff; coff = align(coff + 0x20, SCE_ALIGN);
    let off_selfh = coff; coff = align(coff + 0x50, SCE_ALIGN);
    let off_ai = coff; coff = align(coff + 0x20, SCE_ALIGN);
    let off_ehdr = coff; coff = align(coff + ehsize, SCE_ALIGN);
    let off_phdr = coff; coff = align(coff + phsize, SCE_ALIGN);
    let off_si = coff; coff = align(coff + 0x20 * info.phnum, SCE_ALIGN);
    let off_sv = coff; coff = align(coff + 0x10, SCE_ALIGN);
    let off_cis = coff; coff = align(coff + ci_len, SCE_ALIGN);

    let off_metai = coff; coff = align(coff + 0x40, SCE_ALIGN);
    let off_metah = coff; coff = align(coff + 0x20, SCE_ALIGN);
    let off_metash = coff; coff = align(coff + 0x30 * section_count, SCE_ALIGN);

    // keys
    let mut keys_len = 0usize;
    let mut key_count = 0u32;
    for m in metash.iter_mut() {
        if m.encrypted == METADATA_SECTION_ENCRYPTED {
            keys_len += 0x80;
            key_count += 8;
            m.sha1_index = key_count - 8;
            m.key_index = key_count - 2;
            m.iv_index = key_count - 1;
        } else {
            keys_len += 0x60;
            key_count += 6;
            m.sha1_index = key_count - 6;
            m.key_index = 0xFFFF_FFFF;
            m.iv_index = 0xFFFF_FFFF;
        }
    }
    let off_keys = coff; coff = align(coff + keys_len, SCE_ALIGN);

    let off_ohs = coff; coff = align(coff + oh_len, SCE_ALIGN);
    let off_sig = coff; coff = align(coff + 0x30, SCE_ALIGN);
    let header_len = align(coff, HEADER_ALIGN);

    // data section offsets
    let mut base = header_len;
    let mut last_off = header_len;
    let mut data_len = 0usize;
    for (i, s) in secs.iter_mut().enumerate() {
        last_off = base;
        s.offset = base;
        if i < si_sec_cnt {
            si[i][0] = base as u64;
        }
        metash[i].data_offset = base as u64;
        metash[i].data_size = s.data.len() as u64;
        base += s.data.len();
        data_len = base - header_len;
        base = align(base, SCE_ALIGN);
    }
    let total_len = base;

    let metadata_offset = off_metai - 0x20;

    // ---- keys array
    let mut keys = rand_bytes(keys_len);
    if keys_len >= 0x60 {
        keys[0x20..0x2C].copy_from_slice(b"SURPRIZE :D ");
        keys[0x30..0x40].copy_from_slice(b"IM IN UR KEYZ !!");
        let foo: [u8; 16] = [0x09, 0xB8, 0xBE, 0xAE, 0x83, 0xC0, 0x17, 0xA6,
                             0x3B, 0x11, 0xB0, 0x50, 0xC4, 0xCE, 0xED, 0xF9];
        keys[0x40..0x50].copy_from_slice(&foo);
        // scetool stamps a local-time string here; a fixed value keeps the
        // output reproducible while staying inside the 0x80-byte key block.
        keys[0x50..0x60].copy_from_slice(b"000000::00000000");
    }

    // ---- metadata info (random key/iv)
    let mut metai = [0u8; 0x40];
    let rk = rand_bytes(16);
    let rv = rand_bytes(16);
    metai[0..16].copy_from_slice(&rk);
    metai[32..48].copy_from_slice(&rv);

    // ---- build header buffer
    if let Some(p) = progress { p(65, "building header"); }
    let mut hdr = vec![0u8; header_len];

    // SCE header
    hdr[off_sceh..off_sceh + 4].copy_from_slice(&0x5343_4500u32.to_be_bytes());
    hdr[off_sceh + 4..off_sceh + 8].copy_from_slice(&2u32.to_be_bytes());
    hdr[off_sceh + 8..off_sceh + 10].copy_from_slice(&cfg.key_revision.to_be_bytes());
    hdr[off_sceh + 10..off_sceh + 12].copy_from_slice(&1u16.to_be_bytes());
    hdr[off_sceh + 12..off_sceh + 16].copy_from_slice(&(metadata_offset as u32).to_be_bytes());
    hdr[off_sceh + 16..off_sceh + 24].copy_from_slice(&(header_len as u64).to_be_bytes());
    hdr[off_sceh + 24..off_sceh + 32].copy_from_slice(&(data_len as u64).to_be_bytes());

    // SELF header
    let sh = off_selfh;
    let put64 = |h: &mut Vec<u8>, o: usize, v: u64| h[o..o + 8].copy_from_slice(&v.to_be_bytes());
    put64(&mut hdr, sh + 0x00, 3); // SUB_HEADER_TYPE_SELF
    put64(&mut hdr, sh + 0x08, off_ai as u64);
    put64(&mut hdr, sh + 0x10, off_ehdr as u64);
    put64(&mut hdr, sh + 0x18, off_phdr as u64);
    put64(&mut hdr, sh + 0x20, last_off as u64);
    put64(&mut hdr, sh + 0x28, off_si as u64);
    put64(&mut hdr, sh + 0x30, off_sv as u64);
    put64(&mut hdr, sh + 0x38, off_cis as u64);
    put64(&mut hdr, sh + 0x40, ci_len as u64);
    put64(&mut hdr, sh + 0x48, 0);

    // app info
    let ai = off_ai;
    put64(&mut hdr, ai + 0x00, cfg.auth_id);
    hdr[ai + 8..ai + 12].copy_from_slice(&cfg.vendor_id.to_be_bytes());
    hdr[ai + 12..ai + 16].copy_from_slice(&cfg.self_type.to_be_bytes());
    put64(&mut hdr, ai + 16, cfg.app_version);
    put64(&mut hdr, ai + 24, 0);

    // ELF header + program headers (raw, already big-endian)
    hdr[off_ehdr..off_ehdr + ehsize].copy_from_slice(&info.raw_ehdr);
    hdr[off_phdr..off_phdr + phsize].copy_from_slice(&info.raw_phdrs);

    // section infos
    for i in 0..info.phnum {
        let o = off_si + i * 0x20;
        put64(&mut hdr, o, si[i][0]);
        put64(&mut hdr, o + 8, si[i][1]);
        hdr[o + 16..o + 20].copy_from_slice(&(si[i][2] as u32).to_be_bytes());
        hdr[o + 20..o + 24].copy_from_slice(&0u32.to_be_bytes());
        hdr[o + 24..o + 28].copy_from_slice(&0u32.to_be_bytes());
        hdr[o + 28..o + 32].copy_from_slice(&(si[i][3] as u32).to_be_bytes());
    }

    // sce version
    let sv = off_sv;
    hdr[sv..sv + 4].copy_from_slice(&1u32.to_be_bytes());
    hdr[sv + 4..sv + 8].copy_from_slice(&0u32.to_be_bytes());
    hdr[sv + 8..sv + 12].copy_from_slice(&16u32.to_be_bytes());
    hdr[sv + 12..sv + 16].copy_from_slice(&0u32.to_be_bytes());

    // control infos
    let mut cbase = off_cis;
    for ci in &cis {
        hdr[cbase..cbase + ci.len()].copy_from_slice(ci);
        cbase += ci.len();
    }

    // metadata info
    hdr[off_metai..off_metai + 0x40].copy_from_slice(&metai);

    // metadata header
    let mh = off_metah;
    put64(&mut hdr, mh, off_sig as u64);
    hdr[mh + 8..mh + 12].copy_from_slice(&1u32.to_be_bytes());
    hdr[mh + 12..mh + 16].copy_from_slice(&(section_count as u32).to_be_bytes());
    hdr[mh + 16..mh + 20].copy_from_slice(&key_count.to_be_bytes());
    hdr[mh + 20..mh + 24].copy_from_slice(&(oh_len as u32).to_be_bytes());
    hdr[mh + 24..mh + 28].copy_from_slice(&0u32.to_be_bytes());
    hdr[mh + 28..mh + 32].copy_from_slice(&0u32.to_be_bytes());

    // metadata section headers
    for (i, m) in metash.iter().enumerate() {
        let o = off_metash + i * 0x30;
        put64(&mut hdr, o, m.data_offset);
        put64(&mut hdr, o + 8, m.data_size);
        hdr[o + 16..o + 20].copy_from_slice(&m.mtype.to_be_bytes());
        hdr[o + 20..o + 24].copy_from_slice(&m.index.to_be_bytes());
        hdr[o + 24..o + 28].copy_from_slice(&m.hashed.to_be_bytes());
        hdr[o + 28..o + 32].copy_from_slice(&m.sha1_index.to_be_bytes());
        hdr[o + 32..o + 36].copy_from_slice(&m.encrypted.to_be_bytes());
        hdr[o + 36..o + 40].copy_from_slice(&m.key_index.to_be_bytes());
        hdr[o + 40..o + 44].copy_from_slice(&m.iv_index.to_be_bytes());
        hdr[o + 44..o + 48].copy_from_slice(&m.compressed.to_be_bytes());
    }

    // optional headers
    let mut obase = off_ohs;
    for oh in &ohs {
        hdr[obase..obase + oh.len()].copy_from_slice(oh);
        obase += oh.len();
    }

    // ---- section HMACs
    if let Some(p) = progress { p(75, "hashing sections"); }
    for (i, s) in secs.iter().enumerate() {
        let sha1_idx = metash[i].sha1_index as usize;
        for b in keys[sha1_idx * 0x10..sha1_idx * 0x10 + 0x20].iter_mut() { *b = 0; }
        let key_off = (sha1_idx + 2) * 0x10;
        let h = hmac_sha1(&keys[key_off..key_off + 0x40], &s.data);
        keys[sha1_idx * 0x10..sha1_idx * 0x10 + 20].copy_from_slice(&h);
    }
    hdr[off_keys..off_keys + keys_len].copy_from_slice(&keys);

    // ---- sign header
    if let Some(p) = progress { p(85, "signing header"); }
    let sig_input_len = off_sig;
    let hh = sha1(&hdr[..sig_input_len]);
    let (r, s) = ecdsa_sign(&curve, &priv_bn, &hh)?;
    hdr[off_sig..off_sig + 21].copy_from_slice(&r);
    hdr[off_sig + 21..off_sig + 42].copy_from_slice(&s);
    for b in hdr[off_sig + 42..off_sig + 48].iter_mut() { *b = 0; }

    // ---- encrypt metadata header .. end of header
    let enc_len = header_len - (0x20 + metadata_offset + 0x40);
    let mut metai_key = [0u8; 16];
    metai_key.copy_from_slice(&metai[0..16]);
    let mut metai_iv = [0u8; 16];
    metai_iv.copy_from_slice(&metai[32..48]);
    aes_ctr(&metai_key, &metai_iv, &mut hdr[off_metah..off_metah + enc_len]);

    // ---- encrypt metadata info with keyset erk/riv
    let mut mi = hdr[off_metai..off_metai + 0x40].to_vec();
    let mut riv = [0u8; 16];
    riv.copy_from_slice(&ks.riv[..16]);
    aes_cbc_encrypt(&ks.erk, &riv, &mut mi);
    hdr[off_metai..off_metai + 0x40].copy_from_slice(&mi);

    // ---- NPDRM layer on metadata info
    if cfg.self_type == 8 {
        let mut kk = [0u8; 16];
        kk.copy_from_slice(&np_klic_key.erk[..16]);
        aes_ecb_decrypt_block(&kk, &mut npdrm_key);
        let zero_iv = [0u8; 16];
        let mut blk = hdr[off_metai..off_metai + 0x40].to_vec();
        aes_cbc_encrypt(&npdrm_key, &zero_iv, &mut blk);
        hdr[off_metai..off_metai + 0x40].copy_from_slice(&blk);
    }

    // ---- encrypt section data
    if let Some(p) = progress { p(92, "encrypting sections"); }
    for (i, s) in secs.iter_mut().enumerate() {
        if metash[i].encrypted != METADATA_SECTION_ENCRYPTED { continue; }
        let iv_idx = metash[i].iv_index as usize;
        let key_idx = metash[i].key_index as usize;
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&keys[iv_idx * 0x10..iv_idx * 0x10 + 16]);
        let kslice = keys[key_idx * 0x10..key_idx * 0x10 + 16].to_vec();
        aes_ctr(&kslice, &iv, &mut s.data);
    }

    // ---- assemble
    let mut out = vec![0u8; total_len];
    out[..header_len].copy_from_slice(&hdr);
    for s in &secs {
        let o = s.offset;
        out[o..o + s.data.len()].copy_from_slice(&s.data);
    }

    if let Some(p) = progress { p(100, "done"); }
    Ok(out)
}

// Bit-exact zlib deflate at level 6. scetool calls zlib compress2(dest, &len,
// src, srclen, Z_DEFAULT_COMPRESSION); the compressed sizes are part of the
// SELF layout, so the backend has to be real zlib and not miniz.
fn zlib_compress(data: &[u8]) -> Vec<u8> {
    use zlib_rs::{compress_bound, compress_slice, DeflateConfig, Method, ReturnCode, Strategy};
    let cfg = DeflateConfig {
        level: 6,
        method: Method::Deflated,
        window_bits: 15,
        mem_level: 8,
        strategy: Strategy::Default,
    };
    let mut out = vec![0u8; compress_bound(data.len())];
    let (buf, rc) = compress_slice(&mut out, data, cfg);
    if rc == ReturnCode::StreamEnd || rc == ReturnCode::Ok {
        let n = buf.len();
        out.truncate(n);
        return out;
    }
    data.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The NPDRM keyset the default `BuildCfg` signs with, and its curve.
    fn signing_material() -> (Curve, [u8; 21], Vec<u8>) {
        let missing = Path::new("__no_such_keys_file__");
        let sets = parse_keys(missing).expect("bundled keys");
        let ks = key_for_self(&sets, 8, 0x0004, 0x0001_0000_0000_0000).expect("NPDRM keyset");
        let curve = load_curve(Path::new("__no_such_curves__"), ks.ctype).expect("bundled curve");
        let mut priv_bn = [0u8; 21];
        priv_bn.copy_from_slice(&ks.priv_[..21]);
        (curve, priv_bn, ks.pub_.clone())
    }

    fn mont(c: &Curve) -> Curve {
        let mut cc = c.clone();
        bn_to_mon(&mut cc.a, &cc.p, 20);
        bn_to_mon(&mut cc.b, &cc.p, 20);
        let mut g = cc.g;
        bn_to_mon(&mut g.x, &cc.p, 20);
        bn_to_mon(&mut g.y, &cc.p, 20);
        cc.g = g;
        cc
    }

    /// The old affine double-and-add, kept as the reference the Jacobian
    /// multiply is checked against.
    fn affine_mul(c: &Curve, k: &[u8; 21], base: &Point) -> Point {
        let mut acc = point_zero();
        for i in 0..21 {
            let mut mask = 0x80u8;
            while mask != 0 {
                let t = acc;
                point_double(c, &mut acc, &t);
                if k[i] & mask != 0 {
                    let t2 = acc;
                    point_add(c, &mut acc, &t2, base);
                }
                mask >>= 1;
            }
        }
        acc
    }



    #[test]
    fn jacobian_point_mul_matches_the_affine_reference() {
        let (curve, _, _) = signing_material();
        let cc = mont(&curve);

        let scalars: [[u8; 21]; 4] = [
            {
                let mut k = [0u8; 21];
                k[20] = 1; // G
                k
            },
            {
                let mut k = [0u8; 21];
                k[20] = 2; // 2G - exercises the double path
                k
            },
            {
                // -G (mod n): x is unchanged, y is the negation.
                let mut k = curve.n;
                let mut one = [0u8; 21];
                one[20] = 1;
                bn_sub(&mut k, &curve.n, &one, &curve.n, 21);
                k
            },
            {
                // A mixed-bit scalar.
                let mut k = [0u8; 21];
                k[1..].copy_from_slice(&[
                    0x9E, 0x37, 0x79, 0xB9, 0x7F, 0x4A, 0x7C, 0x15, 0x12, 0x34, 0x56, 0x78,
                    0x9A, 0xBC, 0xDE, 0xF0, 0x11, 0x22, 0x33, 0x44,
                ]);
                k
            },
        ];

        for (i, k) in scalars.iter().enumerate() {
            let mut got = point_zero();
            point_mul(&cc, &mut got, k, &cc.g);
            let want = affine_mul(&cc, k, &cc.g);
            assert_eq!(got.x, want.x, "scalar {i}: x differs");
            assert_eq!(got.y, want.y, "scalar {i}: y differs");
        }
    }

    fn elf64_two_loads(a: &[u8], b: &[u8]) -> Vec<u8> {
        const EHDR: usize = 64;
        const PHDR: usize = 56;
        let phoff = EHDR;
        let doff = phoff + 2 * PHDR;
        let mut buf = vec![0u8; doff + a.len() + b.len()];
        buf[0..4].copy_from_slice(b"ELF");
        buf[4] = 2;
        buf[5] = 2;
        buf[6] = 1;
        buf[7] = 102;
        buf[16..18].copy_from_slice(&2u16.to_be_bytes());
        buf[18..20].copy_from_slice(&21u16.to_be_bytes());
        buf[20..24].copy_from_slice(&1u32.to_be_bytes());
        buf[24..32].copy_from_slice(&0x10000000u64.to_be_bytes());
        buf[32..40].copy_from_slice(&(phoff as u64).to_be_bytes());
        buf[52..54].copy_from_slice(&64u16.to_be_bytes());
        buf[54..56].copy_from_slice(&(PHDR as u16).to_be_bytes());
        buf[56..58].copy_from_slice(&2u16.to_be_bytes());
        for (i, (seg_off, seg_len)) in [(doff, a.len()), (doff + a.len(), b.len())].iter().enumerate() {
            let p = phoff + i * PHDR;
            buf[p..p + 4].copy_from_slice(&1u32.to_be_bytes());
            buf[p + 4..p + 8].copy_from_slice(&7u32.to_be_bytes());
            buf[p + 8..p + 16].copy_from_slice(&(*seg_off as u64).to_be_bytes());
            buf[p + 16..p + 24].copy_from_slice(&0x10000000u64.to_be_bytes());
            buf[p + 24..p + 32].copy_from_slice(&0x10000000u64.to_be_bytes());
            buf[p + 32..p + 40].copy_from_slice(&(*seg_len as u64).to_be_bytes());
            buf[p + 40..p + 48].copy_from_slice(&(*seg_len as u64).to_be_bytes());
            buf[p + 48..p + 56].copy_from_slice(&0x10u64.to_be_bytes());
        }
        buf[doff..doff + a.len()].copy_from_slice(a);
        buf[doff + a.len()..].copy_from_slice(b);
        buf
    }

    #[test]
    fn a_two_segment_elf_compresses_in_parallel_and_signs() {
        // Two PT_LOAD segments over 64 KiB each take the threaded compress
        // path; the result must be a valid SCE header with both sections
        // compressed and smaller than the input.
        let mut a = Vec::new();
        let mut b = Vec::new();
        for i in 0..80 * 1024u32 {
            a.extend_from_slice(&[0x7C, 0x08, 0x02, 0xA6, 0x4E, 0x80, 0x00, 0x20]);
            b.extend_from_slice(&[0x38, 0x60, (i & 0xFF) as u8, 0x00, 0x48, 0x00, 0x00, 0x0C]);
        }
        let elf = elf64_two_loads(&a, &b);
        let cfg = BuildCfg::default();
        let out = build_hen_self(&elf, &cfg, Path::new("__no_such_keys_file__"), None)
            .expect("two-segment build");
        assert_eq!(&out[0..4], &0x5343_4500u32.to_be_bytes(), "SCE magic");
        assert!(out.len() < elf.len(), "compressed output should be smaller");
    }

    #[test]
    fn public_key_in_the_keyset_is_priv_g() {
        // Pins the keyset's pub field (x||y, big-endian, plain domain) to what
        // the scalar multiply produces: a Jacobian bug would break both the
        // signature and this equality.
        let (curve, priv_bn, pub_raw) = signing_material();
        assert!(pub_raw.len() >= 40, "keyset carries no public key");
        let cc = mont(&curve);
        let mut q = point_zero();
        point_mul(&cc, &mut q, &priv_bn, &cc.g);
        let mut x = q.x;
        let mut y = q.y;
        bn_from_mon(&mut x, &cc.p, 20);
        bn_from_mon(&mut y, &cc.p, 20);
        assert_eq!(&x[..], &pub_raw[..20], "pub x");
        assert_eq!(&y[..], &pub_raw[20..40], "pub y");
    }

    #[test]
    fn ecdsa_signature_verifies_against_the_keyset_public_key() {
        let (curve, priv_bn, pub_raw) = signing_material();
        let hash: [u8; 20] = sha1(b"ps3 aio self-check");
        let (r, s) = ecdsa_sign(&curve, &priv_bn, &hash).expect("sign");

        let cc = mont(&curve);
        let n = &curve.n;

        // Q from the stored public key, in the Montgomery domain.
        let mut q = Point { x: [0u8; 20], y: [0u8; 20] };
        q.x.copy_from_slice(&pub_raw[..20]);
        q.y.copy_from_slice(&pub_raw[20..40]);
        bn_to_mon(&mut q.x, &curve.p, 20);
        bn_to_mon(&mut q.y, &curve.p, 20);

        // w = s^-1 mod n
        let mut sm = s;
        bn_to_mon(&mut sm, n, 21);
        let mut w = [0u8; 21];
        bn_mon_inv(&mut w, &sm, n, 21); // mont(1/s)

        // u1 = e*w mod n, u2 = r*w mod n (computed in the Montgomery domain)
        let mut e = [0u8; 21];
        e[1..].copy_from_slice(&hash);
        bn_reduce(&mut e, n, 21);
        let mut em = e;
        bn_to_mon(&mut em, n, 21);
        let mut u1m = [0u8; 21];
        bn_mon_mul(&mut u1m, &em, &w, n, 21);
        let mut u1 = u1m;
        bn_from_mon(&mut u1, n, 21);

        // ecdsa_sign already returns r as the 21-byte field R = [0] ++ x.
        let rr = r;
        let mut rrm = rr;
        bn_to_mon(&mut rrm, n, 21);
        let mut u2m = [0u8; 21];
        bn_mon_mul(&mut u2m, &rrm, &w, n, 21);
        let mut u2 = u2m;
        bn_from_mon(&mut u2, n, 21);

        // P = u1*G + u2*Q
        let mut p1 = point_zero();
        point_mul(&cc, &mut p1, &u1, &cc.g);
        let mut p2 = point_zero();
        point_mul(&cc, &mut p2, &u2, &q);
        let mut p = point_zero();
        point_add(&cc, &mut p, &p1, &p2);

        let mut px = p.x;
        bn_from_mon(&mut px, &curve.p, 20);
        let mut vx = [0u8; 21];
        vx[1..].copy_from_slice(&px);
        bn_reduce(&mut vx, n, 21);
        let mut r_red = rr;
        bn_reduce(&mut r_red, n, 21);
        assert_eq!(vx, r_red, "signature does not verify");
    }
}
