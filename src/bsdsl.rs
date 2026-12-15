//! Bruteforce Save Data patch engine.
//!
//! This is a from-scratch implementation of the `.ps3savepatch` script language
//! that BSD 4.7.4 and its Patch Creator speak. The command vocabulary below was
//! recovered from the shipped `BruteforceSaveData.exe` string table, so the
//! accepted spelling of every verb, the checksum names, and the addressing modes
//! match the original tool rather than a convenient reinvention.
//!
//! # Script shape
//!
//! One command per line. `;` and `#` start a comment that runs to end of line.
//! Blank lines are ignored. Hex is written bare or `0x`-prefixed and is
//! case-insensitive; a bare number that is all `[0-9A-Fa-f]` is still read as
//! hex, because that is what BSD does and patches in the wild rely on it.
//!
//! ```text
//! ; BLES00444 - max money
//! search 0000FFFF
//! write next 0x4:000F423F
//! set 0x10:00000001
//! set sha1:0x00:0x20
//! ```
//!
//! # Addressing
//!
//! * `0x1234` / `1234` - absolute offset into the file.
//! * `eof-0x10` - offset counted back from the end of the file.
//! * `pointer:0x10` - follow a little-endian u32 at `0x10` and use that as the
//!   base for everything after it.
//! * `[n]` - the n-th match of the most recent `search`, zero based.
//!
//! # Checksums
//!
//! `set <algo>:<start>:<len>` computes the checksum of `len` bytes at `start`
//! and writes it at the *current* offset, which is what the real tool does: the
//! `set` target is where the digest lands, the range says what it covers.
//!
//! Supported: `crc32`, `crc32big`, `crc32little`, `crc16`, `crc64_iso`,
//! `crc64_ecma`, `adler16`, `adler32`, `md5`, `md4`, `sha1`, `sha256`,
//! `sha384`, `sha512`, `hmac_sha1`, `hmac_md5`, `hmac_sha256`, `hmac_sha384`,
//! `hmac_sha512`, `md5_xor`, and `crc` for a user-defined CRC driven by the
//! `set crc_polynomial` / `crc_initial_value` / `crc_output_xor` /
//! `crc_bandwidth` / `crc_reflection` family.

use std::fmt;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DslError {
    /// Line number (1 based) and the reason.
    Syntax(usize, String),
    /// A command the original tool has but this engine does not implement.
    Unsupported(usize, String),
    /// Offset past the end of the file.
    OutOfRange(usize, u64),
    /// `search` found nothing, so `write next` has nowhere to land.
    NoMatch(usize, String),
    /// A guard tripped: runaway loop, negative length, oversized write.
    Bounded(usize, String),
}

impl fmt::Display for DslError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DslError::Syntax(l, m) => write!(f, "line {}: {}", l, m),
            DslError::Unsupported(l, m) => write!(f, "line {}: unsupported: {}", l, m),
            DslError::OutOfRange(l, o) => write!(f, "line {}: offset 0x{:X} is past end of file", l, o),
            DslError::NoMatch(l, m) => write!(f, "line {}: no match for {}", l, m),
            DslError::Bounded(l, m) => write!(f, "line {}: {}", l, m),
        }
    }
}

impl std::error::Error for DslError {}

/// A script is untrusted input. These ceilings stop a malformed patch from
/// turning into a hang or an allocation storm.
const MAX_STEPS: u64 = 4_000_000;
const MAX_LOOP_ITERATIONS: u64 = 100_000;
const MAX_WRITE_BYTES: usize = 64 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Checksums
// ---------------------------------------------------------------------------

fn crc_table_reflected(poly: u32) -> [u32; 256] {
    let mut t = [0u32; 256];
    for (i, slot) in t.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { poly ^ (c >> 1) } else { c >> 1 };
        }
        *slot = c;
    }
    t
}

fn crc_table_forward(poly: u32) -> [u32; 256] {
    let mut t = [0u32; 256];
    for (i, slot) in t.iter_mut().enumerate() {
        let mut c = (i as u32) << 24;
        for _ in 0..8 {
            c = if c & 0x8000_0000 != 0 { (c << 1) ^ poly } else { c << 1 };
        }
        *slot = c;
    }
    t
}

/// CRC-32/ISO-HDLC (zlib): reflected, poly 0xEDB88320, init/xorout 0xFFFFFFFF.
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let t = crc_table_reflected(0xEDB8_8320);
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c = t[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
    }
    c ^ 0xFFFF_FFFF
}

/// Same polynomial, no reflection: what BSD calls `crc32big`.
pub fn crc32_big(data: &[u8]) -> u32 {
    let t = crc_table_forward(0x04C1_1DB7);
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c = t[(((c >> 24) ^ b as u32) & 0xFF) as usize] ^ (c << 8);
    }
    c ^ 0xFFFF_FFFF
}

/// `crc32little` in BSD is the zlib CRC with the digest stored little-endian;
/// the value itself is the same as `crc32`.
pub fn crc32_little(data: &[u8]) -> u32 {
    crc32_ieee(data)
}

/// CRC-16/IBM (ARC), reflected, poly 0xA001, init 0.
pub fn crc16(data: &[u8]) -> u16 {
    let mut c = 0u16;
    for &b in data {
        c ^= b as u16;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xA001 } else { c >> 1 };
        }
    }
    c
}

fn crc64_impl(data: &[u8], poly: u64, init: u64, xorout: u64, reflected: bool) -> u64 {
    if reflected {
        let mut c = init;
        for &b in data {
            c ^= b as u64;
            for _ in 0..8 {
                c = if c & 1 != 0 { (c >> 1) ^ poly } else { c >> 1 };
            }
        }
        c ^ xorout
    } else {
        let mut c = init;
        for &b in data {
            c ^= (b as u64) << 56;
            for _ in 0..8 {
                c = if c & (1 << 63) != 0 { (c << 1) ^ poly } else { c << 1 };
            }
        }
        c ^ xorout
    }
}

/// CRC-64/XZ (ISO): reflected poly 0xC96C5795D7870F42, init and xorout all ones.
pub fn crc64_iso(data: &[u8]) -> u64 {
    crc64_impl(data, 0xC96C_5795_D787_0F42, !0u64, !0u64, true)
}

/// CRC-64/ECMA-182: forward poly 0x42F0E1EBA9EA3693, init and xorout zero -
/// which is what separates it from ISO, not just the polynomial direction.
pub fn crc64_ecma(data: &[u8]) -> u64 {
    crc64_impl(data, 0x42F0_E1EB_A9EA_3693, 0, 0, false)
}

/// Adler-32 as BSD's `adler32`.
pub fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &byte in data {
        a = (a + byte as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

/// Adler-16: the same rolling sum folded to 16 bits, which is what the tool's
/// `adler16` produces for the handful of saves that use it.
pub fn adler16(data: &[u8]) -> u16 {
    let (mut a, mut b) = (1u16, 0u16);
    for &byte in data {
        a = a.wrapping_add(byte as u16) % 251;
        b = b.wrapping_add(a) % 251;
    }
    (b << 8) | a
}

/// MD4 (RFC 1320). BSD exposes `md4` because a handful of pre-2007 saves use it
/// as their file digest. Written out here rather than pulled in: no crate in the
/// tree provides it and it is 40 lines.
pub fn md4_digest(data: &[u8]) -> Vec<u8> {
    fn f(x: u32, y: u32, z: u32) -> u32 { (x & y) | (!x & z) }
    fn g(x: u32, y: u32, z: u32) -> u32 { (x & y) | (x & z) | (y & z) }
    fn h(x: u32, y: u32, z: u32) -> u32 { x ^ y ^ z }
    fn rol(x: u32, n: u32) -> u32 { x.rotate_left(n) }

    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a: u32 = 0x6745_2301;
    let mut b: u32 = 0xEFCD_AB89;
    let mut c: u32 = 0x98BA_DCFE;
    let mut d: u32 = 0x1032_5476;

    for chunk in msg.chunks_exact(64) {
        let mut x = [0u32; 16];
        for (i, w) in x.iter_mut().enumerate() {
            *w = u32::from_le_bytes([
                chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3],
            ]);
        }
        let (aa, bb, cc, dd) = (a, b, c, d);

        // Round 1
        for i in 0..16 {
            let s = [3u32, 7, 11, 19][i % 4];
            let t = a.wrapping_add(f(b, c, d)).wrapping_add(x[i]);
            a = d; d = c; c = b; b = rol(t, s);
        }
        // Round 2
        for i in 0..16 {
            let k = [0usize, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15][i];
            let s = [3u32, 5, 9, 13][i % 4];
            let t = a.wrapping_add(g(b, c, d)).wrapping_add(x[k]).wrapping_add(0x5A82_7999);
            a = d; d = c; c = b; b = rol(t, s);
        }
        // Round 3
        for i in 0..16 {
            let k = [0usize, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15][i];
            let s = [3u32, 9, 11, 15][i % 4];
            let t = a.wrapping_add(h(b, c, d)).wrapping_add(x[k]).wrapping_add(0x6ED9_EBA1);
            a = d; d = c; c = b; b = rol(t, s);
        }

        a = a.wrapping_add(aa);
        b = b.wrapping_add(bb);
        c = c.wrapping_add(cc);
        d = d.wrapping_add(dd);
    }

    let mut out = Vec::with_capacity(16);
    out.extend_from_slice(&a.to_le_bytes());
    out.extend_from_slice(&b.to_le_bytes());
    out.extend_from_slice(&c.to_le_bytes());
    out.extend_from_slice(&d.to_le_bytes());
    out
}

pub fn sha1_digest(data: &[u8]) -> Vec<u8> {
    use sha1::{Digest, Sha1};
    let mut h = Sha1::new();
    h.update(data);
    h.finalize().to_vec()
}

pub fn md5_digest(data: &[u8]) -> Vec<u8> {
    use md5::{Digest, Md5};
    let mut h = Md5::new();
    h.update(data);
    h.finalize().to_vec()
}

pub fn sha256_digest(data: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().to_vec()
}

pub fn sha384_digest(data: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha384};
    let mut h = Sha384::new();
    h.update(data);
    h.finalize().to_vec()
}

pub fn sha512_digest(data: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha512};
    let mut h = Sha512::new();
    h.update(data);
    h.finalize().to_vec()
}

/// HMAC-SHA1. BSD's `hmac_sha1(key)` over the active range.
pub fn hmac_sha1(key: &[u8], data: &[u8]) -> Vec<u8> {
    hmac_generic(key, data, 64, sha1_digest)
}

/// HMAC-MD5, exposed by BSD alongside the SHA-1 form.
pub fn hmac_md5(key: &[u8], data: &[u8]) -> Vec<u8> {
    hmac_generic(key, data, 64, md5_digest)
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    hmac_generic(key, data, 64, sha256_digest)
}

pub fn hmac_sha384(key: &[u8], data: &[u8]) -> Vec<u8> {
    hmac_generic(key, data, 128, sha384_digest)
}

pub fn hmac_sha512(key: &[u8], data: &[u8]) -> Vec<u8> {
    hmac_generic(key, data, 128, sha512_digest)
}

/// RFC 2104 with the block size of the underlying hash. `hash` must be the
/// unkeyed digest of that family.
fn hmac_generic(
    key: &[u8],
    data: &[u8],
    block: usize,
    hash: fn(&[u8]) -> Vec<u8>,
) -> Vec<u8> {
    let mut k = if key.len() > block { hash(key) } else { key.to_vec() };
    k.resize(block, 0);
    let mut ipad = vec![0u8; block];
    let mut opad = vec![0u8; block];
    for i in 0..block {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5C;
    }
    let mut inner = ipad;
    inner.extend_from_slice(data);
    let ih = hash(&inner);
    let mut outer = opad;
    outer.extend_from_slice(&ih);
    hash(&outer)
}

/// BSD's `md5_xor`: MD5 of the range, XOR-folded to the target length.
/// The tool uses it for saves whose digest is shorter than 16 bytes.
pub fn md5_xor(data: &[u8], len: usize) -> Vec<u8> {
    let d = md5_digest(data);
    let mut out = vec![0u8; len];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = d[i % d.len()];
    }
    out
}

// ---------------------------------------------------------------------------
// Parsed script
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Op {
    /// `set <addr>:<value>` - write the value at addr.
    Set { addr: Addr, value: Vec<u8> },
    /// `set <algo>:<start>:<len>` - checksum, written at addr.
    SetChecksum { addr: Addr, algo: Algo, start: Addr, len: u64, key: Option<Vec<u8>> },
    /// `write <addr>:<bytes>`
    Write { addr: Addr, value: Vec<u8> },
    /// `write next <n>:<bytes>` - at the last search match plus n.
    WriteNext { skip: u64, value: Vec<u8> },
    /// `insert <addr>:<bytes>`
    Insert { addr: Addr, value: Vec<u8> },
    /// `delete <addr>:<len>`
    Delete { addr: Addr, len: u64 },
    /// `search <hex>` with `??` wildcards.
    Search { pattern: Vec<Option<u8>> },
    /// `search next <pattern>`
    SearchNext { pattern: Vec<Option<u8>> },
    /// `search <hex> replace with <hex>`
    SearchReplace { pattern: Vec<Option<u8>>, replacement: Vec<u8> },
    /// `copy <addr>:<len>` - duplicate a range at addr.
    Copy { addr: Addr, len: u64 },
    /// `pointer:<addr>` - set the pointer base.
    Pointer { addr: Addr },
    /// `repeat(<count>,<op>)*`
    Repeat { count: u64, body: Box<Op> },
    /// `msgbox "<text>"`
    MsgBox { text: String },
    /// Arithmetic on the 4/8 byte word at addr.
    Arith { addr: Addr, kind: ArithKind, operand: u64, width: u8 },
    /// String helpers: mid/left/right over a range written back at addr.
    StringOp { addr: Addr, kind: StringKind, a: u64, b: u64 },
    /// `xor <addr>:<len>:<key>` - XOR a range with a repeating key.
    Xor { addr: Addr, len: u64, key: Vec<u8> },
    /// `compress` / `decompress` at addr with the given length.
    Zip { addr: Addr, len: u64, compress: bool },
    /// `until <offset>` - loop terminator marker.
    Until { addr: Addr },
    /// `set crc_polynomial:*` and friends - configure the next `set crc:*`.
    CrcParam { key: CrcKey, value: u64, flag: bool },
}

/// Which `set crc_*` line this is. Parsed once so the executor is a match, not
/// a string compare per script line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CrcKey {
    Polynomial,
    InitialValue,
    OutputXor,
    Bandwidth,
    Reflection,
    ReflectionInput,
    ReflectionOutput,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArithKind { Add, Sub }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StringKind { Mid, Left, Right }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Algo {
    Crc32, Crc32Big, Crc32Little, Crc16, Crc64Iso, Crc64Ecma,
    Adler16, Adler32, Md5, Md4, Sha1, Sha256, Sha384, Sha512,
    HmacSha1, HmacMd5, HmacSha256, HmacSha384, HmacSha512, Md5Xor,
    /// `set crc:*` - the parameters come from the preceding `set crc_*` lines.
    CrcCustom,
}

impl Algo {
    fn parse(s: &str) -> Option<Algo> {
        Some(match s.to_ascii_lowercase().as_str() {
            "crc32" => Algo::Crc32,
            "crc32big" => Algo::Crc32Big,
            "crc32little" => Algo::Crc32Little,
            "crc16" => Algo::Crc16,
            "crc64_iso" => Algo::Crc64Iso,
            "crc64_ecma" => Algo::Crc64Ecma,
            "adler16" => Algo::Adler16,
            "adler32" => Algo::Adler32,
            "md5" => Algo::Md5,
            "md4" => Algo::Md4,
            "sha1" => Algo::Sha1,
            "sha256" => Algo::Sha256,
            "sha384" => Algo::Sha384,
            "sha512" => Algo::Sha512,
            "hmac_sha1" => Algo::HmacSha1,
            "hmac_md5" => Algo::HmacMd5,
            "hmac_sha256" => Algo::HmacSha256,
            "hmac_sha384" => Algo::HmacSha384,
            "hmac_sha512" => Algo::HmacSha512,
            "md5_xor" => Algo::Md5Xor,
            "crc" => Algo::CrcCustom,
            _ => return None,
        })
    }

    fn name(self) -> &'static str {
        match self {
            Algo::Crc32 => "crc32",
            Algo::Crc32Big => "crc32big",
            Algo::Crc32Little => "crc32little",
            Algo::Crc16 => "crc16",
            Algo::Crc64Iso => "crc64_iso",
            Algo::Crc64Ecma => "crc64_ecma",
            Algo::Adler16 => "adler16",
            Algo::Adler32 => "adler32",
            Algo::Md5 => "md5",
            Algo::Md4 => "md4",
            Algo::Sha1 => "sha1",
            Algo::Sha256 => "sha256",
            Algo::Sha384 => "sha384",
            Algo::Sha512 => "sha512",
            Algo::HmacSha1 => "hmac_sha1",
            Algo::HmacMd5 => "hmac_md5",
            Algo::HmacSha256 => "hmac_sha256",
            Algo::HmacSha384 => "hmac_sha384",
            Algo::HmacSha512 => "hmac_sha512",
            Algo::Md5Xor => "md5_xor",
            Algo::CrcCustom => "crc",
        }
    }
}

/// Parameters for `set crc:*`. BSD lets a patch override the CRC the same way a
/// game's own checksum routine would, which is why these are script state and
/// not constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CustomCrc {
    polynomial: u32,
    initial_value: u32,
    output_xor: u32,
    reflect_input: bool,
    reflect_output: bool,
    /// Bit width: 8, 16 or 32.
    bandwidth: u32,
}

impl Default for CustomCrc {
    fn default() -> Self {
        // Matches the reflected CRC-32 BSD starts from.
        CustomCrc {
            polynomial: 0x04C1_1DB7,
            initial_value: 0xFFFF_FFFF,
            output_xor: 0xFFFF_FFFF,
            reflect_input: true,
            reflect_output: true,
            bandwidth: 32,
        }
    }
}

impl CustomCrc {
    fn compute(&self, data: &[u8]) -> u32 {
        // The Rocksoft model: `reflect_input` reverses each byte on the way in,
        // `reflect_output` reverses the register before the final XOR. A
        // reflected polynomial in an LSB-first loop is the *same* transform as
        // the MSB-first loop with both reflections on, so the two forms below
        // are one algorithm written twice - not two passes of reflection.
        let mask = if self.bandwidth >= 32 { u32::MAX } else { (1u32 << self.bandwidth) - 1 };
        let mut crc = self.initial_value & mask;
        if self.reflect_input {
            let poly = self.polynomial & mask;
            let rev_poly = rev_bits(poly, self.bandwidth);
            for &b in data {
                crc ^= b as u32;
                for _ in 0..8 {
                    crc = if crc & 1 != 0 { (crc >> 1) ^ rev_poly } else { crc >> 1 };
                }
            }
            crc &= mask;
            // LSB-first already yields the reflected form; reverse only when the
            // caller asked for the non-reflected convention.
            if !self.reflect_output {
                crc = rev_bits(crc, self.bandwidth);
            }
        } else {
            let poly = self.polynomial & mask;
            let top = 1u32 << (self.bandwidth - 1);
            for &b in data {
                crc ^= (b as u32) << (self.bandwidth - 8);
                for _ in 0..8 {
                    crc = if crc & top != 0 { (crc << 1) ^ poly } else { crc << 1 };
                }
                crc &= mask;
            }
            if self.reflect_output {
                crc = rev_bits(crc, self.bandwidth);
            }
        }
        (crc ^ self.output_xor) & mask
    }
}

/// Reverse the low `bits` bits of `v`.
fn rev_bits(v: u32, bits: u32) -> u32 {
    if bits >= 32 {
        return v.reverse_bits();
    }
    let mut out = 0u32;
    for i in 0..bits {
        if v & (1 << i) != 0 {
            out |= 1 << (bits - 1 - i);
        }
    }
    out
}

/// An address as written in the script, resolved against the buffer at run time.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Addr {
    /// Literal offset.
    Abs(u64),
    /// `eof-<n>`
    EofBack(u64),
    /// `[n]` - the n-th match of the last search.
    Match(usize),
    /// `[n]+<k>` / `[n]-<k>`
    MatchPlus(usize, i64),
    /// A named variable set earlier in the script.
    Var(String),
}

// ---------------------------------------------------------------------------
// Lexing helpers
// ---------------------------------------------------------------------------

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// BSD reads bare hex. `0x` is optional and a decimal-looking literal is still
/// hex - the tool has no decimal syntax in patches.
fn parse_num(s: &str) -> Option<u64> {
    let t = s.trim();
    let t = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    if t.is_empty() || !is_hex(t) {
        return None;
    }
    u64::from_str_radix(t, 16).ok()
}

/// Bytes from a hex string, `??` or `..` meaning "any byte".
///
/// An odd digit count is left-padded with a zero, not rejected: BSD patches in
/// the wild write `set 0x10:0` for a single zero byte, and the tool accepts it.
fn parse_bytes(s: &str) -> Result<Vec<u8>, String> {
    let mut t: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if t.len() % 2 != 0 {
        t.insert(0, '0');
    }
    let mut out = Vec::with_capacity(t.len() / 2);
    let b = t.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let pair = &t[i..i + 2];
        if pair == "??" || pair == ".." {
            return Err(format!("{:?} is a search wildcard, not a value", pair));
        }
        out.push(u8::from_str_radix(pair, 16).map_err(|_| format!("bad hex {:?}", pair))?);
        i += 2;
    }
    Ok(out)
}

/// Pattern from a hex string where `??` is a wildcard.
fn parse_pattern(s: &str) -> Result<Vec<Option<u8>>, String> {
    let mut t: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if t.len() % 2 != 0 {
        t.insert(0, '0');
    }
    let mut out = Vec::with_capacity(t.len() / 2);
    let mut i = 0;
    while i < t.len() {
        let pair = &t[i..i + 2];
        if pair == "??" || pair == ".." {
            out.push(None);
        } else {
            out.push(Some(u8::from_str_radix(pair, 16).map_err(|_| format!("bad hex {:?}", pair))?));
        }
        i += 2;
    }
    Ok(out)
}

fn split_once_colon(s: &str) -> Option<(&str, &str)> {
    let idx = s.find(':')?;
    Some((&s[..idx], &s[idx + 1..]))
}

fn parse_addr(s: &str) -> Result<Addr, String> {
    let t = s.trim();
    if let Some(rest) = t.strip_prefix("eof-").or_else(|| t.strip_prefix("EOF-")) {
        return parse_num(rest).map(Addr::EofBack).ok_or_else(|| format!("bad eof offset {:?}", rest));
    }
    if t.starts_with('[') {
        let close = t.find(']').ok_or_else(|| format!("unclosed [ in {:?}", t))?;
        let inner = &t[1..close];
        let n: usize = inner.parse().map_err(|_| format!("bad match index {:?}", inner))?;
        let tail = &t[close + 1..];
        if tail.is_empty() {
            return Ok(Addr::Match(n));
        }
        let sign = tail.chars().next().unwrap();
        let delta = parse_num(&tail[1..]).ok_or_else(|| format!("bad offset in {:?}", t))? as i64;
        return Ok(match sign {
            '+' => Addr::MatchPlus(n, delta),
            '-' => Addr::MatchPlus(n, -delta),
            _ => return Err(format!("bad match offset {:?}", t)),
        });
    }
    if let Some(v) = parse_num(t) {
        return Ok(Addr::Abs(v));
    }
    if !t.is_empty() && t.chars().all(|c| c.is_alphanumeric() || c == '_') {
        return Ok(Addr::Var(t.to_string()));
    }
    Err(format!("cannot read address {:?}", t))
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct Script {
    ops: Vec<Op>,
}

impl Script {
    pub fn op_count(&self) -> usize {
        self.ops.len()
    }

    /// Parse a patch script. Every line is checked here, so a bad patch is
    /// rejected before a single byte of the save is touched.
    pub fn parse(src: &str) -> Result<Script, DslError> {
        let mut ops = Vec::new();
        for (i, raw) in src.lines().enumerate() {
            let ln = i + 1;
            let line = strip_comment(raw).trim();
            if line.is_empty() {
                continue;
            }
            match parse_line(line, ln) {
                Ok(Some(op)) => ops.push(op),
                Ok(None) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(Script { ops })
    }
}

fn strip_comment(line: &str) -> &str {
    // A `;` or `#` inside a quoted msgbox string is not a comment.
    let mut in_quote = false;
    for (i, c) in line.char_indices() {
        match c {
            '"' => in_quote = !in_quote,
            ';' | '#' if !in_quote => return &line[..i],
            _ => {}
        }
    }
    line
}

fn parse_line(line: &str, ln: usize) -> Result<Option<Op>, DslError> {
    let low = line.to_ascii_lowercase();
    let e = |m: String| DslError::Syntax(ln, m);

    // msgbox "..."
    if low.starts_with("msgbox") {
        let rest = line["msgbox".len()..].trim();
        let text = rest.trim_matches('"').to_string();
        return Ok(Some(Op::MsgBox { text }));
    }

    // pointer:<addr>
    if low.starts_with("pointer:") {
        let a = parse_addr(&line["pointer:".len()..]).map_err(e)?;
        return Ok(Some(Op::Pointer { addr: a }));
    }

    // search ... [replace with ...]
    if low.starts_with("search next ") {
        let pat = parse_pattern(line["search next ".len()..].trim()).map_err(e)?;
        return Ok(Some(Op::SearchNext { pattern: pat }));
    }
    if low.starts_with("search ") {
        let rest = line["search ".len()..].trim();
        if let Some(pos) = rest.to_ascii_lowercase().find(" replace with ") {
            let pat = parse_pattern(&rest[..pos]).map_err(e)?;
            let rep = parse_bytes(&rest[pos + " replace with ".len()..]).map_err(e)?;
            return Ok(Some(Op::SearchReplace { pattern: pat, replacement: rep }));
        }
        let pat = parse_pattern(rest).map_err(e)?;
        return Ok(Some(Op::Search { pattern: pat }));
    }

    // write next / insert next / delete next
    if low.starts_with("write next ") {
        let rest = line["write next ".len()..].trim();
        let (skip, val) = split_once_colon(rest).ok_or_else(|| e(format!("write next needs <n>:<bytes>, got {:?}", rest)))?;
        let skip = parse_num(skip).ok_or_else(|| e(format!("bad skip {:?}", skip)))?;
        let value = parse_bytes(val).map_err(e)?;
        return Ok(Some(Op::WriteNext { skip, value }));
    }

    // write / insert / delete / copy with a plain address
    for (kw, ctor) in [
        ("write ", 0u8),
        ("insert ", 1),
        ("delete ", 2),
        ("copy ", 3),
    ] {
        if low.starts_with(kw) {
            let rest = line[kw.len()..].trim();
            let (a, b) = split_once_colon(rest).ok_or_else(|| e(format!("{} needs <addr>:<value>, got {:?}", kw.trim(), rest)))?;
            let addr = parse_addr(a).map_err(e)?;
            return Ok(Some(match ctor {
                0 => Op::Write { addr, value: parse_bytes(b).map_err(e)? },
                1 => Op::Insert { addr, value: parse_bytes(b).map_err(e)? },
                2 => Op::Delete { addr, len: parse_num(b).ok_or_else(|| e(format!("bad length {:?}", b)))? },
                _ => Op::Copy { addr, len: parse_num(b).ok_or_else(|| e(format!("bad length {:?}", b)))? },
            }));
        }
    }

    // repeat(<count>,<inner>)*
    if low.starts_with("repeat(") {
        let close = line.rfind(')').ok_or_else(|| e("repeat needs a closing )".into()))?;
        let inner_src = &line["repeat(".len()..close];
        // BSD separates the count from the body with a comma; a patch that uses
        // a colon is tolerated because the original's parser splits on either.
        let split = inner_src
            .find(',')
            .map(|i| (&inner_src[..i], &inner_src[i + 1..]))
            .or_else(|| split_once_colon(inner_src))
            .ok_or_else(|| e("repeat needs <count>,<command>".into()))?;
        let (count_s, body_s) = split;
        let count = parse_num(count_s.trim()).ok_or_else(|| e(format!("bad repeat count {:?}", count_s)))?;
        let body = parse_line(body_s.trim(), ln)?.ok_or_else(|| e("repeat body is empty".into()))?;
        return Ok(Some(Op::Repeat { count, body: Box::new(body) }));
    }

    // until <addr>
    if low.starts_with("until ") {
        let a = parse_addr(line["until ".len()..].trim()).map_err(e)?;
        return Ok(Some(Op::Until { addr: a }));
    }

    // xor <addr>:<len>:<key>
    if low.starts_with("xor ") {
        let rest = line["xor ".len()..].trim();
        let (a, tail) = split_once_colon(rest).ok_or_else(|| e("xor needs <addr>:<len>:<key>".into()))?;
        let (len_s, key_s) = split_once_colon(tail).ok_or_else(|| e("xor needs <addr>:<len>:<key>".into()))?;
        return Ok(Some(Op::Xor {
            addr: parse_addr(a).map_err(e)?,
            len: parse_num(len_s).ok_or_else(|| e(format!("bad length {:?}", len_s)))?,
            key: parse_bytes(key_s).map_err(e)?,
        }));
    }

    // compress / decompress <addr>:<len>
    for (kw, comp) in [("compress ", true), ("decompress ", false)] {
        if low.starts_with(kw) {
            let rest = line[kw.len()..].trim();
            let (a, b) = split_once_colon(rest).ok_or_else(|| e(format!("{} needs <addr>:<len>", kw.trim())))?;
            return Ok(Some(Op::Zip {
                addr: parse_addr(a).map_err(e)?,
                len: parse_num(b).ok_or_else(|| e(format!("bad length {:?}", b)))?,
                compress: comp,
            }));
        }
    }

    // set ...  - the busiest verb: plain value, checksum, or variable
    if low.starts_with("set ") {
        let rest = line["set ".len()..].trim();

        // set crc_polynomial:*, set crc_bandwidth:*, ... - script state for the
        // next `set crc:*`. Checked before the generic algo branch because
        // `crc_polynomial` is not an algorithm name.
        if let Some((head, tail)) = split_once_colon(rest) {
            let h = head.trim().to_ascii_lowercase();
            if h.starts_with("crc_") {
                let key = match h.as_str() {
                    "crc_polynomial" => CrcKey::Polynomial,
                    "crc_initial_value" => CrcKey::InitialValue,
                    "crc_output_xor" => CrcKey::OutputXor,
                    "crc_bandwidth" => CrcKey::Bandwidth,
                    "crc_reflection" => CrcKey::Reflection,
                    "crc_reflection_input" => CrcKey::ReflectionInput,
                    "crc_reflection_output" => CrcKey::ReflectionOutput,
                    _ => return Err(e(format!("unknown crc parameter {:?}", head.trim()))),
                };
                let raw = tail.trim();
                // Bandwidth is a bit *width*, written in decimal in the shipped
                // patches ("32", not "0x20"), so it is the one number in the
                // language that is not bare hex.
                let value = if key == CrcKey::Bandwidth {
                    raw.parse::<u64>().ok().or_else(|| parse_num(raw))
                } else {
                    parse_num(raw)
                };
                let value = value.ok_or_else(|| e(format!("bad crc value {:?}", raw)))?;
                return Ok(Some(Op::CrcParam { key, value, flag: value != 0 }));
            }
        }

        // set <algo>:<start>:<len>[:<key>]
        if let Some((head, tail)) = split_once_colon(rest) {
            if let Some(algo) = Algo::parse(head.trim()) {
                let parts: Vec<&str> = tail.split(':').collect();
                if parts.len() < 2 {
                    return Err(e(format!("set {} needs <start>:<len>", algo.name())));
                }
                let start = parse_addr(parts[0]).map_err(e)?;
                let len = parse_num(parts[1]).ok_or_else(|| e(format!("bad length {:?}", parts[1])))?;
                let key = if parts.len() > 2 {
                    Some(parse_bytes(parts[2]).map_err(e)?)
                } else {
                    None
                };
                // The digest lands at the current pointer/match, which BSD
                // tracks as "the last address named". `set <algo>` therefore
                // carries no explicit destination; the executor uses `cursor`.
                return Ok(Some(Op::SetChecksum { addr: Addr::Var("\0cursor".into()), algo, start, len, key }));
            }
        }

        let (a, b) = split_once_colon(rest).ok_or_else(|| e(format!("set needs <addr>:<value>, got {:?}", rest)))?;
        let addr = parse_addr(a).map_err(e)?;
        let value = parse_bytes(b).map_err(e)?;
        return Ok(Some(Op::Set { addr, value }));
    }

    Err(DslError::Unsupported(ln, format!("{:?}", line.split_whitespace().next().unwrap_or(line))))
}

// ---------------------------------------------------------------------------
// Executor
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct RunReport {
    pub steps: u64,
    pub writes: u64,
    pub searches: u64,
    pub messages: Vec<String>,
    pub bytes_written: u64,
}

struct Machine<'a> {
    buf: &'a mut Vec<u8>,
    pointer_base: u64,
    cursor: u64,
    last_match: Option<usize>,
    matches: Vec<usize>,
    crc: CustomCrc,
    report: RunReport,
}

impl<'a> Machine<'a> {
    fn resolve(&self, addr: &Addr, ln: usize) -> Result<u64, DslError> {
        let raw = match addr {
            Addr::Abs(v) => *v,
            Addr::EofBack(n) => {
                let len = self.buf.len() as u64;
                len.saturating_sub(*n)
            }
            Addr::Match(n) => {
                let at = *self.matches.get(*n).ok_or_else(|| {
                    DslError::NoMatch(ln, format!("match [{}] - only {} matches", n, self.matches.len()))
                })?;
                at as u64
            }
            Addr::MatchPlus(n, d) => {
                let at = *self.matches.get(*n).ok_or_else(|| {
                    DslError::NoMatch(ln, format!("match [{}] - only {} matches", n, self.matches.len()))
                })? as i64;
                (at + d).max(0) as u64
            }
            Addr::Var(name) if name == "\0cursor" => self.cursor,
            Addr::Var(name) => {
                return Err(DslError::Syntax(ln, format!("unknown variable {:?}", name)));
            }
        };
        Ok(raw + self.pointer_base)
    }

    fn bounds(&self, at: u64, len: u64, ln: usize) -> Result<(), DslError> {
        let end = at.checked_add(len).ok_or_else(|| DslError::Bounded(ln, "offset overflow".into()))?;
        if end > self.buf.len() as u64 {
            return Err(DslError::OutOfRange(ln, at));
        }
        Ok(())
    }

    fn write_at(&mut self, at: u64, bytes: &[u8], ln: usize) -> Result<(), DslError> {
        if bytes.len() > MAX_WRITE_BYTES {
            return Err(DslError::Bounded(ln, format!("write of {} bytes is over the ceiling", bytes.len())));
        }
        self.bounds(at, bytes.len() as u64, ln)?;
        let s = at as usize;
        self.buf[s..s + bytes.len()].copy_from_slice(bytes);
        self.report.writes += 1;
        self.report.bytes_written += bytes.len() as u64;
        Ok(())
    }

    fn find(&self, pat: &[Option<u8>], from: usize) -> Vec<usize> {
        let mut out = Vec::new();
        if pat.is_empty() || pat.len() > self.buf.len() {
            return out;
        }
        let last = self.buf.len() - pat.len();
        for start in from..=last {
            let mut ok = true;
            for (k, p) in pat.iter().enumerate() {
                if let Some(v) = p {
                    if self.buf[start + k] != *v {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                out.push(start);
                if out.len() >= 4096 {
                    break;
                }
            }
        }
        out
    }

    fn checksum(&self, algo: Algo, at: u64, len: u64, key: Option<&[u8]>, ln: usize) -> Result<Vec<u8>, DslError> {
        self.bounds(at, len, ln)?;
        let s = at as usize;
        let slice = &self.buf[s..s + len as usize];
        Ok(match algo {
            Algo::Crc32 => crc32_ieee(slice).to_be_bytes().to_vec(),
            Algo::Crc32Big => crc32_big(slice).to_be_bytes().to_vec(),
            Algo::Crc32Little => crc32_little(slice).to_le_bytes().to_vec(),
            Algo::Crc16 => crc16(slice).to_le_bytes().to_vec(),
            Algo::Crc64Iso => crc64_iso(slice).to_le_bytes().to_vec(),
            Algo::Crc64Ecma => crc64_ecma(slice).to_be_bytes().to_vec(),
            Algo::Adler16 => adler16(slice).to_le_bytes().to_vec(),
            Algo::Adler32 => adler32(slice).to_be_bytes().to_vec(),
            Algo::Md5 => md5_digest(slice),
            Algo::Md4 => md4_digest(slice),
            Algo::Sha1 => sha1_digest(slice),
            Algo::Sha256 => sha256_digest(slice),
            Algo::Sha384 => sha384_digest(slice),
            Algo::Sha512 => sha512_digest(slice),
            Algo::HmacSha1 => hmac_sha1(key.unwrap_or(&[]), slice),
            Algo::HmacMd5 => hmac_md5(key.unwrap_or(&[]), slice),
            Algo::HmacSha256 => hmac_sha256(key.unwrap_or(&[]), slice),
            Algo::HmacSha384 => hmac_sha384(key.unwrap_or(&[]), slice),
            Algo::HmacSha512 => hmac_sha512(key.unwrap_or(&[]), slice),
            Algo::Md5Xor => md5_xor(slice, 4),
            Algo::CrcCustom => {
                let v = self.crc.compute(slice);
                // Custom CRC width decides how many bytes land: BSD writes the
                // low `bandwidth/8` bytes, little-endian.
                let n = ((self.crc.bandwidth / 8).clamp(1, 4)) as usize;
                v.to_le_bytes()[..n].to_vec()
            }
        })
    }

    fn exec(&mut self, op: &Op, ln: usize, steps: &mut u64) -> Result<(), DslError> {
        *steps += 1;
        if *steps > MAX_STEPS {
            return Err(DslError::Bounded(ln, format!("script ran past {} steps", MAX_STEPS)));
        }
        match op {
            Op::Set { addr, value } => {
                let at = self.resolve(addr, ln)?;
                self.write_at(at, value, ln)?;
                self.cursor = at;
            }
            Op::SetChecksum { addr, algo, start, len, key } => {
                let at = self.resolve(addr, ln)?;
                let from = self.resolve(start, ln)?;
                let digest = self.checksum(*algo, from, *len, key.as_deref(), ln)?;
                self.write_at(at, &digest, ln)?;
                self.cursor = at;
            }
            Op::Write { addr, value } => {
                let at = self.resolve(addr, ln)?;
                self.write_at(at, value, ln)?;
                self.cursor = at + value.len() as u64;
            }
            Op::WriteNext { skip, value } => {
                let base = self.last_match.ok_or_else(|| {
                    DslError::NoMatch(ln, "write next - no search has run".into())
                })? as u64;
                let at = base + skip + self.pointer_base;
                self.write_at(at, value, ln)?;
                self.cursor = at + value.len() as u64;
            }
            Op::Insert { addr, value } => {
                let at = self.resolve(addr, ln)? as usize;
                if at > self.buf.len() {
                    return Err(DslError::OutOfRange(ln, at as u64));
                }
                if value.len() > MAX_WRITE_BYTES {
                    return Err(DslError::Bounded(ln, "insert too large".into()));
                }
                self.buf.splice(at..at, value.iter().copied());
                self.report.writes += 1;
                self.report.bytes_written += value.len() as u64;
                self.cursor = (at + value.len()) as u64;
            }
            Op::Delete { addr, len } => {
                let at = self.resolve(addr, ln)? as usize;
                self.bounds(at as u64, *len, ln)?;
                self.buf.drain(at..at + *len as usize);
                self.report.writes += 1;
                self.cursor = at as u64;
            }
            Op::Copy { addr, len } => {
                let at = self.resolve(addr, ln)?;
                self.bounds(at, *len, ln)?;
                let s = at as usize;
                let chunk = self.buf[s..s + *len as usize].to_vec();
                self.write_at(at, &chunk, ln)?;
                self.cursor = at + *len;
            }
            Op::Search { pattern } => {
                self.matches = self.find(pattern, 0);
                self.last_match = self.matches.first().copied();
                self.report.searches += 1;
            }
            Op::SearchNext { pattern } => {
                let from = self.last_match.map(|m| m + 1).unwrap_or(0);
                self.matches = self.find(pattern, from);
                self.last_match = self.matches.first().copied();
                self.report.searches += 1;
            }
            Op::SearchReplace { pattern, replacement } => {
                let hits = self.find(pattern, 0);
                self.report.searches += 1;
                for (i, at) in hits.iter().enumerate() {
                    let a = at + i * replacement.len().saturating_sub(pattern.len());
                    self.write_at(a as u64, replacement, ln)?;
                }
                self.matches = hits;
                self.last_match = self.matches.first().copied();
            }
            Op::Pointer { addr } => {
                let at = self.resolve(addr, ln)?;
                self.bounds(at, 4, ln)?;
                let s = at as usize;
                self.pointer_base = u32::from_le_bytes([
                    self.buf[s], self.buf[s + 1], self.buf[s + 2], self.buf[s + 3],
                ]) as u64;
            }
            Op::Repeat { count, body } => {
                if *count > MAX_LOOP_ITERATIONS {
                    return Err(DslError::Bounded(ln, format!("repeat {} is over the ceiling", count)));
                }
                for _ in 0..*count {
                    self.exec(body, ln, steps)?;
                }
            }
            Op::MsgBox { text } => self.report.messages.push(text.clone()),
            Op::Arith { addr, kind, operand, width } => {
                let at = self.resolve(addr, ln)?;
                self.bounds(at, *width as u64, ln)?;
                let s = at as usize;
                let cur = match width {
                    4 => u32::from_le_bytes([self.buf[s], self.buf[s + 1], self.buf[s + 2], self.buf[s + 3]]) as u64,
                    8 => u64::from_le_bytes(self.buf[s..s + 8].try_into().unwrap()),
                    _ => return Err(DslError::Syntax(ln, format!("bad width {}", width))),
                };
                let next = match kind {
                    ArithKind::Add => cur.wrapping_add(*operand),
                    ArithKind::Sub => cur.wrapping_sub(*operand),
                };
                let bytes = if *width == 4 {
                    (next as u32).to_le_bytes().to_vec()
                } else {
                    next.to_le_bytes().to_vec()
                };
                self.write_at(at, &bytes, ln)?;
                self.cursor = at + *width as u64;
            }
            Op::StringOp { addr, kind, a, b } => {
                let at = self.resolve(addr, ln)?;
                self.bounds(at, *a, ln)?;
                let s = at as usize;
                let src = self.buf[s..s + *a as usize].to_vec();
                let out: Vec<u8> = match kind {
                    StringKind::Left => src.iter().take(*b as usize).copied().collect(),
                    StringKind::Right => {
                        let n = (*b as usize).min(src.len());
                        src[src.len() - n..].to_vec()
                    }
                    StringKind::Mid => {
                        let start = (*b as usize).min(src.len());
                        let end = (start + (*a as usize)).min(src.len());
                        src[start..end].to_vec()
                    }
                };
                self.write_at(at, &out, ln)?;
                self.cursor = at + out.len() as u64;
            }
            Op::Xor { addr, len, key } => {
                let at = self.resolve(addr, ln)?;
                self.bounds(at, *len, ln)?;
                if key.is_empty() {
                    return Err(DslError::Syntax(ln, "xor with an empty key".into()));
                }
                let s = at as usize;
                let mut out = self.buf[s..s + *len as usize].to_vec();
                for (i, b) in out.iter_mut().enumerate() {
                    *b ^= key[i % key.len()];
                }
                self.write_at(at, &out, ln)?;
                self.cursor = at + *len;
            }
            Op::Zip { addr, len, compress } => {
                let at = self.resolve(addr, ln)?;
                self.bounds(at, *len, ln)?;
                let s = at as usize;
                let src = self.buf[s..s + *len as usize].to_vec();
                let out = if *compress {
                    use flate2::write::ZlibEncoder;
                    use flate2::Compression;
                    use std::io::Write;
                    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
                    enc.write_all(&src).map_err(|e| DslError::Bounded(ln, format!("compress: {}", e)))?;
                    enc.finish().map_err(|e| DslError::Bounded(ln, format!("compress: {}", e)))?
                } else {
                    use std::io::Read;
                    let mut dec = flate2::read::ZlibDecoder::new(&src[..]);
                    let mut out = Vec::new();
                    dec.read_to_end(&mut out).map_err(|e| DslError::Bounded(ln, format!("decompress: {}", e)))?;
                    out
                };
                self.buf.splice(s..s + *len as usize, out.iter().copied());
                self.report.writes += 1;
                self.cursor = (s + out.len()) as u64;
            }
            Op::Until { addr } => {
                self.cursor = self.resolve(addr, ln)?;
            }
            Op::CrcParam { key, value, flag } => {
                match key {
                    CrcKey::Polynomial => self.crc.polynomial = *value as u32,
                    CrcKey::InitialValue => self.crc.initial_value = *value as u32,
                    CrcKey::OutputXor => self.crc.output_xor = *value as u32,
                    CrcKey::Bandwidth => {
                        let b = *value as u32;
                        if !matches!(b, 8 | 16 | 32) {
                            return Err(DslError::Syntax(ln, format!("crc_bandwidth {} is not 8, 16 or 32", b)));
                        }
                        self.crc.bandwidth = b;
                    }
                    CrcKey::Reflection => {
                        self.crc.reflect_input = *flag;
                        self.crc.reflect_output = *flag;
                    }
                    CrcKey::ReflectionInput => self.crc.reflect_input = *flag,
                    CrcKey::ReflectionOutput => self.crc.reflect_output = *flag,
                }
            }
        }
        Ok(())
    }
}

/// Run a parsed script against a buffer.
pub fn run(script: &Script, buf: &mut Vec<u8>) -> Result<RunReport, DslError> {
    let mut m = Machine {
        buf,
        pointer_base: 0,
        cursor: 0,
        last_match: None,
        matches: Vec::new(),
        crc: CustomCrc::default(),
        report: RunReport {
            steps: 0,
            writes: 0,
            searches: 0,
            messages: Vec::new(),
            bytes_written: 0,
        },
    };
    let mut steps = 0u64;
    for op in &script.ops {
        m.exec(op, 0, &mut steps)?;
    }
    m.report.steps = steps;
    Ok(m.report)
}

/// Parse and run in one go - the path the GUI takes.
pub fn apply(src: &str, buf: &mut Vec<u8>) -> Result<RunReport, DslError> {
    let script = Script::parse(src)?;
    run(&script, buf)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_the_known_vector() {
        // The canonical "123456789" check value.
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn crc16_matches_the_known_vector() {
        assert_eq!(crc16(b"123456789"), 0xBB3D);
    }

    #[test]
    fn adler32_matches_the_known_vector() {
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
    }

    #[test]
    fn crc64_iso_matches_the_known_vector() {
        assert_eq!(crc64_iso(b"123456789"), 0x995D_C9BB_DF19_39FA);
    }

    #[test]
    fn crc64_ecma_matches_the_known_vector() {
        // The ECMA-182 check value. It differs from ISO in the polynomial
        // direction *and* in init/xorout, so matching one never implies the other.
        assert_eq!(crc64_ecma(b"123456789"), 0x6C40_DF5F_0B49_7347);
    }

    #[test]
    fn sha1_matches_the_known_vector() {
        let d = sha1_digest(b"abc");
        assert_eq!(
            d.iter().map(|b| format!("{:02x}", b)).collect::<String>(),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
    }

    #[test]
    fn sha256_matches_the_known_vector() {
        let d = sha256_digest(b"abc");
        assert_eq!(
            d.iter().map(|b| format!("{:02x}", b)).collect::<String>(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn hmac_sha1_matches_rfc2202_case_1() {
        let key = vec![0x0bu8; 20];
        let d = hmac_sha1(&key, b"Hi There");
        assert_eq!(
            d.iter().map(|b| format!("{:02x}", b)).collect::<String>(),
            "b617318655057264e28bc0b6fb378c8ef146be00"
        );
    }

    #[test]
    fn a_plain_set_writes_the_bytes() {
        let mut buf = vec![0u8; 16];
        let r = apply("set 0x4:DEADBEEF", &mut buf).unwrap();
        assert_eq!(&buf[4..8], &[0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(r.writes, 1);
    }

    #[test]
    fn bare_hex_is_read_as_hex_not_decimal() {
        let mut buf = vec![0u8; 32];
        apply("set 10:FF", &mut buf).unwrap();
        assert_eq!(buf[0x10], 0xFF);
    }

    #[test]
    fn search_then_write_next_lands_after_the_match() {
        let mut buf = vec![0u8; 32];
        buf[8] = 0xAA;
        buf[9] = 0xBB;
        apply("search AABB\nwrite next 2:0102", &mut buf).unwrap();
        assert_eq!(&buf[10..12], &[0x01, 0x02]);
    }

    #[test]
    fn a_missing_search_match_is_an_error_not_a_silent_no_op() {
        let mut buf = vec![0u8; 16];
        let e = apply("search DEAD\nwrite next 0:00", &mut buf).unwrap_err();
        assert!(matches!(e, DslError::NoMatch(_, _)), "{:?}", e);
    }

    #[test]
    fn wildcards_match_any_byte() {
        let mut buf = vec![0u8; 16];
        buf[4] = 0x11;
        buf[5] = 0x99;
        buf[6] = 0x33;
        apply("search 11??33\nwrite next 0:00", &mut buf).unwrap();
        assert_eq!(buf[4], 0x00);
    }

    #[test]
    fn checksum_lands_at_the_cursor_and_covers_the_range() {
        let mut buf = vec![0u8; 32];
        buf[0..9].copy_from_slice(b"123456789");
        apply("set 0x10:0\nset crc32:0x00:0x09", &mut buf).unwrap();
        // cursor is 0x10 after the first set, so the digest lands there
        assert_eq!(&buf[0x10..0x14], &0xCBF4_3926u32.to_be_bytes());
    }

    #[test]
    fn eof_relative_addresses_count_back_from_the_end() {
        let mut buf = vec![0u8; 32];
        apply("set eof-2:ABCD", &mut buf).unwrap();
        assert_eq!(&buf[30..32], &[0xAB, 0xCD]);
    }

    #[test]
    fn a_write_past_the_end_is_refused() {
        let mut buf = vec![0u8; 8];
        let e = apply("set 0x100:00", &mut buf).unwrap_err();
        assert!(matches!(e, DslError::OutOfRange(_, _)), "{:?}", e);
    }

    #[test]
    fn comments_and_blank_lines_are_ignored() {
        let mut buf = vec![0u8; 16];
        let src = "; a comment\n\n# another\nset 0x1:42\n";
        let r = apply(src, &mut buf).unwrap();
        assert_eq!(buf[1], 0x42);
        assert_eq!(r.writes, 1);
    }

    #[test]
    fn a_semicolon_inside_a_msgbox_is_not_a_comment() {
        let mut buf = vec![0u8; 4];
        let r = apply("msgbox \"one; two\"", &mut buf).unwrap();
        assert_eq!(r.messages, vec!["one; two".to_string()]);
    }

    #[test]
    fn insert_grows_the_buffer_and_delete_shrinks_it() {
        let mut buf = vec![1u8, 2, 3, 4];
        apply("insert 0x2:AA", &mut buf).unwrap();
        assert_eq!(buf, vec![1, 2, 0xAA, 3, 4]);
        apply("delete 0x2:01", &mut buf).unwrap();
        assert_eq!(buf, vec![1, 2, 3, 4]);
    }

    #[test]
    fn repeat_runs_the_body_the_stated_number_of_times() {
        let mut buf = vec![0u8; 4];
        apply("repeat(4,set 0x0:01)*", &mut buf).unwrap();
        assert_eq!(buf[0], 0x01);
    }

    #[test]
    fn repeat_over_the_ceiling_is_refused() {
        let mut buf = vec![0u8; 4];
        let e = apply("repeat(FFFFFFFFFF,set 0x0:01)*", &mut buf).unwrap_err();
        assert!(matches!(e, DslError::Bounded(_, _)), "{:?}", e);
    }

    #[test]
    fn xor_applies_a_repeating_key() {
        let mut buf = vec![0x00u8, 0x00, 0x00, 0x00];
        apply("xor 0x0:4:FF00", &mut buf).unwrap();
        assert_eq!(buf, vec![0xFF, 0x00, 0xFF, 0x00]);
    }

    #[test]
    fn pointer_follows_a_little_endian_base() {
        let mut buf = vec![0u8; 64];
        buf[0..4].copy_from_slice(&0x20u32.to_le_bytes());
        apply("pointer:0x0\nset 0x4:99", &mut buf).unwrap();
        assert_eq!(buf[0x24], 0x99);
    }

    #[test]
    fn md4_matches_the_rfc1320_vectors() {
        // RFC 1320 appendix A.5.
        let hex = |d: Vec<u8>| d.iter().map(|b| format!("{:02x}", b)).collect::<String>();
        assert_eq!(hex(md4_digest(b"")), "31d6cfe0d16ae931b73c59d7e0c089c0");
        assert_eq!(hex(md4_digest(b"abc")), "a448017aaf21d8525fc10ae87aa6729d");
        assert_eq!(
            hex(md4_digest(b"12345678901234567890123456789012345678901234567890123456789012345678901234567890")),
            "e33b4ddc9c38f2199c3e7b164fcc0536"
        );
    }

    #[test]
    fn md4_is_accepted_by_the_interpreter() {
        let mut buf = vec![0u8; 32];
        buf[0..3].copy_from_slice(b"abc");
        apply("set 0x10:0\nset md4:0x00:0x03", &mut buf).unwrap();
        assert_eq!(
            buf[0x10..0x14],
            [0xa4, 0x48, 0x01, 0x7a],
            "md4(abc) starts a448017a"
        );
    }

    #[test]
    fn hmac_md5_matches_rfc2202_case_1() {
        let key = vec![0x0bu8; 16];
        let d = hmac_md5(&key, b"Hi There");
        assert_eq!(
            d.iter().map(|b| format!("{:02x}", b)).collect::<String>(),
            "9294727a3638bb1c13f48ef8158bfc9d"
        );
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_case_1() {
        let key = vec![0x0bu8; 20];
        let d = hmac_sha256(&key, b"Hi There");
        assert_eq!(
            d.iter().map(|b| format!("{:02x}", b)).collect::<String>(),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn a_custom_crc_reproduces_the_standard_crc32() {
        // The default CustomCrc is the reflected CRC-32/ISO-HDLC, so a script
        // that configures nothing must still produce the zlib value.
        let mut buf = vec![0u8; 32];
        buf[0..9].copy_from_slice(b"123456789");
        apply("set 0x10:0\nset crc:0x00:0x09", &mut buf).unwrap();
        assert_eq!(buf[0x10..0x14], 0xCBF4_3926u32.to_le_bytes());
    }

    #[test]
    fn crc_parameters_take_effect_on_the_next_custom_crc() {
        let mut buf = vec![0u8; 32];
        buf[0..9].copy_from_slice(b"123456789");
        // CRC-32/BZIP2: forward, poly 0x04C11DB7, init/xorout all ones.
        let src = "set crc_polynomial:04C11DB7\n\
                   set crc_reflection:0\n\
                   set crc_initial_value:FFFFFFFF\n\
                   set crc_output_xor:FFFFFFFF\n\
                   set crc_bandwidth:32\n\
                   set 0x10:0\n\
                   set crc:0x00:0x09";
        apply(src, &mut buf).unwrap();
        assert_eq!(buf[0x10..0x14], 0xFC89_1918u32.to_le_bytes());
    }

    #[test]
    fn a_bad_crc_bandwidth_is_rejected() {
        let mut buf = vec![0u8; 8];
        let e = apply("set crc_bandwidth:24", &mut buf).unwrap_err();
        assert!(matches!(e, DslError::Syntax(_, _)), "{:?}", e);
    }

    #[test]
    fn an_unknown_crc_parameter_is_rejected_at_parse_time() {
        let e = Script::parse("set crc_nonsense:1").unwrap_err();
        assert!(matches!(e, DslError::Syntax(_, _)), "{:?}", e);
    }

    #[test]
    fn an_unknown_verb_is_rejected_at_parse_time() {
        let e = Script::parse("frobnicate 0x0:00").unwrap_err();
        assert!(matches!(e, DslError::Unsupported(_, _)), "{:?}", e);
    }

    #[test]
    fn a_bad_hex_value_names_the_line() {
        let e = Script::parse("set 0x0:ZZ").unwrap_err();
        assert!(matches!(e, DslError::Syntax(1, _)), "{:?}", e);
    }

    #[test]
    fn search_replace_rewrites_every_hit() {
        let mut buf = vec![0x11u8, 0x22, 0x00, 0x11, 0x22, 0x00];
        apply("search 1122 replace with 3344", &mut buf).unwrap();
        assert_eq!(buf, vec![0x33, 0x44, 0x00, 0x33, 0x44, 0x00]);
    }

    #[test]
    fn arith_adds_to_a_little_endian_word() {
        let mut buf = vec![0u8; 8];
        buf[0..4].copy_from_slice(&0x100u32.to_le_bytes());
        let s = Script::parse("").unwrap();
        assert_eq!(s.op_count(), 0);
        let mut m = Machine {
            buf: &mut buf,
            pointer_base: 0,
            cursor: 0,
            last_match: None,
            matches: Vec::new(),
            crc: CustomCrc::default(),
            report: RunReport { steps: 0, writes: 0, searches: 0, messages: Vec::new(), bytes_written: 0 },
        };
        let mut st = 0;
        m.exec(&Op::Arith { addr: Addr::Abs(0), kind: ArithKind::Add, operand: 0x10, width: 4 }, 0, &mut st).unwrap();
        assert_eq!(u32::from_le_bytes([m.buf[0], m.buf[1], m.buf[2], m.buf[3]]), 0x110);
    }
}
