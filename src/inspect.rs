//! Typed interpretation of the bytes under the hex cursor, and typed search.
//!
//! The hex grid shows bytes; a reader still has to work out what those bytes
//! *are*. This module answers that: it decodes the window at the cursor into
//! every common on-disk representation - integers at four widths, IEEE floats,
//! LEB128, rationals, and the seven or so timestamp formats that turn up in
//! PS3 container headers - and it searches the buffer for a typed value rather
//! than only for text.
//!
//! Everything here is pure: slices in, strings out. No globals, no I/O, so the
//! whole surface is unit-testable without a window.

// ─────────────────────────── endianness ───────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Endian {
    Little,
    Big,
}

impl Endian {
    pub fn label(self) -> &'static str {
        match self {
            Endian::Little => "LE",
            Endian::Big => "BE",
        }
    }

    pub fn long(self) -> &'static str {
        match self {
            Endian::Little => "Little-endian",
            Endian::Big => "Big-endian",
        }
    }

    pub fn flipped(self) -> Endian {
        match self {
            Endian::Little => Endian::Big,
            Endian::Big => Endian::Little,
        }
    }
}

// ─────────────────────────── raw reads ───────────────────────────

/// Up to 16 bytes as an unsigned integer. Little-endian reads byte 0 as the
/// least significant; big-endian reads it as the most significant.
pub fn read_uint(b: &[u8], e: Endian) -> u128 {
    let n = b.len().min(16);
    let mut v: u128 = 0;
    match e {
        Endian::Little => {
            for (i, &x) in b.iter().take(n).enumerate() {
                v |= (x as u128) << (8 * i);
            }
        }
        Endian::Big => {
            for &x in b.iter().take(n) {
                v = (v << 8) | x as u128;
            }
        }
    }
    v
}

/// Two's-complement read, sign-extended from the width of the slice.
pub fn read_signed(b: &[u8], e: Endian) -> i128 {
    let n = b.len().min(16);
    if n == 0 {
        return 0;
    }
    let u = read_uint(b, e);
    let bits = n * 8;
    if bits >= 128 {
        return u as i128;
    }
    if u & (1u128 << (bits - 1)) != 0 {
        (u | (!0u128 << bits)) as i128
    } else {
        u as i128
    }
}

/// Reorder `n` bytes into native little-endian order for a float cast.
fn to_le<const N: usize>(b: &[u8], e: Endian) -> Option<[u8; N]> {
    if b.len() < N {
        return None;
    }
    let mut a = [0u8; N];
    match e {
        Endian::Little => a.copy_from_slice(&b[..N]),
        Endian::Big => {
            for i in 0..N {
                a[i] = b[N - 1 - i];
            }
        }
    }
    Some(a)
}

pub fn read_f32(b: &[u8], e: Endian) -> Option<f32> {
    to_le::<4>(b, e).map(f32::from_le_bytes)
}

pub fn read_f64(b: &[u8], e: Endian) -> Option<f64> {
    to_le::<8>(b, e).map(f64::from_le_bytes)
}

/// IEEE 754 binary16. Widened to f32 for display; the four special exponents
/// are handled explicitly so a half-float never prints as a garbage value.
pub fn read_f16(b: &[u8], e: Endian) -> Option<f32> {
    let a = to_le::<2>(b, e)?;
    let bits = u16::from_le_bytes(a);
    let sign = if bits & 0x8000 != 0 { -1.0f32 } else { 1.0 };
    let exp = ((bits >> 10) & 0x1f) as i32;
    let man = (bits & 0x3ff) as f32;
    let v = match exp {
        0 if man == 0.0 => sign * 0.0,
        0 => sign * man * 2f32.powi(-24),
        31 if man == 0.0 => sign * f32::INFINITY,
        31 => f32::NAN,
        _ => sign * (1.0 + man / 1024.0) * 2f32.powi(exp - 15),
    };
    Some(v)
}

/// Unsigned LEB128 from the front of the slice: seven payload bits per byte,
/// high bit means "another byte follows". Capped at 10 bytes, which is the
/// width of a u64 in this encoding.
pub fn read_leb128(b: &[u8]) -> Option<(u64, usize)> {
    let mut v: u64 = 0;
    let mut shift = 0u32;
    for (i, &x) in b.iter().take(10).enumerate() {
        v |= ((x & 0x7f) as u64) << shift;
        if x & 0x80 == 0 {
            return Some((v, i + 1));
        }
        shift += 7;
    }
    None
}

// ─────────────────────────── dates ───────────────────────────

/// Days since 1970-01-01 to a civil (year, month, day). Howard Hinnant's
/// algorithm; valid across the whole i64 range, which matters because a
/// mis-typed timestamp can produce an absurd day count and must not panic.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as i64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// "2015-03-15 13:34:10 UTC", or "invalid date" when the value lands outside
/// a four-digit year. Returning a marker beats printing year 585 for a value
/// that was never a date.
fn fmt_ymdhms(y: i64, mo: u32, d: u32, h: u32, mi: u32, s: u32, tag: &str) -> String {
    if !(1..=9999).contains(&y) || !(1..=12).contains(&mo) || !(1..=31).contains(&d) {
        return "invalid date".to_string();
    }
    if h > 23 || mi > 59 || s > 60 {
        return "invalid date".to_string();
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} {}",
        y, mo, d, h, mi, s, tag
    )
}

pub fn fmt_unix_seconds(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, mo, d) = civil_from_days(days);
    fmt_ymdhms(y, mo, d, (rem / 3600) as u32, ((rem % 3600) / 60) as u32, (rem % 60) as u32, "UTC")
}

/// Milliseconds since the Unix epoch (Java, JavaScript).
pub fn fmt_unix_millis(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let milli = ms.rem_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, mo, d) = civil_from_days(days);
    if !(1..=9999).contains(&y) {
        return "invalid date".to_string();
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03} UTC",
        y,
        mo,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60,
        milli
    )
}

/// 100 ns ticks since 1601-01-01 (Windows FILETIME). The epoch offset is
/// 11644473600 seconds, the constant every FILETIME implementation uses.
pub fn fmt_filetime(ticks: u64) -> String {
    const TICKS_PER_SEC: u64 = 10_000_000;
    const SECS_1601_TO_1970: i64 = 11_644_473_600;
    let secs = (ticks / TICKS_PER_SEC) as i64 - SECS_1601_TO_1970;
    let frac = ticks % TICKS_PER_SEC;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, mo, d) = civil_from_days(days);
    if !(1..=9999).contains(&y) {
        return "invalid date".to_string();
    }
    let nano = frac * 100;
    if nano == 0 {
        return format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
            y,
            mo,
            d,
            rem / 3600,
            (rem % 3600) / 60,
            rem % 60
        );
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:09} UTC",
        y,
        mo,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60,
        nano
    )
}

/// OLE automation date: days as an f64 since 1899-12-30, local time by
/// convention (there is no zone stored in the format).
pub fn fmt_ole_date(days: f64) -> String {
    if !days.is_finite() || days.abs() > 2_958_465.0 {
        return "invalid date".to_string();
    }
    // 1899-12-30 is -25569 days from the Unix epoch, so OLE days map to Unix
    // seconds by *subtracting* 25569 before the day count is used.
    const SECS_BEFORE_EPOCH: f64 = 25_569.0 * 86_400.0;
    let total_secs = days * 86_400.0 - SECS_BEFORE_EPOCH;
    // floor, not trunc: trunc rounds toward zero, so every date before 1970
    // produced a negative fraction and a negative millisecond field.
    let whole = total_secs.floor();
    let frac = total_secs - whole;
    // The fraction is rounded to milliseconds *before* the day split, so a
    // fraction of 0.9996 that carries into the next second also carries into
    // the next minute, hour and day. Splitting first let the carry escape with
    // no renormalisation and printed 24:00:00.
    let mut ms = (frac * 1000.0).round() as i64;
    let mut whole_secs = whole as i64;
    if ms >= 1000 {
        ms -= 1000;
        whole_secs += 1;
    }
    let (y, mo, d) = civil_from_days(whole_secs.div_euclid(86_400));
    let rem = whole_secs.rem_euclid(86_400);
    let (h, mi, s) = (
        (rem / 3600) as u32,
        ((rem % 3600) / 60) as u32,
        (rem % 60) as u32,
    );
    // Route the calendar through the shared guard so a carried 23:59:59.9996
    // becomes the next day rather than hour 24 - the reason this used to skip
    // the h > 23 check was that it formatted inline.
    if !(1..=9999).contains(&y) || !(1..=12).contains(&mo) || !(1..=31).contains(&d) {
        return "invalid date".to_string();
    }
    if ms == 0 {
        return fmt_ymdhms(y, mo, d, h, mi, s, "Local");
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03} Local",
        y, mo, d, h, mi, s, ms
    )
}

/// MS-DOS packed date and time: two u16 words, date first in the byte stream
/// is actually time-first in the struct, which is why this takes them apart
/// by name rather than by guessing.
pub fn fmt_dos_datetime(time: u16, date: u16) -> String {
    let y = 1980 + ((date >> 9) & 0x7f) as i64;
    let mo = ((date >> 5) & 0x0f) as u32;
    let d = (date & 0x1f) as u32;
    let h = ((time >> 11) & 0x1f) as u32;
    let mi = ((time >> 5) & 0x3f) as u32;
    let s = ((time & 0x1f) * 2) as u32;
    if mo == 0 || d == 0 {
        return "invalid date".to_string();
    }
    fmt_ymdhms(y, mo, d, h, mi, s, "Local")
}

/// Mac HFS: unsigned seconds since 1904-01-01, local time.
pub fn fmt_hfs_seconds(secs: u32) -> String {
    const SECS_1904_TO_1970: i64 = 2_082_844_800;
    fmt_unix_seconds(secs as i64 - SECS_1904_TO_1970).replace("UTC", "Local")
}

/// Mac HFS+: f64 seconds since 1904-01-01, UTC.
pub fn fmt_hfsplus_seconds(secs: f64) -> String {
    if !secs.is_finite() {
        return "invalid date".to_string();
    }
    const SECS_1904_TO_1970: f64 = 2_082_844_800.0;
    let s = (secs - SECS_1904_TO_1970).round();
    if s.abs() > 2.5e11 {
        return "invalid date".to_string();
    }
    fmt_unix_seconds(s as i64)
}

// ─────────────────────────── inspector rows ───────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Int(u8),
    Float(u8),
    Leb128,
    Rational,
    DosDateTime,
    FileTime,
    OleDate,
    Unix32,
    Unix64,
    UnixNano,
    Hfs,
    HfsPlus,
    JavaDate,
    Utf8,
    Utf16,
    Binary(u8),
}

impl Kind {
    /// The write target that produces the same bytes this row reads. `None` for
    /// shapes the typed writer does not cover (LEB128, rational, the packed
    /// dates) - those are still editable byte by byte in the grid.
    pub fn write_target(self) -> Option<Target> {
        match self {
            Kind::Int(n) => Some(Target::Int(n)),
            Kind::Float(n) => Some(Target::Float(n)),
            Kind::Utf8 | Kind::Utf16 => Some(Target::Text),
            _ => None,
        }
    }

    /// Bytes this row reads. A row whose bytes are not available is shown as
    /// unavailable rather than decoded from a short slice.
    pub fn width(self) -> usize {
        match self {
            // `n` is bits everywhere in this enum, widths are bytes.
            Kind::Int(n) => (n / 8) as usize,
            Kind::Float(16) => 2,
            Kind::Float(32) => 4,
            Kind::Float(64) => 8,
            Kind::Float(_) => 4,
            Kind::Leb128 => 10,
            Kind::Rational => 8,
            Kind::DosDateTime => 4,
            Kind::FileTime | Kind::Unix64 | Kind::UnixNano | Kind::JavaDate | Kind::HfsPlus => 8,
            Kind::OleDate => 8,
            Kind::Unix32 | Kind::Hfs => 4,
            Kind::Utf8 => 4,
            Kind::Utf16 => 2,
            Kind::Binary(n) => (n / 8) as usize,
        }
    }

    pub fn label(self) -> String {
        match self {
            Kind::Int(n) => format!("{}-bit integer", n),
            Kind::Float(n) => format!("{}-bit float", n),
            Kind::Leb128 => "LEB128".to_string(),
            Kind::Rational => "Rational".to_string(),
            Kind::DosDateTime => "MS-DOS date/time".to_string(),
            Kind::FileTime => "Win32 FILETIME".to_string(),
            Kind::OleDate => "OLE date".to_string(),
            Kind::Unix32 => "Unix time (32)".to_string(),
            Kind::Unix64 => "Unix time (64)".to_string(),
            Kind::UnixNano => "Unix time (ns)".to_string(),
            Kind::Hfs => "Mac HFS date".to_string(),
            Kind::HfsPlus => "Mac HFS+ date".to_string(),
            Kind::JavaDate => "Java date (ms)".to_string(),
            Kind::Utf8 => "UTF-8 character".to_string(),
            Kind::Utf16 => "UTF-16 character".to_string(),
            Kind::Binary(n) => format!("Binary ({})", n),
        }
    }
}

/// One decoded row. `extra` carries the value shapes that have no signed or
/// unsigned reading - dates, characters, bit strings.
#[derive(Clone, Debug)]
pub struct Row {
    pub kind: Kind,
    pub unsigned: String,
    pub signed: String,
    pub extra: String,
    /// The bytes this row read, as `"7F 45"`. Carried so the patch box can
    /// offer an exact override for rows that have no scalar reading.
    pub hex: String,
}

const NOTHING: &str = "-";

/// The rows the inspector shows, in the order it shows them: plain integers
/// widest-last, then floats, then the odd encodings, then time.
pub const ROW_ORDER: &[Kind] = &[
    Kind::Int(8),
    Kind::Int(16),
    Kind::Int(24),
    Kind::Int(32),
    Kind::Int(64),
    Kind::Float(16),
    Kind::Float(32),
    Kind::Float(64),
    Kind::Leb128,
    Kind::Rational,
    Kind::Binary(8),
    Kind::Binary(16),
    Kind::Utf8,
    Kind::Utf16,
    Kind::DosDateTime,
    Kind::FileTime,
    Kind::OleDate,
    Kind::Unix32,
    Kind::Unix64,
    Kind::UnixNano,
    Kind::JavaDate,
    Kind::Hfs,
    Kind::HfsPlus,
];

/// Decode one row from the window. `None` when the window is too short for the
/// row's width, which the caller renders as unavailable.
pub fn decode(kind: Kind, win: &[u8], e: Endian) -> Option<Row> {
    if win.len() < kind.width() {
        return None;
    }
    let w = kind.width();
    let s = &win[..w];
    let mut row = Row {
        kind,
        unsigned: NOTHING.to_string(),
        signed: NOTHING.to_string(),
        extra: String::new(),
        // The exact bytes this row read, so a row with no typed reading can
        // still be patched by writing them back with an edit.
        hex: s.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(" "),
    };
    match kind {
        Kind::Int(n) => {
            row.unsigned = read_uint(s, e).to_string();
            row.signed = read_signed(s, e).to_string();
            if n == 8 {
                // A single byte is also the natural place to show the char.
                let b = s[0];
                row.extra = if (0x20..0x7f).contains(&b) {
                    format!("'{}'", b as char)
                } else {
                    String::new()
                };
            }
        }
        Kind::Float(16) => row.extra = fmt_float(read_f16(s, e)? as f64),
        Kind::Float(32) => row.extra = fmt_float(read_f32(s, e)? as f64),
        Kind::Float(64) => row.extra = fmt_float(read_f64(s, e)?),
        // Any other declared width is not a float this inspector knows; say so
        // rather than pretending 2 bytes are a double.
        Kind::Float(n) => row.extra = format!("unsupported float width {}", n),
        Kind::Leb128 => {
            let (v, used) = read_leb128(s)?;
            row.unsigned = v.to_string();
            // Signed LEB128 sign-extends from the top payload bit of the last
            // byte, which is the same bit pattern read back through i64.
            row.signed = (v as i64).to_string();
            row.extra = format!("{} byte{}", used, if used == 1 { "" } else { "s" });
        }
        Kind::Rational => {
            let num = read_signed(&s[..4], e) as i64;
            let den = read_signed(&s[4..8], e) as i64;
            if den == 0 {
                row.extra = "division by zero".to_string();
            } else {
                let q = num as f64 / den as f64;
                row.extra = format!("{}/{} = {}", num, den, fmt_float(q));
            }
            row.signed = format!("{}/{}", num, den);
        }
        Kind::Binary(8) => row.extra = format!("{:08b}", s[0]),
        Kind::Binary(16) => row.extra = format!("{:016b}", read_uint(&s[..2], e) as u16),
        // Bit strings of other widths have no dedicated layout; print them as
        // one run of bits so a reader can still count them.
        Kind::Binary(n) => {
            let bits: Vec<String> = s.iter().map(|b| format!("{:08b}", b)).collect();
            row.extra = bits.join(" ");
            let _ = n;
        }
        Kind::Utf8 => {
            // Take the shortest valid prefix: a 4-byte window can hold a
            // one-byte character followed by three unrelated bytes.
            let mut best = String::new();
            for n in 1..=4usize {
                if let Ok(t) = std::str::from_utf8(&s[..n]) {
                    if let Some(c) = t.chars().next() {
                        let shown = if c.is_control() {
                            format!("U+{:04X}", c as u32)
                        } else {
                            format!("'{}'  U+{:04X}", c, c as u32)
                        };
                        best = shown;
                        break;
                    }
                }
            }
            if best.is_empty() {
                best = "invalid UTF-8 sequence".to_string();
            }
            row.extra = best;
        }
        Kind::Utf16 => {
            let raw = read_uint(&s[..2], e) as u16;
            row.extra = match char::decode_utf16([raw].into_iter()).next() {
                Some(Ok(c)) if !c.is_control() => format!("'{}'  U+{:04X}", c, c as u32),
                Some(Ok(c)) => format!("U+{:04X}", c as u32),
                _ => format!("lone surrogate U+{:04X}", raw),
            };
        }
        Kind::DosDateTime => {
            let time = read_uint(&s[..2], e) as u16;
            let date = read_uint(&s[2..4], e) as u16;
            row.extra = fmt_dos_datetime(time, date);
        }
        Kind::FileTime => row.extra = fmt_filetime(read_uint(s, e) as u64),
        Kind::OleDate => row.extra = fmt_ole_date(read_f64(s, e)?),
        // Unix32 is an unsigned field: 0xFFFFFFFF is 2106-02-07, not a 1969
        // date from reading it signed. Unix64 stays signed because a signed
        // 64-bit seconds count is how it is actually written.
        Kind::Unix32 => row.extra = fmt_unix_seconds(read_uint(s, e) as i64),
        Kind::Unix64 => row.extra = fmt_unix_seconds(read_signed(s, e) as i64),
        Kind::UnixNano => {
            let ns = read_uint(s, e) as u64;
            row.extra = fmt_unix_seconds((ns / 1_000_000_000) as i64);
            row.unsigned = ns.to_string();
        }
        Kind::JavaDate => row.extra = fmt_unix_millis(read_signed(s, e) as i64),
        Kind::Hfs => row.extra = fmt_hfs_seconds(read_uint(s, e) as u32),
        Kind::HfsPlus => row.extra = fmt_hfsplus_seconds(read_f64(s, e)?),
    }
    Some(row)
}

/// Floats need a stable, readable rendering: fixed for sane magnitudes and
/// scientific for absurd ones, never 17 digits of noise.
pub fn fmt_float(v: f64) -> String {
    if v.is_nan() {
        return "NaN".to_string();
    }
    if v.is_infinite() {
        return if v < 0.0 { "-inf" } else { "inf" }.to_string();
    }
    let a = v.abs();
    if a == 0.0 {
        return "0".to_string();
    }
    if a >= 1e16 || a < 1e-6 {
        format!("{:.6e}", v)
    } else {
        let t = format!("{}", v);
        if t.len() > 18 {
            format!("{:.9}", v).trim_end_matches('0').trim_end_matches('.').to_string()
        } else {
            t
        }
    }
}

/// Every row, decoded against the window at the cursor. Rows whose width runs
/// past the end of the buffer are simply absent, so the panel never invents a
/// value from bytes that are not there.
pub fn inspect(win: &[u8], e: Endian) -> Vec<Row> {
    ROW_ORDER
        .iter()
        .filter_map(|&k| decode(k, win, e))
        .collect()
}

// ─────────────────────────── typed search ───────────────────────────

/// What the Find box is meant to match. `Auto` keeps the old behaviour:
/// space-separated hex tokens are bytes, anything else is text.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Target {
    Auto,
    Text,
    Bytes,
    Int(u8),
    Float(u8),
}

impl Target {
    pub fn label(self) -> String {
        match self {
            Target::Auto => "Auto".to_string(),
            Target::Text => "Text".to_string(),
            Target::Bytes => "Hex bytes".to_string(),
            Target::Int(n) => format!("Integer {}", n),
            Target::Float(16) => "Float 16".to_string(),
            Target::Float(32) => "Float 32".to_string(),
            Target::Float(64) => "Float 64".to_string(),
            Target::Float(_) => "Float".to_string(),
        }
    }

    /// Width in bytes for a fixed-width target, `None` for text and auto.
    pub fn width(self) -> Option<usize> {
        match self {
            Target::Auto | Target::Text => None,
            Target::Bytes => None,
            Target::Int(n) => Some((n / 8) as usize),
            Target::Float(16) => Some(2),
            Target::Float(32) => Some(4),
            Target::Float(64) => Some(8),
            Target::Float(_) => Some(4),
        }
    }
}

pub const TARGETS: &[Target] = &[
    Target::Auto,
    Target::Text,
    Target::Bytes,
    Target::Int(8),
    Target::Int(16),
    Target::Int(24),
    Target::Int(32),
    Target::Int(64),
    Target::Float(16),
    Target::Float(32),
    Target::Float(64),
];

/// The shapes the patch box can write, smallest first so the list reads as a
/// width ladder. The packed rows (LEB128, rational, the date formats) are
/// absent on purpose: they have no scalar reading to type into.
pub const WRITE_KINDS: &[Kind] = &[
    Kind::Int(8),
    Kind::Int(16),
    Kind::Int(24),
    Kind::Int(32),
    Kind::Int(64),
    Kind::Float(16),
    Kind::Float(32),
    Kind::Float(64),
    Kind::Utf8,
    Kind::Utf16,
];

#[derive(Clone, Copy, Debug)]
pub struct Options {
    pub target: Target,
    pub endian: Endian,
    /// ASCII-only, deliberately: folding Unicode case means deciding which
    /// normalisation form the file was authored in, and a hex search should
    /// not guess. Non-ASCII bytes are compared exactly.
    pub ignore_case: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            target: Target::Auto,
            endian: Endian::Little,
            ignore_case: false,
        }
    }
}

/// A parsed query: the needle bytes, how to compare them, and a note for the
/// status line describing what the term was read as.
#[derive(Clone, Debug)]
pub struct Needle {
    pub bytes: Vec<u8>,
    pub ignore_case: bool,
    pub read_as: String,
}

/// Turn the text in the Find box into bytes for `target`.
///
/// Errors are specific: "integer 32 needs a number" tells the reader that the
/// box has the wrong kind of content, where a bare "invalid" would not.
pub fn needle(q: &str, opts: Options) -> Result<Needle, String> {
    let t = q.trim();
    if t.is_empty() {
        return Err("type something to find".to_string());
    }
    let mut ignore_case = opts.ignore_case;
    match opts.target {
        Target::Auto => {
            let forced = t.get(..4).map(|s| s.eq_ignore_ascii_case("hex:")).unwrap_or(false);
            let body = if forced { t.get(4..).unwrap_or("").trim() } else { t };
            if body.is_empty() {
                return Err("type something after hex:".to_string());
            }
            let toks: Vec<&str> = body.split_whitespace().collect();
            let spaced_hex = toks.len() > 1
                && toks.iter().all(|s| {
                    !s.is_empty() && s.len() <= 2 && s.chars().all(|c| c.is_ascii_hexdigit())
                });
            if forced || spaced_hex {
                let bytes = parse_hex_bytes(body)?;
                Ok(Needle { bytes, ignore_case: false, read_as: "bytes".to_string() })
            } else {
                Ok(Needle {
                    bytes: body.as_bytes().to_vec(),
                    ignore_case,
                    read_as: if ignore_case { "text, ignoring case" } else { "text" }.to_string(),
                })
            }
        }
        Target::Text => Ok(Needle {
            bytes: t.as_bytes().to_vec(),
            ignore_case,
            read_as: if ignore_case { "text, ignoring case" } else { "text" }.to_string(),
        }),
        Target::Bytes => {
            // Accept `hex:` prefix here too; a reader who pastes it should not
            // be told their bytes are wrong.
            let body = if t.get(..4).map(|s| s.eq_ignore_ascii_case("hex:")).unwrap_or(false) {
                t.get(4..).unwrap_or("").trim()
            } else {
                t
            };
            let bytes = parse_hex_bytes(body)?;
            ignore_case = false;
            Ok(Needle { bytes, ignore_case, read_as: "bytes".to_string() })
        }
        Target::Int(n) => {
            let v = parse_int(t)?;
            let (lo, hi) = int_range(n as u16);
            if v < lo || v > hi {
                return Err(format!(
                    "{} does not fit a {}-bit integer ({} to {})",
                    v, n, lo, hi
                ));
            }
            let bytes = encode_uint(v as u128, (n / 8) as usize, opts.endian);
            Ok(Needle {
                bytes,
                ignore_case: false,
                read_as: format!("{}-bit integer, {}", n, opts.endian.label()),
            })
        }
        Target::Float(16) => {
            let v: f64 = t
                .parse()
                .map_err(|_| format!("'{}' is not a number", t))?;
            if !v.is_finite() || v.abs() > 65504.0 {
                return Err(format!("{} is outside the 16-bit float range", t));
            }
            let h = f32_to_f16(v as f32);
            Ok(Needle {
                bytes: encode_uint(h as u128, 2, opts.endian),
                ignore_case: false,
                read_as: format!("float 16, {}", opts.endian.label()),
            })
        }
        Target::Float(32) => {
            let v: f32 = t.parse().map_err(|_| format!("'{}' is not a number", t))?;
            Ok(Needle {
                bytes: encode_uint(v.to_bits() as u128, 4, opts.endian),
                ignore_case: false,
                read_as: format!("float 32, {}", opts.endian.label()),
            })
        }
        Target::Float(64) => {
            let v: f64 = t.parse().map_err(|_| format!("'{}' is not a number", t))?;
            Ok(Needle {
                bytes: encode_uint(v.to_bits() as u128, 8, opts.endian),
                ignore_case: false,
                read_as: format!("float 64, {}", opts.endian.label()),
            })
        }
        Target::Float(_) => Err("unsupported float width".to_string()),
    }
}

/// Bytes for a typed value, for the inspector's patch box. It shares the
/// parsers with typed find on purpose: a value you can search for is a value
/// you can write, and the two surfaces can never disagree about what `-1`
/// means at sixteen bits.
///
/// `hex:` is accepted for every kind as an explicit override, because some
/// rows (LEB128, rational, the packed dates) have no scalar reading to type.
pub fn encode_value(kind: Kind, text: &str, e: Endian) -> Result<Vec<u8>, String> {
    let t = text.trim();
    if t.is_empty() {
        return Err("type a value to write".to_string());
    }
    if t.get(..4).map(|s| s.eq_ignore_ascii_case("hex:")).unwrap_or(false) {
        return parse_hex_bytes(t.get(4..).unwrap_or("").trim());
    }
    match kind {
        Kind::Int(n) => {
            let v = parse_int(t)?;
            let (lo, hi) = int_range(n as u16);
            if v < lo || v > hi {
                return Err(format!(
                    "{} does not fit a {}-bit integer ({} to {})",
                    v, n, lo, hi
                ));
            }
            Ok(encode_uint(v as u128, (n / 8) as usize, e))
        }
        Kind::Float(16) => {
            let v: f64 = t.parse().map_err(|_| format!("'{}' is not a number", t))?;
            if !v.is_finite() || v.abs() > 65504.0 {
                return Err(format!("{} is outside the 16-bit float range", t));
            }
            Ok(encode_uint(f32_to_f16(v as f32) as u128, 2, e))
        }
        Kind::Float(32) => {
            let v: f32 = t.parse().map_err(|_| format!("'{}' is not a number", t))?;
            Ok(encode_uint(v.to_bits() as u128, 4, e))
        }
        Kind::Float(64) => {
            let v: f64 = t.parse().map_err(|_| format!("'{}' is not a number", t))?;
            Ok(encode_uint(v.to_bits() as u128, 8, e))
        }
        Kind::Utf8 => {
            let mut it = t.chars();
            let c = it.next().ok_or_else(|| "type one character".to_string())?;
            if it.next().is_some() {
                return Err("this row is one byte; use hex: for a longer run".to_string());
            }
            let mut buf = [0u8; 4];
            let s = c.encode_utf8(&mut buf).as_bytes().to_vec();
            if s.len() > 1 {
                return Err(format!(
                    "'{}' needs {} bytes and this row is one",
                    c,
                    s.len()
                ));
            }
            Ok(s)
        }
        Kind::Utf16 => {
            let c = t.chars().next().ok_or_else(|| "type one character".to_string())?;
            let u = c as u32;
            if u > 0xffff {
                return Err(format!("'{}' is above the 16-bit range", c));
            }
            Ok(encode_uint(u as u128, 2, e))
        }
        _ => Err(format!(
            "{} is a packed format - edit its bytes in the grid",
            kind.label()
        )),
    }
}

/// `7F 45 4C 46`, `7f454c46`, `7F:45` all parse; anything with a non-hex
/// character or an odd digit count is refused by name.
fn parse_hex_bytes(body: &str) -> Result<Vec<u8>, String> {
    let compact: String = body
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':' && *c != '-')
        .collect();
    if compact.is_empty() {
        return Err("no hex digits in the byte pattern".to_string());
    }
    if compact.len() % 2 != 0 {
        return Err(format!(
            "byte patterns need an even number of hex digits, got {}",
            compact.len()
        ));
    }
    let mut out = Vec::with_capacity(compact.len() / 2);
    let bs = compact.as_bytes();
    for i in (0..bs.len()).step_by(2) {
        let hi = (bs[i] as char)
            .to_digit(16)
            .ok_or_else(|| format!("'{}' is not a hex digit", bs[i] as char))?;
        let lo = (bs[i + 1] as char)
            .to_digit(16)
            .ok_or_else(|| format!("'{}' is not a hex digit", bs[i + 1] as char))?;
        out.push((hi * 16 + lo) as u8);
    }
    Ok(out)
}

/// Decimal, `0x` hex, or a leading `-` for either.
fn parse_int(t: &str) -> Result<i128, String> {
    let (neg, body) = match t.strip_prefix('-') {
        Some(r) => (true, r.trim()),
        None => (false, t),
    };
    let v = if let Some(h) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        i128::from_str_radix(h, 16)
    } else if let Some(b) = body.strip_prefix("0b").or_else(|| body.strip_prefix("0B")) {
        i128::from_str_radix(b, 2)
    } else {
        body.parse::<i128>()
    }
    .map_err(|_| format!("'{}' is not an integer (use 42, -42, 0x2A or 0b101010)", t))?;
    Ok(if neg { -v } else { v })
}

/// Low `n` bytes of `v` in the requested order.
/// Accepted range for an `n`-bit field. The same bytes read as signed or
/// unsigned, so both interpretations are legal input: a 16-bit slot takes
/// -32768..32767 and 0..65535. Checking only the signed half refused values a
/// writer is entitled to store.
fn int_range(n: u16) -> (i128, i128) {
    if n as u32 >= 128 {
        return (i128::MIN, i128::MAX);
    }
    let bits = n as u32;
    let lo = -(1i128 << (bits - 1));
    let hi = (1i128 << bits) - 1;
    (lo, hi)
}

fn encode_uint(v: u128, n: usize, e: Endian) -> Vec<u8> {
    let mut out = Vec::with_capacity(n);
    match e {
        Endian::Little => {
            for i in 0..n {
                out.push(((v >> (8 * i)) & 0xff) as u8);
            }
        }
        Endian::Big => {
            for i in (0..n).rev() {
                out.push(((v >> (8 * i)) & 0xff) as u8);
            }
        }
    }
    out
}

/// Round-to-nearest-even f32 to binary16, which is what a half-float search
/// needs to produce identical bytes to what a writer would have stored.
pub fn f32_to_f16(v: f32) -> u16 {
    let bits = v.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let mut exp = ((bits >> 23) & 0xff) as i32;
    let man = bits & 0x7f_ffff;
    if exp == 0xff {
        return sign | 0x7c00 | if man != 0 { 0x200 } else { 0 };
    }
    exp = exp - 127 + 15;
    if exp >= 0x1f {
        return sign | 0x7c00; // overflow to infinity
    }
    if exp <= 0 {
        // Subnormal or zero: shift the implicit bit back in and round.
        if exp < -10 {
            return sign;
        }
        // The bits shifted out are not noise - they are the sticky bits that
        // decide a tie. Shifting in one step and comparing only the low
        // thirteen bits of the result made every discarded bit invisible, so a
        // value strictly above the halfway point could look exactly halfway
        // and round to even. Keep the whole remainder instead.
        let m = man | 0x80_0000;
        let total = (1 - exp) as u32 + 13; // 14..=24, always inside u32
        let mut half = (m >> total) as u16;
        let rem = m & ((1u32 << total) - 1);
        let halfway = 1u32 << (total - 1);
        if rem > halfway || (rem == halfway && (half & 1) == 1) {
            half += 1;
        }
        return sign | half;
    }
    let mut half = ((exp as u32) << 10) as u16 | (man >> 13) as u16;
    let round = man & 0x1fff;
    if round > 0x1000 || (round == 0x1000 && (half & 1) == 1) {
        half = half.wrapping_add(1);
    }
    sign | half
}

/// Compare `hay[at..at+needle.len()]` against the needle, honouring
/// `ignore_case`. ASCII fold only - see `Options::ignore_case`.
fn matches_at(hay: &[u8], needle: &[u8], at: usize, ignore_case: bool) -> bool {
    let end = at + needle.len();
    if end > hay.len() {
        return false;
    }
    if !ignore_case {
        return &hay[at..end] == needle;
    }
    hay[at..end]
        .iter()
        .zip(needle.iter())
        .all(|(&a, &b)| a.eq_ignore_ascii_case(&b))
}

/// Every offset where the needle occurs, ascending, capped. Overlapping hits
/// are reported: in a hex editor the reader wants every place the bytes line
/// up, not a non-overlapping greedy walk.
pub fn find_all(data: &[u8], needle: &[u8], ignore_case: bool, cap: usize) -> Vec<usize> {
    if needle.is_empty() || needle.len() > data.len() || cap == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let last = data.len() - needle.len();
    for at in 0..=last {
        if matches_at(data, needle, at, ignore_case) {
            out.push(at);
            if out.len() >= cap {
                break;
            }
        }
    }
    out
}

// ─────────────────────────── tests ───────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integer_reads_respect_endianness() {
        let b = [0x01, 0x02, 0x03, 0x04];
        assert_eq!(read_uint(&b, Endian::Little), 0x04030201);
        assert_eq!(read_uint(&b, Endian::Big), 0x01020304);
        assert_eq!(read_uint(&b, Endian::Little), 67_305_985);
    }

    #[test]
    fn sign_extension_is_correct_at_every_width() {
        assert_eq!(read_signed(&[0xff], Endian::Little), -1);
        assert_eq!(read_signed(&[0x80], Endian::Little), -128);
        assert_eq!(read_signed(&[0x7f], Endian::Little), 127);
        assert_eq!(read_signed(&[0xff, 0xff], Endian::Little), -1);
        assert_eq!(read_signed(&[0x00, 0x80], Endian::Little), -32768);
        assert_eq!(read_signed(&[0xff, 0xff, 0xff], Endian::Little), -1);
        assert_eq!(read_signed(&[0x00, 0x00, 0x00, 0x80], Endian::Little), -2_147_483_648);
        assert_eq!(read_signed(&[], Endian::Little), 0);
    }

    #[test]
    fn floats_decode_in_both_orders() {
        let v = 1.5f32;
        let le = v.to_le_bytes();
        let mut be = le;
        be.reverse();
        assert_eq!(read_f32(&le, Endian::Little), Some(1.5));
        assert_eq!(read_f32(&be, Endian::Big), Some(1.5));
        assert_eq!(read_f32(&le[..2], Endian::Little), None);

        let d = 2.25f64;
        let dle = d.to_le_bytes();
        assert_eq!(read_f64(&dle, Endian::Little), Some(2.25));
    }

    #[test]
    fn half_floats_round_trip_through_the_encoder() {
        for &(v, h) in &[
            (0.0f32, 0x0000u16),
            (1.0, 0x3c00),
            (1.5, 0x3e00),
            (-2.0, 0xc000),
            (65504.0, 0x7bff),
        ] {
            assert_eq!(f32_to_f16(v), h, "encode {}", v);
            assert_eq!(read_f16(&h.to_le_bytes(), Endian::Little), Some(v), "decode {}", v);
        }
        // Values that cannot be exact still land on the nearest half.
        let approx = read_f16(&0x3e01u16.to_le_bytes(), Endian::Little).unwrap();
        assert!((approx - 1.5009766).abs() < 1e-5);
    }

    #[test]
    fn half_float_specials_do_not_print_garbage() {
        assert!(read_f16(&0x7c00u16.to_le_bytes(), Endian::Little).unwrap().is_infinite());
        assert!(read_f16(&0xfc00u16.to_le_bytes(), Endian::Little).unwrap().is_infinite());
        assert!(read_f16(&0x7e00u16.to_le_bytes(), Endian::Little).unwrap().is_nan());
        assert_eq!(read_f16(&0x8000u16.to_le_bytes(), Endian::Little), Some(-0.0));
    }

    #[test]
    fn leb128_reads_until_the_high_bit_clears() {
        assert_eq!(read_leb128(&[0x00]), Some((0, 1)));
        assert_eq!(read_leb128(&[0x7f]), Some((127, 1)));
        assert_eq!(read_leb128(&[0x80, 0x01]), Some((128, 2)));
        assert_eq!(read_leb128(&[0xe5, 0x8e, 0x26]), Some((624_485, 3)));
        // Every continuation set and the buffer runs out: refuse, do not loop.
        assert_eq!(read_leb128(&[0x80, 0x80]), None);
        // Malformed beyond ten bytes is refused by the cap.
        assert_eq!(read_leb128(&[0x80; 12]), None);
    }

    #[test]
    fn unix_seconds_format_to_a_known_instant() {
        assert_eq!(fmt_unix_seconds(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(fmt_unix_seconds(1_420_000_000), "2014-12-31 04:26:40 UTC");
        assert_eq!(fmt_unix_seconds(1_426_426_450), "2015-03-15 13:34:10 UTC");
        // Negative epochs (a mis-read field) land before 1970 rather than wrapping.
        assert_eq!(fmt_unix_seconds(-1), "1969-12-31 23:59:59 UTC");
    }

    #[test]
    fn absurd_seconds_are_marked_invalid_not_printed() {
        assert_eq!(fmt_unix_seconds(i64::MAX), "invalid date");
        assert_eq!(fmt_unix_seconds(i64::MIN), "invalid date");
    }

    #[test]
    fn filetime_matches_a_known_value() {
        // 2015-03-15T13:34:10Z as FILETIME ticks: unix 1426426450 + the
        // 1601->1970 offset, times ten million.
        assert_eq!(
            fmt_filetime(130_709_000_500_000_000),
            "2015-03-15 13:34:10 UTC"
        );
        // A hundred-nanosecond remainder must show as fractional seconds.
        assert_eq!(
            fmt_filetime(130_709_000_500_000_123),
            "2015-03-15 13:34:10.000012300 UTC"
        );
        // Zero ticks is the FILETIME epoch itself, not garbage: 1601-01-01.
        assert_eq!(fmt_filetime(0), "1601-01-01 00:00:00 UTC");
        // A value so far out that the year is not representable is refused.
        assert_eq!(fmt_filetime(u64::MAX), "invalid date");
    }

    #[test]
    fn dos_datetime_decodes_the_packed_words() {
        // 2015-03-15 13:34:10
        let date: u16 = ((2015 - 1980) << 9) | (3 << 5) | 15;
        let time: u16 = (13 << 11) | (34 << 5) | (10 / 2);
        assert_eq!(fmt_dos_datetime(time, date), "2015-03-15 13:34:10 Local");
        assert_eq!(fmt_dos_datetime(0, 0), "invalid date");
    }

    #[test]
    fn hfs_epochs_are_offset_by_the_right_number_of_seconds() {
        // 1904-01-01 in HFS is 0, which is 1970 minus 2082844800 seconds.
        assert_eq!(fmt_hfs_seconds(0), "1904-01-01 00:00:00 Local");
        assert_eq!(fmt_hfsplus_seconds(0.0), "1904-01-01 00:00:00 UTC");
        assert_eq!(fmt_hfsplus_seconds(f64::NAN), "invalid date");
    }

    #[test]
    fn encode_value_writes_the_bytes_the_typed_search_looks_for() {
        // The patch box and the typed find must agree byte for byte, otherwise
        // writing a value back would produce something a search cannot find.
        for kind in [Kind::Int(16), Kind::Int(32), Kind::Int(64)] {
            for e in [Endian::Little, Endian::Big] {
                for txt in ["0", "1", "-1", "255", "65535"] {
                    let a = encode_value(kind, txt, e);
                    let b = needle(txt, Options {
                        target: Target::Int(kind.width() as u8 * 8),
                        endian: e,
                        ignore_case: false,
                    });
                    match (a, b) {
                        (Ok(ab), Ok(bb)) => assert_eq!(ab, bb.bytes, "{} {} {:?}", txt, kind.label(), e),
                        (Err(_), Err(_)) => {}
                        (a, b) => panic!("disagreement on {} {}: {:?} vs {:?}", txt, kind.label(), a, b),
                    }
                }
            }
        }
    }

    #[test]
    fn encode_value_refuses_out_of_range_and_names_the_range() {
        let e = encode_value(Kind::Int(8), "300", Endian::Little).unwrap_err();
        // Both readings of the byte are legal input, so the range named is the
        // union of them: signed low, unsigned high.
        assert!(e.contains("-128") && e.contains("255"), "{}", e);
        assert!(encode_value(Kind::Int(8), "255", Endian::Little).is_ok());
        assert!(encode_value(Kind::Int(8), "-128", Endian::Little).is_ok());
        assert!(encode_value(Kind::Int(8), "256", Endian::Little).is_err());
        assert!(encode_value(Kind::Int(8), "-129", Endian::Little).is_err());
        // A hex override is always available, and is not range checked: the
        // reader asked for those exact bytes.
        assert_eq!(
            encode_value(Kind::Int(8), "hex: 01 02 03", Endian::Little).unwrap(),
            vec![1, 2, 3]
        );
    }

    #[test]
    fn encode_value_handles_floats_and_characters() {
        assert_eq!(
            encode_value(Kind::Float(32), "1.5", Endian::Little).unwrap(),
            vec![0x00, 0x00, 0xc0, 0x3f]
        );
        assert_eq!(
            encode_value(Kind::Float(32), "1.5", Endian::Big).unwrap(),
            vec![0x3f, 0xc0, 0x00, 0x00]
        );
        assert_eq!(encode_value(Kind::Utf8, "A", Endian::Little).unwrap(), vec![0x41]);
        assert!(encode_value(Kind::Utf8, "AB", Endian::Little).is_err());
        // A packed row has no scalar reading to type into.
        assert!(encode_value(Kind::FileTime, "1", Endian::Little).is_err());
    }

    #[test]
    fn ole_dates_decode_from_a_known_day_count() {
        assert_eq!(fmt_ole_date(0.0).split(' ').next(), Some("1899-12-30"));
        assert_eq!(fmt_ole_date(25569.0).split(' ').next(), Some("1970-01-01"));
        assert_eq!(fmt_ole_date(f64::INFINITY), "invalid date");
    }

    #[test]
    fn ole_dates_before_1970_keep_a_positive_millisecond_field() {
        // 25568.9999 days is 8.64 seconds before the Unix epoch. Truncating
        // instead of flooring made the fraction negative, which printed
        // "23:59:52.-640".
        assert_eq!(fmt_ole_date(25568.9999), "1969-12-31 23:59:51.360 Local");
    }

    #[test]
    fn an_ole_carry_at_midnight_rolls_into_the_next_day() {
        // 23:59:59.9996 rounds to the next second, which is the next day. The
        // carry has to travel through seconds, minutes, hours and days at
        // once; splitting the day before rounding printed 24:00:00.
        let days = 25569.0 + 86399.9996 / 86400.0;
        assert_eq!(fmt_ole_date(days), "1970-01-02 00:00:00 Local");
    }

    #[test]
    fn unix32_is_read_unsigned() {
        // 0xFFFFFFFF is 2106, not a 1969 date. Reading the field signed made
        // it look like a plausible timestamp, which is worse than a marker.
        let row = decode(Kind::Unix32, &[0xff, 0xff, 0xff, 0xff], Endian::Little).unwrap();
        assert_eq!(row.extra, "2106-02-07 06:28:15 UTC");
    }

    #[test]
    fn half_float_subnormals_round_on_the_sticky_bits() {
        // 0x33000001 is 2^-25 * (1 + 2^-23): strictly above the tie between 0
        // and the smallest subnormal, so it must round up to 0x0001. Shifting
        // in one step hid the sticky bits and produced an exact tie.
        assert_eq!(f32_to_f16(f32::from_bits(0x3300_0001)), 0x0001);
        // A value strictly below the tie must still round down.
        assert_eq!(f32_to_f16(f32::from_bits(0x32ff_ffff)), 0x0000);
        // Exact half of the smallest subnormal is a tie: round to even.
        assert_eq!(f32_to_f16(f32::from_bits(0x3300_0000)), 0x0000);
    }

    #[test]
    fn a_short_window_yields_no_row_instead_of_a_guess() {
        // 3 bytes: the 32-bit rows must be absent, the 8 and 16-bit present.
        let rows = inspect(&[1, 2, 3], Endian::Little);
        let kinds: Vec<Kind> = rows.iter().map(|r| r.kind).collect();
        assert!(kinds.contains(&Kind::Int(8)));
        assert!(kinds.contains(&Kind::Int(16)));
        assert!(!kinds.contains(&Kind::Int(32)));
        assert!(!kinds.contains(&Kind::FileTime));
        assert!(decode(Kind::Int(32), &[1, 2, 3], Endian::Little).is_none());
    }

    #[test]
    fn inspection_of_the_elf_magic_is_self_consistent() {
        let mut win = vec![0x7f, 0x45, 0x4c, 0x46];
        win.extend_from_slice(&[0u8; 12]);
        let rows = inspect(&win, Endian::Little);
        let u32row = rows.iter().find(|r| r.kind == Kind::Int(32)).unwrap();
        assert_eq!(u32row.unsigned, "1179403647"); // 0x464C457F
        assert_eq!(u32row.signed, "1179403647");
        let utf8 = rows.iter().find(|r| r.kind == Kind::Utf8).unwrap();
        assert!(utf8.extra.starts_with("'\\u{7f}'") || utf8.extra.contains("U+007F"));
    }

    #[test]
    fn every_row_in_order_decodes_from_a_full_window() {
        let win: Vec<u8> = (0..16).map(|i| (i * 7) as u8).collect();
        let rows = inspect(&win, Endian::Big);
        assert_eq!(rows.len(), ROW_ORDER.len());
        for r in &rows {
            // No row may render as the placeholder when its bytes were present.
            assert!(
                r.unsigned != NOTHING || r.signed != NOTHING || !r.extra.is_empty(),
                "{:?} decoded to nothing",
                r.kind
            );
        }
    }

    #[test]
    fn typed_needles_encode_in_the_requested_order() {
        let le = needle("1", Options { target: Target::Int(32), endian: Endian::Little, ignore_case: false }).unwrap();
        assert_eq!(le.bytes, vec![1, 0, 0, 0]);
        let be = needle("1", Options { target: Target::Int(32), endian: Endian::Big, ignore_case: false }).unwrap();
        assert_eq!(be.bytes, vec![0, 0, 0, 1]);
        let neg = needle("-1", Options { target: Target::Int(16), endian: Endian::Little, ignore_case: false }).unwrap();
        assert_eq!(neg.bytes, vec![0xff, 0xff]);
        let hexint = needle("0x2A", Options { target: Target::Int(8), endian: Endian::Little, ignore_case: false }).unwrap();
        assert_eq!(hexint.bytes, vec![0x2a]);
    }

    #[test]
    fn a_value_too_wide_for_its_type_is_named_not_truncated() {
        let e = needle("300", Options { target: Target::Int(8), endian: Endian::Little, ignore_case: false });
        assert!(e.is_err());
        assert!(e.unwrap_err().contains("does not fit"));
    }

    #[test]
    fn an_unsigned_reading_of_a_signed_width_is_accepted() {
        // 65534 is not an i16, but it is a perfectly good u16. Both readings
        // describe the same two bytes, so neither may be refused.
        let n = needle("65534", Options { target: Target::Int(16), endian: Endian::Little, ignore_case: false })
            .expect("65534 fits a 16-bit field");
        assert_eq!(n.bytes, vec![0xFE, 0xFF]);
        let n = needle("-2", Options { target: Target::Int(16), endian: Endian::Little, ignore_case: false })
            .expect("-2 fits a 16-bit field");
        assert_eq!(n.bytes, vec![0xFE, 0xFF]);
        assert!(needle("65536", Options { target: Target::Int(16), endian: Endian::Little, ignore_case: false }).is_err());
        assert!(needle("-32769", Options { target: Target::Int(16), endian: Endian::Little, ignore_case: false }).is_err());
    }

    #[test]
    fn bad_numeric_input_says_what_it_wanted() {
        let e = needle("abc", Options { target: Target::Int(32), endian: Endian::Little, ignore_case: false });
        assert!(e.unwrap_err().contains("not an integer"));
        let f = needle("abc", Options { target: Target::Float(32), endian: Endian::Little, ignore_case: false });
        assert!(f.unwrap_err().contains("not a number"));
    }

    #[test]
    fn float_needles_match_what_the_writer_would_store() {
        let n = needle("1.5", Options { target: Target::Float(32), endian: Endian::Little, ignore_case: false }).unwrap();
        assert_eq!(n.bytes, 1.5f32.to_le_bytes().to_vec());
        let h = needle("1.5", Options { target: Target::Float(16), endian: Endian::Little, ignore_case: false }).unwrap();
        assert_eq!(h.bytes, vec![0x00, 0x3e]);
    }

    #[test]
    fn hex_needles_accept_common_separators() {
        for q in ["7F 45 4C 46", "7f454c46", "7F:45:4C:46", "7F-45-4C-46"] {
            let n = needle(q, Options { target: Target::Bytes, endian: Endian::Little, ignore_case: false }).unwrap();
            assert_eq!(n.bytes, vec![0x7f, 0x45, 0x4c, 0x46], "query {}", q);
        }
    }

    #[test]
    fn odd_or_non_hex_patterns_are_refused_with_a_reason() {
        let odd = needle("7f4", Options { target: Target::Bytes, endian: Endian::Little, ignore_case: false });
        assert!(odd.unwrap_err().contains("even number"));
        let bad = needle("zz", Options { target: Target::Bytes, endian: Endian::Little, ignore_case: false });
        assert!(bad.unwrap_err().contains("not a hex digit"));
    }

    #[test]
    fn auto_still_prefers_text_for_a_bare_word() {
        let n = needle("EBOOT", Options::default()).unwrap();
        assert_eq!(n.bytes, b"EBOOT".to_vec());
        assert_eq!(n.read_as, "text");
        let h = needle("hex:7f45", Options::default()).unwrap();
        assert_eq!(h.bytes, vec![0x7f, 0x45]);
    }

    #[test]
    fn case_folding_is_ascii_only_and_opt_in() {
        let data = b"...ps3...PS3...Ps3";
        let exact = find_all(data, b"PS3", false, 1000);
        assert_eq!(exact, vec![9]);
        let folded = find_all(data, b"PS3", true, 1000);
        assert_eq!(folded, vec![3, 9, 15]);
        // A byte outside ASCII is never folded: 0xC9 (E-acute upper) must not
        // match a 0xE9 needle just because a Unicode-aware compare would.
        let d = [0xc9u8, 0xe9];
        assert_eq!(find_all(&d, &[0xe9], true, 10), vec![1]);
        assert!(find_all(&[0xc9u8], &[0xe9], true, 10).is_empty());
    }

    #[test]
    fn find_all_is_capped_and_finds_overlaps() {
        assert_eq!(find_all(b"AAAA", b"AA", false, 1000), vec![0, 1, 2]);
        assert_eq!(find_all(b"AAAA", b"AA", false, 2), vec![0, 1]);
        assert!(find_all(b"abc", b"abcd", false, 10).is_empty());
        assert!(find_all(b"abc", b"", false, 10).is_empty());
        assert!(find_all(b"abc", b"a", false, 0).is_empty());
    }

    #[test]
    fn a_typed_integer_find_locates_the_little_endian_bytes() {
        let mut data = vec![0u8; 64];
        data[20..24].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        let n = needle("305419896", Options { target: Target::Int(32), endian: Endian::Little, ignore_case: false }).unwrap();
        assert_eq!(find_all(&data, &n.bytes, n.ignore_case, 1000), vec![20]);
        let be = needle("305419896", Options { target: Target::Int(32), endian: Endian::Big, ignore_case: false }).unwrap();
        assert!(find_all(&data, &be.bytes, be.ignore_case, 1000).is_empty());
    }

    #[test]
    fn floats_format_readably_without_noise() {
        assert_eq!(fmt_float(4372.0), "4372");
        assert_eq!(fmt_float(1.5), "1.5");
        assert_eq!(fmt_float(f64::NAN), "NaN");
        assert_eq!(fmt_float(f64::INFINITY), "inf");
        assert_eq!(fmt_float(f64::NEG_INFINITY), "-inf");
        assert_eq!(fmt_float(0.0), "0");
        assert!(fmt_float(1.0 / 3.0).len() <= 18);
        assert!(fmt_float(1e300).contains('e'));
    }

    #[test]
    fn rational_handles_a_zero_denominator() {
        let mut win = Vec::new();
        win.extend_from_slice(&1i32.to_le_bytes());
        win.extend_from_slice(&0i32.to_le_bytes());
        let r = decode(Kind::Rational, &win, Endian::Little).unwrap();
        assert_eq!(r.extra, "division by zero");
        let mut w2 = Vec::new();
        w2.extend_from_slice(&1i32.to_le_bytes());
        w2.extend_from_slice(&2i32.to_le_bytes());
        let r2 = decode(Kind::Rational, &w2, Endian::Little).unwrap();
        assert!(r2.extra.starts_with("1/2 = 0.5"));
    }

    #[test]
    fn utf8_row_prefers_the_shortest_valid_prefix() {
        let r = decode(Kind::Utf8, b"A\xff\xff\xff", Endian::Little).unwrap();
        assert!(r.extra.contains("'A'"));
        let bad = decode(Kind::Utf8, &[0xff, 0xff, 0xff, 0xff], Endian::Little).unwrap();
        assert_eq!(bad.extra, "invalid UTF-8 sequence");
    }

    #[test]
    fn utf16_marks_a_lone_surrogate() {
        let r = decode(Kind::Utf16, &[0x00, 0xd8], Endian::Little).unwrap();
        assert!(r.extra.contains("lone surrogate"));
    }
}
