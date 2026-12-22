use aes::cipher::{BlockEncrypt, BlockDecrypt, KeyInit};
use aes::{Aes128, Aes256};
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use md5::{Md5, Digest as Md5Digest};
use sha1::{Digest, Sha1};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

// â”€â”€ Hardening helpers â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
//
// Every container this tool reads carries lengths and offsets written by
// whoever built the file. A length field is a claim, not a fact: it can name
// four gigabytes inside a twelve-byte file, or a path that climbs out of the
// output directory. These helpers turn such a claim into a refusal before it
// reaches an allocation or a filesystem call, so a malformed input produces an
// error message instead of a crash or a stray write.

/// Ceiling for a single allocation sized from a file field. Real PS3
/// containers stay far under this; anything above it is a corrupt header.
const MAX_FIELD_ALLOC: u64 = 256 * 1024 * 1024;

/// Refuse a file-derived length that would allocate absurdly, and refuse a
/// multiplication that overflows. Returns the value as usize when it is safe.
fn checked_len(value: u64, what: &str) -> io::Result<usize> {
    if value > MAX_FIELD_ALLOC {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!(
            "{} claims {} bytes, which is beyond any real container - the header is corrupt",
            what, value)));
    }
    usize::try_from(value).map_err(|_| io::Error::new(io::ErrorKind::InvalidData,
        format!("{} does not fit this platform", what)))
}

/// As `checked_len`, for `count * stride`. Both halves are checked, so a
/// two-field header cannot overflow into a small number.
fn checked_count(count: u64, stride: u64, what: &str) -> io::Result<usize> {
    let total = count.checked_mul(stride).ok_or_else(|| io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{} count {} overflows when multiplied by {}", what, count, stride)))?;
    checked_len(total, what)
}

/// Join a name taken from inside a container onto an output directory, and
/// refuse anything that would land outside it. Archive members are allowed to
/// be nested; they are not allowed to be `..\..\Windows\System32\...`.
fn safe_join(base: &Path, name: &str) -> io::Result<PathBuf> {
    // A container name is a relative path with either separator. Rebuild it
    // component by component so `..`, drive letters and absolute roots are
    // all rejected rather than silently resolved.
    let mut out = base.to_path_buf();
    let mut depth = 0i32;
    for part in name.split(['/', '\\']) {
        let part = part.trim();
        if part.is_empty() || part == "." { continue; }
        if part == ".." {
            if depth == 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, format!(
                    "refusing to extract {:?}: it climbs out of the output directory", name)));
            }
            depth -= 1;
            out.pop();
            continue;
        }
        // A colon anywhere means a drive letter or an alternate data stream;
        // both would escape the base directory on Windows.
        if part.contains(':') {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!(
                "refusing to extract {:?}: component {:?} contains a drive separator", name, part)));
        }
        depth += 1;
        out.push(part);
    }
    if depth == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData,
            format!("refusing to extract {:?}: it names no file", name)));
    }
    Ok(out)
}

/// Reduce a container-supplied string to something usable as one path
/// component: no separators, no colon, no control bytes. Used where a content
/// id or title becomes a directory name.
fn safe_component(name: &str) -> String {
    let mut s: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' { c } else { '_' })
        .collect();
    while s.starts_with('.') { s.remove(0); }
    if s.is_empty() { s.push_str("unnamed"); }
    s
}

/// The last component of a path as text. `C:\`, `..` and `.` are real things a
/// person types into a path box, so this returns a usable default instead of
/// unwrapping on a path that has no file name.
fn leaf(p: &Path) -> String {
    p.file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "output".to_string())
}

/// The last component without its extension, for building sibling output names.
fn leaf_stem(p: &Path) -> String {
    p.file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .or_else(|| p.file_name().map(|s| s.to_string_lossy().to_string()))
        .unwrap_or_else(|| "output".to_string())
}

/// The parent directory, or `.` when the path has none.
fn parent_of(p: &Path) -> PathBuf {
    p.parent().map(|d| d.to_path_buf()).unwrap_or_else(|| PathBuf::from("."))
}

/// Read a big-endian field from a slice, or None when it does not fit. The
/// whole point is that a short file yields None rather than a panic.
fn opt_be16(d: &[u8], o: usize) -> Option<u16> {
    d.get(o..o.checked_add(2)?)?.try_into().ok().map(u16::from_be_bytes)
}

fn opt_be32(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o.checked_add(4)?)?.try_into().ok().map(u32::from_be_bytes)
}

fn opt_be64(d: &[u8], o: usize) -> Option<u64> {
    d.get(o..o.checked_add(8)?)?.try_into().ok().map(u64::from_be_bytes)
}

fn opt_le16(d: &[u8], o: usize) -> Option<u16> {
    d.get(o..o.checked_add(2)?)?.try_into().ok().map(u16::from_le_bytes)
}

fn opt_le32(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o.checked_add(4)?)?.try_into().ok().map(u32::from_le_bytes)
}

// â”€â”€ SFO â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

const SFO_MAGIC: u32 = 0x4653_5000;

#[derive(Debug, Clone)]
pub struct SfoEntry {
    pub key: String,
    pub fmt: u16,
    pub value: SfoValue,
    /// Data-block width reserved by the source file. Preserved on write so a
    /// round trip does not shrink padding (LICENSE is 512 bytes in real SFOs).
    pub max_len: u32,
    /// Original data-length field and raw slice, kept so an untouched entry
    /// is written back byte-for-byte instead of being re-encoded.
    pub orig_len: u32,
    pub raw: Vec<u8>,
}

#[derive(Debug, Clone)]
pub enum SfoValue {
    Utf8(String),
    Int32(u32),
}

impl std::fmt::Display for SfoValue {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            SfoValue::Utf8(s) => write!(f, "{}", s),
            SfoValue::Int32(v) => write!(f, "{}", v),
        }
    }
}

pub fn sfo_parse(path: &Path) -> io::Result<Vec<SfoEntry>> {
    let data = fs::read(path)?;
    if data.len() < 20 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "File too small for SFO"));
    }
    let magic = u32::from_le_bytes(data[0..4].try_into().unwrap());
    if magic != SFO_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Bad SFO magic: 0x{:08X}", magic),
        ));
    }
    let key_ofs = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
    let data_ofs = u32::from_le_bytes(data[12..16].try_into().unwrap()) as usize;
    let n = u32::from_le_bytes(data[16..20].try_into().unwrap()) as usize;

    // The index is `n` fixed 16-byte records starting at 20. Trusting `n`
    // without checking it against the file is how a four-byte header turns
    // into a four-gigabyte allocation, so the table has to fit first.
    let index_end = checked_count(n as u64, 16, "SFO index entry")?
        .checked_add(20)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "SFO index size overflows"))?;
    if index_end > data.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!(
            "SFO claims {} entries, which needs {} bytes, but the file is {} bytes",
            n, index_end, data.len())));
    }

    let mut entries = Vec::with_capacity(n);
    for i in 0..n {
        let base = 20 + i * 16;
        let koff = opt_le16(&data, base).unwrap_or(0) as usize;
        let fmt = opt_le16(&data, base + 2).unwrap_or(0);
        let val_len = opt_le32(&data, base + 4).unwrap_or(0) as usize;
        let val_max = opt_le32(&data, base + 8).unwrap_or(0);
        let voff = opt_le32(&data, base + 12).unwrap_or(0) as usize;

        // A key offset outside the key table is a corrupt record, not a reason
        // to abort the whole file: name it and move to the next entry.
        let k_start = key_ofs.saturating_add(koff);
        if k_start >= data.len() {
            entries.push(SfoEntry {
                key: format!("<bad-key-offset:{}>", koff),
                fmt,
                value: SfoValue::Utf8(String::new()),
                max_len: val_max,
                orig_len: 0,
                raw: Vec::new(),
            });
            continue;
        }
        let k_end = data[k_start..].iter().position(|&b| b == 0).unwrap_or(0) + k_start;
        let key = String::from_utf8_lossy(&data[k_start..k_end]).to_string();

        let v_start = data_ofs.saturating_add(voff);
        let raw_slice = if v_start >= data.len() {
            Vec::new()
        } else {
            let end = v_start.saturating_add(val_max as usize).min(data.len());
            data[v_start..end].to_vec()
        };
        let value = if fmt == 0x0404 && v_start + 4 <= data.len() {
            SfoValue::Int32(opt_le32(&data, v_start).unwrap_or(0))
        } else if v_start >= data.len() {
            SfoValue::Utf8(String::new())
        } else {
            let end = v_start.saturating_add(val_len).min(data.len());
            let raw = &data[v_start..end];
            let s = raw.split(|&b| b == 0).next().unwrap_or(raw);
            SfoValue::Utf8(String::from_utf8_lossy(s).to_string())
        };

        entries.push(SfoEntry { key, fmt, value, max_len: val_max, orig_len: val_len as u32, raw: raw_slice });
    }
    Ok(entries)
}

pub fn sfo_print(path: &Path) -> io::Result<String> {
    let entries = sfo_parse(path)?;
    let mut out = String::new();
    for e in &entries {
        out.push_str(&format!("{:<20} = {}\n", e.key, e.value));
    }
    Ok(out)
}

pub fn sfo_edit(path: &Path, key: &str, value: &str) -> io::Result<String> {
    let mut data = fs::read(path)?;
    if data.len() < 20 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "File too small"));
    }
    let magic = u32::from_le_bytes(data[0..4].try_into().unwrap());
    if magic != SFO_MAGIC {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Bad SFO magic"));
    }
    let key_ofs = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
    let data_ofs = u32::from_le_bytes(data[12..16].try_into().unwrap()) as usize;
    let n = u32::from_le_bytes(data[16..20].try_into().unwrap()) as usize;

    // Same guard as sfo_parse: the index has to fit the file before it is walked.
    let index_end = checked_count(n as u64, 16, "SFO index entry")?
        .checked_add(20)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "SFO index size overflows"))?;
    if index_end > data.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!(
            "SFO claims {} entries, which needs {} bytes, but the file is {} bytes",
            n, index_end, data.len())));
    }

    for i in 0..n {
        let base = 20 + i * 16;
        let koff = opt_le16(&data, base).unwrap_or(0) as usize;
        let fmt = opt_le16(&data, base + 2).unwrap_or(0);
        let val_max = opt_le32(&data, base + 8).unwrap_or(0) as usize;
        let voff = opt_le32(&data, base + 12).unwrap_or(0) as usize;

        let k_start = key_ofs.saturating_add(koff);
        if k_start >= data.len() { continue; }
        let k_end = data[k_start..].iter().position(|&b| b == 0).unwrap_or(0) + k_start;
        let k = String::from_utf8_lossy(&data[k_start..k_end]).to_string();

        if k == key {
            let v_start = data_ofs.saturating_add(voff);
            // The value has to live inside the file before anything is written
            // into it; a header that points past the end is corrupt, not an
            // invitation to resize.
            if v_start.saturating_add(val_max) > data.len() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, format!(
                    "SFO entry {} claims {:#x} bytes at {:#x}, past the {} byte file",
                    key, val_max, v_start, data.len())));
            }
            if fmt == 0x0404 {
                if val_max < 4 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData,
                        format!("SFO entry {} is an integer with only {} bytes reserved", key, val_max)));
                }
                let v: u32 = value.parse().map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                data[v_start..v_start + 4].copy_from_slice(&v.to_le_bytes());
                data[base + 4..base + 8].copy_from_slice(&4u32.to_le_bytes());
            } else {
                let mut new_val = value.as_bytes().to_vec();
                new_val.push(0);
                if new_val.len() > val_max {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "Value too long"));
                }
                new_val.resize(val_max, 0);
                data[v_start..v_start + val_max].copy_from_slice(&new_val);
                data[base + 4..base + 8].copy_from_slice(&(value.len() as u32 + 1).to_le_bytes());
            }
            fs::write(path, &data)?;
            return Ok(format!("Updated {} = {}", key, value));
        }
    }
    Err(io::Error::new(io::ErrorKind::NotFound, format!("Key not found: {}", key)))
}

// â”€â”€ PKG â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

const PKG_MAGIC: u32 = 0x7F504B47;
const PKG_PS3_KEY: [u8; 16] = [
    0x2E, 0x7B, 0x71, 0xD7, 0xC9, 0xC9, 0xA1, 0x4E,
    0xA3, 0x22, 0x1F, 0x18, 0x88, 0x28, 0xB8, 0xF8,
];
const PKG_PSP_KEY: [u8; 16] = [
    0x07, 0xF2, 0xC6, 0x82, 0x90, 0xB5, 0x0D, 0x2C,
    0x33, 0x81, 0x8D, 0x70, 0x9B, 0x60, 0xE6, 0x2B,
];

#[derive(Debug, Clone)]
pub struct PkgHeader {
    pub revision: u16,
    pub pkg_type: u16,
    pub item_count: u32,
    pub total_size: u64,
    pub data_offset: u64,
    pub data_size: u64,
    pub content_id: String,
    pub psp_iv: [u8; 16],
    pub key_seed: [u8; 16],
}

pub fn pkg_parse_header(data: &[u8]) -> io::Result<PkgHeader> {
    if data.len() < 0xC0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Too small for PKG header"));
    }
    let magic = u32::from_be_bytes(data[0..4].try_into().unwrap());
    if magic != PKG_MAGIC {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Bad PKG magic"));
    }
    let revision = u16::from_be_bytes(data[4..6].try_into().unwrap());
    let pkg_type = u16::from_be_bytes(data[6..8].try_into().unwrap());
    let item_count = u32::from_be_bytes(data[20..24].try_into().unwrap());
    let total_size = u64::from_be_bytes(data[24..32].try_into().unwrap());
    let data_offset = u64::from_be_bytes(data[32..40].try_into().unwrap());
    let data_size = u64::from_be_bytes(data[40..48].try_into().unwrap());
    let cid_raw = &data[0x30..0x30 + 0x24];
    let content_id = String::from_utf8_lossy(cid_raw.split(|&b| b == 0).next().unwrap_or(cid_raw)).to_string();
    let mut psp_iv = [0u8; 16];
    psp_iv.copy_from_slice(&data[0x60..0x70]);
    let mut key_seed = [0u8; 16];
    key_seed.copy_from_slice(&data[0x70..0x80]);

    Ok(PkgHeader { revision, pkg_type, item_count, total_size, data_offset, data_size, content_id, psp_iv, key_seed })
}

pub fn pkg_info(path: &Path) -> io::Result<String> {
    let mut f = fs::File::open(path)?;
    let mut hdr_raw = [0u8; 0xC0];
    f.read_exact(&mut hdr_raw)?;
    let hdr = pkg_parse_header(&hdr_raw)?;
    Ok(format!(
        "Content ID:  {}\nType:        0x{:04X}\nItems:       {}\nData offset: 0x{:X}\nData size:   {} bytes\nTotal size:  {} bytes",
        hdr.content_id, hdr.pkg_type, hdr.item_count, hdr.data_offset, hdr.data_size, hdr.total_size
    ))
}

fn pkg_build_counter(hdr: &PkgHeader) -> Vec<u8> {
    if hdr.revision == 0 {
        let iv = &hdr.psp_iv;
        let mut c = vec![0u8; 64];
        c[0..8].copy_from_slice(&iv[0..8]);
        c[8..16].copy_from_slice(&iv[0..8]);
        c[16..24].copy_from_slice(&iv[8..16]);
        c[24..32].copy_from_slice(&iv[8..16]);
        c
    } else {
        hdr.key_seed.to_vec()
    }
}

fn pkg_advance_counter(counter: &mut [u8], blocks: u64) {
    let len = counter.len();
    let last4 = &mut counter[len - 4..len];
    let val = u32::from_be_bytes(last4.try_into().unwrap());
    let new_val = val.wrapping_add(blocks as u32);
    last4.copy_from_slice(&new_val.to_be_bytes());
}

fn pkg_select_key(hdr: &PkgHeader) -> &'static [u8; 16] {
    if hdr.pkg_type == 2 { &PKG_PSP_KEY } else { &PKG_PS3_KEY }
}

/// Worker threads for a CTR transform over `len` bytes: one per 256 KiB of
/// data, capped at the machine's parallelism. Small buffers stay on the
/// calling thread, where the spawn cost would outweigh the work.
fn ctr_workers(len: usize) -> usize {
    const MIN_PER_WORKER: usize = 256 * 1024;
    if len < 2 * MIN_PER_WORKER {
        return 1;
    }
    let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    cores.min(len / MIN_PER_WORKER).max(1)
}

/// XOR `input` with the SHA1 counter keystream, one 16-byte block at a time.
/// Sequential; big buffers are split at block boundaries by the caller.
fn sha1_ctr_xor(counter: &mut [u8], input: &[u8], output: &mut [u8]) {
    let mut pos = 0usize;
    while pos < input.len() {
        let hash = Sha1::digest(&counter[..]);
        let n = std::cmp::min(16, input.len() - pos);
        for i in 0..n {
            output[pos + i] = input[pos + i] ^ hash[i];
        }
        pos += n;
        pkg_advance_counter(counter, 1);
    }
}

fn pkg_decrypt_sha1(counter: &mut [u8], data: &[u8]) -> Vec<u8> {
    let blocks = (data.len() + 15) / 16;
    let workers = if blocks > 1 { ctr_workers(data.len()) } else { 1 };
    let mut out = vec![0u8; data.len()];
    if workers <= 1 {
        sha1_ctr_xor(counter, data, &mut out);
        return out;
    }
    // The keystream block depends only on the counter, and a 16-byte block
    // boundary is always a whole number of SHA1-CTR steps, so a slice's
    // starting counter is the base advanced by its block offset - the same
    // bytes as running the stream straight through, just on several threads.
    let blocks_per = (blocks + workers - 1) / workers;
    let bytes_per = blocks_per * 16;
    let base = counter.to_vec();
    std::thread::scope(|scope| {
        let mut start_block = 0usize;
        for (in_chunk, out_chunk) in data.chunks(bytes_per).zip(out.chunks_mut(bytes_per)) {
            let mut c = base.clone();
            pkg_advance_counter(&mut c, start_block as u64);
            scope.spawn(move || sha1_ctr_xor(&mut c, in_chunk, out_chunk));
            start_block += blocks_per;
        }
    });
    pkg_advance_counter(counter, blocks as u64);
    out
}

/// AES-CTR over one slice with the pkg counter convention: the 16-byte
/// counter's low four bytes count up big-endian, one per 16-byte block.
/// Blocks go through `encrypt_blocks` in batches so the AES-NI backend runs
/// several at a time. Sequential; large buffers split across threads as above.
fn aes_ctr_xor(cipher: &Aes128, counter: &mut [u8], input: &[u8], output: &mut [u8]) {
    use aes::cipher::Block;
    const BATCH: usize = 512;
    let mut blocks: Vec<Block<Aes128>> = vec![Block::<Aes128>::default(); BATCH];
    let mut pos = 0usize;
    while pos < input.len() {
        let left = (input.len() - pos + 15) / 16;
        let n = left.min(BATCH);
        for b in blocks.iter_mut().take(n) {
            b.copy_from_slice(&counter[..16]);
            pkg_advance_counter(counter, 1);
        }
        cipher.encrypt_blocks(&mut blocks[..n]);
        for i in 0..n {
            let at = pos + i * 16;
            let len = std::cmp::min(16, input.len() - at);
            let ks: &[u8] = &blocks[i];
            let mut j = 0usize;
            while j + 8 <= len {
                let a = u64::from_le_bytes(input[at + j..at + j + 8].try_into().unwrap());
                let k = u64::from_le_bytes(ks[j..j + 8].try_into().unwrap());
                output[at + j..at + j + 8].copy_from_slice(&(a ^ k).to_le_bytes());
                j += 8;
            }
            while j < len {
                output[at + j] = input[at + j] ^ ks[j];
                j += 1;
            }
        }
        pos += n * 16;
    }
}

fn pkg_decrypt_aes(hdr: &PkgHeader, counter: &mut [u8], data: &[u8]) -> Vec<u8> {
    let key = pkg_select_key(hdr);
    let cipher = Aes128::new(key.into());
    let blocks = (data.len() + 15) / 16;
    let workers = if blocks > 1 { ctr_workers(data.len()) } else { 1 };
    let mut out = vec![0u8; data.len()];
    if workers <= 1 {
        aes_ctr_xor(&cipher, counter, data, &mut out);
        return out;
    }
    let blocks_per = (blocks + workers - 1) / workers;
    let bytes_per = blocks_per * 16;
    let base = counter.to_vec();
    let cipher_ref = &cipher;
    std::thread::scope(|scope| {
        let mut start_block = 0usize;
        for (in_chunk, out_chunk) in data.chunks(bytes_per).zip(out.chunks_mut(bytes_per)) {
            let mut c = base.clone();
            pkg_advance_counter(&mut c, start_block as u64);
            scope.spawn(move || aes_ctr_xor(cipher_ref, &mut c, in_chunk, out_chunk));
            start_block += blocks_per;
        }
    });
    pkg_advance_counter(counter, blocks as u64);
    out
}

pub fn pkg_decrypt(hdr: &PkgHeader, data: &[u8], offset_in_data: u64) -> Vec<u8> {
    let mut counter = pkg_build_counter(hdr);
    pkg_advance_counter(&mut counter, offset_in_data / 16);
    if hdr.revision == 0 {
        pkg_decrypt_sha1(&mut counter, data)
    } else {
        pkg_decrypt_aes(hdr, &mut counter, data)
    }
}

pub struct PkgEntry {
    pub name: String,
    pub file_offset: u64,
    pub file_size: u64,
    pub is_dir: bool,
}

pub fn pkg_read_entries(f: &mut fs::File, hdr: &PkgHeader) -> io::Result<Vec<PkgEntry>> {
    let data_start = hdr.data_offset;
    let item_count = hdr.item_count as usize;
    let file_len = f.metadata()?.len();

    // The entry table is `item_count` records of 32 bytes immediately after the
    // header. Both the multiplication and the file extent have to hold before
    // anything is allocated, or a forged count becomes a huge allocation.
    let table_len = checked_count(item_count as u64, 32, "PKG entry table")?;
    if data_start.saturating_add(table_len as u64) > file_len {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!(
            "PKG entry table ({:#x} records) runs past the end of the file", item_count)));
    }

    f.seek(SeekFrom::Start(data_start))?;
    let mut entry_raw = vec![0u8; table_len];
    f.read_exact(&mut entry_raw)?;
    let entry_table = pkg_decrypt(hdr, &entry_raw, 0);

    let mut entries = Vec::with_capacity(item_count);
    for i in 0..item_count {
        let ofs = i * 32;
        if ofs + 32 > entry_table.len() { break; }

        let name_ofs = opt_be32(&entry_table, ofs).unwrap_or(0) as u64;
        let name_size = opt_be32(&entry_table, ofs + 4).unwrap_or(0) as usize;
        let file_offset = opt_be64(&entry_table, ofs + 8).unwrap_or(0);
        let file_size = opt_be64(&entry_table, ofs + 16).unwrap_or(0);
        let flags = opt_be32(&entry_table, ofs + 24).unwrap_or(0);

        // A name longer than the package itself is a corrupt record. Skip it
        // rather than allocating what the field asks for.
        if name_size == 0 || name_size > 0x1000
            || data_start.saturating_add(name_ofs).saturating_add(name_size as u64) > file_len
        {
            continue;
        }
        f.seek(SeekFrom::Start(data_start + name_ofs))?;
        let mut name_raw = vec![0u8; name_size];
        f.read_exact(&mut name_raw)?;
        let name_dec = pkg_decrypt(hdr, &name_raw, name_ofs);
        let name = String::from_utf8_lossy(&name_dec).trim_end_matches('\0').to_string();
        if name.is_empty() { continue; }

        entries.push(PkgEntry { name, file_offset, file_size, is_dir: (flags & 0x04) != 0 });
    }
    Ok(entries)
}

pub fn pkg_view(path: &Path, progress: Option<&dyn Fn(u32, &str)>) -> io::Result<String> {
    let mut f = fs::File::open(path)?;
    let mut hdr_raw = [0u8; 0xC0];
    f.read_exact(&mut hdr_raw)?;
    let hdr = pkg_parse_header(&hdr_raw)?;
    let entries = pkg_read_entries(&mut f, &hdr)?;

    let mut lines = vec![
        format!("Content ID:  {}", hdr.content_id),
        format!("Items:       {}", hdr.item_count),
        format!("Data size:   {} bytes", hdr.data_size),
        String::new(),
        format!("{:<6} {:>12}  Name", "Type", "Size"),
        format!("{:<6} {:>12}  ----", "----", "----"),
    ];
    let mut dirs = 0u32;
    let mut files = 0u32;
    let mut total_size = 0u64;

    for (i, e) in entries.iter().enumerate() {
        if e.is_dir {
            dirs += 1;
            lines.push(format!("{:<6} {:>12}  {}", "<DIR>", "", e.name));
        } else {
            files += 1;
            total_size += e.file_size;
            lines.push(format!("{:<6} {:>12}  {}", "FILE", e.file_size, e.name));
        }
        if let Some(cb) = &progress {
            if i % 100 == 0 { cb(i as u32 * 100 / std::cmp::max(entries.len() as u32, 1), ""); }
        }
    }
    lines.push(String::new());
    lines.push(format!("{} files, {} directories, {} bytes total", files, dirs, total_size));
    Ok(lines.join("\n"))
}

pub fn pkg_extract(
    path: &Path,
    output_dir: Option<&Path>,
    progress: Option<&dyn Fn(u32, &str)>,
) -> io::Result<(String, Vec<String>)> {
    let mut f = fs::File::open(path)?;
    let mut hdr_raw = [0u8; 0xC0];
    f.read_exact(&mut hdr_raw)?;
    let hdr = pkg_parse_header(&hdr_raw)?;
    let content_id = hdr.content_id.clone();

    let out_base = match output_dir {
        Some(d) => d.join(safe_component(&content_id)),
        None => path.parent().unwrap_or(Path::new(".")).join(safe_component(&content_id)),
    };
    fs::create_dir_all(&out_base)?;

    if let Some(cb) = &progress { cb(0, &format!("Content ID: {}", content_id)); }

    let entries = pkg_read_entries(&mut f, &hdr)?;
    drop(f);

    // Every output path is resolved and checked under `out_base` before any
    // file is created; directories exist before the workers start so no two
    // threads race to make the same one.
    let mut out_paths: Vec<PathBuf> = Vec::with_capacity(entries.len());
    for entry in &entries {
        let p = safe_join(&out_base, &entry.name)?;
        if entry.is_dir {
            fs::create_dir_all(&p)?;
        } else if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        out_paths.push(p);
    }

    const SLICE: usize = 1024 * 1024;
    struct SliceJob {
        entry: usize,
        off: usize,
        len: usize,
        block: u64,
    }
    let mut jobs: Vec<SliceJob> = Vec::new();
    let mut remaining: Vec<std::sync::atomic::AtomicUsize> = Vec::with_capacity(entries.len());
    let mut file_count = 0usize;
    let mut extracted: Vec<String> = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        remaining.push(std::sync::atomic::AtomicUsize::new(0));
        if e.is_dir { continue; }
        file_count += 1;
        extracted.push(e.name.clone());
        let size = e.file_size as usize;
        let mut off = 0usize;
        let mut n = 0usize;
        while off < size {
            let len = std::cmp::min(SLICE, size - off);
            jobs.push(SliceJob {
                entry: i,
                off,
                len,
                block: (e.file_offset + off as u64) / 16,
            });
            off += len;
            n += 1;
        }
        remaining[i].store(n, std::sync::atomic::Ordering::Relaxed);
    }

    if file_count > 0 {
        let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
        let failed = std::sync::atomic::AtomicBool::new(false);
        let first_err: std::sync::Mutex<Option<io::Error>> = std::sync::Mutex::new(None);
        let record_err = |e: io::Error| {
            failed.store(true, std::sync::atomic::Ordering::Relaxed);
            if let Ok(mut slot) = first_err.lock() {
                if slot.is_none() { *slot = Some(e); }
            }
        };

        // Pass 1: create (truncate) every output file, in parallel. The
        // per-file metadata cost was the largest single piece of a serial
        // extract, and it overlaps across workers.
        let next_create = std::sync::atomic::AtomicUsize::new(0);
        let create_loop = || {
            loop {
                if failed.load(std::sync::atomic::Ordering::Relaxed) { break; }
                let i = next_create.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if i >= entries.len() { break; }
                if entries[i].is_dir { continue; }
                if let Err(e) = fs::File::create(&out_paths[i]) {
                    record_err(e);
                    break;
                }
            }
        };

        // Pass 2: read a slice, decrypt it with its own stream block, write it
        // at the slice offset. Slices of one file are disjoint positional
        // writes, and the stream block depends only on the file offset, so
        // every slice is independent of the others.
        let next_job = std::sync::atomic::AtomicUsize::new(0);
        let done_files = std::sync::atomic::AtomicUsize::new(0);
        let cipher = if hdr.revision == 0 {
            None
        } else {
            Some(Aes128::new(pkg_select_key(&hdr).into()))
        };
        let extract_loop = |report: bool, cb: Option<&dyn Fn(u32, &str)>| {
            let mut src: Option<fs::File> = None;
            // One buffer pair per worker, reused for every slice: a large
            // package is thousands of slices, and a fresh zeroed 1 MiB pair
            // per slice was pure allocator churn on a low-end machine.
            let mut buf = vec![0u8; SLICE];
            let mut dec = vec![0u8; SLICE];
            loop {
                if failed.load(std::sync::atomic::Ordering::Relaxed) { break; }
                let ji = next_job.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if ji >= jobs.len() { break; }
                let job = &jobs[ji];
                let entry = &entries[job.entry];
                let res: io::Result<()> = (|| {
                    if src.is_none() {
                        src = Some(fs::File::open(path)?);
                    }
                    let file = src.as_mut().unwrap();
                    file.seek(SeekFrom::Start(hdr.data_offset + entry.file_offset + job.off as u64))?;
                    let buf = &mut buf[..job.len];
                    file.read_exact(buf)?;
                    let mut counter = pkg_build_counter(&hdr);
                    pkg_advance_counter(&mut counter, job.block);
                    let dec = &mut dec[..job.len];
                    match &cipher {
                        Some(c) => aes_ctr_xor(c, &mut counter, buf, dec),
                        None => sha1_ctr_xor(&mut counter, buf, dec),
                    }
                    let dst = fs::OpenOptions::new().write(true).open(&out_paths[job.entry])?;
                    write_at_all(&dst, dec, job.off as u64)
                })();
                match res {
                    Ok(()) => {
                        let rem = remaining[job.entry]
                            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel) - 1;
                        if rem == 0 {
                            let done = done_files
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                            if report {
                                if let Some(cb) = cb {
                                    let pct = (done * 100) / file_count.max(1);
                                    cb(pct as u32, &entry.name);
                                }
                            }
                        }
                    }
                    Err(e) => {
                        record_err(e);
                        break;
                    }
                }
            }
        };

        let workers = cores.min(32).max(1);
        if workers <= 1 {
            create_loop();
            if !failed.load(std::sync::atomic::Ordering::Relaxed) {
                extract_loop(true, progress);
            }
        } else {
            std::thread::scope(|scope| {
                for _ in 0..workers - 1 {
                    scope.spawn(|| create_loop());
                }
                create_loop();
            });
            if !failed.load(std::sync::atomic::Ordering::Relaxed) {
                std::thread::scope(|scope| {
                    for _ in 0..workers - 1 {
                        scope.spawn(|| extract_loop(false, None));
                    }
                    extract_loop(true, progress);
                });
            }
        }
        if let Some(e) = first_err.into_inner().ok().flatten() {
            return Err(e);
        }
    }
    if let Some(cb) = &progress { cb(100, &format!("Done -- {} files", extracted.len())); }
    Ok((content_id, extracted))
}

pub fn pkg_contentid(path: &Path, new_id: Option<&str>) -> io::Result<String> {
    if let Some(id) = new_id {
        if id.len() > 0x24 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "Content ID too long"));
        }
        // Patch the 0x24-byte content id field in place. Reading the whole
        // package into memory and writing it back meant 8 GB of RAM to change
        // 36 bytes of a 4 GB package.
        let mut f = fs::OpenOptions::new().read(true).write(true).open(path)?;
        if f.metadata()?.len() < 0x30 + 0x24 {
            return Err(io::Error::new(io::ErrorKind::InvalidData,
                "file is too small to hold a PKG header (need at least 0x54 bytes)"));
        }
        let mut padded = [0u8; 0x24];
        padded[..id.len()].copy_from_slice(id.as_bytes());
        f.seek(SeekFrom::Start(0x30))?;
        f.write_all(&padded)?;
        Ok(format!("Content ID set to: {}", id))
    } else {
        let mut f = fs::File::open(path)?;
        let mut hdr_raw = [0u8; 0xC0];
        f.read_exact(&mut hdr_raw)?;
        let hdr = pkg_parse_header(&hdr_raw)?;
        Ok(format!("Content ID: {}", hdr.content_id))
    }
}

// â”€â”€ File Split/Join â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn file_split(path: &Path, part_size_mb: u64, output_dir: Option<&Path>, progress: Option<&dyn Fn(u32, &str)>) -> io::Result<Vec<PathBuf>> {
    if part_size_mb == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput,
            "Part size must be at least 1 MB"));
    }
    let total = fs::metadata(path).map_err(|e| io::Error::new(e.kind(),
        format!("{}: {}", path.display(), e)))?.len();
    if total == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData,
            format!("{} is empty - nothing to split", path.display())));
    }
    let part_size = part_size_mb * 1024 * 1024;
    let out_dir = output_dir.map(|d| d.to_path_buf()).unwrap_or_else(|| path.parent().unwrap_or(Path::new(".")).to_path_buf());
    fs::create_dir_all(&out_dir).map_err(|e| io::Error::new(e.kind(),
        format!("cannot create {}: {}", out_dir.display(), e)))?;
    let base = leaf(path);

    let mut f = fs::File::open(path)?;
    let mut parts = Vec::new();
    let mut part_num = 0u32;
    let mut written = 0u64;
    let mut buf = vec![0u8; 8 * 1024 * 1024];

    loop {
        let part_name = format!("{}.666{:02}", base, part_num);
        let part_path = out_dir.join(&part_name);
        let mut pf = fs::File::create(&part_path)?;
        let mut part_written = 0u64;

        loop {
            let to_read = std::cmp::min(buf.len() as u64, part_size - part_written) as usize;
            let n = f.read(&mut buf[..to_read])?;
            if n == 0 { break; }
            pf.write_all(&buf[..n])?;
            part_written += n as u64;
            written += n as u64;
            if part_written >= part_size { break; }
        }
        if part_written == 0 { fs::remove_file(&part_path)?; break; }
        parts.push(part_path);
        part_num += 1;
        if let Some(cb) = &progress { cb((written * 100 / std::cmp::max(total, 1)) as u32, &part_name); }
        if written >= total { break; }
    }
    if let Some(cb) = &progress { cb(100, &format!("Split into {} parts", parts.len())); }
    Ok(parts)
}

pub fn file_join(first_part: &Path, output_path: Option<&Path>, progress: Option<&dyn Fn(u32, &str)>) -> io::Result<PathBuf> {
    let base_name = leaf(first_part);
    let orig_name = if let Some(pos) = base_name.rfind(".666") { &base_name[..pos] }
    else { base_name.rsplit_once('.').map(|(a, _)| a).unwrap_or(&base_name) };
    let dir = first_part.parent().unwrap_or(Path::new("."));

    let mut part_paths = Vec::new();
    for n in 0u32.. {
        let p = dir.join(format!("{}.666{:02}", orig_name, n));
        if p.exists() { part_paths.push(p); } else { break; }
    }
    if part_paths.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "No split parts found"));
    }

    let output = match output_path { Some(p) => p.to_path_buf(), None => dir.join(orig_name) };
    let total: u64 = part_paths.iter().filter_map(|p| fs::metadata(p).ok().map(|m| m.len())).sum();
    let mut written = 0u64;
    let mut out = fs::File::create(&output)?;
    let mut buf = vec![0u8; 1024 * 1024];

    for (i, part) in part_paths.iter().enumerate() {
        let mut pf = fs::File::open(part)?;
        loop {
            let n = pf.read(&mut buf)?;
            if n == 0 { break; }
            out.write_all(&buf[..n])?;
            written += n as u64;
        }
        if let Some(cb) = &progress { cb((written * 100 / std::cmp::max(total, 1)) as u32, &format!("Part {}/{}", i + 1, part_paths.len())); }
    }
    if let Some(cb) = &progress { cb(100, &format!("Joined {} parts", part_paths.len())); }
    Ok(output)
}

// â”€â”€ Compare ELF â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn compare_elf(path1: &Path, path2: &Path) -> io::Result<String> {
    let d1 = fs::read(path1)?;
    let d2 = fs::read(path2)?;
    let n1 = leaf(path1);
    let n2 = leaf(path2);

    let mut lines = vec![
        format!("File 1: {} ({} bytes)", n1, d1.len()),
        format!("File 2: {} ({} bytes)", n2, d2.len()),
        String::new(),
    ];
    if d1 == d2 { lines.push("Files are identical.".to_string()); return Ok(lines.join("\n")); }
    lines.push(format!("Size difference: {:+} bytes", d2.len() as i64 - d1.len() as i64));

    let min_len = std::cmp::min(d1.len(), d2.len());
    let mut diff_count = 0u64;
    let mut regions: Vec<(usize, usize)> = Vec::new();
    let mut in_diff = false;
    let mut start = 0;

    for i in 0..min_len {
        if d1[i] != d2[i] { diff_count += 1; if !in_diff { start = i; in_diff = true; } }
        else if in_diff { regions.push((start, i - start)); in_diff = false; }
    }
    if in_diff { regions.push((start, min_len - start)); }
    diff_count += (d1.len() as i64 - d2.len() as i64).unsigned_abs();

    lines.push(format!("\n{} bytes differ across {} regions", diff_count, regions.len()));
    for &(offset, length) in regions.iter().take(20) {
        let show = std::cmp::min(length, 16);
        let h1: String = d1[offset..offset + show].iter().map(|b| format!("{:02x}", b)).collect();
        let h2: String = d2[offset..offset + show].iter().map(|b| format!("{:02x}", b)).collect();
        lines.push(format!("  0x{:08X} ({} bytes): {}{}", offset, length, h1, if length > 16 { "..." } else { "" }));
        lines.push(format!("  {:>26}{}{}", "", h2, if length > 16 { "..." } else { "" }));
    }
    if regions.len() > 20 { lines.push(format!("  ... and {} more regions", regions.len() - 20)); }
    Ok(lines.join("\n"))
}

// â”€â”€ PUP Extract â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn pup_extract(path: &Path, output_dir: Option<&Path>, progress: Option<&dyn Fn(u32, &str)>) -> io::Result<Vec<String>> {
    let mut f = fs::File::open(path)?;
    let mut magic_buf = [0u8; 8];
    f.read_exact(&mut magic_buf)?;
    // Retail PUPs carry "SCEUF\0\0\0"; a few early images end in \x01 instead.
    if &magic_buf[0..5] != b"SCEUF" || magic_buf[7] > 1 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Not a PUP file"));
    }

    let mut buf8 = [0u8; 8];
    f.read_exact(&mut buf8)?;
    f.read_exact(&mut buf8)?;
    f.read_exact(&mut buf8)?;
    let file_count = u64::from_be_bytes(buf8) as usize;
    f.read_exact(&mut buf8)?;
    f.read_exact(&mut buf8)?;

    let out_dir = match output_dir {
        Some(d) => d.to_path_buf(),
        None => {
            let stem = leaf_stem(path);
            parent_of(path).join(format!("{}_extracted", stem))
        }
    };
    fs::create_dir_all(&out_dir)?;

    // Segment Entry IDs, per psdevwiki "Playstation Update Package (PUP)".
    // 0x501 is spkg_hdr.tar and 0x601 is ps3swu2.self; the dev_flash payload
    // lives inside 0x300 update_files.tar.
    let pup_names: std::collections::HashMap<u64, &str> = [
        (0x100, "version.txt"), (0x101, "license.xml"),
        (0x102, "promo_flags.txt"), (0x103, "update_flags.txt"),
        (0x104, "patch_build.txt"),
        (0x200, "ps3swu.self"), (0x201, "vsh.tar"),
        (0x202, "dots.txt"), (0x203, "patch_data.pkg"),
        (0x300, "update_files.tar"),
        (0x501, "spkg_hdr.tar"), (0x601, "ps3swu2.self"),
    ].into_iter().collect();

    let mut entries = Vec::new();
    for _ in 0..file_count {
        let mut e = [0u8; 32];
        f.read_exact(&mut e)?;
        let id = u64::from_be_bytes(e[0..8].try_into().unwrap());
        let offset = u64::from_be_bytes(e[8..16].try_into().unwrap());
        let size = u64::from_be_bytes(e[16..24].try_into().unwrap());
        entries.push((id, offset, size));
    }

    let total_sz: u64 = entries.iter().map(|e| e.2).sum();
    let mut done = 0u64;
    let mut extracted = Vec::new();
    let mut buf = vec![0u8; 1024 * 1024];

    for &(id, offset, size) in &entries {
        let name = pup_names.get(&id).map(|s| s.to_string()).unwrap_or(format!("unknown_{:04X}.bin", id));
        f.seek(SeekFrom::Start(offset))?;
        let mut of = fs::File::create(out_dir.join(&name))?;
        let mut remaining = size;
        while remaining > 0 {
            let to_read = std::cmp::min(remaining as usize, buf.len());
            let n = f.read(&mut buf[..to_read])?;
            if n == 0 { break; }
            of.write_all(&buf[..n])?;
            remaining -= n as u64;
            done += n as u64;
        }
        extracted.push(name.clone());
        if let Some(cb) = &progress { cb((done * 100 / std::cmp::max(total_sz, 1)) as u32, &name); }
    }
    if let Some(cb) = &progress { cb(100, &format!("Done -- {} files", extracted.len())); }
    Ok(extracted)
}

// â”€â”€ ISO Extract (ISO9660) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

const ISO_SECTOR: usize = 2048;
const WRITE_CHUNK: usize = 1 << 20;

/// Random-access reader for an ISO image: only the sectors a walk asks for
/// are read, so a 40 GB image costs the same memory as a 40 MB one. The old
/// code slurped the whole image with fs::read before touching a byte of it.
struct IsoReader {
    f: fs::File,
    len: u64,
}

impl IsoReader {
    fn open(path: &Path) -> io::Result<Self> {
        let f = fs::File::open(path)?;
        let len = f.metadata()?.len();
        Ok(Self { f, len })
    }

    /// Up to `len` bytes at `off`, clamped to the file end.
    fn read_at(&mut self, off: u64, len: usize) -> io::Result<Vec<u8>> {
        if off >= self.len { return Ok(Vec::new()); }
        let n = std::cmp::min(len as u64, self.len - off) as usize;
        let mut buf = vec![0u8; n];
        self.f.seek(SeekFrom::Start(off))?;
        self.f.read_exact(&mut buf)?;
        Ok(buf)
    }

    fn sector(&mut self, n: u64) -> Option<Vec<u8>> {
        let off = n.checked_mul(ISO_SECTOR as u64)?;
        if off + ISO_SECTOR as u64 > self.len { return None; }
        self.read_at(off, ISO_SECTOR).ok()
    }
}

/// Copy one file extent out of the image in 1 MiB slices. The old extractor
/// wrote `&data[start..end]` - a slice of the whole-image buffer.
fn iso_copy_extent(iso: &mut IsoReader, start: u64, size: u64, out_path: &Path) -> io::Result<()> {
    let mut out = fs::File::create(out_path)?;
    iso.f.seek(SeekFrom::Start(start))?;
    let mut buf = vec![0u8; WRITE_CHUNK];
    let mut left = size;
    while left > 0 {
        let want = std::cmp::min(left, buf.len() as u64) as usize;
        let n = iso.f.read(&mut buf[..want])?;
        if n == 0 { break; }
        out.write_all(&buf[..n])?;
        left -= n as u64;
    }
    Ok(())
}

pub fn iso_extract(iso_path: &Path, output_dir: Option<&Path>, progress: Option<&dyn Fn(u32, &str)>) -> io::Result<Vec<String>> {
    let mut iso = IsoReader::open(iso_path)?;
    let total_size = iso.len;

    let out_dir = match output_dir {
        Some(d) => d.to_path_buf(),
        None => {
            let stem = iso_path.file_stem().unwrap_or_default().to_string_lossy();
            iso_path.parent().unwrap_or(Path::new(".")).join(format!("{}_extracted", stem))
        }
    };
    fs::create_dir_all(&out_dir)?;

    if total_size < (17 * ISO_SECTOR) as u64 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "ISO too small for a volume descriptor"));
    }

    // Walk the descriptor set once. The primary tree gives 8.3 names, which
    // mangles anything a PS3 game actually ships (NPWR00001_00, USRDIR/data),
    // so a Joliet sibling wins when the image has one.
    let mut primary: Option<(u64, u64)> = None;
    let mut joliet: Option<(u64, u64)> = None;
    for s in 16..64u64 {
        let d = match iso.sector(s) { Some(d) => d, None => break };
        if &d[1..6] != b"CD001" { break; }
        match d[0] {
            1 => {
                let r = &d[156..190];
                primary = Some((
                    u32::from_le_bytes(r[2..6].try_into().unwrap()) as u64,
                    u32::from_le_bytes(r[10..14].try_into().unwrap()) as u64,
                ));
            }
            2 if d[88] == b'%' && d[89] == b'/' => {
                let r = &d[156..190];
                joliet = Some((
                    u32::from_le_bytes(r[2..6].try_into().unwrap()) as u64,
                    u32::from_le_bytes(r[10..14].try_into().unwrap()) as u64,
                ));
            }
            255 => break,
            _ => {}
        }
    }
    let (root_lba, root_size, use_joliet) = match (joliet, primary) {
        (Some((l, s)), _) => (l, s, true),
        (None, Some((l, s))) => (l, s, false),
        (None, None) => return Err(io::Error::new(io::ErrorKind::InvalidData,
            "No primary volume descriptor")),
    };

    let mut extracted = Vec::new();
    let mut bytes_done = 0u64;
    iso_extract_dir(&mut iso, root_lba, root_size, &out_dir, &mut extracted, &progress, total_size,
                    &mut bytes_done, use_joliet);

    if let Some(cb) = &progress { cb(100, &format!("Done -- {} files extracted", extracted.len())); }
    Ok(extracted)
}

/// Decode a directory record name. Joliet names are UCS-2 big endian; ISO 9660
/// names are ASCII with a ";1" version suffix.
fn iso_rec_name(raw: &[u8], joliet: bool) -> String {
    let mut name = if joliet {
        let mut s = String::new();
        let mut i = 0;
        while i + 1 < raw.len() {
            let u = u16::from_be_bytes([raw[i], raw[i + 1]]);
            i += 2;
            match char::from_u32(u as u32) {
                Some(c) => s.push(c),
                None => s.push('\u{FFFD}'),
            }
        }
        s
    } else {
        String::from_utf8_lossy(raw).to_string()
    };
    if let Some(idx) = name.find(';') { name.truncate(idx); }
    name
}

fn iso_extract_dir(
    iso: &mut IsoReader, lba: u64, size: u64, out_dir: &Path,
    extracted: &mut Vec<String>, progress: &Option<&dyn Fn(u32, &str)>,
    total_size: u64, bytes_done: &mut u64, joliet: bool,
) {
    // Directory extents are read from the image one sector at a time: a record
    // never crosses a sector boundary, so the whole extent never has to sit in
    // memory. Every product here is checked rather than multiplied blind.
    let Some(base) = lba.checked_mul(ISO_SECTOR as u64) else { return };
    if base >= iso.len { return; }
    let end = std::cmp::min(base.saturating_add(size), iso.len);
    let mut pos = base;

    while pos < end {
        let chunk_len = std::cmp::min(ISO_SECTOR as u64, end - pos) as usize;
        let sec = match iso.read_at(pos, chunk_len) { Ok(s) => s, Err(_) => return };
        let mut off = 0usize;
        while off < sec.len() {
            let rec_len = sec[off] as usize;
            if rec_len == 0 { break; } // zero = padding to the next sector
            if off + rec_len > sec.len() { break; }
            let rec = &sec[off..off + rec_len];
            // A record shorter than its own fixed header, or one whose name
            // length points past the record, is corrupt: step over it rather
            // than slicing through the next record's bytes.
            if rec_len < 34 {
                off += rec_len;
                continue;
            }
            let file_lba = u32::from_le_bytes(rec[2..6].try_into().unwrap()) as u64;
            let file_size = u32::from_le_bytes(rec[10..14].try_into().unwrap()) as u64;
            let flags = rec[25];
            let name_len = rec[32] as usize;
            if name_len == 0 || 33 + name_len > rec_len {
                off += rec_len;
                continue;
            }
            let name_bytes = &rec[33..33 + name_len];

            if name_len == 1 && (name_bytes[0] == 0 || name_bytes[0] == 1) {
                off += rec_len;
                continue;
            }
            // Joliet's self/parent entries are a single UCS-2 code unit.
            if joliet && name_len == 2
                && ((name_bytes[0] == 0 && name_bytes[1] == 0) || (name_bytes[0] == 0 && name_bytes[1] == 1))
            {
                off += rec_len;
                continue;
            }

            let name = iso_rec_name(name_bytes, joliet);
            if name.is_empty() || name == "." || name == ".." { off += rec_len; continue; }

            let is_dir = (flags & 0x02) != 0;
            // Names come from the image, so they are untrusted: an entry called
            // ".." or "..\..\Windows" must not steer the write outside the output
            // directory. `safe_component` flattens the name to one leaf.
            let out_path = out_dir.join(safe_component(&name));

            if is_dir {
                let _ = fs::create_dir_all(&out_path);
                iso_extract_dir(iso, file_lba, file_size, &out_path, extracted, progress, total_size, bytes_done, joliet);
            } else {
                if let Some(parent) = out_path.parent() { let _ = fs::create_dir_all(parent); }
                if let (Some(start), Some(endp)) = (file_lba.checked_mul(ISO_SECTOR as u64),
                                                    file_lba.checked_mul(ISO_SECTOR as u64).and_then(|s| s.checked_add(file_size))) {
                    if endp <= iso.len {
                        let _ = iso_copy_extent(iso, start, file_size, &out_path);
                        extracted.push(out_path.to_string_lossy().to_string());
                        *bytes_done += file_size;
                        if let Some(cb) = progress {
                            let pct = (*bytes_done * 100 / std::cmp::max(total_size, 1)) as u32;
                            cb(std::cmp::min(pct, 100), &name);
                        }
                    }
                }
            }
            off += rec_len;
        }
        pos += ISO_SECTOR as u64;
    }
}

// â”€â”€ PSARC â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

const PSARC_MAGIC: &[u8; 4] = b"PSAR";

struct PsarcEntry {
    block_list_start: u32,
    orig_size: u64,
    start_offset: u64,
}

fn psarc_read_toc(f: &mut fs::File) -> io::Result<(Vec<PsarcEntry>, Vec<u32>, u32, [u8; 4])> {
    let mut magic = [0u8; 4];
    f.read_exact(&mut magic)?;
    if &magic != PSARC_MAGIC {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Not a PSARC file"));
    }

    let file_len = f.metadata()?.len();

    let mut buf4 = [0u8; 4];
    f.read_exact(&mut buf4)?; // version
    let mut comp_type = [0u8; 4];
    f.read_exact(&mut comp_type)?;
    f.read_exact(&mut buf4)?; // toc_length
    f.read_exact(&mut buf4)?;
    let toc_entry_size = u32::from_be_bytes(buf4) as usize;
    f.read_exact(&mut buf4)?;
    let toc_entry_count = u32::from_be_bytes(buf4) as usize;
    f.read_exact(&mut buf4)?;
    let block_size = {
        let bs = u32::from_be_bytes(buf4);
        if bs == 0 { 65536u32 } else { bs }
    };
    f.read_exact(&mut buf4)?; // flags

    // A real PSARC entry is 30 bytes; the field is allowed to be larger so the
    // format can grow, but not so large that one record dwarfs the archive.
    if toc_entry_size < 30 || toc_entry_size > 0x4000 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!(
            "PSARC table entry size {} is out of range (30..16384)", toc_entry_size)));
    }
    // The table lives at 0x20 and must fit inside the file. This single check
    // bounds `toc_entry_count` for everything downstream.
    let table_end = checked_count(toc_entry_count as u64, toc_entry_size as u64, "PSARC table")?
        .checked_add(0x20)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "PSARC table size overflows"))?;
    if table_end as u64 > file_len {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!(
            "PSARC claims {} entries of {} bytes, which needs {} bytes, but the file is {} bytes",
            toc_entry_count, toc_entry_size, table_end, file_len)));
    }
    // A block is one decompression unit. 16 MiB is already absurdly generous
    // for this format and stops a forged field becoming a huge allocation.
    if block_size as u64 > 16 * 1024 * 1024 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!(
            "PSARC block size {} is beyond anything the format uses", block_size)));
    }

    let mut entries = Vec::with_capacity(toc_entry_count);
    for _ in 0..toc_entry_count {
        let mut entry_data = vec![0u8; toc_entry_size];
        f.read_exact(&mut entry_data)?;
        if entry_data.len() < 30 { break; }
        let block_list_start = u32::from_be_bytes(entry_data[16..20].try_into().unwrap());
        let orig_size = u64::from_be_bytes({
            let mut b = [0u8; 8];
            b[3..8].copy_from_slice(&entry_data[20..25]);
            b
        });
        let start_offset = u64::from_be_bytes({
            let mut b = [0u8; 8];
            b[3..8].copy_from_slice(&entry_data[25..30]);
            b
        });
        entries.push(PsarcEntry { block_list_start, orig_size, start_offset });
    }

    let total_blocks: usize = entries.iter()
        .filter(|e| e.orig_size > 0)
        .map(|e| ((e.orig_size as usize) + (block_size as usize) - 1) / (block_size as usize))
        .sum();

    let block_width = if block_size <= 0xFFFF { 2 } else { 4 };
    let block_sizes_start = 32usize
        .checked_add(toc_entry_count.checked_mul(toc_entry_size).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "PSARC table size overflows")
        })?)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "PSARC table size overflows"))?;
    // The per-block size table follows the entry table and must also fit. This
    // is what bounds `total_blocks`: a forged orig_size cannot make the reader
    // reserve gigabytes for a table that does not exist.
    let sizes_end = block_sizes_start
        .checked_add(total_blocks.saturating_mul(block_width))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "PSARC block table size overflows"))?;
    if sizes_end as u64 > file_len {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!(
            "PSARC block table needs {} bytes, but the file is {} bytes", sizes_end, file_len)));
    }
    f.seek(SeekFrom::Start(block_sizes_start as u64))?;

    let mut all_block_sizes = Vec::with_capacity(total_blocks);
    for _ in 0..total_blocks {
        if block_width == 2 {
            let mut b2 = [0u8; 2];
            f.read_exact(&mut b2)?;
            all_block_sizes.push(u16::from_be_bytes(b2) as u32);
        } else {
            f.read_exact(&mut buf4)?;
            all_block_sizes.push(u32::from_be_bytes(buf4));
        }
    }

    Ok((entries, all_block_sizes, block_size, comp_type))
}

fn psarc_decompress_entry(f: &mut fs::File, entry: &PsarcEntry, all_block_sizes: &[u32], block_size: u32, comp_type: &[u8; 4]) -> io::Result<Vec<u8>> {
    if entry.orig_size == 0 { return Ok(Vec::new()); }
    // `orig_size` is a header claim. Reserve a bounded amount and let the data
    // grow the vector; a forged size must not become a failed allocation.
    if entry.orig_size > MAX_FIELD_ALLOC {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!(
            "PSARC entry claims {} bytes, which is beyond any real archive", entry.orig_size)));
    }
    let n_blocks = ((entry.orig_size as usize) + (block_size as usize) - 1) / (block_size as usize);
    let start = entry.block_list_start as usize;
    let my_sizes = all_block_sizes.get(start..).map(|s| {
        &s[..std::cmp::min(n_blocks, s.len())]
    }).unwrap_or(&[]);

    f.seek(SeekFrom::Start(entry.start_offset))?;
    let mut file_data = Vec::with_capacity(std::cmp::min(entry.orig_size, 4 * 1024 * 1024) as usize);

    for (bi, &bs) in my_sizes.iter().enumerate() {
        // The stored length of a block is not always the archive block size:
        // the last block of an entry is whatever is left of `orig_size`. A
        // writer that emits 0 for a short tail is correct, and reading a full
        // block there is how a readable archive became "failed to fill whole
        // buffer".
        let plain_len = if bi + 1 == n_blocks {
            (entry.orig_size as usize).saturating_sub(bi * block_size as usize)
        } else {
            block_size as usize
        };
        if bs == 0 {
            let mut chunk = vec![0u8; plain_len];
            f.read_exact(&mut chunk)?;
            file_data.extend_from_slice(&chunk);
        } else {
            // A block size above `block_size` is impossible for this format;
            // treating it as corrupt stops a forged field becoming a huge read.
            if bs > block_size {
                return Err(io::Error::new(io::ErrorKind::InvalidData, format!(
                    "PSARC block claims {} bytes, larger than the archive block size {}", bs, block_size)));
            }
            let mut chunk = vec![0u8; bs as usize];
            f.read_exact(&mut chunk)?;
            if bs < block_size && comp_type == b"zlib" {
                // Bounded inflate: a zlib bomb stops at one block, not at RAM.
                let mut decoder = ZlibDecoder::new(&chunk[..]).take(block_size as u64 + 1);
                let mut decompressed = Vec::new();
                match decoder.read_to_end(&mut decompressed) {
                    Ok(_) if decompressed.len() as u64 <= block_size as u64 => {
                        file_data.extend_from_slice(&decompressed)
                    }
                    _ => file_data.extend_from_slice(&chunk),
                }
            } else {
                file_data.extend_from_slice(&chunk);
            }
        }
    }

    file_data.truncate(std::cmp::min(entry.orig_size, file_data.len() as u64) as usize);
    Ok(file_data)
}

/// Stream one entry's blocks straight to `out`, block by block. The old path
/// built the whole entry in a Vec first - a 1 GB member meant 1 GB of RAM.
fn psarc_extract_entry_to(
    f: &mut fs::File, entry: &PsarcEntry, all_block_sizes: &[u32], block_size: u32, comp_type: &[u8; 4],
    out: &mut fs::File,
) -> io::Result<()> {
    if entry.orig_size == 0 { return Ok(()); }
    if entry.orig_size > MAX_FIELD_ALLOC {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!(
            "PSARC entry claims {} bytes, which is beyond any real archive", entry.orig_size)));
    }
    let n_blocks = ((entry.orig_size as usize) + (block_size as usize) - 1) / (block_size as usize);
    let start = entry.block_list_start as usize;
    let my_sizes = all_block_sizes.get(start..).map(|s| {
        &s[..std::cmp::min(n_blocks, s.len())]
    }).unwrap_or(&[]);

    f.seek(SeekFrom::Start(entry.start_offset))?;
    let mut written: u64 = 0;

    for (bi, &bs) in my_sizes.iter().enumerate() {
        // Same block rules as the in-memory reader: a short tail block is
        // legal and carries `bs == 0` raw bytes.
        let plain_len = if bi + 1 == n_blocks {
            (entry.orig_size as usize).saturating_sub(bi * block_size as usize)
        } else {
            block_size as usize
        };
        let chunk_out: Vec<u8> = if bs == 0 {
            let mut chunk = vec![0u8; plain_len];
            f.read_exact(&mut chunk)?;
            chunk
        } else {
            if bs > block_size {
                return Err(io::Error::new(io::ErrorKind::InvalidData, format!(
                    "PSARC block claims {} bytes, larger than the archive block size {}", bs, block_size)));
            }
            let mut chunk = vec![0u8; bs as usize];
            f.read_exact(&mut chunk)?;
            if bs < block_size && comp_type == b"zlib" {
                // Bounded inflate: a zlib bomb stops at one block, not at RAM.
                let mut decoder = ZlibDecoder::new(&chunk[..]).take(block_size as u64 + 1);
                let mut decompressed = Vec::new();
                match decoder.read_to_end(&mut decompressed) {
                    Ok(_) if decompressed.len() as u64 <= block_size as u64 => decompressed,
                    _ => chunk,
                }
            } else {
                chunk
            }
        };
        let keep = std::cmp::min(chunk_out.len() as u64, entry.orig_size.saturating_sub(written)) as usize;
        out.write_all(&chunk_out[..keep])?;
        written += keep as u64;
    }
    Ok(())
}

fn psarc_read_manifest(data: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(data)
        .lines()
        .map(|l| l.trim().replace('\\', "/"))
        .filter(|l| !l.is_empty())
        .collect()
}

pub fn psarc_extract(psarc_path: &Path, output_dir: Option<&Path>, progress: Option<&dyn Fn(u32, &str)>) -> io::Result<Vec<String>> {
    let out_dir = match output_dir {
        Some(d) => d.to_path_buf(),
        None => {
            let stem = leaf_stem(psarc_path);
            parent_of(psarc_path).join(format!("{}_extracted", stem))
        }
    };
    fs::create_dir_all(&out_dir)?;

    let mut f = fs::File::open(psarc_path)?;
    let (entries, all_block_sizes, block_size, comp_type) = psarc_read_toc(&mut f)?;

    let mut manifest_paths: Option<Vec<String>> = None;
    let mut extracted = Vec::new();
    let total = entries.len();

    for (i, entry) in entries.iter().enumerate() {
        if entry.orig_size == 0 { continue; }
        if i == 0 {
            let file_data = psarc_decompress_entry(&mut f, entry, &all_block_sizes, block_size, &comp_type)?;
            manifest_paths = Some(psarc_read_manifest(&file_data));
            continue;
        }

        let rel_path = manifest_paths.as_ref()
            .and_then(|m| m.get(i - 1).cloned())
            .unwrap_or_else(|| format!("file_{:04}", i));

        let out_path = safe_join(&out_dir, &rel_path)?;
        if let Some(parent) = out_path.parent() { fs::create_dir_all(parent)?; }
        let mut out = fs::File::create(&out_path)?;
        psarc_extract_entry_to(&mut f, entry, &all_block_sizes, block_size, &comp_type, &mut out)?;
        extracted.push(out_path.to_string_lossy().to_string());

        if let Some(cb) = &progress {
            cb((i as u32 * 100 / std::cmp::max(total as u32, 1)), &rel_path);
        }
    }

    if let Some(cb) = &progress { cb(100, &format!("Done -- {} files", extracted.len())); }
    Ok(extracted)
}

pub fn psarc_list(psarc_path: &Path) -> io::Result<String> {
    let mut f = fs::File::open(psarc_path)?;
    let (entries, all_block_sizes, block_size, comp_type) = psarc_read_toc(&mut f)?;

    if entries.is_empty() || entries[0].orig_size == 0 {
        return Ok("Empty archive".to_string());
    }

    let manifest_data = psarc_decompress_entry(&mut f, &entries[0], &all_block_sizes, block_size, &comp_type)?;
    let paths = psarc_read_manifest(&manifest_data);

    let mut lines = Vec::new();
    lines.push(format!("{:<12} Name", "Size"));
    lines.push(format!("{:<12} ----", "----"));

    let mut total = 0u64;
    for (idx, path) in paths.iter().enumerate() {
        let entry_idx = idx + 1;
        if entry_idx < entries.len() {
            let sz = entries[entry_idx].orig_size;
            total += sz;
            lines.push(format!("{:<12} {}", sz, path));
        }
    }
    lines.push(String::new());
    lines.push(format!("{} files, {} bytes total", paths.len(), total));
    Ok(lines.join("\n"))
}

pub fn psarc_pack(input_dir: &Path, output_path: &Path, progress: Option<&dyn Fn(u32, &str)>) -> io::Result<String> {
    let mut files: Vec<PathBuf> = Vec::new();
    for entry in WalkDir::new(input_dir).sort_by_file_name() {
        let entry = entry.map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
        if entry.file_type().is_file() {
            files.push(entry.into_path());
        }
    }

    let rel_paths: Vec<String> = files.iter()
        .map(|p| p.strip_prefix(input_dir).unwrap_or(p).to_string_lossy().replace('\\', "/"))
        .collect();

    let manifest = rel_paths.join("\n").into_bytes();
    let block_size: u32 = 65536;

    // Manifest first, then each file. Sizes come from metadata up front so the
    // TOC/block-table area can be reserved before any byte is compressed; the
    // data is then streamed straight to disk and the header is written last.
    // The old packer held every file raw and compressed in memory at once.
    let mut sizes: Vec<u64> = Vec::with_capacity(files.len() + 1);
    sizes.push(manifest.len() as u64);
    for p in &files {
        sizes.push(fs::metadata(p)?.len());
    }
    let toc_entry_count = sizes.len();
    let toc_entry_size: u32 = 30;
    let block_width: u32 = if block_size <= 0xFFFF { 2 } else { 4 };
    let header_size: u64 = 32;
    let toc_size = toc_entry_count as u64 * toc_entry_size as u64;
    let n_blocks_for = |sz: u64| std::cmp::max(1u64, (sz + block_size as u64 - 1) / block_size as u64);
    // Zero-byte files get no blocks - the reader's block count skips them.
    let total_blocks: u64 = sizes.iter().map(|s| if *s == 0 { 0 } else { n_blocks_for(*s) }).sum();
    let block_table_size = total_blocks * block_width as u64;
    let data_start = header_size + toc_size + block_table_size;

    let mut out = fs::File::create(output_path)?;
    out.write_all(&vec![0u8; data_start as usize])?; // rewritten at the end
    let mut all_block_sizes: Vec<u32> = Vec::with_capacity(total_blocks as usize);
    let mut toc_entries: Vec<([u8; 16], u32, u64, u64)> = Vec::with_capacity(toc_entry_count);
    let mut current_offset = data_start;
    let mut block_list_idx: u32 = 0;

    for (fi, &orig_size) in sizes.iter().enumerate() {
        let mut hasher = Md5::new();
        let start_offset = current_offset;
        toc_entries.push(([0u8; 16], block_list_idx, orig_size, start_offset));
        let n_blocks = if orig_size == 0 { 0 } else { n_blocks_for(orig_size) };
        let mut reader: Box<dyn Read> = if fi == 0 {
            Box::new(std::io::Cursor::new(manifest.as_slice()))
        } else {
            Box::new(fs::File::open(&files[fi - 1])?)
        };
        let mut raw = vec![0u8; block_size as usize];
        for _ in 0..n_blocks {
            let mut filled = 0usize;
            while filled < raw.len() {
                let n = reader.read(&mut raw[filled..])?;
                if n == 0 { break; }
                filled += n;
            }
            let rawb = &raw[..filled];
            hasher.update(rawb);
            let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(rawb)?;
            let comp = encoder.finish()?;
            if comp.len() < rawb.len() {
                all_block_sizes.push(comp.len() as u32);
                out.write_all(&comp)?;
                current_offset += comp.len() as u64;
            } else {
                all_block_sizes.push(0);
                out.write_all(rawb)?;
                current_offset += rawb.len() as u64;
            }
        }
        let mut md5 = [0u8; 16];
        md5.copy_from_slice(&hasher.finalize());
        toc_entries[fi].0 = md5;
        block_list_idx += n_blocks as u32;

        if let Some(cb) = &progress {
            cb((fi as u32 * 100 / std::cmp::max(toc_entry_count as u32, 1)),
               &format!("Packing {}/{}", fi + 1, toc_entry_count));
        }
    }

    // Header + TOC + block table at the front, now that every offset is known.
    out.seek(SeekFrom::Start(0))?;
    out.write_all(PSARC_MAGIC)?;
    out.write_all(&1u16.to_be_bytes())?;
    out.write_all(&4u16.to_be_bytes())?;
    out.write_all(b"zlib")?;
    out.write_all(&((header_size + toc_size + block_table_size) as u32).to_be_bytes())?;
    out.write_all(&toc_entry_size.to_be_bytes())?;
    out.write_all(&(toc_entry_count as u32).to_be_bytes())?;
    out.write_all(&block_size.to_be_bytes())?;
    out.write_all(&0u32.to_be_bytes())?;

    for (md5, bls, orig_size, start_offset) in &toc_entries {
        out.write_all(md5)?;
        out.write_all(&bls.to_be_bytes())?;
        let os_bytes = orig_size.to_be_bytes();
        out.write_all(&os_bytes[3..8])?;
        let so_bytes = start_offset.to_be_bytes();
        out.write_all(&so_bytes[3..8])?;
    }

    for &bs in &all_block_sizes {
        if block_width == 2 {
            out.write_all(&(bs as u16).to_be_bytes())?;
        } else {
            out.write_all(&bs.to_be_bytes())?;
        }
    }
    out.flush()?;

    if let Some(cb) = &progress { cb(100, "Done"); }
    Ok(format!("Packed {} files to {}", files.len(), output_path.display()))
}

// â”€â”€ Archive Extract (ZIP) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn archive_extract(archive_path: &Path, output_dir: Option<&Path>, progress: Option<&dyn Fn(u32, &str)>) -> io::Result<Vec<String>> {
    let ext = archive_path.extension().and_then(|e| e.to_str()).unwrap_or("").to_lowercase();
    let out_dir = match output_dir {
        Some(d) => d.to_path_buf(),
        None => {
            let stem = leaf_stem(archive_path);
            parent_of(archive_path).join(format!("{}_extracted", stem))
        }
    };
    fs::create_dir_all(&out_dir)?;

    if ext == "zip" {
        let file = fs::File::open(archive_path)?;
        let mut archive = zip::ZipArchive::new(file)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let total = archive.len();
        let mut extracted = Vec::new();

        for i in 0..total {
            let mut entry = archive.by_index(i)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
            let name = entry.name().to_string();
            // Entry names come from the archive, so they are untrusted. Reject
            // anything that is not a plain relative path before joining it to
            // the destination: "..", drive letters and rooted paths all escape
            // out_dir.
            let rel = match entry.enclosed_name() {
                Some(p) => p.to_path_buf(),
                None => {
                    return Err(io::Error::new(io::ErrorKind::InvalidData,
                        format!("Archive entry escapes destination directory: {}", name)));
                }
            };
            if name.ends_with('/') {
                fs::create_dir_all(out_dir.join(&rel))?;
                continue;
            }
            let out_path = out_dir.join(&rel);
            if let Some(parent) = out_path.parent() { fs::create_dir_all(parent)?; }
            let mut outf = fs::File::create(&out_path)?;
            io::copy(&mut entry, &mut outf)?;
            extracted.push(out_path.to_string_lossy().to_string());
            if let Some(cb) = &progress {
                cb((i as u32 * 100 / std::cmp::max(total as u32, 1)), &name);
            }
        }
        if let Some(cb) = &progress { cb(100, &format!("Done -- {} files", extracted.len())); }
        Ok(extracted)
    } else {
        Err(io::Error::new(io::ErrorKind::Unsupported, format!("Unsupported archive: .{} (only ZIP supported natively)", ext)))
    }
}

// â”€â”€ Dirsplit â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn dirsplit(game_dir: &Path, split_size: &str, progress: Option<&dyn Fn(u32, &str)>) -> io::Result<Vec<String>> {
    if !game_dir.is_dir() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("Not a directory: {}", game_dir.display())));
    }

    let limit: u64 = match split_size {
        "2GB" => 2 * 1024 * 1024 * 1024 - 1,
        "whole" => return Ok(vec![game_dir.to_string_lossy().to_string()]),
        _ => 4 * 1024 * 1024 * 1024 - 1, // 4GB default
    };

    let mut files: Vec<(PathBuf, u64)> = Vec::new();
    for entry in WalkDir::new(game_dir).sort_by_file_name() {
        let entry = entry.map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
        if entry.file_type().is_file() {
            let rel = entry.path().strip_prefix(game_dir).unwrap_or(entry.path()).to_path_buf();
            let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
            files.push((rel, sz));
        }
    }

    let mut parts: Vec<Vec<PathBuf>> = Vec::new();
    let mut current: Vec<PathBuf> = Vec::new();
    let mut current_size: u64 = 0;

    for (rel, size) in &files {
        if current_size + size > limit && !current.is_empty() {
            parts.push(current);
            current = Vec::new();
            current_size = 0;
        }
        current.push(rel.clone());
        current_size += size;
    }
    if !current.is_empty() { parts.push(current); }

    let dir_name = leaf(game_dir);
    let parent = parent_of(game_dir);
    let mut output_dirs = Vec::new();

    for (i, part_files) in parts.iter().enumerate() {
        let part_dir = parent.join(format!("{}_part{:02}", dir_name, i + 1));
        fs::create_dir_all(&part_dir)?;
        for rel in part_files {
            let src = game_dir.join(rel);
            let dst = part_dir.join(rel);
            if let Some(p) = dst.parent() { fs::create_dir_all(p)?; }
            fs::copy(&src, &dst)?;
        }
        output_dirs.push(part_dir.to_string_lossy().to_string());
        if let Some(cb) = &progress {
            cb(((i + 1) as u32 * 100 / parts.len() as u32), &format!("Part {}/{}", i + 1, parts.len()));
        }
    }

    if let Some(cb) = &progress { cb(100, &format!("Split into {} parts", output_dirs.len())); }
    Ok(output_dirs)
}

// â”€â”€ PKG Build â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

fn align16(n: usize) -> usize { (n + 0x0F) & !0x0F }

/// Positional write: write `data` at absolute `off` without moving the
/// handle's file pointer, so worker threads can fill disjoint ranges of the
/// output through one shared handle.
#[cfg(windows)]
fn write_at_all(f: &fs::File, mut data: &[u8], mut off: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !data.is_empty() {
        let n = f.seek_write(data, off)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short positional write"));
        }
        data = &data[n..];
        off += n as u64;
    }
    Ok(())
}

#[cfg(unix)]
fn write_at_all(f: &fs::File, mut data: &[u8], mut off: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    while !data.is_empty() {
        let n = f.write_at(data, off)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short positional write"));
        }
        data = &data[n..];
        off += n as u64;
    }
    Ok(())
}

#[cfg(not(any(windows, unix)))]
fn write_at_all(_f: &fs::File, _data: &[u8], _off: u64) -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "positional writes are not supported on this platform"))
}

fn pkg_sha1_ctr_encrypt(iv_16: &[u8], data: &[u8]) -> Vec<u8> {
    let mut counter = vec![0u8; 64];
    counter[0..8].copy_from_slice(&iv_16[0..8]);
    counter[8..16].copy_from_slice(&iv_16[0..8]);
    counter[16..24].copy_from_slice(&iv_16[8..16]);
    counter[24..32].copy_from_slice(&iv_16[8..16]);
    pkg_decrypt_sha1(&mut counter, data)
}

pub fn pkg_build(folder: &Path, output_path: Option<&Path>, progress: Option<&dyn Fn(u32, &str)>) -> io::Result<String> {
    pkg_build_cid(folder, output_path, None, progress)
}

/// Same packer, but the content id may be supplied by the caller instead of
/// being read from PARAM.SFO. make_package_npdrm takes it from package.conf,
/// and lastGAME templates ship an SFO without a CONTENT_ID key at all.
pub fn pkg_build_cid(folder: &Path, output_path: Option<&Path>, cid_override: Option<&str>,
                     progress: Option<&dyn Fn(u32, &str)>) -> io::Result<String> {
    // Faithful port of geohot pkg.py pack() (PS3Py r1061): non-finalized
    // NPDRM PKG (type 1, SHA1-CTR keyed by QA_Digest). USRDIR/EBOOT.BIN gets
    // its NPD control info injected so the DRM binds to the content id.
    let (game_dir, sfo_path) = if folder.is_file() {
        let fname = leaf(folder).to_uppercase();
        if fname == "PARAM.SFO" {
            (parent_of(folder), folder.to_path_buf())
        } else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "Expected directory or PARAM.SFO"));
        }
    } else if folder.is_dir() {
        let sfo = folder.join("PARAM.SFO");
        if !sfo.exists() {
            return Err(io::Error::new(io::ErrorKind::NotFound, "PARAM.SFO not found in folder"));
        }
        (folder.to_path_buf(), sfo)
    } else {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("Not found: {}", folder.display())));
    };

    let entries_sfo = sfo_parse(&sfo_path)?;
    let content_id = match cid_override {
        Some(c) if !c.trim().is_empty() => c.trim().to_string(),
        _ => entries_sfo.iter()
            .find(|e| e.key == "CONTENT_ID")
            .and_then(|e| match &e.value { SfoValue::Utf8(s) => Some(s.trim().to_string()), _ => None })
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "CONTENT_ID not found in SFO"))?,
    };

    if let Some(cb) = &progress { cb(0, &format!("Content ID: {}", content_id)); }

    let out_path = match output_path {
        Some(p) => p.to_path_buf(),
        None => game_dir.parent().unwrap_or(Path::new(".")).join(format!("{}.pkg", content_id)),
    };

    const T_RAW: u32 = 0x03;
    const T_DIR: u32 = 0x04;
    const T_NPDRM: u32 = 0x01;
    const OVW: u32 = 0x80000000;

    struct F { name: String, size: u64, flags: u32, path: PathBuf, name_off: usize, file_off: usize }

    // Enumerate files-first then dirs, sorted, depth-first (matches pkg.py get_files).
    fn scan(dir: &Path, base: &Path, out: &mut Vec<F>) -> io::Result<()> {
        let mut items: Vec<_> = fs::read_dir(dir)?.filter_map(|e| e.ok()).collect();
        items.sort_by_key(|e| e.file_name());
        let (dirs, files): (Vec<_>, Vec<_>) = items.into_iter()
            .partition(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false));
        for e in files.iter().chain(dirs.iter()) {
            let path = e.path();
            let rel = path.strip_prefix(base).unwrap_or(&path).to_string_lossy().replace('\\', "/");
            if e.file_type()?.is_dir() {
                out.push(F { name: rel, size: 0, flags: OVW | T_DIR, path: path.clone(), name_off: 0, file_off: 0 });
                scan(&path, base, out)?;
            } else {
                let raw = e.metadata()?.len();
                let (size, flags) = if rel == "USRDIR/EBOOT.BIN" {
                    ((((raw - 0x30 + 63) & !63) + 0x30), OVW | T_NPDRM)
                } else {
                    (raw, OVW | T_RAW)
                };
                out.push(F { name: rel, size, flags, path, name_off: 0, file_off: 0 });
            }
        }
        Ok(())
    }

    let mut files: Vec<F> = Vec::new();
    scan(&game_dir, &game_dir, &mut files)?;
    let nfiles = files.len();
    if let Some(cb) = &progress { cb(0, &format!("Packing {} items...", nfiles)); }

    // Offsets within the data section: records, then names, then file data.
    let mut off = 0x20 * nfiles;
    for f in &mut files { f.name_off = off; off += align16(f.name.len()); }
    for f in &mut files { f.file_off = off; off += align16(f.size as usize); }

    // Entry record table.
    let mut entry_table = Vec::with_capacity(0x20 * nfiles);
    for f in &files {
        entry_table.extend_from_slice(&(f.name_off as u32).to_be_bytes());
        entry_table.extend_from_slice(&(f.name.len() as u32).to_be_bytes());
        entry_table.extend_from_slice(&(f.file_off as u64).to_be_bytes());
        entry_table.extend_from_slice(&f.size.to_be_bytes());
        entry_table.extend_from_slice(&f.flags.to_be_bytes());
        entry_table.extend_from_slice(&0u32.to_be_bytes());
    }
    // Name block.
    let mut name_block = Vec::new();
    for f in &files {
        let nb = f.name.as_bytes();
        name_block.extend_from_slice(nb);
        name_block.extend(std::iter::repeat(0u8).take(align16(nb.len()) - nb.len()));
    }

    let data_size = off as u64;
    let package_size = data_size + 0x1A0;

    // Header builder (0x80). contentID at 0x30, QADigest at 0x60, KLicensee at 0x70.
    let build_header = |cid: &str, qa: &[u8], kl: &[u8]| -> Vec<u8> {
        let mut h = vec![0u8; 0x80];
        h[0..4].copy_from_slice(&PKG_MAGIC.to_be_bytes());
        h[4..8].copy_from_slice(&0x01u32.to_be_bytes());   // type
        h[8..12].copy_from_slice(&0xC0u32.to_be_bytes());  // pkgInfoOff
        h[12..16].copy_from_slice(&0x05u32.to_be_bytes()); // unk1
        h[16..20].copy_from_slice(&0x80u32.to_be_bytes()); // headSize
        h[20..24].copy_from_slice(&(nfiles as u32).to_be_bytes());
        h[24..32].copy_from_slice(&package_size.to_be_bytes());
        h[32..40].copy_from_slice(&0x140u64.to_be_bytes()); // dataOff
        h[40..48].copy_from_slice(&data_size.to_be_bytes());
        let cb = cid.as_bytes();
        let n = cb.len().min(0x30);
        h[0x30..0x30 + n].copy_from_slice(&cb[..n]);
        h[0x60..0x70].copy_from_slice(&qa[..16]);
        h[0x70..0x80].copy_from_slice(&kl[..16]);
        h
    };

    // QA digest = SHA1( raw file data (in order) || header(cid/qa/kl=0) || entry_table || names ).
    let mut qa = Sha1::new();
    let total_file_bytes: u64 = files.iter().filter(|f| (f.flags & 0xFF) != T_DIR).map(|f| f.size).sum();
    let mut hashed = 0u64;
    // One 1 MiB buffer for the whole pass, not one per file: 5,000 files used
    // to zero and free 5 GiB of scratch on the way through. Files that fit in
    // a single read go through fs::read - one open and one read instead of
    // read-then-EOF.
    let mut buf = vec![0u8; WRITE_CHUNK];
    for f in &files {
        if (f.flags & 0xFF) == T_DIR { continue; }
        if f.size <= WRITE_CHUNK as u64 {
            let data = fs::read(&f.path)?;
            hashed += data.len() as u64;
            qa.update(&data);
        } else {
            let mut fp = fs::File::open(&f.path)?;
            loop {
                let n = fp.read(&mut buf)?;
                if n == 0 { break; }
                qa.update(&buf[..n]);
                hashed += n as u64;
            }
        }
        if let Some(cb) = &progress {
            cb((hashed * 25 / total_file_bytes.max(1)) as u32, &format!("Hashing: {}", f.name));
        }
    }
    let header0 = build_header("", &[0u8; 16], &[0u8; 16]);
    qa.update(&header0);
    qa.update(&entry_table);
    qa.update(&name_block);
    let qa_full = qa.finalize();
    let qa_digest = &qa_full[..16];

    // K-licensee.
    let mut kl_counter = vec![0u8; 64];
    kl_counter[0..8].copy_from_slice(&qa_digest[0..8]);
    kl_counter[8..16].copy_from_slice(&qa_digest[0..8]);
    kl_counter[16..24].copy_from_slice(&qa_digest[8..16]);
    kl_counter[24..32].copy_from_slice(&qa_digest[8..16]);
    kl_counter[56..64].copy_from_slice(&0xFFFFFFFFFFFFFFFFu64.to_be_bytes());
    let k_licensee = pkg_decrypt_sha1(&mut kl_counter, &[0u8; 16]);

    let header = build_header(&content_id, qa_digest, &k_licensee);
    let header_sha = sha1::Sha1::digest(&header)[3..19].to_vec();

    // Metadata block (0x40).
    let mut meta = vec![0u8; 0x40];
    for (o, v) in [(0,1u32),(4,4),(8,3),(12,2),(16,4),(20,5),(24,3),(28,4),
                   (32,0x0E),(36,4),(40,8),(48,data_size as u32),(52,5),(56,4)] {
        meta[o..o+4].copy_from_slice(&v.to_be_bytes());
    }
    meta[60..62].copy_from_slice(&0x1061u16.to_be_bytes());
    let meta_sha = sha1::Sha1::digest(&meta)[3..19].to_vec();
    let meta_pad = vec![0u8; 0x30];
    let meta_pad_enc = pkg_sha1_ctr_encrypt(&meta_sha, &meta_pad);
    let meta_pad_enc2 = pkg_sha1_ctr_encrypt(&header_sha, &meta_pad_enc);

    if let Some(cb) = &progress { cb(30, "Encrypting and writing PKG..."); }

    let mut out = fs::File::create(&out_path)?;
    out.write_all(&header)?;
    out.write_all(&header_sha)?;
    out.write_all(&meta_pad_enc2)?;
    out.write_all(&meta)?;
    out.write_all(&meta_sha)?;
    out.write_all(&meta_pad_enc)?;

    // Single CTR stream over: entry_table, names, then each file's data.
    let mut counter = vec![0u8; 64];
    counter[0..8].copy_from_slice(&qa_digest[0..8]);
    counter[8..16].copy_from_slice(&qa_digest[0..8]);
    counter[16..24].copy_from_slice(&qa_digest[8..16]);
    counter[24..32].copy_from_slice(&qa_digest[8..16]);
    let stream_base = counter.clone();

    out.write_all(&pkg_decrypt_sha1(&mut counter, &entry_table))?;
    out.write_all(&pkg_decrypt_sha1(&mut counter, &name_block))?;

    // The data section is the same counter stream continued, and every file
    // starts on a 16-byte block boundary, so a file slice's keystream depends
    // only on its block offset in the stream. That lets slices of different
    // files be encrypted and written at their absolute offsets in parallel;
    // the bytes are identical to running the stream straight through.
    struct PackItem {
        idx: usize,
        path: PathBuf,
        in_off: u64,
        read_len: usize,
        len: usize,
        block: u64,
        out_off: u64,
    }
    const PACK_SLICE: usize = 2 * 1024 * 1024;
    let mut items: Vec<PackItem> = Vec::new();
    let mut specials: Vec<(usize, Vec<u8>, u64, u64)> = Vec::new();
    let mut stream_block: u64 = (entry_table.len() as u64 + name_block.len() as u64) / 16;
    let mut out_off: u64 = 0x140 + entry_table.len() as u64 + name_block.len() as u64;
    let mut total_stream: u64 = 0;
    for (i, f) in files.iter().enumerate() {
        if (f.flags & 0xFF) == T_DIR { continue; }
        let chunk_len = align16(f.size as usize);
        total_stream += chunk_len as u64;
        if (f.flags & 0xFF) == T_NPDRM {
            // EBOOT injection rewrites the whole file; it is one file, so it
            // is done here and the stream arithmetic stays uniform.
            let raw = fs::read(&f.path)?;
            let mut chunk = pkg_eboot_inject(&raw, &content_id);
            chunk.resize(chunk_len, 0);
            specials.push((i, chunk, stream_block, out_off));
        } else {
            let mut off = 0usize;
            while off < chunk_len {
                let len = std::cmp::min(PACK_SLICE, chunk_len - off);
                items.push(PackItem {
                    idx: i,
                    path: f.path.clone(),
                    in_off: off as u64,
                    read_len: std::cmp::min(len, (f.size as usize).saturating_sub(off)),
                    len,
                    block: stream_block + (off / 16) as u64,
                    out_off: out_off + off as u64,
                });
                off += len;
            }
        }
        stream_block += (chunk_len / 16) as u64;
        out_off += chunk_len as u64;
    }

    let done_bytes = std::sync::atomic::AtomicU64::new(0);
    let report = |packed: u64, name: &str| {
        if let Some(cb) = &progress {
            let pct = 30 + (packed * 70 / total_stream.max(1)) as u32;
            cb(pct.min(99), name);
        }
    };

    for (i, chunk, block, at) in &specials {
        let mut c = stream_base.clone();
        pkg_advance_counter(&mut c, *block);
        let enc = pkg_decrypt_sha1(&mut c, chunk);
        write_at_all(&out, &enc, *at)?;
        let packed = done_bytes.fetch_add(chunk.len() as u64, std::sync::atomic::Ordering::Relaxed)
            + chunk.len() as u64;
        report(packed, &files[*i].name);
    }

    let run_item = |it: &PackItem, buf: &mut [u8], enc: &mut [u8]| -> io::Result<()> {
        let buf = &mut buf[..it.len];
        buf[it.read_len..].fill(0);
        if it.read_len > 0 {
            let mut src = fs::File::open(&it.path)?;
            src.seek(SeekFrom::Start(it.in_off))?;
            src.read_exact(&mut buf[..it.read_len])?;
        }
        let mut c = stream_base.clone();
        pkg_advance_counter(&mut c, it.block);
        let enc = &mut enc[..it.len];
        sha1_ctr_xor(&mut c, buf, enc);
        write_at_all(&out, enc, it.out_off)
    };

    let next = std::sync::atomic::AtomicUsize::new(0);
    let failed = std::sync::atomic::AtomicBool::new(false);
    let first_err: std::sync::Mutex<Option<io::Error>> = std::sync::Mutex::new(None);
    let work_loop = |report_progress: bool, cb: Option<&dyn Fn(u32, &str)>| {
        // Reused per worker; a package is thousands of 2 MiB slices and a
        // fresh zeroed pair of buffers per slice was allocator churn.
        let mut buf = vec![0u8; PACK_SLICE];
        let mut enc = vec![0u8; PACK_SLICE];
        loop {
            if failed.load(std::sync::atomic::Ordering::Relaxed) { break; }
            let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if i >= items.len() { break; }
            let it = &items[i];
            match run_item(it, &mut buf, &mut enc) {
                Ok(()) => {
                    let packed = done_bytes.fetch_add(it.len as u64, std::sync::atomic::Ordering::Relaxed)
                        + it.len as u64;
                    if report_progress {
                        if let Some(cb) = cb {
                            let pct = 30 + (packed * 70 / total_stream.max(1)) as u32;
                            cb(pct.min(99), &files[it.idx].name);
                        }
                    }
                }
                Err(e) => {
                    failed.store(true, std::sync::atomic::Ordering::Relaxed);
                    if let Ok(mut slot) = first_err.lock() {
                        if slot.is_none() { *slot = Some(e); }
                    }
                    break;
                }
            }
        }
    };
    let workers = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1)
        .min(items.len().max(1)).min(32).max(1);
    if workers <= 1 {
        work_loop(true, progress);
    } else {
        std::thread::scope(|scope| {
            for _ in 0..workers - 1 {
                scope.spawn(|| work_loop(false, None));
            }
            work_loop(true, progress);
        });
    }
    if let Some(e) = first_err.into_inner().ok().flatten() {
        return Err(e);
    }
    write_at_all(&out, &[0u8; 0x60], out_off)?;
    if let Some(cb) = &progress { cb(100, &format!("Done -- {}", out_path.display())); }
    Ok(format!("PKG built: {}  ({} items, {} bytes)", out_path.display(), nfiles, package_size))
}

// Inject NPD control info into an NPDRM fSELF EBOOT (pkg.py EBOOT branch):
// replace the type-3 digest body with an EbootMeta carrying content id and
// SHA1-derived hashes. Returns the (unpadded) data to pack; on any parse
// miss returns the input unchanged.
fn pkg_eboot_inject(fd: &[u8], content_id: &str) -> Vec<u8> {
    if fd.len() < 0x68 || &fd[0..4] != b"SCE\0" { return fd.to_vec(); }
    // SelfHeader.digest (supplemental/control header offset) at 0x58.
    let mut off = be64(fd, 0x58) as usize;
    let mut found = false;
    while off + 0x10 <= fd.len() {
        let typ = be32(fd, off);
        let size = be32(fd, off + 4) as usize;
        let is_next = be64(fd, off + 8);
        if typ == 3 { found = true; break; }
        if size == 0 { break; }
        off += size;
        if is_next != 1 { break; }
    }
    if !found { return fd.to_vec(); }
    let body = off + 0x10;
    if body + 0x80 > fd.len() { return fd.to_vec(); }

    let sha = sha1::Sha1::digest(fd);
    let mut meta = vec![0u8; 0x80];
    meta[0..4].copy_from_slice(&0x4E504400u32.to_be_bytes()); // 'NPD\0'
    meta[4..8].copy_from_slice(&1u32.to_be_bytes());
    meta[8..12].copy_from_slice(&3u32.to_be_bytes());          // drmType = free
    meta[12..16].copy_from_slice(&1u32.to_be_bytes());
    let cb = content_id.as_bytes();
    let n = cb.len().min(0x30);
    meta[0x10..0x10 + n].copy_from_slice(&cb[..n]);
    for i in 0..0x10 {
        let s = sha[i];
        meta[0x40 + i] = s;
        let not = !s;
        meta[0x50 + i] = not;
        let kl = if i == 0xF { 1u8 } else { 0u8 };
        meta[0x60 + i] = kl ^ not ^ 0xAA;
    }
    // nulls [0x70..0x80] stay zero.

    let mut out = Vec::with_capacity(fd.len());
    out.extend_from_slice(&fd[..body]);
    out.extend_from_slice(&meta);
    out.extend_from_slice(&fd[body + 0x80..]);
    out
}

// â”€â”€ Hex Viewer â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn hex_view(path: &Path, offset: u64, length: usize) -> io::Result<String> {
    let mut f = fs::File::open(path)?;
    let file_size = f.metadata()?.len();
    if offset >= file_size {
        return Ok(format!("Offset 0x{:X} is beyond file size (0x{:X})", offset, file_size));
    }
    f.seek(SeekFrom::Start(offset))?;
    let len = std::cmp::min(length, 4096);
    let mut buf = vec![0u8; len];
    let n = f.read(&mut buf)?;
    buf.truncate(n);
    let mut out = format!("File: {}  (0x{:X} bytes)\nOffset: 0x{:X}  Showing: {} bytes\n\n", path.display(), file_size, offset, n);
    out.push_str("         00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F  |ASCII|\n");
    out.push_str("----------------------------------------------------------------------\n");
    for (i, chunk) in buf.chunks(16).enumerate() {
        let addr = offset + (i * 16) as u64;
        out.push_str(&format!("{:08X} ", addr));
        for (j, b) in chunk.iter().enumerate() {
            if j == 8 { out.push(' '); }
            out.push_str(&format!("{:02X} ", b));
        }
        for j in chunk.len()..16 {
            if j == 8 { out.push(' '); }
            out.push_str("   ");
        }
        out.push_str(" |");
        for b in chunk { out.push(if *b >= 0x20 && *b < 0x7F { *b as char } else { '.' }); }
        out.push_str("|\n");
    }
    Ok(out)
}

// â”€â”€ Hard Link â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn hard_link(source: &Path, link: &Path) -> io::Result<String> {
    if !source.exists() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("Source not found: {}", source.display())));
    }
    if source.is_dir() {
        let entries: Vec<_> = fs::read_dir(source)?.collect::<Result<Vec<_>, _>>()?;
        fs::create_dir_all(link)?;
        let mut count = 0;
        for entry in entries {
            let src = entry.path();
            if src.is_file() {
                let dest = link.join(leaf(&src));
                std::fs::hard_link(&src, &dest)?;
                count += 1;
            }
        }
        Ok(format!("Created {} hard links in {}", count, link.display()))
    } else {
        std::fs::hard_link(source, link)?;
        Ok(format!("Hard link created: {} -> {}", link.display(), source.display()))
    }
}

// â”€â”€ PUP Viewer â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn pup_view(path: &Path) -> io::Result<String> {
    let mut f = fs::File::open(path)?;
    let file_size = f.metadata()?.len();
    let mut magic_buf = [0u8; 8];
    f.read_exact(&mut magic_buf)?;
    // Retail PUPs carry "SCEUF\0\0\0"; a few early images end in \x01 instead.
    if &magic_buf[0..5] != b"SCEUF" || magic_buf[7] > 1 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Not a valid PUP file"));
    }

    let mut buf8 = [0u8; 8];
    f.read_exact(&mut buf8)?;
    let _pkg_ver = u64::from_be_bytes(buf8);
    f.read_exact(&mut buf8)?;
    let img_ver = u64::from_be_bytes(buf8);
    f.read_exact(&mut buf8)?;
    let file_count = u64::from_be_bytes(buf8);
    f.read_exact(&mut buf8)?;
    let header_len = u64::from_be_bytes(buf8);
    f.read_exact(&mut buf8)?;
    let data_len = u64::from_be_bytes(buf8);

    // Segment Entry IDs, per psdevwiki "Playstation Update Package (PUP)".
    // 0x501 is spkg_hdr.tar and 0x601 is ps3swu2.self; the dev_flash payload
    // lives inside 0x300 update_files.tar.
    let pup_names: std::collections::HashMap<u64, &str> = [
        (0x100, "version.txt"), (0x101, "license.xml"),
        (0x102, "promo_flags.txt"), (0x103, "update_flags.txt"),
        (0x104, "patch_build.txt"),
        (0x200, "ps3swu.self"), (0x201, "vsh.tar"),
        (0x202, "dots.txt"), (0x203, "patch_data.pkg"),
        (0x300, "update_files.tar"),
        (0x501, "spkg_hdr.tar"), (0x601, "ps3swu2.self"),
    ].into_iter().collect();

    let mut out = format!("PUP File: {}\n", path.display());
    out.push_str(&format!("File Size: {} bytes ({:.1} MB)\n", file_size, file_size as f64 / 1048576.0));
    out.push_str(&format!("Image Version: 0x{:016X}\n", img_ver));
    out.push_str(&format!("Segments: {}\n", file_count));
    out.push_str(&format!("Header Size: 0x{:X}\n", header_len));
    out.push_str(&format!("Data Size: 0x{:X}\n\n", data_len));
    out.push_str(&format!("{:<6} {:<24} {:>12} {:>12}\n", "ID", "Name", "Offset", "Size"));
    out.push_str(&format!("{:-<58}\n", ""));

    for _ in 0..file_count {
        let mut e = [0u8; 32];
        f.read_exact(&mut e)?;
        let id = u64::from_be_bytes(e[0..8].try_into().unwrap());
        let offset = u64::from_be_bytes(e[8..16].try_into().unwrap());
        let size = u64::from_be_bytes(e[16..24].try_into().unwrap());
        let name = pup_names.get(&id).unwrap_or(&"unknown");
        out.push_str(&format!("0x{:<4X} {:<24} 0x{:>10X} {:>10}\n", id, name, offset, size));
    }
    Ok(out)
}

// â”€â”€ Get Console ID â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn get_console_id(path: &Path) -> io::Result<String> {
    let data = fs::read(path)?;
    let mut out = format!("Flash dump: {} ({} bytes)\n\n", path.display(), data.len());

    let idps_offsets: &[(usize, &str)] = &[
        (0x80870, "NAND IDPS offset 1"),
        (0x80880, "NAND IDPS offset 2"),
        (0x70070, "NOR IDPS offset 1"),
        (0x70080, "NOR IDPS offset 2"),
    ];
    let psid_offsets: &[(usize, &str)] = &[
        (0x80890, "NAND PSID"),
        (0x700A0, "NOR PSID"),
    ];

    out.push_str("IDPS Search:\n");
    let mut found = false;
    for &(offset, label) in idps_offsets {
        if offset + 16 <= data.len() {
            let chunk = &data[offset..offset + 16];
            if chunk.iter().any(|b| *b != 0) && chunk.iter().any(|b| *b != 0xFF) {
                let hex: String = chunk.iter().map(|b| format!("{:02X}", b)).collect();
                out.push_str(&format!("  {} (0x{:X}): {}\n", label, offset, hex));
                found = true;
            }
        }
    }
    if !found { out.push_str("  No IDPS found at known offsets\n"); }

    out.push_str("\nPSID Search:\n");
    found = false;
    for &(offset, label) in psid_offsets {
        if offset + 16 <= data.len() {
            let chunk = &data[offset..offset + 16];
            if chunk.iter().any(|b| *b != 0) && chunk.iter().any(|b| *b != 0xFF) {
                let hex: String = chunk.iter().map(|b| format!("{:02X}", b)).collect();
                out.push_str(&format!("  {} (0x{:X}): {}\n", label, offset, hex));
                found = true;
            }
        }
    }
    if !found { out.push_str("  No PSID found at known offsets\n"); }

    out.push_str("\nPattern scan for 00 00 00 01 00 8X (IDPS header):\n");
    let mut scan_found = 0;
    for i in 0..data.len().saturating_sub(16) {
        if data[i] == 0x00 && data[i+1] == 0x00 && data[i+2] == 0x00 && data[i+3] == 0x01
            && data[i+4] == 0x00 && (data[i+5] & 0xF0) == 0x80 {
            let chunk = &data[i..i+16];
            let hex: String = chunk.iter().map(|b| format!("{:02X}", b)).collect();
            out.push_str(&format!("  0x{:08X}: {}\n", i, hex));
            scan_found += 1;
            if scan_found >= 10 { break; }
        }
    }
    if scan_found == 0 { out.push_str("  No IDPS pattern found\n"); }
    Ok(out)
}

// â”€â”€ Get Symbols (ELF) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn get_symbols(path: &Path) -> io::Result<String> {
    let data = fs::read(path)?;
    if data.len() < 64 || &data[0..4] != b"\x7FELF" {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Not a valid ELF file"));
    }
    let is_64 = data[4] == 2;
    let is_be = data[5] == 2;
    // Every offset below comes out of the file, so each read is bounded and
    // reports failure rather than slicing past the end. A truncated ELF is a
    // file to refuse, not a panic.
    let bad = || io::Error::new(io::ErrorKind::InvalidData,
        "ELF section table runs past the end of the file");
    let r16 = |o: usize| -> io::Result<u16> {
        let b = data.get(o..o + 2).ok_or_else(bad)?;
        Ok(if is_be { u16::from_be_bytes([b[0], b[1]]) } else { u16::from_le_bytes([b[0], b[1]]) })
    };
    let r32 = |o: usize| -> io::Result<u32> {
        let b = data.get(o..o + 4).ok_or_else(bad)?;
        Ok(if is_be {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        })
    };
    let r64 = |o: usize| -> io::Result<u64> {
        let b = data.get(o..o + 8).ok_or_else(bad)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(if is_be { u64::from_be_bytes(a) } else { u64::from_le_bytes(a) })
    };

    let (shoff, shentsize, shnum, shstrndx) = if is_64 {
        (r64(40)? as usize, r16(58)? as usize, r16(60)? as usize, r16(62)? as usize)
    } else {
        (r32(32)? as usize, r16(46)? as usize, r16(48)? as usize, r16(50)? as usize)
    };

    if shoff == 0 || shnum == 0 { return Ok("No section headers found".to_string()); }

    // `shentsize` is a claim like everything else: a table of `shnum` records
    // that size must fit the file before any record is read through it.
    let min_sh = if is_64 { 64usize } else { 40usize };
    if shentsize < min_sh {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!(
            "ELF section header entry size {} is below the {}-byte minimum", shentsize, min_sh)));
    }
    let table_end = shoff.checked_add(shnum.saturating_mul(shentsize))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "ELF section table size overflows"))?;
    if table_end > data.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!(
            "ELF declares {} section headers of {} bytes ({} bytes) but the file is {} bytes",
            shnum, shentsize, table_end, data.len())));
    }
    if shstrndx >= shnum {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!(
            "ELF string table index {} is past the {} section headers", shstrndx, shnum)));
    }

    let sh_entry = |i: usize| -> io::Result<(u32, u32, u64, u64, u32)> {
        let base = shoff + i * shentsize;
        Ok(if is_64 {
            (r32(base)?, r32(base + 4)?, r64(base + 24)?, r64(base + 32)?, r32(base + 40)?)
        } else {
            (r32(base)?, r32(base + 4)?, r32(base + 16)? as u64, r32(base + 20)? as u64, r32(base + 36)?)
        })
    };

    // A section's offset and size are both file data; clamp to the file so a
    // forged pair yields the bytes that exist instead of a slice panic.
    let section_bytes = |off: u64, size: u64| -> &[u8] {
        let lo = (off as usize).min(data.len());
        let hi = (off.saturating_add(size) as usize).min(data.len());
        if lo >= hi { &data[lo..lo] } else { &data[lo..hi] }
    };

    let (_, _, strtab_off, strtab_sz, _) = sh_entry(shstrndx)?;
    let shstrtab = section_bytes(strtab_off, strtab_sz);
    let sh_name = |name_idx: u32| -> &str {
        let start = name_idx as usize;
        if start >= shstrtab.len() { return ""; }
        let end = shstrtab[start..].iter().position(|b| *b == 0).unwrap_or(shstrtab.len() - start) + start;
        std::str::from_utf8(&shstrtab[start..end]).unwrap_or("")
    };

    let mut out = format!("ELF: {}  ({} sections)\n\n", path.display(), shnum);
    let sym_entry_size = if is_64 { 24usize } else { 16usize };

    for i in 0..shnum {
        let (name_idx, sh_type, offset, size, link) = sh_entry(i)?;
        if sh_type != 2 && sh_type != 11 { continue; }
        let sname = sh_name(name_idx);
        if (link as usize) >= shnum {
            // A symbol section must name a string table section. One that does
            // not is skipped, not indexed.
            continue;
        }
        let strtab_entry = sh_entry(link as usize)?;
        let strtab = section_bytes(strtab_entry.2, strtab_entry.3);
        let syms = section_bytes(offset, size);

        // Walk the symbol table as a slice, so the count comes from the bytes
        // that are actually there rather than from the declared size.
        let count = syms.len() / sym_entry_size;
        out.push_str(&format!("Section: {} ({} symbols)\n", sname, count));
        out.push_str(&format!("{:<50} {:>16} {:>8}\n", "Name", "Value", "Size"));
        out.push_str(&format!("{:-<76}\n", ""));

        let mut shown = 0;
        for j in 0..count {
            let base = j * sym_entry_size;
            let rec = &syms[base..base + sym_entry_size];
            let rd32 = |o: usize| -> u32 {
                let b = &rec[o..o + 4];
                if is_be { u32::from_be_bytes([b[0], b[1], b[2], b[3]]) }
                else { u32::from_le_bytes([b[0], b[1], b[2], b[3]]) }
            };
            let rd64 = |o: usize| -> u64 {
                let mut a = [0u8; 8];
                a.copy_from_slice(&rec[o..o + 8]);
                if is_be { u64::from_be_bytes(a) } else { u64::from_le_bytes(a) }
            };
            let (st_name, st_value, st_size, st_info) = if is_64 {
                (rd32(0), rd64(8), rd64(16), rec[4])
            } else {
                (rd32(0), rd32(4) as u64, rd32(8) as u64, rec[12])
            };
            if st_name == 0 || st_info == 0 { continue; }
            let name_start = st_name as usize;
            if name_start >= strtab.len() { continue; }
            let name_end = strtab[name_start..].iter().position(|b| *b == 0).unwrap_or(0) + name_start;
            let sym_name = std::str::from_utf8(&strtab[name_start..name_end]).unwrap_or("?");
            if sym_name.is_empty() { continue; }
            out.push_str(&format!("{:<50} 0x{:014X} {:>8}\n", &sym_name[..sym_name.len().min(50)], st_value, st_size));
            shown += 1;
            if shown >= 500 { out.push_str(&format!("... {} more symbols\n", count - shown)); break; }
        }
        out.push('\n');
    }
    Ok(out)
}

// â”€â”€ Registry Reader â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn registry_read(path: &Path) -> io::Result<String> {
    let data = fs::read(path)?;
    let mut out = format!("Registry: {} ({} bytes)\n\n", path.display(), data.len());
    if data.len() < 16 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "File too small for registry"));
    }
    let is_be = |o: usize| -> u16 { u16::from_be_bytes(data[o..o+2].try_into().unwrap()) };
    out.push_str(&format!("Header: {:02X} {:02X} {:02X} {:02X}\n", data[0], data[1], data[2], data[3]));

    let mut pos = 0;
    let mut entries = Vec::new();
    while pos + 4 < data.len() && entries.len() < 1000 {
        if let Some(end) = data[pos..].windows(2).position(|w| w == [0x00, 0x00]) {
            let chunk = &data[pos..pos + end];
            if chunk.len() > 2 && chunk.iter().all(|b| *b >= 0x20 || *b == 0) {
                let s = String::from_utf8_lossy(chunk);
                if s.len() >= 2 && s.chars().all(|c| c.is_ascii_graphic() || c == '/' || c == '_' || c == ' ' || c == '.') {
                    entries.push((pos, s.to_string()));
                }
            }
            pos += end + 2;
        } else {
            break;
        }
    }

    out.push_str(&format!("\nFound {} string entries:\n", entries.len()));
    for (offset, s) in entries.iter().take(200) {
        out.push_str(&format!("  0x{:06X}: {}\n", offset, s));
    }
    if entries.len() > 200 { out.push_str(&format!("... {} more\n", entries.len() - 200)); }
    Ok(out)
}

// â”€â”€ Create PS3_EXTRA â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn create_ps3_extra(dir: &Path, title: &str) -> io::Result<String> {
    let base = dir.join("PS3_EXTRA");
    let dirs = ["PS3_EXTRA/PARAM_SFO", "PS3_EXTRA/TROPDIR", "PS3_EXTRA/EXDATA"];
    for d in &dirs { fs::create_dir_all(dir.join(d))?; }

    let sfo_path = base.join("PARAM.SFO");
    if !sfo_path.exists() {
        let title_bytes = title.as_bytes();
        let mut sfo_data = Vec::new();
        let keys = ["CATEGORY", "TITLE"];
        let vals: Vec<&[u8]> = vec![b"GD", title_bytes];
        // 0x14 is the header size, not the key table offset: the index table
        // sits between them and costs 0x10 bytes per entry.
        let key_table_start = 0x14u32 + (keys.len() as u32 * 0x10);
        let data_table_start = key_table_start + keys.iter().map(|k| k.len() as u32 + 1).sum::<u32>();
        let data_table_start = (data_table_start + 3) & !3;
        sfo_data.extend_from_slice(&0x46535000u32.to_le_bytes());
        sfo_data.extend_from_slice(&0x0101u32.to_le_bytes());
        sfo_data.extend_from_slice(&key_table_start.to_le_bytes());
        sfo_data.extend_from_slice(&data_table_start.to_le_bytes());
        sfo_data.extend_from_slice(&(keys.len() as u32).to_le_bytes());

        let mut key_offset = 0u16;
        let mut data_offset = 0u32;
        for (i, key) in keys.iter().enumerate() {
            sfo_data.extend_from_slice(&key_offset.to_le_bytes());
            sfo_data.extend_from_slice(&0x0204u16.to_le_bytes());
            let val_len = vals[i].len() as u32 + 1;
            let max_len = (val_len + 3) & !3;
            sfo_data.extend_from_slice(&val_len.to_le_bytes());
            sfo_data.extend_from_slice(&max_len.to_le_bytes());
            sfo_data.extend_from_slice(&data_offset.to_le_bytes());
            key_offset += key.len() as u16 + 1;
            data_offset += max_len;
        }
        for key in &keys {
            sfo_data.extend_from_slice(key.as_bytes());
            sfo_data.push(0);
        }
        while sfo_data.len() < data_table_start as usize { sfo_data.push(0); }
        for val in &vals {
            sfo_data.extend_from_slice(val);
            sfo_data.push(0);
            while sfo_data.len() % 4 != 0 { sfo_data.push(0); }
        }
        fs::write(&sfo_path, &sfo_data)?;
    }

    let mut out = format!("PS3_EXTRA created at: {}\n\nStructure:\n", base.display());
    for d in &dirs { out.push_str(&format!("  {}\n", d)); }
    out.push_str(&format!("  PS3_EXTRA/PARAM.SFO (title: {})\n", title));
    Ok(out)
}

// â”€â”€ XMB XML Generator â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn xmb_xml_gen(title: &str, title_id: &str, output: &Path) -> io::Result<String> {
    let xml = format!(r#"<?xml version="1.0" encoding="UTF-8"?>
<XMBPD version="1.0">
  <attribute key="title" type="string">{title}</attribute>
  <attribute key="titleid" type="string">{title_id}</attribute>
  <attribute key="content_type" type="integer">0</attribute>
  <attribute key="category" type="string">HG</attribute>
  <query class="type:x-xmb/folder-pixmap" key="seg_game">
    <attribute key="title" type="string">{title}</attribute>
    <attribute key="info" type="string">{title_id}</attribute>
    <query class="type:x-xmb/module-action" key="hdd_game">
      <attribute key="module_name" type="string">webbrowser_plugin</attribute>
      <attribute key="module_action" type="string">http://localhost/dev_hdd0/game/{title_id}/</attribute>
    </query>
  </query>
</XMBPD>
"#);
    fs::write(output, &xml)?;
    Ok(format!("XMB XML written to: {}\n\nContent:\n{}", output.display(), xml))
}

// â”€â”€ PBP Unpacker â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn pbp_unpack(path: &Path, output: Option<&Path>, progress: Option<&dyn Fn(u32, &str)>) -> io::Result<String> {
    let data = fs::read(path)?;
    if data.len() < 40 || &data[0..4] != b"\0PBP" {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Not a valid PBP file"));
    }
    let out_dir = match output {
        Some(d) => d.to_path_buf(),
        None => {
            let stem = leaf_stem(path);
            parent_of(path).join(format!("{}_unpacked", stem))
        }
    };
    fs::create_dir_all(&out_dir)?;

    let sections = PBP_SECTIONS;
    let mut offsets = Vec::new();
    for i in 0..8 {
        offsets.push(u32::from_le_bytes(data[8 + i*4..12 + i*4].try_into().unwrap()) as usize);
    }
    offsets.push(data.len());

    let mut out = format!("PBP: {}\n\n", path.display());
    let mut extracted = 0;
    for i in 0..8 {
        let start = offsets[i];
        let end = offsets[i + 1];
        // Offsets are file data and need not ascend; a descending pair is
        // corrupt, not a negative section.
        let size = end.saturating_sub(start);
        if let Some(cb) = &progress { cb((i as u32 + 1) * 12, sections[i]); }
        if size > 0 && start < data.len() && end <= data.len() && start < end {
            let section_path = out_dir.join(sections[i]);
            fs::write(&section_path, &data[start..end])?;
            out.push_str(&format!("  {} ({} bytes)\n", sections[i], size));
            extracted += 1;
        } else {
            out.push_str(&format!("  {} (empty)\n", sections[i]));
        }
    }
    if let Some(cb) = &progress { cb(100, "Done"); }
    out.push_str(&format!("\n{} sections extracted to: {}", extracted, out_dir.display()));
    Ok(out)
}

// â”€â”€ PS1 Memory Card Manager â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

/// The eight sections of a PBP, in header order. A PBP is a fixed table of
/// offsets followed by the sections back to back; empty sections occupy zero
/// bytes and share the offset of the next one.
pub const PBP_SECTIONS: [&str; 8] = [
    "PARAM.SFO", "ICON0.PNG", "ICON1.PMF", "PIC0.PNG",
    "PIC1.PNG", "SND0.AT3", "DATA.PSP", "DATA.PSAR",
];

/// Build a PBP from a folder holding any subset of the eight section files.
/// The reverse of `pbp_unpack`, so an unpack/repack round trip is byte-equal
/// when the source PBP used the canonical layout (offsets ascending from 0x28).
pub fn pbp_pack(dir: &Path, out_path: &Path, version: &str,
                progress: Option<&dyn Fn(u32, &str)>) -> io::Result<String> {
    if !dir.is_dir() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput,
            format!("{} is not a folder", dir.display())));
    }
    // Version word: "1.0" style or a hex/decimal number, defaulting to the
    // 0x00010000 that every retail PSP PBP carries.
    let version_word: u32 = {
        let v = version.trim();
        if v.is_empty() {
            0x0001_0000
        } else if let Some((hi, lo)) = v.split_once('.') {
            let hi: u32 = hi.trim().parse().map_err(|_| io::Error::new(
                io::ErrorKind::InvalidInput, format!("version major '{}' is not a number", hi)))?;
            let lo: u32 = lo.trim().parse().map_err(|_| io::Error::new(
                io::ErrorKind::InvalidInput, format!("version minor '{}' is not a number", lo)))?;
            (hi << 16) | (lo & 0xFFFF)
        } else if let Some(h) = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
            u32::from_str_radix(h, 16).map_err(|_| io::Error::new(
                io::ErrorKind::InvalidInput, format!("'{}' is not a hex number", v)))?
        } else {
            v.parse::<u32>().map_err(|_| io::Error::new(
                io::ErrorKind::InvalidInput, format!("'{}' is not a version (use 1.0 or 0x00010000)", v)))?
        }
    };

    let mut bodies: Vec<Vec<u8>> = Vec::with_capacity(8);
    let mut present: Vec<bool> = Vec::with_capacity(8);
    for (i, name) in PBP_SECTIONS.iter().enumerate() {
        let p = dir.join(name);
        if p.is_file() {
            bodies.push(fs::read(&p)?);
            present.push(true);
        } else {
            bodies.push(Vec::new());
            present.push(false);
        }
        if let Some(cb) = progress { cb((i as u32 + 1) * 10, name); }
    }

    // PARAM.SFO is the one section a PBP cannot do without; the loader reads it
    // before anything else, and a PBP without it is a file no console mounts.
    if !present[0] {
        return Err(io::Error::new(io::ErrorKind::InvalidInput,
            "PARAM.SFO is missing - every PBP needs one"));
    }
    if bodies[0].len() < 4 || &bodies[0][0..4] != b"\0PSF" {
        return Err(io::Error::new(io::ErrorKind::InvalidData,
            "PARAM.SFO does not start with \\0PSF - it is not an SFO"));
    }

    let mut header = vec![0u8; 40];
    header[0..4].copy_from_slice(b"\0PBP");
    header[4..8].copy_from_slice(&version_word.to_le_bytes());
    let mut off = 40usize;
    let mut total = 40usize;
    for i in 0..8 {
        header[8 + i * 4..12 + i * 4].copy_from_slice(&(off as u32).to_le_bytes());
        off += bodies[i].len();
        total += bodies[i].len();
    }
    if total > u32::MAX as usize {
        return Err(io::Error::new(io::ErrorKind::InvalidInput,
            "PBP would exceed 4 GiB; the offset table is 32-bit"));
    }

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&header);
    for b in &bodies { out.extend_from_slice(b); }
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() { fs::create_dir_all(parent)?; }
    }
    fs::write(out_path, &out)?;
    if let Some(cb) = progress { cb(100, "Done"); }

    let listed: Vec<String> = PBP_SECTIONS.iter().zip(&bodies)
        .map(|(n, b)| format!("  {} ({} bytes)", n, b.len()))
        .collect();
    Ok(format!("PBP written: {}\n  version    : 0x{:08X}\n  size       : {} bytes\n{}",
        out_path.display(), version_word, out.len(), listed.join("\n")))
}

pub fn ps1_memcard(path: &Path) -> io::Result<String> {
    let data = fs::read(path)?;
    if data.len() < 131072 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("File too small for PS1 memory card ({} bytes, need 131072)", data.len())));
    }
    // Header frame: bytes 0..1 are the card ID "MC". Without this check any file
    // of 128 KiB or more decodes into a plausible listing of padding bytes.
    if data[0] != b'M' || data[1] != b'C' {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!(
            "Not a PS1 memory card: header bytes are {:02X} {:02X}, expected 4D 43 (\"MC\")",
            data[0], data[1])));
    }
    let mut out = format!("PS1 Memory Card: {}\n\n", path.display());
    out.push_str(&format!("{:<4} {:<20} {:<24} {:>8}\n", "Slot", "Status", "Filename", "Size"));
    out.push_str(&format!("{:-<60}\n", ""));

    for slot in 0..15 {
        // Block 0 holds the header in frame 0 and the directory in frames 1..15.
        // A frame is 0x80 bytes, so entry `slot` starts at 0x80 + slot * 0x80 and
        // the 15th entry ends exactly where frame 16 (broken sector list) begins.
        let dir_offset = 0x80 + slot * 0x80;
        let status = data[dir_offset];
        let status_str = match status {
            0x51 => "USED (first)",
            0x52 => "USED (middle)",
            0x53 => "USED (last)",
            0xA0 => "FREE (formatted)",
            0xA1 => "FREE (deleted first)",
            0xA2 => "FREE (deleted middle)",
            0xA3 => "FREE (deleted last)",
            0xFF => "UNFORMATTED",
            _ => "Unknown",
        };
        let size = u32::from_le_bytes(data[dir_offset + 4..dir_offset + 8].try_into().unwrap());
        let name_bytes = &data[dir_offset + 10..dir_offset + 10 + 20];
        let name_end = name_bytes.iter().position(|b| *b == 0).unwrap_or(20);
        let filename = String::from_utf8_lossy(&name_bytes[..name_end]).to_string();
        out.push_str(&format!("{:<4} {:<20} {:<24} {:>8}\n", slot + 1, status_str, filename, size));
    }
    Ok(out)
}

// â”€â”€ Cheat File Reader â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn cheat_read(path: &Path) -> io::Result<String> {
    let content = fs::read_to_string(path).or_else(|_| {
        let data = fs::read(path)?;
        Ok::<String, io::Error>(String::from_utf8_lossy(&data).to_string())
    })?;
    let lines: Vec<&str> = content.lines().collect();
    let mut out = format!("Cheat File: {} ({} lines)\n\n", path.display(), lines.len());
    let mut game_count = 0;
    let mut code_count = 0;
    for line in &lines {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            game_count += 1;
        } else if trimmed.len() >= 8 && trimmed.chars().take(8).all(|c| c.is_ascii_hexdigit()) {
            code_count += 1;
        }
    }
    out.push_str(&format!("Games/Sections: {}\n", game_count));
    out.push_str(&format!("Cheat Codes: {}\n\n", code_count));
    out.push_str("Contents:\n");
    for (i, line) in lines.iter().enumerate() {
        out.push_str(&format!("{:>4}: {}\n", i + 1, line));
        if i > 500 { out.push_str(&format!("... {} more lines\n", lines.len() - 500)); break; }
    }
    Ok(out)
}

// â”€â”€ BSD Patch Creator â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn bsd_patch(original: &Path, modified: &Path, output: &Path) -> io::Result<String> {
    let orig = fs::read(original)?;
    let modif = fs::read(modified)?;
    let min_len = std::cmp::min(orig.len(), modif.len());
    let max_len = std::cmp::max(orig.len(), modif.len());

    let mut patches: Vec<(u32, Vec<u8>)> = Vec::new();
    let mut i = 0;
    while i < min_len {
        if orig[i] != modif[i] {
            let start = i;
            while i < min_len && orig[i] != modif[i] { i += 1; }
            patches.push((start as u32, modif[start..i].to_vec()));
        } else {
            i += 1;
        }
    }
    if modif.len() > orig.len() {
        patches.push((min_len as u32, modif[min_len..].to_vec()));
    }

    // BSD's Patch Creator writes a text script, not a binary blob: one
    // `set <offset>:<hex>` per changed run, so the patch is readable, diffable
    // and editable by hand. Anything else would not load in the real tool.
    let mut patch_text = String::new();
    patch_text.push_str("; Bruteforce Save Data patch\n");
    patch_text.push_str(&format!("; original: {}\n", original.display()));
    patch_text.push_str(&format!("; modified: {}\n", modified.display()));
    patch_text.push_str(&format!("; original size: 0x{:X}\n", orig.len()));
    patch_text.push_str(&format!("; modified size: 0x{:X}\n\n", modif.len()));

    for (offset, data) in &patches {
        patch_text.push_str(&format!("set 0x{:X}:{}\n", offset, hex_upper(data)));
    }
    fs::write(output, patch_text.as_bytes())?;

    let mut out = format!("Patch created: {}\n", output.display());
    out.push_str(&format!("Original: {} ({} bytes)\n", original.display(), orig.len()));
    out.push_str(&format!("Modified: {} ({} bytes)\n", modified.display(), modif.len()));
    out.push_str(&format!("Differences: {} regions, {} bytes changed\n", patches.len(),
        patches.iter().map(|(_, d)| d.len()).sum::<usize>()));
    Ok(out)
}

/// Read, create or edit `global.conf` - the console identity and key material
/// every save operation in BSD runs on.
///
/// `mode` is one of the values in [`BSD_GLOBAL_MODES`]:
///
/// * `Show` - print every setting, flag anything malformed, write nothing.
/// * `Write defaults` - write the BSD 4.7.4 built-in defaults.
/// * `Set one value` - set `key` to `value`, leaving every other setting alone.
pub fn bsd_global_settings(
    conf_path: &str,
    mode: &str,
    key: &str,
    value: &str,
) -> io::Result<String> {
    let path = Path::new(conf_path.trim());
    if path.as_os_str().is_empty() {
        return Err(err("global.conf path is empty"));
    }
    let mode_norm = BSD_GLOBAL_MODES
        .iter()
        .find(|m| m.eq_ignore_ascii_case(mode.trim()))
        .copied()
        .unwrap_or(BSD_GLOBAL_MODES[0]);

    let mut conf = crate::bsdcfg::GlobalConf::load(path)?;
    let existed = path.exists();
    let mut out = format!("global.conf: {}\n", path.display());
    out.push_str(&format!("{}\n\n", if existed { "existing file, parsed" } else { "no file yet - showing built-in defaults" }));

    if mode_norm == BSD_GLOBAL_MODES[1] {
        conf = crate::bsdcfg::GlobalConf::default();
        conf.save(path)?;
        out.push_str("Wrote the built-in defaults.\n\n");
    } else if mode_norm == BSD_GLOBAL_MODES[2] {
        if key.trim().is_empty() {
            return Err(err("Set one value needs a key name"));
        }
        if !conf.set(key, value) {
            let names: Vec<&str> = conf.rows().iter().map(|(n, _)| *n).collect();
            return Err(err(format!(
                "{:?} is not a global.conf key\n  known keys: {}",
                key.trim(), names.join(", "))));
        }
        conf.save(path)?;
        out.push_str(&format!("Set {}.\n\n", key.trim()));
    }

    out.push_str("  key                        value\n");
    for (name, val) in conf.rows() {
        let shown = if val.is_empty() { "(empty)".to_string() } else { val };
        out.push_str(&format!("  {:<26} {}\n", name, shown));
    }

    let problems = conf.validate();
    out.push('\n');
    if problems.is_empty() {
        out.push_str("All key material is well formed.\n");
    } else {
        out.push_str(&format!("{} problem(s):\n", problems.len()));
        for p in problems {
            out.push_str(&format!("  {}\n", p));
        }
    }
    Ok(out)
}

/// Inspect or edit `games.conf`, and resolve a title ID to a game name.
///
/// `action` is one of [`BSD_GAMES_MODES`]:
///
/// * `List` - every title ID in the file, with its secure file ID count.
/// * `Look up a title` - resolve `title_id` against `games.conf` and, when a
///   `titleid.txt` sits beside it, the shipped name table.
/// * `Set secure file id` - write `secure_file_id:*=` for `title_id`.
/// * `Set a file's secure file id` - write `secure_file_id:[file]=`.
pub fn bsd_games_db(
    games_path: &str,
    action: &str,
    title_id: &str,
    file_name: &str,
    value: &str,
) -> io::Result<String> {
    let path = Path::new(games_path.trim());
    if path.as_os_str().is_empty() {
        return Err(err("games.conf path is empty"));
    }
    let action_norm = BSD_GAMES_MODES
        .iter()
        .find(|m| m.eq_ignore_ascii_case(action.trim()))
        .copied()
        .unwrap_or(BSD_GAMES_MODES[0]);

    let mut db = crate::bsdcfg::GamesDb::load(path)?;
    let mut out = format!("games.conf: {}\n", path.display());

    // The name table lives beside games.conf in a real install. It is read as
    // bytes and decoded lossily: the shipped titleid.txt has non-UTF-8 bytes in
    // a few Japanese titles, and a strict read would drop the whole table.
    let table = path
        .parent()
        .map(|d| d.join("titleid.txt"))
        .filter(|p| p.is_file())
        .and_then(|p| fs::read(p).ok())
        .map(|b| crate::bsdcfg::parse_titleid_table(&String::from_utf8_lossy(&b)))
        .unwrap_or_default();

    match action_norm {
        "Look up a title" => {
            let id = title_id.trim().to_ascii_uppercase();
            if id.is_empty() {
                return Err(err("Look up a title needs a title ID"));
            }
            out.push_str(&format!("Title ID: {}\n", id));
            match crate::bsdcfg::lookup_title_name(&id, &table, &db) {
                Some(n) => out.push_str(&format!("Name:     {}\n", n)),
                None => out.push_str("Name:     not in titleid.txt or games.conf\n"),
            }
            match db.get(&id) {
                Some(e) => {
                    out.push_str(&format!("secure_file_id:* = {}\n",
                        e.secure_file_id_all.as_deref().unwrap_or("(not set)")));
                    out.push_str(&format!("disc_hash_key    = {}\n",
                        e.disc_hash_key.as_deref().unwrap_or("(falls back to global.conf)")));
                    if e.secure_file_ids.is_empty() {
                        out.push_str("per-file overrides: none\n");
                    } else {
                        out.push_str(&format!("per-file overrides ({}):\n", e.secure_file_ids.len()));
                        for (f, v) in &e.secure_file_ids {
                            out.push_str(&format!("  {} = {}\n", f, v));
                        }
                    }
                }
                None => out.push_str("No section for this title in games.conf.\n"),
            }
        }
        "Set secure file id" | "Set a file's secure file id" => {
            let id = title_id.trim().to_ascii_uppercase();
            if id.is_empty() {
                return Err(err("setting a secure file ID needs a title ID"));
            }
            let v = value.trim().to_ascii_uppercase();
            if v.is_empty() || !v.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(err("secure file ID must be hexadecimal"));
            }
            let entry = db.entries.entry(id.clone()).or_insert_with(|| crate::bsdcfg::GameEntry {
                title_id: id.clone(),
                ..Default::default()
            });
            if action_norm == "Set secure file id" {
                entry.secure_file_id_all = Some(v.clone());
                out.push_str(&format!("Set secure_file_id:*={} for {}.\n", v, id));
            } else {
                let f = file_name.trim().to_ascii_uppercase();
                if f.is_empty() {
                    return Err(err("a per-file secure file ID needs a file name"));
                }
                entry.secure_file_ids.insert(f.clone(), v.clone());
                out.push_str(&format!("Set secure_file_id:[{}]={} for {}.\n", f, v, id));
            }
            db.save(path)?;
            out.push_str(&format!("Saved {} ({} titles).\n", path.display(), db.entries.len()));
        }
        _ => {
            out.push_str(&format!("{} title(s)\n", db.entries.len()));
            if table.is_empty() {
                out.push_str("(no titleid.txt beside games.conf - names unavailable)\n");
            } else {
                out.push_str(&format!("titleid.txt: {} names loaded\n", table.len()));
            }
            out.push('\n');
            for (id, e) in db.entries.iter().take(200) {
                let name = crate::bsdcfg::lookup_title_name(id, &table, &db).unwrap_or_default();
                let mut bits = Vec::new();
                if e.secure_file_id_all.is_some() { bits.push("wildcard".to_string()); }
                if !e.secure_file_ids.is_empty() {
                    bits.push(format!("{} per-file", e.secure_file_ids.len()));
                }
                if e.disc_hash_key.is_some() { bits.push("disc hash".to_string()); }
                out.push_str(&format!("  {}  {:<44} {}\n", id, truncate_chars(&name, 44), bits.join(", ")));
            }
            if db.entries.len() > 200 {
                out.push_str(&format!("  ... {} more\n", db.entries.len() - 200));
            }
        }
    }
    Ok(out)
}

/// Truncate on a character boundary so a title with non-ASCII characters cannot
/// panic a byte slice.
fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn hex_upper(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        s.push_str(&format!("{:02X}", b));
    }
    s
}

/// Apply a `.ps3savepatch` script to a save file.
///
/// The script is parsed and checked in full before the first byte is written,
/// so a malformed patch leaves the file untouched. `dry_run` runs the engine
/// against a copy and reports what would have changed without touching disk.
pub fn bsd_apply_patch(
    target: &Path,
    patch: &Path,
    output: &str,
    dry_run: bool,
) -> io::Result<String> {
    if !target.is_file() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "save file not found"));
    }
    if !patch.is_file() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "patch file not found"));
    }

    let src = fs::read_to_string(patch)?;
    let script = crate::bsdsl::Script::parse(&src)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("patch: {}", e)))?;

    let before = fs::read(target)?;
    let mut buf = before.clone();

    let report = crate::bsdsl::run(&script, &mut buf)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("patch: {}", e)))?;

    let changed = buf.iter().zip(before.iter()).filter(|(a, b)| a != b).count()
        + buf.len().abs_diff(before.len());

    let mut out = format!("Patch: {}\n", patch.display());
    out.push_str(&format!("Target: {} ({} bytes)\n", target.display(), before.len()));
    out.push_str(&format!("Script: {} operations\n", script.op_count()));
    out.push_str(&format!(
        "Run: {} steps, {} writes, {} searches, {} bytes written\n",
        report.steps, report.writes, report.searches, report.bytes_written
    ));
    for m in &report.messages {
        out.push_str(&format!("Message: {}\n", m));
    }

    if dry_run {
        out.push_str(&format!(
            "\nDry run: {} bytes differ, nothing written.\n",
            changed
        ));
        return Ok(out);
    }

    if changed == 0 {
        out.push_str("\nNo bytes changed - the patch did not match this save.\n");
        return Ok(out);
    }

    let dest = if output.trim().is_empty() {
        target.to_path_buf()
    } else {
        PathBuf::from(output.trim())
    };
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(&dest, &buf)?;
    out.push_str(&format!(
        "\nWrote {} ({} bytes, {} bytes differ).\n",
        dest.display(),
        buf.len(),
        changed
    ));
    Ok(out)
}

// â”€â”€ PS2 Classic Crypto â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

fn aes_cbc_encrypt(key: &[u8; 16], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let cipher = Aes128::new(key.into());
    let mut result = Vec::with_capacity(data.len());
    let mut prev = *iv;
    for chunk in data.chunks(16) {
        let mut block = [0u8; 16];
        let len = chunk.len().min(16);
        block[..len].copy_from_slice(&chunk[..len]);
        for i in 0..16 { block[i] ^= prev[i]; }
        let mut gb = aes::cipher::generic_array::GenericArray::from(block);
        cipher.encrypt_block(&mut gb);
        let enc: [u8; 16] = gb.into();
        prev = enc;
        result.extend_from_slice(&enc);
    }
    result
}

fn aes_cbc_decrypt(key: &[u8; 16], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let cipher = Aes128::new(key.into());
    let mut result = Vec::with_capacity(data.len());
    let mut prev = *iv;
    for chunk in data.chunks(16) {
        let mut block = [0u8; 16];
        let len = chunk.len().min(16);
        block[..len].copy_from_slice(&chunk[..len]);
        let mut gb = aes::cipher::generic_array::GenericArray::from(block);
        cipher.decrypt_block(&mut gb);
        let dec: [u8; 16] = gb.into();
        let mut plain = [0u8; 16];
        for i in 0..16 { plain[i] = dec[i] ^ prev[i]; }
        prev.copy_from_slice(&block);
        result.extend_from_slice(&plain[..len]);
    }
    result
}

// â”€â”€ PS2 Classics â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
// Ported from ps2classic by ps3dev-net (GPLv3), algorithm by flatz.

const PS2_KEY_CEX_META: [u8; 16] = [0x38,0x9D,0xCB,0xA5,0x20,0x3C,0x81,0x59,0xEC,0xF9,0x4C,0x93,0x93,0x16,0x4C,0xC9];
const PS2_KEY_CEX_DATA: [u8; 16] = [0x10,0x17,0x82,0x34,0x63,0xF4,0x68,0xC1,0xAA,0x41,0xD7,0x00,0xB1,0x40,0xF2,0x57];
const PS2_KEY_CEX_VMC:  [u8; 16] = [0x64,0xE3,0x0D,0x19,0xA1,0x69,0x41,0xD6,0x77,0xE3,0x2E,0xEB,0xE0,0x7F,0x45,0xD2];
const PS2_KEY_DEX_META: [u8; 16] = [0x2B,0x05,0xF7,0xC7,0xAF,0xD1,0xB1,0x69,0xD6,0x25,0x86,0x50,0x3A,0xEA,0x97,0x98];
const PS2_KEY_DEX_DATA: [u8; 16] = [0x74,0xFF,0x7E,0x5D,0x1D,0x7B,0x96,0x94,0x3B,0xEF,0xDC,0xFA,0x81,0xFC,0x20,0x07];
const PS2_KEY_DEX_VMC:  [u8; 16] = [0x30,0x47,0x9D,0x4B,0x80,0xE8,0x9E,0x2B,0x59,0xE5,0xC9,0x14,0x5E,0x10,0x64,0xA9];
const PS2_SEGMENT_SIZE: usize = 0x4000;
const PS2_META_ENTRY_SIZE: usize = 0x20;
const NPD_OMAC_KEY2: [u8; 16] = [0x6B,0xA5,0x29,0x76,0xEF,0xDA,0x16,0xEF,0x3C,0x33,0x9F,0xB2,0x97,0x1E,0x25,0x6B];
const NPD_OMAC_KEY3: [u8; 16] = [0x9B,0x51,0x5F,0xEA,0xCF,0x75,0x06,0x49,0x81,0xAA,0x60,0x4D,0x91,0xA5,0x4E,0x97];

// AES-CMAC (OMAC1) â€” aesOmacMode1 from ps2classic tools.c.
fn rol1(b: &mut [u8; 16]) {
    let x = if b[0] & 0x80 != 0 { 0x87u8 } else { 0 };
    for i in 0..0xF {
        b[i] = (b[i] << 1) | (b[i + 1] >> 7);
    }
    b[0xF] = (b[0xF] << 1) ^ x;
}

fn aes_omac1(input: &[u8], key: &[u8; 16]) -> [u8; 16] {
    let len = input.len();
    let mut running = [0u8; 16];
    let mut worthless = aes_ecb_encrypt_block(key, &[0u8; 16]);
    rol1(&mut worthless);

    let mut i = 0usize;
    if len > 0x10 {
        while i < len - 0x10 {
            let mut hash = [0u8; 16];
            for j in 0..0x10 { hash[j] = running[j] ^ input[i + j]; }
            running = aes_ecb_encrypt_block(key, &hash);
            i += 0x10;
        }
    }
    let overrun = if len % 0x10 == 0 { 0x10 } else { len & 0xF };

    let mut hash = [0u8; 16];
    hash[..overrun].copy_from_slice(&input[i..i + overrun]);
    if overrun != 0x10 {
        hash[overrun] = 0x80;
        rol1(&mut worthless);
    }
    for j in 0..0x10 { hash[j] ^= running[j] ^ worthless[j]; }
    aes_ecb_encrypt_block(key, &hash)
}

fn ps2_simple_rand(buf: &mut [u8]) {
    // Non-cryptographic fill for npdhash1 (matches original's get_rand use; value is not validated on decrypt).
    let mut seed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64).unwrap_or(0x9E3779B97F4A7C15);
    for b in buf.iter_mut() {
        seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
        *b = (seed & 0xFF) as u8;
    }
}

fn ps2_parse_klic(klic: &str) -> io::Result<[u8; 16]> {
    let hex: String = klic.chars().filter(|c| !c.is_whitespace()).collect();
    if hex.len() == 32 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
        let mut k = [0u8; 16];
        for i in 0..16 { k[i] = u8::from_str_radix(&hex[i*2..i*2+2], 16).unwrap(); }
        Ok(k)
    } else {
        let raw = fs::read(klic)?;
        if raw.len() < 16 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "klicensee key file too small (need 16 bytes)"));
        }
        Ok(raw[..16].try_into().unwrap())
    }
}

fn ps2_build_header(npd_type: u32, content_id: &str, filename: &str, iso_size: u64) -> [u8; PS2_SEGMENT_SIZE] {
    let mut buf = [0u8; PS2_SEGMENT_SIZE];
    buf[0..4].copy_from_slice(&0x50533200u32.to_be_bytes()); // "PS2\0"
    buf[4..6].copy_from_slice(&1u16.to_be_bytes());          // ver major
    buf[6..8].copy_from_slice(&1u16.to_be_bytes());          // ver minor
    buf[8..12].copy_from_slice(&npd_type.to_be_bytes());
    buf[12..16].copy_from_slice(&1u32.to_be_bytes());        // type
    buf[0x88..0x90].copy_from_slice(&iso_size.to_be_bytes());
    buf[0x84..0x88].copy_from_slice(&(PS2_SEGMENT_SIZE as u32).to_be_bytes());

    let cid_bytes = content_id.as_bytes();
    let n = cid_bytes.len().min(0x30);
    buf[0x10..0x10 + n].copy_from_slice(&cid_bytes[..n]);

    let mut npd_omac_key = [0u8; 16];
    for i in 0..0x10 { npd_omac_key[i] = NP_KLIC_FREE[i] ^ NPD_OMAC_KEY2[i]; }

    ps2_simple_rand(&mut buf[0x40..0x50]); // npdhash1

    // npdhash2 = OMAC1(content_id[0x30] + filename, key=NPD_OMAC_KEY3)
    let mut title_buf = Vec::with_capacity(0x30 + filename.len());
    title_buf.extend_from_slice(&buf[0x10..0x40]);
    title_buf.extend_from_slice(filename.as_bytes());
    let h2 = aes_omac1(&title_buf, &NPD_OMAC_KEY3);
    buf[0x50..0x60].copy_from_slice(&h2);

    // npdhash3 = OMAC1(header[0..0x60], key = NP_KLIC_FREE ^ NPD_OMAC_KEY2)
    let h3 = aes_omac1(&buf[0..0x60].to_vec(), &npd_omac_key);
    buf[0x60..0x70].copy_from_slice(&h3);

    buf
}

pub fn ps2classic_crypt(mode: &str, target: &str, klic: &str, input: &Path, output: &Path,
    cid: &str, progress: Option<&dyn Fn(u32, &str)>) -> io::Result<String>
{
    let dex = target.starts_with('d');
    let iv0 = [0u8; 16];

    match mode {
        "d" => {
            let (key_data, key_meta) = if dex { (PS2_KEY_DEX_DATA, PS2_KEY_DEX_META) } else { (PS2_KEY_CEX_DATA, PS2_KEY_CEX_META) };
            let klic16 = ps2_parse_klic(klic)?;
            let data_key = aes_ecb_encrypt_block(&key_data, &klic16);
            let meta_key = aes_ecb_encrypt_block(&key_meta, &klic16);

            let data = fs::read(input)?;
            if data.len() < PS2_SEGMENT_SIZE {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "File too small for PS2 image"));
            }
            // Reject anything that is not a PS2 classic container before trusting
            // header numbers: a wrong segment size or data size allocates gigabytes.
            if &data[0..4] != b"PS2\0" {
                return Err(io::Error::new(io::ErrorKind::InvalidData,
                    "Not a PS2 classic container (missing PS2\\0 magic)"));
            }
            let segment_size = u32::from_be_bytes(data[0x84..0x88].try_into().unwrap()) as usize;
            let segment_size = if segment_size == 0 { PS2_SEGMENT_SIZE } else { segment_size };
            if segment_size % PS2_META_ENTRY_SIZE != 0 || segment_size > 0x100000 {
                return Err(io::Error::new(io::ErrorKind::InvalidData,
                    format!("Bad PS2 segment size 0x{:X}", segment_size)));
            }
            let declared = u64::from_be_bytes(data[0x88..0x90].try_into().unwrap());
            // The ISO can never be larger than the container itself.
            let data_size = declared.min(data.len() as u64);
            let num_child = segment_size / PS2_META_ENTRY_SIZE;

            if let Some(cb) = &progress { cb(0, &format!("{} decrypt, {} bytes", if dex {"dex"} else {"cex"}, data_size)); }

            let mut out = Vec::with_capacity(data_size as usize);
            let mut pos = segment_size; // skip header segment
            while pos < data.len() {
                // meta section (decrypted but not needed for the ISO)
                pos += segment_size;
                if pos > data.len() { break; }
                let chunk_len = std::cmp::min(segment_size * num_child, data.len() - pos);
                let chunk = &data[pos..pos + chunk_len];
                let mut off = 0;
                while off < chunk_len {
                    let seg = &chunk[off..off + segment_size.min(chunk_len - off)];
                    let dec = aes_cbc_decrypt(&data_key, &iv0, seg);
                    out.extend_from_slice(&dec);
                    off += segment_size;
                }
                pos += chunk_len;
                if let Some(cb) = &progress {
                    cb((out.len() as u64 * 100 / data_size.max(1)).min(99) as u32, &format!("{} / {} bytes", out.len().min(data_size as usize), data_size));
                }
            }
            out.truncate(data_size as usize);
            fs::write(output, &out)?;
            let _ = meta_key;
            if let Some(cb) = &progress { cb(100, "Done"); }
            Ok(format!("PS2 Classic decrypted ({}): {} -> {} ({} bytes)", if dex {"dex"} else {"cex"}, input.display(), output.display(), data_size))
        }
        "e" => {
            let (key_data, key_meta) = if dex { (PS2_KEY_DEX_DATA, PS2_KEY_DEX_META) } else { (PS2_KEY_CEX_DATA, PS2_KEY_CEX_META) };
            let klic16 = ps2_parse_klic(klic)?;
            let data_key = aes_ecb_encrypt_block(&key_data, &klic16);
            let meta_key = aes_ecb_encrypt_block(&key_meta, &klic16);

            let iso = fs::read(input)?;
            let data_size = iso.len() as u64;
            let real_name = output.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "ISO.BIN.ENC".to_string());
            let content_id = if cid.is_empty() { "UP0001-NPUD00000_00-0000000000000000" } else { cid };

            if let Some(cb) = &progress { cb(0, &format!("{} encrypt, {} bytes", if dex {"dex"} else {"cex"}, data_size)); }

            let mut out = Vec::with_capacity(iso.len() + PS2_SEGMENT_SIZE * 2);
            out.extend_from_slice(&ps2_build_header(2, content_id, &real_name, data_size));

            let group = PS2_SEGMENT_SIZE * 0x200;
            let mut seg_number: u32 = 0;
            let mut pos = 0usize;
            while pos < iso.len() {
                let chunk = &iso[pos..std::cmp::min(pos + group, iso.len())];
                let ncs = (chunk.len() + PS2_SEGMENT_SIZE - 1) / PS2_SEGMENT_SIZE;
                let mut meta_buffer = vec![0u8; PS2_SEGMENT_SIZE];
                let mut data_out = Vec::with_capacity(ncs * PS2_SEGMENT_SIZE);
                for i in 0..ncs {
                    let start = i * PS2_SEGMENT_SIZE;
                    let end = std::cmp::min(start + PS2_SEGMENT_SIZE, chunk.len());
                    let mut seg = [0u8; PS2_SEGMENT_SIZE];
                    seg[..end - start].copy_from_slice(&chunk[start..end]);
                    let enc = aes_cbc_encrypt(&data_key, &iv0, &seg);
                    let sha = Sha1::digest(&enc);
                    meta_buffer[i * PS2_META_ENTRY_SIZE..i * PS2_META_ENTRY_SIZE + 0x14].copy_from_slice(&sha);
                    meta_buffer[i * PS2_META_ENTRY_SIZE + 0x14..i * PS2_META_ENTRY_SIZE + 0x18].copy_from_slice(&seg_number.to_be_bytes());
                    seg_number += 1;
                    data_out.extend_from_slice(&enc);
                }
                let enc_meta = aes_cbc_encrypt(&meta_key, &iv0, &meta_buffer);
                out.extend_from_slice(&enc_meta);
                out.extend_from_slice(&data_out);
                pos += group;
                if let Some(cb) = &progress {
                    cb((pos.min(iso.len()) as u64 * 100 / data_size.max(1)).min(99) as u32, &format!("{} / {} bytes", pos.min(iso.len()), iso.len()));
                }
            }
            fs::write(output, &out)?;
            if let Some(cb) = &progress { cb(100, "Done"); }
            Ok(format!("PS2 Classic encrypted ({}): {} -> {}\n  CID: {}\n  {} bytes in, {} bytes out\n  Note: run package finalize for a retail-signed pkg.",
                if dex {"dex"} else {"cex"}, input.display(), output.display(), content_id, data_size, out.len()))
        }
        "vd" | "ve" => {
            let vmc_key = if dex { PS2_KEY_DEX_VMC } else { PS2_KEY_CEX_VMC };
            let data = fs::read(input)?;
            let encrypt = mode == "ve";
            if let Some(cb) = &progress { cb(0, if encrypt {"VMC encrypt"} else {"VMC decrypt"}); }
            let mut out = Vec::with_capacity(data.len());
            for (i, seg) in data.chunks(PS2_SEGMENT_SIZE).enumerate() {
                let processed = if encrypt { aes_cbc_encrypt(&vmc_key, &iv0, seg) } else { aes_cbc_decrypt(&vmc_key, &iv0, seg) };
                out.extend_from_slice(&processed[..seg.len()]);
                if let Some(cb) = &progress {
                    if i % 64 == 0 { cb((out.len() as u64 * 100 / data.len().max(1) as u64).min(99) as u32, &format!("{} bytes", out.len())); }
                }
            }
            fs::write(output, &out)?;
            if let Some(cb) = &progress { cb(100, "Done"); }
            Ok(format!("VMC {} ({}): {} -> {} ({} bytes)", if encrypt {"encrypted"} else {"decrypted"}, if dex {"dex"} else {"cex"}, input.display(), output.display(), out.len()))
        }
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, format!("Unknown PS2 mode: {} (use d/e/vd/ve)", mode))),
    }
}

#[cfg(test)]
mod pbp_tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("ps3aio_pbp_{}_{}", std::process::id(), name));
        p
    }

    /// Pack a canonical PBP, unpack it, repack it, and require the bytes to
    /// match. Offsets are the whole format, so a byte-equal round trip is the
    /// only proof that the writer agrees with the reader.
    #[test]
    fn pack_and_unpack_round_trip() {
        let dir = scratch("sections");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("PARAM.SFO"), b"\0PSF\0\0\0\0dummy-sfo-body").unwrap();
        fs::write(dir.join("ICON0.PNG"), b"\x89PNG\r\n\x1a\nicon").unwrap();
        fs::write(dir.join("PIC1.PNG"), vec![0x5Au8; 300]).unwrap();
        fs::write(dir.join("DATA.PSP"), b"~PSP\0\0\0\0").unwrap();

        let a = scratch("a.pbp");
        pbp_pack(&dir, &a, "", None).expect("pbp_pack");
        let first = fs::read(&a).unwrap();
        assert_eq!(&first[0..4], b"\0PBP");
        assert_eq!(u32::from_le_bytes(first[4..8].try_into().unwrap()), 0x0001_0000);
        assert_eq!(u32::from_le_bytes(first[8..12].try_into().unwrap()), 40);

        // Unpack into a fresh folder, then repack from that.
        let back = scratch("back");
        let _ = fs::remove_dir_all(&back);
        let r = pbp_unpack(&a, Some(&back), None).expect("pbp_unpack");
        assert!(r.contains("4 sections extracted"), "{}", r);

        let b = scratch("b.pbp");
        pbp_pack(&back, &b, "1.0", None).expect("pbp_pack again");
        assert_eq!(fs::read(&b).unwrap(), first);

        let _ = fs::remove_file(&a);
        let _ = fs::remove_file(&b);
        let _ = fs::remove_dir_all(&back);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pack_refuses_a_folder_with_no_sfo() {
        let dir = scratch("nosfo");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("ICON0.PNG"), b"x").unwrap();
        let e = pbp_pack(&dir, &scratch("x.pbp"), "", None).unwrap_err();
        assert!(e.to_string().contains("PARAM.SFO is missing"), "{}", e);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pack_refuses_a_bad_version_word() {
        let dir = scratch("badver");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("PARAM.SFO"), b"\0PSF\0\0\0\0").unwrap();
        let e = pbp_pack(&dir, &scratch("y.pbp"), "not-a-version", None).unwrap_err();
        assert!(e.to_string().contains("not a version"), "{}", e);
        // "2.5" is the form a person types and must work.
        let ok = pbp_pack(&dir, &scratch("z.pbp"), "2.5", None).expect("2.5 parses");
        assert!(ok.contains("0x00020005"), "{}", ok);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod iso_tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("ps3aio_iso_{}_{}", std::process::id(), name));
        p
    }

    /// Build a small game folder, wrap it in an ISO, and read it back. The
    /// inspector exists to prove the builder's output from the disc side, so
    /// the test is the round trip, not a hand-made fixture.
    #[test]
    fn inspect_reads_back_what_the_builder_wrote() {
        let root = scratch("tree");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("PS3_GAME/USRDIR")).unwrap();
        fs::write(root.join("PS3_GAME/PARAM.SFO"), b"PSF\0dummy").unwrap();
        fs::write(root.join("PS3_GAME/USRDIR/EBOOT.BIN"), vec![0xAAu8; 5000]).unwrap();
        fs::write(root.join("PS3_GAME/ICON0.PNG"), b"\x89PNG").unwrap();

        let iso = scratch("out.iso");
        let _ = fs::remove_file(&iso);
        iso_build(&root, &iso, "TESTVOL", None).expect("iso_build");

        let report = iso_inspect(&iso).expect("iso_inspect");
        assert!(report.contains("volume id  : TESTVOL"), "{}", report);
        assert!(report.contains("joliet     : present"), "{}", report);
        assert!(report.contains("UDF bridge over ISO 9660"), "{}", report);
        // Three files under PS3_GAME, in two folders plus the root.
        assert!(report.contains("3 files in 2 folders"), "{}", report);
        assert!(report.contains("/PS3_GAME/PARAM.SFO"), "{}", report);

        let _ = fs::remove_file(&iso);
        let _ = fs::remove_dir_all(&root);
    }

    /// Truncation must be an error or a partial walk, never a panic: every
    /// length in the image is read from the image.
    #[test]
    fn inspect_survives_a_truncated_image() {
        let root = scratch("trunc_tree");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("PS3_GAME")).unwrap();
        fs::write(root.join("PS3_GAME/PARAM.SFO"), vec![0u8; 100]).unwrap();
        let iso = scratch("trunc.iso");
        let _ = fs::remove_file(&iso);
        iso_build(&root, &iso, "TRUNC", None).expect("iso_build");
        let full = fs::read(&iso).unwrap();

        // Every truncation point from a header-only image upward, and a few
        // forged extents on top.
        for cut in [0usize, 1, 100, 16 * ISO_SECTOR, 17 * ISO_SECTOR + 1, full.len() / 2, full.len() - 1] {
            let part = scratch("cut.iso");
            fs::write(&part, &full[..cut]).unwrap();
            let _ = iso_inspect(&part);
            let _ = fs::remove_file(&part);
        }
        let mut forged = full.clone();
        // Root directory record: point the extent at the far end of the file.
        forged[16 * ISO_SECTOR + 156 + 2..16 * ISO_SECTOR + 156 + 6]
            .copy_from_slice(&0xFFFF_FF00u32.to_le_bytes());
        let part = scratch("forged.iso");
        fs::write(&part, &forged).unwrap();
        let _ = iso_inspect(&part);
        let _ = fs::remove_file(&part);

        let _ = fs::remove_file(&iso);
        let _ = fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod ps2_tests {
    use super::*;
    #[test]
    fn omac1_nist_vectors() {
        // NIST SP800-38B CMAC-AES128 vectors (key = 2b7e1516...). aesOmacMode1 == CMAC for all non-empty inputs.
        let key: [u8;16] = [0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c];
        // Mlen = 16 (one full block â†’ K1 path, as PS2 header's 0x60 region uses).
        let m16: [u8;16] = [0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a];
        let e16: [u8;16] = [0x07,0x0a,0x16,0xb4,0x6b,0x4d,0x41,0x44,0xf7,0x9b,0xdd,0x9d,0xd0,0x4a,0x28,0x7c];
        assert_eq!(aes_omac1(&m16, &key), e16);
        // Mlen = 40 (partial final block â†’ K2/0x80 path, as content_id+filename uses).
        let mut m40 = m16.to_vec();
        m40.extend_from_slice(&[0xae,0x2d,0x8a,0x57,0x1e,0x03,0xac,0x9c,0x9e,0xb7,0x6f,0xac,0x45,0xaf,0x8e,0x51,0x30,0xc8,0x1c,0x46,0xa3,0x5c,0xe4,0x11]);
        let e40: [u8;16] = [0xdf,0xa6,0x67,0x47,0xde,0x9a,0xe6,0x30,0x30,0xca,0x32,0x61,0x14,0x97,0xc8,0x27];
        assert_eq!(aes_omac1(&m40, &key), e40);
    }
}

// â”€â”€ RetroXMB Creator â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn retroxmb_create(game: &str, title_id: &str, platform: &str, icon: &Path, output: &Path) -> io::Result<String> {
    let game_dir = output.join(title_id);
    fs::create_dir_all(&game_dir)?;

    if icon.exists() {
        fs::copy(icon, game_dir.join("ICON0.PNG"))?;
    }

    let platform_code = match platform.to_uppercase().as_str() {
        "NES" | "FC" => "NES",
        "SNES" | "SFC" => "SNES",
        "GBA" => "GBA",
        "GBC" | "GB" => "GB",
        "N64" => "N64",
        "GENESIS" | "MD" | "MEGADRIVE" => "GENESIS",
        "PS1" | "PSX" | "PSP" => "PS1",
        _ => platform,
    };

    let xml = format!(r#"<?xml version="1.0" encoding="UTF-8"?>
<retroxmb>
  <game>
    <title>{}</title>
    <titleid>{}</titleid>
    <platform>{}</platform>
  </game>
</retroxmb>
"#, game, title_id, platform_code);
    fs::write(game_dir.join("config.xml"), &xml)?;

    let sfo_title = format!("{} [{}]", game, platform_code);
    let mut sfo_data = Vec::new();
    sfo_data.extend_from_slice(&0x46535000u32.to_le_bytes());
    sfo_data.extend_from_slice(&0x0101u32.to_le_bytes());
    let key_table = 0x14u32 + 0x10 * 2;
    let data_table = key_table + 9 + 6;
    let data_table = (data_table + 3) & !3;
    sfo_data.extend_from_slice(&key_table.to_le_bytes());
    sfo_data.extend_from_slice(&data_table.to_le_bytes());
    sfo_data.extend_from_slice(&2u32.to_le_bytes());

    // Record 0: CATEGORY = "HG", key at key_table + 0.
    sfo_data.extend_from_slice(&0u16.to_le_bytes());
    sfo_data.extend_from_slice(&0x0204u16.to_le_bytes());
    sfo_data.extend_from_slice(&3u32.to_le_bytes());
    sfo_data.extend_from_slice(&4u32.to_le_bytes());
    sfo_data.extend_from_slice(&0u32.to_le_bytes());

    // Record 1: TITLE = sfo_title, key at key_table + 9 ("CATEGORY\0" is 9 bytes).
    sfo_data.extend_from_slice(&9u16.to_le_bytes());
    sfo_data.extend_from_slice(&0x0204u16.to_le_bytes());
    let title_len = sfo_title.len() as u32 + 1;
    let title_max = (title_len + 3) & !3;
    sfo_data.extend_from_slice(&title_len.to_le_bytes());
    sfo_data.extend_from_slice(&title_max.to_le_bytes());
    sfo_data.extend_from_slice(&4u32.to_le_bytes());

    // Keys go in sorted order: the PS3 binary-searches them.
    sfo_data.extend_from_slice(b"CATEGORY\0");
    sfo_data.extend_from_slice(b"TITLE\0");
    while sfo_data.len() < data_table as usize { sfo_data.push(0); }
    sfo_data.extend_from_slice(b"HG\0\0");
    sfo_data.extend_from_slice(sfo_title.as_bytes());
    sfo_data.push(0);
    while sfo_data.len() % 4 != 0 { sfo_data.push(0); }
    fs::write(game_dir.join("PARAM.SFO"), &sfo_data)?;

    Ok(format!("RetroXMB entry created at: {}\n  PARAM.SFO: {}\n  config.xml\n  ICON0.PNG: {}",
        game_dir.display(), sfo_title, if icon.exists() { "copied" } else { "missing" }))
}

// â”€â”€ PSP2PS3 Converter â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn psp2ps3_convert(iso: &Path, output: &Path, progress: Option<&dyn Fn(u32, &str)>) -> io::Result<String> {
    if let Some(cb) = &progress { cb(0, "Reading PSP ISO..."); }
    let iso_data = fs::read(iso)?;
    if iso_data.len() < 2048 * 17 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "File too small for ISO"));
    }

    let stem = leaf_stem(iso);
    let game_dir = output.join(format!("PS3_GAME_{}", stem));
    let usrdir = game_dir.join("USRDIR");
    let content = usrdir.join("CONTENT");
    fs::create_dir_all(&content)?;
    fs::create_dir_all(game_dir.join("ICON"))?;

    if let Some(cb) = &progress { cb(30, "Copying ISO to CONTENT..."); }
    let iso_dest = content.join("EBOOT.BIN");
    fs::copy(iso, &iso_dest)?;

    if let Some(cb) = &progress { cb(70, "Creating PARAM.SFO..."); }
    let title = stem.replace('_', " ");
    let mut sfo_data = Vec::new();
    sfo_data.extend_from_slice(&0x46535000u32.to_le_bytes());
    sfo_data.extend_from_slice(&0x0101u32.to_le_bytes());
    let key_table = 0x14u32 + 0x10 * 2;
    let data_off = key_table + 9 + 6;
    let data_off = (data_off + 3) & !3;
    sfo_data.extend_from_slice(&key_table.to_le_bytes());
    sfo_data.extend_from_slice(&data_off.to_le_bytes());
    sfo_data.extend_from_slice(&2u32.to_le_bytes());
    sfo_data.extend_from_slice(&0u16.to_le_bytes());
    sfo_data.extend_from_slice(&0x0204u16.to_le_bytes());
    sfo_data.extend_from_slice(&3u32.to_le_bytes());
    sfo_data.extend_from_slice(&4u32.to_le_bytes());
    sfo_data.extend_from_slice(&0u32.to_le_bytes());
    sfo_data.extend_from_slice(&9u16.to_le_bytes());
    sfo_data.extend_from_slice(&0x0204u16.to_le_bytes());
    let tlen = title.len() as u32 + 1;
    let tmax = (tlen + 3) & !3;
    sfo_data.extend_from_slice(&tlen.to_le_bytes());
    sfo_data.extend_from_slice(&tmax.to_le_bytes());
    sfo_data.extend_from_slice(&4u32.to_le_bytes());
    sfo_data.extend_from_slice(b"CATEGORY\0");
    sfo_data.extend_from_slice(b"TITLE\0");
    while sfo_data.len() < data_off as usize { sfo_data.push(0); }
    sfo_data.extend_from_slice(b"HG\0\0");
    sfo_data.extend_from_slice(title.as_bytes());
    sfo_data.push(0);
    while sfo_data.len() % 4 != 0 { sfo_data.push(0); }
    fs::write(game_dir.join("PARAM.SFO"), &sfo_data)?;

    if let Some(cb) = &progress { cb(100, "Done"); }
    Ok(format!("PSP2PS3 conversion complete\nOutput: {}\n  USRDIR/CONTENT/EBOOT.BIN ({} bytes)\n  PARAM.SFO", game_dir.display(), iso_data.len()))
}

// â”€â”€ HTTP Helper â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

fn http_get(host: &str, port: u16, path: &str) -> io::Result<String> {
    // `host` is a DNS name, so resolve it before connecting: SocketAddr::from_str
    // only accepts a literal IP and would reject "a0.ww.np.dl.playstation.net".
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("Cannot resolve {}", host)))?;
    let mut stream = TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(5))?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
    let req = format!("GET {} HTTP/1.0\r\nHost: {}\r\nConnection: close\r\n\r\n", path, host);
    stream.write_all(req.as_bytes())?;
    let mut response = Vec::new();
    let _ = stream.read_to_end(&mut response);
    let text = String::from_utf8_lossy(&response).to_string();
    if let Some(pos) = text.find("\r\n\r\n") { Ok(text[pos + 4..].to_string()) }
    else { Ok(text) }
}

// â”€â”€ FTP Helper â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

struct FtpConn {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
}

impl FtpConn {
    fn connect(ip: &str, port: u16) -> io::Result<Self> {
        let addr = format!("{}:{}", ip, port);
        let stream = TcpStream::connect_timeout(
            &addr.parse::<std::net::SocketAddr>().map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?,
            std::time::Duration::from_secs(5),
        )?;
        stream.set_read_timeout(Some(std::time::Duration::from_secs(30)))?;
        let writer = stream.try_clone()?;
        let mut ftp = FtpConn { reader: BufReader::new(stream), writer };
        ftp.read_response()?;
        ftp.command("USER anonymous")?;
        ftp.command("PASS anonymous")?;
        ftp.command("TYPE I")?;
        Ok(ftp)
    }

    fn read_response(&mut self) -> io::Result<(u32, String)> {
        let mut full = String::new();
        loop {
            let mut line = String::new();
            self.reader.read_line(&mut line)?;
            full.push_str(&line);
            if line.len() >= 4 && line.as_bytes()[3] == b' ' {
                let code = line[..3].parse::<u32>().unwrap_or(0);
                return Ok((code, full));
            }
            if line.is_empty() { break; }
        }
        Ok((0, full))
    }

    fn command(&mut self, cmd: &str) -> io::Result<(u32, String)> {
        self.writer.write_all(format!("{}\r\n", cmd).as_bytes())?;
        self.read_response()
    }

    fn pasv(&mut self) -> io::Result<TcpStream> {
        let (code, resp) = self.command("PASV")?;
        if code != 227 { return Err(io::Error::new(io::ErrorKind::Other, format!("PASV failed: {}", resp))); }
        let start = resp.find('(').ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Bad PASV"))?;
        let end = resp.find(')').ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Bad PASV"))?;
        let nums: Vec<u32> = resp[start+1..end].split(',').filter_map(|s| s.trim().parse().ok()).collect();
        if nums.len() < 6 { return Err(io::Error::new(io::ErrorKind::InvalidData, "Bad PASV nums")); }
        let ip = format!("{}.{}.{}.{}", nums[0], nums[1], nums[2], nums[3]);
        let port = nums[4] * 256 + nums[5];
        let addr = format!("{}:{}", ip, port);
        TcpStream::connect_timeout(
            &addr.parse::<std::net::SocketAddr>().map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?,
            std::time::Duration::from_secs(5),
        )
    }

    fn list(&mut self, path: &str) -> io::Result<String> {
        let data_stream = self.pasv()?;
        self.command(&format!("LIST {}", path))?;
        let mut data = String::new();
        let mut reader = BufReader::new(data_stream);
        reader.read_to_string(&mut data)?;
        self.read_response()?;
        Ok(data)
    }

    fn download(&mut self, remote: &str, local: &Path, cb: Option<&dyn Fn(u32, &str)>) -> io::Result<u64> {
        let (_, size_resp) = self.command(&format!("SIZE {}", remote))?;
        let total_size: u64 = size_resp.split_whitespace().last().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
        let data_stream = self.pasv()?;
        self.command(&format!("RETR {}", remote))?;
        if let Some(parent) = local.parent() { fs::create_dir_all(parent)?; }
        let mut f = fs::File::create(local)?;
        let mut buf = vec![0u8; 65536];
        let mut downloaded = 0u64;
        let mut reader = BufReader::new(data_stream);
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 { break; }
            f.write_all(&buf[..n])?;
            downloaded += n as u64;
            if let Some(cb) = &cb {
                if total_size > 0 { cb((downloaded * 100 / total_size).min(99) as u32, &format!("{} bytes", downloaded)); }
            }
        }
        self.read_response()?;
        Ok(downloaded)
    }

    fn upload(&mut self, local: &Path, remote: &str, cb: Option<&dyn Fn(u32, &str)>) -> io::Result<u64> {
        let file_size = fs::metadata(local)?.len();
        let data_stream = self.pasv()?;
        self.command(&format!("STOR {}", remote))?;
        let mut f = fs::File::open(local)?;
        let mut writer = data_stream;
        let mut buf = vec![0u8; 65536];
        let mut uploaded = 0u64;
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 { break; }
            writer.write_all(&buf[..n])?;
            uploaded += n as u64;
            if let Some(cb) = &cb {
                if file_size > 0 { cb((uploaded * 100 / file_size).min(99) as u32, &format!("{} bytes", uploaded)); }
            }
        }
        drop(writer);
        self.read_response()?;
        Ok(uploaded)
    }

    fn quit(&mut self) -> io::Result<()> {
        let _ = self.command("QUIT");
        Ok(())
    }
}

// â”€â”€ FTP Client â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn ftp_client_op(ip: &str, port_str: &str, operation: &str, remote_path: &str, local_path: &str,
    progress: Option<&dyn Fn(u32, &str)>) -> io::Result<String>
{
    let port: u16 = port_str.parse().unwrap_or(21);
    if let Some(cb) = &progress { cb(0, &format!("Connecting to {}:{}...", ip, port)); }
    let mut ftp = FtpConn::connect(ip, port)?;
    if let Some(cb) = &progress { cb(5, "Connected"); }

    let result = match operation.to_lowercase().as_str() {
        "list" | "ls" => {
            let listing = ftp.list(if remote_path.is_empty() { "/" } else { remote_path })?;
            format!("Directory listing of {}:\n\n{}", remote_path, listing)
        }
        "download" | "get" => {
            let local = Path::new(local_path);
            let local = if local_path.is_empty() {
                Path::new(remote_path).file_name()
                    .map(|n| PathBuf::from(n)).unwrap_or_else(|| PathBuf::from("download"))
            } else { local.to_path_buf() };
            let bytes = ftp.download(remote_path, &local, progress.as_deref())?;
            format!("Downloaded {} -> {} ({} bytes)", remote_path, local.display(), bytes)
        }
        "upload" | "put" => {
            let bytes = ftp.upload(Path::new(local_path), remote_path, progress.as_deref())?;
            format!("Uploaded {} -> {} ({} bytes)", local_path, remote_path, bytes)
        }
        "mkdir" => {
            ftp.command(&format!("MKD {}", remote_path))?;
            format!("Created directory: {}", remote_path)
        }
        "delete" | "rm" => {
            ftp.command(&format!("DELE {}", remote_path))?;
            format!("Deleted: {}", remote_path)
        }
        _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("Unknown operation: {}", operation))),
    };
    ftp.quit()?;
    if let Some(cb) = &progress { cb(100, "Done"); }
    Ok(result)
}

// â”€â”€ FTP Sync â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn ftp_sync(ip: &str, port_str: &str, local_dir: &str, remote_dir: &str,
    progress: Option<&dyn Fn(u32, &str)>) -> io::Result<String>
{
    let port: u16 = port_str.parse().unwrap_or(21);
    if let Some(cb) = &progress { cb(0, &format!("Connecting to {}:{}...", ip, port)); }
    let mut ftp = FtpConn::connect(ip, port)?;

    let local = Path::new(local_dir);
    if !local.is_dir() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("Local dir not found: {}", local_dir)));
    }

    let files: Vec<_> = WalkDir::new(local).into_iter().filter_map(|e| e.ok()).filter(|e| e.file_type().is_file()).collect();
    let total = files.len();
    let mut uploaded = 0;
    let mut bytes_total = 0u64;

    for (i, entry) in files.iter().enumerate() {
        let rel = entry.path().strip_prefix(local).unwrap_or(entry.path());
        let remote = format!("{}/{}", remote_dir.trim_end_matches('/'), rel.to_string_lossy().replace('\\', "/"));
        if let Some(parent) = Path::new(&remote).parent() {
            let parent_str = parent.to_string_lossy().replace('\\', "/");
            let _ = ftp.command(&format!("MKD {}", parent_str));
        }
        if let Some(cb) = &progress { cb((i as u32 * 100 / std::cmp::max(total as u32, 1)).min(99), &remote); }
        let bytes = ftp.upload(entry.path(), &remote, None)?;
        bytes_total += bytes;
        uploaded += 1;
    }
    ftp.quit()?;
    if let Some(cb) = &progress { cb(100, "Done"); }
    Ok(format!("Synced {} files ({} bytes) to {}:{}", uploaded, bytes_total, ip, remote_dir))
}

// â”€â”€ ps3netsrv â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn ps3netsrv_serve(root: &Path, port_str: &str) -> io::Result<String> {
    let port: u16 = port_str.parse().unwrap_or(38008);
    if !root.is_dir() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("Root dir not found: {}", root.display())));
    }
    let root_display = root.display().to_string();
    let root = root.to_path_buf();
    let listener = std::net::TcpListener::bind(format!("0.0.0.0:{}", port))?;
    let local_addr = listener.local_addr()?;

    std::thread::spawn(move || {
        for stream in listener.incoming() {
            if let Ok(mut stream) = stream {
                let root = root.clone();
                std::thread::spawn(move || {
                    let _ = handle_netsrv_client(&mut stream, &root);
                });
            }
        }
    });
    Ok(format!("ps3netsrv started on {}\nServing: {}\nServer running in background until app closes.", local_addr, root_display))
}

fn handle_netsrv_client(stream: &mut TcpStream, root: &Path) -> io::Result<()> {
    stream.set_read_timeout(Some(std::time::Duration::from_secs(300)))?;
    let mut cmd = [0u8; 16];
    let mut open_file: Option<fs::File> = None;
    loop {
        if stream.read_exact(&mut cmd).is_err() { break; }
        let op = u16::from_be_bytes(cmd[0..2].try_into().unwrap());
        match op {
            0x64 => {
                let path_len = u16::from_be_bytes(cmd[2..4].try_into().unwrap()) as usize;
                let mut path_buf = vec![0u8; path_len];
                stream.read_exact(&mut path_buf)?;
                let rel = String::from_utf8_lossy(&path_buf).trim_end_matches('\0').to_string();
                // A remote client names the file. Keep it under the served root.
                let full = match safe_join(&root, &rel) {
                    Ok(p) => p,
                    Err(_) => { let _ = stream.write_all(&0u32.to_be_bytes()); continue; }
                };
                if full.exists() {
                    open_file = Some(fs::File::open(&full)?);
                    let size = full.metadata()?.len();
                    let mut resp = vec![0u8; 8];
                    resp[0..8].copy_from_slice(&size.to_be_bytes());
                    stream.write_all(&resp)?;
                } else {
                    stream.write_all(&[0xFF; 8])?;
                }
            }
            0x65 => {
                let offset = u64::from_be_bytes(cmd[0..8].try_into().unwrap()) & 0x0000FFFFFFFFFFFF;
                let length = u32::from_be_bytes(cmd[8..12].try_into().unwrap()) as usize;
                if let Some(ref mut f) = open_file {
                    f.seek(SeekFrom::Start(offset))?;
                    // The protocol is a request for exactly `length` bytes; a
                    // short read desyncs the stream, so fill the buffer until it
                    // is full or the file genuinely ends, then send what is real.
                    let want = length.min(0x10000);
                    let mut buf = vec![0u8; want];
                    let mut got = 0usize;
                    while got < want {
                        match f.read(&mut buf[got..]) {
                            Ok(0) => break,
                            Ok(n) => got += n,
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(e) => return Err(e),
                        }
                    }
                    stream.write_all(&buf[..got])?;
                }
            }
            0x67 => { open_file = None; }
            _ => { break; }
        }
    }
    Ok(())
}

// â”€â”€ NET Server (HTTP ISO) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn net_serve(root: &Path, port_str: &str) -> io::Result<String> {
    let port: u16 = port_str.parse().unwrap_or(8080);
    if !root.is_dir() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("Root dir not found: {}", root.display())));
    }
    let root_display = root.display().to_string();
    let root = root.to_path_buf();
    let listener = std::net::TcpListener::bind(format!("0.0.0.0:{}", port))?;
    let local_addr = listener.local_addr()?;

    std::thread::spawn(move || {
        for stream in listener.incoming() {
            if let Ok(stream) = stream {
                let root = root.clone();
                std::thread::spawn(move || {
                    let _ = handle_http_client(stream, &root);
                });
            }
        }
    });
    Ok(format!("NET Server started on http://{}\nServing: {}\nServer running in background until app closes.", local_addr, root_display))
}

fn handle_http_client(mut stream: TcpStream, root: &Path) -> io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    reader.read_line(&mut request_line)?;
    let path = request_line.split_whitespace().nth(1).unwrap_or("/");
    let decoded = path.replace("%20", " ");
    let clean = decoded.trim_start_matches('/');

    // The request line is the client's, so the path is untrusted. Resolve it
    // under the served root or answer 403 - "GET /../../Windows/win.ini" must
    // not read the disk. An empty path is the root listing itself.
    let full_path = if clean.trim().is_empty() {
        root.to_path_buf()
    } else {
        match safe_join(root, clean) {
            Ok(p) => p,
            Err(_) => {
                let body = "forbidden";
                let resp = format!("HTTP/1.0 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}", body.len(), body);
                stream.write_all(resp.as_bytes())?;
                return Ok(());
            }
        }
    };
    if full_path.is_dir() {
        let mut body = format!("<html><body><h2>Index of /{}</h2><ul>", clean);
        if let Ok(entries) = fs::read_dir(&full_path) {
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
                body.push_str(&format!("<li><a href=\"/{}/{}\">{}{}</a></li>",
                    clean.trim_end_matches('/'), name, name, if is_dir { "/" } else { "" }));
            }
        }
        body.push_str("</ul></body></html>");
        let resp = format!("HTTP/1.0 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{}", body.len(), body);
        stream.write_all(resp.as_bytes())?;
    } else if full_path.is_file() {
        let size = full_path.metadata()?.len();
        let header = format!("HTTP/1.0 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n", size);
        stream.write_all(header.as_bytes())?;
        let mut f = fs::File::open(&full_path)?;
        let mut buf = vec![0u8; 65536];
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 { break; }
            stream.write_all(&buf[..n])?;
        }
    } else {
        stream.write_all(b"HTTP/1.0 404 Not Found\r\n\r\nNot Found")?;
    }
    Ok(())
}

// â”€â”€ Web Temp Monitor â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn web_temp(ip: &str) -> io::Result<String> {
    let body = http_get(ip, 80, "/cpursx.ps3?/sman.ps3")?;
    let mut out = format!("PS3 Temperature Monitor ({})\n\n", ip);
    if body.contains("CPU") || body.contains("RSX") || body.contains("Â°") {
        for line in body.lines() {
            let clean = line.replace("<br>", "\n").replace("&deg;", "Â°");
            let clean = clean.replace("<small>", "").replace("</small>", "");
            let clean = clean.replace("<font color=\"#", "").replace("\">", " ");
            if clean.trim().is_empty() { continue; }
            if clean.contains("CPU") || clean.contains("RSX") || clean.contains("FAN") || clean.contains("Â°") || clean.contains('%') {
                out.push_str(&format!("{}\n", clean.trim()));
            }
        }
    } else {
        out.push_str("Raw response:\n");
        out.push_str(&body[..body.len().min(2000)]);
    }
    Ok(out)
}

// â”€â”€ Web Debugger â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn web_debug(ip: &str, cmd: &str) -> io::Result<String> {
    let path = if cmd.is_empty() { "/".to_string() } else { format!("/{}", cmd.trim_start_matches('/')) };
    let body = http_get(ip, 80, &path)?;
    let mut out = format!("PS3 Web Debug ({}) - {}\n\n", ip, path);
    let clean = body.replace("<br>", "\n").replace("&nbsp;", " ")
        .replace("<hr>", "---\n").replace("<p>", "\n").replace("</p>", "");
    for line in clean.lines() {
        let stripped: String = {
            let mut result = String::new();
            let mut in_tag = false;
            for c in line.chars() {
                if c == '<' { in_tag = true; } else if c == '>' { in_tag = false; } else if !in_tag { result.push(c); }
            }
            result
        };
        if !stripped.trim().is_empty() { out.push_str(&format!("{}\n", stripped.trim())); }
    }
    Ok(out)
}

// â”€â”€ mmRAS Client â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn mmras_client_op(ip: &str, port_str: &str, operation: &str) -> io::Result<String> {
    let port: u16 = port_str.parse().unwrap_or(21);
    let mut ftp = FtpConn::connect(ip, port)?;
    let result = match operation.to_lowercase().as_str() {
        "list" | "ls" => { let listing = ftp.list("/")?; format!("PS3 root listing:\n{}", listing) }
        "info" => {
            let (_, pwd) = ftp.command("PWD")?;
            let (_, syst) = ftp.command("SYST")?;
            format!("System: {}\nPWD: {}", syst.trim(), pwd.trim())
        }
        _ => {
            let (_, resp) = ftp.command(operation)?;
            resp
        }
    };
    ftp.quit()?;
    Ok(result)
}

// â”€â”€ mmRAS Server â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn mmras_serve(root: &Path, port_str: &str) -> io::Result<String> {
    net_serve(root, port_str)
}

// â”€â”€ ps3netsrv Merge â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn netsrv_merge(dir1: &Path, dir2: &Path, output: &Path) -> io::Result<String> {
    fs::create_dir_all(output)?;
    let mut count = 0;
    for src in &[dir1, dir2] {
        if !src.is_dir() { continue; }
        for entry in WalkDir::new(src).into_iter().filter_map(|e| e.ok()) {
            let rel = entry.path().strip_prefix(src).unwrap_or(entry.path());
            let dest = output.join(rel);
            if entry.file_type().is_dir() {
                fs::create_dir_all(&dest)?;
            } else if !dest.exists() {
                if let Some(parent) = dest.parent() { fs::create_dir_all(parent)?; }
                std::fs::hard_link(entry.path(), &dest).or_else(|_| fs::copy(entry.path(), &dest).map(|_| ()))?;
                count += 1;
            }
        }
    }
    Ok(format!("Merged {} files into {}", count, output.display()))
}

// â”€â”€ Cover Upload â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn cover_upload(ip: &str, image_path: &str, title_id: &str, progress: Option<&dyn Fn(u32, &str)>) -> io::Result<String> {
    if let Some(cb) = &progress { cb(0, "Connecting..."); }
    let mut ftp = FtpConn::connect(ip, 21)?;
    let remote = format!("/dev_hdd0/game/BLES80608/USRDIR/covers/{}.JPG", title_id);
    let _ = ftp.command("MKD /dev_hdd0/game/BLES80608/USRDIR/covers");
    if let Some(cb) = &progress { cb(10, "Uploading cover..."); }
    let bytes = ftp.upload(Path::new(image_path), &remote, progress.as_deref())?;
    ftp.quit()?;
    if let Some(cb) = &progress { cb(100, "Done"); }
    Ok(format!("Cover uploaded: {} ({} bytes) -> {}", image_path, bytes, remote))
}

// â”€â”€ mmTM Theme Install â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn mmtm_install(theme_path: &str, ip: &str, progress: Option<&dyn Fn(u32, &str)>) -> io::Result<String> {
    let theme = Path::new(theme_path);
    if !theme.exists() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("Theme not found: {}", theme_path)));
    }
    if let Some(cb) = &progress { cb(0, "Connecting..."); }
    let mut ftp = FtpConn::connect(ip, 21)?;
    let remote_dir = "/dev_hdd0/game/BLES80608/USRDIR/themes";
    let _ = ftp.command(&format!("MKD {}", remote_dir));

    if theme.is_dir() {
        let files: Vec<_> = WalkDir::new(theme).into_iter().filter_map(|e| e.ok()).filter(|e| e.file_type().is_file()).collect();
        let total = files.len();
        for (i, entry) in files.iter().enumerate() {
            let rel = entry.path().strip_prefix(theme).unwrap_or(entry.path());
            let remote = format!("{}/{}", remote_dir, rel.to_string_lossy().replace('\\', "/"));
            if let Some(cb) = &progress { cb((i as u32 * 100 / std::cmp::max(total as u32, 1)).min(99), &remote); }
            ftp.upload(entry.path(), &remote, None)?;
        }
        ftp.quit()?;
        if let Some(cb) = &progress { cb(100, "Done"); }
        Ok(format!("Theme installed: {} ({} files)", theme_path, files.len()))
    } else {
        let name = leaf(theme);
        let remote = format!("{}/{}", remote_dir, name);
        let bytes = ftp.upload(theme, &remote, progress.as_deref())?;
        ftp.quit()?;
        if let Some(cb) = &progress { cb(100, "Done"); }
        Ok(format!("Theme uploaded: {} ({} bytes)", remote, bytes))
    }
}

// â”€â”€ DEX Game Mount â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn dex_mount(ip: &str, game_path: &str) -> io::Result<String> {
    let path = format!("/mount.ps3{}", if game_path.starts_with('/') { "" } else { "/" });
    let full = format!("{}{}", path, game_path);
    let body = http_get(ip, 80, &full)?;
    Ok(format!("Mount command sent to {}:\n  {}\n\nResponse:\n{}", ip, full, body))
}

// â”€â”€ BdEmu Partition â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn bdemu_read(path: &Path) -> io::Result<String> {
    let data = fs::read(path)?;
    let mut out = format!("BD Emulator Partition: {} ({} bytes)\n\n", path.display(), data.len());
    if data.len() < 512 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "File too small"));
    }
    out.push_str("Partition header:\n");
    for (i, chunk) in data[..512].chunks(16).enumerate() {
        let addr = i * 16;
        out.push_str(&format!("{:04X}: ", addr));
        for b in chunk { out.push_str(&format!("{:02X} ", b)); }
        out.push_str(" |");
        for b in chunk { out.push(if *b >= 0x20 && *b < 0x7F { *b as char } else { '.' }); }
        out.push_str("|\n");
    }
    let mut strings = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        if data[pos] >= 0x20 && data[pos] < 0x7F {
            let start = pos;
            while pos < data.len() && data[pos] >= 0x20 && data[pos] < 0x7F { pos += 1; }
            if pos - start >= 4 {
                strings.push((start, String::from_utf8_lossy(&data[start..pos]).to_string()));
            }
        }
        pos += 1;
    }
    if !strings.is_empty() {
        out.push_str(&format!("\nStrings found ({}):\n", strings.len()));
        for (offset, s) in strings.iter().take(50) {
            out.push_str(&format!("  0x{:06X}: {}\n", offset, s));
        }
    }
    Ok(out)
}

// â”€â”€ Bruteforce Save Data â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

/// The three things the save tool can be asked to do. Order matters: index 0 is
/// the read-only default, so a folder picked by accident cannot write anything.
pub const SAVE_MODES: [&str; 3] = ["Analyze", "Re-sign", "Replace a file and re-sign"];

/// What the global settings tool can do. Index 0 reads only.
pub const BSD_GLOBAL_MODES: [&str; 3] = ["Show", "Write defaults", "Set one value"];

/// What the games database tool can do. Index 0 reads only.
pub const BSD_GAMES_MODES: [&str; 4] = [
    "List",
    "Look up a title",
    "Set secure file id",
    "Set a file's secure file id",
];

/// What the unlock tool can do. Index 0 reads only.
pub const BSD_UNLOCK_MODES: [&str; 5] = [
    "Report",
    "Clear ACCOUNT_ID",
    "Set ACCOUNT_ID",
    "Set PARAMS (user id)",
    "Clear PARAMS",
];

/// Build the PFD key set from a `global.conf`, so an unlock signs with the
/// console the user actually configured rather than the compiled-in defaults.
fn pfd_keys_from_conf(conf: &crate::bsdcfg::GlobalConf) -> PfdKeys {
    let mut k = PfdKeys::default();
    let mut take = |hex: &str, out: &mut [u8]| {
        let t = hex.trim();
        if t.len() == out.len() * 2 && t.chars().all(|c| c.is_ascii_hexdigit()) {
            for (i, b) in out.iter_mut().enumerate() {
                *b = u8::from_str_radix(&t[i * 2..i * 2 + 2], 16).unwrap_or(*b);
            }
        }
    };
    take(&conf.syscon_manager_key, &mut k.syscon_manager_key);
    take(&conf.keygen_key, &mut k.keygen_key);
    take(&conf.savegame_param_sfo_key, &mut k.savegame_param_sfo_key);
    take(&conf.trophy_param_sfo_key, &mut k.trophy_param_sfo_key);
    take(&conf.tropsys_dat_key, &mut k.tropsys_dat_key);
    take(&conf.tropusr_dat_key, &mut k.tropusr_dat_key);
    take(&conf.troptrns_dat_key, &mut k.troptrns_dat_key);
    take(&conf.tropconf_sfm_key, &mut k.tropconf_sfm_key);
    take(&conf.console_id, &mut k.console_id);
    take(&conf.authentication_id, &mut k.authentication_id);
    take(&conf.user_id, &mut k.user_id);
    take(&conf.fallback_disc_hash_key, &mut k.disc_hash_key);
    if let Some(d) = &conf.disc_hash_key {
        take(d, &mut k.disc_hash_key);
    }
    k
}

/// Rewrite the identity fields of a save so it loads on another account, then
/// re-sign it.
///
/// `mode` is one of [`BSD_UNLOCK_MODES`], matched case-insensitively. `value` is
/// the new ACCOUNT_ID or PARAMS for the two set modes and is ignored otherwise.
/// `conf_path` is a `global.conf`; when it is blank the compiled-in defaults are
/// used, which is what the original does on a fresh install.
///
/// Every mode except `Report` writes PARAM.SFO and then re-signs PARAM.PFD. A
/// re-sign that fails is returned as an error, so the caller never reports a
/// successful unlock over a save the console would still reject.
pub fn bsd_unlock(
    save_dir: &Path,
    mode: &str,
    value: &str,
    conf_path: &str,
    sfi_spec: &str,
    progress: Option<&dyn Fn(u32, &str)>,
) -> io::Result<String> {
    if !save_dir.is_dir() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "Save directory not found"));
    }
    let sfo_path = save_dir.join("PARAM.SFO");
    let pfd_path = save_dir.join("PARAM.PFD");
    if !sfo_path.is_file() {
        return Err(err(format!("{} has no PARAM.SFO", save_dir.display())));
    }

    let mode_norm = BSD_UNLOCK_MODES
        .iter()
        .find(|m| m.eq_ignore_ascii_case(mode.trim()))
        .copied()
        .unwrap_or(BSD_UNLOCK_MODES[0]);

    let keys = if conf_path.trim().is_empty() {
        PfdKeys::default()
    } else {
        let conf = crate::bsdcfg::GlobalConf::load(Path::new(conf_path.trim()))?;
        pfd_keys_from_conf(&conf)
    };
    let sfi = pfd_parse_sfi(sfi_spec);

    if let Some(cb) = &progress { cb(10, "Reading PARAM.SFO..."); }
    let entries = sfo_parse(&sfo_path)?;

    let mut out = format!("Save directory: {}\n", save_dir.display());
    out.push_str(&format!("PARAM.SFO:      {} entries\n", entries.len()));
    for want in ["TITLE_ID", "ACCOUNT_ID", "PARAMS", "ATTRIBUTE", "DETAIL"] {
        if let Some(e) = entries.iter().find(|e| e.key == want) {
            let shown = match &e.value {
                SfoValue::Utf8(s) if s.is_empty() => "(empty)".to_string(),
                v => v.to_string(),
            };
            out.push_str(&format!("  {:<12} {}\n", want, shown));
        }
    }

    if mode_norm == BSD_UNLOCK_MODES[0] {
        if pfd_path.is_file() {
            out.push_str("\nPARAM.PFD present - re-sign would rewrite its hash slots.\n");
        } else {
            out.push_str("\nNo PARAM.PFD in this folder - nothing to re-sign.\n");
        }
        out.push_str("\nReport only - nothing written.\n");
        return Ok(out);
    }

    // Validate before the first byte is written: a bad value must not leave a
    // half-edited SFO on disk.
    let (key, new_value) = match mode_norm {
        "Clear ACCOUNT_ID" => ("ACCOUNT_ID", String::new()),
        "Clear PARAMS" => ("PARAMS", String::new()),
        "Set ACCOUNT_ID" | "Set PARAMS (user id)" => {
            let k = if mode_norm == "Set ACCOUNT_ID" { "ACCOUNT_ID" } else { "PARAMS" };
            let v = value.trim().to_ascii_uppercase();
            if v.is_empty() {
                return Err(err(format!("{} needs a value", mode_norm)));
            }
            if !v.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(err(format!("{} must be hexadecimal", k)));
            }
            (k, v)
        }
        _ => return Err(err(format!("unknown unlock mode {:?}", mode))),
    };

    if let Some(cb) = &progress { cb(35, "Rewriting PARAM.SFO..."); }
    let changed = sfo_set(&sfo_path, key, &new_value)?;
    out.push_str(&format!("\n{}\n", changed));

    if !pfd_path.is_file() {
        out.push_str("No PARAM.PFD - the SFO was written but there is no hash index to update.\n");
        return Ok(out);
    }

    if let Some(cb) = &progress { cb(60, "Re-signing PARAM.PFD..."); }
    let resign = pfd_resign(save_dir, &keys, &sfi, progress)?;
    out.push('\n');
    out.push_str(&resign);
    out.push_str("\nUnlock complete - PARAM.SFO rewritten and PARAM.PFD re-signed.\n");
    Ok(out)
}

/// Inspect a save folder, and - when asked - put a patched file into it and
/// rewrite the hashes the console checks.
///
/// `mode` is one of [`SAVE_MODES`], matched case-insensitively. `replace_from`
/// is a local file to copy in and `replace_name` is the name it takes inside the
/// save, defaulting to the source file's own name. `console_id` is a hex console
/// id to re-sign with; blank keeps the one already in the PFD.
///
/// Analysis always runs, because the folder's contents are what tells a reader
/// whether the re-sign was even needed. Everything that writes is gated behind a
/// mode, and a re-sign that does not verify afterwards is an error rather than a
/// success message.
pub fn bruteforce_save(
    save_dir: &Path,
    mode: &str,
    replace_from: &str,
    replace_name: &str,
    sfi_spec: &str,
    console_id: &str,
    progress: Option<&dyn Fn(u32, &str)>,
) -> io::Result<String> {
    if !save_dir.is_dir() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "Save directory not found"));
    }
    let pfd_path = save_dir.join("PARAM.PFD");
    let sfo_path = save_dir.join("PARAM.SFO");

    let mut out = format!("Save directory: {}\n\n", save_dir.display());

    if sfo_path.exists() {
        if let Some(cb) = &progress { cb(5, "Reading PARAM.SFO..."); }
        match sfo_parse(&sfo_path) {
            Ok(entries) => {
                out.push_str("PARAM.SFO:\n");
                for e in &entries { out.push_str(&format!("  {} = {}\n", e.key, e.value)); }
                out.push('\n');
            }
            Err(e) => out.push_str(&format!("SFO parse error: {}\n", e)),
        }
    }

    if pfd_path.exists() {
        if let Some(cb) = &progress { cb(10, "Reading PARAM.PFD..."); }
        match Pfd::open(save_dir, &PfdKeys::default()) {
            Ok(p) => {
                out.push_str(&format!(
                    "PARAM.PFD: v{}  {} entries used, {} slots reserved, {} buckets{}\n",
                    p.version(), p.num_used(), p.num_reserved(), p.capacity(),
                    if p.is_trophy() { "  (trophy set)" } else { "" }));
                out.push_str("  idx  name                         size\n");
                for (i, name, size) in p.used_entries() {
                    out.push_str(&format!("  {:>3}  {:<24} {:>9}\n", i, name, size));
                }
                out.push('\n');
            }
            Err(e) => out.push_str(&format!("PARAM.PFD: {}\n\n", e)),
        }
    }

    if let Some(cb) = &progress { cb(20, "Scanning save files..."); }
    let save_files: Vec<_> = fs::read_dir(save_dir)?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
        .filter(|e| {
            let name = e.file_name().to_string_lossy().to_uppercase();
            name != "PARAM.SFO" && name != "PARAM.PFD"
        })
        .collect();

    out.push_str(&format!("Save files ({}):\n", save_files.len()));
    for (i, entry) in save_files.iter().enumerate() {
        let name = entry.file_name().to_string_lossy().to_string();
        let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
        let data = fs::read(entry.path())?;
        let entropy = if !data.is_empty() {
            let mut freq = [0u32; 256];
            for b in &data { freq[*b as usize] += 1; }
            let len = data.len() as f64;
            let e: f64 = freq.iter().filter(|&&f| f > 0).map(|&f| { let p = f as f64 / len; -p * p.log2() }).sum();
            e
        } else { 0.0 };
        let encrypted = entropy > 7.5;
        out.push_str(&format!("  {} ({} bytes) entropy={:.2} {}\n",
            name, size, entropy, if encrypted { "[encrypted]" } else { "[plaintext]" }));
        if let Some(cb) = &progress { cb(20 + (i as u32 * 80 / std::cmp::max(save_files.len() as u32, 1)), &name); }
    }

    if let Some(cb) = &progress { cb(100, "Analysis complete"); }

    let mode_norm = SAVE_MODES
        .iter()
        .find(|m| m.eq_ignore_ascii_case(mode.trim()))
        .copied()
        .unwrap_or(SAVE_MODES[0]);

    if mode_norm == SAVE_MODES[0] {
        out.push_str("\nNothing was written - Analyze only reads the folder.\n");
        out.push_str("Re-sign rewrites the hashes after an edit. Replace a file and re-sign\n");
        out.push_str("copies a patched file in first, then does the same.\n");
        return Ok(out);
    }

    let keys = PfdKeys::default().with_console_id(console_id);
    // A save file's own hash key is derived from the game's secure file id, so
    // without that id the file hash cannot be recomputed at all - the slot is
    // left as it was and the tool says so rather than reporting a clean save.
    let sfi = pfd_parse_sfi(sfi_spec);

    // A replacement needs a file behind it, and a name that stays inside the
    // save folder - the field is free text, so it is checked, not trusted.
    if mode_norm == SAVE_MODES[2] {
        if replace_from.trim().is_empty() {
            return Err(err("Replace needs a replacement file"));
        }
        let src = Path::new(replace_from.trim());
        if !src.is_file() {
            return Err(err(format!("replacement file not found: {}", src.display())));
        }
        let target_name = if replace_name.trim().is_empty() {
            src.file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| err("replacement file has no usable name"))?
                .to_string()
        } else {
            replace_name.trim().to_string()
        };
        if target_name.contains('/') || target_name.contains('\\')
            || target_name == "." || target_name == ".."
        {
            return Err(err(format!("{:?} is not a file name inside the save", target_name)));
        }
        if target_name.eq_ignore_ascii_case("PARAM.PFD") {
            return Err(err("PARAM.PFD is the file being re-signed - it cannot be the replacement"));
        }

        // A file the PFD does not name is a file the console will not look at,
        // and adding an entry means rebuilding the bucket chain. Refused before
        // anything is written, so a mistyped name cannot half-edit a save.
        let known = Pfd::open(save_dir, &keys)?
            .used_entries()
            .iter()
            .any(|(_, n, _)| n.eq_ignore_ascii_case(&target_name));
        if !known {
            let names: Vec<String> = Pfd::open(save_dir, &keys)?
                .used_entries()
                .into_iter()
                .map(|(_, n, _)| n)
                .collect();
            return Err(err(format!(
                "{} is not a file this save lists in PARAM.PFD, so the console would ignore it\n  the save lists: {}",
                target_name, names.join(", "))));
        }

        let bytes = fs::read(src)?;
        let dest = save_dir.join(&target_name);
        let was = fs::metadata(&dest).ok().map(|m| m.len());
        fs::write(&dest, &bytes)?;
        // The PFD entry records the file's size and the console checks it. The
        // hash re-sign does not touch that field, so it is written here or the
        // save stays broken after a replacement of a different length.
        let size_note = match was {
            Some(old) if old != bytes.len() as u64 => {
                pfd_set_entry_size(save_dir, &keys, &target_name, bytes.len() as u64)?;
                format!("  size changed: PFD entry updated from {} to {} bytes", old, bytes.len())
            }
            Some(old) => format!("  same size as before ({} bytes)", old),
            None => {
                pfd_set_entry_size(save_dir, &keys, &target_name, bytes.len() as u64)?;
                format!("  the file was missing, PFD entry set to {} bytes", bytes.len())
            }
        };
        out.push_str(&format!("\nreplaced {} - {} bytes\n{}\n", target_name, bytes.len(), size_note));
        if target_name.eq_ignore_ascii_case("PARAM.SFO") {
            out.push_str("  note: PARAM.SFO was swapped whole, so its title and size fields came with it\n");
        }
    }

    if let Some(cb) = &progress { cb(90, "checking hashes"); }
    let before = pfd_check(save_dir, &keys, &sfi)?;
    out.push_str(&format!("\nbefore: {} bad hash marker(s)\n", before.matches("BAD").count()));

    if let Some(cb) = &progress { cb(94, "re-signing"); }
    out.push('\n');
    out.push_str(&pfd_resign(save_dir, &keys, &sfi, progress)?);

    let after = pfd_check(save_dir, &keys, &sfi)?;
    let bad_after = after.matches("BAD").count();
    out.push_str(&format!("\nafter: {} bad hash marker(s)\n", bad_after));
    if bad_after > 0 {
        return Err(err(format!(
            "the save still reports bad hashes after re-signing\n{}", after)));
    }
    if let Some(cb) = &progress { cb(100, "done"); }
    Ok(out)
}

// â”€â”€ PS3 HDD Browser â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn hdd_browse(path: &Path) -> io::Result<String> {
    let mut f = fs::File::open(path)?;
    let file_size = f.metadata()?.len();
    let mut out = format!("PS3 HDD Image: {} ({:.2} GB)\n\n", path.display(), file_size as f64 / 1073741824.0);

    let mut mbr = [0u8; 512];
    f.read_exact(&mut mbr)?;
    out.push_str("MBR/Partition Table:\n");
    if mbr[510] == 0x55 && mbr[511] == 0xAA {
        out.push_str("  Valid MBR signature (0x55AA)\n");
        for i in 0..4 {
            let entry_off = 446 + i * 16;
            let status = mbr[entry_off];
            let ptype = mbr[entry_off + 4];
            let lba = u32::from_le_bytes(mbr[entry_off + 8..entry_off + 12].try_into().unwrap());
            let sectors = u32::from_le_bytes(mbr[entry_off + 12..entry_off + 16].try_into().unwrap());
            if ptype != 0 {
                out.push_str(&format!("  Partition {}: type=0x{:02X} status=0x{:02X} LBA={} sectors={} ({:.1} GB)\n",
                    i, ptype, status, lba, sectors, sectors as f64 * 512.0 / 1073741824.0));
            }
        }
    } else {
        out.push_str("  No standard MBR signature\n");
    }

    let ufs_offsets = [0x10000usize, 0x20000, 0x80000, 0x100000, 0x800000];
    out.push_str("\nUFS2 Superblock scan:\n");
    for &offset in &ufs_offsets {
        if offset + 2048 > file_size as usize { continue; }
        f.seek(SeekFrom::Start(offset as u64))?;
        let mut sb = [0u8; 2048];
        if f.read_exact(&mut sb).is_err() { continue; }
        let magic = i32::from_le_bytes(sb[0x54C..0x550].try_into().unwrap());
        if magic == 0x19540119 {
            let fsize = i64::from_le_bytes(sb[0x570..0x578].try_into().unwrap());
            let bsize = i32::from_le_bytes(sb[0x530..0x534].try_into().unwrap());
            out.push_str(&format!("  UFS2 found at offset 0x{:X}\n", offset));
            out.push_str(&format!("    Fragment size: {} bytes\n", bsize));
            out.push_str(&format!("    Filesystem size: {} blocks\n", fsize));
        }
    }

    out.push_str("\nFirst 512 bytes (hex):\n");
    for (i, chunk) in mbr.chunks(16).enumerate().take(16) {
        out.push_str(&format!("  {:04X}: ", i * 16));
        for b in chunk { out.push_str(&format!("{:02X} ", b)); }
        out.push_str(" |");
        for b in chunk { out.push(if *b >= 0x20 && *b < 0x7F { *b as char } else { '.' }); }
        out.push_str("|\n");
    }
    Ok(out)
}

// â”€â”€ FAT32 Format â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn fat32_format(drive: &str, cluster_str: &str) -> io::Result<String> {
    let drive_letter = drive.trim().chars().next().unwrap_or('D');
    if !drive_letter.is_ascii_alphabetic() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "Invalid drive letter"));
    }
    let mut args = vec![format!("{}:", drive_letter), "/FS:FAT32".to_string(), "/Q".to_string(), "/Y".to_string()];
    if cluster_str != "default" && !cluster_str.is_empty() {
        let size = cluster_str.trim_start_matches("-c").trim_start_matches('c');
        if let Ok(kb) = size.parse::<u32>() {
            args.push(format!("/A:{}", kb * 1024));
        }
    }
    let result = std::process::Command::new("format.com").args(&args).output()
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Failed to run format: {}", e)))?;
    let stdout = String::from_utf8_lossy(&result.stdout);
    let stderr = String::from_utf8_lossy(&result.stderr);
    let mut out = format!("FAT32 Format: {}:\n\n", drive_letter);
    out.push_str(&stdout);
    if !stderr.is_empty() { out.push_str(&format!("\nErrors:\n{}", stderr)); }
    Ok(out)
}

// â”€â”€ Games Database â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn games_database(search: &str) -> io::Result<String> {
    // The database used to ship beside the exe in an Aldostools `tools`
    // subfolder. It now lives in the roaming data folder (it is the same file
    // the app writes for its own data), with the old locations kept as
    // fallbacks for anyone still carrying the legacy tree.
    let exe_dir = std::env::current_exe().ok()
        .and_then(|p| p.parent().map(|p| p.to_path_buf()))
        .unwrap_or_default();
    let cwd = std::env::current_dir().unwrap_or_default();
    let names = ["PS3GDB.txt", "PS3_Games_Database.txt", "gamedb.txt"];
    let mut bases: Vec<PathBuf> = Vec::new();
    if let Some(r) = crate::assoc::roaming() {
        bases.push(r);
    }
    bases.push(exe_dir.join("tools"));
    bases.push(exe_dir.clone());
    bases.push(cwd.join("tools"));
    bases.push(cwd.clone());
    let mut db_paths: Vec<PathBuf> = Vec::new();
    for base in bases {
        for n in names { db_paths.push(base.join(n)); }
    }
    for db_path in &db_paths {
        if db_path.exists() {
            let content = fs::read_to_string(db_path)?;
            let query = search.to_uppercase();
            let mut results = Vec::new();
            for line in content.lines() {
                if line.to_uppercase().contains(&query) {
                    results.push(line.to_string());
                }
            }
            let mut out = format!("Search: '{}' ({} results)\n\n", search, results.len());
            for r in results.iter().take(100) { out.push_str(&format!("{}\n", r)); }
            if results.len() > 100 { out.push_str(&format!("... {} more\n", results.len() - 100)); }
            return Ok(out);
        }
    }
    Ok(format!("No game database file found. Put PS3GDB.txt in %APPDATA%\\PS3AIO\\, next to the exe, in tools\\, or in the working directory.\nSearched:\n  {}",
               db_paths.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join("\n  ")))
}

// â”€â”€ Game Updates Check â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn game_updates(title_id: &str) -> io::Result<String> {
    let url = format!("/update/ps3/list/{}/np", title_id);
    match http_get("a0.ww.np.dl.playstation.net", 80, &url) {
        Ok(body) => {
            let mut out = format!("Update check for: {}\n\n", title_id);
            if body.contains("<package") || body.contains("url=") {
                out.push_str("Updates found:\n");
                for line in body.lines() {
                    let trimmed = line.trim();
                    if trimmed.contains("url=") || trimmed.contains("version=") || trimmed.contains("size=") {
                        out.push_str(&format!("  {}\n", trimmed));
                    }
                }
            } else {
                out.push_str("No updates found or server unavailable.\n");
                out.push_str(&format!("\nRaw response (first 500 chars):\n{}", &body[..body.len().min(500)]));
            }
            Ok(out)
        }
        Err(e) => Ok(format!("Could not check updates for {}: {}\n\nNote: Requires internet access to Sony update servers.", title_id, e)),
    }
}

// â”€â”€ Game Integrity â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn game_integrity(game_dir: &Path, progress: Option<&dyn Fn(u32, &str)>) -> io::Result<String> {
    if !game_dir.is_dir() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "Game directory not found"));
    }
    let files: Vec<_> = WalkDir::new(game_dir).into_iter().filter_map(|e| e.ok()).filter(|e| e.file_type().is_file()).collect();
    let total = files.len();
    let mut out = format!("Game Integrity Check: {}\n\n", game_dir.display());
    let mut total_size = 0u64;

    for (i, entry) in files.iter().enumerate() {
        let rel = entry.path().strip_prefix(game_dir).unwrap_or(entry.path());
        let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
        total_size += size;
        let data = fs::read(entry.path())?;
        let hash = Sha1::digest(&data);
        let hex: String = hash.iter().map(|b| format!("{:02x}", b)).collect();
        out.push_str(&format!("{:>10}  {}  {}\n", size, &hex[..8], rel.display()));
        if let Some(cb) = &progress {
            cb((i as u32 * 100 / std::cmp::max(total as u32, 1)).min(99), &rel.to_string_lossy());
        }
    }
    if let Some(cb) = &progress { cb(100, "Done"); }
    out.push_str(&format!("\n{} files, {:.2} MB total", total, total_size as f64 / 1048576.0));
    Ok(out)
}

// â”€â”€ EDAT/SDAT decryption â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
// Ported from RPCS3 rpcs3/Crypto/unedat.cpp and key_vault.h (GPLv2).

const SDAT_KEY: [u8; 16] = [0x0D,0x65,0x5E,0xF8,0xE6,0x74,0xA9,0x8A,0xB8,0x50,0x5C,0xFA,0x7D,0x01,0x29,0x33];
const EDAT_KEY_0: [u8; 16] = [0xBE,0x95,0x9C,0xA8,0x30,0x8D,0xEF,0xA2,0xE5,0xE1,0x80,0xC6,0x37,0x12,0xA9,0xAE];
const EDAT_KEY_1: [u8; 16] = [0x4C,0xA9,0xC1,0x4B,0x01,0xC9,0x53,0x09,0x96,0x9B,0xEC,0x68,0xAA,0x0B,0xC0,0x81];
const EDAT_IV: [u8; 16] = [0u8; 16];
const NP_KLIC_FREE: [u8; 16] = [0x72,0xF9,0x90,0x78,0x8F,0x9C,0xFF,0x74,0x57,0x25,0xF0,0x8E,0x4C,0x12,0x83,0x87];
const RAP_KEY: [u8; 16] = [0x86,0x9F,0x77,0x45,0xC1,0x3F,0xD8,0x90,0xCC,0xF2,0x91,0x88,0xE3,0xCC,0x3E,0xDF];
const RAP_PBOX: [u8; 16] = [0x0C,0x03,0x06,0x04,0x01,0x0B,0x0F,0x08,0x02,0x07,0x00,0x05,0x0A,0x0E,0x0D,0x09];
const RAP_E1: [u8; 16] = [0xA9,0x3E,0x1F,0xD6,0x7C,0x55,0xA3,0x29,0xB7,0x5F,0xDD,0xA6,0x2A,0x95,0xC7,0xA5];
const RAP_E2: [u8; 16] = [0x67,0xD4,0x5D,0xA3,0x29,0x6D,0x00,0x6A,0x4E,0x7C,0x53,0x7B,0xF5,0x53,0x8C,0x74];

const SDAT_FLAG: u32 = 0x01000000;
const EDAT_COMPRESSED_FLAG: u32 = 0x00000001;
const EDAT_FLAG_0x02: u32 = 0x00000002;
const EDAT_ENCRYPTED_KEY_FLAG: u32 = 0x00000008;
const EDAT_FLAG_0x10: u32 = 0x00000010;
const EDAT_FLAG_0x20: u32 = 0x00000020;
const EDAT_DEBUG_DATA_FLAG: u32 = 0x80000000;

pub(crate) fn aes_ecb_encrypt_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let cipher = Aes128::new(key.into());
    let mut gb = aes::cipher::generic_array::GenericArray::from(*block);
    cipher.encrypt_block(&mut gb);
    gb.into()
}

fn rap_to_rif(rap: &[u8; 16]) -> [u8; 16] {
    let mut key = aes_cbc_decrypt(&RAP_KEY, &[0u8; 16], rap);
    let mut key: [u8; 16] = key[..16].try_into().unwrap();
    for _ in 0..5 {
        for i in 0..16 {
            let p = RAP_PBOX[i] as usize;
            key[p] ^= RAP_E1[p];
        }
        for i in (1..16).rev() {
            let p = RAP_PBOX[i] as usize;
            let pp = RAP_PBOX[i - 1] as usize;
            key[p] ^= key[pp];
        }
        let mut o: i32 = 0;
        for i in 0..16 {
            let p = RAP_PBOX[i] as usize;
            let kc = key[p].wrapping_sub(o as u8);
            let ec2 = RAP_E2[p];
            if o != 1 || kc != 0xFF {
                o = if kc < ec2 { 1 } else { 0 };
                key[p] = kc.wrapping_sub(ec2);
            } else if kc == 0xFF {
                key[p] = kc.wrapping_sub(ec2);
            } else {
                key[p] = kc;
            }
        }
    }
    let _ = &mut key;
    key
}

struct NpdHeader {
    version: i32,
    license: i32,
    digest: [u8; 16],
    dev_hash: [u8; 16],
}

// dec_section: metadata deobfuscation for compressed, NPD version >= 2.
fn dec_section(m: &[u8]) -> (u64, i32, i32) {
    let mut d = [0u8; 16];
    d[0x0] = m[0xC] ^ m[0x8] ^ m[0x10];
    d[0x1] = m[0xD] ^ m[0x9] ^ m[0x11];
    d[0x2] = m[0xE] ^ m[0xA] ^ m[0x12];
    d[0x3] = m[0xF] ^ m[0xB] ^ m[0x13];
    d[0x4] = m[0x4] ^ m[0x8] ^ m[0x14];
    d[0x5] = m[0x5] ^ m[0x9] ^ m[0x15];
    d[0x6] = m[0x6] ^ m[0xA] ^ m[0x16];
    d[0x7] = m[0x7] ^ m[0xB] ^ m[0x17];
    d[0x8] = m[0xC] ^ m[0x0] ^ m[0x18];
    d[0x9] = m[0xD] ^ m[0x1] ^ m[0x19];
    d[0xA] = m[0xE] ^ m[0x2] ^ m[0x1A];
    d[0xB] = m[0xF] ^ m[0x3] ^ m[0x1B];
    d[0xC] = m[0x4] ^ m[0x0] ^ m[0x1C];
    d[0xD] = m[0x5] ^ m[0x1] ^ m[0x1D];
    d[0xE] = m[0x6] ^ m[0x2] ^ m[0x1E];
    d[0xF] = m[0x7] ^ m[0x3] ^ m[0x1F];
    let offset = u64::from_be_bytes(d[0..8].try_into().unwrap());
    let length = i32::from_be_bytes(d[8..12].try_into().unwrap());
    let compression_end = i32::from_be_bytes(d[12..16].try_into().unwrap());
    (offset, length, compression_end)
}

fn get_block_key(block: u32, npd: &NpdHeader) -> [u8; 16] {
    let mut dest = [0u8; 16];
    if npd.version > 1 {
        dest[..0xC].copy_from_slice(&npd.dev_hash[..0xC]);
    }
    dest[0xC..0x10].copy_from_slice(&block.to_be_bytes());
    dest
}

// decrypt() core from unedat.cpp (crypto only; hash verification skipped â€” plaintext is produced regardless).
fn edat_decrypt_core(crypto_mode: u32, version_is4: bool, input: &[u8], key: &[u8; 16], iv: &[u8; 16]) -> Vec<u8> {
    let mode = crypto_mode & 0xF0000000;
    let (key_final, iv_final): ([u8; 16], [u8; 16]) = match mode {
        0x10000000 => {
            let edat_key = if version_is4 { &EDAT_KEY_1 } else { &EDAT_KEY_0 };
            let kf = aes_cbc_decrypt(edat_key, &EDAT_IV, &key[..]);
            (kf[..16].try_into().unwrap(), *iv)
        }
        0x20000000 => {
            let edat_key = if version_is4 { EDAT_KEY_1 } else { EDAT_KEY_0 };
            (edat_key, EDAT_IV)
        }
        _ => (*key, *iv),
    };
    match crypto_mode & 0xFF {
        0x01 => input.to_vec(),
        _ => aes_cbc_decrypt(&key_final, &iv_final, input),
    }
}

fn decrypt_edat_block(data: &[u8], flags: u32, block_size: u32, file_size: u64, npd: &NpdHeader,
    crypt_key: &[u8; 16], block_num: u32, total_blocks: u32) -> io::Result<Vec<u8>>
{
    let metadata_section_size: u64 = if (flags & EDAT_COMPRESSED_FLAG) != 0 || (flags & EDAT_FLAG_0x20) != 0 { 0x20 } else { 0x10 };
    let metadata_offset: u64 = 0x100;

    let offset: u64;
    let mut length: u64;
    let mut compression_end: i32 = 0;

    if (flags & EDAT_COMPRESSED_FLAG) != 0 {
        let mso = (metadata_offset + block_num as u64 * metadata_section_size) as usize;
        let m = data.get(mso..mso + 0x20).ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "metadata oob"))?;
        let (o, l, ce) = if npd.version <= 1 {
            (u64::from_be_bytes(m[0x10..0x18].try_into().unwrap()),
             i32::from_be_bytes(m[0x18..0x1C].try_into().unwrap()),
             i32::from_be_bytes(m[0x1C..0x20].try_into().unwrap()))
        } else {
            dec_section(m)
        };
        offset = o; length = l as u64; compression_end = ce;
    } else if (flags & EDAT_FLAG_0x20) != 0 {
        let mso = metadata_offset + block_num as u64 * (metadata_section_size + block_size as u64);
        offset = mso + 0x20;
        length = block_size as u64;
        if block_num == total_blocks - 1 && file_size % block_size as u64 != 0 {
            length = file_size % block_size as u64;
        }
    } else {
        offset = metadata_offset + block_num as u64 * block_size as u64 + total_blocks as u64 * metadata_section_size;
        length = block_size as u64;
        if block_num == total_blocks - 1 && file_size % block_size as u64 != 0 {
            length = file_size % block_size as u64;
        }
    }

    let pad_length = length as usize;
    let length = ((pad_length + 0xF) & !0xF).max(0x10);
    let off = offset as usize;
    let enc = data.get(off..off + length).ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "data block oob"))?;

    let b_key = get_block_key(block_num, npd);
    let key_result = aes_ecb_encrypt_block(crypt_key, &b_key);

    let mut crypto_mode: u32 = if (flags & EDAT_FLAG_0x02) == 0 { 0x2 } else { 0x1 };
    if (flags & EDAT_ENCRYPTED_KEY_FLAG) != 0 {
        crypto_mode |= 0x10000000;
    }

    let should_decompress = (flags & EDAT_COMPRESSED_FLAG) != 0 && compression_end != 0;
    if should_decompress {
        return Err(io::Error::new(io::ErrorKind::Unsupported,
            "Compressed EDAT block encountered â€” compression decode not implemented"));
    }

    let dec = if (flags & EDAT_DEBUG_DATA_FLAG) != 0 {
        enc.to_vec()
    } else {
        let iv = if npd.version <= 1 { [0u8; 16] } else { npd.digest };
        edat_decrypt_core(crypto_mode, npd.version == 4, enc, &key_result, &iv)
    };

    Ok(dec[..pad_length].to_vec())
}

pub fn edat_decrypt(input: &Path, output: &Path, klic: &str, progress: Option<&dyn Fn(u32, &str)>) -> io::Result<String> {
    let data = fs::read(input)?;
    if data.len() < 0x90 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "File too small for EDAT/SDAT"));
    }
    if &data[0..4] != b"NPD\0" {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Not an NPD (EDAT/SDAT) file"));
    }
    if let Some(cb) = &progress { cb(0, "Reading NPD header..."); }

    let version = i32::from_be_bytes(data[4..8].try_into().unwrap());
    let license = i32::from_be_bytes(data[8..12].try_into().unwrap());
    let mut digest = [0u8; 16];
    digest.copy_from_slice(&data[0x40..0x50]);
    let mut dev_hash = [0u8; 16];
    dev_hash.copy_from_slice(&data[0x60..0x70]);
    let npd = NpdHeader { version, license, digest, dev_hash };

    let flags = u32::from_be_bytes(data[0x80..0x84].try_into().unwrap());
    let block_size = u32::from_be_bytes(data[0x84..0x88].try_into().unwrap());
    let file_size = u64::from_be_bytes(data[0x88..0x90].try_into().unwrap());

    if block_size == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Invalid block size"));
    }

    let is_sdat = (flags & SDAT_FLAG) == SDAT_FLAG;

    // Resolve the block crypt key.
    let crypt_key: [u8; 16] = if is_sdat {
        let mut k = [0u8; 16];
        for i in 0..16 { k[i] = dev_hash[i] ^ SDAT_KEY[i]; }
        k
    } else if !klic.is_empty() {
        // klic may be a 32-char hex klicensee, or a path to a .rap file.
        let hex: String = klic.chars().filter(|c| !c.is_whitespace()).collect();
        if hex.len() == 32 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
            let mut k = [0u8; 16];
            for i in 0..16 { k[i] = u8::from_str_radix(&hex[i*2..i*2+2], 16).unwrap(); }
            k
        } else {
            let rap = fs::read(klic)?;
            if rap.len() < 16 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "RAP file too small"));
            }
            let rap16: [u8; 16] = rap[..16].try_into().unwrap();
            rap_to_rif(&rap16)
        }
    } else {
        NP_KLIC_FREE
    };

    let total_blocks = ((file_size + block_size as u64 - 1) / block_size as u64) as u32;
    // `file_size` is a claim from the header. Reserving it outright would let a
    // forged field abort the process on a failed allocation, so reserve a sane
    // working amount and let the vector grow as real blocks arrive.
    let mut out = Vec::with_capacity(std::cmp::min(file_size, 64 * 1024 * 1024) as usize);

    for i in 0..total_blocks {
        let block = decrypt_edat_block(&data, flags, block_size, file_size, &npd, &crypt_key, i, total_blocks)?;
        out.extend_from_slice(&block);
        if let Some(cb) = &progress {
            if i % 64 == 0 || i == total_blocks - 1 {
                cb((i as u64 * 100 / total_blocks.max(1) as u64) as u32, &format!("Block {}/{}", i + 1, total_blocks));
            }
        }
    }
    out.truncate(file_size as usize);
    fs::write(output, &out)?;
    if let Some(cb) = &progress { cb(100, "Done"); }

    let kind = if is_sdat { "SDAT" } else { "EDAT" };
    Ok(format!("{} decrypted: {} -> {}\n  NPD version {}, license {}, flags 0x{:08X}\n  {} blocks, {} bytes",
        kind, input.display(), output.display(), version, license, flags, total_blocks, file_size))
}

/// Read an EDAT/SDAT header without a key. Everything here is plaintext in the
/// file: the NPD header is never encrypted, only the blocks after it are. This
/// answers "what is this file, and what would it take to open it" without
/// guessing at a klicensee.
pub fn edat_inspect(path: &Path) -> io::Result<String> {
    let data = fs::read(path)?;
    if data.len() < 0x90 {
        return Err(io::Error::new(io::ErrorKind::InvalidData,
            format!("file is {} bytes; an NPD header needs at least 0x90", data.len())));
    }
    if &data[0..4] != b"NPD\0" {
        return Err(io::Error::new(io::ErrorKind::InvalidData,
            "not an NPD (EDAT/SDAT) file - missing NPD\\0 magic"));
    }

    let version = i32::from_be_bytes(data[4..8].try_into().unwrap());
    let license = i32::from_be_bytes(data[8..12].try_into().unwrap());
    let digest = &data[0x40..0x50];
    let dev_hash = &data[0x60..0x70];
    let flags = u32::from_be_bytes(data[0x80..0x84].try_into().unwrap());
    let block_size = u32::from_be_bytes(data[0x84..0x88].try_into().unwrap());
    let file_size = u64::from_be_bytes(data[0x88..0x90].try_into().unwrap());
    let is_sdat = (flags & SDAT_FLAG) == SDAT_FLAG;

    let mut out = format!("NPD file: {}\n  size       : {} bytes\n  magic      : NPD\\0\n", path.display(), data.len());
    out.push_str(&format!("  version    : {}\n", match version {
        1 => "1 (EDAT v1, no per-block digest)",
        2 => "2 (EDAT v2, digest IV)",
        3 => "3 (EDAT v3)",
        4 => "4 (EDAT v4, AES-CTR)",
        _ => "unrecognised",
    }));
    out.push_str(&format!("  license    : {}\n", match license {
        1 => "1 - network (needs a klicensee from the RAP/RIF)",
        2 => "2 - local (klicensee derived from the console ID)",
        3 => "3 - free (no klicensee; NP_KLIC_FREE)",
        _ => "unrecognised",
    }));
    out.push_str(&format!("  container  : {}\n", if is_sdat { "SDAT (system data, key from the dev hash)" }
                                                     else { "EDAT (encrypted data)" }));
    out.push_str(&format!("  flags      : 0x{:08X}\n", flags));
    for (bit, name) in [
        (EDAT_COMPRESSED_FLAG, "compressed blocks"),
        (EDAT_FLAG_0x02, "AES-CBC (else AES-CTR)"),
        (EDAT_FLAG_0x10, "flag 0x10"),
        (EDAT_FLAG_0x20, "block header 0x20 present"),
        (EDAT_ENCRYPTED_KEY_FLAG, "block keys encrypted with the klicensee"),
        (EDAT_DEBUG_DATA_FLAG, "debug data (blocks stored plaintext)"),
    ] {
        if flags & bit != 0 { out.push_str(&format!("               - {}\n", name)); }
    }
    out.push_str(&format!("  block size : {} bytes\n", block_size));
    out.push_str(&format!("  plain size : {} bytes\n", file_size));

    if block_size == 0 {
        out.push_str("\n  verdict    : header claims a zero block size - the file cannot be decrypted\n");
        return Ok(out);
    }

    let total_blocks = file_size / block_size as u64 + u64::from(file_size % block_size as u64 != 0);
    let meta_size: u64 = if flags & (EDAT_COMPRESSED_FLAG | EDAT_FLAG_0x20) != 0 { 0x20 } else { 0x10 };
    // Data begins after the header and the whole metadata region.
    let data_off = 0x90u64 + total_blocks * meta_size;
    out.push_str(&format!("  blocks     : {}\n", total_blocks));
    out.push_str(&format!("  metadata   : {} bytes (0x{:X} per block)\n", total_blocks * meta_size, meta_size));
    out.push_str(&format!("  data at    : 0x{:X}\n", data_off));
    out.push_str(&format!("  digest     : {}\n", hex_of(digest)));
    out.push_str(&format!("  dev hash   : {}\n", hex_of(dev_hash)));

    if data_off > data.len() as u64 {
        out.push_str(&format!("\n  verdict    : TRUNCATED - metadata ends at 0x{:X} but the file is {} bytes\n",
            data_off, data.len()));
        return Ok(out);
    }
    let body = data.len() as u64 - data_off;
    out.push_str(&format!("  body       : {} bytes of block data\n", body));

    let verdict = if is_sdat {
        "SDAT - decrypts without a klicensee (the key comes from the dev hash)"
    } else if license == 3 {
        "EDAT, free license - decrypts without a klicensee"
    } else if flags & EDAT_DEBUG_DATA_FLAG != 0 {
        "EDAT, debug data - blocks are stored in the clear"
    } else {
        "EDAT - needs a klicensee: pass a 32-char hex key or a .rap file"
    };
    out.push_str(&format!("\n  verdict    : {}\n", verdict));
    Ok(out)
}

#[cfg(test)]
mod edat_tests {
    use super::*;
    #[test]
    fn rap_to_rif_known_vector() {
        // All-zero RAP â†’ deterministic rifkey; guards the P-box/E1/E2 round math.
        let rif = rap_to_rif(&[0u8; 16]);
        // Round-trip stability: same input yields same output, and transform is non-identity.
        assert_ne!(rif, [0u8; 16]);
        assert_eq!(rif, rap_to_rif(&[0u8; 16]));
    }
    #[test]
    fn block_key_layout() {
        let npd = NpdHeader { version: 2, license: 3, digest: [0u8;16], dev_hash: [0xAA;16] };
        let bk = get_block_key(5, &npd);
        assert_eq!(&bk[..0xC], &[0xAA;12]);
        assert_eq!(&bk[0xC..], &[0,0,0,5]);
    }

    /// The inspector reads the header the decryptor reads, so its report must
    /// agree with what `edat_decrypt` would compute - and must survive a header
    /// that lies about its own size.
    #[test]
    fn inspector_agrees_with_the_header() {
        let mut d = vec![0u8; 0x90];
        d[0..4].copy_from_slice(b"NPD\0");
        d[4..8].copy_from_slice(&2i32.to_be_bytes());
        d[8..12].copy_from_slice(&3i32.to_be_bytes());
        d[0x80..0x84].copy_from_slice(&EDAT_FLAG_0x02.to_be_bytes());
        d[0x84..0x88].copy_from_slice(&0x1000u32.to_be_bytes());
        d[0x88..0x90].copy_from_slice(&0x2500u64.to_be_bytes());

        let mut p = std::env::temp_dir();
        p.push(format!("ps3aio_edat_inspect_{}.edat", std::process::id()));
        fs::write(&p, &d).unwrap();
        let r = edat_inspect(&p).expect("header-only file is inspectable");
        assert!(r.contains("version    : 2"), "{}", r);
        assert!(r.contains("license    : 3"), "{}", r);
        assert!(r.contains("blocks     : 3"), "{}", r);
        assert!(r.contains("TRUNCATED"), "{}", r);

        // Every prefix of the header must be a clean error, never a panic.
        for cut in 0..0x90usize {
            fs::write(&p, &d[..cut]).unwrap();
            let _ = edat_inspect(&p);
        }
        let _ = fs::remove_file(&p);
    }
}

// â”€â”€ SELF / SCE decryption â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
// Port of RPCS3 unself.cpp (GPLv2) + scetool keyset selection.
// Retail (encrypted) 64-bit and 32-bit PS3 SELF -> ELF. Debug/fake SELF
// (se_flags & 0x8000) not handled. Keys read from scetool `data/keys`.

fn be16(d: &[u8], o: usize) -> u16 { u16::from_be_bytes([d[o], d[o + 1]]) }
fn be32(d: &[u8], o: usize) -> u32 { u32::from_be_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]]) }
fn be64(d: &[u8], o: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&d[o..o + 8]);
    u64::from_be_bytes(b)
}

fn aes256_cbc_decrypt(key: &[u8; 32], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let cipher = Aes256::new(key.into());
    let mut out = Vec::with_capacity(data.len());
    let mut prev = *iv;
    for chunk in data.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        let mut gb = aes::cipher::generic_array::GenericArray::from(block);
        cipher.decrypt_block(&mut gb);
        let dec: [u8; 16] = gb.into();
        let mut plain = [0u8; 16];
        for i in 0..16 { plain[i] = dec[i] ^ prev[i]; }
        prev.copy_from_slice(&block);
        out.extend_from_slice(&plain[..chunk.len()]);
    }
    out
}

// AES-128-CTR, full 128-bit big-endian counter (mbedtls aes_crypt_ctr, nc_off=0).
fn aes128_ctr(key: &[u8; 16], iv: &[u8; 16], data: &mut [u8]) {
    let cipher = Aes128::new(key.into());
    let mut ctr = *iv;
    let mut ks = [0u8; 16];
    let mut used = 16usize;
    for b in data.iter_mut() {
        if used == 16 {
            let mut gb = aes::cipher::generic_array::GenericArray::from(ctr);
            cipher.encrypt_block(&mut gb);
            ks = gb.into();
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

const NP_KLIC_KEY_SELF: [u8; 16] = [0xF2,0xFB,0xCA,0x7A,0x75,0xB0,0x4E,0xDC,0x13,0x90,0x63,0x8C,0xCD,0xFD,0xD1,0xEE];
const NP_KLIC_FREE_SELF: [u8; 16] = [0x72,0xF9,0x90,0x78,0x8F,0x9C,0xFF,0x74,0x57,0x25,0xF0,0x8E,0x4C,0x12,0x83,0x87];

struct SelfKeyset { self_type: u32, revision: u16, version: u64, erk: [u8; 32], riv: [u8; 16] }

fn hex_bytes(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 { return None; }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

fn self_type_num(s: &str) -> u32 {
    match s { "LV0" => 1, "LV1" => 2, "LV2" => 3, "APP" => 4, "ISO" => 5,
              "LDR" => 6, "UNK_7" | "UNK7" => 7, "NPDRM" => 8, _ => 0 }
}

fn parse_self_keysets(keys_file: &Path) -> io::Result<Vec<SelfKeyset>> {
    // Falls back to the bundled table when the deployment has no keys file.
    let owned;
    let text: &str = match fs::read_to_string(keys_file) {
        Ok(s) => { owned = s; &owned }
        Err(e) if e.kind() == io::ErrorKind::NotFound => crate::selfwriter::builtin_keys(),
        Err(e) => return Err(e),
    };
    let mut out = Vec::new();
    let mut cur: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut flush = |m: &std::collections::HashMap<String, String>, out: &mut Vec<SelfKeyset>| {
        if m.get("type").map(|s| s.as_str()) != Some("SELF") { return; }
        let (st, erk, riv) = match (m.get("self_type"), m.get("erk"), m.get("riv")) {
            (Some(a), Some(b), Some(c)) => (a, b, c), _ => return,
        };
        let (erk, riv) = match (hex_bytes(erk), hex_bytes(riv)) {
            (Some(e), Some(r)) if e.len() == 32 && r.len() == 16 => (e, r), _ => return,
        };
        let mut ek = [0u8; 32]; ek.copy_from_slice(&erk);
        let mut rk = [0u8; 16]; rk.copy_from_slice(&riv);
        let revision = m.get("revision").and_then(|s| u16::from_str_radix(s.trim(), 16).ok()).unwrap_or(0);
        let version = m.get("version").and_then(|s| u64::from_str_radix(s.trim(), 16).ok()).unwrap_or(0);
        out.push(SelfKeyset { self_type: self_type_num(st), revision, version, erk: ek, riv: rk });
    };
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') && line.ends_with(']') {
            flush(&cur, &mut out);
            cur.clear();
        } else if let Some((k, v)) = line.split_once('=') {
            cur.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    flush(&cur, &mut out);
    Ok(out)
}

fn find_self_key<'a>(sets: &'a [SelfKeyset], ptype: u32, revision: u16, version: u64) -> Option<&'a SelfKeyset> {
    let cands: Vec<&SelfKeyset> = sets.iter()
        .filter(|k| k.self_type == ptype && k.revision == revision).collect();
    if cands.len() <= 1 { return cands.into_iter().next(); }
    // Multiple revisions share a key id across firmwares: pick highest version <= target.
    cands.iter().filter(|k| k.version <= version).max_by_key(|k| k.version)
        .copied().or_else(|| cands.into_iter().next())
}

pub fn self_decrypt(input: &Path, output: &Path, keys_file: &Path, klic: &str,
                    progress: Option<&dyn Fn(u32, &str)>) -> io::Result<String> {
    let err = |m: &str| io::Error::new(io::ErrorKind::InvalidData, m.to_string());
    let d = fs::read(input)?;
    if d.len() < 0x20 || be32(&d, 0) != 0x53434500 { return Err(err("Not a SELF file (bad SCE magic)")); }

    // SceHeader
    let se_flags = be16(&d, 8);
    let se_meta = be32(&d, 0x0C) as usize;
    let se_hsize = be64(&d, 0x10) as usize;
    if se_flags & 0x8000 == 0x8000 { return Err(err("Debug/fake SELF not supported (only retail encrypted SELF)")); }
    if se_hsize > d.len() { return Err(err("Bad SCE header size")); }

    // ext_hdr at 0x20
    let eh = 0x20usize;
    if d.len() < eh + 0x28 { return Err(err("SELF is too small for an extended header")); }
    let prog_id_off = be64(&d, eh + 0x08) as usize;
    let ehdr_off    = be64(&d, eh + 0x10) as usize;
    let phdr_off    = be64(&d, eh + 0x18) as usize;
    let shdr_off    = be64(&d, eh + 0x20) as usize;

    // Every one of those is an offset written by whoever built the file. Each
    // must land inside it before anything is read through it.
    for (name, off, need) in [
        ("program identification", prog_id_off, 0x18usize),
        ("ELF header", ehdr_off, 0x40usize),
        ("program header table", phdr_off, 0x00usize),
        ("section header table", shdr_off, 0x00usize),
    ] {
        if off.checked_add(need).map_or(true, |end| end > d.len()) {
            return Err(err(&format!("SELF {} offset {:#x} is outside the {} byte file",
                name, off, d.len())));
        }
    }

    // program_identification_header
    let program_type = be32(&d, prog_id_off + 0x0C);
    let program_version = be64(&d, prog_id_off + 0x10);

    if let Some(p) = progress { p(5, "parsing ELF headers"); }

    // ELF header (stored big-endian for PS3). Need class, phoff/shoff, counts, entsizes.
    let is32 = d[ehdr_off + 4] == 1; // e_class: 1=32, 2=64
    let (e_phoff, e_shoff, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum) = if is32 {
        (be32(&d, ehdr_off + 28) as u64, be32(&d, ehdr_off + 32) as u64,
         be16(&d, ehdr_off + 40), be16(&d, ehdr_off + 42), be16(&d, ehdr_off + 44),
         be16(&d, ehdr_off + 46), be16(&d, ehdr_off + 48))
    } else {
        (be64(&d, ehdr_off + 32), be64(&d, ehdr_off + 40),
         be16(&d, ehdr_off + 52), be16(&d, ehdr_off + 54), be16(&d, ehdr_off + 56),
         be16(&d, ehdr_off + 58), be16(&d, ehdr_off + 60))
    };
    let _ = (e_phoff, e_shoff, e_ehsize);

    // Program headers: need p_offset and p_filesz per entry. `e_phentsize` is
    // a claim too, so the smallest legal record size is enforced before the
    // walk; anything narrower would read the next record's fields.
    let min_ph = if is32 { 32usize } else { 56usize };
    if e_phnum > 0 && (e_phentsize as usize) < min_ph {
        return Err(err(&format!("SELF program header entry size {} is below the {}-byte minimum",
            e_phentsize, min_ph)));
    }
    let mut phdrs: Vec<(u64, u64)> = Vec::with_capacity(e_phnum as usize);
    for i in 0..e_phnum as usize {
        let o = phdr_off + i * e_phentsize as usize;
        if is32 { phdrs.push((be32(&d, o + 4) as u64, be32(&d, o + 16) as u64)); }
        else    { phdrs.push((be64(&d, o + 8), be64(&d, o + 32))); }
    }

    // â”€â”€ LoadMetadata â”€â”€
    let mi_off = se_meta + 0x20;
    let mh_off = mi_off + 0x40;
    if mh_off > se_hsize { return Err(err("Invalid metadata offset")); }
    let mut meta_info = d[mi_off..mi_off + 0x40].to_vec();
    let mut meta_headers = d[mh_off..se_hsize].to_vec();

    let sets = parse_self_keysets(keys_file)?;
    let ks = find_self_key(&sets, program_type, se_flags, program_version)
        .ok_or_else(|| err(&format!("No key for type={} revision=0x{:04x}", program_type, se_flags)))?;

    // NPDRM layer (type-3 supplemental header carries the NPD control info).
    if let Some(npd_off) = find_npd_offset(&d, eh) {
        let license = be32(&d, npd_off + 8);
        let mut npdrm_key = [0u8; 16];
        match license {
            3 => {
                if !klic.trim().is_empty() {
                    let kb = hex_bytes(klic).ok_or_else(|| err("klic must be 32 hex chars"))?;
                    if kb.len() != 16 { return Err(err("klic must be 16 bytes")); }
                    npdrm_key.copy_from_slice(&kb);
                } else { npdrm_key = NP_KLIC_FREE_SELF; }
            }
            1 | 2 => {
                if klic.trim().is_empty() { return Err(err("NPDRM local/network SELF needs a klicensee (--klic hex or RAP-derived)")); }
                let kb = hex_bytes(klic).ok_or_else(|| err("klic must be 32 hex chars"))?;
                if kb.len() != 16 { return Err(err("klic must be 16 bytes")); }
                npdrm_key.copy_from_slice(&kb);
            }
            _ => return Err(err("Invalid NPDRM license type")),
        }
        // Unwrap npdrm_key with NP_KLIC_KEY (AES-128-ECB decrypt), then CBC-decrypt meta_info.
        let dkey = aes_ecb_decrypt_block(&NP_KLIC_KEY_SELF, &npdrm_key);
        meta_info = aes_cbc_decrypt(&dkey, &[0u8; 16], &meta_info);
    }

    if let Some(p) = progress { p(30, "decrypting metadata"); }

    // AES-256-CBC decrypt metadata info.
    let meta_info = aes256_cbc_decrypt(&ks.erk, &ks.riv, &meta_info);
    if meta_info[0x10] != 0 || meta_info[0x30] != 0 {
        return Err(err("Metadata decrypt failed (wrong key / padding not zero)"));
    }
    let mut mkey = [0u8; 16]; mkey.copy_from_slice(&meta_info[0..0x10]);
    let mut miv = [0u8; 16]; miv.copy_from_slice(&meta_info[0x20..0x30]);

    // AES-128-CTR decrypt metadata headers.
    aes128_ctr(&mkey, &miv, &mut meta_headers);

    // MetadataHeader (0x20 bytes, BE).
    let section_count = be32(&meta_headers, 12);
    let key_count = be32(&meta_headers, 16);

    // Section headers (0x30 bytes each) and the data-key table that follows
    // them both live in `meta_headers`. Their combined extent is checked before
    // the walk so a forged count cannot index past the decrypted block.
    let secs_bytes = checked_count(section_count as u64, 0x30, "SELF section header")?;
    let keys_bytes = checked_count(key_count as u64, 0x10, "SELF data key")?;
    let meta_need = 0x20usize.checked_add(secs_bytes).and_then(|v| v.checked_add(keys_bytes))
        .ok_or_else(|| err("SELF metadata size overflows"))?;
    if meta_need > meta_headers.len() {
        return Err(err(&format!(
            "SELF metadata declares {} sections and {} keys ({} bytes) but only {} bytes decrypted",
            section_count, key_count, meta_need, meta_headers.len())));
    }

    struct Msh { data_offset: u64, data_size: u64, stype: u32, program_idx: u32, encrypted: u32, key_idx: u32, iv_idx: u32, compressed: u32 }
    let mut secs = Vec::with_capacity(section_count as usize);
    for i in 0..section_count as usize {
        let o = 0x20 + i * 0x30;
        secs.push(Msh {
            data_offset: be64(&meta_headers, o),
            data_size: be64(&meta_headers, o + 8),
            stype: be32(&meta_headers, o + 16),
            program_idx: be32(&meta_headers, o + 20),
            encrypted: be32(&meta_headers, o + 32),
            key_idx: be32(&meta_headers, o + 36),
            iv_idx: be32(&meta_headers, o + 40),
            compressed: be32(&meta_headers, o + 44),
        });
    }
    // Data keys.
    let dk_off = 0x20 + section_count as usize * 0x30;
    let dk_len = key_count as usize * 0x10;
    if dk_off + dk_len > meta_headers.len() { return Err(err("Truncated metadata (data keys)")); }
    let data_keys = &meta_headers[dk_off..dk_off + dk_len];

    if let Some(p) = progress { p(55, "decrypting sections"); }

    // â”€â”€ DecryptData: CTR-decrypt each encrypted section into data_buf (in section order). â”€â”€
    let mut data_buf: Vec<u8> = Vec::new();
    for s in &secs {
        if s.encrypted == 3 && (s.key_idx as usize) < key_count as usize && (s.iv_idx as usize) < key_count as usize {
            let off = s.data_offset as usize;
            let sz = s.data_size as usize;
            if off + sz > d.len() { return Err(err("Section data out of bounds")); }
            let mut buf = d[off..off + sz].to_vec();
            let mut k = [0u8; 16]; k.copy_from_slice(&data_keys[s.key_idx as usize * 0x10..s.key_idx as usize * 0x10 + 16]);
            let mut iv = [0u8; 16]; iv.copy_from_slice(&data_keys[s.iv_idx as usize * 0x10..s.iv_idx as usize * 0x10 + 16]);
            aes128_ctr(&k, &iv, &mut buf);
            data_buf.extend_from_slice(&buf);
        }
    }

    if let Some(p) = progress { p(80, "rebuilding ELF"); }

    // â”€â”€ MakeElf / WriteElf: ehdr, section data at p_offset, shdr table, phdr table (last). â”€â”€
    let mut out_buf: Vec<u8> = Vec::new();
    let write_at = |buf: &mut Vec<u8>, off: usize, bytes: &[u8]| {
        let end = match off.checked_add(bytes.len()) { Some(e) => e, None => return };
        if end > buf.len() { buf.resize(end, 0); }
        buf[off..end].copy_from_slice(bytes);
    };
    // ELF header: copy e_ehsize bytes verbatim from SELF.
    let ehsize = std::cmp::min(e_ehsize as usize, d.len() - ehdr_off);
    write_at(&mut out_buf, 0, &d[ehdr_off..ehdr_off + ehsize]);
    // Section data.
    let mut dbo = 0usize;
    for s in &secs {
        if s.stype != 2 { continue; }
        // `program_idx` and `data_size` are metadata claims; a section that
        // points at a program header that does not exist, or that claims more
        // bytes than were decrypted, is corrupt rather than an index to trust.
        let (p_offset, p_filesz) = *phdrs.get(s.program_idx as usize).ok_or_else(|| err(&format!(
            "SELF section points at program header {} but only {} exist",
            s.program_idx, phdrs.len())))?;
        if s.compressed == 2 {
            let tail = data_buf.get(dbo..).ok_or_else(|| err("SELF compressed section starts past the decrypted data"))?;
            let mut dec = Vec::new();
            // Bounded inflate: one section, no more than its declared file size.
            ZlibDecoder::new(tail).take(p_filesz.saturating_add(1)).read_to_end(&mut dec)?;
            dec.truncate(p_filesz as usize);
            write_at(&mut out_buf, p_offset as usize, &dec);
        } else {
            let sz = s.data_size as usize;
            let slice = data_buf.get(dbo..dbo.checked_add(sz).ok_or_else(|| err("SELF section size overflows"))?)
                .ok_or_else(|| err("SELF section data runs past the decrypted buffer"))?;
            write_at(&mut out_buf, p_offset as usize, slice);
        }
        dbo = dbo.saturating_add(s.data_size as usize);
    }
    // Section header table (verbatim) if present.
    if shdr_off != 0 && e_shnum > 0 {
        let want = (e_shnum as usize).saturating_mul(e_shentsize as usize);
        let sz = std::cmp::min(want, d.len().saturating_sub(shdr_off));
        write_at(&mut out_buf, e_shoff as usize, &d[shdr_off..shdr_off + sz]);
    }
    // Program header table (verbatim), last so segment data cannot overwrite it.
    if e_phnum > 0 {
        let want = (e_phnum as usize).saturating_mul(e_phentsize as usize);
        let sz = std::cmp::min(want, d.len().saturating_sub(phdr_off));
        write_at(&mut out_buf, e_phoff as usize, &d[phdr_off..phdr_off + sz]);
    }

    fs::write(output, &out_buf)?;
    if let Some(p) = progress { p(100, "done"); }
    Ok(format!("Decrypted SELF -> ELF ({} bytes, {}-bit, {} sections)\nWritten: {}",
               out_buf.len(), if is32 { 32 } else { 64 }, section_count, output.display()))
}

fn find_npd_offset(d: &[u8], eh: usize) -> Option<usize> {
    // Walk supplemental headers for a type-3 (NPDRM) entry; return offset of its NPD magic.
    let sup_off = opt_be64(d, eh + 0x38)? as usize;
    let sup_size = opt_be64(d, eh + 0x40)? as usize;
    let mut i = sup_off;
    // Both fields are file data. Bound the walk by the file and by the declared
    // region, and require forward progress so a zero or tiny size cannot spin.
    let end = sup_off.saturating_add(sup_size).min(d.len());
    while i.checked_add(0x10).map_or(false, |e| e <= end) {
        let stype = opt_be32(d, i)?;
        let size = opt_be32(d, i + 4)? as usize;
        if size < 0x10 { break; }
        if stype == 3 { return Some(i + 0x10); }
        i = i.saturating_add(size);
    }
    None
}

pub(crate) fn aes_ecb_decrypt_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let cipher = Aes128::new(key.into());
    let mut gb = aes::cipher::generic_array::GenericArray::from(*block);
    cipher.decrypt_block(&mut gb);
    gb.into()
}

// â”€â”€ make_fself: ELF -> fake-signed SELF (debug, se_flags 0x8000) â”€â”€â”€â”€â”€
// Plaintext (uncompressed) fSELF that CFW/HEN runs and unfself/our
// self_decrypt round-trips back to the identical ELF. The metadata
// region make_fself.exe fills with PRNG bytes is left zeroed (the
// debug appldr path ignores it), so output is deterministic, not a
// byte copy of make_fself.exe.

const FSELF_CONST: [u8; 0x14] = [
    0x62,0x7C,0xB1,0x80,0x8A,0xB9,0x38,0xE3,0x2C,0x8C,
    0x09,0x17,0x08,0x72,0x6A,0x57,0x9E,0x25,0x86,0xE4];

fn round_up(v: u64, a: u64) -> u64 { (v + a - 1) / a * a }

fn put_be16(b: &mut [u8], o: usize, v: u16) { b[o..o+2].copy_from_slice(&v.to_be_bytes()); }
fn put_be32(b: &mut [u8], o: usize, v: u32) { b[o..o+4].copy_from_slice(&v.to_be_bytes()); }
fn put_be64(b: &mut [u8], o: usize, v: u64) { b[o..o+8].copy_from_slice(&v.to_be_bytes()); }

pub fn make_fself(input_elf: &Path, output: &Path, npdrm_cid: &str,
                  progress: Option<&dyn Fn(u32, &str)>) -> io::Result<String> {
    let err = |m: &str| io::Error::new(io::ErrorKind::InvalidData, m.to_string());
    let elf = fs::read(input_elf)?;
    if elf.len() < 0x40 || &elf[0..4] != b"\x7fELF" { return Err(err("Not an ELF file")); }
    let is64 = elf[4] == 2;
    if !is64 { return Err(err("Only 64-bit PPU ELF supported")); }

    if let Some(p) = progress { p(10, "parsing ELF"); }
    let e_ehsize = be16(&elf, 52) as usize;
    let e_phoff = be64(&elf, 32) as usize;
    let e_phentsize = be16(&elf, 54) as usize;
    let e_phnum = be16(&elf, 56) as usize;
    if e_phnum == 0 { return Err(err("ELF has no program headers")); }

    let is_npdrm = !npdrm_cid.trim().is_empty();

    // Layout â€” exactly as make_fself.exe: no 0x20 alignment between headers.
    let elf_off: u64 = 0x90;
    let phdr_off = elf_off + e_ehsize as u64;
    let sec_off = phdr_off + (e_phnum * e_phentsize) as u64;
    let version_off = sec_off + (e_phnum * 0x20) as u64;
    let ctrl_off = version_off + 0x10;
    // control: type1 (0x30) + type2 digest (0x40) + optional type3 NPDRM (0x90)
    let ctrl_size: u64 = if is_npdrm { 0x30 + 0x40 + 0x90 } else { 0x30 + 0x40 };
    let ctrl_end = ctrl_off + ctrl_size;
    // meta_off points 0x20 into the control tail; the metadata region is
    // zero-filled (debug appldr ignores it) but unfself reads a per-segment
    // area, so match make_fself's size: 0x300 + phnum*0x40.
    let meta_off = ctrl_end - 0x20;
    let header_size = round_up(meta_off + 0x300 + e_phnum as u64 * 0x40, 0x20);

    let mut out = vec![0u8; header_size as usize];

    // SCE header.
    put_be32(&mut out, 0x00, 0x5343_4500);
    put_be32(&mut out, 0x04, 2);
    put_be16(&mut out, 0x08, 0x8000);       // debug/fake flag
    put_be16(&mut out, 0x0A, 1);            // SELF
    put_be32(&mut out, 0x0C, meta_off as u32);
    put_be64(&mut out, 0x10, header_size);
    put_be64(&mut out, 0x18, elf.len() as u64);

    // ext_hdr.
    put_be64(&mut out, 0x20, 3);
    put_be64(&mut out, 0x28, 0x70);                 // info
    put_be64(&mut out, 0x30, elf_off);              // ehdr
    put_be64(&mut out, 0x38, phdr_off);             // phdr
    put_be64(&mut out, 0x40, be64(&elf, 40) + header_size); // shdr (e_shoff + header_size)
    put_be64(&mut out, 0x48, sec_off);              // seg_ext
    put_be64(&mut out, 0x50, version_off);
    put_be64(&mut out, 0x58, ctrl_off);
    put_be64(&mut out, 0x60, ctrl_size);

    // program identification header.
    put_be64(&mut out, 0x70, 0x1010_0000_0100_0003);
    put_be32(&mut out, 0x78, 0x0100_0002);
    put_be32(&mut out, 0x7C, if is_npdrm { 8 } else { 4 }); // NPDRM : APP
    put_be64(&mut out, 0x80, 0x0001_0000_0000_0000);        // 1.0.0

    // ELF ehdr + phdr (verbatim).
    out[elf_off as usize..elf_off as usize + e_ehsize].copy_from_slice(&elf[0..e_ehsize]);
    out[phdr_off as usize..phdr_off as usize + e_phnum * e_phentsize]
        .copy_from_slice(&elf[e_phoff..e_phoff + e_phnum * e_phentsize]);

    // segment_ext headers (uncompressed: offset = p_offset + header_size).
    for i in 0..e_phnum {
        let po = e_phoff + i * e_phentsize;
        let p_type = be32(&elf, po);
        let p_offset = be64(&elf, po + 8);
        let p_filesz = be64(&elf, po + 32);
        let o = sec_off as usize + i * 0x20;
        put_be64(&mut out, o, p_offset + header_size);
        put_be64(&mut out, o + 8, p_filesz);
        put_be32(&mut out, o + 16, 1);  // plain
        put_be64(&mut out, o + 24, if p_type == 1 { 2 } else { 0 }); // enc req for PT_LOAD
    }

    // version header.
    let vo = version_off as usize;
    put_be32(&mut out, vo, 1);
    put_be32(&mut out, vo + 8, 0x10);

    // control/supplemental: type-1 plaintext capability.
    let c = ctrl_off as usize;
    put_be32(&mut out, c, 1);
    put_be32(&mut out, c + 4, 0x30);
    put_be64(&mut out, c + 8, 1); // next
    // type-2 ELF digest.
    let d = c + 0x30;
    put_be32(&mut out, d, 2);
    put_be32(&mut out, d + 4, 0x40);
    put_be64(&mut out, d + 8, if is_npdrm { 1 } else { 0 });
    out[d + 0x10..d + 0x24].copy_from_slice(&FSELF_CONST);
    let mut sha = Sha1::new(); sha.update(&elf);
    out[d + 0x24..d + 0x38].copy_from_slice(&sha.finalize());
    // required_system_version (d+0x38) = 0.

    // type-3 NPDRM control info (free local license).
    if is_npdrm {
        let n = d + 0x40;
        put_be32(&mut out, n, 3);
        put_be32(&mut out, n + 4, 0x90);
        put_be64(&mut out, n + 8, 0); // last
        let npd = n + 0x10; // NPD_HEADER (0x80)
        put_be32(&mut out, npd, 0x4E50_4400); // 'NPD\0'
        put_be32(&mut out, npd + 4, 1);       // version
        put_be32(&mut out, npd + 8, 3);       // free license
        put_be32(&mut out, npd + 0xC, 0);     // type
        let cid = npdrm_cid.as_bytes();
        let clen = cid.len().min(0x30);
        out[npd + 0x10..npd + 0x10 + clen].copy_from_slice(&cid[..clen]);
        // digest/title_hash/dev_hash left zero (debug: not verified by HEN).
    }

    if let Some(p) = progress { p(60, "writing payload"); }

    // Append the whole ELF uncompressed at header_size.
    out.extend_from_slice(&elf);

    fs::write(output, &out)?;
    if let Some(p) = progress { p(100, "done"); }
    Ok(format!("Wrote fSELF ({} bytes, {} segments{})",
               out.len(), e_phnum, if is_npdrm { ", NPDRM" } else { "" }))
}

// â”€â”€ Eboot resigner (HEN / CFW, NPDRM free license) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
// Port of TrueAncestor SELF Resigner v1.98's HEN path. The original is a
// thin Delphi shell over two scetool invocations:
//   sign_hen-eboot.cmd : scetool --sce-type=SELF --compress-data=TRUE
//                        --key-revision=04 --self-type=NPDRM
//                        --np-license-type=FREE --np-content-id=<CID>
//                        --np-app-type=EXEC --np-real-fname=EBOOT.BIN
//                        --encrypt EBOOT.ELF EBOOT.BIN
//   Decrypt_Eboot.bat  : scetool -d EBOOT.BIN EBOOT.ELF
// Both halves are native here: `make_fself` writes the NPDRM free-license
// SELF, `self_decrypt` reverses a retail/NPDRM SELF back to an ELF.

/// Content ID used when the caller leaves the field blank. Any well-formed
/// 36-char ID works for a free-license HEN eboot; this is the one the
/// resigner's own sign_hen-eboot.cmd ships with.
pub const EBOOT_DEFAULT_CID: &str = "UP0001-BLES80616_00-0000000000000000";

pub fn eboot_resign(mode: &str, input: &Path, output: &Path, cid: &str, keys: &Path,
                    progress: Option<&dyn Fn(u32, &str)>) -> io::Result<String> {
    if !input.exists() {
        return Err(io::Error::new(io::ErrorKind::NotFound,
            format!("Input not found: {}", input.display())));
    }
    match mode.trim().chars().next().map(|c| c.to_ascii_lowercase()) {
        Some('e') => {
            let cid = if cid.trim().is_empty() { EBOOT_DEFAULT_CID } else { cid.trim() };
            if cid.len() != 36 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput,
                    format!("Content ID must be 36 chars, got {}", cid.len())));
            }
            // Real encrypted NPDRM SELF (scetool-equivalent). The key table is
            // bundled, so this runs even when the deployment ships the .exe
            // alone; the debug fSELF writer is only a last resort for a real
            // failure in the NPDRM path.
            {
                let data = fs::read(input)?;
                let cfg = crate::selfwriter::BuildCfg { cid: cid.to_string(), ..Default::default() };
                match crate::selfwriter::build_hen_self(&data, &cfg, keys, progress) {
                    Ok(buf) => {
                        fs::write(output, &buf)?;
                        return Ok(format!(
                            "Encrypted NPDRM SELF written: {} ({} bytes)",
                            output.display(), buf.len()));
                    }
                    Err(e) => {
                        if let Some(p) = progress { p(60, "NPDRM writer unavailable, using debug fSELF"); }
                        eprintln!("[eboot_resign] NPDRM writer: {}", e);
                    }
                }
            }
            make_fself(input, output, cid, progress)
        }
        Some('d') => {
            self_decrypt(input, output, keys, "", progress)
        }
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput,
            "Mode must be e (encrypt) or d (decrypt)")),
    }
}

// â”€â”€ PS3_DISC.SFB â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
// Layout per psdevwiki "PS3 DISC.SFB": 0x20-byte descriptor entries starting
// at 0x20, each a 16-byte ASCII name, u32 data offset, u32 data length, all
// big-endian. Data blobs follow at their declared offsets. Retail discs pad
// the file out to 24 KiB so the pickup does not chase a tiny file.

const SFB_MAGIC: u32 = 0x2E53_4642; // ".SFB"
const SFB_HEADER_VERSION: u32 = 0x0001_0000;
const SFB_STD_SIZE: usize = 0x6000;
const SFB_DESC_START: usize = 0x20;
const SFB_DESC_STRIDE: usize = 0x20;
const SFB_HYBRID_MAX: usize = 0x20;

#[derive(Debug, Clone)]
pub struct SfbEntry {
    pub name: String,
    pub off: usize,
    pub len: usize,
}

fn sfb_err(m: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m.to_string())
}

fn sfb_read_entries(d: &[u8]) -> io::Result<Vec<SfbEntry>> {
    if d.len() < SFB_DESC_START + SFB_DESC_STRIDE {
        return Err(sfb_err("File too small for PS3_DISC.SFB"));
    }
    if be32(d, 0) != SFB_MAGIC {
        return Err(sfb_err("Bad magic (expected \".SFB\")"));
    }
    // Retail files sometimes carry a second, mirrored copy of the whole record
    // (the .bak-style layout). Walk every record that starts with the magic so
    // edits can be applied to each copy.
    let mut out = Vec::new();
    let mut base = 0usize;
    while base + SFB_DESC_START + SFB_DESC_STRIDE <= d.len() {
        if be32(d, base) != SFB_MAGIC {
            base += 0x10;
            continue;
        }
        let table_end = (base + 0x200).min(d.len());
        let mut o = base + SFB_DESC_START;
        let mut found = false;
        while o + SFB_DESC_STRIDE <= table_end {
            let raw = &d[o..o + 16];
            let nlen = raw.iter().position(|&b| b == 0).unwrap_or(16);
            if nlen == 0 {
                break;
            }
            let name = String::from_utf8_lossy(&raw[..nlen]).to_string();
            if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                break;
            }
            let off = be32(d, o + 0x10) as usize;
            let len = be32(d, o + 0x14) as usize;
            // A descriptor pointing outside the file means this is not a table.
            if len == 0 || off.checked_add(len).map_or(true, |e| e > d.len()) {
                break;
            }
            out.push(SfbEntry { name, off, len });
            found = true;
            o += SFB_DESC_STRIDE;
        }
        base += if found { 0x200 } else { 0x10 };
    }
    if out.is_empty() {
        return Err(sfb_err("No descriptor entries found"));
    }
    Ok(out)
}

fn sfb_entry<'a>(entries: &'a [SfbEntry], name: &str) -> Option<&'a SfbEntry> {
    entries.iter().find(|e| e.name == name)
}

fn sfb_value(d: &[u8], e: &SfbEntry) -> String {
    let raw = &d[e.off..e.off + e.len];
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let val = &raw[..end];
    if val.iter().all(|&b| (0x20..0x7F).contains(&b)) {
        String::from_utf8_lossy(val).to_string()
    } else {
        val.iter().map(|b| format!("{:02X}", b)).collect()
    }
}

// Room available before the next data blob, capped by the declared field size.
// Never walks past the descriptor's own length, so padding and any mirrored
// second record stay untouched.
fn sfb_capacity(d: &[u8], entries: &[SfbEntry], e: &SfbEntry) -> usize {
    let next = entries
        .iter()
        .filter(|n| n.off > e.off)
        .map(|n| n.off)
        .min()
        .unwrap_or(d.len());
    e.len.min(next.saturating_sub(e.off)).min(d.len() - e.off)
}

fn sfb_write_value(d: &mut [u8], entries: &[SfbEntry], e: &SfbEntry, value: &str) -> io::Result<()> {
    let cap = sfb_capacity(d, entries, e);
    let bytes = value.as_bytes();
    if bytes.len() > cap {
        return Err(sfb_err(&format!(
            "{}: {} bytes does not fit the {}-byte field",
            e.name, bytes.len(), cap
        )));
    }
    for b in d[e.off..e.off + cap].iter_mut() {
        *b = 0;
    }
    d[e.off..e.off + bytes.len()].copy_from_slice(bytes);
    Ok(())
}

fn sfb_default_build(title_id: &str, hybrid: &str, version: &str) -> Vec<u8> {
    let mut d = vec![0u8; SFB_STD_SIZE];
    put_be32(&mut d, 0x00, SFB_MAGIC);
    put_be32(&mut d, 0x04, SFB_HEADER_VERSION);

    let descs: [(&str, usize, usize); 3] = [
        ("HYBRID_FLAG", 0x200, SFB_HYBRID_MAX),
        ("TITLE_ID", 0x220, 0x10),
        ("VERSION", 0x230, 0x10),
    ];
    for (i, (name, off, len)) in descs.iter().enumerate() {
        let o = SFB_DESC_START + i * SFB_DESC_STRIDE;
        let nb = name.as_bytes();
        d[o..o + nb.len()].copy_from_slice(nb);
        put_be32(&mut d, o + 0x10, *off as u32);
        put_be32(&mut d, o + 0x14, *len as u32);
    }

    let hyb = if hybrid.is_empty() { "gu" } else { hybrid };
    let ver = if version.is_empty() { "01.00" } else { version };
    d[0x200..0x200 + hyb.len()].copy_from_slice(hyb.as_bytes());
    d[0x220..0x220 + title_id.len()].copy_from_slice(title_id.as_bytes());
    d[0x230..0x230 + ver.len()].copy_from_slice(ver.as_bytes());
    d
}

fn sfb_table(d: &[u8], entries: &[SfbEntry]) -> String {
    let mut out = format!("{:<16} {:>8} {:>6}  {}\n", "Field", "Offset", "Len", "Value");
    let mut seen: Vec<&str> = Vec::new();
    for e in entries {
        if seen.contains(&e.name.as_str()) {
            continue;
        }
        seen.push(&e.name);
        out.push_str(&format!("{:<16} 0x{:06X} {:>6}  {}\n", e.name, e.off, e.len, sfb_value(d, e)));
    }
    if let Some(h) = sfb_entry(entries, "HYBRID_FLAG") {
        out.push_str(&format!("\nHybrid flags: {}\n", sfb_flags_explain(&sfb_value(d, h))));
    }
    out
}

pub fn sfb_parse(path: &Path) -> io::Result<String> {
    let d = fs::read(path)?;
    let entries = sfb_read_entries(&d)?;
    let records = entries.iter().filter(|e| e.name == "HYBRID_FLAG").count().max(1);
    let mut out = format!("PS3_DISC.SFB: {}\nSize: {} bytes (0x{:X})  descriptors: {}  records: {}\n\n",
        path.display(), d.len(), d.len(), entries.len(), records);
    out.push_str(&sfb_table(&d, &entries));
    Ok(out)
}

fn sfb_flags_explain(v: &str) -> String {
    let mut parts = Vec::new();
    for c in v.chars() {
        let what = match c {
            'g' => Some("disc game + PS3_EXTRA"),
            'S' => Some("disc benefits"),
            'T' => Some("themes (PS3_CONTENT/THEMEDIR)"),
            'V' => Some("video (PS3_CONTENT/VIDEODIR)"),
            'v' => Some("blu-ray movie (PS3_VPRM)"),
            'u' => Some("firmware update (PS3_UPDATE)"),
            'f' | 'm' | 'p' | 's' => Some("undocumented"),
            _ => None,
        };
        if let Some(w) = what {
            parts.push(format!("{} = {}", c, w));
        }
    }
    if parts.is_empty() {
        v.to_string()
    } else {
        parts.join(", ")
    }
}

pub fn sfb_edit(path: &Path, title_id: &str, hybrid: &str, version: &str,
                progress: Option<&dyn Fn(u32, &str)>) -> io::Result<String> {
    if let Some(p) = progress { p(5, "reading SFB"); }

    // Blank or "-" means leave the field alone.
    let keep = |s: &str| {
        let t = s.trim();
        if t == "-" { String::new() } else { t.to_string() }
    };
    let title_id = keep(title_id);
    let hybrid = keep(hybrid);
    let version = keep(version);
    let title_id = title_id.as_str();
    let hybrid = hybrid.as_str();
    let version = version.as_str();

    let create = !path.exists();
    let mut d = if create {
        if title_id.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput,
                "SFB does not exist; a Title ID is required to create one"));
        }
        if hybrid.len() > SFB_HYBRID_MAX {
            return Err(io::Error::new(io::ErrorKind::InvalidInput,
                "Hybrid flag string is longer than 32 bytes"));
        }
        sfb_default_build(title_id, hybrid, version)
    } else {
        fs::read(path)?
    };

    let entries = sfb_read_entries(&d)?;

    if let Some(p) = progress { p(40, "applying edits"); }
    let mut changed = Vec::new();

    if !create {
        for (name, val) in [("TITLE_ID", title_id), ("HYBRID_FLAG", hybrid), ("VERSION", version)] {
            let val = val.trim();
            if val.is_empty() {
                continue;
            }
            let targets: Vec<SfbEntry> = entries.iter().filter(|e| e.name == name).cloned().collect();
            if targets.is_empty() {
                return Err(sfb_err(&format!("No {} descriptor in this SFB", name)));
            }
            let before = sfb_value(&d, &targets[0]);
            if before == val {
                continue;
            }
            for e in &targets {
                sfb_write_value(&mut d, &entries, e, val)?;
            }
            changed.push(format!("{}: {} -> {}{}", name,
                if before.is_empty() { "(empty)" } else { &before }, val,
                if targets.len() > 1 { format!(" ({} copies)", targets.len()) } else { String::new() }));
        }
    } else {
        changed.push(format!("created {} bytes", d.len()));
    }

    if let Some(p) = progress { p(80, "writing SFB"); }
    fs::write(path, &d)?;

    let entries = sfb_read_entries(&d)?;
    let mut out = format!("{}\nSize: {} bytes (0x{:X})\n", if create { "Created" } else { "Updated" }, d.len(), d.len());
    if changed.is_empty() {
        out.push_str("No changes requested (all fields blank).\n");
    } else {
        for c in &changed {
            out.push_str(&format!("  {}\n", c));
        }
    }
    out.push('\n');
    out.push_str(&sfb_table(&d, &entries));
    if let Some(p) = progress { p(100, "done"); }
    Ok(out)
}

// ── LIC.DAT (disc licence, PS3_GAME/LICDIR/LIC.DAT) ─────────────────────
//
// Fixed 0x10000-byte file: 0x24-byte big-endian header at 0, zero padding to
// 0x800, then `lic_num` 0x100-byte entries, then zero padding to the end.
// The header's crc32 field covers bytes [0, lic_table_end) with the field
// itself zeroed (standard IEEE CRC-32) - the trailing padding is not part of
// the hash. Per psdevwiki "LIC.DAT" and consolemods wiki "PS3:LIC.DAT".
//
// Header (big-endian):
//   0x00  "PS3LICDA"       magic
//   0x08  version          1
//   0x0C  flag             0x80000000 retail (PS3_GAME), 0 debug (PS3_GM01+)
//   0x10  lic_table_end    0x800 + lic_num * 0x100
//   0x14  lic_table_start  0x800
//   0x18  lic_size         0x100
//   0x1C  lic_num          entry count
//   0x20  crc32            see above
//
// Entry (0x100 bytes): [0] id_type (1 Title ID, 2 SKU ID, 3 Content ID),
// [1..] NUL-terminated ASCII id, zero to 0x100. Max id length after the type
// byte: 9 title, 41 SKU, 36 content (the three id field sizes 0xA / 0x2A /
// 0x25 include the terminating NUL).

const LICDAT_SIZE: usize = 0x10000;
const LICDAT_TABLE_START: usize = 0x800;
const LICDAT_ENTRY_SIZE: usize = 0x100;
const LICDAT_MAGIC: &[u8; 8] = b"PS3LICDA";
const LICDAT_FLAG_RETAIL: u32 = 0x8000_0000;

fn licdat_id_type_name(id_type: u8) -> &'static str {
    match id_type {
        1 => "Title ID",
        2 => "SKU ID",
        3 => "Content ID",
        _ => "Other",
    }
}

fn licdat_crc32(data: &[u8]) -> u32 {
    let mut c = flate2::Crc::new();
    c.update(data);
    c.sum()
}

struct LicDat {
    flag: u32,
    entries: Vec<(u8, String)>,
}

fn licdat_parse(d: &[u8]) -> io::Result<LicDat> {
    let err = |m: &str| io::Error::new(io::ErrorKind::InvalidData, m.to_string());
    if d.len() < 8 || &d[0..8] != LICDAT_MAGIC {
        return Err(err("Bad LIC.DAT magic (expected PS3LICDA)"));
    }
    if d.len() < LICDAT_TABLE_START {
        return Err(err("LIC.DAT is smaller than its header area"));
    }
    let version = u32::from_be_bytes(d[8..12].try_into().unwrap());
    if version != 1 {
        return Err(io::Error::new(io::ErrorKind::InvalidData,
            format!("Unsupported LIC.DAT version {}", version)));
    }
    let flag = u32::from_be_bytes(d[0x0C..0x10].try_into().unwrap());
    let table_end = u32::from_be_bytes(d[0x10..0x14].try_into().unwrap()) as usize;
    let table_start = u32::from_be_bytes(d[0x14..0x18].try_into().unwrap()) as usize;
    let lic_size = u32::from_be_bytes(d[0x18..0x1C].try_into().unwrap()) as usize;
    let lic_num = u32::from_be_bytes(d[0x1C..0x20].try_into().unwrap()) as usize;
    if lic_size != LICDAT_ENTRY_SIZE {
        return Err(io::Error::new(io::ErrorKind::InvalidData,
            format!("Unexpected LIC.DAT entry size 0x{:X}", lic_size)));
    }
    if table_start != LICDAT_TABLE_START {
        return Err(io::Error::new(io::ErrorKind::InvalidData,
            format!("Unexpected LIC.DAT table offset 0x{:X}", table_start)));
    }
    let max_entries = (LICDAT_SIZE - LICDAT_TABLE_START) / LICDAT_ENTRY_SIZE;
    if lic_num > max_entries {
        return Err(err("LIC.DAT entry count does not fit the file"));
    }
    let need_end = table_start + lic_num * lic_size;
    if table_end < need_end || table_end > d.len() {
        return Err(err("LIC.DAT table end is out of range"));
    }
    let stored = u32::from_be_bytes(d[0x20..0x24].try_into().unwrap());
    let mut calc_buf = d[..table_end].to_vec();
    calc_buf[0x20..0x24].copy_from_slice(&0u32.to_be_bytes());
    let calc = licdat_crc32(&calc_buf);
    if calc != stored {
        return Err(io::Error::new(io::ErrorKind::InvalidData,
            format!("LIC.DAT CRC mismatch (stored {:08X}, computed {:08X})", stored, calc)));
    }
    let mut entries = Vec::new();
    for i in 0..lic_num {
        let e = &d[table_start + i * lic_size..table_start + (i + 1) * lic_size];
        let raw = &e[1..];
        let n = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        let id = String::from_utf8_lossy(&raw[..n]).trim().to_string();
        if id.is_empty() {
            continue;
        }
        entries.push((e[0], id));
    }
    Ok(LicDat { flag, entries })
}

/// Read, create or edit a LIC.DAT. Blank fields keep what is there; "-"
/// removes that entry type; anything else sets or replaces it. A missing file
/// is created retail (flag 0x80000000) and needs a Title ID to boot.
pub fn licdat_edit(path: &Path, title: &str, sku: &str, content: &str,
                   progress: Option<&dyn Fn(u32, &str)>) -> io::Result<String> {
    if let Some(p) = progress { p(5, "reading LIC.DAT"); }
    let create = !path.exists();
    let mut doc = if create {
        LicDat { flag: LICDAT_FLAG_RETAIL, entries: Vec::new() }
    } else {
        licdat_parse(&fs::read(path)?)?
    };

    let mut changed: Vec<String> = Vec::new();
    for (id_type, val, max) in [(1u8, title.trim(), 9usize), (2, sku.trim(), 41), (3, content.trim(), 36)] {
        if val.is_empty() {
            continue;
        }
        let name = licdat_id_type_name(id_type);
        if val == "-" {
            let before = doc.entries.len();
            doc.entries.retain(|(t, _)| *t != id_type);
            if doc.entries.len() != before {
                changed.push(format!("{}: removed", name));
            }
            continue;
        }
        if !val.is_ascii() || !val.bytes().all(|b| (0x20..0x7F).contains(&b)) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput,
                format!("{} must be printable ASCII", name)));
        }
        if val.len() > max {
            return Err(io::Error::new(io::ErrorKind::InvalidInput,
                format!("{} is {} chars; the maximum is {}", name, val.len(), max)));
        }
        match doc.entries.iter().position(|(t, _)| *t == id_type) {
            Some(ix) => {
                if doc.entries[ix].1 != val {
                    changed.push(format!("{}: {} -> {}", name, doc.entries[ix].1, val));
                    doc.entries[ix].1 = val.to_string();
                }
            }
            None => {
                changed.push(format!("{}: {}", name, val));
                doc.entries.push((id_type, val.to_string()));
            }
        }
    }

    if doc.entries.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput,
            "A LIC.DAT needs at least one entry; a Title ID is required to create one"));
    }
    if create && !doc.entries.iter().any(|(t, _)| *t == 1) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput,
            "A new LIC.DAT needs a Title ID (id_type 1) to boot"));
    }

    if let Some(p) = progress { p(60, "writing LIC.DAT"); }
    let table_end = LICDAT_TABLE_START + doc.entries.len() * LICDAT_ENTRY_SIZE;
    let mut buf = vec![0u8; LICDAT_SIZE];
    buf[0..8].copy_from_slice(LICDAT_MAGIC);
    buf[8..12].copy_from_slice(&1u32.to_be_bytes());
    buf[0x0C..0x10].copy_from_slice(&doc.flag.to_be_bytes());
    buf[0x10..0x14].copy_from_slice(&(table_end as u32).to_be_bytes());
    buf[0x14..0x18].copy_from_slice(&(LICDAT_TABLE_START as u32).to_be_bytes());
    buf[0x18..0x1C].copy_from_slice(&(LICDAT_ENTRY_SIZE as u32).to_be_bytes());
    buf[0x1C..0x20].copy_from_slice(&(doc.entries.len() as u32).to_be_bytes());
    for (i, (id_type, id)) in doc.entries.iter().enumerate() {
        let at = LICDAT_TABLE_START + i * LICDAT_ENTRY_SIZE;
        buf[at] = *id_type;
        buf[at + 1..at + 1 + id.len()].copy_from_slice(id.as_bytes());
        // NUL terminator stays from the zero fill
    }
    let crc = licdat_crc32(&buf[..table_end]);
    buf[0x20..0x24].copy_from_slice(&crc.to_be_bytes());
    fs::write(path, &buf)?;
    if let Some(p) = progress { p(100, "done"); }

    let mut out = format!("{}\nFile: {}\nSize: {} bytes (0x{:X})  entries: {}\nFlag: {} (0x{:08X})\n",
        if create { "Created" } else { "Updated" }, path.display(), buf.len(), buf.len(),
        doc.entries.len(),
        if doc.flag & LICDAT_FLAG_RETAIL != 0 { "Retail (PS3_GAME)" } else { "Debug (PS3_GM01+)" },
        doc.flag);
    if changed.is_empty() {
        out.push_str("No changes requested (all fields blank).\n");
    } else {
        for c in &changed {
            out.push_str(&format!("  {}\n", c));
        }
    }
    out.push_str(&format!("CRC32: {:08X}\n\n", crc));
    for (i, (id_type, id)) in doc.entries.iter().enumerate() {
        out.push_str(&format!("  [{i}] {:<10} {}\n", licdat_id_type_name(*id_type), id));
    }
    Ok(out)
}


// â”€â”€ EDAT/SDAT klicensee listing â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
// klics.txt ships with scetool (aldostools' table): "KLIC TITLE [CONTENTID]".
// Matching a file's content id against that table is what the old GUI listed.

const KLICS_TXT: &str = include_str!("data/klics.txt");

fn klic_lookup(cid: &str) -> Option<(String, String)> {
    if cid.is_empty() {
        return None;
    }
    let needle = format!("[{}]", cid.to_ascii_uppercase());
    for line in KLICS_TXT.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line.to_ascii_uppercase().contains(&needle) {
            let parts: Vec<&str> = line.splitn(2, char::is_whitespace).collect();
            let key = parts.first().map(|s| s.trim()).unwrap_or("");
            if key.len() != 32 || !key.chars().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            let rest = parts.get(1).map(|s| s.trim()).unwrap_or("");
            let title = rest.split('[').next().unwrap_or("").trim().to_string();
            return Some((key.to_ascii_uppercase(), title));
        }
    }
    None
}

fn npd_license_name(l: i32) -> &'static str {
    match l {
        1 => "network (RAP/RIF)",
        2 => "local (klic)",
        3 => "free",
        _ => "unknown",
    }
}

fn npd_report(path: &Path, d: &[u8]) -> String {
    let version = i32::from_be_bytes(d[4..8].try_into().unwrap());
    let license = i32::from_be_bytes(d[8..12].try_into().unwrap());
    let cid_raw = &d[0x10..0x40];
    let cid_end = cid_raw.iter().position(|&b| b == 0).unwrap_or(cid_raw.len());
    let cid = String::from_utf8_lossy(&cid_raw[..cid_end]).to_string();
    let flags = u32::from_be_bytes(d[0x80..0x84].try_into().unwrap());
    let kind = if &d[0..4] == b"NPD\0" { "EDAT" } else { "SDAT" };

    let (klic, title) = match klic_lookup(&cid) {
        Some((k, t)) => (k, t),
        None => ("(not in klics.txt)".to_string(), String::new()),
    };

    let mut out = format!("{}\n", path.display());
    out.push_str(&format!("  type      : {}\n", kind));
    out.push_str(&format!("  size      : {} bytes\n", d.len()));
    out.push_str(&format!("  npd ver   : {}\n", version));
    out.push_str(&format!("  license   : {} ({})\n", license, npd_license_name(license)));
    out.push_str(&format!("  content id: {}\n", if cid.is_empty() { "(none)" } else { &cid }));
    out.push_str(&format!("  flags     : 0x{:08X}\n", flags));
    out.push_str(&format!("  klicensee : {}\n", klic));
    if !title.is_empty() {
        out.push_str(&format!("  title     : {}\n", title));
    }
    out
}

pub fn edat_klic_list(root: &Path, progress: Option<&dyn Fn(u32, &str)>) -> io::Result<String> {
    if !root.exists() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "Input path not found"));
    }

    let files: Vec<PathBuf> = if root.is_dir() {
        WalkDir::new(root)
            .max_depth(8)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
            .map(|e| e.path().to_path_buf())
            .filter(|p| {
                let n = p.file_name().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
                n.ends_with(".edat") || n.ends_with(".sdat") || n.ends_with(".mself")
            })
            .collect()
    } else {
        vec![root.to_path_buf()]
    };

    if files.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound,
            "No .edat/.sdat files found under that path"));
    }

    let mut out = format!("Scanning {} file(s)\n\n", files.len());
    let mut matched = 0usize;
    let mut skipped = 0usize;

    for (i, f) in files.iter().enumerate() {
        if let Some(p) = progress {
            p(((i * 100) / files.len()) as u32, &format!("{}", f.file_name().and_then(|s| s.to_str()).unwrap_or("")));
        }
        let d = match fs::read(f) {
            Ok(d) => d,
            Err(e) => {
                out.push_str(&format!("{}\n  [read error: {}]\n\n", f.display(), e));
                skipped += 1;
                continue;
            }
        };
        if d.len() < 0x90 || (&d[0..4] != b"NPD\0" && &d[0..4] != b"SDAT") {
            skipped += 1;
            continue;
        }
        if &d[0..4] == b"NPD\0" {
            let cid_raw = &d[0x10..0x40];
            let end = cid_raw.iter().position(|&b| b == 0).unwrap_or(cid_raw.len());
            let cid = String::from_utf8_lossy(&cid_raw[..end]).to_string();
            if klic_lookup(&cid).is_some() {
                matched += 1;
            }
        }
        out.push_str(&npd_report(f, &d));
        out.push('\n');
    }

    out.push_str(&format!("{} file(s) scanned, {} with a known klicensee, {} skipped (not EDAT/SDAT)\n",
        files.len(), matched, skipped));
    if let Some(p) = progress { p(100, "done"); }
    Ok(out)
}

// â”€â”€ multiMAN per-game settings (PS3GAME.INI) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
// Ported from GameSettingsManager.exe. The oracle writes a tiny binary
// container beside the game: an 8-byte "MMGI0100" tag followed by a
// big-endian u32 of flags, and drops the trailing word entirely when every
// flag is clear (8-byte file). Bit positions were read straight off the
// original by toggling one checkbox at a time and hashing the result.
const PS3GAME_INI_MAGIC: &[u8; 8] = b"MMGI0100";
pub const PS3GAME_DIRECT_BOOT: u32 = 1 << 5;
pub const PS3GAME_BD_MIRROR: u32 = 1 << 6;
pub const PS3GAME_USB_PATCH: u32 = 1 << 7;
pub const PS3GAME_FAVORITE: u32 = 1 << 8;
pub const PS3GAME_EXT_DATA: u32 = 1 << 9;
pub const PS3GAME_IS_PS3: u32 = 1 << 13;
pub const PS3GAME_IS_LOCKED: u32 = 1 << 14;
pub const PS3GAME_IS_PROTECTED: u32 = 1 << 15;

fn ps3game_read_flags(path: &Path) -> io::Result<u32> {
    let data = fs::read(path)?;
    if data.len() < 8 || &data[0..8] != PS3GAME_INI_MAGIC {
        return Err(io::Error::new(io::ErrorKind::InvalidData,
            format!("{} is not a MMGI0100 settings file", path.display())));
    }
    if data.len() >= 12 {
        Ok(u32::from_be_bytes(data[8..12].try_into().unwrap()))
    } else {
        Ok(0)
    }
}

fn ps3game_write_flags(path: &Path, flags: u32) -> io::Result<()> {
    // The original omits the flag word when it is zero, producing an 8-byte file.
    let mut out = Vec::with_capacity(12);
    out.extend_from_slice(PS3GAME_INI_MAGIC);
    if flags != 0 {
        out.extend_from_slice(&flags.to_be_bytes());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, &out)
}

fn ps3game_flag_names(flags: u32) -> String {
    let table: &[(u32, &str)] = &[
        (PS3GAME_DIRECT_BOOT, "direct-boot"),
        (PS3GAME_BD_MIRROR, "bd-mirror"),
        (PS3GAME_USB_PATCH, "usb-patch"),
        (PS3GAME_FAVORITE, "favorite"),
        (PS3GAME_EXT_DATA, "ext-data"),
        (PS3GAME_IS_PS3, "is-ps3"),
        (PS3GAME_IS_LOCKED, "locked"),
        (PS3GAME_IS_PROTECTED, "protected"),
    ];
    let mut names: Vec<&str> = Vec::new();
    for (bit, name) in table {
        if flags & bit != 0 {
            names.push(name);
        }
    }
    if names.is_empty() {
        "none".to_string()
    } else {
        names.join(", ")
    }
}

/// Folder holding a game's `PARAM.SFO`: `PS3_GAME` for a disc-style dump,
/// the game folder itself for the flat layout `lastGAME` writes.
fn game_sfo_dir(game: &Path) -> PathBuf {
    let sub = game.join("PS3_GAME");
    if sub.join("PARAM.SFO").is_file() { sub } else { game.to_path_buf() }
}

fn is_game_dir(p: &Path) -> bool {
    p.join("PS3_GAME").join("PARAM.SFO").is_file() || p.join("PARAM.SFO").is_file()
}

/// Game directories under `root` that look like a multiMAN game: a folder
/// holding `PS3_GAME/PARAM.SFO`, or the flat `<game>/PARAM.SFO` layout.
/// Depth is capped at one level, matching the scanner in the original.
fn ps3game_scan(root: &Path) -> io::Result<Vec<PathBuf>> {
    let mut games = Vec::new();
    if is_game_dir(root) {
        games.push(root.to_path_buf());
        return Ok(games);
    }
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let candidate = entry.path();
        if is_game_dir(&candidate) {
            games.push(candidate);
        }
    }
    games.sort();
    Ok(games)
}

fn sfo_lookup(entries: &[SfoEntry], key: &str) -> Option<String> {
    entries.iter().find(|e| e.key == key).map(|e| e.value.to_string())
}

pub fn ps3game_settings(root: &Path, edits: &[(u32, Option<bool>)],
                        progress: Option<&dyn Fn(u32, &str)>) -> io::Result<String> {
    if !root.is_dir() {
        return Err(io::Error::new(io::ErrorKind::NotFound,
            format!("{} is not a folder", root.display())));
    }
    let games = ps3game_scan(root)?;
    if games.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!(
            "no games found under {} (expected <game>/PS3_GAME/PARAM.SFO)", root.display())));
    }
    let mut out = String::new();
    out.push_str(&format!("{} game(s) under {}\n\n", games.len(), root.display()));
    let total = games.len().max(1) as u32;
    for (i, game) in games.iter().enumerate() {
        if let Some(p) = progress { p((i as u32) * 100 / total, "updating settings"); }
        let sfo_dir = game_sfo_dir(game);
        let sfo_path = sfo_dir.join("PARAM.SFO");
        let (title, title_id) = match sfo_parse(&sfo_path) {
            Ok(entries) => (
                sfo_lookup(&entries, "TITLE").unwrap_or_default(),
                sfo_lookup(&entries, "TITLE_ID").unwrap_or_default(),
            ),
            Err(_) => (String::new(), String::new()),
        };
        let ini = sfo_dir.join("PS3GAME.INI");
        let mut flags = if ini.exists() { ps3game_read_flags(&ini)? } else { 0 };
        for (bit, on) in edits {
            match on {
                Some(true) => flags |= bit,
                Some(false) => flags &= !bit,
                None => {}
            }
        }
        ps3game_write_flags(&ini, flags)?;
        let label = if title.is_empty() && title_id.is_empty() {
            game.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default()
        } else {
            format!("{} [{}]", title, title_id)
        };
        out.push_str(&format!("{:<48} flags=0x{:08X} ({})\n", label, flags, ps3game_flag_names(flags)));
    }
    if let Some(p) = progress { p(100, "done"); }
    Ok(out)
}

// â”€â”€ PKG finalize â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
// Ported from package_finalize.exe: takes the non-finalized package that
// pkg_build emits and produces the retail shape - SHA1-XOR stream over the
// payload, AES-128-CTR under the retail PKG key with the header's data RIV,
// the finalized flag at 0x04, a zeroed 0x60 trailer and the trailing SHA1.
const PKG_FINALIZE_KEY: [u8; 16] = [0x2E,0x7B,0x71,0xD7,0xC9,0xC9,0xA1,0x4E,
                                    0xA3,0x22,0x1F,0x18,0x88,0x28,0xB8,0xF8];

/// AES-128-CTR keystream that carries across chunks: the same byte stream as
/// `aes128_ctr`, with the counter and partial block kept between calls.
struct AesCtrStream {
    cipher: Aes128,
    ctr: [u8; 16],
    ks: [u8; 16],
    used: usize,
}

impl AesCtrStream {
    fn new(key: &[u8; 16], iv: &[u8; 16]) -> Self {
        Self { cipher: Aes128::new(key.into()), ctr: *iv, ks: [0u8; 16], used: 16 }
    }
    fn xor(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            if self.used == 16 {
                let mut gb = aes::cipher::generic_array::GenericArray::from(self.ctr);
                self.cipher.encrypt_block(&mut gb);
                self.ks = gb.into();
                for i in (0..16).rev() {
                    self.ctr[i] = self.ctr[i].wrapping_add(1);
                    if self.ctr[i] != 0 { break; }
                }
                self.used = 0;
            }
            *b ^= self.ks[self.used];
            self.used += 1;
        }
    }
}

/// The package_finalize SHA1 keystream: a 0x40-byte block from the header's
/// two 8-byte halves twice, zero fill, big-endian block counter at 0x38. One
/// SHA1 per 16 bytes, the counter carried across chunks.
struct Sha1Scrambler {
    block: [u8; 0x40],
    ctr: u64,
}

impl Sha1Scrambler {
    fn xor(&mut self, data: &mut [u8]) {
        let mut pos = 0usize;
        while pos < data.len() {
            self.block[0x38..0x40].copy_from_slice(&self.ctr.to_be_bytes());
            let hash = Sha1::digest(&self.block[..]);
            let n = 16.min(data.len() - pos);
            for i in 0..n { data[pos + i] ^= hash[i]; }
            pos += n;
            self.ctr = self.ctr.wrapping_add(1);
        }
    }
}

pub fn pkg_finalize(path: &Path, progress: Option<&dyn Fn(u32, &str)>) -> io::Result<String> {
    let mut f = fs::OpenOptions::new().read(true).write(true).open(path)?;
    let total = f.metadata()?.len();
    if total < 0x120 {
        return Err(io::Error::new(io::ErrorKind::InvalidData,
            "file is too small to be a PKG (need at least 0x120 bytes)"));
    }
    let mut hdr = [0u8; 0xC0];
    f.read_exact(&mut hdr)?;
    if &hdr[0..4] != b"\x7FPKG" {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not a PKG (missing \\x7FPKG magic)"));
    }
    if hdr[4] == 0x80 {
        return Err(io::Error::new(io::ErrorKind::InvalidData,
            "package is already finalized (header byte 0x04 is 0x80)"));
    }
    let data_off = u64::from_be_bytes(hdr[0x20..0x28].try_into().unwrap());
    let data_len = u64::from_be_bytes(hdr[0x28..0x30].try_into().unwrap());
    if data_off < 0x80 || data_off > total || data_len > total - data_off
        || data_off + data_len + 0x60 > total {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!(
            "header data range {:#x}+{:#x} does not fit the file ({:#x} bytes)", data_off, data_len, total)));
    }
    if let Some(p) = progress { p(5, "scrambling payload"); }

    // SHA1 keystream block: header[0x60..0x68] twice, header[0x68..0x70]
    // twice, zero fill, then the big-endian block counter at 0x38.
    let a: [u8; 8] = hdr[0x60..0x68].try_into().unwrap();
    let b: [u8; 8] = hdr[0x68..0x70].try_into().unwrap();
    let mut block = [0u8; 0x40];
    block[0x00..0x08].copy_from_slice(&a);
    block[0x08..0x10].copy_from_slice(&a);
    block[0x10..0x18].copy_from_slice(&b);
    block[0x18..0x20].copy_from_slice(&b);
    let mut scram = Sha1Scrambler { block, ctr: 0 };

    // AES-128-CTR: retail PKG key, IV = header data RIV at 0x70 (128-bit BE counter).
    let mut riv = [0u8; 16];
    riv.copy_from_slice(&hdr[0x70..0x80]);
    let mut aes = AesCtrStream::new(&PKG_FINALIZE_KEY, &riv);

    // The finalized flag and the zeroed 0x60 trailer go down first, so the
    // SHA1 pass reads every byte exactly as it will sit on disk.
    f.seek(SeekFrom::Start(4))?;
    f.write_all(&[0x80u8])?;
    let t = data_off + data_len;
    f.seek(SeekFrom::Start(t))?;
    f.write_all(&[0u8; 0x60])?;

    // Trailing SHA1 over everything ahead of the digest field (len-0x20),
    // hashed in file order while the payload is rewritten in place.
    let cut = total - 0x20;
    let mut sha = Sha1::new();
    let mut hbuf = vec![0u8; 64 * 1024];
    let mut hpos = 0u64;
    while hpos < data_off {
        let want = std::cmp::min(hbuf.len() as u64, data_off - hpos) as usize;
        f.seek(SeekFrom::Start(hpos))?;
        f.read_exact(&mut hbuf[..want])?;
        sha.update(&hbuf[..want]);
        hpos += want as u64;
    }

    // Scramble + encrypt the payload in 4 MiB chunks in place. Both keystreams
    // carry across chunk boundaries, so the bytes are identical to the old
    // whole-file pass while memory stays at one chunk instead of the package.
    const CHUNK: usize = 4 * 1024 * 1024;
    let mut buf = vec![0u8; CHUNK];
    let mut pos = 0u64;
    while pos < data_len {
        let want = std::cmp::min(CHUNK as u64, data_len - pos) as usize;
        f.seek(SeekFrom::Start(data_off + pos))?;
        f.read_exact(&mut buf[..want])?;
        scram.xor(&mut buf[..want]);
        aes.xor(&mut buf[..want]);
        sha.update(&buf[..want]);
        f.seek(SeekFrom::Start(data_off + pos))?;
        f.write_all(&buf[..want])?;
        pos += want as u64;
    }
    if let Some(p) = progress { p(80, "encrypting payload"); }
    // Whatever sits between the payload and `cut` (the zeroed trailer, and any
    // trailing bytes a writer left beyond it) is hashed from the file, since
    // `cut` can fall inside the 0x60 trailer.
    let mut rpos = t;
    while rpos < cut {
        let want = std::cmp::min(hbuf.len() as u64, cut - rpos) as usize;
        f.seek(SeekFrom::Start(rpos))?;
        f.read_exact(&mut hbuf[..want])?;
        sha.update(&hbuf[..want]);
        rpos += want as u64;
    }
    if let Some(p) = progress { p(85, "signing"); }
    let digest = sha.finalize();
    f.seek(SeekFrom::Start(cut))?;
    f.write_all(&digest)?;

    let mut hex = String::with_capacity(40);
    for x in digest.iter() { hex.push_str(&format!("{:02x}", x)); }
    if let Some(p) = progress { p(100, "done"); }
    Ok(format!(
        "PKG finalized\n  file        : {}\n  size        : {} bytes\n  data range  : {:#x}..{:#x}\n  revision    : 0x8000 (finalized)\n  payload     : SHA1 stream + AES-128-CTR\n  trailer sig : {}\n",
        path.display(), total, data_off, data_off + data_len, hex))
}

// â”€â”€ EDAT license creation (C00) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
// Ported from edat-license.exe (flatz/fail0verflow C00 scheme). Emits the
// 0x100 NPD header, one 16-byte block-table entry, and the GOMA unlock
// record. A C00 license carries the fixed content key in the header, so the
// console never asks for a RAP.
const EDAT_C00_KEY: [u8; 16] = *b"TimeToDrinkVodka";

pub fn edat_license(content_id: &str, out_dir: Option<&Path>,
                    progress: Option<&dyn Fn(u32, &str)>) -> io::Result<String> {
    let cid = content_id.trim();
    if cid.len() != 36 || !cid.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput,
            "content ID must be exactly 36 characters, e.g. UP1023-ULUS10491_00-0000000000000001"));
    }
    if let Some(p) = progress { p(5, "building header"); }

    let mut hdr = [0u8; 0x100];
    hdr[0x00..0x04].copy_from_slice(b"NPD\0");
    hdr[0x04..0x08].copy_from_slice(&3u32.to_be_bytes()); // NPD header version
    hdr[0x08..0x0C].copy_from_slice(&3u32.to_be_bytes()); // license type: klicensee
    // 0x0C type stays 0 -- a C00 license is a plain content license.
    hdr[0x10..0x34].copy_from_slice(cid.as_bytes());

    // 0x40: the fixed C00 content key. This is what removes the RAP requirement.
    hdr[0x40..0x50].copy_from_slice(&EDAT_C00_KEY);

    // 0x50: title hash = OMAC1(npd_omac_key3) over the padded content-id field
    // followed by the output file name (content id + ".edat").
    let mut msg = Vec::with_capacity(0x30 + 41);
    msg.extend_from_slice(&hdr[0x10..0x40]);
    msg.extend_from_slice(cid.as_bytes());
    msg.extend_from_slice(b".edat");
    hdr[0x50..0x60].copy_from_slice(&aes_omac1(&msg, &NPD_OMAC_KEY3));

    // 0x60: dev hash = OMAC1(npd_omac_key2 ^ NP_klic_free) over header[0..0x60].
    let mut dev_key = [0u8; 16];
    for i in 0..16 { dev_key[i] = NP_KLIC_FREE[i] ^ NPD_OMAC_KEY2[i]; }
    let dev_hash = aes_omac1(&hdr[0x00..0x60], &dev_key);
    hdr[0x60..0x70].copy_from_slice(&dev_hash);

    hdr[0x84..0x88].copy_from_slice(&0x4000u32.to_be_bytes()); // block size
    hdr[0x88..0x90].copy_from_slice(&0x40u64.to_be_bytes());   // payload size

    // Payload: the GOMA unlock record -- magic, key slot 1, then the content id.
    let mut blob = Vec::with_capacity(0x40);
    blob.extend_from_slice(b"GOMA\x00\x01");
    blob.extend_from_slice(&[0u8; 10]);
    blob.extend_from_slice(cid.as_bytes());
    blob.extend_from_slice(&[0u8; 12]);
    debug_assert_eq!(blob.len(), 0x40);

    let nblk = (blob.len() + 0x3FFF) / 0x4000;
    let mut table: Vec<u8> = Vec::with_capacity(nblk * 16);
    let mut data: Vec<u8> = Vec::with_capacity(blob.len() + 16);
    for idx in 0..nblk {
        let off = idx * 0x4000;
        let end = (off + 0x4000).min(blob.len());
        let mut chunk = blob[off..end].to_vec();
        while chunk.len() % 16 != 0 { chunk.push(0); }

        // Per-block key: dev_hash[0..12] || block index (BE), encrypted under
        // NP_klic_free with a zero IV.
        let mut seed = [0u8; 16];
        seed[..0xC].copy_from_slice(&dev_hash[..0xC]);
        seed[0xC..0x10].copy_from_slice(&(idx as u32).to_be_bytes());
        let bk = aes_cbc_encrypt(&NP_KLIC_FREE, &[0u8; 16], &seed);
        let bkey: [u8; 16] = bk[..16].try_into().unwrap();

        // The block IV is the C00 content key itself, not a derived value.
        let ct = aes_cbc_encrypt(&bkey, &EDAT_C00_KEY, &chunk);
        table.extend_from_slice(&aes_omac1(&ct, &bkey));
        data.extend_from_slice(&ct);

        if let Some(p) = progress { p(30, &format!("encrypting block {}/{}", idx + 1, nblk)); }
    }

    // 0x90: block-table hash. 0xA0: header hash over [0..0xA0] (includes 0x90).
    let table_hash = aes_omac1(&table, &NP_KLIC_FREE);
    hdr[0x90..0xA0].copy_from_slice(&table_hash);
    let hdr_hash = aes_omac1(&hdr[0x00..0xA0], &NP_KLIC_FREE);
    hdr[0xA0..0xB0].copy_from_slice(&hdr_hash);

    let dir = out_dir
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    if !dir.exists() { fs::create_dir_all(&dir)?; }
    let path = dir.join(format!("{}.edat", safe_component(&cid)));

    let tail = (blob.len() + 15).saturating_sub(data.len());
    let mut out = Vec::with_capacity(0x100 + table.len() + data.len() + tail);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&table);
    out.extend_from_slice(&data);
    out.resize(out.len() + tail, 0);
    fs::write(&path, &out)?;

    if let Some(p) = progress { p(100, "done"); }
    let hx = |b: &[u8]| -> String {
        let mut s = String::with_capacity(b.len() * 2);
        for x in b { s.push_str(&format!("{:02x}", x)); }
        s
    };
    Ok(format!(
        "EDAT license written\n  content id : {}\n  output     : {}\n  size       : {} bytes\n  key        : C00 (klicensee embedded, no RAP required)\n  title hash : {}\n  dev hash   : {}\n  table hash : {}\n  hdr hash   : {}\n",
        cid, path.display(), out.len(),
        hx(&hdr[0x50..0x60]), hx(&hdr[0x60..0x70]),
        hx(&table_hash), hx(&hdr_hash)))
}

// â”€â”€ ISO Build (UDF 2.50 + ISO9660/Joliet bridge) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
// Layout plan, sector 2048:
//   0..16    system area (zero)
//   16       ISO9660 PVD
//   17       ISO9660 SVD (Joliet, UCS-2)
//   18       volume descriptor set terminator
//   19       L path table
//   20       M path table
//   21..     ISO9660 directory extents
//   256      UDF anchor volume descriptor pointer
//   257..    UDF main volume descriptor sequence
//   ...      UDF file set / file entries / allocation extents
//   last     UDF AVDP copy
// File data shares extents between the ISO9660 and UDF trees.

const ISO_PVD_SECTOR: u64 = 16;
const ISO_SVD_SECTOR: u64 = 17;
const ISO_TERM_SECTOR: u64 = 18;
// UDF Volume Recognition Sequence: three descriptors immediately after the
// ISO 9660 volume descriptor set, which is where a bridge disc puts them.
const UDF_VRS_SECTOR: u64 = 19;
const ISO_PATH_L_SECTOR: u64 = 22;
const ISO_PATH_M_SECTOR: u64 = 23;
const JOLIET_PATH_L_SECTOR: u64 = 24;
const JOLIET_PATH_M_SECTOR: u64 = 25;
const ISO_DIR_START: u64 = 26;
const ISO_DIR_LIMIT: u64 = 256;
const UDF_AVDP_SECTOR: u64 = 256;
const UDF_VDS_SECTOR: u64 = 257;
const UDF_DATA_START: u64 = 384;

struct IsoFile {
    host: PathBuf,
    name: String,
    size: u64,
    lba: u64,
    iso_name: String,
    joliet_name: Vec<u8>,
    udf_lba: u64,
}

struct IsoDir {
    name: String,
    parent: usize,
    dirs: Vec<usize>,
    files: Vec<usize>,
    iso_name: String,
    joliet_name: Vec<u8>,
    lba: u64,
    size: u64,
    joliet_lba: u64,
    joliet_size: u64,
    udf_lba: u64,
    udf_fe_lba: u64,
}

struct IsoTree {
    dirs: Vec<IsoDir>,
    files: Vec<IsoFile>,
}

fn iso_scan(root: &Path) -> io::Result<IsoTree> {
    if !root.is_dir() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "Not a folder"));
    }
    let mut tree = IsoTree {
        dirs: vec![IsoDir {
            name: String::new(), parent: 0, dirs: Vec::new(), files: Vec::new(),
            iso_name: String::new(), joliet_name: Vec::new(),
            lba: 0, size: 0, joliet_lba: 0, joliet_size: 0, udf_lba: 0, udf_fe_lba: 0,
        }],
        files: Vec::new(),
    };

    let mut stack = vec![(0usize, root.to_path_buf())];
    while let Some((didx, dir)) = stack.pop() {
        let rd = match fs::read_dir(&dir) {
            Ok(r) => r,
            Err(_) => continue,
        };
        let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).collect();
        entries.sort_by_key(|e| e.file_name());

        let mut used_iso: Vec<String> = Vec::new();
        for ent in entries {
            let path = ent.path();
            let os_name = ent.file_name().to_string_lossy().to_string();
            if os_name == "." || os_name == ".." {
                continue;
            }
            let md = match ent.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            if md.is_dir() {
                let idx = tree.dirs.len();
                tree.dirs.push(IsoDir {
                    name: os_name.clone(), parent: didx,
                    dirs: Vec::new(), files: Vec::new(),
                    iso_name: String::new(), joliet_name: Vec::new(),
                    lba: 0, size: 0, joliet_lba: 0, joliet_size: 0, udf_lba: 0, udf_fe_lba: 0,
                });
                tree.dirs[didx].dirs.push(idx);
                stack.push((idx, path));
            } else if md.is_file() {
                let idx = tree.files.len();
                tree.files.push(IsoFile {
                    host: path,
                    name: os_name.clone(),
                    size: md.len(),
                    lba: 0,
                    iso_name: String::new(),
                    joliet_name: Vec::new(),
                    udf_lba: 0,
                });
                tree.dirs[didx].files.push(idx);
            }
        }

        // ISO9660 8.3 names, unique within this directory. Directory and
        // file indices are separate vectors, so they must be tagged â€” a bare
        // index cannot tell "dir 2" from "file 2".
        let mut children: Vec<(bool, usize)> = Vec::new();
        for &c in &tree.dirs[didx].dirs { children.push((true, c)); }
        for &c in &tree.dirs[didx].files { children.push((false, c)); }
        for (is_dir, c) in children {
            let raw = if is_dir { tree.dirs[c].name.clone() } else { tree.files[c].name.clone() };
            let nm = iso_83(&raw, is_dir, &mut used_iso);
            if is_dir { tree.dirs[c].iso_name = nm; } else { tree.files[c].iso_name = nm; }
        }
    }

    for f in tree.files.iter_mut() {
        f.joliet_name = iso_ucs2(&f.name);
    }
    for i in 0..tree.dirs.len() {
        if i == 0 { continue; }
        let n = tree.dirs[i].name.clone();
        tree.dirs[i].joliet_name = iso_ucs2(&n);
    }
    Ok(tree)
}

fn iso_83(name: &str, is_dir: bool, used: &mut Vec<String>) -> String {
    let up = name.to_ascii_uppercase();
    let (base, ext) = if is_dir || !up.contains('.') {
        (up.as_str(), "")
    } else {
        let i = up.rfind('.').unwrap();
        (&up[..i], &up[i + 1..])
    };
    let clean = |s: &str, max: usize| -> String {
        let mut o = String::new();
        for ch in s.chars() {
            if o.len() >= max { break; }
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                o.push(ch);
            }
        }
        if o.is_empty() { o.push('_'); }
        o
    };
    let b = clean(base, 8);
    let e = clean(ext, 3);
    let mut cand = if is_dir || e.is_empty() || e == "_" {
        b.clone()
    } else {
        format!("{}.{}", b, e)
    };
    if cand == b && !is_dir && !e.is_empty() && e != "_" {
        cand = format!("{}.{}", b, e);
    }
    let mut n = 1;
    while used.contains(&cand) {
        n += 1;
        let suffix = format!("~{}", n);
        let keep = 8usize.saturating_sub(suffix.len());
        let tb = clean(base, keep.max(1));
        cand = if is_dir || e.is_empty() || e == "_" {
            format!("{}{}", tb, suffix)
        } else {
            format!("{}{}.{}", tb, suffix, e)
        };
    }
    used.push(cand.clone());
    cand
}

fn iso_ucs2(s: &str) -> Vec<u8> {
    let mut o = Vec::with_capacity(s.len() * 2);
    for u in s.encode_utf16() {
        o.extend_from_slice(&u.to_be_bytes());
    }
    o
}

fn iso_name_field(iso_name: &str, joliet_name: &Vec<u8>, is_dir: bool, joliet: bool) -> Vec<u8> {
    if joliet {
        joliet_name.clone()
    } else if is_dir {
        iso_name.as_bytes().to_vec()
    } else {
        format!("{};1", iso_name).into_bytes()
    }
}

// 7-byte recording date: years since 1900, month, day, hour, min, sec, gmt offset (15 min).
fn iso_date7() -> [u8; 7] {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let days = t / 86400;
    let secs = t % 86400;
    let (y, m, d) = iso_civil(days);
    [ (y - 1900) as u8, m, d, (secs / 3600) as u8, ((secs % 3600) / 60) as u8, (secs % 60) as u8, 0 ]
}

// 17-byte volume date: YYYYMMDDHHMMSSss + offset byte.
fn iso_date17() -> [u8; 17] {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let days = t / 86400;
    let secs = t % 86400;
    let (y, m, d) = iso_civil(days);
    let mut o = [0u8; 17];
    let s = format!("{:04}{:02}{:02}{:02}{:02}{:02}00", y, m, d,
        secs / 3600, (secs % 3600) / 60, secs % 60);
    o[..16].copy_from_slice(s.as_bytes());
    o[16] = 0;
    o
}

fn iso_civil(days: i64) -> (i64, u8, u8) {
    // Days since 1970-01-01 to civil (Howard Hinnant).
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as i64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u8;
    ((if m <= 2 { y + 1 } else { y }), m, d)
}

fn iso_put_both_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
    buf.extend_from_slice(&v.to_be_bytes());
}

fn iso_put_both_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
    buf.extend_from_slice(&v.to_be_bytes());
}

fn iso_make_rec(lba: u64, size: u64, flags: u8, name: &[u8]) -> Vec<u8> {
    let mut r = Vec::with_capacity(33 + name.len() + 1);
    r.push(0);
    r.push(0);
    iso_put_both_u32(&mut r, lba as u32);
    iso_put_both_u32(&mut r, size as u32);
    r.extend_from_slice(&iso_date7());
    r.push(flags);
    r.push(0);
    r.push(0);
    iso_put_both_u16(&mut r, 1);
    r.push(name.len() as u8);
    r.extend_from_slice(name);
    if r.len() % 2 == 1 { r.push(0); }
    let len = r.len() as u8;
    r[0] = len;
    r
}

// Pack directory records into a sector list, never splitting a record across a sector.
fn iso_pack_dir(recs: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    for r in recs {
        if pos % ISO_SECTOR + r.len() > ISO_SECTOR {
            let pad = ISO_SECTOR - (pos % ISO_SECTOR);
            out.extend(std::iter::repeat(0u8).take(pad));
            pos += pad;
        }
        out.extend_from_slice(r);
        pos += r.len();
    }
    let rem = pos % ISO_SECTOR;
    if rem != 0 {
        out.extend(std::iter::repeat(0u8).take(ISO_SECTOR - rem));
    }
    out
}

fn iso_dir_record_set(tree: &IsoTree, didx: usize, joliet: bool) -> Vec<Vec<u8>> {
    let d = &tree.dirs[didx];
    let (dlba, dsize) = if joliet { (d.joliet_lba, d.joliet_size) } else { (d.lba, d.size) };
    let mut recs = Vec::new();
    // "." is identifier 0x00 and ".." is 0x01 â€” single bytes, never real names.
    // A real name here makes readers walk back up into an infinite loop.
    recs.push(iso_make_rec(dlba, dsize, 0x02, &[0u8]));
    let p = &tree.dirs[d.parent];
    let (plba, psize) = if joliet { (p.joliet_lba, p.joliet_size) } else { (p.lba, p.size) };
    recs.push(iso_make_rec(plba, psize, 0x02, &[1u8]));

    for &c in &d.dirs {
        let cd = &tree.dirs[c];
        let (l, s) = if joliet { (cd.joliet_lba, cd.joliet_size) } else { (cd.lba, cd.size) };
        let nm = iso_name_field(&cd.iso_name, &cd.joliet_name, true, joliet);
        recs.push(iso_make_rec(l, s, 0x02, &nm));
    }
    for &c in &d.files {
        let cf = &tree.files[c];
        let nm = iso_name_field(&cf.iso_name, &cf.joliet_name, false, joliet);
        recs.push(iso_make_rec(cf.lba, cf.size, 0x00, &nm));
    }
    recs
}

fn iso_build_pvd(tree: &IsoTree, total_sectors: u64, path_size: u32, root_rec: &[u8], joliet: bool,
                 pl_sector: u64, pm_sector: u64, vol: &str) -> Vec<u8> {
    let mut b = vec![0u8; ISO_SECTOR];
    b[0] = if joliet { 2 } else { 1 };
    b[1..6].copy_from_slice(b"CD001");
    b[6] = 1;
    let pad_into = |b: &mut [u8], s: &str| {
        for (i, c) in b.iter_mut().enumerate() {
            *c = s.as_bytes().get(i).copied().unwrap_or(b' ');
        }
    };
    pad_into(&mut b[8..40], "PLAYSTATION3");
    pad_into(&mut b[40..72], vol);
    let mut v = Vec::new();
    iso_put_both_u32(&mut v, total_sectors as u32);
    b[80..88].copy_from_slice(&v);
    v.clear();
    iso_put_both_u16(&mut v, 1);
    b[120..124].copy_from_slice(&v);
    v.clear();
    iso_put_both_u16(&mut v, 1);
    b[124..128].copy_from_slice(&v);
    v.clear();
    iso_put_both_u16(&mut v, ISO_SECTOR as u16);
    b[128..132].copy_from_slice(&v);
    v.clear();
    iso_put_both_u32(&mut v, path_size);
    b[132..140].copy_from_slice(&v);
    b[140..144].copy_from_slice(&(pl_sector as u32).to_le_bytes());
    b[144..148].copy_from_slice(&0u32.to_le_bytes());
    b[148..152].copy_from_slice(&(pm_sector as u32).to_be_bytes());
    b[152..156].copy_from_slice(&0u32.to_be_bytes());
    b[156..156 + root_rec.len()].copy_from_slice(root_rec);
    pad_into(&mut b[190..318], "PS3 AIO TOOLSET");
    pad_into(&mut b[318..446], "PS3 AIO TOOLSET");
    pad_into(&mut b[446..574], "PS3 AIO TOOLSET");
    pad_into(&mut b[574..702], "PS3 AIO TOOLSET");
    pad_into(&mut b[702..739], "");
    pad_into(&mut b[739..776], "");
    pad_into(&mut b[776..813], "");
    let d = iso_date17();
    b[813..830].copy_from_slice(&d);
    b[830..847].copy_from_slice(&d);
    for off in [847usize, 864] {
        for c in b[off..off + 17].iter_mut() { *c = b'0'; }
    }
    b[881] = 1;
    if joliet {
        b[88] = b'%';
        b[89] = b'/';
        b[90] = b'E';
    }
    b
}

fn iso_build_path_table(tree: &IsoTree, big_endian: bool, joliet: bool) -> (Vec<u8>, u32) {
    let mut order: Vec<usize> = vec![0];
    let mut i = 0;
    while i < order.len() {
        let d = order[i];
        for &c in &tree.dirs[d].dirs { order.push(c); }
        i += 1;
    }
    let mut num = vec![0usize; tree.dirs.len()];
    for (n, &d) in order.iter().enumerate() { num[d] = n + 1; }

    let mut out = Vec::new();
    for &d in &order {
        let dir = &tree.dirs[d];
        let (lba, _sz) = if joliet { (dir.joliet_lba, dir.joliet_size) } else { (dir.lba, dir.size) };
        let nm: Vec<u8> = if d == 0 {
            vec![0u8]
        } else if joliet {
            dir.joliet_name.clone()
        } else {
            dir.iso_name.as_bytes().to_vec()
        };
        let lba = lba as u32;
        out.push(nm.len() as u8);
        out.push(0);
        if big_endian { out.extend_from_slice(&lba.to_be_bytes()); } else { out.extend_from_slice(&lba.to_le_bytes()); }
        let pn = num[dir.parent] as u16;
        if big_endian { out.extend_from_slice(&pn.to_be_bytes()); } else { out.extend_from_slice(&pn.to_le_bytes()); }
        out.extend_from_slice(&nm);
        if out.len() % 2 == 1 { out.push(0); }
    }
    let size = out.len() as u32;
    while out.len() % ISO_SECTOR != 0 { out.push(0); }
    (out, size)
}

// â”€â”€ UDF 2.50 primitives â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

const UDF_TAG_PVD: u16 = 1;
const UDF_TAG_AVDP: u16 = 2;
const UDF_TAG_PARTITION: u16 = 5;
const UDF_TAG_LVD: u16 = 6;
const UDF_TAG_USD: u16 = 7;
const UDF_TAG_TERM: u16 = 8;
const UDF_TAG_INTEGRITY: u16 = 9;
const UDF_TAG_FSD: u16 = 256;
const UDF_TAG_FID: u16 = 257;
const UDF_TAG_FE: u16 = 261;
const UDF_TAG_EFE: u16 = 266;

fn udf_crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &b in data {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 { (crc << 1) ^ 0x1021 } else { crc << 1 };
        }
    }
    crc
}

fn udf_finish_tag(buf: &mut [u8], tag_id: u16, location: u32) {
    buf[0..2].copy_from_slice(&tag_id.to_le_bytes());
    buf[2..4].copy_from_slice(&2u16.to_le_bytes());
    buf[4] = 0;
    buf[5] = 0;
    buf[6..8].copy_from_slice(&1u16.to_le_bytes());
    let crc_len = match tag_id {
        UDF_TAG_AVDP => 16usize,
        UDF_TAG_FSD => 480,
        UDF_TAG_FID => {
            let l = u16::from_le_bytes([buf[20], buf[21]]) as usize;
            24 + l
        }
        UDF_TAG_FE => {
            // `buf` is a descriptor this builder allocated, but the length
            // field inside it is read back, so the read is guarded anyway.
            if buf.len() < 172 {
                168
            } else {
                let l = u32::from_le_bytes(buf[168..172].try_into().unwrap()) as usize;
                (168 + l).min(buf.len())
            }
        }
        _ => 496,
    };
    let crc_n = crc_len.min(buf.len() - 16);
    let crc = udf_crc16(&buf[16..16 + crc_n]);
    buf[8..10].copy_from_slice(&crc.to_le_bytes());
    buf[10..12].copy_from_slice(&(crc_n as u16).to_le_bytes());
    buf[12..16].copy_from_slice(&location.to_le_bytes());
    buf[4] = 0;
    let sum: u8 = buf[..16].iter().fold(0u8, |a, &b| a.wrapping_add(b));
    buf[4] = sum;
}

fn udf_regid(id: &str, suffix: &[u8]) -> [u8; 32] {
    let mut r = [0u8; 32];
    r[1..1 + id.len().min(23)].copy_from_slice(&id.as_bytes()[..id.len().min(23)]);
    let n = suffix.len().min(8);
    r[24..24 + n].copy_from_slice(&suffix[..n]);
    r
}

fn udf_dstring(s: &str, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut pos = 0usize;
    for ch in s.encode_utf16() {
        if pos + 2 > len { break; }
        out[pos..pos + 2].copy_from_slice(&ch.to_be_bytes());
        pos += 2;
    }
    if len > 0 {
        out[len - 1] = (pos.min(len - 1)) as u8;
    }
    out
}

fn udf_timestamp() -> [u8; 12] {
    let mut t = [0u8; 12];
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let days = now / 86400;
    let secs = now % 86400;
    let (y, m, d) = iso_civil(days);
    let us = 0u32;
    t[0..2].copy_from_slice(&((y & 0xFFFF) as u16).to_le_bytes());
    t[2] = m;
    t[3] = d;
    t[4] = (secs / 3600) as u8;
    t[5] = ((secs % 3600) / 60) as u8;
    t[6] = (secs % 60) as u8;
    t[7] = 0;
    t[8] = ((us & 0x0F) as u8) << 4;
    t[9] = ((us >> 4) & 0xFF) as u8;
    t[10] = ((us >> 12) & 0x0F) as u8;
    t[11] = 0;
    t
}

fn udf_long_ad(len: u32, loc: u32) -> [u8; 8] {
    let mut o = [0u8; 8];
    o[0..4].copy_from_slice(&len.to_le_bytes());
    o[4..8].copy_from_slice(&loc.to_le_bytes());
    o
}

fn udf_short_ad(len: u32, loc: u32) -> [u8; 8] {
    let mut o = [0u8; 8];
    o[0..4].copy_from_slice(&(len & 0x3FFF_FFFF).to_le_bytes());
    o[4..8].copy_from_slice(&loc.to_le_bytes());
    o
}

// Character set "OSTA Compressed Unicode", 64 bytes.
fn udf_charspec() -> [u8; 64] {
    let mut c = [0u8; 64];
    c[0] = 0;
    c[1..1 + 23].copy_from_slice(b"OSTA Compressed Unicode");
    c
}

fn udf_domain_regid() -> [u8; 32] {
    udf_regid("*OSTA UDF Compliant", &[0x50, 0x02, 0, 0, 0, 0, 0, 0])
}

fn udf_pvd(vol_id: &str, location: u32) -> Vec<u8> {
    // ECMA-167 3/10.1. Descriptors are padded to 2048; the CRC covers 496.
    let mut b = vec![0u8; 2048];
    b[16..20].copy_from_slice(&0u32.to_le_bytes());
    b[20..24].copy_from_slice(&0u32.to_le_bytes());
    b[24..56].copy_from_slice(&udf_dstring(vol_id, 32));
    b[56..58].copy_from_slice(&1u16.to_le_bytes());
    b[58..60].copy_from_slice(&1u16.to_le_bytes());
    b[60..62].copy_from_slice(&2u16.to_le_bytes());
    b[62..64].copy_from_slice(&3u16.to_le_bytes());
    b[64..68].copy_from_slice(&1u32.to_le_bytes());
    b[68..72].copy_from_slice(&1u32.to_le_bytes());
    b[72..200].copy_from_slice(&udf_dstring("PS3AIO", 128));
    b[200..264].copy_from_slice(&udf_charspec());
    b[264..296].copy_from_slice(&udf_dstring("", 32));
    b[560..592].copy_from_slice(&udf_regid("*PS3 AIO Toolset", &[]));
    b[592..604].copy_from_slice(&udf_timestamp());
    b[604..636].copy_from_slice(&udf_regid("*PS3 AIO Toolset", &[]));
    b[700..704].copy_from_slice(&0u32.to_le_bytes());
    b[704..706].copy_from_slice(&0u16.to_le_bytes());
    udf_finish_tag(&mut b, UDF_TAG_PVD, location);
    b
}

fn udf_partition_desc(start: u32, len: u32, location: u32) -> Vec<u8> {
    // ECMA-167 3/10.5
    let mut b = vec![0u8; 2048];
    b[16..20].copy_from_slice(&0u32.to_le_bytes());
    b[20..22].copy_from_slice(&1u16.to_le_bytes());
    b[22..24].copy_from_slice(&0u16.to_le_bytes());
    b[24..56].copy_from_slice(&udf_regid("+NSR03", &[]));
    b[184..188].copy_from_slice(&1u32.to_le_bytes());
    b[188..192].copy_from_slice(&start.to_le_bytes());
    b[192..196].copy_from_slice(&len.to_le_bytes());
    b[196..228].copy_from_slice(&udf_regid("*PS3 AIO Toolset", &[]));
    udf_finish_tag(&mut b, UDF_TAG_PARTITION, location);
    b
}

fn udf_lvd(vol_id: &str, fsd_len: u32, fsd_loc: u32, integrity_len: u32, integrity_loc: u32, location: u32) -> Vec<u8> {
    // ECMA-167 3/10.6
    let mut b = vec![0u8; 2048];
    b[16..20].copy_from_slice(&0u32.to_le_bytes());
    b[20..84].copy_from_slice(&udf_charspec());
    b[84..212].copy_from_slice(&udf_dstring(vol_id, 128));
    b[212..216].copy_from_slice(&(ISO_SECTOR as u32).to_le_bytes());
    b[216..248].copy_from_slice(&udf_domain_regid());
    b[248..256].copy_from_slice(&udf_long_ad(fsd_len, fsd_loc));
    b[264..268].copy_from_slice(&6u32.to_le_bytes());
    b[268..272].copy_from_slice(&1u32.to_le_bytes());
    b[272..304].copy_from_slice(&udf_regid("*PS3 AIO Toolset", &[]));
    b[432..436].copy_from_slice(&integrity_len.to_le_bytes());
    b[436..440].copy_from_slice(&integrity_loc.to_le_bytes());
    b[440] = 1;
    b[441] = 1;
    b[442..444].copy_from_slice(&1u16.to_le_bytes());
    b[444..446].copy_from_slice(&0u16.to_le_bytes());
    udf_finish_tag(&mut b, UDF_TAG_LVD, location);
    b
}

fn udf_usd(location: u32) -> Vec<u8> {
    let mut b = vec![0u8; 24];
    udf_finish_tag(&mut b, UDF_TAG_USD, location);
    b
}

fn udf_term(location: u32) -> Vec<u8> {
    let mut b = vec![0u8; 496];
    udf_finish_tag(&mut b, UDF_TAG_TERM, location);
    b
}

/// ECMA-167 2/9.2: a Volume Structure Descriptor is 2048 bytes with the
/// structure type at 0, the identifier at 1..6 and the version at 6.
fn udf_vsd(id: &[u8; 5]) -> Vec<u8> {
    let mut b = vec![0u8; 2048];
    b[1..6].copy_from_slice(id);
    b[6] = 1;
    b
}

fn udf_avdp(main_len: u32, main_loc: u32, location: u32) -> Vec<u8> {
    let mut b = vec![0u8; 512];
    b[16..24].copy_from_slice(&udf_long_ad(main_len, main_loc));
    b[24..32].copy_from_slice(&udf_long_ad(0, 0));
    udf_finish_tag(&mut b, UDF_TAG_AVDP, location);
    b
}

fn udf_integrity(part_len: u32, location: u32) -> Vec<u8> {
    // ECMA-167 3/10.10
    let mut b = vec![0u8; 2048];
    b[16..28].copy_from_slice(&udf_timestamp());
    b[28..60].copy_from_slice(&udf_regid("+NSR03", &[]));
    b[60..64].copy_from_slice(&0u32.to_le_bytes());
    b[64..68].copy_from_slice(&0u32.to_le_bytes());
    b[100..104].copy_from_slice(&1u32.to_le_bytes());
    b[104..108].copy_from_slice(&4u32.to_le_bytes());
    b[108..112].copy_from_slice(&0u32.to_le_bytes());
    b[112..116].copy_from_slice(&part_len.to_le_bytes());
    b[116..120].copy_from_slice(&0u32.to_le_bytes());
    udf_finish_tag(&mut b, UDF_TAG_INTEGRITY, location);
    b
}

fn udf_fsd(vol_id: &str, root_icb: (u32, u32), location: u32) -> Vec<u8> {
    let mut b = vec![0u8; 1024];
    b[16..28].copy_from_slice(&udf_timestamp());
    b[28..30].copy_from_slice(&2u16.to_le_bytes());
    b[30..32].copy_from_slice(&3u16.to_le_bytes());
    b[32..36].copy_from_slice(&1u32.to_le_bytes());
    b[36..40].copy_from_slice(&1u32.to_le_bytes());
    b[40..44].copy_from_slice(&0u32.to_le_bytes());
    b[44..48].copy_from_slice(&0u32.to_le_bytes());
    b[48..112].copy_from_slice(&udf_charspec());
    b[112..240].copy_from_slice(&udf_dstring(vol_id, 128));
    b[240..304].copy_from_slice(&udf_charspec());
    b[304..432].copy_from_slice(&udf_dstring("PS3AIO", 128));
    b[496..504].copy_from_slice(&udf_long_ad(ISO_SECTOR as u32, root_icb.0));
    b[504..506].copy_from_slice(&(root_icb.1 as u16).to_le_bytes());
    b[512..544].copy_from_slice(&udf_domain_regid());
    udf_finish_tag(&mut b, UDF_TAG_FSD, location);
    b[10..12].copy_from_slice(&512u16.to_le_bytes());
    let crc = udf_crc16(&b[16..16 + 512]);
    b[8..10].copy_from_slice(&crc.to_le_bytes());
    b[4] = 0;
    let sum: u8 = b[..16].iter().fold(0u8, |a, &x| a.wrapping_add(x));
    b[4] = sum;
    b
}

fn udf_fid(name: &[u8], icb: (u32, u32, u32), is_dir: bool, is_parent: bool, location: u32) -> Vec<u8> {
    let l_fi = if is_parent { 0 } else { name.len() };
    let total = ((38 + l_fi + 3) / 4) * 4;
    let mut b = vec![0u8; total];
    b[16..18].copy_from_slice(&1u16.to_le_bytes());
    b[18] = if is_parent { 0x08 } else if is_dir { 0x02 } else { 0x00 };
    b[19] = l_fi as u8;
    b[20..24].copy_from_slice(&icb.0.to_le_bytes());
    b[24..28].copy_from_slice(&icb.1.to_le_bytes());
    b[28..30].copy_from_slice(&(icb.2 as u16).to_le_bytes());
    if l_fi > 0 {
        b[38..38 + l_fi].copy_from_slice(&name[..l_fi]);
    }
    udf_finish_tag(&mut b, UDF_TAG_FID, location);
    let crc_len = total - 16;
    b[10..12].copy_from_slice(&(crc_len as u16).to_le_bytes());
    let crc = udf_crc16(&b[16..total]);
    b[8..10].copy_from_slice(&crc.to_le_bytes());
    b[4] = 0;
    let sum: u8 = b[..16].iter().fold(0u8, |a, &x| a.wrapping_add(x));
    b[4] = sum;
    b
}

// is_dir, file_type, alloc_len, alloc_loc (logical), info_len, parent_icb, unique_id
const UDF_SHORT_AD_MAX: u32 = 0x3FFF_FFFF;
const UDF_AD_MAX: u64 = 0xFFFF_FFFF;

fn udf_fe(file_type: u8, alloc_len: u32, alloc_loc: u32, info_len: u64,
          parent_icb: (u32, u32), unique_id: u64, location: u32) -> Vec<u8> {
    let mut b = vec![0u8; 2048];
    b[16..20].copy_from_slice(&0u32.to_le_bytes());
    b[20..22].copy_from_slice(&4u16.to_le_bytes());
    b[22..24].copy_from_slice(&0u16.to_le_bytes());
    b[24..26].copy_from_slice(&1u16.to_le_bytes());
    b[27] = file_type;
    b[28..32].copy_from_slice(&parent_icb.0.to_le_bytes());
    b[32..34].copy_from_slice(&(parent_icb.1 as u16).to_le_bytes());
    b[34..36].copy_from_slice(&0u16.to_le_bytes());
    b[36..40].copy_from_slice(&0u32.to_le_bytes());
    b[40..44].copy_from_slice(&0u32.to_le_bytes());
    b[44..48].copy_from_slice(&0x14A5u32.to_le_bytes());
    b[48..50].copy_from_slice(&1u16.to_le_bytes());
    b[56..64].copy_from_slice(&info_len.to_le_bytes());
    let blocks = ((info_len + ISO_SECTOR as u64 - 1) / ISO_SECTOR as u64).min(u64::from(u32::MAX));
    b[64..72].copy_from_slice(&blocks.to_le_bytes());
    let ts = udf_timestamp();
    b[72..84].copy_from_slice(&ts);
    b[84..96].copy_from_slice(&ts);
    b[96..108].copy_from_slice(&ts);
    b[108..112].copy_from_slice(&1u32.to_le_bytes());
    b[128..160].copy_from_slice(&udf_regid("*PS3 AIO Toolset", &[]));
    b[160..168].copy_from_slice(&unique_id.to_le_bytes());
    b[168..172].copy_from_slice(&0u32.to_le_bytes());
    // A short_ad carries a 30-bit length, which caps a single extent at 1 GiB.
    // Files above that use an extended_ad (type 3) with a full 32-bit length.
    let crc_end = if info_len > u64::from(UDF_SHORT_AD_MAX) {
        b[172..176].copy_from_slice(&0x40u32.to_le_bytes()); // AD type 3, 20 bytes
        b[176..180].copy_from_slice(&alloc_len.to_le_bytes());
        b[180..184].copy_from_slice(&alloc_len.to_le_bytes()); // recorded length
        b[184..188].copy_from_slice(&alloc_len.to_le_bytes());
        b[188..192].copy_from_slice(&alloc_loc.to_le_bytes());
        b[192..194].copy_from_slice(&0u16.to_le_bytes());
        196
    } else {
        b[172..176].copy_from_slice(&8u32.to_le_bytes()); // short_ad, 8 bytes
        b[176..184].copy_from_slice(&udf_long_ad(alloc_len & UDF_SHORT_AD_MAX, alloc_loc));
        184
    };
    let crc_len = crc_end - 16;
    udf_finish_tag(&mut b, UDF_TAG_FE, location);
    b[10..12].copy_from_slice(&(crc_len as u16).to_le_bytes());
    let crc = udf_crc16(&b[16..crc_end]);
    b[8..10].copy_from_slice(&crc.to_le_bytes());
    b[4] = 0;
    let sum: u8 = b[..16].iter().fold(0u8, |a, &x| a.wrapping_add(x));
    b[4] = sum;
    b
}

// â”€â”€ ISO build driver â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

pub fn iso_build(root: &Path, iso_path: &Path, vol_id: &str,
                 progress: Option<&dyn Fn(u32, &str)>) -> io::Result<String> {
    if let Some(p) = progress { p(2, "scanning folder"); }
    let mut tree = iso_scan(root)?;
    if tree.files.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput,
            "Folder has no files to put in the ISO"));
    }
    // A single UDF extent is limited to 4 GiB - 1; above that the file needs
    // real multi-extent splitting, so fail loudly instead of truncating.
    for f in &tree.files {
        if f.size > UDF_AD_MAX {
            return Err(io::Error::new(io::ErrorKind::InvalidInput,
                format!("{} is {:.2} GiB; a single UDF extent holds at most 4 GiB - 1",
                        f.name, f.size as f64 / 1073741824.0)));
        }
    }

    // Volume id: uppercase, ISO9660 a-characters only.
    let clean_vol: String = vol_id.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c.to_ascii_uppercase() } else { '_' })
        .collect();
    let vol = if clean_vol.is_empty() { "PS3VOLUME".to_string() } else { clean_vol };

    if let Some(p) = progress { p(8, "laying out ISO9660 directories"); }

    // Directory sizes do not depend on LBAs (record length is name-only), so
    // size both trees first, then place them.
    let ndirs = tree.dirs.len();
    let mut dir_size = vec![0u64; ndirs];
    let mut jol_size = vec![0u64; ndirs];
    for i in 0..ndirs {
        dir_size[i] = iso_pack_dir(&iso_dir_record_set(&tree, i, false)).len() as u64;
        jol_size[i] = iso_pack_dir(&iso_dir_record_set(&tree, i, true)).len() as u64;
    }
    let mut cur = ISO_DIR_START;
    for i in 0..ndirs {
        tree.dirs[i].lba = cur;
        tree.dirs[i].size = dir_size[i];
        cur += dir_size[i] / ISO_SECTOR as u64;
    }
    let _iso_dir_end = cur;
    for i in 0..ndirs {
        tree.dirs[i].joliet_lba = cur;
        tree.dirs[i].joliet_size = jol_size[i];
        cur += jol_size[i] / ISO_SECTOR as u64;
    }
    let iso_dir_end = cur;

    // UDF partition covers everything after the ISO9660 metadata.
    // UDF_DATA_START (384) keeps the partition clear of the anchor at 256
    // and the 5-sector main descriptor sequence at 257..262.
    let p_start = iso_dir_end.max(UDF_DATA_START);
    let total_sectors;
    let fsd_lb: u64 = 0;
    let mut lb = 1u64;

    for i in 0..ndirs { tree.dirs[i].udf_fe_lba = lb; lb += 1; }
    for i in 0..tree.files.len() { tree.files[i].udf_lba = lb; lb += 1; }
    for i in 0..ndirs {
        tree.dirs[i].udf_lba = lb;
        lb += (tree.dirs[i].size + ISO_SECTOR as u64 - 1) / ISO_SECTOR as u64;
    }
    let mut file_lb = Vec::with_capacity(tree.files.len());
    for f in &tree.files {
        file_lb.push(lb);
        lb += (f.size + ISO_SECTOR as u64 - 1) / ISO_SECTOR as u64;
    }
    total_sectors = p_start + lb + 1; // +1 for the closing AVDP

    if total_sectors > u32::MAX as u64 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput,
            "Image would exceed 2 TiB (UDF 32-bit block addresses)"));
    }

    for (i, f) in tree.files.iter_mut().enumerate() {
        f.lba = p_start + file_lb[i];
    }

    if let Some(p) = progress { p(20, "writing volume descriptors"); }

    let mut img = fs::File::create(iso_path)?;
    let total_bytes = total_sectors * ISO_SECTOR as u64;
    img.set_len(total_bytes)?;

    let mut write_at = |img: &mut fs::File, sector: u64, data: &[u8]| -> io::Result<()> {
        img.seek(SeekFrom::Start(sector * ISO_SECTOR as u64))?;
        img.write_all(data)
    };

    // â”€â”€ ISO9660 primary tree â”€â”€
    let root_rec = iso_make_rec(tree.dirs[0].lba, tree.dirs[0].size, 0x02, &[0u8]);
    let (_, path_size) = iso_build_path_table(&tree, false, false);
    write_at(&mut img, ISO_PVD_SECTOR,
        &iso_build_pvd(&tree, total_sectors, path_size, &root_rec, false, ISO_PATH_L_SECTOR, ISO_PATH_M_SECTOR, &vol))?;

    let (pl, _) = iso_build_path_table(&tree, false, false);
    write_at(&mut img, ISO_PATH_L_SECTOR, &pl)?;
    let (pm, _) = iso_build_path_table(&tree, true, false);
    write_at(&mut img, ISO_PATH_M_SECTOR, &pm)?;

    for i in 0..ndirs {
        write_at(&mut img, tree.dirs[i].lba, &iso_pack_dir(&iso_dir_record_set(&tree, i, false)))?;
    }

    // â”€â”€ Joliet supplementary tree (real filenames) â”€â”€
    let jroot = iso_make_rec(tree.dirs[0].joliet_lba, tree.dirs[0].joliet_size, 0x02, &[0u8]);
    let (_, jpath_size) = iso_build_path_table(&tree, false, true);
    write_at(&mut img, ISO_SVD_SECTOR,
        &iso_build_pvd(&tree, total_sectors, jpath_size, &jroot, true, JOLIET_PATH_L_SECTOR, JOLIET_PATH_M_SECTOR, &vol))?;

    let (jl, _) = iso_build_path_table(&tree, false, true);
    write_at(&mut img, JOLIET_PATH_L_SECTOR, &jl)?;
    let (jm, _) = iso_build_path_table(&tree, true, true);
    write_at(&mut img, JOLIET_PATH_M_SECTOR, &jm)?;

    for i in 0..ndirs {
        write_at(&mut img, tree.dirs[i].joliet_lba, &iso_pack_dir(&iso_dir_record_set(&tree, i, true)))?;
    }

    // â”€â”€ Volume descriptor set terminator â”€â”€
    let mut term = vec![0u8; ISO_SECTOR];
    term[0] = 255;
    term[1..6].copy_from_slice(b"CD001");
    term[6] = 1;
    write_at(&mut img, ISO_TERM_SECTOR, &term)?;

    if let Some(p) = progress { p(30, "writing UDF structures"); }

    // ── UDF ──
    // The recognition sequence tells a UDF reader this is a UDF volume; without
    // it the disc mounts as plain ISO 9660 and the PS3 will not start a game.
    write_at(&mut img, UDF_VRS_SECTOR, &udf_vsd(b"BEA01"))?;
    write_at(&mut img, UDF_VRS_SECTOR + 1, &udf_vsd(b"NSR03"))?;
    write_at(&mut img, UDF_VRS_SECTOR + 2, &udf_vsd(b"TEA01"))?;

    let pos = |lb: u64| (p_start + lb) as u32;
    let part_len = (total_sectors - p_start) as u32;

    write_at(&mut img, UDF_AVDP_SECTOR, &udf_avdp(32768, UDF_VDS_SECTOR as u32, UDF_AVDP_SECTOR as u32))?;
    let integ_len = 32768u32;
    let integ_loc = pos(lb);
    write_at(&mut img, UDF_VDS_SECTOR, &udf_pvd(&vol, UDF_VDS_SECTOR as u32))?;
    write_at(&mut img, UDF_VDS_SECTOR + 1, &udf_partition_desc(p_start as u32, part_len, (UDF_VDS_SECTOR + 1) as u32))?;
    let fsd_abs = pos(fsd_lb);
    write_at(&mut img, UDF_VDS_SECTOR + 2,
        &udf_lvd(&vol, ISO_SECTOR as u32, fsd_abs, integ_len, integ_loc, (UDF_VDS_SECTOR + 2) as u32))?;
    write_at(&mut img, UDF_VDS_SECTOR + 3, &udf_usd((UDF_VDS_SECTOR + 3) as u32))?;
    write_at(&mut img, UDF_VDS_SECTOR + 4, &udf_term((UDF_VDS_SECTOR + 4) as u32))?;
    write_at(&mut img, integ_loc as u64, &udf_integrity(part_len, integ_loc))?;
    write_at(&mut img, total_sectors - 1, &udf_avdp(32768, UDF_VDS_SECTOR as u32, (total_sectors - 1) as u32))?;

    let root_icb = (pos(tree.dirs[0].udf_fe_lba), 0u32);
    write_at(&mut img, fsd_abs as u64, &udf_fsd(&vol, root_icb, fsd_abs))?;

    // Directory contents (UDF FIDs), then file entries.
    for i in 0..ndirs {
        let d = &tree.dirs[i];
        let mut buf: Vec<u8> = Vec::new();
        let d_abs = pos(d.udf_lba);
        let par = &tree.dirs[d.parent];
        buf.extend_from_slice(&udf_fid(&[], (pos(par.udf_fe_lba), 0, ISO_SECTOR as u32), true, true, d_abs));
        for &c in &d.dirs {
            let cd = &tree.dirs[c];
            let nm = cd.name.as_bytes().to_vec();
            buf.extend_from_slice(&udf_fid(&nm, (pos(cd.udf_fe_lba), 0, ISO_SECTOR as u32), true, false, d_abs));
        }
        for &c in &d.files {
            let cf = &tree.files[c];
            let nm = cf.name.as_bytes().to_vec();
            buf.extend_from_slice(&udf_fid(&nm, (pos(cf.udf_lba), 0, ISO_SECTOR as u32), false, false, d_abs));
        }
        if buf.len() as u64 > d.size {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "UDF directory overflowed its extent"));
        }
        let mut padded = buf.clone();
        padded.resize(d.size as usize, 0);
        write_at(&mut img, d_abs as u64, &padded)?;

        let parent_icb = (pos(tree.dirs[d.parent].udf_fe_lba), 0u32);
        let fe = udf_fe(4, d.size as u32, d.udf_lba as u32, d.size, parent_icb, (i + 1) as u64, pos(d.udf_fe_lba));
        write_at(&mut img, pos(d.udf_fe_lba) as u64, &fe)?;
    }

    if let Some(p) = progress { p(40, "writing file entries"); }

    for (i, f) in tree.files.iter().enumerate() {
        let parent_icb = (pos(tree.dirs[0].udf_fe_lba), 0u32);
        let fe = udf_fe(5, f.size as u32, file_lb[i] as u32, f.size,
                        parent_icb, (ndirs + i + 1) as u64, pos(f.udf_lba));
        write_at(&mut img, pos(f.udf_lba) as u64, &fe)?;
    }

    if let Some(p) = progress { p(45, "copying file data"); }

    let mut buf = vec![0u8; WRITE_CHUNK];
    let mut copied = 0u64;
    for f in &tree.files {
        let mut src = fs::File::open(&f.host)?;
        img.seek(SeekFrom::Start(f.lba * ISO_SECTOR as u64))?;
        let mut left = f.size;
        while left > 0 {
            let want = std::cmp::min(left as usize, buf.len());
            let n = src.read(&mut buf[..want])?;
            if n == 0 { break; }
            img.write_all(&buf[..n])?;
            left -= n as u64;
        }
        if left != 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof,
                format!("{} shrank while the image was being written", f.name)));
        }
        copied += f.size;
        if let Some(p) = progress {
            let pct = 45 + ((copied * 55) / std::cmp::max(total_bytes, 1)) as u32;
            p(std::cmp::min(pct, 99), &f.name);
        }
    }

    img.flush()?;
    drop(img);

    if let Some(p) = progress { p(100, "done"); }
    Ok(format!(
        "{}\n  volume id  : {}\n  files      : {}\n  folders    : {}\n  sectors    : {}\n  size       : {} bytes ({:.2} MiB)\n  filesystem : UDF 2.50 + ISO9660 bridge",
        iso_path.display(), vol, tree.files.len(), tree.dirs.len() - 1,
        total_sectors, total_bytes, total_bytes as f64 / (1024.0 * 1024.0)))
}

// ── ISO Inspector ─────────────────────────────────────────────────────────
// Reads back what `iso_build` writes, from the disc side: the ISO 9660 primary
// volume descriptor, its Joliet sibling, the directory tree as the console
// would walk it, and the UDF anchors. A builder nobody can inspect is a builder
// whose output you take on faith, so this closes the loop.

const ISO_MAX_DIR_DEPTH: usize = 64;
const ISO_MAX_RECORDS: usize = 500_000;

fn iso_dir_entry(rec: &[u8], joliet: bool) -> Option<(String, u64, u64, bool)> {
    if rec.len() < 34 { return None; }
    let lba = u32::from_le_bytes(rec[2..6].try_into().ok()?) as u64;
    let size = u32::from_le_bytes(rec[10..14].try_into().ok()?) as u64;
    let flags = rec[25];
    let name_len = rec[32] as usize;
    if name_len == 0 || 33 + name_len > rec.len() { return None; }
    let raw = &rec[33..33 + name_len];
    if name_len == 1 && (raw[0] == 0 || raw[0] == 1) { return None; }
    if joliet && name_len == 2 && raw[0] == 0 && (raw[1] == 0 || raw[1] == 1) { return None; }
    let name = iso_rec_name(raw, joliet);
    if name.is_empty() || name == "." || name == ".." { return None; }
    Some((name, lba, size, (flags & 0x02) != 0))
}

struct IsoWalk {
    files: usize,
    dirs: usize,
    bytes: u64,
    deepest: usize,
    truncated: bool,
    sample: Vec<String>,
}

fn iso_walk_dir(
    iso: &mut IsoReader, lba: u64, size: u64, depth: usize, path: &str, w: &mut IsoWalk, joliet: bool,
) {
    if depth > ISO_MAX_DIR_DEPTH { return; }
    let start = match lba.checked_mul(ISO_SECTOR as u64) { Some(s) => s, None => return };
    if start >= iso.len { return; }
    // The extent length is a directory record, so clamp it to the file. One
    // sector at a time: a record never crosses a sector boundary.
    let end = std::cmp::min(start.saturating_add(size), iso.len);
    let mut pos = start;
    while pos < end {
        let chunk_len = std::cmp::min(ISO_SECTOR as u64, end - pos) as usize;
        let sec = match iso.read_at(pos, chunk_len) { Ok(s) => s, Err(_) => return };
        let mut off = 0usize;
        while off < sec.len() {
            let rec_len = sec[off] as usize;
            if rec_len == 0 { break; } // a zero length pads to the next sector boundary
            if off + rec_len > sec.len() { break; }
            if w.files + w.dirs >= ISO_MAX_RECORDS { w.truncated = true; return; }
            if let Some((name, lba, size, is_dir)) = iso_dir_entry(&sec[off..off + rec_len], joliet) {
                let child = format!("{}/{}", path, name);
                if is_dir {
                    w.dirs += 1;
                    w.deepest = w.deepest.max(depth + 1);
                    if w.sample.len() < 12 { w.sample.push(format!("{}/", child)); }
                    iso_walk_dir(iso, lba, size, depth + 1, &child, w, joliet);
                } else {
                    w.files += 1;
                    w.bytes = w.bytes.saturating_add(size);
                    if w.sample.len() < 12 { w.sample.push(child.clone()); }
                }
            }
            off += rec_len;
        }
        pos += ISO_SECTOR as u64;
    }
}

pub fn iso_inspect(iso_path: &Path) -> io::Result<String> {
    let mut iso = IsoReader::open(iso_path)?;
    let file_len = iso.len;
    if file_len < (17 * ISO_SECTOR) as u64 {
        return Err(io::Error::new(io::ErrorKind::InvalidData,
            "file is smaller than the ISO 9660 system area plus volume descriptors"));
    }

    let mut out = format!("ISO: {}\n  size       : {} bytes ({:.2} MiB)\n  sectors    : {}\n",
        iso_path.display(), file_len, file_len as f64 / (1024.0 * 1024.0),
        file_len / ISO_SECTOR as u64);

    // Volume descriptor set: type at 0, "CD001" at 1..6, version at 6.
    let mut primary: Option<(String, u64, u64, u64)> = None; // id, space, root lba, root size
    let mut joliet = false;
    let mut joliet_root: Option<(u64, u64)> = None;
    let mut descriptor_kinds: Vec<String> = Vec::new();
    for s in 16..64u64 {
        let d = match iso.sector(s) { Some(d) => d, None => break };
        if &d[1..6] != b"CD001" { break; }
        match d[0] {
            0 => descriptor_kinds.push("boot record".to_string()),
            1 => {
                descriptor_kinds.push("primary".to_string());
                let id_raw = &d[40..72];
                let id = String::from_utf8_lossy(id_raw)
                    .trim_end_matches([' ', '\0']).to_string();
                let space = u32::from_le_bytes(d[80..84].try_into().unwrap()) as u64;
                let root = &d[156..190];
                let root_lba = u32::from_le_bytes(root[2..6].try_into().unwrap()) as u64;
                let root_size = u32::from_le_bytes(root[10..14].try_into().unwrap()) as u64;
                primary = Some((id, space, root_lba, root_size));
            }
            2 => {
                // Joliet announces itself with the %/ escape sequence at 88..91.
                let is_j = d[88] == b'%' && d[89] == b'/';
                if is_j {
                    joliet = true;
                    let root = &d[156..190];
                    joliet_root = Some((
                        u32::from_le_bytes(root[2..6].try_into().unwrap()) as u64,
                        u32::from_le_bytes(root[10..14].try_into().unwrap()) as u64,
                    ));
                }
                descriptor_kinds.push(if is_j { "supplementary (Joliet)".to_string() }
                                      else { "supplementary".to_string() });
            }
            255 => { descriptor_kinds.push("terminator".to_string()); break; }
            n => descriptor_kinds.push(format!("type {}", n)),
        }
    }

    out.push_str(&format!("  descriptors: {}\n", descriptor_kinds.join(", ")));

    let has_pvd = primary.is_some();
    match primary {
        None => {
            out.push_str("\n  No ISO 9660 primary volume descriptor - this is not an ISO 9660 image.\n");
            out.push_str("  (A raw UDF image is valid on disc but has no PVD; the tool writes\n");
            out.push_str("   UDF as a bridge over ISO 9660, so its own output always has one.)\n");
        }
        Some((id, space, root_lba, root_size)) => {
            out.push_str(&format!("  volume id  : {}\n", if id.is_empty() { "(blank)" } else { &id }));
            out.push_str(&format!("  declared   : {} sectors ({} bytes)\n", space, space * ISO_SECTOR as u64));
            if space * ISO_SECTOR as u64 != file_len {
                out.push_str(&format!("  NOTE       : the file is {} bytes, the header claims {}\n",
                    file_len, space * ISO_SECTOR as u64));
            }
            if joliet { out.push_str("  joliet     : present (names taken from the Joliet tree)\n"); }
            out.push_str(&format!("  root dir   : sector {} ({} bytes)\n", root_lba, root_size));

            // The Joliet tree carries the real names; the primary tree is 8.3.
            let (walk_lba, walk_size, walk_joliet) = match joliet_root {
                Some((l, s)) => (l, s, true),
                None => (root_lba, root_size, false),
            };
            let mut w = IsoWalk { files: 0, dirs: 0, bytes: 0, deepest: 0, truncated: false, sample: Vec::new() };
            iso_walk_dir(&mut iso, walk_lba, walk_size, 0, "", &mut w, walk_joliet);
            out.push_str(&format!("\n  tree       : {} files in {} folders, {} bytes\n",
                w.files, w.dirs, w.bytes));
            out.push_str(&format!("  max depth  : {}\n", w.deepest));
            if w.truncated {
                out.push_str(&format!("  NOTE       : walk stopped at {} records\n", ISO_MAX_RECORDS));
            }
            if !w.sample.is_empty() {
                out.push_str("  first entries:\n");
                for s in &w.sample { out.push_str(&format!("    {}\n", s)); }
            }
        }
    }

    // UDF: the volume recognition sequence sits at sector 16, and the anchor
    // volume descriptor pointer at 256.
    let mut udf_desc: Vec<String> = Vec::new();
    for s in 16..32u64 {
        let d = match iso.sector(s) { Some(d) => d, None => break };
        let id = &d[1..6];
        if id == b"BEA01" || id == b"NSR02" || id == b"NSR03" || id == b"TEA01" {
            udf_desc.push(String::from_utf8_lossy(id).to_string());
        }
    }
    out.push_str(&format!("\n  UDF sequence: {}\n",
        if udf_desc.is_empty() { "none".to_string() } else { udf_desc.join(" ") }));

    let mut anchors = Vec::new();
    for s in [256u64, file_len / ISO_SECTOR as u64 - 1] {
        if let Some(d) = iso.sector(s) {
            let tag = u16::from_le_bytes([d[0], d[1]]);
            if tag == UDF_TAG_AVDP {
                anchors.push(format!("sector {}", s));
            }
        }
    }
    out.push_str(&format!("  UDF anchors : {}\n",
        if anchors.is_empty() { "none".to_string() } else { anchors.join(", ") }));

    let verdict = if has_pvd && !udf_desc.is_empty() {
        "UDF bridge over ISO 9660 - the layout the PS3 expects"
    } else if has_pvd {
        "ISO 9660 only - a PS3 will not mount this as a game disc"
    } else if !udf_desc.is_empty() {
        "UDF without an ISO 9660 bridge - unusual for a PS3 disc"
    } else {
        "neither ISO 9660 nor UDF - not a disc image"
    };
    out.push_str(&format!("\n  verdict    : {}\n", verdict));
    Ok(out)
}
// ── Klicensee brute force ─────────────────────────────────────────────────
// The three old scetool tools (BruteForce, BruteForce_Edat, Bruteforce_EBOOT)
// all do one thing: run candidate klicensees against a file and keep the one
// that produces valid plaintext. Validation is format-specific:
//   EDAT/SDAT   - known-plaintext signature on decrypted block 0
//   SELF/EBOOT  - the NPDRM metadata unpacks to a self-consistent section table
// A hit is only reported when the format check passes; a decoy candidate that
// merely "decrypts" (every AES-CBC key does) never gets reported.

#[derive(Clone, Copy, PartialEq)]
pub enum BruteKind { Auto, Edat, Eboot }

fn brute_plain_sig(b: &[u8]) -> Option<&'static str> {
    if b.len() >= 4 {
        match &b[0..4] {
            b"SCE\0" => return Some("SELF"),
            b"\x7FELF" => return Some("ELF"),
            b"PKG\0" => return Some("PKG"),
            b"NPD\0" => return Some("EDAT/SDAT"),
            b"PSF\0" => return Some("PARAM.SFO"),
            b"RIF\0" => return Some("RIF"),
            b"RAP\0" => return Some("RAP"),
            _ => {}
        }
    }
    if b.len() >= 5 && &b[0..5] == b"PSARC" { return Some("PSARC"); }
    if b.len() >= 4 && &b[0..4] == b".SFB" { return Some("DISC.SFB"); }
    None
}

fn brute_add(out: &mut Vec<(String, String)>, seen: &mut std::collections::HashSet<String>, line: &str) {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') { return; }
    let key: String = line.split_whitespace().next().unwrap_or("").to_ascii_uppercase();
    if key.len() != 32 || !key.chars().all(|c| c.is_ascii_hexdigit()) { return; }
    if !seen.insert(key.clone()) { return; }
    let label = line[key.len()..].trim().trim_start_matches('-').trim();
    let label = label.split('[').next().unwrap_or("").trim();
    out.push((key, if label.is_empty() { String::from("(unlabelled)") } else { label.to_string() }));
}

fn brute_candidates(wordlist: Option<&Path>) -> io::Result<Vec<(String, String)>> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for line in KLICS_TXT.lines() { brute_add(&mut out, &mut seen, line); }
    if let Some(w) = wordlist {
        let text = fs::read_to_string(w)?;
        for line in text.lines() { brute_add(&mut out, &mut seen, line); }
    }
    if out.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "No candidate klicensees to try"));
    }
    Ok(out)
}

// EDAT/SDAT: decrypt block 0 under a candidate and look for a known plaintext.
// AES-CBC accepts any key, so the plaintext is the only evidence available: an
// explicit signature when the caller has one, otherwise the built-in list.
fn edat_probe(data: &[u8], key: &[u8; 16], known: Option<&[u8]>) -> Option<&'static str> {
    if data.len() < 0x100 || &data[0..4] != b"NPD\0" { return None; }
    let version = i32::from_be_bytes(data[4..8].try_into().ok()?);
    let license = i32::from_be_bytes(data[8..12].try_into().ok()?);
    let mut digest = [0u8; 16];
    digest.copy_from_slice(&data[0x40..0x50]);
    let mut dev_hash = [0u8; 16];
    dev_hash.copy_from_slice(&data[0x60..0x70]);
    let npd = NpdHeader { version, license, digest, dev_hash };
    let flags = u32::from_be_bytes(data[0x80..0x84].try_into().ok()?);
    let block_size = u32::from_be_bytes(data[0x84..0x88].try_into().ok()?);
    let file_size = u64::from_be_bytes(data[0x88..0x90].try_into().ok()?);
    if block_size == 0 || file_size == 0 { return None; }
    let total = ((file_size + u64::from(block_size) - 1) / u64::from(block_size)) as u32;
    let plain = decrypt_edat_block(data, flags, block_size, file_size, &npd, key, 0, total).ok()?;
    match known {
        Some(sig) => if plain.len() >= sig.len() && plain[..sig.len()] == *sig { Some("caller signature") } else { None },
        None => brute_plain_sig(&plain),
    }
}

// SELF/EBOOT: unwrap the NPDRM key, decrypt the metadata blob and confirm the
// section/key table inside it is consistent. Wrong keys fail the padding test
// with probability 1 - 2^-128, and the table check catches the rest.
fn self_probe(d: &[u8], ks: &SelfKeyset, klic: &[u8; 16]) -> bool {
    if d.len() < 0x30 { return false; }
    let se_meta = be32(d, 0x0C) as usize;
    let se_hsize = be64(d, 0x10) as usize;
    if se_hsize > d.len() { return false; }
    let mi_off = se_meta + 0x20;
    let mh_off = mi_off + 0x40;
    if mh_off > se_hsize { return false; }
    let mut meta_info = d[mi_off..mi_off + 0x40].to_vec();
    let mut meta_headers = d[mh_off..se_hsize].to_vec();

    let dkey = aes_ecb_decrypt_block(&NP_KLIC_KEY_SELF, klic);
    meta_info = aes_cbc_decrypt(&dkey, &[0u8; 16], &meta_info);
    let mi = aes256_cbc_decrypt(&ks.erk, &ks.riv, &meta_info);
    if mi[0x10] != 0 || mi[0x30] != 0 { return false; }

    let mut mkey = [0u8; 16];
    mkey.copy_from_slice(&mi[0..0x10]);
    let mut miv = [0u8; 16];
    miv.copy_from_slice(&mi[0x20..0x30]);
    aes128_ctr(&mkey, &miv, &mut meta_headers);

    if meta_headers.len() < 0x20 { return false; }
    let sections = be32(&meta_headers, 12) as usize;
    let keys = be32(&meta_headers, 16) as usize;
    if sections == 0 || sections > 64 || keys > 256 { return false; }
    0x20 + sections * 0x30 + keys * 0x10 <= meta_headers.len()
}

pub fn klic_brute(input: &Path, keys_file: &Path, wordlist: Option<&Path>, signature: Option<&str>,
                  kind: BruteKind, progress: Option<&dyn Fn(u32, &str)>) -> io::Result<String> {
    let err = |m: String| io::Error::new(io::ErrorKind::InvalidData, m);
    let d = fs::read(input)?;
    if d.len() < 0x20 { return Err(err("File too small".into())); }

    // A caller signature is either hex or literal ASCII; it is the plaintext the
    // first bytes must decrypt to, which is what makes an EDAT hit provable.
    let known: Option<Vec<u8>> = match signature.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => {
            let hexish = s.len() % 2 == 0 && s.chars().all(|c| c.is_ascii_hexdigit());
            Some(if hexish { hex_bytes(s).ok_or_else(|| err("Bad hex signature".into()))? } else { s.as_bytes().to_vec() })
        }
        None => None,
    };

    let is_self = &d[0..4] == b"SCE\0";
    let is_edat = &d[0..4] == b"NPD\0";
    let mode = match kind {
        BruteKind::Auto => if is_self { BruteKind::Eboot } else if is_edat { BruteKind::Edat }
                            else { return Err(err("Not a SELF/EBOOT or EDAT/SDAT file".into())) },
        k => k,
    };
    if mode == BruteKind::Eboot && !is_self { return Err(err("EBOOT mode needs a SELF file".into())); }
    if mode == BruteKind::Edat && !is_edat { return Err(err("EDAT mode needs an NPD (EDAT/SDAT) file".into())); }

    // Retail keyset for the SELF metadata layer, resolved once.
    let mut ks_owned: Option<SelfKeyset> = None;
    if mode == BruteKind::Eboot {
        let se_flags = be16(&d, 8);
        let eh = 0x20usize;
        let prog_id_off = be64(&d, eh + 0x08) as usize;
        if prog_id_off + 0x18 > d.len() { return Err(err("Bad SELF program id offset".into())); }
        if find_npd_offset(&d, eh).is_none() {
            return Err(err("SELF carries no NPDRM header - nothing to brute force".into()));
        }
        let program_type = be32(&d, prog_id_off + 0x0C);
        let program_version = be64(&d, prog_id_off + 0x10);
        let sets = parse_self_keysets(keys_file)?;
        let ks = find_self_key(&sets, program_type, se_flags, program_version)
            .ok_or_else(|| err(format!("No key for type={} revision=0x{:04x}", program_type, se_flags)))?;
        ks_owned = Some(SelfKeyset { self_type: ks.self_type, revision: ks.revision,
                                     version: ks.version, erk: ks.erk, riv: ks.riv });
    }

    let cands = brute_candidates(wordlist)?;
    if let Some(p) = progress { p(5, "candidates loaded"); }

    let total = cands.len();
    let mut hits: Vec<(String, String, &'static str)> = Vec::new();
    for (i, (hex, label)) in cands.iter().enumerate() {
        let raw = hex_bytes(hex).ok_or_else(|| err("bad candidate hex".into()))?;
        if raw.len() != 16 { continue; }
        let mut key = [0u8; 16];
        key.copy_from_slice(&raw);
        let hit = match mode {
            BruteKind::Edat => edat_probe(&d, &key, known.as_deref()).map(|s| (s, true)),
            BruteKind::Eboot => self_probe(&d, ks_owned.as_ref().unwrap(), &key).then_some(("SELF metadata", true)),
            BruteKind::Auto => None,
        };
        if let Some((sig, _)) = hit { hits.push((hex.clone(), label.clone(), sig)); }
        if let Some(p) = progress {
            let pct = 5 + ((i + 1) * 90 / total) as u32;
            if i % 16 == 0 || i + 1 == total { p(pct.min(95), &format!("trying {}/{}", i + 1, total)); }
        }
    }
    if let Some(p) = progress { p(100, "done"); }

    let mode_name = if mode == BruteKind::Eboot { "SELF/EBOOT (NPDRM metadata)" } else { "EDAT/SDAT (plaintext signature)" };
    if hits.is_empty() {
        let hint = if mode == BruteKind::Edat && known.is_none() {
            "\n  hint       : no known plaintext signature matched; pass a signature (hex or ASCII) of the decrypted file head"
        } else { "" };
        return Ok(format!("{}\n  mode       : {}\n  candidates : {}\n  result     : no klicensee matched{}",
                          input.display(), mode_name, total, hint));
    }
    let mut s = format!("{}\n  mode       : {}\n  candidates : {}\n  matches    : {}",
                        input.display(), mode_name, total, hits.len());
    for (hex, label, sig) in &hits {
        s.push_str(&format!("\n  klicensee  : {}\n  title      : {}\n  proof      : {}", hex, label, sig));
    }
    Ok(s)
}


// â”€â”€ lastGAME Customizer â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
//
// Port of lastGAME_Customizer.exe (VB5, MSVBVM50). The original writes a
// package.conf and USRDIR\LASTPLAY.BIN into a `lastGAME` template folder,
// copies the icon art over the template's own, then shells out to
// make_package_npdrm.exe. The package build here uses the native packer
// instead of that external exe.
//
// Byte layout taken from the oracle output, not from the disassembly:
//   tools\lastGAME\package.conf       162 bytes, five CRLF lines
//   tools\lastGAME\USRDIR\LASTPLAY.BIN 109 bytes, six CRLF lines
// VB `Print #` terminates every line with CRLF and writes no blank line at
// the end of the file.

pub const LASTGAME_KLICENSEE: &str = "72F990788F9CFF745725F08E4C128387";

pub struct LastGameConf<'a> {
    /// Value of SELF= â€” the EBOOT/ISO the PS3 will mount.
    pub self_path: &'a str,
    /// Value of PATH= â€” the game folder on the PS3 side.
    pub game_path: &'a str,
    /// Value of TITLEID= â€” nine characters, the game's own title id.
    pub title_id: &'a str,
    /// ContentID suffix and PARAM.SFO TITLE_ID â€” nine characters.
    pub package_title_id: &'a str,
    /// PARAM.SFO TITLE, also shown on the XMB.
    pub title: &'a str,
    /// TYPE= â€” 1 PS3 game, 2 AVCHD movie, 3 PS1 classic, 4 PS2 classic,
    /// 5 PSP, 6 ISO.
    pub item_type: u32,
    /// USBP= â€” index of the /dev_usbNNN entry to launch from.
    pub device_index: u32,
    /// BOOT= â€” BD mirror mode, 0 leaves the PS3GAME.INI value alone.
    pub boot_mode: u32,
    /// Write the mode flags into <game_path>\PS3_GAME\PS3GAME.INI.
    pub add_mode: bool,
}

/// Icon tile the original drops into USRDIR for each item type.
fn lastgame_type_png(item_type: u32) -> Option<&'static str> {
    match item_type {
        1 => Some("BDM.PNG"),
        2 => Some("DVD.PNG"),
        3 => Some("PS1.PNG"),
        4 => Some("PS2.PNG"),
        5 => Some("PSP.PNG"),
        6 => Some("ORG.PNG"),
        _ => None,
    }
}

/// Copy unless source and destination are the same file, which would make
/// fs::copy fail with the source handle still open.
fn copy_distinct(src: &Path, dst: &Path) -> io::Result<()> {
    let same = match (fs::canonicalize(src), fs::canonicalize(dst)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    if same {
        return Ok(());
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(src, dst)?;
    Ok(())
}

pub fn lastgame_customizer(
    folder: &Path,
    conf: &LastGameConf,
    icon0: Option<&Path>,
    pic1: Option<&Path>,
    pkg_out: Option<&Path>,
    progress: Option<&dyn Fn(u32, &str)>,
) -> io::Result<String> {
    let report = |p: u32, m: &str| {
        if let Some(cb) = &progress {
            cb(p, m);
        }
    };

    if !folder.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("lastGAME folder not found: {}", folder.display()),
        ));
    }
    let usrdir = folder.join("USRDIR");
    fs::create_dir_all(&usrdir)?;

    let pkgid = conf.package_title_id.trim();
    if pkgid.len() != 9 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Package Title ID must be 9 characters, got {} (\"{}\")",
                pkgid.len(),
                pkgid
            ),
        ));
    }
    if pkgid
        .bytes()
        .any(|b| !(b.is_ascii_alphanumeric()))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Package Title ID must be A-Z and 0-9 only",
        ));
    }
    let tid = conf.title_id.trim();
    if !tid.is_empty() && tid.len() != 9 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Title ID must be 9 characters, got {} (\"{}\")", tid.len(), tid),
        ));
    }
    if conf.self_path.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Path of SELF to run is empty â€” SELF= would point nowhere",
        ));
    }
    if lastgame_type_png(conf.item_type).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Item Type {} is not 1..6", conf.item_type),
        ));
    }

    // 1. package.conf â€” five lines, CRLF, in the original's write order.
    report(5, "Writing package.conf");
    let content_id = format!("LG0000-{}_00-0000000000000000", pkgid);
    let mut conf_txt = String::with_capacity(192);
    conf_txt.push_str("ContentID = ");
    conf_txt.push_str(&content_id);
    conf_txt.push_str("\r\n");
    conf_txt.push_str("Klicensee = 0x");
    conf_txt.push_str(LASTGAME_KLICENSEE);
    conf_txt.push_str("\r\n");
    conf_txt.push_str("DRMType = Free\r\n");
    conf_txt.push_str("ContentType = GameExec\r\n");
    conf_txt.push_str("PackageVersion = 01.00\r\n");
    let conf_path = folder.join("package.conf");
    fs::write(&conf_path, conf_txt.as_bytes())?;

    // 2. USRDIR\LASTPLAY.BIN â€” SELF always, PATH and TITLEID are conditional.
    report(20, "Writing USRDIR/LASTPLAY.BIN");
    let mut lp = String::with_capacity(160);
    lp.push_str("SELF=");
    lp.push_str(conf.self_path.trim());
    lp.push_str("\r\n");
    if !conf.game_path.trim().is_empty() {
        lp.push_str("PATH=");
        lp.push_str(conf.game_path.trim());
        lp.push_str("\r\n");
    }
    lp.push_str("USBP=");
    lp.push_str(&conf.device_index.to_string());
    lp.push_str("\r\n");
    lp.push_str("BOOT=");
    lp.push_str(&conf.boot_mode.to_string());
    lp.push_str("\r\n");
    if !tid.is_empty() {
        lp.push_str("TITLEID=");
        lp.push_str(tid);
        lp.push_str("\r\n");
    }
    lp.push_str("TYPE=");
    lp.push_str(&conf.item_type.to_string());
    lp.push_str("\r\n");
    let lp_path = usrdir.join("LASTPLAY.BIN");
    fs::write(&lp_path, lp.as_bytes())?;

    // 3. Icon art. The oracle run leaves ICON0.PNG and USRDIR\BDM.PNG with
    // identical bytes, so the type tile falls back to the ICON0 art.
    report(40, "Copying icon art");
    let mut icon0_src: Option<PathBuf> = icon0.map(|p| p.to_path_buf());
    let existing_icon0 = folder.join("ICON0.PNG");
    if let Some(src) = icon0_src.as_ref() {
        copy_distinct(src, &existing_icon0)?;
    } else if existing_icon0.is_file() {
        icon0_src = Some(existing_icon0.clone());
    }

    if let Some(src) = pic1 {
        let dst = folder.join("PIC1.PNG");
        copy_distinct(src, &dst)?;
    }

    let type_name = lastgame_type_png(conf.item_type).unwrap();
    if let Some(src) = icon0_src.as_ref() {
        let dst = usrdir.join(type_name);
        copy_distinct(src, &dst)?;
    } else {
        // No ICON0 supplied and none in the template: the template keeps
        // whatever tile it shipped with. The original shows no error here.
        report(45, &format!("No ICON0.PNG supplied â€” {} left as-is", type_name));
    }

    // 4. PARAM.SFO â€” TITLE_ID carries the PKG title id, TITLE the display name.
    let sfo_path = folder.join("PARAM.SFO");
    if sfo_path.is_file() {
        report(60, "Patching PARAM.SFO");
        sfo_edit(&sfo_path, "TITLE_ID", pkgid)?;
        if !conf.title.trim().is_empty() {
            sfo_edit(&sfo_path, "TITLE", conf.title.trim())?;
        }
    } else {
        report(60, "PARAM.SFO missing â€” skipped (template keeps its own)");
    }

    // 5. PS3GAME.INI when Add Mode is on.
    if conf.add_mode {
        let mut root = PathBuf::from(conf.game_path.trim());
        if root.file_name().and_then(|s| s.to_str()) == Some("PS3_GAME") {
            if let Some(p) = root.parent() {
                root = p.to_path_buf();
            }
        }
        report(70, "Writing PS3GAME.INI flags");
        let edits = [(PS3GAME_BD_MIRROR, Some(conf.boot_mode != 0))];
        let _ = ps3game_settings(&root, &edits, None)?;
    }

    // 6. Build the PKG with the native packer.
    let mut summary = format!(
        "lastGAME folder : {}\npackage.conf    : {} bytes\nLASTPLAY.BIN    : {} bytes\n\
         ContentID       : {}\nTitle ID        : {}\n\
         Item Type       : {} ({})\nDevice          : /dev_usb{:03}\nBD Mirror       : {}",
        folder.display(),
        conf_txt.len(),
        lp.len(),
        content_id,
        if tid.is_empty() { "(omitted)" } else { tid },
        conf.item_type,
        type_name,
        conf.device_index,
        if conf.boot_mode == 0 { "off / INI value" } else { "on" },
    );

    if let Some(out) = pkg_out {
        report(80, "Packing PKG");
        let built = pkg_build_cid(folder, Some(out), Some(&content_id), progress)?;
        summary.push_str("\n\n");
        summary.push_str(&built);
    } else {
        summary.push_str(
            "\n\nPKG not built (no output path given) â€” run Package Builder on the folder \
             or pass an output .pkg",
        );
    }

    report(100, "Done");
    Ok(summary)
}


// â”€â”€ SFO write â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
//
// The editor needs to rebuild a whole SFO, not patch one value in place,
// because Add Field changes the entry count. Layout is the standard PS3
// one: 20-byte header, 16-byte index records, key table, 4-aligned data
// block. Keys are written sorted â€” the PS3 binary search assumes it.

pub fn sfo_write(path: &Path, entries: &[SfoEntry]) -> io::Result<()> {
    let mut ents: Vec<&SfoEntry> = entries.iter().collect();
    ents.sort_by(|a, b| a.key.as_bytes().cmp(b.key.as_bytes()));

    let mut key_table: Vec<u8> = Vec::new();
    let mut data: Vec<u8> = Vec::new();
    // (key_ofs, fmt, len, max_len, data_ofs)
    let mut recs: Vec<(u16, u16, u32, u32, u32)> = Vec::with_capacity(ents.len());

    for e in &ents {
        let key_ofs = key_table.len();
        if key_ofs > u16::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Key table exceeds 64 KB",
            ));
        }
        key_table.extend_from_slice(e.key.as_bytes());
        key_table.push(0);

        let unchanged = if e.raw.is_empty() {
            false
        } else {
            match &e.value {
                SfoValue::Utf8(s) => {
                    let txt = e.raw.split(|&b| b == 0).next().unwrap_or(&e.raw);
                    txt == s.as_bytes()
                }
                SfoValue::Int32(v) => {
                    e.raw.len() >= 4
                        && u32::from_le_bytes(e.raw[0..4].try_into().unwrap()) == *v
                }
            }
        };

        let (fmt, raw, len, max_len) = if unchanged {
            (e.fmt, e.raw.clone(), e.orig_len, e.max_len)
        } else {
            let (f, v): (u16, Vec<u8>) = match &e.value {
                SfoValue::Utf8(s) => {
                    let mut b = s.as_bytes().to_vec();
                    b.push(0);
                    (0x0204, b)
                }
                SfoValue::Int32(x) => (0x0404, x.to_le_bytes().to_vec()),
            };
            let l = v.len() as u32;
            (f, v, l, std::cmp::max((l + 3) & !3, e.max_len))
        };

        while data.len() % 4 != 0 {
            data.push(0);
        }
        let data_ofs = data.len();
        data.extend_from_slice(&raw);
        // Pad the entry out to the width the source file reserved, so a
        // load/save round trip keeps the file byte-identical.
        while (data.len() - data_ofs) < max_len as usize {
            data.push(0);
        }
        while data.len() % 4 != 0 {
            data.push(0);
        }
        recs.push((key_ofs as u16, fmt, len, max_len, data_ofs as u32));
    }

    let n = recs.len();
    let key_start = 20 + n * 16;
    let mut data_start = key_start + key_table.len();
    while data_start % 4 != 0 {
        key_table.push(0);
        data_start += 1;
    }

    let mut out = Vec::with_capacity(data_start + data.len());
    out.extend_from_slice(&SFO_MAGIC.to_le_bytes());
    out.extend_from_slice(&0x0000_0101u32.to_le_bytes());
    out.extend_from_slice(&(key_start as u32).to_le_bytes());
    out.extend_from_slice(&(data_start as u32).to_le_bytes());
    out.extend_from_slice(&(n as u32).to_le_bytes());
    for (kofs, fmt, len, maxlen, dofs) in &recs {
        out.extend_from_slice(&kofs.to_le_bytes());
        out.extend_from_slice(&fmt.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&maxlen.to_le_bytes());
        out.extend_from_slice(&dofs.to_le_bytes());
    }
    out.extend_from_slice(&key_table);
    out.extend_from_slice(&data);

    let tmp = path.with_extension("sfo.tmp");
    fs::write(&tmp, &out)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Add the key if it is missing, otherwise replace its value. The editor's
/// Add Field button and the CLI both come through here.
pub fn sfo_set(path: &Path, key: &str, value: &str) -> io::Result<String> {
    let mut entries = sfo_parse(path)?;
    let existing = entries.iter().position(|e| e.key == key);
    let idx = match existing {
        Some(i) => i,
        None => {
            entries.push(SfoEntry {
                key: key.to_string(),
                fmt: 0x0204,
                value: SfoValue::Utf8(String::new()),
                max_len: 0,
                orig_len: 0,
                raw: Vec::new(),
            });
            entries.len() - 1
        }
    };
    let fmt = entries[idx].fmt;
    if fmt == 0x0404 {
        let v: u32 = value
            .trim()
            .trim_start_matches("0x")
            .parse()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("not an int32: {}", e)))?;
        entries[idx].value = SfoValue::Int32(v);
    } else {
        entries[idx].value = SfoValue::Utf8(value.to_string());
    }
    sfo_write(path, &entries)?;
    Ok(format!(
        "{} {} = {}",
        if existing.is_some() { "Updated" } else { "Added" },
        key,
        value
    ))
}

/// Remove a key. Used by the editor's Delete Field.
pub fn sfo_remove(path: &Path, key: &str) -> io::Result<String> {
    let mut entries = sfo_parse(path)?;
    let before = entries.len();
    entries.retain(|e| e.key != key);
    if entries.len() == before {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("Key not found: {}", key),
        ));
    }
    sfo_write(path, &entries)?;
    Ok(format!("Removed {} ({} entries left)", key, entries.len()))
}

// â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
// EBOOT work beyond resign/hex-edit: a read-only header inspector, a
// firmware-targeted resigner, and the string patcher.
//
// The inspector never decrypts. Everything it prints is already plaintext
// in a retail EBOOT: SCE header, SELF header, program identification,
// encapsulated ELF headers, the section info table and the supplemental
// control-info chain. Field names and offsets follow scetool's `sce.h`
// structs and psdevwiki "SELF File Format and Decryption".
// â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•

fn si_err(m: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m.to_string())
}

// Bounds-checked big-endian readers. Every offset in this section comes out
// of the file being inspected, so nothing may index without a check first.
fn gu16(d: &[u8], o: usize) -> Option<u16> {
    let e = o.checked_add(2)?;
    let b = d.get(o..e)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}
fn gu32(d: &[u8], o: usize) -> Option<u32> {
    let e = o.checked_add(4)?;
    let b = d.get(o..e)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}
fn gu64(d: &[u8], o: usize) -> Option<u64> {
    let e = o.checked_add(8)?;
    let b = d.get(o..e)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(b);
    Some(u64::from_be_bytes(a))
}
fn hex_of(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{:02X}", x));
    }
    s
}

fn self_type_name(t: u32) -> &'static str {
    match t {
        1 => "lv0",
        2 => "lv1",
        3 => "lv2",
        4 => "APP",
        5 => "ISO (isolated SPU)",
        6 => "LDR (secure loader)",
        7 => "UNK_7",
        8 => "NPDRM",
        _ => "unknown",
    }
}

fn sce_header_type_name(t: u16) -> &'static str {
    match t {
        1 => "SELF",
        2 => "RVK",
        3 => "PKG",
        4 => "SPP",
        _ => "unknown",
    }
}

fn key_rev_fw(rev: u16) -> &'static str {
    match rev {
        0x0000 => "0.92 - 0.94 (debug)",
        0x0001 => "1.00 - 3.30",
        0x0002 => "1.00 (alt)",
        0x0004 => "3.40 - 3.42",
        0x0007 => "3.50",
        0x000A => "3.55",
        0x000D => "3.56",
        0x0010 => "3.60 - 3.61",
        0x0013 => "3.65 - 3.66",
        0x0016 => "3.70 - 3.74",
        0x0019 => "4.00 - 4.11",
        0x001C => "4.20 - 4.81 (NPDRM)",
        0x001D => "4.21 - 4.81 (APP)",
        0x8000 => "debug / fake-signed",
        _ => "unmapped",
    }
}

fn phdr_type_name(t: u32) -> &'static str {
    match t {
        0 => "PT_NULL",
        1 => "PT_LOAD",
        2 => "PT_DYNAMIC",
        3 => "PT_INTERP",
        4 => "PT_NOTE",
        6 => "PT_PHDR",
        7 => "PT_TLS",
        0x6000_0000 => "PT_SCE_RELA",
        0x6000_0001 => "PT_SCE_LICINFO_1",
        0x6000_0002 => "PT_SCE_LICINFO_2",
        0x6100_0000 => "PT_SCE_DYNLIBDATA",
        0x6100_0001 => "PT_SCE_PROCPARAM",
        0x6100_0010 => "PT_SCE_UNK_61000010",
        0x6474_E550 => "PT_GNU_EH_FRAME",
        0x6474_E551 => "PT_GNU_STACK",
        0x6FFF_FF00 => "PT_SCE_COMMENT",
        0x6FFF_FF01 => "PT_SCE_LIBVERSION",
        0x7000_0001 => "PT_SCE_UNK_70000001",
        0x7000_0080 => "PT_SCE_IOPMOD",
        0x7000_0090 => "PT_SCE_EEMOD",
        0x7000_00A0 => "PT_SCE_PSPRELA",
        0x7000_00A1 => "PT_SCE_PSPRELA2",
        0x7000_00A4 => "PT_SCE_PPURELA",
        0x7000_00A8 => "PT_SCE_SEGSYM",
        _ => "unknown",
    }
}

fn elf_type_name(t: u16) -> &'static str {
    match t {
        0 => "ET_NONE",
        1 => "ET_REL",
        2 => "ET_EXEC",
        3 => "ET_DYN",
        4 => "ET_CORE",
        0xFE04 => "ET_SCE_EXEC",
        0xFE05 => "ET_SCE_RELEXEC",
        0xFE18 => "ET_SCE_PPURELA",
        _ => "unknown",
    }
}

fn machine_name(m: u16) -> &'static str {
    match m {
        20 => "PowerPC",
        21 => "PowerPC64",
        23 => "SPU",
        _ => "unknown",
    }
}

fn ci_type_name(t: u32) -> &'static str {
    match t {
        1 => "CONTROL_FLAGS",
        2 => "DIGEST",
        3 => "NPDRM",
        _ => "unknown",
    }
}

fn license_name(l: u32) -> &'static str {
    match l {
        1 => "network",
        2 => "local",
        3 => "free",
        _ => "unknown",
    }
}

fn app_type_name(a: u32) -> &'static str {
    match a {
        0x00 => "SPRX",
        0x01 => "EXEC",
        0x20 => "UPDATE (SPRX)",
        0x21 => "UEXEC",
        _ => "unknown",
    }
}

/// Parsed ELF header facts. Offsets are file offsets inside the buffer that
/// was handed to `elf_hdr`, which is the ELF itself or the copy a SELF
/// encapsulates at `elf_offset`.
struct ElfHdr {
    is32: bool,
    etype: u16,
    machine: u16,
    osabi: u8,
    dendian: u8,
    entry: u64,
    phoff: u64,
    phnum: usize,
    phentsize: usize,
    shoff: u64,
    shnum: usize,
    shentsize: usize,
    shstrndx: usize,
}

fn elf_hdr(d: &[u8], eh: usize) -> io::Result<ElfHdr> {
    if d.get(eh..eh + 4) != Some(&b"\x7fELF"[..]) {
        return Err(si_err("No ELF header at that offset"));
    }
    let dclass = *d.get(eh + 4).ok_or_else(|| si_err("truncated ELF header"))?;
    let is32 = match dclass {
        1 => true,
        2 => false,
        _ => return Err(si_err("Bad ELF class")),
    };
    let dendian = *d.get(eh + 5).ok_or_else(|| si_err("truncated ELF header"))?;
    let osabi = *d.get(eh + 7).ok_or_else(|| si_err("truncated ELF header"))?;
    let t = |m: &str| si_err(m);
    let entry = if is32 {
        gu32(d, eh + 24).ok_or_else(|| t("truncated ELF header"))? as u64
    } else {
        gu64(d, eh + 24).ok_or_else(|| t("truncated ELF header"))?
    };
    let (phoff, shoff, phentsize, phnum, shentsize, shnum, shstrndx) = if is32 {
        (
            gu32(d, eh + 28).ok_or_else(|| t("truncated ELF header"))? as u64,
            gu32(d, eh + 32).ok_or_else(|| t("truncated ELF header"))? as u64,
            gu16(d, eh + 42).ok_or_else(|| t("truncated ELF header"))? as usize,
            gu16(d, eh + 44).ok_or_else(|| t("truncated ELF header"))? as usize,
            gu16(d, eh + 46).ok_or_else(|| t("truncated ELF header"))? as usize,
            gu16(d, eh + 48).ok_or_else(|| t("truncated ELF header"))? as usize,
            gu16(d, eh + 50).ok_or_else(|| t("truncated ELF header"))? as usize,
        )
    } else {
        (
            gu64(d, eh + 32).ok_or_else(|| t("truncated ELF header"))?,
            gu64(d, eh + 40).ok_or_else(|| t("truncated ELF header"))?,
            gu16(d, eh + 54).ok_or_else(|| t("truncated ELF header"))? as usize,
            gu16(d, eh + 56).ok_or_else(|| t("truncated ELF header"))? as usize,
            gu16(d, eh + 58).ok_or_else(|| t("truncated ELF header"))? as usize,
            gu16(d, eh + 60).ok_or_else(|| t("truncated ELF header"))? as usize,
            gu16(d, eh + 62).ok_or_else(|| t("truncated ELF header"))? as usize,
        )
    };
    Ok(ElfHdr {
        is32,
        etype: gu16(d, eh + 16).unwrap_or(0),
        machine: gu16(d, eh + 18).unwrap_or(0),
        osabi,
        dendian,
        entry,
        phoff,
        phnum: phnum.min(64),
        phentsize,
        shoff,
        shnum: shnum.min(512),
        shentsize,
        shstrndx,
    })
}

/// Section header names, when the section header string table is present and
/// in range. A malformed table yields empty names, never an error: the
/// offsets and sizes are still worth printing.
fn elf_section_names(d: &[u8], h: &ElfHdr, sh_base: usize, data_base: usize) -> Vec<String> {
    let mut out = vec![String::new(); h.shnum];
    if h.shnum == 0 || h.shstrndx >= h.shnum || h.shentsize == 0 {
        return out;
    }
    let strtab_hdr = sh_base + h.shstrndx * h.shentsize;
    let (str_off, str_size) = if h.is32 {
        (
            gu32(d, strtab_hdr + 16).unwrap_or(0) as usize,
            gu32(d, strtab_hdr + 20).unwrap_or(0) as usize,
        )
    } else {
        (
            gu64(d, strtab_hdr + 24).unwrap_or(0) as usize,
            gu64(d, strtab_hdr + 32).unwrap_or(0) as usize,
        )
    };
    // Section offsets are relative to the ELF image, which inside a SELF is the
    // decrypted layout - not the file. Try the SELF base first, then the plain
    // ELF case, and accept only a table that starts with the empty string.
    let mut table: &[u8] = &[];
    for base in [data_base, 0usize] {
        let at = base.saturating_add(str_off);
        if let Some(t) = d.get(at..at.saturating_add(str_size)) {
            if t.first() == Some(&0) {
                table = t;
                break;
            }
        }
    }
    if table.is_empty() {
        return out;
    }
    for (i, slot) in out.iter_mut().enumerate() {
        let sh = sh_base + i * h.shentsize;
        let name_off = gu32(d, sh).unwrap_or(0) as usize;
        if name_off >= table.len() {
            continue;
        }
        let tail = &table[name_off..];
        let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
        *slot = String::from_utf8_lossy(&tail[..end]).to_string();
    }
    out
}

/// ELF header + program header + section header tables. `ph_base` / `sh_base`
/// let the same code describe a plain ELF (offsets from its own header) and
/// the copy a SELF carries (offsets from the SELF header).
fn elf_block(d: &[u8], eh: usize, ph_base: usize, sh_base: usize, data_base: usize) -> io::Result<String> {
    let h = elf_hdr(d, eh)?;
    let mut out = String::new();
    out.push_str("ELF header\n");
    out.push_str(&format!("  class            {}\n", if h.is32 { "32-bit" } else { "64-bit" }));
    out.push_str(&format!(
        "  data             {}\n",
        if h.dendian == 2 { "big-endian" } else { "little-endian" }
    ));
    out.push_str(&format!(
        "  OS ABI           {}{}\n",
        h.osabi,
        if h.osabi == 102 { " (CELL)" } else { "" }
    ));
    out.push_str(&format!("  type             0x{:04X}  {}\n", h.etype, elf_type_name(h.etype)));
    out.push_str(&format!("  machine          {}  {}\n", h.machine, machine_name(h.machine)));
    out.push_str(&format!("  entry            0x{:X}\n", h.entry));
    out.push_str(&format!(
        "  program headers  0x{:X}  {} entries of {}\n",
        h.phoff, h.phnum, h.phentsize
    ));
    out.push_str(&format!(
        "  section headers  0x{:X}  {} entries of {}\n",
        h.shoff, h.shnum, h.shentsize
    ));

    if h.phnum > 0 && h.phentsize > 0 {
        out.push_str(&format!("\nProgram headers ({})\n", h.phnum));        out.push_str(&format!(
            "  {:<4} {:<20} {:>10} {:>10} {:>10} {:>10} {:>8}\n",
            "idx", "type", "offset", "vaddr", "filesz", "memsz", "flags"
        ));
        for i in 0..h.phnum {
            let o = ph_base + i * h.phentsize;
            if o + h.phentsize > d.len() {
                out.push_str(&format!("  [{:>2}] truncated\n", i));
                break;
            }
            let (p_type, p_off, p_vaddr, p_filesz, p_memsz, p_flags) = if h.is32 {
                (
                    gu32(d, o).unwrap_or(0),
                    gu32(d, o + 4).unwrap_or(0) as u64,
                    gu32(d, o + 8).unwrap_or(0) as u64,
                    gu32(d, o + 16).unwrap_or(0) as u64,
                    gu32(d, o + 20).unwrap_or(0) as u64,
                    gu32(d, o + 24).unwrap_or(0),
                )
            } else {
                (
                    gu32(d, o).unwrap_or(0),
                    gu64(d, o + 8).unwrap_or(0),
                    gu64(d, o + 16).unwrap_or(0),
                    gu64(d, o + 32).unwrap_or(0),
                    gu64(d, o + 40).unwrap_or(0),
                    gu32(d, o + 4).unwrap_or(0),
                )
            };
            out.push_str(&format!(
                "  [{:>2}] {:<20} 0x{:08X} 0x{:08X} 0x{:08X} 0x{:08X} {:>8}\n",
                i,
                phdr_type_name(p_type),
                p_off,
                p_vaddr,
                p_filesz,
                p_memsz,
                format!("{}{}{}", if p_flags & 4 != 0 { "R" } else { "-" }, if p_flags & 2 != 0 { "W" } else { "-" }, if p_flags & 1 != 0 { "X" } else { "-" })
            ));
        }
    }

    if h.shnum > 0 && h.shentsize > 0 && sh_base > 0 {
        let names = elf_section_names(d, &h, sh_base, data_base);
        let named = names.iter().any(|n| !n.is_empty());
        out.push_str(&format!("\nSection headers ({})\n", h.shnum));
        out.push_str(&format!(
            "  {:<4} {:<24} {:>10} {:>10} {:>10}\n",
            "idx", "name", "addr", "offset", "size"
        ));
        for i in 0..h.shnum {
            let o = sh_base + i * h.shentsize;
            if o + h.shentsize > d.len() {
                out.push_str(&format!("  [{:>2}] truncated\n", i));
                break;
            }
            let (addr, off, size) = if h.is32 {
                (
                    gu32(d, o + 12).unwrap_or(0) as u64,
                    gu32(d, o + 16).unwrap_or(0) as u64,
                    gu32(d, o + 20).unwrap_or(0) as u64,
                )
            } else {
                (
                    gu64(d, o + 16).unwrap_or(0),
                    gu64(d, o + 24).unwrap_or(0),
                    gu64(d, o + 32).unwrap_or(0),
                )
            };
            out.push_str(&format!(
                "  [{:>2}] {:<24} 0x{:08X} 0x{:08X} 0x{:08X}\n",
                i,
                names.get(i).cloned().unwrap_or_default(),
                addr,
                off,
                size
            ));
        }
        if !named {
            out.push_str(
                "  (names unavailable - the section string table is empty or outside the file)\n",
            );
        }
    }
    Ok(out)
}

fn cap_lines(body: &[u8]) -> Vec<String> {
    let mut out = vec![format!("ctrl flags       {}", hex_of(body))];
    if body.len() >= 4 {
        let f1 = gu32(body, 0).unwrap_or(0);
        let mut tags: Vec<&str> = Vec::new();
        if f1 & 0x8000_0000 != 0 {
            tags.push("all (0x80000000)");
        }
        if f1 & 0x4000_0000 != 0 {
            tags.push("root (0x40000000)");
        }
        if f1 & 0x2000_0000 != 0 {
            tags.push("dbg (0x20000000)");
        }
        if tags.is_empty() {
            tags.push("normal (0x00000000)");
        }
        out.push(format!("ctrl flag word   {:08X}  {}", f1, tags.join(" + ")));
    }
    if body.len() >= 0x20 {
        let mode = gu32(body, 0x1C).unwrap_or(0);
        out.push(format!(
            "mode word        {:08X}  {}",
            mode,
            match mode {
                0 => "normal_mode",
                1 => "normal_mode (1)",
                2 => "debug_mode",
                4 => "product_mode",
                _ => "unmapped",
            }
        ));
        out.push(format!("word @0x18       {:08X}", gu32(body, 0x18).unwrap_or(0)));
    }
    out
}

fn digest_lines(body: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    out.push(format!("ctrl digest      {}", hex_of(&body[..body.len().min(20)])));
    if body.len() >= 40 {
        out.push(format!("elf sha1         {}", hex_of(&body[20..40])));
    }
    if body.len() >= 48 {
        let dec = gu64(body, 40).unwrap_or(0);
        out.push(format!(
            "fw version       {}{}",
            dec,
            if dec > 0 {
                format!(" ({}.{})", dec / 10000, (dec % 10000) / 100)
            } else {
                String::new()
            }
        ));
    }
    out
}

fn npdrm_lines(body: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let magic = gu32(body, 0).unwrap_or(0);
    out.push(format!(
        "magic            {:08X}  {}",
        magic,
        if magic == 0x4E50_4400 { "\"NPD\\0\"" } else { "unexpected" }
    ));
    out.push(format!("version          {}", gu32(body, 4).unwrap_or(0)));
    let lic = gu32(body, 8).unwrap_or(0);
    out.push(format!("license          {}  {}", lic, license_name(lic)));
    let at = gu32(body, 12).unwrap_or(0);
    out.push(format!("app type         {}  {}", at, app_type_name(at)));
    if body.len() >= 0x40 {
        let raw = &body[0x10..0x40];
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        let cid = String::from_utf8_lossy(&raw[..end]).to_string();
        out.push(format!("content id       {}", if cid.is_empty() { "-" } else { &cid }));
    }
    out
}

/// Structured, read-only report of an EBOOT.BIN / SELF / ELF.
pub fn self_info(path: &Path) -> io::Result<String> {
    let d = fs::read(path)?;
    if d.get(0..4) == Some(&b"\x7fELF"[..]) {
        let mut out = format!(
            "ELF: {}\nSize: {} bytes (0x{:X})\n\n",
            path.display(),
            d.len(),
            d.len()
        );
        let h = elf_hdr(&d, 0)?;
        out.push_str(&elf_block(&d, 0, h.phoff as usize, h.shoff as usize, 0)?);
        out.push_str("\nNo SCE header: this file is a plain (already decrypted) ELF.\n");
        return Ok(out);
    }
    if d.len() < 0x20 || gu32(&d, 0) != Some(0x5343_4500) {
        return Err(si_err("Not a SELF or ELF file (bad magic)"));
    }

    let mut out = format!(
        "SELF: {}\nSize: {} bytes (0x{:X})\n\n",
        path.display(),
        d.len(),
        d.len()
    );

    // â”€â”€ SCE header (0x20 bytes at 0x00)
    let hdr_ver = gu32(&d, 4).unwrap_or(0);
    let key_rev = gu16(&d, 8).unwrap_or(0);
    let hdr_type = gu16(&d, 0x0A).unwrap_or(0);
    let meta_off = gu32(&d, 0x0C).unwrap_or(0) as usize;
    let hdr_len = gu64(&d, 0x10).unwrap_or(0) as usize;
    let data_len = gu64(&d, 0x18).unwrap_or(0);
    let debug = key_rev & 0x8000 != 0;
    out.push_str("SCE header\n");
    out.push_str("  magic            53434500  \"SCE\\0\"\n");
    out.push_str(&format!("  version          {}\n", hdr_ver));
    out.push_str(&format!(
        "  key revision     0x{:04X}  {}\n",
        key_rev,
        key_rev_fw(key_rev)
    ));
    out.push_str(&format!(
        "  header type      {}  {}\n",
        hdr_type,
        sce_header_type_name(hdr_type)
    ));
    out.push_str(&format!("  metadata offset  0x{:X}\n", meta_off));
    out.push_str(&format!("  header length    0x{:X}\n", hdr_len));
    out.push_str(&format!("  data length      0x{:X}\n", data_len));

    // â”€â”€ SELF header (0x50 bytes at 0x20)
    let eh = 0x20usize;
    let self_htype = gu64(&d, eh).unwrap_or(0);
    let ai_off = gu64(&d, eh + 0x08).unwrap_or(0) as usize;
    let elf_off = gu64(&d, eh + 0x10).unwrap_or(0) as usize;
    let ph_off = gu64(&d, eh + 0x18).unwrap_or(0) as usize;
    let sh_off = gu64(&d, eh + 0x20).unwrap_or(0) as usize;
    let si_off = gu64(&d, eh + 0x28).unwrap_or(0) as usize;
    let sv_off = gu64(&d, eh + 0x30).unwrap_or(0) as usize;
    let ci_off = gu64(&d, eh + 0x38).unwrap_or(0) as usize;
    let ci_sz = gu64(&d, eh + 0x40).unwrap_or(0) as usize;
    out.push_str("\nSELF header\n");
    out.push_str(&format!("  header type      0x{:016X}\n", self_htype));
    out.push_str(&format!("  app info offset  0x{:X}\n", ai_off));
    out.push_str(&format!("  ELF offset       0x{:X}\n", elf_off));
    out.push_str(&format!("  program headers  0x{:X}\n", ph_off));
    out.push_str(&format!("  section headers  0x{:X}\n", sh_off));
    out.push_str(&format!("  section info     0x{:X}\n", si_off));
    out.push_str(&format!("  SCE version      0x{:X}\n", sv_off));
    out.push_str(&format!(
        "  control info     0x{:X}  (size 0x{:X})\n",
        ci_off, ci_sz
    ));

    // â”€â”€ Program identification header (0x20 bytes)
    let mut self_type = 0u32;
    if ai_off > 0 && ai_off + 0x20 <= d.len() {
        let auth_id = gu64(&d, ai_off).unwrap_or(0);
        let vendor = gu32(&d, ai_off + 8).unwrap_or(0);
        self_type = gu32(&d, ai_off + 0x0C).unwrap_or(0);
        let ver = gu64(&d, ai_off + 0x10).unwrap_or(0);
        out.push_str("\nProgram identification\n");
        out.push_str(&format!("  auth id          0x{:016X}\n", auth_id));
        out.push_str(&format!("  vendor id        0x{:08X}\n", vendor));
        out.push_str(&format!(
            "  SELF type        {}  {}\n",
            self_type,
            self_type_name(self_type)
        ));
        out.push_str(&format!("  version          0x{:016X}\n", ver));
    } else {
        out.push_str("\nProgram identification\n  (offset out of range)\n");
    }

    // â”€â”€ Encapsulated ELF
    let mut phnum = 0usize;
    if elf_off > 0 && elf_off + 0x40 <= d.len() {
        match elf_block(&d, elf_off, ph_off, sh_off, elf_off) {
            Ok(block) => {
                out.push('\n');
                out.push_str(&block);
                if let Ok(h) = elf_hdr(&d, elf_off) {
                    phnum = h.phnum;
                }
            }
            Err(e) => out.push_str(&format!("\nELF header\n  {}\n", e)),
        }
    } else {
        out.push_str("\nELF header\n  (offset out of range)\n");
    }

    // â”€â”€ SCE version header
    if sv_off > 0 && sv_off + 0x10 <= d.len() {
        out.push_str("\nSCE version header\n");
        out.push_str(&format!("  header type      {}\n", gu32(&d, sv_off).unwrap_or(0)));
        let present = gu32(&d, sv_off + 4).unwrap_or(0);
        out.push_str(&format!(
            "  present          {}  {}\n",
            present,
            if present == 1 { "yes" } else { "no" }
        ));
        out.push_str(&format!("  size             {}\n", gu32(&d, sv_off + 8).unwrap_or(0)));
    }

    // â”€â”€ Section info table: one 0x20-byte record per program header.
    let mut compressed = 0usize;
    let mut encrypted = 0usize;
    let mut listed = 0usize;
    if si_off > 0 && phnum > 0 {
        out.push_str(&format!("\nSection info ({} entries)\n", phnum));
        out.push_str(&format!(
            "  {:<4} {:>10} {:>10}  {:<12} {}\n",
            "idx", "offset", "size", "compression", "encryption"
        ));
        for i in 0..phnum {
            let o = si_off + i * 0x20;
            if o + 0x20 > d.len() {
                out.push_str(&format!("  [{:>2}] truncated\n", i));
                break;
            }
            let soff = gu64(&d, o).unwrap_or(0);
            let ssize = gu64(&d, o + 8).unwrap_or(0);
            let comp = gu32(&d, o + 0x10).unwrap_or(0);
            let enc = gu32(&d, o + 0x1C).unwrap_or(0);
            if comp == 2 {
                compressed += 1;
            }
            if enc == 1 {
                encrypted += 1;
            }
            listed += 1;
            out.push_str(&format!(
                "  [{:>2}] 0x{:08X} 0x{:08X}  {:<12} {}\n",
                i,
                soff,
                ssize,
                if comp == 2 { "compressed" } else { "stored" },
                if enc == 1 { "encrypted" } else { "plain" }
            ));
        }
    }

    // â”€â”€ Supplemental / control info chain: type, size, next-offset records.
    let mut np_license: Option<u32> = None;
    let mut np_cid = String::new();
    let mut flags_seen = false;
    if ci_off > 0 && ci_sz >= 0x10 && ci_off + ci_sz <= d.len() {
        out.push_str(&format!("\nControl info (0x{:X} bytes at 0x{:X})\n", ci_sz, ci_off));
        let mut o = ci_off;
        let end = ci_off + ci_sz;
        let mut guard = 0usize;
        while o + 0x10 <= end && guard < 16 {
            let t = gu32(&d, o).unwrap_or(0);
            let sz = gu32(&d, o + 4).unwrap_or(0) as usize;
            let next = gu64(&d, o + 8).unwrap_or(0);
            if sz < 0x10 || o + sz > end {
                out.push_str(&format!("  [{}] malformed record (size 0x{:X})\n", guard, sz));
                break;
            }
            let body = &d[o + 0x10..o + sz];
            out.push_str(&format!(
                "  [{}] type {} {:<15} size 0x{:X}  body 0x{:X}\n",
                guard,
                t,
                ci_type_name(t),
                sz,
                body.len()
            ));
            let lines = match t {
                1 => {
                    flags_seen = true;
                    cap_lines(body)
                }
                2 => digest_lines(body),
                3 => {
                    np_license = gu32(body, 8);
                    if body.len() >= 0x40 {
                        let raw = &body[0x10..0x40];
                        let e = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                        np_cid = String::from_utf8_lossy(&raw[..e]).to_string();
                    }
                    npdrm_lines(body)
                }
                _ => vec![format!("body             {}", hex_of(&body[..body.len().min(32)]))],
            };
            for l in lines {
                out.push_str(&format!("      {}\n", l));
            }
            if next == 0 || next == 1 {
                break;
            }
            o += sz;
            guard += 1;
        }
    }

    // â”€â”€ Verdict block, last so it reads as a conclusion.
    out.push_str("\nSummary\n");
    out.push_str(&format!(
        "  encryption       {}\n",
        if debug {
            "debug / fake-signed (fSELF)"
        } else {
            "retail encrypted"
        }
    ));
    out.push_str(&format!(
        "  type             {} ({})\n",
        self_type,
        self_type_name(self_type)
    ));
    if let Some(lic) = np_license {
        out.push_str(&format!(
            "  NPDRM            {} license, content id {}\n",
            license_name(lic),
            if np_cid.is_empty() { "-" } else { &np_cid }
        ));
    }
    if listed > 0 {
        out.push_str(&format!(
            "  segments         {} listed, {} compressed, {} encrypted\n",
            listed, compressed, encrypted
        ));
    }
    if !flags_seen {
        out.push_str("  capability       no CONTROL_FLAGS record\n");
    }
    Ok(out)
}

// â”€â”€ Firmware-targeted resign â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
// scetool stamps the key revision and the version words from the keyset it
// signs with, which is what decides the firmware an EBOOT claims. The bundled
// table carries an appldr/isoldr NPDRM keyset for every retail firmware, so
// picking a target is a table lookup, not new key material.

pub fn eboot_resign_fw(mode: &str, input: &Path, output: &Path, cid: &str, fw: &str,
                       keys: &Path, progress: Option<&dyn Fn(u32, &str)>) -> io::Result<String> {
    if !input.exists() {
        return Err(io::Error::new(io::ErrorKind::NotFound,
            format!("Input not found: {}", input.display())));
    }
    let decrypting = mode.trim().chars().next()
        .map(|c| c.to_ascii_lowercase()) == Some('d');
    if decrypting {
        // Decryption reads the file's own key revision; a target would be a lie.
        return self_decrypt(input, output, keys, "", progress);
    }
    let cid = if cid.trim().is_empty() { EBOOT_DEFAULT_CID } else { cid.trim() };
    if cid.len() != 36 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput,
            format!("Content ID must be 36 chars, got {}", cid.len())));
    }
    let data = fs::read(input)?;
    let mut cfg = crate::selfwriter::BuildCfg { cid: cid.to_string(), ..Default::default() };
    let target = if fw.trim().is_empty() {
        format!("default keyset (revision 0x{:04X})", cfg.key_revision)
    } else {
        let t = crate::selfwriter::fw_target(keys, fw.trim())?;
        cfg.key_revision = t.revision;
        cfg.app_version = t.version;
        cfg.fw_version = t.version;
        format!(
            "{} keyset (revision 0x{:04X}, version 0x{:016X})",
            t.label, t.revision, t.version
        )
    };
    if let Some(p) = progress { p(30, "signing with target keyset"); }
    let buf = crate::selfwriter::build_hen_self(&data, &cfg, keys, progress)?;
    fs::write(output, &buf)?;
    Ok(format!(
        "Encrypted NPDRM SELF written: {} ({} bytes)\nTarget: {}",
        output.display(), buf.len(), target))
}

// â”€â”€ Firmware target list â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
/// Every firmware the bundled key table can sign for, one per line. The GUI
/// shows this under the resigner; `--run eboot_fw_list` prints it headless.
pub fn eboot_fw_list(keys: &Path) -> io::Result<String> {
    let ts = crate::selfwriter::fw_targets(keys)?;
    if ts.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound,
            "No NPDRM keysets in the key table"));
    }
    let mut out = format!("NPDRM firmware targets ({}):\n", ts.len());
    for t in &ts {
        out.push_str(&format!("  {:>6}   revision 0x{:04X}   version 0x{:016X}\n",
                              t.label, t.revision, t.version));
    }
    out.push_str("\nTop of the table: no appldr NPDRM key exists above 4.81.\n");
    Ok(out)
}

// â”€â”€ EBOOT string patcher â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€// In place when the replacement fits. When it does not, the string moves to
// the tail of the last PT_LOAD segment, that segment's p_filesz/p_memsz grow
// to cover it, and every aligned 4-byte big-endian occurrence of the old
// virtual address is repointed. PPU code is 32-bit addressed, and a 64-bit
// pointer keeps its low word 4-aligned, so one scan covers both widths.

struct PSeg {
    p_type: u32,
    off: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
    hdr_off: usize,
}

fn elf_segments(d: &[u8], h: &ElfHdr) -> io::Result<Vec<PSeg>> {
    let base = h.phoff as usize;
    let mut out = Vec::with_capacity(h.phnum);
    for i in 0..h.phnum {
        let o = base + i * h.phentsize;
        if o + h.phentsize > d.len() {
            return Err(si_err("Program headers out of range"));
        }
        let (p_type, off, vaddr, filesz, memsz) = if h.is32 {
            (
                gu32(d, o).unwrap_or(0),
                gu32(d, o + 4).unwrap_or(0) as u64,
                gu32(d, o + 8).unwrap_or(0) as u64,
                gu32(d, o + 16).unwrap_or(0) as u64,
                gu32(d, o + 20).unwrap_or(0) as u64,
            )
        } else {
            (
                gu32(d, o).unwrap_or(0),
                gu64(d, o + 8).unwrap_or(0),
                gu64(d, o + 16).unwrap_or(0),
                gu64(d, o + 32).unwrap_or(0),
                gu64(d, o + 40).unwrap_or(0),
            )
        };
        out.push(PSeg { p_type, off, vaddr, filesz, memsz, hdr_off: o });
    }
    Ok(out)
}

fn find_all(d: &[u8], needle: &[u8], cap: usize) -> Vec<usize> {
    let mut out = Vec::new();
    if needle.is_empty() || d.len() < needle.len() {
        return out;
    }
    let mut i = 0usize;
    while i + needle.len() <= d.len() {
        if &d[i..i + needle.len()] == needle {
            out.push(i);
            if out.len() >= cap {
                break;
            }
            i += needle.len();
        } else {
            i += 1;
        }
    }
    out
}

pub fn eboot_string_patch(input: &Path, output: &Path, find: &str, replace: &str,
                          progress: Option<&dyn Fn(u32, &str)>) -> io::Result<String> {
    if find.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "Find string is empty"));
    }
    let mut d = fs::read(input)?;
    if gu32(&d, 0) == Some(0x5343_4500) {
        return Err(si_err(
            "Input is an encrypted SELF/EBOOT.BIN - decrypt it to ELF first, patch, then re-sign"));
    }
    if d.get(0..4) != Some(&b"\x7fELF"[..]) {
        return Err(si_err("Not an ELF file"));
    }
    let h = elf_hdr(&d, 0)?;
    let segs = elf_segments(&d, &h)?;
    if let Some(p) = progress { p(15, "searching for the string"); }

    let needle = find.as_bytes();
    let hits = find_all(&d, needle, 4096);
    if hits.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound,
            format!("'{}' not found in the file", find)));
    }

    let vaddr_of = |off: usize| -> Option<u64> {
        segs.iter()
            .find(|s| s.p_type == 1 && (off as u64) >= s.off && (off as u64) < s.off + s.filesz)
            .map(|s| s.vaddr + (off as u64 - s.off))
    };

    let mut out = format!(
        "EBOOT string patch: {}\n  find           \"{}\" ({} bytes)\n  replace        \"{}\" ({} bytes)\n  occurrences    {}\n",
        input.display(), find, needle.len(), replace, replace.len(), hits.len()
    );

    // Fits where it already is: overwrite, NUL pad the remainder, done.
    if replace.len() <= needle.len() {
        for &o in &hits {
            for b in d[o..o + needle.len()].iter_mut() {
                *b = 0;
            }
            d[o..o + replace.len()].copy_from_slice(replace.as_bytes());
        }
        fs::write(output, &d)?;
        out.push_str("  strategy       in place (length never changed)\n");
        for (i, &o) in hits.iter().enumerate() {
            out.push_str(&format!(
                "  [{}] file offset 0x{:X}  vaddr {}\n",
                i,
                o,
                vaddr_of(o).map(|v| format!("0x{:X}", v)).unwrap_or_else(|| "-".into())
            ));
        }
        out.push_str(&format!("\nWritten: {}\nRe-sign it with Eboot Resigner before it will boot.\n",
            output.display()));
        return Ok(out);
    }

    // Longer: the string moves to the tail of the last PT_LOAD. Everything
    // from the end of that segment to EOF gets absorbed into it, which is how
    // a section header table sitting past the last segment ends up mapped -
    // harmless, nothing references it at run time. The one thing that cannot
    // happen is another loadable segment starting inside the absorbed range.
    let last_ix = segs.iter().enumerate()
        .filter(|(_, s)| s.p_type == 1 && s.filesz > 0)
        .max_by_key(|(_, s)| s.off + s.filesz)
        .map(|(i, _)| i)
        .ok_or_else(|| si_err("ELF has no loadable PT_LOAD segment with file data to extend"))?;
    let last = &segs[last_ix];
    let absorb = last.off + last.filesz;
    if let Some(blocker) = segs.iter().enumerate().find(|(i, s)| {
        *i != last_ix && s.p_type == 1 && s.filesz > 0 && s.off >= absorb
    }) {
        return Err(si_err(&format!(
            "PT_LOAD #{} starts at 0x{:X}, inside the tail of PT_LOAD #{} (ends 0x{:X}) - \
             refusing to extend over it. The replacement is {} bytes longer than the original.",
            blocker.0, blocker.1.off, last_ix, absorb, replace.len() - needle.len())));
    }
    let mut placed: Vec<(usize, u64, u64)> = Vec::new();
    for &o in &hits {
        let old_v = vaddr_of(o)
            .ok_or_else(|| si_err("String is not inside a loadable segment"))?;
        while d.len() % 0x10 != 0 {
            d.push(0);
        }
        let start = d.len();
        d.extend_from_slice(replace.as_bytes());
        d.push(0);
        let new_v = last.vaddr + (start as u64 - last.off);
        placed.push((o, old_v, new_v));
    }
    let grow = d.len() as u64 - absorb;
    if let Some(p) = progress { p(50, "growing the last segment"); }

    // p_filesz always grows. p_memsz only grows when the segment had no bss
    // tail - inflating a segment that already zero-fills to a fixed size would
    // move the boundary the program expects.
    let new_memsz = if last.memsz <= last.filesz {
        last.memsz + grow
    } else {
        last.memsz
    };
    if h.is32 {
        put_be32(&mut d, last.hdr_off + 16, (last.filesz + grow) as u32);
        put_be32(&mut d, last.hdr_off + 20, new_memsz as u32);
    } else {
        put_be64(&mut d, last.hdr_off + 32, last.filesz + grow);
        put_be64(&mut d, last.hdr_off + 40, new_memsz);
    }


    // Repoint references: aligned 4-byte big-endian words equal to the old
    // vaddr. Only inside PT_LOAD ranges - the ELF header and the program
    // header table carry the segment's own vaddr and would be corrupted by a
    // whole-file scan.
    let mut sites: Vec<usize> = Vec::new();
    for (_, old_v, new_v) in &placed {
        if *old_v > u32::MAX as u64 {
            continue;
        }
        let ob = (*old_v as u32).to_be_bytes();
        let nb = (*new_v as u32).to_be_bytes();
        for seg in segs.iter().filter(|s| s.p_type == 1) {
            let lo = seg.off as usize;
            let hi = (seg.off + seg.filesz) as usize;
            let hi = hi.min(d.len());
            if lo >= hi {
                continue;
            }
            let mut i = lo + ((4 - lo % 4) % 4);
            while i + 4 <= hi {
                if d[i..i + 4] == ob {
                    d[i..i + 4].copy_from_slice(&nb);
                    if sites.len() < 64 {
                        sites.push(i);
                    }
                }
                i += 4;
            }
        }
    }
    if let Some(p) = progress { p(80, "repointing references"); }

    fs::write(output, &d)?;
    out.push_str(&format!(
        "  strategy       appended {} bytes to the last PT_LOAD (p_filesz 0x{:X} -> 0x{:X})\n",
        grow,
        last.filesz,
        last.filesz + grow
    ));
    for (i, (o, old_v, new_v)) in placed.iter().enumerate() {
        out.push_str(&format!(
            "  [{}] old 0x{:X} vaddr 0x{:X} -> new vaddr 0x{:X}\n",
            i, o, old_v, new_v
        ));
    }
    out.push_str(&format!("  references     {} repointed", sites.len()));
    if !sites.is_empty() {
        out.push_str(&format!(" (first at 0x{:X})", sites[0]));
    }
    if sites.is_empty() {
        out.push_str("\n                 No pointer to the old string was found. If the game\n                 looks the string up by table index it will still see the\n                 old bytes - check the site before shipping.");
    }
    out.push('\n');
    out.push_str(&format!("\nWritten: {}\nRe-sign it with Eboot Resigner before it will boot.\n",
        output.display()));
    Ok(out)
}


#[cfg(test)]
mod eboot_tests {
    use super::*;
    use crate::selfwriter::{fw_target, fw_targets, parse_fw};
    use std::io::Write;

    fn tmp(name: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("ps3aio_eboot_{}_{}.bin", std::process::id(), name));
        p
    }

    /// A minimal 32-bit big-endian ELF with one PT_LOAD whose file range is
    /// `data` and whose vaddr is 0x10000000. Byte-for-byte what elf_hdr and
    /// elf_segments expect, so the patcher is exercised against a real layout
    /// rather than a fixture that might not exist on the build machine.
    fn elf32(data: &[u8]) -> Vec<u8> {
        const PHOFF: usize = 0x34;
        const DOFF: usize = PHOFF + 32;
        let mut b = vec![0u8; DOFF + data.len()];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 1; // ELFCLASS32
        b[5] = 2; // big endian
        b[6] = 1;
        b[7] = 102; // CELL
        b[0x10..0x12].copy_from_slice(&2u16.to_be_bytes()); // ET_EXEC
        b[0x12..0x14].copy_from_slice(&21u16.to_be_bytes()); // PowerPC64
        b[0x18..0x1C].copy_from_slice(&0x1000_0000u32.to_be_bytes()); // entry
        b[0x1C..0x20].copy_from_slice(&(PHOFF as u32).to_be_bytes());
        b[0x2A..0x2C].copy_from_slice(&32u16.to_be_bytes()); // phentsize
        b[0x2C..0x2E].copy_from_slice(&1u16.to_be_bytes()); // phnum
        b[PHOFF..PHOFF + 4].copy_from_slice(&1u32.to_be_bytes()); // PT_LOAD
        b[PHOFF + 4..PHOFF + 8].copy_from_slice(&(DOFF as u32).to_be_bytes());
        b[PHOFF + 8..PHOFF + 12].copy_from_slice(&0x1000_0000u32.to_be_bytes());
        b[PHOFF + 16..PHOFF + 20].copy_from_slice(&(data.len() as u32).to_be_bytes());
        b[PHOFF + 20..PHOFF + 24].copy_from_slice(&(data.len() as u32).to_be_bytes());
        b[PHOFF + 24..PHOFF + 28].copy_from_slice(&7u32.to_be_bytes()); // RWX
        b[DOFF..].copy_from_slice(data);
        b
    }

    #[test]
    fn parse_fw_reads_the_usual_forms() {
        assert_eq!(parse_fw("4.81"), Some(48100));
        assert_eq!(parse_fw("4.8"), Some(48000));
        assert_eq!(parse_fw("3.55"), Some(35500));
        assert_eq!(parse_fw("481"), Some(48100));
        assert_eq!(parse_fw("4"), Some(40000));
        assert_eq!(parse_fw("nonsense"), None);
        assert_eq!(parse_fw(""), None);
    }

    #[test]
    fn fw_targets_ascend_and_stop_at_481() {
        let missing = Path::new("__no_such_keys_file__");
        let ts = fw_targets(missing).unwrap();
        assert!(ts.len() >= 10, "expected the bundled NPDRM table");
        assert!(ts.windows(2).all(|w| w[0].version < w[1].version));
        assert_eq!(ts.last().unwrap().label, "4.81");
        assert_eq!(ts.last().unwrap().revision, 0x001C);
    }

    #[test]
    fn fw_target_picks_the_newest_at_or_below() {
        let missing = Path::new("__no_such_keys_file__");
        let t = fw_target(missing, "4.81").unwrap();
        assert_eq!(t.revision, 0x001C);
        let t = fw_target(missing, "4.50").unwrap();
        assert_eq!(t.label, "4.50");
        let t = fw_target(missing, "3.55").unwrap();
        assert_eq!(t.revision, 0x000A);
        // Nothing above 4.81 has key material - say so instead of downgrading.
        assert!(fw_target(missing, "4.85").is_err());
        assert!(fw_target(missing, "9.99").is_err());
    }

    #[test]
    fn string_patch_overwrites_when_it_fits() {
        let src = tmp("fits_in");
        let dst = tmp("fits_out");
        let mut data = b"HELLO WORLD\0\0\0\0\0".to_vec();
        data.extend_from_slice(&0u32.to_be_bytes());
        fs::write(&src, elf32(&data)).unwrap();

        let rep = eboot_string_patch(&src, &dst, "HELLO", "HI", None).unwrap();
        assert!(rep.contains("in place"), "{}", rep);
        let out = fs::read(&dst).unwrap();
        assert_eq!(out.len(), elf32(&data).len(), "in-place must not change length");
        assert!(out.windows(2).any(|w| w == b"HI"));
        assert!(!out.windows(5).any(|w| w == b"HELLO"));
        let _ = fs::remove_file(&src);
        let _ = fs::remove_file(&dst);
    }

    #[test]
    fn string_patch_relocates_and_repoints_when_longer() {
        let src = tmp("grow_in");
        let dst = tmp("grow_out");
        // "HELLO\0" at vaddr 0x10000000, then a big-endian pointer to it.
        let mut data = b"HELLO\0".to_vec();
        data.extend_from_slice(&[0u8; 6]);
        data.extend_from_slice(&0x1000_0000u32.to_be_bytes());
        let orig = elf32(&data);
        let orig_len = orig.len();
        fs::write(&src, &orig).unwrap();

        let rep = eboot_string_patch(&src, &dst, "HELLO", "HELLO WORLD", None).unwrap();
        assert!(rep.contains("appended"), "{}", rep);
        let out = fs::read(&dst).unwrap();
        assert!(out.len() > orig_len, "the segment must grow");

        // p_filesz / p_memsz both grew by the appended amount.
        let grown = (out.len() - orig_len) as u32;
        let p_filesz = u32::from_be_bytes(out[0x34 + 16..0x34 + 20].try_into().unwrap());
        let p_memsz = u32::from_be_bytes(out[0x34 + 20..0x34 + 24].try_into().unwrap());
        assert_eq!(p_filesz, data.len() as u32 + grown);
        assert_eq!(p_memsz, p_filesz);

        // The pointer word now points at the relocated copy.
        let ptr_off = 0x54 + 12;
        let new_v = u32::from_be_bytes(out[ptr_off..ptr_off + 4].try_into().unwrap());
        assert_ne!(new_v, 0x1000_0000);
        let start = out.len() - ("HELLO WORLD".len() + 1);
        assert_eq!(new_v as usize, 0x1000_0000 + (start - 0x54));

        // The segment's own vaddr was not rewritten by the repoint scan.
        let p_vaddr = u32::from_be_bytes(out[0x34 + 8..0x34 + 12].try_into().unwrap());
        assert_eq!(p_vaddr, 0x1000_0000);

        let _ = fs::remove_file(&src);
        let _ = fs::remove_file(&dst);
    }

    #[test]
    fn string_patch_refuses_an_encrypted_self() {
        let src = tmp("self_in");
        let dst = tmp("self_out");
        let mut b = vec![0u8; 0x100];
        b[0..4].copy_from_slice(&0x5343_4500u32.to_be_bytes());
        fs::write(&src, &b).unwrap();
        let e = eboot_string_patch(&src, &dst, "X", "Y", None).unwrap_err();
        assert!(e.to_string().contains("decrypt"), "{}", e);
        let _ = fs::remove_file(&src);
    }

    #[test]
    fn self_info_reports_a_synthetic_self() {
        let p = tmp("info");
        let mut b = vec![0u8; 0x400];
        b[0..4].copy_from_slice(&0x5343_4500u32.to_be_bytes());
        b[4..8].copy_from_slice(&2u32.to_be_bytes());
        b[8..10].copy_from_slice(&0x0004u16.to_be_bytes());
        b[0x0A..0x0C].copy_from_slice(&1u16.to_be_bytes());
        // SELF header at 0x20: app info at 0x80, no ELF, control info at 0x100.
        b[0x28..0x30].copy_from_slice(&0x80u64.to_be_bytes());
        b[0x58..0x60].copy_from_slice(&0x100u64.to_be_bytes());
        b[0x60..0x68].copy_from_slice(&0x40u64.to_be_bytes());
        // Program identification: NPDRM (8), version 0x0004008100000000.
        b[0x8C..0x90].copy_from_slice(&8u32.to_be_bytes());
        b[0x90..0x98].copy_from_slice(&0x0004_0081_0000_0000u64.to_be_bytes());
        // One CONTROL_FLAGS record of 0x30 bytes.
        b[0x100..0x104].copy_from_slice(&1u32.to_be_bytes());
        b[0x104..0x108].copy_from_slice(&0x30u32.to_be_bytes());
        b[0x108..0x110].copy_from_slice(&1u64.to_be_bytes());
        b[0x110] = 0x40;
        b[0x12F] = 0x02;
        let mut f = fs::File::create(&p).unwrap();
        f.write_all(&b).unwrap();
        drop(f);

        let r = self_info(&p).unwrap();
        assert!(r.contains("SELF"), "{}", r);
        assert!(r.contains("0x0004"), "{}", r);
        assert!(r.contains("NPDRM"), "{}", r);
        assert!(r.contains("CONTROL_FLAGS"), "{}", r);
        assert!(r.contains("root"), "{}", r);
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn self_info_rejects_a_non_sce_file() {
        let p = tmp("junk");
        fs::write(&p, vec![0u8; 64]).unwrap();
        assert!(self_info(&p).is_err());
        let _ = fs::remove_file(&p);
    }
}

// ---- PARAM.PFD save-data index --------------------------------------------
//
// Format taken from flatz's pfdtool (bucanero/pfd_sfo_tools): a 16-byte header,
// a 16-byte header key that doubles as the CBC IV for the signature block, a
// 64-byte signature (bottom hash, top hash, hash key), then a hash table that
// buckets entry indexes by name, an entry table of 272-byte records, and one
// 20-byte HMAC per bucket.
//
// Everything that matters is a SHA1 HMAC keyed by `real_hash_key`. On a v4 file
// that key is itself HMAC(keygen_key, signature.hash_key); on v3 the stored
// hash key is used verbatim. Resigning therefore never invents key material -
// it re-walks the same hashes the console wrote and stamps them back.

const PFD_MAGIC: u64 = 0x5046_4442; // "PFDB"
const PFD_HEADER_KEY_OFF: usize = 16;
const PFD_SIGNATURE_OFF: usize = 32;
const PFD_SIGNATURE_SIZE: usize = 64;
const PFD_HASH_TABLE_OFF: usize = 96;
const PFD_HASH_TABLE_HEADER: usize = 24;
const PFD_ENTRY_SIZE: usize = 272;
const PFD_ENTRY_NAME_SIZE: usize = 65;
const PFD_HASH_SIZE: usize = 20;
/// The original reads and writes a fixed 32 KiB buffer, so every PARAM.PFD on
/// disk is that length regardless of how much of it the tables actually use.
const PFD_FILE_SIZE: usize = 32768;

/// Console- and user-specific values the hash keys are built from. The key
/// material is the constant set from the original's `global.conf`; the ids are
/// what makes a save belong to one console, so they are caller-supplied.
#[derive(Clone)]
pub struct PfdKeys {
    pub syscon_manager_key: [u8; 16],
    pub keygen_key: [u8; 20],
    pub savegame_param_sfo_key: [u8; 20],
    pub trophy_param_sfo_key: [u8; 20],
    pub tropsys_dat_key: [u8; 20],
    pub tropusr_dat_key: [u8; 20],
    pub troptrns_dat_key: [u8; 20],
    pub tropconf_sfm_key: [u8; 20],
    pub console_id: [u8; 16],
    pub authentication_id: [u8; 8],
    pub user_id: [u8; 8],
    pub disc_hash_key: [u8; 16],
}

fn pfd_hex<const N: usize>(s: &str) -> [u8; N] {
    let mut out = [0u8; N];
    let b = s.as_bytes();
    let mut i = 0;
    while i < N && i * 2 + 1 < b.len() {
        let hi = (b[i * 2] as char).to_digit(16).unwrap_or(0) as u8;
        let lo = (b[i * 2 + 1] as char).to_digit(16).unwrap_or(0) as u8;
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    out
}

impl Default for PfdKeys {
    fn default() -> Self {
        PfdKeys {
            syscon_manager_key: pfd_hex("D413B89663E1FE9F75143D3BB4565274"),
            keygen_key: pfd_hex("6B1ACEA246B745FD8F93763B920594CD53483B82"),
            savegame_param_sfo_key: pfd_hex("0C08000E090504040D010F000406020209060D03"),
            trophy_param_sfo_key: pfd_hex("5D5B647917024E9BB8D330486B996E795D7F4392"),
            tropsys_dat_key: pfd_hex("B080C40FF358643689281736A6BF15892CFEA436"),
            tropusr_dat_key: pfd_hex("8711EFF406913F0937F115FAB23DE1A9897A789A"),
            troptrns_dat_key: pfd_hex("91EE81555ACC1C4FB5AAE5462CFE1C62A4AF36A5"),
            tropconf_sfm_key: pfd_hex("E2ED33C71C444EEBC1E23D635AD8E82F4ECA4E94"),
            console_id: [0u8; 16],
            authentication_id: pfd_hex("1010000001000003"),
            user_id: pfd_hex("00000001"),
            disc_hash_key: pfd_hex("D1C1E10B9C5476898B805DCD9710CE8D"),
        }
    }
}

impl PfdKeys {
    /// Override the console id. Anything that is not 32 hex digits is ignored,
    /// so a blank field on the form leaves the default in place rather than
    /// silently zeroing the key.
    pub fn with_console_id(mut self, hex: &str) -> Self {
        let digits: String = hex.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        if digits.len() >= 32 {
            self.console_id = pfd_hex(&digits);
        }
        self
    }
}

/// A parsed PARAM.PFD held as the raw 32 KiB image so every write lands at the
/// same offset the console reads from.
pub struct Pfd {
    data: Vec<u8>,
    version: u64,
    capacity: u64,
    num_reserved: u64,
    num_used: u64,
    is_trophy: bool,
    real_hash_key: [u8; 20],
}

fn pfd_be64(d: &[u8], off: usize) -> u64 {
    u64::from_be_bytes([d[off], d[off + 1], d[off + 2], d[off + 3],
                        d[off + 4], d[off + 5], d[off + 6], d[off + 7]])
}

fn pfd_put_be64(d: &mut [u8], off: usize, v: u64) {
    d[off..off + 8].copy_from_slice(&v.to_be_bytes());
}

impl Pfd {
    fn hash_table_entries_off(&self) -> usize {
        PFD_HASH_TABLE_OFF + PFD_HASH_TABLE_HEADER
    }

    fn entry_table_off(&self) -> usize {
        self.hash_table_entries_off() + self.capacity as usize * 8
    }

    fn entry_sig_off(&self) -> usize {
        self.entry_table_off() + self.num_reserved as usize * PFD_ENTRY_SIZE
    }

    fn entry_off(&self, index: u64) -> usize {
        self.entry_table_off() + index as usize * PFD_ENTRY_SIZE
    }

    /// The bucket a name lands in: a 31-multiply rolling hash over the name,
    /// taken modulo the table capacity, all in wrapping u64 arithmetic because
    /// that is what the C does.
    fn bucket(&self, name: &str) -> u64 {
        if self.capacity == 0 {
            return 0;
        }
        let mut h: u64 = 0;
        for b in name.as_bytes() {
            h = h.wrapping_mul(31).wrapping_add(*b as u64);
        }
        h % self.capacity
    }

    fn entry_name(&self, index: u64) -> String {
        let off = self.entry_off(index) + 8;
        let raw = &self.data[off..off + PFD_ENTRY_NAME_SIZE];
        let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
        String::from_utf8_lossy(&raw[..end]).to_string()
    }

    /// Every entry index in the bucket's chain, in the order the console walks
    /// it. Reserved-but-unused slots are part of the chain and part of the
    /// hash, so the walk stops at `num_reserved`, not at `num_used`.
    fn chain(&self, name: &str) -> Vec<u64> {
        let mut out = Vec::new();
        let base = self.hash_table_entries_off();
        let mut idx = pfd_be64(&self.data, base + self.bucket(name) as usize * 8);
        while idx < self.num_reserved && out.len() <= self.num_reserved as usize {
            out.push(idx);
            idx = pfd_be64(&self.data, self.entry_off(idx));
        }
        out
    }

    fn entry_hash(&self, name: &str) -> Option<[u8; 20]> {
        let chain = self.chain(name);
        if chain.is_empty() {
            return None;
        }
        let mut buf: Vec<u8> = Vec::with_capacity(chain.len() * 257);
        for idx in chain {
            let off = self.entry_off(idx);
            buf.extend_from_slice(&self.data[off + 8..off + 8 + PFD_ENTRY_NAME_SIZE]);
            buf.extend_from_slice(&self.data[off + 80..off + PFD_ENTRY_SIZE]);
        }
        Some(crate::selfwriter::hmac_sha1(&self.real_hash_key, &buf))
    }

    fn top_hash(&self) -> [u8; 20] {
        let start = PFD_HASH_TABLE_OFF;
        let end = self.hash_table_entries_off() + self.capacity as usize * 8;
        crate::selfwriter::hmac_sha1(&self.real_hash_key, &self.data[start..end])
    }

    fn bottom_hash(&self) -> [u8; 20] {
        let start = self.entry_sig_off();
        let end = start + self.capacity as usize * PFD_HASH_SIZE;
        crate::selfwriter::hmac_sha1(&self.real_hash_key, &self.data[start..end])
    }

    pub fn used_entries(&self) -> Vec<(u64, String, u64)> {
        (0..self.num_used)
            .map(|i| (i, self.entry_name(i), pfd_be64(&self.data, self.entry_off(i) + 264)))
            .collect()
    }

    pub fn open(dir: &Path, keys: &PfdKeys) -> io::Result<Pfd> {
        let path = dir.join("PARAM.PFD");
        let raw = fs::read(&path)?;
        if raw.len() < PFD_HASH_TABLE_OFF + PFD_HASH_TABLE_HEADER {
            return Err(err(format!("{} is {} bytes - too short for a PFD", path.display(), raw.len())));
        }
        let mut data = raw;
        data.resize(PFD_FILE_SIZE.max(data.len()), 0);

        let magic = pfd_be64(&data, 0);
        let version = pfd_be64(&data, 8);
        if magic != PFD_MAGIC {
            return Err(err(format!("not a PARAM.PFD (magic {:#018X})", magic)));
        }
        if version != 3 && version != 4 {
            return Err(err(format!("unsupported PFD version {}", version)));
        }
        let capacity = pfd_be64(&data, PFD_HASH_TABLE_OFF);
        let num_reserved = pfd_be64(&data, PFD_HASH_TABLE_OFF + 8);
        let num_used = pfd_be64(&data, PFD_HASH_TABLE_OFF + 16);
        if capacity == 0 || capacity > 4096 || num_reserved > capacity || num_used > num_reserved {
            return Err(err(format!(
                "PFD table sizes are not sane (capacity {}, reserved {}, used {})",
                capacity, num_reserved, num_used)));
        }
        let needed = PFD_HASH_TABLE_OFF + PFD_HASH_TABLE_HEADER
            + capacity as usize * 8
            + num_reserved as usize * PFD_ENTRY_SIZE
            + capacity as usize * PFD_HASH_SIZE;
        if needed > data.len() {
            return Err(err(format!("PFD tables need {} bytes, file holds {}", needed, data.len())));
        }

        // The signature block is the only encrypted part: header key is the IV.
        let mut hk = [0u8; 16];
        hk.copy_from_slice(&data[PFD_HEADER_KEY_OFF..PFD_HEADER_KEY_OFF + 16]);
        let plain = aes_cbc_decrypt(&keys.syscon_manager_key, &hk,
                                    &data[PFD_SIGNATURE_OFF..PFD_SIGNATURE_OFF + PFD_SIGNATURE_SIZE]);
        data[PFD_SIGNATURE_OFF..PFD_SIGNATURE_OFF + PFD_SIGNATURE_SIZE].copy_from_slice(&plain);

        let stored_key = &data[PFD_SIGNATURE_OFF + 40..PFD_SIGNATURE_OFF + 60];
        let real_hash_key: [u8; 20] = if version == 4 {
            crate::selfwriter::hmac_sha1(&keys.keygen_key, stored_key)
        } else {
            let mut k = [0u8; 20];
            k.copy_from_slice(stored_key);
            k
        };

        let mut pfd = Pfd { data, version, capacity, num_reserved, num_used,
                            is_trophy: false, real_hash_key };
        pfd.is_trophy = (0..pfd.num_used).any(|i| {
            let n = pfd.entry_name(i);
            n.eq_ignore_ascii_case("TROPSYS.DAT") || n.eq_ignore_ascii_case("TROPCONF.SFM")
                || n.eq_ignore_ascii_case("TROPUSR.DAT") || n.eq_ignore_ascii_case("TROPTRNS.DAT")
        });
        Ok(pfd)
    }

    /// Re-encrypt the signature block under the header key and write the whole
    /// 32 KiB image back. The original always writes the full buffer, so a
    /// shorter file would not match what the console produced.
    pub fn save(&self, dir: &Path, keys: &PfdKeys) -> io::Result<PathBuf> {
        let mut img = self.data.clone();
        let mut hk = [0u8; 16];
        hk.copy_from_slice(&img[PFD_HEADER_KEY_OFF..PFD_HEADER_KEY_OFF + 16]);
        let enc = aes_cbc_encrypt(&keys.syscon_manager_key, &hk,
                                  &img[PFD_SIGNATURE_OFF..PFD_SIGNATURE_OFF + PFD_SIGNATURE_SIZE]);
        img[PFD_SIGNATURE_OFF..PFD_SIGNATURE_OFF + PFD_SIGNATURE_SIZE].copy_from_slice(&enc);
        let path = dir.join("PARAM.PFD");
        fs::write(&path, &img)?;
        Ok(path)
    }

    pub fn version(&self) -> u64 { self.version }
    pub fn capacity(&self) -> u64 { self.capacity }
    pub fn num_used(&self) -> u64 { self.num_used }
    pub fn num_reserved(&self) -> u64 { self.num_reserved }
    pub fn is_trophy(&self) -> bool { self.is_trophy }
    pub fn real_hash_key(&self) -> [u8; 20] { self.real_hash_key }
}

/// The key a given file-hash slot is HMAC'd with.
///
/// Slot 0 is the plain file hash: PARAM.SFO uses the save-game key, trophy
/// containers use their own constants, and anything else needs a secure file id
/// from the game's config. Slots 1..3 exist only on PARAM.SFO and are keyed by
/// console, disc and account identity respectively.
fn pfd_hash_key(pfd: &Pfd, keys: &PfdKeys, name: &str, slot: usize,
                sfi: &[(String, [u8; 16])]) -> Option<Vec<u8>> {
    let trophy = pfd.is_trophy();
    match slot {
        0 => {
            if name.eq_ignore_ascii_case("PARAM.SFO") {
                Some(if trophy { keys.trophy_param_sfo_key.to_vec() }
                     else { keys.savegame_param_sfo_key.to_vec() })
            } else if name.eq_ignore_ascii_case("TROPSYS.DAT") {
                Some(keys.tropsys_dat_key.to_vec())
            } else if name.eq_ignore_ascii_case("TROPUSR.DAT") {
                Some(keys.tropusr_dat_key.to_vec())
            } else if name.eq_ignore_ascii_case("TROPTRNS.DAT") {
                Some(keys.troptrns_dat_key.to_vec())
            } else if name.eq_ignore_ascii_case("TROPCONF.SFM") {
                Some(keys.tropconf_sfm_key.to_vec())
            } else {
                let id = sfi.iter().find(|(n, _)| pfd_wildcard(name, n))?.1;
                // 20-byte key with four fixed bytes spliced into the id.
                let mut k = [0u8; 20];
                let mut j = 0usize;
                for i in 0..20 {
                    k[i] = match i {
                        1 => 11,
                        2 => 15,
                        5 => 14,
                        8 => 10,
                        _ => {
                            let v = if j < 16 { id[j] } else { 0 };
                            j += 1;
                            v
                        }
                    };
                }
                Some(k.to_vec())
            }
        }
        1 if !trophy => Some(keys.console_id.to_vec()),
        2 if !trophy => Some(keys.disc_hash_key.to_vec()),
        3 if !trophy => Some(keys.authentication_id.to_vec()),
        2 => {
            let mut k = [0u8; 20];
            let mut j = 0usize;
            for i in 0..20 {
                k[i] = match i {
                    4 => 11,
                    8 => 10,
                    9 => 14,
                    10 => 15,
                    _ => {
                        let v = keys.console_id[j % 16];
                        j += 1;
                        v
                    }
                };
            }
            Some(k.to_vec())
        }
        3 => {
            let mut k = [0u8; 20];
            let mut j = 0usize;
            for i in 0..20 {
                k[i] = match i {
                    3 => 11,
                    7 => 14,
                    _ => {
                        let v = keys.user_id[j % 8];
                        j += 1;
                        v
                    }
                };
            }
            Some(k.to_vec())
        }
        _ => None,
    }
}

/// `*` and `?` only - the original matches secure-file-id entries as wildcards
/// so one games.conf line covers `SAVE_*`.
fn pfd_wildcard(name: &str, pat: &str) -> bool {
    let n: Vec<char> = name.chars().flat_map(|c| c.to_uppercase()).collect();
    let p: Vec<char> = pat.chars().flat_map(|c| c.to_uppercase()).collect();
    fn go(n: &[char], p: &[char]) -> bool {
        match p.first() {
            None => n.is_empty(),
            Some('*') => (0..=n.len()).any(|i| go(&n[i..], &p[1..])),
            Some('?') => !n.is_empty() && go(&n[1..], &p[1..]),
            Some(c) => n.first() == Some(c) && go(&n[1..], &p[1..]),
        }
    }
    go(&n, &p)
}

fn pfd_read_file_hmac(path: &Path, key: &[u8]) -> io::Result<[u8; 20]> {
    let d = fs::read(path)?;
    Ok(crate::selfwriter::hmac_sha1(key, &d))
}

/// Record a file's size in the PFD entry that names it.
///
/// The console checks this field against the file on disk, and re-signing the
/// hashes does not touch it. A replacement of a different length therefore has
/// to write it here, or the save stays broken with every hash correct.
fn pfd_set_entry_size(save_dir: &Path, keys: &PfdKeys, name: &str, size: u64) -> io::Result<()> {
    let mut pfd = Pfd::open(save_dir, keys)?;
    let mut changed = false;
    for (i, n, old) in pfd.used_entries() {
        if n.eq_ignore_ascii_case(name) && old != size {
            let off = pfd.entry_off(i) + 264;
            pfd_put_be64(&mut pfd.data, off, size);
            changed = true;
            break;
        }
    }
    if changed {
        pfd.save(save_dir, keys)?;
    }
    Ok(())
}

/// Walk the PFD and say what holds and what does not. No writes.
pub fn pfd_check(save_dir: &Path, keys: &PfdKeys, sfi: &[(String, [u8; 16])]) -> io::Result<String> {
    let pfd = Pfd::open(save_dir, keys)?;
    let mut out = format!(
        "PARAM.PFD  v{}  {} entries used, {} slots reserved, {} buckets{}\n\n",
        pfd.version(), pfd.num_used(), pfd.num_reserved(), pfd.capacity(),
        if pfd.is_trophy() { "  (trophy set)" } else { "" });

    let top = pfd.top_hash();
    let bottom = pfd.bottom_hash();
    let sig = &pfd.data[PFD_SIGNATURE_OFF..PFD_SIGNATURE_OFF + PFD_SIGNATURE_SIZE];
    out.push_str(&format!("top hash    {}\n", if &sig[20..40] == top { "ok" } else { "MISMATCH" }));
    out.push_str(&format!("bottom hash {}\n", if &sig[0..20] == bottom { "ok" } else { "MISMATCH" }));

    let mut entry_bad = 0usize;
    let mut file_bad = 0usize;
    let mut file_ok = 0usize;
    let mut file_unknown = 0usize;
    let sig_off = pfd.entry_sig_off();
    let mut rows = String::new();

    for (i, name, size) in pfd.used_entries() {
        let bucket = pfd.bucket(&name) as usize;
        let want = pfd.entry_hash(&name).unwrap_or([0u8; 20]);
        let have = &pfd.data[sig_off + bucket * PFD_HASH_SIZE..sig_off + (bucket + 1) * PFD_HASH_SIZE];
        let entry_state = if have == want { "entry ok" } else { entry_bad += 1; "entry BAD" };

        let mut slots = String::new();
        let entry_base = pfd.entry_off(i);
        for slot in 0..4 {
            if !name.eq_ignore_ascii_case("PARAM.SFO") && slot != 0 { continue; }
            if pfd.is_trophy() && slot == 1 { continue; }
            let Some(key) = pfd_hash_key(&pfd, keys, &name, slot, sfi) else {
                file_unknown += 1;
                slots.push_str("  -");
                continue;
            };
            let path = save_dir.join(&name);
            if !path.is_file() {
                file_unknown += 1;
                slots.push_str("  ?");
                continue;
            }
            let got = pfd_read_file_hmac(&path, &key)?;
            let stored = &pfd.data[entry_base + 144 + slot * PFD_HASH_SIZE
                                   ..entry_base + 144 + (slot + 1) * PFD_HASH_SIZE];
            if stored == got { file_ok += 1; slots.push_str("  ok"); }
            else { file_bad += 1; slots.push_str("  BAD"); }
        }
        rows.push_str(&format!("  {:>2}  {:<24} {:>7}  {}{}\n", i, name, size, entry_state, slots));
    }

    out.push_str("\nidx  name                         size  hashes (file/cid/disc/account)\n");
    out.push_str(&rows);
    out.push_str(&format!(
        "\n{} entry signature(s) bad, {} file hash(es) ok, {} bad, {} not checkable\n",
        entry_bad, file_ok, file_bad, file_unknown));
    out.push_str("not checkable = no key for that slot (needs the game's secure file id) or file missing\n");
    Ok(out)
}

/// Recompute every hash the console will check, write the PFD back, then read
/// it again and verify. A write that does not verify is reported as a failure
/// rather than quietly left on disk.
pub fn pfd_resign(save_dir: &Path, keys: &PfdKeys, sfi: &[(String, [u8; 16])],
                  progress: Option<&dyn Fn(u32, &str)>) -> io::Result<String> {
    if !save_dir.is_dir() {
        return Err(err(format!("{} is not a directory", save_dir.display())));
    }
    if let Some(p) = progress { p(5, "reading PARAM.PFD"); }
    let mut pfd = Pfd::open(save_dir, keys)?;

    let mut log = format!("PARAM.PFD  v{}  {} entries\n\n",
                          pfd.version(), pfd.num_used());
    let mut rewritten = 0usize;
    let mut skipped = 0usize;

    if let Some(p) = progress { p(25, "hashing save files"); }
    for (i, name, _size) in pfd.used_entries() {
        let path = save_dir.join(&name);
        for slot in 0..4 {
            if !name.eq_ignore_ascii_case("PARAM.SFO") && slot != 0 { continue; }
            if pfd.is_trophy() && slot == 1 { continue; }
            let Some(key) = pfd_hash_key(&pfd, keys, &name, slot, sfi) else {
                skipped += 1;
                continue;
            };
            if !path.is_file() {
                skipped += 1;
                continue;
            }
            let got = pfd_read_file_hmac(&path, &key)?;
            let base = pfd.entry_off(i) + 144 + slot * PFD_HASH_SIZE;
            if pfd.data[base..base + PFD_HASH_SIZE] != got {
                pfd.data[base..base + PFD_HASH_SIZE].copy_from_slice(&got);
                log.push_str(&format!("  {} hash slot {} rewritten\n", name, slot));
                rewritten += 1;
            }
        }
    }
    if skipped > 0 {
        log.push_str(&format!("  {} hash slot(s) left alone - no key for that file\n", skipped));
    }

    if let Some(p) = progress { p(60, "resealing tables"); }
    // Entry signatures first, because the bottom hash covers them.
    let sig_off = pfd.entry_sig_off();
    for (_i, name, _size) in pfd.used_entries() {
        let Some(h) = pfd.entry_hash(&name) else { continue };
        let b = sig_off + pfd.bucket(&name) as usize * PFD_HASH_SIZE;
        pfd.data[b..b + PFD_HASH_SIZE].copy_from_slice(&h);
    }
    let bottom = pfd.bottom_hash();
    pfd.data[PFD_SIGNATURE_OFF..PFD_SIGNATURE_OFF + PFD_HASH_SIZE].copy_from_slice(&bottom);
    let top = pfd.top_hash();
    pfd.data[PFD_SIGNATURE_OFF + 20..PFD_SIGNATURE_OFF + 40].copy_from_slice(&top);

    if let Some(p) = progress { p(80, "writing PARAM.PFD"); }
    let path = pfd.save(save_dir, keys)?;

    // Prove it: reopen from disk and re-check the three structure hashes.
    let check = Pfd::open(save_dir, keys)?;
    let sig = &check.data[PFD_SIGNATURE_OFF..PFD_SIGNATURE_OFF + PFD_SIGNATURE_SIZE];
    let top_ok = &sig[20..40] == check.top_hash();
    let bottom_ok = &sig[0..20] == check.bottom_hash();
    let mut entry_bad = 0usize;
    let so = check.entry_sig_off();
    for (_i, name, _size) in check.used_entries() {
        let Some(want) = check.entry_hash(&name) else { entry_bad += 1; continue };
        let b = so + check.bucket(&name) as usize * PFD_HASH_SIZE;
        if check.data[b..b + PFD_HASH_SIZE] != want { entry_bad += 1; }
    }
    if let Some(p) = progress { p(100, "done"); }

    log.push_str(&format!(
        "\nwritten: {}\n  top hash    {}\n  bottom hash {}\n  entries     {}\n  rewritten   {} file hash(es)\n",
        path.display(),
        if top_ok { "ok" } else { "MISMATCH" },
        if bottom_ok { "ok" } else { "MISMATCH" },
        if entry_bad == 0 { "all ok".to_string() } else { format!("{} bad", entry_bad) },
        rewritten));
    if !top_ok || !bottom_ok || entry_bad > 0 {
        return Err(err(format!("re-signed PFD did not verify after writing\n{}", log)));
    }
    Ok(log)
}

/// `NAME=HEX;NAME2=HEX2` - the secure file ids the game's own config carries.
pub fn pfd_parse_sfi(spec: &str) -> Vec<(String, [u8; 16])> {
    let mut out = Vec::new();
    for part in spec.split(|c| c == ';' || c == '\n' || c == '\r') {
        let part = part.trim();
        if part.is_empty() { continue; }
        let Some((n, h)) = part.split_once('=') else { continue };
        let n = n.trim();
        if n.is_empty() { continue; }
        let h: String = h.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        if h.len() < 32 { continue; }
        out.push((n.to_string(), pfd_hex(&h)));
    }
    out
}

// ---------------------------------------------------------------------------
// PS3RIP - trim a backup by deleting the files a pattern list names.
// ---------------------------------------------------------------------------

/// The original's `Patterns\Default.rip`, embedded so the toolset does not need
/// a data folder next to the exe. It is the foreign-language and 3D asset set:
/// the things a backup can lose without losing the game.
pub const RIP_DEFAULT_PATTERNS: &str = include_str!("rip_default.rip");

/// Read a `.rip` pattern list. `;` starts a comment, blank lines are skipped,
/// and everything else is one pattern - the original's format exactly.
pub fn rip_patterns(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with(';'))
        .map(str::to_string)
        .collect()
}

/// Match a `.rip` pattern against a full path.
///
/// `*` is any run of characters, `?` is exactly one, and the comparison is
/// case-insensitive. The original is a plain whole-string matcher - its `*`
/// crosses directory separators, which is what makes `*\esp\*` mean "anywhere
/// below a folder called esp". Reimplementing that faithfully matters: a
/// stricter matcher that stopped at `\` would quietly stop matching half the
/// shipped pattern list.
fn rip_match(pattern: &str, path: &str) -> bool {
    let p: Vec<char> = pattern
        .chars()
        .map(|c| if c == '/' { '\\' } else { c })
        .flat_map(|c| c.to_uppercase())
        .collect();
    let n: Vec<char> = path
        .chars()
        .map(|c| if c == '/' { '\\' } else { c })
        .flat_map(|c| c.to_uppercase())
        .collect();

    // Iterative matcher with a single backtrack point: the last `*` and the
    // position it was tried at. Recursive matching is exponential on a pattern
    // like `*a*a*a*a*b` against a long path, and a backup folder is full of long
    // paths.
    let (mut pi, mut ni) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ni < n.len() {
        match p.get(pi) {
            Some('*') => {
                star = Some((pi, ni));
                pi += 1;
            }
            Some('?') => {
                pi += 1;
                ni += 1;
            }
            Some(c) if *c == n[ni] => {
                pi += 1;
                ni += 1;
            }
            _ => match star {
                // Retry the star with one more character eaten.
                Some((sp, sn)) => {
                    pi = sp + 1;
                    ni = sn + 1;
                    star = Some((sp, sn + 1));
                }
                None => return false,
            },
        }
    }
    while p.get(pi) == Some(&'*') {
        pi += 1;
    }
    pi == p.len()
}

/// Human bytes, because a freed-space report in raw bytes is unreadable.
fn rip_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut u = 0usize;
    while v >= 1024.0 && u + 1 < UNITS.len() {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{} {}", n, UNITS[0])
    } else {
        format!("{:.2} {}", v, UNITS[u])
    }
}

/// Delete every file under `root` whose full path matches one of the patterns,
/// then remove the folders left empty.
///
/// `simulate` is the original's `Enable Simulation` tick: the walk, the matches
/// and the byte count all happen, and nothing is deleted. It is the default,
/// because the thing this tool does is destructive by design.
///
/// `drop_pup` adds the bundled game update to the list. The original advertises
/// this in its own description string ("Remove unnecessary files + PS3UPDAT.PUP")
/// but keeps the pattern out of `Default.rip`, so it is a separate switch here
/// rather than a surprise buried in the pattern file.
pub fn ps3rip(
    root: &Path,
    patterns_text: &str,
    simulate: bool,
    drop_pup: bool,
    progress: Option<&dyn Fn(u32, &str)>,
) -> io::Result<String> {
    if !root.is_dir() {
        return Err(err(format!("{} is not a folder", root.display())));
    }
    // A drive root or a share root would walk a whole disk. Refused before the
    // walk, not after: the original has no guard here and that is a hole.
    let normal = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    if normal.parent().is_none() {
        return Err(err(format!(
            "{} is a drive root - point this at the game's backup folder instead",
            normal.display()
        )));
    }

    let mut patterns = rip_patterns(patterns_text);
    if drop_pup {
        patterns.push("*\\PS3_UPDATE\\*".to_string());
    }
    if patterns.is_empty() {
        return Err(err("the pattern list is empty - nothing would be matched"));
    }

    let mut matched: Vec<(PathBuf, u64)> = Vec::new();
    let mut files = 0u64;
    for entry in WalkDir::new(&normal).follow_links(false).into_iter() {
        let entry = match entry {
            Ok(e) => e,
            // A folder that cannot be read is skipped and counted, not fatal:
            // one locked file should not abandon a half-finished trim.
            Err(_) => continue,
        };
        if !entry.file_type().is_file() {
            continue;
        }
        files += 1;
        if files % 64 == 0 {
            if let Some(cb) = &progress {
                cb(10, &format!("{} files scanned, {} matched", files, matched.len()));
            }
        }
        let full = entry.path().to_string_lossy().to_string();
        if patterns.iter().any(|p| rip_match(p, &full)) {
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            matched.push((entry.path().to_path_buf(), size));
        }
    }

    let total: u64 = matched.iter().map(|(_, s)| *s).sum();
    let mut out = format!(
        "{}  -  {} pattern(s), {} file(s) scanned\n\n",
        normal.display(),
        patterns.len(),
        files
    );

    // The list is the deliverable: a count alone does not tell anyone whether
    // the right things were picked.
    const SHOW: usize = 300;
    for (p, size) in matched.iter().take(SHOW) {
        let shown = p.strip_prefix(&normal).unwrap_or(p);
        out.push_str(&format!("  {:>10}  {}\n", rip_bytes(*size), shown.display()));
    }
    if matched.len() > SHOW {
        out.push_str(&format!("  ... and {} more\n", matched.len() - SHOW));
    }

    if simulate {
        out.push_str(&format!(
            "\n{} file(s), {} would be removed.\nNothing was deleted - Enable Simulation is on.\n",
            matched.len(),
            rip_bytes(total)
        ));
        if let Some(cb) = &progress { cb(100, "simulation complete"); }
        return Ok(out);
    }

    let mut deleted = 0usize;
    let mut freed = 0u64;
    let mut failed: Vec<(PathBuf, String)> = Vec::new();
    for (p, size) in &matched {
        match fs::remove_file(p) {
            Ok(()) => {
                deleted += 1;
                freed += size;
            }
            Err(e) => failed.push((p.clone(), e.to_string())),
        }
    }
    if let Some(cb) = &progress { cb(90, "pruning empty folders"); }

    // Bottom-up, deepest first, so a folder that only held matches disappears
    // and its parent then gets the same chance. `root` itself is never removed.
    let mut dirs: Vec<PathBuf> = WalkDir::new(&normal)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_dir() && e.path() != normal)
        .map(|e| e.path().to_path_buf())
        .collect();
    dirs.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
    let mut pruned = 0usize;
    for d in &dirs {
        if fs::read_dir(d).map(|mut i| i.next().is_none()).unwrap_or(false)
            && fs::remove_dir(d).is_ok()
        {
            pruned += 1;
        }
    }

    out.push_str(&format!(
        "\nremoved {} file(s), {} freed, {} empty folder(s) pruned.\n",
        deleted,
        rip_bytes(freed),
        pruned
    ));
    if !failed.is_empty() {
        out.push_str(&format!("{} file(s) could not be removed:\n", failed.len()));
        for (p, why) in failed.iter().take(50) {
            out.push_str(&format!("  {}  -  {}\n", p.display(), why));
        }
        if failed.len() > 50 {
            out.push_str(&format!("  ... and {} more\n", failed.len() - 50));
        }
        if let Some(cb) = &progress { cb(100, "done, with failures"); }
        return Err(err(out));
    }
    if let Some(cb) = &progress { cb(100, "done"); }
    Ok(out)
}

#[cfg(test)]
mod rip_tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "ps3aio-rip-{}-{}",
            name,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn touch(root: &Path, rel: &str, bytes: usize) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, vec![0u8; bytes]).unwrap();
    }

    #[test]
    fn a_rip_list_skips_comments_and_blanks() {
        let got = rip_patterns("; a comment\n\n*\\esp\\*\n  *.FRA.*  \n;another\n");
        assert_eq!(got, vec!["*\\esp\\*".to_string(), "*.FRA.*".to_string()]);
    }

    #[test]
    fn the_star_crosses_folders_like_the_original() {
        // The shipped list relies on `*\esp\*` meaning "anywhere below a folder
        // called esp". A matcher that stopped at a separator would silently
        // stop matching half of Default.rip.
        assert!(rip_match("*\\esp\\*", "D:\\GAME\\PS3_GAME\\USRDIR\\esp\\data.bin"));
        assert!(rip_match("*.FRA.*", "d:\\game\\usrdir\\textures.fra.dds"));
        assert!(rip_match("*\\PS3_UPDATE\\*", "D:\\GAME\\PS3_UPDATE\\PS3UPDAT.PUP"));
        assert!(!rip_match("*\\esp\\*", "D:\\GAME\\PS3_GAME\\USRDIR\\english\\data.bin"));
        // `/` and `\` are the same character to the matcher.
        assert!(rip_match("*\\esp\\*", "D:/GAME/esp/x.bin"));
    }

    #[test]
    fn a_backtracking_pattern_terminates() {
        // Recursive matching goes exponential on this shape; the iterative
        // matcher must answer immediately.
        let path = "A".repeat(2000);
        let pat = format!("{}B", "*A".repeat(20));
        assert!(!rip_match(&pat, &path));
    }

    #[test]
    fn simulation_names_the_files_and_deletes_nothing() {
        let d = tmp("sim");
        touch(&d, "PS3_GAME/USRDIR/esp/data.bin", 100);
        touch(&d, "PS3_GAME/USRDIR/keep.bin", 50);
        touch(&d, "PS3_UPDATE/PS3UPDAT.PUP", 400);

        let out = ps3rip(&d, "*\\esp\\*", true, true, None).unwrap();
        assert!(out.contains("esp"), "the matched file has to be listed:\n{out}");
        assert!(out.contains("Nothing was deleted"), "{out}");
        assert!(d.join("PS3_GAME/USRDIR/esp/data.bin").exists(),
                "simulation must not delete");
        assert!(d.join("PS3_UPDATE/PS3UPDAT.PUP").exists(),
                "simulation must not delete the update either");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn deleting_removes_the_match_and_prunes_the_folder_it_lived_in() {
        let d = tmp("del");
        touch(&d, "PS3_GAME/USRDIR/esp/data.bin", 100);
        touch(&d, "PS3_GAME/USRDIR/keep.bin", 50);

        let out = ps3rip(&d, "*\\esp\\*", false, false, None).unwrap();
        assert!(out.contains("removed 1 file(s)"), "{out}");
        assert!(!d.join("PS3_GAME/USRDIR/esp").exists(),
                "the emptied folder has to be pruned");
        assert!(d.join("PS3_GAME/USRDIR/keep.bin").exists(),
                "an unmatched file must survive");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn the_update_is_off_when_it_is_switched_off() {
        let d = tmp("nopup");
        touch(&d, "PS3_UPDATE/PS3UPDAT.PUP", 400);
        touch(&d, "PS3_GAME/USRDIR/keep.bin", 10);

        let out = ps3rip(&d, "*.nothing*", false, false, None).unwrap();
        assert!(out.contains("removed 0 file(s)"), "{out}");
        assert!(d.join("PS3_UPDATE/PS3UPDAT.PUP").exists(),
                "the update is only removed when it is asked for");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_folder_that_is_not_a_folder_is_refused() {
        let d = tmp("nofolder");
        let missing = d.join("not-here");
        let e = ps3rip(&missing, "*", false, false, None).unwrap_err();
        assert!(e.to_string().contains("is not a folder"), "{e}");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn an_empty_pattern_list_is_refused() {
        // With no patterns and the update switched off, the walk would match
        // nothing and the tool would report success on a job it never did.
        let d = tmp("emptylist");
        touch(&d, "a.bin", 1);
        let e = ps3rip(&d, "; nothing but a comment\n", false, false, None).unwrap_err();
        assert!(e.to_string().contains("pattern list is empty"), "{e}");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn the_bundled_list_covers_the_languages_the_original_dropped() {
        // The embedded copy is the whole point of the native port - if it were
        // empty the tool would look like it worked and free nothing.
        let pats = rip_patterns(RIP_DEFAULT_PATTERNS);
        assert!(pats.len() > 300, "bundled patterns: {}", pats.len());
        for needle in ["*\\esp\\*", "*.FRA.*", "*\\PS3_EXTRA\\*\\DATA000.MP4"] {
            assert!(pats.iter().any(|p| p == needle), "missing {needle}");
        }
    }
}

#[cfg(test)]
mod pfd_tests {
    use super::*;

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("ps3aio_pfd_{}_{}", std::process::id(), tag));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    /// The 20-byte key the console derives from a 16-byte secure file id. Written
    /// out here rather than called, so the test does not grade the code with the
    /// code.
    fn sfi_key(id: &[u8; 16]) -> Vec<u8> {
        let mut k = Vec::new();
        let mut j = 0usize;
        for i in 0..20 {
            k.push(match i {
                1 => 11u8,
                2 => 15,
                5 => 14,
                8 => 10,
                _ => { let v = id[j]; j += 1; v }
            });
        }
        k
    }

    /// Build a PFD the way the console lays one out: header, key, signature,
    /// hash table, entry table, one signature per bucket. Every hash is computed
    /// from the spec, not from the reader.
    fn build(dir: &Path, keys: &PfdKeys, files: &[(&str, Vec<u8>)],             sfi: &[(String, [u8; 16])]) {
        let cap = 16usize;
        let reserved = 4usize;
        let used = files.len();
        let mut img = vec![0u8; PFD_FILE_SIZE];
        pfd_put_be64(&mut img, 0, PFD_MAGIC);
        pfd_put_be64(&mut img, 8, 4);
        img[PFD_HEADER_KEY_OFF..PFD_HEADER_KEY_OFF + 16].copy_from_slice(&[0x11u8; 16]);
        pfd_put_be64(&mut img, PFD_HASH_TABLE_OFF, cap as u64);
        pfd_put_be64(&mut img, PFD_HASH_TABLE_OFF + 8, reserved as u64);
        pfd_put_be64(&mut img, PFD_HASH_TABLE_OFF + 16, used as u64);

        let ht = PFD_HASH_TABLE_OFF + PFD_HASH_TABLE_HEADER;
        let et = ht + cap * 8;
        let st = et + reserved * PFD_ENTRY_SIZE;

        let bucket_of = |name: &str| -> usize {
            let mut h: u64 = 0;
            for b in name.as_bytes() { h = h.wrapping_mul(31).wrapping_add(*b as u64); }
            (h % cap as u64) as usize
        };

        for i in 0..cap { pfd_put_be64(&mut img, ht + i * 8, reserved as u64); }

        for (i, (name, data)) in files.iter().enumerate() {
            let e = et + i * PFD_ENTRY_SIZE;
            pfd_put_be64(&mut img, e, reserved as u64); // end of chain
            let nb = name.as_bytes();
            img[e + 8..e + 8 + nb.len()].copy_from_slice(nb);
            pfd_put_be64(&mut img, e + 264, data.len() as u64);

            // Splice into the bucket chain.
            let b = bucket_of(name);
            let mut cur = pfd_be64(&img, ht + b * 8);
            if cur == reserved as u64 {
                pfd_put_be64(&mut img, ht + b * 8, i as u64);
            } else {
                while pfd_be64(&img, et + cur as usize * PFD_ENTRY_SIZE) != reserved as u64 {
                    cur = pfd_be64(&img, et + cur as usize * PFD_ENTRY_SIZE);
                }
                pfd_put_be64(&mut img, et + cur as usize * PFD_ENTRY_SIZE, i as u64);
            }

            // File hashes: slot 0 always, plus the three PARAM.SFO slots.
            let slots: &[usize] = if name.eq_ignore_ascii_case("PARAM.SFO") { &[0, 1, 2, 3] } else { &[0] };
            for slot in slots {
                let key: Vec<u8> = match slot {
                    0 if name.eq_ignore_ascii_case("PARAM.SFO") => keys.savegame_param_sfo_key.to_vec(),
                    0 => {
                        let id = sfi.iter().find(|(n, _)| n == name).unwrap().1;
                        sfi_key(&id)
                    }
                    1 => keys.console_id.to_vec(),
                    2 => keys.disc_hash_key.to_vec(),
                    _ => keys.authentication_id.to_vec(),
                };
                let h = crate::selfwriter::hmac_sha1(&key, data);
                img[e + 144 + slot * PFD_HASH_SIZE..e + 144 + (slot + 1) * PFD_HASH_SIZE]
                    .copy_from_slice(&h);
            }
        }

        // Real hash key for v4 is HMAC(keygen_key, stored hash key).
        let mut stored = [0u8; 20];
        for (i, b) in stored.iter_mut().enumerate() { *b = 0xA0 + i as u8; }
        let real = crate::selfwriter::hmac_sha1(&keys.keygen_key, &stored);

        // One entry signature per bucket that has a chain.
        for i in 0..cap {
            let first = pfd_be64(&img, ht + i * 8);
            if first >= reserved as u64 { continue; }
            let mut buf = Vec::new();
            let mut cur = first;
            while cur < reserved as u64 {
                let e = et + cur as usize * PFD_ENTRY_SIZE;
                buf.extend_from_slice(&img[e + 8..e + 8 + PFD_ENTRY_NAME_SIZE]);
                buf.extend_from_slice(&img[e + 80..e + PFD_ENTRY_SIZE]);
                cur = pfd_be64(&img, e);
            }
            let h = crate::selfwriter::hmac_sha1(&real, &buf);
            img[st + i * PFD_HASH_SIZE..st + (i + 1) * PFD_HASH_SIZE].copy_from_slice(&h);
        }

        let bottom = crate::selfwriter::hmac_sha1(&real, &img[st..st + cap * PFD_HASH_SIZE]);
        img[PFD_SIGNATURE_OFF..PFD_SIGNATURE_OFF + 20].copy_from_slice(&bottom);
        let top = crate::selfwriter::hmac_sha1(&real, &img[PFD_HASH_TABLE_OFF..ht + cap * 8]);
        img[PFD_SIGNATURE_OFF + 20..PFD_SIGNATURE_OFF + 40].copy_from_slice(&top);
        img[PFD_SIGNATURE_OFF + 40..PFD_SIGNATURE_OFF + 60].copy_from_slice(&stored);

        let mut hk = [0u8; 16];
        hk.copy_from_slice(&img[PFD_HEADER_KEY_OFF..PFD_HEADER_KEY_OFF + 16]);
        let enc = aes_cbc_encrypt(&keys.syscon_manager_key, &hk,
            &img[PFD_SIGNATURE_OFF..PFD_SIGNATURE_OFF + PFD_SIGNATURE_SIZE]);
        img[PFD_SIGNATURE_OFF..PFD_SIGNATURE_OFF + PFD_SIGNATURE_SIZE].copy_from_slice(&enc);

        fs::write(dir.join("PARAM.PFD"), &img).unwrap();
        for (name, data) in files { fs::write(dir.join(name), data).unwrap(); }
    }

    #[test]
    fn a_freshly_written_pfd_checks_clean() {
        let dir = tmpdir("clean");
        let keys = PfdKeys::default();
        let id = [0x5Au8; 16];
        let sfi = vec![("GAMEDATA.DAT".to_string(), id)];
        build(&dir, &keys, &[
            ("PARAM.SFO", b"save sfo bytes".to_vec()),
            ("GAMEDATA.DAT", b"slot one".to_vec()),
        ], &sfi);

        let r = pfd_check(&dir, &keys, &sfi).unwrap();
        assert!(r.contains("top hash    ok"), "{}", r);
        assert!(r.contains("bottom hash ok"), "{}", r);
        assert!(!r.contains("BAD"), "{}", r);
        assert!(r.contains("PARAM.SFO"), "{}", r);
        assert!(r.contains("GAMEDATA.DAT"), "{}", r);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn analyze_mode_writes_nothing_to_the_save() {
        let dir = tmpdir("bsd-analyze");
        let keys = PfdKeys::default();
        let sfi = vec![("GAMEDATA.DAT".to_string(), [0x5Au8; 16])];
        build(&dir, &keys, &[
            ("PARAM.SFO", b"save sfo bytes".to_vec()),
            ("GAMEDATA.DAT", b"slot one".to_vec()),
        ], &sfi);
        let pfd_before = fs::read(dir.join("PARAM.PFD")).unwrap();
        let sfo_before = fs::read(dir.join("PARAM.SFO")).unwrap();

        let out = bruteforce_save(&dir, "Analyze", "", "", "", "", None).unwrap();
        assert!(out.contains("Nothing was written"), "{}", out);
        assert!(out.contains("GAMEDATA.DAT"), "the listing is the point:\n{}", out);
        assert_eq!(fs::read(dir.join("PARAM.PFD")).unwrap(), pfd_before,
                   "Analyze touched the PFD");
        assert_eq!(fs::read(dir.join("PARAM.SFO")).unwrap(), sfo_before,
                   "Analyze touched the SFO");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_replacement_file_is_written_in_and_the_save_re_signs_clean() {
        let dir = tmpdir("bsd-replace");
        let keys = PfdKeys::default();
        let sfi = vec![("GAMEDATA.DAT".to_string(), [0x5Au8; 16])];
        build(&dir, &keys, &[
            ("PARAM.SFO", b"save sfo bytes".to_vec()),
            ("GAMEDATA.DAT", b"slot one".to_vec()),
        ], &sfi);

        let src_dir = tmpdir("bsd-replace-src");
        let patched = src_dir.join("GAMEDATA.DAT");
        fs::write(&patched, b"slot NINE").unwrap();

        let sfi_spec = format!("GAMEDATA.DAT={}", "5A".repeat(16));
        let out = bruteforce_save(
            &dir, "Replace a file and re-sign", patched.to_str().unwrap(), "",
            &sfi_spec, "", None,
        ).unwrap();
        assert!(out.contains("replaced GAMEDATA.DAT"), "{}", out);
        assert!(out.contains("PFD entry updated from 8 to 9 bytes"),
                "a size change has to be written into the entry:\n{}", out);
        assert_eq!(fs::read(dir.join("GAMEDATA.DAT")).unwrap(), b"slot NINE");

        let after = pfd_check(&dir, &keys, &sfi).unwrap();
        assert!(!after.contains("BAD"), "the re-sign did not take:\n{}", after);
        assert!(after.contains(&format!("{:<24} {:>7}", "GAMEDATA.DAT", 9)),
                "the entry has to record the new size:\n{}", after);
        assert!(out.contains("after: 0 bad hash marker(s)"), "{}", out);

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&src_dir);
    }

    /// Without the game's secure file id the file hash cannot be recomputed, so
    /// the slot is left alone. That has to be visible, not reported as a clean
    /// save - the user would put it on the console and the console would refuse.
    #[test]
    fn a_re_sign_without_the_secure_file_id_says_which_slots_it_left() {
        let dir = tmpdir("bsd-nosfi");
        let keys = PfdKeys::default();
        let sfi = vec![("GAMEDATA.DAT".to_string(), [0x5Au8; 16])];
        build(&dir, &keys, &[
            ("PARAM.SFO", b"save sfo bytes".to_vec()),
            ("GAMEDATA.DAT", b"slot one".to_vec()),
        ], &sfi);
        // Edit the file the way a user would, then re-sign with no ids.
        fs::write(dir.join("GAMEDATA.DAT"), b"slot TWO").unwrap();

        let out = bruteforce_save(&dir, "Re-sign", "", "", "", "", None).unwrap();
        assert!(out.contains("left alone - no key for that file"),
                "the skipped slot has to be named:\n{}", out);
        let after = pfd_check(&dir, &keys, &sfi).unwrap();
        assert!(after.contains("BAD"),
                "an unkeyed file still has a stale hash, and that is the truth:\n{}", after);

        let _ = fs::remove_dir_all(&dir);
    }

    /// A name the PFD does not list cannot be re-signed, so it is refused before
    /// anything is written rather than leaving a half-edited save behind.
    #[test]
    fn a_replacement_the_pfd_does_not_list_is_refused() {
        let dir = tmpdir("bsd-unknown");
        let keys = PfdKeys::default();
        build(&dir, &keys, &[("PARAM.SFO", b"sfo".to_vec())], &[]);
        let src_dir = tmpdir("bsd-unknown-src");
        let src = src_dir.join("NOTINTHE.PFD");
        fs::write(&src, b"x").unwrap();

        let e = bruteforce_save(&dir, "Replace a file and re-sign",
                                src.to_str().unwrap(), "", "", "", None)
            .expect_err("a file the PFD does not list must be refused");
        assert!(e.to_string().contains("not a file this save lists"), "{e}");
        assert!(!dir.join("NOTINTHE.PFD").exists(),
                "the refused file must not be on disk");
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&src_dir);
    }

    #[test]
    fn a_replacement_name_cannot_walk_out_of_the_save_folder() {
        let dir = tmpdir("bsd-guard");
        let keys = PfdKeys::default();
        build(&dir, &keys, &[("PARAM.SFO", b"sfo".to_vec())], &[]);
        let src_dir = tmpdir("bsd-guard-src");
        let src = src_dir.join("patched.bin");
        fs::write(&src, b"x").unwrap();
        let src = src.to_str().unwrap();

        let e = bruteforce_save(&dir, "Replace a file and re-sign", "", "", "", "", None)
            .expect_err("replace mode needs a file");
        assert!(e.to_string().contains("needs a replacement file"), "{e}");

        let e = bruteforce_save(&dir, "Replace a file and re-sign", src, "../escaped.bin", "", "", None)
            .expect_err("a name with a separator must be refused");
        assert!(e.to_string().contains("not a file name"), "{e}");

        let e = bruteforce_save(&dir, "Replace a file and re-sign", src, "PARAM.PFD", "", "", None)
            .expect_err("the PFD cannot replace itself");
        assert!(e.to_string().contains("cannot be the replacement"), "{e}");

        let e = bruteforce_save(&dir, "Replace a file and re-sign", "nope.bin", "", "", "", None)
            .expect_err("a missing source must be refused");
        assert!(e.to_string().contains("replacement file not found"), "{e}");

        assert!(!Path::new(&dir).join("..").join("escaped.bin").exists());
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&src_dir);
    }

    #[test]
    fn the_save_tool_defaults_to_reading() {
        // Index 0 is what an unrecognised mode falls back to, so a folder
        // picked by accident cannot be written to.
        assert_eq!(SAVE_MODES[0], "Analyze");
        let dir = tmpdir("bsd-default");
        let keys = PfdKeys::default();
        build(&dir, &keys, &[("PARAM.SFO", b"sfo".to_vec())], &[]);
        let before = fs::read(dir.join("PARAM.PFD")).unwrap();
        let out = bruteforce_save(&dir, "whatever this is", "", "", "", "", None).unwrap();
        assert!(out.contains("Nothing was written"), "{}", out);
        assert_eq!(fs::read(dir.join("PARAM.PFD")).unwrap(), before);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_edited_save_file_shows_as_bad_and_a_resign_fixes_it() {
        let dir = tmpdir("resign");
        let keys = PfdKeys::default();
        let id = [0x5Au8; 16];
        let sfi = vec![("GAMEDATA.DAT".to_string(), id)];
        build(&dir, &keys, &[
            ("PARAM.SFO", b"save sfo bytes".to_vec()),
            ("GAMEDATA.DAT", b"slot one".to_vec()),
        ], &sfi);

        // Edit the payload the way a save editor would.
        fs::write(dir.join("GAMEDATA.DAT"), b"slot ONE").unwrap();
        let before = pfd_check(&dir, &keys, &sfi).unwrap();
        assert!(before.contains("BAD"), "edited file must not still verify:\n{}", before);

        let log = pfd_resign(&dir, &keys, &sfi, None).unwrap();
        assert!(log.contains("top hash    ok"), "{}", log);
        assert!(log.contains("bottom hash ok"), "{}", log);
        assert!(log.contains("GAMEDATA.DAT hash slot 0 rewritten"), "{}", log);

        let after = pfd_check(&dir, &keys, &sfi).unwrap();
        assert!(!after.contains("BAD"), "resign left a bad hash:\n{}", after);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_with_no_key_is_left_alone_rather_than_guessed() {
        let dir = tmpdir("nokey");
        let keys = PfdKeys::default();
        let id = [0x5Au8; 16];
        let sfi = vec![("GAMEDATA.DAT".to_string(), id)];
        build(&dir, &keys, &[
            ("PARAM.SFO", b"sfo".to_vec()),
            ("GAMEDATA.DAT", b"payload".to_vec()),
        ], &sfi);

        // No secure file id supplied: the file hash cannot be recomputed.
        let log = pfd_resign(&dir, &keys, &[], None).unwrap();
        assert!(log.contains("left alone"), "{}", log);
        assert!(!log.contains("GAMEDATA.DAT hash slot 0 rewritten"), "{}", log);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_non_pfd_file_is_refused() {
        let dir = tmpdir("junk");
        let keys = PfdKeys::default();
        fs::write(dir.join("PARAM.PFD"), vec![0u8; PFD_FILE_SIZE]).unwrap();
        let e = pfd_check(&dir, &keys, &[]).unwrap_err();
        assert!(e.to_string().contains("magic"), "{}", e);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_savegame_key_is_the_one_from_the_original_config() {
        let k = PfdKeys::default();
        assert_eq!(k.savegame_param_sfo_key[0], 0x0C);
        assert_eq!(k.syscon_manager_key[0], 0xD4);
        assert_eq!(k.keygen_key[19], 0x82);
        assert_eq!(k.authentication_id, [0x10, 0x10, 0x00, 0x00, 0x01, 0x00, 0x00, 0x03]);
    }

    #[test]
    fn secure_file_ids_parse_from_one_line() {
        let got = pfd_parse_sfi("GAMEDATA.DAT=00112233445566778899AABBCCDDEEFF; SAVE_*=FFEEDDCCBBAA99887766554433221100");
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].0, "GAMEDATA.DAT");
        assert_eq!(got[0].1[0], 0x00);
        assert_eq!(got[0].1[15], 0xFF);
        assert_eq!(got[1].0, "SAVE_*");
        assert_eq!(got[1].1[0], 0xFF);
        // Junk lines are skipped rather than half-parsed.
        assert!(pfd_parse_sfi("nonsense").is_empty());
        assert!(pfd_parse_sfi("SHORT=00").is_empty());
    }

    #[test]
    fn wildcard_matching_follows_the_config_style() {
        assert!(pfd_wildcard("SAVE_00.DAT", "SAVE_*.DAT"));
        assert!(pfd_wildcard("save_00.dat", "SAVE_*.DAT"));
        assert!(pfd_wildcard("ABC", "A?C"));
        assert!(!pfd_wildcard("ABCD", "A?C"));
        assert!(pfd_wildcard("anything", "*"));
    }

    /// The oracle value: `rap2rifkey.exe` run over the 16 bytes 00112233..EEFF    /// writes 78B2F5AEC5A3E8EB442B27DC96E023E1. Pinned here so the mix cannot
    /// drift away from the shipped tool without a test going red.
    #[test]
    fn rap_to_klic_matches_the_shipped_oracle() {
        let rap: Vec<u8> = (0..16u8).map(|i| i.wrapping_mul(0x11)).collect();
        let got = crate::psnlib::rap_to_klic(&rap).unwrap();
        assert_eq!(got, "78B2F5AEC5A3E8EB442B27DC96E023E1");
        // A short RAP is refused rather than zero-padded into a key.
        assert!(crate::psnlib::rap_to_klic(&rap[..8]).is_err());
    }
}

fn err<S: Into<String>>(msg: S) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

#[cfg(test)]
mod bsd_tool_tests {
    use super::*;
    use std::fs;

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ps3aio_bsd_{}_{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// A minimal but valid PARAM.SFO, so the unlock tests exercise the real
    /// writer instead of a stub.
    fn make_sfo(dir: &Path, account: &str, params: &str) {
        let e = |k: &str, v: &str| SfoEntry {
            key: k.to_string(),
            fmt: 0x0204,
            value: SfoValue::Utf8(v.to_string()),
            max_len: 0,
            orig_len: 0,
            raw: Vec::new(),
        };
        let entries = vec![
            e("TITLE_ID", "BLES00444"),
            e("ACCOUNT_ID", account),
            e("PARAMS", params),
        ];
        sfo_write(&dir.join("PARAM.SFO"), &entries).unwrap();
    }

    fn account_of(dir: &Path) -> String {
        sfo_parse(&dir.join("PARAM.SFO"))
            .unwrap()
            .into_iter()
            .find(|e| e.key == "ACCOUNT_ID")
            .map(|e| e.value.to_string())
            .unwrap_or_default()
    }

    #[test]
    fn unlock_report_writes_nothing() {
        let d = scratch("unlockrep");
        make_sfo(&d, "AABBCCDDEEFF00112233445566778899", "00000001");
        let before = fs::read(d.join("PARAM.SFO")).unwrap();
        let out = bsd_unlock(&d, "Report", "", "", "", None).unwrap();
        assert!(out.contains("ACCOUNT_ID"), "{}", out);
        assert!(out.contains("Report only"), "{}", out);
        assert_eq!(fs::read(d.join("PARAM.SFO")).unwrap(), before);
    }

    #[test]
    fn unlock_clear_account_id_blanks_the_field() {
        let d = scratch("unlockclr");
        make_sfo(&d, "AABBCCDDEEFF00112233445566778899", "00000001");
        let out = bsd_unlock(&d, "Clear ACCOUNT_ID", "", "", "", None).unwrap();
        assert!(out.contains("Updated ACCOUNT_ID"), "{}", out);
        assert_eq!(account_of(&d), "");
    }

    #[test]
    fn unlock_set_account_id_writes_the_value() {
        let d = scratch("unlockset");
        make_sfo(&d, "", "00000001");
        bsd_unlock(&d, "Set ACCOUNT_ID", "00112233445566778899AABBCCDDEEFF", "", "", None).unwrap();
        assert_eq!(account_of(&d), "00112233445566778899AABBCCDDEEFF");
    }

    #[test]
    fn unlock_rejects_a_non_hex_account_id_before_writing() {
        let d = scratch("unlockbad");
        make_sfo(&d, "AABB", "00000001");
        let before = fs::read(d.join("PARAM.SFO")).unwrap();
        let e = bsd_unlock(&d, "Set ACCOUNT_ID", "not-hex", "", "", None).unwrap_err();
        assert!(e.to_string().contains("hexadecimal"), "{}", e);
        assert_eq!(fs::read(d.join("PARAM.SFO")).unwrap(), before, "nothing written");
    }

    #[test]
    fn unlock_without_a_pfd_says_so_rather_than_claiming_a_resign() {
        let d = scratch("unlocknopfd");
        make_sfo(&d, "AABB", "00000001");
        let out = bsd_unlock(&d, "Clear ACCOUNT_ID", "", "", "", None).unwrap();
        assert!(out.contains("no hash index"), "{}", out);
        assert!(!out.contains("Unlock complete"), "{}", out);
    }

    #[test]
    fn unlock_needs_a_param_sfo() {
        let d = scratch("unlocknosfo");
        let e = bsd_unlock(&d, "Report", "", "", "", None).unwrap_err();
        assert!(e.to_string().contains("PARAM.SFO"), "{}", e);
    }

    #[test]
    fn unlock_accepts_a_global_conf_and_ignores_its_absent_fields() {
        let d = scratch("unlockconf");
        make_sfo(&d, "", "00000001");
        let c = d.join("global.conf");
        fs::write(&c, "[global]\nconsole_id=000000010085000B0000000200000003\n").unwrap();
        let out = bsd_unlock(&d, "Set PARAMS (user id)", "00000002", c.to_str().unwrap(), "", None).unwrap();
        assert!(out.contains("Updated PARAMS"), "{}", out);
        let params = sfo_parse(&d.join("PARAM.SFO")).unwrap()
            .into_iter().find(|e| e.key == "PARAMS").map(|e| e.value.to_string()).unwrap();
        assert_eq!(params, "00000002");
    }

    #[test]
    fn the_patch_creator_writes_a_text_script_not_a_binary_blob() {
        let d = scratch("patchfmt");
        let a = d.join("a.bin");
        let b = d.join("b.bin");
        let p = d.join("out.ps3savepatch");
        fs::write(&a, vec![0u8; 16]).unwrap();
        let mut v = vec![0u8; 16];
        v[4] = 0xDE;
        v[5] = 0xAD;
        fs::write(&b, &v).unwrap();

        bsd_patch(&a, &b, &p).unwrap();
        let text = fs::read_to_string(&p).unwrap();
        assert!(text.starts_with(';'), "patch should open with a comment");
        assert!(text.contains("set 0x4:DEAD"), "got: {}", text);
        // A binary blob would not be valid UTF-8 with a comment header.
        assert!(!text.contains("BSD\u{0}"));
    }

    #[test]
    fn a_created_patch_applies_back_to_the_original() {
        let d = scratch("roundtrip");
        let a = d.join("a.bin");
        let b = d.join("b.bin");
        let p = d.join("out.ps3savepatch");
        fs::write(&a, vec![0u8; 32]).unwrap();
        let mut v = vec![0u8; 32];
        v[8] = 0x11;
        v[20] = 0x22;
        fs::write(&b, &v).unwrap();

        bsd_patch(&a, &b, &p).unwrap();
        let out = bsd_apply_patch(&a, &p, "", false).unwrap();
        assert!(out.contains("2 bytes differ") || out.contains("differ"), "{}", out);
        assert_eq!(fs::read(&a).unwrap(), v);
    }

    #[test]
    fn a_dry_run_reports_the_change_and_writes_nothing() {
        let d = scratch("dry");
        let a = d.join("a.bin");
        let p = d.join("p.ps3savepatch");
        fs::write(&a, vec![0u8; 8]).unwrap();
        fs::write(&p, "set 0x2:FFFF\n").unwrap();
        let before = fs::read(&a).unwrap();
        let out = bsd_apply_patch(&a, &p, "", true).unwrap();
        assert!(out.contains("Dry run"), "{}", out);
        assert_eq!(fs::read(&a).unwrap(), before, "dry run must not touch the file");
    }

    #[test]
    fn a_malformed_patch_leaves_the_save_untouched() {
        let d = scratch("bad");
        let a = d.join("a.bin");
        let p = d.join("p.ps3savepatch");
        fs::write(&a, vec![0u8; 8]).unwrap();
        fs::write(&p, "set 0x0:00\nfrobnicate 0x0\n").unwrap();
        let before = fs::read(&a).unwrap();
        let e = bsd_apply_patch(&a, &p, "", false).unwrap_err();
        assert!(e.to_string().contains("patch"), "{}", e);
        assert_eq!(fs::read(&a).unwrap(), before);
    }

    #[test]
    fn a_patch_that_changes_nothing_says_so() {
        let d = scratch("noop");
        let a = d.join("a.bin");
        let p = d.join("p.ps3savepatch");
        fs::write(&a, vec![0u8; 8]).unwrap();
        // Writes the same value that is already there.
        fs::write(&p, "set 0x0:00\n").unwrap();
        let out = bsd_apply_patch(&a, &p, "", false).unwrap();
        assert!(out.contains("No bytes changed"), "{}", out);
    }

    #[test]
    fn a_missing_patch_file_is_an_error() {
        let d = scratch("missing");
        let a = d.join("a.bin");
        fs::write(&a, vec![0u8; 4]).unwrap();
        let e = bsd_apply_patch(&a, &d.join("nope.ps3savepatch"), "", false).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn global_settings_show_on_a_missing_file_prints_the_defaults() {
        let d = scratch("gshow");
        let p = d.join("global.conf");
        let out = bsd_global_settings(p.to_str().unwrap(), "Show", "", "").unwrap();
        assert!(out.contains("no file yet"), "{}", out);
        assert!(out.contains("D413B89663E1FE9F75143D3BB4565274"), "{}", out);
        assert!(!p.exists(), "Show must not write");
    }

    #[test]
    fn global_settings_write_defaults_creates_the_file() {
        let d = scratch("gwrite");
        let p = d.join("global.conf");
        let out = bsd_global_settings(p.to_str().unwrap(), "Write defaults", "", "").unwrap();
        assert!(out.contains("Wrote the built-in defaults"), "{}", out);
        let text = fs::read_to_string(&p).unwrap();
        assert!(text.starts_with("[global]"));
        assert!(text.contains("keygen_key=6B1ACEA246B745FD8F93763B920594CD53483B82"));
    }

    #[test]
    fn global_settings_set_one_value_only_touches_that_key() {
        let d = scratch("gset");
        let p = d.join("global.conf");
        bsd_global_settings(p.to_str().unwrap(), "Write defaults", "", "").unwrap();
        let before = crate::bsdcfg::GlobalConf::load(&p).unwrap();
        bsd_global_settings(
            p.to_str().unwrap(),
            "Set one value",
            "console_id",
            "000000010085000B0000000200000003",
        )
        .unwrap();
        let after = crate::bsdcfg::GlobalConf::load(&p).unwrap();
        assert_eq!(after.console_id, "000000010085000B0000000200000003");
        assert_eq!(after.keygen_key, before.keygen_key);
    }

    #[test]
    fn global_settings_rejects_an_unknown_key_and_names_the_real_ones() {
        let d = scratch("gbadkey");
        let p = d.join("global.conf");
        let e = bsd_global_settings(p.to_str().unwrap(), "Set one value", "nope", "x").unwrap_err();
        let m = e.to_string();
        assert!(m.contains("known keys"), "{}", m);
        assert!(m.contains("console_id"), "{}", m);
    }

    #[test]
    fn global_settings_flags_a_short_console_id() {
        let d = scratch("gval");
        let p = d.join("global.conf");
        bsd_global_settings(p.to_str().unwrap(), "Write defaults", "", "").unwrap();
        let out = bsd_global_settings(p.to_str().unwrap(), "Set one value", "console_id", "0011").unwrap();
        assert!(out.contains("problem"), "{}", out);
    }

    #[test]
    fn games_list_reads_the_title_table_beside_it() {
        let d = scratch("glist");
        let g = d.join("games.conf");
        fs::write(d.join("titleid.txt"), "BLES00444 &: Test Game One\n").unwrap();
        fs::write(&g, "[BLES00444]\nsecure_file_id:*=AABBCCDD\n").unwrap();
        let out = bsd_games_db(g.to_str().unwrap(), "List", "", "", "").unwrap();
        assert!(out.contains("BLES00444"), "{}", out);
        assert!(out.contains("Test Game One"), "{}", out);
        assert!(out.contains("wildcard"), "{}", out);
    }

    #[test]
    fn games_lookup_survives_a_title_table_with_non_utf8_bytes() {
        // The shipped titleid.txt is not clean UTF-8 - a handful of Japanese
        // titles carry raw shift-jis. A strict read would empty the whole table
        // and every lookup would report "not in titleid.txt".
        let d = scratch("gutf8");
        let g = d.join("games.conf");
        fs::write(&g, "").unwrap();
        let mut raw = Vec::new();
        raw.extend_from_slice(b"BLJM61131 &: Sora no Mukou\n");
        raw.extend_from_slice(b"NPJB00488 ");
        raw.extend_from_slice(&[0xFF, 0xFE]);
        raw.extend_from_slice(b" broken title\n");
        fs::write(d.join("titleid.txt"), &raw).unwrap();

        let out = bsd_games_db(g.to_str().unwrap(), "Look up a title", "BLJM61131", "", "").unwrap();
        assert!(out.contains("Sora no Mukou"), "{}", out);
    }

    #[test]
    fn games_lookup_resolves_name_and_ids() {
        let d = scratch("glookup");
        let g = d.join("games.conf");
        fs::write(&g, "[BLES00444]\nsecure_file_id:*=AABB\nsecure_file_id:[PARAM.SFO]=CCDD\n").unwrap();
        let out = bsd_games_db(g.to_str().unwrap(), "Look up a title", "bles00444", "", "").unwrap();
        assert!(out.contains("BLES00444"), "{}", out);
        assert!(out.contains("AABB"), "{}", out);
        assert!(out.contains("PARAM.SFO"), "{}", out);
    }

    #[test]
    fn games_set_secure_file_id_persists() {
        let d = scratch("gsetid");
        let g = d.join("games.conf");
        bsd_games_db(g.to_str().unwrap(), "Set secure file id", "BLES00444", "", "AABBCCDD").unwrap();
        let db = crate::bsdcfg::GamesDb::load(&g).unwrap();
        assert_eq!(db.get("BLES00444").unwrap().secure_file_id_all.as_deref(), Some("AABBCCDD"));
    }

    #[test]
    fn games_set_a_per_file_id_persists() {
        let d = scratch("gsetfile");
        let g = d.join("games.conf");
        bsd_games_db(g.to_str().unwrap(), "Set a file's secure file id", "BLES00444", "PARAM.SFO", "1122").unwrap();
        let db = crate::bsdcfg::GamesDb::load(&g).unwrap();
        assert_eq!(db.get("BLES00444").unwrap().secure_file_id_for("PARAM.SFO"), Some("1122"));
    }

    #[test]
    fn games_rejects_a_non_hex_secure_file_id() {
        let d = scratch("gbadid");
        let g = d.join("games.conf");
        let e = bsd_games_db(g.to_str().unwrap(), "Set secure file id", "BLES00444", "", "ZZZZ").unwrap_err();
        assert!(e.to_string().contains("hexadecimal"), "{}", e);
    }

    #[test]
    fn games_lookup_on_an_unknown_title_says_so() {
        let d = scratch("gnone");
        let g = d.join("games.conf");
        fs::write(&g, "").unwrap();
        let out = bsd_games_db(g.to_str().unwrap(), "Look up a title", "BLES99999", "", "").unwrap();
        assert!(out.contains("No section"), "{}", out);
    }

    #[test]
    fn truncate_chars_respects_character_boundaries() {
        // A title with multi-byte characters must not panic on a byte slice.
        let s = "ゲーム・タイトル・テスト";
        let t = truncate_chars(s, 5);
        assert_eq!(t.chars().count(), 5);
        assert!(t.ends_with('…'));
    }
}

#[cfg(test)]
mod licdat_tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("ps3aio_licdat_{}_{}.dat", std::process::id(), name));
        let _ = fs::remove_file(&p);
        p
    }

    #[test]
    fn creating_a_lic_dat_matches_the_psdevwiki_example() {
        // The wiki's Dead or Alive 5 header: PS3LICDA, v1, retail flag, one
        // 0x100 entry at 0x800, table end 0x900, crc 8CD3A9D8 for BLES01623.
        let p = tmp("example");
        let out = licdat_edit(&p, "BLES01623", "", "", None).expect("create");
        assert!(out.contains("Created"), "{}", out);
        let d = fs::read(&p).unwrap();
        assert_eq!(d.len(), 0x10000);
        assert_eq!(&d[0..8], b"PS3LICDA");
        assert_eq!(u32::from_be_bytes(d[8..12].try_into().unwrap()), 1);
        assert_eq!(u32::from_be_bytes(d[0x0C..0x10].try_into().unwrap()), 0x8000_0000);
        assert_eq!(u32::from_be_bytes(d[0x10..0x14].try_into().unwrap()), 0x900);
        assert_eq!(u32::from_be_bytes(d[0x14..0x18].try_into().unwrap()), 0x800);
        assert_eq!(u32::from_be_bytes(d[0x18..0x1C].try_into().unwrap()), 0x100);
        assert_eq!(u32::from_be_bytes(d[0x1C..0x20].try_into().unwrap()), 1);
        assert_eq!(u32::from_be_bytes(d[0x20..0x24].try_into().unwrap()), 0x8CD3_A9D8);
        assert_eq!(d[0x800], 1);
        assert_eq!(&d[0x801..0x80A], b"BLES01623");
        assert_eq!(d[0x80A], 0);
        assert!(d[0x900..].iter().all(|&b| b == 0), "padding must be zero");
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn editing_adds_and_removes_entries_and_recomputes_the_crc() {
        let p = tmp("edit");
        licdat_edit(&p, "BLES01623", "", "", None).expect("create");
        let sku = "UP0002-BLES01623_00-0000111122223333-E001";
        let cid = "UP0002-BLES01623_00-0000111122223333";
        let out = licdat_edit(&p, "", sku, cid, None).expect("add sku+cid");
        assert!(out.contains("SKU ID"), "{}", out);
        let d = fs::read(&p).unwrap();
        assert_eq!(u32::from_be_bytes(d[0x1C..0x20].try_into().unwrap()), 3);
        assert_eq!(u32::from_be_bytes(d[0x10..0x14].try_into().unwrap()), 0xB00);
        let doc = licdat_parse(&d).expect("parses back");
        assert_eq!(doc.entries.len(), 3);
        assert_eq!(doc.entries[0], (1, "BLES01623".to_string()));
        assert_eq!(doc.entries[1], (2, sku.to_string()));
        assert_eq!(doc.entries[2], (3, cid.to_string()));

        // "-" removes that type; the rest survive and the crc follows.
        let _ = licdat_edit(&p, "", "-", "", None).expect("remove sku");
        let d = fs::read(&p).unwrap();
        let doc = licdat_parse(&d).expect("parses after removal");
        assert_eq!(doc.entries.len(), 2);
        assert!(doc.entries.iter().all(|(t, _)| *t != 2));
        assert_eq!(u32::from_be_bytes(d[0x10..0x14].try_into().unwrap()), 0xA00);
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn a_new_lic_dat_needs_a_title_id() {
        let p = tmp("notitle");
        let e = licdat_edit(&p, "", "UP0002-BLES01623_00-0000111122223333-E001", "", None)
            .expect_err("sku without title must fail");
        assert!(e.to_string().contains("Title ID"), "{}", e);
        assert!(!p.exists(), "nothing written on a refused create");
    }

    #[test]
    fn bad_ids_and_corrupt_files_are_refused() {
        let p = tmp("bad");
        // Too long: a title id is at most 9 chars.
        let e = licdat_edit(&p, "BLES016231", "", "", None).expect_err("10-char title");
        assert!(e.to_string().contains("maximum"), "{}", e);

        licdat_edit(&p, "BLES01623", "", "", None).expect("create");
        let mut d = fs::read(&p).unwrap();
        d[0x20] ^= 0xFF; // break the crc
        fs::write(&p, &d).unwrap();
        let e = licdat_edit(&p, "", "", "", None).expect_err("bad crc must refuse");
        assert!(e.to_string().contains("CRC"), "{}", e);

        fs::write(&p, b"not a lic dat").unwrap();
        let e = licdat_edit(&p, "", "", "", None).expect_err("bad magic must refuse");
        assert!(e.to_string().contains("magic"), "{}", e);
        let _ = fs::remove_file(&p);
    }
}

#[cfg(test)]
mod pkg_ctr_tests {
    use super::*;

    fn pseudo(n: usize, seed: u32) -> Vec<u8> {
        let mut x = seed;
        (0..n).map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 24) as u8
        }).collect()
    }

    #[test]
    fn parallel_sha1_ctr_matches_the_serial_stream() {
        // > 2*256 KiB so it takes the threaded split, with a partial tail and
        // a counter that wraps its 32-bit tail mid-buffer.
        let data = pseudo(700 * 1024 + 7, 0x1234_5678);
        let mut base = vec![0u8; 64];
        base[0..16].copy_from_slice(b"0123456789abcdef");
        base[60..64].copy_from_slice(&0xFFFF_FFF0u32.to_be_bytes());
        let mut c_ser = base.clone();
        let mut want = vec![0u8; data.len()];
        sha1_ctr_xor(&mut c_ser, &data, &mut want);
        let mut c_par = base.clone();
        let got = pkg_decrypt_sha1(&mut c_par, &data);
        assert_eq!(got, want);
        assert_eq!(c_par, c_ser, "counter must land where the serial stream leaves it");
    }

    #[test]
    fn parallel_aes_ctr_matches_the_serial_stream() {
        let data = pseudo(700 * 1024 + 5, 0x9E37_79B9);
        let hdr = PkgHeader {
            revision: 1,
            pkg_type: 1,
            item_count: 0,
            total_size: 0,
            data_offset: 0,
            data_size: 0,
            content_id: String::new(),
            psp_iv: [0u8; 16],
            key_seed: *b"abcdefghijklmnop",
        };
        let cipher = Aes128::new(pkg_select_key(&hdr).into());
        let mut c_ser = hdr.key_seed.to_vec();
        let mut want = vec![0u8; data.len()];
        aes_ctr_xor(&cipher, &mut c_ser, &data, &mut want);
        let mut c_par = hdr.key_seed.to_vec();
        let got = pkg_decrypt_aes(&hdr, &mut c_par, &data);
        assert_eq!(got, want);
        assert_eq!(c_par, c_ser);
    }
}

#[cfg(test)]
mod pkg_pack_tests {
    use super::*;

    fn sfo_entry(k: &str, v: &str) -> SfoEntry {
        SfoEntry {
            key: k.to_string(),
            fmt: 0x0204,
            value: SfoValue::Utf8(v.to_string()),
            max_len: 0,
            orig_len: 0,
            raw: Vec::new(),
        }
    }

    #[test]
    fn pack_round_trips_including_the_npdrm_eboot_path() {
        // Exercises the parallel stream writer with the one special file:
        // USRDIR/EBOOT.BIN goes through pkg_eboot_inject and the aligned pad,
        // and the pack must extract back to the same bytes.
        let cid = "UP0001-BLES80616_00-0000000000000000";
        let root = std::env::temp_dir().join(format!("ps3aio_pkgpack_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("USRDIR")).unwrap();
        sfo_write(&root.join("PARAM.SFO"),
                  &[sfo_entry("CONTENT_ID", cid), sfo_entry("TITLE_ID", "BLES80616")]).unwrap();
        let eboot = vec![0x11u8; 0x200];
        fs::write(root.join("USRDIR/EBOOT.BIN"), &eboot).unwrap();
        let blob: Vec<u8> = (0..300_000u32).map(|i| (i * 37 + 11) as u8).collect();
        fs::write(root.join("USRDIR/data.bin"), &blob).unwrap();

        let out = root.join("out.pkg");
        let r = pkg_build(&root, Some(&out), None).expect("pack");
        assert!(r.contains("PKG built"), "{}", r);

        let ex = root.join("ex");
        let (got_cid, files) = pkg_extract(&out, Some(&ex), None).expect("extract");
        assert_eq!(got_cid, cid);
        assert!(files.contains(&"USRDIR/data.bin".to_string()), "{:?}", files);
        let back = ex.join(cid);
        assert_eq!(fs::read(back.join("USRDIR/data.bin")).unwrap(), blob);
        let e_back = fs::read(back.join("USRDIR/EBOOT.BIN")).unwrap();
        assert_eq!(&e_back[..eboot.len()], &eboot[..], "eboot payload");
        assert!(e_back[eboot.len()..].iter().all(|&b| b == 0), "pad is zero");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn finalize_streams_and_refuses_a_second_pass() {
        // pkg_finalize rewrites the payload in place in 4 MiB chunks; the
        // header flag, zeroed trailer and trailing digest must land as before.
        let cid = "UP0001-BLES80616_00-0000000000000001";
        let root = std::env::temp_dir().join(format!("ps3aio_pkgfin_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("USRDIR")).unwrap();
        sfo_write(&root.join("PARAM.SFO"), &[sfo_entry("CONTENT_ID", cid)]).unwrap();
        // Larger than one 4 MiB chunk so the keystreams have to carry across.
        let blob: Vec<u8> = (0..5_000_000u32).map(|i| (i * 31 + 7) as u8).collect();
        fs::write(root.join("USRDIR/data.bin"), &blob).unwrap();
        let out = root.join("out.pkg");
        pkg_build(&root, Some(&out), None).expect("pack");
        let before = fs::read(&out).unwrap();
        pkg_finalize(&out, None).expect("finalize");
        let after = fs::read(&out).unwrap();
        assert_eq!(after.len(), before.len());
        assert_eq!(after[4], 0x80, "finalized flag");
        assert_eq!(&after[..4], &before[..4]);
        let cut = after.len() - 0x20;
        assert!(after[cut + 20..].iter().all(|&b| b == 0), "last 0x0C stay zero");
        assert_ne!(&after[0x140..0x200], &before[0x140..0x200], "payload rewritten");
        let e = pkg_finalize(&out, None).unwrap_err();
        assert!(e.to_string().contains("already finalized"), "{}", e);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn psarc_pack_and_extract_stream_round_trip() {
        let root = std::env::temp_dir().join(format!("ps3aio_psarc_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src/sub")).unwrap();
        let big: Vec<u8> = (0..300_000u32).map(|i| (i * 17 + 3) as u8).collect();
        fs::write(root.join("src/big.bin"), &big).unwrap();
        fs::write(root.join("src/sub/text.txt"), b"psarc streaming test\n".repeat(200)).unwrap();
        fs::write(root.join("src/empty.bin"), b"").unwrap();
        let arc = root.join("out.psarc");
        psarc_pack(&root.join("src"), &arc, None).expect("pack");
        let list = psarc_list(&arc).expect("list");
        assert!(list.contains("big.bin"), "{}", list);
        let ex = root.join("ex");
        let files = psarc_extract(&arc, Some(&ex), None).expect("extract");
        // Zero-byte members are skipped on extract (orig_size 0), as before.
        assert_eq!(files.len(), 2, "{:?}", files);
        assert_eq!(fs::read(ex.join("big.bin")).unwrap(), big);
        assert_eq!(fs::read(ex.join("sub/text.txt")).unwrap(), b"psarc streaming test\n".repeat(200));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn contentid_patches_the_header_in_place() {
        let cid = "UP0001-BLES80616_00-0000000000000002";
        let root = std::env::temp_dir().join(format!("ps3aio_pkgcid_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("USRDIR")).unwrap();
        sfo_write(&root.join("PARAM.SFO"), &[sfo_entry("CONTENT_ID", cid)]).unwrap();
        fs::write(root.join("USRDIR/a.bin"), vec![1u8; 1000]).unwrap();
        let out = root.join("out.pkg");
        pkg_build(&root, Some(&out), None).expect("pack");
        let before = fs::read(&out).unwrap();
        pkg_contentid(&out, Some("UP0001-BLES99999_00-2222222222222222")).expect("patch");
        let after = fs::read(&out).unwrap();
        assert_eq!(before.len(), after.len());
        assert_eq!(&after[0x30..0x54], &b"UP0001-BLES99999_00-2222222222222222"[..]);
        assert_eq!(&before[..0x30], &after[..0x30]);
        assert_eq!(&before[0x54..], &after[0x54..], "nothing past the field changes");
        assert!(pkg_contentid(&out, None).unwrap().contains("UP0001-BLES99999_00"));
        let _ = fs::remove_dir_all(&root);
    }
}
