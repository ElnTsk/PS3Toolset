//! Extra tools: flash dump checker, trophy (TRP) editor, firmware downloader.

use std::io::Write;
use std::path::{Path, PathBuf};

// ── Flash dump checker ──────────────────────────────────────────────────

const NOR_SIZE: usize = 16 * 1024 * 1024;
const NAND_SIZE: usize = 256 * 1024 * 1024;
const NAND_SMALL_SIZE: usize = 128 * 1024 * 1024;

fn hex_of(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// Heuristic marker count: ASCII "SCE" and "4.x" version-like text. A
/// byte-swapped dump turns readable ASCII into 0x00-interleaved gibberish, so
/// the same count on the pair-swapped copy tells us whether a swap fixes it.
fn marker_score(d: &[u8]) -> usize {
    let mut score = 0usize;
    let mut i = 0usize;
    while i + 3 < d.len() {
        if d[i] == b'S' && d[i + 1] == b'C' && d[i + 2] == b'E' {
            score += 4;
        }
        if d[i] == b'4' && d[i + 1] == b'.' && d[i + 2].is_ascii_digit() && d[i + 3].is_ascii_digit() {
            score += 2;
        }
        i += 1;
    }
    score
}

fn swapped(d: &[u8]) -> Vec<u8> {
    let mut out = d.to_vec();
    let pairs = out.len() / 2;
    for i in 0..pairs {
        out.swap(i * 2, i * 2 + 1);
    }
    out
}

fn version_strings(d: &[u8], limit: usize) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i + 4 < d.len() && found.len() < limit {
        if d[i] == b'4' && d[i + 1] == b'.' && d[i + 2].is_ascii_digit() && d[i + 3].is_ascii_digit() {
            let s = String::from_utf8_lossy(&d[i..i + 4]).to_string();
            if !found.contains(&s) {
                found.push(s);
            }
        }
        i += 1;
    }
    found
}

pub fn flash_dump_check(path: &Path, action: &str) -> Result<String, String> {
    let data = std::fs::read(path).map_err(|e| format!("cannot read {}: {}", path.display(), e))?;
    let n = data.len();
    let (kind, size_ok) = if n == NOR_SIZE {
        ("PS3 NOR flash (16 MiB)", true)
    } else if n == NAND_SIZE {
        ("PS3 NAND flash (256 MiB)", true)
    } else if n == NAND_SMALL_SIZE {
        ("PS3 NAND flash (128 MiB)", true)
    } else {
        ("unknown size", false)
    };

    let md5 = {
        use md5::Digest;
        let mut h = md5::Md5::new();
        h.update(&data);
        hex_of(&h.finalize())
    };
    let sha256 = {
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        h.update(&data);
        hex_of(&h.finalize())
    };

    // Not a flash-size file at all: say plainly what it actually is and stop.
    // Running the block/marker analysis on a 48-byte key file only produced
    // confusing "0 of 0 blocks" lines and offered a useless byte-swap copy.
    if !size_ok {
        let mut out = String::new();
        out.push_str("Flash dump check\n");
        out.push_str("================\n");
        out.push_str(&format!("File         : {}\n", path.display()));
        out.push_str(&format!("Size         : {} bytes\n", n));
        out.push_str(&format!("MD5          : {}\n", md5));
        out.push_str(&format!("SHA-256      : {}\n", sha256));
        out.push('\n');
        out.push_str("Verdict: NOT a flash dump.\n");
        out.push_str("  A PS3 flash dump is 16 MiB (NOR) or 128/256 MiB (NAND).\n");
        if matches!(n, 32 | 48 | 96) {
            out.push_str(&format!(
                "  {} bytes looks like an eid_root_key (console root key file), not a flash dump.\n",
                n
            ));
            out.push_str("  That key belongs in the Console identity prompt / PS3 Liberator - not here.\n");
        } else if n <= 4096 {
            out.push_str(&format!(
                "  {} bytes is far too small for flash - probably a key, licence (.rap/.rif) or config file.\n",
                n
            ));
        }
        out.push_str("  Dumps come from the console with a flash dumper (PS3Xploit Flash Dumper: NOR = 16 MiB, NAND = 256 MiB).\n");
        return Ok(out);
    }

    let ff = data.iter().filter(|b| **b == 0xFF).count();
    let zero = data.iter().filter(|b| **b == 0x00).count();
    let mut erased_blocks = 0usize;
    let block = 64 * 1024;
    for chunk in data.chunks(block) {
        if chunk.iter().all(|b| *b == 0xFF) {
            erased_blocks += 1;
        }
    }
    let total_blocks = n / block;

    let score = marker_score(&data);
    let swapped_data;
    let swapped_score = if score == 0 {
        swapped_data = swapped(&data);
        marker_score(&swapped_data)
    } else {
        0
    };
    let needs_swap = score == 0 && swapped_score > 0;

    let versions = version_strings(&data, 8);
    let versions_swapped = if versions.is_empty() { version_strings(&swapped(&data), 8) } else { Vec::new() };

    let mut out = String::new();
    out.push_str("Flash dump check\n");
    out.push_str("================\n");
    out.push_str(&format!("File         : {}\n", path.display()));
    out.push_str(&format!("Size         : {} bytes ({:.2} MiB)\n", n, n as f64 / 1048576.0));
    out.push_str(&format!("Detected     : {}\n", kind));
    out.push_str("Size check   : OK - matches a known PS3 flash size\n");
    out.push_str(&format!("MD5          : {}\n", md5));
    out.push_str(&format!("SHA-256      : {}\n", sha256));
    out.push('\n');
    out.push_str("Content\n");
    out.push_str(&format!("  0xFF (erased) bytes : {:.1}%\n", ff as f64 * 100.0 / n as f64));
    out.push_str(&format!("  0x00 bytes          : {:.1}%\n", zero as f64 * 100.0 / n as f64));
    out.push_str(&format!("  Erased 64 KiB blocks: {} of {}\n", erased_blocks, total_blocks));
    out.push_str(&format!(
        "  Firmware markers    : {} ({})\n",
        if score > 0 { "found" } else { "none" },
        if versions.is_empty() { "no 4.xx strings".to_string() } else { versions.join(", ") }
    ));
    out.push('\n');
    out.push_str("Byte order\n");
    if needs_swap {
        out.push_str("  This dump looks BYTE-SWAPPED (pairs of bytes reversed):\n");
        out.push_str(&format!("  markers as-is: {}, pair-swapped: {}\n", score, swapped_score));
        if !versions_swapped.is_empty() {
            out.push_str(&format!("  versions after swap: {}\n", versions_swapped.join(", ")));
        }
        out.push_str("  Choose 'Fix byte-swap and save copy' to write the corrected dump.\n");
    } else if score > 0 {
        out.push_str("  Byte order looks correct (markers readable as-is).\n");
    } else {
        out.push_str("  No readable markers in either byte order - dump may be blank, encrypted or corrupt.\n");
    }
    out.push('\n');
    out.push_str("Note: structural check only - full ECC verification per block is not done here.\n");

    if action.to_ascii_lowercase().contains("swap") {
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("dump");
        let fixed_path = path.with_file_name(format!("{}-byteswapped.bin", stem));
        let fixed = swapped(&data);
        std::fs::write(&fixed_path, &fixed)
            .map_err(|e| format!("cannot write {}: {}", fixed_path.display(), e))?;
        out.push('\n');
        out.push_str(&format!("Wrote byte-swapped copy: {} ({} bytes)\n", fixed_path.display(), fixed.len()));
    }
    Ok(out)
}

// ── Trophy (TRP) editor ─────────────────────────────────────────────────

const TRP_MAGIC: [u8; 4] = [0xDC, 0xA2, 0x4D, 0x00];
const TRP_HEADER: usize = 0x40;

fn be32(d: &[u8], o: usize) -> Result<u32, String> {
    d.get(o..o + 4)
        .map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or_else(|| "truncated TRP header".to_string())
}

fn be64(d: &[u8], o: usize) -> Result<u64, String> {
    d.get(o..o + 8)
        .map(|s| u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
        .ok_or_else(|| "truncated TRP header".to_string())
}

pub struct TrpEntry {
    pub name: String,
    pub offset: usize,
    pub size: usize,
}

pub fn trp_parse(data: &[u8]) -> Result<(u32, u32, Vec<TrpEntry>), String> {
    if data.len() < TRP_HEADER || data[..4] != TRP_MAGIC {
        return Err("not a TRP file (magic mismatch)".to_string());
    }
    let version = be32(data, 0x04)?;
    let _file_size = be64(data, 0x08)?;
    let count = be32(data, 0x10)? as usize;
    let entry_size = be32(data, 0x14)? as usize;
    if entry_size < 48 || TRP_HEADER + count.saturating_mul(entry_size) > data.len() {
        return Err("TRP entry table out of range".to_string());
    }
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let base = TRP_HEADER + i * entry_size;
        let raw = &data[base..base + 32];
        let end = raw.iter().position(|b| *b == 0).unwrap_or(32);
        let name = String::from_utf8_lossy(&raw[..end]).to_string();
        let offset = be64(data, base + 32)? as usize;
        let size = be64(data, base + 40)? as usize;
        if offset + size > data.len() {
            return Err(format!("TRP entry {} out of range", name));
        }
        entries.push(TrpEntry { name, offset, size });
    }
    Ok((version, entry_size as u32, entries))
}

pub fn trp_build(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let count = files.len();
    let entry_size = 0x40usize;
    let table_end = TRP_HEADER + count * entry_size;
    let mut offsets = Vec::with_capacity(count);
    let mut cur = (table_end + 0x0F) & !0x0F;
    for (_, data) in files {
        offsets.push(cur);
        cur += data.len();
        cur = (cur + 0x0F) & !0x0F;
    }
    let total = if let Some(last) = files.last() {
        *offsets.last().unwrap() + last.1.len()
    } else {
        table_end
    };
    let mut out = vec![0u8; total];
    out[..4].copy_from_slice(&TRP_MAGIC);
    out[0x04..0x08].copy_from_slice(&1u32.to_be_bytes()); // version 1
    out[0x08..0x10].copy_from_slice(&(total as u64).to_be_bytes());
    out[0x10..0x14].copy_from_slice(&(count as u32).to_be_bytes());
    out[0x14..0x18].copy_from_slice(&(entry_size as u32).to_be_bytes());
    for (i, (name, data)) in files.iter().enumerate() {
        let base = TRP_HEADER + i * entry_size;
        let nb = name.as_bytes();
        let n = nb.len().min(31);
        out[base..base + n].copy_from_slice(&nb[..n]);
        out[base + 32..base + 40].copy_from_slice(&(offsets[i] as u64).to_be_bytes());
        out[base + 40..base + 48].copy_from_slice(&(data.len() as u64).to_be_bytes());
        out[offsets[i]..offsets[i] + data.len()].copy_from_slice(data);
    }
    out
}

pub fn trophy_edit(action: &str, file: &str, folder: &str, progress: &dyn Fn(u32, &str)) -> Result<String, String> {
    let act = action.to_ascii_lowercase();
    if act.starts_with("repack") {
        let dir = Path::new(folder.trim());
        if !dir.is_dir() {
            return Err("Repack needs the folder holding the extracted trophy files".to_string());
        }
        let mut names: Vec<PathBuf> = std::fs::read_dir(dir)
            .map_err(|e| format!("cannot read {}: {}", dir.display(), e))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_file())
            .collect();
        names.sort();
        if names.is_empty() {
            return Err("folder has no files to pack".to_string());
        }
        let mut files = Vec::new();
        for p in &names {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("file").to_string();
            let data = std::fs::read(p).map_err(|e| format!("cannot read {}: {}", p.display(), e))?;
            files.push((name, data));
        }
        progress(50, "packing TRP...");
        let built = trp_build(&files);
        let out_path = if file.trim().is_empty() {
            dir.with_extension("trp")
        } else {
            PathBuf::from(file.trim())
        };
        std::fs::write(&out_path, &built).map_err(|e| format!("cannot write {}: {}", out_path.display(), e))?;
        let mut s = format!("Packed {} files into {}\n{}\n", files.len(), out_path.display(), "=".repeat(40));
        for (name, data) in &files {
            s.push_str(&format!("  {:32} {:>10} bytes\n", name, data.len()));
        }
        return Ok(s);
    }

    let path = Path::new(file.trim());
    let data = std::fs::read(path).map_err(|e| format!("cannot read {}: {}", path.display(), e))?;
    let (version, entry_size, entries) = trp_parse(&data)?;
    let mut out = String::new();
    out.push_str(&format!("Trophy TRP: {}\n", path.display()));
    out.push_str(&format!("  version {}, {} entries, entry size 0x{:X}, {} bytes\n", version, entries.len(), entry_size, data.len()));
    out.push_str(&format!("{}\n", "=".repeat(52)));
    for e in &entries {
        out.push_str(&format!("  {:32} {:>10} bytes  @ 0x{:X}\n", e.name, e.size, e.offset));
    }
    if act.starts_with("extract") {
        let dest = if folder.trim().is_empty() {
            path.with_extension("")
        } else {
            PathBuf::from(folder.trim())
        };
        std::fs::create_dir_all(&dest).map_err(|e| format!("cannot create {}: {}", dest.display(), e))?;
        for e in &entries {
            let safe = e.name.replace(['/', '\\'], "_");
            let p = dest.join(safe);
            let mut f = std::fs::File::create(&p).map_err(|x| format!("cannot write {}: {}", p.display(), x))?;
            f.write_all(&data[e.offset..e.offset + e.size]).map_err(|x| x.to_string())?;
        }
        out.push_str(&format!("\nExtracted {} files to {}\n", entries.len(), dest.display()));
    }
    Ok(out)
}

// ── Firmware downloader ─────────────────────────────────────────────────

pub struct Firmware {
    pub label: &'static str,
    pub url: &'static str,
    /// Expected MD5 (hex, any case); empty = not pinned.
    pub md5: &'static str,
}

// Only the links live in the exe - nothing is embedded. HFW links are the
// official PS3Xploit HFW builds for HEN consoles; the Evilnat 4.93 Cobra 8.5
// PEX builds are CFW for CFW-capable consoles, mirrored on the MidnightChannel
// archive (the Discord CDN links the user sent are signed and expire in ~24h;
// the archive copies carry the same MD5s).
pub const FIRMWARE_VERSIONS: &[Firmware] = &[
    Firmware {
        label: "HFW 4.93.1 (latest)",
        url: "http://ps3xploit.me/firmware/hfw/HFW_4.93.1_PS3UPDAT.PUP",
        md5: "d5b1f953972d0fbbba5981181d5dd086",
    },
    Firmware {
        label: "Evilnat 4.93 CFW PEX",
        url: "https://archive.midnightchannel.net/SonyPS/Firmware/download/6be91f62e3ca6a65a273199103c43ef5/EVILNAT_CRC%5BC7DB7403%5D_FW%5Bv4.93_Evilnat_%5BPEX%5D%5D_PS3UPDAT.PUP",
        md5: "6be91f62e3ca6a65a273199103c43ef5",
    },
    Firmware {
        label: "Evilnat 4.93 CFW PEX NoBD",
        url: "https://archive.midnightchannel.net/SonyPS/Firmware/download/76baeb2e3418a097591234346fc7252f/EVILNAT_CRC%5B2DFEB2D6%5D_FW%5Bv4.93_Evilnat_%5BPEX%5D_%5BnoBD%5D%5D_PS3UPDAT.PUP",
        md5: "76baeb2e3418a097591234346fc7252f",
    },
    Firmware {
        label: "Evilnat 4.93 CFW PEX NoBD+NoBT",
        url: "https://archive.midnightchannel.net/SonyPS/Firmware/download/812f90e98fff4b1c22bd242719d4f010/EVILNAT_CRC%5B8D8F318D%5D_FW%5Bv4.93_Evilnat_%5BPEX%5D_%5BnoBD%2BnoBT%5D%5D_PS3UPDAT.PUP",
        md5: "812f90e98fff4b1c22bd242719d4f010",
    },
    Firmware {
        label: "Evilnat 4.93 CFW PEX NoBT",
        url: "https://archive.midnightchannel.net/SonyPS/Firmware/download/9aa06db32ff26abbed5ff4e9bef76381/EVILNAT_CRC%5BBD2DCC64%5D_FW%5Bv4.93_Evilnat_%5BPEX%5D_%5BnoBT%5D%5D_PS3UPDAT.PUP",
        md5: "9aa06db32ff26abbed5ff4e9bef76381",
    },
];

pub fn firmware_url(label: &str) -> Result<&'static Firmware, String> {
    let l = label.trim();
    if let Some(f) = FIRMWARE_VERSIONS.iter().find(|f| f.label == l) {
        return Ok(f);
    }
    // Longest label wins for partial matches so "PEX NoBD+NoBT" never
    // collapses onto "PEX".
    let mut best: Option<&'static Firmware> = None;
    for f in FIRMWARE_VERSIONS {
        if l.contains(f.label) && best.map_or(true, |b| f.label.len() > b.label.len()) {
            best = Some(f);
        }
    }
    if let Some(f) = best {
        return Ok(f);
    }
    Err(format!("unknown firmware '{}' - pick one from the list", label))
}

/// Pinned MD5 hex for the selected firmware label (empty = not pinned).
pub fn firmware_md5_for(label: &str) -> Option<&'static str> {
    firmware_url(label).ok().map(|f| f.md5)
}

/// Direct download of an official HFW PUP. `save_path` is a file path the
/// user picked (Save field); when blank, the Windows save dialog opens with
/// the PUP's own file name. Nothing is embedded - the exe only holds the URLs.
pub fn firmware_download(label: &str, save_path: &str, progress: &dyn Fn(u32, &str)) -> Result<String, String> {
    let fw = firmware_url(label)?;
    let name = fw.label;
    let url = fw.url;
    let file_name = "PS3UPDAT.PUP";
    let dest: PathBuf = if save_path.trim().is_empty() {
        let picked = rfd::FileDialog::new()
            .set_title(&format!("Save {} - {}", name, file_name))
            .set_file_name(file_name)
            .add_filter("PS3 firmware PUP", &["PUP", "pup"])
            .add_filter("All files", &["*"])
            .save_file();
        match picked {
            Some(p) => p,
            None => return Err("Save cancelled - nothing downloaded".to_string()),
        }
    } else {
        PathBuf::from(save_path.trim())
    };
    if let Some(dir) = dest.parent() {
        if !dir.as_os_str().is_empty() {
            std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {}", dir.display(), e))?;
        }
    }
    let done_name = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(file_name)
        .to_string();
    progress(1, &format!("Connecting to {} ...", url));
    #[cfg(windows)]
    let bytes = {
        let mut last = 0u32;
        let res = crate::update::http_get_progress(url, 320 * 1024 * 1024, &mut |got, total| {
            let pct = total
                .filter(|t| *t > 0)
                .map(|t| ((got * 100) / t).min(99) as u32)
                .unwrap_or((got * 100 / (206 * 1024 * 1024)) as u32)
                .min(99);
            if pct != last {
                last = pct;
                progress(pct.max(1), &format!("Downloading {} ... {}%", done_name, pct));
            }
        });
        res?
    };
    #[cfg(not(windows))]
    let bytes: Vec<u8> = return Err("download is Windows-only".to_string());
    if bytes.len() < 5 || &bytes[..5] != b"SCEUF" {
        return Err(format!(
            "server returned {} bytes that are not a PUP (missing SCEUF header) - link may have moved",
            bytes.len()
        ));
    }
    let md5 = {
        use md5::Digest;
        let mut h = md5::Md5::new();
        h.update(&bytes);
        hex_of(&h.finalize())
    };
    let md5_verdict = if fw.md5.is_empty() {
        "not pinned (no reference MD5 on file)".to_string()
    } else if md5.eq_ignore_ascii_case(fw.md5) {
        format!("MATCH (expected {})", fw.md5)
    } else {
        return Err(format!(
            "MD5 mismatch: downloaded {} but expected {} - file NOT saved (bad mirror or corrupted download)",
            md5, fw.md5
        ));
    };
    std::fs::write(&dest, &bytes).map_err(|e| format!("cannot write {}: {}", dest.display(), e))?;
    Ok(format!(
        "Downloaded {}\n  url      : {}\n  saved to : {}\n  size     : {} bytes ({:.1} MB)\n  MD5      : {} - {}\n  header   : SCEUF (PS3 PUP) OK\n\nCopy the file to a FAT32 USB stick as PS3\\UPDATE\\PS3UPDAT.PUP to install.",
        name,
        url,
        dest.display(),
        bytes.len(),
        bytes.len() as f64 / 1048576.0,
        md5,
        md5_verdict
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trp_roundtrip() {
        let files = vec![
            ("TROP.SFM".to_string(), b"hello trophy".to_vec()),
            ("TROP000.PNG".to_string(), vec![1u8, 2, 3, 4, 5]),
        ];
        let built = trp_build(&files);
        assert_eq!(&built[..4], &TRP_MAGIC);
        let (ver, esz, entries) = trp_parse(&built).unwrap();
        assert_eq!(ver, 1);
        assert_eq!(esz, 0x40);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "TROP.SFM");
        assert_eq!(&built[entries[0].offset..entries[0].offset + entries[0].size], b"hello trophy");
        assert_eq!(entries[1].name, "TROP000.PNG");
        assert_eq!(entries[1].size, 5);
    }

    #[test]
    fn trp_rejects_bad_magic() {
        assert!(trp_parse(b"not a trp file at all").is_err());
    }

    #[test]
    fn flash_check_rejects_eid_root_key() {
        let p = std::env::temp_dir().join("ps3aio_test_key.bin");
        std::fs::write(&p, vec![0xABu8; 48]).unwrap();
        let out = flash_dump_check(&p, "Check only").unwrap();
        assert!(out.contains("NOT a flash dump"), "{}", out);
        assert!(out.contains("eid_root_key"), "{}", out);
        // Byte-swap action on a key file must not write a copy: early return.
        let out2 = flash_dump_check(&p, "Fix byte-swap and save copy").unwrap();
        assert!(!out2.contains("Wrote byte-swapped"), "{}", out2);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn swap_detects_text_reversed_pairs() {
        // ASCII "SCE" with each pair of bytes reversed no longer reads as SCE.
        let orig = b"xxSCExx4.93xx";
        let bad = swapped(orig);
        assert!(marker_score(orig) > 0);
        assert_eq!(marker_score(&bad), 0);
        assert_eq!(swapped(&bad), orig);
    }

    #[test]
    fn firmware_list_has_latest_and_previous() {
        assert!(firmware_url("HFW 4.93.1 (latest)").is_ok());
        assert!(firmware_url("HFW 4.92.1 (previous)").is_err());
        assert!(firmware_url("Evilnat 4.93 CFW PEX").is_ok());
        assert!(firmware_url("Evilnat 4.93 CFW PEX NoBD").is_ok());
        assert!(firmware_url("Evilnat 4.93 CFW PEX NoBD+NoBT").is_ok());
        assert!(firmware_url("Evilnat 4.93 CFW PEX NoBT").is_ok());
        assert_eq!(firmware_url("Evilnat 4.93 CFW PEX NoBD").unwrap().md5, "76baeb2e3418a097591234346fc7252f");
        assert_eq!(firmware_url("Evilnat 4.93 CFW PEX NoBT").unwrap().md5, "9aa06db32ff26abbed5ff4e9bef76381");
        assert_eq!(firmware_url("Evilnat 4.93 CFW PEX").unwrap().md5, "6be91f62e3ca6a65a273199103c43ef5");
        assert_eq!(firmware_md5_for("HFW 4.93.1 (latest)"), Some("d5b1f953972d0fbbba5981181d5dd086"));
        assert!(firmware_url("nonsense").is_err());
        assert_eq!(FIRMWARE_VERSIONS.len(), 5);
    }
}
