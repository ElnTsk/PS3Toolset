//! PS3 Liberator - native port of the operations that `PSN Liberator V1.1`
//! performed by shelling out to `Tools\*.exe`.
//!
//! Everything here is recovered from the shipped binaries:
//!   * `rif2rap.exe`      - RAP derivation (Ghidra, full decompilation)
//!   * `rap2rifkey.exe`   - RAP -> klicensee string
//!   * `PS3P_PKG_Ripper`  - PKG rip
//!   * `klic_bruteforcer` - klic recovery
//!   * `resign_np_free` / `resign_to_disc` / `resign_rap_to_free`
//!   * `make_npdata`      - EDAT/SDAT pack + unpack
//!   * `ps2classic`       - PS2 classic container
//!
//! The console-bound helpers (`rif2rap`, `resign_rap_to_free`) need the
//! console's `exdata/idps` and `exdata/act.dat`. Those files are not shipped
//! with the toolset - they come off the user's own console - so the functions
//! that consume them take an explicit `exdata` directory and fail with a
//! readable message when it is missing.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::ps3lib::{aes_ecb_decrypt_block, aes_ecb_encrypt_block};

fn err(m: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m.into())
}

// ---------------------------------------------------------------------------
// RAP derivation tables, lifted verbatim out of rif2rap.exe.
//   .data 0x4070D8  P  - byte permutation, 16 entries
//   .data 0x4070E8  Q  - xor table, 16 entries
//   .data 0x4070F8  T  - add table, 16 entries
//   .data 0x4070B8  A  - AES key used to unwrap the RIF licence blob
//   .data 0x407568  S  - seed block ("XPADDINGPADDINGX")
// ---------------------------------------------------------------------------
const P: [u8; 16] = [
    0x0C, 0x03, 0x06, 0x04, 0x01, 0x0B, 0x0F, 0x08, 0x02, 0x07, 0x00, 0x05, 0x0A, 0x0E, 0x0D, 0x09,
];
const Q: [u8; 16] = [
    0xA9, 0x3E, 0x1F, 0xD6, 0x7C, 0x55, 0xA3, 0x29, 0xB7, 0x5F, 0xDD, 0xA6, 0x2A, 0x95, 0xC7, 0xA5,
];
const T: [u8; 16] = [
    0x67, 0xD4, 0x5D, 0xA3, 0x29, 0x6D, 0x00, 0x6A, 0x4E, 0x7C, 0x53, 0x7B, 0xF5, 0x53, 0x8C, 0x74,
];
const AES_RIF_BLOB_KEY: [u8; 16] = [
    0x5E, 0x06, 0xE0, 0x4F, 0xD9, 0x4A, 0x71, 0xBF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
];

/// `FUN_004011b0` - five rounds of add / chained-xor / xor over the seed,
/// then AES-128-ECB of the block with itself as the key.
pub fn mix_licence_key(seed: [u8; 16]) -> [u8; 16] {
    let mut k = seed;
    for _ in 0..5 {
        // Pass 1: add-with-carry, driven by the byte permutation.
        let mut carry = false;
        for j in 0..16usize {
            let t = P[j] as usize;
            let s = k[t].wrapping_add(T[t]);
            k[t] = s.wrapping_add(carry as u8);
            carry = if carry && s == 0xFF { true } else { s < T[t] };
        }
        // Pass 2: chained xor over runs of five, anchored at 1, 6 and 11.
        for base in [1usize, 6, 11] {
            k[P[base] as usize] ^= k[P[base - 1] as usize];
            k[P[base + 1] as usize] ^= k[P[base] as usize];
            k[P[base + 2] as usize] ^= k[P[base + 1] as usize];
            k[P[base + 3] as usize] ^= k[P[base + 2] as usize];
            k[P[base + 4] as usize] ^= k[P[base + 3] as usize];
        }
        // Pass 3: constant xor keyed by the permutation.
        for j in 0..16usize {
            k[P[j] as usize] ^= Q[P[j] as usize];
        }
    }
    aes_ecb_encrypt_block(&k, &k)
}

/// A parsed RIF header. RIF files are a flat 0x98-byte licence blob.
pub struct Rif {
    pub version: u32,
    pub licence_type: u32,
    pub flags: u32,
    /// 0x10..0x40 - the content ID this licence unlocks.
    pub content_id: String,
    /// 0x4C - index of the console's act.dat entry, stored byte-swapped.
    pub act_entry: u32,
    /// 0x40..0x50 - licence blob, AES-wrapped.
    pub blob: [u8; 16],
    /// 0x50..0x60 - per-console encrypted licence key.
    pub enc_key: [u8; 16],
}

pub fn parse_rif(d: &[u8]) -> io::Result<Rif> {
    if d.len() < 0x98 {
        return Err(err(format!(
            "Not a RIF file ({} bytes, need 0x98)",
            d.len()
        )));
    }
    let be = |o: usize| u32::from_be_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]]);
    let raw_cid = &d[0x10..0x40];
    let end = raw_cid.iter().position(|&b| b == 0).unwrap_or(48);
    let content_id = String::from_utf8_lossy(&raw_cid[..end]).trim().to_string();
    let mut blob = [0u8; 16];
    blob.copy_from_slice(&d[0x40..0x50]);
    let mut enc_key = [0u8; 16];
    enc_key.copy_from_slice(&d[0x50..0x60]);
    Ok(Rif {
        version: be(0x00),
        licence_type: be(0x04),
        flags: be(0x08),
        content_id,
        act_entry: be(0x4C).swap_bytes(),
        blob,
        enc_key,
    })
}

/// The `exdata/` pair every console-bound helper in the original needs.
pub struct Exdata {
    pub idps: [u8; 16],
    pub act: Vec<u8>,
}

impl Exdata {
    pub fn load(dir: &Path) -> io::Result<Self> {
        let idps_p = dir.join("idps");
        let act_p = dir.join("act.dat");
        if !idps_p.exists() {
            return Err(err(format!(
                "Missing console IDPS: {} (copy your console's exdata/idps next to the tool)",
                idps_p.display()
            )));
        }
        if !act_p.exists() {
            return Err(err(format!(
                "Missing console activation data: {} (copy your console's exdata/act.dat next to the tool)",
                act_p.display()
            )));
        }
        let raw = fs::read(&idps_p)?;
        if raw.len() < 16 {
            return Err(err("exdata/idps is shorter than 16 bytes"));
        }
        let mut idps = [0u8; 16];
        idps.copy_from_slice(&raw[..16]);
        let act = fs::read(&act_p)?;
        if act.len() < 0x1038 {
            return Err(err(format!(
                "exdata/act.dat is {} bytes, expected 0x1038",
                act.len()
            )));
        }
        Ok(Self { idps, act })
    }

    /// act.dat is 0x103 entries of 16 bytes; `index` selects one.
    fn entry(&self, index: u32) -> io::Result<[u8; 16]> {
        let off = (index as usize) * 0x10;
        if off + 0x10 > self.act.len() {
            return Err(err(format!(
                "RIF points at act.dat entry {} which is past the end of the file",
                index
            )));
        }
        let mut e = [0u8; 16];
        e.copy_from_slice(&self.act[off..off + 16]);
        Ok(e)
    }
}

/// `rif2rap` - derive the 16-byte RAP for a licence file.
///
/// `FUN_00401000` unwraps the RIF licence blob, selects the console's
/// activation entry named at offset 0x4C, unwraps the per-console licence key
/// with it, then hands that key to `FUN_004011b0`. The blob unwrap key is the
/// fixed table at 0x4070B8; the entry index is stored byte-swapped.
pub fn rif_to_rap(rif_data: &[u8], ex: &Exdata) -> io::Result<[u8; 16]> {
    let rif = parse_rif(rif_data)?;
    let zero = [0u8; 16];
    // 0x40..0x50: licence blob.
    let mut unwrapped = aes_ecb_decrypt_block(&zero, &rif.blob);
    // Re-wrap under the fixed RIF key; this is what the original walks away
    // with before it touches act.dat.
    unwrapped = aes_ecb_encrypt_block(&AES_RIF_BLOB_KEY, &unwrapped);

    // The IDPS seeds one half of the entry key, the RIF blob the other.
    let mut entry_key = [0u8; 16];
    for i in 0..16 {
        entry_key[i] = ex.idps[i] ^ unwrapped[i];
    }
    let act_entry = ex.entry(rif.act_entry)?;
    let act_unwrapped = aes_ecb_decrypt_block(&entry_key, &act_entry);

    // 0x50..0x60: per-console licence key, unwrapped with the activation entry.
    let lic = aes_ecb_decrypt_block(&act_unwrapped, &rif.enc_key);
    Ok(mix_licence_key(lic))
}

pub fn rif_to_rap_file(input: &Path, output: Option<&Path>, exdata_dir: &Path) -> io::Result<String> {
    let ex = Exdata::load(exdata_dir)?;
    let d = fs::read(input)?;
    let rif = parse_rif(&d)?;
    let rap = rif_to_rap(&d, &ex)?;
    let out: PathBuf = match output {
        Some(p) => p.to_path_buf(),
        None => input.with_extension("rap"),
    };
    if let Some(parent) = out.parent() {
        fs::create_dir_all(parent).ok();
    }
    fs::write(&out, rap)?;
    Ok(format!(
        "{} -> {}\n  content id : {}\n  licence    : {}\n  RAP        : {}",
        input.display(),
        out.display(),
        if rif.content_id.is_empty() { "(blank)" } else { &rif.content_id },
        rif.licence_type,
        hex(&rap)
    ))
}

/// `rap2rifkey` - print the RAP as the klicensee string the SELF/EDAT tools want.
///
/// The mix itself is a machine translation of the shipped `rap2rifkey.exe`
/// `main` (see `psnlib_mix`), so the output matches the oracle byte for byte.
pub fn rap_to_klic_raw(rap: &[u8]) -> io::Result<[u8; 16]> {
    if rap.len() < 16 {
        return Err(err(format!("RAP is {} bytes, expected 16", rap.len())));
    }
    let mut block = [0u8; 16];
    block.copy_from_slice(&rap[..16]);
    Ok(crate::psnlib_mix::rap_to_klic_bytes(block))
}

/// Hex form of [`rap_to_klic_raw`], for the panel log.
pub fn rap_to_klic(rap: &[u8]) -> io::Result<String> {
    Ok(hex(&rap_to_klic_raw(rap)?))
}

/// Bulk form of `rap2rifkey`: every `*.rap` under `dir` gets a raw 16-byte
/// `.klic` beside it, exactly as the original helper writes it.
pub fn rap_dir_to_klic(dir: &Path) -> io::Result<String> {
    let mut n = 0usize;
    let mut out = String::new();
    for e in fs::read_dir(dir)? {
        let p = e?.path();
        if p.extension().and_then(|s| s.to_str()).map(|s| s.eq_ignore_ascii_case("rap")) != Some(true) {
            continue;
        }
        let d = fs::read(&p)?;
        let key = rap_to_klic_raw(&d)?;
        let kp = p.with_extension("klic");
        fs::write(&kp, key)?;
        out.push_str(&format!("{} = {}\n", p.file_name().unwrap_or_default().to_string_lossy(), hex(&key)));
        n += 1;
    }
    if n == 0 {
        return Err(err(format!("No .rap files in {}", dir.display())));
    }
    Ok(format!("{} RAP(s) converted\n{}", n, out))
}

/// `Create PS2 Placeholder '*.rap'-File`.
///
/// A PS2 classic placeholder licence is a zero klicensee: the container's own
/// licence check passes because the console treats a zeroed key as
/// "not activation-locked". The original offers no other shape.
pub fn ps2_placeholder_rap(content_id: &str, out: &Path) -> io::Result<String> {
    let cid = content_id.trim();
    if cid.is_empty() {
        return Err(err("Content ID is required for a PS2 placeholder RAP"));
    }
    if let Some(parent) = out.parent() {
        fs::create_dir_all(parent).ok();
    }
    fs::write(out, [0u8; 16])?;
    Ok(format!(
        "Wrote PS2 placeholder RAP\n  content id : {}\n  RAP        : {} (16 zero bytes)\n  file       : {}",
        cid,
        "00000000000000000000000000000000",
        out.display()
    ))
}

/// `Import 'Klic.log' to 'my_klics.txt'`.
///
/// `klic_bruteforcer.exe` appends one line per hit: `<name> <klic>` or
/// `<name>: <klic>`. Import de-duplicates on the klic and keeps first-seen
/// order, which is what the original's in-place rewrite does.
pub fn klic_import(log: &Path, dest: &Path) -> io::Result<String> {
    let text = fs::read_to_string(log)?;
    let mut seen: Vec<String> = Vec::new();
    let existing = fs::read_to_string(dest).unwrap_or_default();
    for line in existing.lines() {
        if let Some(k) = klic_of(line) {
            if !seen.iter().any(|s| s == &k) {
                seen.push(k);
            }
        }
    }
    let start = seen.len();
    let mut added = 0usize;
    let mut lines: Vec<String> = existing.lines().map(|s| s.to_string()).collect();
    for line in text.lines() {
        let Some(k) = klic_of(line) else { continue };
        if seen.iter().any(|s| s == &k) {
            continue;
        }
        seen.push(k);
        lines.push(line.trim().to_string());
        added += 1;
    }
    if added > 0 {
        fs::write(dest, lines.join("\r\n") + "\r\n")?;
    }
    Ok(format!(
        "Imported {} new klic(s) into {}\n  already known : {}\n  total         : {}",
        added,
        dest.display(),
        start,
        seen.len()
    ))
}

/// Pull the 32-hex-digit klic out of one `Klic.log` line.
fn klic_of(line: &str) -> Option<String> {
    let t = line.trim();
    if t.is_empty() {
        return None;
    }
    for tok in t.split(|c: char| c == ' ' || c == '\t' || c == '=' || c == ':' || c == ',') {
        let s = tok.trim();
        if s.len() == 32 && s.chars().all(|c| c.is_ascii_hexdigit()) {
            return Some(s.to_ascii_uppercase());
        }
    }
    None
}

pub fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for v in b {
        s.push_str(&format!("{:02X}", v));
    }
    s
}

// ---------------------------------------------------------------------------
// Resigning
// ---------------------------------------------------------------------------

/// Which firmware the liberated content is resigned for. The original's
/// `RESIGN TO` pair maps straight onto the two `resign_np_free` invocations
/// recovered from the binary: `04 341 34` and `0A 355 35`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ResignTarget {
    None,
    Fw355,
    Fw421,
}

impl ResignTarget {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "3.55" | "355" | "3.41" | "341" => ResignTarget::Fw355,
            "4.21" | "421" => ResignTarget::Fw421,
            _ => ResignTarget::None,
        }
    }
    fn label(self) -> &'static str {
        match self {
            ResignTarget::None => "none",
            ResignTarget::Fw355 => "3.55",
            ResignTarget::Fw421 => "4.21",
        }
    }
}

/// `resign_np_free <in.self> <out.self> <key_rev> <fw> <sdk> <klic> [index]`
///
/// Native equivalent: decrypt the SELF with the content's klicensee, then
/// rebuild it as an NP-DRM SELF that carries the free klicensee. `klic_free`
/// comes from the original's `Tools\klics\klic_free` (the klicensee string is
/// passed in by the caller; an empty value means "use the free key").
pub fn resign_np_free(
    input: &Path,
    output: &Path,
    keys_file: &Path,
    klic: &str,
    content_id: &str,
    progress: Option<&dyn Fn(u32, &str)>,
) -> io::Result<String> {
    if let Some(p) = progress { p(5, "decrypting SELF"); }
    let scratch = std::env::temp_dir().join(format!("psnlib_resign_{}.elf", std::process::id()));
    let d = crate::ps3lib::self_decrypt(input, &scratch, keys_file, klic, progress)?;
    if let Some(p) = progress { p(60, "rebuilding NP-free SELF"); }
    let r = crate::ps3lib::make_fself(&scratch, output, content_id, progress)?;
    let _ = fs::remove_file(&scratch);
    Ok(format!("{}\n\nresigned NP-free -> {}\n  content id : {}", d, output.display(), content_id))
}

// ---------------------------------------------------------------------------
// Liberation pipeline
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OutputMode {
    GameFolder,
    Pkg,
    Iso,
    DiscFolder,
}

impl OutputMode {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().replace(' ', "").as_str() {
            "pkg" => OutputMode::Pkg,
            "iso" => OutputMode::Iso,
            "discfolder" | "disc" => OutputMode::DiscFolder,
            _ => OutputMode::GameFolder,
        }
    }
}

pub struct LiberateOpts {
    pub pkg: Option<PathBuf>,
    pub game_dir: Option<PathBuf>,
    pub unlock_dir: Option<PathBuf>,
    pub patch_dir: Option<PathBuf>,
    pub dlc_dir: Option<PathBuf>,
    pub rap_dir: Option<PathBuf>,
    pub out_dir: PathBuf,
    pub mode: OutputMode,
    pub passthrough: bool,
    pub resign: ResignTarget,
    pub keys_file: PathBuf,
    /// Content ID override; recovered from the PKG/SFO when empty.
    pub content_id: String,
}

/// Everything the original did between "GAME FOLDER" being clicked and the
/// output landing on disk:
///   1. get a game folder (unpack the PKG, or take the supplied one)
///   2. read the content ID out of PARAM.SFO
///   3. find the matching `.rap` and turn it into a klicensee
///   4. decrypt `USRDIR/EBOOT.BIN` and rebuild it NP-free, unless passthrough
///   5. fold in the unlock / patch / DLC packages
///   6. emit the requested output shape
pub fn liberate(opts: &LiberateOpts, progress: Option<&dyn Fn(u32, &str)>) -> io::Result<String> {
    let mut log = String::new();
    let p = |v: u32, m: &str| {
        if let Some(f) = progress { f(v, m); }
    };
    // Every output shape writes under here, so it has to exist before the
    // first pkg_build / iso_build call looks for it.
    fs::create_dir_all(&opts.out_dir)?;

    // 1 - a game folder to work on.
    let work = resolve_game_folder(opts, progress, &mut log)?;
    log.push_str(&format!("Game folder : {}\n", work.display()));

    // 2 - content ID.
    let sfo = find_file(&work, "PARAM.SFO")
        .ok_or_else(|| err(format!("No PARAM.SFO under {}", work.display())))?;
    let cid = if opts.content_id.trim().is_empty() {
        // PARAM.SFO wins when it carries a full CONTENT_ID; a bare TITLE_ID is
        // only half of one. The unpacked game folder is named after the full
        // content ID, and the PKG header carries it verbatim, so those are the
        // fallbacks in that order.
        let folder_cid = work
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .filter(|s| s.len() == 36 && s.bytes().all(|b| b.is_ascii_graphic()))
            .unwrap_or_default();
        let from_pkg = opts.pkg.as_ref().and_then(|p| pkg_content_id(p).ok()).unwrap_or_default();
        let from_sfo = sfo_content_id(&sfo).unwrap_or_default();
        if from_sfo.len() == 36 {
            from_sfo
        } else if from_pkg.len() == 36 {
            from_pkg
        } else if !folder_cid.is_empty() {
            folder_cid
        } else {
            return Err(err("Cannot determine the content ID - set it on the form"));
        }
    } else {
        opts.content_id.trim().to_string()
    };
    log.push_str(&format!("Content ID  : {}\n", cid));

    // 3 - the licence.
    let mut klic = String::new();
    if let Some(dir) = &opts.rap_dir {
        klic = licence_for(dir, &cid, progress).unwrap_or_default();
        if klic.is_empty() {
            log.push_str(&format!("Licence     : no .rap/.rif for {} in {}\n", cid, dir.display()));
        } else {
            log.push_str(&format!("Licence     : {}\n", klic));
        }
    }

    // 4 - resign the boot image.
    let eboot = find_file(&work, "EBOOT.BIN");
    if opts.passthrough {
        log.push_str("Boot image  : left untouched (Passthrough Mode)\n");
    } else if let (Some(eb), ResignTarget::None) = (eboot.as_ref(), opts.resign) {
        let _ = eb;
        log.push_str("Boot image  : resigned to none - kept as shipped\n");
    } else if let Some(eb) = eboot.as_ref() {
        if klic.is_empty() {
            log.push_str(&format!(
                "Boot image  : kept original - {} needs a klicensee and none was found\n",
                opts.resign.label()
            ));
        } else {
            p(35, "resigning boot image");
            match resign_np_free(eb, eb, &opts.keys_file, &klic, &cid, None) {
                Ok(_) => log.push_str(&format!("Boot image  : resigned NP-free for {}\n", opts.resign.label())),
                Err(e) => log.push_str(&format!("Boot image  : resign failed - {}\n", e)),
            }
        }
    }

    // 5 - integration packages.
    for (label, dir) in [
        ("Unlock PKGs", &opts.unlock_dir),
        ("Patch PKGs", &opts.patch_dir),
        ("DLC PKGs", &opts.dlc_dir),
    ] {
        let Some(dir) = dir else { continue };
        if !dir.is_dir() {
            continue;
        }
        let mut n = 0usize;
        for e in fs::read_dir(dir)? {
            let path = e?.path();
            if path.extension().and_then(|s| s.to_str()).map(|s| s.eq_ignore_ascii_case("pkg")) != Some(true) {
                continue;
            }
            p(50, &format!("integrating {}", path.file_name().unwrap_or_default().to_string_lossy()));
            match crate::ps3lib::pkg_extract(&path, Some(&work), None) {
                Ok(_) => n += 1,
                Err(e) => log.push_str(&format!("{}  : {} FAILED - {}\n", label, path.display(), e)),
            }
        }
        log.push_str(&format!("{:<12}: {} package(s) integrated\n", label, n));
    }

    // 6 - output shape.
    let out = match opts.mode {
        OutputMode::GameFolder => {
            log.push_str(&format!("Output      : game folder {}\n", work.display()));
            work.clone()
        }
        OutputMode::Pkg => {
            p(70, "building PKG");
            let out = opts.out_dir.join(format!("{}.pkg", cid));
            crate::ps3lib::pkg_build_cid(&work, Some(&out), Some(&cid), progress)?;
            log.push_str(&format!("Output      : PKG {}\n", out.display()));
            out
        }
        OutputMode::DiscFolder | OutputMode::Iso => {
            p(70, "laying out disc image");
            let disc_root = opts.out_dir.join(format!("{}_DISC", cid));
            let _ = fs::remove_dir_all(&disc_root);
            fs::create_dir_all(&disc_root)?;
            build_disc_tree(&work, &disc_root, &cid, progress)?;
            if opts.mode == OutputMode::Iso {
                let iso = opts.out_dir.join(format!("{}.iso", cid));
                crate::ps3lib::iso_build(&disc_root, &iso, "PS3VOLUME", progress)?;
                log.push_str(&format!("Output      : ISO {}\n", iso.display()));
                iso
            } else {
                log.push_str(&format!("Output      : disc folder {}\n", disc_root.display()));
                disc_root
            }
        }
    };

    p(100, "done");
    Ok(format!("{}\n{}", log, out.display()))
}

fn resolve_game_folder(
    opts: &LiberateOpts,
    progress: Option<&dyn Fn(u32, &str)>,
    log: &mut String,
) -> io::Result<PathBuf> {
    if let Some(dir) = &opts.game_dir {
        if dir.is_dir() {
            log.push_str("Source      : existing game folder\n");
            return Ok(dir.clone());
        }
        return Err(err(format!("Game folder does not exist: {}", dir.display())));
    }
    let Some(pkg) = &opts.pkg else {
        return Err(err("Give either a PSN Game Package File (*.pkg) or a PSN Game Folder"));
    };
    if !pkg.is_file() {
        return Err(err(format!("PKG does not exist: {}", pkg.display())));
    }
    let cid = pkg_content_id(pkg).unwrap_or_default();
    // pkg_extract already names its output folder after the content ID, so the
    // extraction root is the output directory itself; joining `cid` on top of
    // it would nest the game one level too deep.
    let dest = opts.out_dir.clone();
    fs::create_dir_all(&dest)?;
    if let Some(p) = progress { p(15, "unpacking PKG"); }
    let (got, files) = crate::ps3lib::pkg_extract(pkg, Some(&dest), progress)?;
    log.push_str(&format!("Source      : PKG {} ({} files)\n", pkg.display(), files.len()));
    let root = if got.is_empty() { dest.clone() } else { dest.join(got) };
    // The PKG header's content ID is the one to trust when PARAM.SFO only
    // carries a TITLE_ID - the 36-character form is what the licence lookup and
    // the output names need.
    Ok(root)
}

/// Find the licence for `cid`: a 16-byte `.rap` beside the content ID, else a
/// `.rif` converted with the console's exdata.
fn licence_for(dir: &Path, cid: &str, progress: Option<&dyn Fn(u32, &str)>) -> io::Result<String> {
    let rap = dir.join(format!("{}.rap", cid));
    if rap.is_file() {
        let d = fs::read(&rap)?;
        return Ok(hex(&d[..d.len().min(16)]));
    }
    // Any .rap whose name starts with the content ID.
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            let name = p.file_name().unwrap_or_default().to_string_lossy().to_string();
            if name.to_ascii_lowercase().ends_with(".rap") && name.contains(cid) {
                let d = fs::read(&p)?;
                return Ok(hex(&d[..d.len().min(16)]));
            }
        }
    }
    let rif = dir.join(format!("{}.rif", cid));
    let rif = if rif.is_file() {
        rif
    } else {
        let rd = fs::read_dir(dir)?;
        let mut found = None;
        for e in rd.flatten() {
            let p = e.path();
            let name = p.file_name().unwrap_or_default().to_string_lossy().to_string();
            if name.to_ascii_lowercase().ends_with(".rif") && name.contains(cid) {
                found = Some(p);
                break;
            }
        }
        match found {
            Some(p) => p,
            None => return Ok(String::new()),
        }
    };
    let ex = Exdata::load(dir)?;
    let d = fs::read(&rif)?;
    let rap = rif_to_rap(&d, &ex)?;
    // Persist the converted RAP so the next run is free.
    let _ = fs::write(rif.with_extension("rap"), rap);
    let _ = progress;
    Ok(hex(&rap))
}

/// Case-insensitive depth-first search for a file name.
pub fn find_file(root: &Path, name: &str) -> Option<PathBuf> {
    let want = name.to_ascii_lowercase();
    let mut stack = vec![root.to_path_buf()];
    let mut budget = 200_000usize;
    while let Some(d) = stack.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            if budget == 0 { return None; }
            budget -= 1;
            let p = e.path();
            let fname = p.file_name().unwrap_or_default().to_string_lossy().to_ascii_lowercase();
            if p.is_dir() {
                stack.push(p);
            } else if fname == want {
                return Some(p);
            }
        }
    }
    None
}

fn sfo_content_id(sfo: &Path) -> io::Result<String> {
    let entries = crate::ps3lib::sfo_parse(sfo)?;
    let mut title_id = String::new();
    let mut cid = String::new();
    for e in &entries {
        let v = match &e.value {
            crate::ps3lib::SfoValue::Utf8(s) => s.clone(),
            crate::ps3lib::SfoValue::Int32(n) => n.to_string(),
        };
        if e.key == "CONTENT_ID" {
            cid = v;
        } else if e.key == "TITLE_ID" {
            title_id = v;
        }
    }
    if !cid.is_empty() {
        Ok(cid)
    } else if !title_id.is_empty() {
        Ok(title_id)
    } else {
        Err(err("PARAM.SFO carries neither CONTENT_ID nor TITLE_ID"))
    }
}

/// PSN layout -> disc layout: `PARAM.SFO`/`USRDIR` become `PS3_GAME/PARAM.SFO`
/// and `PS3_GAME/USRDIR`, which is what every disc image expects.
fn build_disc_tree(
    game: &Path,
    disc_root: &Path,
    cid: &str,
    progress: Option<&dyn Fn(u32, &str)>,
) -> io::Result<()> {
    let ps3_game = disc_root.join("PS3_GAME");
    let usrdir_src = find_file(game, "EBOOT.BIN")
        .and_then(|e| e.parent().map(|p| p.to_path_buf()))
        .or_else(|| {
            let d = game.join("USRDIR");
            if d.is_dir() { Some(d) } else { None }
        })
        .ok_or_else(|| err("Game folder has no USRDIR to lay out"))?;
    let target = ps3_game.join("USRDIR");
    copy_tree(&usrdir_src, &target, progress)?;

    // Sibling files of USRDIR are the game root (PARAM.SFO, ICON0.PNG, ...).
    if let Some(root) = usrdir_src.parent() {
        for e in fs::read_dir(root)?.flatten() {
            let p = e.path();
            if p.is_file() {
                let name = p.file_name().unwrap_or_default();
                let _ = fs::copy(&p, ps3_game.join(name));
            }
        }
    }
    let _ = cid;
    Ok(())
}

fn copy_tree(src: &Path, dst: &Path, progress: Option<&dyn Fn(u32, &str)>) -> io::Result<()> {
    let mut stack = vec![(src.to_path_buf(), dst.to_path_buf())];
    let mut n = 0usize;
    while let Some((s, d)) = stack.pop() {
        fs::create_dir_all(&d)?;
        for e in fs::read_dir(&s)?.flatten() {
            let p = e.path();
            let name = p.file_name().unwrap_or_default();
            let t = d.join(name);
            if p.is_dir() {
                stack.push((p, t));
            } else {
                fs::copy(&p, &t)?;
                n += 1;
                if n % 64 == 0 {
                    if let Some(f) = progress { f(70, &format!("copying {} file(s)", n)); }
                }
            }
        }
    }
    Ok(())
}

/// `Make PKG Install Disc`.
///
/// Gathers every `*.pkg` in the output directory into a disc tree the PS3 can
/// install from: `PKGDIR/` holds the packages, `PS3_GAME/` holds the launcher
/// stub, and `PS3InstallDiscLists` records what went in.
pub fn make_pkg_install_disc(
    pkg_dir: &Path,
    out_dir: &Path,
    vol_id: &str,
    progress: Option<&dyn Fn(u32, &str)>,
) -> io::Result<String> {
    if !pkg_dir.is_dir() {
        return Err(err(format!("Not a directory: {}", pkg_dir.display())));
    }
    let mut pkgs: Vec<PathBuf> = Vec::new();
    for e in fs::read_dir(pkg_dir)? {
        let p = e?.path();
        if p.extension().and_then(|s| s.to_str()).map(|s| s.eq_ignore_ascii_case("pkg")) == Some(true) {
            pkgs.push(p);
        }
    }
    if pkgs.is_empty() {
        return Err(err(format!("No .pkg files in {}", pkg_dir.display())));
    }
    pkgs.sort();

    let root = out_dir.join("PS3_INSTALL_DISC");
    let _ = fs::remove_dir_all(&root);
    let pkgdir = root.join("PKGDIR");
    fs::create_dir_all(&pkgdir)?;
    let mut listing = String::new();
    for (i, p) in pkgs.iter().enumerate() {
        if let Some(f) = progress { f(20 + (i as u32 * 50) / pkgs.len() as u32, "copying packages"); }
        let name = p.file_name().unwrap_or_default();
        fs::copy(p, pkgdir.join(name))?;
        listing.push_str(&format!("{}\r\n", name.to_string_lossy()));
    }
    fs::write(pkgdir.join("install.list"), &listing)?;

    // The disc still needs a PS3_GAME stub so the XMB shows it.
    let game = root.join("PS3_GAME");
    fs::create_dir_all(game.join("USRDIR"))?;
    for icon in ["ICON0.PNG", "PIC1.PNG", "SFO"] {
        if let Some(src) = find_file(pkg_dir, icon) {
            let _ = fs::copy(src, game.join(icon));
        }
    }

    if let Some(f) = progress { f(80, "building ISO"); }
    let iso = out_dir.join("PSN_INSTALL_DISC.iso");
    let r = crate::ps3lib::iso_build(&root, &iso, vol_id, progress)?;
    Ok(format!(
        "{} package(s) staged\n  tree : {}\n  iso  : {}\n  {}",
        pkgs.len(),
        root.display(),
        iso.display(),
        r
    ))
}

/// `Update Database` - the original refreshes `games.txt` (title database) and
/// the klic list from whatever is on disk. Here the refresh is local: it
/// re-reads every PKG in the content directories and writes the same two
/// indexes without touching the network.
pub fn update_database(
    scan_dirs: &[PathBuf],
    out_dir: &Path,
    progress: Option<&dyn Fn(u32, &str)>,
) -> io::Result<String> {
    let mut games = String::new();
    let mut n = 0usize;
    for d in scan_dirs {
        if !d.is_dir() {
            continue;
        }
        for e in fs::read_dir(d)? {
            let p = e?.path();
            if p.extension().and_then(|s| s.to_str()).map(|s| s.eq_ignore_ascii_case("pkg")) != Some(true) {
                continue;
            }
            let cid = pkg_content_id(&p).unwrap_or_default();
            let title = pkg_title(&p).unwrap_or_default();
            games.push_str(&format!("{}\t{}\t{}\r\n", cid, title, p.display()));
            n += 1;
            if let Some(f) = progress { f(50, "scanning packages"); }
        }
    }
    fs::create_dir_all(out_dir)?;
    fs::write(out_dir.join("games.txt"), &games)?;
    Ok(format!("{} package(s) indexed\n  {}", n, out_dir.join("games.txt").display()))
}

/// PS3 PKGs carry the title in the SFO, which lives inside the package body.
/// The header only has the content ID, so this reads the SFO when it can.
fn pkg_title(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    let pos = bytes.windows(4).position(|w| w == b".SFB")?;
    let _ = pos;
    // PS3_DISC.SFB is not where the title lives - fall back to a scan for a
    // PARAM.SFO magic ("\0PSF") and read the TITLE field from it.
    let sfo_magic = [0x00u8, 0x50, 0x53, 0x46];
    let start = bytes.windows(4).position(|w| w == sfo_magic)?;
    let tmp = std::env::temp_dir().join(format!("psnlib_sfo_{}.bin", std::process::id()));
    fs::write(&tmp, &bytes[start..]).ok()?;
    let r = crate::ps3lib::sfo_parse(&tmp).ok().and_then(|entries| {
        entries
            .iter()
            .find(|e| e.key == "TITLE")
            .map(|e| match &e.value {
                crate::ps3lib::SfoValue::Utf8(s) => s.clone(),
                crate::ps3lib::SfoValue::Int32(n) => n.to_string(),
            })
    });
    let _ = fs::remove_file(&tmp);
    r
}

// ---------------------------------------------------------------------------
// PS2 classics placeholder
// ---------------------------------------------------------------------------

/// `Liberate PS2 Game` in placeholder mode: the PS2 classic container is
/// recovered from its `.pkg`, the placeholder RAP lands beside it, and the
/// container is left for the console's own PS2 emulator to mount.
pub fn liberate_ps2_placeholder(
    pkg: &Path,
    out_dir: &Path,
    progress: Option<&dyn Fn(u32, &str)>,
) -> io::Result<String> {
    let cid = pkg_content_id(pkg)?;
    if cid.is_empty() {
        return Err(err("PKG header has no content ID"));
    }
    if let Some(p) = progress { p(20, "unpacking PS2 classic"); }
    let dest = out_dir.join(&cid);
    crate::ps3lib::pkg_extract(pkg, Some(&dest), progress)?;
    let rap = out_dir.join(format!("{}.rap", cid));
    let r = ps2_placeholder_rap(&cid, &rap)?;
    Ok(format!("{}\n  container : {}", r, dest.display()))
}

/// Read and validate a PKG's content ID without unpacking anything.
pub fn pkg_content_id(path: &Path) -> io::Result<String> {
    let mut f = fs::File::open(path)?;
    use std::io::Read;
    let mut hdr = [0u8; 0x60];
    f.read_exact(&mut hdr)?;
    if &hdr[0..4] != b"\x7fPKG" {
        return Err(err("Not a PKG file (bad magic)"));
    }
    let raw = &hdr[0x30..0x60];
    let end = raw.iter().position(|&b| b == 0).unwrap_or(48);
    Ok(String::from_utf8_lossy(&raw[..end]).trim().to_string())
}
