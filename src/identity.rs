//! Console identity: the EID root key and the PSN id.
//!
//! Two values the licence side of the toolset runs on. Both are asked for on
//! launch and both are checked for *shape* only - a format check is the whole
//! claim this module makes.
//!
//! There is no oracle for either one. A wrong-but-well-formed EID root key
//! cannot be told from a right one without a console's EID0 or a flash dump, and
//! a PSN id has no checksum at all. What can be checked is what always can:
//! length, alphabet, and the handful of placeholder values that people paste
//! when they are skipping a field. Everything past that passes, because the
//! alternative is a gate that rejects real keys.
//!
//! Both values are remembered on disk once the prompt's Continue is clicked:
//! `%APPDATA%\PS3AIO\identity.txt`, beside the theme and language files, so an
//! update or a fresh exe keeps them and the prompt asks only once. Delete data
//! in Settings, General removes the file and the session copy together.
//!
//! Nothing here writes on its own - `save_to` only runs when the caller says
//! so (Continue in the prompt). `decode` re-checks on every load, so a
//! hand-edited or truncated file is treated as absent and the prompt asks
//! again rather than handing a malformed key to a tool.

/// The EID root key, checked and normalised.
///
/// The file a console dumps (`/dev_hdd0/eid_root_key`) is 48 bytes: a 32-byte
/// AES key followed by its 16-byte IV. People paste the whole file, or just the
/// key half, or the key half off a wiki. All three are the same key, so all
/// three are accepted and the byte count is kept so the caller knows whether an
/// IV came with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EidKey {
    /// Lowercase hex, no separators, no prefix.
    pub hex: String,
    /// 32 for the key alone, 48 for a dumped file.
    pub bytes: usize,
}

impl EidKey {
    /// True when the paste carried the IV as well as the key.
    pub fn has_iv(&self) -> bool {
        self.bytes == 48
    }

    /// Four groups of the first eight bytes, then `...`. Enough to tell two
    /// keys apart in a screenshot without publishing either one.
    pub fn masked(&self) -> String {
        let head = &self.hex[..self.hex.len().min(8)];
        format!("{}...", head)
    }

    /// One line for the status area under the field.
    pub fn describe(&self) -> String {
        if self.has_iv() {
            format!("Passed - 32-byte key + 16-byte IV ({} hex digits)", self.hex.len())
        } else {
            format!("Passed - 32-byte key ({} hex digits)", self.hex.len())
        }
    }
}

/// Lowercase the hex and drop every separator a person might paste along with
/// it: `0x`, spaces, tabs, newlines, colons, dashes, underscores, commas.
///
/// Separators are stripped rather than rejected because every dump tool on the
/// planet formats these differently, and a key that is right except for its
/// punctuation is a key.
pub fn strip_hex(input: &str) -> String {
    let trimmed = input.trim();
    let body = match trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
        Some(rest) => rest,
        None => trimmed,
    };
    body.chars()
        .filter(|c| !matches!(c, ' ' | '\t' | '\r' | '\n' | ':' | '-' | '_' | ',' | '.'))
        .flat_map(|c| c.to_lowercase())
        .collect()
}

/// The first character in `hex` that is not a hex digit, if any.
fn first_bad(hex: &str) -> Option<char> {
    hex.chars().find(|c| !c.is_ascii_hexdigit())
}

/// True when every byte is the same, which is what a placeholder looks like.
///
/// An odd number of digits cannot be a set of bytes, so it is not judged here -
/// the length check in the caller owns that case.
fn is_placeholder(hex: &str) -> bool {
    if hex.len() % 2 != 0 {
        return false;
    }
    let mut bytes = hex.as_bytes().chunks_exact(2).map(|p| {
        let hi = (p[0] as char).to_digit(16).unwrap_or(0) as u8;
        let lo = (p[1] as char).to_digit(16).unwrap_or(0) as u8;
        (hi << 4) | lo
    });
    match bytes.next() {
        None => true,
        Some(first) => bytes.all(|b| b == first),
    }
}

/// Check an EID root key.
///
/// Accepted: 64 hex digits (the 32-byte key) or 96 hex digits (key + IV, the
/// shape of the dumped file). Separators, `0x`, and case are all tolerated.
///
/// Rejected: empty, non-hex, any other length, and a key of one repeated byte.
/// A repeated-byte key is a placeholder - it is what a form gets pasted when
/// somebody is clicking through, and telling them it passed would teach them the
/// checker does nothing.
pub fn check_eid_root_key(input: &str) -> Result<EidKey, String> {
    let hex = strip_hex(input);
    if hex.is_empty() {
        return Err("Enter the EID root key.".into());
    }
    if let Some(c) = first_bad(&hex) {
        return Err(format!("'{}' is not a hex digit.", c));
    }
    let bytes = match hex.len() {
        64 => 32,
        96 => 48,
        n => {
            return Err(format!(
                "Wrong length: {} hex digits. Expected 64 (32-byte key) or 96 (key + IV, the dumped file).",
                n
            ))
        }
    };
    if is_placeholder(&hex) {
        return Err("Every byte is identical - that is a placeholder, not a key.".into());
    }
    Ok(EidKey { hex, bytes })
}

/// Check a PSN id.
///
/// 16 hex digits, nothing else. There is no checksum and no reference to check
/// against, so a well-formed value passes whether or not it was ever issued.
pub fn check_psn_id(input: &str) -> Result<String, String> {
    let hex = strip_hex(input);
    if hex.is_empty() {
        return Err("Enter the PSN ID.".into());
    }
    if let Some(c) = first_bad(&hex) {
        return Err(format!("'{}' is not a hex digit.", c));
    }
    if hex.len() != 16 {
        return Err(format!(
            "Wrong length: {} hex digits. Expected 16.",
            hex.len()
        ));
    }
    // One nibble repeated sixteen times is a field somebody tabbed through, not
    // an account. Refused for the same reason a placeholder key is refused: a
    // pass here would be a lie about a check that is already only a shape test.
    let first = hex.chars().next().unwrap_or('0');
    if hex.chars().all(|c| c == first) {
        return Err("Every digit is the same - that is a placeholder, not a PSN ID.".into());
    }
    // The PSN id is shown upper-case everywhere it surfaces (footer line,
    // prompts, reports). hex_encode-style lowercasing made it read lower-case
    // for no reason.
    Ok(hex.to_ascii_uppercase())
}

/// Largest file accepted as an `eid_root_key`. The real one is 48 bytes; a
/// megabyte of anything is not a key file and does not deserve a hex dump in an
/// input box.
pub const MAX_KEY_FILE: usize = 1024 * 1024;

/// Hex, lowercase, two digits per byte.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Read the raw bytes of an `eid_root_key` file.
///
/// The console writes 48 bytes at `/dev_hdd0/eid_root_key`: a 32-byte AES key
/// and its 16-byte IV. Dumps of just the key half exist, so 32 is accepted too.
/// A file of hex text saved out of a hex editor is also accepted, because that
/// is what half the guides produce.
pub fn key_from_bytes(bytes: &[u8]) -> Result<EidKey, String> {
    if bytes.is_empty() {
        return Err("That file is empty.".into());
    }
    if bytes.len() > MAX_KEY_FILE {
        return Err(format!(
            "{} bytes - far too big to be an eid_root_key file.",
            bytes.len()
        ));
    }
    // Hex text, not raw bytes. Only worth trying when the whole file is ASCII.
    if let Ok(text) = std::str::from_utf8(bytes) {
        let stripped = strip_hex(text);
        if stripped.len() == 64 || stripped.len() == 96 {
            return check_eid_root_key(text);
        }
    }
    match bytes.len() {
        32 | 48 => {}
        n => {
            return Err(format!(
                "{} bytes. An eid_root_key file is 32 bytes (key) or 48 (key + IV).",
                n
            ))
        }
    }
    check_eid_root_key(&hex_encode(bytes))
}

/// [`key_from_bytes`] for a path on disk. Bound before reading, so a path
/// pointing at something enormous is refused instead of loaded.
pub fn key_from_file(path: &std::path::Path) -> Result<EidKey, String> {
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("Cannot read {}: {}", path.display(), e))?;
    if meta.len() > MAX_KEY_FILE as u64 {
        return Err(format!(
            "{} is {} bytes - far too big to be an eid_root_key file.",
            path.display(),
            meta.len()
        ));
    }
    let bytes = std::fs::read(path)
        .map_err(|e| format!("Cannot read {}: {}", path.display(), e))?;
    key_from_bytes(&bytes)
}

/// Decode hex into bytes. `None` on an odd length or a non-hex digit - callers
/// only ever pass hex that already came out of a checker.
pub fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return None;
    }
    let b = hex.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    for p in b.chunks_exact(2) {
        let hi = (p[0] as char).to_digit(16)? as u8;
        let lo = (p[1] as char).to_digit(16)? as u8;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

/// A result line for the area under a field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    pub ok: bool,
    pub text: String,
}

impl Status {
    pub fn pass(text: String) -> Self {
        Self { ok: true, text }
    }
    pub fn fail(text: String) -> Self {
        Self { ok: false, text }
    }
}

/// What the launch prompt is holding while the reader types.
#[derive(Default, Clone)]
pub struct Form {
    pub eid: String,
    pub psn: String,
    /// What the last dropped or browsed key file was, so the reader can see
    /// which file filled the field. A path, never the key itself.
    pub key_file: Option<String>,
    /// Why the last key file was refused. Cleared on the next successful load.
    pub key_error: Option<String>,
}

impl Form {
    /// Live status for the EID field. `None` while the field is still empty, so
    /// a fresh prompt does not open covered in red.
    pub fn eid_status(&self) -> Option<Status> {
        if self.eid.trim().is_empty() {
            return None;
        }
        Some(match check_eid_root_key(&self.eid) {
            Ok(k) => Status::pass(k.describe()),
            Err(e) => Status::fail(e),
        })
    }

    pub fn psn_status(&self) -> Option<Status> {
        if self.psn.trim().is_empty() {
            return None;
        }
        Some(match check_psn_id(&self.psn) {
            Ok(_) => Status::pass("Passed - 16 hex digits (format only)".to_string()),
            Err(e) => Status::fail(e),
        })
    }

    /// Fill the EID field from a key file on disk.
    ///
    /// A dropped `eid_root_key` is 48 raw bytes - it cannot go in a text box
    /// that wants hex, and asking the reader to hex-dump it themselves is the
    /// step where this prompt becomes a chore. So the file is read here and the
    /// hex goes in the field: one code path, the same checker, and the reader
    /// can see what was taken from the file.
    ///
    /// The path is kept, the key stays out of it.
    pub fn load_key_file(&mut self, path: &std::path::Path) -> Result<(), String> {
        match key_from_file(path) {
            Ok(k) => {
                self.eid = k.hex.clone();
                self.key_file = Some(
                    path.file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("key file")
                        .to_string(),
                );
                self.key_error = None;
                Ok(())
            }
            Err(e) => {
                self.key_error = Some(e.clone());
                Err(e)
            }
        }
    }

    /// Fill the EID field from bytes already in hand (the drop path hands over
    /// the bytes once; the browser hands over a path).
    pub fn load_key_bytes(&mut self, name: &str, bytes: &[u8]) -> Result<(), String> {
        match key_from_bytes(bytes) {
            Ok(k) => {
                self.eid = k.hex.clone();
                self.key_file = Some(name.to_string());
                self.key_error = None;
                Ok(())
            }
            Err(e) => {
                self.key_error = Some(e.clone());
                Err(e)
            }
        }
    }

    /// The EID root key as the file the console keeps: 32 raw bytes for the key
    /// alone, 48 for key + IV.
///
/// This is the export that matters. Every other PS3 tool on the reader's shelf
/// takes the dump, not a hex string, and a key that only exists inside this
/// process is a key they have to retype somewhere else.
pub fn key_bytes(&self) -> Option<Vec<u8>> {
    let k = check_eid_root_key(&self.eid).ok()?;
    hex_decode(&k.hex)
}

/// Both fields pass. Continue is enabled on this and nothing else.
    pub fn ready(&self) -> bool {
        check_eid_root_key(&self.eid).is_ok() && check_psn_id(&self.psn).is_ok()
    }

    /// The checked identity, or the first thing wrong with it.
    pub fn commit(&self) -> Result<Identity, String> {
        let eid = check_eid_root_key(&self.eid)?;
        let psn = check_psn_id(&self.psn)?;
        Ok(Identity { eid, psn })
    }
}

/// What the session runs on once the prompt is accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub eid: EidKey,
    pub psn: String,
}

impl Identity {
    /// One line for the sidebar footer: enough to confirm the right console is
    /// loaded, not enough to leak it. The PSN id is not secret the way the key
    /// is, but it is still an account handle, so it gets the same treatment.
    pub fn footer_line(&self) -> String {
        format!("keys {} / PSN {}...", self.eid.masked(), &self.psn[..4])
    }
}

/// File name under `%APPDATA%\PS3AIO\` that remembers the identity.
pub const FILE_NAME: &str = "identity.txt";

/// The text saved to disk: two `key=value` lines, the key in its normalised
/// hex so a reload goes through the same checkers the prompt uses.
pub fn encode(id: &Identity) -> String {
    format!("eid={}\npsn={}\n", id.eid.hex, id.psn)
}

/// Parse text written by [`encode`] (or typed by hand in the same shape).
/// Both values go through `check_eid_root_key` / `check_psn_id`, so a
/// hand-edited file cannot smuggle a malformed key past the gate - it reads as
/// absent and the prompt asks again.
pub fn decode(text: &str) -> Option<Identity> {
    let mut eid = None;
    let mut psn = None;
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else { continue };
        match k.trim() {
            "eid" => eid = Some(v.trim()),
            "psn" => psn = Some(v.trim()),
            _ => {}
        }
    }
    let eid = check_eid_root_key(eid?).ok()?;
    let psn = check_psn_id(psn?).ok()?;
    Some(Identity { eid, psn })
}

/// Write the identity to `path`, creating its folder if needed.
pub fn save_to(path: &std::path::Path, id: &Identity) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            std::fs::create_dir_all(dir)?;
        }
    }
    std::fs::write(path, encode(id))
}

/// Read the identity back. A missing, unreadable or malformed file is `None`:
/// the launch prompt then asks again, which is the same state as a first run.
pub fn load_from(path: &std::path::Path) -> Option<Identity> {
    decode(&std::fs::read_to_string(path).ok()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY32: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    const KEY48: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\
                          fedcba9876543210fedcba9876543210";

    #[test]
    fn a_32_byte_key_passes() {
        let k = check_eid_root_key(KEY32).expect("32-byte key");
        assert_eq!(k.bytes, 32);
        assert!(!k.has_iv());
        assert_eq!(k.hex.len(), 64);
    }

    #[test]
    fn the_dumped_48_byte_file_passes_and_reports_its_iv() {
        let k = check_eid_root_key(KEY48).expect("48-byte key");
        assert_eq!(k.bytes, 48);
        assert!(k.has_iv());
        assert!(k.describe().contains("IV"));
    }

    #[test]
    fn separators_prefix_and_case_are_stripped() {
        let colon = "00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff\
                     00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff";
        let spaced = "0x00112233 44556677 8899aabb ccddeeff 00112233 44556677 8899aabb ccddeeff";
        let upper = KEY32.to_uppercase();
        for input in [colon, spaced, upper.as_str()] {
            let k = check_eid_root_key(input).unwrap_or_else(|e| panic!("{input}: {e}"));
            assert_eq!(k.hex, KEY32);
        }
    }

    #[test]
    fn a_short_or_long_key_names_both_legal_lengths() {
        let mut long = KEY32.to_string();
        long.push_str("00");
        for bad in [&KEY32[..60], long.as_str()] {
            let e = check_eid_root_key(bad).expect_err("bad length");
            assert!(e.contains("64"), "{e}");
            assert!(e.contains("96"), "{e}");
        }
    }

    #[test]
    fn a_non_hex_character_is_named() {
        let bad = format!("{}zz", &KEY32[..62]);
        let e = check_eid_root_key(&bad).expect_err("non-hex");
        assert!(e.contains("'z'"), "{e}");
    }

    #[test]
    fn an_empty_field_says_so() {
        assert!(check_eid_root_key("   ").is_err());
        assert!(check_eid_root_key("0x").is_err());
    }

    #[test]
    fn a_placeholder_key_is_refused() {
        assert!(check_eid_root_key(&"00".repeat(32)).is_err());
        assert!(check_eid_root_key(&"ff".repeat(32)).is_err());
        assert!(check_eid_root_key(&"aa".repeat(48)).is_err());
    }

    #[test]
    fn a_psn_id_is_sixteen_hex_digits() {
        assert_eq!(check_psn_id("0123456789abcdef").unwrap(), "0123456789ABCDEF");
        assert_eq!(check_psn_id("0123 4567 89AB CDEF").unwrap(), "0123456789ABCDEF");
        assert!(check_psn_id("0123456789abcde").is_err());
        assert!(check_psn_id("0123456789abcdef0").is_err());
        assert!(check_psn_id("0123456789abcdeg").is_err());
        assert!(check_psn_id("0000000000000000").is_err());
    }

    #[test]
    fn the_form_only_opens_the_door_on_two_passing_fields() {
        let mut f = Form {
            eid: KEY32.into(),
            psn: "0123456789abcdef".into(),
            ..Default::default()
        };
        assert!(f.ready());
        assert!(f.eid_status().unwrap().ok);
        assert!(f.psn_status().unwrap().ok);
        assert_eq!(f.commit().unwrap().psn, "0123456789ABCDEF");

        f.psn = "1234".into();
        assert!(!f.ready());
        assert!(f.psn_status().unwrap().text.contains("16"));
        assert!(f.commit().is_err());
    }

    #[test]
    fn an_empty_field_is_not_red_before_it_is_touched() {
        let f = Form::default();
        assert!(f.eid_status().is_none());
        assert!(f.psn_status().is_none());
        assert!(!f.ready());
    }

    #[test]
    fn the_footer_line_shows_eight_hex_digits_and_four_of_the_psn_id() {
        let id = Identity {
            eid: check_eid_root_key(KEY32).unwrap(),
            psn: "0123456789abcdef".into(),
        };
        assert_eq!(id.footer_line(), "keys 00112233... / PSN 0123...");
        // The stored id keeps its case through the footer.
        let up = Identity { eid: check_eid_root_key(KEY32).unwrap(), psn: "0123456789ABCDEF".into() };
        assert_eq!(up.footer_line(), "keys 00112233... / PSN 0123...");
    }

    #[test]
    fn masking_a_very_short_key_does_not_panic() {
        // Belt and braces: `masked` slices, and a caller could hand it a key
        // that passed a check this module no longer performs.
        let k = EidKey { hex: "ab".into(), bytes: 1 };
        assert_eq!(k.masked(), "ab...");
    }

    #[test]
    fn hex_round_trips_through_bytes() {
        let key = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let bytes = hex_decode(key).expect("decode");
        assert_eq!(bytes.len(), 32);
        assert_eq!(hex_encode(&bytes), key);
        assert!(hex_decode("abc").is_none());
        assert!(hex_decode("zz").is_none());
    }

    #[test]
    fn the_dumped_file_is_read_as_a_key() {
        // What Rebug Toolbox writes: 32 bytes of key, 16 of IV.
        let mut raw = Vec::new();
        for b in 0u8..48 {
            raw.push(b.wrapping_mul(7).wrapping_add(3));
        }
        let k = key_from_bytes(&raw).expect("48 raw bytes");
        assert_eq!(k.bytes, 48);
        assert!(k.has_iv());
        assert_eq!(k.hex, hex_encode(&raw));
    }

    #[test]
    fn the_key_half_alone_is_read_as_a_key() {
        let raw: Vec<u8> = (0u8..32).map(|b| b.wrapping_mul(11).wrapping_add(5)).collect();
        let k = key_from_bytes(&raw).expect("32 raw bytes");
        assert_eq!(k.bytes, 32);
        assert!(!k.has_iv());
    }

    #[test]
    fn a_hex_dump_saved_to_disk_is_read_as_a_key() {
        // Half the guides in circulation have the reader paste the key into a
        // text file and save it. That file has to work.
        let text = format!("{}\n", KEY32.to_uppercase().replace("", "")).trim().to_string();
        let k = key_from_bytes(text.as_bytes()).expect("hex text");
        assert_eq!(k.hex, KEY32);
    }

    #[test]
    fn a_file_of_the_wrong_size_says_both_legal_sizes() {
        let e = key_from_bytes(&[0x11u8; 20]).expect_err("20 bytes");
        assert!(e.contains("32"), "{e}");
        assert!(e.contains("48"), "{e}");
        assert!(key_from_bytes(&[]).unwrap_err().contains("empty"));
    }

    #[test]
    fn a_dropped_file_fills_the_field_and_names_itself() {
        let raw: Vec<u8> = (0u8..48).map(|b| b.wrapping_mul(13).wrapping_add(1)).collect();
        let mut f = Form::default();
        f.load_key_bytes("eid_root_key.bin", &raw).expect("load");
        assert_eq!(f.key_file.as_deref(), Some("eid_root_key.bin"));
        assert_eq!(f.eid, hex_encode(&raw));
        assert!(f.eid_status().unwrap().ok);
        assert_eq!(f.key_bytes().unwrap(), raw);
    }

    #[test]
    fn a_refused_file_leaves_the_field_alone() {
        let mut f = Form::default();
        f.eid = KEY32.into();
        let e = f.load_key_bytes("photo.jpg", &[0xffu8; 9]).expect_err("9 bytes");
        assert!(!e.is_empty());
        assert_eq!(f.eid, KEY32, "the good key stays in the field");
        assert_eq!(f.key_error.as_deref(), Some(e.as_str()));
        assert!(f.key_file.is_none());
    }

    #[test]
    fn a_failed_file_clears_the_error_on_the_next_good_one() {
        let mut f = Form::default();
        assert!(f.load_key_bytes("x", &[1u8; 3]).is_err());
        assert!(f.key_error.is_some());
        let raw: Vec<u8> = (0u8..48).map(|b| b.wrapping_mul(3).wrapping_add(9)).collect();
        f.load_key_bytes("eid_root_key.bin", &raw).expect("load");
        assert!(f.key_error.is_none());
    }

    fn sample_identity() -> Identity {
        Identity {
            eid: check_eid_root_key(KEY32).unwrap(),
            psn: "0123456789ABCDEF".into(),
        }
    }

    #[test]
    fn an_identity_round_trips_through_its_text_form() {
        let id = sample_identity();
        let text = encode(&id);
        assert!(text.contains("eid="), "{text}");
        assert!(text.contains("psn=0123456789ABCDEF"), "{text}");
        assert_eq!(decode(&text), Some(id));
    }

    #[test]
    fn identity_text_tolerates_crlf_and_spaces() {
        let id = sample_identity();
        let messy = encode(&id).replace('\n', "\r\n").replace("eid=", "eid = ");
        assert_eq!(decode(&messy), Some(id));
    }

    #[test]
    fn a_tampered_identity_file_is_refused() {
        // A hand edit that breaks either checker must read as absent, not as a
        // pass - the load path is the same gate the prompt uses.
        let id = sample_identity();
        let good = encode(&id);
        for bad in [
            good.replace(KEY32, "zz"),
            good.replace(KEY32, &KEY32[..60]),
            good.replace("psn=0123456789ABCDEF", "psn=1234"),
            good.replace("psn=0123456789ABCDEF", "psn=0000000000000000"),
            "eid=00\n".to_string(),
            "".to_string(),
            "just some words".to_string(),
        ] {
            assert!(decode(&bad).is_none(), "accepted: {bad:?}");
        }
    }

    #[test]
    fn save_and_load_round_trip_on_disk() {
        let p = std::env::temp_dir()
            .join(format!("ps3aio_identity_roundtrip_{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&p);
        assert!(load_from(&p).is_none(), "a missing file is absent");

        let id = sample_identity();
        save_to(&p, &id).expect("save");
        assert_eq!(load_from(&p), Some(id));

        std::fs::write(&p, "eid=nope\npsn=nope\n").expect("tamper");
        assert!(load_from(&p).is_none(), "a corrupt file is absent");
        let _ = std::fs::remove_file(&p);
        assert!(load_from(&p).is_none(), "deleting the file forgets it");
    }
}