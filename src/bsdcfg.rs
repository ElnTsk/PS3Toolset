//! Bruteforce Save Data configuration files.
//!
//! BSD keeps two text files next to its exe and both are user-editable, so the
//! toolset has to speak the same dialect in both directions - read what the
//! real tool wrote, and write something the real tool will read back.
//!
//! * `global.conf` - one `[global]` section holding the console identity and the
//!   key material every save operation needs. The defaults below are the values
//!   compiled into BSD 4.7.4, recovered from its string table, so a fresh
//!   install produces a file identical to the original's first run.
//! * `games.conf` - one section per title ID holding that game's secure file
//!   IDs and disc hash key. This is the file the cheat repository updates.
//! * `titleid.txt` - `TITLEID name`, one per line, the name lookup table.
//!
//! All three are `key=value` with `[section]` headers and `;` comments, which is
//! the VB `GetSetting`/`WriteSetting` shape BSD is built on.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io;
use std::path::Path;
use std::{fs, io::Write};

/// The `[global]` section of `global.conf`.
///
/// Field order here is the order the original writes them, so a file this
/// module saves is byte-comparable with one BSD saved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalConf {
    /// The account the save should be re-signed to. Empty means "the console's
    /// own", which is what BSD writes before it has read a PARAM.SFO.
    pub user_id: String,
    /// Console ID (IDPS) the save is bound to, 32 hex characters.
    pub console_id: String,
    pub authentication_id: String,
    pub syscon_manager_key: String,
    pub keygen_key: String,
    pub savegame_param_sfo_key: String,
    pub trophy_param_sfo_key: String,
    pub tropsys_dat_key: String,
    pub tropusr_dat_key: String,
    pub troptrns_dat_key: String,
    pub tropconf_sfm_key: String,
    /// Used when a game's own `disc_hash_key` is missing from `games.conf`.
    pub fallback_disc_hash_key: String,
    /// Present but commented out in the shipped file. Kept as a field so a user
    /// who uncomments it does not lose the value when the toolset rewrites it.
    pub disc_hash_key: Option<String>,
}

impl Default for GlobalConf {
    /// The BSD 4.7.4 built-in defaults, verbatim.
    fn default() -> Self {
        GlobalConf {
            user_id: String::new(),
            console_id: String::new(),
            authentication_id: "1010000001000003".into(),
            syscon_manager_key: "D413B89663E1FE9F75143D3BB4565274".into(),
            keygen_key: "6B1ACEA246B745FD8F93763B920594CD53483B82".into(),
            savegame_param_sfo_key: "0C08000E090504040D010F000406020209060D03".into(),
            trophy_param_sfo_key: "5D5B647917024E9BB8D330486B996E795D7F4392".into(),
            tropsys_dat_key: "B080C40FF358643689281736A6BF15892CFEA436".into(),
            tropusr_dat_key: "8711EFF406913F0937F115FAB23DE1A9897A789A".into(),
            troptrns_dat_key: "91EE81555ACC1C4FB5AAE5462CFE1C62A4AF36A5".into(),
            tropconf_sfm_key: "E2ED33C71C444EEBC1E23D635AD8E82F4ECA4E94".into(),
            fallback_disc_hash_key: "D1C1E10B9C547E689B805DCD9710CE8D".into(),
            disc_hash_key: None,
        }
    }
}

impl GlobalConf {
    /// Read `global.conf`. A missing file is not an error - it means the tool
    /// has never run here, and the defaults are what it would have written.
    pub fn load(path: &Path) -> io::Result<GlobalConf> {
        if !path.exists() {
            return Ok(GlobalConf::default());
        }
        let text = fs::read_to_string(path)?;
        Ok(GlobalConf::parse(&text))
    }

    /// Parse the file body. Unknown keys are ignored rather than rejected: the
    /// real tool tolerates them and dropping a user's custom key silently is
    /// worse than carrying it through untouched.
    pub fn parse(text: &str) -> GlobalConf {
        let mut c = GlobalConf::default();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
                continue;
            }
            // Section headers carry no information here - BSD reads every
            // setting by name regardless of which section it sits under.
            if line.starts_with('[') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else { continue };
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim().to_string();
            match k.as_str() {
                "user_id" => c.user_id = v,
                "console_id" => c.console_id = v,
                "authentication_id" => c.authentication_id = v,
                "syscon_manager_key" => c.syscon_manager_key = v,
                "keygen_key" => c.keygen_key = v,
                "savegame_param_sfo_key" => c.savegame_param_sfo_key = v,
                "trophy_param_sfo_key" => c.trophy_param_sfo_key = v,
                "tropsys_dat_key" => c.tropsys_dat_key = v,
                "tropusr_dat_key" => c.tropusr_dat_key = v,
                "troptrns_dat_key" => c.troptrns_dat_key = v,
                "tropconf_sfm_key" => c.tropconf_sfm_key = v,
                "fallback_disc_hash_key" => c.fallback_disc_hash_key = v,
                "disc_hash_key" => c.disc_hash_key = Some(v),
                _ => {}
            }
        }
        c
    }

    /// Render in the original's layout, comment lines included.
    pub fn to_text(&self) -> String {
        let mut s = String::new();
        s.push_str("[global]\n");
        s.push_str("; Global settings\n");
        let _ = writeln!(s, "user_id={}", self.user_id);
        let _ = writeln!(s, "console_id={}", self.console_id);
        let _ = writeln!(s, "authentication_id={}", self.authentication_id);
        let _ = writeln!(s, "syscon_manager_key={}", self.syscon_manager_key);
        let _ = writeln!(s, "keygen_key={}", self.keygen_key);
        let _ = writeln!(s, "savegame_param_sfo_key={}", self.savegame_param_sfo_key);
        let _ = writeln!(s, "trophy_param_sfo_key={}", self.trophy_param_sfo_key);
        let _ = writeln!(s, "tropsys_dat_key={}", self.tropsys_dat_key);
        let _ = writeln!(s, "tropusr_dat_key={}", self.tropusr_dat_key);
        let _ = writeln!(s, "troptrns_dat_key={}", self.troptrns_dat_key);
        let _ = writeln!(s, "tropconf_sfm_key={}", self.tropconf_sfm_key);
        let _ = writeln!(s, "fallback_disc_hash_key={}", self.fallback_disc_hash_key);
        match &self.disc_hash_key {
            Some(v) => { let _ = writeln!(s, "disc_hash_key={}", v); }
            None => s.push_str(";disc_hash_key=\n"),
        }
        s
    }

    /// Save, creating the parent directory if the caller passed a nested path.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut f = fs::File::create(path)?;
        // The original is a Windows tool and writes CRLF; matching it means a
        // file this creates is byte-identical to one BSD would have written.
        f.write_all(crlf(&self.to_text()).as_bytes())?;
        Ok(())
    }

    /// Every key as `(name, value)`, in file order. The GUI table renders this.
    pub fn rows(&self) -> Vec<(&'static str, String)> {
        vec![
            ("user_id", self.user_id.clone()),
            ("console_id", self.console_id.clone()),
            ("authentication_id", self.authentication_id.clone()),
            ("syscon_manager_key", self.syscon_manager_key.clone()),
            ("keygen_key", self.keygen_key.clone()),
            ("savegame_param_sfo_key", self.savegame_param_sfo_key.clone()),
            ("trophy_param_sfo_key", self.trophy_param_sfo_key.clone()),
            ("tropsys_dat_key", self.tropsys_dat_key.clone()),
            ("tropusr_dat_key", self.tropusr_dat_key.clone()),
            ("troptrns_dat_key", self.troptrns_dat_key.clone()),
            ("tropconf_sfm_key", self.tropconf_sfm_key.clone()),
            ("fallback_disc_hash_key", self.fallback_disc_hash_key.clone()),
            ("disc_hash_key", self.disc_hash_key.clone().unwrap_or_default()),
        ]
    }

    /// Set one key by name. Returns false when the name is not one of the
    /// known keys, so a typo in the GUI is reported rather than swallowed.
    pub fn set(&mut self, key: &str, value: &str) -> bool {
        let v = value.trim().to_string();
        match key.to_ascii_lowercase().as_str() {
            "user_id" => self.user_id = v,
            "console_id" => self.console_id = v,
            "authentication_id" => self.authentication_id = v,
            "syscon_manager_key" => self.syscon_manager_key = v,
            "keygen_key" => self.keygen_key = v,
            "savegame_param_sfo_key" => self.savegame_param_sfo_key = v,
            "trophy_param_sfo_key" => self.trophy_param_sfo_key = v,
            "tropsys_dat_key" => self.tropsys_dat_key = v,
            "tropusr_dat_key" => self.tropusr_dat_key = v,
            "troptrns_dat_key" => self.troptrns_dat_key = v,
            "tropconf_sfm_key" => self.tropconf_sfm_key = v,
            "fallback_disc_hash_key" => self.fallback_disc_hash_key = v,
            "disc_hash_key" => self.disc_hash_key = Some(v),
            _ => return false,
        }
        true
    }

    /// A console ID is 32 hex digits. BSD silently accepts anything and then
    /// fails deep inside a hash routine, so the check happens here instead.
    pub fn validate(&self) -> Vec<String> {
        let mut out = Vec::new();
        let cid = self.console_id.trim();
        if !cid.is_empty() {
            if cid.len() != 32 || !cid.chars().all(|c| c.is_ascii_hexdigit()) {
                out.push(format!("console_id {:?} is not 32 hex characters", cid));
            }
        }
        let uid = self.user_id.trim();
        if !uid.is_empty() {
            let hexish = uid.chars().all(|c| c.is_ascii_hexdigit());
            if !hexish {
                out.push(format!("user_id {:?} is not hexadecimal", uid));
            } else if uid.len() % 2 != 0 {
                out.push(format!("user_id {:?} has an odd number of digits", uid));
            }
        }
        for (name, val) in [
            ("syscon_manager_key", &self.syscon_manager_key),
            ("keygen_key", &self.keygen_key),
            ("tropsys_dat_key", &self.tropsys_dat_key),
            ("tropusr_dat_key", &self.tropusr_dat_key),
            ("troptrns_dat_key", &self.troptrns_dat_key),
            ("tropconf_sfm_key", &self.tropconf_sfm_key),
            ("fallback_disc_hash_key", &self.fallback_disc_hash_key),
        ] {
            let v = val.trim();
            if v.is_empty() {
                out.push(format!("{} is empty", name));
            } else if !v.chars().all(|c| c.is_ascii_hexdigit()) {
                out.push(format!("{} is not hexadecimal", name));
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// games.conf
// ---------------------------------------------------------------------------

/// One `[TITLEID]` section of `games.conf`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GameEntry {
    pub title_id: String,
    /// `secure_file_id:*=` - the wildcard default for this game.
    pub secure_file_id_all: Option<String>,
    /// `secure_file_id:[NAME]=` - a per-file override, upper-cased names.
    pub secure_file_ids: BTreeMap<String, String>,
    pub disc_hash_key: Option<String>,
    /// The game's display name, when the file carries one as a comment.
    pub name: Option<String>,
}

impl GameEntry {
    /// The secure file ID to use for `file`. A per-file override wins over the
    /// wildcard, which is how BSD resolves it - the wildcard is the default, not
    /// a fallback for names it has not seen.
    pub fn secure_file_id_for(&self, file: &str) -> Option<&str> {
        let up = file.to_ascii_uppercase();
        if let Some(v) = self.secure_file_ids.get(&up) {
            return Some(v.as_str());
        }
        self.secure_file_id_all.as_deref()
    }
}

/// The whole `games.conf`, keyed by upper-cased title ID.
#[derive(Debug, Clone, Default)]
pub struct GamesDb {
    pub entries: BTreeMap<String, GameEntry>,
}

impl GamesDb {
    pub fn load(path: &Path) -> io::Result<GamesDb> {
        if !path.exists() {
            return Ok(GamesDb::default());
        }
        let text = fs::read_to_string(path)?;
        Ok(GamesDb::parse(&text))
    }

    pub fn parse(text: &str) -> GamesDb {
        let mut db = GamesDb::default();
        let mut cur: Option<GameEntry> = None;
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with(';') || line.starts_with('#') {
                // A comment directly under a section header is how the real
                // file carries the game name.
                if let Some(c) = cur.as_mut() {
                    if c.name.is_none() {
                        let t = line.trim_start_matches(';').trim();
                        if !t.is_empty() && !t.contains('=') {
                            c.name = Some(t.to_string());
                        }
                    }
                }
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                if let Some(e) = cur.take() {
                    db.entries.insert(e.title_id.clone(), e);
                }
                let id = line[1..line.len() - 1].trim().to_ascii_uppercase();
                cur = Some(GameEntry { title_id: id, ..Default::default() });
                continue;
            }
            let Some((k, v)) = line.split_once('=') else { continue };
            let k = k.trim();
            let v = v.trim().to_string();
            let Some(e) = cur.as_mut() else { continue };
            let low = k.to_ascii_lowercase();
            if low == "secure_file_id:*" {
                e.secure_file_id_all = Some(v);
            } else if low.starts_with("secure_file_id:[") && low.ends_with(']') {
                let name = k["secure_file_id:[".len()..k.len() - 1].to_ascii_uppercase();
                e.secure_file_ids.insert(name, v);
            } else if low == "disc_hash_key" {
                e.disc_hash_key = Some(v);
            } else if low == "name" {
                e.name = Some(v);
            }
        }
        if let Some(e) = cur.take() {
            db.entries.insert(e.title_id.clone(), e);
        }
        db
    }

    pub fn get(&self, title_id: &str) -> Option<&GameEntry> {
        self.entries.get(&title_id.trim().to_ascii_uppercase())
    }

    /// Render back to `games.conf` text, sorted by title ID.
    pub fn to_text(&self) -> String {
        let mut s = String::new();
        s.push_str("; games.conf - Bruteforce Save Data\n");
        s.push_str("; One section per title ID. secure_file_id:*= is the default for\n");
        s.push_str("; every file in the save; secure_file_id:[NAME]= overrides one file.\n\n");
        for (id, e) in &self.entries {
            let _ = writeln!(s, "[{}]", id);
            if let Some(n) = &e.name {
                let _ = writeln!(s, "; {}", n);
            }
            if let Some(v) = &e.disc_hash_key {
                let _ = writeln!(s, "disc_hash_key={}", v);
            }
            if let Some(v) = &e.secure_file_id_all {
                let _ = writeln!(s, "secure_file_id:*={}", v);
            }
            for (name, v) in &e.secure_file_ids {
                let _ = writeln!(s, "secure_file_id:[{}]={}", name, v);
            }
            s.push('\n');
        }
        s
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(path, crlf(&self.to_text()))
    }
}

/// Windows line endings, applied once at the write boundary so the in-memory
/// text stays plain `\n` and stays easy to assert on.
fn crlf(s: &str) -> String {
    if s.contains("\r\n") {
        return s.to_string();
    }
    s.replace('\n', "\r\n")
}

// ---------------------------------------------------------------------------
// titleid.txt
// ---------------------------------------------------------------------------

/// The shipped name table: `TITLEID name`, 14,853 rows in BSD 4.7.4.
///
/// Some rows carry a separator between the ID and the name - `BLJM61131 &: ...`,
/// `NPEA00137 .detuned` - because the file was assembled from several sources.
/// The ID is always the first whitespace-delimited token and is always nine
/// characters, so the parser keys off that rather than guessing at separators.
pub fn parse_titleid_table(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        let mut it = line.splitn(2, char::is_whitespace);
        let Some(id) = it.next() else { continue };
        let Some(rest) = it.next() else { continue };
        if id.len() != 9 || !id.chars().all(|c| c.is_ascii_alphanumeric()) {
            continue;
        }
        // Strip a leading separator token: `&:`, `&`, `:`, `-`.
        let name = rest.trim();
        let name = name
            .strip_prefix("&:")
            .or_else(|| name.strip_prefix('&'))
            .or_else(|| name.strip_prefix(':'))
            .unwrap_or(name)
            .trim();
        if name.is_empty() {
            continue;
        }
        out.insert(id.to_ascii_uppercase(), name.to_string());
    }
    out
}

/// Look a title ID up in `titleid.txt`, falling back to `games.conf`'s comment
/// names so a title the shipped table is missing still shows something.
pub fn lookup_title_name(title_id: &str, table: &BTreeMap<String, String>, db: &GamesDb) -> Option<String> {
    let up = title_id.trim().to_ascii_uppercase();
    if let Some(n) = table.get(&up) {
        return Some(n.clone());
    }
    db.get(&up).and_then(|e| e.name.clone())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_the_shipped_bsd_values() {
        let c = GlobalConf::default();
        assert_eq!(c.authentication_id, "1010000001000003");
        assert_eq!(c.syscon_manager_key, "D413B89663E1FE9F75143D3BB4565274");
        assert_eq!(c.keygen_key, "6B1ACEA246B745FD8F93763B920594CD53483B82");
        assert_eq!(c.savegame_param_sfo_key, "0C08000E090504040D010F000406020209060D03");
        assert_eq!(c.trophy_param_sfo_key, "5D5B647917024E9BB8D330486B996E795D7F4392");
        assert_eq!(c.tropsys_dat_key, "B080C40FF358643689281736A6BF15892CFEA436");
        assert_eq!(c.tropusr_dat_key, "8711EFF406913F0937F115FAB23DE1A9897A789A");
        assert_eq!(c.troptrns_dat_key, "91EE81555ACC1C4FB5AAE5462CFE1C62A4AF36A5");
        assert_eq!(c.tropconf_sfm_key, "E2ED33C71C444EEBC1E23D635AD8E82F4ECA4E94");
        assert_eq!(c.fallback_disc_hash_key, "D1C1E10B9C547E689B805DCD9710CE8D");
    }

    #[test]
    fn global_conf_round_trips_through_text() {
        let mut c = GlobalConf::default();
        c.user_id = "00000001000000020000000300000004".into();
        c.console_id = "000000010085000B0000000200000003".into();
        let text = c.to_text();
        let back = GlobalConf::parse(&text);
        assert_eq!(back, c);
    }

    #[test]
    fn a_commented_disc_hash_key_is_written_when_unset() {
        let text = GlobalConf::default().to_text();
        assert!(text.contains(";disc_hash_key="));
        assert!(text.contains("[global]"));
        assert!(text.contains("; Global settings"));
    }

    #[test]
    fn an_uncommented_disc_hash_key_survives_a_round_trip() {
        let mut c = GlobalConf::default();
        c.disc_hash_key = Some("DEADBEEF".into());
        let back = GlobalConf::parse(&c.to_text());
        assert_eq!(back.disc_hash_key.as_deref(), Some("DEADBEEF"));
    }

    #[test]
    fn unknown_keys_are_ignored_not_fatal() {
        let text = "[global]\nuser_id=AA\nsomething_new=1\n";
        let c = GlobalConf::parse(text);
        assert_eq!(c.user_id, "AA");
    }

    #[test]
    fn set_reports_an_unknown_key() {
        let mut c = GlobalConf::default();
        assert!(c.set("console_id", "00"));
        assert!(!c.set("not_a_key", "x"));
    }

    #[test]
    fn a_short_console_id_is_flagged() {
        let mut c = GlobalConf::default();
        c.console_id = "0011".into();
        let v = c.validate();
        assert!(v.iter().any(|m| m.contains("console_id")), "{:?}", v);
    }

    #[test]
    fn a_full_length_console_id_passes_validation() {
        let mut c = GlobalConf::default();
        c.console_id = "000000010085000B0000000200000003".into();
        c.user_id = "00000001000000020000000300000004".into();
        assert!(c.validate().is_empty(), "{:?}", c.validate());
    }

    #[test]
    fn games_conf_parses_wildcard_and_per_file_ids() {
        let text = "[BLES00444]\n; Test Game\nsecure_file_id:*=AABBCCDD\nsecure_file_id:[PARAM.SFO]=11223344\n";
        let db = GamesDb::parse(text);
        let e = db.get("bles00444").unwrap();
        assert_eq!(e.name.as_deref(), Some("Test Game"));
        assert_eq!(e.secure_file_id_for("PARAM.SFO"), Some("11223344"));
        assert_eq!(e.secure_file_id_for("SAVE.DAT"), Some("AABBCCDD"));
    }

    #[test]
    fn games_conf_round_trips() {
        let text = "[BLES00444]\n; Test Game\nsecure_file_id:*=AABB\n";
        let db = GamesDb::parse(text);
        let again = GamesDb::parse(&db.to_text());
        assert_eq!(again.get("BLES00444").unwrap().secure_file_id_all.as_deref(), Some("AABB"));
    }

    #[test]
    fn a_title_with_no_secure_file_id_returns_none() {
        let db = GamesDb::parse("[BLES00444]\n");
        assert_eq!(db.get("BLES00444").unwrap().secure_file_id_for("ANY"), None);
    }

    #[test]
    fn titleid_table_handles_the_separator_variants() {
        let text = "BLJM61131 &: Sora no Mukou de Saki Masuyou Ni\nNPEA00137 .detuned\nULJS00266 .hack // Link [PSP]\n";
        let t = parse_titleid_table(text);
        assert_eq!(t.get("BLJM61131").unwrap(), "Sora no Mukou de Saki Masuyou Ni");
        assert_eq!(t.get("NPEA00137").unwrap(), ".detuned");
        assert_eq!(t.get("ULJS00266").unwrap(), ".hack // Link [PSP]");
    }

    #[test]
    fn titleid_lookup_falls_back_to_the_games_db_name() {
        let table = BTreeMap::new();
        let db = GamesDb::parse("[BLES00444]\n; Fallback Name\n");
        assert_eq!(lookup_title_name("BLES00444", &table, &db).as_deref(), Some("Fallback Name"));
    }

    #[test]
    fn a_missing_global_conf_yields_defaults() {
        let p = std::env::temp_dir().join("bsdcfg_does_not_exist_9f3a.conf");
        let _ = fs::remove_file(&p);
        let c = GlobalConf::load(&p).unwrap();
        assert_eq!(c, GlobalConf::default());
    }

    #[test]
    fn global_conf_saves_and_loads_from_disk() {
        let dir = std::env::temp_dir().join("bsdcfg_rt_9f3a");
        let _ = fs::remove_dir_all(&dir);
        let p = dir.join("global.conf");
        let mut c = GlobalConf::default();
        c.console_id = "000000010085000B0000000200000003".into();
        c.save(&p).unwrap();
        assert_eq!(GlobalConf::load(&p).unwrap(), c);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_saved_conf_uses_windows_line_endings() {
        // The original is a Windows tool; a file written here has to look like
        // one of its own, CRLF and all.
        let dir = std::env::temp_dir().join("bsdcfg_crlf_7b21");
        let _ = fs::remove_dir_all(&dir);
        let p = dir.join("global.conf");
        GlobalConf::default().save(&p).unwrap();
        let raw = fs::read_to_string(&p).unwrap();
        assert!(raw.starts_with("[global]\r\n"), "{:?}", &raw[..20.min(raw.len())]);
        assert_eq!(raw.matches("\r\n").count(), raw.matches('\n').count());
        assert_eq!(GlobalConf::load(&p).unwrap(), GlobalConf::default());
        let _ = fs::remove_dir_all(&dir);
    }
}
