//! What the toolset does when Windows hands it a file.
//!
//! Two jobs live here. The first is the association table: which extension
//! opens which tool, and the `HKEY_CURRENT_USER\Software\Classes` writes that
//! put the toolset in Explorer's "Open with" list and on the right-click menu.
//! Everything is per-user - no elevation, no machine-wide keys, and removal is
//! the same set of paths deleted.
//!
//! The second is the data folder. A toolset shipped as one exe has nowhere to
//! keep the files that are meant to be edited by hand - the scetool key table
//! and the games database - so they live in `%APPDATA%\PS3AIO` from first run
//! on. A missing file is not an error: the copies compiled into the binary are
//! the same data. Settings (theme, language) and the association manifest live
//! in the registry, not as txt files; a pre-registry assoc.txt is imported once.

use std::path::{Path, PathBuf};

/// Folder under `%APPDATA%` / `%LOCALAPPDATA%`. Same name in both places so a
/// reader looking for "where does this keep things" finds one answer.
pub const DIR: &str = "PS3AIO";

/// Programmatic name Windows uses for the application and its capabilities.
const APP_KEY: &str = "PS3AIO";

pub const DISPLAY_NAME: &str = "PS3 All-in-One Toolset";

/// One row of the association table.
pub struct Kind {
    /// Extension without the dot, lowercase.
    pub ext: &'static str,
    /// What Explorer prints in the "Open with" list.
    pub label: &'static str,
    /// The tool this extension opens.
    pub tool: &'static str,
    /// `true` only for the extension we invented. Every other row leaves the
    /// reader's existing default handler alone and only offers itself.
    pub ours: bool,
}

/// Every extension the toolset claims, in the order the panel lists them.
///
/// The tools are the read-only ones on purpose: double-clicking a `.pkg` and
/// having 4 GB unpacked somewhere unasked is a worse first impression than a
/// viewer that lists what is inside and lets the reader choose.
pub const KINDS: &[Kind] = &[
    Kind { ext: "pkg",         label: "PS3 Package",            tool: "PKG Viewer",          ours: false },
    Kind { ext: "self",        label: "PS3 SELF executable",    tool: "Eboot Info",          ours: false },
    Kind { ext: "bin",         label: "PS3 EBOOT.BIN",          tool: "Eboot Info",          ours: false },
    Kind { ext: "sprx",        label: "PS3 SPRX module",        tool: "Eboot Info",          ours: false },
    Kind { ext: "elf",         label: "PS3 / PPE ELF",          tool: "Eboot Info",          ours: false },
    Kind { ext: "sfo",         label: "PARAM.SFO",              tool: "SFO Editor",          ours: false },
    Kind { ext: "sfb",         label: "Disc SFB (PS3_DISC.SFB)", tool: "Disc SFB Editor",    ours: false },
    Kind { ext: "sfm",         label: "PS3 trophy config (TROPCONF.SFM)", tool: "SFM Editor", ours: false },
    Kind { ext: "pup",         label: "PS3 firmware update",    tool: "PUP Viewer",          ours: false },
    Kind { ext: "iso",         label: "PS3 disc image",         tool: "ISO Inspector",       ours: false },
    Kind { ext: "psarc",       label: "PS3 PSARC archive",      tool: "List PSARC",          ours: false },
    Kind { ext: "edat",        label: "PS3 EDAT",               tool: "EDAT NPD Inspector",  ours: false },
    Kind { ext: "sdat",        label: "PS3 SDAT",               tool: "EDAT NPD Inspector",  ours: false },
    Kind { ext: "rap",         label: "PS3 RAP licence",        tool: "RAP to KLIC",         ours: false },
    Kind { ext: "rif",         label: "PS3 RIF licence",        tool: "RIF to RAP",          ours: false },
    Kind { ext: "pfd",         label: "PARAM.PFD hash index",   tool: "PARAM.PFD Resign",    ours: false },
    Kind { ext: "ps3savepatch", label: "PS3 save patch script", tool: "BSD Patch Apply",     ours: false },
    Kind { ext: "ps3aio",      label: "PS3 AIO job",            tool: "",                    ours: true },
];

/// The extension this toolset owns outright.
pub const OURS: &str = "ps3aio";

/// The row for an extension, if the table has one. Case and the dot are both
/// optional, because Explorer passes `%1` with whatever case the file had.
pub fn kind_for_ext(ext: &str) -> Option<&'static Kind> {
    let e = ext.trim_start_matches('.').to_ascii_lowercase();
    KINDS.iter().find(|k| k.ext == e)
}

/// The row for a path.
pub fn kind_for_path(p: &Path) -> Option<&'static Kind> {
    let ext = p.extension()?.to_str()?;
    kind_for_ext(ext)
}

/// The tool name an extension opens, if it opens one directly.
pub fn tool_for_path(p: &Path) -> Option<&'static str> {
    kind_for_path(p).map(|k| k.tool).filter(|t| !t.is_empty())
}

// ---------------------------------------------------------------- folders

fn env_dir(var: &str) -> Option<PathBuf> {
    let v = std::env::var(var).ok()?;
    if v.trim().is_empty() {
        return None;
    }
    Some(PathBuf::from(v).join(DIR))
}

/// `%APPDATA%\PS3AIO` - the roaming half. Config and the two editable files,
/// because they are settings a reader would want to carry between machines.
pub fn roaming() -> Option<PathBuf> {
    env_dir("APPDATA")
}

/// `%LOCALAPPDATA%\PS3AIO` - the machine half. Logs and anything large enough
/// that syncing it between machines would be waste.
pub fn local() -> Option<PathBuf> {
    env_dir("LOCALAPPDATA")
}

/// The key table the self writer reads.
///
/// The roaming copy wins, because that is the folder this build documents and
/// writes itself: `%APPDATA%\PS3AIO\keys.txt` is the one file a reader is told to
/// edit, and it must not be silently outranked by whatever happens to sit beside
/// the exe. That is not hypothetical - dropping this exe onto a Desktop that
/// already holds an Aldostools `tools\scetool` made `--data` report the legacy
/// path, and an edit to `%APPDATA%` would have changed nothing.
///
/// A sibling `tools/scetool/data/keys` is the fallback, because that is how the
/// tool was configured before this folder existed. Last is the roaming path
/// whether or not it exists - `parse_keys` falls back to the compiled-in table
/// on a missing file, so a first run is not an error.
pub fn keys_path() -> PathBuf {
    let legacy = crate::get_tools_dir().join("scetool/data/keys");
    let loose = crate::get_tools_dir().join("scetool/data");
    match roaming() {
        Some(d) => {
            let ours = d.join("keys.txt");
            if ours.exists() {
                return ours;
            }
            if legacy.exists() {
                return legacy;
            }
            if loose.exists() {
                return loose;
            }
            ours
        }
        None => legacy,
    }
}

/// The PS3RIP pattern list, from the roaming copy when it is there.
/// The PS3RIP pattern list. The default list is compiled into the exe, so no
/// file is written for it; a `rip.rip` the reader put in the data folder by
/// hand still wins when it has something in it.
pub fn rip_patterns() -> String {
    if let Some(d) = roaming() {
        if let Ok(text) = std::fs::read_to_string(d.join("rip.rip")) {
            if !text.trim().is_empty() {
                return text;
            }
        }
    }
    crate::ps3lib::RIP_DEFAULT_PATTERNS.to_string()
}

// ---------------------------------------------------------------- settings

/// One named setting from `HKCU\Software\PS3AIO` - the theme name, the
/// language code. Settings live in the registry beside the association data
/// instead of as little txt files in the data folder.
pub fn setting_get(name: &str) -> Option<String> {
    registry::get(&format!("Software\\{}", APP_KEY), name)
}

pub fn setting_set(name: &str, value: &str) {
    registry::set(&format!("Software\\{}", APP_KEY), name, value);
}

/// Where the association manifest used to be written as a text file. Read
/// once on upgrade and imported into the registry, then removed.
fn legacy_manifest_path() -> Option<PathBuf> {
    roaming().map(|d| d.join("assoc.txt"))
}

pub fn exe_path() -> PathBuf {
    std::env::current_exe().unwrap_or_default()
}

/// The exe path as it should be written into a registry `command` value.
fn quoted_exe() -> String {
    format!("\"{}\"", exe_path().display())
}

/// Create the data folders and drop the editable key table in, if it is not
/// already there. Never overwrites: a reader who edits the key table keeps the
/// edit across updates.
///
/// The PS3RIP pattern list is compiled in and no longer written as `rip.rip`;
/// a first-run copy that is byte-identical to the built-in list is removed on
/// sight. A customised `rip.rip` is left alone and still read.
///
/// Returns the notes worth showing - a fresh install says what it wrote, a
/// repeat launch says nothing.
pub fn ensure_layout() -> Vec<String> {
    let mut notes = Vec::new();
    if let Some(roam) = roaming() {
        if let Err(e) = std::fs::create_dir_all(&roam) {
            return vec![format!("cannot create {}: {}", roam.display(), e)];
        }
        let keys = roam.join("keys.txt");
        if !keys.exists() {
            match std::fs::write(&keys, crate::selfwriter::builtin_keys()) {
                Ok(_) => notes.push(format!("wrote {}", keys.display())),
                Err(e) => notes.push(format!("{}: {}", keys.display(), e)),
            }
        }
        let rip = roam.join("rip.rip");
        if rip.exists() {
            if let Ok(text) = std::fs::read_to_string(&rip) {
                if text == crate::ps3lib::RIP_DEFAULT_PATTERNS {
                    let _ = std::fs::remove_file(&rip);
                }
            }
        }
    }
    if let Some(local) = local() {
        let logs = local.join("logs");
        if let Err(e) = std::fs::create_dir_all(&logs) {
            notes.push(format!("cannot create {}: {}", logs.display(), e));
        }
    }
    notes
}

// ---------------------------------------------------------------- manifest

/// What the last successful registration wrote.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Manifest {
    pub exe: String,
    pub exts: Vec<String>,
    /// Extension -> the default handler that was there before a forced
    /// registration claimed it. An empty value means the type had no default at
    /// all, so teardown deletes the value rather than writing an empty string
    /// back. Only present for a type a force run actually took, which is what
    /// makes teardown able to put the machine back the way it was.
    pub prev: Vec<(String, String)>,
}

impl Manifest {
    /// The exe in the manifest is not this exe, or the registry entries are
    /// gone. Either way "registered" is a lie until it is written again.
    pub fn is_live(&self) -> bool {
        if self.exe.is_empty() {
            return false;
        }
        let here = exe_path();
        if !here.as_os_str().is_empty() && Path::new(&self.exe) != here {
            return false;
        }
        // One ProgID is enough: `install` writes all of them or none.
        match self.exts.first() {
            Some(e) => registry::key_exists(&progid(e)),
            None => false,
        }
    }
}

/// Registry key the manifest lives under, beside the toolset's other data.
pub const MANIFEST_KEY: &str = "Software\\PS3AIO\\manifest";

/// The manifest as registry value pairs: `exe`, `exts` (comma list), and -
/// only when a forced run recorded prior defaults - `taken` (comma list of
/// extensions) plus `prev.<ext>` for each non-empty one. Pure, so the round
/// trip is testable without touching a key.
pub fn manifest_encode(m: &Manifest) -> Vec<(String, String)> {
    let mut v = vec![
        ("exe".to_string(), m.exe.clone()),
        ("exts".to_string(), m.exts.join(",")),
    ];
    if !m.prev.is_empty() {
        v.push((
            "taken".to_string(),
            m.prev.iter().map(|(e, _)| e.as_str()).collect::<Vec<_>>().join(","),
        ));
        for (ext, was) in &m.prev {
            if !was.is_empty() {
                v.push((format!("prev.{}", ext), was.clone()));
            }
        }
    }
    v
}

/// Inverse of [`manifest_encode`]. A `taken` extension with no `prev.<ext>`
/// value is an empty prior default - teardown deletes the value rather than
/// writing an empty string back.
pub fn manifest_decode(vals: &[(String, String)]) -> Option<Manifest> {
    let get = |k: &str| vals.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    let exe = get("exe")?;
    if exe.is_empty() {
        return None;
    }
    let list = |k: &str| -> Vec<String> {
        get(k)
            .map(|s| s.split(',').filter(|x| !x.is_empty()).map(|x| x.to_string()).collect())
            .unwrap_or_default()
    };
    let exts = list("exts");
    let prev = list("taken")
        .into_iter()
        .map(|e| {
            let was = get(&format!("prev.{}", e)).unwrap_or_default();
            (e, was)
        })
        .collect();
    Some(Manifest { exe, exts, prev })
}

/// The manifest currently in the registry, without the legacy-file import.
fn read_manifest_registry() -> Option<Manifest> {
    let exe = registry::get(MANIFEST_KEY, "exe")?;
    let mut vals = vec![
        ("exe".to_string(), exe),
        ("exts".to_string(), registry::get(MANIFEST_KEY, "exts").unwrap_or_default()),
    ];
    let taken = registry::get(MANIFEST_KEY, "taken").unwrap_or_default();
    for e in taken.split(',').filter(|x| !x.is_empty()) {
        let name = format!("prev.{}", e);
        if let Some(v) = registry::get(MANIFEST_KEY, &name) {
            vals.push((name, v));
        }
    }
    vals.push(("taken".to_string(), taken));
    manifest_decode(&vals)
}

/// The old `assoc.txt` text form, read once on upgrade.
fn parse_manifest_text(text: &str) -> Option<Manifest> {
    let mut m = Manifest::default();
    for line in text.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("exe=") {
            m.exe = v.to_string();
        } else if let Some(v) = line.strip_prefix("ext=") {
            m.exts.push(v.to_ascii_lowercase());
        } else if let Some(v) = line.strip_prefix("prev.") {
            if let Some((ext, was)) = v.split_once('=') {
                m.prev.push((ext.to_ascii_lowercase(), was.to_string()));
            }
        }
    }
    if m.exe.is_empty() { None } else { Some(m) }
}

pub fn read_manifest() -> Option<Manifest> {
    if let Some(m) = read_manifest_registry() {
        return Some(m);
    }
    // One-way import: the old text manifest moves into the registry and the
    // file goes, so the data folder stops carrying it.
    let path = legacy_manifest_path()?;
    let text = std::fs::read_to_string(&path).ok()?;
    let m = parse_manifest_text(&text)?;
    let _ = write_manifest(&m);
    let _ = std::fs::remove_file(&path);
    Some(m)
}

fn write_manifest(m: &Manifest) -> Result<(), String> {
    registry::delete_tree(MANIFEST_KEY);
    for (name, value) in manifest_encode(m) {
        registry::set(MANIFEST_KEY, &name, &value);
    }
    Ok(())
}

fn clear_manifest() {
    registry::delete_tree(MANIFEST_KEY);
    if let Some(p) = legacy_manifest_path() {
        let _ = std::fs::remove_file(p);
    }
}

/// Is the toolset registered for its extensions, on this exe, right now.
pub fn is_installed() -> bool {
    read_manifest().map_or(false, |m| m.is_live())
}

/// Which extensions this toolset currently owns the default handler for.
///
/// Read from the registry rather than from the manifest: a reader can change a
/// default in Settings after registering, and the panel should say what is true
/// now, not what was written once.
pub fn forced_exts() -> Vec<&'static str> {
    KINDS
        .iter()
        .filter(|k| {
            let key = format!("Software\\Classes\\.{}", k.ext);
            let name = format!("{APP_KEY}.{}", k.ext);
            registry::get(&key, "").map_or(false, |v| v.eq_ignore_ascii_case(&name))
        })
        .map(|k| k.ext)
        .collect()
}

/// True when a registration exists but points at another exe or is missing
/// keys - the state that needs the path repair and not a first install.
pub fn is_stale() -> bool {
    match read_manifest() {
        Some(m) => !m.is_live(),
        None => false,
    }
}

// ---------------------------------------------------------------- folder scan

/// What every value this module writes should hold for a given exe.
///
/// Split out so the install and the scan cannot disagree about the string:
/// `install_with` writes what `target_for` returns, and a scan compares against
/// the same thing, which is the only reason a scan touches the registry at all.
struct Target {
    icon: String,
    command: String,
}

fn target_for(exe: &Path) -> Target {
    let text = exe.display().to_string();
    Target {
        command: format!("\"{}\" \"%1\"", text),
        icon: text,
    }
}

/// DefaultIcon value for one extension: `<exe>,-N` selects icon resource N in
/// the exe (a negative index means "by ID", not "by position"). Resource IDs
/// are assigned in build.rs: 2 .pkg, 3 .self, 4 .bin, 5 .sfb, 6 .elf, 7 .sfo,
/// 8 .ps3aio, 9 .ps3savepatch, 10 .psarc, 11 .pup, 12 .rap, 13 .rif, 14 .sdat,
/// 15 .edat, 16 .pfd, 17 .iso, 18 .sprx, 19 .sfm. Extensions without a badge
/// keep the exe's main icon.
fn icon_for(exe_text: &str, ext: &str) -> String {
    match ext {
        "pkg" => format!("{},-2", exe_text),
        "self" => format!("{},-3", exe_text),
        "bin" => format!("{},-4", exe_text),
        "sfb" => format!("{},-5", exe_text),
        "elf" => format!("{},-6", exe_text),
        "sfo" => format!("{},-7", exe_text),
        "ps3aio" => format!("{},-8", exe_text),
        "ps3savepatch" => format!("{},-9", exe_text),
        "psarc" => format!("{},-10", exe_text),
        "pup" => format!("{},-11", exe_text),
        "rap" => format!("{},-12", exe_text),
        "rif" => format!("{},-13", exe_text),
        "sdat" => format!("{},-14", exe_text),
        "edat" => format!("{},-15", exe_text),
        "pfd" => format!("{},-16", exe_text),
        "iso" => format!("{},-17", exe_text),
        "sprx" => format!("{},-18", exe_text),
        "sfm" => format!("{},-19", exe_text),
        _ => exe_text.to_string(),
    }
}

/// What the registry holds for one extension, as the scan reads it.
struct Live {
    /// `false` when `PS3AIO.<ext>` is not there - not registered for this type,
    /// so there is nothing to repair and nothing to report.
    present: bool,
    icon: Option<String>,
    command: Option<String>,
    /// The right-click verb's own command, which is a separate value and can go
    /// stale on its own if a half-finished teardown took it.
    verb: Option<String>,
}

/// Which extensions a scan has to repoint. Pure, so the decision is testable
/// without writing a key: `read` supplies the registry reads.
fn plan_repairs(want: &Target, mut read: impl FnMut(&str) -> Live) -> Vec<&'static str> {
    let mut out = Vec::new();
    for k in KINDS {
        let live = read(k.ext);
        if !live.present {
            continue;
        }
        if live.icon.as_deref() != Some(icon_for(&want.icon, k.ext).as_str())
            || live.command.as_deref() != Some(want.command.as_str())
            || live.verb.as_deref() != Some(want.command.as_str())
        {
            out.push(k.ext);
        }
    }
    out
}

fn caps_key() -> String {
    format!("Software\\{}\\Capabilities", APP_KEY)
}

fn file_name_of(p: &Path) -> String {
    p.file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "ps3_aio.exe".to_string())
}

/// Repoint every association this toolset owns at `exe`.
///
/// The case this exists for: the exe is moved or copied, the ProgIDs and the
/// manifest still name the old path, and every double-click opens nothing.
/// Each value the install wrote is compared against where the exe is now and
/// rewritten only where it differs, so a scan of a healthy install writes
/// nothing and is safe to click blindly.
///
/// Deliberately narrower than `install_force`: a scan never claims a default
/// handler, never deletes `UserChoice`, and never touches an extension that is
/// not already registered. A scan repairs. It does not take.
pub fn scan_and_repair(exe: &Path) -> Result<Vec<String>, String> {
    if exe.as_os_str().is_empty() {
        return Err("cannot resolve this exe's own path".to_string());
    }
    let want = target_for(exe);

    let mut present = 0usize;
    let stale = plan_repairs(&want, |ext| {
        let pid = progid(ext);
        if !registry::key_exists(&pid) {
            return Live { present: false, icon: None, command: None, verb: None };
        }
        present += 1;
        Live {
            present: true,
            icon: registry::get(&format!("{}\\DefaultIcon", pid), ""),
            command: registry::get(&format!("{}\\shell\\open\\command", pid), ""),
            verb: registry::get(
                &format!(
                    "Software\\Classes\\SystemFileAssociations\\.{}\\shell\\{}\\command",
                    ext, APP_KEY
                ),
                "",
            ),
        }
    });

    // Every ProgID gone is not a path problem, it is an offer that was removed.
    // `install` is the offer-only path - it adds this toolset to "Open with" and
    // claims no default - so finishing here still cannot seize one. With no
    // manifest either, this exe was never installed and a scan installs nothing.
    if present == 0 {
        if read_manifest().is_none() {
            return Ok(Vec::new());
        }
        return install();
    }

    let caps = caps_key();
    let caps_stale = registry::key_exists(&caps)
        && (registry::get(&caps, "ApplicationName").as_deref() != Some(DISPLAY_NAME)
            || registry::get(&caps, "ApplicationIcon").as_deref() != Some(want.icon.as_str())
            || registry::get("Software\\RegisteredApplications", APP_KEY).as_deref()
                != Some(caps.as_str()));

    let app = format!("Software\\Classes\\Applications\\{}", file_name_of(exe));
    let app_stale = registry::key_exists(&app)
        && (registry::get(&format!("{}\\shell\\open\\command", app), "").as_deref()
            != Some(want.command.as_str())
            || registry::get(&format!("{}\\DefaultIcon", app), "").as_deref()
                != Some(want.icon.as_str()));

    // The manifest names the exe that was registered. Leaving the old path in
    // it keeps `is_installed` false after a repair that succeeded.
    let manifest = read_manifest();
    let manifest_stale = manifest.as_ref().map_or(true, |m| m.exe != want.icon);

    if stale.is_empty() && !caps_stale && !app_stale && !manifest_stale {
        return Ok(Vec::new());
    }

    let mut fixed = Vec::new();
    for ext in &stale {
        let pid = progid(ext);
        registry::set(&format!("{}\\DefaultIcon", pid), "", &icon_for(&want.icon, ext));
        registry::set(&format!("{}\\shell\\open\\command", pid), "", &want.command);
        registry::set(
            &format!(
                "Software\\Classes\\SystemFileAssociations\\.{}\\shell\\{}\\command",
                ext, APP_KEY
            ),
            "",
            &want.command,
        );
        fixed.push(format!(".{}", ext));
    }
    if app_stale {
        registry::set(&format!("{}\\shell\\open\\command", app), "", &want.command);
        registry::set(&format!("{}\\DefaultIcon", app), "", &want.icon);
    }
    if caps_stale {
        registry::set(&caps, "ApplicationName", DISPLAY_NAME);
        registry::set(&caps, "ApplicationIcon", &want.icon);
        registry::set("Software\\RegisteredApplications", APP_KEY, &caps);
    }

    let mut m = manifest.unwrap_or_default();
    m.exe = want.icon.clone();
    if m.exts.is_empty() {
        m.exts = KINDS.iter().map(|k| k.ext.to_string()).collect();
    }
    write_manifest(&m)?;
    registry::notify_shell();
    Ok(fixed)
}

// ---------------------------------------------------------------- registry

fn progid(ext: &str) -> String {
    format!("Software\\Classes\\{APP_KEY}.{ext}")
}

#[cfg(windows)]
mod registry {
    //! Raw FFI rather than the windows-sys bindings, which is how the rest of
    //! this crate talks to the OS. Five functions, no feature flags to keep in
    //! step with a dependency bump.

    use super::{quoted_exe, APP_KEY, DISPLAY_NAME};
    use std::ffi::c_void;

    type Hkey = *mut c_void;
    const HKEY_CURRENT_USER: Hkey = 0x8000_0001u32 as usize as Hkey;
    const KEY_READ: u32 = 0x2_0019;
    const KEY_WRITE: u32 = 0x2_0006;
    const REG_SZ: u32 = 1;
    const ERROR_SUCCESS: i32 = 0;

    extern "system" {
        fn RegCreateKeyExW(
            hkey: Hkey,
            sub: *const u16,
            reserved: u32,
            class: *const u16,
            options: u32,
            sam: u32,
            sa: *const c_void,
            out: *mut Hkey,
            disposition: *mut u32,
        ) -> i32;
        fn RegOpenKeyExW(
            hkey: Hkey,
            sub: *const u16,
            options: u32,
            sam: u32,
            out: *mut Hkey,
        ) -> i32;
        fn RegSetValueExW(
            hkey: Hkey,
            name: *const u16,
            reserved: u32,
            kind: u32,
            data: *const u8,
            len: u32,
        ) -> i32;
        fn RegQueryValueExW(
            hkey: Hkey,
            name: *const u16,
            reserved: *mut u32,
            kind: *mut u32,
            data: *mut u8,
            len: *mut u32,
        ) -> i32;
        fn RegDeleteValueW(hkey: Hkey, name: *const u16) -> i32;
        fn RegDeleteTreeW(hkey: Hkey, sub: *const u16) -> i32;
        fn RegDeleteKeyW(hkey: Hkey, sub: *const u16) -> i32;
        fn RegCloseKey(hkey: Hkey) -> i32;
        fn SHChangeNotify(event: i32, flags: u32, item1: *const c_void, item2: *const c_void);
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn create(path: &str) -> Option<Hkey> {
        let w = wide(path);
        let mut h: Hkey = std::ptr::null_mut();
        let mut disp: u32 = 0;
        let r = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                w.as_ptr(),
                0,
                std::ptr::null(),
                0,
                KEY_WRITE,
                std::ptr::null(),
                &mut h,
                &mut disp,
            )
        };
        if r == ERROR_SUCCESS { Some(h) } else { None }
    }

    fn open(path: &str, sam: u32) -> Option<Hkey> {
        let w = wide(path);
        let mut h: Hkey = std::ptr::null_mut();
        let r = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, w.as_ptr(), 0, sam, &mut h) };
        if r == ERROR_SUCCESS { Some(h) } else { None }
    }

    /// Write one string value. An empty `name` writes the key's default value,
    /// which is where Explorer reads what a file type is called.
    pub fn set(path: &str, name: &str, value: &str) {
        let Some(h) = create(path) else { return };
        let n = wide(name);
        let v = wide(value);
        // REG_SZ is UTF-16 including the terminator, so the byte count carries
        // the NUL - a value written without it reads back truncated.
        let bytes = unsafe {
            std::slice::from_raw_parts(
                v.as_ptr() as *const u8,
                v.len() * std::mem::size_of::<u16>(),
            )
        };
        unsafe {
            RegSetValueExW(h, n.as_ptr(), 0, REG_SZ, bytes.as_ptr(), bytes.len() as u32);
            RegCloseKey(h);
        }
    }

    /// A named value with no data, which is how `OpenWithProgids` and
    /// `SupportedTypes` list a type.
    pub fn set_empty(path: &str, name: &str) {
        let Some(h) = create(path) else { return };
        let n = wide(name);
        unsafe {
            RegSetValueExW(h, n.as_ptr(), 0, REG_SZ, std::ptr::null(), 0);
            RegCloseKey(h);
        }
    }

    /// Read one string value. `None` when the key or the value is not there,
    /// which is what "this type had no default before we claimed it" looks like.
    pub fn get(path: &str, name: &str) -> Option<String> {
        let h = open(path, KEY_READ)?;
        let n = wide(name);
        let mut kind: u32 = 0;
        let mut len: u32 = 0;
        let r = unsafe {
            RegQueryValueExW(h, n.as_ptr(), std::ptr::null_mut(), &mut kind, std::ptr::null_mut(), &mut len)
        };
        if r != ERROR_SUCCESS || len == 0 {
            unsafe { RegCloseKey(h) };
            return None;
        }
        let mut buf = vec![0u8; len as usize];
        let r = unsafe {
            RegQueryValueExW(h, n.as_ptr(), std::ptr::null_mut(), &mut kind, buf.as_mut_ptr(), &mut len)
        };
        unsafe { RegCloseKey(h) };
        if r != ERROR_SUCCESS {
            return None;
        }
        // REG_SZ carries its terminator in the byte count.
        let units: Vec<u16> = buf
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|u| *u != 0)
            .collect();
        let s = String::from_utf16_lossy(&units);
        if s.is_empty() { None } else { Some(s) }
    }

    pub fn key_exists(path: &str) -> bool {
        match open(path, KEY_READ) {
            Some(h) => {
                unsafe { RegCloseKey(h) };
                true
            }
            None => false,
        }
    }

    pub fn delete_tree(path: &str) {
        let w = wide(path);
        unsafe {
            RegDeleteTreeW(HKEY_CURRENT_USER, w.as_ptr());
        }
    }

    /// Delete a key that must already be empty. `RegDeleteKeyW` refuses a key
    /// with subkeys, which is the guard: a `Software\PS3AIO` that somehow kept
    /// a stranger's subkey stays rather than taking it down with it.
    pub fn delete_empty_key(path: &str) {
        let w = wide(path);
        unsafe {
            RegDeleteKeyW(HKEY_CURRENT_USER, w.as_ptr());
        }
    }

    /// Delete one named value, leaving the key and its siblings alone.
    pub fn delete_value(path: &str, name: &str) {
        let Some(h) = open(path, KEY_WRITE) else { return };
        let n = wide(name);
        unsafe {
            RegDeleteValueW(h, n.as_ptr());
            RegCloseKey(h);
        }
    }

    /// Tell the shell the associations changed, so "Open with" refreshes
    /// without a logout. SHCNE_ASSOCCHANGED, SHCNF_IDLIST.
    pub fn notify_shell() {
        unsafe {
            SHChangeNotify(
                0x0800_0000,
                0,
                std::ptr::null(),
                std::ptr::null(),
            );
        }
    }

    pub fn display_name() -> &'static str {
        DISPLAY_NAME
    }

    pub fn app_key() -> &'static str {
        APP_KEY
    }

    /// The `command` value every entry shares.
    pub fn open_command() -> String {
        format!("{} \"%1\"", quoted_exe())
    }
}

#[cfg(not(windows))]
mod registry {
    pub fn set(_path: &str, _name: &str, _value: &str) {}
    pub fn set_empty(_path: &str, _name: &str) {}
    pub fn key_exists(_path: &str) -> bool {
        false
    }
    pub fn get(_path: &str, _name: &str) -> Option<String> {
        None
    }
    pub fn delete_tree(_path: &str) {}
    pub fn delete_empty_key(_path: &str) {}
    pub fn delete_value(_path: &str, _name: &str) {}
    pub fn notify_shell() {}
    pub fn display_name() -> &'static str {
        super::DISPLAY_NAME
    }
    pub fn app_key() -> &'static str {
        super::APP_KEY
    }
    pub fn open_command() -> String {
        format!("\"{}\" \"%1\"", super::exe_path().display())
    }
}

/// Every registry path this module writes, so install and uninstall cannot
/// disagree about the set.
///
/// `OpenWithProgids` is deliberately absent: that key is shared with every
/// other program registered for the same extension, so removing it whole would
/// unregister somebody else's viewer. It is removed value by value in
/// `uninstall` instead.
fn written_keys() -> Vec<String> {
    let mut out = Vec::new();
    for k in KINDS {
        out.push(progid(k.ext));
        out.push(format!(
            "Software\\Classes\\SystemFileAssociations\\.{}\\shell\\{}",
            k.ext, APP_KEY
        ));
        if k.ours {
            out.push(format!("Software\\Classes\\.{}", k.ext));
        }
    }
    let exe_name = exe_file_name();
    out.push(format!("Software\\Classes\\Applications\\{}", exe_name));
    out.push(format!("Software\\{}\\Capabilities", APP_KEY));
    out
}

/// Register every row in the table for the current exe, offering only.
pub fn install() -> Result<Vec<String>, String> {
    install_with(false)
}

/// Register and take the default handler for every extension.
///
/// This is the "Install extensions" button: a `.pkg` double-click lands here,
/// not in whatever shipped with the machine. It is still a per-user write -
/// `HKCU\Software\Classes\.pkg` is the user's own override of the machine
/// default - so it needs no elevation.
///
/// Two extra writes per type, both undone by `uninstall`:
///
/// * `Software\Classes\.ext\(default)` set to this toolset's ProgID.
/// * `...\Explorer\FileExts\.ext\UserChoice` deleted, because since Windows 10
///   a UserChoice that exists beats the Classes default and cannot be written
///   by anyone but Explorer (the value is hash-signed against the app). Delete
///   it and the Classes default is what a double-click resolves to; leave it
///   and the toolset would be registered, look right, and never launch.
///
/// The handler that was there first is recorded in the manifest so `uninstall`
/// can put the machine back rather than leaving `.pkg` pointing at a ProgID
/// that no longer exists.
pub fn install_force() -> Result<Vec<String>, String> {
    install_with(true)
}

/// `HKCU\...\Explorer\FileExts\.<ext>\<child>`, the per-user state the shell
/// keeps about a file type.
fn file_ext_key(ext: &str, child: &str) -> String {
    format!(
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts\\.{}\\{}",
        ext, child
    )
}

fn install_with(force: bool) -> Result<Vec<String>, String> {
    let exe = exe_path();
    if exe.as_os_str().is_empty() {
        return Err("cannot resolve this exe's own path".to_string());
    }
    let exe_text = exe.display().to_string();
    let command = registry::open_command();
    let exe_name = exe_file_name();
    let mut done = Vec::new();

    // First-wins: re-running a forced install must not record this toolset's
    // own ProgID as the "previous" handler, or teardown would leave `.pkg`
    // pointing at a key it is about to delete.
    let mut prev: Vec<(String, String)> = read_manifest().map(|m| m.prev).unwrap_or_default();
    let recorded = |prev: &Vec<(String, String)>, ext: &str| prev.iter().any(|(e, _)| e == ext);

    let user_choice = |ext: &str| file_ext_key(ext, "UserChoice");

    for k in KINDS {
        let pid = progid(k.ext);
        registry::set(&pid, "", k.label);
        registry::set(&format!("{}\\DefaultIcon", pid), "", &icon_for(&exe_text, k.ext));
        registry::set(&format!("{}\\shell\\open\\command", pid), "", &command);

        // Appears in "Open with → Choose another app" without taking the
        // default away from whatever the reader already uses.
        registry::set_empty(
            &format!("Software\\Classes\\.{}\\OpenWithProgids", k.ext),
            &format!("{APP_KEY}.{}", k.ext),
        );

        // Right-click, one line, always there once registered.
        let verb = format!(
            "Software\\Classes\\SystemFileAssociations\\.{}\\shell\\{}",
            k.ext, APP_KEY
        );
        registry::set(
            &verb,
            "",
            &format!("Open with {}", registry::display_name()),
        );
        registry::set(&format!("{}\\command", verb), "", &command);

        // `.ps3aio` is ours: nothing else on the machine can open it, so it
        // gets the default handler as well, forced or not.
        if k.ours {
            registry::set(
                &format!("Software\\Classes\\.{}", k.ext),
                "",
                &format!("{APP_KEY}.{}", k.ext),
            );
        } else if force {
            let key = format!("Software\\Classes\\.{}", k.ext);
            // The default value holds the ProgID *name*, not its key path -
            // `progid()` returns `Software\Classes\PS3AIO.pkg`, which belongs
            // in the registry API, not in the value Explorer reads.
            let name = format!("{APP_KEY}.{}", k.ext);
            let already_ours = registry::get(&key, "")
                .map_or(false, |v| v.eq_ignore_ascii_case(&name));
            if !already_ours && !recorded(&prev, k.ext) {
                // Empty is a real answer here: "no default existed".
                prev.push((k.ext.to_string(), registry::get(&key, "").unwrap_or_default()));
            }
            registry::set(&key, "", &name);
            registry::delete_tree(&user_choice(k.ext));
            // The per-type MRU of "programs this file has been opened with".
            // With no UserChoice in place the shell lets that list outrank the
            // Classes default, which is why a `.self` opened once by an
            // Aldostools viewer kept launching that viewer after the default
            // was forced. Deleting it is the only way the new default actually
            // resolves. Teardown cannot restore an MRU and does not pretend to.
            registry::delete_tree(&file_ext_key(k.ext, "OpenWithList"));
        }

        done.push(format!(".{} -> {}", k.ext, k.label));
    }

    // Known program: Explorer needs this before an exe shows up as a choice at
    // all on some builds, and it is what the "Open with" dialog looks up.
    let app = format!("Software\\Classes\\Applications\\{}", exe_name);
    registry::set(&format!("{}\\shell\\open\\command", app), "", &command);
    registry::set(&format!("{}\\DefaultIcon", app), "", &exe_text);
    for k in KINDS {
        registry::set_empty(&format!("{}\\SupportedTypes", app), &format!(".{}", k.ext));
    }

    // Settings → Default apps. This is the block Windows reads to offer the
    // toolset as a candidate for each type.
    let caps = caps_key();
    registry::set(&caps, "ApplicationName", registry::display_name());
    registry::set(&caps, "ApplicationIcon", &exe_text);
    registry::set(
        &caps,
        "ApplicationDescription",
        "PS3 file tools: PKG, SELF, SFO, ISO, PSARC, EDAT, PUP, save data.",
    );
    for k in KINDS {
        registry::set(
            &format!("{}\\FileAssociations", caps),
            &format!(".{}", k.ext),
            &format!("{APP_KEY}.{}", k.ext),
        );
    }
    registry::set(
        "Software\\RegisteredApplications",
        registry::app_key(),
        &format!("Software\\{}\\Capabilities", registry::app_key()),
    );

    registry::notify_shell();

    let m = Manifest {
        exe: exe_text,
        exts: KINDS.iter().map(|k| k.ext.to_string()).collect(),
        prev,
    };
    write_manifest(&m)?;
    Ok(done)
}

/// Undo `install`. Deletes the paths `install` created and nothing else, so a
/// reader's default handler for `.pkg` - which this never set - survives.
/// One entry of a teardown plan: the class key to touch, and what to leave in
/// its default value. `None` means "there was no default before, delete the
/// value" - writing an empty string instead would make Explorer report the type
/// as having a handler that resolves to nothing.
fn restore_plan(prev: &[(String, String)]) -> Vec<(String, Option<String>)> {
    prev.iter()
        .map(|(ext, was)| {
            (
                format!("Software\\Classes\\.{}", ext),
                if was.is_empty() { None } else { Some(was.clone()) },
            )
        })
        .collect()
}

pub fn uninstall() -> Result<(), String> {
    // Anything a force run took has to go back before the ProgIDs it points at
    // are deleted, otherwise `.pkg` would be left naming a key that no longer
    // exists and Explorer would fall back to "unknown file".
    let prev = read_manifest().map(|m| m.prev).unwrap_or_default();
    for (key, was) in restore_plan(&prev) {
        match was {
            None => registry::delete_value(&key, ""),
            Some(v) => registry::set(&key, "", &v),
        }
    }

    for path in written_keys() {
        registry::delete_tree(&path);
    }
    // `OpenWithProgids` is shared with every other program that offers itself
    // for the same extension, so only this app's value comes out of it.
    for k in KINDS {
        registry::delete_value(
            &format!("Software\\Classes\\.{}\\OpenWithProgids", k.ext),
            &format!("{APP_KEY}.{}", k.ext),
        );
        registry::delete_value(
            &format!("Software\\Classes\\Applications\\{}\\SupportedTypes", exe_file_name()),
            &format!(".{}", k.ext),
        );
    }
    // `RegisteredApplications` is shared with every other program on the
    // machine: remove this app's value, never the key.
    registry::delete_value("Software\\RegisteredApplications", registry::app_key());
    // The manifest key goes first so the parent can be deleted while empty.
    clear_manifest();
    // The parent of the Capabilities tree is left empty by the loop above.
    // Deleted only if nothing else is under it - see `delete_empty_key`.
    registry::delete_empty_key(&format!("Software\\{}", APP_KEY));
    registry::notify_shell();
    Ok(())
}

fn exe_file_name() -> String {
    file_name_of(&exe_path())
}

// ---------------------------------------------------------------- job file

/// A `.ps3aio` job: which tool, and the paths to open it with.
///
/// Deliberately tiny - a plain text file a reader can write by hand, not a
/// serialised struct that needs this build to produce it:
///
/// ```text
/// tool=SFO Editor
/// in=C:\Users\me\Desktop\PARAM.SFO
/// out=C:\Users\me\Desktop\PARAM.SFO.patched
/// run=1
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Job {
    pub tool: String,
    pub input: Option<String>,
    pub output: Option<String>,
    pub run: bool,
}

impl Job {
    pub fn parse(text: &str) -> Result<Job, String> {
        let mut j = Job::default();
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                return Err(format!("line {}: expected key=value", n + 1));
            };
            let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
            match k.as_str() {
                "tool" => j.tool = v.to_string(),
                "in" | "input" => j.input = Some(v.to_string()),
                "out" | "output" => j.output = Some(v.to_string()),
                "run" => j.run = matches!(v.to_ascii_lowercase().as_str(), "1" | "yes" | "true" | "on"),
                other => return Err(format!("line {}: unknown key '{}'", n + 1, other)),
            }
        }
        if j.tool.is_empty() {
            return Err("no tool= line".to_string());
        }
        Ok(j)
    }

    pub fn from_file(p: &Path) -> Result<Job, String> {
        let text = std::fs::read_to_string(p).map_err(|e| format!("{}: {}", p.display(), e))?;
        Job::parse(&text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_names_a_real_tool_or_is_the_job_extension() {
        for k in KINDS {
            if k.ours {
                assert_eq!(k.ext, OURS);
                assert!(k.tool.is_empty(), ".ps3aio routes through Job, not a tool row");
            } else {
                assert!(
                    crate::all_tools().iter().any(|t| t.name == k.tool),
                    "{} points at '{}', which is not a tool",
                    k.ext,
                    k.tool
                );
            }
        }
    }

    #[test]
    fn extensions_are_unique_and_lowercase() {
        let mut seen = std::collections::HashSet::new();
        for k in KINDS {
            assert_eq!(k.ext, k.ext.to_ascii_lowercase(), "{} is not lowercase", k.ext);
            assert!(!k.ext.starts_with('.'), "{} carries a dot", k.ext);
            assert!(seen.insert(k.ext), "{} appears twice", k.ext);
        }
    }

    #[test]
    fn lookup_ignores_case_and_a_leading_dot() {
        assert_eq!(kind_for_ext("PKG").map(|k| k.tool), Some("PKG Viewer"));
        assert_eq!(kind_for_ext(".Pkg").map(|k| k.tool), Some("PKG Viewer"));
        assert!(kind_for_ext("docx").is_none());
        assert_eq!(kind_for_path(Path::new("a/b/PARAM.SFO")).map(|k| k.tool), Some("SFO Editor"));
        assert!(tool_for_path(Path::new("C:/x/readme.txt")).is_none());
        assert!(tool_for_path(Path::new("C:/x/noext")).is_none());
    }

    #[test]
    fn the_job_extension_is_the_only_ours() {
        let ours: Vec<&str> = KINDS.iter().filter(|k| k.ours).map(|k| k.ext).collect();
        assert_eq!(ours, vec![OURS]);
    }

    #[test]
    fn a_job_file_parses() {
        let j = Job::parse(
            "# a comment\n\
             tool=SFO Editor\n\
             in=C:\\x\\PARAM.SFO\n\
             out=C:\\x\\out.sfo\n\
             run=1\n",
        )
        .unwrap();
        assert_eq!(j.tool, "SFO Editor");
        assert_eq!(j.input.as_deref(), Some("C:\\x\\PARAM.SFO"));
        assert_eq!(j.output.as_deref(), Some("C:\\x\\out.sfo"));
        assert!(j.run);
    }

    #[test]
    fn a_job_without_a_tool_is_refused() {
        let e = Job::parse("in=C:\\x\\a.pkg\n").unwrap_err();
        assert!(e.contains("tool"), "{}", e);
    }

    #[test]
    fn an_unknown_job_key_is_refused_rather_than_ignored() {
        let e = Job::parse("tool=PKG Viewer\ninout=x\n").unwrap_err();
        assert!(e.contains("inout"), "{}", e);
    }

    #[test]
    fn run_accepts_the_usual_spellings_and_defaults_off() {
        for v in ["1", "yes", "true", "on", "TRUE"] {
            let j = Job::parse(&format!("tool=PKG Viewer\nrun={}\n", v)).unwrap();
            assert!(j.run, "{}", v);
        }
        let j = Job::parse("tool=PKG Viewer\nrun=0\n").unwrap();
        assert!(!j.run);
        let j = Job::parse("tool=PKG Viewer\n").unwrap();
        assert!(!j.run);
    }

    #[test]
    fn a_manifest_round_trips_through_its_value_form() {
        let m = Manifest {
            exe: "C:\\x\\ps3aio.exe".into(),
            exts: vec!["pkg".into(), "sfo".into()],
            prev: vec![("pkg".into(), "Local\\Package".into()), ("sfo".into(), String::new())],
        };
        let vals = manifest_encode(&m);
        assert!(vals.iter().any(|(k, v)| k == "taken" && v == "pkg,sfo"), "{vals:?}");
        assert!(vals.iter().any(|(k, v)| k == "prev.pkg" && v == "Local\\Package"), "{vals:?}");
        assert!(!vals.iter().any(|(k, _)| k == "prev.sfo"), "an empty prior default writes no value");
        let back = manifest_decode(&vals).expect("decode");
        assert_eq!(back, m);
        // An empty prior value has to survive as an empty value, not vanish:
        // teardown has to know the difference between "put this back" and
        // "there was nothing here, delete it".
        assert_eq!(back.prev[1].1, "");
        assert!(manifest_decode(&[("exts".into(), "pkg".into())]).is_none(), "no exe is not a manifest");
    }

    #[test]
    fn the_old_assoc_text_is_still_readable_for_the_import() {
        let text = "# old manifest\nexe=C:\\x\\ps3aio.exe\next=pkg\next=sfo\nprev.pkg=Local\\Package\nprev.sfo=\n";
        let m = parse_manifest_text(text).expect("legacy text");
        assert_eq!(m.exe, "C:\\x\\ps3aio.exe");
        assert_eq!(m.exts, vec!["pkg", "sfo"]);
        assert_eq!(m.prev, vec![("pkg".to_string(), "Local\\Package".to_string()), ("sfo".to_string(), String::new())]);
        assert!(parse_manifest_text("nothing here").is_none());
    }

    #[test]
    fn a_forced_extension_is_recorded_before_it_is_taken() {
        // The rule the teardown depends on: a type is written into `prev`
        // before its default is changed, and a second force run does not
        // overwrite the original with this toolset's own ProgID.
        let mut prev: Vec<(String, String)> = Vec::new();
        let record = |prev: &mut Vec<(String, String)>, ext: &str, was: &str| {
            if !prev.iter().any(|(e, _)| e == ext) {
                prev.push((ext.to_string(), was.to_string()));
            }
        };
        record(&mut prev, "pkg", "Local\\Package");
        // Second run sees our own ProgID already in place and passes our own
        // value - which must not replace the record.
        record(&mut prev, "pkg", "PS3AIO.pkg");
        assert_eq!(prev, vec![("pkg".to_string(), "Local\\Package".to_string())]);
    }

    #[test]
    fn the_default_value_holds_a_progid_name_not_a_key_path() {
        // `Software\Classes\.pkg` default = "PS3AIO.pkg". Writing the full
        // `Software\Classes\PS3AIO.pkg` there is what a first cut did, and
        // Explorer reads it as a ProgID, fails to resolve it, and opens nothing.
        for k in KINDS {
            let name = format!("{APP_KEY}.{}", k.ext);
            let path = progid(k.ext);
            assert!(!name.contains('\\'), ".{} default would be a path", k.ext);
            assert!(path.ends_with(&name), ".{} ProgID key must end in its name", k.ext);
            assert_ne!(name, path, ".{} writes the key path as its own name", k.ext);
        }
    }

    #[test]
    fn a_force_run_clears_the_two_keys_that_outrank_the_classes_default() {
        // Both were found the hard way on this machine: UserChoice is checked
        // first, and with no UserChoice present the per-type OpenWithList MRU
        // still wins. Miss either one and the toolset looks installed and never
        // launches.
        for ext in ["pkg", "self", "sfo"] {
            let uc = file_ext_key(ext, "UserChoice");
            let mru = file_ext_key(ext, "OpenWithList");
            assert!(uc.ends_with(&format!("\\.{}\\UserChoice", ext)));
            assert!(mru.ends_with(&format!("\\.{}\\OpenWithList", ext)));
            assert_ne!(uc, mru);
            // Both live under FileExts, not under Classes: this must never
            // touch the association key itself.
            assert!(uc.starts_with(
                "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts\\"
            ));
        }
    }

    #[test]
    fn every_extension_gets_a_restore_entry_when_forced() {
        // What uninstall leans on. If a force run skipped the record, teardown
        // would delete the ProgID and leave `.pkg` naming nothing at all.
        let prev = vec![
            ("pkg".to_string(), "Local\\Package".to_string()),
            ("sfo".to_string(), String::new()),
        ];
        let plan = restore_plan(&prev);
        assert_eq!(plan.len(), prev.len());
        assert_eq!(
            plan[0],
            ("Software\\Classes\\.pkg".to_string(), Some("Local\\Package".to_string()))
        );
        // Empty prior means delete, never "write an empty string back".
        assert_eq!(plan[1], ("Software\\Classes\\.sfo".to_string(), None));
        // Every extension in the table is reachable by this plan when forced.
        for k in KINDS.iter().filter(|k| !k.ours) {
            assert_eq!(
                restore_plan(&[(k.ext.to_string(), String::new())])[0].0,
                format!("Software\\Classes\\.{}", k.ext)
            );
        }
    }

    #[test]
    fn install_and_uninstall_agree_on_what_was_written() {
        // The teardown is only as trustworthy as this list. Anything install
        // writes and this does not name is a key a reader cannot get rid of.
        let keys = written_keys();
        for k in KINDS {
            assert!(
                keys.iter().any(|p| p == &progid(k.ext)),
                "{} has no ProgID in the teardown list",
                k.ext
            );
            assert!(
                keys.iter().any(|p| p
                    == &format!(
                        "Software\\Classes\\SystemFileAssociations\\.{}\\shell\\{}",
                        k.ext, APP_KEY
                    )),
                "{} has no right-click verb in the teardown list",
                k.ext
            );
        }
        assert!(keys.iter().any(|p| p == &format!("Software\\{}\\Capabilities", APP_KEY)));
        // The shared keys must not be in the list at all: deleting either one
        // whole would unregister every other program on the machine.
        assert!(!keys.iter().any(|p| p == "Software\\Classes\\OpenWithProgids"));
        assert!(!keys.iter().any(|p| p == "Software\\RegisteredApplications"));
    }

    #[test]
    fn a_scan_against_another_exe_reports_every_registered_extension() {
        // The reason the scan exists: the exe moved, every command value still
        // names the old path, and a double-click opens nothing.
        let here = target_for(Path::new("D:\\tools\\ps3_aio.exe"));
        let there = target_for(Path::new("C:\\Other\\ps3_aio.exe"));
        assert_ne!(here.command, there.command);

        let stale = plan_repairs(&here, |ext| Live {
            present: true,
            icon: Some(icon_for(&there.icon, ext)),
            command: Some(there.command.clone()),
            verb: Some(there.command.clone()),
        });
        assert_eq!(stale.len(), KINDS.len(), "a moved exe leaves every type stale");
        for k in KINDS {
            assert!(stale.contains(&k.ext), ".{} was not reported as stale", k.ext);
        }
    }

    #[test]
    fn a_scan_against_the_current_exe_reports_nothing() {
        // A scan compares against the exact string `install` writes, so a
        // healthy install produces an empty plan and the caller writes nothing.
        let here = target_for(&exe_path());
        assert_eq!(here.command, registry::open_command());

        let stale = plan_repairs(&here, |ext| Live {
            present: true,
            icon: Some(icon_for(&here.icon, ext)),
            command: Some(here.command.clone()),
            verb: Some(here.command.clone()),
        });
        assert!(stale.is_empty(), "a healthy install reported {:?}", stale);

        // An extension whose ProgID is absent is not installed, not stale - a
        // scan must not report, or repair, a type this toolset never claimed.
        let absent = plan_repairs(&here, |_| Live {
            present: false,
            icon: None,
            command: None,
            verb: None,
        });
        assert!(absent.is_empty());
    }

    #[test]
    fn a_scan_repairs_one_stale_value_without_touching_the_rest() {
        let here = target_for(Path::new("D:\\tools\\ps3_aio.exe"));
        // `.pkg` has the right command but the old icon path; everything else is
        // clean. The plan names one extension and nothing else follows it.
        let stale = plan_repairs(&here, |ext| Live {
            present: true,
            icon: Some(if ext == "pkg" { "C:\\Old\\ps3_aio.exe,-2".to_string() } else { icon_for(&here.icon, ext) }),
            command: Some(here.command.clone()),
            verb: Some(here.command.clone()),
        });
        assert_eq!(stale, vec!["pkg"]);
    }

    #[test]
    fn a_scan_never_claims_a_default_handler() {
        // The repair rewrites ProgID values, the Applications entry and the
        // capability block. `Software\Classes\.<ext>` is where a default
        // handler lives, and a reader who only wanted the paths fixed must not
        // lose it to a scan - that is `install_force`'s job alone.
        let src = include_str!("assoc.rs");
        let scan = src
            .split("pub fn scan_and_repair")
            .nth(1)
            .expect("scan_and_repair is in this file");
        let body = scan.split("\n}\n").next().unwrap_or(scan);
        assert!(!body.contains("UserChoice"), "the scan touches UserChoice");
        assert!(!body.contains("install_force"), "the scan takes defaults");
        assert!(!body.contains("OpenWithList"), "the scan clears the MRU");
        assert!(body.contains("scan_and_repair") || !body.is_empty());
    }

    #[test]
    fn the_roaming_key_table_outranks_one_beside_the_exe() {
        // A Desktop or a deploy folder that still carries the old Aldostools
        // tree must not shadow the file this build writes and documents. The
        // roaming path is what `--data` prints and what the File types panel
        // names, so it has to be what the writer reads.
        let p = keys_path();
        let roam = roaming().expect("a roaming folder on this host");
        let beside = crate::get_tools_dir().join("scetool/data/keys");
        if roam.join("keys.txt").exists() {
            assert_eq!(p, roam.join("keys.txt"));
            assert_ne!(p, beside);
        }
        // Whatever it resolves to, the name is the one `ensure_layout` writes.
        assert!(p.ends_with("keys.txt") || p.ends_with("keys"));
    }

    #[test]
    fn no_two_teardown_paths_are_the_same() {
        // A duplicate is harmless to delete twice, but it means the list is
        // built from a map that lost an entry somewhere upstream.
        let keys = written_keys();
        let mut seen = std::collections::HashSet::new();
        for p in &keys {
            assert!(seen.insert(p.clone()), "{} appears twice", p);
        }
        assert!(keys.len() > KINDS.len(), "the teardown list is suspiciously short");
    }
}
