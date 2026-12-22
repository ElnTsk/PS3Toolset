// Windows-subsystem so double-clicking the tool opens a window and nothing
// else - no black console behind it. The test harness is exempt: a GUI
// subsystem test binary would run the tests with nowhere to print.
#![cfg_attr(not(test), windows_subsystem = "windows")]

mod panels;
mod panels_gen;
mod bsdsl;
mod bsdcfg;
mod ps3lib;
mod psnlib;
mod psnlib_mix;
mod selfwriter;
mod inspect;
mod identity;
mod update;
mod updater;
mod assoc;
mod lang;
mod extras;

use eframe::egui;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;

// ── Accent themes ────────────────────────────────────────────────────────
//
// One process-wide accent the Settings theme picker swaps: Run, drop zones,
// the selected tab, panel action buttons and headings read it through
// accent() / soft_accent() instead of a literal. Packed 0xRRGGBB in atomics so
// any UI function can read it without a theme parameter on every call site.
fn pack_rgb(c: egui::Color32) -> u32 {
    ((c.r() as u32) << 16) | ((c.g() as u32) << 8) | c.b() as u32
}

fn unpack_rgb(v: u32) -> egui::Color32 {
    egui::Color32::from_rgb((v >> 16) as u8, (v >> 8) as u8, v as u8)
}

static ACCENT_RGB: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new((34 << 16) | (211 << 8) | 238);
static SOFT_RGB: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new((125 << 16) | (211 << 8) | 252);

pub(crate) fn accent() -> egui::Color32 {
    unpack_rgb(ACCENT_RGB.load(std::sync::atomic::Ordering::Relaxed))
}

pub(crate) fn soft_accent() -> egui::Color32 {
    unpack_rgb(SOFT_RGB.load(std::sync::atomic::Ordering::Relaxed))
}

fn with_alpha(c: egui::Color32, a: u8) -> egui::Color32 {
    egui::Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
}

fn mix_rgb(a: egui::Color32, b: egui::Color32, t: f32) -> egui::Color32 {
    let m = |x: u8, y: u8| (x as f32 * t + y as f32 * (1.0 - t)).round() as u8;
    egui::Color32::from_rgb(m(a.r(), b.r()), m(a.g(), b.g()), m(a.b(), b.b()))
}

/// A dark tint of the accent: the quiet fill behind accent text (the identity
/// drop well, the armed drop panel).
fn accent_dark() -> egui::Color32 {
    mix_rgb(accent(), bg(), 0.28)
}

/// Darker still, for the hovered drop panel fill.
fn accent_hover_bg() -> egui::Color32 {
    mix_rgb(accent(), deep(), 0.12)
}

/// Text drawn on an accent fill: dark on bright accents (yellow, orange and
/// the rest), white on a dark one (AMOLED's black accent).
fn ink_for(c: egui::Color32) -> egui::Color32 {
    let luma = 299 * c.r() as u32 + 587 * c.g() as u32 + 114 * c.b() as u32;
    if luma > 140_000 {
        egui::Color32::from_rgb(8, 13, 24)
    } else {
        egui::Color32::from_rgb(241, 245, 249)
    }
}

pub(crate) fn ink_on_accent() -> egui::Color32 {
    ink_for(accent())
}

/// The accent when it is drawn as text, a line or an edge rather than a fill.
/// A near-black accent (AMOLED) would vanish on the black surfaces, so those
/// uses fall back to the theme's soft accent.
pub(crate) fn accent_text() -> egui::Color32 {
    let c = accent();
    let luma = 299 * c.r() as u32 + 587 * c.g() as u32 + 114 * c.b() as u32;
    if luma > 90_000 { c } else { soft_accent() }
}

struct Theme {
    name: &'static str,
    accent: egui::Color32,
    soft: egui::Color32,
    bg: egui::Color32,
    card: egui::Color32,
    raised: egui::Color32,
    border: egui::Color32,
    deep: egui::Color32,
}

// Each theme repaints the whole shell, not just the accent: bg is the page and
// sidebar, card the cards/windows/inputs, raised the buttons, border strokes
// and hover, deep the console and drop wells. Text stays white/gray in every
// theme. The first six are the bright accents; the next nine are darker-hued
// primaries and secondaries; AMOLED is pure black surfaces. Tool Launch buttons
// keep their own colours and are not themed.
const THEMES: &[Theme] = &[
    Theme { name: "Blue", accent: egui::Color32::from_rgb(34, 211, 238), soft: egui::Color32::from_rgb(125, 211, 252), bg: egui::Color32::from_rgb(7, 23, 29), card: egui::Color32::from_rgb(19, 42, 54), raised: egui::Color32::from_rgb(25, 53, 67), border: egui::Color32::from_rgb(49, 85, 104), deep: egui::Color32::from_rgb(3, 13, 17) },
    Theme { name: "Red", accent: egui::Color32::from_rgb(238, 34, 34), soft: egui::Color32::from_rgb(242, 91, 91), bg: egui::Color32::from_rgb(22, 10, 14), card: egui::Color32::from_rgb(39, 24, 33), raised: egui::Color32::from_rgb(50, 31, 43), border: egui::Color32::from_rgb(82, 57, 71), deep: egui::Color32::from_rgb(13, 5, 8) },
    Theme { name: "Orange", accent: egui::Color32::from_rgb(238, 129, 34), soft: egui::Color32::from_rgb(242, 162, 91), bg: egui::Color32::from_rgb(22, 17, 14), card: egui::Color32::from_rgb(39, 34, 33), raised: egui::Color32::from_rgb(50, 43, 43), border: egui::Color32::from_rgb(82, 72, 71), deep: egui::Color32::from_rgb(13, 10, 8) },
    Theme { name: "Yellow", accent: egui::Color32::from_rgb(238, 211, 34), soft: egui::Color32::from_rgb(242, 222, 91), bg: egui::Color32::from_rgb(22, 23, 14), card: egui::Color32::from_rgb(39, 42, 33), raised: egui::Color32::from_rgb(50, 53, 43), border: egui::Color32::from_rgb(82, 85, 71), deep: egui::Color32::from_rgb(13, 13, 8) },
    Theme { name: "Green", accent: egui::Color32::from_rgb(34, 238, 85), soft: egui::Color32::from_rgb(91, 242, 129), bg: egui::Color32::from_rgb(7, 25, 17), card: egui::Color32::from_rgb(19, 44, 38), raised: egui::Color32::from_rgb(25, 56, 49), border: egui::Color32::from_rgb(49, 89, 79), deep: egui::Color32::from_rgb(3, 15, 11) },
    Theme { name: "Gray", accent: egui::Color32::from_rgb(136, 136, 136), soft: egui::Color32::from_rgb(167, 167, 167), bg: egui::Color32::from_rgb(15, 18, 21), card: egui::Color32::from_rgb(29, 34, 43), raised: egui::Color32::from_rgb(37, 44, 55), border: egui::Color32::from_rgb(65, 73, 87), deep: egui::Color32::from_rgb(8, 10, 13) },
    Theme { name: "Navy", accent: egui::Color32::from_rgb(37, 99, 235), soft: egui::Color32::from_rgb(96, 165, 250), bg: egui::Color32::from_rgb(7, 15, 29), card: egui::Color32::from_rgb(19, 31, 53), raised: egui::Color32::from_rgb(26, 39, 67), border: egui::Color32::from_rgb(50, 67, 103), deep: egui::Color32::from_rgb(4, 8, 17) },
    Theme { name: "Teal", accent: egui::Color32::from_rgb(13, 148, 136), soft: egui::Color32::from_rgb(45, 212, 191), bg: egui::Color32::from_rgb(6, 18, 21), card: egui::Color32::from_rgb(17, 36, 43), raised: egui::Color32::from_rgb(23, 45, 55), border: egui::Color32::from_rgb(46, 75, 87), deep: egui::Color32::from_rgb(2, 10, 13) },
    Theme { name: "Emerald", accent: egui::Color32::from_rgb(5, 150, 105), soft: egui::Color32::from_rgb(52, 211, 153), bg: egui::Color32::from_rgb(5, 19, 19), card: egui::Color32::from_rgb(16, 36, 40), raised: egui::Color32::from_rgb(22, 45, 51), border: egui::Color32::from_rgb(44, 75, 82), deep: egui::Color32::from_rgb(2, 11, 11) },
    Theme { name: "Crimson", accent: egui::Color32::from_rgb(185, 28, 28), soft: egui::Color32::from_rgb(248, 113, 113), bg: egui::Color32::from_rgb(18, 10, 13), card: egui::Color32::from_rgb(34, 24, 32), raised: egui::Color32::from_rgb(43, 31, 42), border: egui::Color32::from_rgb(73, 56, 70), deep: egui::Color32::from_rgb(10, 5, 8) },
    Theme { name: "Amber", accent: egui::Color32::from_rgb(180, 83, 9), soft: egui::Color32::from_rgb(245, 158, 11), bg: egui::Color32::from_rgb(18, 14, 12), card: egui::Color32::from_rgb(33, 29, 31), raised: egui::Color32::from_rgb(43, 37, 40), border: egui::Color32::from_rgb(72, 65, 67), deep: egui::Color32::from_rgb(10, 8, 7) },
    Theme { name: "Royal", accent: egui::Color32::from_rgb(109, 40, 217), soft: egui::Color32::from_rgb(139, 92, 246), bg: egui::Color32::from_rgb(13, 10, 27), card: egui::Color32::from_rgb(26, 25, 51), raised: egui::Color32::from_rgb(34, 32, 65), border: egui::Color32::from_rgb(61, 58, 100), deep: egui::Color32::from_rgb(7, 6, 16) },
    Theme { name: "Magenta", accent: egui::Color32::from_rgb(162, 28, 175), soft: egui::Color32::from_rgb(217, 70, 239), bg: egui::Color32::from_rgb(17, 10, 24), card: egui::Color32::from_rgb(32, 24, 47), raised: egui::Color32::from_rgb(41, 31, 60), border: egui::Color32::from_rgb(70, 56, 94), deep: egui::Color32::from_rgb(9, 5, 15) },
    Theme { name: "Bronze", accent: egui::Color32::from_rgb(146, 99, 52), soft: egui::Color32::from_rgb(200, 150, 100), bg: egui::Color32::from_rgb(16, 15, 15), card: egui::Color32::from_rgb(30, 31, 35), raised: egui::Color32::from_rgb(39, 39, 45), border: egui::Color32::from_rgb(67, 67, 74), deep: egui::Color32::from_rgb(8, 8, 9) },
    Theme { name: "Indigo", accent: egui::Color32::from_rgb(79, 70, 229), soft: egui::Color32::from_rgb(129, 140, 248), bg: egui::Color32::from_rgb(11, 13, 28), card: egui::Color32::from_rgb(23, 28, 53), raised: egui::Color32::from_rgb(31, 36, 66), border: egui::Color32::from_rgb(56, 62, 102), deep: egui::Color32::from_rgb(5, 7, 17) },
    Theme { name: "AMOLED", accent: egui::Color32::from_rgb(32, 32, 32), soft: egui::Color32::from_rgb(226, 232, 240), bg: egui::Color32::from_rgb(0, 0, 0), card: egui::Color32::from_rgb(8, 8, 8), raised: egui::Color32::from_rgb(16, 16, 16), border: egui::Color32::from_rgb(40, 40, 40), deep: egui::Color32::from_rgb(0, 0, 0) },
];

static BG_RGB: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new((5 << 16) | (8 << 8) | 12);
static CARD_RGB: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new((17 << 16) | (23 << 8) | 33);
static RAISED_RGB: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new((24 << 16) | (31 << 8) | 44);
static BORDER_RGB: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new((52 << 16) | (61 << 8) | 78);
static DEEP_RGB: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new((2 << 16) | (4 << 8) | 7);

fn apply_theme(ix: usize) {
    let t = &THEMES[ix.min(THEMES.len() - 1)];
    use std::sync::atomic::Ordering::Relaxed;
    ACCENT_RGB.store(pack_rgb(t.accent), Relaxed);
    SOFT_RGB.store(pack_rgb(t.soft), Relaxed);
    BG_RGB.store(pack_rgb(t.bg), Relaxed);
    CARD_RGB.store(pack_rgb(t.card), Relaxed);
    RAISED_RGB.store(pack_rgb(t.raised), Relaxed);
    BORDER_RGB.store(pack_rgb(t.border), Relaxed);
    DEEP_RGB.store(pack_rgb(t.deep), Relaxed);
}

/// Page and sidebar fill.
pub(crate) fn bg() -> egui::Color32 {
    unpack_rgb(BG_RGB.load(std::sync::atomic::Ordering::Relaxed))
}

/// Cards, windows, inputs.
pub(crate) fn card() -> egui::Color32 {
    unpack_rgb(CARD_RGB.load(std::sync::atomic::Ordering::Relaxed))
}

/// Secondary buttons and tabs.
pub(crate) fn raised() -> egui::Color32 {
    unpack_rgb(RAISED_RGB.load(std::sync::atomic::Ordering::Relaxed))
}

/// Strokes, dividers, hover fill.
pub(crate) fn border() -> egui::Color32 {
    unpack_rgb(BORDER_RGB.load(std::sync::atomic::Ordering::Relaxed))
}

/// Console and drop wells.
pub(crate) fn deep() -> egui::Color32 {
    unpack_rgb(DEEP_RGB.load(std::sync::atomic::Ordering::Relaxed))
}

/// Theme border, lightened a touch - the permanent outline for input boxes
/// and small ghost buttons so they read as boxes at rest, not only on hover.
fn border_light() -> egui::Color32 {
    mix_rgb(egui::Color32::from_rgb(255, 255, 255), border(), 0.22)
}

/// The theme choice lives in `HKCU\Software\PS3AIO` under the value `theme`,
/// not a txt file. A `theme.txt` from an older build is imported once and the
/// file removed.
fn theme_load() -> usize {
    let name = match assoc::setting_get("theme") {
        Some(v) => v,
        None => match assoc::roaming()
            .and_then(|d| std::fs::read_to_string(d.join("theme.txt")).ok())
        {
            Some(text) => {
                let legacy = text.trim().to_string();
                if !legacy.is_empty() {
                    assoc::setting_set("theme", &legacy);
                }
                if let Some(d) = assoc::roaming() {
                    let _ = std::fs::remove_file(d.join("theme.txt"));
                }
                legacy
            }
            None => return 0,
        },
    };
    THEMES.iter().position(|t| t.name.eq_ignore_ascii_case(name.trim())).unwrap_or(0)
}

fn theme_save(ix: usize) {
    assoc::setting_set("theme", THEMES[ix.min(THEMES.len() - 1)].name);
    if let Some(d) = assoc::roaming() {
        let p = d.join("theme.txt");
        if p.exists() {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Language code, same registry value scheme as the theme (`language`).
fn lang_load() -> usize {
    let code = match assoc::setting_get("language") {
        Some(v) => v,
        None => match assoc::roaming()
            .and_then(|d| std::fs::read_to_string(d.join("language.txt")).ok())
        {
            Some(text) => {
                let legacy = text.trim().to_string();
                if !legacy.is_empty() {
                    assoc::setting_set("language", &legacy);
                }
                if let Some(d) = assoc::roaming() {
                    let _ = std::fs::remove_file(d.join("language.txt"));
                }
                legacy
            }
            None => return 0,
        },
    };
    lang::LANGS.iter().position(|l| l.code.eq_ignore_ascii_case(code.trim())).unwrap_or(0)
}

fn lang_save(ix: usize) {
    assoc::setting_set("language", lang::LANGS[ix.min(lang::LANGS.len() - 1)].code);
    if let Some(d) = assoc::roaming() {
        let p = d.join("language.txt");
        if p.exists() {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Where Continue saves the console identity: `%APPDATA%\PS3AIO\identity.txt`,
/// beside keys.txt, so an update or a fresh exe keeps it.
fn identity_file() -> Option<PathBuf> {
    assoc::roaming().map(|d| d.join(identity::FILE_NAME))
}

/// Whether the launch prompt should be up. Asked once: with no saved identity
/// it shows; once Continue has written one it stays away. A prompt capture
/// (PS3KEYSHOT_OUT) still forces the screen it is capturing.
fn identity_prompt_wanted(base: bool, force: bool, has_saved: bool) -> bool {
    base && (force || !has_saved)
}

/// The prompt form pre-filled from a saved identity, so reopening the prompt
/// from Settings shows what is stored instead of a blank card.
fn identity_form_for(saved: &Option<identity::Identity>) -> identity::Form {
    match saved {
        Some(id) => identity::Form {
            eid: id.eid.hex.clone(),
            psn: id.psn.clone(),
            key_file: Some(identity::FILE_NAME.to_string()),
            key_error: None,
        },
        None => identity::Form::default(),
    }
}

/// Display name of a theme in the current interface language.
fn theme_label(ix: usize) -> &'static str {
    match ix {
        0 => lang::tr(lang::BLUE),
        1 => lang::tr(lang::RED),
        2 => lang::tr(lang::ORANGE),
        3 => lang::tr(lang::YELLOW),
        4 => lang::tr(lang::GREEN),
        5 => lang::tr(lang::GRAY),
        6 => lang::tr(lang::NAVY),
        7 => lang::tr(lang::TEAL),
        8 => lang::tr(lang::EMERALD),
        9 => lang::tr(lang::CRIMSON),
        10 => lang::tr(lang::AMBER),
        11 => lang::tr(lang::ROYAL),
        12 => lang::tr(lang::MAGENTA),
        13 => lang::tr(lang::BRONZE),
        14 => lang::tr(lang::INDIGO),
        _ => lang::tr(lang::AMOLED),
    }
}

/// Give the headless `--run` path somewhere to print.
///
/// A windows-subsystem binary has no console of its own, so `println!` from a
/// redirected pipe works but output typed into a shell would vanish. Two cases:
///
/// - stdout already has a valid handle: the caller redirected it (a pipe, a
///   file). Leave it alone - replacing it would break the capture harnesses.
/// - no handle at all and a parent console exists: attach to it and reopen
///   CONOUT$ so `eprintln!` progress lands in the caller's terminal.
///
/// Started from Explorer there is no parent console, AttachConsole fails, and
/// nothing happens - which is exactly right, since that path opens a window.
#[cfg(windows)]
fn attach_parent_console() {
    use std::ffi::c_void;

    extern "system" {
        fn GetStdHandle(n_std_handle: u32) -> *mut c_void;
        fn AttachConsole(dw_process_id: u32) -> i32;
        fn CreateFileW(
            file_name: *const u16,
            desired_access: u32,
            share_mode: u32,
            security: *mut c_void,
            creation: u32,
            flags: u32,
            template: *mut c_void,
        ) -> *mut c_void;
        fn SetStdHandle(n_std_handle: u32, handle: *mut c_void) -> i32;
    }

    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
    const STD_ERROR_HANDLE: u32 = -12i32 as u32;
    const ATTACH_PARENT_PROCESS: u32 = -1i32 as u32;
    const INVALID_HANDLE_VALUE: *mut c_void = -1isize as *mut c_void;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_SHARE_READ_WRITE: u32 = 0x0000_0003;
    const OPEN_EXISTING: u32 = 3;

    unsafe {
        let existing = GetStdHandle(STD_OUTPUT_HANDLE);
        if !existing.is_null() && existing != INVALID_HANDLE_VALUE {
            return;
        }
        if AttachConsole(ATTACH_PARENT_PROCESS) == 0 {
            return;
        }
        let mut name: Vec<u16> = "CONOUT$".encode_utf16().collect();
        name.push(0);
        let con = CreateFileW(
            name.as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_READ_WRITE,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        );
        if con.is_null() || con == INVALID_HANDLE_VALUE {
            return;
        }
        SetStdHandle(STD_OUTPUT_HANDLE, con);
        SetStdHandle(STD_ERROR_HANDLE, con);
    }
}

#[cfg(not(windows))]
fn attach_parent_console() {}

fn main() -> eframe::Result {
    attach_parent_console();
    let argv: Vec<String> = std::env::args().collect();
    if argv.len() >= 2 && argv[1] == "--run" {
        // Headless: ps3_aio --run <func> [args...]  (for verifying native output vs the real exe)
        let func = argv.get(2).cloned().unwrap_or_default();
        let args: Vec<String> = argv[3..].to_vec();
        let bools: Vec<bool> = Vec::new();
        let progress = |p: u32, m: &str| eprintln!("[{:3}%] {}", p, m);
        match run_native_func(&func, &args, &bools, &progress) {
            Ok(out) => {
                println!("{}", out);
                // Server funcs hand back a listener that lives in a background
                // thread. In GUI mode the app keeps running; headless there is
                // nothing to hold the process open, so park it here.
                if func.ends_with("_serve") {
                    loop { std::thread::sleep(std::time::Duration::from_secs(3600)); }
                }
                std::process::exit(0);
            }
            Err(e) => { eprintln!("ERROR: {}", e); std::process::exit(1); }
        }
    }

    // `ps3_aio --hex <file>` opens the Eboot Editor with that file already
    // loaded - the drop target for "here, look at this one".
    if let Some(pos) = argv.iter().position(|a| a == "--hex") {
        if let Some(p) = argv.get(pos + 1) {
            hex_preload(p);
            std::env::set_var("PS3SHOT", "Eboot Editor");
        }
    }

    // Association maintenance from a shell, for a script or an installer that
    // does not want to click. The File types page runs the same functions.
    if argv.iter().any(|a| a == "--register")
        || argv.iter().any(|a| a == "--unregister")
        || argv.iter().any(|a| a == "--install-ext")
        || argv.iter().any(|a| a == "--scan")
    {
        let removing = argv.iter().any(|a| a == "--unregister");
        let forcing = argv.iter().any(|a| a == "--install-ext");
        let scanning = argv.iter().any(|a| a == "--scan");
        if removing {
            match assoc::uninstall() {
                Ok(()) => println!("removed every association key this toolset wrote"),
                Err(e) => {
                    eprintln!("ERROR: {}", e);
                    std::process::exit(1);
                }
            }
        } else if scanning {
            match assoc::scan_and_repair(&assoc::exe_path()) {
                Ok(rows) if rows.is_empty() => {
                    println!("nothing to repair: every association already points at this exe")
                }
                Ok(rows) => {
                    println!("repointed {} extensions at this exe:", rows.len());
                    for r in rows {
                        println!("  {}", r);
                    }
                }
                Err(e) => {
                    eprintln!("ERROR: {}", e);
                    std::process::exit(1);
                }
            }
        } else {
            let done = if forcing { assoc::install_force() } else { assoc::install() };
            match done {
                Ok(rows) => {
                    println!(
                        "{} {} extensions:",
                        if forcing { "installed as default for" } else { "registered" },
                        rows.len()
                    );
                    for r in rows {
                        println!("  {}", r);
                    }
                }
                Err(e) => {
                    eprintln!("ERROR: {}", e);
                    std::process::exit(1);
                }
            }
        }
        std::process::exit(0);
    }

    // `--data` prints the two folders and creates them if missing, which is
    // what a support bundle or a bug report needs to name.
    if argv.iter().any(|a| a == "--data") {
        for note in assoc::ensure_layout() {
            println!("{}", note);
        }
        println!("roaming: {}", assoc::roaming().map(|p| p.display().to_string()).unwrap_or_default());
        println!("local:   {}", assoc::local().map(|p| p.display().to_string()).unwrap_or_default());
        println!("keys:    {}", assoc::keys_path().display());
        println!("exe:     {}", assoc::exe_path().display());
        std::process::exit(0);
    }

    // Explorer hands a double-clicked file over as an ordinary argument, and
    // the association command writes it quoted. `PS3OPEN` carries it to `App`,
    // which picks the tool from the association table. A leading dash is a
    // switch, never a path, so it is skipped here. `--hex` owns its own path
    // and would otherwise be opened twice.
    let hex_mode = argv.iter().any(|a| a == "--hex");
    if !hex_mode && std::env::var("PS3OPEN").is_err() {
        if let Some(p) = argv.iter().skip(1).find(|a| !a.starts_with('-')) {
            std::env::set_var("PS3OPEN", p);
        }
    }

    // Explorer launch (no arguments) gets no console window. Anything run from a
    // shell - --run, --register, --data - keeps its console so output lands.
    // --hex and a file handed over by Explorer are GUI launches: hide it.
    if argv.len() < 2
        || argv.iter().any(|a| a == "--hex")
        || std::env::var("PS3OPEN").is_ok()
    {
        hide_console();
    }

    // The version belongs in the title bar. After an update the window is
    // otherwise pixel-identical to the one before it, and the release notes
    // opening is the only other tell - which a reader who closes them has no
    // way to check against. A title that reads "PS3 All-in-One Toolset v1.0.3
    // Beta" answers "did the swap actually land" from the taskbar, without
    // opening anything.
    let title = window_title();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1180.0, 860.0])
            .with_min_inner_size([800.0, 500.0])
            .with_icon(std::sync::Arc::new(window_icon()))
            .with_title(&title),
        ..Default::default()
    };
    eframe::run_native(&title, options, Box::new(|cc| {
        setup_fonts(&cc.egui_ctx);
        Ok(Box::new(App::new(&cc.egui_ctx)))
    }))
}

/// The window title, with the build in it.
///
/// One function so the taskbar, the title bar and the About panel cannot
/// disagree about which build is running.
fn window_title() -> String {
    if update::TEST_BUILD {
        format!("PS3 All-in-One Toolset {} - TEST BUILD", update::release_label())
    } else {
        format!("PS3 All-in-One Toolset {}", update::release_label())
    }
}

/// The window icon, as raw RGBA baked at build time.
///
/// The window icon: `assets/icon-256.rgba` (same artwork as `assets/app.ico`)
/// deflated with zlib into `assets/icon-256.z` - 262 KB of raw pixels packs to
/// ~67 KB, and flate2 is already linked for the PKG code. Inflated once at
/// startup; no image decoder involved.
///
/// Non-Windows targets ignore this - the builder is Windows-only, where the
/// taskbar is the only thing that reads it.
const ICON_RGBA_Z: &[u8] = include_bytes!("../assets/icon-256.z");

/// Side length of the inflated icon. Asserted against the decoded length in a
/// test, so a regenerated icon at a different size cannot silently shear the
/// image.
const ICON_SIDE: u32 = 256;

fn icon_rgba() -> Vec<u8> {
    use std::io::Read;
    let mut out = Vec::with_capacity((ICON_SIDE * ICON_SIDE * 4) as usize);
    flate2::read::ZlibDecoder::new(ICON_RGBA_Z)
        .read_to_end(&mut out)
        .expect("icon-256.z is a zlib stream of 256x256 RGBA");
    out
}

fn window_icon() -> egui::IconData {
    egui::IconData {
        rgba: icon_rgba(),
        width: ICON_SIDE,
        height: ICON_SIDE,
    }
}

/// Hex Editor card logo: `assets/hex-64.z` is a 64x64 RGBA image deflated with
/// zlib (~5.5 KB), inflated once at startup into a texture.
const HEX_ICON_SIDE: u32 = 64;
const HEX_ICON_Z: &[u8] = include_bytes!("../assets/hex-64.z");

fn load_z_texture(
    ctx: &egui::Context,
    name: &str,
    side: u32,
    z: &[u8],
) -> Option<egui::TextureHandle> {
    use std::io::Read;
    let want = (side * side * 4) as usize;
    let mut rgba = Vec::with_capacity(want);
    flate2::read::ZlibDecoder::new(z).read_to_end(&mut rgba).ok()?;
    if rgba.len() != want {
        return None;
    }
    let img = egui::ColorImage::from_rgba_unmultiplied([side as usize, side as usize], &rgba);
    Some(ctx.load_texture(name, img, egui::TextureOptions::LINEAR))
}

// GetConsoleWindow + ShowWindow without pulling in a windows crate: both are in
// kernel32/user32, which the CRT already links on this target.
#[cfg(windows)]
fn hide_console() {
    extern "system" {
        fn GetConsoleWindow() -> *mut std::ffi::c_void;
        fn ShowWindow(hwnd: *mut std::ffi::c_void, cmd: i32) -> i32;
    }
    const SW_HIDE: i32 = 0;
    unsafe {
        let h = GetConsoleWindow();
        if !h.is_null() {
            ShowWindow(h, SW_HIDE);
        }
    }
}

#[cfg(not(windows))]
fn hide_console() {}

fn apply_theme_style(ctx: &egui::Context) {
    // Lock the app to its dark design regardless of the OS theme, and paint the
    // egui-drawn widgets (inputs, scrollbars, separators) in the theme palette.
    ctx.options_mut(|o| o.theme_preference = egui::ThemePreference::Dark);
    let mut style = (*ctx.style()).clone();
    style.visuals = egui::Visuals::dark();
    style.visuals.panel_fill = bg();
    style.visuals.window_fill = card();
    style.visuals.extreme_bg_color = card();
    style.visuals.faint_bg_color = card();
    style.visuals.widgets.inactive.bg_fill = card();
    style.visuals.widgets.hovered.bg_fill = border();
    style.visuals.widgets.active.bg_fill = raised();
    style.visuals.selection.bg_fill = accent();
    ctx.set_style(style);
}

fn setup_fonts(ctx: &egui::Context) {
    apply_theme_style(ctx);
    load_system_fonts(ctx);
}

/// This build embeds no fonts (egui's default_fonts is off - it saves ~2 MB).
/// Faces are read from the Windows font folder at startup: Segoe UI for Latin
/// proportional text, Consolas for monospace, Segoe UI Symbol for symbols and
/// arrows, then the Chinese, Japanese and Korean faces as fallbacks. Missing
/// files are skipped; a machine with none of them just renders boxes.
fn load_system_fonts(ctx: &egui::Context) {
    let windir = std::env::var("WINDIR").unwrap_or_else(|_| "C:\\Windows".to_string());
    let dir = std::path::Path::new(&windir).join("Fonts");
    let mut fonts = egui::FontDefinitions::default();
    let mut any = false;
    // (key, file, proportional, monospace) - order matters: first is primary.
    let faces: [(&str, &str, bool, bool); 8] = [
        ("ui_prop", "segoeui.ttf", true, false),
        ("ui_prop2", "arial.ttf", true, false),
        ("ui_mono", "consola.ttf", false, true),
        ("ui_mono2", "cour.ttf", false, true),
        ("ui_sym", "seguisym.ttf", true, true),
        ("cjk_sc", "msyh.ttc", true, true),
        ("cjk_jp", "msgothic.ttc", true, true),
        ("cjk_kr", "malgun.ttf", true, true),
    ];
    for (name, file, prop, mono) in faces {
        if let Ok(bytes) = std::fs::read(dir.join(file)) {
            fonts.font_data.insert(name.to_string(), egui::FontData::from_owned(bytes).into());
            if prop {
                fonts.families.entry(egui::FontFamily::Proportional).or_default().push(name.to_string());
            }
            if mono {
                fonts.families.entry(egui::FontFamily::Monospace).or_default().push(name.to_string());
            }
            any = true;
        }
    }
    if any {
        ctx.set_fonts(fonts);
    }
}

#[derive(Clone)]
struct ToolDef {
    name: &'static str,
    desc: &'static str,
    category: &'static str,
    color: egui::Color32,
    fields: Vec<FieldDef>,
    native_func: &'static str,
}

#[derive(Clone)]
struct FieldDef {
    label: &'static str,
    kind: FieldKind,
}

#[derive(Clone)]
enum FieldKind {
    File(&'static [(&'static str, &'static str)]),
    Dir,
    Save(&'static [(&'static str, &'static str)]),
    Entry,
    Check,
    Combo(&'static [&'static str]),
}

struct ToolRunner {
    tool_name: String,
    /// One line about what the tool does, shown in the page banner. Carried on
    /// the runner so a tool with no transcribed panel still opens with the same
    /// header as one that has.
    tool_desc: String,
    fields: Vec<(FieldDef, FieldValue)>,
    output: Arc<Mutex<String>>,
    running: Arc<Mutex<bool>>,
    native_func: String,
    progress: Arc<Mutex<u32>>,
    /// Last output path this dialog filled in itself. Empty once the user owns
    /// the value, so a typed path is never overwritten.
    auto_out: String,
    /// Set by a drop that landed in a field. Consumed on the next frame, which
    /// starts the tool the way the Run button would. A drop that only fills a
    /// box and then waits for a second click is a drop that went half way.
    autostart: bool,
    /// Cached answer to the Run-button question
    /// (`native_func != "sfo_editor_panel" && !panel_has_action`), computed
    /// once here in `new` beside the panel seed. A page whose panel ships its
    /// own action buttons does not draw a second Run under them.
    run_button: bool,
    /// Cached answer to the drop-runs question: a drop on this page starts the
    /// tool. Every Run-button page says yes, and a panel page says yes when its
    /// action button is the tool's one action on the dropped path
    /// (`panel_runs_on_drop`). Computed once here because the hot path answers
    /// it every frame and `panel_for` builds a whole PanelSpec just to say yes
    /// or no.
    runs_on_drop: bool,
    /// Set when the tool has a transcribed original-look panel.
    panel: Option<panels::PanelState>,
    /// The console this session is running as. Attached when the runner is
    /// opened from the window; `None` in the headless and test paths, which
    /// never touch the licence tools.
    identity: Option<identity::Identity>,
    /// Last firmware entry selected on the Firmware Downloader page, so the
    /// MD5 box is refilled when the selection changes.
    fw_last: String,
}

enum FieldValue {
    Text(String),
    Bool(bool),
}

impl ToolRunner {
    fn new(tool: &ToolDef) -> Self {
        let fields = tool.fields.iter().map(|f| {
            let val = match &f.kind {
                FieldKind::Check => FieldValue::Bool(false),
                // A combo opens on its first option rather than blank, so the
                // form never shows an empty mode selector.
                FieldKind::Combo(opts) => FieldValue::Text(
                    opts.first().map(|s| s.to_string()).unwrap_or_default(),
                ),
                _ => FieldValue::Text(String::new()),
            };
            (f.clone(), val)
        }).collect();
        // One panel_for here serves the seeded panel, the Run-button answer
        // and the drop-runs answer; the hot path never asks again.
        let panel_spec = panels::panel_for(tool.name);
        let panel_drives = panel_spec.as_ref().map(panels::panel_has_action).unwrap_or(false);
        let run_button = tool.native_func != "sfo_editor_panel" && !panel_drives;
        let runs_on_drop = run_button || (panel_drives && panel_runs_on_drop(&tool.native_func));
        Self {
            tool_name: tool.name.to_string(),
            tool_desc: tool.desc.to_string(),
            fields,
            output: Arc::new(Mutex::new(String::new())),
            running: Arc::new(Mutex::new(false)),
            native_func: tool.native_func.to_string(),
            progress: Arc::new(Mutex::new(0)),
            auto_out: String::new(),
            autostart: false,
            run_button,
            runs_on_drop,
            panel: panel_spec.map(|mut spec| {
                panels::caption_bindings(&mut spec.items, &caption_map(tool.name));
                panels::PanelState::seeded(&spec)
            }),
            identity: None,
            fw_last: String::new(),
        }
    }

    /// Attach the session identity. The window passes it in when it opens a
    /// runner; the capture and test paths leave it off.
    fn with_identity(mut self, id: Option<identity::Identity>) -> Self {
        self.identity = id;
        self
    }

    fn run(&self) {
        let func = self.native_func.clone();
        let output = self.output.clone();
        let running = self.running.clone();
        let progress = self.progress.clone();

        let mut args: Vec<String> = Vec::new();
        let mut bools: Vec<bool> = Vec::new();
        for (fdef, fval) in &self.fields {
            match fval {
                FieldValue::Text(s) => args.push(s.clone()),
                FieldValue::Bool(b) => bools.push(*b),
            }
            let _ = fdef;
        }

        *lock_runner(&running, "running") = true;
        *lock_runner(&output, "output") = String::new();
        *lock_runner(&progress, "progress") = 0;

        // The Liberator runs as a console, not as an anonymous process. Without
        // the identity the run has no account to liberate for, and it would fail
        // further down inside the crypto with a message about a missing key
        // rather than a message about a missing setting.
        if identity_required(&func) && self.identity.is_none() {
            *lock_runner(&running, "running") = false;
            *lock_runner(&output, "output") = "[Blocked] The PS3 Liberator runs as your console.\n\
                 Set the EID root key and PSN ID first: Settings, General, \"Set root key and PSN ID...\".\n"
                .to_string();
            return;
        }
        // Stamped on every licence run so the output says which console it was
        // for. Masked: the log gets copied into forum posts.
        let stamp = self
            .identity
            .as_ref()
            .filter(|_| identity_required(&func))
            .map(|id| format!("Running as {}\n\n", id.footer_line()));

        thread::spawn(move || {
            let start = std::time::Instant::now();
            let progress_clone = progress.clone();
            let output_clone = output.clone();

            let progress_cb = move |pct: u32, msg: &str| {
                *lock_runner(&progress_clone, "progress") = pct;
                if !msg.is_empty() {
                    let mut o = lock_runner(&output_clone, "output");
                    o.push_str(&format!("{:3}% {}\n", pct, msg));
                }
            };

            let result = run_native_func(&func, &args, &bools, &progress_cb);
            let elapsed = start.elapsed().as_secs_f64();

            let mut o = lock_runner(&output, "output");
            if let Some(s) = &stamp {
                o.push_str(s);
            }
            match result {
                Ok(msg) => {
                    o.push_str(&msg);
                    o.push_str(&format!("\n\nCompleted in {:.2}s\n", elapsed));
                }
                Err(e) => {
                    o.push_str(&format!("\n[Error: {}]\n", e));
                }
            }
            *lock_runner(&running, "running") = false;
        });
    }
}

/// Locks one of the runner's shared cells. A poisoned mutex reports instead
/// of taking the window down.
///
/// Poison means a run thread panicked while holding the guard. The cells hold
/// only a bool, a u32 or a String with no cross-field invariant, so the guard
/// is taken back through `into_inner` and the frame keeps drawing. The one
/// report goes to stderr, which the console build attaches via
/// `attach_parent_console`.
fn lock_runner<'a, T>(cell: &'a Mutex<T>, what: &str) -> std::sync::MutexGuard<'a, T> {
    match cell.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            eprintln!("[runner] {} lock poisoned; recovered", what);
            poisoned.into_inner()
        }
    }
}

/// True when a tool's work actually depends on the console identity - the EID
/// root key and the PSN id.
///
/// One tool does: the Liberator. Everything else in the bundle works on files
/// that carry their own keys, and gating those behind a prompt would be a gate
/// for its own sake.
fn identity_required(func: &str) -> bool {
    matches!(func, "psn_liberate")
}

/// Why a tool cannot be launched from inside the toolset, or `None` if it can.
///
/// A tool is external when its work happens in another process: the toolset
/// would only be shelling out to a bundled EXE it does not own. Those rows are
/// shown so the catalogue stays honest about what exists, but they are not
/// launchable - a half-wired launcher is worse than no launcher, because it
/// fails after the user has committed to it.
///
/// The badge and the Launch gate both read this one function, so a row can
/// never say "external" while its button still lights up.
fn external_reason(func: &str) -> Option<&'static str> {
    if func.starts_with("gui:") || func.starts_with("exe:") {
        Some("External tool - the toolset does not launch these yet")
    } else {
        None
    }
}

fn run_native_func(func: &str, args: &[String], bools: &[bool], progress: &dyn Fn(u32, &str)) -> Result<String, String> {
    // The UI refuses to offer these, but the dispatcher refuses them too: a
    // launch can arrive from a script or a stale saved form, not only a click.
    // One gate, checked at the point of action rather than the point of paint.
    if let Some(why) = external_reason(func) {
        return Err(why.to_string());
    }

    match func {
        "psn_liberate" => native_psn_liberate(args, bools, progress),
        "hex_edit_selftest" => selftest_hex_edit(),
        "eboot_v45_selftest" => selftest_eboot_v45(),
        "hex_patch" => native_hex_patch(args),
        "panel_binding_report" => native_panel_binding_report(args),
        "sfo_editor_selftest" => native_sfo_editor_selftest(args),
        "lastgame_customizer" => native_lastgame_customizer(args, progress),
        "ps3game_settings" => native_ps3game_settings(args, progress),
        "ps3rip" => native_ps3rip(args, progress),
        "exe:" => native_launch_exe(func, args, progress),
        "gui:" => native_launch_gui(func, progress),
        "tool_count" => Ok(format!("{}", all_tools().len())),
        "make_fself" | "eboot_resign" | "eboot_decrypt" | "eboot_info" | "eboot_fw_list" | "eboot_fw_resign" | "eboot_string_patch" | "get_symbols" | "get_console_id" | "edat_decrypt" | "edat_inspect" | "edat_klic_list" | "edat_license" | "klic_brute" | "edat_brute" | "eboot_brute" | "self_decrypt" | "np_free_resign" | "pfd_resign" | "ps1_memcard" | "ps2classic_crypt" => native_eboot_tools(func, args, progress),
        "sfo_print" | "sfo_edit" | "sfb_parse" | "sfb_edit" | "lic_dat_edit" | "pkg_info" | "pkg_view" | "pkg_extract" | "rap_to_klic" | "pkg_contentid" | "file_split" | "file_join" | "compare_elf" | "pup_extract" | "iso_extract" | "iso_inspect" | "psarc_extract" | "psarc_list" | "psarc_pack" | "archive_extract" | "dirsplit" | "pkg_build" | "hex_view" | "hard_link" | "hdd_browse" | "fat32_format" | "pup_view" | "registry_read" | "rif_to_rap" | "rap_to_klic_file" | "iso_build" | "pkg_finalize" => native_pkg_tools(func, args, progress),
        "ftp_client_op" | "ftp_sync" | "net_serve" | "ps3netsrv_serve" | "mmras_client_op" | "mmras_serve" | "web_temp" | "web_debug" | "netsrv_merge" | "cheat_read" | "cover_upload" | "mmtm_install" | "dex_mount" | "bdemu_read" | "games_database" | "game_updates" | "game_integrity" => native_net_tools(func, args, progress),
        "bruteforce_save" | "bsd_patch" | "bsd_apply" | "bsd_global" | "bsd_games" | "bsd_unlock" | "retroxmb_create" | "psp2ps3_convert" | "pbp_unpack" | "create_ps3_extra" | "xmb_xml_gen" | "pbp_pack" => native_save_media_tools(func, args, progress),
        "flash_dump_check" | "trophy_edit" | "sfm_edit" | "firmware_download" => native_extras(func, args, progress),
        _ if func.starts_with("exe:") => native_launch_exe(func, args, progress),
        _ if func.starts_with("gui:") => native_launch_gui(func, progress),
        _ => Err(format!("Unknown function: {}", func)),
    }
}

fn native_extras(func: &str, args: &[String], progress: &dyn Fn(u32, &str)) -> Result<String, String> {
    let g = |i: usize| args.get(i).map(|s| s.trim()).unwrap_or("");
    match func {
        "flash_dump_check" => {
            if g(0).is_empty() {
                return Err("Missing flash dump file".to_string());
            }
            extras::flash_dump_check(std::path::Path::new(g(0)), g(1))
        }
        "trophy_edit" => extras::trophy_edit(g(1), g(0), g(2), progress),
        "sfm_edit" => extras::sfm_edit(g(1), g(0)),
        "firmware_download" => extras::firmware_download(g(0), g(1), progress),
        _ => Err(format!("Unknown function: {}", func)),
    }
}

fn native_psn_liberate(args: &[String], bools: &[bool], progress: &dyn Fn(u32, &str)) -> Result<String, String> {
let err = |e: std::io::Error| e.to_string();
use std::path::Path;
    let a = |i: usize| -> &str {
        let s = args.get(i).map(|s| s.trim()).unwrap_or("");
        // PowerShell drops empty arguments passed to native exes, so
        // "-" is the placeholder a blank field is written as.
        if s == "-" { "" } else { s }
    };
    let path = |i: usize| -> Option<std::path::PathBuf> {
        let s = a(i);
        if s.is_empty() { None } else { Some(Path::new(s).to_path_buf()) }
    };
    let out_dir_opt = path(6);
    let passthrough = bools.first().copied().unwrap_or(false);
    let raw_extra = a(9);
    // The Extra menu's "Liberate ..." entries mostly ride the same
    // pipeline as the output buttons - the form already says what to
    // build - so they fall through to `liberate`. PS2 is the exception:
    // it also writes the placeholder licence the PS2 emulator wants.
    let extra = match raw_extra {
        "liberate_ps1" | "liberate_mini" | "liberate_dlc" | "liberate_theme"
        | "liberate_avatar" => "",
        other => other,
    };
    let keys_file = assoc::keys_path();

    if !extra.is_empty() {
        return match extra {
            "rif2rap" => {
                let dir = path(5).ok_or("Missing RIFs and RAPs Directory")?;
                let mut n = 0usize;
                let mut log = String::new();
                for e in std::fs::read_dir(&dir).map_err(err)? {
                    let p = e.map_err(err)?.path();
                    if p.extension().and_then(|s| s.to_str())
                        .map(|s| s.eq_ignore_ascii_case("rif")) != Some(true) { continue; }
                    match psnlib::rif_to_rap_file(&p, None, &dir) {
                        Ok(m) => { log.push_str(&m); log.push_str("\n\n"); n += 1; }
                        Err(e) => log.push_str(&format!("{}: {}\n", p.display(), e)),
                    }
                }
                if n == 0 {
                    if log.is_empty() {
                        return Err(format!("No .rif files in {}", dir.display()));
                    }
                    return Err(log.trim_end().to_string());
                }
                Ok(log)
            }
            "ps2_rap" => {
                let cid = a(10);
                let cid = if cid.is_empty() {
                    path(0).map(|p| psnlib::pkg_content_id(&p).unwrap_or_default()).unwrap_or_default()
                } else { cid.to_string() };
                let out_dir = out_dir_opt.clone().ok_or("Missing OUPUT Directory")?;
                std::fs::create_dir_all(&out_dir).map_err(err)?;
                let dest = out_dir.join(format!("{}.rap", cid));
                psnlib::ps2_placeholder_rap(&cid, &dest).map_err(err)
            }
            "klic_import" => {
                let dir = path(5).or_else(|| path(6)).ok_or("Missing a directory for Klic.log")?;
                let log = dir.join("Klic.log");
                if !log.exists() { return Err(format!("No Klic.log in {}", dir.display())); }
                let dest = dir.join("my_klics.txt");
                psnlib::klic_import(&log, &dest).map_err(err)
            }
            "install_disc" => {
                let src = path(6).ok_or("Missing OUPUT Directory")?;
                psnlib::make_pkg_install_disc(&src, &src, "PSNINSTALL", Some(progress)).map_err(err)
            }
            "update_db" => {
                let mut dirs: Vec<std::path::PathBuf> = Vec::new();
                for i in 0..7usize {
                    if let Some(p) = path(i) { if p.is_dir() { dirs.push(p); } }
                }
                if dirs.is_empty() { return Err("Point at least one content directory at the form".into()); }
                psnlib::update_database(&dirs, &out_dir_opt.clone().ok_or("Missing OUPUT Directory")?, Some(progress)).map_err(err)
            }
            "rap2klic" => {
                let dir = path(5).ok_or("Missing RIFs and RAPs Directory")?;
                psnlib::rap_dir_to_klic(&dir).map_err(err)
            }
            "liberate_ps2" => {
                let pkg = path(0).ok_or("Liberate PS2 Game needs a PS2 classic .pkg")?;
                let out_dir = out_dir_opt.clone().ok_or("Missing OUPUT Directory")?;
                std::fs::create_dir_all(&out_dir).map_err(err)?;
                psnlib::liberate_ps2_placeholder(&pkg, &out_dir, Some(progress)).map_err(err)
            }
            other => Err(format!("Unknown Extra action: {}", other)),
        };            }

    let mode_s = a(7);
    let mode = psnlib::OutputMode::parse(if mode_s.is_empty() { "GAME FOLDER" } else { mode_s });
    let resign_s = a(8);
    let resign = psnlib::ResignTarget::parse(if resign_s.is_empty() { "none" } else { resign_s });
    let opts = psnlib::LiberateOpts {
        pkg: path(0),
        game_dir: path(1),
        unlock_dir: path(2),
        patch_dir: path(3),
        dlc_dir: path(4),
        rap_dir: path(5),
        out_dir: out_dir_opt.clone().ok_or("Missing OUPUT Directory")?,
        mode,
        passthrough,
        resign,
        keys_file,
        content_id: a(10).to_string(),
    };
    psnlib::liberate(&opts, Some(progress)).map_err(err)
}

fn selftest_hex_edit() -> Result<String, String> {
    // Headless proof of the byte editor: the same splice, undo, redo,
    // insert and typed-write paths the buttons call, run against small
    // buffers so the behaviour is checkable without a window.
    fn check(
        out: &mut String,
        ok: &mut usize,
        bad: &mut usize,
        name: &str,
        pass: bool,
        detail: String,
    ) {
        if pass {
            *ok += 1;
        } else {
            *bad += 1;
        }
        out.push_str(&format!(
            "{} {:<38} {}\n",
            if pass { "OK  " } else { "FAIL" },
            name,
            detail
        ));
    }
    let mut out = String::new();
    let (mut ok, mut bad) = (0usize, 0usize);

    // 1. An overwrite is reversible and replayable.
    let mut s = HexState { data: vec![0x10, 0x20, 0x30], ..hex_state_new() };
    let w = hex_splice(&mut s, 1, 1, vec![0xaa]).is_ok();
    let wrote = s.data == vec![0x10, 0xaa, 0x30];
    hex_replay(&mut s, false);
    let undone = s.data == vec![0x10, 0x20, 0x30];
    hex_replay(&mut s, true);
    let redone = s.data == vec![0x10, 0xaa, 0x30];
    check(&mut out, &mut ok, &mut bad, "overwrite writes",
          w && wrote, format!("{:02X?}", s.data));
    check(&mut out, &mut ok, &mut bad, "undo restores",
          undone, "back to 10 20 30".to_string());
    check(&mut out, &mut ok, &mut bad, "redo reapplies",
          redone, "back to 10 AA 30".to_string());

    // 2. A run of adjacent byte writes collapses to one undo step.
    let mut s = HexState { data: vec![0, 0, 0, 0], ..hex_state_new() };
    for i in 0..4 {
        let _ = hex_splice(&mut s, i, 1, vec![(i as u8) + 1]);
    }
    let stepped = s.undo.len() == 1;
    hex_replay(&mut s, false);
    let all_back = s.data == vec![0, 0, 0, 0];
    check(&mut out, &mut ok, &mut bad, "four byte writes, one undo step",
          stepped && all_back, format!("{} step(s)", 1));

    // 3. Insert grows by one and undoes back to the same length.
    let mut s = HexState { data: vec![1, 2, 3], ..hex_state_new() };
    let ins = hex_insert_byte(&mut s, 1).is_ok();
    let grew = s.data == vec![1, 0, 2, 3];
    hex_replay(&mut s, false);
    let shrunk = s.data == vec![1, 2, 3];
    check(&mut out, &mut ok, &mut bad, "insert byte then undo",
          ins && grew && shrunk, format!("{:02X?}", s.data));

    // 4. Delete removes the named range and undoes it.
    let mut s = HexState { data: vec![1, 2, 3], ..hex_state_new() };
    let del = hex_splice(&mut s, 1, 1, Vec::new()).is_ok();
    let cut = s.data == vec![1, 3];
    hex_replay(&mut s, false);
    let back = s.data == vec![1, 2, 3];
    check(&mut out, &mut ok, &mut bad, "delete byte then undo",
          del && cut && back, format!("{:02X?}", s.data));

    // 5. Nibble typing: two digits make one byte, then advance.
    let mut s = HexState { data: vec![0x7f, 0x00], ..hex_state_new() };
    hex_type_nibble(&mut s, 0, 4);
    let half = s.data[0] == 0x4f && s.cursor == 0;
    hex_type_nibble(&mut s, 0, 5);
    let full = s.data[0] == 0x45 && s.cursor == 1;
    check(&mut out, &mut ok, &mut bad, "nibble typing builds a byte",
          half && full, format!("7F -> 4 -> {:02X} -> 45", 0x4f));

    // 6. The Write box stores the typed value's binary form.
    let mut s = HexState { data: vec![0; 8], ..hex_state_new() };
    let enc = crate::inspect::encode_value(
        crate::inspect::Kind::Int(32), "1", crate::inspect::Endian::Little);
    let written = match &enc {
        Ok(b) => hex_splice(&mut s, 0, b.len(), b.clone()).is_ok()
            && s.data[..4] == [1, 0, 0, 0],
        Err(_) => false,
    };
    check(&mut out, &mut ok, &mut bad, "typed write int32 1 (LE)",
          written, format!("{:02X?}", &s.data[..4]));

    // 7. Out of range is refused by name, not truncated.
    let refused = crate::inspect::encode_value(
        crate::inspect::Kind::Int(8), "300", crate::inspect::Endian::Little).is_err();
    check(&mut out, &mut ok, &mut bad, "out of range refused", refused,
          "300 does not fit 8 bits".to_string());

    // 8. A write past the end is refused rather than growing the file.
    let mut s = HexState { data: vec![1, 2], ..hex_state_new() };
    let blocked = hex_splice(&mut s, 1, 2, vec![9, 9]).is_err()
        && s.data == vec![1, 2];
    check(&mut out, &mut ok, &mut bad, "write past end refused", blocked,
          "length unchanged".to_string());

    // 9. Fill repeats the pattern to cover the whole range exactly.
    let mut s = HexState { data: vec![0; 7], ..hex_state_new() };
    let pat = crate::inspect::needle(
        "AA BB",
        crate::inspect::Options {
            target: crate::inspect::Target::Bytes,
            endian: crate::inspect::Endian::Little,
            ignore_case: false,
        },
    );
    let filled = match pat {
        Ok(n) => {
            let mut v = Vec::new();
            while v.len() < 7 {
                for &x in &n.bytes {
                    if v.len() == 7 { break; }
                    v.push(x);
                }
            }
            hex_splice(&mut s, 0, 7, v).is_ok()
                && s.data == vec![0xaa, 0xbb, 0xaa, 0xbb, 0xaa, 0xbb, 0xaa]
        }
        Err(_) => false,
    };
    check(&mut out, &mut ok, &mut bad, "fill covers an odd range", filled,
          format!("{:02X?}", s.data));

    // 10. The text column writes bytes straight through, as text.
    let mut s = HexState { data: b"................".to_vec(), ..hex_state_new() };
    let next = hex_write_text(&mut s, 4, "ElonTusk");
    let typed = next.as_ref().copied() == Ok(12)
        && &s.data[4..12] == b"ElonTusk"
        && s.data.len() == 16;
    check(&mut out, &mut ok, &mut bad, "text typing writes bytes",
          typed, format!("{:?}", String::from_utf8_lossy(&s.data[4..12])));

    // 11. A text write never grows or shrinks the file, and undoes.
    let before = s.data.len();
    hex_replay(&mut s, false);
    let rewound = &s.data[4..12] == b"........" && s.data.len() == before;
    check(&mut out, &mut ok, &mut bad, "text typing undoes",
          rewound, "same length, bytes restored".to_string());

    // 12. Text typing at the tail clips instead of failing outright.
    let mut s = HexState { data: b"abcd".to_vec(), ..hex_state_new() };
    let tail = hex_write_text(&mut s, 2, "XYZW").is_ok() && s.data == b"abXY";
    check(&mut out, &mut ok, &mut bad, "text typing clips at the end",
          tail, format!("{:?}", String::from_utf8_lossy(&s.data)));

    // 13. A byte the text column cannot render is refused, not dropped.
    let mut s = HexState { data: b"aaaa".to_vec(), ..hex_state_new() };
    let refused = hex_write_text(&mut s, 0, "\u{1}").is_err() && s.data == b"aaaa";
    check(&mut out, &mut ok, &mut bad, "unprintable text refused", refused,
          "0x01 would render as '.'".to_string());

    out.push_str(&format!("\n=== SUMMARY ===\nok={} bad={}\n", ok, bad));
    Ok(out)
}

fn selftest_eboot_v45() -> Result<String, String> {
    // Headless proof of the three v45 tools. Everything runs against a
    // synthetic ELF built here, so the result does not depend on a
    // fixture being present; the real SELF round-trip runs only when
    // one is on disk.
    fn check(out: &mut String, ok: &mut usize, bad: &mut usize,
             name: &str, pass: bool, detail: String) {
        if pass { *ok += 1; } else { *bad += 1; }
        out.push_str(&format!("{} {:<44} {}\n",
            if pass { "OK  " } else { "FAIL" }, name, detail));
    }
    fn elf32(data: &[u8]) -> Vec<u8> {
        const PHOFF: usize = 0x34;
        const DOFF: usize = PHOFF + 32;
        let mut b = vec![0u8; DOFF + data.len()];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 1;
        b[5] = 2;
        b[6] = 1;
        b[7] = 102;
        b[0x10..0x12].copy_from_slice(&2u16.to_be_bytes());
        b[0x12..0x14].copy_from_slice(&21u16.to_be_bytes());
        b[0x18..0x1C].copy_from_slice(&0x1000_0000u32.to_be_bytes());
        b[0x1C..0x20].copy_from_slice(&(PHOFF as u32).to_be_bytes());
        b[0x2A..0x2C].copy_from_slice(&32u16.to_be_bytes());
        b[0x2C..0x2E].copy_from_slice(&1u16.to_be_bytes());
        b[PHOFF..PHOFF + 4].copy_from_slice(&1u32.to_be_bytes());
        b[PHOFF + 4..PHOFF + 8].copy_from_slice(&(DOFF as u32).to_be_bytes());
        b[PHOFF + 8..PHOFF + 12].copy_from_slice(&0x1000_0000u32.to_be_bytes());
        b[PHOFF + 16..PHOFF + 20].copy_from_slice(&(data.len() as u32).to_be_bytes());
        b[PHOFF + 20..PHOFF + 24].copy_from_slice(&(data.len() as u32).to_be_bytes());
        b[PHOFF + 24..PHOFF + 28].copy_from_slice(&7u32.to_be_bytes());
        b[DOFF..].copy_from_slice(data);
        b
    }
    let mut out = String::new();
    let (mut ok, mut bad) = (0usize, 0usize);
    let dir = std::env::temp_dir().join(format!("ps3aio_v45_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let missing_keys = dir.join("__no_keys__");

    // 1. The key table is readable and ordered.
    let list = ps3lib::eboot_fw_list(&missing_keys);
    let n = list.as_ref().map(|s| s.lines().count()).unwrap_or(0);
    check(&mut out, &mut ok, &mut bad, "fw list reads the bundled table",
          matches!(&list, Ok(s) if s.contains("4.81") && n > 10),
          format!("{} lines", n));

    // 2. A version above the top keyset is refused, not downgraded.
    let hi = crate::selfwriter::fw_target(&missing_keys, "4.85");
    check(&mut out, &mut ok, &mut bad, "4.85 refused by name",
          matches!(&hi, Err(e) if e.to_string().contains("4.81")),
          hi.as_ref().err().map(|e| e.to_string()).unwrap_or_default());

    // 3. Round-trip on a real SELF when one is on disk. The path comes
    //    from the environment, never from a literal: this handler is
    //    reachable in the release binary, so an absolute path here would
    //    publish the build machine's folder layout to anyone who runs
    //    `--run eboot_v45_selftest` or strings the exe. Absent the
    //    variable the fixture simply does not exist and the check skips.
    let fixture_path = match std::env::var("PS3AIO_SELFTEST_SELF") {
        Ok(p) if !p.trim().is_empty() => std::path::PathBuf::from(p.trim()),
        _ => std::env::temp_dir().join("PS3AIO_SELFTEST_SELF.BIN"),
    };
    let fixture = fixture_path.as_path();
    if fixture.exists() {
        let dec = dir.join("dec.ELF");
        let r = ps3lib::eboot_resign_fw("Decrypt to ELF", fixture, &dec, "", "",
                                       &missing_keys, None);
        check(&mut out, &mut ok, &mut bad, "decrypt retail SELF",
              matches!(&r, Ok(_)) && dec.exists(),
              r.as_ref().err().map(|e| e.to_string()).unwrap_or_default());

        if dec.exists() {
            let cid = "UP0001-BLES80616_00-0000000000000000";
            let s481 = dir.join("out481.BIN");
            let e1 = ps3lib::eboot_resign_fw("Encrypt (HEN NPDRM)", &dec, &s481,
                                             cid, "4.81", &missing_keys, None);
            let info = ps3lib::self_info(&s481).unwrap_or_default();
            check(&mut out, &mut ok, &mut bad, "resign for 4.81 stamps 0x001C",
                  matches!(&e1, Ok(_)) && info.contains("0x001C")
                      && info.contains("0x0004008100000000"),
                  e1.as_ref().err().map(|e| e.to_string()).unwrap_or_default());

            let s355 = dir.join("out355.BIN");
            let e2 = ps3lib::eboot_resign_fw("Encrypt (HEN NPDRM)", &dec, &s355,
                                             cid, "3.55", &missing_keys, None);
            let info2 = ps3lib::self_info(&s355).unwrap_or_default();
            check(&mut out, &mut ok, &mut bad, "resign for 3.55 stamps 0x000A",
                  matches!(&e2, Ok(_)) && info2.contains("0x000A")
                      && info2.contains("0x0003005500000000"),
                  e2.as_ref().err().map(|e| e.to_string()).unwrap_or_default());

            let bad_out = dir.join("out485.BIN");
            let e3 = ps3lib::eboot_resign_fw("Encrypt (HEN NPDRM)", &dec, &bad_out,
                                             cid, "4.85", &missing_keys, None);
            check(&mut out, &mut ok, &mut bad, "resign for 4.85 refused",
                  e3.is_err() && !bad_out.exists(),
                  e3.as_ref().err().map(|e| e.to_string()).unwrap_or_default());

            // 4. Header report on a real file names every block.
            let rep = ps3lib::self_info(fixture).unwrap_or_default();
            check(&mut out, &mut ok, &mut bad, "self_info reads a retail SELF",
                  rep.contains("SCE header") && rep.contains("SELF header")
                      && rep.contains("Program headers")
                      && rep.contains("Control info"),
                  format!("{} chars", rep.len()));
        }
    } else {
        out.push_str("SKIP  real SELF fixture not present\n");
    }

    // 5. In-place string patch: length never changes.
    let src = dir.join("fit_in.ELF");
    let dst = dir.join("fit_out.ELF");
    let mut data = b"HELLO WORLD\0\0\0\0\0".to_vec();
    data.extend_from_slice(&0u32.to_be_bytes());
    let orig = elf32(&data);
    std::fs::write(&src, &orig).unwrap();
    let p1 = ps3lib::eboot_string_patch(&src, &dst, "HELLO", "HI", None);
    let o1 = std::fs::read(&dst).unwrap_or_default();
    check(&mut out, &mut ok, &mut bad, "string patch overwrites in place",
          matches!(&p1, Ok(s) if s.contains("in place"))
              && o1.len() == orig.len()
              && o1.windows(2).any(|w| w == b"HI"),
          p1.as_ref().err().map(|e| e.to_string()).unwrap_or_default());

    // 6. Longer replacement relocates and repoints.
    let src2 = dir.join("grow_in.ELF");
    let dst2 = dir.join("grow_out.ELF");
    let mut data2 = b"HELLO\0".to_vec();
    data2.extend_from_slice(&[0u8; 6]);
    data2.extend_from_slice(&0x1000_0000u32.to_be_bytes());
    let orig2 = elf32(&data2);
    std::fs::write(&src2, &orig2).unwrap();
    let p2 = ps3lib::eboot_string_patch(&src2, &dst2, "HELLO", "HELLO WORLD", None);
    let o2 = std::fs::read(&dst2).unwrap_or_default();
    let ptr_off = 0x54 + 12;
    let new_v = if o2.len() >= ptr_off + 4 {
        u32::from_be_bytes(o2[ptr_off..ptr_off + 4].try_into().unwrap())
    } else { 0 };
    check(&mut out, &mut ok, &mut bad, "string patch relocates when longer",
          matches!(&p2, Ok(s) if s.contains("appended"))
              && o2.len() > orig2.len()
              && new_v != 0x1000_0000,
          format!("ptr -> 0x{:08X}", new_v));

    // 7. An encrypted SELF is refused with the reason, not a bad patch.
    let selfp = dir.join("fake.self");
    let mut sb = vec![0u8; 0x100];
    sb[0..4].copy_from_slice(&0x5343_4500u32.to_be_bytes());
    std::fs::write(&selfp, &sb).unwrap();
    let p3 = ps3lib::eboot_string_patch(&selfp, &dir.join("x.ELF"), "A", "B", None);
    check(&mut out, &mut ok, &mut bad, "encrypted SELF refused",
          matches!(&p3, Err(e) if e.to_string().contains("decrypt")),
          p3.as_ref().err().map(|e| e.to_string()).unwrap_or_default());

    // 8. Header report on a plain ELF, and junk rejected.
    let rep2 = ps3lib::self_info(&src2).unwrap_or_default();
    let junk = dir.join("junk.bin");
    std::fs::write(&junk, vec![0u8; 64]).unwrap();
    check(&mut out, &mut ok, &mut bad, "self_info reads a plain ELF",
          rep2.contains("ELF header") && rep2.contains("PT_LOAD")
              && ps3lib::self_info(&junk).is_err(),
          format!("{} chars", rep2.len()));

    let _ = std::fs::remove_dir_all(&dir);
    out.push_str(&format!("\n=== SUMMARY ===\nok={} bad={}\n", ok, bad));
    Ok(out)
}

fn native_hex_patch(args: &[String]) -> Result<String, String> {
let err = |e: std::io::Error| e.to_string();
    // Patches a file at an offset with a typed value, through the same
    // encode and splice the editor uses. The GUI path adds a window, a
    // cursor and an undo stack; the bytes land here.
    let path = args.first().ok_or("Missing input file")?;
    let out = args.get(1).ok_or("Missing output file")?;
    let off_s = args.get(2).ok_or("Missing offset")?;
    let kind_s = args.get(3).ok_or("Missing type")?;
    let val = args.get(4).ok_or("Missing value")?;
    let off = hex_parse_offset(off_s)
        .ok_or_else(|| format!("'{}' is not an offset", off_s))?;
    let kind = match kind_s.to_ascii_lowercase().as_str() {
        "u8" => crate::inspect::Kind::Int(8),
        "u16" => crate::inspect::Kind::Int(16),
        "u24" => crate::inspect::Kind::Int(24),
        "u32" => crate::inspect::Kind::Int(32),
        "u64" => crate::inspect::Kind::Int(64),
        "f16" => crate::inspect::Kind::Float(16),
        "f32" => crate::inspect::Kind::Float(32),
        "f64" => crate::inspect::Kind::Float(64),
        "utf8" => crate::inspect::Kind::Utf8,
        "utf16" => crate::inspect::Kind::Utf16,
        other => return Err(format!("unknown type '{}'", other)),
    };
    let endian = match args.get(5).map(|s| s.as_str()).unwrap_or("le") {
        "be" | "BE" => crate::inspect::Endian::Big,
        _ => crate::inspect::Endian::Little,
    };
    let mut st = HexState { data: std::fs::read(path).map_err(err)?, ..hex_state_new() };
    let bytes = crate::inspect::encode_value(kind, val, endian)?;
    let n = bytes.len();
    let before = st.data.get(off..off + n).map(|s| s.to_vec());
    hex_splice(&mut st, off, n, bytes.clone())?;
    std::fs::write(out, &st.data).map_err(err)?;
    let hex: Vec<String> = bytes.iter().map(|b| format!("{:02X}", b)).collect();
    Ok(format!(
        "{} = {} -> {} bytes at 0x{:X} [{}] (was {})\nwrote {} bytes to {}",
        kind.label(),
        val,
        n,
        off,
        hex.join(" "),
        before
            .map(|b| b.iter().map(|x| format!("{:02X}", x)).collect::<Vec<_>>().join(" "))
            .unwrap_or_else(|| "past end".to_string()),
        st.data.len(),
        out
    ))
}

fn native_panel_binding_report(args: &[String]) -> Result<String, String> {
    // Diagnostic: how much of each tool's input list the transcribed
    // panel actually fills. Explicit table first, positional fallback
    // second, exactly as `show_runner` does it.
    let mut out = String::new();
    let mut full = 0usize;
    let mut partial = 0usize;
    let mut none = 0usize;
    let verbose = args.first().map(|s| s == "-v").unwrap_or(false);
    for t in all_tools().iter() {
        let Some(spec) = panels::panel_for(t.name) else {
            continue;
        };
        let st = panels::PanelState::new();
        let mut fields: Vec<(FieldDef, FieldValue)> = t
            .fields
            .iter()
            .map(|f| {
                let v = match f.kind {
                    FieldKind::Check => FieldValue::Bool(false),
                    _ => FieldValue::Text(String::new()),
                };
                (f.clone(), v)
            })
            .collect();
        let covered = apply_panel_bindings(t.name, &st, &mut fields);
        let total = fields.len();
        match covered.len() {
            0 if total > 0 => none += 1,
            n if n >= total => full += 1,
            _ => partial += 1,
        }
        if verbose {
            out.push_str(&format!("== {} ==\n", t.name));
            for (id, label) in panels::text_items(&spec) {
                out.push_str(&format!("   panel  {:<6} {}\n", id, label));
            }
            for (ix, f) in t.fields.iter().enumerate() {
                let fk = match f.kind {
                    FieldKind::Check => "bool",
                    FieldKind::Dir => "dir",
                    FieldKind::File(_) => "file",
                    FieldKind::Save(_) => "save",
                    FieldKind::Combo(_) => "combo",
                    FieldKind::Entry => "text",
                };
                let mark = if covered.contains(&ix) { "  " } else { "!!" };
                out.push_str(&format!("   run {mark} {:<6} {}\n", fk, f.label));
            }
        }
        if verbose || covered.len() < total {
            out.push_str(&format!(
                "{:<26} {}/{} bound{}\n",
                t.name,
                covered.len(),
                total,
                if covered.is_empty() { "  <- manual" } else { "" }
            ));
        }
    }
    out.push_str(&format!(
        "full={} partial={} none={}",
        full, partial, none
    ));
    Ok(out)
}

fn native_sfo_editor_selftest(args: &[String]) -> Result<String, String> {
use std::path::Path;
    let path = args.first().ok_or("Missing SFO path")?.to_string();
    if !Path::new(&path).is_file() {
        return Err(format!("SFO not found: {path}"));
    }
    let mut st = panels::PanelState::new();
    st.set_text("sfo_path", &path);
    let loaded = panels::sfo_load(&mut st).map_err(|e| e)?;
    let saved = panels::sfo_save(&mut st).map_err(|e| e)?;
    Ok(format!("{}\n{}", loaded, saved))
}

fn native_lastgame_customizer(args: &[String], progress: &dyn Fn(u32, &str)) -> Result<String, String> {
let err = |e: std::io::Error| e.to_string();
use std::path::Path;
    let folder = args.first().ok_or("Missing lastGAME folder")?;
    let self_path = args.get(1).map(|s| s.as_str()).unwrap_or("");
    let game_path = args.get(2).map(|s| s.as_str()).unwrap_or("");
    let title_id = args.get(3).map(|s| s.as_str()).unwrap_or("");
    let package_title_id = args.get(4).map(|s| s.as_str()).unwrap_or("");
    let title = args.get(5).map(|s| s.as_str()).unwrap_or("");
    // Combos carry their label: "1=PS3 GAME", "/dev_usb000", "(keep)".
    let item_type: u32 = args.get(6)
        .map(|s| s.trim().chars().next().and_then(|c| c.to_digit(10)).unwrap_or(1))
        .unwrap_or(1);
    let device_index: u32 = args.get(7)
        .map(|s| {
            if let Some(i) = s.find("usb") {
                s[i + 3..].chars().take_while(|c| c.is_ascii_digit())
                    .collect::<String>().parse().unwrap_or(0)
            } else {
                s.trim().parse().unwrap_or(0)
            }
        })
        .unwrap_or(0);
    let boot_mode: u32 = match args.get(8).map(|s| s.trim().to_ascii_lowercase()) {
        Some(ref v) if v == "on" => 1,
        _ => 0,
    };
    let icon0 = args.get(9).map(|s| s.trim()).filter(|s| !s.is_empty()).map(Path::new);
    let pic1 = args.get(10).map(|s| s.trim()).filter(|s| !s.is_empty()).map(Path::new);
    let pkg_out = args.get(11).map(|s| s.trim()).filter(|s| !s.is_empty()).map(Path::new);
    let add_mode = matches!(args.get(12).map(|s| s.trim().to_ascii_lowercase()),
                            Some(ref v) if v == "on" || v == "yes");
    let conf = ps3lib::LastGameConf {
        self_path,
        game_path,
        title_id,
        package_title_id,
        title,
        item_type,
        device_index,
        boot_mode,
        add_mode,
    };
    ps3lib::lastgame_customizer(Path::new(folder), &conf, icon0, pic1, pkg_out, Some(progress))
        .map_err(err)
}

fn native_ps3game_settings(args: &[String], progress: &dyn Fn(u32, &str)) -> Result<String, String> {
let err = |e: std::io::Error| e.to_string();
use std::path::Path;
    let root = args.first().ok_or("Missing games folder")?;
    let bits = [
        ps3lib::PS3GAME_DIRECT_BOOT,
        ps3lib::PS3GAME_BD_MIRROR,
        ps3lib::PS3GAME_USB_PATCH,
        ps3lib::PS3GAME_FAVORITE,
        ps3lib::PS3GAME_EXT_DATA,
        ps3lib::PS3GAME_IS_PS3,
        ps3lib::PS3GAME_IS_LOCKED,
        ps3lib::PS3GAME_IS_PROTECTED,
    ];
    let mut edits: Vec<(u32, Option<bool>)> = Vec::new();
    for (i, bit) in bits.iter().enumerate() {
        match args.get(i + 1).map(|s| s.trim().to_ascii_lowercase()) {
            Some(ref v) if v == "on" => edits.push((*bit, Some(true))),
            Some(ref v) if v == "off" => edits.push((*bit, Some(false))),
            _ => {}
        }
    }
    ps3lib::ps3game_settings(Path::new(root), &edits, Some(progress)).map_err(err)
}

fn native_ps3rip(args: &[String], progress: &dyn Fn(u32, &str)) -> Result<String, String> {
let err = |e: std::io::Error| e.to_string();
use std::path::Path;
    let dir = args.first().ok_or("Missing backup folder")?;
    let list = args.get(1).map(|s| s.trim()).unwrap_or("");
    // The first combo option is the safe one, so only the explicit
    // delete choice turns the walk into a walk that removes files.
    let simulate = !args
        .get(2)
        .map(|s| s.to_ascii_lowercase().starts_with("delete"))
        .unwrap_or(false);
    let drop_pup = !args
        .get(3)
        .map(|s| s.eq_ignore_ascii_case("no"))
        .unwrap_or(false);
    let text = if list.is_empty() {
        assoc::rip_patterns()
    } else {
        std::fs::read_to_string(list).map_err(|e| format!("{}: {}", list, e))?
    };
    ps3lib::ps3rip(Path::new(dir), &text, simulate, drop_pup, Some(progress))
        .map_err(err)
}

fn native_launch_exe(func: &str, args: &[String], progress: &dyn Fn(u32, &str)) -> Result<String, String> {
    let exe_rel = &func[4..];
    let exe_path = get_tools_dir().join(exe_rel);
    if !exe_path.exists() {
        return Err(format!("Tool not found: {}", exe_path.display()));
    }
    progress(0, &format!("Launching {}...", exe_rel));
    let mut cmd = std::process::Command::new(&exe_path);
    cmd.current_dir(exe_path.parent().unwrap_or(std::path::Path::new(".")));
    for a in args {
        if !a.is_empty() { cmd.arg(a); }
    }
    let result = cmd.output().map_err(|e| format!("Failed to run: {}", e))?;
    let stdout = String::from_utf8_lossy(&result.stdout).to_string();
    let stderr = String::from_utf8_lossy(&result.stderr).to_string();
    progress(100, "Done");
    if result.status.success() {
        Ok(if stdout.is_empty() { format!("{} launched", exe_rel) } else { stdout })
    } else {
        Err(format!("Exit {}\n{}{}", result.status, stdout, stderr))
    }
}

fn native_launch_gui(func: &str, progress: &dyn Fn(u32, &str)) -> Result<String, String> {
    let exe_rel = &func[4..];
    let exe_path = get_tools_dir().join(exe_rel);
    if !exe_path.exists() {
        return Err(format!("Tool not found: {}", exe_path.display()));
    }
    progress(0, &format!("Opening {}...", exe_rel));
    std::process::Command::new(&exe_path)
        .current_dir(exe_path.parent().unwrap_or(std::path::Path::new(".")))
        .spawn()
        .map_err(|e| format!("Failed to launch: {}", e))?;
    progress(100, "Launched");
    Ok(format!("Opened {}", exe_rel))
}

fn native_eboot_tools(func: &str, args: &[String], progress: &dyn Fn(u32, &str)) -> Result<String, String> {
    let err = |e: std::io::Error| e.to_string();
    use std::path::Path;
    match func {
        "make_fself" => {
            let input = args.first().ok_or("Missing input ELF")?;
            let output = args.get(1).ok_or("Missing output SELF path")?;
            let cid = args.get(2).map(|s| s.as_str()).unwrap_or("");
            ps3lib::make_fself(Path::new(input), Path::new(output), cid, Some(progress)).map_err(err)
        }
        "eboot_resign" => {
            // Encrypt only. Decrypting has its own tool and its own page, so
            // this arm no longer carries a mode string: args are input,
            // output, content id, key dir.
            let input = args.first().ok_or("Missing input ELF")?;
            let output = args.get(1).ok_or("Missing output path")?;
            let cid = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let keys = args.get(3).map(|s| s.as_str()).filter(|s| !s.is_empty())
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| assoc::keys_path());
            ps3lib::eboot_resign("e", Path::new(input), Path::new(output), cid, &keys, Some(progress))
                .map_err(err)
        }
        "eboot_decrypt" => {
            // The inverse job, run from its own page: input, output, key dir.
            // No content id - nothing is being signed.
            let input = args.first().ok_or("Missing input EBOOT/SELF")?;
            let output = args.get(1).ok_or("Missing output ELF path")?;
            // A decrypted SELF is an ELF whatever the box was left saying. A
            // path ending .BIN produces a file that looks encrypted, and every
            // later tool - resigners, patchers, the hex editor's own filters -
            // treats it as one. The extension is fixed at the point of action
            // as well as in the form, because a path can arrive from the CLI.
            let out_path = decrypted_output_path(output);
            let keys = args.get(2).map(|s| s.as_str()).filter(|s| !s.is_empty())
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| assoc::keys_path());
            ps3lib::eboot_resign("d", Path::new(input), &out_path, "", &keys, Some(progress))
                .map_err(err)
        }
        "eboot_info" => {
            let path = args.first().ok_or("Missing EBOOT/SELF/ELF path")?;
            ps3lib::self_info(Path::new(path)).map_err(err)
        }
        "eboot_fw_list" => {
            let keys = args.first().filter(|s| !s.is_empty())
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| assoc::keys_path());
            ps3lib::eboot_fw_list(&keys).map_err(err)
        }
        "eboot_fw_resign" => {
            // Encrypt only, same reason as eboot_resign above: args are input,
            // output, content id, firmware, key dir.
            let input = args.first().ok_or("Missing input ELF")?;
            let output = args.get(1).ok_or("Missing output path")?;
            let cid = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let fw = args.get(3).map(|s| s.as_str()).unwrap_or("");
            let keys = args.get(4).filter(|s| !s.is_empty())
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| assoc::keys_path());
            ps3lib::eboot_resign_fw("e", Path::new(input), Path::new(output), cid, fw,
                                    &keys, Some(progress)).map_err(err)
        }
        "eboot_string_patch" => {
            let input = args.first().ok_or("Missing input ELF")?;
            let output = args.get(1).ok_or("Missing output ELF")?;
            let find = args.get(2).ok_or("Missing find text")?;
            let replace = args.get(3).ok_or("Missing replace text")?;
            ps3lib::eboot_string_patch(Path::new(input), Path::new(output), find, replace,
                                       Some(progress)).map_err(err)
        }
        "get_symbols" => {
            let path = args.first().ok_or("Missing ELF/SELF path")?;
            ps3lib::get_symbols(Path::new(path)).map_err(err)
        }
        "get_console_id" => {
            let path = args.first().ok_or("Missing flash dump path")?;
            ps3lib::get_console_id(Path::new(path)).map_err(err)
        }
        "edat_decrypt" => {
            let input = args.first().ok_or("Missing input EDAT")?;
            let output = args.get(1).ok_or("Missing output path")?;
            let klic = args.get(2).map(|s| s.as_str()).unwrap_or("");
            ps3lib::edat_decrypt(Path::new(input), Path::new(output), klic, Some(progress)).map_err(err)
        }
        "edat_inspect" => {
            let path = args.first().ok_or("Missing EDAT/SDAT path")?;
            ps3lib::edat_inspect(Path::new(path)).map_err(err)
        }
        "edat_klic_list" => {
            let root = args.first().ok_or("Missing folder or EDAT path")?;
            ps3lib::edat_klic_list(Path::new(root), Some(progress)).map_err(err)
        }
        "edat_license" => {
            let cid = args.first().map(|s| s.as_str()).unwrap_or("");
            let out = args.get(1).map(|s| s.as_str()).filter(|s| !s.trim().is_empty()).map(Path::new);
            ps3lib::edat_license(cid, out, Some(progress)).map_err(err)
        }
        "klic_brute" => {
            let input = args.first().ok_or("Missing SELF or EDAT file")?;
            let keys = args.get(1).map(|s| s.as_str()).filter(|s| !s.is_empty())
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| assoc::keys_path());
            let wl = args.get(2).map(|s| s.as_str()).filter(|s| !s.is_empty()).map(std::path::PathBuf::from);
            let sig = args.get(3).map(|s| s.as_str()).filter(|s| !s.is_empty());
            ps3lib::klic_brute(Path::new(input), &keys, wl.as_deref(), sig, ps3lib::BruteKind::Auto, Some(progress)).map_err(err)
        }
        "edat_brute" => {
            let input = args.first().ok_or("Missing EDAT/SDAT file")?;
            let wl = args.get(1).map(|s| s.as_str()).filter(|s| !s.is_empty()).map(std::path::PathBuf::from);
            let sig = args.get(2).map(|s| s.as_str()).filter(|s| !s.is_empty());
            let keys = assoc::keys_path();
            ps3lib::klic_brute(Path::new(input), &keys, wl.as_deref(), sig, ps3lib::BruteKind::Edat, Some(progress)).map_err(err)
        }
        "eboot_brute" => {
            let input = args.first().ok_or("Missing EBOOT/SELF file")?;
            let keys = args.get(1).map(|s| s.as_str()).filter(|s| !s.is_empty())
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| assoc::keys_path());
            let wl = args.get(2).map(|s| s.as_str()).filter(|s| !s.is_empty()).map(std::path::PathBuf::from);
            ps3lib::klic_brute(Path::new(input), &keys, wl.as_deref(), None, ps3lib::BruteKind::Eboot, Some(progress)).map_err(err)
        }
        "self_decrypt" => {
            let input = args.first().ok_or("Missing input SELF")?;
            let output = args.get(1).ok_or("Missing output ELF path")?;
            let keys = args.get(2).map(|s| s.as_str()).filter(|s| !s.is_empty())
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| assoc::keys_path());
            let klic = args.get(3).map(|s| s.as_str()).unwrap_or("");
            ps3lib::self_decrypt(Path::new(input), Path::new(output), &keys, klic, Some(progress)).map_err(err)
        }
        "np_free_resign" => {
            let input = args.first().ok_or("Missing input SELF")?;
            let output = args.get(1).ok_or("Missing output SELF")?;
            let klic = args.get(2).map(|s| s.trim()).unwrap_or("");
            let cid = args.get(3).map(|s| s.trim()).unwrap_or("");
            let keys = assoc::keys_path();
            psnlib::resign_np_free(Path::new(input), Path::new(output), &keys,
                                   klic, cid, Some(progress)).map_err(err)
        }
        "pfd_resign" => {
            let dir = args.first().ok_or("Missing save directory")?;
            let mode = args.get(1).map(|s| s.trim()).unwrap_or("Check only");
            let sfi = ps3lib::pfd_parse_sfi(args.get(2).map(|s| s.as_str()).unwrap_or(""));
            let keys = ps3lib::PfdKeys::default()
                .with_console_id(args.get(3).map(|s| s.as_str()).unwrap_or(""));
            let dir_path = Path::new(dir);
            if mode.eq_ignore_ascii_case("Re-sign") {
                ps3lib::pfd_resign(dir_path, &keys, &sfi, Some(progress)).map_err(err)
            } else {
                ps3lib::pfd_check(dir_path, &keys, &sfi).map_err(err)
            }
        }
        "ps1_memcard" => {
            let path = args.first().ok_or("Missing memory card file")?;
            ps3lib::ps1_memcard(Path::new(path)).map_err(err)
        }
        "ps2classic_crypt" => {
            let mode = args.first().ok_or("Missing mode")?.as_str();
            let target = args.get(1).ok_or("Missing target")?;
            let klic = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let input = args.get(3).ok_or("Missing input file")?;
            // Blank output derives from the input, which is what the original
            // GUI does unless "Ask where to save the output file" is ticked.
            let derived;
            let output = match args.get(4).map(|s| s.trim()) {
                Some(s) if !s.is_empty() => s,
                _ => {
                    let p = Path::new(input);
                    let ext = match mode {
                        "d" | "vd" | "decrypt" => "iso",
                        _ => "ps2",
                    };
                    derived = p.with_extension(ext);
                    derived.to_str().ok_or("Input path is not valid UTF-8")?
                }
            };
            let cid = args.get(5).map(|s| s.as_str()).unwrap_or("");
            ps3lib::ps2classic_crypt(mode, target, klic, Path::new(input), Path::new(output), cid, Some(progress)).map_err(err)
        }
        _ => Err(format!("Unknown function: {}", func)),
    }
}

fn native_pkg_tools(func: &str, args: &[String], progress: &dyn Fn(u32, &str)) -> Result<String, String> {
    let err = |e: std::io::Error| e.to_string();
    use std::path::Path;
    match func {
        "sfo_print" => {
            let path = args.first().ok_or("Missing SFO path")?;
            ps3lib::sfo_print(Path::new(path)).map_err(err)
        }
        "sfo_edit" => {
            let path = args.first().ok_or("Missing SFO path")?;
            let key = args.get(1).ok_or("Missing key")?;
            let value = args.get(2).ok_or("Missing value")?;
            ps3lib::sfo_edit(Path::new(path), key, value).map_err(err)
        }
        "sfb_parse" => {
            let path = args.first().ok_or("Missing PS3_DISC.SFB path")?;
            ps3lib::sfb_parse(Path::new(path)).map_err(err)
        }
        "sfb_edit" => {
            let path = args.first().ok_or("Missing PS3_DISC.SFB path")?;
            let title = args.get(1).map(|s| s.as_str()).unwrap_or("");
            let hybrid = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let version = args.get(3).map(|s| s.as_str()).unwrap_or("");
            ps3lib::sfb_edit(Path::new(path), title, hybrid, version, Some(progress)).map_err(err)
        }
        "lic_dat_edit" => {
            let path = args.first().ok_or("Missing LIC.DAT path")?;
            let title = args.get(1).map(|s| s.as_str()).unwrap_or("");
            let sku = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let content = args.get(3).map(|s| s.as_str()).unwrap_or("");
            ps3lib::licdat_edit(Path::new(path), title, sku, content, Some(progress)).map_err(err)
        }
        "pkg_info" => {
            let path = args.first().ok_or("Missing PKG path")?;
            ps3lib::pkg_info(Path::new(path)).map_err(err)
        }
        "pkg_view" => {
            let path = args.first().ok_or("Missing PKG path")?;
            ps3lib::pkg_view(Path::new(path), Some(progress)).map_err(err)
        }
        "pkg_extract" => {
            let path = args.first().ok_or("Missing PKG path")?;
            let out_dir = args.get(1).filter(|s| !s.is_empty()).map(|s| PathBuf::from(s));
            let (cid, files) = ps3lib::pkg_extract(
                Path::new(path),
                out_dir.as_deref(),
                Some(progress),
            ).map_err(err)?;
            Ok(format!("Content ID: {}\nFiles extracted: {}", cid, files.len()))
        }
        "rap_to_klic" => {
            let path = args.first().ok_or("Missing RAP path")?;
            let d = std::fs::read(path).map_err(err)?;
            let key = psnlib::rap_to_klic_raw(&d).map_err(err)?;
            let hex: String = key.iter().map(|b| format!("{:02X}", b)).collect();
            if let Some(out) = args.get(1).filter(|s| !s.is_empty()) {
                std::fs::write(out, key).map_err(err)?;
                Ok(format!("{} -> {}  klic={}", path, out, hex))
            } else {
                Ok(hex)
            }
        }
        "pkg_contentid" => {
            let path = args.first().ok_or("Missing PKG path")?;
            let new_id = args.get(1).filter(|s| !s.is_empty()).map(|s| s.as_str());
            ps3lib::pkg_contentid(Path::new(path), new_id).map_err(err)
        }
        "file_split" => {
            let path = args.first().ok_or("Missing file path")?;
            let size_str = args.get(1).map(|s| s.as_str()).unwrap_or("4095");
            let size: u64 = size_str.parse().unwrap_or(4095);
            let out_dir = args.get(2).filter(|s| !s.is_empty()).map(|s| PathBuf::from(s));
            let parts = ps3lib::file_split(Path::new(path), size, out_dir.as_deref(), Some(progress)).map_err(err)?;
            Ok(format!("Split into {} parts", parts.len()))
        }
        "file_join" => {
            let path = args.first().ok_or("Missing first part path")?;
            let out = args.get(1).filter(|s| !s.is_empty()).map(|s| PathBuf::from(s));
            let result = ps3lib::file_join(Path::new(path), out.as_deref(), Some(progress)).map_err(err)?;
            Ok(format!("Joined to: {}", result.display()))
        }
        "compare_elf" => {
            let p1 = args.first().ok_or("Missing ELF 1")?;
            let p2 = args.get(1).ok_or("Missing ELF 2")?;
            ps3lib::compare_elf(Path::new(p1), Path::new(p2)).map_err(err)
        }
        "pup_extract" => {
            let path = args.first().ok_or("Missing PUP path")?;
            let out_dir = args.get(1).filter(|s| !s.is_empty()).map(|s| PathBuf::from(s));
            let files = ps3lib::pup_extract(Path::new(path), out_dir.as_deref(), Some(progress)).map_err(err)?;
            Ok(format!("{} files extracted", files.len()))
        }
        "iso_extract" => {
            let path = args.first().ok_or("Missing ISO path")?;
            let out_dir = args.get(1).filter(|s| !s.is_empty()).map(|s| PathBuf::from(s));
            let files = ps3lib::iso_extract(Path::new(path), out_dir.as_deref(), Some(progress)).map_err(err)?;
            Ok(format!("{} files extracted", files.len()))
        }
        "iso_inspect" => {
            let path = args.first().ok_or("Missing ISO path")?;
            ps3lib::iso_inspect(Path::new(path)).map_err(err)
        }
        "psarc_extract" => {
            let path = args.first().ok_or("Missing PSARC path")?;
            let out_dir = args.get(1).filter(|s| !s.is_empty()).map(|s| PathBuf::from(s));
            let files = ps3lib::psarc_extract(Path::new(path), out_dir.as_deref(), Some(progress)).map_err(err)?;
            Ok(format!("{} files extracted", files.len()))
        }
        "psarc_list" => {
            let path = args.first().ok_or("Missing PSARC path")?;
            ps3lib::psarc_list(Path::new(path)).map_err(err)
        }
        "psarc_pack" => {
            let dir = args.first().ok_or("Missing input dir")?;
            let out = args.get(1).ok_or("Missing output path")?;
            ps3lib::psarc_pack(Path::new(dir), Path::new(out), Some(progress)).map_err(err)
        }
        "archive_extract" => {
            let path = args.first().ok_or("Missing archive path")?;
            let out_dir = args.get(1).filter(|s| !s.is_empty()).map(|s| PathBuf::from(s));
            let files = ps3lib::archive_extract(Path::new(path), out_dir.as_deref(), Some(progress)).map_err(err)?;
            Ok(format!("{} files extracted", files.len()))
        }
        "dirsplit" => {
            let dir = args.first().ok_or("Missing game dir")?;
            let size = args.get(1).map(|s| s.as_str()).unwrap_or("4GB");
            let parts = ps3lib::dirsplit(Path::new(dir), size, Some(progress)).map_err(err)?;
            Ok(format!("Split into {} parts:\n{}", parts.len(), parts.join("\n")))
        }
        "pkg_build" => {
            let folder = args.first().ok_or("Missing folder/SFO path")?;
            let out = args.get(1).filter(|s| !s.is_empty()).map(|s| PathBuf::from(s));
            // Third arg overrides CONTENT_ID; PSN SFOs and lastGAME templates
            // often carry no CONTENT_ID key at all.
            let cid = args.get(2).map(|s| s.as_str()).filter(|s| !s.trim().is_empty());
            ps3lib::pkg_build_cid(Path::new(folder), out.as_deref(), cid, Some(progress)).map_err(err)
        }
        "hex_view" => {
            let path = args.first().ok_or("Missing file path")?;
            let offset: u64 = args.get(1).and_then(|s| {
                let s = s.trim().trim_start_matches("0x").trim_start_matches("0X");
                u64::from_str_radix(s, 16).ok().or_else(|| s.parse().ok())
            }).unwrap_or(0);
            let length: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(256);
            ps3lib::hex_view(Path::new(path), offset, length).map_err(err)
        }
        "hard_link" => {
            let src = args.first().ok_or("Missing source path")?;
            let dest = args.get(1).ok_or("Missing link path")?;
            ps3lib::hard_link(Path::new(src), Path::new(dest)).map_err(err)
        }
        "hdd_browse" => {
            let path = args.first().ok_or("Missing HDD image path")?;
            ps3lib::hdd_browse(Path::new(path)).map_err(err)
        }
        "fat32_format" => {
            let drive = args.first().ok_or("Missing drive letter")?;
            let cluster = args.get(1).map(|s| s.as_str()).unwrap_or("default");
            ps3lib::fat32_format(drive, cluster).map_err(err)
        }
        "pup_view" => {
            let path = args.first().ok_or("Missing PUP path")?;
            ps3lib::pup_view(Path::new(path)).map_err(err)
        }
        "registry_read" => {
            let path = args.first().ok_or("Missing registry file path")?;
            ps3lib::registry_read(Path::new(path)).map_err(err)
        }
        "rif_to_rap" => {
            let rif = args.first().ok_or("Missing RIF file")?;
            let rif_path = Path::new(rif);
            // The output field is a Save dialog, so it arrives empty when the
            // user wants the RAP beside the RIF - which is what the original does.
            let out = args.get(1).map(|s| s.trim()).filter(|s| !s.is_empty()).map(PathBuf::from);
            // act.dat and the RIF share a folder on every console layout.
            let exdata = args.get(2).map(|s| s.trim()).filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .or_else(|| rif_path.parent().map(|p| p.to_path_buf()))
                .ok_or("RIF has no parent folder - give an Exdata folder")?;
            psnlib::rif_to_rap_file(rif_path, out.as_deref(), &exdata).map_err(err)
        }
        "rap_to_klic_file" => {
            let path = args.first().ok_or("Missing RAP path")?;
            let p = Path::new(path);
            // A folder means the bulk helper: one .klic written beside each RAP.
            if p.is_dir() {
                return psnlib::rap_dir_to_klic(p).map_err(err);
            }
            let d = std::fs::read(p).map_err(err)?;
            let key = psnlib::rap_to_klic_raw(&d).map_err(err)?;
            let hex: String = key.iter().map(|b| format!("{:02X}", b)).collect();
            match args.get(1).map(|s| s.trim()).filter(|s| !s.is_empty()) {
                Some(out) => {
                    std::fs::write(out, key).map_err(err)?;
                    Ok(format!("{} -> {}\n  klic {}\n", p.display(), out, hex))
                }
                None => Ok(format!("{}  klic {}\n", p.display(), hex)),
            }
        }
        "iso_build" => {
            let root = args.first().ok_or("Missing game folder")?;
            let root_path = Path::new(root);
            let out = match args.get(1).filter(|s| !s.trim().is_empty()) {
                Some(o) => PathBuf::from(o),
                None => {
                    let stem = root_path.file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("PS3_GAME");
                    PathBuf::from(format!("{}.iso", stem))
                }
            };
            let vol = args.get(2).map(|s| s.trim()).filter(|s| !s.is_empty()).unwrap_or("PS3VOLUME");
            ps3lib::iso_build(root_path, &out, vol, Some(progress)).map_err(err)
        }
        "pkg_finalize" => {
            let path = args.first().ok_or("Missing PKG path")?;
            ps3lib::pkg_finalize(Path::new(path), Some(progress)).map_err(err)
        }
        _ => Err(format!("Unknown function: {}", func)),
    }
}

fn native_net_tools(func: &str, args: &[String], progress: &dyn Fn(u32, &str)) -> Result<String, String> {
    let err = |e: std::io::Error| e.to_string();
    use std::path::Path;
    match func {
        "ftp_client_op" => {
            let ip = args.first().ok_or("Missing PS3 IP")?;
            let port = args.get(1).map(|s| s.as_str()).unwrap_or("21");
            let op = args.get(2).map(|s| s.as_str()).unwrap_or("list");
            let remote = args.get(3).map(|s| s.as_str()).unwrap_or("/");
            let local = args.get(4).map(|s| s.as_str()).unwrap_or("");
            ps3lib::ftp_client_op(ip, port, op, remote, local, Some(progress)).map_err(err)
        }
        "ftp_sync" => {
            let ip = args.first().ok_or("Missing PS3 IP")?;
            let port = args.get(1).map(|s| s.as_str()).unwrap_or("21");
            let local = args.get(2).ok_or("Missing local dir")?;
            let remote = args.get(3).ok_or("Missing remote dir")?;
            ps3lib::ftp_sync(ip, port, local, remote, Some(progress)).map_err(err)
        }
        "net_serve" => {
            let root = args.first().ok_or("Missing root dir")?;
            let port = args.get(1).map(|s| s.as_str()).unwrap_or("8080");
            ps3lib::net_serve(Path::new(root), port).map_err(err)
        }
        "ps3netsrv_serve" => {
            let root = args.first().ok_or("Missing root dir")?;
            let port = args.get(1).map(|s| s.as_str()).unwrap_or("38008");
            ps3lib::ps3netsrv_serve(Path::new(root), port).map_err(err)
        }
        "mmras_client_op" => {
            let ip = args.first().ok_or("Missing PS3 IP")?;
            let port = args.get(1).map(|s| s.as_str()).unwrap_or("21");
            let op = args.get(2).map(|s| s.as_str()).unwrap_or("list");
            ps3lib::mmras_client_op(ip, port, op).map_err(err)
        }
        "mmras_serve" => {
            let root = args.first().ok_or("Missing root dir")?;
            let port = args.get(1).map(|s| s.as_str()).unwrap_or("8080");
            ps3lib::mmras_serve(Path::new(root), port).map_err(err)
        }
        "web_temp" => {
            let ip = args.first().ok_or("Missing PS3 IP")?;
            ps3lib::web_temp(ip).map_err(err)
        }
        "web_debug" => {
            let ip = args.first().ok_or("Missing PS3 IP")?;
            let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("");
            ps3lib::web_debug(ip, cmd).map_err(err)
        }
        "netsrv_merge" => {
            let dir1 = args.first().ok_or("Missing first dir")?;
            let dir2 = args.get(1).ok_or("Missing second dir")?;
            let out = args.get(2).ok_or("Missing output dir")?;
            ps3lib::netsrv_merge(Path::new(dir1), Path::new(dir2), Path::new(out)).map_err(err)
        }
        "cheat_read" => {
            let path = args.first().ok_or("Missing cheat file path")?;
            ps3lib::cheat_read(Path::new(path)).map_err(err)
        }
        "cover_upload" => {
            let ip = args.first().ok_or("Missing PS3 IP")?;
            let image = args.get(1).ok_or("Missing image path")?;
            let title_id = args.get(2).ok_or("Missing title ID")?;
            ps3lib::cover_upload(ip, image, title_id, Some(progress)).map_err(err)
        }
        "mmtm_install" => {
            let theme = args.first().ok_or("Missing theme path")?;
            let ip = args.get(1).ok_or("Missing PS3 IP")?;
            ps3lib::mmtm_install(theme, ip, Some(progress)).map_err(err)
        }
        "dex_mount" => {
            let ip = args.first().ok_or("Missing PS3 IP")?;
            let path = args.get(1).ok_or("Missing game path")?;
            ps3lib::dex_mount(ip, path).map_err(err)
        }
        "bdemu_read" => {
            let path = args.first().ok_or("Missing partition file")?;
            ps3lib::bdemu_read(Path::new(path)).map_err(err)
        }
        "games_database" => {
            let search = args.first().ok_or("Missing search query")?;
            ps3lib::games_database(search).map_err(err)
        }
        "game_updates" => {
            let title_id = args.first().ok_or("Missing title ID")?;
            ps3lib::game_updates(title_id).map_err(err)
        }
        "game_integrity" => {
            let dir = args.first().ok_or("Missing game dir")?;
            ps3lib::game_integrity(Path::new(dir), Some(progress)).map_err(err)
        }
        _ => Err(format!("Unknown function: {}", func)),
    }
}

fn native_save_media_tools(func: &str, args: &[String], progress: &dyn Fn(u32, &str)) -> Result<String, String> {
    let err = |e: std::io::Error| e.to_string();
    use std::path::Path;
    match func {
        "bruteforce_save" => {
            let dir = args.first().ok_or("Missing save dir")?;
            let mode = args.get(1).map(|s| s.as_str()).unwrap_or("");
            let from = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let name = args.get(3).map(|s| s.as_str()).unwrap_or("");
            let sfi = args.get(4).map(|s| s.as_str()).unwrap_or("");
            let cid = args.get(5).map(|s| s.as_str()).unwrap_or("");
            ps3lib::bruteforce_save(Path::new(dir), mode, from, name, sfi, cid, Some(progress))
                .map_err(err)
        }
        "bsd_patch" => {
            let orig = args.first().ok_or("Missing original file")?;
            let modif = args.get(1).ok_or("Missing modified file")?;
            let out = args.get(2).ok_or("Missing output file")?;
            ps3lib::bsd_patch(Path::new(orig), Path::new(modif), Path::new(out)).map_err(err)
        }
        "bsd_apply" => {
            let target = args.first().ok_or("Missing save file")?;
            let patch = args.get(1).ok_or("Missing patch file")?;
            let out = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let mode = args.get(3).map(|s| s.as_str()).unwrap_or("Apply");
            let dry_run = mode.trim().eq_ignore_ascii_case("Dry run");
            ps3lib::bsd_apply_patch(Path::new(target), Path::new(patch), out, dry_run).map_err(err)
        }
        "bsd_global" => {
            let conf = args.first().ok_or("Missing global.conf path")?;
            let mode = args.get(1).map(|s| s.as_str()).unwrap_or("Show");
            let key = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let value = args.get(3).map(|s| s.as_str()).unwrap_or("");
            ps3lib::bsd_global_settings(conf, mode, key, value).map_err(err)
        }
        "bsd_games" => {
            let conf = args.first().ok_or("Missing games.conf path")?;
            let action = args.get(1).map(|s| s.as_str()).unwrap_or("List");
            let title_id = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let file_name = args.get(3).map(|s| s.as_str()).unwrap_or("");
            let value = args.get(4).map(|s| s.as_str()).unwrap_or("");
            ps3lib::bsd_games_db(conf, action, title_id, file_name, value).map_err(err)
        }
        "bsd_unlock" => {
            let dir = args.first().ok_or("Missing save folder")?;
            let mode = args.get(1).map(|s| s.as_str()).unwrap_or("Report");
            let value = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let conf = args.get(3).map(|s| s.as_str()).unwrap_or("");
            let sfi = args.get(4).map(|s| s.as_str()).unwrap_or("");
            ps3lib::bsd_unlock(Path::new(dir), mode, value, conf, sfi, Some(&progress)).map_err(err)
        }
        "retroxmb_create" => {
            let game = args.first().ok_or("Missing game name")?;
            let title_id = args.get(1).ok_or("Missing title ID")?;
            let platform = args.get(2).ok_or("Missing platform")?;
            let icon = args.get(3).map(|s| s.as_str()).unwrap_or("");
            let out = args.get(4).ok_or("Missing output dir")?;
            ps3lib::retroxmb_create(game, title_id, platform, Path::new(icon), Path::new(out)).map_err(err)
        }
        "psp2ps3_convert" => {
            let iso = args.first().ok_or("Missing PSP ISO")?;
            let out = args.get(1).ok_or("Missing output dir")?;
            ps3lib::psp2ps3_convert(Path::new(iso), Path::new(out), Some(progress)).map_err(err)
        }
        "pbp_unpack" => {
            let path = args.first().ok_or("Missing PBP file")?;
            let out = args.get(1).filter(|s| !s.is_empty()).map(|s| PathBuf::from(s));
            ps3lib::pbp_unpack(Path::new(path), out.as_deref(), Some(progress)).map_err(err)
        }
        "create_ps3_extra" => {
            let dir = args.first().ok_or("Missing output dir")?;
            let title = args.get(1).map(|s| s.as_str()).unwrap_or("My Game");
            ps3lib::create_ps3_extra(Path::new(dir), title).map_err(err)
        }
        "xmb_xml_gen" => {
            let title = args.first().ok_or("Missing title")?;
            let title_id = args.get(1).ok_or("Missing title ID")?;
            let output = args.get(2).ok_or("Missing output file")?;
            ps3lib::xmb_xml_gen(title, title_id, Path::new(output)).map_err(err)
        }
        "pbp_pack" => {
            let dir = args.first().ok_or("Missing input folder")?;
            let out = args.get(1).ok_or("Missing output PBP path")?;
            let version = args.get(2).map(|s| s.as_str()).unwrap_or("");
            ps3lib::pbp_pack(Path::new(dir), Path::new(out), version, Some(progress)).map_err(err)
        }
        _ => Err(format!("Unknown function: {}", func)),
    }
}

fn get_tools_dir() -> PathBuf {
    let exe = std::env::current_exe().unwrap_or_default();
    exe.parent().unwrap_or(std::path::Path::new(".")).join("tools")
}

fn all_tools() -> Vec<ToolDef> {
    let _blue = egui::Color32::from_rgb(59, 130, 246);
    let cyan = egui::Color32::from_rgb(34, 211, 238);
    let red = egui::Color32::from_rgb(239, 68, 68);
    let amber = egui::Color32::from_rgb(245, 158, 11);
    let slate = egui::Color32::from_rgb(100, 116, 139);
    let _purple = egui::Color32::from_rgb(139, 92, 246);
    let green = egui::Color32::from_rgb(16, 185, 129);
    let teal = egui::Color32::from_rgb(6, 182, 212);
    let pink = egui::Color32::from_rgb(236, 72, 153);
    let orange = egui::Color32::from_rgb(249, 115, 22);
    let indigo = egui::Color32::from_rgb(99, 102, 241);

    let pkg_filter: &[(&str, &str)] = &[("PKG files", "*.pkg")];
    let sfo_filter: &[(&str, &str)] = &[("SFO files", "*.sfo")];
    let elf_filter: &[(&str, &str)] = &[("ELF files", "*.elf *.bin *.self *.sprx")];
    // The decrypter only ever writes an ELF, so its save box offers nothing
    // else - a .BIN there would be a decrypted file lying about what it is.
    let elf_out_filter: &[(&str, &str)] = &[("ELF files", "*.elf")];
    let pup_filter: &[(&str, &str)] = &[("PUP files", "*.pup")];
    let fself_filter: &[(&str, &str)] = &[("FSELF", "*.fself *.self")];
    let sfb_filter: &[(&str, &str)] = &[("Disc SFB", "*.SFB *.sfb")];

    vec![
        ToolDef { name: "Unpack PKG", desc: "Unpack PKG to folder", category: "PKG", color: cyan,
            native_func: "pkg_extract",
            fields: vec![
                FieldDef { label: "PKG file", kind: FieldKind::File(pkg_filter) },
                FieldDef { label: "Output dir", kind: FieldKind::Dir },
            ]},
        ToolDef { name: "PKG Info", desc: "Show PKG metadata", category: "PKG", color: cyan,
            native_func: "pkg_info",
            fields: vec![
                FieldDef { label: "PKG file", kind: FieldKind::File(pkg_filter) },
            ]},
        ToolDef { name: "PKG Viewer", desc: "List all files inside a PKG", category: "PKG", color: cyan,
            native_func: "pkg_view",
            fields: vec![
                FieldDef { label: "PKG file", kind: FieldKind::File(pkg_filter) },
            ]},
        ToolDef { name: "PKG ContentID", desc: "Read or write PKG content ID", category: "PKG", color: cyan,
            native_func: "pkg_contentid",
            fields: vec![
                FieldDef { label: "PKG file", kind: FieldKind::File(pkg_filter) },
                FieldDef { label: "New ID (blank=read)", kind: FieldKind::Entry },
            ]},
        ToolDef { name: "Make FSELF", desc: "ELF -> fake-signed SELF (CFW/HEN; optional NPDRM)", category: "SELF", color: cyan,
            native_func: "make_fself",
            fields: vec![
                FieldDef { label: "Input ELF", kind: FieldKind::File(elf_filter) },
                FieldDef { label: "Output FSELF", kind: FieldKind::Save(fself_filter) },
                FieldDef { label: "NPDRM Content ID (blank = plain fSELF)", kind: FieldKind::Entry },
            ]},
        ToolDef { name: "Eboot Resigner", desc: "Sign an ELF into a HEN/CFW EBOOT.BIN (NPDRM free license)", category: "Eboot Resigner", color: orange,
            native_func: "eboot_resign",
            fields: vec![
                FieldDef { label: "Input file", kind: FieldKind::File(elf_filter) },
                FieldDef { label: "Output file", kind: FieldKind::Save(fself_filter) },
                FieldDef { label: "Content ID (blank = default)", kind: FieldKind::Entry },
            ]},
        // Decrypting used to be a mode inside the resigner, which meant one
        // dialog carried two jobs and the output name depended on a combo box.
        // It is the inverse operation, so it gets its own page in the same
        // sidebar group instead.
        ToolDef { name: "Eboot Decrypter", desc: "Decrypt an EBOOT.BIN / SELF / SPRX back to a plain ELF", category: "Eboot Decrypter", color: orange,
            native_func: "eboot_decrypt",
            fields: vec![
                FieldDef { label: "Input file", kind: FieldKind::File(elf_filter) },
                FieldDef { label: "Output file", kind: FieldKind::Save(elf_out_filter) },
            ]},
        ToolDef { name: "Eboot Editor", desc: "Hex editor for EBOOT.BIN / SELF / ELF - open, scroll, edit bytes in place, goto offset, save", category: "Eboot Editor", color: orange,
            native_func: "hex_editor",
            fields: vec![] },
        ToolDef { name: "Eboot Info", desc: "Structured read-only report of an EBOOT.BIN / SELF / ELF - SCE header, SELF header, program identification, ELF headers, section info, control info chain", category: "Eboot Info", color: orange,
            native_func: "eboot_info",
            fields: vec![
                FieldDef { label: "EBOOT / SELF / ELF", kind: FieldKind::File(elf_filter) },
            ]},
        ToolDef { name: "Eboot Firmware Resigner", desc: "Re-sign an ELF for a chosen firmware - picks the appldr NPDRM keyset for that version and stamps the key revision, app version and fw version from it", category: "Eboot Resigner", color: orange,
            native_func: "eboot_fw_resign",
            fields: vec![
                FieldDef { label: "Input file", kind: FieldKind::File(elf_filter) },
                FieldDef { label: "Output file", kind: FieldKind::Save(fself_filter) },
                FieldDef { label: "Content ID (blank = default)", kind: FieldKind::Entry },
                FieldDef { label: "Target firmware (e.g. 4.81, blank = default)", kind: FieldKind::Entry },
            ]},
        ToolDef { name: "Eboot String Patcher", desc: "Replace a string in a decrypted EBOOT.ELF - overwrites in place when it fits, otherwise appends to the last PT_LOAD and repoints references", category: "Eboot Patch", color: orange,
            native_func: "eboot_string_patch",
            fields: vec![
                FieldDef { label: "Input ELF", kind: FieldKind::File(elf_filter) },
                FieldDef { label: "Output ELF", kind: FieldKind::Save(elf_filter) },
                FieldDef { label: "Find text", kind: FieldKind::Entry },
                FieldDef { label: "Replace text", kind: FieldKind::Entry },
            ]},
        ToolDef { name: "SFO Print", desc: "Print PARAM.SFO metadata", category: "Firmware", color: amber,
            native_func: "sfo_print",
            fields: vec![
                FieldDef { label: "SFO file", kind: FieldKind::File(sfo_filter) },
            ]},
        ToolDef { name: "SFO Editor", desc: "PARAM.SFO editor with the original tool's layout - every field, audio/resolution/attribute bit groups", category: "Firmware", color: amber,
            native_func: "sfo_editor_panel",
            fields: vec![] },
        ToolDef { name: "Extract PUP", desc: "Extract PS3 firmware PUP", category: "Firmware", color: amber,
            native_func: "pup_extract",
            fields: vec![
                FieldDef { label: "PUP file", kind: FieldKind::File(pup_filter) },
                FieldDef { label: "Output dir", kind: FieldKind::Dir },
            ]},
        ToolDef { name: "Compare ELF", desc: "Diff two ELF/SELF binaries", category: "Firmware", color: amber,
            native_func: "compare_elf",
            fields: vec![
                FieldDef { label: "ELF file 1", kind: FieldKind::File(elf_filter) },
                FieldDef { label: "ELF file 2", kind: FieldKind::File(elf_filter) },
            ]},
        ToolDef { name: "File Splitter", desc: "Split large files for FAT32", category: "HDD", color: slate,
            native_func: "file_split",
            fields: vec![
                FieldDef { label: "Input file", kind: FieldKind::File(&[]) },
                FieldDef { label: "Part size MB", kind: FieldKind::Combo(&["4095", "2048", "1024", "512"]) },
                FieldDef { label: "Output dir", kind: FieldKind::Dir },
            ]},
        ToolDef { name: "File Joiner", desc: "Join split file parts", category: "HDD", color: slate,
            native_func: "file_join",
            fields: vec![
                FieldDef { label: "First part (.66600)", kind: FieldKind::File(&[]) },
                FieldDef { label: "Output file", kind: FieldKind::Save(&[]) },
            ]},
        // PS3 Game Extractor
        ToolDef { name: "Unpack ISO", desc: "Extract PS3 ISO to folder", category: "ISO", color: cyan,
            native_func: "iso_extract",
            fields: vec![
                FieldDef { label: "ISO file", kind: FieldKind::File(&[("ISO files", "*.iso")]) },
                FieldDef { label: "Output dir", kind: FieldKind::Dir },
            ]},
        ToolDef { name: "Unpack PSARC", desc: "Unpack PSARC/MSELF archive", category: "PSARC", color: cyan,
            native_func: "psarc_extract",
            fields: vec![
                FieldDef { label: "PSARC file", kind: FieldKind::File(&[("PSARC", "*.psarc *.mself")]) },
                FieldDef { label: "Output dir", kind: FieldKind::Dir },
            ]},
        ToolDef { name: "List PSARC", desc: "List files inside a PSARC", category: "PSARC", color: cyan,
            native_func: "psarc_list",
            fields: vec![
                FieldDef { label: "PSARC file", kind: FieldKind::File(&[("PSARC", "*.psarc *.mself")]) },
            ]},
        ToolDef { name: "Pack PSARC", desc: "Repack folder to PSARC archive", category: "PSARC", color: cyan,
            native_func: "psarc_pack",
            fields: vec![
                FieldDef { label: "Input folder", kind: FieldKind::Dir },
                FieldDef { label: "Output file", kind: FieldKind::Save(&[("PSARC", "*.psarc")]) },
            ]},
        ToolDef { name: "Pack PKG", desc: "Build PKG from folder (select PARAM.SFO)", category: "PKG", color: cyan,
            native_func: "pkg_build",
            fields: vec![
                FieldDef { label: "PARAM.SFO", kind: FieldKind::File(&[("SFO files", "*.sfo")]) },
                FieldDef { label: "Output PKG", kind: FieldKind::Save(&[("PKG files", "*.pkg")]) },
            ]},
        ToolDef { name: "Unpack Archive", desc: "Unpack ZIP archives", category: "Misc", color: cyan,
            native_func: "archive_extract",
            fields: vec![
                FieldDef { label: "Archive file", kind: FieldKind::File(&[("Archives", "*.zip")]) },
                FieldDef { label: "Output dir", kind: FieldKind::Dir },
            ]},
        ToolDef { name: "Split Folder", desc: "Split game folder for PKG (4GB/2GB)", category: "Misc", color: cyan,
            native_func: "dirsplit",
            fields: vec![
                FieldDef { label: "Game folder", kind: FieldKind::Dir },
                FieldDef { label: "Split size", kind: FieldKind::Combo(&["4GB", "2GB", "whole"]) },
            ]},

        // ── PKG/ISO/Disc (exe) → PS3 Game Extractor ──
        ToolDef { name: "PS3 Package GUI", desc: "Unpack a PS3 PKG to a folder", category: "PKG", color: cyan,
            native_func: "pkg_extract",
            fields: vec![
                FieldDef { label: "PKG file", kind: FieldKind::File(pkg_filter) },
                FieldDef { label: "Output dir", kind: FieldKind::Dir },
            ]},
        ToolDef { name: "Make PKG (NPDRM)", desc: "Build NPDRM PKG from a game folder (EBOOT NPD-injected)", category: "PKG", color: cyan,
            native_func: "pkg_build",
            fields: vec![
                FieldDef { label: "Game folder (or PARAM.SFO)", kind: FieldKind::Dir },
                FieldDef { label: "Output PKG", kind: FieldKind::Save(&[("PKG files", "*.pkg")]) },
            ]},
        ToolDef { name: "PSN Package NPDRM", desc: "Build NPDRM PKG from a game folder", category: "PKG", color: cyan,
            native_func: "pkg_build",
            fields: vec![
                FieldDef { label: "Game folder (or PARAM.SFO)", kind: FieldKind::Dir },
                FieldDef { label: "Output PKG", kind: FieldKind::Save(&[("PKG files", "*.pkg")]) },
            ]},
        ToolDef { name: "Package Finalize", desc: "Finalize a PS3 PKG (SHA1 stream + AES-CTR, revision 0x8000)", category: "PKG", color: cyan,
            native_func: "pkg_finalize",
            fields: vec![
                FieldDef { label: "PKG file", kind: FieldKind::File(pkg_filter) },
            ]},
        ToolDef { name: "genPS3ISO GUI", desc: "Build a PS3 ISO (UDF 2.50 + ISO9660) from a game folder", category: "ISO", color: cyan,
            native_func: "iso_build",
            fields: vec![
                FieldDef { label: "Game folder", kind: FieldKind::Dir },
                FieldDef { label: "Output ISO (blank = folder name)", kind: FieldKind::Save(&[("PS3 ISO", "*.iso")]) },
                FieldDef { label: "Volume label (blank = PS3VOLUME)", kind: FieldKind::Entry },
            ]},
        ToolDef { name: "genPS3ISO CLI", desc: "Build a PS3 ISO, same engine as the GUI entry", category: "ISO", color: cyan,
            native_func: "iso_build",
            fields: vec![
                FieldDef { label: "Game folder", kind: FieldKind::Dir },
                FieldDef { label: "Output ISO (blank = folder name)", kind: FieldKind::Save(&[("PS3 ISO", "*.iso")]) },
                FieldDef { label: "Volume label (blank = PS3VOLUME)", kind: FieldKind::Entry },
            ]},
        ToolDef { name: "ISO Inspector", desc: "Read back an ISO: volume id, Joliet, tree, UDF anchors", category: "ISO", color: cyan,
            native_func: "iso_inspect",
            fields: vec![
                FieldDef { label: "ISO file", kind: FieldKind::File(&[("ISO", "*.iso *.ISO")]) },
            ]},
        ToolDef { name: "PSARC GUI", desc: "Extract PSARC archive", category: "PSARC", color: cyan,
            native_func: "psarc_extract",
            fields: vec![
                FieldDef { label: "PSARC file", kind: FieldKind::File(&[("PSARC", "*.psarc *.mself")]) },
                FieldDef { label: "Output dir", kind: FieldKind::Dir },
            ]},
        ToolDef { name: "Disc SFB Editor", desc: "Read/edit PS3_DISC.SFB (blank or - keeps a field; missing file = create)", category: "Disc Files", color: cyan,
            native_func: "sfb_edit",
            fields: vec![
                FieldDef { label: "PS3_DISC.SFB", kind: FieldKind::File(sfb_filter) },
                FieldDef { label: "Title ID (e.g. BLUS30001; blank/- keeps)", kind: FieldKind::Entry },
                FieldDef { label: "Hybrid flags (e.g. gu; blank/- keeps)", kind: FieldKind::Entry },
                FieldDef { label: "Version (e.g. 01.00; blank/- keeps)", kind: FieldKind::Entry },
            ]},
        ToolDef { name: "LIC.DAT Editor", desc: "Read/create/edit PS3_GAME/LICDIR/LIC.DAT disc licences (blank or - keeps a field; missing file = create)", category: "Disc Files", color: cyan,
            native_func: "lic_dat_edit",
            fields: vec![
                FieldDef { label: "LIC.DAT file", kind: FieldKind::File(&[("LIC.DAT", "LIC.DAT;*.dat"), ("All files", "*.*")]) },
                FieldDef { label: "Title ID (e.g. BLES01623; blank/- keeps)", kind: FieldKind::Entry },
                FieldDef { label: "SKU ID (e.g. UP0002-BLES01623_00-...-E001; blank/- keeps)", kind: FieldKind::Entry },
                FieldDef { label: "Content ID (e.g. UP0002-BLES01623_00-...; blank/- keeps)", kind: FieldKind::Entry },
            ]},
        ToolDef { name: "PSISO Tool", desc: "Build a PS3 ISO from a game folder", category: "ISO", color: cyan,
            native_func: "iso_build",
            fields: vec![
                FieldDef { label: "Game folder", kind: FieldKind::Dir },
                FieldDef { label: "Output ISO (blank = folder name)", kind: FieldKind::Save(&[("PS3 ISO", "*.iso")]) },
                FieldDef { label: "Volume label (blank = PS3VOLUME)", kind: FieldKind::Entry },
            ]},
        ToolDef { name: "PS3RIP", desc: "Trim a game backup: delete the files a .rip pattern list names (foreign languages, 3D assets) plus the bundled update PUP", category: "Misc", color: cyan,
            native_func: "ps3rip",
            fields: vec![
                FieldDef { label: "Backup folder to trim", kind: FieldKind::Dir },
                FieldDef { label: "Pattern list (blank = bundled Default.rip)", kind: FieldKind::File(&[("RIP patterns", "*.rip"), ("All files", "*.*")]) },
                FieldDef { label: "Mode", kind: FieldKind::Combo(&["Simulation (report only)", "Delete the matched files"]) },
                FieldDef { label: "Also delete PS3_UPDATE", kind: FieldKind::Combo(&["yes", "no"]) },
            ]},

        // ── Encryption (exe) ──
        ToolDef { name: "Scetool GUI", desc: "Decrypt a retail SELF/SPRX to ELF", category: "Encryption", color: red,
            native_func: "self_decrypt",
            fields: vec![
                FieldDef { label: "Input SELF/SPRX", kind: FieldKind::File(&[("SELF/SPRX", "*.self *.sprx *.SELF *.SPRX *.bin *.BIN")]) },
                FieldDef { label: "Output ELF", kind: FieldKind::Save(&[("ELF", "*.elf")]) },
                FieldDef { label: "Keys file (blank = bundled)", kind: FieldKind::File(&[("Keys file","*.txt;*.dat;*.bin;*.key"),("All files","*.*")]) },
                FieldDef { label: "klic hex (NPDRM only)", kind: FieldKind::Entry },
            ]},
        ToolDef { name: "BruteForce Klicensee", desc: "Try klicensees against a SELF or EDAT until one validates", category: "Licence Keys", color: red,
            native_func: "klic_brute",
            fields: vec![
                FieldDef { label: "SELF or EDAT file", kind: FieldKind::File(&[("PS3 binary","*.self;*.sprx;*.elf;*.mself;*.bin"),("EDAT","*.edat;*.sdat"),("All files","*.*")]) },
                FieldDef { label: "Keys file (blank = bundled scetool keys)", kind: FieldKind::File(&[("Text","*.txt"),("All files","*.*")]) },
                FieldDef { label: "Extra wordlist (blank = bundled klics.txt)", kind: FieldKind::File(&[("Text","*.txt"),("All files","*.*")]) },
                FieldDef { label: "Known plaintext head (hex/ASCII, blank = built-in)", kind: FieldKind::Entry },
            ]},
        ToolDef { name: "BruteForce EDAT", desc: "Brute-force the klicensee of an EDAT/SDAT by plaintext signature", category: "Encryption", color: red,
            native_func: "edat_brute",
            fields: vec![
                FieldDef { label: "EDAT/SDAT file", kind: FieldKind::File(&[("EDAT","*.edat;*.sdat;*.mself"),("All files","*.*")]) },
                FieldDef { label: "Extra wordlist (blank = bundled klics.txt)", kind: FieldKind::File(&[("Text","*.txt"),("All files","*.*")]) },
                FieldDef { label: "Known plaintext head (hex/ASCII, blank = built-in)", kind: FieldKind::Entry },
            ]},
        ToolDef { name: "List EDAT Klicensees", desc: "Scan EDAT/SDAT files and report their klicensee from klics.txt", category: "Encryption", color: red,
            native_func: "edat_klic_list",
            fields: vec![
                FieldDef { label: "Game folder or EDAT file", kind: FieldKind::Dir },
            ]},
        ToolDef { name: "BruteForce EBOOT", desc: "Brute-force an NPDRM EBOOT/SELF klicensee via metadata validation", category: "Encryption", color: red,
            native_func: "eboot_brute",
            fields: vec![
                FieldDef { label: "EBOOT/SELF file", kind: FieldKind::File(&[("SELF","*.self;*.sprx;*.mself;*.bin"),("All files","*.*")]) },
                FieldDef { label: "Keys file (blank = bundled scetool keys)", kind: FieldKind::File(&[("Text","*.txt"),("All files","*.*")]) },
                FieldDef { label: "Extra wordlist (blank = bundled klics.txt)", kind: FieldKind::File(&[("Text","*.txt"),("All files","*.*")]) },
            ]},
        ToolDef { name: "EDAT Tool GUI", desc: "Decrypt an EDAT/SDAT file", category: "Encryption", color: red,
            native_func: "edat_decrypt",
            fields: vec![
                FieldDef { label: "Input EDAT/SDAT", kind: FieldKind::File(&[("EDAT/SDAT", "*.edat *.sdat *.EDAT *.SDAT")]) },
                FieldDef { label: "Output file", kind: FieldKind::Save(&[]) },
                FieldDef { label: "klic hex or .rap (EDAT only)", kind: FieldKind::File(&[("RAP", "*.rap")]) },
            ]},
        ToolDef { name: "EDAT/SDAT Decrypt", desc: "Decrypt EDAT/SDAT (SDAT auto, EDAT via klic/RAP)", category: "Encryption", color: red,
            native_func: "edat_decrypt",
            fields: vec![
                FieldDef { label: "Input EDAT/SDAT", kind: FieldKind::File(&[("EDAT/SDAT", "*.edat *.sdat *.EDAT *.SDAT")]) },
                FieldDef { label: "Output file", kind: FieldKind::Save(&[]) },
                FieldDef { label: "klic hex or .rap (EDAT only)", kind: FieldKind::File(&[("RAP", "*.rap")]) },
            ]},
        ToolDef { name: "EDAT NPD Inspector", desc: "Read an EDAT/SDAT header with no key: version, license, flags, blocks", category: "Encryption", color: red,
            native_func: "edat_inspect",
            fields: vec![
                FieldDef { label: "EDAT/SDAT file", kind: FieldKind::File(&[("EDAT/SDAT", "*.edat *.sdat *.EDAT *.SDAT")]) },
            ]},
        ToolDef { name: "SELF Decrypt", desc: "Decrypt retail SELF/SPRX/EBOOT to ELF (scetool keys)", category: "Encryption", color: red,
            native_func: "self_decrypt",
            fields: vec![
                FieldDef { label: "Input SELF/SPRX", kind: FieldKind::File(&[("SELF/SPRX", "*.self *.sprx *.SELF *.SPRX *.bin *.BIN")]) },
                FieldDef { label: "Output ELF", kind: FieldKind::Save(&[("ELF", "*.elf")]) },
                FieldDef { label: "Keys file (blank = bundled)", kind: FieldKind::File(&[("Keys file","*.txt;*.dat;*.bin;*.key"),("All files","*.*")]) },
                FieldDef { label: "klic hex (NPDRM only)", kind: FieldKind::Entry },
            ]},
        ToolDef { name: "EDAT License", desc: "Create a C00 license EDAT (no RAP) for a content ID", category: "Licence Keys", color: red,
            native_func: "edat_license",
            fields: vec![
                FieldDef { label: "Content ID", kind: FieldKind::Entry },
                FieldDef { label: "Output folder (blank = current)", kind: FieldKind::Dir },
            ]},

        // ── Firmware ──
        ToolDef { name: "PUP Viewer", desc: "View PS3 firmware PUP contents", category: "Firmware", color: amber,
            native_func: "pup_view",
            fields: vec![
                FieldDef { label: "PUP file", kind: FieldKind::File(pup_filter) },
            ]},
        ToolDef { name: "Get Symbols", desc: "Extract ELF symbol table", category: "Firmware", color: amber,
            native_func: "get_symbols",
            fields: vec![
                FieldDef { label: "ELF/SELF file", kind: FieldKind::File(elf_filter) },
            ]},
        ToolDef { name: "Get Console ID", desc: "Read IDPS/PSID from flash dump", category: "Firmware", color: amber,
            native_func: "get_console_id",
            fields: vec![
                FieldDef { label: "Flash dump file", kind: FieldKind::File(&[("Flash dumps", "*.bin *.nor *.nand")]) },
            ]},
        ToolDef { name: "Registry Editor", desc: "View PS3 system registry entries", category: "Firmware", color: amber,
            native_func: "registry_read",
            fields: vec![
                FieldDef { label: "Registry file", kind: FieldKind::File(&[("Registry", "*.dat *.bin")]) },
            ]},

        // ── Games ──
        ToolDef { name: "Games Database", desc: "Search PS3 game title IDs", category: "Games", color: green,
            native_func: "games_database",
            fields: vec![
                FieldDef { label: "Search (title or ID)", kind: FieldKind::Entry },
            ]},
        ToolDef { name: "Game Updates", desc: "Check PS3 game update availability", category: "Games", color: green,
            native_func: "game_updates",
            fields: vec![
                FieldDef { label: "Title ID (e.g. BLUS30443)", kind: FieldKind::Entry },
            ]},
        ToolDef { name: "Game Integrity", desc: "Verify game file integrity (SHA-1)", category: "Games", color: green,
            native_func: "game_integrity",
            fields: vec![
                FieldDef { label: "Game folder", kind: FieldKind::Dir },
            ]},
        ToolDef { name: "Game Settings", desc: "Write multiMAN per-game flags into PS3_GAME/PS3GAME.INI", category: "Games", color: green,
            native_func: "ps3game_settings",
            fields: vec![
                FieldDef { label: "Games folder", kind: FieldKind::Dir },
                FieldDef { label: "Direct Boot", kind: FieldKind::Combo(&["(keep)", "on", "off"]) },
                FieldDef { label: "BD Mirror", kind: FieldKind::Combo(&["(keep)", "on", "off"]) },
                FieldDef { label: "USB Patch", kind: FieldKind::Combo(&["(keep)", "on", "off"]) },
                FieldDef { label: "Favorite", kind: FieldKind::Combo(&["(keep)", "on", "off"]) },
                FieldDef { label: "Ext. Game Data", kind: FieldKind::Combo(&["(keep)", "on", "off"]) },
                FieldDef { label: "Is PS3", kind: FieldKind::Combo(&["(keep)", "on", "off"]) },
                FieldDef { label: "Is Locked", kind: FieldKind::Combo(&["(keep)", "on", "off"]) },
                FieldDef { label: "Is Protected", kind: FieldKind::Combo(&["(keep)", "on", "off"]) },
            ]},
        ToolDef { name: "lastGAME Customizer", desc: "Write package.conf + USRDIR/LASTPLAY.BIN into a lastGAME template, patch PARAM.SFO, build the PKG", category: "Games", color: green,
            native_func: "lastgame_customizer",
            fields: vec![
                FieldDef { label: "lastGAME folder (template)", kind: FieldKind::Dir },
                FieldDef { label: "Path of SELF to run", kind: FieldKind::Entry },
                FieldDef { label: "Path of game folder", kind: FieldKind::Entry },
                FieldDef { label: "Title ID (9 chars)", kind: FieldKind::Entry },
                FieldDef { label: "Package Title ID (9 chars)", kind: FieldKind::Entry },
                FieldDef { label: "Title / Description", kind: FieldKind::Entry },
                FieldDef { label: "Item Type", kind: FieldKind::Combo(&["1=PS3 GAME", "2=AVCHD MOVIE", "3=PS1 CLASSIC", "4=PS2 CLASSIC", "5=PSP", "6=ISO"]) },
                FieldDef { label: "Launch from Device", kind: FieldKind::Combo(&["/dev_usb000", "/dev_usb001", "/dev_usb002", "/dev_usb003", "/dev_usb004", "/dev_usb005", "/dev_usb006", "/dev_usb007"]) },
                FieldDef { label: "BD Mirror Mode", kind: FieldKind::Combo(&["(off / INI value)", "on"]) },
                FieldDef { label: "Path for ICON0.PNG", kind: FieldKind::File(&[("PNG", "*.png")]) },
                FieldDef { label: "Path for PIC1.PNG", kind: FieldKind::File(&[("PNG", "*.png")]) },
                FieldDef { label: "Output PKG (blank = folder only)", kind: FieldKind::Save(&[("PKG", "*.pkg")]) },
                FieldDef { label: "Add Mode (write PS3GAME.INI)", kind: FieldKind::Combo(&["off", "on"]) },
            ]},

        // ── Remote ──
        ToolDef { name: "FTP Client", desc: "Transfer files to/from PS3 over FTP", category: "Remote", color: teal,
            native_func: "ftp_client_op",
            fields: vec![
                FieldDef { label: "PS3 IP", kind: FieldKind::Entry },
                FieldDef { label: "Port", kind: FieldKind::Combo(&["21", "2121"]) },
                FieldDef { label: "Operation", kind: FieldKind::Combo(&["list", "download", "upload", "mkdir", "delete"]) },
                FieldDef { label: "Remote path", kind: FieldKind::Entry },
                FieldDef { label: "Local path", kind: FieldKind::File(&[]) },
            ]},
        ToolDef { name: "FTP Data Sync", desc: "Sync local folder to PS3 over FTP", category: "Remote", color: teal,
            native_func: "ftp_sync",
            fields: vec![
                FieldDef { label: "PS3 IP", kind: FieldKind::Entry },
                FieldDef { label: "Port", kind: FieldKind::Combo(&["21", "2121"]) },
                FieldDef { label: "Local folder", kind: FieldKind::Dir },
                FieldDef { label: "Remote path", kind: FieldKind::Entry },
            ]},
        ToolDef { name: "NET Server", desc: "Serve files to PS3 over HTTP", category: "Remote", color: teal,
            native_func: "net_serve",
            fields: vec![
                FieldDef { label: "Root directory", kind: FieldKind::Dir },
                FieldDef { label: "Port", kind: FieldKind::Combo(&["8080", "80", "8888"]) },
            ]},
        ToolDef { name: "ps3netsrv", desc: "PS3 network ISO server (port 38008)", category: "Remote", color: teal,
            native_func: "ps3netsrv_serve",
            fields: vec![
                FieldDef { label: "Root directory", kind: FieldKind::Dir },
                FieldDef { label: "Port", kind: FieldKind::Combo(&["38008", "38009"]) },
            ]},
        ToolDef { name: "mmRAS Client", desc: "Connect to PS3 via FTP (multiMAN)", category: "Remote", color: teal,
            native_func: "mmras_client_op",
            fields: vec![
                FieldDef { label: "PS3 IP", kind: FieldKind::Entry },
                FieldDef { label: "Port", kind: FieldKind::Combo(&["21", "2121"]) },
                FieldDef { label: "Command", kind: FieldKind::Combo(&["list", "info"]) },
            ]},
        ToolDef { name: "mmRAS Server", desc: "Serve files for multiMAN Remote Access", category: "Remote", color: teal,
            native_func: "mmras_serve",
            fields: vec![
                FieldDef { label: "Root directory", kind: FieldKind::Dir },
                FieldDef { label: "Port", kind: FieldKind::Combo(&["8080", "80"]) },
            ]},
        ToolDef { name: "Web Temp Monitor", desc: "Read PS3 CPU/RSX temps via webMAN", category: "Remote", color: teal,
            native_func: "web_temp",
            fields: vec![
                FieldDef { label: "PS3 IP", kind: FieldKind::Entry },
            ]},
        ToolDef { name: "Web Debugger", desc: "Send webMAN commands to PS3", category: "Remote", color: teal,
            native_func: "web_debug",
            fields: vec![
                FieldDef { label: "PS3 IP", kind: FieldKind::Entry },
                FieldDef { label: "Command path", kind: FieldKind::Entry },
            ]},
        ToolDef { name: "ps3netsrv Merge", desc: "Merge two drive folders for ps3netsrv", category: "Remote", color: teal,
            native_func: "netsrv_merge",
            fields: vec![
                FieldDef { label: "Directory 1", kind: FieldKind::Dir },
                FieldDef { label: "Directory 2", kind: FieldKind::Dir },
                FieldDef { label: "Output directory", kind: FieldKind::Dir },
            ]},

        // ── Cheats ──
        ToolDef { name: "Cheat Editor", desc: "View and parse cheat code files", category: "Cheats", color: pink,
            native_func: "cheat_read",
            fields: vec![
                FieldDef { label: "Cheat file", kind: FieldKind::File(&[("Cheat files", "*.txt *.ncl *.shn")]) },
            ]},
        ToolDef { name: "Bruteforce Save Data", desc: "Inspect a save folder, drop a patched file in, then rewrite the hashes the console checks", category: "Save Data", color: pink,
            native_func: "bruteforce_save",
            fields: vec![
                FieldDef { label: "Save directory", kind: FieldKind::Dir },
                FieldDef { label: "Mode", kind: FieldKind::Combo(&["Analyze", "Re-sign", "Replace a file and re-sign"]) },
                FieldDef { label: "Replacement file (blank = none)", kind: FieldKind::File(&[]) },
                FieldDef { label: "Name inside the save (blank = the file's own name)", kind: FieldKind::Entry },
                FieldDef { label: "Secure file IDs (NAME=HEX;..., blank = PARAM.SFO and trophies only)", kind: FieldKind::Entry },
                FieldDef { label: "Console ID hex (blank = keep the file's own)", kind: FieldKind::Entry },
            ]},
        ToolDef { name: "BSD Patch Creator", desc: "Write a .ps3savepatch script that turns the original save into the modified one", category: "Save Data", color: pink,
            native_func: "bsd_patch",
            fields: vec![
                FieldDef { label: "Original file", kind: FieldKind::File(&[]) },
                FieldDef { label: "Modified file", kind: FieldKind::File(&[]) },
                FieldDef { label: "Output patch", kind: FieldKind::Save(&[("PS3 save patch", "*.ps3savepatch")]) },
            ]},
        ToolDef { name: "BSD Patch Apply", desc: "Run a .ps3savepatch script against a save file, with a dry run that writes nothing", category: "Save Data", color: pink,
            native_func: "bsd_apply",
            fields: vec![
                FieldDef { label: "Save file", kind: FieldKind::File(&[]) },
                FieldDef { label: "Patch file", kind: FieldKind::File(&[("PS3 save patch", "*.ps3savepatch"),("All files","*.*")]) },
                FieldDef { label: "Output file (blank = overwrite the save file)", kind: FieldKind::Save(&[]) },
                FieldDef { label: "Mode", kind: FieldKind::Combo(&["Apply", "Dry run"]) },
            ]},
        ToolDef { name: "BSD Global Settings", desc: "Read, create or edit global.conf - the console identity and key material Bruteforce Save Data runs on", category: "Save Data", color: pink,
            native_func: "bsd_global",
            fields: vec![
                FieldDef { label: "global.conf path", kind: FieldKind::Save(&[("Config", "*.conf")]) },
                FieldDef { label: "Mode", kind: FieldKind::Combo(&["Show", "Write defaults", "Set one value"]) },
                FieldDef { label: "Key (blank = none)", kind: FieldKind::Entry },
                FieldDef { label: "Value", kind: FieldKind::Entry },
            ]},
        ToolDef { name: "BSD Games Database", desc: "Inspect games.conf, resolve a title ID to its game name, or set a secure file ID", category: "Save Data", color: pink,
            native_func: "bsd_games",
            fields: vec![
                FieldDef { label: "games.conf path", kind: FieldKind::Save(&[("Config", "*.conf")]) },
                FieldDef { label: "Action", kind: FieldKind::Combo(&["List", "Look up a title", "Set secure file id", "Set a file's secure file id"]) },
                FieldDef { label: "Title ID (e.g. BLES00444)", kind: FieldKind::Entry },
                FieldDef { label: "File inside the save (only for a per-file id)", kind: FieldKind::Entry },
                FieldDef { label: "Secure file ID hex", kind: FieldKind::Entry },
            ]},
        ToolDef { name: "BSD Unlock Save", desc: "Clear or replace the ACCOUNT_ID / PARAMS a save is tied to, then re-sign PARAM.PFD", category: "Save Data", color: pink,
            native_func: "bsd_unlock",
            fields: vec![
                FieldDef { label: "Save folder", kind: FieldKind::Dir },
                FieldDef { label: "Action", kind: FieldKind::Combo(&["Report", "Clear ACCOUNT_ID", "Set ACCOUNT_ID", "Set PARAMS (user id)", "Clear PARAMS"]) },
                FieldDef { label: "Value (set modes only)", kind: FieldKind::Entry },
                FieldDef { label: "global.conf (blank = built-in defaults)", kind: FieldKind::File(&[("Config", "*.conf")]) },
                FieldDef { label: "secure_file_id overrides (NAME=hex, comma separated)", kind: FieldKind::Entry },
            ]},
        ToolDef { name: "RIF to RAP", desc: "Convert a .rif licence back to the 16-byte .rap it came from, using act.dat and the console idps", category: "Content Files", color: pink,
            native_func: "rif_to_rap",
            fields: vec![
                FieldDef { label: "RIF file", kind: FieldKind::File(&[("RIF licence", "*.rif;*.RIF"),("All files","*.*")]) },
                FieldDef { label: "Output RAP (blank = beside the RIF)", kind: FieldKind::Save(&[("RAP", "*.rap")]) },
                FieldDef { label: "Exdata folder (blank = the RIF's own folder)", kind: FieldKind::Dir },
            ]},
        ToolDef { name: "RAP to KLIC", desc: "Turn a .rap into the klicensee string the SELF and EDAT tools take", category: "Content Files", color: pink,
            native_func: "rap_to_klic_file",
            fields: vec![
                FieldDef { label: "RAP file (or a folder of them)", kind: FieldKind::File(&[("RAP", "*.rap;*.RAP"),("All files","*.*")]) },
                FieldDef { label: "Output KLIC (blank = show the key only)", kind: FieldKind::Save(&[("KLIC", "*.klic")]) },
            ]},
        ToolDef { name: "NP-Free Resign", desc: "Rebuild a SELF as NP-DRM free - decrypt with the content klicensee, then re-sign with no licence check", category: "Content Files", color: pink,
            native_func: "np_free_resign",
            fields: vec![
                FieldDef { label: "Input SELF/SPRX", kind: FieldKind::File(&[("SELF/SPRX", "*.self *.sprx *.SELF *.SPRX *.bin *.BIN"),("All files","*.*")]) },
                FieldDef { label: "Output SELF", kind: FieldKind::Save(&[("SELF", "*.self;*.bin")]) },
                FieldDef { label: "klic hex (blank = the free key)", kind: FieldKind::Entry },
                FieldDef { label: "Content ID (blank = default)", kind: FieldKind::Entry },
            ]},
        ToolDef { name: "PARAM.PFD Resign", desc: "Rewrite the save-data hash index after editing a file - checks first, then re-signs and re-verifies what it wrote", category: "Save Data", color: pink,
            native_func: "pfd_resign",
            fields: vec![
                FieldDef { label: "Save directory", kind: FieldKind::Dir },
                FieldDef { label: "Mode", kind: FieldKind::Combo(&["Check only", "Re-sign"]) },
                FieldDef { label: "Secure file IDs (NAME=HEX;..., blank = PARAM.SFO and trophies only)", kind: FieldKind::Entry },
                FieldDef { label: "Console ID hex (blank = keep the file's own)", kind: FieldKind::Entry },
            ]},
        ToolDef { name: "PS1 Mem Card Manager", desc: "View PS1 memory card save slots", category: "Cheats", color: pink,
            native_func: "ps1_memcard",
            fields: vec![
                FieldDef { label: "Memory card file", kind: FieldKind::File(&[("PS1 Memory Card", "*.mcr *.mcd *.mc *.srm")]) },
            ]},
        ToolDef { name: "Hex Viewer", desc: "View file hex dump", category: "Cheats", color: pink,
            native_func: "hex_view",
            fields: vec![
                FieldDef { label: "File", kind: FieldKind::File(&[]) },
                FieldDef { label: "Offset (hex/dec)", kind: FieldKind::Entry },
                FieldDef { label: "Length", kind: FieldKind::Combo(&["256", "512", "1024", "2048", "4096"]) },
            ]},

        // ── Conversion ──
        ToolDef { name: "PS2 Classics Crypt", desc: "Decrypt/encrypt PS2 Classic ISO & VMC", category: "Conversion", color: orange,
            native_func: "ps2classic_crypt",
            fields: vec![
                FieldDef { label: "Mode", kind: FieldKind::Combo(&["d", "e", "vd", "ve"]) },
                FieldDef { label: "Target", kind: FieldKind::Combo(&["cex", "dex"]) },
                FieldDef { label: "Klicensee (hex or .key file)", kind: FieldKind::File(&[("KEY", "*.key *.bin")]) },
                FieldDef { label: "Input file", kind: FieldKind::File(&[("ISO/ENC/VMC", "*.iso *.enc *.bin *.vme *.vmc")]) },
                FieldDef { label: "Output file", kind: FieldKind::Save(&[]) },
                FieldDef { label: "Content ID (encrypt only)", kind: FieldKind::Entry },
            ]},
        ToolDef { name: "RetroXMB Creator", desc: "Create XMB entries for retro games", category: "Conversion", color: orange,
            native_func: "retroxmb_create",
            fields: vec![
                FieldDef { label: "Game name", kind: FieldKind::Entry },
                FieldDef { label: "Title ID", kind: FieldKind::Entry },
                FieldDef { label: "Platform", kind: FieldKind::Combo(&["NES", "SNES", "GBA", "GB", "N64", "GENESIS", "PS1"]) },
                FieldDef { label: "Icon (ICON0.PNG)", kind: FieldKind::File(&[("PNG", "*.png")]) },
                FieldDef { label: "Output directory", kind: FieldKind::Dir },
            ]},
        ToolDef { name: "PSP2PS3", desc: "Convert PSP ISO for PS3", category: "Conversion", color: orange,
            native_func: "psp2ps3_convert",
            fields: vec![
                FieldDef { label: "PSP ISO", kind: FieldKind::File(&[("ISO", "*.iso *.cso")]) },
                FieldDef { label: "Output directory", kind: FieldKind::Dir },
            ]},
        ToolDef { name: "UMD Extract", desc: "Extract UMD/ISO disc image", category: "Conversion", color: orange,
            native_func: "iso_extract",
            fields: vec![
                FieldDef { label: "ISO/UMD file", kind: FieldKind::File(&[("ISO", "*.iso *.umd")]) },
                FieldDef { label: "Output dir", kind: FieldKind::Dir },
            ]},
        ToolDef { name: "PBP Unpacker", desc: "Unpack PSP PBP files", category: "Conversion", color: orange,
            native_func: "pbp_unpack",
            fields: vec![
                FieldDef { label: "PBP file", kind: FieldKind::File(&[("PBP", "*.pbp")]) },
                FieldDef { label: "Output dir", kind: FieldKind::Dir },
            ]},
        ToolDef { name: "PBP Packer", desc: "Build a PSP PBP from a folder of the eight sections", category: "Conversion", color: orange,
            native_func: "pbp_pack",
            fields: vec![
                FieldDef { label: "Section folder", kind: FieldKind::Dir },
                FieldDef { label: "Output PBP", kind: FieldKind::Save(&[("PBP", "*.pbp")]) },
                FieldDef { label: "Version (blank = 1.0)", kind: FieldKind::Entry },
            ]},
        ToolDef { name: "Create PS3_EXTRA", desc: "Create PS3_EXTRA folder structure", category: "Conversion", color: orange,
            native_func: "create_ps3_extra",
            fields: vec![
                FieldDef { label: "Output directory", kind: FieldKind::Dir },
                FieldDef { label: "Title", kind: FieldKind::Entry },
            ]},
        ToolDef { name: "XMB XML Generator", desc: "Generate XMB menu XML", category: "Conversion", color: orange,
            native_func: "xmb_xml_gen",
            fields: vec![
                FieldDef { label: "Title", kind: FieldKind::Entry },
                FieldDef { label: "Title ID", kind: FieldKind::Entry },
                FieldDef { label: "Output file", kind: FieldKind::Save(&[("XML", "*.xml")]) },
            ]},

        // ── multiMAN ──
        ToolDef { name: "mmTM Theme Install", desc: "Install multiMAN theme via FTP", category: "multiMAN", color: green,
            native_func: "mmtm_install",
            fields: vec![
                FieldDef { label: "Theme file/folder", kind: FieldKind::File(&[("Theme", "*.thm *.zip")]) },
                FieldDef { label: "PS3 IP", kind: FieldKind::Entry },
            ]},
        ToolDef { name: "Cover Uploader", desc: "Upload game cover to PS3 via FTP", category: "multiMAN", color: green,
            native_func: "cover_upload",
            fields: vec![
                FieldDef { label: "PS3 IP", kind: FieldKind::Entry },
                FieldDef { label: "Cover image", kind: FieldKind::File(&[("Images", "*.jpg *.png *.bmp")]) },
                FieldDef { label: "Title ID", kind: FieldKind::Entry },
            ]},

        // ── DEX ──
        ToolDef { name: "DEX Game Mounter", desc: "Mount game on DEX via webMAN", category: "DEX", color: indigo,
            native_func: "dex_mount",
            fields: vec![
                FieldDef { label: "PS3 IP", kind: FieldKind::Entry },
                FieldDef { label: "Game path (e.g. /dev_hdd0/GAMES/...)", kind: FieldKind::Entry },
            ]},
        ToolDef { name: "BdEmu Partition Tool", desc: "View BD emulator partition data", category: "DEX", color: indigo,
            native_func: "bdemu_read",
            fields: vec![
                FieldDef { label: "Partition file", kind: FieldKind::File(&[("Partition", "*.bin *.img")]) },
            ]},

        // ── HDD ──
        ToolDef { name: "PS3 HDD Browser", desc: "Browse PS3 HDD image (UFS2)", category: "HDD", color: slate,
            native_func: "hdd_browse",
            fields: vec![
                FieldDef { label: "HDD image file", kind: FieldKind::File(&[("HDD images", "*.bin *.img *.hdd")]) },
            ]},
        ToolDef { name: "HDD Hex Viewer", desc: "Raw hex view of any file", category: "HDD", color: slate,
            native_func: "hex_view",
            fields: vec![
                FieldDef { label: "File", kind: FieldKind::File(&[]) },
                FieldDef { label: "Offset (hex/dec)", kind: FieldKind::Entry },
                FieldDef { label: "Length", kind: FieldKind::Combo(&["256", "512", "1024", "2048", "4096"]) },
            ]},
        ToolDef { name: "FAT32 Format", desc: "Format drive as FAT32 (bypasses 32GB)", category: "HDD", color: slate,
            native_func: "fat32_format",
            fields: vec![
                FieldDef { label: "Drive letter", kind: FieldKind::Entry },
                FieldDef { label: "Cluster size", kind: FieldKind::Combo(&["default", "1", "2", "4", "8", "16", "32", "64"]) },
            ]},
        ToolDef { name: "Hard Link Tool", desc: "Create NTFS hard links", category: "HDD", color: slate,
            native_func: "hard_link",
            fields: vec![
                FieldDef { label: "Source file/folder", kind: FieldKind::File(&[]) },
                FieldDef { label: "Link path", kind: FieldKind::Save(&[]) },
            ]},
        // PS3 Liberator: one tab, one form, every action the original's menu
    // carried. Renamed from "PSN Liberator" - the fields keep the original's
    // wording because that is the UI it is reproducing.
        // offered. The output-mode buttons and the RESIGN TO pair write into
        // "Liberate as" and "Resign to", so the form is the whole tool.
        ToolDef { name: "PS3 Liberator", desc: "Liberate PSN games, DLC, themes, avatars", category: "Liberator", color: pink,
            native_func: "psn_liberate",
            fields: vec![
                FieldDef { label: "PSN Game Package File (*.pkg):", kind: FieldKind::File(&[("PKG files", "*.pkg")]) },
                FieldDef { label: "PSN Game Folder:", kind: FieldKind::Dir },
                FieldDef { label: "PSN Game(s) Unlock-Package Directory:", kind: FieldKind::Dir },
                FieldDef { label: "PSN Game(s) Patch(es) Directory:", kind: FieldKind::Dir },
                FieldDef { label: "PSN Game(s) DLC(s) Directory:", kind: FieldKind::Dir },
                FieldDef { label: "RIFs and RAPs Directory:", kind: FieldKind::Dir },
                FieldDef { label: "OUPUT Directory:", kind: FieldKind::Dir },
                FieldDef { label: "Liberate as:", kind: FieldKind::Combo(&["GAME FOLDER", "PKG", "ISO", "DISC FOLDER"]) },
                FieldDef { label: "Passthrough Mode", kind: FieldKind::Check },
                FieldDef { label: "Resign to:", kind: FieldKind::Combo(&["none", "3.55", "4.21"]) },
                FieldDef { label: "Extra action:", kind: FieldKind::Combo(&["", "update_db", "klic_import", "install_disc", "rif2rap", "ps2_rap", "liberate_ps1", "liberate_ps2", "liberate_mini", "liberate_dlc", "liberate_theme", "liberate_avatar"]) },
                FieldDef { label: "Content ID (optional):", kind: FieldKind::Entry },
            ]},
        // ── Flash Dump Checker ──
        ToolDef { name: "Flash Dump Checker", desc: "Check a PS3 NOR/NAND dump: size, erased blocks, version strings, byte order", category: "Flash Dump Checker", color: green,
            native_func: "flash_dump_check",
            fields: vec![
                FieldDef { label: "Flash dump file", kind: FieldKind::File(&[("PS3 flash dumps", "*.bin *.dump *.img")]) },
                FieldDef { label: "Action", kind: FieldKind::Combo(&["Check only", "Fix byte-swap and save copy"]) },
            ]},

        // ── Trophy Editor ──
        ToolDef { name: "Trophy Editor", desc: "Inspect, extract and repack PS3 TROPHY.TRP containers", category: "Trophy Editor", color: indigo,
            native_func: "trophy_edit",
            fields: vec![
                FieldDef { label: "Trophy TRP file", kind: FieldKind::File(&[("Trophy TRP", "*.trp *.TRP")]) },
                FieldDef { label: "Action", kind: FieldKind::Combo(&["Inspect", "Extract to folder", "Repack folder to TRP"]) },
                FieldDef { label: "Folder (extract out / repack in / output trp path)", kind: FieldKind::Dir },
            ]},

        // ── SFM Editor ──
        ToolDef { name: "SFM Editor", desc: "Inspect PS3 TROPCONF.SFM trophy configs - export the XML, edit, rebuild", category: "Trophy Editor", color: indigo,
            native_func: "sfm_edit",
            fields: vec![
                FieldDef { label: "Trophy SFM file", kind: FieldKind::File(&[("Trophy config SFM", "*.sfm *.SFM"), ("All files", "*.*")]) },
                FieldDef { label: "Action", kind: FieldKind::Combo(&["Inspect", "Export XML", "Rebuild from XML"]) },
            ]},

        // ── Firmware Downloader ──
        ToolDef { name: "Firmware Downloader", desc: "Download HFW hybrid firmware (HEN) and Evilnat 4.93 CFW PEX builds straight to disk, MD5 checked", category: "Firmware Downloader", color: teal,
            native_func: "firmware_download",
            fields: vec![
                FieldDef { label: "Firmware", kind: FieldKind::Combo(&["HFW 4.93.1 (latest)", "Evilnat 4.93 CFW PEX", "Evilnat 4.93 CFW PEX NoBD", "Evilnat 4.93 CFW PEX NoBD+NoBT", "Evilnat 4.93 CFW PEX NoBT"]) },
                FieldDef { label: "MD5 to check (paste, auto-verified)", kind: FieldKind::Entry },
                FieldDef { label: "Save PUP as (blank = choose on run)", kind: FieldKind::Save(&[("PS3 firmware PUP", "*.PUP")]) },
            ]},
    ]
}

struct CatGroup {
    name: &'static str,
    categories: Vec<&'static str>,
    open: bool,
}

/// One tool card. Returns true when its Launch button was pressed.
///
/// Shared by the flat category list and the grouped Resigner page, so the
/// badge, the disabled pill and its hover reason cannot drift between the two.
fn tool_card(ui: &mut egui::Ui, tool: &ToolDef, icon: Option<&egui::TextureHandle>) -> bool {
    let mut launch = false;
    ui.add_space(4.0);
    egui::Frame::NONE
        .fill(card())
        .rounding(10.0)
        .inner_margin(16.0)
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                if let Some(tex) = icon {
                    ui.add(egui::Image::new((tex.id(), egui::vec2(30.0, 30.0))));
                    ui.add_space(2.0);
                }
                ui.vertical(|ui| {
                    ui.label(
                        egui::RichText::new(tool.name)
                            .color(egui::Color32::WHITE)
                            .size(15.0)
                            .strong(),
                    );
                    ui.label(
                        egui::RichText::new(tool.desc)
                            .color(egui::Color32::from_rgb(148, 163, 184))
                            .size(12.0),
                    );
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let blocked = external_reason(tool.native_func);

                    // No "native" badge. Every row runs in-process now, so the
                    // word was on all 93 tabs saying the same nothing - 93
                    // repetitions of the default state. A blocked row still
                    // reads as blocked through its own greyed button, which is
                    // the state changing rather than the baseline being named.
                    //
                    // A blocked tool keeps its button in place so the row keeps
                    // its shape, but the button is inert: grey, no hover fill,
                    // no click. The reason lives on hover rather than in the
                    // row, because the row already carries the description.
                    let (fill, label_color) = match blocked {
                        Some(_) => (
                            border(),
                            egui::Color32::from_rgb(100, 116, 139),
                        ),
                        None => (tool.color, egui::Color32::WHITE),
                    };
                    let btn = ui.add_enabled(
                        blocked.is_none(),
                        egui::Button::new(
                            egui::RichText::new(lang::tr(lang::LAUNCH))
                                .color(label_color)
                                .size(13.0),
                        )
                        .fill(fill)
                        .rounding(6.0)
                        .min_size(egui::vec2(70.0, 28.0)),
                    );
                    if let Some(why) = blocked {
                        btn.on_disabled_hover_text(why);
                    } else if btn.clicked() {
                        launch = true;
                    }
                });
            });
        });
    launch
}

/// Credit lines for everything this toolset stands on.
///
/// Every name here was read out of the readme that shipped beside the tool in
/// the original bundle, not from memory. Where a tool's author is not stated
/// anywhere in the bundle - the `psarc.exe` and `psn_package_npdrm.exe` SDK
/// builds, for instance, which carry no banner at all - the tool is left out
/// rather than credited to a guess.
///
/// Section headings exist so the window reads as a list of what was built on,
/// not one flat wall of handles.
///
/// The attribution line above the table is the only place the original author is
/// named in the sidebar - the footer used to repeat it next to the very link
/// that opens this window, which was noise. The table's first row says
/// "PS3 AIO Toolset - Aldostools (Aldo Vargas)", so a reader who opened the list
/// to find out whose work this is still gets a name, spelled in full.
const CREDITS_BY: &str = "By Aldostools";
const CREDITS_BY_NOTE: &str = "Original PS3 AIO Toolset. Rust port and native tools by ElonTusk.";

const CREDITS: &[(&str, &[(&str, &str)])] = &[
    (
        "Toolset",
        &[
            ("PS3 AIO Toolset", "Aldostools (Aldo Vargas)"),
            ("Rust port and native tools", "ElonTusk"),
        ],
    ),
    (
        "Cryptography and licensing",
        &[
            ("scetool", "naehrwert"),
            ("NP local license handling", "flatz"),
            ("KLicence brute-force tool", "MAGiC333X"),
            ("pfdtool and sfopatcher", "flatz"),
        ],
    ),
    (
        "PS2 and PSP classics",
        &[
            ("ps2classic", "ps3dev-net"),
            ("PS2Classics_GUI", "Aldo Vargas"),
            ("PSP2PS3", "szczuru, mod by aldostools"),
            ("PSP2PS3 contributions", "Pink1, arnold, zecoxao, tpu, doobz"),
        ],
    ),
    (
        "Data and content",
        &[
            ("Cheats database", "gingerbread (PS3HAX)"),
            ("PS1 title list format", "CaptainCPS-X"),
            ("Diablo 3 save tool", "Dlazzirb"),
        ],
    ),
    (
        "PSN Liberator",
        &[
            ("Credits, first line", "Brunestud, RipCord, DeLiGht, Hykem"),
            ("Credits, second line", "aldostools, eslab, Skiller, SchillauI"),
        ],
    ),
    (
        "Research",
        &[
            ("PS3 HDD Reader", "Graf, glevand, naehrwert, flatz"),
            ("ps2classic thanks", "flatz, Ing Pereira, ifcaro, CaptainCPS-X"),
            ("Reverse engineering base", "ps3dev-net team"),
        ],
    ),
];

/// One release's notes, as the What's New page renders them.
///
/// `groups` rather than one flat list because the page is now full width: at
/// 900 px a single column of fourteen bullets is a wall, and a reader looking
/// for "does it do ISO" wants a heading to aim at rather than a linear scan.
/// The window used to be 470 px wide inside the sidebar column, where the flat
/// list was the only thing that fit.
struct Release {
    version: &'static str,
    lede: &'static str,
    groups: &'static [(&'static str, &'static [&'static str])],
}

/// Newest first. `CHANGELOG[0].version` must equal [`update::release_label`] -
/// a test enforces it, so the entry at the top is always the build you are
/// running.
///
/// The first entry describes the whole toolset rather than a list of changes: a
/// reader arriving at v1.0 Beta has nothing to compare it against. Every entry
/// after it is a short list of what changed.
///
/// Written for someone who has just double-clicked the exe, not for whoever
/// built it. That means no numbers off the workbench - no pixel widths, no type
/// names, no file layout - and one heading per thing a person would actually
/// open the app to do. The build-level detail lives in the work notes.
const CHANGELOG: &[Release] = &[
    Release {
        version: "v1.0.5 Beta",
        lede: "A Settings window that fits the toolset: pick the language you read \
               and the colour the whole window is drawn in.",
        groups: &[
            (
                "Language",
                &[
                    "Settings has a new Language tab between General and Credits: English, Espanol (Espana), Espanol (Mexico), Portugues (Brasil), Portugues (Portugal), Nederlands, Norsk, Svenska, Dansk, Chinese, Japanese and Korean.",
                    "Click a language and the window switches immediately: the sidebar, the Settings window, the File types page, the buttons and the drop hints follow. Tool names, panel controls and tool output stay in English, because they are the original tools' own words.",
                    "The pick is saved with your profile and comes back on the next launch.",
                ],
            ),
            (
                "Themes",
                &[
                    "Themes now repaint the whole window, not just the accent: page, sidebar, cards, inputs, buttons, borders and the output box all follow the colour you pick. Text stays white, and the Launch button on each tool card keeps its own colour.",
                    "Nine new darker colours: Navy, Teal, Emerald, Crimson, Amber, Royal, Magenta, Bronze and Indigo - the deep end of each hue rather than neon.",
                    "AMOLED theme: pure black surfaces for OLED screens, with a silver accent.",
                ],
            ),
        ],
    },
    Release {
        version: "v1.0.4 Beta",
        lede: "Drop a file and the tool runs. The path lands in the first empty \
               input and the work starts on release, so a one-file job is one \
               drag instead of a drag and a click.",
        groups: &[
            (
                "Drag and drop",
                &[
                    "Dropping a file or folder onto a tool now fills the first empty input and starts the tool, the same way the Run button would.",
                    "It is one shot. The drop arms a single run, so a tool that is still working is never re-entered by a stale drop, and a tool that cannot start yet - a missing console key, a second input still empty - reports that in the output box exactly as the button would.",
                    "Pages whose own buttons do the work keep the old behaviour: the drop fills the box and waits, because Extract, Save and Connect mean different things and a drop cannot say which one it wants.",
                    "The drop panel says which of the two a page does - a page that runs says the tool runs, so the release is never a surprise.",
                ],
            ),
        ],
    },
    Release {
        version: "v1.0.3 Beta",
        lede: "A label is no longer allowed to be cut off. The label column is \
               measured per page now, so the longest one on the save-data tools \
               reads in full and every input still starts at the same edge.",
        groups: &[
            (
                "How a page looks",
                &[
                    "The label column is measured from the widest label on the page instead of being a fixed 148 px strip, so a long label is written out rather than run through with an ellipsis.",
                    "The column grows up to half the row and no further. A short form stays compact; the two save-data pages that carry a sixty-seven character label read in full and still leave the entry box its own half.",
                    "Every input on a page still starts on the same vertical edge and every label still ends on its colon, so the form reads as a table - the column just fits the page instead of the page bending around the column.",
                    "The drag-and-drop target sits dead centre in the space left under the controls, holding its 22 px gap from whatever is above it.",
                ],
            ),
        ],
    },
    Release {
        version: "v1.0.2 Beta",
        lede: "A double-click on a PKG, SELF or SFO now opens the right tool, and \
               moving the exe no longer breaks it. Once you register the file types \
               you never open the sidebar to look at a package again.",
        groups: &[
            (
                "File types",
                &[
                    "Install extensions sets every PS3 file type to open with this toolset - PKG, SELF, EBOOT.BIN, SPRX, ELF, SFO, SFB, SFM trophy configs, PUP, ISO, PSARC, EDAT, SDAT, RAP, RIF, PFD, save patch scripts and its own job files.",
                    "Scan folder checks all seventeen against where the exe sits now and repoints the ones still naming an old path. If nothing is stale it writes nothing, so it is safe to click whenever you like.",
                    "Moved or copied the exe? The same button reads Fix paths and puts every association back on this copy.",
                    "Remove puts your previous handlers back - whatever opened those files before the toolset took them - and deletes every key it wrote.",
                    "Per-user only. No admin prompt, no machine-wide keys, nothing else on the machine is touched.",
                    "The old Default apps button is gone. It only opened a Windows settings page and did nothing this button does not do directly.",
                ],
            ),
            (
                "Opening a file",
                &[
                    "Double-click a PKG and the PKG Viewer opens on its own and fills the window - no sidebar, no category tree, no update gate.",
                    "The slim bar along the top says PS3 All-in-One and holds one button back to the full toolset.",
                    "The Back button that did nothing in that window is gone.",
                    "The drag-and-drop target now sits in the empty space under a tool's controls instead of a banner across the top, so a page is not pushed down to say something you read once.",
                    "It holds a gap from whatever is above it, so it never sits flush against the output box.",
                    "It sits dead centre in the space that is left, so a page with two fields no longer leaves it pinned to the top with half the window empty underneath.",
                ],
            ),
            (
                "How a page looks",
                &[
                    "Every tool opens with its own name in the header, so a page with no hand-built panel no longer opens as a bare form with nothing on top of it.",
                    "Labels sit in one column and every input starts at the same place, so a form reads as a table instead of a ragged staircase.",
                    "The browse buttons are quiet now. One filled button per page, and it is the one that does the work.",
                    "Clear output sits at the far right of the button row and only appears when there is something to clear.",
                    "The output box says No output yet while it is empty, and a list says Nothing loaded yet, so a blank area is never ambiguous.",
                    "The header is one line - PS3, the tool name, and what the tool does - instead of a title block three rows tall.",
                ],
            ),
        ],
    },
    Release {
        version: "v1.0.1 Beta",
        lede: "Drag files onto the window, and the Eboot Decrypter now writes an \
               .ELF instead of handing back something called .BIN. Small release, \
               two things fixed, both of them things you hit in the first minute.",
        groups: &[
            (
                "Drag and drop",
                &[
                    "Drop a file anywhere on the window and it goes into the tool you have open - no browse dialog.",
                    "Drop a folder onto a tool that wants a folder and it fills that field instead of a file field.",
                    "Drop onto the Eboot Editor and the file opens straight up in the hex view, ready to edit.",
                    "Drop onto the PARAM.SFO editor and it loads the settings file and fills the grid.",
                    "Nothing open? A drop opens the Eboot Editor on that file, since it can show you anything.",
                    "A folder holding a dozen RAPs or ELFs can be dropped in one go on the tools that take a folder.",
                    "While you are holding a file over the window it tells you what letting go will do, so you are never guessing.",
                ],
            ),
            (
                "Eboot Decrypter",
                &[
                    "It writes an .ELF. It used to name the output EBOOT.BIN, which made a decrypted file look encrypted and confused every tool that came after it.",
                    "The Output row shows the corrected name before you press Decrypt, not after.",
                    "The file picker for the input now accepts EBOOT.BIN. It was filtering for .ELF only, so the one file the page exists to open was hidden.",
                ],
            ),
            (
                "File pickers",
                &[
                    "A field that names several file types - \"EBOOT / SELF / SPRX\" - now shows all of them in the dialog instead of just the first.",
                    "A field named for an EBOOT defaults to .bin, which is what an encrypted EBOOT is.",
                ],
            ),
        ],
    },
    Release {
    version: "v1.0.0 Beta",
    lede: "93 PS3 tools in one window. What used to be a folder of separate \
           programs, console windows and readme files is now one app you double-click. \
           Nothing to install, nothing to configure, no command line. This is the \
           first public release, so these notes describe the whole thing rather than \
           a list of what changed since last time.",
    groups: &[
        (
            "Games and packages",
            &[
                "Look inside a PKG, unpack it to a folder, or build a new one from files.",
                "Turn a game folder into an ISO, pull an ISO apart, split one that is too big for a FAT32 drive, or join the pieces back together.",
                "Read a game's EBOOT.BIN, decrypt it, change strings inside it, and sign it again for any firmware.",
                "Or open an EBOOT in a hex editor with find, overwrite and undo, if you would rather work at that level.",
                "Edit or rebuild the small settings file inside a package or a save - the title, the title ID, the version - without leaving the app.",
                "Packages for PS3, PSP and PSX are all handled, encrypted files inside them can be decrypted and re-signed, and split files are joined on the way in.",
            ],
        ),
        (
            "Saves",
            &[
                "A save that came from another console usually refuses to load. This recomputes the save's checksums and re-signs it, so it loads on yours.",
                "Move a save onto a different account without corrupting it on the way.",
                "Run any existing save patch and see exactly which bytes it would change before it writes anything.",
                "Write your own patch by pointing the app at two saves and letting it work out the difference, instead of counting offsets by hand.",
                "The patch engine here is the real one - every checksum the original tool understands still works.",
                "global.conf and games.conf can be edited from the same page, and they start from the original tool's built-in values rather than from nothing.",
            ],
        ),
        (
            "Cheats and memory cards",
            &[
                "Browse the cheat collection and apply a set to a game without leaving the window.",
                "Read a PS1 memory card and take the saves out of it.",
            ],
        ),
        (
            "Everything else in the list",
            &[
                "Trophies, licence keys, content files, firmware, DEX conversions, PSARC archives, hard-drive access and PS2 Classics are all in the same place, on the same kind of page.",
            ],
        ),
        (
            "It keeps itself up to date",
            &[
                "It checks for a newer version when it starts. If one exists it says so and installs it for you - there is no download page to visit and no file to copy over the old one.",
                "When the update has finished, the app reopens by itself and shows you these notes, so an update is never silent.",
                "If the check cannot reach anything, every tool keeps working. A feed that is missing, broken or offline never locks you out of your own program.",
            ],
        ),
        (
            "Made to be lived with",
            &[
                "One window, no console. A searchable list of every tool, grouped by the job you are trying to do rather than by what the tool is called internally.",
                "Every field on a tool's page keeps what you typed, so running the same tool twice is not filling in the same form twice.",
                "It has its own icon, so Explorer and the taskbar show a program instead of a blank page.",
                "The tools are a rebuild of Aldostools' work. The credits name him because the knowledge is his - this is a rebuild, not an invention.",
            ],
        ),
    ],
    },
];


/// One tab of the Settings window. Every line that used to sit in the sidebar
/// footer lives under exactly one of these.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SettingsTab {
    General,
    Language,
    Credits,
}

impl SettingsTab {
    const ALL: [SettingsTab; 3] =
        [SettingsTab::General, SettingsTab::Language, SettingsTab::Credits];

    fn label(self) -> &'static str {
        match self {
            SettingsTab::General => lang::tr(lang::GENERAL),
            SettingsTab::Language => lang::tr(lang::LANGUAGE),
            SettingsTab::Credits => lang::tr(lang::CREDITS),
        }
    }
}

struct App {
    tools: Vec<ToolDef>,
    /// 64 px logo shown on the Hex Editor tool card.
    hex_icon: Option<egui::TextureHandle>,
    /// Index into THEMES; the accent the whole window draws in.
    theme_ix: usize,
    categories: Vec<&'static str>,
    groups: Vec<CatGroup>,
    selected_category: usize,
    open_runner: Option<ToolRunner>,
    /// Settings window, opened from the footer: what used to sit in the 200 px
    /// footer column - build info, update status, console keys, the credits
    /// list, the File types page - with one tab per concern.
    show_settings: bool,
    /// Which Settings tab is showing.
    settings_tab: SettingsTab,
    /// Release notes, shown as their own full page in place of a category page.
    /// Opened from the sidebar row under the title and from the first launch
    /// after an update. Not a floating window any more: the notes are longer
    /// than the sidebar is wide, and a scrollable channel in the middle of the
    /// window wastes the whole right-hand side of a 1180 px page.
    show_whats_new: bool,
    /// Result of the update check, filled in by a background thread. `None`
    /// when the gate is disabled (headless runs and screenshots), which keeps
    /// the harnesses off the network entirely.
    update: Option<update::Shared>,
    /// Download-in-progress state for the self-updater. `None` until the reader
    /// asks for the update, so nothing is allocated for people who never see the
    /// gate.
    updater: Option<updater::Shared>,
    /// `--shot <tool> <out.bmp>`: open one tool, grab the frame, write a BMP.
    shot: Option<(String, String)>,
    shot_frames: u32,
    /// When the feed was last polled. The pinger re-checks every 10 minutes so a
    /// freshly published build is picked up without a restart.
    last_check: std::time::Instant,
    /// The EID root key and PSN id for this session, loaded at launch from
    /// %APPDATA%\PS3AIO\identity.txt when Continue saved one on an earlier run.
    identity: Option<identity::Identity>,
    /// Text the prompt is holding. Kept on `App` rather than inside the prompt
    /// so closing and reopening it does not wipe a half-typed key.
    identity_form: identity::Form,
    /// The prompt is up. Starts true on a first launch with nothing saved, and
    /// reopens from Settings -> General when a reader wants to correct a key.
    identity_prompt: bool,
    /// Last thing the File types page did, one line, so a register or remove
    /// that failed is visible instead of silent.
    filetypes_note: Option<String>,
    /// One tool, nothing else. Set when Windows handed this process a file:
    /// double-clicking a `.pkg` should show the PKG viewer, not a launcher with
    /// a sidebar of twenty other tools and a category tree to navigate. The
    /// full window is one button away.
    focus: bool,
    /// The window title has already been swapped to name the focused tool.
    /// Sending the viewport command every frame would fight the OS caption
    /// animation, and a title is set once per window.
    focus_title: bool,
}

impl App {
    fn new(ctx: &egui::Context) -> Self {
        // PS3THEME=<name> forces a theme for screenshot runs; normal launches
        // read the `theme` value under HKCU\Software\PS3AIO.
        let theme_ix = std::env::var("PS3THEME")
            .ok()
            .and_then(|n| THEMES.iter().position(|t| t.name.eq_ignore_ascii_case(n.trim())))
            .unwrap_or_else(theme_load);
        apply_theme(theme_ix);
        // PS3LANG=<code> forces a language for screenshot runs; normal launches
        // read the `language` value under HKCU\Software\PS3AIO.
        let lang_ix = std::env::var("PS3LANG")
            .ok()
            .and_then(|c| lang::LANGS.iter().position(|l| l.code.eq_ignore_ascii_case(c.trim())))
            .unwrap_or_else(lang_load);
        lang::set(lang_ix);
        apply_theme_style(ctx);
        // Self-heal stale file associations on launch: if the registered
        // handlers point at another copy of the exe, repoint them at this one
        // straight away instead of waiting for a manual Scan folder. The scan
        // only rewrites entries that are already registered - it never claims
        // defaults. Skipped for the TEST build and for dev binaries run out of
        // a target\ folder, so a test copy can never steal the association.
        if !update::TEST_BUILD {
            let exe = assoc::exe_path();
            let dev_path = exe
                .components()
                .any(|c| c.as_os_str().eq_ignore_ascii_case("target"));
            // Run the scan whenever the toolset is registered at all: it only
            // writes where a value differs, so it is a no-op when healthy and
            // also picks up value changes such as the .pkg icon resource.
            if !dev_path && (assoc::is_installed() || assoc::is_stale()) {
                let _ = assoc::scan_and_repair(&exe);
            }
        }
        let tools = all_tools();
        let hex_icon = load_z_texture(ctx, "hex_editor_icon", HEX_ICON_SIDE, HEX_ICON_Z);
        let mut cats: Vec<&'static str> = Vec::new();
        for t in &tools {
            if !cats.contains(&t.category) { cats.push(t.category); }
        }

        // Every top-level sidebar entry is a collapsible group; its categories
        // are the child rows. Groups are declared explicitly so the order on
        // screen does not depend on ToolDef order.
        // The decrypter sits right after the resigner: it is the same job run
        // backwards, and it used to be a mode inside that form.
        const EBOOT_CATS: [&str; 5] = ["Eboot Resigner", "Eboot Decrypter", "Eboot Info",
                                       "Eboot Patch", "Eboot Editor"];
        // The Resigner tools act on three different things, and the word
        // "bruteforce" appears in two of them for unrelated reasons - one
        // recovers a licence key from a SELF/EDAT, the other reads a save
        // folder's hash index. Splitting the page into categories puts them
        // on separate pages and keeps each page to three cards.
        const RESIGNER_CATS: [&str; 3] = ["Licence Keys", "Content Files", "Save Data"];
        const LIBERATOR_CATS: [&str; 1] = ["Liberator"];
        const EXTRACTOR_CATS: [&str; 5] = ["PKG", "ISO", "PSARC", "SELF", "Misc"];

        let taken = |c: &str| -> bool {
            EBOOT_CATS.contains(&c) || RESIGNER_CATS.contains(&c)
                || LIBERATOR_CATS.contains(&c) || EXTRACTOR_CATS.contains(&c)
        };
        let ps3tools_cats: Vec<&'static str> = cats.iter().copied()
            .filter(|c| !taken(c))
            .collect();
        // Keep the declared order inside each group, dropping any category that
        // no tool actually uses.
        let ordered = |want: &[&'static str]| -> Vec<&'static str> {
            want.iter().copied()
                .filter(|c| cats.iter().any(|x| x == c))
                .collect()
        };

        // Groups start closed. The window opens on a category page, not on a
        // nav tree, and four open groups push the list past the fold before
        // anything has been asked for. The reader opens the one they want.
        let groups = vec![
            CatGroup { name: "PS3 Tools", categories: ps3tools_cats, open: false },
            CatGroup { name: "PS3 Resigner", categories: ordered(&RESIGNER_CATS), open: false },
            CatGroup { name: "PS3 Eboot Tools", categories: ordered(&EBOOT_CATS), open: false },
            CatGroup { name: "PS3 Game Extractor", categories: ordered(&EXTRACTOR_CATS), open: false },
            CatGroup { name: "PS3 Liberator", categories: ordered(&LIBERATOR_CATS), open: false },
        ];

        // Screenshot harness: PS3SHOT=<tool name> PS3SHOT_OUT=<out.bmp> opens that
        // tool's panel, grabs one frame and exits. Used to compare our panels
        // against the originals; does nothing on a normal launch.
        // PS3SHOT_OUT alone (with PS3CAT, or with PS3WHATSNEW for the release
        // notes page) captures that page instead.
        let shot = match (std::env::var("PS3SHOT"), std::env::var("PS3SHOT_OUT")) {
            (Ok(t), Ok(o)) if !t.is_empty() && !o.is_empty() => Some((t, o)),
            (_, Ok(o))
                if !o.is_empty()
                    && (std::env::var("PS3CAT").is_ok()
                        || std::env::var("PS3WHATSNEW").is_ok()) =>
            {
                Some((String::new(), o))
            }
            _ => None,
        };
        // PS3KEYSHOT_OUT captures the identity prompt itself. The prompt is not
        // drawn on a normal capture - it covers the page being captured - so it
        // needs its own switch and its own output path.
        let key_shot = std::env::var("PS3KEYSHOT_OUT")
            .ok()
            .filter(|p| !p.is_empty());
        let shot = match &key_shot {
            Some(p) => Some((String::new(), p.clone())),
            None => shot,
        };
        // A capture of the prompt is a capture, so it must not also gate the
        // window it is capturing.
        //
        // A file opened from Explorer also skips the prompt: double-clicking a
        // .pkg is a request for the PKG viewer, and answering it with a console
        // identity form asks for a key the viewer does not use. The only tool
        // that needs the identity is the Liberator, so a job file that names it
        // still gets asked, from the footer link, when it is actually run.
        let opened_a_file = std::env::var("PS3OPEN").map_or(false, |p| !p.trim().is_empty());
        // A TEST build (PS3AIO_TEST_BUILD at compile time) bypasses the prompt
        // along with the update check: everything gated on the console keys or
        // the feed is skipped, everything else behaves as shipped.
        let identity_prompt = key_shot.is_some()
            || (!opened_a_file
                && shot.is_none()
                && !update::TEST_BUILD
                && std::env::var("PS3CAT").is_err()
                && std::env::var("PS3WHATSNEW").is_err()
                && std::env::var("PS3NOKEYS").is_err());

        // A capture wants the sidebar in the state a reader would leave it in
        // after navigating: the group holding the current page open, the rest
        // shut. Leaving them all shut in a shot would hide the selected row.
        let mut groups = groups;
        if shot.is_some() {
            if let Ok(c) = std::env::var("PS3CAT") {
                for g in groups.iter_mut() {
                    if g.categories.iter().any(|x| *x == c.as_str()) {
                        g.open = true;
                    }
                }
            }
            if let Ok(t) = std::env::var("PS3SHOT") {
                if let Some(td) = tools.iter().find(|x| x.name == t) {
                    for g in groups.iter_mut() {
                        if g.categories.iter().any(|x| *x == td.category) {
                            g.open = true;
                        }
                    }
                }
            }
        }
        let open_runner = shot.as_ref().and_then(|(t, _)| {
            tools.iter().find(|x| x.name == t.as_str()).map(ToolRunner::new)
        });

        // PS3CAT=<category> selects a category at startup. Same purpose as
        // PS3SHOT: lets the screenshot harness capture a category page.
        let selected_category = std::env::var("PS3CAT").ok()
            .and_then(|c| cats.iter().position(|x| *x == c.as_str()))
            .unwrap_or(0);

        // The identity Continue saved on an earlier run. A missing, unreadable
        // or malformed file reads as None and the prompt asks again.
        let saved_identity = identity_file().and_then(|p| identity::load_from(&p));
        let force_prompt = key_shot.is_some();

        let mut app = Self {
            tools,
            hex_icon,
            theme_ix,
            categories: cats,
            groups,
            selected_category,
            open_runner,
            // Screenshot harness: PS3SETTINGS opens the Settings window
            // (PS3SETTINGS=credits opens the Credits tab, anything else the
            // General tab). PS3CREDITS / PS3FILETYPES stay as aliases. Off on
            // a normal launch.
            show_settings: std::env::var("PS3SETTINGS").is_ok()
                || std::env::var("PS3CREDITS").is_ok()
                || std::env::var("PS3FILETYPES").is_ok(),
            settings_tab: match std::env::var("PS3SETTINGS")
                .unwrap_or_default()
                .to_ascii_lowercase()
                .as_str()
            {
                "language" => SettingsTab::Language,
                "credits" => SettingsTab::Credits,
                _ if std::env::var("PS3CREDITS").is_ok() => SettingsTab::Credits,
                _ => SettingsTab::General,
            },
            // PS3WHATSNEW does the same for the release notes.
            //
            // The notes also open by themselves on the first launch after an
            // update. That is the only evidence a reader gets that the swap
            // worked: the window looks identical before and after, so without
            // this an update is indistinguishable from nothing happening.
            // `just_updated` returns the version only when the build that is
            // running is the one that was installed, so a failed swap stays
            // silent rather than announcing an update that did not land.
            show_whats_new: std::env::var("PS3WHATSNEW").is_ok()
                || updater::just_updated().is_some(),
            // The check is a GET against the feed and it runs on its own thread,
            // so first paint never waits on it. Skipped entirely for the
            // screenshot harness and for headless runs: a capture that hangs on
            // a socket is a broken harness, and a run that touches the network
            // is not a run.
            update: if shot.is_none()
                && !update::TEST_BUILD
                && std::env::var("PS3AIO_NO_UPDATE_CHECK").is_err()
            {
                // Leftovers from the update that launched this process. Done
                // here, once, before any panel can hold a handle to anything in
                // that directory. Best effort - a locked file is not a reason
                // to fail to start.
                updater::cleanup_stale();
                Some(update::spawn(ctx.clone()))
            } else {
                None
            },
            // Nothing is allocated until the reader asks for the update.
            updater: None,
            shot,
            shot_frames: 0,
            last_check: std::time::Instant::now(),
            identity: saved_identity.clone(),
            identity_form: identity_form_for(&saved_identity),
            // Once, not every launch: with an identity saved by Continue the
            // prompt stays away and the session starts on it. With nothing
            // saved (first run, or after Delete data) it asks. The screenshot
            // harness and any environment-driven run skip it (a capture of the
            // prompt tells you nothing about the page being captured), and
            // PS3NOKEYS=1 skips it outright; a prompt capture still forces it.
            //
            // PS3DROPKEY points the prompt at a key file, which is then loaded
            // on the first frame exactly as a drop would load it. The drag
            // itself is OS input and cannot be scripted, so this is the harness
            // path for proving that a dropped file checks and passes.
            identity_prompt: identity_prompt_wanted(
                identity_prompt,
                force_prompt,
                saved_identity.is_some(),
            ),
            filetypes_note: None,
            focus: opened_a_file && std::env::var("PS3FOCUS_OFF").is_err(),
            focus_title: false,
        };

        // The data folder is created before anything can ask for a file in it.
        // Notes from a first run are worth keeping but not worth a dialog: they
        // name two files the reader can now edit.
        for note in assoc::ensure_layout() {
            eprintln!("data: {}", note);
        }

        // `PS3OPEN` is set by `main` when Explorer handed us a path - the
        // association command puts the file in `%1`. Opening it here means the
        // tool is already on screen on frame one, not after a second click.
        if let Ok(p) = std::env::var("PS3OPEN") {
            if !p.trim().is_empty() {
                let note = app.open_path(std::path::Path::new(&p));
                eprintln!("open: {}", note);
                // Focus only when a tool actually opened. A path with no
                // extension still lands in the hex editor, which is a tool; a
                // failed job file does not, and that launch shows the full
                // window so the notice area is readable.
                app.focus = app.open_runner.is_some();
            }
        }
        app
    }

    /// A key file named by `PS3DROPKEY`, loaded before the first frame.
    ///
    /// Same function the drop handler calls - the point is to run the real
    /// reader, not a rehearsal of it.
    fn harness_drop_key(&mut self) {
        let Ok(p) = std::env::var("PS3DROPKEY") else {
            return;
        };
        if p.trim().is_empty() {
            return;
        }
        let _ = self.identity_form.load_key_file(std::path::Path::new(&p));
    }

    /// Blocking update notice, drawn in place of the entire window.
    ///
    /// Deliberately not dismissible. The feed naming a newer build means this
    /// binary is stale, and a stale build that still runs is exactly the problem
    /// the gate exists to solve - a banner the reader can click past would just
    /// be a banner. The two exits are the download link and closing the window.
    ///
    /// `Check again` is here for the one failure mode that would otherwise be a
    /// trap: a feed edited to name a version that was never published. Without
    /// it the only way out is deleting the cache by hand.
    fn show_update_gate(&mut self, ctx: &egui::Context, latest: &str, url: &str, notes: &str) {
        // Paint the whole screen opaque before anything else. The central panel
        // is inset by whatever panel geometry egui still holds from the frames
        // that drew the real window, so without this a strip of tool cards shows
        // along the right edge and the notice looks laid over a working toolset
        // rather than replacing it.
        let bg = bg();
        ctx.layer_painter(egui::LayerId::background())
            .rect_filled(ctx.screen_rect(), 0.0, bg);
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(bg))
            .show(ctx, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space((ui.available_height() * 0.26).max(40.0));
                    ui.label(
                        egui::RichText::new("Update required")
                            .size(26.0)
                            .strong()
                            .color(egui::Color32::from_rgb(248, 250, 252)),
                    );
                    ui.add_space(12.0);
                    ui.label(
                        egui::RichText::new(format!(
                            "This build is v{}. Version {} is out.",
                            update::APP_VERSION,
                            latest
                        ))
                        .size(14.0)
                        .color(egui::Color32::from_rgb(203, 213, 225)),
                    );
                    if !notes.trim().is_empty() {
                        ui.add_space(6.0);
                        ui.label(
                            egui::RichText::new(notes.trim())
                                .size(12.0)
                                .color(egui::Color32::from_rgb(148, 163, 184)),
                        );
                    }
                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new("The toolset does not run until it is replaced.")
                            .size(11.0)
                            .color(egui::Color32::from_rgb(100, 116, 139)),
                    );

                    ui.add_space(22.0);
                    let w = 260.0;

                    // One button, three jobs: start the download, show progress
                    // while it runs, and offer a retry if it failed. Keeping it
                    // one control means the reader has one place to look, and
                    // there is no state where two competing buttons are live.
                    let phase = self
                        .updater
                        .as_ref()
                        .and_then(|u| u.lock().ok())
                        .map(|g| g.clone())
                        .unwrap_or(updater::Phase::Idle);

                    if phase.busy() {
                        ctx.request_repaint_after(std::time::Duration::from_millis(100));
                    }

                    let label = match &phase {
                        updater::Phase::Idle => {
                            format!("Install {} and restart", update::release_label_of(latest))
                        }
                        updater::Phase::Failed(_) => "Retry download".to_string(),
                        updater::Phase::Verifying => "Checking download...".to_string(),
                        updater::Phase::Restarting => "Restarting...".to_string(),
                        updater::Phase::Downloading { got, total } => match total {
                            Some(t) if *t > 0 => {
                                format!("Downloading... {}%", (got * 100 / t).min(100))
                            }
                            _ => format!("Downloading... {:.1} MB", *got as f64 / 1_048_576.0),
                        },
                    };

                    let enabled = phase.can_start();
                    let mut btn = egui::Button::new(
                        egui::RichText::new(label).size(14.0).color(if enabled {
                            ink_on_accent()
                        } else {
                            egui::Color32::from_rgb(100, 116, 139)
                        }),
                    )
                    .fill(if enabled {
                        accent()
                    } else {
                        raised()
                    })
                    .min_size(egui::vec2(w, 34.0))
                    .corner_radius(6);
                    if !enabled {
                        btn = btn.sense(egui::Sense::hover());
                    }
                    let install = ui.add(btn);
                    if install.clicked() && enabled {
                        self.updater = Some(updater::apply(ctx.clone(), url.to_string(), latest.to_string()));
                    }

                    // A progress bar only while bytes are moving. An empty bar
                    // during "Checking download..." would read as stalled.
                    if let updater::Phase::Downloading { got, total } = &phase {
                        if let Some(t) = total {
                            if *t > 0 {
                                ui.add_space(6.0);
                                ui.add(
                                    egui::ProgressBar::new((*got as f32 / *t as f32).clamp(0.0, 1.0))
                                        .desired_width(w)
                                        .desired_height(6.0),
                                );
                            }
                        }
                    }

                    // The failure text, verbatim. The updater's messages are
                    // written to be read: they name the cause and what to do.
                    if let updater::Phase::Failed(why) = &phase {
                        ui.add_space(8.0);
                        ui.label(
                            egui::RichText::new(why)
                                .size(11.0)
                                .color(egui::Color32::from_rgb(248, 113, 113)),
                        );
                        ui.add_space(2.0);
                        ui.label(
                            egui::RichText::new("The toolset was not changed.")
                                .size(10.0)
                                .color(egui::Color32::from_rgb(148, 163, 184)),
                        );
                    }
                });
            });
    }

    /// Route files dropped on the window to wherever they belong.
    ///
    /// With a tool open, every dropped path goes through `drop_fill_runner` -
    /// the first empty input gets the path, the hex editor loads it, the SFO
    /// editor loads it. With nothing open, a drop opens the Eboot Editor on the
    /// first file, which is the one surface in the app that can show any file
    /// without knowing what it is.
    fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });
        if dropped.is_empty() {
            return;
        }

        if self.open_runner.is_none() {
            let Some(tool) = self
                .tools
                .iter()
                .find(|t| t.native_func == "hex_editor")
                .cloned()
            else {
                return;
            };
            self.open_runner =
                Some(ToolRunner::new(&tool).with_identity(self.identity.clone()));
            self.show_whats_new = false;
            self.show_settings = false;
            if let Some(first) = dropped.first() {
                let _ = hex_load_file(first);
            }
            return;
        }

        let runner = self.open_runner.as_mut().unwrap();
        for p in &dropped {
            if let Some(note) = drop_fill_runner(runner, p) {
                if let Ok(mut o) = runner.output.lock() {
                    *o = note;
                }
            }
        }
    }

    /// What the drop overlay says, which is also the contract for what a drop
    /// will do. One function so the label and the handler cannot drift apart.
    fn drop_hint(&self) -> (String, String) {
        match self.open_runner.as_ref() {
            Some(r) if r.native_func == "hex_editor" => (
                "Drop to open in Eboot Editor".to_string(),
                "Release to load the file".to_string(),
            ),
            Some(r) if r.native_func == "sfo_editor_panel" => (
                "Drop a PARAM.SFO to load it".to_string(),
                "Release to fill SFO file and load".to_string(),
            ),
            Some(r) => {
                if drop_runs(r) {
                    (
                        format!("Drop to run {}", r.tool_name),
                        "Release to fill the first empty input and start it".to_string(),
                    )
                } else {
                    (
                        format!("Drop to fill {}", r.tool_name),
                        "Release to put the path in the first empty input".to_string(),
                    )
                }
            }
            None => (
                "Drop a file to open it in Eboot Editor".to_string(),
                "Or open a tool and drop onto its form".to_string(),
            ),
        }
    }

    fn show_drop_overlay(&self, ctx: &egui::Context) {
        let holding = ctx.input(|i| !i.raw.hovered_files.is_empty());
        if !holding {
            return;
        }
        let (title, sub) = self.drop_hint();
        let screen = ctx.screen_rect();
        let painter = ctx.layer_painter(egui::LayerId::new(
            egui::Order::Foreground,
            egui::Id::new("drop_overlay"),
        ));
        painter.rect_filled(screen, 0.0, with_alpha(deep(), 210));
        painter.rect_stroke(
            screen.shrink(8.0),
            8.0,
            egui::Stroke::new(2.0, accent_text()),
            egui::StrokeKind::Inside,
        );
        painter.text(
            screen.center() - egui::vec2(0.0, 14.0),
            egui::Align2::CENTER_CENTER,
            title,
            egui::FontId::proportional(20.0),
            egui::Color32::WHITE,
        );
        painter.text(
            screen.center() + egui::vec2(0.0, 14.0),
            egui::Align2::CENTER_CENTER,
            sub,
            egui::FontId::proportional(13.0),
            egui::Color32::from_rgb(148, 163, 184),
        );
        ctx.request_repaint();
    }

    /// Open a file the way Explorer does: pick the tool from the association
    /// table, open it, fill it with the path, and select its category so the
    /// sidebar shows where the reader ended up.
    ///
    /// Returns one line describing what happened, for the notice area.
    fn open_path(&mut self, p: &std::path::Path) -> String {
        let p = p.to_path_buf();

        // A job file names its own tool, so it is not in the table.
        if p.extension()
            .map(|e| e.to_string_lossy().eq_ignore_ascii_case(assoc::OURS))
            .unwrap_or(false)
        {
            let job = match assoc::Job::from_file(&p) {
                Ok(j) => j,
                Err(e) => return format!("job file: {}", e),
            };
            let Some(tool) = self.tools.iter().find(|t| t.name == job.tool).cloned() else {
                return format!("job file names '{}', which is not a tool", job.tool);
            };
            self.show_tool(&tool);
            let mut note = format!("job: opened {}", tool.name);
            if let Some(inn) = job.input.as_ref() {
                if let Some(r) = self.open_runner.as_mut() {
                    let _ = drop_fill_runner(r, std::path::Path::new(inn));
                    note.push_str(" | in set");
                }
            }
            if let Some(out) = job.output.as_ref() {
                if let Some(r) = self.open_runner.as_mut() {
                    note.push_str(if fill_output_field(r, out) { " | out set" } else { " | no out field" });
                }
            }
            if job.run {
                if let Some(r) = self.open_runner.as_ref() {
                    r.run();
                    note.push_str(" | running");
                }
            }
            return note;
        }

        match assoc::tool_for_path(&p) {
            Some(name) => {
                let Some(tool) = self.tools.iter().find(|t| t.name == name).cloned() else {
                    return format!(".{} maps to '{}', which this build does not have", p.extension().map(|e| e.to_string_lossy().to_string()).unwrap_or_default(), name);
                };
                self.show_tool(&tool);
                if let Some(r) = self.open_runner.as_mut() {
                    if let Some(note) = drop_fill_runner(r, &p) {
                        if let Ok(mut o) = r.output.lock() {
                            *o = note;
                        }
                    }
                }
                format!("opened {} in {}", file_name(&p), name)
            }
            None => {
                // Nothing claims it: the hex editor can show any file without
                // knowing what it is, which is the only honest fallback.
                if let Some(tool) = self.tools.iter().find(|t| t.native_func == "hex_editor").cloned() {
                    self.show_tool(&tool);
                    let note = hex_load_file(&p);
                    return format!("{}: {}", file_name(&p), note);
                }
                format!("no tool for {}", file_name(&p))
            }
        }
    }

    /// Open a tool from the table and select the category it lives under.
    fn show_tool(&mut self, tool: &ToolDef) {
        self.open_runner = Some(ToolRunner::new(tool).with_identity(self.identity.clone()));
        self.show_whats_new = false;
        self.show_settings = false;
        if let Some(i) = self.categories.iter().position(|c| *c == tool.category) {
            self.selected_category = i;
        }
        for g in self.groups.iter_mut() {
            if g.categories.iter().any(|c| *c == tool.category) {
                g.open = true;
            }
        }
    }

    /// The File types page: what is registered, what it opens, and where the
    /// two editable files live.
    /// Settings -> General: everything that is not the credits list - the
    /// build lines, the console keys, the File types page and the update
    /// status (at the bottom) - on one scrollable page. Section titles use
    /// the same cyan as the credits section headers.
    fn settings_general_ui(&mut self, ui: &mut egui::Ui, _ctx: &egui::Context) {
        let muted = egui::Color32::from_rgb(100, 116, 139);
        ui.add_space(4.0);
        for line in [
            "Updated to Rust by </ElonTusk>".to_string(),
            lang::tr(lang::TOOLS_LOADED).replacen("{}", &self.tools.len().to_string(), 1),
            if update::TEST_BUILD {
                format!("{} {} (TEST)", lang::tr(lang::BUILD), update::release_label())
            } else {
                format!("{} {}", lang::tr(lang::BUILD), update::release_label())
            },
        ] {
            ui.label(egui::RichText::new(line).color(muted).size(12.0));
        }
        ui.add_space(10.0);
        ui.separator();
        ui.add_space(8.0);
        settings_heading(ui, lang::tr(lang::HEADING_FILE_TYPES));
        self.file_types_ui(ui);
        ui.add_space(10.0);
        ui.separator();
        ui.add_space(8.0);
        self.settings_keys_ui(ui);
        ui.add_space(10.0);
        ui.separator();
        ui.add_space(8.0);
        self.settings_theme_ui(ui);
        ui.add_space(10.0);
        ui.separator();
        ui.add_space(8.0);
        self.data_files_ui(ui);
    }

    /// The update status line, drawn at the foot of the sidebar just above the
    /// rule: checks are automatic (the launch gate plus the 10-minute pinger),
    /// so a current
    /// build just reads "Up to date" in green where anyone sees it without opening
    /// Settings. Outdated installs start the updater on click; Unreachable
    /// re-polls now rather than waiting for the next ping. Nothing is drawn
    /// when checks are off (test build, headless, no-update-check runs).
    fn update_status_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let muted = egui::Color32::from_rgb(100, 116, 139);
        let link_col = soft_accent();
        let good = egui::Color32::from_rgb(134, 239, 172);
        let status = self
            .update
            .as_ref()
            .and_then(|s| s.lock().ok())
            .map(|g| g.clone());
        let status_line = match &status {
            None => None,
            Some(update::Status::Checking) => {
                Some((lang::tr(lang::CHECKING).to_string(), muted, false))
            }
            Some(update::Status::Current { .. }) => {
                Some((lang::tr(lang::UP_TO_DATE).to_string(), good, false))
            }
            Some(update::Status::Outdated { latest, .. }) => Some((
                lang::tr(lang::UPDATE_AVAILABLE)
                    .replacen("{}", &update::release_label_of(latest), 1),
                link_col,
                true,
            )),
            Some(update::Status::Unreachable(_)) => {
                Some((lang::tr(lang::UPDATE_FAILED).to_string(), link_col, true))
            }
        };
        if let Some((text, color, clickable)) = status_line {
            let label = egui::Label::new(egui::RichText::new(text).color(color).size(11.0));
            if clickable {
                let r = ui.add(label.sense(egui::Sense::click()));
                if r.hovered() {
                    ctx.set_cursor_icon(egui::CursorIcon::PointingHand);
                }
                if r.clicked() {
                    // Outdated installs (re-reading the feed would just return
                    // the same answer); everything else re-polls and re-arms
                    // the pinger clock.
                    match &status {
                        Some(update::Status::Outdated { latest, url, .. }) => {
                            self.updater = Some(updater::apply(
                                ctx.clone(),
                                url.clone(),
                                latest.clone(),
                            ));
                        }
                        _ => {
                            self.update = Some(update::spawn(ctx.clone()));
                            self.last_check = std::time::Instant::now();
                        }
                    }
                }
            } else {
                ui.add(label);
            }
        }
        // A rejected feed credential is invisible otherwise: amber, one line.
        // The feed host itself is never shown - it would put the update URL
        // in front of anyone the build is shared with.
        if let Some(note) = status.as_ref().and_then(update::failure_reason) {
            ui.label(
                egui::RichText::new(note)
                    .color(egui::Color32::from_rgb(245, 158, 11))
                    .size(10.5),
            );
        }
    }

    /// Settings -> General -> Theme: one swatch per accent, drawn in its own
    /// colour; the selected one carries a white ring. The pick is applied
    /// immediately and saved to the `theme` value under HKCU\Software\PS3AIO.
    fn settings_theme_ui(&mut self, ui: &mut egui::Ui) {
        settings_heading(ui, lang::tr(lang::HEADING_THEME));
        ui.add_space(2.0);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
            for (ix, theme) in THEMES.iter().enumerate() {
                let selected = self.theme_ix == ix;
                let btn = ui.add(
                    egui::Button::new(
                        egui::RichText::new(theme_label(ix))
                            .color(ink_for(theme.accent))
                            .size(12.0)
                            .strong(),
                    )
                    .fill(theme.accent)
                    .stroke(if selected {
                        egui::Stroke::new(2.0, egui::Color32::WHITE)
                    } else {
                        egui::Stroke::new(1.0, border())
                    })
                    .rounding(6.0)
                    .min_size(egui::vec2(76.0, 26.0)),
                );
                if btn.hovered() {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                }
                if btn.clicked() && !selected {
                    self.theme_ix = ix;
                    apply_theme(ix);
                    apply_theme_style(ui.ctx());
                    theme_save(ix);
                }
            }
        });
    }

    /// Settings -> General -> Console keys: the console identity the Liberator
    /// runs as. Continue in the prompt saves it; Delete data wipes the saved
    /// file and the session copy together.
    fn settings_keys_ui(&mut self, ui: &mut egui::Ui) {
        let muted = egui::Color32::from_rgb(100, 116, 139);
        let good = egui::Color32::from_rgb(134, 239, 172);
        settings_heading(ui, lang::tr(lang::HEADING_CONSOLE_KEYS));
        ui.add_space(2.0);
        let keys_text = match &self.identity {
            Some(id) => id.footer_line(),
            None => lang::tr(lang::KEYS_NOT_SET).to_string(),
        };
        let keys_col = match &self.identity {
            Some(_) => good,
            None => muted,
        };
        ui.label(egui::RichText::new(keys_text).color(keys_col).size(12.0));
        ui.add_space(4.0);
        ui.label(
            egui::RichText::new(lang::tr(lang::KEYS_NOTE))
                .color(muted)
                .size(11.0),
        );
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if ui
                .add(egui::Button::new(egui::RichText::new(lang::tr(lang::SET_KEYS)).size(12.0)))
                .clicked()
            {
                self.identity_prompt = true;
            }
            if self.identity.is_some()
                && ui
                    .add(egui::Button::new(
                        egui::RichText::new(lang::tr(lang::DELETE_DATA)).size(12.0),
                    ))
                    .clicked()
            {
                // Wipe the saved identity and the session copy together: the
                // file, the loaded value, the prompt's form, and any open tool
                // that was handed the identity.
                if let Some(p) = identity_file() {
                    let _ = std::fs::remove_file(&p);
                }
                self.identity = None;
                self.identity_form = identity::Form::default();
                if let Some(r) = self.open_runner.as_mut() {
                    r.identity = None;
                }
            }
        });
    }

    /// Settings as a full page (same shape as What's New): heading, the three
    /// tabs General | Language | Credits, a rule, then the selected tab body in
    /// a scroll area that fills the window.
    fn settings_page_ui(&mut self, ui: &mut egui::Ui) {
        let ink = egui::Color32::from_rgb(241, 245, 249);
        ui.heading(egui::RichText::new(lang::tr(lang::SETTINGS)).color(ink).size(26.0));
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            for tab in SettingsTab::ALL {
                let selected = self.settings_tab == tab;
                let btn = ui.add(
                    egui::Button::new(
                        egui::RichText::new(tab.label())
                            .color(if selected {
                                ink_on_accent()
                            } else {
                                egui::Color32::from_rgb(226, 232, 240)
                            })
                            .size(13.0)
                            .strong(),
                    )
                    .fill(if selected {
                        accent()
                    } else {
                        raised()
                    })
                    .stroke(egui::Stroke::new(1.0, border()))
                    .rounding(7.0)
                    .min_size(egui::vec2(104.0, 32.0)),
                );
                if btn.hovered() {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                }
                if btn.clicked() {
                    self.settings_tab = tab;
                }
            }
        });
        ui.add_space(10.0);
        ui.separator();
        ui.add_space(8.0);
        let ctx = ui.ctx().clone();
        match self.settings_tab {
            SettingsTab::General => {
                egui::ScrollArea::vertical()
                    .id_salt("settings_general_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| self.settings_general_ui(ui, &ctx));
            }
            SettingsTab::Language => {
                egui::ScrollArea::vertical()
                    .id_salt("settings_language_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| self.settings_language_ui(ui));
            }
            SettingsTab::Credits => {
                egui::ScrollArea::vertical()
                    .id_salt("settings_credits_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| self.credits_ui(ui));
            }
        }
    }

    /// Settings -> Language: one button per interface language, each written
    /// in its own language. The pick applies immediately and is saved to
    /// the `language` value under HKCU\Software\PS3AIO by its code.
    fn settings_language_ui(&mut self, ui: &mut egui::Ui) {
        let muted = egui::Color32::from_rgb(100, 116, 139);
        settings_heading(ui, lang::tr(lang::HEADING_LANGUAGE));
        ui.add_space(2.0);
        ui.label(
            egui::RichText::new(lang::tr(lang::LANG_NOTE))
                .color(muted)
                .size(11.0),
        );
        ui.add_space(10.0);
        let cur = lang::current();
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
            for (ix, l) in lang::LANGS.iter().enumerate() {
                let selected = cur == ix;
                let btn = ui.add(
                    egui::Button::new(
                        egui::RichText::new(l.name)
                            .color(if selected {
                                ink_on_accent()
                            } else {
                                egui::Color32::from_rgb(226, 232, 240)
                            })
                            .size(12.0)
                            .strong(),
                    )
                    .fill(if selected {
                        accent()
                    } else {
                        raised()
                    })
                    .stroke(if selected {
                        egui::Stroke::NONE
                    } else {
                        egui::Stroke::new(1.0, border())
                    })
                    .rounding(6.0)
                    .min_size(egui::vec2(160.0, 28.0)),
                );
                if btn.hovered() {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                }
                if btn.clicked() && !selected {
                    lang::set(ix);
                    lang_save(ix);
                }
            }
        });
    }

    /// Settings -> Credits: whose work this is, before the list of everyone
    /// else's.
    fn credits_ui(&self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        ui.label(
            egui::RichText::new(CREDITS_BY)
                .color(egui::Color32::from_rgb(226, 232, 240))
                .size(13.0)
                .strong(),
        );
        ui.label(
            egui::RichText::new(CREDITS_BY_NOTE)
                .color(egui::Color32::from_rgb(148, 163, 184))
                .size(11.0),
        );
        for (section, rows) in CREDITS {
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(*section)
                    .color(soft_accent())
                    .size(13.0)
                    .strong(),
            );
            ui.add_space(2.0);
            for (what, who) in rows.iter() {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    ui.label(
                        egui::RichText::new(*what)
                            .color(egui::Color32::from_rgb(148, 163, 184))
                            .size(11.0),
                    );
                    ui.label(
                        egui::RichText::new(*who)
                            .color(egui::Color32::from_rgb(226, 232, 240))
                            .size(11.0),
                    );
                });
            }
        }
        ui.add_space(10.0);
        ui.separator();
        ui.add_space(4.0);
        ui.label(
            egui::RichText::new(format!(
                "{} tools loaded. Names taken from the readme shipped with each tool.",
                self.tools.len()
            ))
            .color(egui::Color32::from_rgb(100, 116, 139))
            .size(10.0),
        );
    }

    fn file_types_ui(&mut self, ui: &mut egui::Ui) {
        let muted = egui::Color32::from_rgb(100, 116, 139);
        let body = egui::Color32::from_rgb(148, 163, 184);
        let good = egui::Color32::from_rgb(134, 239, 172);
        let cyan = accent_text();

        let live = assoc::is_installed();
        let stale = assoc::is_stale();
        let forced = assoc::forced_exts();

        ui.label(
            egui::RichText::new(lang::tr(lang::FT_TITLE))
                .size(14.0)
                .strong()
                .color(egui::Color32::from_rgb(226, 232, 240)),
        );
        ui.add_space(2.0);
        ui.label(
            egui::RichText::new(lang::tr(lang::FT_DESC))
            .size(11.0)
            .color(body),
        );
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            ui.label(egui::RichText::new(lang::tr(lang::FT_THIS_EXE)).size(11.0).color(muted));
            let exe = assoc::exe_path().display().to_string();
            // Elided from the left: the tail of a path is the part that
            // identifies the build, and the full string would push the window
            // wider than the table below it.
            let shown = elide_left(&exe, 62);
            ui.label(
                egui::RichText::new(if shown.is_empty() { "(unknown)".to_string() } else { shown })
                    .size(11.0)
                    .font(egui::FontId::monospace(11.0))
                    .color(body),
            )
            .on_hover_text(exe);
        });
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new(lang::tr(lang::FT_STATE)).size(11.0).color(muted));
            if live {
                ui.label(egui::RichText::new(lang::tr(lang::FT_LIVE)).size(11.0).color(good));
            } else if stale {
                ui.label(
                    egui::RichText::new(lang::tr(lang::FT_STALE))
                        .size(11.0)
                        .color(egui::Color32::from_rgb(245, 158, 11)),
                );
            } else {
                ui.label(egui::RichText::new(lang::tr(lang::FT_NONE)).size(11.0).color(muted));
            }
        });

        ui.horizontal(|ui| {
            ui.label(egui::RichText::new(lang::tr(lang::FT_DEFAULT)).size(11.0).color(muted));
            if forced.len() == assoc::KINDS.len() {
                ui.label(
                    egui::RichText::new(lang::tr(lang::FT_ALL_DEFAULT))
                    .size(11.0)
                    .color(good),
                );
            } else if !forced.is_empty() {
                ui.label(
                    egui::RichText::new(lang::fill2(
                        lang::tr(lang::FT_SOME_DEFAULT),
                        &forced.len().to_string(),
                        &assoc::KINDS.len().to_string(),
                    ))
                    .size(11.0)
                    .color(egui::Color32::from_rgb(245, 158, 11)),
                );
            } else {
                ui.label(
                    egui::RichText::new(lang::tr(lang::FT_NO_DEFAULT))
                        .size(11.0)
                        .color(muted),
                );
            }
        });

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            let inst_label = if live { lang::tr(lang::FT_INSTALLED) } else { lang::tr(lang::FT_INSTALL) };
            let inst = ui.add(
                egui::Button::new(egui::RichText::new(inst_label).color(ink_on_accent()).size(12.0))
                    .fill(accent())
                    .min_size(egui::vec2(150.0, 26.0)),
            );
            if inst.hovered() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            }
            if inst.clicked() {
                self.filetypes_note = Some(match assoc::install_force() {
                    Ok(rows) => format!(
                        "installed: {} extensions now open with this toolset, one tool at a time",
                        rows.len()
                    ),
                    Err(e) => format!("install failed: {}", e),
                });
            }
            // Three states, one button. A healthy install gets a scan that
            // repairs a moved exe without touching a single default; a
            // registration pointing at another path gets the same scan, labelled
            // for what it will do; nothing installed gets the offer-only
            // registration. The cyan button beside this one is the only place
            // defaults are ever taken.
            let label = if live {
                lang::tr(lang::FT_SCAN)
            } else if stale {
                lang::tr(lang::FT_FIX)
            } else {
                lang::tr(lang::FT_INSTALL)
            };
            let reg = ui.add(
                egui::Button::new(
                    egui::RichText::new(label)
                        .color(bg())
                        .size(12.0),
                )
                .fill(egui::Color32::from_rgb(245, 158, 11))
                .min_size(egui::vec2(120.0, 26.0)),
            );
            if reg.hovered() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            }
            if reg.clicked() {
                self.filetypes_note = Some(if live || stale {
                    match assoc::scan_and_repair(&assoc::exe_path()) {
                        Ok(rows) if rows.is_empty() => {
                            "every association already points at this exe - nothing to fix"
                                .to_string()
                        }
                        Ok(rows) => {
                            format!("repointed {} extensions at this exe", rows.len())
                        }
                        Err(e) => format!("scan failed: {}", e),
                    }
                } else {
                    match assoc::install() {
                        Ok(rows) => format!("registered {} extensions", rows.len()),
                        Err(e) => format!("register failed: {}", e),
                    }
                });
            }
            let rem = ui.add(
                egui::Button::new(egui::RichText::new(lang::tr(lang::FT_REMOVE)).color(egui::Color32::WHITE).size(12.0))
                    .fill(egui::Color32::from_rgb(239, 68, 68))
                    .min_size(egui::vec2(90.0, 26.0)),
            );
            if rem.hovered() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            }
            if rem.clicked() {
                self.filetypes_note = Some(match assoc::uninstall() {
                    Ok(_) => "removed every key this wrote".to_string(),
                    Err(e) => format!("remove failed: {}", e),
                });
            }
        });
        if let Some(note) = self.filetypes_note.clone() {
            ui.add_space(2.0);
            ui.label(egui::RichText::new(note).size(10.5).color(body));
        }

        ui.add_space(10.0);
        ui.separator();
        ui.add_space(4.0);
        ui.label(
            egui::RichText::new(lang::tr(lang::FT_WHAT_OPENS))
                .size(12.0)
                .strong()
                .color(egui::Color32::from_rgb(226, 232, 240)),
        );
        ui.add_space(8.0);
        // No inner scroll: all thirteen rows fit in 200 px, and a second
        // scrollbar inside a window that already scrolls reads as more content
        // than there is. The height is exactly what the rows take.
        for k in assoc::KINDS {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(format!(".{}", k.ext))
                        .size(11.0)
                        .font(egui::FontId::monospace(11.0))
                        .color(cyan),
                );
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new(if k.ours {
                        "job file - this extension is ours".to_string()
                    } else {
                        k.tool.to_string()
                    })
                    .size(11.0)
                    .color(body),
                );
                ui.with_layout(
                    egui::Layout::right_to_left(egui::Align::Center),
                    |ui| {
                        ui.label(egui::RichText::new(k.label).size(10.0).color(muted));
                    },
                );
            });
        }

    }

    /// Settings -> General -> the rest of the File types page: the two files a
    /// reader can edit, the Open folder button, the logs folder and the job
    /// file note.
    fn data_files_ui(&mut self, ui: &mut egui::Ui) {
        let muted = egui::Color32::from_rgb(100, 116, 139);
        let body = egui::Color32::from_rgb(148, 163, 184);
        let cyan = accent_text();
        settings_heading(ui, lang::tr(lang::HEADING_TWO_FILES));
        ui.label(
            egui::RichText::new(
                "Written on first launch and never overwritten. Delete it and the \
                 next launch puts the built-in copy back.",
            )
            .size(10.5)
            .color(body),
        );
        ui.add_space(4.0);
        let roam = assoc::roaming();
        if let Some(dir) = roam.clone() {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("%APPDATA%\\PS3AIO")
                        .size(11.0)
                        .font(egui::FontId::monospace(11.0))
                        .color(cyan),
                );
                ui.label(
                    egui::RichText::new("roams with the profile, so it follows you between Windows logins")
                        .size(10.0)
                        .color(muted),
                );
            });
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("keys.txt").size(11.0).color(body));
                ui.label(
                    egui::RichText::new("scetool key table - every keyset the self writer signs with")
                        .size(10.0)
                        .color(muted),
                );
            });
            ui.add_space(4.0);
            // "Open folder" rather than the path itself: the path is what
            // pushed this button past the window edge, and it is already named
            // in full by the two lines above it.
            let folder = ui.add(
                egui::Button::new(egui::RichText::new(lang::tr(lang::FT_OPEN_FOLDER)).size(11.0))
                    .min_size(egui::vec2(0.0, 24.0)),
            );
            if folder.hovered() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            }
            if folder.clicked() {
                let _ = std::process::Command::new("explorer").arg(&dir).spawn();
            }
            folder.on_hover_text(dir.display().to_string());
        }
        if let Some(dir) = assoc::local() {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("%LOCALAPPDATA%\\PS3AIO\\logs")
                        .size(10.0)
                        .font(egui::FontId::monospace(10.0))
                        .color(muted),
                );
                if ui
                    .add(egui::Button::new(egui::RichText::new("open").size(10.0))
                        .fill(egui::Color32::TRANSPARENT)
                        .stroke(egui::Stroke::NONE))
                    .clicked()
                {
                    let _ = std::process::Command::new("explorer").arg(&dir).spawn();
                }
            });
        }

        ui.add_space(6.0);
        ui.label(
            egui::RichText::new(
                "A .ps3aio job file is four lines:  tool=SFO Editor / in=... / out=... / run=1",
            )
            .size(10.0)
            .color(muted),
        );
    }

    /// The console identity prompt: the EID root key and the PSN id, asked for
    /// once. Continue saves both to %APPDATA%\PS3AIO\identity.txt, so later
    /// launches load them and skip this screen; Delete data in Settings,
    /// General removes them and the prompt comes back.
    ///
    /// Drawn in place of the whole window, like the update gate and for the same
    /// reason - a modal over working controls invites clicking the controls. The
    /// toolset has not been built yet on the frame this paints, so there is
    /// nothing to click through to.
    ///
    /// Both fields validate live. The EID key is checked properly (length,
    /// alphabet, placeholder) because a wrong-shaped key fails later and
    /// somewhere less obvious; the PSN id gets the same shape check and nothing
    /// more, because there is nothing more to check - no checksum, no reference.
    ///
    /// `Skip` exists because half the tools in here have nothing to do with
    /// licences. Blocking an unpacker behind a console key would be a gate for
    /// its own sake.
    fn show_identity_prompt(&mut self, ctx: &egui::Context) {
        let bg = bg();
        ctx.layer_painter(egui::LayerId::background())
            .rect_filled(ctx.screen_rect(), 0.0, bg);

        // A file dropped while the prompt is up is a key file. Nothing else on
        // this screen takes one, so there is no routing to do: an `eid_root_key`
        // dump dropped anywhere on the prompt lands in the EID field.
        let dropped: Vec<std::path::PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });
        for p in dropped {
            let _ = self.identity_form.load_key_file(&p);
        }
        let hovering = ctx.input(|i| !i.raw.hovered_files.is_empty());

        let mut done = false;
        let mut skipped = false;

        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(bg))
            .show(ctx, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space((ui.available_height() * 0.10).max(20.0));
                    ui.label(
                        egui::RichText::new("Console identity")
                            .size(26.0)
                            .strong()
                            .color(egui::Color32::from_rgb(248, 250, 252)),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new(
                            "The EID root key and PSN ID the licence tools run on.",
                        )
                        .size(13.0)
                        .color(egui::Color32::from_rgb(148, 163, 184)),
                    );
                    ui.label(
                        egui::RichText::new(
                            "Checked for format only. Nothing is sent anywhere. Continue saves it on this PC so this prompt asks only once.",
                        )
                        .size(11.0)
                        .color(egui::Color32::from_rgb(100, 116, 139)),
                    );
                    ui.add_space(18.0);

                    egui::Frame::NONE
                        .fill(card())
                        .stroke(egui::Stroke::new(
                            1.0,
                            with_alpha(accent_text(), 110),
                        ))
                        .corner_radius(egui::CornerRadius::same(10))
                        .inner_margin(egui::Margin::symmetric(22, 20))
                        .show(ui, |ui| {
                            ui.set_width(560.0);
                            // The heading above is centred; the card's contents
                            // are not. A centred caption sitting over a
                            // full-width field reads as a layout mistake.
                            ui.with_layout(
                                egui::Layout::top_down(egui::Align::Min),
                                |ui| {

                            // -- EID root key ---------------------------------
                            // The dump is a file, so the file is the control.
                            // No hex box: nobody types 96 digits, and a field
                            // the reader is expected to drag onto was a box
                            // pretending to be a slot. This is the slot.
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new("EID root key")
                                        .size(12.0)
                                        .strong()
                                        .color(egui::Color32::from_rgb(226, 232, 240)),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if hovering {
                                            ui.label(
                                                egui::RichText::new("release to load it")
                                                    .size(11.0)
                                                    .color(accent_text()),
                                            );
                                        } else if self.identity_form.key_file.is_none() {
                                            ui.label(
                                                egui::RichText::new("drop it anywhere")
                                                    .size(11.0)
                                                    .color(egui::Color32::from_rgb(100, 116, 139)),
                                            );
                                        }
                                    },
                                );
                            });
                            ui.add_space(4.0);
                            let (well_fill, well_stroke) = if hovering {
                                (
                                    accent_dark(),
                                    accent_text(),
                                )
                            } else if self.identity_form.key_file.is_some() {
                                (
                                    egui::Color32::from_rgb(17, 32, 26),
                                    egui::Color32::from_rgba_unmultiplied(134, 239, 172, 120),
                                )
                            } else {
                                (
                                    raised(),
                                    border(),
                                )
                            };
                            let mut browsed: Option<std::path::PathBuf> = None;
                            let mut cleared = false;
                            egui::Frame::NONE
                                .fill(well_fill)
                                .stroke(egui::Stroke::new(1.0, well_stroke))
                                .corner_radius(egui::CornerRadius::same(6))
                                .inner_margin(egui::Margin::symmetric(10, 8))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        // Left: which file is in, or what to
                                        // do. Never the key - this window gets
                                        // screenshotted.
                                        match self.identity_form.key_file.clone() {
                                            Some(name) => {
                                                ui.label(
                                                    egui::RichText::new(name)
                                                        .size(12.0)
                                                        .font(egui::FontId::monospace(12.0))
                                                        .color(egui::Color32::from_rgb(
                                                            134, 239, 172,
                                                        )),
                                                );
                                            }
                                            None => {
                                                ui.label(
                                                    egui::RichText::new(if hovering {
                                                        "release to load the key file"
                                                    } else {
                                                        "drop eid_root_key.bin here"
                                                    })
                                                    .size(11.5)
                                                    .font(egui::FontId::monospace(11.5))
                                                    .color(egui::Color32::from_rgb(
                                                        148, 163, 184,
                                                    )),
                                                );
                                            }
                                        }
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                let dots = ui.add(
                                                    egui::Button::new(
                                                        egui::RichText::new("browse...")
                                                            .size(11.0)
                                                            .color(egui::Color32::from_rgb(
                                                                148, 163, 184,
                                                            )),
                                                    )
                                                    .fill(egui::Color32::TRANSPARENT)
                                                    .stroke(egui::Stroke::NONE),
                                                );
                                                if dots.hovered() {
                                                    ui.ctx().set_cursor_icon(
                                                        egui::CursorIcon::PointingHand,
                                                    );
                                                }
                                                if dots.clicked() {
                                                    browsed = rfd::FileDialog::new()
                                                        .add_filter(
                                                            "eid_root_key",
                                                            &["bin", "key", "dat", "txt", ""],
                                                        )
                                                        .add_filter("All files", &["*"])
                                                        .pick_file();
                                                }
                                                if self.identity_form.key_file.is_some() {
                                                    let x = ui.add(
                                                        egui::Button::new(
                                                            egui::RichText::new("clear")
                                                                .size(11.0)
                                                                .color(egui::Color32::from_rgb(
                                                                    100, 116, 139,
                                                                )),
                                                        )
                                                        .fill(egui::Color32::TRANSPARENT)
                                                        .stroke(egui::Stroke::NONE),
                                                    );
                                                    if x.clicked() {
                                                        cleared = true;
                                                    }
                                                }
                                            },
                                        );
                                    });
                                });
                            if let Some(p) = browsed {
                                let _ = self.identity_form.load_key_file(&p);
                            }
                            if cleared {
                                self.identity_form.eid.clear();
                                self.identity_form.key_file = None;
                                self.identity_form.key_error = None;
                            }
                            // Passed, or what is wrong with it.
                            identity_status_line(ui, self.identity_form.eid_status().as_ref());
                            // A refused file says why, in the same red as the
                            // field status. The status line cannot carry this
                            // one: the field is still empty after a bad read.
                            if let Some(e) = self.identity_form.key_error.clone() {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        egui::RichText::new(e)
                                            .size(11.0)
                                            .color(egui::Color32::from_rgb(248, 113, 113)),
                                    );
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                egui::RichText::new("dismiss").size(10.5),
                                            )
                                            .fill(egui::Color32::TRANSPARENT)
                                            .stroke(egui::Stroke::NONE),
                                        )
                                        .clicked()
                                    {
                                        self.identity_form.key_error = None;
                                    }
                                });
                            }
                            ui.add_space(14.0);

                            // -- PSN id ---------------------------------------
                            ui.label(
                                egui::RichText::new("PSN ID")
                                    .size(12.0)
                                    .strong()
                                    .color(egui::Color32::from_rgb(226, 232, 240)),
                            );
                            ui.add_space(4.0);
                            let psn_resp = egui::Frame::NONE
                                .fill(raised())
                                .stroke(egui::Stroke::new(1.0, border()))
                                .corner_radius(egui::CornerRadius::same(6))
                                .inner_margin(egui::Margin::symmetric(10, 8))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.identity_form.psn)
                                            .frame(false)
                                            .font(egui::TextStyle::Monospace)
                                            .text_color(egui::Color32::from_rgb(241, 245, 249))
                                            .hint_text("16 hex digits")
                                            .desired_width(ui.available_width()),
                                    )
                                })
                                .inner;
                            if psn_resp.changed() {
                                // The id is upper-case everywhere it surfaces;
                                // fold the field as it is typed so it never
                                // shows lower-case mid-entry.
                                let up = self.identity_form.psn.to_ascii_uppercase();
                                if up != self.identity_form.psn {
                                    self.identity_form.psn = up;
                                }
                            }
                            identity_status_line(ui, self.identity_form.psn_status().as_ref());

                            ui.add_space(16.0);
                            ui.separator();
                            ui.add_space(12.0);

                            let ready = self.identity_form.ready();
                            ui.horizontal(|ui| {
                                let go = ui.add_enabled(
                                    ready,
                                    egui::Button::new(
                                        egui::RichText::new("Continue").size(13.0).strong(),
                                    )
                                    .min_size(egui::vec2(120.0, 30.0))
                                    .corner_radius(6),
                                );
                                if go.clicked() {
                                    done = true;
                                }
                                ui.add_space(10.0);
                                let skip = ui.add(
                                    egui::Button::new(
                                        egui::RichText::new("Skip for now")
                                            .size(12.0)
                                            .color(egui::Color32::from_rgb(148, 163, 184)),
                                    )
                                    .fill(egui::Color32::TRANSPARENT)
                                    .corner_radius(6),
                                );
                                if skip.hovered() {
                                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                                }
                                if skip.clicked() {
                                    skipped = true;
                                }
                                if !ready {
                                    ui.add_space(12.0);
                                    ui.label(
                                        egui::RichText::new(
                                            "Both fields have to pass before Continue opens.",
                                        )
                                        .size(10.5)
                                        .color(egui::Color32::from_rgb(100, 116, 139)),
                                    );
                                }
                            });
                            // Two things a good key can do that no field can:
                            // come back out as the file every other PS3 tool
                            // takes, and hand over the PSN id for a paste.
                            let key_out = self.identity_form.key_bytes();
                            let psn_ready = identity::check_psn_id(&self.identity_form.psn).is_ok();
                            if key_out.is_some() || psn_ready {
                                ui.add_space(10.0);
                                ui.horizontal(|ui| {
                                    if let Some(bytes) = key_out.clone() {
                                        let save = ui.add(
                                            egui::Button::new(
                                                egui::RichText::new(format!(
                                                    "Save as eid_root_key.bin ({} bytes)",
                                                    bytes.len()
                                                ))
                                                .size(11.0)
                                                .color(egui::Color32::from_rgb(148, 163, 184)),
                                            )
                                            .fill(egui::Color32::TRANSPARENT)
                                            .stroke(egui::Stroke::new(
                                                1.0,
                                                with_alpha(border(), 150),
                                            ))
                                            .corner_radius(5),
                                        );
                                        if save.hovered() {
                                            ui.ctx()
                                                .set_cursor_icon(egui::CursorIcon::PointingHand);
                                        }
                                        if save.clicked() {
                                            if let Some(p) = rfd::FileDialog::new()
                                                .set_file_name("eid_root_key.bin")
                                                .add_filter("EID root key", &["bin"])
                                                .save_file()
                                            {
                                                match std::fs::write(&p, &bytes) {
                                                    Ok(()) => {
                                                        self.identity_form.key_file = Some(
                                                            p.file_name()
                                                                .and_then(|s| s.to_str())
                                                                .unwrap_or("eid_root_key.bin")
                                                                .to_string(),
                                                        );
                                                        self.identity_form.key_error = None;
                                                    }
                                                    Err(e) => {
                                                        self.identity_form.key_error = Some(
                                                            format!("Could not write {}: {}", p.display(), e),
                                                        );
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    if psn_ready {
                                        let copy = ui.add(
                                            egui::Button::new(
                                                egui::RichText::new("Copy PSN ID")
                                                    .size(11.0)
                                                    .color(egui::Color32::from_rgb(148, 163, 184)),
                                            )
                                            .fill(egui::Color32::TRANSPARENT)
                                            .stroke(egui::Stroke::new(
                                                1.0,
                                                with_alpha(border(), 150),
                                            ))
                                            .corner_radius(5),
                                        );
                                        if copy.hovered() {
                                            ui.ctx()
                                                .set_cursor_icon(egui::CursorIcon::PointingHand);
                                        }
                                        if copy.clicked() {
                                            if let Ok(p) =
                                                identity::check_psn_id(&self.identity_form.psn)
                                            {
                                                ui.ctx().copy_text(p);
                                            }
                                        }
                                    }
                                });
                            }
                            }
                        );
                        });
                    // Escape skips. The prompt is dismissible on purpose: a
                    // reader who hit it by accident should not have to type a
                    // key to get back to the toolset they already have.
                    ui.ctx().input(|i| {
                        if i.key_pressed(egui::Key::Escape) {
                            skipped = true;
                        }
                    });
                });
            });

        if done {
            match self.identity_form.commit() {
                Ok(id) => {
                    // Continue is the one moment the identity is written down.
                    // A failed write leaves the session working; the prompt
                    // simply asks again on the next launch.
                    if let Some(p) = identity_file() {
                        if let Err(e) = identity::save_to(&p, &id) {
                            eprintln!("identity: could not save {}: {}", p.display(), e);
                        }
                    }
                    // A runner already on screen belongs to the window, not to
                    // the prompt, so it has to be told about a corrected key -
                    // otherwise the reader fixes the key and the open panel
                    // keeps refusing to run.
                    if let Some(r) = self.open_runner.as_mut() {
                        r.identity = Some(id.clone());
                    }
                    self.identity = Some(id);
                }
                // Statuses under the fields already say what is wrong; the
                // button only enabled because both checked clean, so this arm
                // is unreachable and stays empty rather than inventing a dialog.
                Err(_) => return,
            }
        }
        if done || skipped {
            self.identity_prompt = false;
        }
    }
}

/// Write an egui frame grab as a 24-bit BMP (no image crate in the tree).
fn write_bmp(path: &str, img: &egui::ColorImage) -> std::io::Result<()> {
    use std::io::Write;
    let (w, h) = (img.width() as u32, img.height() as u32);
    let row = (w * 3 + 3) & !3u32;
    let pad = row - w * 3;
    let mut f = std::io::BufWriter::new(std::fs::File::create(path)?);
    let hdr = 14u32 + 40u32;
    f.write_all(b"BM")?;
    f.write_all(&(hdr + row * h).to_le_bytes())?;
    f.write_all(&0u32.to_le_bytes())?;
    f.write_all(&hdr.to_le_bytes())?;
    f.write_all(&40u32.to_le_bytes())?;
    f.write_all(&(w as i32).to_le_bytes())?;
    f.write_all(&(h as i32).to_le_bytes())?;
    f.write_all(&1u16.to_le_bytes())?;
    f.write_all(&24u16.to_le_bytes())?;
    f.write_all(&0u32.to_le_bytes())?;
    f.write_all(&(row * h).to_le_bytes())?;
    f.write_all(&2835u32.to_le_bytes())?;
    f.write_all(&2835u32.to_le_bytes())?;
    f.write_all(&0u32.to_le_bytes())?;
    f.write_all(&0u32.to_le_bytes())?;
    let padb = [0u8; 3];
    for y in (0..h).rev() {
        for x in 0..w {
            let p = img.pixels[(y * w + x) as usize];
            f.write_all(&[p.b(), p.g(), p.r()])?;
        }
        f.write_all(&padb[..pad as usize])?;
    }
    f.flush()
}

/// One status line under an identity field. Reserves its height when there is
/// nothing to say, so the two field blocks do not jump as the reader types.
/// Full-window placeholder while the launch update check is in flight, so the
/// identity prompt never flashes ahead of an Update required page.
fn show_update_checking(ctx: &egui::Context) {
    let bg = bg();
    ctx.layer_painter(egui::LayerId::background())
        .rect_filled(ctx.screen_rect(), 0.0, bg);
    egui::CentralPanel::default()
        .frame(egui::Frame::NONE.fill(bg))
        .show(ctx, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space((ui.available_height() * 0.34).max(40.0));
                ui.label(
                    egui::RichText::new(lang::tr(lang::CHECKING))
                        .size(16.0)
                        .color(egui::Color32::from_rgb(148, 163, 184)),
                );
            });
        });
    ctx.request_repaint_after(std::time::Duration::from_millis(120));
}

fn identity_status_line(ui: &mut egui::Ui, status: Option<&identity::Status>) {
    let (text, color) = match status {
        None => (
            " ".to_string(),
            egui::Color32::from_rgb(100, 116, 139),
        ),
        Some(s) if s.ok => (
            s.text.clone(),
            egui::Color32::from_rgb(134, 239, 172),
        ),
        Some(s) => (
            s.text.clone(),
            egui::Color32::from_rgb(248, 113, 113),
        ),
    };
    ui.label(egui::RichText::new(text).size(11.0).color(color));
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Update gate first, identity prompt second: an outdated build is
        // replaced before it ever asks for keys - the fresh build asks on its
        // own first launch. While the launch check is in flight the identity
        // form is held back so it cannot flash for a second and then be
        // replaced by the Update required page. Focused file-open windows skip
        // both, as before.
        if !(self.focus && self.open_runner.is_some()) {
            if let Some(status) = &self.update {
                if let Some((latest, url, notes)) = update::blocked(status) {
                    self.show_update_gate(ctx, &latest, &url, &notes);
                    self.shot_tick(ctx);
                    return;
                }
                let checking = status
                    .lock()
                    .ok()
                    .map_or(false, |g| matches!(*g, update::Status::Checking));
                if checking {
                    show_update_checking(ctx);
                    self.shot_tick(ctx);
                    return;
                }
            }
        }
        // After the update check settles (current, offline, or checks off):
        // the first-run console identity screen.
        if self.identity_prompt {
            self.harness_drop_key();
            self.show_identity_prompt(ctx);
            // The prompt is a capture target itself, so the harness still gets
            // its frame on the way out.
            self.shot_tick(ctx);
            return;
        }

        // Windows handed this process a file: one tool is the whole window.
        //
        // No sidebar, no category tree, no What's New, and no update gate in
        // front of the tool the reader asked for - a double-click on a .pkg is
        // a request for the PKG viewer, and answering it with a launcher plus a
        // changelog is the behaviour this mode exists to kill. Back and Close
        // both end the process; the full window is one explicit click away.
        if self.focus && self.open_runner.is_some() {
            if !self.focus_title {
                if let Some(r) = self.open_runner.as_ref() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Title(format!(
                        "{} - PS3 All-in-One Toolset",
                        r.tool_name
                    )));
                }
                self.focus_title = true;
            }
            egui::TopBottomPanel::top("focus_bar")
                .frame(
                    egui::Frame::NONE
                        .fill(bg())
                        .inner_margin(egui::Margin { left: 16, right: 16, top: 8, bottom: 6 }),
                )
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("PS3 All-in-One")
                                .color(egui::Color32::from_rgb(148, 163, 184))
                                .size(12.0),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .add(
                                    egui::Button::new(
                                        egui::RichText::new("Full toolset")
                                            .color(egui::Color32::from_rgb(148, 163, 184))
                                            .size(11.0),
                                    )
                                    .fill(egui::Color32::TRANSPARENT),
                                )
                                .clicked()
                            {
                                self.focus = false;
                                ctx.send_viewport_cmd(egui::ViewportCommand::Title(window_title()));
                            }
                        });
                    });
                });
            egui::CentralPanel::default()
                .frame(
                    egui::Frame::NONE
                        .fill(bg())
                        .inner_margin(24.0),
                )
                .show(ctx, |ui| {
                    let shot = self.shot.is_some();
                    let close =
                        show_runner_mode(ui, self.open_runner.as_mut().unwrap(), shot, true);
                    if close {
                        // Back in a focused window means back to the toolset,
                        // not "kill the process mid-run". The titlebar X is the
                        // way out of the whole thing.
                        self.focus = false;
                        self.focus_title = false;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Title(window_title()));
                    }
                });
            self.show_drop_overlay(ctx);
            self.shot_tick(ctx);
            return;
        }

        // The gate is the first thing built, before the sidebar, before the
        // tools. If the feed names a newer build the rest of the window is never
        // constructed - a stale build with a notice on top of working controls
        // is a notice nobody reads.
        if let Some(status) = &self.update {
            if let Some((latest, url, notes)) = update::blocked(status) {
                self.show_update_gate(ctx, &latest, &url, &notes);
                return;
            }
        }

        // Files dragged onto the window. Handled before the UI is built so the
        // field the drop fills is the one painted this frame.
        self.handle_dropped_files(ctx);

        // Background pinger: re-poll the feed every 10 minutes. When a check
        // comes back Outdated the gate above shows the update page on the next
        // frame, with no restart and no click. Only when the gate is enabled
        // (not headless/screenshot runs), never while a check is already in
        // flight or an install is running.
        if self.update.is_some() && self.updater.is_none() {
            const PING: std::time::Duration = std::time::Duration::from_secs(600);
            let checking = self
                .update
                .as_ref()
                .and_then(|s| s.lock().ok())
                .map_or(false, |g| matches!(*g, update::Status::Checking));
            if !checking && self.last_check.elapsed() >= PING {
                self.update = Some(update::spawn(ctx.clone()));
                self.last_check = std::time::Instant::now();
            }
            // egui only repaints on input; this wakes the loop so the timer
            // fires while the window sits idle.
            ctx.request_repaint_after(PING);
        }

        if self.open_runner.as_ref().map_or(false, |r| *lock_runner(&r.running, "running")) {
            ctx.request_repaint();
        }

        // Ctrl+F has one meaning in this window: put the caret in the hex
        // editor's Find box. The key is consumed here, before any panel is
        // built, because the hex grid types raw hex digits when it has focus and
        // an unconsumed F would land in the buffer as a nibble.
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::F)) {
            let hex_open = self
                .open_runner
                .as_ref()
                .map_or(false, |r| r.tool_name == "Eboot Editor");
            if hex_open {
                HEX_FOCUS_FIND.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }

        egui::SidePanel::left("sidebar")
            .exact_width(200.0)
            .frame(egui::Frame::NONE.fill(bg()).inner_margin(12.0))
            .show(ctx, |ui| {
                ui.add_space(6.0);
                ui.heading(egui::RichText::new("PS3 All-in-One").color(egui::Color32::from_rgb(241, 245, 249)).size(22.0));
                ui.label(egui::RichText::new(format!("Toolset {}", update::release_label())).color(egui::Color32::from_rgb(148, 163, 184)).size(12.0));
                ui.add_space(10.0);

                // What's New sits under the title and above the rule, so the
                // release notes are the first thing reachable in the sidebar
                // and the tool tree still starts below a divider. It renders as
                // its own page, so it highlights like a selected category -
                // otherwise a reader who lands on the notes cannot tell the
                // sidebar row from the twelve below it.
                let wn_selected = self.show_whats_new;
                let wn = ui.add(
                    egui::Button::new(
                        egui::RichText::new(lang::tr(lang::WHATS_NEW))
                            .color(if wn_selected {
                                egui::Color32::WHITE
                            } else {
                                egui::Color32::from_rgb(226, 232, 240)
                            })
                            .size(12.0)
                            .strong(),
                    )
                    .fill(if wn_selected {
                        card()
                    } else {
                        raised()
                    })
                    .min_size(egui::vec2(ui.available_width().max(120.0), 26.0))
                    .corner_radius(6),
                );
                if wn.clicked() {
                    self.show_whats_new = true;
                    self.show_settings = false;
                    self.open_runner = None;
                }

                ui.add_space(8.0);
                ui.separator();
                ui.add_space(8.0);

                // Credits sit at the foot of the sidebar, not under the title.
                // A bottom panel is reserved before the group list is drawn, so
                // the list gets the height that is actually left and the credit
                // block never scrolls away with it.
                //
                // show_separator_line(false) because this panel draws its own
                // rule above the credits; the default edge line would stack a
                // second rule a few pixels above it.
                // One link at the foot of the sidebar. Everything that used to
                // be listed here - build info, update status, console keys,
                // credits, file types - is one tab each in the Settings
                // window; a 200 px column was never the place to read it.
                egui::TopBottomPanel::bottom("sidebar_settings")
                    .show_separator_line(false)
                    .frame(egui::Frame::NONE.inner_margin(egui::Margin { left: 0, right: 0, top: 0, bottom: 8 }))
                    .show_inside(ui, |ui| {
                        // Update status at the foot of the sidebar, just above
                        // the rule: the launch check's answer sits over
                        // Settings, green when current.
                        self.update_status_ui(ui, ctx);
                        // Full-bleed rule: drawn across the whole sidebar
                        // (content margin 12 px each side taken back) so it
                        // meets the panel edges instead of stopping short.
                        let content = ui.max_rect();
                        let stroke_col = ui.visuals().widgets.noninteractive.bg_stroke.color;
                        ui.painter().hline(
                            (content.left() - 12.0)..=(content.right() + 12.0),
                            ui.cursor().top() + 6.0,
                            egui::Stroke::new(1.0, stroke_col),
                        );
                        ui.add_space(12.0);
                        // Same colours as the What's New button above: sidebar
                        // dark fill, light strong text. The centring needs a
                        // center-aligned child layout - a plain add() in this
                        // left-aligned column pins the text to the left edge.
                        // Narrower than the column by 8 px a side: a
                        // full-width button had its rounded ends tucked under
                        // the sidebar's edge bars. vertical_centered keeps the
                        // label centred inside the button and the button
                        // centred between the two visible ends.
                        let w = (ui.available_width() - 16.0).max(96.0);
                        let mut clicked = false;
                        let set_selected = self.show_settings;
                        ui.vertical_centered(|ui| {
                            let settings = ui.add(
                                egui::Button::new(
                                    egui::RichText::new(lang::tr(lang::SETTINGS_BTN))
                                        .color(if set_selected {
                                            egui::Color32::WHITE
                                        } else {
                                            egui::Color32::from_rgb(226, 232, 240)
                                        })
                                        .size(12.0)
                                        .strong(),
                                )
                                .fill(if set_selected { card() } else { raised() })
                                .rounding(6.0)
                                .min_size(egui::vec2(w, 26.0)),
                            );
                            if settings.hovered() {
                                ctx.set_cursor_icon(egui::CursorIcon::PointingHand);
                            }
                            clicked = settings.clicked();
                        });
                        if clicked {
                            self.show_settings = true;
                            self.show_whats_new = false;
                            self.open_runner = None;
                        }
                        ui.add_space(6.0);
                        ui.label(
                            egui::RichText::new("Updated to Rust by </ElonTusk>")
                                .color(egui::Color32::from_rgb(100, 116, 139))
                                .size(10.0),
                        );
                    });

                // The group list is taller than a 700 px window once every
                // group is open, so it scrolls.
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                for gi in 0..self.groups.len() {
                    let name = self.groups[gi].name;
                    let is_open = self.groups[gi].open;
                    let group_cats: Vec<&'static str> = self.groups[gi].categories.clone();

                    // A group whose only category is itself is a whole application
                    // (PS3 Game Extractor, PS3 Liberator), not a folder of tools.
                    // Draw one top-level row so the name is not printed twice.
                    if group_cats.len() == 1 && group_cats[0] == name {
                        if let Some(i) = self.categories.iter().position(|c| *c == name) {
                            let selected = i == self.selected_category;
                            let text = egui::RichText::new(name)
                                .color(if selected { egui::Color32::WHITE } else { egui::Color32::from_rgb(203, 213, 225) })
                                .size(14.0)
                                .strong();
                            let btn = ui.add(egui::Button::new(text)
                                .fill(if selected { card() } else { egui::Color32::TRANSPARENT })
                                .min_size(egui::vec2(ui.available_width().max(120.0), 28.0))
                                .corner_radius(6));
                            if btn.clicked() { self.selected_category = i; self.open_runner = None; self.show_whats_new = false; self.show_settings = false; }
                        }
                        ui.add_space(2.0);
                        continue;
                    }

                    // egui paints the disclosure triangle itself; the old
                    // hand-rolled "\u{25BC}" fell back to a tofu box in the
                    // bundled font.
                    let hdr = egui::CollapsingHeader::new(
                        egui::RichText::new(name)
                            .color(egui::Color32::WHITE)
                            .size(14.0)
                            .strong(),
                    )
                    .id_salt(name)
                    .open(Some(is_open))
                    .show(ui, |ui| {
                        ui.add_space(2.0);
                        for cat in &group_cats {
                            if let Some(i) = self.categories.iter().position(|c| c == cat) {
                                let selected = i == self.selected_category;
                                let text = egui::RichText::new(*cat)
                                    .color(if selected { egui::Color32::WHITE } else { egui::Color32::from_rgb(148, 163, 184) })
                                    .size(13.0);
                                let btn = ui.add(egui::Button::new(text)
                                    .fill(if selected { card() } else { egui::Color32::TRANSPARENT })
                                    .min_size(egui::vec2(ui.available_width().max(120.0), 26.0))
                                    .corner_radius(6));
                                if btn.clicked() { self.selected_category = i; self.open_runner = None; self.show_whats_new = false; self.show_settings = false; }
                            }
                        }
                        ui.add_space(4.0);
                    });
                    if hdr.header_response.clicked() {
                        self.groups[gi].open = !is_open;
                    }
                    ui.add_space(2.0);
                }
                    });
            });

        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(bg()).inner_margin(24.0))
            .show(ctx, |ui| {
                if self.open_runner.is_some() {
                    let shot = self.shot.is_some();
                    let close = show_runner(ui, self.open_runner.as_mut().unwrap(), shot);
                    if close { self.open_runner = None; }
                    return;
                }

                // The release notes are a page, not a window: same central
                // panel, same margins, same heading weight as a category page.
                // Reached from the sidebar row under the title and from the
                // first launch after an update.
                if self.show_whats_new {
                    whats_new_page(ui, self.tools.len());
                    return;
                }

                // Settings is a page like What's New, not a floating window:
                // same central panel, same margins, same heading weight.
                if self.show_settings {
                    self.settings_page_ui(ui);
                    return;
                }

                let cat = self.categories[self.selected_category];
                ui.heading(egui::RichText::new(cat).color(egui::Color32::from_rgb(241, 245, 249)).size(20.0));
                ui.add_space(12.0);

                let cat_tools: Vec<ToolDef> = self.tools.iter().filter(|t| t.category == cat).cloned().collect();
                let mut launch = None;

                // One card renderer for every category - same shape, same badge,
                // same Launch pill. The Resigner tools are split across three
                // categories instead, so each page stays short and the two
                // tools that share the word "bruteforce" never share a page.
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for tool in &cat_tools {
                        let icon = if tool.native_func == "hex_editor" {
                            self.hex_icon.as_ref()
                        } else {
                            None
                        };
                        if tool_card(ui, tool, icon) {
                            launch = Some(tool.clone());
                        }
                    }
                });

                if let Some(tool) = launch {
                    self.open_runner =
                Some(ToolRunner::new(&tool).with_identity(self.identity.clone()));
                }
            });

        // Escape leaves the Settings page the way it used to close the window.
        if self.show_settings && ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            self.show_settings = false;
        }

        // Drop overlay, painted above everything else while a file is held over
        // the window. Drawn after the Settings window so it covers it too.
        self.show_drop_overlay(ctx);

        // Screenshot harness: let the panel settle, ask egui for one frame,
        // write it out and leave.
        self.shot_tick(ctx);
    }
}

impl App {
    /// One frame of the screenshot harness.
    ///
    /// Pulled out of `update`'s tail because a capture has to be able to run on
    /// a frame that returned early - the identity prompt owns the whole window
    /// and is itself a capture target.
    fn shot_tick(&mut self, ctx: &egui::Context) {
        if let Some((_, out)) = self.shot.clone() {
            ctx.request_repaint();
            self.shot_frames += 1;
            if self.shot_frames == 8 {
                ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(Default::default()));
            }
            let grabbed = ctx.input(|i| {
                i.events.iter().find_map(|e| match e {
                    egui::Event::Screenshot { image, .. } => Some(image.clone()),
                    _ => None,
                })
            });
            if let Some(img) = grabbed {
                match write_bmp(&out, &img) {
                    Ok(_) => eprintln!("shot ok -> {}", out),
                    Err(e) => eprintln!("shot failed: {}", e),
                }
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            if self.shot_frames > 240 {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }
    }
}

/// The What's New page.
///
/// A page rather than a floating window: the notes are the one screen a reader
/// opens cold, and a 470 px channel down the middle of a 1180 px window made
/// them read like a notification. Here they get a measured column, headings to
/// aim at, and the same scroll behaviour as every category page.
fn whats_new_page(ui: &mut egui::Ui, tool_count: usize) {
    let ink = egui::Color32::from_rgb(241, 245, 249);
    let body = egui::Color32::from_rgb(203, 213, 225);
    let muted = egui::Color32::from_rgb(100, 116, 139);
    let accent = soft_accent();
    let good = egui::Color32::from_rgb(134, 239, 172);

    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            // 760 px is a reading measure, not a layout width. The panel is
            // wider than this on purpose: bullets stop wrapping at a length the
            // eye can track instead of running the full 1180 px, which turns
            // each one into a single line that is hard to find the start of.
            ui.set_max_width(760.0);

            ui.heading(egui::RichText::new(lang::tr(lang::WHATS_NEW)).color(ink).size(26.0));
            ui.add_space(8.0);

            // The chips describe the build that is running, so they sit once,
            // over the newest entry - not over every release below it. An older
            // entry's tool count and updater status are history, and a repeated
            // row of tags down the page reads like a form rather than notes.
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                chip(ui, CHANGELOG[0].version, accent);
                chip(ui, &format!("{} tools", tool_count), good);
                chip(ui, "self-updating", muted);
            });

            for (index, release) in CHANGELOG.iter().enumerate() {
                ui.add_space(if index == 0 { 20.0 } else { 34.0 });

                // A 3 px accent rule beside the version line. At this width a
                // bold line alone does not break the page into releases - the
                // colour is what the eye catches on the way past.
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    let (rect, _) =
                        ui.allocate_exact_size(egui::vec2(3.0, 17.0), egui::Sense::hover());
                    ui.painter()
                        .rect_filled(rect, egui::CornerRadius::same(1), accent);
                    ui.label(egui::RichText::new(release.version).color(ink).size(18.0).strong());
                });

                ui.add_space(6.0);
                ui.label(egui::RichText::new(release.lede).color(body).size(13.0));

                for (name, notes) in release.groups {
                    ui.add_space(20.0);
                    ui.label(egui::RichText::new(*name).color(ink).size(15.0).strong());
                    ui.add_space(4.0);

                    for note in notes.iter() {
                        ui.add_space(5.0);
                        ui.horizontal_top(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            // A fixed-width marker column, not a
                            // horizontal_wrapped pair. In a wrapped pair the
                            // second line starts at the row's left edge, which
                            // is where the dash is - so every bullet that ran
                            // long came back under its own marker. A marker
                            // column and a text column underneath it give the
                            // hanging indent that makes a list read as a list.
                            ui.add_sized(
                                [8.0, 18.0],
                                egui::Label::new(
                                    egui::RichText::new("-").color(muted).size(13.0),
                                ),
                            );
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 0.0;
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(*note).color(body).size(13.0),
                                    )
                                    .wrap(),
                                );
                            });
                        });
                    }
                }
            }

            ui.add_space(24.0);
            ui.separator();
            ui.add_space(8.0);
            ui.label(
                egui::RichText::new(format!(
                    "Build {} - {} tools. Credits name Aldostools.",
                    CHANGELOG[0].version, tool_count
                ))
                .color(muted)
                .size(11.0),
            );

            ui.add_space(20.0);
        });
}

/// A small filled tag, used for the version / tool count / updater row.
/// Section heading inside the Settings window: bigger than the body, bold,
/// accent-tinted, so the page reads as a stack of titled sections instead of
/// one run of sentences.
fn settings_heading(ui: &mut egui::Ui, text: &str) {
    ui.label(
        egui::RichText::new(text)
            .color(soft_accent())
            .size(15.0)
            .strong(),
    );
    ui.add_space(2.0);
}

fn chip(ui: &mut egui::Ui, text: &str, color: egui::Color32) {
    egui::Frame::NONE
        .fill(card())
        .inner_margin(egui::Margin::symmetric(8, 3))
        .corner_radius(4)
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).color(color).size(11.0).strong());
        });
}

/// Buttons on a transcribed panel that must not fire the tool: the original's
/// window-management ones. Everything else is an action button.
fn is_passive_button(label: &str) -> bool {
    const PASSIVE: &[&str] = &[
        "exit", "close", "cancel", "quit", "about", "help", "&about", "ok",
        "back", "return",
    ];
    let l = label.trim().to_ascii_lowercase();
    PASSIVE.iter().any(|p| l == *p)
}

/// Turn one Windows filter pattern into the bare extensions rfd wants.
///
/// `*.rif;*.RIF` -> `["rif", "RIF"]`, `*.self *.sprx` -> `["self", "sprx"]`.
/// A pattern rfd cannot express - a bare name such as `keys*`, or the catch-all
/// `*.*` - comes back as `["*"]`, which shows everything rather than a filter
/// that matches nothing.
fn filter_exts(pattern: &str) -> Vec<String> {
    let mut exts = Vec::new();
    // Windows accepts both `;` and spaces between patterns, and the tool
    // definitions use both.
    for part in pattern.split(|c: char| c == ';' || c.is_whitespace()) {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        let p = p.strip_prefix("*.").or_else(|| p.strip_prefix('.')).unwrap_or(p);
        // rfd always prefixes `*.`, so a bare name pattern such as `keys*`
        // cannot be expressed. Dropping it leaves the dialog unfiltered, which
        // is better than a `*.keys*` filter that matches nothing.
        if p.contains('*') || p.contains('?') || p.contains('.') {
            continue;
        }
        exts.push(p.to_string());
    }
    if exts.is_empty() {
        exts.push("*".to_string());
    }
    exts
}

/// Apply a `FieldKind::File` / `FieldKind::Save` spec to a native dialog.
///
/// The specs are written the way a Windows filter string reads - `*.rif;*.RIF`,
/// `*.*` - but rfd takes bare extensions and builds the `*.x;*.y` string itself.
/// A spec handed over untouched would become `*.*.rif` and match nothing. That
/// is why every Browse used to open unfiltered: the filters were declared on the
/// tool and never passed to the dialog, so a `.rif` was buried among every other
/// file, and a Save dialog never appended the extension the tool wanted.
fn with_filters(
    mut dlg: rfd::FileDialog,
    spec: &[(&'static str, &'static str)],
) -> rfd::FileDialog {
    let mut rows: Vec<(&'static str, Vec<String>)> = spec
        .iter()
        .map(|(name, pattern)| (*name, filter_exts(pattern)))
        .collect();

    // A stable sort on "is this the catch-all" keeps the declared order among
    // the real filters and only pushes `All files` to the bottom, where Windows
    // users expect it - and where a Save dialog stops taking its default
    // extension from it.
    rows.sort_by_key(|(_, exts)| exts.first().map(|e| e == "*").unwrap_or(true));
    if !rows.iter().any(|(_, exts)| exts.iter().any(|e| e == "*")) {
        rows.push(("All files", vec!["*".to_string()]));
    }

    for (name, exts) in rows {
        dlg = dlg.add_filter(name, &exts);
    }
    dlg
}

/// One tool input, drawn as a labelled row with the browse / combo affordance
/// its `FieldKind` calls for.
/// The label column, in points. Wide enough for "Output folder:" without
/// pushing the entry boxes off a narrow window, fixed so every row on a page
/// lines its entry up with the one above it. Before this each label set its own
/// width, so a form read as a staircase.
const FIELD_LABEL_W: f32 = 148.0;

/// One input row: label in a fixed column, entry filling the rest, secondary
/// pickers trailing it. The picker buttons are drawn bare (no frame) so they
/// read as part of the entry rather than competing with Run.
fn show_field_row(ui: &mut egui::Ui, fdef: &FieldDef, fval: &mut FieldValue, label_w: f32) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        // Right-aligned inside its column, the way the transcribed panels draw
        // their captions: the entry boxes line up and the labels line up on the
        // colon, so the form reads as a table instead of a ragged staircase.
        ui.allocate_ui_with_layout(
            egui::vec2(label_w, 22.0),
            egui::Layout::right_to_left(egui::Align::Center),
            |ui| {
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(fdef.label)
                            .color(egui::Color32::from_rgb(148, 163, 184))
                            .size(12.0),
                    )
                    .truncate(),
                )
                .on_hover_text(fdef.label);
            },
        );
        // `rest` is measured after the label consumes its column, so the entry
        // box ends where the page ends instead of at an arbitrary 400 px.
        let rest = (ui.available_width() - 8.0).max(120.0);


        match fval {
            FieldValue::Text(s) => {
                // A combo is a selector, not an entry box: the value lives in
                // the drop-down only, so it is not printed twice.
                if let FieldKind::Combo(opts) = &fdef.kind {
                    if s.is_empty() {
                        if let Some(first) = opts.first() {
                            *s = first.to_string();
                        }
                    }
                    egui::ComboBox::from_id_salt(fdef.label)
                        .width(rest.min(260.0))
                        .selected_text(s.as_str())
                        .show_ui(ui, |ui| {
                            for opt in *opts {
                                ui.selectable_value(s, opt.to_string(), *opt);
                            }
                        });
                    return;
                }

                let folder_too = fdef.label.to_ascii_lowercase().contains("folder");
                let pickers: f32 = match &fdef.kind {
                    FieldKind::File(_) | FieldKind::Save(_) => {
                        if folder_too { 118.0 } else { 62.0 }
                    }
                    FieldKind::Dir => 62.0,
                    _ => 0.0,
                };

                egui::Frame::NONE
                    .fill(card())
                    .stroke(egui::Stroke::new(1.0, border_light()))
                    .corner_radius(egui::CornerRadius::same(4))
                    .inner_margin(egui::Margin::symmetric(6, 3))
                    .show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::singleline(s)
                                .frame(false)
                                .desired_width((rest - pickers - 14.0).max(70.0))
                                .text_color(egui::Color32::WHITE),
                        );
                    });

                match &fdef.kind {
                    FieldKind::File(spec) => {
                        if ghost_button(ui, "Browse").clicked() {
                            let dlg = with_filters(rfd::FileDialog::new(), spec);
                            if let Some(path) = dlg.pick_file() {
                                *s = path.to_string_lossy().to_string();
                            }
                        }
                        // A few File fields also take a folder - "RAP file (or a
                        // folder of them)". The dispatcher handles both, so the
                        // label decides whether the folder picker is offered.
                        if folder_too && ghost_button(ui, "Folder").clicked() {
                            if let Some(path) = rfd::FileDialog::new().pick_folder() {
                                *s = path.to_string_lossy().to_string();
                            }
                        }
                    }
                    FieldKind::Save(spec) => {
                        if ghost_button(ui, "Save to...").clicked() {
                            let dlg = with_filters(rfd::FileDialog::new(), spec);
                            if let Some(path) = dlg.save_file() {
                                // The dialog takes its default extension from the
                                // first filter, but the reader can pick `All files`
                                // or type a name with none. The tool then writes a
                                // file whose name the next step cannot match, so
                                // the extension is enforced here as well.
                                let path = match spec.first().map(|(_, p)| filter_exts(p)) {
                                    Some(exts) => match exts.first() {
                                        Some(e) if e != "*" => panels::ensure_ext(path, e),
                                        _ => path,
                                    },
                                    None => path,
                                };
                                *s = path.to_string_lossy().to_string();
                            }
                        }
                    }
                    FieldKind::Dir => {
                        if ghost_button(ui, "Browse").clicked() {
                            if let Some(path) = rfd::FileDialog::new().pick_folder() {
                                *s = path.to_string_lossy().to_string();
                            }
                        }
                    }
                    _ => {}
                }
            }
            FieldValue::Bool(b) => {
                ui.checkbox(b, "");
            }
        }
    });
    ui.add_space(3.0);
}

/// A button with no fill and no outline, dim by default and brightening under
/// the pointer. Used for the pickers that trail an entry box: "Browse" belongs
/// to the field, and a framed button next to a framed entry read as two things
/// of equal weight.
fn ghost_button(ui: &mut egui::Ui, text: &str) -> egui::Response {
    let dim = egui::Color32::from_rgb(100, 116, 139);
    ui.add(
        egui::Button::new(egui::RichText::new(text).color(dim).size(12.0))
            .fill(egui::Color32::TRANSPARENT)
            .stroke(egui::Stroke::new(1.0, border_light()))
            .corner_radius(4)
            .min_size(egui::vec2(0.0, 22.0)),
    )
}

fn show_fields(ui: &mut egui::Ui, fields: &mut Vec<(FieldDef, FieldValue)>) {
    let label_w = label_column_width(ui, fields);
    for (fdef, fval) in fields.iter_mut() {
        show_field_row(ui, fdef, fval, label_w);
    }
}

/// Firmware Downloader form: the MD5 box is auto-filled with the selected
/// firmware's pinned hash, turns green when the text matches it and red when
/// it does not. Other rows are the normal field rows.
fn firmware_fields_ui(ui: &mut egui::Ui, runner: &mut ToolRunner) {
    let text_of = |fields: &Vec<(FieldDef, FieldValue)>, label: &str| -> String {
        fields
            .iter()
            .find(|(d, _)| d.label == label)
            .and_then(|(_, v)| match v {
                FieldValue::Text(t) => Some(t.trim().to_string()),
                _ => None,
            })
            .unwrap_or_default()
    };
    let md5_label = "MD5 to check (paste, auto-verified)";
    let selected = text_of(&runner.fields, "Firmware");
    let expected = extras::firmware_md5_for(&selected).unwrap_or("").to_string();
    let need_fill = runner.fw_last != selected || text_of(&runner.fields, md5_label).is_empty();
    if runner.fw_last != selected {
        runner.fw_last = selected.clone();
    }
    if need_fill && !expected.is_empty() {
        if let Some((_, FieldValue::Text(t))) = runner.fields.iter_mut().find(|(d, _)| d.label == md5_label) {
            *t = expected.clone();
        }
    }
    let label_w = label_column_width(ui, &runner.fields);
    let green = egui::Color32::from_rgb(34, 197, 94);
    let red = egui::Color32::from_rgb(239, 68, 68);
    for (fdef, fval) in runner.fields.iter_mut() {
        if fdef.label != md5_label {
            show_field_row(ui, fdef, fval, label_w);
            continue;
        }
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            ui.allocate_ui_with_layout(
                egui::vec2(label_w, 22.0),
                egui::Layout::right_to_left(egui::Align::Center),
                |ui| {
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(fdef.label)
                                .color(egui::Color32::from_rgb(148, 163, 184))
                                .size(12.0),
                        )
                        .truncate(),
                    )
                    .on_hover_text(fdef.label);
                },
            );
            let rest = (ui.available_width() - 8.0).max(120.0);
            if let FieldValue::Text(s) = fval {
                let t = s.trim().to_ascii_lowercase();
                let (fill, txt) = if t.is_empty() || expected.is_empty() {
                    (card(), egui::Color32::WHITE)
                } else if t == expected.to_ascii_lowercase() {
                    (
                        mix_rgb(green, card(), 0.30),
                        egui::Color32::from_rgb(220, 252, 231),
                    )
                } else {
                    (
                        mix_rgb(red, card(), 0.32),
                        egui::Color32::from_rgb(254, 226, 226),
                    )
                };
                egui::Frame::NONE
                    .fill(fill)
                    .stroke(egui::Stroke::new(1.0, border_light()))
                    .corner_radius(egui::CornerRadius::same(4))
                    .inner_margin(egui::Margin::symmetric(6, 3))
                    .show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::singleline(s)
                                .frame(false)
                                .desired_width((rest - 14.0).max(70.0))
                                .text_color(txt),
                        );
                    });
            }
        });
        ui.add_space(3.0);
    }
}

/// Widest label on a page, clamped.
///
/// The column has to be one number per page or the rows stop lining up on the
/// colon, but a fixed 148 px clipped `Output RAP (blank = beside the RIF):` to
/// `Output RAP (blank = besi...` and left the tooltip doing the job of the
/// label. Measured once, from the text as it will actually be laid out, and
/// capped so one long label does not push every entry box off the page.
fn label_column_width(ui: &egui::Ui, fields: &[(FieldDef, FieldValue)]) -> f32 {
    let mut w = FIELD_LABEL_W;
    for (f, _) in fields {
        let text_w = ui.fonts(|fo| {
            fo.layout_no_wrap(
                f.label.to_owned(),
                egui::FontId::proportional(12.0),
                egui::Color32::WHITE,
            )
            .size()
            .x
        });
        w = w.max(text_w + 8.0);
    }
    // Cap is a share of the row, not a fixed strip: the two save-data pages
    // carry a 67-character label ("Secure file IDs (NAME=HEX;...") that clipped
    // even at 236 px, and a clipped label is a broken label. Half the row is
    // the ceiling so the entry box keeps its own half.
    let ceiling = (ui.available_width() * 0.5).clamp(FIELD_LABEL_W, 380.0);
    w.clamp(FIELD_LABEL_W, ceiling)
}

/// The two Eboot signers write a SELF; the decrypter writes an ELF. The output
/// name has to follow the direction, so the direction is a parameter rather
/// than something read off a mode combo that no longer exists. Leaving a
/// decrypted ELF called EBOOT.BIN is the single most confusing thing these
/// dialogs can do - the file is right, the name lies about it.
///
/// Every Eboot form puts the input at index 0 and the output at index 1.
fn auto_fill_eboot_output(fields: &mut [(FieldDef, FieldValue)], auto_out: &mut String,
                          decrypting: bool) {
    if fields.len() < 2 {
        return;
    }
    let input = match &fields[0].1 {
        FieldValue::Text(s) => s.trim().to_string(),
        _ => return,
    };
    // Upper case to match the naming the original tools use (EBOOT.BIN /
    // EBOOT.ELF); comparisons below are case-folded.
    let ext = if decrypting { "ELF" } else { "BIN" };

    // Nothing picked yet - leave the box alone rather than inventing a path.
    if input.is_empty() {
        return;
    }

    let cur = match &fields[1].1 {
        FieldValue::Text(s) => s.trim().to_string(),
        _ => return,
    };

    // Empty, or still holding what we wrote last frame: derive it again so the
    // path follows the input when the input changes.
    if cur.is_empty() || cur == *auto_out {
        let in_path = std::path::Path::new(&input);
        let dir = in_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        // EBOOT.BIN and EBOOT.ELF both yield EBOOT - the stem survives the
        // round trip, only the extension flips.
        let stem = in_path
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "EBOOT".to_string());
        let derived = dir.join(format!("{}.{}", stem, ext)).to_string_lossy().to_string();
        if derived != cur {
            fields[1].1 = FieldValue::Text(derived.clone());
        }
        *auto_out = derived;
        return;
    }

    // The user typed or browsed a path. Keep its name; correct only an
    // extension that contradicts the direction, since a decrypted ELF cannot be
    // a .BIN and an encrypted SELF cannot be an .ELF.
    let p = std::path::Path::new(&cur);
    let cur_ext = p
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let mismatched = if decrypting {
        matches!(cur_ext.as_str(), "bin" | "self" | "sprx" | "pkg")
    } else {
        matches!(cur_ext.as_str(), "elf" | "elf64")
    };
    if mismatched {
        fields[1].1 = FieldValue::Text(p.with_extension(ext).to_string_lossy().to_string());
    }
    *auto_out = String::new();
}

/// The path a decryption writes to: an ELF, whatever the box said. A decrypted
/// file called EBOOT.BIN reads as still-encrypted to every later tool, so the
/// extension is corrected at the point of action as well as in the form - a path
/// can arrive from the CLI, where no form ran.
fn decrypted_output_path(output: &str) -> std::path::PathBuf {
    let p = std::path::Path::new(output);
    let ext = p
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if matches!(ext.as_str(), "" | "bin" | "self" | "sprx" | "pkg") {
        p.with_extension("ELF")
    } else {
        p.to_path_buf()
    }
}

#[cfg(test)]
mod eboot_output_tests {
    use super::*;

    #[test]
    fn a_decryption_always_names_its_output_an_elf() {
        assert_eq!(
            decrypted_output_path(r"D:\modloader\New folder\EBOOT.BIN"),
            std::path::PathBuf::from(r"D:\modloader\New folder\EBOOT.ELF")
        );
        assert_eq!(
            decrypted_output_path(r"D:\x\EBOOT.bin"),
            std::path::PathBuf::from(r"D:\x\EBOOT.ELF")
        );
        assert_eq!(
            decrypted_output_path(r"D:\x\EBOOT.SELF"),
            std::path::PathBuf::from(r"D:\x\EBOOT.ELF")
        );
        // A name with no extension is a name the tool would otherwise write
        // verbatim, which is the same bug wearing a different hat.
        assert_eq!(
            decrypted_output_path(r"D:\x\EBOOT"),
            std::path::PathBuf::from(r"D:\x\EBOOT.ELF")
        );
        // An ELF already named as one keeps its exact spelling.
        assert_eq!(
            decrypted_output_path(r"D:\x\EBOOT.ELF"),
            std::path::PathBuf::from(r"D:\x\EBOOT.ELF")
        );
    }

    /// The reported bug: the decrypter's output row showed - and wrote -
    /// EBOOT.BIN. The derived name lived only in the runner field while the
    /// panel repainted its own empty box, and the run read the panel value.
    #[test]
    fn the_derived_output_reaches_the_panel_box() {
        let tool = all_tools()
            .into_iter()
            .find(|t| t.name == "Eboot Decrypter")
            .expect("decrypter is in the catalogue");
        let mut runner = ToolRunner::new(&tool);
        if let FieldValue::Text(s) = &mut runner.fields[0].1 {
            *s = r"D:\modloader\New folder\1HGCAT\USRDIR\EBOOT.BIN".to_string();
        }
        auto_fill_eboot_output(&mut runner.fields, &mut runner.auto_out, true);
        sync_output_to_panel(&mut runner, "Output file");
        let shown = runner
            .panel
            .as_ref()
            .map(|st| st.text_of("e1").to_string())
            .unwrap_or_default();
        assert!(
            shown.to_ascii_lowercase().ends_with(".elf"),
            "panel shows {shown:?}"
        );
        assert!(
            !shown.to_ascii_lowercase().ends_with(".bin"),
            "panel still shows the encrypted name: {shown:?}"
        );
    }

    fn fields(input: &str, output: &str) -> Vec<(FieldDef, FieldValue)> {
        let def = |l: &'static str, k: FieldKind| FieldDef { label: l, kind: k };
        vec![
            (def("Input file", FieldKind::File(&[])), FieldValue::Text(input.to_string())),
            (def("Output file", FieldKind::Save(&[])), FieldValue::Text(output.to_string())),
            (def("Content ID (blank = default)", FieldKind::Entry), FieldValue::Text(String::new())),
        ]
    }

    fn out(f: &[(FieldDef, FieldValue)]) -> String {
        match f.get(1).map(|x| &x.1) { Some(FieldValue::Text(s)) => s.clone(), _ => String::new() }
    }

    #[test]
    fn empty_output_derives_from_input_and_direction() {
        let mut auto = String::new();
        let mut f = fields(r"D:\modloader\x\USRDIR\EBOOT.BIN", "");
        auto_fill_eboot_output(&mut f, &mut auto, true);
        assert_eq!(out(&f), r"D:\modloader\x\USRDIR\EBOOT.ELF");

        let mut f = fields(r"D:\modloader\x\EBOOT.ELF", "");
        auto_fill_eboot_output(&mut f, &mut auto, false);
        assert_eq!(out(&f), r"D:\modloader\x\EBOOT.BIN");
    }

    #[test]
    fn decrypt_corrects_a_bin_output_name() {
        // The exact case from the report: decrypting, output left as .BIN.
        let mut auto = String::new();
        let mut f = fields(r"D:\modloader\x\USRDIR\EBOOT.BIN",
                           r"D:\modloader\New folder\EBOOT.BIN");
        auto_fill_eboot_output(&mut f, &mut auto, true);
        assert_eq!(out(&f), r"D:\modloader\New folder\EBOOT.ELF");
    }

    #[test]
    fn a_custom_stem_is_kept_and_only_the_extension_flips() {
        let mut auto = String::new();
        let mut f = fields(r"D:\x\EBOOT.BIN", r"D:\out\cod_mw_dec.bin");
        auto_fill_eboot_output(&mut f, &mut auto, true);
        assert_eq!(out(&f), r"D:\out\cod_mw_dec.ELF");
    }

    #[test]
    fn a_matching_extension_is_left_untouched() {
        let mut auto = String::new();
        let mut f = fields(r"D:\x\EBOOT.BIN", r"D:\out\mine.ELF");
        auto_fill_eboot_output(&mut f, &mut auto, true);
        assert_eq!(out(&f), r"D:\out\mine.ELF");
    }

    #[test]
    fn no_input_leaves_the_box_alone() {
        let mut auto = String::new();
        let mut f = fields("", "");
        auto_fill_eboot_output(&mut f, &mut auto, true);
        assert_eq!(out(&f), "");
    }

    #[test]
    fn a_picked_input_updates_an_auto_filled_output() {
        let mut auto = String::new();
        let mut f = fields(r"D:\a\EBOOT.BIN", "");
        auto_fill_eboot_output(&mut f, &mut auto, true);
        assert_eq!(out(&f), r"D:\a\EBOOT.ELF");
        // Same stem, new folder: the auto value follows the input.
        f[0].1 = FieldValue::Text(r"D:\b\EBOOT.BIN".to_string());
        auto_fill_eboot_output(&mut f, &mut auto, true);
        assert_eq!(out(&f), r"D:\b\EBOOT.ELF");
    }

    /// The signers and the decrypter are three tools with the same two-box
    /// shape, so a missing or reordered box would make one of them write the
    /// ELF where the SELF goes. Pin the contract the fill function relies on.
    #[test]
    fn every_eboot_form_puts_the_input_before_the_output() {
        for name in ["Eboot Resigner", "Eboot Firmware Resigner", "Eboot Decrypter"] {
            let tool = all_tools()
                .into_iter()
                .find(|t| t.name == name)
                .unwrap_or_else(|| panic!("{name} is missing from the wall"));
            assert_eq!(tool.fields.first().map(|f| f.label), Some("Input file"), "{name}");
            assert_eq!(tool.fields.get(1).map(|f| f.label), Some("Output file"), "{name}");
            assert!(
                !tool.fields.iter().any(|f| f.label == "Mode"),
                "{name} still carries a mode combo - decrypting is a page, not a mode"
            );
        }
    }

    /// Decrypting used to be a mode inside the resigner. It is now its own
    /// category in the same sidebar group, so it has to be reachable there.
    #[test]
    fn the_decrypter_is_its_own_page_under_eboot_tools() {
        let cat_of = |want: &str| -> Option<&'static str> {
            all_tools().into_iter().find(|t| t.name == want).map(|t| t.category)
        };
        assert_eq!(cat_of("Eboot Decrypter"), Some("Eboot Decrypter"));
        assert_eq!(cat_of("Eboot Resigner"), Some("Eboot Resigner"));
        assert_eq!(cat_of("Eboot Firmware Resigner"), Some("Eboot Resigner"));
        assert_ne!(
            cat_of("Eboot Decrypter"),
            cat_of("Eboot Resigner"),
            "the decrypter needs its own row, not a card on the resigner page"
        );
    }
}

/// `id -> field name` for every text-carrying control a panel is bound to.
/// Used to caption generated controls whose VB label had no window handle.
fn caption_map(tool: &str) -> std::collections::HashMap<&'static str, &'static str> {
    panel_bindings(tool)
        .iter()
        .filter_map(|b| match b {
            PanelBind::Text { field, id } => Some((*id, *field)),
            _ => None,
        })
        .collect()
}

/// How one transcribed panel control feeds one `ToolDef` field.
enum PanelBind {
    /// The control's text is the field's value.
    Text { field: &'static str, id: &'static str },
    /// The control is a tick box; the field wants a word.
    Toggle {
        field: &'static str,
        id: &'static str,
        on: &'static str,
        off: &'static str,
    },
    /// The control is one member of a radio set; picking it means this value.
    /// Radios are only observed, never driven, so an unselected set leaves the
    /// field at whatever the runner (or the user) already put there.
    Radio {
        field: &'static str,
        id: &'static str,
        value: &'static str,
    },
    /// A panel button that names its own action - the four "LIBERATE GAME AS"
    /// buttons are the mode selector, so pressing one writes its value into
    /// the mode field before the tool runs.
    Press {
        field: &'static str,
        label: &'static str,
        value: &'static str,
    },
}

/// Explicit panel-to-field wiring, for the tools whose original control is
/// captioned closely enough to name one of the tool's inputs. The ids are the
/// original form's control indices from the original control capture; they
/// only move if the generator is run against a different capture.
///
/// Anything not named here is drawn as a normal field under the panel, so a
/// tool is never left with an unreachable input. There is no positional
/// fallback on purpose: matching by control count only worked for four tools
/// and silently fed the wrong value into the rest.
fn panel_bindings(tool: &str) -> &'static [PanelBind] {
    use PanelBind::{Press, Radio, Text, Toggle};
    match tool {
        "PS3 Liberator" => &[
            Text { field: "PSN Game Package File (*.pkg):", id: "e15" },
            Text { field: "PSN Game Folder:", id: "e18" },
            Text { field: "PSN Game(s) Unlock-Package Directory:", id: "e24" },
            Text { field: "PSN Game(s) Patch(es) Directory:", id: "e28" },
            Text { field: "PSN Game(s) DLC(s) Directory:", id: "e32" },
            Text { field: "RIFs and RAPs Directory:", id: "e36" },
            Text { field: "OUPUT Directory:", id: "e39" },
            Text { field: "Content ID (optional):", id: "e_cid" },
            Press { field: "Liberate as:", label: "GAME FOLDER", value: "GAME FOLDER" },
            Press { field: "Liberate as:", label: "PKG", value: "PKG" },
            Press { field: "Liberate as:", label: "ISO", value: "ISO" },
            Press { field: "Liberate as:", label: "DISC FOLDER", value: "DISC FOLDER" },
            Toggle { field: "Passthrough Mode", id: "c46", on: "on", off: "off" },
            Radio { field: "Resign to:", id: "r48", value: "3.55" },
            Radio { field: "Resign to:", id: "r49", value: "4.21" },
            Press { field: "Extra action:", label: "Update Database", value: "update_db" },
            Press { field: "Extra action:", label: "Import Klic.log", value: "klic_import" },
            Press { field: "Extra action:", label: "Make PKG Install Disc", value: "install_disc" },
            Press { field: "Extra action:", label: "Convert *.rif to *.rap", value: "rif2rap" },
            Press { field: "Extra action:", label: "Create PS2 Placeholder RAP", value: "ps2_rap" },
            Press { field: "Extra action:", label: "PS1", value: "liberate_ps1" },
            Press { field: "Extra action:", label: "PS2", value: "liberate_ps2" },
            Press { field: "Extra action:", label: "MINI", value: "liberate_mini" },
            Press { field: "Extra action:", label: "DLC", value: "liberate_dlc" },
            Press { field: "Extra action:", label: "THEME", value: "liberate_theme" },
            Press { field: "Extra action:", label: "AVATAR", value: "liberate_avatar" },
        ],
        "Eboot Info" => &[
            Text { field: "EBOOT / SELF / ELF", id: "e0" },
        ],
        "Eboot Resigner" => &[
            Text { field: "Input file", id: "e0" },
            Text { field: "Output file", id: "e1" },
            Text { field: "Content ID (blank = default)", id: "e2" },
        ],
        "Eboot Decrypter" => &[
            Text { field: "Input file", id: "e0" },
            Text { field: "Output file", id: "e1" },
        ],
        "Eboot Firmware Resigner" => &[
            Text { field: "Target firmware (e.g. 4.81, blank = default)", id: "m1" },
            Text { field: "Input file", id: "e1" },
            Text { field: "Output file", id: "e2" },
            Text { field: "Content ID (blank = default)", id: "e3" },
        ],
        "Eboot String Patcher" => &[
            Text { field: "Input ELF", id: "e0" },
            Text { field: "Output ELF", id: "e1" },
            Text { field: "Find text", id: "e2" },
            Text { field: "Replace text", id: "e3" },
        ],
        "Game Settings" => &[
            Text { field: "Games folder", id: "e6" },
            Toggle { field: "Direct Boot", id: "c15", on: "on", off: "off" },
            Toggle { field: "BD Mirror", id: "c14", on: "on", off: "off" },
            Toggle { field: "USB Patch", id: "c13", on: "on", off: "off" },
            Toggle { field: "Favorite", id: "c12", on: "on", off: "off" },
            Toggle { field: "Ext. Game Data", id: "c11", on: "on", off: "off" },
            Toggle { field: "Is PS3", id: "c10", on: "on", off: "off" },
            Toggle { field: "Is Locked", id: "c9", on: "on", off: "off" },
            Toggle { field: "Is Protected", id: "c8", on: "on", off: "off" },
        ],
        "lastGAME Customizer" => &[
            Text { field: "lastGAME folder (template)", id: "x_tmpl" },
            Text { field: "Path of SELF to run", id: "e20" },
            Text { field: "Path of game folder", id: "e18" },
            Text { field: "Title ID (9 chars)", id: "e24" },
            Text { field: "Package Title ID (9 chars)", id: "e0" },
            Text { field: "Title / Description", id: "e23" },
            Text { field: "Item Type", id: "m22" },
            Text { field: "Launch from Device", id: "m21" },
            Text { field: "BD Mirror Mode", id: "m1" },
            Text { field: "Path for ICON0.PNG", id: "e16" },
            Text { field: "Path for PIC1.PNG", id: "e7" },
            Text { field: "Output PKG (blank = folder only)", id: "x_pkg" },
            Toggle { field: "Add Mode (write PS3GAME.INI)", id: "c_add", on: "on", off: "off" },
        ],
        "File Splitter" => &[
            Text { field: "Input file", id: "e7" },
            Text { field: "Output dir", id: "e5" },
            Text { field: "Part size MB", id: "m2" },
        ],
        "PKG ContentID" => &[
            Text { field: "PKG file", id: "e5" },
            Text { field: "New ID (blank=read)", id: "e2" },
        ],
        "PSISO Tool" => &[
            Text { field: "Game folder", id: "e2" },
            Text { field: "Output ISO (blank = folder name)", id: "x_out" },
            Text { field: "Volume label (blank = PS3VOLUME)", id: "x_vol" },
        ],
        "genPS3ISO GUI" => &[
            Text { field: "Game folder", id: "e5" },
            Text { field: "Output ISO (blank = folder name)", id: "e3" },
            Text { field: "Volume label (blank = PS3VOLUME)", id: "x_vol" },
        ],
        "Disc SFB Editor" => &[
            Text { field: "PS3_DISC.SFB", id: "e1" },
            Text { field: "Title ID (e.g. BLUS30001; blank/- keeps)", id: "e4" },
            Text { field: "Hybrid flags (e.g. gu; blank/- keeps)", id: "x_hyb" },
            Text { field: "Version (e.g. 01.00; blank/- keeps)", id: "x_ver" },
        ],
        "Get Symbols" => &[Text { field: "ELF/SELF file", id: "e13" }],
        "ISO Inspector" => &[Text { field: "ISO file", id: "e_iso" }],
        "EDAT NPD Inspector" => &[Text { field: "EDAT/SDAT file", id: "e_edat" }],
        "PBP Packer" => &[
            Text { field: "Section folder", id: "e_pbpd" },
            Text { field: "Output PBP", id: "e_pbpo" },
            Text { field: "Version (blank = 1.0)", id: "e_pbpv" },
        ],
        "Games Database" => &[Text { field: "Search (title or ID)", id: "e8" }],
        "Game Integrity" => &[Text { field: "Game folder", id: "e5" }],
        "FTP Client" => &[
            Text { field: "PS3 IP", id: "e11" },
            Text { field: "Port", id: "m12" },
            Text { field: "Operation", id: "x_op" },
            Text { field: "Remote path", id: "e13" },
            Text { field: "Local path", id: "e20" },
        ],
        "FTP Data Sync" => &[
            Text { field: "PS3 IP", id: "e9" },
            Text { field: "Port", id: "x_port" },
            Text { field: "Local folder", id: "e12" },
            Text { field: "Remote path", id: "x_remote" },
        ],
        "NET Server" => &[
            Text { field: "Root directory", id: "e8" },
            Text { field: "Port", id: "e19" },
        ],
        "Web Debugger" => &[
            Text { field: "PS3 IP", id: "e13" },
            Text { field: "Command path", id: "e11" },
        ],
        "Web Temp Monitor" => &[Text { field: "PS3 IP", id: "e2" }],
        "mmTM Theme Install" => &[
            Text { field: "Theme file/folder", id: "e1" },
            Text { field: "PS3 IP", id: "x_ip" },
        ],
        "Cover Uploader" => &[
            Text { field: "PS3 IP", id: "e6" },
            Text { field: "Cover image", id: "e4" },
            Text { field: "Title ID", id: "x_tid" },
        ],
        "Registry Editor" => &[Text { field: "Registry file", id: "e14" }],
        "Create PS3_EXTRA" => &[
            Text { field: "Output directory", id: "e6" },
            Text { field: "Title", id: "x_title" },
        ],
        "PS3 Package GUI" => &[
            Text { field: "PKG file", id: "e_pkg" },
            Text { field: "Output dir", id: "e_out" },
        ],
        "Get Console ID" => &[Text { field: "Flash dump file", id: "e_flash" }],
        "XMB XML Generator" => &[
            Text { field: "Title", id: "e_title" },
            Text { field: "Title ID", id: "e_tid" },
            Text { field: "Output file", id: "e_xml" },
        ],
        "BdEmu Partition Tool" => &[Text { field: "Partition file", id: "e_part" }],
        "PS3 HDD Browser" => &[Text { field: "HDD image file", id: "e_hdd" }],
        "RetroXMB Creator" => &[
            Text { field: "Game name", id: "x_name" },
            Text { field: "Title ID", id: "m14" },
            Text { field: "Platform", id: "x_plat" },
            Text { field: "Icon (ICON0.PNG)", id: "x_icon" },
            Text { field: "Output directory", id: "x_outdir" },
        ],
        "PS1 Mem Card Manager" => &[Text {
            field: "Memory card file",
            id: "e7",
        }],
        "mmRAS Client" => &[
            Text { field: "PS3 IP", id: "e3" },
            Text { field: "Port", id: "e6" },
            Text { field: "Command", id: "x_cmd" },
        ],
        "HDD Hex Viewer" => &[
            Text { field: "File", id: "x_file" },
            Text { field: "Offset (hex/dec)", id: "e6" },
            Text { field: "Length", id: "x_len" },
        ],
        "Bruteforce Save Data" => &[
            Text { field: "Save directory", id: "e0" },
            Press { field: "Mode", label: "Analyze", value: "Analyze" },
            Press { field: "Mode", label: "Re-sign", value: "Re-sign" },
            Press { field: "Mode", label: "Replace a file and re-sign", value: "Replace a file and re-sign" },
            Text { field: "Replacement file (blank = none)", id: "e1" },
            Text { field: "Name inside the save (blank = the file's own name)", id: "e2" },
            Text { field: "Secure file IDs (NAME=HEX;..., blank = PARAM.SFO and trophies only)", id: "e3" },
            Text { field: "Console ID hex (blank = keep the file's own)", id: "e4" },
        ],
        "BSD Patch Creator" => &[
            Text { field: "Original file", id: "e0" },
            Text { field: "Modified file", id: "e1" },
            Text { field: "Output patch", id: "e2" },
        ],
        "BSD Patch Apply" => &[
            Text { field: "Save file", id: "e0" },
            Text { field: "Patch file", id: "e1" },
            Text { field: "Output file (blank = overwrite the save file)", id: "e2" },
            Press { field: "Mode", label: "Apply", value: "Apply" },
            Press { field: "Mode", label: "Dry run", value: "Dry run" },
        ],
        "BSD Global Settings" => &[
            Text { field: "global.conf path", id: "e0" },
            Press { field: "Mode", label: "Show", value: "Show" },
            Press { field: "Mode", label: "Write defaults", value: "Write defaults" },
            Press { field: "Mode", label: "Set one value", value: "Set one value" },
            Text { field: "Key (blank = none)", id: "e1" },
            Text { field: "Value", id: "e2" },
        ],
        "BSD Games Database" => &[
            Text { field: "games.conf path", id: "e0" },
            Press { field: "Action", label: "List", value: "List" },
            Press { field: "Action", label: "Look up a title", value: "Look up a title" },
            Press { field: "Action", label: "Set secure file id", value: "Set secure file id" },
            Press { field: "Action", label: "Set a file's secure file id", value: "Set a file's secure file id" },
            Text { field: "Title ID (e.g. BLES00444)", id: "e1" },
            Text { field: "File inside the save (only for a per-file id)", id: "e2" },
            Text { field: "Secure file ID hex", id: "e3" },
        ],
        "BSD Unlock Save" => &[
            Text { field: "Save folder", id: "e0" },
            Press { field: "Action", label: "Report", value: "Report" },
            Press { field: "Action", label: "Clear ACCOUNT_ID", value: "Clear ACCOUNT_ID" },
            Press { field: "Action", label: "Set ACCOUNT_ID", value: "Set ACCOUNT_ID" },
            Press { field: "Action", label: "Set PARAMS (user id)", value: "Set PARAMS (user id)" },
            Press { field: "Action", label: "Clear PARAMS", value: "Clear PARAMS" },
            Text { field: "Value (set modes only)", id: "e1" },
            Text { field: "global.conf (blank = built-in defaults)", id: "e2" },
            Text { field: "secure_file_id overrides (NAME=hex, comma separated)", id: "e3" },
        ],
        "PARAM.PFD Resign" => &[
            Text { field: "Save directory", id: "e0" },
            Press { field: "Mode", label: "Check only", value: "Check only" },
            Press { field: "Mode", label: "Re-sign", value: "Re-sign" },
            Text { field: "Secure file IDs (NAME=HEX;..., blank = PARAM.SFO and trophies only)", id: "e1" },
            Text { field: "Console ID hex (blank = keep the file's own)", id: "e2" },
        ],
        "PS2 Classics Crypt" => &[
            Text { field: "Input file", id: "e42" },
            Text { field: "Output file", id: "e44" },
            Text { field: "Content ID (encrypt only)", id: "e40" },
            Text { field: "Klicensee (hex or .key file)", id: "e22" },
            Radio { field: "Mode", id: "r35", value: "Decrypt" },
            Radio { field: "Mode", id: "r36", value: "Encrypt" },
            Radio { field: "Target", id: "r27", value: "CEX" },
            Radio { field: "Target", id: "r28", value: "DEX" },
        ],
        _ => &[],
    }
}

/// Push one panel value into one field, refusing values the field cannot hold:
/// a combo whose options are the tool's vocabulary must stay inside that
/// vocabulary, so a near-miss caption is left alone rather than written into
/// the native call. Empty panel boxes never erase what was typed.
fn set_field_text(fdef: &FieldDef, fval: &mut FieldValue, value: &str) -> bool {
    let FieldValue::Text(s) = fval else {
        return false;
    };
    if value.is_empty() {
        return true;
    }
    match &fdef.kind {
        FieldKind::Combo(opts) => {
            let lower = value.to_ascii_lowercase();
            let hit = opts
                .iter()
                .find(|o| o.eq_ignore_ascii_case(value))
                .or_else(|| opts.iter().find(|o| o.to_ascii_lowercase().contains(&lower)));
            match hit {
                Some(o) => {
                    *s = (*o).to_string();
                    true
                }
                None => false,
            }
        }
        _ => {
            *s = value.to_string();
            true
        }
    }
}

/// Fill fields from the explicit table. Returns the indices it covered, so the
/// caller knows which inputs the panel already owns.
fn apply_panel_bindings(
    tool: &str,
    st: &panels::PanelState,
    fields: &mut [(FieldDef, FieldValue)],
) -> Vec<usize> {
    let mut covered = Vec::new();
    for b in panel_bindings(tool) {
        let (label, id) = match b {
            PanelBind::Text { field, id } => (*field, *id),
            PanelBind::Toggle { field, id, .. } => (*field, *id),
            PanelBind::Radio { field, id, .. } => (*field, *id),
            PanelBind::Press { field, .. } => (*field, ""),
        };
        let Some(ix) = fields.iter().position(|(d, _)| d.label == label) else {
            continue;
        };
        let ok = match b {
            PanelBind::Text { .. } => {
                let v = st.text_of(id).to_string();
                set_field_text(&fields[ix].0, &mut fields[ix].1, &v)
            }
            PanelBind::Toggle { on, off, .. } => match &mut fields[ix].1 {
                FieldValue::Text(s) => {
                    *s = if st.flag(id) { (*on).to_string() } else { (*off).to_string() };
                    true
                }
                FieldValue::Bool(v) => {
                    *v = st.flag(id);
                    true
                }
            },
            PanelBind::Radio { value, .. } => {
                // Only a picked radio speaks; the set starts with nothing
                // selected, which must not erase the runner's default. The
                // field still counts as reachable, so it is not drawn twice.
                if st.radio.values().any(|v| v == id) {
                    let _ = set_field_text(&fields[ix].0, &mut fields[ix].1, value);
                }
                true
            }
            PanelBind::Press { label: btn, value, .. } => {
                // The button is the control: pressing it is the selection.
                if st.pressed == Some(*btn) {
                    let _ = set_field_text(&fields[ix].0, &mut fields[ix].1, value);
                }
                true
            }
        };
        if ok && !covered.contains(&ix) {
            covered.push(ix);
        }
    }
    covered
}

// ── Eboot Editor: in-app hex editor ─────────────────────────────────
// A real editor, not a dump: open, scroll, click a byte, type a new value,
// goto an offset, save in place or save as. The state lives in a static
// because the tool window is rebuilt from ToolDef data every frame.

const HEX_ROW: usize = 16;

/// Widget id for the hex editor's Find box.
///
/// A focus request is a lookup by id at the end of the frame, so an id built
/// inline at the call site and again at the focus site is a request that lands
/// on nothing - the box never lights up and the shortcut reads as dead.
fn hex_find_id() -> egui::Id {
    egui::Id::new("hex_find_box")
}

/// The hex grid's keyboard focus target. Named in one place because three
/// separate paths reach for it: the cell click that claims focus, the Escape
/// that gives the box's focus back, and the keyboard handler that reads events.
fn hex_grid_id() -> egui::Id {
    egui::Id::new("hex_grid_keys")
}

/// Ctrl+F was pressed while the hex editor owned the window. The key event has
/// already been consumed by the router in `App::update`, which runs before any
/// panel is built; the editor picks the flag up on the same frame and moves the
/// caret into its own Find box.
static HEX_FOCUS_FIND: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Move keyboard focus into a text widget and select whatever is already in it,
/// so the next keystroke replaces the old query instead of appending to it.
///
/// `request_focus` alone puts the caret where it was left, which for a repeated
/// Ctrl+F means the reader has to hold Delete before typing again. Selecting the
/// range is what every other editor does on a repeat find-key press.
fn focus_and_select(ctx: &egui::Context, id: egui::Id, len_chars: usize) {
    ctx.memory_mut(|m| m.request_focus(id));
    if let Some(mut state) = egui::TextEdit::load_state(ctx, id) {
        state.cursor.set_char_range(Some(egui::text_selection::CCursorRange::two(
            egui::text::CCursor::new(0),
            egui::text::CCursor::new(len_chars),
        )));
        state.store(ctx, id);
    }
}

struct HexState {
    path: Option<PathBuf>,
    data: Vec<u8>,
    dirty: bool,
    cursor: usize,
    goto: String,
    byte_in: String,
    status: String,
    /// Glyph size for the dump. The grid is a monospace surface, so this is
    /// the one number that decides how much of the file fits on screen.
    zoom: f32,
    /// Find bar: query text, cached hit offsets (ascending), and the index of
    /// the hit the cursor is sitting on.
    search: String,
    hits: Vec<usize>,
    hit_i: usize,
    /// Length of the needle `hits` was found with, so the grid can tint every
    /// byte a match covers rather than just its first byte.
    hit_len: usize,
    /// The query `hits` was computed from, so the scan runs once per edit
    /// rather than once per frame.
    hits_for: String,
    /// Set when a jump lands, so the view scrolls to that row next frame.
    scroll_to_row: Option<usize>,
    /// Typed search and inspector settings. One endian and one target shared by
    /// both surfaces, so the byte the inspector calls a little-endian u32 is
    /// the byte stream Find will look for.
    target: crate::inspect::Target,
    endian: crate::inspect::Endian,
    ignore_case: bool,
    /// Inspector panel visibility - it costs width the grid wants, so the
    /// reader chooses.
    show_inspector: bool,
    /// Patch box: which row shape to write, and the text to encode into it.
    /// Kept separate from the find target so hunting a value and storing one
    /// are independent - you can search for a u32 and write a byte.
    patch_kind: crate::inspect::Kind,
    patch_val: String,
    /// Fill box: bytes repeated across a selection.
    fill_val: String,
    /// Which half of the next byte a keystroke replaces. Typing "4" then "5"
    /// over 7F must give 45, so the first digit keeps the low nibble and the
    /// second keeps the high one, and only the second advances the cursor.
    nib_hi: bool,
    /// Selection anchor. The cursor is the moving end, so a range is
    /// `min..=max` of the two; a plain click clears it.
    sel_anchor: Option<usize>,
    /// Height of one rendered grid row, measured from the rows themselves.
    /// The nominal `btn_h + item_spacing` is close but not exact - a button
    /// carries its own frame padding - and a pitch that is off by a fraction
    /// drifts by a row every few hundred rows, so a hit is found and then never
    /// drawn because the scroll lands short. Zero means "not measured yet".
    row_pitch: f32,
    /// Which column takes typed keys. The hex column reads them as nibbles, the
    /// text column writes them through as bytes; clicking a cell picks the mode
    /// that column wants, which is how every editor of this shape behaves.
    ascii_edit: bool,
    /// Undo and redo. Each entry stores only the bytes an edit replaced and the
    /// bytes it wrote, so a two megabyte buffer does not get snapshotted per
    /// keystroke.
    undo: Vec<HexEdit>,
    redo: Vec<HexEdit>,
}

/// One reversible change to the buffer. `off` is the first byte touched, `old`
/// is what was there, `new` is what replaced it - which covers overwrite
/// (`old.len() == new.len()`), insert (`old` empty) and delete (`new` empty)
/// with the same splice.
struct HexEdit {
    off: usize,
    old: Vec<u8>,
    new: Vec<u8>,
    cursor: usize,
}

/// A fresh editor state. `const fn` so the static is built from the same
/// definition the self-test and the unit tests use - one field list, no drift.
const fn hex_state_new() -> HexState {
    HexState {
        path: None,
        data: Vec::new(),
        dirty: false,
        cursor: 0,
        goto: String::new(),
        byte_in: String::new(),
        status: String::new(),
        zoom: 15.0,
        search: String::new(),
        hits: Vec::new(),
        hit_i: 0,
        hit_len: 0,
        hits_for: String::new(),
        scroll_to_row: None,
        target: crate::inspect::Target::Auto,
        endian: crate::inspect::Endian::Little,
        ignore_case: false,
        show_inspector: true,
        patch_kind: crate::inspect::Kind::Int(8),
        patch_val: String::new(),
        fill_val: String::new(),
        nib_hi: true,
        sel_anchor: None,
        row_pitch: 0.0,
        ascii_edit: false,
        undo: Vec::new(),
        redo: Vec::new(),
    }
}

static HEX_STATE: Mutex<HexState> = Mutex::new(hex_state_new());

/// Hits are capped so a one-byte query in a 2 MB file cannot eat the frame.
const HEX_HIT_CAP: usize = 100_000;

/// The options the Find box and the inspector both work from.
fn hex_opts(st: &HexState) -> crate::inspect::Options {
    crate::inspect::Options {
        target: st.target,
        endian: st.endian,
        ignore_case: st.ignore_case,
    }
}

// ── Editing ──
// Every mutation goes through one splice and one undo entry. Three shapes ride
// the same record: an overwrite replaces bytes with bytes, an insert replaces
// nothing with a byte, a delete replaces a byte with nothing. That keeps undo,
// redo and the dirty flag in one place instead of three.

/// Undo depth. A hex edit is a sequence of small corrections, so the stack
/// wants to be deep; each entry is only the bytes it touched.
const HEX_UNDO_CAP: usize = 512;

/// Record a change and apply it. Callers pass the range they are about to
/// replace so the old bytes are captured before they are gone.
/// Record a change and apply it. `take` is how many bytes the edit replaces,
/// which is what makes a delete expressible at all: removing bytes has no new
/// bytes to describe the range, so the range has to be named.
fn hex_splice(st: &mut HexState, off: usize, take: usize, new: Vec<u8>) -> Result<(), String> {
    let n = new.len();
    if off > st.data.len() || off + take > st.data.len() {
        return Err(format!(
            "0x{:X} with {} bytes would run past the end of the file",
            off, take
        ));
    }
    // Only an insertion may change the length, and only by one byte: a stray
    // overwrite that grew the buffer would shift every offset in an ELF
    // without the reader ever asking for it.
    if take == 0 && n > 1 {
        return Err("only a one-byte insert may add to the file".to_string());
    }
    let old = st.data[off..off + take].to_vec();

    // A run of single-byte overwrites at consecutive offsets is one gesture -
    // typing a string of hex digits should be one Ctrl+Z, not one per digit.
    // The run is allowed to be any length, so the test is that the last entry
    // is itself a pure overwrite ending exactly where this one starts.
    let join = matches!(st.undo.last(), Some(e)
        if e.old.len() == e.new.len()
            && e.off + e.new.len() == off
            && take == 1 && n == 1);
    if join {
        let e = st.undo.last_mut().unwrap();
        e.old.extend_from_slice(&old);
        e.new.extend_from_slice(&new);
    } else {
        if st.undo.len() >= HEX_UNDO_CAP {
            st.undo.remove(0);
        }
        st.undo.push(HexEdit { off, old, new: new.clone(), cursor: st.cursor });
    }
    // Any new edit invalidates the redo branch; keeping it would let redo
    // replay a future that no longer follows from the buffer.
    st.redo.clear();

    st.data.splice(off..off + take, new);
    st.dirty = true;
    Ok(())
}

/// Insert one byte. The only edit that grows the file, and it says so.
fn hex_insert_byte(st: &mut HexState, at: usize) -> Result<(), String> {
    hex_splice(st, at, 0, vec![0])
}

/// Undo or redo one recorded change. `forward` false reverses.
fn hex_replay(st: &mut HexState, forward: bool) {
    let entry = if forward { st.redo.pop() } else { st.undo.pop() };
    let Some(e) = entry else {
        st.status = if forward {
            "nothing to redo".to_string()
        } else {
            "nothing to undo".to_string()
        };
        return;
    };
    // Undo puts `old` back over `new`; redo puts `new` back over `old`. Both
    // are the same splice with the arguments swapped.
    let (from, to) = if forward { (e.old.len(), e.new.clone()) } else { (e.new.len(), e.old.clone()) };
    let end = (e.off + from).min(st.data.len());
    st.data.splice(e.off..end, to);
    st.cursor = e.cursor.min(st.data.len().saturating_sub(1));
    st.nib_hi = true;
    st.sel_anchor = None;
    st.dirty = true;
    if forward {
        st.undo.push(e);
    } else {
        st.redo.push(e);
    }
    st.byte_in = format!("{:02X}", st.data.get(st.cursor).copied().unwrap_or(0));
    st.status = format!(
        "{} at 0x{:X}",
        if forward { "redo" } else { "undo" },
        st.cursor
    );
}

/// The inclusive range under selection, ordered low to high.
fn hex_sel(st: &HexState) -> Option<(usize, usize)> {
    let a = st.sel_anchor?;
    if a == st.cursor {
        return None;
    }
    Some((a.min(st.cursor), a.max(st.cursor)))
}

/// Write one nibble at `at`, honouring the pending high/low half.
fn hex_type_nibble(st: &mut HexState, at: usize, d: u8) {
    if at >= st.data.len() {
        return;
    }
    let cur = st.data[at];
    let byte = if st.nib_hi {
        (cur & 0x0f) | (d << 4)
    } else {
        (cur & 0xf0) | d
    };
    let _ = hex_splice(st, at, 1, vec![byte]);
    if st.nib_hi {
        st.nib_hi = false;
    } else {
        st.nib_hi = true;
        if at + 1 < st.data.len() {
            st.cursor = at + 1;
        }
    }
    st.byte_in = format!("{:02X}", st.data.get(st.cursor).copied().unwrap_or(0));
}

/// True when byte `idx` sits inside any match. `hits` is ascending, so the
/// last start at or before `idx` decides: if it is within `len` bytes, the
/// byte is covered. O(log n) per byte, which keeps a 100k-hit scan cheap.
fn hex_hit_covers(hits: &[usize], len: usize, idx: usize) -> bool {
    if len == 0 || hits.is_empty() {
        return false;
    }
    let pos = hits.partition_point(|&h| h <= idx);
    if pos == 0 {
        return false;
    }
    idx - hits[pos - 1] < len
}

/// Write `text` into the buffer as bytes, starting at `at`. Returns the offset
/// the caret should sit on afterwards.
///
/// Only printable ASCII goes in. The text column renders a byte as `.` when it
/// is outside `0x20..0x7F`, so a character the column cannot show would be a
/// write with no visible result - refused here rather than silently dropped,
/// because "I typed and nothing happened" is worse than a status line saying so.
///
/// Length never changes: this is an overwrite starting at `at`, the same way a
/// text editor in overwrite mode behaves. Growing the file stays the job of the
/// Insert button, where the reader is explicitly asking for it. A reach that
/// runs off the end is cut short rather than refused, so typing near the last
/// byte still writes the bytes that fit.
fn hex_write_text(st: &mut HexState, at: usize, text: &str) -> Result<usize, String> {
    let bytes: Vec<u8> = text.bytes().filter(|b| (0x20..0x7f).contains(b)).collect();
    if bytes.is_empty() {
        return Err("the text column takes printable ASCII only".to_string());
    }
    let room = st.data.len().saturating_sub(at);
    if room == 0 {
        return Err(format!("nothing to write past the end of the file (at 0x{:X})", at));
    }
    let n = bytes.len().min(room);
    hex_splice(st, at, n, bytes[..n].to_vec())?;
    Ok(at + n)
}

/// Scroll top that puts `row` a little above the middle of the viewport.
///
/// `stride` is the full on-screen cost of one row *including* the inter-row
/// gap, because that is the unit the scroll area divides a scroll offset by.
/// Expressing this in a different unit from `show_rows` is the bug this
/// function exists to make impossible: the two numbers have to agree to the
/// pixel, or the error scales with the row index instead of staying put.
fn hex_scroll_offset(row: usize, stride: f32, total_rows: usize, gap: f32, view_h: f32) -> f32 {
    let total_h = (total_rows.max(1) as f32 * stride - gap).max(0.0);
    (row as f32 * stride - view_h * 0.4).clamp(0.0, (total_h - view_h).max(0.0))
}

/// Load a file into the editor before the first frame. Used by `--hex <path>`
/// so the tool can be launched pointed at an EBOOT.
fn hex_preload(path: &str) {
    let p = PathBuf::from(path);
    match std::fs::read(&p) {
        Ok(d) => {
            let n = d.len();
            let mut st = HEX_STATE.lock().unwrap();
            st.data = d;
            st.path = Some(p);
            st.dirty = false;
            st.cursor = 0;
            st.byte_in = String::new();
            st.hits.clear();
            st.hit_len = 0;
            st.hits_for.clear();
            st.hit_i = 0;
            st.scroll_to_row = None;
            st.status = format!("loaded {} bytes", n);
        }
        Err(e) => {
            eprintln!("--hex: cannot read {}: {}", p.display(), e);
        }
    }
}

/// Accepts `0x1F40`, `1F40` and `8000`; a bare all-digit string is decimal.
fn hex_parse_offset(s: &str) -> Option<usize> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        usize::from_str_radix(h, 16).ok()
    } else if t.chars().all(|c| c.is_ascii_digit()) {
        t.parse().ok()
    } else {
        usize::from_str_radix(t, 16).ok()
    }
}

fn hex_editor_ui(ui: &mut egui::Ui) {
    let mut st = HEX_STATE.lock().unwrap();
    let cyan = accent_text();
    let dim = egui::Color32::from_rgb(148, 163, 184);

    hex_seed_from_env(&mut st);

    hex_file_row(ui, &mut st);

    ui.add_space(4.0);

    hex_nav_row(ui, &mut st, cyan, dim);

    hex_find_row(ui, &mut st, cyan, dim);

    hex_edit_row(ui, &mut st, cyan, dim);

    hex_write_row(ui, &mut st, dim);

    let grid_id = hex_grid_id();
    hex_keyboard_events(ui, &mut st, grid_id);

    ui.add_space(6.0);

    if st.data.is_empty() {
        // Nothing loaded: the entire body of the page is empty. The drop target
        // goes in the middle of that space rather than a line of grey text at
        // the top, because the middle is where the eye lands and where the file
        // is about to be let go of.
        hex_drop_zone(ui, dim);
        return;
    }

    hex_grid_view(ui, &mut st, cyan, dim, grid_id);
}

fn hex_seed_from_env(st: &mut HexState) {
    // Screenshot harness: PS3FOCUSFIND stands in for a Ctrl+F press so the
    // focused Find box can be captured. Set every frame on purpose - the shot
    // is taken several frames in, and focus is a per-frame request.
    if std::env::var("PS3FOCUSFIND").is_ok() {
        HEX_FOCUS_FIND.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    // Screenshot harness: PS3ASCII puts the keyboard in text mode with the
    // cursor sitting inside the hit, so the tinted letter in the text column and
    // the Hex/Text segments can both be captured.
    if std::env::var("PS3ASCII").is_ok() {
        static ASCII_ONCE: std::sync::Once = std::sync::Once::new();
        ASCII_ONCE.call_once(|| {
            st.ascii_edit = true;
            let at = st.hits.first().copied().unwrap_or(0x10);
            st.cursor = at;
            st.sel_anchor = Some((at + 7).min(st.data.len().saturating_sub(1)));
            st.scroll_to_row = Some(at / HEX_ROW);
        });
    }

    // Screenshot harness: PS3HEXQ seeds a query and runs Find once, so the
    // highlight and the jump can be captured rather than assumed.
    {
        static SEEDED: std::sync::Once = std::sync::Once::new();
        let mut fire = false;
        SEEDED.call_once(|| {
            if let Ok(q) = std::env::var("PS3HEXQ") {
                if !q.is_empty() {
                    st.search = q;
                    st.hits_for.clear();
                    fire = true;
                }
            }
        });
        if fire {
            match crate::inspect::needle(&st.search, hex_opts(&st)) {
                Ok(n) if !st.data.is_empty() => {
                    st.hits = crate::inspect::find_all(&st.data, &n.bytes, n.ignore_case, HEX_HIT_CAP);
                    st.hit_len = n.bytes.len();
                    st.hits_for = st.search.clone();
                    if let Some(&h) = st.hits.first() {
                        st.cursor = h;
                        st.byte_in = format!("{:02X}", st.data[h]);
                        st.scroll_to_row = Some(h / HEX_ROW);
                        // Plural matters here: "1 hits" reads like a bug even
                        // when the count is right.
                        st.status = format!(
                            "{} {} for {}",
                            st.hits.len(),
                            if st.hits.len() == 1 { "hit" } else { "hits" },
                            n.read_as
                        );
                        st.hit_i = 1 % st.hits.len().max(1);
                    } else {
                        st.status = format!("no match for {} as {}", st.search, n.read_as);
                    }
                }
                Ok(_) => {}
                Err(e) => st.status = e,
            }
        }
    }
}

fn hex_file_row(ui: &mut egui::Ui, mut st: &mut HexState) {
    // ── File row ──
    ui.horizontal(|ui| {
        if ui.button("Open...").clicked() {
            if let Some(p) = rfd::FileDialog::new()
                .add_filter("Eboot / SELF / ELF", &["bin", "self", "elf", "sprx", "pkg", "sfo"])
                .add_filter("All files", &["*"])
                .pick_file()
            {
                hex_load_into(&mut st, &p);
            }
        }

        let can_write = st.path.is_some();
        if ui.add_enabled(can_write, egui::Button::new("Save")).clicked() {
            if let Some(p) = st.path.clone() {
                match std::fs::write(&p, &st.data) {
                    Ok(_) => {
                        st.dirty = false;
                        st.status = format!("saved {} bytes", st.data.len());
                    }
                    Err(e) => st.status = format!("save failed: {}", e),
                }
            }
        }
        if ui.add_enabled(!st.data.is_empty(), egui::Button::new("Save As...")).clicked() {
            if let Some(p) = rfd::FileDialog::new().save_file() {
                match std::fs::write(&p, &st.data) {
                    Ok(_) => {
                        st.path = Some(p);
                        st.dirty = false;
                        st.status = format!("saved {} bytes", st.data.len());
                    }
                    Err(e) => st.status = format!("save failed: {}", e),
                }
            }
        }
        if ui.add_enabled(st.path.is_some(), egui::Button::new("Revert")).clicked() {
            if let Some(p) = st.path.clone() {
                match std::fs::read(&p) {
                    Ok(d) => {
                        st.data = d;
                        st.dirty = false;
                        st.cursor = st.cursor.min(st.data.len().saturating_sub(1));
                        // Reverting throws away the edits, so the history that
                        // describes them goes with them.
                        st.undo.clear();
                        st.redo.clear();
                        st.sel_anchor = None;
                        st.status = "reverted".to_string();
                    }
                    Err(e) => st.status = format!("revert failed: {}", e),
                }
            }
        }

        ui.separator();
        let name = st
            .path
            .as_ref()
            .map(|p| p.file_name().unwrap_or_default().to_string_lossy().to_string())
            .unwrap_or_else(|| "(no file)".to_string());
        ui.label(egui::RichText::new(name).color(egui::Color32::WHITE).size(13.0));
        if st.dirty {
            ui.label(egui::RichText::new("*modified").color(egui::Color32::from_rgb(245, 158, 11)).size(12.0));
        }
    });
}

fn hex_nav_row(ui: &mut egui::Ui, mut st: &mut HexState, cyan: egui::Color32, dim: egui::Color32) {
    // ── Navigate / edit row ──
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new("Goto:").color(dim).size(12.0));
        let resp = ui.add(
            egui::TextEdit::singleline(&mut st.goto)
                .desired_width(90.0)
                .hint_text("0x0")
                .font(egui::TextStyle::Monospace),
        );
        let go = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if ui.button("Go").clicked() || go {
            if let Some(off) = hex_parse_offset(&st.goto) {
                if st.data.is_empty() {
                    st.status = "no file loaded".to_string();
                } else {
                    st.cursor = off.min(st.data.len() - 1);
                    st.byte_in = format!("{:02X}", st.data[st.cursor]);
                    st.scroll_to_row = Some(st.cursor / HEX_ROW);
                    st.status = format!("jumped to 0x{:X}", st.cursor);
                }
            } else {
                st.status = "goto: not a number".to_string();
            }
        }

        ui.separator();
        ui.label(egui::RichText::new("Offset:").color(dim).size(12.0));
        ui.label(
            egui::RichText::new(format!("0x{:X} ({})", st.cursor, st.cursor))
                .monospace()
                .size(12.0)
                .color(cyan),
        );

        ui.separator();
        ui.label(egui::RichText::new("Byte:").color(dim).size(12.0));
        let bresp = ui.add(
            egui::TextEdit::singleline(&mut st.byte_in)
                .desired_width(40.0)
                .char_limit(2)
                .font(egui::TextStyle::Monospace),
        );
        let bapply = bresp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if ui.button("Apply").clicked() || bapply {
            if st.data.is_empty() {
                st.status = "no file loaded".to_string();
            } else if let Ok(v) = u8::from_str_radix(st.byte_in.trim(), 16) {
                let at = st.cursor;
                // Same splice as the grid, so a byte typed here is undoable.
                if hex_splice(&mut st, at, 1, vec![v]).is_ok() {
                    st.status = format!("wrote {:02X} at 0x{:X}", v, at);
                }
                if at + 1 < st.data.len() {
                    st.cursor = at + 1;
                    st.byte_in = format!("{:02X}", st.data[st.cursor]);
                }
            } else {
                st.status = "byte: expected 1-2 hex digits".to_string();
            }
        }

        if ui.add_enabled(!st.data.is_empty(), egui::Button::new("<")).clicked() {
            st.cursor = st.cursor.saturating_sub(1);
            st.byte_in = format!("{:02X}", st.data[st.cursor]);
        }
        if ui.add_enabled(!st.data.is_empty(), egui::Button::new(">")).clicked() {
            if st.cursor + 1 < st.data.len() {
                st.cursor += 1;
                st.byte_in = format!("{:02X}", st.data[st.cursor]);
            }
        }

        ui.separator();
        if ui.small_button("-").on_hover_text("smaller text").clicked() {
            st.zoom = (st.zoom - 1.0).max(10.0);
        }
        ui.label(
            egui::RichText::new(format!("{:.0} pt", st.zoom))
                .monospace()
                .size(11.0)
                .color(dim),
        );
        if ui.small_button("+").on_hover_text("larger text").clicked() {
            st.zoom = (st.zoom + 1.0).min(28.0);
        }

        ui.separator();
        ui.label(
            egui::RichText::new(format!("{} bytes", st.data.len()))
                .monospace()
                .size(12.0)
                .color(dim),
        );

        ui.separator();
        let mut insp = st.show_inspector;
        if ui
            .checkbox(&mut insp, "Inspector")
            .on_hover_text("decode the bytes under the cursor")
            .changed()
        {
            st.show_inspector = insp;
        }
    });
}

fn hex_find_row(ui: &mut egui::Ui, st: &mut HexState, cyan: egui::Color32, dim: egui::Color32) {
    // ── Find row ──
    // One box, one target type. `Auto` keeps the shorthand: space-separated hex
    // tokens are bytes, anything else is text. Choosing Integer or Float makes
    // the box take a number instead, encoded in whichever byte order is set, so
    // a field can be hunted by its value rather than by its printed digits.
    //
    // Ctrl+F arrives as a flag rather than a key event: the router in
    // `App::update` consumed the key before the sidebar was built. Reading the
    // flag clears it, so the focus nudge fires once per press.
    let want_find = HEX_FOCUS_FIND.swap(false, std::sync::atomic::Ordering::SeqCst);
    // F3 / Shift+F3 are read before the click handlers so the two can share one
    // code path. Shift is checked first because `consume_key` ignores extra
    // Shift modifiers - the other way round, Shift+F3 would read as F3 and walk
    // forward when the reader asked for the match before this one.
    let f3_prev = ui.input_mut(|i| i.consume_key(egui::Modifiers::SHIFT, egui::Key::F3));
    let f3_next = ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::F3));
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new("Find:").color(dim).size(12.0));
        // Copy the target out before the editor borrows `st.search` mutably;
        // the hint text depends only on the target, not on the query.
        let tgt = st.target;
        let hint = match tgt {
            crate::inspect::Target::Auto => "text or 7F 45 4C 46",
            crate::inspect::Target::Text => "literal text",
            crate::inspect::Target::Bytes => "hex bytes",
            crate::inspect::Target::Int(_) => "42, -42 or 0x2A",
            _ => "a number, e.g. 1.5",
        };
        let resp = ui.add(
            egui::TextEdit::singleline(&mut st.search)
                .id(hex_find_id())
                .desired_width(230.0)
                .hint_text(hint)
                .font(egui::TextStyle::Monospace),
        );
        if want_find {
            // Select what is already typed, the way every editor does on a
            // repeat Ctrl+F: type over the old query instead of appending.
            focus_and_select(ui.ctx(), hex_find_id(), st.search.chars().count());
        }
        // Escape inside the box returns the keyboard to the grid, so the editor
        // stays usable without touching the mouse. Surrendering alone leaves
        // nothing focused, which would swallow typing until a cell was clicked.
        if resp.has_focus() && ui.input(|i| i.key_pressed(egui::Key::Escape)) {
            ui.memory_mut(|m| m.request_focus(hex_grid_id()));
        }
        let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));

        let mut retarget = false;
        egui::ComboBox::from_id_salt("hex_find_target")
            .selected_text(st.target.label())
            .width(112.0)
            .show_ui(ui, |ui| {
                for &t in crate::inspect::TARGETS {
                    if ui
                        .selectable_label(st.target == t, t.label())
                        .on_hover_text(target_hint(t))
                        .clicked()
                    {
                        st.target = t;
                        retarget = true;
                    }
                }
            });

        // Endian only means something for the numeric targets; keep it visible
        // but inert otherwise so the row does not reshuffle under the pointer.
        if st.target.width().is_some() {
            ui.separator();
            let mut le = st.endian == crate::inspect::Endian::Little;
            if ui.selectable_label(le, "LE").on_hover_text("little-endian").clicked() {
                le = !le;
            }
            let mut be = st.endian == crate::inspect::Endian::Big;
            if ui.selectable_label(be, "BE").on_hover_text("big-endian").clicked() {
                be = !be;
            }
            // Both labels are toggles into the same state; pick whichever was
            // clicked last, and default to the one already set if neither was.
            let next = match (le, be) {
                (false, true) => crate::inspect::Endian::Big,
                (true, false) => crate::inspect::Endian::Little,
                _ => st.endian.flipped(),
            };
            if next != st.endian {
                st.endian = next;
                retarget = true;
            }
        }

        let mut case_box = st.ignore_case;
        if ui
            .add_enabled(
                matches!(st.target, crate::inspect::Target::Auto | crate::inspect::Target::Text),
                egui::Checkbox::new(&mut case_box, "Aa"),
            )
            .on_hover_text("ignore case (ASCII only)")
            .changed()
        {
            st.ignore_case = case_box;
            retarget = true;
        }

        // Enter behaves like the Find button and *keeps* the caret in the box,
        // so a second Enter walks to the next hit. egui hands focus back on
        // Enter by itself; without this the box goes dark after the first press
        // and the reader has to click it again to refine the query.
        if enter {
            ui.memory_mut(|m| m.request_focus(hex_find_id()));
        }

        let mut go_next = false;
        if ui
            .button("Find")
            .on_hover_text("Ctrl+F focuses this box - Enter or F3 finds again")
            .clicked()
            || enter
        {
            go_next = true;
        }
        // With no scan yet, F3 means "run the search"; once there are hits it
        // means "next one". Reading it that way keeps a single key useful from a
        // cold editor, where a plain "next" would have nothing to advance to.
        if f3_next && st.hits.is_empty() {
            go_next = true;
        }
        let nav = ui
            .add_enabled(!st.hits.is_empty(), egui::Button::new("<"))
            .on_hover_text("previous hit (Shift+F3)")
            .clicked()
            || (f3_prev && !st.hits.is_empty());
        let nav_f = ui
            .add_enabled(!st.hits.is_empty(), egui::Button::new(">"))
            .on_hover_text("next hit (F3)")
            .clicked()
            || (f3_next && !st.hits.is_empty());

        // Changing the target invalidates the cached scan; the hits describe a
        // search that no longer applies.
        if retarget {
            st.hits.clear();
            st.hit_len = 0;
            st.hits_for.clear();
            st.hit_i = 0;
        }

        if go_next || retarget {
            if st.data.is_empty() {
                st.status = "no file loaded".to_string();
            } else {
                let q = st.search.clone();
                let key = format!("{}|{}|{}|{}", q.trim(), st.target.label(),
                                   st.endian.label(), st.ignore_case);
                if key != st.hits_for || st.hits.is_empty() {
                    match crate::inspect::needle(&q, hex_opts(&st)) {
                        Err(e) => {
                            st.hits.clear();
                            st.hit_len = 0;
                            st.hits_for = key;
                            st.status = e;
                        }
                        Ok(n) => {
                            let found = crate::inspect::find_all(
                                &st.data,
                                &n.bytes,
                                n.ignore_case,
                                HEX_HIT_CAP,
                            );
                            // Say what the term was read as, and show the bytes
                            // it became when the reading is not literal - a
                            // reader who typed 1.5 wants to know it searched
                            // for 00 00 C0 3F.
                            let bytes_note = if n.bytes.len() <= 8 {
                                let hex: Vec<String> =
                                    n.bytes.iter().map(|b| format!("{:02X}", b)).collect();
                                format!(" [{}]", hex.join(" "))
                            } else {
                                String::new()
                            };
                            st.status = if found.is_empty() {
                                format!("no match for {} as {}", q.trim(), n.read_as)
                            } else {
                                format!(
                                    "{} hit{} for {} as {}{}{}",
                                    found.len(),
                                    if found.len() == 1 { "" } else { "s" },
                                    q.trim(),
                                    n.read_as,
                                    bytes_note,
                                    if found.len() >= HEX_HIT_CAP { " (capped)" } else { "" }
                                )
                            };
                            st.hits = found;
                            st.hit_len = n.bytes.len();
                            st.hits_for = key;
                            st.hit_i = 0;
                            // Start from the first hit at or after the cursor so
                            // a fresh search does not jump backwards.
                            if let Some(p) = st.hits.iter().position(|&h| h >= st.cursor) {
                                st.hit_i = p;
                            }
                        }
                    }
                }
                if !st.hits.is_empty() && go_next {
                    let hit = st.hits[st.hit_i.min(st.hits.len() - 1)];
                    st.cursor = hit;
                    st.byte_in = format!("{:02X}", st.data[hit]);
                    st.scroll_to_row = Some(hit / HEX_ROW);
                    st.status = format!("hit {}/{} at 0x{:X}", st.hit_i + 1, st.hits.len(), hit);
                    st.hit_i = (st.hit_i + 1) % st.hits.len();
                }
            }
        }

        if nav || nav_f {
            if !st.hits.is_empty() {
                if nav_f {
                    st.hit_i = (st.hit_i + 1) % st.hits.len();
                } else {
                    st.hit_i = if st.hit_i == 0 { st.hits.len() - 1 } else { st.hit_i - 1 };
                }
                let hit = st.hits[st.hit_i];
                st.cursor = hit;
                st.byte_in = format!("{:02X}", st.data[hit]);
                st.scroll_to_row = Some(hit / HEX_ROW);
                st.status = format!("hit {}/{} at 0x{:X}", st.hit_i + 1, st.hits.len(), hit);
            }
        }

        if !st.hits.is_empty() {
            ui.label(
                egui::RichText::new(format!("{}/{}", st.hit_i.min(st.hits.len()), st.hits.len()))
                    .monospace()
                    .size(11.0)
                    .color(cyan),
            );
        }
        if ui.add_enabled(!st.search.is_empty(), egui::Button::new("Clear")).clicked() {
            st.search.clear();
            st.hits.clear();
            st.hit_len = 0;
            st.hits_for.clear();
            st.hit_i = 0;
        }
    });
}

fn hex_edit_row(ui: &mut egui::Ui, mut st: &mut HexState, cyan: egui::Color32, dim: egui::Color32) {
    // ── Edit row ──
    // The grid edits byte by byte with the keyboard; this row does what a
    // keyboard cannot: write a typed value as its own shape, repeat bytes
    // across a selection, and insert or remove where the length has to change.
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new("Edit:").color(dim).size(12.0));
        let has_data = !st.data.is_empty();
        if ui
            .add_enabled(!st.undo.is_empty(), egui::Button::new("Undo"))
            .on_hover_text("Ctrl+Z")
            .clicked()
        {
            hex_replay(&mut st, false);
        }
        if ui
            .add_enabled(!st.redo.is_empty(), egui::Button::new("Redo"))
            .on_hover_text("Ctrl+Y")
            .clicked()
        {
            hex_replay(&mut st, true);
        }
        if ui
            .add_enabled(has_data, egui::Button::new("Insert"))
            .on_hover_text("insert a 00 byte at the cursor (Insert key)")
            .clicked()
        {
            let at = st.cursor;
            if hex_insert_byte(&mut st, at).is_ok() {
                st.status = format!(
                    "inserted 1 byte at 0x{:X} - length changed, offsets are not rewritten",
                    at
                );
            }
        }
        if ui
            .add_enabled(has_data, egui::Button::new("Delete"))
            .on_hover_text("remove the selection, or the byte under the cursor (Del key)")
            .clicked()
        {
            let (a, b) = hex_sel(&st).unwrap_or((st.cursor, st.cursor));
            let n = b - a + 1;
            if hex_splice(&mut st, a, n, Vec::new()).is_ok() {
                st.cursor = a.min(st.data.len().saturating_sub(1));
                st.sel_anchor = None;
                st.nib_hi = true;
                st.status = format!(
                    "deleted {} byte{} at 0x{:X} - length changed, offsets are not rewritten",
                    n,
                    if n == 1 { "" } else { "s" },
                    a
                );
            }
        }

        ui.separator();
        // Which column the keyboard is pointed at. Two segments rather than a
        // checkbox: a "Text" tick reads like "show the text column", which is a
        // different thing and is always on.
        let mut mode_hex = !st.ascii_edit;
        if ui
            .selectable_label(mode_hex, "Hex")
            .on_hover_text("typed keys are hex digits")
            .clicked()
        {
            mode_hex = true;
        }
        if ui
            .selectable_label(!mode_hex, "Text")
            .on_hover_text("typed keys write ASCII into the text column")
            .clicked()
        {
            mode_hex = false;
        }
        st.ascii_edit = !mode_hex;

        ui.separator();
        ui.label(egui::RichText::new("Fill:").color(dim).size(12.0));
        ui.add(
            egui::TextEdit::singleline(&mut st.fill_val)
                .desired_width(96.0)
                .hint_text("00")
                .font(egui::TextStyle::Monospace),
        );
        if ui
            .add_enabled(has_data, egui::Button::new("Fill"))
            .on_hover_text("repeat these bytes across the selection")
            .clicked()
        {
            let opts = crate::inspect::Options {
                target: crate::inspect::Target::Bytes,
                endian: st.endian,
                ignore_case: false,
            };
            match crate::inspect::needle(&st.fill_val, opts) {
                Err(e) => st.status = e,
                Ok(n) => {
                    let (a, b) = hex_sel(&st).unwrap_or((st.cursor, st.cursor));
                    let len = b - a + 1;
                    // Repeat the pattern to exactly cover the range; a fill that
                    // silently stopped short would leave stale bytes behind.
                    let mut v = Vec::with_capacity(len);
                    while v.len() < len {
                        for &x in &n.bytes {
                            if v.len() == len {
                                break;
                            }
                            v.push(x);
                        }
                    }
                    if hex_splice(&mut st, a, len, v).is_ok() {
                        st.status = format!("filled {} bytes at 0x{:X}", len, a);
                    }
                }
            }
        }

        if let Some((a, b)) = hex_sel(&st) {
            ui.separator();
            ui.label(
                egui::RichText::new(format!("{} selected 0x{:X}-0x{:X}", b - a + 1, a, b))
                    .monospace()
                    .size(11.0)
                    .color(cyan),
            );
            if ui.small_button("clear").clicked() {
                st.sel_anchor = None;
            }
        }
    });
}

fn hex_write_row(ui: &mut egui::Ui, mut st: &mut HexState, dim: egui::Color32) {
    // ── Write row ──
    // A value typed as a shape, not as hex digits. Clicking a row in the
    // inspector arms this box with that row's reading, so the common case is
    // click the number, edit it, press Write.
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new("Write:").color(dim).size(12.0));
        egui::ComboBox::from_id_salt("hex_patch_kind")
            .selected_text(st.patch_kind.label())
            .width(104.0)
            .show_ui(ui, |ui| {
                for &k in crate::inspect::WRITE_KINDS {
                    if ui.selectable_label(st.patch_kind == k, k.label()).clicked() {
                        st.patch_kind = k;
                    }
                }
            });
        let hint = match st.patch_kind {
            crate::inspect::Kind::Int(_) => "42, -42 or 0x2A",
            crate::inspect::Kind::Float(_) => "1.5",
            crate::inspect::Kind::Utf8 | crate::inspect::Kind::Utf16 => "one character",
            _ => "hex: 00 01",
        };
        let resp = ui.add(
            egui::TextEdit::singleline(&mut st.patch_val)
                .desired_width(120.0)
                .hint_text(hint)
                .font(egui::TextStyle::Monospace),
        );
        let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        let has_data = !st.data.is_empty();
        if ui.add_enabled(has_data, egui::Button::new("Write")).clicked() || (enter && has_data) {
            match crate::inspect::encode_value(st.patch_kind, &st.patch_val, st.endian) {
                Err(e) => st.status = e,
                Ok(bytes) => {
                    let at = st.cursor;
                    if at + bytes.len() > st.data.len() {
                        st.status = format!(
                            "{} bytes from 0x{:X} would run past the end ({} left)",
                            bytes.len(),
                            at,
                            st.data.len().saturating_sub(at)
                        );
                    } else if hex_splice(&mut st, at, bytes.len(), bytes.clone()).is_ok() {
                        let hex: Vec<String> =
                            bytes.iter().map(|b| format!("{:02X}", b)).collect();
                        st.status = format!(
                            "wrote {} = {} at 0x{:X} [{}]",
                            st.patch_kind.label(),
                            st.patch_val.trim(),
                            at,
                            hex.join(" ")
                        );
                        st.cursor = (at + bytes.len()).min(st.data.len() - 1);
                        st.nib_hi = true;
                        st.sel_anchor = None;
                        st.byte_in = format!("{:02X}", st.data[st.cursor]);
                    }
                }
            }
        }
        ui.label(
            egui::RichText::new(st.endian.label())
                .size(11.0)
                .color(dim),
        )
        .on_hover_text("the byte order Write encodes in - shared with Find and the inspector");
    });
}

fn hex_keyboard_events(ui: &mut egui::Ui, mut st: &mut HexState, grid_id: egui::Id) {
    // ── Keyboard ──
    // The grid owns the keyboard while it has focus, the way a hex editor does:
    // hex digits type into the byte under the cursor, arrows walk, Delete and
    // Backspace remove. Focus is requested when a cell is clicked and is taken
    // away by any text field, so typing in Goto or Find never leaks digits into
    // the buffer.
    // A focus target with no size and no paint. egui needs a widget to attach
    // keyboard focus to; the cells request it on click and any text field takes
    // it away, which is exactly the behaviour a hex editor has.
    let _ = ui.interact(
        egui::Rect::from_min_size(ui.cursor().min, egui::vec2(1.0, 1.0)),
        grid_id,
        egui::Sense::focusable_noninteractive(),
    );
    if !st.data.is_empty() && ui.memory(|m| m.has_focus(grid_id)) {
        let events = ui.input(|i| i.events.clone());
        for ev in &events {
            match ev {
                egui::Event::Text(t) => {
                    // The text column takes the keystroke as a byte; the hex
                    // column reads each character as a nibble. One cursor, one
                    // key stream, the mode decides which column is being edited
                    // - which is the whole point of a hex editor that has a text
                    // pane rather than a separate dialog.
                    if st.ascii_edit {
                        let at = hex_sel(&st).map(|(a, _)| a).unwrap_or(st.cursor);
                        match hex_write_text(&mut st, at, t) {
                            Ok(next) => {
                                let last = st.data.len().saturating_sub(1);
                                st.cursor = next.min(last);
                                st.sel_anchor = None;
                                st.nib_hi = true;
                                st.byte_in = format!("{:02X}", st.data[st.cursor]);
                                st.status = format!(
                                    "wrote {} byte{} of text at 0x{:X}",
                                    next - at,
                                    if next - at == 1 { "" } else { "s" },
                                    at
                                );
                            }
                            Err(e) => st.status = e,
                        }
                        continue;
                    }
                    for ch in t.chars() {
                        let Some(d) = ch.to_digit(16) else { continue };
                        // A selection takes the typed digit as a fill of doubled
                        // nibbles - "0" gives 00 - which is what a reader means
                        // when they type over a highlighted run.
                        if let Some((a, b)) = hex_sel(&st) {
                            let byte = ((d as u8) << 4) | d as u8;
                            let n = b - a + 1;
                            if hex_splice(&mut st, a, n, vec![byte; n]).is_ok() {
                                st.status = format!("filled {} bytes with {:02X}", n, byte);
                            }
                            st.cursor = b;
                            st.sel_anchor = None;
                            st.nib_hi = true;
                            continue;
                        }
                        let at = st.cursor;
                        hex_type_nibble(&mut st, at, d as u8);
                    }
                }
                egui::Event::Key { key, pressed: true, modifiers, .. } => {
                    let last = st.data.len() - 1;
                    let shift = modifiers.shift;
                    let ctrl = modifiers.ctrl || modifiers.command;
                    // Where the cursor was before this keystroke: a shift-move
                    // anchors the selection there, not at the new position.
                    let before = st.cursor;
                    // Shift keeps the anchor so a range can be walked out with
                    // the arrow keys; a bare move drops it.
                    let mut moved = true;
                    match key {
                        egui::Key::ArrowLeft => st.cursor = st.cursor.saturating_sub(1),
                        egui::Key::ArrowRight => st.cursor = (st.cursor + 1).min(last),
                        egui::Key::ArrowUp => st.cursor = st.cursor.saturating_sub(HEX_ROW),
                        egui::Key::ArrowDown => st.cursor = (st.cursor + HEX_ROW).min(last),
                        egui::Key::Home => st.cursor -= st.cursor % HEX_ROW,
                        egui::Key::End => {
                            st.cursor = (st.cursor - st.cursor % HEX_ROW + HEX_ROW - 1).min(last)
                        }
                        egui::Key::PageUp => {
                            st.cursor = st.cursor.saturating_sub(HEX_ROW * HEX_ROW)
                        }
                        egui::Key::PageDown => {
                            st.cursor = (st.cursor + HEX_ROW * HEX_ROW).min(last)
                        }
                        egui::Key::Tab => st.cursor = (st.cursor + 1).min(last),
                        egui::Key::Delete => {
                            // Delete removes, Backspace walks back. Both are what
                            // the key does in every editor, and undo covers it.
                            match hex_sel(&st) {
                                Some((a, b)) => {
                                    let n = b - a + 1;
                                    if hex_splice(&mut st, a, n, Vec::new()).is_ok() {
                                        st.status = format!(
                                            "deleted {} bytes at 0x{:X} - length changed, offsets are not rewritten",
                                            n, a
                                        );
                                    }
                                    st.cursor = a.min(st.data.len().saturating_sub(1));
                                }
                                None => {
                                    let at = st.cursor;
                                    if hex_splice(&mut st, at, 1, Vec::new()).is_ok() {
                                        st.status = format!(
                                            "deleted 1 byte at 0x{:X} - length changed, offsets are not rewritten",
                                            at
                                        );
                                    }
                                    st.cursor = at.min(st.data.len().saturating_sub(1));
                                }
                            }
                            st.sel_anchor = None;
                            st.nib_hi = true;
                            moved = false;
                        }
                        egui::Key::Backspace => {
                            if let Some((a, b)) = hex_sel(&st) {
                                let n = b - a + 1;
                                if hex_splice(&mut st, a, n, Vec::new()).is_ok() {
                                    st.status = format!(
                                        "deleted {} bytes at 0x{:X} - length changed, offsets are not rewritten",
                                        n, a
                                    );
                                }
                                st.cursor = a.min(st.data.len().saturating_sub(1));
                                st.sel_anchor = None;
                            } else {
                                st.cursor = st.cursor.saturating_sub(1);
                            }
                            st.nib_hi = true;
                            moved = false;
                        }
                        egui::Key::Insert => {
                            let at = st.cursor;
                            if hex_insert_byte(&mut st, at).is_ok() {
                                st.status = format!(
                                    "inserted 1 byte at 0x{:X} - length changed, offsets are not rewritten",
                                    at
                                );
                            }
                            st.nib_hi = true;
                            moved = false;
                        }
                        egui::Key::Escape => {
                            st.sel_anchor = None;
                            moved = false;
                        }
                        egui::Key::A if ctrl => {
                            st.sel_anchor = Some(0);
                            st.cursor = last;
                            st.status = format!("selected all {} bytes", st.data.len());
                            moved = false;
                        }
                        egui::Key::Z if ctrl => {
                            hex_replay(&mut st, shift);
                            moved = false;
                        }
                        egui::Key::Y if ctrl => {
                            hex_replay(&mut st, true);
                            moved = false;
                        }
                        _ => moved = false,
                    }
                    if moved {
                        if shift {
                            if st.sel_anchor.is_none() {
                                st.sel_anchor = Some(before);
                            }
                        } else {
                            st.sel_anchor = None;
                        }
                        st.nib_hi = true;
                        st.byte_in = format!("{:02X}", st.data[st.cursor]);
                    }
                }
                _ => {}
            }
        }
    }
}

/// Geometry for one hex-dump row: the same numbers the header and the rows
/// allocate with, carried together so the two cannot drift apart.
struct HexGridMetrics {
    font: egui::FontId,
    char_w: f32,
    cell_w: f32,
    btn_h: f32,
    off_w: f32,
    dim_c: egui::Color32,
    byte_c: egui::Color32,
    ascii_c: egui::Color32,
}

fn hex_grid_header(ui: &mut egui::Ui, font: &egui::FontId, char_w: f32, cell_w: f32, btn_h: f32, off_w: f32, dim_c: egui::Color32) {
    // Header built on the same geometry as the rows, so it can never drift.
    // The offset column is reserved as blank space rather than captioned: an
    // 8-char hex label plus a word would not measure the same width.
    //
    // The captions are painted rather than laid out as labels. A Button centres
    // its text inside the cell, a Label left-aligns it, so captioning with
    // labels left every column heading three pixels off its own bytes - the
    // header and the data disagreed by half the cell padding. Painting at the
    // cell centre is the only way to be sure the two use identical maths.
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 2.0;
        // The gutter is allocated, not `add_space`d. `add_space` does not
        // advance by the item spacing the way an allocation does, so the header
        // started two pixels left of the data and every caption sat off its
        // column by that much. Same call as the rows use, so the two agree.
        ui.allocate_exact_size(egui::vec2(off_w, btn_h), egui::Sense::hover());
        ui.add_space(6.0);
        for i in 0..HEX_ROW {
            if i == 8 {
                ui.add_space(6.0);
            }
            let (rect, _) = ui.allocate_exact_size(egui::vec2(cell_w, btn_h), egui::Sense::hover());
            ui.painter().text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                format!("{:02X}", i),
                font.clone(),
                dim_c,
            );
        }
        ui.add_space(12.0);
        let (rect, _) =
            ui.allocate_exact_size(egui::vec2(char_w * HEX_ROW as f32, btn_h), egui::Sense::hover());
        // Left-aligned like the column it captions. The hex captions sit at
        // their cell centres because the bytes do; the text column's characters
        // run from its left edge, so a centred word floated over the middle of
        // the letters and read as a separate thing.
        ui.painter().text(
            rect.left_center(),
            egui::Align2::LEFT_CENTER,
            "ASCII",
            font.clone(),
            dim_c,
        );
    });
}

fn hex_grid_row(
    ui: &mut egui::Ui,
    st: &HexState,
    r: usize,
    m: &HexGridMetrics,
    cyan: egui::Color32,
    sel_range: Option<(usize, usize)>,
    jump: &mut Option<(usize, bool)>,
    from_ascii: &mut bool,
) {
    let base = r * HEX_ROW;
    let font = &m.font;
    let char_w = m.char_w;
    let cell_w = m.cell_w;
    let btn_h = m.btn_h;
    let off_w = m.off_w;
    let dim_c = m.dim_c;
    let byte_c = m.byte_c;
    let ascii_c = m.ascii_c;
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 2.0;
                    // Every cell in the row - offset gutter, sixteen bytes,
                    // ASCII column - is allocated at an exact size and painted.
                    // It used to be a mix: a Label for the offset, a Button per
                    // byte, a Label for the text column. A Button enforces a
                    // minimum width from its own frame padding, so `add_sized`
                    // silently gave back a wider cell than it was asked for; the
                    // row pitch came out ~2 px per column larger than the
                    // header's, and by column 0F the captions sat nearly forty
                    // pixels off the bytes they named. One allocation path for
                    // both means the two cannot disagree.
                    let (off_rect, _) =
                        ui.allocate_exact_size(egui::vec2(off_w, btn_h), egui::Sense::hover());
                    ui.painter().text(
                        off_rect.left_center(),
                        egui::Align2::LEFT_CENTER,
                        format!("{:08X}", base),
                        font.clone(),
                        dim_c,
                    );
                    ui.add_space(6.0);
                    for i in 0..HEX_ROW {
                        if i == 8 {
                            ui.add_space(6.0);
                        }
                        let idx = base + i;
                        if idx >= st.data.len() {
                            ui.allocate_exact_size(egui::vec2(cell_w, btn_h), egui::Sense::hover());
                            continue;
                        }
                        let is_cur = idx == st.cursor;
                        // Any byte covered by a find hit is tinted, so the whole
                        // match reads as one run instead of a lone bright cell.
                        let in_hit = hex_hit_covers(&st.hits, st.hit_len, idx);
                        let in_sel = match sel_range {
                            Some((a, b)) => idx >= a && idx <= b,
                            None => false,
                        };
                        let (rect, resp) = ui
                            .allocate_exact_size(egui::vec2(cell_w, btn_h), egui::Sense::click());
                        let fill = if is_cur {
                            Some(cyan)
                        } else if in_hit {
                            Some(egui::Color32::from_rgb(245, 158, 11))
                        } else if in_sel {
                            Some(border())
                        } else if resp.hovered() {
                            // A hover tint is the only affordance a naked cell
                            // gets; without it the grid does not read as
                            // clickable at all.
                            Some(card())
                        } else {
                            None
                        };
                        if let Some(f) = fill {
                            ui.painter().rect_filled(rect, 2.0, f);
                        }
                        let ink = if is_cur {
                            egui::Color32::BLACK
                        } else if in_hit {
                            bg()
                        } else {
                            byte_c
                        };
                        ui.painter().text(
                            rect.center(),
                            egui::Align2::CENTER_CENTER,
                            format!("{:02X}", st.data[idx]),
                            font.clone(),
                            ink,
                        );
                        // Shift+click extends the selection from wherever the
                        // cursor was; a plain click drops it and moves.
                        if resp.clicked() {
                            *jump = Some((idx, ui.input(|i| i.modifiers.shift)));
                        }
                    }
                    ui.add_space(12.0);
                    // The text column is editable, so each character is its own
                    // clickable cell instead of one painted string. They tile at
                    // exactly `char_w` with the horizontal item spacing zeroed,
                    // which gives the same runs of characters a single painted
                    // string did while making every letter a target: clicking one
                    // puts the cursor on the byte it stands for, the way clicking
                    // a hex digit does.
                    let gap_x = ui.spacing().item_spacing.x;
                    ui.spacing_mut().item_spacing.x = 0.0;
                    for i in 0..HEX_ROW {
                        let idx = base + i;
                        // Past the end there is no byte, so the cell is a
                        // placeholder: same size, not clickable, no tint.
                        let pad = idx >= st.data.len();
                        let b = if pad { 0 } else { st.data[idx] };
                        let ch = if !pad && (0x20..0x7f).contains(&b) {
                            b as char
                        } else {
                            '.'
                        };
                        let is_cur = !pad && idx == st.cursor;
                        let in_hit = !pad && hex_hit_covers(&st.hits, st.hit_len, idx);
                        let in_sel = !pad
                            && match sel_range {
                                Some((a, b)) => idx >= a && idx <= b,
                                None => false,
                            };
                        let (rect, resp) = ui.allocate_exact_size(
                            egui::vec2(char_w, btn_h),
                            if pad { egui::Sense::hover() } else { egui::Sense::click() },
                        );
                        let fill = if is_cur {
                            Some(cyan)
                        } else if in_hit {
                            Some(egui::Color32::from_rgb(245, 158, 11))
                        } else if in_sel {
                            Some(border())
                        } else if resp.hovered() && !pad {
                            Some(card())
                        } else {
                            None
                        };
                        if let Some(f) = fill {
                            ui.painter().rect_filled(rect, 1.0, f);
                        }
                        let ink = if is_cur {
                            egui::Color32::BLACK
                        } else if in_hit {
                            bg()
                        } else if pad {
                            dim_c
                        } else {
                            ascii_c
                        };
                        ui.painter().text(
                            rect.center(),
                            egui::Align2::CENTER_CENTER,
                            ch,
                            font.clone(),
                            ink,
                        );
                        if resp.clicked() {
                            // Clicking a letter also points the keyboard at the
                            // text column. Picking the mode from the column
                            // clicked is how every editor of this shape behaves;
                            // the Hex/Text segments above stay for keyboard-only
                            // readers.
                            *jump = Some((idx, ui.input(|i| i.modifiers.shift)));
                            *from_ascii = true;
                        }
                    }
                    ui.spacing_mut().item_spacing.x = gap_x;
                });
}

fn hex_grid_apply_click(ui: &mut egui::Ui, st: &mut HexState, j: usize, shift: bool, from_ascii: bool, grid_id: egui::Id) {
    if shift {
        if st.sel_anchor.is_none() {
            st.sel_anchor = Some(st.cursor);
        }
    } else {
        st.sel_anchor = None;
    }
    st.cursor = j;
    st.nib_hi = true;
    // The click names the column, so it also names the mode. Without this a
    // reader clicks a letter, types, and watches two hex digits replace the
    // byte instead - technically consistent, but nothing like what they
    // meant.
    st.ascii_edit = from_ascii;
    st.byte_in = format!("{:02X}", st.data[j]);
    // Clicking a byte hands the keyboard to the grid so typing edits it.
    ui.memory_mut(|m| m.request_focus(grid_id));
}

fn hex_grid_view(ui: &mut egui::Ui, mut st: &mut HexState, cyan: egui::Color32, dim: egui::Color32, grid_id: egui::Id) {
    // ── Grid + inspector ──
    // Geometry is measured before anything is placed. The dump needs a fixed
    // width - 16 cells plus the ASCII column - and the inspector gets whatever
    // is left over, so neither side can starve the other.
    let font = egui::FontId::monospace(st.zoom);
    let (char_w, glyph_h) = ui.fonts(|f| (f.glyph_width(&font, '0'), f.row_height(&font)));
    let cell_w = char_w * 2.0 + 6.0;
    let btn_h = glyph_h + 2.0;
    // One row on screen costs `btn_h` plus the vertical item spacing between
    // rows. `ScrollArea::show_rows` takes the height *without* that gap and
    // adds `ui.spacing().item_spacing.y` itself before dividing a scroll
    // offset into rows - so the gap belongs to exactly one of the two numbers.
    //
    // It was being counted twice: the stride (23 px) was passed in as the
    // no-spacing height, so the scroll area believed every row was 26 px. A
    // request for row R then landed on row R * 23/26 = 0.885 R - the drift that
    // made a hit at 0x1B16ED show rows from around 0x17E570, and made a hit
    // near the end of the file look like it had scrolled to the bottom.
    let row_gap = ui.spacing().item_spacing.y;
    // Measured stride wins over the nominal one as soon as the grid has drawn
    // two rows. Until then the estimate is used, and the correction arrives on
    // the next frame - which is why a scroll request is re-applied until it
    // lands.
    let stride = if st.row_pitch > 1.0 { st.row_pitch } else { btn_h + row_gap };
    // What `show_rows` must be told: the row height with the gap taken back out.
    let row_h = (stride - row_gap).max(1.0);
    let off_w = char_w * 8.0;
    let dim_c = egui::Color32::from_rgb(100, 116, 139);
    let byte_c = egui::Color32::from_rgb(226, 232, 240);
    let ascii_c = egui::Color32::from_rgb(148, 163, 184);
    let total_rows = (st.data.len() + HEX_ROW - 1) / HEX_ROW;
    let mut jump: Option<(usize, bool)> = None;
    // Whether the click that set `jump` came from the text column, so the
    // keyboard can be pointed at the column the reader just touched.
    let mut from_ascii = false;

    // Everything the dump needs before the inspector takes a share: offset
    // gutter, 16 byte cells each with its 2 px item spacing, the mid-row gap,
    // the ASCII column, and the scrollbar gutter. The per-cell spacing is part
    // of the budget: leaving it out cost the last byte column.
    //
    // The ASCII column is in the budget even while the inspector is open. It
    // was dropped there to save width, but a hex dump without its text column
    // is a dump you cannot read at a glance - the reader ends up decoding
    // codepoints in the inspector one byte at a time. The inspector gives up
    // the width instead, down to a floor where its own key/value table still
    // fits.
    let ascii_w = 12.0 + char_w * HEX_ROW as f32;
    let grid_need = off_w + 6.0 + HEX_ROW as f32 * (cell_w + 2.0) + 6.0 + ascii_w + 40.0;
    let avail_w = ui.available_width();
    let insp_w = (avail_w - grid_need).clamp(240.0, 390.0);
    let metrics = HexGridMetrics {
        font: font.clone(),
        char_w,
        cell_w,
        btn_h,
        off_w,
        dim_c,
        byte_c,
        ascii_c,
    };

    // The inspector is a right-hand pane: it reads the window at the cursor and
    // costs width the dump wants, so it can be switched off.
    // The pane takes a computed width, not a remembered one: a stale
    // PanelState from an earlier session must not decide how much of the dump
    // survives. Computed so the offset gutter, all sixteen cells and the ASCII
    // column still fit beside it.
    if st.show_inspector {
        egui::SidePanel::right("hex_inspector")
            .resizable(false)
            .exact_width(insp_w)
            .frame(
                egui::Frame::NONE
                    .fill(bg())
                    .inner_margin(egui::Margin::same(10))
                    .stroke(egui::Stroke::new(1.0, card())),
            )
            .show_inside(ui, |ui| {
                hex_inspector_ui(ui, &mut st);
            });
    }

    // Clip the dump to the space the pane left. Without this the byte cells
    // overflow and paint straight over the inspector - the greediest widget
    // wins, which is not how a split pane should behave.
    let grid_rect = ui.available_rect_before_wrap();
    ui.set_clip_rect(grid_rect);
    hex_grid_header(ui, &font, char_w, cell_w, btn_h, off_w, dim_c);

    // Leave room for the status line under the grid.
    let grid_h = (ui.available_height() - 26.0).max(180.0);
    // Selection is read once per frame: the grid compares every cell against
    // it, and a range lookup per cell would be needless work.
    let sel_range = hex_sel(&st);
    let mut sa = egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .max_height(grid_h);
    // A find hit or a goto sets a row. The request is re-applied every frame
    // until the row is actually inside the rendered range, because on the first
    // frame the scroll area clamps the offset against a content height it has
    // not measured yet - one shot lands short on a large file.
    let mut pending_row: Option<usize> = st.scroll_to_row;
    if let Some(r) = pending_row {
        let off = hex_scroll_offset(r, stride, total_rows, row_gap, grid_h);
        sa = sa.vertical_scroll_offset(off);
    }
    let mut landed = false;
    // Measured from the rows this frame: the gap between the first two row tops
    // in the rendered range. Reading it back means the scroll maths stops
    // relying on the nominal height being exactly right.
    let mut measured: Option<f32> = None;
    let mut prev_top: Option<f32> = None;
    sa.show_rows(ui, row_h, total_rows, |ui, range| {
            if let Some(r) = pending_row {
                if range.contains(&r) {
                    landed = true;
                }
            }
            ui.spacing_mut().item_spacing.y = row_gap;
            for r in range {
                let top = ui.cursor().min.y;
                if let Some(p) = prev_top {
                    if measured.is_none() {
                        measured = Some(top - p);
                    }
                }
                prev_top = Some(top);
                hex_grid_row(ui, &*st, r, &metrics, cyan, sel_range, &mut jump, &mut from_ascii);
            }
        });

    // Store the measurement and settle the request: once the target row is in
    // the rendered range there is nothing left to ask for, and holding the
    // request open would fight the reader every time they scrolled away.
    if let Some(p) = measured {
        if p > 1.0 && (p - st.row_pitch).abs() > 0.01 {
            st.row_pitch = p;
        }
    }
    if landed {
        st.scroll_to_row = None;
    }

    if let Some((j, shift)) = jump {
        hex_grid_apply_click(ui, st, j, shift, from_ascii, grid_id);
    }

    ui.add_space(4.0);
    if !st.status.is_empty() {
        ui.label(egui::RichText::new(&st.status).color(dim).size(11.0));
    }
}


/// One-line explanation of what each find target does, shown on hover.
fn target_hint(t: crate::inspect::Target) -> &'static str {
    match t {
        crate::inspect::Target::Auto => {
            "space-separated hex digits are bytes; anything else is text"
        }
        crate::inspect::Target::Text => "the term as its own UTF-8 bytes",
        crate::inspect::Target::Bytes => "hex digits, with or without spaces",
        crate::inspect::Target::Int(n) => match n {
            8 => "a number stored in one byte",
            16 => "a number stored in two bytes",
            24 => "a number stored in three bytes",
            32 => "a number stored in four bytes",
            _ => "a number stored in eight bytes",
        },
        crate::inspect::Target::Float(16) => "an IEEE half-precision float",
        crate::inspect::Target::Float(32) => "an IEEE single-precision float",
        crate::inspect::Target::Float(_) => "an IEEE double-precision float",
    }
}

/// The data inspector: the window under the cursor decoded every way a PS3
/// container is likely to store it. Read-only, and honest - a row whose bytes
/// run past the end of the file is simply not shown.
fn hex_inspector_ui(ui: &mut egui::Ui, st: &mut HexState) {
    let dim = egui::Color32::from_rgb(148, 163, 184);
    let cyan = accent_text();
    let label_c = egui::Color32::from_rgb(100, 116, 139);

    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new("Inspector")
                .color(egui::Color32::WHITE)
                .size(13.0)
                .strong(),
        );
        ui.add_space(6.0);
        ui.label(
            egui::RichText::new(st.endian.long())
                .color(dim)
                .size(11.0),
        );
    });
    ui.add_space(4.0);

    let cursor = st.cursor.min(st.data.len().saturating_sub(1));
    let end = (cursor + 16).min(st.data.len());
    let win = &st.data[cursor..end];

    // Where the cursor is, three ways: absolute, row/column, and the byte.
    egui::Grid::new("hex_insp_pos")
        .num_columns(2)
        .spacing([8.0, 2.0])
        .show(ui, |ui| {
            ui.label(egui::RichText::new("Offset").color(label_c).size(11.0));
            ui.label(
                egui::RichText::new(format!(
                    "0x{:X}  ({})",
                    cursor,
                    cursor
                ))
                .monospace()
                .size(11.0)
                .color(cyan),
            );
            ui.end_row();

            ui.label(egui::RichText::new("Row").color(label_c).size(11.0));
            ui.label(
                egui::RichText::new(format!(
                    "0x{:X} + {}",
                    cursor / HEX_ROW * HEX_ROW,
                    cursor % HEX_ROW
                ))
                .monospace()
                .size(11.0)
                .color(dim),
            );
            ui.end_row();

            if let Some(&b) = st.data.get(cursor) {
                ui.label(egui::RichText::new("Byte").color(label_c).size(11.0));
                ui.label(
                    egui::RichText::new(format!(
                        "0x{:02X}  {}  {:08b}  '{}'",
                        b,
                        b,
                        b,
                        if (0x20..0x7f).contains(&b) { b as char } else { '.' }
                    ))
                    .monospace()
                    .size(11.0)
                    .color(dim),
                );
                ui.end_row();
            }
        });

    ui.add_space(6.0);
    ui.separator();

    // The decoded table. Floats, dates and characters have no unsigned or
    // signed reading, so those cells hold a dash and the value sits in the
    // value column - the layout stays put between rows. Columns are measured
    // from the pane rather than the content, and every cell truncates with the
    // full string on hover, so a seventeen-digit u64 cannot push the type
    // names out of the pane.
    let pane_w = (ui.available_width() - 20.0).max(200.0);
    // The signed column is usually a dash or a plain number, so it gets the
    // smallest share; the value column carries the dates, which are the
    // longest strings here at twenty-four characters.
    let type_w = pane_w * 0.30;
    let sig_w = pane_w * 0.25;
    let val_w = (pane_w - type_w - sig_w - 10.0).max(60.0);
    let row_h = ui.fonts(|f| f.row_height(&egui::FontId::monospace(10.5))) + 1.0;
    let stripe = raised();

    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
                ui.add_sized(
                    [type_w, row_h],
                    egui::Label::new(egui::RichText::new("Type").color(label_c).size(10.5)),
                );
                ui.add_sized(
                    [val_w, row_h],
                    egui::Label::new(egui::RichText::new("Value").color(label_c).size(10.5)),
                );
                ui.add_sized(
                    [sig_w, row_h],
                    egui::Label::new(egui::RichText::new("Signed").color(label_c).size(10.5)),
                );
            });
            ui.separator();

            for (i, row) in crate::inspect::inspect(win, st.endian).iter().enumerate() {
                // Banding by hand rather than with Grid: the columns are fixed,
                // so a stripe is a fill on the row rect, painted before the
                // labels so it sits behind them.
                if i % 2 == 1 {
                    let top = ui.cursor().min;
                    ui.painter().rect_filled(
                        egui::Rect::from_min_size(top, egui::vec2(pane_w, row_h)),
                        0.0,
                        stripe,
                    );
                }
                // Clicking a row arms the Write box with that reading, which is
                // the shortest path from "this field is wrong" to "store the
                // right one": the type is already chosen and the value is
                // already parsed. Rows with no typed write still arm, with their
                // raw bytes as a hex: override.
                let armed = st.patch_kind == row.kind && !st.patch_val.is_empty();
                if armed {
                    let top = ui.cursor().min;
                    ui.painter().rect_filled(
                        egui::Rect::from_min_size(top, egui::vec2(pane_w, row_h)),
                        0.0,
                        accent_dark(),
                    );
                }
                let mut clicked = false;
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 5.0;
                    ui.add_sized(
                        [type_w, row_h],
                        egui::Label::new(
                            egui::RichText::new(row.kind.label()).size(10.5).color(dim),
                        )
                        .truncate(),
                    )
                    .on_hover_text(row.kind.label());
                    // For encoded rows (float, date, char) `extra` is the
                    // reading and the unsigned cell is a dash, so prefer
                    // `extra` when it is set.
                    let value = if row.extra.is_empty() {
                        row.unsigned.as_str()
                    } else {
                        row.extra.as_str()
                    };
                    let resp = ui
                        .add_sized(
                            [val_w, row_h],
                            egui::Label::new(
                                egui::RichText::new(value)
                                    .monospace()
                                    .size(10.5)
                                    .color(egui::Color32::from_rgb(226, 232, 240)),
                            )
                            .truncate()
                            .sense(egui::Sense::click()),
                        )
                        .on_hover_text(format!("{}\nclick to arm the Write box", value));
                    clicked = resp.clicked();
                    ui.add_sized(
                        [sig_w, row_h],
                        egui::Label::new(
                            egui::RichText::new(&row.signed).monospace().size(10.5).color(dim),
                        )
                        .truncate(),
                    )
                    .on_hover_text(&row.signed);
                });
                if clicked {
                    let text = hex_patch_text(row);
                    st.patch_kind = row.kind;
                    st.patch_val = text;
                    st.status = format!(
                        "{} armed at 0x{:X} - edit the value and press Write",
                        row.kind.label(),
                        cursor
                    );
                }
            }
        });
}

/// What the Write box should hold when a row is clicked. Integers and floats
/// arm with the reading that round-trips back to the same bytes; a character
/// arms with the glyph itself; a packed row arms with its raw bytes, because
/// there is no scalar to type.
fn hex_patch_text(row: &crate::inspect::Row) -> String {
    use crate::inspect::Kind;
    match row.kind {
        Kind::Int(_) => row.signed.clone(),
        Kind::Float(_) => {
            if row.extra.is_empty() {
                row.unsigned.clone()
            } else {
                row.extra.clone()
            }
        }
        Kind::Utf8 | Kind::Utf16 => {
            // `extra` reads "'E'  U+0045" or "U+0007"; the quoted glyph is the
            // character, the codepoint is the fallback.
            let e = row.extra.as_str();
            if let Some(rest) = e.strip_prefix('\'') {
                if let Some(end) = rest.find('\'') {
                    let ch = &rest[..end];
                    if !ch.is_empty() {
                        return ch.to_string();
                    }
                }
            }
            row.unsigned.clone()
        }
        _ => format!("hex: {}", row.hex),
    }
}

/// Wiring happens in two places: the explicit table, and nothing else. Panels
/// that do not name the tool's inputs keep them for the fallback field list.
fn show_runner(ui: &mut egui::Ui, runner: &mut ToolRunner, for_shot: bool) -> bool {
    show_runner_mode(ui, runner, for_shot, false)
}

/// `focused` is the answer to "did Windows hand this process a file". In that
/// case there is no sidebar to go back to, so a Back arrow would be a button
/// with nothing behind it - and the top bar already carries the one way out.
fn show_runner_mode(
    ui: &mut egui::Ui,
    runner: &mut ToolRunner,
    for_shot: bool,
    focused: bool,
) -> bool {
    let mut close = false;
    // Navigation, not a title. The page draws its own name below in the banner;
    // spelling it twice at heading size made every tool open with two headings
    // and a rule between them. This row is the way out and where you are - one
    // line, dim, small.
    ui.horizontal(|ui| {
        if !focused
            && ui
                .add(
                    egui::Button::new(
                        egui::RichText::new("<< Back")
                            .color(egui::Color32::from_rgb(100, 116, 139))
                            .size(12.0),
                    )
                    .fill(egui::Color32::TRANSPARENT)
                    .stroke(egui::Stroke::NONE),
                )
                .clicked()
        {
            close = true;
        }
        ui.label(
            egui::RichText::new(&runner.tool_name)
                .color(egui::Color32::from_rgb(71, 85, 105))
                .size(12.0),
        );
    });
    ui.add_space(6.0);

    // Every page that can take a dropped file says so, on the page. The drop
    // handler works without this zone, but a feature nobody can see is a
    // feature nobody uses - the fields look like they only take a typed path.
    //
    // Drawn at the end of the page, in whatever space the controls left behind
    // (see the call after the output console). The hex editor is still the
    // exception: its whole body is empty until a file is loaded, so it puts the
    // same words in the middle of that dead space instead.
    // The hex editor owns its own surface: it is not a form, has no fields and
    // no Run button, so it short-circuits before any panel or field rendering.
    if runner.native_func == "hex_editor" {
        hex_editor_ui(ui);
        return close;
    }

    // Derived output paths, refreshed before the form is drawn so the user sees
    // the correct name the moment they pick an input.
    match runner.native_func.as_str() {
        "eboot_resign" | "eboot_fw_resign" => {
            auto_fill_eboot_output(&mut runner.fields, &mut runner.auto_out, false);
            sync_output_to_panel(runner, "Output file");
        }
        "eboot_decrypt" => {
            auto_fill_eboot_output(&mut runner.fields, &mut runner.auto_out, true);
            sync_output_to_panel(runner, "Output file");
        }
        _ => {}
    }

    // Original-look panel, when the tool's control list has been transcribed.
    let spec = panels::panel_for(&runner.tool_name).map(|mut spec| {
        panels::caption_bindings(&mut spec.items, &caption_map(&runner.tool_name));
        spec
    });
    let mut run_now = false;

    if let Some(spec) = &spec {
        if let Some(st) = runner.panel.as_mut() {
            st.pressed = None;
            panels::show_panel(ui, spec, st);

            if let Some(btn) = st.pressed {
                // The SFO editor is the only panel whose buttons do the file
                // work themselves. Every other panel's button is the original
                // tool's action, so it maps onto the tool's Run path - "Save"
                // in Game Settings must save game settings, not write an SFO.
                let sfo_wired = runner.tool_name == "SFO Editor"
                    && matches!(
                        btn,
                        "Load SFO" | "Save" | "Add Field" | "Delete Field" | "New"
                    );
                if sfo_wired {
                    let res = match btn {
                        "Load SFO" => panels::sfo_load(st),
                        "Save" => panels::sfo_save(st),
                        "Add Field" => panels::sfo_add_field(st),
                        "Delete Field" => panels::sfo_del_field(st),
                        _ => {
                            st.text.clear();
                            st.flags.clear();
                            st.radio.clear();
                            Ok("Cleared all fields".to_string())
                        }
                    };
                    let mut out = lock_runner(&runner.output, "output");
                    *out = match res {
                        Ok(m) => m,
                        Err(e) => format!("ERROR: {}", e),
                    };
                } else if !is_passive_button(btn) {
                    run_now = true;
                }
            }

            // Panel entries are the tool's inputs. Wiring is the explicit
            // per-tool table and nothing else - a control count is not a
            // promise that the order matches. Anything still unbound is drawn
            // as a normal field below, so no tool is left unreachable.
            let covered = apply_panel_bindings(&runner.tool_name, st, &mut runner.fields);
            if !for_shot && covered.len() < runner.fields.len() {
                let n = runner.fields.len() - covered.len();
                let label_w = label_column_width(ui, &runner.fields);
                egui::CollapsingHeader::new(
                    egui::RichText::new(format!("Inputs ({} to fill)", n))
                        .color(egui::Color32::from_rgb(148, 163, 184))
                        .size(12.0),
                )
                .default_open(true)
                .show(ui, |ui| {
                    for (i, (fdef, fval)) in runner.fields.iter_mut().enumerate() {
                        if !covered.contains(&i) {
                            show_field_row(ui, fdef, fval, label_w);
                        }
                    }
                });
            }
        }
    } else {
        // No transcribed panel: this page is built from the field list alone.
        // It still gets a header, because a page that opens with a bare form
        // and no name reads as a fragment rather than a tool.
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            ui.label(
                egui::RichText::new("PS3")
                    .color(accent_text())
                    .size(17.0)
                    .strong(),
            );
            ui.label(
                egui::RichText::new(&runner.tool_name)
                    .color(egui::Color32::from_rgb(226, 232, 240))
                    .size(17.0),
            );
            if !runner.tool_desc.is_empty() {
                ui.label(
                    egui::RichText::new(&runner.tool_desc)
                        .color(egui::Color32::from_rgb(85, 100, 122))
                        .size(11.0),
                );
            }
        });
        ui.add_space(8.0);
        if runner.native_func == "firmware_download" {
            firmware_fields_ui(ui, runner);
        } else {
            show_fields(ui, &mut runner.fields);
        }
    }

    ui.add_space(10.0);

    // One row for the page's actions. Run sits on the left where the eye goes
    // first; Clear is pushed to the far right, because it is the one control
    // here that throws work away and it should not be next to the one that
    // starts it. The old third label ("this panel runs from its own buttons")
    // is gone: the page already shows which button runs it, and a sentence
    // explaining the layout was louder than the layout.
    ui.horizontal(|ui| {
        // Run is drawn only when there is nothing on the form to press. A panel
        // that ships its own action button (`Extract >`, `Save`, `Connect >`)
        // already runs the tool, and the SFO editor does its own file work, so
        // a second Run button under either one only ever said "error".
        let show_run = runner.run_button;
        let is_running = *lock_runner(&runner.running, "running");
        if show_run {
            let run_btn = ui.add_enabled(!is_running, egui::Button::new(
                egui::RichText::new(lang::tr(lang::RUN)).color(ink_on_accent()).size(14.0)
            ).fill(accent()).rounding(6.0).min_size(egui::vec2(80.0, 32.0)));
            if run_btn.clicked() {
                run_now = true;
            }
        }

        // A panel button sets `run_now` further up; honour it whether or not
        // the Run button exists.
        if run_now && !is_running {
            runner.run();
        }

        // A drop that landed in a field starts the tool here. One shot: the flag
        // is cleared whether or not the run goes ahead, so a tool that is still
        // working is never re-entered by a stale drop, and a tool that cannot
        // run (a missing console key, an empty second input) reports that in the
        // output the same way the button would. `drop_runs` is what the page
        // itself said a drop would do, so a fill-only panel stays fill-only.
        if take_autostart(runner, is_running, drop_runs(runner)) {
            runner.run();
        }

        if is_running {
            ui.spinner();
            let pct = *lock_runner(&runner.progress, "progress");
            ui.label(egui::RichText::new(format!("{}%", pct)).color(accent_text()));
        }

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            // No Clear when there is nothing to clear: a button that only ever
            // reports "already empty" is furniture.
            if !lock_runner(&runner.output, "output").is_empty()
                && ui
                    .add(
                        egui::Button::new(
                            egui::RichText::new(lang::tr(lang::CLEAR_OUTPUT))
                                .color(egui::Color32::from_rgb(100, 116, 139))
                                .size(12.0),
                        )
                        .fill(egui::Color32::TRANSPARENT)
                        .stroke(egui::Stroke::NONE)
                        .min_size(egui::vec2(0.0, 24.0)),
                    )
                    .clicked()
            {
                *lock_runner(&runner.output, "output") = String::new();
            }
        });
    });

    ui.add_space(8.0);
    output_console(ui, runner);

    // The drop zone sits in the dead space under the page's own controls, not
    // as a strip across the top. A strip at the top pushed everything down to
    // say something the reader only needs once, and on a page with two fields
    // it was the loudest thing on screen. Down here it fills what is left, the
    // same way the hex editor's empty body does - and on a page that is already
    // full it draws nothing at all, because the fields are the hint.
    drop_zone(ui, runner);

    close
}

/// The output console.
///
/// Two shapes, because "no output yet" and "here is a run" are different
/// screens. An empty console is a single muted line, not a black well the height
/// of three buttons - a pane that says nothing should not take the room of a
/// pane that says something. Once there is text it becomes a real console: dark
/// inset, monospace, scrolling, selectable, capped at 200 px so a long run never
/// pushes the page's own controls out of the window.
fn output_console(ui: &mut egui::Ui, runner: &ToolRunner) {
    let text = lock_runner(&runner.output, "output").clone();
    if text.trim().is_empty() {
        ui.label(
            egui::RichText::new(lang::tr(lang::NO_OUTPUT))
                .color(egui::Color32::from_rgb(71, 85, 105))
                .size(11.5)
                .italics(),
        );
        return;
    }

    egui::Frame::NONE
        .fill(deep())
        .stroke(egui::Stroke::new(1.0, border()))
        .corner_radius(egui::CornerRadius::same(6))
        .inner_margin(egui::Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            egui::ScrollArea::vertical()
                .id_salt("tool_output_console")
                .max_height(200.0)
                .auto_shrink([false, true])
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(&text)
                                .monospace()
                                .size(11.5)
                                .color(egui::Color32::from_rgb(148, 163, 184)),
                        )
                        .selectable(true)
                        .wrap(),
                    );
                });
        });
}

// ── Drag and drop ───────────────────────────────────────────────────
//
// Dropping a path on the window fills the tool's input instead of opening the
// system picker. One rule for every tool: the path goes in the first empty
// input that can take it, and if every input is full the first input is
// overwritten, so dropping again replaces rather than stacks. A folder goes to
// a Dir field, or to a File field whose caption says it takes a folder; a file
// never goes to a Dir field.

/// A page can take a drop when it can hold a path somewhere - in a `FieldDef`,
/// or in a browse box that only exists in the transcribed panel. The hex editor
/// and the SFO editor keep their path in their own state rather than in a
/// `FieldDef`, so they are named here.
fn takes_drop(runner: &ToolRunner) -> bool {
    matches!(runner.native_func.as_str(), "hex_editor" | "sfo_editor_panel")
        || runner.fields.iter().any(|(d, _)| {
            matches!(d.kind, FieldKind::File(_) | FieldKind::Dir | FieldKind::Save(_))
        })
        || panels::panel_for(&runner.tool_name)
            .map(|spec| !panels::path_items(&spec).is_empty())
            .unwrap_or(false)
}

/// What the banner on the page says, from the shape of the page rather than
/// from a `ToolRunner`, so the hex editor's empty state can use the same words
/// without building one.
///
/// Kept beside the handler's own rule so the sentence and the behaviour cannot
/// drift apart: this names the thing, `drop_target_field` is what actually
/// happens when it is released.
fn drop_text_for(
    func: &str,
    has_file: bool,
    has_dir: bool,
    runs: bool,
) -> Option<(&'static str, &'static str)> {
    // What a drop does after it lands is part of the hint, not a surprise: a
    // page that starts working on release says so, and a page that only fills a
    // box does not pretend otherwise.
    let (pick, folder_pick) = if runs {
        (
            lang::tr(lang::RUNS_FIRST),
            lang::tr(lang::RUNS_FOLDER_FIRST),
        )
    } else {
        (
            lang::tr(lang::FILLS_FIRST),
            lang::tr(lang::FILLS_FOLDER_FIRST),
        )
    };
    let (either_pick, either_folder) = if runs {
        (
            lang::tr(lang::RUNS_EITHER),
            lang::tr(lang::RUNS_EITHER_FOLDER),
        )
    } else {
        (
            lang::tr(lang::FILLS_EITHER),
            lang::tr(lang::FILLS_EITHER_FOLDER),
        )
    };
    match func {
        "hex_editor" => Some((
            "Drag and drop a file here",
            "EBOOT.BIN, SELF, ELF or SPRX - it opens here, ready to look at or patch",
        )),
        "sfo_editor_panel" => Some((
            "Drag and drop a PARAM.SFO here",
            "It loads the file and fills the fields below",
        )),
        _ => match (has_file, has_dir) {
            (false, false) => None,
            (true, true) => Some((lang::tr(lang::DRAG_BOTH), either_pick)),
            (false, true) => Some((lang::tr(lang::DRAG_FOLDER), if runs { folder_pick } else { either_folder })),
            (true, false) => Some((lang::tr(lang::DRAG_FILE), pick)),
        },
    }
}

/// Which kinds of path a page has room for, counting the panel's browse boxes
/// as well as the runner's fields. The banner is written from this, so a page
/// whose only browse box lives in the panel still says what it takes.
fn drop_kinds(runner: &ToolRunner) -> (bool, bool) {
    let mut file = runner
        .fields
        .iter()
        .any(|(d, _)| matches!(d.kind, FieldKind::File(_) | FieldKind::Save(_)));
    let mut dir = runner
        .fields
        .iter()
        .any(|(d, _)| matches!(d.kind, FieldKind::Dir));
    if let Some(spec) = panels::panel_for(&runner.tool_name) {
        for (_, label, save, _) in panels::path_items(&spec) {
            if save {
                file = true;
            } else if panels::label_wants_folder(label) {
                dir = true;
            } else {
                file = true;
            }
        }
    }
    (file, dir)
}

fn drop_banner_text(runner: &ToolRunner) -> Option<(&'static str, &'static str)> {
    if !takes_drop(runner) {
        return None;
    }
    let (has_file, has_dir) = drop_kinds(runner);
    drop_text_for(&runner.native_func, has_file, has_dir, drop_runs(runner))
}

/// Whether a drop on this page starts the tool or only fills a box.
///
/// True for every page that draws a Run button, and for the panel pages whose
/// own action button is the tool's one action on the dropped path
/// (`panel_runs_on_drop`) - the eboot family and the single-action inspectors
/// and converters. A panel whose buttons pick between different jobs, or whose
/// run needs inputs a drop cannot supply, stays fill-only.
fn drop_runs(runner: &ToolRunner) -> bool {
    // Answer was computed once in `ToolRunner::new`; this read is the whole
    // hot path.
    runner.runs_on_drop
}

/// Panel pages that start on a drop.
///
/// A page with a transcribed panel and its own action button runs through the
/// same `runner.run()` that button calls, so a drop can press that button for
/// the reader wherever the panel has ONE action on the dropped path. That is
/// the eboot family (Decrypter, Resigner, Firmware Resigner, Info, String
/// Patcher) and the single-action path tools beside it: extract a package,
/// read a content ID, inspect an ISO or EDAT, build an ISO, split a file, pull
/// symbols, verify a game folder, edit an SFB, view a registry, create a
/// PS3_EXTRA tree.
///
/// Left fill-only: pages whose buttons pick between different jobs (PS3
/// Liberator's modes, PS2 Classics Crypt, Web Debugger, PS1 Mem Card Manager,
/// BdEmu Partition Tool, lastGAME Customizer, RetroXMB Creator, Game Settings,
/// Games Database), pages that need an address or an output name a drop cannot
/// supply (FTP Client, FTP Data Sync, NET Server, Cover Uploader, mmTM Theme
/// Install, PBP Packer, XMB XML Generator), and the SFO editor, whose buttons
/// do their own file work.
fn panel_runs_on_drop(func: &str) -> bool {
    matches!(
        func,
        "eboot_resign"
            | "eboot_decrypt"
            | "eboot_fw_resign"
            | "eboot_info"
            | "eboot_string_patch"
            | "pkg_extract"
            | "pkg_contentid"
            | "iso_inspect"
            | "iso_build"
            | "file_split"
            | "edat_inspect"
            | "get_symbols"
            | "game_integrity"
            | "sfb_edit"
            | "registry_read"
            | "create_ps3_extra"
    )
}

/// Consumes the run a drop armed. Returns true when this frame starts the tool.
///
/// One shot whether or not it fires: a drop that could not start - the tool is
/// still working, or this page cannot start from a drop - is spent here, so it
/// can never fire late against a form the reader has since changed. The flag
/// is cleared before the check for that reason, not after it.
fn take_autostart(runner: &mut ToolRunner, is_running: bool, can_run: bool) -> bool {
    if !runner.autostart {
        return false;
    }
    runner.autostart = false;
    !is_running && can_run
}

/// The drop zone itself.
///
/// A panel in the empty space the page's own controls leave behind, framed in
/// the same cyan the app uses for live controls. While files are held over the
/// window it fills in and thickens, so a reader who is mid-drag can see the page
/// is armed before they let go. The line inside names what the release will do.
///
/// Height is the leftover space, clamped: a page with a couple of fields gets a
/// box roughly the size of the hex editor's, a page that already fills the
/// window gets nothing. A 58 px strip across the top - where this used to live -
/// said the same thing while pushing every control down and reading as the
/// loudest element on a two-field form.
fn drop_zone(ui: &mut egui::Ui, runner: &ToolRunner) {
    let Some((line, sub)) = drop_banner_text(runner) else {
        return;
    };

    // Below this there is no room for a panel, only a sliver. Say nothing: the
    // inputs are right there, and a squeezed box reads as a broken widget.
    const MIN_H: f32 = 96.0;
    const MAX_H: f32 = 150.0;

    let outer_width = ui.available_width().max(240.0);
    let leftover = ui.available_height();
    // The gap above the panel is real height, not padding drawn on top of the
    // next widget: a page whose last control is the output console ends in a
    // filled box, and a filled box with 2 px under it reads as one surface with
    // a seam. Budget the gap first, then decide whether a panel still fits.
    const GAP: f32 = 22.0;
    const BELOW: f32 = 12.0;
    if !(leftover >= MIN_H + GAP + BELOW) {
        return;
    }
    // Inset from the page edges rather than full-bleed, and capped: this is a
    // hint that the page takes a drop, not a workspace. It used to grow to
    // 340 px and became the largest thing on a two-field page.
    ui.add_space(GAP);
    // Measured against the page rect, not `available_width()`: a page that
    // indents its fields (or has a scrollbar) reports a narrower available
    // width, and centring on that pushed the panel off the column by up to
    // 17 px. The panel is centred on the page, so measure the page.
    let page = ui.max_rect();
    let width = (page.width() - 24.0).clamp(240.0, 720.0);
    let height = (leftover - GAP - BELOW).clamp(MIN_H, MAX_H);

    // Sit the panel in the middle of what is left, not on the first line of it.
    // Two fields and a console leave 400-500 px of dead space on most pages;
    // a panel pinned to the top of that reads as an unfinished layout, and the
    // one thing the page is inviting a drop into ends up nearest the controls
    // and furthest from the eye. `slot` is the leftover minus the gap above and
    // the floor stop below, so centring inside it can never close the gap.
    let slot = (leftover - GAP - BELOW).min(1400.0);
    let (outer, _) =
        ui.allocate_exact_size(egui::vec2(outer_width, slot), egui::Sense::hover());
    let rect = egui::Rect::from_center_size(
        egui::pos2(page.center().x, outer.center().y),
        egui::vec2(width, height),
    );

    let hovering = ui.ctx().input(|i| !i.raw.hovered_files.is_empty());
    let (fill, edge, weight) = if hovering {
        (
            accent_hover_bg(),
            accent_text(),
            1.5,
        )
    } else {
        (
            deep(),
            with_alpha(accent_text(), 70),
            1.0,
        )
    };

    let painter = ui.painter();
    painter.rect_filled(rect, 8.0, fill);
    painter.rect_stroke(
        rect,
        8.0,
        egui::Stroke::new(weight, edge),
        egui::StrokeKind::Inside,
    );
    painter.text(
        rect.center() - egui::vec2(0.0, 9.0),
        egui::Align2::CENTER_CENTER,
        line,
        egui::FontId::proportional(15.0),
        egui::Color32::from_rgb(203, 213, 225),
    );
    if !sub.is_empty() {
        painter.text(
            rect.center() + egui::vec2(0.0, 10.0),
            egui::Align2::CENTER_CENTER,
            sub,
            egui::FontId::proportional(11.0),
            egui::Color32::from_rgb(85, 100, 122),
        );
    }
}

/// The hex editor's empty body, as a drop target.
///
/// A dashed-looking framed panel in the middle of the dead space, with the same
/// words the strip uses. Drawn rather than laid out as widgets: it is one
/// surface, and a grid of labels inside a scrolling area would have to be
/// measured to stay centred.
fn hex_drop_zone(ui: &mut egui::Ui, dim: egui::Color32) {
    let (line, sub) = drop_text_for("hex_editor", false, false, false)
        .unwrap_or(("Drag and drop a file here", ""));

    let avail = ui.available_rect_before_wrap();
    let width = (avail.width() - 24.0).clamp(240.0, 720.0);
    let height = (avail.height() - 16.0).clamp(140.0, 320.0);
    let size = egui::vec2(width, height);
    // Centred in the space that is left, not centred in the window: the
    // toolbar above owns the top of the page.
    let rect = egui::Rect::from_center_size(avail.center(), size);

    let painter = ui.painter();
    painter.rect_filled(rect, 10.0, deep());
    painter.rect_stroke(
        rect,
        10.0,
        egui::Stroke::new(1.5, with_alpha(accent_text(), 190)),
        egui::StrokeKind::Inside,
    );
    painter.text(
        rect.center() - egui::vec2(0.0, 14.0),
        egui::Align2::CENTER_CENTER,
        line,
        egui::FontId::proportional(20.0),
        egui::Color32::from_rgb(226, 232, 240),
    );
    if !sub.is_empty() {
        painter.text(
            rect.center() + egui::vec2(0.0, 14.0),
            egui::Align2::CENTER_CENTER,
            sub,
            egui::FontId::proportional(12.5),
            dim,
        );
    }

    // Consume the space the panel occupies so nothing below is laid out over it.
    ui.allocate_space(egui::vec2(avail.width(), height + 16.0));
}

fn drop_kind_rank(kind: &FieldKind, label: &str, is_dir: bool) -> Option<u8> {
    match kind {
        FieldKind::File(_) => {
            if !is_dir || label.to_ascii_lowercase().contains("folder") {
                Some(0)
            } else {
                None
            }
        }
        FieldKind::Dir => {
            if is_dir {
                Some(0)
            } else {
                None
            }
        }
        FieldKind::Save(_) => {
            if is_dir {
                None
            } else {
                Some(1)
            }
        }
        _ => None,
    }
}

fn drop_field_is_empty(fv: &FieldValue) -> bool {
    match fv {
        FieldValue::Text(s) => s.trim().is_empty(),
        FieldValue::Bool(_) => true,
    }
}

/// The field-only rule, kept as the documented contract the field tests pin.
/// The live router is `drop_targets`, which ranks panel boxes and fields in one
/// list; this is the same ranking with the panel left out.
#[cfg(test)]
fn drop_target_field(fields: &[(FieldDef, FieldValue)], is_dir: bool) -> Option<usize> {
    let mut best: Option<(u8, u8, usize)> = None;
    for (ix, (fdef, fval)) in fields.iter().enumerate() {
        let Some(rank) = drop_kind_rank(&fdef.kind, fdef.label, is_dir) else {
            continue;
        };
        let key = (rank, if drop_field_is_empty(fval) { 0u8 } else { 1u8 }, ix);
        if best.map_or(true, |b| key < b) {
            best = Some(key);
        }
    }
    best.map(|(_, _, ix)| ix)
}

fn panel_text_id_for(tool: &str, label: &str) -> Option<&'static str> {
    panel_bindings(tool).iter().find_map(|b| match b {
        PanelBind::Text { field, id } if *field == label => Some(*id),
        _ => None,
    })
}

/// The reverse of `panel_text_id_for`: the `FieldDef` label a panel box feeds,
/// when that box is wired at all.
fn panel_field_for(tool: &str, id: &str) -> Option<&'static str> {
    panel_bindings(tool).iter().find_map(|b| match b {
        PanelBind::Text { field, id: fid } if *fid == id => Some(*field),
        _ => None,
    })
}

/// One place a dropped path can land.
///
/// A panel browse box and its `FieldDef` are the same input seen twice, so a
/// target can name both and the fill writes both. A box with no binding names
/// only the panel id; a field with no box names only the field.
struct DropTarget {
    rank: u8,
    filled: bool,
    order: usize,
    panel_id: Option<&'static str>,
    field_ix: Option<usize>,
}

/// Every place on the open page a path could land, in the order the page draws
/// them, best first when ranked by `(rank, filled, order)`.
///
/// The panel comes first because it is what the reader is looking at: a box
/// drawn on the panel but missing from `panel_bindings` used to be invisible to
/// the drop router, so the path went into a field that was drawn underneath it
/// and the box the reader aimed at stayed empty.
fn drop_targets(
    runner: &ToolRunner,
    is_dir: bool,
    spec: Option<&panels::PanelSpec>,
) -> Vec<DropTarget> {
    let mut out: Vec<DropTarget> = Vec::new();
    let mut covered: Vec<usize> = Vec::new();

    if let Some(spec) = spec {
        for (id, label, save, def) in panels::path_items(spec) {
            let rank = if save {
                // A Save box is an output: a file can still go there when
                // nothing else is open, a folder never does.
                if is_dir {
                    continue;
                }
                1
            } else if is_dir {
                if panels::label_wants_folder(label) {
                    0
                } else {
                    continue;
                }
            } else {
                0
            };
            let field_ix = panel_field_for(&runner.tool_name, id)
                .and_then(|l| runner.fields.iter().position(|(d, _)| d.label == l));
            if let Some(ix) = field_ix {
                covered.push(ix);
            }
            let filled = !def.trim().is_empty()
                || runner
                    .panel
                    .as_ref()
                    .map(|st| !st.text_of(id).trim().is_empty())
                    .unwrap_or(false);
            out.push(DropTarget {
                rank,
                filled,
                order: out.len(),
                panel_id: Some(id),
                field_ix,
            });
        }
    }

    for (ix, (fdef, fval)) in runner.fields.iter().enumerate() {
        if covered.contains(&ix) {
            continue;
        }
        let Some(rank) = drop_kind_rank(&fdef.kind, fdef.label, is_dir) else {
            continue;
        };
        out.push(DropTarget {
            rank,
            filled: !drop_field_is_empty(fval),
            order: out.len(),
            panel_id: None,
            field_ix: Some(ix),
        });
    }

    out
}

/// The target a release will use: the best-ranked empty input, falling back to
/// the best-ranked input so a second drop replaces instead of stacking.
fn drop_target(
    runner: &ToolRunner,
    is_dir: bool,
    spec: Option<&panels::PanelSpec>,
) -> Option<DropTarget> {
    let targets = drop_targets(runner, is_dir, spec);
    targets
        .into_iter()
        .min_by_key(|t| (t.rank, if t.filled { 1u8 } else { 0u8 }, t.order))
}

/// Put a derived output path back into the panel box that owns it.
///
/// The panel paints from its own text, and the binding copies panel -> field
/// after the frame is drawn. A path derived only in the field is therefore
/// erased by an empty panel box, or by whatever a picker left in it - which is
/// how a decrypter ended up writing EBOOT.BIN. This keeps the two saying the
/// same thing before anything is drawn or run.
fn sync_output_to_panel(runner: &mut ToolRunner, label: &str) {
    let Some(id) = panel_text_id_for(&runner.tool_name, label) else {
        return;
    };
    let value = runner.fields.iter().find_map(|(d, v)| {
        if d.label != label {
            return None;
        }
        match v {
            FieldValue::Text(s) => Some(s.clone()),
            _ => None,
        }
    });
    let Some(value) = value else { return; };
    if let Some(st) = runner.panel.as_mut() {
        st.set_text(id, &value);
    }
}

/// The file name alone, for a note that already says which tool it went into.
fn file_name(p: &std::path::Path) -> String {
    p.file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| p.display().to_string())
}

/// Shorten a long path from the left, keeping the tail.
///
/// The tail of a path is the identifying part - the exe name, the folder that
/// matters - and a full `C:\Users\...\target\release\ps3_aio.exe` in an 11 px
/// monospace label pushes a window wider than the table under it. Counted in
/// chars, not bytes, so a non-ASCII profile name cannot be cut mid-character.
fn elide_left(s: &str, max_chars: usize) -> String {
    let n = s.chars().count();
    if n <= max_chars {
        return s.to_string();
    }
    // The dots and the space are part of the budget, not on top of it: a
    // caller asking for 20 gets a 20-char string that ends in the part that
    // identifies it.
    let prefix = "... ";
    if max_chars <= prefix.len() {
        return ".".repeat(max_chars);
    }
    let keep = max_chars - prefix.len();
    let tail: String = s.chars().skip(n - keep).collect();
    // A space after the dots: a path tail keeps its own separators, and
    // `... \release\ps3_aio.exe` does not run into the word before it.
    format!("{}{}", prefix, tail)
}

/// Put a path in a runner's first output field - the one a tool would write to.
///
/// Only the `Save` fields are candidates: filling an input with the job's output
/// path would silently point a tool at the wrong file. Returns false when the
/// tool has no output field, so a job file asking for one says so instead of
/// pretending.
fn fill_output_field(runner: &mut ToolRunner, value: &str) -> bool {
    for (fdef, fval) in runner.fields.iter_mut() {
        if matches!(fdef.kind, FieldKind::Save(_)) {
            if let FieldValue::Text(s) = fval {
                *s = value.to_string();
                return true;
            }
        }
    }
    false
}

/// Put one dropped path into a runner. Returns a note for the output console
/// when the tool did its own work with the path (the SFO editor loads on drop).
fn drop_fill_runner(runner: &mut ToolRunner, path: &std::path::Path) -> Option<String> {
    if runner.native_func == "hex_editor" {
        let _ = hex_load_file(path);
        return None;
    }

    let text = path.to_string_lossy().to_string();
    let is_dir = path.is_dir();

    if runner.native_func == "sfo_editor_panel" {
        if let Some(st) = runner.panel.as_mut() {
            st.set_text("sfo_path", &text);
            let res = panels::sfo_load(st);
            return Some(match res {
                Ok(m) => m,
                Err(e) => format!("ERROR: {}", e),
            });
        }
    }

    // `panel_for` builds a fresh spec from a static table; the router needs it
    // even on the first frame, before any panel state exists.
    let spec = panels::panel_for(&runner.tool_name);
    let Some(target) = drop_target(runner, is_dir, spec.as_ref()) else {
        return None;
    };

    if let Some(ix) = target.field_ix {
        if let FieldValue::Text(s) = &mut runner.fields[ix].1 {
            *s = text.clone();
        }
    }
    // The panel paints from its own text every frame, so the drop has to land
    // in the panel state too or the next frame wipes it. A box that is not
    // bound to any field still gets the path: it is the box the reader aimed
    // at, and leaving it empty is the drop silently not happening.
    if let Some(id) = target.panel_id {
        if let Some(st) = runner.panel.as_mut() {
            st.set_text(id, &text);
        }
    }
    // The path is in the field, so the next frame runs the tool. Panel pages
    // whose action button is the tool's one action on this path arm the run
    // too; pages whose buttons pick between different jobs stay fill-only.
    runner.autostart = drop_runs(runner);
    None
}

/// Load a file into the hex editor state. Shared by the Open button and a
/// dropped file so both reset the same per-file state - hits, undo history and
/// scroll target all belong to the file that just closed.
fn hex_load_into(st: &mut HexState, p: &std::path::Path) -> String {
    match std::fs::read(p) {
        Ok(d) => {
            st.data = d;
            st.path = Some(p.to_path_buf());
            st.dirty = false;
            st.cursor = 0;
            st.byte_in.clear();
            st.hits.clear();
            st.hit_len = 0;
            st.hits_for.clear();
            st.hit_i = 0;
            st.scroll_to_row = None;
            st.undo.clear();
            st.redo.clear();
            st.sel_anchor = None;
            st.nib_hi = true;
            st.status = "loaded".to_string();
        }
        Err(e) => st.status = format!("open failed: {}", e),
    }
    st.status.clone()
}

fn hex_load_file(p: &std::path::Path) -> String {
    let mut st = HEX_STATE.lock().unwrap();
    hex_load_into(&mut st, p)
}

#[cfg(test)]
mod hex_edit_tests {
    use super::*;

    /// A state with no file behind it, built from the same definition the app
    /// uses so a new field cannot be forgotten here.
    fn state(data: &[u8]) -> HexState {
        HexState { data: data.to_vec(), ..hex_state_new() }
    }

    #[test]
    fn an_overwrite_undoes_and_redoes() {
        let mut s = state(&[0x10, 0x20, 0x30]);
        hex_splice(&mut s, 1, 1, vec![0xaa]).unwrap();
        assert_eq!(s.data, vec![0x10, 0xaa, 0x30]);
        assert!(s.dirty);

        hex_replay(&mut s, false);
        assert_eq!(s.data, vec![0x10, 0x20, 0x30]);

        hex_replay(&mut s, true);
        assert_eq!(s.data, vec![0x10, 0xaa, 0x30]);
    }

    #[test]
    fn consecutive_byte_writes_are_one_undo_step() {
        // Typing eight hex digits is four byte writes; a reader expects one
        // Ctrl+Z to take them all back.
        let mut s = state(&[0, 0, 0, 0]);
        for i in 0..4 {
            hex_splice(&mut s, i, 1, vec![(i as u8) + 1]).unwrap();
        }
        assert_eq!(s.data, vec![1, 2, 3, 4]);
        assert_eq!(s.undo.len(), 1);
        hex_replay(&mut s, false);
        assert_eq!(s.data, vec![0, 0, 0, 0]);
    }

    #[test]
    fn insert_and_delete_restore_the_length() {
        let mut s = state(&[1, 2, 3]);
        hex_insert_byte(&mut s, 1).unwrap();
        assert_eq!(s.data, vec![1, 0, 2, 3]);
        hex_replay(&mut s, false);
        assert_eq!(s.data, vec![1, 2, 3]);

        hex_splice(&mut s, 1, 1, Vec::new()).unwrap();
        assert_eq!(s.data, vec![1, 3]);
        hex_replay(&mut s, false);
        assert_eq!(s.data, vec![1, 2, 3]);
    }

    #[test]
    fn a_write_past_the_end_is_refused_not_grown() {
        // Growing the buffer by accident would shift every offset in an ELF
        // without the reader ever asking for it.
        let mut s = state(&[1, 2]);
        assert!(hex_splice(&mut s, 1, 2, vec![9, 9]).is_err());
        assert_eq!(s.data, vec![1, 2]);
        assert!(s.undo.is_empty());
    }

    #[test]
    fn nibble_typing_builds_a_byte_then_advances() {
        let mut s = state(&[0x7f, 0x00]);
        hex_type_nibble(&mut s, 0, 4);
        assert_eq!(s.data[0], 0x4f, "high nibble replaces the top half only");
        assert_eq!(s.cursor, 0, "the cursor stays until the byte is complete");
        hex_type_nibble(&mut s, 0, 5);
        assert_eq!(s.data[0], 0x45);
        assert_eq!(s.cursor, 1, "the second digit completes the byte");
        assert!(s.nib_hi, "the next byte starts on its high nibble");
    }

    #[test]
    fn a_selection_reads_as_a_range_in_both_directions() {
        // Dragging backwards is as valid as dragging forwards; the range is
        // ordered, so the fill and delete paths never see a reversed pair.
        let mut s = state(&[0; 8]);
        s.cursor = 5;
        s.sel_anchor = Some(2);
        assert_eq!(hex_sel(&s), Some((2, 5)));
        // Walking the cursor past the anchor crosses the range without
        // reversing it.
        s.cursor = 1;
        assert_eq!(hex_sel(&s), Some((1, 2)));
        s.sel_anchor = Some(1);
        assert_eq!(hex_sel(&s), None, "a one-byte selection is no selection");
    }

    #[test]
    fn text_typing_overwrites_forward_without_changing_length() {
        // The text column is an overwrite, the same way a text editor in
        // overwrite mode behaves. Growing the file stays the Insert button's
        // job, where the reader is asking for it by name.
        let mut s = state(b"................");
        let next = hex_write_text(&mut s, 4, "ELF").unwrap();
        assert_eq!(next, 7, "the caret lands after what was typed");
        assert_eq!(&s.data[4..7], b"ELF");
        assert_eq!(s.data.len(), 16, "length is untouched");
    }

    #[test]
    fn text_typing_stops_at_the_last_byte_instead_of_refusing() {
        // Typing next to the end has to write the bytes that fit. A refusal here
        // would leave the reader unable to edit the last few bytes of any file
        // through the text column at all.
        let mut s = state(b"abcd");
        let next = hex_write_text(&mut s, 2, "XYZW").unwrap();
        assert_eq!(next, 4);
        assert_eq!(s.data, b"abXY");
    }

    #[test]
    fn text_typing_refuses_what_the_column_cannot_show() {
        // A byte outside 0x20..0x7F renders as '.', so writing one through this
        // path would be an edit with no visible result. Refused with a reason.
        let mut s = state(b"aaaa");
        assert!(hex_write_text(&mut s, 0, "\u{7f}").is_err());
        assert!(hex_write_text(&mut s, 0, "\u{ff}").is_err());
        assert_eq!(s.data, b"aaaa", "a refused write touches nothing");
    }

    #[test]
    fn text_typing_past_the_end_is_refused_with_an_offset() {
        let mut s = state(b"aa");
        let e = hex_write_text(&mut s, 2, "x").unwrap_err();
        assert!(e.contains("0x2"), "the message names where it stopped: {e}");
    }

    #[test]
    fn text_typing_is_undoable_like_any_other_edit() {
        // One splice, one undo entry - the text column must not get its own
        // private path through the buffer.
        let mut s = state(b"abcd");
        hex_write_text(&mut s, 1, "ZZ").unwrap();
        assert_eq!(s.data, b"aZZd");
        assert_eq!(s.undo.len(), 1);
        hex_replay(&mut s, false);
        assert_eq!(s.data, b"abcd", "undo walks the text edit back too");
    }
}

#[cfg(test)]
mod credit_tests {
    use super::*;

    #[test]
    fn every_credit_line_names_a_thing_and_a_person() {
        // A blank half in the table renders as a row that credits nobody, which
        // is worse than the row not existing.
        assert!(!CREDITS.is_empty());
        for (section, rows) in CREDITS {
            assert!(!section.trim().is_empty(), "unnamed section");
            assert!(!rows.is_empty(), "section with no rows: {section}");
            for (what, who) in rows.iter() {
                assert!(!what.trim().is_empty(), "row with no subject in {section}");
                assert!(!who.trim().is_empty(), "row with no author in {section}");
            }
        }
    }

    #[test]
    fn the_toolset_itself_is_credited_first() {
        // The original author and this port are the two lines a reader looks
        // for, and they belong at the top of the list rather than buried.
        let (section, rows) = CREDITS[0];
        assert_eq!(section, "Toolset");
        assert!(rows.iter().any(|(_, who)| who.contains("Aldostools")));
        assert!(rows.iter().any(|(_, who)| who.contains("ElonTusk")));
    }
    #[test]
    fn no_credit_row_repeats_its_label_within_a_section() {
        // Two rows reading "Credits" is a rendering bug to the reader, not two
        // separate attributions. Labels have to differ.
        for (section, rows) in CREDITS {
            for (i, (what, _)) in rows.iter().enumerate() {
                for (j, (other, _)) in rows.iter().enumerate() {
                    if i != j {
                        assert_ne!(what, other, "duplicate label in {section}");
                    }
                }
            }
        }
    }

    #[test]
    fn the_credits_window_opens_by_naming_the_original_author() {
        // The sidebar footer no longer carries an author line - it sat next to
        // the link that opens this window, saying the same thing twice. That
        // makes the credits window the only attribution in the product, so the
        // name has to be here twice over: in the opening line and as a row in
        // the table itself.
        assert!(CREDITS_BY.contains("Aldostools"));
        assert!(!CREDITS_BY.trim().is_empty());
        assert!(!CREDITS_BY_NOTE.trim().is_empty());
        assert!(CREDITS_BY_NOTE.contains("ElonTusk"));

        // The table has to name him too, not just the line above it: a reader
        // scanning the list for the original author should find a row.
        let named = CREDITS.iter().any(|(_, rows)| {
            rows.iter().any(|(what, who)| {
                who.contains("Aldostools") || what.contains("Aldostools")
            })
        });
        assert!(named, "the credits table no longer names Aldostools in any row");
    }

    #[test]
    fn every_whats_new_entry_says_something() {
        // A blank bullet renders as a lone dash, which reads as a rendering
        // bug rather than a release note. A blank group is a heading over
        // nothing, which is worse.
        assert!(!CHANGELOG.is_empty());
        for release in CHANGELOG {
            assert!(
                release.version.starts_with('v'),
                "version not prefixed: {}",
                release.version
            );
            assert!(
                !release.lede.trim().is_empty(),
                "no lede for {}",
                release.version
            );
            assert!(!release.groups.is_empty(), "no groups for {}", release.version);
            for (name, notes) in release.groups {
                assert!(!name.trim().is_empty(), "unnamed group in {}", release.version);
                assert!(!notes.is_empty(), "group '{name}' has no notes");
                for note in notes.iter() {
                    assert!(
                        !note.trim().is_empty(),
                        "empty note in '{}' ({})",
                        name,
                        release.version
                    );
                }
            }
        }
    }

    #[test]
    fn the_window_icon_matches_its_declared_size() {
        // `ICON_SIDE` is what hand-written constants guess with; the blob is
        // what is actually in the binary. If they disagree egui reads the
        // pixels at the wrong stride and the icon comes out sheared, which is
        // the kind of thing that ships because nobody looks at the title bar.
        let icon = window_icon();
        assert_eq!(
            icon.rgba.len(),
            (ICON_SIDE as usize) * (ICON_SIDE as usize) * 4,
            "assets/icon-256.z does not inflate to {ICON_SIDE}x{ICON_SIDE} RGBA"
        );
        assert_eq!(icon.width, ICON_SIDE);
        assert_eq!(icon.height, ICON_SIDE);
        // The inflated icon equals the raw source asset when it is on hand.
        let raw = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("assets").join("icon-256.rgba");
        if let Ok(raw) = std::fs::read(raw) {
            assert_eq!(icon.rgba, raw, "icon-256.z and icon-256.rgba diverged");
        }
    }

    #[test]
    fn the_catalogue_is_large_enough_to_advertise() {
        // `--run tool_count` publishes this number on the download page. A
        // catalogue that quietly shrank would still print a plausible figure,
        // so the floor is asserted rather than trusted.
        let n = all_tools().len();
        assert!(n >= 90, "the catalogue fell to {n} tools");
    }

    #[test]
    fn the_newest_release_is_listed_first() {
        // The window renders top to bottom, so the head of the table is what a
        // reader sees without scrolling.
        //
        // Pinned to the manifest rather than a literal: the head entry is the
        // one a bump has to touch, and a hardcoded string here just means the
        // bump fails in a test that has nothing to do with versions. Comparing
        // against the release label rather than the major means a staged build
        // can head the list with its stage word, which is what a beta should
        // show.
        assert_eq!(CHANGELOG[0].version, update::release_label());
    }

    #[test]
    fn the_window_title_names_the_running_build() {
        // The title is the only always-visible answer to "did the update land".
        // If it stops tracking APP_VERSION it becomes a lie that looks like
        // evidence, which is worse than having no version there at all.
        let title = window_title();
        let declared = update::release_label();
        assert!(title.contains(&declared), "title '{title}' omits {declared}");
        assert!(title.starts_with("PS3 All-in-One Toolset"), "title '{title}' lost the product name");
        // Every numeric component survives: "1.0.3-beta" renders as
        // "v1.0.3 Beta", not "v1.0 Beta". Two builds a patch apart must not
        // print the same label, or the title cannot prove a swap landed.
        assert!(
            declared.split(' ').next().unwrap_or("").matches('.').count() >= 2,
            "'{declared}' is not a full three-part version"
        );
        // Three components in, the short form out: "1.0.3-beta" must not render
        // as "1.0.3-beta" or as "1.0.3". The stage word is the only suffix the
        // title is allowed to carry.
        assert!(!title.contains(update::APP_VERSION), "title '{title}' is the raw manifest");
        assert!(!title.contains("0-beta"), "title '{title}' leaked the manifest suffix");
    }
}

#[cfg(test)]
mod hex_scroll_tests {
    use super::*;

    /// What `ScrollArea::show_rows` does to an offset: it adds the row gap to
    /// the height it was given, then divides the viewport by that. Reproduced
    /// here so the test measures the same thing the widget will.
    fn visible_rows(offset: f32, row_h_sans_gap: f32, gap: f32, view_h: f32) -> (usize, usize) {
        let stride = row_h_sans_gap + gap;
        let min_row = (offset / stride).floor() as usize;
        let max_row = ((offset + view_h) / stride).ceil() as usize;
        (min_row, max_row.max(min_row + 1))
    }

    #[test]
    fn the_gap_belongs_to_one_number_not_two() {
        // The bug in one line: a 23 px stride handed to show_rows as the
        // no-gap height made it believe rows were 26 px, so a request for row
        // 100_000 landed on row 88_461. Every jump was 11.5% short and the
        // error grew with distance, which is why a hit near the end of the
        // file looked like the view had gone to the bottom.
        let gap = 3.0;
        let stride = 23.0;
        let row_h = stride - gap;

        let row = 110_958usize;
        let view_h = 500.0;
        let off = hex_scroll_offset(row, stride, 119_195, gap, view_h);
        let (first, last) = visible_rows(off, row_h, gap, view_h);
        assert!(
            (first..last).contains(&row),
            "hit row {row} outside visible {first}..{last}"
        );

        // The wrong call: the stride passed as the no-gap height.
        let (bad_first, bad_last) = visible_rows(off, stride, gap, view_h);
        assert!(
            !(bad_first..bad_last).contains(&row),
            "the double-counted gap must visibly miss, or this test proves nothing"
        );
    }

    #[test]
    fn the_hit_sits_above_the_middle_not_at_the_top() {
        // Context above the hit is the reason for the 0.4 offset: a row pinned
        // to the very top has no visible neighbourhood, and this is a hex dump,
        // so the neighbourhood is the point.
        let gap = 3.0;
        let stride = 23.0;
        let view_h = 500.0;
        let row = 5000usize;
        let off = hex_scroll_offset(row, stride, 100_000, gap, view_h);
        let (first, _) = visible_rows(off, stride - gap, gap, view_h);
        let rows_above = row - first;
        // 0.4 * 500 / 23 = 8.7 rows of requested lead-in; the row index is
        // floored so the hit sits on the ninth row down. Pinned to the top the
        // reader would have no context above a hit, and this is a hex dump.
        assert_eq!(rows_above, 9, "the floor of 8.7 rows of lead-in");
    }

    #[test]
    fn the_first_row_never_scrolls_negative() {
        let off = hex_scroll_offset(0, 23.0, 10, 3.0, 500.0);
        assert_eq!(off, 0.0);
    }

    #[test]
    fn the_last_row_never_scrolls_past_the_content() {
        // total_rows * stride - gap is the real content height; the clamp has to
        // stop there or the last page shows blank space below the final row.
        let gap = 3.0;
        let stride = 23.0;
        let total = 100usize;
        let view_h = 500.0;
        let off = hex_scroll_offset(total - 1, stride, total, gap, view_h);
        let content = total as f32 * stride - gap;
        assert!((off - (content - view_h)).abs() < 0.01);
        let (first, last) = visible_rows(off, stride - gap, gap, view_h);
        assert_eq!(last, total, "the final row must be reachable");
        assert!(first < total);
    }
}

#[cfg(test)]
mod launch_gate_tests {
    use super::*;

    #[test]
    fn an_external_tool_is_not_launchable() {
        // The row exists so the catalogue is honest, but the button must not
        // light up. This is the whole point of the change: an external tool
        // that launches and then fails is worse than one that says why.
        assert!(external_reason("gui:PS3RIP.EXE").is_some());
        assert!(external_reason("exe:some_tool.exe").is_some());
    }

    #[test]
    fn a_native_tool_is_launchable() {
        // Every native path has to stay launchable - a gate that catches the
        // native tools would be a regression dressed as a fix.
        for func in ["pkg_extract", "iso_build", "sfo_edit", "eboot_brute"] {
            assert!(external_reason(func).is_none(), "{func} must stay launchable");
        }
    }

    #[test]
    fn the_dispatcher_refuses_an_external_tool_even_without_a_click() {
        // The gate lives in run_native_func, not only in the paint code, so a
        // script or a stale saved form cannot bypass it.
        let e = run_native_func("gui:PS3RIP.EXE", &[], &[], &|_, _| {}).unwrap_err();
        assert!(e.contains("External"), "unexpected message: {e}");
    }

    #[test]
    fn no_tool_on_the_wall_is_external_any_more() {
        // PS3RIP used to be the one external row: a wrapper around a VB6 EXE
        // that trimmed a backup by pattern. It is native now, so the wall has
        // no greyed rows at all. If a second external tool is ever added, this
        // fails and the author has to justify the row in its description.
        let ext: Vec<_> = all_tools()
            .into_iter()
            .filter(|t| external_reason(t.native_func).is_some())
            .collect();
        assert_eq!(
            ext.len(),
            0,
            "every row must run natively: {:?}",
            ext.iter().map(|t| t.name).collect::<Vec<_>>()
        );
        // The gate itself has to keep working for a future external tool, so it
        // is still exercised by name rather than removed.
        assert!(external_reason("gui:SOMETHING.EXE").is_some());
    }

    /// The filter specs on the tools are written the way a Windows dialog reads
    /// them, and rfd wants bare extensions. This pins the translation, because
    /// getting it wrong is invisible: a bad filter shows fewer files rather than
    /// failing, and a bad save filter writes a file with no extension.
    #[test]
    fn a_windows_filter_pattern_becomes_bare_extensions() {
        assert_eq!(filter_exts("*.rif;*.RIF"), vec!["rif", "RIF"]);
        assert_eq!(filter_exts("*.self *.sprx *.SELF"), vec!["self", "sprx", "SELF"]);
        assert_eq!(filter_exts("*.psarc;*.mself"), vec!["psarc", "mself"]);
        assert_eq!(filter_exts("*.iso"), vec!["iso"]);
        // The catch-all stays a catch-all.
        assert_eq!(filter_exts("*.*"), vec!["*"]);
        assert_eq!(filter_exts("*"), vec!["*"]);
        // rfd cannot express a bare name pattern; `*.keys*` would match nothing,
        // so it must fall back to showing everything.
        assert_eq!(filter_exts("keys*"), vec!["*"]);
        assert_eq!(filter_exts(""), vec!["*"]);
    }

    /// Every File and Save field on the wall must survive the translation with a
    /// real extension, or its Browse button is decorative. A pattern rfd cannot
    /// express is the one allowed exception, and it is pinned by name so a new
    /// field cannot quietly lose its filter.
    #[test]
    fn every_file_field_on_the_wall_filters_on_something() {
        let mut unfiltered: Vec<String> = Vec::new();
        for tool in all_tools() {
            for f in &tool.fields {
                let spec: &[(&'static str, &'static str)] = match &f.kind {
                    FieldKind::File(s) | FieldKind::Save(s) => s,
                    _ => continue,
                };
                if spec.is_empty() {
                    continue;
                }
                let exts = filter_exts(spec[0].1);
                assert!(
                    !exts.is_empty(),
                    "{} / {} has no usable filter",
                    tool.name, f.label
                );
                if exts.len() == 1 && exts[0] == "*" {
                    unfiltered.push(format!("{} / {}", tool.name, f.label));
                    continue;
                }
                for e in &exts {
                    assert!(
                        !e.contains('*') && !e.contains('.'),
                        "{} / {} produced a broken extension {:?}",
                        tool.name, f.label, e
                    );
                }
            }
        }
        assert_eq!(
            unfiltered,
            Vec::<String>::new(),
            "a file field stopped filtering on anything: {:?}",
            unfiltered
        );
    }

    /// A `ToolDef` naming a `native_func` the dispatcher does not handle is a
    /// tool that offers Launch and then fails with "Unknown function" the
    /// moment it is clicked. Nothing else catches that, so the arm set is read
    /// back out of the source and checked against every tool on the wall.
    #[test]
    fn every_native_func_on_the_wall_has_a_dispatcher_arm() {
        let src = include_str!("main.rs");
        let start = src.find("fn run_native_func").expect("dispatcher present");
        let body = &src[start..];
        let arms: Vec<&str> = body
            .match_indices("        \"")
            .filter_map(|(i, _)| {
                let rest = &body[i + 9..];
                let end = rest.find('"')?;
                let name = &rest[..end];
                // A dispatch arm, not a string used inside a handler.
                let after = rest[end + 1..].trim_start();
                after.starts_with("=>").then_some(name)
            })
            .collect();
        assert!(arms.len() > 80, "only found {} arms - the scan broke", arms.len());

        let missing: Vec<&str> = all_tools()
            .into_iter()
            .map(|t| t.native_func)
            .filter(|f| !external_reason(f).is_some())
            // Two tools are windows rather than runs: the hex editor and the
            // SFO editor are drawn by the UI itself, so they never reach the
            // dispatcher and never should.
            .filter(|f| !matches!(*f, "hex_editor" | "sfo_editor_panel"))
            .filter(|f| !arms.contains(f))
            .collect();
        assert!(missing.is_empty(), "no dispatcher arm for: {:?}", missing);
    }

    /// The arm-scan above proves a name is dispatched. This proves the four
    /// resigner arms reach real code: each is called with a path that does not
    /// exist and has to come back with a filesystem complaint rather than
    /// "Unknown function".
    #[test]
    fn the_resigner_arms_reach_real_work() {
        let dir = std::env::temp_dir().join(format!("ps3aio_nodir_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let d = dir.to_string_lossy().to_string();
        let missing = dir.join("nothing.rap").to_string_lossy().to_string();
        let noop = |_: u32, _: &str| {};

        for (func, args) in [
            ("pfd_resign", vec![d.clone(), "Check only".into(), String::new(), String::new()]),
            ("rap_to_klic_file", vec![missing.clone()]),
            ("rif_to_rap", vec![missing.clone(), String::new(), String::new()]),
            ("np_free_resign", vec![missing.clone(), missing.clone(), String::new(), String::new()]),
        ] {
            let e = run_native_func(func, &args, &[], &noop)
                .expect_err(&format!("{func} must fail on a missing path"));
            assert!(!e.contains("Unknown function"), "{func} is not dispatched: {e}");
            assert!(!e.trim().is_empty(), "{func} failed with an empty message");
        }
    }

    /// The decrypter is a new arm, so it gets the same proof: a path that does
    /// not exist has to come back with a filesystem complaint, not "Unknown
    /// function" - otherwise the page paints, the button presses and nothing
    /// happens.
    #[test]
    fn the_decrypter_arm_reaches_real_work() {
        let dir = std::env::temp_dir().join(format!("ps3aio_nodec_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let missing = dir.join("nothing.bin").to_string_lossy().to_string();
        let out = dir.join("EBOOT.ELF").to_string_lossy().to_string();
        let e = run_native_func("eboot_decrypt", &[missing, out], &[], &|_, _| {})
            .expect_err("eboot_decrypt must fail on a missing input");
        assert!(!e.contains("Unknown function"), "eboot_decrypt is not dispatched: {e}");
        assert!(e.contains("not found") || e.contains("Input"), "unexpected error: {e}");
    }

    /// The Resigner tools live in three categories under one sidebar group, so
    /// a page stays short and the two tools that share the word "bruteforce"
    /// never sit on the same page. This pins that split.
    #[test]
    fn the_resigner_tools_are_split_by_what_they_act_on() {
        let cat_of = |want: &str| -> Option<&'static str> {
            all_tools()
                .into_iter()
                .find(|t| t.name == want)
                .map(|t| t.category)
        };

        let licence = ["BruteForce Klicensee", "EDAT License"];
        let content = ["RIF to RAP", "RAP to KLIC", "NP-Free Resign"];
        let saves = ["Bruteforce Save Data", "BSD Patch Creator", "PARAM.PFD Resign"];

        for name in licence {
            assert_eq!(cat_of(name), Some("Licence Keys"), "{name}");
        }
        for name in content {
            assert_eq!(cat_of(name), Some("Content Files"), "{name}");
        }
        for name in saves {
            assert_eq!(cat_of(name), Some("Save Data"), "{name}");
        }

        // The old single page is gone; nothing may still claim it, or the tool
        // would sit on a page with no sidebar row pointing at it.
        assert_eq!(
            cat_of("Bruteforce Save Data"),
            Some("Save Data"),
            "the flat PS3 Resigner page is retired"
        );
        assert!(
            !all_tools().iter().any(|t| t.category == "PS3 Resigner"),
            "no tool may use the group name as a category"
        );

        // The whole point: these two are not on the same page any more.
        assert_ne!(
            cat_of("BruteForce Klicensee"),
            cat_of("Bruteforce Save Data"),
            "the two bruteforce tools are unrelated jobs and need separate pages"
        );
    }
}

#[cfg(test)]
mod bsd_panel_tests {
    use super::*;

    /// The Save Data pages that must round-trip: every field on the form has a
    /// binding, so a saved panel reloads into the same form instead of losing
    /// whatever the user typed.
    const FULLY_BOUND: &[&str] = &[
        "Bruteforce Save Data",
        "BSD Patch Creator",
        "BSD Patch Apply",
        "BSD Global Settings",
        "BSD Games Database",
        "BSD Unlock Save",
        "PARAM.PFD Resign",
    ];

    #[test]
    fn every_bsd_form_round_trips() {
        for name in FULLY_BOUND {
            let tool = all_tools()
                .into_iter()
                .find(|t| t.name == *name)
                .unwrap_or_else(|| panic!("{name} is not in the catalogue"));
            let st = panels::PanelState::new();
            let mut fields: Vec<(FieldDef, FieldValue)> = tool
                .fields
                .iter()
                .map(|f| {
                    let v = match f.kind {
                        FieldKind::Check => FieldValue::Bool(false),
                        _ => FieldValue::Text(String::new()),
                    };
                    (f.clone(), v)
                })
                .collect();
            let covered = apply_panel_bindings(tool.name, &st, &mut fields);
            assert_eq!(
                covered.len(),
                tool.fields.len(),
                "{name}: {} of {} fields bound",
                covered.len(),
                tool.fields.len()
            );
        }
    }

    #[test]
    fn a_binding_that_names_a_field_that_is_not_there_is_a_typo() {
        // A binding whose `field` label matches no FieldDef is dead weight: it
        // silently does nothing and the form loses that value. Catching it here
        // means a renamed label cannot quietly break a page.
        for name in FULLY_BOUND {
            let tool = all_tools().into_iter().find(|t| t.name == *name).unwrap();
            let labels: Vec<&str> = tool.fields.iter().map(|f| f.label).collect();
            for b in panel_bindings(tool.name) {
                let f = match b {
                    PanelBind::Text { field, .. }
                    | PanelBind::Toggle { field, .. }
                    | PanelBind::Radio { field, .. }
                    | PanelBind::Press { field, .. } => *field,
                };
                assert!(
                    labels.iter().any(|l| *l == f),
                    "{name}: binding points at {f:?}, which is not one of {labels:?}"
                );
            }
        }
    }
}

#[cfg(test)]
mod drop_tests {
    use super::*;

    const F: &[(&str, &str)] = &[("All", "*.*")];

    fn field(label: &'static str, kind: FieldKind) -> (FieldDef, FieldValue) {
        (FieldDef { label, kind }, FieldValue::Text(String::new()))
    }

    #[test]
    fn a_dropped_file_fills_the_first_empty_input_not_the_output() {
        let fields = vec![
            field("Output file", FieldKind::Save(F)),
            field("Input file", FieldKind::File(F)),
        ];
        assert_eq!(drop_target_field(&fields, false), Some(1));
    }

    #[test]
    fn a_second_drop_fills_the_next_empty_input() {
        let mut fields = vec![
            field("ELF file 1", FieldKind::File(F)),
            field("ELF file 2", FieldKind::File(F)),
        ];
        fields[0].1 = FieldValue::Text("a.elf".into());
        assert_eq!(drop_target_field(&fields, false), Some(1));
    }

    #[test]
    fn a_full_form_overwrites_its_first_input() {
        let mut fields = vec![
            field("Input file", FieldKind::File(F)),
            field("Output file", FieldKind::Save(F)),
        ];
        fields[0].1 = FieldValue::Text("a.bin".into());
        fields[1].1 = FieldValue::Text("b.bin".into());
        assert_eq!(drop_target_field(&fields, false), Some(0));
    }

    #[test]
    fn a_folder_goes_to_a_dir_field_and_never_to_a_file_field() {
        let fields = vec![
            field("Input file", FieldKind::File(F)),
            field("Output dir", FieldKind::Dir),
        ];
        assert_eq!(drop_target_field(&fields, true), Some(1));
        assert_eq!(drop_target_field(&fields, false), Some(0));
    }

    #[test]
    fn a_folder_lands_in_a_file_field_whose_caption_says_folder() {
        let fields = vec![
            field("Input file", FieldKind::File(F)),
            field("RAP file (or a folder of them)", FieldKind::File(F)),
        ];
        assert_eq!(drop_target_field(&fields, true), Some(1));
    }

    #[test]
    fn entry_and_check_and_combo_fields_are_never_drop_targets() {
        let fields = vec![
            field("Content ID", FieldKind::Entry),
            (
                FieldDef { label: "Verbose", kind: FieldKind::Check },
                FieldValue::Bool(false),
            ),
            field("Mode", FieldKind::Combo(&["a", "b"])),
        ];
        assert_eq!(drop_target_field(&fields, false), None);
    }

    #[test]
    fn panel_text_binding_resolves_the_id_for_the_input() {
        assert_eq!(panel_text_id_for("Eboot Decrypter", "Input file"), Some("e0"));
        assert_eq!(panel_text_id_for("Eboot Decrypter", "Output file"), Some("e1"));
        assert_eq!(panel_text_id_for("Eboot Decrypter", "No such field"), None);
    }

    fn tool(name: &'static str, func: &'static str, fields: Vec<FieldDef>) -> ToolDef {
        ToolDef {
            name,
            desc: "",
            category: "Test",
            color: egui::Color32::WHITE,
            fields,
            native_func: func,
        }
    }

    #[test]
    fn a_page_with_no_path_field_shows_no_banner() {
        // Promising a drop on a page that cannot take one is worse than silence:
        // the reader drops a file and nothing happens.
        let t = tool(
            "Fake",
            "fake",
            vec![
                FieldDef { label: "Content ID", kind: FieldKind::Entry },
                FieldDef { label: "Mode", kind: FieldKind::Combo(&["a", "b"]) },
                FieldDef { label: "Verbose", kind: FieldKind::Check },
            ],
        );
        let r = ToolRunner::new(&t);
        assert!(!takes_drop(&r));
        assert_eq!(drop_banner_text(&r), None);
    }

    #[test]
    fn a_file_page_says_drag_a_file_here() {
        let t = tool(
            "Fake",
            "fake",
            vec![FieldDef { label: "Input file", kind: FieldKind::File(F) }],
        );
        let r = ToolRunner::new(&t);
        let (line, _) = drop_banner_text(&r).expect("banner");
        assert!(line.contains("Drag and drop"), "{line}");
        assert!(line.contains("file"), "{line}");
    }

    #[test]
    fn a_folder_only_page_asks_for_a_folder() {
        let t = tool(
            "Fake",
            "fake",
            vec![FieldDef { label: "Output folder", kind: FieldKind::Dir }],
        );
        let r = ToolRunner::new(&t);
        let (line, _) = drop_banner_text(&r).expect("banner");
        assert!(line.contains("folder"), "{line}");
    }

    #[test]
    fn a_page_taking_both_names_both() {
        let t = tool(
            "Fake",
            "fake",
            vec![
                FieldDef { label: "Package", kind: FieldKind::File(F) },
                FieldDef { label: "Output folder", kind: FieldKind::Dir },
            ],
        );
        let r = ToolRunner::new(&t);
        let (line, _) = drop_banner_text(&r).expect("banner");
        assert!(line.contains("file or folder"), "{line}");
    }

    #[test]
    fn the_two_own_surface_tools_always_banner() {
        for func in ["hex_editor", "sfo_editor_panel"] {
            let t = tool("Fake", func, Vec::new());
            let r = ToolRunner::new(&t);
            assert!(takes_drop(&r), "{func} takes a drop");
            assert!(drop_banner_text(&r).is_some(), "{func} banners");
        }
    }

    #[test]
    fn the_hex_editors_empty_body_names_the_files_it_takes() {
        // The hex editor has no fields, so its hint comes from the function
        // name. It is the one page whose hint is drawn in the middle of the
        // empty space rather than as a strip, and both read from this text.
        let (line, sub) = drop_text_for("hex_editor", false, false, false).expect("hex hint");
        assert_eq!(line, "Drag and drop a file here");
        assert!(sub.contains("EBOOT.BIN"), "{sub}");
        // "below" would be wrong here: the hint sits in the space the file
        // lands in, not above it.
        assert!(!sub.contains("below"), "{sub}");
    }

    #[test]
    fn a_page_with_nothing_to_drop_onto_says_nothing() {
        assert_eq!(drop_text_for("eboot_info", false, false, false), None);
    }

    #[test]
    fn the_decrypter_page_banners_and_every_path_tool_does_too() {
        // Caught at the door: a new tool added without a path field would ship
        // with no way in for a dropped file, and this is the cheapest place to
        // notice.
        for t in all_tools() {
            let r = ToolRunner::new(&t);
            let has_path = t.fields.iter().any(|d| {
                matches!(d.kind, FieldKind::File(_) | FieldKind::Dir | FieldKind::Save(_))
            });
            if has_path {
                assert!(
                    drop_banner_text(&r).is_some(),
                    "{} has a path field but no drop banner",
                    t.name
                );
            }
        }
    }

    /// The proof behind the drop zone: on every page that shows one, a released
    /// path has to land somewhere the reader can see - the panel's browse box
    /// when the page has one, otherwise the field the page draws. A page that
    /// promises a drop and swallows it is the bug this covers.
    #[test]
    fn a_drop_lands_on_every_page_that_takes_one() {
        // A file and a folder, because the two take different routes: a
        // folder-only page must refuse the file and take the folder.
        let file_p = std::path::Path::new("C:/tmp/drop_probe.bin");
        let dir_p = std::env::temp_dir();
        let file_want = file_p.to_string_lossy().to_string();
        let dir_want = dir_p.to_string_lossy().to_string();

        fn landed(r: &ToolRunner, want: &str) -> bool {
            let in_field = r
                .fields
                .iter()
                .any(|(_, v)| matches!(v, FieldValue::Text(s) if s == want));
            let in_panel = r
                .panel
                .as_ref()
                .map(|st| st.text.values().any(|v| v == want))
                .unwrap_or(false);
            in_field || in_panel
        }

        for t in all_tools() {
            // Both of these load the file itself instead of filling a box.
            if t.native_func == "hex_editor" || t.native_func == "sfo_editor_panel" {
                continue;
            }
            if !takes_drop(&ToolRunner::new(&t)) {
                assert!(
                    drop_banner_text(&ToolRunner::new(&t)).is_none(),
                    "{} has no target but promises a drop",
                    t.name
                );
                continue;
            }
            assert!(
                drop_banner_text(&ToolRunner::new(&t)).is_some(),
                "{} banners",
                t.name
            );

            let mut by_file = ToolRunner::new(&t);
            let _ = drop_fill_runner(&mut by_file, file_p);
            if landed(&by_file, &file_want) {
                continue;
            }
            let mut by_dir = ToolRunner::new(&t);
            let _ = drop_fill_runner(&mut by_dir, &dir_p);
            assert!(
                landed(&by_dir, &dir_want),
                "{} took the drop and showed it nowhere",
                t.name
            );
        }
    }

    #[test]
    fn a_drop_arms_the_run_on_a_page_that_runs_from_its_run_button() {
        // The whole point of the drop: the path lands and the tool starts. A
        // drop that only fills a box makes the reader click the button they
        // were about to click anyway, which is the second click this removes.
        let t = all_tools()
            .into_iter()
            .find(|t| t.name == "RIF to RAP")
            .expect("RIF to RAP");
        let mut r = ToolRunner::new(&t);
        assert!(drop_runs(&r), "RIF to RAP runs from its Run button");
        let _ = drop_fill_runner(&mut r, std::path::Path::new("C:/tmp/a.rif"));
        assert!(r.autostart, "the drop did not arm the run");
    }

    #[test]
    fn a_drop_arms_the_eboot_decrypter() {
        // The panel's Decrypt > button is the tool's one action on a dropped
        // EBOOT.BIN, so the drop presses it for the reader: the path lands in
        // the input box and the decrypt starts on the next frame.
        let t = all_tools()
            .into_iter()
            .find(|t| t.name == "Eboot Decrypter")
            .expect("Eboot Decrypter");
        let mut r = ToolRunner::new(&t);
        assert!(drop_runs(&r), "Eboot Decrypter runs from a drop");
        let _ = drop_fill_runner(&mut r, std::path::Path::new("C:/tmp/EBOOT.BIN"));
        assert!(r.autostart, "the drop did not arm the decrypt");
        let can_run = drop_runs(&r);
        assert!(take_autostart(&mut r, false, can_run), "the decrypt did not start");
    }

    #[test]
    fn a_drop_does_not_arm_a_panel_whose_buttons_pick_the_job() {
        // PS1 Mem Card Manager ships New / Delete / Save As... - the buttons
        // are different jobs, so a drop only fills the box and waits.
        let t = all_tools()
            .into_iter()
            .find(|t| t.name == "PS1 Mem Card Manager")
            .expect("PS1 Mem Card Manager");
        let mut r = ToolRunner::new(&t);
        assert!(!drop_runs(&r), "a multi-job panel must not autostart");
        let _ = drop_fill_runner(&mut r, std::path::Path::new("C:/tmp/card.mcr"));
        assert!(!r.autostart);
    }

    #[test]
    fn every_run_button_page_runs_on_drop() {
        // The Run button and the drop still answer the same question on the
        // pages that draw one: whatever shows Run is what a drop starts.
        for t in all_tools() {
            let r = ToolRunner::new(&t);
            let spec = panels::panel_for(&t.name);
            let panel_drives = spec
                .as_ref()
                .map(panels::panel_has_action)
                .unwrap_or(false);
            let run_button = t.native_func != "sfo_editor_panel" && !panel_drives;
            assert_eq!(
                run_button,
                r.run_button,
                "{} cached the wrong Run-button answer",
                t.name
            );
            if run_button {
                assert!(
                    drop_runs(&r),
                    "{} shows a Run button but its drop does not run",
                    t.name
                );
            }
        }
    }

    #[test]
    fn the_drop_autostart_covers_the_eboot_family_and_the_single_action_panels() {
        // Panel pages that ship their own action button start on a drop where
        // that button is the tool's one action on the dropped path.
        for name in [
            "Eboot Decrypter",
            "Eboot Resigner",
            "Eboot Firmware Resigner",
            "Eboot Info",
            "Eboot String Patcher",
            "PS3 Package GUI",
            "PKG ContentID",
            "ISO Inspector",
            "genPS3ISO GUI",
            "PSISO Tool",
            "File Splitter",
            "EDAT NPD Inspector",
            "Get Symbols",
            "Game Integrity",
            "Disc SFB Editor",
            "Registry Editor",
            "Create PS3_EXTRA",
        ] {
            let t = all_tools()
                .into_iter()
                .find(|t| t.name == name)
                .unwrap_or_else(|| panic!("{} is not a tool in this build", name));
            let r = ToolRunner::new(&t);
            assert!(r.panel.is_some(), "{} has no panel", name);
            assert!(drop_runs(&r), "{} must run on drop", name);
        }

        // Pages whose buttons pick between different jobs, need an address or an
        // output name a drop cannot give, or do their own file work stay
        // fill-only.
        for name in [
            "SFO Editor",
            "PS3 Liberator",
            "PS2 Classics Crypt",
            "PS1 Mem Card Manager",
            "Web Debugger",
            "Game Settings",
            "lastGAME Customizer",
            "FTP Client",
            "FTP Data Sync",
            "NET Server",
            "Cover Uploader",
            "mmTM Theme Install",
            "PBP Packer",
            "XMB XML Generator",
            "RetroXMB Creator",
            "BdEmu Partition Tool",
        ] {
            let t = all_tools()
                .into_iter()
                .find(|t| t.name == name)
                .unwrap_or_else(|| panic!("{} is not a tool in this build", name));
            let r = ToolRunner::new(&t);
            assert!(!drop_runs(&r), "{} must stay fill-only on a drop", name);
        }
    }

    #[test]
    fn a_drop_runs_once_and_then_the_flag_is_spent() {
        // The armed run is consumed on the frame it is read, so a tool that is
        // mid-run is not re-entered by the same drop on the next frame.
        let t = all_tools()
            .into_iter()
            .find(|t| t.name == "RIF to RAP")
            .expect("RIF to RAP");
        let mut r = ToolRunner::new(&t);
        let _ = drop_fill_runner(&mut r, std::path::Path::new("C:/tmp/a.rif"));
        assert!(take_autostart(&mut r, false, true), "the drop did not run");
        assert!(!take_autostart(&mut r, false, true), "the drop ran twice");
    }

    #[test]
    fn a_drop_that_could_not_run_is_spent_not_saved_up() {
        // Dropped while the previous job was still working: the click would have
        // been refused, so the drop is refused too - and does not fire later on
        // its own once the spinner clears.
        let t = all_tools()
            .into_iter()
            .find(|t| t.name == "RIF to RAP")
            .expect("RIF to RAP");
        let mut r = ToolRunner::new(&t);
        let _ = drop_fill_runner(&mut r, std::path::Path::new("C:/tmp/a.rif"));
        assert!(!take_autostart(&mut r, true, true), "ran while busy");
        assert!(!take_autostart(&mut r, false, true), "fired late after the spinner");
    }

    #[test]
    fn a_drop_on_a_fill_only_page_does_not_start_anything() {
        let t = all_tools()
            .into_iter()
            .find(|t| t.name == "PS1 Mem Card Manager")
            .expect("PS1 Mem Card Manager");
        let mut r = ToolRunner::new(&t);
        let can_run = drop_runs(&r);
        assert!(!can_run, "a fill-only panel never runs from a drop");
        let _ = drop_fill_runner(&mut r, std::path::Path::new("C:/tmp/card.mcr"));
        assert!(!take_autostart(&mut r, false, can_run));
    }

    #[test]
    fn a_page_that_autostarts_says_so_under_the_drop() {
        for name in ["RIF to RAP", "Eboot Decrypter"] {
            let t = all_tools()
                .into_iter()
                .find(|t| t.name == name)
                .unwrap_or_else(|| panic!("{} is not a tool in this build", name));
            let r = ToolRunner::new(&t);
            let (_, sub) = drop_banner_text(&r).expect("banner");
            assert!(sub.contains("runs"), "{name}: {sub}");
        }
    }

    #[test]
    fn the_panel_box_gets_the_path_not_the_field_under_it() {
        // Eboot Decrypter draws two browse boxes: input first, output second.
        // The first drop fills the input box and leaves the output box alone.
        let t = all_tools()
            .into_iter()
            .find(|t| t.name == "Eboot Decrypter")
            .expect("Eboot Decrypter");
        let mut r = ToolRunner::new(&t);
        let p = std::path::Path::new("C:/tmp/EBOOT.BIN");
        assert!(drop_fill_runner(&mut r, p).is_none());
        let st = r.panel.as_ref().expect("panel");
        assert_eq!(st.text_of("e0"), "C:/tmp/EBOOT.BIN");
        assert_eq!(st.text_of("e1"), "", "the output box is not the input");
    }

    #[test]
    fn a_full_panel_is_overwritten_rather_than_stacked() {
        let t = all_tools()
            .into_iter()
            .find(|t| t.name == "Eboot Decrypter")
            .expect("Eboot Decrypter");
        let mut r = ToolRunner::new(&t);
        let _ = drop_fill_runner(&mut r, std::path::Path::new("C:/tmp/one.bin"));
        let _ = drop_fill_runner(&mut r, std::path::Path::new("C:/tmp/two.bin"));
        let st = r.panel.as_ref().expect("panel");
        assert_eq!(st.text_of("e0"), "C:/tmp/two.bin");
    }

    #[test]
    fn only_the_liberator_needs_the_console_identity() {
        let needs: Vec<&str> = all_tools()
            .iter()
            .filter(|t| identity_required(t.native_func))
            .map(|t| t.name)
            .collect();
        assert_eq!(needs, vec!["PS3 Liberator"], "one tool runs as the console");
        assert!(!identity_required("pkg_build"));
        assert!(!identity_required("eboot_decrypt"));
        assert!(!identity_required("iso_build"));
    }

    #[test]
    fn a_saved_identity_skips_the_launch_prompt() {
        // First run: nothing saved, the prompt asks.
        assert!(identity_prompt_wanted(true, false, false));
        // Continue saved it: the next launch goes straight in.
        assert!(!identity_prompt_wanted(true, false, true));
        // A prompt capture still forces the screen it is capturing.
        assert!(identity_prompt_wanted(true, true, true));
        // A run that had no prompt to begin with stays without one.
        assert!(!identity_prompt_wanted(false, false, false));
        assert!(!identity_prompt_wanted(false, false, true));
    }

    #[test]
    fn reopening_the_prompt_shows_the_saved_identity() {
        let id = identity::Identity {
            eid: identity::check_eid_root_key(
                "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            )
            .expect("key"),
            psn: "0123456789ABCDEF".into(),
        };
        let form = identity_form_for(&Some(id.clone()));
        assert!(form.ready(), "the pre-filled form passes as it stands");
        assert_eq!(form.commit().unwrap(), id);
        assert_eq!(form.key_file.as_deref(), Some("identity.txt"));

        let blank = identity_form_for(&None);
        assert!(!blank.ready());
        assert!(blank.eid.is_empty() && blank.psn.is_empty());
    }

    #[test]
    fn the_liberator_refuses_to_run_without_console_keys() {
        let t = all_tools()
            .into_iter()
            .find(|t| identity_required(t.native_func))
            .expect("a tool that needs the identity");
        let r = ToolRunner::new(&t);
        assert!(r.identity.is_none());
        r.run();
        // The refusal is written before any thread is spawned, so this reads the
        // same output a reader sees when they skip the prompt and then hit Run.
        let out = lock_runner(&r.output, "output").clone();
        assert!(out.contains("Blocked"), "{out}");
        assert!(out.contains("root key"), "{out}");
        assert!(!*lock_runner(&r.running, "running"), "nothing is left spinning");
    }

    #[test]
    fn elide_left_keeps_the_tail_and_the_length() {
        assert_eq!(elide_left("short", 10), "short");
        assert_eq!(elide_left("", 10), "");
        // Exactly at the limit is not truncated - a boundary that only trims
        // one over would leave a 62-char path showing 62 chars of ellipsis.
        assert_eq!(elide_left("abcde", 5), "abcde");
        let long = r"C:\Users\someone\AppData\Local\Temp\build\ps3_aio.exe";
        let cut = elide_left(&long, 20);
        assert_eq!(cut.chars().count(), 20);
        assert!(cut.starts_with("..."));
        assert!(cut.ends_with("ps3_aio.exe"));
    }

    #[test]
    fn elide_left_counts_characters_not_bytes() {
        // A profile name with an accent must not be cut mid-codepoint. The
        // budget has to be wide enough to hold the file name, or the assertion
        // is testing the arithmetic rather than the encoding.
        let p = "C:\\Users\\José\\ps3_aio.exe";
        let cut = elide_left(p, 20);
        assert_eq!(cut.chars().count(), 20);
        assert!(cut.ends_with("ps3_aio.exe"), "{cut}");
    }

    #[test]
    fn a_job_file_reaches_a_real_tool() {
        // The point of the job file is naming a tool by the same string the
        // sidebar shows, so that has to resolve in this build's table.
        let job = assoc::Job::parse("tool=SFO Editor\nin=C:\\a.sfo\nout=C:\\b.sfo\nrun=1\n")
            .expect("a well-formed job");
        assert!(
            all_tools().iter().any(|t| t.name == job.tool),
            "job names '{}', which no tool is called",
            job.tool
        );
        assert!(job.run);
    }

    #[test]
    fn every_associated_tool_exists_in_this_build() {
        // A .pkg mapped to a tool this build has dropped would open the exe and
        // then say nothing. The table is the contract with Explorer. The job
        // extension is the one exception: it carries its own tool name inside
        // the file, so it has no fixed tool to resolve here.
        for k in assoc::KINDS.iter().filter(|k| !k.ours) {
            assert!(
                all_tools().iter().any(|t| t.name == k.tool),
                ".{} maps to '{}', which is not a tool in this build",
                k.ext,
                k.tool
            );
        }
    }

    #[test]
    fn the_job_extension_is_ours_and_has_no_tool() {
        // .ps3aio is routed by its own parser, so the table must not also claim
        // it maps to a tool - that would make open_path pick the wrong branch.
        let k = assoc::kind_for_ext(assoc::OURS).expect(".ps3aio is registered");
        assert!(k.ours);
        assert_eq!(assoc::tool_for_path(std::path::Path::new("x.ps3aio")), None);
    }
}
