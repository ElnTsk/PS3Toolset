//! Puts the application icon into the Windows executable.
//!
//! Cargo has no notion of a Windows resource file, so `assets/app.ico` is
//! compiled by the target toolchain's `windres` and the resulting COFF object is
//! handed to the linker with `cargo:rustc-link-arg`. That resource is what
//! Explorer, the taskbar and Alt-Tab read.
//!
//! The egui window icon is a separate thing and is *not* built here: it is baked
//! as raw RGBA in `assets/icon-256.rgba` and `include_bytes!`d, so setting it
//! costs no image decoder and no runtime file. See `window_icon()` in main.rs.
//!
//! A missing `windres` is a warning rather than a build failure. The icon is
//! cosmetic, and refusing to compile on a host without binutils would be a worse
//! trade than an exe with the default blank icon - which is visible at a glance
//! and caught by the release check.

use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/app.ico");
    println!("cargo:rerun-if-changed=assets/icon-256.rgba");
    println!("cargo:rerun-if-changed=assets/icon-256.z");
    println!("cargo:rerun-if-changed=assets/pkg.ico");
    println!("cargo:rerun-if-changed=assets/self.ico");
    println!("cargo:rerun-if-changed=assets/eboot.ico");
    println!("cargo:rerun-if-changed=assets/sfb.ico");
    println!("cargo:rerun-if-changed=assets/sfm.ico");
    println!("cargo:rerun-if-changed=assets/elf.ico");
    println!("cargo:rerun-if-changed=assets/sfo.ico");
    for name in [
        "ps3aio.ico", "ps3savepatch.ico", "psarc.ico", "pup.ico", "rap.ico", "rif.ico",
        "sdat.ico", "edat.ico", "pfd.ico", "iso.ico", "hex-64.z",
    ] {
        println!("cargo:rerun-if-changed=assets/{}", name);
    }

    // Nothing to embed off Windows, and windres does not exist there anyway.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let ico = manifest.join("assets").join("app.ico");
    if !ico.exists() {
        println!("cargo:warning=assets/app.ico is missing - the exe will have no icon");
        return;
    }

    let out = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));

    // Absolute paths in the .rc. windres resolves a bare ICON filename against
    // its own working directory, which happens to be the manifest dir today.
    // Forward slashes because windres treats a lone backslash as an escape.
    let ico_path = ico.display().to_string().replace('\\', "/");
    // 1 = the toolset's own icon (unchanged app logo; Explorer, taskbar).
    // 2..19 = file-type badges; assoc.rs points each ProgID's DefaultIcon at
    // `<exe>,-N` (a negative index selects the resource by ID, not position).
    // 2 .pkg, 3 .self, 4 .bin, 5 .sfb, 6 .elf, 7 .sfo, 8 .ps3aio,
    // 9 .ps3savepatch, 10 .psarc, 11 .pup, 12 .rap, 13 .rif, 14 .sdat,
    // 15 .edat, 16 .pfd, 17 .iso, 18 .sprx, 19 .sfm.
    let mut rc_body = format!("1 ICON \"{}\"\n", ico_path);
    let badges: [(u32, &str, &str); 18] = [
        (2, "pkg.ico", ".pkg"),
        (3, "self.ico", ".self"),
        (4, "eboot.ico", ".bin"),
        (5, "sfb.ico", ".sfb"),
        (6, "elf.ico", ".elf"),
        (7, "sfo.ico", ".sfo"),
        (8, "ps3aio.ico", ".ps3aio"),
        (9, "ps3savepatch.ico", ".ps3savepatch"),
        (10, "psarc.ico", ".psarc"),
        (11, "pup.ico", ".pup"),
        (12, "rap.ico", ".rap"),
        (13, "rif.ico", ".rif"),
        (14, "sdat.ico", ".sdat"),
        (15, "edat.ico", ".edat"),
        (16, "pfd.ico", ".pfd"),
        (17, "iso.ico", ".iso"),
        (18, "sprx.ico", ".sprx"),
        (19, "sfm.ico", ".sfm"),
    ];
    for (id, name, ext) in badges {
        let extra = manifest.join("assets").join(name);
        if extra.exists() {
            let path = extra.display().to_string().replace('\\', "/");
            rc_body.push_str(&format!("{} ICON \"{}\"\n", id, path));
        } else {
            println!("cargo:warning=assets/{} is missing - {} files will use the app icon", name, ext);
        }
    }
    let rc = out.join("app.rc");
    if std::fs::write(&rc, rc_body).is_err() {
        println!("cargo:warning=could not write app.rc - the exe will have no icon");
        return;
    }

    // The compiler is looked for by trying candidates, not by building a name
    // from the target triple: cargo's triple is `x86_64-pc-windows-gnu` but
    // mingw's binaries are prefixed `x86_64-w64-mingw32-`, so the obvious
    // concatenation is a name that does not exist. WINDRES wins over all of
    // them, for a host with an unusual layout.
    let target = std::env::var("TARGET").unwrap_or_default();
    let mut candidates: Vec<String> = Vec::new();
    if let Ok(w) = std::env::var("WINDRES") {
        candidates.push(w);
    }
    if target.starts_with("x86_64") {
        candidates.push("x86_64-w64-mingw32-windres".to_string());
    } else if target.starts_with("i686") || target.starts_with("i586") {
        candidates.push("i686-w64-mingw32-windres".to_string());
    }
    candidates.push(format!("{}-windres", target));
    candidates.push("windres".to_string());

    let windres = candidates.into_iter().find(|w| {
        Command::new(w)
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    });
    let Some(windres) = windres else {
        println!("cargo:warning=no windres on PATH - the exe will have no icon");
        return;
    };

    let obj = out.join("app_res.o");
    let status = Command::new(&windres)
        .arg("--input")
        .arg(&rc)
        .arg("--output")
        .arg(&obj)
        .arg("--output-format=coff")
        .status();

    match status {
        Ok(s) if s.success() => {
            println!("cargo:rustc-link-arg={}", obj.display());
        }
        Ok(s) => println!(
            "cargo:warning={} exited {} - the exe will have no icon",
            windres, s
        ),
        Err(e) => println!(
            "cargo:warning=could not run {} ({}) - the exe will have no icon",
            windres, e
        ),
    }
}
