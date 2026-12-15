//! Download-and-restart update.
//!
//! Windows will not let a running process overwrite its own image: the file is
//! locked for delete and for write. What it *will* allow is a rename. So the
//! swap is done by a detached helper that waits for this process to exit, deletes
//! the old image, renames the downloaded one into place, and launches it.
//!
//! That sequencing is the whole trick and it has one hard requirement: this
//! process must actually exit. `apply` therefore calls `std::process::exit`
//! rather than returning, because a stale frame or a lingering handle would keep
//! the lock and the helper would spin until it gave up.
//!
//! Failure is safe at every step. The download goes to a side file, never over
//! the running exe. The image is checked for a PE header and a sane size before
//! the swap is armed. If anything fails the toolset keeps running and reports
//! why - the one thing that must never happen is a half-written binary where the
//! toolset used to be.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::update;

/// Where the download lands. Beside the exe rather than in `%TEMP%` so the final
/// `move` is a rename within one volume - a cross-volume move is a copy, which
/// doubles the failure surface for no benefit.
const STAGING_NAME: &str = ".ps3aio-update.tmp";

/// Suffix for the previous image during a swap. Renaming a running exe is
/// allowed on Windows; deleting it is not.
const OLD_SUFFIX: &str = ".ps3aio-old";

/// A build under this size is not the toolset. Guards against a 404 page or an
/// LFS pointer being renamed over a working binary.
const MIN_IMAGE_BYTES: usize = 512 * 1024;

/// What the download thread is doing.
#[derive(Clone, Debug, PartialEq)]
pub enum Phase {
    /// No download started.
    Idle,
    /// Bytes pulled so far, and the total when the server declared one.
    Downloading { got: u64, total: Option<u64> },
    /// Downloaded; checking it looks like an executable.
    Verifying,
    /// Handing off to the helper. The process is about to exit.
    Restarting,
    /// Nothing was replaced. The string is shown to the reader verbatim.
    Failed(String),
}

impl Phase {
    /// Can the reader start a download from this state?
    pub fn can_start(&self) -> bool {
        matches!(self, Phase::Idle | Phase::Failed(_))
    }

    /// Is a download in flight? Drives the spinner and the disabled button.
    pub fn busy(&self) -> bool {
        matches!(self, Phase::Downloading { .. } | Phase::Verifying | Phase::Restarting)
    }
}

/// Shared handle the UI polls, same shape as `update::Shared`.
pub type Shared = Arc<Mutex<Phase>>;

/// Begin downloading and installing `url`, then exit and relaunch.
///
/// `version` is the feed's version string. It is passed through because the
/// downloader uses it to work out the other places the same build can live, and
/// because the post-install check compares against it.
///
/// Returns immediately. The caller keeps drawing; the swap happens after this
/// process is gone.
pub fn apply(ctx: egui::Context, url: String, version: String) -> Shared {
    let shared: Shared = Arc::new(Mutex::new(Phase::Downloading { got: 0, total: None }));
    let cell = Arc::clone(&shared);

    std::thread::spawn(move || {
        let result = run(&url, &version, &cell, &ctx);
        if let Ok(mut slot) = cell.lock() {
            if let Err(e) = result {
                *slot = Phase::Failed(e);
            }
        }
        ctx.request_repaint();
    });

    shared
}

fn set(cell: &Shared, phase: Phase, ctx: &egui::Context) {
    if let Ok(mut slot) = cell.lock() {
        *slot = phase;
    }
    ctx.request_repaint();
}

fn run(url: &str, version: &str, cell: &Shared, ctx: &egui::Context) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot locate this exe: {e}"))?;
    let dir = exe
        .parent()
        .ok_or_else(|| "exe has no parent directory".to_string())?
        .to_path_buf();
    let staging = dir.join(STAGING_NAME);

    // A staging file from a previous failed attempt would make the rename
    // ambiguous. Remove it first; if it cannot be removed, stop now rather than
    // discover that after a 6 MB download.
    if staging.exists() {
        std::fs::remove_file(&staging)
            .map_err(|e| format!("cannot clear the old staging file: {e}"))?;
    }

    set(cell, Phase::Downloading { got: 0, total: None }, ctx);

    // Progress is reported from the read loop itself, so the bar tracks bytes
    // as they land rather than jumping 0 to 100 at the end.
    let bytes = update::download(url, version, &mut |got, total| {
        set(cell, Phase::Downloading { got, total }, ctx);
    })
    .map_err(|e| format!("download failed: {e}"))?;

    set(cell, Phase::Verifying, ctx);

    // Everything that decides whether these bytes may replace a working binary
    // lives in one function, so it can be tested against crafted images instead
    // of only against whatever the network happens to return.
    acceptable_image(&bytes)?;

    {
        let mut f = std::fs::File::create(&staging)
            .map_err(|e| format!("cannot write beside the exe (is it read-only?): {e}"))?;
        f.write_all(&bytes)
            .map_err(|e| format!("cannot write the download: {e}"))?;
        // Flush before the helper can see the file. A buffered write that is
        // still in the OS cache when the process exits is the classic way to
        // install a truncated binary.
        f.sync_all()
            .map_err(|e| format!("cannot flush the download to disk: {e}"))?;
    }

    let script = dir.join(".ps3aio-swap.cmd");
    std::fs::write(&script, swap_script(&exe, &staging))
        .map_err(|e| format!("cannot write the swap helper: {e}"))?;

    // Leave a note for the process about to replace this one, naming what it
    // will become. Written before the swap rather than after, because the
    // process that performs the swap is not this one and never comes back.
    //
    // If the swap fails and the old image is relaunched, the note names a
    // version that is not running, so `just_updated` discards it: the reader is
    // told what actually happened rather than what was attempted.
    remember_installed(version);

    set(cell, Phase::Restarting, ctx);

    // Detached: the helper must outlive this process. `cmd /C` starts it, and
    // the process exits on the next line so the image is unlocked.
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW alone. Combining it with DETACHED_PROCESS is undefined -
        // the flags are mutually exclusive - and leaves cmd with a visible console,
        // the black window seen during an update. The helper still outlives this
        // process: a spawned child is not tied to the parent's lifetime.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        std::process::Command::new("cmd")
            .args(["/C", &script.to_string_lossy()])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("cannot start the swap helper: {e}"))?;
    }

    // Give the UI one frame to show "Restarting" before the window disappears.
    ctx.request_repaint();
    std::thread::sleep(std::time::Duration::from_millis(400));

    std::process::exit(0);
}

/// The batch file that performs the swap.
///
/// **Rename first, never delete first.** The obvious sequence - delete the old
/// exe, move the new one in - has a window where the toolset does not exist. If
/// the move then fails (antivirus, a volume error, a permission the delete did
/// not need) the reader is left with nothing at all. Renaming the old image
/// aside instead means the original is always recoverable, and the script can
/// put it back if the move does not land.
///
/// Renaming a running exe *is* allowed on Windows; deleting it is not. That is
/// the whole reason this is a rename and not a delete.
///
/// Retries rather than assuming the image is free the instant we exit: Windows
/// releases the lock on process teardown, which is not synchronous with the
/// helper's first instruction. Twenty tries at half a second each is ten
/// seconds, far more than teardown needs and still bounded.
///
/// Every path is quoted because the exe can live in `C:\Program Files\...`.
fn swap_script(exe: &Path, staging: &Path) -> String {
    let exe = exe.to_string_lossy().replace('"', "");
    let staging = staging.to_string_lossy().replace('"', "");
    let old = format!("{exe}{OLD_SUFFIX}");
    format!(
        "@echo off\r\n\
         setlocal\r\n\
         set /a tries=0\r\n\
         :wait\r\n\
         set /a tries+=1\r\n\
         if %tries% gtr 20 goto giveup\r\n\
         ping -n 2 127.0.0.1 >nul 2>&1\r\n\
         move /y \"{exe}\" \"{old}\" >nul 2>&1\r\n\
         if exist \"{exe}\" goto wait\r\n\
         move /y \"{staging}\" \"{exe}\" >nul 2>&1\r\n\
         if not exist \"{exe}\" goto rollback\r\n\
         start \"\" \"{exe}\"\r\n\
         del /f /q \"{old}\" >nul 2>&1\r\n\
         goto cleanup\r\n\
         :rollback\r\n\
         move /y \"{old}\" \"{exe}\" >nul 2>&1\r\n\
         :giveup\r\n\
         start \"\" \"{exe}\"\r\n\
         :cleanup\r\n\
         del /f /q \"{staging}\" >nul 2>&1\r\n\
         del /f /q \"%~f0\" >nul 2>&1\r\n\
         endlocal\r\n"
    )
}

/// Decide whether a downloaded blob may be installed over the running toolset.
///
/// This is the whole gate between "bytes arrived" and "a working binary is
/// replaced". It is a pure function of the bytes so every rejection can be
/// tested with a crafted image rather than only with whatever the network
/// returns, and so the error strings the reader sees are asserted verbatim.
///
/// The order matters. Size first, because a 404 page or an HTML error is small
/// and reporting "not a Windows executable" for a 240-byte file is less useful
/// than saying it is 240 bytes. Then the DOS stub, then the PE header. Every
/// rejection names what was actually wrong.
///
/// The subsystem check is the one that keeps a promise this build made: no black
/// console on launch. A console-subsystem image dropped in place of the windowed
/// toolset would open one on every start, and an update is exactly how that
/// could sneak back in after the attribute was fixed.
fn acceptable_image(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() < MIN_IMAGE_BYTES {
        return Err(format!(
            "downloaded file is only {} bytes - not the toolset",
            bytes.len()
        ));
    }
    if bytes.len() > update::MAX_IMAGE_BYTES {
        return Err(format!(
            "downloaded file is {} bytes - larger than any build of this toolset",
            bytes.len()
        ));
    }
    if bytes.get(..2) != Some(b"MZ") {
        return Err("downloaded file is not a Windows executable".to_string());
    }
    match pe_subsystem(bytes) {
        Some(2) => Ok(()),
        Some(other) => Err(format!(
            "the downloaded image is subsystem {other}, not a Windows GUI build"
        )),
        None => Err("the downloaded file has no readable PE header".to_string()),
    }
}

/// Subsystem field from a PE image, or `None` if the header cannot be read.
///
/// 2 is `IMAGE_SUBSYSTEM_WINDOWS_GUI`, 3 is `IMAGE_SUBSYSTEM_WINDOWS_CUI`.
/// Every read is bounds-checked against the buffer: this runs on a file that
/// came off the network, and a length field in a malformed header is the
/// classic way to walk off the end of a `Vec`.
///
/// Offsets are fixed by the format: `e_lfanew` at 0x3C, the optional header 24
/// bytes past the `PE\0\0` signature, and `Subsystem` at +68 within it for both
/// PE32 and PE32+.
fn pe_subsystem(bytes: &[u8]) -> Option<u16> {
    let rd_u32 = |at: usize| -> Option<u32> {
        let slice = bytes.get(at..at.checked_add(4)?)?;
        Some(u32::from_le_bytes(slice.try_into().ok()?))
    };

    if bytes.get(..2)? != b"MZ" {
        return None;
    }
    let pe_at = rd_u32(0x3C)? as usize;
    if bytes.get(pe_at..pe_at.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let optional_at = pe_at.checked_add(24)?;
    let sub_at = optional_at.checked_add(68)?;
    let raw = bytes.get(sub_at..sub_at.checked_add(2)?)?;
    Some(u16::from_le_bytes(raw.try_into().ok()?))
}

/// Remove leftovers from a previous update.
///
/// Called once at startup, before anything else touches the directory. A swap
/// that succeeded leaves `.old` behind if the helper was killed between the
/// launch and the delete, and a swap that failed leaves the staging file. Both
/// are a few MB and neither is harmless to keep: a stale staging file makes the
/// next rename ambiguous.
///
/// Best effort by design - a file that cannot be removed is not a reason to
/// refuse to start.
pub fn cleanup_stale() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let Some(dir) = exe.parent() else {
        return;
    };
    let old = PathBuf::from(format!("{}{OLD_SUFFIX}", exe.to_string_lossy()));
    for path in [dir.join(STAGING_NAME), old, dir.join(".ps3aio-swap.cmd")] {
        if path.exists() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Where the "an update just landed" note lives.
///
/// Deliberately in the same directory as the feed cache: an update leaves
/// exactly one folder of state behind, and wiping that folder resets both.
fn marker_path() -> Option<PathBuf> {
    let base = std::env::var("APPDATA").ok()?;
    Some(PathBuf::from(base).join("PS3AIO").join("installed.txt"))
}

/// Note that `version` is being installed. Called just before the swap is armed.
fn remember_installed(version: &str) {
    let Some(path) = marker_path() else { return };
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(path, version.trim());
}

/// The version this run just replaced, if it really did.
///
/// Returns `Some` only when the note names the version that is *actually*
/// running. That check is the point: a note naming anything else means the swap
/// did not land and the reader is looking at the build they already had, which
/// is precisely the case where claiming an update would be a lie.
///
/// The note is consumed either way, so a relaunch cannot keep re-announcing an
/// update that happened once.
pub fn just_updated() -> Option<String> {
    let path = marker_path()?;
    let text = std::fs::read_to_string(&path).ok();
    let _ = std::fs::remove_file(&path);
    installed_matches(text.as_deref(), update::APP_VERSION)
}

/// The rule behind `just_updated`, split out so it can be asserted without
/// touching the filesystem or the process environment.
fn installed_matches(note: Option<&str>, running: &str) -> Option<String> {
    let installed = note?.trim();
    if installed.is_empty() || installed != running {
        return None;
    }
    Some(installed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_swap_script_renames_before_it_moves() {
        let s = swap_script(Path::new("C:\\a b\\ps3_aio.exe"), Path::new("C:\\a b\\x.tmp"));
        // The delay has to come before the first attempt, or the rename simply
        // fails because the old process has not finished exiting.
        let ping = s.find("ping -n 2").expect("a delay before the rename");
        let rename = s.find("move /y \"C:\\a b\\ps3_aio.exe\"").expect("a rename aside");
        assert!(ping < rename, "the delay must precede the rename");
        // And the rename must come before the new image is moved into place,
        // because that is the whole reason the original is recoverable.
        let install = s.find("move /y \"C:\\a b\\x.tmp\"").expect("a move in");
        assert!(rename < install, "rename the old image aside before installing");
    }

    /// Deleting the old exe first would leave a window where no toolset exists.
    /// Nothing in the script may delete the exe itself.
    #[test]
    fn the_swap_script_never_deletes_the_live_exe() {
        let s = swap_script(Path::new("C:\\a\\ps3_aio.exe"), Path::new("C:\\a\\x.tmp"));
        assert!(
            !s.contains("del /f /q \"C:\\a\\ps3_aio.exe\""),
            "the live exe must be renamed, never deleted: {s}"
        );
        // The rollback path exists, and it restores the original name.
        assert!(s.contains(":rollback"));
        assert!(s.contains("move /y \"C:\\a\\ps3_aio.exe.ps3aio-old\" \"C:\\a\\ps3_aio.exe\""));
    }

    /// A tiny PE image with a chosen subsystem, built by hand so the parser can
    /// be tested without a real exe on disk.
    fn fake_pe(subsystem: u16) -> Vec<u8> {
        let mut b = vec![0u8; 0x200];
        b[0..2].copy_from_slice(b"MZ");
        b[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        let sub_at = 0x80 + 24 + 68;
        b[sub_at..sub_at + 2].copy_from_slice(&subsystem.to_le_bytes());
        b
    }

    #[test]
    fn the_pe_subsystem_is_read_correctly() {
        assert_eq!(pe_subsystem(&fake_pe(2)), Some(2));
        assert_eq!(pe_subsystem(&fake_pe(3)), Some(3));
    }

    /// This runs on bytes off the network. Every offset comes from the file, so
    /// a truncated or lying header must return `None` rather than panic.
    #[test]
    fn a_malformed_pe_header_is_refused_not_indexed() {
        assert_eq!(pe_subsystem(&[]), None);
        assert_eq!(pe_subsystem(b"MZ"), None);
        assert_eq!(pe_subsystem(&[0u8; 64]), None);

        // e_lfanew pointing past the end of the buffer.
        let mut b = fake_pe(2);
        b[0x3C..0x40].copy_from_slice(&0xFFFF_FF00u32.to_le_bytes());
        assert_eq!(pe_subsystem(&b), None);

        // A valid pointer but no PE signature.
        let mut b = fake_pe(2);
        b[0x80..0x84].copy_from_slice(b"XX\0\0");
        assert_eq!(pe_subsystem(&b), None);

        // Truncated right where the subsystem field lives.
        let full = fake_pe(2);
        assert_eq!(pe_subsystem(&full[..0x80 + 24 + 68]), None);
    }

    /// A PE image of a realistic size, so `acceptable_image` can be tested
    /// against the size floor as well as the header.
    fn sized_pe(subsystem: u16, len: usize) -> Vec<u8> {
        let mut b = fake_pe(subsystem);
        b.resize(len.max(b.len()), 0);
        b
    }

    /// The image that gets installed must be the windowed build. A console
    /// subsystem image would open a black console on every launch.
    #[test]
    fn only_a_gui_image_is_accepted() {
        assert_eq!(pe_subsystem(&fake_pe(2)), Some(2), "GUI is accepted");
        assert_ne!(pe_subsystem(&fake_pe(3)), Some(2), "console is refused");

        assert!(acceptable_image(&sized_pe(2, MIN_IMAGE_BYTES)).is_ok());
        let err = acceptable_image(&sized_pe(3, MIN_IMAGE_BYTES)).unwrap_err();
        assert!(
            err.contains("subsystem 3") && err.contains("GUI"),
            "a console image must be named as one: {err}"
        );
    }

    /// The failure the gate actually has to survive: the feed says there is a
    /// new build, the server answers, and what comes back is not the toolset.
    #[test]
    fn a_page_instead_of_a_binary_is_refused() {
        let mut html = b"<!DOCTYPE html><html><body>404 Not Found</body></html>".to_vec();
        html.resize(MIN_IMAGE_BYTES, b' ');
        let err = acceptable_image(&html).unwrap_err();
        assert!(
            err.contains("not a Windows executable"),
            "an HTML page must be named as not an executable: {err}"
        );
    }

    /// A truncated transfer is the dangerous one: it starts with a real MZ
    /// header and would pass a header-only check.
    #[test]
    fn a_truncated_download_is_refused_on_size_not_header() {
        let short = &sized_pe(2, MIN_IMAGE_BYTES)[..MIN_IMAGE_BYTES - 1];
        let err = acceptable_image(short).unwrap_err();
        assert!(
            err.contains("bytes") && err.contains("not the toolset"),
            "a short file must be reported by size: {err}"
        );
        assert_eq!(acceptable_image(&[]).unwrap_err(), "downloaded file is only 0 bytes - not the toolset");
    }

    /// Nothing this project has ever produced is 128 MiB. A blob that big is
    /// either the wrong file or an attempt to fill the disk.
    #[test]
    fn an_oversized_blob_is_refused() {
        let big = sized_pe(2, update::MAX_IMAGE_BYTES + 1);
        let err = acceptable_image(&big).unwrap_err();
        assert!(
            err.contains("larger than any build"),
            "an oversized file must say so: {err}"
        );
    }

    /// A GUI image whose header cannot be read is still refused - the header
    /// check is not skipped just because the first two bytes are right.
    #[test]
    fn an_unreadable_header_is_refused_even_at_full_size() {
        let mut b = sized_pe(2, MIN_IMAGE_BYTES);
        b[0x80..0x84].copy_from_slice(b"XX\0\0");
        let err = acceptable_image(&b).unwrap_err();
        assert!(err.contains("no readable PE header"), "{err}");
    }

    #[test]
    fn the_swap_script_quotes_paths_with_spaces() {
        let s = swap_script(Path::new("C:\\Program Files\\aio\\ps3_aio.exe"), Path::new("C:\\Program Files\\aio\\x.tmp"));
        assert!(s.contains("\"C:\\Program Files\\aio\\ps3_aio.exe\""));
        assert!(s.contains("\"C:\\Program Files\\aio\\x.tmp\""));
    }

    #[test]
    fn the_swap_script_is_bounded() {
        let s = swap_script(Path::new("x.exe"), Path::new("y.tmp"));
        // An unbounded retry loop would leave a helper spinning forever on a
        // locked file; there has to be a way out.
        assert!(s.contains("gtr 20"), "retries must be capped");
        assert!(s.contains(":giveup"));
    }

    #[test]
    fn the_swap_script_always_relaunches_something() {
        let s = swap_script(Path::new("x.exe"), Path::new("y.tmp"));
        // Both the success path and the give-up path must start the exe, so a
        // failed swap cannot leave the reader with no toolset at all.
        assert_eq!(s.matches("start \"\"").count(), 2);
    }

    #[test]
    fn a_failed_download_is_retryable_but_a_running_one_is_not() {
        assert!(Phase::Idle.can_start());
        assert!(Phase::Failed("x".into()).can_start());
        assert!(!Phase::Downloading { got: 1, total: None }.can_start());
        assert!(!Phase::Verifying.can_start());
        assert!(!Phase::Restarting.can_start());

        assert!(Phase::Downloading { got: 1, total: Some(9) }.busy());
        assert!(!Phase::Idle.busy());
        assert!(!Phase::Failed("x".into()).busy());
    }

    /// The note only counts when it names the build that is running.
    #[test]
    fn an_update_is_only_announced_when_it_actually_landed() {
        // The normal case: the note says what this build is.
        assert_eq!(
            installed_matches(Some("54.0.0"), "54.0.0").as_deref(),
            Some("54.0.0")
        );
        // Trailing whitespace from a hand-edited file is not a mismatch.
        assert_eq!(
            installed_matches(Some(" 54.0.0\n"), "54.0.0").as_deref(),
            Some("54.0.0")
        );

        // A swap that failed leaves the note behind while the old image comes
        // back. Announcing the update then would be a lie.
        assert_eq!(installed_matches(Some("54.0.0"), "53.0.0"), None);
        // No note at all: a normal launch.
        assert_eq!(installed_matches(None, "53.0.0"), None);
        // An empty note is not a version.
        assert_eq!(installed_matches(Some("   "), "53.0.0"), None);
        assert_eq!(installed_matches(Some(""), ""), None);
    }
}
